using PreciseDecode.Core;
using System.Text;

namespace PreciseDecode.HTTP
{
    /// <summary>
    /// HTTP/1.x 解析器。
    /// 支持 Content-Length 和 chunked Transfer-Encoding。
    /// <para>
    /// 每方向的全部状态由 <see cref="Http1DirectionState"/> 封装；
    /// <see cref="ParseStream"/> 接收单个 state 对象，消除了双向 copy-paste。
    /// </para>
    /// </summary>
    internal sealed class Http1Parser : IHttpParser
    {
        private readonly Http1DirectionState _client = new();
        private readonly Http1DirectionState _server = new();

        private readonly List<HttpMessage>    _completedMessages = [];
        private readonly List<HttpParseEvent> _parseEvents       = [];

        // ── IHttpParser ───────────────────────────────────────────────────────

        public ParseResult Feed(ReadOnlyMemory<byte> data, int flowId, Direction direction)
        {
            int completedBefore = _completedMessages.Count;

            Http1DirectionState s = direction == Direction.ClientToServer ? _client : _server;
            s.Append(data.Span);
            ParseStream(s, direction);

            bool hasPdu = _completedMessages.Count > completedBefore;
            return ParseResult.Success | (hasPdu ? ParseResult.HasPDU : ParseResult.NeedMoreData);
        }

        public IReadOnlyList<HttpMessage> GetCompletedMessages()
        {
            var result = new List<HttpMessage>(_completedMessages);
            _completedMessages.Clear();
            return result;
        }

        public IReadOnlyList<HttpParseEvent> GetParseEvents()
        {
            var result = new List<HttpParseEvent>(_parseEvents);
            _parseEvents.Clear();
            return result;
        }

        // ── 核心解析逻辑 ──────────────────────────────────────────────────────

        private void ParseStream(Http1DirectionState s, Direction direction)
        {
            while (true)
            {
                int available = s.Write - s.Read;
                if (available == 0) return;

                switch (s.State)
                {
                    case Http1DirectionState.ParseState.WaitingForHeaders:
                    {
                        int headerEnd = FindHeaderEnd(s.Buf, s.Read, available);
                        if (headerEnd < 0) return; // 头部不完整

                        s.MessageStart = s.ConsumedOffset;

                        int headerLength = headerEnd - s.Read;
                        string headerSection = Encoding.ASCII.GetString(s.Buf, s.Read, headerLength);
                        string[] lines = headerSection.Split("\r\n", StringSplitOptions.None);

                        if (lines.Length == 0) return;

                        s.Pending = ParseStartLine(lines[0], direction);
                        if (s.Pending == null) return;

                        for (int i = 1; i < lines.Length; i++)
                        {
                            if (string.IsNullOrEmpty(lines[i])) continue;
                            int colonIdx = lines[i].IndexOf(':');
                            if (colonIdx > 0)
                            {
                                string name  = lines[i][..colonIdx].Trim();
                                string value = lines[i][(colonIdx + 1)..].Trim();
                                s.Pending.Headers[name] = value;
                            }
                        }

                        // 消费头部（包含 \r\n\r\n 4 字节）
                        int consumed = headerLength + 4;
                        s.Read           += consumed;
                        s.ConsumedOffset += consumed;

                        if (s.Pending.Headers.TryGetValue("Transfer-Encoding", out string? te) &&
                            te.Contains("chunked", StringComparison.OrdinalIgnoreCase))
                        {
                            s.Chunked = true;
                            s.State   = Http1DirectionState.ParseState.ReadingChunkedBody;
                            s.Pending.Body = [];
                        }
                        else if (s.Pending.Headers.TryGetValue("Content-Length", out string? cl) &&
                                 int.TryParse(cl, out int contentLength) && contentLength > 0)
                        {
                            s.BodyRemaining = contentLength;
                            s.State         = Http1DirectionState.ParseState.ReadingBody;
                            s.Pending.Body  = new byte[contentLength];
                        }
                        else
                        {
                            // 无 body 的消息（GET、HEAD 响应等）
                            FillProvenance(s.Pending, s.MessageStart, s.ConsumedOffset);
                            EmitParseEvent(direction, s.MessageStart, s.ConsumedOffset);
                            _completedMessages.Add(s.Pending);
                            s.Pending = null;
                            s.State   = Http1DirectionState.ParseState.WaitingForHeaders;
                        }
                        break;
                    }

                    case Http1DirectionState.ParseState.ReadingBody:
                    {
                        available = s.Write - s.Read;
                        int toRead = Math.Min(available, s.BodyRemaining);
                        if (toRead == 0) return;

                        int destOffset = s.Pending!.Body!.Length - s.BodyRemaining;
                        Buffer.BlockCopy(s.Buf, s.Read, s.Pending.Body, destOffset, toRead);

                        s.Read           += toRead;
                        s.ConsumedOffset += toRead;
                        s.BodyRemaining  -= toRead;

                        if (s.BodyRemaining == 0)
                        {
                            FillProvenance(s.Pending!, s.MessageStart, s.ConsumedOffset);
                            EmitParseEvent(direction, s.MessageStart, s.ConsumedOffset);
                            _completedMessages.Add(s.Pending!);
                            s.Pending = null;
                            s.State   = Http1DirectionState.ParseState.WaitingForHeaders;
                        }
                        else return;

                        break;
                    }

                    case Http1DirectionState.ParseState.ReadingChunkedBody:
                    {
                        if (!TryParseChunkedBody(s))
                            return;

                        s.Chunked = false;
                        FillProvenance(s.Pending!, s.MessageStart, s.ConsumedOffset);
                        EmitParseEvent(direction, s.MessageStart, s.ConsumedOffset);
                        _completedMessages.Add(s.Pending!);
                        s.Pending = null;
                        s.State   = Http1DirectionState.ParseState.WaitingForHeaders;
                        break;
                    }
                }
            }
        }

        private void EmitParseEvent(Direction direction, long start, long end)
        {
            _parseEvents.Add(new HttpParseEvent
            {
                Direction    = direction,
                StreamStart  = start,
                StreamEnd    = end,
                // HTTP/1.x 没有 frame 边界，PayloadRange 与整体一致
                PayloadStart = start,
                PayloadEnd   = end,
            });
        }

        /// <summary>
        /// HTTP/1.x 消息字节在解密流中连续，<see cref="HttpMessage.ByteRanges"/> 只含一项。
        /// 同时根据 Content-Encoding 头做 best-effort 解压，写入 <see cref="HttpMessage.DecompressedBody"/>。
        /// </summary>
        private static void FillProvenance(HttpMessage msg, long start, long end)
        {
            msg.ByteRanges = [(start, end)];
            if (msg.Headers.TryGetValue("Content-Encoding", out string? ce))
                msg.ContentEncoding = ce.ToLowerInvariant();
            ContentEncodingHelper.TryDecompress(msg);
        }

        // ── 工具方法 ─────────────────────────────────────────────────────────

        /// <summary>
        /// 在 <paramref name="buf"/>（从 <paramref name="start"/> 起的 <paramref name="length"/> 字节）
        /// 中查找 HTTP 头部结束标志 \r\n\r\n。
        /// </summary>
        /// <returns>\r\n\r\n 开始处的绝对位置，未找到返回 -1。</returns>
        private static int FindHeaderEnd(byte[] buf, int start, int length)
        {
            int limit = start + length - 3;
            for (int i = start; i <= limit; i++)
            {
                if (buf[i] == '\r' && buf[i + 1] == '\n' &&
                    buf[i + 2] == '\r' && buf[i + 3] == '\n')
                    return i;
            }
            return -1;
        }

        private static HttpMessage? ParseStartLine(string line, Direction direction)
        {
            string[] parts = line.Split(' ', 3);
            if (parts.Length < 2) return null;

            if (direction == Direction.ClientToServer)
            {
                return new HttpMessage
                {
                    Type       = HttpMessageType.Request,
                    Direction  = direction,
                    Method     = parts[0],
                    RequestUri = parts[1],
                    Version    = parts.Length > 2 ? parts[2] : "HTTP/1.1"
                };
            }
            else
            {
                if (!int.TryParse(parts[1], out int statusCode)) return null;
                return new HttpMessage
                {
                    Type         = HttpMessageType.Response,
                    Direction    = direction,
                    Version      = parts[0],
                    StatusCode   = statusCode,
                    ReasonPhrase = parts.Length > 2 ? parts[2] : ""
                };
            }
        }

        /// <summary>
        /// 尝试完整解析 chunked body。
        /// 返回 true 表示解析完成（读到 0\r\n\r\n）；s.Read 和 s.ConsumedOffset 同步前进。
        /// </summary>
        private static bool TryParseChunkedBody(Http1DirectionState s)
        {
            var bodyParts = new List<(int Offset, int Length)>();
            int pos       = s.Read;

            while (pos < s.Write)
            {
                int lineEnd = FindCrLf(s.Buf, pos, s.Write);
                if (lineEnd < 0) return false;

                int lineLen     = lineEnd - pos;
                string sizeLine = Encoding.ASCII.GetString(s.Buf, pos, lineLen).Trim();

                // 忽略 chunk-extension
                int semiIdx = sizeLine.IndexOf(';');
                if (semiIdx >= 0) sizeLine = sizeLine[..semiIdx];

                if (!int.TryParse(sizeLine,
                        System.Globalization.NumberStyles.HexNumber,
                        null, out int chunkSize))
                    return false;

                pos = lineEnd + 2; // 跳过 \r\n

                if (chunkSize == 0)
                {
                    // 终止块：trailing \r\n
                    if (pos + 2 > s.Write) return false;
                    pos += 2;

                    int totalLen = 0;
                    foreach (var (_, len) in bodyParts) totalLen += len;
                    byte[] body    = new byte[totalLen];
                    int    bodyOff = 0;
                    foreach (var (off, len) in bodyParts)
                    {
                        Buffer.BlockCopy(s.Buf, off, body, bodyOff, len);
                        bodyOff += len;
                    }
                    s.Pending!.Body = body;

                    long delta = pos - s.Read;
                    s.ConsumedOffset += delta;
                    s.Read = pos;
                    return true;
                }

                if (pos + chunkSize + 2 > s.Write) return false;

                bodyParts.Add((pos, chunkSize));
                pos += chunkSize + 2; // 跳过 chunk data + \r\n
            }

            return false;
        }

        private static int FindCrLf(byte[] buf, int start, int limit)
        {
            for (int i = start; i < limit - 1; i++)
            {
                if (buf[i] == '\r' && buf[i + 1] == '\n')
                    return i;
            }
            return -1;
        }
    }
}
