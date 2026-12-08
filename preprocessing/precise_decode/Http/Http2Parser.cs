using PreciseDecode.Core;
using PreciseDecode.HTTP.Hpack;
using PreciseDecode.Mapping;
using System.Buffers;
using System.Text;

namespace PreciseDecode.HTTP
{
    // ── HTTP/2 流状态 ─────────────────────────────────────────────────────────

    /// <summary>一条 HTTP/2 流（Stream）的状态。</summary>
    internal sealed class Http2Stream
    {
        public uint StreamId { get; }
        public Direction Direction { get; }

        /// <summary>已收到的头块片段（来自 HEADERS / CONTINUATION 帧）。</summary>
        private byte[] _headerBuf = new byte[256];
        private int    _headerBufLen;

        /// <summary>该流已收到的所有 DATA 帧 body（按到达顺序追加）。</summary>
        private byte[] _dataBuf = [];
        private int    _dataLen;

        /// <summary>头部是否已完整（收到了 END_HEADERS 标志）。</summary>
        public bool HeadersComplete { get; private set; }

        /// <summary>流是否已结束（收到了 END_STREAM 标志）。</summary>
        public bool StreamEnded { get; private set; }

        /// <summary>是否已经向上层发布过 HttpMessage（防止重复发布）。</summary>
        public bool Emitted { get; set; }

        /// <summary>解码后的 HTTP/2 头部列表。</summary>
        public List<(string Name, string Value)> Headers { get; } = [];

        /// <summary>
        /// 本 stream 已观察到的所有 frame 在解密流中的字节区间（含 9 字节帧头），
        /// 用于在 <see cref="HTTP2Parser.TryEmitMessage"/> 时回填 <see cref="HttpMessage.ByteRanges"/>。
        /// </summary>
        public List<(long Start, long End)> FrameRanges { get; } = [];

        /// <summary>
        /// 本 stream 对应的全局唯一帧键列表（按到达顺序）。
        /// 用于在 <see cref="HttpMessage.Http2FrameKeys"/> 中暴露给上游做 frame 粒度反查。
        /// </summary>
        public List<Http2FrameKey> FrameKeys { get; } = [];

        /// <summary>
        /// 由 PUSH_PROMISE 承诺产生的流——指向它的"承诺者"原始 stream id；
        /// 普通流为 <see langword="null"/>。
        /// </summary>
        public uint? PromisedByStreamId { get; set; }

        /// <summary>
        /// PUSH_PROMISE 帧携带的"请求伪头部+头部"——已经在收到该帧时由 HPACK 解码完成。
        /// 当本 stream 后续收到 HEADERS（即响应）时与之合并形成完整的 HttpMessage 还原。
        /// </summary>
        public List<(string Name, string Value)>? PromisedRequestHeaders { get; set; }

        public Http2Stream(uint streamId, Direction direction)
        {
            StreamId  = streamId;
            Direction = direction;
        }

        /// <summary>追加头块片段字节。</summary>
        public void AppendHeaderFragment(ReadOnlySpan<byte> data)
        {
            int needed = _headerBufLen + data.Length;
            if (needed > _headerBuf.Length)
                Array.Resize(ref _headerBuf, Math.Max(_headerBuf.Length * 2, needed));
            data.CopyTo(_headerBuf.AsSpan(_headerBufLen));
            _headerBufLen += data.Length;
        }

        /// <summary>标记头部接收完毕，并使用给定解码器解码头块。</summary>
        public void FinalizeHeaders(IHpackDecoder decoder)
        {
            var decoded = decoder.Decode(_headerBuf.AsSpan(0, _headerBufLen));
            foreach (var h in decoded)
                Headers.Add(h);
            HeadersComplete = true;
            _headerBufLen = 0; // 头块已消费，释放空间以便后续 trailers（如有）
        }

        /// <summary>追加 DATA 帧体。</summary>
        public void AppendData(ReadOnlySpan<byte> data)
        {
            int needed = _dataLen + data.Length;
            if (needed > _dataBuf.Length)
                Array.Resize(ref _dataBuf, Math.Max(Math.Max(_dataBuf.Length * 2, 256), needed));
            data.CopyTo(_dataBuf.AsSpan(_dataLen));
            _dataLen += data.Length;
        }

        /// <summary>标记流结束。</summary>
        public void End() => StreamEnded = true;

        /// <summary>获取完整的 DATA body（不含协议头）。</summary>
        public byte[]? GetBody() => _dataLen > 0 ? _dataBuf[.._dataLen] : null;
    }

    // ── HTTP/2 Parser ─────────────────────────────────────────────────────────

    /// <summary>
    /// HTTP/2 协议解析器（RFC 9113）。
    /// <para>
    /// 支持：HEADERS / DATA / CONTINUATION / SETTINGS（仅响应 HEADER_TABLE_SIZE） / PUSH_PROMISE / Content-Encoding 解压。
    /// 未做：流量控制、PRIORITY 树、错误恢复策略。
    /// </para>
    /// <para>
    /// 每方向状态由 <see cref="Http2DirectionState"/> 聚合，
    /// 取代旧版本上散落的 <c>_c2s* / _s2c*</c> 双份字段与三个 <c>GetXxx(direction)</c> helper。
    /// </para>
    /// <para>
    /// <b>映射输出：</b>
    /// 每个 frame 完整解析后通过 <see cref="HttpParseEvent"/> 输出 (StreamId, FrameType, FrameIndex,
    /// PayloadStart/End, StreamStart/End)；上层据此构造 <see cref="Http2FrameKey"/>
    /// 并写入 <c>BytewiseReassembleMapper.Http2FrameRecordMapping</c>。
    /// 每条 HttpMessage 完成时把 <see cref="Http2Stream.FrameKeys"/> 拷给消息，
    /// 配合 <c>HttpReassembly</c> 做 message 粒度反查。
    /// </para>
    /// </summary>
    internal sealed class HTTP2Parser : IHttpParser
    {
        private const string ClientPrefaceString = "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";
        private static readonly byte[] ClientPreface = Encoding.ASCII.GetBytes(ClientPrefaceString);

        private readonly Http2DirectionState _client = new();
        private readonly Http2DirectionState _server = new();

        /// <summary>客户端 Preface 是否已跳过。</summary>
        private bool _clientPrefaceConsumed;

        /// <summary>上下文：当前 Feed 所属 flowId（构造 Http2FrameKey 需要）。</summary>
        private int _currentFlowId;

        private readonly List<HttpMessage>    _completedMessages = [];
        private readonly List<HttpParseEvent> _parseEvents       = [];

        // ── IHttpParser ───────────────────────────────────────────────────────

        public ParseResult Feed(ReadOnlyMemory<byte> data, int flowId, Direction direction)
        {
            _currentFlowId = flowId;
            int completedBefore = _completedMessages.Count;

            Http2DirectionState s = direction == Direction.ClientToServer ? _client : _server;
            s.Reassembler.Submit(new TLSPlaintextSegment { Data = data });

            if (direction == Direction.ClientToServer && !_clientPrefaceConsumed)
            {
                if (!TryConsumeClientPreface(s))
                    return ParseResult.NeedMoreData;
                _clientPrefaceConsumed = true;
            }

            ParseFrames(s, direction);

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

        // ── Client Preface ────────────────────────────────────────────────────

        private static bool TryConsumeClientPreface(Http2DirectionState s)
        {
            ReadOnlySequence<byte> data = s.Reassembler.GetReadableData();
            if (data.Length < ClientPreface.Length) return false;

            var reader = new SequenceReader<byte>(data);
            foreach (byte b in ClientPreface)
            {
                if (!reader.TryRead(out byte got) || got != b)
                    return false;
            }

            s.Reassembler.Advance(ClientPreface.Length);
            s.ConsumedOffset += ClientPreface.Length;
            return true;
        }

        // ── 帧解析循环 ────────────────────────────────────────────────────────

        private void ParseFrames(Http2DirectionState s, Direction direction)
        {
            while (true)
            {
                ReadOnlySequence<byte> data = s.Reassembler.GetReadableData();
                if (data.Length < 9) return; // 帧头不完整

                var reader = new SequenceReader<byte>(data);

                // ── 读取 9 字节帧头 ──
                if (!reader.TryReadBigEndian(out short lengthHigh)) return;
                if (!reader.TryRead(out byte lengthLow)) return;
                int payloadLength = ((lengthHigh & 0xFFFF) << 8) | lengthLow;

                if (!reader.TryRead(out byte frameTypeByte)) return;
                if (!reader.TryRead(out byte flagsByte)) return;
                var frameType = (Http2FrameType)frameTypeByte;
                var flags     = (Http2FrameFlags)flagsByte;
                if (!reader.TryReadBigEndian(out int streamIdRaw)) return;
                uint streamId = (uint)(streamIdRaw & 0x7FFFFFFF);

                if (data.Length < 9 + payloadLength) return; // 负载不完整

                // 提取 payload（零拷贝 ReadOnlySequence Slice）
                ReadOnlySequence<byte> payload = data.Slice(9, payloadLength);

                long frameStreamStart  = s.ConsumedOffset;
                long frameStreamEnd    = s.ConsumedOffset + 9 + payloadLength;
                long framePayloadStart = s.ConsumedOffset + 9;
                long framePayloadEnd   = framePayloadStart + payloadLength;
                ulong frameIndex       = ++s.FrameIndex;

                ProcessFrame(s, frameType, flags, streamId, payload, direction,
                             frameIndex, frameStreamStart, frameStreamEnd);

                _parseEvents.Add(new HttpParseEvent
                {
                    Direction    = direction,
                    StreamStart  = frameStreamStart,
                    StreamEnd    = frameStreamEnd,
                    StreamId     = streamId,
                    FrameType    = frameType,
                    FrameIndex   = frameIndex,
                    PayloadStart = framePayloadStart,
                    PayloadEnd   = framePayloadEnd,
                });

                s.ConsumedOffset += 9 + payloadLength;
                s.Reassembler.Advance(9 + payloadLength);
            }
        }

        // ── 帧分发 ────────────────────────────────────────────────────────────

        private void ProcessFrame(
            Http2DirectionState s,
            Http2FrameType frameType, Http2FrameFlags flags, uint streamId,
            ReadOnlySequence<byte> payload,
            Direction direction,
            ulong frameIndex,
            long frameStreamStart, long frameStreamEnd)
        {
            // CONTINUATION 交错合规检查（RFC 7540 §6.10）：
            // 如果在等 CONTINUATION，则本帧必须是 CONTINUATION 且 streamId 与之前匹配。
            if (s.AwaitContinuationStream is uint expected &&
                !(frameType == Http2FrameType.Continuation && streamId == expected))
            {
                Serilog.Log
                    .ForContext("SourceContext", PreciseDecode.Logging.LogCategories.Http2)
                    .Warning("HTTP/2 CONTINUATION interleaving violation: expected CONTINUATION on stream {Expected}, got {FrameType} on stream {Got} (dir={Dir})",
                        expected, frameType, streamId, direction);
                s.AwaitContinuationStream = null;
                // 不中断：继续处理本帧，但已累积的头块会在下次 FinalizeHeaders 被丢弃/错误
            }

            switch (frameType)
            {
                case Http2FrameType.Headers:
                    ProcessHeadersFrame(s, flags, streamId, payload, direction,
                                        frameIndex, frameStreamStart, frameStreamEnd);
                    break;

                case Http2FrameType.Continuation:
                    ProcessContinuationFrame(s, flags, streamId, payload, direction,
                                             frameIndex, frameStreamStart, frameStreamEnd);
                    break;

                case Http2FrameType.Data:
                    ProcessDataFrame(s, flags, streamId, payload, direction,
                                     frameIndex, frameStreamStart, frameStreamEnd);
                    break;

                case Http2FrameType.PushPromise:
                    ProcessPushPromiseFrame(s, flags, streamId, payload, direction,
                                            frameIndex, frameStreamStart, frameStreamEnd);
                    break;

                case Http2FrameType.Settings:
                    ProcessSettingsFrame(s, flags, payload);
                    break;

                // PRIORITY / RST_STREAM / PING / GOAWAY / WINDOW_UPDATE: 仅消费，不解析
                default:
                    break;
            }
        }

        // ── HEADERS 帧 ────────────────────────────────────────────────────────

        private void ProcessHeadersFrame(
            Http2DirectionState s,
            Http2FrameFlags flags, uint streamId,
            ReadOnlySequence<byte> payload,
            Direction direction,
            ulong frameIndex,
            long frameStreamStart, long frameStreamEnd)
        {
            if (!s.Streams.TryGetValue(streamId, out var stream))
            {
                stream = new Http2Stream(streamId, direction);
                s.Streams[streamId] = stream;
            }

            RegisterFrame(stream, frameIndex, Http2FrameType.Headers, direction, frameStreamStart, frameStreamEnd);

            // 读 pad length / priority 并定位 header block fragment 区间
            var reader = new SequenceReader<byte>(payload);
            int padLength = 0;
            if ((flags & Http2FrameFlags.Padded) != 0 && reader.TryRead(out byte padByte))
                padLength = padByte;
            if ((flags & Http2FrameFlags.Priority) != 0)
                reader.Advance(Math.Min(5, reader.Remaining));

            long hfStart = reader.Consumed;
            long hfLen   = payload.Length - hfStart - padLength;
            if (hfLen > 0)
                AppendSequenceToHeaderFragment(stream, payload.Slice(hfStart, hfLen));

            if ((flags & Http2FrameFlags.EndHeaders) != 0)
            {
                stream.FinalizeHeaders(s.Hpack);
            }
            else
            {
                s.AwaitContinuationStream = streamId;
            }

            if ((flags & Http2FrameFlags.EndStream) != 0)
            {
                stream.End();
                TryEmitMessage(stream);
            }
        }

        // ── CONTINUATION 帧 ───────────────────────────────────────────────────

        private void ProcessContinuationFrame(
            Http2DirectionState s,
            Http2FrameFlags flags, uint streamId,
            ReadOnlySequence<byte> payload,
            Direction direction,
            ulong frameIndex,
            long frameStreamStart, long frameStreamEnd)
        {
            if (!s.Streams.TryGetValue(streamId, out var stream)) return;

            RegisterFrame(stream, frameIndex, Http2FrameType.Continuation, direction, frameStreamStart, frameStreamEnd);

            if (payload.Length > 0)
                AppendSequenceToHeaderFragment(stream, payload);

            if ((flags & Http2FrameFlags.EndHeaders) != 0)
            {
                stream.FinalizeHeaders(s.Hpack);
                s.AwaitContinuationStream = null;
            }
        }

        // ── DATA 帧 ───────────────────────────────────────────────────────────

        private void ProcessDataFrame(
            Http2DirectionState s,
            Http2FrameFlags flags, uint streamId,
            ReadOnlySequence<byte> payload,
            Direction direction,
            ulong frameIndex,
            long frameStreamStart, long frameStreamEnd)
        {
            if (!s.Streams.TryGetValue(streamId, out var stream)) return;

            RegisterFrame(stream, frameIndex, Http2FrameType.Data, direction, frameStreamStart, frameStreamEnd);

            var reader = new SequenceReader<byte>(payload);
            int padLen = 0;
            if ((flags & Http2FrameFlags.Padded) != 0 && reader.TryRead(out byte padByte))
                padLen = padByte;

            long dataStart  = reader.Consumed;
            long dataLength = payload.Length - dataStart - padLen;
            if (dataLength > 0)
                AppendSequenceToData(stream, payload.Slice(dataStart, dataLength));

            if ((flags & Http2FrameFlags.EndStream) != 0)
            {
                stream.End();
                TryEmitMessage(stream);
            }
        }

        // ── PUSH_PROMISE 帧 ───────────────────────────────────────────────────

        /// <summary>
        /// PUSH_PROMISE 帧（RFC 9113 §6.6）。携带一个"被承诺的流 ID"和"该流的请求伪头部"。
        /// 处理：
        /// <list type="number">
        ///   <item>解出 Promised Stream Id 和 Header Block Fragment。</item>
        ///   <item>在收 PUSH_PROMISE 的方向上为 promised stream 建一条记录（带 PromisedByStreamId 标记）。</item>
        ///   <item>立刻发出一条 Request 类型的 HttpMessage——即"服务器替客户端发的请求"——
        ///         这样 server push 的资源能在 HttpMessages 列表里出现。</item>
        /// </list>
        /// 注：本实现只处理 END_HEADERS 设在同一帧的简化情况；理论上 PUSH_PROMISE 也可以跟 CONTINUATION，
        /// 暂未实现这种切分。
        /// </summary>
        private void ProcessPushPromiseFrame(
            Http2DirectionState s,
            Http2FrameFlags flags, uint streamId,
            ReadOnlySequence<byte> payload,
            Direction direction,
            ulong frameIndex,
            long frameStreamStart, long frameStreamEnd)
        {
            var reader = new SequenceReader<byte>(payload);
            int padLen = 0;
            if ((flags & Http2FrameFlags.Padded) != 0 && reader.TryRead(out byte padByte))
                padLen = padByte;
            if (!reader.TryReadBigEndian(out int promisedRaw)) return;
            uint promisedStreamId = (uint)(promisedRaw & 0x7FFFFFFF);

            long hfStart = reader.Consumed;
            long hfLen   = payload.Length - hfStart - padLen;
            if (hfLen <= 0) return;

            // PUSH_PROMISE 的头块用与本方向 HEADERS 同一个 HPACK 上下文
            int hfLenInt       = checked((int)hfLen);
            byte[] headerBlock = new byte[hfLenInt];
            payload.Slice(hfStart, hfLen).CopyTo(headerBlock);
            var headers = s.Hpack.Decode(headerBlock);

            // 在 promised stream 上挂载这些"承诺请求头部"。
            // 服务器后续会在 promised stream id 上发 HEADERS（响应），到时候用同一 stream 状态承接。
            if (!s.Streams.TryGetValue(promisedStreamId, out var promisedStream))
            {
                promisedStream = new Http2Stream(promisedStreamId, direction)
                {
                    PromisedByStreamId = streamId,
                };
                s.Streams[promisedStreamId] = promisedStream;
            }
            else
            {
                promisedStream.PromisedByStreamId ??= streamId;
            }
            promisedStream.PromisedRequestHeaders = [..headers];

            // 立即发布一条 Request 消息表示这次 push 的"虚拟请求"。
            EmitPromisedRequestMessage(promisedStream, headers, frameIndex,
                                       direction, frameStreamStart, frameStreamEnd);

            // 同时也将本 PUSH_PROMISE 帧映射进发起方 stream 的 frame 列表，便于追溯。
            if (s.Streams.TryGetValue(streamId, out var senderStream))
            {
                RegisterFrame(senderStream, frameIndex, Http2FrameType.PushPromise,
                              direction, frameStreamStart, frameStreamEnd);
            }
        }

        // ── SETTINGS 帧 ───────────────────────────────────────────────────────

        private void ProcessSettingsFrame(Http2DirectionState s, Http2FrameFlags flags, ReadOnlySequence<byte> payload)
        {
            // ACK 帧（flag 0x01 在 SETTINGS 上即 ACK）直接忽略
            if ((flags & Http2FrameFlags.EndStream) != 0) return;

            const ushort SettingsHeaderTableSize = 0x01;

            var reader = new SequenceReader<byte>(payload);
            while (reader.Remaining >= 6)
            {
                if (!reader.TryReadBigEndian(out short settingIdSigned)) break;
                if (!reader.TryReadBigEndian(out int valueSigned))       break;
                ushort settingId = unchecked((ushort)settingIdSigned);
                uint   value     = unchecked((uint)valueSigned);

                if (settingId == SettingsHeaderTableSize)
                    s.Hpack.UpdateMaxTableSize((int)value);
            }
        }

        // ── 消息输出 ──────────────────────────────────────────────────────────

        private void TryEmitMessage(Http2Stream stream)
        {
            if (stream.Emitted) return;
            if (!stream.HeadersComplete || !stream.StreamEnded) return;

            // 提取伪头部 + 收集普通头部
            string? method     = null;
            string? path       = null;
            int?    statusCode = null;
            string? contentEncoding = null;
            var     normalHeaders   = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);

            foreach (var (name, value) in stream.Headers)
            {
                switch (name)
                {
                    case ":method": method = value;                                                              break;
                    case ":path":   path   = value;                                                              break;
                    case ":scheme": /* 忽略 */                                                                   break;
                    case ":status": int.TryParse(value, out int code); statusCode = code == 0 ? null : code;      break;
                    default:
                        normalHeaders[name] = value;
                        if (string.Equals(name, "content-encoding", StringComparison.OrdinalIgnoreCase))
                            contentEncoding = value;
                        break;
                }
            }

            bool isRequest = method != null;
            byte[]? body   = stream.GetBody();

            var msg = new HttpMessage
            {
                Type               = isRequest ? HttpMessageType.Request : HttpMessageType.Response,
                Direction          = stream.Direction,
                Version            = "HTTP/2",
                Method             = method,
                RequestUri         = path,
                StatusCode         = statusCode,
                StreamId           = (int)stream.StreamId,
                PromisedByStreamId = stream.PromisedByStreamId,
                Headers            = normalHeaders,
                Body               = body,
                ContentEncoding    = contentEncoding?.ToLowerInvariant(),
                ByteRanges         = [..stream.FrameRanges],
                Http2FrameKeys     = [..stream.FrameKeys],
            };

            ContentEncodingHelper.TryDecompress(msg);

            _completedMessages.Add(msg);
            stream.Emitted = true;
        }

        /// <summary>
        /// 处理 PUSH_PROMISE 承诺的"虚拟请求"——立即作为一条 Request 类型的 HttpMessage 发布。
        /// 字节区间设为发起承诺的 PUSH_PROMISE 帧本身的区间。
        /// </summary>
        private void EmitPromisedRequestMessage(
            Http2Stream promisedStream,
            IReadOnlyList<(string Name, string Value)> headers,
            ulong frameIndex,
            Direction direction,
            long frameStreamStart, long frameStreamEnd)
        {
            string? method = null;
            string? path   = null;
            var     normalHeaders = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);

            foreach (var (name, value) in headers)
            {
                switch (name)
                {
                    case ":method": method = value; break;
                    case ":path":   path   = value; break;
                    case ":scheme":                 break;
                    case ":authority": normalHeaders["Host"] = value; break;
                    default:        normalHeaders[name] = value; break;
                }
            }

            var pushPromiseKey = new Http2FrameKey(_currentFlowId, direction,
                                                   promisedStream.PromisedByStreamId ?? 0,
                                                   Http2FrameType.PushPromise, frameIndex);

            var msg = new HttpMessage
            {
                Type               = HttpMessageType.Request,
                Direction          = direction,
                Version            = "HTTP/2",
                Method             = method,
                RequestUri         = path,
                StreamId           = (int)promisedStream.StreamId,
                PromisedByStreamId = promisedStream.PromisedByStreamId,
                Headers            = normalHeaders,
                ByteRanges         = [(frameStreamStart, frameStreamEnd)],
                Http2FrameKeys     = [pushPromiseKey],
            };

            _completedMessages.Add(msg);
        }

        // ── 工具方法 ──────────────────────────────────────────────────────────

        private void RegisterFrame(Http2Stream stream,
                                   ulong frameIndex,
                                   Http2FrameType frameType,
                                   Direction direction,
                                   long frameStreamStart,
                                   long frameStreamEnd)
        {
            stream.FrameRanges.Add((frameStreamStart, frameStreamEnd));
            stream.FrameKeys.Add(new Http2FrameKey(_currentFlowId, direction,
                                                  stream.StreamId, frameType, frameIndex));
        }

        /// <summary>
        /// 把一个 <see cref="ReadOnlySequence{T}"/> 切片追加到 stream 的 header buffer，
        /// 单段（IsSingleSegment）时零拷贝走 Span，多段时段对段 CopyTo。
        /// </summary>
        private static void AppendSequenceToHeaderFragment(Http2Stream stream, ReadOnlySequence<byte> seq)
        {
            if (seq.IsSingleSegment)
            {
                stream.AppendHeaderFragment(seq.FirstSpan);
            }
            else
            {
                int len    = checked((int)seq.Length);
                byte[] tmp = new byte[len];
                seq.CopyTo(tmp);
                stream.AppendHeaderFragment(tmp);
            }
        }

        private static void AppendSequenceToData(Http2Stream stream, ReadOnlySequence<byte> seq)
        {
            if (seq.IsSingleSegment)
            {
                stream.AppendData(seq.FirstSpan);
            }
            else
            {
                int len    = checked((int)seq.Length);
                byte[] tmp = new byte[len];
                seq.CopyTo(tmp);
                stream.AppendData(tmp);
            }
        }
    }
}
