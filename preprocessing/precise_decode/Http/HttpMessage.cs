using PreciseDecode.Core;
using PreciseDecode.Mapping;

namespace PreciseDecode.HTTP
{
    /// <summary>
    /// HTTP 消息类型。
    /// </summary>
    internal enum HttpMessageType
    {
        Request,
        Response
    }

    /// <summary>
    /// 表示一个完整的 HTTP 消息（请求或响应）。
    /// </summary>
    internal sealed class HttpMessage
    {
        public HttpMessageType Type { get; init; }
        public Direction Direction { get; init; }

        /// <summary>HTTP 版本（如 "HTTP/1.1", "HTTP/2"）。</summary>
        public string Version { get; init; } = "";

        // ── 请求字段 ──
        public string? Method { get; init; }
        public string? RequestUri { get; init; }

        // ── 响应字段 ──
        public int? StatusCode { get; init; }
        public string? ReasonPhrase { get; init; }

        /// <summary>HTTP 头部。</summary>
        public Dictionary<string, string> Headers { get; init; } = new(StringComparer.OrdinalIgnoreCase);

        /// <summary>
        /// 消息体——保留 <b>原始字节</b>（若设置了 Content-Encoding，则为压缩字节）。
        /// 解压后的字节请读 <see cref="DecompressedBody"/>。
        /// </summary>
        public byte[]? Body { get; set; }

        /// <summary>
        /// Content-Encoding 解压后的字节（若 Content-Encoding 缺失或为 identity，则与 <see cref="Body"/> 相同；
        /// 解压失败时为 <see langword="null"/>）。
        /// </summary>
        public byte[]? DecompressedBody { get; set; }

        /// <summary>
        /// 原始 Content-Encoding 头（小写，可能形如 "gzip"、"br"、"deflate"、"identity"）。
        /// 用于在 <see cref="DecompressedBody"/> 之外保留协商信息。
        /// </summary>
        public string? ContentEncoding { get; set; }

        /// <summary>
        /// HTTP/2 流 ID（仅 HTTP/2 有效）。
        /// </summary>
        public int? StreamId { get; init; }

        /// <summary>
        /// PUSH_PROMISE 来源——若本消息由 server push 产生，记录承诺它的原始 stream id；
        /// 否则为 <see langword="null"/>。
        /// </summary>
        public uint? PromisedByStreamId { get; init; }

        /// <summary>在所属 flow 内按完成顺序分配的消息序号，从 1 开始。</summary>
        public ulong MessageOrder { get; set; }

        /// <summary>响应继承到的请求消息键；请求自身为空。</summary>
        public string? PairedRequestKey { get; set; }

        /// <summary>请求/响应配对后的资源稳定键，通常由 host + method + path 构成。</summary>
        public string? ResourceKey { get; set; }

        /// <summary>资源请求方法；响应会从对应请求继承。</summary>
        public string? ResourceMethod { get; set; }

        /// <summary>资源请求路径；响应会从对应请求继承。</summary>
        public string? ResourcePath { get; set; }

        /// <summary>资源主机名；响应会从对应请求继承。</summary>
        public string? ResourceHost { get; set; }

        // ── Provenance 字段（一次 ground truth 闭环的关键） ──────────────────

        /// <summary>
        /// 本消息在「解密流」中占据的字节区间。
        /// HTTP/1.x：仅一项；HTTP/2：含本 stream 全部 frame 区间（不连续可能）。
        /// 由解析器在 message 完成时填。
        /// </summary>
        public List<(long Start, long End)> ByteRanges { get; set; } = [];

        /// <summary>
        /// 本消息覆盖的明文 TLS Record ID 列表（去重 + 升序），
        /// 由 <see cref="PreciseDecode.Pipeline.TrafficAnalyzer"/> 在收消息时回填。
        /// </summary>
        public IReadOnlyList<ulong> RecordIds { get; set; } = Array.Empty<ulong>();

        /// <summary>
        /// 全局唯一的消息键。由 <see cref="PreciseDecode.Pipeline.TrafficAnalyzer"/> 在收消息时分配，
        /// 也是 <c>BytewiseReassembleMapper.HttpReassembly</c> 的键。
        /// </summary>
        public HttpMessageKey? MessageKey { get; set; }

        /// <summary>
        /// 构成本消息的 HTTP/2 帧键列表（按到达顺序）。HTTP/1.x 时为空。
        /// 可用 <c>BytewiseReassmbleMapper.Http2FrameRecordMapping</c> 反查每帧对应的 record 字节范围。
        /// </summary>
        public List<Http2FrameKey> Http2FrameKeys { get; set; } = [];

        public override string ToString()
        {
            if (Type == HttpMessageType.Request)
                return $"{Method} {RequestUri} {Version}";
            return $"{Version} {StatusCode} {ReasonPhrase}";
        }
    }
}
