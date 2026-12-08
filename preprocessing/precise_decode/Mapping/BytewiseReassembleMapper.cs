using PreciseDecode.Core;
using PreciseDecode.HTTP;

namespace PreciseDecode.Mapping
{
    /// <summary>
    /// 单条重组段：描述某一协议实体的字节范围位于哪个下层帧/记录的哪个位置。
    /// <para>
    /// 字段宽度选型说明：
    /// </para>
    /// <list type="bullet">
    ///   <item><see cref="SourceId"/> 用 <see cref="ulong"/>，足以容纳 TCP 帧号 (uint32)、TLS Record ID (ulong)、HTTP/2 Frame Index (ulong) 任一语义。</item>
    ///   <item><see cref="Start"/>/<see cref="End"/>/<see cref="OriginLength"/> 用 <see cref="uint"/>，
    ///         覆盖 HTTP/2 最大帧长 2^24-1（16 MiB）与可能出现的 jumbo TCP/TLS 段；
    ///         旧版本 <c>ushort</c> 会在 HTTP/2 frame 上溢出。</item>
    /// </list>
    /// </summary>
    internal readonly record struct ReassembleSegment
    {
        /// <summary>
        /// 所属下层实体的标识。语义由所在映射表决定：
        /// <list type="bullet">
        ///   <item>在 <c>EncryptedRecordReassembly</c> 中：TCP 帧号（pcap frame number，仅低 32 位有效）。</item>
        ///   <item>在 <c>HttpReassembly</c> 中：TLS Record ID（per-session 单调递增）。</item>
        ///   <item>在 <c>Http2FrameRecordMapping</c> 中：TLS Record ID（同上）。</item>
        /// </list>
        /// 调用方可通过 <see cref="TcpFrameNumber"/> / <see cref="TlsRecordId"/> 等语义属性以避免歧义。
        /// </summary>
        public ulong SourceId { get; init; }

        /// <summary>同一 <see cref="SourceId"/> 内的子段序号（用于一个 TCP 帧含多条 TLS Record 之类情况，从 1 开始）。</summary>
        public byte InternalIndex { get; init; }

        /// <summary>在源数据（帧/记录）中的起始字节偏移（包含）。</summary>
        public uint Start { get; init; }

        /// <summary>在源数据（帧/记录）中的结束字节偏移（不包含）。</summary>
        public uint End { get; init; }

        /// <summary>源数据（帧/记录）的完整字节长度。</summary>
        public uint OriginLength { get; init; }

        /// <summary>本段在源中的字节数（= <see cref="End"/> - <see cref="Start"/>）。</summary>
        public uint Length => End - Start;

        // ── 语义辅助视图（按所在映射表语境读取） ──────────────────────────────

        /// <summary>仅在 TCP→TLS 表中有效：本段对应的 pcap 帧号。</summary>
        public uint TcpFrameNumber => (uint)SourceId;

        /// <summary>仅在 TLS→上层 表中有效：本段对应的 TLS Record ID。</summary>
        public ulong TlsRecordId => SourceId;
    }

    /// <summary>
    /// 一条完整的重组结果，描述一个协议实体（TLS Record / HTTP 消息 / H2 帧）
    /// 对应下层的哪些数据段。
    /// </summary>
    internal record ReassembleResult
    {
        /// <summary>所属 TCP 流的索引。</summary>
        public ushort? FlowIndex { get; init; }

        /// <summary>所属流的方向（用于将明文段精确关联到 TLS Record）。</summary>
        public Direction? Direction { get; init; }

        /// <summary>构成该协议实体的数据段列表（有序）。</summary>
        public List<ReassembleSegment> Segments { get; init; } = [];
    }

    // ── 结构化键 ─────────────────────────────────────────────────────────────

    /// <summary>
    /// HTTP 消息的全局唯一键。
    /// <para>
    ///   <see cref="StreamId"/>: HTTP/2 stream id；HTTP/1.x 用 0 占位。
    ///   <see cref="MessageIndex"/>: 在同 (FlowIndex, Direction, StreamId) 内单调递增，
    ///   主要用于 HTTP/1.1 同一流多次复用场景；HTTP/2 一个 stream 只能产生一条 message，
    ///   通常 MessageIndex 固定为 1。
    /// </para>
    /// </summary>
    internal readonly record struct HttpMessageKey(
        int FlowIndex,
        Direction Direction,
        uint StreamId,
        ulong MessageIndex)
    {
        public override string ToString() =>
            $"flow{FlowIndex}_{Direction}_stream{StreamId}_msg{MessageIndex}";
    }

    /// <summary>
    /// 单个 HTTP/2 帧的全局唯一键。
    /// <para>
    ///   <see cref="FrameIndex"/>: 在同 (FlowIndex, Direction) 内单调递增的帧序号，从 1 开始。
    /// </para>
    /// </summary>
    internal readonly record struct Http2FrameKey(
        int FlowIndex,
        Direction Direction,
        uint StreamId,
        Http2FrameType FrameType,
        ulong FrameIndex)
    {
        public override string ToString() =>
            $"flow{FlowIndex}_{Direction}_stream{StreamId}_{FrameType}_frame{FrameIndex}";
    }

    // ── 主映射器 ─────────────────────────────────────────────────────────────

    /// <summary>
    /// 字节级重组映射器。
    /// <para>
    /// 维护三张映射表，共同构成完整的溯源链路：
    /// </para>
    /// <list type="bullet">
    ///   <item>
    ///     <see cref="EncryptedRecordReassembly"/>：
    ///     <c>TLS Record (TlsRecordKey) → TCP 段集合</c>。
    ///   </item>
    ///   <item>
    ///     <see cref="Http2FrameRecordMapping"/>：
    ///     <c>HTTP/2 Frame (Http2FrameKey) → 明文 TLS Record 段集合</c>，frame 粒度。
    ///   </item>
    ///   <item>
    ///     <see cref="HttpReassembly"/>：
    ///     <c>HTTP 消息 (HttpMessageKey) → 明文 TLS Record 段集合</c>，message 粒度
    ///     （HTTP/2 时为 stream 内所有 frame 之并）。
    ///   </item>
    /// </list>
    /// <para>
    /// 设计：未来接入 SSH / DNSSEC / DTLS 等其他加密层时，
    /// <see cref="EncryptedRecordReassembly"/> 的键类型 <see cref="TlsRecordKey"/>
    /// 可以泛化或者并列新增 <c>SshPacketReassembly</c> 等表，
    /// 数据结构 <see cref="ReassembleSegment"/>/<see cref="ReassembleResult"/> 可完全复用。
    /// </para>
    /// </summary>
    internal sealed class BytewiseReassembleMapper
    {
        private readonly Dictionary<TlsRecordKey, ReassembleResult>   _encryptedRecordReassembly = new();
        private readonly Dictionary<TlsRecordKey, EncryptedRecordInfo> _encryptedRecordInfo      = new();
        private readonly Dictionary<HttpMessageKey, ReassembleResult> _httpReassembly           = new();
        private readonly Dictionary<Http2FrameKey, ReassembleResult>  _http2FrameRecordMapping  = new();

        // ── 只读视图 ──────────────────────────────────────────────────────────

        /// <summary>密文侧映射：TLS Record → TCP 段集合。</summary>
        public IReadOnlyDictionary<TlsRecordKey, ReassembleResult> EncryptedRecordReassembly
            => _encryptedRecordReassembly;

        /// <summary>TLS Record 解析/解密元数据，key 与 <see cref="EncryptedRecordReassembly"/> 一致。</summary>
        public IReadOnlyDictionary<TlsRecordKey, EncryptedRecordInfo> EncryptedRecordInfo
            => _encryptedRecordInfo;

        /// <summary>明文侧 message-粒度映射：HTTP 消息 → 明文 TLS Record 段集合。</summary>
        public IReadOnlyDictionary<HttpMessageKey, ReassembleResult> HttpReassembly
            => _httpReassembly;

        /// <summary>明文侧 frame-粒度映射：HTTP/2 Frame → 明文 TLS Record 段集合。</summary>
        public IReadOnlyDictionary<Http2FrameKey, ReassembleResult> Http2FrameRecordMapping
            => _http2FrameRecordMapping;

        // ── 写入方法 ──────────────────────────────────────────────────────────

        /// <summary>添加或更新密文侧映射。</summary>
        public void AddEncryptedRecordMapping(
            TlsRecordKey key,
            ReassembleResult result,
            EncryptedRecordInfo? info = null)
        {
            _encryptedRecordReassembly[key] = result;
            if (info != null)
                _encryptedRecordInfo[key] = info;
        }

        /// <summary>添加或更新 HTTP 消息粒度的明文映射。</summary>
        public void AddHttpMessageMapping(HttpMessageKey key, ReassembleResult result)
            => _httpReassembly[key] = result;

        /// <summary>添加或更新 HTTP/2 帧粒度的明文映射。</summary>
        public void AddHttp2FrameRecordMapping(Http2FrameKey key, ReassembleResult result)
            => _http2FrameRecordMapping[key] = result;
    }
}
