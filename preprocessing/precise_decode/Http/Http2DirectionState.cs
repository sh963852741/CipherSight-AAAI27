using PreciseDecode.HTTP.Hpack;

namespace PreciseDecode.HTTP
{
    /// <summary>
    /// HTTP/2 单方向解析状态聚合。
    /// 把原本散落在 <see cref="HTTP2Parser"/> 上的两套对称字段
    /// （client/server 各 4 组：reassembler / HPACK / streams / 偏移&amp;帧计数 / CONTINUATION 等待）
    /// 集中到一个对象，减少 dispatch helper 重复。
    /// </summary>
    internal sealed class Http2DirectionState
    {
        /// <summary>跨 frame 的 TLS 明文段重组器。</summary>
        public HTTP2Reassembler Reassembler { get; } = new();

        /// <summary>HPACK 解码器（有状态，每方向独立）。</summary>
        public IHpackDecoder Hpack { get; } = new HpackDecoder();

        /// <summary>streamId → stream 状态。</summary>
        public Dictionary<uint, Http2Stream> Streams { get; } = [];

        /// <summary>该方向已消费的解密流字节偏移。</summary>
        public long ConsumedOffset;

        /// <summary>该方向单调递增的 frame 计数（从 1 开始）。</summary>
        public ulong FrameIndex;

        /// <summary>
        /// RFC 7540 §6.10 严格 CONTINUATION 交错校验：
        /// 一旦本方向收到未带 END_HEADERS 的 HEADERS/PUSH_PROMISE，
        /// 下一帧必须是同 stream 的 CONTINUATION，否则视为协议错误。
        /// </summary>
        public uint? AwaitContinuationStream;
    }
}
