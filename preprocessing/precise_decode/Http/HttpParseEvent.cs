using PreciseDecode.Core;

namespace PreciseDecode.HTTP
{
    /// <summary>
    /// HTTP 解析事件，记录一个 HTTP 实体（H2 帧 / H1 消息）在解密流中的字节范围。
    /// <para>
    /// 对 HTTP/1.x：每条完整消息（请求或响应）发出一条事件，
    /// <see cref="StreamStart"/>/<see cref="StreamEnd"/> 覆盖整条消息（头部 + body）。
    /// </para>
    /// <para>
    /// 对 HTTP/2：每个已完整解析的帧发出一条事件，
    /// <see cref="StreamId"/>/<see cref="FrameType"/>/<see cref="FrameIndex"/> 在帧粒度上被填充，
    /// <see cref="PayloadStart"/>/<see cref="PayloadEnd"/> 给出剥掉 9 字节帧头后的
    /// 帧 payload 起止偏移（仍以解密流为基准）。
    /// </para>
    /// </summary>
    internal record HttpParseEvent
    {
        /// <summary>数据方向。</summary>
        public Direction Direction { get; init; }

        /// <summary>该 HTTP 实体在解密流中的起始字节偏移（包含）。</summary>
        public long StreamStart { get; init; }

        /// <summary>该 HTTP 实体在解密流中的结束字节偏移（不包含）。</summary>
        public long StreamEnd { get; init; }

        /// <summary>
        /// HTTP/2 流 ID。仅 HTTP/2 帧事件填充；
        /// HTTP/1.x 消息事件留空（<see langword="null"/>）。
        /// </summary>
        public uint? StreamId { get; init; }

        /// <summary>
        /// HTTP/2 帧类型。仅 HTTP/2 帧事件填充；
        /// HTTP/1.x 消息事件留空（<see langword="null"/>）。
        /// </summary>
        public Http2FrameType? FrameType { get; init; }

        /// <summary>
        /// HTTP/2 帧序号（按 direction 单调递增，从 1 开始）。
        /// 仅 HTTP/2 帧事件填充；HTTP/1.x 消息事件留空。
        /// </summary>
        public ulong? FrameIndex { get; init; }

        /// <summary>
        /// 帧 payload 起始偏移（剥掉 9 字节 HTTP/2 帧头之后）。
        /// HTTP/1.x 事件等同于 <see cref="StreamStart"/>。
        /// </summary>
        public long PayloadStart { get; init; }

        /// <summary>
        /// 帧 payload 结束偏移。HTTP/1.x 事件等同于 <see cref="StreamEnd"/>。
        /// </summary>
        public long PayloadEnd { get; init; }
    }
}
