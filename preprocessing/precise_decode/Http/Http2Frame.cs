using System.Buffers;

namespace PreciseDecode.HTTP
{
    /// <summary>
    /// HTTP/2 帧类型 (RFC 9113 Section 6)。
    /// </summary>
    internal enum Http2FrameType : byte
    {
        Data = 0x0,
        Headers = 0x1,
        Priority = 0x2,
        RstStream = 0x3,
        Settings = 0x4,
        PushPromise = 0x5,
        Ping = 0x6,
        GoAway = 0x7,
        WindowUpdate = 0x8,
        Continuation = 0x9,
    }

    /// <summary>
    /// HTTP/2 帧标志位。
    /// </summary>
    [Flags]
    internal enum Http2FrameFlags : byte
    {
        None = 0x0,
        EndStream = 0x1,
        EndHeaders = 0x4,
        Padded = 0x8,
        Priority = 0x20,
    }

    /// <summary>
    /// 解析后的 HTTP/2 帧。
    /// </summary>
    internal sealed class Http2Frame
    {
        /// <summary>帧长度（不含 9 字节头）。</summary>
        public required int Length { get; init; }

        public required Http2FrameType Type { get; init; }
        public required Http2FrameFlags Flags { get; init; }

        /// <summary>流 ID（最高位保留）。</summary>
        public required uint StreamId { get; init; }

        /// <summary>帧负载。</summary>
        public required ReadOnlySequence<byte> Payload { get; init; }

        public bool HasFlag(Http2FrameFlags flag) => (Flags & flag) != 0;
    }
}
