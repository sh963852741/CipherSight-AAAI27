namespace PreciseDecode.TCP
{
    /// <summary>
    /// 表示一个 TCP 数据段，携带序列号和帧号信息。
    /// </summary>
    internal sealed class TCPSegment(uint sequenceNumber, int frameNumber, ReadOnlyMemory<byte> payload)
    {
        /// <summary>该段第一个字节的 TCP 序列号。</summary>
        public uint SequenceNumber { get; } = sequenceNumber;

        /// <summary>该段在 pcap 中的帧编号（用于溯源映射）。</summary>
        public int FrameNumber { get; } = frameNumber;

        /// <summary>负载数据。</summary>
        public ReadOnlyMemory<byte> Payload { get; } = payload;

        /// <summary>该段最后一个字节 +1 的序列号。</summary>
        public uint EndSequenceNumber => SequenceNumber + (uint)Payload.Length;
    }
}
