using PreciseDecode.Core;
using System.Buffers;

namespace PreciseDecode.HTTP
{
    /// <summary>
    /// 一个已解密的 TLS 明文段。
    /// <para>
    /// 直接持有 <see cref="ReadOnlyMemory{T}"/>（TLS 解密产出的 byte[] 的内存视图），
    /// 不再包装为 <see cref="ReadOnlySequenceSegment{T}"/>，减少一次间接分配。
    /// </para>
    /// </summary>
    internal readonly struct TLSPlaintextSegment
    {
        /// <summary>该明文段的字节数据（对应一次 TLS Record 解密结果）。</summary>
        public required ReadOnlyMemory<byte> Data { get; init; }
    }

    /// <summary>
    /// HTTP/2 明文流重组器。
    /// <para>
    /// 将多个 TLS 解密后的 <see cref="TLSPlaintextSegment"/> 拼接为连续的
    /// <see cref="ReadOnlySequence{T}"/> 供 <see cref="HTTP2FrameReader"/> 读取，
    /// 并通过 <see cref="Advance"/> 释放已消费的段。
    /// </para>
    /// <para>
    /// 与 <see cref="TCP.TCPReassembler"/> 类似，使用链式 <see cref="ByteSegment"/> 实现零拷贝。
    /// </para>
    /// </summary>
    internal sealed class HTTP2Reassembler
    {
        private readonly List<TLSPlaintextSegment> _segments = [];

        /// <summary>当前已重组但尚未消费的数据起始偏移量（在第一个 segment 中的偏移）。</summary>
        private int _offsetInFirstSegment;

        // ──────────────────────────────────────────────────────────────────────

        /// <summary>已重组的可读字节数。</summary>
        public long ReadableBytes
        {
            get
            {
                long total = 0;
                for (int i = 0; i < _segments.Count; i++)
                {
                    int length = _segments[i].Data.Length;
                    total += (i == 0) ? length - _offsetInFirstSegment : length;
                }
                return total;
            }
        }

        /// <summary>向重组器提交一个 TLS 明文段。</summary>
        public bool Submit(TLSPlaintextSegment segment)
        {
            if (segment.Data.Length == 0) return false;
            _segments.Add(segment);
            return true;
        }

        /// <summary>
        /// 获取当前已重组的可读数据（零拷贝 <see cref="ReadOnlySequence{T}"/>）。
        /// 注意：调用 <see cref="Advance"/> 后本序列可能失效。
        /// </summary>
        public ReadOnlySequence<byte> GetReadableData()
        {
            if (_segments.Count == 0)
                return ReadOnlySequence<byte>.Empty;

            var first   = new ByteSegment(GetSegmentMemory(0));
            var current = first;
            for (int i = 1; i < _segments.Count; i++)
                current = current.Append(GetSegmentMemory(i));

            return new ReadOnlySequence<byte>(first, 0, current, current.Memory.Length);
        }

        /// <summary>
        /// 通知重组器上层已消费了 <paramref name="consumedBytes"/> 个字节，清理已消费的段。
        /// </summary>
        public void Advance(int consumedBytes)
        {
            int remaining = consumedBytes;

            while (remaining > 0 && _segments.Count > 0)
            {
                int available = _segments[0].Data.Length - _offsetInFirstSegment;

                if (remaining >= available)
                {
                    remaining -= available;
                    _segments.RemoveAt(0);
                    _offsetInFirstSegment = 0;
                }
                else
                {
                    _offsetInFirstSegment += remaining;
                    remaining = 0;
                }
            }
        }

        /// <summary>清空缓冲区（例如解析器重置时调用）。</summary>
        public void Reset()
        {
            _segments.Clear();
            _offsetInFirstSegment = 0;
        }

        // ──────────────────────────────────────────────────────────────────────

        private ReadOnlyMemory<byte> GetSegmentMemory(int index)
        {
            var seg = _segments[index];
            return (index == 0 && _offsetInFirstSegment > 0)
                ? seg.Data[_offsetInFirstSegment..]
                : seg.Data;
        }
    }
}
