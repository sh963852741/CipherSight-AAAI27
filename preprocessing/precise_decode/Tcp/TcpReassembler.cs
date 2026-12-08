using PreciseDecode.Core;
using System.Buffers;

namespace PreciseDecode.TCP
{
    /// <summary>
    /// 单方向 TCP 重组引擎。
    /// 处理乱序、重复、重叠和缺失（gap）的 TCP 段，按序列号顺序输出连续字节流。
    /// </summary>
    internal sealed class TCPReassembler
    {
        /// <summary>待重组段的有序缓冲区（按 SequenceNumber 升序）。</summary>
        private readonly SortedList<uint, TCPSegment> _pendingSegments = [];

        /// <summary>已按序重组、尚未被上层消费的段（FIFO，无间隙）。</summary>
        private readonly Queue<TCPSegment> _reassembledSegments = [];

        /// <summary>下一个期望的序列号。</summary>
        public uint NextExpectedSeq { get; private set; }

        /// <summary>初始序列号（ISN，SYN 的 seq）。</summary>
        public uint InitialSeq { get; private set; }

        /// <summary>是否已设置 ISN。</summary>
        public bool IsInitialized { get; private set; }

        /// <summary>上层已消费的连续字节流中的偏移量。</summary>
        public long ConsumedOffset { get; private set; }

        /// <summary>当前已重组但尚未消费的数据起始偏移量。</summary>
        private int _offsetInFirstSegment;

        /// <summary>
        /// 初始化重组器，设置 ISN（通常在 SYN 时调用）。
        /// </summary>
        public void Initialize(uint initialSeq)
        {
            InitialSeq = initialSeq;
            NextExpectedSeq = initialSeq + 1; // SYN 消耗一个序列号
            IsInitialized = true;
        }

        /// <summary>
        /// 向重组器提交一个 TCP 段。
        /// 处理乱序、重复和重叠。
        /// </summary>
        /// <returns>如果提交后产生了新的连续数据返回 true。</returns>
        public bool Submit(TCPSegment segment)
        {
            if (segment.Payload.Length == 0)
                return false;

            // ── 重复检测 ──
            // 如果该段完全在已期望序列号之前，说明是旧数据（重传/重复）
            if (IsSequenceBefore(segment.EndSequenceNumber, NextExpectedSeq) ||
                segment.EndSequenceNumber == NextExpectedSeq)
            {
                return false;
            }

            // 部分前重叠裁剪
            if (IsSequenceBefore(segment.SequenceNumber, NextExpectedSeq))
            {
                int overlap = (int)(NextExpectedSeq - segment.SequenceNumber);
                segment = new TCPSegment(
                    NextExpectedSeq,
                    segment.FrameNumber,
                    segment.Payload[overlap..]);
            }

            // 快路径：顺序到达的段直接进入已重组队列，避免一次 pending 插入 + 头删。
            if (segment.SequenceNumber == NextExpectedSeq)
            {
                EnqueueReassembled(segment);
                FlushContiguous();
                return true;
            }

            return SubmitInternal(segment);
        }

        private bool SubmitInternal(TCPSegment segment)
        {
            uint seq = segment.SequenceNumber;

            // 去重：已存在相同 seq 的段
            if (_pendingSegments.TryGetValue(seq, out TCPSegment? existing))
            {
                // 保留较长的那个
                if (segment.Payload.Length <= existing.Payload.Length)
                    return false;
            }

            _pendingSegments[seq] = segment;

            // ── 尝试将连续段从 pending 移到 reassembled ──
            return FlushContiguous();
        }

        /// <summary>
        /// 将从 NextExpectedSeq 开始的连续段移入 _reassembledSegments。
        /// </summary>
        private bool FlushContiguous()
        {
            bool flushed = false;

            while (_pendingSegments.Count > 0)
            {
                var firstKey = _pendingSegments.Keys[0];

                // 如果第一个 pending 段的 seq 就是我们期望的
                if (firstKey == NextExpectedSeq)
                {
                    var seg = _pendingSegments.Values[0];
                    _pendingSegments.RemoveAt(0);
                    EnqueueReassembled(seg);
                    flushed = true;
                }
                // 如果 pending 段 seq < expected（部分重叠情况）
                else if (IsSequenceBefore(firstKey, NextExpectedSeq))
                {
                    var seg = _pendingSegments.Values[0];
                    _pendingSegments.RemoveAt(0);

                    if (!IsSequenceBefore(seg.EndSequenceNumber, NextExpectedSeq) &&
                        seg.EndSequenceNumber != NextExpectedSeq)
                    {
                        // 裁剪前部分
                        int overlap = (int)(NextExpectedSeq - seg.SequenceNumber);
                        var trimmed = new TCPSegment(
                            NextExpectedSeq,
                            seg.FrameNumber,
                            seg.Payload[overlap..]);
                        EnqueueReassembled(trimmed);
                        flushed = true;
                    }
                    // else: 完全在 expected 之前，丢弃
                }
                else
                {
                    // 有间隙（gap），等待后续段
                    break;
                }
            }

            return flushed;
        }

        private void EnqueueReassembled(TCPSegment segment)
        {
            _reassembledSegments.Enqueue(segment);
            NextExpectedSeq = segment.EndSequenceNumber;
        }

        /// <summary>
        /// 获取当前已重组的可读数据（作为 ReadOnlySequence，零拷贝）。
        /// 注意：此数据在调用 <see cref="Advance"/> 后可能失效。
        /// </summary>
        public ReadOnlySequence<byte> GetReadableData()
        {
            if (_reassembledSegments.Count == 0)
                return ReadOnlySequence<byte>.Empty;

            // 构建链式 ReadOnlySequence
            using var enumerator = _reassembledSegments.GetEnumerator();
            enumerator.MoveNext();

            var first = new ByteSegment(GetSegmentMemory(enumerator.Current, isFirst: true));
            ByteSegment current = first;
            while (enumerator.MoveNext())
            {
                current = current.Append(enumerator.Current.Payload);
            }

            return new ReadOnlySequence<byte>(first, 0, current, current.Memory.Length);
        }

        /// <summary>
        /// 获取重组段的有效内存。
        /// 对于第一个段，需要考虑 _offsetInFirstSegment。
        /// </summary>
        private ReadOnlyMemory<byte> GetSegmentMemory(TCPSegment segment, bool isFirst)
        {
            if (isFirst && _offsetInFirstSegment > 0)
                return segment.Payload[_offsetInFirstSegment..];
            return segment.Payload;
        }

        /// <summary>
        /// 通知重组器上层已消费了 consumedBytes 个字节。
        /// 清理已消费的段。
        /// </summary>
        public void Advance(int consumedBytes)
        {
            ConsumedOffset += consumedBytes;
            int remaining = consumedBytes;

            while (remaining > 0 && _reassembledSegments.Count > 0)
            {
                var first = _reassembledSegments.Peek();
                int available = first.Payload.Length - _offsetInFirstSegment;

                if (remaining >= available)
                {
                    remaining -= available;
                    _reassembledSegments.Dequeue();
                    _offsetInFirstSegment = 0;
                }
                else
                {
                    _offsetInFirstSegment += remaining;
                    remaining = 0;
                }
            }
        }

        /// <summary>
        /// 获取当前 pending 中存在的间隙信息（用于诊断）。
        /// </summary>
        public IReadOnlyList<(uint GapStart, uint GapEnd)> GetGaps()
        {
            var gaps = new List<(uint, uint)>();
            uint expected = NextExpectedSeq;

            foreach (var kvp in _pendingSegments)
            {
                if (kvp.Key != expected)
                {
                    gaps.Add((expected, kvp.Key));
                }
                expected = kvp.Value.EndSequenceNumber;
            }

            return gaps;
        }

        /// <summary>
        /// 获取当前已重组段集合（按流内顺序，用于映射溯源）。
        /// </summary>
        public IReadOnlyCollection<TCPSegment> ReassembledSegments => _reassembledSegments;

        /// <summary>
        /// 检查是否有待处理的乱序段。
        /// </summary>
        public bool HasPendingSegments => _pendingSegments.Count > 0;

        /// <summary>
        /// 已重组的可读字节数。
        /// </summary>
        public long ReadableBytes
        {
            get
            {
                long total = 0;
                bool isFirst = true;
                foreach (var segment in _reassembledSegments)
                {
                    total += isFirst
                        ? segment.Payload.Length - _offsetInFirstSegment
                        : segment.Payload.Length;
                    isFirst = false;
                }
                return total;
            }
        }

        /// <summary>
        /// TCP 序列号环绕感知比较：a 是否在 b 之前。
        /// 使用有符号差值判断，适应 32 位回绕。
        /// </summary>
        private static bool IsSequenceBefore(uint a, uint b)
        {
            return (int)(a - b) < 0;
        }
    }
}
