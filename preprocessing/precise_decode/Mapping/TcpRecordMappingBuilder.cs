using PreciseDecode.Core;
using PreciseDecode.TCP;

namespace PreciseDecode.Mapping
{
    /// <summary>
    /// 把「TCP 重组流」的字节区间翻译成「TLS Record → 一组 TCP 段」的映射条目。
    /// 纯函数式静态工具，无状态；由 <c>TrafficAnalyzer</c> 在每批 record 解析完成后调用。
    /// </summary>
    internal static class TcpRecordMappingBuilder
    {
        /// <summary>
        /// 为本批次解析出的每条加密 Record 建立「TCP 段集合 → Record」的映射条目，
        /// 并追加到 <paramref name="mapper"/>。
        /// </summary>
        public static void AppendFor(
            TCPFlow flow,
            Direction direction,
            TCPReassembler reassembler,
            IReadOnlyList<EncryptedRecordInfo> records,
            BytewiseReassembleMapper mapper)
        {
            if (records.Count == 0) return;

            long baseOffset = reassembler.ConsumedOffset;

            foreach (var record in records)
            {
                long recordStart = baseOffset + record.Offset;
                long recordEnd   = recordStart + record.TotalLength;
                var segments = BuildTcpSegments(reassembler, recordStart, recordEnd);

                var key = new TlsRecordKey(flow.FlowIndex, direction, record.RecordId);
                mapper.AddEncryptedRecordMapping(key, new ReassembleResult
                {
                    FlowIndex = (ushort)flow.FlowIndex,
                    Direction = direction,
                    Segments  = segments,
                }, record);
            }
        }

        /// <summary>
        /// 在 <paramref name="reassembler"/> 的当前重组窗口中，找出覆盖
        /// [<paramref name="recordStart"/>, <paramref name="recordEnd"/>) 字节范围的所有 TCP 段，
        /// 并返回精确到字节偏移的 <see cref="ReassembleSegment"/> 列表。
        /// </summary>
        private static List<ReassembleSegment> BuildTcpSegments(
            TCPReassembler reassembler,
            long recordStart,
            long recordEnd)
        {
            var segments      = new List<ReassembleSegment>();
            var perFrameIndex = new Dictionary<int, byte>();

            foreach (var seg in reassembler.ReassembledSegments)
            {
                long segStart = ComputeSegmentStreamOffset(reassembler, seg);
                long segEnd   = segStart + seg.Payload.Length;

                long overlapStart = Math.Max(recordStart, segStart);
                long overlapEnd   = Math.Min(recordEnd,   segEnd);
                if (overlapStart >= overlapEnd) continue;

                uint startOffset = (uint)(overlapStart - segStart);
                uint endOffset   = (uint)(overlapEnd   - segStart);

                byte internalIndex = NextInternalIndex(perFrameIndex, seg.FrameNumber);

                segments.Add(new ReassembleSegment
                {
                    SourceId      = (uint)seg.FrameNumber,
                    InternalIndex = internalIndex,
                    Start         = startOffset,
                    End           = endOffset,
                    OriginLength  = (uint)seg.Payload.Length,
                });
            }

            return segments;
        }

        /// <summary>
        /// 计算一个 TCP 段在整个 TCP 流（从 ISN+1 开始）中的绝对字节偏移，正确处理 32 位序列号回绕。
        /// </summary>
        private static long ComputeSegmentStreamOffset(TCPReassembler reassembler, TCPSegment segment)
        {
            uint baseSeq   = reassembler.InitialSeq + 1;
            uint seqOffset = segment.SequenceNumber - baseSeq; // mod 2^32 自动处理

            long consumed  = reassembler.ConsumedOffset;
            long wrapCount = consumed >> 32;

            long candidate = (wrapCount << 32) | seqOffset;

            if (candidate < consumed - (1L << 31))
                candidate += 1L << 32;

            return candidate;
        }

        private static byte NextInternalIndex(Dictionary<int, byte> perFrameIndex, int frameNumber)
        {
            if (!perFrameIndex.TryGetValue(frameNumber, out byte index))
                index = 0;
            index++;
            perFrameIndex[frameNumber] = index;
            return index;
        }
    }
}
