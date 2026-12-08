using PacketDotNet;
using PreciseDecode.Logging;
using Serilog;
using System.Diagnostics.CodeAnalysis;
using System.Net;
using SerilogLog = Serilog.Log;

namespace PreciseDecode.Transport
{
    /// <summary>
    /// IP 分片处理器。在 <see cref="TCP.TCPFlowTracker"/> 之前接管 IP 层分片：
    /// <list type="bullet">
    ///   <item><b>IPv4</b>：按 (srcIP, dstIP, protocol, IPv4Id) 维护分组缓存，完整后重拼为新的 <see cref="Packet"/> 返回。</item>
    ///   <item><b>IPv6</b>：仅检测 Fragment Extension Header，检到后输出 Error 日志，原包原样放行、不重组。</item>
    /// </list>
    /// <para>IPv4 重组算法：</para>
    /// <list type="number">
    ///   <item>每个 fragment 提供 (offset*8, payload)；MF=0 提供 totalLength 终点。</item>
    ///   <item>检查所有片段是否覆盖 [0, totalLength)，若覆盖则重新拼装一份完整字节流并返回新的 <see cref="Packet"/>。</item>
    ///   <item>超时（默认 30 s 的“逻辑时间”——以 datagram 计数代替时钟）的不完整 datagram 丢弃并记录 Warning。</item>
    /// </list>
    /// <para>IPv6 检测逻辑参见 <see cref="LogIpv6FragmentIfPresent"/>。</para>
    /// </summary>
    internal sealed class IPDefragmenter(int maxBufferedDatagrams = 1024, int gcInterval = 4096)
    {
        private static readonly ILogger Log =
            SerilogLog.ForContext("SourceContext", LogCategories.Defrag);

        /// <summary>
        /// 当前正在等待补齐的 IPv4 分片缓冲区，键为<see cref="FragmentKey"/>
        /// (srcIP, dstIP, protocol, IPv4Id)。
        /// </summary>
        private readonly Dictionary<FragmentKey, FragmentBuffer> _buffers = new();

        /// <summary>允许同时缓存的不完整 datagram 最大数量。</summary>
        private readonly int _maxBufferedDatagrams = maxBufferedDatagrams;

        /// <summary>每处理多少个 packet 触发一次过期分片垃圾回收。</summary>
        private readonly int _gcInterval = gcInterval;

        /// <summary>
        /// 逻辑处理序号。每处理一个 packet 自增一次，用于近似表示时间流逝，
        /// 并支撑超时清理与最旧分片淘汰策略。
        /// </summary>
        private int _processedCount = 0;

        /// <summary>累计完成重组次数（统计用）。</summary>
        public long ReassembledCount { get; private set; }

        /// <summary>累计因超时/缓冲超限丢弃的不完整 datagram 数（统计用）。</summary>
        public long DroppedCount { get; private set; }

        /// <summary>累计检测到的 IPv6 Fragment Header 数（统计用）。</summary>
        public long Ipv6FragmentDetectedCount { get; private set; }

        /// <summary>
        /// 处理一个解析后的 packet。返回：
        /// <list type="bullet">
        ///   <item>原 <paramref name="packet"/>：非 IPv4 非分片（含需要原样放行的 IPv6，无论是否含分片扩展头）。</item>
        ///   <item>新 <see cref="Packet"/>：IPv4 刚完成重组。</item>
        ///   <item>null：IPv4 仍是中间片段，等待后续。</item>
        /// </list>
        /// IPv6 分片检测在返回前完成；若检测到会记录 Error 日志并增加 <see cref="Ipv6FragmentDetectedCount"/>。
        /// </summary>
        public Packet? Process(Packet packet, PacketDotNet.LinkLayers linkLayerType)
        {
            _processedCount++;
            if (_processedCount % _gcInterval == 0) 
            {
                // 周期性触发垃圾回收，清理过期分片。注意这不是基于真实时间的，而是基于处理过的 datagram 数量的近似。
                CollectGarbage();
            }

            if (TryGetTopLevelIpv6Packet(packet, out var ipv6))
            {
                LogIpv6FragmentIfPresent(ipv6);
                return packet; // IPv6 只检测分片，不在此处重组
            }

            var ipv4 = packet.Extract<IPv4Packet>();
            if (ipv4 == null) return packet; // 非 IPv4，原样穿透

            // 不是分片：MF=0 && FragmentOffset=0
            bool moreFragments = (ipv4.FragmentFlags & 0x1) != 0;
            int fragOffsetBytes = ipv4.FragmentOffset * 8;
            if (!moreFragments && fragOffsetBytes == 0) 
            {
                return packet; // 非分片包，直接返回
            }

            FragmentKey key = new (ipv4.SourceAddress, ipv4.DestinationAddress, (byte)ipv4.Protocol, ipv4.Id);
            if (!_buffers.TryGetValue(key, out var buf))
            {
                if (_buffers.Count >= _maxBufferedDatagrams)
                {
                    Log.Warning("Defrag buffer full ({Count}); dropping oldest datagram for {Key}.", _buffers.Count, key);
                    EvictOldest();
                }
                buf = new FragmentBuffer(key, _processedCount);
                _buffers[key] = buf;
            }
            buf.LastSeenSeq = _processedCount;

            byte[] payload = ipv4.PayloadData ?? [];
            buf.Fragments.Add(new FragmentPiece(fragOffsetBytes, payload));
            // TotalLength 由外层 Process 在收到 MF=0 的最后一个分片时确定并写入。
            if (!moreFragments) buf.TotalLength = fragOffsetBytes + payload.Length;

            if (buf.TotalLength < 0) return null;
            if (!buf.IsComplete()) return null;

            // 重组完成：在第一个分片的原帧基础上重写 IPv4 头并替换 payload。
            byte[]? reassembled = buf.TryReassemble();
            _buffers.Remove(key);
            if (reassembled == null)
            {
                DroppedCount++;
                Log.Warning("Defrag: reassembly failed for {Key} (gaps/overlaps).", key);
                return null;
            }

            ReassembledCount++;
            Log.Information("Defrag: reassembled datagram for {Key}, len={Len}", key, reassembled.Length);

            return BuildPacketFromIPv4Payload(packet, ipv4, reassembled, linkLayerType);
        }

        private static bool TryGetTopLevelIpv6Packet(Packet packet, [NotNullWhen(true)] out IPv6Packet? ipv6)
        {
            ipv6 = packet as IPv6Packet;
            if (ipv6 != null) return true;

            ipv6 = packet.PayloadPacket as IPv6Packet;
            return ipv6 != null;
        }

        private void LogIpv6FragmentIfPresent(IPv6Packet ipv6)
        {
            bool hasFragmentHeader = ipv6.NextHeader == PacketDotNet.ProtocolType.IPv6FragmentHeader;
            IPv6FragmentationExtensionHeader? fragmentHeader = null;
            foreach (var extensionHeader in ipv6.ExtensionHeaders)
            {
                if (extensionHeader is IPv6FragmentationExtensionHeader parsedFragmentHeader)
                {
                    fragmentHeader = parsedFragmentHeader;
                    hasFragmentHeader = true;
                    break;
                }

                if (extensionHeader.Header == PacketDotNet.ProtocolType.IPv6FragmentHeader)
                {
                    hasFragmentHeader = true;
                    break;
                }
            }

            if (!hasFragmentHeader) return;

            Ipv6FragmentDetectedCount++;
            Log.Error(
                "Defrag: IPv6 fragmented datagram detected for {Src}->{Dst}; IPv6 fragment reassembly is not supported. offset={Offset}, more={More}.",
                ipv6.SourceAddress,
                ipv6.DestinationAddress,
                fragmentHeader?.FragmentOffset,
                fragmentHeader?.More);
        }

        private void EvictOldest()
        {
            var oldest = _buffers.Aggregate((a, b) => a.Value.FirstSeenSeq <= b.Value.FirstSeenSeq ? a : b);
            DroppedCount++;
            _buffers.Remove(oldest.Key);
        }

        private void CollectGarbage()
        {
            // 简单 GC：把 1024 个 datagram 之前还未完整的清理掉
            var threshold = _processedCount - 1024;
            var dead = _buffers.Where(kv => kv.Value.LastSeenSeq < threshold).Select(kv => kv.Key).ToList();
            foreach (var k in dead)
            {
                _buffers.Remove(k);
                DroppedCount++;
                Log.Warning("Defrag: timed out incomplete datagram {Key}.", k);
            }
        }

        /// <summary>
        /// 用重组后的 IPv4 payload 字节构造一个新的 <see cref="Packet"/>。
        /// 复用第一个分片的 Ethernet/IPv4 头，但修改 IPv4 totalLength / flags / offset / checksum / payload。
        /// </summary>
        private static Packet? BuildPacketFromIPv4Payload(Packet original, IPv4Packet firstIp, byte[] payload, PacketDotNet.LinkLayers linkLayerType)
        {
            // 取 Ethernet 帧字节，定位 IPv4 头偏移
            var eth = original.Extract<EthernetPacket>();
            if (eth == null) return null;

            byte[] ethBytes = eth.Bytes;
            int ipOffset = ethBytes.Length - firstIp.Bytes.Length;
            if (ipOffset < 0) return null;

            int ipHeaderLen = firstIp.HeaderLength * 4;
            int newTotalLen = ipHeaderLen + payload.Length;
            if (newTotalLen > 0xFFFF) return null;

            byte[] newFrame = new byte[ipOffset + ipHeaderLen + payload.Length];
            Buffer.BlockCopy(ethBytes, 0, newFrame, 0, ipOffset + ipHeaderLen);
            Buffer.BlockCopy(payload, 0, newFrame, ipOffset + ipHeaderLen, payload.Length);

            // 修改 totalLength (offset 2..3)
            newFrame[ipOffset + 2] = (byte)(newTotalLen >> 8);
            newFrame[ipOffset + 3] = (byte)(newTotalLen & 0xFF);
            // 清 flags + fragment offset (offset 6..7) — 保留 DF 位可能更稳，这里全清
            newFrame[ipOffset + 6] = 0;
            newFrame[ipOffset + 7] = 0;
            // 清 checksum (offset 10..11) — 让 PacketDotNet 解析时不强校验
            newFrame[ipOffset + 10] = 0;
            newFrame[ipOffset + 11] = 0;

            // 重算 IP checksum
            ushort checksum = ComputeIPv4Checksum(newFrame, ipOffset, ipHeaderLen);
            newFrame[ipOffset + 10] = (byte)(checksum >> 8);
            newFrame[ipOffset + 11] = (byte)(checksum & 0xFF);

            return Packet.ParsePacket(linkLayerType, newFrame);
        }

        private static ushort ComputeIPv4Checksum(byte[] frame, int offset, int headerLen)
        {
            uint sum = 0;
            for (int i = 0; i < headerLen; i += 2)
            {
                ushort word = (ushort)((frame[offset + i] << 8) | frame[offset + i + 1]);
                sum += word;
            }
            while ((sum >> 16) != 0) sum = (sum & 0xFFFF) + (sum >> 16);
            return (ushort)~sum;
        }

        private readonly record struct FragmentKey(IPAddress Src, IPAddress Dst, byte Protocol, ushort IpId);

        private sealed class FragmentBuffer(FragmentKey key, int firstSeenSeq)
        {
            /// <summary>该缓冲区对应的分片分组键。</summary>
            public FragmentKey Key { get; } = key;

            /// <summary>该 datagram 首次进入缓冲区时的逻辑序号，用于淘汰最旧项。</summary>
            public int FirstSeenSeq { get; } = firstSeenSeq;

            /// <summary>最近一次收到该 datagram 分片时的逻辑序号，用于超时回收。</summary>
            public int LastSeenSeq { get; set; } = firstSeenSeq;

            /// <summary>当前已收到的所有分片片段，按需在重组时再排序。</summary>
            public List<FragmentPiece> Fragments { get; } = new();

            /// <summary>
            /// 完整重组后的总 payload 长度。仅当外层 <see cref="IPDefragmenter.Process(Packet, PacketDotNet.LinkLayers)"/>
            /// 收到 MF=0 的最后一个分片后才会写入；未知时保持为 -1。
            /// </summary>
            public int TotalLength { get; set; } = -1;

            /// <summary>
            /// 判断当前已收集的分片是否已经在逻辑上覆盖了 [0, <see cref="TotalLength"/>) 整个区间。
            /// 这里不做实际字节拼接，只按 offset 排序后检查是否存在空洞；
            /// 若存在重叠，按“覆盖范围连续”处理，不在此处判定冲突内容。
            /// </summary>
            public bool IsComplete()
            {
                if (TotalLength < 0) return false;
                int covered = 0;
                foreach (var piece in Fragments.OrderBy(p => p.Offset))
                {
                    if (piece.Offset > covered) return false;
                    int end = piece.Offset + piece.Payload.Length;
                    if (end > covered) covered = end;
                }
                return covered >= TotalLength;
            }

            /// <summary>
            /// 按 offset 顺序把各分片 payload 拷贝到一块连续缓冲区中，并逐字节标记覆盖情况。
            /// 若最终发现仍有任何位置未被覆盖，则返回 null；否则返回重组后的完整 payload。
            /// 该方法会截断超出 <see cref="TotalLength"/> 的尾部数据，但不会额外检测重叠片段的内容冲突。
            /// </summary>
            public byte[]? TryReassemble()
            {
                if (TotalLength <= 0) return null;
                byte[] buf = new byte[TotalLength];
                var bitmap = new bool[TotalLength];
                foreach (var piece in Fragments.OrderBy(p => p.Offset))
                {
                    int copyLen = Math.Min(piece.Payload.Length, TotalLength - piece.Offset);
                    if (copyLen <= 0) continue;
                    Buffer.BlockCopy(piece.Payload, 0, buf, piece.Offset, copyLen);
                    for (int i = 0; i < copyLen; i++) bitmap[piece.Offset + i] = true;
                }
                for (int i = 0; i < TotalLength; i++) if (!bitmap[i]) return null;
                return buf;
            }
        }

        private readonly record struct FragmentPiece(int Offset, byte[] Payload);
    }
}
