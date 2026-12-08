using PacketDotNet;
using PreciseDecode.Core;
using System.Net;

namespace PreciseDecode.TCP
{
    /// <summary>
    /// TCP 流追踪器。管理所有 TCP 连接，处理 SYN/FIN/RST 并将数据段路由到对应的重组器。
    /// </summary>
    internal sealed class TCPFlowTracker
    {
        private readonly Dictionary<TCPFlowKey, TCPFlow> _flows = [];
        private int _nextFlowIndex;

        /// <summary>
        /// 所有已跟踪的 TCP 流。
        /// </summary>
        public IReadOnlyDictionary<TCPFlowKey, TCPFlow> Flows => _flows;

        /// <summary>
        /// 处理一个 TCP 包。
        /// 返回该包所属的流、方向，以及是否产生了新的连续数据。
        /// </summary>
        public TCPFlowResult ProcessPacket(Packet packet, int frameNumber)
        {
            IPPacket? ipPacket = packet.Extract<IPPacket>();
            TcpPacket? tcpPacket = packet.Extract<TcpPacket>();

            if (ipPacket == null || tcpPacket == null)
                return TCPFlowResult.Ignored;

            IPEndPoint source = new(ipPacket.SourceAddress, tcpPacket.SourcePort);
            IPEndPoint destination = new(ipPacket.DestinationAddress, tcpPacket.DestinationPort);
            TCPFlowKey flowKey = new(source, destination);

            // ── SYN: 新建或识别连接 ──
            if (tcpPacket.Synchronize && !tcpPacket.Acknowledgment)
            {
                // 客户端发起 SYN
                if (!_flows.TryGetValue(flowKey, out TCPFlow? f)
                    || f.ClientToServerReassembler.InitialSeq != tcpPacket.SequenceNumber
                    || f.State.Phase is TcpConnectionPhase.Closed or TcpConnectionPhase.Reset)
                {
                    // A later connection may reuse the same endpoint pair.
                    var flow = new TCPFlow(source, destination, _nextFlowIndex++);
                    f = flow;
                    _flows[flowKey] = f;
                    f.ClientToServerReassembler.Initialize(tcpPacket.SequenceNumber);
                }
                TcpPhaseTransitions.OnSyn(f.State);
                return new TCPFlowResult(f, Direction.ClientToServer, false);
            }

            if (tcpPacket.Synchronize && tcpPacket.Acknowledgment)
            {
                // 服务端回复 SYN-ACK
                if (_flows.TryGetValue(flowKey, out var flow))
                {
                    if (!flow.ServerToClientReassembler.IsInitialized)
                        flow.ServerToClientReassembler.Initialize(tcpPacket.SequenceNumber);
                    TcpPhaseTransitions.OnSynAck(flow.State);
                    return new TCPFlowResult(flow, Direction.ServerToClient, false);
                }

                // 如果没有对应的 SYN（可能是抓包不完整），也创建流
                var newFlow = new TCPFlow(destination, source, _nextFlowIndex++);
                _flows[flowKey] = newFlow;
                newFlow.ServerToClientReassembler.Initialize(tcpPacket.SequenceNumber);
                TcpPhaseTransitions.OnSynAck(newFlow.State);
                return new TCPFlowResult(newFlow, Direction.ServerToClient, false);
            }

            // ── 查找已有流 ──
            if (!_flows.TryGetValue(flowKey, out var existingFlow))
            {
                // 如果连接不是从 SYN 开始（中途抓包），也尝试创建
                // 第一个看到的包的发送方当作客户端
                existingFlow = new TCPFlow(source, destination, _nextFlowIndex++);
                _flows[flowKey] = existingFlow;
                // 使用当前 seq 作为 ISN（近似）
                existingFlow.GetReassembler(Direction.ClientToServer).Initialize(tcpPacket.SequenceNumber - 1);
            }

            Direction direction = existingFlow.GetDirection(source);
            if (direction == Direction.Unknown)
                return TCPFlowResult.Ignored;

            TCPReassembler reassembler = existingFlow.GetReassembler(direction);

            // 确保重组器已初始化
            if (!reassembler.IsInitialized)
            {
                reassembler.Initialize(tcpPacket.SequenceNumber - 1);
            }

            // ── 提交数据段 ──
            bool hasNewData = false;
            if (tcpPacket.PayloadData != null && tcpPacket.PayloadData.Length > 0)
            {
                var segment = new TCPSegment(
                    tcpPacket.SequenceNumber,
                    frameNumber,
                    tcpPacket.PayloadDataSegment.Bytes.AsMemory(tcpPacket.PayloadDataSegment.Offset, tcpPacket.PayloadDataSegment.Length));

                hasNewData = reassembler.Submit(segment);
                if (hasNewData) TcpPhaseTransitions.OnFirstPayload(existingFlow.State);
            }

            // ── FIN / RST 状态推进（不影响 hasNewData 返回值） ──
            if (tcpPacket.Reset)
                TcpPhaseTransitions.OnRst(existingFlow.State);
            else if (tcpPacket.Finished)
                TcpPhaseTransitions.OnFin(existingFlow.State, direction);

            return new TCPFlowResult(existingFlow, direction, hasNewData);
        }
    }

    /// <summary>
    /// TCP 流处理结果。
    /// </summary>
    internal readonly struct TCPFlowResult(TCPFlow flow, Direction direction, bool hasNewData)
    {
        public TCPFlow? Flow { get; } = flow;
        public Direction Direction { get; } = direction;
        public bool HasNewData { get; } = hasNewData;
        public bool IsValid => Flow != null;

        public static TCPFlowResult Ignored => new(null!, Direction.Unknown, false);
    }
}
