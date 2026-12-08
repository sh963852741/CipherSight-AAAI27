using PreciseDecode.Core;
using System.Net;

namespace PreciseDecode.TCP
{
    /// <summary>
    /// 表示一个 TCP 连接（双向），包含客户端和服务端的重组器。
    /// </summary>
    internal sealed class TCPFlow(IPEndPoint client, IPEndPoint server, int flowIndex)
    {
        /// <summary>客户端端点。</summary>
        public IPEndPoint Client { get; } = client;

        /// <summary>服务端端点。</summary>
        public IPEndPoint Server { get; } = server;

        /// <summary>流在全局流表中的索引。</summary>
        public int FlowIndex { get; } = flowIndex;

        /// <summary>客户端→服务端方向的重组器。</summary>
        public TCPReassembler ClientToServerReassembler { get; } = new();

        /// <summary>服务端→客户端方向的重组器。</summary>
        public TCPReassembler ServerToClientReassembler { get; } = new();

        /// <summary>TCP 连接阶段状态（轻量五态机）。</summary>
        public TcpFlowState State { get; } = new();

        /// <summary>
        /// 根据方向获取对应的重组器。
        /// </summary>
        public TCPReassembler GetReassembler(Direction direction)
        {
            return direction switch
            {
                Direction.ClientToServer => ClientToServerReassembler,
                Direction.ServerToClient => ServerToClientReassembler,
                _ => throw new ArgumentException($"Invalid direction: {direction}", nameof(direction))
            };
        }

        /// <summary>
        /// 判断给定端点是否为客户端。
        /// </summary>
        public Direction GetDirection(IPEndPoint source)
        {
            if (source.Equals(Client))
                return Direction.ClientToServer;
            if (source.Equals(Server))
                return Direction.ServerToClient;
            return Direction.Unknown;
        }
    }
}
