using PreciseDecode.Core;

namespace PreciseDecode.TCP
{
    /// <summary>
    /// 轻量 TCP 连接阶段（决策结果：内置 enum + switch，足够代替 Stateless 全图）。
    /// <para>
    /// 比 RFC 793 五元组态简化为 5 态：
    /// </para>
    /// <list type="bullet">
    ///   <item><see cref="Handshaking"/> — 见过 SYN，尚未数据交换。</item>
    ///   <item><see cref="Established"/> — 双向均可发数据（已见 ACK 或已收到 payload）。</item>
    ///   <item><see cref="HalfClosed"/> — 一端 FIN，另一端仍可发数据。</item>
    ///   <item><see cref="Closed"/> — 双向均 FIN 后关闭。</item>
    ///   <item><see cref="Reset"/> — 任一方向收到 RST。</item>
    /// </list>
    /// <para>
    /// 用途：
    /// 1) 给上层（Reassembler/Mapping）一个明确的清理时机；
    /// 2) 让日志可追踪连接生命周期；
    /// 3) 把"是否还需要继续累积字节"的判断点中心化。
    /// </para>
    /// </summary>
    internal enum TcpConnectionPhase
    {
        Initial      = 0,
        Handshaking  = 1,
        Established  = 2,
        HalfClosed   = 3,
        Closed       = 4,
        Reset        = 5,
    }

    /// <summary>
    /// 持有 TCP 连接当前阶段与 FIN 观察集合的轻量状态容器。持有方为 <see cref="TCPFlow"/>。
    /// </summary>
    internal sealed class TcpFlowState
    {
        public TcpConnectionPhase Phase { get; internal set; } = TcpConnectionPhase.Initial;

        /// <summary>已观察到的 FIN 方向集合（用于推进 HalfClosed → Closed）。</summary>
        internal HashSet<Direction> FinObserved { get; } = new();
    }

    /// <summary>
    /// 单点更新阶段的状态转移函数（替代旧 <c>StateMachine&lt;TCPState,TCPEvent&gt;</c>）。
    /// </summary>
    internal static class TcpPhaseTransitions
    {
        public static void OnSyn(TcpFlowState state)
        {
            if (state.Phase == TcpConnectionPhase.Initial) state.Phase = TcpConnectionPhase.Handshaking;
        }

        public static void OnSynAck(TcpFlowState state)
        {
            if (state.Phase is TcpConnectionPhase.Initial or TcpConnectionPhase.Handshaking)
                state.Phase = TcpConnectionPhase.Handshaking;
        }

        public static void OnFirstPayload(TcpFlowState state)
        {
            if (state.Phase is TcpConnectionPhase.Handshaking or TcpConnectionPhase.Initial)
                state.Phase = TcpConnectionPhase.Established;
        }

        public static void OnFin(TcpFlowState state, Direction dir)
        {
            state.FinObserved.Add(dir);
            state.Phase = state.FinObserved.Count >= 2
                ? TcpConnectionPhase.Closed
                : TcpConnectionPhase.HalfClosed;
        }

        public static void OnRst(TcpFlowState state)
        {
            state.Phase = TcpConnectionPhase.Reset;
        }
    }
}
