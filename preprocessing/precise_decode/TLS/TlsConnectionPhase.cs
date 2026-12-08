namespace PreciseDecode.TLS
{
    /// <summary>
    /// TLS 连接状态机的轻量阶段枚举。本枚举不替代 <see cref="TlsSessionState"/> 现有
    /// <c>ClientState/ServerState</c>，而是给上层一个统一的"会话粗粒度阶段"视图，便于：
    /// <list type="bullet">
    ///   <item>日志聚类（如：仅打印进入 <c>Application</c> 之前的握手细节）；</item>
    ///   <item>导出/调试时一行字描述当前阶段；</item>
    ///   <item>未来切换到状态机驱动的 ProcessRecord 大 switch。</item>
    /// </list>
    /// </summary>
    internal enum TlsConnectionPhase
    {
        /// <summary>尚未收到任何 ClientHello。</summary>
        Initial,
        /// <summary>已收到 ClientHello，等待 ServerHello。</summary>
        ClientHelloSeen,
        /// <summary>已收到 ServerHello（握手中）。</summary>
        ServerHelloSeen,
        /// <summary>密钥已派生，可以解密 Application Data。</summary>
        KeysReady,
        /// <summary>已稳定进入 Application Data 阶段。</summary>
        Application,
        /// <summary>已收到 close_notify / 连接关闭。</summary>
        Closed,
    }
}
