using PreciseDecode.TLS.Enums;

namespace PreciseDecode.TLS
{
    /// <summary>
    /// 单方向（C→S 或 S→C）的加密状态与握手重组状态。
    /// </summary>
    internal sealed class TLSDirectionCryptoState
    {
        public byte[] MacKey { get; set; } = [];
        public byte[] EncryptionKey { get; set; } = [];
        public byte[] IV { get; set; } = [];
        public ulong SequenceNumber { get; set; }

        /// <summary>
        /// 仅用于 TLS 1.2 及以下版本：标记该方向是否已切换到加密模式（ChangeCipherSpec 之后）。
        /// </summary>
        public bool IsEncrypted { get; set; }

        /// <summary>
        /// 当前 traffic secret（TLS 1.3）。用于 KeyUpdate 时计算下一代 secret =
        /// HKDF-Expand-Label(current, "traffic upd", "", Hash.Length)。
        /// 在不支持 KeyUpdate 的 TLS 1.2 / 早期阶段为 <see langword="null"/>。
        /// </summary>
        public byte[]? CurrentTrafficSecret { get; set; }

        /// <summary>
        /// 当前传输阶段（TLS 1.3）：
        /// EarlyData → Handshake → Application。
        /// 用于在 0-RTT 场景下区分该方向当前用的是哪一组密钥。
        /// </summary>
        public Tls13Phase Phase { get; set; } = Tls13Phase.None;

        /// <summary>
        /// 当缺失 TLS 1.3 关键 secret 时，跳过该方向的解密解析。
        /// </summary>
        public bool SkipTls13Decryption { get; set; }

        /// <summary>
        /// 明文 Handshake 消息的跨 Record 重组器。
        /// </summary>
        public TlsHandshakeReassembler PlaintextHandshakeReassembler { get; } = new();

        /// <summary>
        /// 解密后 Handshake 消息的重组器（TLS 1.3 ApplicationData 内层 Handshake / TLS 1.2 加密握手）。
        /// </summary>
        public TlsHandshakeReassembler DecryptedHandshakeReassembler { get; } = new();
    }

    /// <summary>TLS 1.3 三个密钥阶段。</summary>
    internal enum Tls13Phase : byte
    {
        None,
        EarlyData,
        Handshake,
        Application,
    }

    internal sealed class TLSSessionState
    {
        public byte[] ClientRandom { get; set; } = [];
        public byte[] ServerRandom { get; set; } = [];
        public ushort CipherSuite { get; set; }
        public TLSVersion NegotiatedVersion { get; set; }
        public string? AlpnProtocol { get; set; }
        public TLSDirectionCryptoState ClientToServer { get; } = new();
        public TLSDirectionCryptoState ServerToClient { get; } = new();

        /// <summary>仅用于 TLS 1.3：客户端握手/应用数据状态。</summary>
        public TLSClientState ClientState { get; set; } = TLSClientState.None;
        /// <summary>仅用于 TLS 1.3：服务端握手/应用数据状态。</summary>
        public TLSServerState ServerState { get; set; } = TLSServerState.None;

        /// <summary>是否检测到 HelloRetryRequest（TLS 1.3 §4.1.4）。</summary>
        public bool HelloRetryRequestSeen { get; set; }

        /// <summary>是否检测到客户端尝试 0-RTT（ClientHello 含 early_data 扩展）。</summary>
        public bool EarlyDataAttempted { get; set; }

        /// <summary>是否检测到 PSK Resumption（ClientHello 含 pre_shared_key 且 ServerHello 同意）。</summary>
        public bool PskResumption { get; set; }
    }
}
