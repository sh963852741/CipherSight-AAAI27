namespace PreciseDecode.TLS.Enums
{
    /// <summary>
    /// TLS扩展类型
    /// <see cref="https://www.iana.org/assignments/tls-extensiontype-values/tls-extensiontype-values.xhtml"/>
    /// </summary>
    public enum TLSExtensionType : ushort
    {
        ServerName = 0,
        MaxFragmentLength = 1,
        ClientCertificateUrl = 2,
        TrustedCaKeys = 3,
        TruncatedHmac = 4,
        StatusRequest = 5,
        UserMapping = 6,
        ClientAuthz = 7,
        ServerAuthz = 8,
        CertType = 9,
        SupportedGroups = 10,
        EcPointFormats = 11,
        Srp = 12,
        SignatureAlgorithms = 13,
        UseSrtp = 14,
        Heartbeat = 15,
        ApplicationLayerProtocolNegotiation = 16,
        StatusRequestV2 = 17,
        SignedCertificateTimestamp = 18,
        ClientCertificateType = 19,
        ServerCertificateType = 20,
        Padding = 21,
        EncryptThenMac = 22,
        ExtendedMasterSecret = 23,
        TokenBinding = 24,
        CachedInfo = 25,
        TlsLts = 26,
        CompressCertificate = 27,
        RecordSizeLimit = 28,
        PwdProtect = 29,
        PwdClear = 30,
        PasswordSalt = 31,
        TicketPinning = 32,
        TlsCertWithExternPsk = 33,
        DelegatedCredential = 34,
        SessionTicket = 35,
        TLMSP = 36,
        TLMSPProxying = 37,
        TLMSPDelegate = 38,
        SupportedEktCiphers = 39,
        Reserved40 = 40,
        PreSharedKey = 41,
        EarlyData = 42,
        SupportedVersions = 43,
        Cookie = 44,
        PskKeyExchangeModes = 45,
        Reserved46 = 46,
        CertificateAuthorities = 47,
        OidFilters = 48,
        PostHandshakeAuth = 49,
        SignatureAlgorithmsCert = 50,
        KeyShare = 51,
        TransparencyInfo = 52,
        [Obsolete("Deprecated by RFC9146.")]
        ConnectionIdDeprecated = 53,
        ConnectionId = 54,
        ExternalIdHash = 55,
        ExternalSessionId = 56,
        QuicTransportParameters = 57,
        TicketRequest = 58,
        DnssecChain = 59,
        SequenceNumberEncryptionAlgorithms = 60,
        Rrc = 61,
        TlsFlags = 62,
        EchOuterExtensions = 64768,
        EncryptedClientHello = 65037,
        RenegotiationInfo = 65281,
        /// <summary>
        /// 用于GREASE (Generate Random Extensions And Sustain Extensibility).
        /// </summary>
        /// <remarks>
        /// 根据RFC要求应当使用<see cref="Unknown"/>替代<see cref="GREASE"/>
        /// </remarks>
        GREASE = 2570,
        Unknown = 0xFFFF
    }
}
