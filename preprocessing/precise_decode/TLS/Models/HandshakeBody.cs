using PreciseDecode.TLS.Enums;

namespace PreciseDecode.TLS.Models
{
    internal abstract record HandshakeBody;

    internal record ClientHello : HandshakeBody
    {
        public TLSVersion LegacyVersion { get; init; }
        public required byte[] Random { get; init; }
        public byte SessionIdLength { get; init; }
        public byte[]? SessionId { get; init; }
        public ushort CipherSuitesLength { get; init; }
        public byte CompressionMethodsLength { get; init; }
        public byte[]? CompressionMethods { get; init; }
        public required List<TLSExtension> Extensions { get; init; }
    }

    internal record ServerHello : HandshakeBody
    {
        public TLSVersion LegacyVersion { get; init; }
        public required byte[] Random { get; init; }
        public byte SessionIdLength { get; init; }
        public byte[]? SessionId { get; init; }
        public ushort CipherSuite { get; init; }
        public byte CompressionMethod { get; init; }
        public required List<TLSExtension> Extensions { get; init; }
    }

    /// <summary>
    /// TLS 1.3 EncryptedExtensions（RFC 8446 §4.3.1）。
    /// 此消息在解密的 Handshake 流中出现，承载本应在 TLS 1.2 ServerHello 里的多数扩展
    /// （ALPN、server_name、supported_groups 等）。
    /// </summary>
    internal record EncryptedExtensions : HandshakeBody
    {
        public required List<TLSExtension> Extensions { get; init; }
    }
}
