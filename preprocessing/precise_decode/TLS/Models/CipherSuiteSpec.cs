using PreciseDecode.TLS.Enums;

namespace PreciseDecode.TLS.Models
{
    /// <summary>
    /// TLS 密码套件规格。
    /// <para>
    /// 记录套件的算法族与各类密钥/IV/Nonce/Tag/MAC 长度（单位：字节），用于派生密钥与解密逻辑。
    /// </para>
    /// </summary>
    /// <param name="Id">IANA CipherSuite ID（0x0000-0xFFFF）。</param>
    /// <param name="Name">标准名称（如 "TLS_AES_128_GCM_SHA256"）。</param>
    /// <param name="Aead">AEAD 算法类型；非 AEAD 套件可为 None。</param>
    /// <param name="Hash">PRF / HKDF 使用的哈希算法。</param>
    /// <param name="MacHash">非 AEAD 套件的 MAC 哈希算法；AEAD 为 None。</param>
    /// <param name="KeyLength">写密钥长度（Write Key Length）。</param>
    /// <param name="WriteIVLength">固定/隐式 IV 长度（Write IV Length）。</param>
    /// <param name="ExplicitNonceLength">显式 Nonce 长度（Explicit Nonce Length）。</param>
    /// <param name="TagLength">AEAD 认证标签长度（Tag Length）。</param>
    /// <param name="MacKeyLength">MAC 密钥长度（仅非 AEAD 套件）。</param>
    /// <remarks>
    /// <para>
    /// TLS 1.3：套件固定为 AEAD + HKDF，MacKeyLength 与 ExplicitNonceLength 通常为 0，
    /// WriteIVLength 为 HKDF 派生的固定 IV，TagLength 为 AEAD 认证标签长度。
    /// </para>
    /// <para>
    /// TLS 1.2：既有 AEAD 也有非 AEAD 套件。非 AEAD 需要独立 MAC 密钥（MacKeyLength > 0），
    /// 且可能使用显式 Nonce（ExplicitNonceLength > 0）；AEAD 套件通常 TagLength > 0 且 MacKeyLength 为 0。
    /// </para>
    /// </remarks>
    internal record CipherSuiteSpec(
        ushort Id, string Name, TLSAEADAlgorithm Aead, TLSHashAlgorithm Hash, TLSHashAlgorithm MacHash,
        int KeyLength, int WriteIVLength, int ExplicitNonceLength, int TagLength, int MacKeyLength);
}
