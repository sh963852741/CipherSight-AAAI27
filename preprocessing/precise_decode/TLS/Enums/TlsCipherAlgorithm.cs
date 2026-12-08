namespace PreciseDecode.TLS.Enums
{
    internal enum TLSAEADAlgorithm
    {
        None,
        AesGcm,
        AesCcm,
        AesCcm8,
        ChaCha20Poly1305,
    }

    public enum TLSHashAlgorithm
    {
        None,
        Md5,
        Sha1,
        Sha256,
        Sha384,
        Sha512,
        Sm3
    }
}
