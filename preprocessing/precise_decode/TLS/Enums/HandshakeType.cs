namespace PreciseDecode.TLS.Enums
{
    /// <summary>
    /// TLS 握手消息类型
    /// <see cref="https://www.iana.org/assignments/tls-parameters/tls-parameters.xhtml#tls-parameters-7"/>
    /// </summary>
    public enum HandshakeType : byte
    {
        HelloRequestReserved = 0,
        ClientHello = 1,
        ServerHello = 2,
        HelloVerifyRequestReserved = 3,
        NewSessionTicket = 4,
        EndOfEarlyData = 5,
        HelloRetryRequestReserved = 6,
        EncryptedExtensions = 8,
        Certificate = 11,
        ServerKeyExchangeReserved = 12,
        CertificateRequest = 13,
        ServerHelloDoneReserved = 14,
        CertificateVerify = 15,
        ClientKeyExchangeReserved = 16,
        Finished = 20,
        CertificateUrlReserved = 21,
        CertificateStatusReserved = 22,
        SupplementalDataReserved = 23,
        KeyUpdate = 24,
        MessageHash = 254,
        /// <summary>
        /// 包括Unassigned以及GREASE等保留值
        /// </summary>
        Unknown = 0xFF
    }
}
