namespace PreciseDecode.TLS.Enums
{
    /// <summary>
    /// RFC 8446
    /// </summary>
    internal enum TLSClientState
    {
        None,
        Start,
        WaitServerHello,
        WaitEncryptedExtensions,
        WaitCertificateRequest,
        WaitCertificate,
        WaitCertificateVerify,
        WaitFinished,
        Connected
    }

    /// <summary>
    /// RFC 8446
    /// </summary>
    internal enum TLSServerState
    {
        None,
        ReceivedClientHello,
        Negotiated,
        WaitEndOfEarlyData,
        WaitFlight2,
        WaitCertificate,
        WaitCertificateVerify,
        WaitFinished,
        Connected
    }
}
