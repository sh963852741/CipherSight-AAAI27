namespace PreciseDecode.TLS.Enums
{
    /// <summary>
    /// 按照 RFC 9850 The SSLKEYLOGFILE Format for TLS 的要求设计，用于存储TLS密钥日志记录
    /// </summary>
    public enum SSLKeyLogLabel
    {
        /// <summary>
        /// TLS 1.2 及更早版本的master secret
        /// <para>
        /// Implementations of TLS 1.2 RFC 5246 (and also earlier versions) 
        /// use the label "CLIENT_RANDOM" to identify the "master" secret for the connection.
        /// </para>
        /// </summary>
        ClientRandom,
        /// <summary>
        /// This secret is used to protect records sent by the client as early data,
        /// if early data is attempted by the client.
        /// Note that a server that rejects early data will not log this secret,
        /// though a client that attempts early data can do so unconditionally.
        /// </summary>
        ClientEarlyTrafficSecret,
        /// <summary>
        /// This secret is used for early exporters.
        /// Like the CLIENT_EARLY_TRAFFIC_SECRET,
        /// this is only generated when early data is attempted and might not be logged by a server if early data is rejected.
        /// </summary>
        EarlyExporterSecret,
        /// <summary>
        /// This secret is used to protect handshake records sent by the client.
        /// </summary>
        ClientHandshakeTrafficSecret,
        /// <summary>
        /// This secret is used to protect handshake records sent by the server.
        /// </summary>
        ServerHandshakeTrafficSecret,
        /// <summary>
        /// This secret is used to protect application_data records sent by the client immediately after the handshake completes.
        /// This secret is identified as client_application_traffic_secret_0 in the TLS 1.3 key schedule.
        /// </summary>
        ClientTrafficSecret0,
        /// <summary>
        /// This secret is used to protect application_data records sent by the server immediately after the handshake completes.
        /// This secret is identified as server_application_traffic_secret_0 in the TLS 1.3 key schedule.
        /// </summary>
        ServerTrafficSecret0,
        /// <summary>
        /// This secret is used in generating exporters (Section 7.5 of RFC 8446).
        /// </summary>
        ExporterSecret,
        // ECH
        /// <summary>
        /// This label corresponds to the KEM shared secret used by Hybrid Public Key Encryption
        /// ( in the algorithms in shared_secretSection 5.1.1 of RFC 9180).
        /// Length of the secret is defined by the KEM negotiated for use with ECH.
        /// </summary>
        ECHSecret,
        /// <summary>
        /// The ECHConfig used to construct the ECH extension.
        /// The value is logged in hexadecimal representation.
        /// </summary>
        ECHConfig,
        Unknown
    }

    public enum SSLKeyLogLabelFamily
    {
        TLS12AndEarlier,
        TLS13,
        ECH,
        Unknown
    }
}
