namespace PreciseDecode.TLS.Enums
{
    internal enum TLSContentType : byte
    {
        ChangeCipherSpec = 20,
        Alert = 21,
        Handshake = 22,
        ApplicationData = 23,
        Heartbeat = 24
    }
}
