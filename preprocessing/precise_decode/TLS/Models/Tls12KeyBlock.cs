namespace PreciseDecode.TLS.Models
{
    internal record TLS12KeyBlock(
        byte[] ClientWriteMacKey, byte[] ServerWriteMacKey,
        byte[] ClientWriteKey, byte[] ServerWriteKey,
        byte[] ClientWriteIv, byte[] ServerWriteIv);
}
