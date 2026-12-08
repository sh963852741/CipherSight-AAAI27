using System.Buffers;

namespace PreciseDecode.TLS.Models
{
    internal record AppDataFragment : TLSFragment
    {
        public required ReadOnlySequence<byte> EncryptedData { get; init; }
    }
}
