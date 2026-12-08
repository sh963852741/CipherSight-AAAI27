using PreciseDecode.TLS.Enums;

namespace PreciseDecode.TLS.Models
{
    internal record HandshakeFragment : TLSFragment
    {
        public HandshakeType MessageType { get; init; }
        public int Length { get; init; }
        public HandshakeBody? Body { get; init; }
    }
}
