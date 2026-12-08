using PreciseDecode.TLS.Enums;

namespace PreciseDecode.TLS.Models
{
    internal record SSLKeyLogEntry
    {
        public required SSLKeyLogLabel Label { get; init; }
        public required SSLKeyLogLabelFamily LabelFamily { get; init; }
        public required byte[] ClientRandom { get; init; }
        public required byte[] Secret { get; init; }
    }
}
