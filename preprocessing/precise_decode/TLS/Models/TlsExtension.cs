using PreciseDecode.TLS.Enums;
using System.Buffers;
using System.Buffers.Binary;

namespace PreciseDecode.TLS.Models
{
    internal record TLSExtension
    {
        public TLSExtensionType Type { get; init; }
        public ushort Length { get; init; }
        public ReadOnlySequence<byte> Data { get; init; }
    }

    internal static class TLSExtensionHelper
    {
        public static IReadOnlyList<TLSVersion> ReadSupportedVersions(this TLSExtension extension, bool isServerHello)
        {
            byte[] data = extension.Data.ToArray();
            if (isServerHello)
            {
                ushort rawVersion = BinaryPrimitives.ReadUInt16BigEndian(data.AsSpan(0, 2));
                return [ToTlsVersion(rawVersion)];
            }
            int versionsLength = data[0];
            var versions = new List<TLSVersion>(versionsLength / 2);
            int offset = 1;
            while (offset + 1 < data.Length)
            {
                ushort rawVersion = BinaryPrimitives.ReadUInt16BigEndian(data.AsSpan(offset, 2));
                versions.Add(ToTlsVersion(rawVersion));
                offset += 2;
            }
            return versions;
        }

        public static IReadOnlyList<string> ReadAlpnProtocols(this TLSExtension extension)
        {
            byte[] data = extension.Data.ToArray();
            var protocols = new List<string>();
            if (data.Length < 2) return protocols;
            int offset = 2;
            while (offset < data.Length)
            {
                int protoLen = data[offset++];
                if (offset + protoLen > data.Length) break;
                protocols.Add(System.Text.Encoding.ASCII.GetString(data, offset, protoLen));
                offset += protoLen;
            }
            return protocols;
        }

        private static TLSVersion ToTlsVersion(ushort version) => version switch
        {
            (ushort)TLSVersion.SSLv3 => TLSVersion.SSLv3,
            (ushort)TLSVersion.TLS10 => TLSVersion.TLS10,
            (ushort)TLSVersion.TLS11 => TLSVersion.TLS11,
            (ushort)TLSVersion.TLS12 => TLSVersion.TLS12,
            (ushort)TLSVersion.TLS13 => TLSVersion.TLS13,
            _ => TLSVersion.Unknown
        };

        /// <summary>
        /// TLS 1.3 RFC 8446 §4.1.4：HelloRetryRequest 通过把 ServerHello.Random 设为
        /// SHA-256("HelloRetryRequest") 来标识，避免与真正的 ServerHello 混淆。
        /// </summary>
        private static readonly byte[] HelloRetryRequestMagic =
        [
            0xCF, 0x21, 0xAD, 0x74, 0xE5, 0x9A, 0x61, 0x11,
            0xBE, 0x1D, 0x8C, 0x02, 0x1E, 0x65, 0xB8, 0x91,
            0xC2, 0xA2, 0x11, 0x16, 0x7A, 0xBB, 0x8C, 0x5E,
            0x07, 0x9E, 0x09, 0xE2, 0xC8, 0xA8, 0x33, 0x9C,
        ];

        /// <summary>判断给定的 ServerHello.Random 是否为 HelloRetryRequest 魔术值。</summary>
        public static bool IsHelloRetryRequestRandom(ReadOnlySpan<byte> random) =>
            random.Length == 32 && random.SequenceEqual(HelloRetryRequestMagic);
    }
}
