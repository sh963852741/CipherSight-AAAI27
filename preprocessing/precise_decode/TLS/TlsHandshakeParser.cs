using PreciseDecode.TLS.Enums;
using PreciseDecode.TLS.Models;
using System.Buffers;

namespace PreciseDecode.TLS
{
    /// <summary>
    /// TLS Handshake 消息解析器。
    /// 负责将已完整的 Handshake 字节序列解析为结构化的 <see cref="HandshakeFragment"/>。
    /// 跨 Record 的分片重组由 <see cref="TlsHandshakeReassembler"/> 负责，本类只处理完整消息。
    /// </summary>
    internal static class TlsHandshakeParser
    {
        /// <summary>
        /// 解析一条完整的 Handshake 消息（buffer 恰好包含 1 条消息：1B type + 3B length + body）。
        /// </summary>
        public static HandshakeFragment ParseHandshake(ReadOnlySequence<byte> buffer)
        {
            var reader = new SequenceReader<byte>(buffer);
            reader.TryRead(out byte handshakeTypeByte);
            var messageType = Enum.IsDefined(typeof(HandshakeType), handshakeTypeByte)
                ? (HandshakeType)handshakeTypeByte
                : HandshakeType.Unknown;
            reader.TryReadUInt24BigEndian(out int length);
            ReadOnlySequence<byte> payload = buffer.Slice(4);

            HandshakeBody? body = messageType switch
            {
                HandshakeType.ClientHello         => ParseClientHello(payload),
                HandshakeType.ServerHello         => ParseServerHello(payload),
                HandshakeType.EncryptedExtensions => ParseEncryptedExtensions(payload),
                _ => null
            };

            return new HandshakeFragment { MessageType = messageType, Length = length, Body = body };
        }

        /// <summary>
        /// 解析 buffer 中连续紧排的多条完整 Handshake 消息。
        /// 用于 TLS 1.3 / TLS 1.2 加密握手解密后的数据。
        /// </summary>
        public static List<HandshakeFragment> ParseMultipleHandshakes(ReadOnlySequence<byte> buffer)
        {
            var result = new List<HandshakeFragment>();
            var reader = new SequenceReader<byte>(buffer);

            while (reader.Remaining >= 4)
            {
                long consumed = reader.Consumed;
                reader.TryRead(out byte handshakeTypeByte);
                var messageType = Enum.IsDefined(typeof(HandshakeType), handshakeTypeByte)
                    ? (HandshakeType)handshakeTypeByte
                    : HandshakeType.Unknown;
                reader.TryReadUInt24BigEndian(out int length);

                if (reader.Remaining < length)
                    break; // 数据不足，停止解析

                ReadOnlySequence<byte> payload = buffer.Slice(consumed + 4, length);

                HandshakeBody? body = messageType switch
                {
                    HandshakeType.ClientHello => ParseClientHello(payload),
                    HandshakeType.ServerHello => ParseServerHello(payload),
                    _ => null
                };

                result.Add(new HandshakeFragment { MessageType = messageType, Length = length, Body = body });
                reader.Advance(length);
            }

            return result;
        }

        private static ClientHello ParseClientHello(ReadOnlySequence<byte> buffer)
        {
            var reader = new SequenceReader<byte>(buffer);
            reader.TryReadBigEndian(out short versionSign);
            var version = (TLSVersion)unchecked((ushort)versionSign);
            reader.TryReadBytes32BigEndian(out byte[] random);
            reader.TryRead(out byte sessionIdLength);
            reader.Advance(sessionIdLength);
            reader.TryReadBigEndian(out short csLenSign);
            ushort csLen = unchecked((ushort)csLenSign);
            reader.Advance(csLen);
            reader.TryRead(out byte compMethodLen);
            reader.Advance(compMethodLen);
            reader.TryReadBigEndian(out short extLenSign);
            ushort extLen = unchecked((ushort)extLenSign);
            var extensions = ParseExtensions(ref reader, extLen);

            return new ClientHello
            {
                LegacyVersion = version, Random = random, SessionIdLength = sessionIdLength,
                CipherSuitesLength = csLen, CompressionMethodsLength = compMethodLen, Extensions = extensions
            };
        }

        private static ServerHello ParseServerHello(ReadOnlySequence<byte> buffer)
        {
            var reader = new SequenceReader<byte>(buffer);
            reader.TryReadBigEndian(out short versionSign);
            var version = (TLSVersion)unchecked((ushort)versionSign);
            reader.TryReadBytes32BigEndian(out byte[] random);
            reader.TryRead(out byte sessionIdLength);
            reader.Advance(sessionIdLength);
            reader.TryReadBigEndian(out short csSign);
            ushort cipherSuite = unchecked((ushort)csSign);
            reader.TryRead(out byte compressionMethod);
            reader.TryReadBigEndian(out short extLenSign);
            ushort extLen = unchecked((ushort)extLenSign);
            var extensions = ParseExtensions(ref reader, extLen);

            return new ServerHello
            {
                LegacyVersion = version, Random = random, CipherSuite = cipherSuite,
                CompressionMethod = compressionMethod, Extensions = extensions
            };
        }

        /// <summary>
        /// 解析 TLS 1.3 EncryptedExtensions（RFC 8446 §4.3.1）。
        /// 格式：2 字节 extensions 总长 + extensions 数组。
        /// </summary>
        private static EncryptedExtensions ParseEncryptedExtensions(ReadOnlySequence<byte> buffer)
        {
            var reader = new SequenceReader<byte>(buffer);
            reader.TryReadBigEndian(out short extLenSign);
            ushort extLen = unchecked((ushort)extLenSign);
            var extensions = ParseExtensions(ref reader, extLen);
            return new EncryptedExtensions { Extensions = extensions };
        }

        private static List<TLSExtension> ParseExtensions(ref SequenceReader<byte> reader, ushort totalLength)
        {
            var extensions = new List<TLSExtension>();
            ushort remaining = totalLength;
            while (remaining > 0)
            {
                reader.TryReadBigEndian(out short typeSign);
                var extensionType = GetExtensionType(unchecked((ushort)typeSign));
                reader.TryReadBigEndian(out short lengthSign);
                ushort length = unchecked((ushort)lengthSign);
                reader.TryReadExact(length, out ReadOnlySequence<byte> data);
                extensions.Add(new TLSExtension { Type = extensionType, Length = length, Data = data });
                remaining = (ushort)(remaining - 2 - 2 - length);
            }
            return extensions;
        }

        private static TLSExtensionType GetExtensionType(ushort value) =>
            Enum.IsDefined(typeof(TLSExtensionType), value) ? (TLSExtensionType)value : TLSExtensionType.Unknown;
    }
}
