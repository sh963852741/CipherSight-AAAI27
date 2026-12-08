using System.Buffers;

namespace PreciseDecode.TLS
{
    /// <summary>
    /// <see cref="SequenceReader{T}"/> 的 TLS 专用扩展方法。
    /// </summary>
    internal static class TlsSequenceReaderExtensions
    {
        /// <summary>读取 3 字节大端无符号整数（用于 Handshake 消息长度字段）。</summary>
        public static bool TryReadUInt24BigEndian(this ref SequenceReader<byte> reader, out int value)
        {
            value = default;
            if (reader.Remaining < 3) return false;
            reader.TryRead(out byte b0);
            reader.TryRead(out byte b1);
            reader.TryRead(out byte b2);
            value = (b0 << 16) | (b1 << 8) | b2;
            return true;
        }

        /// <summary>读取固定 32 字节（用于 TLS Random 字段）。</summary>
        public static bool TryReadBytes32BigEndian(this ref SequenceReader<byte> reader, out byte[] value)
        {
            value = default!;
            if (reader.Remaining < 32) return false;
            value = new byte[32];
            if (!reader.TryCopyTo(value)) { value = default!; return false; }
            reader.Advance(32);
            return true;
        }

        /// <summary>读取 4 字节大端无符号整数。</summary>
        public static bool TryReadUInt32BigEndian(this ref SequenceReader<byte> reader, out uint value)
        {
            value = default;

            if (reader.Remaining < 4)
            {
                return false;
            }

            var snapshot = reader;

            if (!snapshot.TryRead(out byte b0) ||
                !snapshot.TryRead(out byte b1) ||
                !snapshot.TryRead(out byte b2) ||
                !snapshot.TryRead(out byte b3))
            {
                return false;
            }

            value =
                ((uint)b0 << 24) |
                ((uint)b1 << 16) |
                ((uint)b2 << 8) |
                b3;

            reader = snapshot;
            return true;
        }
    }
}
