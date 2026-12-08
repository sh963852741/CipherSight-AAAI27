using PreciseDecode.TLS.Enums;
using PreciseDecode.TLS.Models;
using System.Buffers;

namespace PreciseDecode.TLS
{
    /// <summary>
    /// TLS Record 层解析器（Record Header + payload 切片）。
    /// <para>
    /// 职责范围：解析 5 字节 Record Header（ContentType / ProtocolVersion / Length），
    /// 将 payload 封装为对应的 <see cref="TLSFragment"/> 子类后回调上层。
    /// Handshake 消息的跨 Record 重组由 <see cref="TlsHandshakeReassembler"/> 负责，
    /// 消息体解析由 <see cref="TlsHandshakeParser"/> 负责。
    /// </para>
    /// </summary>
    internal sealed class TLSRecordParser
    {
        public const int RecordHeaderLength = 5;

        /// <summary>
        /// 从 <paramref name="buffer"/> 中解析尽可能多的完整 TLS Record，
        /// 将结果追加到 <paramref name="records"/> 列表中。
        /// </summary>
        /// <param name="buffer">待解析的字节序列（TCP 流片段）。</param>
        /// <param name="records">解析结果输出列表，每条完整 Record 依序追加。</param>
        /// <remarks>
        /// 解析器仅负责字节切片，不感知会话加密状态：
        /// Handshake Record 统一产出 <see cref="RawHandshakeFragment"/>，
        /// 是明文还是密文由上层（<see cref="TLSSessionProcessor"/>）根据自身状态判断。
        /// </remarks>
        public TlsParseResult TryParseRecords(
            ReadOnlySequence<byte> buffer,
            IList<TLSRecord> records,
            bool includeFragments)
        {
            var reader = new SequenceReader<byte>(buffer);
            int offset = 0;

            while (offset + RecordHeaderLength <= buffer.Length)
            {
                // content_type(1字节)
                reader.TryRead(out byte contentTypeByte);
                if (!Enum.IsDefined(typeof(TLSContentType), contentTypeByte))
                    return TlsParseResult.InvalidData;
                var contentType = (TLSContentType)contentTypeByte;

                // version(2字节)
                reader.TryReadBigEndian(out short versionSign);
                ushort versionValue = unchecked((ushort)versionSign);
                if (!Enum.IsDefined(typeof(TLSVersion), versionValue))
                    return TlsParseResult.InvalidData;

                var version = (TLSVersion)versionValue;
                // length(2字节)
                reader.TryReadBigEndian(out short lengthSign);
                ushort length = unchecked((ushort)lengthSign);
                int totalLength = RecordHeaderLength + length;

                if (offset + totalLength > buffer.Length)
                    return TlsParseResult.Success | TlsParseResult.NeedMoreData;

                // The records-only path examines the outer header and skips the fragment.
                TLSFragment? fragment = null;
                if (includeFragments)
                {
                    var payload = buffer.Slice(offset + RecordHeaderLength, length);
                    fragment = contentType switch
                    {
                        TLSContentType.Handshake => new RawHandshakeFragment { Data = payload },
                        TLSContentType.ApplicationData => new AppDataFragment { EncryptedData = payload },
                        _ => null
                    };
                }

                var record = new TLSRecord
                {
                    ContentType     = contentType,
                    ProtocolVersion = version,
                    Offset          = offset,
                    TotalLength     = totalLength,
                    Fragment        = fragment
                };

                records.Add(record);

                reader.Advance(length);
                offset += totalLength;
            }

            return TlsParseResult.Success;
        }
    }
}
