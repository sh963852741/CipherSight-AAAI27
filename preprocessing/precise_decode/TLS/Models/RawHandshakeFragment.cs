using System.Buffers;

namespace PreciseDecode.TLS.Models
{
    /// <summary>
    /// 承载尚未解析（可能是跨 Record 分片）的原始 Handshake 字节数据。
    /// 由 <see cref="TLSRecordParser"/> 输出，交由 <see cref="TlsHandshakeReassembler"/> 重组后再解析。
    /// </summary>
    internal record RawHandshakeFragment : TLSFragment
    {
        public required ReadOnlySequence<byte> Data { get; init; }
    }
}
