using PreciseDecode.TLS.Enums;

namespace PreciseDecode.TLS.Models
{
    /// <summary>
    /// 表示一条已解析的 TLS Record 层记录。
    /// </summary>
    internal record TLSRecord
    {
        public TLSContentType ContentType { get; init; }
        public TLSVersion ProtocolVersion { get; init; }
        public TLSFragment? Fragment { get; init; }

        /// <summary>在当前批次（<c>ReadOnlySequence&lt;byte&gt;</c>）中的起始字节偏移。</summary>
        public int Offset { get; init; }

        /// <summary>本 Record 总字节数（5 字节头 + payload）。</summary>
        public int TotalLength { get; init; }

        /// <summary>
        /// 在同一 (session, direction) 范围内单调递增的记录 ID，从 1 开始。
        /// 由 <see cref="PreciseDecode.TLS.TLSSessionProcessor"/> 在 <c>ProcessData</c> 中赋值。
        /// <para>
        /// 该字段是明文↔密文映射的纽带，允许将
        /// <c>BytewiseReassembleMapper.EncryptedRecordReassembly[RecordId]</c>（TCP 段集合）
        /// 与 <c>DecryptedStreamTracker</c> 中对应的明文 chunk（同一 RecordId）相关联。
        /// </para>
        /// </summary>
        public ulong RecordId { get; init; }
    }
}
