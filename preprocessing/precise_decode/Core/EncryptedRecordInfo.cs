namespace PreciseDecode.Core
{
    /// <summary>
    /// 加密记录通用元数据。
    /// <para>
    /// 是 TLS Record、SSH Packet、DNS Message 等各协议加密记录的公共抽象。
    /// 具体协议的解析器（<see cref="IEncryptedLayerProcessor"/>）产出此结构，
    /// 供上层映射器（<see cref="PreciseDecode.Mapping.BytewiseReassembleMapper"/>）
    /// 建立「TCP字节 → 密文记录 → 明文记录 → 应用层PDU」的完整链路。
    /// </para>
    /// </summary>
    internal record EncryptedRecordInfo
    {
        /// <summary>
        /// 在 (session, direction) 范围内单调递增的记录 ID，从 1 开始。
        /// 该 ID 是明文↔密文映射的纽带：
        /// <list type="bullet">
        ///   <item>密文端：<c>BytewiseReassembleMapper.EncryptedRecordReassembly[RecordId]</c> → TCP 段集合</item>
        ///   <item>明文端：<c>DecryptedStreamTracker</c> 中的 chunk 也使用同一 RecordId</item>
        /// </list>
        /// </summary>
        public ulong RecordId { get; set; }

        /// <summary>在当前批次（<c>ReadOnlySequence&lt;byte&gt;</c>）中的起始字节偏移。</summary>
        public int Offset { get; set; }

        /// <summary>本记录总字节数（含协议头）。</summary>
        public int TotalLength { get; set; }

        /// <summary>加密层记录类型（TLS 时为 Handshake / ApplicationData 等）。</summary>
        public string? ContentType { get; set; }

        /// <summary>记录层协议版本（TLS 时为 TLS12 / TLS13 / 0x0303 对应枚举名）。</summary>
        public string? ProtocolVersion { get; set; }

        /// <summary>密文负载长度；TLS 时不含 5 字节 record header。</summary>
        public int CiphertextLength { get; set; }

        /// <summary>解密后明文字节长度；未尝试或失败时为空。</summary>
        public int? PlaintextLength { get; set; }

        /// <summary>TLS 1.3 内层 content type（Handshake / ApplicationData 等）。</summary>
        public string? Tls13InnerContentType { get; set; }

        /// <summary>解密是否成功；不需要解密的明文记录为空。</summary>
        public bool? DecryptSucceeded { get; set; }

        /// <summary>标准化解密失败类别，便于 correctness 统计聚合。</summary>
        public string? DecryptErrorClass { get; set; }
    }
}
