namespace PreciseDecode.Mapping
{
    /// <summary>
    /// 解密流跟踪器。
    /// <para>
    /// 记录每个解密 TLS Record 明文块在解密流（plaintext stream）中的位置，
    /// 并根据给定的字节范围构建 <see cref="ReassembleResult"/>，
    /// 表示一个 HTTP 实体（H2 帧 / H1 消息）对应哪些 TLS Record 明文块的哪些部分。
    /// </para>
    /// <para>
    /// 与 <see cref="PreciseDecode.Core.EncryptedRecordInfo.RecordId"/> 配合，可以从
    /// HTTP 实体 → 明文 TLS Record（RecordId）→ 密文 TLS Record（同一 RecordId）→ TCP 段
    /// 的完整链路中进行双向溯源。
    /// </para>
    /// </summary>
    internal sealed class DecryptedStreamTracker
    {
        /// <summary>一个已注册的明文块信息。</summary>
        private readonly struct PlaintextChunk
        {
            /// <summary>
            /// 对应的 TLS Record ID（与 <see cref="PreciseDecode.Core.EncryptedRecordInfo.RecordId"/> 一致）。
            /// 作为明文↔密文的映射纽带。
            /// </summary>
            public ulong RecordId { get; init; }

            /// <summary>该明文块在解密流中的起始偏移。</summary>
            public long StreamOffset { get; init; }

            /// <summary>该明文块的长度（即 TLS Record 解密后的明文长度）。</summary>
            public int Length { get; init; }
        }

        private readonly List<PlaintextChunk> _chunks = [];
        private long _totalFed;

        /// <summary>已喂入的总字节数。</summary>
        public long TotalFed => _totalFed;

        /// <summary>
        /// 注册一个新的解密明文块。
        /// 每次 TLS Record 解密产生明文时调用，传入与密文记录一致的 <paramref name="recordId"/>，
        /// 以建立明文↔密文的对应关系。
        /// </summary>
        public void RegisterChunk(int plaintextLength, ulong recordId)
        {
            _chunks.Add(new PlaintextChunk
            {
                RecordId     = recordId,
                StreamOffset = _totalFed,
                Length       = plaintextLength,
            });
            _totalFed += plaintextLength;
        }

        /// <summary>
        /// 根据字节范围 [start, end) 构建 <see cref="ReassembleSegment"/> 列表，
        /// 表示该范围覆盖了哪些 TLS Record 明文块的哪些部分。
        /// </summary>
        /// <param name="start">实体在解密流中的起始偏移（包含）。</param>
        /// <param name="end">实体在解密流中的结束偏移（不包含）。</param>
        public List<ReassembleSegment> BuildSegments(long start, long end)
        {
            var segments = new List<ReassembleSegment>();
            if (start >= end) return segments;

            foreach (var chunk in _chunks)
            {
                long chunkStart = chunk.StreamOffset;
                long chunkEnd   = chunkStart + chunk.Length;

                if (chunkEnd <= start) continue;  // 还在目标范围之前，跳过
                if (chunkStart >= end) break;     // 已经越过目标范围，结束

                long overlapStart = Math.Max(start, chunkStart);
                long overlapEnd   = Math.Min(end,   chunkEnd);

                // 在该 TLS Record 明文中的偏移
                uint startInChunk = (uint)(overlapStart - chunkStart);
                uint endInChunk   = (uint)(overlapEnd   - chunkStart);

                // SourceId 在此语境下存储 TLS Record ID；
                // 调用方应通过 ReassembleSegment.TlsRecordId 读取。
                segments.Add(new ReassembleSegment
                {
                    SourceId      = chunk.RecordId,
                    InternalIndex = 1,
                    Start         = startInChunk,
                    End           = endInChunk,
                    OriginLength  = (uint)chunk.Length,
                });
            }

            return segments;
        }
    }
}
