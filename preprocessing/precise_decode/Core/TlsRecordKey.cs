namespace PreciseDecode.Core
{
    /// <summary>
    /// 全局唯一的 TLS Record 标识键，由 (flowIndex, direction, localRecordId) 三元组构成。
    /// <para>
    /// 背景：<see cref="EncryptedRecordInfo.RecordId"/> 仅在单个
    /// (session, direction) 范围内单调递增，不同 TCP 流的 RecordId 可能相同，
    /// 直接用 RecordId 作为字典 key 会导致跨 flow 的条目相互覆盖。
    /// 本结构体将 flowIndex 和 direction 纳入 key，保证全局唯一性。
    /// </para>
    /// </summary>
    internal readonly record struct TlsRecordKey(int FlowIndex, Direction Direction, ulong LocalRecordId)
    {
        public override string ToString() =>
            $"flow{FlowIndex}_{Direction}_rec{LocalRecordId}";
    }
}
