namespace PreciseDecode.TLS
{
    /// <summary>
    /// TLS Record 层解析结果标志。
    /// </summary>
    [Flags]
    internal enum TlsParseResult
    {
        Success     = 0,
        InvalidData = 1,
        NeedMoreData = 1 << 1,
    }
}
