namespace PreciseDecode.Core
{
    [Flags]
    internal enum ParseResult
    {
        /// <summary>
        /// Parse过程成功结束，没有遇到问题（但可能未解析出任何PDU）
        /// </summary>
        Success     = 0,
        /// <summary>
        /// 解析过程中遇到无效数据，无法继续解析。但可能成功解析出部分PDU
        /// </summary>
        EncounteredInvalidData = 1,
        /// <summary>
        /// 需要更多的数据才能继续解析（当前数据不足以完成一个完整PDU的解析）。但可能成功解析出部分PDU
        /// </summary>
        NeedMoreData = 1 << 1,
        /// <summary>
        /// 解析出了PDU
        /// </summary>
        HasPDU = 1 << 2,
        /// <summary>
        /// 解析已经完成，被调用者确信没有更多PDU可以解析
        /// </summary>
        NoMorePDU = 1 << 3,
    }
}