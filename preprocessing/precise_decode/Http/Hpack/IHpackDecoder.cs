namespace PreciseDecode.HTTP.Hpack
{
    /// <summary>
    /// HPACK 头部压缩解码器接口（RFC 7541）。
    /// <para>
    /// 当前主实现：<see cref="HpackDecoder"/>，覆盖静态表、动态表、Huffman 解码和表大小更新。
    /// </para>
    /// <para>
    /// 注意：HPACK 是有状态的（动态表随连接存续），每个 HTTP/2 连接方向应持有独立实例。
    /// </para>
    /// <para>
    /// TODO：补齐更严格的 RFC 7541 异常处理与回归测试，例如非法索引、截断字符串、非法 Huffman padding。
    /// </para>
    /// </summary>
    internal interface IHpackDecoder
    {
        /// <summary>
        /// 解码一个 HPACK 头块（来自 HEADERS / PUSH_PROMISE 帧的 Header Block Fragment），
        /// 返回有序的头部字段列表（保留顺序，允许重名字段）。
        /// </summary>
        /// <param name="headerBlock">待解码的头块字节数据。</param>
        /// <returns>
        ///   有序的头部字段列表，每项为 (name, value) 元组。
        ///   伪头部（:method, :path 等）保持原始冒号前缀。
        /// </returns>
        IReadOnlyList<(string Name, string Value)> Decode(ReadOnlySpan<byte> headerBlock);

        /// <summary>
        /// 更新动态表最大容量（对应 SETTINGS_HEADER_TABLE_SIZE 的变化）。
        /// 简化实现可忽略此调用。
        /// </summary>
        /// <param name="maxSize">新的最大容量（字节）。</param>
        void UpdateMaxTableSize(int maxSize);

        /// <summary>
        /// 重置解码器状态（动态表清空）。
        /// 在 HTTP/2 连接关闭时调用。
        /// </summary>
        void Reset();
    }
}
