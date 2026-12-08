using System.Text;

namespace PreciseDecode.HTTP.Hpack
{
    /// <summary>
    /// HPACK 解码器（RFC 7541 主路径实现）。覆盖以下能力：
    /// <list type="number">
    ///   <item><b>动态表</b>（<see cref="HpackDynamicTable"/>）：维护 FIFO 队列，
    ///         在 Literal with Incremental Indexing 时插入，
    ///         在 Dynamic Table Size Update 时 resize 并按需驱逐。</item>
    ///   <item><b>Huffman 解码</b>（<see cref="HpackHuffman"/>）：按 RFC 7541 Appendix B 的
    ///         二叉前缀树逐位还原 Huffman 编码字符串。</item>
    /// </list>
    /// <para>
    /// 解码器本身有状态：动态表随 HTTP/2 连接存续，
    /// 每个方向（Client→Server / Server→Client）应各持一个独立实例。
    /// </para>
    /// <para>
    /// TODO：对非法索引、截断字面值、非法 Huffman padding 等 malformed 输入改为显式报错，
    /// 并补充 RFC 7541 示例与异常路径测试。
    /// </para>
    /// </summary>
    internal sealed class HpackDecoder : IHpackDecoder
    {
        private readonly HpackDynamicTable _dynamicTable = new();

        // ── IHpackDecoder ─────────────────────────────────────────────────────

        /// <inheritdoc/>
        public IReadOnlyList<(string Name, string Value)> Decode(ReadOnlySpan<byte> headerBlock)
        {
            var headers = new List<(string, string)>();
            int offset  = 0;

            while (offset < headerBlock.Length)
            {
                byte b = headerBlock[offset];

                if ((b & 0x80) != 0)
                {
                    // 6.1 Indexed Header Field: 1xxxxxxx
                    int index = DecodeInteger(headerBlock, ref offset, 7);
                    // TODO(RFC7541): 非法索引当前仅静默跳过；如需严格实现应抛出解码错误。
                    var entry = Lookup(index);
                    if (entry.HasValue)
                        headers.Add(entry.Value);
                }
                else if ((b & 0x40) != 0)
                {
                    // 6.2.1 Literal Header Field with Incremental Indexing: 01xxxxxx
                    int nameIndex = DecodeInteger(headerBlock, ref offset, 6);
                    string name   = nameIndex > 0
                        ? (Lookup(nameIndex)?.Name ?? "")
                        : DecodeString(headerBlock, ref offset);
                    string value  = DecodeString(headerBlock, ref offset);
                    headers.Add((name, value));
                    _dynamicTable.Add(name, value);
                }
                else if ((b & 0xE0) == 0x20)
                {
                    // 6.3 Dynamic Table Size Update: 001xxxxx
                    int newSize = DecodeInteger(headerBlock, ref offset, 5);
                    _dynamicTable.Resize(newSize);
                }
                else if ((b & 0xF0) == 0x10)
                {
                    // 6.2.3 Literal Header Field Never Indexed: 0001xxxx
                    int nameIndex = DecodeInteger(headerBlock, ref offset, 4);
                    string name   = nameIndex > 0
                        ? (Lookup(nameIndex)?.Name ?? "")
                        : DecodeString(headerBlock, ref offset);
                    string value  = DecodeString(headerBlock, ref offset);
                    headers.Add((name, value));
                }
                else
                {
                    // 6.2.2 Literal Header Field without Indexing: 0000xxxx
                    int nameIndex = DecodeInteger(headerBlock, ref offset, 4);
                    string name   = nameIndex > 0
                        ? (Lookup(nameIndex)?.Name ?? "")
                        : DecodeString(headerBlock, ref offset);
                    string value  = DecodeString(headerBlock, ref offset);
                    headers.Add((name, value));
                }
            }

            return headers;
        }

        /// <inheritdoc/>
        public void UpdateMaxTableSize(int maxSize) => _dynamicTable.Resize(maxSize);

        /// <inheritdoc/>
        public void Reset() => _dynamicTable.Clear();

        // ── 静态/动态表统一查询 ──────────────────────────────────────────────

        /// <summary>
        /// 按 HPACK 统一索引空间查询条目：1..61 走静态表，62.. 走动态表。
        /// 越界或 index 为 0 返回 <see langword="null"/>。
        /// </summary>
        private (string Name, string Value)? Lookup(int index)
        {
            if (index < 1) return null;
            if (index <= HpackStaticTable.Count)
            {
                var (n, v) = HpackStaticTable.Get(index);
                return n != null ? (n, v ?? "") : null;
            }
            return _dynamicTable.Get(index);
        }

        // ── HPACK 基础解码工具 ────────────────────────────────────────────

        /// <summary>HPACK 整数解码（RFC 7541 §5.1）。</summary>
        private static int DecodeInteger(ReadOnlySpan<byte> data, ref int offset, int prefixBits)
        {
            int mask  = (1 << prefixBits) - 1;
            int value = data[offset++] & mask;

            if (value < mask) return value;

            int m = 0;
            while (offset < data.Length)
            {
                byte b = data[offset++];
                value += (b & 0x7F) << m;
                m     += 7;
                if ((b & 0x80) == 0) break;
            }
            return value;
        }

        /// <summary>
        /// HPACK 字符串解码（RFC 7541 §5.2）。
        /// 对 Huffman 编码字符串调用 <see cref="HpackHuffman.Decode"/> 还原为字面字符串。
        /// </summary>
        private static string DecodeString(ReadOnlySpan<byte> data, ref int offset)
        {
            // TODO(RFC7541): 当前对截断输入返回空串；如需严格实现应显式报错。
            if (offset >= data.Length) return "";

            bool isHuffman = (data[offset] & 0x80) != 0;
            int  length    = DecodeInteger(data, ref offset, 7);

            if (offset + length > data.Length) return "";

            string result = isHuffman
                ? HpackHuffman.Decode(data.Slice(offset, length))
                : Encoding.ASCII.GetString(data.Slice(offset, length));

            offset += length;
            return result;
        }
    }
}
