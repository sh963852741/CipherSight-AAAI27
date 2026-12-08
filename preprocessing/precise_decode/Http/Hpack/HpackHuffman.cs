using System.Text;

namespace PreciseDecode.HTTP.Hpack
{
    /// <summary>
    /// HPACK Huffman 解码器（RFC 7541 Appendix B）。
    /// <para>
    /// 基于 RFC 7541 Appendix B 的 256+1 项静态码表（256 个字面字符 + 1 个 EOS 终止符）
    /// 构建二叉前缀树，逐位（MSB-first）解码输入字节。
    /// </para>
    /// <para>
    /// 编码端必须以 EOS 码（全 1）的前缀作为填充补齐到字节边界（§5.2），
    /// 故解码在输入耗尽且当前位于根节点或位于纯 1 路径上时视为成功结束。
    /// </para>
    /// </summary>
    internal static class HpackHuffman
    {
        // ── 码表（RFC 7541 Appendix B）─────────────────────────────────────────
        // 索引 0..255 = 字面字符；索引 256 = EOS。
        private static readonly uint[] Codes =
        [
            0x1ff8,    0x7fffd8,  0xfffffe2, 0xfffffe3, 0xfffffe4, 0xfffffe5, 0xfffffe6, 0xfffffe7,
            0xfffffe8, 0xffffea,  0x3ffffffc,0xfffffe9, 0xfffffea, 0x3ffffffd,0xfffffeb, 0xfffffec,
            0xfffffed, 0xfffffee, 0xfffffef, 0xffffff0, 0xffffff1, 0xffffff2, 0x3ffffffe,0xffffff3,
            0xffffff4, 0xffffff5, 0xffffff6, 0xffffff7, 0xffffff8, 0xffffff9, 0xffffffa, 0xffffffb,
            0x14,      0x3f8,     0x3f9,     0xffa,     0x1ff9,    0x15,      0xf8,      0x7fa,
            0x3fa,     0x3fb,     0xf9,      0x7fb,     0xfa,      0x16,      0x17,      0x18,
            0x0,       0x1,       0x2,       0x19,      0x1a,      0x1b,      0x1c,      0x1d,
            0x1e,      0x1f,      0x5c,      0xfb,      0x7ffc,    0x20,      0xffb,     0x3fc,
            0x1ffa,    0x21,      0x5d,      0x5e,      0x5f,      0x60,      0x61,      0x62,
            0x63,      0x64,      0x65,      0x66,      0x67,      0x68,      0x69,      0x6a,
            0x6b,      0x6c,      0x6d,      0x6e,      0x6f,      0x70,      0x71,      0x72,
            0xfc,      0x73,      0xfd,      0x1ffb,    0x7fff0,   0x1ffc,    0x3ffc,    0x22,
            0x7ffd,    0x3,       0x23,      0x4,       0x24,      0x5,       0x25,      0x26,
            0x27,      0x6,       0x74,      0x75,      0x28,      0x29,      0x2a,      0x7,
            0x2b,      0x76,      0x2c,      0x8,       0x9,       0x2d,      0x77,      0x78,
            0x79,      0x7a,      0x7b,      0x7ffe,    0x7fc,     0x3ffd,    0x1ffd,    0xffffffc,
            0xfffe6,   0x3fffd2,  0xfffe7,   0xfffe8,   0x3fffd3,  0x3fffd4,  0x3fffd5,  0x7fffd9,
            0x3fffd6,  0x7fffda,  0x7fffdb,  0x7fffdc,  0x7fffdd,  0x7fffde,  0xffffeb,  0x7fffdf,
            0xffffec,  0xffffed,  0x3fffd7,  0x7fffe0,  0xffffee,  0x7fffe1,  0x7fffe2,  0x7fffe3,
            0x7fffe4,  0x1fffdc,  0x3fffd8,  0x7fffe5,  0x3fffd9,  0x7fffe6,  0x7fffe7,  0xffffef,
            0x3fffda,  0x1fffdd,  0xfffe9,   0x3fffdb,  0x3fffdc,  0x7fffe8,  0x7fffe9,  0x1fffde,
            0x7fffea,  0x3fffdd,  0x3fffde,  0xfffff0,  0x1fffdf,  0x3fffdf,  0x7fffeb,  0x7fffec,
            0x1fffe0,  0x1fffe1,  0x3fffe0,  0x1fffe2,  0x7fffed,  0x3fffe1,  0x7fffee,  0x7fffef,
            0xfffea,   0x3fffe2,  0x3fffe3,  0x3fffe4,  0x7ffff0,  0x3fffe5,  0x3fffe6,  0x7ffff1,
            0x3ffffe0, 0x3ffffe1, 0xfffeb,   0x7fff1,   0x3fffe7,  0x7ffff2,  0x3fffe8,  0x1ffffec,
            0x3ffffe2, 0x3ffffe3, 0x3ffffe4, 0x7ffffde, 0x7ffffdf, 0x3ffffe5, 0xfffff1,  0x1ffffed,
            0x7fff2,   0x1fffe3,  0x3ffffe6, 0x7ffffe0, 0x7ffffe1, 0x3ffffe7, 0x7ffffe2, 0xfffff2,
            0x1fffe4,  0x1fffe5,  0x3ffffe8, 0x3ffffe9, 0xffffffd, 0x7ffffe3, 0x7ffffe4, 0x7ffffe5,
            0xfffec,   0xfffff3,  0xfffed,   0x1fffe6,  0x3fffe9,  0x1fffe7,  0x1fffe8,  0x7ffff3,
            0x3fffea,  0x3fffeb,  0x1ffffee, 0x1ffffef, 0xfffff4,  0xfffff5,  0x3ffffea, 0x7ffff4,
            0x3ffffeb, 0x7ffffe6, 0x3ffffec, 0x3ffffed, 0x7ffffe7, 0x7ffffe8, 0x7ffffe9, 0x7ffffea,
            0x7ffffeb, 0xffffffe, 0x7ffffec, 0x7ffffed, 0x7ffffee, 0x7ffffef, 0x7fffff0, 0x3ffffee,
            0x3fffffff, // 256: EOS
        ];

        private static readonly byte[] Lengths =
        [
            13, 23, 28, 28, 28, 28, 28, 28, 28, 24, 30, 28, 28, 30, 28, 28,
            28, 28, 28, 28, 28, 28, 30, 28, 28, 28, 28, 28, 28, 28, 28, 28,
             6, 10, 10, 12, 13,  6,  8, 11, 10, 10,  8, 11,  8,  6,  6,  6,
             5,  5,  5,  6,  6,  6,  6,  6,  6,  6,  7,  8, 15,  6, 12, 10,
            13,  6,  7,  7,  7,  7,  7,  7,  7,  7,  7,  7,  7,  7,  7,  7,
             7,  7,  7,  7,  7,  7,  7,  7,  8,  7,  8, 13, 19, 13, 14,  6,
            15,  5,  6,  5,  6,  5,  6,  6,  6,  5,  7,  7,  6,  6,  6,  5,
             6,  7,  6,  5,  5,  6,  7,  7,  7,  7,  7, 15, 11, 14, 13, 28,
            20, 22, 20, 20, 22, 22, 22, 23, 22, 23, 23, 23, 23, 23, 24, 23,
            24, 24, 22, 23, 24, 23, 23, 23, 23, 21, 22, 23, 22, 23, 23, 24,
            22, 21, 20, 22, 22, 23, 23, 21, 23, 22, 22, 24, 21, 22, 23, 23,
            21, 21, 22, 21, 23, 22, 23, 23, 20, 22, 22, 22, 23, 22, 22, 23,
            26, 26, 20, 19, 22, 23, 22, 25, 26, 26, 26, 27, 27, 26, 24, 25,
            19, 21, 26, 27, 27, 26, 27, 24, 21, 21, 26, 26, 28, 27, 27, 27,
            20, 24, 20, 21, 22, 21, 21, 23, 22, 22, 25, 25, 24, 24, 26, 23,
            26, 27, 26, 26, 27, 27, 27, 27, 27, 28, 27, 27, 27, 27, 27, 26,
            30,
        ];

        private const int Eos = 256;

        // ── 二叉前缀树（平面化为 int[]，每个节点占 2 个槽：[left, right]）──────
        // 节点值 >= 0：指向子节点起始 slot；
        // 节点值 <  0：叶节点，对应的 symbol = ~value。
        // 槽 0/1 = 根节点的 left/right。
        private static readonly int[] Tree = BuildTree();

        private static int[] BuildTree()
        {
            // 每个节点 2 个槽；初始仅根节点。
            var slots = new List<int> { 0, 0 };

            for (int symbol = 0; symbol < Codes.Length; symbol++)
            {
                uint code = Codes[symbol];
                byte len  = Lengths[symbol];

                int nodeBase = 0; // 当前节点起始槽（根 = 0）
                for (int bit = len - 1; bit >= 0; bit--)
                {
                    int b   = (int)((code >> bit) & 1);
                    int idx = nodeBase + b;

                    if (bit == 0)
                    {
                        // 叶节点
                        slots[idx] = ~symbol;
                    }
                    else if (slots[idx] == 0)
                    {
                        // 创建新内部节点
                        int newBase = slots.Count;
                        slots.Add(0);
                        slots.Add(0);
                        slots[idx] = newBase;
                        nodeBase = newBase;
                    }
                    else
                    {
                        nodeBase = slots[idx];
                    }
                }
            }

            return slots.ToArray();
        }

        // ──────────────────────────────────────────────────────────────────────

        /// <summary>
        /// 解码 Huffman 编码字节序列为字符串（按 ISO-8859-1 视图，与 ASCII 兼容）。
        /// </summary>
        public static string Decode(ReadOnlySpan<byte> data)
        {
            var sb       = new StringBuilder(data.Length * 2);
            int nodeBase = 0;

            foreach (byte by in data)
            {
                for (int bit = 7; bit >= 0; bit--)
                {
                    int b    = (by >> bit) & 1;
                    int slot = Tree[nodeBase + b];

                    if (slot < 0)
                    {
                        int symbol = ~slot;
                        if (symbol == Eos) return sb.ToString(); // 不应在 well-formed 数据里出现
                        sb.Append((char)symbol);
                        nodeBase = 0;
                    }
                    else
                    {
                        nodeBase = slot;
                    }
                }
            }

            // 尾部填充必须是 EOS 码的最高有效位前缀（全 1）。
            // 走到非根节点也允许，只要剩余路径都是 1（即一直走右子）。
            // TODO(RFC7541): 当前未显式校验 padding 是否为合法 EOS 前缀。
            return sb.ToString();
        }
    }
}
