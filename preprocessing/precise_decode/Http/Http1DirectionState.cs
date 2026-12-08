using System.Text;

namespace PreciseDecode.HTTP
{
    /// <summary>
    /// HTTP/1.x 单方向解析状态。
    /// 把原本散落在 <see cref="Http1Parser"/> 上的两份完全对称字段
    /// （客户端/服务端各 7 个字段）封装到一个对象里，
    /// 让 <see cref="Http1Parser.ParseStream"/> 摆脱 11 个 <see langword="ref"/> 参数的双向 copy-paste。
    /// </summary>
    internal sealed class Http1DirectionState
    {
        /// <summary>解析所处阶段。</summary>
        internal enum ParseState
        {
            WaitingForHeaders,
            ReadingBody,
            ReadingChunkedBody,
        }

        /// <summary>滑动字节缓冲区。容量不足时按需 Compact + 扩容。</summary>
        public byte[] Buf = new byte[4096];

        /// <summary>写游标（已写入字节数）。</summary>
        public int Write;

        /// <summary>读游标（下次解析起始位置）。</summary>
        public int Read;

        public ParseState State = ParseState.WaitingForHeaders;
        public HttpMessage? Pending;
        public int BodyRemaining;
        public bool Chunked;

        /// <summary>该方向已消费的解密流字节偏移（用于映射回原流）。</summary>
        public long ConsumedOffset;

        /// <summary>当前消息起始处对应的 <see cref="ConsumedOffset"/> 快照。</summary>
        public long MessageStart;

        /// <summary>
        /// 将 <paramref name="data"/> 追加到缓冲区，必要时先 Compact（把未消费数据搬到头）再扩容。
        /// </summary>
        public void Append(ReadOnlySpan<byte> data)
        {
            if (Read > 0)
            {
                int remaining = Write - Read;
                if (remaining > 0)
                    Array.Copy(Buf, Read, Buf, 0, remaining);
                Write = remaining;
                Read = 0;
            }

            if (Buf.Length - Write < data.Length)
            {
                int newSize = Math.Max(Buf.Length * 2, Write + data.Length);
                Array.Resize(ref Buf, newSize);
            }

            data.CopyTo(Buf.AsSpan(Write));
            Write += data.Length;
        }
    }
}
