using PreciseDecode.TLS.Models;
using System.Buffers;

namespace PreciseDecode.TLS
{
    /// <summary>
    /// 跨 TLS Record 的 Handshake 消息重组器。
    /// <para>
    /// RFC 5246 §6.2.1 / RFC 8446 §5.1 规定：单个 Handshake 消息可以被切分到多个 TLS Record 中传输，
    /// 同时一个 TLS Record 也可以包含多条 Handshake 消息。
    /// 本类维护一个内部字节缓冲区，将来自若干 Record 的 payload 拼接后，
    /// 按 Handshake 消息边界（1B type + 3B length + body）提取完整消息。
    /// </para>
    /// <para>
    /// 每个 TLS 会话方向（Client→Server / Server→Client）应各持有一个独立实例。
    /// </para>
    /// <para>
    /// 性能说明：使用可增长的 <c>byte[]</c> 配合读/写游标（ring-buffer lite），
    /// 避免了原 <c>List&lt;byte&gt;</c> 方案中 <c>segment.ToArray()</c> 的频繁小对象分配；
    /// Feed 时直接使用 <see cref="ReadOnlySequence{T}"/> 的分段 Span 写入，无中间数组。
    /// 握手阶段数据量极小（通常 &lt; 16 KB），compact 拷贝代价可忽略不计。
    /// </para>
    /// </summary>
    internal sealed class TlsHandshakeReassembler
    {
        private byte[] _buf = new byte[512];

        /// <summary>已写入的字节数（写游标）。</summary>
        private int _writePos;

        /// <summary>已消费的字节数（读游标）。</summary>
        private int _readPos;

        /// <summary>缓冲区中有效（未消费）的字节数。</summary>
        private int Available => _writePos - _readPos;

        // ──────────────────────────────────────────────────────────────────────

        /// <summary>
        /// 将一个 TLS Record 的 Handshake payload 追加到内部缓冲区。
        /// 对 <see cref="ReadOnlySequence{T}"/> 的每个 segment 直接写入 Span，无中间分配。
        /// </summary>
        public void Feed(ReadOnlySequence<byte> data)
        {
            int length = (int)data.Length;
            EnsureCapacity(length);

            if (data.IsSingleSegment)
            {
                data.FirstSpan.CopyTo(_buf.AsSpan(_writePos));
                _writePos += data.FirstSpan.Length;
            }
            else
            {
                foreach (var segment in data)
                {
                    var span = segment.Span;
                    span.CopyTo(_buf.AsSpan(_writePos));
                    _writePos += span.Length;
                }
            }
        }

        /// <summary>
        /// 尝试从缓冲区头部解析并移除所有已完整的 <see cref="HandshakeFragment"/>。
        /// 末尾不足一条消息的字节留在缓冲区中，等待后续 Record 到来后再次调用本方法。
        /// </summary>
        /// <returns>本次消费到的完整 HandshakeFragment 列表（可能为空）。</returns>
        public List<HandshakeFragment> TryConsumeMessages()
        {
            var result = new List<HandshakeFragment>();

            while (Available >= 4)
            {
                // Handshake 消息头：1 byte type + 3 bytes length（大端）
                int msgLen = (_buf[_readPos + 1] << 16)
                           | (_buf[_readPos + 2] << 8)
                           |  _buf[_readPos + 3];
                int totalNeeded = 4 + msgLen;

                if (Available < totalNeeded)
                    break; // 消息体尚未完整到达，等待下一个 Record

                // 将完整消息字节交给解析器（解析器持有该数组的引用，必须独立分配）
                byte[] msgBytes = _buf.AsSpan(_readPos, totalNeeded).ToArray();
                result.Add(TlsHandshakeParser.ParseHandshake(new ReadOnlySequence<byte>(msgBytes)));
                _readPos += totalNeeded;
            }

            // Compact：将已消费字节的位置空间还给缓冲区头部，保持写游标尽量靠前
            Compact();
            return result;
        }

        /// <summary>
        /// 清空缓冲区（例如握手完成后，或会话重置时调用）。
        /// </summary>
        public void Reset()
        {
            _readPos  = 0;
            _writePos = 0;
        }

        // ──────────────────────────────────────────────────────────────────────
        // 内部工具
        // ──────────────────────────────────────────────────────────────────────

        /// <summary>
        /// 将未消费的数据移到缓冲区头部，释放头部已消费的空间。
        /// </summary>
        private void Compact()
        {
            if (_readPos == 0) return;

            int remaining = Available;
            if (remaining > 0)
                Array.Copy(_buf, _readPos, _buf, 0, remaining);

            _writePos = remaining;
            _readPos  = 0;
        }

        /// <summary>
        /// 确保缓冲区有足够空间追加 <paramref name="additional"/> 字节；
        /// 若不足则先 Compact 再按需扩容。
        /// </summary>
        private void EnsureCapacity(int additional)
        {
            if (_buf.Length - _writePos >= additional)
                return;

            // 先 Compact，释放头部已消费空间
            Compact();

            // 若 Compact 后仍不足，则扩容
            if (_buf.Length - _writePos < additional)
            {
                int newSize = Math.Max(_buf.Length * 2, _writePos + additional);
                Array.Resize(ref _buf, newSize);
            }
        }
    }
}
