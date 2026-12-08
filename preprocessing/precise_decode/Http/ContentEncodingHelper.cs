using Serilog;
using System.IO.Compression;

namespace PreciseDecode.HTTP
{
    /// <summary>
    /// 根据 <see cref="HttpMessage.ContentEncoding"/> 对 <see cref="HttpMessage.Body"/> 做解压，
    /// 结果写入 <see cref="HttpMessage.DecompressedBody"/>。
    /// <para>
    /// 支持的编码：gzip、deflate、br、identity（直通）；
    /// 多值（如 "gzip, br"）按从右到左依次解一层，
    /// 任一层失败则 <see cref="HttpMessage.DecompressedBody"/> 保持 <see langword="null"/> 并打印警告。
    /// </para>
    /// <para>
    /// 设计原则：不为性能优化，使用普通 <see cref="MemoryStream"/>，
    /// 每解一层产生一份新的 <c>byte[]</c>，便于排查与调试。
    /// </para>
    /// </summary>
    internal static class ContentEncodingHelper
    {
        public static void TryDecompress(HttpMessage msg)
        {
            if (msg.Body is null || msg.Body.Length == 0)
            {
                msg.DecompressedBody = msg.Body;
                return;
            }

            string? raw = msg.ContentEncoding?.Trim();
            if (string.IsNullOrEmpty(raw) ||
                string.Equals(raw, "identity", StringComparison.OrdinalIgnoreCase))
            {
                msg.DecompressedBody = msg.Body;
                return;
            }

            // 多编码层：HTTP 规定按应用顺序写在 Content-Encoding 中，解码反向。
            string[] layers = raw.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
            byte[] current  = msg.Body;
            try
            {
                for (int i = layers.Length - 1; i >= 0; i--)
                {
                    current = DecompressOne(current, layers[i].ToLowerInvariant());
                }
                msg.DecompressedBody = current;
            }
            catch (Exception ex)
            {
                Log.Warning($"[HTTP] Content-Encoding 解压失败 (encoding={raw}, bodyLen={msg.Body.Length}): {ex.Message}");
                msg.DecompressedBody = null;
            }
        }

        private static byte[] DecompressOne(byte[] data, string encoding)
        {
            switch (encoding)
            {
                case "gzip":
                case "x-gzip":
                    return DecompressStream(data, src => new GZipStream(src, CompressionMode.Decompress, leaveOpen: false));

                case "deflate":
                    // 部分服务器发的 deflate 不带 zlib 头。先按 zlib 试，失败回退为 raw deflate。
                    return TryDeflateBothFlavors(data);

                case "br":
                    return DecompressStream(data, src => new BrotliStream(src, CompressionMode.Decompress, leaveOpen: false));

                case "identity":
                    return data;

                default:
                    throw new NotSupportedException($"Unsupported Content-Encoding: {encoding}");
            }
        }

        private static byte[] DecompressStream(byte[] data, Func<Stream, Stream> wrap)
        {
            using var src = new MemoryStream(data);
            using var dec = wrap(src);
            using var dst = new MemoryStream(capacity: data.Length * 2);
            dec.CopyTo(dst);
            return dst.ToArray();
        }

        private static byte[] TryDeflateBothFlavors(byte[] data)
        {
            // zlib 头：0x78 0x{01,5e,9c,da}
            bool likelyZlib = data.Length >= 2 && data[0] == 0x78;
            try
            {
                if (likelyZlib)
                {
                    return DecompressStream(data, src =>
                        new ZLibStream(src, CompressionMode.Decompress, leaveOpen: false));
                }
            }
            catch { /* 回退尝试 raw deflate */ }

            return DecompressStream(data, src =>
                new DeflateStream(src, CompressionMode.Decompress, leaveOpen: false));
        }
    }
}
