using PreciseDecode.TLS.Enums;

namespace PreciseDecode.TLS
{
    /// <summary>
    /// 抽象 TLS 密钥材料来源（通常是 SSLKEYLOGFILE，但允许其他注入方式，便于测试）。
    /// </summary>
    internal interface IKeyMaterialStore
    {
        /// <summary>
        /// 查询指定 (label, clientRandom) 对应的 secret。
        /// </summary>
        /// <returns>找到返回 true，<paramref name="secret"/> 指向原始字节；否则返回 false。</returns>
        bool TryGetSecret(SSLKeyLogLabel label, byte[] clientRandom, out byte[] secret);
    }

    /// <summary>
    /// 基于 <see cref="TLSKeyLogParser"/> 的默认实现。
    /// </summary>
    internal sealed class KeyLogMaterialStore : IKeyMaterialStore
    {
        private readonly TLSKeyLogParser _parser;

        public KeyLogMaterialStore(TLSKeyLogParser parser)
        {
            _parser = parser;
        }

        public bool TryGetSecret(SSLKeyLogLabel label, byte[] clientRandom, out byte[] secret)
        {
            byte[]? found = _parser.FindEntry(label, clientRandom)?.Secret;
            if (found is null)
            {
                secret = [];
                return false;
            }

            secret = found;
            return true;
        }
    }
}
