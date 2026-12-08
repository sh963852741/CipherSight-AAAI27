using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Crypto.Digests;
using Org.BouncyCastle.Crypto.Generators;
using Org.BouncyCastle.Crypto.Macs;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Crypto.Engines;
using Org.BouncyCastle.Crypto.Agreement;
using Org.BouncyCastle.Tls;
using PreciseDecode.TLS.Enums;
using PreciseDecode.TLS.Models;
using System.Buffers.Binary;
using System.Reflection;
using System.Text;

namespace PreciseDecode.TLS
{
    /// <summary>
    /// 提供TLS 1.2和TLS 1.3的密钥派生功能。
    /// </summary>
    internal static class TLSKeyDeriver
    {
        private static readonly Dictionary<ushort, CipherSuiteSpec> tls13Specs = BuildTls13Specs();
        private static readonly Dictionary<ushort, CipherSuiteSpec> tls12Specs = BuildTls12Specs();

        public static CipherSuiteSpec? GetTls13Spec(ushort id) =>
            tls13Specs.TryGetValue(id, out var spec) ? spec : null;
        public static CipherSuiteSpec? GetTls12Spec(ushort id) =>
            tls12Specs.TryGetValue(id, out var spec) ? spec : null;

        public static TLS13TrafficKey? DeriveTls13TrafficKeys(byte[] trafficSecret, ushort cipherSuite)
        {
            var spec = GetTls13Spec(cipherSuite);
            if (spec == null) return null;
            byte[] writeKey = HkdfExpandLabel(trafficSecret, "key", [], spec.KeyLength, spec.Hash);
            byte[] writeIV = HkdfExpandLabel(trafficSecret, "iv", [], spec.WriteIVLength, spec.Hash);
            return new TLS13TrafficKey(writeKey, writeIV);
        }

        public static byte[] HkdfExpandLabel(byte[] secret, string label, byte[] context, int length, TLSHashAlgorithm hash)
        {
            byte[] fullLabel = Encoding.ASCII.GetBytes("tls13 " + label);
            byte[] hkdfLabel = new byte[2 + 1 + fullLabel.Length + 1 + context.Length];
            BinaryPrimitives.WriteUInt16BigEndian(hkdfLabel.AsSpan(0, 2), (ushort)length);
            hkdfLabel[2] = (byte)fullLabel.Length;
            Buffer.BlockCopy(fullLabel, 0, hkdfLabel, 3, fullLabel.Length);
            int offset = 3 + fullLabel.Length;
            hkdfLabel[offset++] = (byte)context.Length;
            Buffer.BlockCopy(context, 0, hkdfLabel, offset, context.Length);
            var hkdf = new HkdfBytesGenerator(CreateDigest(hash));
            hkdf.Init(HkdfParameters.SkipExtractParameters(secret, hkdfLabel));
            byte[] output = new byte[length];
            hkdf.GenerateBytes(output, 0, output.Length);
            return output;
        }

        public static TLS12KeyBlock? DeriveTls12KeyBlock(byte[] masterSecret, byte[] clientRandom, byte[] serverRandom, ushort cipherSuite)
        {
            var spec = GetTls12Spec(cipherSuite);
            if (spec == null) return null;
            int totalLength = 2 * spec.MacKeyLength + 2 * spec.KeyLength + 2 * spec.WriteIVLength;
            byte[] seed = Concat(serverRandom, clientRandom);
            byte[] keyBlock = TLS12PRF(masterSecret, "key expansion", seed, totalLength, spec.Hash);
            int off = 0;
            return new TLS12KeyBlock(
                Take(keyBlock, ref off, spec.MacKeyLength), Take(keyBlock, ref off, spec.MacKeyLength),
                Take(keyBlock, ref off, spec.KeyLength), Take(keyBlock, ref off, spec.KeyLength),
                Take(keyBlock, ref off, spec.WriteIVLength), Take(keyBlock, ref off, spec.WriteIVLength));
        }

        public static byte[] TLS12PRF(byte[] secret, string label, byte[] seed, int length, TLSHashAlgorithm hash)
        {
            byte[] labelAndSeed = Concat(Encoding.ASCII.GetBytes(label), seed);
            return PHash(secret, labelAndSeed, length, hash);
        }

        private static byte[] PHash(byte[] secret, byte[] seed, int length, TLSHashAlgorithm hash)
        {
            byte[] output = new byte[length];
            byte[] a = Hmac(secret, seed, hash);
            int offset = 0;
            while (offset < length)
            {
                byte[] chunk = Hmac(secret, Concat(a, seed), hash);
                int copyLen = Math.Min(chunk.Length, length - offset);
                Buffer.BlockCopy(chunk, 0, output, offset, copyLen);
                offset += copyLen;
                a = Hmac(secret, a, hash);
            }
            return output;
        }

        private static byte[] Hmac(byte[] key, byte[] data, TLSHashAlgorithm hash)
        {
            var hmac = new HMac(CreateDigest(hash));
            hmac.Init(new KeyParameter(key));
            hmac.BlockUpdate(data, 0, data.Length);
            byte[] output = new byte[hmac.GetMacSize()];
            hmac.DoFinal(output, 0);
            return output;
        }

        internal static IDigest CreateDigest(TLSHashAlgorithm hash) => hash switch
        {
            TLSHashAlgorithm.Md5 => new MD5Digest(),
            TLSHashAlgorithm.Sha1 => new Sha1Digest(),
            TLSHashAlgorithm.Sha256 => new Sha256Digest(),
            TLSHashAlgorithm.Sha384 => new Sha384Digest(),
            TLSHashAlgorithm.Sha512 => new Sha512Digest(),
            TLSHashAlgorithm.Sm3 => new SM3Digest(),
            _ => throw new NotSupportedException($"Unsupported hash: {hash}")
        };

        private static byte[] Take(byte[] source, ref int offset, int length)
        {
            byte[] result = new byte[length];
            if (length > 0) { Buffer.BlockCopy(source, offset, result, 0, length); offset += length; }
            return result;
        }

        internal static byte[] Concat(byte[] a, byte[] b)
        {
            byte[] output = new byte[a.Length + b.Length];
            Buffer.BlockCopy(a, 0, output, 0, a.Length);
            Buffer.BlockCopy(b, 0, output, a.Length, b.Length);
            return output;
        }

        /// <summary>
        /// 对TLS 1.3的密码套件（5种）进行硬编码
        /// </summary>
        /// <returns>编号-->CipherSuiteSpec的字典</returns>
        private static Dictionary<ushort, CipherSuiteSpec> BuildTls13Specs()
        {
            var map = new Dictionary<ushort, CipherSuiteSpec>();
            void Add(
                ushort id,
                string name,
                TLSAEADAlgorithm aead,
                TLSHashAlgorithm hash, 
                int kl, int il, int nl, int tl, int ml) =>
                map[id] = new CipherSuiteSpec(id, name, aead, hash, TLSHashAlgorithm.None, kl, il, nl, tl, ml);
            Add(0x1301, "TLS_AES_128_GCM_SHA256", TLSAEADAlgorithm.AesGcm, TLSHashAlgorithm.Sha256, 16, 12, 0, 16, 0);
            Add(0x1302, "TLS_AES_256_GCM_SHA384", TLSAEADAlgorithm.AesGcm, TLSHashAlgorithm.Sha384, 32, 12, 0, 16, 0);
            Add(0x1303, "TLS_CHACHA20_POLY1305_SHA256", TLSAEADAlgorithm.ChaCha20Poly1305, TLSHashAlgorithm.Sha256, 32, 12, 0, 16, 0);
            Add(0x1304, "TLS_AES_128_CCM_SHA256", TLSAEADAlgorithm.AesCcm, TLSHashAlgorithm.Sha256, 16, 12, 0, 16, 0);
            Add(0x1305, "TLS_AES_128_CCM_8_SHA256", TLSAEADAlgorithm.AesCcm8, TLSHashAlgorithm.Sha256, 16, 12, 0, 8, 0);
            return map;
        }

        /// <summary>
        /// 构建TLS 1.2的密码套件规格表。
        /// 通过反射读取<see cref="Org.BouncyCastle.Tls.CipherSuite"/>类中的常量，解析出套件名称与算法信息，
        /// 构建<see cref="CipherSuiteSpec"/>对象。
        /// </summary>
        /// <returns>编号-->CipherSuiteSpec的字典</returns>
        private static Dictionary<ushort, CipherSuiteSpec> BuildTls12Specs()
        {
            var map = new Dictionary<ushort, CipherSuiteSpec>();
            foreach (FieldInfo field in typeof(CipherSuite).GetFields(BindingFlags.Public | BindingFlags.Static | BindingFlags.FlattenHierarchy))
            {
                if (field.FieldType != typeof(int) || !field.IsLiteral) continue;
                string name = field.Name;
                int raw = (int)field.GetRawConstantValue()!;
                if (raw < 0 || raw > 0xFFFF) continue;
                ushort id = (ushort)raw;
                if (map.ContainsKey(id) || id is >= 0x1301 and <= 0x1305) continue;
                if (TryBuildTLS12Spec(id, name, out var spec)) map[spec!.Id] = spec;
            }
            return map;
        }

        private static bool TryBuildTLS12Spec(ushort id, string name, out CipherSuiteSpec? spec)
        {
            spec = null;
            if (!name.StartsWith("TLS_") || name.EndsWith("_SCSV")) return false;
            if (!TryGetBulk(name, out var aead, out int kl, out int il, out int nl, out int tl, out bool isAead)) return false;
            // TLS 1.2: non-AEAD suites need a separate MAC key.
            int mkl = isAead ? 0 : GetMacLen(name);
            TLSHashAlgorithm prfHash = name.EndsWith("_SHA384") ? TLSHashAlgorithm.Sha384 : TLSHashAlgorithm.Sha256;
            TLSHashAlgorithm macHash = isAead ? TLSHashAlgorithm.None : GetMacHash(name);
            spec = new CipherSuiteSpec(id, name, aead, prfHash, macHash, kl, il, nl, tl, mkl);
            return true;
        }

        /// <summary>
        /// 从 TLS 1.2 套件名称中解析出对称加密/AEAD 规格与各长度字段。
        /// </summary>
        /// <param name="n">套件名称（如 "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256"）。</param>
        /// <param name="a">解析出的 AEAD/对称算法类型。</param>
        /// <param name="kl">写密钥长度（字节）。</param>
        /// <param name="il">固定/隐式 IV 长度（字节）。</param>
        /// <param name="nl">显式 Nonce 长度（字节）。</param>
        /// <param name="tl">AEAD 认证标签长度（字节）。</param>
        /// <param name="isA">是否为 AEAD 套件。</param>
        /// <returns>能解析出规格时返回 true，否则返回 false。</returns>
        private static bool TryGetBulk(string n, out TLSAEADAlgorithm a, out int kl, out int il, out int nl, out int tl, out bool isA)
        {
            a = TLSAEADAlgorithm.None; kl = 0; il = 0; nl = 0; tl = 0; isA = false;
            // kl: key length, il: fixed IV length, nl: explicit nonce length, tl: AEAD tag length (bytes).
            if (n.Contains("_WITH_AES_128_GCM_")) { a = TLSAEADAlgorithm.AesGcm; kl = 16; il = 4; nl = 8; tl = 16; isA = true; return true; }
            if (n.Contains("_WITH_AES_256_GCM_")) { a = TLSAEADAlgorithm.AesGcm; kl = 32; il = 4; nl = 8; tl = 16; isA = true; return true; }
            if (n.Contains("_WITH_AES_128_CCM_8")) { a = TLSAEADAlgorithm.AesCcm8; kl = 16; il = 4; nl = 8; tl = 8; isA = true; return true; }
            if (n.Contains("_WITH_AES_256_CCM_8")) { a = TLSAEADAlgorithm.AesCcm8; kl = 32; il = 4; nl = 8; tl = 8; isA = true; return true; }
            if (n.Contains("_WITH_AES_128_CCM")) { a = TLSAEADAlgorithm.AesCcm; kl = 16; il = 4; nl = 8; tl = 16; isA = true; return true; }
            if (n.Contains("_WITH_AES_256_CCM")) { a = TLSAEADAlgorithm.AesCcm; kl = 32; il = 4; nl = 8; tl = 16; isA = true; return true; }
            if (n.Contains("_WITH_CHACHA20_POLY1305_")) { a = TLSAEADAlgorithm.ChaCha20Poly1305; kl = 32; il = 12; nl = 0; tl = 16; isA = true; return true; }
            if (n.Contains("_WITH_AES_128_CBC_")) { kl = 16; nl = 16; return true; }
            if (n.Contains("_WITH_AES_256_CBC_")) { kl = 32; nl = 16; return true; }
            if (n.Contains("_WITH_3DES_EDE_CBC_")) { kl = 24; nl = 8; return true; }
            if (n.Contains("_WITH_CAMELLIA_128_CBC_")) { kl = 16; nl = 16; return true; }
            if (n.Contains("_WITH_CAMELLIA_256_CBC_")) { kl = 32; nl = 16; return true; }
            if (n.Contains("_WITH_ARIA_128_CBC_")) { kl = 16; nl = 16; return true; }
            if (n.Contains("_WITH_ARIA_256_CBC_")) { kl = 32; nl = 16; return true; }
            if (n.Contains("_WITH_SEED_CBC_")) { kl = 16; nl = 16; return true; }
            if (n.Contains("_WITH_RC4_128_")) { kl = 16; nl = 0; return true; }
            if (n.Contains("_WITH_NULL_")) { kl = 0; nl = 0; return true; }
            return false;
        }

        private static int GetMacLen(string n)
        {
            if (n.EndsWith("_MD5")) return 16;
            if (n.EndsWith("_SHA") || n.EndsWith("_SHA1")) return 20;
            if (n.EndsWith("_SHA256")) return 32;
            if (n.EndsWith("_SHA384")) return 48;
            return 0;
        }

        private static TLSHashAlgorithm GetMacHash(string n)
        {
            if (n.EndsWith("_MD5")) return TLSHashAlgorithm.Md5;
            if (n.EndsWith("_SHA") || n.EndsWith("_SHA1")) return TLSHashAlgorithm.Sha1;
            if (n.EndsWith("_SHA256")) return TLSHashAlgorithm.Sha256;
            if (n.EndsWith("_SHA384")) return TLSHashAlgorithm.Sha384;
            return TLSHashAlgorithm.None;
        }
    }
}
