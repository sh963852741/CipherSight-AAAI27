using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Crypto.Engines;
using Org.BouncyCastle.Crypto.Modes;
using Org.BouncyCastle.Crypto.Parameters;
using PreciseDecode.TLS.Enums;
using PreciseDecode.TLS.Models;
using System.Buffers;
using System.Buffers.Binary;
using System.Security.Cryptography;

namespace PreciseDecode.TLS
{
    /// <summary>
    /// TLS 记录层解密工具类。
    /// <para>支持 TLS 1.3 AEAD（GCM/CCM/ChaCha20-Poly1305）以及 TLS 1.2 的 AEAD 与 CBC（MAC-then-encrypt）解密。</para>
    /// </summary>
    internal static class TLSDecryptor
    {
        #region Nonce Construction
        /// <summary>
        /// TLS 1.3 / ChaCha20-Poly1305（TLS 1.2）中使用的 nonce 构造：write_iv 与 64-bit 序列号异或。
        /// </summary>
        /// <param name="writeIv">Traffic Secret 派生出的 write_iv。</param>
        /// <param name="sequenceNumber">记录层序列号（从 0 开始）。</param>
        /// <returns>计算得到的 nonce。</returns>
        public static byte[] NonceXorSequenceNumber(byte[] writeIv, ulong sequenceNumber)
        {
            byte[] paddedSeq = new byte[writeIv.Length];
            BinaryPrimitives.WriteUInt64BigEndian(paddedSeq.AsSpan(writeIv.Length - 8, 8), sequenceNumber);
            byte[] nonce = new byte[writeIv.Length];
            for (int i = 0; i < writeIv.Length; i++) nonce[i] = (byte)(writeIv[i] ^ paddedSeq[i]);
            return nonce;
        }

        /// <summary>
        /// TLS 1.2 AES-GCM 的 nonce 构造：固定 IV(4 bytes) + 显式随机数/序列号(8 bytes)。
        /// </summary>
        /// <param name="writeIv">key block 派生出的固定 IV（通常为 4 字节）。</param>
        /// <param name="explicitNonce">记录内携带的显式 nonce（8 字节）。</param>
        /// <returns>12 字节 nonce。</returns>
        public static byte[] TLS12AESGCMNonce(byte[] writeIv, byte[] explicitNonce)
        {
            byte[] nonce = new byte[12];
            Buffer.BlockCopy(writeIv, 0, nonce, 0, 4);
            Buffer.BlockCopy(explicitNonce, 0, nonce, 4, 8);
            return nonce;
        }
        #endregion  

        #region AAD Construction
        /// <summary>
        /// 构造 TLS 1.2 AEAD / MAC 计算所需的 AAD（序列号 + type + version + length）。
        /// </summary>
        /// <param name="seqNum">记录层序列号。</param>
        /// <param name="contentType">记录层 ContentType。</param>
        /// <param name="version">记录层版本（TLS 1.2 为 0x0303）。</param>
        /// <param name="plaintextLen">明文长度（不含显式 nonce、tag、MAC、padding）。</param>
        /// <returns>长度为 13 的 AAD。</returns>
        public static byte[] BuildTLS12AAD(ulong seqNum, byte contentType, ushort version, ushort plaintextLen)
        {
            byte[] aad = new byte[13];
            BinaryPrimitives.WriteUInt64BigEndian(aad.AsSpan(0, 8), seqNum);
            aad[8] = contentType;
            BinaryPrimitives.WriteUInt16BigEndian(aad.AsSpan(9, 2), version);
            BinaryPrimitives.WriteUInt16BigEndian(aad.AsSpan(11, 2), plaintextLen);
            return aad;
        }

        /// <summary>
        /// 构造 TLS 1.3 记录层 AEAD 所需的 AAD（type + legacy_version + length）。
        /// </summary>
        /// <param name="contentType">外层记录层 ContentType（通常为 ApplicationData=23）。</param>
        /// <param name="legacyVersion">legacy_record_version（通常为 0x0303）。</param>
        /// <param name="encryptedLen">加密片段长度（含 tag）。</param>
        /// <returns>长度为 5 的 AAD。</returns>
        public static byte[] BuildTLS13AAD(byte contentType, ushort legacyVersion, ushort encryptedLen)
        {
            byte[] aad = new byte[5];
            aad[0] = contentType;
            BinaryPrimitives.WriteUInt16BigEndian(aad.AsSpan(1, 2), legacyVersion);
            BinaryPrimitives.WriteUInt16BigEndian(aad.AsSpan(3, 2), encryptedLen);
            return aad;
        }
        #endregion

        #region Decryption
        /// <summary>
        /// 尝试解密 TLS 1.2 记录片段。
        /// <para>会根据 <paramref name="spec"/> 判断使用 AEAD（GCM/CCM/ChaCha20-Poly1305）或 CBC（MAC-then-encrypt）。</para>
        /// </summary>
        /// <param name="spec">由协商的 CipherSuite 推导出的参数规格。</param>
        /// <param name="encryptionKey">方向对应的加密密钥（client_write_key / server_write_key）。</param>
        /// <param name="writeIv">方向对应的 IV（AEAD 固定 IV 或 CBC 隐式 IV）。</param>
        /// <param name="macKey">方向对应的 MAC 密钥（CBC/非 AEAD 才会使用）。</param>
        /// <param name="seqNum">记录层序列号。</param>
        /// <param name="contentType">真实的明文 ContentType。</param>
        /// <param name="version">记录层版本（TLS 1.2 为 0x0303）。</param>
        /// <param name="recordFragment">记录层 fragment（不含 record header）。</param>
        /// <param name="plaintext">输出：解密得到的明文（不包含 MAC/padding）。</param>
        /// <param name="error">输出：失败原因。</param>
        /// <returns>解密成功返回 true，否则 false。</returns>
        public static bool TryDecryptTLS12Ciphertext(CipherSuiteSpec spec, byte[] encryptionKey, byte[] writeIv, byte[] macKey,
            ulong seqNum, byte contentType, ushort version, ReadOnlySequence<byte> recordFragment,
            out byte[] plaintext, out string? error)
        {
            plaintext = [];
            error = null;

            // AEAD
            if (spec.Aead != TLSAEADAlgorithm.None)
            {
                try
                {
                    long ptLenLong = recordFragment.Length - spec.ExplicitNonceLength - spec.TagLength;
                    if (ptLenLong < 0 || ptLenLong > ushort.MaxValue)
                    {
                        error = "Record fragment too short";
                        return false;
                    }

                    byte[] aad = BuildTLS12AAD(seqNum, contentType, version, (ushort)ptLenLong);
                    return TryDecryptTLS12(spec, encryptionKey, writeIv, seqNum, aad, recordFragment, out plaintext, out error);
                }
                catch (Exception ex)
                {
                    error = ex.Message;
                    return false;
                }
            }

            // TLS 1.2 CBC/stream (MAC-then-encrypt)
            try
            {
                if (spec.MacKeyLength <= 0 || spec.MacHash == TLSHashAlgorithm.None)
                {
                    error = "Missing MAC parameters for non-AEAD cipher suite";
                    return false;
                }

                if (spec.KeyLength <= 0)
                {
                    error = "Unsupported bulk cipher (no encryption key)";
                    return false;
                }

                // For TLS 1.2 CBC with explicit IV, the fragment starts with IV (block size)
                byte[] fragment = recordFragment.ToArray();
                int offset = 0;
                byte[] iv = writeIv;
                if (spec.ExplicitNonceLength > 0)
                {
                    if (fragment.Length < spec.ExplicitNonceLength)
                    {
                        error = "Record fragment too short (missing explicit IV)";
                        return false;
                    }
                    iv = fragment[..spec.ExplicitNonceLength];
                    offset = spec.ExplicitNonceLength;
                }

                byte[] ciphertext = fragment[offset..];

                byte[] decrypted = spec.Name.Contains("_3DES_EDE_CBC_")
                    ? DecryptTLS12CBC3Des(encryptionKey, iv, ciphertext)
                    : DecryptTLS12CBCAes(encryptionKey, iv, ciphertext);

                if (!TryRemoveTLS12CBCPadding(decrypted, out byte[] noPad, out string? padErr))
                {
                    error = padErr;
                    return false;
                }

                if (noPad.Length < spec.MacKeyLength)
                {
                    error = "Decrypted plaintext too short for MAC";
                    return false;
                }

                int msgLen = noPad.Length - spec.MacKeyLength;
                byte[] msg = noPad[..msgLen];
                byte[] mac = noPad[msgLen..];

                byte[] macInputHeader = new byte[13];
                BinaryPrimitives.WriteUInt64BigEndian(macInputHeader.AsSpan(0, 8), seqNum);
                macInputHeader[8] = contentType;
                BinaryPrimitives.WriteUInt16BigEndian(macInputHeader.AsSpan(9, 2), version);
                if (msgLen > ushort.MaxValue)
                {
                    error = "Plaintext too long";
                    return false;
                }
                BinaryPrimitives.WriteUInt16BigEndian(macInputHeader.AsSpan(11, 2), (ushort)msgLen);

                byte[] macData = new byte[macInputHeader.Length + msg.Length];
                Buffer.BlockCopy(macInputHeader, 0, macData, 0, macInputHeader.Length);
                Buffer.BlockCopy(msg, 0, macData, macInputHeader.Length, msg.Length);

                byte[] expectedMac = ComputeHmac(spec.MacHash, macKey, macData);
                if (!CryptographicOperations.FixedTimeEquals(expectedMac, mac))
                {
                    error = "Bad MAC";
                    return false;
                }

                plaintext = msg;
                return true;
            }
            catch (Exception ex)
            {
                error = ex.Message;
                return false;
            }
        }

        /// <summary>
        /// 尝试解密 TLS 1.2 的 AEAD 记录片段（仅 AEAD）。
        /// </summary>
        /// <param name="spec">协商套件规格（必须是 AEAD）。</param>
        /// <param name="key">方向对应的加密密钥。</param>
        /// <param name="writeIv">方向对应的 write_iv（固定 IV）。</param>
        /// <param name="seqNum">记录层序列号。</param>
        /// <param name="aad">TLS 1.2 AAD。</param>
        /// <param name="recordFragment">记录层 fragment（通常包含显式 nonce + ciphertext + tag）。</param>
        /// <param name="plaintext">输出：明文。</param>
        /// <param name="error">输出：失败原因。</param>
        /// <returns>解密成功返回 true，否则 false。</returns>
        public static bool TryDecryptTLS12(CipherSuiteSpec spec, byte[] key, byte[] writeIv, ulong seqNum, byte[] aad,
            ReadOnlySequence<byte> recordFragment, out byte[] plaintext, out string? error)
        {
            plaintext = [];
            error = null;

            if (spec.Aead == TLSAEADAlgorithm.None)
            {
                error = "Non-AEAD cipher suites are not supported";
                return false;
            }

            try
            {
                byte[] fragment = recordFragment.ToArray();
                if (fragment.Length < spec.ExplicitNonceLength + spec.TagLength)
                {
                    error = "Record fragment too short";
                    return false;
                }

                ReadOnlySpan<byte> span = fragment;
                ReadOnlySpan<byte> explicitNonce = spec.ExplicitNonceLength > 0 ? span[..spec.ExplicitNonceLength] : [];
                byte[] cipherTextWithTag = span[spec.ExplicitNonceLength..].ToArray();

                byte[] nonce = spec.Aead == TLSAEADAlgorithm.ChaCha20Poly1305
                    ? NonceXorSequenceNumber(writeIv, seqNum)
                    : explicitNonce.Length > 0 ? Concat(writeIv, explicitNonce) : writeIv;

                plaintext = DecryptAead(spec.Aead, key, nonce, aad, cipherTextWithTag, spec.TagLength);
                return true;
            }
            catch (Exception ex)
            {
                error = ex.Message;
                return false;
            }
        }

        /// <summary>
        /// 尝试解密 TLS 1.3 记录片段（AEAD）。
        /// </summary>
        /// <param name="spec">协商套件规格（TLS 1.3 必须是 AEAD）。</param>
        /// <param name="key">方向对应的加密密钥。</param>
        /// <param name="writeIv">方向对应的 write_iv。</param>
        /// <param name="seqNum">记录层序列号。</param>
        /// <param name="aad">TLS 1.3 AAD。</param>
        /// <param name="encryptedFragment">记录层 fragment（ciphertext + tag）。</param>
        /// <param name="plaintext">输出：明文。</param>
        /// <param name="error">输出：失败原因。</param>
        /// <returns>解密成功返回 true，否则 false。</returns>
        public static bool TryDecryptTLS13(CipherSuiteSpec spec, byte[] key, byte[] writeIv, ulong seqNum, byte[] aad,
            ReadOnlySequence<byte> encryptedFragment, out byte[] plaintext, out string? error)
        {
            plaintext = [];
            error = null;

            if (spec.Aead == TLSAEADAlgorithm.None)
            {
                error = "Non-AEAD cipher suites are not supported";
                return false;
            }

            try
            {
                byte[] cipherTextWithTag = encryptedFragment.ToArray();
                byte[] nonce = NonceXorSequenceNumber(writeIv, seqNum);
                plaintext = DecryptAead(spec.Aead, key, nonce, aad, cipherTextWithTag, spec.TagLength);
                return true;
            }
            catch (Exception ex)
            {
                error = ex.Message;
                return false;
            }
        }

        /// <summary>
        /// 兼容旧实现：TLS 1.2 AES-GCM 解密（固定 8 字节显式 nonce + 16 字节 tag）。
        /// </summary>
        /// <remarks>
        /// 新代码应优先使用 <see cref="TryDecryptTLS12Ciphertext"/> 或 <see cref="TryDecryptTLS12"/>。
        /// </remarks>
        [Obsolete("Use TryDecryptTLS12Ciphertext instead.")]
        public static byte[] DecryptTLS12AESGCM(byte[] key, byte[] iv, byte[] aad, ReadOnlySequence<byte> recordFragment)
        {
            byte[] fragment = recordFragment.ToArray();
            byte[] explicitNonce = fragment[..8];
            byte[] cipherTextWithTag = fragment[8..];
            byte[] nonce = TLS12AESGCMNonce(iv, explicitNonce);
            return DecryptAESGCM(key, nonce, aad, cipherTextWithTag, 16);
        }

        /// <summary>
        /// 兼容旧实现：TLS 1.3 AES-GCM 解密（tag 默认 16 字节）。
        /// </summary>
        /// <remarks>
        /// 新代码应优先使用 <see cref="TryDecryptTLS13"/>。
        /// </remarks>
        [Obsolete("Use TryDecryptTLS13 instead.")]
        public static byte[] DecryptTLS13AESGCM(byte[] key, byte[] writeIv, ulong seqNum, byte[] aad,
            ReadOnlySequence<byte> encryptedFragment, int tagLength = 16)
        {
            byte[] cipherTextWithTag = encryptedFragment.ToArray();
            byte[] nonce = NonceXorSequenceNumber(writeIv, seqNum);
            return DecryptAESGCM(key, nonce, aad, cipherTextWithTag, tagLength);
        }

        /// <summary>
        /// 使用 BouncyCastle 的 AES-GCM 解密。
        /// </summary>
        private static byte[] DecryptAESGCM(byte[] key, byte[] nonce, byte[] aad, byte[] cipherTextWithTag, int tagLen)
        {
            var cipher = new GcmBlockCipher(new AesEngine());
            cipher.Init(false, new AeadParameters(new KeyParameter(key), tagLen * 8, nonce, aad));
            byte[] output = new byte[cipher.GetOutputSize(cipherTextWithTag.Length)];
            int len = cipher.ProcessBytes(cipherTextWithTag, 0, cipherTextWithTag.Length, output, 0);
            len += cipher.DoFinal(output, len);
            if (len == output.Length) return output;
            byte[] plaintext = new byte[len];
            Buffer.BlockCopy(output, 0, plaintext, 0, len);
            return plaintext;
        }

        /// <summary>
        /// 使用指定 AEAD 算法进行解密（GCM/CCM/ChaCha20-Poly1305）。
        /// </summary>
        private static byte[] DecryptAead(TLSAEADAlgorithm algorithm, byte[] key, byte[] nonce, byte[] aad, byte[] cipherTextWithTag, int tagLen)
        {
            IAeadCipher cipher = CreateAeadCipher(algorithm);
            cipher.Init(false, new AeadParameters(new KeyParameter(key), tagLen * 8, nonce, aad));
            byte[] output = new byte[cipher.GetOutputSize(cipherTextWithTag.Length)];
            int len = cipher.ProcessBytes(cipherTextWithTag, 0, cipherTextWithTag.Length, output, 0);
            len += cipher.DoFinal(output, len);
            if (len == output.Length) return output;
            byte[] plaintext = new byte[len];
            Buffer.BlockCopy(output, 0, plaintext, 0, len);
            return plaintext;
        }

        /// <summary>
        /// 根据协商的 AEAD 算法创建对应的 BouncyCastle AEAD cipher。
        /// </summary>
        private static IAeadCipher CreateAeadCipher(TLSAEADAlgorithm algorithm) => algorithm switch
        {
            TLSAEADAlgorithm.AesGcm => new GcmBlockCipher(new AesEngine()),
            TLSAEADAlgorithm.AesCcm => new CcmBlockCipher(new AesEngine()),
            TLSAEADAlgorithm.AesCcm8 => new CcmBlockCipher(new AesEngine()),
            TLSAEADAlgorithm.ChaCha20Poly1305 => new Org.BouncyCastle.Crypto.Modes.ChaCha20Poly1305(),
            _ => throw new NotSupportedException($"Unsupported AEAD: {algorithm}"),
        };

        /// <summary>
        /// 移除 TLS 1.2 CBC 的 padding（最后一个字节为 padding 长度，padding 字节均等于该长度）。
        /// </summary>
        /// <param name="decrypted">CBC 解密后的原始数据（包含 padding）。</param>
        /// <param name="noPad">输出：移除 padding 后的数据（通常为 明文 + MAC）。</param>
        /// <param name="error">输出：失败原因。</param>
        /// <returns>成功返回 true，否则 false。</returns>
        private static bool TryRemoveTLS12CBCPadding(byte[] decrypted, out byte[] noPad, out string? error)
        {
            noPad = [];
            error = null;

            if (decrypted.Length == 0)
            {
                error = "Empty decrypted data";
                return false;
            }

            int padLen = decrypted[^1];
            int totalPad = padLen + 1;
            if (totalPad > decrypted.Length)
            {
                error = "Invalid padding";
                return false;
            }

            // Validate all padding bytes are equal to padLen
            for (int i = decrypted.Length - totalPad; i < decrypted.Length; i++)
            {
                if (decrypted[i] != (byte)padLen)
                {
                    error = "Invalid padding";
                    return false;
                }
            }

            int newLen = decrypted.Length - totalPad;
            noPad = new byte[newLen];
            Buffer.BlockCopy(decrypted, 0, noPad, 0, newLen);
            return true;
        }

        /// <summary>
        /// TLS 1.2 AES-CBC 解密（不做 padding 处理）。
        /// </summary>
        private static byte[] DecryptTLS12CBCAes(byte[] key, byte[] iv, byte[] ciphertext)
        {
            using var aes = Aes.Create();
            aes.Mode = CipherMode.CBC;
            aes.Padding = PaddingMode.None;
            aes.Key = key;
            aes.IV = iv;
            using ICryptoTransform dec = aes.CreateDecryptor();
            return dec.TransformFinalBlock(ciphertext, 0, ciphertext.Length);
        }

        /// <summary>
        /// TLS 1.2 3DES-CBC 解密（不做 padding 处理）。
        /// </summary>
        private static byte[] DecryptTLS12CBC3Des(byte[] key, byte[] iv, byte[] ciphertext)
        {
            using var tdes = TripleDES.Create();
            tdes.Mode = CipherMode.CBC;
            tdes.Padding = PaddingMode.None;
            tdes.Key = key;
            tdes.IV = iv;
            using ICryptoTransform dec = tdes.CreateDecryptor();
            return dec.TransformFinalBlock(ciphertext, 0, ciphertext.Length);
        }

        /// <summary>
        /// 计算 HMAC（用于 TLS 1.2 CBC/非 AEAD 的 MAC 校验）。
        /// </summary>
        /// <param name="macHash">MAC 哈希算法。</param>
        /// <param name="key">MAC key（client_write_mac_key / server_write_mac_key）。</param>
        /// <param name="data">需要参与 HMAC 的数据。</param>
        /// <returns>计算出的 MAC。</returns>
        private static byte[] ComputeHmac(TLSHashAlgorithm macHash, byte[] key, byte[] data)
        {
            using HMAC h = macHash switch
            {
                TLSHashAlgorithm.Md5 => new HMACMD5(key),
                TLSHashAlgorithm.Sha1 => new HMACSHA1(key),
                TLSHashAlgorithm.Sha256 => new HMACSHA256(key),
                TLSHashAlgorithm.Sha384 => new HMACSHA384(key),
                TLSHashAlgorithm.Sha512 => new HMACSHA512(key),
                _ => throw new NotSupportedException($"Unsupported MAC hash: {macHash}"),
            };
            return h.ComputeHash(data);
        }

        /// <summary>
        /// 拼接字节数组（用于构造 AEAD nonce）。
        /// </summary>
        private static byte[] Concat(byte[] a, ReadOnlySpan<byte> b)
        {
            byte[] output = new byte[a.Length + b.Length];
            Buffer.BlockCopy(a, 0, output, 0, a.Length);
            b.CopyTo(output.AsSpan(a.Length));
            return output;
        }
        #endregion
    }
}
