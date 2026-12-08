using PreciseDecode.Core;
using PreciseDecode.TLS.Enums;
using PreciseDecode.TLS.Models;
using Serilog;
using SerilogLog = Serilog.Log;
using System.Buffers;

namespace PreciseDecode.TLS
{
    // This component exists only in annotated mode, after the outer record is observed.
    internal sealed class TLSSessionProcessor
    {
        private static readonly ILogger Log = SerilogLog.ForContext<TLSSessionProcessor>();
        private readonly TLSSessionState _state = new();
        private readonly TlsHandshakeCoordinator _handshake;

        public TLSSessionProcessor(TLSKeyLogParser keyLogParser)
            : this(new KeyLogMaterialStore(keyLogParser))
        {
        }

        public TLSSessionProcessor(IKeyMaterialStore keyMaterialStore)
        {
            var scheduler = new TlsKeyScheduler(keyMaterialStore, _state);
            _handshake = new TlsHandshakeCoordinator(_state, scheduler);
        }

        public TLSSessionState State => _state;

        public event Action<Direction, byte[], EncryptedRecordInfo>? OnApplicationData;

        public void ProcessRecord(TLSRecord record, Direction direction, EncryptedRecordInfo info)
        {
            switch (record.ContentType)
            {
                case TLSContentType.Handshake:        ProcessHandshake(record, direction, info); break;
                case TLSContentType.ChangeCipherSpec: ProcessChangeCipherSpec(direction);        break;
                case TLSContentType.ApplicationData:  ProcessApplicationData(record, direction, info); break;
            }
        }

        // ──────────────────────────────────────────────────────────────────────
        // Handshake 分发
        // ──────────────────────────────────────────────────────────────────────

        private void ProcessHandshake(TLSRecord record, Direction direction, EncryptedRecordInfo info)
        {
            // 情形 A：TLS 1.2 加密握手（ChangeCipherSpec 之后的 Finished 等）
            if (_state.NegotiatedVersion == TLSVersion.TLS12)
            {
                var ds = GetDirState(direction);
                if (ds.IsEncrypted)
                {
                    if (record.Fragment is RawHandshakeFragment rawEncHs)
                    {
                        TryDecryptTls12Handshake(rawEncHs, direction, info);
                    }
                    return;
                }
            }

            // 情形 B：明文 Handshake（ClientHello / ServerHello 等）
            if (record.Fragment is not RawHandshakeFragment rawHs) return;
            info.PlaintextLength ??= checked((int)rawHs.Data.Length);
            _handshake.FeedPlaintextHandshake(rawHs.Data, direction, record);
        }

        private void TryDecryptTls12Handshake(RawHandshakeFragment rawEncHs, Direction direction, EncryptedRecordInfo info)
        {
            var ds = GetDirState(direction);
            ulong seqNum = ds.SequenceNumber++;
            try
            {
                var spec = TLSKeyDeriver.GetTls12Spec(_state.CipherSuite);
                if (spec == null)
                {
                    MarkDecryptFailure(info, "unsupported_cipher");
                    Log.Warning($"[TLS] Unsupported TLS 1.2 cipher suite: 0x{_state.CipherSuite:X4}");
                    return;
                }

                if (!TLSDecryptor.TryDecryptTLS12Ciphertext(spec, ds.EncryptionKey, ds.IV, ds.MacKey,
                        seqNum, (byte)TLSContentType.Handshake, (ushort)TLSVersion.TLS12,
                        rawEncHs.Data, out byte[] pt, out string? err))
                {
                    MarkDecryptFailure(info, ClassifyDecryptError(err));
                    Log.Warning($"[TLS] Handshake decryption failed (TLS1.2, cipher={spec.Name}): {err}");
                    return;
                }

                MarkDecryptSuccess(info, pt.Length, null);
                _handshake.FeedTls12DecryptedHandshake(pt, direction);
            }
            catch (Exception ex)
            {
                MarkDecryptFailure(info, "exception");
                Log.Warning($"[TLS] Handshake decryption failed: {ex.Message}");
            }
        }

        // ──────────────────────────────────────────────────────────────────────
        // ChangeCipherSpec
        // ──────────────────────────────────────────────────────────────────────

        private void ProcessChangeCipherSpec(Direction direction)
        {
            if (_state.NegotiatedVersion == TLSVersion.TLS12)
                GetDirState(direction).IsEncrypted = true;
        }

        // ──────────────────────────────────────────────────────────────────────
        // ApplicationData 处理（解密）
        // ──────────────────────────────────────────────────────────────────────

        private void ProcessApplicationData(TLSRecord record, Direction direction, EncryptedRecordInfo recInfo)
        {
            if (record.Fragment is not AppDataFragment appData) return;
            var ds = GetDirState(direction);
            ulong seqNum = ds.SequenceNumber++;

            if (_state.NegotiatedVersion == TLSVersion.TLS13 && ds.SkipTls13Decryption)
            {
                MarkDecryptFailure(recInfo, "missing_keylog_secret");
                return;
            }

            try
            {
                if (_state.NegotiatedVersion == TLSVersion.TLS13)
                {
                    var spec = TLSKeyDeriver.GetTls13Spec(_state.CipherSuite);
                    if (spec == null)
                    {
                        MarkDecryptFailure(recInfo, "unsupported_cipher");
                        Log.Warning($"[TLS] Unsupported TLS 1.3 cipher suite: 0x{_state.CipherSuite:X4}");
                        return;
                    }

                    byte[] aad = TLSDecryptor.BuildTLS13AAD(
                        (byte)record.ContentType,
                        (ushort)record.ProtocolVersion,
                        (ushort)appData.EncryptedData.Length);

                    if (!TLSDecryptor.TryDecryptTLS13(spec, ds.EncryptionKey, ds.IV, seqNum, aad,
                            appData.EncryptedData, out byte[] pt, out string? err))
                    {
                        MarkDecryptFailure(recInfo, ClassifyDecryptError(err));
                        Log.Warning($"[TLS] Decryption failed (TLS1.3, cipher={spec.Name}): {err}");
                        return;
                    }

                    HandleDecryptedTls13(pt, direction, recInfo);
                }
                else if (_state.NegotiatedVersion == TLSVersion.TLS12)
                {
                    var spec = TLSKeyDeriver.GetTls12Spec(_state.CipherSuite);
                    if (spec == null)
                    {
                        MarkDecryptFailure(recInfo, "unsupported_cipher");
                        Log.Warning($"[TLS] Unsupported TLS 1.2 cipher suite: 0x{_state.CipherSuite:X4}");
                        return;
                    }

                    if (!TLSDecryptor.TryDecryptTLS12Ciphertext(spec, ds.EncryptionKey, ds.IV, ds.MacKey,
                            seqNum, (byte)TLSContentType.ApplicationData, (ushort)TLSVersion.TLS12,
                            appData.EncryptedData, out byte[] pt, out string? err))
                    {
                        MarkDecryptFailure(recInfo, ClassifyDecryptError(err));
                        Log.Warning($"[TLS] Decryption failed (TLS1.2, cipher={spec.Name}): {err}");
                        return;
                    }

                    MarkDecryptSuccess(recInfo, pt.Length, null);
                    OnApplicationData?.Invoke(direction, pt, recInfo);
                }
            }
            catch (Exception ex)
            {
                MarkDecryptFailure(recInfo, "exception");
                Log.Warning($"[TLS] Decryption failed: {ex.Message}");
            }
        }

        /// <summary>
        /// 处理 TLS 1.3 ApplicationData 解密后的明文：剥离尾部填充 0 + 1 字节内层 ContentType，
        /// 然后按内层类型分派到握手协调器或上报为应用数据。
        /// </summary>
        private void HandleDecryptedTls13(byte[] plaintext, Direction direction, EncryptedRecordInfo recInfo)
        {
            if (plaintext.Length == 0)
            {
                MarkDecryptSuccess(recInfo, 0, null);
                return;
            }

            int lastNonZero = plaintext.Length - 1;
            while (lastNonZero >= 0 && plaintext[lastNonZero] == 0) lastNonZero--;
            if (lastNonZero < 0)
            {
                MarkDecryptSuccess(recInfo, 0, null);
                return;
            }

            byte innerType = plaintext[lastNonZero];
            byte[] inner   = plaintext[..lastNonZero];
            string? innerContentType = Enum.IsDefined(typeof(TLSContentType), innerType)
                ? ((TLSContentType)innerType).ToString()
                : $"Unknown({innerType})";
            MarkDecryptSuccess(recInfo, inner.Length, innerContentType);

            if (innerType == (byte)TLSContentType.Handshake)
            {
                _handshake.FeedDecryptedHandshake(inner, direction);
            }
            else if (innerType == (byte)TLSContentType.ApplicationData)
            {
                OnApplicationData?.Invoke(direction, inner, recInfo);
            }
        }

        // ──────────────────────────────────────────────────────────────────────
        // 工具方法
        // ──────────────────────────────────────────────────────────────────────

        private static void MarkDecryptSuccess(
            EncryptedRecordInfo info,
            int plaintextLength,
            string? tls13InnerContentType)
        {
            info.PlaintextLength = plaintextLength;
            info.Tls13InnerContentType = tls13InnerContentType;
            info.DecryptSucceeded = true;
            info.DecryptErrorClass = null;
        }

        private static void MarkDecryptFailure(EncryptedRecordInfo info, string errorClass)
        {
            info.DecryptSucceeded = false;
            info.DecryptErrorClass = errorClass;
        }

        private static string ClassifyDecryptError(string? error)
        {
            if (string.IsNullOrWhiteSpace(error))
                return "decrypt_failed";

            string normalized = error.ToLowerInvariant();
            if (normalized.Contains("auth") || normalized.Contains("tag") || normalized.Contains("mac"))
                return "authentication_failed";
            if (normalized.Contains("padding"))
                return "padding_failed";
            if (normalized.Contains("unsupported"))
                return "unsupported_cipher";
            if (normalized.Contains("too short") || normalized.Contains("length"))
                return "invalid_length";
            return "decrypt_failed";
        }

        private TLSDirectionCryptoState GetDirState(Direction d) => d switch
        {
            Direction.ClientToServer => _state.ClientToServer,
            Direction.ServerToClient => _state.ServerToClient,
            _ => throw new ArgumentException($"Invalid direction: {d}")
        };
    }
}
