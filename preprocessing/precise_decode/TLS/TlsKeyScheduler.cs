using PreciseDecode.Core;
using PreciseDecode.TLS.Enums;
using Serilog;
using SerilogLog = Serilog.Log;

namespace PreciseDecode.TLS
{
    /// <summary>
    /// 集中 TLS 1.2 / 1.3 密钥派生与 TLS 1.3 阶段切换的所有逻辑。
    /// <para>
    /// 抽离自旧 <c>TLSSessionProcessor</c>：原本散落的 <c>DeriveTls12Keys</c>、
    /// <c>DeriveTls13HandshakeKeys</c>、<c>TryDeriveEarlyDataKey</c>、
    /// <c>SwitchClientToHandshakePhase</c>、<c>HandleTls13KeyUpdate</c>、
    /// <c>HandleTls13Finished</c> 全部移入本类。
    /// </para>
    /// </summary>
    internal sealed class TlsKeyScheduler
    {
        private static readonly ILogger Log = SerilogLog.ForContext<TlsKeyScheduler>();

        private readonly IKeyMaterialStore _keys;
        private readonly TLSSessionState _state;

        public TlsKeyScheduler(IKeyMaterialStore keys, TLSSessionState state)
        {
            _keys = keys;
            _state = state;
        }

        /// <summary>派生 TLS 1.2 双向密钥块。</summary>
        public void DeriveTls12Keys()
        {
            if (!_keys.TryGetSecret(SSLKeyLogLabel.ClientRandom, _state.ClientRandom, out byte[] secret))
            {
                Log.Warning("[TLS] TLS 1.2 key derivation skipped: missing key log entry for ClientRandom.");
                return;
            }

            var kb = TLSKeyDeriver.DeriveTls12KeyBlock(secret, _state.ClientRandom, _state.ServerRandom, _state.CipherSuite);
            if (kb == null)
            {
                Log.Warning($"[TLS] TLS 1.2 key derivation failed: unsupported cipher suite 0x{_state.CipherSuite:X4}");
                return;
            }

            _state.ClientToServer.EncryptionKey = kb.ClientWriteKey;
            _state.ClientToServer.MacKey        = kb.ClientWriteMacKey;
            _state.ClientToServer.IV            = kb.ClientWriteIv;
            _state.ServerToClient.EncryptionKey = kb.ServerWriteKey;
            _state.ServerToClient.MacKey        = kb.ServerWriteMacKey;
            _state.ServerToClient.IV            = kb.ServerWriteIv;
        }

        /// <summary>派生 TLS 1.3 Handshake 阶段双向密钥；0-RTT 已激活的 C→S 不覆盖。</summary>
        public void DeriveTls13HandshakeKeys()
        {
            if (_keys.TryGetSecret(SSLKeyLogLabel.ClientHandshakeTrafficSecret, _state.ClientRandom, out byte[] cs))
            {
                var k = TLSKeyDeriver.DeriveTls13TrafficKeys(cs, _state.CipherSuite);
                if (k != null)
                {
                    // 0-RTT 场景下 C→S 当前可能在 EarlyData 阶段；不在那里覆盖 key，
                    // 等收到 EndOfEarlyData 时由 SwitchClientToHandshakePhase 应用。
                    if (_state.ClientToServer.Phase != Tls13Phase.EarlyData)
                    {
                        var ds = _state.ClientToServer;
                        ds.EncryptionKey        = k.WriteKey;
                        ds.IV                   = k.WriteIV;
                        ds.CurrentTrafficSecret = cs;
                        ds.Phase                = Tls13Phase.Handshake;
                    }
                }
                else Log.Warning($"[TLS] TLS 1.3 handshake key derivation failed: unsupported cipher suite 0x{_state.CipherSuite:X4}");
            }
            else
            {
                Log.Warning("[TLS] TLS 1.3 ClientToServer decryption disabled: key log has no ClientHandshakeTrafficSecret for this session (ClientRandom not captured).");
                _state.ClientToServer.SkipTls13Decryption = true;
            }

            if (_keys.TryGetSecret(SSLKeyLogLabel.ServerHandshakeTrafficSecret, _state.ClientRandom, out byte[] ss))
            {
                var k = TLSKeyDeriver.DeriveTls13TrafficKeys(ss, _state.CipherSuite);
                if (k != null)
                {
                    var ds = _state.ServerToClient;
                    ds.EncryptionKey        = k.WriteKey;
                    ds.IV                   = k.WriteIV;
                    ds.CurrentTrafficSecret = ss;
                    ds.Phase                = Tls13Phase.Handshake;
                }
                else Log.Warning($"[TLS] TLS 1.3 handshake key derivation failed: unsupported cipher suite 0x{_state.CipherSuite:X4}");
            }
            else
            {
                Log.Warning("[TLS] TLS 1.3 ServerToClient decryption disabled: key log has no ServerHandshakeTrafficSecret for this session (ClientRandom not captured).");
                _state.ServerToClient.SkipTls13Decryption = true;
            }
        }

        /// <summary>
        /// 尝试基于 CLIENT_EARLY_TRAFFIC_SECRET 为 C→S 派生 0-RTT 密钥并切到 EarlyData 阶段。
        /// 乐观策略：失败只记 warning，不回滚。
        /// </summary>
        public void TryDeriveEarlyDataKey()
        {
            if (!_keys.TryGetSecret(SSLKeyLogLabel.ClientEarlyTrafficSecret, _state.ClientRandom, out byte[] early))
                return;

            var k = TLSKeyDeriver.DeriveTls13TrafficKeys(early, _state.CipherSuite);
            if (k == null) return;

            var ds = _state.ClientToServer;
            ds.EncryptionKey        = k.WriteKey;
            ds.IV                   = k.WriteIV;
            ds.SequenceNumber       = 0;
            ds.CurrentTrafficSecret = early;
            ds.Phase                = Tls13Phase.EarlyData;
        }

        /// <summary>
        /// 收到客户端 EndOfEarlyData 后，把 C→S 切回 Handshake 阶段。
        /// </summary>
        public void SwitchClientToHandshakePhase()
        {
            if (!_keys.TryGetSecret(SSLKeyLogLabel.ClientHandshakeTrafficSecret, _state.ClientRandom, out byte[] cs))
                return;

            var k = TLSKeyDeriver.DeriveTls13TrafficKeys(cs, _state.CipherSuite);
            if (k == null) return;

            var ds = _state.ClientToServer;
            ds.EncryptionKey        = k.WriteKey;
            ds.IV                   = k.WriteIV;
            ds.SequenceNumber       = 0;
            ds.CurrentTrafficSecret = cs;
            ds.Phase                = Tls13Phase.Handshake;
        }

        /// <summary>
        /// TLS 1.3 KeyUpdate（RFC 8446 §7.2）：从当前 traffic secret 派生下一代 secret + key/iv，
        /// 并重置 SequenceNumber。
        /// </summary>
        public void HandleKeyUpdate(Direction direction)
        {
            var ds = direction == Direction.ClientToServer ? _state.ClientToServer : _state.ServerToClient;
            if (ds.CurrentTrafficSecret == null)
            {
                Log.Warning($"[TLS] KeyUpdate ignored: no current traffic secret in {direction}.");
                return;
            }

            var spec = TLSKeyDeriver.GetTls13Spec(_state.CipherSuite);
            if (spec == null) return;
            int hashLen = ds.CurrentTrafficSecret.Length;

            byte[] next = TLSKeyDeriver.HkdfExpandLabel(
                ds.CurrentTrafficSecret, "traffic upd", [], hashLen, spec.Hash);

            var k = TLSKeyDeriver.DeriveTls13TrafficKeys(next, _state.CipherSuite);
            if (k == null) return;

            ds.EncryptionKey        = k.WriteKey;
            ds.IV                   = k.WriteIV;
            ds.SequenceNumber       = 0;
            ds.CurrentTrafficSecret = next;
        }

        /// <summary>
        /// 收到 Finished 后，派生该方向的 Application Traffic Secret 并切到 Application 阶段。
        /// </summary>
        public void HandleFinished(Direction direction)
        {
            SSLKeyLogLabel label = direction == Direction.ClientToServer
                ? SSLKeyLogLabel.ClientTrafficSecret0
                : SSLKeyLogLabel.ServerTrafficSecret0;

            if (!_keys.TryGetSecret(label, _state.ClientRandom, out byte[] secret))
            {
                Log.Warning($"[TLS] TLS 1.3 application key derivation skipped: missing key log entry for {label}.");
                return;
            }

            var key = TLSKeyDeriver.DeriveTls13TrafficKeys(secret, _state.CipherSuite);
            if (key == null)
            {
                Log.Warning($"[TLS] TLS 1.3 application key derivation failed: unsupported cipher suite 0x{_state.CipherSuite:X4}");
                return;
            }

            var ds = direction == Direction.ClientToServer ? _state.ClientToServer : _state.ServerToClient;
            ds.EncryptionKey        = key.WriteKey;
            ds.IV                   = key.WriteIV;
            ds.SequenceNumber       = 0;
            ds.CurrentTrafficSecret = secret;
            ds.Phase                = Tls13Phase.Application;

            if (direction == Direction.ClientToServer) _state.ClientState = TLSClientState.Connected;
            else                                       _state.ServerState = TLSServerState.Connected;
        }
    }
}
