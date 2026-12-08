using PreciseDecode.Core;
using PreciseDecode.TLS.Enums;
using PreciseDecode.TLS.Models;
using System.Buffers;

namespace PreciseDecode.TLS
{
    /// <summary>
    /// 集中处理 TLS 握手消息：明文握手（ClientHello / ServerHello）和
    /// TLS 1.3 ApplicationData 解密后的内层握手（Finished / EncryptedExtensions / KeyUpdate / EndOfEarlyData）。
    /// <para>抽离自旧 <c>TLSSessionProcessor</c>，密钥相关动作委托给 <see cref="TlsKeyScheduler"/>。</para>
    /// </summary>
    internal sealed class TlsHandshakeCoordinator
    {
        private readonly TLSSessionState _state;
        private readonly TlsKeyScheduler _keyScheduler;

        public TlsHandshakeCoordinator(TLSSessionState state, TlsKeyScheduler keyScheduler)
        {
            _state = state;
            _keyScheduler = keyScheduler;
        }

        /// <summary>
        /// 把一段明文握手字节喂入指定方向的 plaintext 重组器，对每条完整消息分派 ClientHello / ServerHello 处理。
        /// </summary>
        public void FeedPlaintextHandshake(ReadOnlySequence<byte> data, Direction direction, TLSRecord record)
        {
            var ds = direction == Direction.ClientToServer ? _state.ClientToServer : _state.ServerToClient;
            ds.PlaintextHandshakeReassembler.Feed(data);

            foreach (var hs in ds.PlaintextHandshakeReassembler.TryConsumeMessages())
            {
                switch (hs.MessageType)
                {
                    case HandshakeType.ClientHello:
                        HandleClientHello(hs);
                        break;
                    case HandshakeType.ServerHello:
                        HandleServerHello(hs, record);
                        break;
                }
            }
        }

        /// <summary>
        /// 把 TLS 1.3 解密后得到的内层握手字节喂入解密握手重组器，并对每条完整消息分派
        /// Finished / EndOfEarlyData / KeyUpdate / EncryptedExtensions 处理。
        /// </summary>
        public void FeedDecryptedHandshake(byte[] inner, Direction direction)
        {
            var ds = direction == Direction.ClientToServer ? _state.ClientToServer : _state.ServerToClient;
            ds.DecryptedHandshakeReassembler.Feed(new ReadOnlySequence<byte>(inner));

            foreach (var hs in ds.DecryptedHandshakeReassembler.TryConsumeMessages())
            {
                switch (hs.MessageType)
                {
                    case HandshakeType.Finished:
                        _keyScheduler.HandleFinished(direction);
                        break;

                    case HandshakeType.EndOfEarlyData:
                        if (direction == Direction.ClientToServer)
                            _keyScheduler.SwitchClientToHandshakePhase();
                        break;

                    case HandshakeType.KeyUpdate:
                        _keyScheduler.HandleKeyUpdate(direction);
                        break;

                    case HandshakeType.EncryptedExtensions:
                        HandleEncryptedExtensions(hs);
                        break;
                }
            }
        }

        /// <summary>
        /// 把 TLS 1.2 加密握手解密得到的字节喂入该方向的解密握手重组器。
        /// 当前仅消费消息以推进重组器状态（TLS 1.2 Finished 解密成功即认为握手完成）。
        /// </summary>
        public void FeedTls12DecryptedHandshake(byte[] plaintext, Direction direction)
        {
            var ds = direction == Direction.ClientToServer ? _state.ClientToServer : _state.ServerToClient;
            ds.DecryptedHandshakeReassembler.Feed(new ReadOnlySequence<byte>(plaintext));
            foreach (var hs in ds.DecryptedHandshakeReassembler.TryConsumeMessages())
            {
                _ = hs;
            }
        }

        // ── 明文握手处理 ─────────────────────────────────────────────────────

        /// <summary>
        /// 处理 ClientHello：记录 ClientRandom，并探测 0-RTT / PSK 标志。
        /// 0-RTT 密钥派生需在 ServerHello 之后才能进行（依赖 cipher_suite）。
        /// </summary>
        private void HandleClientHello(HandshakeFragment hsFragment)
        {
            if (hsFragment.Body is not ClientHello ch) return;
            _state.ClientRandom = ch.Random;

            bool hasEarlyData = ch.Extensions.Any(e => e.Type == TLSExtensionType.EarlyData);
            bool hasPsk       = ch.Extensions.Any(e => e.Type == TLSExtensionType.PreSharedKey);
            if (hasEarlyData) _state.EarlyDataAttempted = true;
            if (hasPsk)       _state.PskResumption      = true;
        }

        private void HandleServerHello(HandshakeFragment hs, TLSRecord record)
        {
            if (hs.Body is not ServerHello sh) return;

            // HelloRetryRequest 检测（TLS 1.3 §4.1.4）
            if (TLSExtensionHelper.IsHelloRetryRequestRandom(sh.Random))
            {
                _state.HelloRetryRequestSeen = true;
                _state.CipherSuite = sh.CipherSuite;
                return;
            }

            _state.ServerRandom = sh.Random;
            _state.CipherSuite  = sh.CipherSuite;

            var svExt = sh.Extensions.FirstOrDefault(e => e.Type == TLSExtensionType.SupportedVersions);
            if (svExt != null)
            {
                var versions = svExt.ReadSupportedVersions(true);
                if (versions.Count == 1) _state.NegotiatedVersion = versions[0];
            }
            else _state.NegotiatedVersion = record.ProtocolVersion;

            var alpnExt = sh.Extensions.FirstOrDefault(e => e.Type == TLSExtensionType.ApplicationLayerProtocolNegotiation);
            if (alpnExt != null)
            {
                var protocols = alpnExt.ReadAlpnProtocols();
                if (protocols.Count > 0) _state.AlpnProtocol = protocols[0];
            }

            if (_state.NegotiatedVersion == TLSVersion.TLS12)
            {
                _keyScheduler.DeriveTls12Keys();
            }
            else if (_state.NegotiatedVersion == TLSVersion.TLS13)
            {
                _keyScheduler.DeriveTls13HandshakeKeys();
                if (_state.EarlyDataAttempted)
                    _keyScheduler.TryDeriveEarlyDataKey();
            }
        }

        /// <summary>
        /// 处理 TLS 1.3 EncryptedExtensions（RFC 8446 §4.3.1）。回填 ALPN 到 session state，
        /// 必须早于第一条 ApplicationData 解密，否则上层 HTTP 解析器会 fallback 到 HTTP/1.1 误判。
        /// </summary>
        private void HandleEncryptedExtensions(HandshakeFragment hs)
        {
            if (hs.Body is not EncryptedExtensions ee) return;

            var alpnExt = ee.Extensions.FirstOrDefault(e => e.Type == TLSExtensionType.ApplicationLayerProtocolNegotiation);
            if (alpnExt != null)
            {
                var protocols = alpnExt.ReadAlpnProtocols();
                if (protocols.Count > 0)
                {
                    _state.AlpnProtocol = protocols[0];
                }
            }
        }
    }
}
