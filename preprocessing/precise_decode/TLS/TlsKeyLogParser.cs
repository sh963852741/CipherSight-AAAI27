using PreciseDecode.TLS.Enums;
using PreciseDecode.TLS.Models;
using System.Text;

namespace PreciseDecode.TLS
{
    internal sealed class TLSKeyLogParser
    {
        private readonly List<SSLKeyLogEntry> _entries = [];
        public IReadOnlyList<SSLKeyLogEntry> Entries => _entries;

        /// <summary>
        /// 读取并解析 SSL Key Log 文件。
        /// </summary>
        /// <param name="filePath">文件路径</param>
        public void ParseFile(string filePath)
        {
            foreach (string line in File.ReadLines(filePath, Encoding.UTF8))
            {
                ParseLine(line);
            }
        }
        /// <summary>
        /// 读取并解析 SSL Key Log 文件。
        /// </summary>
        /// <param name="stream">从该流中读取</param>
        public void ParseStream(Stream stream)
        {
            using var reader = new StreamReader(stream, Encoding.UTF8);
            while (!reader.EndOfStream) ParseLine(reader.ReadLine());
        }

        /// <summary>
        /// 根据参数查找特定的SSLKeyLogEntry
        /// </summary>
        /// <param name="label"></param>
        /// <param name="clientRandom"></param>
        /// <returns></returns>
        public SSLKeyLogEntry? FindEntry(SSLKeyLogLabel label, byte[] clientRandom) =>
            _entries.SingleOrDefault(e => e.Label == label && e.ClientRandom.SequenceEqual(clientRandom));

        private void ParseLine(string? line)
        {
            if (string.IsNullOrEmpty(line) || line.StartsWith('#'))
            {
                return;
            }

            string[] parts = line.Split(' ');
            if (parts.Length != 3) 
            {
                return;
            }

            SSLKeyLogLabel label = ParseLabel(parts[0]);
            if (label == SSLKeyLogLabel.Unknown) 
            {
                return;
            }

            byte[] clientRandom = Convert.FromHexString(parts[1]);
            byte[] secret = Convert.FromHexString(parts[2]);
            if (clientRandom.Length != 32 || secret.Length == 0) 
            {
                return;
            }
            
            _entries.Add(new SSLKeyLogEntry
            {
                Label = label, LabelFamily = GetLabelFamily(label),
                ClientRandom = clientRandom, Secret = secret
            });
        }

        private static SSLKeyLogLabel ParseLabel(string label) => label switch
        {
            "CLIENT_RANDOM" => SSLKeyLogLabel.ClientRandom,
            "CLIENT_EARLY_TRAFFIC_SECRET" => SSLKeyLogLabel.ClientEarlyTrafficSecret,
            "EARLY_EXPORTER_SECRET" => SSLKeyLogLabel.EarlyExporterSecret,
            "CLIENT_HANDSHAKE_TRAFFIC_SECRET" => SSLKeyLogLabel.ClientHandshakeTrafficSecret,
            "SERVER_HANDSHAKE_TRAFFIC_SECRET" => SSLKeyLogLabel.ServerHandshakeTrafficSecret,
            "CLIENT_TRAFFIC_SECRET_0" => SSLKeyLogLabel.ClientTrafficSecret0,
            "SERVER_TRAFFIC_SECRET_0" => SSLKeyLogLabel.ServerTrafficSecret0,
            "EXPORTER_SECRET" => SSLKeyLogLabel.ExporterSecret,
            "ECH_SECRET" => SSLKeyLogLabel.ECHSecret,
            "ECH_CONFIG" => SSLKeyLogLabel.ECHConfig,
            _ => SSLKeyLogLabel.Unknown,
        };

        private static SSLKeyLogLabelFamily GetLabelFamily(SSLKeyLogLabel label) => label switch
        {
            SSLKeyLogLabel.ClientRandom => SSLKeyLogLabelFamily.TLS12AndEarlier,
            SSLKeyLogLabel.ClientEarlyTrafficSecret or SSLKeyLogLabel.EarlyExporterSecret
                or SSLKeyLogLabel.ClientHandshakeTrafficSecret or SSLKeyLogLabel.ServerHandshakeTrafficSecret
                or SSLKeyLogLabel.ClientTrafficSecret0 or SSLKeyLogLabel.ServerTrafficSecret0
                or SSLKeyLogLabel.ExporterSecret => SSLKeyLogLabelFamily.TLS13,
            SSLKeyLogLabel.ECHSecret or SSLKeyLogLabel.ECHConfig => SSLKeyLogLabelFamily.ECH,
            _ => SSLKeyLogLabelFamily.Unknown,
        };
    }
}
