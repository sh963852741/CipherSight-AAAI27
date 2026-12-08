using PreciseDecode.Core;
using PreciseDecode.HTTP;
using PreciseDecode.Mapping;
using PreciseDecode.TLS;

namespace PreciseDecode.Pipeline;

internal sealed record Response(string Type, ulong MessageOrder, string Direction, ulong[] RecordIds,
    string? Method, int? Status, string ContentType, string ContentEncoding, int BodyLenCanonical,
    long PlaintextByteLen);

internal sealed class ResponseAnnotations
{
    private readonly int _flow;
    private readonly Dictionary<Direction, DecryptedStreamTracker> _streams = [];
    private readonly Dictionary<int, string?> _methodsByStream = [];
    private readonly Queue<string?> _methods = new();
    private IHttpParser? _http;
    private ulong _messageOrder;
    internal TLSSessionProcessor Session { get; }
    internal List<Response> Responses { get; } = [];

    internal ResponseAnnotations(TLSKeyLogParser keys, int flow)
    {
        _flow = flow;
        Session = new TLSSessionProcessor(keys);
        Session.OnApplicationData += Feed;
    }

    private void Feed(Direction direction, byte[] bytes, EncryptedRecordInfo info)
    {
        _http ??= Session.State.AlpnProtocol == "h2" ? new HTTP2Parser() : new Http1Parser();
        if (!_streams.TryGetValue(direction, out var stream))
            _streams.Add(direction, stream = new DecryptedStreamTracker());
        stream.RegisterChunk(bytes.Length, info.RecordId);
        _http.Feed(bytes, _flow, direction);
        foreach (var message in _http.GetCompletedMessages())
        {
            ++_messageOrder;
            if (message.Type == HttpMessageType.Request)
            {
                string? method = message.Method?.Trim().ToUpperInvariant() switch
                {
                    null or "" => null, "GET" => "GET", "POST" => "POST", _ => "OTHER"
                };
                if (message.StreamId is > 0) _methodsByStream[message.StreamId.Value] = method;
                else _methods.Enqueue(method);
                continue;
            }

            ulong[] ids = message.ByteRanges
                .SelectMany(range => stream.BuildSegments(range.Start, range.End))
                .Select(segment => segment.TlsRecordId).Distinct().Order().ToArray();
            string? pairedMethod;
            if (message.StreamId is > 0) _methodsByStream.Remove(message.StreamId.Value, out pairedMethod);
            else _methods.TryDequeue(out pairedMethod);
            if (ids.Length == 0) continue;
            Responses.Add(new Response("Response", _messageOrder, message.Direction.ToString(), ids,
                pairedMethod, message.StatusCode, MimeCategory(message.Headers.GetValueOrDefault("content-type")),
                EncodingCategory(message.ContentEncoding), (message.DecompressedBody ?? message.Body)?.Length ?? 0,
                message.ByteRanges.Sum(range => range.End - range.Start)));
        }
        // Parsers also buffer diagnostic frame events. Only response alignment is needed here.
        foreach (var _ in _http.GetParseEvents()) { }
    }

    private static string EncodingCategory(string? value) => value?.Trim().ToLowerInvariant() switch
    {
        null or "" or "identity" => "identity", "gzip" => "gzip", "br" => "br",
        "deflate" => "deflate", _ => "other"
    };

    // Emit only the categories consumed by the training builder.
    private static string MimeCategory(string? header)
    {
        string value = (header ?? "").Split(';', 2)[0].Trim().ToLowerInvariant();
        return value switch
        {
            "text/html" or "application/xhtml+xml" => "text/html",
            "text/css" => "text/css",
            "application/javascript" or "application/x-javascript" or "text/javascript" => "application/javascript",
            "application/json" => "application/json",
            _ when value.EndsWith("+json", StringComparison.Ordinal) => "application/json",
            _ when value.StartsWith("image/", StringComparison.Ordinal) => "image/other",
            _ when value.StartsWith("font/", StringComparison.Ordinal) => "font/other",
            "application/font-woff" or "application/font-woff2" or "application/vnd.ms-fontobject"
                or "application/x-font-ttf" => "font/other",
            _ when value.StartsWith("video/", StringComparison.Ordinal) => "video/other",
            _ when value.StartsWith("audio/", StringComparison.Ordinal) => "audio/other",
            "application/octet-stream" => value,
            _ => "other"
        };
    }
}
