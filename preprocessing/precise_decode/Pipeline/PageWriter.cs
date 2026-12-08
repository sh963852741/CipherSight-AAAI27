using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace PreciseDecode.Pipeline;

internal static class PageWriter
{
    private static readonly JsonSerializerOptions Json = new()
    {
        PropertyNamingPolicy = JsonNamingPolicy.SnakeCaseLower,
        DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull,
    };

    internal static void Write(CaptureReader page, string capturePath, string? site, string output)
    {
        var observations = page.Mapper.EncryptedRecordReassembly.Select(pair =>
        {
            var segments = pair.Value.Segments;
            if (segments.Count == 0)
                throw new InvalidDataException("A TLS record has no source TCP bytes.");
            return new
            {
                pair.Key, Length = segments.Sum(s => (long)s.Length),
                Time = segments.Min(s => page.Times[(int)s.TcpFrameNumber]),
                Frame = segments.Min(s => s.TcpFrameNumber), Segment = segments.Min(s => s.InternalIndex),
                Type = page.Mapper.EncryptedRecordInfo[pair.Key].ContentType
            };
        }).ToList();
        double origin = observations.Min(r => r.Time);
        var flows = observations.GroupBy(r => r.Key.FlowIndex).OrderBy(g => g.Key).Select(group => new
        {
            FlowIndex = group.Key,
            Records = group.OrderBy(r => r.Time).ThenBy(r => r.Frame).ThenBy(r => r.Segment)
                .ThenBy(r => r.Key.Direction).ThenBy(r => r.Key.LocalRecordId)
                .Select((r, ordinal) => new { TlsRecordId = r.Key.LocalRecordId,
                    Direction = r.Key.Direction.ToString(), CiphertextLen = r.Length, ContentType = r.Type,
                    TsFirst = r.Time - origin, RecordOrder = ordinal }),
            Messages = page.Annotated ? page.Flows[group.Key].Annotations?.Responses : null,
        });

        using var input = File.OpenRead(capturePath);
        string captureId = Convert.ToHexStringLower(SHA256.HashData(input))[..24];
        string? siteId = site == null ? null : Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes(site)))[..16];
        string directory = Path.GetDirectoryName(output)!;
        Directory.CreateDirectory(directory);
        string temporary = Path.Combine(directory, Path.GetRandomFileName());
        try
        {
            using (var stream = new FileStream(temporary, FileMode.CreateNew, FileAccess.Write))
            {
                JsonSerializer.Serialize(stream, new { SchemaVer = 3, CaptureId = captureId, SiteId = siteId, Flows = flows }, Json);
                stream.WriteByte((byte)'\n');
            }
            File.Move(temporary, output, overwrite: true);
        }
        finally
        {
            File.Delete(temporary);
        }
    }
}
