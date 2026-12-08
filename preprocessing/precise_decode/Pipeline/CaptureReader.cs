using System.Buffers;
using PacketDotNet;
using PreciseDecode.Core;
using PreciseDecode.Mapping;
using PreciseDecode.TCP;
using PreciseDecode.TLS;
using PreciseDecode.TLS.Models;
using PreciseDecode.Transport;
using SharpPcap;
using SharpPcap.LibPcap;

namespace PreciseDecode.Pipeline;

internal sealed class CaptureReader
{
    internal sealed class FlowRecords
    {
        internal ulong ClientRecordId;
        internal ulong ServerRecordId;
        internal bool Ignored;
        internal ResponseAnnotations? Annotations;
    }

    private readonly IPDefragmenter _fragments = new();
    private readonly TCPFlowTracker _tcp = new();
    private readonly TLSRecordParser _parser = new();
    internal readonly BytewiseReassembleMapper Mapper = new();
    internal readonly Dictionary<int, FlowRecords> Flows = [];
    internal readonly Dictionary<int, double> Times = [];
    internal bool Annotated { get; private init; }

    internal static CaptureReader Read(string pcap, TLSKeyLogParser? keys)
    {
        var page = new CaptureReader { Annotated = keys != null };
        using var reader = new CaptureFileReaderDevice(pcap);
        reader.Open();
        GetPacketStatus status;
        int frame = 0;
        while ((status = reader.GetNextPacket(out PacketCapture capture)) == GetPacketStatus.PacketRead)
        {
            RawCapture raw = capture.GetPacket();
            ++frame;
            page.Times[frame] = raw.Timeval.Seconds + raw.Timeval.MicroSeconds / 1_000_000.0;
            Packet packet = Packet.ParsePacket(raw.LinkLayerType, raw.Data);
            if (page._fragments.Process(packet, raw.LinkLayerType) is { } complete)
                page.Accept(complete, frame, keys);
        }
        if (status != GetPacketStatus.NoRemainingPackets)
            throw new InvalidDataException($"Capture read failed ({status}).");

        if (page.Mapper.EncryptedRecordReassembly.Count == 0)
            throw new InvalidDataException("No complete TLS records found in this TCP capture.");
        if (keys != null && !page.Flows.Values.Any(f => f.Annotations?.Responses.Count > 0))
            throw new InvalidDataException("No aligned HTTP responses. Check the session keys and capture completeness.");
        return page;
    }

    private void Accept(Packet packet, int frame, TLSKeyLogParser? keys)
    {
        var result = _tcp.ProcessPacket(packet, frame);
        if (!result.HasNewData || result.Flow is not { } flow || result.Direction == Direction.Unknown)
            return;

        var direction = result.Direction;
        var reassembler = flow.GetReassembler(direction);
        var data = reassembler.GetReadableData();
        if (!Flows.TryGetValue(flow.FlowIndex, out var state))
            Flows.Add(flow.FlowIndex, state = new FlowRecords());
        if (state.Ignored)
        {
            reassembler.Advance(checked((int)data.Length));
            return;
        }

        var records = new List<TLSRecord>();
        var status = _parser.TryParseRecords(data, records, includeFragments: keys != null);
        var metadata = new List<EncryptedRecordInfo>(records.Count);
        foreach (var record in records)
        {
            var id = direction == Direction.ClientToServer ? ++state.ClientRecordId : ++state.ServerRecordId;
            var info = new EncryptedRecordInfo
            {
                RecordId = id, Offset = record.Offset, TotalLength = record.TotalLength,
                ContentType = record.ContentType.ToString(), ProtocolVersion = record.ProtocolVersion.ToString(),
                CiphertextLength = record.TotalLength - TLSRecordParser.RecordHeaderLength,
            };
            metadata.Add(info);
            if (keys != null)
            {
                state.Annotations ??= new ResponseAnnotations(keys, flow.FlowIndex);
                state.Annotations.Session.ProcessRecord(record with { RecordId = id }, direction, info);
            }
        }

        TcpRecordMappingBuilder.AppendFor(flow, direction, reassembler, metadata, Mapper);
        if (status.HasFlag(TlsParseResult.InvalidData))
        {
            // After a framing error the next record boundary is unknown.
            // Exclude the remainder instead of scanning opaque payloads for headers.
            state.Ignored = true;
            reassembler.Advance(checked((int)data.Length));
        }
        else if (records.Count > 0)
        {
            var last = records[^1];
            reassembler.Advance(last.Offset + last.TotalLength);
        }
    }
}
