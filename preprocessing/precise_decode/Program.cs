using PreciseDecode.Pipeline;
using PreciseDecode.TLS;

const string usage = "PreciseDecode [--mode records|annotated] --pcap FILE --out DIR [--site ID] [--keylog FILE]";
if (args.Length == 1 && args[0] is "--help" or "-h")
{
    Console.WriteLine(usage);
    return 0;
}

try
{
    var options = new Dictionary<string, string>();
    for (int i = 0; i < args.Length; i += 2)
    {
        if (args[i] is not ("--mode" or "--pcap" or "--out" or "--site" or "--keylog")
            || i + 1 == args.Length || string.IsNullOrWhiteSpace(args[i + 1])
            || args[i + 1].StartsWith("--") || !options.TryAdd(args[i], args[i + 1]))
            throw new ArgumentException(usage);
    }
    if (!options.TryGetValue("--pcap", out string? pcap) || !options.TryGetValue("--out", out string? outputDir))
        throw new ArgumentException(usage);

    string mode = options.GetValueOrDefault("--mode", "records");
    string? keyPath = options.GetValueOrDefault("--keylog");
    if (mode is not ("records" or "annotated") || (mode == "annotated") != (keyPath != null))
        throw new ArgumentException("Use --keylog only with --mode annotated. " + usage);

    string output = Path.GetFullPath(Path.Combine(outputDir, "records.jsonl"));
    var pathComparison = OperatingSystem.IsWindows() ? StringComparison.OrdinalIgnoreCase : StringComparison.Ordinal;
    if (output.Equals(Path.GetFullPath(pcap), pathComparison)
        || (keyPath != null && output.Equals(Path.GetFullPath(keyPath), pathComparison)))
        throw new ArgumentException("The output file must be separate from the inputs.");

    TLSKeyLogParser? keys = null;
    if (keyPath != null)
    {
        keys = new TLSKeyLogParser();
        keys.ParseFile(keyPath);
        if (keys.Entries.Count == 0)
            throw new InvalidDataException("The supplied key log contains no supported secrets.");
    }

    var page = CaptureReader.Read(pcap, keys);
    PageWriter.Write(page, pcap, options.GetValueOrDefault("--site"), output);
    return 0;
}
catch (Exception e)
{
    Console.Error.WriteLine(e.Message);
    return 1;
}
