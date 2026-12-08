"""Build page-level Parquet from an offline capture or records JSONL."""

import argparse
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

from dataset_builder import convert_jsonl


def decoder_command(decoder):
    executable = decoder or os.environ.get("CIPHERSIGHT_DECODER")
    if executable is None:
        executable = shutil.which("PreciseDecode")
    if executable is None:
        checkout = Path(__file__).resolve().parents[2]
        candidate = checkout / ".local" / "decoder" / "PreciseDecode.dll"
        if candidate.is_file():
            executable = candidate
    if not executable or not Path(executable).is_file():
        raise ValueError(
            "Build PreciseDecode as shown in the README and set "
            "--decoder or CIPHERSIGHT_DECODER to its DLL or executable."
        )
    executable = Path(executable).resolve()
    if executable.suffix.lower() == ".dll":
        runtime = shutil.which("dotnet")
        if runtime is None:
            raise ValueError("The .NET 10 runtime is required to run PreciseDecode.dll.")
        return [runtime, str(executable)]
    return [str(executable)]


def prepare_capture(pcap, output, *, mode="records", keylog=None, site=None, decoder=None):
    pcap, output = Path(pcap).resolve(), Path(output).resolve()
    if not pcap.is_file():
        raise FileNotFoundError(pcap)
    if mode not in {"records", "annotated"} or (mode == "annotated") != (keylog is not None):
        raise ValueError("Supply --keylog only for annotated mode, where it is required.")
    if keylog is not None:
        keylog = Path(keylog).resolve()
        if not keylog.is_file():
            raise FileNotFoundError(keylog)
    if output in (pcap, keylog):
        raise ValueError("Choose a Parquet output distinct from the inputs.")
    with tempfile.TemporaryDirectory(prefix="ciphersight-records-") as temporary:
        command = decoder_command(decoder) + [
            "--mode", mode, "--pcap", str(pcap), "--out", temporary,
        ]
        if keylog is not None:
            command.extend(["--keylog", str(keylog)])
        if site is not None:
            command.extend(["--site", site])
        subprocess.run(command, check=True, stdout=sys.stderr)
        return convert_jsonl(Path(temporary) / "records.jsonl", output, mode=mode)


def main(argv=None):
    parser = argparse.ArgumentParser(prog="ciphersight prepare", description=__doc__)
    source = parser.add_mutually_exclusive_group(required=True)
    source.add_argument("--pcap", type=Path, help="Encrypted capture of one page visit")
    source.add_argument("--jsonl", type=Path, help="Previously extracted schema-v3 visits")
    parser.add_argument("--mode", choices=("records", "annotated"), default="records")
    parser.add_argument("--output", type=Path, required=True, help="Destination Parquet file")
    parser.add_argument("--keylog", type=Path, help="Local session key log for annotated captures")
    parser.add_argument("--site", help="Optional class identifier for a training capture")
    parser.add_argument("--decoder", type=Path, help="PreciseDecode executable or DLL")
    args = parser.parse_args(argv)
    try:
        if args.pcap is not None:
            count = prepare_capture(
                args.pcap, args.output, mode=args.mode, keylog=args.keylog,
                site=args.site, decoder=args.decoder,
            )
        else:
            if args.keylog or args.site or args.decoder:
                parser.error("--keylog, --site, and --decoder apply only to --pcap.")
            if args.jsonl.resolve() == args.output.resolve():
                parser.error("Choose a Parquet output distinct from the JSONL input.")
            count = convert_jsonl(args.jsonl, args.output, mode=args.mode)
    except (OSError, ValueError, subprocess.CalledProcessError) as error:
        parser.exit(1, f"{parser.prog}: {error}\n")
    print(f"Wrote {count} visit(s) to {args.output}")
