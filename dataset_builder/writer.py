"""Stream a schema-v3 JSONL file into a single, column-projected Parquet file."""

import json
import os
import tempfile
from pathlib import Path

import pyarrow as pa
import pyarrow.parquet as pq

from .builder import build_page_row
from .schema import page_schema


def _identifier_columns(reader):
    # Select optional metadata for this whole file, including mixed labeled/unlabeled pages.
    found = set()
    for line_number, line in enumerate(reader, 1):
        if line.strip():
            try:
                entry = json.loads(line)
            except json.JSONDecodeError as exc:
                raise ValueError(f"invalid JSON on line {line_number}") from exc
            if entry.get("capture_id") not in (None, ""):
                found.add("sample_id")
            if entry.get("site_id") not in (None, ""):
                found.add("site_id")
            if len(found) == 2:
                break
    reader.seek(0)
    return [k for k in ("sample_id", "site_id") if k in found]


def convert_jsonl(source, output, mode="records"):
    """Convert every input page; publish the new file only after all rows succeed."""
    source, output = Path(source), Path(output)
    if source.resolve() == output.resolve():
        raise ValueError("input and output must be different files")
    output.parent.mkdir(parents=True, exist_ok=True)
    fd, temp = tempfile.mkstemp(dir=output.parent, prefix=output.name + ".", suffix=".tmp")
    os.close(fd)
    count = 0
    try:
        with source.open(encoding="utf-8-sig") as reader:
            schema = page_schema(mode == "annotated", _identifier_columns(reader))
            writer = None
            rows = []
            try:
                for line_number, line in enumerate(reader, 1):
                    if not line.strip():
                        continue
                    try:
                        row = build_page_row(json.loads(line), mode)
                    except (KeyError, ValueError, TypeError) as exc:
                        raise ValueError(f"invalid page on JSONL line {line_number}: {exc}") from exc
                    if writer is None:
                        writer = pq.ParquetWriter(temp, schema, compression="snappy")
                    rows.append(row)
                    count += 1
                    if len(rows) >= 32:
                        writer.write_table(pa.Table.from_pylist(rows, schema=schema))
                        rows.clear()
                if writer is None:
                    raise ValueError("no pages in the input JSONL")
                if rows:
                    writer.write_table(pa.Table.from_pylist(rows, schema=schema))
            finally:
                if writer is not None:
                    writer.close()
        os.replace(temp, output)
    finally:
        Path(temp).unlink(missing_ok=True)
    return count
