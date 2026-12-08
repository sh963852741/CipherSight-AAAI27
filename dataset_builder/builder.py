"""Convert schema-v3 record streams to the page representation used by CipherSight."""

import hashlib
import math
import re

from .schema import (
    RESOURCES, STRUCTURE, encoding_to_code, method_to_code, mime_to_code, outer_ctype_to_code,
)


def _direction(value):
    return {"clienttoserver": 0, "c2s": 0, "servertoclient": 1, "s2c": 1}.get(
        str(value).lower().replace("_", ""), 2
    )


def _opaque_id(value):
    value = str(value)
    if re.fullmatch(r"[0-9a-fA-F]{16,64}", value):
        return value.lower()
    return hashlib.sha256(value.encode("utf-8")).hexdigest()[:24]


def _record_order(record):
    # Older local schema-v3 exports may retain frame provenance for timestamp ties.
    segments = record.get("tcp_segments") or []
    missing = 2**31 - 1
    frame = min((s["tcp_frame_number"] for s in segments if s.get("tcp_frame_number") is not None), default=missing)
    segment = min((s["idx"] for s in segments if s.get("idx") is not None), default=missing)
    return (float(record["ts_first"]), record.get("record_order", missing), frame, segment,
            _direction(record["direction"]), int(record["tls_record_id"]))


def _add_resources(page, flow, records, global_positions):
    positions = {}
    by_id = {}
    for index, record in enumerate(records):
        rid = int(record["tls_record_id"])
        positions[_direction(record["direction"]), rid] = index
        by_id.setdefault(rid, []).append(index)
    claimed_weight = {}
    responses = sorted(
        (m for m in flow["messages"] if str(m.get("type", "")).lower() == "response"),
        key=lambda m: int(m.get("message_order") or 0),
    )
    for message in responses:
        span = set()
        for rid in message.get("record_ids") or []:
            rid = int(rid)
            index = positions.get((_direction(message.get("direction")), rid))
            if index is None and len(by_id.get(rid, [])) == 1:
                index = by_id[rid][0]
            if index is not None:
                span.add(index)
        if not span:
            continue
        resource_id = len(page["res_method"])
        mime = mime_to_code(message.get("content_type"))
        weight = int(message.get("plaintext_byte_len") or 0)
        first = True
        for index in sorted(span):
            if weight > claimed_weight.get(index, -1):
                position = global_positions[index]
                page["rec_resource_id"][position] = resource_id
                page["rec_inner_ctype"][position] = mime
                page["rec_boundary"][position] = int(first)
                claimed_weight[index] = weight
                first = False
        page["res_method"].append(method_to_code(message.get("method") or message.get("resource_method")))
        page["res_status"].append(int(message.get("status") or 0))
        page["res_mime"].append(mime)
        page["res_enc"].append(encoding_to_code(message.get("content_encoding")))
        page["res_len_canonical"].append(int(message.get("body_len_canonical") or 0))
        page["res_record_span"].append(sorted(global_positions[index] for index in span))


def build_page_row(entry, mode="records"):
    """Build one page. Times may be relative or absolute, in seconds from a shared origin."""
    if mode not in {"records", "annotated"}:
        raise ValueError("mode must be records or annotated")
    if entry.get("schema_ver") != 3:
        raise ValueError("expected schema_ver=3")
    flows = []
    for flow in entry["flows"]:
        # The older decoder labeled plaintext HTTP/1 passthrough as pseudo-records.
        records = [r for r in flow["records"] if str(r.get("content_type", "")).strip().upper() != "HTTP/1"]
        if records:
            flows.append((flow, sorted(records, key=_record_order)))
    if not flows:
        raise ValueError("page contains no TLS records")
    if mode == "annotated" and any("messages" not in f for f, _ in flows):
        raise ValueError("annotated mode requires per-flow messages; use records mode for unannotated input")
    ordered = sorted(
        (float(rec["ts_first"]), fi, i)
        for fi, (_, records) in enumerate(flows)
        for i, rec in enumerate(records)
    )
    page = {name: [] for name in ("rec_dir", "rec_len", "rec_dt", "rec_ctype", "rec_flow_idx")}
    for key, value in (("sample_id", entry.get("capture_id")), ("site_id", entry.get("site_id"))):
        if value not in (None, ""):
            page[key] = _opaque_id(value)
    global_positions = [[] for _ in flows]
    previous = ordered[0][0]
    for position, (time, fi, index) in enumerate(ordered):
        record = flows[fi][1][index]
        length = int(record["ciphertext_len"])
        if not math.isfinite(time) or length < 0:
            raise ValueError("record time must be finite and ciphertext length nonnegative")
        page["rec_dir"].append(_direction(record["direction"]))
        page["rec_len"].append(length)
        page["rec_dt"].append(time - previous)
        page["rec_ctype"].append(outer_ctype_to_code(record.get("content_type")))
        page["rec_flow_idx"].append(fi)
        global_positions[fi].append(position)
        previous = time
    if mode == "annotated":
        page.update({name: [-1] * len(ordered) for name in STRUCTURE})
        page.update({name: [] for name in RESOURCES})
        for fi, (flow, records) in enumerate(flows):
            _add_resources(page, flow, records, global_positions[fi])
    return page
