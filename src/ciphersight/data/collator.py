"""Pad and tokenize record features, with optional training-only resource targets."""

import numpy as np
import torch

from . import vocab


def _resource_batch(rows, length, max_resources):
    batch_size = len(rows)
    resource_count = max(1, min(max_resources, max(len(row["res_mime"]) for row in rows)))
    fields = ("res_method", "res_status", "res_mime", "res_enc")
    teacher = {k: torch.zeros((batch_size, resource_count), dtype=torch.long) for k in fields}
    teacher["res_valid"] = torch.zeros((batch_size, resource_count), dtype=torch.bool)
    teacher["res_lenlog"] = torch.zeros((batch_size, resource_count), dtype=torch.float32)
    boundary = torch.full((batch_size, length), vocab.IGNORE_INDEX, dtype=torch.long)
    inner = torch.full_like(boundary, vocab.IGNORE_INDEX)
    resource_id = torch.full_like(boundary, -1)
    pooled, spans, mimes, lengths = [], [], [], []
    for b, row in enumerate(rows):
        n = len(row["rec_dir"])
        boundary[b, :n] = torch.tensor([vocab.boundary_label_to_class(i) for i in row["rec_boundary"]])
        inner[b, :n] = torch.tensor([i if i >= 0 else vocab.IGNORE_INDEX for i in row["rec_inner_ctype"]])
        resource_id[b, :n] = torch.as_tensor(row["rec_resource_id"])
        for i in range(min(len(row["res_mime"]), resource_count)):
            for field in fields:
                value = row[field][i]
                if field == "res_status":
                    value = value // 100 - 1 if 100 <= value < 600 else 5
                teacher[field][b, i] = value
            canonical_size = max(0, int(row["res_len_canonical"][i]))
            teacher["res_lenlog"][b, i] = float(np.log1p(canonical_size))
            teacher["res_valid"][b, i] = True
            positions = [p for p in row["res_record_span"][i] if 0 <= p < n][:64]
            if positions:
                pooled.append(b)
                spans.append(positions)
                mimes.append(row["res_mime"][i])
                lengths.append(vocab.len_bucket(canonical_size))
    span_index = torch.zeros((len(pooled), 64), dtype=torch.long)
    span_mask = torch.zeros_like(span_index, dtype=torch.bool)
    for i, span in enumerate(spans):
        span_index[i, :len(span)] = torch.tensor(span)
        span_mask[i, :len(span)] = True
    return dict(teacher, boundary_label=boundary, inner_ctype_label=inner, resource_id=resource_id,
                res_pool_sample_idx=torch.tensor(pooled, dtype=torch.long), res_pool_span_idx=span_index,
                res_pool_span_mask=span_mask, res_mime_flat=torch.tensor(mimes, dtype=torch.long),
                res_lenbucket_flat=torch.tensor(lengths, dtype=torch.long))


def collate_pages(rows, *, privileged=False, max_resources=256):
    """Construct the model's page tensors; records mode reads only its observable features."""
    if not rows or max_resources <= 0:
        raise ValueError("expected at least one page and a positive max_resources")
    nrows = len(rows)
    length = max(len(row["rec_dir"]) for row in rows)
    if not length or any(not len(row["rec_dir"]) or min(row["rec_flow_idx"]) < 0 for row in rows):
        raise ValueError("every page needs records and nonnegative local flow indexes")
    flow_count = max(max(row["rec_flow_idx"]) for row in rows) + 1
    int_fields = ("rec_dir", "rec_len_bucket", "rec_dt_bucket", "rec_ctype", "rec_flow_idx", "rec_local_pos")
    out = {field: torch.zeros((nrows, length), dtype=torch.long) for field in int_fields}
    out["rec_dir"].fill_(vocab.DIR_PAD)
    out["rec_ctype"].fill_(vocab.CTYPE_OTHER)
    out["rec_mask"] = torch.zeros((nrows, length), dtype=torch.bool)
    out["flow_valid"] = torch.zeros((nrows, flow_count), dtype=torch.bool)
    for key in ("rec_len_log", "rec_dt_log"):
        out[key] = torch.zeros((nrows, length), dtype=torch.float32)
    for b, row in enumerate(rows):
        n = len(row["rec_dir"])
        for key in ("rec_dir", "rec_ctype", "rec_flow_idx"):
            out[key][b, :n] = torch.as_tensor(row[key])
        sizes = torch.as_tensor(row["rec_len"], dtype=torch.float32)
        deltas = torch.as_tensor(row["rec_dt"], dtype=torch.float32)
        out["rec_len_log"][b, :n] = torch.log1p(sizes)
        out["rec_dt_log"][b, :n] = torch.log1p(deltas.clamp_min(0))
        out["rec_len_bucket"][b, :n] = torch.tensor([vocab.len_bucket(int(s)) for s in row["rec_len"]])
        out["rec_dt_bucket"][b, :n] = torch.tensor([vocab.dt_bucket(t) for t in deltas.tolist()])
        out["rec_mask"][b, :n] = True
        local = []
        positions = {}
        for fi in row["rec_flow_idx"]:
            local.append(positions.get(fi, 0))
            positions[fi] = local[-1] + 1
        out["flow_valid"][b, list(positions)] = True
        out["rec_local_pos"][b, :n] = torch.tensor(local)
    out["labels"] = torch.tensor([r.get("label", -1) for r in rows], dtype=torch.long)
    out["sample_ids"] = [r.get("sample_id") for r in rows]
    out["site_ids"] = [r.get("site_id") for r in rows]
    if privileged:
        out.update(_resource_batch(rows, length, max_resources))
    return out
