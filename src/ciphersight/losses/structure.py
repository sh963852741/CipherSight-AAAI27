"""结构相关损失（P1 密集监督 + SSL 重建）。

  - mrm_loss：掩码 record 重建（dir/len/ctype），仅在被掩码且有效处计。
  - segmentation_loss：boundary(BIO) + inner_ctype 逐 record CE。
  - attr_loss：资源级长度桶 + MIME CE。
  - count_loss：资源 record 计数回归（Smooth L1，对 log 计数）。
"""

from __future__ import annotations

import torch
import torch.nn.functional as F

from ..data import vocab


def _ce_ignore_all_safe(logits: torch.Tensor, target: torch.Tensor, ignore_index: int) -> torch.Tensor:
    flat_logits = logits.reshape(-1, logits.shape[-1])
    flat_target = target.reshape(-1)
    valid = flat_target != ignore_index
    if valid.sum() == 0:
        return flat_logits.sum() * 0.0
    return F.cross_entropy(flat_logits[valid], flat_target[valid])


def mrm_loss(mrm_out: dict, batch: dict, mask_positions: torch.Tensor) -> torch.Tensor:
    sel = mask_positions & batch["rec_mask"]
    if sel.sum() == 0:
        return sum(v.sum() for v in mrm_out.values()) * 0.0
    dir_l = F.cross_entropy(mrm_out["mrm_dir"][sel], batch["rec_dir"][sel])
    len_l = F.cross_entropy(mrm_out["mrm_len"][sel], batch["rec_len_bucket"][sel])
    ctype_l = F.cross_entropy(mrm_out["mrm_ctype"][sel], batch["rec_ctype"][sel])
    return dir_l + len_l + ctype_l


def segmentation_loss(struct_record: dict, batch: dict) -> torch.Tensor:
    b_logits = struct_record["boundary_logits"]          # [B, L, 3]
    i_logits = struct_record["inner_ctype_logits"]       # [B, L, MIME]
    b_loss = _ce_ignore_all_safe(b_logits, batch["boundary_label"], vocab.IGNORE_INDEX)
    i_loss = _ce_ignore_all_safe(i_logits, batch["inner_ctype_label"], vocab.IGNORE_INDEX)
    return b_loss + i_loss


def attr_loss(struct_resource: dict, batch: dict) -> torch.Tensor:
    if "res_mime_flat" not in batch or batch["res_mime_flat"].numel() == 0:
        return (struct_resource["attr_len_logits"].sum() + struct_resource["attr_mime_logits"].sum()) * 0.0
    len_l = F.cross_entropy(struct_resource["attr_len_logits"], batch["res_lenbucket_flat"])
    mime_l = F.cross_entropy(struct_resource["attr_mime_logits"], batch["res_mime_flat"])
    return len_l + mime_l


def count_loss(struct_resource: dict, batch: dict) -> torch.Tensor:
    if "res_pool_span_mask" not in batch or batch["res_pool_span_mask"].numel() == 0:
        return struct_resource["count_pred"].sum() * 0.0
    target = torch.log1p(batch["res_pool_span_mask"].float().sum(dim=1))
    return F.smooth_l1_loss(struct_resource["count_pred"], target)
