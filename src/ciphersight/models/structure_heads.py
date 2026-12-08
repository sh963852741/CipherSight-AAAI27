"""结构预测头（P1 密集监督）：从 per-record 表征预测明文结构。

  - boundary_head：record 是否资源边界（BIO 3 类）。
  - inner_ctype_head：record 的内层内容类型（10 类 MIME）。
  - attr_head：资源级属性（长度桶 + MIME），输入为资源 span 池化后的向量。
  - count_head：资源占用 record 数（回归 log 计数）。
"""

from __future__ import annotations

import torch
import torch.nn as nn

from ..data import vocab


class StructureHeads(nn.Module):
    def __init__(self, dim: int):
        super().__init__()
        self.boundary_head = nn.Linear(dim, vocab.BIO_NUM)
        self.inner_ctype_head = nn.Linear(dim, vocab.MIME_NUM)
        self.attr_len_head = nn.Linear(dim, vocab.LEN_NUM_BUCKETS)
        self.attr_mime_head = nn.Linear(dim, vocab.MIME_NUM)
        self.count_head = nn.Linear(dim, 1)

    def forward_record(self, record_h):
        """逐 record 预测 boundary / inner_ctype。"""
        return {
            "boundary_logits": self.boundary_head(record_h),
            "inner_ctype_logits": self.inner_ctype_head(record_h),
        }

    def forward_resource(self, res_vec):
        """资源级 span 池化向量 → 长度桶 / MIME / 计数。"""
        return {
            "attr_len_logits": self.attr_len_head(res_vec),
            "attr_mime_logits": self.attr_mime_head(res_vec),
            "count_pred": self.count_head(res_vec).squeeze(-1),
        }


def pool_resource_vectors(record_h, sample_idx, span_idx, span_mask):
    """按资源 span 对 record_h 做 masked mean-pool。

    record_h: [B, L, D]；sample_idx: [R]；span_idx: [R, MAX_SPAN]；span_mask: [R, MAX_SPAN]。
    返回 [R, D]。
    """
    if sample_idx.numel() == 0:
        return record_h.new_zeros((0, record_h.shape[-1]))
    gathered = record_h[sample_idx]                         # [R, L, D]
    idx = span_idx.unsqueeze(-1).expand(-1, -1, gathered.shape[-1])
    picked = torch.gather(gathered, 1, idx)                 # [R, MAX_SPAN, D]
    m = span_mask.unsqueeze(-1).float()
    summed = (picked * m).sum(dim=1)
    denom = m.sum(dim=1).clamp(min=1.0)
    return summed / denom
