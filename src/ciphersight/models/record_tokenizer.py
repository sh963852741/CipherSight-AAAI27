"""RecordTokenizer：单条 TLS record → D 维 token embedding。

特征（测试期均可用）：方向、长度(桶+log)、Δt(桶+log)、外层 ctype、flow 段。
位置编码用 RoPE，在编码器注意力里施加，这里不加可学习位置。
"""

from __future__ import annotations

import torch
import torch.nn as nn

from ..data import vocab


class RecordTokenizer(nn.Module):
    def __init__(self, dim: int, max_flows: int, dropout: float = 0.1):
        super().__init__()
        self.dim = dim
        self.dir_emb = nn.Embedding(vocab.DIR_NUM, dim)
        self.len_bucket_emb = nn.Embedding(vocab.LEN_NUM_BUCKETS, dim)
        self.dt_bucket_emb = nn.Embedding(vocab.DT_NUM_BUCKETS, dim)
        self.ctype_emb = nn.Embedding(vocab.CTYPE_NUM, dim)
        self.flow_seg_emb = nn.Embedding(max_flows + 1, dim)
        self.len_scalar = nn.Linear(1, dim)
        self.dt_scalar = nn.Linear(1, dim)
        self.norm = nn.LayerNorm(dim)
        self.drop = nn.Dropout(dropout)
        # MRM 掩码用的可学习 token
        self.mask_token = nn.Parameter(torch.zeros(dim))
        nn.init.normal_(self.mask_token, std=0.02)

    def forward(self, batch: dict, mask_positions: torch.Tensor | None = None) -> torch.Tensor:
        """返回 token embedding [B, L, D]。

        mask_positions: 可选 bool [B, L]，True 处替换为 mask_token（MRM 用）。
        """
        flow_idx = batch["rec_flow_idx"].clamp(min=0, max=self.flow_seg_emb.num_embeddings - 1)
        tok = (
            self.dir_emb(batch["rec_dir"])
            + self.len_bucket_emb(batch["rec_len_bucket"])
            + self.len_scalar(batch["rec_len_log"].unsqueeze(-1))
            + self.dt_bucket_emb(batch["rec_dt_bucket"])
            + self.dt_scalar(batch["rec_dt_log"].unsqueeze(-1))
            + self.ctype_emb(batch["rec_ctype"])
            + self.flow_seg_emb(flow_idx)
        )
        tok = self.norm(tok)
        if mask_positions is not None:
            tok = torch.where(
                mask_positions.unsqueeze(-1), self.mask_token.view(1, 1, -1), tok
            )
        return self.drop(tok)
