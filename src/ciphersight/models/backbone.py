"""层次化 backbone：

  Level-1（流编码器）：把每条 flow 的 records 做「按 flow 分块」的自注意力，
      每条 flow 配一个可学习 FCLS token 汇聚成 flow 表征。一次批量前向用
      block-diagonal 掩码同时处理一个 page 里的所有 flow（共享权重）。
  Level-2（页编码器）：对各 flow 的 FCLS（+ 一个 PCLS）做全连接注意力，
      PCLS 汇聚成 page 表征。

输出：record_h（per-record 上下文向量）、flow_cls（L2 前流表征）、
      flow_ctx（L2 后含跨流上下文的流表征）、page_cls。

内存提示：注意力规模 ~ (Fmax+Lmax)^2。page 粒度请配合 max_records（默认 1024）
与 per_gpu_batch_size 调参；flow 粒度序列短，无压力。
"""

from __future__ import annotations

import torch
import torch.nn as nn

from .record_tokenizer import RecordTokenizer
from .transformer import TransformerEncoder, build_rope_cache, mask_to_bias


class HierarchicalBackbone(nn.Module):
    def __init__(
        self,
        dim: int,
        l1_layers: int,
        l2_layers: int,
        heads: int,
        ffn_mult: int,
        dropout: float,
        max_flows: int,
        attn_impl: str = "sdpa",
        grad_checkpoint: bool = False,
    ):
        super().__init__()
        self.dim = dim
        self.heads = heads
        self.head_dim = dim // heads
        self.max_flows = max_flows
        self.tokenizer = RecordTokenizer(dim, max_flows, dropout)
        self.fcls = nn.Parameter(torch.zeros(dim))
        self.pcls = nn.Parameter(torch.zeros(dim))
        nn.init.normal_(self.fcls, std=0.02)
        nn.init.normal_(self.pcls, std=0.02)
        self.l1 = TransformerEncoder(dim, l1_layers, heads, ffn_mult, dropout,
                                     impl=attn_impl, grad_checkpoint=grad_checkpoint)
        self.l2 = TransformerEncoder(dim, l2_layers, heads, ffn_mult, dropout,
                                     impl=attn_impl, grad_checkpoint=grad_checkpoint)

    def forward(self, batch: dict, mask_positions: torch.Tensor | None = None) -> dict:
        tok = self.tokenizer(batch, mask_positions)        # [B, L, D]
        B, L, D = tok.shape
        device = tok.device
        F = int(batch["flow_valid"].shape[1])
        rec_flow = batch["rec_flow_idx"].clamp(min=0)       # [B, L]
        rec_mask = batch["rec_mask"]                        # [B, L] bool
        flow_valid = batch["flow_valid"]                    # [B, F] bool
        local_pos = batch["rec_local_pos"]                  # [B, L]

        # ── Level-1：FCLS(F) + records(L) ──
        fcls = self.fcls.view(1, 1, D).expand(B, F, D)
        seq = torch.cat([fcls, tok], dim=1)                 # [B, F+L, D]
        S = F + L

        # 每个序列位置的 flow 归属 + 有效性
        fcls_flow = torch.arange(F, device=device).view(1, F).expand(B, F)
        flow_of = torch.cat([fcls_flow, rec_flow], dim=1)   # [B, S]
        valid_of = torch.cat([flow_valid, rec_mask], dim=1) # [B, S]

        # 可见矩阵：同 flow 且双方有效
        same_flow = flow_of.unsqueeze(2) == flow_of.unsqueeze(1)      # [B,S,S]
        both_valid = valid_of.unsqueeze(2) & valid_of.unsqueeze(1)
        visible = same_flow & both_valid
        # 每行至少能看到自己（避免全 -inf 行产生 NaN）
        eye = torch.eye(S, dtype=torch.bool, device=device).unsqueeze(0)
        visible = visible | eye
        bias1 = mask_to_bias(visible)

        # RoPE 位置：FCLS=0，record=local_pos+1
        fcls_pos = torch.zeros(B, F, dtype=torch.long, device=device)
        pos1 = torch.cat([fcls_pos, local_pos + 1], dim=1)
        cos1, sin1 = build_rope_cache(pos1, self.head_dim)

        h1 = self.l1(seq, cos1, sin1, bias1)                # [B, S, D]
        flow_cls = h1[:, :F, :]                             # [B, F, D]
        record_h = h1[:, F:, :]                             # [B, L, D]

        # ── Level-2：PCLS(1) + flow_cls(F) ──
        pcls = self.pcls.view(1, 1, D).expand(B, 1, D)
        seq2 = torch.cat([pcls, flow_cls], dim=1)       # [B, 1+F, D]
        S2 = 1 + F
        valid2 = torch.cat([
            torch.ones(B, 1, dtype=torch.bool, device=device), flow_valid
        ], dim=1)                                       # [B, 1+F]
        both_valid2 = valid2.unsqueeze(2) & valid2.unsqueeze(1)
        eye2 = torch.eye(S2, dtype=torch.bool, device=device).unsqueeze(0)
        visible2 = both_valid2 | eye2
        bias2 = mask_to_bias(visible2)
        pos2 = torch.arange(S2, device=device).view(1, S2).expand(B, S2)
        cos2, sin2 = build_rope_cache(pos2, self.head_dim)

        h2 = self.l2(seq2, cos2, sin2, bias2)           # [B, 1+F, D]
        page_cls = h2[:, 0, :]                          # [B, D]
        flow_ctx = h2[:, 1:, :]                         # [B, F, D]

        return {
            "record_h": record_h,
            "flow_cls": flow_cls,
            "flow_ctx": flow_ctx,
            "page_cls": page_cls,
            "rec_mask": rec_mask,
            "flow_valid": flow_valid,
        }
