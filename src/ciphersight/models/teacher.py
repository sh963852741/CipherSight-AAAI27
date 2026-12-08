"""特权教师（P2，标准 LUPI）：教师可见密文页表征 + 真值明文结构序列，
学生（仅密文）通过 logit/feature 蒸馏向教师靠拢。仅训练期使用。

教师与学生共享 num_classes。教师自带 CE 监督（让它学得好），蒸馏目标取 detach。
"""

from __future__ import annotations

import torch
import torch.nn as nn

from ..data import vocab
from .transformer import TransformerEncoder


class PrivilegedTeacher(nn.Module):
    def __init__(
        self,
        dim: int,
        num_classes: int,
        layers: int = 4,
        heads: int = 12,
        ffn_mult: int = 4,
        dropout: float = 0.1,
        max_status_bucket: int = 6,
    ):
        super().__init__()
        self.dim = dim
        # 资源属性嵌入（真值明文结构）
        self.mime_emb = nn.Embedding(vocab.MIME_NUM, dim)
        self.method_emb = nn.Embedding(vocab.METHOD_NUM, dim)
        self.status_emb = nn.Embedding(max_status_bucket, dim)
        self.enc_emb = nn.Embedding(vocab.ENC_NUM, dim)
        self.len_scalar = nn.Linear(1, dim)
        self.res_cls = nn.Parameter(torch.zeros(dim))
        nn.init.normal_(self.res_cls, std=0.02)
        self.norm = nn.LayerNorm(dim)
        self.encoder = TransformerEncoder(dim, layers, heads, ffn_mult, dropout)
        self.fuse = nn.Sequential(nn.Linear(dim * 2, dim), nn.GELU(), nn.LayerNorm(dim))
        self.classifier = nn.Linear(dim, num_classes)

    def forward(self, batch: dict, page_cls: torch.Tensor) -> dict:
        """page_cls: 学生 backbone 的页表征（建议 detach 传入，教师不回传 backbone）。"""
        res_valid = batch["res_valid"]                      # [B, R] bool
        B, R = res_valid.shape
        device = page_cls.device
        res_tok = (
            self.mime_emb(batch["res_mime"])
            + self.method_emb(batch["res_method"])
            + self.status_emb(batch["res_status"])
            + self.enc_emb(batch["res_enc"])
            + self.len_scalar(batch["res_lenlog"].unsqueeze(-1))
        )
        res_tok = self.norm(res_tok)                        # [B, R, D]
        cls = self.res_cls.view(1, 1, -1).expand(B, 1, -1)
        seq = torch.cat([cls, res_tok], dim=1)              # [B, 1+R, D]
        valid = torch.cat([
            torch.ones(B, 1, dtype=torch.bool, device=device), res_valid
        ], dim=1)
        both = valid.unsqueeze(2) & valid.unsqueeze(1)
        eye = torch.eye(1 + R, dtype=torch.bool, device=device).unsqueeze(0)
        from .transformer import mask_to_bias
        bias = mask_to_bias(both | eye)
        h = self.encoder(seq, attn_bias=bias)               # 无 RoPE（资源序列无序）
        struct_repr = h[:, 0, :]                            # [B, D]
        fused = self.fuse(torch.cat([page_cls, struct_repr], dim=-1))
        logits = self.classifier(fused)
        return {"teacher_logits": logits, "teacher_feat": fused}
