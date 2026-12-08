"""带 RoPE 的 pre-LN Transformer 编码器块，支持外部加性注意力掩码与逐 token 位置。

为何自写而非 ``nn.TransformerEncoder``：
  - 需要 RoPE（旋转位置编码），且位置是「每流局部位置」而非全局连续；
  - 需要传入 block-diagonal（按 flow 分块）加性掩码实现层次注意力。
"""

from __future__ import annotations

import torch
import torch.nn as nn
import torch.nn.functional as F
from torch.utils.checkpoint import checkpoint


def build_rope_cache(positions: torch.Tensor, head_dim: int, base: float = 10000.0):
    """根据整型位置张量 [*, S] 生成 cos/sin 缓存 [*, S, head_dim]。"""
    device = positions.device
    half = head_dim // 2
    inv_freq = 1.0 / (base ** (torch.arange(0, half, device=device).float() / half))
    # [*, S, half]
    ang = positions.float().unsqueeze(-1) * inv_freq
    cos = torch.cos(ang).repeat_interleave(2, dim=-1)  # [*, S, head_dim]
    sin = torch.sin(ang).repeat_interleave(2, dim=-1)
    return cos, sin


def _rotate_half(x: torch.Tensor) -> torch.Tensor:
    x1 = x[..., 0::2]
    x2 = x[..., 1::2]
    return torch.stack((-x2, x1), dim=-1).flatten(-2)


def apply_rope(x: torch.Tensor, cos: torch.Tensor, sin: torch.Tensor) -> torch.Tensor:
    """x: [B, H, S, Dh]；cos/sin: [B, S, Dh] → 广播到 head 维。"""
    cos = cos.unsqueeze(1)
    sin = sin.unsqueeze(1)
    return x * cos + _rotate_half(x) * sin


class RoPEAttention(nn.Module):
    def __init__(self, dim: int, heads: int, dropout: float = 0.1, impl: str = "sdpa"):
        super().__init__()
        assert dim % heads == 0
        self.heads = heads
        self.head_dim = dim // heads
        self.dropout = dropout
        self.impl = impl
        self.q = nn.Linear(dim, dim)
        self.k = nn.Linear(dim, dim)
        self.v = nn.Linear(dim, dim)
        self.o = nn.Linear(dim, dim)
        self.drop = nn.Dropout(dropout)

    def forward(self, x, cos, sin, attn_bias):
        # x: [B, S, D]; attn_bias: [B, 1, S, S]（0=可见, -inf=屏蔽）
        B, S, D = x.shape
        q = self.q(x).view(B, S, self.heads, self.head_dim).transpose(1, 2)
        k = self.k(x).view(B, S, self.heads, self.head_dim).transpose(1, 2)
        v = self.v(x).view(B, S, self.heads, self.head_dim).transpose(1, 2)
        if cos is not None:
            q = apply_rope(q, cos, sin)
            k = apply_rope(k, cos, sin)

        if self.impl == "sdpa":
            # 内存高效/Flash 后端：不实体化 [B,H,S,S] 注意力矩阵，显存从 O(S^2) 降到 O(S)。
            # attn_bias 已是加性 mask（0/-inf），可直接作为 attn_mask 传入。
            out = F.scaled_dot_product_attention(
                q, k, v, attn_mask=attn_bias,
                dropout_p=self.dropout if self.training else 0.0,
            )
        else:
            # eager：显式 softmax(QK^T)，便于可视化注意力，但显存 O(S^2)。
            attn = torch.matmul(q, k.transpose(-2, -1)) / (self.head_dim ** 0.5)
            if attn_bias is not None:
                attn = attn + attn_bias
            attn = attn.softmax(dim=-1)
            attn = self.drop(attn)
            out = torch.matmul(attn, v)  # [B, H, S, Dh]
        out = out.transpose(1, 2).contiguous().view(B, S, D)
        return self.o(out)


class EncoderBlock(nn.Module):
    def __init__(self, dim: int, heads: int, ffn_mult: int, dropout: float, impl: str = "sdpa"):
        super().__init__()
        self.ln1 = nn.LayerNorm(dim)
        self.attn = RoPEAttention(dim, heads, dropout, impl=impl)
        self.ln2 = nn.LayerNorm(dim)
        self.ffn = nn.Sequential(
            nn.Linear(dim, dim * ffn_mult),
            nn.GELU(),
            nn.Dropout(dropout),
            nn.Linear(dim * ffn_mult, dim),
        )
        self.drop = nn.Dropout(dropout)

    def forward(self, x, cos, sin, attn_bias):
        x = x + self.drop(self.attn(self.ln1(x), cos, sin, attn_bias))
        x = x + self.drop(self.ffn(self.ln2(x)))
        return x


class TransformerEncoder(nn.Module):
    """pre-LN 多层编码器。RoPE 由调用方按需提供 cos/sin（可为 None）。

    ``impl``：注意力实现（"sdpa" 省显存 / "eager" 可视化）。
    ``grad_checkpoint``：对每个 block 启用激活检查点，用算力换激活显存（缓解 OOM）。
    """

    def __init__(
        self,
        dim: int,
        layers: int,
        heads: int,
        ffn_mult: int,
        dropout: float,
        impl: str = "sdpa",
        grad_checkpoint: bool = False,
    ):
        super().__init__()
        self.grad_checkpoint = grad_checkpoint
        self.blocks = nn.ModuleList(
            [EncoderBlock(dim, heads, ffn_mult, dropout, impl=impl) for _ in range(layers)]
        )
        self.norm = nn.LayerNorm(dim)

    def forward(self, x, cos=None, sin=None, attn_bias=None):
        for blk in self.blocks:
            if self.grad_checkpoint and self.training:
                x = checkpoint(blk, x, cos, sin, attn_bias, use_reentrant=False)
            else:
                x = blk(x, cos, sin, attn_bias)
        return self.norm(x)


def mask_to_bias(visible: torch.Tensor) -> torch.Tensor:
    """bool 可见矩阵 [B, S, S]（True=可见）→ 加性 bias [B,1,S,S]。"""
    bias = torch.zeros_like(visible, dtype=torch.float32)
    bias = bias.masked_fill(~visible, float("-inf"))
    return bias.unsqueeze(1)
