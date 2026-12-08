"""轻量 LoRA：把 backbone 里选定的 nn.Linear 替换成低秩适配版本。

Stage 2 freezes the pretrained backbone and trains low-rank updates together
with the classification and training-only auxiliary heads. The merged
checkpoint has the same parameter names as the ciphertext-only inference model.

仅依赖 torch，不引入 peft（本模型非 HF 结构，自管更稳）。
"""

from __future__ import annotations

import math

import torch
import torch.nn as nn


class LoRALinear(nn.Module):
    """包装一个已存在的 nn.Linear：冻结其 weight/bias，加上 B@A 低秩增量。

    y = x W^T + b + (alpha/r) * (x A^T) B^T
    """

    def __init__(self, base: nn.Linear, r: int = 8, alpha: int = 16, dropout: float = 0.0):
        super().__init__()
        self.base = base
        for p in self.base.parameters():
            p.requires_grad_(False)
        self.r = r
        self.scaling = alpha / r
        self.drop = nn.Dropout(dropout) if dropout > 0 else nn.Identity()
        self.lora_A = nn.Parameter(torch.zeros(r, base.in_features))
        self.lora_B = nn.Parameter(torch.zeros(base.out_features, r))
        nn.init.kaiming_uniform_(self.lora_A, a=math.sqrt(5))
        nn.init.zeros_(self.lora_B)  # 初始增量为 0 → 训练起点等于原始权重

    def forward(self, x: torch.Tensor) -> torch.Tensor:
        out = self.base(x)
        delta = self.drop(x) @ self.lora_A.t() @ self.lora_B.t()
        return out + self.scaling * delta


def _match(name: str, targets: list[str]) -> bool:
    return any(t in name for t in targets)


def inject_lora(
    root: nn.Module,
    targets: list[str],
    r: int = 8,
    alpha: int = 16,
    dropout: float = 0.0,
    prefix: str = "",
) -> int:
    """把 root 下名字命中 targets 子串的 nn.Linear 原地替换为 LoRALinear。返回替换数量。"""
    n = 0
    for child_name, child in list(root.named_children()):
        full = f"{prefix}{child_name}"
        if isinstance(child, nn.Linear) and _match(full, targets):
            setattr(root, child_name, LoRALinear(child, r=r, alpha=alpha, dropout=dropout))
            n += 1
        else:
            n += inject_lora(child, targets, r, alpha, dropout, prefix=f"{full}.")
    return n


def mark_lora_only_trainable(backbone: nn.Module) -> None:
    """冻结 backbone 全部主权重，仅保留 LoRA 参数可训练。"""
    for name, p in backbone.named_parameters():
        p.requires_grad_("lora_A" in name or "lora_B" in name)


@torch.no_grad()
def merged_state_dict(model: nn.Module) -> dict:
    """返回把 LoRA 折叠进基础权重后的 state_dict（键名回到普通 nn.Linear）。

    这样保存的 ckpt 与「未注入 LoRA 的推理模型」键名一致，推理无需感知 LoRA。
    不改动在训练中的活动模型。
    """
    sd = model.state_dict()
    lora_modules = {name for name, m in model.named_modules() if isinstance(m, LoRALinear)}
    scaling = {name: m.scaling for name, m in model.named_modules() if isinstance(m, LoRALinear)}
    out = {}
    for k, v in sd.items():
        owner = next((n for n in lora_modules if k.startswith(f"{n}.")), None)
        if owner is None:
            out[k] = v
            continue
        # 折叠：仅在遇到 base.weight 时计算合并权重，丢弃 lora_A/lora_B、改名 base.* → *
        if k == f"{owner}.base.weight":
            A = sd[f"{owner}.lora_A"]
            B = sd[f"{owner}.lora_B"]
            out[f"{owner}.weight"] = v + scaling[owner] * (B @ A)
        elif k == f"{owner}.base.bias":
            out[f"{owner}.bias"] = v
        # 其余（lora_A / lora_B）丢弃
    return out
