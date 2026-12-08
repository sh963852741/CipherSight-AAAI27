"""分类头：per-flow（流粒度）与 per-pcap（页粒度）双头，均输出 num_classes 维 logits。"""

from __future__ import annotations

import torch.nn as nn


class _MLPHead(nn.Module):
    def __init__(self, dim: int, num_classes: int, dropout: float):
        super().__init__()
        self.net = nn.Sequential(
            nn.Linear(dim, dim),
            nn.GELU(),
            nn.Dropout(dropout),
            nn.Linear(dim, num_classes),
        )

    def forward(self, x):
        return self.net(x)


class ClassificationHeads(nn.Module):
    def __init__(self, dim: int, num_classes: int, dropout: float = 0.1):
        super().__init__()
        self.flow_head = _MLPHead(dim, num_classes, dropout)
        self.page_head = _MLPHead(dim, num_classes, dropout)

    def forward_flow(self, flow_repr):
        return self.flow_head(flow_repr)

    def forward_page(self, page_repr):
        return self.page_head(page_repr)
