"""Hierarchical TLS student with the state-dict layout of the paper checkpoints."""

import torch
from torch import nn

from ..config import ModelConfig
from ..data import vocab
from .backbone import HierarchicalBackbone
from .heads import ClassificationHeads
from .structure_heads import StructureHeads, pool_resource_vectors


class MRMHead(nn.Module):
    def __init__(self, dim: int):
        super().__init__()
        self.dir_head = nn.Linear(dim, vocab.DIR_NUM)
        self.len_head = nn.Linear(dim, vocab.LEN_NUM_BUCKETS)
        self.ctype_head = nn.Linear(dim, vocab.CTYPE_NUM)

    def forward(self, records):
        return {
            "mrm_dir": self.dir_head(records),
            "mrm_len": self.len_head(records),
            "mrm_ctype": self.ctype_head(records),
        }


class CipherSight(nn.Module):
    def __init__(self, cfg: ModelConfig, num_classes: int, *, pretrain_structure: bool = False):
        super().__init__()
        self.backbone = HierarchicalBackbone(
            cfg.hidden, cfg.l1_layers, cfg.l2_layers, cfg.heads, cfg.ffn_mult, cfg.dropout,
            cfg.max_flows_per_page, cfg.attn_impl, cfg.grad_checkpoint,
        )
        # The archived merged student also stores its unused flow and MRM heads.
        self.cls_heads = ClassificationHeads(cfg.hidden, num_classes, cfg.dropout)
        self.cls_heads.flow_head.requires_grad_(False)
        self.mrm_head = MRMHead(cfg.hidden)
        self.structure_heads = StructureHeads(cfg.hidden) if pretrain_structure else None

    def forward(self, batch: dict, mask_positions: torch.Tensor | None = None):
        encoded = self.backbone(batch, mask_positions)
        if mask_positions is None:
            feature = encoded["page_cls"]
            return {"page_cls": feature, "page_logits": self.cls_heads.forward_page(feature)}

        records = encoded["record_h"]
        out = {"mrm": self.mrm_head(records)}
        if self.structure_heads is not None:
            out["struct_record"] = self.structure_heads.forward_record(records)
            if batch["res_pool_sample_idx"].numel():
                pooled = pool_resource_vectors(records, batch["res_pool_sample_idx"],
                                               batch["res_pool_span_idx"], batch["res_pool_span_mask"])
                out["struct_resource"] = self.structure_heads.forward_resource(pooled)
        return out

    @torch.no_grad()
    def forward_infer(self, batch: dict):
        forbidden = {"boundary_label", "inner_ctype_label", "resource_id", "page_path_target",
                     "rec_inner_ctype", "rec_boundary", "rec_resource_id"}
        if any(k in forbidden or k.startswith(("res_", "text_")) for k in batch):
            raise ValueError("Submit observable TLS tensors only to forward_infer.")
        return self.forward(batch)
