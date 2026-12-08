"""Architecture and training settings for the released page classifier."""

from __future__ import annotations

from dataclasses import dataclass, field
from importlib import resources
from pathlib import Path

import yaml


@dataclass
class ModelConfig:
    hidden: int = 768
    heads: int = 12
    l1_layers: int = 10
    l2_layers: int = 4
    ffn_mult: int = 4
    dropout: float = 0.1
    max_flows_per_page: int = 64
    max_records: int = 1024
    grad_checkpoint: bool = True
    attn_impl: str = "sdpa"

    def __post_init__(self):
        if min(self.hidden, self.heads, self.l1_layers, self.l2_layers,
               self.ffn_mult, self.max_flows_per_page, self.max_records) < 1:
            raise ValueError("Model dimensions must be positive.")
        if self.hidden % (2 * self.heads):
            raise ValueError("Each attention head needs an even dimension for RoPE.")
        if self.attn_impl not in {"sdpa", "eager"}:
            raise ValueError("Unknown attention implementation.")


@dataclass
class TrainingConfig:
    pretrain_steps: int
    finetune_steps: int
    batch_size: int
    grad_accum: int
    precision: str
    seed: int
    teacher_layers: int
    max_records: int
    max_resources: int
    workers: int
    lr: float
    weight_decay: float
    grad_clip: float
    lora_r: int
    lora_alpha: int
    betas: list[float] = field(default_factory=lambda: [0.9, 0.95])

    def __post_init__(self):
        if min(self.pretrain_steps, self.finetune_steps, self.batch_size, self.grad_accum,
               self.max_records, self.max_resources, self.teacher_layers,
               self.lora_r, self.lora_alpha) < 1:
            raise ValueError("Steps, batch and architecture limits must be positive.")
        if self.precision not in {"bf16", "fp32"}:
            raise ValueError("precision must be bf16 or fp32.")
        if self.workers < 0 or self.lr <= 0 or self.grad_clip <= 0:
            raise ValueError("Invalid optimizer or data loader configuration.")


def load_config(preset: str, override: Path | None = None) -> dict:
    if preset not in {"tls_only", "p2_only"}:
        raise ValueError(f"Unknown preset {preset!r}")
    try:
        folder = resources.files("ciphersight.presets")
    except ModuleNotFoundError:
        folder = Path(__file__).resolve().parents[2] / "configs"
    cfg = yaml.safe_load(folder.joinpath(f"{preset}.yaml").read_text(encoding="utf-8"))
    if override:
        changes = yaml.safe_load(Path(override).read_text(encoding="utf-8")) or {}
        for section, update in changes.items():
            if section == "preset" and update == preset:
                continue
            if section in ("model", "train"):
                if not isinstance(update, dict) or not update.keys() <= cfg[section].keys():
                    raise ValueError(f"Unknown or invalid {section} setting in {override}")
                cfg[section].update(update)
            elif section in cfg and update == cfg[section]:
                continue
            else:
                raise ValueError(f"Configuration conflicts with {preset!r}: {section}")
    return cfg
