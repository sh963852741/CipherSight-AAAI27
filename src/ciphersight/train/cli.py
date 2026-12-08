"""Run MRM pretraining and LoRA fine-tuning for one training split."""

from __future__ import annotations

import argparse
from dataclasses import asdict
from functools import partial
import json
import os
from pathlib import Path
from tempfile import TemporaryDirectory

import torch
import torch.distributed as dist
import torch.nn.functional as F
from torch import nn
from torch.nn.parallel import DistributedDataParallel
from torch.utils.data import DataLoader, DistributedSampler

from ..config import ModelConfig, TrainingConfig, load_config
from ..data import collate_pages, load_pages
from ..losses.distill import kd_feat_loss, kd_logit_loss
from ..losses.structure import attr_loss, count_loss, mrm_loss, segmentation_loss
from ..models import CipherSight
from ..models.lora import inject_lora, mark_lora_only_trainable, merged_state_dict
from ..models.teacher import PrivilegedTeacher


class StageObjective(nn.Module):
    """One scalar objective per batch, including the separate training-only teacher."""

    def __init__(self, student, weights, stage, teacher=None):
        super().__init__()
        self.student = student
        self.weights = weights
        self.stage = stage
        self.teacher = teacher

    def forward(self, batch):
        w = self.weights
        if self.stage == "pretrain":
            valid = batch["rec_mask"]
            mask = (torch.rand_like(valid, dtype=torch.float32) < w["mask_ratio"]) & valid
            out = self.student(batch, mask)
            loss = w["mrm"] * mrm_loss(out["mrm"], batch, mask)
            if "struct_record" in out:
                loss = loss + w["seg"] * segmentation_loss(out["struct_record"], batch)
            if "struct_resource" in out:
                loss = loss + w["attr"] * attr_loss(out["struct_resource"], batch)
                loss = loss + w["count"] * count_loss(out["struct_resource"], batch)
            return loss

        out = self.student(batch)
        labels = batch["labels"]
        ce = partial(F.cross_entropy, target=labels, label_smoothing=w["label_smoothing"])
        loss = w["ce_page"] * ce(out["page_logits"])
        if self.teacher is not None:
            taught = self.teacher(batch, out["page_cls"].detach())
            loss = loss + ce(taught["teacher_logits"])
            loss = loss + w["kd_logit"] * kd_logit_loss(
                out["page_logits"], taught["teacher_logits"].detach(), w["temperature"])
            loss = loss + w["kd_feat"] * kd_feat_loss(
                out["page_cls"], taught["teacher_feat"].detach())
        return loss


def train_stage(objective, dataset, cfg, device, world_size, rank, privileged):
    sampler = DistributedSampler(dataset, seed=cfg.seed) if world_size > 1 else None
    loader = DataLoader(
        dataset, batch_size=cfg.batch_size, shuffle=sampler is None, sampler=sampler,
        collate_fn=partial(collate_pages, privileged=privileged, max_resources=cfg.max_resources),
        num_workers=cfg.workers if device.type == "cuda" else 0,
        drop_last=len(dataset) >= cfg.batch_size * world_size,
        pin_memory=device.type == "cuda",
    )
    stage = objective.stage
    steps = cfg.pretrain_steps if stage == "pretrain" else cfg.finetune_steps
    objective.to(device).train()
    params = [p for p in objective.parameters() if p.requires_grad]
    if world_size > 1:
        objective = DistributedDataParallel(
            objective, device_ids=[device.index] if device.type == "cuda" else None,
            find_unused_parameters=stage == "pretrain",
        )
    optimizer = torch.optim.AdamW(params, lr=cfg.lr, betas=tuple(cfg.betas), weight_decay=cfg.weight_decay)
    accumulation = cfg.grad_accum // world_size
    epoch = 0
    iterator = iter(loader)
    for step in range(1, steps + 1):
        optimizer.zero_grad(set_to_none=True)
        for _ in range(accumulation):
            batch = next(iterator, None)
            if batch is None:
                epoch += 1
                if sampler is not None:
                    sampler.set_epoch(epoch)
                iterator = iter(loader)
                batch = next(iterator)
            batch = {k: v.to(device, non_blocking=True) if torch.is_tensor(v) else v for k, v in batch.items()}
            with torch.autocast(device_type=device.type, dtype=torch.bfloat16,
                                enabled=cfg.precision == "bf16"):
                loss = objective(batch)
            if not torch.isfinite(loss.detach()):
                raise FloatingPointError(f"Non-finite loss during {stage} step {step}")
            (loss / accumulation).backward()
        nn.utils.clip_grad_norm_(params, cfg.grad_clip)
        optimizer.step()
        if rank == 0 and (step == 1 or step == steps or step % 100 == 0):
            print(f"{stage} {step}/{steps} loss={loss.item():.5f}", flush=True)


def save_student(student, model_cfg, labels, output_dir):
    output_dir.parent.mkdir(parents=True, exist_ok=True)
    with TemporaryDirectory(dir=output_dir.parent) as tmp:
        bundle = Path(tmp) / "checkpoint"
        bundle.mkdir()
        torch.save({k: v.detach().cpu() for k, v in merged_state_dict(student).items()}, bundle / "student.pt")
        for name, data in [("model_config.json", asdict(model_cfg)), ("labels.json", labels)]:
            (bundle / name).write_text(json.dumps(data, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
        if output_dir.is_dir():
            output_dir.rmdir()  # Succeeds only if the caller supplied an empty directory.
        bundle.rename(output_dir)


def run(args):
    raw = load_config(args.preset, args.config)
    cfg = TrainingConfig(**raw["train"])
    model_cfg = ModelConfig(**raw["model"], max_records=cfg.max_records)
    if args.seed is not None:
        cfg.seed = args.seed
    world = int(os.environ.get("WORLD_SIZE", "1"))
    if world < 1 or cfg.grad_accum % world:
        raise ValueError("train.grad_accum must be divisible by the number of training processes.")
    if args.output.exists() and (not args.output.is_dir() or any(args.output.iterdir())):
        raise ValueError(f"Choose a new or empty output directory: {args.output}")
    local_rank = int(os.environ.get("LOCAL_RANK", "0"))
    device = torch.device("cuda", local_rank) if torch.cuda.is_available() else torch.device("cpu")
    if device.type == "cuda":
        torch.cuda.set_device(device)
    if world > 1:
        dist.init_process_group(backend="nccl" if device.type == "cuda" else "gloo")
    rank = dist.get_rank() if world > 1 else 0
    try:
        privileged = raw["supervision"]["pretrain_structure"]
        teacher_on = raw["supervision"]["finetune_teacher"]
        dataset = load_pages(args.data, privileged=privileged or teacher_on, max_records=cfg.max_records,
                             split="train", split_manifest=args.split_manifest)
        labels = dataset.label_map
        if not len(dataset) or not labels or sorted(labels.values()) != list(range(len(labels))):
            raise ValueError("Expected a nonempty training split with contiguous class IDs.")
        if any(row[-1] not in labels for row in dataset.index):
            raise ValueError("Training requires a site_id or a manifest label for every selected page.")

        torch.manual_seed(cfg.seed)
        first = CipherSight(model_cfg, len(labels), pretrain_structure=privileged)
        first.cls_heads.requires_grad_(False)
        train_stage(StageObjective(first, raw["loss"], "pretrain"), dataset, cfg, device, world, rank, privileged)
        backbone = first.backbone.cpu().state_dict()
        del first

        # Both original stage executables reset the seed. Stage 2 loads only the backbone.
        torch.manual_seed(cfg.seed)
        student = CipherSight(model_cfg, len(labels))
        student.backbone.load_state_dict(backbone, strict=True)
        del backbone
        n = inject_lora(student.backbone, ["attn.q", "attn.k", "attn.v", "attn.o"],
                        r=cfg.lora_r, alpha=cfg.lora_alpha)
        if n != 4 * (model_cfg.l1_layers + model_cfg.l2_layers):
            raise RuntimeError("Unexpected number of LoRA attention projections.")
        mark_lora_only_trainable(student.backbone)
        student.mrm_head.requires_grad_(False)
        teacher = PrivilegedTeacher(model_cfg.hidden, len(labels), layers=cfg.teacher_layers,
                                    heads=model_cfg.heads) if teacher_on else None
        train_stage(StageObjective(student, raw["loss"], "finetune", teacher), dataset, cfg,
                    device, world, rank, teacher_on)
        if rank == 0:
            save_student(student, model_cfg, labels, args.output)
    finally:
        if world > 1:
            dist.destroy_process_group()


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--preset", choices=["p2_only", "tls_only"], required=True)
    parser.add_argument("--data", required=True, help="Training Parquet file, directory or glob")
    parser.add_argument("--output", required=True, type=Path)
    parser.add_argument("--config", type=Path, help="Optional YAML overrides for model and train settings")
    parser.add_argument("--seed", type=int)
    parser.add_argument("--split-manifest", type=Path, help="CSV assigning pages to train/test splits")
    run(parser.parse_args(argv))


if __name__ == "__main__":
    main()
