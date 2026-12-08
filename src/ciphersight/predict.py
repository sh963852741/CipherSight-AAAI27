"""Predict the class of one page visit with a merged CipherSight student."""

import argparse
import json
from pathlib import Path
import subprocess
import tempfile

import torch

from .config import ModelConfig
from .data import collate_pages, load_pages
from .models import CipherSight
from .prepare import prepare_capture


def predict_one(checkpoint, records, device):
    checkpoint = Path(checkpoint)
    directory = checkpoint if checkpoint.is_dir() else checkpoint.parent
    weights = directory / "student.pt" if checkpoint.is_dir() else checkpoint
    config = ModelConfig(**json.loads((directory / "model_config.json").read_text(encoding="utf-8")))
    labels = json.loads((directory / "labels.json").read_text(encoding="utf-8"))
    if not isinstance(labels, dict) or not labels or any(type(i) is not int for i in labels.values()):
        raise ValueError("labels.json must map class names to integer indices.")
    if set(labels.values()) != set(range(len(labels))):
        raise ValueError("labels.json must contain one entry for each class index.")
    pages = load_pages(records, privileged=False, max_records=config.max_records, read_metadata=False)
    if len(pages) != 1:
        raise ValueError(f"Single-visit prediction requires exactly one page, received {len(pages)}.")
    model = CipherSight(config, num_classes=len(labels))
    model.load_state_dict(torch.load(weights, map_location="cpu", weights_only=True), strict=True)
    model.to(device).eval()
    batch = collate_pages([pages[0]], privileged=False)
    batch = {k: v.to(device) if isinstance(v, torch.Tensor) else v for k, v in batch.items()}
    with torch.inference_mode():
        logits = model.forward_infer(batch)["page_logits"][0]
        if not torch.isfinite(logits).all():
            raise ValueError("The student produced non-finite logits for this visit.")
        probabilities = logits.float().softmax(dim=-1)
        index = int(probabilities.argmax().item())
    name = next(label for label, value in labels.items() if value == index)
    return {"class_id": index, "label": name, "confidence": float(probabilities[index].item())}


def main(argv=None):
    parser = argparse.ArgumentParser(prog="ciphersight predict", description=__doc__)
    parser.add_argument("--checkpoint", required=True, type=Path,
                        help="Trained student directory, or student.pt beside its JSON files")
    source = parser.add_mutually_exclusive_group(required=True)
    source.add_argument("--pcap", type=Path, help="Encrypted TLS-over-TCP capture of one visit")
    source.add_argument("--records", type=Path, help="Single-visit Parquet with the five TLS columns")
    parser.add_argument("--decoder", type=Path, help="PreciseDecode executable or DLL for --pcap")
    parser.add_argument("--device", choices=("cpu", "cuda"),
                        default="cuda" if torch.cuda.is_available() else "cpu")
    args = parser.parse_args(argv)
    if args.records is not None and args.decoder is not None:
        parser.error("--decoder applies only to --pcap.")
    try:
        if args.pcap is not None:
            with tempfile.TemporaryDirectory(prefix="ciphersight-visit-") as temporary:
                records = Path(temporary) / "visit.parquet"
                prepare_capture(args.pcap, records, decoder=args.decoder)
                result = predict_one(args.checkpoint, records, args.device)
        else:
            result = predict_one(args.checkpoint, args.records, args.device)
    except (OSError, ValueError, RuntimeError, subprocess.CalledProcessError) as error:
        parser.exit(1, f"{parser.prog}: {error}\n")
    print(json.dumps(result, ensure_ascii=False, allow_nan=False))
