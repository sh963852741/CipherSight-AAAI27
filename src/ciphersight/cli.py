"""Command-line interface for preparing visits, training, and predicting."""

import argparse
import sys


def main(argv=None):
    args = sys.argv[1:] if argv is None else argv
    parser = argparse.ArgumentParser(prog="ciphersight", description=__doc__)
    parser.add_argument("command", choices=("prepare", "train", "predict"))
    command = parser.parse_args(args[:1]).command
    if command == "prepare":
        from .prepare import main as run
    elif command == "train":
        from .train.cli import main as run
    else:
        from .predict import main as run
    return run(args[1:])
