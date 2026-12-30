#!/usr/bin/env python3
"""Run the draft frozen NTP v0.1-v0.4 interop vector corpus against the pure-Python reference SDK."""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

SDK_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(SDK_ROOT / "python"))

from neuralese_sdk.ntp_interop import ReferencePythonTarget, load_corpus, run_conformance  # noqa: E402


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--vectors",
        type=Path,
        default=SDK_ROOT / "spec" / "ntp_interop" / "vectors_v1.json",
    )
    parser.add_argument("--manifest", type=Path, default=None)
    parser.add_argument("--out", type=Path, default=None)
    args = parser.parse_args()
    corpus = load_corpus(args.vectors, args.manifest)
    report = run_conformance(corpus, target=ReferencePythonTarget())
    text = json.dumps(report, indent=2, sort_keys=True, ensure_ascii=False) + "\n"
    if args.out is not None:
        args.out.parent.mkdir(parents=True, exist_ok=True)
        args.out.write_text(text, encoding="utf-8")
    print(text, end="")
    return 0 if report["all_passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
