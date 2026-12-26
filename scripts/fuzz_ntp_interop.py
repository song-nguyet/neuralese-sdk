#!/usr/bin/env python3
"""Run the deterministic self-consistency fuzz harness for NTP v0.1-v0.4."""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

SDK_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(SDK_ROOT / "python"))

from neuralese_sdk.ntp_interop_fuzz import FUZZ_GENERATOR_VERSION, run_fuzz  # noqa: E402


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--seed", type=int, default=20261226)
    parser.add_argument("--cases", type=int, default=10000)
    parser.add_argument("--out", type=Path, default=None)
    args = parser.parse_args()
    report = run_fuzz(seed=args.seed, cases=args.cases)
    report["tool"] = {"name": "fuzz_ntp_interop", "generator_version": FUZZ_GENERATOR_VERSION}
    text = json.dumps(report, indent=2, sort_keys=True, ensure_ascii=False) + "\n"
    if args.out is not None:
        args.out.parent.mkdir(parents=True, exist_ok=True)
        args.out.write_text(text, encoding="utf-8")
    print(text, end="")
    return 0 if report["all_passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
