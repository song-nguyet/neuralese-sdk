#!/usr/bin/env python3
"""Run the frozen NTP v0.5 interop corpus through the pure-Python stdlib runner."""
from __future__ import annotations

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "python"))

from neuralese_sdk.ntp05_interop import load_corpus, run_conformance  # noqa: E402

def main() -> int:
    corpus = load_corpus(ROOT / "spec" / "ntp05_interop" / "vectors_v1.json")
    report = run_conformance(corpus)
    print(json.dumps(report, indent=2, sort_keys=True))
    return 0 if report["all_passed"] else 1

if __name__ == "__main__":
    raise SystemExit(main())
