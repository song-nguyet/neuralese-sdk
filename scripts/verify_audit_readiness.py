#!/usr/bin/env python3
"""Deterministic audit-readiness consistency check (stdlib only).

Verifies that the wire-version constants advertised by Rust code, HTTP capabilities, docs,
frozen corpora and tests are present and mutually consistent.
"""
from __future__ import annotations

import hashlib
import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def read(rel: str) -> str:
    return (ROOT / rel).read_text(encoding="utf-8")


def check(cond: bool, message: str, failures: list[str]) -> None:
    if not cond:
        failures.append(message)


def file_sha(rel: str) -> str:
    return hashlib.sha256((ROOT / rel).read_bytes()).hexdigest()


def canonical_sha(payload) -> str:
    raw = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False)
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


def main() -> int:
    failures: list[str] = []

    # 1. Wire version constants in Rust source.
    rust_consts = {
        "ntp_v05.rs": ("NTP05_WIRE_VERSION", "0x06"),
        "ntp_v06.rs": ("NTP06_WIRE_VERSION", "0x07"),
        "ntp_v07.rs": ("NTP07_WIRE_VERSION", "0x08"),
        "ntp_v08.rs": ("NTP08_WIRE_VERSION", "0x09"),
    }
    for file, (name, value) in rust_consts.items():
        src = read(f"crates/neuralese-sdk-core/src/{file}")
        check(
            re.search(rf"pub const {name}: u8 = {value};", src) is not None,
            f"{file}: missing/wrong {name} = {value}",
            failures,
        )

    # 2. HTTP capabilities advertise every version and every proof statement.
    proxy = read("crates/neuralese-sdk-core/src/http_proxy.rs")
    check('\\"protocol\\":\\"NTP-frame-v0.8\\"' in proxy, "capabilities protocol != NTP-frame-v0.8", failures)
    check(
        '\\"frame_versions\\":[\\"0x05\\",\\"0x06\\",\\"0x07\\",\\"0x08\\",\\"0x09\\"]' in proxy,
        "capabilities frame_versions missing 0x05-0x09",
        failures,
    )
    for statement in (
        "poseidon2_opening",
        "opening_plus_sspj_mask",
        "opening_plus_sspj_mask_plus_linear_field_payload",
        "opening_plus_sspj_mask_plus_quantized_mera_payload",
    ):
        check(statement in proxy, f"capabilities missing statement {statement}", failures)
    check(
        'ntp_spec\\":\\"v0.1,v0.2,v0.3,v0.4,v0.5,v0.6,v0.7,v0.8\\"' in proxy,
        "health ntp_spec missing v0.6-v0.8",
        failures,
    )

    # 3. Required documentation.
    for doc in (
        "docs/NTP-v0.4.md",
        "docs/NTP-v0.5.md",
        "docs/NTP-v0.6.md",
        "docs/NTP-v0.7.md",
        "docs/NTP-v0.8.md",
        "docs/NTP-PQ-Hybrid.md",
        "docs/NTP-INTEROP-v1.md",
        "docs/MERA-Downstream-Benchmark.md",
        "docs/AUDIT-READINESS.md",
    ):
        check((ROOT / doc).is_file(), f"missing doc {doc}", failures)

    # 4. Frozen corpora + manifests.
    corpora = [
        ("spec/ntp_interop/vectors_v1.json", "spec/ntp_interop/manifest_v1.json"),
        ("spec/ntp05_interop/vectors_v1.json", "spec/ntp05_interop/manifest_v1.json"),
        ("spec/ntp05plus_interop/vectors_v1.json", "spec/ntp05plus_interop/manifest_v1.json"),
    ]
    for vrel, mrel in corpora:
        manifest = json.loads(read(mrel))
        check(manifest.get("vectors_file_sha256") == file_sha(vrel), f"file hash mismatch: {vrel}", failures)
        payload = json.loads(read(vrel))
        check(manifest.get("vectors_canonical_sha256") == canonical_sha(payload), f"canonical hash mismatch: {vrel}", failures)

    # 5. Key implementation/test files for all proof versions.
    for rel in (
        "crates/neuralese-sdk-core/src/ntp_v05.rs",
        "crates/neuralese-sdk-core/src/ntp_v06.rs",
        "crates/neuralese-sdk-core/src/ntp_v07.rs",
        "crates/neuralese-sdk-core/src/ntp_v08.rs",
        "crates/neuralese-sdk-core/src/pq_hybrid.rs",
        "python/neuralese_sdk/ntp05.py",
        "python/neuralese_sdk/ntp06.py",
        "python/neuralese_sdk/ntp07.py",
        "python/neuralese_sdk/ntp08.py",
        "python/neuralese_sdk/ntp05plus_interop.py",
        "node/ntp.js",
        "scripts/run_node_ntp_independent.js",
        "tests/test_ntp05_commitment.py",
        "tests/test_ntp06.py",
        "tests/test_ntp07.py",
        "tests/test_ntp08.py",
        "tests/test_ntp05plus_interop.py",
        "tests/test_node_ntp_independent.py",
        "tests/test_mera_downstream_benchmark.py",
        "tests/test_ntp04_state_mac.py",
    ):
        check((ROOT / rel).is_file(), f"missing implementation/test {rel}", failures)

    # 6. Audit dossier content anchors.
    audit = read("docs/AUDIT-READINESS.md")
    for anchor in ("0x09", "opening_plus_sspj_mask_plus_quantized_mera_payload", "no external audit"):
        check(anchor in audit, f"AUDIT-READINESS.md missing anchor {anchor!r}", failures)

    if failures:
        print("audit readiness check FAILED:")
        for item in failures:
            print(" -", item)
        return 1
    print("audit readiness check OK: versions 0x05-0x09, capabilities, docs, 3 corpora hashes, tests present")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
