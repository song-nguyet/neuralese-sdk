# NTP Interoperability Conformance v1 (draft for `DRAFT-NTP-INTEROP`)

**Status:** draft corpus + reference runner + self-consistency fuzz harness (2026-12-26).
**Not a cryptographic audit, not production guidance, and not a claim of independent
interoperability.** The draft corpus is frozen only for internal reproducibility until owner review
and an independent implementer are recorded.

## Scope

| Wire version | Size | Frame format |
| :--- | ---: | :--- |
| `v0.1` (`0x02`) | 52 B | `NTP2` magic, keyed 64-bit tag |
| `v0.2` (`0x03`) | 76 B | `HMAC-SHA-256-128`, `kid`, `basis_id`, 64-packet replay window |
| `v0.3` (`0x04`) | 76 B | `ChaCha20-Poly1305` AEAD + HKDF-SHA-256 + replay window |
| `v0.4` (`0x05`) | 76 B | X25519 handshake + directional AEAD + epoch ratchet + persistent counter |

The corpus lives in `spec/ntp_interop/vectors_v1.json` with hashes in
`spec/ntp_interop/manifest_v1.json`. It contains 92 vectors (22 expected-accept, 70
expected-reject) spanning parser errors, tamper, replay, out-of-window sequences, wrong
keys/kids/basis, policy violations, non-finite payloads, deterministic `pack` frame checks for
every version, v0.4 handshake/reflection/epoch rotation/persistent counter recovery, and low-order
X25519 rejection.

## Vector operation model

Each vector has `id`, `version`, `category`, `operation`, optional `thought`/`frame_hex`/`params`,
and `expect`. Supported operations:

- `verify`: verify `frame_hex` with `params`; expect `accepted` and, on accept, `unpacked` fields.
- `pack`: pack `thought` with `params`; expect `accepted`, exact `frame_hex`, and `unpacked` fields.
- `reject_pack`: pack a thought with `thought_override` (`nan`/`inf` at `index`); expect rejection.
- `handshake` (v0.4): reconstruct a deterministic handshake from `handshakes[handshake_id]`;
  expect `accepted` and `handshake` fields (`session_id`, transcript hash, confirms, public keys,
  `auth_mode`, `basis_id`).
- `replay`: verify a frame twice with a fresh replay tracker/session; expect first accept,
  second reject (`accepted=false, setup_accepted=true`).
- `out_of_window` (v0.2/v0.3): accept `setup_frame_hex`, then reject `frame_hex` outside the
  64-packet window.
- `rotate_old_epoch` (v0.4): accept epoch 0 frame, rotate both peers, reject old-epoch frame.
- `pack_verify_rotate` (v0.4): pack/verify epoch 0, rotate, pack/verify epoch 1; compare final frame
  and unpacked state.
- `persist_reload` (v0.4): pack/verify seq 1, save counter state atomically, reload into a fresh
  session, pack/verify seq 2; compare final frame.
- `low_order_handshake` (v0.4): all-zero X25519 peer public key must be rejected.

`verify` `params` are explicit and self-contained (`key_hex` for v0.1, `key_hex`/`kid`/
`basis_descriptor` for v0.2, `ikm_hex`/`kid`/`basis_descriptor` for v0.3, `handshake_id`/`role`
for v0.4).

## Commands

```bash
# Regenerate the corpus + manifest deterministically (writes spec/ntp_interop/)
python3 scripts/generate_ntp_interop_vectors.py

# Run the 92-vector corpus against the bundled reference Python SDK
python3 scripts/run_ntp_interop_conformance.py --out artifacts/ntp_interop_report.json

# Run the deterministic 10,000-case self-consistency/fuzz harness (seed 20261226)
python3 scripts/fuzz_ntp_interop.py --seed 20261226 --cases 10000 \
  --out artifacts/ntp_interop_fuzz_report.json
```

The runner refuses to execute if either the file SHA-256 or canonical JSON SHA-256 of the corpus
does not match the manifest, and rejects in-memory corpora that were not loaded via
`load_corpus()`. Conformance reports record corpus file/canonical/manifest hashes and the source
commit. Fuzz reports record a config hash, an input-stream hash over generated cases, a detailed
outcome hash (including per-case input digests), and the source commit so reruns can be compared.

## v0.5–v0.8 deterministic interop corpus

A second frozen deterministic corpus lives in `spec/ntp05plus_interop/vectors_v1.json` with
`manifest_v1.json`. It pins:

- the 32 v0.6 SSPJ mask words and their derivation from the sanitizer;
- the v0.7 public 4×64 linear projection matrix and its SHA-256;
- the v0.8 fixed-point (`2^30`) quantized MERA 4×64 matrix and its SHA-256;
- the v0.6–v0.8 shared commitment conformance vector and v0.7/v0.8 payload vectors;
- header accept/reject cases for `0x07`, `0x08`, `0x09` (exact flags `0x1f`);
- deterministic v0.7 and v0.8 AEAD frames with dummy proofs (`N7B1dummy` / `N8B1dummy`) and
  callback-verified payload/context/commitment expectations.

Regenerate and run:

```bash
PYTHONPATH=python python3 scripts/generate_ntp_versions_interop_vectors.py
PYTHONPATH=python python3 scripts/run_ntp05plus_interop_conformance.py
PYTHONPATH=python python3 -m unittest tests.test_ntp05plus_interop -v
```

The Python runner verifies manifest file/canonical hashes and runs 50 deterministic checks. The
Node.js independent runner also executes this corpus (7 aggregated checks: manifest file hash,
SSPJ mask, v0.7/v0.8 matrices+hashes, commitment/payloads, frozen headers, deterministic AEAD
frames). STARK proof verification remains a Rust/Plonky3 backend concern and is covered by Rust
tests, not this deterministic corpus.

## Independence and badge rule

`ReferencePythonTarget` has `independent = False`. The bundled Rust and Python SDKs are both
author-written reference implementations; passing with them is **self-conformance** only. Do not
claim `interoperable` until an independently authored implementation:

1. is linked by public commit/repo and run command (AI-agent-written provenance disclosed),
2. executes the same frozen corpus and reports 100% positive pass + 100% negative rejection,
3. runs the frozen differential fuzz corpus with zero unexplained divergences, and
4. documents any divergence category and operator instructions without weakening the corpus
   post hoc.

An external adapter can implement `execute(vector, corpus) -> dict` matching the operation model
above and be passed to `neuralese_sdk.ntp_interop.run_conformance(corpus, target=...)`.

## Third-language cross-check (Node.js/OpenSSL, author-written)

`node/ntp.js` + `scripts/run_node_ntp_independent.js` implement NTP v0.1–v0.4 (including
handshake, directional AEAD, epoch rotation, replay windows, and counter-state reload) and the
deterministic v0.5 canonical/Poseidon2-commitment/frame-header/AEAD paths in JavaScript, using
Node.js built-in `crypto` (OpenSSL) plus pure-JS RFC 8439 Poly1305/ChaCha20-HKDF pieces. They share
no code with the Rust or Python implementations and pass all 92 v0.1–v0.4 vectors, all 17 v0.5
vectors, the v0.5 proof-vector commitment checks, 5 v0.6 deterministic checks (SSPJ mask constants
vs sanitizer, pinned commitment conformance vector, header accept/version/flags reject), and 4 v0.7/v0.8
checks (pinned linear / quantized-MERA payload projections and deterministic AEAD frame hex with
proof callback):

```bash
node scripts/run_node_ntp_independent.js
```

**Provenance / independence caveat:** this Node implementation is also AI-authored in this
repository (not an external third-party implementation), so it does **not** satisfy the badge rule
above and is recorded only as a third-language cross-check against shared spec bugs. It is not a
security audit; STARK proof verification remains in the Rust Plonky3 backend.
