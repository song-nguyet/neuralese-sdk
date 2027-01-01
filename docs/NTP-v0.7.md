# NTP Frame v0.7 — opt-in payload-binding linear projection proof (`wire version 0x08`)

> **Status:** draft research extension · **Magic:** `NTP2` · **Wire version:** `0x08` · **Frame length:** `96 + proof_len` bytes (same geometry/bounds as v0.5/v0.6)
> **Backend:** Plonky3 `0.8.0` hiding-FRI AIR with the v0.6 SSPJ-mask constraints **plus four running accumulator columns** checking a public linear payload relation.
> **Implementations:** Rust `crates/neuralese-sdk-core/src/ntp_v07.rs` (+ mask/linear AIR hooks in `ntp_v05.rs`), HTTP routes in `http_proxy.rs`, Python stdlib projection helpers `python/neuralese_sdk/ntp07.py`, Node deterministic check in `node/ntp.js` / `scripts/run_node_ntp_independent.js`. STARK proving/verification remains in Rust only.
> **Relationship to v0.4–v0.6:** v0.4 (`0x05`), v0.5 (`0x06`) and v0.6 (`0x07`) bytes and behaviour are unchanged. v0.7 is opt-in and does not silently upgrade/downgrade another frame version.

## 1. What v0.7 adds — and what it changes

v0.7 keeps the v0.6 statement (canonical opening + fixed SSPJ mask on coordinates `32..63`) and **binds the 16-byte encrypted payload to the committed vector** with an exact public linear relation over the BabyBear field.

**Payload format change (important):** v0.7 does **not** carry four f32 MERA floats. Its 16-byte plaintext is four canonical BabyBear words (each `< p = 0x78000001`, little-endian `u32`):

```text
payload[j] = sum_{i=0..63} A[j][i] * signed_word[i]  (mod p),   j = 0..3
```

- `signed_word[i]` is the canonical `2^-28`-grid coordinate word interpreted as a signed `i32` in `[-2^30, 2^30]`.
- `A` is the public `4 × 64` matrix returned by `ntp_linear_projection_matrix()` /
  `python/neuralese_sdk/ntp07.py::linear_projection_matrix()`:
  - for `j in 0..4`, `i in 0..64`, `idx = j*64 + i + 1`;
  - `x = rotl64((0x9E3779B9 * idx + 0x7F4A7C15) mod 2^64, 13)`;
  - `A[j][i] = x mod p`.
- The AIR accumulates the same projections across the 64 coordinate absorption start rows in four appended trace columns (`COL_ACC..COL_ACC+3`, using 12 periodic coefficient columns for 4 outputs × 3 slots) and checks first-row accumulator `= 0`, transitions `acc_next = acc_cur + delta`, and last-row accumulator `= payload[j]`.
- `pack_v07` rejects non-finite input, applies the fixed SSPJ tail mask (as v0.6), computes the four projection words, proves the opening + SSPJ mask + linear payload relation, and AEAD-encrypts the 16-byte payload. `verify_v07` opens AEAD, requires canonical BabyBear payload words, verifies the proof against the decrypted payload, and only then mutates replay state.

What this **does** prove: the four decrypted payload words are exactly the public linear projection of the hidden canonical coordinates whose commitment is in the authenticated header (with the fixed SSPJ mask tail). A sender can no longer substitute arbitrary payload metadata unrelated to the committed vector.

What this **does not** prove: MERA computation (the original f64/f32 MERA transform is not used in v0.7), raw-input provenance, semantic “thought transfer”, or the v0.6/v0.5 payload formats. The linear projections are four field elements, not four interpretable float bulk values.

## 2. Wire layout (`0x08`)

| Offset | Size | Field |
| :--- | ---: | :--- |
| `0..4` | 4 | magic `NTP2` |
| `4` | 1 | wire version `0x08` |
| `5` | 1 | flags `NTP07_FLAGS = 0x1f` (`SSPJ | LINDBLAD | MERA_16X | TOPOS_SHEAF | SPLIT_PRIVACY`; exact match required) |
| `6..8` | 2 | `session_id` (`u16` LE) |
| `8..10` | 2 | `boundary_dim = 64` |
| `10..12` | 2 | `bulk_ir_dim = 4` |
| `12..20` | 8 | `epoch_seq = (epoch << 48) | seq` |
| `20..28` | 8 | `basis_id` |
| `28..60` | 32 | Poseidon2 commitment (8 canonical BabyBear `u32` LE) |
| `60..64` | 4 | `proof_len` (bounded `1..=256 KiB` before allocation) |
| `64..64+proof_len` | `proof_len` | `N5B1` binary+DEFLATE proof envelope (same decode/caps as v0.5) |
| `64+proof_len .. +16` | 16 | ChaCha20-Poly1305 ciphertext of four canonical `u32` projection words |
| `64+proof_len+16 .. +32` | 16 | Poly1305 tag |

AAD covers `frame[0..64+proof_len]`. Replay-window state is checked/mutated only after header, AEAD, payload canonicality, and proof verification succeed.

## 3. HTTP routes

- `POST /v2/ntp07-pack` — body `{ "thought" | "vector": [64 numbers] }` on a confirmed session; runs `pack_v07`; returns `protocol: "NTP-frame-v0.7"`, `wire_version: "0x08"`, `ntp07_wire_bytes`, `proof_verified: true`, `frame_hex`.
- `POST /v2/ntp07-verify-unpack` — body `{ "frame_hex": "..." }`; bounded validation, AEAD, projection-proof verification, replay check; returns `ntp07_verified: true`, `proof_verified: true`, `wire_version: "0x08"`, context, `commitment_hex`, and `bulk_projection: [u32; 4]` (never witness bytes).

There is no offline `ntp07-verify-frame` CLI helper because the payload relation check requires decrypting the session AEAD payload (the proof binds payload words, not just the header).

Python stdlib frame helpers (`python/neuralese_sdk/ntp07.py`) mirror the v0.7 AEAD framing with a caller-supplied proof callback `verify_proof(commitment, context, proof, payload)`: `pack_v07_frame(session, vector, proof)` applies the SSPJ mask, computes the projection payload, seals with an `Ntp04Session`-like session, and advances `send_seq` only on success; `verify_v07_frame(session, frame, verify_proof)` checks header/AEAD/payload canonicality, invokes the callback, and only then mutates the replay window. STARK proving/verification remains Rust-only.

## 4. Conformance vector

Context `session_id=0xC6A2`, `basis_id=0x46275B69C8950CB6`, `epoch=3`, `seq=9`; vector first 32 values `(i-16)*0.03125`, last 32 = v0.6 SSPJ mask grid values:

- canonical commitment words: `[1313528107, 216133193, 769623564, 869039398, 1865226793, 684030931, 1101937594, 1670391600]` (same as v0.6);
- expected linear payload words: **`[248348048, 375345159, 502342270, 629339381]`**;
- checked by Rust `ntp_v07::tests::v07_frame_roundtrip_binds_projection_and_rejects_wrong_payload_proof`, Python `tests/test_ntp07.py`, and the Node runner `v07_linear_payload_conformance`.

## 5. Tests & evidence

- Rust: v0.7 frame round-trip, payload equality with Python conformance vector, **wrong-payload verification failure** with a valid opening proof, replay rejection, AEAD tamper/truncation rejection, off-grid coordinate rejection; in-process HTTP pack/verify route E2E, cross-version rejection, and a live loopback TCP HTTP E2E test (handshake → confirm → v0.7 pack/verify → replay/tamper rejection).
- Python: projection matrix shape/bounds, pinned payload vector, changed-coordinate sensitivity.
- Node: independent JS computation of the 4×64 projection and pinned payload vector, plus full v0.7 AEAD frame packing/verification with a deterministic frame-hex match against the Python reference (public proof callback), replay rejection, and canonical payload checks.
- Existing v0.5/v0.6 tests still pass (AIR base width stays 194 columns; the 4 accumulator columns are appended only for v0.7 proofs).

### Benchmark (`ntp07-bench`)

`cargo run --release -p neuralese-cli -- ntp07-bench` measured on the development host (2027-01-01,
release build; conformance vector first half + SSPJ mask):

- proof blob: **117,415 bytes** (~117.4 KB; cap 256 KiB), total frame **117,511 bytes**;
- prove + seal: **~186.1 ms**; verify + unpack: **~6.9 ms**;
- `bulk_projection = [248348048, 375345159, 502342270, 629339381]`;
- tamper rejection and replay rejection both true.

## 6. Limits

1. **Not MERA.** v0.7 changes the payload semantic from four MERA f32 values to four field-canonical linear projection words. Do not describe v0.7 payloads as MERA floats or as a lossless/interpretable bulk summary.
2. **Linearity, not semantics.** The proof binds a public linear function of the coordinates; it does not prove any semantic task, provenance, SSPJ raw-tail history, or “thought transfer”.
3. **Same draft proof system.** Plonky3 `0.8.0` hiding-FRI parameters are the v0.5 draft configuration (~96-bit simple heuristic, 40 queries, 16-bit grinding); not audited production cryptography.
4. **Rust-only STARK verifier.** Python/Node implement deterministic mask/projection helpers only; no Python/Node STARK proof verification.
5. **v0.4/v0.5/v0.6 unchanged and non-interchangeable:** version and flags are exact; a v0.7 verifier rejects other versions and vice versa.
6. Opt-in **NTP v0.8 (`0x09`)** keeps this linear-binding construction but uses a fixed-point (`2^30`) quantized version of the actual 4×64 MERA matrix instead of the pseudo-random v0.7 matrix; see [`NTP-v0.8.md`](./NTP-v0.8.md).
