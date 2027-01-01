# NTP Frame v0.8 — opt-in quantized-MERA payload-binding proof (`wire version 0x09`)

> **Status:** draft research extension · **Magic:** `NTP2` · **Wire version:** `0x09` · **Frame length:** `96 + proof_len` bytes (same bounds as v0.5–v0.7)
> **Backend:** Plonky3 `0.8.0` hiding-FRI AIR with v0.6 SSPJ-mask constraints + four accumulator columns binding a public **fixed-point quantized MERA** 4×64 linear matrix.
> **Implementations:** Rust `crates/neuralese-sdk-core/src/ntp_v08.rs` (+ generic linear-matrix AIR hooks in `ntp_v05.rs`), HTTP routes in `http_proxy.rs`, CLI `ntp08-bench`, Python deterministic helpers `python/neuralese_sdk/ntp08.py` (matrix/payload). STARK proving/verification remains Rust-only.
> **Relationship to v0.4–v0.7:** v0.4 (`0x05`), v0.5 (`0x06`), v0.6 (`0x07`) and v0.7 (`0x08`) bytes and behaviour are unchanged. v0.8 is opt-in and non-interchangeable.

## 1. What v0.8 adds

v0.8 keeps the v0.6 statement (canonical opening + fixed quantized SSPJ mask on coordinates `32..63`) and binds the encrypted 16-byte payload to the committed vector through a **quantized version of the actual MERA linear transform**:

```text
payload[j] = sum_{i=0..63} Q[j][i] * signed_word[i]  (mod p),  j = 0..3
Q[j][i] = round(MERA_matrix[j][i] * 2^30) mod p
```

- `MERA_matrix` is the 4×64 matrix of the four bulk outputs of `mera_isometric_compress_16x` (computed from unit basis vectors; verified linear to ~1e-16).
- `signed_word[i]` is the canonical `2^-28`-grid coordinate word interpreted as signed `i32` in `[-2^30, 2^30]`.
- `Q` is pinned in `NTP08_MERA_MATRIX` (256 field words; only 4×16 entries are nonzero because the 4-level periodic Givens+Haar MERA is local). Python recomputes the same matrix from the reference MERA function in `ntp08.py::mera_matrix()`, and a Rust test checks `Q` against the f64 MERA basis outputs.
- The AIR accumulates the same projections across coordinate absorption rows (using the caller-supplied matrix) and checks first-row accumulator `=0`, transitions `acc_next=acc_cur+delta`, and last-row accumulator `=payload[j]`.
- `pack_v08` finite-checks raw input, applies the SSPJ mask tail, requires the first 32 coordinates canonical, computes four `Q`-projection words, proves opening+mask+linear payload, and AEAD-encrypts the four `u32` payload words.
- `verify_v08` decrypts AEAD, requires canonical BabyBear payload words, verifies opening+mask+matrix relation against the decrypted payload, then checks/mutates replay state.

**Payload semantic change:** v0.8 carries four canonical BabyBear field words, **not** the original four f32 MERA floats. `Q` is a fixed-point quantization of the MERA matrix (scale `2^30`), but the payload is a field-canonical linear projection, not an IEEE-754 f64/f32 MERA output; the receiver cannot reconstruct the original bulk floats from this protocol alone.

What this proves: the encrypted payload equals the pinned quantized-MERA linear projection of the committed canonical vector (with fixed SSPJ mask tail). Arbitrary payload substitution or a different matrix/payload pair fails verification.

What remains unproven: exact f64 MERA arithmetic/rounding, raw-input provenance, semantic “thought transfer”, audit-grade security. The v0.5 draft Plonky3 hiding-FRI parameters (~96-bit simple heuristic) still apply.

## 2. Wire layout (`0x09`)

Identical to v0.7 except byte `4 = 0x09`:

| Offset | Size | Field |
| :--- | ---: | :--- |
| `0..4` | 4 | magic `NTP2` |
| `4` | 1 | wire version `0x09` |
| `5` | 1 | flags `NTP08_FLAGS = 0x1f` (`SSPJ | LINDBLAD | MERA_16X | TOPOS_SHEAF | SPLIT_PRIVACY`; exact match) |
| `6..8` | 2 | `session_id` |
| `8..10` | 2 | `boundary_dim=64` |
| `10..12` | 2 | `bulk_ir_dim=4` |
| `12..20` | 8 | `epoch_seq = (epoch << 48) \| seq` |
| `20..28` | 8 | `basis_id` |
| `28..60` | 32 | Poseidon2 commitment (8 canonical BabyBear `u32` LE) |
| `60..64` | 4 | `proof_len` (`1..=256 KiB` bounded before allocation) |
| `64..64+proof_len` | `proof_len` | `N5B1` binary+DEFLATE proof envelope (same caps/parser as v0.5) |
| `64+proof_len .. +16` | 16 | AEAD ciphertext of four canonical BabyBear `u32` payload words |
| `64+proof_len+16 .. +32` | 16 | Poly1305 tag |

AAD covers `frame[0..64+proof_len]`; header, version/flags/context, bounded lengths, AEAD, payload canonicality and proof are verified before replay mutation.

## 3. HTTP routes

- `POST /v2/ntp08-pack` — body `{ "thought" | "vector": [64 numbers] }` on confirmed session; returns `protocol: "NTP-frame-v0.8"`, `wire_version: "0x09"`, `ntp08_wire_bytes`, `proof_verified: true`, `frame_hex`.
- `POST /v2/ntp08-verify-unpack` — body `{ "frame_hex": "..." }`; returns `ntp08_verified: true`, `proof_verified: true`, `wire_version: "0x09"`, context, `commitment_hex`, `bulk_projection: [910761952, 577513129, 792857880, 209276199]` for the conformance vector (never witness bytes).

## 4. Conformance vector

Context `session_id=0xC6A2`, `basis_id=0x46275B69C8950CB6`, `epoch=3`, `seq=9`; vector first 32 values `(i-16)*0.03125`, tail = v0.6 SSPJ mask grid values:

- commitment words/hex: same as v0.6 (`[1313528107, 216133193, 769623564, 869039398, 1865226793, 684030931, 1101937594, 1670391600]`, hex `2bd94a4e49eee10c0c86df2d267dcc33291a2d6fd37bc528ba3bae4130279063`);
- quantized MERA projection payload: **`[910761952, 577513129, 792857880, 209276199]`**;
- pinned matrix spot checks: `Q[0][0]=817058369`, `Q[0][16]=0`, `Q[3][63]=17503907`.

Verified by Rust `ntp_v08` tests (frame, wrong-payload proof rejection, matrix-vs-f64 MERA basis check, deterministic 64-case frame-byte mutation fuzz with replay-window immutability, and session-persistence restart keeping v0.8 replay protection), Python `tests/test_ntp08.py` (matrix/payload plus AEAD frame round-trip with pinned frame hex), HTTP E2E route tests (in-process and live TCP), and the Node.js independent runner (2 v0.8 checks: pinned projection and deterministic AEAD frame hex with proof callback). Python `ntp08.py` also provides `parse_frame_header`, `pack_v08_frame`, and `verify_v08_frame` with a caller-supplied `verify_proof(commitment, context, proof, payload)` callback; STARK verification remains Rust-only.

## 5. Benchmark

`cargo run --release -p neuralese-cli -- ntp08-bench` on the development host (release build):

- proof blob **119,091 bytes** (~119.1 KB; cap 256 KiB), total frame **119,187 bytes**;
- prove + seal **~319.3 ms**, verify + unpack **~13.6 ms** (local measurement may vary with host load);
- tamper rejection and replay rejection true;
- `bulk_projection = [910761952, 577513129, 792857880, 209276199]`.

## 6. Limits

1. **Not f32 MERA output.** The payload is four canonical field words of a fixed-point (`2^30`) quantized MERA linear matrix; IEEE f64/f32 MERA rounding is not proven and the payload is not a drop-in replacement for v0.5/v0.6 MERA floats.
2. **Public linear map only.** Four scalar field projections are not a semantic task, provenance proof, or “thought transfer”; SSPJ mask contract still does not prove raw-tail history.
3. **Draft research cryptography.** Same Plonky3 `0.8.0` hiding-FRI parameters (~96-bit simple heuristic) as v0.5; no audit.
4. **No silent cross-version acceptance.** v0.7 verifiers reject `0x09`; v0.8 rejects `0x08` and all other versions; v0.4–v0.7 unchanged.
5. **Rust-only STARK verifier.** Python computes deterministic matrix/payload only; no Python STARK verifier.
