# NTP Frame v0.6 — opt-in SSPJ-mask opening proof (`wire version 0x07`)

> **Status:** draft research extension · **Magic:** `NTP2` · **Wire version:** `0x07` · **Frame length:** `96 + proof_len` bytes (same geometry/bounds as v0.5)
> **Backend:** Plonky3 `0.8.0` (`p3-uni-stark`, hiding-FRI) with the v0.5 Poseidon2 BabyBear commitment **plus 32 fixed-coordinate SSPJ-mask limb constraints**.
> **Implementations:** Rust `crates/neuralese-sdk-core/src/ntp_v06.rs` (+ mask-aware AIR hooks in `ntp_v05.rs`), HTTP routes in `http_proxy.rs`, CLI `ntp06-verify-frame`, and Python stdlib deterministic helpers `python/neuralese_sdk/ntp06.py` (mask words, commitment, bounded header parser). STARK proving/verification remains in Rust.
> **Relationship to v0.4/v0.5:** v0.4 (`0x05`, 76 B) and v0.5 (`0x06`) bytes and behaviour are unchanged. v0.6 is opt-in; no silent downgrade or upgrade.

## 1. What v0.6 proves — and what it still does not prove

v0.6 keeps the v0.5 statement and adds a **fixed public SSPJ-mask constraint** on the hidden vector:

> I know 64 canonical coordinates opening the context-bound Poseidon2 commitment whose coordinates
> `0..32` are arbitrary canonical values and whose coordinates `32..63` equal the fixed public
> quantized SSPJ thermal-floor mask derived from `sspj_sanitize_vector(zero64, r_cut=32,
> sigma_perp=0.02, seed=20261216)`.

The mask (`NTP06_SSPJ_MASK_WORDS`, 32 canonical `2^-28`-grid words) is a **protocol constant**, not
sender-chosen. The AIR enforces the exact signed limb bytes of each fixed coordinate on its
absorption block row (`wp`-style limb expressions) in addition to all v0.5 opening, range and
context constraints.

What this **does** mean:

- the committed vector is canonical and satisfies the default `r_cut=32, sigma=0.02, seed=20261216`
  SSPJ tail contract (the tail is the quantized mask, not arbitrary hidden data);
- only coordinates `0..31` remain unconstrained witness data in the commitment opening;
- `pack_v06` mirrors v0.4's default-pipeline semantics: from a raw 64-coordinate input it keeps the
  first 32 canonical coordinates and replaces coordinates `32..63` with the fixed mask before
  committing, proving and encrypting the four MERA floats of that sanitized vector.

What this **does not** prove:

- It does **not** prove that a particular raw 64-D input produced the sanitized vector: any vector
  already carrying the mask tail satisfies the statement, and `pack_v06` discards the sender's raw
  tail by construction.
- It does **not** prove that the encrypted 4-float MERA payload equals `mera_compress(vector)`. The
  payload remains AEAD-authenticated metadata computed from the sanitized vector by the prover; the
  proof binds the committed 64 coordinates, not the payload algebra.
- It is **not** an audited production proof system; the parameters are the same draft hiding-FRI
  configuration as v0.5 (~96-bit simple heuristic query budget, `40` queries, `16`-bit grinding).
- As with v0.5, the commitment and frame header remain public metadata; only the hidden witness and
  AEAD payload are confidential.

## 2. SSPJ mask constants

The 32 fixed canonical words for coordinates `32..63` are the rounded `2^-28`-grid encodings of the
deterministic SSPJ Gaussian thermal floor (`SplitMix64(20261216)` + Box–Muller, `sigma=0.02`):

```text
[6852173, 9498775, 4289239067, 4291065249, 4291241876, 4292206420, 1897271, 4292921137,
 4294199835, 4290372545, 4286418728, 4282936929, 4292369287, 4293330404, 4293196708, 6615797,
 5329845, 4290874999, 4291139851, 4290346444, 4293670984, 7978511, 4290825543, 6196154,
 4290783889, 4291853065, 1459753, 4293502254, 1824528, 4294329955, 4940969, 2463218]
```

Signed representations are little-endian two's-complement `i32` bytes, absorbed as BabyBear field
limbs using the v0.5 signed-limb rule. `ntp06_sspj_mask()` returns `(words, f64 values)` and the Rust
tests, `python/neuralese_sdk/ntp06.py`, and the Python test suite all pin the same values.

## 3. Circuit delta from v0.5

- Same trace (1024 rows × 194 columns), same 25-block absorption schedule, same 46-element header,
  same BabyBear Poseidon2 parameters, same Poseidon2 commitment codomain and context binding.
- Additional periodic columns: 32 selectors (one per fixed coordinate `32..63`), each active on the
  start row of that coordinate's absorption block (`block = 4 + (coord - 1)/3`).
- Additional constraints: for each fixed coordinate, the four signed limbs computed from the trace
  bit columns (`limb_expr_from_bits`) must equal the field encodings of the public mask word's
  signed bytes.
- Proof generation/verification uses the same bounded `N5B1` binary+DEFLATE envelope and cap
  (`MAX_NTP05_PROOF_BYTES = 256 KiB`, decoded cap `1 MiB`), same FRI parameters and proof decode
  path as v0.5. A v0.5 opening proof does not satisfy the v0.6 AIR and is rejected by the v0.6
  verifier (tested).
- `pack_v06` accepts a 64-coordinate input, finite-checks all values, requires coordinates `0..31`
  to be canonical, replaces `32..63` with the fixed mask, then commits/proves/encrypts MERA of the
  sanitized vector. `ntp06_prove_opening` is the stricter low-level API requiring the caller-supplied
  vector already contains the mask and fails otherwise.

## 4. Wire frame layout (`0x07`)

Identical byte layout and size bounds to v0.5; only bytes 4 and 5/version semantics differ:

| Offset | Size | Field |
| :--- | ---: | :--- |
| `0..4` | 4 | magic `NTP2` |
| `4` | 1 | wire version `0x07` |
| `5` | 1 | flags `NTP06_FLAGS = 0x1f` (`SSPJ | LINDBLAD | MERA_16X | TOPOS_SHEAF | SPLIT_PRIVACY`; exact match required — `FLAG_SSPJ` is set because the fixed SSPJ-mask contract is part of the proven statement) |
| `6..8` | 2 | `session_id` (`u16` LE) |
| `8..10` | 2 | `boundary_dim = 64` (`u16` LE) |
| `10..12` | 2 | `bulk_ir_dim = 4` (`u16` LE) |
| `12..20` | 8 | `epoch_seq = (epoch << 48) | seq` (`u64` LE) |
| `20..28` | 8 | `basis_id` (`u64` LE) |
| `28..60` | 32 | Poseidon2 commitment: 8 canonical BabyBear `u32` LE |
| `60..64` | 4 | `proof_len` (`u32` LE; bounded before proof allocation) |
| `64..64+proof_len` | `proof_len` | wire proof blob (`N5B1` + DEFLATE bincode proof; legacy decode paths as v0.5) |
| `64+proof_len .. +16` | 16 | ChaCha20-Poly1305 ciphertext of four finite `f32` MERA values (LE) |
| `64+proof_len+16 .. +32` | 16 | Poly1305 tag |

AAD is the entire prefix `frame[0..64+proof_len]`. Verification checks header/version/flags/dims/
session/epoch/basis/bounds, opens AEAD, checks finite payload, decodes+verifies the SSPJ-mask proof
against the public commitment/context, then checks replay freshness and only then mutates replay
state. Failed verification leaves replay counters unchanged. `verify_v06` never exposes the witness.

## 5. HTTP and CLI

- `POST /v2/ntp06-pack` — body `{ "thought" | "vector": [64 numbers] }` on a confirmed session;
  runs `pack_v06` (fixed SSPJ tail mask, proof, AEAD) and returns `protocol: "NTP-frame-v0.6"`,
  `wire_version: "0x07"`, `ntp06_wire_bytes`, `proof_verified: true`, `frame_hex`.
- `POST /v2/ntp06-verify-unpack` — body `{ "frame_hex": "..." }`; bounded frame/proof validation,
  AEAD, mask-proof verification, replay check; returns `ntp06_verified: true`, `proof_verified: true`,
  `wire_version: "0x07"`, context fields, `commitment_hex`, `bulk_ir_state` (never the witness).
- `neuralese-cli ntp06-verify-frame <frame_hex>` — offline public header/proof verification without
  session or replay state; prints `wire_version: "0x07"`, `sspj_proven: true`, context/commitment.
- Independent Python deterministic helpers: `python/neuralese_sdk/ntp06.py` with mask constants,
  canonical commitment helper, and bounded `parse_frame_header` (accepts only `0x07`/`0x1f`).
  STARK proof verification remains in Rust.
- Third-language deterministic cross-check: the Node.js implementation (`node/ntp.js`,
  `scripts/run_node_ntp_independent.js`) verifies the v0.6 SSPJ mask constants against its own
  sanitizer implementation, the pinned commitment conformance vector, and v0.6 header
  accept/version/flags-reject checks in addition to the v0.1–v0.5 corpora.

## 6. Conformance vector

Context:

```text
session_id = 0xC6A2
basis_id   = 0x46275B69C8950CB6
epoch      = 3
seq        = 9
```

Vector: first 32 coordinates `(i - 16) * 0.03125` for `i=0..31`, coordinates `32..63` equal to the
SSPJ mask grid values above. Expected commitment words:

```text
[1313528107, 216133193, 769623564, 869039398, 1865226793, 684030931, 1101937594, 1670391600]
```

Expected commitment bytes (little-endian):

```text
2bd94a4e49eee10c0c86df2d267dcc33291a2d6fd37bc528ba3bae4130279063
```

Asserted by Rust `ntp_v06::tests::v06_commitment_matches_python_conformance_vector` and
`tests/test_ntp06.py`; proof bytes are randomized and not pinned.

## 7. Measured cost & limits

Measured with `cargo run --release -p neuralese-cli -- ntp06-bench` on the development host
(2027-01-01, release build):

- proof blob: **114,499 bytes** (~114.5 KB; cap 256 KiB), total frame **114,595 bytes**;
- prove + seal: **~166.7 ms**; verify + unpack: **~6.9 ms** (release build);
- tamper rejection and replay rejection both true.

These are local research measurements, not a performance guarantee. The 32 extra periodic selectors
increase the periodic column table but not the main trace width or proof format; release proof size
stays within the same ~114–117 KB range as v0.5.

Limits:

1. **Mask contract, not raw provenance.** The proof binds the fixed SSPJ tail; it does not prove the
   original raw tail, nor that a sanitizer ran on a specific input, nor that the MERA payload was
   computed from the vector.
2. **Witness space reduced, not all hidden.** Coordinates `0..31` remain hidden witness data; only
   the 32 fixed tail words are public constants. This does not make the commitment a proof of
   semantic truth or “thought transfer”.
3. **Draft research cryptography.** Author-written integration of Plonky3 `0.8.0`; no audit. The
   masking proof is a deterministic constraint extension, not a new proof system.
4. **No Python/Node STARK verifier.** Only the Rust backend verifies the proof; Python/Node cover
   deterministic commitment/header/view checks.
5. **No silent cross-version acceptance.** v0.5 verifiers reject `0x07`; v0.6 verifiers reject
   `0x06`; flags/version are exact; v0.4 bytes are untouched.
6. Opt-in **NTP v0.7 (`0x08`)** extends v0.6 with an exact linear projection binding on a
   field-canonical four-word payload; see [`NTP-v0.7.md`](./NTP-v0.7.md). It is not the f32 MERA
   payload.
