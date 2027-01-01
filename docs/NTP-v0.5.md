# NTP Frame v0.5 — zero-knowledge phase commitment (`wire version 0x06`)

> **Status:** draft research extension (`neuralese-sdk` `v4.2.0`, 2026-12-30) · **Magic:** `NTP2` · **Wire version:** `0x06` · **Frame length:** `96 + proof_len` bytes (proof capped at 256 KiB; measured ~114–117 KB on the conformance vector)
> **Backend:** Plonky3 `0.8.0` (`p3-uni-stark`, `p3-fri::HidingFriPcs`, `p3-merkle-tree::MerkleTreeHidingMmcs`; dual-licensed MIT OR Apache-2.0)
> **Implementations:** Rust `crates/neuralese-sdk-core/src/ntp_v05.rs` (core proof/commitment/frame) and the explicit proxy routes in `http_proxy.rs`; independent pure-Python stdlib canonical encoding, Poseidon2 commitment, bounded frame-header parser, and AEAD frame pack/verify helpers (proof verification delegated to a callback) in `python/neuralese_sdk/ntp05.py`
> **Deep review:** [`NTP-v0.5-deep-review.md`](./NTP-v0.5-deep-review.md) (constraint map, adversarial model, resource bounds, residual risks)
> **Relationship to v0.4:** v0.4 (`0x05`, 76 B) is byte-for-byte unchanged. v0.5 is opt-in and is never silently substituted for a requested v0.4 frame.

## 1. What v0.5 proves — and what it does not prove

The public statement is:

> I know exactly 64 canonical coordinates whose domain-separated Poseidon2 commitment equals the public commitment, and whose proof context equals this frame's session ID, basis ID, epoch, and sequence.

The statement **does not** prove that the 64 coordinates are the output of the SSPJ sanitization algorithm, that they came from a particular raw input, or that the MERA payload was derived from them. The `FLAG_SSPJ` bit is therefore not set on a v0.5 frame. The encrypted payload still carries the four MERA values, and the commitment is checked against the authenticated frame header. This is a research protocol extension, not a production-security claim and not an independent audit.

## 2. Canonical coordinate encoding

Numbers are little-endian on the wire.

- Each coordinate `x` is finite, `|x| <= 4`, and on the grid `k * 2^-28` for an integer `k`.
- The canonical word is `round(x * 2^28)` as a signed 32-bit integer; `k` lies in `[-2^30, 2^30]`, which fits in two's-complement `i32` and is computed as `u32 = k as i32 as u32`.
- Off-grid values (including `NaN`, infinities, values with `|x| > 4`, and values whose scaled fraction is not within `1e-9` of an integer) are rejected. They are never rounded to a nearby grid point.
- The 32-bit word is split into four signed little-endian bytes. Each signed byte `limb` is absorbed as the BabyBear field element `limb` when non-negative and `p - |limb|` when negative (`p = BabyBear` prime).

The circuit represents each word by 32 Boolean bits and enforces the signed range `[-2^30, 2^30]`:

- `b31 = 1` requires `b30 = 1`;
- `b31 = 0, b30 = 1` requires all lower 30 bits to be zero (only `+2^30` is allowed in that top-bit pattern);
- signed limbs are derived linearly from the bits as `sum_{j<7} b_j 2^j - 128*b7`.

## 3. Commitment primitive (Poseidon2 BabyBear)

All parameters are pinned in code (no implicit library defaults are relied on in the specification):

| Parameter | Value |
| :--- | :--- |
| Field | BabyBear, prime `p = 0x78000001` |
| Permutation | Poseidon2, width `t = 16` |
| Sponge rate / capacity | `15` / `1` |
| S-box | `x^7` |
| Round counts | `4` initial external + `13` internal + `4` final external (`21` rounds) |
| Round constants | `p3-baby-bear 0.8.0` `BABYBEAR_POSEIDON2_RC_16_EXTERNAL_INITIAL`, `..._INTERNAL`, `..._EXTERNAL_FINAL` |
| External linear layer | `p3-poseidon2` `MDSMat4` light permutation (4×4 `[2,3,1,1; 1,2,3,1; 1,1,2,3; 3,1,1,2]` block transform plus the `16×16` light outer circulant) |
| Internal linear layer | `(J + Diag(V))` with `V = [-2, 1, 2, 1/2, 3, 4, -1/2, -3, -4, 1/2^8, 1/4, 1/8, 1/2^27, -1/2^8, -1/16, -1/2^27]` |

### 3.1 Header

The absorbed header has `46` field elements:

```text
[0]        len(domain) = 27
[1..28]    UTF-8 bytes of "NTPv0.5-Poseidon2-Commit-v1" as field elements
[28..46]   context limbs, in this order:
             session_id (u16): 4 limbs
             basis_id   (u64): 5 limbs
             epoch      (u16): 4 limbs
             seq        (u64): 5 limbs
           each integer split into 15-bit little-endian limbs:
             (value >> (15 * i)) & 0x7fff
           u64 fields use 5 limbs so all 64 bits are absorbed (top limb carries bits 60..63).
```

### 3.2 Absorption schedule

The fixed schedule uses `25` permutations of the width-16 state (starting from all zeros). Each block adds its 15-lane chunk into `state[0..15]` and permutes the state; the capacity lane `state[15]` is never absorbed into.

| Block | Lanes `0..14` |
| :--- | :--- |
| `0` | header `[0..15]` |
| `1` | header `[15..30]` |
| `2` | header `[30..45]` in lanes `0..14` |
| `3` | coordinate 0's four limbs in lanes `0..3`; lane `14` is header `[45]`; lanes `4..13` zero |
| `4..24` | for `g = block - 4`, coordinates `1 + 3g`, `2 + 3g`, `3 + 3g` as 12 limbs in lanes `0..11`; lanes `12..14` zero |

Thus coordinates `0..63` are absorbed exactly once and all unused lanes are fixed zero.

The **commitment** is the first 8 BabyBear state elements after the 25th permutation, each exported as its canonical `u32` (`< p`) and encoded little-endian, giving 32 bytes. In code this is `ntp05_commitment(vector, context)` / `Commitment = [u32; 8]`.

## 4. Proof relation and verifier format

`prove_opening(vector, context)` proves the opening relation with the Plonky3 univariate AIR in `ntp_v05.rs`; `verify_opening(commitment, context, proof)` checks it.

Circuit shape and parameters are pinned as follows:

- Trace: 32 blocks × 32 rows = `1024` rows, width `194` main columns.
  - Rows 0..=24 are the 25 sponge blocks: row 0 applies the initial external linear layer; rows 1..=21 execute the 21 Poseidon2 rounds; rows 22..=31 hold the state at the block output.
  - Blocks 25..=31 are fixed-zero padding blocks that carry the final state to the last row.
  - Sponge chaining is enforced at block boundaries; the public commitment is checked against the final state row.
- S-box degree is decomposed into four degree-2 constraints (`u^2`, `u^3`, `u^6`, `u^7`) so the quotient degree stays low; canonical coordinate bit/range checks are degree 2.
- Periodic public selectors choose the round, block start, idle state, and block end. No selector is witness-controlled.
- Hiding-FRI parameters: `log_blowup = 2`, `log_final_poly_len = 0`, `max_log_arity = 1`, `num_queries = 40`, `query_proof_of_work_bits = 16`, `batch_proof_of_work_bits = 0`, `commit_proof_of_work_bits = 0`, `GATE_NUM_RANDOM_CODEWORDS = 4` (minimum required by Plonky3's hiding budget). With `log_blowup=2` and 40 queries plus 16 bits of query grinding, the simple conjectured query-soundness budget is roughly `40*2 + 16 = 96` bits; this is still a draft research parameter set, not an audited production security level.
- The proof is serialized as a compact binary `bincode` encoding of `p3_uni_stark::Proof<OpeningConfig>`, then wrapped in the `N5B1` wire envelope: 4-byte magic `N5B1` followed by raw DEFLATE compression of that binary proof. The wire proof is **not deterministic** because hiding masks, Merkle salts, and proof-of-work witnesses use fresh OS randomness at proving time. Decompression is bounded to `MAX_NTP05_DECODED_PROOF_BYTES = 1024 * 1024` bytes before deserialization. Legacy `N5Z1` compressed-JSON and uncompressed JSON proof blobs from earlier v0.5 drafts remain accepted by the verifier when they fit the wire cap; the encoder always emits `N5B1`. Deserialization happens only after the `proof_len` cap check; malformed, empty, truncated, trailing-byte, over-cap, or over-expanded proof bytes are rejected without panicking (bincode trailing bytes and trailing compressed bytes are rejected explicitly).
- `MAX_NTP05_PROOF_BYTES = 256 * 1024 = 262144` bytes bounds the wire proof blob. `Ntp05Proof` enforces non-empty and `<= cap` on construction and on `verify_opening`.

The AIR rejects a wrong commitment word, every altered context field (`session_id`, `basis_id`, `epoch`, `seq`), altered proof bytes, off-grid/invalid coordinates before proving, and a non-canonical commitment word encoding (`word >= 0x78000001`).

## 5. Wire frame layout (`0x06`)

The v0.5 frame is variable length; `proof_len` is `u32` little-endian and must satisfy `1 <= proof_len <= 262144`.

| Offset | Size | Field |
| :--- | ---: | :--- |
| `0..4` | 4 | magic `NTP2` |
| `4` | 1 | wire version `0x06` |
| `5` | 1 | flags `NTP05_FLAGS = 0x1e` (`LINDBLAD | MERA_16X | TOPOS_SHEAF | SPLIT_PRIVACY`; `FLAG_SSPJ=0x01` is not set and any other flag value is rejected) |
| `6..8` | 2 | `session_id` (`u16` LE) |
| `8..10` | 2 | `boundary_dim = 64` (`u16` LE) |
| `10..12` | 2 | `bulk_ir_dim = 4` (`u16` LE) |
| `12..20` | 8 | `epoch_seq = (epoch << 48) | seq` (`u64` LE; `seq` in `1..=2^48-1`) |
| `20..28` | 8 | `basis_id` (`u64` LE) |
| `28..60` | 32 | commitment: 8 canonical BabyBear `u32` LE (`< 0x78000001`) |
| `60..64` | 4 | `proof_len` (`u32` LE; bounded before proof allocation) |
| `64..64+proof_len` | `proof_len` | wire proof blob: `N5B1` + raw DEFLATE(bincode proof); legacy `N5Z1`/raw JSON accepted |
| `64+proof_len .. +16` | 16 | ChaCha20-Poly1305 ciphertext of four finite `f32` MERA values (16 B LE) |
| `64+proof_len+16 .. +32` | 16 | Poly1305 tag |

Total frame length is exactly `96 + proof_len` bytes. The AEAD uses the existing v0.4 session directional keys/IVs and the same `epoch_seq` nonce derivation; **AAD is the entire prefix `frame[0..64+proof_len]`** (header + commitment + proof length + proof bytes), so changing any header, commitment, or proof byte fails authentication. The receiver validates magic/version/flags/dimensions/session/epoch/basis/lengths, opens the AEAD, checks the four payload floats are finite, verifies the zero-knowledge proof against the public commitment and context, then checks the replay window and only then calls `accept(seq)`. A failed proof or AEAD leaves sequence/replay state unchanged.

`pack_v05(vector)` commits directly to the supplied 64 canonical coordinates (it does not run SSPJ sanitization) and encrypts the four MERA values computed from that vector. `verify_v05(frame)` returns `Ntp05UnpackedFrame { version, flags, context, commitment, bulk_ir_state }` and never exposes the witness vector.

## 6. HTTP proxy routes

Python stdlib helpers `pack_v05_frame(session, vector, proof)` and `verify_v05_frame(session, frame, verify_proof)` mirror the frame AEAD/context/replay rules; `verify_proof(commitment, context, proof)` must verify the proof (for example via the Rust backend) before the replay window is mutated.

The explicit routes reuse the existing authentication, origin, audit, session-confirmation, body-size (1 MiB), and halt policies:

- `POST /v2/ntp05-pack` — body `{ "thought" | "vector": [64 canonical numbers] }`; requires a confirmed session header/field. Response carries `protocol: "NTP-frame-v0.5"`, `wire_version: "0x06"`, `session_key`, `session_id`, `epoch`, `seq`, `ntp05_wire_bytes`, `proof_verified: true`, and `frame_hex`. The server also runs the proof check before reporting `proof_verified`.
- `POST /v2/ntp05-verify-unpack` — body `{ "frame_hex": "..." }`; rejects oversized frames before verification. Response carries `ntp05_verified: true`, `proof_verified: true`, `wire_version: "0x06"`, session/context fields, `commitment_hex`, and `bulk_ir_state` with exactly four finite values. It never returns the 64-coordinate witness. Missing/malformed frames, invalid proof/header bytes, replay, wrong context, and over-cap proof lengths return bounded 4xx JSON with `ntp05_verified: false` and `proof_verified: false` and do not mutate session replay state. Unconfirmed sessions return `403` with `c_confirm_required: true`.

## 7. Conformance vector

Fixed context:

```text
session_id = 0xC6A2
basis_id   = 0x46275B69C8950CB6
epoch      = 3
seq        = 9
```

Fixed canonical vector:

```text
vector[i] = (i - 32) * 1024 * 2^-28     for i = 0..63
```

Expected commitment words (BabyBear, decimal):

```text
[1850592844, 1475766099, 117874581, 959453231, 1469550341, 1925414000, 906445514, 1491544567]
```

Expected commitment bytes (little-endian words):

```text
4cce4d6e5367f657959f06072f183039058f9757707cc372ca420736f729e758
```

Proof verification for this vector must return `Ok(())` (the randomized proof bytes are not pinned). This vector is asserted by the Rust test `ntp_v05::tests::v05_conformance_vector_matches_documented_commitment` and independently reproduced bit-for-bit by `python/neuralese_sdk/ntp05.py` (`tests/test_ntp05_commitment.py`). The Python stdlib module implements canonical encoding, the 25-block Poseidon2 absorption schedule, commitment bytes, bounded frame-header parsing, and AEAD frame pack/verify helpers with an explicit proof-verification callback; STARK proof verification remains in Rust.

The frozen v0.5 interop corpus lives in `spec/ntp05_interop/vectors_v1.json` with hash manifest `manifest_v1.json`. It freezes canonical boundary/rejection vectors, commitment vectors, frame-header accept/reject cases, a deterministic cross-language AEAD frame vector (`v05_frame_aead_roundtrip`), and a proof-vector result checked by the Rust Plonky3 test `ntp05_frozen_interop_corpus_cross_language`. The Python runner is `python/neuralese_sdk/ntp05_interop.py` / `scripts/run_ntp05_interop_conformance.py` and verifies the manifest hashes, all 17 Python-side vectors, and that proof-vector commitments match; the Rust test builds the same AEAD frame byte-for-byte and proves/verifies the frozen proof vector.

## 8. Measured cost

Measured on 2026-12-30 on `aarch64-linux-android` (Termux, Rust `1.100.0`), **unoptimized debug test build**, on the conformance vector above:

- serialized binary proof size: approximately **114–117 KB** (measured 116,799 bytes in the debug test build and 114,528 bytes in the release test build), well below the 256 KiB wire cap (proof bytes vary slightly with randomized masking values; the test enforces the cap on every generated proof and asserts it remains below 3/4 of the cap);
- debug test build: `prove_opening` ~**13.7 s**, `verify_opening` ~**137 ms**;
- release test build: `prove_opening` ~**152 ms**, `verify_opening` ~**4.7 ms** (same aarch64 host; includes the 16-bit query-grinding check and bounded decompression).

These are research measurements, not a performance guarantee or production benchmark. A frame carrying this proof is roughly 114–117 KB (hex-encoded HTTP `frame_hex` is about 228–234 KB), still larger than the fixed 76-byte v0.4 frame; no compact fixed-size frame claim is made.

## 9. Compatibility and downgrade behavior

- v0.1–v0.4 wire formats and behaviors are unchanged; `0x05` frames remain 76 bytes and use the v0.4 APIs/routes.
- v0.5 is opt-in via `pack_v05` / `verify_v05` and `/v2/ntp05-*`. A v0.5 verifier rejects `0x05` frames (and vice versa); there is no silent downgrade from a requested v0.5 exchange.
- `NTP-v0.4.md` §6 now records that v0.4's `phase_commit` is authenticated metadata and does not prove an opening of the hidden vector; v0.5 closes that specific gap with the narrower statement in §1 above.

## 9.1 Draft revision history

NTP v0.5 is a draft research protocol; commitments and proof bytes are not compatible across draft revisions.

- **2026-12-31 — full-u64 context binding.** The initial draft split every context field into four 15-bit limbs, which dropped the top four bits of `basis_id` and `seq`. The header now uses 4 limbs for `session_id`/`epoch`, 5 limbs for `basis_id`/`seq`, and 46 header elements in total. All earlier v0.5 commitment vectors and proofs are invalid.
- **2026-12-31 — strict flags.** The verifier requires exactly `NTP05_FLAGS = 0x1e`; extra bits such as `FLAG_SSPJ` are rejected.
- **2026-12-30 — strict proof envelopes.** `N5B1` uses bincode + DEFLATE with bounded expansion and rejects trailing compressed/bincode bytes; legacy `N5Z1`/raw JSON are decode-only compatibility paths.
- **2026-12-30 — security budget.** FRI query count is 40 with 16-bit query grinding (~96-bit simple heuristic), proof ~114–117 KB under the 256 KiB cap.

## 10. Known limits

1. No claim is made about SSPJ sanitization, data provenance, or the derivation of the encrypted MERA payload from the hidden coordinates.
2. The proof system and parameters are a research configuration using Plonky3 `0.8.0`; no independent audit or production security claim is made. The simple heuristic query budget is about `40*2 + 16 = 96` bits (queried budget is still draft-grade, not audited production cryptography); treat it as a draft protocol parameter.
3. The commitment and frame header remain public metadata; only the 64-coordinate vector and the four-value MERA payload are hidden (the former by the zero-knowledge proof, the latter by AEAD).
4. The prover depends on OS randomness for hiding masks/salts; a deterministic/seeded RNG must not be used for real proofs.
5. Proof serialization uses a compact `bincode` binary encoding compressed with raw DEFLATE behind `N5B1`; legacy `N5Z1`/raw JSON proofs remain accepted. Further format tuning can be done in a future wire-version revision.
6. Session transport remains X25519/ChaCha20-Poly1305 on the wire. An opt-in research hybrid handshake extension (`X25519 + ML-KEM-768`) with ML-DSA-65-signed, rotating prekeys and `POST /v2/ntp-pq-prekey`, `/v2/ntp-pq-handshake`, `/v2/ntp-pq-rotate`, `/v2/ntp-pq-revoke` can establish sessions for v0.4/v0.5 frames; see [`NTP-PQ-Hybrid.md`](./NTP-PQ-Hybrid.md). Frame versions themselves are unchanged.
7. Opt-in **NTP v0.6 (`0x07`)** adds fixed SSPJ-mask limb constraints on coordinates 32..63 while keeping the v0.5 commitment/AEAD envelope; see [`NTP-v0.6.md`](./NTP-v0.6.md). It still does not prove raw tail provenance or MERA payload derivation, and v0.4/v0.5 bytes are unchanged.
