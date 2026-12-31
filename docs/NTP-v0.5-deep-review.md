# NTP v0.5 deep implementation and security review

> Scope: `crates/neuralese-sdk-core/src/ntp_v05.rs`, `python/neuralese_sdk/ntp05.py`, `python/neuralese_sdk/ntp05_interop.py`, `spec/ntp05_interop/`, and the explicit v0.5 HTTP routes in `http_proxy.rs`.
> Status: research-protocol review, 2026-12-30. This is an author-written internal review, not an independent audit or a production-security certification.

## 1. Proof statement and non-claims

The v0.5 prover proves knowledge of exactly 64 canonical coordinates `x_i` and a public context `(session_id, basis_id, epoch, seq)` such that:

```text
Poseidon2_sponge(domain || context || canonical_limbs(x_0..x_63)) == public_commitment
```

The proof does **not** claim:

- that `x_i` came from a specific raw input;
- that SSPJ sanitization was applied;
- that the encrypted four-value MERA payload was derived from `x_i`;
- that the encrypted/v0.4 payload is remotely attested;
- production-grade security or independent audit status.

Accordingly `NTP05_FLAGS = 0x1e` deliberately omits `FLAG_SSPJ`, and the verifier requires exactly `0x1e` (setting `FLAG_SSPJ` or any other flag is rejected); the 0x06 frame still carries the AEAD-protected four-value MERA payload for compatibility with the NTP payload model.

## 2. Assets and adversarial model

### Assets

- Integrity of the public commitment and frame context.
- Soundness of the opening proof (a malicious prover must not be able to prove a false opening).
- Zero-knowledge of the 64-coordinate witness (the proof/transcript must not reveal the vector).
- Integrity/confidentiality of the four MERA values under the session AEAD.
- Anti-replay and sequence/epoch state integrity.
- Bounded CPU/memory on every parser and verifier path.

### Adversarial cases considered

1. **Malicious prover:** chooses arbitrary field elements for trace columns, changes selectors, uses non-canonical coordinate bits, or tries to decouple the public commitment/context from the sponge transcript.
2. **Malicious network sender:** modifies header, commitment, proof bytes, ciphertext, tag, length fields, or replays an old frame.
3. **Wrong-session peer:** reuses a proof/frame across session ID, basis ID, epoch, or sequence.
4. **Resource attacker:** sends oversized frames, malformed compressed proof blobs, decompression bombs, malformed JSON/bincode, malformed hex/JSON HTTP bodies, or triggers panics.
5. **Accidental implementation drift:** Rust/Python commitment or frame-layout divergence, or regression in v0.4 bytes.

## 3. Canonical coordinate encoding

`canonical_coordinate`:

1. Rejects non-finite inputs and `|x| > 4`.
2. Multiplies by `2^28`, rounds half-away-from-zero, and rejects if `|scaled - rounded| > 1e-9`.
3. Requires `rounded` in `[-2^30, 2^30]` and returns its two's-complement `u32`.

The AIR represents each coordinate with 32 Boolean bits and enforces:

- `b31 = 1 => b30 = 1` (`b31 * (1 - b30) = 0`).
- When `(b31, b30) = (0, 1)`, all lower 30 bits must be zero. An auxiliary `need = (1 - b31) * b30` column turns the otherwise degree-3 check into a degree-2 check `need * sum(lower bits) = 0`.
- Signed byte limbs are derived linearly: `sum_{j=0..6} b_j * 2^j - 128*b7`.

Because bits are Boolean and `sum_{j<30} b_j <= 2^30 - 1 < p` (BabyBear prime `0x78000001`), the field sum cannot wrap to zero unless all lower bits are zero. The accepted set is exactly `[-2^30, 2^30]`, i.e. `[-4, 4]` at scale `2^-28`. Off-grid values are rejected before proving, never rounded silently.

## 4. AIR constraint map and sponge binding

The circuit trace is 1024 rows (32 blocks × 32 rows) and 194 main columns. The 25 active sponge blocks occupy rows 0..24; padding blocks 25..31 carry the final state unchanged to the last row.

### 4.1 State and sponge schedule

- Reference schedule: 25 blocks, each absorbs 15 lanes into `state[0..15]` and preserves capacity `state[15]`.
- Block 0/1/2 absorb header `[0..45]`; block 3 lane 14 absorbs header `[45]`. The 46-element header is domain length + 27-byte domain + 18 context limbs: u16 fields use 4×15-bit limbs and u64 fields use 5×15-bit limbs so all 64 bits of `basis_id`/`seq` are bound (5×15=75 bits covers bits 0..63).
- Block 3 absorbs coordinate 0's four limbs in lanes 0..3, header lane `[45]` in lane 14, and fixed zeros in lanes 4..13.
- Blocks 4..24 absorb coordinates `1 + 3g`, `2 + 3g`, `3 + 3g` for `g = block - 4` in lanes 0..11; lanes 12..14 are fixed zero.

AIR constraints:

- First row: `x[0..15] == absorb[0..15]` and capacity `x[15] == 0`.
- Block boundary (`row % 32 == 31`): next `x[i] == current x[i] + next_absorb[i]` for rate lanes and capacity is copied unchanged.
- Idle/padding rows: next `x == current x`.
- Absorb columns are constrained to the public header or to the signed limbs derived from the coordinate bit columns; padding-block absorb is zero.
- Final row: `x[0..8] == public commitment`.

Therefore every coordinate limb and every context limb is absorbed exactly once and the public commitment is bound to the final sponge state.

### 4.2 Poseidon2 rounds

- Row 0 of each active block: external linear layer; rows 1..21 execute 4 initial external + 13 internal + 4 final external rounds.
- Round constants and MDS/internal linear layer match Plonky3 `p3-baby-bear 0.8.0` / `p3-poseidon2 0.8.0`; round-trace equivalence is covered by the Rust test `rounds_match_native_permutation`.
- The degree-7 S-box is decomposed into four degree-2 constraints (`u^2`, `u^3`, `u^6`, `u^7`) to keep quotient degree low while still constraining the exact `x^7` map.
- Periodic selectors are generated by the AIR (prover and verifier compute the same public table); they are not witness columns.
- The AIR rejects wrong commitment, altered context fields, non-canonical commitment words (`>= p`), malformed proof bytes, and invalid/off-grid coordinates.

## 5. Public-input binding and transcript order

The verifier constructs `OpeningAir` from the public `commitment` and public context header. The proof transcript binds the AIR shape through the Plonky3 Fiat-Shamir transcript; the AIR constraints bind the actual public values. Any change to a commitment word or context field changes the constraint polynomial evaluation at the out-of-domain point and causes verification failure. Tests assert rejection for each individual context field and for a mutated commitment.

## 6. Proof wire encoding and resource bounds

Wire proof blob formats:

| Magic | Format | Status |
| :--- | :--- | :--- |
| `N5B1` | 4-byte magic + raw DEFLATE of bincode-serialized Plonky3 proof | Current encoder |
| `N5Z1` | 4-byte magic + raw DEFLATE of JSON proof | Legacy decode only |
| none | raw JSON proof | Legacy decode only |

Bounds:

- `MAX_NTP05_PROOF_BYTES = 256 * 1024` applies to the complete wire blob before any proof decode/allocation.
- `MAX_NTP05_DECODED_PROOF_BYTES = 1024 * 1024` applies after bounded DEFLATE expansion (`Read::take(limit + 1)`), preventing decompression bombs.
- Malformed/truncated/mutated compressed data, crafted invalid bincode, invalid `N5Z1` JSON, empty proof blobs, and over-cap blobs are rejected without panics. Tests mutate the valid proof at many offsets, truncate at multiple points, and feed crafted garbage payloads. Both the DEFLATE stream and bincode payload are canonical-strict: trailing compressed bytes and trailing bincode bytes are rejected.
- Legacy raw JSON/N5Z1 paths are retained only for compatibility with earlier v0.5 drafts and remain under the same wire cap and strict proof verification.

Residual nuance: the verifier accepts legacy encodings by design; a future protocol revision that requires canonical proof encoding should remove those branches. The proof itself is randomized (masking, Merkle salts, PoW), so proof bytes cannot be pinned deterministically.

## 7. Frame AEAD, nonce, and replay ordering

v0.5 frame layout: fixed 64-byte header + length-delimited proof blob + 16-byte ciphertext + 16-byte tag = `96 + proof_len`.

Verification order in `Ntp04Session::verify_v05`:

1. Check minimum frame length, magic, version (`0x06`), flags, reserved bits, MERA flag, dimensions, session ID, epoch, basis ID.
2. Parse canonical commitment words and enforce `proof_len <= MAX_NTP05_PROOF_BYTES` and exact frame length before slicing proof/ciphertext.
3. Open ChaCha20-Poly1305 AEAD with directional session key and `nonce_iv XOR le64(epoch_seq)`; AAD is the entire prefix `frame[0..64+proof_len]`, covering header, commitment, proof length, and proof bytes.
4. Check the four decrypted `f32` MERA values are finite.
5. Verify the zero-knowledge opening proof against the public commitment/context.
6. Check replay freshness (`check_fresh`) without mutation.
7. Only then call `recv_window.accept(seq)` and return metadata (no witness vector).

Tests cover tampered commitment, proof byte, ciphertext/tag, oversized proof-length fields, truncated frames, magic/version/flags/dims/session/epoch/basis/seq=0 header failures, replay, reflection (C2S/S2C keys), wrong context, and failed-proof state immutability. The sequence/epoch state is never mutated on failed verification.

## 8. HTTP surface and bounds

New explicit routes:

- `POST /v2/ntp05-pack` — exactly 64 canonical coordinates; requires confirmed session; server calls `pack_v05`, runs a proof-only check, persists counter state if configured, returns `wire_version: "0x06"`, `proof_verified: true`, and frame hex.
- `POST /v2/ntp05-verify-unpack` — accepts `frame_hex`; rejects frames over `NTP05_FRAME_HEADER_LEN + MAX_NTP05_PROOF_BYTES + NTP05_TRAILER_LEN` before verification; rejects missing/malformed frame, invalid proof/header, replay, wrong context, and over-cap proof lengths with bounded 4xx JSON and no replay mutation. Response contains only public metadata, commitment hex, and four MERA values; no witness coordinates.

Both reuse auth, origin, audit, body-size (1 MiB), and halt policies. Existing v0.4 routes and 76-byte frames are unchanged.

## 9. Python independent conformance and frozen corpus

`python/neuralese_sdk/ntp05.py` is an independent stdlib implementation of:

- canonical coordinate encoding and limb conversion;
- full width-16 Poseidon2 — constants, MDS light permutation, internal layer, S-box — over BabyBear;
- 25-block absorption and 32-byte commitment;
- bounded frame-header parsing and AEAD frame pack/verify helpers (`pack_v05_frame`, `verify_v05_frame`) where proof verification is an explicit callback.

The Python runner cannot verify the STARK proof by itself; this boundary is explicit. `verify_v05_frame` requires a proof-verification callback and only mutates the replay window after it succeeds.

Frozen corpus `spec/ntp05_interop/vectors_v1.json` (with hash-verified `manifest_v1.json`) contains:

- canonical boundary/rejection vectors;
- two commitment vectors;
- frame-header accept/reject vectors;
- deterministic cross-language AEAD frame vector (`v05_frame_aead_roundtrip`, opaque dummy proof);
- proof vector whose commitment is checked in Python and whose proof is proved/verified by Rust.

The Rust test `ntp05_frozen_interop_corpus_cross_language` builds the same AEAD frame byte-for-byte from the Python-generated vector and proves/verifies the frozen proof vector. The Python runner verifies 17/17 executable vectors and manifest hashes.

## 10. Measured cost and test evidence

Conformance vector (`session_id=0xC6A2`, `basis_id=0x46275B69C8950CB6`, `epoch=3`, `seq=9`, vector `(i-32)*1024*2^-28`):

- Commitment words: `[1850592844, 1475766099, 117874581, 959453231, 1469550341, 1925414000, 906445514, 1491544567]`
- Commitment hex: `4cce4d6e5367f657959f06072f183039058f9757707cc372ca420736f729e758`
- Proof size: ~114–117 KB (`N5B1`), cap 256 KiB.
- Debug test build on `aarch64-linux-android`, Rust `1.100.0`: prove ~13.7 s, verify ~137 ms.
- Release test build same host: prove ~152 ms, verify ~4.7 ms.
- `neuralese-cli ntp05-bench` release run: ~113.8 KB proof / ~113.9 KB frame, ~133 ms prove+seal, ~4.7 ms verify+unpack; tamper/replay rejected.

Additional hardening tests:

- `opening_config_is_hiding_and_zk` asserts `HidingFriPcs::ZK`, `StarkConfig::is_zk() == 1`, minimum random codewords for extension-field batching, and pinned AIR width/periodic-column shape.
- `decoders_reject_random_bytes_without_panic_or_state_change` feeds deterministic random bytes across proof/frame lengths and confirms rejection with replay state untouched.
- Python `test_fuzz_frame_parser_and_verifier_never_crash_or_mutate` fuzzes parser/verifier inputs and single-bit frame mutations.
- `test_ntp05_live_tcp_handshake_pack_verify_replay_tamper` runs the real proxy listener over loopback TCP: X25519 handshake, c_confirm, `ntp05-pack` (client verifies S2C), `ntp05-verify-unpack` (C2S accepted), replay rejected with 400, tampered commitment rejected with 400, and server replay state unchanged by failures.

Commands:

```bash
cargo test --workspace -q
PYTHONPATH=python python3 -m unittest discover -s tests
PYTHONPATH=python python3 scripts/run_ntp05_interop_conformance.py
cargo run --release -p neuralese-cli -- ntp05-bench
```

## 11. Residual risks and recommendations

1. **Security budget is draft-grade.** `40 queries × log_blowup 2 + 16-bit grinding ≈ 96-bit` simple heuristic; increase parameters or obtain cryptanalysis before any deployment beyond research.
2. **No independent audit.** AIR/Poseidon2 constraints are verified by tests and native-permutation equivalence, not formal verification. An independent review of the AIR and Plonky3 version/pinning is recommended.
3. **Legacy proof encodings.** `N5Z1`/raw JSON acceptance keeps compatibility with earlier drafts; future versions should remove legacy encodings if not needed.
4. **Python cannot verify STARK proofs.** The Python AEAD path requires a trusted callback; do not represent Python-only checks as proof verification.
5. **No SSPJ/provenance claim.** A valid v0.5 proof only proves the canonical 64-coordinate opening relation; payload derivation and sanitizer correctness remain out of scope.
6. **Not post-quantum.** Session transport remains X25519/ChaCha20-Poly1305; hybrid post-quantum key exchange is future work.
7. **Metadata remains public.** Commitment, context, proof size/length, and frame metadata are visible; only the witness vector and encrypted MERA payload are hidden.
8. **Prover RNG.** Production proving must use OS randomness; deterministic test RNG is only for reproducible local tests.
