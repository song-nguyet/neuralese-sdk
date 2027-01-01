# Neuralese-SDK NTP audit-readiness dossier (draft scope)

> This is an **preparation document**, not an audit report. The repository has **no external
> audit** of any protocol version, proof system, or post-quantum primitive. Nothing here is a
> production-security claim.

## 1. Scope and version map

| Protocol | Wire version | Frame size | Statement / evidence |
| :--- | :---: | :--- | :--- |
| v0.1 | `0x02` | 52 B | Keyed-64 MAC, SSPJ, MERA 4-float bulk; fixed corpus |
| v0.2 | `0x03` | 76 B | HMAC-SHA-256-128 + replay window; fixed corpus |
| v0.3 | `0x04` | 76 B | ChaCha20-Poly1305 AEAD + HKDF; fixed corpus |
| v0.4 | `0x05` | 76 B | X25519 handshake, directional AEAD, epoch ratchet, counter-state MAC; fixed corpus |
| v0.5 | `0x06` | 96 + proof | Opening of Poseidon2 commitment; `poseidon2_opening`; Plonky3 hiding-FRI |
| v0.6 | `0x07` | 96 + proof | Opening + fixed quantized SSPJ-mask limbs on coords 32..63; `opening_plus_sspj_mask` |
| v0.7 | `0x08` | 96 + proof | v0.6 + public linear field-canonical payload relation; `opening_plus_sspj_mask_plus_linear_field_payload` |
| v0.8 | `0x09` | 96 + proof | v0.6 + fixed-point (`2^30`) quantized MERA 4×64 matrix payload binding; `opening_plus_sspj_mask_plus_quantized_mera_payload` |

Wire-version constants live in `crates/neuralese-sdk-core/src/ntp_v05.rs`..`ntp_v08.rs`; HTTP
capabilities (`POST /v2/ntp-capabilities`) and `/health` advertise all versions; v0.4–v0.8 bytes are
not silently interchangeable.

## 2. AIR / commitment constraint map (v0.5–v0.8)

- Field: BabyBear `p = 0x78000001`; Poseidon2 width 16, rate 15, capacity 1, 21 rounds (4+13+4),
  S-box `x^7` decomposed into degree-2 constraints; 25-block absorption schedule; 46-element header
  (domain string + session/basis/epoch/seq limbs); commitment = first 8 state words.
- Trace: 1024 rows × **194** base columns (+4 accumulator columns when a linear payload is proven;
  width 198). Periodic columns: 30 base selectors; +32 SSPJ-mask selectors in v0.6+; +12 linear
  coefficient columns in v0.7/v0.8.
- Canonical coordinate range/bit constraints: coordinates encoded as 32 bits with signed
  `[-2^30, 2^30]` range; on-grid `2^-28` enforced before proving; context bound to all bits via
  15-bit limbs (4/5/4/5 limbs for session/basis/epoch/seq).
- SSPJ mask (v0.6+): pinned public words for coords 32..63 equal quantized
  `sspj_sanitize_vector(zero64, 32, 0.02, 20261216)` (32 periodic selectors + limb equalities).
- Linear payload (v0.7/v0.8): four accumulator columns over coordinate absorption rows; 12 periodic
  coefficient columns; first-row zero, transition accumulation, last-row payload equality. v0.7
  matrix is public pseudo-random `ntp_linear_projection_matrix()`; v0.8 matrix is the pinned
  fixed-point (`2^30`) quantization of `mera_isometric_compress_16x` bulk rows.
- FRI/hiding config: `log_blowup=2`, `log_final_poly_len=0`, `max_log_arity=1`,
  `num_queries=40`, `query_proof_of_work_bits=16`, `GATE_NUM_RANDOM_CODEWORDS=4`; simple heuristic
  query budget ~96 bits (draft research, not audited production parameters).
- Proof envelope: `N5B1` magic + raw DEFLATE bincode proof; wire cap 256 KiB, decoded cap 1 MiB,
  strict trailing-byte rejection; legacy `N5Z1`/raw JSON decode-only paths.

## 3. Cryptography and dependency inventory

- v0.1–v0.4 frame paths (Rust core and Python stdlib) are dependency-free author implementations of
  X25519, SHA-256/HMAC/HKDF, ChaCha20-Poly1305, and frame codecs.
- NTP v0.5–v0.8 proof paths add Plonky3 `0.8.0` crates (MIT OR Apache-2.0), `bincode 1.3.3`,
  `flate2 1`, `rand 0.10`, `serde_json 1`.
- PQ hybrid adds `ml-kem 0.3.8` and `ml-dsa 0.1.3` (RustCrypto, Apache-2.0 OR MIT); **both upstream
  READMEs explicitly warn that their implementations have never been independently audited**.
  PQ hybrid is an opt-in research helper/HTTP extension, not a new wire frame version.
- `Cargo.lock` is committed for reproducible dependency resolution.

## 4. Test / interop evidence

| Evidence | Location | Current result |
| :--- | :--- | :--- |
| Rust unit tests (v0.1–v0.8, HTTP, PQ, persistence, fuzz) | `cargo test --release --workspace` | 89 pass |
| Python stdlib tests | `PYTHONPATH=python python3 -m unittest discover -s tests` | 53 pass |
| Frozen v0.1–v0.4 corpus | `spec/ntp_interop/` + `scripts/run_ntp_interop_conformance.py` | 92 vectors (self-conformance) |
| Frozen v0.5 corpus | `spec/ntp05_interop/` + `tests/test_ntp05_interop.py` | 17 vectors + proof commitment vector |
| Frozen v0.5–v0.8 corpus | `spec/ntp05plus_interop/` + `scripts/run_ntp05plus_interop_conformance.py` | 50 checks |
| Node.js/OpenSSL cross-check | `node/ntp.js` + `scripts/run_node_ntp_independent.js` | 92 v0.1–v0.4 + 17 v0.5 + 7 frozen v0.5–v0.8 + 9 hardcoded checks |
| Downstream MERA benchmark | `docs/MERA-Downstream-Benchmark.md` | negative result for 4-float MERA payload |
| Audit consistency checker | `scripts/verify_audit_readiness.py` | run in CI |

Reproduce:

```bash
cargo test --release --workspace
PYTHONPATH=python python3 -m unittest discover -s tests
PYTHONPATH=python python3 scripts/run_ntp05plus_interop_conformance.py
node scripts/run_node_ntp_independent.js
python3 scripts/verify_audit_readiness.py
```

## 5. Explicit non-claims / residual risks

- **no external audit**: all implementations are author-written/AI-assisted and self-tested; the
  Node.js implementation is a third-language cross-check, not an external third-party audit.
- Draft FRI/Plonky3 configuration (~96-bit heuristic, no formal soundness proof review).
- v0.5 proves only commitment opening; v0.6 proves fixed SSPJ mask contract, not raw-input
  provenance; v0.7 proves a pseudo-random public linear payload projection; v0.8 proves a fixed-point
  quantized MERA matrix projection. **None prove IEEE f32 MERA computation**, semantic task quality,
  or “thought transfer”.
- Proof sizes ~114–119 KB; no recursive/aggregated proof size reduction yet.
- Persisted counter, session, and PQ prekey state files contain secret material in plaintext under
  `0o600`; checksums/HMACs detect corruption/cross-label use but do not protect against a local
  attacker who can read/rewrite the file. Rollback of valid old state needs an external monotonic
  anchor.
- PQ hybrid relies on unaudited `ml-kem`/`ml-dsa`; prekey pins and PSK handling remain caller
  responsibilities; no distributed revocation.
- Header/commitment metadata and v0.5–v0.8 frame length are public; v0.4 fixed-frame header metadata
  is cleartext.
