# NTP v0.5 Zero-Knowledge Phase Commitment Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Add an opt-in NTP wire version `0x06` whose verifier checks a zero-knowledge proof that a hidden 64-coordinate vector opens the frame's public commitment, while preserving v0.4 frames.

**Architecture:** Keep v0.4 implementation and frame unchanged. Add an isolated v0.5 module with canonical field encoding, a proof-friendly domain-separated vector commitment, a STARK prover/verifier adapter, and a versioned frame/API; integrate it with bounded HTTP parsing and explicit version reporting only after core conformance passes.

**Tech Stack:** Rust 2021 workspace; an existing maintained Rust zero-knowledge STARK library if one satisfies the proof, target, and license requirements; existing NTP X25519/HKDF/ChaCha20-Poly1305 code for session keys and encrypted MERA payload.

**Spec:** `docs/superpowers/specs/2026-12-26-ntp-v05-zk-phase-commit-design.md`

## Global Constraints

- Preserve v0.4 behavior and decoding for existing 76-byte version `0x05` frames.
- Introduce wire version `0x06`; v0.5 is opt-in and has no silent downgrade.
- The proof statement is knowledge of exactly 64 canonical coordinates matching a domain-separated public commitment and the frame context; it does not claim to prove SSPJ sanitization.
- Do not expose the witness vector in HTTP responses or public unpacked results.
- Verify the proof before replay-window mutation; any failed verification leaves sequence and epoch state unchanged.
- Bound proof length before allocation or verification.
- Do not write a custom proof system. If no maintained, license-compatible Rust STARK library supports zero knowledge and the required circuit, stop and report the blocker.
- Measure and document proof bytes and pack/verify latency; make no compact-frame claim before measurement.

## Review Focus

- Non-canonical or out-of-range coordinate encodings: reject before proving or verifying; test boundary and overflow inputs in Task 2.
- Wrong session, basis, epoch, or sequence: reject cross-context proof reuse; test each context component in Task 4.
- Invalid, truncated, and oversized proof bytes: reject within the configured cap without panic or excessive allocation; test in Task 5.
- A valid proof paired with a modified commitment/header or AEAD payload: reject through public-input binding and AEAD; test in Task 4.
- Replayed or failed frames: leave replay state untouched on proof/AEAD failure and reject valid replay after acceptance; test in Task 4.

---

## File Map

- `crates/neuralese-sdk-core/Cargo.toml` — add the selected maintained proof dependency only after the library gate passes.
- `crates/neuralese-sdk-core/src/ntp_v05.rs` — canonical vector commitment, proof adapter, v0.5 frame encode/decode, and focused tests.
- `crates/neuralese-sdk-core/src/lib.rs` — export the new versioned module and public types.
- `crates/neuralese-sdk-core/src/ntp_v04.rs` — share only existing private session/AEAD helpers where a small visibility change is required; leave v0.4 bytes and behavior unchanged.
- `crates/neuralese-sdk-core/src/http_proxy.rs` — explicit v0.5 endpoint/version handling, bounded proof input, and verified-result response.
- `docs/NTP-v0.5.md` — normative v0.5 statement, canonicalization, proof parameters, frame layout, limits, and test vectors.
- `docs/NTP-v0.4.md` — clarify that v0.4 authenticates `phase_commit` as metadata but cannot recompute it from the hidden vector; link to v0.5.

### Task 1: Select and gate the proof backend

**Files:**
- Modify: `crates/neuralese-sdk-core/Cargo.toml`
- Create: `crates/neuralese-sdk-core/src/ntp_v05.rs`
- Test: `crates/neuralese-sdk-core/src/ntp_v05.rs`

**Interfaces:**
- Produces: a documented backend decision and a minimal compile-time prover/verifier adapter; no wire API yet.

- [ ] **Step 1: Inspect candidate Rust STARK libraries and write the gate test first.** The test must prove and verify a tiny witness, reject a changed public input, and confirm zero-knowledge mode is enabled by the library API. Record maintenance activity, license, supported targets, and proof options in a module comment.
- [ ] **Step 2: Run the focused gate test.** Expected: it fails until a candidate and adapter are selected; do not add a dependency before identifying the library and exact feature flags.
- [ ] **Step 3: Add the selected library and implement the minimal adapter.** If no candidate meets the gate, stop this plan and report which requirements failed; do not substitute a handwritten proof.
- [ ] **Step 4: Run the focused test.** Expected: valid witness verifies; altered public input is rejected.

### Task 2: Define canonical commitment and context encoding

**Files:**
- Modify: `crates/neuralese-sdk-core/src/ntp_v05.rs`
- Test: `crates/neuralese-sdk-core/src/ntp_v05.rs`

**Interfaces:**
- Produces: `pub const NTP05_WIRE_VERSION: u8 = 0x06`, `pub struct Ntp05Context { session_id: u16, basis_id: u64, epoch: u16, seq: u64 }`, and `pub fn ntp05_commitment(vector: &[f64; 64], context: &Ntp05Context) -> Result<Commitment, String>`.

- [ ] **Step 1: Add tests for canonicalization and commitment vectors.** Pin signed-coordinate bounds, quantization, domain separation, context inclusion, and deterministic expected commitment bytes. Include negative values, zero, maximum accepted magnitude, NaN/Inf, and overflow.
- [ ] **Step 2: Run the focused tests.** Expected: missing commitment API or vector fixtures fail.
- [ ] **Step 3: Implement canonical field encoding and domain-separated Poseidon commitment.** Specify every parameter in code and docs; do not depend on implicit library defaults. Reject non-finite values and non-canonical or out-of-range encodings.
- [ ] **Step 4: Run the focused tests.** Expected: exact vectors match and all malformed/boundary inputs return errors.

### Task 3: Prove and verify commitment openings

**Files:**
- Modify: `crates/neuralese-sdk-core/src/ntp_v05.rs`
- Test: `crates/neuralese-sdk-core/src/ntp_v05.rs`

**Interfaces:**
- Consumes: `Ntp05Context`, `Commitment`, and the backend adapter from Tasks 1–2.
- Produces: `pub struct Ntp05Proof(Vec<u8>)`, `pub fn prove_opening(vector: &[f64; 64], context: &Ntp05Context) -> Result<(Commitment, Ntp05Proof), String>`, and `pub fn verify_opening(commitment: &Commitment, context: &Ntp05Context, proof: &Ntp05Proof) -> Result<(), String>`.

- [ ] **Step 1: Add proof tests.** Assert valid openings verify; wrong vector/commitment, each altered context field, altered proof bytes, and malformed proof encoding fail.
- [ ] **Step 2: Run the focused tests.** Expected: missing proof APIs fail to compile or assertions fail.
- [ ] **Step 3: Implement the fixed 64-coordinate proof relation.** Public inputs are commitment plus session ID, basis ID, epoch, and sequence; vector coordinates remain private witness inputs.
- [ ] **Step 4: Run the focused tests.** Expected: valid proof passes; all altered public inputs and witnesses fail.

### Task 4: Add the version `0x06` frame and session integration

**Files:**
- Modify: `crates/neuralese-sdk-core/src/ntp_v05.rs`
- Modify: `crates/neuralese-sdk-core/src/lib.rs`
- Modify: `crates/neuralese-sdk-core/src/ntp_v04.rs` only for the minimum helper visibility needed to reuse session keys and AEAD
- Test: `crates/neuralese-sdk-core/src/ntp_v05.rs`

**Interfaces:**
- Produces: `pub struct Ntp05UnpackedFrame` exposing verified context, commitment, and `[f32; 4]` MERA state; `Ntp04Session::pack_v05(&mut self, vector: &[f64; 64]) -> Result<Vec<u8>, String>`; and `Ntp04Session::verify_v05(&mut self, frame: &[u8]) -> Result<Ntp05UnpackedFrame, String>`.

- [ ] **Step 1: Add frame tests** for round-trip, exact version, canonical lengths, commitment/header binding, AEAD tampering, cross-context proof reuse, replay, and failed-verification state immutability.
- [ ] **Step 2: Run focused tests.** Expected: new v0.5 APIs are absent and tests fail.
- [ ] **Step 3: Implement the versioned frame.** Keep v0.4 serialization untouched. Authenticate the v0.5 header and 16-byte encrypted MERA payload with the existing session AEAD. Include the proof's public context and commitment, length-prefix proof bytes, and enforce the spec's proof-size cap before allocation. Run proof checks before `recv_window.accept`.
- [ ] **Step 4: Run focused tests and existing v0.4 tests.** Expected: v0.5 cases pass and all existing v0.4 reference/round-trip cases remain unchanged.

### Task 5: Add HTTP support and resource bounds

**Files:**
- Modify: `crates/neuralese-sdk-core/src/http_proxy.rs`
- Test: `crates/neuralese-sdk-core/src/http_proxy.rs`

**Interfaces:**
- Consumes: `pack_v05` and `verify_v05` from Task 4.
- Produces: explicit v0.5 pack and verify routes (new route names ending in `ntp05-pack` and `ntp05-verify-unpack`) with JSON responses carrying `wire_version`, `proof_verified`, and only the four MERA values.

- [ ] **Step 1: Add HTTP tests** for valid round-trip, missing proof, invalid proof, malformed hex, proof over the configured maximum, and no session-state mutation on failed verification.
- [ ] **Step 2: Run focused HTTP tests.** Expected: the new routes return the existing unmatched-route response.
- [ ] **Step 3: Implement the explicit routes.** Reuse current auth, origin, audit, and body-size policies; reject proof length before decoding/allocating and never return witness coordinates.
- [ ] **Step 4: Run focused HTTP tests.** Expected: valid response reports version `0x06` and verified proof; malformed inputs fail with bounded 4xx responses.

### Task 6: Specify protocol, compatibility, and measured cost

**Files:**
- Create: `docs/NTP-v0.5.md`
- Modify: `docs/NTP-v0.4.md`
- Test: protocol vectors in `crates/neuralese-sdk-core/src/ntp_v05.rs`

- [ ] **Step 1: Add a v0.5 conformance vector test** with fixed context, canonical vector, commitment bytes, proof verification result, and frame bytes or a deterministic proof fixture supported by the chosen backend.
- [ ] **Step 2: Run the conformance test.** Expected: it fails until the documented vector and implementation agree.
- [ ] **Step 3: Write normative docs** for encoding, Poseidon parameters, proof format/version, public statement, proof cap, HTTP routes, downgrade behavior, and the explicit non-claim about proving SSPJ sanitization. Clarify the v0.4 limitation and add the link.
- [ ] **Step 4: Measure proof size and prover/verifier latency** on the documented vector and include the measured values and platform in the docs.
- [ ] **Step 5: Run the full workspace suite and `git diff --check`.** Expected: all existing and new tests pass; no whitespace errors.

### Task 7: Final compatibility verification

**Files:**
- No additional files; review the full v0.5 diff and v0.4 conformance assets.

- [ ] **Step 1: Run** `cargo test --workspace -q` from the SDK repository root.
- [ ] **Step 2: Confirm** all tests pass, v0.4 reference bytes remain unchanged, v0.5 proof failures do not advance replay state, and proof length/latency are documented.
- [ ] **Step 3: Run** `git diff --check` and inspect `git diff --stat` plus the full protocol diff for accidental changes to the user's existing work.
