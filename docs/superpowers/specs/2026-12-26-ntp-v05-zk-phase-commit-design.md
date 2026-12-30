# NTP v0.5 Zero-Knowledge Phase Commitment Design

## Intent

Close the NTP v0.4 `phase_commit` verification gap while keeping the committed 64-dimensional sanitized vector hidden from the verifier. The work is intended as a research protocol extension with an explicit, reviewable proof statement; it is not a production-security claim.

## Goals

- Preserve v0.4 behavior and decoding for existing 76-byte version `0x05` frames.
- Add a new wire version that proves a commitment was computed from a hidden 64-dimensional vector.
- Bind the proof to the frame context (session, epoch/sequence, and basis) so a proof cannot be replayed across contexts.
- Keep the 4-value MERA payload encrypted with the existing directional AEAD model.
- Add positive, negative, tampering, and cross-context proof tests plus protocol documentation.

## Non-goals and limits

- Do not claim that the proof verifies the full SSPJ sanitization algorithm unless that algorithm is explicitly implemented in the proof circuit and independently specified. The initial statement proves knowledge of a canonical 64-dimensional vector matching the public commitment.
- Do not claim production security or independent audit from unit tests.
- Do not change NTP v0.1–v0.4 encodings or rewrite historical artifacts.
- Do not expose the hidden vector through the HTTP response or unpacked public result.

## Approaches considered

1. **Prove the existing v0.4 commitment computation.** This preserves the exact `atan2`/norm/HMAC commitment, but those operations make a proof circuit expensive and complicated. It is a poor first research protocol because the implementation would combine bespoke arithmetic constraints with the existing bespoke crypto.
2. **NTP v0.5 with a proof-friendly vector commitment and transparent STARK.** The prover commits to 64 canonical field elements with a documented Poseidon parameterization and produces a zero-knowledge proof of knowledge of a vector opening that commitment. The proof also binds to public frame context. This changes the commitment primitive but keeps its semantic purpose: binding a hidden 64-dimensional vector. It needs a new wire version, a reviewed proof library, and larger frames. **Selected approach.**
3. **Include the sanitized vector in the AEAD ciphertext.** This can verify the current commitment with the existing primitives and is much simpler, but the decrypting verifier learns the vector, so it does not satisfy the selected privacy goal.

## Protocol design

- Keep wire version `0x05` as NTP v0.4, byte-for-byte compatible.
- Introduce wire version `0x06` for NTP v0.5.
- Replace the v0.4 64-bit phase commitment in v0.5 with a full field-sized public commitment derived from 64 canonical fixed-point coordinates. Specify canonicalization, field modulus, Poseidon width/round constants, domain separation, and byte encoding in the protocol document; no implementation may rely on library defaults for these parameters.
- Define the proof statement as: “I know exactly 64 canonical coordinates whose domain-separated Poseidon commitment equals the public commitment, and whose proof context equals this frame's session ID, basis ID, epoch, and sequence.” The statement does not assert that the coordinates are the output of SSPJ sanitization.
- Use a zero-knowledge STARK implementation with no trusted setup, selected after checking maintained Rust support and license compatibility. The proof format and verifier parameters must be pinned and versioned in the wire specification.
- Add the commitment and proof to the v0.5 frame. The existing AEAD continues to protect the 4-value MERA payload. The proof's public inputs include the frame context and commitment; the receiver checks these against the authenticated header before accepting the frame. Proof bytes are length-delimited and bounded before allocation or verification.
- Keep the public unpacked result limited to the four MERA values and verified commitment metadata. Do not return the witness vector.
- Provide explicit v0.5 pack/verify APIs and version dispatch. Preserve existing v0.4 APIs and reject malformed, oversized, wrong-context, and invalid proofs without advancing replay state.

## Compatibility and migration

- v0.4 remains available and retains its current commitment semantics, but its verifier must report that `phase_commit` is authenticated metadata rather than independently recomputed from the hidden vector.
- v0.5 is opt-in until both peers advertise/support the new version. No silent downgrade from a requested v0.5 session is allowed.
- Update `docs/NTP-v0.4.md` only to clarify its verification limit and add a link to a separate `docs/NTP-v0.5.md` specification. Keep the v0.4 reference frame unchanged.
- Update Rust proxy endpoints or version negotiation only after the core pack/verify API and frame contract are settled. HTTP responses must include the selected wire version and proof verification result.

## Constraints and implementation calls

- The current SDK core has no dependencies and describes its handwritten cryptography as unaudited. A proof system is too security-sensitive to recreate locally; adding a maintained, license-compatible proof dependency is an explicit exception to the current zero-dependency description for the v0.5 feature.
- The proof will be larger and slower than a 76-byte frame. Measure proof size and pack/verify latency and publish those values; do not promise a compact packet before measurement.
- Keep proof verification ahead of replay-window mutation. Failed proof verification must leave sequence and epoch state unchanged.
- The builder must choose a concrete STARK library only after confirming it supports the required 64-input commitment circuit, zero knowledge, stable verification parameters, and the repository's target platforms. If no suitable library meets those conditions, stop and report the blocker instead of implementing a custom proof system.

## Validation

- Cross-implementation vectors for commitment canonicalization and proof verification.
- Reject wrong commitment, wrong context, altered proof, truncated/oversized proof, malformed canonical coordinates, and replay attempts.
- Assert failed verification does not mutate replay or sequence state.
- Verify v0.4 reference vectors and tests remain unchanged and pass.
- Record proof byte length and prover/verifier runtime for fixed documented inputs.
- Run the full Rust workspace suite and `git diff --check`.
