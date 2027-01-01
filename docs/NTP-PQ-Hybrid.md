# NTP PQ hybrid handshake extension — X25519 + ML-KEM-768 with signed rotating prekeys

> Status: opt-in research extension (`crates/neuralese-sdk-core/src/pq_hybrid.rs`) · Not a new wire version by itself
> Rust backends: `ml-kem 0.3.8` (FIPS 203) and `ml-dsa 0.1.3` (FIPS 204), both RustCrypto Apache-2.0 OR MIT — **both upstream READMEs warn their implementations have never been independently audited**.

## What it provides

`pq_hybrid` performs a hybrid handshake combining the existing ephemeral X25519 exchange with ML-KEM-768, plus an ML-DSA-65-signed, rotating ML-KEM prekey lifecycle:

- `PqHybridServerPrekey`: server ML-KEM-768 prekey (64-byte decapsulation seed + 1184-byte encoded encapsulation key); `generate()` uses OS randomness; `from_seed()` is deterministic for tests.
- `PqHybridPrekeySigner`: long-lived ML-DSA-65 signing identity derived from a 32-byte seed; the seed is zeroized on drop. `sign_prekey(prekey, prekey_id, issued_unix, expires_unix)` produces a `PqPrekeyBundle`.
- `PqPrekeyBundle`: signed bundle with:
  - `version = 1`, `prekey_id: u64`, `issued_unix: u64`, `expires_unix: u64`;
  - `mlkem_ek` (1184 bytes), `signing_public_key` (1952 bytes), `signature` (3309 bytes);
  - fixed-size canonical encoding of **6470 bytes** (`to_bytes`/`from_bytes`, exact length enforced);
  - `signing_payload()` = domain `NTP-PQ-Prekey-Bundle-v1` ‖ version ‖ prekey_id LE ‖ issued_unix LE ‖ expires_unix LE ‖ u32 len ‖ ML-KEM EK ‖ u32 len ‖ ML-DSA verifying key;
  - `signing_key_fingerprint()` = `SHA-256("NTP-PQ-Prekey-Bundle-v1-vk" ‖ verifying_key)`;
  - `bundle_fingerprint()` = `SHA-256(canonical bundle bytes)`.
- `PqPrekeyBundle::verify_at(now_unix, pinned_signing_key_fingerprint)` checks version/lengths, `issued_unix <= now_unix < expires_unix`, optional constant-time pin comparison, and the ML-DSA-65 signature.
- `client_hybrid_offer_from_bundle(bundle, now_unix, pinned_fingerprint, client_x25519_priv, c_nonce) -> (offer, client_state)`: verifies the signed bundle (with optional pinning) before encapsulating to its ML-KEM-768 key.
- `client_hybrid_offer(server_mlkem_ek, client_x25519_priv, c_nonce) -> (offer, client_state)`:
  - generates the client X25519 public key;
  - encapsulates a random ML-KEM-768 shared secret to the server prekey;
  - offer is fixed length `32 + 32 + 1088 = 1152` bytes (`c_pub || c_nonce || mlkem_ct`).
- `server_accept_hybrid_offer(prekey, offer, basis_descriptor, psk) -> (Ntp04Session, reply, transcript)`:
  - generates a fresh ephemeral server X25519 keypair and nonce;
  - performs X25519 DH and ML-KEM decapsulation;
  - derives the directional session keys and returns reply `32 + 32 + 32 = 96` bytes (`s_pub || s_nonce || s_confirm`).
- `client_hybrid_finish(state, reply, basis_descriptor, psk) -> (Ntp04Session, transcript)`:
  - performs X25519 DH against the ephemeral server public key;
  - derives the same session keys;
  - verifies the server confirmation HMAC in constant time.
- `PqHybridPrekeyManager`: one long-lived signing identity plus rotating ML-KEM prekeys:
  - `new(ttl_secs, now_unix)` / `new_with_signer_seed(seed, ttl_secs, now_unix)` (TTL must be in `1..=604800` seconds; default in proxy is 3600);
  - `active_bundle()`, `active_prekey()`, `signing_key_fingerprint()`;
  - `is_expired(now)` (expired at `now >= expires_unix`);
  - `rotate(now)` → fresh ML-KEM keypair + incremented `prekey_id`, signed by the same identity;
  - `ensure_fresh(now)` → auto-rotates only if expired;
  - `revoke_and_rotate(expected_prekey_id, now)` → requires the active ID and immediately replaces it;
  - `accept_offer(prekey_id, offer, basis_descriptor, psk, now)` → rejects expired prekeys and any ID other than the active one before decapsulation.

Both sides derive a normal `Ntp04Session`, so resulting sessions can use v0.4 (`0x05`) and v0.5 (`0x06`) frame APIs unchanged. The hybrid session keys use distinct domain labels (`NTPv0.5-PQ-Hybrid-Handshake-v1`, `NTPv0.5-PQ-SessionID`, `NTPv0.5-PQ-Confirm-*`, `NTPv0.5-PQ-Epoch-0`) and mix `X25519_DH || ML-KEM_SS || PSK` via HKDF, with the hybrid transcript binding basis, both X25519 public keys, both nonces, auth mode, encoded ML-KEM public key, and ciphertext.

## Downgrade protection and capability negotiation

- **Server policy:** set `NEURALESE_PQ_REQUIRED=1` (or `true`) to require the hybrid PQ handshake for all new sessions. Under this policy:
  - `POST /v2/ntp04-handshake` returns `426 Upgrade Required` with tag `NTP-PQ-Required`, `pq_required: true`, and creates no session (the policy gate runs before JSON parsing);
  - `POST /v2/ntp-pq-handshake` remains the only way to establish a new session;
  - `GET /health` and `POST /v2/ntp-capabilities` report `pq_required: true`.
- **Client policy:** a client that requires PQ can send `"require_pq": true` in a `/v2/ntp04-handshake` body. Even on a server with optional PQ policy, the v0.4 handshake is rejected with `426 NTP-PQ-Required` and no session is created; the client must use `/v2/ntp-pq-handshake`. A non-boolean `require_pq` value returns `400`.
- **Capabilities endpoint:** `POST /v2/ntp-capabilities` (bearer-authenticated) returns:
  - `protocol: "NTP-frame-v0.8"`, `frame_versions: ["0x05","0x06","0x07","0x08","0x09"]`;
  - `proof_frames` metadata mapping `0x06/0x07/0x08/0x09` to v0.5/v0.6/v0.7/v0.8 statements;
  - `handshake_modes: ["x25519","x25519+ml-kem-768"]`;
  - `pq_required`, `v04_handshake_allowed`, `psk_bound`;
  - `pq: { protocol: "NTP-PQ-Hybrid-v1", kex: "X25519+ML-KEM-768", prekey_signature: "ML-DSA-65", prekey_bundle_bytes: 6470, offer_bytes: 1152, reply_bytes: 96 }`.
- **No silent downgrade:** a hybrid request cannot be silently answered with a v0.4 X25519-only handshake; the server rejects rather than downgrades. Frame bytes of v0.4 (`0x05`) and v0.5 (`0x06`) are unchanged. This is a transport/handshake policy, not a new frame version.

## HTTP extension surface (not a frame version change)

All routes are bearer-authenticated like the other `/v2/*` routes.

- `POST /v2/ntp-capabilities` — returns the negotiated policy/capability JSON described above.
- `POST /v2/ntp-pq-prekey` — returns the active signed bundle:
  - `protocol: "NTP-PQ-Hybrid-v1"`, `kex: "X25519+ML-KEM-768"`, `signature_algorithm: "ML-DSA-65"`;
  - `prekey_id`, `issued_unix`, `expires_unix`;
  - `mlkem_ek_hex`, `signing_public_key_hex`, `signature_hex`, `signing_key_fingerprint_hex`, `bundle_hex`;
  - `basis_descriptor_hex`, `psk_required: true`.
  - If the active prekey has expired, the endpoint auto-rotates first and returns the new bundle.
- `POST /v2/ntp-pq-handshake` — requires `prekey_id` plus `c_pub_hex`, `c_nonce_hex`, `mlkem_ct_hex`.
  - Missing `prekey_id` → `400 NTP-PQ-Missing-Prekey-Id`.
  - Stale/rotated/expired `prekey_id` → `409 Conflict NTP-PQ-Stale-Prekey` (no session is created; the client should refetch `/v2/ntp-pq-prekey`).
  - If the server’s active prekey has expired, it is rotated before the ID comparison, so the old ID is rejected as stale.
  - Success returns `s_pub_hex`, `s_nonce_hex`, `s_confirm_hex`, `prekey_id`, `protocol_version: "NTP-PQ-Hybrid-v1"`, `pq_hybrid: true`, `pq_required`, `prekey_signature_algorithm: "ML-DSA-65"`, etc.; the session is pending until `POST /v2/ntp04-confirm` with the client’s `c_confirm_hex`, then behaves as a normal `Ntp04Session` for v0.4/v0.5 frames.
- `POST /v2/ntp-pq-rotate` — auth-protected; rotates to a fresh ML-KEM prekey with the same ML-DSA signing identity and returns `rotated: true`, `prekey_id`, `issued_unix`, `expires_unix`, `signing_key_fingerprint_hex`, `bundle_hex`. The previous `prekey_id` is immediately rejected for new handshakes.
- `POST /v2/ntp-pq-revoke` — auth-protected; body optionally includes `prekey_id` (defaults to active). Unless it matches the active prekey → `409 NTP-PQ-Stale-Prekey`. On success it revokes that ID and rotates to a fresh prekey, returning `revoked: true`, `revoked_prekey_id`, `prekey_id` (new), `issued_unix`, `expires_unix`, `signing_key_fingerprint_hex`, `bundle_hex`. Established sessions are not terminated; revocation only blocks new handshakes using the revoked ID.

v0.4 (`0x05`) and v0.5 (`0x06`) frame bytes are unchanged; no silent downgrade occurs because the caller explicitly chooses the PQ handshake route.

## Persistent prekey state (restart-safe pinning)

Set `NEURALESE_PQ_PREKEY_STATE_PATH=/path/to/pq_prekey.state` on the proxy to persist the PQ prekey manager across restarts. Without persistence, each restart generates a new ML-DSA signing identity, breaking clients that pinned the previous signing-key fingerprint.

- **Format:** fixed **173-byte** binary blob (`PQ_PREKEY_STATE_BYTES`):
  - magic `NQP1` (4 B), version `1` (1 B);
  - ML-DSA-65 signing seed (32 B);
  - ML-KEM-768 prekey seed (64 B);
  - `prekey_id`, `next_prekey_id`, `issued_unix`, `expires_unix`, `ttl_secs` (5 × u64 LE = 40 B);
  - SHA-256 checksum of the preceding 141 bytes (32 B).
- **Write path:** atomic `0o600` temp file + `fsync` + rename via the same private-file writer used for counter state; temporary buffers holding the seeds are zeroized after write.
- **Load path:** exact length, magic/version, SHA-256 checksum, TTL bounds (`1..=604800`), validity-window consistency, and `next_prekey_id == prekey_id + 1` are validated; the ML-KEM prekey and ML-DSA bundle are reconstructed from the stored seeds and the ML-DSA signature is verified. Corrupt, truncated, or trailing-byte files fail closed at proxy startup (the proxy refuses to start).
- **Rotation/expiry/revocation:** initial creation, `rotate`, `revoke_and_rotate`, and auto-rotation on expiry (`ensure_fresh`) are persisted immediately. If loaded state is expired, the manager rotates before serving and rewrites the state file. Restarting with the same file preserves the signing identity fingerprint and active `prekey_id`, so pinned clients and prekey-ID checks remain valid.
- **At-rest warning:** the state file **contains secret ML-DSA and ML-KEM seeds in plaintext**. It relies on OS file permissions/disk protection; the checksum detects random corruption but is **not** a MAC or signature against an attacker who can write the file (and can recompute it). Use an OS keystore/full-disk encryption or an external secret if disk confidentiality is required. This state file is not compatible with or a substitute for the session counter-state file (`NEURALESE_COUNTER_STATE_PATH`).

## Security properties and limits

- **Hybrid confidentiality:** session keys require both the X25519 DH secret and the ML-KEM shared secret (plus PSK); breaking one primitive alone does not recover them. ML-KEM-768 uses a rotating server prekey; server X25519 is ephemeral per handshake.
- **Prekey authentication:** the ML-DSA-65 signature binds prekey ID, validity window, ML-KEM EK, and signing public key. **A client must pin `signing_key_fingerprint_hex` (or obtain the bundle through a trusted channel)**: without a pin, an active attacker can replace both the signing key and signature with a self-signed bundle. The required PSK still prevents session key establishment against such a MITM at the confirm step, but the prekey signature/pin is what authenticates the bundle itself. Rotation keeps the same signing identity, so a pinned fingerprint remains stable across prekey rotations.
- **Prekey freshness / revocation:** expiry is enforced against the server’s wall clock (`issued_unix <= now < expires_unix`); clients applying `verify_at` should use their own current time and allow for clock skew at the application layer. Rotation/revocation replaces the active `prekey_id`; old IDs are rejected at handshake. There is no distributed CRL or cross-server revocation propagation, and established sessions survive prekey revocation.
- **Bounded codecs:** offer/reply/bundle decoders require exact fixed lengths; malformed lengths fail closed. Bundle size is fixed at 6470 bytes (hex ~12.9 KB).
- **Persistent state:** `NEURALESE_PQ_PREKEY_STATE_PATH` persists the seeded signer/prekey across restarts with checksum validation, `0o600` atomic writes, and fail-closed startup on corruption; the file contains plaintext secret seeds and is not encrypted (see above).
- **Graph binding / tampering:** tests verify that tampering the ML-KEM ciphertext, server confirmation, wrong PSK, tampered bundle fields (EK, signing key, signature, prekey ID, expiry, version), wrong pin, expired/not-yet-valid bundle, and stale prekey IDs are rejected.
- **Zeroization:** ML-KEM prekey seed and ML-DSA signing seed are zeroized on drop; the ML-DSA crate is built with its `zeroize` feature.
- **Not audited:** both `ml-kem 0.3.8` and `ml-dsa 0.1.3` warn upstream that they have never been independently audited; this extension is research code, not production post-quantum cryptography.

## Test coverage

`pq_hybrid::tests` covers:

- deterministic prekey reconstruction from seed and signed bundle round-trip;
- bundle signature verification with pin; rejection of wrong pin, tampered EK/vk/signature/ID/expiry/version, swapped signing key, wrong lengths/trailing bytes, and invalid TTLs;
- client offer from signed bundle, pin failure and tampered-bundle rejection before encapsulation;
- manager rotation, auto-rotation on expiry, stale prekey ID rejection, revocation requiring active ID, same signing fingerprint across rotations, and a full rotated-prekey handshake exchanging a v0.4 frame;
- persisted state round-trip (including after rotation), checksum/magic/version/tamper/truncation/trailing rejection;
- offer/reply fixed-length codec round-trip, full client/server handshake transcript equality, tampered ML-KEM ciphertext/confirm, wrong/empty PSK, malformed lengths, low-order/all-zero X25519 peer keys rejected.

`http_proxy::tests` covers:

- prekey fetch returns a verifiable signed bundle (`ML-DSA-65`, `bundle_hex`, pin); client derives offer from bundle;
- required `prekey_id` handshake, confirm, pack/verify v0.4 frame through `/v2/ntp04-verify-unpack`;
- auth-protected rotate/revoke, stale prekey IDs return `409` and do not create sessions, missing `prekey_id` returns `400`, rotation/revocation preserves signing pin, established sessions survive revocation, and expiry auto-rotates on prekey fetch.
- downgrade policy: `NEURALESE_PQ_REQUIRED`/`pq_required: true` rejects `/v2/ntp04-handshake` with `426 NTP-PQ-Required` and creates no session; client `require_pq: true` is rejected on a v0.4 handshake even when the server policy is optional; malformed JSON is still gated; `/v2/ntp-capabilities` advertises versions/modes/policy and requires bearer auth; health reports `pq_required`; PQ handshake remains available under required policy and reports negotiated fields.
- persistence: state file created `0o600`, identical signed bundle/pin survives restart, rotation persists and a restarted server accepts the rotated prekey with the pinned fingerprint, corrupted/truncated state fails closed, and expired persisted state auto-rotates + rewrites on load.

Run with:

```bash
cargo test -p neuralese-sdk-core pq_hybrid
cargo test -p neuralese-sdk-core http_proxy::tests::test_pq
```
