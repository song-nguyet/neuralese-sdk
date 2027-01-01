# NTP PQ hybrid handshake extension — X25519 + ML-KEM-768

> Status: opt-in research extension (`crates/neuralese-sdk-core/src/pq_hybrid.rs`) · Not a new wire version by itself
> Rust backend: `ml-kem 0.3.8` (RustCrypto, Apache-2.0 OR MIT) — its upstream README explicitly warns it has never been independently audited.

## What it provides

`pq_hybrid` performs a hybrid handshake combining the existing ephemeral X25519 exchange with ML-KEM-768 (FIPS 203):

- `PqHybridServerPrekey`: server ML-KEM-768 prekey (64-byte decapsulation seed + 1184-byte encoded encapsulation key); `generate()` uses OS randomness; `from_seed()` is deterministic for tests.
- `client_hybrid_offer(prekey, client_x25519_priv, c_nonce) -> (offer, client_state)`:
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

Both sides derive a normal `Ntp04Session`, so resulting sessions can use v0.4 (`0x05`) and v0.5 (`0x06`) frame APIs unchanged. The hybrid session keys use distinct domain labels (`NTPv0.5-PQ-Hybrid-Handshake-v1`, `NTPv0.5-PQ-SessionID`, `NTPv0.5-PQ-Confirm-*`, `NTPv0.5-PQ-Epoch-0`) and mix `X25519_DH || ML-KEM_SS || PSK` via HKDF, with the hybrid transcript binding basis, both X25519 public keys, both nonces, auth mode, encoded ML-KEM public key, and ciphertext.

## Security properties and limits

- **Hybrid confidentiality:** session keys require both the X25519 DH secret and the ML-KEM shared secret (plus PSK); breaking one primitive alone does not recover them. ML-KEM-768 uses a server prekey (long-lived encapsulation/decapsulation key); server X25519 is ephemeral per handshake.
- **Authentication:** non-empty PSK is required by the helper; empty PSK is rejected, avoiding the v0.4 unauthenticated-ephemeral mode for this extension.
- **Bounded codecs:** offer/reply decoders require exact fixed lengths; malformed lengths fail closed.
- **Graph binding / tampering:** tests verify that tampering the ML-KEM ciphertext, server confirmation, or using a wrong PSK causes client verification failure.
- **HTTP extension surface (not a frame version change):** the proxy exposes `POST /v2/ntp-pq-prekey` (returns `mlkem_ek_hex` + default basis descriptor) and `POST /v2/ntp-pq-handshake` (accepts `c_pub_hex`, `c_nonce_hex`, `mlkem_ct_hex`, returns `s_pub_hex`, `s_nonce_hex`, `s_confirm_hex`). The established session is pending until the normal `POST /v2/ntp04-confirm` with the client's `c_confirm_hex`, then behaves as a normal `Ntp04Session` for v0.4/v0.5 frames. v0.4 (`0x05`) and v0.5 (`0x06`) frame bytes are unchanged; no silent downgrade occurs because the caller explicitly chooses the PQ handshake route.
- **Not audited:** `ml-kem 0.3.8` is pure Rust but its upstream docs warn it has never been independently audited; this extension is research code, not production post-quantum cryptography.
- **Not post-quantum identity/prekey management:** the server ML-KEM prekey must be authenticated separately (e.g., pinned or signed); this module only defines the hybrid key schedule and message codecs.

## Test coverage

`pq_hybrid::tests` covers:

- deterministic prekey reconstruction from seed;
- offer/reply fixed-length codec round-trip;
- full client/server handshake transcript and confirmation equality;
- derived sessions successfully exchanging v0.4 frames;
- tampered ML-KEM ciphertext, tampered `s_confirm`, wrong PSK, empty PSK, and malformed lengths rejected;
- HTTP proxy E2E: prekey fetch, offer/reply handshake, `c_confirm`, then a v0.4 frame packed by the hybrid-derived client session verifies through `/v2/ntp04-verify-unpack`;
- low-order/all-zero X25519 peer public keys rejected.

Run with:

```bash
cargo test -p neuralese-sdk-core pq_hybrid
```
