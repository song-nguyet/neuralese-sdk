# NTP Frame v0.4 — 76-byte forward-secret latent packet (`X25519` + directional `ChaCha20-Poly1305` + epoch ratchet)

> **Status:** draft `v0.4` (`neuralese-sdk` `v4.2.0`, 2026-12-23) · **Wire magic:** `NTP2` · **Wire version:** `0x05` · **Frame size:** `76` bytes
> **Follows:** `NTP.md` (v0.1, `0x02`, 52 B), `NTP-v0.2.md` (v0.2, `0x03`, 76 B), `NTP-v0.3.md` (v0.3, `0x04`, 76 B)
> **Implementations:** Zero-dep Rust (`crates/neuralese-sdk-core/src/x25519.rs`, `ntp_v04.rs`) + pure-Python stdlib (`python/neuralese_sdk/x25519.py`, `ntp04.py`)
> **Conformance test:** `tests/test_ntp04_x25519_conformance.py`

## 1. What changed from v0.3 (`0x04`) to v0.4 (`0x05`)

| `NTP-v0.3.md` §6 limit | v0.3 (`0x04`, 76 B) | v0.4 (`0x05`, 76 B) |
| :--- | :--- | :--- |
| **#1 Key exchange / forward secrecy** | Pre-shared IKM only | Ephemeral **RFC 7748 `X25519`** ECDH handshake (rejects all-zero low-order outputs), transcript-bound **HKDF-SHA-256**, optional **PSK binding** (`NEURALESE_PSK_HEX`) + key-confirmation HMACs |
| **#2 Caller-supplied nonce / reuse risk** | Caller supplies `seq_nonce` | Session owns monotonic **48-bit sequence counter** packed with **16-bit epoch** (`(epoch << 48) \| seq`) + **atomic disk persistence** (`save_counter_state`/`load_counter_state`) |
| **Direction separation** | Single key pair | Separate `C2S` and `S2C` AEAD keys, IVs, and phase-commit keys — prevents reflection attacks |
| **Key rotation** | Manual `kid` change | One-way HKDF **epoch ratchet** (`rotate()`); zeroizes previous epoch secret/keys and rejects old-epoch frames |
| **#5 Key management** | Hardcoded test IKM | `load_psk_from_env()` reads `NEURALESE_PSK_HEX`; proxy refuses non-loopback binds |

## 2. Handshake transcript

```text
ClientHello:  c_pub (32B), c_nonce (32B), basis_id (8B LE)
ServerHello:  s_pub (32B), s_nonce (32B), basis_id (8B LE), s_confirm (32B)
ClientFinish: c_confirm (32B)

auth_mode       = 0x01 if psk non-empty else 0x00
transcript_hash = SHA-256("NTPv0.4-X25519-Handshake-v1" || basis_id_le64 || c_pub || s_pub || c_nonce || s_nonce || auth_mode)
dh_shared       = X25519(priv, peer_pub)   [reject 0x00*32]
master          = HKDF-Extract(salt=transcript_hash, ikm=dh_shared || psk)
session_id      = u16_le(HKDF-Expand(master, "NTPv0.4-SessionID", 2))
c_confirm       = HMAC-SHA-256(HKDF-Expand(master, "NTPv0.4-Confirm-C2S", 32), transcript_hash)
s_confirm       = HMAC-SHA-256(HKDF-Expand(master, "NTPv0.4-Confirm-S2C", 32), transcript_hash)
epoch_secret(0) = HKDF-Expand(master, "NTPv0.4-Epoch-0", 32)
epoch_secret(e) = HKDF-Expand(epoch_secret(e-1), "NTPv0.4-Epoch-Rotate" || u32_le(e), 32)
```

For each epoch `e` and direction `dir ∈ {"C2S", "S2C"}`:
- `aead_key = HKDF-Expand(epoch_secret(e), "NTPv0.4-AEAD-Key-" + dir, 32)`
- `nonce_iv = HKDF-Expand(epoch_secret(e), "NTPv0.4-AEAD-IV12-" + dir, 12)`
- `commit_key = HKDF-Expand(epoch_secret(e), "NTPv0.4-Commit-" + dir, 32)`

## 3. 76-byte wire layout (little-endian)

Identical offsets to v0.3 except:
- `[4] = 0x05`
- `[6..8] = session_id (u16 LE)`
- `[12..20] = (epoch_u16 << 48) | seq_48 (u64 LE)`

AEAD nonce = `nonce_iv XOR (0x00000000 || le64(epoch_seq))`. Poly1305 tag is verified in constant time **before** decryption or replay-window mutation.

## 4. Reference test vector (`epoch = 0, seq = 1, C2S`)

- **Client private scalar (RFC 7748 §6.1 Alice):** `77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a`
- **Server private scalar (RFC 7748 §6.1 Bob):** `5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb`
- **`c_nonce` / `s_nonce`:** `0x11 * 32` / `0x22 * 32`
- **PSK:** `NTPv0.4-Bench-PSK` · **Basis:** `neuralese-mera16x-givens0.42-haar4-sspj32-v1`
- **Thought:** `thought[i] = cos(0.23 * i)` for `i = 0..63`
- **`session_id`:** `50850` (`0xc6a2`) · **Rust pre-keyed roundtrip:** `7.53 µs`

```text
4e545032051fa2c6400004000100000000000000b60c95c8695b27460fc779dd4b4c73c0ff033e37d9020000ab36203f9f1cec6c3f3287d56a5fc3989710b8b6339263278ffabeef6a58a32c
```

## 5. Loopback HTTP proxy endpoints (`neuralese-cli serve-proxy 127.0.0.1:17890`)

- `POST /v2/ntp04-handshake` (`{c_pub_hex, c_nonce_hex}`) → returns `s_pub_hex`, `s_nonce_hex`, `s_confirm_hex`, `session_id`, `auth_mode`, `transcript_hash_hex`, `basis_id`.
- `POST /v2/ntp04-pack` (`{thought:[64 floats]}`) → seals `S2C` 76-byte frame.
- `POST /v2/ntp04-verify-unpack` (`{frame_hex}`) → verifies & decrypts `C2S` 76-byte frame.
- `POST /v2/ntp04-rotate` (`{}`) → advances epoch & zeroizes prior epoch keys.

Counter-state files are MAC-authenticated with HMAC-SHA-256 under a key derived from the active epoch secret (`NTPv0.4-CounterState-MAC-v1`); missing or tampered `mac_hex` fails closed. This detects tampering/corruption but cannot prevent rollback to an older valid state file without an external monotonic anchor.

### Optional full session persistence (`NEURALESE_SESSION_STATE_PATH`)

When `NEURALESE_SESSION_STATE_PATH` is set on the proxy, confirmed `Ntp04Session` instances (X25519-only or PQ-hybrid-derived) are persisted per session key so they survive proxy restart without a new handshake:

- **File per session:** `<base>.ntp04sess-<session_key>.bin`, written atomically with `0o600` permissions (`fsync` + rename).
- **Format:** fixed **140 bytes**: magic `N04S`, version `1`, role (`0` client / `1` server), `auth_mode`, `session_id` (u16), `epoch` (u16), `basis_id` (u64), `send_seq` (u64), `recv_highest` (u64), `recv_bitmap` (u64), `recv_init` (u8), `SHA-256(session_key)` (32 B), `epoch_secret` (32 B), and an HMAC-SHA-256 tag keyed by `HKDF(epoch_secret, "NTPv0.4-SessionState-MAC-v1")` (32 B). Directional keys are re-derived from the role and `epoch_secret` on load.
- **Restore semantics:** on startup, valid files are loaded as confirmed sessions with their counters/replay window intact, so replaying an old frame after restart is still rejected and new frames continue in both directions. `session_key` is bound through the label hash (renaming/moving a file fails closed). Only confirmed sessions are written; a handshake awaiting `c_confirm` is not restored as active.
- **Fail closed:** truncated, trailing-byte, wrong-label, wrong-magic/version, or tampered files reject the state load at startup. Existing `restore_ntp04_session` also writes the full state file when this path is configured.
- **At-rest warning:** the file contains `epoch_secret` (and therefore all current epoch keys) in plaintext. It relies on `0o600` OS permissions/disk protection; the HMAC detects corruption and accidental cross-label use, but is not protection against an attacker who can read and rewrite the file (the key is stored in the same file). Rollback to an older valid state file remains possible without an external monotonic anchor. Pending-session replay states (`NEURALESE_COUNTER_STATE_PATH`) and session-state files are separate; configure both if either property is needed.

## 6. Honest remaining limits

1. **Unauthenticated if `NEURALESE_PSK_HEX` is unset (`auth_mode = 0x00`).** Ephemeral X25519 alone gives passive forward secrecy, NOT protection against an active MITM.
2. **Not post-quantum.** v0.4 frames still use X25519 only. An opt-in research hybrid handshake helper (`X25519 + ML-KEM-768`) is documented in [`NTP-PQ-Hybrid.md`](./NTP-PQ-Hybrid.md); it is not part of the v0.4 wire format.
3. **Header metadata remains cleartext.** `session_id`, `epoch_seq`, `basis_id`, `phase_commit`, flags and `witness` are visible on the wire.
4. **Author-written zero-dependency cryptography; not audited.** Do not use for production security — prefer audited libraries (`x25519-dalek` + `chacha20poly1305`, or Python `cryptography`). External third-party implementations of v0.4: **0**.
5. **`witness` is a sender claim, not remote attestation.** The fixed compatibility bits claim 10 layers, CHSH `1.4142`, and 729 Heyting triples. AEAD authenticates the claim but does not prove the sender executed those layers. The API exposes this as `claimed_10layer_mask`; do not treat it as an independently verified certificate.
6. **`ntp1-zk://` is a legacy label, not zero knowledge.** The phase tag is a keyed commitment to Fourier phase/radius only; it reveals no validity proof and should not be described as a ZK proof.
7. **`phase_commit` is authenticated metadata, not a verified vector opening.** v0.4 encrypts the 64-D vector and authenticates the 64-bit `phase_commit` under the session AEAD, but the verifier cannot recompute it from the hidden vector. It therefore does not prove that the commitment matches the encrypted payload. Opt-in **NTP v0.5 (`wire version 0x06`)** adds a zero-knowledge opening proof over a canonical 64-coordinate vector commitment; see [`NTP-v0.5.md`](./NTP-v0.5.md). v0.4 frame bytes and behavior are unchanged.
