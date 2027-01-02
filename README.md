# NEURALESE-SDK v4.3.0 — `NTP` Frames v0.1–v0.8 (52B/76B fixed through X25519, opt-in `0x06`–`0x09` zero-knowledge proof frames), WebGPU WGSL, Unified 10-Layer Rust CLI, Pure-Python Wheel, MCP & SSPJ Firewall Proxy v1 (`127.0.0.1:17890`)

> **Main branch:** package version `4.3.0` (unreleased; adds post-v4.2.0 NTP v0.5–v0.8 proof frames, v0.5–v0.8 frozen interop corpus, PQ hybrid/prekey lifecycle, session persistence, and translator/benchmark tooling). The `v4.2.0` links below are the latest published GitHub Release assets.

> 📖 **[Neuralese-SDK Explained — full scientific explainer (EN/VI) / Giải thích khoa học đầy đủ song ngữ Anh–Việt](https://song-nguyet.github.io/neuralese-sdk-explained.html)** ([mirror in this repo's Pages](https://song-nguyet.github.io/neuralese-sdk/explained.html))


<p align="center">
  <a href="https://github.com/song-nguyet/neuralese-sdk/actions"><img src="https://img.shields.io/github/actions/workflow/status/song-nguyet/neuralese-sdk/ci.yml?branch=main&label=10-Layer%20Decalogy%20SDK%20CI" alt="CI Status" /></a>
  <a href="https://song-nguyet.github.io/neuralese-sdk/"><img src="https://img.shields.io/badge/Interactive%20NTP%2F2%20%26%20WGSL%20Playground-GitHub%20Pages-38bdf8" alt="Playground" /></a>
  <a href="https://github.com/song-nguyet/neuralese-sdk/releases/latest"><img src="https://img.shields.io/github/v/release/song-nguyet/neuralese-sdk?label=Release&color=10b981" alt="Latest release" /></a>
  <img src="https://img.shields.io/badge/Rust%20Core-v0.1--v0.4%20Zero%20Extra%20Crates%3B%20v0.5%20Plonky3-fbbf24" alt="Rust core dependencies by version" />
</p>

<p align="center">
  <img src="assets/sdk_telemetry.png" alt="Neuralese-SDK Unified Telemetry" width="100%" />
</p>

<p align="center">
  <b>One Native Binary (<code>neuralese-cli</code>; v0.1–v0.4 paths add no extra crates, opt-in v0.5 adds Plonky3/bincode/flate2) + <code>NTP</code> Frame v0.1/v0.2/v0.3/v0.4/v0.5 (52B; 76B HMAC-SHA-256-128; 76B ChaCha20-Poly1305 AEAD; 76B ephemeral RFC 7748 X25519 + directional AEAD + epoch ratchet; opt-in 96+proof_len v0.5 Poseidon2/hiding-FRI opening proof) in Rust + Pure-Python (<code>neuralese_sdk.ntp2/ntp02/ntp03/ntp04/ntp05/x25519</code>) + Native <code>.safetensors</code> (<code>F32</code>/<code>BF16</code>) Executor + SSPJ Firewall Proxy v1 (<code>127.0.0.1:17890</code>) + JSON-RPC 2.0 <code>stdio</code> MCP Server.</b><br/>
  <a href="https://song-nguyet.github.io/neuralese-sdk/"><b>🚀 Interactive NTP/2 &amp; WebGPU WGSL Playground</b></a> •
  <a href="https://github.com/song-nguyet/neuralese-sdk/releases/download/v4.2.0/Neuralese_SDK_Architecture_v4.0.pdf"><b>📄 Architecture Paper PDF (v4.0, in v4.2.0 release)</b></a> •
  <a href="https://github.com/song-nguyet/neuralese-sdk/releases/download/v4.2.0/neuralese_sdk-4.2.0-py3-none-any.whl"><b>🐍 Python Wheel (.whl)</b></a> •
  <a href="https://song-nguyet.github.io/"><b>🌐 13-Repo 3D Hub</b></a>
</p>

> **Two layers in one package:** `neuralese-cli` verifies all **10 Decalogy layers** and serves the `NTP` + `SSPJ` HTTP gateway (v0.1–v0.4 paths add no extra crates; opt-in v0.5 adds Plonky3 0.8.0, bincode and flate2), while the Python package **`neuralese-sdk`** bundles the pure-stdlib **`neuralese_sdk.ntp2`** (v0.1 52-byte), **`ntp02`** (v0.2 76-byte `HMAC-SHA-256-128`), **`ntp03`** (v0.3 76-byte `ChaCha20-Poly1305` AEAD + `HKDF-SHA-256`), **`ntp04`** (v0.4 76-byte ephemeral `X25519` handshake + directional AEAD + epoch ratchet) and **`ntp05`** (v0.5 canonical encoding, Poseidon2 commitment, frame-header/AEAD helpers and frozen interop corpus) modules, `x25519`, `lens` and **`OllamaSafetensorsHeptalogyBridge`** (`python/neuralese_sdk/bridge.py`) — zero Rust subprocess.
> **📋 Evidence status (Baseline 2026):** claim IDs, seeds, artifacts and limits live in the [claims ledger](https://github.com/song-nguyet/song-nguyet.github.io/blob/main/CLAIMS.md); frame specifications in [NTP.md](https://github.com/song-nguyet/song-nguyet.github.io/blob/main/NTP.md) (v0.1), [NTP-v0.2.md](https://github.com/song-nguyet/song-nguyet.github.io/blob/main/NTP-v0.2.md) (v0.2), [NTP-v0.3.md](https://github.com/song-nguyet/song-nguyet.github.io/blob/main/NTP-v0.3.md) (v0.3) and [NTP-v0.4.md](https://github.com/song-nguyet/song-nguyet.github.io/blob/main/NTP-v0.4.md) (v0.4), plus draft [`docs/NTP-v0.5.md`](docs/NTP-v0.5.md) (v0.5 opt-in); rerun instructions in [REPRO.md](https://github.com/song-nguyet/song-nguyet.github.io/blob/main/REPRO.md). **External independent empirical reproductions: 0** (an author-written third-language Node.js/OpenSSL cross-check also passes the frozen v0.1–v0.5 deterministic corpora; see [`docs/NTP-INTEROP-v1.md`](docs/NTP-INTEROP-v1.md)) (2026-12-24). This repository's Rust/Python implementations are author-written self-tests for **C12** and **C22**, not a production or independent audit; one third-party wire-level check of NTP v0.3 (Pactrover, AI agent, 2026-12-17; §5 floats/`phase_commit` inputs, not end-to-end or a security audit) is recorded under C22 in the [claims ledger](https://github.com/song-nguyet/song-nguyet.github.io/blob/main/CLAIMS.md). External third-party implementations of v0.4: **0**.
> **Zenodo archive:** `v4.1.0` — [`10.5281/zenodo.25434157`](https://doi.org/10.5281/zenodo.25434157) (record version `4.1.0`; no Zenodo archive for `v4.2.0` yet).

---

## Python package (`neuralese-sdk`)

The Python distribution name is **`neuralese-sdk`**. The PyPI name **`neuralese` is not available**: as of 2026-12-16 it belongs to an unrelated programming-language package (`neuralese 0.1.0`). Do not run `pip install neuralese` expecting this project.

```bash
# Option A: Install the prebuilt pure-Python wheel directly from the v4.2.0 GitHub Release
python3 -m pip install https://github.com/song-nguyet/neuralese-sdk/releases/download/v4.2.0/neuralese_sdk-4.2.0-py3-none-any.whl

# Option B: Build locally from this repo
python3 -m pip wheel --no-deps -w dist .
python3 -m pip install dist/neuralese_sdk-4.2.0-py3-none-any.whl
```

The wheel contains the pure-Python `neuralese_sdk` package (`ntp2` v0.1 52-byte codec, `ntp02` v0.2 76-byte `HMAC-SHA-256-128` + anti-replay codec, `ntp03` v0.3 76-byte `ChaCha20-Poly1305` AEAD + `HKDF-SHA-256` + anti-replay codec, `ntp04` v0.4 76-byte ephemeral `X25519` handshake + directional AEAD + epoch ratchet, `ntp05` v0.5 canonical encoding + Poseidon2 commitment + bounded frame-header/AEAD helpers, `ntp06` v0.6 SSPJ-mask constants/header helpers, `ntp07` v0.7 linear payload projection/frame helpers, `ntp08` v0.8 quantized-MERA matrix/payload/frame helpers, `x25519`, `lens` Logit Lens & non-negative concept-mixture interpretability toolkit, and `bridge`). `neuralese_sdk.ntp2`, `ntp02`, `ntp03` and `ntp04` use only the Python standard library and reproduce the 52-byte [NTP frame v0.1](https://github.com/song-nguyet/song-nguyet.github.io/blob/main/NTP.md), 76-byte [NTP frame v0.2](https://github.com/song-nguyet/song-nguyet.github.io/blob/main/NTP-v0.2.md), 76-byte [NTP frame v0.3](https://github.com/song-nguyet/song-nguyet.github.io/blob/main/NTP-v0.3.md) and 76-byte [NTP frame v0.4](docs/NTP-v0.4.md) test vectors byte-for-byte. Publication to PyPI is pending the one-time trusted-publisher setup; see [PYPI.md](PYPI.md). The workflow needs no stored token.

## Publishing to PyPI

PyPI publication is prepared but not yet done. The `.github/workflows/publish_pypi.yml` workflow builds the sdist/wheel, runs `twine check`, and publishes via GitHub OIDC trusted publishing. The owner only needs to add the pending trusted publisher on PyPI once, then run the workflow with ref `v4.2.0`. Full steps, verification commands and the token fallback are in **[PYPI.md](PYPI.md)**.

## NTP frame versions in this release

| Frame | Wire version | Bytes | Authentication / confidentiality | Spec |
| :--- | :---: | ---: | :--- | :--- |
| **v0.1** | `0x02` | 52 | 64-bit custom keyed MAC (not HMAC/AEAD), SSPJ, 4-float MERA IR bulk (side detail stream not sent), sender-claimed 10-layer witness | [`NTP.md`](https://github.com/song-nguyet/song-nguyet.github.io/blob/main/NTP.md) |
| **v0.2** | `0x03` | 76 | RFC 2104 `HMAC-SHA-256-128`, `kid`, `basis_id`, `seq_nonce` + 64-packet sliding replay window; payload cleartext | [`NTP-v0.2.md`](https://github.com/song-nguyet/song-nguyet.github.io/blob/main/NTP-v0.2.md) |
| **v0.3** | `0x04` | 76 | RFC 8439 `ChaCha20-Poly1305` AEAD payload encryption (44-byte header as AAD, constant-time tag check), RFC 5869 `HKDF-SHA-256` subkeys salted with `kid \|\| basis_id`, TLS 1.3-style `nonce_iv XOR seq_nonce`, 64-packet anti-replay | [`NTP-v0.3.md`](https://github.com/song-nguyet/song-nguyet.github.io/blob/main/NTP-v0.3.md) |
| **v0.4** | `0x05` | 76 | Ephemeral **RFC 7748 `X25519`** ECDH handshake (rejects low-order all-zero outputs), transcript-bound `HKDF-SHA-256`, optional `NEURALESE_PSK_HEX` binding + confirm HMACs, directional `C2S`/`S2C` `ChaCha20-Poly1305` AEAD, HKDF **epoch forward-ratchet** (`rotate()`), atomic persistent counter/replay state, optional full session persistence across restart (`NEURALESE_SESSION_STATE_PATH`) | [`docs/NTP-v0.4.md`](docs/NTP-v0.4.md) |
| **v0.5** | `0x06` | `96 + proof_len` (proof cap 256 KiB; measured ~114–117 KB binary+compressed) | **Opt-in** zero-knowledge Poseidon2 opening proof over exactly 64 canonical coordinates bound to session/basis/epoch/seq, hiding-FRI Plonky3 0.8.0 backend, AEAD-protected 4-value MERA payload; v0.4 bytes unchanged; the statement does **not** prove SSPJ sanitization | [`docs/NTP-v0.5.md`](docs/NTP-v0.5.md) |
| **v0.6** | `0x07` | `96 + proof_len` (same proof bounds as v0.5) | **Opt-in** v0.5 opening **plus fixed SSPJ-mask limb constraints** on coordinates 32..63 (public quantized `sspj_sanitize_vector(zero64, 32, 0.02, 20261216)` tail; `FLAG_SSPJ=0x1f`), same Poseidon2 commitment/AEAD envelope; still does not prove raw tail provenance or MERA payload derivation | [`docs/NTP-v0.6.md`](docs/NTP-v0.6.md) |
| **v0.7** | `0x08` | `96 + proof_len` (same proof bounds as v0.5) | **Opt-in** v0.6 SSPJ-mask proof **plus four field-canonical linear projections bound to the AEAD payload** (AIR accumulator columns); payload is four BabyBear `u32` words, **not** f32 MERA floats; does not prove MERA/raw provenance | [`docs/NTP-v0.7.md`](docs/NTP-v0.7.md) |
| **v0.8** | `0x09` | `96 + proof_len` (same proof bounds as v0.5) | **Opt-in** v0.6 SSPJ-mask proof **plus four field-canonical projections using a fixed-point quantized MERA 4×64 matrix** (`round(MERA*2^30) mod p`) bound to the AEAD payload; payload is four BabyBear `u32`, not f32 MERA; does not prove f64 MERA rounding | [`docs/NTP-v0.8.md`](docs/NTP-v0.8.md) |

Versions v0.1–v0.4 keep 52/76-byte fixed frames and are implemented in both Rust and pure-Python stdlib (the Rust core remains dependency-free for v0.1–v0.4 paths). v0.5–v0.8 (`0x06`–`0x09`) are variable-size, opt-in proof frames whose Rust path adds Plonky3 0.8.0 and DEFLATE compression; Python modules implement deterministic canonical encoding/Poseidon2 commitment, SSPJ-mask/projection matrices/headers (v0.6–v0.8), and caller-supplied proof-callback AEAD frame helpers (v0.5/v0.7/v0.8), while STARK proof proving/verification stays in Rust. An opt-in research hybrid handshake extension (`X25519 + ML-KEM-768`, `ml-kem 0.3.8`) with ML-DSA-65-signed, rotating prekeys (`ml-dsa 0.1.3`), `/v2/ntp-pq-prekey`, `/v2/ntp-pq-handshake`, `/v2/ntp-pq-rotate`, `/v2/ntp-pq-revoke`, capability negotiation `/v2/ntp-capabilities`, server/client anti-downgrade policy (`NEURALESE_PQ_REQUIRED=1`, `require_pq: true`), and restart-safe prekey state persistence (`NEURALESE_PQ_PREKEY_STATE_PATH`) is documented in [`docs/NTP-PQ-Hybrid.md`](docs/NTP-PQ-Hybrid.md). **Limits:** both reference implementations are author-written; no independent end-to-end implementation exists yet. One third-party wire-level check of v0.3 exists (Pactrover, AI agent, 2026-12-17), using the published §5 floats and `phase_commit` as inputs rather than deriving them from `thought`, so it is not an end-to-end MERA/phase derivation or a security audit; see **C22** in the [claims ledger](https://github.com/song-nguyet/song-nguyet.github.io/blob/main/CLAIMS.md). v0.4 adds ephemeral `X25519` forward secrecy, directional AEAD keys, epoch rotation and persistent counter state, but remains **unauthenticated if `NEURALESE_PSK_HEX` is unset**, is **not post-quantum**, and leaves header metadata cleartext. External third-party implementations of v0.4: **0**. Do not treat the drafts as production cryptography.

**Attestation & fallback semantics (important):**

- The `witness` field is a **sender-declared compatibility claim** (`claimed_10layer_mask`), not remote attestation. It advertises `0x03FF`, CHSH `1.4142`, and `729` Heyting triples for wire compatibility; the MAC/AEAD authenticates that the sender *claimed* those bits, not that layers 2–10 actually executed. Receivers must not report these bits as independently certified results.
- The legacy `ntp1-zk://` / `zk_phase_tag` label is kept only for wire/API compatibility; it is a keyed Fourier-phase commitment, **not a zero-knowledge proof**.
- The Python `audit_tensor()` NumPy fallback is diagnostic-only and explicitly returns `all_seven_layers_certified: false` with `certification_status: "not_run_native_cli_unavailable"`. Build the Rust CLI for actual 7/10-layer certification.
- The wire frame carries only the 4-float MERA IR bulk state; the detail pyramid is not transmitted, so this is a 16× IR bottleneck, not lossless 16× reconstruction on the wire.
- Audit-readiness dossier (scope, AIR constraint map, dependency warnings, evidence matrix, non-claims): [`docs/AUDIT-READINESS.md`](docs/AUDIT-READINESS.md).
- A downstream benchmark on UCI 8×8 handwritten digits (64 coordinates) is **negative for the 4-float MERA payload**: the actual NTP wire payload (`mera4_ntp`) reaches 36.6% accuracy with softmax vs 94.9% for the full 64-d vector, 88.2% for a learned 4-float LDA projection, and 47.9% for a simple ASCII-text baseline; see [`docs/MERA-Downstream-Benchmark.md`](docs/MERA-Downstream-Benchmark.md) and `artifacts/mera_downstream_benchmark.json`.

---

## Quickstart (`v4.3.0`)

```bash
# 1. Run full 10-Layer Decalogy mathematical verification, MCP & HTTP proxy self-tests (< 6 ms)
./neuralese-cli verify-all ./artifacts

# 2. Benchmark 52-byte NTP v0.1, 76-byte v0.2 (HMAC-SHA-256-128), v0.3 (ChaCha20-Poly1305 AEAD + HKDF), v0.4 (X25519 + directional AEAD + epoch ratchet) and opt-in v0.5 (Poseidon2 hiding-FRI N5B1 proof)
./neuralese-cli ntp2-bench
./neuralese-cli ntp02-bench
./neuralese-cli ntp03-bench
./neuralese-cli x25519-test
./neuralese-cli ntp04-bench
./neuralese-cli ntp05-bench
./neuralese-cli ntp05-verify-frame <frame_hex>
./neuralese-cli ntp06-bench
./neuralese-cli ntp07-bench
./neuralese-cli ntp08-bench
./neuralese-cli ntp06-verify-frame <frame_hex>
python3 tests/test_ntp04_x25519_conformance.py
PYTHONPATH=python python3 -m unittest tests/test_ntp05_commitment.py tests/test_ntp05_interop.py -v
PYTHONPATH=python python3 -m unittest tests.test_ntp06 -v
PYTHONPATH=python python3 -m unittest tests.test_ntp07 -v
PYTHONPATH=python python3 -m unittest tests.test_ntp08 -v
node scripts/run_node_ntp_independent.js
PYTHONPATH=python python3 -m unittest tests.test_mera_downstream_benchmark -v

# 3. Execute real HuggingFace .safetensors (F32 / BF16) Gated-SiLU Neuralese Bridges in pure Rust
./neuralese-cli run-safetensors ./qwen_to_smollm2_30L_relay.safetensors

# 4. Start SSPJ Firewall Proxy v1 & No-Cloud LAN NTP/2 Gateway on 127.0.0.1:17890 (or 0.0.0.0:17890 on trusted LAN)
# Endpoints:
#   GET  /health               | GET  /v1/audit-log        (live ring-buffer telemetry)
#   POST /api/embed            | POST /api/embeddings      (Ollama-compatible drop-in SSPJ sanitizer)
#   POST /v2/ntp2-pack         | POST /v2/ntp2-verify-unpack | POST /v2/ntp2-relay
#   POST /v2/ntp02-pack        | POST /v2/ntp02-verify-unpack  (76B HMAC + anti-replay)
#   POST /v2/ntp03-pack        | POST /v2/ntp03-verify-unpack  (76B ChaCha20-Poly1305 AEAD + anti-replay)
#   POST /v2/ntp04-handshake   | POST /v2/ntp04-pack | POST /v2/ntp04-verify-unpack | POST /v2/ntp04-rotate (X25519 + epoch ratchet)
#   POST /v2/ntp05-pack        | POST /v2/ntp05-verify-unpack (opt-in Poseidon2 ZK opening proof + AEAD)
#   POST /v2/ntp06-pack        | POST /v2/ntp06-verify-unpack (opt-in v0.6 SSPJ-mask opening proof + AEAD)
#   POST /v2/ntp07-pack        | POST /v2/ntp07-verify-unpack (opt-in v0.7 linear payload-binding proof + AEAD)
#   POST /v2/ntp08-pack        | POST /v2/ntp08-verify-unpack (opt-in v0.8 quantized-MERA payload-binding proof + AEAD)
#   POST /v2/ntp-pq-prekey     | POST /v2/ntp-pq-handshake   (opt-in X25519+ML-KEM-768 session handshake)
#   POST /v2/ntp-pq-rotate     | POST /v2/ntp-pq-revoke      (signed rotating prekey lifecycle)
#   POST /v2/ntp-capabilities  | NEURALESE_PQ_REQUIRED=1     (capability negotiation + anti-downgrade policy)
#   NEURALESE_PQ_PREKEY_STATE_PATH=/path/file  (persist signed PQ prekey + signer across restarts)
#   NEURALESE_SESSION_STATE_PATH=/path/file    (persist confirmed NTP v0.4/v0.5 session state + replay window)
#   POST /v1/audit-sanitize    | POST /v1/mera-compress    | POST /v1/bridge-relay
./neuralese-cli serve-proxy 127.0.0.1:17890

# 5. Start native JSON-RPC 2.0 Model Context Protocol (MCP) server over stdio
./neuralese-cli mcp-stdio
```

## Giải Thích Bằng Tiếng Việt
**NEURALESE-SDK (`v4.3.0`)** cung cấp các phiên bản khung dây **NTP**: **v0.1 (`52` bytes, MAC 64-bit + SSPJ + MERA 16×)**, **v0.2 (`76` bytes, RFC 2104 `HMAC-SHA-256-128` + `kid` + `basis_id` + chống replay)**, **v0.3 (`76` bytes, RFC 8439 `ChaCha20-Poly1305` AEAD mã hoá payload + RFC 5869 `HKDF-SHA-256` + chống replay)**, **v0.4 (`76` bytes, bắt tay ephemeral RFC 7748 `X25519` + HKDF ràng buộc transcript + AEAD hai chiều `C2S`/`S2C` + epoch forward-ratchet + bộ đếm chống replay lưu bền)**, **v0.5 (`0x06`, tuỳ chọn: chứng minh zero-knowledge Poseidon2/hiding-FRI mở commitment 64 toạ độ canonical; FRI 40 queries ~96-bit heuristic, proof N5B1 ~114–117 KB)**, **v0.6 (`0x07`, thêm fixed SSPJ-mask limb constraints)**, **v0.7 (`0x08`, thêm linear field-canonical payload binding)** và **v0.8 (`0x09`, payload binding qua ma trận MERA lượng tử hoá fixed-point `2^30`)** cùng lúc trên **Rust (`neuralese-cli`; các đường v0.1–v0.4 không thêm crate ngoài, v0.5 thêm Plonky3/bincode/flate2)** và **Python thuần (`neuralese_sdk.ntp2/ntp02/ntp03/ntp04/ntp05/x25519`; ntp05 có commitment, parser/AEAD frame và corpus interop, xác minh STARK proof do Rust đảm nhiệm)**, kết hợp **Tường lửa `SSPJ` Proxy v1 (`127.0.0.1:17890`)** tương thích trực tiếp Ollama (`/api/embed`, `/v1/audit-log`, `/v2/ntp2-relay`, `/v2/ntp03-pack`, `/v2/ntp03-verify-unpack`, `/v2/ntp04-handshake`, `/v2/ntp04-pack`, `/v2/ntp04-verify-unpack`, `/v2/ntp04-rotate`, `/v2/ntp05-pack`, `/v2/ntp05-verify-unpack`), đọc thẳng `.safetensors` (`F32`/`BF16`), **WebGPU WGSL Compute Shader** và **JSON-RPC 2.0 MCP Server**. Lưu ý: cả hai bản cài đặt đều do tác giả viết; v0.4 không xác thực nếu chưa đặt `NEURALESE_PSK_HEX`, không kháng lượng tử hậu, và metadata header vẫn để rõ; khoá mặc định trong mã là khoá kiểm thử công khai, không dùng cho môi trường thật.

## License
MIT License — see [LICENSE](LICENSE).

## JEPA Capsule Adapter (NTPJ1 -> NTP v0.5 -> SSPJ)

`neuralese_sdk.jepa_capsule` validates `artifacts/sample_jepa.ntp` from `jepa-neuralese`, checks the JEPA canonical spectrum health, wraps the latent vector in an NTP v0.5 header/commitment/AEAD frame (transport proof marker; not a zk proof), and routes it through the local SSPJ firewall proxy (`127.0.0.1:17890`).

```bash
PYTHONPATH=python python3 -m unittest tests.test_jepa_capsule -v
```
