# NEURALESE-SDK v4.0 — `NTP/2` 52-Byte Wire Protocol, WebGPU WGSL, Unified 10-Layer Rust CLI, Pure-Python `ntp2` Wheel, MCP & SSPJ Firewall Proxy v1 (`127.0.0.1:17890`)

<p align="center">
  <a href="https://github.com/song-nguyet/neuralese-sdk/actions"><img src="https://img.shields.io/github/actions/workflow/status/song-nguyet/neuralese-sdk/ci.yml?branch=main&label=10-Layer%20Decalogy%20SDK%20CI" alt="CI Status" /></a>
  <a href="https://song-nguyet.github.io/neuralese-sdk/"><img src="https://img.shields.io/badge/Interactive%20NTP%2F2%20%26%20WGSL%20Playground-GitHub%20Pages-38bdf8" alt="Playground" /></a>
  <a href="https://github.com/song-nguyet/neuralese-sdk/releases/latest"><img src="https://img.shields.io/github/v/release/song-nguyet/neuralese-sdk?label=Release&color=10b981" alt="Latest release" /></a>
  <img src="https://img.shields.io/badge/Rust%20Core-Zero%20External%20Crates-fbbf24" alt="Zero External Crates" />
</p>

<p align="center">
  <img src="assets/sdk_telemetry.png" alt="Neuralese-SDK Unified Telemetry" width="100%" />
</p>

<p align="center">
  <b>One Zero-Dependency Native Binary (<code>neuralese-cli</code>) + 52-Byte <code>NTP/2</code> Wire Frame (Rust + Pure-Python <code>neuralese_sdk.ntp2</code>) + Native <code>.safetensors</code> (<code>F32</code>/<code>BF16</code>) Executor + SSPJ Firewall Proxy v1 (<code>127.0.0.1:17890</code>) + JSON-RPC 2.0 <code>stdio</code> MCP Server.</b><br/>
  <a href="https://song-nguyet.github.io/neuralese-sdk/"><b>🚀 Interactive NTP/2 &amp; WebGPU WGSL Playground</b></a> •
  <a href="https://github.com/song-nguyet/neuralese-sdk/releases/download/v4.0.0/Neuralese_SDK_Architecture_v4.0.pdf"><b>📄 Architecture Paper PDF (v4.0)</b></a> •
  <a href="https://github.com/song-nguyet/neuralese-sdk/releases/download/v4.0.0/neuralese_sdk-4.0.0-py3-none-any.whl"><b>🐍 Python Wheel (.whl)</b></a> •
  <a href="https://song-nguyet.github.io/"><b>🌐 13-Repo 3D Hub</b></a>
</p>

> **Two layers in one package:** the zero-dependency `neuralese-cli` verifies all **10 Decalogy layers** and serves the `NTP/2` + `SSPJ` HTTP gateway, while the Python package **`neuralese-sdk`** bundles both the pure-stdlib **`neuralese_sdk.ntp2`** NTP frame v0.1 codec (`Ntp2ProxyClient`, `ntp2_pack_holographic_frame`, `ntp2_verify_and_unpack` — zero Rust subprocess) and **`OllamaSafetensorsHeptalogyBridge`** (`python/neuralese_sdk/bridge.py`).
> **📋 Evidence status (Baseline 2026):** claim IDs, seeds, artifacts and limits live in the [claims ledger](https://github.com/song-nguyet/song-nguyet.github.io/blob/main/CLAIMS.md); frame specification in [NTP.md](https://github.com/song-nguyet/song-nguyet.github.io/blob/main/NTP.md); rerun instructions in [REPRO.md](https://github.com/song-nguyet/song-nguyet.github.io/blob/main/REPRO.md). **External independent reproductions: 0** (2026-12-16). This repository is a self-test on synthetic telemetry for **C12**, not a production or independent audit.

---

## Python package (`neuralese-sdk`)

The Python distribution name is **`neuralese-sdk`**. The PyPI name **`neuralese` is not available**: as of 2026-12-16 it belongs to an unrelated programming-language package (`neuralese 0.1.0`). Do not run `pip install neuralese` expecting this project.

```bash
# Option A: Install the prebuilt pure-Python wheel directly from the v4.0.0 GitHub Release
python3 -m pip install https://github.com/song-nguyet/neuralese-sdk/releases/download/v4.0.0/neuralese_sdk-4.0.0-py3-none-any.whl

# Option B: Build locally from this repo
python3 -m pip wheel --no-deps -w dist .
python3 -m pip install dist/neuralese_sdk-4.0.0-py3-none-any.whl
```

The wheel contains the pure-Python `neuralese_sdk` package (`ntp2` v0.1 52-byte codec, `ntp02` v0.2 76-byte `HMAC-SHA-256-128` + anti-replay codec, `lens` Logit Lens & non-negative concept-mixture interpretability toolkit, and `bridge`). `neuralese_sdk.ntp2` and `neuralese_sdk.ntp02` use only the Python standard library and reproduce both the 52-byte [NTP frame v0.1](https://github.com/song-nguyet/song-nguyet.github.io/blob/main/NTP.md) and 76-byte [NTP frame v0.2](https://github.com/song-nguyet/song-nguyet.github.io/blob/main/NTP-v0.2.md) test vectors byte-for-byte. Publication to PyPI is pending a maintainer token.

---

## Quickstart (`v4.0.0`)

```bash
# 1. Run full 10-Layer Decalogy mathematical verification, MCP & HTTP proxy self-tests (< 6 ms)
./neuralese-cli verify-all ./artifacts

# 2. Benchmark 52-byte NTP v0.1 and 76-byte NTP v0.2 (HMAC-SHA-256-128 + anti-replay) wire framing
./neuralese-cli ntp2-bench
./neuralese-cli ntp02-bench

# 3. Execute real HuggingFace .safetensors (F32 / BF16) Gated-SiLU Neuralese Bridges in pure zero-dep Rust
./neuralese-cli run-safetensors ./qwen_to_smollm2_30L_relay.safetensors

# 4. Start SSPJ Firewall Proxy v1 & No-Cloud LAN NTP/2 Gateway on 127.0.0.1:17890 (or 0.0.0.0:17890 on trusted LAN)
# Endpoints:
#   GET  /health               | GET  /v1/audit-log        (live ring-buffer telemetry)
#   POST /api/embed            | POST /api/embeddings      (Ollama-compatible drop-in SSPJ sanitizer)
#   POST /v2/ntp2-pack         | POST /v2/ntp2-verify-unpack | POST /v2/ntp2-relay
#   POST /v1/audit-sanitize    | POST /v1/mera-compress    | POST /v1/bridge-relay
./neuralese-cli serve-proxy 127.0.0.1:17890

# 5. Start native JSON-RPC 2.0 Model Context Protocol (MCP) server over stdio
./neuralese-cli mcp-stdio
```

## Giải Thích Bằng Tiếng Việt
**NEURALESE-SDK (`v4.0.0`)** cung cấp **Giao thức Dây Nhị phân `NTP/2` (`52` bytes, kiểm chứng khứ hồi `~4.8 µs`, so sánh MAC hằng thời gian, chặn `NaN`/`±Inf` & bác bỏ 100% giả mạo 1-bit)** cùng lúc trên **Rust 0-dependency (`neuralese-cli`)** và **Python thuần (`neuralese_sdk.ntp2`)**, kết hợp **Tường lửa `SSPJ` Proxy v1 (`127.0.0.1:17890`)** tương thích trực tiếp Ollama (`/api/embed`, `/v1/audit-log`, `/v2/ntp2-relay`), đọc thẳng `.safetensors` (`F32`/`BF16`), **WebGPU WGSL Compute Shader** và **JSON-RPC 2.0 MCP Server**.

## License
MIT License — see [LICENSE](LICENSE).
