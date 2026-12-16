# NEURALESE-SDK v3.0 — Unified 10-Layer Decalogy Rust CLI, Native `.safetensors` Executor, MCP Server & HTTP Firewall Proxy (`127.0.0.1:17890`)

<p align="center">
  <a href="https://github.com/song-nguyet/neuralese-sdk/actions"><img src="https://img.shields.io/github/actions/workflow/status/song-nguyet/neuralese-sdk/ci.yml?branch=main&label=10-Layer%20Decalogy%20SDK%20CI" alt="CI Status" /></a>
  <a href="https://song-nguyet.github.io/neuralese-sdk/"><img src="https://img.shields.io/badge/Interactive%20MCP%20Playground-GitHub%20Pages-38bdf8" alt="Playground" /></a>
  <a href="https://github.com/song-nguyet/neuralese-sdk/releases/latest"><img src="https://img.shields.io/github/v/release/song-nguyet/neuralese-sdk?label=Release&color=10b981" alt="Latest release" /></a>
  <img src="https://img.shields.io/badge/Rust%20Core-Zero%20External%20Crates-fbbf24" alt="Zero External Crates" />
</p>

<p align="center">
  <img src="assets/sdk_telemetry.png" alt="Neuralese-SDK Unified Telemetry" width="100%" />
</p>

<p align="center">
  <b>One Zero-Dependency Native Binary (<code>neuralese-cli</code>) + Native <code>.safetensors</code> (<code>F32</code>/<code>BF16</code>) Neuralese Executor + Local HTTP/1.1 Firewall Proxy (<code>127.0.0.1:17890</code>) + JSON-RPC 2.0 <code>stdio</code> MCP Server.</b><br/>
  <a href="https://song-nguyet.github.io/neuralese-sdk/"><b>🚀 Interactive SDK &amp; MCP Playground</b></a> •
  <a href="https://github.com/song-nguyet/neuralese-sdk/releases/download/v3.0.0/Neuralese_SDK_Architecture_v3.0.pdf"><b>📄 Architecture Paper PDF (v3.0)</b></a> •
  <a href="https://song-nguyet.github.io/"><b>🌐 12-Repo Decalogy 3D Hub</b></a>
</p>

> **Two layers in one package:** the zero-dependency `neuralese-cli` verifies all **10 Decalogy layers**, while the bundled Python **`OllamaSafetensorsHeptalogyBridge`** (`python/neuralese_sdk/bridge.py`) exposes the **7-layer Heptalogy** continuous-latent audit over Ollama embeddings and `.safetensors` packets.
> **📋 Evidence status (Baseline 2026):** claim IDs, seeds, artifacts and limits live in the [claims ledger](https://github.com/song-nguyet/song-nguyet.github.io/blob/main/CLAIMS.md); rerun instructions in [REPRO.md](https://github.com/song-nguyet/song-nguyet.github.io/blob/main/REPRO.md). **External independent reproductions: 0** (2026-12-16). This repository is a self-test on synthetic telemetry for **C12**, not a production or independent audit.

---

## Quickstart (`v3.0.0`)

```bash
# 1. Run full 10-Layer Decalogy mathematical verification, MCP & HTTP proxy self-tests (< 6 ms)
./neuralese-cli verify-all ./artifacts

# 2. Execute real HuggingFace .safetensors (F32 / BF16) Gated-SiLU Neuralese Bridges in pure zero-dep Rust!
./neuralese-cli run-safetensors ./qwen_to_smollm2_30L_relay.safetensors

# 3. Start Zero-Dependency Local HTTP/1.1 Firewall Proxy on 127.0.0.1:17890
# Endpoints: GET /health, POST /v1/audit-sanitize, POST /v1/mera-compress (16x), POST /v1/bridge-relay
./neuralese-cli serve-proxy 127.0.0.1:17890

# 4. Start native JSON-RPC 2.0 Model Context Protocol (MCP) server over stdio
./neuralese-cli mcp-stdio
```

## Giải Thích Bằng Tiếng Việt
**NEURALESE-SDK (`v3.0.0`)** hợp nhất toàn bộ **10 tầng toán–lý Thập Toàn Đỉnh Cao (Decalogy)** (`Stego-SSPJ`, `HoloNeuralese Weiszfeld`, `AXIOM-SHARK BBP`, `Sheaf H¹`, `JKO Wasserstein-2`, `Koopman 10k-MFG`, `Quantum-Fisher Lindblad`, `Yang-Mills SO(3) & RG`, `AdS₃/CFT₂ Isometric MERA 16×`, `Category-Topos Grothendieck & Kan Horn`) vào **1 binary Rust 0-dependency duy nhất (`neuralese-cli`)**, hỗ trợ đọc & chạy thẳng trọng số **`.safetensors` (`F32`/`BF16`)**, **Tường lửa HTTP/1.1 Proxy (`127.0.0.1:17890`)** và **JSON-RPC 2.0 MCP Server**.

## License
MIT License — see [LICENSE](LICENSE).
