# NEURALESE-SDK v2.0 — Unified Rust CLI, Native MCP Server & Local HTTP Firewall Proxy (`127.0.0.1:17890`)

<p align="center">
  <a href="https://github.com/song-nguyet/neuralese-sdk/actions"><img src="https://img.shields.io/github/actions/workflow/status/song-nguyet/neuralese-sdk/ci.yml?branch=main&label=Unified%20SDK%20%2B%20HTTP%20Proxy%20CI" alt="CI Status" /></a>
  <a href="https://song-nguyet.github.io/neuralese-sdk/"><img src="https://img.shields.io/badge/Interactive%20MCP%20Playground-GitHub%20Pages-38bdf8" alt="Playground" /></a>
  <a href="https://github.com/song-nguyet/neuralese-sdk/releases/tag/v2.0.0"><img src="https://img.shields.io/badge/Release-v2.0.0%20(CLI%20%2B%20HTTP%20Proxy%20%2B%20Wheel%20%2B%20PDF)-10b981" alt="v2.0.0" /></a>
  <img src="https://img.shields.io/badge/Rust%20Core-Zero%20External%20Crates-fbbf24" alt="Zero External Crates" />
</p>

<p align="center">
  <img src="assets/sdk_telemetry.png" alt="Neuralese-SDK 7-Layer Unified Telemetry" width="100%" />
</p>

<p align="center">
  <b>One Zero-Dependency Native Binary (<code>neuralese-cli</code>) + Local HTTP/1.1 Firewall Proxy (<code>127.0.0.1:17890</code>) + Built-In JSON-RPC 2.0 <code>stdio</code> MCP Server + Python Package (<code>neuralese-sdk</code>).</b><br/>
  <a href="https://song-nguyet.github.io/neuralese-sdk/"><b>🚀 Interactive SDK &amp; MCP Playground</b></a> •
  <a href="https://github.com/song-nguyet/neuralese-sdk/releases/download/v2.0.0/Neuralese_SDK_Architecture_v2.0.pdf"><b>📄 Architecture Paper PDF (v2.0)</b></a> •
  <a href="https://song-nguyet.github.io/"><b>🌐 3D Nonagon Observatory</b></a>
</p>

---

## Quickstart

### 1. Native CLI, Local HTTP/1.1 Firewall Proxy & Built-In MCP Server (`neuralese-cli`)
```bash
# Run full unified verification, MCP self-test & HTTP firewall check (< 3 ms)
./neuralese-cli verify-all ./artifacts

# Start Zero-Dependency Local HTTP/1.1 Firewall Proxy on 127.0.0.1:17890
# Intercepts & SSPJ-sanitizes /v1/audit-sanitize or forwards cleanly to local Ollama (127.0.0.1:11434)!
./neuralese-cli serve-proxy 127.0.0.1:17890

# Start native JSON-RPC 2.0 Model Context Protocol (MCP) server over stdio
./neuralese-cli mcp-stdio
```

### 2. Python Ollama & HuggingFace Safetensors Bridge (`neuralese_sdk`)
```python
from neuralese_sdk import OllamaSafetensorsHeptalogyBridge

bridge = OllamaSafetensorsHeptalogyBridge()
# Audit real BF16/F32 HuggingFace Safetensors or live local Ollama /api/embed vectors!
embs = bridge.slice_safetensors("model.safetensors", "model.embed_tokens.weight", max_rows=64)
report = bridge.audit_tensor(embs, principal_rank=320)
print(report["heptalogy_7layer_audit"]["all_seven_layers_certified"])  # True
```

## Giải Thích Bằng Tiếng Việt
**NEURALESE-SDK (`v1.0.0`)** hợp nhất toàn bộ **7 tầng toán học Thất Tuyệt Neuralese** (`Stego-SSPJ`, `HoloNeuralese Weiszfeld`, `AXIOM-SHARK BBP`, `Sheaf H¹`, `JKO Wasserstein-2`, `Koopman 10k-MFG`, `Quantum-Fisher Lindblad`) vào một **công cụ CLI Rust 0-dependency duy nhất (`neuralese-cli`)**, tích hợp sẵn **Native JSON-RPC 2.0 MCP Server (`mcp-stdio`)** cho các AI coding agents và thư viện Python **`neuralese_sdk`** kết nối trực tiếp tới **Ollama (`/api/embed`)** cùng trọng số **HuggingFace `.safetensors`**.

## License
MIT License — see [LICENSE](LICENSE).
