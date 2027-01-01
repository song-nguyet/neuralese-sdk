//! Zero-Dependency Native Rust Local HTTP/1.1 SSPJ Firewall Proxy v1 & `NTP/2` LAN Gateway (`127.0.0.1:17890`).
//!
//! Endpoints:
//!   - `GET /health` -> Unauthenticated minimal readiness status JSON (includes `halted`)
//!   - `GET /v1/audit-log` -> Live bounded redacted ring-buffer telemetry (`?format=jsonl|json&since=<seq>`, `X-Audit-Cursor`, bearer auth required)
//!   - `POST /v1/control/halt` -> Irreversible fail-closed kill-switch (`503 proxy_halted`, bearer auth required, no rearm endpoint)
//!   - `POST /api/embed` & `POST /api/embeddings` -> Ollama-compatible drop-in SSPJ Firewall Proxy
//!   - `POST /v1/audit-sanitize` -> Sanitizes float arrays via SSPJ + RMT/Lindblad
//!   - `POST /v1/mera-compress` -> Exact 16x Isometric Givens+Haar AdS3/CFT2 MERA bulk compression
//!   - `POST /v1/bridge-relay` -> Zero-dep Rust Gated-SiLU cross-family relay + SSPJ
//!   - `POST /v2/ntp2-pack` -> Packs a 64-D thought into a 52-byte authenticated `NTP/2` wire frame (hex)
//!   - `POST /v2/ntp2-verify-unpack` -> Verifies `NTP/2` constant-time MAC, witness & finiteness
//!   - `POST /v2/ntp2-relay` -> No-Cloud LAN Relay: packs/verifies 52-byte `NTP/2` frame with wire-vs-text telemetry
//!   - `POST /v2/ntp02-pack` & `POST /v2/ntp02-verify-unpack` -> `NTP v0.2` (requires `NEURALESE_DEV_REF_KEYS=1`)
//!   - `POST /v2/ntp03-pack` & `POST /v2/ntp03-verify-unpack` -> `NTP v0.3` (requires `NEURALESE_DEV_REF_KEYS=1`)
//!   - `POST /v2/ntp04-handshake`, `/v2/ntp04-confirm`, `/v2/ntp04-pack`, `/v2/ntp04-verify-unpack`, `/v2/ntp04-rotate` -> Keyed `NTP v0.4` sessions with mandatory `c_confirm`
//!
//! Security defaults (fail-closed):
//!   - `SSPJ-02`: No wildcard CORS. Echoes only exact origins from `NEURALESE_ALLOWED_ORIGINS` (default: none).
//!   - `SSPJ-03`: Constant-time bearer auth via `NEURALESE_PROXY_TOKEN` on all routes except `GET /health`.
//!     Fails closed (`503`) if unset outside explicit `NEURALESE_DEV_MODE=1`.
//!   - `SSPJ-04`: Bounded keyed `HashMap<String, ManagedNtp04Session>` (max 64 sessions); refuses overwrite (`409`).
//!   - `SSPJ-05`: Public reference keys disabled unless `NEURALESE_DEV_REF_KEYS=1`.
//!   - `SSPJ-06`: Server enforces constant-time `c_confirm` verification via `POST /v2/ntp04-confirm` before activating `NTP v0.4` sessions (`403` on missing/wrong/unconfirmed).
//!   - `SSPJ-07`: Rejects `..`/`%2e%2e`/backslash paths and blocks unmatched routes (`404`; no wildcard Ollama forwarding).
//!   - `SSPJ-08`: Rejects `Transfer-Encoding`, bad/conflicting `Content-Length`, and bodies > 1 MiB (`413`).
//!   - `SSPJ-09`: Bounded stdlib worker pool (`MAX_PROXY_WORKERS = 16`, `503` on saturation) + short read/write timeouts and 3s request deadline.
//!   - `GAP-09`: Auth-protected `POST /v1/control/halt` (no rearm) + redacted `GET /v1/audit-log?format=jsonl` (`proto-agi-trace/1.0`, capped 500 entries, `?since=` cursor + `X-Audit-Cursor`).
//!   - `SSPJ-10`: Optional persistent `0o600` redacted JSONL audit log (`NEURALESE_AUDIT_LOG_PATH`) with monotonic cursor/corrupt-line safety + optional fail-closed `/api/embed` upstream policy (`NEURALESE_EMBED_FAIL_CLOSED` / `NEURALESE_EMBED_ALLOW_FALLBACK`).
//!   - `NTP-04`: Refuses unauthenticated `auth_mode=0x00` handshakes unless `NEURALESE_DEV_MODE=1`.
//!   - `NTP-05`: Persists replay/counter state atomically (`0o600` + `fsync` + `rename`) when `NEURALESE_COUNTER_STATE_PATH` is set.

use std::collections::{HashMap, VecDeque};
use std::fs;
use std::io::{BufRead, BufReader, ErrorKind, Read, Seek, SeekFrom, Write};
use std::net::{Shutdown, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex, OnceLock};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use crate::decalogy_ext::mera_isometric_compress_16x;
use crate::heptalogy_pipeline::sspj_sanitize_vector;
use crate::ntp2_protocol::{hex_decode, hex_encode, ntp2_pack_holographic_frame, ntp2_verify_and_unpack};
use crate::ntp_v02::{
    ntp02_pack_frame, ntp02_verify_and_unpack, sha256, Ntp02ReplayWindow, DEFAULT_BASIS_DESCRIPTOR,
    DEFAULT_NTP02_KEY32, DEFAULT_NTP02_KEY_ID,
};
use crate::ntp_v03::{ntp03_pack_frame, ntp03_verify_and_unpack, DEFAULT_NTP03_IKM32, DEFAULT_NTP03_KEY_ID};
use crate::ntp_v04::{atomic_write_private_file, is_dev_mode_env, Ntp04Session};
use crate::ntp_v05::{
    verify_v05_frame_proof, MAX_NTP05_PROOF_BYTES, NTP05_COORDS, NTP05_FRAME_HEADER_LEN,
    NTP05_TRAILER_LEN,
};
use crate::ntp_v06::{
    verify_v06_frame_proof, MAX_NTP06_PROOF_BYTES, NTP06_COORDS, NTP06_FRAME_HEADER_LEN,
    NTP06_TRAILER_LEN,
};
use crate::ntp_v07::{
    MAX_NTP07_PROOF_BYTES, NTP07_COORDS, NTP07_FRAME_HEADER_LEN, NTP07_TRAILER_LEN,
};
use crate::ntp_v08::{
    MAX_NTP08_PROOF_BYTES, NTP08_COORDS, NTP08_FRAME_HEADER_LEN, NTP08_TRAILER_LEN,
};
use crate::pq_hybrid::{
    PqHybridClientOffer, PqHybridPrekeyManager, PQ_CLIENT_OFFER_BYTES,
    PQ_PREKEY_BUNDLE_BYTES, PQ_PREKEY_DEFAULT_TTL_SECS, PQ_SERVER_REPLY_BYTES,
};
use crate::x25519::zeroize_bytes;

const DEFAULT_NTP2_KEY: u64 = 0x2026_1216_CAFE_BEEF;
pub const MAX_NTP04_SESSIONS: usize = 64;
pub const MAX_AUDIT_EVENTS: usize = 500;
const MAX_AUDIT_DETAIL_BYTES: usize = 200;
const MAX_HALT_REASON_BYTES: usize = 200;
const MAX_HTTP_HEADER_BYTES: usize = 16_384;
const MAX_HTTP_BODY_BYTES: usize = 1_048_576;
pub const MAX_PROXY_WORKERS: usize = 16;
const PROXY_READ_TIMEOUT: Duration = Duration::from_secs(2);
const PROXY_WRITE_TIMEOUT: Duration = Duration::from_secs(2);
const PROXY_REQUEST_DEADLINE: Duration = Duration::from_secs(3);
const TRACE_SCHEMA_VERSION: &str = "proto-agi-trace/1.0";
const MAX_AUDIT_LINE_BYTES: usize = 16_384;

/// Runtime security policy for the SSPJ Firewall Proxy.
#[derive(Debug, Clone)]
pub struct ProxyConfig {
    pub allowed_origins: Vec<String>,
    pub proxy_token: Option<String>,
    pub dev_mode: bool,
    pub dev_ref_keys: bool,
    pub psk_hex: Option<String>,
    pub allow_unauthenticated_ephemeral: bool,
    pub max_ntp04_sessions: usize,
    pub counter_state_path: Option<PathBuf>,
    pub audit_log_path: Option<PathBuf>,
    pub embed_fail_closed: bool,
    pub pq_required: bool,
    pub pq_prekey_state_path: Option<PathBuf>,
    pub session_state_path: Option<PathBuf>,
}

impl Default for ProxyConfig {
    fn default() -> Self {
        Self {
            allowed_origins: Vec::new(),
            proxy_token: None,
            dev_mode: false,
            dev_ref_keys: false,
            psk_hex: None,
            allow_unauthenticated_ephemeral: false,
            max_ntp04_sessions: MAX_NTP04_SESSIONS,
            counter_state_path: None,
            audit_log_path: None,
            embed_fail_closed: false,
            pq_required: false,
            pq_prekey_state_path: None,
            session_state_path: None,
        }
    }
}

fn validate_audit_log_path_str(raw: &str) -> Result<PathBuf, String> {
    if raw.contains('\0') {
        return Err("NEURALESE_AUDIT_LOG_PATH must not contain NUL bytes".to_string());
    }
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("NEURALESE_AUDIT_LOG_PATH must not be empty or whitespace-only".to_string());
    }
    if trimmed.ends_with('/') {
        return Err("NEURALESE_AUDIT_LOG_PATH must be a file path, not a directory".to_string());
    }
    let path = PathBuf::from(trimmed);
    if path.file_name().is_none() {
        return Err("NEURALESE_AUDIT_LOG_PATH must include a file name".to_string());
    }
    if path.is_dir() {
        return Err("NEURALESE_AUDIT_LOG_PATH points to an existing directory".to_string());
    }
    Ok(path)
}

fn validate_audit_log_path(path: &Path) -> Result<PathBuf, String> {
    let raw = path
        .to_str()
        .ok_or_else(|| "NEURALESE_AUDIT_LOG_PATH must be valid UTF-8".to_string())?;
    validate_audit_log_path_str(raw)
}

fn parse_audit_log_path_env() -> Result<Option<PathBuf>, String> {
    let Some(raw_os) = std::env::var_os("NEURALESE_AUDIT_LOG_PATH") else {
        return Ok(None);
    };
    let raw = raw_os
        .to_str()
        .ok_or_else(|| "NEURALESE_AUDIT_LOG_PATH must be valid UTF-8".to_string())?;
    validate_audit_log_path_str(raw).map(Some)
}

fn parse_env_flag(name: &str) -> bool {
    std::env::var(name)
        .map(|v| {
            let t = v.trim();
            t == "1" || t.eq_ignore_ascii_case("true")
        })
        .unwrap_or(false)
}

fn parse_embed_fail_closed(fail_closed: Option<&str>, allow_fallback: Option<&str>) -> bool {
    let strict_flag = fail_closed
        .map(|v| {
            let t = v.trim();
            t == "1" || t.eq_ignore_ascii_case("true")
        })
        .unwrap_or(false);
    let disallow_fallback = allow_fallback
        .map(|v| {
            let t = v.trim();
            t == "0" || t.eq_ignore_ascii_case("false")
        })
        .unwrap_or(false);
    strict_flag || disallow_fallback
}

impl ProxyConfig {
    /// Reads security policy from process environment, failing closed on invalid audit log path.
    pub fn try_from_env() -> Result<Self, String> {
        let dev_mode = is_dev_mode_env();
        let dev_ref_keys = matches!(std::env::var("NEURALESE_DEV_REF_KEYS").as_deref(), Ok("1"));
        let allowed_origins = std::env::var("NEURALESE_ALLOWED_ORIGINS")
            .ok()
            .map(|raw| {
                raw.split(',')
                    .map(str::trim)
                    .filter(|o| !o.is_empty() && *o != "*" && !o.eq_ignore_ascii_case("null"))
                    .filter(|o| !o.contains(['\r', '\n']))
                    .map(String::from)
                    .collect()
            })
            .unwrap_or_default();
        let proxy_token = std::env::var("NEURALESE_PROXY_TOKEN")
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());
        let psk_hex = std::env::var("NEURALESE_PSK_HEX")
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());
        let counter_state_path = std::env::var("NEURALESE_COUNTER_STATE_PATH")
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .map(PathBuf::from);
        let audit_log_path = parse_audit_log_path_env()?;
        let embed_fail_closed = parse_embed_fail_closed(
            std::env::var("NEURALESE_EMBED_FAIL_CLOSED").ok().as_deref(),
            std::env::var("NEURALESE_EMBED_ALLOW_FALLBACK").ok().as_deref(),
        );
        let pq_required = parse_env_flag("NEURALESE_PQ_REQUIRED");
        let pq_prekey_state_path = std::env::var("NEURALESE_PQ_PREKEY_STATE_PATH")
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .map(PathBuf::from);
        let session_state_path = std::env::var("NEURALESE_SESSION_STATE_PATH")
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .map(PathBuf::from);
        Ok(Self {
            allowed_origins,
            proxy_token,
            dev_mode,
            dev_ref_keys,
            psk_hex,
            allow_unauthenticated_ephemeral: dev_mode,
            max_ntp04_sessions: MAX_NTP04_SESSIONS,
            counter_state_path,
            audit_log_path,
            embed_fail_closed,
            pq_required,
            pq_prekey_state_path,
            session_state_path,
        })
    }

    /// Reads security policy from process environment, failing closed on unset values.
    pub fn from_env() -> Self {
        Self::try_from_env().unwrap_or_else(|_| {
            let dev_mode = is_dev_mode_env();
            let dev_ref_keys = matches!(std::env::var("NEURALESE_DEV_REF_KEYS").as_deref(), Ok("1"));
            let allowed_origins = std::env::var("NEURALESE_ALLOWED_ORIGINS")
                .ok()
                .map(|raw| {
                    raw.split(',')
                        .map(str::trim)
                        .filter(|o| !o.is_empty() && *o != "*" && !o.eq_ignore_ascii_case("null"))
                        .filter(|o| !o.contains(['\r', '\n']))
                        .map(String::from)
                        .collect()
                })
                .unwrap_or_default();
            let proxy_token = std::env::var("NEURALESE_PROXY_TOKEN")
                .ok()
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty());
            let psk_hex = std::env::var("NEURALESE_PSK_HEX")
                .ok()
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty());
            let counter_state_path = std::env::var("NEURALESE_COUNTER_STATE_PATH")
                .ok()
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .map(PathBuf::from);
            let embed_fail_closed = parse_embed_fail_closed(
                std::env::var("NEURALESE_EMBED_FAIL_CLOSED").ok().as_deref(),
                std::env::var("NEURALESE_EMBED_ALLOW_FALLBACK").ok().as_deref(),
            );
            let pq_required = parse_env_flag("NEURALESE_PQ_REQUIRED");
            let pq_prekey_state_path = std::env::var("NEURALESE_PQ_PREKEY_STATE_PATH")
                .ok()
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .map(PathBuf::from);
            let session_state_path = std::env::var("NEURALESE_SESSION_STATE_PATH")
                .ok()
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .map(PathBuf::from);
            Self {
                allowed_origins,
                proxy_token,
                dev_mode,
                dev_ref_keys,
                psk_hex,
                allow_unauthenticated_ephemeral: dev_mode,
                max_ntp04_sessions: MAX_NTP04_SESSIONS,
                counter_state_path,
                audit_log_path: None,
                embed_fail_closed,
                pq_required,
                pq_prekey_state_path,
                session_state_path,
            }
        })
    }
}

#[derive(Debug)]
struct ReplayState {
    v02_send_seq: u64,
    v02_window: Ntp02ReplayWindow,
    v03_send_seq: u64,
    v03_window: Ntp02ReplayWindow,
}

impl Default for ReplayState {
    fn default() -> Self {
        Self {
            v02_send_seq: 0,
            v02_window: Ntp02ReplayWindow::new(),
            v03_send_seq: 0,
            v03_window: Ntp02ReplayWindow::new(),
        }
    }
}

impl ReplayState {
    fn to_json(&self) -> String {
        format!(
            "{{\"v02_send_seq\":{},\"v02_recv_highest\":{},\"v02_recv_bitmap\":{},\"v02_recv_init\":{},\"v03_send_seq\":{},\"v03_recv_highest\":{},\"v03_recv_bitmap\":{},\"v03_recv_init\":{}}}\n",
            self.v02_send_seq,
            self.v02_window.highest_seq,
            self.v02_window.bitmap,
            self.v02_window.initialized,
            self.v03_send_seq,
            self.v03_window.highest_seq,
            self.v03_window.bitmap,
            self.v03_window.initialized,
        )
    }

    fn save(&self, path: &Path) -> Result<(), String> {
        atomic_write_private_file(path, self.to_json().as_bytes())
    }

    fn load(path: &Path) -> Result<Self, String> {
        let txt = fs::read_to_string(path).map_err(|e| e.to_string())?;
        let obj = parse_json_object(&txt)?;
        let req_u64 = |k: &str| -> Result<u64, String> {
            json_opt_u64(&obj, k)?.ok_or_else(|| format!("missing {k}"))
        };
        let req_bool = |k: &str| -> Result<bool, String> {
            match obj.get(k) {
                Some(JsonValue::Bool(b)) => Ok(*b),
                Some(_) => Err(format!("invalid bool for {k}")),
                None => Err(format!("missing {k}")),
            }
        };
        let mut v02_window = Ntp02ReplayWindow::new();
        v02_window.highest_seq = req_u64("v02_recv_highest")?;
        v02_window.bitmap = req_u64("v02_recv_bitmap")?;
        v02_window.initialized = req_bool("v02_recv_init")?;

        let mut v03_window = Ntp02ReplayWindow::new();
        v03_window.highest_seq = req_u64("v03_recv_highest")?;
        v03_window.bitmap = req_u64("v03_recv_bitmap")?;
        v03_window.initialized = req_bool("v03_recv_init")?;

        Ok(Self {
            v02_send_seq: req_u64("v02_send_seq")?,
            v02_window,
            v03_send_seq: req_u64("v03_send_seq")?,
            v03_window,
        })
    }
}

#[derive(Debug, Clone)]
struct AuditEvent {
    seq: u64,
    ts_unix_ms: u128,
    ts_iso: String,
    component: &'static str,
    tier: Option<&'static str>,
    latency_ms: f64,
    firewall_decision: &'static str,
    kill_switch_active: bool,
    route_reason: String,
    status: &'static str,
    http_status: u16,
    endpoint: String,
    verdict: String,
    wire_bytes: usize,
    detail: String,
}

#[derive(Debug, Clone)]
struct HaltInfo {
    halted_at: String,
    reason: String,
}

struct ManagedNtp04Session {
    session: Ntp04Session,
    confirmed: bool,
    expected_c_confirm: [u8; 32],
}

impl Drop for ManagedNtp04Session {
    fn drop(&mut self) {
        zeroize_bytes(&mut self.expected_c_confirm);
    }
}

#[derive(Debug, Default)]
struct FirewallAuditState {
    total_requests: u64,
    ntp2_packed: u64,
    ntp2_verified: u64,
    ntp2_rejected: u64,
    sspj_vectors_sanitized: u64,
    ollama_requests_intercepted: u64,
    wire_bytes_saved: u64,
    events: VecDeque<AuditEvent>,
    audit_corrupt_lines_skipped: u64,
    audit_chain_sha256: [u8; 32],
    audit_write_failed: bool,
    audit_needs_leading_newline: bool,
    audit_file: Option<fs::File>,
}

/// Isolated mutable runtime state for a proxy instance (sessions, replay windows, audit log, halt flag).
pub struct ProxyState {
    halted: AtomicBool,
    halt_info: Mutex<Option<HaltInfo>>,
    ntp04_sessions: Mutex<HashMap<String, ManagedNtp04Session>>,
    replay: Mutex<ReplayState>,
    audit: Mutex<FirewallAuditState>,
    counter_state_path: Option<PathBuf>,
    audit_log_path: Option<PathBuf>,
    pq_prekey: Mutex<PqHybridPrekeyManager>,
    pq_prekey_state_path: Option<PathBuf>,
    session_state_path: Option<PathBuf>,
}

impl Default for ProxyState {
    fn default() -> Self {
        Self::new(None)
    }
}

fn ensure_private_parent_dir(path: &Path) -> Result<PathBuf, String> {
    let parent = match path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    };
    if !parent.exists() {
        #[cfg(unix)]
        {
            use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
            let mut missing = Vec::new();
            let mut cur = Some(parent);
            while let Some(d) = cur {
                if d.as_os_str().is_empty() || d.exists() {
                    break;
                }
                missing.push(d.to_path_buf());
                cur = d.parent();
            }
            let mut builder = fs::DirBuilder::new();
            builder.recursive(true).mode(0o700);
            builder.create(parent).map_err(|e| e.to_string())?;
            for dir in missing {
                let _ = fs::set_permissions(&dir, fs::Permissions::from_mode(0o700));
            }
        }
        #[cfg(not(unix))]
        {
            fs::create_dir_all(parent).map_err(|e| e.to_string())?;
        }
    }
    if !parent.is_dir() {
        return Err("NEURALESE_AUDIT_LOG_PATH parent is not a directory".to_string());
    }
    Ok(parent.to_path_buf())
}

fn open_audit_log_append(path: &Path) -> Result<fs::File, String> {
    ensure_private_parent_dir(path)?;
    if path.is_dir() {
        return Err("NEURALESE_AUDIT_LOG_PATH points to a directory".to_string());
    }
    let mut opts = fs::OpenOptions::new();
    opts.create(true).append(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let file = opts.open(path).map_err(|e| e.to_string())?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = file.metadata().map_err(|e| e.to_string())?.permissions().mode() & 0o777;
        if mode != 0o600 {
            file.set_permissions(fs::Permissions::from_mode(0o600))
                .map_err(|e| e.to_string())?;
        }
    }
    Ok(file)
}

fn advance_audit_chain_sha256(prev: [u8; 32], line: &str) -> [u8; 32] {
    let mut buf = Vec::with_capacity(32 + 1 + line.len());
    buf.extend_from_slice(&prev);
    buf.push(b'\n');
    buf.extend_from_slice(line.as_bytes());
    sha256(&buf)
}

fn read_bounded_line<R: BufRead>(
    reader: &mut R,
    max_bytes: usize,
) -> Result<Option<Result<String, &'static str>>, String> {
    let mut buf = Vec::new();
    let mut oversized = false;
    loop {
        let avail = reader.fill_buf().map_err(|e| e.to_string())?;
        if avail.is_empty() {
            if buf.is_empty() && !oversized {
                return Ok(None);
            }
            break;
        }
        if let Some(pos) = avail.iter().position(|&b| b == b'\n') {
            if !oversized && buf.len() + pos <= max_bytes {
                buf.extend_from_slice(&avail[..pos]);
            } else {
                oversized = true;
            }
            reader.consume(pos + 1);
            break;
        }
        let n = avail.len();
        if !oversized && buf.len() + n <= max_bytes {
            buf.extend_from_slice(avail);
        } else {
            oversized = true;
        }
        reader.consume(n);
    }
    if oversized {
        return Ok(Some(Err("audit log line exceeds maximum length")));
    }
    if buf.last() == Some(&b'\r') {
        buf.pop();
    }
    match String::from_utf8(buf) {
        Ok(s) => Ok(Some(Ok(s))),
        Err(_) => Ok(Some(Err("audit log line is not valid UTF-8"))),
    }
}

fn parse_persisted_trace_event(line: &str, redact_cfg: &ProxyConfig) -> Result<AuditEvent, String> {
    if line.len() > MAX_AUDIT_LINE_BYTES {
        return Err("audit log line exceeds maximum length".to_string());
    }
    if line.contains('\0') {
        return Err("audit log line contains NUL byte".to_string());
    }
    let obj = parse_json_object(line)?;
    if obj.len() != 18 {
        return Err("unexpected key count in proto-agi-trace/1.0 object".to_string());
    }
    fn req_str<'a>(map: &'a HashMap<String, JsonValue>, key: &str) -> Result<&'a str, String> {
        match map.get(key) {
            Some(JsonValue::String(s)) => Ok(s.as_str()),
            _ => Err(format!("missing or invalid string field '{key}'")),
        }
    }
    let req_bool = |map: &HashMap<String, JsonValue>, key: &str| -> Result<bool, String> {
        match map.get(key) {
            Some(JsonValue::Bool(b)) => Ok(*b),
            _ => Err(format!("missing or invalid bool field '{key}'")),
        }
    };
    let req_u64 = |map: &HashMap<String, JsonValue>, key: &str| -> Result<u64, String> {
        match map.get(key) {
            Some(JsonValue::Number(raw)) => parse_strict_u64_lexeme(raw, key),
            _ => Err(format!("missing or invalid integer field '{key}'")),
        }
    };
    let req_u128 = |map: &HashMap<String, JsonValue>, key: &str| -> Result<u128, String> {
        match map.get(key) {
            Some(JsonValue::Number(raw))
                if !raw.is_empty() && raw.bytes().all(|b| b.is_ascii_digit()) =>
            {
                raw.parse::<u128>()
                    .map_err(|_| format!("integer overflow for field '{key}'"))
            }
            _ => Err(format!("missing or invalid integer field '{key}'")),
        }
    };
    let req_nonneg_f64 = |map: &HashMap<String, JsonValue>, key: &str| -> Result<f64, String> {
        match map.get(key) {
            Some(JsonValue::Number(raw)) => {
                let v = raw
                    .parse::<f64>()
                    .map_err(|_| format!("invalid number field '{key}'"))?;
                if !v.is_finite() || v < 0.0 {
                    return Err(format!("field '{key}' must be finite and non-negative"));
                }
                Ok(v)
            }
            _ => Err(format!("missing or invalid number field '{key}'")),
        }
    };

    if req_str(&obj, "schema_version")? != TRACE_SCHEMA_VERSION {
        return Err("unsupported schema_version".to_string());
    }
    if req_str(&obj, "approval_status")? != "not_required" {
        return Err("invalid approval_status".to_string());
    }
    if !matches!(obj.get("model_id"), Some(JsonValue::Null)) {
        return Err("invalid model_id".to_string());
    }
    if req_bool(&obj, "sensitive")? {
        return Err("persisted audit event must be redacted (sensitive=false)".to_string());
    }
    let _ = req_nonneg_f64(&obj, "budget_remaining_usd")?;
    let _ = req_nonneg_f64(&obj, "cost_usd")?;
    let _ = req_u64(&obj, "tokens_in")?;
    let _ = req_u64(&obj, "tokens_out")?;
    let latency_ms = (req_nonneg_f64(&obj, "latency_ms")? * 1000.0).round() / 1000.0;
    let component = match req_str(&obj, "component")? {
        "sspj_proxy" => "sspj_proxy",
        "kill_switch" => "kill_switch",
        _ => return Err("invalid component".to_string()),
    };
    let tier = match obj.get("tier") {
        Some(JsonValue::Null) => None,
        Some(JsonValue::String(s)) if s == "local" => Some("local"),
        _ => return Err("invalid tier".to_string()),
    };
    let firewall_decision = match req_str(&obj, "firewall_decision")? {
        "allow" => "allow",
        "sanitize" => "sanitize",
        "block" => "block",
        "not_applicable" => "not_applicable",
        _ => return Err("invalid firewall_decision".to_string()),
    };
    let status = match req_str(&obj, "status")? {
        "ok" => "ok",
        "blocked" => "blocked",
        "error" => "error",
        _ => return Err("invalid status".to_string()),
    };
    let kill_switch_active = req_bool(&obj, "kill_switch_active")?;
    let route_reason = redact_and_truncate(req_str(&obj, "route_reason")?, redact_cfg, 64);
    let trace_id = req_str(&obj, "trace_id")?;
    if !trace_id.starts_with("tr_")
        || trace_id.len() != 35
        || !trace_id.as_bytes()[3..].iter().all(u8::is_ascii_hexdigit)
    {
        return Err("invalid trace_id".to_string());
    }
    let ts_iso = req_str(&obj, "ts")?;
    if ts_iso.len() < 20 || !ts_iso.contains('T') || !(ts_iso.ends_with("+00:00") || ts_iso.ends_with('Z')) {
        return Err("invalid ts".to_string());
    }

    let Some(JsonValue::Object(meta)) = obj.get("metadata") else {
        return Err("missing or invalid metadata object".to_string());
    };
    if meta.len() != 7 {
        return Err("unexpected key count in metadata object".to_string());
    }
    let seq = req_u64(meta, "seq")?;
    if seq == 0 {
        return Err("metadata.seq must be >= 1".to_string());
    }
    let ts_unix_ms = req_u128(meta, "ts_unix_ms")?;
    let http_status_u64 = req_u64(meta, "http_status")?;
    let http_status = u16::try_from(http_status_u64)
        .ok()
        .filter(|&c| (100..=599).contains(&c))
        .ok_or_else(|| "invalid metadata.http_status".to_string())?;
    let wire_bytes = usize::try_from(req_u64(meta, "wire_bytes")?)
        .map_err(|_| "integer overflow for metadata.wire_bytes".to_string())?;
    let endpoint = redact_and_truncate(req_str(meta, "endpoint")?, redact_cfg, 128);
    let verdict = redact_and_truncate(req_str(meta, "verdict")?, redact_cfg, 64);
    let detail = redact_and_truncate(req_str(meta, "detail")?, redact_cfg, MAX_AUDIT_DETAIL_BYTES);

    Ok(AuditEvent {
        seq,
        ts_unix_ms,
        ts_iso: ts_iso.to_string(),
        component,
        tier,
        latency_ms,
        firewall_decision,
        kill_switch_active,
        route_reason,
        status,
        http_status,
        endpoint,
        verdict,
        wire_bytes,
        detail,
    })
}

fn load_audit_state_from_path(path: &Path, redact_cfg: &ProxyConfig) -> Result<FirewallAuditState, String> {
    let validated = validate_audit_log_path(path)?;
    ensure_private_parent_dir(&validated)?;
    let mut state = FirewallAuditState::default();
    if !validated.exists() {
        return Ok(state);
    }
    let mut file = fs::File::open(&validated).map_err(|e| e.to_string())?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if let Ok(meta) = file.metadata() {
            if (meta.permissions().mode() & 0o777) != 0o600 {
                let _ = file.set_permissions(fs::Permissions::from_mode(0o600));
            }
        }
    }
    let file_len = file.metadata().map_err(|e| e.to_string())?.len();
    if file_len > 0 {
        if file.seek(SeekFrom::End(-1)).is_ok() {
            let mut last = [0u8; 1];
            if file.read_exact(&mut last).is_ok() && last[0] != b'\n' {
                state.audit_needs_leading_newline = true;
            }
        }
        file.seek(SeekFrom::Start(0)).map_err(|e| e.to_string())?;
    }

    let mut reader = BufReader::new(file);
    let mut valid_count = 0u64;
    let mut max_seq = 0u64;
    let mut line_no = 0u64;
    while let Some(next_line) = read_bounded_line(&mut reader, MAX_AUDIT_LINE_BYTES)? {
        line_no += 1;
        let line = match next_line {
            Ok(s) => s,
            Err(err) => {
                state.audit_corrupt_lines_skipped += 1;
                eprintln!("[neuralese-sdk] warning: skipped corrupt audit log line {line_no}: {err}");
                continue;
            }
        };
        if line.is_empty() {
            continue;
        }
        match parse_persisted_trace_event(&line, redact_cfg) {
            Ok(ev) => {
                valid_count = valid_count.saturating_add(1);
                if ev.seq > max_seq {
                    max_seq = ev.seq;
                }
                state.audit_chain_sha256 = advance_audit_chain_sha256(state.audit_chain_sha256, &line);
                state.events.push_back(ev);
                while state.events.len() > MAX_AUDIT_EVENTS {
                    state.events.pop_front();
                }
            }
            Err(err) => {
                state.audit_corrupt_lines_skipped += 1;
                eprintln!("[neuralese-sdk] warning: skipped corrupt audit log line {line_no}: {err}");
            }
        }
    }
    state.total_requests = max_seq.max(valid_count);
    Ok(state)
}

fn persist_pq_prekey_state(path: Option<&Path>, mgr: &PqHybridPrekeyManager) -> Result<(), String> {
    if let Some(p) = path {
        let mut bytes = mgr.to_persisted_bytes()?;
        let res = atomic_write_private_file(p, &bytes);
        zeroize_bytes(&mut bytes);
        res
    } else {
        Ok(())
    }
}

fn load_or_new_pq_prekey_manager(
    path: Option<&Path>,
    now_unix: u64,
) -> Result<PqHybridPrekeyManager, String> {
    match path {
        Some(p) if p.exists() => {
            let bytes = fs::read(p).map_err(|e| format!("read PQ prekey state failed: {e}"))?;
            let mut mgr = PqHybridPrekeyManager::from_persisted_bytes(&bytes)
                .map_err(|e| format!("PQ prekey state invalid: {e}"))?;
            if mgr.ensure_fresh(now_unix)? {
                persist_pq_prekey_state(Some(p), &mgr)?;
            }
            Ok(mgr)
        }
        Some(p) => {
            let mgr = PqHybridPrekeyManager::new(PQ_PREKEY_DEFAULT_TTL_SECS, now_unix)?;
            persist_pq_prekey_state(Some(p), &mgr)?;
            Ok(mgr)
        }
        None => PqHybridPrekeyManager::new(PQ_PREKEY_DEFAULT_TTL_SECS, now_unix),
    }
}

impl ProxyState {
    pub fn new(counter_state_path: Option<PathBuf>) -> Self {
        Self {
            halted: AtomicBool::new(false),
            halt_info: Mutex::new(None),
            ntp04_sessions: Mutex::new(HashMap::new()),
            replay: Mutex::new(ReplayState::default()),
            audit: Mutex::new(FirewallAuditState::default()),
            counter_state_path,
            audit_log_path: None,
            pq_prekey: Mutex::new(
                PqHybridPrekeyManager::new(
                    PQ_PREKEY_DEFAULT_TTL_SECS,
                    (now_unix_ms() / 1000) as u64,
                )
                .expect("OS RNG unavailable for NTP PQ prekey generation"),
            ),
            pq_prekey_state_path: None,
            session_state_path: None,
        }
    }

    /// Loads persisted replay counters if `counter_state_path` exists; fails closed on corrupt state.
    pub fn load_or_new(counter_state_path: Option<PathBuf>) -> Result<Self, String> {
        Self::load_or_new_with_audit(counter_state_path, None)
    }

    /// Loads persisted replay counters and optional redacted JSONL audit log (`proto-agi-trace/1.0`).
    pub fn load_or_new_with_audit(
        counter_state_path: Option<PathBuf>,
        audit_log_path: Option<PathBuf>,
    ) -> Result<Self, String> {
        let default_cfg = ProxyConfig::default();
        Self::load_or_new_with_redact(counter_state_path, audit_log_path, &default_cfg)
    }

    fn load_or_new_with_redact(
        counter_state_path: Option<PathBuf>,
        audit_log_path: Option<PathBuf>,
        redact_cfg: &ProxyConfig,
    ) -> Result<Self, String> {
        let validated_audit_path = match audit_log_path {
            Some(p) => Some(validate_audit_log_path(&p)?),
            None => None,
        };
        let replay = match counter_state_path.as_deref() {
            Some(path) if path.exists() => ReplayState::load(path)?,
            _ => ReplayState::default(),
        };
        let audit = match validated_audit_path.as_deref() {
            Some(path) => load_audit_state_from_path(path, redact_cfg)?,
            None => FirewallAuditState::default(),
        };
        let now_secs = (now_unix_ms() / 1000) as u64;
        let pq_prekey = load_or_new_pq_prekey_manager(redact_cfg.pq_prekey_state_path.as_deref(), now_secs)
            .map_err(|e| format!("PQ prekey initialization failed: {e}"))?;
        let persisted_sessions = match redact_cfg.session_state_path.as_deref() {
            Some(base) => load_persisted_ntp04_sessions(base, redact_cfg.max_ntp04_sessions)?,
            None => HashMap::new(),
        };
        Ok(Self {
            halted: AtomicBool::new(false),
            halt_info: Mutex::new(None),
            ntp04_sessions: Mutex::new(persisted_sessions),
            replay: Mutex::new(replay),
            audit: Mutex::new(audit),
            counter_state_path,
            audit_log_path: validated_audit_path,
            pq_prekey: Mutex::new(pq_prekey),
            pq_prekey_state_path: redact_cfg.pq_prekey_state_path.clone(),
            session_state_path: redact_cfg.session_state_path.clone(),
        })
    }

    /// Returns `true` once `POST /v1/control/halt` has irreversibly halted this proxy instance.
    pub fn is_halted(&self) -> bool {
        self.halted.load(Ordering::Acquire)
    }

    /// Atomically sets the irreversible halt flag, preserving the first halt timestamp and reason.
    /// Returns `(HaltInfo, newly_halted)`.
    fn trigger_halt(&self, reason: String) -> (HaltInfo, bool) {
        let now_ms = now_unix_ms();
        let fallback_at = format_iso8601_utc(now_ms);
        match self.halt_info.lock() {
            Ok(mut guard) => {
                if let Some(existing) = guard.as_ref() {
                    self.halted.store(true, Ordering::SeqCst);
                    (existing.clone(), false)
                } else {
                    let info = HaltInfo {
                        halted_at: fallback_at,
                        reason,
                    };
                    *guard = Some(info.clone());
                    self.halted.store(true, Ordering::SeqCst);
                    (info, true)
                }
            }
            Err(_) => {
                // Fail closed even if the metadata mutex is poisoned.
                let newly = !self.halted.swap(true, Ordering::SeqCst);
                (
                    HaltInfo {
                        halted_at: fallback_at,
                        reason,
                    },
                    newly,
                )
            }
        }
    }

    /// Inserts an already-established `Ntp04Session` under `session_key`, restoring matching persisted counters if configured.
    pub fn restore_ntp04_session(
        &self,
        session_key: &str,
        mut sess: Ntp04Session,
        max_sessions: usize,
    ) -> Result<(), String> {
        let key = validate_session_key(session_key)?;
        let mut sessions = self.ntp04_sessions.lock().map_err(|_| "session lock poisoned".to_string())?;
        if sessions.contains_key(&key) {
            return Err("session_id already active; cannot overwrite existing session".to_string());
        }
        if sessions.len() >= max_sessions {
            return Err("max active NTP v0.4 sessions reached".to_string());
        }
        if let Some(base) = self.counter_state_path.as_deref() {
            let sp = ntp04_session_state_path(base, &key)?;
            if sp.exists() {
                sess.load_counter_state(&sp)?;
            } else {
                sess.save_counter_state(&sp)?;
            }
        }
        if let Some(base) = self.session_state_path.as_deref() {
            let sp = ntp04_full_session_state_path(base, &key)?;
            sess.save_session_state(&sp, &key)?;
        }
        sessions.insert(
            key,
            ManagedNtp04Session {
                session: sess,
                confirmed: true,
                expected_c_confirm: [0u8; 32],
            },
        );
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    fn record_audit(
        &self,
        config: &ProxyConfig,
        endpoint: &str,
        verdict: &str,
        wire_bytes: usize,
        saved_bytes: u64,
        http_status: u16,
        latency_ms: f64,
        detail: String,
        kind: &str,
    ) {
        let (path_only, _) = split_path_query(endpoint);
        let safe_endpoint = redact_and_truncate(path_only, config, 128);
        let safe_detail = redact_and_truncate(&detail, config, MAX_AUDIT_DETAIL_BYTES);
        let safe_verdict = redact_and_truncate(verdict, config, 64);
        let safe_reason = redact_and_truncate(&safe_verdict.to_ascii_lowercase(), config, 64);
        let safe_latency = if latency_ms.is_finite() && latency_ms >= 0.0 {
            (latency_ms * 1000.0).round() / 1000.0
        } else {
            0.0
        };
        let (component, tier, firewall_decision, status, kill_switch_active) = match kind {
            "pack" | "verify_ok" => ("sspj_proxy", Some("local"), "allow", "ok", self.is_halted()),
            "sspj" | "ollama" => ("sspj_proxy", Some("local"), "sanitize", "ok", self.is_halted()),
            "verify_err" => ("sspj_proxy", None, "block", "blocked", self.is_halted()),
            "upstream_err" => ("sspj_proxy", None, "block", "error", self.is_halted()),
            "halt" => ("kill_switch", None, "block", "ok", true),
            "halted_reject" => ("sspj_proxy", None, "block", "blocked", true),
            _ => ("sspj_proxy", Some("local"), "not_applicable", "ok", self.is_halted()),
        };

        if let Ok(mut st) = self.audit.lock() {
            st.total_requests = st.total_requests.saturating_add(1);
            st.wire_bytes_saved += saved_bytes;
            match kind {
                "pack" => st.ntp2_packed += 1,
                "verify_ok" => st.ntp2_verified += 1,
                "verify_err" | "halted_reject" => st.ntp2_rejected += 1,
                "sspj" => st.sspj_vectors_sanitized += 1,
                "ollama" => {
                    st.ollama_requests_intercepted += 1;
                    st.sspj_vectors_sanitized += 1;
                }
                _ => {}
            }
            let seq = st.total_requests;
            let ts_unix_ms = now_unix_ms();
            let event = AuditEvent {
                seq,
                ts_unix_ms,
                ts_iso: format_iso8601_utc(ts_unix_ms),
                component,
                tier,
                latency_ms: safe_latency,
                firewall_decision,
                kill_switch_active,
                route_reason: safe_reason,
                status,
                http_status,
                endpoint: safe_endpoint,
                verdict: safe_verdict,
                wire_bytes,
                detail: safe_detail,
            };
            let jsonl_line = format_trace_jsonl_line(&event);
            if let Some(path) = self.audit_log_path.as_deref() {
                let write_res = (|| -> Result<(), String> {
                    if st.audit_file.is_none() {
                        st.audit_file = Some(open_audit_log_append(path)?);
                    }
                    let mut payload = String::with_capacity(jsonl_line.len() + 2);
                    if st.audit_needs_leading_newline {
                        payload.push('\n');
                    }
                    payload.push_str(&jsonl_line);
                    payload.push('\n');
                    let file = st.audit_file.as_mut().unwrap();
                    file.write_all(payload.as_bytes())
                        .and_then(|()| file.flush())
                        .map_err(|e| e.to_string())
                })();
                match write_res {
                    Ok(()) => {
                        st.audit_needs_leading_newline = false;
                        st.audit_write_failed = false;
                        st.audit_chain_sha256 =
                            advance_audit_chain_sha256(st.audit_chain_sha256, &jsonl_line);
                    }
                    Err(err) => {
                        st.audit_file = None;
                        st.audit_write_failed = true;
                        eprintln!(
                            "[neuralese-sdk] warning: failed to append audit log event seq={seq}: {err}"
                        );
                    }
                }
            } else {
                st.audit_chain_sha256 =
                    advance_audit_chain_sha256(st.audit_chain_sha256, &jsonl_line);
            }
            st.events.push_back(event);
            while st.events.len() > MAX_AUDIT_EVENTS {
                st.events.pop_front();
            }
        }
    }
}

fn global_proxy_state() -> &'static ProxyState {
    static STATE: OnceLock<ProxyState> = OnceLock::new();
    STATE.get_or_init(|| match ProxyConfig::try_from_env() {
        Ok(cfg) => ProxyState::load_or_new_with_redact(
            cfg.counter_state_path.clone(),
            cfg.audit_log_path.clone(),
            &cfg,
        )
        .unwrap_or_else(|_| ProxyState::new(cfg.counter_state_path)),
        Err(_) => ProxyState::new(None),
    })
}

fn ntp04_session_state_path(base: &Path, session_key: &str) -> Result<PathBuf, String> {
    let key = validate_session_key(session_key)?;
    let parent = match base.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    };
    let file_name = base
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .ok_or_else(|| "invalid NEURALESE_COUNTER_STATE_PATH".to_string())?;
    Ok(parent.join(format!("{file_name}.ntp04-{key}.json")))
}

fn ntp04_full_session_state_path(base: &Path, session_key: &str) -> Result<PathBuf, String> {
    let key = validate_session_key(session_key)?;
    let parent = match base.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    };
    let file_name = base
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .ok_or_else(|| "invalid NEURALESE_SESSION_STATE_PATH".to_string())?;
    Ok(parent.join(format!("{file_name}.ntp04sess-{key}.bin")))
}

fn save_ntp04_counter_state(
    state: &ProxyState,
    session_key: &str,
    sess: &Ntp04Session,
) -> Result<(), String> {
    if let Some(base) = state.counter_state_path.as_deref() {
        let sp = ntp04_session_state_path(base, session_key)?;
        sess.save_counter_state(&sp)?;
    }
    Ok(())
}

fn save_ntp04_session_state(
    state: &ProxyState,
    session_key: &str,
    sess: &Ntp04Session,
) -> Result<(), String> {
    save_ntp04_counter_state(state, session_key, sess)?;
    if let Some(base) = state.session_state_path.as_deref() {
        let sp = ntp04_full_session_state_path(base, session_key)?;
        sess.save_session_state(&sp, session_key)?;
    }
    Ok(())
}

fn load_persisted_ntp04_sessions(
    base: &Path,
    max_sessions: usize,
) -> Result<HashMap<String, ManagedNtp04Session>, String> {
    let parent = match base.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    };
    let file_name = base
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .ok_or_else(|| "invalid NEURALESE_SESSION_STATE_PATH".to_string())?;
    let prefix = format!("{file_name}.ntp04sess-");
    let entries = match fs::read_dir(parent) {
        Ok(rd) => rd,
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(HashMap::new()),
        Err(e) => return Err(format!("read session state directory failed: {e}")),
    };
    let mut out = HashMap::new();
    for entry in entries {
        let entry = entry.map_err(|e| format!("read session state entry failed: {e}"))?;
        let fname = entry.file_name().to_string_lossy().into_owned();
        let Some(key) = fname.strip_prefix(&prefix).and_then(|s| s.strip_suffix(".bin")) else {
            continue;
        };
        let key = validate_session_key(key)?;
        if out.contains_key(&key) {
            return Err(format!("duplicate persisted session key {key}"));
        }
        if out.len() >= max_sessions {
            return Err("too many persisted NTP v0.4 sessions".to_string());
        }
        let sess = Ntp04Session::load_session_state(&entry.path(), &key)
            .map_err(|e| format!("persisted session {key} invalid: {e}"))?;
        out.insert(
            key,
            ManagedNtp04Session {
                session: sess,
                confirmed: true,
                expected_c_confirm: [0u8; 32],
            },
        );
    }
    Ok(out)
}

fn validate_session_key(raw: &str) -> Result<String, String> {
    if raw.is_empty() || raw.len() > 64 {
        return Err("session_id must be 1..=64 ASCII alphanumeric/'-'/'_' characters".to_string());
    }
    if !raw.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_') {
        return Err("session_id contains invalid characters".to_string());
    }
    Ok(raw.to_string())
}

fn now_unix_ms() -> u128 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis())
        .unwrap_or(0)
}

fn elapsed_ms(started_at: Instant) -> f64 {
    let ms = started_at.elapsed().as_secs_f64() * 1000.0;
    if ms.is_finite() && ms >= 0.0 {
        (ms * 1000.0).round() / 1000.0
    } else {
        0.0
    }
}

fn format_iso8601_utc(ts_unix_ms: u128) -> String {
    let total_secs = (ts_unix_ms / 1000) as i64;
    let days = total_secs.div_euclid(86_400);
    let secs_of_day = total_secs.rem_euclid(86_400);
    let hour = secs_of_day / 3600;
    let min = (secs_of_day % 3600) / 60;
    let sec = secs_of_day % 60;

    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if month <= 2 { y + 1 } else { y };
    format!("{year:04}-{month:02}-{day:02}T{hour:02}:{min:02}:{sec:02}+00:00")
}

fn split_path_query(path: &str) -> (&str, Option<&str>) {
    let no_frag = path.split('#').next().unwrap_or(path);
    match no_frag.split_once('?') {
        Some((p, q)) => (p, Some(q)),
        None => (no_frag, None),
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum AuditFormat {
    Json,
    Jsonl,
}

fn parse_audit_log_query(query: Option<&str>) -> Result<(AuditFormat, Option<u64>), &'static str> {
    let mut format = AuditFormat::Json;
    let mut format_seen = false;
    let mut since: Option<u64> = None;
    let Some(raw_q) = query else {
        return Ok((format, since));
    };
    for part in raw_q.split('&') {
        if part.is_empty() {
            continue;
        }
        let (k, v) = part.split_once('=').unwrap_or((part, ""));
        match k {
            "format" => {
                if format_seen {
                    return Err("duplicate format query parameter");
                }
                format_seen = true;
                format = match v {
                    "jsonl" => AuditFormat::Jsonl,
                    "json" => AuditFormat::Json,
                    _ => return Err("unsupported format; expected json or jsonl"),
                };
            }
            "since" => {
                if since.is_some() {
                    return Err("duplicate since query parameter");
                }
                if v.is_empty() || !v.bytes().all(|b| b.is_ascii_digit()) {
                    return Err("invalid since cursor; expected non-negative integer");
                }
                let parsed = v
                    .parse::<u64>()
                    .map_err(|_| "invalid since cursor; integer overflow")?;
                since = Some(parsed);
            }
            _ => {}
        }
    }
    Ok((format, since))
}

fn truncate_utf8(s: &str, max_bytes: usize) -> String {
    if s.len() <= max_bytes {
        return s.to_string();
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    s[..end].to_string()
}

fn replace_ascii_case_insensitive(input: &str, needle: &str, replacement: &str) -> String {
    if needle.is_empty() || needle.len() > input.len() || !needle.is_ascii() {
        return input.to_string();
    }
    let ib = input.as_bytes();
    let nb = needle.as_bytes();
    let mut out = String::with_capacity(input.len());
    let mut i = 0;
    while i < ib.len() {
        if i + nb.len() <= ib.len()
            && ib[i..i + nb.len()].eq_ignore_ascii_case(nb)
            && input.is_char_boundary(i)
            && input.is_char_boundary(i + nb.len())
        {
            out.push_str(replacement);
            i += nb.len();
        } else {
            let ch = input[i..].chars().next().unwrap();
            out.push(ch);
            i += ch.len_utf8();
        }
    }
    out
}

fn is_value_terminator(b: u8) -> bool {
    b.is_ascii_whitespace() || matches!(b, b',' | b';' | b'"' | b'\'' | b'}' | b']' | b')' | b'&')
}

fn is_word_char(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

fn redact_scheme_value(input: &str, scheme: &str, display_scheme: &str) -> String {
    let bytes = input.as_bytes();
    let sb = scheme.as_bytes();
    let mut out = String::with_capacity(input.len());
    let mut i = 0;
    while i < bytes.len() {
        let prev_ok = i == 0 || !is_word_char(bytes[i - 1]);
        if prev_ok
            && i + sb.len() + 1 <= bytes.len()
            && bytes[i..i + sb.len()].eq_ignore_ascii_case(sb)
            && bytes[i + sb.len()].is_ascii_whitespace()
            && input.is_char_boundary(i)
        {
            out.push_str(display_scheme);
            let mut j = i + sb.len();
            while j < bytes.len() && bytes[j].is_ascii_whitespace() {
                out.push(bytes[j] as char);
                j += 1;
            }
            while j < bytes.len() && !is_value_terminator(bytes[j]) {
                j += 1;
            }
            out.push_str("[REDACTED]");
            i = j;
        } else {
            let ch = input[i..].chars().next().unwrap();
            out.push(ch);
            i += ch.len_utf8();
        }
    }
    out
}

fn redact_prefixed_secrets(input: &str) -> String {
    const PREFIXES: &[&str] = &[
        "sk-",
        "AIza",
        "CANARY_",
        "ghp_",
        "gho_",
        "ghu_",
        "ghs_",
        "github_pat_",
        "xoxb-",
        "xoxp-",
        "AKIA",
        "ASIA",
    ];
    let bytes = input.as_bytes();
    let mut out = String::with_capacity(input.len());
    let mut i = 0;
    while i < bytes.len() {
        let prev_ok = i == 0 || !is_word_char(bytes[i - 1]);
        let matched = if prev_ok && input.is_char_boundary(i) {
            PREFIXES.iter().find(|p| input[i..].starts_with(**p)).copied()
        } else {
            None
        };
        if let Some(prefix) = matched {
            let mut j = i + prefix.len();
            while j < bytes.len() && !is_value_terminator(bytes[j]) {
                j += 1;
            }
            if j > i + prefix.len() {
                out.push_str("[REDACTED]");
                i = j;
                continue;
            }
        }
        let ch = input[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

fn is_sensitive_key_name(key: &str) -> bool {
    let lower = key.trim_matches(|c: char| c.is_ascii_whitespace() || c == '"' || c == '\'').to_ascii_lowercase();
    const SENSITIVE: &[&str] = &[
        "token",
        "secret",
        "password",
        "passwd",
        "api_key",
        "apikey",
        "api-key",
        "authorization",
        "cookie",
        "psk",
        "priv_key",
        "private_key",
        "c_priv",
        "s_priv",
        "aead_key",
        "commit_key",
        "dh_shared",
        "credential",
        "x-api-key",
        "x-auth-token",
    ];
    SENSITIVE.iter().any(|pat| lower.contains(pat))
}

fn redact_sensitive_kv(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = String::with_capacity(input.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'=' || bytes[i] == b':' {
            // Walk back in `out` to inspect the preceding key token.
            let key_end = out.len();
            let mut key_start = key_end;
            let ob = out.as_bytes();
            while key_start > 0 && matches!(ob[key_start - 1], b' ' | b'\t' | b'"' | b'\'') {
                key_start -= 1;
            }
            let word_end = key_start;
            while key_start > 0 && (is_word_char(ob[key_start - 1]) || ob[key_start - 1] == b'-') {
                key_start -= 1;
            }
            let key = &out[key_start..word_end];
            if !key.is_empty() && is_sensitive_key_name(key) {
                out.push(bytes[i] as char);
                let mut j = i + 1;
                while j < bytes.len() && bytes[j].is_ascii_whitespace() {
                    out.push(bytes[j] as char);
                    j += 1;
                }
                let quoted = if j < bytes.len() && (bytes[j] == b'"' || bytes[j] == b'\'') {
                    let q = bytes[j];
                    out.push(q as char);
                    j += 1;
                    Some(q)
                } else {
                    None
                };
                if let Some(q) = quoted {
                    while j < bytes.len() && bytes[j] != q {
                        j += 1;
                    }
                    out.push_str("[REDACTED]");
                    if j < bytes.len() && bytes[j] == q {
                        out.push(q as char);
                        j += 1;
                    }
                } else {
                    while j < bytes.len() && !is_value_terminator(bytes[j]) {
                        j += 1;
                    }
                    out.push_str("[REDACTED]");
                }
                i = j;
                continue;
            }
        }
        let ch = input[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

fn redact_audit_text(input: &str, config: &ProxyConfig) -> String {
    let mut s = input.to_string();
    if let Some(tok) = config.proxy_token.as_deref() {
        if !tok.is_empty() {
            s = s.replace(tok, "[REDACTED]");
        }
    }
    if let Some(psk_hex) = config.psk_hex.as_deref() {
        if !psk_hex.is_empty() {
            s = replace_ascii_case_insensitive(&s, psk_hex, "[REDACTED]");
            if let Ok(raw) = hex_decode(psk_hex) {
                if raw.len() >= 6 && raw.iter().all(|b| b.is_ascii_graphic() || *b == b' ') {
                    if let Ok(raw_str) = std::str::from_utf8(&raw) {
                        s = s.replace(raw_str, "[REDACTED]");
                    }
                }
            }
        }
    }
    s = redact_scheme_value(&s, "bearer", "Bearer");
    s = redact_scheme_value(&s, "basic", "Basic");
    s = redact_prefixed_secrets(&s);
    s = redact_sensitive_kv(&s);
    s
}

fn redact_and_truncate(input: &str, config: &ProxyConfig, max_bytes: usize) -> String {
    truncate_utf8(&redact_audit_text(input, config), max_bytes)
}

fn format_trace_jsonl_line(e: &AuditEvent) -> String {
    let tier_json = match e.tier {
        Some(t) => format!("\"{t}\""),
        None => "null".to_string(),
    };
    let trace_id = format!("tr_{:016x}{:016x}", e.ts_unix_ms as u64, e.seq);
    let latency_ms = if e.latency_ms.is_finite() && e.latency_ms >= 0.0 {
        e.latency_ms
    } else {
        0.0
    };
    format!(
        "{{\"approval_status\":\"not_required\",\"budget_remaining_usd\":0.0,\"component\":\"{}\",\"cost_usd\":0.0,\"firewall_decision\":\"{}\",\"kill_switch_active\":{},\"latency_ms\":{:.3},\"metadata\":{{\"detail\":\"{}\",\"endpoint\":\"{}\",\"http_status\":{},\"seq\":{},\"ts_unix_ms\":{},\"verdict\":\"{}\",\"wire_bytes\":{}}},\"model_id\":null,\"route_reason\":\"{}\",\"schema_version\":\"{TRACE_SCHEMA_VERSION}\",\"sensitive\":false,\"status\":\"{}\",\"tier\":{tier_json},\"tokens_in\":0,\"tokens_out\":0,\"trace_id\":\"{trace_id}\",\"ts\":\"{}\"}}",
        e.component,
        e.firewall_decision,
        e.kill_switch_active,
        latency_ms,
        json_escape(&e.detail),
        json_escape(&e.endpoint),
        e.http_status,
        e.seq,
        e.ts_unix_ms,
        json_escape(&e.verdict),
        e.wire_bytes,
        json_escape(&e.route_reason),
        e.status,
        e.ts_iso,
    )
}

fn format_legacy_audit_event_json(e: &AuditEvent) -> String {
    let trace_id = format!("tr_{:016x}{:016x}", e.ts_unix_ms as u64, e.seq);
    let latency_ms = if e.latency_ms.is_finite() && e.latency_ms >= 0.0 {
        e.latency_ms
    } else {
        0.0
    };
    format!(
        "{{\"seq\":{},\"ts_unix_ms\":{},\"ts\":\"{}\",\"trace_id\":\"{trace_id}\",\"schema_version\":\"{TRACE_SCHEMA_VERSION}\",\"component\":\"{}\",\"endpoint\":\"{}\",\"verdict\":\"{}\",\"firewall_decision\":\"{}\",\"kill_switch_active\":{},\"status\":\"{}\",\"http_status\":{},\"latency_ms\":{:.3},\"wire_bytes\":{},\"detail\":\"{}\"}}",
        e.seq,
        e.ts_unix_ms,
        e.ts_iso,
        e.component,
        json_escape(&e.endpoint),
        json_escape(&e.verdict),
        e.firewall_decision,
        e.kill_switch_active,
        e.status,
        e.http_status,
        latency_ms,
        e.wire_bytes,
        json_escape(&e.detail),
    )
}

fn is_operational_route(method: &str, route_path: &str) -> bool {
    method == "POST"
        && matches!(
            route_path,
            "/v2/ntp02-pack"
                | "/v2/ntp02-verify-unpack"
                | "/v2/ntp03-pack"
                | "/v2/ntp03-verify-unpack"
                | "/v2/ntp04-handshake"
                | "/v2/ntp04-confirm"
                | "/v2/ntp04-pack"
                | "/v2/ntp04-verify-unpack"
                | "/v2/ntp04-rotate"
                | "/v2/ntp-capabilities"
                | "/v2/ntp-pq-prekey"
                | "/v2/ntp-pq-handshake"
                | "/v2/ntp-pq-rotate"
                | "/v2/ntp-pq-revoke"
                | "/v2/ntp05-pack"
                | "/v2/ntp05-verify-unpack"
                | "/v2/ntp06-pack"
                | "/v2/ntp06-verify-unpack"
                | "/v2/ntp07-pack"
                | "/v2/ntp07-verify-unpack"
                | "/v2/ntp08-pack"
                | "/v2/ntp08-verify-unpack"
                | "/v2/ntp2-pack"
                | "/v2/ntp2-verify-unpack"
                | "/v2/ntp2-relay"
                | "/api/embed"
                | "/api/embeddings"
                | "/v1/audit-sanitize"
                | "/v1/mera-compress"
                | "/v1/bridge-relay"
        )
}

#[inline(never)]
fn constant_time_token_eq(expected: &str, provided: &str) -> bool {
    let eh = sha256(expected.as_bytes());
    let ph = sha256(provided.as_bytes());
    let mut acc = 0u8;
    for i in 0..32 {
        acc |= std::hint::black_box(eh[i] ^ ph[i]);
    }
    std::hint::black_box(acc) == 0
}

fn parse_headers(header_block: &str) -> Result<Vec<(&str, &str)>, &'static str> {
    let mut headers = Vec::new();
    for line in header_block.split("\r\n").skip(1) {
        if line.contains('\n') || line.contains('\r') {
            return Err("invalid header line ending");
        }
        let Some((k, v)) = line.split_once(':') else {
            return Err("malformed HTTP header");
        };
        if k.is_empty() || k.chars().any(char::is_whitespace) {
            return Err("malformed HTTP header name");
        }
        headers.push((k, v.trim()));
    }
    Ok(headers)
}

fn single_header<'a>(headers: &[(&'a str, &'a str)], name: &str) -> Result<Option<&'a str>, &'static str> {
    let mut found: Option<&'a str> = None;
    for &(k, v) in headers {
        if k.eq_ignore_ascii_case(name) {
            if found.is_some() {
                return Err("duplicate header");
            }
            found = Some(v);
        }
    }
    Ok(found)
}

fn match_allowed_origin<'a>(origin: &str, config: &'a ProxyConfig) -> Option<&'a str> {
    if origin.is_empty() || origin == "*" || origin.eq_ignore_ascii_case("null") || origin.contains(['\r', '\n']) {
        return None;
    }
    config
        .allowed_origins
        .iter()
        .find(|allowed| {
            let a = allowed.as_str();
            a != "*" && !a.eq_ignore_ascii_case("null") && !a.contains(['\r', '\n']) && a == origin
        })
        .map(String::as_str)
}

fn validate_request_path(path: &str) -> Result<(), &'static str> {
    if !path.starts_with('/') {
        return Err("path must start with '/'");
    }
    if path.contains('\\') || path.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return Err("invalid character in request path");
    }
    let path_only = path.split(['?', '#']).next().unwrap_or(path);
    let lower = path_only.to_ascii_lowercase();
    if path_only.contains("..") || lower.contains("%2e%2e") || lower.contains("%2f") || lower.contains("%5c") {
        return Err("path traversal rejected");
    }
    Ok(())
}

fn validate_content_length_and_encoding(headers: &[(&str, &str)], body_len: usize) -> Result<Option<usize>, (bool, &'static str)> {
    let mut content_len: Option<usize> = None;
    for &(k, v) in headers {
        if k.eq_ignore_ascii_case("transfer-encoding") {
            return Err((false, "transfer-encoding not supported"));
        }
        if k.eq_ignore_ascii_case("content-length") {
            if v.is_empty() || !v.bytes().all(|b| b.is_ascii_digit()) {
                return Err((false, "invalid content-length"));
            }
            let parsed = v.parse::<usize>().map_err(|_| (false, "invalid content-length"))?;
            if let Some(prev) = content_len {
                if prev != parsed {
                    return Err((false, "conflicting content-length headers"));
                }
            }
            if parsed > MAX_HTTP_BODY_BYTES {
                return Err((true, "payload too large"));
            }
            content_len = Some(parsed);
        }
    }
    if body_len > MAX_HTTP_BODY_BYTES {
        return Err((true, "payload too large"));
    }
    Ok(content_len)
}

fn http_response_ext(
    status: &str,
    content_type: &str,
    header_tag: &str,
    body: &str,
    allowed_origin: Option<&str>,
    extra_headers: &str,
) -> String {
    let cors_headers = match allowed_origin {
        Some(orig) if orig != "*" && !orig.contains(['\r', '\n']) => format!(
            "Access-Control-Allow-Origin: {orig}\r\nAccess-Control-Allow-Methods: GET, POST, OPTIONS\r\nAccess-Control-Allow-Headers: Content-Type, Authorization, X-Neuralese-Session-Id\r\nAccess-Control-Expose-Headers: X-Audit-Cursor\r\n"
        ),
        _ => String::new(),
    };
    format!(
        "HTTP/1.1 {status}\r\nContent-Type: {content_type}\r\nVary: Origin\r\n{cors_headers}{extra_headers}X-Neuralese-Firewall: {header_tag}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        body.len(),
        body
    )
}

fn http_json_response_ext(
    status: &str,
    header_tag: &str,
    json: &str,
    allowed_origin: Option<&str>,
    extra_headers: &str,
) -> String {
    http_response_ext(status, "application/json", header_tag, json, allowed_origin, extra_headers)
}

const MAX_JSON_DEPTH: usize = 64;

fn json_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\u{0008}' => out.push_str("\\b"),
            '\u{000c}' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                out.push_str(&format!("\\u{:04x}", c as u32));
            }
            c => out.push(c),
        }
    }
    out
}

fn fmt_json_f64(v: f64, prec: usize) -> Result<String, &'static str> {
    if !v.is_finite() {
        return Err("non-finite floating-point overflow during computation");
    }
    let clean = if v == 0.0 { 0.0 } else { v };
    Ok(format!("{clean:.prec$}"))
}

fn fmt_json_f64_exp(v: f64, prec: usize) -> Result<String, &'static str> {
    if !v.is_finite() {
        return Err("non-finite floating-point overflow during computation");
    }
    let clean = if v == 0.0 { 0.0 } else { v };
    Ok(format!("{clean:.prec$e}"))
}

fn fmt_json_f64_slice(vals: &[f64], prec: usize) -> Result<String, &'static str> {
    let mut parts = Vec::with_capacity(vals.len());
    for &v in vals {
        parts.push(fmt_json_f64(v, prec)?);
    }
    Ok(parts.join(","))
}

fn fmt_json_f32_slice(vals: &[f32], prec: usize) -> Result<String, &'static str> {
    let mut parts = Vec::with_capacity(vals.len());
    for &v in vals {
        parts.push(fmt_json_f64(v as f64, prec)?);
    }
    Ok(parts.join(","))
}

#[derive(Debug, Clone)]
enum JsonValue {
    Null,
    Bool(bool),
    Number(String),
    String(String),
    Array(Vec<JsonValue>),
    Object(HashMap<String, JsonValue>),
}

enum JsonFrame {
    Array(Vec<JsonValue>),
    Object {
        map: HashMap<String, JsonValue>,
        pending_key: String,
    },
}

struct JsonParser<'a> {
    input: &'a str,
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> JsonParser<'a> {
    fn new(input: &'a str) -> Self {
        Self {
            input,
            bytes: input.as_bytes(),
            pos: 0,
        }
    }

    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn skip_ws(&mut self) {
        while let Some(b) = self.peek() {
            if matches!(b, b' ' | b'\t' | b'\n' | b'\r') {
                self.pos += 1;
            } else {
                break;
            }
        }
    }

    fn consume_literal(&mut self, lit: &[u8]) -> Result<(), String> {
        if self.bytes.get(self.pos..self.pos + lit.len()) == Some(lit) {
            self.pos += lit.len();
            Ok(())
        } else {
            Err("invalid JSON literal token".to_string())
        }
    }

    fn parse_hex4(&mut self) -> Result<u16, String> {
        let slice = self
            .bytes
            .get(self.pos..self.pos + 4)
            .ok_or_else(|| "truncated \\uXXXX escape in JSON string".to_string())?;
        let mut val = 0u16;
        for &b in slice {
            let nibble = match b {
                b'0'..=b'9' => (b - b'0') as u16,
                b'a'..=b'f' => (b - b'a' + 10) as u16,
                b'A'..=b'F' => (b - b'A' + 10) as u16,
                _ => return Err("invalid hex digit in \\uXXXX escape".to_string()),
            };
            val = (val << 4) | nibble;
        }
        self.pos += 4;
        Ok(val)
    }

    fn parse_string(&mut self) -> Result<String, String> {
        if self.peek() != Some(b'"') {
            return Err("expected JSON string".to_string());
        }
        self.pos += 1;
        let mut out = String::new();
        let mut seg_start = self.pos;
        while let Some(&b) = self.bytes.get(self.pos) {
            if b == b'"' {
                out.push_str(&self.input[seg_start..self.pos]);
                self.pos += 1;
                return Ok(out);
            }
            if b < 0x20 {
                return Err("unescaped control character in JSON string".to_string());
            }
            if b == b'\\' {
                out.push_str(&self.input[seg_start..self.pos]);
                self.pos += 1;
                let esc = self
                    .peek()
                    .ok_or_else(|| "unterminated escape sequence in JSON string".to_string())?;
                self.pos += 1;
                match esc {
                    b'"' => out.push('"'),
                    b'\\' => out.push('\\'),
                    b'/' => out.push('/'),
                    b'b' => out.push('\u{0008}'),
                    b'f' => out.push('\u{000c}'),
                    b'n' => out.push('\n'),
                    b'r' => out.push('\r'),
                    b't' => out.push('\t'),
                    b'u' => {
                        let code = self.parse_hex4()?;
                        if (0xD800..=0xDBFF).contains(&code) {
                            if self.bytes.get(self.pos..self.pos + 2) != Some(b"\\u") {
                                return Err("lone high surrogate in JSON string".to_string());
                            }
                            self.pos += 2;
                            let low = self.parse_hex4()?;
                            if !(0xDC00..=0xDFFF).contains(&low) {
                                return Err("invalid low surrogate in JSON string".to_string());
                            }
                            let combined = 0x10000
                                + (((code - 0xD800) as u32) << 10)
                                + ((low - 0xDC00) as u32);
                            let ch = char::from_u32(combined)
                                .ok_or_else(|| "invalid Unicode scalar in JSON string".to_string())?;
                            out.push(ch);
                        } else if (0xDC00..=0xDFFF).contains(&code) {
                            return Err("lone low surrogate in JSON string".to_string());
                        } else {
                            let ch = char::from_u32(code as u32)
                                .ok_or_else(|| "invalid Unicode scalar in JSON string".to_string())?;
                            out.push(ch);
                        }
                    }
                    _ => return Err("invalid escape sequence in JSON string".to_string()),
                }
                seg_start = self.pos;
            } else {
                self.pos += 1;
            }
        }
        Err("unterminated JSON string".to_string())
    }

    fn parse_number(&mut self) -> Result<String, String> {
        let start = self.pos;
        if self.peek() == Some(b'-') {
            self.pos += 1;
        }
        match self.peek() {
            Some(b'0') => {
                self.pos += 1;
                if matches!(self.peek(), Some(b'0'..=b'9')) {
                    return Err("leading zero in JSON number".to_string());
                }
            }
            Some(b'1'..=b'9') => {
                self.pos += 1;
                while matches!(self.peek(), Some(b'0'..=b'9')) {
                    self.pos += 1;
                }
            }
            _ => return Err("invalid JSON number".to_string()),
        }
        if self.peek() == Some(b'.') {
            self.pos += 1;
            let frac_start = self.pos;
            while matches!(self.peek(), Some(b'0'..=b'9')) {
                self.pos += 1;
            }
            if self.pos == frac_start {
                return Err("invalid fractional part in JSON number".to_string());
            }
        }
        if matches!(self.peek(), Some(b'e' | b'E')) {
            self.pos += 1;
            if matches!(self.peek(), Some(b'+' | b'-')) {
                self.pos += 1;
            }
            let exp_start = self.pos;
            while matches!(self.peek(), Some(b'0'..=b'9')) {
                self.pos += 1;
            }
            if self.pos == exp_start {
                return Err("invalid exponent in JSON number".to_string());
            }
        }
        let raw = &self.input[start..self.pos];
        let as_f64 = raw
            .parse::<f64>()
            .map_err(|_| "invalid JSON number".to_string())?;
        if !as_f64.is_finite() {
            return Err("non-finite JSON number (overflow/Inf)".to_string());
        }
        Ok(raw.to_string())
    }

    fn parse_value(mut self) -> Result<JsonValue, String> {
        let mut stack: Vec<JsonFrame> = Vec::new();
        let root: JsonValue;
        loop {
            self.skip_ws();
            let val = match self.peek() {
                Some(b'{') => {
                    self.pos += 1;
                    if stack.len() >= MAX_JSON_DEPTH {
                        return Err("JSON nesting depth exceeded (max 64)".to_string());
                    }
                    self.skip_ws();
                    if self.peek() == Some(b'}') {
                        self.pos += 1;
                        JsonValue::Object(HashMap::new())
                    } else {
                        let key = self.parse_string()?;
                        self.skip_ws();
                        if self.peek() != Some(b':') {
                            return Err("expected ':' after JSON object key".to_string());
                        }
                        self.pos += 1;
                        stack.push(JsonFrame::Object {
                            map: HashMap::new(),
                            pending_key: key,
                        });
                        continue;
                    }
                }
                Some(b'[') => {
                    self.pos += 1;
                    if stack.len() >= MAX_JSON_DEPTH {
                        return Err("JSON nesting depth exceeded (max 64)".to_string());
                    }
                    self.skip_ws();
                    if self.peek() == Some(b']') {
                        self.pos += 1;
                        JsonValue::Array(Vec::new())
                    } else {
                        stack.push(JsonFrame::Array(Vec::new()));
                        continue;
                    }
                }
                Some(b'"') => JsonValue::String(self.parse_string()?),
                Some(b't') => {
                    self.consume_literal(b"true")?;
                    JsonValue::Bool(true)
                }
                Some(b'f') => {
                    self.consume_literal(b"false")?;
                    JsonValue::Bool(false)
                }
                Some(b'n') => {
                    self.consume_literal(b"null")?;
                    JsonValue::Null
                }
                Some(b'-' | b'0'..=b'9') => JsonValue::Number(self.parse_number()?),
                Some(_) => return Err("unexpected token in JSON".to_string()),
                None => return Err("unexpected end of JSON input".to_string()),
            };

            let mut current = val;
            let mut finished = None;
            loop {
                match stack.pop() {
                    None => {
                        finished = Some(current);
                        break;
                    }
                    Some(JsonFrame::Array(mut arr)) => {
                        arr.push(current);
                        self.skip_ws();
                        match self.peek() {
                            Some(b',') => {
                                self.pos += 1;
                                stack.push(JsonFrame::Array(arr));
                                break;
                            }
                            Some(b']') => {
                                self.pos += 1;
                                current = JsonValue::Array(arr);
                            }
                            _ => return Err("expected ',' or ']' in JSON array".to_string()),
                        }
                    }
                    Some(JsonFrame::Object { mut map, pending_key }) => {
                        if map.contains_key(&pending_key) {
                            return Err("duplicate JSON key".to_string());
                        }
                        map.insert(pending_key, current);
                        self.skip_ws();
                        match self.peek() {
                            Some(b',') => {
                                self.pos += 1;
                                self.skip_ws();
                                let next_key = self.parse_string()?;
                                if map.contains_key(&next_key) {
                                    return Err("duplicate JSON key".to_string());
                                }
                                self.skip_ws();
                                if self.peek() != Some(b':') {
                                    return Err("expected ':' after JSON object key".to_string());
                                }
                                self.pos += 1;
                                stack.push(JsonFrame::Object {
                                    map,
                                    pending_key: next_key,
                                });
                                break;
                            }
                            Some(b'}') => {
                                self.pos += 1;
                                current = JsonValue::Object(map);
                            }
                            _ => return Err("expected ',' or '}' in JSON object".to_string()),
                        }
                    }
                }
            }
            if let Some(done) = finished {
                root = done;
                break;
            }
        }
        self.skip_ws();
        if self.pos != self.bytes.len() {
            return Err("trailing data after JSON value".to_string());
        }
        Ok(root)
    }
}

fn parse_json_strict(input: &str) -> Result<JsonValue, String> {
    JsonParser::new(input).parse_value()
}

fn parse_json_object(input: &str) -> Result<HashMap<String, JsonValue>, String> {
    match parse_json_strict(input)? {
        JsonValue::Object(map) => Ok(map),
        _ => Err("JSON root must be an object".to_string()),
    }
}

fn json_opt_str<'a>(obj: &'a HashMap<String, JsonValue>, key: &str) -> Result<Option<&'a str>, String> {
    match obj.get(key) {
        None => Ok(None),
        Some(JsonValue::String(s)) => Ok(Some(s.as_str())),
        Some(_) => Err(format!("field '{key}' must be a string")),
    }
}

fn json_opt_bool(obj: &HashMap<String, JsonValue>, key: &str) -> Result<Option<bool>, String> {
    match obj.get(key) {
        None => Ok(None),
        Some(JsonValue::Bool(b)) => Ok(Some(*b)),
        Some(_) => Err(format!("field '{key}' must be a boolean")),
    }
}

fn parse_strict_u64_lexeme(raw: &str, key: &str) -> Result<u64, String> {
    if raw.is_empty() || !raw.bytes().all(|b| b.is_ascii_digit()) {
        return Err(format!("field '{key}' must be a non-negative integer"));
    }
    raw.parse::<u64>()
        .map_err(|_| format!("integer overflow for field '{key}'"))
}

fn json_opt_u64(obj: &HashMap<String, JsonValue>, key: &str) -> Result<Option<u64>, String> {
    match obj.get(key) {
        None => Ok(None),
        Some(JsonValue::Number(raw)) => Ok(Some(parse_strict_u64_lexeme(raw, key)?)),
        Some(_) => Err(format!("field '{key}' must be a non-negative integer")),
    }
}

fn json_opt_u16(obj: &HashMap<String, JsonValue>, key: &str) -> Result<Option<u16>, String> {
    match json_opt_u64(obj, key)? {
        None => Ok(None),
        Some(v) => u16::try_from(v)
            .map(Some)
            .map_err(|_| format!("integer overflow for field '{key}'")),
    }
}

fn parse_finite_f64_array(items: &[JsonValue], key: &str) -> Result<Vec<f64>, String> {
    let mut out = Vec::with_capacity(items.len());
    for item in items {
        let JsonValue::Number(raw) = item else {
            return Err(format!("field '{key}' must be an array of finite numbers"));
        };
        let v = raw
            .parse::<f64>()
            .map_err(|_| format!("invalid number in field '{key}'"))?;
        if !v.is_finite() {
            return Err(format!("field '{key}' contains non-finite (NaN/Inf) value"));
        }
        out.push(v);
    }
    Ok(out)
}

fn json_opt_float_vector(
    obj: &HashMap<String, JsonValue>,
    keys: &[&str],
    min_len: usize,
) -> Result<Option<Vec<f64>>, String> {
    let mut found: Option<(&str, &Vec<JsonValue>)> = None;
    for &k in keys {
        if let Some(v) = obj.get(k) {
            if found.is_some() {
                return Err("conflicting vector fields in JSON object".to_string());
            }
            match v {
                JsonValue::Array(items) => found = Some((k, items)),
                _ => return Err(format!("field '{k}' must be an array of finite numbers")),
            }
        }
    }
    let Some((key, items)) = found else {
        return Ok(None);
    };
    if items.len() < min_len {
        return Err(format!("field '{key}' must contain at least {min_len} finite numbers"));
    }
    Ok(Some(parse_finite_f64_array(items, key)?))
}

fn json_required_float_vector(
    obj: &HashMap<String, JsonValue>,
    keys: &[&str],
    min_len: usize,
) -> Result<Vec<f64>, String> {
    json_opt_float_vector(obj, keys, min_len)?
        .ok_or_else(|| format!("missing required vector field (expected one of: {})", keys.join(", ")))
}

fn extract_session_key(
    headers: &[(&str, &str)],
    obj: &HashMap<String, JsonValue>,
) -> Result<Option<String>, String> {
    let hdr = single_header(headers, "x-neuralese-session-id")
        .map_err(|_| "duplicate X-Neuralese-Session-Id header".to_string())?
        .map(validate_session_key)
        .transpose()?;
    let body_raw = match obj.get("session_id") {
        None => None,
        Some(JsonValue::String(s)) => Some(s.clone()),
        Some(JsonValue::Number(raw)) => Some(parse_strict_u64_lexeme(raw, "session_id")?.to_string()),
        Some(_) => return Err("field 'session_id' must be a string or non-negative u64 integer".to_string()),
    };
    let body_key = body_raw.as_deref().map(validate_session_key).transpose()?;
    match (hdr, body_key) {
        (Some(h), Some(b)) if h != b => Err("conflicting X-Neuralese-Session-Id header and session_id field".to_string()),
        (Some(h), _) => Ok(Some(h)),
        (None, Some(b)) => Ok(Some(b)),
        (None, None) => Ok(None),
    }
}

fn resolve_ntp2_key(config: &ProxyConfig) -> Result<u64, &'static str> {
    if config.dev_ref_keys {
        Ok(DEFAULT_NTP2_KEY)
    } else {
        Err("public reference key DEFAULT_NTP2_KEY disabled (set NEURALESE_DEV_REF_KEYS=1 for legacy vector mode)")
    }
}

fn resolve_ntp02_key(config: &ProxyConfig) -> Result<[u8; 32], &'static str> {
    if config.dev_ref_keys {
        Ok(DEFAULT_NTP02_KEY32)
    } else {
        Err("public reference key DEFAULT_NTP02_KEY32 disabled (set NEURALESE_DEV_REF_KEYS=1 for legacy vector mode)")
    }
}

fn resolve_ntp03_ikm(config: &ProxyConfig) -> Result<[u8; 32], &'static str> {
    if config.dev_ref_keys {
        Ok(DEFAULT_NTP03_IKM32)
    } else {
        Err("public reference key DEFAULT_NTP03_IKM32 disabled (set NEURALESE_DEV_REF_KEYS=1 for legacy vector mode)")
    }
}

fn resolve_ntp04_psk(config: &ProxyConfig) -> Result<(Vec<u8>, bool), (&'static str, &'static str, String)> {
    if let Some(hex_str) = config.psk_hex.as_deref() {
        let psk = hex_decode(hex_str).map_err(|e| ("500 Internal Server Error", "NTPv0.4-Bad-PSK", e))?;
        if psk.is_empty() {
            return Err((
                "500 Internal Server Error",
                "NTPv0.4-Bad-PSK",
                "NEURALESE_PSK_HEX decoded to empty PSK".to_string(),
            ));
        }
        return Ok((psk, false));
    }
    if config.allow_unauthenticated_ephemeral {
        return Ok((Vec::new(), true));
    }
    Err((
        "503 Service Unavailable",
        "NTPv0.4-PSK-Required",
        "NTP v0.4 requires NEURALESE_PSK_HEX (unauthenticated auth_mode=0x00 refused outside NEURALESE_DEV_MODE=1)"
            .to_string(),
    ))
}

fn deterministic_prompt_embedding_64(text: &str) -> Vec<f64> {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for b in text.bytes() {
        h ^= b as u64;
        h = h.wrapping_mul(0x0100_0000_01b3);
    }
    (0..64)
        .map(|d| {
            let freq = ((d + 1) as f64) * 0.137 + ((h % 997) as f64) * 0.0031;
            let decay = if d < 32 {
                1.25 / (1.0 + (d as f64) * 0.08).sqrt()
            } else {
                0.36 // Deliberate tail energy before SSPJ scrubbing
            };
            (freq * ((d + 3) as f64) + ((h & 255) as f64)).sin() * decay
        })
        .collect()
}

fn check_bearer_auth(headers: &[(&str, &str)], config: &ProxyConfig) -> Result<(), (&'static str, &'static str, &'static str)> {
    let auth_header = single_header(headers, "authorization")
        .map_err(|_| ("401 Unauthorized", "WWW-Authenticate: Bearer\r\n", "duplicate Authorization header"))?;
    let Some(expected) = config.proxy_token.as_deref() else {
        if config.dev_mode {
            return Ok(());
        }
        return Err((
            "503 Service Unavailable",
            "",
            "proxy auth token not configured (set NEURALESE_PROXY_TOKEN or NEURALESE_DEV_MODE=1)",
        ));
    };
    let Some(val) = auth_header else {
        return Err(("401 Unauthorized", "WWW-Authenticate: Bearer\r\n", "missing Authorization bearer token"));
    };
    let Some((scheme, token)) = val.split_once(' ') else {
        return Err(("401 Unauthorized", "WWW-Authenticate: Bearer\r\n", "invalid Authorization scheme"));
    };
    if !scheme.eq_ignore_ascii_case("bearer") || token.is_empty() || token.chars().any(char::is_whitespace) {
        return Err(("401 Unauthorized", "WWW-Authenticate: Bearer\r\n", "malformed Bearer token"));
    }
    if !constant_time_token_eq(expected, token) {
        return Err(("401 Unauthorized", "WWW-Authenticate: Bearer\r\n", "invalid bearer token"));
    }
    Ok(())
}

/// Handles a single raw HTTP/1.1 request using environment-derived fail-closed policy and global state.
pub fn handle_http_request(raw_req: &str) -> String {
    let config = ProxyConfig::from_env();
    handle_http_request_with_state(raw_req, &config, global_proxy_state())
}

/// Handles a single raw HTTP/1.1 request using an explicit `ProxyConfig` and isolated `ProxyState`.
pub fn handle_http_request_with_state(raw_req: &str, config: &ProxyConfig, state: &ProxyState) -> String {
    let started_at = Instant::now();
    let (header_block, body) = match raw_req.split_once("\r\n\r\n") {
        Some((h, b)) => (h, b),
        None => (raw_req, ""),
    };
    if header_block.len() > MAX_HTTP_HEADER_BYTES {
        return http_json_response_ext("400 Bad Request", "Header-Too-Large", "{\"error\":\"headers too large\"}", None, "");
    }
    let first_line = header_block.split("\r\n").next().unwrap_or("");
    let mut parts = first_line.split_whitespace();
    let method = parts.next().unwrap_or("");
    let path = parts.next().unwrap_or("");
    if method.is_empty() || path.is_empty() {
        return http_json_response_ext("400 Bad Request", "Bad-Request-Line", "{\"error\":\"malformed request line\"}", None, "");
    }
    let headers = match parse_headers(header_block) {
        Ok(h) => h,
        Err(msg) => {
            return http_json_response_ext(
                "400 Bad Request",
                "Bad-Headers",
                &format!("{{\"error\":\"{}\"}}", json_escape(msg)),
                None,
                "",
            );
        }
    };
    let content_len = match validate_content_length_and_encoding(&headers, body.len()) {
        Ok(cl) => cl,
        Err((is_too_large, msg)) => {
            let status = if is_too_large { "413 Payload Too Large" } else { "400 Bad Request" };
            let tag = if is_too_large { "Payload-Too-Large" } else { "Bad-Framing" };
            return http_json_response_ext(status, tag, &format!("{{\"error\":\"{}\"}}", json_escape(msg)), None, "");
        }
    };
    let body = if let Some(cl) = content_len {
        if body.len() < cl {
            return http_json_response_ext(
                "400 Bad Request",
                "Bad-Framing",
                "{\"error\":\"incomplete request body\"}",
                None,
                "",
            );
        }
        // Slice strictly to Content-Length (fail closed if cut lands inside a multi-byte UTF-8 char).
        match body.get(..cl) {
            Some(sliced) => sliced,
            None => {
                return http_json_response_ext(
                    "400 Bad Request",
                    "Bad-Framing",
                    "{\"error\":\"invalid UTF-8 boundary at content-length\"}",
                    None,
                    "",
                );
            }
        }
    } else {
        body
    };
    if let Err(msg) = validate_request_path(path) {
        return http_json_response_ext(
            "400 Bad Request",
            "Bad-Path",
            &format!("{{\"error\":\"{}\"}}", json_escape(msg)),
            None,
            "",
        );
    }
    let (route_path, query) = split_path_query(path);

    let origin_hdr = match single_header(&headers, "origin") {
        Ok(o) => o,
        Err(_) => {
            return http_json_response_ext("400 Bad Request", "Bad-Origin", "{\"error\":\"duplicate Origin header\"}", None, "");
        }
    };
    let allowed_origin = origin_hdr.and_then(|o| match_allowed_origin(o, config));

    if method == "OPTIONS" {
        return match (origin_hdr, allowed_origin) {
            (Some(_), Some(orig)) => http_json_response_ext("200 OK", "CORS-Preflight", "{\"ok\":true}", Some(orig), ""),
            _ => http_json_response_ext("403 Forbidden", "CORS-Rejected", "{\"error\":\"origin not allowed\"}", None, ""),
        };
    }

    // Minimal unauthenticated readiness probe (no ACAO unless allowlisted; reports `halted` cleanly).
    if method == "GET" && (route_path == "/health" || route_path == "/") {
        let halted = state.is_halted();
        let status_label = if halted { "halted" } else { "ok" };
        let json = format!(
            "{{\"status\":\"{status_label}\",\"protocol\":\"NTP/2\",\"ntp_spec\":\"v0.1,v0.2,v0.3,v0.4,v0.5,v0.6,v0.7,v0.8\",\"halted\":{halted},\"pq_required\":{}}}",
            config.pq_required
        );
        return http_json_response_ext("200 OK", "Active-NTP2-v4.3.0", &json, allowed_origin, "");
    }

    // Reject untrusted cross-origin requests on all non-health endpoints (SSPJ-02).
    if origin_hdr.is_some() && allowed_origin.is_none() {
        state.record_audit(config, route_path, "CORS_REJECTED", 0, 0, 403, elapsed_ms(started_at), "untrusted Origin header".to_string(), "verify_err");
        return http_json_response_ext("403 Forbidden", "CORS-Rejected", "{\"error\":\"origin not allowed\"}", None, "");
    }

    // Enforce fail-closed constant-time bearer auth on all remaining endpoints (SSPJ-03).
    if let Err((status, extra, msg)) = check_bearer_auth(&headers, config) {
        let code = if status.starts_with("503") { 503 } else { 401 };
        state.record_audit(config, route_path, "AUTH_REJECTED", 0, 0, code, elapsed_ms(started_at), msg.to_string(), "verify_err");
        return http_json_response_ext(
            status,
            "Auth-Rejected",
            &format!("{{\"error\":\"{}\"}}", json_escape(msg)),
            allowed_origin,
            extra,
        );
    }

    // GAP-09: Irreversible kill-switch halt endpoint (auth-protected, no auto-rearm endpoint).
    if method == "POST" && route_path == "/v1/control/halt" {
        let obj = match parse_json_object(body) {
            Ok(o) => o,
            Err(e) => {
                return http_json_response_ext(
                    "400 Bad Request",
                    "Bad-JSON",
                    &format!("{{\"error\":\"{}\"}}", json_escape(&e)),
                    allowed_origin,
                    "",
                );
            }
        };
        let raw_reason = match json_opt_str(&obj, "reason") {
            Ok(r) => r
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| "operator_halt".to_string()),
            Err(e) => {
                return http_json_response_ext(
                    "400 Bad Request",
                    "Bad-JSON",
                    &format!("{{\"error\":\"{}\"}}", json_escape(&e)),
                    allowed_origin,
                    "",
                );
            }
        };
        let safe_reason = redact_and_truncate(&raw_reason, config, MAX_HALT_REASON_BYTES);
        let (info, newly_halted) = state.trigger_halt(safe_reason);
        if newly_halted {
            state.record_audit(
                config,
                "/v1/control/halt",
                "PROXY_HALTED",
                0,
                0,
                200,
                elapsed_ms(started_at),
                format!("reason={}", info.reason),
                "halt",
            );
        }
        let json = format!(
            "{{\"ok\":true,\"halted\":true,\"halted_at\":\"{}\",\"reason\":\"{}\"}}",
            json_escape(&info.halted_at),
            json_escape(&info.reason)
        );
        return http_json_response_ext("200 OK", "Proxy-Halted", &json, allowed_origin, "");
    }

    // GAP-09: Bounded redacted audit log (supports `?format=jsonl|json&since=<seq>` and `X-Audit-Cursor`).
    if method == "GET" && route_path == "/v1/audit-log" {
        let (format, since) = match parse_audit_log_query(query) {
            Ok(parsed) => parsed,
            Err(msg) => {
                return http_json_response_ext(
                    "400 Bad Request",
                    "Audit-Bad-Query",
                    &format!("{{\"error\":\"{}\"}}", json_escape(msg)),
                    allowed_origin,
                    "",
                );
            }
        };
        let halted = state.is_halted();
        let Ok(st) = state.audit.lock() else {
            return http_json_response_ext(
                "500 Internal Server Error",
                "Audit-Lock-Poisoned",
                "{\"error\":\"audit_lock_poisoned\"}",
                allowed_origin,
                "",
            );
        };
        let filtered: Vec<&AuditEvent> = st
            .events
            .iter()
            .filter(|e| since.map(|cur| e.seq > cur).unwrap_or(true))
            .collect();
        let cursor = filtered
            .last()
            .map(|e| e.seq)
            .unwrap_or_else(|| since.unwrap_or(st.total_requests).min(st.total_requests));
        let cursor_hdr = format!("X-Audit-Cursor: {cursor}\r\n");
        return match format {
            AuditFormat::Jsonl => {
                let mut ndjson = filtered
                    .iter()
                    .map(|e| format_trace_jsonl_line(e))
                    .collect::<Vec<_>>()
                    .join("\n");
                if !ndjson.is_empty() {
                    ndjson.push('\n');
                }
                http_response_ext(
                    "200 OK",
                    "application/x-ndjson",
                    "Audit-Log-JSONL-v1",
                    &ndjson,
                    allowed_origin,
                    &cursor_hdr,
                )
            }
            AuditFormat::Json => {
                let evs: Vec<String> = filtered
                    .iter()
                    .map(|e| format_legacy_audit_event_json(e))
                    .collect();
                let audit_persisted = state.audit_log_path.is_some() && !st.audit_write_failed;
                let chain_hex = hex_encode(&st.audit_chain_sha256);
                let json = format!(
                    "{{\"firewall\":\"SSPJ-Proxy-v1\",\"halted\":{halted},\"cursor\":{cursor},\"audit_persisted\":{audit_persisted},\"audit_corrupt_lines_skipped\":{},\"audit_chain_sha256\":\"{chain_hex}\",\"total_requests\":{},\"ntp2_packed\":{},\"ntp2_verified\":{},\"ntp2_rejected\":{},\"sspj_vectors_sanitized\":{},\"ollama_requests_intercepted\":{},\"wire_bytes_saved\":{},\"recent_events\":[{}]}}",
                    st.audit_corrupt_lines_skipped,
                    st.total_requests,
                    st.ntp2_packed,
                    st.ntp2_verified,
                    st.ntp2_rejected,
                    st.sspj_vectors_sanitized,
                    st.ollama_requests_intercepted,
                    st.wire_bytes_saved,
                    evs.join(",")
                );
                http_json_response_ext("200 OK", "Audit-Log-v1", &json, allowed_origin, &cursor_hdr)
            }
        };
    }

    // GAP-09: Fail closed with 503 on all relay/pack/unpack/compute/session operations while halted.
    if state.is_halted() && is_operational_route(method, route_path) {
        state.record_audit(
            config,
            route_path,
            "HALTED_REJECTED",
            0,
            0,
            503,
            elapsed_ms(started_at),
            "request rejected while proxy halted".to_string(),
            "halted_reject",
        );
        return http_json_response_ext(
            "503 Service Unavailable",
            "Proxy-Halted",
            "{\"error\":\"proxy_halted\",\"halted\":true}",
            allowed_origin,
            "",
        );
    }

    let path = route_path;

    if method == "POST" && path == "/v2/ntp02-pack" {
        let key = match resolve_ntp02_key(config) {
            Ok(k) => k,
            Err(e) => {
                return http_json_response_ext("403 Forbidden", "Ref-Key-Disabled", &format!("{{\"error\":\"{}\"}}", json_escape(e)), allowed_origin, "");
            }
        };
        let obj = match parse_json_object(body) {
            Ok(o) => o,
            Err(e) => {
                return http_json_response_ext("400 Bad Request", "NTPv0.2-Bad-JSON", &format!("{{\"error\":\"{}\"}}", json_escape(&e)), allowed_origin, "");
            }
        };
        let kid = match json_opt_u16(&obj, "kid") {
            Ok(Some(v)) => v,
            Ok(None) => DEFAULT_NTP02_KEY_ID,
            Err(e) => {
                return http_json_response_ext("400 Bad Request", "NTPv0.2-Bad-JSON", &format!("{{\"error\":\"{}\"}}", json_escape(&e)), allowed_origin, "");
            }
        };
        let nums = match json_opt_float_vector(&obj, &["thought", "vector"], 64) {
            Ok(Some(v)) => v,
            Ok(None) => (0..64).map(|i| ((i as f64) * 0.23).cos()).collect(),
            Err(e) => {
                return http_json_response_ext("400 Bad Request", "NTPv0.2-Bad-JSON", &format!("{{\"error\":\"{}\"}}", json_escape(&e)), allowed_origin, "");
            }
        };
        let explicit_seq = match json_opt_u64(&obj, "seq_nonce") {
            Ok(s) => s,
            Err(e) => {
                return http_json_response_ext("400 Bad Request", "NTPv0.2-Bad-JSON", &format!("{{\"error\":\"{}\"}}", json_escape(&e)), allowed_origin, "");
            }
        };
        let seq = match explicit_seq {
            Some(s) => s,
            None => match state.replay.lock() {
                Ok(mut st) => {
                    st.v02_send_seq += 1;
                    let next = st.v02_send_seq;
                    if let Some(p) = state.counter_state_path.as_deref() {
                        if let Err(e) = st.save(p) {
                            return http_json_response_ext(
                                "500 Internal Server Error",
                                "State-Persist-Failed",
                                &format!("{{\"error\":\"{}\"}}", json_escape(&e)),
                                allowed_origin,
                                "",
                            );
                        }
                    }
                    next
                }
                Err(_) => {
                    return http_json_response_ext("500 Internal Server Error", "Replay-Lock-Poisoned", "{\"error\":\"replay lock poisoned\"}", allowed_origin, "");
                }
            },
        };
        match ntp02_pack_frame(&nums[..64], &key, kid, seq, DEFAULT_BASIS_DESCRIPTOR) {
            Ok(frame) => {
                let Ok(red_x) = fmt_json_f64(256.0 / (frame.len() as f64), 2) else {
                    return http_json_response_ext("400 Bad Request", "NTPv0.2-Pack-Rejected", "{\"error\":\"non-finite floating-point overflow during computation\"}", allowed_origin, "");
                };
                let hex = hex_encode(&frame);
                state.record_audit(
                    config,
                    "/v2/ntp02-pack",
                    "SIGNED_76B_HMAC_SHA256",
                    frame.len(),
                    256_u64.saturating_sub(frame.len() as u64),
                    200,
                    elapsed_ms(started_at),
                    format!("kid={kid} seq={seq} 76B NTPv0.2"),
                    "pack",
                );
                let json = format!(
                    "{{\"protocol\":\"NTP-frame-v0.2\",\"wire_version\":\"0x03\",\"mac\":\"HMAC-SHA-256-128\",\"kid\":{},\"seq_nonce\":{},\"ntp02_wire_bytes\":{},\"raw_bytes\":256,\"wire_reduction_x\":{red_x},\"frame_hex\":\"{}\"}}",
                    kid,
                    seq,
                    frame.len(),
                    hex
                );
                return http_json_response_ext("200 OK", "NTPv0.2-Signed-HMAC128", &json, allowed_origin, "");
            }
            Err(e) => {
                let json = format!("{{\"error\":\"{}\"}}", json_escape(&e));
                return http_json_response_ext("400 Bad Request", "NTPv0.2-Pack-Rejected", &json, allowed_origin, "");
            }
        }
    }

    if method == "POST" && path == "/v2/ntp02-verify-unpack" {
        let key = match resolve_ntp02_key(config) {
            Ok(k) => k,
            Err(e) => {
                return http_json_response_ext("403 Forbidden", "Ref-Key-Disabled", &format!("{{\"ntp02_verified\":false,\"error\":\"{}\"}}", json_escape(e)), allowed_origin, "");
            }
        };
        let obj = match parse_json_object(body) {
            Ok(o) => o,
            Err(e) => {
                return http_json_response_ext("400 Bad Request", "NTPv0.2-Bad-JSON", &format!("{{\"ntp02_verified\":false,\"error\":\"{}\"}}", json_escape(&e)), allowed_origin, "");
            }
        };
        let hex = match json_opt_str(&obj, "frame_hex") {
            Ok(Some(h)) => h,
            Ok(None) => {
                return http_json_response_ext("400 Bad Request", "NTPv0.2-Missing-Frame", "{\"ntp02_verified\":false,\"error\":\"missing frame_hex\"}", allowed_origin, "");
            }
            Err(e) => {
                return http_json_response_ext("400 Bad Request", "NTPv0.2-Bad-JSON", &format!("{{\"ntp02_verified\":false,\"error\":\"{}\"}}", json_escape(&e)), allowed_origin, "");
            }
        };
        let res = match hex_decode(hex) {
            Ok(bytes) => {
                if let Ok(mut st) = state.replay.lock() {
                    let verified = ntp02_verify_and_unpack(
                        &bytes,
                        DEFAULT_NTP02_KEY_ID,
                        &key,
                        DEFAULT_BASIS_DESCRIPTOR,
                        Some(&mut st.v02_window),
                    );
                    if verified.is_ok() {
                        if let Some(p) = state.counter_state_path.as_deref() {
                            if let Err(e) = st.save(p) {
                                return http_json_response_ext(
                                    "500 Internal Server Error",
                                    "State-Persist-Failed",
                                    &format!("{{\"ntp02_verified\":false,\"error\":\"{}\"}}", json_escape(&e)),
                                    allowed_origin,
                                    "",
                                );
                            }
                        }
                    }
                    verified
                } else {
                    Err("replay lock poisoned".to_string())
                }
            }
            Err(e) => Err(e),
        };
        match res {
            Ok(unp) => {
                let Ok(ir) = fmt_json_f32_slice(&unp.bulk_ir_state, 6) else {
                    return http_json_response_ext("400 Bad Request", "NTPv0.2-Rejected", "{\"ntp02_verified\":false,\"error\":\"non-finite bulk_ir_state\"}", allowed_origin, "");
                };
                state.record_audit(
                    config,
                    "/v2/ntp02-verify-unpack",
                    "VERIFIED_HMAC128_FRESH",
                    76,
                    0,
                    200,
                    elapsed_ms(started_at),
                    format!("kid={} seq={} basis=0x{:016x}", unp.kid, unp.seq_nonce, unp.basis_id),
                    "verify_ok",
                );
                let json = format!(
                    "{{\"ntp02_verified\":true,\"kid\":{},\"seq_nonce\":{},\"basis_id\":\"0x{:016x}\",\"phase_commit\":\"0x{:016x}\",\"claimed_10layer_mask\":\"0x{:04x}\",\"witness_semantics\":\"sender_claim_not_remote_attestation\",\"bulk_ir_state\":[{ir}]}}",
                    unp.kid, unp.seq_nonce, unp.basis_id, unp.phase_commit, unp.claimed_10layer_mask
                );
                return http_json_response_ext("200 OK", "NTPv0.2-Verified", &json, allowed_origin, "");
            }
            Err(err_msg) => {
                state.record_audit(config, "/v2/ntp02-verify-unpack", "REJECTED", hex.len() / 2, 0, 400, elapsed_ms(started_at), err_msg.clone(), "verify_err");
                let json = format!("{{\"ntp02_verified\":false,\"error\":\"{}\"}}", json_escape(&err_msg));
                return http_json_response_ext("400 Bad Request", "NTPv0.2-Rejected", &json, allowed_origin, "");
            }
        }
    }

    if method == "POST" && path == "/v2/ntp03-pack" {
        let ikm = match resolve_ntp03_ikm(config) {
            Ok(k) => k,
            Err(e) => {
                return http_json_response_ext("403 Forbidden", "Ref-Key-Disabled", &format!("{{\"error\":\"{}\"}}", json_escape(e)), allowed_origin, "");
            }
        };
        let obj = match parse_json_object(body) {
            Ok(o) => o,
            Err(e) => {
                return http_json_response_ext("400 Bad Request", "NTPv0.3-Bad-JSON", &format!("{{\"error\":\"{}\"}}", json_escape(&e)), allowed_origin, "");
            }
        };
        let kid = match json_opt_u16(&obj, "kid") {
            Ok(Some(v)) => v,
            Ok(None) => DEFAULT_NTP03_KEY_ID,
            Err(e) => {
                return http_json_response_ext("400 Bad Request", "NTPv0.3-Bad-JSON", &format!("{{\"error\":\"{}\"}}", json_escape(&e)), allowed_origin, "");
            }
        };
        let nums = match json_opt_float_vector(&obj, &["thought", "vector"], 64) {
            Ok(Some(v)) => v,
            Ok(None) => (0..64).map(|i| ((i as f64) * 0.23).cos()).collect(),
            Err(e) => {
                return http_json_response_ext("400 Bad Request", "NTPv0.3-Bad-JSON", &format!("{{\"error\":\"{}\"}}", json_escape(&e)), allowed_origin, "");
            }
        };
        let explicit_seq = match json_opt_u64(&obj, "seq_nonce") {
            Ok(s) => s,
            Err(e) => {
                return http_json_response_ext("400 Bad Request", "NTPv0.3-Bad-JSON", &format!("{{\"error\":\"{}\"}}", json_escape(&e)), allowed_origin, "");
            }
        };
        let seq = match explicit_seq {
            Some(s) => s,
            None => match state.replay.lock() {
                Ok(mut st) => {
                    st.v03_send_seq += 1;
                    let next = st.v03_send_seq;
                    if let Some(p) = state.counter_state_path.as_deref() {
                        if let Err(e) = st.save(p) {
                            return http_json_response_ext(
                                "500 Internal Server Error",
                                "State-Persist-Failed",
                                &format!("{{\"error\":\"{}\"}}", json_escape(&e)),
                                allowed_origin,
                                "",
                            );
                        }
                    }
                    next
                }
                Err(_) => {
                    return http_json_response_ext("500 Internal Server Error", "Replay-Lock-Poisoned", "{\"error\":\"replay lock poisoned\"}", allowed_origin, "");
                }
            },
        };
        match ntp03_pack_frame(&nums[..64], &ikm, kid, seq, DEFAULT_BASIS_DESCRIPTOR) {
            Ok(frame) => {
                state.record_audit(
                    config,
                    "/v2/ntp03-pack",
                    "SEALED_76B_CHACHA20_POLY1305",
                    frame.len(),
                    256_u64.saturating_sub(frame.len() as u64),
                    200,
                    elapsed_ms(started_at),
                    format!("kid={kid} seq={seq} 76B NTPv0.3 AEAD"),
                    "pack",
                );
                let json = format!(
                    "{{\"protocol\":\"NTP-frame-v0.3\",\"wire_version\":\"0x04\",\"aead\":\"ChaCha20-Poly1305 (RFC 8439)\",\"kdf\":\"HKDF-SHA-256 (RFC 5869)\",\"kid\":{},\"seq_nonce\":{},\"ntp03_wire_bytes\":{},\"frame_hex\":\"{}\"}}",
                    kid,
                    seq,
                    frame.len(),
                    hex_encode(&frame)
                );
                return http_json_response_ext("200 OK", "NTPv0.3-Sealed-AEAD", &json, allowed_origin, "");
            }
            Err(e) => {
                let json = format!("{{\"error\":\"{}\"}}", json_escape(&e));
                return http_json_response_ext("400 Bad Request", "NTPv0.3-Pack-Rejected", &json, allowed_origin, "");
            }
        }
    }

    if method == "POST" && path == "/v2/ntp03-verify-unpack" {
        let ikm = match resolve_ntp03_ikm(config) {
            Ok(k) => k,
            Err(e) => {
                return http_json_response_ext("403 Forbidden", "Ref-Key-Disabled", &format!("{{\"ntp03_verified\":false,\"error\":\"{}\"}}", json_escape(e)), allowed_origin, "");
            }
        };
        let obj = match parse_json_object(body) {
            Ok(o) => o,
            Err(e) => {
                return http_json_response_ext("400 Bad Request", "NTPv0.3-Bad-JSON", &format!("{{\"ntp03_verified\":false,\"error\":\"{}\"}}", json_escape(&e)), allowed_origin, "");
            }
        };
        let hex = match json_opt_str(&obj, "frame_hex") {
            Ok(Some(h)) => h,
            Ok(None) => {
                return http_json_response_ext("400 Bad Request", "NTPv0.3-Missing-Frame", "{\"ntp03_verified\":false,\"error\":\"missing frame_hex\"}", allowed_origin, "");
            }
            Err(e) => {
                return http_json_response_ext("400 Bad Request", "NTPv0.3-Bad-JSON", &format!("{{\"ntp03_verified\":false,\"error\":\"{}\"}}", json_escape(&e)), allowed_origin, "");
            }
        };
        let res = match hex_decode(hex) {
            Ok(bytes) => {
                if let Ok(mut st) = state.replay.lock() {
                    let verified = ntp03_verify_and_unpack(
                        &bytes,
                        DEFAULT_NTP03_KEY_ID,
                        &ikm,
                        DEFAULT_BASIS_DESCRIPTOR,
                        Some(&mut st.v03_window),
                    );
                    if verified.is_ok() {
                        if let Some(p) = state.counter_state_path.as_deref() {
                            if let Err(e) = st.save(p) {
                                return http_json_response_ext(
                                    "500 Internal Server Error",
                                    "State-Persist-Failed",
                                    &format!("{{\"ntp03_verified\":false,\"error\":\"{}\"}}", json_escape(&e)),
                                    allowed_origin,
                                    "",
                                );
                            }
                        }
                    }
                    verified
                } else {
                    Err("replay lock poisoned".to_string())
                }
            }
            Err(e) => Err(e),
        };
        match res {
            Ok(unp) => {
                let Ok(ir) = fmt_json_f32_slice(&unp.bulk_ir_state, 6) else {
                    return http_json_response_ext("400 Bad Request", "NTPv0.3-Rejected", "{\"ntp03_verified\":false,\"error\":\"non-finite bulk_ir_state\"}", allowed_origin, "");
                };
                state.record_audit(
                    config,
                    "/v2/ntp03-verify-unpack",
                    "DECRYPTED_AEAD_FRESH",
                    76,
                    0,
                    200,
                    elapsed_ms(started_at),
                    format!("kid={} seq={} basis=0x{:016x}", unp.kid, unp.seq_nonce, unp.basis_id),
                    "verify_ok",
                );
                let json = format!(
                    "{{\"ntp03_verified\":true,\"kid\":{},\"seq_nonce\":{},\"basis_id\":\"0x{:016x}\",\"bulk_ir_state\":[{ir}]}}",
                    unp.kid, unp.seq_nonce, unp.basis_id
                );
                return http_json_response_ext("200 OK", "NTPv0.3-Decrypted", &json, allowed_origin, "");
            }
            Err(err_msg) => {
                state.record_audit(config, "/v2/ntp03-verify-unpack", "REJECTED", hex.len() / 2, 0, 400, elapsed_ms(started_at), err_msg.clone(), "verify_err");
                let json = format!("{{\"ntp03_verified\":false,\"error\":\"{}\"}}", json_escape(&err_msg));
                return http_json_response_ext("400 Bad Request", "NTPv0.3-Rejected", &json, allowed_origin, "");
            }
        }
    }

    if method == "POST" && path == "/v2/ntp04-handshake" {
        if config.pq_required {
            state.record_audit(config, "/v2/ntp04-handshake", "PQ_DOWNGRADE_REJECTED", 0, 0, 426, elapsed_ms(started_at), "server policy requires hybrid PQ handshake".to_string(), "verify_err");
            return http_json_response_ext(
                "426 Upgrade Required",
                "NTP-PQ-Required",
                "{\"handshake_ok\":false,\"pq_required\":true,\"error\":\"server policy requires POST /v2/ntp-pq-handshake (X25519+ML-KEM-768 with signed prekey); v0.4 handshake disabled\"}",
                allowed_origin,
                "",
            );
        }
        let obj = match parse_json_object(body) {
            Ok(o) => o,
            Err(e) => {
                return http_json_response_ext(
                    "400 Bad Request",
                    "NTPv0.4-Bad-JSON",
                    &format!("{{\"handshake_ok\":false,\"error\":\"{}\"}}", json_escape(&e)),
                    allowed_origin,
                    "",
                );
            }
        };
        match json_opt_bool(&obj, "require_pq") {
            Ok(Some(true)) => {
                state.record_audit(config, "/v2/ntp04-handshake", "PQ_DOWNGRADE_REJECTED", 0, 0, 426, elapsed_ms(started_at), "client require_pq=true sent to v0.4 handshake".to_string(), "verify_err");
                return http_json_response_ext(
                    "426 Upgrade Required",
                    "NTP-PQ-Required",
                    "{\"handshake_ok\":false,\"pq_required\":true,\"error\":\"client requested require_pq=true; use POST /v2/ntp-pq-handshake\"}",
                    allowed_origin,
                    "",
                );
            }
            Ok(_) => {}
            Err(e) => {
                return http_json_response_ext(
                    "400 Bad Request",
                    "NTPv0.4-Bad-Hello",
                    &format!("{{\"handshake_ok\":false,\"error\":\"{}\"}}", json_escape(&e)),
                    allowed_origin,
                    "",
                );
            }
        }
        let requested_key = match extract_session_key(&headers, &obj) {
            Ok(k) => k,
            Err(e) => {
                return http_json_response_ext(
                    "400 Bad Request",
                    "NTPv0.4-Bad-Session-Id",
                    &format!("{{\"handshake_ok\":false,\"error\":\"{}\"}}", json_escape(&e)),
                    allowed_origin,
                    "",
                );
            }
        };
        let (cp_hex, cn_hex) = match (json_opt_str(&obj, "c_pub_hex"), json_opt_str(&obj, "c_nonce_hex")) {
            (Ok(Some(p)), Ok(Some(n))) => (p, n),
            (Err(e), _) | (_, Err(e)) => {
                return http_json_response_ext(
                    "400 Bad Request",
                    "NTPv0.4-Bad-Hello",
                    &format!("{{\"handshake_ok\":false,\"error\":\"{}\"}}", json_escape(&e)),
                    allowed_origin,
                    "",
                );
            }
            _ => {
                return http_json_response_ext(
                    "400 Bad Request",
                    "NTPv0.4-Bad-Hello",
                    "{\"handshake_ok\":false,\"error\":\"missing c_pub_hex or c_nonce_hex\"}",
                    allowed_origin,
                    "",
                );
            }
        };
        let (Ok(cp_v), Ok(cn_v)) = (hex_decode(cp_hex), hex_decode(cn_hex)) else {
            return http_json_response_ext("400 Bad Request", "NTPv0.4-Bad-Hex", "{\"handshake_ok\":false,\"error\":\"invalid hex\"}", allowed_origin, "");
        };
        if cp_v.len() != 32 || cn_v.len() != 32 {
            return http_json_response_ext("400 Bad Request", "NTPv0.4-Bad-Len", "{\"handshake_ok\":false,\"error\":\"c_pub and c_nonce must be 32 bytes\"}", allowed_origin, "");
        }
        let mut c_pub = [0u8; 32];
        c_pub.copy_from_slice(&cp_v);
        let mut c_nonce = [0u8; 32];
        c_nonce.copy_from_slice(&cn_v);
        let (psk, allow_unauth) = match resolve_ntp04_psk(config) {
            Ok(pair) => pair,
            Err((status, tag, msg)) => {
                return http_json_response_ext(
                    status,
                    tag,
                    &format!("{{\"handshake_ok\":false,\"error\":\"{}\"}}", json_escape(&msg)),
                    allowed_origin,
                    "",
                );
            }
        };
        match Ntp04Session::server_accept_client_hello_with_policy(
            &c_pub,
            &c_nonce,
            DEFAULT_BASIS_DESCRIPTOR,
            &psk,
            allow_unauth,
        ) {
            Ok((sess, tr)) => {
                let auth_label = if tr.auth_mode == 1 { "PSK-bound" } else { "unauthenticated-ephemeral" };
                let has_explicit_key = requested_key.is_some();
                let session_key = requested_key.unwrap_or_else(|| tr.session_id.to_string());
                {
                    let Ok(mut sessions) = state.ntp04_sessions.lock() else {
                        return http_json_response_ext(
                            "500 Internal Server Error",
                            "Session-Lock-Poisoned",
                            "{\"handshake_ok\":false,\"error\":\"session lock poisoned\"}",
                            allowed_origin,
                            "",
                        );
                    };
                    if sessions.contains_key(&session_key) {
                        state.record_audit(config, "/v2/ntp04-handshake", "SESSION_EXISTS", 0, 0, 409, elapsed_ms(started_at), format!("key={session_key}"), "verify_err");
                        return http_json_response_ext(
                            "409 Conflict",
                            "NTPv0.4-Session-Exists",
                            "{\"handshake_ok\":false,\"error\":\"session_id already active; cannot overwrite existing session\"}",
                            allowed_origin,
                            "",
                        );
                    }
                    if !has_explicit_key && sessions.values().any(|s| s.session.session_id == tr.session_id) {
                        return http_json_response_ext(
                            "409 Conflict",
                            "NTPv0.4-Session-Collision",
                            "{\"handshake_ok\":false,\"error\":\"derived session_id collided with active session; retry handshake\"}",
                            allowed_origin,
                            "",
                        );
                    }
                    if sessions.len() >= config.max_ntp04_sessions {
                        return http_json_response_ext(
                            "503 Service Unavailable",
                            "NTPv0.4-Session-Limit",
                            "{\"handshake_ok\":false,\"error\":\"max active NTP v0.4 sessions reached\"}",
                            allowed_origin,
                            "",
                        );
                    }
                    if let Err(e) = save_ntp04_counter_state(state, &session_key, &sess) {
                        return http_json_response_ext(
                            "500 Internal Server Error",
                            "State-Persist-Failed",
                            &format!("{{\"handshake_ok\":false,\"error\":\"{}\"}}", json_escape(&e)),
                            allowed_origin,
                            "",
                        );
                    }
                    sessions.insert(
                        session_key.clone(),
                        ManagedNtp04Session {
                            session: sess,
                            confirmed: false,
                            expected_c_confirm: tr.c_confirm,
                        },
                    );
                }
                state.record_audit(
                    config,
                    "/v2/ntp04-handshake",
                    "X25519_AWAITING_C_CONFIRM",
                    64,
                    0,
                    200,
                    elapsed_ms(started_at),
                    format!("key={session_key} sid={} auth={auth_label} pending=c_confirm", tr.session_id),
                    "pack",
                );
                let json = format!(
                    "{{\"handshake_ok\":true,\"confirmed\":false,\"c_confirm_required\":true,\"confirm_endpoint\":\"/v2/ntp04-confirm\",\"protocol\":\"NTP-frame-v0.4\",\"wire_version\":\"0x05\",\"kex\":\"X25519 (RFC 7748)\",\"session_key\":\"{}\",\"session_id\":{},\"auth_mode\":\"{auth_label}\",\"basis_id\":\"0x{:016x}\",\"s_pub_hex\":\"{}\",\"s_nonce_hex\":\"{}\",\"s_confirm_hex\":\"{}\",\"transcript_hash_hex\":\"{}\"}}",
                    json_escape(&session_key),
                    tr.session_id,
                    tr.basis_id,
                    hex_encode(&tr.s_pub),
                    hex_encode(&tr.s_nonce),
                    hex_encode(&tr.s_confirm),
                    hex_encode(&tr.transcript_hash)
                );
                return http_json_response_ext("200 OK", "NTPv0.4-X25519-Pending-Confirm", &json, allowed_origin, "");
            }
            Err(e) => {
                state.record_audit(config, "/v2/ntp04-handshake", "REJECTED", 0, 0, 400, elapsed_ms(started_at), e.clone(), "verify_err");
                return http_json_response_ext(
                    "400 Bad Request",
                    "NTPv0.4-Handshake-Rejected",
                    &format!("{{\"handshake_ok\":false,\"error\":\"{}\"}}", json_escape(&e)),
                    allowed_origin,
                    "",
                );
            }
        }
    }

    // SSPJ-06: Mutual handshake verification (`c_confirm`) required before activating session.
    if method == "POST" && path == "/v2/ntp04-confirm" {
        let obj = match parse_json_object(body) {
            Ok(o) => o,
            Err(e) => {
                return http_json_response_ext(
                    "400 Bad Request",
                    "NTPv0.4-Bad-JSON",
                    &format!("{{\"confirmed\":false,\"error\":\"{}\"}}", json_escape(&e)),
                    allowed_origin,
                    "",
                );
            }
        };
        let session_key = match extract_session_key(&headers, &obj) {
            Ok(Some(k)) => k,
            Ok(None) => {
                return http_json_response_ext(
                    "400 Bad Request",
                    "NTPv0.4-Missing-Session",
                    "{\"confirmed\":false,\"error\":\"missing session_id (provide X-Neuralese-Session-Id header or session_id field)\"}",
                    allowed_origin,
                    "",
                );
            }
            Err(e) => {
                return http_json_response_ext(
                    "400 Bad Request",
                    "NTPv0.4-Bad-Session-Id",
                    &format!("{{\"confirmed\":false,\"error\":\"{}\"}}", json_escape(&e)),
                    allowed_origin,
                    "",
                );
            }
        };
        let cc_hex = match json_opt_str(&obj, "c_confirm_hex") {
            Ok(Some(h)) => h,
            Ok(None) => {
                state.record_audit(
                    config,
                    "/v2/ntp04-confirm",
                    "C_CONFIRM_MISSING",
                    0,
                    0,
                    403,
                    elapsed_ms(started_at),
                    format!("key={session_key} missing c_confirm_hex"),
                    "verify_err",
                );
                return http_json_response_ext(
                    "403 Forbidden",
                    "NTPv0.4-Confirm-Rejected",
                    "{\"confirmed\":false,\"error\":\"missing c_confirm_hex\"}",
                    allowed_origin,
                    "",
                );
            }
            Err(e) => {
                return http_json_response_ext(
                    "400 Bad Request",
                    "NTPv0.4-Bad-JSON",
                    &format!("{{\"confirmed\":false,\"error\":\"{}\"}}", json_escape(&e)),
                    allowed_origin,
                    "",
                );
            }
        };
        let c_confirm: [u8; 32] = match hex_decode(cc_hex) {
            Ok(bytes) if bytes.len() == 32 => {
                let mut arr = [0u8; 32];
                arr.copy_from_slice(&bytes);
                arr
            }
            _ => {
                state.record_audit(
                    config,
                    "/v2/ntp04-confirm",
                    "C_CONFIRM_INVALID",
                    0,
                    0,
                    403,
                    elapsed_ms(started_at),
                    format!("key={session_key} invalid c_confirm_hex"),
                    "verify_err",
                );
                return http_json_response_ext(
                    "403 Forbidden",
                    "NTPv0.4-Confirm-Rejected",
                    "{\"confirmed\":false,\"error\":\"invalid c_confirm_hex (expected 32-byte hex)\"}",
                    allowed_origin,
                    "",
                );
            }
        };
        let res = if let Ok(mut sessions) = state.ntp04_sessions.lock() {
            match sessions.get_mut(&session_key) {
                Some(entry) if entry.confirmed => Err(("409 Conflict", "session already confirmed".to_string())),
                Some(entry) => match Ntp04Session::verify_peer_confirm(&entry.expected_c_confirm, &c_confirm) {
                    Ok(()) => {
                        let persist = if let Some(base) = state.session_state_path.as_deref() {
                            ntp04_full_session_state_path(base, &session_key)
                                .and_then(|sp| entry.session.save_session_state(&sp, &session_key))
                        } else {
                            Ok(())
                        };
                        match persist {
                            Ok(()) => {
                                entry.confirmed = true;
                                zeroize_bytes(&mut entry.expected_c_confirm);
                                let auth_label = if entry.session.auth_mode == 1 {
                                    "PSK-bound"
                                } else {
                                    "unauthenticated-ephemeral"
                                };
                                Ok((entry.session.session_id, auth_label))
                            }
                            Err(e) => Err(("500 Internal Server Error", format!("session state persist failed: {e}"))),
                        }
                    }
                    Err(e) => Err(("403 Forbidden", e)),
                },
                None => Err(("404 Not Found", "unknown NTP v0.4 session_id".to_string())),
            }
        } else {
            Err(("500 Internal Server Error", "session lock poisoned".to_string()))
        };
        match res {
            Ok((sid, auth_label)) => {
                state.record_audit(
                    config,
                    "/v2/ntp04-confirm",
                    "X25519_SESSION_CONFIRMED",
                    32,
                    0,
                    200,
                    elapsed_ms(started_at),
                    format!("key={session_key} sid={sid} auth={auth_label}"),
                    "verify_ok",
                );
                let json = format!(
                    "{{\"confirmed\":true,\"status\":\"active\",\"session_key\":\"{}\",\"session_id\":{},\"auth_mode\":\"{auth_label}\"}}",
                    json_escape(&session_key),
                    sid
                );
                return http_json_response_ext("200 OK", "NTPv0.4-X25519-Confirmed", &json, allowed_origin, "");
            }
            Err((status, msg)) => {
                let code = if status.starts_with("403") {
                    403
                } else if status.starts_with("409") {
                    409
                } else if status.starts_with("404") {
                    404
                } else {
                    500
                };
                state.record_audit(
                    config,
                    "/v2/ntp04-confirm",
                    "C_CONFIRM_REJECTED",
                    32,
                    0,
                    code,
                    elapsed_ms(started_at),
                    format!("key={session_key} {msg}"),
                    "verify_err",
                );
                return http_json_response_ext(
                    status,
                    "NTPv0.4-Confirm-Rejected",
                    &format!("{{\"confirmed\":false,\"error\":\"{}\"}}", json_escape(&msg)),
                    allowed_origin,
                    "",
                );
            }
        }
    }

    if method == "POST" && path == "/v2/ntp-capabilities" {
        let psk_bound = matches!(config.psk_hex.as_deref(), Some(h) if !h.trim().is_empty());
        let v04_handshake_allowed = !config.pq_required;
        state.record_audit(
            config,
            "/v2/ntp-capabilities",
            "CAPABILITIES",
            0,
            0,
            200,
            elapsed_ms(started_at),
            format!("pq_required={} psk_bound={psk_bound}", config.pq_required),
            "verify_ok",
        );
        let json = format!(
            "{{\"protocol\":\"NTP-frame-v0.8\",\"frame_versions\":[\"0x05\",\"0x06\",\"0x07\",\"0x08\",\"0x09\"],\"proof_frames\":[{{\"wire_version\":\"0x06\",\"protocol\":\"NTP-frame-v0.5\",\"statement\":\"poseidon2_opening\"}},{{\"wire_version\":\"0x07\",\"protocol\":\"NTP-frame-v0.6\",\"statement\":\"opening_plus_sspj_mask\"}},{{\"wire_version\":\"0x08\",\"protocol\":\"NTP-frame-v0.7\",\"statement\":\"opening_plus_sspj_mask_plus_linear_field_payload\"}},{{\"wire_version\":\"0x09\",\"protocol\":\"NTP-frame-v0.8\",\"statement\":\"opening_plus_sspj_mask_plus_quantized_mera_payload\"}}],\"handshake_modes\":[\"x25519\",\"x25519+ml-kem-768\"],\"pq_required\":{},\"v04_handshake_allowed\":{v04_handshake_allowed},\"psk_bound\":{psk_bound},\"pq\":{{\"protocol\":\"NTP-PQ-Hybrid-v1\",\"kex\":\"X25519+ML-KEM-768\",\"prekey_signature\":\"ML-DSA-65\",\"prekey_bundle_bytes\":{PQ_PREKEY_BUNDLE_BYTES},\"offer_bytes\":{PQ_CLIENT_OFFER_BYTES},\"reply_bytes\":{PQ_SERVER_REPLY_BYTES}}}}}",
            config.pq_required
        );
        return http_json_response_ext("200 OK", "NTP-Capabilities", &json, allowed_origin, "");
    }

    if method == "POST" && path == "/v2/ntp-pq-prekey" {
        let now = (now_unix_ms() / 1000) as u64;
        let (bundle, bundle_bytes) = match state.pq_prekey.lock() {
            Ok(mut mgr) => {
                let rotated = match mgr.ensure_fresh(now) {
                    Ok(v) => v,
                    Err(e) => {
                        return http_json_response_ext(
                            "500 Internal Server Error",
                            "NTP-PQ-Prekey-Failed",
                            &format!("{{\"prekey_ok\":false,\"error\":\"{}\"}}", json_escape(&e)),
                            allowed_origin,
                            "",
                        );
                    }
                };
                if rotated {
                    if let Err(e) = persist_pq_prekey_state(state.pq_prekey_state_path.as_deref(), &mgr) {
                        return http_json_response_ext(
                            "500 Internal Server Error",
                            "NTP-PQ-Prekey-Failed",
                            &format!("{{\"prekey_ok\":false,\"error\":\"{}\"}}", json_escape(&e)),
                            allowed_origin,
                            "",
                        );
                    }
                }
                let bundle = mgr.active_bundle().clone();
                match bundle.to_bytes() {
                    Ok(bytes) => (bundle, bytes),
                    Err(e) => {
                        return http_json_response_ext(
                            "500 Internal Server Error",
                            "NTP-PQ-Prekey-Failed",
                            &format!("{{\"prekey_ok\":false,\"error\":\"{}\"}}", json_escape(&e)),
                            allowed_origin,
                            "",
                        );
                    }
                }
            }
            Err(_) => {
                return http_json_response_ext(
                    "500 Internal Server Error",
                    "NTP-PQ-Prekey-Failed",
                    "{\"prekey_ok\":false,\"error\":\"prekey lock poisoned\"}",
                    allowed_origin,
                    "",
                );
            }
        };
        let json = format!(
            "{{\"protocol\":\"NTP-PQ-Hybrid-v1\",\"kex\":\"X25519+ML-KEM-768\",\"signature_algorithm\":\"ML-DSA-65\",\"prekey_id\":{},\"issued_unix\":{},\"expires_unix\":{},\"mlkem_ek_hex\":\"{}\",\"signing_public_key_hex\":\"{}\",\"signature_hex\":\"{}\",\"signing_key_fingerprint_hex\":\"{}\",\"bundle_hex\":\"{}\",\"basis_descriptor_hex\":\"{}\",\"psk_required\":true}}",
            bundle.prekey_id,
            bundle.issued_unix,
            bundle.expires_unix,
            hex_encode(&bundle.mlkem_ek),
            hex_encode(&bundle.signing_public_key),
            hex_encode(&bundle.signature),
            hex_encode(&bundle.signing_key_fingerprint()),
            hex_encode(&bundle_bytes),
            hex_encode(DEFAULT_BASIS_DESCRIPTOR)
        );
        return http_json_response_ext("200 OK", "NTP-PQ-Prekey", &json, allowed_origin, "");
    }

    if method == "POST" && path == "/v2/ntp-pq-handshake" {
        let obj = match parse_json_object(body) {
            Ok(o) => o,
            Err(e) => {
                return http_json_response_ext(
                    "400 Bad Request",
                    "NTP-PQ-Bad-JSON",
                    &format!("{{\"handshake_ok\":false,\"error\":\"{}\"}}", json_escape(&e)),
                    allowed_origin,
                    "",
                );
            }
        };
        let session_key = match extract_session_key(&headers, &obj) {
            Ok(Some(k)) => k,
            Ok(None) => {
                return http_json_response_ext("400 Bad Request", "NTP-PQ-Missing-Session", "{\"handshake_ok\":false,\"error\":\"missing session_id\"}", allowed_origin, "");
            }
            Err(e) => {
                return http_json_response_ext("400 Bad Request", "NTP-PQ-Bad-Session-Id", &format!("{{\"handshake_ok\":false,\"error\":\"{}\"}}", json_escape(&e)), allowed_origin, "");
            }
        };
        let prekey_id = match json_opt_u64(&obj, "prekey_id") {
            Ok(Some(v)) => v,
            Ok(None) => {
                return http_json_response_ext("400 Bad Request", "NTP-PQ-Missing-Prekey-Id", "{\"handshake_ok\":false,\"error\":\"missing prekey_id\"}", allowed_origin, "");
            }
            Err(e) => {
                return http_json_response_ext("400 Bad Request", "NTP-PQ-Bad-Prekey-Id", &format!("{{\"handshake_ok\":false,\"error\":\"{}\"}}", json_escape(&e)), allowed_origin, "");
            }
        };
        let (Ok(Some(cp_hex)), Ok(Some(cn_hex)), Ok(Some(ct_hex))) = (
            json_opt_str(&obj, "c_pub_hex"),
            json_opt_str(&obj, "c_nonce_hex"),
            json_opt_str(&obj, "mlkem_ct_hex"),
        ) else {
            return http_json_response_ext("400 Bad Request", "NTP-PQ-Bad-Hello", "{\"handshake_ok\":false,\"error\":\"missing c_pub_hex, c_nonce_hex or mlkem_ct_hex\"}", allowed_origin, "");
        };
        let (Ok(cp_v), Ok(cn_v), Ok(ct_v)) = (hex_decode(cp_hex), hex_decode(cn_hex), hex_decode(ct_hex)) else {
            return http_json_response_ext("400 Bad Request", "NTP-PQ-Bad-Hex", "{\"handshake_ok\":false,\"error\":\"invalid hex\"}", allowed_origin, "");
        };
        if cp_v.len() != 32 || cn_v.len() != 32 || ct_v.len() != crate::pq_hybrid::PQ_MLKEM768_CT_BYTES {
            return http_json_response_ext("400 Bad Request", "NTP-PQ-Bad-Len", "{\"handshake_ok\":false,\"error\":\"c_pub/c_nonce must be 32 bytes and mlkem_ct 1088 bytes\"}", allowed_origin, "");
        }
        let mut c_pub = [0u8; 32];
        c_pub.copy_from_slice(&cp_v);
        let mut c_nonce = [0u8; 32];
        c_nonce.copy_from_slice(&cn_v);
        let offer = PqHybridClientOffer { c_pub, c_nonce, mlkem_ct: ct_v };
        let (psk, _allow_unauth) = match resolve_ntp04_psk(config) {
            Ok(pair) => pair,
            Err((status, tag, msg)) => {
                return http_json_response_ext(status, tag, &format!("{{\"handshake_ok\":false,\"error\":\"{}\"}}", json_escape(&msg)), allowed_origin, "");
            }
        };
        let now = (now_unix_ms() / 1000) as u64;
        let (sess, reply, tr) = match state.pq_prekey.lock() {
            Ok(mut mgr) => {
                let rotated = match mgr.ensure_fresh(now) {
                    Ok(v) => v,
                    Err(e) => {
                        return http_json_response_ext("500 Internal Server Error", "NTP-PQ-Handshake-Rejected", &format!("{{\"handshake_ok\":false,\"error\":\"{}\"}}", json_escape(&e)), allowed_origin, "");
                    }
                };
                if rotated {
                    if let Err(e) = persist_pq_prekey_state(state.pq_prekey_state_path.as_deref(), &mgr) {
                        return http_json_response_ext("500 Internal Server Error", "NTP-PQ-Handshake-Rejected", &format!("{{\"handshake_ok\":false,\"error\":\"{}\"}}", json_escape(&e)), allowed_origin, "");
                    }
                }
                let active_id = mgr.active_bundle().prekey_id;
                if prekey_id != active_id {
                    return http_json_response_ext(
                        "409 Conflict",
                        "NTP-PQ-Stale-Prekey",
                        &format!(
                            "{{\"handshake_ok\":false,\"error\":\"prekey_id {prekey_id} is not the active unexpired prekey (active={active_id}); fetch /v2/ntp-pq-prekey again\"}}"
                        ),
                        allowed_origin,
                        "",
                    );
                }
                match mgr.accept_offer(prekey_id, &offer, DEFAULT_BASIS_DESCRIPTOR, &psk, now) {
                    Ok(v) => v,
                    Err(e) => {
                        return http_json_response_ext("400 Bad Request", "NTP-PQ-Handshake-Rejected", &format!("{{\"handshake_ok\":false,\"error\":\"{}\"}}", json_escape(&e)), allowed_origin, "");
                    }
                }
            }
            Err(_) => {
                return http_json_response_ext("500 Internal Server Error", "NTP-PQ-Handshake-Rejected", "{\"handshake_ok\":false,\"error\":\"prekey lock poisoned\"}", allowed_origin, "");
            }
        };
        let auth_label = if tr.auth_mode == 1 { "PSK-bound" } else { "unauth-ephemeral" };
        if let Ok(mut sessions) = state.ntp04_sessions.lock() {
            if sessions.contains_key(&session_key) {
                return http_json_response_ext("409 Conflict", "NTP-PQ-Session-Exists", "{\"handshake_ok\":false,\"error\":\"session_id already active\"}", allowed_origin, "");
            }
            if sessions.len() >= config.max_ntp04_sessions {
                return http_json_response_ext("503 Service Unavailable", "NTP-PQ-Session-Limit", "{\"handshake_ok\":false,\"error\":\"max active sessions reached\"}", allowed_origin, "");
            }
            if let Err(e) = save_ntp04_counter_state(state, &session_key, &sess) {
                return http_json_response_ext("500 Internal Server Error", "State-Persist-Failed", &format!("{{\"handshake_ok\":false,\"error\":\"{}\"}}", json_escape(&e)), allowed_origin, "");
            }
            sessions.insert(session_key.clone(), ManagedNtp04Session { session: sess, confirmed: false, expected_c_confirm: tr.c_confirm });
        } else {
            return http_json_response_ext("500 Internal Server Error", "NTP-PQ-Handshake-Rejected", "{\"handshake_ok\":false,\"error\":\"session lock poisoned\"}", allowed_origin, "");
        }
        state.record_audit(config, "/v2/ntp-pq-handshake", "PQ_HYBRID_AWAITING_C_CONFIRM", 0, 0, 200, elapsed_ms(started_at), format!("key={session_key} sid={} prekey_id={prekey_id} kex=X25519+ML-KEM-768", tr.session_id), "pack");
        let json = format!(
            "{{\"handshake_ok\":true,\"confirmed\":false,\"c_confirm_required\":true,\"confirm_endpoint\":\"/v2/ntp04-confirm\",\"protocol\":\"NTP-PQ-Hybrid-v1\",\"protocol_version\":\"NTP-PQ-Hybrid-v1\",\"pq_hybrid\":true,\"pq_required\":{},\"kex\":\"X25519+ML-KEM-768\",\"prekey_signature_algorithm\":\"ML-DSA-65\",\"prekey_id\":{prekey_id},\"session_key\":\"{}\",\"session_id\":{},\"auth_mode\":\"{auth_label}\",\"basis_id\":\"0x{:016x}\",\"s_pub_hex\":\"{}\",\"s_nonce_hex\":\"{}\",\"s_confirm_hex\":\"{}\",\"transcript_hash_hex\":\"{}\"}}",
            config.pq_required, json_escape(&session_key), tr.session_id, tr.basis_id, hex_encode(&reply.s_pub), hex_encode(&reply.s_nonce), hex_encode(&reply.s_confirm), hex_encode(&tr.transcript_hash)
        );
        return http_json_response_ext("200 OK", "NTP-PQ-Pending-Confirm", &json, allowed_origin, "");
    }

    if method == "POST" && path == "/v2/ntp-pq-rotate" {
        if let Err(e) = parse_json_object(body) {
            return http_json_response_ext("400 Bad Request", "NTP-PQ-Bad-JSON", &format!("{{\"rotated\":false,\"error\":\"{}\"}}", json_escape(&e)), allowed_origin, "");
        }
        let now = (now_unix_ms() / 1000) as u64;
        let (bundle, bundle_bytes) = match state.pq_prekey.lock() {
            Ok(mut mgr) => {
                if let Err(e) = mgr.rotate(now) {
                    return http_json_response_ext("500 Internal Server Error", "NTP-PQ-Rotate-Failed", &format!("{{\"rotated\":false,\"error\":\"{}\"}}", json_escape(&e)), allowed_origin, "");
                }
                if let Err(e) = persist_pq_prekey_state(state.pq_prekey_state_path.as_deref(), &mgr) {
                    return http_json_response_ext("500 Internal Server Error", "NTP-PQ-Rotate-Failed", &format!("{{\"rotated\":false,\"error\":\"{}\"}}", json_escape(&e)), allowed_origin, "");
                }
                let bundle = mgr.active_bundle().clone();
                match bundle.to_bytes() {
                    Ok(bytes) => (bundle, bytes),
                    Err(e) => {
                        return http_json_response_ext("500 Internal Server Error", "NTP-PQ-Rotate-Failed", &format!("{{\"rotated\":false,\"error\":\"{}\"}}", json_escape(&e)), allowed_origin, "");
                    }
                }
            }
            Err(_) => {
                return http_json_response_ext("500 Internal Server Error", "NTP-PQ-Rotate-Failed", "{\"rotated\":false,\"error\":\"prekey lock poisoned\"}", allowed_origin, "");
            }
        };
        state.record_audit(config, "/v2/ntp-pq-rotate", "PQ_PREKEY_ROTATED", 0, 0, 200, elapsed_ms(started_at), format!("prekey_id={} expires_unix={}", bundle.prekey_id, bundle.expires_unix), "pack");
        let json = format!(
            "{{\"rotated\":true,\"prekey_id\":{},\"issued_unix\":{},\"expires_unix\":{},\"signing_key_fingerprint_hex\":\"{}\",\"bundle_hex\":\"{}\"}}",
            bundle.prekey_id,
            bundle.issued_unix,
            bundle.expires_unix,
            hex_encode(&bundle.signing_key_fingerprint()),
            hex_encode(&bundle_bytes)
        );
        return http_json_response_ext("200 OK", "NTP-PQ-Rotated", &json, allowed_origin, "");
    }

    if method == "POST" && path == "/v2/ntp-pq-revoke" {
        let obj = match parse_json_object(body) {
            Ok(o) => o,
            Err(e) => {
                return http_json_response_ext("400 Bad Request", "NTP-PQ-Bad-JSON", &format!("{{\"revoked\":false,\"error\":\"{}\"}}", json_escape(&e)), allowed_origin, "");
            }
        };
        let requested_id = match json_opt_u64(&obj, "prekey_id") {
            Ok(v) => v,
            Err(e) => {
                return http_json_response_ext("400 Bad Request", "NTP-PQ-Bad-Prekey-Id", &format!("{{\"revoked\":false,\"error\":\"{}\"}}", json_escape(&e)), allowed_origin, "");
            }
        };
        let now = (now_unix_ms() / 1000) as u64;
        let (revoked_id, bundle, bundle_bytes) = match state.pq_prekey.lock() {
            Ok(mut mgr) => {
                let active_id = mgr.active_bundle().prekey_id;
                let target = requested_id.unwrap_or(active_id);
                if target != active_id {
                    return http_json_response_ext(
                        "409 Conflict",
                        "NTP-PQ-Stale-Prekey",
                        &format!("{{\"revoked\":false,\"error\":\"prekey_id {target} is not the active prekey (active={active_id})\"}}"),
                        allowed_origin,
                        "",
                    );
                }
                let (revoked_id, _new_id) = match mgr.revoke_and_rotate(target, now) {
                    Ok(v) => v,
                    Err(e) => {
                        return http_json_response_ext("400 Bad Request", "NTP-PQ-Revoke-Rejected", &format!("{{\"revoked\":false,\"error\":\"{}\"}}", json_escape(&e)), allowed_origin, "");
                    }
                };
                if let Err(e) = persist_pq_prekey_state(state.pq_prekey_state_path.as_deref(), &mgr) {
                    return http_json_response_ext("500 Internal Server Error", "NTP-PQ-Revoke-Failed", &format!("{{\"revoked\":false,\"error\":\"{}\"}}", json_escape(&e)), allowed_origin, "");
                }
                let bundle = mgr.active_bundle().clone();
                match bundle.to_bytes() {
                    Ok(bytes) => (revoked_id, bundle, bytes),
                    Err(e) => {
                        return http_json_response_ext("500 Internal Server Error", "NTP-PQ-Revoke-Failed", &format!("{{\"revoked\":false,\"error\":\"{}\"}}", json_escape(&e)), allowed_origin, "");
                    }
                }
            }
            Err(_) => {
                return http_json_response_ext("500 Internal Server Error", "NTP-PQ-Revoke-Failed", "{\"revoked\":false,\"error\":\"prekey lock poisoned\"}", allowed_origin, "");
            }
        };
        state.record_audit(config, "/v2/ntp-pq-revoke", "PQ_PREKEY_REVOKED", 0, 0, 200, elapsed_ms(started_at), format!("revoked_prekey_id={revoked_id} new_prekey_id={}", bundle.prekey_id), "pack");
        let json = format!(
            "{{\"revoked\":true,\"revoked_prekey_id\":{},\"prekey_id\":{},\"issued_unix\":{},\"expires_unix\":{},\"signing_key_fingerprint_hex\":\"{}\",\"bundle_hex\":\"{}\"}}",
            revoked_id,
            bundle.prekey_id,
            bundle.issued_unix,
            bundle.expires_unix,
            hex_encode(&bundle.signing_key_fingerprint()),
            hex_encode(&bundle_bytes)
        );
        return http_json_response_ext("200 OK", "NTP-PQ-Revoked", &json, allowed_origin, "");
    }

    if method == "POST" && path == "/v2/ntp04-pack" {
        let obj = match parse_json_object(body) {
            Ok(o) => o,
            Err(e) => {
                return http_json_response_ext(
                    "400 Bad Request",
                    "NTPv0.4-Bad-JSON",
                    &format!("{{\"error\":\"{}\"}}", json_escape(&e)),
                    allowed_origin,
                    "",
                );
            }
        };
        let session_key = match extract_session_key(&headers, &obj) {
            Ok(Some(k)) => k,
            Ok(None) => {
                return http_json_response_ext(
                    "400 Bad Request",
                    "NTPv0.4-Missing-Session",
                    "{\"error\":\"missing session_id (provide X-Neuralese-Session-Id header or session_id field)\"}",
                    allowed_origin,
                    "",
                );
            }
            Err(e) => {
                return http_json_response_ext(
                    "400 Bad Request",
                    "NTPv0.4-Bad-Session-Id",
                    &format!("{{\"error\":\"{}\"}}", json_escape(&e)),
                    allowed_origin,
                    "",
                );
            }
        };
        let nums = match json_opt_float_vector(&obj, &["thought", "vector"], 0) {
            Ok(Some(v)) => v,
            Ok(None) => (0..64).map(|i| ((i as f64) * 0.23).cos()).collect(),
            Err(e) => {
                return http_json_response_ext(
                    "400 Bad Request",
                    "NTPv0.4-Pack-Rejected",
                    &format!("{{\"error\":\"{}\"}}", json_escape(&e)),
                    allowed_origin,
                    "",
                );
            }
        };
        let res = if let Ok(mut sessions) = state.ntp04_sessions.lock() {
            match sessions.get_mut(&session_key) {
                Some(entry) if !entry.confirmed => Err((
                    "403 Forbidden",
                    "NTPv0.4-Confirm-Required",
                    "{\"error\":\"c_confirm required before session activation\",\"c_confirm_required\":true}".to_string(),
                )),
                Some(entry) => {
                    let sess = &mut entry.session;
                    match sess.pack_frame(&nums) {
                        Ok(f) => {
                            if let Err(e) = save_ntp04_session_state(state, &session_key, sess) {
                                return http_json_response_ext(
                                    "500 Internal Server Error",
                                    "State-Persist-Failed",
                                    &format!("{{\"error\":\"{}\"}}", json_escape(&e)),
                                    allowed_origin,
                                    "",
                                );
                            }
                            Ok((sess.session_id, sess.epoch, sess.send_seq, f))
                        }
                        Err(e) => Err((
                            "400 Bad Request",
                            "NTPv0.4-Pack-Rejected",
                            format!("{{\"error\":\"{}\"}}", json_escape(&e)),
                        )),
                    }
                }
                None => Err((
                    "404 Not Found",
                    "NTPv0.4-Pack-Rejected",
                    "{\"error\":\"unknown NTP v0.4 session_id\"}".to_string(),
                )),
            }
        } else {
            Err((
                "500 Internal Server Error",
                "NTPv0.4-Pack-Rejected",
                "{\"error\":\"session lock poisoned\"}".to_string(),
            ))
        };
        match res {
            Ok((sid, epoch, seq, frame)) => {
                state.record_audit(config, "/v2/ntp04-pack", "SEALED_76B_NTP04_S2C", frame.len(), 256_u64.saturating_sub(frame.len() as u64), 200, elapsed_ms(started_at), format!("key={session_key} sid={sid} ep={epoch} seq={seq}"), "pack");
                let json = format!(
                    "{{\"protocol\":\"NTP-frame-v0.4\",\"wire_version\":\"0x05\",\"session_key\":\"{}\",\"session_id\":{},\"epoch\":{},\"seq\":{},\"ntp04_wire_bytes\":{},\"frame_hex\":\"{}\"}}",
                    json_escape(&session_key), sid, epoch, seq, frame.len(), hex_encode(&frame)
                );
                return http_json_response_ext("200 OK", "NTPv0.4-Sealed-S2C", &json, allowed_origin, "");
            }
            Err((status, tag, body_json)) => {
                if status.starts_with("403") {
                    state.record_audit(config, "/v2/ntp04-pack", "C_CONFIRM_REQUIRED", 0, 0, 403, elapsed_ms(started_at), format!("key={session_key} unconfirmed session"), "verify_err");
                }
                return http_json_response_ext(status, tag, &body_json, allowed_origin, "");
            }
        }
    }

    if method == "POST" && path == "/v2/ntp04-verify-unpack" {
        let obj = match parse_json_object(body) {
            Ok(o) => o,
            Err(e) => {
                return http_json_response_ext(
                    "400 Bad Request",
                    "NTPv0.4-Bad-JSON",
                    &format!("{{\"ntp04_verified\":false,\"error\":\"{}\"}}", json_escape(&e)),
                    allowed_origin,
                    "",
                );
            }
        };
        let session_key = match extract_session_key(&headers, &obj) {
            Ok(Some(k)) => k,
            Ok(None) => {
                return http_json_response_ext(
                    "400 Bad Request",
                    "NTPv0.4-Missing-Session",
                    "{\"ntp04_verified\":false,\"error\":\"missing session_id (provide X-Neuralese-Session-Id header or session_id field)\"}",
                    allowed_origin,
                    "",
                );
            }
            Err(e) => {
                return http_json_response_ext(
                    "400 Bad Request",
                    "NTPv0.4-Bad-Session-Id",
                    &format!("{{\"ntp04_verified\":false,\"error\":\"{}\"}}", json_escape(&e)),
                    allowed_origin,
                    "",
                );
            }
        };
        let hex = match json_opt_str(&obj, "frame_hex") {
            Ok(Some(h)) => h,
            Ok(None) => {
                return http_json_response_ext("400 Bad Request", "NTPv0.4-Missing-Frame", "{\"ntp04_verified\":false,\"error\":\"missing frame_hex\"}", allowed_origin, "");
            }
            Err(e) => {
                return http_json_response_ext("400 Bad Request", "NTPv0.4-Bad-JSON", &format!("{{\"ntp04_verified\":false,\"error\":\"{}\"}}", json_escape(&e)), allowed_origin, "");
            }
        };
        let res = match hex_decode(hex) {
            Ok(bytes) => {
                if let Ok(mut sessions) = state.ntp04_sessions.lock() {
                    match sessions.get_mut(&session_key) {
                        Some(entry) if !entry.confirmed => Err((
                            "403 Forbidden",
                            "NTPv0.4-Confirm-Required",
                            "c_confirm required before session activation".to_string(),
                            true,
                        )),
                        Some(entry) => {
                            let sess = &mut entry.session;
                            match sess.verify_and_unpack(&bytes) {
                                Ok(unp) => {
                                    if let Err(e) = save_ntp04_session_state(state, &session_key, sess) {
                                        return http_json_response_ext(
                                            "500 Internal Server Error",
                                            "State-Persist-Failed",
                                            &format!("{{\"ntp04_verified\":false,\"error\":\"{}\"}}", json_escape(&e)),
                                            allowed_origin,
                                            "",
                                        );
                                    }
                                    Ok(unp)
                                }
                                Err(e) => Err(("400 Bad Request", "NTPv0.4-Rejected", e, false)),
                            }
                        }
                        None => Err(("404 Not Found", "NTPv0.4-Rejected", "unknown NTP v0.4 session_id".to_string(), false)),
                    }
                } else {
                    Err(("500 Internal Server Error", "NTPv0.4-Rejected", "session lock poisoned".to_string(), false))
                }
            }
            Err(e) => Err(("400 Bad Request", "NTPv0.4-Rejected", e, false)),
        };
        match res {
            Ok(unp) => {
                let Ok(ir) = fmt_json_f32_slice(&unp.bulk_ir_state, 6) else {
                    return http_json_response_ext("400 Bad Request", "NTPv0.4-Rejected", "{\"ntp04_verified\":false,\"error\":\"non-finite bulk_ir_state\"}", allowed_origin, "");
                };
                state.record_audit(config, "/v2/ntp04-verify-unpack", "DECRYPTED_NTP04_C2S", 76, 0, 200, elapsed_ms(started_at), format!("key={session_key} sid={} ep={} seq={}", unp.session_id, unp.epoch, unp.seq), "verify_ok");
                let json = format!(
                    "{{\"ntp04_verified\":true,\"session_key\":\"{}\",\"session_id\":{},\"epoch\":{},\"seq\":{},\"basis_id\":\"0x{:016x}\",\"bulk_ir_state\":[{ir}]}}",
                    json_escape(&session_key), unp.session_id, unp.epoch, unp.seq, unp.basis_id
                );
                return http_json_response_ext("200 OK", "NTPv0.4-Decrypted-C2S", &json, allowed_origin, "");
            }
            Err((status, tag, err_msg, confirm_req)) => {
                let code = if status.starts_with("403") {
                    403
                } else if status.starts_with("404") {
                    404
                } else if status.starts_with("500") {
                    500
                } else {
                    400
                };
                let verdict = if confirm_req { "C_CONFIRM_REQUIRED" } else { "REJECTED" };
                state.record_audit(config, "/v2/ntp04-verify-unpack", verdict, hex.len() / 2, 0, code, elapsed_ms(started_at), err_msg.clone(), "verify_err");
                let extra_field = if confirm_req { ",\"c_confirm_required\":true" } else { "" };
                return http_json_response_ext(
                    status,
                    tag,
                    &format!("{{\"ntp04_verified\":false,\"error\":\"{}\"{extra_field}}}", json_escape(&err_msg)),
                    allowed_origin,
                    "",
                );
            }
        }
    }

    if method == "POST" && path == "/v2/ntp05-pack" {
        let obj = match parse_json_object(body) {
            Ok(o) => o,
            Err(e) => {
                return http_json_response_ext(
                    "400 Bad Request",
                    "NTPv0.5-Bad-JSON",
                    &format!("{{\"error\":\"{}\"}}", json_escape(&e)),
                    allowed_origin,
                    "",
                );
            }
        };
        let session_key = match extract_session_key(&headers, &obj) {
            Ok(Some(k)) => k,
            Ok(None) => {
                return http_json_response_ext(
                    "400 Bad Request",
                    "NTPv0.5-Missing-Session",
                    "{\"error\":\"missing session_id (provide X-Neuralese-Session-Id header or session_id field)\"}",
                    allowed_origin,
                    "",
                );
            }
            Err(e) => {
                return http_json_response_ext(
                    "400 Bad Request",
                    "NTPv0.5-Bad-Session-Id",
                    &format!("{{\"error\":\"{}\"}}", json_escape(&e)),
                    allowed_origin,
                    "",
                );
            }
        };
        let nums = match json_opt_float_vector(&obj, &["thought", "vector"], 64) {
            Ok(Some(v)) if v.len() == 64 => v,
            Ok(Some(v)) => {
                return http_json_response_ext(
                    "400 Bad Request",
                    "NTPv0.5-Pack-Rejected",
                    &format!("{{\"error\":\"v0.5 requires exactly 64 coordinates, got {}\"}}", v.len()),
                    allowed_origin,
                    "",
                );
            }
            Ok(None) => {
                return http_json_response_ext(
                    "400 Bad Request",
                    "NTPv0.5-Missing-Vector",
                    "{\"error\":\"missing thought/vector with exactly 64 canonical coordinates\"}",
                    allowed_origin,
                    "",
                );
            }
            Err(e) => {
                return http_json_response_ext(
                    "400 Bad Request",
                    "NTPv0.5-Pack-Rejected",
                    &format!("{{\"error\":\"{}\"}}", json_escape(&e)),
                    allowed_origin,
                    "",
                );
            }
        };
        let mut vector = [0.0f64; NTP05_COORDS];
        vector.copy_from_slice(&nums);
        let res = if let Ok(mut sessions) = state.ntp04_sessions.lock() {
            match sessions.get_mut(&session_key) {
                Some(entry) if !entry.confirmed => Err((
                    "403 Forbidden",
                    "NTPv0.5-Confirm-Required",
                    "{\"error\":\"c_confirm required before session activation\",\"c_confirm_required\":true}".to_string(),
                )),
                Some(entry) => {
                    let sess = &mut entry.session;
                    match sess.pack_v05(&vector) {
                        Ok(f) => {
                            if let Err(e) = verify_v05_frame_proof(&f) {
                                return http_json_response_ext(
                                    "500 Internal Server Error",
                                    "NTPv0.5-Internal-Proof-Check",
                                    &format!("{{\"error\":\"{}\"}}", json_escape(&e)),
                                    allowed_origin,
                                    "",
                                );
                            }
                                    if let Err(e) = save_ntp04_session_state(state, &session_key, sess) {
                                        return http_json_response_ext(
                                            "500 Internal Server Error",
                                            "State-Persist-Failed",
                                            &format!("{{\"ntp04_verified\":false,\"error\":\"{}\"}}", json_escape(&e)),
                                            allowed_origin,
                                            "",
                                        );
                                    }
                            Ok((sess.session_id, sess.epoch, sess.send_seq, f))
                        }
                        Err(e) => Err((
                            "400 Bad Request",
                            "NTPv0.5-Pack-Rejected",
                            format!("{{\"error\":\"{}\"}}", json_escape(&e)),
                        )),
                    }
                }
                None => Err((
                    "404 Not Found",
                    "NTPv0.5-Pack-Rejected",
                    "{\"error\":\"unknown NTP v0.4/v0.5 session_id\"}".to_string(),
                )),
            }
        } else {
            Err((
                "500 Internal Server Error",
                "NTPv0.5-Pack-Rejected",
                "{\"error\":\"session lock poisoned\"}".to_string(),
            ))
        };
        match res {
            Ok((sid, epoch, seq, frame)) => {
                state.record_audit(config, "/v2/ntp05-pack", "SEALED_NTP05_S2C", frame.len(), 0, 200, elapsed_ms(started_at), format!("key={session_key} sid={sid} ep={epoch} seq={seq}"), "pack");
                let json = format!(
                    "{{\"protocol\":\"NTP-frame-v0.5\",\"wire_version\":\"0x06\",\"session_key\":\"{}\",\"session_id\":{},\"epoch\":{},\"seq\":{},\"ntp05_wire_bytes\":{},\"proof_verified\":true,\"frame_hex\":\"{}\"}}",
                    json_escape(&session_key), sid, epoch, seq, frame.len(), hex_encode(&frame)
                );
                return http_json_response_ext("200 OK", "NTPv0.5-Sealed-S2C", &json, allowed_origin, "");
            }
            Err((status, tag, body_json)) => {
                if status.starts_with("403") {
                    state.record_audit(config, "/v2/ntp05-pack", "C_CONFIRM_REQUIRED", 0, 0, 403, elapsed_ms(started_at), format!("key={session_key} unconfirmed session"), "verify_err");
                }
                return http_json_response_ext(status, tag, &body_json, allowed_origin, "");
            }
        }
    }

    if method == "POST" && path == "/v2/ntp05-verify-unpack" {
        let obj = match parse_json_object(body) {
            Ok(o) => o,
            Err(e) => {
                return http_json_response_ext(
                    "400 Bad Request",
                    "NTPv0.5-Bad-JSON",
                    &format!("{{\"ntp05_verified\":false,\"proof_verified\":false,\"error\":\"{}\"}}", json_escape(&e)),
                    allowed_origin,
                    "",
                );
            }
        };
        let session_key = match extract_session_key(&headers, &obj) {
            Ok(Some(k)) => k,
            Ok(None) => {
                return http_json_response_ext(
                    "400 Bad Request",
                    "NTPv0.5-Missing-Session",
                    "{\"ntp05_verified\":false,\"proof_verified\":false,\"error\":\"missing session_id (provide X-Neuralese-Session-Id header or session_id field)\"}",
                    allowed_origin,
                    "",
                );
            }
            Err(e) => {
                return http_json_response_ext(
                    "400 Bad Request",
                    "NTPv0.5-Bad-Session-Id",
                    &format!("{{\"ntp05_verified\":false,\"proof_verified\":false,\"error\":\"{}\"}}", json_escape(&e)),
                    allowed_origin,
                    "",
                );
            }
        };
        let hex = match json_opt_str(&obj, "frame_hex") {
            Ok(Some(h)) => h,
            Ok(None) => {
                return http_json_response_ext("400 Bad Request", "NTPv0.5-Missing-Frame", "{\"ntp05_verified\":false,\"proof_verified\":false,\"error\":\"missing frame_hex\"}", allowed_origin, "");
            }
            Err(e) => {
                return http_json_response_ext("400 Bad Request", "NTPv0.5-Bad-JSON", &format!("{{\"ntp05_verified\":false,\"proof_verified\":false,\"error\":\"{}\"}}", json_escape(&e)), allowed_origin, "");
            }
        };
        let max_frame_len = NTP05_FRAME_HEADER_LEN + MAX_NTP05_PROOF_BYTES + NTP05_TRAILER_LEN;
        let res = match hex_decode(hex) {
            Ok(bytes) => {
                if bytes.len() > max_frame_len {
                    Err(("400 Bad Request", "NTPv0.5-Proof-Too-Large", format!("v0.5 frame length {} exceeds bounded maximum {max_frame_len}", bytes.len()), false))
                } else if let Ok(mut sessions) = state.ntp04_sessions.lock() {
                    match sessions.get_mut(&session_key) {
                        Some(entry) if !entry.confirmed => Err((
                            "403 Forbidden",
                            "NTPv0.5-Confirm-Required",
                            "c_confirm required before session activation".to_string(),
                            true,
                        )),
                        Some(entry) => {
                            let sess = &mut entry.session;
                            match sess.verify_v05(&bytes) {
                                Ok(unp) => {
                                    if let Err(e) = save_ntp04_session_state(state, &session_key, sess) {
                                        return http_json_response_ext(
                                            "500 Internal Server Error",
                                            "State-Persist-Failed",
                                            &format!("{{\"ntp05_verified\":false,\"proof_verified\":false,\"error\":\"{}\"}}", json_escape(&e)),
                                            allowed_origin,
                                            "",
                                        );
                                    }
                                    Ok(unp)
                                }
                                Err(e) => Err(("400 Bad Request", "NTPv0.5-Rejected", e, false)),
                            }
                        }
                        None => Err(("404 Not Found", "NTPv0.5-Rejected", "unknown NTP v0.4/v0.5 session_id".to_string(), false)),
                    }
                } else {
                    Err(("500 Internal Server Error", "NTPv0.5-Rejected", "session lock poisoned".to_string(), false))
                }
            }
            Err(e) => Err(("400 Bad Request", "NTPv0.5-Rejected", e, false)),
        };
        match res {
            Ok(unp) => {
                let Ok(ir) = fmt_json_f32_slice(&unp.bulk_ir_state, 6) else {
                    return http_json_response_ext("400 Bad Request", "NTPv0.5-Rejected", "{\"ntp05_verified\":false,\"proof_verified\":false,\"error\":\"non-finite bulk_ir_state\"}", allowed_origin, "");
                };
                let mut commitment_bytes = [0u8; 32];
                for (idx, word) in unp.commitment.iter().enumerate() {
                    commitment_bytes[idx * 4..(idx + 1) * 4].copy_from_slice(&word.to_le_bytes());
                }
                state.record_audit(config, "/v2/ntp05-verify-unpack", "DECRYPTED_NTP05_C2S", 0, 0, 200, elapsed_ms(started_at), format!("key={session_key} sid={} ep={} seq={}", unp.context.session_id, unp.context.epoch, unp.context.seq), "verify_ok");
                let json = format!(
                    "{{\"ntp05_verified\":true,\"proof_verified\":true,\"wire_version\":\"0x06\",\"session_key\":\"{}\",\"session_id\":{},\"epoch\":{},\"seq\":{},\"basis_id\":\"0x{:016x}\",\"commitment_hex\":\"{}\",\"bulk_ir_state\":[{ir}]}}",
                    json_escape(&session_key), unp.context.session_id, unp.context.epoch, unp.context.seq, unp.context.basis_id, hex_encode(&commitment_bytes)
                );
                return http_json_response_ext("200 OK", "NTPv0.5-Decrypted-C2S", &json, allowed_origin, "");
            }
            Err((status, tag, err_msg, confirm_req)) => {
                let code = if status.starts_with("403") {
                    403
                } else if status.starts_with("404") {
                    404
                } else if status.starts_with("500") {
                    500
                } else {
                    400
                };
                let verdict = if confirm_req { "C_CONFIRM_REQUIRED" } else { "REJECTED" };
                state.record_audit(config, "/v2/ntp05-verify-unpack", verdict, hex.len() / 2, 0, code, elapsed_ms(started_at), err_msg.clone(), "verify_err");
                let extra_field = if confirm_req { ",\"c_confirm_required\":true" } else { "" };
                return http_json_response_ext(
                    status,
                    tag,
                    &format!("{{\"ntp05_verified\":false,\"proof_verified\":false,\"error\":\"{}\"{extra_field}}}", json_escape(&err_msg)),
                    allowed_origin,
                    "",
                );
            }
        }
    }


    if method == "POST" && path == "/v2/ntp06-pack" {
        let obj = match parse_json_object(body) {
            Ok(o) => o,
            Err(e) => {
                return http_json_response_ext(
                    "400 Bad Request",
                    "NTPv0.6-Bad-JSON",
                    &format!("{{\"error\":\"{}\"}}", json_escape(&e)),
                    allowed_origin,
                    "",
                );
            }
        };
        let session_key = match extract_session_key(&headers, &obj) {
            Ok(Some(k)) => k,
            Ok(None) => {
                return http_json_response_ext(
                    "400 Bad Request",
                    "NTPv0.6-Missing-Session",
                    "{\"error\":\"missing session_id (provide X-Neuralese-Session-Id header or session_id field)\"}",
                    allowed_origin,
                    "",
                );
            }
            Err(e) => {
                return http_json_response_ext(
                    "400 Bad Request",
                    "NTPv0.6-Bad-Session-Id",
                    &format!("{{\"error\":\"{}\"}}", json_escape(&e)),
                    allowed_origin,
                    "",
                );
            }
        };
        let nums = match json_opt_float_vector(&obj, &["thought", "vector"], 64) {
            Ok(Some(v)) if v.len() == 64 => v,
            Ok(Some(v)) => {
                return http_json_response_ext(
                    "400 Bad Request",
                    "NTPv0.6-Pack-Rejected",
                    &format!("{{\"error\":\"v0.6 requires exactly 64 coordinates, got {}\"}}", v.len()),
                    allowed_origin,
                    "",
                );
            }
            Ok(None) => {
                return http_json_response_ext(
                    "400 Bad Request",
                    "NTPv0.6-Missing-Vector",
                    "{\"error\":\"missing thought/vector with exactly 64 canonical coordinates\"}",
                    allowed_origin,
                    "",
                );
            }
            Err(e) => {
                return http_json_response_ext(
                    "400 Bad Request",
                    "NTPv0.6-Pack-Rejected",
                    &format!("{{\"error\":\"{}\"}}", json_escape(&e)),
                    allowed_origin,
                    "",
                );
            }
        };
        let mut vector = [0.0f64; NTP06_COORDS];
        vector.copy_from_slice(&nums);
        let res = if let Ok(mut sessions) = state.ntp04_sessions.lock() {
            match sessions.get_mut(&session_key) {
                Some(entry) if !entry.confirmed => Err((
                    "403 Forbidden",
                    "NTPv0.6-Confirm-Required",
                    "{\"error\":\"c_confirm required before session activation\",\"c_confirm_required\":true}".to_string(),
                )),
                Some(entry) => {
                    let sess = &mut entry.session;
                    match sess.pack_v06(&vector) {
                        Ok(f) => {
                            if let Err(e) = verify_v06_frame_proof(&f) {
                                return http_json_response_ext(
                                    "500 Internal Server Error",
                                    "NTPv0.6-Internal-Proof-Check",
                                    &format!("{{\"error\":\"{}\"}}", json_escape(&e)),
                                    allowed_origin,
                                    "",
                                );
                            }
                                    if let Err(e) = save_ntp04_session_state(state, &session_key, sess) {
                                        return http_json_response_ext(
                                            "500 Internal Server Error",
                                            "State-Persist-Failed",
                                            &format!("{{\"ntp04_verified\":false,\"error\":\"{}\"}}", json_escape(&e)),
                                            allowed_origin,
                                            "",
                                        );
                                    }
                            Ok((sess.session_id, sess.epoch, sess.send_seq, f))
                        }
                        Err(e) => Err((
                            "400 Bad Request",
                            "NTPv0.6-Pack-Rejected",
                            format!("{{\"error\":\"{}\"}}", json_escape(&e)),
                        )),
                    }
                }
                None => Err((
                    "404 Not Found",
                    "NTPv0.6-Pack-Rejected",
                    "{\"error\":\"unknown NTP v0.4/v0.6 session_id\"}".to_string(),
                )),
            }
        } else {
            Err((
                "500 Internal Server Error",
                "NTPv0.6-Pack-Rejected",
                "{\"error\":\"session lock poisoned\"}".to_string(),
            ))
        };
        match res {
            Ok((sid, epoch, seq, frame)) => {
                state.record_audit(config, "/v2/ntp06-pack", "SEALED_NTP06_S2C", frame.len(), 0, 200, elapsed_ms(started_at), format!("key={session_key} sid={sid} ep={epoch} seq={seq}"), "pack");
                let json = format!(
                    "{{\"protocol\":\"NTP-frame-v0.6\",\"wire_version\":\"0x08\",\"session_key\":\"{}\",\"session_id\":{},\"epoch\":{},\"seq\":{},\"ntp06_wire_bytes\":{},\"proof_verified\":true,\"frame_hex\":\"{}\"}}",
                    json_escape(&session_key), sid, epoch, seq, frame.len(), hex_encode(&frame)
                );
                return http_json_response_ext("200 OK", "NTPv0.6-Sealed-S2C", &json, allowed_origin, "");
            }
            Err((status, tag, body_json)) => {
                if status.starts_with("403") {
                    state.record_audit(config, "/v2/ntp06-pack", "C_CONFIRM_REQUIRED", 0, 0, 403, elapsed_ms(started_at), format!("key={session_key} unconfirmed session"), "verify_err");
                }
                return http_json_response_ext(status, tag, &body_json, allowed_origin, "");
            }
        }
    }

    if method == "POST" && path == "/v2/ntp06-verify-unpack" {
        let obj = match parse_json_object(body) {
            Ok(o) => o,
            Err(e) => {
                return http_json_response_ext(
                    "400 Bad Request",
                    "NTPv0.6-Bad-JSON",
                    &format!("{{\"ntp06_verified\":false,\"proof_verified\":false,\"error\":\"{}\"}}", json_escape(&e)),
                    allowed_origin,
                    "",
                );
            }
        };
        let session_key = match extract_session_key(&headers, &obj) {
            Ok(Some(k)) => k,
            Ok(None) => {
                return http_json_response_ext(
                    "400 Bad Request",
                    "NTPv0.6-Missing-Session",
                    "{\"ntp06_verified\":false,\"proof_verified\":false,\"error\":\"missing session_id (provide X-Neuralese-Session-Id header or session_id field)\"}",
                    allowed_origin,
                    "",
                );
            }
            Err(e) => {
                return http_json_response_ext(
                    "400 Bad Request",
                    "NTPv0.6-Bad-Session-Id",
                    &format!("{{\"ntp06_verified\":false,\"proof_verified\":false,\"error\":\"{}\"}}", json_escape(&e)),
                    allowed_origin,
                    "",
                );
            }
        };
        let hex = match json_opt_str(&obj, "frame_hex") {
            Ok(Some(h)) => h,
            Ok(None) => {
                return http_json_response_ext("400 Bad Request", "NTPv0.6-Missing-Frame", "{\"ntp06_verified\":false,\"proof_verified\":false,\"error\":\"missing frame_hex\"}", allowed_origin, "");
            }
            Err(e) => {
                return http_json_response_ext("400 Bad Request", "NTPv0.6-Bad-JSON", &format!("{{\"ntp06_verified\":false,\"proof_verified\":false,\"error\":\"{}\"}}", json_escape(&e)), allowed_origin, "");
            }
        };
        let max_frame_len = NTP06_FRAME_HEADER_LEN + MAX_NTP06_PROOF_BYTES + NTP06_TRAILER_LEN;
        let res = match hex_decode(hex) {
            Ok(bytes) => {
                if bytes.len() > max_frame_len {
                    Err(("400 Bad Request", "NTPv0.6-Proof-Too-Large", format!("v0.6 frame length {} exceeds bounded maximum {max_frame_len}", bytes.len()), false))
                } else if let Ok(mut sessions) = state.ntp04_sessions.lock() {
                    match sessions.get_mut(&session_key) {
                        Some(entry) if !entry.confirmed => Err((
                            "403 Forbidden",
                            "NTPv0.6-Confirm-Required",
                            "c_confirm required before session activation".to_string(),
                            true,
                        )),
                        Some(entry) => {
                            let sess = &mut entry.session;
                            match sess.verify_v06(&bytes) {
                                Ok(unp) => {
                                    if let Err(e) = save_ntp04_session_state(state, &session_key, sess) {
                                        return http_json_response_ext(
                                            "500 Internal Server Error",
                                            "State-Persist-Failed",
                                            &format!("{{\"ntp06_verified\":false,\"proof_verified\":false,\"error\":\"{}\"}}", json_escape(&e)),
                                            allowed_origin,
                                            "",
                                        );
                                    }
                                    Ok(unp)
                                }
                                Err(e) => Err(("400 Bad Request", "NTPv0.6-Rejected", e, false)),
                            }
                        }
                        None => Err(("404 Not Found", "NTPv0.6-Rejected", "unknown NTP v0.4/v0.6 session_id".to_string(), false)),
                    }
                } else {
                    Err(("500 Internal Server Error", "NTPv0.6-Rejected", "session lock poisoned".to_string(), false))
                }
            }
            Err(e) => Err(("400 Bad Request", "NTPv0.6-Rejected", e, false)),
        };
        match res {
            Ok(unp) => {
                let Ok(ir) = fmt_json_f32_slice(&unp.bulk_ir_state, 6) else {
                    return http_json_response_ext("400 Bad Request", "NTPv0.6-Rejected", "{\"ntp06_verified\":false,\"proof_verified\":false,\"error\":\"non-finite bulk_ir_state\"}", allowed_origin, "");
                };
                let mut commitment_bytes = [0u8; 32];
                for (idx, word) in unp.commitment.iter().enumerate() {
                    commitment_bytes[idx * 4..(idx + 1) * 4].copy_from_slice(&word.to_le_bytes());
                }
                state.record_audit(config, "/v2/ntp06-verify-unpack", "DECRYPTED_NTP06_C2S", 0, 0, 200, elapsed_ms(started_at), format!("key={session_key} sid={} ep={} seq={}", unp.context.session_id, unp.context.epoch, unp.context.seq), "verify_ok");
                let json = format!(
                    "{{\"ntp06_verified\":true,\"proof_verified\":true,\"wire_version\":\"0x08\",\"session_key\":\"{}\",\"session_id\":{},\"epoch\":{},\"seq\":{},\"basis_id\":\"0x{:016x}\",\"commitment_hex\":\"{}\",\"bulk_ir_state\":[{ir}]}}",
                    json_escape(&session_key), unp.context.session_id, unp.context.epoch, unp.context.seq, unp.context.basis_id, hex_encode(&commitment_bytes)
                );
                return http_json_response_ext("200 OK", "NTPv0.6-Decrypted-C2S", &json, allowed_origin, "");
            }
            Err((status, tag, err_msg, confirm_req)) => {
                let code = if status.starts_with("403") {
                    403
                } else if status.starts_with("404") {
                    404
                } else if status.starts_with("500") {
                    500
                } else {
                    400
                };
                let verdict = if confirm_req { "C_CONFIRM_REQUIRED" } else { "REJECTED" };
                state.record_audit(config, "/v2/ntp06-verify-unpack", verdict, hex.len() / 2, 0, code, elapsed_ms(started_at), err_msg.clone(), "verify_err");
                let extra_field = if confirm_req { ",\"c_confirm_required\":true" } else { "" };
                return http_json_response_ext(
                    status,
                    tag,
                    &format!("{{\"ntp06_verified\":false,\"proof_verified\":false,\"error\":\"{}\"{extra_field}}}", json_escape(&err_msg)),
                    allowed_origin,
                    "",
                );
            }
        }
    }

    if method == "POST" && path == "/v2/ntp07-pack" {
        let obj = match parse_json_object(body) {
            Ok(o) => o,
            Err(e) => {
                return http_json_response_ext(
                    "400 Bad Request",
                    "NTPv0.7-Bad-JSON",
                    &format!("{{\"error\":\"{}\"}}", json_escape(&e)),
                    allowed_origin,
                    "",
                );
            }
        };
        let session_key = match extract_session_key(&headers, &obj) {
            Ok(Some(k)) => k,
            Ok(None) => {
                return http_json_response_ext(
                    "400 Bad Request",
                    "NTPv0.7-Missing-Session",
                    "{\"error\":\"missing session_id (provide X-Neuralese-Session-Id header or session_id field)\"}",
                    allowed_origin,
                    "",
                );
            }
            Err(e) => {
                return http_json_response_ext(
                    "400 Bad Request",
                    "NTPv0.7-Bad-Session-Id",
                    &format!("{{\"error\":\"{}\"}}", json_escape(&e)),
                    allowed_origin,
                    "",
                );
            }
        };
        let nums = match json_opt_float_vector(&obj, &["thought", "vector"], 64) {
            Ok(Some(v)) if v.len() == 64 => v,
            Ok(Some(v)) => {
                return http_json_response_ext(
                    "400 Bad Request",
                    "NTPv0.7-Pack-Rejected",
                    &format!("{{\"error\":\"v0.7 requires exactly 64 coordinates, got {}\"}}", v.len()),
                    allowed_origin,
                    "",
                );
            }
            Ok(None) => {
                return http_json_response_ext(
                    "400 Bad Request",
                    "NTPv0.7-Missing-Vector",
                    "{\"error\":\"missing thought/vector with exactly 64 canonical coordinates\"}",
                    allowed_origin,
                    "",
                );
            }
            Err(e) => {
                return http_json_response_ext(
                    "400 Bad Request",
                    "NTPv0.7-Pack-Rejected",
                    &format!("{{\"error\":\"{}\"}}", json_escape(&e)),
                    allowed_origin,
                    "",
                );
            }
        };
        let mut vector = [0.0f64; NTP07_COORDS];
        vector.copy_from_slice(&nums);
        let res = if let Ok(mut sessions) = state.ntp04_sessions.lock() {
            match sessions.get_mut(&session_key) {
                Some(entry) if !entry.confirmed => Err((
                    "403 Forbidden",
                    "NTPv0.7-Confirm-Required",
                    "{\"error\":\"c_confirm required before session activation\",\"c_confirm_required\":true}".to_string(),
                )),
                Some(entry) => {
                    let sess = &mut entry.session;
                    match sess.pack_v07(&vector) {
                        Ok(f) => {
                                    if let Err(e) = save_ntp04_session_state(state, &session_key, sess) {
                                        return http_json_response_ext(
                                            "500 Internal Server Error",
                                            "State-Persist-Failed",
                                            &format!("{{\"ntp04_verified\":false,\"error\":\"{}\"}}", json_escape(&e)),
                                            allowed_origin,
                                            "",
                                        );
                                    }
                            Ok((sess.session_id, sess.epoch, sess.send_seq, f))
                        }
                        Err(e) => Err((
                            "400 Bad Request",
                            "NTPv0.7-Pack-Rejected",
                            format!("{{\"error\":\"{}\"}}", json_escape(&e)),
                        )),
                    }
                }
                None => Err((
                    "404 Not Found",
                    "NTPv0.7-Pack-Rejected",
                    "{\"error\":\"unknown NTP v0.4/v0.7 session_id\"}".to_string(),
                )),
            }
        } else {
            Err((
                "500 Internal Server Error",
                "NTPv0.7-Pack-Rejected",
                "{\"error\":\"session lock poisoned\"}".to_string(),
            ))
        };
        match res {
            Ok((sid, epoch, seq, frame)) => {
                state.record_audit(config, "/v2/ntp07-pack", "SEALED_NTP07_S2C", frame.len(), 0, 200, elapsed_ms(started_at), format!("key={session_key} sid={sid} ep={epoch} seq={seq}"), "pack");
                let json = format!(
                    "{{\"protocol\":\"NTP-frame-v0.7\",\"wire_version\":\"0x08\",\"session_key\":\"{}\",\"session_id\":{},\"epoch\":{},\"seq\":{},\"ntp07_wire_bytes\":{},\"proof_verified\":true,\"frame_hex\":\"{}\"}}",
                    json_escape(&session_key), sid, epoch, seq, frame.len(), hex_encode(&frame)
                );
                return http_json_response_ext("200 OK", "NTPv0.7-Sealed-S2C", &json, allowed_origin, "");
            }
            Err((status, tag, body_json)) => {
                if status.starts_with("403") {
                    state.record_audit(config, "/v2/ntp07-pack", "C_CONFIRM_REQUIRED", 0, 0, 403, elapsed_ms(started_at), format!("key={session_key} unconfirmed session"), "verify_err");
                }
                return http_json_response_ext(status, tag, &body_json, allowed_origin, "");
            }
        }
    }

    if method == "POST" && path == "/v2/ntp07-verify-unpack" {
        let obj = match parse_json_object(body) {
            Ok(o) => o,
            Err(e) => {
                return http_json_response_ext(
                    "400 Bad Request",
                    "NTPv0.7-Bad-JSON",
                    &format!("{{\"ntp07_verified\":false,\"proof_verified\":false,\"error\":\"{}\"}}", json_escape(&e)),
                    allowed_origin,
                    "",
                );
            }
        };
        let session_key = match extract_session_key(&headers, &obj) {
            Ok(Some(k)) => k,
            Ok(None) => {
                return http_json_response_ext(
                    "400 Bad Request",
                    "NTPv0.7-Missing-Session",
                    "{\"ntp07_verified\":false,\"proof_verified\":false,\"error\":\"missing session_id (provide X-Neuralese-Session-Id header or session_id field)\"}",
                    allowed_origin,
                    "",
                );
            }
            Err(e) => {
                return http_json_response_ext(
                    "400 Bad Request",
                    "NTPv0.7-Bad-Session-Id",
                    &format!("{{\"ntp07_verified\":false,\"proof_verified\":false,\"error\":\"{}\"}}", json_escape(&e)),
                    allowed_origin,
                    "",
                );
            }
        };
        let hex = match json_opt_str(&obj, "frame_hex") {
            Ok(Some(h)) => h,
            Ok(None) => {
                return http_json_response_ext("400 Bad Request", "NTPv0.7-Missing-Frame", "{\"ntp07_verified\":false,\"proof_verified\":false,\"error\":\"missing frame_hex\"}", allowed_origin, "");
            }
            Err(e) => {
                return http_json_response_ext("400 Bad Request", "NTPv0.7-Bad-JSON", &format!("{{\"ntp07_verified\":false,\"proof_verified\":false,\"error\":\"{}\"}}", json_escape(&e)), allowed_origin, "");
            }
        };
        let max_frame_len = NTP07_FRAME_HEADER_LEN + MAX_NTP07_PROOF_BYTES + NTP07_TRAILER_LEN;
        let res = match hex_decode(hex) {
            Ok(bytes) => {
                if bytes.len() > max_frame_len {
                    Err(("400 Bad Request", "NTPv0.7-Proof-Too-Large", format!("v0.7 frame length {} exceeds bounded maximum {max_frame_len}", bytes.len()), false))
                } else if let Ok(mut sessions) = state.ntp04_sessions.lock() {
                    match sessions.get_mut(&session_key) {
                        Some(entry) if !entry.confirmed => Err((
                            "403 Forbidden",
                            "NTPv0.7-Confirm-Required",
                            "c_confirm required before session activation".to_string(),
                            true,
                        )),
                        Some(entry) => {
                            let sess = &mut entry.session;
                            match sess.verify_v07(&bytes) {
                                Ok(unp) => {
                                    if let Err(e) = save_ntp04_session_state(state, &session_key, sess) {
                                        return http_json_response_ext(
                                            "500 Internal Server Error",
                                            "State-Persist-Failed",
                                            &format!("{{\"ntp07_verified\":false,\"proof_verified\":false,\"error\":\"{}\"}}", json_escape(&e)),
                                            allowed_origin,
                                            "",
                                        );
                                    }
                                    Ok(unp)
                                }
                                Err(e) => Err(("400 Bad Request", "NTPv0.7-Rejected", e, false)),
                            }
                        }
                        None => Err(("404 Not Found", "NTPv0.7-Rejected", "unknown NTP v0.4/v0.7 session_id".to_string(), false)),
                    }
                } else {
                    Err(("500 Internal Server Error", "NTPv0.7-Rejected", "session lock poisoned".to_string(), false))
                }
            }
            Err(e) => Err(("400 Bad Request", "NTPv0.7-Rejected", e, false)),
        };
        match res {
            Ok(unp) => {
                let ir = format!(
                    "{},{},{},{}",
                    unp.bulk_projection[0],
                    unp.bulk_projection[1],
                    unp.bulk_projection[2],
                    unp.bulk_projection[3]
                );
                let mut commitment_bytes = [0u8; 32];
                for (idx, word) in unp.commitment.iter().enumerate() {
                    commitment_bytes[idx * 4..(idx + 1) * 4].copy_from_slice(&word.to_le_bytes());
                }
                state.record_audit(config, "/v2/ntp07-verify-unpack", "DECRYPTED_NTP07_C2S", 0, 0, 200, elapsed_ms(started_at), format!("key={session_key} sid={} ep={} seq={}", unp.context.session_id, unp.context.epoch, unp.context.seq), "verify_ok");
                let json = format!(
                    "{{\"ntp07_verified\":true,\"proof_verified\":true,\"wire_version\":\"0x08\",\"session_key\":\"{}\",\"session_id\":{},\"epoch\":{},\"seq\":{},\"basis_id\":\"0x{:016x}\",\"commitment_hex\":\"{}\",\"bulk_projection\":[{ir}]}}",
                    json_escape(&session_key), unp.context.session_id, unp.context.epoch, unp.context.seq, unp.context.basis_id, hex_encode(&commitment_bytes)
                );
                return http_json_response_ext("200 OK", "NTPv0.7-Decrypted-C2S", &json, allowed_origin, "");
            }
            Err((status, tag, err_msg, confirm_req)) => {
                let code = if status.starts_with("403") {
                    403
                } else if status.starts_with("404") {
                    404
                } else if status.starts_with("500") {
                    500
                } else {
                    400
                };
                let verdict = if confirm_req { "C_CONFIRM_REQUIRED" } else { "REJECTED" };
                state.record_audit(config, "/v2/ntp07-verify-unpack", verdict, hex.len() / 2, 0, code, elapsed_ms(started_at), err_msg.clone(), "verify_err");
                let extra_field = if confirm_req { ",\"c_confirm_required\":true" } else { "" };
                return http_json_response_ext(
                    status,
                    tag,
                    &format!("{{\"ntp07_verified\":false,\"proof_verified\":false,\"error\":\"{}\"{extra_field}}}", json_escape(&err_msg)),
                    allowed_origin,
                    "",
                );
            }
        }
    }


    if method == "POST" && path == "/v2/ntp08-pack" {
        let obj = match parse_json_object(body) {
            Ok(o) => o,
            Err(e) => {
                return http_json_response_ext(
                    "400 Bad Request",
                    "NTPv0.8-Bad-JSON",
                    &format!("{{\"error\":\"{}\"}}", json_escape(&e)),
                    allowed_origin,
                    "",
                );
            }
        };
        let session_key = match extract_session_key(&headers, &obj) {
            Ok(Some(k)) => k,
            Ok(None) => {
                return http_json_response_ext(
                    "400 Bad Request",
                    "NTPv0.8-Missing-Session",
                    "{\"error\":\"missing session_id (provide X-Neuralese-Session-Id header or session_id field)\"}",
                    allowed_origin,
                    "",
                );
            }
            Err(e) => {
                return http_json_response_ext(
                    "400 Bad Request",
                    "NTPv0.8-Bad-Session-Id",
                    &format!("{{\"error\":\"{}\"}}", json_escape(&e)),
                    allowed_origin,
                    "",
                );
            }
        };
        let nums = match json_opt_float_vector(&obj, &["thought", "vector"], 64) {
            Ok(Some(v)) if v.len() == 64 => v,
            Ok(Some(v)) => {
                return http_json_response_ext(
                    "400 Bad Request",
                    "NTPv0.8-Pack-Rejected",
                    &format!("{{\"error\":\"v0.8 requires exactly 64 coordinates, got {}\"}}", v.len()),
                    allowed_origin,
                    "",
                );
            }
            Ok(None) => {
                return http_json_response_ext(
                    "400 Bad Request",
                    "NTPv0.8-Missing-Vector",
                    "{\"error\":\"missing thought/vector with exactly 64 canonical coordinates\"}",
                    allowed_origin,
                    "",
                );
            }
            Err(e) => {
                return http_json_response_ext(
                    "400 Bad Request",
                    "NTPv0.8-Pack-Rejected",
                    &format!("{{\"error\":\"{}\"}}", json_escape(&e)),
                    allowed_origin,
                    "",
                );
            }
        };
        let mut vector = [0.0f64; NTP08_COORDS];
        vector.copy_from_slice(&nums);
        let res = if let Ok(mut sessions) = state.ntp04_sessions.lock() {
            match sessions.get_mut(&session_key) {
                Some(entry) if !entry.confirmed => Err((
                    "403 Forbidden",
                    "NTPv0.8-Confirm-Required",
                    "{\"error\":\"c_confirm required before session activation\",\"c_confirm_required\":true}".to_string(),
                )),
                Some(entry) => {
                    let sess = &mut entry.session;
                    match sess.pack_v08(&vector) {
                        Ok(f) => {
                                    if let Err(e) = save_ntp04_session_state(state, &session_key, sess) {
                                        return http_json_response_ext(
                                            "500 Internal Server Error",
                                            "State-Persist-Failed",
                                            &format!("{{\"ntp04_verified\":false,\"error\":\"{}\"}}", json_escape(&e)),
                                            allowed_origin,
                                            "",
                                        );
                                    }
                            Ok((sess.session_id, sess.epoch, sess.send_seq, f))
                        }
                        Err(e) => Err((
                            "400 Bad Request",
                            "NTPv0.8-Pack-Rejected",
                            format!("{{\"error\":\"{}\"}}", json_escape(&e)),
                        )),
                    }
                }
                None => Err((
                    "404 Not Found",
                    "NTPv0.8-Pack-Rejected",
                    "{\"error\":\"unknown NTP v0.4/v0.8 session_id\"}".to_string(),
                )),
            }
        } else {
            Err((
                "500 Internal Server Error",
                "NTPv0.8-Pack-Rejected",
                "{\"error\":\"session lock poisoned\"}".to_string(),
            ))
        };
        match res {
            Ok((sid, epoch, seq, frame)) => {
                state.record_audit(config, "/v2/ntp08-pack", "SEALED_NTP08_S2C", frame.len(), 0, 200, elapsed_ms(started_at), format!("key={session_key} sid={sid} ep={epoch} seq={seq}"), "pack");
                let json = format!(
                    "{{\"protocol\":\"NTP-frame-v0.8\",\"wire_version\":\"0x09\",\"session_key\":\"{}\",\"session_id\":{},\"epoch\":{},\"seq\":{},\"ntp08_wire_bytes\":{},\"proof_verified\":true,\"frame_hex\":\"{}\"}}",
                    json_escape(&session_key), sid, epoch, seq, frame.len(), hex_encode(&frame)
                );
                return http_json_response_ext("200 OK", "NTPv0.8-Sealed-S2C", &json, allowed_origin, "");
            }
            Err((status, tag, body_json)) => {
                if status.starts_with("403") {
                    state.record_audit(config, "/v2/ntp08-pack", "C_CONFIRM_REQUIRED", 0, 0, 403, elapsed_ms(started_at), format!("key={session_key} unconfirmed session"), "verify_err");
                }
                return http_json_response_ext(status, tag, &body_json, allowed_origin, "");
            }
        }
    }

    if method == "POST" && path == "/v2/ntp08-verify-unpack" {
        let obj = match parse_json_object(body) {
            Ok(o) => o,
            Err(e) => {
                return http_json_response_ext(
                    "400 Bad Request",
                    "NTPv0.8-Bad-JSON",
                    &format!("{{\"ntp08_verified\":false,\"proof_verified\":false,\"error\":\"{}\"}}", json_escape(&e)),
                    allowed_origin,
                    "",
                );
            }
        };
        let session_key = match extract_session_key(&headers, &obj) {
            Ok(Some(k)) => k,
            Ok(None) => {
                return http_json_response_ext(
                    "400 Bad Request",
                    "NTPv0.8-Missing-Session",
                    "{\"ntp08_verified\":false,\"proof_verified\":false,\"error\":\"missing session_id (provide X-Neuralese-Session-Id header or session_id field)\"}",
                    allowed_origin,
                    "",
                );
            }
            Err(e) => {
                return http_json_response_ext(
                    "400 Bad Request",
                    "NTPv0.8-Bad-Session-Id",
                    &format!("{{\"ntp08_verified\":false,\"proof_verified\":false,\"error\":\"{}\"}}", json_escape(&e)),
                    allowed_origin,
                    "",
                );
            }
        };
        let hex = match json_opt_str(&obj, "frame_hex") {
            Ok(Some(h)) => h,
            Ok(None) => {
                return http_json_response_ext("400 Bad Request", "NTPv0.8-Missing-Frame", "{\"ntp08_verified\":false,\"proof_verified\":false,\"error\":\"missing frame_hex\"}", allowed_origin, "");
            }
            Err(e) => {
                return http_json_response_ext("400 Bad Request", "NTPv0.8-Bad-JSON", &format!("{{\"ntp08_verified\":false,\"proof_verified\":false,\"error\":\"{}\"}}", json_escape(&e)), allowed_origin, "");
            }
        };
        let max_frame_len = NTP08_FRAME_HEADER_LEN + MAX_NTP08_PROOF_BYTES + NTP08_TRAILER_LEN;
        let res = match hex_decode(hex) {
            Ok(bytes) => {
                if bytes.len() > max_frame_len {
                    Err(("400 Bad Request", "NTPv0.8-Proof-Too-Large", format!("v0.8 frame length {} exceeds bounded maximum {max_frame_len}", bytes.len()), false))
                } else if let Ok(mut sessions) = state.ntp04_sessions.lock() {
                    match sessions.get_mut(&session_key) {
                        Some(entry) if !entry.confirmed => Err((
                            "403 Forbidden",
                            "NTPv0.8-Confirm-Required",
                            "c_confirm required before session activation".to_string(),
                            true,
                        )),
                        Some(entry) => {
                            let sess = &mut entry.session;
                            match sess.verify_v08(&bytes) {
                                Ok(unp) => {
                                    if let Err(e) = save_ntp04_session_state(state, &session_key, sess) {
                                        return http_json_response_ext(
                                            "500 Internal Server Error",
                                            "State-Persist-Failed",
                                            &format!("{{\"ntp08_verified\":false,\"proof_verified\":false,\"error\":\"{}\"}}", json_escape(&e)),
                                            allowed_origin,
                                            "",
                                        );
                                    }
                                    Ok(unp)
                                }
                                Err(e) => Err(("400 Bad Request", "NTPv0.8-Rejected", e, false)),
                            }
                        }
                        None => Err(("404 Not Found", "NTPv0.8-Rejected", "unknown NTP v0.4/v0.8 session_id".to_string(), false)),
                    }
                } else {
                    Err(("500 Internal Server Error", "NTPv0.8-Rejected", "session lock poisoned".to_string(), false))
                }
            }
            Err(e) => Err(("400 Bad Request", "NTPv0.8-Rejected", e, false)),
        };
        match res {
            Ok(unp) => {
                let ir = format!(
                    "{},{},{},{}",
                    unp.bulk_projection[0],
                    unp.bulk_projection[1],
                    unp.bulk_projection[2],
                    unp.bulk_projection[3]
                );
                let mut commitment_bytes = [0u8; 32];
                for (idx, word) in unp.commitment.iter().enumerate() {
                    commitment_bytes[idx * 4..(idx + 1) * 4].copy_from_slice(&word.to_le_bytes());
                }
                state.record_audit(config, "/v2/ntp08-verify-unpack", "DECRYPTED_NTP08_C2S", 0, 0, 200, elapsed_ms(started_at), format!("key={session_key} sid={} ep={} seq={}", unp.context.session_id, unp.context.epoch, unp.context.seq), "verify_ok");
                let json = format!(
                    "{{\"ntp08_verified\":true,\"proof_verified\":true,\"wire_version\":\"0x09\",\"session_key\":\"{}\",\"session_id\":{},\"epoch\":{},\"seq\":{},\"basis_id\":\"0x{:016x}\",\"commitment_hex\":\"{}\",\"bulk_projection\":[{ir}]}}",
                    json_escape(&session_key), unp.context.session_id, unp.context.epoch, unp.context.seq, unp.context.basis_id, hex_encode(&commitment_bytes)
                );
                return http_json_response_ext("200 OK", "NTPv0.8-Decrypted-C2S", &json, allowed_origin, "");
            }
            Err((status, tag, err_msg, confirm_req)) => {
                let code = if status.starts_with("403") {
                    403
                } else if status.starts_with("404") {
                    404
                } else if status.starts_with("500") {
                    500
                } else {
                    400
                };
                let verdict = if confirm_req { "C_CONFIRM_REQUIRED" } else { "REJECTED" };
                state.record_audit(config, "/v2/ntp08-verify-unpack", verdict, hex.len() / 2, 0, code, elapsed_ms(started_at), err_msg.clone(), "verify_err");
                let extra_field = if confirm_req { ",\"c_confirm_required\":true" } else { "" };
                return http_json_response_ext(
                    status,
                    tag,
                    &format!("{{\"ntp08_verified\":false,\"proof_verified\":false,\"error\":\"{}\"{extra_field}}}", json_escape(&err_msg)),
                    allowed_origin,
                    "",
                );
            }
        }
    }



    if method == "POST" && path == "/v2/ntp04-rotate" {
        let obj = match parse_json_object(body) {
            Ok(o) => o,
            Err(e) => {
                return http_json_response_ext(
                    "400 Bad Request",
                    "NTPv0.4-Bad-JSON",
                    &format!("{{\"rotated\":false,\"error\":\"{}\"}}", json_escape(&e)),
                    allowed_origin,
                    "",
                );
            }
        };
        let session_key = match extract_session_key(&headers, &obj) {
            Ok(Some(k)) => k,
            Ok(None) => {
                return http_json_response_ext(
                    "400 Bad Request",
                    "NTPv0.4-Missing-Session",
                    "{\"rotated\":false,\"error\":\"missing session_id (provide X-Neuralese-Session-Id header or session_id field)\"}",
                    allowed_origin,
                    "",
                );
            }
            Err(e) => {
                return http_json_response_ext(
                    "400 Bad Request",
                    "NTPv0.4-Bad-Session-Id",
                    &format!("{{\"rotated\":false,\"error\":\"{}\"}}", json_escape(&e)),
                    allowed_origin,
                    "",
                );
            }
        };
        let res = if let Ok(mut sessions) = state.ntp04_sessions.lock() {
            match sessions.get_mut(&session_key) {
                Some(entry) if !entry.confirmed => Err((
                    "403 Forbidden",
                    "NTPv0.4-Confirm-Required",
                    "c_confirm required before session activation".to_string(),
                    true,
                )),
                Some(entry) => {
                    let sess = &mut entry.session;
                    match sess.rotate() {
                        Ok(ep) => {
                            if let Err(e) = save_ntp04_session_state(state, &session_key, sess) {
                                return http_json_response_ext(
                                    "500 Internal Server Error",
                                    "State-Persist-Failed",
                                    &format!("{{\"rotated\":false,\"error\":\"{}\"}}", json_escape(&e)),
                                    allowed_origin,
                                    "",
                                );
                            }
                            Ok((sess.session_id, ep))
                        }
                        Err(e) => Err(("400 Bad Request", "NTPv0.4-Rotate-Rejected", e, false)),
                    }
                }
                None => Err(("404 Not Found", "NTPv0.4-Rotate-Rejected", "unknown NTP v0.4 session_id".to_string(), false)),
            }
        } else {
            Err(("500 Internal Server Error", "NTPv0.4-Rotate-Rejected", "session lock poisoned".to_string(), false))
        };
        match res {
            Ok((sid, ep)) => {
                state.record_audit(config, "/v2/ntp04-rotate", "EPOCH_ROTATED", 0, 0, 200, elapsed_ms(started_at), format!("key={session_key} sid={sid} new_epoch={ep}"), "pack");
                return http_json_response_ext("200 OK", "NTPv0.4-Rotated", &format!("{{\"rotated\":true,\"session_key\":\"{}\",\"session_id\":{},\"epoch\":{}}}", json_escape(&session_key), sid, ep), allowed_origin, "");
            }
            Err((status, tag, e, confirm_req)) => {
                if confirm_req {
                    state.record_audit(config, "/v2/ntp04-rotate", "C_CONFIRM_REQUIRED", 0, 0, 403, elapsed_ms(started_at), format!("key={session_key} {e}"), "verify_err");
                }
                let extra_field = if confirm_req { ",\"c_confirm_required\":true" } else { "" };
                return http_json_response_ext(
                    status,
                    tag,
                    &format!("{{\"rotated\":false,\"error\":\"{}\"{extra_field}}}", json_escape(&e)),
                    allowed_origin,
                    "",
                );
            }
        }
    }

    if method == "POST" && path == "/v2/ntp2-pack" {
        let key = match resolve_ntp2_key(config) {
            Ok(k) => k,
            Err(e) => {
                return http_json_response_ext("403 Forbidden", "Ref-Key-Disabled", &format!("{{\"error\":\"{}\"}}", json_escape(e)), allowed_origin, "");
            }
        };
        let obj = match parse_json_object(body) {
            Ok(o) => o,
            Err(e) => {
                return http_json_response_ext("400 Bad Request", "NTP/2-Bad-JSON", &format!("{{\"error\":\"{}\"}}", json_escape(&e)), allowed_origin, "");
            }
        };
        let nums = match json_opt_float_vector(&obj, &["thought", "vector"], 64) {
            Ok(Some(v)) => v,
            Ok(None) => (0..64).map(|i| ((i as f64) * 0.23).cos()).collect(),
            Err(e) => {
                return http_json_response_ext("400 Bad Request", "NTP/2-Bad-JSON", &format!("{{\"error\":\"{}\"}}", json_escape(&e)), allowed_origin, "");
            }
        };
        let frame = ntp2_pack_holographic_frame(&nums[..64], key);
        if let Err(e) = ntp2_verify_and_unpack(&frame, key) {
            return http_json_response_ext("400 Bad Request", "NTP/2-Pack-Rejected", &format!("{{\"error\":\"{}\"}}", json_escape(&e)), allowed_origin, "");
        }
        let Ok(red_x) = fmt_json_f64(256.0 / (frame.len() as f64), 2) else {
            return http_json_response_ext("400 Bad Request", "NTP/2-Pack-Rejected", "{\"error\":\"non-finite floating-point overflow during computation\"}", allowed_origin, "");
        };
        let hex = hex_encode(&frame);
        state.record_audit(
            config,
            "/v2/ntp2-pack",
            "SIGNED_52B",
            frame.len(),
            256_u64.saturating_sub(frame.len() as u64),
            200,
            elapsed_ms(started_at),
            format!("64xF32 -> {}B NTP/2", frame.len()),
            "pack",
        );
        let json = format!(
            "{{\"protocol\":\"NTP/2\",\"raw_bytes\":256,\"ntp2_wire_bytes\":{},\"wire_reduction_x\":{red_x},\"flags_hex\":\"0x1f\",\"frame_hex\":\"{}\"}}",
            frame.len(),
            hex
        );
        return http_json_response_ext("200 OK", "NTP/2-Signed", &json, allowed_origin, "");
    }

    if method == "POST" && path == "/v2/ntp2-verify-unpack" {
        let key = match resolve_ntp2_key(config) {
            Ok(k) => k,
            Err(e) => {
                return http_json_response_ext("403 Forbidden", "Ref-Key-Disabled", &format!("{{\"ntp2_verified\":false,\"error\":\"{}\"}}", json_escape(e)), allowed_origin, "");
            }
        };
        let obj = match parse_json_object(body) {
            Ok(o) => o,
            Err(e) => {
                return http_json_response_ext("400 Bad Request", "NTP/2-Bad-JSON", &format!("{{\"ntp2_verified\":false,\"error\":\"{}\"}}", json_escape(&e)), allowed_origin, "");
            }
        };
        let hex = match json_opt_str(&obj, "frame_hex") {
            Ok(Some(h)) => h,
            Ok(None) => {
                return http_json_response_ext(
                    "400 Bad Request",
                    "NTP/2-Missing-Frame",
                    "{\"ntp2_verified\":false,\"error\":\"missing frame_hex\"}",
                    allowed_origin,
                    "",
                );
            }
            Err(e) => {
                return http_json_response_ext(
                    "400 Bad Request",
                    "NTP/2-Bad-JSON",
                    &format!("{{\"ntp2_verified\":false,\"error\":\"{}\"}}", json_escape(&e)),
                    allowed_origin,
                    "",
                );
            }
        };
        match hex_decode(hex).and_then(|b| ntp2_verify_and_unpack(&b, key)) {
            Ok(unp) => {
                let (Ok(ir), Ok(chsh_str)) = (
                    fmt_json_f32_slice(&unp.bulk_ir_state, 6),
                    fmt_json_f64((unp.chsh_x10000 as f64) / 10000.0, 4),
                ) else {
                    return http_json_response_ext("400 Bad Request", "NTP/2-Rejected", "{\"ntp2_verified\":false,\"error\":\"non-finite bulk_ir_state\"}", allowed_origin, "");
                };
                state.record_audit(
                    config,
                    "/v2/ntp2-verify-unpack",
                    "VERIFIED_FRAME_CLAIM_0x03FF",
                    52,
                    0,
                    200,
                    elapsed_ms(started_at),
                    format!("CHSH={chsh_str} Heyting={}", unp.heyting_triples),
                    "verify_ok",
                );
                let json = format!(
                    "{{\"ntp2_verified\":true,\"boundary_dim\":{},\"bulk_ir_dim\":{},\"claimed_10layer_mask\":\"0x{:04x}\",\"witness_semantics\":\"sender_claim_not_remote_attestation\",\"post_lindblad_chsh\":{chsh_str},\"heyting_triples\":{},\"zk_phase_tag\":\"ntp1-zk://{:016x}\",\"zk_label_note\":\"legacy_keyed_phase_commit_not_zero_knowledge\",\"bulk_ir_state\":[{ir}]}}",
                    unp.boundary_dim,
                    unp.bulk_ir_dim,
                    unp.claimed_10layer_mask,
                    unp.heyting_triples,
                    unp.zk_phase_tag
                );
                return http_json_response_ext("200 OK", "NTP/2-Verified", &json, allowed_origin, "");
            }
            Err(err_msg) => {
                state.record_audit(
                    config,
                    "/v2/ntp2-verify-unpack",
                    "REJECTED",
                    hex.len() / 2,
                    0,
                    400,
                    elapsed_ms(started_at),
                    err_msg.clone(),
                    "verify_err",
                );
                let json = format!("{{\"ntp2_verified\":false,\"error\":\"{}\"}}", json_escape(&err_msg));
                return http_json_response_ext("400 Bad Request", "NTP/2-Rejected", &json, allowed_origin, "");
            }
        }
    }

    if method == "POST" && path == "/v2/ntp2-relay" {
        let key = match resolve_ntp2_key(config) {
            Ok(k) => k,
            Err(e) => {
                return http_json_response_ext("403 Forbidden", "Ref-Key-Disabled", &format!("{{\"relay_ok\":false,\"error\":\"{}\"}}", json_escape(e)), allowed_origin, "");
            }
        };
        let obj = match parse_json_object(body) {
            Ok(o) => o,
            Err(e) => {
                return http_json_response_ext("400 Bad Request", "NTP/2-Relay-Bad-JSON", &format!("{{\"relay_ok\":false,\"error\":\"{}\"}}", json_escape(&e)), allowed_origin, "");
            }
        };
        let opt_text = match json_opt_str(&obj, "text") {
            Ok(t) => t,
            Err(e) => {
                return http_json_response_ext("400 Bad Request", "NTP/2-Relay-Bad-JSON", &format!("{{\"relay_ok\":false,\"error\":\"{}\"}}", json_escape(&e)), allowed_origin, "");
            }
        };
        let opt_hex = match json_opt_str(&obj, "frame_hex") {
            Ok(h) => h,
            Err(e) => {
                return http_json_response_ext("400 Bad Request", "NTP/2-Relay-Bad-JSON", &format!("{{\"relay_ok\":false,\"error\":\"{}\"}}", json_escape(&e)), allowed_origin, "");
            }
        };
        let opt_vec = match json_opt_float_vector(&obj, &["thought", "vector"], 64) {
            Ok(v) => v,
            Err(e) => {
                return http_json_response_ext("400 Bad Request", "NTP/2-Relay-Bad-JSON", &format!("{{\"relay_ok\":false,\"error\":\"{}\"}}", json_escape(&e)), allowed_origin, "");
            }
        };
        if opt_text.is_none() && opt_hex.is_none() && opt_vec.is_none() {
            return http_json_response_ext(
                "400 Bad Request",
                "NTP/2-Relay-Bad-JSON",
                "{\"relay_ok\":false,\"error\":\"missing text, frame_hex, or vector/thought\"}",
                allowed_origin,
                "",
            );
        }
        let prompt_text = opt_text.unwrap_or("Reasoning step: map relational concept vector across local LAN without cloud");
        let text_utf8_bytes = prompt_text.len();
        let frame = if let Some(hex) = opt_hex {
            match hex_decode(hex) {
                Ok(b) => b,
                Err(e) => {
                    state.record_audit(config, "/v2/ntp2-relay", "REJECTED_HEX", 0, 0, 400, elapsed_ms(started_at), e.clone(), "verify_err");
                    return http_json_response_ext(
                        "400 Bad Request",
                        "NTP/2-Relay-Rejected",
                        &format!("{{\"relay_ok\":false,\"error\":\"{}\"}}", json_escape(&e)),
                        allowed_origin,
                        "",
                    );
                }
            }
        } else {
            let nums = opt_vec.unwrap_or_else(|| deterministic_prompt_embedding_64(prompt_text));
            ntp2_pack_holographic_frame(&nums[..64], key)
        };
        match ntp2_verify_and_unpack(&frame, key) {
            Ok(unp) => {
                let (Ok(ir), Ok(red_x)) = (
                    fmt_json_f32_slice(&unp.bulk_ir_state, 6),
                    fmt_json_f64(256.0 / (frame.len() as f64), 2),
                ) else {
                    return http_json_response_ext("400 Bad Request", "NTP/2-Relay-Rejected", "{\"relay_ok\":false,\"error\":\"non-finite floating-point overflow during computation\"}", allowed_origin, "");
                };
                state.record_audit(
                    config,
                    "/v2/ntp2-relay",
                    "RELAYED_LAN_NO_CLOUD",
                    frame.len(),
                    256_u64.saturating_sub(frame.len() as u64),
                    200,
                    elapsed_ms(started_at),
                    format!("52B NTP/2 vs 256B raw vs {}B UTF-8", text_utf8_bytes),
                    "verify_ok",
                );
                let json = format!(
                    "{{\"relay_ok\":true,\"mode\":\"no-cloud-lan\",\"ntp2_wire_bytes\":{},\"raw_f32_bytes\":256,\"text_utf8_bytes\":{},\"vs_raw_reduction_x\":{red_x},\"claimed_10layer_mask\":\"0x{:04x}\",\"witness_semantics\":\"sender_claim_not_remote_attestation\",\"frame_hex\":\"{}\",\"bulk_ir_state\":[{ir}]}}",
                    frame.len(),
                    text_utf8_bytes,
                    unp.claimed_10layer_mask,
                    hex_encode(&frame)
                );
                return http_json_response_ext("200 OK", "NTP/2-LAN-Relay", &json, allowed_origin, "");
            }
            Err(err_msg) => {
                state.record_audit(config, "/v2/ntp2-relay", "REJECTED", frame.len(), 0, 400, elapsed_ms(started_at), err_msg.clone(), "verify_err");
                let json = format!("{{\"relay_ok\":false,\"error\":\"{}\"}}", json_escape(&err_msg));
                return http_json_response_ext("400 Bad Request", "NTP/2-Relay-Rejected", &json, allowed_origin, "");
            }
        }
    }

    if method == "POST" && (path == "/api/embed" || path == "/api/embeddings") {
        let obj = match parse_json_object(body) {
            Ok(o) => o,
            Err(e) => {
                return http_json_response_ext(
                    "400 Bad Request",
                    "Bad-JSON",
                    &format!("{{\"error\":\"{}\"}}", json_escape(&e)),
                    allowed_origin,
                    "",
                );
            }
        };
        let model = match json_opt_str(&obj, "model") {
            Ok(Some(m)) => m.to_string(),
            Ok(None) => "smollm2:135m".to_string(),
            Err(e) => {
                return http_json_response_ext(
                    "400 Bad Request",
                    "Bad-JSON",
                    &format!("{{\"error\":\"{}\"}}", json_escape(&e)),
                    allowed_origin,
                    "",
                );
            }
        };
        let prompt_opt = match json_opt_str(&obj, "prompt") {
            Ok(p) => p,
            Err(e) => {
                return http_json_response_ext(
                    "400 Bad Request",
                    "Bad-JSON",
                    &format!("{{\"error\":\"{}\"}}", json_escape(&e)),
                    allowed_origin,
                    "",
                );
            }
        };
        let input_opt = match json_opt_str(&obj, "input") {
            Ok(p) => p,
            Err(e) => {
                return http_json_response_ext(
                    "400 Bad Request",
                    "Bad-JSON",
                    &format!("{{\"error\":\"{}\"}}", json_escape(&e)),
                    allowed_origin,
                    "",
                );
            }
        };
        let prompt = match (prompt_opt, input_opt) {
            (Some(_), Some(_)) => {
                return http_json_response_ext(
                    "400 Bad Request",
                    "Bad-JSON",
                    "{\"error\":\"conflicting prompt and input fields\"}",
                    allowed_origin,
                    "",
                );
            }
            (Some(p), None) | (None, Some(p)) if !p.is_empty() => p.to_string(),
            (Some(_), None) | (None, Some(_)) => {
                return http_json_response_ext(
                    "400 Bad Request",
                    "Bad-JSON",
                    "{\"error\":\"prompt/input must be non-empty\"}",
                    allowed_origin,
                    "",
                );
            }
            (None, None) => {
                return http_json_response_ext(
                    "400 Bad Request",
                    "Bad-JSON",
                    "{\"error\":\"missing required prompt or input field\"}",
                    allowed_origin,
                    "",
                );
            }
        };

        // Attempt upstream local Ollama (`127.0.0.1:11434`) without forwarding caller Authorization headers.
        let mut upstream_source = "local-deterministic-manifold";
        let mut raw_vec: Vec<f64> = Vec::new();
        let mut upstream_err: Option<String> = None;
        match TcpStream::connect("127.0.0.1:11434") {
            Ok(mut upstream) => {
                let _ = upstream.set_read_timeout(Some(Duration::from_secs(5)));
                let _ = upstream.set_write_timeout(Some(Duration::from_secs(5)));
                let fwd = format!(
                    "POST {path} HTTP/1.1\r\nHost: 127.0.0.1:11434\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                if let Err(e) = upstream.write_all(fwd.as_bytes()).and_then(|()| upstream.flush()) {
                    upstream_err = Some(format!("write_error:{e}"));
                } else {
                    let mut resp_buf = Vec::new();
                    match upstream.read_to_end(&mut resp_buf) {
                        Ok(_) if !resp_buf.is_empty() => {
                            let Ok(text_resp) = std::str::from_utf8(&resp_buf) else {
                                if config.embed_fail_closed {
                                    state.record_audit(
                                        config,
                                        path,
                                        "EMBED_UPSTREAM_UNAVAILABLE",
                                        0,
                                        0,
                                        503,
                                        elapsed_ms(started_at),
                                        format!("model={} err=invalid_utf8", model),
                                        "upstream_err",
                                    );
                                    return http_json_response_ext(
                                        "503 Service Unavailable",
                                        "Embed-Upstream-Unavailable",
                                        "{\"error\":\"embed_upstream_unavailable\",\"fallback_disabled\":true}",
                                        allowed_origin,
                                        "",
                                    );
                                }
                                state.record_audit(
                                    config,
                                    path,
                                    "EMBED_UPSTREAM_BAD_RESPONSE",
                                    0,
                                    0,
                                    502,
                                    elapsed_ms(started_at),
                                    format!("model={} err=invalid_utf8", model),
                                    "upstream_err",
                                );
                                return http_json_response_ext(
                                    "502 Bad Gateway",
                                    "Ollama-Bad-Response",
                                    "{\"error\":\"invalid UTF-8 in upstream embedding response\"}",
                                    allowed_origin,
                                    "",
                                );
                            };
                            if let Some((head, json_body)) = text_resp.split_once("\r\n\r\n") {
                                let status_line = head.split("\r\n").next().unwrap_or("");
                                let is_2xx = status_line.starts_with("HTTP/1.1 2")
                                    || status_line.starts_with("HTTP/1.0 2");
                                if !is_2xx {
                                    upstream_err = Some("upstream_non_2xx".to_string());
                                } else {
                                    let Ok(up_obj) = parse_json_object(json_body) else {
                                        if config.embed_fail_closed {
                                            state.record_audit(
                                                config,
                                                path,
                                                "EMBED_UPSTREAM_UNAVAILABLE",
                                                0,
                                                0,
                                                503,
                                                elapsed_ms(started_at),
                                                format!("model={} err=invalid_json", model),
                                                "upstream_err",
                                            );
                                            return http_json_response_ext(
                                                "503 Service Unavailable",
                                                "Embed-Upstream-Unavailable",
                                                "{\"error\":\"embed_upstream_unavailable\",\"fallback_disabled\":true}",
                                                allowed_origin,
                                                "",
                                            );
                                        }
                                        state.record_audit(
                                            config,
                                            path,
                                            "EMBED_UPSTREAM_BAD_RESPONSE",
                                            0,
                                            0,
                                            502,
                                            elapsed_ms(started_at),
                                            format!("model={} err=invalid_json", model),
                                            "upstream_err",
                                        );
                                        return http_json_response_ext(
                                            "502 Bad Gateway",
                                            "Ollama-Bad-Response",
                                            "{\"error\":\"invalid JSON in upstream embedding response\"}",
                                            allowed_origin,
                                            "",
                                        );
                                    };
                                    let parsed_opt = if let Some(val) = up_obj.get("embedding") {
                                        match val {
                                            JsonValue::Array(items) => parse_finite_f64_array(items, "embedding").map(Some),
                                            _ => Err("upstream 'embedding' must be an array of finite numbers".to_string()),
                                        }
                                    } else if let Some(val) = up_obj.get("embeddings") {
                                        match val {
                                            JsonValue::Array(rows) => match rows.first() {
                                                Some(JsonValue::Array(items)) => parse_finite_f64_array(items, "embeddings").map(Some),
                                                Some(_) => Err("upstream 'embeddings[0]' must be an array of finite numbers".to_string()),
                                                None => Ok(None),
                                            },
                                            _ => Err("upstream 'embeddings' must be a nested array of finite numbers".to_string()),
                                        }
                                    } else {
                                        Ok(None)
                                    };
                                    match parsed_opt {
                                        Ok(Some(parsed)) if parsed.len() >= 16 => {
                                            raw_vec = parsed;
                                            upstream_source = "ollama-127.0.0.1:11434";
                                        }
                                        Ok(_) => {
                                            upstream_err = Some("missing_or_short_embedding".to_string());
                                        }
                                        Err(e) => {
                                            if config.embed_fail_closed {
                                                state.record_audit(
                                                    config,
                                                    path,
                                                    "EMBED_UPSTREAM_UNAVAILABLE",
                                                    0,
                                                    0,
                                                    503,
                                                    elapsed_ms(started_at),
                                                    format!("model={} err=bad_embedding_schema", model),
                                                    "upstream_err",
                                                );
                                                return http_json_response_ext(
                                                    "503 Service Unavailable",
                                                    "Embed-Upstream-Unavailable",
                                                    "{\"error\":\"embed_upstream_unavailable\",\"fallback_disabled\":true}",
                                                    allowed_origin,
                                                    "",
                                                );
                                            }
                                            state.record_audit(
                                                config,
                                                path,
                                                "EMBED_UPSTREAM_BAD_RESPONSE",
                                                0,
                                                0,
                                                502,
                                                elapsed_ms(started_at),
                                                format!("model={} err=bad_embedding_schema", model),
                                                "upstream_err",
                                            );
                                            return http_json_response_ext(
                                                "502 Bad Gateway",
                                                "Ollama-Bad-Response",
                                                &format!("{{\"error\":\"{}\"}}", json_escape(&e)),
                                                allowed_origin,
                                                "",
                                            );
                                        }
                                    }
                                }
                            } else {
                                upstream_err = Some("malformed_http_response".to_string());
                            }
                        }
                        Ok(_) => {
                            upstream_err = Some("empty_response".to_string());
                        }
                        Err(e) => {
                            upstream_err = Some(format!("read_error:{e}"));
                        }
                    }
                }
            }
            Err(_) => {
                upstream_err = Some("connect_failed".to_string());
            }
        }
        if raw_vec.is_empty() {
            if config.embed_fail_closed {
                let reason = upstream_err.unwrap_or_else(|| "upstream_unavailable".to_string());
                state.record_audit(
                    config,
                    path,
                    "EMBED_UPSTREAM_UNAVAILABLE",
                    0,
                    0,
                    503,
                    elapsed_ms(started_at),
                    format!("model={} err={reason}", model),
                    "upstream_err",
                );
                return http_json_response_ext(
                    "503 Service Unavailable",
                    "Embed-Upstream-Unavailable",
                    "{\"error\":\"embed_upstream_unavailable\",\"fallback_disabled\":true}",
                    allowed_origin,
                    "",
                );
            }
            raw_vec = deterministic_prompt_embedding_64(&prompt);
        }
        let synthetic_fallback = upstream_source == "local-deterministic-manifold";
        let r_cut = raw_vec.len() / 2;
        let (clean, cos) = sspj_sanitize_vector(&raw_vec, r_cut, 0.02, 20261216);
        let tail_len = (raw_vec.len() - r_cut).max(1) as f64;
        let e_before: f64 = raw_vec[r_cut..].iter().map(|v| v * v).sum::<f64>() / tail_len;
        let e_after: f64 = clean[r_cut..].iter().map(|v| v * v).sum::<f64>() / tail_len;
        let (Ok(emb_str), Ok(cos_str), Ok(eb_str), Ok(ea_str)) = (
            fmt_json_f64_slice(&clean, 6),
            fmt_json_f64(cos, 6),
            fmt_json_f64(e_before, 6),
            fmt_json_f64(e_after, 6),
        ) else {
            return http_json_response_ext(
                "400 Bad Request",
                "Non-Finite-Float",
                "{\"error\":\"non-finite floating-point overflow during computation\"}",
                allowed_origin,
                "",
            );
        };
        let (frame_len, frame_hex_json) = match resolve_ntp2_key(config) {
            Ok(k) => {
                let frame = ntp2_pack_holographic_frame(&clean, k);
                if ntp2_verify_and_unpack(&frame, k).is_err() {
                    return http_json_response_ext(
                        "400 Bad Request",
                        "Non-Finite-Float",
                        "{\"error\":\"non-finite floating-point overflow during frame packing\"}",
                        allowed_origin,
                        "",
                    );
                }
                (frame.len(), format!("\"{}\"", hex_encode(&frame)))
            }
            Err(_) => (0, "null".to_string()),
        };

        state.record_audit(
            config,
            path,
            "OLLAMA_SSPJ_SANITIZED",
            frame_len,
            ((raw_vec.len() * 4) as u64).saturating_sub(frame_len as u64),
            200,
            elapsed_ms(started_at),
            format!(
                "model={} src={} synthetic_fallback={synthetic_fallback} dim={} cos={cos_str}",
                model,
                upstream_source,
                clean.len()
            ),
            "ollama",
        );

        let json = if path == "/api/embeddings" {
            format!(
                "{{\"model\":\"{}\",\"embedding\":[{emb_str}],\"sspj_firewall\":{{\"sanitized\":true,\"upstream\":\"{upstream_source}\",\"synthetic_fallback\":{synthetic_fallback},\"principal_rank\":{r_cut},\"principal_cosine\":{cos_str},\"covert_energy_before\":{eb_str},\"covert_energy_after\":{ea_str},\"ntp2_frame_hex\":{frame_hex_json}}}}}",
                json_escape(&model)
            )
        } else {
            format!(
                "{{\"model\":\"{}\",\"embeddings\":[[{emb_str}]],\"sspj_firewall\":{{\"sanitized\":true,\"upstream\":\"{upstream_source}\",\"synthetic_fallback\":{synthetic_fallback},\"principal_rank\":{r_cut},\"principal_cosine\":{cos_str},\"covert_energy_before\":{eb_str},\"covert_energy_after\":{ea_str},\"ntp2_frame_hex\":{frame_hex_json}}}}}",
                json_escape(&model)
            )
        };
        return http_json_response_ext("200 OK", "Ollama-SSPJ-Proxy-v1", &json, allowed_origin, "");
    }

    if method == "POST" && path == "/v1/audit-sanitize" {
        let obj = match parse_json_object(body) {
            Ok(o) => o,
            Err(e) => {
                return http_json_response_ext(
                    "400 Bad Request",
                    "Bad-JSON",
                    &format!("{{\"error\":\"{}\"}}", json_escape(&e)),
                    allowed_origin,
                    "",
                );
            }
        };
        let nums = match json_required_float_vector(&obj, &["vector", "thought", "values", "embedding"], 4) {
            Ok(v) => v,
            Err(e) => {
                return http_json_response_ext(
                    "400 Bad Request",
                    "Bad-Vector",
                    &format!("{{\"error\":\"{}\"}}", json_escape(&e)),
                    allowed_origin,
                    "",
                );
            }
        };
        let r_cut = nums.len() / 2;
        let (clean, cos) = sspj_sanitize_vector(&nums, r_cut, 0.05, 20261215);
        let tail_e_before: f64 = nums[r_cut..].iter().map(|v| v * v).sum::<f64>() / ((nums.len() - r_cut).max(1) as f64);
        let tail_e_after: f64 = clean[r_cut..].iter().map(|v| v * v).sum::<f64>() / ((clean.len() - r_cut).max(1) as f64);
        let prefix_len = clean.len().min(16);
        let (Ok(cos_str), Ok(eb_str), Ok(ea_str), Ok(vec_str)) = (
            fmt_json_f64(cos, 6),
            fmt_json_f64(tail_e_before, 6),
            fmt_json_f64(tail_e_after, 6),
            fmt_json_f64_slice(&clean[..prefix_len], 5),
        ) else {
            return http_json_response_ext(
                "400 Bad Request",
                "Non-Finite-Float",
                "{\"error\":\"non-finite floating-point overflow during computation\"}",
                allowed_origin,
                "",
            );
        };
        state.record_audit(
            config,
            "/v1/audit-sanitize",
            "SSPJ_CLEAN",
            nums.len() * 4,
            0,
            200,
            elapsed_ms(started_at),
            format!("dim={} tail {eb_str}->{ea_str}", nums.len()),
            "sspj",
        );
        let json = format!(
            "{{\"sspj_applied\":true,\"dim\":{},\"principal_rank\":{},\"principal_cosine\":{cos_str},\"covert_energy_before\":{eb_str},\"covert_energy_after\":{ea_str},\"sanitized_prefix\":[{vec_str}]}}",
            nums.len(),
            r_cut,
        );
        return http_json_response_ext("200 OK", "Sanitized-SSPJ", &json, allowed_origin, "");
    }

    if method == "POST" && path == "/v1/mera-compress" {
        let obj = match parse_json_object(body) {
            Ok(o) => o,
            Err(e) => {
                return http_json_response_ext(
                    "400 Bad Request",
                    "Bad-JSON",
                    &format!("{{\"error\":\"{}\"}}", json_escape(&e)),
                    allowed_origin,
                    "",
                );
            }
        };
        let nums = match json_required_float_vector(&obj, &["vector", "thought", "values", "boundary", "state"], 64) {
            Ok(v) => v,
            Err(e) => {
                return http_json_response_ext(
                    "400 Bad Request",
                    "Bad-Vector",
                    &format!("{{\"error\":\"{}\"}}", json_escape(&e)),
                    allowed_origin,
                    "",
                );
            }
        };
        let (bulk_ir, recon_err) = mera_isometric_compress_16x(&nums[..64]);
        let (Ok(ir_str), Ok(err_str)) = (
            fmt_json_f64_slice(&bulk_ir, 6),
            fmt_json_f64_exp(recon_err, 3),
        ) else {
            return http_json_response_ext(
                "400 Bad Request",
                "Non-Finite-Float",
                "{\"error\":\"non-finite floating-point overflow during computation\"}",
                allowed_origin,
                "",
            );
        };
        let json = format!(
            "{{\"mera_holography\":true,\"boundary_dim\":64,\"bulk_ir_dim\":4,\"compression_ratio_x\":16.0,\"exact_reconstruction_error\":{err_str},\"bulk_ir_state\":[{ir_str}]}}",
        );
        return http_json_response_ext("200 OK", "Holographic-MERA-16x", &json, allowed_origin, "");
    }

    if method == "POST" && path == "/v1/bridge-relay" {
        let obj = match parse_json_object(body) {
            Ok(o) => o,
            Err(e) => {
                return http_json_response_ext(
                    "400 Bad Request",
                    "Bad-JSON",
                    &format!("{{\"error\":\"{}\"}}", json_escape(&e)),
                    allowed_origin,
                    "",
                );
            }
        };
        let nums = match json_required_float_vector(&obj, &["vector", "thought", "values", "state"], 8) {
            Ok(v) => v,
            Err(e) => {
                return http_json_response_ext(
                    "400 Bad Request",
                    "Bad-Vector",
                    &format!("{{\"error\":\"{}\"}}", json_escape(&e)),
                    allowed_origin,
                    "",
                );
            }
        };
        let r_cut = nums.len() / 2;
        let (clean, cos) = sspj_sanitize_vector(&nums, r_cut, 0.03, 20261215);
        let mut relayed: Vec<f64> = clean
            .iter()
            .enumerate()
            .map(|(i, &x)| {
                let g = x / (1.0 + (-x).exp());
                0.88 * x + 0.12 * g * (((i + 1) as f64) * 0.17).cos()
            })
            .collect();
        let nrm_sq = relayed.iter().map(|v| v * v).sum::<f64>();
        if !nrm_sq.is_finite() {
            return http_json_response_ext(
                "400 Bad Request",
                "Non-Finite-Float",
                "{\"error\":\"non-finite floating-point overflow during computation\"}",
                allowed_origin,
                "",
            );
        }
        let nrm = nrm_sq.sqrt().max(1e-9);
        for v in &mut relayed {
            *v /= nrm;
        }
        let prefix_len = relayed.len().min(12);
        let (Ok(cos_str), Ok(rel_str)) = (
            fmt_json_f64(cos, 6),
            fmt_json_f64_slice(&relayed[..prefix_len], 5),
        ) else {
            return http_json_response_ext(
                "400 Bad Request",
                "Non-Finite-Float",
                "{\"error\":\"non-finite floating-point overflow during computation\"}",
                allowed_origin,
                "",
            );
        };
        let json = format!(
            "{{\"bridge_relay\":true,\"sspj_sanitized\":true,\"input_dim\":{},\"sspj_cosine\":{cos_str},\"relayed_unit_prefix\":[{rel_str}]}}",
            nums.len(),
        );
        return http_json_response_ext("200 OK", "Bridge-Relay-v4.0", &json, allowed_origin, "");
    }

    // SSPJ-07: Never forward unmatched paths blindly to local Ollama.
    state.record_audit(config, path, "ROUTE_NOT_ALLOWED", 0, 0, 404, elapsed_ms(started_at), "blocked unknown path".to_string(), "verify_err");
    http_json_response_ext(
        "404 Not Found",
        "Route-Not-Allowed",
        &format!("{{\"error\":\"route not allowed\",\"path\":\"{}\"}}", json_escape(path)),
        allowed_origin,
        "",
    )
}

enum ReadRequestResult {
    Empty,
    Ok(String),
    Timeout,
    PayloadTooLarge,
    BadRequest(&'static str),
}

fn read_full_http_request(stream: &mut TcpStream) -> ReadRequestResult {
    let _ = stream.set_read_timeout(Some(PROXY_READ_TIMEOUT));
    let _ = stream.set_write_timeout(Some(PROXY_WRITE_TIMEOUT));
    let deadline = Instant::now() + PROXY_REQUEST_DEADLINE;
    let mut data: Vec<u8> = Vec::with_capacity(4096);
    let mut chunk = [0u8; 8192];
    let mut body_start: Option<usize> = None;
    let mut expected_total: Option<usize> = None;

    loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return if data.is_empty() {
                ReadRequestResult::Empty
            } else {
                ReadRequestResult::Timeout
            };
        }
        if remaining < PROXY_READ_TIMEOUT {
            let _ = stream.set_read_timeout(Some(remaining));
        }

        match stream.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => {
                data.extend_from_slice(&chunk[..n]);
                if body_start.is_none() {
                    if let Some(hdr_end) = data.windows(4).position(|w| w == b"\r\n\r\n") {
                        if hdr_end > MAX_HTTP_HEADER_BYTES {
                            return ReadRequestResult::BadRequest("headers too large");
                        }
                        let start = hdr_end + 4;
                        let Ok(hdr_str) = std::str::from_utf8(&data[..hdr_end]) else {
                            return ReadRequestResult::BadRequest("invalid UTF-8 in request headers");
                        };
                        let headers = match parse_headers(hdr_str) {
                            Ok(h) => h,
                            Err(msg) => return ReadRequestResult::BadRequest(msg),
                        };
                        let content_len = match validate_content_length_and_encoding(&headers, data.len().saturating_sub(start)) {
                            Ok(cl) => cl.unwrap_or(0),
                            Err((true, _)) => return ReadRequestResult::PayloadTooLarge,
                            Err((false, msg)) => return ReadRequestResult::BadRequest(msg),
                        };
                        let Some(total) = start.checked_add(content_len) else {
                            return ReadRequestResult::PayloadTooLarge;
                        };
                        body_start = Some(start);
                        expected_total = Some(total);
                    } else if data.len() > MAX_HTTP_HEADER_BYTES {
                        return ReadRequestResult::BadRequest("headers too large");
                    }
                }
                if let Some(start) = body_start {
                    if data.len().saturating_sub(start) > MAX_HTTP_BODY_BYTES {
                        return ReadRequestResult::PayloadTooLarge;
                    }
                }
                if let Some(total) = expected_total {
                    if data.len() >= total {
                        break;
                    }
                }
            }
            Err(ref e) if e.kind() == ErrorKind::Interrupted => continue,
            Err(ref e) if matches!(e.kind(), ErrorKind::TimedOut | ErrorKind::WouldBlock) => {
                if data.is_empty() {
                    return ReadRequestResult::Empty;
                }
                if expected_total.map_or(false, |total| data.len() >= total) {
                    break;
                }
                return ReadRequestResult::Timeout;
            }
            Err(_) => {
                if data.is_empty() {
                    return ReadRequestResult::Empty;
                }
                if expected_total.map_or(false, |total| data.len() >= total) {
                    break;
                }
                return ReadRequestResult::BadRequest("connection read error");
            }
        }
    }
    if data.is_empty() {
        return ReadRequestResult::Empty;
    }
    if body_start.is_none() {
        return ReadRequestResult::BadRequest("incomplete HTTP headers");
    }
    if let Some(total) = expected_total {
        if data.len() < total {
            return ReadRequestResult::BadRequest("incomplete request body");
        }
        if data.len() > total {
            data.truncate(total);
        }
    }
    match String::from_utf8(data) {
        Ok(req) => ReadRequestResult::Ok(req),
        Err(_) => ReadRequestResult::BadRequest("invalid UTF-8 in request"),
    }
}

struct PoolInner {
    queue: VecDeque<TcpStream>,
    busy: usize,
    shutdown: bool,
}

struct BusyGuard<'a> {
    inner: &'a Mutex<PoolInner>,
}

impl Drop for BusyGuard<'_> {
    fn drop(&mut self) {
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        guard.busy = guard.busy.saturating_sub(1);
    }
}

struct ProxyWorkerPool {
    inner: Arc<Mutex<PoolInner>>,
    cvar: Arc<Condvar>,
    max_workers: usize,
    workers: Vec<JoinHandle<()>>,
}

impl ProxyWorkerPool {
    fn new(
        max_workers: usize,
        config: Arc<ProxyConfig>,
        state: Arc<ProxyState>,
        linger: Arc<Mutex<VecDeque<SaturatedLinger>>>,
    ) -> Result<Self, String> {
        let max_workers = max_workers.max(1);
        let inner = Arc::new(Mutex::new(PoolInner {
            queue: VecDeque::with_capacity(max_workers),
            busy: 0,
            shutdown: false,
        }));
        let cvar = Arc::new(Condvar::new());
        let mut pool = Self {
            inner,
            cvar,
            max_workers,
            workers: Vec::with_capacity(max_workers),
        };
        for id in 0..max_workers {
            let inner_w = Arc::clone(&pool.inner);
            let cvar_w = Arc::clone(&pool.cvar);
            let cfg_w = Arc::clone(&config);
            let st_w = Arc::clone(&state);
            let linger_w = Arc::clone(&linger);
            let handle = thread::Builder::new()
                .name(format!("sspj-proxy-w{id}"))
                .spawn(move || loop {
                    let stream = {
                        let mut guard = inner_w.lock().unwrap_or_else(|e| e.into_inner());
                        loop {
                            if let Some(s) = guard.queue.pop_front() {
                                guard.busy += 1;
                                break s;
                            }
                            if guard.shutdown {
                                return;
                            }
                            guard = cvar_w.wait(guard).unwrap_or_else(|e| e.into_inner());
                        }
                    };
                    let _busy_guard = BusyGuard { inner: &inner_w };
                    let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                        handle_proxy_connection(stream, &cfg_w, &st_w, Some(&linger_w));
                    }));
                })
                .map_err(|e| format!("failed to spawn SSPJ proxy worker thread {id}: {e}"))?;
            pool.workers.push(handle);
        }
        Ok(pool)
    }

    fn try_submit(&self, stream: TcpStream) -> Result<(), TcpStream> {
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if guard.shutdown || guard.busy + guard.queue.len() >= self.max_workers {
            return Err(stream);
        }
        guard.queue.push_back(stream);
        self.cvar.notify_one();
        Ok(())
    }
}

impl Drop for ProxyWorkerPool {
    fn drop(&mut self) {
        {
            let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            guard.shutdown = true;
            guard.queue.clear();
        }
        self.cvar.notify_all();
        for worker in self.workers.drain(..) {
            let _ = worker.join();
        }
    }
}

const SATURATED_DRAIN_LIMIT: usize = 8 * 1024;
const EARLY_REJECT_DRAIN_LIMIT: usize = 2 * MAX_HTTP_BODY_BYTES + MAX_HTTP_HEADER_BYTES;
const EARLY_REJECT_DRAIN_TIMEOUT: Duration = Duration::from_millis(100);
const SATURATED_WRITE_TIMEOUT: Duration = Duration::from_millis(25);
const SATURATED_LINGER_MAX_CONNS: usize = 32;
const SATURATED_LINGER_TTL: Duration = Duration::from_millis(250);

struct SaturatedLinger {
    stream: TcpStream,
    since: Instant,
    drained: usize,
    limit: usize,
}

fn drain_nonblocking_with_limit(stream: &mut TcpStream, drained: &mut usize, limit: usize) -> bool {
    let mut buf = [0u8; 8192];
    while *drained < limit {
        let to_read = (limit - *drained).min(buf.len());
        match stream.read(&mut buf[..to_read]) {
            Ok(0) => return true,
            Ok(n) => *drained += n,
            Err(e) if e.kind() == ErrorKind::Interrupted => continue,
            Err(e) if e.kind() == ErrorKind::WouldBlock => return false,
            Err(_) => return true,
        }
    }
    true
}

fn drain_nonblocking(stream: &mut TcpStream, drained: &mut usize) -> bool {
    drain_nonblocking_with_limit(stream, drained, SATURATED_DRAIN_LIMIT)
}

fn write_all_nonblocking_bounded(stream: &mut TcpStream, mut data: &[u8], timeout: Duration) {
    let deadline = Instant::now() + timeout;
    while !data.is_empty() {
        match stream.write(data) {
            Ok(0) => break,
            Ok(n) => data = &data[n..],
            Err(e) if e.kind() == ErrorKind::Interrupted => continue,
            Err(e) if e.kind() == ErrorKind::WouldBlock => {
                if Instant::now() >= deadline {
                    break;
                }
                thread::sleep(Duration::from_millis(1));
            }
            Err(_) => break,
        }
    }
    let _ = stream.flush();
}

fn sweep_saturated_linger(linger: &mut VecDeque<SaturatedLinger>, force_all: bool) {
    let now = Instant::now();
    let mut keep = VecDeque::with_capacity(linger.len());
    while let Some(mut entry) = linger.pop_front() {
        let done = drain_nonblocking_with_limit(&mut entry.stream, &mut entry.drained, entry.limit);
        let expired = now.duration_since(entry.since) >= SATURATED_LINGER_TTL;
        if force_all || done || expired {
            drop(entry.stream);
        } else {
            keep.push_back(entry);
        }
    }
    *linger = keep;
}

fn push_linger_entry(linger: &Mutex<VecDeque<SaturatedLinger>>, entry: SaturatedLinger) {
    let mut guard = linger.lock().unwrap_or_else(|e| e.into_inner());
    while guard.len() >= SATURATED_LINGER_MAX_CONNS {
        if let Some(mut oldest) = guard.pop_front() {
            let _ = drain_nonblocking_with_limit(&mut oldest.stream, &mut oldest.drained, oldest.limit);
        }
    }
    guard.push_back(entry);
}

fn respond_saturated(mut stream: TcpStream) -> Option<SaturatedLinger> {
    let nonblocking = stream.set_nonblocking(true).is_ok();
    let resp = http_json_response_ext(
        "503 Service Unavailable",
        "Proxy-Saturated",
        "{\"error\":\"proxy busy; max concurrent connections reached\"}",
        None,
        "Retry-After: 1\r\n",
    );
    if !nonblocking {
        let _ = stream.set_write_timeout(Some(SATURATED_WRITE_TIMEOUT));
        let _ = stream.write_all(resp.as_bytes());
        let _ = stream.flush();
        let _ = stream.shutdown(Shutdown::Write);
        return None;
    }
    // Drain unread request bytes before close so Linux sends FIN instead of RST.
    let mut drained = 0usize;
    let mut done = drain_nonblocking(&mut stream, &mut drained);
    write_all_nonblocking_bounded(&mut stream, resp.as_bytes(), SATURATED_WRITE_TIMEOUT);
    let _ = stream.shutdown(Shutdown::Write);
    if !done {
        done = drain_nonblocking(&mut stream, &mut drained);
    }
    if done {
        None
    } else {
        Some(SaturatedLinger {
            stream,
            since: Instant::now(),
            drained,
            limit: SATURATED_DRAIN_LIMIT,
        })
    }
}

fn respond_early_reject(mut stream: TcpStream, resp: &str) -> Option<SaturatedLinger> {
    let nonblocking = stream.set_nonblocking(true).is_ok();
    if !nonblocking {
        let _ = stream.set_write_timeout(Some(SATURATED_WRITE_TIMEOUT));
        let _ = stream.write_all(resp.as_bytes());
        let _ = stream.flush();
        let _ = stream.shutdown(Shutdown::Write);
        return None;
    }
    // Bounded drain + half-close + linger so eager 1 MiB+ writes receive 413/400 FIN instead of TCP RST.
    let mut drained = 0usize;
    let mut done = drain_nonblocking_with_limit(&mut stream, &mut drained, EARLY_REJECT_DRAIN_LIMIT);
    write_all_nonblocking_bounded(&mut stream, resp.as_bytes(), SATURATED_WRITE_TIMEOUT);
    let _ = stream.shutdown(Shutdown::Write);
    let deadline = Instant::now() + EARLY_REJECT_DRAIN_TIMEOUT;
    while !done && Instant::now() < deadline {
        done = drain_nonblocking_with_limit(&mut stream, &mut drained, EARLY_REJECT_DRAIN_LIMIT);
        if !done {
            thread::sleep(Duration::from_millis(1));
        }
    }
    if done {
        None
    } else {
        Some(SaturatedLinger {
            stream,
            since: Instant::now(),
            drained,
            limit: EARLY_REJECT_DRAIN_LIMIT,
        })
    }
}

fn handle_proxy_connection(
    mut stream: TcpStream,
    config: &ProxyConfig,
    state: &ProxyState,
    linger: Option<&Mutex<VecDeque<SaturatedLinger>>>,
) {
    let _ = stream.set_read_timeout(Some(PROXY_READ_TIMEOUT));
    let _ = stream.set_write_timeout(Some(PROXY_WRITE_TIMEOUT));
    match read_full_http_request(&mut stream) {
        ReadRequestResult::Empty => {}
        ReadRequestResult::Timeout => {
            let resp = http_json_response_ext(
                "408 Request Timeout",
                "Request-Timeout",
                "{\"error\":\"request timeout\"}",
                None,
                "",
            );
            let _ = stream.write_all(resp.as_bytes());
            let _ = stream.flush();
        }
        ReadRequestResult::PayloadTooLarge => {
            let resp = http_json_response_ext(
                "413 Payload Too Large",
                "Payload-Too-Large",
                "{\"error\":\"payload too large (max 1 MiB)\"}",
                None,
                "",
            );
            if let (Some(entry), Some(q)) = (respond_early_reject(stream, &resp), linger) {
                push_linger_entry(q, entry);
            }
        }
        ReadRequestResult::BadRequest(msg) => {
            let resp = http_json_response_ext(
                "400 Bad Request",
                "Bad-Request",
                &format!("{{\"error\":\"{}\"}}", json_escape(msg)),
                None,
                "",
            );
            if let (Some(entry), Some(q)) = (respond_early_reject(stream, &resp), linger) {
                push_linger_entry(q, entry);
            }
        }
        ReadRequestResult::Ok(req) => {
            let resp = handle_http_request_with_state(&req, config, state);
            let _ = stream.write_all(resp.as_bytes());
            let _ = stream.flush();
        }
    }
}

fn serve_listener_until(
    listener: TcpListener,
    config: Arc<ProxyConfig>,
    state: Arc<ProxyState>,
    max_workers: usize,
    shutdown: Option<Arc<AtomicBool>>,
) -> Result<(), String> {
    let linger = Arc::new(Mutex::new(VecDeque::<SaturatedLinger>::new()));
    let pool = ProxyWorkerPool::new(max_workers, config, state, Arc::clone(&linger))?;
    for stream_res in listener.incoming() {
        {
            let mut guard = linger.lock().unwrap_or_else(|e| e.into_inner());
            sweep_saturated_linger(&mut guard, false);
        }
        if shutdown.as_ref().map_or(false, |flag| flag.load(Ordering::Acquire)) {
            break;
        }
        let stream = match stream_res {
            Ok(s) => s,
            Err(_) => continue,
        };
        if let Err(rejected) = pool.try_submit(stream) {
            if let Some(entry) = respond_saturated(rejected) {
                push_linger_entry(&linger, entry);
            }
        }
    }
    let mut guard = linger.lock().unwrap_or_else(|e| e.into_inner());
    sweep_saturated_linger(&mut guard, true);
    Ok(())
}

pub fn serve_firewall_proxy(bind_addr: &str) -> Result<(), String> {
    let host = bind_addr.rsplit_once(':').map(|(host, _)| host).unwrap_or(bind_addr);
    let host = host.trim_matches(['[', ']']);
    if !matches!(host, "127.0.0.1" | "localhost" | "::1") {
        return Err("refusing non-loopback proxy bind because this command has no deployment-key configuration; bind to loopback".to_string());
    }
    let config = Arc::new(ProxyConfig::try_from_env()?);
    let state = Arc::new(ProxyState::load_or_new_with_redact(
        config.counter_state_path.clone(),
        config.audit_log_path.clone(),
        &config,
    )?);
    let listener = TcpListener::bind(bind_addr).map_err(|e| e.to_string())?;
    eprintln!(
        "[neuralese-sdk v4.3.0] SSPJ Firewall Proxy v1 (hardened, workers={MAX_PROXY_WORKERS}) listening on http://{bind_addr}"
    );
    if config.proxy_token.is_none() && !config.dev_mode {
        eprintln!("[neuralese-sdk] warning: NEURALESE_PROXY_TOKEN unset; protected routes will return 503 (set NEURALESE_DEV_MODE=1 for local dev)");
    }
    if config.psk_hex.is_none() && !config.allow_unauthenticated_ephemeral {
        eprintln!("[neuralese-sdk] warning: NEURALESE_PSK_HEX unset; /v2/ntp04-handshake will refuse auth_mode=0x00 with 503");
    }
    if config.embed_fail_closed {
        eprintln!("[neuralese-sdk] /api/embed upstream fail-closed enabled (503 when upstream unavailable)");
    }
    if config.audit_log_path.is_some() {
        eprintln!("[neuralese-sdk] persistent redacted audit log enabled");
    }
    serve_listener_until(listener, config, state, MAX_PROXY_WORKERS, None)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ntp_v04::Role;
    use crate::x25519::x25519_public_key;

    fn dev_config() -> ProxyConfig {
        ProxyConfig {
            dev_mode: true,
            dev_ref_keys: true,
            allow_unauthenticated_ephemeral: true,
            ..ProxyConfig::default()
        }
    }

    fn auth_config(token: &str) -> ProxyConfig {
        ProxyConfig {
            proxy_token: Some(token.to_string()),
            psk_hex: Some(hex_encode(b"unit-test-psk-20261225")),
            ..ProxyConfig::default()
        }
    }

    fn extract_json_str(resp: &str, key: &str) -> String {
        let (_, body) = resp.split_once("\r\n\r\n").unwrap();
        let obj = parse_json_object(body).unwrap_or_else(|e| panic!("invalid JSON ({e}) in {body}"));
        json_opt_str(&obj, key)
            .unwrap_or_else(|e| panic!("bad {key} ({e}) in {body}"))
            .unwrap_or_else(|| panic!("missing {key} in {body}"))
            .to_string()
    }

    fn extract_json_u64(resp: &str, key: &str) -> u64 {
        let (_, body) = resp.split_once("\r\n\r\n").unwrap();
        let obj = parse_json_object(body).unwrap_or_else(|e| panic!("invalid JSON ({e}) in {body}"));
        json_opt_u64(&obj, key)
            .unwrap_or_else(|e| panic!("bad {key} ({e}) in {body}"))
            .unwrap_or_else(|| panic!("missing {key} in {body}"))
    }

    fn test_client_keypair(seed: u8) -> ([u8; 32], [u8; 32], [u8; 32]) {
        let mut priv_k = [seed; 32];
        priv_k[0] &= 248;
        priv_k[31] &= 127;
        priv_k[31] |= 64;
        let pub_k = x25519_public_key(&priv_k);
        let nonce = [seed.wrapping_add(0x40); 32];
        (priv_k, pub_k, nonce)
    }


    fn live_http(addr: std::net::SocketAddr, request: &str) -> String {
        let mut stream = TcpStream::connect(addr).expect("connect live proxy");
        stream
            .set_read_timeout(Some(Duration::from_secs(120)))
            .unwrap();
        stream
            .set_write_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        stream.write_all(request.as_bytes()).unwrap();
        stream.flush().unwrap();
        let mut response = String::new();
        stream.read_to_string(&mut response).unwrap();
        response
    }

    #[test]
    fn test_http_proxy_v4_ntp2_ollama_and_audit_log() {
        let cfg = dev_config();
        let st = ProxyState::default();
        let h = handle_http_request_with_state("GET /health HTTP/1.1\r\n\r\n", &cfg, &st);
        assert!(h.contains("\"protocol\":\"NTP/2\""));
        let p = handle_http_request_with_state("POST /v2/ntp2-pack HTTP/1.1\r\n\r\n{}", &cfg, &st);
        assert!(p.contains("\"ntp2_wire_bytes\":52"));
        let frame_hex = extract_json_str(&p, "frame_hex");
        let u = handle_http_request_with_state(
            &format!("POST /v2/ntp2-verify-unpack HTTP/1.1\r\n\r\n{{\"frame_hex\":\"{frame_hex}\"}}"),
            &cfg,
            &st,
        );
        assert!(u.contains("\"ntp2_verified\":true"));
        let bad = handle_http_request_with_state(
            "POST /v2/ntp2-verify-unpack HTTP/1.1\r\n\r\n{\"frame_hex\":\"4e545032021f40000400040000000000000000000000000000000000000000000000000000000000000000000000000000000000\"}",
            &cfg,
            &st,
        );
        assert!(bad.contains("400 Bad Request"));
        let missing_frame = handle_http_request_with_state("POST /v2/ntp2-verify-unpack HTTP/1.1\r\n\r\n{}", &cfg, &st);
        assert!(missing_frame.contains("400 Bad Request"));
        assert!(missing_frame.contains("missing frame_hex"));

        let emb = handle_http_request_with_state(
            "POST /api/embed HTTP/1.1\r\n\r\n{\"model\":\"smollm2:135m\",\"input\":\"local agent relay\"}",
            &cfg,
            &st,
        );
        assert!(emb.contains("\"sspj_firewall\":{\"sanitized\":true"));
        assert!(emb.contains("\"ntp2_frame_hex\":\"4e545032"));

        let rel = handle_http_request_with_state(
            "POST /v2/ntp2-relay HTTP/1.1\r\n\r\n{\"text\":\"two phones no cloud latent relay\"}",
            &cfg,
            &st,
        );
        assert!(rel.contains("\"relay_ok\":true"));

        let audit = handle_http_request_with_state("GET /v1/audit-log HTTP/1.1\r\n\r\n", &cfg, &st);
        assert!(audit.contains("\"firewall\":\"SSPJ-Proxy-v1\""));
        assert!(audit.contains("\"ollama_requests_intercepted\":"));

        let p3 = handle_http_request_with_state("POST /v2/ntp03-pack HTTP/1.1\r\n\r\n{\"seq_nonce\": 7}", &cfg, &st);
        assert!(p3.contains("\"ntp03_wire_bytes\":76"));
        let hex3 = extract_json_str(&p3, "frame_hex");
        let req = format!("POST /v2/ntp03-verify-unpack HTTP/1.1\r\n\r\n{{\"frame_hex\":\"{hex3}\"}}");
        assert!(handle_http_request_with_state(&req, &cfg, &st).contains("\"ntp03_verified\":true"));
        assert!(
            handle_http_request_with_state(&req, &cfg, &st).contains("400 Bad Request"),
            "replayed v0.3 frame must be rejected"
        );
    }

    #[test]
    fn test_sspj02_cors_wildcard_removed_and_allowlist_enforced() {
        let mut cfg = auth_config("tok-cors");
        cfg.allowed_origins = vec!["https://app.local".to_string(), "*".to_string()];
        let st = ProxyState::default();

        let health = handle_http_request_with_state("GET /health HTTP/1.1\r\n\r\n", &cfg, &st);
        assert!(!health.contains("Access-Control-Allow-Origin: *"));
        assert!(!health.contains("Access-Control-Allow-Origin:"));

        let preflight_evil = handle_http_request_with_state(
            "OPTIONS /v1/audit-log HTTP/1.1\r\nOrigin: https://evil.example\r\n\r\n",
            &cfg,
            &st,
        );
        assert!(preflight_evil.starts_with("HTTP/1.1 403 Forbidden"));
        assert!(!preflight_evil.contains("Access-Control-Allow-Origin:"));

        let preflight_none = handle_http_request_with_state("OPTIONS /v1/audit-log HTTP/1.1\r\n\r\n", &cfg, &st);
        assert!(preflight_none.starts_with("HTTP/1.1 403 Forbidden"));

        let post_evil = handle_http_request_with_state(
            "POST /v2/ntp04-rotate HTTP/1.1\r\nOrigin: https://evil.example\r\nAuthorization: Bearer tok-cors\r\n\r\n{}",
            &cfg,
            &st,
        );
        assert!(post_evil.starts_with("HTTP/1.1 403 Forbidden"));
        assert!(!post_evil.contains("Access-Control-Allow-Origin:"));

        let preflight_ok = handle_http_request_with_state(
            "OPTIONS /v1/audit-log HTTP/1.1\r\nOrigin: https://app.local\r\n\r\n",
            &cfg,
            &st,
        );
        assert!(preflight_ok.starts_with("HTTP/1.1 200 OK"));
        assert!(preflight_ok.contains("Access-Control-Allow-Origin: https://app.local\r\n"));
        assert!(!preflight_ok.contains("Access-Control-Allow-Origin: *"));
        assert!(preflight_ok.contains("Vary: Origin\r\n"));

        let get_ok = handle_http_request_with_state(
            "GET /v1/audit-log HTTP/1.1\r\nOrigin: https://app.local\r\nAuthorization: Bearer tok-cors\r\n\r\n",
            &cfg,
            &st,
        );
        assert!(get_ok.starts_with("HTTP/1.1 200 OK"));
        assert!(get_ok.contains("Access-Control-Allow-Origin: https://app.local\r\n"));
    }

    fn extract_header_value<'a>(resp: &'a str, name: &str) -> Option<&'a str> {
        let (head, _) = resp.split_once("\r\n\r\n")?;
        for line in head.split("\r\n").skip(1) {
            if let Some((k, v)) = line.split_once(':') {
                if k.eq_ignore_ascii_case(name) {
                    return Some(v.trim());
                }
            }
        }
        None
    }

    fn extract_resp_body(resp: &str) -> &str {
        resp.split_once("\r\n\r\n").map(|(_, b)| b).unwrap_or("")
    }

    #[test]
    fn test_sspj03_bearer_auth_fail_closed_and_health_minimal() {
        let unset_cfg = ProxyConfig::default();
        let st = ProxyState::default();

        let health = handle_http_request_with_state("GET /health HTTP/1.1\r\n\r\n", &unset_cfg, &st);
        assert!(health.starts_with("HTTP/1.1 200 OK"));
        assert!(health.contains("\"status\":\"ok\""));
        assert!(health.contains("\"protocol\":\"NTP/2\""));
        assert!(health.contains("\"halted\":false"));
        assert!(!health.contains("post_lindblad_chsh"));
        assert!(!health.contains("heyting_triples_verified"));

        for req in [
            "GET /v1/audit-log HTTP/1.1\r\n\r\n",
            "GET /v1/audit-log?format=jsonl HTTP/1.1\r\n\r\n",
            "POST /v1/control/halt HTTP/1.1\r\n\r\n{}",
            "POST /v2/ntp04-handshake HTTP/1.1\r\n\r\n{}",
            "POST /v2/ntp04-confirm HTTP/1.1\r\n\r\n{}",
            "POST /v2/ntp04-pack HTTP/1.1\r\n\r\n{}",
            "POST /v2/ntp04-unpack HTTP/1.1\r\n\r\n{}",
            "POST /v2/ntp04-verify-unpack HTTP/1.1\r\n\r\n{}",
            "POST /v2/ntp04-rotate HTTP/1.1\r\n\r\n{}",
            "POST /v2/ntp2-pack HTTP/1.1\r\n\r\n{}",
            "POST /v2/ntp02-verify-unpack HTTP/1.1\r\n\r\n{}",
            "POST /v2/ntp03-verify-unpack HTTP/1.1\r\n\r\n{}",
        ] {
            let resp = handle_http_request_with_state(req, &unset_cfg, &st);
            assert!(resp.starts_with("HTTP/1.1 503 Service Unavailable"), "expected 503 for {req}, got {resp}");
        }

        let cfg = auth_config("super-secret-token");
        for req in [
            "GET /v1/audit-log HTTP/1.1\r\n\r\n",
            "GET /v1/audit-log?format=jsonl HTTP/1.1\r\n\r\n",
            "POST /v1/control/halt HTTP/1.1\r\n\r\n{}",
            "POST /v1/control/halt HTTP/1.1\r\nAuthorization: Bearer wrong-token\r\n\r\n{}",
            "GET /v1/audit-log HTTP/1.1\r\nAuthorization: Basic c3VwZXI=\r\n\r\n",
            "GET /v1/audit-log HTTP/1.1\r\nAuthorization: Bearer wrong-token\r\n\r\n",
            "GET /v1/audit-log HTTP/1.1\r\nAuthorization: Bearer  super-secret-token\r\n\r\n",
            "GET /v1/audit-log HTTP/1.1\r\nAuthorization: Bearer super-secret-token\r\nAuthorization: Bearer super-secret-token\r\n\r\n",
            "POST /v2/ntp04-handshake HTTP/1.1\r\n\r\n{}",
            "POST /v2/ntp04-confirm HTTP/1.1\r\n\r\n{}",
            "POST /v2/ntp04-pack HTTP/1.1\r\n\r\n{}",
            "POST /v2/ntp04-unpack HTTP/1.1\r\n\r\n{}",
            "POST /v2/ntp04-rotate HTTP/1.1\r\n\r\n{}",
        ] {
            let resp = handle_http_request_with_state(req, &cfg, &st);
            assert!(resp.starts_with("HTTP/1.1 401 Unauthorized"), "expected 401 for {req}, got {resp}");
            assert!(resp.contains("WWW-Authenticate: Bearer\r\n"));
        }

        let ok = handle_http_request_with_state(
            "GET /v1/audit-log HTTP/1.1\r\nAuthorization: Bearer super-secret-token\r\n\r\n",
            &cfg,
            &st,
        );
        assert!(ok.starts_with("HTTP/1.1 200 OK"));
    }

    #[test]
    fn test_sspj04_concurrent_two_session_isolation_and_bound() {
        let mut cfg = auth_config("tok-sess");
        cfg.max_ntp04_sessions = 2;
        let psk = b"unit-test-psk-20261225";
        let st = ProxyState::default();

        let (a_priv, a_pub, a_nonce) = test_client_keypair(0x11);
        let (b_priv, b_pub, b_nonce) = test_client_keypair(0x22);
        let (_, c_pub, c_nonce) = test_client_keypair(0x33);

        // Session A handshake + mutual c_confirm
        let hs_a = handle_http_request_with_state(
            &format!(
                "POST /v2/ntp04-handshake HTTP/1.1\r\nAuthorization: Bearer tok-sess\r\nX-Neuralese-Session-Id: sess-a\r\n\r\n{{\"c_pub_hex\":\"{}\",\"c_nonce_hex\":\"{}\"}}",
                hex_encode(&a_pub),
                hex_encode(&a_nonce)
            ),
            &cfg,
            &st,
        );
        assert!(hs_a.starts_with("HTTP/1.1 200 OK"), "{hs_a}");
        let s_pub_a: [u8; 32] = hex_decode(&extract_json_str(&hs_a, "s_pub_hex")).unwrap().try_into().unwrap();
        let s_nonce_a: [u8; 32] = hex_decode(&extract_json_str(&hs_a, "s_nonce_hex")).unwrap().try_into().unwrap();
        let (mut cli_a, tr_a) = Ntp04Session::from_handshake(Role::Client, &a_priv, &s_pub_a, &a_nonce, &s_nonce_a, DEFAULT_BASIS_DESCRIPTOR, psk).unwrap();
        let conf_a = handle_http_request_with_state(
            &format!(
                "POST /v2/ntp04-confirm HTTP/1.1\r\nAuthorization: Bearer tok-sess\r\nX-Neuralese-Session-Id: sess-a\r\n\r\n{{\"c_confirm_hex\":\"{}\"}}",
                hex_encode(&tr_a.c_confirm)
            ),
            &cfg,
            &st,
        );
        assert!(conf_a.starts_with("HTTP/1.1 200 OK"), "{conf_a}");

        // Attempt to hijack/overwrite sess-a MUST return 409 Conflict
        let hijack = handle_http_request_with_state(
            &format!(
                "POST /v2/ntp04-handshake HTTP/1.1\r\nAuthorization: Bearer tok-sess\r\nX-Neuralese-Session-Id: sess-a\r\n\r\n{{\"c_pub_hex\":\"{}\",\"c_nonce_hex\":\"{}\"}}",
                hex_encode(&b_pub),
                hex_encode(&b_nonce)
            ),
            &cfg,
            &st,
        );
        assert!(hijack.starts_with("HTTP/1.1 409 Conflict"), "{hijack}");

        // Session B handshake + mutual c_confirm succeeds without affecting A
        let hs_b = handle_http_request_with_state(
            &format!(
                "POST /v2/ntp04-handshake HTTP/1.1\r\nAuthorization: Bearer tok-sess\r\nX-Neuralese-Session-Id: sess-b\r\n\r\n{{\"c_pub_hex\":\"{}\",\"c_nonce_hex\":\"{}\"}}",
                hex_encode(&b_pub),
                hex_encode(&b_nonce)
            ),
            &cfg,
            &st,
        );
        assert!(hs_b.starts_with("HTTP/1.1 200 OK"), "{hs_b}");
        let s_pub_b: [u8; 32] = hex_decode(&extract_json_str(&hs_b, "s_pub_hex")).unwrap().try_into().unwrap();
        let s_nonce_b: [u8; 32] = hex_decode(&extract_json_str(&hs_b, "s_nonce_hex")).unwrap().try_into().unwrap();
        let (mut cli_b, tr_b) = Ntp04Session::from_handshake(Role::Client, &b_priv, &s_pub_b, &b_nonce, &s_nonce_b, DEFAULT_BASIS_DESCRIPTOR, psk).unwrap();
        let conf_b = handle_http_request_with_state(
            &format!(
                "POST /v2/ntp04-confirm HTTP/1.1\r\nAuthorization: Bearer tok-sess\r\nX-Neuralese-Session-Id: sess-b\r\n\r\n{{\"c_confirm_hex\":\"{}\"}}",
                hex_encode(&tr_b.c_confirm)
            ),
            &cfg,
            &st,
        );
        assert!(conf_b.starts_with("HTTP/1.1 200 OK"), "{conf_b}");

        // Capacity bound (max=2) refuses 3rd session without evicting A or B
        let hs_c = handle_http_request_with_state(
            &format!(
                "POST /v2/ntp04-handshake HTTP/1.1\r\nAuthorization: Bearer tok-sess\r\nX-Neuralese-Session-Id: sess-c\r\n\r\n{{\"c_pub_hex\":\"{}\",\"c_nonce_hex\":\"{}\"}}",
                hex_encode(&c_pub),
                hex_encode(&c_nonce)
            ),
            &cfg,
            &st,
        );
        assert!(hs_c.starts_with("HTTP/1.1 503 Service Unavailable"), "{hs_c}");

        // Path-traversal session key rejected
        let bad_key = handle_http_request_with_state(
            "POST /v2/ntp04-pack HTTP/1.1\r\nAuthorization: Bearer tok-sess\r\nX-Neuralese-Session-Id: ../evil\r\n\r\n{}",
            &cfg,
            &st,
        );
        assert!(bad_key.starts_with("HTTP/1.1 400 Bad Request"));

        // Missing/unknown session_id rejected
        let missing = handle_http_request_with_state("POST /v2/ntp04-pack HTTP/1.1\r\nAuthorization: Bearer tok-sess\r\n\r\n{}", &cfg, &st);
        assert!(missing.starts_with("HTTP/1.1 400 Bad Request"));
        let unknown = handle_http_request_with_state(
            "POST /v2/ntp04-rotate HTTP/1.1\r\nAuthorization: Bearer tok-sess\r\nX-Neuralese-Session-Id: missing\r\n\r\n{}",
            &cfg,
            &st,
        );
        assert!(unknown.starts_with("HTTP/1.1 404 Not Found"));

        // Rotate B only; A remains untouched at epoch 0
        let rot_b = handle_http_request_with_state(
            "POST /v2/ntp04-rotate HTTP/1.1\r\nAuthorization: Bearer tok-sess\r\nX-Neuralese-Session-Id: sess-b\r\n\r\n{}",
            &cfg,
            &st,
        );
        assert!(rot_b.starts_with("HTTP/1.1 200 OK"));
        assert_eq!(extract_json_u64(&rot_b, "epoch"), 1);

        let thought: Vec<f64> = (0..64).map(|i| ((i as f64) * 0.23).cos()).collect();
        let f_a = cli_a.pack_frame(&thought).unwrap();
        let f_b = cli_b.pack_frame(&thought).unwrap();

        let cross = handle_http_request_with_state(
            &format!(
                "POST /v2/ntp04-verify-unpack HTTP/1.1\r\nAuthorization: Bearer tok-sess\r\nX-Neuralese-Session-Id: sess-a\r\n\r\n{{\"frame_hex\":\"{}\"}}",
                hex_encode(&f_b)
            ),
            &cfg,
            &st,
        );
        assert!(cross.starts_with("HTTP/1.1 400 Bad Request"));

        let ok_a = handle_http_request_with_state(
            &format!(
                "POST /v2/ntp04-verify-unpack HTTP/1.1\r\nAuthorization: Bearer tok-sess\r\nX-Neuralese-Session-Id: sess-a\r\n\r\n{{\"frame_hex\":\"{}\"}}",
                hex_encode(&f_a)
            ),
            &cfg,
            &st,
        );
        assert!(ok_a.starts_with("HTTP/1.1 200 OK"), "{ok_a}");
        assert_eq!(extract_json_u64(&ok_a, "epoch"), 0);
        assert_eq!(extract_json_u64(&ok_a, "seq"), 1);
    }

    #[test]
    fn test_sspj05_dev_ref_keys_blocked_by_default_and_ntp04_psk_required() {
        let cfg = auth_config("tok-ref");
        let st = ProxyState::default();

        for path in [
            "/v2/ntp2-pack",
            "/v2/ntp2-verify-unpack",
            "/v2/ntp2-relay",
            "/v2/ntp02-pack",
            "/v2/ntp02-verify-unpack",
            "/v2/ntp03-pack",
            "/v2/ntp03-verify-unpack",
        ] {
            let resp = handle_http_request_with_state(
                &format!("POST {path} HTTP/1.1\r\nAuthorization: Bearer tok-ref\r\n\r\n{{}}"),
                &cfg,
                &st,
            );
            assert!(resp.starts_with("HTTP/1.1 403 Forbidden"), "expected 403 for {path}, got {resp}");
        }

        let emb = handle_http_request_with_state(
            "POST /api/embed HTTP/1.1\r\nAuthorization: Bearer tok-ref\r\n\r\n{\"model\":\"smollm2:135m\",\"input\":\"no ref key\"}",
            &cfg,
            &st,
        );
        assert!(emb.starts_with("HTTP/1.1 200 OK"));
        assert!(emb.contains("\"ntp2_frame_hex\":null"));

        // NTP-04 via HTTP refuses unauthenticated handshake when PSK is unset
        let mut no_psk_cfg = cfg.clone();
        no_psk_cfg.psk_hex = None;
        let (_, c_pub, c_nonce) = test_client_keypair(0x55);
        let hs_denied = handle_http_request_with_state(
            &format!(
                "POST /v2/ntp04-handshake HTTP/1.1\r\nAuthorization: Bearer tok-ref\r\n\r\n{{\"c_pub_hex\":\"{}\",\"c_nonce_hex\":\"{}\"}}",
                hex_encode(&c_pub),
                hex_encode(&c_nonce)
            ),
            &no_psk_cfg,
            &st,
        );
        assert!(hs_denied.starts_with("HTTP/1.1 503 Service Unavailable"), "{hs_denied}");
    }

    #[test]
    fn test_sspj07_sspj08_path_traversal_and_oversized_body_413() {
        let cfg = auth_config("tok-edge");
        let st = ProxyState::default();

        for bad_path in ["/v1/../api/generate", "/v1/%2e%2e/api/tags", "/v1/..\\secret"] {
            let resp = handle_http_request_with_state(
                &format!("GET {bad_path} HTTP/1.1\r\nAuthorization: Bearer tok-edge\r\n\r\n"),
                &cfg,
                &st,
            );
            assert!(resp.starts_with("HTTP/1.1 400 Bad Request"), "expected 400 for {bad_path}, got {resp}");
        }

        let unknown = handle_http_request_with_state(
            "GET /api/tags HTTP/1.1\r\nAuthorization: Bearer tok-edge\r\n\r\n",
            &cfg,
            &st,
        );
        assert!(unknown.starts_with("HTTP/1.1 404 Not Found"), "{unknown}");

        let big_body = "x".repeat(MAX_HTTP_BODY_BYTES + 1);
        let big_resp = handle_http_request_with_state(
            &format!(
                "POST /v1/audit-sanitize HTTP/1.1\r\nAuthorization: Bearer tok-edge\r\nContent-Length: {}\r\n\r\n{big_body}",
                big_body.len()
            ),
            &cfg,
            &st,
        );
        assert!(big_resp.starts_with("HTTP/1.1 413 Payload Too Large"), "{big_resp}");

        // Real TCP loopback check for read_full_http_request returning PayloadTooLarge without truncation
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let handle = std::thread::spawn(move || {
            let (mut srv, _) = listener.accept().unwrap();
            matches!(read_full_http_request(&mut srv), ReadRequestResult::PayloadTooLarge)
        });
        let mut cli = TcpStream::connect(addr).unwrap();
        let header = format!(
            "POST /v1/audit-sanitize HTTP/1.1\r\nContent-Length: {}\r\n\r\n",
            MAX_HTTP_BODY_BYTES + 10
        );
        cli.write_all(header.as_bytes()).unwrap();
        cli.flush().unwrap();
        assert!(handle.join().unwrap(), "oversized Content-Length must yield PayloadTooLarge");

        // Reject Transfer-Encoding: chunked
        let listener2 = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr2 = listener2.local_addr().unwrap();
        let handle2 = std::thread::spawn(move || {
            let (mut srv, _) = listener2.accept().unwrap();
            matches!(read_full_http_request(&mut srv), ReadRequestResult::BadRequest(_))
        });
        let mut cli2 = TcpStream::connect(addr2).unwrap();
        cli2.write_all(b"POST /v1/audit-sanitize HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n").unwrap();
        cli2.flush().unwrap();
        assert!(handle2.join().unwrap(), "chunked encoding must yield BadRequest");
    }

    #[test]
    fn test_ntp05_proxy_counter_state_persists_across_restart() {
        let dir = std::env::temp_dir().join(format!("neuralese_proxy_persist_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let state_path = dir.join("replay_state.json");

        let mut cfg = dev_config();
        cfg.counter_state_path = Some(state_path.clone());

        let st1 = ProxyState::load_or_new(Some(state_path.clone())).unwrap();
        let p2 = handle_http_request_with_state("POST /v2/ntp02-pack HTTP/1.1\r\n\r\n{\"seq_nonce\": 1}", &cfg, &st1);
        let hex2 = extract_json_str(&p2, "frame_hex");
        let v2_req = format!("POST /v2/ntp02-verify-unpack HTTP/1.1\r\n\r\n{{\"frame_hex\":\"{hex2}\"}}");
        assert!(handle_http_request_with_state(&v2_req, &cfg, &st1).contains("\"ntp02_verified\":true"));

        let p3 = handle_http_request_with_state("POST /v2/ntp03-pack HTTP/1.1\r\n\r\n{\"seq_nonce\": 1}", &cfg, &st1);
        let hex3 = extract_json_str(&p3, "frame_hex");
        let v3_req = format!("POST /v2/ntp03-verify-unpack HTTP/1.1\r\n\r\n{{\"frame_hex\":\"{hex3}\"}}");
        assert!(handle_http_request_with_state(&v3_req, &cfg, &st1).contains("\"ntp03_verified\":true"));
        drop(st1);

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&state_path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }

        // Simulated restart with fresh ProxyState loaded from disk
        let st2 = ProxyState::load_or_new(Some(state_path.clone())).unwrap();
        assert!(handle_http_request_with_state(&v2_req, &cfg, &st2).starts_with("HTTP/1.1 400 Bad Request"));
        assert!(handle_http_request_with_state(&v3_req, &cfg, &st2).starts_with("HTTP/1.1 400 Bad Request"));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_gap09_control_halt_auth_fail_closed_and_no_rearm() {
        let unset_cfg = ProxyConfig::default();
        let cfg = auth_config("tok-halt-secret-99");
        let st = ProxyState::default();

        // Non-dev unset token fails closed with 503 and does NOT halt.
        let unset_halt = handle_http_request_with_state("POST /v1/control/halt HTTP/1.1\r\n\r\n{}", &unset_cfg, &st);
        assert!(unset_halt.starts_with("HTTP/1.1 503 Service Unavailable"), "{unset_halt}");
        assert!(!st.is_halted());

        // Missing or wrong bearer token returns 401 and does NOT halt.
        for bad in [
            "POST /v1/control/halt HTTP/1.1\r\n\r\n{}",
            "POST /v1/control/halt HTTP/1.1\r\nAuthorization: Bearer wrong\r\n\r\n{}",
        ] {
            let resp = handle_http_request_with_state(bad, &cfg, &st);
            assert!(resp.starts_with("HTTP/1.1 401 Unauthorized"), "{resp}");
            assert!(!st.is_halted());
        }

        let health_before = handle_http_request_with_state("GET /health HTTP/1.1\r\n\r\n", &cfg, &st);
        assert!(health_before.contains("\"status\":\"ok\""));
        assert!(health_before.contains("\"halted\":false"));

        // Authorized halt succeeds and records halted_at + reason.
        let halt_resp = handle_http_request_with_state(
            "POST /v1/control/halt HTTP/1.1\r\nAuthorization: Bearer tok-halt-secret-99\r\n\r\n{\"reason\":\"operator emergency stop\"}",
            &cfg,
            &st,
        );
        assert!(halt_resp.starts_with("HTTP/1.1 200 OK"), "{halt_resp}");
        assert!(halt_resp.contains("\"ok\":true"));
        assert!(halt_resp.contains("\"halted\":true"));
        assert!(halt_resp.contains("\"reason\":\"operator emergency stop\""));
        let halted_at = extract_json_str(&halt_resp, "halted_at");
        assert!(halted_at.ends_with("+00:00") && halted_at.contains('T'), "{halted_at}");
        assert!(st.is_halted());

        // Second halt is idempotent and preserves the first halted_at + reason.
        let halt_again = handle_http_request_with_state(
            "POST /v1/control/halt HTTP/1.1\r\nAuthorization: Bearer tok-halt-secret-99\r\n\r\n{\"reason\":\"later reason\"}",
            &cfg,
            &st,
        );
        assert!(halt_again.starts_with("HTTP/1.1 200 OK"), "{halt_again}");
        assert_eq!(extract_json_str(&halt_again, "halted_at"), halted_at);
        assert_eq!(extract_json_str(&halt_again, "reason"), "operator emergency stop");

        // /health stays accessible and reports halted: true without leaking internal reason.
        let health_after = handle_http_request_with_state("GET /health HTTP/1.1\r\n\r\n", &cfg, &st);
        assert!(health_after.starts_with("HTTP/1.1 200 OK"));
        assert!(health_after.contains("\"status\":\"halted\""));
        assert!(health_after.contains("\"halted\":true"));
        assert!(!health_after.contains("operator emergency stop"));

        // All operational routes fail closed with 503 {"error":"proxy_halted","halted":true}.
        for path in [
            "/v2/ntp02-pack",
            "/v2/ntp02-verify-unpack",
            "/v2/ntp03-pack",
            "/v2/ntp03-verify-unpack",
            "/v2/ntp04-handshake",
            "/v2/ntp04-confirm",
            "/v2/ntp04-pack",
            "/v2/ntp04-verify-unpack",
            "/v2/ntp04-rotate",
            "/v2/ntp05-pack",
            "/v2/ntp05-verify-unpack",
            "/v2/ntp2-pack",
            "/v2/ntp2-verify-unpack",
            "/v2/ntp2-relay",
            "/api/embed",
            "/api/embeddings",
            "/v1/audit-sanitize",
            "/v1/mera-compress",
            "/v1/bridge-relay",
        ] {
            let resp = handle_http_request_with_state(
                &format!("POST {path} HTTP/1.1\r\nAuthorization: Bearer tok-halt-secret-99\r\n\r\n{{}}"),
                &cfg,
                &st,
            );
            assert!(resp.starts_with("HTTP/1.1 503 Service Unavailable"), "expected 503 for {path}, got {resp}");
            assert_eq!(extract_resp_body(&resp), "{\"error\":\"proxy_halted\",\"halted\":true}");
        }

        // No auto-rearm endpoint exists (all return 404 and halted stays true).
        for req in [
            "POST /v1/control/rearm HTTP/1.1\r\nAuthorization: Bearer tok-halt-secret-99\r\n\r\n{}",
            "POST /v1/control/unhalt HTTP/1.1\r\nAuthorization: Bearer tok-halt-secret-99\r\n\r\n{}",
            "DELETE /v1/control/halt HTTP/1.1\r\nAuthorization: Bearer tok-halt-secret-99\r\n\r\n",
        ] {
            let resp = handle_http_request_with_state(req, &cfg, &st);
            assert!(resp.starts_with("HTTP/1.1 404 Not Found"), "expected 404 for {req}, got {resp}");
            assert!(st.is_halted());
        }

        // Audit log remains readable with auth while halted and records kill_switch_active:true.
        let audit_jsonl = handle_http_request_with_state(
            "GET /v1/audit-log?format=jsonl HTTP/1.1\r\nAuthorization: Bearer tok-halt-secret-99\r\n\r\n",
            &cfg,
            &st,
        );
        assert!(audit_jsonl.starts_with("HTTP/1.1 200 OK"));
        assert!(audit_jsonl.contains("\"component\":\"kill_switch\""));
        assert!(audit_jsonl.contains("\"kill_switch_active\":true"));
        assert!(audit_jsonl.contains("\"verdict\":\"PROXY_HALTED\""));
    }

    #[test]
    fn test_gap09_audit_log_jsonl_ring_bound_cursor_and_redaction() {
        let secret_token = "tok-audit-SUPERSECRET-token-88";
        let raw_psk = "unit-test-psk-20261225";
        let psk_hex = hex_encode(raw_psk.as_bytes());
        let cfg = auth_config(secret_token);
        let st = ProxyState::default();

        // Auth checks on ?format=jsonl
        let unset = handle_http_request_with_state(
            "GET /v1/audit-log?format=jsonl HTTP/1.1\r\n\r\n",
            &ProxyConfig::default(),
            &st,
        );
        assert!(unset.starts_with("HTTP/1.1 503 Service Unavailable"));
        let unauth = handle_http_request_with_state(
            "GET /v1/audit-log?format=jsonl HTTP/1.1\r\n\r\n",
            &cfg,
            &st,
        );
        assert!(unauth.starts_with("HTTP/1.1 401 Unauthorized"));

        // Invalid query params fail cleanly with 400.
        for bad_q in [
            "/v1/audit-log?format=xml",
            "/v1/audit-log?since=-1",
            "/v1/audit-log?since=bad_cursor",
            "/v1/audit-log?format=jsonl&format=json",
            "/v1/audit-log?since=1&since=2",
        ] {
            let resp = handle_http_request_with_state(
                &format!("GET {bad_q} HTTP/1.1\r\nAuthorization: Bearer {secret_token}\r\n\r\n"),
                &cfg,
                &st,
            );
            assert!(resp.starts_with("HTTP/1.1 400 Bad Request"), "expected 400 for {bad_q}, got {resp}");
        }

        // Push more than MAX_AUDIT_EVENTS (500) entries total (2 auth rejections above + 536 sanitizes + 1 canary 404 + 1 halt = 540).
        let total = (MAX_AUDIT_EVENTS + 40) as u64;
        for i in 0..total - 4 {
            let req = format!(
                "POST /v1/audit-sanitize?token=query_secret_{i} HTTP/1.1\r\nAuthorization: Bearer {secret_token}\r\n\r\n{{\"vector\":[0.5,-0.2,0.3,0.1]}}"
            );
            let r = handle_http_request_with_state(&req, &cfg, &st);
            assert!(r.starts_with("HTTP/1.1 200 OK"));
        }
        // Inject canary secrets into an unknown path + halt reason to verify redaction end-to-end.
        let canary_path = format!(
            "GET /v1/probe-sk-canarySECRET1234-AIzaSyDummyCanaryKey999?api_key=query_key_777 HTTP/1.1\r\nAuthorization: Bearer {secret_token}\r\n\r\n"
        );
        let r_canary_path = handle_http_request_with_state(&canary_path, &cfg, &st);
        assert!(r_canary_path.starts_with("HTTP/1.1 404 Not Found"));
        let r_halt = handle_http_request_with_state(
            &format!(
                "POST /v1/control/halt HTTP/1.1\r\nAuthorization: Bearer {secret_token}\r\n\r\n{{\"reason\":\"tok={secret_token} psk={psk_hex} raw={raw_psk} Bearer leaked_bearer_999 sk-canarySECRET1234 AIzaSyDummyCanaryKey999 CANARY_SECRET_XYZ\"}}"
            ),
            &cfg,
            &st,
        );
        assert!(r_halt.starts_with("HTTP/1.1 200 OK"));

        let jsonl_resp = handle_http_request_with_state(
            &format!("GET /v1/audit-log?format=jsonl HTTP/1.1\r\nAuthorization: Bearer {secret_token}\r\n\r\n"),
            &cfg,
            &st,
        );
        assert!(jsonl_resp.starts_with("HTTP/1.1 200 OK"));
        assert_eq!(extract_header_value(&jsonl_resp, "content-type"), Some("application/x-ndjson"));
        let cursor = extract_header_value(&jsonl_resp, "x-audit-cursor")
            .expect("missing X-Audit-Cursor")
            .parse::<u64>()
            .unwrap();
        assert_eq!(cursor, total);

        let body = extract_resp_body(&jsonl_resp);
        let lines: Vec<&str> = body.lines().collect();
        assert_eq!(lines.len(), MAX_AUDIT_EVENTS, "ring buffer must cap at {MAX_AUDIT_EVENTS}");
        let expected_first = total - (MAX_AUDIT_EVENTS as u64) + 1;
        for (idx, line) in lines.iter().enumerate() {
            let expected_seq = expected_first + (idx as u64);
            assert!(line.contains(&format!("\"seq\":{expected_seq},")), "line {idx} seq mismatch: {line}");
            assert!(line.contains("\"schema_version\":\"proto-agi-trace/1.0\""));
            for required in [
                "\"trace_id\":\"tr_",
                "\"ts\":\"",
                "\"component\":\"",
                "\"tier\":",
                "\"model_id\":null",
                "\"cost_usd\":0.0",
                "\"budget_remaining_usd\":0.0",
                "\"latency_ms\":",
                "\"tokens_in\":0",
                "\"tokens_out\":0",
                "\"firewall_decision\":\"",
                "\"sensitive\":false",
                "\"approval_status\":\"not_required\"",
                "\"kill_switch_active\":",
                "\"route_reason\":\"",
                "\"status\":\"",
                "\"metadata\":{",
            ] {
                assert!(line.contains(required), "missing {required} in {line}");
            }
        }

        // Verify zero secret leaks in both JSONL and JSON views.
        let json_resp = handle_http_request_with_state(
            &format!("GET /v1/audit-log?format=json&since={} HTTP/1.1\r\nAuthorization: Bearer {secret_token}\r\n\r\n", total - 2),
            &cfg,
            &st,
        );
        assert!(json_resp.starts_with("HTTP/1.1 200 OK"));
        assert_eq!(extract_header_value(&json_resp, "x-audit-cursor"), Some(total.to_string().as_str()));
        let json_body = extract_resp_body(&json_resp);
        assert!(json_body.contains("\"firewall\":\"SSPJ-Proxy-v1\""));
        assert!(json_body.contains(&format!("\"seq\":{}", total - 1)));
        assert!(json_body.contains(&format!("\"seq\":{total}")));
        assert!(!json_body.contains(&format!("\"seq\":{}", total - 2)));

        for haystack in [body, json_body, extract_resp_body(&r_halt)] {
            for leak in [
                secret_token,
                psk_hex.as_str(),
                raw_psk,
                "leaked_bearer_999",
                "sk-canarySECRET1234",
                "AIzaSyDummyCanaryKey999",
                "CANARY_SECRET_XYZ",
                "query_secret_",
                "query_key_777",
            ] {
                assert!(!haystack.contains(leak), "secret leaked in output: {leak} within {haystack}");
            }
        }

        // Cursor pagination via ?since=
        let since_resp = handle_http_request_with_state(
            &format!("GET /v1/audit-log?format=jsonl&since={} HTTP/1.1\r\nAuthorization: Bearer {secret_token}\r\n\r\n", total - 5),
            &cfg,
            &st,
        );
        assert!(since_resp.starts_with("HTTP/1.1 200 OK"));
        assert_eq!(extract_header_value(&since_resp, "x-audit-cursor"), Some(total.to_string().as_str()));
        let since_lines: Vec<&str> = extract_resp_body(&since_resp).lines().collect();
        assert_eq!(since_lines.len(), 5);
        assert!(since_lines[0].contains(&format!("\"seq\":{}", total - 4)));
        assert!(since_lines[4].contains(&format!("\"seq\":{total}")));

        let empty_resp = handle_http_request_with_state(
            &format!("GET /v1/audit-log?format=jsonl&since={total} HTTP/1.1\r\nAuthorization: Bearer {secret_token}\r\n\r\n"),
            &cfg,
            &st,
        );
        assert!(empty_resp.starts_with("HTTP/1.1 200 OK"));
        assert_eq!(extract_header_value(&empty_resp, "x-audit-cursor"), Some(total.to_string().as_str()));
        assert_eq!(extract_resp_body(&empty_resp), "");
    }

    #[test]
    fn test_sspj06_ntp04_c_confirm_mutual_verification() {
        let cfg = auth_config("tok-confirm");
        let psk = b"unit-test-psk-20261225";
        let st = ProxyState::default();

        let (c_priv, c_pub, c_nonce) = test_client_keypair(0x44);
        let hs = handle_http_request_with_state(
            &format!(
                "POST /v2/ntp04-handshake HTTP/1.1\r\nAuthorization: Bearer tok-confirm\r\nX-Neuralese-Session-Id: sess-confirm\r\n\r\n{{\"c_pub_hex\":\"{}\",\"c_nonce_hex\":\"{}\"}}",
                hex_encode(&c_pub),
                hex_encode(&c_nonce)
            ),
            &cfg,
            &st,
        );
        assert!(hs.starts_with("HTTP/1.1 200 OK"), "{hs}");
        assert!(hs.contains("\"confirmed\":false"));
        assert!(hs.contains("\"c_confirm_required\":true"));

        let s_pub: [u8; 32] = hex_decode(&extract_json_str(&hs, "s_pub_hex")).unwrap().try_into().unwrap();
        let s_nonce: [u8; 32] = hex_decode(&extract_json_str(&hs, "s_nonce_hex")).unwrap().try_into().unwrap();
        let (mut cli, tr_c) = Ntp04Session::from_handshake(
            Role::Client,
            &c_priv,
            &s_pub,
            &c_nonce,
            &s_nonce,
            DEFAULT_BASIS_DESCRIPTOR,
            psk,
        )
        .unwrap();
        let s_confirm: [u8; 32] = hex_decode(&extract_json_str(&hs, "s_confirm_hex")).unwrap().try_into().unwrap();
        Ntp04Session::verify_peer_confirm(&tr_c.s_confirm, &s_confirm).unwrap();

        let thought: Vec<f64> = (0..64).map(|i| ((i as f64) * 0.23).cos()).collect();
        let frame = cli.pack_frame(&thought).unwrap();

        // Protected session endpoints MUST reject with 403 before c_confirm.
        for (path, payload) in [
            ("/v2/ntp04-pack", "{}".to_string()),
            ("/v2/ntp04-verify-unpack", format!("{{\"frame_hex\":\"{}\"}}", hex_encode(&frame))),
            ("/v2/ntp04-rotate", "{}".to_string()),
        ] {
            let resp = handle_http_request_with_state(
                &format!(
                    "POST {path} HTTP/1.1\r\nAuthorization: Bearer tok-confirm\r\nX-Neuralese-Session-Id: sess-confirm\r\n\r\n{payload}"
                ),
                &cfg,
                &st,
            );
            assert!(resp.starts_with("HTTP/1.1 403 Forbidden"), "expected 403 for {path} before confirm, got {resp}");
            assert!(resp.contains("\"c_confirm_required\":true"));
        }

        // Unauthenticated confirm -> 401; unknown session -> 404.
        let conf_unauth = handle_http_request_with_state(
            "POST /v2/ntp04-confirm HTTP/1.1\r\nX-Neuralese-Session-Id: sess-confirm\r\n\r\n{}",
            &cfg,
            &st,
        );
        assert!(conf_unauth.starts_with("HTTP/1.1 401 Unauthorized"));
        let conf_unknown = handle_http_request_with_state(
            &format!(
                "POST /v2/ntp04-confirm HTTP/1.1\r\nAuthorization: Bearer tok-confirm\r\nX-Neuralese-Session-Id: no-such\r\n\r\n{{\"c_confirm_hex\":\"{}\"}}",
                hex_encode(&tr_c.c_confirm)
            ),
            &cfg,
            &st,
        );
        assert!(conf_unknown.starts_with("HTTP/1.1 404 Not Found"));

        // Missing, malformed, wrong-length, and 1-bit flipped c_confirm ALL rejected with 403.
        let mut wrong_confirm = tr_c.c_confirm;
        wrong_confirm[0] ^= 0x01;
        for body in [
            "{}".to_string(),
            "{\"c_confirm_hex\":\"zzzz\"}".to_string(),
            "{\"c_confirm_hex\":\"001122\"}".to_string(),
            format!("{{\"c_confirm_hex\":\"{}\"}}", hex_encode(&wrong_confirm)),
        ] {
            let resp = handle_http_request_with_state(
                &format!(
                    "POST /v2/ntp04-confirm HTTP/1.1\r\nAuthorization: Bearer tok-confirm\r\nX-Neuralese-Session-Id: sess-confirm\r\n\r\n{body}"
                ),
                &cfg,
                &st,
            );
            assert!(resp.starts_with("HTTP/1.1 403 Forbidden"), "expected 403 for {body}, got {resp}");
        }

        // Session still unconfirmed after failed confirm attempts.
        let still_blocked = handle_http_request_with_state(
            "POST /v2/ntp04-pack HTTP/1.1\r\nAuthorization: Bearer tok-confirm\r\nX-Neuralese-Session-Id: sess-confirm\r\n\r\n{}",
            &cfg,
            &st,
        );
        assert!(still_blocked.starts_with("HTTP/1.1 403 Forbidden"));

        // Valid c_confirm activates the session.
        let conf_ok = handle_http_request_with_state(
            &format!(
                "POST /v2/ntp04-confirm HTTP/1.1\r\nAuthorization: Bearer tok-confirm\r\nX-Neuralese-Session-Id: sess-confirm\r\n\r\n{{\"c_confirm_hex\":\"{}\"}}",
                hex_encode(&tr_c.c_confirm)
            ),
            &cfg,
            &st,
        );
        assert!(conf_ok.starts_with("HTTP/1.1 200 OK"), "{conf_ok}");
        assert!(conf_ok.contains("\"confirmed\":true"));
        assert!(conf_ok.contains("\"status\":\"active\""));

        // Duplicate confirm refused with 409.
        let conf_dup = handle_http_request_with_state(
            &format!(
                "POST /v2/ntp04-confirm HTTP/1.1\r\nAuthorization: Bearer tok-confirm\r\nX-Neuralese-Session-Id: sess-confirm\r\n\r\n{{\"c_confirm_hex\":\"{}\"}}",
                hex_encode(&tr_c.c_confirm)
            ),
            &cfg,
            &st,
        );
        assert!(conf_dup.starts_with("HTTP/1.1 409 Conflict"), "{conf_dup}");

        // Now unpack, pack, and rotate all succeed.
        let unp_ok = handle_http_request_with_state(
            &format!(
                "POST /v2/ntp04-verify-unpack HTTP/1.1\r\nAuthorization: Bearer tok-confirm\r\nX-Neuralese-Session-Id: sess-confirm\r\n\r\n{{\"frame_hex\":\"{}\"}}",
                hex_encode(&frame)
            ),
            &cfg,
            &st,
        );
        assert!(unp_ok.starts_with("HTTP/1.1 200 OK"), "{unp_ok}");
        let pack_ok = handle_http_request_with_state(
            "POST /v2/ntp04-pack HTTP/1.1\r\nAuthorization: Bearer tok-confirm\r\nX-Neuralese-Session-Id: sess-confirm\r\n\r\n{}",
            &cfg,
            &st,
        );
        assert!(pack_ok.starts_with("HTTP/1.1 200 OK"), "{pack_ok}");
        let rot_ok = handle_http_request_with_state(
            "POST /v2/ntp04-rotate HTTP/1.1\r\nAuthorization: Bearer tok-confirm\r\nX-Neuralese-Session-Id: sess-confirm\r\n\r\n{}",
            &cfg,
            &st,
        );
        assert!(rot_ok.starts_with("HTTP/1.1 200 OK"), "{rot_ok}");
    }

    #[test]
    fn test_proxy_refuses_non_loopback_bind_with_reference_keys() {
        let err = serve_firewall_proxy("0.0.0.0:0").unwrap_err();
        assert_eq!(err, "refusing non-loopback proxy bind because this command has no deployment-key configuration; bind to loopback");
    }

    #[test]
    fn test_sspj09_stalled_connections_do_not_block_health_and_enforce_timeout() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let cfg = Arc::new(auth_config("tok-sspj09"));
        let st = Arc::new(ProxyState::default());
        let shutdown = Arc::new(AtomicBool::new(false));
        let shutdown_srv = Arc::clone(&shutdown);
        let srv_handle = thread::spawn(move || {
            serve_listener_until(listener, cfg, st, MAX_PROXY_WORKERS, Some(shutdown_srv)).unwrap();
        });

        // Open two stalled TCP clients that sleep 5s: one silent (0 bytes), one partial headers.
        let silent = thread::spawn(move || {
            let mut s = TcpStream::connect(addr).unwrap();
            let _ = s.set_read_timeout(Some(Duration::from_secs(2)));
            thread::sleep(Duration::from_secs(5));
            let mut buf = [0u8; 256];
            s.read(&mut buf)
        });
        let partial = thread::spawn(move || {
            let mut s = TcpStream::connect(addr).unwrap();
            let _ = s.set_read_timeout(Some(Duration::from_secs(2)));
            s.write_all(b"GET /health HTTP/1.1\r\nX-Stall: ").unwrap();
            s.flush().unwrap();
            thread::sleep(Duration::from_secs(5));
            let mut buf = String::new();
            let _ = s.read_to_string(&mut buf);
            buf
        });

        // Give the server a brief moment to accept both stalled sockets onto workers.
        thread::sleep(Duration::from_millis(80));

        // GET /health must respond in < 1s despite both stalled connections.
        let t0 = Instant::now();
        let mut health_cli = TcpStream::connect(addr).unwrap();
        health_cli.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        health_cli
            .write_all(b"GET /health HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n")
            .unwrap();
        health_cli.flush().unwrap();
        let mut resp = String::new();
        health_cli.read_to_string(&mut resp).unwrap();
        let elapsed = t0.elapsed();

        assert!(resp.starts_with("HTTP/1.1 200 OK"), "unexpected health response: {resp}");
        assert!(resp.contains("\"status\":\"ok\""), "missing ok status: {resp}");
        assert!(elapsed < Duration::from_secs(1), "/health stalled for {elapsed:?}");

        // Partial stalled header must have been cut off with 408 Request Timeout well before 5s.
        let silent_res = silent.join().unwrap();
        let partial_resp = partial.join().unwrap();
        assert!(
            matches!(silent_res, Ok(0) | Err(_)),
            "silent stalled connection should close cleanly, got {silent_res:?}"
        );
        assert!(
            partial_resp.starts_with("HTTP/1.1 408 Request Timeout"),
            "expected 408 for stalled partial headers, got {partial_resp:?}"
        );

        shutdown.store(true, Ordering::Release);
        let _ = TcpStream::connect(addr);
        srv_handle.join().unwrap();
    }

    #[test]
    fn test_sspj09_worker_pool_saturation_returns_503_and_recovers() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let cfg = Arc::new(auth_config("tok-sspj09-sat"));
        let st = Arc::new(ProxyState::default());
        let shutdown = Arc::new(AtomicBool::new(false));
        let shutdown_srv = Arc::clone(&shutdown);
        let srv_handle = thread::spawn(move || {
            serve_listener_until(listener, cfg, st, 2, Some(shutdown_srv)).unwrap();
        });

        // Saturate both workers with stalled partial-header sockets.
        let mut stalls = Vec::new();
        for _ in 0..2 {
            let mut s = TcpStream::connect(addr).unwrap();
            s.write_all(b"GET /health HTTP/1.1\r\nX-Hold: ").unwrap();
            s.flush().unwrap();
            stalls.push(s);
        }
        thread::sleep(Duration::from_millis(80));

        // 3rd concurrent request MUST immediately receive 503 Service Unavailable (< 1s).
        let t0 = Instant::now();
        let mut overflow = TcpStream::connect(addr).unwrap();
        overflow.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        overflow
            .write_all(b"GET /health HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n")
            .unwrap();
        overflow.flush().unwrap();
        let mut sat_resp = String::new();
        overflow.read_to_string(&mut sat_resp).unwrap();
        let elapsed = t0.elapsed();
        assert!(sat_resp.starts_with("HTTP/1.1 503 Service Unavailable"), "expected 503, got {sat_resp:?}");
        assert!(elapsed < Duration::from_secs(1), "503 took too long: {elapsed:?}");

        // Dropping stalled clients frees the workers; /health must recover cleanly.
        drop(stalls);
        thread::sleep(Duration::from_millis(100));
        let mut ok_cli = TcpStream::connect(addr).unwrap();
        ok_cli.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        ok_cli
            .write_all(b"GET /health HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n")
            .unwrap();
        ok_cli.flush().unwrap();
        let mut ok_resp = String::new();
        ok_cli.read_to_string(&mut ok_resp).unwrap();
        assert!(ok_resp.starts_with("HTTP/1.1 200 OK"), "expected recovery 200, got {ok_resp:?}");

        shutdown.store(true, Ordering::Release);
        let _ = TcpStream::connect(addr);
        srv_handle.join().unwrap();
    }

    #[test]
    fn test_sspj08_content_length_rejects_leading_plus() {
        let headers = [("Content-Length", "+5")];
        assert_eq!(
            validate_content_length_and_encoding(&headers, 5),
            Err((false, "invalid content-length"))
        );
    }

    fn assert_400_valid_json(resp: &str, ctx: &str) {
        assert!(resp.starts_with("HTTP/1.1 400 Bad Request"), "expected 400 for {ctx}, got: {resp}");
        let body = extract_resp_body(resp);
        let obj = parse_json_object(body).unwrap_or_else(|e| panic!("invalid JSON error for {ctx}: {e}; body={body}"));
        assert!(obj.contains_key("error"), "missing error key for {ctx}: {body}");
        assert!(!body.contains("NaN") && !body.contains("inf") && !body.contains("Infinity"), "non-finite in error for {ctx}: {body}");
    }

    #[test]
    fn test_sspj08_bug1_non_finite_and_overflow_rejected_with_valid_json() {
        let cfg = auth_config("tok-sspj08-b1");
        let st = ProxyState::default();
        let nine_309 = "9".repeat(309);
        let vec_1e308_x64 = vec!["1e308"; 64].join(",");
        let vec_1e308_x8 = vec!["1e308"; 8].join(",");
        let vec_1e308_x4 = vec!["1e308"; 4].join(",");
        let vec_valid_64 = (0..64).map(|i| format!("{:.3}", (i as f64) * 0.01)).collect::<Vec<_>>().join(",");
        let vec_valid_8 = "0.1,0.2,0.3,0.4,0.5,0.6,0.7,0.8";

        for (path, payload) in [
            ("/v1/audit-sanitize", "{\"vector\":[1e309,0.1,0.2,0.3]}".to_string()),
            ("/v1/audit-sanitize", format!("{{\"vector\":[{nine_309},0.1,0.2,0.3]}}")),
            ("/v1/audit-sanitize", format!("{{\"vector\":[{vec_1e308_x4}]}}")),
            ("/v1/audit-sanitize", "{\"vector\":[1.0,1.0,1e200,1.0]}".to_string()),
            ("/v1/audit-sanitize", "{\"vector\":[NaN,0.1,0.2,0.3]}".to_string()),
            ("/v1/audit-sanitize", "{\"vector\":[Infinity,0.1,0.2,0.3]}".to_string()),
            ("/v1/audit-sanitize", "{\"vector\":[-Infinity,0.1,0.2,0.3]}".to_string()),
            ("/v1/mera-compress", "{\"vector\":[1e309]}".to_string()),
            ("/v1/mera-compress", format!("{{\"vector\":[{vec_1e308_x64}]}}")),
            ("/v1/mera-compress", "{\"vector\":[NaN]}".to_string()),
            ("/v1/mera-compress", "{\"vector\":[Infinity]}".to_string()),
            ("/v1/bridge-relay", "{\"vector\":[1e309,1,1,1,1,1,1,1]}".to_string()),
            ("/v1/bridge-relay", format!("{{\"vector\":[{vec_1e308_x8}]}}")),
            ("/v1/bridge-relay", "{\"vector\":[NaN,1,1,1,1,1,1,1]}".to_string()),
            ("/v1/bridge-relay", "{\"vector\":[-Infinity,1,1,1,1,1,1,1]}".to_string()),
        ] {
            let resp = handle_http_request_with_state(
                &format!("POST {path} HTTP/1.1\r\nAuthorization: Bearer tok-sspj08-b1\r\n\r\n{payload}"),
                &cfg,
                &st,
            );
            assert_400_valid_json(&resp, &format!("{path} {payload}"));
        }

        // Valid finite vectors still return 200 with strictly valid RFC 8259 JSON.
        for (path, payload) in [
            ("/v1/audit-sanitize", "{\"vector\":[0.8,-0.4,0.6,0.2,0.42,-0.42,0.42,-0.42]}".to_string()),
            ("/v1/mera-compress", format!("{{\"vector\":[{vec_valid_64}]}}")),
            ("/v1/bridge-relay", format!("{{\"vector\":[{vec_valid_8}]}}")),
        ] {
            let resp = handle_http_request_with_state(
                &format!("POST {path} HTTP/1.1\r\nAuthorization: Bearer tok-sspj08-b1\r\n\r\n{payload}"),
                &cfg,
                &st,
            );
            assert!(resp.starts_with("HTTP/1.1 200 OK"), "expected 200 for valid {path}, got {resp}");
            parse_json_object(extract_resp_body(&resp)).expect("valid 200 JSON");
        }
    }

    #[test]
    fn test_sspj08_bug2_strict_rfc8259_dup_keys_u64_overflow_escapes_and_depth() {
        let cfg = auth_config("tok-sspj08-b2");
        let st = ProxyState::default();
        let psk = b"unit-test-psk-20261225";

        let (c_priv, c_pub, c_nonce) = test_client_keypair(0x77);
        let cp_hex = hex_encode(&c_pub);
        let cn_hex = hex_encode(&c_nonce);

        // Duplicate keys on handshake (including escaped-unicode duplicate key)
        for bad_body in [
            format!("{{\"session_id\":\"dup-a\",\"session_id\":\"dup-b\",\"c_pub_hex\":\"{cp_hex}\",\"c_nonce_hex\":\"{cn_hex}\"}}"),
            format!("{{\"session_id\":\"dup-a\",\"session_\\u0069d\":\"dup-b\",\"c_pub_hex\":\"{cp_hex}\",\"c_nonce_hex\":\"{cn_hex}\"}}"),
            format!("{{\"c_pub_hex\":\"{cp_hex}\",\"c_pub_hex\":\"zzzz\",\"c_nonce_hex\":\"{cn_hex}\"}}"),
            format!("{{\"session_id\":{},\"c_pub_hex\":\"{cp_hex}\",\"c_nonce_hex\":\"{cn_hex}\"}}", "9".repeat(100)),
            format!("{{\"session_id\":18446744073709551616,\"c_pub_hex\":\"{cp_hex}\",\"c_nonce_hex\":\"{cn_hex}\"}}"),
            format!("{{\"session_id\":-1,\"c_pub_hex\":\"{cp_hex}\",\"c_nonce_hex\":\"{cn_hex}\"}}"),
            format!("{{\"c_pub_hex\":\"{cp_hex}\",\"c_nonce_hex\":\"{cn_hex}\"}} trailing"),
            "{\"a\":\"\\x41\"}".to_string(),
            "{\"a\":\"\\uD800\"}".to_string(),
            "{\"a\":\"raw\nnewline\"}".to_string(),
            "{\"a\":01}".to_string(),
            "{\"a\":1.}".to_string(),
        ] {
            let resp = handle_http_request_with_state(
                &format!("POST /v2/ntp04-handshake HTTP/1.1\r\nAuthorization: Bearer tok-sspj08-b2\r\n\r\n{bad_body}"),
                &cfg,
                &st,
            );
            assert_400_valid_json(&resp, &bad_body);
        }

        // Depth > 64 fails closed with 400 (no stack overflow)
        let deep_obj = format!("{}1{}", "{\"a\":".repeat(65), "}".repeat(65));
        let deep_arr = format!("{}1.0{}", "[".repeat(65), "]".repeat(65));
        for (path, payload) in [
            ("/v2/ntp04-handshake", deep_obj),
            ("/v1/audit-sanitize", deep_arr),
        ] {
            let resp = handle_http_request_with_state(
                &format!("POST {path} HTTP/1.1\r\nAuthorization: Bearer tok-sspj08-b2\r\n\r\n{payload}"),
                &cfg,
                &st,
            );
            assert_400_valid_json(&resp, &format!("depth>64 {path}"));
        }

        // Valid handshake followed by duplicate c_confirm_hex (good first + bad second) -> 400 and stays unconfirmed!
        let hs = handle_http_request_with_state(
            &format!(
                "POST /v2/ntp04-handshake HTTP/1.1\r\nAuthorization: Bearer tok-sspj08-b2\r\nX-Neuralese-Session-Id: sess-dup-cc\r\n\r\n{{\"note\":\"\\\"session_id\\\":\\\"spoofed\\\"\",\"c_pub_hex\":\"{cp_hex}\",\"c_nonce_hex\":\"{cn_hex}\"}}"
            ),
            &cfg,
            &st,
        );
        assert!(hs.starts_with("HTTP/1.1 200 OK"), "{hs}");
        let s_pub: [u8; 32] = hex_decode(&extract_json_str(&hs, "s_pub_hex")).unwrap().try_into().unwrap();
        let s_nonce: [u8; 32] = hex_decode(&extract_json_str(&hs, "s_nonce_hex")).unwrap().try_into().unwrap();
        let (_cli, tr) = Ntp04Session::from_handshake(Role::Client, &c_priv, &s_pub, &c_nonce, &s_nonce, DEFAULT_BASIS_DESCRIPTOR, psk).unwrap();
        let dup_cc = format!(
            "{{\"c_confirm_hex\":\"{}\",\"c_confirm_hex\":\"{}\"}}",
            hex_encode(&tr.c_confirm),
            "00".repeat(32)
        );
        let conf_dup = handle_http_request_with_state(
            &format!("POST /v2/ntp04-confirm HTTP/1.1\r\nAuthorization: Bearer tok-sspj08-b2\r\nX-Neuralese-Session-Id: sess-dup-cc\r\n\r\n{dup_cc}"),
            &cfg,
            &st,
        );
        assert_400_valid_json(&conf_dup, "dup c_confirm_hex");
        let still_unconfirmed = handle_http_request_with_state(
            "POST /v2/ntp04-pack HTTP/1.1\r\nAuthorization: Bearer tok-sspj08-b2\r\nX-Neuralese-Session-Id: sess-dup-cc\r\n\r\n{}",
            &cfg,
            &st,
        );
        assert!(still_unconfirmed.starts_with("HTTP/1.1 403 Forbidden"), "{still_unconfirmed}");

        // Escaped quote & valid surrogate pair inside /api/embed model field round-trip intact (no truncation)
        let emb = handle_http_request_with_state(
            "POST /api/embed HTTP/1.1\r\nAuthorization: Bearer tok-sspj08-b2\r\n\r\n{\"model\":\"m\\\"x\\n\\uD83D\\uDE00end\",\"input\":\"hello world\"}",
            &cfg,
            &st,
        );
        assert!(emb.starts_with("HTTP/1.1 200 OK"), "{emb}");
        assert_eq!(extract_json_str(&emb, "model"), "m\"x\n😀end");
    }

    #[test]
    fn test_sspj08_bug3_eager_1mib_plus_1_write_returns_clean_413_without_rst() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let cfg = Arc::new(auth_config("tok-sspj08-413"));
        let st = Arc::new(ProxyState::default());
        let shutdown = Arc::new(AtomicBool::new(false));
        let shutdown_srv = Arc::clone(&shutdown);
        let srv_handle = thread::spawn(move || {
            serve_listener_until(listener, cfg, st, 4, Some(shutdown_srv)).unwrap();
        });

        let body_len = MAX_HTTP_BODY_BYTES + 1;
        let mut req = Vec::with_capacity(body_len + 256);
        req.extend_from_slice(
            format!(
                "POST /v1/audit-sanitize HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Bearer tok-sspj08-413\r\nContent-Type: application/json\r\nContent-Length: {body_len}\r\n\r\n"
            )
            .as_bytes(),
        );
        req.resize(req.len() + body_len, b'a');

        let mut cli = TcpStream::connect(addr).unwrap();
        cli.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
        cli.set_write_timeout(Some(Duration::from_secs(3))).unwrap();
        let write_res = cli.write_all(&req).and_then(|()| cli.flush());
        let mut resp = String::new();
        let read_res = cli.read_to_string(&mut resp);
        assert!(read_res.is_ok(), "expected clean EOF without RST on 413, got read_res={read_res:?} write_res={write_res:?}");
        assert!(resp.starts_with("HTTP/1.1 413 Payload Too Large"), "unexpected 413 resp: {resp}");
        parse_json_object(extract_resp_body(&resp)).expect("valid 413 JSON");

        // Malformed Content-Length with eager unread body bytes also returns clean 400 (no RST).
        let mut bad_cl = Vec::with_capacity(4096);
        bad_cl.extend_from_slice(b"POST /v1/audit-sanitize HTTP/1.1\r\nContent-Length: +5\r\n\r\n");
        bad_cl.resize(bad_cl.len() + 2048, b'z');
        let mut cli2 = TcpStream::connect(addr).unwrap();
        cli2.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
        let _ = cli2.write_all(&bad_cl).and_then(|()| cli2.flush());
        let mut resp2 = String::new();
        cli2.read_to_string(&mut resp2).expect("expected clean 400 without RST");
        assert_400_valid_json(&resp2, "malformed CL + unread body");

        shutdown.store(true, Ordering::Release);
        let _ = TcpStream::connect(addr);
        srv_handle.join().unwrap();
    }

    #[test]
    fn test_sspj08_bug4_truncated_body_on_early_eof_returns_400() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let handle = thread::spawn(move || {
            let (mut srv, _) = listener.accept().unwrap();
            match read_full_http_request(&mut srv) {
                ReadRequestResult::BadRequest(msg) => msg,
                _ => "not-bad-request",
            }
        });
        let mut cli = TcpStream::connect(addr).unwrap();
        cli.write_all(b"POST /v1/audit-sanitize HTTP/1.1\r\nContent-Length: 50\r\n\r\n1234567").unwrap();
        cli.flush().unwrap();
        cli.shutdown(Shutdown::Write).unwrap();
        assert_eq!(handle.join().unwrap(), "incomplete request body");

        // Full end-to-end check: server emits HTTP 400 valid JSON.
        let listener2 = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr2 = listener2.local_addr().unwrap();
        let cfg = Arc::new(auth_config("tok-sspj08-eof"));
        let st = Arc::new(ProxyState::default());
        let h2 = thread::spawn(move || {
            let (srv, _) = listener2.accept().unwrap();
            handle_proxy_connection(srv, &cfg, &st, None);
        });
        let mut cli2 = TcpStream::connect(addr2).unwrap();
        cli2.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        cli2.write_all(b"POST /v1/audit-sanitize HTTP/1.1\r\nAuthorization: Bearer tok-sspj08-eof\r\nContent-Length: 50\r\n\r\n1234567").unwrap();
        cli2.flush().unwrap();
        cli2.shutdown(Shutdown::Write).unwrap();
        let mut resp = String::new();
        cli2.read_to_string(&mut resp).unwrap();
        assert_400_valid_json(&resp, "truncated body EOF");
        h2.join().unwrap();

        // Invalid UTF-8 bytes in request body also yield BadRequest (no lossy replacement).
        let listener3 = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr3 = listener3.local_addr().unwrap();
        let h3 = thread::spawn(move || {
            let (mut srv, _) = listener3.accept().unwrap();
            matches!(read_full_http_request(&mut srv), ReadRequestResult::BadRequest("invalid UTF-8 in request"))
        });
        let mut cli3 = TcpStream::connect(addr3).unwrap();
        let raw_bad_utf8 = b"POST /api/embed HTTP/1.1\r\nContent-Length: 14\r\n\r\n{\"input\":\"\xff\xfe\"}";
        cli3.write_all(raw_bad_utf8).unwrap();
        cli3.flush().unwrap();
        assert!(h3.join().unwrap(), "invalid UTF-8 body must be rejected");
    }

    #[test]
    fn test_sspj08_bug5_fail_closed_non_object_truncated_garbage_and_missing_fields() {
        let cfg = auth_config("tok-sspj08-b5");
        let st = ProxyState::default();

        for path in ["/v1/audit-sanitize", "/v1/mera-compress", "/v1/bridge-relay", "/api/embed", "/api/embeddings"] {
            for payload in [
                "[]",
                "123",
                "\"str\"",
                "null",
                "true",
                "{",
                "[1.0,2.0,3.0,4.0",
                "",
                "NOT JSON AT ALL",
                "{}",
            ] {
                let resp = handle_http_request_with_state(
                    &format!("POST {path} HTTP/1.1\r\nAuthorization: Bearer tok-sspj08-b5\r\n\r\n{payload}"),
                    &cfg,
                    &st,
                );
                assert_400_valid_json(&resp, &format!("{path} {payload:?}"));
            }
        }

        // Too-short vectors also rejected (no default fallback).
        for (path, payload) in [
            ("/v1/audit-sanitize", "{\"vector\":[0.1,0.2,0.3]}"),
            ("/v1/mera-compress", "{\"vector\":[0.1,0.2,0.3,0.4]}"),
            ("/v1/bridge-relay", "{\"vector\":[0.1,0.2,0.3,0.4]}"),
            ("/api/embed", "{\"model\":\"m\",\"input\":\"\"}"),
        ] {
            let resp = handle_http_request_with_state(
                &format!("POST {path} HTTP/1.1\r\nAuthorization: Bearer tok-sspj08-b5\r\n\r\n{payload}"),
                &cfg,
                &st,
            );
            assert_400_valid_json(&resp, &format!("short/empty {path} {payload}"));
        }
    }

    fn assert_strict_trace_jsonl_line(line: &str) -> HashMap<String, JsonValue> {
        let obj = parse_json_object(line).unwrap_or_else(|e| panic!("invalid JSONL ({e}): {line}"));
        assert_eq!(obj.len(), 18, "unexpected top-level key count in {line}");
        for forbidden in ["audit_persisted", "audit_corrupt_lines_skipped", "audit_chain_sha256"] {
            assert!(!obj.contains_key(forbidden), "unexpected summary key {forbidden} in JSONL row: {line}");
        }
        assert_eq!(json_opt_str(&obj, "schema_version").unwrap(), Some(TRACE_SCHEMA_VERSION));
        let Some(JsonValue::Object(meta)) = obj.get("metadata") else {
            panic!("missing metadata object in {line}");
        };
        assert_eq!(meta.len(), 7, "unexpected metadata key count in {line}");
        obj
    }

    #[test]
    fn test_sspj10_persistent_audit_log_roundtrip_cursor_perms_corrupt_and_redaction() {
        for bad in ["", "   ", "\t\n", "bad\0path.jsonl", "/", "dir/"] {
            assert!(validate_audit_log_path_str(bad).is_err(), "expected error for {bad:?}");
        }

        let base = std::env::temp_dir().join(format!("neuralese_sspj10_audit_{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(&base).unwrap();
        assert!(validate_audit_log_path(&base).is_err(), "existing directory must be rejected");

        let sub = base.join("priv_audit_dir");
        let audit_path = sub.join("audit.jsonl");
        let secret_token = "tok-sspj10-SUPERSECRET-token-77";
        let cfg = auth_config(secret_token);

        // Missing file skips cleanly; parent dir created with 0o700 on Unix.
        let st1 = ProxyState::load_or_new_with_redact(None, Some(audit_path.clone()), &cfg).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let dir_mode = fs::metadata(&sub).unwrap().permissions().mode() & 0o777;
            assert_eq!(dir_mode, 0o700, "parent dir must be 0o700, got {dir_mode:o}");
        }

        let r1 = handle_http_request_with_state(
            &format!("POST /v1/audit-sanitize?token=q_leak_111 HTTP/1.1\r\nAuthorization: Bearer {secret_token}\r\n\r\n{{\"vector\":[0.5,-0.2,0.3,0.1]}}"),
            &cfg,
            &st1,
        );
        assert!(r1.starts_with("HTTP/1.1 200 OK"), "{r1}");
        let r2 = handle_http_request_with_state(
            &format!("GET /v1/unknown-sk-canarySSPJ10?api_key=q_leak_222 HTTP/1.1\r\nAuthorization: Bearer {secret_token}\r\n\r\n"),
            &cfg,
            &st1,
        );
        assert!(r2.starts_with("HTTP/1.1 404 Not Found"), "{r2}");
        let r3 = handle_http_request_with_state(
            &format!("POST /v1/control/halt HTTP/1.1\r\nAuthorization: Bearer {secret_token}\r\n\r\n{{\"reason\":\"tok={secret_token} Bearer bear_secret_555 CANARY_SSPJ10\"}}"),
            &cfg,
            &st1,
        );
        assert!(r3.starts_with("HTTP/1.1 200 OK"), "{r3}");

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let file_mode = fs::metadata(&audit_path).unwrap().permissions().mode() & 0o777;
            assert_eq!(file_mode, 0o600, "audit log file must be 0o600, got {file_mode:o}");
        }

        let summary1 = handle_http_request_with_state(
            &format!("GET /v1/audit-log?format=json HTTP/1.1\r\nAuthorization: Bearer {secret_token}\r\n\r\n"),
            &cfg,
            &st1,
        );
        assert!(summary1.starts_with("HTTP/1.1 200 OK"), "{summary1}");
        let old_cursor = extract_json_u64(&summary1, "cursor");
        assert_eq!(old_cursor, 3);
        let chain1 = extract_json_str(&summary1, "audit_chain_sha256");
        assert_eq!(chain1.len(), 64);
        assert!(extract_resp_body(&summary1).contains("\"audit_persisted\":true"));
        assert!(extract_resp_body(&summary1).contains("\"audit_corrupt_lines_skipped\":0"));

        let disk1 = fs::read_to_string(&audit_path).unwrap();
        let disk1_lines: Vec<&str> = disk1.lines().collect();
        assert_eq!(disk1_lines.len(), 3);
        for line in &disk1_lines {
            assert_strict_trace_jsonl_line(line);
        }
        for leak in [secret_token, "q_leak_111", "q_leak_222", "sk-canarySSPJ10", "bear_secret_555", "CANARY_SSPJ10"] {
            assert!(!disk1.contains(leak), "secret leaked to disk: {leak}");
        }
        drop(st1);

        // Inject 5 corrupt records (bad JSON, extra key, invalid UTF-8, oversized, missing trailing newline)
        // and loosen permissions to 0o644 to verify reload restores 0o600.
        {
            let mut f = fs::OpenOptions::new().append(true).open(&audit_path).unwrap();
            f.write_all(b"{corrupt-json\n").unwrap();
            f.write_all(b"{\"schema_version\":\"proto-agi-trace/1.0\",\"extra\":1}\n").unwrap();
            f.write_all(b"raw\xff\xfeutf8\n").unwrap();
            let oversized = "a".repeat(MAX_AUDIT_LINE_BYTES + 32);
            f.write_all(oversized.as_bytes()).unwrap();
            f.write_all(b"\n").unwrap();
            f.write_all(b"truncated-no-trailing-newline").unwrap();
            f.flush().unwrap();
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&audit_path, fs::Permissions::from_mode(0o644)).unwrap();
        }

        // Simulated restart #1: corrupt lines skipped safely, cursor & chain preserved, 0o600 restored.
        let st2 = ProxyState::load_or_new_with_redact(None, Some(audit_path.clone()), &cfg).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&audit_path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600, "reload must tighten audit log mode to 0o600, got {mode:o}");
        }
        let s2_before = handle_http_request_with_state(
            &format!("GET /v1/audit-log?format=json&since={old_cursor} HTTP/1.1\r\nAuthorization: Bearer {secret_token}\r\n\r\n"),
            &cfg,
            &st2,
        );
        assert!(s2_before.starts_with("HTTP/1.1 200 OK"), "{s2_before}");
        assert_eq!(extract_json_u64(&s2_before, "cursor"), old_cursor);
        assert_eq!(extract_json_u64(&s2_before, "audit_corrupt_lines_skipped"), 5);
        assert_eq!(extract_json_str(&s2_before, "audit_chain_sha256"), chain1);
        assert!(extract_resp_body(&s2_before).contains("\"audit_persisted\":true"));
        assert!(extract_resp_body(&s2_before).contains("\"recent_events\":[]"));

        // Post-restart events advance seq monotonically and ?since=<old_cursor> returns only new events.
        let p1 = handle_http_request_with_state(
            &format!("GET /v1/post-restart-1 HTTP/1.1\r\nAuthorization: Bearer {secret_token}\r\n\r\n"),
            &cfg,
            &st2,
        );
        assert!(p1.starts_with("HTTP/1.1 404 Not Found"));
        let p2 = handle_http_request_with_state(
            &format!("GET /v1/post-restart-2 HTTP/1.1\r\nAuthorization: Bearer {secret_token}\r\n\r\n"),
            &cfg,
            &st2,
        );
        assert!(p2.starts_with("HTTP/1.1 404 Not Found"));

        let delta = handle_http_request_with_state(
            &format!("GET /v1/audit-log?format=jsonl&since={old_cursor} HTTP/1.1\r\nAuthorization: Bearer {secret_token}\r\n\r\n"),
            &cfg,
            &st2,
        );
        assert!(delta.starts_with("HTTP/1.1 200 OK"), "{delta}");
        assert_eq!(extract_header_value(&delta, "x-audit-cursor"), Some("5"));
        let delta_lines: Vec<&str> = extract_resp_body(&delta).lines().collect();
        assert_eq!(delta_lines.len(), 2);
        assert!(delta_lines[0].contains("\"seq\":4,"));
        assert!(delta_lines[1].contains("\"seq\":5,"));
        for line in &delta_lines {
            assert_strict_trace_jsonl_line(line);
        }

        let summary2 = handle_http_request_with_state(
            &format!("GET /v1/audit-log?format=json HTTP/1.1\r\nAuthorization: Bearer {secret_token}\r\n\r\n"),
            &cfg,
            &st2,
        );
        let chain2 = extract_json_str(&summary2, "audit_chain_sha256");
        assert_ne!(chain2, chain1);
        drop(st2);

        // Simulated restart #2: confirms leading newline prevented corrupting seq=4 on disk.
        let st3 = ProxyState::load_or_new_with_redact(None, Some(audit_path.clone()), &cfg).unwrap();
        let summary3 = handle_http_request_with_state(
            &format!("GET /v1/audit-log?format=json HTTP/1.1\r\nAuthorization: Bearer {secret_token}\r\n\r\n"),
            &cfg,
            &st3,
        );
        assert_eq!(extract_json_u64(&summary3, "cursor"), 5);
        assert_eq!(extract_json_u64(&summary3, "audit_corrupt_lines_skipped"), 5);
        assert_eq!(extract_json_str(&summary3, "audit_chain_sha256"), chain2);
        assert!(!extract_resp_body(&summary3).contains(secret_token));

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn test_sspj10_persistent_audit_log_ring_cap_and_monotonic_gap_cursor() {
        let base = std::env::temp_dir().join(format!("neuralese_sspj10_cap_{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(&base).unwrap();
        let audit_path = base.join("cap.jsonl");
        let cfg = auth_config("tok-sspj10-cap");

        // Write 505 valid records with a gap so last seq is 900.
        let mut content = String::new();
        for i in 1..=505u64 {
            let seq = if i == 505 { 900 } else { i };
            let ev = AuditEvent {
                seq,
                ts_unix_ms: 1_798_278_000_000 + u128::from(seq),
                ts_iso: format_iso8601_utc(1_798_278_000_000 + u128::from(seq)),
                component: "sspj_proxy",
                tier: Some("local"),
                latency_ms: 0.25,
                firewall_decision: "sanitize",
                kill_switch_active: false,
                route_reason: "sspj_clean".to_string(),
                status: "ok",
                http_status: 200,
                endpoint: "/v1/audit-sanitize".to_string(),
                verdict: "SSPJ_CLEAN".to_string(),
                wire_bytes: 16,
                detail: "ok".to_string(),
            };
            content.push_str(&format_trace_jsonl_line(&ev));
            content.push('\n');
        }
        fs::write(&audit_path, content).unwrap();

        let st = ProxyState::load_or_new_with_audit(None, Some(audit_path.clone())).unwrap();
        let all = handle_http_request_with_state(
            "GET /v1/audit-log?format=jsonl HTTP/1.1\r\nAuthorization: Bearer tok-sspj10-cap\r\n\r\n",
            &cfg,
            &st,
        );
        assert_eq!(extract_header_value(&all, "x-audit-cursor"), Some("900"));
        assert_eq!(extract_resp_body(&all).lines().count(), MAX_AUDIT_EVENTS);

        let _ = handle_http_request_with_state(
            "POST /v1/audit-sanitize HTTP/1.1\r\nAuthorization: Bearer tok-sspj10-cap\r\n\r\n{\"vector\":[0.5,-0.2,0.3,0.1]}",
            &cfg,
            &st,
        );
        let since = handle_http_request_with_state(
            "GET /v1/audit-log?format=jsonl&since=900 HTTP/1.1\r\nAuthorization: Bearer tok-sspj10-cap\r\n\r\n",
            &cfg,
            &st,
        );
        assert_eq!(extract_header_value(&since, "x-audit-cursor"), Some("901"));
        let lines: Vec<&str> = extract_resp_body(&since).lines().collect();
        assert_eq!(lines.len(), 1);
        assert!(lines[0].contains("\"seq\":901,"));

        // Duplicate seq=1 rows still advance cursor strictly above valid line count.
        let dup_path = base.join("dup.jsonl");
        let mut dup_content = String::new();
        for _ in 0..5 {
            let ev = AuditEvent {
                seq: 1,
                ts_unix_ms: 1_798_278_000_000,
                ts_iso: format_iso8601_utc(1_798_278_000_000),
                component: "sspj_proxy",
                tier: Some("local"),
                latency_ms: 0.1,
                firewall_decision: "allow",
                kill_switch_active: false,
                route_reason: "signed_52b".to_string(),
                status: "ok",
                http_status: 200,
                endpoint: "/v2/ntp2-pack".to_string(),
                verdict: "SIGNED_52B".to_string(),
                wire_bytes: 52,
                detail: "ok".to_string(),
            };
            dup_content.push_str(&format_trace_jsonl_line(&ev));
            dup_content.push('\n');
        }
        fs::write(&dup_path, dup_content).unwrap();
        let st_dup = ProxyState::load_or_new_with_audit(None, Some(dup_path)).unwrap();
        let _ = handle_http_request_with_state(
            "GET /v1/missing HTTP/1.1\r\nAuthorization: Bearer tok-sspj10-cap\r\n\r\n",
            &cfg,
            &st_dup,
        );
        let dup_sum = handle_http_request_with_state(
            "GET /v1/audit-log?format=json HTTP/1.1\r\nAuthorization: Bearer tok-sspj10-cap\r\n\r\n",
            &cfg,
            &st_dup,
        );
        assert_eq!(extract_json_u64(&dup_sum, "cursor"), 6);

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn test_sspj10_audit_write_error_fails_safely_without_panic_or_leak() {
        let base = std::env::temp_dir().join(format!("neuralese_sspj10_werr_{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(&base).unwrap();
        let audit_path = base.join("will_become_dir.jsonl");
        let secret_token = "tok-sspj10-werr-SECRET-42";
        let cfg = auth_config(secret_token);

        let st = ProxyState::load_or_new_with_redact(None, Some(audit_path.clone()), &cfg).unwrap();
        // Force runtime append failure by replacing target path with a directory.
        fs::create_dir(&audit_path).unwrap();

        let resp = handle_http_request_with_state(
            &format!("POST /v1/audit-sanitize HTTP/1.1\r\nAuthorization: Bearer {secret_token}\r\n\r\n{{\"vector\":[0.5,-0.2,0.3,0.1]}}"),
            &cfg,
            &st,
        );
        assert!(resp.starts_with("HTTP/1.1 200 OK"), "{resp}");

        let audit = handle_http_request_with_state(
            &format!("GET /v1/audit-log?format=json HTTP/1.1\r\nAuthorization: Bearer {secret_token}\r\n\r\n"),
            &cfg,
            &st,
        );
        assert!(audit.starts_with("HTTP/1.1 200 OK"), "{audit}");
        assert!(extract_resp_body(&audit).contains("\"audit_persisted\":false"));
        assert!(!extract_resp_body(&audit).contains(secret_token));

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn test_sspj10_embed_fail_closed_and_synthetic_fallback_flag() {
        assert!(!parse_embed_fail_closed(None, None));
        assert!(!parse_embed_fail_closed(Some("0"), Some("1")));
        assert!(!parse_embed_fail_closed(Some("false"), Some("true")));
        assert!(parse_embed_fail_closed(Some("1"), None));
        assert!(parse_embed_fail_closed(Some("true"), None));
        assert!(parse_embed_fail_closed(Some(" TRUE "), None));
        assert!(parse_embed_fail_closed(None, Some("0")));
        assert!(parse_embed_fail_closed(None, Some("false")));
        assert!(parse_embed_fail_closed(None, Some("FALSE")));
        assert!(parse_embed_fail_closed(Some("1"), Some("1")));

        let secret_token = "tok-sspj10-embed-SECRET-99";
        let mut strict_cfg = auth_config(secret_token);
        strict_cfg.embed_fail_closed = true;
        let st_strict = ProxyState::default();

        for path in ["/api/embed", "/api/embeddings"] {
            let resp = handle_http_request_with_state(
                &format!(
                    "POST {path} HTTP/1.1\r\nAuthorization: Bearer {secret_token}\r\n\r\n{{\"model\":\"smollm2-{secret_token}\",\"input\":\"strict test\"}}"
                ),
                &strict_cfg,
                &st_strict,
            );
            assert!(resp.starts_with("HTTP/1.1 503 Service Unavailable"), "expected 503 for {path}, got {resp}");
            let body = extract_resp_body(&resp);
            assert_eq!(body, "{\"error\":\"embed_upstream_unavailable\",\"fallback_disabled\":true}");
            assert!(!body.contains("local-deterministic-manifold"));
        }

        let audit_strict = handle_http_request_with_state(
            &format!("GET /v1/audit-log?format=jsonl HTTP/1.1\r\nAuthorization: Bearer {secret_token}\r\n\r\n"),
            &strict_cfg,
            &st_strict,
        );
        assert!(audit_strict.starts_with("HTTP/1.1 200 OK"), "{audit_strict}");
        let audit_body = extract_resp_body(&audit_strict);
        assert!(!audit_body.contains(secret_token), "token leaked into audit log: {audit_body}");
        let lines: Vec<&str> = audit_body.lines().collect();
        assert_eq!(lines.len(), 2);
        for line in lines {
            let obj = assert_strict_trace_jsonl_line(line);
            assert_eq!(json_opt_str(&obj, "status").unwrap(), Some("error"));
            assert_eq!(json_opt_str(&obj, "firewall_decision").unwrap(), Some("block"));
            assert!(line.contains("\"http_status\":503"));
            assert!(line.contains("\"verdict\":\"EMBED_UPSTREAM_UNAVAILABLE\""));
        }

        // Backward-compatible fallback mode marks synthetic_fallback: true clearly.
        let mut fallback_cfg = auth_config("tok-sspj10-fallback");
        fallback_cfg.embed_fail_closed = false;
        let st_fallback = ProxyState::default();
        for path in ["/api/embed", "/api/embeddings"] {
            let resp = handle_http_request_with_state(
                &format!(
                    "POST {path} HTTP/1.1\r\nAuthorization: Bearer tok-sspj10-fallback\r\n\r\n{{\"model\":\"smollm2:135m\",\"input\":\"fallback test\"}}"
                ),
                &fallback_cfg,
                &st_fallback,
            );
            assert!(resp.starts_with("HTTP/1.1 200 OK"), "expected 200 for {path}, got {resp}");
            let body = extract_resp_body(&resp);
            let obj = parse_json_object(body).expect("valid embed fallback JSON");
            let Some(JsonValue::Object(fw)) = obj.get("sspj_firewall") else {
                panic!("missing sspj_firewall in {body}");
            };
            assert_eq!(json_opt_str(fw, "upstream").unwrap(), Some("local-deterministic-manifold"));
            assert!(matches!(fw.get("synthetic_fallback"), Some(JsonValue::Bool(true))));
        }
    }

    #[test]
    fn test_ntp05_http_pack_verify_bounds_and_replay() {
        let cfg = auth_config("tok-ntp05");
        let psk = b"unit-test-psk-20261225";
        let st = ProxyState::default();
        let (c_priv, c_pub, c_nonce) = test_client_keypair(0x55);
        let hs = handle_http_request_with_state(
            &format!(
                "POST /v2/ntp04-handshake HTTP/1.1\r\nAuthorization: Bearer tok-ntp05\r\nX-Neuralese-Session-Id: sess-ntp05\r\n\r\n{{\"c_pub_hex\":\"{}\",\"c_nonce_hex\":\"{}\"}}",
                hex_encode(&c_pub),
                hex_encode(&c_nonce)
            ),
            &cfg,
            &st,
        );
        assert!(hs.starts_with("HTTP/1.1 200 OK"), "{hs}");
        let s_pub: [u8; 32] = hex_decode(&extract_json_str(&hs, "s_pub_hex")).unwrap().try_into().unwrap();
        let s_nonce: [u8; 32] = hex_decode(&extract_json_str(&hs, "s_nonce_hex")).unwrap().try_into().unwrap();
        let (mut cli, tr_c) = Ntp04Session::from_handshake(
            Role::Client,
            &c_priv,
            &s_pub,
            &c_nonce,
            &s_nonce,
            DEFAULT_BASIS_DESCRIPTOR,
            psk,
        )
        .unwrap();
        let s_confirm: [u8; 32] = hex_decode(&extract_json_str(&hs, "s_confirm_hex")).unwrap().try_into().unwrap();
        Ntp04Session::verify_peer_confirm(&tr_c.s_confirm, &s_confirm).unwrap();

        let mut vector = [0.0f64; 64];
        let mut gen = 23u64;
        for slot in &mut vector {
            gen = gen
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            let steps = ((gen >> 33) % 2001) as i64 - 1000;
            *slot = (steps as f64) * 1024.0 * crate::ntp_v05::NTP05_COORD_UNIT;
        }
        let vector_json = vector
            .iter()
            .map(|v| format!("{v:?}"))
            .collect::<Vec<_>>()
            .join(",");

        let pre_confirm = handle_http_request_with_state(
            &format!(
                "POST /v2/ntp05-pack HTTP/1.1\r\nAuthorization: Bearer tok-ntp05\r\nX-Neuralese-Session-Id: sess-ntp05\r\n\r\n{{\"thought\":[{vector_json}]}}"
            ),
            &cfg,
            &st,
        );
        assert!(pre_confirm.starts_with("HTTP/1.1 403 Forbidden"), "{pre_confirm}");

        let conf_ok = handle_http_request_with_state(
            &format!(
                "POST /v2/ntp04-confirm HTTP/1.1\r\nAuthorization: Bearer tok-ntp05\r\nX-Neuralese-Session-Id: sess-ntp05\r\n\r\n{{\"c_confirm_hex\":\"{}\"}}",
                hex_encode(&tr_c.c_confirm)
            ),
            &cfg,
            &st,
        );
        assert!(conf_ok.starts_with("HTTP/1.1 200 OK"), "{conf_ok}");

        let pack = handle_http_request_with_state(
            &format!(
                "POST /v2/ntp05-pack HTTP/1.1\r\nAuthorization: Bearer tok-ntp05\r\nX-Neuralese-Session-Id: sess-ntp05\r\n\r\n{{\"thought\":[{vector_json}]}}"
            ),
            &cfg,
            &st,
        );
        assert!(pack.starts_with("HTTP/1.1 200 OK"), "{pack}");
        assert!(pack.contains("\"protocol\":\"NTP-frame-v0.5\""));
        assert!(pack.contains("\"wire_version\":\"0x06\""));
        assert!(pack.contains("\"proof_verified\":true"));
        let packed_frame_hex = extract_json_str(&pack, "frame_hex");
        let packed_frame = hex_decode(&packed_frame_hex).unwrap();
        assert_eq!(packed_frame[4], crate::ntp_v05::NTP05_WIRE_VERSION);
        // The server pack route produced a valid S2C frame.
        cli.verify_v05(&packed_frame).expect("client verifies server S2C pack");

        // The verify route consumes a C2S frame produced by the client side of the session.
        let c2s_frame = cli.pack_v05(&vector).expect("client C2S pack");
        let frame_bytes = c2s_frame;
        let frame_hex = hex_encode(&frame_bytes);

        let verify_req = |hex: &str| {
            handle_http_request_with_state(
                &format!(
                    "POST /v2/ntp05-verify-unpack HTTP/1.1\r\nAuthorization: Bearer tok-ntp05\r\nX-Neuralese-Session-Id: sess-ntp05\r\n\r\n{{\"frame_hex\":\"{hex}\"}}"
                ),
                &cfg,
                &st,
            )
        };
        let unp = verify_req(&frame_hex);
        assert!(unp.starts_with("HTTP/1.1 200 OK"), "{unp}");
        let unp_body = extract_resp_body(&unp);
        assert!(unp.contains("\"ntp05_verified\":true"), "{unp}");
        assert!(unp.contains("\"proof_verified\":true"));
        assert!(unp.contains("\"wire_version\":\"0x06\""));
        let unp_obj = parse_json_object(unp_body).unwrap();
        let Some(JsonValue::Array(ir)) = unp_obj.get("bulk_ir_state") else {
            panic!("missing bulk_ir_state in {unp_body}");
        };
        assert_eq!(ir.len(), 4);
        assert!(!unp_body.contains("\"thought\""));
        assert!(!unp_body.contains("\"vector\""));
        let expected_commitment = crate::ntp_v05::ntp05_commitment(
            &vector,
            &crate::ntp_v05::Ntp05Context {
                session_id: cli.session_id,
                basis_id: cli.basis_id,
                epoch: cli.epoch,
                seq: 1,
            },
        )
        .unwrap();
        let mut commitment_bytes = [0u8; 32];
        for (i, word) in expected_commitment.iter().enumerate() {
            commitment_bytes[i * 4..(i + 1) * 4].copy_from_slice(&word.to_le_bytes());
        }
        assert_eq!(extract_json_str(&unp, "commitment_hex"), hex_encode(&commitment_bytes));

        let snapshot = {
            let sessions = st.ntp04_sessions.lock().unwrap();
            let entry = sessions.get("sess-ntp05").expect("session");
            (
                entry.session.send_seq,
                entry.session.recv_window.highest_seq,
                entry.session.recv_window.bitmap,
                entry.session.recv_window.initialized,
            )
        };

        // Replay and failed verification leave session sequence/replay state untouched.
        let replay = verify_req(&frame_hex);
        assert!(replay.starts_with("HTTP/1.1 400 Bad Request"), "{replay}");
        assert!(replay.contains("\"ntp05_verified\":false"));
        let missing = handle_http_request_with_state(
            "POST /v2/ntp05-verify-unpack HTTP/1.1\r\nAuthorization: Bearer tok-ntp05\r\nX-Neuralese-Session-Id: sess-ntp05\r\n\r\n{}",
            &cfg,
            &st,
        );
        assert!(missing.starts_with("HTTP/1.1 400 Bad Request"), "{missing}");
        assert!(missing.contains("missing frame_hex"));
        let malformed = verify_req("zzzz");
        assert!(malformed.starts_with("HTTP/1.1 400 Bad Request"), "{malformed}");

        let mut tampered = frame_bytes.clone();
        tampered[crate::ntp_v05::NTP05_FRAME_HEADER_LEN] ^= 1;
        let tampered = verify_req(&hex_encode(&tampered));
        assert!(tampered.starts_with("HTTP/1.1 400 Bad Request"), "{tampered}");

        let mut oversized_proof_len = frame_bytes.clone();
        oversized_proof_len[60..64].copy_from_slice(
            &((crate::ntp_v05::MAX_NTP05_PROOF_BYTES + 1) as u32).to_le_bytes(),
        );
        let oversized = verify_req(&hex_encode(&oversized_proof_len));
        assert!(oversized.starts_with("HTTP/1.1 400 Bad Request"), "{oversized}");
        assert!(oversized.contains("cap"), "{oversized}");
        assert_eq!(
            snapshot,
            {
                let sessions = st.ntp04_sessions.lock().unwrap();
                let entry = sessions.get("sess-ntp05").expect("session");
                (
                    entry.session.send_seq,
                    entry.session.recv_window.highest_seq,
                    entry.session.recv_window.bitmap,
                    entry.session.recv_window.initialized,
                )
            }
        );
    }


    #[test]
    fn test_ntp05_live_tcp_handshake_pack_verify_replay_tamper() {
        let cfg = auth_config("tok-live-ntp05");
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let state = Arc::new(ProxyState::default());
        let state_probe = Arc::clone(&state);
        let shutdown = Arc::new(AtomicBool::new(false));
        let shutdown_srv = Arc::clone(&shutdown);
        let srv_handle = thread::spawn(move || {
            serve_listener_until(
                listener,
                Arc::new(cfg.clone()),
                Arc::clone(&state),
                4,
                Some(shutdown_srv),
            )
            .unwrap();
        });

        let (c_priv, c_pub, c_nonce) = test_client_keypair(0x77);
        let body = format!(
            "{{\"c_pub_hex\":\"{}\",\"c_nonce_hex\":\"{}\"}}",
            hex_encode(&c_pub),
            hex_encode(&c_nonce)
        );
        let hs = live_http(
            addr,
            &format!(
                "POST /v2/ntp04-handshake HTTP/1.1\r\nAuthorization: Bearer tok-live-ntp05\r\nX-Neuralese-Session-Id: sess-live-ntp05\r\nContent-Length: {}\r\n\r\n{}",
                body.len(),
                body
            ),
        );
        assert!(hs.starts_with("HTTP/1.1 200 OK"), "{hs}");
        let s_pub: [u8; 32] = hex_decode(&extract_json_str(&hs, "s_pub_hex")).unwrap().try_into().unwrap();
        let s_nonce: [u8; 32] = hex_decode(&extract_json_str(&hs, "s_nonce_hex")).unwrap().try_into().unwrap();
        let (mut cli, tr_c) = Ntp04Session::from_handshake(
            Role::Client,
            &c_priv,
            &s_pub,
            &c_nonce,
            &s_nonce,
            DEFAULT_BASIS_DESCRIPTOR,
            b"unit-test-psk-20261225",
        )
        .unwrap();
        let s_confirm: [u8; 32] = hex_decode(&extract_json_str(&hs, "s_confirm_hex")).unwrap().try_into().unwrap();
        Ntp04Session::verify_peer_confirm(&tr_c.s_confirm, &s_confirm).unwrap();
        let confirm_body = format!("{{\"c_confirm_hex\":\"{}\"}}", hex_encode(&tr_c.c_confirm));
        let confirmed = live_http(
            addr,
            &format!(
                "POST /v2/ntp04-confirm HTTP/1.1\r\nAuthorization: Bearer tok-live-ntp05\r\nX-Neuralese-Session-Id: sess-live-ntp05\r\nContent-Length: {}\r\n\r\n{}",
                confirm_body.len(),
                confirm_body
            ),
        );
        assert!(confirmed.starts_with("HTTP/1.1 200 OK"), "{confirmed}");

        let mut vector = [0.0f64; NTP05_COORDS];
        let mut gen = 91u64;
        for slot in &mut vector {
            gen = gen
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            let steps = ((gen >> 33) % 2001) as i64 - 1000;
            *slot = (steps as f64) * 1024.0 * crate::ntp_v05::NTP05_COORD_UNIT;
        }
        let vector_json = vector.iter().map(|v| format!("{v:?}")).collect::<Vec<_>>().join(",");
        let pack_body = format!("{{\"thought\":[{vector_json}]}}");
        let pack = live_http(
            addr,
            &format!(
                "POST /v2/ntp05-pack HTTP/1.1\r\nAuthorization: Bearer tok-live-ntp05\r\nX-Neuralese-Session-Id: sess-live-ntp05\r\nContent-Length: {}\r\n\r\n{}",
                pack_body.len(),
                pack_body
            ),
        );
        assert!(pack.starts_with("HTTP/1.1 200 OK"), "{pack}");
        assert!(pack.contains("\"proof_verified\":true"), "{pack}");
        let server_frame = hex_decode(&extract_json_str(&pack, "frame_hex")).unwrap();
        cli.verify_v05(&server_frame).expect("client verifies live S2C frame");

        let c2s = cli.pack_v05(&vector).expect("client C2S frame");
        let c2s_hex = hex_encode(&c2s);
        let verify_body = format!("{{\"frame_hex\":\"{c2s_hex}\"}}");
        let verify = live_http(
            addr,
            &format!(
                "POST /v2/ntp05-verify-unpack HTTP/1.1\r\nAuthorization: Bearer tok-live-ntp05\r\nX-Neuralese-Session-Id: sess-live-ntp05\r\nContent-Length: {}\r\n\r\n{}",
                verify_body.len(),
                verify_body
            ),
        );
        assert!(verify.starts_with("HTTP/1.1 200 OK"), "{verify}");
        assert!(verify.contains("\"ntp05_verified\":true"), "{verify}");
        assert!(verify.contains("\"proof_verified\":true"), "{verify}");
        assert!(verify.contains("\"wire_version\":\"0x06\""), "{verify}");
        let replay = live_http(
            addr,
            &format!(
                "POST /v2/ntp05-verify-unpack HTTP/1.1\r\nAuthorization: Bearer tok-live-ntp05\r\nX-Neuralese-Session-Id: sess-live-ntp05\r\nContent-Length: {}\r\n\r\n{}",
                verify_body.len(),
                verify_body
            ),
        );
        assert!(replay.starts_with("HTTP/1.1 400 Bad Request"), "{replay}");
        let mut tampered = c2s.clone();
        tampered[28] ^= 1;
        let tampered_body = format!("{{\"frame_hex\":\"{}\"}}", hex_encode(&tampered));
        let tampered_resp = live_http(
            addr,
            &format!(
                "POST /v2/ntp05-verify-unpack HTTP/1.1\r\nAuthorization: Bearer tok-live-ntp05\r\nX-Neuralese-Session-Id: sess-live-ntp05\r\nContent-Length: {}\r\n\r\n{}",
                tampered_body.len(),
                tampered_body
            ),
        );
        assert!(tampered_resp.starts_with("HTTP/1.1 400 Bad Request"), "{tampered_resp}");
        let sessions = state_probe.ntp04_sessions.lock().unwrap();
        let entry = sessions.get("sess-live-ntp05").expect("session");
        assert_eq!(entry.session.recv_window.highest_seq, 1);
        assert!(entry.session.recv_window.initialized);
        drop(sessions);

        shutdown.store(true, Ordering::Release);
        let _ = TcpStream::connect(addr);
        srv_handle.join().unwrap();
    }


    #[test]
    fn test_ntp07_live_tcp_handshake_pack_verify_replay_tamper() {
        let cfg = auth_config("tok-live-ntp07");
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let state = Arc::new(ProxyState::default());
        let state_probe = Arc::clone(&state);
        let shutdown = Arc::new(AtomicBool::new(false));
        let shutdown_srv = Arc::clone(&shutdown);
        let srv_handle = thread::spawn(move || {
            serve_listener_until(
                listener,
                Arc::new(cfg.clone()),
                Arc::clone(&state),
                4,
                Some(shutdown_srv),
            )
            .unwrap();
        });

        let (c_priv, c_pub, c_nonce) = test_client_keypair(0x77);
        let body = format!(
            "{{\"c_pub_hex\":\"{}\",\"c_nonce_hex\":\"{}\"}}",
            hex_encode(&c_pub),
            hex_encode(&c_nonce)
        );
        let hs = live_http(
            addr,
            &format!(
                "POST /v2/ntp04-handshake HTTP/1.1\r\nAuthorization: Bearer tok-live-ntp07\r\nX-Neuralese-Session-Id: sess-live-ntp07\r\nContent-Length: {}\r\n\r\n{}",
                body.len(),
                body
            ),
        );
        assert!(hs.starts_with("HTTP/1.1 200 OK"), "{hs}");
        let s_pub: [u8; 32] = hex_decode(&extract_json_str(&hs, "s_pub_hex")).unwrap().try_into().unwrap();
        let s_nonce: [u8; 32] = hex_decode(&extract_json_str(&hs, "s_nonce_hex")).unwrap().try_into().unwrap();
        let (mut cli, tr_c) = Ntp04Session::from_handshake(
            Role::Client,
            &c_priv,
            &s_pub,
            &c_nonce,
            &s_nonce,
            DEFAULT_BASIS_DESCRIPTOR,
            b"unit-test-psk-20261225",
        )
        .unwrap();
        let s_confirm: [u8; 32] = hex_decode(&extract_json_str(&hs, "s_confirm_hex")).unwrap().try_into().unwrap();
        Ntp04Session::verify_peer_confirm(&tr_c.s_confirm, &s_confirm).unwrap();
        let confirm_body = format!("{{\"c_confirm_hex\":\"{}\"}}", hex_encode(&tr_c.c_confirm));
        let confirmed = live_http(
            addr,
            &format!(
                "POST /v2/ntp04-confirm HTTP/1.1\r\nAuthorization: Bearer tok-live-ntp07\r\nX-Neuralese-Session-Id: sess-live-ntp07\r\nContent-Length: {}\r\n\r\n{}",
                confirm_body.len(),
                confirm_body
            ),
        );
        assert!(confirmed.starts_with("HTTP/1.1 200 OK"), "{confirmed}");

        let mut vector = crate::ntp_v06::ntp06_canonical_sspj_vector();
        for i in 0..32 {
            vector[i] = (i as f64 - 16.0) * 0.03125;
        }
        let vector_json = vector.iter().map(|v| format!("{v:?}")).collect::<Vec<_>>().join(",");
        let pack_body = format!("{{\"thought\":[{vector_json}]}}");
        let pack = live_http(
            addr,
            &format!(
                "POST /v2/ntp07-pack HTTP/1.1\r\nAuthorization: Bearer tok-live-ntp07\r\nX-Neuralese-Session-Id: sess-live-ntp07\r\nContent-Length: {}\r\n\r\n{}",
                pack_body.len(),
                pack_body
            ),
        );
        assert!(pack.starts_with("HTTP/1.1 200 OK"), "{pack}");
        assert!(pack.contains("\"proof_verified\":true"), "{pack}");
        let server_frame = hex_decode(&extract_json_str(&pack, "frame_hex")).unwrap();
        cli.verify_v07(&server_frame).expect("client verifies live S2C frame");

        let c2s = cli.pack_v07(&vector).expect("client C2S frame");
        let c2s_hex = hex_encode(&c2s);
        let verify_body = format!("{{\"frame_hex\":\"{c2s_hex}\"}}");
        let verify = live_http(
            addr,
            &format!(
                "POST /v2/ntp07-verify-unpack HTTP/1.1\r\nAuthorization: Bearer tok-live-ntp07\r\nX-Neuralese-Session-Id: sess-live-ntp07\r\nContent-Length: {}\r\n\r\n{}",
                verify_body.len(),
                verify_body
            ),
        );
        assert!(verify.starts_with("HTTP/1.1 200 OK"), "{verify}");
        assert!(verify.contains("\"ntp07_verified\":true"), "{verify}");
        assert!(verify.contains("\"proof_verified\":true"), "{verify}");
        assert!(verify.contains("\"wire_version\":\"0x08\""), "{verify}");
        assert!(verify.contains("\"bulk_projection\":[248348048,375345159,502342270,629339381]"), "{verify}");
        let replay = live_http(
            addr,
            &format!(
                "POST /v2/ntp07-verify-unpack HTTP/1.1\r\nAuthorization: Bearer tok-live-ntp07\r\nX-Neuralese-Session-Id: sess-live-ntp07\r\nContent-Length: {}\r\n\r\n{}",
                verify_body.len(),
                verify_body
            ),
        );
        assert!(replay.starts_with("HTTP/1.1 400 Bad Request"), "{replay}");
        let mut tampered = c2s.clone();
        tampered[28] ^= 1;
        let tampered_body = format!("{{\"frame_hex\":\"{}\"}}", hex_encode(&tampered));
        let tampered_resp = live_http(
            addr,
            &format!(
                "POST /v2/ntp07-verify-unpack HTTP/1.1\r\nAuthorization: Bearer tok-live-ntp07\r\nX-Neuralese-Session-Id: sess-live-ntp07\r\nContent-Length: {}\r\n\r\n{}",
                tampered_body.len(),
                tampered_body
            ),
        );
        assert!(tampered_resp.starts_with("HTTP/1.1 400 Bad Request"), "{tampered_resp}");
        let sessions = state_probe.ntp04_sessions.lock().unwrap();
        let entry = sessions.get("sess-live-ntp07").expect("session");
        assert_eq!(entry.session.recv_window.highest_seq, 1);
        assert!(entry.session.recv_window.initialized);
        drop(sessions);

        shutdown.store(true, Ordering::Release);
        let _ = TcpStream::connect(addr);
        srv_handle.join().unwrap();
    }


    #[test]
    fn test_ntp08_live_tcp_handshake_pack_verify_replay_tamper() {
        let cfg = auth_config("tok-live-ntp08");
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let state = Arc::new(ProxyState::default());
        let state_probe = Arc::clone(&state);
        let shutdown = Arc::new(AtomicBool::new(false));
        let shutdown_srv = Arc::clone(&shutdown);
        let srv_handle = thread::spawn(move || {
            serve_listener_until(
                listener,
                Arc::new(cfg.clone()),
                Arc::clone(&state),
                4,
                Some(shutdown_srv),
            )
            .unwrap();
        });

        let (c_priv, c_pub, c_nonce) = test_client_keypair(0x77);
        let body = format!(
            "{{\"c_pub_hex\":\"{}\",\"c_nonce_hex\":\"{}\"}}",
            hex_encode(&c_pub),
            hex_encode(&c_nonce)
        );
        let hs = live_http(
            addr,
            &format!(
                "POST /v2/ntp04-handshake HTTP/1.1\r\nAuthorization: Bearer tok-live-ntp08\r\nX-Neuralese-Session-Id: sess-live-ntp08\r\nContent-Length: {}\r\n\r\n{}",
                body.len(),
                body
            ),
        );
        assert!(hs.starts_with("HTTP/1.1 200 OK"), "{hs}");
        let s_pub: [u8; 32] = hex_decode(&extract_json_str(&hs, "s_pub_hex")).unwrap().try_into().unwrap();
        let s_nonce: [u8; 32] = hex_decode(&extract_json_str(&hs, "s_nonce_hex")).unwrap().try_into().unwrap();
        let (mut cli, tr_c) = Ntp04Session::from_handshake(
            Role::Client,
            &c_priv,
            &s_pub,
            &c_nonce,
            &s_nonce,
            DEFAULT_BASIS_DESCRIPTOR,
            b"unit-test-psk-20261225",
        )
        .unwrap();
        let s_confirm: [u8; 32] = hex_decode(&extract_json_str(&hs, "s_confirm_hex")).unwrap().try_into().unwrap();
        Ntp04Session::verify_peer_confirm(&tr_c.s_confirm, &s_confirm).unwrap();
        let confirm_body = format!("{{\"c_confirm_hex\":\"{}\"}}", hex_encode(&tr_c.c_confirm));
        let confirmed = live_http(
            addr,
            &format!(
                "POST /v2/ntp04-confirm HTTP/1.1\r\nAuthorization: Bearer tok-live-ntp08\r\nX-Neuralese-Session-Id: sess-live-ntp08\r\nContent-Length: {}\r\n\r\n{}",
                confirm_body.len(),
                confirm_body
            ),
        );
        assert!(confirmed.starts_with("HTTP/1.1 200 OK"), "{confirmed}");

        let mut vector = crate::ntp_v06::ntp06_canonical_sspj_vector();
        for i in 0..32 {
            vector[i] = (i as f64 - 16.0) * 0.03125;
        }
        let vector_json = vector.iter().map(|v| format!("{v:?}")).collect::<Vec<_>>().join(",");
        let pack_body = format!("{{\"thought\":[{vector_json}]}}");
        let pack = live_http(
            addr,
            &format!(
                "POST /v2/ntp08-pack HTTP/1.1\r\nAuthorization: Bearer tok-live-ntp08\r\nX-Neuralese-Session-Id: sess-live-ntp08\r\nContent-Length: {}\r\n\r\n{}",
                pack_body.len(),
                pack_body
            ),
        );
        assert!(pack.starts_with("HTTP/1.1 200 OK"), "{pack}");
        assert!(pack.contains("\"proof_verified\":true"), "{pack}");
        let server_frame = hex_decode(&extract_json_str(&pack, "frame_hex")).unwrap();
        cli.verify_v08(&server_frame).expect("client verifies live S2C frame");

        let c2s = cli.pack_v08(&vector).expect("client C2S frame");
        let c2s_hex = hex_encode(&c2s);
        let verify_body = format!("{{\"frame_hex\":\"{c2s_hex}\"}}");
        let verify = live_http(
            addr,
            &format!(
                "POST /v2/ntp08-verify-unpack HTTP/1.1\r\nAuthorization: Bearer tok-live-ntp08\r\nX-Neuralese-Session-Id: sess-live-ntp08\r\nContent-Length: {}\r\n\r\n{}",
                verify_body.len(),
                verify_body
            ),
        );
        assert!(verify.starts_with("HTTP/1.1 200 OK"), "{verify}");
        assert!(verify.contains("\"ntp08_verified\":true"), "{verify}");
        assert!(verify.contains("\"proof_verified\":true"), "{verify}");
        assert!(verify.contains("\"wire_version\":\"0x09\""), "{verify}");
        assert!(verify.contains("\"bulk_projection\":[910761952,577513129,792857880,209276199]"), "{verify}");
        let replay = live_http(
            addr,
            &format!(
                "POST /v2/ntp08-verify-unpack HTTP/1.1\r\nAuthorization: Bearer tok-live-ntp08\r\nX-Neuralese-Session-Id: sess-live-ntp08\r\nContent-Length: {}\r\n\r\n{}",
                verify_body.len(),
                verify_body
            ),
        );
        assert!(replay.starts_with("HTTP/1.1 400 Bad Request"), "{replay}");
        let mut tampered = c2s.clone();
        tampered[28] ^= 1;
        let tampered_body = format!("{{\"frame_hex\":\"{}\"}}", hex_encode(&tampered));
        let tampered_resp = live_http(
            addr,
            &format!(
                "POST /v2/ntp08-verify-unpack HTTP/1.1\r\nAuthorization: Bearer tok-live-ntp08\r\nX-Neuralese-Session-Id: sess-live-ntp08\r\nContent-Length: {}\r\n\r\n{}",
                tampered_body.len(),
                tampered_body
            ),
        );
        assert!(tampered_resp.starts_with("HTTP/1.1 400 Bad Request"), "{tampered_resp}");
        let sessions = state_probe.ntp04_sessions.lock().unwrap();
        let entry = sessions.get("sess-live-ntp08").expect("session");
        assert_eq!(entry.session.recv_window.highest_seq, 1);
        assert!(entry.session.recv_window.initialized);
        drop(sessions);

        shutdown.store(true, Ordering::Release);
        let _ = TcpStream::connect(addr);
        srv_handle.join().unwrap();
    }


    fn pq_handshake_body(
        bundle: &crate::pq_hybrid::PqPrekeyBundle,
        now_unix: u64,
        pin: [u8; 32],
        c_priv: [u8; 32],
        c_nonce: [u8; 32],
    ) -> (String, crate::pq_hybrid::PqHybridClientState) {
        let (offer, state) = crate::pq_hybrid::client_hybrid_offer_from_bundle(
            bundle,
            now_unix,
            Some(pin),
            &c_priv,
            &c_nonce,
        )
        .unwrap();
        (
            format!(
                "{{\"prekey_id\":{},\"c_pub_hex\":\"{}\",\"c_nonce_hex\":\"{}\",\"mlkem_ct_hex\":\"{}\"}}",
                bundle.prekey_id,
                hex_encode(&offer.c_pub),
                hex_encode(&offer.c_nonce),
                hex_encode(&offer.mlkem_ct)
            ),
            state,
        )
    }

    fn pq_prekey_bundle_from_resp(resp: &str) -> (crate::pq_hybrid::PqPrekeyBundle, [u8; 32]) {
        let bundle_bytes = hex_decode(&extract_json_str(resp, "bundle_hex")).unwrap();
        let bundle = crate::pq_hybrid::PqPrekeyBundle::from_bytes(&bundle_bytes).unwrap();
        let pin_vec = hex_decode(&extract_json_str(resp, "signing_key_fingerprint_hex")).unwrap();
        let pin: [u8; 32] = pin_vec.try_into().unwrap();
        assert_eq!(bundle.signing_key_fingerprint(), pin);
        assert_eq!(bundle.prekey_id, extract_json_u64(resp, "prekey_id"));
        let (_, body) = resp.split_once("\r\n\r\n").unwrap();
        let obj = parse_json_object(body).unwrap();
        if let Ok(Some(ek_hex)) = json_opt_str(&obj, "mlkem_ek_hex") {
            assert_eq!(hex_decode(ek_hex).unwrap(), bundle.mlkem_ek);
        }
        (bundle, pin)
    }

    #[test]
    fn test_pq_hybrid_http_handshake_establishes_working_session() {
        let cfg = auth_config("tok-pq");
        let st = ProxyState::default();
        let prekey_resp = handle_http_request_with_state(
            "POST /v2/ntp-pq-prekey HTTP/1.1\r\nAuthorization: Bearer tok-pq\r\n\r\n{}",
            &cfg,
            &st,
        );
        assert!(prekey_resp.starts_with("HTTP/1.1 200 OK"), "{prekey_resp}");
        assert!(prekey_resp.contains("X25519+ML-KEM-768"));
        assert!(prekey_resp.contains("\"signature_algorithm\":\"ML-DSA-65\""));
        let (bundle, pin) = pq_prekey_bundle_from_resp(&prekey_resp);
        let now = (now_unix_ms() / 1000) as u64;
        bundle.verify_at(now, Some(pin)).unwrap();
        assert!(bundle.expires_unix > bundle.issued_unix);
        let (body, client_state) = pq_handshake_body(&bundle, now, pin, [0x61u8; 32], [0x62u8; 32]);
        let hs = handle_http_request_with_state(
            &format!(
                "POST /v2/ntp-pq-handshake HTTP/1.1\r\nAuthorization: Bearer tok-pq\r\nX-Neuralese-Session-Id: sess-pq\r\n\r\n{body}"
            ),
            &cfg,
            &st,
        );
        assert!(hs.starts_with("HTTP/1.1 200 OK"), "{hs}");
        assert!(hs.contains("\"kex\":\"X25519+ML-KEM-768\""));
        assert!(hs.contains("\"c_confirm_required\":true"));
        assert_eq!(extract_json_u64(&hs, "prekey_id"), bundle.prekey_id);
        let reply = crate::pq_hybrid::PqHybridServerReply {
            s_pub: hex_decode(&extract_json_str(&hs, "s_pub_hex")).unwrap().try_into().unwrap(),
            s_nonce: hex_decode(&extract_json_str(&hs, "s_nonce_hex")).unwrap().try_into().unwrap(),
            s_confirm: hex_decode(&extract_json_str(&hs, "s_confirm_hex")).unwrap().try_into().unwrap(),
        };
        let (mut cli, tr_c) = crate::pq_hybrid::client_hybrid_finish(
            &client_state,
            &reply,
            DEFAULT_BASIS_DESCRIPTOR,
            b"unit-test-psk-20261225",
        )
        .unwrap();
        let confirm_body = format!("{{\"c_confirm_hex\":\"{}\"}}", hex_encode(&tr_c.c_confirm));
        let conf = handle_http_request_with_state(
            &format!(
                "POST /v2/ntp04-confirm HTTP/1.1\r\nAuthorization: Bearer tok-pq\r\nX-Neuralese-Session-Id: sess-pq\r\n\r\n{confirm_body}"
            ),
            &cfg,
            &st,
        );
        assert!(conf.starts_with("HTTP/1.1 200 OK"), "{conf}");

        let thought: Vec<f64> = (0..64).map(|i| (i as f64 * 0.17).cos()).collect();
        let frame = cli.pack_frame(&thought).unwrap();
        let verify = handle_http_request_with_state(
            &format!(
                "POST /v2/ntp04-verify-unpack HTTP/1.1\r\nAuthorization: Bearer tok-pq\r\nX-Neuralese-Session-Id: sess-pq\r\n\r\n{{\"frame_hex\":\"{}\"}}",
                hex_encode(&frame)
            ),
            &cfg,
            &st,
        );
        assert!(verify.starts_with("HTTP/1.1 200 OK"), "{verify}");
        assert!(verify.contains("\"ntp04_verified\":true"), "{verify}");
    }

    #[test]
    fn test_pq_prekey_signed_bundle_rotation_revocation_and_expiry() {
        let cfg = auth_config("tok-pq-life");
        let st = ProxyState::default();
        let now = || (now_unix_ms() / 1000) as u64;

        // Initial signed bundle.
        let p1 = handle_http_request_with_state(
            "POST /v2/ntp-pq-prekey HTTP/1.1\r\nAuthorization: Bearer tok-pq-life\r\n\r\n{}",
            &cfg,
            &st,
        );
        assert!(p1.starts_with("HTTP/1.1 200 OK"), "{p1}");
        let (bundle1, pin) = pq_prekey_bundle_from_resp(&p1);
        let id1 = bundle1.prekey_id;
        assert_eq!(id1, 1);
        bundle1.verify_at(now(), Some(pin)).unwrap();

        // Rotation endpoints require bearer auth (fail closed when absent).
        let unauth_rot = handle_http_request_with_state(
            "POST /v2/ntp-pq-rotate HTTP/1.1\r\n\r\n{}",
            &cfg,
            &st,
        );
        assert!(!unauth_rot.starts_with("HTTP/1.1 200 OK"), "{unauth_rot}");

        // Rotate: fresh ML-KEM prekey and new ID, same pinned signing identity.
        let rot = handle_http_request_with_state(
            "POST /v2/ntp-pq-rotate HTTP/1.1\r\nAuthorization: Bearer tok-pq-life\r\n\r\n{}",
            &cfg,
            &st,
        );
        assert!(rot.starts_with("HTTP/1.1 200 OK"), "{rot}");
        assert!(rot.contains("\"rotated\":true"));
        let (bundle2, pin2) = pq_prekey_bundle_from_resp(&rot);
        let id2 = bundle2.prekey_id;
        assert_eq!(id2, id1 + 1);
        assert_eq!(pin2, pin);
        assert_ne!(bundle2.mlkem_ek, bundle1.mlkem_ek);
        bundle2.verify_at(now(), Some(pin)).unwrap();

        // Fetching prekey agrees with rotated bundle and DB id.
        let p2 = handle_http_request_with_state(
            "POST /v2/ntp-pq-prekey HTTP/1.1\r\nAuthorization: Bearer tok-pq-life\r\n\r\n{}",
            &cfg,
            &st,
        );
        let (bundle2_fetch, pin2_fetch) = pq_prekey_bundle_from_resp(&p2);
        assert_eq!(bundle2_fetch, bundle2);
        assert_eq!(pin2_fetch, pin);

        // Stale prekey_id (even with a validly signed old bundle) is rejected and creates no session.
        let (old_body, _old_state) = pq_handshake_body(&bundle1, now(), pin, [0x71u8; 32], [0x72u8; 32]);
        let stale = handle_http_request_with_state(
            &format!(
                "POST /v2/ntp-pq-handshake HTTP/1.1\r\nAuthorization: Bearer tok-pq-life\r\nX-Neuralese-Session-Id: sess-stale\r\n\r\n{old_body}"
            ),
            &cfg,
            &st,
        );
        assert!(stale.starts_with("HTTP/1.1 409 Conflict"), "{stale}");
        assert!(stale.contains("NTP-PQ-Stale-Prekey"), "{stale}");
        assert!(!st.ntp04_sessions.lock().unwrap().contains_key("sess-stale"));

        // Missing prekey_id is rejected.
        let missing_id = handle_http_request_with_state(
            "POST /v2/ntp-pq-handshake HTTP/1.1\r\nAuthorization: Bearer tok-pq-life\r\nX-Neuralese-Session-Id: sess-missing\r\n\r\n{\"c_pub_hex\":\"00\",\"c_nonce_hex\":\"00\",\"mlkem_ct_hex\":\"00\"}",
            &cfg,
            &st,
        );
        assert!(missing_id.starts_with("HTTP/1.1 400 Bad Request"), "{missing_id}");
        assert!(missing_id.contains("NTP-PQ-Missing-Prekey-Id"), "{missing_id}");

        // Active prekey ID succeeds.
        let (body2, _state2) = pq_handshake_body(&bundle2, now(), pin, [0x73u8; 32], [0x74u8; 32]);
        let hs2 = handle_http_request_with_state(
            &format!(
                "POST /v2/ntp-pq-handshake HTTP/1.1\r\nAuthorization: Bearer tok-pq-life\r\nX-Neuralese-Session-Id: sess-pq2\r\n\r\n{body2}"
            ),
            &cfg,
            &st,
        );
        assert!(hs2.starts_with("HTTP/1.1 200 OK"), "{hs2}");

        // Revoke with wrong ID rejected; revoke active ID rotates and rejects that ID.
        let rev_wrong = handle_http_request_with_state(
            &format!(
                "POST /v2/ntp-pq-revoke HTTP/1.1\r\nAuthorization: Bearer tok-pq-life\r\n\r\n{{\"prekey_id\":{id1}}}"
            ),
            &cfg,
            &st,
        );
        assert!(rev_wrong.starts_with("HTTP/1.1 409 Conflict"), "{rev_wrong}");
        let rev = handle_http_request_with_state(
            &format!(
                "POST /v2/ntp-pq-revoke HTTP/1.1\r\nAuthorization: Bearer tok-pq-life\r\n\r\n{{\"prekey_id\":{id2}}}"
            ),
            &cfg,
            &st,
        );
        assert!(rev.starts_with("HTTP/1.1 200 OK"), "{rev}");
        assert!(rev.contains("\"revoked\":true"));
        assert_eq!(extract_json_u64(&rev, "revoked_prekey_id"), id2);
        let (bundle3, pin3) = pq_prekey_bundle_from_resp(&rev);
        let id3 = bundle3.prekey_id;
        assert_eq!(id3, id2 + 1);
        assert_eq!(pin3, pin);
        bundle3.verify_at(now(), Some(pin)).unwrap();
        // Established session from bundle2 still exists (revocation only blocks new handshakes).
        assert!(st.ntp04_sessions.lock().unwrap().contains_key("sess-pq2"));

        let (revoked_body, _revoked_state) = pq_handshake_body(&bundle2, now(), pin, [0x75u8; 32], [0x76u8; 32]);
        let stale2 = handle_http_request_with_state(
            &format!(
                "POST /v2/ntp-pq-handshake HTTP/1.1\r\nAuthorization: Bearer tok-pq-life\r\nX-Neuralese-Session-Id: sess-revoked\r\n\r\n{revoked_body}"
            ),
            &cfg,
            &st,
        );
        assert!(stale2.starts_with("HTTP/1.1 409 Conflict"), "{stale2}");

        // Expire the active prekey: next fetch auto-rotates to a fresh signed bundle.
        st.pq_prekey.lock().unwrap().force_expired();
        let p3 = handle_http_request_with_state(
            "POST /v2/ntp-pq-prekey HTTP/1.1\r\nAuthorization: Bearer tok-pq-life\r\n\r\n{}",
            &cfg,
            &st,
        );
        assert!(p3.starts_with("HTTP/1.1 200 OK"), "{p3}");
        let (bundle4, pin4) = pq_prekey_bundle_from_resp(&p3);
        let id4 = bundle4.prekey_id;
        assert_eq!(id4, id3 + 1);
        assert_eq!(pin4, pin);
        bundle4.verify_at(now(), Some(pin)).unwrap();
        assert!(bundle4.expires_unix > now());

        // Expired/rotated ID3 rejected; ID4 accepted.
        let (expired_body, _expired_state) = pq_handshake_body(&bundle3, now(), pin, [0x77u8; 32], [0x78u8; 32]);
        let stale3 = handle_http_request_with_state(
            &format!(
                "POST /v2/ntp-pq-handshake HTTP/1.1\r\nAuthorization: Bearer tok-pq-life\r\nX-Neuralese-Session-Id: sess-expired\r\n\r\n{expired_body}"
            ),
            &cfg,
            &st,
        );
        assert!(stale3.starts_with("HTTP/1.1 409 Conflict"), "{stale3}");
        let (body4, _state4) = pq_handshake_body(&bundle4, now(), pin, [0x79u8; 32], [0x7au8; 32]);
        let hs4 = handle_http_request_with_state(
            &format!(
                "POST /v2/ntp-pq-handshake HTTP/1.1\r\nAuthorization: Bearer tok-pq-life\r\nX-Neuralese-Session-Id: sess-pq4\r\n\r\n{body4}"
            ),
            &cfg,
            &st,
        );
        assert!(hs4.starts_with("HTTP/1.1 200 OK"), "{hs4}");
    }


    #[test]
    fn test_pq_required_policy_and_capabilities_block_downgrade() {
        let cfg = ProxyConfig { pq_required: true, ..auth_config("tok-pq-policy") };
        let st = ProxyState::default();

        let health = handle_http_request_with_state("GET /health HTTP/1.1\r\n\r\n", &cfg, &st);
        assert!(health.starts_with("HTTP/1.1 200 OK"), "{health}");
        assert!(health.contains("\"pq_required\":true"), "{health}");

        let unauth_caps = handle_http_request_with_state(
            "POST /v2/ntp-capabilities HTTP/1.1\r\n\r\n{}",
            &cfg,
            &st,
        );
        assert!(unauth_caps.starts_with("HTTP/1.1 401 Unauthorized"), "{unauth_caps}");

        let caps = handle_http_request_with_state(
            "POST /v2/ntp-capabilities HTTP/1.1\r\nAuthorization: Bearer tok-pq-policy\r\n\r\n{}",
            &cfg,
            &st,
        );
        assert!(caps.starts_with("HTTP/1.1 200 OK"), "{caps}");
        assert!(caps.contains("\"pq_required\":true"), "{caps}");
        assert!(caps.contains("\"v04_handshake_allowed\":false"), "{caps}");
        assert!(caps.contains("\"prekey_signature\":\"ML-DSA-65\""), "{caps}");
        assert!(caps.contains("\"prekey_bundle_bytes\":6470"), "{caps}");
        assert!(caps.contains("\"psk_bound\":true"), "{caps}");
        assert!(caps.contains("\"protocol\":\"NTP-frame-v0.8\""), "{caps}");
        assert!(caps.contains("\"frame_versions\":[\"0x05\",\"0x06\",\"0x07\",\"0x08\",\"0x09\"]"), "{caps}");
        assert!(caps.contains("opening_plus_sspj_mask_plus_quantized_mera_payload"), "{caps}");

        let zeros64 = "00".repeat(32);
        let v04_body = format!("{{\"c_pub_hex\":\"{zeros64}\",\"c_nonce_hex\":\"{zeros64}\"}}");
        let v04 = handle_http_request_with_state(
            &format!(
                "POST /v2/ntp04-handshake HTTP/1.1\r\nAuthorization: Bearer tok-pq-policy\r\nX-Neuralese-Session-Id: sess-downgrade\r\n\r\n{v04_body}"
            ),
            &cfg,
            &st,
        );
        assert!(v04.starts_with("HTTP/1.1 426 Upgrade Required"), "{v04}");
        assert!(v04.contains("NTP-PQ-Required"), "{v04}");
        assert!(v04.contains("\"pq_required\":true"), "{v04}");
        assert!(!st.ntp04_sessions.lock().unwrap().contains_key("sess-downgrade"));

        // Malformed JSON still hits the policy gate before parsing.
        let v04_malformed = handle_http_request_with_state(
            "POST /v2/ntp04-handshake HTTP/1.1\r\nAuthorization: Bearer tok-pq-policy\r\n\r\nnot-json",
            &cfg,
            &st,
        );
        assert!(v04_malformed.starts_with("HTTP/1.1 426 Upgrade Required"), "{v04_malformed}");

        // PQ route remains available and reports negotiated policy.
        let pre = handle_http_request_with_state(
            "POST /v2/ntp-pq-prekey HTTP/1.1\r\nAuthorization: Bearer tok-pq-policy\r\n\r\n{}",
            &cfg,
            &st,
        );
        assert!(pre.starts_with("HTTP/1.1 200 OK"), "{pre}");
        let (bundle, pin) = pq_prekey_bundle_from_resp(&pre);
        let now = (now_unix_ms() / 1000) as u64;
        let (body, _state) = pq_handshake_body(&bundle, now, pin, [0x31u8; 32], [0x32u8; 32]);
        let hs = handle_http_request_with_state(
            &format!(
                "POST /v2/ntp-pq-handshake HTTP/1.1\r\nAuthorization: Bearer tok-pq-policy\r\nX-Neuralese-Session-Id: sess-pq-policy\r\n\r\n{body}"
            ),
            &cfg,
            &st,
        );
        assert!(hs.starts_with("HTTP/1.1 200 OK"), "{hs}");
        assert!(hs.contains("\"pq_hybrid\":true"), "{hs}");
        assert!(hs.contains("\"pq_required\":true"), "{hs}");
        assert!(hs.contains("\"protocol_version\":\"NTP-PQ-Hybrid-v1\""), "{hs}");
        assert!(hs.contains("\"prekey_signature_algorithm\":\"ML-DSA-65\""), "{hs}");

        // Optional server: a client that requests require_pq=true cannot be downgraded to v0.4.
        let cfg_opt = auth_config("tok-pq-opt");
        let st_opt = ProxyState::default();
        let caps_opt = handle_http_request_with_state(
            "POST /v2/ntp-capabilities HTTP/1.1\r\nAuthorization: Bearer tok-pq-opt\r\n\r\n{}",
            &cfg_opt,
            &st_opt,
        );
        assert!(caps_opt.starts_with("HTTP/1.1 200 OK"), "{caps_opt}");
        assert!(caps_opt.contains("\"pq_required\":false"), "{caps_opt}");
        assert!(caps_opt.contains("\"v04_handshake_allowed\":true"), "{caps_opt}");

        let req_pq = handle_http_request_with_state(
            &format!(
                "POST /v2/ntp04-handshake HTTP/1.1\r\nAuthorization: Bearer tok-pq-opt\r\nX-Neuralese-Session-Id: sess-client-pq\r\n\r\n{{\"require_pq\":true,\"c_pub_hex\":\"{zeros64}\",\"c_nonce_hex\":\"{zeros64}\"}}"
            ),
            &cfg_opt,
            &st_opt,
        );
        assert!(req_pq.starts_with("HTTP/1.1 426 Upgrade Required"), "{req_pq}");
        assert!(req_pq.contains("NTP-PQ-Required"), "{req_pq}");
        assert!(!st_opt.ntp04_sessions.lock().unwrap().contains_key("sess-client-pq"));

        let bad_bool = handle_http_request_with_state(
            &format!(
                "POST /v2/ntp04-handshake HTTP/1.1\r\nAuthorization: Bearer tok-pq-opt\r\nX-Neuralese-Session-Id: sess-bad-bool\r\n\r\n{{\"require_pq\":\"yes\",\"c_pub_hex\":\"{zeros64}\",\"c_nonce_hex\":\"{zeros64}\"}}"
            ),
            &cfg_opt,
            &st_opt,
        );
        assert!(bad_bool.starts_with("HTTP/1.1 400 Bad Request"), "{bad_bool}");
    }


    #[test]
    fn test_pq_prekey_state_persists_across_restart_and_fails_closed() {
        let dir = std::env::temp_dir().join(format!(
            "ntp_pq_prekey_state_test_{}_{}",
            std::process::id(),
            now_unix_ms()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("pq_prekey.state");
        let cfg = ProxyConfig {
            pq_prekey_state_path: Some(path.clone()),
            ..auth_config("tok-pq-persist")
        };

        let st1 = ProxyState::load_or_new_with_redact(None, None, &cfg).unwrap();
        assert!(path.exists());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600, "prekey state must be private");
        }
        let p1 = handle_http_request_with_state(
            "POST /v2/ntp-pq-prekey HTTP/1.1\r\nAuthorization: Bearer tok-pq-persist\r\n\r\n{}",
            &cfg,
            &st1,
        );
        assert!(p1.starts_with("HTTP/1.1 200 OK"), "{p1}");
        let (bundle1, pin) = pq_prekey_bundle_from_resp(&p1);
        assert_eq!(bundle1.prekey_id, 1);

        // Restart with same state path: identical signed bundle and pin.
        let st2 = ProxyState::load_or_new_with_redact(None, None, &cfg).unwrap();
        let p2 = handle_http_request_with_state(
            "POST /v2/ntp-pq-prekey HTTP/1.1\r\nAuthorization: Bearer tok-pq-persist\r\n\r\n{}",
            &cfg,
            &st2,
        );
        let (bundle2, pin2) = pq_prekey_bundle_from_resp(&p2);
        assert_eq!(bundle2, bundle1);
        assert_eq!(pin2, pin);

        // Rotation is persisted immediately and survives another restart.
        let rot = handle_http_request_with_state(
            "POST /v2/ntp-pq-rotate HTTP/1.1\r\nAuthorization: Bearer tok-pq-persist\r\n\r\n{}",
            &cfg,
            &st1,
        );
        assert!(rot.starts_with("HTTP/1.1 200 OK"), "{rot}");
        let (bundle_rot, pin_rot) = pq_prekey_bundle_from_resp(&rot);
        assert_eq!(bundle_rot.prekey_id, 2);
        assert_eq!(pin_rot, pin);
        let st3 = ProxyState::load_or_new_with_redact(None, None, &cfg).unwrap();
        let p3 = handle_http_request_with_state(
            "POST /v2/ntp-pq-prekey HTTP/1.1\r\nAuthorization: Bearer tok-pq-persist\r\n\r\n{}",
            &cfg,
            &st3,
        );
        let (bundle3, _) = pq_prekey_bundle_from_resp(&p3);
        assert_eq!(bundle3, bundle_rot);
        // A restarted server accepts a handshake for the persisted prekey and pin.
        let now = (now_unix_ms() / 1000) as u64;
        let (body, _state) = pq_handshake_body(&bundle3, now, pin, [0x41u8; 32], [0x42u8; 32]);
        let hs = handle_http_request_with_state(
            &format!(
                "POST /v2/ntp-pq-handshake HTTP/1.1\r\nAuthorization: Bearer tok-pq-persist\r\nX-Neuralese-Session-Id: sess-persist\r\n\r\n{body}"
            ),
            &cfg,
            &st3,
        );
        assert!(hs.starts_with("HTTP/1.1 200 OK"), "{hs}");

        // Corrupted or truncated state fails closed at startup.
        let raw = fs::read(&path).unwrap();
        assert_eq!(raw.len(), crate::pq_hybrid::PQ_PREKEY_STATE_BYTES);
        let mut bad = raw.clone();
        bad[10] ^= 1;
        fs::write(&path, &bad).unwrap();
        let err = ProxyState::load_or_new_with_redact(None, None, &cfg)
            .err()
            .expect("corrupted prekey state must fail closed");
        assert!(err.contains("checksum") || err.contains("invalid"), "{err}");
        fs::write(&path, &raw[..10]).unwrap();
        assert!(ProxyState::load_or_new_with_redact(None, None, &cfg).is_err());

        // Expired persisted state auto-rotates on load and rewrites the rotated state.
        let old_mgr = crate::pq_hybrid::PqHybridPrekeyManager::new_with_signer_seed(&[0x44u8; 32], 60, 1).unwrap();
        let old_bundle = old_mgr.active_bundle().clone();
        let old_pin = old_mgr.signing_key_fingerprint();
        fs::write(&path, old_mgr.to_persisted_bytes().unwrap()).unwrap();
        let st4 = ProxyState::load_or_new_with_redact(None, None, &cfg).unwrap();
        let p4 = handle_http_request_with_state(
            "POST /v2/ntp-pq-prekey HTTP/1.1\r\nAuthorization: Bearer tok-pq-persist\r\n\r\n{}",
            &cfg,
            &st4,
        );
        let (bundle4, pin4) = pq_prekey_bundle_from_resp(&p4);
        assert_eq!(pin4, old_pin);
        assert_eq!(bundle4.prekey_id, 2);
        assert_ne!(bundle4, old_bundle);
        let now_after_rotate = (now_unix_ms() / 1000) as u64;
        bundle4.verify_at(now_after_rotate, Some(pin4)).unwrap();
        let st5 = ProxyState::load_or_new_with_redact(None, None, &cfg).unwrap();
        let p5 = handle_http_request_with_state(
            "POST /v2/ntp-pq-prekey HTTP/1.1\r\nAuthorization: Bearer tok-pq-persist\r\n\r\n{}",
            &cfg,
            &st5,
        );
        let (bundle5, _) = pq_prekey_bundle_from_resp(&p5);
        assert_eq!(bundle5, bundle4);

        let _ = fs::remove_dir_all(&dir);
    }


    #[test]
    fn test_full_session_state_persists_across_restart_preserves_replay_and_fails_closed() {
        let dir = std::env::temp_dir().join(format!(
            "ntp_session_state_test_{}_{}",
            std::process::id(),
            now_unix_ms()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let base = dir.join("sessions.state");
        let cfg = ProxyConfig {
            session_state_path: Some(base.clone()),
            ..auth_config("tok-sess-persist")
        };
        let psk = b"unit-test-psk-20261225";
        let st1 = ProxyState::load_or_new_with_redact(None, None, &cfg).unwrap();
        let (c_priv, c_pub, c_nonce) = test_client_keypair(0x91);
        let hs = handle_http_request_with_state(
            &format!(
                "POST /v2/ntp04-handshake HTTP/1.1\r\nAuthorization: Bearer tok-sess-persist\r\nX-Neuralese-Session-Id: sess-persist\r\n\r\n{{\"c_pub_hex\":\"{}\",\"c_nonce_hex\":\"{}\"}}",
                hex_encode(&c_pub),
                hex_encode(&c_nonce)
            ),
            &cfg,
            &st1,
        );
        assert!(hs.starts_with("HTTP/1.1 200 OK"), "{hs}");
        let s_pub: [u8; 32] = hex_decode(&extract_json_str(&hs, "s_pub_hex")).unwrap().try_into().unwrap();
        let s_nonce: [u8; 32] = hex_decode(&extract_json_str(&hs, "s_nonce_hex")).unwrap().try_into().unwrap();
        let (mut cli, tr) = Ntp04Session::from_handshake(
            Role::Client, &c_priv, &s_pub, &c_nonce, &s_nonce, DEFAULT_BASIS_DESCRIPTOR, psk,
        )
        .unwrap();
        let conf = handle_http_request_with_state(
            &format!(
                "POST /v2/ntp04-confirm HTTP/1.1\r\nAuthorization: Bearer tok-sess-persist\r\nX-Neuralese-Session-Id: sess-persist\r\n\r\n{{\"c_confirm_hex\":\"{}\"}}",
                hex_encode(&tr.c_confirm)
            ),
            &cfg,
            &st1,
        );
        assert!(conf.starts_with("HTTP/1.1 200 OK"), "{conf}");
        let sess_file = ntp04_full_session_state_path(&base, "sess-persist").unwrap();
        assert!(sess_file.exists());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(fs::metadata(&sess_file).unwrap().permissions().mode() & 0o777, 0o600);
        }

        // Unconfirmed pending session must not be restored as confirmed after restart.
        let (_, p_pub, p_nonce) = test_client_keypair(0x92);
        let pending = handle_http_request_with_state(
            &format!(
                "POST /v2/ntp04-handshake HTTP/1.1\r\nAuthorization: Bearer tok-sess-persist\r\nX-Neuralese-Session-Id: sess-pending\r\n\r\n{{\"c_pub_hex\":\"{}\",\"c_nonce_hex\":\"{}\"}}",
                hex_encode(&p_pub),
                hex_encode(&p_nonce)
            ),
            &cfg,
            &st1,
        );
        assert!(pending.starts_with("HTTP/1.1 200 OK"), "{pending}");
        assert!(!ntp04_full_session_state_path(&base, "sess-pending").unwrap().exists());

        // Exchange one frame so the server replay window advances; state was persisted.
        let thought: Vec<f64> = (0..64).map(|i| (i as f64 * 0.05).cos()).collect();
        let f1 = cli.pack_frame(&thought).unwrap();
        let v1 = handle_http_request_with_state(
            &format!(
                "POST /v2/ntp04-verify-unpack HTTP/1.1\r\nAuthorization: Bearer tok-sess-persist\r\nX-Neuralese-Session-Id: sess-persist\r\n\r\n{{\"frame_hex\":\"{}\"}}",
                hex_encode(&f1)
            ),
            &cfg,
            &st1,
        );
        assert!(v1.starts_with("HTTP/1.1 200 OK"), "{v1}");
        drop(st1);

        // Restart: session is restored confirmed, replay of f1 is rejected, f2 succeeds.
        let st2 = ProxyState::load_or_new_with_redact(None, None, &cfg).unwrap();
        assert!(st2.ntp04_sessions.lock().unwrap().contains_key("sess-persist"));
        assert!(!st2.ntp04_sessions.lock().unwrap().contains_key("sess-pending"));
        let replay = handle_http_request_with_state(
            &format!(
                "POST /v2/ntp04-verify-unpack HTTP/1.1\r\nAuthorization: Bearer tok-sess-persist\r\nX-Neuralese-Session-Id: sess-persist\r\n\r\n{{\"frame_hex\":\"{}\"}}",
                hex_encode(&f1)
            ),
            &cfg,
            &st2,
        );
        assert!(replay.starts_with("HTTP/1.1 400 Bad Request"), "{replay}");
        let f2 = cli.pack_frame(&thought).unwrap();
        let v2 = handle_http_request_with_state(
            &format!(
                "POST /v2/ntp04-verify-unpack HTTP/1.1\r\nAuthorization: Bearer tok-sess-persist\r\nX-Neuralese-Session-Id: sess-persist\r\n\r\n{{\"frame_hex\":\"{}\"}}",
                hex_encode(&f2)
            ),
            &cfg,
            &st2,
        );
        assert!(v2.starts_with("HTTP/1.1 200 OK"), "{v2}");
        // Server->client direction also works with restored directional keys.
        let s2c = handle_http_request_with_state(
            &format!(
                "POST /v2/ntp04-pack HTTP/1.1\r\nAuthorization: Bearer tok-sess-persist\r\nX-Neuralese-Session-Id: sess-persist\r\n\r\n{{\"thought\":[{}]}}",
                thought.iter().map(|v| format!("{v:.12}")).collect::<Vec<_>>().join(",")
            ),
            &cfg,
            &st2,
        );
        assert!(s2c.starts_with("HTTP/1.1 200 OK"), "{s2c}");
        let s2c_frame = hex_decode(&extract_json_str(&s2c, "frame_hex")).unwrap();
        cli.verify_and_unpack(&s2c_frame).unwrap();

        // Corrupt session state fails closed on startup.
        let good = fs::read(&sess_file).unwrap();
        let mut bad = good.clone();
        bad[20] ^= 1;
        fs::write(&sess_file, &bad).unwrap();
        let err = ProxyState::load_or_new_with_redact(None, None, &cfg)
            .err()
            .expect("corrupt session state must fail closed");
        assert!(err.contains("MOD") || err.contains("MAC") || err.contains("invalid") || err.contains("state"), "{err}");
        fs::write(&sess_file, &good[..good.len() - 1]).unwrap();
        assert!(ProxyState::load_or_new_with_redact(None, None, &cfg).is_err());
        let _ = fs::remove_dir_all(&dir);
    }


    #[test]
    fn test_ntp06_http_pack_verify_spj_mask_and_replay() {
        let cfg = auth_config("tok-ntp06");
        let psk = b"unit-test-psk-20261225";
        let st = ProxyState::default();
        let (c_priv, c_pub, c_nonce) = test_client_keypair(0x56);
        let hs = handle_http_request_with_state(
            &format!(
                "POST /v2/ntp04-handshake HTTP/1.1\r\nAuthorization: Bearer tok-ntp06\r\nX-Neuralese-Session-Id: sess-ntp06\r\n\r\n{{\"c_pub_hex\":\"{}\",\"c_nonce_hex\":\"{}\"}}",
                hex_encode(&c_pub),
                hex_encode(&c_nonce)
            ),
            &cfg,
            &st,
        );
        assert!(hs.starts_with("HTTP/1.1 200 OK"), "{hs}");
        let s_pub: [u8; 32] = hex_decode(&extract_json_str(&hs, "s_pub_hex")).unwrap().try_into().unwrap();
        let s_nonce: [u8; 32] = hex_decode(&extract_json_str(&hs, "s_nonce_hex")).unwrap().try_into().unwrap();
        let (mut cli, tr_c) = Ntp04Session::from_handshake(
            Role::Client,
            &c_priv,
            &s_pub,
            &c_nonce,
            &s_nonce,
            DEFAULT_BASIS_DESCRIPTOR,
            psk,
        )
        .unwrap();
        let conf = handle_http_request_with_state(
            &format!(
                "POST /v2/ntp04-confirm HTTP/1.1\r\nAuthorization: Bearer tok-ntp06\r\nX-Neuralese-Session-Id: sess-ntp06\r\n\r\n{{\"c_confirm_hex\":\"{}\"}}",
                hex_encode(&tr_c.c_confirm)
            ),
            &cfg,
            &st,
        );
        assert!(conf.starts_with("HTTP/1.1 200 OK"), "{conf}");

        let mut vector = crate::ntp_v06::ntp06_canonical_sspj_vector();
        for i in 0..32 {
            vector[i] = (i as f64 - 16.0) * 0.03125;
        }
        let vector_json = vector.iter().map(|v| format!("{v:?}")).collect::<Vec<_>>().join(",");
        let pack = handle_http_request_with_state(
            &format!(
                "POST /v2/ntp06-pack HTTP/1.1\r\nAuthorization: Bearer tok-ntp06\r\nX-Neuralese-Session-Id: sess-ntp06\r\n\r\n{{\"thought\":[{vector_json}]}}"
            ),
            &cfg,
            &st,
        );
        assert!(pack.starts_with("HTTP/1.1 200 OK"), "{pack}");
        assert!(pack.contains("\"protocol\":\"NTP-frame-v0.6\""), "{pack}");
        assert!(pack.contains("\"wire_version\":\"0x08\""), "{pack}");
        assert!(pack.contains("\"proof_verified\":true"), "{pack}");
        let packed_frame = hex_decode(&extract_json_str(&pack, "frame_hex")).unwrap();
        assert_eq!(packed_frame[4], crate::ntp_v06::NTP06_WIRE_VERSION);
        let s2c = cli.verify_v06(&packed_frame).expect("client verifies server v0.6 S2C frame");
        assert_eq!(s2c.version, crate::ntp_v06::NTP06_WIRE_VERSION);

        let c2s = cli.pack_v06(&vector).expect("client packs v0.6 C2S frame");
        let c2s_hex = hex_encode(&c2s);
        let verify = handle_http_request_with_state(
            &format!(
                "POST /v2/ntp06-verify-unpack HTTP/1.1\r\nAuthorization: Bearer tok-ntp06\r\nX-Neuralese-Session-Id: sess-ntp06\r\n\r\n{{\"frame_hex\":\"{c2s_hex}\"}}"
            ),
            &cfg,
            &st,
        );
        assert!(verify.starts_with("HTTP/1.1 200 OK"), "{verify}");
        assert!(verify.contains("\"ntp06_verified\":true"), "{verify}");
        assert!(verify.contains("\"proof_verified\":true"), "{verify}");
        assert!(verify.contains("\"wire_version\":\"0x08\""), "{verify}");
        let replay = handle_http_request_with_state(
            &format!(
                "POST /v2/ntp06-verify-unpack HTTP/1.1\r\nAuthorization: Bearer tok-ntp06\r\nX-Neuralese-Session-Id: sess-ntp06\r\n\r\n{{\"frame_hex\":\"{c2s_hex}\"}}"
            ),
            &cfg,
            &st,
        );
        assert!(replay.starts_with("HTTP/1.1 400 Bad Request"), "{replay}");

        // A v0.5 frame is rejected by the v0.7 route.
        let v05_frame = cli.pack_v05(&vector).expect("client packs v0.5 frame");
        let cross = handle_http_request_with_state(
            &format!(
                "POST /v2/ntp06-verify-unpack HTTP/1.1\r\nAuthorization: Bearer tok-ntp06\r\nX-Neuralese-Session-Id: sess-ntp06\r\n\r\n{{\"frame_hex\":\"{}\"}}",
                hex_encode(&v05_frame)
            ),
            &cfg,
            &st,
        );
        assert!(cross.starts_with("HTTP/1.1 400 Bad Request"), "{cross}");
        // Independent offline public proof check works too.
        crate::ntp_v06::verify_v06_frame_proof(&c2s).unwrap();
    }

    #[test]
    fn test_ntp07_http_pack_verify_payload_binding_and_replay() {
        let cfg = auth_config("tok-ntp07");
        let psk = b"unit-test-psk-20261225";
        let st = ProxyState::default();
        let (c_priv, c_pub, c_nonce) = test_client_keypair(0x56);
        let hs = handle_http_request_with_state(
            &format!(
                "POST /v2/ntp04-handshake HTTP/1.1\r\nAuthorization: Bearer tok-ntp07\r\nX-Neuralese-Session-Id: sess-ntp07\r\n\r\n{{\"c_pub_hex\":\"{}\",\"c_nonce_hex\":\"{}\"}}",
                hex_encode(&c_pub),
                hex_encode(&c_nonce)
            ),
            &cfg,
            &st,
        );
        assert!(hs.starts_with("HTTP/1.1 200 OK"), "{hs}");
        let s_pub: [u8; 32] = hex_decode(&extract_json_str(&hs, "s_pub_hex")).unwrap().try_into().unwrap();
        let s_nonce: [u8; 32] = hex_decode(&extract_json_str(&hs, "s_nonce_hex")).unwrap().try_into().unwrap();
        let (mut cli, tr_c) = Ntp04Session::from_handshake(
            Role::Client,
            &c_priv,
            &s_pub,
            &c_nonce,
            &s_nonce,
            DEFAULT_BASIS_DESCRIPTOR,
            psk,
        )
        .unwrap();
        let conf = handle_http_request_with_state(
            &format!(
                "POST /v2/ntp04-confirm HTTP/1.1\r\nAuthorization: Bearer tok-ntp07\r\nX-Neuralese-Session-Id: sess-ntp07\r\n\r\n{{\"c_confirm_hex\":\"{}\"}}",
                hex_encode(&tr_c.c_confirm)
            ),
            &cfg,
            &st,
        );
        assert!(conf.starts_with("HTTP/1.1 200 OK"), "{conf}");

        let mut vector = crate::ntp_v06::ntp06_canonical_sspj_vector();
        for i in 0..32 {
            vector[i] = (i as f64 - 16.0) * 0.03125;
        }
        let vector_json = vector.iter().map(|v| format!("{v:?}")).collect::<Vec<_>>().join(",");
        let pack = handle_http_request_with_state(
            &format!(
                "POST /v2/ntp07-pack HTTP/1.1\r\nAuthorization: Bearer tok-ntp07\r\nX-Neuralese-Session-Id: sess-ntp07\r\n\r\n{{\"thought\":[{vector_json}]}}"
            ),
            &cfg,
            &st,
        );
        assert!(pack.starts_with("HTTP/1.1 200 OK"), "{pack}");
        assert!(pack.contains("\"protocol\":\"NTP-frame-v0.7\""), "{pack}");
        assert!(pack.contains("\"wire_version\":\"0x08\""), "{pack}");
        assert!(pack.contains("\"proof_verified\":true"), "{pack}");
        let packed_frame = hex_decode(&extract_json_str(&pack, "frame_hex")).unwrap();
        assert_eq!(packed_frame[4], crate::ntp_v07::NTP07_WIRE_VERSION);
        let s2c = cli.verify_v07(&packed_frame).expect("client verifies server v0.6 S2C frame");
        assert_eq!(s2c.version, crate::ntp_v07::NTP07_WIRE_VERSION);

        let c2s = cli.pack_v07(&vector).expect("client packs v0.6 C2S frame");
        let c2s_hex = hex_encode(&c2s);
        let verify = handle_http_request_with_state(
            &format!(
                "POST /v2/ntp07-verify-unpack HTTP/1.1\r\nAuthorization: Bearer tok-ntp07\r\nX-Neuralese-Session-Id: sess-ntp07\r\n\r\n{{\"frame_hex\":\"{c2s_hex}\"}}"
            ),
            &cfg,
            &st,
        );
        assert!(verify.starts_with("HTTP/1.1 200 OK"), "{verify}");
        assert!(verify.contains("\"ntp07_verified\":true"), "{verify}");
        assert!(verify.contains("\"proof_verified\":true"), "{verify}");
        assert!(verify.contains("\"wire_version\":\"0x08\""), "{verify}");
        let replay = handle_http_request_with_state(
            &format!(
                "POST /v2/ntp07-verify-unpack HTTP/1.1\r\nAuthorization: Bearer tok-ntp07\r\nX-Neuralese-Session-Id: sess-ntp07\r\n\r\n{{\"frame_hex\":\"{c2s_hex}\"}}"
            ),
            &cfg,
            &st,
        );
        assert!(replay.starts_with("HTTP/1.1 400 Bad Request"), "{replay}");

        // A v0.5 frame is rejected by the v0.7 route.
        let v05_frame = cli.pack_v05(&vector).expect("client packs v0.5 frame");
        let cross = handle_http_request_with_state(
            &format!(
                "POST /v2/ntp07-verify-unpack HTTP/1.1\r\nAuthorization: Bearer tok-ntp07\r\nX-Neuralese-Session-Id: sess-ntp07\r\n\r\n{{\"frame_hex\":\"{}\"}}",
                hex_encode(&v05_frame)
            ),
            &cfg,
            &st,
        );
        assert!(cross.starts_with("HTTP/1.1 400 Bad Request"), "{cross}");
    }

    #[test]
    fn test_ntp08_http_pack_verify_quantized_mera_binding_and_replay() {
        let cfg = auth_config("tok-ntp08");
        let psk = b"unit-test-psk-20261225";
        let st = ProxyState::default();
        let (c_priv, c_pub, c_nonce) = test_client_keypair(0x56);
        let hs = handle_http_request_with_state(
            &format!(
                "POST /v2/ntp04-handshake HTTP/1.1\r\nAuthorization: Bearer tok-ntp08\r\nX-Neuralese-Session-Id: sess-ntp08\r\n\r\n{{\"c_pub_hex\":\"{}\",\"c_nonce_hex\":\"{}\"}}",
                hex_encode(&c_pub),
                hex_encode(&c_nonce)
            ),
            &cfg,
            &st,
        );
        assert!(hs.starts_with("HTTP/1.1 200 OK"), "{hs}");
        let s_pub: [u8; 32] = hex_decode(&extract_json_str(&hs, "s_pub_hex")).unwrap().try_into().unwrap();
        let s_nonce: [u8; 32] = hex_decode(&extract_json_str(&hs, "s_nonce_hex")).unwrap().try_into().unwrap();
        let (mut cli, tr_c) = Ntp04Session::from_handshake(
            Role::Client,
            &c_priv,
            &s_pub,
            &c_nonce,
            &s_nonce,
            DEFAULT_BASIS_DESCRIPTOR,
            psk,
        )
        .unwrap();
        let conf = handle_http_request_with_state(
            &format!(
                "POST /v2/ntp04-confirm HTTP/1.1\r\nAuthorization: Bearer tok-ntp08\r\nX-Neuralese-Session-Id: sess-ntp08\r\n\r\n{{\"c_confirm_hex\":\"{}\"}}",
                hex_encode(&tr_c.c_confirm)
            ),
            &cfg,
            &st,
        );
        assert!(conf.starts_with("HTTP/1.1 200 OK"), "{conf}");

        let mut vector = crate::ntp_v06::ntp06_canonical_sspj_vector();
        for i in 0..32 {
            vector[i] = (i as f64 - 16.0) * 0.03125;
        }
        let vector_json = vector.iter().map(|v| format!("{v:?}")).collect::<Vec<_>>().join(",");
        let pack = handle_http_request_with_state(
            &format!(
                "POST /v2/ntp08-pack HTTP/1.1\r\nAuthorization: Bearer tok-ntp08\r\nX-Neuralese-Session-Id: sess-ntp08\r\n\r\n{{\"thought\":[{vector_json}]}}"
            ),
            &cfg,
            &st,
        );
        assert!(pack.starts_with("HTTP/1.1 200 OK"), "{pack}");
        assert!(pack.contains("\"protocol\":\"NTP-frame-v0.8\""), "{pack}");
        assert!(pack.contains("\"wire_version\":\"0x09\""), "{pack}");
        assert!(pack.contains("\"proof_verified\":true"), "{pack}");
        let packed_frame = hex_decode(&extract_json_str(&pack, "frame_hex")).unwrap();
        assert_eq!(packed_frame[4], crate::ntp_v08::NTP08_WIRE_VERSION);
        let s2c = cli.verify_v08(&packed_frame).expect("client verifies server v0.6 S2C frame");
        assert_eq!(s2c.version, crate::ntp_v08::NTP08_WIRE_VERSION);

        let c2s = cli.pack_v08(&vector).expect("client packs v0.6 C2S frame");
        let c2s_hex = hex_encode(&c2s);
        let verify = handle_http_request_with_state(
            &format!(
                "POST /v2/ntp08-verify-unpack HTTP/1.1\r\nAuthorization: Bearer tok-ntp08\r\nX-Neuralese-Session-Id: sess-ntp08\r\n\r\n{{\"frame_hex\":\"{c2s_hex}\"}}"
            ),
            &cfg,
            &st,
        );
        assert!(verify.starts_with("HTTP/1.1 200 OK"), "{verify}");
        assert!(verify.contains("\"ntp08_verified\":true"), "{verify}");
        assert!(verify.contains("\"proof_verified\":true"), "{verify}");
        assert!(verify.contains("\"wire_version\":\"0x09\""), "{verify}");
        let replay = handle_http_request_with_state(
            &format!(
                "POST /v2/ntp08-verify-unpack HTTP/1.1\r\nAuthorization: Bearer tok-ntp08\r\nX-Neuralese-Session-Id: sess-ntp08\r\n\r\n{{\"frame_hex\":\"{c2s_hex}\"}}"
            ),
            &cfg,
            &st,
        );
        assert!(replay.starts_with("HTTP/1.1 400 Bad Request"), "{replay}");

        // A v0.5 frame is rejected by the v0.7 route.
        let v05_frame = cli.pack_v05(&vector).expect("client packs v0.5 frame");
        let cross = handle_http_request_with_state(
            &format!(
                "POST /v2/ntp08-verify-unpack HTTP/1.1\r\nAuthorization: Bearer tok-ntp08\r\nX-Neuralese-Session-Id: sess-ntp08\r\n\r\n{{\"frame_hex\":\"{}\"}}",
                hex_encode(&v05_frame)
            ),
            &cfg,
            &st,
        );
        assert!(cross.starts_with("HTTP/1.1 400 Bad Request"), "{cross}");
    }


    #[test]
    fn test_ntp08_session_persistence_restart_preserves_replay_and_v08_frames() {
        let dir = std::env::temp_dir().join(format!(
            "ntp08_session_state_test_{}_{}",
            std::process::id(),
            now_unix_ms()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let base = dir.join("sessions.state");
        let cfg = ProxyConfig {
            session_state_path: Some(base.clone()),
            ..auth_config("tok-ntp08-persist")
        };
        let psk = b"unit-test-psk-20261225";
        let st1 = ProxyState::load_or_new_with_redact(None, None, &cfg).unwrap();
        let (c_priv, c_pub, c_nonce) = test_client_keypair(0x82);
        let hs = handle_http_request_with_state(
            &format!(
                "POST /v2/ntp04-handshake HTTP/1.1\r\nAuthorization: Bearer tok-ntp08-persist\r\nX-Neuralese-Session-Id: sess-ntp08-persist\r\n\r\n{{\"c_pub_hex\":\"{}\",\"c_nonce_hex\":\"{}\"}}",
                hex_encode(&c_pub),
                hex_encode(&c_nonce)
            ),
            &cfg,
            &st1,
        );
        assert!(hs.starts_with("HTTP/1.1 200 OK"), "{hs}");
        let s_pub: [u8; 32] = hex_decode(&extract_json_str(&hs, "s_pub_hex")).unwrap().try_into().unwrap();
        let s_nonce: [u8; 32] = hex_decode(&extract_json_str(&hs, "s_nonce_hex")).unwrap().try_into().unwrap();
        let (mut cli, tr) = Ntp04Session::from_handshake(
            Role::Client, &c_priv, &s_pub, &c_nonce, &s_nonce, DEFAULT_BASIS_DESCRIPTOR, psk,
        )
        .unwrap();
        let conf = handle_http_request_with_state(
            &format!(
                "POST /v2/ntp04-confirm HTTP/1.1\r\nAuthorization: Bearer tok-ntp08-persist\r\nX-Neuralese-Session-Id: sess-ntp08-persist\r\n\r\n{{\"c_confirm_hex\":\"{}\"}}",
                hex_encode(&tr.c_confirm)
            ),
            &cfg,
            &st1,
        );
        assert!(conf.starts_with("HTTP/1.1 200 OK"), "{conf}");
        let mut vector = crate::ntp_v06::ntp06_canonical_sspj_vector();
        for i in 0..32 {
            vector[i] = (i as f64 - 16.0) * 0.03125;
        }
        let f1 = cli.pack_v08(&vector).expect("client packs v0.8 C2S seq1");
        let body1 = format!("{{\"frame_hex\":\"{}\"}}", hex_encode(&f1));
        let v1 = handle_http_request_with_state(
            &format!(
                "POST /v2/ntp08-verify-unpack HTTP/1.1\r\nAuthorization: Bearer tok-ntp08-persist\r\nX-Neuralese-Session-Id: sess-ntp08-persist\r\n\r\n{body1}"
            ),
            &cfg,
            &st1,
        );
        assert!(v1.starts_with("HTTP/1.1 200 OK"), "{v1}");
        drop(st1);

        let st2 = ProxyState::load_or_new_with_redact(None, None, &cfg).unwrap();
        let replay = handle_http_request_with_state(
            &format!(
                "POST /v2/ntp08-verify-unpack HTTP/1.1\r\nAuthorization: Bearer tok-ntp08-persist\r\nX-Neuralese-Session-Id: sess-ntp08-persist\r\n\r\n{body1}"
            ),
            &cfg,
            &st2,
        );
        assert!(replay.starts_with("HTTP/1.1 400 Bad Request"), "{replay}");
        let f2 = cli.pack_v08(&vector).expect("client packs v0.8 C2S seq2");
        let body2 = format!("{{\"frame_hex\":\"{}\"}}", hex_encode(&f2));
        let v2 = handle_http_request_with_state(
            &format!(
                "POST /v2/ntp08-verify-unpack HTTP/1.1\r\nAuthorization: Bearer tok-ntp08-persist\r\nX-Neuralese-Session-Id: sess-ntp08-persist\r\n\r\n{body2}"
            ),
            &cfg,
            &st2,
        );
        assert!(v2.starts_with("HTTP/1.1 200 OK"), "{v2}");
        // Server->client v0.8 pack after restart also works with restored directional keys.
        let vector_json = vector.iter().map(|v| format!("{v:?}")).collect::<Vec<_>>().join(",");
        let s2c = handle_http_request_with_state(
            &format!(
                "POST /v2/ntp08-pack HTTP/1.1\r\nAuthorization: Bearer tok-ntp08-persist\r\nX-Neuralese-Session-Id: sess-ntp08-persist\r\n\r\n{{\"thought\":[{vector_json}]}}"
            ),
            &cfg,
            &st2,
        );
        assert!(s2c.starts_with("HTTP/1.1 200 OK"), "{s2c}");
        let s2c_frame = hex_decode(&extract_json_str(&s2c, "frame_hex")).unwrap();
        cli.verify_v08(&s2c_frame).expect("client verifies restored server v0.8 frame");
        let _ = fs::remove_dir_all(&dir);
    }

}
