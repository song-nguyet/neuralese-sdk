//! Zero-Dependency Native Rust Local HTTP/1.1 SSPJ Firewall Proxy v1 & `NTP/2` LAN Gateway (`127.0.0.1:17890`).
//!
//! Endpoints:
//!   - `GET /health` -> Unauthenticated minimal readiness status JSON
//!   - `GET /v1/audit-log` -> Live ring-buffer telemetry & counters (bearer auth required)
//!   - `POST /api/embed` & `POST /api/embeddings` -> Ollama-compatible drop-in SSPJ Firewall Proxy
//!   - `POST /v1/audit-sanitize` -> Sanitizes float arrays via SSPJ + RMT/Lindblad
//!   - `POST /v1/mera-compress` -> Exact 16x Isometric Givens+Haar AdS3/CFT2 MERA bulk compression
//!   - `POST /v1/bridge-relay` -> Zero-dep Rust Gated-SiLU cross-family relay + SSPJ
//!   - `POST /v2/ntp2-pack` -> Packs a 64-D thought into a 52-byte authenticated `NTP/2` wire frame (hex)
//!   - `POST /v2/ntp2-verify-unpack` -> Verifies `NTP/2` constant-time MAC, witness & finiteness
//!   - `POST /v2/ntp2-relay` -> No-Cloud LAN Relay: packs/verifies 52-byte `NTP/2` frame with wire-vs-text telemetry
//!   - `POST /v2/ntp02-pack` & `POST /v2/ntp02-verify-unpack` -> `NTP v0.2` (requires `NEURALESE_DEV_REF_KEYS=1`)
//!   - `POST /v2/ntp03-pack` & `POST /v2/ntp03-verify-unpack` -> `NTP v0.3` (requires `NEURALESE_DEV_REF_KEYS=1`)
//!   - `POST /v2/ntp04-handshake`, `/v2/ntp04-pack`, `/v2/ntp04-verify-unpack`, `/v2/ntp04-rotate` -> Keyed `NTP v0.4` sessions
//!
//! Security defaults (fail-closed):
//!   - `SSPJ-02`: No wildcard CORS. Echoes only exact origins from `NEURALESE_ALLOWED_ORIGINS` (default: none).
//!   - `SSPJ-03`: Constant-time bearer auth via `NEURALESE_PROXY_TOKEN` on all routes except `GET /health`.
//!     Fails closed (`503`) if unset outside explicit `NEURALESE_DEV_MODE=1`.
//!   - `SSPJ-04`: Bounded keyed `HashMap<String, Ntp04Session>` (max 64 sessions); refuses overwrite (`409`).
//!   - `SSPJ-05`: Public reference keys disabled unless `NEURALESE_DEV_REF_KEYS=1`.
//!   - `SSPJ-07`: Rejects `..`/`%2e%2e`/backslash paths and blocks unmatched routes (`404`; no wildcard Ollama forwarding).
//!   - `SSPJ-08`: Rejects `Transfer-Encoding`, bad/conflicting `Content-Length`, and bodies > 1 MiB (`413`).
//!   - `NTP-04`: Refuses unauthenticated `auth_mode=0x00` handshakes unless `NEURALESE_DEV_MODE=1`.
//!   - `NTP-05`: Persists replay/counter state atomically (`0o600` + `fsync` + `rename`) when `NEURALESE_COUNTER_STATE_PATH` is set.

use std::collections::HashMap;
use std::fs;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use crate::decalogy_ext::mera_isometric_compress_16x;
use crate::heptalogy_pipeline::sspj_sanitize_vector;
use crate::ntp2_protocol::{hex_decode, hex_encode, ntp2_pack_holographic_frame, ntp2_verify_and_unpack};
use crate::ntp_v02::{
    ntp02_pack_frame, ntp02_verify_and_unpack, sha256, Ntp02ReplayWindow, DEFAULT_BASIS_DESCRIPTOR,
    DEFAULT_NTP02_KEY32, DEFAULT_NTP02_KEY_ID,
};
use crate::ntp_v03::{ntp03_pack_frame, ntp03_verify_and_unpack, DEFAULT_NTP03_IKM32, DEFAULT_NTP03_KEY_ID};
use crate::ntp_v04::{atomic_write_private_file, is_dev_mode_env, Ntp04Session};

const DEFAULT_NTP2_KEY: u64 = 0x2026_1216_CAFE_BEEF;
pub const MAX_NTP04_SESSIONS: usize = 64;
const MAX_HTTP_HEADER_BYTES: usize = 16_384;
const MAX_HTTP_BODY_BYTES: usize = 1_048_576;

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
        }
    }
}

impl ProxyConfig {
    /// Reads security policy from process environment, failing closed on unset values.
    pub fn from_env() -> Self {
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
        Self {
            allowed_origins,
            proxy_token,
            dev_mode,
            dev_ref_keys,
            psk_hex,
            allow_unauthenticated_ephemeral: dev_mode,
            max_ntp04_sessions: MAX_NTP04_SESSIONS,
            counter_state_path,
        }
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
        let parse_u64 = |k: &str| -> Result<u64, String> {
            let needle = format!("\"{k}\":");
            let idx = txt.find(&needle).ok_or_else(|| format!("missing {k}"))?;
            let digits: String = txt[idx + needle.len()..]
                .trim_start()
                .chars()
                .take_while(|c| c.is_ascii_digit())
                .collect();
            if digits.is_empty() {
                return Err(format!("invalid integer for {k}"));
            }
            digits.parse::<u64>().map_err(|e| e.to_string())
        };
        let parse_bool = |k: &str| -> Result<bool, String> {
            let needle = format!("\"{k}\":");
            let idx = txt.find(&needle).ok_or_else(|| format!("missing {k}"))?;
            let rest = txt[idx + needle.len()..].trim_start();
            if rest.starts_with("true") {
                Ok(true)
            } else if rest.starts_with("false") {
                Ok(false)
            } else {
                Err(format!("invalid bool for {k}"))
            }
        };
        let mut v02_window = Ntp02ReplayWindow::new();
        v02_window.highest_seq = parse_u64("v02_recv_highest")?;
        v02_window.bitmap = parse_u64("v02_recv_bitmap")?;
        v02_window.initialized = parse_bool("v02_recv_init")?;

        let mut v03_window = Ntp02ReplayWindow::new();
        v03_window.highest_seq = parse_u64("v03_recv_highest")?;
        v03_window.bitmap = parse_u64("v03_recv_bitmap")?;
        v03_window.initialized = parse_bool("v03_recv_init")?;

        Ok(Self {
            v02_send_seq: parse_u64("v02_send_seq")?,
            v02_window,
            v03_send_seq: parse_u64("v03_send_seq")?,
            v03_window,
        })
    }
}

#[derive(Debug, Clone)]
struct AuditEvent {
    seq: u64,
    ts_unix_ms: u128,
    endpoint: String,
    verdict: String,
    wire_bytes: usize,
    detail: String,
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
    events: Vec<AuditEvent>,
}

/// Isolated mutable runtime state for a proxy instance (sessions, replay windows, audit log).
pub struct ProxyState {
    ntp04_sessions: Mutex<HashMap<String, Ntp04Session>>,
    replay: Mutex<ReplayState>,
    audit: Mutex<FirewallAuditState>,
    counter_state_path: Option<PathBuf>,
}

impl Default for ProxyState {
    fn default() -> Self {
        Self::new(None)
    }
}

impl ProxyState {
    pub fn new(counter_state_path: Option<PathBuf>) -> Self {
        Self {
            ntp04_sessions: Mutex::new(HashMap::new()),
            replay: Mutex::new(ReplayState::default()),
            audit: Mutex::new(FirewallAuditState::default()),
            counter_state_path,
        }
    }

    /// Loads persisted replay counters if `counter_state_path` exists; fails closed on corrupt state.
    pub fn load_or_new(counter_state_path: Option<PathBuf>) -> Result<Self, String> {
        let replay = match counter_state_path.as_deref() {
            Some(path) if path.exists() => ReplayState::load(path)?,
            _ => ReplayState::default(),
        };
        Ok(Self {
            ntp04_sessions: Mutex::new(HashMap::new()),
            replay: Mutex::new(replay),
            audit: Mutex::new(FirewallAuditState::default()),
            counter_state_path,
        })
    }

    /// Inserts an `Ntp04Session` under `session_key`, restoring matching persisted counters if configured.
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
        sessions.insert(key, sess);
        Ok(())
    }

    fn record_audit(
        &self,
        endpoint: &str,
        verdict: &str,
        wire_bytes: usize,
        saved_bytes: u64,
        detail: String,
        kind: &str,
    ) {
        if let Ok(mut st) = self.audit.lock() {
            st.total_requests += 1;
            st.wire_bytes_saved += saved_bytes;
            match kind {
                "pack" => st.ntp2_packed += 1,
                "verify_ok" => st.ntp2_verified += 1,
                "verify_err" => st.ntp2_rejected += 1,
                "sspj" => st.sspj_vectors_sanitized += 1,
                "ollama" => {
                    st.ollama_requests_intercepted += 1;
                    st.sspj_vectors_sanitized += 1;
                }
                _ => {}
            }
            let seq = st.total_requests;
            st.events.push(AuditEvent {
                seq,
                ts_unix_ms: now_unix_ms(),
                endpoint: endpoint.to_string(),
                verdict: verdict.to_string(),
                wire_bytes,
                detail,
            });
            if st.events.len() > 32 {
                let drain = st.events.len() - 32;
                st.events.drain(0..drain);
            }
        }
    }
}

fn global_proxy_state() -> &'static ProxyState {
    static STATE: OnceLock<ProxyState> = OnceLock::new();
    STATE.get_or_init(|| {
        let path = ProxyConfig::from_env().counter_state_path;
        ProxyState::load_or_new(path.clone()).unwrap_or_else(|_| ProxyState::new(path))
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

fn http_json_response_ext(
    status: &str,
    header_tag: &str,
    json: &str,
    allowed_origin: Option<&str>,
    extra_headers: &str,
) -> String {
    let cors_headers = match allowed_origin {
        Some(orig) if orig != "*" && !orig.contains(['\r', '\n']) => format!(
            "Access-Control-Allow-Origin: {orig}\r\nAccess-Control-Allow-Methods: GET, POST, OPTIONS\r\nAccess-Control-Allow-Headers: Content-Type, Authorization, X-Neuralese-Session-Id\r\n"
        ),
        _ => String::new(),
    };
    format!(
        "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nVary: Origin\r\n{cors_headers}{extra_headers}X-Neuralese-Firewall: {header_tag}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        json.len(),
        json
    )
}

fn json_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            c if c.is_control() => {}
            c => out.push(c),
        }
    }
    out
}

fn extract_u64_field(body: &str, key: &str) -> Option<u64> {
    let needle = format!("\"{key}\"");
    let idx = body.find(&needle)?;
    let rest = &body[idx + needle.len()..];
    let colon = rest.find(':')?;
    let after_colon = rest[colon + 1..].trim_start();
    let digits: String = after_colon.chars().take_while(|c| c.is_ascii_digit()).collect();
    if digits.is_empty() {
        return None;
    }
    digits.parse::<u64>().ok()
}

fn extract_float_array(body: &str) -> Vec<f64> {
    let scan = if let Some(start) = body.find('[') {
        let after = &body[start..];
        after.find(']').map(|end| &after[..=end]).unwrap_or(after)
    } else {
        body
    };
    let mut vals = Vec::new();
    let mut cur = String::new();
    let mut inside_num = false;
    for ch in scan.chars() {
        if ch.is_ascii_digit() || ch == '-' || ch == '.' || (inside_num && (ch == 'e' || ch == 'E' || ch == '+')) {
            cur.push(ch);
            inside_num = true;
        } else if inside_num {
            if let Ok(v) = cur.parse::<f64>() {
                vals.push(v);
            }
            cur.clear();
            inside_num = false;
        }
    }
    if inside_num {
        if let Ok(v) = cur.parse::<f64>() {
            vals.push(v);
        }
    }
    vals
}

fn extract_string_field(body: &str, key: &str) -> Option<String> {
    let needle = format!("\"{key}\"");
    let idx = body.find(&needle)?;
    let rest = &body[idx + needle.len()..];
    let colon = rest.find(':')?;
    let after_colon = rest[colon + 1..].trim_start();
    if !after_colon.starts_with('"') {
        return None;
    }
    let after_q1 = &after_colon[1..];
    let q2 = after_q1.find('"')?;
    Some(after_q1[..q2].to_string())
}

fn extract_session_key(headers: &[(&str, &str)], body: &str) -> Result<Option<String>, String> {
    let hdr = single_header(headers, "x-neuralese-session-id")
        .map_err(|_| "duplicate X-Neuralese-Session-Id header".to_string())?
        .map(validate_session_key)
        .transpose()?;
    let body_raw = extract_string_field(body, "session_id")
        .or_else(|| extract_u64_field(body, "session_id").map(|n| n.to_string()));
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
    if let Err((is_too_large, msg)) = validate_content_length_and_encoding(&headers, body.len()) {
        let status = if is_too_large { "413 Payload Too Large" } else { "400 Bad Request" };
        let tag = if is_too_large { "Payload-Too-Large" } else { "Bad-Framing" };
        return http_json_response_ext(status, tag, &format!("{{\"error\":\"{}\"}}", json_escape(msg)), None, "");
    }
    if let Err(msg) = validate_request_path(path) {
        return http_json_response_ext(
            "400 Bad Request",
            "Bad-Path",
            &format!("{{\"error\":\"{}\"}}", json_escape(msg)),
            None,
            "",
        );
    }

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

    // Minimal unauthenticated readiness probe (no ACAO unless allowlisted).
    if method == "GET" && (path == "/health" || path == "/") {
        let json = "{\"status\":\"ok\",\"protocol\":\"NTP/2\",\"ntp_spec\":\"v0.1,v0.2,v0.3,v0.4\"}";
        return http_json_response_ext("200 OK", "Active-NTP2-v4.2.0", json, allowed_origin, "");
    }

    // Reject untrusted cross-origin requests on all non-health endpoints (SSPJ-02).
    if origin_hdr.is_some() && allowed_origin.is_none() {
        state.record_audit(path, "CORS_REJECTED", 0, 0, "untrusted Origin header".to_string(), "verify_err");
        return http_json_response_ext("403 Forbidden", "CORS-Rejected", "{\"error\":\"origin not allowed\"}", None, "");
    }

    // Enforce fail-closed constant-time bearer auth on all remaining endpoints (SSPJ-03).
    if let Err((status, extra, msg)) = check_bearer_auth(&headers, config) {
        state.record_audit(path, "AUTH_REJECTED", 0, 0, msg.to_string(), "verify_err");
        return http_json_response_ext(
            status,
            "Auth-Rejected",
            &format!("{{\"error\":\"{}\"}}", json_escape(msg)),
            allowed_origin,
            extra,
        );
    }

    if method == "GET" && path == "/v1/audit-log" {
        let json = if let Ok(st) = state.audit.lock() {
            let evs: Vec<String> = st
                .events
                .iter()
                .map(|e| {
                    format!(
                        "{{\"seq\":{},\"ts_unix_ms\":{},\"endpoint\":\"{}\",\"verdict\":\"{}\",\"wire_bytes\":{},\"detail\":\"{}\"}}",
                        e.seq,
                        e.ts_unix_ms,
                        json_escape(&e.endpoint),
                        json_escape(&e.verdict),
                        e.wire_bytes,
                        json_escape(&e.detail)
                    )
                })
                .collect();
            format!(
                "{{\"firewall\":\"SSPJ-Proxy-v1\",\"total_requests\":{},\"ntp2_packed\":{},\"ntp2_verified\":{},\"ntp2_rejected\":{},\"sspj_vectors_sanitized\":{},\"ollama_requests_intercepted\":{},\"wire_bytes_saved\":{},\"recent_events\":[{}]}}",
                st.total_requests,
                st.ntp2_packed,
                st.ntp2_verified,
                st.ntp2_rejected,
                st.sspj_vectors_sanitized,
                st.ollama_requests_intercepted,
                st.wire_bytes_saved,
                evs.join(",")
            )
        } else {
            "{\"error\":\"audit_lock_poisoned\"}".to_string()
        };
        return http_json_response_ext("200 OK", "Audit-Log-v1", &json, allowed_origin, "");
    }

    if method == "POST" && path == "/v2/ntp02-pack" {
        let key = match resolve_ntp02_key(config) {
            Ok(k) => k,
            Err(e) => {
                return http_json_response_ext("403 Forbidden", "Ref-Key-Disabled", &format!("{{\"error\":\"{}\"}}", json_escape(e)), allowed_origin, "");
            }
        };
        let kid = extract_u64_field(body, "kid").map(|v| v as u16).unwrap_or(DEFAULT_NTP02_KEY_ID);
        let mut nums = extract_float_array(body);
        if nums.len() < 64 {
            nums = (0..64).map(|i| ((i as f64) * 0.23).cos()).collect();
        }
        let seq = match extract_u64_field(body, "seq_nonce") {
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
                let hex = hex_encode(&frame);
                state.record_audit(
                    "/v2/ntp02-pack",
                    "SIGNED_76B_HMAC_SHA256",
                    frame.len(),
                    256_u64.saturating_sub(frame.len() as u64),
                    format!("kid={kid} seq={seq} 76B NTPv0.2"),
                    "pack",
                );
                let json = format!(
                    "{{\"protocol\":\"NTP-frame-v0.2\",\"wire_version\":\"0x03\",\"mac\":\"HMAC-SHA-256-128\",\"kid\":{},\"seq_nonce\":{},\"ntp02_wire_bytes\":{},\"raw_bytes\":256,\"wire_reduction_x\":{:.2},\"frame_hex\":\"{}\"}}",
                    kid,
                    seq,
                    frame.len(),
                    256.0 / (frame.len() as f64),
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
        let Some(hex) = extract_string_field(body, "frame_hex") else {
            return http_json_response_ext("400 Bad Request", "NTPv0.2-Missing-Frame", "{\"ntp02_verified\":false,\"error\":\"missing frame_hex\"}", allowed_origin, "");
        };
        let res = match hex_decode(&hex) {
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
                state.record_audit(
                    "/v2/ntp02-verify-unpack",
                    "VERIFIED_HMAC128_FRESH",
                    76,
                    0,
                    format!("kid={} seq={} basis=0x{:016x}", unp.kid, unp.seq_nonce, unp.basis_id),
                    "verify_ok",
                );
                let ir = unp.bulk_ir_state.iter().map(|v| format!("{v:.6}")).collect::<Vec<_>>().join(",");
                let json = format!(
                    "{{\"ntp02_verified\":true,\"kid\":{},\"seq_nonce\":{},\"basis_id\":\"0x{:016x}\",\"phase_commit\":\"0x{:016x}\",\"certified_10layer_mask\":\"0x{:04x}\",\"bulk_ir_state\":[{ir}]}}",
                    unp.kid, unp.seq_nonce, unp.basis_id, unp.phase_commit, unp.certified_10layer_mask
                );
                return http_json_response_ext("200 OK", "NTPv0.2-Verified", &json, allowed_origin, "");
            }
            Err(err_msg) => {
                state.record_audit("/v2/ntp02-verify-unpack", "REJECTED", hex.len() / 2, 0, err_msg.clone(), "verify_err");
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
        let kid = extract_u64_field(body, "kid").map(|v| v as u16).unwrap_or(DEFAULT_NTP03_KEY_ID);
        let mut nums = extract_float_array(body);
        if nums.len() < 64 {
            nums = (0..64).map(|i| ((i as f64) * 0.23).cos()).collect();
        }
        let seq = match extract_u64_field(body, "seq_nonce") {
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
                    "/v2/ntp03-pack",
                    "SEALED_76B_CHACHA20_POLY1305",
                    frame.len(),
                    256_u64.saturating_sub(frame.len() as u64),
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
        let Some(hex) = extract_string_field(body, "frame_hex") else {
            return http_json_response_ext("400 Bad Request", "NTPv0.3-Missing-Frame", "{\"ntp03_verified\":false,\"error\":\"missing frame_hex\"}", allowed_origin, "");
        };
        let res = match hex_decode(&hex) {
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
                state.record_audit(
                    "/v2/ntp03-verify-unpack",
                    "DECRYPTED_AEAD_FRESH",
                    76,
                    0,
                    format!("kid={} seq={} basis=0x{:016x}", unp.kid, unp.seq_nonce, unp.basis_id),
                    "verify_ok",
                );
                let ir = unp.bulk_ir_state.iter().map(|v| format!("{v:.6}")).collect::<Vec<_>>().join(",");
                let json = format!(
                    "{{\"ntp03_verified\":true,\"kid\":{},\"seq_nonce\":{},\"basis_id\":\"0x{:016x}\",\"bulk_ir_state\":[{ir}]}}",
                    unp.kid, unp.seq_nonce, unp.basis_id
                );
                return http_json_response_ext("200 OK", "NTPv0.3-Decrypted", &json, allowed_origin, "");
            }
            Err(err_msg) => {
                state.record_audit("/v2/ntp03-verify-unpack", "REJECTED", hex.len() / 2, 0, err_msg.clone(), "verify_err");
                let json = format!("{{\"ntp03_verified\":false,\"error\":\"{}\"}}", json_escape(&err_msg));
                return http_json_response_ext("400 Bad Request", "NTPv0.3-Rejected", &json, allowed_origin, "");
            }
        }
    }

    if method == "POST" && path == "/v2/ntp04-handshake" {
        let requested_key = match extract_session_key(&headers, body) {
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
        let (Some(cp_hex), Some(cn_hex)) = (extract_string_field(body, "c_pub_hex"), extract_string_field(body, "c_nonce_hex")) else {
            return http_json_response_ext(
                "400 Bad Request",
                "NTPv0.4-Bad-Hello",
                "{\"handshake_ok\":false,\"error\":\"missing c_pub_hex or c_nonce_hex\"}",
                allowed_origin,
                "",
            );
        };
        let (Ok(cp_v), Ok(cn_v)) = (hex_decode(&cp_hex), hex_decode(&cn_hex)) else {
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
                        state.record_audit("/v2/ntp04-handshake", "SESSION_EXISTS", 0, 0, format!("key={session_key}"), "verify_err");
                        return http_json_response_ext(
                            "409 Conflict",
                            "NTPv0.4-Session-Exists",
                            "{\"handshake_ok\":false,\"error\":\"session_id already active; cannot overwrite existing session\"}",
                            allowed_origin,
                            "",
                        );
                    }
                    if !has_explicit_key && sessions.values().any(|s| s.session_id == tr.session_id) {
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
                    if let Some(base) = state.counter_state_path.as_deref() {
                        match ntp04_session_state_path(base, &session_key).and_then(|sp| sess.save_counter_state(&sp)) {
                            Ok(()) => {}
                            Err(e) => {
                                return http_json_response_ext(
                                    "500 Internal Server Error",
                                    "State-Persist-Failed",
                                    &format!("{{\"handshake_ok\":false,\"error\":\"{}\"}}", json_escape(&e)),
                                    allowed_origin,
                                    "",
                                );
                            }
                        }
                    }
                    sessions.insert(session_key.clone(), sess);
                }
                state.record_audit(
                    "/v2/ntp04-handshake",
                    "X25519_SESSION_ESTABLISHED",
                    64,
                    0,
                    format!("key={session_key} sid={} auth={auth_label}", tr.session_id),
                    "pack",
                );
                let json = format!(
                    "{{\"handshake_ok\":true,\"protocol\":\"NTP-frame-v0.4\",\"wire_version\":\"0x05\",\"kex\":\"X25519 (RFC 7748)\",\"session_key\":\"{}\",\"session_id\":{},\"auth_mode\":\"{auth_label}\",\"basis_id\":\"0x{:016x}\",\"s_pub_hex\":\"{}\",\"s_nonce_hex\":\"{}\",\"s_confirm_hex\":\"{}\",\"transcript_hash_hex\":\"{}\"}}",
                    json_escape(&session_key),
                    tr.session_id,
                    tr.basis_id,
                    hex_encode(&tr.s_pub),
                    hex_encode(&tr.s_nonce),
                    hex_encode(&tr.s_confirm),
                    hex_encode(&tr.transcript_hash)
                );
                return http_json_response_ext("200 OK", "NTPv0.4-X25519-Ready", &json, allowed_origin, "");
            }
            Err(e) => {
                state.record_audit("/v2/ntp04-handshake", "REJECTED", 0, 0, e.clone(), "verify_err");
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

    if method == "POST" && path == "/v2/ntp04-pack" {
        let session_key = match extract_session_key(&headers, body) {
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
        let mut nums = extract_float_array(body);
        if nums.len() < 64 {
            nums = (0..64).map(|i| ((i as f64) * 0.23).cos()).collect();
        }
        let res = if let Ok(mut sessions) = state.ntp04_sessions.lock() {
            match sessions.get_mut(&session_key) {
                Some(sess) => match sess.pack_frame(&nums[..64]) {
                    Ok(f) => {
                        if let Some(base) = state.counter_state_path.as_deref() {
                            if let Err(e) = ntp04_session_state_path(base, &session_key).and_then(|sp| sess.save_counter_state(&sp)) {
                                return http_json_response_ext(
                                    "500 Internal Server Error",
                                    "State-Persist-Failed",
                                    &format!("{{\"error\":\"{}\"}}", json_escape(&e)),
                                    allowed_origin,
                                    "",
                                );
                            }
                        }
                        Ok((sess.session_id, sess.epoch, sess.send_seq, f))
                    }
                    Err(e) => Err(("400 Bad Request", e)),
                },
                None => Err(("404 Not Found", "unknown NTP v0.4 session_id".to_string())),
            }
        } else {
            Err(("500 Internal Server Error", "session lock poisoned".to_string()))
        };
        match res {
            Ok((sid, epoch, seq, frame)) => {
                state.record_audit("/v2/ntp04-pack", "SEALED_76B_NTP04_S2C", frame.len(), 256_u64.saturating_sub(frame.len() as u64), format!("key={session_key} sid={sid} ep={epoch} seq={seq}"), "pack");
                let json = format!(
                    "{{\"protocol\":\"NTP-frame-v0.4\",\"wire_version\":\"0x05\",\"session_key\":\"{}\",\"session_id\":{},\"epoch\":{},\"seq\":{},\"ntp04_wire_bytes\":{},\"frame_hex\":\"{}\"}}",
                    json_escape(&session_key), sid, epoch, seq, frame.len(), hex_encode(&frame)
                );
                return http_json_response_ext("200 OK", "NTPv0.4-Sealed-S2C", &json, allowed_origin, "");
            }
            Err((status, e)) => {
                return http_json_response_ext(status, "NTPv0.4-Pack-Rejected", &format!("{{\"error\":\"{}\"}}", json_escape(&e)), allowed_origin, "");
            }
        }
    }

    if method == "POST" && path == "/v2/ntp04-verify-unpack" {
        let session_key = match extract_session_key(&headers, body) {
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
        let Some(hex) = extract_string_field(body, "frame_hex") else {
            return http_json_response_ext("400 Bad Request", "NTPv0.4-Missing-Frame", "{\"ntp04_verified\":false,\"error\":\"missing frame_hex\"}", allowed_origin, "");
        };
        let res = match hex_decode(&hex) {
            Ok(bytes) => {
                if let Ok(mut sessions) = state.ntp04_sessions.lock() {
                    match sessions.get_mut(&session_key) {
                        Some(sess) => match sess.verify_and_unpack(&bytes) {
                            Ok(unp) => {
                                if let Some(base) = state.counter_state_path.as_deref() {
                                    if let Err(e) = ntp04_session_state_path(base, &session_key).and_then(|sp| sess.save_counter_state(&sp)) {
                                        return http_json_response_ext(
                                            "500 Internal Server Error",
                                            "State-Persist-Failed",
                                            &format!("{{\"ntp04_verified\":false,\"error\":\"{}\"}}", json_escape(&e)),
                                            allowed_origin,
                                            "",
                                        );
                                    }
                                }
                                Ok(unp)
                            }
                            Err(e) => Err(("400 Bad Request", e)),
                        },
                        None => Err(("404 Not Found", "unknown NTP v0.4 session_id".to_string())),
                    }
                } else {
                    Err(("500 Internal Server Error", "session lock poisoned".to_string()))
                }
            }
            Err(e) => Err(("400 Bad Request", e)),
        };
        match res {
            Ok(unp) => {
                state.record_audit("/v2/ntp04-verify-unpack", "DECRYPTED_NTP04_C2S", 76, 0, format!("key={session_key} sid={} ep={} seq={}", unp.session_id, unp.epoch, unp.seq), "verify_ok");
                let ir = unp.bulk_ir_state.iter().map(|v| format!("{v:.6}")).collect::<Vec<_>>().join(",");
                let json = format!(
                    "{{\"ntp04_verified\":true,\"session_key\":\"{}\",\"session_id\":{},\"epoch\":{},\"seq\":{},\"basis_id\":\"0x{:016x}\",\"bulk_ir_state\":[{ir}]}}",
                    json_escape(&session_key), unp.session_id, unp.epoch, unp.seq, unp.basis_id
                );
                return http_json_response_ext("200 OK", "NTPv0.4-Decrypted-C2S", &json, allowed_origin, "");
            }
            Err((status, err_msg)) => {
                state.record_audit("/v2/ntp04-verify-unpack", "REJECTED", hex.len() / 2, 0, err_msg.clone(), "verify_err");
                return http_json_response_ext(status, "NTPv0.4-Rejected", &format!("{{\"ntp04_verified\":false,\"error\":\"{}\"}}", json_escape(&err_msg)), allowed_origin, "");
            }
        }
    }

    if method == "POST" && path == "/v2/ntp04-rotate" {
        let session_key = match extract_session_key(&headers, body) {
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
                Some(sess) => match sess.rotate() {
                    Ok(ep) => {
                        if let Some(base) = state.counter_state_path.as_deref() {
                            if let Err(e) = ntp04_session_state_path(base, &session_key).and_then(|sp| sess.save_counter_state(&sp)) {
                                return http_json_response_ext(
                                    "500 Internal Server Error",
                                    "State-Persist-Failed",
                                    &format!("{{\"rotated\":false,\"error\":\"{}\"}}", json_escape(&e)),
                                    allowed_origin,
                                    "",
                                );
                            }
                        }
                        Ok((sess.session_id, ep))
                    }
                    Err(e) => Err(("400 Bad Request", e)),
                },
                None => Err(("404 Not Found", "unknown NTP v0.4 session_id".to_string())),
            }
        } else {
            Err(("500 Internal Server Error", "session lock poisoned".to_string()))
        };
        match res {
            Ok((sid, ep)) => {
                state.record_audit("/v2/ntp04-rotate", "EPOCH_ROTATED", 0, 0, format!("key={session_key} sid={sid} new_epoch={ep}"), "pack");
                return http_json_response_ext("200 OK", "NTPv0.4-Rotated", &format!("{{\"rotated\":true,\"session_key\":\"{}\",\"session_id\":{},\"epoch\":{}}}", json_escape(&session_key), sid, ep), allowed_origin, "");
            }
            Err((status, e)) => {
                return http_json_response_ext(status, "NTPv0.4-Rotate-Rejected", &format!("{{\"rotated\":false,\"error\":\"{}\"}}", json_escape(&e)), allowed_origin, "");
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
        let mut nums = extract_float_array(body);
        if nums.len() < 64 {
            nums = (0..64).map(|i| ((i as f64) * 0.23).cos()).collect();
        }
        let frame = ntp2_pack_holographic_frame(&nums[..64], key);
        let hex = hex_encode(&frame);
        state.record_audit(
            "/v2/ntp2-pack",
            "SIGNED_52B",
            frame.len(),
            256_u64.saturating_sub(frame.len() as u64),
            format!("64xF32 -> {}B NTP/2", frame.len()),
            "pack",
        );
        let json = format!(
            "{{\"protocol\":\"NTP/2\",\"raw_bytes\":256,\"ntp2_wire_bytes\":{},\"wire_reduction_x\":{:.2},\"flags_hex\":\"0x1f\",\"frame_hex\":\"{}\"}}",
            frame.len(),
            256.0 / (frame.len() as f64),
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
        let Some(hex) = extract_string_field(body, "frame_hex") else {
            return http_json_response_ext(
                "400 Bad Request",
                "NTP/2-Missing-Frame",
                "{\"ntp2_verified\":false,\"error\":\"missing frame_hex\"}",
                allowed_origin,
                "",
            );
        };
        match hex_decode(&hex).and_then(|b| ntp2_verify_and_unpack(&b, key)) {
            Ok(unp) => {
                state.record_audit(
                    "/v2/ntp2-verify-unpack",
                    "VERIFIED_0x03FF",
                    52,
                    0,
                    format!("CHSH={:.4} Heyting={}", (unp.chsh_x10000 as f64) / 10000.0, unp.heyting_triples),
                    "verify_ok",
                );
                let ir = unp
                    .bulk_ir_state
                    .iter()
                    .map(|v| format!("{v:.6}"))
                    .collect::<Vec<_>>()
                    .join(",");
                let json = format!(
                    "{{\"ntp2_verified\":true,\"boundary_dim\":{},\"bulk_ir_dim\":{},\"certified_10layer_mask\":\"0x{:04x}\",\"post_lindblad_chsh\":{:.4},\"heyting_triples\":{},\"zk_phase_tag\":\"ntp1-zk://{:016x}\",\"bulk_ir_state\":[{ir}]}}",
                    unp.boundary_dim,
                    unp.bulk_ir_dim,
                    unp.certified_10layer_mask,
                    (unp.chsh_x10000 as f64) / 10000.0,
                    unp.heyting_triples,
                    unp.zk_phase_tag
                );
                return http_json_response_ext("200 OK", "NTP/2-Verified", &json, allowed_origin, "");
            }
            Err(err_msg) => {
                state.record_audit(
                    "/v2/ntp2-verify-unpack",
                    "REJECTED",
                    hex.len() / 2,
                    0,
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
        let prompt_text = extract_string_field(body, "text").unwrap_or_else(|| {
            "Reasoning step: map relational concept vector across local LAN without cloud".to_string()
        });
        let text_utf8_bytes = prompt_text.len();
        let frame = if let Some(hex) = extract_string_field(body, "frame_hex") {
            match hex_decode(&hex) {
                Ok(b) => b,
                Err(e) => {
                    state.record_audit("/v2/ntp2-relay", "REJECTED_HEX", 0, 0, e.clone(), "verify_err");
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
            let mut nums = extract_float_array(body);
            if nums.len() < 64 {
                nums = deterministic_prompt_embedding_64(&prompt_text);
            }
            ntp2_pack_holographic_frame(&nums[..64], key)
        };
        match ntp2_verify_and_unpack(&frame, key) {
            Ok(unp) => {
                state.record_audit(
                    "/v2/ntp2-relay",
                    "RELAYED_LAN_NO_CLOUD",
                    frame.len(),
                    256_u64.saturating_sub(frame.len() as u64),
                    format!("52B NTP/2 vs 256B raw vs {}B UTF-8", text_utf8_bytes),
                    "verify_ok",
                );
                let ir = unp
                    .bulk_ir_state
                    .iter()
                    .map(|v| format!("{v:.6}"))
                    .collect::<Vec<_>>()
                    .join(",");
                let json = format!(
                    "{{\"relay_ok\":true,\"mode\":\"no-cloud-lan\",\"ntp2_wire_bytes\":{},\"raw_f32_bytes\":256,\"text_utf8_bytes\":{},\"vs_raw_reduction_x\":{:.2},\"certified_10layer_mask\":\"0x{:04x}\",\"frame_hex\":\"{}\",\"bulk_ir_state\":[{ir}]}}",
                    frame.len(),
                    text_utf8_bytes,
                    256.0 / (frame.len() as f64),
                    unp.certified_10layer_mask,
                    hex_encode(&frame)
                );
                return http_json_response_ext("200 OK", "NTP/2-LAN-Relay", &json, allowed_origin, "");
            }
            Err(err_msg) => {
                state.record_audit("/v2/ntp2-relay", "REJECTED", frame.len(), 0, err_msg.clone(), "verify_err");
                let json = format!("{{\"relay_ok\":false,\"error\":\"{}\"}}", json_escape(&err_msg));
                return http_json_response_ext("400 Bad Request", "NTP/2-Relay-Rejected", &json, allowed_origin, "");
            }
        }
    }

    if method == "POST" && (path == "/api/embed" || path == "/api/embeddings") {
        let model = extract_string_field(body, "model").unwrap_or_else(|| "smollm2:135m".to_string());
        let prompt = extract_string_field(body, "prompt")
            .or_else(|| extract_string_field(body, "input"))
            .unwrap_or_else(|| "neuralese latent firewall proxy".to_string());

        // Attempt upstream local Ollama (`127.0.0.1:11434`) without forwarding caller Authorization headers.
        let mut upstream_source = "local-deterministic-manifold";
        let mut raw_vec: Vec<f64> = Vec::new();
        if let Ok(mut upstream) = TcpStream::connect("127.0.0.1:11434") {
            let _ = upstream.set_read_timeout(Some(Duration::from_secs(5)));
            let _ = upstream.set_write_timeout(Some(Duration::from_secs(5)));
            let fwd = format!(
                "POST {path} HTTP/1.1\r\nHost: 127.0.0.1:11434\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            let _ = upstream.write_all(fwd.as_bytes());
            let _ = upstream.flush();
            let mut resp_buf = Vec::new();
            if upstream.read_to_end(&mut resp_buf).is_ok() && !resp_buf.is_empty() {
                let text_resp = String::from_utf8_lossy(&resp_buf);
                if let Some((_, json_body)) = text_resp.split_once("\r\n\r\n") {
                    let parsed = extract_float_array(json_body);
                    if parsed.len() >= 16 {
                        raw_vec = parsed;
                        upstream_source = "ollama-127.0.0.1:11434";
                    }
                }
            }
        }
        if raw_vec.is_empty() {
            raw_vec = deterministic_prompt_embedding_64(&prompt);
        }
        let r_cut = raw_vec.len() / 2;
        let (clean, cos) = sspj_sanitize_vector(&raw_vec, r_cut, 0.02, 20261216);
        let tail_len = (raw_vec.len() - r_cut).max(1) as f64;
        let e_before: f64 = raw_vec[r_cut..].iter().map(|v| v * v).sum::<f64>() / tail_len;
        let e_after: f64 = clean[r_cut..].iter().map(|v| v * v).sum::<f64>() / tail_len;
        let (frame_len, frame_hex_json) = match resolve_ntp2_key(config) {
            Ok(k) => {
                let frame = ntp2_pack_holographic_frame(&clean, k);
                (frame.len(), format!("\"{}\"", hex_encode(&frame)))
            }
            Err(_) => (0, "null".to_string()),
        };

        state.record_audit(
            path,
            "OLLAMA_SSPJ_SANITIZED",
            frame_len,
            ((raw_vec.len() * 4) as u64).saturating_sub(frame_len as u64),
            format!("model={} src={} dim={} cos={:.4}", model, upstream_source, clean.len(), cos),
            "ollama",
        );

        let emb_str = clean.iter().map(|v| format!("{v:.6}")).collect::<Vec<_>>().join(",");
        let json = if path == "/api/embeddings" {
            format!(
                "{{\"model\":\"{}\",\"embedding\":[{emb_str}],\"sspj_firewall\":{{\"sanitized\":true,\"upstream\":\"{upstream_source}\",\"principal_rank\":{r_cut},\"principal_cosine\":{cos:.6},\"covert_energy_before\":{e_before:.6},\"covert_energy_after\":{e_after:.6},\"ntp2_frame_hex\":{frame_hex_json}}}}}",
                json_escape(&model)
            )
        } else {
            format!(
                "{{\"model\":\"{}\",\"embeddings\":[[{emb_str}]],\"sspj_firewall\":{{\"sanitized\":true,\"upstream\":\"{upstream_source}\",\"principal_rank\":{r_cut},\"principal_cosine\":{cos:.6},\"covert_energy_before\":{e_before:.6},\"covert_energy_after\":{e_after:.6},\"ntp2_frame_hex\":{frame_hex_json}}}}}",
                json_escape(&model)
            )
        };
        return http_json_response_ext("200 OK", "Ollama-SSPJ-Proxy-v1", &json, allowed_origin, "");
    }

    if method == "POST" && path == "/v1/audit-sanitize" {
        let mut nums = extract_float_array(body);
        if nums.len() < 4 {
            nums = vec![0.8, -0.4, 0.6, 0.2, 0.42, -0.42, 0.42, -0.42];
        }
        let r_cut = nums.len() / 2;
        let (clean, cos) = sspj_sanitize_vector(&nums, r_cut, 0.05, 20261215);
        let tail_e_before: f64 = nums[r_cut..].iter().map(|v| v * v).sum::<f64>() / ((nums.len() - r_cut).max(1) as f64);
        let tail_e_after: f64 = clean[r_cut..].iter().map(|v| v * v).sum::<f64>() / ((clean.len() - r_cut).max(1) as f64);
        state.record_audit(
            "/v1/audit-sanitize",
            "SSPJ_CLEAN",
            nums.len() * 4,
            0,
            format!("dim={} tail {:.5}->{:.5}", nums.len(), tail_e_before, tail_e_after),
            "sspj",
        );
        let vec_str = clean.iter().take(16).map(|v| format!("{v:.5}")).collect::<Vec<_>>().join(",");
        let json = format!(
            "{{\"sspj_applied\":true,\"dim\":{},\"principal_rank\":{},\"principal_cosine\":{:.6},\"covert_energy_before\":{:.6},\"covert_energy_after\":{:.6},\"sanitized_prefix\":[{vec_str}]}}",
            nums.len(),
            r_cut,
            cos,
            tail_e_before,
            tail_e_after
        );
        return http_json_response_ext("200 OK", "Sanitized-SSPJ", &json, allowed_origin, "");
    }

    if method == "POST" && path == "/v1/mera-compress" {
        let mut nums = extract_float_array(body);
        if nums.len() < 64 {
            nums = (0..64).map(|i| ((i as f64) * 0.21).cos()).collect();
        }
        let (bulk_ir, recon_err) = mera_isometric_compress_16x(&nums[..64]);
        let ir_str = bulk_ir.iter().map(|v| format!("{v:.6}")).collect::<Vec<_>>().join(",");
        let json = format!(
            "{{\"mera_holography\":true,\"boundary_dim\":64,\"bulk_ir_dim\":4,\"compression_ratio_x\":16.0,\"exact_reconstruction_error\":{:.3e},\"bulk_ir_state\":[{ir_str}]}}",
            recon_err
        );
        return http_json_response_ext("200 OK", "Holographic-MERA-16x", &json, allowed_origin, "");
    }

    if method == "POST" && path == "/v1/bridge-relay" {
        let mut nums = extract_float_array(body);
        if nums.len() < 8 {
            nums = (0..16).map(|i| ((i as f64) * 0.31).sin()).collect();
        }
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
        let nrm = relayed.iter().map(|v| v * v).sum::<f64>().sqrt().max(1e-9);
        for v in &mut relayed {
            *v /= nrm;
        }
        let rel_str = relayed.iter().take(12).map(|v| format!("{v:.5}")).collect::<Vec<_>>().join(",");
        let json = format!(
            "{{\"bridge_relay\":true,\"sspj_sanitized\":true,\"input_dim\":{},\"sspj_cosine\":{:.6},\"relayed_unit_prefix\":[{rel_str}]}}",
            nums.len(),
            cos
        );
        return http_json_response_ext("200 OK", "Bridge-Relay-v4.0", &json, allowed_origin, "");
    }

    // SSPJ-07: Never forward unmatched paths blindly to local Ollama.
    state.record_audit(path, "ROUTE_NOT_ALLOWED", 0, 0, "blocked unknown path".to_string(), "verify_err");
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
    PayloadTooLarge,
    BadRequest(&'static str),
}

fn read_full_http_request(stream: &mut TcpStream) -> ReadRequestResult {
    let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
    let mut data: Vec<u8> = Vec::with_capacity(4096);
    let mut chunk = [0u8; 8192];
    let mut body_start: Option<usize> = None;
    let mut expected_total: Option<usize> = None;

    loop {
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
                        let hdr_str = String::from_utf8_lossy(&data[..hdr_end]);
                        let headers = match parse_headers(&hdr_str) {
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
            Err(_) => break,
        }
    }
    if data.is_empty() {
        return ReadRequestResult::Empty;
    }
    ReadRequestResult::Ok(String::from_utf8_lossy(&data).to_string())
}

pub fn serve_firewall_proxy(bind_addr: &str) -> Result<(), String> {
    let host = bind_addr.rsplit_once(':').map(|(host, _)| host).unwrap_or(bind_addr);
    let host = host.trim_matches(['[', ']']);
    if !matches!(host, "127.0.0.1" | "localhost" | "::1") {
        return Err("refusing non-loopback proxy bind with public reference keys; bind to loopback or configure a deployment key".to_string());
    }
    let config = ProxyConfig::from_env();
    let state = ProxyState::load_or_new(config.counter_state_path.clone())?;
    let listener = TcpListener::bind(bind_addr).map_err(|e| e.to_string())?;
    eprintln!("[neuralese-sdk v4.2.0] SSPJ Firewall Proxy v1 (hardened) listening on http://{bind_addr}");
    if config.proxy_token.is_none() && !config.dev_mode {
        eprintln!("[neuralese-sdk] warning: NEURALESE_PROXY_TOKEN unset; protected routes will return 503 (set NEURALESE_DEV_MODE=1 for local dev)");
    }
    if config.psk_hex.is_none() && !config.allow_unauthenticated_ephemeral {
        eprintln!("[neuralese-sdk] warning: NEURALESE_PSK_HEX unset; /v2/ntp04-handshake will refuse auth_mode=0x00 with 503");
    }
    for stream_res in listener.incoming() {
        let mut stream = match stream_res {
            Ok(s) => s,
            Err(_) => continue,
        };
        let resp = match read_full_http_request(&mut stream) {
            ReadRequestResult::Empty => continue,
            ReadRequestResult::PayloadTooLarge => http_json_response_ext(
                "413 Payload Too Large",
                "Payload-Too-Large",
                "{\"error\":\"payload too large (max 1 MiB)\"}",
                None,
                "",
            ),
            ReadRequestResult::BadRequest(msg) => http_json_response_ext(
                "400 Bad Request",
                "Bad-Request",
                &format!("{{\"error\":\"{}\"}}", json_escape(msg)),
                None,
                "",
            ),
            ReadRequestResult::Ok(req) => handle_http_request_with_state(&req, &config, &state),
        };
        let _ = stream.write_all(resp.as_bytes());
        let _ = stream.flush();
    }
    Ok(())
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
        extract_string_field(body, key).unwrap_or_else(|| panic!("missing {key} in {body}"))
    }

    fn extract_json_u64(resp: &str, key: &str) -> u64 {
        let (_, body) = resp.split_once("\r\n\r\n").unwrap();
        extract_u64_field(body, key).unwrap_or_else(|| panic!("missing {key} in {body}"))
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

    #[test]
    fn test_sspj03_bearer_auth_fail_closed_and_health_minimal() {
        let unset_cfg = ProxyConfig::default();
        let st = ProxyState::default();

        let health = handle_http_request_with_state("GET /health HTTP/1.1\r\n\r\n", &unset_cfg, &st);
        assert!(health.starts_with("HTTP/1.1 200 OK"));
        assert!(health.contains("\"status\":\"ok\""));
        assert!(health.contains("\"protocol\":\"NTP/2\""));
        assert!(!health.contains("post_lindblad_chsh"));
        assert!(!health.contains("heyting_triples_verified"));

        for req in [
            "GET /v1/audit-log HTTP/1.1\r\n\r\n",
            "POST /v2/ntp04-handshake HTTP/1.1\r\n\r\n{}",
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
            "GET /v1/audit-log HTTP/1.1\r\nAuthorization: Basic c3VwZXI=\r\n\r\n",
            "GET /v1/audit-log HTTP/1.1\r\nAuthorization: Bearer wrong-token\r\n\r\n",
            "GET /v1/audit-log HTTP/1.1\r\nAuthorization: Bearer  super-secret-token\r\n\r\n",
            "GET /v1/audit-log HTTP/1.1\r\nAuthorization: Bearer super-secret-token\r\nAuthorization: Bearer super-secret-token\r\n\r\n",
            "POST /v2/ntp04-handshake HTTP/1.1\r\n\r\n{}",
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

        // Session A handshake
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
        let (mut cli_a, _) = Ntp04Session::from_handshake(Role::Client, &a_priv, &s_pub_a, &a_nonce, &s_nonce_a, DEFAULT_BASIS_DESCRIPTOR, psk).unwrap();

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

        // Session B handshake succeeds without affecting A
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
        let (mut cli_b, _) = Ntp04Session::from_handshake(Role::Client, &b_priv, &s_pub_b, &b_nonce, &s_nonce_b, DEFAULT_BASIS_DESCRIPTOR, psk).unwrap();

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
    fn test_proxy_refuses_non_loopback_bind_with_reference_keys() {
        let err = serve_firewall_proxy("0.0.0.0:0").unwrap_err();
        assert!(err.contains("non-loopback"));
    }
}
