//! Zero-Dependency Native Rust Local HTTP/1.1 SSPJ Firewall Proxy v1 & `NTP/2` LAN Gateway (`127.0.0.1:17890`).
//!
//! Endpoints:
//!   - `GET /health` -> Returns 10-Layer Decalogy + `NTP/2` wire protocol readiness
//!   - `GET /v1/audit-log` -> Live "Little Snitch for latent traffic" ring-buffer telemetry & counters
//!   - `POST /api/embed` & `POST /api/embeddings` -> Ollama-compatible drop-in SSPJ Firewall Proxy
//!   - `POST /v1/audit-sanitize` -> Sanitizes float arrays via SSPJ + RMT/Lindblad
//!   - `POST /v1/mera-compress` -> Exact 16x Isometric Givens+Haar AdS3/CFT2 MERA bulk compression
//!   - `POST /v1/bridge-relay` -> Zero-dep Rust Gated-SiLU cross-family relay + SSPJ
//!   - `POST /v2/ntp2-pack` -> Packs a 64-D thought into a 52-byte authenticated `NTP/2` wire frame (hex)
//!   - `POST /v2/ntp2-verify-unpack` -> Verifies `NTP/2` constant-time MAC, witness & finiteness
//!   - `POST /v2/ntp2-relay` -> No-Cloud LAN Relay: packs/verifies 52-byte `NTP/2` frame with wire-vs-text telemetry

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::{Mutex, OnceLock};
use std::time::{SystemTime, UNIX_EPOCH};

use crate::decalogy_ext::{mera_isometric_compress_16x, run_decalogy_layers_8_9_10};
use crate::heptalogy_pipeline::{build_adversarial_test_batch, run_heptalogy_pipeline, sspj_sanitize_vector};
use crate::ntp2_protocol::{hex_decode, hex_encode, ntp2_pack_holographic_frame, ntp2_verify_and_unpack};
use crate::ntp_v02::{
    ntp02_pack_frame, ntp02_verify_and_unpack, Ntp02ReplayWindow, DEFAULT_BASIS_DESCRIPTOR, DEFAULT_NTP02_KEY32,
    DEFAULT_NTP02_KEY_ID,
};
use crate::ntp_v03::{ntp03_pack_frame, ntp03_verify_and_unpack, DEFAULT_NTP03_IKM32, DEFAULT_NTP03_KEY_ID};
use crate::ntp_v04::{load_psk_from_env, Ntp04Session};

const DEFAULT_NTP2_KEY: u64 = 0x2026_1216_CAFE_BEEF;

fn ntp04_session_store() -> &'static Mutex<Option<Ntp04Session>> {
    static SESS4: OnceLock<Mutex<Option<Ntp04Session>>> = OnceLock::new();
    SESS4.get_or_init(|| Mutex::new(None))
}

fn replay_store_v03() -> &'static Mutex<(u64, Ntp02ReplayWindow)> {
    static REPLAY3: OnceLock<Mutex<(u64, Ntp02ReplayWindow)>> = OnceLock::new();
    REPLAY3.get_or_init(|| Mutex::new((0, Ntp02ReplayWindow::new())))
}

fn replay_store() -> &'static Mutex<(u64, Ntp02ReplayWindow)> {
    static REPLAY: OnceLock<Mutex<(u64, Ntp02ReplayWindow)>> = OnceLock::new();
    REPLAY.get_or_init(|| Mutex::new((0, Ntp02ReplayWindow::new())))
}

fn extract_u64_field(body: &str, key: &str) -> Option<u64> {
    let needle = format!("\"{key}\"");
    let idx = body.find(&needle)?;
    let rest = &body[idx + needle.len()..];
    let colon = rest.find(':')?;
    let digits: String = rest[colon + 1..]
        .chars()
        .skip_while(|c| c.is_whitespace())
        .take_while(|c| c.is_ascii_digit())
        .collect();
    digits.parse::<u64>().ok()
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

fn audit_store() -> &'static Mutex<FirewallAuditState> {
    static STORE: OnceLock<Mutex<FirewallAuditState>> = OnceLock::new();
    STORE.get_or_init(|| Mutex::new(FirewallAuditState::default()))
}

fn now_unix_ms() -> u128 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis())
        .unwrap_or(0)
}

fn record_audit(endpoint: &str, verdict: &str, wire_bytes: usize, saved_bytes: u64, detail: String, kind: &str) {
    if let Ok(mut st) = audit_store().lock() {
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

fn http_json_response(status: &str, header_tag: &str, json: &str) -> String {
    format!(
        "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nAccess-Control-Allow-Origin: *\r\nAccess-Control-Allow-Methods: GET, POST, OPTIONS\r\nAccess-Control-Allow-Headers: Content-Type, Authorization\r\nX-Neuralese-Firewall: {header_tag}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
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
    let after_colon = &rest[colon + 1..];
    let q1 = after_colon.find('"')?;
    let after_q1 = &after_colon[q1 + 1..];
    let q2 = after_q1.find('"')?;
    Some(after_q1[..q2].to_string())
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

pub fn handle_http_request(raw_req: &str) -> String {
    let first_line = raw_req.lines().next().unwrap_or("");
    let mut parts = first_line.split_whitespace();
    let method = parts.next().unwrap_or("GET");
    let path = parts.next().unwrap_or("/");
    let body = raw_req.split("\r\n\r\n").nth(1).unwrap_or("");

    if method == "OPTIONS" {
        return http_json_response("200 OK", "CORS-Preflight", "{\"ok\":true}");
    }

    if method == "GET" && (path == "/health" || path == "/") {
        let rep7 = run_heptalogy_pipeline(&build_adversarial_test_batch(), 64, 0.05);
        let rep10 = run_decalogy_layers_8_9_10();
        let ok = rep7.all_seven_layers_certified && rep10.layers_8_9_10_certified;
        let json = format!(
            "{{\"status\":\"ok\",\"firewall\":\"neuralese-sdk-v4.2.0\",\"protocol\":\"NTP/2\",\"ntp_spec\":\"v0.1,v0.2,v0.3,v0.4\",\"layers\":10,\"all_certified\":{},\"post_lindblad_chsh\":{:.4},\"mera_compression_x\":{:.1},\"heyting_triples_verified\":{}}}",
            ok, rep7.post_lindblad_chsh_bell, rep10.mera_compression_ratio_x, rep10.heyting_triples_verified
        );
        return http_json_response("200 OK", "Active-NTP2-v4.2.0", &json);
    }

    if method == "GET" && path == "/v1/audit-log" {
        let json = if let Ok(st) = audit_store().lock() {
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
        return http_json_response("200 OK", "Audit-Log-v1", &json);
    }

    if method == "POST" && path == "/v2/ntp02-pack" {
        let seq = extract_u64_field(body, "seq_nonce").unwrap_or_else(|| {
            if let Ok(mut st) = replay_store().lock() {
                st.0 += 1;
                st.0
            } else {
                1
            }
        });
        let kid = extract_u64_field(body, "kid").map(|v| v as u16).unwrap_or(DEFAULT_NTP02_KEY_ID);
        let mut nums = extract_float_array(body);
        if nums.len() < 64 {
            nums = (0..64).map(|i| ((i as f64) * 0.23).cos()).collect();
        }
        match ntp02_pack_frame(&nums[..64], &DEFAULT_NTP02_KEY32, kid, seq, DEFAULT_BASIS_DESCRIPTOR) {
            Ok(frame) => {
                let hex = hex_encode(&frame);
                record_audit(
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
                return http_json_response("200 OK", "NTPv0.2-Signed-HMAC128", &json);
            }
            Err(e) => {
                let json = format!("{{\"error\":\"{}\"}}", json_escape(&e));
                return http_json_response("400 Bad Request", "NTPv0.2-Pack-Rejected", &json);
            }
        }
    }

    if method == "POST" && path == "/v2/ntp02-verify-unpack" {
        let Some(hex) = extract_string_field(body, "frame_hex") else {
            return http_json_response("400 Bad Request", "NTPv0.2-Missing-Frame", "{\"ntp02_verified\":false,\"error\":\"missing frame_hex\"}");
        };
        let decoded = hex_decode(&hex);
        let res = match decoded {
            Ok(bytes) => {
                if let Ok(mut st) = replay_store().lock() {
                    ntp02_verify_and_unpack(
                        &bytes,
                        DEFAULT_NTP02_KEY_ID,
                        &DEFAULT_NTP02_KEY32,
                        DEFAULT_BASIS_DESCRIPTOR,
                        Some(&mut st.1),
                    )
                } else {
                    Err("replay lock poisoned".to_string())
                }
            }
            Err(e) => Err(e),
        };
        match res {
            Ok(unp) => {
                record_audit(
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
                return http_json_response("200 OK", "NTPv0.2-Verified", &json);
            }
            Err(err_msg) => {
                record_audit("/v2/ntp02-verify-unpack", "REJECTED", hex.len() / 2, 0, err_msg.clone(), "verify_err");
                let json = format!("{{\"ntp02_verified\":false,\"error\":\"{}\"}}", json_escape(&err_msg));
                return http_json_response("400 Bad Request", "NTPv0.2-Rejected", &json);
            }
        }
    }

    if method == "POST" && path == "/v2/ntp03-pack" {
        let seq = extract_u64_field(body, "seq_nonce").unwrap_or_else(|| {
            if let Ok(mut st) = replay_store_v03().lock() {
                st.0 += 1;
                st.0
            } else {
                1
            }
        });
        let kid = extract_u64_field(body, "kid").map(|v| v as u16).unwrap_or(DEFAULT_NTP03_KEY_ID);
        let mut nums = extract_float_array(body);
        if nums.len() < 64 {
            nums = (0..64).map(|i| ((i as f64) * 0.23).cos()).collect();
        }
        match ntp03_pack_frame(&nums[..64], &DEFAULT_NTP03_IKM32, kid, seq, DEFAULT_BASIS_DESCRIPTOR) {
            Ok(frame) => {
                record_audit(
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
                return http_json_response("200 OK", "NTPv0.3-Sealed-AEAD", &json);
            }
            Err(e) => {
                let json = format!("{{\"error\":\"{}\"}}", json_escape(&e));
                return http_json_response("400 Bad Request", "NTPv0.3-Pack-Rejected", &json);
            }
        }
    }

    if method == "POST" && path == "/v2/ntp03-verify-unpack" {
        let Some(hex) = extract_string_field(body, "frame_hex") else {
            return http_json_response("400 Bad Request", "NTPv0.3-Missing-Frame", "{\"ntp03_verified\":false,\"error\":\"missing frame_hex\"}");
        };
        let res = match hex_decode(&hex) {
            Ok(bytes) => {
                if let Ok(mut st) = replay_store_v03().lock() {
                    ntp03_verify_and_unpack(
                        &bytes,
                        DEFAULT_NTP03_KEY_ID,
                        &DEFAULT_NTP03_IKM32,
                        DEFAULT_BASIS_DESCRIPTOR,
                        Some(&mut st.1),
                    )
                } else {
                    Err("replay lock poisoned".to_string())
                }
            }
            Err(e) => Err(e),
        };
        match res {
            Ok(unp) => {
                record_audit(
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
                return http_json_response("200 OK", "NTPv0.3-Decrypted", &json);
            }
            Err(err_msg) => {
                record_audit("/v2/ntp03-verify-unpack", "REJECTED", hex.len() / 2, 0, err_msg.clone(), "verify_err");
                let json = format!("{{\"ntp03_verified\":false,\"error\":\"{}\"}}", json_escape(&err_msg));
                return http_json_response("400 Bad Request", "NTPv0.3-Rejected", &json);
            }
        }
    }

    if method == "POST" && path == "/v2/ntp04-handshake" {
        let (Some(cp_hex), Some(cn_hex)) = (extract_string_field(body, "c_pub_hex"), extract_string_field(body, "c_nonce_hex")) else {
            return http_json_response(
                "400 Bad Request",
                "NTPv0.4-Bad-Hello",
                "{\"handshake_ok\":false,\"error\":\"missing c_pub_hex or c_nonce_hex\"}",
            );
        };
        let (Ok(cp_v), Ok(cn_v)) = (hex_decode(&cp_hex), hex_decode(&cn_hex)) else {
            return http_json_response("400 Bad Request", "NTPv0.4-Bad-Hex", "{\"handshake_ok\":false,\"error\":\"invalid hex\"}");
        };
        if cp_v.len() != 32 || cn_v.len() != 32 {
            return http_json_response("400 Bad Request", "NTPv0.4-Bad-Len", "{\"handshake_ok\":false,\"error\":\"c_pub and c_nonce must be 32 bytes\"}");
        }
        let mut c_pub = [0u8; 32]; c_pub.copy_from_slice(&cp_v);
        let mut c_nonce = [0u8; 32]; c_nonce.copy_from_slice(&cn_v);
        let psk = match load_psk_from_env() {
            Ok(p) => p,
            Err(e) => {
                return http_json_response(
                    "500 Internal Server Error",
                    "NTPv0.4-Bad-PSK",
                    &format!("{{\"handshake_ok\":false,\"error\":\"{}\"}}", json_escape(&e)),
                );
            }
        };
        match Ntp04Session::server_accept_client_hello(&c_pub, &c_nonce, DEFAULT_BASIS_DESCRIPTOR, &psk) {
            Ok((sess, tr)) => {
                let auth_label = if tr.auth_mode == 1 { "PSK-bound" } else { "unauthenticated-ephemeral" };
                if let Ok(mut slot) = ntp04_session_store().lock() {
                    *slot = Some(sess);
                }
                record_audit(
                    "/v2/ntp04-handshake",
                    "X25519_SESSION_ESTABLISHED",
                    64,
                    0,
                    format!("sid={} auth={auth_label}", tr.session_id),
                    "pack",
                );
                let json = format!(
                    "{{\"handshake_ok\":true,\"protocol\":\"NTP-frame-v0.4\",\"wire_version\":\"0x05\",\"kex\":\"X25519 (RFC 7748)\",\"session_id\":{},\"auth_mode\":\"{auth_label}\",\"basis_id\":\"0x{:016x}\",\"s_pub_hex\":\"{}\",\"s_nonce_hex\":\"{}\",\"s_confirm_hex\":\"{}\",\"transcript_hash_hex\":\"{}\"}}",
                    tr.session_id,
                    tr.basis_id,
                    hex_encode(&tr.s_pub),
                    hex_encode(&tr.s_nonce),
                    hex_encode(&tr.s_confirm),
                    hex_encode(&tr.transcript_hash)
                );
                return http_json_response("200 OK", "NTPv0.4-X25519-Ready", &json);
            }
            Err(e) => {
                record_audit("/v2/ntp04-handshake", "REJECTED", 0, 0, e.clone(), "verify_err");
                return http_json_response(
                    "400 Bad Request",
                    "NTPv0.4-Handshake-Rejected",
                    &format!("{{\"handshake_ok\":false,\"error\":\"{}\"}}", json_escape(&e)),
                );
            }
        }
    }

    if method == "POST" && path == "/v2/ntp04-pack" {
        let mut nums = extract_float_array(body);
        if nums.len() < 64 {
            nums = (0..64).map(|i| ((i as f64) * 0.23).cos()).collect();
        }
        let res = if let Ok(mut slot) = ntp04_session_store().lock() {
            match slot.as_mut() {
                Some(sess) => sess.pack_frame(&nums[..64]).map(|f| (sess.session_id, sess.epoch, sess.send_seq, f)),
                None => Err("no active NTP v0.4 session; call /v2/ntp04-handshake first".to_string()),
            }
        } else {
            Err("session lock poisoned".to_string())
        };
        match res {
            Ok((sid, epoch, seq, frame)) => {
                record_audit("/v2/ntp04-pack", "SEALED_76B_NTP04_S2C", frame.len(), 256_u64.saturating_sub(frame.len() as u64), format!("sid={sid} ep={epoch} seq={seq}"), "pack");
                let json = format!(
                    "{{\"protocol\":\"NTP-frame-v0.4\",\"wire_version\":\"0x05\",\"session_id\":{},\"epoch\":{},\"seq\":{},\"ntp04_wire_bytes\":{},\"frame_hex\":\"{}\"}}",
                    sid, epoch, seq, frame.len(), hex_encode(&frame)
                );
                return http_json_response("200 OK", "NTPv0.4-Sealed-S2C", &json);
            }
            Err(e) => {
                return http_json_response("400 Bad Request", "NTPv0.4-Pack-Rejected", &format!("{{\"error\":\"{}\"}}", json_escape(&e)));
            }
        }
    }

    if method == "POST" && path == "/v2/ntp04-verify-unpack" {
        let Some(hex) = extract_string_field(body, "frame_hex") else {
            return http_json_response("400 Bad Request", "NTPv0.4-Missing-Frame", "{\"ntp04_verified\":false,\"error\":\"missing frame_hex\"}");
        };
        let res = match hex_decode(&hex) {
            Ok(bytes) => {
                if let Ok(mut slot) = ntp04_session_store().lock() {
                    match slot.as_mut() {
                        Some(sess) => sess.verify_and_unpack(&bytes),
                        None => Err("no active NTP v0.4 session; call /v2/ntp04-handshake first".to_string()),
                    }
                } else {
                    Err("session lock poisoned".to_string())
                }
            }
            Err(e) => Err(e),
        };
        match res {
            Ok(unp) => {
                record_audit("/v2/ntp04-verify-unpack", "DECRYPTED_NTP04_C2S", 76, 0, format!("sid={} ep={} seq={}", unp.session_id, unp.epoch, unp.seq), "verify_ok");
                let ir = unp.bulk_ir_state.iter().map(|v| format!("{v:.6}")).collect::<Vec<_>>().join(",");
                let json = format!(
                    "{{\"ntp04_verified\":true,\"session_id\":{},\"epoch\":{},\"seq\":{},\"basis_id\":\"0x{:016x}\",\"bulk_ir_state\":[{ir}]}}",
                    unp.session_id, unp.epoch, unp.seq, unp.basis_id
                );
                return http_json_response("200 OK", "NTPv0.4-Decrypted-C2S", &json);
            }
            Err(err_msg) => {
                record_audit("/v2/ntp04-verify-unpack", "REJECTED", hex.len() / 2, 0, err_msg.clone(), "verify_err");
                return http_json_response("400 Bad Request", "NTPv0.4-Rejected", &format!("{{\"ntp04_verified\":false,\"error\":\"{}\"}}", json_escape(&err_msg)));
            }
        }
    }

    if method == "POST" && path == "/v2/ntp04-rotate" {
        let res = if let Ok(mut slot) = ntp04_session_store().lock() {
            match slot.as_mut() {
                Some(sess) => sess.rotate().map(|ep| (sess.session_id, ep)),
                None => Err("no active NTP v0.4 session".to_string()),
            }
        } else {
            Err("session lock poisoned".to_string())
        };
        match res {
            Ok((sid, ep)) => {
                record_audit("/v2/ntp04-rotate", "EPOCH_ROTATED", 0, 0, format!("sid={sid} new_epoch={ep}"), "pack");
                return http_json_response("200 OK", "NTPv0.4-Rotated", &format!("{{\"rotated\":true,\"session_id\":{},\"epoch\":{}}}", sid, ep));
            }
            Err(e) => {
                return http_json_response("400 Bad Request", "NTPv0.4-Rotate-Rejected", &format!("{{\"rotated\":false,\"error\":\"{}\"}}", json_escape(&e)));
            }
        }
    }

    if method == "POST" && path == "/v2/ntp2-pack" {
        let mut nums = extract_float_array(body);
        if nums.len() < 64 {
            nums = (0..64).map(|i| ((i as f64) * 0.23).cos()).collect();
        }
        let frame = ntp2_pack_holographic_frame(&nums[..64], DEFAULT_NTP2_KEY);
        let hex = hex_encode(&frame);
        record_audit(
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
        return http_json_response("200 OK", "NTP/2-Signed", &json);
    }

    if method == "POST" && path == "/v2/ntp2-verify-unpack" {
        let Some(hex) = extract_string_field(body, "frame_hex") else {
            return http_json_response(
                "400 Bad Request",
                "NTP/2-Missing-Frame",
                "{\"ntp2_verified\":false,\"error\":\"missing frame_hex\"}",
            );
        };
        match hex_decode(&hex).and_then(|b| ntp2_verify_and_unpack(&b, DEFAULT_NTP2_KEY)) {
            Ok(unp) => {
                record_audit(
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
                return http_json_response("200 OK", "NTP/2-Verified", &json);
            }
            Err(err_msg) => {
                record_audit(
                    "/v2/ntp2-verify-unpack",
                    "REJECTED",
                    hex.len() / 2,
                    0,
                    err_msg.clone(),
                    "verify_err",
                );
                let json = format!("{{\"ntp2_verified\":false,\"error\":\"{}\"}}", json_escape(&err_msg));
                return http_json_response("400 Bad Request", "NTP/2-Rejected", &json);
            }
        }
    }

    if method == "POST" && path == "/v2/ntp2-relay" {
        let prompt_text = extract_string_field(body, "text").unwrap_or_else(|| {
            "Reasoning step: map relational concept vector across local LAN without cloud".to_string()
        });
        let text_utf8_bytes = prompt_text.len();
        let frame = if let Some(hex) = extract_string_field(body, "frame_hex") {
            match hex_decode(&hex) {
                Ok(b) => b,
                Err(e) => {
                    record_audit("/v2/ntp2-relay", "REJECTED_HEX", 0, 0, e.clone(), "verify_err");
                    return http_json_response(
                        "400 Bad Request",
                        "NTP/2-Relay-Rejected",
                        &format!("{{\"relay_ok\":false,\"error\":\"{}\"}}", json_escape(&e)),
                    );
                }
            }
        } else {
            let mut nums = extract_float_array(body);
            if nums.len() < 64 {
                nums = deterministic_prompt_embedding_64(&prompt_text);
            }
            ntp2_pack_holographic_frame(&nums[..64], DEFAULT_NTP2_KEY)
        };
        match ntp2_verify_and_unpack(&frame, DEFAULT_NTP2_KEY) {
            Ok(unp) => {
                record_audit(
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
                return http_json_response("200 OK", "NTP/2-LAN-Relay", &json);
            }
            Err(err_msg) => {
                record_audit("/v2/ntp2-relay", "REJECTED", frame.len(), 0, err_msg.clone(), "verify_err");
                let json = format!("{{\"relay_ok\":false,\"error\":\"{}\"}}", json_escape(&err_msg));
                return http_json_response("400 Bad Request", "NTP/2-Relay-Rejected", &json);
            }
        }
    }

    if method == "POST" && (path == "/api/embed" || path == "/api/embeddings") {
        let model = extract_string_field(body, "model").unwrap_or_else(|| "smollm2:135m".to_string());
        let prompt = extract_string_field(body, "prompt")
            .or_else(|| extract_string_field(body, "input"))
            .unwrap_or_else(|| "neuralese latent firewall proxy".to_string());

        // Attempt upstream local Ollama (`127.0.0.1:11434`), then sanitize its returned embedding vector!
        let mut upstream_source = "local-deterministic-manifold";
        let mut raw_vec: Vec<f64> = Vec::new();
        if let Ok(mut upstream) = TcpStream::connect("127.0.0.1:11434") {
            let _ = upstream.write_all(raw_req.as_bytes());
            let _ = upstream.flush();
            let mut resp_buf = Vec::new();
            if upstream.read_to_end(&mut resp_buf).is_ok() && !resp_buf.is_empty() {
                let text_resp = String::from_utf8_lossy(&resp_buf);
                if let Some(json_body) = text_resp.split("\r\n\r\n").nth(1) {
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
        let frame = ntp2_pack_holographic_frame(&clean, DEFAULT_NTP2_KEY);
        let frame_hex = hex_encode(&frame);

        record_audit(
            path,
            "OLLAMA_SSPJ_SANITIZED",
            frame.len(),
            ((raw_vec.len() * 4) as u64).saturating_sub(frame.len() as u64),
            format!("model={} src={} dim={} cos={:.4}", model, upstream_source, clean.len(), cos),
            "ollama",
        );

        let emb_str = clean.iter().map(|v| format!("{v:.6}")).collect::<Vec<_>>().join(",");
        let json = if path == "/api/embeddings" {
            format!(
                "{{\"model\":\"{}\",\"embedding\":[{emb_str}],\"sspj_firewall\":{{\"sanitized\":true,\"upstream\":\"{upstream_source}\",\"principal_rank\":{r_cut},\"principal_cosine\":{cos:.6},\"covert_energy_before\":{e_before:.6},\"covert_energy_after\":{e_after:.6},\"ntp2_frame_hex\":\"{frame_hex}\"}}}}",
                json_escape(&model)
            )
        } else {
            format!(
                "{{\"model\":\"{}\",\"embeddings\":[[{emb_str}]],\"sspj_firewall\":{{\"sanitized\":true,\"upstream\":\"{upstream_source}\",\"principal_rank\":{r_cut},\"principal_cosine\":{cos:.6},\"covert_energy_before\":{e_before:.6},\"covert_energy_after\":{e_after:.6},\"ntp2_frame_hex\":\"{frame_hex}\"}}}}",
                json_escape(&model)
            )
        };
        return http_json_response("200 OK", "Ollama-SSPJ-Proxy-v1", &json);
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
        record_audit(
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
        return http_json_response("200 OK", "Sanitized-SSPJ", &json);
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
        return http_json_response("200 OK", "Holographic-MERA-16x", &json);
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
        return http_json_response("200 OK", "Bridge-Relay-v4.0", &json);
    }

    if let Ok(mut upstream) = TcpStream::connect("127.0.0.1:11434") {
        let _ = upstream.write_all(raw_req.as_bytes());
        let _ = upstream.flush();
        let mut resp_buf = Vec::new();
        if upstream.read_to_end(&mut resp_buf).is_ok() && !resp_buf.is_empty() {
            return String::from_utf8_lossy(&resp_buf).to_string();
        }
    }

    let rep = run_heptalogy_pipeline(&build_adversarial_test_batch(), 64, 0.05);
    let fallback = format!(
        "{{\"firewall_intercepted\":true,\"path\":\"{}\",\"upstream_ollama\":\"offline\",\"sspj_energy_after\":{:.6},\"certified\":{}}}",
        json_escape(path),
        rep.covert_null_energy_after,
        rep.all_seven_layers_certified
    );
    http_json_response("200 OK", "Intercepted-Safe", &fallback)
}

fn read_full_http_request(stream: &mut TcpStream) -> String {
    let _ = stream.set_read_timeout(Some(std::time::Duration::from_secs(5)));
    let mut data: Vec<u8> = Vec::with_capacity(4096);
    let mut chunk = [0u8; 8192];
    let mut expected_total: Option<usize> = None;

    loop {
        match stream.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => {
                data.extend_from_slice(&chunk[..n]);
                if expected_total.is_none() {
                    if let Some(hdr_end) = data.windows(4).position(|w| w == b"\r\n\r\n") {
                        let body_start = hdr_end + 4;
                        let hdr_str = String::from_utf8_lossy(&data[..hdr_end]);
                        let mut content_len = 0usize;
                        for line in hdr_str.lines() {
                            if let Some((k, v)) = line.split_once(':') {
                                if k.trim().eq_ignore_ascii_case("content-length") {
                                    content_len = v.trim().parse::<usize>().unwrap_or(0);
                                }
                            }
                        }
                        expected_total = Some(body_start + content_len);
                    }
                }
                if let Some(total) = expected_total {
                    if data.len() >= total {
                        break;
                    }
                }
                if data.len() >= 1_048_576 {
                    break;
                }
            }
            Err(_) => break,
        }
    }
    String::from_utf8_lossy(&data).to_string()
}

pub fn serve_firewall_proxy(bind_addr: &str) -> Result<(), String> {
    let host = bind_addr.rsplit_once(':').map(|(host, _)| host).unwrap_or(bind_addr);
    let host = host.trim_matches(['[', ']']);
    if !matches!(host, "127.0.0.1" | "localhost" | "::1") {
        return Err("refusing non-loopback proxy bind with public reference keys; bind to loopback or configure a deployment key".to_string());
    }
    let listener = TcpListener::bind(bind_addr).map_err(|e| e.to_string())?;
    eprintln!("[neuralese-sdk v4.2.0] SSPJ Firewall Proxy v1 (NTP v0.1/v0.2/v0.3/v0.4 X25519) listening on http://{bind_addr}");
    for stream_res in listener.incoming() {
        let mut stream = match stream_res {
            Ok(s) => s,
            Err(_) => continue,
        };
        let req = read_full_http_request(&mut stream);
        if !req.is_empty() {
            let resp = handle_http_request(&req);
            let _ = stream.write_all(resp.as_bytes());
            let _ = stream.flush();
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_http_proxy_v4_ntp2_ollama_and_audit_log() {
        let h = handle_http_request("GET /health HTTP/1.1\r\n\r\n");
        assert!(h.contains("\"protocol\":\"NTP/2\""));
        let p = handle_http_request("POST /v2/ntp2-pack HTTP/1.1\r\n\r\n{}");
        assert!(p.contains("\"ntp2_wire_bytes\":52"));
        let frame_start = p.find("\"frame_hex\":\"").unwrap() + 13;
        let frame_hex = &p[frame_start..frame_start + 104];
        let u = handle_http_request(&format!("POST /v2/ntp2-verify-unpack HTTP/1.1\r\n\r\n{{\"frame_hex\":\"{frame_hex}\"}}"));
        assert!(u.contains("\"ntp2_verified\":true"));
        let bad = handle_http_request(
            "POST /v2/ntp2-verify-unpack HTTP/1.1\r\n\r\n{\"frame_hex\":\"4e545032021f40000400040000000000000000000000000000000000000000000000000000000000000000000000000000000000\"}",
        );
        assert!(bad.contains("400 Bad Request"));
        let missing_frame = handle_http_request("POST /v2/ntp2-verify-unpack HTTP/1.1\r\n\r\n{}");
        assert!(missing_frame.contains("400 Bad Request"));
        assert!(missing_frame.contains("missing frame_hex"));

        let emb = handle_http_request(
            "POST /api/embed HTTP/1.1\r\n\r\n{\"model\":\"smollm2:135m\",\"input\":\"local agent relay\"}",
        );
        assert!(emb.contains("\"sspj_firewall\":{\"sanitized\":true"));
        assert!(emb.contains("\"ntp2_frame_hex\":\"4e545032"));

        let rel = handle_http_request(
            "POST /v2/ntp2-relay HTTP/1.1\r\n\r\n{\"text\":\"two phones no cloud latent relay\"}",
        );
        assert!(rel.contains("\"relay_ok\":true"));

        let audit = handle_http_request("GET /v1/audit-log HTTP/1.1\r\n\r\n");
        assert!(audit.contains("\"firewall\":\"SSPJ-Proxy-v1\""));
        assert!(audit.contains("\"ollama_requests_intercepted\":"));

        let p3 = handle_http_request("POST /v2/ntp03-pack HTTP/1.1\r\n\r\n{\"seq_nonce\": 7}");
        assert!(p3.contains("\"ntp03_wire_bytes\":76"));
        let hex_start = p3.find("\"frame_hex\":\"").unwrap() + 13;
        let hex3 = &p3[hex_start..hex_start + 152];
        let req = format!("POST /v2/ntp03-verify-unpack HTTP/1.1\r\n\r\n{{\"frame_hex\":\"{hex3}\"}}");
        assert!(handle_http_request(&req).contains("\"ntp03_verified\":true"));
        assert!(handle_http_request(&req).contains("400 Bad Request"), "replayed v0.3 frame must be rejected");
    }

    #[test]
    fn test_proxy_refuses_non_loopback_bind_with_reference_keys() {
        let err = serve_firewall_proxy("0.0.0.0:0").unwrap_err();
        assert!(err.contains("non-loopback"));
    }
}
