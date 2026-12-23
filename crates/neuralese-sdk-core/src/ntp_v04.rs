//! NTP Frame v0.4 (`wire version = 0x05`, `76` bytes) — Zero-Dependency `X25519` Ephemeral
//! Session Handshake (RFC 7748) + Directional `ChaCha20-Poly1305` AEAD + Forward Key-Rotation
//! Ratchet (`epoch`) + Atomic Persistent Sequence/Replay State.
//!
//! Directly addresses `NTP-v0.3.md` §6 limits #1 (forward secrecy / key exchange), #2 (monotonic
//! persistent sender counter), #4 (persistent replay state across restarts), and #5 (`NEURALESE_PSK_HEX`).
//!
//! **Honest scope:** Author-written zero-dep implementation for protocol interoperability research.
//! Not formally audited; header metadata remains cleartext; not post-quantum (`ML-KEM`); if no PSK
//! is configured, the ephemeral `X25519` handshake is unauthenticated (`auth_mode = 0x00`).

use std::fs;
use std::path::Path;

use crate::decalogy_ext::mera_isometric_compress_16x;
use crate::heptalogy_pipeline::sspj_sanitize_vector;
use crate::ntp2_protocol::{
    hex_decode, hex_encode, FLAG_LINDBLAD, FLAG_MERA_16X, FLAG_RESERVED_MASK, FLAG_SPLIT_PRIVACY, FLAG_SSPJ,
    FLAG_TOPOS_SHEAF, NTP2_MAGIC,
};
use crate::ntp_v02::{compute_basis_id, hmac_sha256, sha256, Ntp02ReplayWindow};
use crate::ntp_v03::{chacha20_poly1305_open, chacha20_poly1305_seal, hkdf_expand_sha256, hkdf_extract_sha256};
use crate::x25519::{os_random_32, x25519_diffie_hellman, x25519_public_key, zeroize_bytes};

pub const NTP04_WIRE_VERSION: u8 = 0x05;
pub const NTP04_FRAME_LEN: usize = 76;
const SEQ48_MASK: u64 = (1u64 << 48) - 1;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Role {
    Client,
    Server,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Direction {
    C2S = 0,
    S2C = 1,
}

#[derive(Debug, Clone)]
struct DirKeys {
    aead_key: [u8; 32],
    nonce_iv: [u8; 12],
    commit_key: [u8; 32],
}

impl DirKeys {
    fn derive(epoch_secret: &[u8; 32], dir: Direction) -> Self {
        let (k_lbl, iv_lbl, c_lbl) = match dir {
            Direction::C2S => (
                b"NTPv0.4-AEAD-Key-C2S".as_slice(),
                b"NTPv0.4-AEAD-IV12-C2S".as_slice(),
                b"NTPv0.4-Commit-C2S".as_slice(),
            ),
            Direction::S2C => (
                b"NTPv0.4-AEAD-Key-S2C".as_slice(),
                b"NTPv0.4-AEAD-IV12-S2C".as_slice(),
                b"NTPv0.4-Commit-S2C".as_slice(),
            ),
        };
        let ak = hkdf_expand_sha256(epoch_secret, k_lbl, 32);
        let iv = hkdf_expand_sha256(epoch_secret, iv_lbl, 12);
        let ck = hkdf_expand_sha256(epoch_secret, c_lbl, 32);
        let mut aead_key = [0u8; 32];
        let mut nonce_iv = [0u8; 12];
        let mut commit_key = [0u8; 32];
        aead_key.copy_from_slice(&ak);
        nonce_iv.copy_from_slice(&iv);
        commit_key.copy_from_slice(&ck);
        Self { aead_key, nonce_iv, commit_key }
    }

    fn zeroize(&mut self) {
        zeroize_bytes(&mut self.aead_key);
        zeroize_bytes(&mut self.nonce_iv);
        zeroize_bytes(&mut self.commit_key);
    }
}

#[derive(Debug, Clone)]
pub struct HandshakeTranscript {
    pub basis_id: u64,
    pub c_pub: [u8; 32],
    pub s_pub: [u8; 32],
    pub c_nonce: [u8; 32],
    pub s_nonce: [u8; 32],
    pub auth_mode: u8, // 0x01 = PSK-bound, 0x00 = unauthenticated ephemeral
    pub transcript_hash: [u8; 32],
    pub session_id: u16,
    pub s_confirm: [u8; 32],
    pub c_confirm: [u8; 32],
}

#[derive(Debug, Clone)]
pub struct Ntp04UnpackedFrame {
    pub version: u8,
    pub flags: u8,
    pub session_id: u16,
    pub epoch: u16,
    pub seq: u64,
    pub basis_id: u64,
    pub phase_commit: u64,
    pub certified_10layer_mask: u16,
    pub chsh_x10000: u16,
    pub heyting_triples: u16,
    pub bulk_ir_state: [f32; 4],
}

/// Stateful bidirectional `NTP v0.4` session with automatic monotonic `seq_nonce`,
/// directional AEAD keys, epoch forward-ratchet, and optional disk-persisted counter/replay state.
pub struct Ntp04Session {
    pub role: Role,
    pub session_id: u16,
    pub basis_id: u64,
    pub auth_mode: u8,
    pub epoch: u16,
    pub send_seq: u64,
    pub recv_window: Ntp02ReplayWindow,
    epoch_secret: [u8; 32],
    send_keys: DirKeys,
    recv_keys: DirKeys,
}

impl Drop for Ntp04Session {
    fn drop(&mut self) {
        zeroize_bytes(&mut self.epoch_secret);
        self.send_keys.zeroize();
        self.recv_keys.zeroize();
    }
}

#[inline(never)]
fn constant_time_eq_32(a: &[u8; 32], b: &[u8; 32]) -> bool {
    let mut acc = 0u8;
    for i in 0..32 {
        acc |= std::hint::black_box(a[i] ^ b[i]);
    }
    std::hint::black_box(acc) == 0
}

pub fn compute_transcript_hash(
    basis_id: u64,
    c_pub: &[u8; 32],
    s_pub: &[u8; 32],
    c_nonce: &[u8; 32],
    s_nonce: &[u8; 32],
    auth_mode: u8,
) -> [u8; 32] {
    let mut buf = Vec::with_capacity(27 + 8 + 128 + 1);
    buf.extend_from_slice(b"NTPv0.4-X25519-Handshake-v1");
    buf.extend_from_slice(&basis_id.to_le_bytes());
    buf.extend_from_slice(c_pub);
    buf.extend_from_slice(s_pub);
    buf.extend_from_slice(c_nonce);
    buf.extend_from_slice(s_nonce);
    buf.push(auth_mode);
    sha256(&buf)
}

/// Loads optional deployment PSK from `NEURALESE_PSK_HEX` env var (empty slice if unset).
pub fn load_psk_from_env() -> Result<Vec<u8>, String> {
    match std::env::var("NEURALESE_PSK_HEX") {
        Ok(s) if !s.trim().is_empty() => hex_decode(s.trim()),
        _ => Ok(Vec::new()),
    }
}

fn derive_phase_commit(vec64: &[f64], commit_key: &[u8; 32]) -> u64 {
    let mut re = 0.0_f64;
    let mut im = 0.0_f64;
    let n = vec64.len().max(1) as f64;
    for (k, &v) in vec64.iter().enumerate() {
        let ang = (k as f64) * std::f64::consts::TAU / n;
        re += v * ang.cos();
        im += v * ang.sin();
    }
    let phase_q = ((im.atan2(re) + std::f64::consts::PI) * 1_000_000.0) as u64;
    let norm_q = (vec64.iter().map(|x| x * x).sum::<f64>().sqrt() * 1_000_000.0) as u64;
    let mut buf = [0u8; 16];
    buf[..8].copy_from_slice(&phase_q.to_le_bytes());
    buf[8..16].copy_from_slice(&norm_q.to_le_bytes());
    let mac = hmac_sha256(commit_key, &buf);
    u64::from_le_bytes([mac[0], mac[1], mac[2], mac[3], mac[4], mac[5], mac[6], mac[7]])
}

fn pack_epoch_seq(epoch: u16, seq: u64) -> Result<u64, String> {
    if seq == 0 || seq > SEQ48_MASK {
        return Err(format!("NTP v0.4 seq {seq} out of valid range [1, 2^48-1]"));
    }
    Ok(((epoch as u64) << 48) | seq)
}

fn unpack_epoch_seq(val: u64) -> (u16, u64) {
    ((val >> 48) as u16, val & SEQ48_MASK)
}

fn make_nonce(iv: &[u8; 12], epoch_seq: u64) -> [u8; 12] {
    let mut nonce = *iv;
    let b = epoch_seq.to_le_bytes();
    for i in 0..8 {
        nonce[4 + i] ^= b[i];
    }
    nonce
}

fn derive_session_material(
    dh_shared: &[u8; 32],
    psk: &[u8],
    basis_id: u64,
    c_pub: &[u8; 32],
    s_pub: &[u8; 32],
    c_nonce: &[u8; 32],
    s_nonce: &[u8; 32],
) -> (HandshakeTranscript, [u8; 32]) {
    let auth_mode = if psk.is_empty() { 0x00 } else { 0x01 };
    let th = compute_transcript_hash(basis_id, c_pub, s_pub, c_nonce, s_nonce, auth_mode);
    let mut ikm = Vec::with_capacity(32 + psk.len());
    ikm.extend_from_slice(dh_shared);
    ikm.extend_from_slice(psk);
    let master = hkdf_extract_sha256(&th, &ikm);
    zeroize_bytes(&mut ikm);

    let sid_b = hkdf_expand_sha256(&master, b"NTPv0.4-SessionID", 2);
    let session_id = u16::from_le_bytes([sid_b[0], sid_b[1]]);
    let ck_c = hkdf_expand_sha256(&master, b"NTPv0.4-Confirm-C2S", 32);
    let ck_s = hkdf_expand_sha256(&master, b"NTPv0.4-Confirm-S2C", 32);
    let c_confirm = hmac_sha256(&ck_c, &th);
    let s_confirm = hmac_sha256(&ck_s, &th);
    let ep0_v = hkdf_expand_sha256(&master, b"NTPv0.4-Epoch-0", 32);
    let mut ep0 = [0u8; 32];
    ep0.copy_from_slice(&ep0_v);

    let tr = HandshakeTranscript {
        basis_id,
        c_pub: *c_pub,
        s_pub: *s_pub,
        c_nonce: *c_nonce,
        s_nonce: *s_nonce,
        auth_mode,
        transcript_hash: th,
        session_id,
        s_confirm,
        c_confirm,
    };
    (tr, ep0)
}

impl Ntp04Session {
    /// Deterministic/explicit-key handshake constructor (used by both live proxies and conformance vectors).
    pub fn from_handshake(
        role: Role,
        my_priv: &[u8; 32],
        peer_pub: &[u8; 32],
        c_nonce: &[u8; 32],
        s_nonce: &[u8; 32],
        basis_descriptor: &[u8],
        psk: &[u8],
    ) -> Result<(Self, HandshakeTranscript), String> {
        let my_pub = x25519_public_key(my_priv);
        let (c_pub, s_pub) = match role {
            Role::Client => (my_pub, *peer_pub),
            Role::Server => (*peer_pub, my_pub),
        };
        let mut dh = x25519_diffie_hellman(my_priv, peer_pub)?;
        let basis_id = compute_basis_id(basis_descriptor);
        let (tr, ep0) = derive_session_material(&dh, psk, basis_id, &c_pub, &s_pub, c_nonce, s_nonce);
        zeroize_bytes(&mut dh);

        let (s_dir, r_dir) = match role {
            Role::Client => (Direction::C2S, Direction::S2C),
            Role::Server => (Direction::S2C, Direction::C2S),
        };
        let sess = Self {
            role,
            session_id: tr.session_id,
            basis_id,
            auth_mode: tr.auth_mode,
            epoch: 0,
            send_seq: 0,
            recv_window: Ntp02ReplayWindow::new(),
            epoch_secret: ep0,
            send_keys: DirKeys::derive(&ep0, s_dir),
            recv_keys: DirKeys::derive(&ep0, r_dir),
        };
        Ok((sess, tr))
    }

    /// Generates fresh OS-random ephemeral keypair and completes server-side handshake response.
    pub fn server_accept_client_hello(
        c_pub: &[u8; 32],
        c_nonce: &[u8; 32],
        basis_descriptor: &[u8],
        psk: &[u8],
    ) -> Result<(Self, HandshakeTranscript), String> {
        let mut s_priv = os_random_32()?;
        let s_nonce = os_random_32()?;
        let res = Self::from_handshake(Role::Server, &s_priv, c_pub, c_nonce, &s_nonce, basis_descriptor, psk);
        zeroize_bytes(&mut s_priv);
        res
    }

    /// Verifies peer's 32-byte handshake confirmation tag in constant time.
    pub fn verify_peer_confirm(expected: &[u8; 32], received: &[u8; 32]) -> Result<(), String> {
        if !constant_time_eq_32(expected, received) {
            return Err("NTP v0.4 handshake peer confirmation HMAC failed (possible PSK mismatch or MITM)".to_string());
        }
        Ok(())
    }

    /// Advances session to `epoch + 1` via one-way HKDF ratchet, zeroizing old keys & resetting counters.
    pub fn rotate(&mut self) -> Result<u16, String> {
        if self.epoch == u16::MAX {
            return Err("NTP v0.4 epoch exhausted; perform a fresh X25519 handshake".to_string());
        }
        let next_epoch = self.epoch + 1;
        let mut info = Vec::with_capacity(20 + 4);
        info.extend_from_slice(b"NTPv0.4-Epoch-Rotate");
        info.extend_from_slice(&(next_epoch as u32).to_le_bytes());
        let next_v = hkdf_expand_sha256(&self.epoch_secret, &info, 32);
        let mut next_secret = [0u8; 32];
        next_secret.copy_from_slice(&next_v);

        zeroize_bytes(&mut self.epoch_secret);
        self.send_keys.zeroize();
        self.recv_keys.zeroize();

        let (s_dir, r_dir) = match self.role {
            Role::Client => (Direction::C2S, Direction::S2C),
            Role::Server => (Direction::S2C, Direction::C2S),
        };
        self.epoch = next_epoch;
        self.epoch_secret = next_secret;
        self.send_keys = DirKeys::derive(&self.epoch_secret, s_dir);
        self.recv_keys = DirKeys::derive(&self.epoch_secret, r_dir);
        self.send_seq = 0;
        self.recv_window = Ntp02ReplayWindow::new();
        Ok(next_epoch)
    }

    /// Packs & encrypts a 64-D thought into a 76-byte `NTP Frame v0.4` (`0x05`), automatically advancing `send_seq`.
    pub fn pack_frame(&mut self, raw_thought: &[f64]) -> Result<Vec<u8>, String> {
        if self.send_seq >= SEQ48_MASK {
            return Err("NTP v0.4 send_seq exhausted for current epoch; call rotate()".to_string());
        }
        if raw_thought.iter().take(64).any(|v| !v.is_finite()) {
            return Err("NTP v0.4 input thought contains non-finite (NaN/Inf) value".to_string());
        }
        let next_seq = self.send_seq + 1;
        let epoch_seq = pack_epoch_seq(self.epoch, next_seq)?;

        let mut padded = vec![0.0_f64; 64];
        for (i, &v) in raw_thought.iter().take(64).enumerate() {
            padded[i] = v;
        }
        let (sanitized, _) = sspj_sanitize_vector(&padded, 32, 0.02, 20261216);
        let (bulk_ir, _) = mera_isometric_compress_16x(&sanitized);
        let phase_commit = derive_phase_commit(&sanitized, &self.send_keys.commit_key);

        let flags = FLAG_SSPJ | FLAG_LINDBLAD | FLAG_MERA_16X | FLAG_TOPOS_SHEAF | FLAG_SPLIT_PRIVACY;
        let witness: u64 = (0x03FF_u64) | (14142_u64 << 16) | (729_u64 << 32);

        let mut aad = Vec::with_capacity(44);
        aad.extend_from_slice(&NTP2_MAGIC);
        aad.push(NTP04_WIRE_VERSION);
        aad.push(flags);
        aad.extend_from_slice(&self.session_id.to_le_bytes());
        aad.extend_from_slice(&64_u16.to_le_bytes());
        aad.extend_from_slice(&4_u16.to_le_bytes());
        aad.extend_from_slice(&epoch_seq.to_le_bytes());
        aad.extend_from_slice(&self.basis_id.to_le_bytes());
        aad.extend_from_slice(&phase_commit.to_le_bytes());
        aad.extend_from_slice(&witness.to_le_bytes());

        let mut pt = [0u8; 16];
        for (idx, &val) in bulk_ir.iter().enumerate() {
            pt[idx * 4..(idx + 1) * 4].copy_from_slice(&(val as f32).to_le_bytes());
        }
        let nonce = make_nonce(&self.send_keys.nonce_iv, epoch_seq);
        let (ct, tag) = chacha20_poly1305_seal(&self.send_keys.aead_key, &nonce, &aad, &pt);

        // Commit sender sequence only after encryption succeeds
        self.send_seq = next_seq;
        let mut frame = Vec::with_capacity(NTP04_FRAME_LEN);
        frame.extend_from_slice(&aad);
        frame.extend_from_slice(&ct);
        frame.extend_from_slice(&tag);
        Ok(frame)
    }

    /// Verifies & decrypts a 76-byte `NTP Frame v0.4` (`0x05`) strictly checking session, epoch,
    /// Poly1305 tag (constant-time, BEFORE decryption or replay commit), replay window, witness, and finiteness.
    pub fn verify_and_unpack(&mut self, frame: &[u8]) -> Result<Ntp04UnpackedFrame, String> {
        if frame.len() != NTP04_FRAME_LEN {
            return Err(format!("NTP v0.4 frame length {} != 76 bytes", frame.len()));
        }
        if frame[0..4] != NTP2_MAGIC {
            return Err("Invalid NTP magic bytes".to_string());
        }
        let version = frame[4];
        if version != NTP04_WIRE_VERSION {
            return Err(format!("Unsupported NTP v0.4 wire version 0x{version:02x}"));
        }
        let flags = frame[5];
        if (flags & FLAG_RESERVED_MASK) != 0 {
            return Err(format!("NTP v0.4 reserved flag bits non-zero: 0x{flags:02x}"));
        }
        if (flags & FLAG_MERA_16X) == 0 {
            return Err("NTP v0.4 missing required FLAG_MERA_16X (0x04)".to_string());
        }
        let session_id = u16::from_le_bytes([frame[6], frame[7]]);
        if session_id != self.session_id {
            return Err(format!("NTP v0.4 session_id mismatch: got {session_id}, expected {}", self.session_id));
        }
        let boundary_dim = u16::from_le_bytes([frame[8], frame[9]]);
        let bulk_ir_dim = u16::from_le_bytes([frame[10], frame[11]]);
        if (boundary_dim, bulk_ir_dim) != (64, 4) {
            return Err(format!("NTP v0.4 dimension mismatch ({boundary_dim}, {bulk_ir_dim})"));
        }
        let epoch_seq = u64::from_le_bytes([
            frame[12], frame[13], frame[14], frame[15], frame[16], frame[17], frame[18], frame[19],
        ]);
        let (epoch, seq) = unpack_epoch_seq(epoch_seq);
        if epoch != self.epoch {
            return Err(format!("NTP v0.4 epoch mismatch: got {epoch}, active {}", self.epoch));
        }
        if seq == 0 {
            return Err("NTP v0.4 seq=0 is invalid".to_string());
        }
        let basis_id = u64::from_le_bytes([
            frame[20], frame[21], frame[22], frame[23], frame[24], frame[25], frame[26], frame[27],
        ]);
        if basis_id != self.basis_id {
            return Err("NTP v0.4 basis_id mismatch".to_string());
        }

        let nonce = make_nonce(&self.recv_keys.nonce_iv, epoch_seq);
        let mut tag = [0u8; 16];
        tag.copy_from_slice(&frame[60..76]);
        let pt = chacha20_poly1305_open(&self.recv_keys.aead_key, &nonce, &frame[0..44], &frame[44..60], &tag)?;

        self.recv_window.check_fresh(seq)?;

        let phase_commit = u64::from_le_bytes([
            frame[28], frame[29], frame[30], frame[31], frame[32], frame[33], frame[34], frame[35],
        ]);
        let witness = u64::from_le_bytes([
            frame[36], frame[37], frame[38], frame[39], frame[40], frame[41], frame[42], frame[43],
        ]);
        if (witness & 0xFFFF_0000_0000_FC00) != 0 {
            return Err("NTP v0.4 reserved witness bits non-zero".to_string());
        }
        let mask10 = (witness & 0x03FF) as u16;
        let chsh_x10000 = ((witness >> 16) & 0xFFFF) as u16;
        let heyting = ((witness >> 32) & 0xFFFF) as u16;
        if mask10 != 0x03FF || chsh_x10000 > 20000 || heyting != 729 {
            return Err("NTP v0.4 attestation policy violation".to_string());
        }

        let mut bulk_ir_state = [0.0f32; 4];
        for idx in 0..4 {
            let off = idx * 4;
            let val = f32::from_le_bytes([pt[off], pt[off + 1], pt[off + 2], pt[off + 3]]);
            if !val.is_finite() {
                return Err(format!("NTP v0.4 decrypted non-finite payload float at index {idx}"));
            }
            bulk_ir_state[idx] = val;
        }
        self.recv_window.accept(seq);

        Ok(Ntp04UnpackedFrame {
            version,
            flags,
            session_id,
            epoch,
            seq,
            basis_id,
            phase_commit,
            certified_10layer_mask: mask10,
            chsh_x10000,
            heyting_triples: heyting,
            bulk_ir_state,
        })
    }

    /// Atomically persists `(session_id, epoch, send_seq, recv_highest, recv_bitmap)` via temp file + rename.
    pub fn save_counter_state(&self, path: &Path) -> Result<(), String> {
        let content = format!(
            "{{\"session_id\":{},\"epoch\":{},\"send_seq\":{},\"recv_highest\":{},\"recv_bitmap\":{},\"recv_init\":{}}}\n",
            self.session_id,
            self.epoch,
            self.send_seq,
            self.recv_window.highest_seq,
            self.recv_window.bitmap,
            self.recv_window.initialized
        );
        let tmp = path.with_extension("tmp");
        fs::write(&tmp, content.as_bytes()).map_err(|e| e.to_string())?;
        fs::rename(&tmp, path).map_err(|e| e.to_string())
    }

    /// Restores monotonic counters/replay window for the matching `session_id` and `epoch`.
    pub fn load_counter_state(&mut self, path: &Path) -> Result<(), String> {
        let txt = fs::read_to_string(path).map_err(|e| e.to_string())?;
        let parse_u64 = |k: &str| -> Option<u64> {
            let needle = format!("\"{k}\":");
            let idx = txt.find(&needle)?;
            let digits: String = txt[idx + needle.len()..]
                .chars()
                .take_while(|c| c.is_ascii_digit())
                .collect();
            digits.parse::<u64>().ok()
        };
        let sid = parse_u64("session_id").ok_or("missing session_id")? as u16;
        let ep = parse_u64("epoch").ok_or("missing epoch")? as u16;
        if sid != self.session_id || ep != self.epoch {
            return Err(format!("State mismatch: file (sid={sid}, ep={ep}) vs active (sid={}, ep={})", self.session_id, self.epoch));
        }
        self.send_seq = self.send_seq.max(parse_u64("send_seq").ok_or("missing send_seq")?);
        self.recv_window.highest_seq = parse_u64("recv_highest").ok_or("missing recv_highest")?;
        self.recv_window.bitmap = parse_u64("recv_bitmap").ok_or("missing recv_bitmap")?;
        self.recv_window.initialized = txt.contains("\"recv_init\":true");
        Ok(())
    }

    pub fn summary_hex(&self) -> String {
        format!(
            "sid={} ep={} auth={} send_seq={} key_fp={}",
            self.session_id,
            self.epoch,
            if self.auth_mode == 1 { "PSK-bound" } else { "unauth-ephemeral" },
            self.send_seq,
            &hex_encode(&sha256(&self.epoch_secret))[..16]
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ntp_v02::DEFAULT_BASIS_DESCRIPTOR;

    fn ref_keys() -> ([u8; 32], [u8; 32], [u8; 32], [u8; 32]) {
        let a_priv_v = hex_decode("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a").unwrap();
        let b_priv_v = hex_decode("5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb").unwrap();
        let mut a_priv = [0u8; 32]; a_priv.copy_from_slice(&a_priv_v);
        let mut b_priv = [0u8; 32]; b_priv.copy_from_slice(&b_priv_v);
        ([0x11u8; 32], [0x22u8; 32], a_priv, b_priv)
    }

    #[test]
    fn test_ntp04_x25519_handshake_bidirectional_reflection_rotation_and_persistence() {
        let (c_nonce, s_nonce, c_priv, s_priv) = ref_keys();
        let c_pub = x25519_public_key(&c_priv);
        let s_pub = x25519_public_key(&s_priv);
        let psk = b"test-deployment-psk-20261223";

        let (mut cli, tr_c) = Ntp04Session::from_handshake(Role::Client, &c_priv, &s_pub, &c_nonce, &s_nonce, DEFAULT_BASIS_DESCRIPTOR, psk).unwrap();
        let (mut srv, tr_s) = Ntp04Session::from_handshake(Role::Server, &s_priv, &c_pub, &c_nonce, &s_nonce, DEFAULT_BASIS_DESCRIPTOR, psk).unwrap();
        assert_eq!(tr_c.transcript_hash, tr_s.transcript_hash);
        assert_eq!(tr_c.session_id, tr_s.session_id);
        Ntp04Session::verify_peer_confirm(&tr_c.s_confirm, &tr_s.s_confirm).unwrap();
        Ntp04Session::verify_peer_confirm(&tr_s.c_confirm, &tr_c.c_confirm).unwrap();

        // Wrong PSK fails peer confirmation
        let (_, tr_bad) = Ntp04Session::from_handshake(Role::Server, &s_priv, &c_pub, &c_nonce, &s_nonce, DEFAULT_BASIS_DESCRIPTOR, b"wrong").unwrap();
        assert!(Ntp04Session::verify_peer_confirm(&tr_c.s_confirm, &tr_bad.s_confirm).is_err());

        let thought: Vec<f64> = (0..64).map(|i| ((i as f64) * 0.23).cos()).collect();
        let f_c1 = cli.pack_frame(&thought).unwrap();
        assert_eq!(f_c1.len(), 76);

        // Reflection attack (client trying to decrypt its own C2S frame as S2C) MUST fail!
        assert!(cli.verify_and_unpack(&f_c1).is_err());

        let u1 = srv.verify_and_unpack(&f_c1).unwrap();
        assert_eq!((u1.epoch, u1.seq), (0, 1));
        // Replay MUST fail
        assert!(srv.verify_and_unpack(&f_c1).is_err());

        // Server -> Client frame works with separate directional keys
        let f_s1 = srv.pack_frame(&thought).unwrap();
        let us1 = cli.verify_and_unpack(&f_s1).unwrap();
        assert_eq!((us1.epoch, us1.seq), (0, 1));

        // Epoch rotation: old epoch-0 frame rejected under epoch-1!
        assert_eq!(cli.rotate().unwrap(), 1);
        assert_eq!(srv.rotate().unwrap(), 1);
        assert!(srv.verify_and_unpack(&f_c1).is_err());
        let f_c2 = cli.pack_frame(&thought).unwrap();
        let u2 = srv.verify_and_unpack(&f_c2).unwrap();
        assert_eq!((u2.epoch, u2.seq), (1, 1));

        // Atomic persistence test
        let tmp = std::env::temp_dir().join("ntp04_state_test.json");
        cli.save_counter_state(&tmp).unwrap();
        let (mut cli_reloaded, _) = Ntp04Session::from_handshake(Role::Client, &c_priv, &s_pub, &c_nonce, &s_nonce, DEFAULT_BASIS_DESCRIPTOR, psk).unwrap();
        assert!(cli_reloaded.load_counter_state(&tmp).is_err()); // epoch 0 != 1 rejected!
        cli_reloaded.rotate().unwrap();
        cli_reloaded.load_counter_state(&tmp).unwrap();
        assert_eq!(cli_reloaded.send_seq, 1);
        let f_c3 = cli_reloaded.pack_frame(&thought).unwrap();
        assert_eq!(srv.verify_and_unpack(&f_c3).unwrap().seq, 2);
        let _ = std::fs::remove_file(&tmp);
    }
}
