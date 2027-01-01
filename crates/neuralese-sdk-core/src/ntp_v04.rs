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
use std::io::Write;
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};

use crate::decalogy_ext::mera_isometric_compress_16x;
use crate::heptalogy_pipeline::sspj_sanitize_vector;
use crate::ntp2_protocol::{
    hex_decode, hex_encode, FLAG_LINDBLAD, FLAG_MERA_16X, FLAG_RESERVED_MASK, FLAG_SPLIT_PRIVACY, FLAG_SSPJ,
    FLAG_TOPOS_SHEAF, NTP2_MAGIC, SENDER_CLAIMED_WITNESS,
};
use crate::ntp_v02::{compute_basis_id, hmac_sha256, sha256, Ntp02ReplayWindow};
use crate::ntp_v03::{chacha20_poly1305_open, chacha20_poly1305_seal, hkdf_expand_sha256, hkdf_extract_sha256};
use crate::x25519::{os_random_32, x25519_diffie_hellman, x25519_public_key, zeroize_bytes};

pub const NTP04_WIRE_VERSION: u8 = 0x05;
pub const NTP04_FRAME_LEN: usize = 76;
pub(crate) const SEQ48_MASK: u64 = (1u64 << 48) - 1;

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
pub(crate) struct DirKeys {
    pub(crate) aead_key: [u8; 32],
    pub(crate) nonce_iv: [u8; 12],
    pub(crate) commit_key: [u8; 32],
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
    pub claimed_10layer_mask: u16,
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
    pub(crate) epoch_secret: [u8; 32],
    pub(crate) send_keys: DirKeys,
    pub(crate) recv_keys: DirKeys,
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

/// Returns `true` iff `NEURALESE_DEV_MODE=1` is explicitly set.
pub fn is_dev_mode_env() -> bool {
    matches!(std::env::var("NEURALESE_DEV_MODE").as_deref(), Ok("1"))
}

/// Loads deployment PSK from `NEURALESE_PSK_HEX` env var.
/// Fails closed when unset/empty (NTP-04) unless `NEURALESE_DEV_MODE=1`.
pub fn load_psk_from_env() -> Result<Vec<u8>, String> {
    match std::env::var("NEURALESE_PSK_HEX") {
        Ok(s) if !s.trim().is_empty() => {
            let psk = hex_decode(s.trim())?;
            if psk.is_empty() {
                return Err("NEURALESE_PSK_HEX decoded to empty PSK".to_string());
            }
            Ok(psk)
        }
        _ if is_dev_mode_env() => Ok(Vec::new()),
        _ => Err(
            "NTP v0.4 requires NEURALESE_PSK_HEX (unauthenticated auth_mode=0x00 refused outside NEURALESE_DEV_MODE=1)"
                .to_string(),
        ),
    }
}

pub(crate) fn atomic_write_private_file(path: &Path, data: &[u8]) -> Result<(), String> {
    static TMP_SEQ: AtomicU64 = AtomicU64::new(0);
    let parent = match path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    };
    fs::create_dir_all(parent).map_err(|e| e.to_string())?;
    let base_name = path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .ok_or_else(|| "invalid counter state file path".to_string())?;
    let pid = std::process::id();

    let mut attempt = 0u32;
    let (tmp_path, mut file) = loop {
        let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let rnd = os_random_32().map(|b| hex_encode(&b[..8])).unwrap_or_else(|_| format!("{attempt:016x}"));
        let candidate = parent.join(format!(".{base_name}.{pid}.{seq}.{rnd}.tmp"));
        let mut opts = fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        match opts.open(&candidate) {
            Ok(f) => break (candidate, f),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists && attempt < 8 => {
                attempt += 1;
            }
            Err(e) => return Err(e.to_string()),
        }
    };

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if let Err(e) = file.set_permissions(fs::Permissions::from_mode(0o600)) {
            drop(file);
            let _ = fs::remove_file(&tmp_path);
            return Err(e.to_string());
        }
    }

    if let Err(e) = file.write_all(data).and_then(|()| file.sync_all()) {
        drop(file);
        let _ = fs::remove_file(&tmp_path);
        return Err(e.to_string());
    }
    drop(file);

    if let Err(e) = fs::rename(&tmp_path, path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(e.to_string());
    }

    #[cfg(unix)]
    {
        if let Ok(dir) = fs::File::open(parent) {
            let _ = dir.sync_all();
        }
    }
    Ok(())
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

pub(crate) fn pack_epoch_seq(epoch: u16, seq: u64) -> Result<u64, String> {
    if seq == 0 || seq > SEQ48_MASK {
        return Err(format!("NTP v0.4 seq {seq} out of valid range [1, 2^48-1]"));
    }
    Ok(((epoch as u64) << 48) | seq)
}

pub(crate) fn unpack_epoch_seq(val: u64) -> (u16, u64) {
    ((val >> 48) as u16, val & SEQ48_MASK)
}

pub(crate) fn make_nonce(iv: &[u8; 12], epoch_seq: u64) -> [u8; 12] {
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

#[allow(clippy::too_many_arguments)]
pub(crate) fn derive_hybrid_session(
    role: Role,
    dh_shared: &[u8; 32],
    mlkem_shared: &[u8; 32],
    psk: &[u8],
    basis_id: u64,
    c_pub: &[u8; 32],
    s_pub: &[u8; 32],
    c_nonce: &[u8; 32],
    s_nonce: &[u8; 32],
    mlkem_ek: &[u8],
    mlkem_ct: &[u8],
) -> (Ntp04Session, HandshakeTranscript) {
    let auth_mode = if psk.is_empty() { 0x00 } else { 0x01 };
    let mut th_input = Vec::with_capacity(64 + mlkem_ek.len() + mlkem_ct.len());
    th_input.extend_from_slice(b"NTPv0.5-PQ-Hybrid-Handshake-v1");
    th_input.extend_from_slice(&basis_id.to_le_bytes());
    th_input.extend_from_slice(c_pub);
    th_input.extend_from_slice(s_pub);
    th_input.extend_from_slice(c_nonce);
    th_input.extend_from_slice(s_nonce);
    th_input.push(auth_mode);
    th_input.extend_from_slice(&(mlkem_ek.len() as u32).to_le_bytes());
    th_input.extend_from_slice(mlkem_ek);
    th_input.extend_from_slice(&(mlkem_ct.len() as u32).to_le_bytes());
    th_input.extend_from_slice(mlkem_ct);
    let th = sha256(&th_input);

    let mut ikm = Vec::with_capacity(64 + psk.len());
    ikm.extend_from_slice(dh_shared);
    ikm.extend_from_slice(mlkem_shared);
    ikm.extend_from_slice(psk);
    let master = hkdf_extract_sha256(&th, &ikm);
    zeroize_bytes(&mut ikm);

    let sid_b = hkdf_expand_sha256(&master, b"NTPv0.5-PQ-SessionID", 2);
    let session_id = u16::from_le_bytes([sid_b[0], sid_b[1]]);
    let ck_c = hkdf_expand_sha256(&master, b"NTPv0.5-PQ-Confirm-C2S", 32);
    let ck_s = hkdf_expand_sha256(&master, b"NTPv0.5-PQ-Confirm-S2C", 32);
    let c_confirm = hmac_sha256(&ck_c, &th);
    let s_confirm = hmac_sha256(&ck_s, &th);
    let ep0_v = hkdf_expand_sha256(&master, b"NTPv0.5-PQ-Epoch-0", 32);
    let mut ep0 = [0u8; 32];
    ep0.copy_from_slice(&ep0_v);
    let (s_dir, r_dir) = match role {
        Role::Client => (Direction::C2S, Direction::S2C),
        Role::Server => (Direction::S2C, Direction::C2S),
    };
    let sess = Ntp04Session {
        role,
        session_id,
        basis_id,
        auth_mode,
        epoch: 0,
        send_seq: 0,
        recv_window: Ntp02ReplayWindow::new(),
        send_keys: DirKeys::derive(&ep0, s_dir),
        recv_keys: DirKeys::derive(&ep0, r_dir),
        epoch_secret: ep0,
    };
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
    (sess, tr)
}

fn counter_state_mac_payload(
    session_id: u16,
    epoch: u16,
    send_seq: u64,
    recv_highest: u64,
    recv_bitmap: u64,
    recv_init: bool,
) -> String {
    format!(
        "session_id={session_id}\nepoch={epoch}\nsend_seq={send_seq}\nrecv_highest={recv_highest}\nrecv_bitmap={recv_bitmap}\nrecv_init={recv_init}\n"
    )
}

impl Ntp04Session {
    /// Deterministic/explicit-key handshake constructor (fails closed on empty PSK / `auth_mode=0x00`).
    pub fn from_handshake(
        role: Role,
        my_priv: &[u8; 32],
        peer_pub: &[u8; 32],
        c_nonce: &[u8; 32],
        s_nonce: &[u8; 32],
        basis_descriptor: &[u8],
        psk: &[u8],
    ) -> Result<(Self, HandshakeTranscript), String> {
        Self::from_handshake_with_policy(
            role,
            my_priv,
            peer_pub,
            c_nonce,
            s_nonce,
            basis_descriptor,
            psk,
            false,
        )
    }

    /// Explicit-policy handshake constructor. Refuses `auth_mode=0x00` (empty PSK) unless
    /// `allow_unauthenticated_ephemeral` is explicitly `true` (NTP-04).
    #[allow(clippy::too_many_arguments)]
    pub fn from_handshake_with_policy(
        role: Role,
        my_priv: &[u8; 32],
        peer_pub: &[u8; 32],
        c_nonce: &[u8; 32],
        s_nonce: &[u8; 32],
        basis_descriptor: &[u8],
        psk: &[u8],
        allow_unauthenticated_ephemeral: bool,
    ) -> Result<(Self, HandshakeTranscript), String> {
        if psk.is_empty() && !allow_unauthenticated_ephemeral {
            return Err(
                "NTP v0.4 refuses unauthenticated ephemeral handshake (auth_mode=0x00) without explicit allow_unauthenticated_ephemeral / NEURALESE_DEV_MODE=1"
                    .to_string(),
            );
        }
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
    /// Fails closed on empty PSK / `auth_mode=0x00` (NTP-04).
    pub fn server_accept_client_hello(
        c_pub: &[u8; 32],
        c_nonce: &[u8; 32],
        basis_descriptor: &[u8],
        psk: &[u8],
    ) -> Result<(Self, HandshakeTranscript), String> {
        Self::server_accept_client_hello_with_policy(c_pub, c_nonce, basis_descriptor, psk, false)
    }

    /// Explicit-policy server-side handshake accepting `auth_mode=0x00` only when explicitly enabled.
    pub fn server_accept_client_hello_with_policy(
        c_pub: &[u8; 32],
        c_nonce: &[u8; 32],
        basis_descriptor: &[u8],
        psk: &[u8],
        allow_unauthenticated_ephemeral: bool,
    ) -> Result<(Self, HandshakeTranscript), String> {
        if psk.is_empty() && !allow_unauthenticated_ephemeral {
            return Err(
                "NTP v0.4 refuses unauthenticated ephemeral handshake (auth_mode=0x00) without explicit allow_unauthenticated_ephemeral / NEURALESE_DEV_MODE=1"
                    .to_string(),
            );
        }
        let mut s_priv = os_random_32()?;
        let s_nonce = os_random_32()?;
        let res = Self::from_handshake_with_policy(
            Role::Server,
            &s_priv,
            c_pub,
            c_nonce,
            &s_nonce,
            basis_descriptor,
            psk,
            allow_unauthenticated_ephemeral,
        );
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
    ///
    /// Length policy: inputs shorter than 64 elements are zero-padded to 64 dimensions; inputs longer
    /// than 64 elements are truncated via `.take(64)` to the first 64 dimensions (finiteness is checked
    /// on those first 64 elements only).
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
        let witness = SENDER_CLAIMED_WITNESS;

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
            return Err("NTP v0.4 sender-claimed witness compatibility policy violation (not remote attestation)".to_string());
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
            claimed_10layer_mask: mask10,
            chsh_x10000,
            heyting_triples: heyting,
            bulk_ir_state,
        })
    }

    /// Atomically persists `(session_id, epoch, send_seq, recv_highest, recv_bitmap)` via a unique
    /// `0o600` temp file, `fsync`, atomic `rename`, and best-effort parent directory `fsync` (NTP-05).
    pub fn save_counter_state(&self, path: &Path) -> Result<(), String> {
        let payload = counter_state_mac_payload(
            self.session_id,
            self.epoch,
            self.send_seq,
            self.recv_window.highest_seq,
            self.recv_window.bitmap,
            self.recv_window.initialized,
        );
        let mut key = [0u8; 32];
        key.copy_from_slice(&hkdf_expand_sha256(
            &self.epoch_secret,
            b"NTPv0.4-CounterState-MAC-v1",
            32,
        ));
        let mac = hmac_sha256(&key, payload.as_bytes());
        zeroize_bytes(&mut key);
        let content = format!(
            "{{\"session_id\":{},\"epoch\":{},\"send_seq\":{},\"recv_highest\":{},\"recv_bitmap\":{},\"recv_init\":{},\"mac_hex\":\"{}\"}}\n",
            self.session_id,
            self.epoch,
            self.send_seq,
            self.recv_window.highest_seq,
            self.recv_window.bitmap,
            self.recv_window.initialized,
            hex_encode(&mac)
        );
        atomic_write_private_file(path, content.as_bytes())
    }

    /// Restores monotonic counters/replay window for the matching `session_id` and `epoch`.
    pub fn load_counter_state(&mut self, path: &Path) -> Result<(), String> {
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
        let sid = parse_u64("session_id")? as u16;
        let ep = parse_u64("epoch")? as u16;
        if sid != self.session_id || ep != self.epoch {
            return Err(format!("State mismatch: file (sid={sid}, ep={ep}) vs active (sid={}, ep={})", self.session_id, self.epoch));
        }
        let send_seq = parse_u64("send_seq")?;
        let recv_highest = parse_u64("recv_highest")?;
        let recv_bitmap = parse_u64("recv_bitmap")?;
        let recv_init = parse_bool("recv_init")?;
        let mac_needle = "\"mac_hex\":\"";
        let mac_start = txt
            .find(mac_needle)
            .ok_or_else(|| "counter state missing mac_hex".to_string())?
            + mac_needle.len();
        let mac_end = txt[mac_start..]
            .find('"')
            .ok_or_else(|| "counter state malformed mac_hex".to_string())?
            + mac_start;
        let mac_bytes = hex_decode(&txt[mac_start..mac_end])?;
        if mac_bytes.len() != 32 {
            return Err("counter state mac_hex must decode to 32 bytes".to_string());
        }
        let mut mac_expected = [0u8; 32];
        mac_expected.copy_from_slice(&mac_bytes);
        let payload = counter_state_mac_payload(sid, ep, send_seq, recv_highest, recv_bitmap, recv_init);
        let mut key = [0u8; 32];
        key.copy_from_slice(&hkdf_expand_sha256(
            &self.epoch_secret,
            b"NTPv0.4-CounterState-MAC-v1",
            32,
        ));
        let mac_actual = hmac_sha256(&key, payload.as_bytes());
        zeroize_bytes(&mut key);
        if !constant_time_eq_32(&mac_expected, &mac_actual) {
            return Err("counter state MAC verification failed".to_string());
        }
        self.send_seq = self.send_seq.max(send_seq);
        self.recv_window.highest_seq = recv_highest;
        self.recv_window.bitmap = recv_bitmap;
        self.recv_window.initialized = recv_init;
        Ok(())
    }

    /// Atomically persists full confirmed session state (role, IDs, counters/replay window,
    /// epoch secret, and a label hash) with `0o600` permissions and an HMAC-SHA-256 tag.
    ///
    /// The file contains secret key material (`epoch_secret`); callers must rely on OS file
    /// permissions/disk protection. The HMAC detects corruption and cross-label substitution,
    /// not an attacker who can read and rewrite the file.
    pub fn save_session_state(&self, path: &Path, session_label: &str) -> Result<(), String> {
        const MAGIC: &[u8; 4] = b"N04S";
        const VERSION: u8 = 1;
        const BODY_LEN: usize = 4 + 1 + 1 + 1 + 2 + 2 + 8 + 8 + 8 + 8 + 1 + 32 + 32;
        const TOTAL_LEN: usize = BODY_LEN + 32;
        let mut body = Vec::with_capacity(TOTAL_LEN);
        body.extend_from_slice(MAGIC);
        body.push(VERSION);
        body.push(match self.role {
            Role::Client => 0,
            Role::Server => 1,
        });
        body.push(self.auth_mode);
        body.extend_from_slice(&self.session_id.to_le_bytes());
        body.extend_from_slice(&self.epoch.to_le_bytes());
        body.extend_from_slice(&self.basis_id.to_le_bytes());
        body.extend_from_slice(&self.send_seq.to_le_bytes());
        body.extend_from_slice(&self.recv_window.highest_seq.to_le_bytes());
        body.extend_from_slice(&self.recv_window.bitmap.to_le_bytes());
        body.push(u8::from(self.recv_window.initialized));
        body.extend_from_slice(&sha256(session_label.as_bytes()));
        body.extend_from_slice(&self.epoch_secret);
        if body.len() != BODY_LEN {
            zeroize_bytes(&mut body);
            return Err("internal session state length mismatch".to_string());
        }
        let mut key = [0u8; 32];
        key.copy_from_slice(&hkdf_expand_sha256(
            &self.epoch_secret,
            b"NTPv0.4-SessionState-MAC-v1",
            32,
        ));
        let mac = hmac_sha256(&key, &body);
        zeroize_bytes(&mut key);
        body.extend_from_slice(&mac);
        let res = atomic_write_private_file(path, &body);
        zeroize_bytes(&mut body);
        res
    }

    /// Strictly loads a full session state file created by `save_session_state`, verifying the
    /// exact length, magic/version, label hash, field validity, and HMAC-SHA-256 tag.
    pub fn load_session_state(path: &Path, expected_label: &str) -> Result<Self, String> {
        const MAGIC: &[u8; 4] = b"N04S";
        const VERSION: u8 = 1;
        const BODY_LEN: usize = 4 + 1 + 1 + 1 + 2 + 2 + 8 + 8 + 8 + 8 + 1 + 32 + 32;
        const TOTAL_LEN: usize = BODY_LEN + 32;
        let mut raw = fs::read(path).map_err(|e| e.to_string())?;
        if raw.len() != TOTAL_LEN {
            zeroize_bytes(&mut raw);
            return Err(format!(
                "session state length {} != {TOTAL_LEN}",
                raw.len()
            ));
        }
        if &raw[0..4] != MAGIC {
            zeroize_bytes(&mut raw);
            return Err("invalid session state magic".to_string());
        }
        if raw[4] != VERSION {
            zeroize_bytes(&mut raw);
            return Err(format!("unsupported session state version {}", raw[4]));
        }
        let role_byte = raw[5];
        let auth_mode = raw[6];
        let offset = 7usize;
        let session_id = u16::from_le_bytes([raw[offset], raw[offset + 1]]);
        let epoch = u16::from_le_bytes([raw[offset + 2], raw[offset + 3]]);
        let basis_id = u64::from_le_bytes(raw[offset + 4..offset + 12].try_into().unwrap());
        let send_seq = u64::from_le_bytes(raw[offset + 12..offset + 20].try_into().unwrap());
        let recv_highest = u64::from_le_bytes(raw[offset + 20..offset + 28].try_into().unwrap());
        let recv_bitmap = u64::from_le_bytes(raw[offset + 28..offset + 36].try_into().unwrap());
        let recv_init_byte = raw[offset + 36];
        let label_hash: [u8; 32] = raw[offset + 37..offset + 69].try_into().unwrap();
        let epoch_secret: [u8; 32] = raw[offset + 69..offset + 101].try_into().unwrap();
        let mac_expected: [u8; 32] = raw[offset + 101..offset + 133].try_into().unwrap();
        if offset + 133 != TOTAL_LEN {
            zeroize_bytes(&mut raw);
            return Err("internal session state offset mismatch".to_string());
        }
        if !constant_time_eq_32(&label_hash, &sha256(expected_label.as_bytes())) {
            zeroize_bytes(&mut raw);
            return Err("session state label hash mismatch".to_string());
        }
        let role = match role_byte {
            0 => Role::Client,
            1 => Role::Server,
            _ => {
                zeroize_bytes(&mut raw);
                return Err("invalid session state role".to_string());
            }
        };
        if auth_mode > 1 || recv_init_byte > 1 {
            zeroize_bytes(&mut raw);
            return Err("invalid session state flag byte".to_string());
        }
        let mut key = [0u8; 32];
        key.copy_from_slice(&hkdf_expand_sha256(
            &epoch_secret,
            b"NTPv0.4-SessionState-MAC-v1",
            32,
        ));
        let mac_actual = hmac_sha256(&key, &raw[..BODY_LEN]);
        zeroize_bytes(&mut key);
        if !constant_time_eq_32(&mac_expected, &mac_actual) {
            zeroize_bytes(&mut raw);
            return Err("session state MAC verification failed".to_string());
        }
        let (s_dir, r_dir) = match role {
            Role::Client => (Direction::C2S, Direction::S2C),
            Role::Server => (Direction::S2C, Direction::C2S),
        };
        let mut recv_window = Ntp02ReplayWindow::new();
        recv_window.highest_seq = recv_highest;
        recv_window.bitmap = recv_bitmap;
        recv_window.initialized = recv_init_byte == 1;
        let sess = Self {
            role,
            session_id,
            basis_id,
            auth_mode,
            epoch,
            send_seq,
            recv_window,
            epoch_secret,
            send_keys: DirKeys::derive(&epoch_secret, s_dir),
            recv_keys: DirKeys::derive(&epoch_secret, r_dir),
        };
        zeroize_bytes(&mut raw);
        Ok(sess)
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
        let tmp = std::env::temp_dir().join(format!("ntp04_state_test_{}.json", std::process::id()));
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

    #[test]
    fn test_ntp04_refuses_unauth_ephemeral_by_default() {
        let (c_nonce, s_nonce, c_priv, s_priv) = ref_keys();
        let c_pub = x25519_public_key(&c_priv);
        let s_pub = x25519_public_key(&s_priv);

        let err1 = Ntp04Session::from_handshake(
            Role::Client,
            &c_priv,
            &s_pub,
            &c_nonce,
            &s_nonce,
            DEFAULT_BASIS_DESCRIPTOR,
            &[],
        )
        .err()
        .expect("empty PSK must be refused by default");
        assert!(err1.contains("auth_mode=0x00"));

        let err2 = Ntp04Session::server_accept_client_hello(&c_pub, &c_nonce, DEFAULT_BASIS_DESCRIPTOR, &[])
            .err()
            .expect("server_accept_client_hello must refuse empty PSK by default");
        assert!(err2.contains("auth_mode=0x00"));

        let (cli_dev, tr_dev) = Ntp04Session::from_handshake_with_policy(
            Role::Client,
            &c_priv,
            &s_pub,
            &c_nonce,
            &s_nonce,
            DEFAULT_BASIS_DESCRIPTOR,
            &[],
            true,
        )
        .expect("explicit dev opt-in must permit auth_mode=0x00");
        assert_eq!(tr_dev.auth_mode, 0x00);
        assert_eq!(cli_dev.auth_mode, 0x00);
    }

    #[test]
    fn test_ntp04_atomic_0600_counter_state_rejects_replayed_seq1() {
        let (c_nonce, s_nonce, c_priv, s_priv) = ref_keys();
        let c_pub = x25519_public_key(&c_priv);
        let s_pub = x25519_public_key(&s_priv);
        let psk = b"test-atomic-persist-psk-20261225";

        let dir = std::env::temp_dir().join(format!("ntp04_atomic_test_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let state_path = dir.join("srv_state.json");

        let (mut cli, _) = Ntp04Session::from_handshake(
            Role::Client,
            &c_priv,
            &s_pub,
            &c_nonce,
            &s_nonce,
            DEFAULT_BASIS_DESCRIPTOR,
            psk,
        )
        .unwrap();
        let (mut srv, _) = Ntp04Session::from_handshake(
            Role::Server,
            &s_priv,
            &c_pub,
            &c_nonce,
            &s_nonce,
            DEFAULT_BASIS_DESCRIPTOR,
            psk,
        )
        .unwrap();

        let thought: Vec<f64> = (0..64).map(|i| ((i as f64) * 0.23).cos()).collect();
        let f1 = cli.pack_frame(&thought).unwrap();
        let f2 = cli.pack_frame(&thought).unwrap();
        assert_eq!(srv.verify_and_unpack(&f1).unwrap().seq, 1);
        srv.save_counter_state(&state_path).unwrap();

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&state_path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600, "counter state file must be mode 0o600, got {mode:o}");
        }
        let leftover_tmps: Vec<_> = fs::read_dir(&dir)
            .unwrap()
            .filter_map(|e| e.ok())
            .filter(|e| e.file_name().to_string_lossy().ends_with(".tmp"))
            .collect();
        assert!(leftover_tmps.is_empty(), "temp file must not remain after atomic rename");

        let (mut srv_reloaded, _) = Ntp04Session::from_handshake(
            Role::Server,
            &s_priv,
            &c_pub,
            &c_nonce,
            &s_nonce,
            DEFAULT_BASIS_DESCRIPTOR,
            psk,
        )
        .unwrap();
        srv_reloaded.load_counter_state(&state_path).unwrap();

        let replay_err = srv_reloaded
            .verify_and_unpack(&f1)
            .expect_err("reloaded server must reject replayed seq=1");
        assert!(replay_err.to_lowercase().contains("replay"), "unexpected err: {replay_err}");
        assert_eq!(srv_reloaded.verify_and_unpack(&f2).unwrap().seq, 2);

        let _ = fs::remove_dir_all(&dir);
    }

    fn reseal_frame(sender: &Ntp04Session, aad: &[u8; 44], pt: &[u8; 16]) -> Vec<u8> {
        let epoch_seq = u64::from_le_bytes([
            aad[12], aad[13], aad[14], aad[15], aad[16], aad[17], aad[18], aad[19],
        ]);
        let nonce = make_nonce(&sender.send_keys.nonce_iv, epoch_seq);
        let (ct, tag) = chacha20_poly1305_seal(&sender.send_keys.aead_key, &nonce, aad, pt);
        let mut out = Vec::with_capacity(NTP04_FRAME_LEN);
        out.extend_from_slice(aad);
        out.extend_from_slice(&ct);
        out.extend_from_slice(&tag);
        out
    }

    #[test]
    fn test_ntp02_exhaustive_608_bitflip_fuzz_no_state_mutation() {
        let (c_nonce, s_nonce, c_priv, s_priv) = ref_keys();
        let c_pub = x25519_public_key(&c_priv);
        let s_pub = x25519_public_key(&s_priv);
        let psk = b"ntp02-bitflip-fuzz-psk-20261226";
        let thought: Vec<f64> = (0..64).map(|i| ((i as f64) * 0.23).cos()).collect();

        let (mut cli, _) = Ntp04Session::from_handshake(
            Role::Client, &c_priv, &s_pub, &c_nonce, &s_nonce, DEFAULT_BASIS_DESCRIPTOR, psk,
        ).unwrap();
        let (mut srv, _) = Ntp04Session::from_handshake(
            Role::Server, &s_priv, &c_pub, &c_nonce, &s_nonce, DEFAULT_BASIS_DESCRIPTOR, psk,
        ).unwrap();
        let (mut srv_fresh, _) = Ntp04Session::from_handshake(
            Role::Server, &s_priv, &c_pub, &c_nonce, &s_nonce, DEFAULT_BASIS_DESCRIPTOR, psk,
        ).unwrap();

        let f1 = cli.pack_frame(&thought).unwrap();
        let f2 = cli.pack_frame(&thought).unwrap();
        assert_eq!(f1.len(), NTP04_FRAME_LEN);
        assert_eq!(f2.len(), NTP04_FRAME_LEN);

        // 1. Exhaustive 608/608 single-bit flips against an uninitialized replay window (f1).
        let mut rejected_fresh = 0usize;
        for byte_idx in 0..NTP04_FRAME_LEN {
            for bit in 0..8 {
                let mut mutated = f1.clone();
                mutated[byte_idx] ^= 1u8 << bit;
                let err = srv_fresh.verify_and_unpack(&mutated);
                assert!(
                    err.is_err(),
                    "fresh: mutated frame accepted at byte={byte_idx} bit={bit}"
                );
                assert_eq!(srv_fresh.recv_window.highest_seq, 0);
                assert_eq!(srv_fresh.recv_window.bitmap, 0);
                assert!(!srv_fresh.recv_window.initialized);
                assert_eq!(srv_fresh.send_seq, 0);
                assert_eq!(srv_fresh.epoch, 0);
                rejected_fresh += 1;
            }
        }
        assert_eq!(rejected_fresh, 608);
        assert_eq!(srv_fresh.verify_and_unpack(&f1).unwrap().seq, 1);

        // 2. Exhaustive 608/608 single-bit flips against an active replay window (after accepting f1).
        assert_eq!(srv.verify_and_unpack(&f1).unwrap().seq, 1);
        let snap_highest = srv.recv_window.highest_seq;
        let snap_bitmap = srv.recv_window.bitmap;
        let snap_init = srv.recv_window.initialized;
        let snap_send_seq = srv.send_seq;
        let snap_epoch = srv.epoch;
        assert_eq!((snap_highest, snap_bitmap, snap_init), (1, 1, true));

        let mut rejected_active = 0usize;
        for byte_idx in 0..NTP04_FRAME_LEN {
            for bit in 0..8 {
                let mut mutated = f2.clone();
                mutated[byte_idx] ^= 1u8 << bit;
                let res = srv.verify_and_unpack(&mutated);
                assert!(
                    res.is_err(),
                    "active: mutated frame accepted at byte={byte_idx} bit={bit}"
                );
                assert_eq!(srv.recv_window.highest_seq, snap_highest);
                assert_eq!(srv.recv_window.bitmap, snap_bitmap);
                assert_eq!(srv.recv_window.initialized, snap_init);
                assert_eq!(srv.send_seq, snap_send_seq);
                assert_eq!(srv.epoch, snap_epoch);
                rejected_active += 1;
            }
        }
        assert_eq!(rejected_active, 608);

        // Original unmutated f2 must still be accepted afterward.
        let unpacked = srv.verify_and_unpack(&f2).unwrap();
        assert_eq!((unpacked.epoch, unpacked.seq), (0, 2));
        assert_eq!(srv.recv_window.highest_seq, 2);
        assert_eq!(srv.recv_window.bitmap, 0b11);
    }

    #[test]
    fn test_ntp06_boundary_and_malformed_payloads() {
        let (c_nonce, s_nonce, c_priv, s_priv) = ref_keys();
        let c_pub = x25519_public_key(&c_priv);
        let s_pub = x25519_public_key(&s_priv);
        let psk = b"ntp06-boundary-test-psk-20261226";
        let thought: Vec<f64> = (0..64).map(|i| ((i as f64) * 0.23).cos()).collect();

        let (mut cli, _) = Ntp04Session::from_handshake(
            Role::Client, &c_priv, &s_pub, &c_nonce, &s_nonce, DEFAULT_BASIS_DESCRIPTOR, psk,
        ).unwrap();
        let (mut srv, _) = Ntp04Session::from_handshake(
            Role::Server, &s_priv, &c_pub, &c_nonce, &s_nonce, DEFAULT_BASIS_DESCRIPTOR, psk,
        ).unwrap();

        let valid = cli.pack_frame(&thought).unwrap();
        let valid_aad: [u8; 44] = valid[0..44].try_into().unwrap();
        let valid_nonce = make_nonce(
            &cli.send_keys.nonce_iv,
            u64::from_le_bytes(valid_aad[12..20].try_into().unwrap()),
        );
        let mut valid_tag = [0u8; 16];
        valid_tag.copy_from_slice(&valid[60..76]);
        let valid_pt_vec = chacha20_poly1305_open(
            &cli.send_keys.aead_key, &valid_nonce, &valid_aad, &valid[44..60], &valid_tag,
        ).unwrap();
        let valid_pt: [u8; 16] = valid_pt_vec.try_into().unwrap();

        // 1. Frame length != 76 (0, 1, 44, 75, 77)
        for bad_len in [0usize, 1, 44, 75, 77] {
            let mut f = vec![0u8; bad_len];
            let copy_n = bad_len.min(valid.len());
            f[..copy_n].copy_from_slice(&valid[..copy_n]);
            let err = srv.verify_and_unpack(&f).unwrap_err();
            assert!(err.contains("length"), "bad_len={bad_len}: {err}");
        }

        // 2. Wrong magic bytes
        for bad_magic in [*b"NTP1", *b"NTP3", [0u8; 4]] {
            let mut f = valid.clone();
            f[0..4].copy_from_slice(&bad_magic);
            let err = srv.verify_and_unpack(&f).unwrap_err();
            assert!(err.contains("magic"), "bad_magic={bad_magic:?}: {err}");
        }

        // 3. Version != 0x05
        for bad_ver in [0x00u8, 0x02, 0x03, 0x04, 0x06, 0xFF] {
            let mut f = valid.clone();
            f[4] = bad_ver;
            let err = srv.verify_and_unpack(&f).unwrap_err();
            assert!(err.contains("version"), "bad_ver=0x{bad_ver:02x}: {err}");
        }

        // 4. Non-zero reserved flag bits (bits 5..7)
        for bit in [0x20u8, 0x40, 0x80, 0xE0] {
            let mut aad = valid_aad;
            aad[5] |= bit;
            let f = reseal_frame(&cli, &aad, &valid_pt);
            let err = srv.verify_and_unpack(&f).unwrap_err();
            assert!(err.contains("reserved flag"), "flag bit=0x{bit:02x}: {err}");
        }

        // 5. Missing FLAG_MERA_16X (0x04)
        for bad_flags in [0x00u8, valid_aad[5] & !FLAG_MERA_16X] {
            let mut aad = valid_aad;
            aad[5] = bad_flags;
            let f = reseal_frame(&cli, &aad, &valid_pt);
            let err = srv.verify_and_unpack(&f).unwrap_err();
            assert!(err.contains("FLAG_MERA_16X"), "bad_flags=0x{bad_flags:02x}: {err}");
        }

        // 6. Non-zero reserved witness bits (mask 0xFFFF_0000_0000_FC00) with valid AEAD tag
        let base_witness = u64::from_le_bytes(valid_aad[36..44].try_into().unwrap());
        for bit_pos in [10u32, 15, 48, 63] {
            let mut aad = valid_aad;
            let w = base_witness | (1u64 << bit_pos);
            aad[36..44].copy_from_slice(&w.to_le_bytes());
            let f = reseal_frame(&cli, &aad, &valid_pt);
            let err = srv.verify_and_unpack(&f).unwrap_err();
            assert!(err.contains("reserved witness"), "witness bit={bit_pos}: {err}");
        }

        // 7. Non-finite inputs (NaN, +Inf, -Inf) rejected on pack_frame without advancing send_seq
        let seq_before = cli.send_seq;
        for bad_val in [f64::NAN, f64::INFINITY, f64::NEG_INFINITY] {
            for pos in [0usize, 63] {
                let mut bad_vec = thought.clone();
                bad_vec[pos] = bad_val;
                let err = cli.pack_frame(&bad_vec).unwrap_err();
                assert!(err.contains("non-finite"), "pos={pos} val={bad_val}: {err}");
                assert_eq!(cli.send_seq, seq_before);
            }
        }
        // Non-finite decrypted payload floats (with valid AEAD tag) rejected without mutating recv_window
        for bad_f32 in [f32::NAN, f32::INFINITY, f32::NEG_INFINITY] {
            let mut bad_pt = valid_pt;
            bad_pt[0..4].copy_from_slice(&bad_f32.to_le_bytes());
            let f = reseal_frame(&cli, &valid_aad, &bad_pt);
            let err = srv.verify_and_unpack(&f).unwrap_err();
            assert!(err.contains("non-finite"), "payload={bad_f32}: {err}");
            assert!(!srv.recv_window.initialized);
        }

        // 8. Vector length policy: < 64 zero-pads to 64 dims; > 64 truncates via `.take(64)`
        let (mut cli_a, _) = Ntp04Session::from_handshake(
            Role::Client, &c_priv, &s_pub, &c_nonce, &s_nonce, DEFAULT_BASIS_DESCRIPTOR, psk,
        ).unwrap();
        let (mut cli_b, _) = Ntp04Session::from_handshake(
            Role::Client, &c_priv, &s_pub, &c_nonce, &s_nonce, DEFAULT_BASIS_DESCRIPTOR, psk,
        ).unwrap();
        // Empty vec == 64 zeros
        assert_eq!(cli_a.pack_frame(&[]).unwrap(), cli_b.pack_frame(&[0.0; 64]).unwrap());
        // Short vec (16 elems) == 16 elems zero-padded to 64
        let short16: Vec<f64> = (0..16).map(|i| ((i as f64) * 0.17).sin()).collect();
        let mut padded16 = short16.clone();
        padded16.resize(64, 0.0);
        assert_eq!(cli_a.pack_frame(&short16).unwrap(), cli_b.pack_frame(&padded16).unwrap());
        // Long vec (65 and 128 elems) == first 64 elems (trailing NaN at index >= 64 ignored by `.take(64)`)
        let mut long65 = thought.clone();
        long65.push(f64::NAN);
        let mut long128 = thought.clone();
        long128.resize(128, 999.0);
        assert_eq!(cli_a.pack_frame(&long65).unwrap(), cli_b.pack_frame(&thought).unwrap());
        assert_eq!(cli_a.pack_frame(&long128).unwrap(), cli_b.pack_frame(&thought).unwrap());

        // 9. Wrong basis_id:
        //    - Separate session with another basis derives a distinct transcript session_id (rejected).
        //    - Resealed header with matching session_id but altered basis_id hits `basis_id mismatch`.
        let (mut srv_other_basis, _) = Ntp04Session::from_handshake(
            Role::Server, &s_priv, &c_pub, &c_nonce, &s_nonce, b"other-basis-v2", psk,
        ).unwrap();
        let err = srv_other_basis.verify_and_unpack(&valid).unwrap_err();
        assert!(
            err.contains("session_id mismatch") || err.contains("basis_id mismatch"),
            "unexpected err for different-basis session: {err}"
        );
        let mut bad_basis_aad = valid_aad;
        bad_basis_aad[20] ^= 0x01;
        let f_bad_basis = reseal_frame(&cli, &bad_basis_aad, &valid_pt);
        let err = srv.verify_and_unpack(&f_bad_basis).unwrap_err();
        assert!(err.contains("basis_id mismatch"), "{err}");

        // 10. Wrong session_id (resealed header mismatch)
        let mut bad_sid_aad = valid_aad;
        bad_sid_aad[6] ^= 0x01;
        let f_bad_sid = reseal_frame(&cli, &bad_sid_aad, &valid_pt);
        let err = srv.verify_and_unpack(&f_bad_sid).unwrap_err();
        assert!(err.contains("session_id mismatch"), "{err}");

        // 11. seq == 0 rejected even with valid AEAD tag
        let mut seq0_aad = valid_aad;
        seq0_aad[12..20].copy_from_slice(&0u64.to_le_bytes());
        let f_seq0 = reseal_frame(&cli, &seq0_aad, &valid_pt);
        let err = srv.verify_and_unpack(&f_seq0).unwrap_err();
        assert!(err.contains("seq=0"), "{err}");

        // 12. send_seq == (1<<48) - 1 boundary and exhaustion
        cli.send_seq = SEQ48_MASK - 1;
        let f_max_seq = cli.pack_frame(&thought).unwrap();
        assert_eq!(cli.send_seq, SEQ48_MASK);
        let u_max = srv.verify_and_unpack(&f_max_seq).unwrap();
        assert_eq!((u_max.epoch, u_max.seq), (0, SEQ48_MASK));
        let err = cli.pack_frame(&thought).unwrap_err();
        assert!(err.contains("send_seq exhausted"), "{err}");
        assert_eq!(cli.send_seq, SEQ48_MASK);

        // 13. epoch == 65535 (u16::MAX) + combined (epoch=65535, seq=(1<<48)-1) + rotate exhaustion
        cli.epoch = u16::MAX - 1;
        srv.epoch = u16::MAX - 1;
        assert_eq!(cli.rotate().unwrap(), u16::MAX);
        assert_eq!(srv.rotate().unwrap(), u16::MAX);
        assert_eq!(cli.send_seq, 0);
        let f_ep_max = cli.pack_frame(&thought).unwrap();
        let u_ep_max = srv.verify_and_unpack(&f_ep_max).unwrap();
        assert_eq!((u_ep_max.epoch, u_ep_max.seq), (u16::MAX, 1));

        cli.send_seq = SEQ48_MASK - 1;
        let f_u64_max = cli.pack_frame(&thought).unwrap();
        let u_u64_max = srv.verify_and_unpack(&f_u64_max).unwrap();
        assert_eq!((u_u64_max.epoch, u_u64_max.seq), (u16::MAX, SEQ48_MASK));
        assert!(cli.pack_frame(&thought).unwrap_err().contains("send_seq exhausted"));

        let err = cli.rotate().unwrap_err();
        assert!(err.contains("epoch exhausted"), "{err}");
        assert_eq!(cli.epoch, u16::MAX);
        assert_eq!(cli.send_seq, SEQ48_MASK);
    }

    #[test]
    fn test_ntp04_counter_state_mac_rejects_tamper_and_missing_mac() {
        let (c_nonce, s_nonce, c_priv, s_priv) = ref_keys();
        let c_pub = x25519_public_key(&c_priv);
        let s_pub = x25519_public_key(&s_priv);
        let psk = b"test-counter-mac-psk";
        let (mut cli, _) = Ntp04Session::from_handshake(Role::Client, &c_priv, &s_pub, &c_nonce, &s_nonce, DEFAULT_BASIS_DESCRIPTOR, psk).unwrap();
        let (mut srv, _) = Ntp04Session::from_handshake(Role::Server, &s_priv, &c_pub, &c_nonce, &s_nonce, DEFAULT_BASIS_DESCRIPTOR, psk).unwrap();
        let thought: Vec<f64> = (0..64).map(|i| (i as f64 * 0.11).cos()).collect();
        let frame = cli.pack_frame(&thought).unwrap();
        srv.verify_and_unpack(&frame).unwrap();

        let dir = std::env::temp_dir().join(format!("ntp04_mac_test_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("state.json");
        srv.save_counter_state(&path).unwrap();
        let good = fs::read_to_string(&path).unwrap();
        assert!(good.contains("mac_hex"));
        fs::write(&path, good.replace("\"recv_highest\":1", "\"recv_highest\":0")).unwrap();
        let (mut srv2, _) = Ntp04Session::from_handshake(Role::Server, &s_priv, &c_pub, &c_nonce, &s_nonce, DEFAULT_BASIS_DESCRIPTOR, psk).unwrap();
        assert!(srv2.load_counter_state(&path).unwrap_err().contains("MAC"));
        let no_mac = good.split(",\"mac_hex\"").next().unwrap().to_string() + "}\n";
        fs::write(&path, no_mac).unwrap();
        assert!(srv2.load_counter_state(&path).unwrap_err().contains("mac_hex"));
        let _ = fs::remove_dir_all(&dir);
    }


    #[test]
    fn full_session_state_roundtrips_restores_replay_and_rejects_tamper() {
        let (c_nonce, s_nonce, c_priv, s_priv) = ref_keys();
        let c_pub = x25519_public_key(&c_priv);
        let s_pub = x25519_public_key(&s_priv);
        let psk = b"test-session-state-psk";
        let (mut cli, _) = Ntp04Session::from_handshake(
            Role::Client, &c_priv, &s_pub, &c_nonce, &s_nonce, DEFAULT_BASIS_DESCRIPTOR, psk,
        )
        .unwrap();
        let (mut srv, _) = Ntp04Session::from_handshake(
            Role::Server, &s_priv, &c_pub, &c_nonce, &s_nonce, DEFAULT_BASIS_DESCRIPTOR, psk,
        )
        .unwrap();
        let thought: Vec<f64> = (0..64).map(|i| (i as f64 * 0.07).sin()).collect();
        let f1 = cli.pack_frame(&thought).unwrap();
        srv.verify_and_unpack(&f1).unwrap();
        let s2c_1 = srv.pack_frame(&thought).unwrap();
        cli.verify_and_unpack(&s2c_1).unwrap();

        let dir = std::env::temp_dir().join(format!("ntp04_full_session_test_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("sess.bin");
        srv.save_session_state(&path, "sess-a").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(fs::metadata(&path).unwrap().permissions().mode() & 0o777, 0o600);
        }

        // Restored server keeps counters/keys and rejects replay of f1 while accepting f2.
        let mut srv2 = Ntp04Session::load_session_state(&path, "sess-a").unwrap();
        assert_eq!(srv2.role, Role::Server);
        assert_eq!(srv2.session_id, srv.session_id);
        assert_eq!(srv2.basis_id, srv.basis_id);
        assert_eq!(srv2.auth_mode, srv.auth_mode);
        assert_eq!(srv2.epoch, srv.epoch);
        assert_eq!(srv2.send_seq, srv.send_seq);
        assert_eq!(srv2.recv_window.highest_seq, srv.recv_window.highest_seq);
        assert_eq!(srv2.recv_window.bitmap, srv.recv_window.bitmap);
        assert_eq!(srv2.recv_window.initialized, srv.recv_window.initialized);
        assert!(srv2.verify_and_unpack(&f1).is_err());
        let f2 = cli.pack_frame(&thought).unwrap();
        srv2.verify_and_unpack(&f2).unwrap();
        let s2c_2 = srv2.pack_frame(&thought).unwrap();
        cli.verify_and_unpack(&s2c_2).unwrap();

        // Wrong label, corrupt byte, truncation, and trailing bytes are rejected.
        assert!(Ntp04Session::load_session_state(&path, "sess-b").is_err());
        let good = fs::read(&path).unwrap();
        let mut bad = good.clone();
        bad[20] ^= 1;
        fs::write(&path, &bad).unwrap();
        assert!(Ntp04Session::load_session_state(&path, "sess-a").err().unwrap().contains("MAC"));
        fs::write(&path, &good[..good.len() - 1]).unwrap();
        assert!(Ntp04Session::load_session_state(&path, "sess-a").is_err());
        let mut trailing = good.clone();
        trailing.push(0);
        fs::write(&path, &trailing).unwrap();
        assert!(Ntp04Session::load_session_state(&path, "sess-a").is_err());

        // Client side state also round-trips and preserves its role/directions.
        let cpath = dir.join("cli.bin");
        cli.save_session_state(&cpath, "sess-a").unwrap();
        let cli2 = Ntp04Session::load_session_state(&cpath, "sess-a").unwrap();
        assert_eq!(cli2.role, Role::Client);
        assert_eq!(cli2.send_seq, cli.send_seq);
        assert_eq!(cli2.recv_window.highest_seq, cli.recv_window.highest_seq);
        let mut cli_restored = Ntp04Session::load_session_state(&cpath, "sess-a").unwrap();
        let f4 = cli_restored.pack_frame(&thought).unwrap();
        srv2.verify_and_unpack(&f4).unwrap();
        let _ = fs::remove_dir_all(&dir);
    }

}
