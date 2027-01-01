//! Opt-in post-quantum hybrid handshake helpers (X25519 + ML-KEM-768).
//!
//! These helpers exchange ML-KEM-768 encapsulation material alongside the v0.4 X25519
//! handshake, combine both shared secrets in the session KDF, and return a normal
//! `Ntp04Session` whose directional AEAD keys work for both v0.4 (`0x05`) and v0.5 (`0x06`)
//! frames. The message codecs are fixed-length and bounded. Wire/HTTP negotiation of this
//! extension is deliberately separate from the frozen v0.4/v0.5 frame versions.

use ml_kem::kem::{Decapsulate, Encapsulate, KeyExport, Kem};
use ml_kem::ml_kem_768::{Ciphertext, DecapsulationKey, EncapsulationKey};
use ml_kem::{MlKem768, Seed};

use crate::ntp_v02::compute_basis_id;
use crate::ntp_v04::{derive_hybrid_session, HandshakeTranscript, Ntp04Session, Role};
use crate::x25519::{os_random_32, x25519_diffie_hellman, x25519_public_key, zeroize_bytes};

pub const PQ_MLKEM768_EK_BYTES: usize = 1184;
pub const PQ_MLKEM768_CT_BYTES: usize = 1088;
pub const PQ_MLKEM768_SEED_BYTES: usize = 64;
pub const PQ_CLIENT_OFFER_BYTES: usize = 32 + 32 + PQ_MLKEM768_CT_BYTES;
pub const PQ_SERVER_REPLY_BYTES: usize = 32 + 32 + 32;

/// Long-lived server PQ prekey: ML-KEM-768 decapsulation seed and encoded public key.
#[derive(Clone)]
pub struct PqHybridServerPrekey {
    mlkem_seed: [u8; PQ_MLKEM768_SEED_BYTES],
    mlkem_public: Vec<u8>,
}

impl PqHybridServerPrekey {
    /// Generate a fresh ML-KEM-768 prekey using OS randomness.
    pub fn generate() -> Result<Self, String> {
        let (dk, _ek) = MlKem768::generate_keypair();
        let seed_arr = dk.to_bytes();
        let mut seed = [0u8; PQ_MLKEM768_SEED_BYTES];
        seed.copy_from_slice(seed_arr.as_slice());
        Self::from_seed(&seed)
    }

    /// Deterministically construct a prekey from a 64-byte ML-KEM seed.
    pub fn from_seed(seed: &[u8; PQ_MLKEM768_SEED_BYTES]) -> Result<Self, String> {
        let mut seed_arr = Seed::default();
        seed_arr.copy_from_slice(seed);
        let dk = DecapsulationKey::from_seed(seed_arr);
        let ek = dk.encapsulation_key().to_bytes();
        let mlkem_public = ek.as_slice().to_vec();
        if mlkem_public.len() != PQ_MLKEM768_EK_BYTES {
            return Err("unexpected ML-KEM-768 public key length".to_string());
        }
        Ok(Self { mlkem_seed: *seed, mlkem_public })
    }

    pub fn mlkem_public_bytes(&self) -> &[u8] {
        &self.mlkem_public
    }
}

impl Drop for PqHybridServerPrekey {
    fn drop(&mut self) {
        zeroize_bytes(&mut self.mlkem_seed);
    }
}

impl std::fmt::Debug for PqHybridServerPrekey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PqHybridServerPrekey")
            .field("mlkem_public_len", &self.mlkem_public.len())
            .finish_non_exhaustive()
    }
}

/// Client's first message: ephemeral X25519 public key, nonce, ML-KEM-768 ciphertext.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PqHybridClientOffer {
    pub c_pub: [u8; 32],
    pub c_nonce: [u8; 32],
    pub mlkem_ct: Vec<u8>,
}

impl PqHybridClientOffer {
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(PQ_CLIENT_OFFER_BYTES);
        out.extend_from_slice(&self.c_pub);
        out.extend_from_slice(&self.c_nonce);
        out.extend_from_slice(&self.mlkem_ct);
        out
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self, String> {
        if bytes.len() != PQ_CLIENT_OFFER_BYTES {
            return Err(format!("PQ client offer length {} != {PQ_CLIENT_OFFER_BYTES}", bytes.len()));
        }
        let mut c_pub = [0u8; 32];
        let mut c_nonce = [0u8; 32];
        c_pub.copy_from_slice(&bytes[..32]);
        c_nonce.copy_from_slice(&bytes[32..64]);
        Ok(Self {
            c_pub,
            c_nonce,
            mlkem_ct: bytes[64..].to_vec(),
        })
    }
}

/// Server's reply: ephemeral X25519 public key, nonce, and server confirmation HMAC.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PqHybridServerReply {
    pub s_pub: [u8; 32],
    pub s_nonce: [u8; 32],
    pub s_confirm: [u8; 32],
}

impl PqHybridServerReply {
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(PQ_SERVER_REPLY_BYTES);
        out.extend_from_slice(&self.s_pub);
        out.extend_from_slice(&self.s_nonce);
        out.extend_from_slice(&self.s_confirm);
        out
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self, String> {
        if bytes.len() != PQ_SERVER_REPLY_BYTES {
            return Err(format!("PQ server reply length {} != {PQ_SERVER_REPLY_BYTES}", bytes.len()));
        }
        let mut s_pub = [0u8; 32];
        let mut s_nonce = [0u8; 32];
        let mut s_confirm = [0u8; 32];
        s_pub.copy_from_slice(&bytes[..32]);
        s_nonce.copy_from_slice(&bytes[32..64]);
        s_confirm.copy_from_slice(&bytes[64..96]);
        Ok(Self { s_pub, s_nonce, s_confirm })
    }
}

/// Client-side secret state retained between offer and server reply.
pub struct PqHybridClientState {
    client_x25519_priv: [u8; 32],
    mlkem_shared: [u8; 32],
    c_pub: [u8; 32],
    c_nonce: [u8; 32],
    mlkem_ek: Vec<u8>,
    mlkem_ct: Vec<u8>,
}

impl Drop for PqHybridClientState {
    fn drop(&mut self) {
        zeroize_bytes(&mut self.client_x25519_priv);
        zeroize_bytes(&mut self.mlkem_shared);
    }
}

/// Build a PQ hybrid client offer to a server ML-KEM prekey and X25519 public key.
pub fn client_hybrid_offer(
    server_mlkem_ek: &[u8],
    client_x25519_priv: &[u8; 32],
    c_nonce: &[u8; 32],
) -> Result<(PqHybridClientOffer, PqHybridClientState), String> {
    if server_mlkem_ek.len() != PQ_MLKEM768_EK_BYTES {
        return Err(format!(
            "ML-KEM-768 server public key length {} != {PQ_MLKEM768_EK_BYTES}",
            server_mlkem_ek.len()
        ));
    }
    let c_pub = x25519_public_key(client_x25519_priv);
    let mut ek_arr = ml_kem::kem::Key::<EncapsulationKey>::default();
    ek_arr.copy_from_slice(server_mlkem_ek);
    let ek = EncapsulationKey::new(&ek_arr).map_err(|_| "invalid ML-KEM-768 server public key".to_string())?;
    let (ct, shared) = ek.encapsulate();
    let mut mlkem_shared = [0u8; 32];
    mlkem_shared.copy_from_slice(shared.as_slice());
    let mlkem_ct = ct.as_slice().to_vec();
    if mlkem_ct.len() != PQ_MLKEM768_CT_BYTES {
        return Err("unexpected ML-KEM-768 ciphertext length".to_string());
    }
    let offer = PqHybridClientOffer { c_pub, c_nonce: *c_nonce, mlkem_ct: mlkem_ct.clone() };
    let state = PqHybridClientState {
        client_x25519_priv: *client_x25519_priv,
        mlkem_shared,
        c_pub,
        c_nonce: *c_nonce,
        mlkem_ek: server_mlkem_ek.to_vec(),
        mlkem_ct,
    };
    Ok((offer, state))
}

/// Server accepts a client hybrid offer, derives its session, and returns the server reply.
pub fn server_accept_hybrid_offer(
    prekey: &PqHybridServerPrekey,
    offer: &PqHybridClientOffer,
    basis_descriptor: &[u8],
    psk: &[u8],
) -> Result<(Ntp04Session, PqHybridServerReply, HandshakeTranscript), String> {
    if psk.is_empty() {
        return Err("PQ hybrid handshake refuses empty PSK (auth_mode=0x00)".to_string());
    }
    if offer.mlkem_ct.len() != PQ_MLKEM768_CT_BYTES {
        return Err(format!("PQ ML-KEM ciphertext length {} != {PQ_MLKEM768_CT_BYTES}", offer.mlkem_ct.len()));
    }
    let mut server_priv = os_random_32()?;
    let s_pub = x25519_public_key(&server_priv);
    let s_nonce = os_random_32()?;
    let mut dh_shared = x25519_diffie_hellman(&server_priv, &offer.c_pub)?;
    zeroize_bytes(&mut server_priv);
    let mut seed_arr = Seed::default();
    seed_arr.copy_from_slice(&prekey.mlkem_seed);
    let dk = DecapsulationKey::from_seed(seed_arr);
    let mut ct = Ciphertext::default();
    ct.copy_from_slice(&offer.mlkem_ct);
    let shared = dk.decapsulate(&ct);
    let mut mlkem_shared = [0u8; 32];
    mlkem_shared.copy_from_slice(shared.as_slice());
    let basis_id = compute_basis_id(basis_descriptor);
    let (sess, tr) = derive_hybrid_session(
        Role::Server,
        &dh_shared,
        &mlkem_shared,
        psk,
        basis_id,
        &offer.c_pub,
        &s_pub,
        &offer.c_nonce,
        &s_nonce,
        &prekey.mlkem_public,
        &offer.mlkem_ct,
    );
    let reply = PqHybridServerReply { s_pub, s_nonce, s_confirm: tr.s_confirm };
    zeroize_bytes(&mut dh_shared);
    zeroize_bytes(&mut mlkem_shared);
    Ok((sess, reply, tr))
}

/// Client finishes the hybrid handshake from the server reply and verifies `s_confirm`.
pub fn client_hybrid_finish(
    state: &PqHybridClientState,
    reply: &PqHybridServerReply,
    basis_descriptor: &[u8],
    psk: &[u8],
) -> Result<(Ntp04Session, HandshakeTranscript), String> {
    if psk.is_empty() {
        return Err("PQ hybrid handshake refuses empty PSK (auth_mode=0x00)".to_string());
    }
    let basis_id = compute_basis_id(basis_descriptor);
    let mut dh_shared = x25519_diffie_hellman(&state.client_x25519_priv, &reply.s_pub)?;
    let (sess, tr) = derive_hybrid_session(
        Role::Client,
        &dh_shared,
        &state.mlkem_shared,
        psk,
        basis_id,
        &state.c_pub,
        &reply.s_pub,
        &state.c_nonce,
        &reply.s_nonce,
        &state.mlkem_ek,
        &state.mlkem_ct,
    );
    zeroize_bytes(&mut dh_shared);
    Ntp04Session::verify_peer_confirm(&tr.s_confirm, &reply.s_confirm)?;
    Ok((sess, tr))
}



// ---------------------------------------------------------------------------
// Signed PQ prekey bundles (ML-DSA-65) and prekey lifecycle management
// ---------------------------------------------------------------------------

use ml_dsa::{
    EncodedSignature as MlDsaEncodedSignature, EncodedVerifyingKey as MlDsaEncodedVerifyingKey,
    Keypair as MlDsaKeypair, MlDsa65, Signature as MlDsaSignature, Signer as MlDsaSigner,
    SigningKey as MlDsaSigningKey, Verifier as MlDsaVerifier,
    VerifyingKey as MlDsaVerifyingKey,
};

use crate::ntp_v02::sha256;

pub const PQ_MLDSA65_SEED_BYTES: usize = 32;
pub const PQ_MLDSA65_VK_BYTES: usize = 1952;
pub const PQ_MLDSA65_SIG_BYTES: usize = 3309;
pub const PQ_PREKEY_BUNDLE_VERSION: u8 = 1;
pub const PQ_PREKEY_SIGNATURE_DOMAIN: &[u8] = b"NTP-PQ-Prekey-Bundle-v1";
pub const PQ_PREKEY_BUNDLE_BYTES: usize = 1
    + 8
    + 8
    + 8
    + PQ_MLKEM768_EK_BYTES
    + PQ_MLDSA65_VK_BYTES
    + PQ_MLDSA65_SIG_BYTES;
pub const PQ_PREKEY_DEFAULT_TTL_SECS: u64 = 3600;
pub const PQ_PREKEY_MAX_TTL_SECS: u64 = 7 * 24 * 3600;
pub const PQ_PREKEY_STATE_MAGIC: &[u8; 4] = b"NQP1";
pub const PQ_PREKEY_STATE_VERSION: u8 = 1;
pub const PQ_PREKEY_STATE_BYTES: usize = 4
    + 1
    + PQ_MLDSA65_SEED_BYTES
    + PQ_MLKEM768_SEED_BYTES
    + 8
    + 8
    + 8
    + 8
    + 8
    + 32;

fn ct_eq_32(a: &[u8; 32], b: &[u8; 32]) -> bool {
    let mut diff = 0u8;
    for i in 0..32 {
        diff |= a[i] ^ b[i];
    }
    diff == 0
}

/// SHA-256 fingerprint of an encoded ML-DSA-65 signing public key.
pub fn pq_signing_key_fingerprint(vk_bytes: &[u8]) -> [u8; 32] {
    let mut buf = Vec::with_capacity(PQ_PREKEY_SIGNATURE_DOMAIN.len() + 3 + vk_bytes.len());
    buf.extend_from_slice(PQ_PREKEY_SIGNATURE_DOMAIN);
    buf.extend_from_slice(b"-vk");
    buf.extend_from_slice(vk_bytes);
    sha256(&buf)
}

/// Long-lived ML-DSA-65 prekey signing identity (secret seed is zeroized on drop).
#[derive(Clone)]
pub struct PqHybridPrekeySigner {
    seed: [u8; PQ_MLDSA65_SEED_BYTES],
    verifying_key: Vec<u8>,
}

impl PqHybridPrekeySigner {
    /// Generate a fresh ML-DSA-65 signing identity using OS randomness.
    pub fn generate() -> Result<Self, String> {
        let mut seed = os_random_32()?;
        let signer = Self::from_seed(&seed);
        zeroize_bytes(&mut seed);
        signer
    }

    /// Deterministically construct a signing identity from a 32-byte ML-DSA-65 seed.
    pub fn from_seed(seed: &[u8; PQ_MLDSA65_SEED_BYTES]) -> Result<Self, String> {
        let mut seed_arr = ml_dsa::Seed::default();
        seed_arr.copy_from_slice(seed);
        let sk = MlDsaSigningKey::<MlDsa65>::from_seed(&seed_arr);
        let vk = sk.verifying_key().encode();
        let vk_bytes = vk.as_slice().to_vec();
        if vk_bytes.len() != PQ_MLDSA65_VK_BYTES {
            return Err("unexpected ML-DSA-65 public key length".to_string());
        }
        Ok(Self { seed: *seed, verifying_key: vk_bytes })
    }

    pub fn verifying_key_bytes(&self) -> &[u8] {
        &self.verifying_key
    }

    pub fn fingerprint(&self) -> [u8; 32] {
        pq_signing_key_fingerprint(&self.verifying_key)
    }

    fn signing_key(&self) -> MlDsaSigningKey<MlDsa65> {
        let mut seed_arr = ml_dsa::Seed::default();
        seed_arr.copy_from_slice(&self.seed);
        MlDsaSigningKey::<MlDsa65>::from_seed(&seed_arr)
    }

    /// Sign a prekey bundle binding (version, prekey_id, validity window, ML-KEM EK).
    pub fn sign_prekey(
        &self,
        prekey: &PqHybridServerPrekey,
        prekey_id: u64,
        issued_unix: u64,
        expires_unix: u64,
    ) -> Result<PqPrekeyBundle, String> {
        if expires_unix <= issued_unix {
            return Err("prekey expiry must be after issue time".to_string());
        }
        if expires_unix - issued_unix > PQ_PREKEY_MAX_TTL_SECS {
            return Err(format!(
                "prekey TTL {} exceeds maximum {PQ_PREKEY_MAX_TTL_SECS} seconds",
                expires_unix - issued_unix
            ));
        }
        let mlkem_ek = prekey.mlkem_public_bytes().to_vec();
        if mlkem_ek.len() != PQ_MLKEM768_EK_BYTES {
            return Err("unexpected ML-KEM-768 public key length".to_string());
        }
        let mut bundle = PqPrekeyBundle {
            version: PQ_PREKEY_BUNDLE_VERSION,
            prekey_id,
            issued_unix,
            expires_unix,
            mlkem_ek,
            signing_public_key: self.verifying_key.clone(),
            signature: Vec::new(),
        };
        let payload = bundle.signing_payload();
        let sk = self.signing_key();
        let sig = sk
            .try_sign(&payload)
            .map_err(|_| "ML-DSA-65 prekey signing failed".to_string())?;
        let sig_bytes = sig.encode();
        bundle.signature = sig_bytes.as_slice().to_vec();
        if bundle.signature.len() != PQ_MLDSA65_SIG_BYTES {
            return Err("unexpected ML-DSA-65 signature length".to_string());
        }
        Ok(bundle)
    }
}

impl Drop for PqHybridPrekeySigner {
    fn drop(&mut self) {
        zeroize_bytes(&mut self.seed);
    }
}

impl std::fmt::Debug for PqHybridPrekeySigner {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PqHybridPrekeySigner")
            .field("verifying_key_len", &self.verifying_key.len())
            .field("fingerprint", &hex_encode_local(&self.fingerprint()))
            .finish_non_exhaustive()
    }
}

fn hex_encode_local(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

/// ML-DSA-65-signed ML-KEM-768 prekey bundle with explicit validity window.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PqPrekeyBundle {
    pub version: u8,
    pub prekey_id: u64,
    pub issued_unix: u64,
    pub expires_unix: u64,
    pub mlkem_ek: Vec<u8>,
    pub signing_public_key: Vec<u8>,
    pub signature: Vec<u8>,
}

impl PqPrekeyBundle {
    /// Canonical domain-separated byte string covered by the ML-DSA-65 signature.
    pub fn signing_payload(&self) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(PQ_PREKEY_SIGNATURE_DOMAIN);
        out.push(self.version);
        out.extend_from_slice(&self.prekey_id.to_le_bytes());
        out.extend_from_slice(&self.issued_unix.to_le_bytes());
        out.extend_from_slice(&self.expires_unix.to_le_bytes());
        out.extend_from_slice(&(self.mlkem_ek.len() as u32).to_le_bytes());
        out.extend_from_slice(&self.mlkem_ek);
        out.extend_from_slice(&(self.signing_public_key.len() as u32).to_le_bytes());
        out.extend_from_slice(&self.signing_public_key);
        out
    }

    fn validate_lengths(&self) -> Result<(), String> {
        if self.mlkem_ek.len() != PQ_MLKEM768_EK_BYTES {
            return Err(format!(
                "prekey ML-KEM EK length {} != {PQ_MLKEM768_EK_BYTES}",
                self.mlkem_ek.len()
            ));
        }
        if self.signing_public_key.len() != PQ_MLDSA65_VK_BYTES {
            return Err(format!(
                "prekey ML-DSA vk length {} != {PQ_MLDSA65_VK_BYTES}",
                self.signing_public_key.len()
            ));
        }
        if self.signature.len() != PQ_MLDSA65_SIG_BYTES {
            return Err(format!(
                "prekey ML-DSA signature length {} != {PQ_MLDSA65_SIG_BYTES}",
                self.signature.len()
            ));
        }
        if self.version != PQ_PREKEY_BUNDLE_VERSION {
            return Err(format!("unsupported prekey bundle version {}", self.version));
        }
        if self.expires_unix <= self.issued_unix {
            return Err("prekey expiry must be after issue time".to_string());
        }
        if self.expires_unix - self.issued_unix > PQ_PREKEY_MAX_TTL_SECS {
            return Err(format!(
                "prekey TTL {} exceeds maximum {PQ_PREKEY_MAX_TTL_SECS} seconds",
                self.expires_unix - self.issued_unix
            ));
        }
        Ok(())
    }

    /// Fixed-size canonical binary encoding (`PQ_PREKEY_BUNDLE_BYTES` = 6470 bytes).
    pub fn to_bytes(&self) -> Result<Vec<u8>, String> {
        self.validate_lengths()?;
        let mut out = Vec::with_capacity(PQ_PREKEY_BUNDLE_BYTES);
        out.push(self.version);
        out.extend_from_slice(&self.prekey_id.to_le_bytes());
        out.extend_from_slice(&self.issued_unix.to_le_bytes());
        out.extend_from_slice(&self.expires_unix.to_le_bytes());
        out.extend_from_slice(&self.mlkem_ek);
        out.extend_from_slice(&self.signing_public_key);
        out.extend_from_slice(&self.signature);
        if out.len() != PQ_PREKEY_BUNDLE_BYTES {
            return Err("internal prekey bundle encoding length mismatch".to_string());
        }
        Ok(out)
    }

    /// Strict fixed-length decode; rejects any length other than `PQ_PREKEY_BUNDLE_BYTES`.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, String> {
        if bytes.len() != PQ_PREKEY_BUNDLE_BYTES {
            return Err(format!(
                "prekey bundle length {} != {PQ_PREKEY_BUNDLE_BYTES}",
                bytes.len()
            ));
        }
        let mut off = 0usize;
        let version = bytes[off];
        off += 1;
        let prekey_id = u64::from_le_bytes(bytes[off..off + 8].try_into().unwrap());
        off += 8;
        let issued_unix = u64::from_le_bytes(bytes[off..off + 8].try_into().unwrap());
        off += 8;
        let expires_unix = u64::from_le_bytes(bytes[off..off + 8].try_into().unwrap());
        off += 8;
        let mlkem_ek = bytes[off..off + PQ_MLKEM768_EK_BYTES].to_vec();
        off += PQ_MLKEM768_EK_BYTES;
        let signing_public_key = bytes[off..off + PQ_MLDSA65_VK_BYTES].to_vec();
        off += PQ_MLDSA65_VK_BYTES;
        let signature = bytes[off..off + PQ_MLDSA65_SIG_BYTES].to_vec();
        off += PQ_MLDSA65_SIG_BYTES;
        if off != bytes.len() {
            return Err("prekey bundle decode did not consume all bytes".to_string());
        }
        let bundle = Self {
            version,
            prekey_id,
            issued_unix,
            expires_unix,
            mlkem_ek,
            signing_public_key,
            signature,
        };
        bundle.validate_lengths()?;
        Ok(bundle)
    }

    pub fn signing_key_fingerprint(&self) -> [u8; 32] {
        pq_signing_key_fingerprint(&self.signing_public_key)
    }

    pub fn bundle_fingerprint(&self) -> Result<[u8; 32], String> {
        Ok(sha256(&self.to_bytes()?))
    }

    /// Verify the ML-DSA-65 signature over the canonical bundle payload only.
    pub fn verify_signature(&self) -> Result<(), String> {
        self.validate_lengths()?;
        let vk_arr = MlDsaEncodedVerifyingKey::<MlDsa65>::try_from(self.signing_public_key.as_slice())
            .map_err(|_| "invalid ML-DSA-65 verifying key encoding".to_string())?;
        let vk = MlDsaVerifyingKey::<MlDsa65>::decode(&vk_arr);
        let sig_arr = MlDsaEncodedSignature::<MlDsa65>::try_from(self.signature.as_slice())
            .map_err(|_| "invalid ML-DSA-65 signature encoding".to_string())?;
        let sig = MlDsaSignature::<MlDsa65>::decode(&sig_arr)
            .ok_or_else(|| "invalid ML-DSA-65 signature".to_string())?;
        let payload = self.signing_payload();
        vk.verify(&payload, &sig)
            .map_err(|_| "ML-DSA-65 prekey signature verification failed".to_string())
    }

    /// Verify signature, version, lengths, validity window, and optional pinned signing-key fingerprint.
    pub fn verify_at(
        &self,
        now_unix: u64,
        pinned_signing_key_fingerprint: Option<[u8; 32]>,
    ) -> Result<(), String> {
        self.validate_lengths()?;
        if now_unix < self.issued_unix {
            return Err("prekey bundle is not yet valid".to_string());
        }
        if now_unix >= self.expires_unix {
            return Err("prekey bundle is expired".to_string());
        }
        if let Some(pin) = pinned_signing_key_fingerprint {
            if !ct_eq_32(&pin, &self.signing_key_fingerprint()) {
                return Err("prekey signing key does not match pinned fingerprint".to_string());
            }
        }
        self.verify_signature()
    }
}

/// Client helper: verify a signed prekey bundle (with optional pinned signing-key fingerprint)
/// before encapsulating to its ML-KEM-768 key.
pub fn client_hybrid_offer_from_bundle(
    bundle: &PqPrekeyBundle,
    now_unix: u64,
    pinned_signing_key_fingerprint: Option<[u8; 32]>,
    client_x25519_priv: &[u8; 32],
    c_nonce: &[u8; 32],
) -> Result<(PqHybridClientOffer, PqHybridClientState), String> {
    bundle.verify_at(now_unix, pinned_signing_key_fingerprint)?;
    client_hybrid_offer(&bundle.mlkem_ek, client_x25519_priv, c_nonce)
}

/// Server-side prekey lifecycle: one long-lived ML-DSA signing identity, rotating
/// ML-KEM prekeys with signed validity windows and rejection of stale prekey IDs.
pub struct PqHybridPrekeyManager {
    signer: PqHybridPrekeySigner,
    prekey: PqHybridServerPrekey,
    bundle: PqPrekeyBundle,
    next_prekey_id: u64,
    ttl_secs: u64,
}

impl std::fmt::Debug for PqHybridPrekeyManager {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PqHybridPrekeyManager")
            .field("prekey_id", &self.bundle.prekey_id)
            .field("next_prekey_id", &self.next_prekey_id)
            .field("ttl_secs", &self.ttl_secs)
            .field("issued_unix", &self.bundle.issued_unix)
            .field("expires_unix", &self.bundle.expires_unix)
            .field("signing_key_fingerprint", &hex_encode_local(&self.signer.fingerprint()))
            .finish_non_exhaustive()
    }
}

impl PqHybridPrekeyManager {
    /// Create a manager with a fresh signing identity and prekey ID 1.
    pub fn new(ttl_secs: u64, now_unix: u64) -> Result<Self, String> {
        if ttl_secs == 0 || ttl_secs > PQ_PREKEY_MAX_TTL_SECS {
            return Err(format!(
                "prekey TTL {ttl_secs} must be in 1..={PQ_PREKEY_MAX_TTL_SECS} seconds"
            ));
        }
        let signer = PqHybridPrekeySigner::generate()?;
        let prekey = PqHybridServerPrekey::generate()?;
        let prekey_id = 1u64;
        let bundle = signer.sign_prekey(&prekey, prekey_id, now_unix, now_unix + ttl_secs)?;
        Ok(Self {
            signer,
            prekey,
            bundle,
            next_prekey_id: prekey_id + 1,
            ttl_secs,
        })
    }

    /// Create a manager from a deterministic signing seed (for tests / fixed deployments).
    pub fn new_with_signer_seed(
        signer_seed: &[u8; PQ_MLDSA65_SEED_BYTES],
        ttl_secs: u64,
        now_unix: u64,
    ) -> Result<Self, String> {
        if ttl_secs == 0 || ttl_secs > PQ_PREKEY_MAX_TTL_SECS {
            return Err(format!(
                "prekey TTL {ttl_secs} must be in 1..={PQ_PREKEY_MAX_TTL_SECS} seconds"
            ));
        }
        let signer = PqHybridPrekeySigner::from_seed(signer_seed)?;
        let prekey = PqHybridServerPrekey::generate()?;
        let prekey_id = 1u64;
        let bundle = signer.sign_prekey(&prekey, prekey_id, now_unix, now_unix + ttl_secs)?;
        Ok(Self {
            signer,
            prekey,
            bundle,
            next_prekey_id: prekey_id + 1,
            ttl_secs,
        })
    }

    pub fn active_bundle(&self) -> &PqPrekeyBundle {
        &self.bundle
    }

    pub fn active_prekey(&self) -> &PqHybridServerPrekey {
        &self.prekey
    }

    pub fn signing_key_fingerprint(&self) -> [u8; 32] {
        self.signer.fingerprint()
    }

    pub fn ttl_secs(&self) -> u64 {
        self.ttl_secs
    }

    pub fn is_expired(&self, now_unix: u64) -> bool {
        now_unix >= self.bundle.expires_unix
    }

    /// Rotate the active ML-KEM prekey (keeping the signing identity), returning the new ID.
    pub fn rotate(&mut self, now_unix: u64) -> Result<u64, String> {
        let new_id = self.next_prekey_id;
        let next_id = new_id
            .checked_add(1)
            .ok_or_else(|| "prekey_id exhausted".to_string())?;
        let new_prekey = PqHybridServerPrekey::generate()?;
        let new_bundle = self
            .signer
            .sign_prekey(&new_prekey, new_id, now_unix, now_unix + self.ttl_secs)?;
        self.prekey = new_prekey;
        self.bundle = new_bundle;
        self.next_prekey_id = next_id;
        Ok(new_id)
    }

    /// Rotate only if the active prekey has expired; returns `true` when rotated.
    pub fn ensure_fresh(&mut self, now_unix: u64) -> Result<bool, String> {
        if self.is_expired(now_unix) {
            self.rotate(now_unix)?;
            Ok(true)
        } else {
            Ok(false)
        }
    }

    /// Revoke the active prekey (must match `expected_prekey_id`) and rotate to a fresh one.
    /// Returns `(revoked_prekey_id, new_prekey_id)`. Established sessions are not affected.
    pub fn revoke_and_rotate(
        &mut self,
        expected_prekey_id: u64,
        now_unix: u64,
    ) -> Result<(u64, u64), String> {
        if expected_prekey_id != self.bundle.prekey_id {
            return Err(format!(
                "prekey_id {expected_prekey_id} does not match active prekey {}",
                self.bundle.prekey_id
            ));
        }
        let revoked = self.bundle.prekey_id;
        let new_id = self.rotate(now_unix)?;
        Ok((revoked, new_id))
    }

    /// Accept a hybrid offer only against the active, unexpired prekey ID.
    pub fn accept_offer(
        &self,
        prekey_id: u64,
        offer: &PqHybridClientOffer,
        basis_descriptor: &[u8],
        psk: &[u8],
        now_unix: u64,
    ) -> Result<(Ntp04Session, PqHybridServerReply, HandshakeTranscript), String> {
        if self.is_expired(now_unix) {
            return Err("active prekey is expired".to_string());
        }
        if prekey_id != self.bundle.prekey_id {
            return Err(format!(
                "prekey_id {prekey_id} does not match active prekey {}",
                self.bundle.prekey_id
            ));
        }
        server_accept_hybrid_offer(&self.prekey, offer, basis_descriptor, psk)
    }

    /// Serialize the long-lived signer seed, active ML-KEM prekey seed, IDs, and
    /// validity metadata into a fixed-size binary state blob with a SHA-256 checksum.
    ///
    /// The blob contains secret keys; callers must store it with private (`0o600`)
    /// permissions and zeroize temporary buffers after writing.
    pub fn to_persisted_bytes(&self) -> Result<Vec<u8>, String> {
        self.bundle.validate_lengths()?;
        let mut out = Vec::with_capacity(PQ_PREKEY_STATE_BYTES);
        out.extend_from_slice(PQ_PREKEY_STATE_MAGIC);
        out.push(PQ_PREKEY_STATE_VERSION);
        out.extend_from_slice(&self.signer.seed);
        out.extend_from_slice(&self.prekey.mlkem_seed);
        out.extend_from_slice(&self.bundle.prekey_id.to_le_bytes());
        out.extend_from_slice(&self.next_prekey_id.to_le_bytes());
        out.extend_from_slice(&self.bundle.issued_unix.to_le_bytes());
        out.extend_from_slice(&self.bundle.expires_unix.to_le_bytes());
        out.extend_from_slice(&self.ttl_secs.to_le_bytes());
        if out.len() + 32 != PQ_PREKEY_STATE_BYTES {
            return Err("internal prekey state length mismatch".to_string());
        }
        let checksum = sha256(&out);
        out.extend_from_slice(&checksum);
        Ok(out)
    }

    /// Strictly decode and validate a persisted prekey state blob (exact length,
    /// magic/version, SHA-256 checksum, TTL/validity invariants, and a fresh
    /// ML-DSA signature reconstructed from the stored seeds).
    ///
    /// Expiry is time-dependent; callers should invoke `ensure_fresh(now)` after load.
    pub fn from_persisted_bytes(bytes: &[u8]) -> Result<Self, String> {
        if bytes.len() != PQ_PREKEY_STATE_BYTES {
            return Err(format!(
                "prekey state length {} != {PQ_PREKEY_STATE_BYTES}",
                bytes.len()
            ));
        }
        let body_len = PQ_PREKEY_STATE_BYTES - 32;
        let expected = sha256(&bytes[..body_len]);
        if !ct_eq_32(&expected, &bytes[body_len..].try_into().unwrap()) {
            return Err("prekey state checksum mismatch".to_string());
        }
        let mut off = 0usize;
        if &bytes[off..off + 4] != PQ_PREKEY_STATE_MAGIC {
            return Err("invalid prekey state magic".to_string());
        }
        off += 4;
        let version = bytes[off];
        off += 1;
        if version != PQ_PREKEY_STATE_VERSION {
            return Err(format!("unsupported prekey state version {version}"));
        }
        let mut signer_seed = [0u8; PQ_MLDSA65_SEED_BYTES];
        signer_seed.copy_from_slice(&bytes[off..off + PQ_MLDSA65_SEED_BYTES]);
        off += PQ_MLDSA65_SEED_BYTES;
        let mut mlkem_seed = [0u8; PQ_MLKEM768_SEED_BYTES];
        mlkem_seed.copy_from_slice(&bytes[off..off + PQ_MLKEM768_SEED_BYTES]);
        off += PQ_MLKEM768_SEED_BYTES;
        let take_u64 = |off: &mut usize| -> u64 {
            let v = u64::from_le_bytes(bytes[*off..*off + 8].try_into().unwrap());
            *off += 8;
            v
        };
        let prekey_id = take_u64(&mut off);
        let next_prekey_id = take_u64(&mut off);
        let issued_unix = take_u64(&mut off);
        let expires_unix = take_u64(&mut off);
        let ttl_secs = take_u64(&mut off);
        if off != body_len {
            return Err("prekey state decode did not consume all bytes".to_string());
        }
        if ttl_secs == 0 || ttl_secs > PQ_PREKEY_MAX_TTL_SECS {
            return Err(format!(
                "prekey state TTL {ttl_secs} must be in 1..={PQ_PREKEY_MAX_TTL_SECS} seconds"
            ));
        }
        if expires_unix <= issued_unix || expires_unix - issued_unix != ttl_secs {
            return Err("prekey state validity window does not match TTL".to_string());
        }
        let expected_next = prekey_id
            .checked_add(1)
            .ok_or_else(|| "prekey state prekey_id exhausted".to_string())?;
        if next_prekey_id != expected_next {
            return Err("prekey state next_prekey_id mismatch".to_string());
        }
        let signer = PqHybridPrekeySigner::from_seed(&signer_seed)?;
        let prekey = PqHybridServerPrekey::from_seed(&mlkem_seed)?;
        let bundle = signer.sign_prekey(&prekey, prekey_id, issued_unix, expires_unix)?;
        bundle.verify_signature()?;
        // Clear local seed copies after constructing the manager-owned keys.
        zeroize_bytes(&mut signer_seed);
        zeroize_bytes(&mut mlkem_seed);
        Ok(Self {
            signer,
            prekey,
            bundle,
            next_prekey_id,
            ttl_secs,
        })
    }

    #[cfg(test)]
    pub(crate) fn force_expired(&mut self) {
        self.bundle.expires_unix = 0;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ntp_v02::DEFAULT_BASIS_DESCRIPTOR;

    fn fixed_prekey() -> PqHybridServerPrekey {
        PqHybridServerPrekey::from_seed(&[0x42u8; PQ_MLKEM768_SEED_BYTES]).unwrap()
    }

    #[test]
    fn hybrid_handshake_roundtrip_derives_matching_sessions() {
        let prekey = fixed_prekey();
        let client_x_priv = [0x22u8; 32];
        let c_nonce = [0x33u8; 32];
        let psk = b"pq-hybrid-test-psk";

        let (offer, state) =
            client_hybrid_offer(prekey.mlkem_public_bytes(), &client_x_priv, &c_nonce).unwrap();
        let offer_bytes = offer.to_bytes();
        assert_eq!(offer_bytes.len(), PQ_CLIENT_OFFER_BYTES);
        let parsed_offer = PqHybridClientOffer::from_bytes(&offer_bytes).unwrap();
        assert_eq!(parsed_offer, offer);

        let (mut srv, reply, tr_s) =
            server_accept_hybrid_offer(&prekey, &parsed_offer, DEFAULT_BASIS_DESCRIPTOR, psk).unwrap();
        let reply_bytes = reply.to_bytes();
        assert_eq!(reply_bytes.len(), PQ_SERVER_REPLY_BYTES);
        let parsed_reply = PqHybridServerReply::from_bytes(&reply_bytes).unwrap();
        let (mut cli, tr_c) =
            client_hybrid_finish(&state, &parsed_reply, DEFAULT_BASIS_DESCRIPTOR, psk).unwrap();

        assert_eq!(tr_c.transcript_hash, tr_s.transcript_hash);
        assert_eq!(tr_c.session_id, tr_s.session_id);
        assert_eq!(tr_c.s_confirm, tr_s.s_confirm);
        assert_eq!(tr_c.c_confirm, tr_s.c_confirm);
        Ntp04Session::verify_peer_confirm(&tr_s.c_confirm, &tr_c.c_confirm).unwrap();
        Ntp04Session::verify_peer_confirm(&tr_c.s_confirm, &tr_s.s_confirm).unwrap();

        let thought: Vec<f64> = (0..64).map(|i| (i as f64 * 0.13).cos()).collect();
        let c2s = cli.pack_frame(&thought).unwrap();
        srv.verify_and_unpack(&c2s).unwrap();
        let s2c = srv.pack_frame(&thought).unwrap();
        cli.verify_and_unpack(&s2c).unwrap();
    }

    #[test]
    fn hybrid_tamper_wrong_psk_and_bad_lengths_rejected() {
        let prekey = fixed_prekey();
        let (offer, state) =
            client_hybrid_offer(prekey.mlkem_public_bytes(), &[0x22u8; 32], &[0x33u8; 32]).unwrap();
        let psk = b"pq-hybrid-test-psk";

        let mut bad_ct = offer.clone();
        bad_ct.mlkem_ct[0] ^= 1;
        let (_, reply_bad_ct, _) =
            server_accept_hybrid_offer(&prekey, &bad_ct, DEFAULT_BASIS_DESCRIPTOR, psk).unwrap();
        assert!(client_hybrid_finish(&state, &reply_bad_ct, DEFAULT_BASIS_DESCRIPTOR, psk).is_err());

        let (_, reply, _) =
            server_accept_hybrid_offer(&prekey, &offer, DEFAULT_BASIS_DESCRIPTOR, psk).unwrap();
        let mut bad_confirm = reply.clone();
        bad_confirm.s_confirm[0] ^= 1;
        assert!(client_hybrid_finish(&state, &bad_confirm, DEFAULT_BASIS_DESCRIPTOR, psk).is_err());
        assert!(client_hybrid_finish(&state, &reply, DEFAULT_BASIS_DESCRIPTOR, b"wrong-psk").is_err());
        assert!(client_hybrid_finish(&state, &reply, DEFAULT_BASIS_DESCRIPTOR, b"").is_err());
        assert!(server_accept_hybrid_offer(&prekey, &offer, DEFAULT_BASIS_DESCRIPTOR, b"").is_err());
        assert!(PqHybridClientOffer::from_bytes(&offer.to_bytes()[..100]).is_err());
        assert!(PqHybridServerReply::from_bytes(&reply.to_bytes()[..95]).is_err());

        let prekey2 = fixed_prekey();
        assert_eq!(prekey.mlkem_public_bytes(), prekey2.mlkem_public_bytes());

        // Low-order/all-zero X25519 public keys are rejected on both sides.
        let mut zero_c_pub = offer.clone();
        zero_c_pub.c_pub = [0u8; 32];
        assert!(server_accept_hybrid_offer(&prekey, &zero_c_pub, DEFAULT_BASIS_DESCRIPTOR, psk).is_err());
        let mut zero_reply = reply.clone();
        zero_reply.s_pub = [0u8; 32];
        assert!(client_hybrid_finish(&state, &zero_reply, DEFAULT_BASIS_DESCRIPTOR, psk).is_err());
    }

    #[test]
    fn signed_prekey_bundle_verifies_roundtrips_and_rejects_tamper() {
        let signer = PqHybridPrekeySigner::from_seed(&[0x55u8; PQ_MLDSA65_SEED_BYTES]).unwrap();
        assert_eq!(signer.verifying_key_bytes().len(), PQ_MLDSA65_VK_BYTES);
        let prekey = fixed_prekey();
        let bundle = signer.sign_prekey(&prekey, 7, 1000, 2000).unwrap();
        assert_eq!(bundle.prekey_id, 7);
        assert_eq!(bundle.mlkem_ek, prekey.mlkem_public_bytes());
        assert_eq!(bundle.signature.len(), PQ_MLDSA65_SIG_BYTES);
        let bytes = bundle.to_bytes().unwrap();
        assert_eq!(bytes.len(), PQ_PREKEY_BUNDLE_BYTES);
        let parsed = PqPrekeyBundle::from_bytes(&bytes).unwrap();
        assert_eq!(parsed, bundle);
        assert_eq!(parsed.bundle_fingerprint().unwrap(), bundle.bundle_fingerprint().unwrap());
        assert_eq!(parsed.signing_key_fingerprint(), signer.fingerprint());
        assert!(bundle.verify_at(1500, Some(signer.fingerprint())).is_ok());
        assert!(bundle.verify_at(1500, None).is_ok());
        assert!(bundle.verify_at(999, Some(signer.fingerprint())).is_err());
        assert!(bundle.verify_at(2000, Some(signer.fingerprint())).is_err());
        assert!(bundle.verify_at(1500, Some([0u8; 32])).is_err());

        let mut bad_ek = bundle.clone();
        bad_ek.mlkem_ek[0] ^= 1;
        assert!(bad_ek.verify_at(1500, None).is_err());
        let mut bad_vk = bundle.clone();
        bad_vk.signing_public_key[0] ^= 1;
        assert!(bad_vk.verify_at(1500, None).is_err());
        let mut bad_sig = bundle.clone();
        bad_sig.signature[0] ^= 1;
        assert!(bad_sig.verify_at(1500, None).is_err());
        let mut bad_id = bundle.clone();
        bad_id.prekey_id += 1;
        assert!(bad_id.verify_at(1500, None).is_err());
        let mut bad_exp = bundle.clone();
        bad_exp.expires_unix += 1;
        assert!(bad_exp.verify_at(1500, None).is_err());
        let mut bad_ver = bundle.clone();
        bad_ver.version = 2;
        assert!(bad_ver.verify_at(1500, None).is_err());

        let signer2 = PqHybridPrekeySigner::from_seed(&[0x66u8; PQ_MLDSA65_SEED_BYTES]).unwrap();
        let mut swapped_vk = bundle.clone();
        swapped_vk.signing_public_key = signer2.verifying_key_bytes().to_vec();
        assert!(swapped_vk.verify_at(1500, Some(signer2.fingerprint())).is_err());

        assert!(PqPrekeyBundle::from_bytes(&bytes[..PQ_PREKEY_BUNDLE_BYTES - 1]).is_err());
        let mut trailing = bytes.clone();
        trailing.push(0);
        assert!(PqPrekeyBundle::from_bytes(&trailing).is_err());
        assert!(signer.sign_prekey(&prekey, 1, 100, 100).is_err());
        assert!(signer
            .sign_prekey(&prekey, 1, 100, 100 + PQ_PREKEY_MAX_TTL_SECS + 1)
            .is_err());
    }

    #[test]
    fn signed_bundle_client_offer_and_manager_rotation_revocation_expiry() {
        let psk = b"pq-signed-prekey-test-psk";
        let mut mgr =
            PqHybridPrekeyManager::new_with_signer_seed(&[0x77u8; 32], 100, 1000).unwrap();
        let pin = mgr.signing_key_fingerprint();
        assert_eq!(mgr.active_bundle().prekey_id, 1);
        assert_eq!(mgr.active_bundle().issued_unix, 1000);
        assert_eq!(mgr.active_bundle().expires_unix, 1100);
        assert!(PqHybridPrekeyManager::new(0, 1000).is_err());
        assert!(PqHybridPrekeyManager::new(PQ_PREKEY_MAX_TTL_SECS + 1, 1000).is_err());

        // Tampered bundle/pin is rejected before any encapsulation happens.
        let mut bad_bundle = mgr.active_bundle().clone();
        bad_bundle.mlkem_ek[3] ^= 1;
        assert!(client_hybrid_offer_from_bundle(
            &bad_bundle,
            1010,
            Some(pin),
            &[0x11u8; 32],
            &[0x22u8; 32]
        )
        .is_err());
        assert!(client_hybrid_offer_from_bundle(
            mgr.active_bundle(),
            1010,
            Some([0x99u8; 32]),
            &[0x11u8; 32],
            &[0x22u8; 32]
        )
        .is_err());

        let (offer, state) = client_hybrid_offer_from_bundle(
            mgr.active_bundle(),
            1010,
            Some(pin),
            &[0x11u8; 32],
            &[0x22u8; 32],
        )
        .unwrap();
        assert!(mgr
            .accept_offer(1, &offer, DEFAULT_BASIS_DESCRIPTOR, psk, 1010)
            .is_ok());
        assert!(mgr
            .accept_offer(2, &offer, DEFAULT_BASIS_DESCRIPTOR, psk, 1010)
            .is_err());
        // Expired active prekey rejects offers until rotated.
        assert!(mgr
            .accept_offer(1, &offer, DEFAULT_BASIS_DESCRIPTOR, psk, 1100)
            .is_err());
        assert!(!mgr.ensure_fresh(1099).unwrap());
        assert!(mgr.ensure_fresh(1100).unwrap());
        assert_eq!(mgr.active_bundle().prekey_id, 2);
        assert!(mgr.active_bundle().verify_at(1110, Some(pin)).is_ok());
        // Old prekey id is rejected even though its old signed bundle is still within window.
        assert!(mgr.active_bundle().verify_at(1110, Some(pin)).is_ok());
        assert!(mgr
            .accept_offer(1, &offer, DEFAULT_BASIS_DESCRIPTOR, psk, 1110)
            .is_err());
        let (offer2, _state2) = client_hybrid_offer_from_bundle(
            mgr.active_bundle(),
            1110,
            Some(pin),
            &[0x33u8; 32],
            &[0x44u8; 32],
        )
        .unwrap();
        let (mut srv2, _reply2, _tr2) = mgr
            .accept_offer(2, &offer2, DEFAULT_BASIS_DESCRIPTOR, psk, 1110)
            .unwrap();
        let _ = state; // state from old prekey cannot complete against new prekey
        let _ = &mut srv2;

        // Revocation requires the active ID and rotates to a fresh ID with the same signer pin.
        assert!(mgr.revoke_and_rotate(1, 1120).is_err());
        let (revoked, new_id) = mgr.revoke_and_rotate(2, 1120).unwrap();
        assert_eq!(revoked, 2);
        assert_eq!(new_id, 3);
        assert_eq!(mgr.signing_key_fingerprint(), pin);
        assert_eq!(mgr.active_bundle().prekey_id, 3);
        assert!(mgr.active_bundle().verify_at(1130, Some(pin)).is_ok());
        assert!(mgr
            .accept_offer(2, &offer2, DEFAULT_BASIS_DESCRIPTOR, psk, 1130)
            .is_err());
        assert!(mgr.active_bundle().verify_at(1120, Some(pin)).is_ok());

        // A fresh offer to the rotated bundle verifies and completes handshake.
        let (offer3, st3) = client_hybrid_offer_from_bundle(
            mgr.active_bundle(),
            1130,
            Some(pin),
            &[0x55u8; 32],
            &[0x66u8; 32],
        )
        .unwrap();
        let (mut srv3, reply3, _tr3) = mgr
            .accept_offer(3, &offer3, DEFAULT_BASIS_DESCRIPTOR, psk, 1130)
            .unwrap();
        let (mut cli3, _trc) =
            client_hybrid_finish(&st3, &reply3, DEFAULT_BASIS_DESCRIPTOR, psk).unwrap();
        let thought: Vec<f64> = (0..64).map(|i| (i as f64 * 0.19).sin()).collect();
        let frame = cli3.pack_frame(&thought).unwrap();
        srv3.verify_and_unpack(&frame).unwrap();
    }


    #[test]
    fn persisted_prekey_state_roundtrips_rotates_and_rejects_tamper() {
        let mut mgr =
            PqHybridPrekeyManager::new_with_signer_seed(&[0x88u8; 32], 100, 1000).unwrap();
        let bytes = mgr.to_persisted_bytes().unwrap();
        assert_eq!(bytes.len(), PQ_PREKEY_STATE_BYTES);
        let mut loaded = PqHybridPrekeyManager::from_persisted_bytes(&bytes).unwrap();
        assert_eq!(loaded.active_bundle(), mgr.active_bundle());
        assert_eq!(loaded.signing_key_fingerprint(), mgr.signing_key_fingerprint());
        assert_eq!(loaded.ttl_secs(), 100);
        assert_eq!(loaded.active_prekey().mlkem_public_bytes(), mgr.active_prekey().mlkem_public_bytes());

        mgr.rotate(1100).unwrap();
        let bytes2 = mgr.to_persisted_bytes().unwrap();
        let loaded2 = PqHybridPrekeyManager::from_persisted_bytes(&bytes2).unwrap();
        assert_eq!(loaded2.active_bundle().prekey_id, 2);
        assert_eq!(loaded2.active_bundle(), mgr.active_bundle());
        assert_eq!(loaded2.signing_key_fingerprint(), mgr.signing_key_fingerprint());

        // Expiry is enforced after load via ensure_fresh + re-persist.
        assert!(!loaded2.is_expired(1199));
        assert!(loaded2.is_expired(1200));
        assert!(loaded.ensure_fresh(1500).unwrap());
        assert_eq!(loaded.active_bundle().prekey_id, 2);
        assert!(!loaded.is_expired(1500));

        // Any corruption/truncation/trailing byte is rejected by checksum/length validation.
        for i in [0usize, 5, 40, 100, PQ_PREKEY_STATE_BYTES - 1] {
            let mut bad = bytes.clone();
            bad[i] ^= 1;
            let err = PqHybridPrekeyManager::from_persisted_bytes(&bad).unwrap_err();
            assert!(
                err.contains("checksum") || err.contains("magic") || err.contains("version"),
                "byte {i}: {err}"
            );
        }
        assert!(PqHybridPrekeyManager::from_persisted_bytes(&bytes[..PQ_PREKEY_STATE_BYTES - 1]).is_err());
        let mut trailing = bytes.clone();
        trailing.push(0);
        assert!(PqHybridPrekeyManager::from_persisted_bytes(&trailing).is_err());
    }

}
