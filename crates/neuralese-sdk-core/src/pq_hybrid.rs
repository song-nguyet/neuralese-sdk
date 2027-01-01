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
}
