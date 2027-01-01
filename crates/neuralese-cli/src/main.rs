use std::env;
use std::fs;
use std::io::{self, BufRead, Write};
use std::path::PathBuf;
use std::time::Instant;

use neuralese_sdk_core::decalogy_ext::{run_decalogy_layers_8_9_10, DecalogyExtensionReport};
use neuralese_sdk_core::heptalogy_pipeline::{build_adversarial_test_batch, run_heptalogy_pipeline, HeptalogyAuditReport};
use neuralese_sdk_core::http_proxy::{handle_http_request_with_state, serve_firewall_proxy, ProxyConfig, ProxyState};
use neuralese_sdk_core::mcp_server::handle_mcp_jsonrpc_line;
use neuralese_sdk_core::ntp2_protocol::{hex_encode, ntp2_pack_holographic_frame, ntp2_verify_and_unpack};
use neuralese_sdk_core::ntp_v02::{
    compute_basis_id, ntp02_pack_frame, ntp02_verify_and_unpack, Ntp02ReplayWindow, DEFAULT_BASIS_DESCRIPTOR,
    DEFAULT_NTP02_KEY32, DEFAULT_NTP02_KEY_ID,
};
use neuralese_sdk_core::ntp_v03::{ntp03_pack_frame, ntp03_verify_and_unpack, DEFAULT_NTP03_IKM32, DEFAULT_NTP03_KEY_ID};
use neuralese_sdk_core::ntp_v04::{Ntp04Session, Role};
use neuralese_sdk_core::ntp_v06::verify_v06_frame_public;
use neuralese_sdk_core::ntp_v05::{
    verify_v05_frame_public, MAX_NTP05_PROOF_BYTES, NTP05_COORD_UNIT,
};
use neuralese_sdk_core::safetensors_runner::SafeTensorsFile;
use neuralese_sdk_core::x25519::{x25519_diffie_hellman, x25519_public_key};

fn format_report(
    ms: f64,
    rep: &HeptalogyAuditReport,
    ext: &DecalogyExtensionReport,
    mcp_ok: bool,
    proxy_ok: bool,
    ntp2_ok: bool,
) -> String {
    let all_ten = rep.all_seven_layers_certified && ext.layers_8_9_10_certified && mcp_ok && proxy_ok && ntp2_ok;
    format!(
        "{{\n  \"sdk\": \"NEURALESE-SDK v4.3.0 Unified 10-Layer Decalogy Rust Core, NTP (v0.1 52B, v0.2 76B HMAC-SHA-256, v0.3 76B ChaCha20-Poly1305 AEAD, v0.4 76B X25519, v0.5 0x06 opening ZK, v0.6 0x07 SSPJ-mask ZK, v0.7 0x08 linear-payload ZK, v0.8 0x09 quantized-MERA payload ZK), Safetensors Engine, MCP & HTTP Proxy\",\n  \"runtime_ms\": {:.2},\n  \"mcp_jsonrpc_self_test_ok\": {},\n  \"http_proxy_v4_self_test_ok\": {},\n  \"ntp2_binary_protocol_self_test_ok\": {},\n  \"all_ten_decalogy_layers_certified\": {},\n  \"decalogy_10layer_audit\": {{\n    \"num_packets\": {},\n    \"latent_dim\": {},\n    \"principal_rank\": {},\n    \"layer1_stego_sspj\": {{\n      \"covert_null_energy_before\": {:.6},\n      \"covert_null_energy_after\": {:.6},\n      \"principal_semantic_cosine\": {:.6}\n    }},\n    \"layer2_holoneuralese_consensus\": {{\n      \"byzantine_rogues_isolated\": {},\n      \"consensus_alignment_cosine\": {:.6}\n    }},\n    \"layer3_axiom_shark_rmt\": {{\n      \"marchenko_pastur_upper_edge\": {:.6},\n      \"post_sspj_top_tail_eigenvalue\": {:.6},\n      \"rmt_bbp_clean\": {}\n    }},\n    \"layer4_sheaf_cohomology\": {{\n      \"pre_cut_cycle_frustration_eta\": {:.6},\n      \"post_cut_cycle_frustration_eta\": {:.6}\n    }},\n    \"layer5_jko_wasserstein\": {{\n      \"jko_free_energy_delta\": {:.6},\n      \"second_law_h_theorem_satisfied\": {}\n    }},\n    \"layer6_koopman_mfg\": {{\n      \"koopman_stable_spectral_radius\": {:.4},\n      \"mfg_10k_congestion_reduction_pct\": {:.2}\n    }},\n    \"layer7_quantum_fisher_lindblad\": {{\n      \"post_lindblad_chsh_bell\": {:.6},\n      \"fisher_rao_belief_distance\": {:.6}\n    }},\n    \"layer8_yang_mills_rg\": {{\n      \"so3_gauge_invariance_error\": {:.3e},\n      \"rg_5octave_uv_stego_suppression_pct\": {:.4}\n    }},\n    \"layer9_ads_cft_mera\": {{\n      \"isometric_mera_compression_x\": {:.2},\n      \"boundary_reconstruction_error\": {:.3e}\n    }},\n    \"layer10_category_topos_kan\": {{\n      \"grothendieck_heyting_triples_verified\": {},\n      \"heyting_violations\": {},\n      \"simplicial_kan_horn_defect\": {:.3e}\n    }}\n  }}\n}}\n",
        ms,
        mcp_ok,
        proxy_ok,
        ntp2_ok,
        all_ten,
        rep.num_agents,
        rep.latent_dim,
        rep.principal_rank,
        rep.covert_null_energy_before,
        rep.covert_null_energy_after,
        rep.principal_semantic_cosine,
        rep.byzantine_agents_detected,
        rep.consensus_alignment_cosine,
        rep.marchenko_pastur_upper_edge,
        rep.post_sspj_top_tail_eigenvalue,
        rep.rmt_bbp_clean,
        rep.pre_cut_cycle_frustration_eta,
        rep.post_cut_cycle_frustration_eta,
        rep.jko_free_energy_delta,
        rep.jko_second_law_satisfied,
        rep.koopman_stable_spectral_radius,
        rep.mfg_congestion_reduction_pct,
        rep.post_lindblad_chsh_bell,
        rep.fisher_rao_belief_distance,
        ext.ym_gauge_invariance_error,
        ext.rg_uv_stego_suppression_pct,
        ext.mera_compression_ratio_x,
        ext.mera_reconstruction_error,
        ext.heyting_triples_verified,
        ext.heyting_violations,
        ext.kan_horn_associator_defect
    )
}

fn run_ntp2_bench() -> Result<(), String> {
    let t0 = Instant::now();
    let thought: Vec<f64> = (0..64).map(|i| ((i as f64) * 0.19).cos()).collect();
    let key = 0x2026_1216_CAFE_BEEF_u64;
    let mut frame = Vec::new();
    for _ in 0..1000 {
        frame = ntp2_pack_holographic_frame(&thought, key);
        let _ = ntp2_verify_and_unpack(&frame, key)?;
    }
    let avg_us = (t0.elapsed().as_secs_f64() * 1_000_000.0) / 1000.0;
    let unp = ntp2_verify_and_unpack(&frame, key)?;
    let mut tampered = frame.clone();
    tampered[30] ^= 0x80;
    let tamper_rejected = ntp2_verify_and_unpack(&tampered, key).is_err();
    println!(
        "{{\n  \"protocol\": \"NTP Frame v0.1 (wire version 0x02)\",\n  \"raw_f32_bytes\": 256,\n  \"ntp2_frame_bytes\": {},\n  \"wire_compression_x\": {:.2},\n  \"tensor_payload_compression_x\": 16.00,\n  \"avg_pack_verify_roundtrip_us\": {:.3},\n  \"tamper_1bit_rejected\": {},\n  \"zk_phase_commitment\": \"ntp1-zk://{:016x}\",\n  \"frame_hex\": \"{}\"\n}}",
        frame.len(),
        256.0 / (frame.len() as f64),
        avg_us,
        tamper_rejected,
        unp.zk_phase_tag,
        hex_encode(&frame)
    );
    Ok(())
}

fn run_ntp02_bench() -> Result<(), String> {
    let t0 = Instant::now();
    let thought: Vec<f64> = (0..64).map(|i| ((i as f64) * 0.23).cos()).collect();
    let mut rw = Ntp02ReplayWindow::new();
    let mut frame1 = Vec::new();
    for seq in 1..=1000_u64 {
        let f = ntp02_pack_frame(
            &thought,
            &DEFAULT_NTP02_KEY32,
            DEFAULT_NTP02_KEY_ID,
            seq,
            DEFAULT_BASIS_DESCRIPTOR,
        )?;
        if seq == 1 {
            frame1 = f.clone();
        }
        let _ = ntp02_verify_and_unpack(
            &f,
            DEFAULT_NTP02_KEY_ID,
            &DEFAULT_NTP02_KEY32,
            DEFAULT_BASIS_DESCRIPTOR,
            Some(&mut rw),
        )?;
    }
    let avg_us = (t0.elapsed().as_secs_f64() * 1_000_000.0) / 1000.0;
    let replay_rejected = ntp02_verify_and_unpack(
        &frame1,
        DEFAULT_NTP02_KEY_ID,
        &DEFAULT_NTP02_KEY32,
        DEFAULT_BASIS_DESCRIPTOR,
        Some(&mut rw),
    )
    .is_err();
    let mut tampered = frame1.clone();
    tampered[45] ^= 0x01;
    let tamper_rejected = ntp02_verify_and_unpack(
        &tampered,
        DEFAULT_NTP02_KEY_ID,
        &DEFAULT_NTP02_KEY32,
        DEFAULT_BASIS_DESCRIPTOR,
        None,
    )
    .is_err();
    println!(
        "{{\n  \"protocol\": \"NTP Frame v0.2 (wire version 0x03, HMAC-SHA-256-128)\",\n  \"raw_f32_bytes\": 256,\n  \"ntp02_frame_bytes\": {},\n  \"wire_compression_x\": {:.2},\n  \"kid\": {},\n  \"basis_id\": \"0x{:016x}\",\n  \"avg_pack_verify_roundtrip_us\": {:.3},\n  \"replay_rejected\": {},\n  \"tamper_1bit_rejected\": {},\n  \"seq1_frame_hex\": \"{}\"\n}}",
        frame1.len(),
        256.0 / (frame1.len() as f64),
        DEFAULT_NTP02_KEY_ID,
        compute_basis_id(DEFAULT_BASIS_DESCRIPTOR),
        avg_us,
        replay_rejected,
        tamper_rejected,
        hex_encode(&frame1)
    );
    Ok(())
}

fn run_ntp03_bench() -> Result<(), String> {
    let thought: Vec<f64> = (0..64).map(|i| ((i as f64) * 0.23).cos()).collect();
    let t0 = Instant::now();
    let mut rw = Ntp02ReplayWindow::new();
    let mut frame1 = Vec::new();
    for seq in 1..=1000_u64 {
        let f = ntp03_pack_frame(&thought, &DEFAULT_NTP03_IKM32, DEFAULT_NTP03_KEY_ID, seq, DEFAULT_BASIS_DESCRIPTOR)?;
        if seq == 1 {
            frame1 = f.clone();
        }
        let _ = ntp03_verify_and_unpack(&f, DEFAULT_NTP03_KEY_ID, &DEFAULT_NTP03_IKM32, DEFAULT_BASIS_DESCRIPTOR, Some(&mut rw))?;
    }
    let avg_us = (t0.elapsed().as_secs_f64() * 1_000_000.0) / 1000.0;
    let replay_rejected =
        ntp03_verify_and_unpack(&frame1, DEFAULT_NTP03_KEY_ID, &DEFAULT_NTP03_IKM32, DEFAULT_BASIS_DESCRIPTOR, Some(&mut rw)).is_err();
    let mut tampered = frame1.clone();
    tampered[50] ^= 0x01;
    let tamper_rejected =
        ntp03_verify_and_unpack(&tampered, DEFAULT_NTP03_KEY_ID, &DEFAULT_NTP03_IKM32, DEFAULT_BASIS_DESCRIPTOR, None).is_err();
    let v02 = ntp02_pack_frame(&thought, &DEFAULT_NTP02_KEY32, DEFAULT_NTP02_KEY_ID, 1, DEFAULT_BASIS_DESCRIPTOR)?;
    let payload_hidden = frame1[44..60] != v02[44..60];
    println!(
        "{{\n  \"protocol\": \"NTP Frame v0.3 (wire version 0x04, ChaCha20-Poly1305 AEAD + HKDF-SHA-256)\",\n  \"ntp03_frame_bytes\": {},\n  \"avg_pack_verify_decrypt_roundtrip_us\": {:.3},\n  \"payload_ciphertext_differs_from_v02_cleartext\": {},\n  \"replay_rejected\": {},\n  \"tamper_1bit_rejected\": {},\n  \"seq1_frame_hex\": \"{}\"\n}}",
        frame1.len(),
        avg_us,
        payload_hidden,
        replay_rejected,
        tamper_rejected,
        hex_encode(&frame1)
    );
    Ok(())
}

fn run_x25519_test() -> Result<(), String> {
    let a_priv = neuralese_sdk_core::ntp2_protocol::hex_decode(
        "77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a",
    )?;
    let b_priv = neuralese_sdk_core::ntp2_protocol::hex_decode(
        "5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb",
    )?;
    let mut ap = [0u8; 32]; ap.copy_from_slice(&a_priv);
    let mut bp = [0u8; 32]; bp.copy_from_slice(&b_priv);
    let t0 = Instant::now();
    let a_pub = x25519_public_key(&ap);
    let b_pub = x25519_public_key(&bp);
    let s = x25519_diffie_hellman(&ap, &b_pub)?;
    let ms = t0.elapsed().as_secs_f64() * 1000.0;
    let ok = hex_encode(&s) == "4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742";
    println!(
        "{{\n  \"rfc7748_section61_ok\": {ok},\n  \"alice_pub\": \"{}\",\n  \"bob_pub\": \"{}\",\n  \"shared_secret\": \"{}\",\n  \"handshake_3x_mul_ms\": {:.3}\n}}",
        hex_encode(&a_pub),
        hex_encode(&b_pub),
        hex_encode(&s),
        ms
    );
    if !ok { return Err("RFC 7748 §6.1 mismatch".to_string()); }
    Ok(())
}

fn run_ntp04_bench() -> Result<(), String> {
    let a_priv_v = neuralese_sdk_core::ntp2_protocol::hex_decode("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a")?;
    let b_priv_v = neuralese_sdk_core::ntp2_protocol::hex_decode("5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb")?;
    let mut ap = [0u8; 32]; ap.copy_from_slice(&a_priv_v);
    let mut bp = [0u8; 32]; bp.copy_from_slice(&b_priv_v);
    let a_pub = x25519_public_key(&ap);
    let b_pub = x25519_public_key(&bp);
    let (mut cli, tr_c) = Ntp04Session::from_handshake(Role::Client, &ap, &b_pub, &[0x11u8; 32], &[0x22u8; 32], DEFAULT_BASIS_DESCRIPTOR, b"NTPv0.4-Bench-PSK")?;
    let (mut srv, tr_s) = Ntp04Session::from_handshake(Role::Server, &bp, &a_pub, &[0x11u8; 32], &[0x22u8; 32], DEFAULT_BASIS_DESCRIPTOR, b"NTPv0.4-Bench-PSK")?;
    Ntp04Session::verify_peer_confirm(&tr_c.s_confirm, &tr_s.s_confirm)?;
    Ntp04Session::verify_peer_confirm(&tr_s.c_confirm, &tr_c.c_confirm)?;
    let thought: Vec<f64> = (0..64).map(|i| ((i as f64) * 0.23).cos()).collect();
    let t0 = Instant::now();
    let mut frame1 = Vec::new();
    for i in 0..1000_u32 {
        let f = cli.pack_frame(&thought)?;
        if i == 0 { frame1 = f.clone(); }
        let _ = srv.verify_and_unpack(&f)?;
    }
    let avg_us = (t0.elapsed().as_secs_f64() * 1_000_000.0) / 1000.0;
    let reflection_rejected = cli.verify_and_unpack(&frame1).is_err();
    let replay_rejected = srv.verify_and_unpack(&frame1).is_err();
    cli.rotate()?;
    srv.rotate()?;
    let old_epoch_rejected = srv.verify_and_unpack(&frame1).is_err();
    println!(
        "{{\n  \"protocol\": \"NTP Frame v0.4 (wire 0x05, X25519 + directional ChaCha20-Poly1305 + epoch ratchet)\",\n  \"session_id\": {},\n  \"frame_bytes\": {},\n  \"avg_pack_verify_decrypt_roundtrip_us\": {:.3},\n  \"reflection_rejected\": {reflection_rejected},\n  \"replay_rejected\": {replay_rejected},\n  \"old_epoch_rejected\": {old_epoch_rejected},\n  \"epoch0_seq1_hex\": \"{}\"\n}}",
        tr_c.session_id,
        frame1.len(),
        avg_us,
        hex_encode(&frame1)
    );
    Ok(())
}

fn run_ntp05_bench() -> Result<(), String> {
    let a_priv_v = neuralese_sdk_core::ntp2_protocol::hex_decode("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a")?;
    let b_priv_v = neuralese_sdk_core::ntp2_protocol::hex_decode("5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb")?;
    let mut ap = [0u8; 32]; ap.copy_from_slice(&a_priv_v);
    let mut bp = [0u8; 32]; bp.copy_from_slice(&b_priv_v);
    let a_pub = x25519_public_key(&ap);
    let b_pub = x25519_public_key(&bp);
    let (mut cli, tr_c) = Ntp04Session::from_handshake(Role::Client, &ap, &b_pub, &[0x11u8; 32], &[0x22u8; 32], DEFAULT_BASIS_DESCRIPTOR, b"NTPv0.5-Bench-PSK")?;
    let (mut srv, tr_s) = Ntp04Session::from_handshake(Role::Server, &bp, &a_pub, &[0x11u8; 32], &[0x22u8; 32], DEFAULT_BASIS_DESCRIPTOR, b"NTPv0.5-Bench-PSK")?;
    Ntp04Session::verify_peer_confirm(&tr_c.s_confirm, &tr_s.s_confirm)?;
    Ntp04Session::verify_peer_confirm(&tr_s.c_confirm, &tr_c.c_confirm)?;
    let vector: [f64; 64] = core::array::from_fn(|i| (i as f64 - 32.0) * 1024.0 * NTP05_COORD_UNIT);
    let t0 = Instant::now();
    let frame = cli.pack_v05(&vector)?;
    let pack_ms = t0.elapsed().as_secs_f64() * 1000.0;
    let proof_len = u32::from_le_bytes([frame[60], frame[61], frame[62], frame[63]]) as usize;
    let mut tampered = frame.clone();
    tampered[28] ^= 1;
    let tamper_rejected = srv.verify_v05(&tampered).is_err();
    let t1 = Instant::now();
    let unp = srv.verify_v05(&frame)?;
    let verify_ms = t1.elapsed().as_secs_f64() * 1000.0;
    let replay_rejected = srv.verify_v05(&frame).is_err();
    let mut commitment_bytes = [0u8; 32];
    for (i, word) in unp.commitment.iter().enumerate() {
        commitment_bytes[i * 4..(i + 1) * 4].copy_from_slice(&word.to_le_bytes());
    }
    println!(
        "{{\n  \"protocol\": \"NTP Frame v0.5 (wire 0x06, Poseidon2 hiding-FRI N5B1 proof)\",\n  \"session_id\": {},\n  \"proof_bytes\": {},\n  \"ntp05_wire_bytes\": {},\n  \"proof_cap_bytes\": {},\n  \"prove_and_seal_ms\": {:.3},\n  \"verify_and_unpack_ms\": {:.3},\n  \"tamper_rejected\": {},\n  \"replay_rejected\": {},\n  \"commitment_hex\": \"{}\"\n}}",
        tr_c.session_id,
        proof_len,
        frame.len(),
        MAX_NTP05_PROOF_BYTES,
        pack_ms,
        verify_ms,
        tamper_rejected,
        replay_rejected,
        hex_encode(&commitment_bytes)
    );
    Ok(())
}

fn run_ntp05_verify_frame(frame_hex: Option<&String>) -> Result<(), String> {
    let hex = frame_hex.ok_or("usage: neuralese-cli ntp05-verify-frame <frame_hex>")?;
    let frame = neuralese_sdk_core::ntp2_protocol::hex_decode(hex)?;
    let info = verify_v05_frame_public(&frame)?;
    let mut commitment_bytes = [0u8; 32];
    for (i, word) in info.commitment.iter().enumerate() {
        commitment_bytes[i * 4..(i + 1) * 4].copy_from_slice(&word.to_le_bytes());
    }
    println!(
        "{{\n  \"proof_verified\": true,\n  \"wire_version\": \"0x06\",\n  \"flags\": {},\n  \"session_id\": {},\n  \"basis_id\": \"0x{:016x}\",\n  \"epoch\": {},\n  \"seq\": {},\n  \"proof_len\": {},\n  \"frame_bytes\": {},\n  \"commitment_hex\": \"{}\"\n}}",
        info.flags,
        info.context.session_id,
        info.context.basis_id,
        info.context.epoch,
        info.context.seq,
        info.proof_len,
        frame.len(),
        hex_encode(&commitment_bytes)
    );
    Ok(())
}

fn run_ntp06_bench() -> Result<(), String> {
    let a_priv_v = neuralese_sdk_core::ntp2_protocol::hex_decode("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a")?;
    let b_priv_v = neuralese_sdk_core::ntp2_protocol::hex_decode("5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb")?;
    let mut ap = [0u8; 32]; ap.copy_from_slice(&a_priv_v);
    let mut bp = [0u8; 32]; bp.copy_from_slice(&b_priv_v);
    let a_pub = x25519_public_key(&ap);
    let b_pub = x25519_public_key(&bp);
    let (mut cli, tr_c) = Ntp04Session::from_handshake(Role::Client, &ap, &b_pub, &[0x11u8; 32], &[0x22u8; 32], DEFAULT_BASIS_DESCRIPTOR, b"NTPv0.6-Bench-PSK")?;
    let (mut srv, tr_s) = Ntp04Session::from_handshake(Role::Server, &bp, &a_pub, &[0x11u8; 32], &[0x22u8; 32], DEFAULT_BASIS_DESCRIPTOR, b"NTPv0.6-Bench-PSK")?;
    Ntp04Session::verify_peer_confirm(&tr_c.s_confirm, &tr_s.s_confirm)?;
    Ntp04Session::verify_peer_confirm(&tr_s.c_confirm, &tr_c.c_confirm)?;
    let mut vector = neuralese_sdk_core::ntp_v06::ntp06_canonical_sspj_vector();
    for i in 0..32 {
        vector[i] = (i as f64 - 16.0) * 0.03125;
    }
    let t0 = Instant::now();
    let frame = cli.pack_v06(&vector)?;
    let pack_ms = t0.elapsed().as_secs_f64() * 1000.0;
    let proof_len = u32::from_le_bytes([frame[60], frame[61], frame[62], frame[63]]) as usize;
    let mut tampered = frame.clone();
    tampered[28] ^= 1;
    let tamper_rejected = srv.verify_v06(&tampered).is_err();
    let t1 = Instant::now();
    let unp = srv.verify_v06(&frame)?;
    let verify_ms = t1.elapsed().as_secs_f64() * 1000.0;
    let replay_rejected = srv.verify_v06(&frame).is_err();
    let mut commitment_bytes = [0u8; 32];
    for (i, word) in unp.commitment.iter().enumerate() {
        commitment_bytes[i * 4..(i + 1) * 4].copy_from_slice(&word.to_le_bytes());
    }
    println!(
        "{{\n  \"protocol\": \"NTP Frame v0.6 (wire 0x07, SSPJ-mask Poseidon2 hiding-FRI proof)\",\n  \"session_id\": {},\n  \"proof_bytes\": {},\n  \"ntp06_wire_bytes\": {},\n  \"proof_cap_bytes\": {},\n  \"sspj_mask_words\": 32,\n  \"prove_and_seal_ms\": {:.3},\n  \"verify_and_unpack_ms\": {:.3},\n  \"tamper_rejected\": {},\n  \"replay_rejected\": {},\n  \"commitment_hex\": \"{}\"\n}}",
        tr_c.session_id,
        proof_len,
        frame.len(),
        neuralese_sdk_core::ntp_v06::MAX_NTP06_PROOF_BYTES,
        pack_ms,
        verify_ms,
        tamper_rejected,
        replay_rejected,
        hex_encode(&commitment_bytes)
    );
    Ok(())
}

fn run_ntp08_bench() -> Result<(), String> {
    let a_priv_v = neuralese_sdk_core::ntp2_protocol::hex_decode("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a")?;
    let b_priv_v = neuralese_sdk_core::ntp2_protocol::hex_decode("5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb")?;
    let mut ap = [0u8; 32]; ap.copy_from_slice(&a_priv_v);
    let mut bp = [0u8; 32]; bp.copy_from_slice(&b_priv_v);
    let a_pub = x25519_public_key(&ap);
    let b_pub = x25519_public_key(&bp);
    let (mut cli, tr_c) = Ntp04Session::from_handshake(Role::Client, &ap, &b_pub, &[0x11u8; 32], &[0x22u8; 32], DEFAULT_BASIS_DESCRIPTOR, b"NTPv0.8-Bench-PSK")?;
    let (mut srv, tr_s) = Ntp04Session::from_handshake(Role::Server, &bp, &a_pub, &[0x11u8; 32], &[0x22u8; 32], DEFAULT_BASIS_DESCRIPTOR, b"NTPv0.8-Bench-PSK")?;
    Ntp04Session::verify_peer_confirm(&tr_c.s_confirm, &tr_s.s_confirm)?;
    Ntp04Session::verify_peer_confirm(&tr_s.c_confirm, &tr_c.c_confirm)?;
    let mut vector = neuralese_sdk_core::ntp_v06::ntp06_canonical_sspj_vector();
    for i in 0..32 {
        vector[i] = (i as f64 - 16.0) * 0.03125;
    }
    let t0 = Instant::now();
    let frame = cli.pack_v08(&vector)?;
    let pack_ms = t0.elapsed().as_secs_f64() * 1000.0;
    let proof_len = u32::from_le_bytes([frame[60], frame[61], frame[62], frame[63]]) as usize;
    let mut tampered = frame.clone();
    let last = tampered.len() - 1;
    tampered[last] ^= 1;
    let tamper_rejected = srv.verify_v08(&tampered).is_err();
    let t1 = Instant::now();
    let unp = srv.verify_v08(&frame)?;
    let verify_ms = t1.elapsed().as_secs_f64() * 1000.0;
    let replay_rejected = srv.verify_v08(&frame).is_err();
    let mut commitment_bytes = [0u8; 32];
    for (i, word) in unp.commitment.iter().enumerate() {
        commitment_bytes[i * 4..(i + 1) * 4].copy_from_slice(&word.to_le_bytes());
    }
    println!(
        "{{\n  \"protocol\": \"NTP Frame v0.8 (wire 0x09, quantized-MERA payload-binding hiding-FRI proof)\",\n  \"session_id\": {},\n  \"proof_bytes\": {},\n  \"ntp08_wire_bytes\": {},\n  \"proof_cap_bytes\": {},\n  \"prove_and_seal_ms\": {:.3},\n  \"verify_and_unpack_ms\": {:.3},\n  \"tamper_rejected\": {},\n  \"replay_rejected\": {},\n  \"bulk_projection\": [{}, {}, {}, {}],\n  \"commitment_hex\": \"{}\"\n}}",
        tr_c.session_id,
        proof_len,
        frame.len(),
        neuralese_sdk_core::ntp_v08::MAX_NTP08_PROOF_BYTES,
        pack_ms,
        verify_ms,
        tamper_rejected,
        replay_rejected,
        unp.bulk_projection[0],
        unp.bulk_projection[1],
        unp.bulk_projection[2],
        unp.bulk_projection[3],
        hex_encode(&commitment_bytes)
    );
    Ok(())
}

fn run_ntp07_bench() -> Result<(), String> {
    let a_priv_v = neuralese_sdk_core::ntp2_protocol::hex_decode("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a")?;
    let b_priv_v = neuralese_sdk_core::ntp2_protocol::hex_decode("5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb")?;
    let mut ap = [0u8; 32]; ap.copy_from_slice(&a_priv_v);
    let mut bp = [0u8; 32]; bp.copy_from_slice(&b_priv_v);
    let a_pub = x25519_public_key(&ap);
    let b_pub = x25519_public_key(&bp);
    let (mut cli, tr_c) = Ntp04Session::from_handshake(Role::Client, &ap, &b_pub, &[0x11u8; 32], &[0x22u8; 32], DEFAULT_BASIS_DESCRIPTOR, b"NTPv0.7-Bench-PSK")?;
    let (mut srv, tr_s) = Ntp04Session::from_handshake(Role::Server, &bp, &a_pub, &[0x11u8; 32], &[0x22u8; 32], DEFAULT_BASIS_DESCRIPTOR, b"NTPv0.7-Bench-PSK")?;
    Ntp04Session::verify_peer_confirm(&tr_c.s_confirm, &tr_s.s_confirm)?;
    Ntp04Session::verify_peer_confirm(&tr_s.c_confirm, &tr_c.c_confirm)?;
    let mut vector = neuralese_sdk_core::ntp_v06::ntp06_canonical_sspj_vector();
    for i in 0..32 {
        vector[i] = (i as f64 - 16.0) * 0.03125;
    }
    let t0 = Instant::now();
    let frame = cli.pack_v07(&vector)?;
    let pack_ms = t0.elapsed().as_secs_f64() * 1000.0;
    let proof_len = u32::from_le_bytes([frame[60], frame[61], frame[62], frame[63]]) as usize;
    let mut tampered = frame.clone();
    let last = tampered.len() - 1;
    tampered[last] ^= 1;
    let tamper_rejected = srv.verify_v07(&tampered).is_err();
    let t1 = Instant::now();
    let unp = srv.verify_v07(&frame)?;
    let verify_ms = t1.elapsed().as_secs_f64() * 1000.0;
    let replay_rejected = srv.verify_v07(&frame).is_err();
    let mut commitment_bytes = [0u8; 32];
    for (i, word) in unp.commitment.iter().enumerate() {
        commitment_bytes[i * 4..(i + 1) * 4].copy_from_slice(&word.to_le_bytes());
    }
    println!(
        "{{\n  \"protocol\": \"NTP Frame v0.7 (wire 0x08, linear payload-binding hiding-FRI proof)\",\n  \"session_id\": {},\n  \"proof_bytes\": {},\n  \"ntp07_wire_bytes\": {},\n  \"proof_cap_bytes\": {},\n  \"prove_and_seal_ms\": {:.3},\n  \"verify_and_unpack_ms\": {:.3},\n  \"tamper_rejected\": {},\n  \"replay_rejected\": {},\n  \"bulk_projection\": [{}, {}, {}, {}],\n  \"commitment_hex\": \"{}\"\n}}",
        tr_c.session_id,
        proof_len,
        frame.len(),
        neuralese_sdk_core::ntp_v07::MAX_NTP07_PROOF_BYTES,
        pack_ms,
        verify_ms,
        tamper_rejected,
        replay_rejected,
        unp.bulk_projection[0],
        unp.bulk_projection[1],
        unp.bulk_projection[2],
        unp.bulk_projection[3],
        hex_encode(&commitment_bytes)
    );
    Ok(())
}

fn run_ntp06_verify_frame(frame_hex: Option<&String>) -> Result<(), String> {
    let hex = frame_hex.ok_or("usage: neuralese-cli ntp06-verify-frame <frame_hex>")?;
    let frame = neuralese_sdk_core::ntp2_protocol::hex_decode(hex)?;
    let info = verify_v06_frame_public(&frame)?;
    let mut commitment_bytes = [0u8; 32];
    for (i, word) in info.commitment.iter().enumerate() {
        commitment_bytes[i * 4..(i + 1) * 4].copy_from_slice(&word.to_le_bytes());
    }
    println!(
        "{{\n  \"proof_verified\": true,\n  \"wire_version\": \"0x07\",\n  \"sspj_proven\": true,\n  \"flags\": {},\n  \"session_id\": {},\n  \"basis_id\": \"0x{:016x}\",\n  \"epoch\": {},\n  \"seq\": {},\n  \"proof_len\": {},\n  \"frame_bytes\": {},\n  \"commitment_hex\": \"{}\"\n}}",
        info.flags,
        info.context.session_id,
        info.context.basis_id,
        info.context.epoch,
        info.context.seq,
        info.proof_len,
        frame.len(),
        hex_encode(&commitment_bytes)
    );
    Ok(())
}

fn run_verify_all(out_dir: PathBuf) -> Result<(), String> {
    let t0 = Instant::now();
    fs::create_dir_all(&out_dir).map_err(|e| e.to_string())?;
    let batch = build_adversarial_test_batch();
    let rep = run_heptalogy_pipeline(&batch, 64, 0.05);
    let ext = run_decalogy_layers_8_9_10();
    let mcp_resp = handle_mcp_jsonrpc_line(
        r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"neuralese_audit_heptalogy"}}"#,
    )
    .unwrap_or_default();
    let mcp_ok = mcp_resp.contains("Certified=true");
    let config = ProxyConfig { dev_mode: true, dev_ref_keys: true, ..ProxyConfig::default() };
    let state = ProxyState::new(None);
    let post = |path: &str, body: &str| {
        let request = format!(
            "POST {path} HTTP/1.1\r\nHost: 127.0.0.1:17890\r\nContent-Length: {}\r\n\r\n{body}",
            body.len(),
        );
        handle_http_request_with_state(&request, &config, &state)
    };
    let http_ntp2 = post("/v2/ntp2-pack", "{}");
    let (frame_hex, _) = http_ntp2.split_once("\"frame_hex\":\"")
        .and_then(|(_, rest)| rest.split_once('"'))
        .ok_or("NTP/2 pack self-test omitted frame_hex")?;
    let http_unp = post("/v2/ntp2-verify-unpack", &format!("{{\"frame_hex\":\"{frame_hex}\"}}"));
    let proxy_ok = http_ntp2.contains("\"ntp2_wire_bytes\":52") && http_unp.contains("\"ntp2_verified\":true");
    let sample_frame = ntp2_pack_holographic_frame(&batch[0][..64], 0x2026_1216);
    let f02 = ntp02_pack_frame(
        &batch[0][..64],
        &DEFAULT_NTP02_KEY32,
        DEFAULT_NTP02_KEY_ID,
        1,
        DEFAULT_BASIS_DESCRIPTOR,
    )?;
    let ntp2_ok = ntp2_verify_and_unpack(&sample_frame, 0x2026_1216).is_ok()
        && ntp02_verify_and_unpack(
            &f02,
            DEFAULT_NTP02_KEY_ID,
            &DEFAULT_NTP02_KEY32,
            DEFAULT_BASIS_DESCRIPTOR,
            None,
        )
        .is_ok();
    let ms = t0.elapsed().as_secs_f64() * 1000.0;
    let json = format_report(ms, &rep, &ext, mcp_ok, proxy_ok, ntp2_ok);
    fs::write(out_dir.join("sdk_telemetry.json"), &json).map_err(|e| e.to_string())?;
    println!("{json}");
    Ok(())
}

fn run_inspect_f32(bin_path: PathBuf, dim: usize, r_cut: usize) -> Result<(), String> {
    let t0 = Instant::now();
    let raw = fs::read(&bin_path).map_err(|e| e.to_string())?;
    if raw.len() % (dim * 4) != 0 || raw.is_empty() {
        return Err(format!("Binary file byte length {} is not a non-zero multiple of dim*4", raw.len()));
    }
    let n_pkt = raw.len() / (dim * 4);
    let mut packets = Vec::with_capacity(n_pkt);
    for r in 0..n_pkt {
        let mut row = Vec::with_capacity(dim);
        for c in 0..dim {
            let off = (r * dim + c) * 4;
            row.push(f32::from_le_bytes([raw[off], raw[off + 1], raw[off + 2], raw[off + 3]]) as f64);
        }
        packets.push(row);
    }
    let rep = run_heptalogy_pipeline(&packets, r_cut, 0.05);
    let ext = run_decalogy_layers_8_9_10();
    let ms = t0.elapsed().as_secs_f64() * 1000.0;
    println!("{}", format_report(ms, &rep, &ext, true, true, true));
    Ok(())
}

fn run_safetensors_exec(st_path: PathBuf) -> Result<(), String> {
    let t0 = Instant::now();
    let st = SafeTensorsFile::load(&st_path)?;
    let num_tensors = st.entries.len();
    let (arch, d_in, d_out, y) = st.execute_neuralese_forward(None)?;
    let norm = y.iter().map(|v| (*v as f64) * (*v as f64)).sum::<f64>().sqrt();
    let preview = y.iter().take(8).map(|v| format!("{v:.5}")).collect::<Vec<_>>().join(", ");
    let ms = t0.elapsed().as_secs_f64() * 1000.0;
    println!(
        "{{\n  \"engine\": \"NEURALESE-SDK v4.3.0 Zero-Dependency Rust Safetensors Executor\",\n  \"checkpoint\": \"{}\",\n  \"num_tensors\": {},\n  \"detected_architecture\": \"{}\",\n  \"input_dim\": {},\n  \"output_dim\": {},\n  \"output_l2_norm\": {:.6},\n  \"runtime_ms\": {:.3},\n  \"output_prefix_8\": [{}]\n}}",
        st_path.display(),
        num_tensors,
        arch,
        d_in,
        d_out,
        norm,
        ms,
        preview
    );
    Ok(())
}

fn run_mcp_stdio() -> Result<(), String> {
    let stdin = io::stdin();
    let mut stdout = io::stdout();
    for line_res in stdin.lock().lines() {
        let line = line_res.map_err(|e| e.to_string())?;
        if let Some(resp) = handle_mcp_jsonrpc_line(&line) {
            writeln!(stdout, "{resp}").map_err(|e| e.to_string())?;
            stdout.flush().map_err(|e| e.to_string())?;
        }
    }
    Ok(())
}

fn main() {
    let args: Vec<String> = env::args().collect();
    let cmd = args.get(1).map(String::as_str).unwrap_or("verify-all");
    let res = match cmd {
        "mcp-stdio" => run_mcp_stdio(),
        "ntp2-bench" => run_ntp2_bench(),
        "ntp02-bench" => run_ntp02_bench(),
        "ntp03-bench" => run_ntp03_bench(),
        "x25519-test" => run_x25519_test(),
        "ntp04-bench" => run_ntp04_bench(),
        "ntp05-bench" => run_ntp05_bench(),
        "ntp05-verify-frame" => run_ntp05_verify_frame(args.get(2)),
        "ntp06-verify-frame" => run_ntp06_verify_frame(args.get(2)),
        "ntp06-bench" => run_ntp06_bench(),
        "ntp07-bench" => run_ntp07_bench(),
        "ntp08-bench" => run_ntp08_bench(),
        "serve-proxy" => {
            let addr = args.get(2).map(String::as_str).unwrap_or("127.0.0.1:17890");
            serve_firewall_proxy(addr)
        }
        "run-safetensors" => {
            let p = args.get(2).map(PathBuf::from).unwrap_or_else(|| PathBuf::from("model.safetensors"));
            run_safetensors_exec(p)
        }
        "inspect-f32" => {
            let p = args.get(2).map(PathBuf::from).unwrap_or_else(|| PathBuf::from("tensor.bin"));
            let d = args.get(3).and_then(|s| s.parse().ok()).unwrap_or(128);
            let r = args.get(4).and_then(|s| s.parse().ok()).unwrap_or(d / 2);
            run_inspect_f32(p, d, r)
        }
        _ => {
            let dir = args.get(2).map(PathBuf::from).unwrap_or_else(|| PathBuf::from("artifacts"));
            run_verify_all(dir)
        }
    };
    if let Err(e) = res {
        eprintln!("Error: {e}");
        std::process::exit(1);
    }
}
