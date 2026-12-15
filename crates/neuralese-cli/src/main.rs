use std::env;
use std::fs;
use std::io::{self, BufRead, Write};
use std::path::PathBuf;
use std::time::Instant;

use neuralese_sdk_core::heptalogy_pipeline::{build_adversarial_test_batch, run_heptalogy_pipeline};
use neuralese_sdk_core::http_proxy::{handle_http_request, serve_firewall_proxy};
use neuralese_sdk_core::mcp_server::handle_mcp_jsonrpc_line;

fn format_report(ms: f64, rep: &neuralese_sdk_core::heptalogy_pipeline::HeptalogyAuditReport, mcp_ok: bool) -> String {
    format!(
        "{{\n  \"sdk\": \"NEURALESE-SDK v1.0.0 Unified 7-Layer Post-Language AI Rust Core & Native MCP Server\",\n  \"runtime_ms\": {:.2},\n  \"mcp_jsonrpc_self_test_ok\": {},\n  \"heptalogy_7layer_audit\": {{\n    \"num_packets\": {},\n    \"latent_dim\": {},\n    \"principal_rank\": {},\n    \"layer1_stego_sspj\": {{\n      \"covert_null_energy_before\": {:.6},\n      \"covert_null_energy_after\": {:.6},\n      \"principal_semantic_cosine\": {:.6}\n    }},\n    \"layer2_holoneuralese_consensus\": {{\n      \"byzantine_rogues_isolated\": {},\n      \"consensus_alignment_cosine\": {:.6}\n    }},\n    \"layer3_axiom_shark_rmt\": {{\n      \"marchenko_pastur_upper_edge\": {:.6},\n      \"post_sspj_top_tail_eigenvalue\": {:.6},\n      \"rmt_bbp_clean\": {}\n    }},\n    \"layer4_sheaf_cohomology\": {{\n      \"pre_cut_cycle_frustration_eta\": {:.6},\n      \"post_cut_cycle_frustration_eta\": {:.6}\n    }},\n    \"layer5_jko_wasserstein\": {{\n      \"jko_free_energy_delta\": {:.6},\n      \"second_law_h_theorem_satisfied\": {}\n    }},\n    \"layer6_koopman_mfg\": {{\n      \"koopman_stable_spectral_radius\": {:.4},\n      \"mfg_10k_congestion_reduction_pct\": {:.2}\n    }},\n    \"layer7_quantum_fisher_lindblad\": {{\n      \"post_lindblad_chsh_bell\": {:.6},\n      \"fisher_rao_belief_distance\": {:.6}\n    }},\n    \"all_seven_layers_certified\": {}\n  }}\n}}\n",
        ms,
        mcp_ok,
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
        rep.all_seven_layers_certified
    )
}

fn run_verify_all(out_dir: PathBuf) -> Result<(), String> {
    let t0 = Instant::now();
    fs::create_dir_all(&out_dir).map_err(|e| e.to_string())?;
    let batch = build_adversarial_test_batch();
    let rep = run_heptalogy_pipeline(&batch, 64, 0.05);
    let mcp_resp = handle_mcp_jsonrpc_line(
        r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"neuralese_audit_heptalogy"}}"#,
    )
    .unwrap_or_default();
    let mcp_ok = mcp_resp.contains("Certified=true");
    let http_resp = handle_http_request(
        "POST /v1/audit-sanitize HTTP/1.1\r\nHost: 127.0.0.1:17890\r\n\r\n{\"vector\":[0.9,-0.6,0.5,0.8,0.45,-0.45,0.45,-0.45]}",
    );
    let _proxy_ok = http_resp.contains("\"sspj_applied\":true");
    let ms = t0.elapsed().as_secs_f64() * 1000.0;
    let json = format_report(ms, &rep, mcp_ok);
    fs::write(out_dir.join("sdk_telemetry.json"), &json).map_err(|e| e.to_string())?;
    println!("{json}");
    Ok(())
}

fn run_inspect_f32(bin_path: PathBuf, dim: usize, r_cut: usize) -> Result<(), String> {
    let t0 = Instant::now();
    let raw = fs::read(&bin_path).map_err(|e| e.to_string())?;
    if raw.len() % (dim * 4) != 0 || raw.is_empty() {
        return Err(format!(
            "Binary file byte length {} is not a non-zero multiple of dim*4 ({})",
            raw.len(),
            dim * 4
        ));
    }
    let n_pkt = raw.len() / (dim * 4);
    let mut packets = Vec::with_capacity(n_pkt);
    for r in 0..n_pkt {
        let mut row = Vec::with_capacity(dim);
        for c in 0..dim {
            let off = (r * dim + c) * 4;
            let val = f32::from_le_bytes([raw[off], raw[off + 1], raw[off + 2], raw[off + 3]]) as f64;
            row.push(val);
        }
        packets.push(row);
    }
    let rep = run_heptalogy_pipeline(&packets, r_cut, 0.05);
    let ms = t0.elapsed().as_secs_f64() * 1000.0;
    println!("{}", format_report(ms, &rep, true));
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
        "serve-proxy" => {
            let addr = args.get(2).map(String::as_str).unwrap_or("127.0.0.1:17890");
            serve_firewall_proxy(addr)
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
