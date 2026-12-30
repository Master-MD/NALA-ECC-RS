//! NALA-ECC-RS CLI Entrypoint — 100% Pure Safe Rust (0 Crates, 0% Python, 0% Node.js).

#![forbid(unsafe_code)]

use nala_ecc_rs::control_plane::{
    analyze_session_cost_and_compact, compute_tool_risk, discover_ancestor_ecc_configs,
    load_layered_ecc_config, multi_ide_harness_bridge, parse_plan_canvas_markdown,
    verify_pi_core_skill_safety,
};
use nala_ecc_rs::dream_rsi::{
    compile_ide_prompt, create_ncsp_snapshot, execute_2click_proposal, proposals_matrix_json,
    run_reproducible_claim_verification,
};
use nala_ecc_rs::gateguard::{GateGuardState, evaluate_file_edit, evaluate_shell_command};
use nala_ecc_rs::harness_eval::{CandidateSpec, HarnessEvalRegistry, PairedSample, PromotionPolicy};
use nala_ecc_rs::json::{JsonValue, bool_val, num_val, obj, parse_json, str_val};
use nala_ecc_rs::mcp::run_stdio_mcp_server;
use nala_ecc_rs::security::{audit_directory_zero_pii, scan_governance_secrets};
use nala_ecc_rs::server::run_http_server;
use nala_ecc_rs::{UPSTREAM_ECC_SYNC, version_ssot};
use std::collections::BTreeMap;
use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process;

fn main() {
    let args: Vec<String> = env::args().skip(1).collect();
    if args.is_empty() || matches!(args[0].as_str(), "-h" | "--help" | "help") {
        print_help();
        return;
    }

    let cwd = env::current_dir().unwrap_or_else(|_| PathBuf::from("."));

    match args[0].as_str() {
        "-V" | "--version" | "version" => {
            println!("nala-ecc-rs {} (sync: {})", version_ssot(), UPSTREAM_ECC_SYNC);
        }
        "doctor" => {
            let claims = run_reproducible_claim_verification();
            let pii = audit_directory_zero_pii(&cwd);
            let bridge = multi_ide_harness_bridge();
            let report = obj(vec![
                ("engine", str_val("NALA-ECC-RS")),
                ("version", str_val(version_ssot())),
                ("upstream_sync", str_val(UPSTREAM_ECC_SYNC)),
                ("os", str_val(env::consts::OS)),
                ("arch", str_val(env::consts::ARCH)),
                ("zero_crates", bool_val(true)),
                ("zero_unsafe", bool_val(true)),
                ("zero_python", bool_val(true)),
                ("zero_telemetry", bool_val(true)),
                ("verify_claims", claims),
                ("zero_pii_audit", pii),
                ("harness_bridge", bridge),
            ]);
            println!("{}", report.to_pretty_json());
        }
        "verify-claims" => {
            let report = run_reproducible_claim_verification();
            println!("{}", report.to_pretty_json());
            if report.get("all_passed").and_then(|v| v.as_bool()) != Some(true) {
                process::exit(1);
            }
        }
        "gateguard" => {
            let sub = args.get(1).map(String::as_str).unwrap_or("shell");
            if sub == "file" {
                let target = args.get(2).map(String::as_str).unwrap_or("src/main.rs");
                let diff = args.get(3).map(String::as_str).unwrap_or("");
                let mut st = GateGuardState::default();
                println!(
                    "{}",
                    evaluate_file_edit(&mut st, target, diff, Some(&cwd), false, false)
                        .to_json()
                        .to_pretty_json()
                );
            } else {
                let cmd = if sub == "shell" {
                    args[2..].join(" ")
                } else {
                    args[1..].join(" ")
                };
                println!("{}", evaluate_shell_command(&cmd).to_pretty_json());
            }
        }
        "secret-scan" => {
            let target = args.get(1).map(String::as_str).unwrap_or(".");
            let text = fs::read_to_string(target).unwrap_or_else(|_| target.to_string());
            let hits = scan_governance_secrets(&text);
            let out = obj(vec![
                ("hit_count", num_val(hits.len() as f64)),
                (
                    "findings",
                    JsonValue::Array(
                        hits.into_iter()
                            .map(|h| {
                                obj(vec![
                                    ("kind", str_val(h.kind)),
                                    ("line", num_val(h.line as f64)),
                                    ("preview", str_val(h.redacted_preview)),
                                ])
                            })
                            .collect(),
                    ),
                ),
            ]);
            println!("{}", out.to_pretty_json());
            if out.get("hit_count").and_then(|v| v.as_u64()).unwrap_or(0) > 0 {
                process::exit(2);
            }
        }
        "risk" => {
            let tool = args.get(1).map(String::as_str).unwrap_or("bash");
            let input = args.get(2..).map(|s| s.join(" ")).unwrap_or_default();
            println!("{}", compute_tool_risk(tool, &input).to_pretty_json());
        }
        "cost" => {
            let input = parse_u64_flag(&args, "--input", 150_000);
            let cached = parse_u64_flag(&args, "--cached", 90_000);
            let output = parse_u64_flag(&args, "--output", 12_000);
            let limit = parse_u64_flag(&args, "--limit", 200_000);
            println!(
                "{}",
                analyze_session_cost_and_compact(input, cached, output, limit, 3.0, 15.0)
                    .to_pretty_json()
            );
        }
        "canvas" => {
            let path = args.get(1).map(String::as_str).unwrap_or("README.md");
            let md = fs::read_to_string(path).unwrap_or_else(|_| path.to_string());
            println!("{}", parse_plan_canvas_markdown(&md).to_pretty_json());
        }
        "pi-verify" => {
            let path = args.get(1).map(String::as_str).unwrap_or("SKILL.md");
            let md = fs::read_to_string(path).unwrap_or_else(|e| {
                eprintln!("Error reading {}: {}", path, e);
                process::exit(1);
            });
            let res = verify_pi_core_skill_safety(&md);
            println!("{}", res.to_pretty_json());
            if res.get("passed").and_then(|v| v.as_bool()) != Some(true) {
                process::exit(1);
            }
        }
        "config" => {
            let dir = args.get(1).map(Path::new).unwrap_or(&cwd);
            let chain = discover_ancestor_ecc_configs(dir);
            let merged = load_layered_ecc_config(&chain);
            let mut m = BTreeMap::new();
            for (k, v) in merged {
                m.insert(k, str_val(v));
            }
            let out = obj(vec![
                (
                    "files_root_to_leaf",
                    JsonValue::Array(chain.iter().map(|p| str_val(p.display().to_string())).collect()),
                ),
                ("resolved", JsonValue::Object(m)),
            ]);
            println!("{}", out.to_pretty_json());
        }
        "harness-eval" => {
            let mut reg = HarnessEvalRegistry::default();
            let base = CandidateSpec::new(
                parse_json(r#"{"profile":"developer","compact_pct":78}"#).unwrap(),
                vec!["trace://baseline-1".into()],
                vec!["evidence://baseline-approval".into()],
            )
            .unwrap();
            let cand = CandidateSpec::new(
                parse_json(r#"{"profile":"developer","compact_pct":72,"gateguard":"strict"}"#).unwrap(),
                vec!["trace://candidate-2".into()],
                vec!["evidence://triple-council-r4".into()],
            )
            .unwrap();
            let base_id = reg.record(base).unwrap();
            let cand_id = reg.record(cand).unwrap();
            reg.activate_initial(&base_id).unwrap();
            let samples = vec![
                PairedSample { seed: 1, candidate_score: 0.94, baseline_score: 0.81 },
                PairedSample { seed: 2, candidate_score: 0.92, baseline_score: 0.80 },
                PairedSample { seed: 3, candidate_score: 0.95, baseline_score: 0.83 },
            ];
            let (dec, promoted, rolled_back) = reg
                .evaluate_and_promote(&cand_id, &samples, &PromotionPolicy::default(), true)
                .unwrap();
            let out = obj(vec![
                ("baseline_id", str_val(base_id)),
                ("candidate_id", str_val(cand_id)),
                ("decision", dec.to_json()),
                ("promoted", bool_val(promoted)),
                ("rolled_back", bool_val(rolled_back)),
                ("audit_chain_valid", bool_val(reg.verify_audit_chain())),
                ("audit_entries", num_val(reg.audit_log.len() as f64)),
            ]);
            println!("{}", out.to_pretty_json());
        }
        "bridge" => {
            println!("{}", multi_ide_harness_bridge().to_pretty_json());
        }
        "dream" => {
            if let Some(pos) = args.iter().position(|a| a == "--compile-prompt") {
                let ide = args.get(pos + 1).map(String::as_str).unwrap_or("Antigravity");
                let prop = args
                    .iter()
                    .position(|a| a == "--proposal")
                    .and_then(|i| args.get(i + 1))
                    .map(String::as_str)
                    .unwrap_or("ECC-DREAM-02-LIVE-WORKTREE-DIFF-ARBITER");
                match compile_ide_prompt(ide, prop) {
                    Ok(p) => println!("{}", p),
                    Err(e) => {
                        eprintln!("Error: {}", e);
                        process::exit(1);
                    }
                }
            } else if let Some(pos) = args.iter().position(|a| a == "--apply") {
                let prop = args.get(pos + 1).map(String::as_str).unwrap_or("");
                let step2 = args.iter().any(|a| a == "--confirm-step2");
                match execute_2click_proposal(&cwd, prop, step2) {
                    Ok(res) => println!("{}", res.to_pretty_json()),
                    Err(e) => {
                        eprintln!("Error: {}", e);
                        process::exit(1);
                    }
                }
            } else {
                println!("{}", proposals_matrix_json().to_pretty_json());
            }
        }
        "audit-pii" => {
            let dir = args.get(1).map(Path::new).unwrap_or(&cwd);
            let res = audit_directory_zero_pii(dir);
            println!("{}", res.to_pretty_json());
            if res.get("clean").and_then(|v| v.as_bool()) != Some(true) {
                process::exit(1);
            }
        }
        "snapshot" => {
            let label = args.get(1).map(String::as_str).unwrap_or("manual");
            match create_ncsp_snapshot(&cwd, label) {
                Ok(res) => println!("{}", res.to_pretty_json()),
                Err(e) => {
                    eprintln!("Snapshot error: {}", e);
                    process::exit(1);
                }
            }
        }
        "serve" => {
            let port = parse_u64_flag(&args, "--port", 18798) as u16;
            if let Err(e) = run_http_server(port, cwd) {
                eprintln!("Server error: {}", e);
                process::exit(1);
            }
        }
        "mcp" => {
            if let Err(e) = run_stdio_mcp_server(version_ssot()) {
                eprintln!("MCP stdio error: {}", e);
                process::exit(1);
            }
        }
        other => {
            eprintln!("Unknown command '{}'. Run `nala-ecc-rs --help`.", other);
            process::exit(1);
        }
    }
}

fn parse_u64_flag(args: &[String], flag: &str, default: u64) -> u64 {
    args.iter()
        .position(|a| a == flag)
        .and_then(|i| args.get(i + 1))
        .and_then(|v| v.parse::<u64>().ok())
        .unwrap_or(default)
}

fn print_help() {
    println!(
        "NALA-ECC-RS v{} — 100% Pure Safe Rust Agent Harness Performance & Security System\n\
         Synced with Upstream: {}\n\n\
         USAGE:\n\
           nala-ecc-rs <COMMAND> [OPTIONS]\n\n\
         COMMANDS:\n\
           doctor                      Full hardware, claims, Zero-PII & Multi-IDE diagnostics\n\
           verify-claims               Run 9-check SHA-256 attested upstream & sHeriFF proof harness\n\
           gateguard shell <cmd>       Classify shell command behind reserved words (PR #4494)\n\
           gateguard file <path> <txt> Evaluate file edit (sensitive paths, PR #3655, #4446, U+2028)\n\
           secret-scan <file|text>     Zero-ReDoS O(n) Governance Secret Capture (PR #4446)\n\
           risk <tool> <input>         4-factor ECC 2.0 tool risk assessment\n\
           cost [--input N --cached N] Accurate session cost & strategic-compact advisor (PR #4618)\n\
           canvas <file.md>            O(n) Plan/UI Canvas Markdown link & task parser (PR #4600)\n\
           pi-verify <SKILL.md>        ECC v2.2.2 Pi-Core curated skill safety gate\n\
           config [dir]                Resolve root-to-leaf ancestor ecc2.toml layering (PR #4547)\n\
           harness-eval                Run deterministic SHA-256 paired-seed evaluation & audit demo\n\
           bridge                      Inspect Multi-IDE Harness Bridge (Claude/AGY/Codex/OpenCode/ZCode)\n\
           dream                       List Dream / Software-Pearls / REA / RSI Solution & Delta Matrix\n\
           dream --apply <ID> [--confirm-step2]\n\
                                       Execute proposal through strict 2-Click Gate + NCSP snapshot\n\
           dream --compile-prompt <Codex|Antigravity|ZCode|OpenCode> --proposal <ID>\n\
                                       Compile prompt with mandatory verbatim TheStandart footer\n\
           audit-pii [dir]             Run sHeriFF Zero-PII & Secret Gate audit\n\
           snapshot [label]            Create atomic NCSP v2.5 SHA-256 snapshot + rollback.sh\n\
           serve [--port 18798]        Launch Offline AAA Cockpit & API (CAS fallback 18798->18800)\n\
           mcp                         Start 14-tool stdio JSON-RPC 2.0 MCP Server\n",
        version_ssot(),
        UPSTREAM_ECC_SYNC
    );
}
