//! Native JSON-RPC 2.0 MCP Server (stdio & HTTP `/mcp`) exposing 14 NALA-ECC-RS Tools.
//! Enables seamless Skill-DAG composition inside NALA-OS, Antigravity, Codex, ZCode, and OpenCode.

use crate::control_plane::{
    analyze_session_cost_and_compact, compute_tool_risk, discover_ancestor_ecc_configs,
    load_layered_ecc_config, multi_ide_harness_bridge, parse_plan_canvas_markdown,
    verify_pi_core_skill_safety,
};
use crate::dream_rsi::{
    compile_ide_prompt, create_ncsp_snapshot, execute_2click_proposal, proposals_matrix_json,
    run_reproducible_claim_verification,
};
use crate::gateguard::{GateGuardState, evaluate_file_edit, evaluate_shell_command};
use crate::json::{JsonValue, num_val, obj, parse_json, str_val};
use crate::security::{audit_directory_zero_pii, scan_governance_secrets};
use std::collections::BTreeMap;
use std::io::{self, BufRead, Write};
use std::path::Path;

pub const MCP_PROTOCOL_VERSION: &str = "2024-11-05";

pub fn tool_definitions() -> JsonValue {
    let specs: &[(&str, &str)] = &[
        ("ecc_gateguard_file", "Evaluate a file edit through GateGuard (sensitive targets, symlink realpath PR #3655, comment/U+2028 guard, PR #4446 secret capture)."),
        ("ecc_gateguard_shell", "Classify and gate a shell command behind reserved words (PR #4494) and read-only rules (#2573)."),
        ("ecc_secret_scan", "Run Zero-ReDoS O(n) Governance Secret Capture (PR #4446: OpenSSH/PGP, github_pat_, sk-, AKIA, unquoted secrets)."),
        ("ecc_risk_score", "Compute 4-factor ECC 2.0 tool risk score and suggested action (allow/review/require_confirmation/block)."),
        ("ecc_config_resolve", "Resolve root-to-leaf ancestor ecc2.toml layering (PR #4547) for any project directory."),
        ("ecc_cost_compact", "Compute accurate cached vs. uncached session cost and strategic-compact threshold (PR #4618)."),
        ("ecc_canvas_parse", "Run O(n) Plan/UI Canvas Markdown link & checkbox parser (PR #4600)."),
        ("ecc_pi_core_verify", "Verify a SKILL.md against ECC v2.2.2 Pi-Core safety rules (pipe-to-shell, secrets, home paths, frontmatter)."),
        ("ecc_harness_bridge", "Inspect Multi-IDE Harness Bridge status (Claude Code CLAUDE_CONFIG_DIR, Antigravity, Codex, OpenCode, ZCode, Hermes)."),
        ("ecc_dream_proposals", "Return NALA Dream / Software-Pearls / REA / RSI evolution proposals with Solution & Delta Matrix."),
        ("ecc_dream_apply_2click", "Execute a Dream/RSI proposal via the mandatory 2-Click confirmation gate + atomic NCSP v2.5 snapshot."),
        ("ecc_compile_ide_prompt", "Compile a ready-to-paste Codex, Antigravity, ZCode, or OpenCode prompt ending verbatim with TheStandart directive."),
        ("ecc_ncsp_snapshot", "Create an atomic NCSP v2.5 SHA-256 snapshot and executable rollback.sh."),
        ("ecc_verify_claims", "Run the 9-check reproducible SHA-256 verification harness proving all upstream Dec 2026 & sHeriFF gates."),
    ];

    let arr: Vec<JsonValue> = specs
        .iter()
        .map(|(name, desc)| {
            let mut schema = BTreeMap::new();
            schema.insert("type".to_string(), str_val("object"));
            schema.insert("properties".to_string(), JsonValue::Object(BTreeMap::new()));
            obj(vec![
                ("name", str_val(*name)),
                ("description", str_val(*desc)),
                ("inputSchema", JsonValue::Object(schema)),
            ])
        })
        .collect();
    JsonValue::Array(arr)
}

pub fn handle_mcp_request(raw_json: &str, version: &str) -> String {
    let Ok(req) = parse_json(raw_json) else {
        return rpc_error(JsonValue::Null, -32700, "Parse error");
    };
    let id = req.get("id").cloned().unwrap_or(JsonValue::Null);
    let method = req.get("method").and_then(|v| v.as_str()).unwrap_or("");

    match method {
        "initialize" => rpc_ok(
            id,
            obj(vec![
                ("protocolVersion", str_val(MCP_PROTOCOL_VERSION)),
                ("capabilities", obj(vec![("tools", JsonValue::Object(BTreeMap::new()))])),
                (
                    "serverInfo",
                    obj(vec![
                        ("name", str_val("nala-ecc-rs")),
                        ("version", str_val(version)),
                    ]),
                ),
            ]),
        ),
        // Upstream v2.2.2 fix (380f4b35): accept reserved `_meta` parameter on ping requests cleanly.
        "ping" => rpc_ok(id, JsonValue::Object(BTreeMap::new())),
        "tools/list" => rpc_ok(id, obj(vec![("tools", tool_definitions())])),
        "tools/call" => {
            let params = req.get("params");
            let name = params
                .and_then(|p| p.get("name"))
                .and_then(|v| v.as_str())
                .unwrap_or("");
            let args = params
                .and_then(|p| p.get("arguments"))
                .cloned()
                .unwrap_or_else(|| JsonValue::Object(BTreeMap::new()));

            let payload = dispatch_tool(name, &args);
            let content = JsonValue::Array(vec![obj(vec![
                ("type", str_val("text")),
                ("text", str_val(payload.to_pretty_json())),
            ])]);
            rpc_ok(id, obj(vec![("content", content)]))
        }
        _ => rpc_error(id, -32601, "Method not found"),
    }
}

fn dispatch_tool(name: &str, args: &JsonValue) -> JsonValue {
    let cwd = std::env::current_dir().unwrap_or_else(|_| Path::new(".").to_path_buf());
    match name {
        "ecc_gateguard_file" => {
            let path = args.get("path").and_then(|v| v.as_str()).unwrap_or("src/lib.rs");
            let diff = args.get("diff").and_then(|v| v.as_str()).unwrap_or("");
            let prior = args.get("prior_search").and_then(|v| v.as_bool()).unwrap_or(false);
            let subagent = args.get("is_subagent").and_then(|v| v.as_bool()).unwrap_or(false);
            let mut st = GateGuardState::default();
            evaluate_file_edit(&mut st, path, diff, Some(&cwd), prior, subagent).to_json()
        }
        "ecc_gateguard_shell" => {
            let cmd = args.get("command").and_then(|v| v.as_str()).unwrap_or("git status");
            evaluate_shell_command(cmd)
        }
        "ecc_secret_scan" => {
            let text = args.get("text").and_then(|v| v.as_str()).unwrap_or("");
            let hits = scan_governance_secrets(text);
            obj(vec![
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
            ])
        }
        "ecc_risk_score" => {
            let tool = args.get("tool").and_then(|v| v.as_str()).unwrap_or("bash");
            let input = args.get("input").and_then(|v| v.as_str()).unwrap_or("");
            compute_tool_risk(tool, input)
        }
        "ecc_config_resolve" => {
            let dir = args.get("dir").and_then(|v| v.as_str()).map(Path::new).unwrap_or(&cwd);
            let chain = discover_ancestor_ecc_configs(dir);
            let merged = load_layered_ecc_config(&chain);
            let mut cfg_map = BTreeMap::new();
            for (k, v) in merged {
                cfg_map.insert(k, str_val(v));
            }
            obj(vec![
                (
                    "files_root_to_leaf",
                    JsonValue::Array(chain.iter().map(|p| str_val(p.display().to_string())).collect()),
                ),
                ("resolved", JsonValue::Object(cfg_map)),
            ])
        }
        "ecc_cost_compact" => {
            let input = args.get("input_tokens").and_then(|v| v.as_u64()).unwrap_or(120_000);
            let cached = args.get("cached_input_tokens").and_then(|v| v.as_u64()).unwrap_or(80_000);
            let output = args.get("output_tokens").and_then(|v| v.as_u64()).unwrap_or(8_000);
            let limit = args.get("context_limit").and_then(|v| v.as_u64()).unwrap_or(200_000);
            analyze_session_cost_and_compact(input, cached, output, limit, 3.0, 15.0)
        }
        "ecc_canvas_parse" => {
            let md = args.get("markdown").and_then(|v| v.as_str()).unwrap_or("");
            parse_plan_canvas_markdown(md)
        }
        "ecc_pi_core_verify" => {
            let md = args.get("skill_md").and_then(|v| v.as_str()).unwrap_or("");
            verify_pi_core_skill_safety(md)
        }
        "ecc_harness_bridge" => multi_ide_harness_bridge(),
        "ecc_dream_proposals" => proposals_matrix_json(),
        "ecc_dream_apply_2click" => {
            let id = args.get("proposal_id").and_then(|v| v.as_str()).unwrap_or("");
            let step2 = args.get("confirm_step2").and_then(|v| v.as_bool()).unwrap_or(false);
            execute_2click_proposal(&cwd, id, step2)
                .unwrap_or_else(|e| obj(vec![("error", str_val(e))]))
        }
        "ecc_compile_ide_prompt" => {
            let ide = args.get("ide").and_then(|v| v.as_str()).unwrap_or("Antigravity");
            let id = args
                .get("proposal_id")
                .and_then(|v| v.as_str())
                .unwrap_or("ECC-DREAM-02-LIVE-WORKTREE-DIFF-ARBITER");
            match compile_ide_prompt(ide, id) {
                Ok(prompt) => obj(vec![("ide", str_val(ide)), ("prompt", str_val(prompt))]),
                Err(e) => obj(vec![("error", str_val(e))]),
            }
        }
        "ecc_ncsp_snapshot" => {
            let label = args.get("label").and_then(|v| v.as_str()).unwrap_or("mcp_snapshot");
            create_ncsp_snapshot(&cwd, label).unwrap_or_else(|e| obj(vec![("error", str_val(e))]))
        }
        "ecc_verify_claims" => run_reproducible_claim_verification(),
        "ecc_audit_pii" => audit_directory_zero_pii(&cwd),
        _ => obj(vec![("error", str_val(format!("unknown tool '{}'", name)))]),
    }
}

pub fn run_stdio_mcp_server(version: &str) -> io::Result<()> {
    let stdin = io::stdin();
    let mut stdout = io::stdout().lock();
    for line in stdin.lock().lines() {
        let line = line?;
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let resp = handle_mcp_request(trimmed, version);
        writeln!(stdout, "{}", resp)?;
        stdout.flush()?;
    }
    Ok(())
}

fn rpc_ok(id: JsonValue, result: JsonValue) -> String {
    obj(vec![
        ("jsonrpc", str_val("2.0")),
        ("id", id),
        ("result", result),
    ])
    .to_canonical_json()
}

fn rpc_error(id: JsonValue, code: i64, message: &str) -> String {
    obj(vec![
        ("jsonrpc", str_val("2.0")),
        ("id", id),
        (
            "error",
            obj(vec![
                ("code", num_val(code as f64)),
                ("message", str_val(message)),
            ]),
        ),
    ])
    .to_canonical_json()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mcp_lists_14_tools_and_accepts_ping_with_meta() {
        let list_raw = handle_mcp_request(r#"{"jsonrpc":"2.0","id":1,"method":"tools/list"}"#, "2.3.0-nala.6.6.6");
        let parsed = parse_json(&list_raw).unwrap();
        let tools = parsed.get("result").and_then(|r| r.get("tools")).and_then(|t| t.as_array()).unwrap();
        assert_eq!(tools.len(), 14);

        let ping_raw = handle_mcp_request(
            r#"{"jsonrpc":"2.0","id":2,"method":"ping","params":{"_meta":{"progressToken":"p1"}}}"#,
            "2.3.0-nala.6.6.6",
        );
        assert!(ping_raw.contains("\"result\":{}"));
    }
}
