//! Hardened Loopback HTTP Server, REST API, MCP `/mcp` Bridge & Offline AAA Swiss-Precision Cockpit.
//!
//! Triple-Council R2/R3/R4 Directives implemented:
//! - Lock-free `AtomicU16` CAS Port-Fallback (`18798 -> 18799 -> 18800`) preventing port collisions
//! - Strict loopback-only binding (`127.0.0.1`), 0% telemetry
//! - sHeriFF SEC-04 (10 MiB HTTP 413 body limit) & SEC-05 hardened security headers

use crate::control_plane::{
    analyze_session_cost_and_compact, compute_tool_risk, multi_ide_harness_bridge,
    parse_plan_canvas_markdown, verify_pi_core_skill_safety,
};
use crate::dream_rsi::{
    compile_ide_prompt, execute_2click_proposal, proposals_matrix_json,
    run_reproducible_claim_verification,
};
use crate::gateguard::{GateGuardState, evaluate_file_edit, evaluate_shell_command};
use crate::json::{JsonValue, bool_val, num_val, obj, parse_json, str_val};
use crate::mcp::handle_mcp_request;
use crate::security::{MAX_HTTP_BODY_BYTES, scan_governance_secrets};
use crate::{UPSTREAM_ECC_SYNC, version_ssot};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU16, Ordering};

const COCKPIT_HTML: &str = include_str!("../assets/cockpit.html");
static ACTIVE_BOUND_PORT: AtomicU16 = AtomicU16::new(0);

/// Bind strictly on loopback with lock-free AtomicU16 CAS fallback across `18798 -> 18799 -> 18800`.
pub fn bind_with_cas_fallback(requested_port: u16) -> Result<(TcpListener, u16), String> {
    let candidates: Vec<u16> = if requested_port == 0 {
        vec![0]
    } else if requested_port == 18798 {
        vec![18798, 18799, 18800]
    } else {
        vec![requested_port, requested_port.saturating_add(1), requested_port.saturating_add(2)]
    };

    let mut last_err = String::new();
    for port in candidates {
        match TcpListener::bind(("127.0.0.1", port)) {
            Ok(listener) => {
                let actual = listener.local_addr().map(|a| a.port()).unwrap_or(port);
                let _ = ACTIVE_BOUND_PORT.compare_exchange(
                    ACTIVE_BOUND_PORT.load(Ordering::Acquire),
                    actual,
                    Ordering::AcqRel,
                    Ordering::Acquire,
                );
                return Ok((listener, actual));
            }
            Err(e) => {
                last_err = format!("127.0.0.1:{}: {}", port, e);
            }
        }
    }
    Err(format!("CAS port fallback exhausted: {}", last_err))
}

pub fn run_http_server(requested_port: u16, root: PathBuf) -> Result<(), String> {
    let (listener, bound_port) = bind_with_cas_fallback(requested_port)?;
    println!(
        "NALA-ECC-RS v{} AAA Cockpit & API listening on http://127.0.0.1:{}/ (CAS fallback active, 0% telemetry)",
        version_ssot(),
        bound_port
    );

    for stream in listener.incoming().flatten() {
        let root_clone = root.clone();
        std::thread::spawn(move || {
            let _ = handle_connection(stream, &root_clone, bound_port);
        });
    }
    Ok(())
}

fn handle_connection(mut stream: TcpStream, root: &PathBuf, bound_port: u16) -> std::io::Result<()> {
    let _ = stream.set_read_timeout(Some(std::time::Duration::from_secs(10)));
    let mut reader = BufReader::new(stream.try_clone()?);

    let mut request_line = String::new();
    if reader.read_line(&mut request_line)? == 0 {
        return Ok(());
    }
    let parts: Vec<&str> = request_line.split_whitespace().collect();
    if parts.len() < 2 {
        return write_http(&mut stream, 400, "Bad Request", "application/json", r#"{"error":"bad request"}"#);
    }
    let method = parts[0];
    let path = parts[1].split('?').next().unwrap_or("/");

    let mut content_length: usize = 0;
    loop {
        let mut header = String::new();
        let n = reader.read_line(&mut header)?;
        if n == 0 || header == "\r\n" || header == "\n" {
            break;
        }
        if let Some((k, v)) = header.split_once(':') {
            if k.trim().eq_ignore_ascii_case("content-length") {
                content_length = v.trim().parse::<usize>().unwrap_or(0);
            }
        }
    }

    if content_length > MAX_HTTP_BODY_BYTES {
        return write_http(
            &mut stream,
            413,
            "Payload Too Large",
            "application/json",
            r#"{"error":"SEC-04 request body exceeds 10 MiB hard limit"}"#,
        );
    }

    let mut body_buf = vec![0u8; content_length];
    if content_length > 0 {
        reader.read_exact(&mut body_buf)?;
    }
    let body_str = String::from_utf8_lossy(&body_buf).to_string();

    match (method, path) {
        ("GET", "/") | ("GET", "/index.html") => {
            write_http(&mut stream, 200, "OK", "text/html; charset=utf-8", COCKPIT_HTML)
        }
        ("GET", "/api/health") => {
            let payload = obj(vec![
                ("status", str_val("ok")),
                ("engine", str_val("NALA-ECC-RS")),
                ("version", str_val(version_ssot())),
                ("upstream_sync", str_val(UPSTREAM_ECC_SYNC)),
                ("bound_port", num_val(bound_port as f64)),
                ("zero_crates", bool_val(true)),
                ("zero_python", bool_val(true)),
                ("zero_telemetry", bool_val(true)),
            ])
            .to_canonical_json();
            write_http(&mut stream, 200, "OK", "application/json", &payload)
        }
        ("GET", "/api/verify-claims") => {
            let payload = run_reproducible_claim_verification().to_canonical_json();
            write_http(&mut stream, 200, "OK", "application/json", &payload)
        }
        ("GET", "/api/bridge") => {
            let payload = multi_ide_harness_bridge().to_canonical_json();
            write_http(&mut stream, 200, "OK", "application/json", &payload)
        }
        ("GET", "/api/dream/proposals") => {
            let payload = proposals_matrix_json().to_canonical_json();
            write_http(&mut stream, 200, "OK", "application/json", &payload)
        }
        ("POST", "/api/gateguard/eval") => {
            let req = parse_json(&body_str).unwrap_or(JsonValue::Null);
            let mode = req.get("mode").and_then(|v| v.as_str()).unwrap_or("shell");
            let resp = if mode == "file" {
                let target = req.get("target").and_then(|v| v.as_str()).unwrap_or("src/main.rs");
                let content = req.get("content").and_then(|v| v.as_str()).unwrap_or("");
                let subagent = req.get("is_subagent").and_then(|v| v.as_bool()).unwrap_or(false);
                let mut st = GateGuardState::default();
                evaluate_file_edit(&mut st, target, content, Some(root), false, subagent).to_json()
            } else if mode == "secret" {
                let content = req.get("content").and_then(|v| v.as_str()).unwrap_or("");
                let hits = scan_governance_secrets(content);
                obj(vec![
                    ("hit_count", num_val(hits.len() as f64)),
                    (
                        "findings",
                        JsonValue::Array(
                            hits.into_iter()
                                .map(|h| obj(vec![("kind", str_val(h.kind)), ("line", num_val(h.line as f64)), ("preview", str_val(h.redacted_preview))]))
                                .collect(),
                        ),
                    ),
                ])
            } else if mode == "pi" {
                let content = req.get("content").and_then(|v| v.as_str()).unwrap_or("");
                verify_pi_core_skill_safety(content)
            } else if mode == "canvas" {
                let content = req.get("content").and_then(|v| v.as_str()).unwrap_or("");
                parse_plan_canvas_markdown(content)
            } else {
                let cmd = req.get("command").and_then(|v| v.as_str()).unwrap_or("git status");
                let g = evaluate_shell_command(cmd);
                let r = compute_tool_risk("bash", cmd);
                obj(vec![("gateguard", g), ("risk", r)])
            };
            write_http(&mut stream, 200, "OK", "application/json", &resp.to_canonical_json())
        }
        ("POST", "/api/cost") => {
            let req = parse_json(&body_str).unwrap_or(JsonValue::Null);
            let input = req.get("input_tokens").and_then(|v| v.as_u64()).unwrap_or(145_000);
            let cached = req.get("cached_input_tokens").and_then(|v| v.as_u64()).unwrap_or(95_000);
            let output = req.get("output_tokens").and_then(|v| v.as_u64()).unwrap_or(12_000);
            let limit = req.get("context_limit").and_then(|v| v.as_u64()).unwrap_or(200_000);
            let resp = analyze_session_cost_and_compact(input, cached, output, limit, 3.0, 15.0);
            write_http(&mut stream, 200, "OK", "application/json", &resp.to_canonical_json())
        }
        ("POST", "/api/dream/apply") => {
            let req = parse_json(&body_str).unwrap_or(JsonValue::Null);
            let id = req.get("proposal_id").and_then(|v| v.as_str()).unwrap_or("");
            let step2 = req.get("confirm_step2").and_then(|v| v.as_bool()).unwrap_or(false);
            let resp = execute_2click_proposal(root, id, step2)
                .unwrap_or_else(|e| obj(vec![("error", str_val(e))]));
            write_http(&mut stream, 200, "OK", "application/json", &resp.to_canonical_json())
        }
        ("POST", "/api/dream/prompt") => {
            let req = parse_json(&body_str).unwrap_or(JsonValue::Null);
            let ide = req.get("ide").and_then(|v| v.as_str()).unwrap_or("Antigravity");
            let id = req
                .get("proposal_id")
                .and_then(|v| v.as_str())
                .unwrap_or("ECC-DREAM-02-LIVE-WORKTREE-DIFF-ARBITER");
            let resp = match compile_ide_prompt(ide, id) {
                Ok(prompt) => obj(vec![("ide", str_val(ide)), ("proposal_id", str_val(id)), ("prompt", str_val(prompt))]),
                Err(e) => obj(vec![("error", str_val(e))]),
            };
            write_http(&mut stream, 200, "OK", "application/json", &resp.to_canonical_json())
        }
        ("POST", "/mcp") => {
            let resp = handle_mcp_request(&body_str, version_ssot());
            write_http(&mut stream, 200, "OK", "application/json", &resp)
        }
        _ => write_http(&mut stream, 404, "Not Found", "application/json", r#"{"error":"not found"}"#),
    }
}

fn write_http(
    stream: &mut TcpStream,
    status: u16,
    reason: &str,
    content_type: &str,
    body: &str,
) -> std::io::Result<()> {
    let header = format!(
        "HTTP/1.1 {} {}\r\n\
         Content-Type: {}\r\n\
         Content-Length: {}\r\n\
         X-Content-Type-Options: nosniff\r\n\
         X-Frame-Options: SAMEORIGIN\r\n\
         Referrer-Policy: no-referrer\r\n\
         Content-Security-Policy: default-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'\r\n\
         X-NALA-Version: {}\r\n\
         Connection: close\r\n\r\n",
        status,
        reason,
        content_type,
        body.len(),
        version_ssot()
    );
    stream.write_all(header.as_bytes())?;
    stream.write_all(body.as_bytes())?;
    stream.flush()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cas_port_fallback_binds_cleanly_on_ephemeral_loopback() {
        let (_listener, port) = bind_with_cas_fallback(0).unwrap();
        assert!(port > 0);
    }
}
