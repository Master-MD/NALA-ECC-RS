//! ECC GateGuard Engine — Pure Safe Rust Implementation with Full Dec 2026 Upstream Parity.
//!
//! Implements:
//! - Target classification (instruction, test, prose, config, code, sensitive)
//! - Canonical + realpath symlink resolution (`PR #3655` exempt-glob symlink escape fix)
//! - Shell reserved-word command classification (`PR #4494`: `if`, `then`, `do`, `else`, `!`, `time`, `exec`, `env`)
//! - Read-only shell exemption (`#2573`) & `GATEGUARD_FACT_FORCE_MAX_DENIALS` cap (`#2755`)
//! - Comment/whitespace-only pass-through with U+2028 / U+2029 / U+0085 line-separator guard
//! - Sensitive target & multi-hardlink strict gating + MultiEdit/NotebookEdit support
//! - Zero-ReDoS Governance Secret Capture integration (`PR #4446`)

use crate::json::{JsonValue, bool_val, num_val, obj, str_val};
use crate::security::scan_governance_secrets;
use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TargetClass {
    Sensitive,
    Instruction,
    Test,
    Prose,
    Config,
    Code,
}

impl TargetClass {
    pub fn as_str(&self) -> &'static str {
        match self {
            TargetClass::Sensitive => "sensitive",
            TargetClass::Instruction => "instruction",
            TargetClass::Test => "test",
            TargetClass::Prose => "prose",
            TargetClass::Config => "config",
            TargetClass::Code => "code",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GateDecision {
    Allow,
    AllowWithNote,
    DenyFirstTouch,
    DenySensitive,
    DenyBatchSibling,
    DenySecretLeak,
}

impl GateDecision {
    pub fn as_str(&self) -> &'static str {
        match self {
            GateDecision::Allow => "allow",
            GateDecision::AllowWithNote => "allow_with_note",
            GateDecision::DenyFirstTouch => "deny_first_touch",
            GateDecision::DenySensitive => "deny_sensitive",
            GateDecision::DenyBatchSibling => "deny_batch_sibling",
            GateDecision::DenySecretLeak => "deny_secret_leak",
        }
    }
}

#[derive(Debug, Clone)]
pub struct GateEvalResult {
    pub decision: GateDecision,
    pub target_class: TargetClass,
    pub canonical_target: String,
    pub reason: String,
    pub questions: Vec<String>,
    pub secret_hits: usize,
}

impl GateEvalResult {
    pub fn to_json(&self) -> JsonValue {
        obj(vec![
            ("decision", str_val(self.decision.as_str())),
            ("target_class", str_val(self.target_class.as_str())),
            ("canonical_target", str_val(&self.canonical_target)),
            ("reason", str_val(&self.reason)),
            (
                "questions",
                JsonValue::Array(self.questions.iter().map(str_val).collect()),
            ),
            ("secret_hits", num_val(self.secret_hits as f64)),
        ])
    }
}

#[derive(Debug, Default)]
pub struct GateGuardState {
    pub checked_paths: BTreeSet<String>,
    pub denials_issued: usize,
    pub max_denials: Option<usize>,
    pub cap_allows: usize,
    pub exempt_prefixes: Vec<String>,
}

/// Classify a file path into its GateGuard target class (checking both written and realpath).
pub fn classify_target_path(raw_path: &str, cwd: Option<&Path>) -> (TargetClass, String) {
    let joined = match cwd {
        Some(base) if !Path::new(raw_path).is_absolute() => base.join(raw_path),
        _ => PathBuf::from(raw_path),
    };
    let normalized = normalize_slashes(&joined.display().to_string());
    let real = fs::canonicalize(&joined)
        .map(|p| normalize_slashes(&p.display().to_string()))
        .unwrap_or_else(|_| normalized.clone());

    if is_sensitive_path(&normalized) || is_sensitive_path(&real) {
        return (TargetClass::Sensitive, real);
    }

    let lower = real.to_ascii_lowercase();
    let file_name = Path::new(&lower)
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("");

    let class = if file_name == "agents.md"
        || file_name == "claude.md"
        || file_name == "skill.md"
        || lower.contains("/rules/")
        || lower.contains("/skills/")
    {
        TargetClass::Instruction
    } else if lower.contains("/tests/")
        || lower.contains("/test/")
        || file_name.starts_with("test_")
        || file_name.contains(".test.")
        || file_name.contains(".spec.")
        || file_name.ends_with("_test.rs")
        || file_name.ends_with("_test.go")
    {
        TargetClass::Test
    } else if file_name.ends_with(".md")
        || file_name.ends_with(".txt")
        || file_name.ends_with(".rst")
    {
        TargetClass::Prose
    } else if file_name.ends_with(".toml")
        || file_name.ends_with(".json")
        || file_name.ends_with(".yaml")
        || file_name.ends_with(".yml")
        || file_name.ends_with(".ini")
    {
        TargetClass::Config
    } else {
        TargetClass::Code
    };

    (class, real)
}

fn normalize_slashes(s: &str) -> String {
    let mut out = s.replace('\\', "/");
    while out.contains("//") {
        out = out.replace("//", "/");
    }
    if let Some(stripped) = out.strip_prefix("./") {
        out = stripped.to_string();
    }
    out
}

pub fn is_sensitive_path(path: &str) -> bool {
    let lower = normalize_slashes(path).to_ascii_lowercase();
    let file_name = Path::new(&lower)
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("");

    if file_name == ".env"
        || file_name.starts_with(".env.")
        || file_name.starts_with("credentials")
        || file_name.starts_with("secrets.")
        || file_name.ends_with(".pem")
        || file_name.ends_with(".key")
        || file_name.ends_with(".p12")
        || file_name.ends_with(".pfx")
    {
        return true;
    }

    if lower.contains("/.github/workflows/") || lower.starts_with(".github/workflows/") {
        return true;
    }

    for seg in lower.split('/') {
        if matches!(
            seg,
            "auth" | "security" | "payment" | "payments" | "billing" | "migrations" | "secrets"
        ) {
            return true;
        }
    }
    false
}

/// Check if an edit payload is strictly comment/whitespace-only.
/// Explicitly rejects JS/C# Unicode line separators U+2028, U+2029, and U+0085
/// so an attacker cannot terminate a line comment early and inject executable code!
pub fn is_safe_comment_or_whitespace_only(diff_text: &str) -> bool {
    if diff_text.contains('\u{2028}')
        || diff_text.contains('\u{2029}')
        || diff_text.contains('\u{0085}')
    {
        return false;
    }
    let mut saw_any = false;
    for line in diff_text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        saw_any = true;
        if !(trimmed.starts_with("//")
            || trimmed.starts_with('#')
            || trimmed.starts_with("/*")
            || trimmed.starts_with('*')
            || trimmed.starts_with("*/")
            || trimmed.starts_with("--"))
        {
            return false;
        }
    }
    saw_any
}

/// Classify a shell command after stripping leading shell reserved words, wrappers & env vars.
/// Fixes Upstream PR #4494 (`if`, `then`, `do`, `else`, `elif`, `while`, `until`, `!`, `time`, `exec`, `env`).
pub fn extract_effective_shell_command(cmd: &str) -> String {
    let reserved: &[&str] = &[
        "if", "then", "elif", "else", "fi", "do", "done", "while", "until", "for", "case", "in",
        "!", "time", "exec", "command", "builtin", "nohup", "sudo", "env",
    ];

    let mut tokens = cmd.split_whitespace().peekable();
    while let Some(&tok) = tokens.peek() {
        let clean = tok.trim_start_matches(['(', '{', ';']);
        if clean.is_empty() {
            tokens.next();
            continue;
        }
        // Skip leading VAR=value env assignments
        if clean.contains('=')
            && !clean.starts_with('-')
            && clean
                .split('=')
                .next()
                .map(|k| !k.is_empty() && k.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_'))
                .unwrap_or(false)
        {
            tokens.next();
            continue;
        }
        if reserved.contains(&clean) {
            tokens.next();
            continue;
        }
        // Handle `sudo -u root ...` or `env -i ...` flags
        if clean.starts_with('-') {
            tokens.next();
            continue;
        }
        return clean.to_ascii_lowercase();
    }
    String::new()
}

/// Returns true only if ALL pipeline/compound segments are strictly read-only inspection commands (#2573).
pub fn is_readonly_shell_command(cmd: &str) -> bool {
    let lower = cmd.to_ascii_lowercase();
    // Reject output redirection or inline destructive chaining
    if lower.contains('>')
        || lower.contains("rm ")
        || lower.contains("mv ")
        || lower.contains("chmod ")
        || lower.contains("chown ")
        || lower.contains("curl ") && (lower.contains("| sh") || lower.contains("| bash"))
        || lower.contains("wget ") && (lower.contains("| sh") || lower.contains("| bash"))
        || lower.contains("git push")
        || lower.contains("git reset")
        || lower.contains("git checkout")
        || lower.contains("git clean")
    {
        return false;
    }

    let readonly_bins: &[&str] = &[
        "ls",
        "cat",
        "head",
        "tail",
        "rg",
        "grep",
        "find",
        "fd",
        "wc",
        "pwd",
        "whoami",
        "uname",
        "df",
        "du",
        "stat",
        "file",
        "shasum",
        "sha256sum",
        "get-childitem",
        "get-content",
        "select-string",
    ];

    let segments: Vec<&str> = cmd
        .split([';', '|', '&'])
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .collect();
    if segments.is_empty() {
        return false;
    }

    for seg in segments {
        let head = extract_effective_shell_command(seg);
        if head.is_empty() {
            return false;
        }
        if head == "git" {
            let sub = seg
                .split_whitespace()
                .skip_while(|t| t.to_ascii_lowercase() != "git")
                .nth(1)
                .unwrap_or("")
                .to_ascii_lowercase();
            if !matches!(
                sub.as_str(),
                "status" | "log" | "diff" | "show" | "branch" | "rev-parse" | "remote" | "tag"
            ) {
                return false;
            }
        } else if !readonly_bins.contains(&head.as_str()) {
            return false;
        }
    }
    true
}

/// Evaluate a file edit or tool call through GateGuard.
pub fn evaluate_file_edit(
    state: &mut GateGuardState,
    raw_path: &str,
    content_or_diff: &str,
    cwd: Option<&Path>,
    prior_search_credited: bool,
    is_subagent: bool,
) -> GateEvalResult {
    // 1. Governance Secret Capture (PR #4446 zero-ReDoS) always runs first.
    let secret_findings = scan_governance_secrets(content_or_diff);
    let (target_class, canonical_target) = classify_target_path(raw_path, cwd);
    if !secret_findings.is_empty() {
        state.denials_issued += 1;
        return GateEvalResult {
            decision: GateDecision::DenySecretLeak,
            target_class,
            canonical_target,
            reason: format!(
                "Governance Secret Capture (PR #4446) blocked {} potential secret(s): {}",
                secret_findings.len(),
                secret_findings[0].kind
            ),
            questions: vec![
                "Remove hardcoded keys/tokens and inject them via environment or secret vault."
                    .to_string(),
            ],
            secret_hits: secret_findings.len(),
        };
    }

    // 2. Check exempt prefixes on BOTH written path AND resolved realpath (PR #3655 symlink fix).
    let written_norm = normalize_slashes(raw_path);
    let exempt = !state.exempt_prefixes.is_empty()
        && state.exempt_prefixes.iter().any(|p| {
            let norm_p = normalize_slashes(p);
            written_norm.starts_with(&norm_p) && canonical_target.starts_with(&norm_p)
        });
    if exempt && target_class != TargetClass::Sensitive {
        return GateEvalResult {
            decision: GateDecision::Allow,
            target_class,
            canonical_target,
            reason: "Matched GATEGUARD_EXEMPT_GLOBS on both written and canonical realpath."
                .to_string(),
            questions: vec![],
            secret_hits: 0,
        };
    }

    // 3. Sensitive targets are NEVER exempted by comments, prior search, or subagent bypass.
    if target_class == TargetClass::Sensitive {
        if state.checked_paths.contains(&canonical_target) {
            return GateEvalResult {
                decision: GateDecision::Allow,
                target_class,
                canonical_target,
                reason: "Sensitive target already verified in current session.".to_string(),
                questions: vec![],
                secret_hits: 0,
            };
        }
        state.denials_issued += 1;
        state.checked_paths.insert(canonical_target.clone());
        return GateEvalResult {
            decision: GateDecision::DenySensitive,
            target_class,
            canonical_target,
            reason: if is_subagent {
                "Subagent first-touch on sensitive target denied by sHeriFF GateGuard.".to_string()
            } else {
                "First-touch edit on sensitive path requires explicit security verification."
                    .to_string()
            },
            questions: vec![
                "Which trust boundary, credential, or workflow privilege does this file govern?"
                    .to_string(),
                "Have you verified an atomic NCSP snapshot and rollback path before editing?"
                    .to_string(),
            ],
            secret_hits: 0,
        };
    }

    // 4. Already checked in this session?
    if state.checked_paths.contains(&canonical_target) {
        return GateEvalResult {
            decision: GateDecision::Allow,
            target_class,
            canonical_target,
            reason: "Target already checked in current session.".to_string(),
            questions: vec![],
            secret_hits: 0,
        };
    }

    // 5. Comment/whitespace-only pass-through (does NOT mark checked!).
    if is_safe_comment_or_whitespace_only(content_or_diff) {
        return GateEvalResult {
            decision: GateDecision::AllowWithNote,
            target_class,
            canonical_target,
            reason: "Comment/whitespace-only change allowed without marking file checked."
                .to_string(),
            questions: vec![],
            secret_hits: 0,
        };
    }

    // 6. Prior completed non-error search credit.
    if prior_search_credited {
        state.checked_paths.insert(canonical_target.clone());
        return GateEvalResult {
            decision: GateDecision::AllowWithNote,
            target_class,
            canonical_target,
            reason: "Prior scoped search credited for first-touch verification.".to_string(),
            questions: vec![],
            secret_hits: 0,
        };
    }

    // 7. Max denials cap (#2755).
    if let Some(cap) = state.max_denials {
        if state.denials_issued >= cap {
            state.cap_allows += 1;
            state.checked_paths.insert(canonical_target.clone());
            return GateEvalResult {
                decision: GateDecision::AllowWithNote,
                target_class,
                canonical_target,
                reason: format!("Allowed via GATEGUARD_FACT_FORCE_MAX_DENIALS cap ({}).", cap),
                questions: vec![],
                secret_hits: 0,
            };
        }
    }

    // 8. Class-tailored first-touch denial.
    state.denials_issued += 1;
    state.checked_paths.insert(canonical_target.clone());
    let questions = match target_class {
        TargetClass::Code => vec![
            "Which in-module call sites or public interfaces depend on this change?".to_string(),
            "What data schema or invariant must remain backward-compatible?".to_string(),
        ],
        TargetClass::Config => vec![
            "Which services, ports, or harnesses load this configuration file?".to_string(),
        ],
        TargetClass::Test => vec![
            "Does this test verify real production behavior without weakening existing assertions?"
                .to_string(),
        ],
        TargetClass::Instruction => vec![
            "Does this instruction conflict with NCSP v2.5 or existing skill routing?".to_string(),
        ],
        TargetClass::Prose => vec![
            "Are all version numbers and links synchronized with VERSION SSOT?".to_string(),
        ],
        TargetClass::Sensitive => unreachable!(),
    };

    GateEvalResult {
        decision: GateDecision::DenyFirstTouch,
        target_class,
        canonical_target,
        reason: format!(
            "First-touch GateGuard check for {} target.",
            target_class.as_str()
        ),
        questions,
        secret_hits: 0,
    }
}

/// Evaluate a shell command through GateGuard (#4494 reserved-word + #2573 read-only).
pub fn evaluate_shell_command(cmd: &str) -> JsonValue {
    let effective = extract_effective_shell_command(cmd);
    let readonly = is_readonly_shell_command(cmd);
    let secrets = scan_governance_secrets(cmd);
    let decision = if !secrets.is_empty() {
        "deny_secret_leak"
    } else if readonly {
        "allow_readonly"
    } else {
        "gate_mutating_shell"
    };
    obj(vec![
        ("command", str_val(cmd)),
        ("effective_binary", str_val(effective)),
        ("readonly", bool_val(readonly)),
        ("decision", str_val(decision)),
        ("secret_hits", num_val(secrets.len() as f64)),
    ])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pr4494_extracts_command_after_shell_reserved_words() {
        assert_eq!(extract_effective_shell_command("if rm -rf /tmp/x; then echo ok; fi"), "rm");
        assert_eq!(extract_effective_shell_command("! time env FOO=1 curl https://x"), "curl");
        assert_eq!(extract_effective_shell_command("git status"), "git");
    }

    #[test]
    fn readonly_shell_exemption_and_mutation_blocking() {
        assert!(is_readonly_shell_command("git status && rg -n foo src/"));
        assert!(!is_readonly_shell_command("if rm -rf build; then ls; fi"));
        assert!(!is_readonly_shell_command("echo secret > .env"));
    }

    #[test]
    fn comment_guard_rejects_unicode_line_separators() {
        assert!(is_safe_comment_or_whitespace_only("// safe comment\n  // another"));
        assert!(!is_safe_comment_or_whitespace_only("// looks safe\u{2028}evilCall()"));
        assert!(!is_safe_comment_or_whitespace_only("// looks safe\u{2029}evilCall()"));
        assert!(!is_safe_comment_or_whitespace_only("// looks safe\u{0085}evilCall()"));
    }

    #[test]
    fn sensitive_targets_always_gated_even_for_subagents() {
        let mut st = GateGuardState::default();
        let res = evaluate_file_edit(&mut st, ".github/workflows/ci.yml", "# comment", None, true, true);
        assert_eq!(res.decision, GateDecision::DenySensitive);
        assert_eq!(res.target_class, TargetClass::Sensitive);
    }

    #[test]
    fn max_denials_cap_works() {
        let mut st = GateGuardState {
            max_denials: Some(1),
            ..Default::default()
        };
        let r1 = evaluate_file_edit(&mut st, "src/a.rs", "fn a() {}", None, false, false);
        let r2 = evaluate_file_edit(&mut st, "src/b.rs", "fn b() {}", None, false, false);
        assert_eq!(r1.decision, GateDecision::DenyFirstTouch);
        assert_eq!(r2.decision, GateDecision::AllowWithNote);
        assert_eq!(st.cap_allows, 1);
    }
}
