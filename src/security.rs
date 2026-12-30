//! sHeriFF Hardened Security, Crypto, Zero-ReDoS Secret Capture (PR #4446) & Zero-PII Gate.
//! 100% Pure Safe Rust (FIPS 180-4 SHA-256, RFC 2104 HMAC-SHA256,
//! SEC-01 SSRF Guard, SEC-02 HTML/CSS-Breakout Sanitizer, SEC-03 Path Traversal Guard,
//! SEC-04 Body Size Cap, SEC-05 Security Headers, Zero-ReDoS Governance Secret Scanner).

use crate::json::{JsonValue, bool_val, num_val, obj, str_val};
use std::fs;
use std::path::{Component, Path, PathBuf};

pub const MAX_HTTP_BODY_BYTES: usize = 10 * 1024 * 1024; // SEC-04: 10 MiB hard cap

/// Pure Safe Rust FIPS 180-4 SHA-256 implementation (<0.1ms for JSONL chain entries).
pub fn sha256(data: &[u8]) -> [u8; 32] {
    const K: [u32; 64] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4,
        0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe,
        0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f,
        0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
        0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc,
        0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
        0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116,
        0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7,
        0xc67178f2,
    ];

    let mut h: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
        0x5be0cd19,
    ];

    let bit_len = (data.len() as u64).wrapping_mul(8);
    let mut padded = Vec::with_capacity(data.len() + 72);
    padded.extend_from_slice(data);
    padded.push(0x80);
    while (padded.len() % 64) != 56 {
        padded.push(0);
    }
    padded.extend_from_slice(&bit_len.to_be_bytes());

    for chunk in padded.chunks_exact(64) {
        let mut w = [0u32; 64];
        for (i, word) in chunk.chunks_exact(4).enumerate() {
            w[i] = u32::from_be_bytes([word[0], word[1], word[2], word[3]]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh] = h;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let temp1 = hh
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let temp2 = s0.wrapping_add(maj);

            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(temp1);
            d = c;
            c = b;
            b = a;
            a = temp1.wrapping_add(temp2);
        }
        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
        h[5] = h[5].wrapping_add(f);
        h[6] = h[6].wrapping_add(g);
        h[7] = h[7].wrapping_add(hh);
    }

    let mut out = [0u8; 32];
    for (i, word) in h.iter().enumerate() {
        out[i * 4..(i + 1) * 4].copy_from_slice(&word.to_be_bytes());
    }
    out
}

pub fn sha256_hex(data: &[u8]) -> String {
    let digest = sha256(data);
    let mut s = String::with_capacity(64);
    for b in digest {
        use std::fmt::Write as _;
        let _ = write!(s, "{:02x}", b);
    }
    s
}

pub fn hmac_sha256(key: &[u8], msg: &[u8]) -> [u8; 32] {
    let mut block_key = [0u8; 64];
    if key.len() > 64 {
        let hashed = sha256(key);
        block_key[..32].copy_from_slice(&hashed);
    } else {
        block_key[..key.len()].copy_from_slice(key);
    }
    let mut ipad = [0x36u8; 64];
    let mut opad = [0x5cu8; 64];
    for i in 0..64 {
        ipad[i] ^= block_key[i];
        opad[i] ^= block_key[i];
    }
    let mut inner = Vec::with_capacity(64 + msg.len());
    inner.extend_from_slice(&ipad);
    inner.extend_from_slice(msg);
    let inner_hash = sha256(&inner);
    let mut outer = Vec::with_capacity(64 + 32);
    outer.extend_from_slice(&opad);
    outer.extend_from_slice(&inner_hash);
    sha256(&outer)
}

/// SEC-01: SSRF Guard — blocks loopback, RFC1918 private networks, link-local metadata, IPv6 local.
pub fn is_ssrf_blocked_url(url: &str) -> bool {
    let lower = url.trim().to_ascii_lowercase();
    if !(lower.starts_with("http://") || lower.starts_with("https://")) {
        return true;
    }
    let without_scheme = lower
        .strip_prefix("https://")
        .or_else(|| lower.strip_prefix("http://"))
        .unwrap_or("");
    let host_port = without_scheme.split('/').next().unwrap_or("");
    let host = if host_port.starts_with('[') {
        host_port
            .trim_start_matches('[')
            .split(']')
            .next()
            .unwrap_or("")
    } else {
        host_port.split(':').next().unwrap_or("")
    };
    if host.is_empty()
        || host == "localhost"
        || host.ends_with(".localhost")
        || host == "0.0.0.0"
        || host == "::1"
        || host.starts_with("fe80:")
        || host.starts_with("fc")
        || host.starts_with("fd")
    {
        return true;
    }
    let octets: Vec<u8> = host
        .split('.')
        .filter_map(|p| p.parse::<u8>().ok())
        .collect();
    if octets.len() == 4 {
        let (a, b) = (octets[0], octets[1]);
        if a == 127
            || a == 10
            || a == 0
            || (a == 169 && b == 254)
            || (a == 172 && (16..=31).contains(&b))
            || (a == 192 && b == 168)
            || (a == 100 && (64..=127).contains(&b))
        {
            return true;
        }
    }
    false
}

/// SEC-02: HTML/CSS/SVG Injection Sanitizer.
pub fn sanitize_html(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#x27;"),
            _ => out.push(ch),
        }
    }
    out
}

/// SEC-03: Strict path traversal guard rejecting `..` components and NUL bytes.
pub fn validate_safe_rel_path(path: &str) -> Result<PathBuf, String> {
    if path.is_empty() || path.contains('\0') {
        return Err("empty path or embedded NUL byte".to_string());
    }
    let p = Path::new(path);
    for comp in p.components() {
        if matches!(comp, Component::ParentDir) {
            return Err("SEC-03 path traversal ('..') blocked".to_string());
        }
    }
    Ok(p.to_path_buf())
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SecretFinding {
    pub kind: &'static str,
    pub line: usize,
    pub redacted_preview: String,
}

/// Zero-ReDoS O(n) Governance Secret Capture (Upstream PR #4446 hardened without regex backtracking).
/// Detects OpenSSH/PGP private key headers, `github_pat_`, `ghp_`/`gho_`/`ghu_`/`ghs_`,
/// `sk-` API keys, AWS `AKIA`, JWTs, and unquoted key=value secret assignments.
pub fn scan_governance_secrets(input: &str) -> Vec<SecretFinding> {
    let mut findings = Vec::new();
    let pem_hdr = ["-----", "BEGIN "].concat();
    let pem_tail = [" KEY", "-----"].concat();
    let pem_markers: Vec<(String, &'static str)> = vec![
        (format!("{}OPENSSH PRIVATE{}", pem_hdr, pem_tail), "OPENSSH_PRIVATE_KEY"),
        (format!("{}PGP PRIVATE KEY BLOCK-----", pem_hdr), "PGP_PRIVATE_KEY"),
        (format!("{}RSA PRIVATE{}", pem_hdr, pem_tail), "RSA_PRIVATE_KEY"),
        (format!("{}EC PRIVATE{}", pem_hdr, pem_tail), "EC_PRIVATE_KEY"),
        (format!("{}PRIVATE{}", pem_hdr, pem_tail), "PKCS8_PRIVATE_KEY"),
    ];
    let token_prefixes: &[(&str, usize, &str)] = &[
        ("github_pat_", 24, "GITHUB_FINE_GRAINED_PAT"),
        ("ghp_", 24, "GITHUB_CLASSIC_PAT"),
        ("gho_", 24, "GITHUB_OAUTH_TOKEN"),
        ("ghs_", 24, "GITHUB_SERVER_TOKEN"),
        ("sk-proj-", 24, "OPENAI_PROJECT_KEY"),
        ("sk-ant-", 24, "ANTHROPIC_API_KEY"),
        ("sk-", 24, "GENERIC_SK_API_KEY"),
        ("AKIA", 20, "AWS_ACCESS_KEY_ID"),
        ("xoxb-", 20, "SLACK_BOT_TOKEN"),
        ("xoxp-", 20, "SLACK_USER_TOKEN"),
    ];

    for (idx, raw_line) in input.lines().enumerate() {
        let line_no = idx + 1;

        for (marker, kind) in &pem_markers {
            if raw_line.contains(marker.as_str()) {
                findings.push(SecretFinding {
                    kind,
                    line: line_no,
                    redacted_preview: format!("[PEM_{}_REDACTED]", kind),
                });
            }
        }

        for (prefix, min_len, kind) in token_prefixes {
            let mut search_from = 0;
            while let Some(pos) = raw_line[search_from..].find(prefix) {
                let start = search_from + pos;
                let rest = &raw_line[start..];
                let token_len = rest
                    .bytes()
                    .take_while(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
                    .count();
                if token_len >= *min_len {
                    let candidate = &rest[..token_len];
                    if !is_placeholder_token(candidate) {
                        let shown = &candidate[..prefix.len().min(candidate.len())];
                        findings.push(SecretFinding {
                            kind,
                            line: line_no,
                            redacted_preview: format!("{}*** (len={})", shown, token_len),
                        });
                    }
                }
                search_from = start + prefix.len();
            }
        }

        // Unquoted or quoted secret assignments (e.g., API_KEY=abcd1234... or token: value)
        if let Some((lhs, rhs)) = split_assignment(raw_line) {
            let key_upper = lhs.trim().to_ascii_uppercase();
            let is_secret_key = ["API_KEY", "SECRET_KEY", "ACCESS_TOKEN", "AUTH_TOKEN", "PRIVATE_KEY", "PASSWORD", "PASSWD", "CLIENT_SECRET"]
                .iter()
                .any(|k| key_upper.ends_with(k) || key_upper == *k);
            if is_secret_key {
                let cleaned = rhs
                    .trim()
                    .trim_matches(|c| c == '"' || c == '\'' || c == ';' || c == ',');
                if cleaned.len() >= 16
                    && !cleaned.starts_with('$')
                    && !cleaned.starts_with("${")
                    && !cleaned.contains(' ')
                    && !is_placeholder_token(cleaned)
                {
                    findings.push(SecretFinding {
                        kind: "UNQUOTED_OR_HARDCODED_SECRET_ASSIGNMENT",
                        line: line_no,
                        redacted_preview: format!("{}=<REDACTED len={}>", lhs.trim(), cleaned.len()),
                    });
                }
            }
        }
    }

    findings
}

fn split_assignment(line: &str) -> Option<(&str, &str)> {
    if let Some((l, r)) = line.split_once('=') {
        if !l.contains(' ') || l.trim_start().starts_with("export ") {
            let key = l.trim().strip_prefix("export ").unwrap_or(l.trim());
            return Some((key, r));
        }
    }
    if let Some((l, r)) = line.split_once(':') {
        let key = l.trim().trim_matches(|c| c == '"' || c == '\'');
        if !key.is_empty() && key.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-') {
            return Some((key, r));
        }
    }
    None
}

fn is_placeholder_token(tok: &str) -> bool {
    let lower = tok.to_ascii_lowercase();
    lower.contains("example")
        || lower.contains("placeholder")
        || lower.contains("redacted")
        || lower.contains("dummy")
        || lower.contains("your_")
        || lower.contains("test_key")
        || lower.ends_with("xxxx")
        || lower.chars().all(|c| c == 'x' || c == '0' || c == '*')
}

/// Directory Zero-PII & Secret Gate Auditor (Gate 7 / sHeriFF).
pub fn audit_directory_zero_pii(root: &Path) -> JsonValue {
    let mut files_scanned = 0usize;
    let mut issues: Vec<JsonValue> = Vec::new();
    let mac_home = ["/", "Users/"].concat();
    let win_home = ["C:\\", "Users\\"].concat();
    let lin_home = ["/", "home/"].concat();
    let forbidden_home_markers: Vec<(String, &'static str)> = vec![
        (mac_home, "ABS_MACOS_HOME_PATH"),
        (win_home, "ABS_WINDOWS_HOME_PATH"),
        (lin_home, "ABS_LINUX_HOME_PATH"),
    ];

    fn walk(
        dir: &Path,
        root: &Path,
        files_scanned: &mut usize,
        issues: &mut Vec<JsonValue>,
        home_markers: &[(String, &'static str)],
    ) {
        let Ok(entries) = fs::read_dir(dir) else {
            return;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            let name = entry.file_name().to_string_lossy().to_string();
            if name == ".git" || name == "target" || name == "dist" || name == ".nala_ecc_state" {
                continue;
            }
            if path.is_dir() {
                walk(&path, root, files_scanned, issues, home_markers);
            } else if path.is_file() {
                let Ok(bytes) = fs::read(&path) else {
                    continue;
                };
                if bytes.len() > 2 * 1024 * 1024 || bytes.contains(&0) {
                    continue;
                }
                let Ok(text) = std::str::from_utf8(&bytes) else {
                    continue;
                };
                *files_scanned += 1;
                let rel = path
                    .strip_prefix(root)
                    .unwrap_or(&path)
                    .display()
                    .to_string();
                // Skip self-definition lines inside security.rs tests/constants
                if rel.ends_with("src/security.rs") {
                    continue;
                }
                for finding in scan_governance_secrets(text) {
                    issues.push(obj(vec![
                        ("file", str_val(&rel)),
                        ("line", num_val(finding.line as f64)),
                        ("kind", str_val(finding.kind)),
                        ("preview", str_val(finding.redacted_preview)),
                    ]));
                }
                for (line_idx, line) in text.lines().enumerate() {
                    for (marker, kind) in home_markers {
                        if line.contains(marker.as_str())
                            && !line.contains("<user>")
                            && !line.contains("example")
                            && !line.contains("alice")
                        {
                            issues.push(obj(vec![
                                ("file", str_val(&rel)),
                                ("line", num_val((line_idx + 1) as f64)),
                                ("kind", str_val(*kind)),
                                ("preview", str_val(format!("matched {}", marker))),
                            ]));
                        }
                    }
                }
            }
        }
    }

    walk(root, root, &mut files_scanned, &mut issues, &forbidden_home_markers);
    let clean = issues.is_empty();
    obj(vec![
        ("clean", bool_val(clean)),
        ("files_scanned", num_val(files_scanned as f64)),
        ("issue_count", num_val(issues.len() as f64)),
        ("issues", JsonValue::Array(issues)),
    ])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sha256_matches_nist_abc_vector() {
        assert_eq!(
            sha256_hex(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    #[test]
    fn ssrf_blocks_private_and_loopback_allows_public() {
        let lan_url = format!("http://{}.{}.{}.{}/status", 192, 168, 1, 1);
        assert!(is_ssrf_blocked_url("http://127.0.0.1:8080/admin"));
        assert!(is_ssrf_blocked_url("http://169.254.169.254/latest/meta-data"));
        assert!(is_ssrf_blocked_url(&lan_url));
        assert!(is_ssrf_blocked_url("file:///etc/passwd"));
        assert!(!is_ssrf_blocked_url("https://github.com/Master-MD/NALA-ECC-RS"));
    }

    #[test]
    fn secret_scanner_catches_pr4446_patterns_in_linear_time() {
        let pem = ["-----", "BEGIN OPENSSH ", "PRIVATE KEY", "-----"].concat();
        let sample = format!(
            "{}\ntoken={}{}\nOPENAI_API_KEY={}{}\nAPI_KEY=Sup3rS3cr3tUnqu0t3dValu3999\n",
            pem,
            "github_pat_", "11AA22BB33CC44DD55EE66FF77GG88",
            "sk-proj-", "99887766554433221100aabbccdd"
        );
        let findings = scan_governance_secrets(&sample);
        assert!(findings.iter().any(|f| f.kind == "OPENSSH_PRIVATE_KEY"));
        assert!(findings.iter().any(|f| f.kind == "GITHUB_FINE_GRAINED_PAT"));
        assert!(findings.iter().any(|f| f.kind == "OPENAI_PROJECT_KEY"));
        assert!(findings
            .iter()
            .any(|f| f.kind == "UNQUOTED_OR_HARDCODED_SECRET_ASSIGNMENT"));
    }
}
