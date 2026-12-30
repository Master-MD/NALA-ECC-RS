# Security Policy — NALA-ECC-RS (`v2.3.0-nala.6.6.6`)

## Built-In Hardening (`sHeriFF SEC-01..05` + Dec 2026 Upstream Closures)

| Control | Mechanism | Verification |
| :--- | :--- | :--- |
| **Memory & Supply-Chain Safety** | `#![forbid(unsafe_code)]`, `0` external crates (`std` only), `0%` Python/Node.js | `RUSTFLAGS="-D warnings" cargo test --release` |
| **SEC-01 SSRF Guard** | Blocks loopback, RFC1918, `169.254.169.254` metadata, IPv6 local, `file://` | `src/security.rs` + `verify-claims` |
| **SEC-02 HTML/XSS Guard** | Strict HTML entity escaping + CSP `default-src 'self' 'unsafe-inline'` | `src/security.rs` + `src/server.rs` |
| **SEC-03 Path Traversal Guard** | Rejects `..` components, NUL bytes, and symlink escapes (`PR #3655`) | `src/security.rs` + `src/gateguard.rs` |
| **SEC-04 DoS Limits** | `MAX_HTTP_BODY_BYTES = 10 MiB` (`HTTP 413`) + `MAX_JSON_DEPTH = 64` | `src/server.rs` + `src/json.rs` |
| **SEC-05 Security Headers** | `nosniff`, `SAMEORIGIN`, `no-referrer`, `X-NALA-Version` | `src/server.rs` |
| **PR #4446 Secret Capture** | Linear-time $O(n)$ scanner (zero ReDoS) for OpenSSH/PGP/`github_pat_`/`sk-`/unquoted secrets | `nala-ecc-rs secret-scan` + `verify-claims` |
| **PR #4494 Shell Gate** | Strips shell reserved words (`if`, `then`, `do`, `!`, `time`, `exec`, `env`) before command classification | `nala-ecc-rs gateguard shell` |
| **U+2028/U+2029/U+0085 Guard** | Rejects Unicode line separators inside comment-only diffs | `src/gateguard.rs` |
| **Gate-7 Zero-PII Audit** | Blocks absolute user paths & secrets before GitHub export | `nala-ecc-rs audit-pii .` |

## Reporting a Vulnerability
Please open a private security advisory on GitHub (<https://github.com/Master-MD/NALA-ECC-RS/security/advisories/new>) without posting live secrets or personal paths publicly.
