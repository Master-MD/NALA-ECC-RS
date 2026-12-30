# NALA-ECC-RS (`v2.3.0-nala.6.6.6`)

[![License: MIT](https://img.shields.io/badge/License-MIT-10b981.svg)](./LICENSE)
[![Rust Edition 2024](https://img.shields.io/badge/Rust-Edition_2024_%7C_Zero_Unsafe-06b6d4.svg)](./Cargo.toml)
[![Standalone Pure Rust](https://img.shields.io/badge/Standalone-Zero_Python_%7C_Zero_Node.js_%7C_0_Crates-f59e0b.svg)](./src/main.rs)
[![Multi-OS CI](https://img.shields.io/badge/Multi--OS-macOS_%7C_Linux_musl_%7C_Windows-10b981.svg)](./.github/workflows/ci.yml)

**Sprachen / Languages / Linguas:**  
[**Deutsch (`DE`)**](./docs/README_DE.md) · [**English (`EN`)**](./docs/README_EN.md) · [**Français (`FR`)**](./docs/README_FR.md) · [**Italiano (`IT`)**](./docs/README_IT.md) · [**Rumantsch (`RM`)**](./docs/README_RM.md) · [**5-Language License Summary**](./LICENSE_SUMMARY_5LANG.md) · [**60s Caveman Guide**](./CAVEMAN_GUIDE.md) · [**FAQ**](./FAQ.md) · [**Security**](./SECURITY.md) · [**Contributing**](./CONTRIBUTING.md)

---

**`NALA-ECC-RS`** (`nala-ecc-rs` / alias `ecc-rs`) is a **100% Native Pure Safe Rust (`Edition 2024`, `#![forbid(unsafe_code)]`, `0` external crates, Zero-Python, Zero-Node.js, Zero-Telemetry)** clean-room rewrite of **[`affaan-m/ECC`](https://github.com/affaan-m/ECC)** — synchronized with **Upstream ECC `v2.2.3` + December 29, 2026 `main` (`b5aa19e1`)** including all latest security closures, bug fixes, GateGuard hardenings, ECC 2.0 bounded harness evaluation, and NALA's **Dream / Software-Pearls / REA / RSI 2-Click Evolution Engine**.

Replaces upstream `ecc2`'s 19 external crates (`tokio`, `rusqlite`, `git2`, `vendored-openssl`, `regex`, `ratatui`) and Python `ecc_dashboard.py` with a single static `~550 KB` binary across macOS (`arm64` / `x86_64`), Linux (`x86_64` / `aarch64` static `musl`), and Windows (`x86_64`).

- **MIT License Derivative Work:** Full upstream copyright attribution preserved in [`LICENSE`](./LICENSE), [`NOTICE`](./NOTICE), [`THIRD_PARTY_NOTICES.md`](./THIRD_PARTY_NOTICES.md), and [`README_UPSTREAM_ECC.md`](./README_UPSTREAM_ECC.md).

---

## What's New in `v2.3.0-nala.6.6.6` (Upstream `v2.2.3` + Dec 2026 Security & Bug-Fix Sync)

1. **Upstream `PR #4446` Hardened (Zero-ReDoS Governance Secret Capture):** Linear-time $O(n)$ pure-Rust scanner (zero regex backtracking) catching OpenSSH/PGP/RSA/EC private keys, `github_pat_`, `ghp_`/`gho_`/`ghs_`, `sk-proj-`/`sk-ant-`/`sk-`, AWS `AKIA`, Slack tokens, and unquoted hardcoded secret assignments.
2. **Upstream `PR #4494` (GateGuard Shell Reserved-Word Classification):** Strips leading shell reserved words (`if`, `then`, `do`, `else`, `elif`, `while`, `until`, `!`, `time`, `exec`, `env`, `sudo`) and `VAR=val` prefixes before classifying the effective binary — closing GateGuard shell bypasses.
3. **Upstream `PR #3655` + `U+2028/U+2029/U+0085` Comment-Breakout Guard:** `GATEGUARD_EXEMPT_GLOBS` verifies both the written path and canonical `realpath` (closing symlink escapes); comment-only pass-through strictly rejects Unicode JS/C# line separators (`U+2028`, `U+2029`, `U+0085`).
4. **Upstream `PR #4547` (Root-to-Leaf `ecc2.toml` Precedence):** Ancestor `ecc2.toml` configs are layered root-to-leaf so closer project configurations override parent defaults deterministically.
5. **Upstream `PR #4600` (O(n) Plan/UI Canvas Markdown Parser):** Preserves angle-bracketed addresses containing parentheses, retains empty task checkboxes (`- [ ]`), and skips images and backtick code spans without quadratic backtracking.
6. **Upstream `PR #4617` & Bounded Harness Eval (`ecc2/src/harness_eval.rs`):** Rejects blank candidate specs/references, addresses canonical JSON via FIPS 180-4 SHA-256, evaluates paired unique seeds against mean-delta & win-rate thresholds, and **atomically rolls back** unhealthy promotions with an append-only SHA-256 audit chain.
7. **Upstream `PR #4618` (Accurate Session Cost & Strategic-Compact Splitter):** Separates cached vs. uncached input token billing and triggers `strategic-compact` guidance at $\ge 72\%$ context utilization.
8. **Upstream `v2.2.2` Pi-Core Curated Skill Safety Gate & `CLAUDE_CONFIG_DIR` Parity:** Blocks pipe-to-shell, absolute home paths, secrets, and invalid frontmatter; honors `CLAUDE_CONFIG_DIR` and `~/.config/opencode` cleanly across Claude Code, Antigravity, Codex, OpenCode, ZCode, and Hermes.
9. **Triple-Council Hardening (4 Rounds, Score `94.00/100`, `0.00%` Delta, `0` Vetos):** Lock-free `AtomicU16` CAS port fallback (`18798 -> 18799 -> 18800`), `MAX_JSON_DEPTH = 64` nesting guard, `sHeriFF SEC-01..05`, 14-tool MCP Server, and Offline AAA 2-Click Dream/REA/RSI Cockpit.

---

## Feature Parity & Architecture Matrix

| Capability | Upstream `affaan-m/ECC v2.2.3` (JS/Python/19 Crates) | `NALA-ECC-RS v2.3.0-nala.6.6.6` (Pure Safe Rust) |
| :--- | :--- | :--- |
| **Runtime Footprint** | Node.js + Python Tkinter (`ecc_dashboard.py`) + 19 Rust crates (`vendored-openssl`, `tokio`, `git2`, `rusqlite`) | **`0` crates (`std` only)**, `#![forbid(unsafe_code)]`, `~550 KB` static binary, **0% Python / 0% Node.js** |
| **GateGuard Security** | JS hooks + regex secret capture (reverted in `#4604` over edge-cases) | **O(n) Zero-ReDoS Secret Capture (`#4446`)**, Reserved-Word Shell Gate (`#4494`), Realpath Symlink Guard (`#3655`), `U+2028/29` Guard |
| **Bounded Harness Eval** | `ecc2` SQLite + `sha2` crate | **Pure Safe Rust FIPS 180-4 SHA-256**, canonical JSON addressing, `PR #4617` blank guard, atomic health-rollback + SHA-256 audit chain |
| **Control Plane & Config** | `ecc2.toml` ancestor layering (`#4547`), 4-factor risk scorer, cost splitter (`#4618`), Plan Canvas (`#4600`), Pi-Core (`v2.2.2`) | **100% Native Parity** in `src/control_plane.rs` + `verify-claims` SHA-256 proof harness |
| **UI & Multi-IDE Bridge** | Tkinter desktop GUI (`ecc_dashboard.py`) + separate CLI scripts | **Offline AAA Swiss-Precision Cockpit** (`127.0.0.1:18798`, 3 themes, 5 languages DE/EN/FR/IT/RM), **14-Tool MCP Server**, **2-Click Dream/REA/RSI Studio** & **4-IDE Prompt Compiler** |

---

## Quickstart

### 1. Build & Install
```bash
git clone https://github.com/Master-MD/NALA-ECC-RS.git
cd NALA-ECC-RS
./install.sh          # macOS / Linux (or .\install.ps1 on Windows)
```

### 2. Verify Claims, Doctor & GateGuard Live
```bash
nala-ecc-rs doctor
nala-ecc-rs verify-claims
nala-ecc-rs gateguard shell "if rm -rf /tmp/x; then echo ok; fi"
nala-ecc-rs gateguard file .github/workflows/ci.yml "# edit"
nala-ecc-rs harness-eval
nala-ecc-rs cost --input 155000 --cached 95000 --output 12000 --limit 200000
```

### 3. Launch Offline AAA Cockpit & 14-Tool MCP Server
```bash
nala-ecc-rs serve --port 18798
# Opens http://127.0.0.1:18798/ (automatic CAS fallback -> 18799 -> 18800)

# Or stdio JSON-RPC 2.0 MCP server for Antigravity / Codex / ZCode / OpenCode:
nala-ecc-rs mcp
```

### 4. Dream / Software-Pearls / REA / RSI Evolution & 2-Click Gate
```bash
nala-ecc-rs dream
nala-ecc-rs dream --apply ECC-DREAM-02-LIVE-WORKTREE-DIFF-ARBITER --confirm-step2
nala-ecc-rs dream --compile-prompt Antigravity --proposal ECC-DREAM-02-LIVE-WORKTREE-DIFF-ARBITER
```

---

## Security & NCSP v2.5 Verification
```bash
RUSTFLAGS="-D warnings" cargo test --release
nala-ecc-rs verify-claims
nala-ecc-rs audit-pii .
nala-ecc-rs snapshot pre_release
```
- **Live Triple-Council Deliberation Receipt:** [`docs/TRIPLE_COUNCIL_ECC_RS_20261230.json`](./docs/TRIPLE_COUNCIL_ECC_RS_20261230.json) (4 rounds converged at `94.00/100`, `0` vetos).
