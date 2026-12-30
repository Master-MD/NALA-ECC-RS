# Upstream Attribution: `affaan-m/ECC`

`NALA-ECC-RS` (`v2.3.0-nala.6.6.6`) is a clean-room 100% Pure Safe Rust (`Edition 2024`, `0` external crates, `0%` Python, `0%` Node.js) implementation synchronized with **[`affaan-m/ECC`](https://github.com/affaan-m/ECC)** (`v2.2.3` + December 29, 2026 `main`, commit `b5aa19e1`, MIT License).

## Upstream Milestones Synchronized
- **ECC v2.2.0 – v2.2.3:** Guided manifest-driven multi-harness setup, Antigravity 2.0 `.agents/` support, canonical `~/.config/opencode`, `CLAUDE_CONFIG_DIR` parity, Pi-Core safety gate (`v2.2.2`), and reserved `_meta` MCP ping tolerance (`380f4b35`).
- **ECC 2.0 Control Plane (`ecc2/`):** Bounded deterministic `harness-eval` with canonical JSON SHA-256 content addressing, paired unique-seed promotion & automatic health rollback, 4-factor risk scoring, and ancestor `ecc2.toml` layering (`PR #4547`).
- **December 2026 Security & Bug Fixes:**
  - `PR #4446` — Governance Secret Capture (OpenSSH/PGP/PAT/`sk-`/unquoted secrets) re-engineered in linear-time $O(n)$ Pure Safe Rust without regex backtracking.
  - `PR #4494` — GateGuard shell reserved-word command classification (`if`, `then`, `do`, `else`, `!`, `time`, `exec`, `env`).
  - `PR #3655` — Realpath symlink verification on `GATEGUARD_EXEMPT_GLOBS`.
  - `PR #2573` & `PR #2755` — Read-only shell exemptions & `GATEGUARD_FACT_FORCE_MAX_DENIALS`.
  - `U+2028 / U+2029 / U+0085` — Unicode line-separator comment-breakout rejection.
  - `PR #4600` — O(n) Plan/UI Canvas Markdown link & checkbox parser.
  - `PR #4617` — Blank harness-eval spec/reference rejection.
  - `PR #4618` — Accurate cached vs. uncached session cost splitting & strategic-compact triggers.
