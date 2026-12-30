# NALA-ECC-RS (`v2.3.0-nala.6.6.6`) — English

100% **Pure Safe Rust** (`Edition 2024`, `#![forbid(unsafe_code)]`, `0` external crates, **0% Python**, **0% Node.js**, **0% Telemetry**) clean-room rewrite of [`affaan-m/ECC`](https://github.com/affaan-m/ECC) (`v2.2.3` + Dec 2026 `main` commit `b5aa19e1`).

## Core Capabilities
- **GateGuard & sHeriFF Shield:** Shell reserved-word classification (`PR #4494`), realpath symlink guard (`PR #3655`), Unicode line-separator guard (`U+2028`/`U+2029`/`U+0085`), Zero-ReDoS secret scanner (`PR #4446`), and Pi-Core skill safety verifier (`v2.2.2`).
- **Bounded Harness Eval (`harness-eval`):** Canonical JSON SHA-256 candidate addressing, blank-spec rejection (`PR #4617`), paired unique-seed evaluation, and atomic rollback on candidate health failure.
- **Control Plane & Multi-IDE Bridge:** Root-to-leaf `ecc2.toml` precedence (`PR #4547`), session cost & strategic-compact advisor (`PR #4618`), O(n) Plan/UI Canvas parser (`PR #4600`), and 14-tool MCP server.
- **Offline AAA Cockpit & 2-Click Dream/REA/RSI Studio:** Loopback server on `127.0.0.1:18798` (CAS fallback `18798 -> 18799 -> 18800`), Solution & Delta Matrix, 2-Click safety gate, and 4-IDE Prompt Compiler (`Codex`, `Antigravity`, `ZCode`, `OpenCode`).

## Quickstart
```bash
./install.sh
nala-ecc-rs verify-claims
nala-ecc-rs serve --port 18798
```
