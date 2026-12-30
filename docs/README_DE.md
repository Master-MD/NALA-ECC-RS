# NALA-ECC-RS (`v2.3.0-nala.6.6.6`) — Deutsch

100% **Pure Safe Rust** (`Edition 2024`, `#![forbid(unsafe_code)]`, `0` externe Crates, **0% Python**, **0% Node.js**, **0% Telemetrie**) Clean-Room-Umsetzung von [`affaan-m/ECC`](https://github.com/affaan-m/ECC) (`v2.2.3` + Dez.-2026 `main` Commit `b5aa19e1`).

## Kernfunktionen
- **GateGuard & sHeriFF Schutzschild:** Klassifizierung nach Shell-Reserved-Words (`PR #4494`), Realpath-Symlink-Schutz (`PR #3655`), Unicode-Kommentar-Schutz (`U+2028`/`U+2029`/`U+0085`), Zero-ReDoS Secret-Scanner (`PR #4446`) und Pi-Core Skill-Prüfer (`v2.2.2`).
- **Deterministische Harness-Evaluation (`harness-eval`):** Kanonisches JSON + SHA-256-Adressierung, Blank-Spec-Ablehnung (`PR #4617`), Paired-Seed-Prüfung und atomarer Auto-Rollback bei Health-Check-Fehler.
- **Kontroll-Ebene & Multi-IDE Bridge:** Root-to-Leaf `ecc2.toml`-Schichtung (`PR #4547`), Session-Kosten- & Strategic-Compact-Rechner (`PR #4618`), O(n) Plan/UI-Canvas-Parser (`PR #4600`) sowie 14-Tool Stdio/HTTP MCP-Server.
- **AAA Offline-Cockpit & 2-Klick Dream/REA/RSI Studio:** Lokaler Server auf `127.0.0.1:18798` (atomarer CAS-Fallback `18798 -> 18799 -> 18800`), Lösungs- & Delta-Übersichtsmatrix, 2-Klick-Freigabe (*1. Klick -> „Wollen Sie wirklich?“ -> AUSFÜHREN*) und 4-IDE Prompt-Compiler (`Codex`, `Antigravity`, `ZCode`, `OpenCode`).

## Schnellstart
```bash
./install.sh
nala-ecc-rs verify-claims
nala-ecc-rs serve --port 18798
```
