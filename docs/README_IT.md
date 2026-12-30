# NALA-ECC-RS (`v2.3.0-nala.6.6.6`) — Italiano

Riscrittura **100% Pure Safe Rust** (`Edition 2024`, `#![forbid(unsafe_code)]`, `0` crate esterne, **0% Python**, **0% Node.js**, **0% telemetria**) sincronizzata con [`affaan-m/ECC`](https://github.com/affaan-m/ECC) (`v2.2.3` + `main` dic. 2026 `b5aa19e1`).

## Funzionalità Principali
- **Scudo GateGuard & sHeriFF:** Classificazione dopo parole riservate shell (`PR #4494`), guardia symlink `realpath` (`PR #3655`), blocco `U+2028`/`U+2029`/`U+0085`, scanner segreti Zero-ReDoS (`PR #4446`) e validatore Pi-Core (`v2.2.2`).
- **Valutazione Harness Deterministica (`harness-eval`):** Indirizzamento canonico SHA-256, rifiuto specifiche vuote (`PR #4617`), confronto a semi accoppiati e rollback atomico su errore di salute.
- **Cockpit AAA Offline & Studio Dream/REA/RSI a 2 Click:** Server locale `127.0.0.1:18798` (fallback CAS `18798 -> 18800`), server MCP a 14 strumenti e compilatore prompt per 4 IDE (`Codex`, `Antigravity`, `ZCode`, `OpenCode`).

```bash
./install.sh && nala-ecc-rs verify-claims && nala-ecc-rs serve
```
