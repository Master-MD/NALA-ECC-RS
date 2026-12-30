# NALA-ECC-RS (`v2.3.0-nala.6.6.6`) — Rumantsch

Implementaziun **100% Pure Safe Rust** (`Edition 2024`, `#![forbid(unsafe_code)]`, `0` crates externas, **0% Python**, **0% Node.js**, **0% telemetria**) sincronisada cun [`affaan-m/ECC`](https://github.com/affaan-m/ECC) (`v2.2.3` + `main` dec. 2026 `b5aa19e1`).

## Funcziuns Principalas
- **Scut GateGuard & sHeriFF:** Classificaziun suenter pleds reservads shell (`PR #4494`), protecziun `realpath` (`PR #3655`), protecziun `U+2028`/`U+2029`/`U+0085`, scanner da secrets Zero-ReDoS (`PR #4446`) e verificaziun Pi-Core (`v2.2.2`).
- **Evaluaziun Deterministica (`harness-eval`):** Adressaziun canonica SHA-256, refusaziun da specs vids (`PR #4617`) e rollback atomic en cas d'errur.
- **Cockpit AAA Offline & Studio Dream/REA/RSI a 2 Clics:** Server local `127.0.0.1:18798` (CAS `18798 -> 18800`), server MCP cun 14 utensils e compilader da prompts per 4 IDEs (`Codex`, `Antigravity`, `ZCode`, `OpenCode`).

```bash
./install.sh && nala-ecc-rs verify-claims && nala-ecc-rs serve
```
