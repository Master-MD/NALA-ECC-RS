# NALA-ECC-RS (`v2.3.0-nala.6.6.6`) — Français

Réécriture **100% Pure Safe Rust** (`Edition 2024`, `#![forbid(unsafe_code)]`, `0` crate externe, **0% Python**, **0% Node.js**, **0% télémétrie**) synchronisée avec [`affaan-m/ECC`](https://github.com/affaan-m/ECC) (`v2.2.3` + `main` déc. 2026 `b5aa19e1`).

## Fonctionnalités Clés
- **Bouclier GateGuard & sHeriFF :** Classification après mots réservés shell (`PR #4494`), garde `realpath` des liens symboliques (`PR #3655`), protection `U+2028`/`U+2029`/`U+0085`, détection de secrets sans ReDoS (`PR #4446`) et validateur Pi-Core (`v2.2.2`).
- **Évaluation de Harnais Déterministe (`harness-eval`) :** Adressage canonique SHA-256, rejet des spécifications vides (`PR #4617`), graines appariées et retour arrière atomique en cas d'échec santé.
- **Cockpit AAA Hors-Ligne & Studio Dream/REA/RSI 2-Clics :** Serveur local `127.0.0.1:18798` (bascule CAS `18798 -> 18800`), serveur MCP 14 outils et compilateur de prompts multi-IDE (`Codex`, `Antigravity`, `ZCode`, `OpenCode`).

```bash
./install.sh && nala-ecc-rs verify-claims && nala-ecc-rs serve
```
