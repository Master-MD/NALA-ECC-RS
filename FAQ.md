# Frequently Asked Questions (FAQ)

### 1. Why a 0-crate Pure Safe Rust rewrite of ECC?
Upstream `affaan-m/ECC` spans Node.js scripts, a Python Tkinter GUI (`ecc_dashboard.py`), and a 19-crate Rust alpha (`ecc2/` with `vendored-openssl`, `rusqlite`, `git2`, `tokio`). `NALA-ECC-RS` unifies the core safety, control-plane, harness evaluation, MCP, and cockpit surface into **one static `~550 KB` binary** with `#![forbid(unsafe_code)]`, zero supply-chain crates, instant startup (`<2ms`), and effortless 5-target cross-compilation.

### 2. Does `NALA-ECC-RS` modify my live NALA-OS or repositories automatically?
**No.** Every evolution action is protected by a strict **2-Click NCSP v2.5 Gate** (`1. Klick: Installieren / Umsetzen` -> Confirmation *"Wollen Sie wirklich? Abbrechen / AUSFÜHREN"* -> Step 2 creates an atomic SHA-256 snapshot + `rollback.sh` before recording anything).

### 3. Why did PR #4446 get reverted upstream, and how does `NALA-ECC-RS` fix it?
Upstream `#4446` added secret-pattern capture using regex rules that hit edge-cases and was temporarily reverted in `#4604`. `NALA-ECC-RS` implements secret detection using a deterministic $O(n)$ byte scanner (`src/security.rs`) with zero regex backtracking (0 ReDoS risk) and explicit placeholder filtering.

### 4. What happens if port `18798` is already busy?
Per our Triple-Council R2–R4 directive, `nala-ecc-rs serve` performs a lock-free `AtomicU16` CAS loopback fallback across `18798 -> 18799 -> 18800`.

### 5. Does it send any telemetry or connect to external servers?
**Never.** `NALA-ECC-RS` binds strictly to `127.0.0.1`, embeds zero CDN assets, and performs 0 outbound network requests.
