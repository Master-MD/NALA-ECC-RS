# Contributing to NALA-ECC-RS

Every contribution must satisfy `TheStandart` & `NCSP v2.5`:

1. **Pure Safe Rust Only:** `#![forbid(unsafe_code)]`, `0` external crates in `Cargo.toml`, `0%` Python, `0%` Node.js.
2. **Zero Warnings & 100% Test Pass:**
   ```bash
   RUSTFLAGS="-D warnings" cargo test --release
   ```
3. **Cryptographic Claims & Zero-PII Gate:**
   ```bash
   ./target/release/nala-ecc-rs verify-claims
   ./target/release/nala-ecc-rs audit-pii .
   ```
4. **VERSION SSOT:** Update `VERSION` and `Cargo.toml` together; never introduce version drift across docs or UI.
5. **Zero-Regression:** Existing features and upstream security closures (`#4446`, `#4494`, `#3655`, `#4547`, `#4600`, `#4617`, `#4618`) must remain 100% green.
