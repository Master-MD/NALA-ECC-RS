#!/usr/bin/env bash
set -euo pipefail

REPO_DIR="$(cd "$(dirname "$0")" && pwd)"
BIN_DIR="${HOME}/bin"
mkdir -p "$BIN_DIR"

echo "==> Building NALA-ECC-RS ($(cat "$REPO_DIR/VERSION")) in Pure Safe Rust release mode..."
RUSTFLAGS="-D warnings" cargo test --manifest-path "$REPO_DIR/Cargo.toml" --release
RUSTFLAGS="-D warnings" cargo build --manifest-path "$REPO_DIR/Cargo.toml" --release

cp "$REPO_DIR/target/release/nala-ecc-rs" "$BIN_DIR/nala-ecc-rs"
chmod +x "$BIN_DIR/nala-ecc-rs"
ln -sf "$BIN_DIR/nala-ecc-rs" "$BIN_DIR/ecc-rs"

"$BIN_DIR/nala-ecc-rs" --version
"$BIN_DIR/nala-ecc-rs" verify-claims
echo "==> Installed cleanly to $BIN_DIR/nala-ecc-rs (alias: ecc-rs)"
