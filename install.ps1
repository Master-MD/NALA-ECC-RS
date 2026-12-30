$ErrorActionPreference = "Stop"
$RepoDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$BinDir = Join-Path $env:USERPROFILE "bin"
New-Item -ItemType Directory -Force -Path $BinDir | Out-Null

Write-Host "==> Building NALA-ECC-RS in Pure Safe Rust release mode..."
$env:RUSTFLAGS = "-D warnings"
cargo test --manifest-path (Join-Path $RepoDir "Cargo.toml") --release
cargo build --manifest-path (Join-Path $RepoDir "Cargo.toml") --release

Copy-Item (Join-Path $RepoDir "target\release\nala-ecc-rs.exe") (Join-Path $BinDir "nala-ecc-rs.exe") -Force
& (Join-Path $BinDir "nala-ecc-rs.exe") --version
& (Join-Path $BinDir "nala-ecc-rs.exe") verify-claims
Write-Host "==> Installed cleanly to $BinDir\nala-ecc-rs.exe"
