//! NALA-ECC-RS (`v2.3.0-nala.6.6.6`) — 100% Pure Safe Rust Agent Harness Performance
//! Optimization System, ECC 2.0 Control Plane, GateGuard Security Shield, Bounded Harness
//! Evaluator, Multi-IDE Bridge, 14-Tool MCP Server & AAA 2-Click Dream/REA/RSI Cockpit.
//!
//! Synchronized with Upstream `affaan-m/ECC` (`v2.2.3` + December 2026 `main` commit `b5aa19e1`).
//! Zero external crates, zero unsafe code, zero Python, zero Node.js, zero telemetry.

#![forbid(unsafe_code)]

pub mod control_plane;
pub mod dream_rsi;
pub mod gateguard;
pub mod harness_eval;
pub mod json;
pub mod mcp;
pub mod security;
pub mod server;

/// Single Source of Truth (SSOT) version string embedded directly from `VERSION`.
pub const NALA_ECC_VERSION: &str = include_str!("../VERSION");

/// Upstream synchronization reference.
pub const UPSTREAM_ECC_SYNC: &str = "affaan-m/ECC v2.2.3 + Dec 2026 main (b5aa19e1)";

/// Return trimmed SSOT version string.
pub fn version_ssot() -> &'static str {
    NALA_ECC_VERSION.trim()
}
