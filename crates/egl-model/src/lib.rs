//! # egl-model — the pure domain model (EGL-671, Chunk 1.2a P2)
//!
//! Zero I/O, zero external crates (`std` only). Everything here is a
//! deterministic, validated value type or pure function: later chunks
//! (`1.3`–`1.7`) import the shared domain model from this crate and
//! inherit bug-for-bug Bash security parity by construction (decision
//! D3 of the EGL-671 design).
//!
//! Modules:
//! - [`sha256`] — FIPS 180-4 SHA-256 (backs `gw_mac` and the BL-2
//!   generation digest; D4).
//! - [`net`] — strict IPv4, profile subnets, foreign-network overlap
//!   ranges, TCP ports, gateway MACs.
//! - [`policy`] — profile names, host/allowlist grammar, profile
//!   configuration seed types, BL-2 generation types.
//! - [`conf`] — lossless byte-safe `<profile>.conf` parsing, the
//!   confdir aggregate check, and the byte-preserving surgical
//!   editor (EGL-677 P1/D1).
//! - [`allowlist`] — proxy `-allowlist` scanning (stored + folded
//!   views) and surgical byte-preserving add/remove plans
//!   (EGL-677 P2/D2).
//! - [`pins`] — `.pins` and `.revoke-pending` wire codecs: pin
//!   records with bidirectional conf coverage, and the
//!   order-preserving union / byte-exact unwind / clear state
//!   machine for pending direct revocations (EGL-677 P3/D3).
//! - [`compiler`] — the pure `BL-2` firewall/Squid compiler:
//!   ordered `nft` rule emission, the atomic install batch, the
//!   expected chains, the content-addressed Squid ACL bundle with
//!   the `EGL-393` live-probe token, and the `BL-2`
//!   `GenerationDigest` (EGL-678 P1/D1).
//! - [`nft`] — pure `nft` listing analyzers: the drop-only structural
//!   canonicalizer, the paired accepted-daddr/pin-accept walks, the
//!   fail-closed `EGL-588` foreign forward-hook ruleset parser, and
//!   the `EGL-376` drop-set parser (EGL-678 P2/D2).
//! - [`diff`] — the pure traditional POSIX line diff used by
//!   `verify`'s chain/ruleset mismatch details.
//! - [`diag`] — exit codes, operator diagnostics, resolution
//!   disclosures.
//! - [`env`] — the EGL-405 `EGRESSLOCK_*` startup environment census
//!   and the EGL-491 test-mode gate warning.
//!
//! This crate never performs I/O and never reads the process
//! environment: callers feed values in.

#![forbid(unsafe_code)]

pub mod advisory;
pub mod allowlist;
pub mod compiler;
pub mod conf;
pub mod diag;
pub mod diff;
pub mod env;
pub mod net;
pub mod nft;
pub mod pins;
pub mod policy;
pub mod sha256;
