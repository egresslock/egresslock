//! # egl-cli — the multicall binary skeleton (EGL-671, Chunk 1.2a P3)
//!
//! One static binary, four entrypoints, dispatched on `argv[0]`'s
//! file stem (decision D7): `egresslock`, `egresslock-setup`,
//! `egresslock-verify`, `egresslock-start`. The root Bash scripts stay
//! frozen at `0.13.0`; this binary is exercised via `cargo test` and
//! direct invocations until the Chunk 1.8 packaging cutover.
//!
//! Shared engine startup order (matching the frozen Bash engine):
//! `--config` refusal (EGL-325) → `EGRESSLOCK_*` environment census
//! (EGL-405) + test-mode gate warning (EGL-491) → `--version` →
//! help/empty → verb dispatch.
//!
//! Unimplemented verbs fail closed: recognized engine verbs exit 1
//! with a deterministic not-yet-implemented diagnostic naming
//! Chunk 1.6; unknown verbs are usage errors (exit 2).

#![forbid(unsafe_code)]

pub mod applet;
pub mod argv;
mod cmds;
pub mod engine;
pub mod help;
#[cfg(test)]
mod lifecycle_tests;
pub mod preflight;
pub mod setup;
pub mod start;
mod stdio;
pub mod usage;
pub mod verify_applet;
pub mod version;

use std::ffi::OsString;

/// Run the multicall entrypoint over `args` (including `argv[0]`)
/// and return the process exit code.
pub fn run<I>(args: I) -> i32
where
    I: IntoIterator<Item = OsString>,
{
    let mut iter = args.into_iter();
    let arg0 = iter.next().unwrap_or_default();
    let rest: Vec<OsString> = iter.collect();
    match applet::Applet::from_arg0(&arg0) {
        applet::Applet::Egresslock => engine::run_engine(&arg0, &rest),
        applet::Applet::EgresslockSetup => setup::run_setup(&arg0, &rest),
        applet::Applet::EgresslockVerify => verify_applet::run_verify(&arg0, &rest),
        applet::Applet::EgresslockStart => start::run_start(&arg0, &rest),
    }
}
