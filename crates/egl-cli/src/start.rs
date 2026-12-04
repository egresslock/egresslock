//! The `egresslock-start` applet (`egresslock-start:1-96`, EGL-333,
//! EGL-687 D3).
//!
//! Consumes **zero** flags: every argument passes through to the
//! daemon unchanged (so even `-h` reaches it). The wrapper forces
//! `XDG_RUNTIME_DIR=/run/user/<euid>` (`ARC-16-D9.1`), resolves
//! `$kit_dir/egresslock` through the ARC-16-D4 chain, runs
//! `ensure <profile>` as a child (failing closed on any non-zero
//! status — the daemon must never start unpolicied), prints the
//! frozen `starting daemon` line, then replaces its own process with
//! `RUNNER_BIN <args…>` via the safe `CommandExt::exec` (PID-preserving
//! systemd `ExecStart`, zero `unsafe`).

use std::ffi::{OsStr, OsString};
use std::io::{self, Write};
use std::os::unix::process::{CommandExt, ExitStatusExt};

use egl_model::diag::ExitCode;
use egl_runtime::bins::is_executable_file;

use crate::applet::{forced_xdg_runtime_dir, resolve_kit_engine_tool};

/// The wrapper's required environment (ARC-16-D2).
pub const REQUIRED_ENV: [&str; 2] = ["EGRESSLOCK_PROFILE", "RUNNER_BIN"];

/// Run the start applet over `argv0` and `args` (argv[0] excluded) —
/// `args` are never inspected: they all pass through to the daemon.
pub fn run_start(argv0: &OsStr, args: &[OsString]) -> i32 {
    let profile = std::env::var_os("EGRESSLOCK_PROFILE");
    let runner = std::env::var_os("RUNNER_BIN");
    let env_dir = std::env::var_os("EGRESSLOCK_DIR");
    match start_main(
        argv0,
        args,
        profile.as_deref(),
        runner.as_deref(),
        env_dir.as_deref(),
        &mut io::stderr(),
    ) {
        Ok(code) => code,
        Err(io_err) => {
            let _ = writeln!(io::stderr(), "Error: cannot write output: {io_err}");
            ExitCode::FailClosed.as_i32()
        }
    }
}

/// The start flow, parameterized on the environment values and the
/// error sink. Returns the process exit code (the ensure child's own
/// non-zero status passes through unchanged).
fn start_main(
    argv0: &OsStr,
    args: &[OsString],
    profile: Option<&OsStr>,
    runner: Option<&OsStr>,
    env_dir: Option<&OsStr>,
    stderr: &mut dyn Write,
) -> io::Result<i32> {
    // ARC-16-D2: no site defaults — profile first, then daemon.
    let Some(profile) = profile.filter(|value| !value.is_empty()) else {
        writeln!(
            stderr,
            "egresslock-start: EGRESSLOCK_PROFILE is required (no site default)"
        )?;
        return Ok(ExitCode::FailClosed.as_i32());
    };
    let Some(runner) = runner.filter(|value| !value.is_empty()) else {
        writeln!(
            stderr,
            "egresslock-start: RUNNER_BIN is required (no site default)"
        )?;
        return Ok(ExitCode::FailClosed.as_i32());
    };
    let xdg_runtime_dir = forced_xdg_runtime_dir();
    let tool = resolve_kit_engine_tool(env_dir, argv0);
    if !is_executable_file(&tool) {
        writeln!(
            stderr,
            "egresslock-start: egresslock not found/executable: {}",
            tool.display()
        )?;
        return Ok(ExitCode::FailClosed.as_i32());
    }
    // Fail the daemon start (and every restart) unless the profile is
    // fully ensured: network + anchor + gateway + nftables policy,
    // verified. The engine fails closed naming the missing conf.
    let status = std::process::Command::new(&tool)
        .args([OsStr::new("ensure"), profile])
        .env("XDG_RUNTIME_DIR", &xdg_runtime_dir)
        .status();
    let code = match status {
        Ok(status) if status.success() => None,
        Ok(status) => Some(exit_status_code(&status)),
        Err(error) => {
            let code = if error.kind() == io::ErrorKind::NotFound {
                127
            } else {
                ExitCode::FailClosed.as_i32()
            };
            writeln!(
                stderr,
                "egresslock-start: cannot run {}: {error}",
                tool.display()
            )?;
            return Ok(code);
        }
    };
    if let Some(code) = code {
        return Ok(code);
    }

    writeln!(
        stderr,
        "egresslock-start: profile '{}' ensured and verified; starting daemon",
        profile.to_string_lossy()
    )?;

    // EGL-687 D3: safe in-place `execvp`; PID and argv pass through to
    // RUNNER_BIN unchanged.
    let error = std::process::Command::new(runner)
        .args(args)
        .env("XDG_RUNTIME_DIR", &xdg_runtime_dir)
        .exec();
    let code = if error.kind() == io::ErrorKind::NotFound {
        127
    } else {
        ExitCode::FailClosed.as_i32()
    };
    writeln!(
        stderr,
        "egresslock-start: cannot execute {}: {error}",
        runner.to_string_lossy()
    )?;
    Ok(code)
}

/// The child's shell-compatible status (`128 + signal` for a signal
/// death), never a silent zero.
fn exit_status_code(status: &std::process::ExitStatus) -> i32 {
    status
        .code()
        .or_else(|| status.signal().map(|signal| 128 + signal))
        .unwrap_or(ExitCode::FailClosed.as_i32())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn run_with(profile: Option<&str>, runner: Option<&str>) -> (i32, String) {
        let mut stderr: Vec<u8> = Vec::new();
        let profile = profile.map(OsString::from);
        let runner = runner.map(OsString::from);
        let code = start_main(
            OsStr::new("egresslock-start"),
            &[],
            profile.as_deref(),
            runner.as_deref(),
            None,
            &mut stderr,
        )
        .unwrap();
        (code, String::from_utf8(stderr).unwrap())
    }

    #[test]
    fn missing_profile_refuses_with_the_exact_line() {
        let (code, stderr) = run_with(None, Some("/usr/local/bin/daemon"));
        assert_eq!(code, 1);
        assert_eq!(
            stderr,
            "egresslock-start: EGRESSLOCK_PROFILE is required (no site default)\n"
        );
    }

    #[test]
    fn empty_values_count_as_missing() {
        let (code, stderr) = run_with(Some(""), Some("/usr/local/bin/daemon"));
        assert_eq!(code, 1);
        assert_eq!(
            stderr,
            "egresslock-start: EGRESSLOCK_PROFILE is required (no site default)\n"
        );
    }

    #[test]
    fn missing_runner_refuses_after_the_profile_check() {
        let (code, stderr) = run_with(Some("main"), None);
        assert_eq!(code, 1);
        assert_eq!(
            stderr,
            "egresslock-start: RUNNER_BIN is required (no site default)\n"
        );
    }

    #[test]
    fn flags_are_never_consumed_not_even_help() {
        // `-h` with a missing profile must be the environment refusal
        // (R2 parity vector), so the arg list cannot matter here.
        let mut stderr: Vec<u8> = Vec::new();
        let code = start_main(
            OsStr::new("egresslock-start"),
            &[OsString::from("-h")],
            None,
            None,
            None,
            &mut stderr,
        )
        .unwrap();
        assert_eq!(code, 1);
        assert_eq!(
            String::from_utf8(stderr).unwrap(),
            "egresslock-start: EGRESSLOCK_PROFILE is required (no site default)\n"
        );
    }
}
