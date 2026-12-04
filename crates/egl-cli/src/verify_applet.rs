//! The `egresslock-verify` applet (`egresslock-verify:1-208`,
//! EGL-378/EGL-583/EGL-687 D2/D3).
//!
//! One mode: bare `egresslock verify --ensured`. The wrapper forces
//! `XDG_RUNTIME_DIR=/run/user/<euid>` (`ARC-16-D9.1`), resolves
//! `$kit_dir/egresslock` through the ARC-16-D4 chain, runs the bounded
//! in-process netns preflight (`5 s`, `SIGTERM` → 1 s → `SIGKILL`),
//! and `exec`s the engine with `verify --ensured`.
//!
//! The probe is inside the multicall binary now (`EGL-78-D1`): no
//! GNU `timeout(1)` dependency. The timeout narrative still names the
//! frozen `'timeout -k 1 5 podman unshare --rootless-netns true'`
//! probe label so the Chunk 1.8 test cutover can update the
//! Bash-only `timeout(1)` assertion knowingly.

use std::ffi::OsStr;
use std::io::{self, Write};
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::time::Duration;

use egl_model::diag::ExitCode;
use egl_runtime::backend::RuntimeError;
use egl_runtime::bins::is_executable_file;
use egl_runtime::context::format_docs_hint;

use crate::applet::{
    backend_with_forced_runtime_dir, forced_xdg_runtime_dir, resolve_kit_dir,
    resolve_kit_engine_tool,
};
use crate::stdio::VerbBudgets;
use crate::usage;

/// Run the verify applet over `argv0` and `args` (argv[0] excluded).
pub fn run_verify(argv0: &OsStr, args: &[std::ffi::OsString]) -> i32 {
    let env_dir = std::env::var_os("EGRESSLOCK_DIR");
    match verify_main(
        argv0,
        args,
        env_dir.as_deref(),
        &VerbBudgets::production(),
        &mut io::stderr(),
        &mut io::stdout(),
    ) {
        Ok(code) => code.as_i32(),
        Err(io_err) => {
            let _ = writeln!(io::stderr(), "Error: cannot write output: {io_err}");
            ExitCode::FailClosed.as_i32()
        }
    }
}

/// The verify flow, parameterized on the output sinks and the
/// `EGRESSLOCK_DIR` value.
fn verify_main(
    argv0: &OsStr,
    args: &[std::ffi::OsString],
    env_dir: Option<&OsStr>,
    budgets: &VerbBudgets,
    stderr: &mut dyn Write,
    stdout: &mut dyn Write,
) -> io::Result<ExitCode> {
    match args.first() {
        Some(first) if first == OsStr::new("-h") || first == OsStr::new("--help") => {
            usage::verify_usage(stdout)?;
            return Ok(ExitCode::Ok);
        }
        Some(other) => {
            writeln!(
                stderr,
                "Error: egresslock-verify takes no arguments (got '{}').",
                other.to_string_lossy()
            )?;
            writeln!(
                stderr,
                "usage: egresslock-verify — run 'egresslock-verify --help' for details."
            )?;
            return Ok(ExitCode::Usage);
        }
        None => {}
    }

    let xdg_runtime_dir = forced_xdg_runtime_dir();
    let kit_dir = resolve_kit_dir(env_dir, argv0);
    let tool = resolve_kit_engine_tool(env_dir, argv0);
    if !is_executable_file(&tool) {
        writeln!(
            stderr,
            "egresslock-verify: egresslock not found/executable: {}",
            tool.display()
        )?;
        return Ok(ExitCode::FailClosed);
    }

    if !skip_netns_probe() {
        // EGL-378-D4/D5: the probe runs from / (rootless podman
        // re-enters the inherited CWD at startup). The backend is
        // built BEFORE the chdir so relative path-valued podman
        // settings keep their invocation-directory meaning.
        let backend = match backend_with_forced_runtime_dir(&xdg_runtime_dir) {
            Ok(backend) => backend,
            Err(err) => {
                writeln!(stderr, "egresslock-verify: {err}")?;
                return Ok(ExitCode::FailClosed);
            }
        };
        let original_cwd = std::env::current_dir().ok();
        if std::env::set_current_dir("/").is_err() {
            writeln!(
                stderr,
                "egresslock-verify: cannot change directory to / before the netns probe; the \
                 probe was not run"
            )?;
            return Ok(ExitCode::FailClosed);
        }
        if let Some(original_cwd) = original_cwd {
            let _ = std::env::set_current_dir(original_cwd);
        }
        let docs_base = verify_docs_base(&kit_dir, &crate::applet::applet_dir(argv0));
        let code = run_netns_probe(&backend, docs_base.as_deref(), budgets.netns_probe, stderr)?;
        if code != ExitCode::Ok {
            return Ok(code);
        }
    }

    // EGL-333-D6: `EGRESSLOCK_PROFILE` is not read here; a set value is
    // ignored silently (it belongs to egresslock-start).
    let error = std::process::Command::new(&tool)
        .args([OsStr::new("verify"), OsStr::new("--ensured")])
        .env("XDG_RUNTIME_DIR", &xdg_runtime_dir)
        .exec();
    writeln!(
        stderr,
        "egresslock-verify: cannot execute {}: {error}",
        tool.display()
    )?;
    Ok(ExitCode::FailClosed)
}

fn skip_netns_probe() -> bool {
    std::env::var_os("EGRESSLOCK_SKIP_NETNS_PROBE").is_some_and(|value| value == "1")
}

/// The bounded probe plus its exact frozen failure narratives.
fn run_netns_probe<B: egl_runtime::backend::RuntimeBackend>(
    backend: &B,
    docs_base: Option<&Path>,
    timeout: Duration,
    stderr: &mut dyn Write,
) -> io::Result<ExitCode> {
    match backend.unshare_netns(&[OsStr::new("true")], Some(timeout)) {
        Ok(out) if out.is_success() => Ok(ExitCode::Ok),
        Err(RuntimeError::TimedOut {
            killed_after_grace, ..
        }) => {
            let term = if killed_after_grace {
                " the probe ignored TERM and was killed after the 1s grace;"
            } else {
                ""
            };
            let secs = timeout.as_secs();
            writeln!(
                stderr,
                "egresslock-verify: netns probe timed out after {secs}s (probe: 'timeout -k 1 \
                 {secs} podman unshare --rootless-netns true');{term} the rootless netns is not \
                 answering — check pasta/podman health before retrying"
            )?;
            Ok(ExitCode::FailClosed)
        }
        Err(err) => {
            let (probe_rc, output) = match err {
                RuntimeError::MissingRuntime => (127, "podman: command not found".to_owned()),
                RuntimeError::Unsupported(text) => (1, text),
                RuntimeError::CommandFailed {
                    status_code,
                    stderr,
                    ..
                } => (status_code.unwrap_or(128), stderr),
                RuntimeError::TimedOut { .. } => unreachable!("handled above"),
            };
            write_probe_failure(stderr, probe_rc, &output, docs_base)?;
            Ok(ExitCode::FailClosed)
        }
        Ok(out) => {
            let mut output = String::from_utf8_lossy(&out.stderr).into_owned();
            let stdout_text = String::from_utf8_lossy(&out.stdout);
            if !stdout_text.is_empty() {
                if !output.is_empty() && !output.ends_with('\n') {
                    output.push('\n');
                }
                output.push_str(&stdout_text);
            }
            write_probe_failure(stderr, out.status_code.unwrap_or(128), &output, docs_base)?;
            Ok(ExitCode::FailClosed)
        }
    }
}

/// The frozen `egresslock-verify: Error: podman rootless-netns is
/// broken …` block (`egresslock-verify:169-199`), with the EGL-347-D1
/// AppArmor shape routing and the `cannot chdir to` exclusion.
fn write_probe_failure(
    stderr: &mut dyn Write,
    probe_rc: i32,
    output: &str,
    docs_base: Option<&Path>,
) -> io::Result<()> {
    let msg = |stderr: &mut dyn Write, text: &str| -> io::Result<()> {
        writeln!(stderr, "egresslock-verify: {text}")
    };
    msg(
        stderr,
        "Error: podman rootless-netns is broken for this user (probe:",
    )?;
    msg(
        stderr,
        &format!("  'podman unshare --rootless-netns true', rc={probe_rc}):"),
    )?;
    let output = output.trim_end_matches('\n');
    if output.is_empty() {
        msg(stderr, "  (probe printed no output)")?;
    } else {
        for line in output.split('\n') {
            msg(stderr, &format!("  {line}"))?;
        }
    }
    let lower = output.to_ascii_lowercase();
    let pasta_hint =
        |title: &str| format_docs_hint(docs_base, "troubleshooting/pasta-apparmor.md", title);
    if (probe_rc == 126 || lower.contains("permission denied"))
        && !lower.contains("cannot chdir to")
    {
        msg(stderr, "Check whether AppArmor is the cause:")?;
        msg(stderr, "  sudo egresslock-setup apparmor check")?;
        msg(stderr, "  If it reports \"podman label: labeled\" and")?;
        msg(stderr, "  \"pasta amendment: required on this host\", run:")?;
        msg(stderr, "  sudo egresslock-setup apparmor add")?;
        msg(stderr, "  If it reports \"podman label: unlabeled\" or")?;
        msg(
            stderr,
            "  \"pasta amendment: not required ...\", this is not AppArmor:",
        )?;
        msg(stderr, "  check the account session — see")?;
        msg(
            stderr,
            &format!(
                "  {}",
                pasta_hint("the pasta/AppArmor troubleshooting page")
            ),
        )?;
        msg(stderr, "  If it reports \"condition unknown\", see")?;
        msg(
            stderr,
            &format!(
                "  {}",
                pasta_hint("the pasta/AppArmor troubleshooting page (Diagnosis)")
            ),
        )?;
        msg(stderr, "Then re-run the probe. If it still fails, see")?;
        msg(
            stderr,
            &pasta_hint("the pasta/AppArmor troubleshooting page"),
        )?;
    } else {
        msg(
            stderr,
            "Check podman's output above; for shared-netns checks see",
        )?;
        msg(
            stderr,
            &format_docs_hint(
                docs_base,
                "troubleshooting/netns-inspection.md",
                "the shared-netns troubleshooting page",
            ),
        )?;
    }
    msg(
        stderr,
        "Do NOT reinstall the kit — nothing is installed wrong.",
    )
}

/// The `docs_base()` copy in `egresslock-verify` (`:74-84`): the kit's
/// own `docs/`, else the deb share tree only from the deb libdir. The
/// `EGRESSLOCK_SHARE` test hook does not apply to this wrapper.
fn verify_docs_base(kit_dir: &Path, applet_dir: &Path) -> Option<PathBuf> {
    let own = kit_dir.join("docs");
    if own.is_dir() {
        return Some(own);
    }
    if applet_dir == Path::new("/usr/lib/egresslock") {
        let deb = PathBuf::from("/usr/share/egresslock/docs");
        if deb.is_dir() {
            return Some(deb);
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::ffi::OsString;

    fn args(list: &[&str]) -> Vec<OsString> {
        list.iter().map(OsString::from).collect()
    }

    fn run(list: &[&str]) -> (ExitCode, String, String) {
        let mut stderr: Vec<u8> = Vec::new();
        let mut stdout: Vec<u8> = Vec::new();
        let code = verify_main(
            OsStr::new("egresslock-verify"),
            &args(list),
            None,
            &VerbBudgets::production(),
            &mut stderr,
            &mut stdout,
        )
        .unwrap();
        (
            code,
            String::from_utf8(stdout).unwrap(),
            String::from_utf8(stderr).unwrap(),
        )
    }

    #[test]
    fn help_answers_ok() {
        for list in [&["-h"] as &[&str], &["--help"]] {
            let (code, stdout, stderr) = run(list);
            assert_eq!(code, ExitCode::Ok);
            assert!(stdout.starts_with("usage: egresslock-verify"));
            assert!(stdout.contains("periodic policy verification"));
            assert!(stderr.is_empty());
        }
    }

    #[test]
    fn unexpected_arguments_are_usage_errors() {
        for list in [&["x"] as &[&str], &["--wat"], &["profile", "extra"]] {
            let (code, _, stderr) = run(list);
            assert_eq!(code, ExitCode::Usage, "rc for {list:?}");
            assert!(
                stderr.starts_with("Error: egresslock-verify takes no arguments"),
                "stderr for {list:?}"
            );
        }
    }

    #[test]
    fn a_missing_engine_tool_refuses_with_the_frozen_line() {
        let dir = std::env::temp_dir().join(format!("egl-verify-missing-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let tool = dir.join("egresslock");
        let mut stderr = Vec::new();
        let mut stdout = Vec::new();
        let code = verify_main(
            OsStr::new("egresslock-verify"),
            &[],
            Some(dir.as_os_str()),
            &VerbBudgets::production(),
            &mut stderr,
            &mut stdout,
        )
        .unwrap();
        assert_eq!(code, ExitCode::FailClosed);
        assert_eq!(
            String::from_utf8(stderr).unwrap(),
            format!(
                "egresslock-verify: egresslock not found/executable: {}\n",
                tool.display()
            )
        );
        let _ = std::fs::remove_dir_all(&dir);
    }
}
