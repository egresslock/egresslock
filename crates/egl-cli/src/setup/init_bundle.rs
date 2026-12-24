//! `egresslock-setup init ACCOUNT` — the five-step account bundle
//! (`egresslock-setup:3883-4152`, EGL-38-D1 / EGL-51 / EGL-200 P3-C /
//! EGL-333).
//!
//! Exact execution order: `1) validate conf` (aggregate `list` + one
//! `allowlist` probe per profile), `2) linger` (`--enable` only),
//! `3) user manager` (`systemctl start user@UID.service`, never
//! `restart` — EGL-36), `4) gateway image` (`podman image exists`, else
//! a quiet `podman build` whose stdout+stderr go to the account-owned
//! `<state_dir>/gateway-build.log` with a 20-line failure tail), and
//! `5) timer` (`--enable` only), then the ready line and the next-step
//! block. The first `FAIL` is the last numbered line printed.

use std::ffi::OsStr;
use std::fs;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use egl_model::diag::ExitCode;
use egl_runtime::bins::is_executable_file;
use egl_sys::fs::open_gateway_build_log_for_account;
use egl_sys::lock::ensure_state_dir_for_account;
use egl_sys::process::{account_can_write, gateway_build_log_path, AccountExec};

use super::env::SetupEnv;
use super::{bash_printf_q, legacy_guard_confdir, run_engine_capture, SetupContext};
use crate::preflight::EnvSource;

/// Run the account bundle. `imported_profile` is the profile an
/// `init --from` import just named (EGL-333-F5).
#[allow(clippy::too_many_arguments)]
pub fn run_init_bundle(
    ctx: &SetupContext,
    setup_env: &SetupEnv,
    imported_profile: Option<&str>,
    enable: bool,
    env: &dyn EnvSource,
    cwd: &Path,
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
) -> io::Result<ExitCode> {
    // D4: fail closed on an unmigrated v0.15 confdir before scanning
    // profiles/ or touching any account state (plain `init` and the
    // AppArmor account bundle share this bundle).
    if let Some(code) = legacy_guard_confdir(ctx, stderr)? {
        return Ok(code);
    }

    let env_path = env.lookup("PATH");
    // `init` uses the plain PATH binaries (the EGRESSLOCK_SYSTEMCTL hook
    // is a doctor-only seam in the frozen script).
    let systemctl = resolve_program("systemctl", cwd, env_path.as_deref());
    let loginctl = resolve_program("loginctl", cwd, env_path.as_deref());
    let podman = resolve_program("podman", cwd, env_path.as_deref());
    let account = ctx.account.name.clone();

    // --- 1. conf validation -----------------------------------------
    let profiles = sorted_profile_confs(&ctx.confdir);
    if profiles.is_empty() {
        step(stdout, 1, "validate conf", "FAIL")?;
        writeln!(
            stderr,
            "egresslock-setup: no profile configs in {}",
            ctx.confdir.join("profiles").display()
        )?;
        writeln!(
            stderr,
            "  first run? ship the starter: sudo egresslock-setup init {account} --init-conf"
        )?;
        writeln!(
            stderr,
            "  or import an existing profile: sudo egresslock-setup import {account} --from PROFILE_DIR"
        )?;
        return Ok(ExitCode::FailClosed);
    }
    let list_run = run_engine_capture(ctx, &["list"]);
    if !list_run.success {
        step(stdout, 1, "validate conf", "FAIL")?;
        writeln!(
            stderr,
            "egresslock-setup: conf failed to parse under the deployed engine:"
        )?;
        stderr.write_all(&list_run.stderr)?;
        return Ok(ExitCode::FailClosed);
    }
    for (profile, _conf) in &profiles {
        let allowlist_run = run_engine_capture(ctx, &["allowlist", profile]);
        if !allowlist_run.success {
            step(stdout, 1, "validate conf", "FAIL")?;
            writeln!(
                stderr,
                "egresslock-setup: profile '{profile}' failed allowlist validation:"
            )?;
            write_indented(stderr, &allowlist_run.stderr)?;
            return Ok(ExitCode::FailClosed);
        }
    }
    step(stdout, 1, "validate conf", "OK")?;

    // --- 2. optional linger -----------------------------------------
    if enable {
        writeln!(stdout, "enabling linger for {account}")?;
        if !run_inherited(
            loginctl.as_deref(),
            "loginctl",
            &[OsStr::new("enable-linger"), OsStr::new(&account)],
            stderr,
        )? {
            step(stdout, 2, "linger", "FAIL")?;
            writeln!(
                stderr,
                "egresslock-setup: ERROR loginctl enable-linger failed for '{account}'. Run manually: loginctl enable-linger {account}"
            )?;
            return Ok(ExitCode::FailClosed);
        }
        let linger = capture_stdout_relaying_stderr(
            loginctl.as_deref(),
            &[
                OsStr::new("show-user"),
                OsStr::new(&account),
                OsStr::new("-p"),
                OsStr::new("Linger"),
                OsStr::new("--value"),
            ],
            stderr,
        )?;
        if linger != "yes" {
            step(stdout, 2, "linger", "FAIL")?;
            writeln!(
                stderr,
                "egresslock-setup: ERROR linger for '{account}' did not stick (show-user Linger={linger}). The verify timer needs /run/user/UID outside login sessions. Run manually: loginctl enable-linger {account}"
            )?;
            return Ok(ExitCode::FailClosed);
        }
        step(stdout, 2, "linger", "OK")?;
    } else {
        step(stdout, 2, "linger", "SKIP")?;
    }

    // --- 3. user manager --------------------------------------------
    let uid = ctx.account.uid;
    let user_unit = format!("user@{uid}.service");
    if !run_inherited(
        systemctl.as_deref(),
        "systemctl",
        &[OsStr::new("start"), OsStr::new(&user_unit)],
        stderr,
    )? {
        step(stdout, 3, "user manager", "FAIL")?;
        writeln!(
            stderr,
            "egresslock-setup: systemctl start {user_unit} failed for '{account}'"
        )?;
        return Ok(ExitCode::FailClosed);
    }
    if !run_quiet(
        systemctl.as_deref(),
        "systemctl",
        &[
            OsStr::new("is-active"),
            OsStr::new("--quiet"),
            OsStr::new(&user_unit),
        ],
    )? {
        step(stdout, 3, "user manager", "FAIL")?;
        writeln!(
            stderr,
            "egresslock-setup: no systemd user manager for '{account}' ({user_unit} inactive). As root: systemctl start {user_unit}"
        )?;
        let linger = capture_stdout(
            loginctl.as_deref(),
            &[
                OsStr::new("show-user"),
                OsStr::new(&account),
                OsStr::new("-p"),
                OsStr::new("Linger"),
                OsStr::new("--value"),
            ],
        );
        if linger != "yes" {
            writeln!(
                stderr,
                "egresslock-setup: ... and: loginctl enable-linger {account}  (or re-run setup with --enable)"
            )?;
        }
        return Ok(ExitCode::FailClosed);
    }
    step(stdout, 3, "user manager", "OK")?;

    // --- 4. gateway image -------------------------------------------
    if !build_gateway(ctx, podman.as_deref(), &setup_env.gw_img, stdout, stderr)? {
        step(stdout, 4, "gateway image", "FAIL")?;
        writeln!(
            stderr,
            "egresslock-setup: gateway image build failed for '{account}' (see the podman output above)"
        )?;
        return Ok(ExitCode::FailClosed);
    }
    step(stdout, 4, "gateway image", "OK")?;

    // --- 5. optional timer ------------------------------------------
    if enable {
        writeln!(
            stdout,
            "enabling verify timer for {account} (egresslock-verify@{account}.timer)"
        )?;
        let timer = format!("egresslock-verify@{account}.timer");
        if !run_inherited(
            systemctl.as_deref(),
            "systemctl",
            &[
                OsStr::new("enable"),
                OsStr::new("--now"),
                OsStr::new(&timer),
            ],
            stderr,
        )? {
            step(stdout, 5, "timer", "FAIL")?;
            writeln!(
                stderr,
                "egresslock-setup: systemctl enable --now {timer} failed for '{account}'"
            )?;
            return Ok(ExitCode::FailClosed);
        }
        step(stdout, 5, "timer", "OK")?;
        writeln!(
            stdout,
            "egresslock-setup: the scheduled check will verify every profile whose anchor is running"
        )?;
    } else {
        step(stdout, 5, "timer", "SKIP")?;
        writeln!(
            stdout,
            "egresslock-setup: timer NOT enabled — this run did not arm drift checks. Arm it: sudo egresslock-setup init {account} --enable"
        )?;
    }

    // --- ready + next steps -----------------------------------------
    writeln!(
        stdout,
        "egresslock-setup: account '{account}' is ready — it can ensure profiles now"
    )?;
    let next_profile = imported_profile
        .filter(|profile| !profile.is_empty())
        .map(str::to_owned)
        .or_else(|| {
            list_run
                .stdout
                .lines()
                .skip(1)
                .find(|line| !line.trim().is_empty())
                .and_then(|line| line.split_ascii_whitespace().next())
                .map(str::to_owned)
        })
        .unwrap_or_default();
    writeln!(stdout, "next steps (as the account):")?;
    writeln!(stdout, "  sudo -iu {account}")?;
    writeln!(stdout, "  egresslock ensure {next_profile}")?;
    writeln!(stdout, "  egresslock verify {next_profile}")?;
    writeln!(stdout, "read more: egresslock-setup help")?;
    Ok(ExitCode::Ok)
}

/// `step_line`: `N) name … status`.
fn step(out: &mut dyn Write, number: u32, name: &str, status: &str) -> io::Result<()> {
    writeln!(out, "{number}) {name} … {status}")
}

/// The step-4 `build_gw` script in pure Rust: a present image is a
/// one-line no-op; a missing one builds quietly into the account-owned
/// `<state_dir>/gateway-build.log` (EGL-200 P3-C / EGL-693 D2 /
/// EGL-793 D4). The log is
/// opened `O_NOFOLLOW` and truncated; a symlink is refused, never
/// followed.
fn build_gateway(
    ctx: &SetupContext,
    podman: Option<&Path>,
    gw_img: &str,
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
) -> io::Result<bool> {
    if account_image_exists(ctx, podman, gw_img) {
        writeln!(stdout, "egresslock-setup: gateway image present")?;
        return Ok(true);
    }
    let log_path = gateway_build_log_path(&ctx.account.home);
    // F1 / EGL-793 D4: the log is opened by the calling process (root
    // under `sudo`) and handed to the account, so the account state
    // directory (no symlinked component under `.local`, `.local/state`,
    // or `.local/state/egresslock`) must be a real directory the
    // account can reach and write. The frozen script opens the log as
    // the account inside `run_as_account`, so it fails closed in these
    // states; this guard makes the root side fail the same way instead
    // of publishing a root-written file the account cannot use.
    // (Port tightening: the frozen script follows a parent link;
    // pinned by `init_refuses_a_symlinked_state_dir_component`.)
    if let Err(err) = ensure_build_log_dir(ctx) {
        let state_dir = egl_sys::process::engine_state_dir(&ctx.account.home);
        let q_dir = bash_printf_q(&state_dir.display().to_string());
        let account = &ctx.account.name;
        writeln!(
            stderr,
            "egresslock-setup: refusing to write the gateway build log: {err}"
        )?;
        writeln!(
            stderr,
            "  the build log must land in a real directory the account can write (never through a symbolic link); move the link aside (only the link moves; the file it points to is not touched) or fix the directory, then re-run:"
        )?;
        writeln!(stderr, "    sudo egresslock-setup init {account}")?;
        writeln!(stderr, "  directory: {q_dir}")?;
        return Ok(false);
    }
    writeln!(
        stdout,
        "egresslock-setup: building the gateway image — first run downloads the base image and packages; a few minutes. Build log: {}",
        log_path.display()
    )?;
    let mut log = match open_gateway_build_log_for_account(
        &log_path,
        ctx.account.uid,
        ctx.account.gid,
    ) {
        Ok(log) => log,
        Err(err) => {
            if err.raw_os_error() == Some(40) {
                let q_log = bash_printf_q(&log_path.display().to_string());
                let q_bak = bash_printf_q(&format!("{}.bak", log_path.display()));
                writeln!(
                    stderr,
                    "egresslock-setup: refusing to write the gateway build log through a symbolic link: {q_log}"
                )?;
                writeln!(
                    stderr,
                    "  the build log is written only to a plain file; move the link aside (only the link moves; the file it points to is not touched), then re-run:"
                )?;
                writeln!(stderr, "    mv -n -T -- {q_log} {q_bak}")?;
                writeln!(
                    stderr,
                    "  if that name already exists, nothing moves; pick another name."
                )?;
            } else {
                writeln!(
                    stderr,
                    "egresslock-setup: cannot open the gateway build log ({}): {err}",
                    log_path.display()
                )?;
            }
            return Ok(false);
        }
    };

    let Some(podman) = podman else {
        writeln!(log, "egresslock-setup: podman: command not found")?;
        log.flush()?;
        print_build_failure(&log_path, stderr)?;
        return Ok(false);
    };
    let containerfile = ctx.prefix.join("gateway/Containerfile");
    let build_context = ctx.prefix.join("gateway");
    let mut command = Command::new(podman);
    command
        .args([
            OsStr::new("build"),
            OsStr::new("-t"),
            OsStr::new(gw_img),
            OsStr::new("--format"),
            OsStr::new("docker"),
            OsStr::new("-f"),
            containerfile.as_os_str(),
            build_context.as_os_str(),
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::from(log.try_clone()?))
        .stderr(Stdio::from(log.try_clone()?));
    let exec = AccountExec::new(ctx.account.clone(), ctx.non_root_test_mode);
    if let Err(err) = exec.configure(&mut command, None) {
        writeln!(log, "egresslock-setup: cannot run podman: {err}")?;
        log.flush()?;
        print_build_failure(&log_path, stderr)?;
        return Ok(false);
    }
    match command.status() {
        Ok(status) if status.success() => {
            drop(log);
            Ok(true)
        }
        Ok(_) => {
            drop(log);
            print_build_failure(&log_path, stderr)?;
            Ok(false)
        }
        Err(err) => {
            writeln!(log, "egresslock-setup: cannot run podman: {err}")?;
            log.flush()?;
            print_build_failure(&log_path, stderr)?;
            Ok(false)
        }
    }
}

/// F1 guard for step 4 (EGL-793 D4): the account state directory
/// components must be real directories the account can reach (no
/// symlinked component under `.local`, `.local/state`, or
/// `.local/state/egresslock`), and the account must be able to write
/// the log target. The caller (root under `sudo`) opens the log, so
/// without this a symlinked state dir would publish a root-written
/// file into a tree the account chose, or an unwritable state dir
/// would report a build whose log the account can never read or reuse.
fn ensure_build_log_dir(ctx: &SetupContext) -> io::Result<()> {
    let state_dir = ensure_state_dir_for_account(&ctx.account).map_err(|err| {
        io::Error::other(err.to_string().trim_start_matches("Error: ").to_owned())
    })?;
    let log_path = gateway_build_log_path(&ctx.account.home);
    // A leaf symlink is refused by the open's `O_NOFOLLOW` (the ELOOP
    // branch in `build_gateway`); do not duplicate that verdict here.
    let target = match fs::symlink_metadata(&log_path) {
        Ok(meta) if meta.file_type().is_symlink() => return Ok(()),
        Ok(_) => log_path.as_path(),
        Err(_) => state_dir.as_path(),
    };
    if !account_can_write(target, &ctx.account) {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!(
                "{} is not writable by {}",
                target.display(),
                ctx.account.name
            ),
        ));
    }
    Ok(())
}

/// The failure half of step 4: the named log pointer plus its last 20
/// lines (in-process `tail -n 20`, never a subprocess).
fn print_build_failure(log_path: &Path, stderr: &mut dyn Write) -> io::Result<()> {
    writeln!(
        stderr,
        "egresslock-setup: gateway image build failed; last lines of the build log ({}):",
        log_path.display()
    )?;
    let bytes = fs::read(log_path).unwrap_or_default();
    let text = String::from_utf8_lossy(&bytes);
    let mut lines: Vec<&str> = text.split('\n').collect();
    if lines.last() == Some(&"") {
        lines.pop();
    }
    let start = lines.len().saturating_sub(20);
    for line in &lines[start..] {
        writeln!(stderr, "{line}")?;
    }
    Ok(())
}

/// `podman image exists <img>` as the account, without output.
fn account_image_exists(ctx: &SetupContext, podman: Option<&Path>, image: &str) -> bool {
    let Some(podman) = podman else {
        return false;
    };
    let mut command = Command::new(podman);
    command
        .args([OsStr::new("image"), OsStr::new("exists"), OsStr::new(image)])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    let exec = AccountExec::new(ctx.account.clone(), ctx.non_root_test_mode);
    if exec.configure(&mut command, None).is_err() {
        return false;
    }
    command.status().is_ok_and(|status| status.success())
}

/// One command with inherited stdio (`systemctl start/enable`, ...).
fn run_inherited(
    program: Option<&Path>,
    name: &str,
    args: &[&OsStr],
    stderr: &mut dyn Write,
) -> io::Result<bool> {
    let Some(program) = program else {
        writeln!(stderr, "egresslock-setup: {name}: command not found")?;
        return Ok(false);
    };
    match Command::new(program).args(args).status() {
        Ok(status) => Ok(status.success()),
        Err(err) => {
            writeln!(stderr, "egresslock-setup: cannot run {name}: {err}")?;
            Ok(false)
        }
    }
}

/// One quiet status probe (`systemctl is-active --quiet`).
fn run_quiet(program: Option<&Path>, _name: &str, args: &[&OsStr]) -> io::Result<bool> {
    let Some(program) = program else {
        return Ok(false);
    };
    Ok(Command::new(program)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|status| status.success()))
}

/// `$(loginctl ... 2>/dev/null || true)` (`$(...)` newline strip): the
/// step-3 linger hint, where the frozen script suppresses stderr
/// (`egresslock-setup:4095`).
fn capture_stdout(program: Option<&Path>, args: &[&OsStr]) -> String {
    let Some(program) = program else {
        return String::new();
    };
    Command::new(program)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .output()
        .ok()
        .map(|output| trim_capture(&output.stdout).to_owned())
        .unwrap_or_default()
}

/// `$(loginctl ...)` (`$(...)` newline strip) with the child's stderr
/// relayed: the step-2 linger probe has no `2>/dev/null` in the frozen
/// script (`egresslock-setup:4058`), so a `loginctl` diagnostic must
/// reach the operator.
fn capture_stdout_relaying_stderr(
    program: Option<&Path>,
    args: &[&OsStr],
    stderr: &mut dyn Write,
) -> io::Result<String> {
    let Some(program) = program else {
        return Ok(String::new());
    };
    let Ok(output) = Command::new(program)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
    else {
        return Ok(String::new());
    };
    stderr.write_all(&output.stderr)?;
    Ok(trim_capture(&output.stdout).to_owned())
}

/// `sed 's/^/  /' <file>`: an empty file stays silent.
fn write_indented(out: &mut dyn Write, bytes: &[u8]) -> io::Result<()> {
    if bytes.is_empty() {
        return Ok(());
    }
    let text = String::from_utf8_lossy(bytes);
    let mut lines: Vec<&str> = text.split('\n').collect();
    if lines.last() == Some(&"") {
        lines.pop();
    }
    for line in lines {
        writeln!(out, "  {line}")?;
    }
    Ok(())
}

/// `command -v <name>` with the caller's CWD as the relative basis.
fn resolve_program(name: &str, cwd: &Path, path: Option<&OsStr>) -> Option<PathBuf> {
    if name.contains('/') {
        let raw = Path::new(name);
        let candidate = if raw.is_absolute() {
            raw.to_path_buf()
        } else {
            cwd.join(raw)
        };
        return is_executable_file(&candidate).then_some(candidate);
    }
    egl_runtime::bins::which_on_path(name, cwd, path)
}

/// `<confdir>/profiles/<name>/profile.conf` in LC_ALL=C byte order
/// (non-dot directories with a `profile.conf` regular file).
fn sorted_profile_confs(confdir: &Path) -> Vec<(String, PathBuf)> {
    let profiles = confdir.join("profiles");
    let Ok(entries) = fs::read_dir(&profiles) else {
        return Vec::new();
    };
    let mut out: Vec<(String, PathBuf)> = entries
        .filter_map(Result::ok)
        .filter_map(|entry| {
            let name = entry.file_name();
            let bytes = name.as_encoded_bytes();
            if bytes.starts_with(b".") {
                return None;
            }
            let conf = entry.path().join("profile.conf");
            if !conf.is_file() {
                return None;
            }
            Some((name.to_string_lossy().into_owned(), conf))
        })
        .collect();
    out.sort_by(|a, b| a.0.as_bytes().cmp(b.0.as_bytes()));
    out
}

/// `$(...)` capture parity: trailing newlines (and a directly preceding
/// `\r`) are stripped.
fn trim_capture(bytes: &[u8]) -> &str {
    let mut end = bytes.len();
    while end > 0 && bytes[end - 1] == b'\n' {
        end -= 1;
        if end > 0 && bytes[end - 1] == b'\r' {
            end -= 1;
        }
    }
    std::str::from_utf8(&bytes[..end]).unwrap_or("")
}
