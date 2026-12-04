//! `egresslock build-gateway [--force]` (`cmd_build_gateway`,
//! `egresslock:12818-12966`, EGL-222/EGL-456/EGL-487/EGL-687 D1).
//!
//! Conf-less rebuild of the gateway image into the invoking account's
//! rootless store from the `gateway/` context next to the engine.
//!
//! Security/parity rules kept byte-for-byte:
//! - the EGL-51 user-manager preflight runs only when `systemctl`
//!   exists on `PATH` (a containerless host proceeds);
//! - `--no-cache` is passed when `--force` OR the image is at/below
//!   the recorded security floor (a cached pre-floor `apt` layer would
//!   survive otherwise, EGL-487-D4);
//! - a moved base pin needs no flag (the `FROM` digest invalidated the
//!   layers);
//! - on build failure the retry command reproduces THIS invocation,
//!   shell-quoted, and carries the test-mode override only when the
//!   build actually honored it (EGL-456-D2).

use std::ffi::OsStr;
use std::io::{self, Write};
use std::path::{Path, PathBuf};

use egl_model::diag::ExitCode;
use egl_runtime::backend::RuntimeBackend;
use egl_runtime::bins::which_on_path;
use egl_runtime::containers::{probe_gateway_image_state, read_security_floor_date};
use egl_runtime::context::IgnoredHookTracker;
use egl_runtime::hardening::{resolve_kit_image, KitImageKind};

use crate::cmds::common::kit_test_mode;
use crate::preflight::EnvSource;
use crate::version;

/// Run `egresslock build-gateway [--force]`.
pub(crate) fn cmd_build_gateway<B: RuntimeBackend>(
    force: bool,
    kit_dir: &Path,
    env: &dyn EnvSource,
    backend: &B,
    stderr: &mut dyn Write,
    stdout: &mut dyn Write,
) -> io::Result<ExitCode> {
    let cwd = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("/"));
    if !user_manager_preflight(env, &cwd, stderr)? {
        return Ok(ExitCode::FailClosed);
    }

    // Context: the engine's own neighbor gateway/ (EGL-378-D3: absolute
    // at the kit basis — `argv[0]`'s directory when it carries the kit
    // assets, else the canonical exe dir — never the caller's CWD).
    let exe_dir = kit_dir.to_path_buf();
    if exe_dir.as_os_str().is_empty() {
        writeln!(
            stderr,
            "Error: cannot enter the engine's own directory () to find the gateway build context; \
             check that it is accessible"
        )?;
        return Ok(ExitCode::FailClosed);
    }
    let gdir = exe_dir.join("gateway");
    let containerfile = gdir.join("Containerfile");
    if !containerfile.is_file() {
        writeln!(
            stderr,
            "Error: no gateway build context at {}/Containerfile (the gateway/ directory must sit \
             next to the engine)",
            gdir.display()
        )?;
        return Ok(ExitCode::FailClosed);
    }

    let test_mode = kit_test_mode(env);
    let mut tracker = IgnoredHookTracker::default();
    let gw_override = env.lookup("EGRESSLOCK_GW_IMAGE");
    let image = match resolve_kit_image(
        KitImageKind::Gateway,
        test_mode,
        gw_override.as_deref(),
        &mut tracker,
    ) {
        Ok((image, warning)) => {
            if let Some(warning) = warning {
                writeln!(stderr, "{warning}")?;
            }
            image
        }
        Err(err) => {
            writeln!(stderr, "Error: {err}")?;
            return Ok(ExitCode::FailClosed);
        }
    };

    let probe = probe_gateway_image_state(backend, &image, &containerfile);
    let pin_short = short_digest(probe.containerfile_pin.as_deref().unwrap_or(""));
    let base = probe.image_base_digest.as_deref().unwrap_or("");
    let pin = probe.containerfile_pin.as_deref().unwrap_or("");
    let mut build = !probe.present || base.is_empty() || pin.is_empty() || base != pin;

    // EGL-487-D4: a recorded floor is a real refresh trigger even when
    // the pin did not move; only an image whose build date is at or
    // after the floor proves the floor satisfied. Missing image,
    // pre-label image, missing/unparseable Created, and below-floor
    // dates all set `--no-cache`.
    let floor = read_security_floor_date(&gdir.join("security-floor"))
        .map(|(year, month, day)| format!("{year:04}-{month:02}-{day:02}"));
    let built_date: String = probe
        .image_created
        .as_deref()
        .map(|created| created.chars().take(10).collect())
        .unwrap_or_default();
    let mut below_floor = false;
    if let Some(floor) = &floor {
        let unproven = !probe.present
            || base.is_empty()
            || pin.is_empty()
            || (base == pin && (!is_iso_date(&built_date) || built_date.as_str() < floor.as_str()));
        if unproven {
            build = true;
            below_floor = true;
        }
    }

    if !build && !force {
        writeln!(
            stdout,
            "already built from deployed pin {pin_short} — use --force to rebuild"
        )?;
        return Ok(ExitCode::Ok);
    }

    if below_floor
        && !force
        && is_iso_date(&built_date)
        && floor
            .as_deref()
            .is_some_and(|floor| built_date.as_str() < floor)
    {
        writeln!(
            stdout,
            "security floor: image built {built_date} predates the recorded rebuild floor {} — \
             rebuilding with --no-cache",
            floor.unwrap_or_default()
        )?;
    }

    // D10 leading line; D8 primitive; D5 docker format, `-t` first.
    writeln!(stdout, "Building {image} FROM {pin_short}")?;
    let mut extra_flags: Vec<&OsStr> = Vec::new();
    if force || below_floor {
        extra_flags.push(OsStr::new("--no-cache"));
    }
    if let Err(err) = backend.image_build(&image, &containerfile, &gdir, &extra_flags) {
        let retry = retry_command(force, test_mode, gw_override.as_deref());
        let detail = if err.stderr_detail().is_empty() {
            String::new()
        } else {
            // The live backend inherits podman's build output, so its
            // failure carries no captured detail (F1); a fixture
            // backend may still return one — quote it above the retry
            // line rather than dropping it.
            format!("{}\n", err.stderr_detail())
        };
        write!(stderr, "{detail}")?;
        writeln!(
            stderr,
            "Error: gateway image build failed for {image} (build output above); fix the cause \
             and re-run: {retry}"
        )?;
        return Ok(ExitCode::FailClosed);
    }
    Ok(ExitCode::Ok)
}

/// The EGL-51-D1/D6 user-manager preflight: only when `systemctl`
/// answers present. An inactive `user@<uid>.service` fails closed;
/// an absent `systemctl` proceeds (no systemd dependency).
fn user_manager_preflight(
    env: &dyn EnvSource,
    cwd: &Path,
    stderr: &mut dyn Write,
) -> io::Result<bool> {
    let Some(systemctl) = which_on_path("systemctl", cwd, env.lookup("PATH").as_deref()) else {
        return Ok(true);
    };
    let uid = env.euid();
    let active = std::process::Command::new(&systemctl)
        .args(["is-active", "--quiet", &format!("user@{uid}.service")])
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()
        .map(|status| status.success())
        .unwrap_or(false);
    if active {
        return Ok(true);
    }
    let user = egl_sys::process::resolve_engine_account(|name| env.lookup(name))
        .map(|account| account.name)
        .unwrap_or_else(|_| uid.to_string());
    writeln!(
        stderr,
        "egresslock: no systemd user manager for '{user}' (user@{uid}.service inactive). As root: \
         systemctl start user@{uid}.service"
    )?;
    let linger = which_on_path("loginctl", cwd, env.lookup("PATH").as_deref())
        .and_then(|loginctl| {
            std::process::Command::new(loginctl)
                .args(["show-user", &user, "-p", "Linger", "--value"])
                .stdin(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .output()
                .ok()
        })
        .map(|out| String::from_utf8_lossy(&out.stdout).trim().to_owned())
        .unwrap_or_default();
    if linger != "yes" {
        writeln!(
            stderr,
            "egresslock: ... and: loginctl enable-linger {user}  (or re-run the account bundle \
             setup with --enable)"
        )?;
    }
    Ok(false)
}

/// The shell-quoted retry command for a failed build (EGL-222/EGL-456):
/// the actual engine path, `--force` when used, and the test-mode
/// overrides only when this invocation honored them.
fn retry_command(force: bool, test_mode: bool, gw_override: Option<&OsStr>) -> String {
    let engine =
        std::env::current_exe().unwrap_or_else(|_| version::current_exe_dir().join("egresslock"));
    let mut retry = format!("{} build-gateway", shell_quote(&engine.to_string_lossy()));
    if force {
        retry.push_str(" --force");
    }
    if test_mode {
        let mut env_prefix = "EGRESSLOCK_KIT_ALLOW_NON_ROOT=1".to_owned();
        if let Some(value) = gw_override.filter(|value| !value.is_empty()) {
            env_prefix.push_str(&format!(
                " EGRESSLOCK_GW_IMAGE={}",
                shell_quote(&value.to_string_lossy())
            ));
        }
        retry = format!("{env_prefix} {retry}");
    }
    retry
}

/// POSIX shell quoting equivalent to Bash `printf '%q'` for the shapes
/// this line can carry: safe words verbatim, everything else
/// single-quoted with `'\''` for an embedded quote.
fn shell_quote(value: &str) -> String {
    if value.is_empty() {
        return "''".to_owned();
    }
    if value.chars().all(|c| {
        c.is_ascii_alphanumeric()
            || matches!(c, '_' | '-' | '.' | '/' | ':' | '+' | ',' | '@' | '%' | '=')
    }) {
        return value.to_owned();
    }
    format!("'{}'", value.replace('\'', "'\\''"))
}

/// `[[ YYYY-MM-DD ]]` shape check (the Bash regex, not a calendar
/// validation — the floor reader owns date validity).
fn is_iso_date(value: &str) -> bool {
    let bytes = value.as_bytes();
    bytes.len() == 10
        && bytes[4] == b'-'
        && bytes[7] == b'-'
        && bytes
            .iter()
            .enumerate()
            .all(|(index, byte)| index == 4 || index == 7 || byte.is_ascii_digit())
}

/// Strip `sha256:` and keep the first 12 characters.
fn short_digest(value: &str) -> String {
    value
        .strip_prefix("sha256:")
        .unwrap_or(value)
        .chars()
        .take(12)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn iso_date_shape_matches_the_bash_regex() {
        assert!(is_iso_date("2026-12-01"));
        assert!(!is_iso_date("2026-12-1"));
        assert!(!is_iso_date("2026-13-01x"));
        assert!(!is_iso_date(""));
    }

    #[test]
    fn shell_quotes_plain_and_hostile_tokens() {
        assert_eq!(shell_quote("egresslock"), "egresslock");
        assert_eq!(
            shell_quote("/opt/egresslock/egresslock"),
            "/opt/egresslock/egresslock"
        );
        assert_eq!(shell_quote("localhost/img:tag"), "localhost/img:tag");
        assert_eq!(shell_quote("a b"), "'a b'");
        assert_eq!(shell_quote("it's"), "'it'\\''s'");
        assert_eq!(shell_quote(""), "''");
    }

    #[test]
    fn retry_command_reproduces_the_invocation() {
        let plain = retry_command(false, false, None);
        assert!(plain.ends_with(" build-gateway"), "{plain}");
        assert!(!plain.contains("--force"), "{plain}");
        assert!(!plain.contains("EGRESSLOCK_"), "{plain}");
        let forced = retry_command(true, false, None);
        assert!(forced.ends_with(" build-gateway --force"), "{forced}");
        let test_mode = retry_command(false, true, Some(OsStr::new("img tag")));
        assert!(
            test_mode.starts_with("EGRESSLOCK_KIT_ALLOW_NON_ROOT=1 EGRESSLOCK_GW_IMAGE='img tag' "),
            "{test_mode}"
        );
        let no_override = retry_command(true, true, Some(OsStr::new("")));
        assert!(
            no_override.starts_with("EGRESSLOCK_KIT_ALLOW_NON_ROOT=1 "),
            "{no_override}"
        );
        assert!(
            !no_override.contains("EGRESSLOCK_GW_IMAGE"),
            "{no_override}"
        );
    }

    #[test]
    fn short_digest_is_the_twelve_character_prefix() {
        assert_eq!(short_digest("sha256:0123456789abcdef"), "0123456789ab");
        assert_eq!(short_digest("0123456789abcdef"), "0123456789ab");
    }
}
