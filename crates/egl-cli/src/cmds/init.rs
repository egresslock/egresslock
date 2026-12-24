//! The starter-verb handler: `init` (`egresslock:10810-10963`,
//! ARC-35).
//!
//! `init` is a file writer, not a profile operation: it runs under
//! the exclusive account lock (the engine acquired it before the
//! flags were parsed, `:13112-13118`), never overwrites, and never
//! ensures. The overlap scan lists Podman networks exactly once
//! before any CIDR is chosen (EGL-383) and treats foreign subnets
//! tolerantly (`cidr_parse_any`, R-011-1).

use std::io::{self, Write};
use std::os::unix::fs::DirBuilderExt;
use std::path::{Path, PathBuf};
use std::str::FromStr;

use egl_model::diag::ExitCode;
use egl_model::net::{AddressRange, Port, ProfileSubnet, StrictIpv4};
use egl_model::policy::{ProfileName, DEFAULT_READ_TIMEOUT_SECS};
use egl_model::profile_conf::{render_starter_profile_conf, ProfileConfV1};
use egl_runtime::backend::RuntimeBackend;
use egl_runtime::network::{failure_detail, parse_podman_network_inspect};

use egl_sys::fs::publish_no_clobber;
use egl_sys::process::AccountIdentity;

/// `cmd_init` (`egresslock:10845-10963`): parse the starter argv
/// (under the lock — the frozen engine locks before `cmd_init`
/// parses), then write a fail-closed starter conf + empty allowlist
/// pair for a NEW profile into the account confdir.
#[allow(dead_code)]
pub fn cmd_init<B: RuntimeBackend>(
    rest: &[String],
    account: &AccountIdentity,
    confdir: &Path,
    backend: &B,
    scope: &str,
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
) -> io::Result<ExitCode> {
    let mut guard = super::common::LegacyGuard::Relative;
    cmd_init_with_guard(
        rest, account, confdir, backend, scope, &mut guard, stdout, stderr,
    )
}

/// [`cmd_init`] with an explicit D4 legacy-guard context (the engine
/// threads its EGL-556 share-root chain here).
#[allow(clippy::too_many_arguments)]
pub(crate) fn cmd_init_with_guard<B: RuntimeBackend>(
    rest: &[String],
    account: &AccountIdentity,
    confdir: &Path,
    backend: &B,
    scope: &str,
    guard: &mut super::common::LegacyGuard<'_>,
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
) -> io::Result<ExitCode> {
    // --- argv (Bash parses inside cmd_init, `:10854-10873) -------
    let mut name = String::new();
    let mut subnet_raw: Option<String> = None;
    let mut i = 0;
    while i < rest.len() {
        let arg = rest[i].as_str();
        if arg == "--subnet" {
            // EGL-684 F5: the frozen engine collapses an empty value
            // into "no --subnet given" (`egresslock:10862-10873, 10912`:
            // `local subnet=""` then `if [[ -n "$subnet" ]]`), so
            // `--subnet ""` and `--subnet=` auto-pick a /24 at rc 0.
            // A *missing* token (`init p --subnet` at end of argv) is
            // still the rc 2 `--subnet requires a CIDR.` error.
            match rest.get(i + 1) {
                Some(value) => {
                    if !value.is_empty() {
                        subnet_raw = Some(value.clone());
                    }
                    i += 2;
                }
                None => {
                    writeln!(stderr, "Error: --subnet requires a CIDR.")?;
                    return Ok(ExitCode::Usage);
                }
            }
        } else if let Some(value) = arg.strip_prefix("--subnet=") {
            // Same collapse for the `--subnet=` spelling.
            if !value.is_empty() {
                subnet_raw = Some(value.to_owned());
            }
            i += 1;
        } else if arg.starts_with("--") {
            writeln!(stderr, "Error: unknown init option '{arg}'.")?;
            return Ok(ExitCode::Usage);
        } else if name.is_empty() {
            name = arg.to_owned();
            i += 1;
        } else {
            writeln!(stderr, "Error: init takes one profile name.")?;
            return Ok(ExitCode::Usage);
        }
    }
    if name.is_empty() {
        writeln!(stderr, "Error: init requires a profile name.")?;
        writeln!(stderr, "usage: egresslock init NAME [--subnet CIDR]")?;
        return Ok(ExitCode::Usage);
    }
    if !ProfileName::is_valid_syntax(&name) {
        writeln!(
            stderr,
            "Error: invalid profile name '{name}' (expected [a-z0-9][a-z0-9-]*, 1-63 chars, must \
             not start with '-')."
        )?;
        return Ok(ExitCode::Usage);
    }
    // EGL-380 / EGL-573: refuse before the dest exists check so no
    // pair can be minted for a reserved word.
    if name == "all" {
        writeln!(
            stderr,
            "Error: profile name 'all' is reserved (the word is used by 'egresslock teardown \
             all'); choose another name."
        )?;
        return Ok(ExitCode::Usage);
    }
    if name == "v6deny" {
        writeln!(
            stderr,
            "Error: profile name 'v6deny' is reserved (the name derives the shared IPv6-deny \
             chain 'p_v6deny'); choose another name."
        )?;
        return Ok(ExitCode::Usage);
    }

    // Validate an explicit subnet before any filesystem side effect so
    // an invalid `init` vector reads neither the confdir nor writes it.
    // --- subnet: explicit (strict) or auto-picked ---------------
    let strict_subnet = match &subnet_raw {
        Some(raw) => match ProfileSubnet::from_str(raw) {
            Ok(subnet) => Some(subnet),
            Err(_) => {
                writeln!(
                    stderr,
                    "Error: invalid --subnet '{raw}' (expected IPv4 CIDR, prefixlen 8-29, \
                     canonical network address)."
                )?;
                return Ok(ExitCode::Usage);
            }
        },
        None => None,
    };

    // EGL-795 D4: fail closed on an unmigrated v0.15 confdir before
    // scanning profiles or writing anything.
    match guard.check(confdir) {
        Ok(Some(refusal)) => {
            super::common::write_legacy_refusal(&refusal, stderr)?;
            return Ok(ExitCode::Usage);
        }
        Ok(None) => {}
        Err(err) => {
            writeln!(
                stderr,
                "Error: cannot inspect the config directory '{}' for legacy v0.15 profile \
                 configs: {err}; refusing to continue (fail closed)",
                confdir.display()
            )?;
            return Ok(ExitCode::FailClosed);
        }
    }

    // --- dest: the account confdir (EGL-325), 0700, no overwrite ---
    if mkdir_p_0700(confdir).is_err() {
        writeln!(stderr, "Error: cannot create {}", confdir.display())?;
        return Ok(ExitCode::FailClosed);
    }
    let profiles_dir = super::common::profiles_dir(confdir);
    if let Err(line) = ensure_profiles_dir_0700(&profiles_dir) {
        writeln!(stderr, "{line}")?;
        return Ok(ExitCode::FailClosed);
    }
    let profile_dir = super::common::profile_dir(confdir, &name);
    // Any entry at `profiles/<name>` — including a broken symlink or
    // a file — refuses; `init` never overwrites (EGL-684 R3/D7).
    if std::fs::symlink_metadata(&profile_dir).is_ok() {
        writeln!(
            stderr,
            "Error: profile '{name}' already exists ({}); init never overwrites.",
            profile_dir.display()
        )?;
        writeln!(
            stderr,
            "  to replace it, teardown + archive the profile directory first (see the policy \
             reference's profile lifecycle)."
        )?;
        return Ok(ExitCode::FailClosed);
    }

    // EGL-825 D2: a deleted profile directory can leave runtime state
    // behind (`revoke-pending` / `pins`); creating a new profile over it
    // would silently alias the prior incarnation's obligations. Fail
    // closed before any network lookup or profile directory write.
    if let Err(conflict) = super::common::check_absent_profile_runtime_state(account, &name) {
        write_profile_state_conflict(&conflict, &name, scope, stderr)?;
        return Ok(ExitCode::FailClosed);
    }

    // EGL-383 / ARC-67-D3: list Podman networks ONCE. A failed list
    // refuses with the same diagnosis `ensure` gives, before any
    // CIDR selection and before either file is written.
    let net_names = match backend.network_ls(None) {
        Ok(names) => names,
        Err(err) => {
            writeln!(
                stderr,
                "Error: cannot list Podman networks; the subnet-overlap pre-check cannot run \
                 (fail closed): {}; check that Podman works for this account: podman network ls; \
                 then re-run this command",
                failure_detail(&err)
            )?;
            return Ok(ExitCode::FailClosed);
        }
    };

    let cidr = match (&subnet_raw, strict_subnet) {
        (Some(raw), Some(subnet)) => {
            if init_cidr_taken(&subnet, confdir, &net_names, backend) {
                writeln!(
                    stderr,
                    "Error: --subnet {raw} overlaps an existing profile/network."
                )?;
                return Ok(ExitCode::FailClosed);
            }
            raw.clone()
        }
        (None, None) => {
            // ARC-35-D3: the first free /24 in 10.199.0.0/16.
            let mut picked = None;
            for octet in 0u32..=255 {
                let candidate = format!("10.199.{octet}.0/24");
                let subnet = ProfileSubnet::from_str(&candidate).expect("constructed /24");
                if !init_cidr_taken(&subnet, confdir, &net_names, backend) {
                    picked = Some(candidate);
                    break;
                }
            }
            match picked {
                Some(candidate) => candidate,
                None => {
                    writeln!(
                        stderr,
                        "Error: no free /24 in 10.199.0.0/16; pass --subnet explicitly."
                    )?;
                    return Ok(ExitCode::FailClosed);
                }
            }
        }
        // The (Some, None) case returned above at the strict parse.
        _ => unreachable!("subnet raw/typed agreement"),
    };
    let subnet = ProfileSubnet::from_str(&cidr).expect("validated cidr");
    // The starter gateway: `cidr_ip $(( CIDR_FIRST + 1 ))` — one above
    // the bridge gateway (`:10936-10937`), i.e. `.2` on a /24.
    let gw = StrictIpv4::from_bits(subnet.network().bits() + 2);
    let profile_name = ProfileName::from_str(&name).expect("validated profile name");
    let starter_conf = ProfileConfV1 {
        name: profile_name,
        subnet,
        gateway_ip: gw,
        gateway_port: Port::from_str("3128").expect("constant gateway port"),
        read_timeout_secs: DEFAULT_READ_TIMEOUT_SECS,
    };

    // --- atomic no-clobber profile directory (0700) --------------
    let profile_conf = super::common::profile_conf_path(confdir, &name);
    let proxy_path = super::common::proxy_allowlist_path(confdir, &name);
    let direct_path = super::common::direct_allowlist_path(confdir, &name);
    if let Err(err) = std::fs::DirBuilder::new().mode(0o700).create(&profile_dir) {
        if err.kind() == io::ErrorKind::AlreadyExists {
            writeln!(
                stderr,
                "Error: profile '{name}' already exists ({}); init never overwrites.",
                profile_dir.display()
            )?;
            writeln!(
                stderr,
                "  to replace it, teardown + archive the profile directory first (see the \
                 policy reference's profile lifecycle)."
            )?;
            return Ok(ExitCode::FailClosed);
        }
        writeln!(
            stderr,
            "Error: cannot create {}: {err}",
            profile_dir.display()
        )?;
        return Ok(ExitCode::FailClosed);
    }

    // --- publish proxy.allowlist, direct.allowlist, then
    //     profile.conf LAST at 0600 (D7 / EGL-788 P1) -------------
    for (target, bytes, label) in [
        (proxy_path.as_path(), b"".as_slice(), "proxy.allowlist"),
        (direct_path.as_path(), b"".as_slice(), "direct.allowlist"),
    ] {
        if let Err(err) = publish_no_clobber(target, bytes, 0o600, true) {
            writeln!(stderr, "Error: {err}")?;
            writeln!(
                stderr,
                "init: failed to publish {label} in {}",
                profile_dir.display()
            )?;
            return Ok(ExitCode::FailClosed);
        }
    }
    let conf_bytes = render_starter_profile_conf(&starter_conf);
    if let Err(err) = publish_no_clobber(&profile_conf, conf_bytes.as_bytes(), 0o600, true) {
        writeln!(stderr, "Error: {err}")?;
        writeln!(
            stderr,
            "init: profile.conf could not be published in {}; the starter allowlists were left \
             in place:",
            profile_dir.display()
        )?;
        writeln!(
            stderr,
            "  retained proxy allowlist: {}",
            proxy_path.display()
        )?;
        writeln!(
            stderr,
            "  retained direct allowlist: {}",
            direct_path.display()
        )?;
        writeln!(
            stderr,
            "  inspect them, then either finish profile.conf by hand or remove the retained \
             allowlists and re-run: {scope}egresslock init {name}"
        )?;
        return Ok(ExitCode::FailClosed);
    }
    writeln!(stdout, "init: wrote {}", profile_conf.display())?;
    writeln!(
        stdout,
        "init: wrote {} (empty proxy allowlist — deny all)",
        proxy_path.display()
    )?;
    writeln!(
        stdout,
        "init: wrote {} (empty direct allowlist — deny all)",
        direct_path.display()
    )?;
    writeln!(stdout, "init: next: run {scope}egresslock ensure {name}")?;
    Ok(ExitCode::Ok)
}

/// EGL-825 D2: render a profile-recreation conflict as crisp fail-closed
/// `Error:` lines naming the exact state path(s) and next steps.
fn write_profile_state_conflict(
    conflict: &super::common::ProfileStateConflict,
    name: &str,
    scope: &str,
    stderr: &mut dyn Write,
) -> io::Result<()> {
    match conflict {
        super::common::ProfileStateConflict::InvalidStatePath { detail } => {
            writeln!(
                stderr,
                "Error: refusing to create profile '{name}': cannot verify runtime state for \
                 profile '{name}': {detail}"
            )?;
            writeln!(
                stderr,
                "  move the symlink or non-directory aside (only that path moves) or fix its \
                 permissions, then re-run: {scope}egresslock init {name}"
            )?;
        }
        super::common::ProfileStateConflict::Unreadable { path, err } => {
            writeln!(
                stderr,
                "Error: refusing to create profile '{name}': cannot inspect runtime state '{}' \
                 for profile '{name}': {err}",
                path.display()
            )?;
            writeln!(
                stderr,
                "  fix the permissions so the account can inspect the profile state directory, \
                 then re-run: {scope}egresslock init {name}"
            )?;
        }
        super::common::ProfileStateConflict::ExistingState {
            pending_path,
            pin_path,
        } => {
            let mut found = Vec::new();
            if let Some(pending) = pending_path {
                found.push(format!("revoke-pending: '{}'", pending.display()));
            }
            if let Some(pins) = pin_path {
                found.push(format!("pins: '{}'", pins.display()));
            }
            writeln!(
                stderr,
                "Error: refusing to create profile '{name}': existing runtime state found for \
                 profile '{name}' ({})",
                found.join("; ")
            )?;
            if let Some(pending) = pending_path {
                writeln!(
                    stderr,
                    "  unfinished revocation obligations remain from a previous '{name}' \
                     profile (confirm previous workloads/flows are gone via {scope}egresslock \
                     teardown {name} and archive/remove the pending record '{}' before \
                     recreating '{name}')",
                    pending.display()
                )?;
            }
            if let Some(pins) = pin_path {
                writeln!(
                    stderr,
                    "  run {scope}egresslock teardown {name} to sweep leftover runtime objects \
                     and remove stale pins ('{}')",
                    pins.display()
                )?;
            }
        }
    }
    writeln!(stderr, "  Nothing was changed (fail closed).")
}

/// Ensure `<confdir>/profiles` exists as a real `0700` directory,
/// refusing a symlink or non-directory (EGL-795 D7).
fn ensure_profiles_dir_0700(profiles: &Path) -> Result<(), String> {
    match std::fs::symlink_metadata(profiles) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(format!(
                    "Error: {} is a symbolic link; refusing (fail closed)",
                    profiles.display()
                ));
            }
            if !meta.is_dir() {
                return Err(format!(
                    "Error: cannot create {}: exists and is not a directory",
                    profiles.display()
                ));
            }
            Ok(())
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => std::fs::DirBuilder::new()
            .mode(0o700)
            .create(profiles)
            .map_err(|err| format!("Error: cannot create {}: {err}", profiles.display())),
        Err(err) => Err(format!(
            "Error: cannot inspect {}: {err}",
            profiles.display()
        )),
    }
}

/// `init_cidr_taken` (`egresslock:10814-10844`, ARC-35-D3): is the
/// candidate taken by (a) a `profile <name> <cidr>` line in a sibling
/// `*.conf` or (b) a Podman network this account can see? Foreign
/// subnets parse tolerantly (`cidr_parse_any`, R-011-1) so a subnet
/// the profile policy would reject still counts as a collision.
fn init_cidr_taken<B: RuntimeBackend>(
    subnet: &ProfileSubnet,
    confdir: &Path,
    net_names: &[String],
    backend: &B,
) -> bool {
    // The WANT operand is the usable range (`CIDR_FIRST..CIDR_LAST`
    // of the strict parse, `:10820-10822`); the foreign side is the
    // full occupied range of the tolerant parse.
    let want_first = subnet.bridge_gateway().bits();
    let want_last = subnet.anchor_ip().bits();
    let taken_by = |foreign: &AddressRange| {
        want_first <= foreign.last().bits() && foreign.first().bits() <= want_last
    };
    for conf in sibling_profile_confs(confdir) {
        let Ok(bytes) = std::fs::read(&conf) else {
            continue;
        };
        let text = String::from_utf8_lossy(&bytes);
        for line in text.split('\n') {
            if let Some(cidr) = line_subnet_cidr(line) {
                if let Ok(foreign) = AddressRange::from_str(&cidr) {
                    if taken_by(&foreign) {
                        return true;
                    }
                }
            }
        }
    }
    for name in net_names {
        // A per-network inspect failure yields an empty scan
        // (`2>/dev/null || true`) — never a silent skip of the whole
        // pre-check: the ls above already failed loudly on a broken
        // runtime (EGL-383).
        let Ok(info) = backend.network_inspect(name, None) else {
            continue;
        };
        for sub in parse_podman_network_inspect(&info).subnets {
            if let Ok(foreign) = AddressRange::from_str(&sub.subnet) {
                if taken_by(&foreign) {
                    return true;
                }
            }
        }
    }
    false
}

/// Sibling `profiles/<name>/profile.conf` regular files in
/// `LC_ALL=C` byte order (EGL-795 D7): non-dotfile directories under
/// `<confdir>/profiles` whose `profile.conf` is a regular file.
fn sibling_profile_confs(confdir: &Path) -> Vec<PathBuf> {
    let profiles = super::common::profiles_dir(confdir);
    let Ok(entries) = std::fs::read_dir(&profiles) else {
        return Vec::new();
    };
    let mut dirs: Vec<(std::ffi::OsString, PathBuf)> = Vec::new();
    for entry in entries.flatten() {
        let name = entry.file_name();
        if name.as_encoded_bytes().starts_with(b".") {
            continue;
        }
        let dir = entry.path();
        if !std::fs::metadata(&dir).is_ok_and(|meta| meta.is_dir()) {
            continue;
        }
        let conf = dir.join("profile.conf");
        if std::fs::metadata(&conf).is_ok_and(|meta| meta.is_file()) {
            dirs.push((name, conf));
        }
    }
    dirs.sort_by(|a, b| a.0.cmp(&b.0));
    dirs.into_iter().map(|(_, path)| path).collect()
}

/// Extract `subnet = <cidr>` tolerantly from one `profile.conf` line
/// (EGL-795 D7): comment/whitespace tolerant and unanchored on the
/// CIDR tail so malformed sibling keys cannot hide a real subnet
/// collision. Returns a PREFIX-shaped CIDR token for the tolerant
/// [`AddressRange`] parse.
fn line_subnet_cidr(line: &str) -> Option<String> {
    let active = line.split('#').next().unwrap_or(line).trim();
    let (key, value) = active.split_once('=')?;
    if key.trim() != "subnet" {
        return None;
    }
    let value = value.trim();
    let addr_end = value
        .find(|c: char| !(c.is_ascii_digit() || c == '.'))
        .unwrap_or(value.len());
    if addr_end == 0 {
        return None;
    }
    let after_addr = &value[addr_end..];
    let digits = after_addr.strip_prefix('/')?;
    let plen_end = digits
        .find(|c: char| !c.is_ascii_digit())
        .unwrap_or(digits.len());
    if plen_end == 0 {
        return None;
    }
    Some(format!(
        "{}{}",
        &value[..addr_end],
        &after_addr[..=plen_end]
    ))
}

/// `mkdir -p -m 700` parity: create the confdir with its missing
/// ancestors, each at mode `0700`; an existing directory stays
/// untouched. Any failure (a blocking non-directory included) is the
/// caller's `cannot create` die.
fn mkdir_p_0700(dest: &Path) -> io::Result<()> {
    let mut missing: Vec<&Path> = Vec::new();
    let mut cur = Some(dest);
    while let Some(dir) = cur {
        if dir.as_os_str().is_empty() {
            break;
        }
        if dir.is_dir() {
            break;
        }
        if dir.exists() {
            return Err(io::Error::other(format!(
                "{} exists and is not a directory",
                dir.display()
            )));
        }
        missing.push(dir);
        cur = dir.parent();
    }
    for dir in missing.iter().rev() {
        // EGL-408 (`egresslock:10899`): the frozen `mkdir -p -m 700
        // "$dest"` applies the mode to the LEAF only, so a missing
        // `~/.config` keeps the ambient umask (0755 under umask 022)
        // while the confdir itself is owner-only.
        if *dir == dest {
            std::fs::DirBuilder::new().mode(0o700).create(dir)?;
        } else {
            std::fs::create_dir(dir)?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use egl_runtime::backend::RuntimeError;
    use egl_runtime::mock::{MockBackend, MockOp, MockValue};
    use std::fs;
    use std::os::unix::fs::PermissionsExt;
    use std::path::PathBuf;

    fn tempdir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("egl684-init-{tag}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn run_with_account(
        rest: &[&str],
        account: &AccountIdentity,
        confdir: &Path,
        backend: &MockBackend,
    ) -> (ExitCode, String, String) {
        let typed: Vec<String> = rest.iter().map(|s| (*s).to_owned()).collect();
        let mut out = Vec::new();
        let mut err = Vec::new();
        let code = cmd_init(
            &typed,
            account,
            confdir,
            backend,
            "as testuser: ",
            &mut out,
            &mut err,
        )
        .unwrap();
        (
            code,
            String::from_utf8(out).unwrap(),
            String::from_utf8(err).unwrap(),
        )
    }

    fn run(rest: &[&str], confdir: &Path, backend: &MockBackend) -> (ExitCode, String, String) {
        let account = AccountIdentity {
            name: "testuser".to_owned(),
            uid: egl_sys::process::effective_uid(),
            gid: egl_sys::process::effective_gid(),
            home: confdir.to_path_buf(),
        };
        run_with_account(rest, &account, confdir, backend)
    }

    fn home_fixture(tag: &str) -> (AccountIdentity, PathBuf, PathBuf) {
        let dir = tempdir(tag);
        let home = dir.join("home");
        fs::create_dir_all(&home).unwrap();
        let account = AccountIdentity {
            name: "testuser".to_owned(),
            uid: egl_sys::process::effective_uid(),
            gid: egl_sys::process::effective_gid(),
            home: home.clone(),
        };
        let confdir = home.join(".config/egresslock");
        (account, home, confdir)
    }

    fn write_sibling_conf(confdir: &Path, profile: &str, body: &str) {
        let dir = confdir.join("profiles").join(profile);
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join("profile.conf"), body).unwrap();
    }

    // --- argv and refusal parity -----------------------------------

    #[test]
    fn parse_refusals_print_the_frozen_lines() {
        let dir = tempdir("parse");
        let confdir = dir.join("confs");
        for (rest, want) in [
            (
                &[] as &[&str],
                "Error: init requires a profile name.\n\
                 usage: egresslock init NAME [--subnet CIDR]\n",
            ),
            (&["--wat"], "Error: unknown init option '--wat'.\n"),
            (&["--subnet"], "Error: --subnet requires a CIDR.\n"),
            (&["a", "b"], "Error: init takes one profile name.\n"),
            (
                &["Bad"],
                "Error: invalid profile name 'Bad' (expected [a-z0-9][a-z0-9-]*, 1-63 chars, must \
                 not start with '-').\n",
            ),
            (
                &["all"],
                "Error: profile name 'all' is reserved (the word is used by 'egresslock teardown \
                 all'); choose another name.\n",
            ),
            (
                &["v6deny"],
                "Error: profile name 'v6deny' is reserved (the name derives the shared IPv6-deny \
                 chain 'p_v6deny'); choose another name.\n",
            ),
        ] {
            let (code, stdout, stderr) = run(rest, &confdir, &MockBackend::new());
            assert_eq!(code, ExitCode::Usage, "rc for {rest:?}");
            assert!(stdout.is_empty(), "stdout for {rest:?}");
            assert_eq!(stderr, want, "stderr for {rest:?}");
        }
        assert!(!confdir.exists());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn init_enforces_the_63_byte_profile_name_cap() {
        let dir = tempdir("cap");
        let max = "p".repeat(63);
        let over = "p".repeat(64);
        let huge = "p".repeat(256);
        let backend = MockBackend::new();
        for bad in [&over, &huge] {
            let confdir = dir.join("confs-bad");
            let (code, stdout, stderr) =
                run(&[bad, "--subnet", "10.199.250.0/24"], &confdir, &backend);
            assert_eq!(code, ExitCode::Usage, "len {}", bad.len());
            assert!(stdout.is_empty());
            assert_eq!(
                stderr,
                format!(
                    "Error: invalid profile name '{bad}' (expected [a-z0-9][a-z0-9-]*, 1-63 chars, must not start with '-').\n"
                )
            );
            assert!(!confdir.exists(), "refusal before any write");
        }
        let confdir = dir.join("confs-ok");
        let (code, _stdout, stderr) =
            run(&[&max, "--subnet", "10.199.250.0/24"], &confdir, &backend);
        assert_eq!(code, ExitCode::Ok, "63-byte name accepted: {stderr}");
        assert!(confdir
            .join("profiles")
            .join(&max)
            .join("profile.conf")
            .is_file());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn an_empty_subnet_value_auto_picks() {
        for rest in [
            vec!["p", "--subnet", ""],
            vec!["--subnet", "", "p"],
            vec!["p", "--subnet="],
            vec!["--subnet=", "p"],
        ] {
            let dir = tempdir("empty-subnet");
            let confdir = dir.join("confs");
            let (code, stdout, stderr) = run(&rest, &confdir, &MockBackend::new());
            assert_eq!(code, ExitCode::Ok, "rc for {rest:?}: {stderr}");
            assert!(stderr.is_empty(), "stderr for {rest:?}");
            assert!(
                stdout.contains("init: wrote"),
                "stdout for {rest:?}: {stdout}"
            );
            let conf = fs::read_to_string(confdir.join("profiles/p/profile.conf")).unwrap();
            assert!(conf.contains("subnet = 10.199.0.0/24"), "{conf}");
            assert!(conf.contains("gateway_ip = 10.199.0.2"), "{conf}");
            assert!(conf.contains("gateway_port = 3128"), "{conf}");
            assert_eq!(
                fs::metadata(confdir.join("profiles/p"))
                    .unwrap()
                    .permissions()
                    .mode()
                    & 0o777,
                0o700
            );
            for name in ["profile.conf", "proxy.allowlist", "direct.allowlist"] {
                assert_eq!(
                    fs::metadata(confdir.join("profiles/p").join(name))
                        .unwrap()
                        .permissions()
                        .mode()
                        & 0o777,
                    0o600,
                    "{name}"
                );
            }
            let _ = fs::remove_dir_all(&dir);
        }
        let dir = tempdir("missing-subnet");
        let confdir = dir.join("confs");
        let (code, _, stderr) = run(&["p", "--subnet"], &confdir, &MockBackend::new());
        assert_eq!(code, ExitCode::Usage);
        assert_eq!(stderr, "Error: --subnet requires a CIDR.\n");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn an_invalid_subnet_is_a_usage_error_with_the_strict_wording() {
        let dir = tempdir("bad-subnet");
        let confdir = dir.join("confs");
        for raw in [
            "300.1.2.3/24",
            "10.199.0.5/24",
            "10.199.0.0/33",
            "not-a-cidr",
        ] {
            let (code, _, stderr) = run(&["--subnet", raw, "p"], &confdir, &MockBackend::new());
            assert_eq!(code, ExitCode::Usage, "rc for {raw}");
            assert_eq!(
                stderr,
                format!(
                    "Error: invalid --subnet '{raw}' (expected IPv4 CIDR, prefixlen 8-29, \
                     canonical network address).\n"
                ),
                "stderr for {raw}"
            );
        }
        assert!(!confdir.join("profiles/p").exists());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn the_legacy_flat_guard_refuses_rc2_and_writes_nothing() {
        let dir = tempdir("legacy");
        let confdir = dir.join("confs");
        fs::create_dir_all(&confdir).unwrap();
        fs::write(confdir.join("main.conf"), "profile main 10.100.0.0/24\n").unwrap();
        let (code, stdout, stderr) = run(&["p"], &confdir, &MockBackend::new());
        assert_eq!(code, ExitCode::Usage);
        assert!(stdout.is_empty());
        assert_eq!(
            stderr,
            format!(
                "Error: unmigrated v0.15 profile config(s) in '{}': main.conf\n  \
                 v0.16 stores profiles in '{}/profiles/<name>/{{profile.conf, proxy.allowlist, \
                 direct.allowlist}}'.\n  \
                 Run the migration script: scripts/migrate-v015-to-v016.sh (see \
                 docs/setup/upgrade.md)\n  \
                 Nothing was changed (fail closed).\n",
                confdir.display(),
                confdir.display()
            )
        );
        assert!(!confdir.join("profiles").exists());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_broken_symlink_profile_dir_refuses_like_existing() {
        let dir = tempdir("dangling");
        let confdir = dir.join("confs");
        fs::create_dir_all(confdir.join("profiles")).unwrap();
        std::os::unix::fs::symlink("/nonexistent/target", confdir.join("profiles/p")).unwrap();
        let (code, stdout, stderr) = run(&["p"], &confdir, &MockBackend::new());
        assert_eq!(code, ExitCode::FailClosed);
        assert!(stdout.is_empty());
        assert_eq!(
            stderr,
            format!(
                "Error: profile 'p' already exists ({}); init never overwrites.\n  \
                 to replace it, teardown + archive the profile directory first (see the policy \
                 reference's profile lifecycle).\n",
                confdir.join("profiles/p").display()
            )
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_profiles_symlink_refuses_fail_closed() {
        let dir = tempdir("profiles-link");
        let confdir = dir.join("confs");
        fs::create_dir_all(&confdir).unwrap();
        let real = dir.join("real");
        fs::create_dir_all(&real).unwrap();
        std::os::unix::fs::symlink(&real, confdir.join("profiles")).unwrap();
        let (code, stdout, stderr) = run(&["p"], &confdir, &MockBackend::new());
        assert_eq!(code, ExitCode::FailClosed);
        assert!(stdout.is_empty());
        assert!(stderr.contains("symbolic link"), "{stderr}");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_blocking_file_at_the_confdir_path_is_the_cannot_create_die() {
        let dir = tempdir("blocked");
        let confdir = dir.join("confs");
        fs::write(&confdir, "i am a file").unwrap();
        let (code, stdout, stderr) = run(&["p"], &confdir, &MockBackend::new());
        assert_eq!(code, ExitCode::FailClosed);
        assert!(stdout.is_empty());
        assert_eq!(
            stderr,
            format!(
                "Error: cannot inspect the config directory '{}' for legacy v0.15 profile \
                 configs: Not a directory (os error 20); refusing to continue (fail closed)\n",
                confdir.display()
            )
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_failed_network_ls_refuses_before_any_profile_is_written() {
        let dir = tempdir("ls-fail");
        let confdir = dir.join("confs");
        let backend = MockBackend::new();
        backend.set_op_responder(Box::new(|op| match op {
            MockOp::NetworkLs { .. } => Some(MockValue::Err(RuntimeError::CommandFailed {
                command: "podman network ls".to_owned(),
                status_code: Some(125),
                stderr: "cannot connect to the Podman socket".to_owned(),
            })),
            _ => None,
        }));
        let (code, stdout, stderr) = run(&["p"], &confdir, &backend);
        assert_eq!(code, ExitCode::FailClosed);
        assert!(stdout.is_empty());
        assert_eq!(
            stderr,
            "Error: cannot list Podman networks; the subnet-overlap pre-check cannot run \
             (fail closed): cannot connect to the Podman socket; check that Podman works \
             for this account: podman network ls; then re-run this command\n"
        );
        assert!(!confdir.join("profiles/p").exists());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn the_auto_pick_skips_sibling_profiles_and_podman_networks() {
        let dir = tempdir("autopick");
        let confdir = dir.join("confs");
        fs::create_dir_all(&confdir).unwrap();
        write_sibling_conf(
            &confdir,
            "a",
            "schema = 1\n[network]\nsubnet = 10.199.0.0/24\n",
        );
        write_sibling_conf(
            &confdir,
            "b",
            "schema = 1\n[network]\nsubnet = 10.199.1.128/25\n",
        );
        // Malformed sibling keys must not hide the real subnet line.
        write_sibling_conf(
            &confdir,
            "c",
            "schema = 2\nbogus\n[network]\nsubnet = 10.199.2.0/24\nsubnet = 10.199.2.0/24\n",
        );
        let backend = MockBackend::new();
        backend.set_op_responder(Box::new(|op| match op {
            MockOp::NetworkLs { .. } => Some(MockValue::StrList(vec!["foreign-net".to_owned()])),
            MockOp::NetworkInspect { .. } => Some(MockValue::Str(
                r#"{"subnets":[{"subnet":"10.199.3.0/24","gateway":"10.199.3.1"}]}"#.to_owned(),
            )),
            _ => None,
        }));
        let (code, stdout, stderr) = run(&["p"], &confdir, &backend);
        assert_eq!(code, ExitCode::Ok, "{stderr}");
        assert!(stdout.contains("init: wrote"), "{stdout}");
        let conf = fs::read_to_string(confdir.join("profiles/p/profile.conf")).unwrap();
        assert!(conf.contains("subnet = 10.199.4.0/24"), "{conf}");
        assert!(conf.contains("gateway_ip = 10.199.4.2"), "{conf}");
        assert_eq!(
            fs::read(confdir.join("profiles/p/proxy.allowlist")).unwrap(),
            Vec::<u8>::new()
        );
        assert_eq!(
            fs::read(confdir.join("profiles/p/direct.allowlist")).unwrap(),
            Vec::<u8>::new()
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn an_exhausted_range_and_an_explicit_overlap_refuse() {
        let dir = tempdir("exhausted");
        let confdir = dir.join("confs");
        fs::create_dir_all(&confdir).unwrap();
        write_sibling_conf(
            &confdir,
            "big",
            "schema = 1\n[network]\nsubnet = 10.199.0.0/16\n",
        );
        let (code, stdout, stderr) = run(&["p"], &confdir, &MockBackend::new());
        assert_eq!(code, ExitCode::FailClosed);
        assert!(stdout.is_empty());
        assert_eq!(
            stderr,
            "Error: no free /24 in 10.199.0.0/16; pass --subnet explicitly.\n"
        );
        assert!(!confdir.join("profiles/p").exists());

        let (code, _, stderr) = run(
            &["--subnet", "10.199.200.0/24", "p"],
            &confdir,
            &MockBackend::new(),
        );
        assert_eq!(code, ExitCode::FailClosed);
        assert!(stdout.is_empty());
        assert_eq!(
            stderr,
            "Error: --subnet 10.199.200.0/24 overlaps an existing profile/network.\n"
        );
        assert!(!confdir.join("profiles/p").exists());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn an_explicit_free_subnet_writes_the_profile_directory() {
        let dir = tempdir("explicit");
        let confdir = dir.join("confs");
        fs::create_dir_all(&confdir).unwrap();
        write_sibling_conf(
            &confdir,
            "other",
            "schema = 1\n[network]\nsubnet = 10.199.0.0/24\n",
        );
        let (code, _, stderr) = run(
            &["--subnet=10.50.0.0/24", "p"],
            &confdir,
            &MockBackend::new(),
        );
        assert_eq!(code, ExitCode::Ok, "{stderr}");
        let conf = fs::read_to_string(confdir.join("profiles/p/profile.conf")).unwrap();
        assert!(conf.contains("schema = 1"), "{conf}");
        assert!(conf.contains("subnet = 10.50.0.0/24"), "{conf}");
        assert!(conf.contains("gateway_ip = 10.50.0.2"), "{conf}");
        assert!(conf.contains("gateway_port = 3128"), "{conf}");
        assert!(conf.contains("read_timeout = 900"), "{conf}");
        assert_eq!(
            fs::read(confdir.join("profiles/p/proxy.allowlist")).unwrap(),
            Vec::<u8>::new()
        );
        assert_eq!(
            fs::read(confdir.join("profiles/p/direct.allowlist")).unwrap(),
            Vec::<u8>::new()
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn line_subnet_cidr_is_tolerant_and_unanchored() {
        for (line, want) in [
            ("subnet = 10.0.0.0/24", Some("10.0.0.0/24".to_owned())),
            (
                "   subnet=10.0.0.0/24   # comment",
                Some("10.0.0.0/24".to_owned()),
            ),
            ("subnet = 10.0.0.0/24extra", Some("10.0.0.0/24".to_owned())),
            ("# subnet = 10.0.0.0/24", None),
            ("subnet = ", None),
            ("subnet = 10.0.0.0", None),
            ("gateway_ip = 10.0.0.2", None),
            ("subnet_x = 10.0.0.0/24", None),
        ] {
            assert_eq!(line_subnet_cidr(line), want, "{line:?}");
        }
    }

    #[test]
    fn the_want_operand_is_the_usable_range_and_malformed_siblings_still_count() {
        let dir = tempdir("want-range");
        let confdir = dir.join("confs");
        fs::create_dir_all(&confdir).unwrap();
        write_sibling_conf(
            &confdir,
            "x",
            "schema = 1\n[network]\nsubnet = 10.199.0.128/25\n",
        );
        let candidate = ProfileSubnet::from_str("10.199.0.0/24").unwrap();
        assert!(init_cidr_taken(
            &candidate,
            &confdir,
            &[],
            &MockBackend::new()
        ));
        // A missing profiles directory is zero siblings (no collision).
        assert!(!init_cidr_taken(
            &candidate,
            &dir.join("none"),
            &[],
            &MockBackend::new()
        ));
        let _ = fs::remove_dir_all(&dir);
    }

    // --- EGL-825 D2: profile-recreation runtime-state guard ----------

    #[test]
    fn init_refuses_recreation_over_revoke_pending_or_stale_pins() {
        for (tag, pending_bytes, pins_bytes) in [
            (
                "pending",
                Some(&b"git.example.test|2222 192.0.2.10\n"[..]),
                None,
            ),
            (
                "pins",
                None,
                Some(&b"git.example.test|2222 192.0.2.10\n"[..]),
            ),
            (
                "both",
                Some(&b"cache.example.test|8080 192.0.2.11\n"[..]),
                Some(&b"git.example.test|2222 192.0.2.10\n"[..]),
            ),
        ] {
            let (account, home, confdir) = home_fixture(tag);
            let state_dir = home.join(".local/state/egresslock/profiles/p");
            fs::create_dir_all(&state_dir).unwrap();
            let pending = state_dir.join("revoke-pending");
            let pins = state_dir.join("pins");
            if let Some(bytes) = pending_bytes {
                fs::write(&pending, bytes).unwrap();
            }
            if let Some(bytes) = pins_bytes {
                fs::write(&pins, bytes).unwrap();
            }
            let (code, stdout, stderr) =
                run_with_account(&["p"], &account, &confdir, &MockBackend::new());
            assert_eq!(code, ExitCode::FailClosed, "{tag}: {stderr}");
            assert!(stdout.is_empty(), "{tag}: {stdout}");
            assert!(
                stderr.contains(
                    "Error: refusing to create profile 'p': existing runtime state found for \
                     profile 'p'"
                ),
                "{tag}: {stderr}"
            );
            assert!(
                stderr.contains("Nothing was changed (fail closed)."),
                "{tag}: {stderr}"
            );
            if let Some(bytes) = pending_bytes {
                assert!(
                    stderr.contains(&pending.display().to_string()),
                    "{tag}: {stderr}"
                );
                assert!(
                    stderr.contains(
                        "unfinished revocation obligations remain from a previous 'p' profile \
                         (confirm previous workloads/flows are gone via as testuser: egresslock \
                         teardown p and archive/remove the pending record"
                    ),
                    "{tag}: {stderr}"
                );
                assert_eq!(fs::read(&pending).unwrap(), bytes);
            }
            if let Some(bytes) = pins_bytes {
                assert!(
                    stderr.contains(&pins.display().to_string()),
                    "{tag}: {stderr}"
                );
                assert!(
                    stderr.contains(
                        "run as testuser: egresslock teardown p to sweep leftover runtime \
                         objects and remove stale pins"
                    ),
                    "{tag}: {stderr}"
                );
                assert_eq!(fs::read(&pins).unwrap(), bytes);
            }
            assert!(
                !confdir.join("profiles/p").exists(),
                "{tag}: no profile directory created"
            );
            assert!(!confdir.join("profiles/p/profile.conf").exists());
            let _ = fs::remove_dir_all(home.parent().unwrap());
        }
    }

    #[test]
    fn init_refuses_recreation_over_symlinked_or_unreadable_state_path() {
        // Symlinked profiles component: fail closed without following it.
        let (account, home, confdir) = home_fixture("state-symlink");
        let victim = home.join("victim");
        fs::create_dir_all(&victim).unwrap();
        fs::write(
            victim.join("revoke-pending"),
            b"git.example.test|2222 192.0.2.10\n",
        )
        .unwrap();
        fs::create_dir_all(home.join(".local/state/egresslock")).unwrap();
        std::os::unix::fs::symlink(&victim, home.join(".local/state/egresslock/profiles")).unwrap();
        let (code, stdout, stderr) =
            run_with_account(&["p"], &account, &confdir, &MockBackend::new());
        assert_eq!(code, ExitCode::FailClosed, "{stderr}");
        assert!(stdout.is_empty(), "{stdout}");
        assert!(
            stderr.contains(
                "Error: refusing to create profile 'p': cannot verify runtime state for \
                 profile 'p':"
            ),
            "{stderr}"
        );
        assert!(stderr.contains("symlink"), "{stderr}");
        assert!(
            stderr.contains("move the symlink or non-directory aside"),
            "{stderr}"
        );
        assert!(!confdir.join("profiles/p").exists());
        assert_eq!(
            fs::read(victim.join("revoke-pending")).unwrap(),
            b"git.example.test|2222 192.0.2.10\n"
        );
        let _ = fs::remove_dir_all(home.parent().unwrap());

        // Unreadable profile state directory: fail closed as Unreadable.
        if egl_sys::process::effective_uid() != 0 {
            let (account, home, confdir) = home_fixture("state-unreadable");
            let state_dir = home.join(".local/state/egresslock/profiles/p");
            fs::create_dir_all(&state_dir).unwrap();
            fs::set_permissions(&state_dir, fs::Permissions::from_mode(0o000)).unwrap();
            let (code, stdout, stderr) =
                run_with_account(&["p"], &account, &confdir, &MockBackend::new());
            fs::set_permissions(&state_dir, fs::Permissions::from_mode(0o700)).unwrap();
            assert_eq!(code, ExitCode::FailClosed, "{stderr}");
            assert!(stdout.is_empty(), "{stdout}");
            assert!(
                stderr.contains("cannot inspect runtime state")
                    && stderr.contains(&state_dir.join("revoke-pending").display().to_string()),
                "{stderr}"
            );
            assert!(!confdir.join("profiles/p").exists());
            let _ = fs::remove_dir_all(home.parent().unwrap());
        }
    }

    #[test]
    fn init_allows_recreation_over_an_empty_profile_state_dir() {
        let (account, home, confdir) = home_fixture("state-empty");
        let state_dir = home.join(".local/state/egresslock/profiles/p");
        fs::create_dir_all(&state_dir).unwrap();
        let (code, stdout, stderr) =
            run_with_account(&["p"], &account, &confdir, &MockBackend::new());
        assert_eq!(code, ExitCode::Ok, "{stderr}");
        assert!(stdout.contains("init: wrote"), "{stdout}");
        assert!(confdir.join("profiles/p/profile.conf").is_file());
        assert!(!state_dir.join("pins").exists());
        assert!(!state_dir.join("revoke-pending").exists());
        let _ = fs::remove_dir_all(home.parent().unwrap());
    }
}
