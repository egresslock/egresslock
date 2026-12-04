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
use std::path::Path;
use std::str::FromStr;

use egl_model::diag::ExitCode;
use egl_model::net::{AddressRange, ProfileSubnet, StrictIpv4};
use egl_runtime::backend::RuntimeBackend;
use egl_runtime::network::{failure_detail, parse_podman_network_inspect};

use egl_sys::fs::publish_no_clobber;

/// `cmd_init` (`egresslock:10845-10963`): parse the starter argv
/// (under the lock — the frozen engine locks before `cmd_init`
/// parses), then write a fail-closed starter conf + empty allowlist
/// pair for a NEW profile into the account confdir.
pub fn cmd_init<B: RuntimeBackend>(
    rest: &[String],
    confdir: &Path,
    backend: &B,
    scope: &str,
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
    if !crate::argv::profile_token_ok(&name) {
        writeln!(
            stderr,
            "Error: invalid profile name '{name}' (expected [a-z0-9][a-z0-9-]*, must not start \
             with '-')."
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

    // --- dest: the account confdir (EGL-325), 0700, no overwrite ---
    if mkdir_p_0700(confdir).is_err() {
        writeln!(stderr, "Error: cannot create {}", confdir.display())?;
        return Ok(ExitCode::FailClosed);
    }
    let conf_path = confdir.join(format!("{name}.conf"));
    let al_path = confdir.join(format!("{name}-allowlist"));
    // `[[ -e || -e ]]` parity plus the broken-symlink case: any path
    // that exists (a dangling symlink included) refuses — the
    // publish seam's link(2) would refuse it anyway, and `init`
    // never overwrites (ticket EGL-684 R3).
    if std::fs::symlink_metadata(&conf_path).is_ok() || std::fs::symlink_metadata(&al_path).is_ok()
    {
        writeln!(
            stderr,
            "Error: '{name}' already exists ({} or {}); init never overwrites.",
            conf_path.display(),
            al_path.display()
        )?;
        writeln!(
            stderr,
            "  to replace it, teardown + archive the pair first (see the policy reference's \
             profile lifecycle)."
        )?;
        return Ok(ExitCode::FailClosed);
    }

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

    // --- write the pair at 0600, never observable at 0644 --------
    // (Bash writes under `umask 077`; the publish seam stages at
    // 0600 and refuses any existing target, R-035-1 note 3.)
    let conf_content = format!("# {name}.conf — starter for profile '{name}' (egresslock init).\n# Fail-closed: empty allowlist.\n# Grow with: egresslock allow {name} HOST[:PORT]\nprofile {name} {cidr}\n    gateway {gw} 3128 {name}-allowlist\n");
    for (target, bytes) in [
        (conf_path.as_path(), conf_content.as_bytes()),
        (al_path.as_path(), b""),
    ] {
        if let Err(err) = publish_no_clobber(target, bytes, 0o600, true) {
            writeln!(stderr, "Error: {err}")?;
            return Ok(ExitCode::FailClosed);
        }
    }
    writeln!(stdout, "init: wrote {}", conf_path.display())?;
    writeln!(
        stdout,
        "init: wrote {} (empty allowlist — deny all)",
        al_path.display()
    )?;
    writeln!(stdout, "init: next: run {scope}egresslock ensure {name}")?;
    Ok(ExitCode::Ok)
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
    for conf in sorted_conf_files(confdir) {
        // Bash's `while IFS= read -r` loop never sees a final line
        // without its newline — neither does the scan.
        let Ok(bytes) = std::fs::read(&conf) else {
            continue;
        };
        let text = String::from_utf8_lossy(&bytes);
        let lines = text.split('\n');
        for line in lines {
            if let Some(cidr) = line_profile_cidr(line) {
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

/// The confdir's `*.conf` files in `LC_ALL=C` byte order, regular
/// files only (the aggregate glob parity, no dotfiles).
fn sorted_conf_files(confdir: &Path) -> Vec<std::path::PathBuf> {
    let Ok(entries) = std::fs::read_dir(confdir) else {
        return Vec::new();
    };
    let mut confs: Vec<std::path::PathBuf> = entries
        .filter_map(|entry| entry.ok())
        .map(|entry| entry.path())
        .filter(|path| {
            path.file_name()
                .is_some_and(|name| name.as_encoded_bytes().ends_with(b".conf"))
                && !path
                    .file_name()
                    .is_some_and(|name| name.as_encoded_bytes().starts_with(b"."))
                && path.is_file()
        })
        .collect();
    confs.sort();
    confs
}

/// Match the frozen scan regex
/// `^[[:space:]]*profile[[:space:]]+([a-z0-9][a-z0-9-]*)[[:space:]]+([0-9.]+/[0-9]+)`
/// (`egresslock:10828-10831`) on one line and return the CIDR token
/// — a PREFIX of the third field, exactly like the unanchored tail
/// (`10.0.0.0/24extra` still yields `10.0.0.0/24`).
fn line_profile_cidr(line: &str) -> Option<String> {
    let ws = |c: char| c.is_ascii_whitespace();
    let rest = line.trim_start_matches(ws).strip_prefix("profile")?;
    if !rest.starts_with(ws) {
        return None;
    }
    let rest = rest.trim_start_matches(ws);
    // The name head is `[a-z0-9]`; the body may also carry `-`.
    let head = rest.chars().next()?;
    if !(head.is_ascii_lowercase() || head.is_ascii_digit()) {
        return None;
    }
    let name_class = |c: char| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-';
    let name_end = rest.find(|c: char| !name_class(c)).unwrap_or(rest.len());
    let after_name = &rest[name_end..];
    if !after_name.starts_with(ws) {
        return None;
    }
    let after_ws = after_name.trim_start_matches(ws);
    let addr_end = after_ws
        .find(|c: char| !(c.is_ascii_digit() || c == '.'))
        .unwrap_or(after_ws.len());
    if addr_end == 0 {
        return None;
    }
    let after_addr = &after_ws[addr_end..];
    let digits = after_addr.strip_prefix('/')?;
    let plen_end = digits
        .find(|c: char| !c.is_ascii_digit())
        .unwrap_or(digits.len());
    if plen_end == 0 {
        return None;
    }
    Some(format!(
        "{}{}",
        &after_ws[..addr_end],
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

    /// One `cmd_init` run: typed argv, the confdir, the backend, and
    /// the collected sinks.
    fn run(rest: &[&str], confdir: &Path, backend: &MockBackend) -> (ExitCode, String, String) {
        let typed: Vec<String> = rest.iter().map(|s| (*s).to_owned()).collect();
        let mut out = Vec::new();
        let mut err = Vec::new();
        let code = cmd_init(
            &typed,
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
                "Error: invalid profile name 'Bad' (expected [a-z0-9][a-z0-9-]*, must not start \
                 with '-').\n",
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
        // No parse refusal created anything.
        assert!(!confdir.exists());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn an_empty_subnet_value_auto_picks_like_the_frozen_engine() {
        // EGL-684 F5: `--subnet ""` / `--subnet=` are "unset" in Bash,
        // not an invalid CIDR; the pair is written with the auto-pick.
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
            assert!(
                fs::read_to_string(confdir.join("p.conf"))
                    .unwrap()
                    .contains("profile p 10.199.0.0/24"),
                "auto-picked /24 for {rest:?}"
            );
            let _ = fs::remove_dir_all(&dir);
        }
        // A *missing* value token is still the usage error.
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
        // Nothing was written by any of them.
        assert!(fs::read_dir(&confdir).unwrap().count() == 0);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_broken_symlink_dest_refuses_like_an_existing_pair() {
        let dir = tempdir("dangling");
        let confdir = dir.join("confs");
        fs::create_dir_all(&confdir).unwrap();
        // A dangling symlink is `[[ -e ]]`-invisible but still exists:
        // `init` refuses it (the publish seam would too).
        std::os::unix::fs::symlink("/nonexistent/target", confdir.join("p.conf")).unwrap();
        let (code, stdout, stderr) = run(&["p"], &confdir, &MockBackend::new());
        assert_eq!(code, ExitCode::FailClosed);
        assert!(stdout.is_empty());
        assert_eq!(
            stderr,
            format!(
                "Error: 'p' already exists ({} or {}); init never overwrites.\n  \
                 to replace it, teardown + archive the pair first (see the policy reference's \
                 profile lifecycle).\n",
                confdir.join("p.conf").display(),
                confdir.join("p-allowlist").display()
            )
        );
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
            format!("Error: cannot create {}\n", confdir.display())
        );
        let _ = fs::remove_dir_all(&dir);
    }

    // --- the single upfront network listing (EGL-383) ---------------

    #[test]
    fn a_failed_network_ls_refuses_before_any_file_is_written() {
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
        // The confdir exists (mkdir ran) but holds zero files.
        assert_eq!(fs::read_dir(&confdir).unwrap().count(), 0);
        let _ = fs::remove_dir_all(&dir);
    }

    // --- the overlap scan and the auto-pick --------------------------

    #[test]
    fn the_auto_pick_skips_sibling_confs_and_podman_networks() {
        let dir = tempdir("autopick");
        let confdir = dir.join("confs");
        fs::create_dir_all(&confdir).unwrap();
        // Sibling conf lines, plain text — the frozen scan greps the
        // `profile <name> <cidr>` shape, valid conf or not.
        fs::write(confdir.join("a.conf"), "profile a 10.199.0.0/24\n").unwrap();
        // A /25 whose occupied range (.128-.255) still meets the
        // candidate's usable range (.1-.254).
        fs::write(confdir.join("b.conf"), "profile b 10.199.1.128/25\n").unwrap();
        // A final line without its newline is invisible to Bash's
        // `while read` loop — and to the port.
        fs::write(confdir.join("c.conf"), "profile c 10.199.2.0/24").unwrap();
        // One Podman network occupying the next candidate.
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
        assert_eq!(
            stdout,
            format!(
                "init: wrote {}\ninit: wrote {} (empty allowlist — deny all)\n\
                 init: next: run as testuser: egresslock ensure p\n",
                confdir.join("p.conf").display(),
                confdir.join("p-allowlist").display()
            )
        );
        // .0 sibling, .1 /25 sibling, .2 (unterminated final line —
        // skipped), .3 podman subnet → .4 is the first free /24.
        assert_eq!(
            fs::read_to_string(confdir.join("p.conf")).unwrap(),
            "# p.conf — starter for profile 'p' (egresslock init).\n\
             # Fail-closed: empty allowlist.\n\
             # Grow with: egresslock allow p HOST[:PORT]\n\
             profile p 10.199.4.0/24\n    \
             gateway 10.199.4.2 3128 p-allowlist\n"
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn an_exhausted_range_and_an_explicit_overlap_refuse() {
        let dir = tempdir("exhausted");
        let confdir = dir.join("confs");
        fs::create_dir_all(&confdir).unwrap();
        // One foreign /16 covers every auto-pick candidate.
        fs::write(confdir.join("big.conf"), "profile big 10.199.0.0/16\n").unwrap();
        let (code, stdout, stderr) = run(&["p"], &confdir, &MockBackend::new());
        assert_eq!(code, ExitCode::FailClosed);
        assert!(stdout.is_empty());
        assert_eq!(
            stderr,
            "Error: no free /24 in 10.199.0.0/16; pass --subnet explicitly.\n"
        );
        assert!(!confdir.join("p.conf").exists());

        // An explicit --subnet that overlaps is a fail-closed refusal.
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
        assert!(!confdir.join("p.conf").exists());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn an_explicit_free_subnet_writes_the_pair_with_its_gateway() {
        let dir = tempdir("explicit");
        let confdir = dir.join("confs");
        fs::create_dir_all(&confdir).unwrap();
        fs::write(confdir.join("other.conf"), "profile other 10.199.0.0/24\n").unwrap();
        let (code, _, stderr) = run(
            &["--subnet=10.50.0.0/24", "p"],
            &confdir,
            &MockBackend::new(),
        );
        assert_eq!(code, ExitCode::Ok, "{stderr}");
        assert_eq!(
            fs::read_to_string(confdir.join("p.conf")).unwrap(),
            "# p.conf — starter for profile 'p' (egresslock init).\n\
             # Fail-closed: empty allowlist.\n\
             # Grow with: egresslock allow p HOST[:PORT]\n\
             profile p 10.50.0.0/24\n    \
             gateway 10.50.0.2 3128 p-allowlist\n"
        );
        assert_eq!(
            fs::read(confdir.join("p-allowlist")).unwrap(),
            Vec::<u8>::new()
        );
        for path in ["p.conf", "p-allowlist"] {
            assert_eq!(
                fs::metadata(confdir.join(path))
                    .unwrap()
                    .permissions()
                    .mode()
                    & 0o777,
                0o600,
                "{path}"
            );
        }
        let _ = fs::remove_dir_all(&dir);
    }

    // --- the scan regex, byte parity --------------------------------

    #[test]
    fn line_profile_cidr_matches_the_frozen_regex_shape() {
        for (line, want) in [
            ("profile x 10.0.0.0/24", Some("10.0.0.0/24".to_owned())),
            (
                "   profile  x   10.0.0.0/24",
                Some("10.0.0.0/24".to_owned()),
            ),
            (
                "profile x-y 10.199.4.0/24 # comment",
                Some("10.199.4.0/24".to_owned()),
            ),
            // Unanchored tail: the CIDR is a PREFIX of field three.
            ("profile x 10.0.0.0/24extra", Some("10.0.0.0/24".to_owned())),
            // No whitespace after `profile`: not the directive.
            ("profilex 10.0.0.0/24", None),
            // The name head must be [a-z0-9].
            ("profile X 10.0.0.0/24", None),
            // No address digits, no slash digits.
            ("profile x 10.0.0.0/", None),
            ("profile x 10.0.0.0", None),
            ("profile x /24", None),
            // Comments and other directives are invisible.
            ("# profile x 10.0.0.0/24", None),
            ("rule allow-host x:443", None),
            // The name class stops at `_`; whitespace must follow.
            ("profile x_y 10.0.0.0/24", None),
        ] {
            assert_eq!(line_profile_cidr(line), want, "{line:?}");
        }
    }

    #[test]
    fn a_final_unterminated_line_is_invisible_to_the_scan() {
        let dir = tempdir("read-loop");
        let confdir = dir.join("confs");
        fs::create_dir_all(&confdir).unwrap();
        // `10.199.0.0/24` has no trailing newline: Bash's
        // `while IFS= read -r` never sees it.
        fs::write(confdir.join("x.conf"), "profile x 10.199.0.0/24").unwrap();
        let taken = init_cidr_taken(
            &ProfileSubnet::from_str("10.199.1.0/24").unwrap(),
            &confdir,
            &[],
            &MockBackend::new(),
        );
        assert!(!taken, "the unterminated final line must not count");
        // With its newline it does.
        fs::write(confdir.join("x.conf"), "profile x 10.199.1.0/24\n").unwrap();
        let taken = init_cidr_taken(
            &ProfileSubnet::from_str("10.199.1.0/24").unwrap(),
            &confdir,
            &[],
            &MockBackend::new(),
        );
        assert!(taken);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn the_want_operand_is_the_usable_range_and_the_foreign_side_is_tolerant() {
        let dir = tempdir("want-range");
        let confdir = dir.join("confs");
        fs::create_dir_all(&confdir).unwrap();
        // A foreign /25 at the top of the candidate block overlaps
        // the usable range .1-.254 → taken.
        fs::write(confdir.join("x.conf"), "profile x 10.199.0.128/25\n").unwrap();
        let candidate = ProfileSubnet::from_str("10.199.0.0/24").unwrap();
        assert!(init_cidr_taken(
            &candidate,
            &confdir,
            &[],
            &MockBackend::new()
        ));
        let _ = fs::remove_dir_all(&dir);
    }
}
