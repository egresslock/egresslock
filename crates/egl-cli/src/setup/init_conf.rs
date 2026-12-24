//! `egresslock-setup --init-conf` — the v1 profile-directory starter
//! writer (EGL-795 D7, replacing the EGL-691 flat pair writer).
//!
//! Reads `examples/profiles/main/{profile.conf, proxy.allowlist,
//! direct.allowlist}` and publishes them into
//! `<confdir>/profiles/main/` (`0700` dirs, `0600` files) in the
//! allowlist-first order (`proxy.allowlist`, `direct.allowlist`, then
//! `profile.conf` last) with no-clobber `link(2)` publication and a
//! retained-allowlist diagnostic if `profile.conf` cannot be published
//! afterwards. Never overwrites a live conf, never heals a torn profile
//! directory, and refuses symlinks before any write.

use std::fs;
use std::io::{self, Write};
use std::path::Path;

use egl_model::diag::ExitCode;
use egl_sys::fs::{
    create_dir_0700_for_account, publish_no_clobber_for_account, ExistingPathKind, PublishError,
};

use super::{
    acquire_writer_lock, bash_printf_q, ensure_account_confdir_0700, ensure_account_profiles_dir,
    legacy_guard_confdir, SetupContext,
};

/// The outcome of one no-clobber publication.
enum PublishOutcome {
    Published,
    Exists(ExistingPathKind),
    Failed,
}

/// Starters loaded from `<examples>/profiles/main/`.
struct Starters {
    conf: Vec<u8>,
    proxy: Vec<u8>,
    direct: Vec<u8>,
}

/// `init_conf_starter`: publish the v1 starter profile directory.
///
/// # Errors
/// Only an output-sink failure; every policy/OS refusal is a returned
/// `ExitCode` after the diagnostic.
pub fn init_conf_starter(
    ctx: &SetupContext,
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
) -> io::Result<ExitCode> {
    // D4: fail closed on an unmigrated v0.15 confdir before any write
    // or lock side effect.
    if let Some(code) = legacy_guard_confdir(ctx, stderr)? {
        return Ok(code);
    }

    let _guard = match acquire_writer_lock(ctx, stderr)? {
        Ok(guard) => guard,
        Err(code) => return Ok(code),
    };

    let profiles_dir = ctx.confdir.join("profiles");
    let profile_dir = profiles_dir.join("main");
    let profile_conf = profile_dir.join("profile.conf");
    let proxy_al = profile_dir.join("proxy.allowlist");
    let direct_al = profile_dir.join("direct.allowlist");
    let q_account = bash_printf_q(&ctx.account.name);

    // --- existing profiles/main shape + torn/present gates ---
    match fs::symlink_metadata(&profile_dir) {
        Ok(meta) if meta.file_type().is_symlink() => {
            writeln!(
                stderr,
                "egresslock-setup: --init-conf: refusing: profiles/main is a symbolic link: {}",
                profile_dir.display()
            )?;
            return Ok(ExitCode::FailClosed);
        }
        Ok(meta) if !meta.is_dir() => {
            writeln!(
                stderr,
                "egresslock-setup: --init-conf: refusing: profiles/main is not a directory: {}",
                profile_dir.display()
            )?;
            return Ok(ExitCode::FailClosed);
        }
        Ok(_) => {
            // --- dangling symlinks on any destination half, before any write ---
            let mut dangling = false;
            for (what, path) in [
                ("conf", &profile_conf),
                ("allowlist", &proxy_al),
                ("direct allowlist", &direct_al),
            ] {
                if is_dangling_symlink(path) {
                    refuse_dangling(stderr, what, path)?;
                    dangling = true;
                }
            }
            if dangling {
                return Ok(ExitCode::FailClosed);
            }
            let conf_present = fs::symlink_metadata(&profile_conf).is_ok();
            let proxy_present = fs::symlink_metadata(&proxy_al).is_ok();
            if conf_present && proxy_present {
                writeln!(
                    stdout,
                    "egresslock-setup: --init-conf: conf exists ({}); leaving conf and allowlist untouched",
                    profile_conf.display()
                )?;
                return Ok(ExitCode::Ok);
            }
            if conf_present && !proxy_present {
                writeln!(
                    stderr,
                    "egresslock-setup: torn conf pair; refusing (not repaired; the account cannot \
                     be used until the allowlist exists):"
                )?;
                let q_conf = bash_printf_q(&profile_conf.display().to_string());
                let q_al = bash_printf_q(&proxy_al.display().to_string());
                let q_bak = bash_printf_q(&format!("{}.bak", profile_conf.display()));
                writeln!(stderr, "  present: {q_conf}")?;
                writeln!(stderr, "  missing: {q_al}")?;
                writeln!(
                    stderr,
                    "  fix: create the allowlist as the account — an empty file is the valid \
                     deny-all starter:"
                )?;
                writeln!(stderr, "       sudo -u {q_account} touch -- {q_al}")?;
                writeln!(
                    stderr,
                    "  or start over: if this confdir holds nothing else, move the conf aside and \
                     re-run (only this conf moves):"
                )?;
                writeln!(
                    stderr,
                    "       sudo -u {q_account} mv -n -T -- {q_conf} {q_bak}"
                )?;
                return Ok(ExitCode::FailClosed);
            }
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => {}
        Err(err) => {
            writeln!(
                stderr,
                "egresslock-setup: --init-conf: cannot inspect {}: {err}",
                profile_dir.display()
            )?;
            return Ok(ExitCode::FailClosed);
        }
    }

    // EGL-825 D2: only reached when actually creating/completing
    // profiles/main (the idempotent conf+proxy-present run returned
    // above). Refuse fail-closed if runtime state from a prior
    // incarnation survives under the account state directory.
    if let Err(conflict) =
        crate::cmds::common::check_absent_profile_runtime_state(&ctx.account, "main")
    {
        write_profile_state_conflict(&conflict, &ctx.account, stderr)?;
        return Ok(ExitCode::FailClosed);
    }

    // --- starters must exist in the deployed share tree ---
    let starters = match load_starters(ctx, stderr, &q_account)? {
        Some(starters) => starters,
        None => return Ok(ExitCode::FailClosed),
    };

    // --- ensure 0700 account-owned directories (symlink-refused) ---
    if ensure_account_confdir_0700(ctx).is_err() || ensure_account_profiles_dir(ctx).is_err() {
        writeln!(
            stderr,
            "egresslock-setup: --init-conf: could not write the starter pair as {q_account}"
        )?;
        return Ok(ExitCode::FailClosed);
    }
    match fs::symlink_metadata(&profile_dir) {
        Ok(meta) if meta.file_type().is_symlink() || !meta.is_dir() => {
            writeln!(
                stderr,
                "egresslock-setup: --init-conf: refusing: profiles/main is not a directory or is a symbolic link"
            )?;
            return Ok(ExitCode::FailClosed);
        }
        Ok(_) => {}
        Err(err) if err.kind() == io::ErrorKind::NotFound => {
            if create_dir_0700_for_account(&profile_dir, ctx.account.uid, ctx.account.gid).is_err()
            {
                writeln!(
                    stderr,
                    "egresslock-setup: --init-conf: could not write the starter pair as {q_account}"
                )?;
                return Ok(ExitCode::FailClosed);
            }
        }
        Err(_) => {
            writeln!(
                stderr,
                "egresslock-setup: --init-conf: could not write the starter pair as {q_account}"
            )?;
            return Ok(ExitCode::FailClosed);
        }
    }

    // --- proxy.allowlist first, no-clobber ---
    let mut proxy_preexisting = fs::metadata(&proxy_al).is_ok();
    if !proxy_preexisting {
        #[cfg(test)]
        run_before_allowlist_hook(&ctx.confdir);
        match publish_half(ctx, &proxy_al, &starters.proxy) {
            PublishOutcome::Published => {}
            PublishOutcome::Exists(ExistingPathKind::RegularFile)
            | PublishOutcome::Exists(ExistingPathKind::LiveSymlinkToFile) => {
                proxy_preexisting = true;
            }
            PublishOutcome::Exists(ExistingPathKind::DanglingSymlink) => {
                refuse_dangling(stderr, "allowlist", &proxy_al)?;
                return Ok(ExitCode::FailClosed);
            }
            PublishOutcome::Exists(ExistingPathKind::DirectoryOrOther) | PublishOutcome::Failed => {
                return fail_conf_write(stderr, &q_account, &proxy_al, &direct_al);
            }
        }
    }
    #[cfg(test)]
    run_after_allowlist_hook(&ctx.confdir);

    // Defense in depth: if a pre-existing proxy allowlist vanished after
    // the first look, republish the starter rather than leaving a torn
    // profile directory with the conf.
    if proxy_preexisting && fs::metadata(&proxy_al).is_err() {
        match publish_half(ctx, &proxy_al, &starters.proxy) {
            PublishOutcome::Published => {
                proxy_preexisting = false;
            }
            PublishOutcome::Exists(ExistingPathKind::RegularFile)
            | PublishOutcome::Exists(ExistingPathKind::LiveSymlinkToFile) => {
                proxy_preexisting = true;
            }
            PublishOutcome::Exists(ExistingPathKind::DanglingSymlink) => {
                refuse_dangling(stderr, "allowlist", &proxy_al)?;
                return Ok(ExitCode::FailClosed);
            }
            PublishOutcome::Exists(ExistingPathKind::DirectoryOrOther) | PublishOutcome::Failed => {
                return fail_conf_write(stderr, &q_account, &proxy_al, &direct_al);
            }
        }
    }

    // --- direct.allowlist second, no-clobber ---
    let mut direct_preexisting = fs::metadata(&direct_al).is_ok();
    if !direct_preexisting {
        match publish_half(ctx, &direct_al, &starters.direct) {
            PublishOutcome::Published => {}
            PublishOutcome::Exists(ExistingPathKind::RegularFile)
            | PublishOutcome::Exists(ExistingPathKind::LiveSymlinkToFile) => {
                direct_preexisting = true;
            }
            PublishOutcome::Exists(ExistingPathKind::DanglingSymlink) => {
                refuse_dangling(stderr, "direct allowlist", &direct_al)?;
                return Ok(ExitCode::FailClosed);
            }
            PublishOutcome::Exists(ExistingPathKind::DirectoryOrOther) | PublishOutcome::Failed => {
                return fail_conf_write(stderr, &q_account, &proxy_al, &direct_al);
            }
        }
    }

    // Defense in depth: if a pre-existing direct allowlist vanished after
    // the first look, republish the starter rather than claiming it was
    // left in place.
    if direct_preexisting && fs::metadata(&direct_al).is_err() {
        match publish_half(ctx, &direct_al, &starters.direct) {
            PublishOutcome::Published => {
                direct_preexisting = false;
            }
            PublishOutcome::Exists(ExistingPathKind::RegularFile)
            | PublishOutcome::Exists(ExistingPathKind::LiveSymlinkToFile) => {
                direct_preexisting = true;
            }
            PublishOutcome::Exists(ExistingPathKind::DanglingSymlink) => {
                refuse_dangling(stderr, "direct allowlist", &direct_al)?;
                return Ok(ExitCode::FailClosed);
            }
            PublishOutcome::Exists(ExistingPathKind::DirectoryOrOther) | PublishOutcome::Failed => {
                return fail_conf_write(stderr, &q_account, &proxy_al, &direct_al);
            }
        }
    }

    // --- profile.conf last, no-clobber ---
    match fs::symlink_metadata(&profile_conf) {
        Ok(meta) if meta.is_file() && !meta.file_type().is_symlink() => {
            return refuse_pair_owned(stderr, &profile_conf, &proxy_al, &direct_al);
        }
        Ok(_) => return fail_conf_write(stderr, &q_account, &proxy_al, &direct_al),
        Err(err) if err.kind() == io::ErrorKind::NotFound => {}
        Err(_) => return fail_conf_write(stderr, &q_account, &proxy_al, &direct_al),
    }
    match publish_half(ctx, &profile_conf, &starters.conf) {
        PublishOutcome::Published => {}
        PublishOutcome::Exists(ExistingPathKind::RegularFile) => {
            return refuse_pair_owned(stderr, &profile_conf, &proxy_al, &direct_al);
        }
        PublishOutcome::Exists(_) | PublishOutcome::Failed => {
            return fail_conf_write(stderr, &q_account, &proxy_al, &direct_al);
        }
    }

    // --- success (disclose every retained allowlist explicitly) ---
    match (proxy_preexisting, direct_preexisting) {
        (false, false) => writeln!(
            stdout,
            "egresslock-setup: --init-conf: wrote starter {} (+ {} and {})",
            profile_conf.display(),
            proxy_al.display(),
            direct_al.display()
        )?,
        (true, false) => writeln!(
            stdout,
            "egresslock-setup: --init-conf: wrote starter {} (+ {}; the allowlist at {} was \
             already present and was left in place)",
            profile_conf.display(),
            direct_al.display(),
            proxy_al.display()
        )?,
        (false, true) => writeln!(
            stdout,
            "egresslock-setup: --init-conf: wrote starter {} (+ {}; the direct allowlist at {} \
             was already present and was left in place)",
            profile_conf.display(),
            proxy_al.display(),
            direct_al.display()
        )?,
        (true, true) => writeln!(
            stdout,
            "egresslock-setup: --init-conf: wrote starter {} (the allowlist at {} and direct \
             allowlist at {} were already present and were left in place)",
            profile_conf.display(),
            proxy_al.display(),
            direct_al.display()
        )?,
    }
    Ok(ExitCode::Ok)
}

/// EGL-825 D2: render a profile-recreation conflict for the `--init-conf`
/// starter writer, naming the surviving state path(s) and remediation.
fn write_profile_state_conflict(
    conflict: &crate::cmds::common::ProfileStateConflict,
    account: &egl_sys::process::AccountIdentity,
    stderr: &mut dyn Write,
) -> io::Result<()> {
    match conflict {
        crate::cmds::common::ProfileStateConflict::InvalidStatePath { detail } => {
            writeln!(
                stderr,
                "egresslock-setup: --init-conf: refusing: cannot verify runtime state for \
                 profile 'main': {detail}"
            )?;
            writeln!(
                stderr,
                "  fix: move the symlink or non-directory aside (only that path moves) or fix \
                 its permissions, then re-run --init-conf; nothing was written"
            )?;
        }
        crate::cmds::common::ProfileStateConflict::Unreadable { path, err } => {
            writeln!(
                stderr,
                "egresslock-setup: --init-conf: refusing: cannot inspect runtime state '{}' \
                 for profile 'main': {err}",
                path.display()
            )?;
            writeln!(
                stderr,
                "  fix: make the profile state directory inspectable by {}, then re-run \
                 --init-conf; nothing was written",
                account.name
            )?;
        }
        crate::cmds::common::ProfileStateConflict::ExistingState {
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
                "egresslock-setup: --init-conf: refusing: existing runtime state found for \
                 profile 'main' ({})",
                found.join("; ")
            )?;
            if let Some(pending) = pending_path {
                writeln!(
                    stderr,
                    "  fix: confirm previous workloads/flows are gone via sudo -u {} egresslock \
                     teardown main and archive or remove the resolved pending-revocation \
                     record '{}' before recreating 'main'",
                    account.name,
                    pending.display()
                )?;
            }
            if let Some(pins) = pin_path {
                writeln!(
                    stderr,
                    "  fix: run sudo -u {} egresslock teardown main to sweep leftover runtime \
                     objects and remove stale pins '{}'",
                    account.name,
                    pins.display()
                )?;
            }
            writeln!(stderr, "  nothing was written (fail closed)")?;
        }
    }
    Ok(())
}

fn load_starters(
    ctx: &SetupContext,
    stderr: &mut dyn Write,
    q_account: &str,
) -> io::Result<Option<Starters>> {
    let dir = ctx.examples_dir().join("profiles").join("main");
    let conf_path = dir.join("profile.conf");
    let proxy_path = dir.join("proxy.allowlist");
    let direct_path = dir.join("direct.allowlist");
    for (what, path) in [
        ("profile.conf", &conf_path),
        ("proxy.allowlist", &proxy_path),
        ("direct.allowlist", &direct_path),
    ] {
        if !path.is_file() {
            writeln!(
                stderr,
                "egresslock-setup: --init-conf: no starter {what} at {}",
                path.display()
            )?;
            writeln!(
                stderr,
                "  the share tree is incomplete - .deb hosts: reinstall the package; prefix \
                 installs: re-run install-kit.sh"
            )?;
            return Ok(None);
        }
    }
    let read = |path: &Path| -> io::Result<Vec<u8>> {
        fs::read(path).map_err(|err| {
            io::Error::new(
                err.kind(),
                format!(
                    "could not read starter {} as {q_account}: {err}",
                    path.display()
                ),
            )
        })
    };
    let (conf, proxy, direct) = match (read(&conf_path), read(&proxy_path), read(&direct_path)) {
        (Ok(conf), Ok(proxy), Ok(direct)) => (conf, proxy, direct),
        _ => {
            writeln!(
                stderr,
                "egresslock-setup: --init-conf: could not write the starter pair as {q_account}"
            )?;
            return Ok(None);
        }
    };
    Ok(Some(Starters {
        conf,
        proxy,
        direct,
    }))
}

fn is_dangling_symlink(path: &Path) -> bool {
    fs::symlink_metadata(path).is_ok_and(|meta| meta.file_type().is_symlink())
        && fs::metadata(path).is_err()
}

/// `_egl433_refuse_dangling` (S4): four exact lines, no write.
fn refuse_dangling(stderr: &mut dyn Write, what: &str, path: &Path) -> io::Result<()> {
    let q = bash_printf_q(&path.display().to_string());
    let qbak = bash_printf_q(&format!("{}.bak", path.display()));
    writeln!(
        stderr,
        "egresslock-setup: --init-conf: refusing: destination {what} is a symbolic link to a \
         missing file: {q}"
    )?;
    writeln!(
        stderr,
        "  the starter is written only to a missing path; move the link aside (only the link \
         moves) to a name that does not exist, then re-run:"
    )?;
    writeln!(stderr, "    mv -n -T -- {q} {qbak}")?;
    writeln!(
        stderr,
        "  if that name already exists, nothing moves; pick another name. the conf pair was not \
         changed."
    )
}

/// Retained-allowlist inspection note for one allowlist path.
fn retained_allowlist_named(stderr: &mut dyn Write, what: &str, path: &Path) -> io::Result<()> {
    let qal = bash_printf_q(&path.display().to_string());
    let qbak = bash_printf_q(&format!("{}.bak", path.display()));
    writeln!(
        stderr,
        "  the {what} at {qal} was left in place and may have been changed or replaced since \
         this run started; inspect it before reusing it:"
    )?;
    writeln!(stderr, "    cat -- {qal}")?;
    writeln!(
        stderr,
        "  if it is not the starter you expect, move it aside to a name that does not exist, \
         then re-run (only that allowlist moves):"
    )?;
    writeln!(stderr, "    mv -n -T -- {qal} {qbak}")
}

/// `_egl433_retained_allowlist` (F4): the four retained lines, plus the
/// direct allowlist note whenever it is present on disk.
fn retained_allowlist(stderr: &mut dyn Write, proxy_al: &Path, direct_al: &Path) -> io::Result<()> {
    retained_allowlist_named(stderr, "allowlist", proxy_al)?;
    if fs::symlink_metadata(direct_al).is_ok() {
        retained_allowlist_named(stderr, "direct allowlist", direct_al)?;
    }
    Ok(())
}

/// `_egl433_refuse_pair_owned` (S5): a regular conf won the race.
fn refuse_pair_owned(
    stderr: &mut dyn Write,
    profile_conf: &Path,
    proxy_al: &Path,
    direct_al: &Path,
) -> io::Result<ExitCode> {
    let q = bash_printf_q(&profile_conf.display().to_string());
    writeln!(
        stderr,
        "egresslock-setup: --init-conf: refusing: destination conf appeared while the starter \
         pair was being written (another initializer may have completed it): {q}"
    )?;
    retained_allowlist(stderr, proxy_al, direct_al)?;
    writeln!(
        stderr,
        "  if that name already exists, nothing moves; pick another name. re-run --init-conf to \
         check the pair. this run did not write the conf."
    )?;
    Ok(ExitCode::FailClosed)
}

/// `_egl433_fail_conf_write`: one cause line + retained guidance.
fn fail_conf_write(
    stderr: &mut dyn Write,
    q_account: &str,
    proxy_al: &Path,
    direct_al: &Path,
) -> io::Result<ExitCode> {
    writeln!(
        stderr,
        "egresslock-setup: --init-conf: could not write the starter pair as {q_account}"
    )?;
    retained_allowlist(stderr, proxy_al, direct_al)?;
    writeln!(
        stderr,
        "  if that name already exists, nothing moves; pick another name. re-run --init-conf to \
         check the pair."
    )?;
    Ok(ExitCode::FailClosed)
}

/// One account-owned `publish_no_clobber` call, with the test-only
/// failure seam. The temp inode is chowned to the account before
/// `link(2)` publishes it (EGL-691 F14), so no live policy file ever
/// exists as `root:root`.
fn publish_half(ctx: &SetupContext, path: &Path, bytes: &[u8]) -> PublishOutcome {
    #[cfg(test)]
    if CONF_PUBLISH_FAILS.with(std::cell::Cell::get)
        && path.file_name().is_some_and(|name| name == "profile.conf")
    {
        return PublishOutcome::Failed;
    }
    match publish_no_clobber_for_account(path, bytes, 0o600, true, ctx.account.uid, ctx.account.gid)
    {
        Ok(()) => PublishOutcome::Published,
        Err(PublishError::AlreadyExists { kind, .. }) => PublishOutcome::Exists(kind),
        Err(PublishError::Staging(_)) | Err(PublishError::Fallback(_)) => PublishOutcome::Failed,
    }
}

// --- test-only race/fault seams ---

#[cfg(test)]
type RaceHook = Box<dyn FnMut(&Path)>;

#[cfg(test)]
thread_local! {
    static CONF_PUBLISH_FAILS: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    static BEFORE_ALLOWLIST: std::cell::RefCell<Option<RaceHook>> =
        const { std::cell::RefCell::new(None) };
    static AFTER_ALLOWLIST: std::cell::RefCell<Option<RaceHook>> =
        const { std::cell::RefCell::new(None) };
}

#[cfg(test)]
fn run_before_allowlist_hook(confdir: &Path) {
    BEFORE_ALLOWLIST.with(|hook| {
        if let Some(mut hook) = hook.borrow_mut().take() {
            hook(confdir);
        }
    });
}

#[cfg(test)]
fn run_after_allowlist_hook(confdir: &Path) {
    AFTER_ALLOWLIST.with(|hook| {
        if let Some(mut hook) = hook.borrow_mut().take() {
            hook(confdir);
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::setup::SetupContext;
    use egl_sys::process::{effective_gid, effective_uid, AccountIdentity};
    use std::os::unix::fs::PermissionsExt;
    use std::path::PathBuf;

    struct Fixture {
        root: PathBuf,
        ctx: SetupContext,
    }

    impl Fixture {
        fn new(tag: &str) -> Self {
            let root = std::env::temp_dir().join(format!(
                "egl795-initconf-{tag}-{}-{}",
                std::process::id(),
                egl_sys::fs::random_suffix_12()
                    .map(|s| String::from_utf8_lossy(&s).into_owned())
                    .unwrap_or_else(|_| "x".to_owned())
            ));
            let _ = fs::remove_dir_all(&root);
            let home = root.join("home");
            let share = root.join("share");
            let starter_dir = share.join("examples/profiles/main");
            fs::create_dir_all(&home).unwrap();
            fs::create_dir_all(&starter_dir).unwrap();
            fs::write(
                starter_dir.join("profile.conf"),
                "schema = 1\n[network]\nsubnet = 10.199.0.0/24\ngateway_ip = 10.199.0.2\ngateway_port = 3128\n",
            )
            .unwrap();
            fs::write(starter_dir.join("proxy.allowlist"), "").unwrap();
            fs::write(starter_dir.join("direct.allowlist"), "").unwrap();
            let account = AccountIdentity {
                name: format!("egl795-{tag}"),
                uid: effective_uid(),
                gid: effective_gid(),
                home: home.clone(),
            };
            let ctx = SetupContext::new(account, root.join("prefix"), share, true, 0);
            Self { root, ctx }
        }

        fn run(&self) -> (ExitCode, String, String) {
            let mut out = Vec::new();
            let mut err = Vec::new();
            let code = init_conf_starter(&self.ctx, &mut out, &mut err).unwrap();
            (
                code,
                String::from_utf8(out).unwrap(),
                String::from_utf8(err).unwrap(),
            )
        }

        fn profile_dir(&self) -> PathBuf {
            self.ctx.confdir.join("profiles/main")
        }
    }

    impl Drop for Fixture {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.root);
        }
    }

    #[test]
    fn fresh_home_writes_the_three_file_profile_dir_and_modes() {
        let fx = Fixture::new("fresh");
        let (code, stdout, stderr) = fx.run();
        assert_eq!(code, ExitCode::Ok, "{stderr}");
        let dir = fx.profile_dir();
        assert!(stdout.contains("wrote starter"), "{stdout}");
        assert!(stdout.contains("(+ "), "{stdout}");
        for name in ["profile.conf", "proxy.allowlist", "direct.allowlist"] {
            let path = dir.join(name);
            assert!(path.is_file(), "{path:?}");
            assert_eq!(
                fs::metadata(&path).unwrap().permissions().mode() & 0o777,
                0o600,
                "{path:?}"
            );
        }
        for path in [fx.ctx.confdir.join("profiles"), dir.clone()] {
            assert_eq!(
                fs::metadata(&path).unwrap().permissions().mode() & 0o777,
                0o700,
                "{path:?}"
            );
        }
        assert_eq!(
            fx.ctx.confdir.metadata().unwrap().permissions().mode() & 0o777,
            0o700
        );
        assert_eq!(
            fs::read_to_string(dir.join("profile.conf"))
                .unwrap()
                .lines()
                .count(),
            5
        );
    }

    #[test]
    fn existing_complete_profile_is_left_untouched() {
        let fx = Fixture::new("existing");
        let dir = fx.profile_dir();
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join("profile.conf"), "custom\n").unwrap();
        fs::write(dir.join("proxy.allowlist"), "live.example.test\n").unwrap();
        let (code, stdout, stderr) = fx.run();
        assert_eq!(code, ExitCode::Ok, "{stderr}");
        assert!(
            stdout.contains("conf exists")
                && stdout.contains("leaving conf and allowlist untouched"),
            "{stdout}"
        );
        assert_eq!(
            fs::read_to_string(dir.join("profile.conf")).unwrap(),
            "custom\n"
        );
    }

    #[test]
    fn torn_profile_dir_is_refused_and_never_healed() {
        let fx = Fixture::new("torn");
        let dir = fx.profile_dir();
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join("profile.conf"), "custom\n").unwrap();
        let (code, _, stderr) = fx.run();
        assert_eq!(code, ExitCode::FailClosed);
        assert!(stderr.contains("torn conf pair; refusing"), "{stderr}");
        assert!(!dir.join("proxy.allowlist").exists());
    }

    #[test]
    fn dangling_symlinks_are_refused_before_writes() {
        let fx = Fixture::new("dangling");
        let dir = fx.profile_dir();
        fs::create_dir_all(&dir).unwrap();
        std::os::unix::fs::symlink(dir.join("missing"), dir.join("profile.conf")).unwrap();
        let (code, _, stderr) = fx.run();
        assert_eq!(code, ExitCode::FailClosed);
        assert!(
            stderr.contains("destination conf is a symbolic link to a missing file"),
            "{stderr}"
        );
        assert!(!dir.join("proxy.allowlist").exists());
    }

    #[test]
    fn legacy_flat_conf_guard_refuses_before_any_write() {
        let fx = Fixture::new("legacy");
        fs::create_dir_all(&fx.ctx.confdir).unwrap();
        fs::write(fx.ctx.confdir.join("main.conf"), "profile main\n").unwrap();
        let (code, _, stderr) = fx.run();
        assert_eq!(code, ExitCode::Usage);
        assert!(
            stderr.contains("unmigrated v0.15 profile config"),
            "{stderr}"
        );
        assert!(!fx.ctx.confdir.join("profiles").exists());
    }

    #[test]
    fn conf_publish_failure_retains_allowlists_and_rerun_reuses_them() {
        let fx = Fixture::new("conf-fail");
        CONF_PUBLISH_FAILS.with(|flag| flag.set(true));
        let (code, _, stderr) = fx.run();
        CONF_PUBLISH_FAILS.with(|flag| flag.set(false));
        assert_eq!(code, ExitCode::FailClosed);
        let dir = fx.profile_dir();
        let proxy = dir.join("proxy.allowlist");
        let direct = dir.join("direct.allowlist");
        assert!(
            stderr.contains(&format!(
                "the allowlist at {} was left in place and may have been changed or replaced",
                proxy.display()
            )),
            "{stderr}"
        );
        assert!(
            stderr.contains(&format!(
                "the direct allowlist at {} was left in place and may have been changed or \
                 replaced",
                direct.display()
            )),
            "{stderr}"
        );
        assert!(!dir.join("profile.conf").exists());
        assert!(proxy.is_file());
        assert!(direct.is_file());
        let (code, stdout, stderr) = fx.run();
        assert_eq!(code, ExitCode::Ok, "{stderr}");
        assert!(
            stdout.contains(&format!(
                "the allowlist at {} and direct allowlist at {} were already present and were \
                 left in place",
                proxy.display(),
                direct.display()
            )),
            "{stdout}"
        );
        assert!(dir.join("profile.conf").is_file());
    }

    #[test]
    fn preexisting_direct_allowlist_only_is_disclosed_and_preserved() {
        let fx = Fixture::new("direct-only");
        let dir = fx.profile_dir();
        fs::create_dir_all(&dir).unwrap();
        let direct = dir.join("direct.allowlist");
        fs::write(&direct, "db.internal:5432\n").unwrap();
        let (code, stdout, stderr) = fx.run();
        assert_eq!(code, ExitCode::Ok, "{stderr}");
        let conf = dir.join("profile.conf");
        let proxy = dir.join("proxy.allowlist");
        assert!(
            stdout.contains(&format!(
                "wrote starter {} (+ {}; the direct allowlist at {} was already present and was \
                 left in place)",
                conf.display(),
                proxy.display(),
                direct.display()
            )),
            "{stdout}"
        );
        assert!(
            !stdout.contains(&format!("(+ {} and {})", proxy.display(), direct.display())),
            "{stdout}"
        );
        assert_eq!(fs::read_to_string(&direct).unwrap(), "db.internal:5432\n");
        assert!(conf.is_file());
        assert_eq!(
            fs::read(&proxy).unwrap(),
            fs::read(fx.ctx.examples_dir().join("profiles/main/proxy.allowlist")).unwrap()
        );
    }

    #[test]
    fn preexisting_proxy_allowlist_only_names_direct_as_written() {
        let fx = Fixture::new("proxy-only");
        let dir = fx.profile_dir();
        fs::create_dir_all(&dir).unwrap();
        let proxy = dir.join("proxy.allowlist");
        fs::write(&proxy, ".proxied.example.test\n").unwrap();
        let (code, stdout, stderr) = fx.run();
        assert_eq!(code, ExitCode::Ok, "{stderr}");
        let conf = dir.join("profile.conf");
        let direct = dir.join("direct.allowlist");
        assert!(
            stdout.contains(&format!(
                "wrote starter {} (+ {}; the allowlist at {} was already present and was left \
                 in place)",
                conf.display(),
                direct.display(),
                proxy.display()
            )),
            "{stdout}"
        );
        assert_eq!(
            fs::read_to_string(&proxy).unwrap(),
            ".proxied.example.test\n"
        );
        assert!(direct.is_file());
        assert!(conf.is_file());
    }

    #[test]
    fn preexisting_both_allowlists_are_disclosed_and_preserved() {
        let fx = Fixture::new("both-allowlists");
        let dir = fx.profile_dir();
        fs::create_dir_all(&dir).unwrap();
        let proxy = dir.join("proxy.allowlist");
        let direct = dir.join("direct.allowlist");
        fs::write(&proxy, "proxied.example.test:443\n").unwrap();
        fs::write(&direct, "db.internal:5432\n").unwrap();
        let (code, stdout, stderr) = fx.run();
        assert_eq!(code, ExitCode::Ok, "{stderr}");
        let conf = dir.join("profile.conf");
        assert!(
            stdout.contains(&format!(
                "wrote starter {} (the allowlist at {} and direct allowlist at {} were already \
                 present and were left in place)",
                conf.display(),
                proxy.display(),
                direct.display()
            )),
            "{stdout}"
        );
        assert_eq!(
            fs::read_to_string(&proxy).unwrap(),
            "proxied.example.test:443\n"
        );
        assert_eq!(fs::read_to_string(&direct).unwrap(), "db.internal:5432\n");
        assert!(conf.is_file());
    }

    #[test]
    fn profile_dir_symlink_and_missing_starter_are_refused() {
        let fx = Fixture::new("symlink");
        let dir = fx.profile_dir();
        fs::create_dir_all(dir.parent().unwrap()).unwrap();
        std::os::unix::fs::symlink(fx.root.join("elsewhere"), &dir).unwrap();
        let (code, _, stderr) = fx.run();
        assert_eq!(code, ExitCode::FailClosed);
        assert!(
            stderr.contains("profiles/main is a symbolic link"),
            "{stderr}"
        );

        let fx2 = Fixture::new("missing-starter");
        fs::remove_file(
            fx2.ctx
                .examples_dir()
                .join("profiles/main/direct.allowlist"),
        )
        .unwrap();
        let (code, _, stderr) = fx2.run();
        assert_eq!(code, ExitCode::FailClosed);
        assert!(stderr.contains("no starter direct.allowlist"), "{stderr}");
    }

    #[test]
    fn allowlist_race_is_left_in_place_and_conf_is_written() {
        let fx = Fixture::new("race");
        let dest_al = fx.profile_dir().join("proxy.allowlist");
        BEFORE_ALLOWLIST.with(|hook| {
            let dest_al = dest_al.clone();
            *hook.borrow_mut() = Some(Box::new(move |_dir: &Path| {
                fs::create_dir_all(dest_al.parent().unwrap()).unwrap();
                fs::write(&dest_al, "racing.example.test\n").unwrap();
            }));
        });
        let (code, stdout, stderr) = fx.run();
        assert_eq!(code, ExitCode::Ok, "{stderr}");
        assert!(
            stdout.contains("was already present and was left in place"),
            "{stdout}"
        );
        assert_eq!(
            fs::read_to_string(&dest_al).unwrap(),
            "racing.example.test\n"
        );
        assert!(fx.profile_dir().join("profile.conf").is_file());
    }

    // --- EGL-825 D2: profile-recreation runtime-state guard ----------

    fn state_dir(fx: &Fixture) -> PathBuf {
        fx.ctx
            .account
            .home
            .join(".local/state/egresslock/profiles/main")
    }

    #[test]
    fn idempotent_rerun_ignores_existing_runtime_state() {
        let fx = Fixture::new("idempotent-state");
        let dir = fx.profile_dir();
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join("profile.conf"), "custom\n").unwrap();
        fs::write(dir.join("proxy.allowlist"), "live.example.test\n").unwrap();
        let state = state_dir(&fx);
        fs::create_dir_all(&state).unwrap();
        let pins = state.join("pins");
        let pending = state.join("revoke-pending");
        fs::write(&pins, b"pins-bytes\n").unwrap();
        fs::write(&pending, b"git.example.test|2222 192.0.2.10\n").unwrap();
        let (code, stdout, stderr) = fx.run();
        assert_eq!(code, ExitCode::Ok, "{stderr}");
        assert!(
            stdout.contains("conf exists")
                && stdout.contains("leaving conf and allowlist untouched"),
            "{stdout}"
        );
        assert_eq!(
            fs::read_to_string(dir.join("profile.conf")).unwrap(),
            "custom\n"
        );
        assert_eq!(fs::read(&pins).unwrap(), b"pins-bytes\n");
        assert_eq!(
            fs::read(&pending).unwrap(),
            b"git.example.test|2222 192.0.2.10\n"
        );
    }

    #[test]
    fn recreation_refuses_existing_runtime_state() {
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
            let fx = Fixture::new(tag);
            let state = state_dir(&fx);
            fs::create_dir_all(&state).unwrap();
            let pending = state.join("revoke-pending");
            let pins = state.join("pins");
            if let Some(bytes) = pending_bytes {
                fs::write(&pending, bytes).unwrap();
            }
            if let Some(bytes) = pins_bytes {
                fs::write(&pins, bytes).unwrap();
            }
            let (code, stdout, stderr) = fx.run();
            assert_eq!(code, ExitCode::FailClosed, "{tag}: {stderr}");
            assert!(stdout.is_empty(), "{tag}: {stdout}");
            assert!(
                stderr.contains(
                    "egresslock-setup: --init-conf: refusing: existing runtime state found for \
                     profile 'main'"
                ),
                "{tag}: {stderr}"
            );
            assert!(
                stderr.contains("nothing was written (fail closed)"),
                "{tag}: {stderr}"
            );
            if let Some(bytes) = pending_bytes {
                assert!(
                    stderr.contains(&pending.display().to_string()),
                    "{tag}: {stderr}"
                );
                assert!(
                    stderr.contains(&format!(
                        "fix: confirm previous workloads/flows are gone via sudo -u {} \
                         egresslock teardown main and archive or remove the resolved \
                         pending-revocation record '{}' before recreating 'main'",
                        fx.ctx.account.name,
                        pending.display()
                    )),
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
                    stderr.contains(&format!(
                        "fix: run sudo -u {} egresslock teardown main to sweep leftover runtime \
                         objects and remove stale pins '{}'",
                        fx.ctx.account.name,
                        pins.display()
                    )),
                    "{tag}: {stderr}"
                );
                assert_eq!(fs::read(&pins).unwrap(), bytes);
            }
            assert!(
                !fx.profile_dir().exists(),
                "{tag}: no profiles/main created"
            );
        }

        // Completing a proxy-present/conf-missing directory is also a
        // creation: refuse before publishing profile.conf.
        let fx = Fixture::new("partial-state");
        let dir = fx.profile_dir();
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join("proxy.allowlist"), "kept.example.test\n").unwrap();
        let state = state_dir(&fx);
        fs::create_dir_all(&state).unwrap();
        fs::write(state.join("pins"), b"stale\n").unwrap();
        let (code, _, stderr) = fx.run();
        assert_eq!(code, ExitCode::FailClosed, "{stderr}");
        assert!(stderr.contains("existing runtime state found"), "{stderr}");
        assert_eq!(
            fs::read_to_string(dir.join("proxy.allowlist")).unwrap(),
            "kept.example.test\n"
        );
        assert!(!dir.join("profile.conf").exists());
    }

    #[test]
    fn recreation_refuses_symlinked_or_unreadable_state_path() {
        let fx = Fixture::new("state-link");
        let victim = fx.root.join("victim");
        fs::create_dir_all(&victim).unwrap();
        fs::write(victim.join("revoke-pending"), b"keep\n").unwrap();
        let state_root = fx.ctx.account.home.join(".local/state/egresslock");
        fs::create_dir_all(&state_root).unwrap();
        std::os::unix::fs::symlink(&victim, state_root.join("profiles")).unwrap();
        let (code, stdout, stderr) = fx.run();
        assert_eq!(code, ExitCode::FailClosed, "{stderr}");
        assert!(stdout.is_empty(), "{stdout}");
        assert!(
            stderr.contains(
                "egresslock-setup: --init-conf: refusing: cannot verify runtime state for \
                 profile 'main':"
            ),
            "{stderr}"
        );
        assert!(stderr.contains("symlink"), "{stderr}");
        assert!(!fx.profile_dir().exists());
        assert_eq!(fs::read(victim.join("revoke-pending")).unwrap(), b"keep\n");

        if egl_sys::process::effective_uid() != 0 {
            let fx = Fixture::new("state-unreadable");
            let state = state_dir(&fx);
            fs::create_dir_all(&state).unwrap();
            fs::set_permissions(&state, fs::Permissions::from_mode(0o000)).unwrap();
            let (code, stdout, stderr) = fx.run();
            fs::set_permissions(&state, fs::Permissions::from_mode(0o700)).unwrap();
            assert_eq!(code, ExitCode::FailClosed, "{stderr}");
            assert!(stdout.is_empty(), "{stdout}");
            assert!(
                stderr.contains(
                    "egresslock-setup: --init-conf: refusing: cannot inspect runtime state"
                ) && stderr.contains(&state.join("revoke-pending").display().to_string()),
                "{stderr}"
            );
            assert!(!fx.profile_dir().exists());
        }
    }

    #[test]
    fn empty_profile_state_dir_allows_fresh_starter() {
        let fx = Fixture::new("state-empty");
        let state = state_dir(&fx);
        fs::create_dir_all(&state).unwrap();
        let (code, stdout, stderr) = fx.run();
        assert_eq!(code, ExitCode::Ok, "{stderr}");
        assert!(stdout.contains("wrote starter"), "{stdout}");
        assert!(fx.profile_dir().join("profile.conf").is_file());
        assert!(!state.join("pins").exists());
        assert!(!state.join("revoke-pending").exists());
    }
}
