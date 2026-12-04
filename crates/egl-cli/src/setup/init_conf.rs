//! `egresslock-setup --init-conf` — the starter-pair writer
//! (EGL-691 D3 / EGL-433 / EGL-555).
//!
//! Exact parity with `egresslock-setup:1882-2017, 3906-3991`:
//! dangling-symlink refusal before any write, never overwrite a live
//! conf, never heal a torn pair, allowlist-first no-clobber
//! publication (`link(2)`), and a retained-allowlist diagnostic if the
//! conf cannot be published afterwards. The whole writer runs under
//! the exclusive account lock (EGL-316).

use std::fs;
use std::io::{self, Write};
use std::path::Path;

use egl_model::diag::ExitCode;
use egl_sys::fs::{publish_no_clobber_for_account, ExistingPathKind, PublishError};

use super::{acquire_writer_lock, bash_printf_q, ensure_account_confdir_0700, SetupContext};

/// The outcome of one no-clobber publication.
enum PublishOutcome {
    Published,
    Exists(ExistingPathKind),
    Failed,
}

/// `init_conf_starter` (`egresslock-setup:3906-3991`).
///
/// # Errors
/// Only an output-sink failure; every policy/OS refusal is a returned
/// [`ExitCode::FailClosed`] after the exact diagnostic.
pub fn init_conf_starter(
    ctx: &SetupContext,
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
) -> io::Result<ExitCode> {
    let _guard = match acquire_writer_lock(ctx, stderr)? {
        Ok(guard) => guard,
        Err(code) => return Ok(code),
    };
    let main_conf = ctx.confdir.join("main.conf");
    let main_al = ctx.confdir.join("main-allowlist");
    let q_account = bash_printf_q(&ctx.account.name);

    // --- S4: dangling symlinks on either half, before any write ---
    let mut dangling = false;
    if is_dangling_symlink(&main_conf) {
        refuse_dangling(stderr, "conf", &main_conf)?;
        dangling = true;
    }
    if is_dangling_symlink(&main_al) {
        refuse_dangling(stderr, "allowlist", &main_al)?;
        dangling = true;
    }
    if dangling {
        return Ok(ExitCode::FailClosed);
    }

    // --- a live conf is never overwritten (and a torn pair is never
    // healed) ---
    if fs::metadata(&main_conf).is_ok() {
        writeln!(
            stdout,
            "egresslock-setup: --init-conf: conf exists ({}); leaving conf and allowlist untouched",
            main_conf.display()
        )?;
        if fs::metadata(&main_al).is_err() {
            let q_conf = bash_printf_q(&main_conf.display().to_string());
            let q_al = bash_printf_q(&main_al.display().to_string());
            let q_bak = bash_printf_q(&format!("{}.bak", main_conf.display()));
            writeln!(
                stderr,
                "egresslock-setup: torn conf pair; refusing (not repaired; the account cannot \
                 be used until the allowlist exists):"
            )?;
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
        return Ok(ExitCode::Ok);
    }

    // --- starters must exist in the share tree ---
    let examples = ctx.examples_dir();
    let starter_conf = examples.join("main.conf");
    let starter_al = examples.join("main-allowlist");
    for (what, path) in [("conf", &starter_conf), ("allowlist", &starter_al)] {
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
            return Ok(ExitCode::FailClosed);
        }
    }
    let conf_bytes = match fs::read(&starter_conf) {
        Ok(bytes) => bytes,
        Err(_) => {
            // A pre-publish failure keeps the generic wrapper and no
            // retained-allowlist guidance (the frozen inner script's
            // `cp` failure shape).
            writeln!(
                stderr,
                "egresslock-setup: --init-conf: could not write the starter pair as {q_account}"
            )?;
            return Ok(ExitCode::FailClosed);
        }
    };
    let al_bytes = match fs::read(&starter_al) {
        Ok(bytes) => bytes,
        Err(_) => {
            writeln!(
                stderr,
                "egresslock-setup: --init-conf: could not write the starter pair as {q_account}"
            )?;
            return Ok(ExitCode::FailClosed);
        }
    };
    if ensure_account_confdir_0700(ctx).is_err() {
        writeln!(
            stderr,
            "egresslock-setup: --init-conf: could not write the starter pair as {q_account}"
        )?;
        return Ok(ExitCode::FailClosed);
    }

    // --- allowlist first, no-clobber ---
    // `-e` parity: any existing shape (regular, live link, directory)
    // predates this run and is left in place; only a completely absent
    // name is published.
    let mut allowlist_preexisting = fs::metadata(&main_al).is_ok();
    if !allowlist_preexisting {
        #[cfg(test)]
        run_before_allowlist_hook(&ctx.confdir);
        match publish_half(ctx, &main_al, &al_bytes) {
            PublishOutcome::Published => {}
            PublishOutcome::Exists(ExistingPathKind::RegularFile)
            | PublishOutcome::Exists(ExistingPathKind::LiveSymlinkToFile) => {
                // An allowlist that appeared between the checks is
                // left in place; the pair completes.
                allowlist_preexisting = true;
            }
            PublishOutcome::Exists(ExistingPathKind::DanglingSymlink) => {
                refuse_dangling(stderr, "allowlist", &main_al)?;
                return Ok(ExitCode::FailClosed);
            }
            PublishOutcome::Exists(ExistingPathKind::DirectoryOrOther) | PublishOutcome::Failed => {
                return fail_conf_write(stderr, &q_account, &main_al);
            }
        }
    }
    #[cfg(test)]
    run_after_allowlist_hook(&ctx.confdir);

    // Defense in depth (the frozen outer/inner double check): if a
    // pre-existing allowlist vanished after the first look, publish
    // the starter now rather than leaving a torn pair with the conf.
    if allowlist_preexisting && fs::metadata(&main_al).is_err() {
        match publish_half(ctx, &main_al, &al_bytes) {
            PublishOutcome::Published => {
                allowlist_preexisting = false;
            }
            PublishOutcome::Exists(ExistingPathKind::RegularFile)
            | PublishOutcome::Exists(ExistingPathKind::LiveSymlinkToFile) => {
                allowlist_preexisting = true;
            }
            PublishOutcome::Exists(ExistingPathKind::DanglingSymlink) => {
                refuse_dangling(stderr, "allowlist", &main_al)?;
                return Ok(ExitCode::FailClosed);
            }
            PublishOutcome::Exists(ExistingPathKind::DirectoryOrOther) | PublishOutcome::Failed => {
                return fail_conf_write(stderr, &q_account, &main_al);
            }
        }
    }

    // --- conf last, no-clobber ---
    match fs::symlink_metadata(&main_conf) {
        Ok(meta) if meta.is_file() && !meta.file_type().is_symlink() => {
            return refuse_pair_owned(stderr, &main_conf, &main_al);
        }
        Ok(_) => return fail_conf_write(stderr, &q_account, &main_al),
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(_) => return fail_conf_write(stderr, &q_account, &main_al),
    }
    match publish_half(ctx, &main_conf, &conf_bytes) {
        PublishOutcome::Published => {}
        PublishOutcome::Exists(ExistingPathKind::RegularFile) => {
            return refuse_pair_owned(stderr, &main_conf, &main_al);
        }
        PublishOutcome::Exists(_) | PublishOutcome::Failed => {
            return fail_conf_write(stderr, &q_account, &main_al);
        }
    }
    // --- success (the allowlist-presence marker chooses the line) ---
    if allowlist_preexisting {
        writeln!(
            stdout,
            "egresslock-setup: --init-conf: wrote starter {} (the allowlist at {} was already \
             present and was left in place)",
            main_conf.display(),
            main_al.display()
        )?;
    } else {
        writeln!(
            stdout,
            "egresslock-setup: --init-conf: wrote starter {} (+ {})",
            main_conf.display(),
            main_al.display()
        )?;
    }
    Ok(ExitCode::Ok)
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

/// `_egl433_retained_allowlist` (F4): the four retained lines.
fn retained_allowlist(stderr: &mut dyn Write, main_al: &Path) -> io::Result<()> {
    let qal = bash_printf_q(&main_al.display().to_string());
    let qbak = bash_printf_q(&format!("{}.bak", main_al.display()));
    writeln!(
        stderr,
        "  the allowlist at {qal} was left in place and may have been changed or replaced since \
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

/// `_egl433_refuse_pair_owned` (S5): a regular conf won the race.
fn refuse_pair_owned(
    stderr: &mut dyn Write,
    main_conf: &Path,
    main_al: &Path,
) -> io::Result<ExitCode> {
    let q = bash_printf_q(&main_conf.display().to_string());
    writeln!(
        stderr,
        "egresslock-setup: --init-conf: refusing: destination conf appeared while the starter \
         pair was being written (another initializer may have completed it): {q}"
    )?;
    retained_allowlist(stderr, main_al)?;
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
    main_al: &Path,
) -> io::Result<ExitCode> {
    writeln!(
        stderr,
        "egresslock-setup: --init-conf: could not write the starter pair as {q_account}"
    )?;
    retained_allowlist(stderr, main_al)?;
    writeln!(
        stderr,
        "  if that name already exists, nothing moves; pick another name. re-run --init-conf to \
         check the pair."
    )?;
    Ok(ExitCode::FailClosed)
}

/// One account-owned `publish_no_clobber` call, with the test-only
/// failure seam. The temp inode is chowned to the account before
/// `link(2)` publishes it (EGL-691 F14), so no live `main.conf` /
/// `main-allowlist` ever exists as `root:root`.
fn publish_half(ctx: &SetupContext, path: &Path, bytes: &[u8]) -> PublishOutcome {
    #[cfg(test)]
    if CONF_PUBLISH_FAILS.with(std::cell::Cell::get)
        && path.file_name().is_some_and(|name| name == "main.conf")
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
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    use std::path::PathBuf;

    struct Fixture {
        root: PathBuf,
        home: PathBuf,
        ctx: SetupContext,
    }

    impl Fixture {
        fn new(tag: &str) -> Self {
            let root = std::env::temp_dir().join(format!(
                "egl691-initconf-{tag}-{}-{}",
                std::process::id(),
                egl_sys::fs::random_suffix_12()
                    .map(|s| String::from_utf8_lossy(&s).into_owned())
                    .unwrap_or_else(|_| "x".to_owned())
            ));
            let _ = fs::remove_dir_all(&root);
            let home = root.join("home");
            let share = root.join("share");
            fs::create_dir_all(&home).unwrap();
            fs::create_dir_all(share.join("examples")).unwrap();
            fs::write(
                share.join("examples/main.conf"),
                "profile main 10.199.0.0/24\n    gateway 10.199.0.2 3128 main-allowlist\n",
            )
            .unwrap();
            fs::write(share.join("examples/main-allowlist"), "").unwrap();
            let account = AccountIdentity {
                name: format!("egl691-{tag}"),
                uid: effective_uid(),
                gid: effective_gid(),
                home: home.clone(),
            };
            let ctx = SetupContext::new(account, root.join("prefix"), share, true, 0);
            Self { root, home, ctx }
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

        fn confdir(&self) -> PathBuf {
            self.ctx.confdir.clone()
        }
    }

    impl Drop for Fixture {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.root);
        }
    }

    #[test]
    fn fresh_home_writes_a_0600_pair_in_a_0700_confdir() {
        let fx = Fixture::new("fresh");
        let (code, stdout, stderr) = fx.run();
        assert_eq!(code, ExitCode::Ok, "{stderr}");
        let conf = fx.confdir().join("main.conf");
        let al = fx.confdir().join("main-allowlist");
        assert!(stdout.contains("wrote starter"), "{stdout}");
        assert!(stdout.contains("(+ "), "{stdout}");
        assert_eq!(fs::read_to_string(&conf).unwrap().lines().count(), 2);
        assert_eq!(fs::read(&al).unwrap(), Vec::<u8>::new());
        for path in [&conf, &al] {
            assert_eq!(
                fs::symlink_metadata(path).unwrap().permissions().mode() & 0o777,
                0o600,
                "{path:?}"
            );
        }
        assert_eq!(
            fs::symlink_metadata(fx.confdir())
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o700
        );
        assert_eq!(
            fx.home.join(".config").metadata().unwrap().uid(),
            effective_uid()
        );
    }

    #[test]
    fn existing_complete_conf_is_left_untouched() {
        let fx = Fixture::new("existing");
        fs::create_dir_all(fx.confdir()).unwrap();
        fs::write(
            fx.confdir().join("main.conf"),
            "profile custom 10.1.0.0/24\n",
        )
        .unwrap();
        fs::write(fx.confdir().join("main-allowlist"), ".live\n").unwrap();
        let (code, stdout, stderr) = fx.run();
        assert_eq!(code, ExitCode::Ok, "{stderr}");
        assert!(
            stdout.contains("conf exists")
                && stdout.contains("leaving conf and allowlist untouched"),
            "{stdout}"
        );
        assert_eq!(
            fs::read_to_string(fx.confdir().join("main.conf")).unwrap(),
            "profile custom 10.1.0.0/24\n"
        );
    }

    #[test]
    fn torn_existing_conf_is_refused_and_never_healed() {
        let fx = Fixture::new("torn");
        fs::create_dir_all(fx.confdir()).unwrap();
        fs::write(
            fx.confdir().join("main.conf"),
            "profile custom 10.1.0.0/24\n",
        )
        .unwrap();
        let (code, _, stderr) = fx.run();
        assert_eq!(code, ExitCode::FailClosed);
        assert!(stderr.contains("torn conf pair; refusing"), "{stderr}");
        assert!(stderr.contains("present:"), "{stderr}");
        assert!(stderr.contains("missing:"), "{stderr}");
        assert!(!fx.confdir().join("main-allowlist").exists());
    }

    #[test]
    fn dangling_halves_are_refused_conf_first_with_quoted_paths() {
        let fx = Fixture::new("dangling");
        fs::create_dir_all(fx.confdir()).unwrap();
        std::os::unix::fs::symlink(
            fx.confdir().join("missing-conf"),
            fx.confdir().join("main.conf"),
        )
        .unwrap();
        std::os::unix::fs::symlink(
            fx.confdir().join("missing-al"),
            fx.confdir().join("main-allowlist"),
        )
        .unwrap();
        let (code, _, stderr) = fx.run();
        assert_eq!(code, ExitCode::FailClosed);
        let conf_pos = stderr.find("destination conf is a symbolic link").unwrap();
        let al_pos = stderr
            .find("destination allowlist is a symbolic link")
            .unwrap();
        assert!(conf_pos < al_pos, "{stderr}");
        assert!(stderr.contains("mv -n -T --"), "{stderr}");
        assert!(
            stderr.contains("the conf pair was not changed."),
            "{stderr}"
        );
        assert!(fs::symlink_metadata(fx.confdir().join("main.conf"))
            .unwrap()
            .file_type()
            .is_symlink());
        assert!(!fx.confdir().join("main.conf").exists());
    }

    #[test]
    fn live_allowlist_is_left_in_place_and_the_conf_is_written() {
        let fx = Fixture::new("live-al");
        fs::create_dir_all(fx.confdir()).unwrap();
        fs::write(fx.root.join("live-allowlist"), ".live.example\n").unwrap();
        std::os::unix::fs::symlink(
            fx.root.join("live-allowlist"),
            fx.confdir().join("main-allowlist"),
        )
        .unwrap();
        let (code, stdout, stderr) = fx.run();
        assert_eq!(code, ExitCode::Ok, "{stderr}");
        assert!(
            stdout.contains("was already present and was left in place"),
            "{stdout}"
        );
        assert_eq!(
            fs::read_to_string(fx.root.join("live-allowlist")).unwrap(),
            ".live.example\n"
        );
        assert!(fx.confdir().join("main.conf").is_file());
    }

    #[test]
    fn sibling_regular_conf_race_is_s5_and_keeps_the_allowlist() {
        let fx = Fixture::new("s5");
        let dest_conf = fx.confdir().join("main.conf");
        AFTER_ALLOWLIST.with(|hook| {
            let dest_conf = dest_conf.clone();
            *hook.borrow_mut() = Some(Box::new(move |_dir: &Path| {
                fs::write(&dest_conf, "profile other 10.5.0.0/24\n").unwrap();
            }));
        });
        let (code, _, stderr) = fx.run();
        assert_eq!(code, ExitCode::FailClosed);
        assert!(
            stderr.contains("destination conf appeared while the starter pair was being written"),
            "{stderr}"
        );
        assert!(
            stderr.contains("was left in place and may have been changed or replaced"),
            "{stderr}"
        );
        assert!(
            stderr.contains("this run did not write the conf."),
            "{stderr}"
        );
        assert_eq!(
            fs::read_to_string(&dest_conf).unwrap(),
            "profile other 10.5.0.0/24\n"
        );
        assert!(fx.confdir().join("main-allowlist").is_file());
    }

    #[test]
    fn allowlist_appearing_as_a_regular_file_is_left_in_place() {
        let fx = Fixture::new("al-race");
        let dest_al = fx.confdir().join("main-allowlist");
        BEFORE_ALLOWLIST.with(|hook| {
            let dest_al = dest_al.clone();
            *hook.borrow_mut() = Some(Box::new(move |_dir: &Path| {
                fs::write(&dest_al, ".racing.example\n").unwrap();
            }));
        });
        let (code, stdout, stderr) = fx.run();
        assert_eq!(code, ExitCode::Ok, "{stderr}");
        assert!(
            stdout.contains("was already present and was left in place"),
            "{stdout}"
        );
        assert_eq!(fs::read_to_string(&dest_al).unwrap(), ".racing.example\n");
        assert!(fx.confdir().join("main.conf").is_file());
    }

    #[test]
    fn allowlist_deleted_after_the_first_look_is_republished() {
        let fx = Fixture::new("al-vanish");
        let dest_al = fx.confdir().join("main-allowlist");
        fs::create_dir_all(fx.confdir()).unwrap();
        fs::write(&dest_al, ".old\n").unwrap();
        AFTER_ALLOWLIST.with(|hook| {
            let dest_al = dest_al.clone();
            *hook.borrow_mut() = Some(Box::new(move |_dir: &Path| {
                fs::remove_file(&dest_al).unwrap();
            }));
        });
        let (code, stdout, stderr) = fx.run();
        assert_eq!(code, ExitCode::Ok, "{stderr}");
        assert!(stdout.contains("(+ "), "{stdout}");
        assert!(dest_al.is_file());
        assert_eq!(fs::read(&dest_al).unwrap(), Vec::<u8>::new());
        assert!(fx.confdir().join("main.conf").is_file());
    }

    #[test]
    fn conf_publish_failure_after_allowlist_keeps_the_allowlist() {
        let fx = Fixture::new("conf-fail");
        CONF_PUBLISH_FAILS.with(|f| f.set(true));
        let (code, _, stderr) = fx.run();
        CONF_PUBLISH_FAILS.with(|f| f.set(false));
        assert_eq!(code, ExitCode::FailClosed);
        assert!(
            stderr.contains("could not write the starter pair as"),
            "{stderr}"
        );
        assert!(
            stderr.contains("was left in place and may have been changed or replaced"),
            "{stderr}"
        );
        assert!(!fx.confdir().join("main.conf").exists());
        assert!(fx.confdir().join("main-allowlist").is_file());
        // A re-run publishes only the conf and reuses the allowlist.
        let (code, stdout, stderr) = fx.run();
        assert_eq!(code, ExitCode::Ok, "{stderr}");
        assert!(stdout.contains("already present"), "{stdout}");
        assert!(fx.confdir().join("main.conf").is_file());
    }

    #[test]
    fn directory_at_the_allowlist_is_left_in_place_and_the_conf_is_written() {
        let fx = Fixture::new("dir-al");
        fs::create_dir_all(fx.confdir().join("main-allowlist")).unwrap();
        fs::write(fx.confdir().join("main-allowlist/marker"), "keep").unwrap();
        let (code, stdout, stderr) = fx.run();
        assert_eq!(code, ExitCode::Ok, "{stderr}");
        assert!(
            stdout.contains("was already present and was left in place"),
            "{stdout}"
        );
        assert!(fx.confdir().join("main-allowlist/marker").is_file());
        assert!(fx.confdir().join("main.conf").is_file());
    }

    #[test]
    fn inner_dangling_allowlist_race_is_s4() {
        let fx = Fixture::new("inner-dangling");
        let dest_al = fx.confdir().join("main-allowlist");
        BEFORE_ALLOWLIST.with(|hook| {
            let dest_al = dest_al.clone();
            *hook.borrow_mut() = Some(Box::new(move |dir: &Path| {
                std::os::unix::fs::symlink(dir.join("missing"), &dest_al).unwrap();
            }));
        });
        let (code, _, stderr) = fx.run();
        assert_eq!(code, ExitCode::FailClosed);
        assert!(
            stderr.contains("destination allowlist is a symbolic link to a missing file"),
            "{stderr}"
        );
        assert!(!fx.confdir().join("main.conf").exists());
        assert!(!fx.confdir().join("main-allowlist").exists());
    }

    #[test]
    fn missing_starter_reports_the_share_tree_fix() {
        let fx = Fixture::new("no-starter");
        fs::remove_file(fx.ctx.examples_dir().join("main.conf")).unwrap();
        let (code, _, stderr) = fx.run();
        assert_eq!(code, ExitCode::FailClosed);
        assert!(
            stderr.contains("no starter conf at") && stderr.contains("reinstall the package"),
            "{stderr}"
        );
    }

    #[test]
    fn lock_contention_fails_closed() {
        let fx = Fixture::new("locked");
        let held = egl_sys::lock::acquire_exclusive_lock_for_account(&fx.ctx.account, 0)
            .expect("hold the lock");
        let (code, _, stderr) = fx.run();
        assert_eq!(code, ExitCode::FailClosed);
        assert!(
            stderr.contains("another egresslock command is running"),
            "{stderr}"
        );
        drop(held);
        assert!(!fx.confdir().join("main.conf").exists());
    }
}
