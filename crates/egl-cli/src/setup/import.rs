//! `egresslock-setup import` — the pair writer (EGL-691 D3 /
//! EGL-328/366/381/418).
//!
//! Exact parity with `egresslock-setup:2324-2654`:
//! source/gateway pre-checks -> exclusive account lock -> destination
//! classification -> account-owned staging at `0600` -> validation as
//! the account (a private `CLONE_NEWNS` bind mount in root mode, a
//! temporary symlink home in the kit hook) -> pre-commit
//! re-classification -> allowlist-first atomic commit with backup and
//! rollback. Nothing is ever copied onto the live destination, no
//! symlink or directory is absorbed, and a failed restore preserves
//! the backup directory.

use std::fs;
use std::io::{self, Write};
use std::os::unix::fs::DirBuilderExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use egl_model::diag::ExitCode;
use egl_sys::fs::{create_dir_0700_for_account, fsync_dir, write_new_file_0600_for_account};
use egl_sys::process::{
    account_can_read, effective_uid, AccountExec, AccountIdentity, MountOverlay,
};

use super::{acquire_writer_lock, bash_printf_q, ensure_account_confdir_0700, SetupContext};

// Test-only: force the account-readability gate to refuse even when
// the importing process can read the source. The production shape
// (root `setup` acting for an account that cannot read the source)
// cannot be built as a non-root test, and the later `fs::read` would
// mask the same refusal.
#[cfg(test)]
thread_local! {
    static FORCE_UNREADABLE_SOURCE: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

fn source_readability_override() -> bool {
    #[cfg(test)]
    {
        FORCE_UNREADABLE_SOURCE.with(std::cell::Cell::get)
    }
    #[cfg(not(test))]
    {
        false
    }
}

/// One `import` request (the CLI parser resolves the paths; this
/// module owns every write).
#[derive(Clone, Debug)]
pub struct ImportRequest<'a> {
    /// The account/prefix/share/lock context.
    pub ctx: &'a SetupContext,
    /// `--from`: the absolute source conf path.
    pub source_conf: &'a Path,
    /// `--allowlist`: the optional explicit allowlist override.
    pub allowlist_source: Option<&'a Path>,
    /// `--force`: replace a differing or torn regular destination pair.
    pub force: bool,
}

/// The writer outcome; `profile` is the source conf's profile (EGL-333
/// names it in the post-`init` next-steps block).
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct ImportOutcome {
    /// `0` success / `1` refusal / `2` usage.
    pub exit: ExitCode,
    /// The profile the source declared, once it parsed.
    pub profile: Option<String>,
}

impl ImportOutcome {
    fn fail() -> Self {
        Self {
            exit: ExitCode::FailClosed,
            profile: None,
        }
    }
}

/// The per-half destination shape (`dest_half_kind`, EGL-418).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum HalfKind {
    Absent,
    Regular,
    Symlink,
    Directory,
    Special,
}

impl HalfKind {
    fn is_regular_or_absent(self) -> bool {
        matches!(self, Self::Regular | Self::Absent)
    }

    fn what(self) -> &'static str {
        match self {
            Self::Directory => "a directory",
            Self::Symlink => "a symbolic link",
            _ => "not a regular file",
        }
    }
}

/// The pair state one run must classify once (before staging) and
/// again immediately before commit.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
struct DestState {
    conf: HalfKind,
    allowlist: HalfKind,
}

impl DestState {
    fn conf_exists(self) -> bool {
        self.conf == HalfKind::Regular
    }

    fn allowlist_exists(self) -> bool {
        self.allowlist == HalfKind::Regular
    }
}

/// `import_pair` (`egresslock-setup:2324-2654`).
///
/// # Errors
/// Only an output-sink failure; every policy/OS refusal is a returned
/// [`ExitCode::FailClosed`] after the exact diagnostic.
pub fn import_pair(
    request: &ImportRequest<'_>,
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
) -> io::Result<ImportOutcome> {
    let ctx = request.ctx;
    let account = &ctx.account;
    let src_conf = request.source_conf;

    // --- source checks (before the lock; no confdir mutation) ---
    if src_conf.as_os_str().is_empty() {
        writeln!(stderr, "egresslock-setup: import: --from is required")?;
        return Ok(ImportOutcome {
            exit: ExitCode::Usage,
            profile: None,
        });
    }
    if !src_conf.is_file() {
        writeln!(
            stderr,
            "egresslock-setup: import: conf not found: {}",
            src_conf.display()
        )?;
        return Ok(ImportOutcome::fail());
    }
    if !account_can_read(src_conf, account) || source_readability_override() {
        writeln!(
            stderr,
            "egresslock-setup: import: account {} cannot read {} (owner/permissions?)",
            account.name,
            src_conf.display()
        )?;
        return Ok(ImportOutcome::fail());
    }

    // --- one scan for the profile and gateway directives ---
    let source_text = match fs::read(src_conf) {
        Ok(bytes) => String::from_utf8_lossy(&bytes).into_owned(),
        Err(_) => {
            writeln!(
                stderr,
                "egresslock-setup: import: account {} cannot read {} (owner/permissions?)",
                account.name,
                src_conf.display()
            )?;
            return Ok(ImportOutcome::fail());
        }
    };
    let (src_profile, gateway_line) = scan_source(&source_text);
    let Some(profile) = src_profile.filter(|name| valid_profile_name(name)) else {
        writeln!(
            stderr,
            "egresslock-setup: import: cannot determine a valid profile from {} \
             (expected a 'profile NAME' line with [a-z0-9][a-z0-9-]*)",
            src_conf.display()
        )?;
        return Ok(ImportOutcome::fail());
    };
    if profile == "all" {
        writeln!(
            stderr,
            "egresslock-setup: import: profile name 'all' is reserved (the word is used by \
             'egresslock teardown all'); choose another name ({})",
            src_conf.display()
        )?;
        return Ok(ImportOutcome::fail());
    }
    if profile == "v6deny" {
        writeln!(
            stderr,
            "egresslock-setup: import: profile name 'v6deny' is reserved (the name derives the \
             shared IPv6-deny chain 'p_v6deny'); choose another name ({})",
            src_conf.display()
        )?;
        return Ok(ImportOutcome::fail());
    }

    let dest_conf = ctx.confdir.join(format!("{profile}.conf"));
    let allowlist_name = format!("{profile}-allowlist");
    let dest_al = ctx.confdir.join(&allowlist_name);

    // --- gateway pair pre-checks ---
    let mut check_al = false;
    let mut src_al: Option<PathBuf> = None;
    if let Some(gateway) = gateway_line {
        let fields: Vec<&str> = gateway.split_whitespace().collect();
        let al_name = fields.get(3).copied().unwrap_or("");
        if al_name != allowlist_name {
            writeln!(
                stderr,
                "egresslock-setup: import: gateway allowlist must be '{allowlist_name}' \
                 (the pair next to the conf), got '{al_name}' ({})",
                src_conf.display()
            )?;
            writeln!(
                stderr,
                "  fix: edit the gateway line in {} to name '{allowlist_name}'",
                src_conf.display()
            )?;
            writeln!(
                stderr,
                "       first compare the named file with '{}': copy the entries you intend and \
                 merge into an existing file; if the named file is shared, outside the confdir, \
                 or still used by another conf, keep it in place and copy — do not move or \
                 overwrite it",
                src_conf
                    .parent()
                    .unwrap_or_else(|| Path::new("."))
                    .join(&allowlist_name)
                    .display()
            )?;
            return Ok(ImportOutcome::fail());
        }
        check_al = true;
        let resolved = match request.allowlist_source {
            Some(explicit) => explicit.to_path_buf(),
            None => src_conf
                .parent()
                .unwrap_or_else(|| Path::new("."))
                .join(&allowlist_name),
        };
        if !resolved.is_file() {
            writeln!(
                stderr,
                "egresslock-setup: import: allowlist not found: {} (the conf's gateway line \
                 names '{al_name}'; expected next to --from)",
                resolved.display()
            )?;
            return Ok(ImportOutcome::fail());
        }
        if !account_can_read(&resolved, account) {
            writeln!(
                stderr,
                "egresslock-setup: import: account {} cannot read {} (owner/permissions?)",
                account.name,
                resolved.display()
            )?;
            return Ok(ImportOutcome::fail());
        }
        src_al = Some(resolved);
    } else if request.allowlist_source.is_some() {
        writeln!(
            stderr,
            "egresslock-setup: import: --allowlist was passed but {} has no gateway line to \
             reference it",
            src_conf.display()
        )?;
        return Ok(ImportOutcome::fail());
    }

    // --- EGL-316: serialized writer ---
    let _guard = match acquire_writer_lock(ctx, stderr)? {
        Ok(guard) => guard,
        Err(code) => {
            return Ok(ImportOutcome {
                exit: code,
                profile: Some(profile),
            })
        }
    };

    // --- files-in-place: `--from` is already the destination ---
    if src_conf == dest_conf {
        return files_in_place(
            ctx, stdout, stderr, &dest_conf, &dest_al, &profile, check_al,
        );
    }

    // --- pre-stage destination classification ---
    let state = DestState {
        conf: dest_half_kind(&dest_conf),
        allowlist: if check_al {
            dest_half_kind(&dest_al)
        } else {
            HalfKind::Absent
        },
    };
    let mut bad = false;
    if !state.conf.is_regular_or_absent() {
        refuse_nonregular(stderr, "conf", &dest_conf, state.conf)?;
        bad = true;
    }
    if check_al && !state.allowlist.is_regular_or_absent() {
        refuse_nonregular(stderr, "allowlist", &dest_al, state.allowlist)?;
        bad = true;
    }
    if bad {
        return Ok(ImportOutcome {
            exit: ExitCode::FailClosed,
            profile: Some(profile),
        });
    }

    let conf_same = state.conf_exists() && same_bytes(src_conf, &dest_conf);
    let al_same = check_al
        && state.allowlist_exists()
        && src_al
            .as_deref()
            .is_some_and(|src| same_bytes(src, &dest_al));

    if !request.force {
        if check_al {
            if state.conf_exists() && state.allowlist_exists() && conf_same && al_same {
                if !validate_live_pair(ctx, &profile, true, src_conf, &dest_conf, stderr)? {
                    return Ok(ImportOutcome {
                        exit: ExitCode::FailClosed,
                        profile: Some(profile),
                    });
                }
                writeln!(
                    stdout,
                    "egresslock-setup: import: unchanged ({} and {} already match)",
                    dest_conf.display(),
                    dest_al.display()
                )?;
                return Ok(ImportOutcome {
                    exit: ExitCode::Ok,
                    profile: Some(profile),
                });
            }
            if state.conf_exists() && !state.allowlist_exists() {
                writeln!(
                    stderr,
                    "egresslock-setup: import: refusing: destination pair is torn: present {}, \
                     missing {}",
                    dest_conf.display(),
                    dest_al.display()
                )?;
                writeln!(
                    stderr,
                    "  fix: re-run with --force to replace the whole pair (both halves must be \
                     regular files), or restore the missing half first"
                )?;
                return Ok(ImportOutcome {
                    exit: ExitCode::FailClosed,
                    profile: Some(profile),
                });
            }
            if !state.conf_exists() && state.allowlist_exists() {
                writeln!(
                    stderr,
                    "egresslock-setup: import: refusing: destination pair is torn: missing {}, \
                     present {}",
                    dest_conf.display(),
                    dest_al.display()
                )?;
                writeln!(
                    stderr,
                    "  fix: re-run with --force to replace the whole pair (both halves must be \
                     regular files), or move the stray allowlist aside"
                )?;
                return Ok(ImportOutcome {
                    exit: ExitCode::FailClosed,
                    profile: Some(profile),
                });
            }
            if state.conf_exists() && !conf_same {
                writeln!(
                    stderr,
                    "egresslock-setup: import: refusing: destination conf differs: {}",
                    dest_conf.display()
                )?;
                writeln!(
                    stderr,
                    "  fix: re-run with --force to replace the whole pair (both destination \
                     halves must be regular files), or move the destination pair aside"
                )?;
                return Ok(ImportOutcome {
                    exit: ExitCode::FailClosed,
                    profile: Some(profile),
                });
            }
            if state.conf_exists() && state.allowlist_exists() && !al_same {
                writeln!(
                    stderr,
                    "egresslock-setup: import: refusing: destination allowlist differs: {}",
                    dest_al.display()
                )?;
                writeln!(
                    stderr,
                    "  fix: re-run with --force to replace the whole pair (both destination \
                     halves must be regular files), or move the destination pair aside"
                )?;
                return Ok(ImportOutcome {
                    exit: ExitCode::FailClosed,
                    profile: Some(profile),
                });
            }
        } else if state.conf_exists() {
            if conf_same {
                if !validate_live_pair(ctx, &profile, false, src_conf, &dest_conf, stderr)? {
                    return Ok(ImportOutcome {
                        exit: ExitCode::FailClosed,
                        profile: Some(profile),
                    });
                }
                writeln!(
                    stdout,
                    "egresslock-setup: import: unchanged ({} already matches)",
                    dest_conf.display()
                )?;
                return Ok(ImportOutcome {
                    exit: ExitCode::Ok,
                    profile: Some(profile),
                });
            }
            writeln!(
                stderr,
                "egresslock-setup: import: refusing: destination conf differs: {}",
                dest_conf.display()
            )?;
            writeln!(
                stderr,
                "  fix: re-run with --force to replace it (the destination conf must be a \
                 regular file), or move the destination conf aside"
            )?;
            return Ok(ImportOutcome {
                exit: ExitCode::FailClosed,
                profile: Some(profile),
            });
        }
    }

    // --- account-owned staging ---
    if let Err(e) = ensure_account_confdir_0700(ctx) {
        writeln!(
            stderr,
            "egresslock-setup: import: cannot create {} as {} ({e})",
            ctx.confdir.display(),
            account.name
        )?;
        return Ok(ImportOutcome {
            exit: ExitCode::FailClosed,
            profile: Some(profile),
        });
    }
    let stage = match make_private_dir(&ctx.confdir, ".import.", &ctx.account) {
        Ok(path) => path,
        Err(_) => {
            writeln!(
                stderr,
                "egresslock-setup: import: cannot create a staging directory in {}",
                ctx.confdir.display()
            )?;
            return Ok(ImportOutcome {
                exit: ExitCode::FailClosed,
                profile: Some(profile),
            });
        }
    };
    let stage_conf = stage.join(format!("{profile}.conf"));
    let stage_al = stage.join(&allowlist_name);
    let staged_bytes = read_bytes(src_conf).and_then(|conf| {
        let al = if check_al {
            Some(read_bytes(src_al.as_deref().expect("resolved allowlist"))?)
        } else {
            None
        };
        Ok((conf, al))
    });
    let (conf_bytes, al_bytes) = match staged_bytes {
        Ok(pair) => pair,
        Err(_) => {
            import_cleanup(&stage, CleanupOutcome::Unchanged, &[], stderr)?;
            writeln!(
                stderr,
                "egresslock-setup: import: could not stage the pair as {}",
                account.name
            )?;
            return Ok(ImportOutcome {
                exit: ExitCode::FailClosed,
                profile: Some(profile),
            });
        }
    };
    // `write_new_file_0600_for_account` already pins mode/owner on its
    // own exclusive descriptor; no post-write path reopen is needed
    // (EGL-691 F14).
    let staged =
        write_new_file_0600_for_account(&stage_conf, &conf_bytes, account.uid, account.gid)
            .and_then(|()| match (&al_bytes, &src_al) {
                (Some(bytes), Some(_)) => {
                    write_new_file_0600_for_account(&stage_al, bytes, account.uid, account.gid)
                }
                _ => Ok(()),
            });
    if staged.is_err() {
        import_cleanup(
            &stage,
            CleanupOutcome::Unchanged,
            &stage_known_names(&profile, check_al),
            stderr,
        )?;
        writeln!(
            stderr,
            "egresslock-setup: import: could not stage the pair as {}",
            account.name
        )?;
        return Ok(ImportOutcome {
            exit: ExitCode::FailClosed,
            profile: Some(profile),
        });
    }
    #[cfg(test)]
    run_after_stage_hook(&ctx.confdir);

    // --- staged validation ---
    let validation = match validate_staged_pair(
        ctx,
        stderr,
        &stage,
        &profile,
        check_al,
        src_conf,
        src_al.as_deref(),
    ) {
        Ok(result) => result,
        Err(err) => {
            import_cleanup(
                &stage,
                CleanupOutcome::Unchanged,
                &stage_known_names(&profile, check_al),
                stderr,
            )?;
            return Err(err);
        }
    };
    if !validation {
        import_cleanup(
            &stage,
            CleanupOutcome::Unchanged,
            &stage_known_names(&profile, check_al),
            stderr,
        )?;
        return Ok(ImportOutcome {
            exit: ExitCode::FailClosed,
            profile: Some(profile),
        });
    }

    // --- EGL-418-D3: re-classify immediately before commit ---
    let now = DestState {
        conf: dest_half_kind(&dest_conf),
        allowlist: if check_al {
            dest_half_kind(&dest_al)
        } else {
            HalfKind::Absent
        },
    };
    let mut bad = false;
    if request.force {
        if !now.conf.is_regular_or_absent() {
            refuse_changed(stderr, "conf", &dest_conf, now.conf)?;
            bad = true;
        }
        if check_al && !now.allowlist.is_regular_or_absent() {
            refuse_changed(stderr, "allowlist", &dest_al, now.allowlist)?;
            bad = true;
        }
    } else {
        if now.conf != HalfKind::Absent {
            refuse_appeared(stderr, "conf", &dest_conf)?;
            bad = true;
        }
        if check_al && now.allowlist != HalfKind::Absent {
            refuse_appeared(stderr, "allowlist", &dest_al)?;
            bad = true;
        }
    }
    if bad {
        import_cleanup(
            &stage,
            CleanupOutcome::Unchanged,
            &stage_known_names(&profile, check_al),
            stderr,
        )?;
        return Ok(ImportOutcome {
            exit: ExitCode::FailClosed,
            profile: Some(profile),
        });
    }

    // --- backup & atomic commit (allowlist first, conf last) ---
    commit_pair(
        ctx,
        stdout,
        stderr,
        &profile,
        &stage_conf,
        &stage_al,
        &dest_conf,
        &dest_al,
        check_al,
        now,
        &stage,
    )
}

/// The files-in-place branch (`egresslock-setup:2423-2453`).
#[allow(clippy::too_many_arguments)]
fn files_in_place(
    ctx: &SetupContext,
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
    dest_conf: &Path,
    dest_al: &Path,
    profile: &str,
    check_al: bool,
) -> io::Result<ImportOutcome> {
    let fail = || ImportOutcome {
        exit: ExitCode::FailClosed,
        profile: Some(profile.to_owned()),
    };
    if check_al && !dest_al.is_file() {
        writeln!(
            stderr,
            "egresslock-setup: import: refusing: destination pair is torn (source --from is the \
             destination): present {}, missing {}",
            dest_conf.display(),
            dest_al.display()
        )?;
        writeln!(
            stderr,
            "  fix: create the missing allowlist at {} as {} (an empty file is the valid \
             deny-all starter), then re-run this import; nothing was changed.",
            dest_al.display(),
            ctx.account.name
        )?;
        return Ok(fail());
    }
    let network = run_engine(ctx, &["network", profile], None)?;
    if !network.success() {
        writeln!(
            stderr,
            "egresslock-setup: import: conf failed validation in place: {}",
            dest_conf.display()
        )?;
        relay_indented(stderr, &network.stderr)?;
        writeln!(
            stderr,
            "  fix: correct the conf at {} (the --from source is also the destination), then \
             re-run this import; nothing was changed.",
            dest_conf.display()
        )?;
        return Ok(fail());
    }
    if check_al {
        let allowlist = run_engine(ctx, &["allowlist", profile], None)?;
        if !allowlist.success() {
            writeln!(
                stderr,
                "egresslock-setup: import: allowlist failed validation in place: {}",
                dest_al.display()
            )?;
            relay_indented(stderr, &allowlist.stderr)?;
            writeln!(
                stderr,
                "  fix: correct the allowlist at {} (the --from source is also the destination), \
                 then re-run this import; nothing was changed.",
                dest_al.display()
            )?;
            return Ok(fail());
        }
    }
    writeln!(
        stdout,
        "egresslock-setup: import: unchanged ({}; source is the destination)",
        dest_conf.display()
    )?;
    Ok(ImportOutcome {
        exit: ExitCode::Ok,
        profile: Some(profile.to_owned()),
    })
}

/// Validate the live destination pair without touching it
/// (`validate_live_pair`, EGL-366 F3).
fn validate_live_pair(
    ctx: &SetupContext,
    profile: &str,
    check_al: bool,
    src_conf: &Path,
    dest_conf: &Path,
    stderr: &mut dyn Write,
) -> io::Result<bool> {
    let network = run_engine(ctx, &["network", profile], None)?;
    if !network.success() {
        writeln!(
            stderr,
            "egresslock-setup: import: destination pair failed validation: {}",
            dest_conf.display()
        )?;
        relay_indented(stderr, &network.stderr)?;
        writeln!(
            stderr,
            "  fix: edit the source conf {} (and the allowlist next to it), then re-run this \
             import with --force; the destination was not changed.",
            src_conf.display()
        )?;
        return Ok(false);
    }
    if check_al {
        let allowlist = run_engine(ctx, &["allowlist", profile], None)?;
        if !allowlist.success() {
            writeln!(
                stderr,
                "egresslock-setup: import: destination pair failed validation: {}",
                dest_conf.display()
            )?;
            relay_indented(stderr, &allowlist.stderr)?;
            writeln!(
                stderr,
                "  fix: edit the source conf {} (and the allowlist next to it), then re-run this \
                 import with --force; the destination was not changed.",
                src_conf.display()
            )?;
            return Ok(false);
        }
    }
    Ok(true)
}

/// The staged-pair validation (EGL-418 / EGL-366 F4).
#[allow(clippy::too_many_arguments)]
fn validate_staged_pair(
    ctx: &SetupContext,
    stderr: &mut dyn Write,
    stage: &Path,
    profile: &str,
    check_al: bool,
    src_conf: &Path,
    src_al: Option<&Path>,
) -> io::Result<bool> {
    let mut result = ValidationResult::default();
    if using_root_mount() {
        let overlay = MountOverlay {
            stage: stage.to_path_buf(),
            target: ctx.confdir.clone(),
        };
        result.shown_prefix = Some(ctx.confdir.clone());
        let network = run_engine(ctx, &["network", profile], Some(&overlay))?;
        if network.sentinel_mount() {
            result.stderr =
                "egresslock-setup: import: cannot validate the staged pair: mount namespaces \
                 are unavailable on this host (unshare -m failed); refusing to touch the \
                 destination\n"
                    .as_bytes()
                    .to_vec();
            result.rc = Some(1);
            result.mount_unavailable = true;
        } else {
            let network_ok = network.success();
            result.rc = network.code;
            result.stderr = network.stderr;
            if network_ok && check_al {
                let allowlist = run_engine(ctx, &["allowlist", profile], Some(&overlay))?;
                result.rc = allowlist.code;
                result.stderr.extend_from_slice(&allowlist.stderr);
            }
        }
    } else {
        let Some(home) = make_validation_home(stage)? else {
            return Ok(false);
        };
        result.shown_prefix = Some(home.join(".config/egresslock"));
        let network = run_engine_with_home(ctx, &["network", profile], &home)?;
        let network_ok = network.success();
        result.rc = network.code;
        result.stderr = network.stderr;
        if network_ok && check_al {
            let allowlist = run_engine_with_home(ctx, &["allowlist", profile], &home)?;
            result.rc = allowlist.code;
            result.stderr.extend_from_slice(&allowlist.stderr);
        }
        cleanup_validation_home(&home, &mut result.leftover)?;
    }

    if result.mount_unavailable {
        // The exact frozen diagnostic is printed below (header-free).
        let text = String::from_utf8_lossy(&result.stderr).into_owned();
        for line in text.lines() {
            writeln!(stderr, "{line}")?;
        }
        return Ok(false);
    }
    if !result.success() {
        writeln!(
            stderr,
            "egresslock-setup: import: staged pair failed validation as {}:",
            ctx.account.name
        )?;
        let shown_prefix = result.shown_prefix.clone().unwrap_or_default();
        for line in String::from_utf8_lossy(&result.stderr).lines() {
            if line.starts_with("  fix: ") || line.starts_with("       (") {
                continue;
            }
            let relayed = relay_source_paths(line, &shown_prefix, stage, profile, src_conf, src_al);
            writeln!(stderr, "  {relayed}")?;
        }
        writeln!(
            stderr,
            "  fix: edit the source conf {} (and the allowlist next to it), then re-run this \
             import; the destination was not changed.",
            src_conf.display()
        )?;
        for leftover in &result.leftover {
            writeln!(
                stderr,
                "egresslock-setup: import: leftover not empty: {leftover}"
            )?;
            writeln!(
                stderr,
                "  inspect it, then remove it; the destination was not changed"
            )?;
        }
        return Ok(false);
    }
    for leftover in &result.leftover {
        writeln!(
            stderr,
            "egresslock-setup: import: leftover not empty: {leftover}"
        )?;
        writeln!(
            stderr,
            "  inspect it, then remove it; the destination was not changed"
        )?;
    }
    Ok(true)
}

/// The staged validation output, kept separate so the mount-unavailable
/// sentinel can take the exact dedicated diagnostic path.
#[derive(Default)]
struct ValidationResult {
    rc: Option<i32>,
    stderr: Vec<u8>,
    shown_prefix: Option<PathBuf>,
    leftover: Vec<String>,
    mount_unavailable: bool,
}

impl ValidationResult {
    fn success(&self) -> bool {
        self.rc == Some(0)
    }
}

/// A root-mode validation always uses the mount overlay (EGL-691 F13:
/// `euid == 0` is unconditional, matching the frozen
/// `egresslock-setup:2239` root check — the kit hook can never make
/// root skip `CLONE_NEWNS`).
fn using_root_mount() -> bool {
    effective_uid() == 0
}

/// One engine run result (`spawn` errors become a non-zero rc with the
/// OS text as the only stderr line).
struct EngineRun {
    code: Option<i32>,
    stderr: Vec<u8>,
}

impl EngineRun {
    fn success(&self) -> bool {
        self.code == Some(0)
    }

    fn sentinel_mount(&self) -> bool {
        self.code == Some(125)
    }
}

fn run_engine(
    ctx: &SetupContext,
    args: &[&str],
    overlay: Option<&MountOverlay>,
) -> io::Result<EngineRun> {
    let mut cmd = Command::new(ctx.prefix.join("egresslock"));
    cmd.args(args);
    cmd.stdout(Stdio::null());
    let exec = AccountExec::new(ctx.account.clone(), ctx.non_root_test_mode);
    if let Err(e) = exec.configure(&mut cmd, overlay) {
        return Ok(EngineRun {
            code: Some(1),
            stderr: format!("Error: {e}\n").into_bytes(),
        });
    }
    run_command(cmd)
}

/// The kit-hook validation run: a throwaway passwd home whose
/// `.config/egresslock` symlinks the staged directory (EGL-418).
fn run_engine_with_home(ctx: &SetupContext, args: &[&str], home: &Path) -> io::Result<EngineRun> {
    let mut cmd = Command::new(ctx.prefix.join("egresslock"));
    cmd.args(args);
    cmd.stdout(Stdio::null());
    let exec = AccountExec::new(ctx.account.clone(), true);
    if let Err(e) = exec.configure(&mut cmd, None) {
        return Ok(EngineRun {
            code: Some(1),
            stderr: format!("Error: {e}\n").into_bytes(),
        });
    }
    // `ARCMOCK_PASSWD_HOME` is the validation home; `HOME` stays the
    // account home, exactly like the frozen `env ARCMOCK_PASSWD_HOME
    // "$sh" HOME "$home"` invocation.
    cmd.env("ARCMOCK_PASSWD_HOME", home);
    run_command(cmd)
}

fn run_command(mut cmd: Command) -> io::Result<EngineRun> {
    // Test builds only: a sibling test thread's fork can briefly clone
    // an open write descriptor onto a freshly written mock engine
    // (`$prefix/egresslock`), and `execve` then fails `ETXTBSY` until
    // that child reaches its own `execve` (the EGL-683 class; the
    // integration harness retries the same window). The shipped binary
    // keeps the frozen fail-closed behavior.
    #[cfg(test)]
    {
        for _ in 0..50 {
            match cmd.output() {
                Err(e) if e.raw_os_error() == Some(26) => {
                    std::thread::sleep(std::time::Duration::from_millis(2));
                }
                result => return engine_run(result),
            }
        }
    }
    engine_run(cmd.output())
}

fn engine_run(result: io::Result<std::process::Output>) -> io::Result<EngineRun> {
    match result {
        Ok(output) => Ok(EngineRun {
            code: output.status.code(),
            stderr: output.stderr,
        }),
        Err(e) => Ok(EngineRun {
            code: Some(1),
            stderr: format!("Error: cannot run the engine: {e}\n").into_bytes(),
        }),
    }
}

/// Create the non-root validation home: `<tmp>/<rand>`, `.config`
/// `0700`, and `.config/egresslock` -> `stage`.
fn make_validation_home(stage: &Path) -> io::Result<Option<PathBuf>> {
    for _ in 0..8 {
        let suffix = match egl_sys::fs::random_suffix_12() {
            Ok(suffix) => String::from_utf8_lossy(&suffix).into_owned(),
            Err(_) => return Ok(None),
        };
        let home = std::env::temp_dir().join(format!(".egresslock-import-{suffix}"));
        match fs::DirBuilder::new().mode(0o700).create(&home) {
            Ok(()) => {
                let config = home.join(".config");
                fs::DirBuilder::new().mode(0o700).create(&config)?;
                std::os::unix::fs::symlink(stage, config.join("egresslock"))?;
                return Ok(Some(home));
            }
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(_) => return Ok(None),
        }
    }
    Ok(None)
}

/// Non-recursive validation-home cleanup (`EGL-418`, `:2223-2233`).
fn cleanup_validation_home(home: &Path, leftover: &mut Vec<String>) -> io::Result<()> {
    let _ = fs::remove_file(home.join(".config/egresslock"));
    let _ = fs::remove_dir(home.join(".config"));
    if fs::remove_dir(home).is_err() {
        leftover.push(home.display().to_string());
    }
    Ok(())
}

/// `relay_source_paths` (EGL-366 F1): single-pass longest-token-first
/// replacement, so an inserted source path is never rewritten twice.
fn relay_source_paths(
    line: &str,
    shown_prefix: &Path,
    stage: &Path,
    profile: &str,
    src_conf: &Path,
    src_al: Option<&Path>,
) -> String {
    let src_dir = src_conf.parent().unwrap_or_else(|| Path::new("."));
    let mut tokens: Vec<String> = Vec::new();
    let mut values: Vec<String> = Vec::new();
    if !stage.as_os_str().is_empty() {
        push_pair(
            &mut tokens,
            &mut values,
            stage.join(format!("{profile}.conf")),
            src_conf.to_path_buf(),
        );
        if let Some(al) = src_al {
            push_pair(
                &mut tokens,
                &mut values,
                stage.join(format!("{profile}-allowlist")),
                al.to_path_buf(),
            );
        }
    }
    if !shown_prefix.as_os_str().is_empty() {
        push_pair(
            &mut tokens,
            &mut values,
            shown_prefix.join(format!("{profile}.conf")),
            src_conf.to_path_buf(),
        );
        if let Some(al) = src_al {
            push_pair(
                &mut tokens,
                &mut values,
                shown_prefix.join(format!("{profile}-allowlist")),
                al.to_path_buf(),
            );
        }
    }
    tokens.push(src_conf.display().to_string());
    values.push(src_conf.display().to_string());
    if let Some(al) = src_al {
        tokens.push(al.display().to_string());
        values.push(al.display().to_string());
    }
    if !stage.as_os_str().is_empty() {
        push_pair(&mut tokens, &mut values, stage.join(""), src_dir.join(""));
    }
    if !shown_prefix.as_os_str().is_empty() {
        push_pair(
            &mut tokens,
            &mut values,
            shown_prefix.join(""),
            src_dir.join(""),
        );
    }

    let mut relayed = line.to_owned();
    for (index, token) in tokens.iter().enumerate() {
        if token.is_empty() {
            continue;
        }
        let placeholder = format!("\u{1f}EGL366M{index}\u{1e}");
        relayed = relayed.replace(token, &placeholder);
    }
    for (index, value) in values.iter().enumerate() {
        if tokens[index].is_empty() {
            continue;
        }
        let placeholder = format!("\u{1f}EGL366M{index}\u{1e}");
        relayed = relayed.replace(&placeholder, value);
    }
    relayed
}

fn push_pair(tokens: &mut Vec<String>, values: &mut Vec<String>, token: PathBuf, value: PathBuf) {
    tokens.push(token.display().to_string());
    values.push(value.display().to_string());
}

/// Indent every engine stderr line with two spaces (the frozen
/// `sed 's/^/  /'` relay, including its blank-line behavior).
fn relay_indented(stderr: &mut dyn Write, engine_stderr: &[u8]) -> io::Result<()> {
    let text = String::from_utf8_lossy(engine_stderr);
    if text.is_empty() {
        return Ok(());
    }
    for line in text.lines() {
        writeln!(stderr, "  {line}")?;
    }
    Ok(())
}

/// The backup + commit + rollback state machine
/// (`egresslock-setup:2558-2653`).
#[allow(clippy::too_many_arguments)]
fn commit_pair(
    ctx: &SetupContext,
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
    profile: &str,
    stage_conf: &Path,
    stage_al: &Path,
    dest_conf: &Path,
    dest_al: &Path,
    check_al: bool,
    now: DestState,
    stage: &Path,
) -> io::Result<ImportOutcome> {
    let account = &ctx.account;
    let stage_known = stage_known_names(profile, check_al);
    let fail = || ImportOutcome {
        exit: ExitCode::FailClosed,
        profile: Some(profile.to_owned()),
    };
    let backup = match make_private_dir(&ctx.confdir, ".import-backup.", account) {
        Ok(path) => path,
        Err(_) => {
            import_cleanup(stage, CleanupOutcome::Unchanged, &stage_known, stderr)?;
            writeln!(
                stderr,
                "egresslock-setup: import: cannot create a backup directory in {}",
                ctx.confdir.display()
            )?;
            return Ok(fail());
        }
    };
    let backup_conf = backup.join("conf");
    let backup_al = backup.join("allowlist");
    let mut had_conf = false;
    let mut had_al = false;

    if now.conf == HalfKind::Regular {
        match rename_or_fault(
            stage_fault(CommitFault::BackupConf),
            dest_conf,
            &backup_conf,
        ) {
            Ok(()) => had_conf = true,
            Err(_) => {
                import_cleanup(
                    &backup,
                    CleanupOutcome::Unchanged,
                    &["conf".to_owned(), "allowlist".to_owned()],
                    stderr,
                )?;
                import_cleanup(stage, CleanupOutcome::Unchanged, &stage_known, stderr)?;
                writeln!(
                    stderr,
                    "egresslock-setup: import: could not set the destination conf aside; \
                     nothing changed"
                )?;
                return Ok(fail());
            }
        }
    }
    if check_al && now.allowlist == HalfKind::Regular {
        match rename_or_fault(
            stage_fault(CommitFault::BackupAllowlist),
            dest_al,
            &backup_al,
        ) {
            Ok(()) => had_al = true,
            Err(_) => {
                if had_conf && !rename_or_fault(false, &backup_conf, dest_conf).is_ok() {
                    import_cleanup(stage, CleanupOutcome::Unchanged, &stage_known, stderr)?;
                    writeln!(
                        stderr,
                        "egresslock-setup: import: could not restore {}; the pre-run bytes are \
                         preserved in {}",
                        dest_conf.display(),
                        backup.display()
                    )?;
                    writeln!(
                        stderr,
                        "  fix: move {}/conf back to {}",
                        backup.display(),
                        dest_conf.display()
                    )?;
                    return Ok(fail());
                }
                import_cleanup(
                    &backup,
                    CleanupOutcome::Unchanged,
                    &["conf".to_owned(), "allowlist".to_owned()],
                    stderr,
                )?;
                import_cleanup(stage, CleanupOutcome::Unchanged, &stage_known, stderr)?;
                writeln!(
                    stderr,
                    "egresslock-setup: import: could not set the destination allowlist aside; \
                     nothing changed"
                )?;
                return Ok(fail());
            }
        }
    }

    let mut new_al = false;
    let mut new_conf = false;
    let mut rc = 0;
    if check_al {
        if rename_or_fault(stage_fault(CommitFault::CommitAllowlist), stage_al, dest_al).is_ok() {
            new_al = true;
        } else {
            rc = 1;
        }
    }
    if rc == 0 {
        if rename_or_fault(stage_fault(CommitFault::CommitConf), stage_conf, dest_conf).is_ok() {
            new_conf = true;
        } else {
            rc = 1;
        }
    }
    if rc == 0 && fsync_dir(&ctx.confdir).is_err() {
        rc = 1;
    }
    if rc != 0 {
        let mut restore_failed = false;
        if new_conf && fs::remove_file(dest_conf).is_err() {
            restore_failed = true;
        }
        if had_conf
            && rename_or_fault(
                stage_fault(CommitFault::RestoreConf),
                &backup_conf,
                dest_conf,
            )
            .is_err()
        {
            restore_failed = true;
        }
        if new_al && fs::remove_file(dest_al).is_err() {
            restore_failed = true;
        }
        if had_al
            && rename_or_fault(
                stage_fault(CommitFault::RestoreAllowlist),
                &backup_al,
                dest_al,
            )
            .is_err()
        {
            restore_failed = true;
        }
        if restore_failed {
            import_cleanup(stage, CleanupOutcome::Unchanged, &stage_known, stderr)?;
            writeln!(
                stderr,
                "egresslock-setup: import: could not commit the pair, and automatic restore \
                 failed; pre-run bytes are preserved in {}",
                backup.display()
            )?;
            writeln!(
                stderr,
                "  fix: restore the pre-run halves from {} before retrying",
                backup.display()
            )?;
            return Ok(fail());
        }
        import_cleanup(
            &backup,
            CleanupOutcome::Unchanged,
            &["conf".to_owned(), "allowlist".to_owned()],
            stderr,
        )?;
        import_cleanup(stage, CleanupOutcome::Unchanged, &stage_known, stderr)?;
        writeln!(
            stderr,
            "egresslock-setup: import: could not commit the pair; destination restored"
        )?;
        return Ok(fail());
    }

    import_cleanup(
        &backup,
        CleanupOutcome::Installed,
        &["conf".to_owned(), "allowlist".to_owned()],
        stderr,
    )?;
    import_cleanup(stage, CleanupOutcome::Installed, &stage_known, stderr)?;
    if check_al {
        writeln!(
            stdout,
            "egresslock-setup: import: installed allowlist {}",
            dest_al.display()
        )?;
    }
    writeln!(
        stdout,
        "egresslock-setup: import: installed conf {} (profile '{profile}')",
        dest_conf.display()
    )?;
    Ok(ImportOutcome {
        exit: ExitCode::Ok,
        profile: Some(profile.to_owned()),
    })
}

/// `import_cleanup` (`egresslock-setup:2165-2208`): remove only known
/// files, then the directory itself; an unexpected entry is left and
/// named.
#[derive(Clone, Copy, PartialEq, Eq)]
enum CleanupOutcome {
    Installed,
    Unchanged,
}

fn import_cleanup(
    dir: &Path,
    outcome: CleanupOutcome,
    known: &[String],
    stderr: &mut dyn Write,
) -> io::Result<()> {
    if dir.as_os_str().is_empty() {
        return Ok(());
    }
    // Refuse to walk a stage/backup name that was swapped for a
    // symlink: the known-name removals below must never be redirected
    // at an attacker-chosen directory (Bash's `-d` would follow it).
    match fs::symlink_metadata(dir) {
        Ok(meta) if meta.is_dir() && !meta.file_type().is_symlink() => {}
        _ => return Ok(()),
    }
    for name in known {
        if name.is_empty() {
            continue;
        }
        let _ = fs::remove_file(dir.join(name));
    }
    if fs::remove_dir(dir).is_err() {
        writeln!(
            stderr,
            "egresslock-setup: import: leftover not empty: {}",
            dir.display()
        )?;
        if outcome == CleanupOutcome::Installed {
            writeln!(
                stderr,
                "  inspect it, then remove it; the destination pair was installed"
            )?;
        } else {
            writeln!(
                stderr,
                "  inspect it, then remove it; the destination was not changed"
            )?;
        }
    }
    Ok(())
}

/// The stage files this run may have created (the allowlist name is
/// absent when no gateway line was declared).
fn stage_known_names(profile: &str, check_al: bool) -> Vec<String> {
    let mut names = vec![format!("{profile}.conf")];
    if check_al {
        names.push(format!("{profile}-allowlist"));
    }
    names
}

/// Create a private (0700, account-owned) sibling directory with a
/// fresh random name.
fn make_private_dir(parent: &Path, prefix: &str, account: &AccountIdentity) -> io::Result<PathBuf> {
    for _ in 0..8 {
        let suffix =
            egl_sys::fs::random_suffix_12().map_err(|e| io::Error::other(e.to_string()))?;
        let suffix = String::from_utf8_lossy(&suffix).into_owned();
        let path = parent.join(format!("{prefix}{suffix}"));
        match create_dir_0700_for_account(&path, account.uid, account.gid) {
            Ok(()) => return Ok(path),
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(e),
        }
    }
    Err(io::Error::from_raw_os_error(17))
}

/// `mv -T`-equivalent rename: `std::fs::rename` replaces a file or a
/// symlink name and refuses to absorb a directory target (`EISDIR`).
fn rename_or_fault(fault: bool, from: &Path, to: &Path) -> io::Result<()> {
    if fault {
        return Err(io::Error::other("injected commit fault"));
    }
    fs::rename(from, to)
}

fn dest_half_kind(path: &Path) -> HalfKind {
    match fs::symlink_metadata(path) {
        Ok(meta) if meta.file_type().is_symlink() => HalfKind::Symlink,
        Ok(meta) if meta.is_dir() => HalfKind::Directory,
        Ok(meta) if meta.is_file() => HalfKind::Regular,
        Ok(_) => HalfKind::Special,
        Err(e) if e.kind() == io::ErrorKind::NotFound => HalfKind::Absent,
        Err(_) => HalfKind::Special,
    }
}

fn same_bytes(a: &Path, b: &Path) -> bool {
    match (fs::read(a), fs::read(b)) {
        (Ok(left), Ok(right)) => left == right,
        _ => false,
    }
}

fn read_bytes(path: &Path) -> io::Result<Vec<u8>> {
    fs::read(path)
}

/// `import_refuse_nonregular` (EGL-418 S2).
fn refuse_nonregular(
    stderr: &mut dyn Write,
    label: &str,
    path: &Path,
    kind: HalfKind,
) -> io::Result<()> {
    match kind {
        HalfKind::Directory => {
            writeln!(
                stderr,
                "egresslock-setup: import: refusing: destination {label} is a directory: {}",
                path.display()
            )?;
            writeln!(
                stderr,
                "  fix: move it aside (only that directory moves; its contents are not \
                 deleted), then re-run this import; --force cannot replace it:"
            )?;
        }
        HalfKind::Symlink => {
            writeln!(
                stderr,
                "egresslock-setup: import: refusing: destination {label} is a symbolic link: {}",
                path.display()
            )?;
            writeln!(
                stderr,
                "  fix: move the link aside (only the link moves; the file it points to is not \
                 touched), then re-run this import; --force cannot replace it:"
            )?;
        }
        _ => {
            writeln!(
                stderr,
                "egresslock-setup: import: refusing: destination {label} is not a regular file: {}",
                path.display()
            )?;
            writeln!(
                stderr,
                "  fix: move it aside (only that path moves), then re-run this import; --force \
                 cannot replace it:"
            )?;
        }
    }
    let q = bash_printf_q(&path.display().to_string());
    writeln!(stderr, "         mv -n -T -- {q} {q}.bak")?;
    writeln!(
        stderr,
        "  if that name already exists, nothing moves; pick another name."
    )
}

/// `import_refuse_changed` (EGL-418 S5a).
fn refuse_changed(
    stderr: &mut dyn Write,
    label: &str,
    path: &Path,
    kind: HalfKind,
) -> io::Result<()> {
    writeln!(
        stderr,
        "egresslock-setup: import: refusing: destination {label} changed during the import and \
         is now {}: {}",
        kind.what(),
        path.display()
    )?;
    writeln!(
        stderr,
        "  fix: move it aside (only that path moves), then re-run this import; nothing from \
         this run was kept"
    )
}

/// `import_refuse_appeared` (EGL-418 S5b).
fn refuse_appeared(stderr: &mut dyn Write, label: &str, path: &Path) -> io::Result<()> {
    writeln!(
        stderr,
        "egresslock-setup: import: refusing: destination {label} appeared during the import: {}",
        path.display()
    )?;
    writeln!(
        stderr,
        "  fix: re-run this import to apply the normal pair rules; nothing from this run was kept"
    )
}

/// The source scan (`egresslock-setup:2339-2363`): strip a `#` comment,
/// trim `[[:space:]]`, then take the first `profile ` line's second
/// token and the first `gateway ` line's whole trimmed text.
fn scan_source(text: &str) -> (Option<String>, Option<String>) {
    let mut profile: Option<String> = None;
    let mut gateway: Option<String> = None;
    for raw in text.split('\n') {
        let no_comment = raw.split('#').next().unwrap_or("");
        // Bash `[[:space:]]` includes the vertical tab; Rust's
        // `is_ascii_whitespace` does not (EGL-381/R-EGL-381-8).
        let line = no_comment.trim_matches(|c: char| c.is_ascii_whitespace() || c == '\u{0b}');
        if line.is_empty() {
            continue;
        }
        if profile.is_none() {
            if let Some(rest) = line.strip_prefix("profile ") {
                profile = rest
                    .split_whitespace()
                    .next()
                    .map(str::to_owned)
                    .filter(|name| !name.is_empty());
            }
        }
        if gateway.is_none() && line.starts_with("gateway ") {
            gateway = Some(line.to_owned());
        }
        if profile.is_some() && gateway.is_some() {
            break;
        }
    }
    (profile, gateway)
}

fn valid_profile_name(name: &str) -> bool {
    let mut bytes = name.bytes();
    let Some(first) = bytes.next() else {
        return false;
    };
    if !(first.is_ascii_lowercase() || first.is_ascii_digit()) {
        return false;
    }
    bytes.all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

// --- test-only fault injection (D3's injectable commit seams) ---

#[cfg(test)]
#[derive(Clone, Copy, PartialEq, Eq)]
enum CommitFault {
    None,
    BackupConf,
    BackupAllowlist,
    CommitAllowlist,
    CommitConf,
    RestoreConf,
    RestoreAllowlist,
}

#[cfg(test)]
type StageHook = Box<dyn FnMut(&Path)>;

#[cfg(test)]
thread_local! {
    static COMMIT_FAULT: std::cell::Cell<CommitFault> = const { std::cell::Cell::new(CommitFault::None) };
    static RESTORE_FAULT: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    static AFTER_STAGE: std::cell::RefCell<Option<StageHook>> =
        const { std::cell::RefCell::new(None) };
}

#[cfg(test)]
fn stage_fault(fault: CommitFault) -> bool {
    if matches!(
        fault,
        CommitFault::RestoreConf | CommitFault::RestoreAllowlist
    ) {
        return RESTORE_FAULT.with(std::cell::Cell::get);
    }
    COMMIT_FAULT.with(|current| current.get() == fault)
}

#[cfg(test)]
fn run_after_stage_hook(confdir: &Path) {
    AFTER_STAGE.with(|hook| {
        if let Some(mut hook) = hook.borrow_mut().take() {
            hook(confdir);
        }
    });
}

#[cfg(not(test))]
#[derive(Clone, Copy)]
enum CommitFault {
    BackupConf,
    BackupAllowlist,
    CommitAllowlist,
    CommitConf,
    #[allow(dead_code)]
    RestoreConf,
    #[allow(dead_code)]
    RestoreAllowlist,
}

#[cfg(not(test))]
fn stage_fault(_fault: CommitFault) -> bool {
    false
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::setup::SetupContext;
    use egl_sys::process::effective_uid;
    use std::os::unix::fs::{MetadataExt, PermissionsExt};

    /// EGL-691 F20 (used by EGL-702): these fixtures drive the engine
    /// child through the synthetic `egl691-*` identity / non-root kit
    /// hook. Under uid 0 the production passwd branch wins by design
    /// (F13), so the venue cannot exercise them — skip, never fail.
    fn skip_synthetic_root_fixture() -> bool {
        effective_uid() == 0
    }

    struct Fixture {
        root: PathBuf,
        home: PathBuf,
        prefix: PathBuf,
        share: PathBuf,
        ctx: SetupContext,
    }

    impl Fixture {
        fn new(tag: &str) -> Self {
            let root = std::env::temp_dir().join(format!(
                "egl691-import-{tag}-{}-{}",
                std::process::id(),
                egl_sys::fs::random_suffix_12()
                    .map(|s| String::from_utf8_lossy(&s).into_owned())
                    .unwrap_or_else(|_| "x".to_owned())
            ));
            let _ = fs::remove_dir_all(&root);
            let home = root.join("home");
            let prefix = root.join("prefix");
            let share = root.join("share");
            for dir in [&home, &prefix, &share.join("examples")] {
                fs::create_dir_all(dir).unwrap();
            }
            let script = prefix.join("egresslock");
            let fail_marker = root.join("engine-fail");
            fs::write(
                &script,
                format!(
                    "#!/bin/sh\n\
                     if [ -f \"{}\" ]; then\n\
                       stage=$(readlink \"$ARCMOCK_PASSWD_HOME/.config/egresslock\" 2>/dev/null)\n\
                       echo \"Error: $stage/$2.conf:1: fake validation failure\" >&2\n\
                       exit 1\n\
                     fi\n\
                     exit 0\n",
                    fail_marker.display()
                ),
            )
            .unwrap();
            fs::set_permissions(&script, fs::Permissions::from_mode(0o755)).unwrap();
            let account = AccountIdentity {
                name: format!("egl691-{tag}"),
                uid: effective_uid(),
                gid: egl_sys::process::effective_gid(),
                home: home.clone(),
            };
            let ctx = SetupContext::new(account, prefix.clone(), share.clone(), true, 0);
            Self {
                root,
                home,
                prefix,
                share,
                ctx,
            }
        }

        fn source_pair(&self, profile: &str, conf: &str, al: &str) -> (PathBuf, PathBuf) {
            let dir = self.root.join("src");
            fs::create_dir_all(&dir).unwrap();
            let conf_path = dir.join(format!("{profile}-source.conf"));
            let al_path = dir.join(format!("{profile}-allowlist"));
            fs::write(&conf_path, conf).unwrap();
            fs::write(&al_path, al).unwrap();
            (conf_path, al_path)
        }

        fn run(&self, source: &Path, force: bool) -> (ExitCode, String, String) {
            let request = ImportRequest {
                ctx: &self.ctx,
                source_conf: source,
                allowlist_source: None,
                force,
            };
            let mut out = Vec::new();
            let mut err = Vec::new();
            let outcome = import_pair(&request, &mut out, &mut err).unwrap();
            (
                outcome.exit,
                String::from_utf8(out).unwrap(),
                String::from_utf8(err).unwrap(),
            )
        }
    }

    impl Drop for Fixture {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.root);
        }
    }

    fn pair_conf(profile: &str) -> String {
        format!("profile {profile} 10.99.0.0/24\n    gateway 10.99.0.2 3128 {profile}-allowlist\n")
    }

    fn import_leftovers(confdir: &Path) -> Vec<PathBuf> {
        let mut leftovers: Vec<PathBuf> = fs::read_dir(confdir)
            .unwrap()
            .filter_map(|entry| entry.ok())
            .map(|entry| entry.path())
            .filter(|path| {
                path.file_name()
                    .is_some_and(|name| name.to_string_lossy().starts_with(".import"))
            })
            .collect();
        leftovers.sort();
        leftovers
    }

    #[test]
    fn writes_an_account_owned_0600_pair_and_no_unit_env() {
        if skip_synthetic_root_fixture() {
            return;
        }
        let fx = Fixture::new("happy");
        let (src, _) = fx.source_pair("ci", &pair_conf("ci"), ".ci.example.test\n");
        let (code, stdout, stderr) = fx.run(&src, false);
        assert_eq!(code, ExitCode::Ok, "{stderr}");
        let conf = fx.home.join(".config/egresslock/ci.conf");
        let al = fx.home.join(".config/egresslock/ci-allowlist");
        assert_eq!(fs::read(&conf).unwrap(), fs::read(&src).unwrap());
        assert_eq!(fs::read_to_string(&al).unwrap(), ".ci.example.test\n");
        for path in [&conf, &al] {
            let meta = fs::symlink_metadata(path).unwrap();
            assert_eq!(meta.permissions().mode() & 0o777, 0o600, "{path:?}");
            assert_eq!(meta.uid(), effective_uid());
        }
        assert!(
            stdout.find("installed allowlist").unwrap() < stdout.find("installed conf").unwrap(),
            "allowlist commits first: {stdout}"
        );
        assert!(!fx.home.join(".config/egresslock/unit.env").exists());
        assert_eq!(fx.ctx.confdir, fx.home.join(".config/egresslock"));
    }

    #[test]
    fn identical_pair_is_unchanged_and_not_replaced() {
        if skip_synthetic_root_fixture() {
            return;
        }
        let fx = Fixture::new("unchanged");
        let (src, _) = fx.source_pair("ci", &pair_conf("ci"), ".ci.example.test\n");
        assert_eq!(fx.run(&src, false).0, ExitCode::Ok);
        let conf = fx.home.join(".config/egresslock/ci.conf");
        let before = fs::symlink_metadata(&conf).unwrap().ino();
        let (code, stdout, stderr) = fx.run(&src, false);
        assert_eq!(code, ExitCode::Ok, "{stderr}");
        assert!(stdout.contains("unchanged"));
        assert_eq!(fs::symlink_metadata(&conf).unwrap().ino(), before);
        assert!(!fx.ctx.confdir.join(".import").exists());
    }

    #[test]
    fn missing_allowlist_and_non_pair_gateway_refuse_before_writes() {
        let fx = Fixture::new("pairs");
        let (src, _) = fx.source_pair("ci", &pair_conf("ci"), ".x\n");
        fs::remove_file(fx.root.join("src/ci-allowlist")).unwrap();
        let (code, _, stderr) = fx.run(&src, false);
        assert_eq!(code, ExitCode::FailClosed);
        assert!(stderr.contains("allowlist not found"), "{stderr}");
        assert!(!fx.ctx.confdir.join("ci.conf").exists());

        // A gateway naming another basename is refused with the fix.
        let (src2, _) = fx.source_pair(
            "p2",
            "profile p2 10.99.1.0/24\n    gateway 10.99.1.2 3128 other-allowlist\n",
            ".x\n",
        );
        let (code, _, stderr) = fx.run(&src2, false);
        assert_eq!(code, ExitCode::FailClosed);
        assert!(
            stderr.contains("gateway allowlist must be 'p2-allowlist'"),
            "{stderr}"
        );
        assert!(!fx.ctx.confdir.join("p2.conf").exists());

        // --allowlist without a gateway line is refused.
        let (src3, _) = fx.source_pair("p3", "profile p3 10.99.2.0/24\n", ".x\n");
        let request = ImportRequest {
            ctx: &fx.ctx,
            source_conf: &src3,
            allowlist_source: Some(&src3),
            force: false,
        };
        let mut out = Vec::new();
        let mut err = Vec::new();
        let outcome = import_pair(&request, &mut out, &mut err).unwrap();
        assert_eq!(outcome.exit, ExitCode::FailClosed);
        assert!(
            String::from_utf8(err).unwrap().contains("no gateway line"),
            "allowlist override without gateway"
        );
    }

    #[test]
    fn differing_and_torn_destinations_refuse_without_force() {
        if skip_synthetic_root_fixture() {
            return;
        }
        let fx = Fixture::new("differ");
        let (src, _) = fx.source_pair("ci", &pair_conf("ci"), ".new\n");
        let conf = fx.ctx.confdir.join("ci.conf");
        let al = fx.ctx.confdir.join("ci-allowlist");
        fs::create_dir_all(&fx.ctx.confdir).unwrap();
        fs::write(&conf, "profile ci 10.99.9.0/24\n").unwrap();
        fs::write(&al, ".existing\n").unwrap();
        let prior = fs::read(&conf).unwrap();
        let (code, _, stderr) = fx.run(&src, false);
        assert_eq!(code, ExitCode::FailClosed);
        assert!(stderr.contains("destination conf differs"), "{stderr}");
        assert_eq!(fs::read(&conf).unwrap(), prior);

        fs::remove_file(&conf).unwrap();
        fs::write(&al, ".existing\n").unwrap();
        let (code, _, stderr) = fx.run(&src, false);
        assert_eq!(code, ExitCode::FailClosed);
        assert!(
            stderr.contains("destination pair is torn: missing"),
            "{stderr}"
        );

        let (code, _, stderr) = fx.run(&src, true);
        assert_eq!(code, ExitCode::Ok, "{stderr}");
        assert_eq!(fs::read_to_string(&al).unwrap(), ".new\n");
    }

    #[test]
    fn non_regular_and_symlink_destinations_are_refused_with_force_too() {
        let fx = Fixture::new("nonregular");
        let (src, _) = fx.source_pair("ci", &pair_conf("ci"), ".new\n");
        fs::create_dir_all(fx.ctx.confdir.join("ci-allowlist")).unwrap();
        fs::write(fx.ctx.confdir.join("ci-allowlist/marker"), "keep").unwrap();
        for force in [false, true] {
            let (code, _, stderr) = fx.run(&src, force);
            assert_eq!(code, ExitCode::FailClosed);
            assert!(
                stderr.contains("destination allowlist is a directory"),
                "{stderr}"
            );
            assert!(stderr.contains("mv -n -T --"), "{stderr}");
            assert!(fx.ctx.confdir.join("ci-allowlist/marker").exists());
        }
        fs::remove_dir_all(fx.ctx.confdir.join("ci-allowlist")).unwrap();
        std::os::unix::fs::symlink("/nonexistent/egl691", fx.ctx.confdir.join("ci.conf")).unwrap();
        for force in [false, true] {
            let (code, _, stderr) = fx.run(&src, force);
            assert_eq!(code, ExitCode::FailClosed);
            assert!(
                stderr.contains("destination conf is a symbolic link"),
                "{stderr}"
            );
            assert!(fs::symlink_metadata(fx.ctx.confdir.join("ci.conf"))
                .unwrap()
                .file_type()
                .is_symlink());
        }
    }

    #[test]
    fn files_in_place_are_validated_and_reported_unchanged() {
        if skip_synthetic_root_fixture() {
            return;
        }
        let fx = Fixture::new("inplace");
        fs::create_dir_all(&fx.ctx.confdir).unwrap();
        let conf = fx.ctx.confdir.join("ci.conf");
        fs::write(&conf, pair_conf("ci")).unwrap();
        fs::write(fx.ctx.confdir.join("ci-allowlist"), ".ci\n").unwrap();
        let (code, stdout, stderr) = fx.run(&conf, false);
        assert_eq!(code, ExitCode::Ok, "{stderr}");
        assert!(
            stdout.contains("unchanged") && stdout.contains("source is the destination"),
            "{stdout}"
        );

        // A torn in-place pair is refused without healing. The
        // gateway pre-check passes only via an explicit --allowlist
        // (the destination sibling is the missing half).
        let sibling = fx.root.join("inplace-al");
        fs::write(&sibling, ".ci\n").unwrap();
        fs::remove_file(fx.ctx.confdir.join("ci-allowlist")).unwrap();
        let request = ImportRequest {
            ctx: &fx.ctx,
            source_conf: &conf,
            allowlist_source: Some(&sibling),
            force: false,
        };
        let mut out = Vec::new();
        let mut err = Vec::new();
        let outcome = import_pair(&request, &mut out, &mut err).unwrap();
        let (code, stderr) = (outcome.exit, String::from_utf8(err).unwrap());
        assert_eq!(code, ExitCode::FailClosed);
        assert!(
            stderr.contains("destination pair is torn (source --from is the destination)"),
            "{stderr}"
        );
        assert!(!fx.ctx.confdir.join("ci-allowlist").exists());
    }

    #[test]
    fn missing_profile_invalid_name_and_reserved_words_refuse_before_writes() {
        let fx = Fixture::new("profile-rules");
        for (tag, text, want) in [
            (
                "missing",
                "gateway 10.99.0.2 3128 ci-allowlist\n",
                "cannot determine a valid profile",
            ),
            (
                "invalid",
                "profile Bad 10.99.0.0/24\n",
                "cannot determine a valid profile",
            ),
            (
                "all",
                "profile all 10.99.0.0/24\n",
                "profile name 'all' is reserved",
            ),
            (
                "v6deny",
                "profile v6deny 10.99.0.0/24\n",
                "profile name 'v6deny' is reserved",
            ),
        ] {
            let dir = fx.root.join(format!("src-{tag}"));
            fs::create_dir_all(&dir).unwrap();
            let src = dir.join("site.conf");
            fs::write(&src, text).unwrap();
            let (code, _, stderr) = fx.run(&src, false);
            assert_eq!(code, ExitCode::FailClosed, "{tag}");
            assert!(stderr.contains(want), "{tag}: {stderr}");
            assert!(!fx.ctx.confdir.exists(), "{tag} wrote nothing");
        }
    }

    #[test]
    fn unreadable_source_is_refused_as_the_account() {
        if effective_uid() == 0 {
            // Root can read anything; the check's non-root shape is
            // the one under test here.
            return;
        }
        let fx = Fixture::new("unreadable");
        let (src, _) = fx.source_pair("ci", &pair_conf("ci"), ".ci\n");
        fs::set_permissions(&src, fs::Permissions::from_mode(0o000)).unwrap();
        let (code, _, stderr) = fx.run(&src, false);
        fs::set_permissions(&src, fs::Permissions::from_mode(0o644)).unwrap();
        assert_eq!(code, ExitCode::FailClosed);
        assert!(
            stderr.contains("cannot read") && stderr.contains("owner/permissions?"),
            "{stderr}"
        );
        assert!(!fx.ctx.confdir.exists());
    }

    #[test]
    fn source_the_account_cannot_read_is_refused_even_when_the_caller_can() {
        // G17: root `setup` can read the source while the target
        // account cannot. The later `fs::read` would succeed here, so
        // only the explicit account-readability gate refuses.
        let fx = Fixture::new("account-unreadable");
        let (src, _) = fx.source_pair("ci", &pair_conf("ci"), ".ci\n");
        FORCE_UNREADABLE_SOURCE.with(|flag| flag.set(true));
        let (code, _, stderr) = fx.run(&src, false);
        FORCE_UNREADABLE_SOURCE.with(|flag| flag.set(false));
        assert_eq!(code, ExitCode::FailClosed);
        assert!(
            stderr.contains(&format!(
                "account {} cannot read {} (owner/permissions?)",
                fx.ctx.account.name,
                src.display()
            )),
            "the named account cause is printed: {stderr}"
        );
        assert!(!fx.ctx.confdir.exists(), "nothing was written");
    }

    #[test]
    fn staged_validation_failure_relays_the_source_path() {
        if skip_synthetic_root_fixture() {
            return;
        }
        let fx = Fixture::new("relay");
        let (src, _) = fx.source_pair("ci", &pair_conf("ci"), ".ci\n");
        fs::write(fx.root.join("engine-fail"), "1").unwrap();
        let (code, _, stderr) = fx.run(&src, false);
        assert_eq!(code, ExitCode::FailClosed);
        assert!(
            stderr.contains("staged pair failed validation as"),
            "{stderr}"
        );
        assert!(
            stderr.contains(&format!("{}:1:", src.display())),
            "the relayed source path is named: {stderr}"
        );
        assert!(!stderr.contains(".egresslock-import-"), "{stderr}");
        assert!(
            stderr.contains(&format!("fix: edit the source conf {}", src.display())),
            "{stderr}"
        );
        assert!(!fx.ctx.confdir.join("ci.conf").exists());
    }

    #[test]
    fn failed_commit_restores_the_prior_pair_and_cleans_up() {
        if skip_synthetic_root_fixture() {
            return;
        }
        let fx = Fixture::new("rollback");
        let (src, _) = fx.source_pair("ci", &pair_conf("ci"), ".new\n");
        fs::create_dir_all(&fx.ctx.confdir).unwrap();
        let conf = fx.ctx.confdir.join("ci.conf");
        let al = fx.ctx.confdir.join("ci-allowlist");
        fs::write(&conf, "profile ci 10.99.8.0/24\n").unwrap();
        fs::write(&al, ".prior\n").unwrap();
        let prior_conf = fs::read(&conf).unwrap();
        let prior_al = fs::read(&al).unwrap();
        COMMIT_FAULT.with(|f| f.set(CommitFault::CommitConf));
        let (code, _, stderr) = fx.run(&src, true);
        COMMIT_FAULT.with(|f| f.set(CommitFault::None));
        assert_eq!(code, ExitCode::FailClosed);
        assert!(
            stderr.contains("could not commit the pair; destination restored"),
            "{stderr}"
        );
        assert_eq!(fs::read(&conf).unwrap(), prior_conf);
        assert_eq!(fs::read(&al).unwrap(), prior_al);
        let leftovers = fs::read_dir(&fx.ctx.confdir)
            .unwrap()
            .filter_map(|e| e.ok())
            .filter(|e| e.file_name().to_string_lossy().starts_with(".import"))
            .count();
        assert_eq!(leftovers, 0, "stage and backup cleaned");
    }

    #[test]
    fn failed_restore_preserves_the_backup_directory() {
        if skip_synthetic_root_fixture() {
            return;
        }
        let fx = Fixture::new("preserve");
        let (src, _) = fx.source_pair("ci", &pair_conf("ci"), ".new\n");
        fs::create_dir_all(&fx.ctx.confdir).unwrap();
        fs::write(fx.ctx.confdir.join("ci.conf"), "profile ci 10.99.7.0/24\n").unwrap();
        fs::write(fx.ctx.confdir.join("ci-allowlist"), ".prior\n").unwrap();
        // Commit fails and the restore rename is made to fail too: the
        // backup directory must survive with the pre-run bytes.
        let prior_conf = fs::read(fx.ctx.confdir.join("ci.conf")).unwrap();
        COMMIT_FAULT.with(|f| {
            f.set(CommitFault::CommitConf);
        });
        // The restore fault is checked second; `stage_fault` compares
        // one value, so use a helper thread-local bit instead.
        RESTORE_FAULT.with(|f| f.set(true));
        let (code, _, stderr) = fx.run(&src, true);
        COMMIT_FAULT.with(|f| f.set(CommitFault::None));
        RESTORE_FAULT.with(|f| f.set(false));
        assert_eq!(code, ExitCode::FailClosed);
        assert!(
            stderr.contains("automatic restore failed"),
            "restore failure is named: {stderr}"
        );
        assert!(
            stderr.contains("pre-run bytes are preserved in"),
            "{stderr}"
        );
        let backup = fs::read_dir(&fx.ctx.confdir)
            .unwrap()
            .filter_map(|e| e.ok())
            .map(|e| e.path())
            .find(|p| {
                p.file_name()
                    .is_some_and(|n| n.to_string_lossy().starts_with(".import-backup."))
            })
            .expect("backup preserved");
        assert_eq!(fs::read(backup.join("conf")).unwrap(), prior_conf);
        assert_eq!(
            fs::read_to_string(backup.join("allowlist")).unwrap(),
            ".prior\n"
        );
    }

    #[test]
    fn backup_conf_fault_leaves_the_pair_untouched() {
        if skip_synthetic_root_fixture() {
            return;
        }
        // F6: the BackupConf set-aside refusal is declared in the
        // commit state machine but was never injected. A failure to
        // move the existing conf must leave both halves byte-identical
        // and clean up the stage/backup directories.
        let fx = Fixture::new("backup-conf");
        let (src, _) = fx.source_pair("ci", &pair_conf("ci"), ".new\n");
        fs::create_dir_all(&fx.ctx.confdir).unwrap();
        let conf = fx.ctx.confdir.join("ci.conf");
        let al = fx.ctx.confdir.join("ci-allowlist");
        fs::write(&conf, "profile ci 10.99.6.0/24\n").unwrap();
        fs::write(&al, ".prior\n").unwrap();
        let prior_conf = fs::read(&conf).unwrap();
        let prior_al = fs::read(&al).unwrap();
        COMMIT_FAULT.with(|f| f.set(CommitFault::BackupConf));
        let (code, _, stderr) = fx.run(&src, true);
        COMMIT_FAULT.with(|f| f.set(CommitFault::None));
        assert_eq!(code, ExitCode::FailClosed);
        assert!(
            stderr.contains("could not set the destination conf aside; nothing changed"),
            "{stderr}"
        );
        assert_eq!(fs::read(&conf).unwrap(), prior_conf);
        assert_eq!(fs::read(&al).unwrap(), prior_al);
        assert_eq!(import_leftovers(&fx.ctx.confdir), Vec::<PathBuf>::new());
    }

    #[test]
    fn backup_allowlist_fault_restores_the_conf_before_cleanup() {
        if skip_synthetic_root_fixture() {
            return;
        }
        // F6: the conf is set aside first, so an allowlist set-aside
        // failure must restore that conf BEFORE deleting the backup
        // directory; otherwise the only copy of the pre-run conf is
        // lost. Both halves stay byte-identical and nothing is left
        // behind.
        let fx = Fixture::new("backup-al");
        let (src, _) = fx.source_pair("ci", &pair_conf("ci"), ".new\n");
        fs::create_dir_all(&fx.ctx.confdir).unwrap();
        let conf = fx.ctx.confdir.join("ci.conf");
        let al = fx.ctx.confdir.join("ci-allowlist");
        fs::write(&conf, "profile ci 10.99.5.0/24\n").unwrap();
        fs::write(&al, ".prior\n").unwrap();
        let prior_conf = fs::read(&conf).unwrap();
        let prior_al = fs::read(&al).unwrap();
        COMMIT_FAULT.with(|f| f.set(CommitFault::BackupAllowlist));
        let (code, _, stderr) = fx.run(&src, true);
        COMMIT_FAULT.with(|f| f.set(CommitFault::None));
        assert_eq!(code, ExitCode::FailClosed);
        assert!(
            stderr.contains("could not set the destination allowlist aside; nothing changed"),
            "{stderr}"
        );
        assert_eq!(
            fs::read(&conf).unwrap(),
            prior_conf,
            "the set-aside conf is restored from the backup"
        );
        assert_eq!(fs::read(&al).unwrap(), prior_al);
        assert_eq!(import_leftovers(&fx.ctx.confdir), Vec::<PathBuf>::new());
    }

    #[test]
    fn import_cleanup_does_not_follow_a_swapped_symlink() {
        // F5: a stage/backup name swapped for a symlink must make the
        // cleanup a no-op, never redirecting the known-name removals at
        // the link target. The guard is silent (no leftover warning:
        // the directory itself was never entered).
        let fx = Fixture::new("cleanup-link");
        let victim = fx.root.join("victim");
        fs::create_dir(&victim).unwrap();
        fs::write(victim.join("keep"), "kept").unwrap();
        let swapped = fx.root.join(".import.swapped");
        std::os::unix::fs::symlink(&victim, &swapped).unwrap();
        let mut stderr = Vec::new();
        import_cleanup(
            &swapped,
            CleanupOutcome::Installed,
            &["keep".to_owned()],
            &mut stderr,
        )
        .unwrap();
        assert!(stderr.is_empty(), "{}", String::from_utf8_lossy(&stderr));
        assert_eq!(
            fs::read_to_string(victim.join("keep")).unwrap(),
            "kept",
            "the link target is never entered"
        );
        assert!(fs::symlink_metadata(&swapped)
            .unwrap()
            .file_type()
            .is_symlink());
    }

    #[test]
    fn destination_appearing_after_staging_is_refused() {
        if skip_synthetic_root_fixture() {
            return;
        }
        let fx = Fixture::new("appeared");
        let (src, _) = fx.source_pair("ci", &pair_conf("ci"), ".new\n");
        let dest_al = fx.ctx.confdir.join("ci-allowlist");
        AFTER_STAGE.with(|hook| {
            let dest_al = dest_al.clone();
            *hook.borrow_mut() = Some(Box::new(move |_confdir: &Path| {
                fs::write(&dest_al, "appeared\n").unwrap();
            }));
        });
        let (code, _, stderr) = fx.run(&src, false);
        assert_eq!(code, ExitCode::FailClosed);
        assert!(
            stderr.contains("destination allowlist appeared during the import"),
            "{stderr}"
        );
        assert_eq!(fs::read_to_string(&dest_al).unwrap(), "appeared\n");
        assert!(!fx.ctx.confdir.join("ci.conf").exists());
    }

    #[test]
    fn lock_contention_fails_closed_before_staging() {
        let fx = Fixture::new("locked");
        let (src, _) = fx.source_pair("ci", &pair_conf("ci"), ".new\n");
        let held = egl_sys::lock::acquire_exclusive_lock_for_account(&fx.ctx.account, 0)
            .expect("hold the lock");
        let (code, _, stderr) = fx.run(&src, false);
        assert_eq!(code, ExitCode::FailClosed);
        assert!(
            stderr.contains("another egresslock command is running"),
            "{stderr}"
        );
        drop(held);
        assert!(!fx.ctx.confdir.join("ci.conf").exists());
    }

    #[test]
    fn successful_install_names_a_non_empty_stage_and_leaves_it() {
        if skip_synthetic_root_fixture() {
            return;
        }
        let fx = Fixture::new("leftover");
        let (src, _) = fx.source_pair("ci", &pair_conf("ci"), ".ci\n");
        let confdir = fx.ctx.confdir.clone();
        AFTER_STAGE.with(|hook| {
            *hook.borrow_mut() = Some(Box::new(move |_dir: &Path| {
                let stage = fs::read_dir(&confdir)
                    .unwrap()
                    .filter_map(|e| e.ok())
                    .map(|e| e.path())
                    .find(|p| {
                        p.file_name()
                            .is_some_and(|n| n.to_string_lossy().starts_with(".import."))
                    })
                    .expect("stage dir exists");
                fs::write(stage.join("unexpected"), "left").unwrap();
            }));
        });
        let (code, stdout, stderr) = fx.run(&src, false);
        assert_eq!(code, ExitCode::Ok, "{stderr}");
        assert!(stdout.contains("installed conf"));
        assert!(
            stderr.contains("leftover not empty")
                && stderr.contains("destination pair was installed"),
            "{stderr}"
        );
        let leftover = fs::read_dir(&fx.ctx.confdir)
            .unwrap()
            .filter_map(|e| e.ok())
            .map(|e| e.path())
            .find(|p| {
                p.file_name()
                    .is_some_and(|n| n.to_string_lossy().starts_with(".import."))
            })
            .expect("leftover stage kept");
        assert_eq!(
            fs::read_to_string(leftover.join("unexpected")).unwrap(),
            "left"
        );
        let _ = fs::remove_dir_all(leftover);
    }

    #[test]
    fn scan_and_profile_rules_match_the_frozen_scan() {
        let (profile, gateway) = scan_source(
            "# profile ignored\n  profile  ci  10.0.0.0/24\r\n\tgateway 10.0.0.2 3128 ci-allowlist\n",
        );
        assert_eq!(profile.as_deref(), Some("ci"));
        assert_eq!(
            gateway.as_deref(),
            Some("gateway 10.0.0.2 3128 ci-allowlist")
        );
        // Bash `[[:space:]]` trims VT/FF too (R-EGL-381-8 F1).
        let (_, gateway) =
            scan_source("profile vt 10.0.0.0/24\n\u{0b}    gateway 10.0.0.2 3128 vt-allowlist\n");
        assert_eq!(
            gateway.as_deref(),
            Some("gateway 10.0.0.2 3128 vt-allowlist")
        );
        let (profile, _) = scan_source("profile Good 10.0.0.0/24\n");
        assert_eq!(profile.as_deref(), Some("Good"));
        assert!(!valid_profile_name("Good"));
        assert!(valid_profile_name("a0-b"));
        assert!(!valid_profile_name("a_b"));
    }

    #[test]
    fn relay_source_paths_is_single_pass_for_nested_sources() {
        let stage = Path::new("/conf/.import.x");
        let shown = Path::new("/conf");
        let src = Path::new("/conf/inbox/site.conf");
        let al = Path::new("/conf/inbox/ci-allowlist");
        let line = "Error: /conf/.import.x/ci.conf:1: bad and /conf/inbox/site.conf";
        let relayed = relay_source_paths(line, shown, stage, "ci", src, Some(al));
        assert!(relayed.contains("/conf/inbox/site.conf"), "{relayed}");
        assert!(!relayed.contains("inbox/inbox"), "{relayed}");
        assert!(!relayed.contains(".import.x"), "{relayed}");
    }

    #[test]
    fn bash_printf_q_matches_bash_shapes() {
        assert_eq!(bash_printf_q("plain"), "plain");
        assert_eq!(bash_printf_q("a b"), "a\\ b");
        assert_eq!(bash_printf_q("a'b"), "a\\'b");
        assert_eq!(bash_printf_q("a$(x)"), "a\\$\\(x\\)");
        assert_eq!(bash_printf_q(""), "''");
        assert_eq!(bash_printf_q("a\tb"), "$'a\\tb'");
        assert_eq!(bash_printf_q("aéb"), "$'a\\303\\251b'");
    }

    // Keep the fixture share/prefix fields alive for Drop-based cleanup.
    #[test]
    fn fixture_paths_are_private() {
        let fx = Fixture::new("paths");
        assert!(fx.share.join("examples").is_dir());
        assert!(fx.prefix.join("egresslock").is_file());
    }
}
