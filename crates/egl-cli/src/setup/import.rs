//! `egresslock-setup import` — the profile-directory writer (EGL-795
//! D8, replacing the EGL-691 pair writer).
//!
//! Source rules: `--from <PROFILE_DIR>` is a directory containing
//! readable regular files `profile.conf` (required) and
//! `proxy.allowlist` (required unless `--allowlist PATH` overrides it),
//! plus optional `direct.allowlist` (absent materializes an empty
//! `0600` file). The profile name defaults to the directory basename
//! and is overridable with `--profile NAME`.
//!
//! Commit rules: the staged profile directory is validated through the
//! account's engine (`network`, `allowlist`, `allowlist --direct`),
//! then either atomically renamed into `<confdir>/profiles/<name>`
//! (fresh destination) or, with `--force`, replaces the three policy
//! files in an existing profile directory allowlist-first with a
//! pre-backup and rollback. A failed restore preserves and discloses
//! the `.import-backup.<rand>` directory fail-closed.

use std::fs;
use std::io::{self, Write};
use std::os::unix::fs::DirBuilderExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::str::FromStr;

use egl_model::diag::ExitCode;
use egl_model::policy::ProfileName;
use egl_sys::fs::{create_dir_0700_for_account, fsync_dir, write_new_file_0600_for_account};
use egl_sys::lock::validate_profile_state_dir;
use egl_sys::process::{
    account_can_read, effective_uid, revoke_pending_path, AccountExec, AccountIdentity,
    MountOverlay,
};

use super::{
    acquire_writer_lock, ensure_account_confdir_0700, ensure_account_profiles_dir,
    legacy_guard_confdir, SetupContext,
};

/// One `import` request (the CLI parser resolves the paths; this
/// module owns every write).
#[derive(Clone, Debug)]
pub struct ImportRequest<'a> {
    /// The account/prefix/share/lock context.
    pub ctx: &'a SetupContext,
    /// `--from`: the absolute profile directory.
    pub source_dir: &'a Path,
    /// `--profile`: optional destination profile override.
    pub profile_name: Option<&'a str>,
    /// `--allowlist`: the optional explicit proxy allowlist override.
    pub allowlist_source: Option<&'a Path>,
    /// `--force`: replace a differing or torn regular destination
    /// profile directory.
    pub force: bool,
}

/// The writer outcome; `profile` is the resolved profile name
/// (EGL-333 names it in the post-`init` next-steps block).
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct ImportOutcome {
    /// `0` success / `1` refusal / `2` usage.
    pub exit: ExitCode,
    /// The destination profile once resolved from `--profile` / basename.
    pub profile: Option<String>,
}

impl ImportOutcome {
    fn fail() -> Self {
        Self {
            exit: ExitCode::FailClosed,
            profile: None,
        }
    }

    fn with_profile(mut self, profile: Option<String>) -> Self {
        self.profile = profile;
        self
    }

    fn with_exit(mut self, exit: ExitCode) -> Self {
        self.exit = exit;
        self
    }

    fn ok(profile: Option<String>) -> Self {
        Self {
            exit: ExitCode::Ok,
            profile,
        }
    }
}

/// Readable bytes for the three source files.
struct SourceFiles {
    profile: String,
    conf: Vec<u8>,
    proxy: Vec<u8>,
    direct: Vec<u8>,
}

/// `import_pair`: validate the source profile directory, stage an
/// account-owned copy, validate it as the account through the deployed
/// engine, then commit it atomically (or with backup/rollback under
/// `--force`).
///
/// # Errors
/// Only an output-sink failure; every policy/OS refusal is a returned
/// `ExitCode` after the diagnostic.
pub fn import_pair(
    request: &ImportRequest<'_>,
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
) -> io::Result<ImportOutcome> {
    let ctx = request.ctx;
    let account = &ctx.account;

    // D4: fail closed on an unmigrated v0.15 confdir before mutating.
    if let Some(code) = legacy_guard_confdir(ctx, stderr)? {
        return Ok(ImportOutcome::fail().with_exit(code));
    }

    // --- source directory shape (no confdir mutation) ---
    if request.source_dir.as_os_str().is_empty() {
        writeln!(stderr, "egresslock-setup: import: --from is required")?;
        return Ok(ImportOutcome::fail().with_exit(ExitCode::Usage));
    }
    let src_dir_meta = match fs::symlink_metadata(request.source_dir) {
        Ok(meta) => meta,
        Err(err) if err.kind() == io::ErrorKind::NotFound => {
            writeln!(
                stderr,
                "egresslock-setup: import: profile directory not found: {}",
                request.source_dir.display()
            )?;
            return Ok(ImportOutcome::fail());
        }
        Err(err) => {
            writeln!(
                stderr,
                "egresslock-setup: import: cannot inspect --from {}: {err}",
                request.source_dir.display()
            )?;
            return Ok(ImportOutcome::fail());
        }
    };
    if !src_dir_meta.is_dir() {
        let kind = if src_dir_meta.file_type().is_symlink() {
            "a symbolic link"
        } else if src_dir_meta.is_file() {
            "a regular file"
        } else {
            "not a directory"
        };
        writeln!(
            stderr,
            "egresslock-setup: import: --from expects a profile directory, got {kind}: {}",
            request.source_dir.display()
        )?;
        return Ok(ImportOutcome::fail().with_exit(ExitCode::Usage));
    }

    // --- resolve + validate the profile name ---
    let profile = match request.profile_name {
        Some(name) if !name.is_empty() => name.to_owned(),
        _ => match request.source_dir.file_name() {
            Some(name) => name.to_string_lossy().into_owned(),
            None => {
                writeln!(
                    stderr,
                    "egresslock-setup: import: cannot derive a profile name from --from {}; pass --profile NAME",
                    request.source_dir.display()
                )?;
                return Ok(ImportOutcome::fail().with_exit(ExitCode::Usage));
            }
        },
    };
    if !ProfileName::is_valid_syntax(&profile) {
        writeln!(
            stderr,
            "egresslock-setup: import: invalid profile name '{profile}' (expected [a-z0-9][a-z0-9-]*, 1-63 chars, must not start with '-')"
        )?;
        return Ok(ImportOutcome::fail()
            .with_exit(ExitCode::Usage)
            .with_profile(Some(profile)));
    }
    if profile == "all" {
        writeln!(
            stderr,
            "egresslock-setup: import: profile name 'all' is reserved (the word is used by \
             'egresslock teardown all'); choose another name"
        )?;
        return Ok(ImportOutcome::fail()
            .with_exit(ExitCode::Usage)
            .with_profile(Some(profile)));
    }
    if profile == "v6deny" {
        writeln!(
            stderr,
            "egresslock-setup: import: profile name 'v6deny' is reserved (the name derives the \
             shared IPv6-deny chain 'p_v6deny'); choose another name"
        )?;
        return Ok(ImportOutcome::fail()
            .with_exit(ExitCode::Usage)
            .with_profile(Some(profile)));
    }
    if ProfileName::from_str(&profile).is_err() {
        writeln!(
            stderr,
            "egresslock-setup: import: invalid profile name '{profile}' (expected [a-z0-9][a-z0-9-]*, 1-63 chars, must not start with '-')"
        )?;
        return Ok(ImportOutcome::fail()
            .with_exit(ExitCode::Usage)
            .with_profile(Some(profile)));
    }

    // --- source files ---
    let src_conf_path = request.source_dir.join("profile.conf");
    let src_proxy_path = match request.allowlist_source {
        Some(path) => path.to_path_buf(),
        None => request.source_dir.join("proxy.allowlist"),
    };
    let src_direct_path = request.source_dir.join("direct.allowlist");

    let conf = match read_source_file(&src_conf_path, "profile.conf", account, stderr, true)? {
        Some(bytes) => bytes,
        None => return Ok(ImportOutcome::fail().with_profile(Some(profile))),
    };
    let proxy_label = if request.allowlist_source.is_some() {
        "--allowlist file"
    } else {
        "proxy.allowlist"
    };
    let proxy = match read_source_file(&src_proxy_path, proxy_label, account, stderr, true)? {
        Some(bytes) => bytes,
        None => return Ok(ImportOutcome::fail().with_profile(Some(profile))),
    };
    let direct =
        match read_source_file(&src_direct_path, "direct.allowlist", account, stderr, false)? {
            Some(bytes) => bytes,
            None => return Ok(ImportOutcome::fail().with_profile(Some(profile))),
        };
    let source = SourceFiles {
        profile: profile.clone(),
        conf,
        proxy,
        direct,
    };

    // --- serialized writer ---
    let _guard = match acquire_writer_lock(ctx, stderr)? {
        Ok(guard) => guard,
        Err(code) => {
            return Ok(ImportOutcome::fail()
                .with_exit(code)
                .with_profile(Some(profile)))
        }
    };

    // Re-check D4 under the lock: a legacy file appearing between the
    // first guard and the commit still stops the import before staging.
    if let Some(code) = legacy_guard_confdir(ctx, stderr)? {
        return Ok(ImportOutcome::fail()
            .with_exit(code)
            .with_profile(Some(profile)));
    }

    let profiles_dir = ctx.confdir.join("profiles");
    match fs::symlink_metadata(&profiles_dir) {
        Ok(meta) if meta.file_type().is_symlink() || !meta.is_dir() => {
            writeln!(
                stderr,
                "egresslock-setup: import: refusing: {} is not a directory (or is a symbolic link)",
                profiles_dir.display()
            )?;
            return Ok(ImportOutcome::fail().with_profile(Some(profile)));
        }
        Ok(_) | Err(_) => {}
    }
    let dest_dir = profiles_dir.join(&profile);
    let existing_dest_kind = dest_kind(&dest_dir);

    // EGL-825 D2: a fresh destination (profiles/<profile> absent) creates
    // a new profile even with --force. Refuse fail-closed when runtime
    // state from a prior incarnation survives under the account state
    // directory; an existing profile directory replaced with --force is
    // intentionally allowed to keep its state (see D3 disclosure below).
    if existing_dest_kind == DestKind::Absent {
        if let Err(conflict) =
            crate::cmds::common::check_absent_profile_runtime_state(account, &profile)
        {
            write_profile_state_conflict(&conflict, &profile, account, stderr)?;
            return Ok(ImportOutcome::fail().with_profile(Some(profile)));
        }
    }

    // Existing destination without --force: no-op if identical, else
    // refuse as torn/differing (destination untouched).
    if !request.force {
        match existing_dest_kind {
            DestKind::Absent => {}
            DestKind::Directory => {
                if let Some(outcome) = compare_existing_destination(
                    ctx,
                    &dest_dir,
                    &source,
                    &src_conf_path,
                    &src_proxy_path,
                    stdout,
                    stderr,
                )? {
                    return Ok(outcome);
                }
            }
            DestKind::Symlink => {
                refuse_dest_nonregular(stderr, &dest_dir, "a symbolic link")?;
                return Ok(ImportOutcome::fail().with_profile(Some(profile)));
            }
            DestKind::Other => {
                refuse_dest_nonregular(stderr, &dest_dir, "not a directory")?;
                return Ok(ImportOutcome::fail().with_profile(Some(profile)));
            }
        }
    } else {
        match existing_dest_kind {
            DestKind::Absent | DestKind::Directory => {}
            DestKind::Symlink => {
                refuse_dest_nonregular(stderr, &dest_dir, "a symbolic link")?;
                return Ok(ImportOutcome::fail().with_profile(Some(profile)));
            }
            DestKind::Other => {
                refuse_dest_nonregular(stderr, &dest_dir, "not a directory")?;
                return Ok(ImportOutcome::fail().with_profile(Some(profile)));
            }
        }
    }

    // --- stage `<confdir>/.import.<rand>/profiles/<name>/...` ---
    if let Err(err) = ensure_account_confdir_0700(ctx) {
        writeln!(
            stderr,
            "egresslock-setup: import: cannot create {} as {} ({err})",
            ctx.confdir.display(),
            account.name
        )?;
        return Ok(ImportOutcome::fail().with_profile(Some(profile)));
    }
    let stage = match make_private_dir(&ctx.confdir, ".import.", account) {
        Ok(path) => path,
        Err(_) => {
            writeln!(
                stderr,
                "egresslock-setup: import: cannot create a staging directory in {}",
                ctx.confdir.display()
            )?;
            return Ok(ImportOutcome::fail().with_profile(Some(profile)));
        }
    };
    let stage_profiles = stage.join("profiles");
    let stage_profile_dir = stage_profiles.join(&profile);
    if let Err(err) = stage_profile_tree(ctx, &stage_profiles, &stage_profile_dir, &source) {
        cleanup_stage_tree(&stage, &profile, stderr, "the destination was not changed")?;
        writeln!(
            stderr,
            "egresslock-setup: import: could not stage the profile as {}: {err}",
            account.name
        )?;
        return Ok(ImportOutcome::fail().with_profile(Some(profile)));
    }
    #[cfg(test)]
    run_after_stage_hook(&ctx.confdir);

    // --- staged validation as the account ---
    match validate_staged(
        ctx,
        stderr,
        &stage,
        &stage_profile_dir,
        &source,
        &src_conf_path,
        &src_proxy_path,
        &src_direct_path,
    ) {
        Ok(true) => {}
        Ok(false) => {
            cleanup_stage_tree(&stage, &profile, stderr, "the destination was not changed")?;
            return Ok(ImportOutcome::fail().with_profile(Some(profile)));
        }
        Err(err) => {
            cleanup_stage_tree(&stage, &profile, stderr, "the destination was not changed")?;
            return Err(err);
        }
    }

    // --- pre-commit reclassification ---
    let now = dest_kind(&dest_dir);
    match (request.force, now) {
        (false, DestKind::Absent) => {}
        (false, DestKind::Directory) => {
            // A directory appeared while staging: with no --force, treat
            // it like any existing destination (refuse, nothing kept).
            writeln!(
                stderr,
                "egresslock-setup: import: refusing: destination profile appeared during the import: {}",
                dest_dir.display()
            )?;
            writeln!(
                stderr,
                "  fix: re-run this import to apply the normal profile rules; nothing from this run was kept"
            )?;
            cleanup_stage_tree(&stage, &profile, stderr, "the destination was not changed")?;
            return Ok(ImportOutcome::fail().with_profile(Some(profile)));
        }
        (_, DestKind::Symlink) => {
            refuse_dest_nonregular(stderr, &dest_dir, "a symbolic link")?;
            cleanup_stage_tree(&stage, &profile, stderr, "the destination was not changed")?;
            return Ok(ImportOutcome::fail().with_profile(Some(profile)));
        }
        (_, DestKind::Other) => {
            refuse_dest_nonregular(stderr, &dest_dir, "not a directory")?;
            cleanup_stage_tree(&stage, &profile, stderr, "the destination was not changed")?;
            return Ok(ImportOutcome::fail().with_profile(Some(profile)));
        }
        (true, DestKind::Absent | DestKind::Directory) => {}
    }

    // --- commit ---
    let profiles_dir = match ensure_account_profiles_dir(ctx) {
        Ok(path) => path,
        Err(err) => {
            cleanup_stage_tree(&stage, &profile, stderr, "the destination was not changed")?;
            writeln!(
                stderr,
                "egresslock-setup: import: cannot create {} as {} ({err})",
                profiles_dir.display(),
                account.name
            )?;
            return Ok(ImportOutcome::fail().with_profile(Some(profile)));
        }
    };

    if existing_dest_kind == DestKind::Absent && now == DestKind::Absent {
        commit_fresh(
            ctx,
            stdout,
            stderr,
            &stage,
            &stage_profile_dir,
            &profiles_dir,
            &dest_dir,
            &profile,
        )
    } else {
        commit_replace(
            ctx,
            stdout,
            stderr,
            &stage,
            &stage_profile_dir,
            &dest_dir,
            &profile,
        )
    }
}

/// Compare an existing destination directory against the source profile
/// and either succeed as a no-op (validated live) or refuse fail-closed.
fn compare_existing_destination(
    ctx: &SetupContext,
    dest_dir: &Path,
    source: &SourceFiles,
    src_conf_path: &Path,
    src_proxy_path: &Path,
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
) -> io::Result<Option<ImportOutcome>> {
    let profile = &source.profile;
    let dest_conf = dest_dir.join("profile.conf");
    let dest_proxy = dest_dir.join("proxy.allowlist");
    let dest_direct = dest_dir.join("direct.allowlist");

    let mut nonregular = None;
    for (label, path) in [
        ("profile.conf", &dest_conf),
        ("proxy.allowlist", &dest_proxy),
        ("direct.allowlist", &dest_direct),
    ] {
        if let Ok(meta) = fs::symlink_metadata(path) {
            if meta.file_type().is_symlink() || !meta.is_file() {
                nonregular = Some((label, path.clone(), meta));
                break;
            }
        }
    }
    if let Some((label, path, meta)) = nonregular {
        let kind = if meta.file_type().is_symlink() {
            "a symbolic link"
        } else if meta.is_dir() {
            "a directory"
        } else {
            "not a regular file"
        };
        writeln!(
            stderr,
            "egresslock-setup: import: refusing: destination {label} is {kind}: {}",
            path.display()
        )?;
        writeln!(
            stderr,
            "  fix: move it aside (only that path moves), then re-run this import; --force cannot replace it"
        )?;
        return Ok(Some(
            ImportOutcome::fail().with_profile(Some(profile.clone())),
        ));
    }

    let conf_present = dest_conf.is_file();
    let proxy_present = dest_proxy.is_file();
    if !conf_present || !proxy_present {
        writeln!(
            stderr,
            "egresslock-setup: import: refusing: destination profile is torn: {}{}{}",
            if conf_present {
                format!("present {}, ", dest_conf.display())
            } else {
                format!("missing {}, ", dest_conf.display())
            },
            if proxy_present {
                format!("present {}", dest_proxy.display())
            } else {
                format!("missing {}", dest_proxy.display())
            },
            if dest_direct.exists() {
                format!(", present {}", dest_direct.display())
            } else {
                String::new()
            }
        )?;
        writeln!(
            stderr,
            "  fix: re-run with --force to replace the whole profile, or restore the missing file first"
        )?;
        return Ok(Some(
            ImportOutcome::fail().with_profile(Some(profile.clone())),
        ));
    }

    let conf_same = same_bytes(&dest_conf, source.conf.as_slice());
    let proxy_same = same_bytes(&dest_proxy, source.proxy.as_slice());
    let direct_same = if dest_direct.is_file() {
        same_bytes(&dest_direct, source.direct.as_slice())
    } else {
        source.direct.is_empty()
    };
    if !(conf_same && proxy_same && direct_same) {
        writeln!(
            stderr,
            "egresslock-setup: import: refusing: destination profile differs: {}",
            dest_dir.display()
        )?;
        writeln!(
            stderr,
            "  fix: re-run with --force to replace the profile, or move the destination profile aside"
        )?;
        return Ok(Some(
            ImportOutcome::fail().with_profile(Some(profile.clone())),
        ));
    }

    if !validate_live_pair(
        ctx,
        profile,
        src_conf_path,
        src_proxy_path,
        dest_dir,
        stderr,
    )? {
        return Ok(Some(
            ImportOutcome::fail().with_profile(Some(profile.clone())),
        ));
    }
    writeln!(
        stdout,
        "egresslock-setup: import: unchanged ({})",
        dest_dir.display()
    )?;
    Ok(Some(ImportOutcome::ok(Some(profile.clone()))))
}

/// Run the live destination profile through the engine (no staged
/// overlay; the account home already points at the destination).
fn validate_live_pair(
    ctx: &SetupContext,
    profile: &str,
    src_conf: &Path,
    src_proxy: &Path,
    dest_dir: &Path,
    stderr: &mut dyn Write,
) -> io::Result<bool> {
    let runs = [
        vec!["network", profile],
        vec!["allowlist", profile],
        vec!["allowlist", profile, "--direct"],
    ];
    for args in runs {
        let run = run_engine(ctx, &args, None)?;
        if !run.success() {
            writeln!(
                stderr,
                "egresslock-setup: import: destination profile failed validation: {}",
                dest_dir.display()
            )?;
            let shown = ctx.confdir.clone();
            let stage = ctx.confdir.join("profiles").join(profile);
            for line in String::from_utf8_lossy(&run.stderr).lines() {
                let relayed = relay_paths(line, &shown, &stage, profile, src_conf, src_proxy);
                writeln!(stderr, "  {relayed}")?;
            }
            writeln!(
                stderr,
                "  fix: edit the source profile directory {} (profile.conf and its allowlists), then re-run this import; the destination was not changed.",
                src_conf.parent().unwrap_or_else(|| Path::new(".")).display()
            )?;
            return Ok(false);
        }
    }
    Ok(true)
}

/// Write the staged profile tree (`0700` dirs, `0600` account-owned
/// files) under the fresh stage directory.
fn stage_profile_tree(
    ctx: &SetupContext,
    stage_profiles: &Path,
    stage_profile_dir: &Path,
    source: &SourceFiles,
) -> io::Result<()> {
    let account = &ctx.account;
    create_dir_0700_for_account(stage_profiles, account.uid, account.gid)?;
    create_dir_0700_for_account(stage_profile_dir, account.uid, account.gid)?;
    // Allowlists first, profile.conf last (same publish discipline as
    // init): a partial staging tree never has a conf without an
    // allowlist.
    write_new_file_0600_for_account(
        &stage_profile_dir.join("proxy.allowlist"),
        &source.proxy,
        account.uid,
        account.gid,
    )?;
    write_new_file_0600_for_account(
        &stage_profile_dir.join("direct.allowlist"),
        &source.direct,
        account.uid,
        account.gid,
    )?;
    write_new_file_0600_for_account(
        &stage_profile_dir.join("profile.conf"),
        &source.conf,
        account.uid,
        account.gid,
    )?;
    Ok(())
}

/// Validate the staged profile as the account through the deployed
/// engine: `network <name>`, `allowlist <name>`, and
/// `allowlist <name> --direct`.
#[allow(clippy::too_many_arguments)]
fn validate_staged(
    ctx: &SetupContext,
    stderr: &mut dyn Write,
    stage: &Path,
    stage_profile_dir: &Path,
    source: &SourceFiles,
    src_conf: &Path,
    src_proxy: &Path,
    src_direct: &Path,
) -> io::Result<bool> {
    let mut result = ValidationResult::default();
    if using_root_mount() {
        let overlay = MountOverlay {
            stage: stage.to_path_buf(),
            target: ctx.confdir.clone(),
        };
        result.shown_prefix = Some(ctx.confdir.clone());
        let args_list: [Vec<&str>; 3] = [
            vec!["network", &source.profile],
            vec!["allowlist", &source.profile],
            vec!["allowlist", &source.profile, "--direct"],
        ];
        for args in args_list {
            let run = run_engine(ctx, &args, Some(&overlay))?;
            if run.sentinel_mount() {
                result.stderr =
                    "egresslock-setup: import: cannot validate the staged profile: mount namespaces \
                     are unavailable on this host (unshare -m failed); refusing to touch the \
                     destination\n"
                        .as_bytes()
                        .to_vec();
                result.rc = Some(1);
                result.mount_unavailable = true;
                break;
            }
            let success = run.success();
            result.rc = run.code;
            result.stderr = run.stderr;
            if !success {
                break;
            }
        }
    } else {
        let Some(home) = make_validation_home(stage)? else {
            return Ok(false);
        };
        result.shown_prefix = Some(home.join(".config/egresslock"));
        let args_list: [Vec<&str>; 3] = [
            vec!["network", &source.profile],
            vec!["allowlist", &source.profile],
            vec!["allowlist", &source.profile, "--direct"],
        ];
        for args in args_list {
            let run = run_engine_with_home(ctx, &args, &home)?;
            let success = run.success();
            result.rc = run.code;
            result.stderr = run.stderr;
            if !success {
                break;
            }
        }
        cleanup_validation_home(&home, &mut result.leftover)?;
    }

    if result.mount_unavailable {
        let text = String::from_utf8_lossy(&result.stderr).into_owned();
        for line in text.lines() {
            writeln!(stderr, "{line}")?;
        }
        return Ok(false);
    }
    if !result.success() {
        writeln!(
            stderr,
            "egresslock-setup: import: staged profile failed validation as {}:",
            ctx.account.name
        )?;
        let shown_prefix = result.shown_prefix.clone().unwrap_or_default();
        for line in String::from_utf8_lossy(&result.stderr).lines() {
            if line.starts_with("  fix: ") || line.starts_with("       (") {
                continue;
            }
            let relayed = relay_paths(
                line,
                &shown_prefix,
                stage_profile_dir,
                &source.profile,
                src_conf,
                src_proxy,
            );
            let relayed = relayed
                .replace(
                    &stage_profile_dir
                        .join("direct.allowlist")
                        .display()
                        .to_string(),
                    &src_direct.display().to_string(),
                )
                .replace(
                    &shown_prefix
                        .join("profiles")
                        .join(&source.profile)
                        .join("direct.allowlist")
                        .display()
                        .to_string(),
                    &src_direct.display().to_string(),
                );
            writeln!(stderr, "  {relayed}")?;
        }
        writeln!(
            stderr,
            "  fix: edit the source profile directory {} (profile.conf and its allowlists), then re-run this import; the destination was not changed.",
            src_conf.parent().unwrap_or_else(|| Path::new(".")).display()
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

fn using_root_mount() -> bool {
    effective_uid() == 0
}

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
    cmd.env("ARCMOCK_PASSWD_HOME", home);
    run_command(cmd)
}

fn run_command(mut cmd: Command) -> io::Result<EngineRun> {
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

fn cleanup_validation_home(home: &Path, leftover: &mut Vec<String>) -> io::Result<()> {
    let _ = fs::remove_file(home.join(".config/egresslock"));
    let _ = fs::remove_dir(home.join(".config"));
    if fs::remove_dir(home).is_err() {
        leftover.push(home.display().to_string());
    }
    Ok(())
}

/// Rewrite staged/shown paths back to the operator's source profile
/// directory so validation errors point at the files to fix.
fn relay_paths(
    line: &str,
    shown_prefix: &Path,
    stage_profile_dir: &Path,
    profile: &str,
    src_conf: &Path,
    src_proxy: &Path,
) -> String {
    let src_dir = src_conf.parent().unwrap_or_else(|| Path::new("."));
    let mut tokens: Vec<String> = Vec::new();
    let mut values: Vec<String> = Vec::new();
    for (profile_dir, prefix) in [
        (stage_profile_dir, None),
        (
            &shown_prefix.join("profiles").join(profile),
            Some(shown_prefix),
        ),
    ] {
        let _ = prefix;
        push_pair(
            &mut tokens,
            &mut values,
            profile_dir.join("profile.conf"),
            src_conf.to_path_buf(),
        );
        push_pair(
            &mut tokens,
            &mut values,
            profile_dir.join("proxy.allowlist"),
            src_proxy.to_path_buf(),
        );
        push_pair(
            &mut tokens,
            &mut values,
            profile_dir.join("direct.allowlist"),
            src_dir.join("direct.allowlist"),
        );
    }
    if !stage_profile_dir.as_os_str().is_empty() {
        push_pair(
            &mut tokens,
            &mut values,
            stage_profile_dir.to_path_buf(),
            src_dir.to_path_buf(),
        );
    }
    let shown_dir = shown_prefix.join("profiles").join(profile);
    if !shown_prefix.as_os_str().is_empty() {
        push_pair(&mut tokens, &mut values, shown_dir, src_dir.to_path_buf());
    }
    if !shown_prefix.as_os_str().is_empty() {
        push_pair(
            &mut tokens,
            &mut values,
            shown_prefix.join(""),
            src_dir.join(""),
        );
    }
    tokens.push(src_conf.display().to_string());
    values.push(src_conf.display().to_string());
    tokens.push(src_proxy.display().to_string());
    values.push(src_proxy.display().to_string());

    let mut relayed = line.to_owned();
    for (index, token) in tokens.iter().enumerate() {
        if token.is_empty() {
            continue;
        }
        let placeholder = format!("\u{1f}EGL795M{index}\u{1e}");
        relayed = relayed.replace(token, &placeholder);
    }
    for (index, value) in values.iter().enumerate() {
        if tokens[index].is_empty() {
            continue;
        }
        let placeholder = format!("\u{1f}EGL795M{index}\u{1e}");
        relayed = relayed.replace(&placeholder, value);
    }
    relayed
}

fn push_pair(tokens: &mut Vec<String>, values: &mut Vec<String>, token: PathBuf, value: PathBuf) {
    tokens.push(token.display().to_string());
    values.push(value.display().to_string());
}

/// Fresh destination: atomic directory rename + fsync of `profiles/`.
#[allow(clippy::too_many_arguments)]
fn commit_fresh(
    _ctx: &SetupContext,
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
    stage: &Path,
    stage_profile_dir: &Path,
    profiles_dir: &Path,
    dest_dir: &Path,
    profile: &str,
) -> io::Result<ImportOutcome> {
    let fail = || ImportOutcome::fail().with_profile(Some(profile.to_owned()));
    if let Err(err) = rename_or_fault(CommitFault::FreshDir, stage_profile_dir, dest_dir) {
        cleanup_stage_tree(stage, profile, stderr, "the destination was not changed")?;
        writeln!(
            stderr,
            "egresslock-setup: import: could not commit the profile directory: {err}"
        )?;
        return Ok(fail());
    }
    if let Err(err) = fsync_dir(profiles_dir) {
        // Undo the just-installed directory (known profile files) and
        // report fail-closed.
        let _ = cleanup_profile_dir(dest_dir, profile, stderr, "the destination was not changed");
        cleanup_stage_tree(stage, profile, stderr, "the destination was not changed")?;
        writeln!(
            stderr,
            "egresslock-setup: import: could not sync {} after installing the profile: {err}",
            profiles_dir.display()
        )?;
        return Ok(fail());
    }
    cleanup_stage_tree(stage, profile, stderr, "the profile was installed")?;
    writeln!(
        stdout,
        "egresslock-setup: import: installed profile '{profile}' at {}",
        dest_dir.display()
    )?;
    Ok(ImportOutcome::ok(Some(profile.to_owned())))
}

/// `--force` replacement of an existing regular profile directory:
/// back up the trio, replace allowlist-first, roll back on any failure.
#[allow(clippy::too_many_arguments)]
fn commit_replace(
    ctx: &SetupContext,
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
    stage: &Path,
    stage_profile_dir: &Path,
    dest_dir: &Path,
    profile: &str,
) -> io::Result<ImportOutcome> {
    let account = &ctx.account;
    let fail = || ImportOutcome::fail().with_profile(Some(profile.to_owned()));
    let backup = match make_private_dir(&ctx.confdir, ".import-backup.", account) {
        Ok(path) => path,
        Err(_) => {
            cleanup_stage_tree(stage, profile, stderr, "the destination was not changed")?;
            writeln!(
                stderr,
                "egresslock-setup: import: cannot create a backup directory in {}",
                ctx.confdir.display()
            )?;
            return Ok(fail());
        }
    };

    // Verify every pre-existing policy file is a regular file before
    // moving anything (a symlink/dir/special file is refused and
    // --force cannot replace it).
    let names = ["profile.conf", "proxy.allowlist", "direct.allowlist"];
    let mut present = [false; 3];
    for (index, name) in names.iter().enumerate() {
        match fs::symlink_metadata(dest_dir.join(name)) {
            Ok(meta) if meta.file_type().is_symlink() || !meta.is_file() => {
                refuse_dest_nonregular(stderr, &dest_dir.join(name), "not a regular file")?;
                cleanup_backup_dir(&backup, stderr, "the destination was not changed")?;
                cleanup_stage_tree(stage, profile, stderr, "the destination was not changed")?;
                return Ok(fail());
            }
            Ok(_) => present[index] = true,
            Err(err) if err.kind() == io::ErrorKind::NotFound => {}
            Err(_) => {
                writeln!(
                    stderr,
                    "egresslock-setup: import: cannot inspect {}",
                    dest_dir.join(name).display()
                )?;
                cleanup_backup_dir(&backup, stderr, "the destination was not changed")?;
                cleanup_stage_tree(stage, profile, stderr, "the destination was not changed")?;
                return Ok(fail());
            }
        }
    }

    // Backup: rename each pre-existing policy file into the private
    // backup directory.
    let mut backed_up = [false; 3];
    for (index, name) in names.iter().enumerate() {
        if !present[index] {
            continue;
        }
        let fault = match index {
            0 => CommitFault::BackupConf,
            1 => CommitFault::BackupProxy,
            _ => CommitFault::BackupDirect,
        };
        match rename_or_fault(fault, &dest_dir.join(name), &backup.join(name)) {
            Ok(()) => backed_up[index] = true,
            Err(_) => {
                let restore_ok = restore_backups(&backup, dest_dir, &names, &backed_up);
                if restore_ok {
                    cleanup_backup_dir(&backup, stderr, "the destination was not changed")?;
                } else {
                    writeln!(
                        stderr,
                        "egresslock-setup: import: could not back up the existing profile, and automatic restore failed; pre-run bytes are preserved in {}",
                        backup.display()
                    )?;
                    writeln!(
                        stderr,
                        "  fix: restore the pre-run files from {} before retrying",
                        backup.display()
                    )?;
                }
                cleanup_stage_tree(stage, profile, stderr, "the destination was not changed")?;
                if restore_ok {
                    writeln!(
                        stderr,
                        "egresslock-setup: import: could not back up the existing profile; nothing changed"
                    )?;
                }
                return Ok(fail());
            }
        }
    }

    // Commit: proxy.allowlist, direct.allowlist, then profile.conf last.
    let commit_order = [1usize, 2, 0];
    let mut installed = [false; 3];
    let mut failed = false;
    for index in commit_order {
        let name = names[index];
        let fault = match index {
            0 => CommitFault::CommitConf,
            1 => CommitFault::CommitProxy,
            _ => CommitFault::CommitDirect,
        };
        match rename_or_fault(fault, &stage_profile_dir.join(name), &dest_dir.join(name)) {
            Ok(()) => installed[index] = true,
            Err(_) => {
                failed = true;
                break;
            }
        }
    }
    if !failed
        && (fsync_dir(dest_dir).is_err() || fsync_dir(&ctx.confdir.join("profiles")).is_err())
    {
        failed = true;
    }

    if failed {
        let mut restore_ok = true;
        for (index, name) in names.iter().enumerate() {
            if installed[index] && fs::remove_file(dest_dir.join(name)).is_err() {
                restore_ok = false;
            }
        }
        if !restore_backups(&backup, dest_dir, &names, &backed_up) {
            restore_ok = false;
        }
        let _ = fsync_dir(dest_dir);
        cleanup_stage_tree(stage, profile, stderr, "the destination was not changed")?;
        if !restore_ok {
            writeln!(
                stderr,
                "egresslock-setup: import: could not commit the profile, and automatic restore failed; pre-run bytes are preserved in {}",
                backup.display()
            )?;
            writeln!(
                stderr,
                "  fix: restore the pre-run files from {} before retrying",
                backup.display()
            )?;
        } else {
            cleanup_backup_dir(&backup, stderr, "the destination was not changed")?;
            writeln!(
                stderr,
                "egresslock-setup: import: could not commit the profile; destination restored"
            )?;
        }
        return Ok(fail());
    }

    cleanup_backup_dir(&backup, stderr, "the profile was installed")?;
    cleanup_stage_tree(stage, profile, stderr, "the profile was installed")?;
    writeln!(
        stdout,
        "egresslock-setup: import: installed profile '{profile}' at {}",
        dest_dir.display()
    )?;
    // EGL-825 D3: replacing policy in place preserves the profile's
    // runtime state; disclose a preserved unfinished revocation so the
    // operator knows to run ensure to drain it under the replaced policy.
    let pending = revoke_pending_path(&ctx.account.home, profile);
    if validate_profile_state_dir(&ctx.account, profile).is_ok() {
        if let Ok(meta) = fs::symlink_metadata(&pending) {
            let regular = meta.file_type().is_file() && !meta.file_type().is_symlink();
            if !regular || meta.len() > 0 {
                writeln!(
                    stdout,
                    "egresslock-setup: import: note: preserved pending-revocation record {} for \
                     profile '{}' — run as {}: egresslock ensure {} to apply the replaced \
                     policy and complete unfinished revocations",
                    pending.display(),
                    profile,
                    ctx.account.name,
                    profile
                )?;
            }
        }
    }
    Ok(ImportOutcome::ok(Some(profile.to_owned())))
}

/// EGL-825 D2: render a fresh-destination profile-recreation conflict,
/// naming the surviving state path(s) and the exact remediation.
fn write_profile_state_conflict(
    conflict: &crate::cmds::common::ProfileStateConflict,
    profile: &str,
    account: &AccountIdentity,
    stderr: &mut dyn Write,
) -> io::Result<()> {
    match conflict {
        crate::cmds::common::ProfileStateConflict::InvalidStatePath { detail } => {
            writeln!(
                stderr,
                "egresslock-setup: import: refusing: cannot verify runtime state for profile \
                 '{profile}': {detail}"
            )?;
            writeln!(
                stderr,
                "  fix: move the symlink or non-directory aside (only that path moves) or fix \
                 its permissions, then re-run this import; the destination was not changed"
            )?;
        }
        crate::cmds::common::ProfileStateConflict::Unreadable { path, err } => {
            writeln!(
                stderr,
                "egresslock-setup: import: refusing: cannot inspect runtime state '{}' for \
                 profile '{profile}': {err}",
                path.display()
            )?;
            writeln!(
                stderr,
                "  fix: make the profile state directory inspectable by {}, then re-run this \
                 import; the destination was not changed",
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
                "egresslock-setup: import: refusing: existing runtime state found for profile \
                 '{profile}' ({})",
                found.join("; ")
            )?;
            if let Some(pending) = pending_path {
                writeln!(
                    stderr,
                    "  fix: confirm previous workloads/flows are gone via sudo -u {} egresslock \
                     teardown {profile} and archive or remove the resolved pending-revocation \
                     record '{}' before recreating '{profile}'",
                    account.name,
                    pending.display()
                )?;
            }
            if let Some(pins) = pin_path {
                writeln!(
                    stderr,
                    "  fix: run sudo -u {} egresslock teardown {profile} to sweep leftover \
                     runtime objects and remove stale pins '{}'",
                    account.name,
                    pins.display()
                )?;
            }
            writeln!(stderr, "  the destination was not changed (fail closed)")?;
        }
    }
    Ok(())
}

/// Move backed-up files back to `dest_dir` (`Restore*` test faults).
fn restore_backups(
    backup: &Path,
    dest_dir: &Path,
    names: &[&str; 3],
    backed_up: &[bool; 3],
) -> bool {
    let mut ok = true;
    for (index, name) in names.iter().enumerate() {
        if !backed_up[index] {
            continue;
        }
        let fault = match index {
            0 => CommitFault::RestoreConf,
            1 => CommitFault::RestoreProxy,
            _ => CommitFault::RestoreDirect,
        };
        if rename_or_fault(fault, &backup.join(name), &dest_dir.join(name)).is_err() {
            ok = false;
        }
    }
    ok
}

fn refuse_dest_nonregular(stderr: &mut dyn Write, path: &Path, kind: &str) -> io::Result<()> {
    writeln!(
        stderr,
        "egresslock-setup: import: refusing: destination {} is {kind}",
        path.display()
    )?;
    writeln!(
        stderr,
        "  fix: move it aside (only that path moves), then re-run this import; --force cannot replace it"
    )
}

/// Remove our known stage tree, then the stage root. Unexpected entries
/// are left in place and named.
fn cleanup_stage_tree(
    stage: &Path,
    profile: &str,
    stderr: &mut dyn Write,
    outcome: &str,
) -> io::Result<()> {
    let profile_dir = stage.join("profiles").join(profile);
    let _ = cleanup_profile_dir(&profile_dir, profile, stderr, outcome);
    let profiles = stage.join("profiles");
    match fs::symlink_metadata(&profiles) {
        Ok(meta) if meta.is_dir() && !meta.file_type().is_symlink() => {
            if fs::remove_dir(&profiles).is_err() {
                writeln!(
                    stderr,
                    "egresslock-setup: import: leftover not empty: {}",
                    profiles.display()
                )?;
                writeln!(stderr, "  inspect it, then remove it; {outcome}")?;
                return Ok(());
            }
        }
        Ok(_) => return Ok(()),
        Err(_) => return Ok(()),
    }
    match fs::symlink_metadata(stage) {
        Ok(meta)
            if meta.is_dir()
                && !meta.file_type().is_symlink()
                && fs::remove_dir(stage).is_err() =>
        {
            writeln!(
                stderr,
                "egresslock-setup: import: leftover not empty: {}",
                stage.display()
            )?;
            writeln!(stderr, "  inspect it, then remove it; {outcome}")?;
        }
        _ => {}
    }
    Ok(())
}

/// Remove the known `profile.conf` / allowlist files from a directory
/// we own, leaving unexpected entries and naming them. Returns true if
/// the directory was removed.
fn cleanup_profile_dir(
    dir: &Path,
    _profile: &str,
    stderr: &mut dyn Write,
    outcome: &str,
) -> io::Result<bool> {
    match fs::symlink_metadata(dir) {
        Ok(meta) if meta.is_dir() && !meta.file_type().is_symlink() => {}
        Ok(_) => return Ok(false),
        Err(_) => return Ok(false),
    }
    for name in ["profile.conf", "proxy.allowlist", "direct.allowlist"] {
        let path = dir.join(name);
        if let Ok(meta) = fs::symlink_metadata(&path) {
            if meta.file_type().is_file() && !meta.file_type().is_symlink() {
                let _ = fs::remove_file(&path);
            }
        }
    }
    if fs::remove_dir(dir).is_err() {
        writeln!(
            stderr,
            "egresslock-setup: import: leftover not empty: {}",
            dir.display()
        )?;
        writeln!(stderr, "  inspect it, then remove it; {outcome}")?;
        return Ok(false);
    }
    Ok(true)
}

fn cleanup_backup_dir(backup: &Path, stderr: &mut dyn Write, outcome: &str) -> io::Result<()> {
    cleanup_profile_dir(backup, "", stderr, outcome)?;
    Ok(())
}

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

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum DestKind {
    Absent,
    Directory,
    Symlink,
    Other,
}

fn dest_kind(path: &Path) -> DestKind {
    match fs::symlink_metadata(path) {
        Ok(meta) if meta.file_type().is_symlink() => DestKind::Symlink,
        Ok(meta) if meta.is_dir() => DestKind::Directory,
        Ok(_) => DestKind::Other,
        Err(err) if err.kind() == io::ErrorKind::NotFound => DestKind::Absent,
        Err(_) => DestKind::Other,
    }
}

fn same_bytes(path: &Path, expected: &[u8]) -> bool {
    fs::read(path).is_ok_and(|bytes| bytes == expected)
}

fn read_source_file(
    path: &Path,
    label: &str,
    account: &AccountIdentity,
    stderr: &mut dyn Write,
    required: bool,
) -> io::Result<Option<Vec<u8>>> {
    let meta = match fs::symlink_metadata(path) {
        Ok(meta) => meta,
        Err(err) if err.kind() == io::ErrorKind::NotFound => {
            if required {
                writeln!(
                    stderr,
                    "egresslock-setup: import: {label} not found: {}",
                    path.display()
                )?;
                return Ok(None);
            }
            return Ok(Some(Vec::new()));
        }
        Err(err) => {
            writeln!(
                stderr,
                "egresslock-setup: import: cannot inspect {label} {}: {err}",
                path.display()
            )?;
            return Ok(None);
        }
    };
    if meta.file_type().is_symlink() || !meta.is_file() {
        writeln!(
            stderr,
            "egresslock-setup: import: {label} is not a readable regular file: {}",
            path.display()
        )?;
        return Ok(None);
    }
    if !account_can_read(path, account) {
        writeln!(
            stderr,
            "egresslock-setup: import: account {} cannot read {} (owner/permissions?)",
            account.name,
            path.display()
        )?;
        return Ok(None);
    }
    match fs::read(path) {
        Ok(bytes) => Ok(Some(bytes)),
        Err(_) => {
            writeln!(
                stderr,
                "egresslock-setup: import: account {} cannot read {} (owner/permissions?)",
                account.name,
                path.display()
            )?;
            Ok(None)
        }
    }
}

// --- test-only fault injection (D8 / R4 commit seams) ---

#[cfg(test)]
#[derive(Clone, Copy, PartialEq, Eq)]
enum CommitFault {
    None,
    BackupConf,
    BackupProxy,
    BackupDirect,
    CommitConf,
    CommitProxy,
    CommitDirect,
    RestoreConf,
    RestoreProxy,
    RestoreDirect,
    FreshDir,
}

#[cfg(test)]
type StageHook = Box<dyn FnMut(&Path)>;

#[cfg(test)]
thread_local! {
    static COMMIT_FAULT: std::cell::Cell<CommitFault> = const { std::cell::Cell::new(CommitFault::None) };
    static COMMIT_FAULT_NEXT: std::cell::Cell<CommitFault> = const { std::cell::Cell::new(CommitFault::None) };
    static AFTER_STAGE: std::cell::RefCell<Option<StageHook>> =
        const { std::cell::RefCell::new(None) };
}

#[cfg(test)]
fn rename_or_fault(fault: CommitFault, from: &Path, to: &Path) -> io::Result<()> {
    if COMMIT_FAULT.with(|current| current.get() == fault) {
        let next = COMMIT_FAULT_NEXT.with(|pending| {
            let value = pending.get();
            pending.set(CommitFault::None);
            value
        });
        COMMIT_FAULT.with(|current| current.set(next));
        return Err(io::Error::other("injected commit fault"));
    }
    fs::rename(from, to)
}

#[cfg(test)]
fn run_after_stage_hook(confdir: &Path) {
    AFTER_STAGE.with(|hook| {
        if let Some(mut hook) = hook.borrow_mut().take() {
            hook(confdir);
        }
    });
}

#[cfg(test)]
fn set_commit_fault(fault: CommitFault) {
    COMMIT_FAULT.with(|current| current.set(fault));
    COMMIT_FAULT_NEXT.with(|pending| pending.set(CommitFault::None));
}

#[cfg(test)]
fn set_commit_fault_sequence(first: CommitFault, second: CommitFault) {
    COMMIT_FAULT.with(|current| current.set(first));
    COMMIT_FAULT_NEXT.with(|pending| pending.set(second));
}

#[cfg(not(test))]
#[derive(Clone, Copy, PartialEq, Eq)]
enum CommitFault {
    BackupConf,
    BackupProxy,
    BackupDirect,
    CommitConf,
    CommitProxy,
    CommitDirect,
    RestoreConf,
    RestoreProxy,
    RestoreDirect,
    FreshDir,
}

#[cfg(not(test))]
fn rename_or_fault(_fault: CommitFault, from: &Path, to: &Path) -> io::Result<()> {
    fs::rename(from, to)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::setup::SetupContext;
    use egl_sys::process::{effective_gid, effective_uid};
    use std::os::unix::fs::PermissionsExt;

    struct Fixture {
        root: PathBuf,
        ctx: SetupContext,
    }

    impl Fixture {
        fn new(tag: &str) -> Self {
            let root = std::env::temp_dir().join(format!(
                "egl795-import-{tag}-{}-{}",
                std::process::id(),
                egl_sys::fs::random_suffix_12()
                    .map(|s| String::from_utf8_lossy(&s).into_owned())
                    .unwrap_or_else(|_| "x".to_owned())
            ));
            let _ = fs::remove_dir_all(&root);
            let home = root.join("home");
            let prefix = root.join("prefix");
            let share = root.join("share");
            for dir in [&home, &prefix, &share] {
                fs::create_dir_all(dir).unwrap();
            }
            let script = prefix.join("egresslock");
            let fail_marker = root.join("engine-fail");
            fs::write(
                &script,
                format!(
                    "#!/bin/sh\n\
                     if [ -f \"{}\" ]; then\n\
                       echo \"Error: ${{ARCMOCK_PASSWD_HOME:-$HOME}}/.config/egresslock/profiles/$2/profile.conf:1: fake validation failure\" >&2\n\
                       exit 1\n\
                     fi\n\
                     exit 0\n",
                    fail_marker.display()
                ),
            )
            .unwrap();
            fs::set_permissions(&script, fs::Permissions::from_mode(0o755)).unwrap();
            let account = AccountIdentity {
                name: format!("egl795-{tag}"),
                uid: effective_uid(),
                gid: effective_gid(),
                home: home.clone(),
            };
            let ctx = SetupContext::new(account, prefix, share, true, 0);
            Self { root, ctx }
        }

        fn source(&self, name: &str, conf: &str, proxy: &str, direct: Option<&str>) -> PathBuf {
            let dir = self.root.join("sources").join(name);
            fs::create_dir_all(&dir).unwrap();
            fs::write(dir.join("profile.conf"), conf).unwrap();
            fs::write(dir.join("proxy.allowlist"), proxy).unwrap();
            if let Some(direct) = direct {
                fs::write(dir.join("direct.allowlist"), direct).unwrap();
            }
            dir
        }

        fn run(
            &self,
            source_dir: &Path,
            profile: Option<&str>,
            allowlist: Option<&Path>,
            force: bool,
        ) -> (ExitCode, String, String) {
            let request = ImportRequest {
                ctx: &self.ctx,
                source_dir,
                profile_name: profile,
                allowlist_source: allowlist,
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

        fn dest(&self, profile: &str) -> PathBuf {
            self.ctx.confdir.join("profiles").join(profile)
        }
    }

    impl Drop for Fixture {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.root);
        }
    }

    const CONF: &str = "schema = 1\n[network]\nsubnet = 10.100.0.0/24\ngateway_ip = 10.100.0.2\ngateway_port = 3128\n";

    #[test]
    fn fresh_import_stages_validates_and_atomically_renames_the_profile_dir() {
        let fx = Fixture::new("fresh");
        let src = fx.source("main", CONF, "api.example.test\n", None);
        let (code, stdout, stderr) = fx.run(&src, None, None, false);
        assert_eq!(code, ExitCode::Ok, "{stderr}");
        let dest = fx.dest("main");
        assert!(stdout.contains("installed profile 'main'"), "{stdout}");
        assert_eq!(fs::read_to_string(dest.join("profile.conf")).unwrap(), CONF);
        assert_eq!(
            fs::read_to_string(dest.join("proxy.allowlist")).unwrap(),
            "api.example.test\n"
        );
        assert_eq!(
            fs::read(dest.join("direct.allowlist")).unwrap(),
            Vec::<u8>::new()
        );
        for name in ["profile.conf", "proxy.allowlist", "direct.allowlist"] {
            assert_eq!(
                fs::metadata(dest.join(name)).unwrap().permissions().mode() & 0o777,
                0o600
            );
        }
        assert_eq!(
            fs::metadata(&dest).unwrap().permissions().mode() & 0o777,
            0o700
        );
        assert!(fs::read_dir(&fx.ctx.confdir)
            .unwrap()
            .filter_map(Result::ok)
            .all(|e| !e.file_name().to_string_lossy().starts_with(".import")));
    }

    #[test]
    fn profile_defaults_to_basename_and_override_is_honored() {
        let fx = Fixture::new("name");
        let src = fx.source("site-dir", CONF, "", Some(""));
        let (code, _, stderr) = fx.run(&src, None, None, false);
        assert_eq!(code, ExitCode::Ok, "{stderr}");
        assert!(fx.dest("site-dir").is_dir());
        let (code, _, stderr) = fx.run(&src, Some("chosen"), None, false);
        assert_eq!(code, ExitCode::Ok, "{stderr}");
        assert!(fx.dest("chosen").is_dir());
        let (code, _, stderr) = fx.run(&src, Some("all"), None, false);
        assert_eq!(code, ExitCode::Usage);
        assert!(stderr.contains("reserved"), "{stderr}");
    }

    #[test]
    fn profile_name_cap_is_enforced_at_import_boundaries() {
        let fx = Fixture::new("cap");
        let src = fx.source("main", CONF, "", None);
        for bad in ["p".repeat(64), "p".repeat(256)] {
            let (code, stdout, stderr) = fx.run(&src, Some(&bad), None, false);
            assert_eq!(code, ExitCode::Usage, "len {}", bad.len());
            assert!(stdout.is_empty());
            assert_eq!(
                stderr.trim_end(),
                format!(
                    "egresslock-setup: import: invalid profile name '{bad}' (expected [a-z0-9][a-z0-9-]*, 1-63 chars, must not start with '-')"
                )
            );
            assert!(!fx.ctx.confdir.exists(), "refusal before any write");
        }
        let max = "p".repeat(63);
        let (code, _, stderr) = fx.run(&src, Some(&max), None, false);
        assert_eq!(code, ExitCode::Ok, "63-byte name accepted: {stderr}");
        assert!(fx.dest(&max).is_dir());
    }

    #[test]
    fn regular_file_from_is_a_usage_refusal_naming_profile_directory() {
        let fx = Fixture::new("file");
        let src = fx.source("main", CONF, "", None);
        let file = src.join("profile.conf");
        let (code, _, stderr) = fx.run(&file, None, None, false);
        assert_eq!(code, ExitCode::Usage);
        assert!(
            stderr.contains("--from expects a profile directory"),
            "{stderr}"
        );
        assert!(!fx.ctx.confdir.exists());
    }

    #[test]
    fn allowlist_override_replaces_proxy_source() {
        let fx = Fixture::new("override");
        let src = fx.source("main", CONF, "ignored.example.test\n", None);
        let override_path = fx.root.join("override");
        fs::write(&override_path, "override.example.test\n").unwrap();
        let (code, _, stderr) = fx.run(&src, None, Some(&override_path), false);
        assert_eq!(code, ExitCode::Ok, "{stderr}");
        assert_eq!(
            fs::read_to_string(fx.dest("main").join("proxy.allowlist")).unwrap(),
            "override.example.test\n"
        );
    }

    #[test]
    fn legacy_flat_conf_guard_refuses_before_any_write() {
        let fx = Fixture::new("legacy");
        fs::create_dir_all(&fx.ctx.confdir).unwrap();
        fs::write(fx.ctx.confdir.join("main.conf"), "profile main\n").unwrap();
        let src = fx.source("main", CONF, "", None);
        let (code, _, stderr) = fx.run(&src, None, None, false);
        assert_eq!(code, ExitCode::Usage);
        assert!(
            stderr.contains("unmigrated v0.15 profile config"),
            "{stderr}"
        );
        assert!(stderr.contains("main.conf"), "{stderr}");
        assert!(!fx.ctx.confdir.join("profiles").exists());
    }

    #[test]
    fn force_replaces_existing_profile_and_backs_up_cleanly_on_fault() {
        let fx = Fixture::new("force");
        let old = fx.source("old", CONF, "old.example.test\n", Some("10.0.0.1:443\n"));
        let (code, _, stderr) = fx.run(&old, Some("main"), None, false);
        assert_eq!(code, ExitCode::Ok, "{stderr}");
        let new = fx.source("new", CONF, "new.example.test\n", None);
        set_commit_fault(CommitFault::CommitConf);
        let (code, _, stderr) = fx.run(&new, Some("main"), None, true);
        set_commit_fault(CommitFault::None);
        assert_eq!(code, ExitCode::FailClosed);
        assert!(stderr.contains("destination restored"), "{stderr}");
        let dest = fx.dest("main");
        assert_eq!(
            fs::read_to_string(dest.join("proxy.allowlist")).unwrap(),
            "old.example.test\n"
        );
        assert_eq!(
            fs::read_to_string(dest.join("direct.allowlist")).unwrap(),
            "10.0.0.1:443\n"
        );
        assert_eq!(fs::read_to_string(dest.join("profile.conf")).unwrap(), CONF);
        let (code, _, stderr) = fx.run(&new, Some("main"), None, true);
        assert_eq!(code, ExitCode::Ok, "{stderr}");
        assert_eq!(
            fs::read_to_string(dest.join("proxy.allowlist")).unwrap(),
            "new.example.test\n"
        );
        assert_eq!(
            fs::read(dest.join("direct.allowlist")).unwrap(),
            Vec::<u8>::new()
        );
    }

    #[test]
    fn force_rollback_restore_failure_preserves_and_discloses_backup_dir() {
        let fx = Fixture::new("restore-fail");
        let old = fx.source("old", CONF, "old.example.test\n", Some("10.0.0.1:443\n"));
        let (code, _, stderr) = fx.run(&old, Some("main"), None, false);
        assert_eq!(code, ExitCode::Ok, "{stderr}");
        let dest = fx.dest("main");
        let old_conf = fs::read(dest.join("profile.conf")).unwrap();
        let old_proxy = fs::read(dest.join("proxy.allowlist")).unwrap();
        let old_direct = fs::read(dest.join("direct.allowlist")).unwrap();
        let new = fx.source("new", CONF, "new.example.test\n", Some("10.0.0.2:443\n"));
        // Commit fails at direct.allowlist after proxy installed, then the
        // first backup restore (profile.conf) fails too.
        set_commit_fault_sequence(CommitFault::CommitDirect, CommitFault::RestoreConf);
        let (code, stdout, stderr) = fx.run(&new, Some("main"), None, true);
        set_commit_fault(CommitFault::None);
        assert_eq!(code, ExitCode::FailClosed);
        assert!(stdout.is_empty(), "{stdout}");
        assert!(
            stderr.contains("automatic restore failed; pre-run bytes are preserved in"),
            "{stderr}"
        );
        let backups: Vec<PathBuf> = fs::read_dir(&fx.ctx.confdir)
            .unwrap()
            .filter_map(Result::ok)
            .map(|entry| entry.path())
            .filter(|path| {
                path.file_name()
                    .and_then(|name| name.to_str())
                    .is_some_and(|name| name.starts_with(".import-backup."))
            })
            .collect();
        assert_eq!(backups.len(), 1, "backups: {backups:?}");
        let backup = &backups[0];
        assert!(
            stderr.contains(&format!(
                "pre-run bytes are preserved in {}",
                backup.display()
            )),
            "{stderr}"
        );
        assert!(
            stderr.contains(&format!(
                "fix: restore the pre-run files from {}",
                backup.display()
            )),
            "{stderr}"
        );
        assert_eq!(fs::read(backup.join("profile.conf")).unwrap(), old_conf);
        assert_eq!(fs::read(dest.join("proxy.allowlist")).unwrap(), old_proxy);
        assert_eq!(fs::read(dest.join("direct.allowlist")).unwrap(), old_direct);
        assert!(!dest.join("profile.conf").exists());
        assert!(
            fs::read_dir(&fx.ctx.confdir)
                .unwrap()
                .filter_map(Result::ok)
                .all(|entry| {
                    let name = entry.file_name();
                    let name = name.to_string_lossy();
                    !name.starts_with(".import.") || name.starts_with(".import-backup.")
                }),
            "stage directory left behind"
        );
    }

    #[test]
    fn differing_destination_is_refused_without_force_and_identical_is_unchanged() {
        let fx = Fixture::new("nodiff");
        let src = fx.source("main", CONF, "one.example.test\n", None);
        let (code, _, stderr) = fx.run(&src, None, None, false);
        assert_eq!(code, ExitCode::Ok, "{stderr}");
        let (code, stdout, stderr) = fx.run(&src, None, None, false);
        assert_eq!(code, ExitCode::Ok, "{stderr}");
        assert!(stdout.contains("unchanged"), "{stdout}");
        let changed = fx.source("changed", CONF, "two.example.test\n", None);
        let (code, _, stderr) = fx.run(&changed, Some("main"), None, false);
        assert_eq!(code, ExitCode::FailClosed);
        assert!(stderr.contains("destination profile differs"), "{stderr}");
        assert_eq!(
            fs::read_to_string(fx.dest("main").join("proxy.allowlist")).unwrap(),
            "one.example.test\n"
        );
    }

    #[test]
    fn invalid_entry_failure_relays_source_paths_and_cleans_stage() {
        let fx = Fixture::new("bad");
        let src = fx.source("main", CONF, "bad\n", None);
        fs::write(fx.root.join("engine-fail"), "x").unwrap();
        let (code, _, stderr) = fx.run(&src, None, None, false);
        assert_eq!(code, ExitCode::FailClosed);
        assert!(
            stderr.contains("staged profile failed validation"),
            "{stderr}"
        );
        assert!(
            stderr.contains(&src.join("profile.conf").display().to_string()),
            "{stderr}"
        );
        assert!(!stderr.contains(".import."), "{stderr}");
        assert!(fs::read_dir(&fx.ctx.confdir)
            .unwrap()
            .filter_map(Result::ok)
            .all(|e| !e.file_name().to_string_lossy().starts_with(".import")));
    }

    // --- EGL-825 D2/D3: runtime-state guard, preservation, disclosure ---

    #[test]
    fn fresh_import_refuses_existing_runtime_state_and_preserves_it() {
        for (tag, force, pending_bytes, pins_bytes) in [
            (
                "pending",
                false,
                Some(&b"git.example.test|2222 192.0.2.10\n"[..]),
                None,
            ),
            (
                "pins",
                false,
                None,
                Some(&b"git.example.test|2222 192.0.2.10\n"[..]),
            ),
            (
                "both-force",
                true,
                Some(&b"cache.example.test|8080 192.0.2.11\n"[..]),
                Some(&b"git.example.test|2222 192.0.2.10\n"[..]),
            ),
        ] {
            let fx = Fixture::new(tag);
            let src = fx.source("main", CONF, "api.example.test\n", None);
            let state_dir = fx
                .ctx
                .account
                .home
                .join(".local/state/egresslock/profiles/main");
            fs::create_dir_all(&state_dir).unwrap();
            let pending = state_dir.join("revoke-pending");
            let pins = state_dir.join("pins");
            if let Some(bytes) = pending_bytes {
                fs::write(&pending, bytes).unwrap();
            }
            if let Some(bytes) = pins_bytes {
                fs::write(&pins, bytes).unwrap();
            }
            let (code, stdout, stderr) = fx.run(&src, None, None, force);
            assert_eq!(code, ExitCode::FailClosed, "{tag}: {stderr}");
            assert!(stdout.is_empty(), "{tag}: {stdout}");
            assert!(
                stderr.contains(
                    "egresslock-setup: import: refusing: existing runtime state found for \
                     profile 'main'"
                ),
                "{tag}: {stderr}"
            );
            assert!(
                stderr.contains("the destination was not changed (fail closed)"),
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
            assert!(!fx.dest("main").exists(), "{tag}: destination not created");
            assert!(
                !fx.ctx.confdir.exists(),
                "{tag}: confdir not created by a refused fresh import"
            );
        }
    }

    #[test]
    fn fresh_import_refuses_symlinked_runtime_state_path() {
        let fx = Fixture::new("state-link");
        let src = fx.source("main", CONF, "", None);
        let victim = fx.root.join("victim");
        fs::create_dir_all(&victim).unwrap();
        fs::write(victim.join("revoke-pending"), b"keep\n").unwrap();
        let state_root = fx.ctx.account.home.join(".local/state/egresslock");
        fs::create_dir_all(&state_root).unwrap();
        std::os::unix::fs::symlink(&victim, state_root.join("profiles")).unwrap();
        let (code, stdout, stderr) = fx.run(&src, None, None, false);
        assert_eq!(code, ExitCode::FailClosed, "{stderr}");
        assert!(stdout.is_empty(), "{stdout}");
        assert!(
            stderr.contains(
                "egresslock-setup: import: refusing: cannot verify runtime state for profile \
                 'main':"
            ),
            "{stderr}"
        );
        assert!(stderr.contains("symlink"), "{stderr}");
        assert!(!fx.dest("main").exists());
        assert_eq!(fs::read(victim.join("revoke-pending")).unwrap(), b"keep\n");
    }

    #[test]
    fn force_import_preserves_state_and_discloses_nonempty_pending_record() {
        let fx = Fixture::new("force-state");
        let old = fx.source("old", CONF, "old.example.test\n", Some("10.0.0.1:443\n"));
        let (code, _, stderr) = fx.run(&old, Some("main"), None, false);
        assert_eq!(code, ExitCode::Ok, "{stderr}");
        let state_dir = fx
            .ctx
            .account
            .home
            .join(".local/state/egresslock/profiles/main");
        fs::create_dir_all(&state_dir).unwrap();
        let pending = state_dir.join("revoke-pending");
        let pins = state_dir.join("pins");
        let pending_bytes = b"git.example.test|2222 192.0.2.10\n";
        let pins_bytes = b"git.example.test|2222 192.0.2.10\n";
        fs::write(&pending, pending_bytes).unwrap();
        fs::write(&pins, pins_bytes).unwrap();
        let new_conf = "schema = 1\n[network]\nsubnet = 10.101.0.0/24\ngateway_ip = \
                        10.101.0.2\ngateway_port = 3128\n";
        let new = fx.source(
            "new",
            new_conf,
            "new.example.test\n",
            Some("10.0.0.2:443\n"),
        );
        let (code, stdout, stderr) = fx.run(&new, Some("main"), None, true);
        assert_eq!(code, ExitCode::Ok, "{stderr}");
        let note = format!(
            "egresslock-setup: import: note: preserved pending-revocation record {} for \
             profile 'main' — run as {}: egresslock ensure main to apply the replaced policy \
             and complete unfinished revocations",
            pending.display(),
            fx.ctx.account.name
        );
        assert!(stdout.contains(&note), "stdout: {stdout}");
        let dest = fx.dest("main");
        assert_eq!(
            fs::read_to_string(dest.join("profile.conf")).unwrap(),
            new_conf
        );
        assert_eq!(
            fs::read_to_string(dest.join("proxy.allowlist")).unwrap(),
            "new.example.test\n"
        );
        assert_eq!(
            fs::read_to_string(dest.join("direct.allowlist")).unwrap(),
            "10.0.0.2:443\n"
        );
        assert_eq!(fs::read(&pending).unwrap(), pending_bytes);
        assert_eq!(fs::read(&pins).unwrap(), pins_bytes);

        // An empty regular revoke-pending (crashed clear) is preserved but
        // emits no note.
        fs::write(&pending, b"").unwrap();
        let (code, stdout, stderr) = fx.run(&new, Some("main"), None, true);
        assert_eq!(code, ExitCode::Ok, "{stderr}");
        assert!(
            !stdout.contains("preserved pending-revocation record"),
            "{stdout}"
        );
        assert_eq!(fs::read(&pending).unwrap(), b"");
        assert_eq!(fs::read(&pins).unwrap(), pins_bytes);

        // A non-regular revoke-pending entry is preserved and disclosed.
        fs::remove_file(&pending).unwrap();
        fs::create_dir(&pending).unwrap();
        let (code, stdout, stderr) = fx.run(&new, Some("main"), None, true);
        assert_eq!(code, ExitCode::Ok, "{stderr}");
        assert!(stdout.contains(&note), "stdout: {stdout}");
        assert!(pending.is_dir());
        assert_eq!(fs::read(&pins).unwrap(), pins_bytes);
    }
}
