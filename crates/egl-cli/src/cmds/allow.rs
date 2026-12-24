//! The detect-and-allow lane verbs (Chunk 1.6c, EGL-686 D1/D2):
//! `allow` / `disallow` on the proxy path, `--direct` (plus the
//! `allow-direct` / `disallow-direct` shortcuts and the
//! `allow-host` / `disallow-host` compatibility aliases) on the
//! direct path.
//!
//! Both proxy lanes stage their rewrite through the private-`0700`
//! window ([`egl_sys::fs::commit_staged_allowlist`]):
//! [`AllowlistRewritePolicy::Strict0600`] for `allow` (only a
//! regular `0600` source is rewritten, EGL-392) and
//! [`AllowlistRewritePolicy::PreserveRegularMetadata`] for
//! `disallow` (the exact `(mode, uid, gid)` of a regular source,
//! EGL-402), with the [`egl_model::allowlist`] surgical plans as
//! the pure transforms. `disallow` additionally freezes the
//! [`HardLinkBackup`] pre-image (EGL-389) and arms
//! [`DisallowProxyState`], and its re-ensure tail forces the cold
//! container restart (EGL-351/EGL-394) — established `CONNECT`
//! tunnels survive a reload, so a revocation must not ride one
//! (`force_gateway_restart = true`); `allow` keeps the warm
//! `SIGHUP` reload (`false`).
//!
//! The direct lanes keep the frozen fail-closed revocation gate
//! (`egresslock:9888-9979`): read-only presence pre-check →
//! EGL-539-D1 symlink classification → EGL-679 conntrack probe
//! (with the `sudo apt install conntrack` hint) → EGL-296 live pin
//! capture → EGL-480-D2 pending-revocation union write →
//! byte-preserving conf delete → the re-ensure with
//! [`DisallowLane::Host`] armed, whose EGL-460 slots flush the
//! revoked flows and prove the kill before the success line — the
//! `removed:` tail stays gated on
//! [`DisallowHostState::is_kill_proven`].
//!
//! Every post-arming direct-lane failure runs the EXIT-trap replay
//! ([`direct_lane_fail`]) with a fresh tracker — no container this
//! handler started exists yet, so the unwind only rewinds the
//! armed lane state (the silent pending-record rewind, or the S1
//! restore for a committed conf delete).

use std::fs;
use std::io::{self, Write};
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::str::FromStr;

use crate::preflight::ParsedConf;
use egl_model::allowlist_v1::{
    insert_direct_entry, insert_proxy_entries, parse_direct_allowlist, parse_proxy_allowlist,
    remove_direct_entry, remove_proxy_entries, AllowlistAttrs, ProxyEntrySpec,
};
use egl_model::diag::ExitCode;
use egl_model::net::Port;
use egl_model::pins::{union_pending_entry, PinKey, RevokeRecordError};
use egl_model::policy::{DirectHost, DirectRule, ProfileName};
use egl_runtime::backend::RuntimeBackend;
use egl_runtime::bins::NetnsTool;
use egl_runtime::conntrack::probe_conntrack_capable;
use egl_runtime::context::ScopePrefix;
use egl_runtime::firewall::capture_live_pin_daddrs;
use egl_runtime::unwind::{
    DisallowHostState, DisallowLane, DisallowProxyState, EnsureUnwindTracker,
    PendingRevocationUnwind,
};
use egl_sys::fs::{
    atomic_write, commit_staged_allowlist, commit_staged_allowlist_with_backup,
    AllowlistRewritePolicy, AtomicWriteSpec, FsError, StagedAllowlistError, StagedAllowlistFailure,
};
use egl_sys::lock::{ensure_profile_state_dir, validate_profile_state_dir};
use egl_sys::process::{pin_record_path, revoke_pending_path};

use super::common::{apply_scope_hints, resolve_tool, scan_revoke_pending_file, PendingScan};
use super::ensure::{ensure_profile, record_io};
use crate::argv::{cfg_is_ipv4, validate_host_port, DirectDest};

// --- the shared lane output helpers (`egresslock:9703-9736`) ----------

/// `re_ensuring` (`:9705`): one stderr line before the re-ensure so
/// the ~3s gateway restart is never a silent gap.
fn re_ensuring(profile: &str, stderr: &mut dyn Write) -> io::Result<()> {
    writeln!(stderr, "re-ensuring profile '{profile}' ...")
}

/// `lane_disclose_proxy` (`:9709`): one honest stdout disclosure per
/// successful proxy mutation (EGL-365-D7).
fn lane_disclose_proxy(src_display: &str, stdout: &mut dyn Write) -> io::Result<()> {
    writeln!(stdout, "path: proxy — gateway allowlist {src_display}")
}

/// `lane_disclose_direct` (`:9712`): the direct lane's disclosure.
fn lane_disclose_direct(conf_display: &str, stdout: &mut dyn Write) -> io::Result<()> {
    writeln!(
        stdout,
        "path: direct — firewall rule in {conf_display} (does not change client proxy settings)"
    )
}

/// `lane_port_hint` (`:9723-9736`, EGL-365-D8/D11): two stderr lines
/// offering an ADDITIONAL direct pin for a proxy entry on a port
/// other than 80/443. Silent for a leading-dot suffix (no single
/// direct pin can cover it), for a bare host, and for a non-numeric
/// port; the printed port is the canonical decimal value, and the
/// compare is NUMERIC — a leading-zero spelling (`:0443`) is the
/// same port as `443` and stays silent.
fn lane_port_hint(profile: &str, entry: &str, stderr: &mut dyn Write) -> io::Result<()> {
    if entry.starts_with('.') {
        return Ok(());
    }
    let Some((host, port_raw)) = entry.rsplit_once(':') else {
        return Ok(());
    };
    if port_raw.is_empty() || !port_raw.bytes().all(|b| b.is_ascii_digit()) {
        return Ok(());
    }
    let Ok(port) = Port::from_str(port_raw) else {
        return Ok(());
    };
    if port.value() == 80 || port.value() == 443 {
        return Ok(());
    }
    writeln!(
        stderr,
        "note: port {port} is not the usual HTTP(S) port. If {entry} is a non-HTTP service, add \
         a direct rule as well (this does not remove the allowlist entry):"
    )?;
    writeln!(
        stderr,
        "  egresslock allow {profile} {host}:{port} --direct"
    )
}

// --- the shared lane plumbing ----------------------------------------

/// One frozen `die` line (or a multi-line die) on stderr + rc 1:
/// nothing armed, no unwind to replay.
fn die_line(stderr: &mut dyn Write, line: String) -> io::Result<ExitCode> {
    writeln!(stderr, "{line}")?;
    Ok(ExitCode::FailClosed)
}

/// `conf_refuse_symlink` (`egresslock:10549-10553`, EGL-539-D1): a
/// `--direct` rewrite replaces only a regular `direct.allowlist`
/// under a regular profile directory (EGL-795 D6). The refusal
/// carries its `fix:` line as an embedded newline (only line 1 gets
/// the `Error: ` prefix at the call site).
fn direct_refuse_symlink(path: &Path, profile: &str, scope: &ScopePrefix) -> Option<String> {
    let is_link = path
        .symlink_metadata()
        .map(|meta| meta.file_type().is_symlink())
        .unwrap_or(false);
    is_link.then(|| {
        format!(
            "cannot rewrite {}: it is a symbolic link; the --direct writers replace a regular \
             direct.allowlist under a regular profile directory only. The config was not \
             changed.\n  fix: edit the file it points to by hand while no egresslock command is \
             running, then run {}egresslock ensure {profile}",
            path.display(),
            scope.as_str()
        )
    })
}

/// The typed rule of one validated direct destination
/// ([`validate_host_port`] already proved the grammar and the DNS
/// length caps, so the typed parse cannot fail on a reachable path).
fn direct_rule(dest: &DirectDest) -> Result<DirectRule, String> {
    DirectHost::from_str(&dest.host)
        .map(|host| DirectRule {
            host,
            port: dest.port,
        })
        .map_err(|err| format!("Error: internal: direct destination rejected: {err}"))
}

/// One proxy `allow` item's post-decision output status.
enum AllowAddItemStatus {
    Added(String),
    AlreadyPresent(String),
}

/// Compute the proxy insert plan and per-entry statuses for one
/// snapshot (EGL-795 D1/D6; the v1 editor is the pure transform).
fn proxy_insert_plan(
    bytes: &[u8],
    profile: &ProfileName,
    path_display: &str,
    dests: &[String],
) -> Result<(Vec<u8>, Vec<AllowAddItemStatus>), egl_model::allowlist_v1::AllowlistV1Error> {
    let parsed = parse_proxy_allowlist(bytes, profile, path_display)?;
    let mut existing: Vec<egl_model::policy::AllowEntry> =
        parsed.iter().map(|entry| entry.entry.clone()).collect();
    let specs: Vec<ProxyEntrySpec> = dests
        .iter()
        .map(|target| ProxyEntrySpec {
            target: target.clone(),
            attrs: AllowlistAttrs::default(),
        })
        .collect();
    let new_bytes = insert_proxy_entries(bytes, profile, path_display, &specs)?;
    let mut statuses = Vec::with_capacity(dests.len());
    for dest in dests {
        let line = format!("{dest}\n");
        let parsed_dest = parse_proxy_allowlist(line.as_bytes(), profile, path_display)?;
        let entry = parsed_dest
            .into_iter()
            .next()
            .expect("a one-line allowlist parses to one entry");
        if existing.contains(&entry.entry) {
            statuses.push(AllowAddItemStatus::AlreadyPresent(dest.clone()));
        } else {
            existing.push(entry.entry);
            statuses.push(AllowAddItemStatus::Added(dest.clone()));
        }
    }
    Ok((new_bytes, statuses))
}

/// The direct lane's rule-not-present die (D6 exact wording).
fn direct_rule_not_present_line(name: &str, host: &str, port: Port) -> String {
    format!("Error: rule not present in profile '{name}': {host}:{port} (direct path)")
}

/// The direct allowlist mode a write preserves (`600` when absent or
/// unreadable, EGL-795 D6).
fn direct_mode(path: &Path) -> u32 {
    fs::metadata(path)
        .map(|meta| meta.permissions().mode() & 0o777)
        .unwrap_or(0o600)
}

/// Read `profiles/<name>/direct.allowlist` for a direct mutation:
/// `NotFound` is the zero-rule empty file; symlinks and non-regular
/// objects fail closed before any read (D2/D6). A non-`NotFound`
/// metadata/read error is returned as its die line.
fn read_direct_bytes_for_mutation(path: &Path, display: &str) -> Result<Vec<u8>, String> {
    match fs::symlink_metadata(path) {
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(Vec::new()),
        Err(err) => Err(format!("Error: cannot inspect {display}: {err}")),
        Ok(meta) if meta.file_type().is_symlink() => Err(format!(
            "Error: cannot rewrite {display}: it is a symbolic link; the config was not changed."
        )),
        Ok(meta) if !meta.file_type().is_file() => Err(format!(
            "Error: direct allowlist '{display}' is not a regular file; refusing (fail closed)"
        )),
        Ok(_) => {
            fs::read(path).map_err(|err| format!("Error: cannot read config {display}: {err}"))
        }
    }
}

/// Validate one direct destination, rendering the frozen usage
/// lines (rc 2) on the unreachable re-validation failure —
/// `lane_cmd_parse` / `lane_direct_parse` already checked the same
/// grammar before the lock.
fn usage_dest(dest: &str, stderr: &mut dyn Write) -> io::Result<Option<DirectDest>> {
    match validate_host_port(dest) {
        Ok(dest) => Ok(Some(dest)),
        Err(err) => {
            for line in err.lines {
                writeln!(stderr, "{line}")?;
            }
            Ok(None)
        }
    }
}

/// The engine dispatch entry for `allow|disallow [--direct] PROFILE
/// DEST...` (`cmd_allow` / `cmd_disallow`, `egresslock:10053-10443`):
/// `--direct` routes to the direct lane, otherwise the proxy lane
/// keyed by the verb.
pub fn cmd_lane<B: RuntimeBackend>(
    ctx: &mut super::RunCtx<'_, B>,
    conf: &ParsedConf,
    verb: &'static str,
    direct: bool,
    dests: &[String],
) -> io::Result<ExitCode> {
    if direct {
        // `lane_cmd_parse` guarantees exactly one destination.
        let Some(dest) = usage_dest(&dests[0], ctx.stderr)? else {
            return Ok(ExitCode::Usage);
        };
        match verb {
            "allow" => direct_allow_mutation(ctx, conf, &dest),
            "disallow" => direct_disallow_mutation(ctx, conf, &dest),
            // `lane_cmd_parse` types the verb; a miss is a dispatch
            // invariant bug, never a panic (`panic = "abort"` would
            // skip every cleanup guard — EGL-701 D2).
            _ => {
                writeln!(
                    ctx.stderr,
                    "Error: internal: dispatch invariant violated (argv_shape_check typed an \
                     unknown direct lane verb '{verb}'); the lane did not run"
                )?;
                Ok(ExitCode::FailClosed)
            }
        }
    } else {
        match verb {
            "allow" => proxy_allow_mutation(ctx, conf, dests),
            "disallow" => proxy_disallow_mutation(ctx, conf, dests),
            // `lane_cmd_parse` types the verb; a miss is a dispatch
            // invariant bug, never a panic (`panic = "abort"` would
            // skip every cleanup guard — EGL-701 D2).
            _ => {
                writeln!(
                    ctx.stderr,
                    "Error: internal: dispatch invariant violated (argv_shape_check typed an \
                     unknown proxy lane verb '{verb}'); the lane did not run"
                )?;
                Ok(ExitCode::FailClosed)
            }
        }
    }
}

/// The engine dispatch entry for `allow-direct|disallow-direct|
/// allow-host|disallow-host PROFILE HOST:PORT`
/// (`cmd_direct_allow` / `cmd_direct_disallow`, `:10445-10456`): the
/// identical direct mutations behind the EGL-365-D9 shortcut shapes.
pub fn cmd_lane_direct<B: RuntimeBackend>(
    ctx: &mut super::RunCtx<'_, B>,
    conf: &ParsedConf,
    verb: &'static str,
    dest: &str,
) -> io::Result<ExitCode> {
    let Some(dest) = usage_dest(dest, ctx.stderr)? else {
        return Ok(ExitCode::Usage);
    };
    match verb {
        "allow" => direct_allow_mutation(ctx, conf, &dest),
        "disallow" => direct_disallow_mutation(ctx, conf, &dest),
        // `lane_direct_parse` types the verb; a miss is a dispatch
        // invariant bug, never a panic (EGL-701 D2).
        _ => {
            writeln!(
                ctx.stderr,
                "Error: internal: dispatch invariant violated (argv_shape_check typed an \
                 unknown shortcut verb '{verb}'); the lane did not run"
            )?;
            Ok(ExitCode::FailClosed)
        }
    }
}

// --- the proxy lane: `allow` (`egresslock:10053-10242`) ---------------

/// Proxy `allow`: verify the source exists, disclose, stage the
/// append through the `Strict0600` window (BUG-002 heal and
/// cross-batch dedup inside [`plan_allowlist_add`]), print the
/// per-entry lines, hint, and re-ensure warm (EGL-392-D2/D4).
fn proxy_allow_mutation<B: RuntimeBackend>(
    ctx: &mut super::RunCtx<'_, B>,
    conf: &ParsedConf,
    dests: &[String],
) -> io::Result<ExitCode> {
    let confdir = ctx.confdir;
    let profile = &conf.profile.name;
    let src = super::common::proxy_allowlist_path(confdir, profile.as_str());
    let src_display = src.display().to_string();
    // R-007-1 F5: never silently create the allowlist file.
    if !src.is_file() {
        return die_line(
            ctx.stderr,
            format!(
                "Error: proxy path: allowlist file missing: {src_display} (expected \
                 profiles/{}/proxy.allowlist)",
                profile.as_str()
            ),
        );
    }
    lane_disclose_proxy(&src_display, ctx.stdout)?;
    // EGL-392-D2: decide from the source whether a rewrite is needed
    // at all — the clean no-op never stages and never opens the
    // source-permission window.
    let bytes = match fs::read(&src) {
        Ok(bytes) => bytes,
        Err(_) => {
            return die_line(
                ctx.stderr,
                format!("Error: cannot read {src_display} (the allowlist was not changed)"),
            );
        }
    };
    let (new_bytes, statuses) = match proxy_insert_plan(&bytes, profile, &src_display, dests) {
        Ok(plan) => plan,
        Err(err) => return die_line(ctx.stderr, err.render()),
    };
    // EGL-783: post-decision/post-mutation output writes must never
    // abort before the re-ensure converges — record the first error
    // and report it (rc 1) after convergence.
    let mut deferred_io: Option<io::Error> = None;
    if new_bytes == bytes {
        // The clean no-op: every requested entry was already present
        // and the source needs no heal — zero filesystem writes.
        for status in &statuses {
            let entry = match status {
                AllowAddItemStatus::Added(entry) | AllowAddItemStatus::AlreadyPresent(entry) => {
                    entry
                }
            };
            record_io(
                &mut deferred_io,
                writeln!(ctx.stdout, "entry already present: {entry}"),
            );
        }
    } else {
        // The staging window: the symlink / strict-`0600` gates refuse
        // inside the seam before anything is staged, and the plan
        // re-runs against the checked snapshot so a duplicate detects
        // the source AND earlier argv items (`:10186-10199`).
        let mut statuses: Vec<AllowAddItemStatus> = Vec::new();
        let commit = commit_staged_allowlist(
            &src,
            AllowlistRewritePolicy::Strict0600,
            |snapshot: &[u8]| {
                let (new_bytes, planned) =
                    proxy_insert_plan(snapshot, profile, &src_display, dests)
                        .map_err(|err| err.render())?;
                statuses = planned;
                Ok::<_, String>(new_bytes)
            },
        );
        match commit {
            Err(failure) => {
                let StagedAllowlistFailure {
                    error,
                    cleanup_warning,
                    ..
                } = failure;
                writeln!(ctx.stderr, "Error: {error}")?;
                // The frozen EXIT trap prints the cleanup warning
                // after the die line (EGL-699).
                if let Some(warning) = cleanup_warning {
                    writeln!(ctx.stderr, "warning: {warning}")?;
                }
                return Ok(ExitCode::FailClosed);
            }
            Ok(outcome) => {
                // The rename is the source commit; a stage-directory
                // that cannot be removed afterward is a warning.
                if let Some(warning) = outcome.cleanup_warning {
                    record_io(&mut deferred_io, writeln!(ctx.stderr, "warning: {warning}"));
                }
            }
        }
        // The buffered result lines print only after the rename
        // committed (`:10232-10235`).
        for status in &statuses {
            match status {
                AllowAddItemStatus::Added(entry) => {
                    record_io(
                        &mut deferred_io,
                        writeln!(ctx.stdout, "added: {entry} to {src_display}"),
                    );
                }
                AllowAddItemStatus::AlreadyPresent(entry) => {
                    record_io(
                        &mut deferred_io,
                        writeln!(ctx.stdout, "entry already present: {entry}"),
                    );
                }
            }
        }
    }
    // EGL-365-D8: the advice prints after the entry lines, before
    // the re-ensure, in both paths.
    for entry in dests {
        record_io(
            &mut deferred_io,
            lane_port_hint(profile.as_str(), entry, ctx.stderr),
        );
    }
    record_io(&mut deferred_io, re_ensuring(profile.as_str(), ctx.stderr));
    match ensure_profile(
        ctx, conf, false,
        // A proxy allow never forces the gateway restart — the warm
        // reload applies the broader allowlist (EGL-394).
        false, None,
    ) {
        Ok(ExitCode::Ok) => match deferred_io {
            Some(err) => Err(err),
            None => Ok(ExitCode::Ok),
        },
        Ok(code) => Ok(code),
        Err(ensure_io) => Err(deferred_io.unwrap_or(ensure_io)),
    }
}

/// The proxy `disallow` refusal for an unreadable source: the
/// frozen `grep -qxF` dies rc 1 with the entry-not-present message
/// of the first destination.
fn proxy_not_present_die(entry: &str) -> String {
    format!("Error: entry not present: {entry} (proxy path)")
}

/// Remove requested proxy entries through the v1 editor, preserving
/// the frozen `entry not present` die line for a missing target and
/// rendering every other parse error line-attributed (D3).
fn proxy_remove_plan(
    bytes: &[u8],
    profile: &ProfileName,
    path_display: &str,
    entries: &[&str],
) -> Result<Vec<u8>, String> {
    remove_proxy_entries(bytes, profile, path_display, entries).map_err(|err| {
        if err.reason.starts_with("entry not present: ") {
            format!("Error: {}", err.reason)
        } else {
            err.render()
        }
    })
}

/// The S25/S4 `disallow` rename-failure disclosure
/// (`egresslock:10413-10417`, `test-engine.sh:26607-26611`): the
/// pre-image is kept and named, and the next action is conditional on
/// what the operator finds in the source.
fn disallow_rename_failure_disclosure(
    src: &Path,
    backup: &Path,
    profile: &str,
    scope: &ScopePrefix,
) -> String {
    format!(
        "cannot rewrite {src}: the rename failed; the allowlist may be unchanged or already \
         replaced. The previous file is kept at {backup}; inspect {src}:\n  if the revoked entry \
         is still there, retry this command;\n  if it is gone, apply the removal by replacing the \
         gateway (this drops every proxied session on the profile) {scope}egresslock ensure \
         --replace-gateway {profile}\n  A plain \"egresslock ensure {profile}\" only reloads the \
         running gateway, so established proxied sessions to those destinations may keep running \
         until they close.\n  delete {backup} when you no longer need it.",
        src = src.display(),
        backup = backup.display(),
        scope = scope.as_str(),
    )
}

/// The `DirSync` variant of the S25 disclosure: the rename landed, so
/// the source was replaced, but the parent-directory fsync failed and
/// the replacement may not survive a crash. The pre-image is kept and
/// named; the next action is conditional like S25's.
fn disallow_durability_failure_disclosure(
    src: &Path,
    backup: &Path,
    profile: &str,
    errno: i32,
    scope: &ScopePrefix,
) -> String {
    format!(
        "cannot make the change at {src} durable (directory fsync failed with error {errno}); \
         the allowlist was replaced, but the replacement may not survive a crash. The previous \
         file is kept at {backup}; inspect {src}:\n  if the revoked entry is still there, retry \
         this command;\n  if it is gone, apply the removal by replacing the gateway (this drops \
         every proxied session on the profile) {scope}egresslock ensure --replace-gateway \
         {profile}\n  A plain \"egresslock ensure {profile}\" only reloads the running gateway, \
         so established proxied sessions to those destinations may keep running until they \
         close.\n  delete {backup} when you no longer need it.",
        src = src.display(),
        backup = backup.display(),
        scope = scope.as_str(),
    )
}

/// Proxy `disallow`: read-only presence pre-check, freeze the
/// [`HardLinkBackup`], filter through the `PreserveRegularMetadata`
/// window, disclose, and re-ensure COLD (EGL-351/EGL-394/EGL-402).
fn proxy_disallow_mutation<B: RuntimeBackend>(
    ctx: &mut super::RunCtx<'_, B>,
    conf: &ParsedConf,
    dests: &[String],
) -> io::Result<ExitCode> {
    let confdir = ctx.confdir;
    let scope = ctx.scope;
    let profile = &conf.profile.name;
    let src = super::common::proxy_allowlist_path(confdir, profile.as_str());
    let src_display = src.display().to_string();
    if !src.is_file() {
        return die_line(
            ctx.stderr,
            format!(
                "Error: proxy path: allowlist file missing: {src_display} (expected \
                 profiles/{}/proxy.allowlist)",
                profile.as_str()
            ),
        );
    }
    // The read-only presence pre-check (`:10285-10290`): every
    // entry must be present before anything is staged.
    let entries: Vec<&str> = dests.iter().map(String::as_str).collect();
    let bytes = match fs::read(&src) {
        Ok(bytes) => bytes,
        // The frozen grep dies rc 1 on an unreadable source with the
        // first entry's not-present message.
        Err(_) => return die_line(ctx.stderr, proxy_not_present_die(&dests[0])),
    };
    if let Err(line) = proxy_remove_plan(&bytes, profile, &src_display, &entries) {
        return die_line(ctx.stderr, line);
    }
    // EGL-715: the pre-image backup is frozen inside the staged-commit
    // window — after every pre-staging gate (including the
    // foreign-unwritable `SourceNotWritable` refusal) and the staged
    // metadata verification, immediately before the late shape check
    // and the rename. No backup exists on a pre-staging or staging
    // refusal; the S25/S4 failures retain and name the real one.
    let commit = commit_staged_allowlist_with_backup(
        &src,
        AllowlistRewritePolicy::PreserveRegularMetadata,
        |snapshot: &[u8]| proxy_remove_plan(snapshot, profile, &src_display, &entries),
    );
    let (outcome, backup) = match commit {
        Ok(pair) => pair,
        Err(failure) => {
            let StagedAllowlistFailure {
                error,
                cleanup_warning,
                backup_path,
            } = failure;
            // EGL-699: the rename failure keeps the pre-image and
            // must name it with the S25/S4 conditional next action;
            // the directory-fsync failure is the durability-uncertain
            // variant of the same disclosure. Every other refusal
            // carries no backup (the seam never froze one).
            let line = match (&error, backup_path.as_deref()) {
                (StagedAllowlistError::Fs(FsError::RenameFailed { .. }), Some(backup_path)) => {
                    format!(
                        "Error: {}",
                        disallow_rename_failure_disclosure(
                            &src,
                            backup_path,
                            profile.as_str(),
                            scope,
                        )
                    )
                }
                (StagedAllowlistError::Fs(FsError::DirSync { errno, .. }), Some(backup_path)) => {
                    format!(
                        "Error: {}",
                        disallow_durability_failure_disclosure(
                            &src,
                            backup_path,
                            profile.as_str(),
                            *errno,
                            scope,
                        )
                    )
                }
                _ => format!("Error: {error}"),
            };
            writeln!(ctx.stderr, "{line}")?;
            // The frozen EXIT trap prints the cleanup warning after
            // the die line (EGL-699).
            if let Some(warning) = cleanup_warning {
                writeln!(ctx.stderr, "warning: {warning}")?;
            }
            return Ok(ExitCode::FailClosed);
        }
    };
    let mut state = DisallowProxyState::new(profile.clone(), src.clone(), backup, dests.to_vec());
    // The rename is the source commit (`:10419`) — the EGL-389
    // disclosure window opens here.
    state.mark_source_committed();
    // EGL-783: every post-mutation output write is deferred; the
    // re-ensure must run and converge even when stdout/stderr closed.
    let mut deferred_io: Option<io::Error> = None;
    if let Some(warning) = outcome.cleanup_warning {
        // EGL-402-D4: the S3 stage warning, neutral.
        record_io(&mut deferred_io, writeln!(ctx.stderr, "warning: {warning}"));
    }
    record_io(
        &mut deferred_io,
        lane_disclose_proxy(&src_display, ctx.stdout),
    );
    record_io(&mut deferred_io, re_ensuring(profile.as_str(), ctx.stderr));
    match ensure_profile(
        ctx,
        conf,
        false,
        // EGL-394: revocation must still sever established tunnels —
        // force the apply's container-restart path.
        true,
        Some(DisallowLane::Proxy(&mut state)),
    ) {
        Ok(ExitCode::Ok) => {
            // EGL-389-D6: success only — clear the recovery context,
            // drop the backup, then the `removed:` lines LAST.
            state.mark_completed();
            state.remove_backup_on_success();
            for entry in dests {
                record_io(
                    &mut deferred_io,
                    writeln!(ctx.stdout, "removed: {entry} from {src_display}"),
                );
            }
            match deferred_io {
                Some(err) => Err(err),
                None => Ok(ExitCode::Ok),
            }
        }
        Ok(code) => {
            // The pre-image restore or the S-P disclosure already ran
            // inside ensure_profile, consuming the lane.
            Ok(code)
        }
        Err(ensure_io) => {
            // EGL-774: ensure_profile only returns Err(io::Error)
            // after convergence and verification. Run the same
            // success cleanup (D2) and report the lost output.
            state.mark_completed();
            state.remove_backup_on_success();
            for entry in dests {
                record_io(
                    &mut deferred_io,
                    writeln!(ctx.stdout, "removed: {entry} from {src_display}"),
                );
            }
            Err(deferred_io.unwrap_or(ensure_io))
        }
    }
}

// --- the direct lane (`egresslock:9853-9979`) -------------------------

/// The direct `allow` mutation (shared by `allow --direct`,
/// `allow-direct`, and `allow-host`): insert the rule, disclose,
/// hint on IPv4 (EGL-18-D2), and re-ensure.
fn direct_allow_mutation<B: RuntimeBackend>(
    ctx: &mut super::RunCtx<'_, B>,
    conf: &ParsedConf,
    dest: &DirectDest,
) -> io::Result<ExitCode> {
    let confdir = ctx.confdir;
    let scope = ctx.scope;
    let profile = &conf.profile.name;
    let name = profile.as_str();
    let profile_dir = super::common::profile_dir(confdir, name);
    let direct_path = super::common::direct_allowlist_path(confdir, name);
    let direct_display = direct_path.display().to_string();
    let rule = match direct_rule(dest) {
        Ok(rule) => rule,
        Err(line) => return die_line(ctx.stderr, line),
    };
    let host = &dest.host;
    let port = dest.port;
    if !profile_dir.is_dir() {
        return die_line(
            ctx.stderr,
            format!(
                "Error: direct path: profile directory missing: {}",
                profile_dir.display()
            ),
        );
    }
    // EGL-539-D1 (D6): refuse a symlinked profile directory or
    // direct.allowlist before any read/write/temp.
    for path in [&profile_dir, &direct_path] {
        if let Some(refusal) = direct_refuse_symlink(path, name, scope) {
            return die_line(ctx.stderr, format!("Error: {refusal}"));
        }
    }
    // EGL-795 D2/F12: validate the required proxy allowlist before any
    // mutation or disclosure (a torn profile must not change policy).
    if let Err(line) = super::common::validate_proxy_allowlist(confdir, &conf.profile) {
        return die_line(ctx.stderr, line);
    }
    // The disclosure precedes the insert attempt (`:9865`).
    lane_disclose_direct(&direct_display, ctx.stdout)?;
    let bytes = match read_direct_bytes_for_mutation(&direct_path, &direct_display) {
        Ok(bytes) => bytes,
        Err(line) => return die_line(ctx.stderr, line),
    };
    // EGL-783: every post-decision/post-mutation output write is
    // deferred; the re-ensure must run and converge even when
    // stdout/stderr closed.
    let mut deferred_io: Option<io::Error> = None;
    match insert_direct_entry(&bytes, &direct_display, &rule, &AllowlistAttrs::default()) {
        Ok(new_bytes) if new_bytes == bytes => {
            // D6 no-op: zero filesystem writes (no save).
            record_io(
                &mut deferred_io,
                writeln!(ctx.stdout, "entry already present: {host}:{port}"),
            );
        }
        Ok(new_bytes) => {
            let mode = direct_mode(&direct_path);
            if let Err(err) = atomic_write(
                &AtomicWriteSpec {
                    path: direct_path.clone(),
                    dir_sync: true,
                    mode,
                },
                &new_bytes,
            ) {
                return die_line(ctx.stderr, format!("Error: {err}"));
            }
            record_io(
                &mut deferred_io,
                writeln!(ctx.stdout, "added: {host}:{port} to {direct_display}"),
            );
        }
        Err(err) => return die_line(ctx.stderr, err.render()),
    }
    // EGL-18-D2: the mutation-time hint, IPv4 only — a duplicate
    // still hints (the operator may have missed the recreate).
    if cfg_is_ipv4(host) {
        record_io(
            &mut deferred_io,
            writeln!(
                ctx.stderr,
                "note: IPv4 direct pins are included in proxy-env NO_PROXY; recreate running \
                 workloads to pick up the new env."
            ),
        );
    }
    record_io(&mut deferred_io, re_ensuring(name, ctx.stderr));
    let fresh_conf = match crate::preflight::reload_named_profile(confdir, profile) {
        Ok(conf) => conf,
        Err(rendered) => return die_line(ctx.stderr, rendered),
    };
    match ensure_profile(ctx, &fresh_conf, false, false, None) {
        Ok(ExitCode::Ok) => match deferred_io {
            Some(err) => Err(err),
            None => Ok(ExitCode::Ok),
        },
        Ok(code) => Ok(code),
        Err(ensure_io) => Err(deferred_io.unwrap_or(ensure_io)),
    }
}

/// The pending-record refusal die (`revoke_pending_write`'s mktemp/
/// write/rename failures and the corrupt-record refusal,
/// `egresslock:2970`): nothing was mutated.
fn pending_record_refusal(pending: &Path, name: &str, host: &str, port: Port) -> String {
    format!(
        "Error: cannot record the pending revocation for profile '{name}' ({}): the rule \
         {host}:{port} was not removed and the firewall was not changed — check the account \
         state directory, then retry: egresslock disallow {name} {host}:{port} --direct",
        pending.display()
    )
}

/// The direct `disallow` mutation (shared by `disallow --direct`,
/// `disallow-direct`, and `disallow-host`): the fail-closed
/// revocation gate, then the re-ensure with the armed lane, the
/// kill-proof assert, and the success tail (EGL-139/EGL-296/
/// EGL-305/EGL-460/EGL-480/EGL-539/EGL-679).
fn direct_disallow_mutation<B: RuntimeBackend>(
    ctx: &mut super::RunCtx<'_, B>,
    conf: &ParsedConf,
    dest: &DirectDest,
) -> io::Result<ExitCode> {
    let backend = ctx.backend;
    let env = ctx.env;
    let account = ctx.account;
    let confdir = ctx.confdir;
    let scope = ctx.scope;
    let profile = &conf.profile.name;
    let name = profile.as_str();
    let profile_dir = super::common::profile_dir(confdir, name);
    let direct_path = super::common::direct_allowlist_path(confdir, name);
    let direct_display = direct_path.display().to_string();
    let pin_path = pin_record_path(&account.home, name);
    let pending_path = revoke_pending_path(&account.home, name);
    let rule = match direct_rule(dest) {
        Ok(rule) => rule,
        Err(line) => return die_line(ctx.stderr, line),
    };
    let host = &dest.host;
    let port = dest.port;
    if !profile_dir.is_dir() {
        return die_line(
            ctx.stderr,
            format!(
                "Error: direct path: profile directory missing: {}",
                profile_dir.display()
            ),
        );
    }
    // EGL-793 F9/F12: validate the profile state path (no-create)
    // before reading the pin record or writing state, and refuse an
    // unmigrated legacy pending record with the migration hint before
    // any mutation (never follow a symlink, never dual-read).
    if let Err(err) = validate_profile_state_dir(account, name) {
        return die_line(ctx.stderr, err.to_string());
    }
    if let Some(refusal) =
        super::common::legacy_revoke_pending_refusal(confdir, name, &pending_path)
    {
        return die_line(
            ctx.stderr,
            format!(
                "Error: {}",
                super::common::apply_scope_hints(&refusal, scope)
            ),
        );
    }
    // (1) EGL-539-D1/EGL-795 D6: classify `profiles/<name>` and
    //     `direct.allowlist` before any read, conntrack probe, or
    //     pending-revocation write — a symlink refusal writes no
    //     state and leaves no temp.
    for path in [&profile_dir, &direct_path] {
        if let Some(refusal) = direct_refuse_symlink(path, name, scope) {
            return die_line(ctx.stderr, format!("Error: {refusal}"));
        }
    }
    // EGL-795 D2/F12: validate the required proxy allowlist before any
    // direct mutation, conntrack probe, or pending-revocation write.
    if let Err(line) = super::common::validate_proxy_allowlist(confdir, &conf.profile) {
        return die_line(ctx.stderr, line);
    }
    // (2) The read-only absent-rule refusal (rc 1, no state, no
    //     trap): an absent rule keeps the exact no-op semantics.
    let bytes = match read_direct_bytes_for_mutation(&direct_path, &direct_display) {
        Ok(bytes) => bytes,
        Err(line) => return die_line(ctx.stderr, line),
    };
    let direct_entries = match parse_direct_allowlist(&bytes, &direct_display) {
        Ok(entries) => entries,
        Err(err) => return die_line(ctx.stderr, err.render()),
    };
    if !direct_entries.iter().any(|entry| entry.rule == rule) {
        return die_line(ctx.stderr, direct_rule_not_present_line(name, host, port));
    }
    // (3) EGL-139-D2/EGL-679 F1: the capability probe before any
    //     mutation — a resolution failure or a failed probe aborts
    //     with nothing changed, and the probe failure appends the
    //     install hint (`:1455`).
    let conntrack_bin = match resolve_tool(NetnsTool::Conntrack, env) {
        Ok(bin) => bin,
        Err(err) => {
            writeln!(ctx.stderr, "Error: {err}")?;
            writeln!(
                ctx.stderr,
                "  disallow --direct must prove flow severance after the revocation; nothing was \
                 changed."
            )?;
            return Ok(ExitCode::FailClosed);
        }
    };
    if let Err(err) = probe_conntrack_capable(backend, &conntrack_bin) {
        writeln!(ctx.stderr, "Error: {err}")?;
        writeln!(
            ctx.stderr,
            "  disallow --direct must prove flow severance after the revocation; nothing was \
             changed."
        )?;
        writeln!(
            ctx.stderr,
            "  Install the tool and retry: sudo apt install conntrack"
        )?;
        return Ok(ExitCode::FailClosed);
    }
    let nft_bin = match resolve_tool(NetnsTool::Nft, env) {
        Ok(bin) => bin,
        Err(err) => return die_line(ctx.stderr, format!("Error: {err}")),
    };
    // (4) EGL-296: the revoked pin's whole live daddr set, captured
    //     from the chain before the conf line is gone.
    let pin_ips = match capture_live_pin_daddrs(backend, &nft_bin, &conf.profile, &pin_path, &rule)
    {
        Ok(ips) => ips,
        Err(err) => {
            return die_line(
                ctx.stderr,
                format!("Error: {}", apply_scope_hints(&err.to_string(), scope)),
            )
        }
    };
    // (5) Arm the lane, then EGL-480-D2: record the pending
    //     revocation BEFORE the conf delete so an interruption past
    //     this point is recoverable.
    let mut state = DisallowHostState::new(
        profile.clone(),
        direct_path.clone(),
        rule.host.clone(),
        port,
    );
    state.set_pin_ips(pin_ips.clone());
    if pin_ips.is_empty() {
        return direct_lane_fail(
            ctx,
            &nft_bin,
            profile,
            &mut state,
            format!(
                "Error: internal: cannot record the pending revocation for profile '{name}': the \
                 revoked rule's address set is empty"
            ),
        );
    }
    // EGL-793 D2: a writer creates its 0700 per-profile state directory
    // (symlink-refusing) before scanning/writing the pending record.
    if let Err(err) = ensure_profile_state_dir(account, name) {
        return die_line(ctx.stderr, err.to_string());
    }
    let existing = match scan_revoke_pending_file(&pending_path) {
        PendingScan::Present(record) => Some(record),
        PendingScan::Absent => None,
        PendingScan::Corrupt => {
            return direct_lane_fail(
                ctx,
                &nft_bin,
                profile,
                &mut state,
                pending_record_refusal(&pending_path, name, host, port),
            );
        }
    };
    let key = PinKey {
        host: rule.host.clone(),
        port,
    };
    let (record, union_ips, token) =
        match union_pending_entry(existing.as_ref(), key.clone(), &pin_ips) {
            Ok(triple) => triple,
            Err(RevokeRecordError::EmptyCapture) => {
                return direct_lane_fail(
                    ctx,
                    &nft_bin,
                    profile,
                    &mut state,
                    format!(
                    "Error: internal: cannot record the pending revocation for profile '{name}': \
                     the revoked rule's address set is empty"
                ),
                );
            }
        };
    match atomic_write(
        &AtomicWriteSpec {
            path: pending_path.clone(),
            dir_sync: true,
            mode: 0o600,
        },
        &record.to_bytes(),
    ) {
        Ok(()) => {
            // Same-key writes union: the flush/confirmation scope below is
            // the UNION, so this run severs earlier members too.
            state.set_pin_ips(union_ips);
            state.arm_pending_unwind(PendingRevocationUnwind {
                path: pending_path.clone(),
                token,
            });
        }
        Err(err) => {
            if matches!(&err, FsError::DirSync { .. }) {
                // EGL-781: atomic_write only returns DirSync after the
                // rename landed, so `.revoke-pending` already holds the
                // new entry. Arm the state transition so the PreDelete
                // rewind cleans it up instead of stranding the record.
                state.set_pin_ips(union_ips);
                state.arm_pending_unwind(PendingRevocationUnwind {
                    path: pending_path.clone(),
                    token,
                });
            }
            return direct_lane_fail(
                ctx,
                &nft_bin,
                profile,
                &mut state,
                pending_record_refusal(&pending_path, name, host, port),
            );
        }
    }
    // (6) The byte-preserving direct.allowlist delete (EGL-397/
    //     EGL-476) with the complete preimage held for the S1 restore
    //     (EGL-305). `profile.conf` is never rewritten (D6).
    let pre_bytes = match fs::read(&direct_path) {
        Ok(bytes) => bytes,
        Err(_) => {
            return direct_lane_fail(
                ctx,
                &nft_bin,
                profile,
                &mut state,
                format!("Error: cannot read config {direct_display} for the direct-rule removal"),
            );
        }
    };
    let new_bytes = match remove_direct_entry(&pre_bytes, &direct_display, &rule) {
        Ok(bytes) => bytes,
        Err(err) => {
            let line = if err.reason.starts_with("entry not present: ") {
                direct_rule_not_present_line(name, host, port)
            } else {
                err.render()
            };
            return direct_lane_fail(ctx, &nft_bin, profile, &mut state, line);
        }
    };
    let mode = direct_mode(&direct_path);
    if let Err(err) = atomic_write(
        &AtomicWriteSpec {
            path: direct_path.clone(),
            dir_sync: true,
            mode,
        },
        &new_bytes,
    ) {
        if matches!(&err, FsError::DirSync { .. }) {
            // EGL-781: the conf delete rename landed before the
            // directory-fsync failure. Record the committed delete
            // so direct_lane_fail runs the S1 restore (or the
            // durability-uncertain / S2 disclosure) instead of
            // silently rewinding `.revoke-pending`.
            state.mark_conf_deleted(pre_bytes);
        }
        return direct_lane_fail(ctx, &nft_bin, profile, &mut state, format!("Error: {err}"));
    }
    state.mark_conf_deleted(pre_bytes);
    // (7) Disclose, then the re-ensure with the armed lane — its
    //     EGL-460 slots flush the revoked flows and confirm the kill.
    //     EGL-783: post-mutation output writes are deferred; the
    //     re-ensure and unwind must run even when stdout/stderr closed.
    let mut deferred_io: Option<io::Error> = None;
    record_io(
        &mut deferred_io,
        lane_disclose_direct(&direct_display, ctx.stdout),
    );
    record_io(&mut deferred_io, re_ensuring(name, ctx.stderr));
    let fresh_conf = match crate::preflight::reload_named_profile(confdir, profile) {
        Ok(conf) => conf,
        Err(rendered) => {
            return direct_lane_fail(ctx, &nft_bin, profile, &mut state, rendered);
        }
    };
    match ensure_profile(
        ctx,
        &fresh_conf,
        false,
        false,
        Some(DisallowLane::Host(&mut state)),
    ) {
        Ok(ExitCode::Ok) => {
            // (8) EGL-460-D6: `removed:` stays gated on the
            //     post-verification confirmation — no fallible work
            //     between the successful ensure and the tail.
            if !state.is_kill_proven() {
                return direct_lane_fail(
                    ctx,
                    &nft_bin,
                    profile,
                    &mut state,
                    "Error: internal: direct-lane revocation returned without the post-verification \
                     confirmation (the kill is not proven)"
                        .to_owned(),
                );
            }
            state.mark_completed();
            record_io(
                &mut deferred_io,
                writeln!(ctx.stdout, "removed: {host}:{port} from {direct_display}"),
            );
            match deferred_io {
                Some(err) => Err(err),
                None => Ok(ExitCode::Ok),
            }
        }
        Ok(code) => {
            // The EXIT-trap replay (the S1 restore or the EGL-460
            // ladder) already ran inside ensure_profile.
            Ok(code)
        }
        Err(ensure_io) => {
            // EGL-774: ensure_profile only returns Err(io::Error)
            // after convergence and verification. Keep the belt
            // check, run the success tail, and report the lost
            // output.
            if !state.is_kill_proven() {
                return direct_lane_fail(
                    ctx,
                    &nft_bin,
                    profile,
                    &mut state,
                    "Error: internal: direct-lane revocation returned without the post-verification \
                     confirmation (the kill is not proven)"
                        .to_owned(),
                );
            }
            state.mark_completed();
            record_io(
                &mut deferred_io,
                writeln!(ctx.stdout, "removed: {host}:{port} from {direct_display}"),
            );
            Err(deferred_io.unwrap_or(ensure_io))
        }
    }
}

/// A direct-lane failure before (or, on the unreachable belt, after)
/// [`ensure_profile`]: print the die line(s), then replay the EXIT
/// trap with a fresh tracker — no container this handler started
/// exists, so the unwind only acts through the armed lane (the
/// silent pending-record rewind at [`DisallowHostState`]`::PreDelete`,
/// the S1/S2 pair for a committed conf delete, or the post-swap
/// ladder for the belt assert).
fn direct_lane_fail<B: RuntimeBackend>(
    ctx: &mut super::RunCtx<'_, B>,
    nft_bin: &Path,
    profile: &ProfileName,
    state: &mut DisallowHostState,
    line: String,
) -> io::Result<ExitCode> {
    // EGL-783: best-effort stderr (EGL-774 parity) — a broken
    // stderr must never skip the failure unwind.
    let _ = writeln!(ctx.stderr, "{line}");
    let mut tracker = EnsureUnwindTracker::new();
    for unwind_line in tracker.run_failure_unwind(
        ctx.backend,
        nft_bin,
        profile,
        ctx.scope,
        Some(DisallowLane::Host(state)),
    ) {
        let _ = writeln!(ctx.stderr, "{unwind_line}");
    }
    Ok(ExitCode::FailClosed)
}

// --- unit tests -------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::symlink;
    use std::path::PathBuf;

    fn tempdir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("egl686-allow-{tag}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn render(hint: impl FnOnce(&mut dyn Write) -> io::Result<()>) -> String {
        let mut buf = Vec::new();
        hint(&mut buf).unwrap();
        String::from_utf8(buf).unwrap()
    }

    #[test]
    fn lane_port_hint_is_numeric_and_suffix_aware() {
        let hint = |entry: &str| render(|out| lane_port_hint("main", entry, out));
        // Bare host, :443, the canonical-equal :0443 spelling, :80,
        // and a leading-dot suffix all stay silent.
        for silent in [
            "example.com",
            "example.com:443",
            "example.com:0443",
            "example.com:80",
            ".example.org:8443",
            "example.com:8x43",
        ] {
            assert_eq!(hint(silent), "", "{silent}");
        }
        // A non-standard port hints with the canonical decimal
        // value — a leading-zero spelling prints the decimal form.
        assert_eq!(
            hint("api.example:8443"),
            "note: port 8443 is not the usual HTTP(S) port. If api.example:8443 is a non-HTTP \
             service, add a direct rule as well (this does not remove the allowlist entry):\n  \
             egresslock allow main api.example:8443 --direct\n"
        );
        assert_eq!(
            hint("api.example:0673"),
            "note: port 673 is not the usual HTTP(S) port. If api.example:0673 is a non-HTTP \
             service, add a direct rule as well (this does not remove the allowlist entry):\n  \
             egresslock allow main api.example:673 --direct\n"
        );
    }

    #[test]
    fn the_symlink_refusal_carries_its_fix_line() {
        let dir = tempdir("symlink");
        let target = dir.join("direct.allowlist");
        fs::write(&target, b"example.com:443\n").unwrap();
        let link = dir.join("link.allowlist");
        symlink(&target, &link).unwrap();
        let scope = ScopePrefix::from_account(1000, Some("testuser"));
        let refusal = direct_refuse_symlink(&link, "main", &scope).expect("the link is refused");
        assert_eq!(
            refusal,
            format!(
                "cannot rewrite {link_display}: it is a symbolic link; the --direct writers \
                 replace a regular direct.allowlist under a regular profile directory only. The \
                 config was not changed.\n  fix: edit the file it points to by hand while no \
                 egresslock command is running, then run as testuser: egresslock ensure main",
                link_display = link.display()
            )
        );
        assert_eq!(direct_refuse_symlink(&target, "main", &scope), None);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn the_disallow_rename_failure_names_the_backup_and_the_conditional_next_action() {
        let scope = ScopePrefix::from_account(1000, Some("testuser"));
        let text = disallow_rename_failure_disclosure(
            Path::new("/conf/main-allowlist"),
            Path::new("/conf/main-allowlist.egresslock-disallow-backup.42.abc"),
            "main",
            &scope,
        );
        assert_eq!(
            text,
            r#"cannot rewrite /conf/main-allowlist: the rename failed; the allowlist may be unchanged or already replaced. The previous file is kept at /conf/main-allowlist.egresslock-disallow-backup.42.abc; inspect /conf/main-allowlist:
  if the revoked entry is still there, retry this command;
  if it is gone, apply the removal by replacing the gateway (this drops every proxied session on the profile) as testuser: egresslock ensure --replace-gateway main
  A plain "egresslock ensure main" only reloads the running gateway, so established proxied sessions to those destinations may keep running until they close.
  delete /conf/main-allowlist.egresslock-disallow-backup.42.abc when you no longer need it."#
        );
    }

    #[test]
    fn the_disallow_durability_failure_is_the_backup_kept_variant() {
        let scope = ScopePrefix::from_account(1000, Some("testuser"));
        let text = disallow_durability_failure_disclosure(
            Path::new("/conf/main-allowlist"),
            Path::new("/conf/main-allowlist.egresslock-disallow-backup.42.abc"),
            "main",
            5,
            &scope,
        );
        assert!(text.starts_with(
            "cannot make the change at /conf/main-allowlist durable (directory fsync failed with \
             error 5); the allowlist was replaced, but the replacement may not survive a crash."
        ));
        assert!(text.contains(
            "The previous file is kept at /conf/main-allowlist.egresslock-disallow-backup.42.abc"
        ));
        assert!(text.contains("as testuser: egresslock ensure --replace-gateway main"));
        assert!(text.ends_with(
            "delete /conf/main-allowlist.egresslock-disallow-backup.42.abc when you no longer \
             need it."
        ));
    }

    #[test]
    fn a_validated_destination_yields_its_typed_rule() {
        let dest = validate_host_port("api.example.test:0443").unwrap();
        assert_eq!(dest.host, "api.example.test");
        assert_eq!(dest.port.value(), 443);
        let rule = direct_rule(&dest).unwrap();
        assert_eq!(rule.port.value(), 443);
        assert_eq!(rule.host.to_string(), "api.example.test");
        // An IPv4 literal pins by address.
        let dest = validate_host_port("10.0.0.5:8443").unwrap();
        let rule = direct_rule(&dest).unwrap();
        assert!(matches!(rule.host, DirectHost::Ip(_)));
    }

    #[test]
    fn the_profile_reload_rejects_a_broken_conf_named() {
        let dir = tempdir("reparse");
        let confdir = dir.join(".config/egresslock");
        std::fs::create_dir_all(super::super::common::profile_dir(&confdir, "main")).unwrap();
        let conf = super::super::common::profile_conf_path(&confdir, "main");
        fs::write(
            &conf,
            b"profile main 10.100.0.0/24\ngateway 10.100.0.2 3128 x\n",
        )
        .unwrap();
        let err =
            crate::preflight::reload_named_profile(&confdir, &"main".parse().unwrap()).unwrap_err();
        assert!(
            err.starts_with(&format!("Error: {}:", conf.display())),
            "{err}"
        );
        let _ = fs::remove_dir_all(&dir);
    }
}
