//! Shared Chunk 1.6b helpers: the EGL-481 expected-chain set, the
//! `.revoke-pending` file trichotomy, the netns-probe step, the
//! netns-tool resolution, the ensure-time allowlist read, the healed
//! DNS-drift announcement, and the D2 log-cap env validation.
//!
//! Each helper is the one place its frozen Bash twin lived
//! (`unexpected_chains` `egresslock:4911-4929`,
//! `revoke_pending_scan` `:2887-2922`, `netns_probe` `:1505-1528`,
//! `nft_bin`/`conntrack_bin` `:1358-1390`, `gw_allowlist_scan`
//! `:5444-5446`, `ensure_announce_refreshed` `:7971-7991`,
//! `gw_log_cap` `:7537-7543`) so `ensure`, `verify`, and (for the
//! ones it needs) `teardown` cannot drift.

use std::collections::BTreeMap;
use std::ffi::OsStr;
use std::fs;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use egl_model::allowlist_v1::parse_proxy_allowlist;
use egl_model::compiler::NFT_V6DENY_CHAIN;
use egl_model::env::KIT_ALLOW_NON_ROOT;
use egl_model::net::StrictIpv4;
use egl_model::pins::{PinRecord, RevokePendingRecord, RevokePendingScan};
use egl_model::policy::{DirectHost, ProfileConfig};
use egl_runtime::backend::RuntimeBackend;
use egl_runtime::bins::{resolve_netns_tool, NetnsTool, ToolResolveError};
use egl_runtime::context::{
    probe_rootless_netns, IgnoredHookTracker, NetnsProbeError, ScopePrefix,
};
use egl_runtime::firewall::{bridge_failure_lines, VerifyFailure};
use egl_runtime::gateway::{parse_nonneg_digits, LogCapError};
use egl_sys::lock::validate_profile_state_dir;
use egl_sys::process::{pin_record_path, revoke_pending_path, AccountIdentity};

use crate::preflight::EnvSource;
use crate::stdio::VerbBudgets;

/// The per-profile policy directory root (`<confdir>/profiles`,
/// EGL-795 D1).
#[must_use]
pub(crate) fn profiles_dir(confdir: &Path) -> PathBuf {
    confdir.join("profiles")
}

/// One profile's policy directory (`<confdir>/profiles/<name>`).
#[must_use]
pub(crate) fn profile_dir(confdir: &Path, profile: &str) -> PathBuf {
    profiles_dir(confdir).join(profile)
}

/// One profile's v1 INI config (`<profile_dir>/profile.conf`).
#[must_use]
pub(crate) fn profile_conf_path(confdir: &Path, profile: &str) -> PathBuf {
    profile_dir(confdir, profile).join("profile.conf")
}

/// One profile's proxy allowlist (`<profile_dir>/proxy.allowlist`).
#[must_use]
pub(crate) fn proxy_allowlist_path(confdir: &Path, profile: &str) -> PathBuf {
    profile_dir(confdir, profile).join("proxy.allowlist")
}

/// One profile's direct allowlist (`<profile_dir>/direct.allowlist`).
#[must_use]
pub(crate) fn direct_allowlist_path(confdir: &Path, profile: &str) -> PathBuf {
    profile_dir(confdir, profile).join("direct.allowlist")
}

/// EGL-825 D2: why a profile cannot be created/recreated at the requested
/// name because runtime state from an earlier incarnation may survive.
#[derive(Debug)]
pub(crate) enum ProfileStateConflict {
    /// [`validate_profile_state_dir`] refused the profile state path
    /// (symlink, non-directory component, or unreadable component).
    InvalidStatePath {
        /// The rendered validation failure (names the exact path and why).
        detail: String,
    },
    /// A runtime state entry exists but could not be inspected (e.g.
    /// `EACCES` on an unreadable profile state directory).
    Unreadable {
        /// The state entry whose metadata read failed.
        path: PathBuf,
        /// The underlying metadata error.
        err: io::Error,
    },
    /// At least one of `revoke-pending` / `pins` is present under
    /// `<home>/.local/state/egresslock/profiles/<profile>/`.
    ExistingState {
        /// The surviving `revoke-pending` entry, if present.
        pending_path: Option<PathBuf>,
        /// The surviving `pins` entry, if present.
        pin_path: Option<PathBuf>,
    },
}

/// EGL-825 D2: fail-closed preflight for creating a brand-new profile
/// (or recreating a deleted one) at `profile`. Refuses when the previous
/// incarnation left `revoke-pending` or stale `pins` behind, when the
/// per-profile state path is a symlink/non-directory, or when a state
/// entry cannot be inspected. An absent state directory or an empty
/// `profiles/<profile>/` directory with neither entry is allowed — and
/// nothing is created.
///
/// Every present entry counts (regular file, empty or non-empty, symlink,
/// directory, special file): unfinished or corrupt revocation state must
/// never be silently inherited by a brand-new profile.
///
/// # Errors
/// [`ProfileStateConflict`] naming the exact path(s) and the failure class.
pub(crate) fn check_absent_profile_runtime_state(
    account: &AccountIdentity,
    profile: &str,
) -> Result<(), ProfileStateConflict> {
    if let Err(err) = validate_profile_state_dir(account, profile) {
        return Err(ProfileStateConflict::InvalidStatePath {
            detail: err.to_string(),
        });
    }

    let mut has_revoke_pending = false;
    let pending = revoke_pending_path(&account.home, profile);
    match fs::symlink_metadata(&pending) {
        Ok(_) => has_revoke_pending = true,
        Err(err)
            if matches!(
                err.kind(),
                io::ErrorKind::NotFound | io::ErrorKind::NotADirectory
            ) => {}
        Err(err) => {
            return Err(ProfileStateConflict::Unreadable { path: pending, err });
        }
    }

    let mut has_pins = false;
    let pins = pin_record_path(&account.home, profile);
    match fs::symlink_metadata(&pins) {
        Ok(_) => has_pins = true,
        Err(err)
            if matches!(
                err.kind(),
                io::ErrorKind::NotFound | io::ErrorKind::NotADirectory
            ) => {}
        Err(err) => {
            return Err(ProfileStateConflict::Unreadable { path: pins, err });
        }
    }

    if has_revoke_pending || has_pins {
        return Err(ProfileStateConflict::ExistingState {
            pending_path: has_revoke_pending.then_some(pending),
            pin_path: has_pins.then_some(pins),
        });
    }
    Ok(())
}

/// The relative fallback forms of the D4 migration hint paths.
const LEGACY_MIGRATION_SCRIPT_REL: &str = "scripts/migrate-v015-to-v016.sh";
const LEGACY_UPGRADE_DOC_REL: &str = "docs/setup/upgrade.md";

/// Resolved D4 migration-hint paths (EGL-795 D4 installed-path update):
/// an installed absolute path only when the target is a regular file on
/// disk, else the repository-relative spelling (never emit a path the
/// operator cannot open).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct LegacyHintPaths {
    /// The migration script path shown in the refusal.
    pub script: String,
    /// The upgrade guide path shown in the refusal.
    pub doc: String,
}

impl LegacyHintPaths {
    /// The repository-relative fallback pair (no resolvable share tree).
    pub(crate) fn relative() -> Self {
        Self {
            script: LEGACY_MIGRATION_SCRIPT_REL.to_owned(),
            doc: LEGACY_UPGRADE_DOC_REL.to_owned(),
        }
    }

    /// Resolve against one already-selected share root (`egresslock-setup`
    /// computes `share_dir` in [`crate::setup::SetupContext`]).
    pub(crate) fn from_share_dir(share: &Path) -> Self {
        Self::from_candidates(std::slice::from_ref(&share.to_path_buf()))
    }

    /// Resolve against an ordered share-root candidate list (the EGL-556
    /// chain): for each target, the first candidate carrying that regular
    /// file wins; otherwise the relative fallback.
    pub(crate) fn from_candidates(candidates: &[PathBuf]) -> Self {
        let resolve = |relative: &str| {
            candidates
                .iter()
                .find_map(|share| {
                    let candidate = share.join(relative);
                    candidate.is_file().then(|| candidate.display().to_string())
                })
                .unwrap_or_else(|| relative.to_owned())
        };
        Self {
            script: resolve(LEGACY_MIGRATION_SCRIPT_REL),
            doc: resolve(LEGACY_UPGRADE_DOC_REL),
        }
    }

    /// Resolve the engine-side EGL-556 share-root chain. Returns the
    /// EGL-491 `EGRESSLOCK_SHARE` discard warning alongside the paths;
    /// the caller emits it through the shared per-invocation tracker
    /// (so paths that already check the hook do not warn twice).
    pub(crate) fn from_engine(
        env: &dyn EnvSource,
        kit_dir: Option<&Path>,
        tracker: &mut IgnoredHookTracker,
    ) -> (Self, Option<String>) {
        let share_override = env.lookup("EGRESSLOCK_SHARE");
        let test_mode = kit_test_mode(env);
        let warning = tracker.check_var(test_mode, "EGRESSLOCK_SHARE", share_override.as_deref());
        let candidates =
            egl_runtime::context::share_candidates(kit_dir, test_mode, share_override.as_deref());
        (Self::from_candidates(&candidates), warning)
    }
}

/// One D4 legacy-guard refusal: an optional EGL-491 hook warning from
/// the lazy hint-path resolution plus the exact refusal lines.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct LegacyRefusal {
    /// The `Warning: ...` line to emit before the refusal, if any.
    pub warning: Option<String>,
    /// The D4 refusal lines.
    pub lines: Vec<String>,
}

/// Write a [`LegacyRefusal`] to `stderr` (warning first, then refusal).
pub(crate) fn write_legacy_refusal(
    refusal: &LegacyRefusal,
    stderr: &mut dyn Write,
) -> io::Result<()> {
    if let Some(warning) = &refusal.warning {
        writeln!(stderr, "{warning}")?;
    }
    for line in &refusal.lines {
        writeln!(stderr, "{line}")?;
    }
    Ok(())
}

/// The D4 legacy-guard entry point with lazy hint-path resolution: the
/// hint paths (and any EGL-491 `EGRESSLOCK_SHARE` discard warning) are
/// resolved only when a legacy `*.conf` entry actually exists, so
/// ordinary commands never consult the hook through the guard.
pub(crate) enum LegacyGuard<'a> {
    /// Repository-relative fallback only (unit wrappers / tests).
    Relative,
    /// One already-resolved setup share tree.
    ShareDir(&'a Path),
    /// The engine's EGL-556 share-root chain.
    Engine {
        env: &'a dyn EnvSource,
        kit_dir: Option<&'a Path>,
        tracker: &'a mut IgnoredHookTracker,
    },
}

impl LegacyGuard<'_> {
    /// Detect top-level legacy `*.conf` entries and build the refusal.
    ///
    /// # Errors
    /// Any non-`NotFound` directory listing or entry metadata error.
    pub(crate) fn check(&mut self, confdir: &Path) -> io::Result<Option<LegacyRefusal>> {
        let Some(basenames) = legacy_conf_basenames(confdir)? else {
            return Ok(None);
        };
        let (hints, warning) = match self {
            Self::Relative => (LegacyHintPaths::relative(), None),
            Self::ShareDir(share) => (LegacyHintPaths::from_share_dir(share), None),
            Self::Engine {
                env,
                kit_dir,
                tracker,
            } => LegacyHintPaths::from_engine(*env, *kit_dir, tracker),
        };
        let shown = if basenames.len() > 3 {
            format!(
                "{} (and {} more)",
                basenames[..3].join(", "),
                basenames.len() - 3
            )
        } else {
            basenames.join(", ")
        };
        let confdir_display = confdir.display();
        let lines = vec![
            format!("Error: unmigrated v0.15 profile config(s) in '{confdir_display}': {shown}"),
            format!(
                "  v0.16 stores profiles in '{confdir_display}/profiles/<name>/{{profile.conf, proxy.allowlist, direct.allowlist}}'."
            ),
            format!(
                "  Run the migration script: {} (see {})",
                hints.script, hints.doc
            ),
            "  Nothing was changed (fail closed).".to_owned(),
        ];
        Ok(Some(LegacyRefusal { warning, lines }))
    }
}

/// The sorted legacy `*.conf` basenames, or `None` when none exist /
/// the confdir is absent (`NotFound`). Any other read_dir or lstat
/// error is returned so the caller fails closed.
fn legacy_conf_basenames(confdir: &Path) -> io::Result<Option<Vec<String>>> {
    let paths = match confdir_entries(confdir, ConfdirEntry::PresentNonDir) {
        Ok(paths) => paths,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(err) => return Err(err),
    };
    if paths.is_empty() {
        return Ok(None);
    }
    Ok(Some(
        paths
            .iter()
            .map(|path| {
                path.file_name()
                    .map(|name| name.to_string_lossy().into_owned())
                    .unwrap_or_default()
            })
            .collect(),
    ))
}

/// EGL-795 D4: fail-closed guard against an unmigrated v0.15 confdir,
/// returning the exact refusal lines (repository-relative hint paths).
/// `NotFound` on the confdir itself is the legitimate zero-conf case;
/// any other read_dir or lstat error is returned so the caller fails
/// closed (absence of legacy configs cannot be proved).
///
/// # Errors
/// Any non-`NotFound` directory listing or entry metadata error.
#[allow(dead_code)]
pub(crate) fn legacy_flat_conf_refusal(confdir: &Path) -> io::Result<Option<Vec<String>>> {
    Ok(LegacyGuard::Relative
        .check(confdir)?
        .map(|refusal| refusal.lines))
}

/// [`legacy_flat_conf_refusal`] with explicit resolved hint paths (the
/// setup share tree / setup doctor rows).
pub(crate) fn legacy_flat_conf_refusal_with_paths(
    confdir: &Path,
    hints: &LegacyHintPaths,
) -> io::Result<Option<Vec<String>>> {
    let Some(basenames) = legacy_conf_basenames(confdir)? else {
        return Ok(None);
    };
    let shown = if basenames.len() > 3 {
        format!(
            "{} (and {} more)",
            basenames[..3].join(", "),
            basenames.len() - 3
        )
    } else {
        basenames.join(", ")
    };
    let confdir_display = confdir.display();
    Ok(Some(vec![
        format!("Error: unmigrated v0.15 profile config(s) in '{confdir_display}': {shown}"),
        format!(
            "  v0.16 stores profiles in '{confdir_display}/profiles/<name>/{{profile.conf, proxy.allowlist, direct.allowlist}}'."
        ),
        format!(
            "  Run the migration script: {} (see {})",
            hints.script, hints.doc
        ),
        "  Nothing was changed (fail closed).".to_owned(),
    ]))
}

/// How a confdir entry qualifies (the D4 legacy guard predicate).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum ConfdirEntry {
    /// `[[ -e || -L ]] && ! [[ -d ]]` — present (a BROKEN SYMLINK
    /// owns, EGL-519-D8); a directory never matches.
    PresentNonDir,
}

/// The confdir's `*.conf` entries (the Bash `*` glob: no leading
/// dot, exact `.conf` suffix), classified by `kind`, in LC_ALL=C
/// basename-byte order. `Err` = `read_dir` failed (the failed-glob
/// case) or, for [`ConfdirEntry::PresentNonDir`], an entry's
/// non-`NotFound` metadata read failed; callers map it per their rc
/// class.
///
/// The one shared copy of the two frozen predicates (EGL-696-D1):
/// `[[ -f ]]` follows symlinks, `[[ -e || -L ]] && ! [[ -d ]]`
/// keeps a broken symlink and drops a directory. Both are
/// load-bearing (EGL-519-D8), so they stay spelled once here.
pub(crate) fn confdir_entries(confdir: &Path, kind: ConfdirEntry) -> io::Result<Vec<PathBuf>> {
    let mut paths: Vec<PathBuf> = Vec::new();
    for entry in fs::read_dir(confdir)? {
        let entry = entry?;
        let name = entry.file_name();
        let bytes = name.as_encoded_bytes();
        // The Bash `*` glob never matches a leading dot.
        if bytes.starts_with(b".") || !bytes.ends_with(b".conf") {
            continue;
        }
        let path = entry.path();
        let keep = match kind {
            // `[[ -e || -L ]] && ! [[ -d ]]`: a broken link counts,
            // a directory (following) does not. EGL-784 F5: a
            // non-`NotFound` lstat error (e.g. a readable-but-not-
            // searchable `0400` confdir) cannot prove the entry away —
            // propagate it so destructive callers fail closed.
            ConfdirEntry::PresentNonDir => {
                let present = match fs::symlink_metadata(&path) {
                    Ok(_) => true,
                    Err(err) if err.kind() == io::ErrorKind::NotFound => {
                        fs::metadata(&path).is_ok()
                    }
                    Err(err) => {
                        if fs::metadata(&path).is_ok() {
                            true
                        } else {
                            return Err(err);
                        }
                    }
                };
                present && !fs::metadata(&path).is_ok_and(|meta| meta.is_dir())
            }
        };
        if keep {
            paths.push(path);
        }
    }
    // LC_ALL=C byte order on the base name (the glob's order).
    paths.sort_by(|a, b| a.file_name().cmp(&b.file_name()));
    Ok(paths)
}

/// The EGL-481 expected-chain set (EGL-795 D3, hardened by F11): the
/// shared `p_v6deny` chain plus the derived chain name of every
/// non-dotfile profile directory in `<confdir>/profiles/` containing a
/// `profile.conf` regular file, in LC_ALL=C order — so a deleted profile
/// directory's leftover chain is unexpected while active siblings are
/// retained.
///
/// EGL-795 F11: this set feeds destructive unexpected-chain cleanup, so
/// listing/entry/metadata uncertainty fails closed instead of reading a
/// damaged or unreadable sibling as absent (which would let `ensure`
/// flush/delete its live chain and drop set). Every non-dotfile entry
/// must be a directory (matching `aggregate_configs`' profile-entry
/// validation); a profile directory whose `profile.conf` is missing is
/// not a profile, while any other metadata error fails closed.
///
/// # Errors
/// A fully framed `Error: ...` line for any listing error, per-entry
/// error, non-directory entry, or non-`NotFound` `profile.conf`
/// metadata failure.
pub(crate) fn expected_table_chains(confdir: &Path) -> Result<Vec<String>, String> {
    let mut chains = vec![NFT_V6DENY_CHAIN.to_owned()];
    let profiles = profiles_dir(confdir);
    let profiles_display = profiles.display();
    let raw_entries = fs::read_dir(&profiles).map_err(|err| {
        format!(
            "Error: cannot list the profiles directory '{profiles_display}': {err}; cannot \
             determine which firewall chains belong to configured profiles (fail closed)"
        )
    })?;
    let mut entries: Vec<_> = Vec::new();
    for entry in raw_entries {
        entries.push(entry.map_err(|err| {
            format!(
                "Error: cannot read an entry in the profiles directory '{profiles_display}': \
                 {err}; cannot determine which firewall chains belong to configured profiles \
                 (fail closed)"
            )
        })?);
    }
    entries.sort_by_key(|entry| entry.file_name());
    for entry in entries {
        let file_name = entry.file_name();
        if file_name.as_encoded_bytes().starts_with(b".") {
            continue;
        }
        let path = entry.path();
        let path_display = path.display();
        let metadata = fs::metadata(&path).map_err(|err| {
            format!(
                "Error: cannot inspect the profile entry '{path_display}': {err}; cannot \
                 determine which firewall chains belong to configured profiles (fail closed)"
            )
        })?;
        if !metadata.is_dir() {
            return Err(format!(
                "Error: profile entry '{path_display}' is not a directory; cannot determine \
                 which firewall chains belong to configured profiles (fail closed)"
            ));
        }
        let conf = path.join("profile.conf");
        let conf_display = conf.display();
        let conf_metadata = match fs::metadata(&conf) {
            Ok(metadata) => metadata,
            Err(err) if err.kind() == io::ErrorKind::NotFound => continue,
            Err(err) => {
                return Err(format!(
                    "Error: cannot inspect the profile config '{conf_display}': {err}; cannot \
                     determine which firewall chains belong to configured profiles (fail closed)"
                ));
            }
        };
        if !conf_metadata.is_file() {
            continue;
        }
        let name = file_name.to_string_lossy();
        let chain = format!("p_{}", name.replace('-', "_"));
        if !chains.contains(&chain) {
            chains.push(chain);
        }
    }
    Ok(chains)
}

/// The `.revoke-pending` file trichotomy (`revoke_pending_scan`
/// `:2887-2922`): a missing path is [`PendingScan::Absent`]; a
/// symlink (even one pointing at a regular file), any non-regular
/// object, or an unreadable file is [`PendingScan::Corrupt`] — never
/// read through a symlink, never replace its target (the pin-record
/// D5 discipline); a readable file is its [`scan_bytes`] answer
/// (missing/empty = Absent, malformed = Corrupt).
pub(crate) enum PendingScan {
    /// A present, parseable record.
    Present(RevokePendingRecord),
    /// Missing or empty (a crashed clear leaves an empty file; it is
    /// not an unfinished revocation).
    Absent,
    /// Non-regular state or malformed content — fail closed.
    Corrupt,
}

pub(crate) fn scan_revoke_pending_file(path: &Path) -> PendingScan {
    let meta = match fs::symlink_metadata(path) {
        Ok(meta) => meta,
        // Only ENOENT proves the record absent. A non-directory path
        // component (ENOTDIR) or any other metadata error (EACCES on an
        // unreadable state parent, …) fails closed (EGL-793 F11).
        Err(e) if e.kind() == io::ErrorKind::NotFound => return PendingScan::Absent,
        Err(_) => return PendingScan::Corrupt,
    };
    let ftype = meta.file_type();
    if ftype.is_symlink() || !ftype.is_file() {
        return PendingScan::Corrupt;
    }
    let bytes = match fs::read(path) {
        Ok(bytes) => bytes,
        Err(_) => return PendingScan::Corrupt,
    };
    match RevokePendingRecord::scan_bytes(&bytes) {
        RevokePendingScan::Present(record) => PendingScan::Present(record),
        RevokePendingScan::Absent => PendingScan::Absent,
        RevokePendingScan::Corrupt(_) => PendingScan::Corrupt,
    }
}

/// EGL-793 F12: detect an unmigrated pre-0.16 pending-revocation
/// record at `<confdir>/<p>.revoke-pending` and return the fail-closed
/// refusal detail. A present regular file with bytes (or any symlink /
/// non-regular object, or a metadata/read error) is refused with a
/// migration hint; a missing file or an empty regular file (the
/// crashed-clear shape, matching [`PendingScan::Absent`]) passes.
///
/// The legacy bytes are never parsed or dual-read — only the fact that
/// an unmigrated record is present is reported.
pub(crate) fn legacy_revoke_pending_refusal(
    confdir: &Path,
    profile: &str,
    pending_path: &Path,
) -> Option<String> {
    let legacy = confdir.join(format!("{profile}.revoke-pending"));
    let meta = match fs::symlink_metadata(&legacy) {
        Ok(meta) => meta,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return None,
        Err(e) => {
            return Some(format!(
                "cannot inspect the legacy pending-revocation record {} for profile \
                 '{profile}': {e}; this version reads only {} — refusing to continue \
                 (fail closed)",
                legacy.display(),
                pending_path.display()
            ));
        }
    };
    if meta.file_type().is_file() {
        match fs::read(&legacy) {
            Ok(bytes) if bytes.is_empty() => return None,
            Ok(_) => {}
            Err(e) => {
                return Some(format!(
                    "cannot read the legacy pending-revocation record {} for profile \
                     '{profile}': {e}; this version reads only {} — refusing to continue \
                     (fail closed)",
                    legacy.display(),
                    pending_path.display()
                ));
            }
        }
    }
    Some(format!(
        "the legacy pending-revocation record {} for profile '{profile}' is present; \
         engine state moved to {} (this version does not read the old location) — migrate \
         the record to the new path (or finish the revoked connections), then retry \
         (fail closed)",
        legacy.display(),
        pending_path.display()
    ))
}

/// The ARC-26 netns preflight step (`netns_probe` `:1505-1528`):
/// one bounded `podman unshare --rootless-netns true` through the
/// backend. Green → `Ok(true)`. On failure the exact frozen lines
/// are already on `stderr` and the answer is `Ok(false)` — the caller
/// fails closed rc 1 with nothing further to print.
///
/// The netns-probe bound is the caller's `VerbBudgets::netns_probe`
/// (fixed `5 s` in production; EGL-694 D2) so every probing verb
/// shares one source of truth. There is no
/// `EGRESSLOCK_NETNS_PROBE_TIMEOUT` read: frozen Bash's
/// `probe_timeout=5` was a local constant, and a set
/// `EGRESSLOCK_NETNS_PROBE_TIMEOUT` only earns the census
/// unknown-name warning (EGL-694 D1).
pub(crate) fn netns_probe_step<B: RuntimeBackend>(
    backend: &B,
    timeout: Duration,
    stderr: &mut dyn Write,
) -> io::Result<bool> {
    match probe_rootless_netns(backend, timeout) {
        Ok(()) => Ok(true),
        Err(err) => {
            match &err {
                // The EGL-491 hook warning prints BEFORE the failure
                // block; the message itself already carries the frozen
                // block without `Error: `.
                NetnsProbeError::Failed { hook_warning, .. } => {
                    if let Some(warning) = hook_warning {
                        writeln!(stderr, "{warning}")?;
                    }
                    writeln!(stderr, "Error: {err}")?;
                }
                // `TimedOut`'s Display is self-contained without the
                // prefix; the caller-owned `Error: ` goes here.
                NetnsProbeError::TimedOut { .. } => writeln!(stderr, "Error: {err}")?,
            }
            Ok(false)
        }
    }
}

/// The shared ensure/verify preflight outcome (EGL-696-D3): the
/// netns probe, then the `nft` resolution. One channel per failure —
/// no more `Err(Vec::new())` "already printed" sentinel.
pub(crate) enum Preflight {
    /// The netns probe passed and `nft` resolved.
    Ready(PathBuf),
    /// The frozen refusal block (with its `Error: `) is already on
    /// stderr; nothing more to print.
    AlreadyReported,
    /// The refusal lines still to print.
    Refusal { lines: Vec<String> },
}

/// The one ensure/verify preflight (`ensure_preflight` /
/// `verify_preflight`, EGL-696-D3).
pub(crate) fn run_preflight<B: RuntimeBackend>(
    backend: &B,
    env: &dyn EnvSource,
    budgets: &VerbBudgets,
    stderr: &mut dyn Write,
) -> Preflight {
    // ARC-26-D3 (`egresslock:1502-1523`): the rootless-netns probe
    // runs FIRST — a broken netns (or a missing `podman`) gets the
    // `Do NOT reinstall the kit` diagnosis instead of a later
    // missing-`nft` report (EGL-698-D2).
    match netns_probe_step(backend, budgets.netns_probe, stderr) {
        Ok(true) => {}
        // The frozen block (with its `Error: `) is already on stderr.
        Ok(false) => return Preflight::AlreadyReported,
        Err(err) => {
            return Preflight::Refusal {
                lines: vec![io_line(&err)],
            }
        }
    }
    match resolve_tool(NetnsTool::Nft, env) {
        Ok(nft_bin) => Preflight::Ready(nft_bin),
        Err(err) => Preflight::Refusal {
            lines: vec![format!("Error: {err}")],
        },
    }
}

/// The one writable-io error line (the engine's own top-level
/// rendering, inlined so a body can carry every failure as lines).
pub(crate) fn io_line(err: &io::Error) -> String {
    format!("Error: cannot write output: {err}")
}

/// The twelve-character digest prefix (EGL-696-D6): `sha256:` is
/// stripped, then the first 12 characters are kept.
pub(crate) fn short_digest(value: &str) -> String {
    value
        .strip_prefix("sha256:")
        .unwrap_or(value)
        .chars()
        .take(12)
        .collect()
}

/// `date +%s` parity — the sweep/cleanup `now`, saturating at 0.
pub(crate) fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_secs())
        .unwrap_or(0)
}

/// Resolve one netns tool (`nft_bin`/`conntrack_bin` `:1358-1390`):
/// the `NFT_BIN`/`CONNTRACK_BIN` override, then `PATH`, then
/// `/usr/sbin` — absolutized against the process's recorded
/// invocation directory (EGL-378-D6).
///
/// The caller renders a refusal as `Error: {err}` (every class is a
/// fail-closed rc 1 die body).
pub(crate) fn resolve_tool(
    tool: NetnsTool,
    env: &dyn EnvSource,
) -> Result<PathBuf, ToolResolveError> {
    let cwd = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("/"));
    resolve_netns_tool(tool, &cwd, |name| env.lookup(name))
}

/// The ensure-time proxy allowlist read (EGL-795 D1/D2): the
/// `profiles/<profile>/proxy.allowlist` file. A missing or unreadable
/// file fails closed naming the v1 path; returned as the `Err` line for
/// the caller to print.
///
/// Shared by `cmd_allowlist` (the read verb), `denied`, and `ensure`
/// (the apply path) so the trio cannot drift.
pub(crate) fn read_allowlist_bytes(
    confdir: &Path,
    profile: &ProfileConfig,
) -> Result<Vec<u8>, String> {
    let name = profile.name.as_str();
    let src = proxy_allowlist_path(confdir, name);
    let display = src.display();
    if !src.is_file() {
        return Err(format!(
            "Error: allowlist file missing: {display} (expected profiles/{name}/proxy.allowlist)"
        ));
    }
    match fs::read(&src) {
        Ok(bytes) => Ok(bytes),
        // EGL-395: name the unreadable file so the operator keeps
        // the path and cause.
        Err(_) => Err(format!(
            "Error: allowlist file unreadable: {display} (Permission denied) — check the file \
             mode; the account must be able to read it"
        )),
    }
}

/// EGL-826 D1: read-only `proxy.allowlist` validation (presence,
/// readability, and v1 syntax) shared by `verify` and the
/// direct-mutation lanes. Fails closed with the existing
/// `read_allowlist_bytes` / `parse_proxy_allowlist` rendered error
/// strings; silent `Ok(())` on success.
pub(crate) fn validate_proxy_allowlist(
    confdir: &Path,
    profile: &ProfileConfig,
) -> Result<(), String> {
    let bytes = read_allowlist_bytes(confdir, profile)?;
    let path = proxy_allowlist_path(confdir, profile.name.as_str());
    let display = path.display().to_string();
    parse_proxy_allowlist(&bytes, &profile.name, &display)
        .map(|_| ())
        .map_err(|err| err.render())
}

/// The healed-DNS-drift announcement (`ensure_announce_refreshed`
/// `:7971-7991`): exactly ONE line per HOST (the before-pins are
/// keyed host|port; the first key owns the announce), emitted only
/// when the installed set changed — `old` non-empty, `now`
/// non-empty, `now != old` — and comma-joined (a one-element set
/// renders bare).
pub(crate) fn announce_refreshed_lines(
    before: &PinRecord,
    now: &BTreeMap<DirectHost, Vec<StrictIpv4>>,
) -> Vec<String> {
    let comma = |set: &[StrictIpv4]| {
        set.iter()
            .map(std::string::ToString::to_string)
            .collect::<Vec<_>>()
            .join(",")
    };
    let mut announced: Vec<&DirectHost> = Vec::new();
    let mut lines = Vec::new();
    for (key, old) in before.entries() {
        let host = &key.host;
        if announced.contains(&host) {
            continue;
        }
        announced.push(host);
        if old.is_empty() {
            continue;
        }
        let Some(fresh) = now.get(host) else {
            continue;
        };
        if fresh.is_empty() || fresh == old {
            continue;
        }
        lines.push(format!(
            "refreshed: host {host} {} to {} (policy re-installed with the new address)",
            comma(old),
            comma(fresh)
        ));
    }
    lines
}

/// Validate `EGRESSLOCK_GW_LOG_MAX_BYTES` without any backend call
/// (EGL-685 D2, EGL-315): a verify run that must skip
/// `cap_gateway_logs` (a contended `log-cap.lock`, or a degraded
/// lock-free run) still validates the env so an invalid value fails
/// deterministically rc 1. `None`/empty is the default cap — valid.
///
/// The caller renders `Err` as the Bash-exact `Error: … .` line WITH
/// the trailing period (`:7543`) that [`LogCapError`]'s `Display`
/// omits.
pub(crate) fn validate_log_max_bytes(raw: Option<&OsStr>) -> Result<(), LogCapError> {
    if let Some(raw) = raw {
        if !raw.is_empty() {
            parse_nonneg_digits(raw).ok_or(LogCapError::InvalidMaxBytes)?;
        }
    }
    Ok(())
}

/// The kit-test gate (`kit_test_mode`, EGL-491) read through the
/// injectable environment: exactly `== "1"`.
pub(crate) fn kit_test_mode(env: &dyn EnvSource) -> bool {
    env.lookup(KIT_ALLOW_NON_ROOT)
        .is_some_and(|value| value == OsStr::new("1"))
}

/// The `gw_log_cap` invalid-env die (`:7543`) — the CLI adds the
/// trailing period [`LogCapError`]'s `Display` omits.
pub(crate) fn log_cap_line(err: &LogCapError) -> String {
    format!("Error: {err}.")
}

/// Render a [`VerifyFailure`] for stderr: every arm but the hard
/// probe carries the frozen `verify: ` frame (print bare, embedded
/// newlines split into lines); the hard probe is the `Error: `
/// refusal the frozen helper prints itself (`:4730`).
///
/// The runtime `Display` texts are account-scope-less by design; the
/// frozen hints interpolate `$(ensure_scope_prefix)` in front of the
/// recovery commands (EGL-346), so the caller-owned [`ScopePrefix`]
/// is inserted here at every frozen `ensure`/`podman` hint.
///
/// The bridge pair renders through [`bridge_failure_lines`] with the
/// caller's scope (EGL-705 S4): its `Display` fallback passes an empty
/// scope, so the second line's `— next action: run egresslock …`
/// would otherwise never match [`apply_scope_hints`].
pub(crate) fn verify_failure_lines(failure: &VerifyFailure, scope: &ScopePrefix) -> Vec<String> {
    if let VerifyFailure::BridgeUnresolved { profile, core } = failure {
        if let Some([first, second]) = bridge_failure_lines(profile, scope.as_str(), core) {
            return vec![first, second];
        }
    }
    let text = match failure {
        VerifyFailure::HardProbe { .. } => format!("Error: {failure}"),
        _ => failure.to_string(),
    };
    apply_scope_hints(&text, scope)
        .split('\n')
        .map(str::to_owned)
        .collect()
}

/// Insert the caller-owned [`ScopePrefix`] at every frozen
/// `$(ensure_scope_prefix)` hint point. Used by both the verify
/// failure renderer and the `disallow --direct` runtime-error path
/// (whose [`FirewallError`] Display texts embed the same recovery
/// commands without knowing the account).
pub(crate) fn apply_scope_hints(text: &str, scope: &ScopePrefix) -> String {
    text.replace("— run egresslock ", &format!("— run {scope}egresslock "))
        .replace(
            "— re-run egresslock ",
            &format!("— re-run {scope}egresslock "),
        )
        .replace(
            "; re-run egresslock ",
            &format!("; re-run {scope}egresslock "),
        )
        .replace(
            "\nthen retry egresslock ",
            &format!("\nthen retry {scope}egresslock "),
        )
        .replace(
            "and re-run egresslock ",
            &format!("and re-run {scope}egresslock "),
        )
        .replace(
            "then re-run egresslock ",
            &format!("then re-run {scope}egresslock "),
        )
        .replace(
            "retry later egresslock ",
            &format!("retry later {scope}egresslock "),
        )
        .replace(
            "to remove it, run egresslock ",
            &format!("to remove it, run {scope}egresslock "),
        )
        .replace(
            "or remove it yourself egresslock ",
            &format!("or remove it yourself {scope}egresslock "),
        )
        .replace(
            "or remove it yourself podman ",
            &format!("or remove it yourself {scope}podman "),
        )
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::os::unix::fs::PermissionsExt;
    use std::path::PathBuf;

    fn tempdir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("egl685-common-{tag}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn expected_chains_take_v6deny_and_every_profile_dir_with_profile_conf() {
        let dir = tempdir("expected");
        for name in ["main", "web-app"] {
            let pdir = dir.join("profiles").join(name);
            fs::create_dir_all(&pdir).unwrap();
            fs::write(pdir.join("profile.conf"), b"schema = 1\n").unwrap();
        }
        fs::write(dir.join("main.conf"), b"legacy\n").unwrap();
        fs::create_dir_all(dir.join("profiles/.hidden")).unwrap();
        fs::write(dir.join("profiles/.hidden/profile.conf"), b"x\n").unwrap();
        let mut chains = expected_table_chains(&dir).unwrap();
        chains.sort();
        assert_eq!(chains, ["p_main", "p_v6deny", "p_web_app"]);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn expected_table_chains_fails_closed_on_listing_entry_and_metadata_uncertainty() {
        // Missing profiles directory: no proof of absence, fail closed.
        let missing = expected_table_chains(Path::new("/nonexistent-egl685"));
        assert!(
            missing
                .unwrap_err()
                .contains("cannot list the profiles directory"),
            "expected fail-closed missing-dir refusal"
        );

        // A non-directory entry inside profiles/ fails closed (a stray
        // object cannot make the directory listing trustworthy).
        let dir = tempdir("expected-stray");
        fs::create_dir_all(dir.join("profiles")).unwrap();
        fs::write(dir.join("profiles/stray"), b"x\n").unwrap();
        let err = expected_table_chains(&dir).unwrap_err();
        assert!(err.contains("profiles/stray"), "{err}");
        assert!(err.contains("not a directory"), "{err}");
        assert!(err.contains("fail closed"), "{err}");

        // A dangling symlink entry is an unreadable profile entry.
        fs::remove_file(dir.join("profiles/stray")).unwrap();
        std::os::unix::fs::symlink(dir.join("gone"), dir.join("profiles/dangling")).unwrap();
        let err = expected_table_chains(&dir).unwrap_err();
        assert!(err.contains("profiles/dangling"), "{err}");
        assert!(err.contains("fail closed"), "{err}");
        fs::remove_file(dir.join("profiles/dangling")).unwrap();

        // A profile directory with no profile.conf is not a profile (it
        // contributes no chain); an unreadable sibling directory cannot
        // silently drop its chain expectation.
        fs::create_dir_all(dir.join("profiles/noconf")).unwrap();
        let chains = expected_table_chains(&dir).unwrap();
        assert_eq!(chains, ["p_v6deny"]);
        fs::remove_dir(dir.join("profiles/noconf")).unwrap();
        if egl_sys::process::effective_uid() != 0 {
            let pdir = dir.join("profiles/other");
            fs::create_dir_all(&pdir).unwrap();
            fs::write(pdir.join("profile.conf"), b"schema = 1\n").unwrap();
            fs::set_permissions(&pdir, fs::Permissions::from_mode(0o000)).unwrap();
            let err = expected_table_chains(&dir).unwrap_err();
            fs::set_permissions(&pdir, fs::Permissions::from_mode(0o700)).unwrap();
            assert!(err.contains("profiles/other/profile.conf"), "{err}");
            assert!(err.contains("fail closed"), "{err}");
        }
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn confdir_entries_pins_both_frozen_predicates_and_byte_order() {
        use std::ffi::OsString;
        use std::os::unix::ffi::OsStringExt;

        let dir = tempdir("confdir-entries");
        fs::write(dir.join("main.conf"), b"profile main 10.0.0.0/24\n").unwrap();
        fs::write(dir.join("web-app.conf"), b"profile web-app 10.0.1.0/24\n").unwrap();
        fs::write(dir.join(".hidden.conf"), b"x\n").unwrap();
        fs::write(dir.join("other.txt"), b"x\n").unwrap();
        // `[[ -f ]]` follows a symlink to a regular file.
        fs::write(dir.join("target.conf"), b"profile target 10.0.2.0/24\n").unwrap();
        std::os::unix::fs::symlink(dir.join("target.conf"), dir.join("link.conf")).unwrap();
        // A broken symlink: excluded by `[[ -f ]]`, kept by
        // `[[ -e || -L ]] && ! [[ -d ]]` (EGL-519-D8).
        std::os::unix::fs::symlink(dir.join("gone"), dir.join("dangling.conf")).unwrap();
        // A directory named `.conf` never matches either predicate.
        fs::create_dir(dir.join("dir.conf")).unwrap();
        // A non-UTF-8 basename is an entry at the scan layer (the
        // chain map drops it caller-side).
        let non_utf8 = dir.join(OsString::from_vec(b"bad\xff.conf".to_vec()));
        fs::write(&non_utf8, b"x\n").unwrap();

        let present = confdir_entries(&dir, ConfdirEntry::PresentNonDir).unwrap();
        let names: Vec<String> = present
            .iter()
            .map(|path| path.file_name().unwrap().to_string_lossy().into_owned())
            .collect();
        assert_eq!(
            names,
            [
                "bad\u{fffd}.conf",
                "dangling.conf",
                "link.conf",
                "main.conf",
                "target.conf",
                "web-app.conf",
            ]
        );

        // Unlistable (nonexistent) confdir -> the failed-glob Err.
        assert!(confdir_entries(&dir.join("missing"), ConfdirEntry::PresentNonDir).is_err());
        // A regular file is not a directory: read_dir fails.
        assert!(confdir_entries(&dir.join("main.conf"), ConfdirEntry::PresentNonDir).is_err());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn run_preflight_has_one_channel_per_outcome() {
        use crate::preflight::MapEnv;
        use egl_runtime::backend::CommandOutput;
        use egl_runtime::mock::MockBackend;

        let dir = tempdir("preflight");
        let nft = dir.join("nft");
        fs::write(&nft, b"#!/bin/sh\n").unwrap();
        let mut perms = fs::metadata(&nft).unwrap().permissions();
        std::os::unix::fs::PermissionsExt::set_mode(&mut perms, 0o755);
        fs::set_permissions(&nft, perms).unwrap();
        let env = MapEnv::new(1000).set("NFT_BIN", nft.to_str().unwrap());

        // Green: Ready with the resolved nft path, nothing printed.
        let mock = MockBackend::new();
        let mut out = Vec::new();
        match run_preflight(&mock, &env, &VerbBudgets::instant(), &mut out) {
            Preflight::Ready(path) => assert_eq!(path, nft),
            _ => panic!("expected Ready"),
        }
        assert!(out.is_empty());

        // The netns probe refused and already printed its frozen
        // block: AlreadyReported (the caller prints nothing more).
        let mock = MockBackend::new();
        mock.set_responder(Box::new(|_, _| {
            Ok(CommandOutput {
                status_code: Some(1),
                stdout: Vec::new(),
                stderr: b"mock refusal".to_vec(),
            })
        }));
        let mut out = Vec::new();
        assert!(matches!(
            run_preflight(&mock, &env, &VerbBudgets::instant(), &mut out),
            Preflight::AlreadyReported
        ));
        assert!(!out.is_empty(), "the frozen block is on stderr");

        // An io write failure during the probe becomes a Refusal line
        // (no io::Error is silently swallowed).
        let mock = MockBackend::new();
        mock.set_responder(Box::new(|_, _| {
            Ok(CommandOutput {
                status_code: Some(1),
                stdout: Vec::new(),
                stderr: b"mock refusal".to_vec(),
            })
        }));
        let mut failing = FailingWriter;
        match run_preflight(&mock, &env, &VerbBudgets::instant(), &mut failing) {
            Preflight::Refusal { lines } => {
                assert_eq!(lines.len(), 1);
                assert!(
                    lines[0].starts_with("Error: cannot write output:"),
                    "{lines:?}"
                );
            }
            _ => panic!("expected Refusal"),
        }

        // The probe passed but nft did not resolve: Refusal with the
        // exact frozen line.
        let bad_env = MapEnv::new(1000).set("NFT_BIN", "/nonexistent/nft");
        let mock = MockBackend::new();
        let mut out = Vec::new();
        match run_preflight(&mock, &bad_env, &VerbBudgets::instant(), &mut out) {
            Preflight::Refusal { lines } => {
                assert_eq!(lines.len(), 1);
                assert!(lines[0].starts_with("Error: "), "{lines:?}");
            }
            _ => panic!("expected Refusal"),
        }
        let _ = fs::remove_dir_all(&dir);
    }

    /// A writer that always fails — the preflight's io-error arm.
    struct FailingWriter;
    impl std::io::Write for FailingWriter {
        fn write(&mut self, _buf: &[u8]) -> std::io::Result<usize> {
            Err(std::io::Error::from(std::io::ErrorKind::BrokenPipe))
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn revoke_pending_scan_mirrors_the_bash_trichotomy() {
        let dir = tempdir("pending");
        let pending = dir.join("main.revoke-pending");

        // Missing: absent.
        assert!(matches!(
            scan_revoke_pending_file(&pending),
            PendingScan::Absent
        ));

        // Empty: absent (a crashed clear is not an unfinished revocation).
        fs::write(&pending, b"").unwrap();
        assert!(matches!(
            scan_revoke_pending_file(&pending),
            PendingScan::Absent
        ));

        // A present, parseable record.
        fs::write(&pending, b"example.com|443 192.0.2.1\n").unwrap();
        assert!(matches!(
            scan_revoke_pending_file(&pending),
            PendingScan::Present(_)
        ));

        // Malformed content: corrupt.
        fs::write(&pending, b"nonsense\n").unwrap();
        assert!(matches!(
            scan_revoke_pending_file(&pending),
            PendingScan::Corrupt
        ));

        // A symlink is corrupt even when its target is a regular file.
        fs::write(&pending, b"example.com|443 192.0.2.1\n").unwrap();
        let link = dir.join("link.revoke-pending");
        std::os::unix::fs::symlink(&pending, &link).unwrap();
        assert!(matches!(
            scan_revoke_pending_file(&link),
            PendingScan::Corrupt
        ));

        // A dangling symlink is corrupt (never absent — it still owns).
        let dangling = dir.join("dangling.revoke-pending");
        std::os::unix::fs::symlink(dir.join("gone"), &dangling).unwrap();
        assert!(matches!(
            scan_revoke_pending_file(&dangling),
            PendingScan::Corrupt
        ));

        // A directory is corrupt.
        fs::remove_file(&pending).unwrap();
        fs::create_dir(&pending).unwrap();
        assert!(matches!(
            scan_revoke_pending_file(&pending),
            PendingScan::Corrupt
        ));

        // A missing parent (ENOENT) is absent; an obstructed parent
        // (ENOTDIR) is fail-closed Corrupt, never Absent (EGL-793 F11).
        assert!(matches!(
            scan_revoke_pending_file(&dir.join("missing/main.revoke-pending")),
            PendingScan::Absent
        ));
        let file_parent = dir.join("a-file");
        fs::write(&file_parent, b"x").unwrap();
        assert!(matches!(
            scan_revoke_pending_file(&file_parent.join("main.revoke-pending")),
            PendingScan::Corrupt
        ));
        if egl_sys::process::effective_uid() != 0 {
            let private = dir.join("private");
            fs::create_dir(&private).unwrap();
            fs::set_permissions(&private, fs::Permissions::from_mode(0o000)).unwrap();
            assert!(matches!(
                scan_revoke_pending_file(&private.join("main.revoke-pending")),
                PendingScan::Corrupt
            ));
            fs::set_permissions(&private, fs::Permissions::from_mode(0o700)).unwrap();
        }
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn legacy_revoke_pending_detection_refuses_present_or_nonempty_only() {
        let dir = tempdir("legacy-pending");
        let confdir = dir.join("conf");
        fs::create_dir_all(&confdir).unwrap();
        let new_pending = dir.join("state/profiles/main/revoke-pending");
        let legacy = confdir.join("main.revoke-pending");

        // Missing legacy record: ordinary green path.
        assert!(legacy_revoke_pending_refusal(&confdir, "main", &new_pending).is_none());

        // Empty regular file (crashed clear): not an unfinished record.
        fs::write(&legacy, b"").unwrap();
        assert!(legacy_revoke_pending_refusal(&confdir, "main", &new_pending).is_none());

        // A present non-empty legacy record: refused with a migration hint.
        fs::write(&legacy, b"example.com|443 192.0.2.1\n").unwrap();
        let refusal = legacy_revoke_pending_refusal(&confdir, "main", &new_pending)
            .expect("non-empty legacy record must be refused");
        assert!(
            refusal.contains("legacy pending-revocation record"),
            "{refusal}"
        );
        assert!(refusal.contains(&legacy.display().to_string()), "{refusal}");
        assert!(
            refusal.contains(&new_pending.display().to_string()),
            "{refusal}"
        );
        assert!(refusal.contains("migrate"), "{refusal}");

        // Any non-regular legacy object fails closed too.
        fs::remove_file(&legacy).unwrap();
        std::os::unix::fs::symlink(dir.join("elsewhere"), &legacy).unwrap();
        assert!(legacy_revoke_pending_refusal(&confdir, "main", &new_pending).is_some());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn check_absent_profile_runtime_state_refuses_present_state_and_invalid_paths() {
        let dir = tempdir("absent-state");
        let home = dir.join("home");
        fs::create_dir_all(&home).unwrap();
        let account = AccountIdentity {
            name: "testuser".to_owned(),
            uid: egl_sys::process::effective_uid(),
            gid: egl_sys::process::effective_gid(),
            home: home.clone(),
        };
        let state_dir = home.join(".local/state/egresslock/profiles/main");
        let pending = state_dir.join("revoke-pending");
        let pins = state_dir.join("pins");

        // Absent state directory and an empty profile state directory are
        // both allowed, and neither check creates anything.
        check_absent_profile_runtime_state(&account, "main").unwrap();
        assert!(!home.join(".local").exists());
        fs::create_dir_all(&state_dir).unwrap();
        check_absent_profile_runtime_state(&account, "main").unwrap();
        assert!(!pending.exists() && !pins.exists());

        // Any present entry counts: non-empty, empty, or non-regular.
        fs::write(&pending, b"git.example.test|2222 192.0.2.10\n").unwrap();
        let conflict = check_absent_profile_runtime_state(&account, "main").unwrap_err();
        match conflict {
            ProfileStateConflict::ExistingState {
                pending_path,
                pin_path,
            } => {
                assert_eq!(pending_path.as_deref(), Some(pending.as_path()));
                assert_eq!(pin_path, None);
            }
            other => panic!("expected ExistingState, got {other:?}"),
        }
        fs::write(&pending, b"").unwrap();
        assert!(matches!(
            check_absent_profile_runtime_state(&account, "main"),
            Err(ProfileStateConflict::ExistingState {
                pending_path: Some(_),
                pin_path: None
            })
        ));
        fs::remove_file(&pending).unwrap();
        fs::write(&pins, b"").unwrap();
        assert!(matches!(
            check_absent_profile_runtime_state(&account, "main"),
            Err(ProfileStateConflict::ExistingState {
                pending_path: None,
                pin_path: Some(_)
            })
        ));
        fs::write(&pending, b"pending\n").unwrap();
        let conflict = check_absent_profile_runtime_state(&account, "main").unwrap_err();
        match conflict {
            ProfileStateConflict::ExistingState {
                pending_path,
                pin_path,
            } => {
                assert_eq!(pending_path.as_deref(), Some(pending.as_path()));
                assert_eq!(pin_path.as_deref(), Some(pins.as_path()));
            }
            other => panic!("expected ExistingState, got {other:?}"),
        }
        // A directory or symlink at an entry also conflicts.
        fs::remove_file(&pending).unwrap();
        fs::create_dir(&pending).unwrap();
        assert!(matches!(
            check_absent_profile_runtime_state(&account, "main"),
            Err(ProfileStateConflict::ExistingState { .. })
        ));
        fs::remove_dir(&pending).unwrap();
        std::os::unix::fs::symlink(&pins, &pending).unwrap();
        assert!(matches!(
            check_absent_profile_runtime_state(&account, "main"),
            Err(ProfileStateConflict::ExistingState { .. })
        ));
        fs::remove_file(&pending).unwrap();

        // A symlinked/non-directory state path fails closed as invalid,
        // without following it or creating anything.
        let profiles = home.join(".local/state/egresslock/profiles");
        let saved = dir.join("saved-profiles");
        fs::rename(&profiles, &saved).unwrap();
        let victim = dir.join("victim");
        fs::create_dir(&victim).unwrap();
        fs::write(victim.join("revoke-pending"), b"keep\n").unwrap();
        std::os::unix::fs::symlink(&victim, &profiles).unwrap();
        let conflict = check_absent_profile_runtime_state(&account, "main").unwrap_err();
        match conflict {
            ProfileStateConflict::InvalidStatePath { detail } => {
                assert!(detail.contains("symlink"), "{detail}");
                assert!(detail.contains(&profiles.display().to_string()), "{detail}");
            }
            other => panic!("expected InvalidStatePath, got {other:?}"),
        }
        assert_eq!(fs::read(victim.join("revoke-pending")).unwrap(), b"keep\n");
        fs::remove_file(&profiles).unwrap();

        // A regular file where a state directory belongs is invalid too.
        fs::write(&profiles, b"not a dir").unwrap();
        assert!(matches!(
            check_absent_profile_runtime_state(&account, "main"),
            Err(ProfileStateConflict::InvalidStatePath { .. })
        ));
        fs::remove_file(&profiles).unwrap();

        // An unreadable profile state directory fails closed as Unreadable.
        fs::create_dir_all(&state_dir).unwrap();
        if egl_sys::process::effective_uid() != 0 {
            fs::set_permissions(&state_dir, fs::Permissions::from_mode(0o000)).unwrap();
            let conflict = check_absent_profile_runtime_state(&account, "main").unwrap_err();
            fs::set_permissions(&state_dir, fs::Permissions::from_mode(0o700)).unwrap();
            match conflict {
                ProfileStateConflict::Unreadable { path, .. } => {
                    assert_eq!(path, pending);
                }
                other => panic!("expected Unreadable, got {other:?}"),
            }
        }
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn the_log_cap_env_grammar_matches_the_bash_regex() {
        assert_eq!(validate_log_max_bytes(None), Ok(()));
        assert_eq!(validate_log_max_bytes(Some(OsStr::new(""))), Ok(()));
        assert_eq!(validate_log_max_bytes(Some(OsStr::new("0"))), Ok(()));
        assert_eq!(validate_log_max_bytes(Some(OsStr::new("33554432"))), Ok(()));
        // `^(0|[1-9][0-9]*)$`: leading zeros and non-digits are invalid.
        assert_eq!(
            validate_log_max_bytes(Some(OsStr::new("00"))),
            Err(LogCapError::InvalidMaxBytes)
        );
        assert_eq!(
            validate_log_max_bytes(Some(OsStr::new("-1"))),
            Err(LogCapError::InvalidMaxBytes)
        );
        assert_eq!(
            validate_log_max_bytes(Some(OsStr::new("10x"))),
            Err(LogCapError::InvalidMaxBytes)
        );
        assert_eq!(
            validate_log_max_bytes(Some(OsStr::new(" 5"))),
            Err(LogCapError::InvalidMaxBytes)
        );
    }

    #[test]
    fn apply_scope_hints_scopes_the_remaining_frozen_recovery_commands() {
        let scope = ScopePrefix::from_account(1001, Some("testuser"));
        // The step-3 chain-probe refusal (EGL-705 S1): the hint's
        // `then re-run` lead-in lands after the `;` clause.
        assert_eq!(
            apply_scope_hints(
                "cannot probe the nft chain 'p_main' for profile 'main' in the rootless \
                 netns (rc=1): boom; the firewall was not changed — check pasta/podman \
                 health, then re-run egresslock ensure main",
                &scope
            ),
            "cannot probe the nft chain 'p_main' for profile 'main' in the rootless \
             netns (rc=1): boom; the firewall was not changed — check pasta/podman \
             health, then re-run as testuser: egresslock ensure main"
        );
        // The `.revoke-pending` clear refusal (EGL-705 S5).
        assert_eq!(
            apply_scope_hints(
                "the connections were proven ended, but the record could not be updated — \
                 retry later egresslock ensure main",
                &scope
            ),
            "the connections were proven ended, but the record could not be updated — \
             retry later as testuser: egresslock ensure main"
        );
        // Descriptive prose (no frozen command lead-in) is untouched.
        let prose = "the firewall was not changed; inspect the record and retry";
        assert_eq!(apply_scope_hints(prose, &scope), prose);
        // The root escape hatch renders the account phrase.
        let root = ScopePrefix::from_account(0, None);
        assert_eq!(
            apply_scope_hints("retry later egresslock ensure main", &root),
            "retry later as the account: egresslock ensure main"
        );
    }

    #[test]
    fn verify_failure_lines_scope_the_bridge_pair_second_line() {
        let scope = ScopePrefix::from_account(1001, Some("testuser"));
        let failure = VerifyFailure::BridgeUnresolved {
            profile: "main".parse().unwrap(),
            core: Box::new(egl_runtime::firewall::FirewallError::BridgeUnresolvable {
                profile: "main".parse().unwrap(),
                network: "egresslock-main".to_owned(),
                got: String::new(),
            }),
        };
        // Both frozen lines carry the caller-owned prefix; the
        // `— next action:` second line is the S4 regression.
        assert_eq!(
            verify_failure_lines(&failure, &scope),
            [
                "Error: cannot resolve the bridge interface of egresslock-main (got ''); \
                 ensure owns network creation — run as testuser: egresslock ensure main",
                "Error: policy emit aborted for profile 'main' (bridge interface unresolved, \
                 fail closed) — next action: run as testuser: egresslock ensure main",
            ]
        );
    }

    #[test]
    fn announcements_dedupe_by_host_and_only_name_changed_sets() {
        // The wire grammar builds the before-record: two keys share
        // `api.example.com` (the first, port 443, owns the announce).
        let before = PinRecord::parse_and_verify(
            concat!(
                "api.example.com|443 192.0.2.1 192.0.2.2\n",
                "api.example.com|8443 192.0.2.1 192.0.2.2\n",
                "static.example.com|443 198.51.100.7\n",
            )
            .as_bytes(),
            &[],
        )
        .unwrap();
        let now: BTreeMap<DirectHost, Vec<StrictIpv4>> = [
            // api.example.com healed: one new address, one old member
            // rotated out — announced ONCE (first key, port 443).
            (
                "api.example.com".parse::<DirectHost>().unwrap(),
                vec!["192.0.2.2".parse().unwrap(), "192.0.2.9".parse().unwrap()],
            ),
            // static.example.com unchanged: silent.
            (
                "static.example.com".parse::<DirectHost>().unwrap(),
                vec!["198.51.100.7".parse().unwrap()],
            ),
        ]
        .into_iter()
        .collect();
        assert_eq!(
            announce_refreshed_lines(&before, &now),
            [
                "refreshed: host api.example.com 192.0.2.1,192.0.2.2 to 192.0.2.2,192.0.2.9 \
              (policy re-installed with the new address)"
            ]
        );

        // An empty `now` (host no longer resolves) and an absent host
        // both stay silent — the swap itself failed closed elsewhere.
        let empty = BTreeMap::new();
        assert!(announce_refreshed_lines(&before, &empty).is_empty());
    }

    #[test]
    fn legacy_hint_paths_warn_once_only_when_a_legacy_conf_exists() {
        use crate::preflight::MapEnv;
        let dir = tempdir("legacy-hints");
        let confdir = dir.join("conf");

        // No legacy entries: the guard does not consult EGRESSLOCK_SHARE
        // (the tracker stays untouched for later docs/image resolutions).
        let env_clean = MapEnv::new(1000).set("EGRESSLOCK_SHARE", "/tmp/ignored-share");
        let mut tracker = IgnoredHookTracker::default();
        {
            let mut guard = LegacyGuard::Engine {
                env: &env_clean,
                kit_dir: None,
                tracker: &mut tracker,
            };
            assert!(guard.check(&confdir).unwrap().is_none());
        }
        assert!(tracker
            .check_var(
                false,
                "EGRESSLOCK_SHARE",
                Some(std::ffi::OsStr::new("/tmp/ignored-share"))
            )
            .is_some());

        // A legacy config makes the production-mode guard resolve the
        // chain and emit the EGL-491 warning once per invocation; the
        // share is ignored so the hint falls back to the relative pair.
        fs::create_dir_all(&confdir).unwrap();
        fs::write(confdir.join("main.conf"), b"legacy\n").unwrap();
        let env_legacy = MapEnv::new(1000).set("EGRESSLOCK_SHARE", "/tmp/ignored-share");
        let mut tracker = IgnoredHookTracker::default();
        let mut guard = LegacyGuard::Engine {
            env: &env_legacy,
            kit_dir: None,
            tracker: &mut tracker,
        };
        let first = guard.check(&confdir).unwrap().unwrap();
        assert!(first.warning.is_some());
        assert!(
            first.lines[2].ends_with("scripts/migrate-v015-to-v016.sh (see docs/setup/upgrade.md)"),
            "{:?}",
            first.lines
        );
        let second = guard.check(&confdir).unwrap().unwrap();
        assert!(second.warning.is_none(), "warn once per invocation");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn the_allowlist_read_carries_the_two_frozen_dies() {
        let dir = tempdir("allowlist");
        let profile = egl_model::policy::ProfileConfig::new(
            "main".parse().unwrap(),
            "10.100.0.0/24".parse().unwrap(),
            egl_model::policy::GatewayConfig {
                ip: "10.100.0.2".parse().unwrap(),
                port: "3128".parse().unwrap(),
            },
        );
        assert_eq!(
            read_allowlist_bytes(&dir, &profile),
            Err(format!(
                "Error: allowlist file missing: {} (expected profiles/main/proxy.allowlist)",
                dir.join("profiles/main/proxy.allowlist").display()
            ))
        );
        fs::create_dir_all(dir.join("profiles/main")).unwrap();
        fs::write(dir.join("profiles/main/proxy.allowlist"), b"example.com\n").unwrap();
        assert_eq!(
            read_allowlist_bytes(&dir, &profile),
            Ok(b"example.com\n".to_vec())
        );
        let _ = fs::remove_dir_all(&dir);
    }
}
