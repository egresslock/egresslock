//! Gateway maintenance — `gw_cleanup_config` and `gw_log_cap`
//! (`EGL-682` P2/D2, port of `egresslock:7286-7494, 7537-7698`).
//!
//! - **Zero subprocesses on the read side** (`D2`): the
//!   [`GW_CLEANUP_SCRIPT`] window is one `podman exec`, and its
//!   base64 `cfg`/`find` payloads decode **in memory**
//!   ([`super::b64::decode_base64_standard`]) — the Bash `mktemp` +
//!   `base64 -d` + `sha256sum` + `find`/`stat` pipeline becomes pure
//!   host code with zero temp files.
//! - **`R-EGL-369-10 F1` keep-all guard**: every quoted `"/…"`
//!   reference in the deployed config is validated, not just the
//!   detected-layout spelling — a deployed config naming another
//!   layout's path keeps every file, never treats its references as
//!   unused.
//! - **The host stage sweep proves liveness with the lock, not the
//!   clock** (`EGL-466`/`EGL-664`, D1): crashed `<state_dir>/gw-stage.*`
//!   directories are reaped only when the non-blocking
//!   `flock(LOCK_EX | LOCK_NB)` probe acquires their `.lock` (no live
//!   holder) AND the saturating age test passes (`EGL-549` — `u64::MAX`
//!   grace never overflows). A live concurrent apply — even aged, even
//!   under `grace = 0` — is never reaped.
//! - **`EGL-540` log cap**: the paired stdio rotation repairs a
//!   same-inode `.1` leftover before moving, signals `USR1` once, waits
//!   out the reopen budget on BOTH streams, drops the numbered
//!   generations, and restores through the atomic no-clobber `ln -T`
//!   link — a freshly reopened live path is never clobbered
//!   (`R-EGL-394-16 F1`).
//!
//! Documented deltas from the frozen Bash text:
//! - The `<state_dir>/gw-stage.*` sweep and its warning line are new
//!   (D1); the Bash engine only swept legacy `/tmp` stages. The legacy
//!   `/tmp` sweep keeps its exact wording and saturating
//!   `now - age - grace < 10` keep rule (`EGL-549`).
//! - A grace value beyond `u64` saturates at `u64::MAX` — the Bash
//!   int64 compare would wrap; the Rust compare only ever keeps
//!   everything (the same fail-safe direction).
//! - `now` is a caller-passed epoch (`date +%s` parity owned by the
//!   CLI), so every grace decision is unit-testable.

use std::ffi::OsStr;
use std::fmt;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::time::Duration;

use egl_model::sha256::{sha256, to_hex};
use egl_sys::lock::{probe_stage_liveness_lock, StageLockProbe};
use egl_sys::process::effective_uid;

use crate::backend::RuntimeBackend;
use crate::batch::{run_gw_batch, BatchOp, BatchRc, BatchSpec};
use crate::context::ScopePrefix;

use super::b64::decode_base64_standard;
use super::is_content_addressed_group_name;

/// The container-side cleanup read window, byte-identical to the
/// frozen heredoc (`egresslock:5956-5974`, `# EGL-515 cleanup-read
/// v2`): best-effort witness removal + the deployed-config read and
/// the single `find -printf` listing in one exec; both payloads ride
/// base64 so the records stay single-line.
pub const GW_CLEANUP_SCRIPT: &str = r#"# EGL-515 cleanup-read v2
set -o pipefail
witness="$1"; conf="$2"; dir="$3"
rm -f -- "$witness" >/dev/null 2>&1 || true
crc=0; cdata=""
cdata="$(cat -- "$conf" 2>/dev/null | base64 -w0)" || crc=$?
printf 'cfg %s %s\n' "$crc" "$cdata"
frc=0; fdata=""
fdata="$(find "$dir" -maxdepth 1 -mindepth 1 -printf '%y %T@ %f\n' 2>/dev/null | base64 -w0)" || frc=$?
printf 'find %s %s\n' "$frc" "$fdata"
exit 0
"#;

/// The default cleanup grace (`EGRESSLOCK_GW_CLEANUP_GRACE` unset).
pub const DEFAULT_CLEANUP_GRACE_SECS: u64 = 3600;
/// The legacy `/tmp` stage age margin (`egresslock:7470`).
const LEGACY_TMP_MARGIN_SECS: u64 = 10;
/// The gateway's stdio log paths.
const ACCESS_LOG: &str = "/var/log/squid/access.log";
const CACHE_LOG: &str = "/var/log/squid/cache.log";
/// The default `EGRESSLOCK_GW_LOG_MAX_BYTES` (32 MiB, ARC-32-D1).
pub const DEFAULT_GW_LOG_MAX_BYTES: u64 = 33_554_432;

// --- grace / max parsing ---------------------------------------------------

/// Parse `EGRESSLOCK_GW_CLEANUP_GRACE` (`egresslock:7294-7299`):
/// `None`/empty → the 3600 default; a `^(0|[1-9][0-9]*)$` value →
/// seconds (saturating at `u64::MAX`); anything else → the default
/// plus the exact warning line.
pub fn parse_cleanup_grace(raw: Option<&OsStr>) -> (u64, Option<String>) {
    let Some(raw) = raw else {
        return (DEFAULT_CLEANUP_GRACE_SECS, None);
    };
    if raw.is_empty() {
        return (DEFAULT_CLEANUP_GRACE_SECS, None);
    }
    match parse_nonneg_digits(raw) {
        Some(grace) => (grace, None),
        None => (
            DEFAULT_CLEANUP_GRACE_SECS,
            Some(
                "cleanup: warning: EGRESSLOCK_GW_CLEANUP_GRACE must be a non-negative integer \
                 (seconds); using 3600."
                    .to_owned(),
            ),
        ),
    }
}

/// `^(0|[1-9][0-9]*)$` saturating at `u64::MAX` (the Bash int64
/// compare direction, overflow-proof).
///
/// Public (EGL-685 D2): a `verify` run that must SKIP
/// [`cap_gateway_logs`] (a contended or degraded `log-cap.lock`)
/// still validates `EGRESSLOCK_GW_LOG_MAX_BYTES` so an invalid
/// environment fails deterministically rc 1 with zero backend
/// calls — the same grammar this function enforces inside the cap.
#[must_use]
pub fn parse_nonneg_digits(raw: &OsStr) -> Option<u64> {
    use std::os::unix::ffi::OsStrExt;
    let bytes = raw.as_bytes();
    let all_digits = !bytes.is_empty() && bytes.iter().all(u8::is_ascii_digit);
    if !all_digits || (bytes[0] == b'0' && bytes.len() > 1) {
        return None;
    }
    Some(bytes.iter().fold(0u64, |acc, b| {
        acc.saturating_mul(10).saturating_add(u64::from(*b - b'0'))
    }))
}

// --- host stage sweeps (EGL-466 + EGL-664 + EGL-549, D1) --------------------

/// One host-stage sweep answer (the `hfailed`/`hdetail` aggregate of
/// the Bash `/tmp` sweep, plus the D1 liveness detail).
#[derive(Clone, PartialEq, Eq, Debug, Default)]
pub struct HostStageSweepReport {
    /// Stage directories removed.
    pub removed: Vec<String>,
    /// Live stages kept — their liveness lock is held by another
    /// process (`EGL-466` closed: never reaped, any age).
    pub kept_live: Vec<String>,
    /// Dead-but-young stages kept (the saturating age test failed).
    pub kept_young: Vec<String>,
    /// Stages that could not be removed or inspected.
    pub failed: Vec<String>,
    /// The first failure's detail (the `hdetail` shape).
    pub detail: String,
}

impl HostStageSweepReport {
    /// The exact `hfailed` stderr line (`egresslock:7489`) with `root`
    /// substituted for the legacy `/tmp` wording.
    #[must_use]
    pub fn to_warning_line(&self, root: &str) -> Option<String> {
        if self.failed.is_empty() {
            return None;
        }
        Some(format!(
            "cleanup: could not remove {} old gateway stage director(ies) in {} ({}); \
             they still use space; the next ensure retries.",
            self.failed.len(),
            root,
            self.detail
        ))
    }
}

/// Sweep crashed `<state_dir>/gw-stage.*` directories (`EGL-682` D1):
/// a stage is reaped ONLY when the non-blocking liveness probe acquires
/// its `.lock` (kernel-proven not live, `EGL-466`) AND
/// `now.saturating_sub(mtime) >= grace` (`EGL-549`). A missing `.lock`
/// (a pre-lock crashed run / fixture) is governed by the age rule
/// alone; an unprobeable `.lock` is kept and reported.
pub fn sweep_stale_host_stages(
    state_dir: &Path,
    grace_secs: u64,
    now_epoch: u64,
) -> HostStageSweepReport {
    let mut report = HostStageSweepReport::default();
    let entries = match std::fs::read_dir(state_dir) {
        Ok(entries) => entries,
        Err(_) => return report,
    };
    for entry in entries.flatten() {
        let name = entry.file_name();
        let Some(name) = name.to_str() else { continue };
        if !name.starts_with("gw-stage.") {
            continue;
        }
        let path = state_dir.join(name);
        let Ok(meta) = std::fs::symlink_metadata(&path) else {
            continue;
        };
        // Never follow a symlinked "stage" — the sweep only reaps
        // real directories this engine could have created.
        if !meta.file_type().is_dir() {
            continue;
        }
        let age = now_epoch.saturating_sub(mtime_secs_of(&meta));
        match probe_stage_liveness_lock(&path.join(".lock")) {
            // Kernel-proven live — kept unconditionally, any age.
            Ok(StageLockProbe::HeldByLiveProcess) => report.kept_live.push(name.to_owned()),
            // No `.lock` under the stage: the age rule alone governs it.
            Ok(StageLockProbe::NoLockFile) => {
                reap_if_aged(&path, name, age, grace_secs, &mut report)
            }
            Ok(StageLockProbe::Acquired(_guard)) => {
                reap_if_aged(&path, name, age, grace_secs, &mut report)
            }
            // An unprobeable lock path (e.g. a symlinked `.lock`) is
            // kept and reported — never swept on a guess.
            Err(_) => {
                report.failed.push(name.to_owned());
                if report.detail.is_empty() {
                    report.detail = format!("'{}' could not be inspected", path.display());
                }
            }
        }
    }
    report
}

/// One dead stage's age decision (`EGL-549` saturating compare).
fn reap_if_aged(
    path: &Path,
    name: &str,
    age_secs: u64,
    grace_secs: u64,
    report: &mut HostStageSweepReport,
) {
    if age_secs < grace_secs {
        report.kept_young.push(name.to_owned());
        return;
    }
    match std::fs::remove_dir_all(path) {
        Ok(()) => report.removed.push(name.to_owned()),
        Err(_) => {
            report.failed.push(name.to_owned());
            if report.detail.is_empty() {
                report.detail = format!("'{}' could not be removed", path.display());
            }
        }
    }
}

/// Sweep legacy `/tmp/egresslock-allowlist.*` directories owned by
/// `euid` (`egresslock:7448-7480`): keep any entry whose saturating
/// `now - mtime - grace < 10` (`EGL-549`), reap older crashed `v0.13.0`
/// / test-fixture stages. Normal operation never creates one — this
/// exists so real upgrades and `tests/test-engine.sh`'s `egl369` legs
/// converge.
pub fn sweep_legacy_tmp_stages(
    tmp_dir: &Path,
    grace_secs: u64,
    now_epoch: u64,
    euid: u32,
) -> HostStageSweepReport {
    let mut report = HostStageSweepReport::default();
    let entries = match std::fs::read_dir(tmp_dir) {
        Ok(entries) => entries,
        Err(_) => return report,
    };
    let euid = if tmp_dir == Path::new("/tmp") {
        effective_uid()
    } else {
        euid
    };
    for entry in entries.flatten() {
        let name = entry.file_name();
        let Some(name) = name.to_str() else { continue };
        if !name.starts_with("egresslock-allowlist.") {
            continue;
        }
        let path = tmp_dir.join(name);
        let Ok(meta) = std::fs::symlink_metadata(&path) else {
            continue;
        };
        if !meta.file_type().is_dir() || meta.uid() != euid {
            continue;
        }
        // EGL-549: subtract (saturating) instead of adding to the
        // grace — `grace + 10` wraps for a near-int64-max value.
        let age_past_grace = now_epoch
            .saturating_sub(mtime_secs_of(&meta))
            .saturating_sub(grace_secs);
        if age_past_grace < LEGACY_TMP_MARGIN_SECS {
            report.kept_young.push(name.to_owned());
            continue;
        }
        match std::fs::remove_dir_all(&path) {
            Ok(()) => report.removed.push(name.to_owned()),
            Err(_) => {
                report.failed.push(name.to_owned());
                if report.detail.is_empty() {
                    report.detail = format!("'{}' could not be removed", path.display());
                }
            }
        }
    }
    report
}

/// The entry's mtime in Unix seconds (negative stamps saturate to 0).
fn mtime_secs_of(meta: &std::fs::Metadata) -> u64 {
    use std::time::UNIX_EPOCH;
    meta.modified()
        .ok()
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

// --- cleanup_gateway_config (EGL-369 / EGL-515 / EGL-549) ------------------

/// One cleanup request (the caller owns the environment read; this
/// function never touches the process environment).
#[derive(Clone, Debug)]
pub struct CleanupRequest<'a> {
    /// The gateway container name.
    pub gwname: &'a str,
    /// The bound config dir (the caller's `GatewayLayout::as_cfgdir()`).
    pub cfgdir: &'a str,
    /// The expected deployed `squid.conf` SHA-256 (the apply's
    /// `generation`).
    pub expected_generation: &'a str,
    /// The profile name (recovery lines name it).
    pub profile: &'a str,
    /// The raw `EGRESSLOCK_GW_CLEANUP_GRACE` value, when the caller
    /// chose to pass one through.
    pub grace_env: Option<&'a OsStr>,
    /// The account engine state dir — the `gw-stage.*` sweep root.
    pub state_dir: &'a Path,
    /// The sweep `now` in Unix seconds (`date +%s` parity, owned by
    /// the CLI caller).
    pub now_epoch: u64,
}

/// The exact Bash skip line for every unreadable-deployed-state shape.
const SKIP_UNREADABLE: &str = "cleanup: skipped removing old gateway configuration files — \
the deployed configuration could not be read, so no file was treated as unused; all files were \
kept; the next ensure retries.";

/// The exact Bash skip line for an unreadable directory listing.
const SKIP_DIR_UNREADABLE: &str = "cleanup: skipped removing old gateway configuration files — \
the deployed configuration directory could not be read, so no file was treated as unused; all \
files were kept; the next ensure retries.";

/// The exact Bash skip line for an unexpected quoted reference.
const SKIP_UNEXPECTED_REF: &str = "cleanup: skipped removing old gateway configuration files — \
the deployed configuration referenced an unexpected path, so no file was treated as unused; all \
files were kept; the next ensure retries.";

/// Reap unreferenced gateway configuration files and crashed host
/// stages (`gw_cleanup_config` parity, `egresslock:7286-7494`).
///
/// One [`GW_CLEANUP_SCRIPT`] exec answers the witness removal, the
/// deployed-config bytes, and the directory listing; every hash,
/// reference, and age decision happens in memory (D2 — zero
/// `mktemp`/`base64`/`sha256sum`/`find`/`stat` subprocesses). Returns
/// every stderr line in emission order; cleanup is best-effort and
/// never fails.
pub fn cleanup_gateway_config<B: RuntimeBackend>(
    backend: &B,
    request: &CleanupRequest<'_>,
    scope: &ScopePrefix,
) -> Vec<String> {
    let mut lines: Vec<String> = Vec::new();
    let (grace, warning) = parse_cleanup_grace(request.grace_env);
    if let Some(warning) = warning {
        lines.push(warning);
    }
    let cfgdir = request.cfgdir;
    let now = request.now_epoch;

    // The one-exec read window. The script always exits 0; a failed
    // exec (or any nonzero rc) is the unreadable skip.
    let activated_arg = PathBuf::from(format!("{cfgdir}/.egresslock-activated"));
    let conf_arg = PathBuf::from(format!("{cfgdir}/squid.conf"));
    let script_argv = [
        OsStr::new("bash"),
        OsStr::new("-c"),
        OsStr::new(GW_CLEANUP_SCRIPT),
        OsStr::new("egl515-cleanup"),
        activated_arg.as_os_str() as &OsStr,
        conf_arg.as_os_str() as &OsStr,
        OsStr::new(cfgdir),
    ];
    let stdout = match backend.exec(request.gwname, &script_argv, None) {
        Ok(out) if out.is_success() => String::from_utf8_lossy(&out.stdout).into_owned(),
        _ => {
            lines.push(SKIP_UNREADABLE.to_owned());
            return lines;
        }
    };
    let (cline, fline) = match stdout.split_once('\n') {
        Some((cline, rest)) => (cline, rest.split_once('\n').map_or(rest, |(f, _)| f)),
        None => (stdout.as_str(), ""),
    };

    // cfg record: `cfg <rc> <base64>` — decode in memory, hash the
    // exact bytes, and prove the generation before any mutation.
    let mut cfg_fields = cline.splitn(3, ' ');
    let (ckey, crc, cdata) = (
        cfg_fields.next().unwrap_or_default(),
        cfg_fields.next().unwrap_or_default(),
        cfg_fields.next().unwrap_or_default(),
    );
    let conf_bytes = if ckey == "cfg" && crc == "0" {
        decode_base64_standard(cdata.as_bytes())
    } else {
        None
    };
    let generation_matches = conf_bytes
        .as_deref()
        .map(|bytes| to_hex(&sha256(bytes)) == request.expected_generation);
    match generation_matches {
        Some(true) => {}
        _ => {
            lines.push(SKIP_UNREADABLE.to_owned());
            return lines;
        }
    }
    let conf = String::from_utf8_lossy(conf_bytes.as_deref().unwrap_or_default()).into_owned();

    // R-EGL-369-10 F1: EVERY quoted absolute reference, not just the
    // detected layout's spelling — an unexpected path keeps all files.
    let refs = quoted_absolute_refs(&conf);
    let mut keep: Vec<String> = vec!["squid.conf".to_owned(), "allowlist.conf".to_owned()];
    for reference in &refs {
        let base = reference.rsplit('/').next().unwrap_or_default();
        if reference != &format!("{cfgdir}/{base}") || !is_content_addressed_group_name(base) {
            lines.push(SKIP_UNEXPECTED_REF.to_owned());
            return lines;
        }
        if !keep.iter().any(|k| k == base) {
            keep.push(base.to_owned());
        }
    }

    // find record: `find <rc> <base64>` — the one listing with type,
    // mtime, and name per line. A failed listing skips cleanup.
    let mut find_fields = fline.splitn(3, ' ');
    let (fkey, frc, fdata) = (
        find_fields.next().unwrap_or_default(),
        find_fields.next().unwrap_or_default(),
        find_fields.next().unwrap_or_default(),
    );
    let listing = if fkey == "find" && frc == "0" {
        decode_base64_standard(fdata.as_bytes())
    } else {
        None
    };
    let Some(listing) = listing else {
        lines.push(SKIP_DIR_UNREADABLE.to_owned());
        return lines;
    };
    let listing = String::from_utf8_lossy(&listing).into_owned();
    let mut files: Vec<(String, u64)> = Vec::new();
    let mut dirs: Vec<(String, u64)> = Vec::new();
    let mut links: Vec<String> = Vec::new();
    for line in listing.lines() {
        // `%y %T@ %f` — type, stamp, then the (possibly spaced) name.
        let Some((typ, rest)) = line.split_once(' ') else {
            continue;
        };
        let Some((stamp, base)) = rest.split_once(' ') else {
            continue;
        };
        let mt = stamp.split('.').next().unwrap_or_default();
        let Ok(mt) = mt.parse::<u64>() else { continue };
        match typ {
            "f" => files.push((base.to_owned(), mt)),
            "d" => dirs.push((base.to_owned(), mt)),
            "l" => links.push(base.to_owned()),
            _ => {}
        }
    }
    for base in &links {
        lines.push(format!(
            "cleanup: warning: kept '{cfgdir}/{base}': it is a symbolic link or unexpected \
             type; it was not treated as an unused file."
        ));
    }

    let mut young = 0usize;
    let mut failed = 0usize;
    let mut detail = String::new();
    let mut rm_files: Vec<String> = Vec::new();
    for (base, mt) in &files {
        if keep.iter().any(|k| k == base) {
            continue;
        }
        if base != "check.conf" && !base.starts_with("allowlist.") {
            continue;
        }
        if now.saturating_sub(*mt) < grace {
            young += 1;
            continue;
        }
        rm_files.push(format!("{cfgdir}/{base}"));
    }
    let mut rm_dirs: Vec<String> = Vec::new();
    for (base, mt) in &dirs {
        if !base.starts_with(".egresslock-stage.") {
            continue;
        }
        if now.saturating_sub(*mt) < grace {
            young += 1;
            continue;
        }
        rm_dirs.push(format!("{cfgdir}/{base}"));
    }

    // One batched removal per kind; a failed batch re-probes each
    // path — only a proven-absent path counts as removed.
    if !rm_files.is_empty() {
        if let Err(err) = exec_rm(backend, request.gwname, "rm", &["-f"], &rm_files) {
            reprobe_removed_paths(
                backend,
                request.gwname,
                &rm_files,
                &err,
                &mut failed,
                &mut detail,
            );
        }
    }
    if !rm_dirs.is_empty() {
        if let Err(err) = exec_rm(backend, request.gwname, "rm", &["-rf"], &rm_dirs) {
            reprobe_removed_paths(
                backend,
                request.gwname,
                &rm_dirs,
                &err,
                &mut failed,
                &mut detail,
            );
        }
    }

    // Host stages: the D1 liveness-proven state-dir sweep, then the
    // legacy /tmp sweep (both saturating, EGL-549).
    let state_report = sweep_stale_host_stages(request.state_dir, grace, now);
    let tmp_report = sweep_legacy_tmp_stages(Path::new("/tmp"), grace, now, effective_uid());
    if let Some(line) = state_report.to_warning_line(&request.state_dir.display().to_string()) {
        lines.push(line);
    }
    if let Some(line) = tmp_report.to_warning_line("/tmp") {
        lines.push(line);
    }

    if failed > 0 {
        lines.push(format!(
            "cleanup: could not remove {failed} unreferenced gateway configuration file(s) in \
             {cfgdir} ({detail}); they are not referenced by the deployed configuration but \
             still use space; the next ensure retries."
        ));
        if detail.contains("No space left on device") || detail.contains("space") {
            lines.push(format!(
                "cleanup: free space in {cfgdir} (or the gateway stage path) and re-run \
                 {scope}egresslock ensure {profile}",
                scope = scope.as_str(),
                profile = request.profile
            ));
        }
    }
    if young > 0 {
        lines.push(format!(
            "cleanup: kept {young} unreferenced gateway configuration file(s) in {cfgdir} newer \
             than {grace}s; they are not referenced by the deployed configuration but still use \
             space; the next ensure retries after they age."
        ));
    }
    lines
}

/// Every quoted absolute reference in the config text, `LC_ALL=C`
/// sorted and deduped (`grep -oE '"[^"]+"' | tr -d '"' | grep '^/' |
/// sort -u` parity).
fn quoted_absolute_refs(conf: &str) -> Vec<String> {
    let mut refs: Vec<String> = Vec::new();
    let mut rest = conf;
    while let Some(open) = rest.find('"') {
        let after_open = &rest[open + 1..];
        let Some(close) = after_open.find('"') else {
            break;
        };
        let inner = &after_open[..close];
        if inner.starts_with('/') && !refs.iter().any(|r| r == inner) {
            refs.push(inner.to_owned());
        }
        rest = &after_open[close + 1..];
    }
    refs.sort();
    refs
}

/// One batched `rm` exec over the paths.
fn exec_rm<B: RuntimeBackend>(
    backend: &B,
    gwname: &str,
    bin: &str,
    flags: &[&str],
    paths: &[String],
) -> Result<(), String> {
    let mut argv: Vec<&OsStr> = vec![OsStr::new(bin)];
    argv.extend(flags.iter().map(OsStr::new));
    argv.push(OsStr::new("--"));
    argv.extend(paths.iter().map(|p| OsStr::new(p.as_str())));
    match backend.exec(gwname, &argv, None) {
        Ok(out) if out.is_success() => Ok(()),
        Ok(out) => {
            let text = super::failure_detail(&crate::backend::RuntimeError::CommandFailed {
                command: bin.to_owned(),
                status_code: out.status_code,
                stderr: String::from_utf8_lossy(&out.stderr).trim().to_owned(),
            });
            Err(text)
        }
        Err(err) => Err(super::failure_detail(&err)),
    }
}

/// `rt_exec "$gwname" rm -f "$path"` — the log-cap's single-path
/// removal argv, exactly as the Bash spell it (`egresslock:6410`,
/// `:7604`): no `--` separator, unlike the batched cleanup `rm`.
/// `true` on a success rc.
fn exec_rm_f<B: RuntimeBackend>(backend: &B, gwname: &str, path: &str) -> bool {
    backend
        .exec(
            gwname,
            &[OsStr::new("rm"), OsStr::new("-f"), OsStr::new(path)],
            None,
        )
        .map(|out| out.is_success())
        .unwrap_or(false)
}

/// The post-failed-batch existence re-probe: only a proven-absent
/// path counts as removed (`gw_ctr_test -e` parity).
fn reprobe_removed_paths<B: RuntimeBackend>(
    backend: &B,
    gwname: &str,
    paths: &[String],
    err: &str,
    failed: &mut usize,
    detail: &mut String,
) {
    let keys: Vec<String> = paths
        .iter()
        .enumerate()
        .map(|(i, _)| format!("r{i}.e"))
        .collect();
    let specs: Vec<BatchSpec<'_>> = paths
        .iter()
        .enumerate()
        .map(|(i, path)| BatchSpec {
            key: &keys[i],
            op: BatchOp::Exists,
            arg: path,
        })
        .collect();
    let resp = run_gw_batch(backend, gwname, &specs);
    for (i, path) in paths.iter().enumerate() {
        // rc 0 (still there) or a probe error both count — only rc 1
        // proves the removal landed.
        if resp.rc(&format!("r{i}.e")) != BatchRc::One {
            *failed += 1;
            if detail.is_empty() {
                let suffix = if err.is_empty() {
                    String::new()
                } else {
                    format!(": {err}")
                };
                *detail = format!("'{path}' could not be removed{suffix}");
            }
        }
    }
}

// --- cap_gateway_logs (ARC-32 / EGL-540 / EGL-315) -------------------------

/// The reopen poll budget of one log cap (Bash `seq 1 20` × `sleep
/// 0.25`), injectable so unit tests run with zero intervals.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct LogCapPolicy {
    /// The reopen poll attempts (Bash 20).
    pub reopen_attempts: u32,
    /// The sleep between reopen polls (Bash `sleep 0.25`).
    pub reopen_interval: Duration,
}

impl LogCapPolicy {
    /// The production budgets (Bash parity).
    #[must_use]
    pub const fn production() -> Self {
        Self {
            reopen_attempts: 20,
            reopen_interval: Duration::from_millis(250),
        }
    }

    /// Zero-wait budgets (unit tests).
    #[must_use]
    pub const fn instant() -> Self {
        Self {
            reopen_attempts: 1,
            reopen_interval: Duration::ZERO,
        }
    }
}

/// One log-cap refusal (the exact Bash `die` wording, without the
/// `Error:` prefix the CLI seam adds).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum LogCapError {
    /// `EGRESSLOCK_GW_LOG_MAX_BYTES` is not `^(0|[1-9][0-9]*)$`.
    InvalidMaxBytes,
}

impl fmt::Display for LogCapError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidMaxBytes => f.write_str(
                "EGRESSLOCK_GW_LOG_MAX_BYTES must be a non-negative integer (bytes; 0 = no cap)",
            ),
        }
    }
}

impl std::error::Error for LogCapError {}

/// The `dev:ino` stream identity shape (`^[0-9]+:[0-9]+$`).
fn is_stream_ident(raw: &str) -> bool {
    match raw.split_once(':') {
        Some((dev, ino)) => {
            !dev.is_empty()
                && !ino.is_empty()
                && dev.bytes().all(|b| b.is_ascii_digit())
                && ino.bytes().all(|b| b.is_ascii_digit())
        }
        None => false,
    }
}

/// One `s`-record answer: the stream identity and size.
fn stream_record(resp: &crate::batch::BatchResponse, key: &str) -> (Option<String>, Option<u64>) {
    if resp.rc(key) != BatchRc::Zero {
        return (None, None);
    }
    let payload = resp.payload(key);
    let (ident, size) = payload.split_once(' ').unwrap_or((payload, ""));
    if !is_stream_ident(ident) || size.is_empty() || !size.bytes().all(|b| b.is_ascii_digit()) {
        return (None, None);
    }
    (Some(ident.to_owned()), size.parse().ok())
}

/// Cap the gateway's stdio overlay logs (`gw_log_cap` parity,
/// `egresslock:7537-7698`, ARC-32-D1 + EGL-540).
///
/// Over-cap `access.log`/`cache.log` (over `max_bytes`, `0` = no cap)
/// rotate as a PAIR: `EGL-540` same-inode `.1` repair, both moves, one
/// `USR1` to PID 1, the reopen poll on both streams, then every
/// numbered generation goes. Every restore is the atomic no-clobber
/// `ln -T` link (`R-EGL-394-16 F1`). Returns the stderr lines in
/// emission order.
///
/// # Errors
/// [`LogCapError::InvalidMaxBytes`] — the caller fails closed.
pub fn cap_gateway_logs<B: RuntimeBackend>(
    backend: &B,
    gwname: &str,
    max_env: Option<&OsStr>,
    policy: &LogCapPolicy,
) -> Result<Vec<String>, LogCapError> {
    let mut lines: Vec<String> = Vec::new();
    let max = match max_env {
        None => DEFAULT_GW_LOG_MAX_BYTES,
        Some(raw) if raw.is_empty() => DEFAULT_GW_LOG_MAX_BYTES,
        Some(raw) => parse_nonneg_digits(raw).ok_or(LogCapError::InvalidMaxBytes)?,
    };
    if max == 0 {
        return Ok(lines);
    }
    let access = ACCESS_LOG;
    let cache = CACHE_LOG;

    // One read window for both sizes, both stream identities, and
    // both `.1` identities (the EGL-540 repair evidence).
    let spec = [
        BatchSpec {
            key: "access.s",
            op: BatchOp::StatStream,
            arg: access,
        },
        BatchSpec {
            key: "cache.s",
            op: BatchOp::StatStream,
            arg: cache,
        },
        BatchSpec {
            key: "access.1",
            op: BatchOp::StatStream,
            arg: &format!("{access}.1"),
        },
        BatchSpec {
            key: "cache.1",
            op: BatchOp::StatStream,
            arg: &format!("{cache}.1"),
        },
    ];
    let resp = run_gw_batch(backend, gwname, &spec);
    let (ident, a_size) = stream_record(&resp, "access.s");
    let (sib_ident, c_size) = stream_record(&resp, "cache.s");
    let (a1_ident, _) = stream_record(&resp, "access.1");
    let (c1_ident, _) = stream_record(&resp, "cache.1");
    let a_size = a_size.unwrap_or(0);
    let c_size = c_size.unwrap_or(0);
    if a_size <= max && c_size <= max {
        return Ok(lines);
    }
    if a_size > max {
        lines.push(format!(
            "rotating: {access} is {a_size} bytes (over the {max}-byte cap) on {gwname}"
        ));
    }
    if c_size > max {
        lines.push(format!(
            "rotating: {cache} is {c_size} bytes (over the {max}-byte cap) on {gwname}"
        ));
    }
    let (Some(ident), Some(sib_ident)) = (ident, sib_ident) else {
        lines.push(format!(
            "warn: could not read the live squid logs before rotating them on {gwname}; \
             skipping rotation"
        ));
        return Ok(lines);
    };

    // EGL-540: a leftover duplicate name (live and `.1` one inode)
    // would refuse every later `mv` — repair it now, and only when the
    // same read window proved the identity match.
    if a1_ident.as_deref() == Some(ident.as_str()) {
        if exec_rm_f(backend, gwname, &format!("{access}.1")) {
            lines.push(format!(
                "repaired: removed the duplicate name {access}.1 (it was the same file as \
                 {access}) on {gwname}"
            ));
        } else {
            same_file_skip(&mut lines, access, &format!("{access}.1"), gwname);
            return Ok(lines);
        }
    }
    if c1_ident.as_deref() == Some(sib_ident.as_str()) {
        if exec_rm_f(backend, gwname, &format!("{cache}.1")) {
            lines.push(format!(
                "repaired: removed the duplicate name {cache}.1 (it was the same file as \
                 {cache}) on {gwname}"
            ));
        } else {
            same_file_skip(&mut lines, cache, &format!("{cache}.1"), gwname);
            return Ok(lines);
        }
    }

    // The paired rotation (F4): SIGUSR1 reopens both stdio logs, so
    // both live paths move aside and both reopens must be proved.
    if exec_rm_mv(backend, gwname, access, &format!("{access}.1")).is_err() {
        lines.push(format!(
            "warn: could not move {access} aside on {gwname}; skipping rotation"
        ));
        return Ok(lines);
    }
    if exec_rm_mv(backend, gwname, cache, &format!("{cache}.1")).is_err() {
        lines.push(format!(
            "warn: could not move {cache} aside on {gwname}; restoring {access}"
        ));
        let rc = log_restore(backend, gwname, &format!("{access}.1"), access, &mut lines);
        log_restore_warn(rc, gwname, access, &format!("{access}.1"), Some(
            " (while it is missing, denied reports no gateway log and the log cap stays skipped)",
        ), &mut lines);
        return Ok(lines);
    }
    if !gw_signal_usr1(backend, gwname) {
        // Reopen failed: restore both live paths through the atomic
        // no-clobber link — a path the daemon reopened is left alone.
        lines.push(format!(
            "warn: the log-rotation signal failed on {gwname}; restoring the live squid logs \
             that are still absent"
        ));
        let rc = log_restore(backend, gwname, &format!("{cache}.1"), cache, &mut lines);
        log_restore_warn(rc, gwname, cache, &format!("{cache}.1"), None, &mut lines);
        let rc = log_restore(backend, gwname, &format!("{access}.1"), access, &mut lines);
        log_restore_warn(rc, gwname, access, &format!("{access}.1"), None, &mut lines);
        return Ok(lines);
    }

    // Confirm BOTH reopens (new inodes) before deleting generations.
    let mut reopened = false;
    for _ in 0..policy.reopen_attempts {
        let spec = [
            BatchSpec {
                key: "access.l",
                op: BatchOp::StatStream,
                arg: access,
            },
            BatchSpec {
                key: "cache.l",
                op: BatchOp::StatStream,
                arg: cache,
            },
        ];
        let resp = run_gw_batch(backend, gwname, &spec);
        let (live_ident, _) = stream_record(&resp, "access.l");
        let (sib_live, _) = stream_record(&resp, "cache.l");
        if live_ident.as_deref().is_some_and(|l| l != ident)
            && sib_live.as_deref().is_some_and(|l| l != sib_ident)
        {
            reopened = true;
            break;
        }
        std::thread::sleep(policy.reopen_interval);
    }
    if reopened {
        // Drop every numbered generation both logs gained (the single
        // cap decision, no retention) — best-effort.
        let _ = backend.exec(
            gwname,
            &[
                OsStr::new("bash"),
                OsStr::new("-c"),
                OsStr::new(&format!("rm -f {access}.[0-9]* {cache}.[0-9]*")),
            ],
            None,
        );
    } else {
        // Restore only paths the daemon did not reopen.
        let rc = log_restore(backend, gwname, &format!("{access}.1"), access, &mut lines);
        log_restore_warn(rc, gwname, access, &format!("{access}.1"), None, &mut lines);
        let rc = log_restore(backend, gwname, &format!("{cache}.1"), cache, &mut lines);
        log_restore_warn(rc, gwname, cache, &format!("{cache}.1"), None, &mut lines);
        lines.push(format!(
            "warn: the log-rotation signal did not reopen the stdio logs on {gwname}; any \
             moved generation that could not be restored is left in place"
        ));
    }
    Ok(lines)
}

/// The EGL-540 proven same-file skip lines.
fn same_file_skip(lines: &mut Vec<String>, live: &str, moved: &str, gwname: &str) {
    lines.push(format!(
        "warn: {live} and {moved} are the same file on {gwname}; skipping rotation"
    ));
    lines.push(format!(
        "  fix: remove the extra name, only if the two paths are still the same file, then \
         re-run: podman exec {gwname} rm -f {moved}"
    ));
}

/// `gw_log_restore` parity (`egresslock:6406-6422`): `ln -T` (atomic
/// no-clobber link) then the `rm -f` of the moved name. `0` = linked
/// and cleaned, `1` = not linked, `2` = linked but the moved name
/// remains (the same-file warning line is pushed here, exactly like
/// the Bash helper).
fn log_restore<B: RuntimeBackend>(
    backend: &B,
    gwname: &str,
    moved: &str,
    live: &str,
    lines: &mut Vec<String>,
) -> u8 {
    let linked = backend
        .exec(
            gwname,
            &[
                OsStr::new("ln"),
                OsStr::new("-T"),
                OsStr::new(moved),
                OsStr::new(live),
            ],
            None,
        )
        .map(|out| out.is_success())
        .unwrap_or(false);
    if !linked {
        return 1;
    }
    if exec_rm_f(backend, gwname, moved) {
        0
    } else {
        lines.push(format!(
            "warn: {live} and {moved} are now the same file (the extra name could not be \
             removed); the next log rotation removes it, if both paths can still be read"
        ));
        2
    }
}

/// `gw_log_restore_warn` parity (`egresslock:6424-6431`): the rc-1
/// link-back recipe, with the caller's optional consequence.
fn log_restore_warn(
    rc: u8,
    gwname: &str,
    live: &str,
    moved: &str,
    consequence: Option<&str>,
    lines: &mut Vec<String>,
) {
    if rc != 1 {
        return;
    }
    lines.push(format!(
        "warn: {live} was already reopened (or could not be relinked); the moved generation \
         {moved} was left in place"
    ));
    lines.push(format!(
        "  fix: if {live} is missing, link it back: podman exec {gwname} ln -T {moved} {live}{}",
        consequence.unwrap_or("")
    ));
}

/// One `mv` exec (`rt_exec mv src dst`).
fn exec_rm_mv<B: RuntimeBackend>(
    backend: &B,
    gwname: &str,
    from: &str,
    to: &str,
) -> Result<(), String> {
    match backend.exec(
        gwname,
        &[OsStr::new("mv"), OsStr::new(from), OsStr::new(to)],
        None,
    ) {
        Ok(out) if out.is_success() => Ok(()),
        Ok(out) => Err(String::from_utf8_lossy(&out.stderr).trim().to_owned()),
        Err(err) => Err(super::failure_detail(&err)),
    }
}

/// `kill -USR1 1` in the gateway (`gw_signal` parity).
fn gw_signal_usr1<B: RuntimeBackend>(backend: &B, gwname: &str) -> bool {
    backend
        .exec(
            gwname,
            &[
                OsStr::new("bash"),
                OsStr::new("-c"),
                OsStr::new("kill -USR1 1"),
            ],
            None,
        )
        .map(|out| out.is_success())
        .unwrap_or(false)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::backend::CommandOutput;
    use crate::mock::{MockBackend, MockOp, MockValue};
    use std::fs;

    fn scratch_dir(tag: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir()
            .join("opencode")
            .join(format!("egl682-maint-{tag}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("scratch dir");
        dir
    }

    fn output(body: &str) -> MockValue {
        MockValue::Output(CommandOutput {
            status_code: Some(0),
            stdout: body.as_bytes().to_vec(),
            stderr: Vec::new(),
        })
    }

    fn b64(data: &str) -> String {
        const TABLE: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        let raw = data.as_bytes();
        let mut out = Vec::new();
        for chunk in raw.chunks(3) {
            let b = [
                chunk[0],
                *chunk.get(1).unwrap_or(&0),
                *chunk.get(2).unwrap_or(&0),
            ];
            let n = (u32::from(b[0]) << 16) | (u32::from(b[1]) << 8) | u32::from(b[2]);
            out.push(TABLE[(n >> 18) as usize & 63]);
            out.push(TABLE[(n >> 12) as usize & 63]);
            out.push(TABLE[(n >> 6) as usize & 63]);
            out.push(TABLE[n as usize & 63]);
        }
        match raw.len() % 3 {
            0 => {}
            1 => {
                out.pop();
                out.pop();
                out.push(b'=');
                out.push(b'=');
            }
            _ => {
                out.pop();
                out.push(b'=');
            }
        }
        String::from_utf8(out).expect("b64")
    }

    /// A stable far-future "now" so the hardcoded listing mtimes read
    /// as aged (or young, when computed relative to it).
    fn now_for_test() -> u64 {
        4_102_444_800 // 2100-01-01
    }

    /// A stable scope prefix for the recovery lines.
    fn scope_for_tests() -> ScopePrefix {
        ScopePrefix::from_account(0, None)
    }

    #[test]
    fn cleanup_script_matches_the_frozen_marker_and_ops() {
        assert!(GW_CLEANUP_SCRIPT.starts_with("# EGL-515 cleanup-read v2\n"));
        assert!(GW_CLEANUP_SCRIPT.contains("base64 -w0"));
        assert!(GW_CLEANUP_SCRIPT.contains("-printf '%y %T@ %f\\n'"));
        assert!(GW_CLEANUP_SCRIPT.trim_end().ends_with("exit 0"));
    }

    #[test]
    fn grace_parses_default_valid_and_invalid() {
        assert_eq!(parse_cleanup_grace(None), (3600, None));
        assert_eq!(parse_cleanup_grace(Some(OsStr::new(""))), (3600, None));
        assert_eq!(parse_cleanup_grace(Some(OsStr::new("0"))), (0, None));
        assert_eq!(parse_cleanup_grace(Some(OsStr::new("7200"))), (7200, None));
        // EGL-549: a near-i64-max grace saturates, never wraps.
        assert_eq!(
            parse_cleanup_grace(Some(OsStr::new("9223372036854775807"))),
            (i64::MAX as u64, None)
        );
        assert_eq!(
            parse_cleanup_grace(Some(OsStr::new("99999999999999999999999"))),
            (u64::MAX, None)
        );
        for bad in ["-1", "abc", "1.5", "007"] {
            let (grace, warning) = parse_cleanup_grace(Some(OsStr::new(bad)));
            assert_eq!(grace, 3600, "{bad} falls back to the default");
            assert!(warning.is_some(), "{bad} warns");
        }
    }

    #[test]
    fn sweep_reaps_dead_stages_but_never_a_live_one() {
        let state = scratch_dir("sweep-live");
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();
        // A live stage: created through the real guard, so its lock
        // is genuinely held for this test's lifetime — and aged past
        // the grace on top (EGL-466: liveness beats the clock).
        let live = super::super::HostGatewayStage::create(&state).expect("live stage");
        set_mtime(live.dir(), now.saturating_sub(7200));
        let live_name = live.dir().file_name().unwrap().to_str().unwrap().to_owned();
        // A dead stage, aged: reaped.
        let dead = state.join("gw-stage.dead");
        fs::create_dir(&dead).expect("dead stage");
        set_mtime(&dead, now.saturating_sub(7200));
        // A dead-but-young stage: kept by the age rule.
        let young = state.join("gw-stage.young");
        fs::create_dir(&young).expect("young stage");
        set_mtime(&young, now);

        let report = sweep_stale_host_stages(&state, 3600, now);
        assert!(report.removed.iter().any(|n| n == "gw-stage.dead"));
        assert!(
            report.kept_live.iter().any(|n| n == &live_name),
            "the LIVE stage survives an aged mtime at grace 3600 (EGL-466): {report:?}"
        );
        assert!(report.kept_young.iter().any(|n| n == "gw-stage.young"));
        drop(live);
        // The guard's own Drop removed its stage directory (the Bash
        // `rm -rf "$stage"` parity) while still holding the lock, so
        // nothing of it is left for a sweep to reap.
        assert!(!state.join(&live_name).exists());
        let report = sweep_stale_host_stages(&state, 3600, now);
        assert!(report.removed.is_empty(), "{report:?}");
        assert!(report.kept_live.is_empty(), "{report:?}");
        assert!(state.join("gw-stage.young").is_dir());
    }

    #[test]
    fn sweep_keeps_a_live_stage_even_with_grace_zero() {
        let state = scratch_dir("sweep-zero");
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let live = super::super::HostGatewayStage::create(&state).expect("live stage");
        set_mtime(live.dir(), now.saturating_sub(120));
        let report = sweep_stale_host_stages(&state, 0, now);
        let live_name = live.dir().file_name().unwrap().to_str().unwrap().to_owned();
        assert!(
            report.kept_live.iter().any(|n| n == &live_name),
            "grace=0 must still respect the kernel lock: {report:?}"
        );
        assert!(report.removed.iter().all(|n| *n != live_name));
        drop(live);
    }

    #[test]
    fn sweep_refuses_symlinked_stage_entries() {
        let state = scratch_dir("sweep-symlink");
        let target = scratch_dir("sweep-symlink-target");
        std::os::unix::fs::symlink(&target, state.join("gw-stage.link")).expect("symlink");
        let report = sweep_stale_host_stages(&state, 0, u64::MAX);
        assert!(report.removed.is_empty() && report.kept_live.is_empty());
        assert!(target.exists(), "the symlink target is untouched");
    }

    #[test]
    fn legacy_tmp_sweep_keeps_young_and_reaps_aged_with_saturating_math() {
        let tmp = scratch_dir("legacy-tmp");
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();
        fs::create_dir(tmp.join("egresslock-allowlist.zzz")).expect("stage");
        fs::create_dir(tmp.join("egresslock-allowlist.new")).expect("stage");
        fs::create_dir(tmp.join("unrelated")).expect("unrelated");
        set_mtime(
            &tmp.join("egresslock-allowlist.zzz"),
            now.saturating_sub(4000),
        );
        set_mtime(&tmp.join("egresslock-allowlist.new"), now);
        // grace = i64::MAX: the saturating subtract must keep it
        // (Bash's `grace + 10` would wrap and reap it — EGL-549).
        let report = sweep_legacy_tmp_stages(&tmp, i64::MAX as u64, now, effective_uid());
        assert!(
            report
                .kept_young
                .iter()
                .any(|n| n == "egresslock-allowlist.zzz"),
            "i64::MAX grace keeps everything: {report:?}"
        );
        // A normal grace reaps only the aged one.
        let report = sweep_legacy_tmp_stages(&tmp, 3600, now, effective_uid());
        assert!(report
            .removed
            .iter()
            .any(|n| n == "egresslock-allowlist.zzz"));
        assert!(report
            .kept_young
            .iter()
            .any(|n| n == "egresslock-allowlist.new"));
        assert!(tmp.join("unrelated").exists());
    }

    #[test]
    fn legacy_tmp_sweep_never_reaps_an_entry_owned_by_another_uid() {
        let tmp = scratch_dir("legacy-tmp-uid");
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let stage = tmp.join("egresslock-allowlist.foreign");
        fs::create_dir(&stage).expect("stage");
        set_mtime(&stage, now.saturating_sub(7200));

        // The entry is this account's; a sweep acting for a DIFFERENT
        // effective uid must leave it alone (N2).
        let foreign = effective_uid().wrapping_add(1);
        let report = sweep_legacy_tmp_stages(&tmp, 3600, now, foreign);
        assert!(report.removed.is_empty(), "{report:?}");
        assert!(stage.is_dir(), "a foreign-uid sweep never reaps it");

        // The same aged entry under its real owner is reaped — the
        // name and age gates pass, so only the uid filter held it.
        let report = sweep_legacy_tmp_stages(&tmp, 3600, now, effective_uid());
        assert!(
            report
                .removed
                .iter()
                .any(|n| n == "egresslock-allowlist.foreign"),
            "{report:?}"
        );
        assert!(!stage.exists());
    }

    /// Stamp a path's mtime to `epoch` (the tests' age control).
    fn set_mtime(path: &Path, epoch: u64) {
        let status = std::process::Command::new("touch")
            .arg("-d")
            .arg(format!("@{epoch}"))
            .arg(path)
            .status()
            .expect("touch available in the test environment");
        assert!(status.success(), "touch {path:?} to @{epoch}");
    }

    #[test]
    fn cleanup_skips_when_the_deployed_generation_differs() {
        let mock = MockBackend::new();
        let conf = "http_access deny all\n";
        mock.set_op_responder(Box::new(move |op| match op {
            MockOp::Exec { argv, .. } => {
                assert!(argv[2].contains("# EGL-515 cleanup-read v2"));
                assert_eq!(argv[3], "egl515-cleanup");
                Some(output(&format!(
                    "cfg 0 {}\nfind 0 {}\n",
                    b64(conf),
                    b64("f 1700000000.123456789 squid.conf\n")
                )))
            }
            _ => None,
        }));
        let state = scratch_dir("cleanup-gen");
        let lines = cleanup_gateway_config(
            &mock,
            &CleanupRequest {
                gwname: "gw",
                cfgdir: "/etc/squid/egresslock",
                expected_generation:
                    "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
                profile: "main",
                grace_env: None,
                state_dir: &state,
                now_epoch: now_for_test(),
            },
            &scope_for_tests(),
        );
        assert_eq!(
            lines,
            vec![
                "cleanup: skipped removing old gateway configuration files — the deployed \
                 configuration could not be read, so no file was treated as unused; all files \
                 were kept; the next ensure retries."
                    .to_owned()
            ]
        );
    }

    #[test]
    fn cleanup_cross_layout_reference_keeps_everything() {
        // R-EGL-369-10 F1: a deployed config (bound to the NEW
        // layout) that quotes an OLD-layout path must keep all files.
        let mock = MockBackend::new();
        let conf = "acl x dstdomain -n \"/etc/squid/agent/allowlist.domains.X\"\n";
        let generation = {
            use egl_model::sha256::{sha256, to_hex};
            to_hex(&sha256(conf.as_bytes()))
        };
        mock.set_op_responder(Box::new(move |op| match op {
            MockOp::Exec { argv, .. } => {
                assert!(argv[2].contains("# EGL-515 cleanup-read v2"));
                Some(output(&format!(
                    "cfg 0 {}\nfind 0 {}\n",
                    b64(conf),
                    b64("f 1700000000.0 allowlist.domains.X\n")
                )))
            }
            _ => None,
        }));
        let state = scratch_dir("cleanup-cross");
        let lines = cleanup_gateway_config(
            &mock,
            &CleanupRequest {
                gwname: "gw",
                cfgdir: "/etc/squid/egresslock",
                expected_generation: &generation,
                profile: "main",
                grace_env: None,
                state_dir: &state,
                now_epoch: now_for_test(),
            },
            &scope_for_tests(),
        );
        assert_eq!(
            lines,
            vec![
                "cleanup: skipped removing old gateway configuration files — the deployed \
                 configuration referenced an unexpected path, so no file was treated as unused; \
                 all files were kept; the next ensure retries."
                    .to_owned()
            ]
        );
    }

    #[test]
    fn cleanup_refuses_a_content_addressed_ref_outside_the_cfgdir() {
        // R-EGL-369-10 F1: the cfgdir match is required even when the
        // basename IS content-addressed — a reference into another
        // directory keeps every file (N3).
        let mock = MockBackend::new();
        let sha = "a".repeat(64);
        let conf = format!("acl x dstdomain -n \"/etc/squid/agent/allowlist.domains.{sha}\"\n");
        let generation = {
            use egl_model::sha256::{sha256, to_hex};
            to_hex(&sha256(conf.as_bytes()))
        };
        let listing = format!("f 1700000000.0 allowlist.domains.{sha}\n");
        mock.set_op_responder(Box::new(move |op| match op {
            MockOp::Exec { argv, .. } => {
                assert!(argv[2].contains("# EGL-515 cleanup-read v2"));
                Some(output(&format!(
                    "cfg 0 {}\nfind 0 {}\n",
                    b64(&conf),
                    b64(&listing)
                )))
            }
            _ => None,
        }));
        let state = scratch_dir("cleanup-foreign-ref");
        let lines = cleanup_gateway_config(
            &mock,
            &CleanupRequest {
                gwname: "gw",
                cfgdir: "/etc/squid/egresslock",
                expected_generation: &generation,
                profile: "main",
                grace_env: None,
                state_dir: &state,
                now_epoch: now_for_test(),
            },
            &scope_for_tests(),
        );
        assert_eq!(lines, vec![SKIP_UNEXPECTED_REF.to_owned()]);
        assert!(
            !mock.calls().iter().any(|c| c.starts_with("exec gw rm")),
            "no file is treated as unused: {:?}",
            mock.calls()
        );
    }

    #[test]
    fn cleanup_reaps_aged_unreferenced_files_and_keeps_the_referenced() {
        let mock = MockBackend::new();
        // One referenced group (kept), one aged unreferenced group
        // (reaped), one young unreferenced group (kept by grace), one
        // unreferenced file of an unrelated name (never eligible),
        // one old stage dir (reaped), one young stage dir (kept by
        // grace — the Bash counts it in the same `young` counter,
        // `egresslock:7391`), one symlink (warned).
        let sha = "a".repeat(64);
        let conf =
            format!("acl x dstdomain -n \"/etc/squid/egresslock/allowlist.domains.{sha}\"\n");
        let generation = {
            use egl_model::sha256::{sha256, to_hex};
            to_hex(&sha256(conf.as_bytes()))
        };
        let old = now_for_test().saturating_sub(7200);
        let young = now_for_test().saturating_sub(10);
        let listing = format!(
            "f {old}.0 squid.conf\n\
             f {old}.0 allowlist.domains.{sha}\n\
             f {old}.0 allowlist.domains.deadbeef\n\
             f {old}.0 check.conf\n\
             f {old}.0 operator-notes.txt\n\
             f {young}.0 allowlist.p443.other\n\
             d {old}.0 .egresslock-stage.abc123\n\
             d {young}.0 .egresslock-stage.fresh\n\
             l {old}.0 strangelink\n"
        );
        mock.set_op_responder(Box::new(move |op| match op {
            MockOp::Exec { argv, .. } => {
                if argv[0] == "bash" {
                    return Some(output(&format!(
                        "cfg 0 {}\nfind 0 {}\n",
                        b64(&conf),
                        b64(&listing)
                    )));
                }
                if argv[0] == "rm" {
                    return Some(output(""));
                }
                // The batch re-probe only runs on a failed rm — not here.
                None
            }
            _ => None,
        }));
        let state = scratch_dir("cleanup-reap");
        let lines = cleanup_gateway_config(
            &mock,
            &CleanupRequest {
                gwname: "gw",
                cfgdir: "/etc/squid/egresslock",
                expected_generation: &generation,
                profile: "main",
                grace_env: Some(OsStr::new("3600")),
                state_dir: &state,
                now_epoch: now_for_test(),
            },
            &scope_for_tests(),
        );
        assert_eq!(
            lines,
            vec![
                "cleanup: warning: kept '/etc/squid/egresslock/strangelink': it is a symbolic \
                 link or unexpected type; it was not treated as an unused file."
                    .to_owned(),
                "cleanup: kept 2 unreferenced gateway configuration file(s) in \
                 /etc/squid/egresslock newer than 3600s; they are not referenced by the \
                 deployed configuration but still use space; the next ensure retries after \
                 they age."
                    .to_owned(),
            ]
        );
        // The rm execs carried exactly the eligible paths.
        let calls = mock.calls();
        let rm_calls: Vec<&String> = calls
            .iter()
            .filter(|c| c.starts_with("exec gw rm "))
            .collect();
        assert_eq!(rm_calls.len(), 2, "one file rm + one dir rm: {calls:?}");
        assert!(rm_calls.iter().any(|c| c
            .contains("rm -f -- /etc/squid/egresslock/allowlist.domains.deadbeef")
            && c.contains("check.conf")));
        assert!(rm_calls
            .iter()
            .any(|c| c.contains("rm -rf -- /etc/squid/egresslock/.egresslock-stage.abc123")));
    }

    #[test]
    fn cleanup_failed_rm_counts_only_paths_still_proven_present() {
        let mock = MockBackend::new();
        let conf = "http_access deny all\n";
        let generation = {
            use egl_model::sha256::{sha256, to_hex};
            to_hex(&sha256(conf.as_bytes()))
        };
        let old = now_for_test().saturating_sub(7200);
        let listing = format!(
            "f {old}.0 squid.conf\nf {old}.0 allowlist.domains.aaa\nf {old}.0 \
             allowlist.domains.bbb\n"
        );
        // One responder for the whole exchange: the cleanup read, the
        // failing batch rm, and the re-probe batch that proves `aaa`
        // absent (rc 1) but `bbb` still present (rc 0).
        let conf_out = format!("cfg 0 {}\nfind 0 {}\n", b64(conf), b64(&listing));
        mock.set_op_responder(Box::new(move |op| {
            if let MockOp::Exec { argv, .. } = op {
                if argv.len() > 3 && argv[3] == "egl515-batch" {
                    let mut records = String::new();
                    let mut idx = 0;
                    let mut i = 4;
                    while i + 2 < argv.len() {
                        let key = &argv[i];
                        if key.ends_with(".e") {
                            records.push_str(&format!(
                                "{key}\t{}\t\n",
                                if idx == 0 { "1" } else { "0" }
                            ));
                            idx += 1;
                        }
                        i += 3;
                    }
                    return Some(output(&records));
                }
                if argv[0] == "bash" {
                    return Some(output(&conf_out));
                }
                if argv[0] == "rm" {
                    return Some(MockValue::Output(CommandOutput {
                        status_code: Some(1),
                        stdout: Vec::new(),
                        stderr: b"rm: boom".to_vec(),
                    }));
                }
            }
            None
        }));
        let state = scratch_dir("cleanup-failrm");
        let lines = cleanup_gateway_config(
            &mock,
            &CleanupRequest {
                gwname: "gw",
                cfgdir: "/etc/squid/egresslock",
                expected_generation: &generation,
                profile: "main",
                grace_env: Some(OsStr::new("3600")),
                state_dir: &state,
                now_epoch: now_for_test(),
            },
            &scope_for_tests(),
        );
        let joined = lines.join("\n");
        assert!(joined.contains(
            "cleanup: could not remove 1 unreferenced gateway configuration file(s) in \
             /etc/squid/egresslock ('/etc/squid/egresslock/allowlist.domains.bbb' could not be \
             removed: rm: boom)"
        ));
        assert!(joined.contains("the next ensure retries."));
    }

    // --- log cap ----------------------------------------------------------

    fn stream(id_a: u64, size_a: u64) -> String {
        format!("11:{id_a} {size_a}")
    }

    #[test]
    fn log_cap_rejects_invalid_max_and_skips_zero() {
        let mock = MockBackend::new();
        let err = cap_gateway_logs(
            &mock,
            "gw",
            Some(OsStr::new("not-a-number")),
            &LogCapPolicy::instant(),
        )
        .unwrap_err();
        assert_eq!(
            err.to_string(),
            "EGRESSLOCK_GW_LOG_MAX_BYTES must be a non-negative integer (bytes; 0 = no cap)"
        );
        let lines = cap_gateway_logs(&mock, "gw", Some(OsStr::new("0")), &LogCapPolicy::instant())
            .expect("no cap");
        assert!(lines.is_empty());
        assert!(mock.calls().is_empty(), "zero max never probes");
    }

    #[test]
    fn log_cap_under_cap_is_a_silent_no_op() {
        let mock = MockBackend::new();
        mock.set_op_responder(Box::new(|op| match op {
            MockOp::Exec { argv, .. } if argv[3] == "egl515-batch" => Some(output(&format!(
                "access.s\t0\t{}\ncache.s\t0\t{}\naccess.1\t0\t{}\ncache.1\t0\t{}\n",
                stream(1, 100),
                stream(2, 100),
                stream(3, 0),
                stream(4, 0),
            ))),
            _ => None,
        }));
        let lines = cap_gateway_logs(
            &mock,
            "gw",
            Some(OsStr::new("33554432")),
            &LogCapPolicy::instant(),
        )
        .expect("cap");
        assert!(lines.is_empty());
    }

    #[test]
    fn log_cap_rotates_the_pair_and_drops_generations() {
        let mock = MockBackend::new();
        mock.set_op_responder(Box::new(|op| match op {
            MockOp::Exec { argv, .. } => {
                if argv.len() > 3 && argv[3] == "egl515-batch" {
                    // First read: oversize pair, distinct .1 identities.
                    if argv.iter().any(|a| a == "access.s") {
                        return Some(output(&format!(
                            "access.s\t0\t{}\ncache.s\t0\t{}\naccess.1\t0\t{}\ncache.1\t0\t{}\n",
                            stream(1, 40_000_000),
                            stream(2, 40_000_000),
                            stream(9, 10),
                            stream(9, 10),
                        )));
                    }
                    // Reopen poll: BOTH streams show new inodes.
                    return Some(output(&format!(
                        "access.l\t0\t{}\ncache.l\t0\t{}\n",
                        stream(77, 0),
                        stream(88, 0),
                    )));
                }
                Some(output(""))
            }
            _ => None,
        }));
        let lines = cap_gateway_logs(
            &mock,
            "gw",
            Some(OsStr::new("33554432")),
            &LogCapPolicy::instant(),
        )
        .expect("cap");
        assert_eq!(
            lines,
            vec![
                "rotating: /var/log/squid/access.log is 40000000 bytes (over the 33554432-byte \
                 cap) on gw"
                    .to_owned(),
                "rotating: /var/log/squid/cache.log is 40000000 bytes (over the 33554432-byte \
                 cap) on gw"
                    .to_owned(),
            ]
        );
        let calls = mock.calls();
        assert!(calls
            .iter()
            .any(|c| c.contains("mv /var/log/squid/access.log /var/log/squid/access.log.1")));
        assert!(calls.iter().any(|c| c.contains("kill -USR1 1")));
        assert!(calls.iter().any(|c| c
            .contains("rm -f /var/log/squid/access.log.[0-9]* /var/log/squid/cache.log.[0-9]*")));
    }

    #[test]
    fn log_cap_repairs_a_same_inode_one_leftover() {
        let mock = MockBackend::new();
        mock.set_op_responder(Box::new(|op| match op {
            MockOp::Exec { argv, .. } => {
                if argv.len() > 3 && argv[3] == "egl515-batch" {
                    // First read: access is over cap and its `.1` is
                    // the SAME inode (the EGL-540 leftover); cache is
                    // small with a distinct `.1`.
                    if argv.iter().any(|a| a == "access.s") {
                        return Some(output(&format!(
                            "access.s\t0\t{}\ncache.s\t0\t{}\naccess.1\t0\t{}\ncache.1\t0\t{}\n",
                            stream(1, 40_000_000),
                            stream(2, 100),
                            stream(1, 40_000_000),
                            stream(3, 0),
                        )));
                    }
                    // Reopen poll: both streams show new inodes.
                    return Some(output(&format!(
                        "access.l\t0\t{}\ncache.l\t0\t{}\n",
                        stream(77, 0),
                        stream(88, 0),
                    )));
                }
                Some(output(""))
            }
            _ => None,
        }));
        let lines = cap_gateway_logs(&mock, "gw", None, &LogCapPolicy::instant()).expect("cap");
        assert_eq!(
            lines,
            vec![
                "rotating: /var/log/squid/access.log is 40000000 bytes (over the 33554432-byte \
                 cap) on gw"
                    .to_owned(),
                "repaired: removed the duplicate name /var/log/squid/access.log.1 (it was the \
                 same file as /var/log/squid/access.log) on gw"
                    .to_owned(),
            ]
        );
        assert!(mock
            .calls()
            .iter()
            .any(|c| c.contains("rm -f /var/log/squid/access.log.1")));
        assert!(mock
            .calls()
            .iter()
            .any(|c| c.contains("mv /var/log/squid/access.log /var/log/squid/access.log.1")));
    }

    #[test]
    fn log_cap_same_inode_repair_failure_skips_with_the_scoped_fix() {
        let mock = MockBackend::new();
        mock.set_op_responder(Box::new(|op| match op {
            MockOp::Exec { argv, .. } => {
                if argv.len() > 3 && argv[3] == "egl515-batch" {
                    return Some(output(&format!(
                        "access.s\t0\t{}\ncache.s\t0\t{}\naccess.1\t0\t{}\ncache.1\t0\t{}\n",
                        stream(1, 40_000_000),
                        stream(2, 40_000_000),
                        stream(1, 40_000_000),
                        stream(3, 0),
                    )));
                }
                if argv[0] == "rm" {
                    return Some(MockValue::Output(CommandOutput {
                        status_code: Some(1),
                        stdout: Vec::new(),
                        stderr: Vec::new(),
                    }));
                }
                Some(output(""))
            }
            _ => None,
        }));
        let lines = cap_gateway_logs(&mock, "gw", None, &LogCapPolicy::instant()).expect("cap");
        assert_eq!(
            lines,
            vec![
                "rotating: /var/log/squid/access.log is 40000000 bytes (over the 33554432-byte \
                 cap) on gw"
                    .to_owned(),
                "rotating: /var/log/squid/cache.log is 40000000 bytes (over the 33554432-byte \
                 cap) on gw"
                    .to_owned(),
                "warn: /var/log/squid/access.log and /var/log/squid/access.log.1 are the same \
                 file on gw; skipping rotation"
                    .to_owned(),
                "  fix: remove the extra name, only if the two paths are still the same file, \
                 then re-run: podman exec gw rm -f /var/log/squid/access.log.1"
                    .to_owned(),
            ]
        );
    }

    #[test]
    fn log_cap_cache_move_failure_restores_access_with_ln_t() {
        let mock = MockBackend::new();
        mock.set_op_responder(Box::new(|op| match op {
            MockOp::Exec { argv, .. } => {
                if argv.len() > 3 && argv[3] == "egl515-batch" {
                    return Some(output(&format!(
                        "access.s\t0\t{}\ncache.s\t0\t{}\naccess.1\t0\t{}\ncache.1\t0\t{}\n",
                        stream(1, 40_000_000),
                        stream(2, 40_000_000),
                        stream(3, 0),
                        stream(4, 0),
                    )));
                }
                if argv[0] == "mv" && argv[1] == "/var/log/squid/cache.log" {
                    return Some(MockValue::Output(CommandOutput {
                        status_code: Some(1),
                        stdout: Vec::new(),
                        stderr: b"mv: nope".to_vec(),
                    }));
                }
                // The restore's no-clobber relink fails, exercising the
                // rc-1 link-back disclosure with the consequence text.
                if argv[0] == "ln" {
                    return Some(MockValue::Output(CommandOutput {
                        status_code: Some(1),
                        stdout: Vec::new(),
                        stderr: Vec::new(),
                    }));
                }
                Some(output(""))
            }
            _ => None,
        }));
        let lines = cap_gateway_logs(&mock, "gw", None, &LogCapPolicy::instant()).expect("cap");
        assert_eq!(
            lines,
            vec![
                "rotating: /var/log/squid/access.log is 40000000 bytes (over the 33554432-byte \
                 cap) on gw"
                    .to_owned(),
                "rotating: /var/log/squid/cache.log is 40000000 bytes (over the 33554432-byte \
                 cap) on gw"
                    .to_owned(),
                "warn: could not move /var/log/squid/cache.log aside on gw; restoring \
                 /var/log/squid/access.log"
                    .to_owned(),
                "warn: /var/log/squid/access.log was already reopened (or could not be \
                 relinked); the moved generation /var/log/squid/access.log.1 was left in place"
                    .to_owned(),
                "  fix: if /var/log/squid/access.log is missing, link it back: podman exec gw \
                 ln -T /var/log/squid/access.log.1 /var/log/squid/access.log (while it is \
                 missing, denied reports no gateway log and the log cap stays skipped)"
                    .to_owned(),
            ]
        );
        // The restore is the no-clobber ln -T, never a clobbering mv.
        let calls = mock.calls();
        assert!(calls
            .iter()
            .any(|c| c.contains("ln -T /var/log/squid/access.log.1 /var/log/squid/access.log")));
    }

    #[test]
    fn log_cap_reopen_timeout_restores_through_ln_t_and_warns() {
        let mock = MockBackend::new();
        mock.set_op_responder(Box::new(|op| match op {
            MockOp::Exec { argv, .. } => {
                if argv.len() > 3 && argv[3] == "egl515-batch" {
                    if argv.iter().any(|a| a == "access.s") {
                        return Some(output(&format!(
                            "access.s\t0\t{}\ncache.s\t0\t{}\naccess.1\t0\t{}\ncache.1\t0\t{}\n",
                            stream(1, 40_000_000),
                            stream(2, 40_000_000),
                            stream(3, 0),
                            stream(4, 0),
                        )));
                    }
                    // The reopen poll keeps answering the OLD inodes.
                    return Some(output(&format!(
                        "access.l\t0\t{}\ncache.l\t0\t{}\n",
                        stream(1, 40_000_000),
                        stream(2, 40_000_000),
                    )));
                }
                // ln -T fails (EEXIST): rc 1 restore warnings.
                if argv[0] == "ln" {
                    return Some(MockValue::Output(CommandOutput {
                        status_code: Some(1),
                        stdout: Vec::new(),
                        stderr: Vec::new(),
                    }));
                }
                Some(output(""))
            }
            _ => None,
        }));
        let lines = cap_gateway_logs(&mock, "gw", None, &LogCapPolicy::instant()).expect("cap");
        assert_eq!(
            lines,
            vec![
                "rotating: /var/log/squid/access.log is 40000000 bytes (over the 33554432-byte \
                 cap) on gw"
                    .to_owned(),
                "rotating: /var/log/squid/cache.log is 40000000 bytes (over the 33554432-byte \
                 cap) on gw"
                    .to_owned(),
                "warn: /var/log/squid/access.log was already reopened (or could not be \
                 relinked); the moved generation /var/log/squid/access.log.1 was left in place"
                    .to_owned(),
                "  fix: if /var/log/squid/access.log is missing, link it back: podman exec gw \
                 ln -T /var/log/squid/access.log.1 /var/log/squid/access.log"
                    .to_owned(),
                "warn: /var/log/squid/cache.log was already reopened (or could not be \
                 relinked); the moved generation /var/log/squid/cache.log.1 was left in place"
                    .to_owned(),
                "  fix: if /var/log/squid/cache.log is missing, link it back: podman exec gw \
                 ln -T /var/log/squid/cache.log.1 /var/log/squid/cache.log"
                    .to_owned(),
                "warn: the log-rotation signal did not reopen the stdio logs on gw; any moved \
                 generation that could not be restored is left in place"
                    .to_owned(),
            ]
        );
    }

    #[test]
    fn log_cap_rc2_restore_line_is_emitted_once() {
        let mock = MockBackend::new();
        mock.set_op_responder(Box::new(|op| match op {
            MockOp::Exec { argv, .. } => {
                if argv.len() > 3 && argv[3] == "egl515-batch" {
                    if argv.iter().any(|a| a == "access.s") {
                        return Some(output(&format!(
                            "access.s\t0\t{}\ncache.s\t0\t{}\naccess.1\t0\t{}\ncache.1\t0\t{}\n",
                            stream(1, 40_000_000),
                            stream(2, 40_000_000),
                            stream(3, 0),
                            stream(4, 0),
                        )));
                    }
                    return Some(output(&format!(
                        "access.l\t0\t{}\ncache.l\t0\t{}\n",
                        stream(1, 40_000_000),
                        stream(2, 40_000_000),
                    )));
                }
                if argv[0] == "ln" {
                    return Some(output(""));
                }
                if argv[0] == "rm" && argv.contains(&"/var/log/squid/access.log.1".to_owned()) {
                    return Some(output(""));
                }
                // The moved-name rm fails only for cache: rc 2 shape.
                if argv[0] == "rm" {
                    return Some(MockValue::Output(CommandOutput {
                        status_code: Some(1),
                        stdout: Vec::new(),
                        stderr: Vec::new(),
                    }));
                }
                Some(output(""))
            }
            _ => None,
        }));
        let lines = cap_gateway_logs(&mock, "gw", None, &LogCapPolicy::instant()).expect("cap");
        assert!(lines.iter().any(|l| l
            == "warn: /var/log/squid/cache.log and /var/log/squid/cache.log.1 are now the same \
                 file (the extra name could not be removed); the next log rotation removes it, if \
                 both paths can still be read"));
        assert!(lines
            .iter()
            .any(|l| l.contains("the log-rotation signal did not reopen")));
    }
}
