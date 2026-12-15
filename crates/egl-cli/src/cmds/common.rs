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

use egl_model::compiler::NFT_V6DENY_CHAIN;
use egl_model::env::KIT_ALLOW_NON_ROOT;
use egl_model::net::StrictIpv4;
use egl_model::pins::{PinRecord, RevokePendingRecord, RevokePendingScan};
use egl_model::policy::{DirectHost, ProfileConfig};
use egl_runtime::backend::RuntimeBackend;
use egl_runtime::bins::{resolve_netns_tool, NetnsTool, ToolResolveError};
use egl_runtime::context::{probe_rootless_netns, NetnsProbeError, ScopePrefix};
use egl_runtime::firewall::{bridge_failure_lines, VerifyFailure};
use egl_runtime::gateway::{parse_nonneg_digits, LogCapError};

use crate::preflight::EnvSource;
use crate::stdio::VerbBudgets;

/// How a confdir entry qualifies (the two frozen Bash predicates).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum ConfdirEntry {
    /// `[[ -f ]]` — regular file, symlinks followed; a dangling
    /// symlink or a directory never matches.
    RegularFile,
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
            // `[[ -f "$conf" ]]` follows symlinks; every stat failure
            // is "not a conf".
            ConfdirEntry::RegularFile => fs::metadata(&path)
                .map(|meta| meta.is_file())
                .unwrap_or(false),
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

/// The EGL-481 expected-chain set (`unexpected_chains` `:4911-4929`):
/// the shared `p_v6deny` chain plus the derived chain name of every
/// non-dotfile `*.conf` regular file in the confdir — RAW basenames
/// (including `all.conf` and names `ProfileName` cannot express), in
/// LC_ALL=C order — so a sibling profile's chain is never foreign and
/// a deleted conf's leftover is.
///
/// `[[ -f ]]` parity: a symlink to a regular file owns (the metadata
/// read follows it); a directory ending `.conf` does not.
pub(crate) fn expected_table_chains(confdir: &Path) -> Vec<String> {
    let mut chains = vec![NFT_V6DENY_CHAIN.to_owned()];
    let basenames: Vec<String> = confdir_entries(confdir, ConfdirEntry::RegularFile)
        .unwrap_or_default()
        .iter()
        .filter_map(|path| {
            path.file_name()
                .and_then(|name| name.to_str())
                .and_then(|name| name.strip_suffix(".conf"))
                .map(str::to_owned)
        })
        .collect();
    for base in &basenames {
        // `chain_of` parity: `p_<base with - → _>`, raw bytes.
        let chain = format!("p_{}", base.replace('-', "_"));
        if !chains.contains(&chain) {
            chains.push(chain);
        }
    }
    chains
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
        Err(_) => return PendingScan::Absent,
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

/// The ensure-time allowlist read (`gw_allowlist_scan` `:5444-5446`):
/// the `<profile>-allowlist` sibling of the conf, resolved against
/// the confdir (EGL-381-D2). A missing file names the `gateway`
/// directive; an unreadable one names the mode — both exact frozen
/// `Error:` lines, returned as the `Err` line for the caller to print.
///
/// Shared by `cmd_allowlist` (the read verb) and `ensure` (the apply
/// path) so the pair cannot drift.
pub(crate) fn read_allowlist_bytes(
    confdir: &Path,
    profile: &ProfileConfig,
) -> Result<Vec<u8>, String> {
    let src = confdir.join(&profile.gateway.allowlist_filename);
    let display = src.display();
    if !src.is_file() {
        return Err(format!(
            "Error: allowlist file missing: {display} (check the profile's 'gateway' directive)"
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
    use std::path::PathBuf;

    fn tempdir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("egl685-common-{tag}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn expected_chains_take_v6deny_and_every_conf_basename() {
        let dir = tempdir("expected");
        fs::write(dir.join("main.conf"), b"profile main 10.0.0.0/24\n").unwrap();
        fs::write(dir.join("web-app.conf"), b"profile web-app 10.0.1.0/24\n").unwrap();
        fs::write(dir.join(".hidden.conf"), b"x\n").unwrap();
        fs::create_dir(dir.join("dir.conf")).unwrap();
        fs::write(dir.join("other.txt"), b"x\n").unwrap();
        // A symlink to a regular file owns ([[ -f ]] follows it).
        fs::write(dir.join("target.conf"), b"profile target 10.0.2.0/24\n").unwrap();
        std::os::unix::fs::symlink(dir.join("target.conf"), dir.join("link.conf")).unwrap();
        let mut chains = expected_table_chains(&dir);
        chains.sort();
        assert_eq!(
            chains,
            ["p_link", "p_main", "p_target", "p_v6deny", "p_web_app"]
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_missing_confdir_is_just_v6deny() {
        let chains = expected_table_chains(Path::new("/nonexistent-egl685"));
        assert_eq!(chains, ["p_v6deny"]);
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

        let regular = confdir_entries(&dir, ConfdirEntry::RegularFile).unwrap();
        let names: Vec<String> = regular
            .iter()
            .map(|path| path.file_name().unwrap().to_string_lossy().into_owned())
            .collect();
        assert_eq!(
            names,
            [
                "bad\u{fffd}.conf",
                "link.conf",
                "main.conf",
                "target.conf",
                "web-app.conf"
            ]
        );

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
        assert!(confdir_entries(&dir.join("missing"), ConfdirEntry::RegularFile).is_err());
        // A regular file is not a directory: read_dir fails.
        assert!(confdir_entries(&dir.join("main.conf"), ConfdirEntry::RegularFile).is_err());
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
    fn the_allowlist_read_carries_the_two_frozen_dies() {
        let dir = tempdir("allowlist");
        let profile = egl_model::policy::ProfileConfig::new(
            "main".parse().unwrap(),
            "10.100.0.0/24".parse().unwrap(),
            egl_model::policy::GatewayConfig {
                ip: "10.100.0.2".parse().unwrap(),
                port: "3128".parse().unwrap(),
                allowlist_filename: "main-allowlist".to_owned(),
            },
        );
        assert_eq!(
            read_allowlist_bytes(&dir, &profile),
            Err(format!(
                "Error: allowlist file missing: {} (check the profile's 'gateway' directive)",
                dir.join("main-allowlist").display()
            ))
        );
        fs::write(dir.join("main-allowlist"), b"example.com\n").unwrap();
        assert_eq!(
            read_allowlist_bytes(&dir, &profile),
            Ok(b"example.com\n".to_vec())
        );
        let _ = fs::remove_dir_all(&dir);
    }
}
