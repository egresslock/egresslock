//! The verify verb handlers (Chunk 1.6b, EGL-685 D2):
//! `verify PROFILE`, `verify all`, and `verify --ensured`
//! (`egresslock:8456-8666, 8530-8666`).
//!
//! Strictly read-only on policy state: the only mutation is the
//! best-effort gateway log rotation, and that runs under the
//! EGL-315 `log-cap.lock` mutex — only a `verify` run that holds
//! the SHARED account lock AND wins the non-blocking `log-cap.lock`
//! caps at all; a degraded (lock-free) run or a contended mutex
//! skips cleanly, with `EGRESSLOCK_GW_LOG_MAX_BYTES` still validated
//! so an invalid environment fails deterministically rc 1.
//!
//! `verify all` guards the sweep with an upfront `ps_names`
//! blindness check (`EGL-563-D5`): a failed container listing never
//! reaches the named checks (it would misreport every anchor as
//! "not running") — each profile gets one could-not-check line and
//! the tally names the failure. `verify --ensured` keeps the
//! ARC-16-D3 running-anchor scope with the `EGL-98-D2` post-reboot
//! exception: a network object surviving without its chain is the
//! timer's only post-reboot drift signal. A failed container listing
//! is a named fail-closed refusal in both `verify --ensured` and the
//! named verifier (`EGL-620`): a broken container runtime is never
//! read as "no anchors running".

use std::io::{self, Write};
use std::path::Path;

use crate::preflight::ParsedConf;
use egl_model::allowlist_v1::parse_direct_allowlist;
use egl_model::diag::ExitCode;
use egl_model::pins::{PinKey, PinRecord};
use egl_model::policy::ProfileConfig;
use egl_runtime::backend::RuntimeBackend;
use egl_runtime::context::ScopePrefix;
use egl_runtime::dns::resolve_host_ipv4_set;
use egl_runtime::firewall::{
    check_profile_stale_unpolicied, verify_profile_policy, VerifiedPolicy,
};
use egl_runtime::gateway::{cap_gateway_logs, verify_gateway};
use egl_runtime::hardening::{format_caps_problem, read_live_caps_state, KitCapsState};
use egl_runtime::kit::KitObjectNames;
use egl_runtime::network::failure_detail;
use egl_sys::lock::{try_lock_log_cap, validate_profile_state_dir};
use egl_sys::process::{pin_record_path, revoke_pending_path};

use super::common::{
    self, expected_table_chains, log_cap_line, run_preflight, validate_log_max_bytes,
    verify_failure_lines, PendingScan, Preflight,
};
use crate::preflight::{AccountLock, EnvSource};

/// The anchor-liveness probe result (EGL-620): a container-listing
/// failure is not evidence that the anchor is absent — callers fail
/// closed with a named refusal instead of skipping verification.
enum AnchorLiveness {
    Present,
    Absent,
    Unknown(String),
}

/// Classify one anchor from a successful running-container listing.
fn classify_anchor(names: &[String], anchor: &str) -> AnchorLiveness {
    if names.iter().any(|n| n == anchor) {
        AnchorLiveness::Present
    } else {
        AnchorLiveness::Absent
    }
}

/// Probe one anchor's liveness over `ps_names(false, None)` (EGL-620):
/// an error carries the runtime detail instead of collapsing to
/// "not running".
fn probe_anchor_running<B: RuntimeBackend>(backend: &B, anchor: &str) -> AnchorLiveness {
    match backend.ps_names(false, None) {
        Ok(names) => classify_anchor(&names, anchor),
        Err(err) => AnchorLiveness::Unknown(failure_detail(&err)),
    }
}

/// EGL-826 D1: validate the on-disk `proxy.allowlist` of every
/// profile in order before preflight or any Podman call. On the first
/// failure print the shared rendered `Error: ...` line(s) to `stderr`
/// and return `Ok(false)` (caller fails closed rc 1).
fn validate_proxy_allowlists_or_report<'a>(
    confdir: &Path,
    profiles: impl IntoIterator<Item = &'a ProfileConfig>,
    stderr: &mut dyn Write,
) -> io::Result<bool> {
    for profile in profiles {
        if let Err(err) = common::validate_proxy_allowlist(confdir, profile) {
            writeln!(stderr, "{err}")?;
            return Ok(false);
        }
    }
    Ok(true)
}

/// `cmd_verify` (`egresslock:8530-8533`): probe, then the named
/// check; a named failure is rc 1.
pub fn cmd_verify<B: RuntimeBackend>(
    ctx: &mut super::RunCtx<'_, B>,
    conf: &ParsedConf,
    lock: &AccountLock,
) -> io::Result<ExitCode> {
    if !validate_proxy_allowlists_or_report(
        ctx.confdir,
        std::iter::once(&conf.profile),
        ctx.stderr,
    )? {
        return Ok(ExitCode::FailClosed);
    }
    let nft_bin = match run_preflight(ctx.backend, ctx.env, ctx.budgets, ctx.stderr) {
        Preflight::Ready(nft_bin) => nft_bin,
        Preflight::AlreadyReported => return Ok(ExitCode::FailClosed),
        Preflight::Refusal { lines } => return preflight_rc(lines, ctx.stderr),
    };
    if verify_profile_named(ctx, lock, &conf.profile, &nft_bin)? {
        Ok(ExitCode::Ok)
    } else {
        Ok(ExitCode::FailClosed)
    }
}

/// `cmd_verify_all` (`egresslock:8559-8595`, EGL-563-D5): the netns
/// is probed once; the blindness guard runs before any named check;
/// per-profile failures do not stop the sweep; the run ends in the
/// tally.
pub fn cmd_verify_all<B: RuntimeBackend>(
    ctx: &mut super::RunCtx<'_, B>,
    confs: &[ParsedConf],
    lock: &AccountLock,
) -> io::Result<ExitCode> {
    if !validate_proxy_allowlists_or_report(
        ctx.confdir,
        confs.iter().map(|conf| &conf.profile),
        ctx.stderr,
    )? {
        return Ok(ExitCode::FailClosed);
    }
    let nft_bin = match run_preflight(ctx.backend, ctx.env, ctx.budgets, ctx.stderr) {
        Preflight::Ready(nft_bin) => nft_bin,
        Preflight::AlreadyReported => return Ok(ExitCode::FailClosed),
        Preflight::Refusal { lines } => return preflight_rc(lines, ctx.stderr),
    };
    let n = confs.len();
    let mut failed = 0usize;
    // EGL-563-D5: a blind container listing never reaches the named
    // helper — `anchor_running` would read the failure as an empty
    // list and mis-report "anchor not running".
    let listing = ctx.backend.ps_names(false, None);
    for conf in confs {
        let ok = match &listing {
            Ok(_) => verify_profile_named(ctx, lock, &conf.profile, &nft_bin)?,
            Err(_) => {
                writeln!(
                    ctx.stderr,
                    "verify: profile '{}' could not be checked: could not list Podman containers \
                     (fail closed); check the Podman runtime, then re-run: egresslock verify all",
                    conf.profile.name.as_str()
                )?;
                false
            }
        };
        if !ok {
            failed += 1;
        }
    }
    if failed > 0 {
        // The frozen tally (`:8586-8592`) — stderr, rc 1.
        if n == 1 {
            writeln!(ctx.stderr, "verify all: 1 profile failed")?;
        } else {
            writeln!(ctx.stderr, "verify all: {failed} of {n} profiles failed")?;
        }
        return Ok(ExitCode::FailClosed);
    }
    if n == 1 {
        writeln!(ctx.stdout, "verify all: 1 profile verified")?;
    } else {
        writeln!(ctx.stdout, "verify all: {n} profiles verified")?;
    }
    Ok(ExitCode::Ok)
}

/// `cmd_verify_ensured` (`egresslock:8604-8666`, ARC-16-D3 +
/// EGL-98-D2): every profile whose anchor is running is verified
/// (the sweep grammar adds a `FAILED <axis>` line per axis and moves
/// on); an anchor-dead profile with a surviving network object but
/// no chain is the post-reboot drift signal; everything else skips
/// silently. No ensured profiles and no stale leftovers: rc 0
/// silently.
pub fn cmd_verify_ensured<B: RuntimeBackend>(
    ctx: &mut super::RunCtx<'_, B>,
    confs: &[ParsedConf],
    lock: &AccountLock,
) -> io::Result<ExitCode> {
    let backend = ctx.backend;
    let env = ctx.env;
    let confdir = ctx.confdir;
    let budgets = ctx.budgets;
    let scope = ctx.scope;
    if !validate_proxy_allowlists_or_report(
        confdir,
        confs.iter().map(|conf| &conf.profile),
        ctx.stderr,
    )? {
        return Ok(ExitCode::FailClosed);
    }
    let nft_bin = match run_preflight(backend, env, budgets, ctx.stderr) {
        Preflight::Ready(nft_bin) => nft_bin,
        Preflight::AlreadyReported => return Ok(ExitCode::FailClosed),
        Preflight::Refusal { lines } => return preflight_rc(lines, ctx.stderr),
    };
    // EGL-620: probe the running-container listing once for the
    // sweep. A failed listing is a named fail-closed refusal, never a
    // silent "no anchors running" sweep.
    let running = if confs.is_empty() {
        Vec::new()
    } else {
        match backend.ps_names(false, None) {
            Ok(names) => names,
            Err(err) => {
                writeln!(
                    ctx.stderr,
                    "Error: cannot list running Podman containers: {}; verify --ensured \
                     cannot determine which profiles have running anchors (fail closed) — \
                     check Podman health: {scope}podman ps",
                    failure_detail(&err)
                )?;
                return Ok(ExitCode::FailClosed);
            }
        }
    };
    let mut failed = false;
    for conf in confs {
        let profile = &conf.profile;
        let name = profile.name.as_str();
        let kit = KitObjectNames::for_profile(&profile.name);
        let anchor = kit.anchor_name();
        let anchor_running = matches!(classify_anchor(&running, anchor), AnchorLiveness::Present);
        if anchor_running {
            // The sweep order (`:8617-8651`): policy, revocation
            // witness, gateway, anchor caps, then the bare log cap.
            // EGL-793 F9: validate the state path (no-create) before
            // any record read — never follow a profile symlink.
            if let Err(err) = validate_profile_state_dir(ctx.account, name) {
                writeln!(ctx.stderr, "{err}")?;
                writeln!(
                    ctx.stderr,
                    "verify: profile '{name}' FAILED state validation"
                )?;
                failed = true;
                continue;
            }
            let pin_path = pin_record_path(&ctx.account.home, name);
            let pending_path = revoke_pending_path(&ctx.account.home, name);
            let expected_chains = match expected_table_chains(confdir) {
                Ok(chains) => chains,
                Err(line) => {
                    writeln!(ctx.stderr, "{line}")?;
                    writeln!(
                        ctx.stderr,
                        "verify: profile '{name}' FAILED policy verification"
                    )?;
                    failed = true;
                    continue;
                }
            };
            let verified = match verify_profile_policy(
                backend,
                &nft_bin,
                profile,
                None,
                &pin_path,
                &expected_chains,
                &confdir.display().to_string(),
            ) {
                Ok(verified) => verified,
                Err(failure) => {
                    for line in verify_failure_lines(&failure, scope) {
                        writeln!(ctx.stderr, "{line}")?;
                    }
                    writeln!(
                        ctx.stderr,
                        "verify: profile '{name}' FAILED policy verification"
                    )?;
                    failed = true;
                    continue;
                }
            };
            if !verify_revoke_pending(confdir, &pending_path, profile, scope, ctx.stderr)? {
                writeln!(
                    ctx.stderr,
                    "verify: profile '{name}' FAILED revocation verification"
                )?;
                failed = true;
                continue;
            }
            if let Err(err) = verify_gateway(backend, profile, None, scope) {
                for line in err.to_string().split('\n') {
                    writeln!(ctx.stderr, "{line}")?;
                }
                writeln!(
                    ctx.stderr,
                    "verify: profile '{name}' FAILED gateway verification"
                )?;
                failed = true;
                continue;
            }
            let caps_state = read_live_caps_state(backend, anchor);
            if caps_state != KitCapsState::Ok {
                // The Bash prints the problem line bare (no
                // `verify: ` frame) before the FAILED line.
                writeln!(
                    ctx.stderr,
                    "{}",
                    format_caps_problem("anchor", anchor, &caps_state)
                )?;
                writeln!(
                    ctx.stderr,
                    "verify: profile '{name}' FAILED anchor hardening verification"
                )?;
                failed = true;
                continue;
            }
            // A bare call: rotation is maintenance — only an invalid
            // `EGRESSLOCK_GW_LOG_MAX_BYTES` fails the run (`rc 1`,
            // immediate).
            if !gated_log_cap(ctx, lock, kit.gateway_name())? {
                return Ok(ExitCode::FailClosed);
            }
            writeln!(ctx.stdout, "profile '{name}' verified (ensured)")?;
            check_dns_drift(profile, &verified, env, ctx.stderr)?;
            continue;
        }
        // EGL-98-D2: anchor dead, network object surviving without
        // its chain (post-reboot) — the timer's only post-reboot
        // drift signal; never-ensured/teardown'd profiles skip.
        // The frozen helper probes the network itself (bare call,
        // `egresslock:8653`); the Rust split moves that one read to
        // the caller — same window, same answer.
        let network_exists = backend.network_inspect(kit.network_name(), None).is_ok();
        match check_profile_stale_unpolicied(backend, &nft_bin, &profile.name, network_exists) {
            Err(failure) => {
                // The hard-probe refusal (the frozen helper prints
                // its own `Error: ` line, rc 2) — rendered through
                // the scoped renderer so its recovery command keeps
                // the account prefix (EGL-705 S3).
                for line in verify_failure_lines(&failure, ctx.scope) {
                    writeln!(ctx.stderr, "{line}")?;
                }
                failed = true;
            }
            Ok(true) => {
                writeln!(
                    ctx.stderr,
                    "verify: network exists but policy does not — run {scope}egresslock ensure \
                     {name}"
                )?;
                failed = true;
            }
            Ok(false) => {}
        }
    }
    if failed {
        Ok(ExitCode::FailClosed)
    } else {
        Ok(ExitCode::Ok)
    }
}

/// `verify_profile_named` (`egresslock:8496-8523` header,
/// `:8505-8527` body, EGL-563-D6): the named-check body shared by
/// `verify PROFILE` and `verify all` — policy, revocation witness,
/// live anchor caps (only when running), gateway, gated log cap,
/// the success echo, then warn-only DNS drift. `false` on a named
/// failure (its lines are already on stderr).
fn verify_profile_named<B: RuntimeBackend>(
    ctx: &mut super::RunCtx<'_, B>,
    lock: &AccountLock,
    profile: &ProfileConfig,
    nft_bin: &Path,
) -> io::Result<bool> {
    let backend = ctx.backend;
    let env = ctx.env;
    let confdir = ctx.confdir;
    let name = profile.name.as_str();
    let kit = KitObjectNames::for_profile(&profile.name);
    let anchor = kit.anchor_name();
    // EGL-620: a failed running-container listing is a named
    // fail-closed refusal before the policy read, so a fully blind
    // runtime never gets the policy read's own "anchor not running".
    if let AnchorLiveness::Unknown(detail) = probe_anchor_running(backend, anchor) {
        writeln!(
            ctx.stderr,
            "Error: cannot list running Podman containers while checking anchor '{anchor}': \
             {detail}; cannot verify anchor hardening (fail closed)"
        )?;
        return Ok(false);
    }
    // EGL-793 F9: validate the account/profile state path (no-create)
    // before reading the pin or pending records — a symlinked
    // component is refused rather than followed into another profile.
    if let Err(err) = validate_profile_state_dir(ctx.account, name) {
        writeln!(ctx.stderr, "{err}")?;
        return Ok(false);
    }
    // (1) `verify_policy`.
    let pin_path = pin_record_path(&ctx.account.home, name);
    let pending_path = revoke_pending_path(&ctx.account.home, name);
    let expected_chains = match expected_table_chains(confdir) {
        Ok(chains) => chains,
        Err(line) => {
            writeln!(ctx.stderr, "{line}")?;
            return Ok(false);
        }
    };
    let verified = match verify_profile_policy(
        backend,
        nft_bin,
        profile,
        None,
        &pin_path,
        &expected_chains,
        &confdir.display().to_string(),
    ) {
        Ok(verified) => verified,
        Err(failure) => {
            for line in verify_failure_lines(&failure, ctx.scope) {
                writeln!(ctx.stderr, "{line}")?;
            }
            return Ok(false);
        }
    };
    // (2) EGL-480-D4: the read-only revocation witness.
    if !verify_revoke_pending(confdir, &pending_path, profile, ctx.scope, ctx.stderr)? {
        return Ok(false);
    }
    // (3) EGL-206-D2b: anchor hardening, asserted only when the
    // anchor is running. EGL-620 F6: re-probe liveness at point of
    // use — `verify_profile_policy` made its own later `ps_names`
    // read, so the pre-policy snapshot can be stale (Unknown fails
    // closed, Absent skips, Present checks caps).
    match probe_anchor_running(backend, anchor) {
        AnchorLiveness::Unknown(detail) => {
            writeln!(
                ctx.stderr,
                "Error: cannot list running Podman containers while checking anchor \
                 '{anchor}': {detail}; cannot verify anchor hardening (fail closed)"
            )?;
            return Ok(false);
        }
        AnchorLiveness::Present => {
            let caps_state = read_live_caps_state(backend, anchor);
            if caps_state != KitCapsState::Ok {
                writeln!(
                    ctx.stderr,
                    "verify: {}",
                    format_caps_problem("anchor", anchor, &caps_state)
                )?;
                return Ok(false);
            }
        }
        AnchorLiveness::Absent => {}
    }
    // (4) `verify_gateway`.
    if let Err(err) = verify_gateway(backend, profile, None, ctx.scope) {
        for line in err.to_string().split('\n') {
            writeln!(ctx.stderr, "{line}")?;
        }
        return Ok(false);
    }
    // (5) ARC-32-D1: the gateway is confirmed up — rotate oversize
    // overlay logs under the EGL-315 mutex; rc 1 on invalid env or
    // a hard cap error.
    if !gated_log_cap(ctx, lock, kit.gateway_name())? {
        return Ok(false);
    }
    // (6) The success echo.
    writeln!(ctx.stdout, "profile '{name}' policy and gateway verified")?;
    // (7) ARC-12-D1/D3: warn-only, never changes the exit code.
    check_dns_drift(profile, &verified, env, ctx.stderr)?;
    Ok(true)
}

/// `verify_revoke_pending` (`egresslock:8496-8523`, EGL-480-D4): the
/// read-only witness on `<state_dir>/profiles/<p>/revoke-pending` — a
/// corrupt/non-regular record fails named `rc 1`; every recorded
/// entry whose conf `rule allow-host` line is gone is unfinished
/// revocation work (`rc 1`); a still-present line is the
/// failed-unwind shape and is skipped silently. Never flushes,
/// clears, repairs, or takes a write lock.
fn verify_revoke_pending(
    confdir: &Path,
    pending_path: &Path,
    profile: &ProfileConfig,
    scope: &ScopePrefix,
    stderr: &mut dyn Write,
) -> io::Result<bool> {
    let name = profile.name.as_str();
    // EGL-793 F12: an unmigrated legacy pending record fails closed
    // with the migration hint (never dual-read).
    if let Some(refusal) = common::legacy_revoke_pending_refusal(confdir, name, pending_path) {
        writeln!(stderr, "verify: {refusal}")?;
        return Ok(false);
    }
    match common::scan_revoke_pending_file(pending_path) {
        PendingScan::Absent => Ok(true),
        PendingScan::Corrupt => {
            writeln!(
                stderr,
                "verify: the pending-revocation record ({}) for profile '{name}' is unreadable or \
                 corrupt — refusing to continue (fail closed): a direct revocation may be \
                 unfinished; inspect the record, finish or rule out the listed revocations \
                 (egresslock drop-unauthorized {name} PORT), then fix or remove the record and \
                 retry {scope}egresslock ensure {name}",
                pending_path.display()
            )?;
            Ok(false)
        }
        PendingScan::Present(record) => {
            // EGL-795 D6: the presence scan reads
            // `profiles/<name>/direct.allowlist` via the v1 parser
            // under the held lock (the aggregate loader kept only the
            // parsed view).
            let direct_path = common::direct_allowlist_path(confdir, name);
            let direct_display = direct_path.display().to_string();
            let direct_bytes = match std::fs::read(&direct_path) {
                Ok(bytes) => bytes,
                Err(err) if err.kind() == io::ErrorKind::NotFound => Vec::new(),
                Err(err) => {
                    writeln!(
                        stderr,
                        "verify: cannot read the direct allowlist '{direct_display}' for profile \
                         '{name}': {err} — refusing to continue (fail closed)"
                    )?;
                    return Ok(false);
                }
            };
            let direct_rules: Vec<egl_model::policy::DirectRule> =
                match parse_direct_allowlist(&direct_bytes, &direct_display) {
                    Ok(entries) => entries.into_iter().map(|entry| entry.rule).collect(),
                    Err(err) => {
                        writeln!(stderr, "verify: {}", err.render())?;
                        return Ok(false);
                    }
                };
            let mut ok = true;
            for entry in record.entries() {
                let rule = egl_model::policy::DirectRule {
                    host: entry.key.host.clone(),
                    port: entry.key.port,
                };
                if direct_rules.contains(&rule) {
                    continue;
                }
                let host = &entry.key.host;
                let port = entry.key.port;
                writeln!(
                    stderr,
                    "verify: unfinished revocation for profile '{name}' — rule {host}:{port} is \
                     out of the config, but the revocation did not prove its connections ended \
                     (state: conf line removed, ruleset swapped, conntrack unproven); finish it \
                     {scope}egresslock ensure {name}\n\
                     if a connection the policy no longer allows is believed to have survived, \
                     end it after that ensure with: run {scope}egresslock drop-unauthorized \
                     {name} {port}"
                )?;
                ok = false;
            }
            Ok(ok)
        }
    }
}

/// `check_dns_drift` (`egresslock:8456-8487`, ARC-12): warn-only on
/// stderr, rc-neutral — compares the verified pins against a fresh
/// resolve once per unique hostname in conf order. Both sides are
/// canonically sorted and deduped, so a resolver reorder is not
/// drift (EGL-219-D4/D8).
fn check_dns_drift(
    profile: &ProfileConfig,
    verified: &VerifiedPolicy,
    env: &dyn EnvSource,
    stderr: &mut dyn Write,
) -> io::Result<()> {
    let Some(pins): Option<&PinRecord> = verified.verified_pins.as_ref() else {
        // A zero-rule profile keeps no record (EGL-391-D5) — and
        // has no allow-hosts to check.
        return Ok(());
    };
    let comma = |set: &[egl_model::net::StrictIpv4]| {
        set.iter()
            .map(|ip| ip.to_string())
            .collect::<Vec<_>>()
            .join(",")
    };
    let mut warned: Vec<&egl_model::policy::DirectHost> = Vec::new();
    for rule in &profile.direct_rules {
        if warned.contains(&&rule.host) {
            continue;
        }
        warned.push(&rule.host);
        let key = PinKey {
            host: rule.host.clone(),
            port: rule.port,
        };
        let Some(pinned) = pins.get(&key) else {
            continue;
        };
        if pinned.is_empty() {
            continue;
        }
        let fresh = resolve_host_ipv4_set(&rule.host, |var| env.lookup(var));
        if let Some(note) = &fresh.truncation_note {
            writeln!(stderr, "{note}")?;
        }
        if fresh.ips.is_empty() {
            writeln!(
                stderr,
                "drift: host {} no longer resolves; policy still pins {} — re-run ensure to \
                 update",
                rule.host,
                comma(pinned)
            )?;
        } else if fresh.ips != *pinned {
            writeln!(
                stderr,
                "drift: host {} resolved to {} but the policy pins {} — re-run ensure to update",
                rule.host,
                comma(&fresh.ips),
                comma(pinned)
            )?;
        }
    }
    Ok(())
}

/// The EGL-315 gated log cap (D2): only a `verify` run holding the
/// SHARED account lock that also wins the non-blocking
/// `log-cap.lock` caps at all; a degraded (lock-free) run or a
/// contended mutex skips cleanly — but `EGRESSLOCK_GW_LOG_MAX_BYTES`
/// is validated either way so an invalid env fails deterministically
/// rc 1. `false` = the caller fails closed (its line is printed).
fn gated_log_cap<B: RuntimeBackend>(
    ctx: &mut super::RunCtx<'_, B>,
    lock: &AccountLock,
    gwname: &str,
) -> io::Result<bool> {
    let account = ctx.account;
    let env = ctx.env;
    let max_env = env.lookup("EGRESSLOCK_GW_LOG_MAX_BYTES");
    let gate = match lock {
        // A degraded run must not mutate gateway state at all.
        AccountLock::Shared(_) => try_lock_log_cap(account),
        _ => None,
    };
    match gate {
        Some(_guard) => {
            match cap_gateway_logs(
                ctx.backend,
                gwname,
                max_env.as_deref(),
                &ctx.budgets.log_cap,
            ) {
                Ok(lines) => {
                    for line in lines {
                        writeln!(ctx.stderr, "{line}")?;
                    }
                    Ok(true)
                }
                Err(err) => {
                    writeln!(ctx.stderr, "{}", log_cap_line(&err))?;
                    Ok(false)
                }
            }
        }
        None => match validate_log_max_bytes(max_env.as_deref()) {
            Ok(()) => Ok(true),
            Err(err) => {
                writeln!(ctx.stderr, "{}", log_cap_line(&err))?;
                Ok(false)
            }
        },
    }
}

/// Render preflight refusal lines and answer the fail-closed rc.
fn preflight_rc(lines: Vec<String>, stderr: &mut dyn Write) -> io::Result<ExitCode> {
    for line in lines {
        writeln!(stderr, "{line}")?;
    }
    Ok(ExitCode::FailClosed)
}
