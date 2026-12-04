//! The ensure verb handlers (Chunk 1.6b, EGL-685 D1):
//! `ensure_profile` — the EGL-91 order document — plus the
//! `ensure all` fan-out with its TTY/`--yes` gate
//! (`egresslock:7938-8445, 8224-8309, 13206-13217`).
//!
//! [`ensure_profile`] is the single source of truth for the frozen
//! EGL-91 invariant order (anchor → combined nft install → gateway,
//! `egresslock:8386-8445`): network → anchor → pin snapshot → pin
//! target + revoke-pending pre-checks → bridge → install →
//! unexpected-chain heal → pending-revocation heal → gateway
//! converge (image, container, sweeps, allowlist apply, log cap) →
//! policy verify → canon confirmations → announcements → gateway
//! verify + cleanup + ready lines. Every `Err` runs
//! [`EnsureUnwindTracker::run_failure_unwind`] — the EXIT-trap
//! replay (`ensure_exit_trap`, `:1958-1968`) — before rc 1, so no
//! `--restart=always` container this run started is left behind and
//! the pin-state disclosure always states what was proved.
//!
//! Chunk 1.6c's `allow`/`disallow` re-ensure tail and Chunk 1.6d's
//! `egresslock-start` invoke the same [`ensure_profile`] (D1),
//! passing their armed disallow lane in — the EGL-460-D2/D6 slots
//! below (the early flush step and the post-verification
//! confirmation) run exactly that lane. A plain ensure passes
//! `None`; every lane slot is a no-op then.

use std::ffi::OsStr;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use egl_model::compiler::{nft_chain_name, parse_gw_dns_nameservers, NFT_TABLE};
use egl_model::conf::ParsedConf;
use egl_model::diag::ExitCode;
use egl_model::net::Port;
use egl_model::nft::{canonicalize_nft_chain, extract_chain_pin_accepts_excluding_gateway_hop};
use egl_model::pins::{clear_pending_entry, PinKey, PinRecord};
use egl_model::policy::{DirectHost, ProfileConfig};
use egl_runtime::backend::RuntimeBackend;
use egl_runtime::bins::NetnsTool;
use egl_runtime::conntrack::{
    confirm_pending_revocations, flush_revoked_members, AcceptedBasis, ConntrackError,
    ConntrackScope,
};
use egl_runtime::containers::{ensure_anchor, ensure_gateway, ContainerEnsureOutcome};
use egl_runtime::context::{format_docs_hint, resolve_docs_base, IgnoredHookTracker, ScopePrefix};
use egl_runtime::firewall::{
    bridge_failure_lines, chain_exists_or_fail, check_pin_record_target, install_profile_policy,
    remove_unexpected_chains, resolve_profile_bridge_if, verify_profile_policy, FirewallError,
    SwapProgress,
};
use egl_runtime::gateway::{
    apply_gateway_allowlist, cap_gateway_logs, cleanup_gateway_config, parse_cleanup_grace,
    sweep_legacy_tmp_stages, sweep_stale_host_stages, verify_gateway, CleanupRequest,
    GatewayApplyProgress, GatewayApplyRequest,
};
use egl_runtime::hardening::{resolve_kit_image, KitImageKind};
use egl_runtime::kit::KitObjectNames;
use egl_runtime::network::{ensure_profile_network, NetworkEnsureOutcome, NetworkError};
use egl_runtime::unwind::{DisallowLane, EnsureUnwindTracker};
use egl_sys::fs::{atomic_write, AtomicWriteSpec};
use egl_sys::process::{engine_state_dir, AccountIdentity};

use super::common::{
    self, announce_refreshed_lines, apply_scope_hints, expected_table_chains, kit_test_mode,
    log_cap_line, netns_probe_step, read_allowlist_bytes, resolve_tool, verify_failure_lines,
    PendingScan,
};
use crate::preflight::EnvSource;
use crate::stdio::VerbBudgets;

/// The one writable-io error line (the engine's own top-level
/// rendering, inlined so the body can carry every failure as lines).
fn io_line(err: &io::Error) -> String {
    format!("Error: cannot write output: {err}")
}

/// The five `ensure_network` drift dies interpolate
/// `$(ensure_scope_prefix)` in front of their `podman network rm` hint
/// (`egresslock:1736-1763`); the runtime body is scope-less by design,
/// so the ensure caller inserts it here. `SubnetOverlap` and the
/// create/list failures carry no scope prefix in the frozen engine.
fn network_error_line(err: &NetworkError, scope: &ScopePrefix) -> String {
    let body = err.to_string();
    let body = match err {
        NetworkError::NotBridge { .. }
        | NetworkError::SubnetCount { .. }
        | NetworkError::SubnetMismatch { .. }
        | NetworkError::GatewayMismatch { .. }
        | NetworkError::Ipv6Enabled { .. } => body.replace(
            "\n  podman network rm ",
            &format!("\n  {scope}podman network rm "),
        ),
        _ => body,
    };
    format!("Error: {body}")
}

/// `revoke_pending_die_corrupt` parity (`egresslock:2925-2932`,
/// EGL-480-D5): the corrupt/unreadable record's four-line die — one
/// Bash `die` over an embedded newline, so only the first line
/// carries the `Error: ` prefix. Shared by the cmd_ensure entry check
/// (step 5) and the 1.6c lane's post-confirmation clear (step 11a).
fn revoke_pending_corrupt_lines(
    pending_path: &Path,
    name: &str,
    scope: &ScopePrefix,
) -> Vec<String> {
    vec![
        format!(
            "Error: the pending-revocation record ({}) for profile '{name}' is unreadable or \
             corrupt — refusing to continue (fail closed): a direct revocation may be \
             unfinished; inspect the record, finish or rule out the listed revocations:",
            pending_path.display()
        ),
        format!("run {scope}egresslock drop-unauthorized {name} PORT"),
        "then fix or remove the record and retry:".to_owned(),
        format!("run {scope}egresslock ensure {name}"),
    ]
}

/// An `ensure` preflight refusal: the frozen lines still to print and
/// the resolved `nft` path when resolution succeeded. A refusal is
/// always pre-swap, so the unwind's pin-state step never reads the
/// path; the proxy/host lane restore is filesystem-only.
struct EnsurePreflightRefusal {
    lines: Vec<String>,
    nft_bin: Option<PathBuf>,
}

/// The fail-closed preflight of the ensure path: the netns probe, the
/// `nft` tool resolution, and the probe-timeout parse. Every refusal
/// renders its exact frozen lines and answers
/// `Err(EnsurePreflightRefusal)`. Nothing has been started, but the
/// `allow`/`disallow` callers have already mutated their target, so
/// the caller still owes the EXIT-trap replay (EGL-700).
fn ensure_preflight<B: RuntimeBackend>(
    backend: &B,
    env: &dyn EnvSource,
    budgets: &VerbBudgets,
    stderr: &mut dyn Write,
) -> Result<PathBuf, EnsurePreflightRefusal> {
    // ARC-26-D3 (`egresslock:1502-1523`): the rootless-netns probe
    // runs FIRST — a broken netns (or a missing `podman`) gets the
    // `Do NOT reinstall the kit` diagnosis instead of a later
    // missing-`nft` report (EGL-698-D2).
    //
    // The probe bound is `VerbBudgets::netns_probe` (EGL-694 D2):
    // one fixed `5 s` source of truth for every probing verb. The
    // accidental `EGRESSLOCK_NETNS_PROBE_TIMEOUT` read is gone
    // (EGL-694 D1) — a set value now only triggers the census
    // unknown-name warning.
    match netns_probe_step(backend, budgets.netns_probe, stderr) {
        Ok(true) => {}
        // The frozen block (with its `Error: `) is already on stderr.
        Ok(false) => {
            return Err(EnsurePreflightRefusal {
                lines: Vec::new(),
                nft_bin: None,
            })
        }
        Err(err) => {
            return Err(EnsurePreflightRefusal {
                lines: vec![io_line(&err)],
                nft_bin: None,
            })
        }
    }
    // The `nft` binary (`nft_bin`, `:1358-1390`): resolved once per
    // run — the Rust seam hoists the frozen engine's lazy per-call
    // resolution to the start of the ensure body so the refusal
    // precedes every mutation (a recorded deviation: Bash reaches the
    // resolution only at the first netns nft call, after the anchor
    // started).
    match resolve_tool(NetnsTool::Nft, env) {
        Ok(nft_bin) => Ok(nft_bin),
        Err(err) => Err(EnsurePreflightRefusal {
            lines: vec![format!("Error: {err}")],
            nft_bin: None,
        }),
    }
}

/// `ensure_profile` — the EGL-91 order document (`cmd_ensure`
/// `egresslock:8311-8445`). Runs the whole single-profile ensure
/// state machine; on success `ExitCode::Ok` with the frozen
/// announce/ready lines on stdout. Every failure renders its exact
/// frozen lines, replays the EXIT-trap unwind, and answers
/// `ExitCode::FailClosed` (rc 1).
///
/// Shared by `egresslock ensure`, `egresslock ensure all`, and (from
/// their chunks) the `allow`/`disallow` re-ensure tail and
/// `egresslock-start` (D1) — the closing operator-obligations note
/// stays with the top-level dispatch, not here.
///
/// `force_gateway_restart` is the 1.6c proxy-lane tail
/// (`ensure_converge_gateway`'s `$replace_gw` xor the
/// `DISALLOW_PROXY` restart, `:10307`): a plain ensure passes
/// `false`. `lane` is the caller's armed disallow lane (host xor
/// proxy); the body runs its EGL-460/EGL-389 slots and — only on
/// failure — the unwind consumes it (`.take()`), so a successful
/// caller keeps its state for the post-ensure `removed:` gate.
#[allow(clippy::too_many_arguments)]
pub fn ensure_profile<B: RuntimeBackend>(
    backend: &B,
    env: &dyn EnvSource,
    account: &AccountIdentity,
    confdir: &Path,
    conf: &ParsedConf,
    replace_gateway: bool,
    force_gateway_restart: bool,
    mut lane: Option<DisallowLane<'_>>,
    budgets: &VerbBudgets,
    scope: &ScopePrefix,
    stderr: &mut dyn Write,
    stdout: &mut dyn Write,
) -> io::Result<ExitCode> {
    // EGL-700 D1: the tracker is armed BEFORE the preflight, matching
    // the frozen `ensure_exit_trap` (`:8336`). `allow`/`disallow` run
    // this function only after rewriting their target, so a preflight
    // refusal must still consume the lane and replay the trap — the
    // EGL-389 pre-image restore is the only thing that puts a
    // `disallow` rewrite back.
    let mut tracker = EnsureUnwindTracker::new();
    let nft_bin = match ensure_preflight(backend, env, budgets, stderr) {
        Ok(nft_bin) => nft_bin,
        Err(refusal) => {
            for line in refusal.lines {
                writeln!(stderr, "{line}")?;
            }
            // EGL-701 D1: the normal unwind owns the pre-image from
            // here; a signal must not race it to the backup rename.
            if let Some(lane) = lane.as_mut() {
                lane.disarm_signal_cleanup();
            }
            // Only the (silent) pre-swap pin-state step would read
            // this path; when `nft` itself did not resolve the
            // literal is never dereferenced.
            let unwind_bin = refusal.nft_bin.unwrap_or_else(|| PathBuf::from("nft"));
            for line in tracker.run_failure_unwind(
                backend,
                &unwind_bin,
                &conf.profile.name,
                scope,
                lane.take(),
            ) {
                writeln!(stderr, "{line}")?;
            }
            return Ok(ExitCode::FailClosed);
        }
    };
    match ensure_profile_body(
        backend,
        env,
        account,
        confdir,
        &conf.profile,
        replace_gateway,
        force_gateway_restart,
        &mut lane,
        budgets,
        scope,
        &nft_bin,
        &mut tracker,
        stderr,
        stdout,
    ) {
        Ok(()) => Ok(ExitCode::Ok),
        Err(lines) => {
            for line in lines {
                writeln!(stderr, "{line}")?;
            }
            // EGL-701 D1: the normal unwind owns the pre-image from
            // here; a signal must not race it to the backup rename.
            if let Some(lane) = lane.as_mut() {
                lane.disarm_signal_cleanup();
            }
            // The EXIT-trap replay (`ensure_exit_trap`): container
            // rollback, the lane disclosure slot, the pin-state
            // disclosure — never alters the rc.
            for line in tracker.run_failure_unwind(
                backend,
                &nft_bin,
                &conf.profile.name,
                scope,
                lane.take(),
            ) {
                writeln!(stderr, "{line}")?;
            }
            Ok(ExitCode::FailClosed)
        }
    }
}

/// The ensure body, step by step in the frozen order. `Err` carries
/// the pre-rendered failure lines (already including every `Error: `
/// prefix); the caller owns the unwind replay.
#[allow(clippy::too_many_arguments)]
fn ensure_profile_body<B: RuntimeBackend>(
    backend: &B,
    env: &dyn EnvSource,
    account: &AccountIdentity,
    confdir: &Path,
    profile: &ProfileConfig,
    replace_gateway: bool,
    force_gateway_restart: bool,
    lane: &mut Option<DisallowLane<'_>>,
    budgets: &VerbBudgets,
    scope: &ScopePrefix,
    nft_bin: &Path,
    tracker: &mut EnsureUnwindTracker,
    stderr: &mut dyn Write,
    stdout: &mut dyn Write,
) -> Result<(), Vec<String>> {
    let name = profile.name.as_str();
    let kit = KitObjectNames::for_profile(&profile.name);
    let net = kit.network_name();
    let aname = kit.anchor_name();
    let gwname = kit.gateway_name();
    let state_dir = engine_state_dir(&account.home);
    let pin_path = confdir.join(format!("{name}.pins"));
    let pending_path = confdir.join(format!("{name}.revoke-pending"));
    let confdir_display = confdir.display().to_string();
    let expected_chains = expected_table_chains(confdir);
    let mut hooks = IgnoredHookTracker::default();
    let test_mode = kit_test_mode(env);
    let conntrack_scope = ConntrackScope {
        profile: profile.name.clone(),
        subnet: profile.subnet,
        gateway_ip: profile.gateway.ip,
    };

    // (1) `ensure_network` (`:1713-1780`): create or bless the
    // profile network; the create is announced, the reuse is silent.
    match ensure_profile_network(backend, profile) {
        Ok(NetworkEnsureOutcome::Created {
            network, subnet, ..
        }) => {
            writeln!(stdout, "created network {network} ({subnet})")
                .map_err(|e| vec![io_line(&e)])?;
        }
        Ok(NetworkEnsureOutcome::ReusedExisting) => {}
        Err(err) => return Err(vec![network_error_line(&err, scope)]),
    }

    // (2) `ensure_anchor` (`:2300-2372`, EGL-91-D4): the anchor is
    // the rootless-netns HOLDER — start it before any nft write.
    let (anchor_image, warning) = resolve_kit_image(
        KitImageKind::Anchor,
        test_mode,
        env.lookup("EGRESSLOCK_ANCHOR_IMAGE").as_deref(),
        &mut hooks,
    )
    .map_err(|err| vec![format!("Error: {err}")])?;
    emit_warning(warning, stderr)?;
    match ensure_anchor(backend, profile, &anchor_image, &budgets.poll, |owned| {
        tracker.own_container(owned)
    }) {
        Ok(ContainerEnsureOutcome::StartedNew) => {
            writeln!(stdout, "started anchor {aname}").map_err(|e| vec![io_line(&e)])?;
        }
        Ok(ContainerEnsureOutcome::ReusedExisting) => {}
        Err(err) => return Err(vec![format!("Error: {err}")]),
    }

    // (3) `ensure_snapshot_pins` (`:7944-7956`, ARC-12-D2): the
    // pre-refresh pin snapshot — only when the chain exists (a
    // first ensure has nothing to announce). The Rust seam reads
    // the `.pins` witness record instead of re-deriving the live
    // chain's accepts (the record is the committed image of exactly
    // those accepts — one recorded simplification). EGL-695-D1: a
    // probe that cannot answer refuses here too, rather than reading
    // the chain as absent (the install re-probes and refuses anyway).
    let before_pins = if chain_exists_or_fail(
        backend,
        nft_bin,
        &nft_chain_name(&profile.name),
        &profile.name,
    )
    .map_err(|err| vec![format!("Error: {err}")])?
    {
        std::fs::read(&pin_path)
            .ok()
            .and_then(|bytes| PinRecord::parse_and_verify(&bytes, &profile.direct_rules).ok())
            .unwrap_or_default()
    } else {
        PinRecord::default()
    };

    // (4) EGL-391-D5: refuse a non-writable witness target BEFORE
    // the atomic apply — the firewall must stay untouched when the
    // record cannot be committed (Bash order `:8362-8363`; the
    // install re-checks internally, harmless).
    check_pin_record_target(&profile.name, &pin_path, !profile.direct_rules.is_empty()).map_err(
        |err: FirewallError| match err.pin_target_lane_line() {
            Some(line) if lane.is_some() => vec![format!("Error: {line}")],
            _ => vec![format!(
                "Error: {}",
                apply_scope_hints(&err.to_string(), scope)
            )],
        },
    )?;
    // (5) EGL-480-D2: a corrupt/unreadable pending-revocation record
    // refuses this run named, before the atomic apply. Absent/empty
    // is the ordinary shape (the Bash `:2925-2932` four-line die).
    if matches!(
        common::scan_revoke_pending_file(&pending_path),
        PendingScan::Corrupt
    ) {
        return Err(revoke_pending_corrupt_lines(&pending_path, name, scope));
    }

    // (6) EGL-141-D1: resolve the bridge live, immediately before
    // the install (the Bash resolves inside `install_policy`'s
    // `compiled_rules`, after the two pre-checks — same observable
    // order).
    let bridge = match resolve_profile_bridge_if(backend, &profile.name) {
        Ok(bridge) => bridge,
        Err(err) => {
            return Err(
                match bridge_failure_lines(&profile.name, scope.as_str(), &err) {
                    Some([first, second]) => vec![first, second],
                    None => vec![
                        format!("Error: {err}"),
                        format!(
                            "Error: policy emit aborted for profile '{name}' (bridge interface \
                         unresolved, fail closed) — next action: run {scope}egresslock ensure \
                         {name}"
                        ),
                    ],
                },
            );
        }
    };

    // (7) `install_policy` + `write_pin_record` (`:4550-4684`,
    // EGL-391-D4): the EGL-481 expected-chain set feeds the verify
    // and the unexpected-chain heal below. A failed install may have
    // already swapped the ruleset — its `progress()` classifies the
    // window so the unwind discloses the uncommitted pin state
    // (`FirewallError::is_post_swap`, the EXIT-trap parity).
    // EGL-685 F15 seam delta (Chunk 1.8 parity suite): this step
    // commits the pin record FUSED with the install, so a failed
    // step-8 chain heal does NOT print the frozen `EGL-391-D3`
    // "applied new firewall rules … but did not update the pin
    // record" disclosure (Bash runs `write_pin_record` only after
    // the heal, `egresslock:8411-8422`); no enforcement delta — the
    // record matches the just-installed ruleset.
    let installed =
        match install_profile_policy(backend, nft_bin, profile, &bridge, &pin_path, |var| {
            env.lookup(var)
        }) {
            Ok(installed) => installed,
            Err(err) => {
                tracker.record_swap_progress(err.progress());
                // EGL-305/460: the atomic `-f` swap may already have
                // committed when a readback/witness failure exits —
                // the armed direct lane moves to its post-swap rung
                // (`ENSURE_POLICY_SWAPPED=1`), so the unwind discloses
                // the half-done state instead of restoring the conf.
                if err.progress() != SwapProgress::PreSwap {
                    if let Some(DisallowLane::Host(host)) = &mut *lane {
                        host.mark_swapped();
                    }
                }
                let mut lines = vec![format!("Error: {err}")];
                // EGL-365-D14: a resolve failure gets the state-aware
                // recovery hint every time (ensure is not paste-safe).
                if let FirewallError::UnresolvedHost { host } = &err {
                    lines.extend(allow_host_resolve_hint_lines(
                        backend, nft_bin, confdir, profile, host,
                    ));
                }
                return Err(lines);
            }
        };
    for note in &installed.notes {
        writeln!(stderr, "{note}").map_err(|e| vec![io_line(&e)])?;
    }
    tracker.record_swap_progress(installed.progress);
    // The swap committed (`:8410` `install_policy` sets the flag on
    // the atomic accept) — the armed direct lane leaves the
    // pre-swap restore window for good.
    if let Some(DisallowLane::Host(host)) = &mut *lane {
        host.mark_swapped();
    }
    let resolved_pins = installed.resolved_pins;

    // (8) `ensure_remove_unexpected_chains` (`:4970-5006`, EGL-481):
    // drop leftover/foreign chains the confdir no longer defines,
    // each removal named; a failed removal exits 1 without stacking
    // a generic die (the caller's unwind still replays).
    let removal = remove_unexpected_chains(backend, nft_bin, &confdir_display, &expected_chains);
    for note in &removal.notes {
        writeln!(stderr, "{note}").map_err(|e| vec![io_line(&e)])?;
    }
    if !removal.all_removed {
        return Err(Vec::new());
    }

    // (9) EGL-460-D2: the armed lane's early flush slot
    // (`disallow_flush_revoked_flows`, `:8106-8123`) — after the nft
    // swap and the (fused) pin write, before the gateway apply, so
    // the revoked flows' termination stays off the gateway
    // publish/reload window. The scope (`pin_ips`) was captured by
    // the caller BEFORE the conf delete — the revoked rule is gone
    // from the chain and the record was just rewritten, so it cannot
    // be recomputed here. No armed lane -> the slot is a no-op.
    if let Some(DisallowLane::Host(host)) = &mut *lane {
        // EGL-460-D5: from here until the flush proves clean, a
        // failure is disclose-only — the unwind's container cleanup
        // skips. The window is closed ONLY on the clean return (the
        // Bash died with FLUSH_STEP=1).
        tracker.enter_direct_flush_step();
        let conntrack_bin = match resolve_tool(NetnsTool::Conntrack, env) {
            Ok(bin) => bin,
            Err(err) => {
                // Still inside the window: the unwind must skip the
                // cleanup (the swap already committed).
                return Err(vec![format!("Error: {err}")]);
            }
        };
        let mut warnings: Vec<String> = Vec::new();
        let flush = flush_revoked_members(
            backend,
            &conntrack_bin,
            nft_bin,
            &conntrack_scope,
            host.pin_key().port,
            host.pin_ips(),
            &AcceptedBasis::LiveChain,
            &mut warnings,
        );
        for warning in &warnings {
            writeln!(stderr, "{warning}").map_err(|e| vec![io_line(&e)])?;
        }
        match flush {
            Ok(()) => {
                tracker.exit_direct_flush_step();
                host.mark_flush_proven();
            }
            // The window stays open: the Bash exited through set -e
            // before FLUSH_PROVEN was set, the trap read FLUSH_STEP=1
            // and skipped the cleanup.
            Err(err) => return Err(vec![format!("Error: {err}")]),
        }
    }

    // (9a) `ensure_heal_pending_revocations` (`:8137-8154`,
    // EGL-480-D3): finish any recorded revocation this run does not
    // own, LIVE basis, without clearing yet. The armed run's own
    // `host|port` key is skipped — its flush above covered the
    // unioned set, so the post-swap chain-read ordinal stays put.
    // The conntrack tool is resolved lazily — only a present record
    // needs it.
    let heal_skip = if let Some(DisallowLane::Host(host)) = &mut *lane {
        Some(host.pin_key())
    } else {
        None
    };
    if let PendingScan::Present(record) = common::scan_revoke_pending_file(&pending_path) {
        let conntrack_bin =
            resolve_tool(NetnsTool::Conntrack, env).map_err(|err| vec![format!("Error: {err}")])?;
        let mut warnings: Vec<String> = Vec::new();
        let flush = (|| {
            for entry in record.entries() {
                if Some(&entry.key) == heal_skip.as_ref() {
                    continue;
                }
                flush_revoked_members(
                    backend,
                    &conntrack_bin,
                    nft_bin,
                    &conntrack_scope,
                    entry.key.port,
                    &entry.ips,
                    &AcceptedBasis::LiveChain,
                    &mut warnings,
                )?;
            }
            Ok::<(), ConntrackError>(())
        })();
        for warning in &warnings {
            writeln!(stderr, "{warning}").map_err(|e| vec![io_line(&e)])?;
        }
        flush.map_err(|err| vec![format!("Error: {err}")])?;
    }

    // (10) `ensure_converge_gateway` (`:7958-7969`).
    let (gateway_image, warning) = resolve_kit_image(
        KitImageKind::Gateway,
        test_mode,
        env.lookup("EGRESSLOCK_GW_IMAGE").as_deref(),
        &mut hooks,
    )
    .map_err(|err| vec![format!("Error: {err}")])?;
    emit_warning(warning, stderr)?;
    match ensure_gateway(
        backend,
        profile,
        &gateway_image,
        replace_gateway,
        &budgets.poll,
        |owned| tracker.own_container(owned),
        // EGL-681 F1: the replace notice reaches the operator BEFORE
        // the removal — even when start/health/caps later fails.
        |notice| {
            let _ = writeln!(stderr, "{notice}");
        },
    ) {
        Ok(_) => {}
        Err(err) => return Err(vec![format!("Error: {err}")]),
    }
    // The gw-stage sweeps (the Rust rewrite's EGL-682/EGL-664
    // pre-apply heal): a killed run's crashed stage is reaped before
    // this run stages its own. The grace parses silently here —
    // cleanup prints the grace warning once itself.
    let (grace, _) = parse_cleanup_grace(env.lookup("EGRESSLOCK_GW_CLEANUP_GRACE").as_deref());
    let now_epoch = unix_now();
    let stage_report = sweep_stale_host_stages(&state_dir, grace, now_epoch);
    if let Some(line) = stage_report.to_warning_line(&state_dir.display().to_string()) {
        writeln!(stderr, "{line}").map_err(|e| vec![io_line(&e)])?;
    }
    let legacy_report = sweep_legacy_tmp_stages(Path::new("/tmp"), grace, now_epoch, env.euid());
    if let Some(line) = legacy_report.to_warning_line("/tmp") {
        writeln!(stderr, "{line}").map_err(|e| vec![io_line(&e)])?;
    }
    // `gw_apply_allowlist` (`:6662-7271`): read + scan + apply.
    let allowlist_bytes = read_allowlist_bytes(confdir, profile).map_err(|line| vec![line])?;
    let allowlist_src_display = confdir
        .join(&profile.gateway.allowlist_filename)
        .display()
        .to_string();
    let gw_dns_raw = env
        .lookup("GW_DNS_NAMESERVERS")
        .map(|value| value.to_string_lossy().into_owned());
    let gw_dns = parse_gw_dns_nameservers(gw_dns_raw.as_deref())
        .map_err(|err| vec![format!("Error: {err}")])?;
    let request = GatewayApplyRequest {
        profile,
        allowlist_bytes: &allowlist_bytes,
        allowlist_src_display: &allowlist_src_display,
        gw_dns: &gw_dns,
        // A plain ensure never restarts for revocation; 1.6c's proxy
        // `disallow` passes `true` (the surviving-session warning's
        // counterpart — the operator chose to sever, not reload).
        force_restart: force_gateway_restart,
        state_dir: &state_dir,
    };
    let bound =
        match apply_gateway_allowlist(backend, &request, &budgets.gateway_apply, scope, |gw| {
            tracker.own_container(gw)
        }) {
            Ok(outcome) => {
                // EGL-389/394 (`GW_APPLY_ACTIVE=1`): the armed proxy
                // lane records the committed+activated rung FIRST, so
                // neither a later failure's disclosure nor a signal
                // between here and the note lines restores the source.
                if let Some(DisallowLane::Proxy(proxy)) = &mut *lane {
                    proxy.record_apply_progress(GatewayApplyProgress::Activated);
                }
                for note in &outcome.notes_and_warnings {
                    writeln!(stderr, "{note}").map_err(|e| vec![io_line(&e)])?;
                }
                outcome.bound
            }
            Err(err) => {
                // The `GW_APPLY_*` triple the EXIT disclosure selects
                // on (`:10310-10312`): the error's own progress class
                // (PreCommit restores; PublicationUnknown never does).
                if let Some(DisallowLane::Proxy(proxy)) = &mut *lane {
                    proxy.record_apply_progress(err.progress);
                }
                // A replayed generation line carries its own `Error: `
                // (the frozen `die` already printed it verbatim); the
                // generic kinds need the caller-owned prefix.
                let line = err.to_string();
                return Err(vec![if line.starts_with("Error: ") {
                    line
                } else {
                    format!("Error: {line}")
                }]);
            }
        };

    // `gw_log_cap` (`:7537-7560`, ARC-32-D1): the ensure path holds
    // the EXCLUSIVE engine lock — the cap runs unconditionally; the
    // `log-cap.lock` mutex only serializes shared verify holders.
    // Only an invalid `EGRESSLOCK_GW_LOG_MAX_BYTES` fails the run.
    match cap_gateway_logs(
        backend,
        gwname,
        env.lookup("EGRESSLOCK_GW_LOG_MAX_BYTES").as_deref(),
        &budgets.log_cap,
    ) {
        Ok(lines) => {
            for line in lines {
                writeln!(stderr, "{line}").map_err(|e| vec![io_line(&e)])?;
            }
        }
        Err(err) => return Err(vec![log_cap_line(&err)]),
    }

    // (11) `verify_policy` (`:8433`): the policy-verify die stays at
    // aggregator scope (never claim success on an unverified
    // policy). The step's own lines print first (its Display carries
    // the `verify: ` frame; the hard-probe refusal carries `Error: `).
    let verified = match verify_profile_policy(
        backend,
        nft_bin,
        profile,
        Some(&bridge),
        &pin_path,
        &expected_chains,
        &confdir_display,
    ) {
        Ok(verified) => verified,
        Err(failure) => {
            let mut lines = verify_failure_lines(&failure, scope);
            lines.push(format!(
                "Error: policy verification failed for profile '{name}' (fail closed)"
            ));
            return Err(lines);
        }
    };
    // EGL-460-D6 (`DISALLOW_HOST_POLICY_VERIFIED=1`, `:8430`): the
    // policy is verified — record the armed lane's ladder rung
    // before the confirmation runs against the proved listing.
    if let Some(DisallowLane::Host(host)) = &mut *lane {
        host.mark_policy_verified();
    }

    // (11a) EGL-460-D6: the armed lane's post-verification
    // confirmation (`disallow_confirm_revoked_flows`,
    // `:8160-8183`) — it consumes the canonical listing
    // verify_profile_chain already compared and proved (no fresh
    // live chain read; a second read would be another unproved
    // input and would move the post-swap ordinal pin) and re-flushes
    // the members/port rows the verified ruleset no longer accepts.
    // Only its clean return sets the kill-proven rung — `removed:`
    // stays gated and the disclosure stays truthful on a later
    // clear failure. No flush-step window here: D5's cleanup skip is
    // early-step-only, so a confirmation failure keeps today's
    // cleanup.
    if let Some(DisallowLane::Host(host)) = &mut *lane {
        let conntrack_bin =
            resolve_tool(NetnsTool::Conntrack, env).map_err(|err| vec![format!("Error: {err}")])?;
        let mut warnings: Vec<String> = Vec::new();
        let confirm = flush_revoked_members(
            backend,
            &conntrack_bin,
            nft_bin,
            &conntrack_scope,
            host.pin_key().port,
            host.pin_ips(),
            &AcceptedBasis::ProvedCanonical(verified.proved_canonical_chain.clone()),
            &mut warnings,
        );
        for warning in &warnings {
            writeln!(stderr, "{warning}").map_err(|e| vec![io_line(&e)])?;
        }
        // The die fires BEFORE the kill-proven flag — the
        // disclosure then names the verified-but-unconfirmed state.
        confirm.map_err(|err| vec![format!("Error: {err}")])?;
        host.mark_kill_proven();
        // `revoke_pending_clear_entry` parity (`:3092-3120`): the
        // CLI-owned clear of THIS run's armed key (the runtime
        // helper below clears only the non-armed entries). Absent is
        // the no-op; corrupt dies the same four-line die as the
        // step-5 entry check; a failed clear dies named with the
        // rung already recorded — the entry stays for the next
        // ensure to retry.
        match common::scan_revoke_pending_file(&pending_path) {
            PendingScan::Absent => {}
            PendingScan::Corrupt => {
                return Err(revoke_pending_corrupt_lines(&pending_path, name, scope));
            }
            PendingScan::Present(record) => {
                let key = host.pin_key();
                let (was_present, rest) = clear_pending_entry(&record, &key);
                if was_present {
                    let clear_fail = || {
                        vec![format!(
                            "Error: cannot clear the finished revocation from the \
                             pending-revocation record ({}) for profile '{name}': the \
                             connections were proven ended, but the record could not be \
                             updated — retry later {scope}egresslock ensure {name}",
                            pending_path.display()
                        )]
                    };
                    match rest {
                        Some(rest) => {
                            atomic_write(
                                &AtomicWriteSpec {
                                    path: pending_path.clone(),
                                    dir_sync: true,
                                    mode: 0o600,
                                },
                                &rest.to_bytes(),
                            )
                            .map_err(|_| clear_fail())?;
                        }
                        None => {
                            std::fs::remove_file(&pending_path).map_err(|_| clear_fail())?;
                        }
                    }
                }
            }
        }
    }

    // (11b) `ensure_confirm_pending_revocations` (`:8194-8212`,
    // EGL-480-D3): clear the remaining recorded revocations only
    // after their canon-based confirmation returned clean (the
    // runtime helper owns the scan + flush + clear + no-op). The
    // armed run's own key is skipped — its confirmation above owned
    // the unioned set and its clear already landed.
    if let PendingScan::Present(_) = common::scan_revoke_pending_file(&pending_path) {
        let conntrack_bin =
            resolve_tool(NetnsTool::Conntrack, env).map_err(|err| vec![format!("Error: {err}")])?;
        let skip = if let Some(DisallowLane::Host(host)) = &mut *lane {
            Some(host.pin_key())
        } else {
            None
        };
        let mut warnings: Vec<String> = Vec::new();
        let confirmed = confirm_pending_revocations(
            backend,
            &conntrack_bin,
            nft_bin,
            &pending_path,
            &conntrack_scope,
            skip.as_ref(),
            &verified.proved_canonical_chain,
            &mut warnings,
        );
        for warning in &warnings {
            writeln!(stderr, "{warning}").map_err(|e| vec![io_line(&e)])?;
        }
        confirmed.map_err(|err| vec![format!("Error: {err}")])?;
    }

    // (12) `ensure_announce_refreshed` (`:7971-7991`): healed DNS
    // drift, one line per host, stdout.
    for line in announce_refreshed_lines(&before_pins, &resolved_pins) {
        writeln!(stdout, "{line}").map_err(|e| vec![io_line(&e)])?;
    }

    // (13) `ensure_finalize` (`:7993-8018`).
    if let Err(err) = verify_gateway(backend, profile, Some(&bound), scope) {
        let mut lines = err
            .to_string()
            .split('\n')
            .map(str::to_owned)
            .collect::<Vec<_>>();
        lines.push(format!(
            "Error: gateway verification failed for profile '{name}' (fail closed)"
        ));
        return Err(lines);
    }
    // EGL-460-F5: the gateway half of the run's proof — a later
    // failure must state "gateway verified", not claim it never ran.
    tracker.mark_gateway_verified();
    // EGL-395: reference-driven cleanup only after verification
    // proved the deployed set; never changes the rc.
    let cleanup_lines = cleanup_gateway_config(
        backend,
        &CleanupRequest {
            gwname,
            cfgdir: bound.layout.as_cfgdir(),
            expected_generation: &bound.generation_sha256,
            profile: name,
            grace_env: env.lookup("EGRESSLOCK_GW_CLEANUP_GRACE").as_deref(),
            state_dir: &state_dir,
            now_epoch,
        },
        scope,
    );
    for line in cleanup_lines {
        writeln!(stderr, "{line}").map_err(|e| vec![io_line(&e)])?;
    }
    writeln!(
        stdout,
        "gateway '{gwname}' ready (allowlist applied, health verified)"
    )
    .map_err(|e| vec![io_line(&e)])?;
    writeln!(
        stdout,
        "profile '{name}' ready (network {net}, policy verified)"
    )
    .map_err(|e| vec![io_line(&e)])?;
    Ok(())
}

/// `cmd_ensure_all` (`egresslock:8224-8309`, EGL-563-D4 / EGL-584):
/// the `ensure all` fan-out — the `--yes`/TTY gate when more than
/// one profile is loaded, the per-profile run in conf order (the
/// first failure exits this run, nothing rolls back, no later
/// profile runs), and the success bookend on stdout.
#[allow(clippy::too_many_arguments)]
pub fn cmd_ensure_all<B: RuntimeBackend>(
    backend: &B,
    env: &dyn EnvSource,
    account: &AccountIdentity,
    confdir: &Path,
    confs: &[ParsedConf],
    replace_gateway: bool,
    yes: bool,
    stdin: &mut dyn crate::stdio::StdinSource,
    budgets: &VerbBudgets,
    scope: &ScopePrefix,
    stderr: &mut dyn Write,
    stdout: &mut dyn Write,
) -> io::Result<ExitCode> {
    let n = confs.len();
    // EGL-584: the gate runs after the load and before the first
    // ensure call, so a refusal changes nothing.
    if n > 1 && !yes {
        if stdin.is_terminal() {
            write!(
                stderr,
                "ensure all will ensure every profile listed above; continue? [y/N] "
            )?;
            let answer = stdin.read_line();
            if !matches!(answer.as_deref(), Some("y") | Some("Y")) {
                return ensure_all_refused(replace_gateway, n, scope, stderr);
            }
        } else {
            return ensure_all_refused(replace_gateway, n, scope, stderr);
        }
    }
    // A plain call keeps the first-failure abort authoritative: no
    // later profile runs, nothing rolls back, and the success
    // bookend is not printed.
    for conf in confs {
        let code = ensure_profile(
            backend,
            env,
            account,
            confdir,
            conf,
            replace_gateway,
            // The fan-out never arms a lane nor forces the gateway
            // restart (1.6c's tail owns both).
            false,
            None,
            budgets,
            scope,
            stderr,
            stdout,
        )?;
        if code != ExitCode::Ok {
            return Ok(code);
        }
    }
    if n == 1 {
        writeln!(stdout, "ensure all: 1 profile ensured")?;
    } else {
        writeln!(stdout, "ensure all: {n} profiles ensured")?;
    }
    Ok(ExitCode::Ok)
}

/// The `ensure all` refusal (`:8295-8302`): rc 1, replace-aware
/// recovery hint, stderr.
fn ensure_all_refused(
    replace_gateway: bool,
    n: usize,
    scope: &ScopePrefix,
    stderr: &mut dyn Write,
) -> io::Result<ExitCode> {
    let rerun = if replace_gateway {
        format!("{scope}egresslock ensure --replace-gateway all --yes")
    } else {
        format!("{scope}egresslock ensure all --yes")
    };
    writeln!(
        stderr,
        "Error: ensure all refused: nothing was changed; {n} profiles would be ensured and no \
         confirmation was given. Re-run {rerun}"
    )?;
    Ok(ExitCode::FailClosed)
}

/// The top-level closing note (`egresslock:13217`, EGL-415): one
/// standing pointer to the operator-owned launch obligations, after
/// a SUCCESSFUL explicit `ensure` / `ensure all` only (the internal
/// re-ensure callers never reach it). The frozen `docs_hint` resolves
/// the base through `docs_base`, whose out-of-test-mode
/// `EGRESSLOCK_SHARE` branch warns before falling back to the
/// production base (EGL-491 D1) — the warning prints before the note.
pub fn operator_obligations_note(
    kit_dir: &Path,
    env: &dyn EnvSource,
    stderr: &mut dyn Write,
) -> io::Result<()> {
    let (docs_base, discarded) = resolve_docs_base(
        if kit_dir.as_os_str().is_empty() {
            None
        } else {
            Some(kit_dir)
        },
        kit_test_mode(env),
        env.lookup("EGRESSLOCK_SHARE").as_deref(),
        &mut IgnoredHookTracker::default(),
    );
    if let Some(warning) = discarded {
        writeln!(stderr, "{warning}")?;
    }
    writeln!(
        stderr,
        "note: egresslock protects the policy, not the workload's launch settings — before \
         starting a workload, review {}",
        format_docs_hint(
            docs_base.as_deref(),
            "reference/operator-obligations.md",
            "the operator obligations checklist"
        )
    )
}

/// One EGL-491 discard warning (the kit-image overrides), stderr.
fn emit_warning(warning: Option<String>, stderr: &mut dyn Write) -> Result<(), Vec<String>> {
    if let Some(warning) = warning {
        writeln!(stderr, "{warning}").map_err(|e| vec![io_line(&e)])?;
    }
    Ok(())
}

/// `date +%s` parity — the sweep/cleanup `now`, saturating at 0.
fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_secs())
        .unwrap_or(0)
}

/// The EGL-365-D14 three-state proof behind the resolve-failure hint
/// (`direct_pin_state` parity, `egresslock:4185-4260`).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum ResolveHintState {
    /// No record key and no live accept on the port: the rule never
    /// reached the firewall, so deleting the conf line is safe.
    NeverInstalled,
    /// The record key exists and the whole record matches the live
    /// chain — the running firewall still allows the rule.
    Installed,
    /// Anything unproved (missing/corrupt record, unreadable chain,
    /// unexplained accept): never claim absent flows.
    Unknown,
}

/// `direct_pin_state` (`egresslock:4185-4260`): read the pin record and
/// the live profile chain, then prove the never-installed / installed
/// split exactly as `disallow --direct` would demand. Read-only.
fn resolve_hint_state<B: RuntimeBackend>(
    backend: &B,
    nft_bin: &Path,
    confdir: &Path,
    profile: &ProfileConfig,
    host: &DirectHost,
    port: Port,
) -> ResolveHintState {
    let name = profile.name.as_str();
    let pin_path = confdir.join(format!("{name}.pins"));
    let record = match std::fs::symlink_metadata(&pin_path) {
        Err(_) => None,
        Ok(meta) if meta.file_type().is_symlink() || !meta.file_type().is_file() => {
            return ResolveHintState::Unknown;
        }
        Ok(_) => match std::fs::read(&pin_path) {
            Ok(bytes) => match PinRecord::parse_and_verify(&bytes, &profile.direct_rules) {
                Ok(record) => Some(record),
                Err(_) => return ResolveHintState::Unknown,
            },
            Err(_) => return ResolveHintState::Unknown,
        },
    };
    let key = PinKey {
        host: host.clone(),
        port,
    };
    let key_present = record.as_ref().is_some_and(|r| r.get(&key).is_some());
    let chain = nft_chain_name(&profile.name);
    let chain_argv = [
        nft_bin.as_os_str(),
        OsStr::new("list"),
        OsStr::new("chain"),
        OsStr::new("inet"),
        OsStr::new(NFT_TABLE),
        OsStr::new(&chain),
    ];
    let raw = match backend.unshare_netns(&chain_argv, None) {
        Ok(out) if out.is_success() => String::from_utf8_lossy(&out.stdout).into_owned(),
        _ => return ResolveHintState::Unknown,
    };
    if raw.trim().is_empty() {
        return ResolveHintState::Unknown;
    }
    let actual = canonicalize_nft_chain(&raw);
    let accepts = extract_chain_pin_accepts_excluding_gateway_hop(
        &actual,
        profile.subnet,
        profile.gateway.ip,
        profile.gateway.port,
    );
    if !key_present {
        return if accepts.iter().any(|(_, p)| *p == port) {
            ResolveHintState::Unknown
        } else {
            ResolveHintState::NeverInstalled
        };
    }
    let Some(record) = record else {
        return ResolveHintState::Unknown;
    };
    let mut want: Vec<(Port, egl_model::net::StrictIpv4)> = Vec::new();
    for rule in &profile.direct_rules {
        let Some(set) = record.get(&PinKey {
            host: rule.host.clone(),
            port: rule.port,
        }) else {
            return ResolveHintState::Unknown;
        };
        for ip in set {
            want.push((rule.port, *ip));
        }
    }
    if want.len() != accepts.len() {
        return ResolveHintState::Unknown;
    }
    for (got, expected) in accepts.iter().zip(want.iter()) {
        if got.0 != expected.1 || got.1 != expected.0 {
            return ResolveHintState::Unknown;
        }
    }
    ResolveHintState::Installed
}

/// The raw `rule allow-host` directive exactly as the conf file spells
/// it (`conf_allow_host_raw_line` parity, `egresslock:4235-4260`):
/// leading indentation and a trailing comment dropped, the canonical
/// host:port matched numerically. `None` when no line matches.
fn raw_allow_host_line(
    conf: &Path,
    profile: &str,
    host: &DirectHost,
    port: Port,
) -> Option<String> {
    let text = std::fs::read_to_string(conf).ok()?;
    let target = host.to_string();
    let mut in_block = false;
    for raw in text.lines() {
        let Some(before_comment) = raw.split('#').next() else {
            continue;
        };
        let line = before_comment.trim();
        if let Some(rest) = line.strip_prefix("profile ") {
            in_block = rest.split_whitespace().next() == Some(profile);
            continue;
        }
        if !in_block {
            continue;
        }
        let Some(hp) = line.strip_prefix("rule allow-host ") else {
            continue;
        };
        let hp = hp.trim();
        if hp.split_whitespace().count() != 1 {
            continue;
        }
        let Some((h, p)) = hp.rsplit_once(':') else {
            continue;
        };
        let Ok(parsed_port) = p.parse::<Port>() else {
            continue;
        };
        if h == target && parsed_port == port {
            return Some(line.to_owned());
        }
    }
    None
}

/// The EGL-365-D14 resolve-failure hints (`allow_host_resolve_hint`,
/// `egresslock:4262-4290`): exactly one three-state branch; every
/// printed command is runnable as spelled.
fn allow_host_resolve_hint_lines<B: RuntimeBackend>(
    backend: &B,
    nft_bin: &Path,
    confdir: &Path,
    profile: &ProfileConfig,
    host: &DirectHost,
) -> Vec<String> {
    let Some(rule) = profile.direct_rules.iter().find(|rule| rule.host == *host) else {
        return Vec::new();
    };
    let name = profile.name.as_str();
    let port = rule.port;
    let conf = confdir.join(format!("{name}.conf"));
    let conf_display = conf.display().to_string();
    match resolve_hint_state(backend, nft_bin, confdir, profile, host, port) {
        ResolveHintState::NeverInstalled => {
            let rule_ref = match raw_allow_host_line(&conf, name, host, port) {
                Some(line) => format!("delete the line '{line}' from {conf_display}"),
                None => format!(
                    "delete the 'rule allow-host' line for {host}:{port} from {conf_display}"
                ),
            };
            vec![
                format!(
                    "hint: this rule is in {conf_display} but was not installed — no live \
                     flows were opened; {rule_ref}"
                ),
                format!(
                    "hint: after that line is gone, for a same-host HTTP(S) service use: \
                     egresslock allow {name} {host}:{port}"
                ),
                format!(
                    "hint: after that line is gone, for a same-host non-HTTP service use: \
                     egresslock allow {name} 169.254.1.2:{port} --direct"
                ),
            ]
        }
        ResolveHintState::Installed => vec![format!(
            "hint: this rule was installed before the resolve failure; the running firewall \
             still allows it — remove it and end its flows with: egresslock disallow {name} \
             {host}:{port} --direct"
        )],
        ResolveHintState::Unknown => vec![
            "hint: the name did not resolve. Whether a firewall grant for this host:port is \
             live is not proved."
                .to_owned(),
            format!("hint: inspect: egresslock verify {name}"),
            "hint: do not delete the conf line and re-ensure — that can drop a live grant \
             without ending its flows. Do not run disallow --direct unless verify shows a \
             matching pin record."
                .to_owned(),
        ],
    }
}
