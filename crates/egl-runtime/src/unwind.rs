//! # Partial-failure unwind & disclosure state machines (EGL-682 P3, D3)
//!
//! The frozen engine coordinates every failure-path recovery with 57
//! global shell assignments (`GW_APPLY_*`, `DISALLOW_HOST_*`,
//! `DISALLOW_PROXY_*`, `ENSURE_*`, EGL-504) read from `set +e` EXIT
//! traps. This module replaces that ladder with three explicit state
//! machines (`egresslock:1910-2292`, `OPERATOR_STATE_MAP.md` parity):
//!
//! - [`EnsureUnwindTracker`] — the `cmd_ensure` trap state
//!   (`ENSURE_OWNED` / `ENSURE_REMOVED` /
//!   `ENSURE_POLICY_SWAPPED`/`ENSURE_PIN_COMMITTED` /
//!   `ENSURE_GATEWAY_VERIFIED` / `DISALLOW_HOST_FLUSH_STEP`), whose
//!   [`EnsureUnwindTracker::run_failure_unwind`] replays the exact
//!   `ensure_exit_trap` order: `ensure_cleanup` (`:1922-1956`,
//!   EGL-217/EGL-460-D5/EGL-318) → the one armed lane disclosure
//!   (`disallow_host_failure_disclose` `:2028-2102` /
//!   `disallow_proxy_failure_disclose` `:2186-2292`) →
//!   `ensure_pin_state_disclose` (`:1979-2012`, EGL-391-D3).
//! - [`DisallowHostState`] — the direct lane (`EGL-305`/`EGL-460`/
//!   `EGL-480`): `PreDelete` → `DeletedPreSwap` → the four post-swap
//!   rungs → `Completed`, with the in-memory pre-delete conf
//!   preimage and the `.revoke-pending` rewind token.
//! - [`DisallowProxyState`] — the proxy lane (`EGL-389`/`EGL-394`/
//!   `EGL-395`): the `HardLinkBackup` pre-image plus the gateway
//!   apply progress, selecting S-P1..S-P5 on the ternary container
//!   observers.
//!
//! Entry contract: `run_failure_unwind` is the FAILURE path only —
//! the frozen trap also fires on success, where every body no-ops on
//! `rc == 0`; the Rust caller simply does not call it on success.
//! Nothing here panics, alters an exit code, or dies: every step is
//! best-effort and state-true, exactly like the `set +e` trap bodies
//! it replaces. Multi-line frozen `echo` bodies stay one
//! `Vec<String>` entry with embedded `\n` (one entry per `echo`).
//!
//! Deliberate deltas (no shipped surface, all in-crate):
//! - the `cleanup: removal failed:` detail is the typed
//!   [`RuntimeError`](crate::backend::RuntimeError) wording
//!   (the Bash line embeds `rt_rm_retry`'s combined output);
//! - the S1 conf restore is one same-directory `atomic_write` of the
//!   byte-exact in-memory preimage (the Bash `conf_restore_allow_host`
//!   `mktemp`+`cp`+`load_config`+`mv` chain re-validates a copy; the
//!   in-memory bytes are the already-valid pre-delete conf).

use std::fs;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::time::Duration;

use egl_model::compiler::nft_chain_name;
use egl_model::net::{Port, StrictIpv4};
use egl_model::pins::{
    unwind_pending_entry, PinKey, RevokePendingRecord, RevokePendingScan, RevokeUnwindToken,
};
use egl_model::policy::{DirectHost, ProfileName};
use egl_sys::fs::{atomic_write, AtomicWriteSpec, FsError, HardLinkBackup};
use egl_sys::signal::SignalCleanup;

use crate::backend::RuntimeBackend;
use crate::context::ScopePrefix;
use crate::firewall::{probe_chain, ChainProbe, SwapProgress};
use crate::gateway::{failure_detail, GatewayApplyProgress};
use crate::kit::KitObjectNames;

// --- the ternary container observers (EGL-389-D7 / EGL-391-D3) ---------

/// `running | not-running | unknown` — the disclosure-grade liveness
/// answer (`ensure_pin_holder_observe` / `disallow_proxy_gw_observe`
/// parity, `egresslock:1785-1794`, `:2144-2153`).
///
/// A failed `podman ps` is [`ContainerLiveness::Unknown`], never a
/// "not running" string: the engine-wide boolean observers keep their
/// own contract; a failure disclosure must not claim a proven state.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum ContainerLiveness {
    /// The name is in the running-container list.
    Running,
    /// The list was read and the name is not in it.
    NotRunning,
    /// The list could not be read.
    Unknown,
}

/// `registered | absent | unknown` — the `podman ps -a` oracle for the
/// committed owned branch (`disallow_proxy_gw_registered` parity,
/// `egresslock:2158-2167`): S-P3n is chosen only when the name is
/// provably not registered; a failed list is unknown, never "absent".
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum ContainerRegistration {
    /// The name is in the all-containers list.
    Registered,
    /// The list was read and the name is not in it.
    Absent,
    /// The list could not be read.
    Unknown,
}

/// The running-only container list (`rt_ps`): one read, three states.
#[must_use]
pub fn observe_container_liveness<B: RuntimeBackend>(backend: &B, name: &str) -> ContainerLiveness {
    match backend.ps_names(false, None) {
        Ok(names) if names.iter().any(|n| n == name) => ContainerLiveness::Running,
        Ok(_) => ContainerLiveness::NotRunning,
        Err(_) => ContainerLiveness::Unknown,
    }
}

/// The all-containers list (`rt_ps all`): one read, three states.
#[must_use]
pub fn observe_container_registration<B: RuntimeBackend>(
    backend: &B,
    name: &str,
) -> ContainerRegistration {
    match backend.ps_names(true, None) {
        Ok(names) if names.iter().any(|n| n == name) => ContainerRegistration::Registered,
        Ok(_) => ContainerRegistration::Absent,
        Err(_) => ContainerRegistration::Unknown,
    }
}

// --- EnsureUnwindTracker (EGL-217 / EGL-460-D5 / EGL-391) ---------------

/// The ensure run's signal-time disclosure state (EGL-707 D3): attached
/// once by `ensure_profile`, then armed by the ownership transitions
/// (`own_container`) and the post-swap pin notification. Dropping the
/// tracker drops every armed [`SignalCleanup`], which disarms it.
#[derive(Debug)]
struct EnsureSignalState {
    profile: ProfileName,
    /// The caller's armed disallow lane presence — suppresses the pin
    /// line's next-action tail (the frozen lane rule).
    lane_present: bool,
    /// One disclosure slot per owned container name (armed as each
    /// name is first owned).
    container_slots: Vec<SignalCleanup>,
    /// The post-swap / pre-`.pins`-commit line, armed by the install
    /// notification and disarmed on commit / before the normal unwind.
    pin_slot: Option<SignalCleanup>,
}

/// The `cmd_ensure` failure-trap state (`ensure_exit_trap` parity,
/// `egresslock:1958-1968`) — every `ENSURE_*` global as one owned
/// value the caller threads through the run (EGL-504).
///
/// Ownership (`own_container`) is marked ONLY at the committed
/// transitions (EGL-217 R2): a converged short-circuit never owns, a
/// committed apply owns the gateway, and a started/replaced anchor or
/// gateway owns from its own run step.
#[derive(Debug)]
pub struct EnsureUnwindTracker {
    owned_containers: Vec<String>,
    removed_containers: Vec<String>,
    in_direct_flush_step: bool,
    swap_progress: SwapProgress,
    /// EGL-737 D1: the install's post-swap readback matched the pins
    /// this run resolved — the only evidence that the new rules are
    /// installed. Defaults to false (never claim an unproven apply).
    readback_proven: bool,
    gateway_verified: bool,
    signal_state: Option<EnsureSignalState>,
}

impl Default for EnsureUnwindTracker {
    fn default() -> Self {
        Self::new()
    }
}

impl EnsureUnwindTracker {
    /// The per-run state: nothing owned, nothing removed, pre-swap.
    #[must_use]
    pub fn new() -> Self {
        Self {
            owned_containers: Vec::new(),
            removed_containers: Vec::new(),
            in_direct_flush_step: false,
            swap_progress: SwapProgress::PreSwap,
            readback_proven: false,
            gateway_verified: false,
            signal_state: None,
        }
    }

    /// Attach the signal-time disclosure state once per run (EGL-707
    /// D3): the profile name composes the lines; `lane_present`
    /// carries the frozen in-lane next-action suppression.
    pub fn attach_signal_state(&mut self, profile: &ProfileName, lane_present: bool) {
        self.signal_state = Some(EnsureSignalState {
            profile: profile.clone(),
            lane_present,
            container_slots: Vec::new(),
            pin_slot: None,
        });
        // Normally attachment precedes every ownership transition; arm
        // any name already owned so the state is consistent regardless.
        let owned = self.owned_containers.clone();
        for name in &owned {
            self.arm_container_signal(name);
        }
    }

    /// Arm one container disclosure slot for `name` when a signal
    /// state is attached (no-op otherwise).
    fn arm_container_signal(&mut self, name: &str) {
        if let Some(state) = self.signal_state.as_mut() {
            let msg = container_signal_line(&state.profile, name);
            if let Some(slot) = SignalCleanup::disclose(&msg) {
                state.container_slots.push(slot);
            }
        }
    }

    /// Mark a container owned (`ensure_own`, EGL-217 M2): an
    /// order-preserving unique-by-name push — the unwind removes each
    /// owned name at most once, in ownership order. EGL-707 D3: the
    /// first ownership of a name also arms its signal-time disclosure
    /// slot (a reused container is never owned and never named).
    pub fn own_container(&mut self, name: &str) {
        if !self.owned_containers.iter().any(|n| n == name) {
            self.owned_containers.push(name.to_owned());
            self.arm_container_signal(name);
        }
    }

    /// The owned names, in ownership order.
    #[must_use]
    pub fn owned_containers(&self) -> &[String] {
        &self.owned_containers
    }

    /// The names this run's cleanup already removed.
    #[must_use]
    pub fn removed_containers(&self) -> &[String] {
        &self.removed_containers
    }

    /// Whether `name` is in the removed set (the Bash
    /// `" $ENSURE_REMOVED " == *" $name "*` padded membership test).
    #[must_use]
    pub fn removed_contains(&self, name: &str) -> bool {
        self.removed_containers.iter().any(|n| n == name)
    }

    /// Whether `name` is in the owned set.
    #[must_use]
    pub fn owned_contains(&self, name: &str) -> bool {
        self.owned_containers.iter().any(|n| n == name)
    }

    /// Open the `EGL-460-D5` direct-lane flush-step window: a failure
    /// inside it owns no container rollback (the swap already
    /// committed; killing the anchor would delete the this-run anchor
    /// after a successful swap). The trap stays armed for a later
    /// gateway failure — only this step's window suppresses removal.
    pub fn enter_direct_flush_step(&mut self) {
        self.in_direct_flush_step = true;
    }

    /// Close the `EGL-460-D5` window.
    pub fn exit_direct_flush_step(&mut self) {
        self.in_direct_flush_step = false;
    }

    /// Record how far the policy install reached — Chunk 1.4c's
    /// [`SwapProgress`] maps directly (`ENSURE_POLICY_SWAPPED` +
    /// `ENSURE_PIN_COMMITTED`):
    /// [`SwapProgress::PreSwap`] never touched the ruleset;
    /// [`SwapProgress::SwappedPinsUncommitted`] is the
    /// EGL-391 disclosure window (swapped, record not updated);
    /// [`SwapProgress::SwappedAndPinned`] closes it.
    pub fn record_swap_progress(&mut self, progress: SwapProgress) {
        self.swap_progress = progress;
    }

    /// Record whether the install's post-swap readback proved this
    /// run's new rules are installed (EGL-737 D1). Any tracker that
    /// never recorded evidence prints the unproven lead.
    pub fn record_readback_proven(&mut self, proven: bool) {
        self.readback_proven = proven;
    }

    /// Record that this run's own `verify_gateway` returned success
    /// (`ENSURE_GATEWAY_VERIFIED`, `R-EGL-460-6 F5`): a failure after
    /// the verify must not claim an unverified gateway.
    pub fn mark_gateway_verified(&mut self) {
        self.gateway_verified = true;
    }

    /// Whether the run proved its gateway (`R-EGL-460-6 F5`).
    #[must_use]
    pub fn gateway_verified(&self) -> bool {
        self.gateway_verified
    }

    /// Arm the post-swap / pre-`.pins`-commit signal line (EGL-707
    /// D3). Called once, immediately after the `nft -f -` swap commit
    /// (the `install_profile_policy` notification); a no-op when no
    /// signal state is attached or the slot is already armed.
    pub fn arm_pin_signal_disclosure(&mut self) {
        let Some(state) = self.signal_state.as_mut() else {
            return;
        };
        if state.pin_slot.is_some() {
            return;
        }
        let msg = pin_signal_line(&state.profile, state.lane_present);
        state.pin_slot = SignalCleanup::disclose(&msg);
    }

    /// Disarm the post-swap pin line: after the `.pins` commit (the
    /// call site) or before the normal failure unwind prints its own
    /// probed disclosure (EGL-707 D3).
    pub fn disarm_pin_signal_disclosure(&mut self) {
        if let Some(state) = self.signal_state.as_mut() {
            state.pin_slot = None;
        }
    }

    /// Disarm every ensure signal disclosure — the successful run's
    /// `trap - EXIT` twin (EGL-707 D3): a signal in the last output
    /// lines of a converged run prints nothing.
    pub fn disarm_signal_disclosures(&mut self) {
        if let Some(state) = self.signal_state.as_mut() {
            state.container_slots.clear();
            state.pin_slot = None;
        }
    }

    /// Test-only view of the armed ensure signal slots.
    #[cfg(test)]
    fn signal_slot_count(&self) -> usize {
        self.signal_state.as_ref().map_or(0, |state| {
            state.container_slots.len() + usize::from(state.pin_slot.is_some())
        })
    }

    /// The EXIT-trap replay (`ensure_exit_trap` `:1958-1968`) in the
    /// exact frozen order — (1) `ensure_cleanup`, (2) the one armed
    /// lane disclosure, (3) `ensure_pin_state_disclose` — returning
    /// every stderr line in emission order. Never fails, never
    /// panics, never alters the caller's exit code.
    pub fn run_failure_unwind<B: RuntimeBackend>(
        &mut self,
        backend: &B,
        nft_bin: &Path,
        profile: &ProfileName,
        scope: &ScopePrefix,
        disallow_lane: Option<DisallowLane<'_>>,
    ) -> Vec<String> {
        let mut lines = Vec::new();
        // (1) container rollback (`ensure_cleanup`).
        self.ensure_cleanup(backend, &mut lines);
        // (2) the armed lane, if any (`DISALLOW_HOST_CTX` xor
        // `DISALLOW_PROXY_CTX` — only one lane is ever in flight).
        let lane_present = disallow_lane.is_some();
        if let Some(lane) = disallow_lane {
            match lane {
                DisallowLane::Host(host) => host.disclose_failure(self, scope, &mut lines),
                DisallowLane::Proxy(proxy) => {
                    proxy.disclose_failure(self, backend, scope, &mut lines)
                }
            }
        }
        // (3) the EGL-391 post-apply disclosure — its next-action tail
        // is suppressed inside a disallow lane.
        self.pin_state_disclose(backend, nft_bin, profile, scope, lane_present, &mut lines);
        lines
    }

    /// `ensure_cleanup` parity (`:1922-1956`) — the EGL-217 owned-only
    /// rollback. A failed `ps -a` probe falls back to attempting
    /// removal of every owned name anyway (fail closed on an exempt
    /// container; an honest "could not be removed" line for an absent
    /// name is the accepted side). Each success is recorded BEFORE its
    /// line so a later failure cannot lose the evidence (EGL-318).
    fn ensure_cleanup<B: RuntimeBackend>(&mut self, backend: &B, lines: &mut Vec<String>) {
        if self.owned_containers.is_empty() {
            return;
        }
        // EGL-460-D5: the direct-lane flush step owns no rollback.
        if self.in_direct_flush_step {
            return;
        }
        // The registered-container oracle (`rt_ps all`): `None` = the
        // probe failed — every owned name is then attempted anyway.
        let registered: Option<Vec<String>> = backend.ps_names(true, None).ok();
        let owned = self.owned_containers.clone();
        for name in &owned {
            if let Some(list) = &registered {
                if !list.iter().any(|n| n == name) {
                    continue;
                }
            }
            match backend.rm_force_retry(name) {
                Ok(()) => {
                    if !self.removed_containers.iter().any(|n| n == name) {
                        self.removed_containers.push(name.clone());
                    }
                    lines.push(format!("removed container '{name}' (rm -f)"));
                }
                Err(err) => lines.push(format!(
                    "cleanup: removal failed: {} — container '{name}' could not be removed \
                     and may still be running; remove it manually: 'podman rm -f {name}'",
                    failure_detail(&err)
                )),
            }
        }
    }

    /// `ensure_pin_state_disclose` parity (`:1979-2012`, EGL-391-D3):
    /// only a run that applied nft and did not commit the pin record
    /// qualifies ([`SwapProgress::SwappedPinsUncommitted`]); a
    /// pre-swap failure stays silent, a pinned run stays silent.
    ///
    /// EGL-737 D1: the lead is selected on the install's readback
    /// evidence — `applied new firewall rules` only when the readback
    /// matched the pins this run resolved, `could not confirm it
    /// applied` otherwise (a warm chain alone cannot prove this run's
    /// apply). The state clause is still the live probe below.
    ///
    /// The holder container gets the disclosure-local ternary
    /// observation (`ensure_pin_holder_observe`); only a running
    /// holder probes the chain, and a failed listing selects the
    /// unreadable string — never a "not running" or "absent" claim.
    /// The next-action tail is suppressed inside a disallow lane
    /// (the lane's own recovery instructions lead).
    #[allow(clippy::too_many_arguments)]
    fn pin_state_disclose<B: RuntimeBackend>(
        &self,
        backend: &B,
        nft_bin: &Path,
        profile: &ProfileName,
        scope: &ScopePrefix,
        lane_present: bool,
        lines: &mut Vec<String>,
    ) {
        if self.swap_progress != SwapProgress::SwappedPinsUncommitted {
            return;
        }
        let names = KitObjectNames::for_profile(profile);
        let anchor = names.anchor_name();
        let state = match observe_container_liveness(backend, anchor) {
            ContainerLiveness::Unknown => {
                "firewall presence could not be read (holder container state unknown)"
            }
            ContainerLiveness::NotRunning => {
                "firewall not proved live (holder container not running)"
            }
            ContainerLiveness::Running => {
                // The one shared chain read classifies present /
                // absent / read failed (EGL-696 D2).
                let chain = nft_chain_name(profile);
                match probe_chain(backend, nft_bin, &chain) {
                    ChainProbe::Present(_) => {
                        "firewall rules are present (holder container running)"
                    }
                    ChainProbe::Absent { .. } => "firewall chain absent (holder container running)",
                    ChainProbe::Unreadable { .. } => {
                        "firewall presence could not be read (holder container running)"
                    }
                }
            }
        };
        let lead = if self.readback_proven {
            format!(
                "this run applied new firewall rules for profile '{profile}' but did not \
                 update the pin record"
            )
        } else {
            format!(
                "this run could not confirm it applied new firewall rules for profile \
                 '{profile}' and did not update the pin record"
            )
        };
        let mut line = format!(
            "ensure: {lead} (the stored list of allowed addresses) — state: {state}; the \
             pin record may not match — note: a later \"egresslock verify {profile}\" names a \
             pin-record mismatch if the stored list differs, and can pass if the stored pins \
             already match or the profile has no allow-hosts"
        );
        if !lane_present {
            line.push_str(&format!(
                " — next action: fix the underlying failure, then inspect and re-run \
                 {scope}egresslock ensure {profile}"
            ));
        }
        lines.push(line);
    }
}

/// The per-owned-container signal line (EGL-707 D4), verbatim; the
/// trailing newline is part of the pre-encoded slot text.
fn container_signal_line(profile: &ProfileName, name: &str) -> String {
    format!(
        "ensure: a signal stopped this run — container '{name}' (started or replaced by this \
         run) may still be running; next action: re-run egresslock ensure {profile} to \
         converge the profile\n"
    )
}

/// The post-swap / pre-`.pins`-commit signal line (EGL-707 D4),
/// verbatim. The in-lane variant drops the next-action tail (the
/// lane's own recovery instructions lead, the frozen suppression rule).
fn pin_signal_line(profile: &ProfileName, lane_present: bool) -> String {
    let mut line = format!(
        "ensure: this run applied new firewall rules for profile '{profile}' but was stopped \
         by a signal before it updated the pin record (the stored list of allowed addresses) \
         — state: not probed (the run was stopped before it could check); the pin record may \
         not match — note: a later \"egresslock verify {profile}\" names a pin-record \
         mismatch if the stored list differs, and can pass if the stored pins already match \
         or the profile has no allow-hosts"
    );
    if !lane_present {
        line.push_str(&format!(
            " — next action: re-run egresslock ensure {profile}"
        ));
    }
    line.push('\n');
    line
}

/// The one armed mutation lane passed to
/// [`EnsureUnwindTracker::run_failure_unwind`] — host xor proxy; only
/// one `disallow` window is ever in flight.
pub enum DisallowLane<'a> {
    /// The direct (`--direct`) lane.
    Host(&'a mut DisallowHostState),
    /// The proxy lane.
    Proxy(&'a mut DisallowProxyState),
}

impl DisallowLane<'_> {
    /// Disarm the lane's signal-time cleanup before the normal failure
    /// unwind runs (EGL-701 D1); the host lane has no signal slots.
    pub fn disarm_signal_cleanup(&mut self) {
        if let Self::Proxy(proxy) = self {
            proxy.disarm_signal_cleanup();
        }
    }
}

// --- the direct lane (EGL-305 / EGL-460 / EGL-480) ---------------------

/// The EGL-480 rewind token for the pre-delete `.revoke-pending`
/// record — the byte-exact rewind `revoke_pending_write` handed back.
/// Carried by [`DisallowHostState`] from the record write until the
/// lane consumes it.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct PendingRevocationUnwind {
    /// The record path (`revoke_pending_path(profile)`).
    pub path: PathBuf,
    /// The rewind token (prior line, or none for a fresh entry).
    pub token: RevokeUnwindToken,
}

/// How far a direct-lane `disallow --direct` mutation reached
/// (`CONF_DELETED_COMMITTED`, `ENSURE_POLICY_SWAPPED`, and the
/// `EGL-460-D6` disclosure ladder as one type).
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum DisallowHostProgress {
    /// The pre-delete window: the pending record is written, the conf
    /// delete is not committed (`CONF_DELETED_COMMITTED != 1`). A
    /// failure here unwinds the record silently and discloses
    /// nothing (leg L6).
    PreDelete,
    /// The conf delete is committed but the ruleset is not replaced:
    /// a failure restores the byte-exact preimage (S1), discloses a
    /// restored preimage with uncertain crash durability (retaining
    /// `.revoke-pending`), or names the partial state (S2 + S2w).
    DeletedPreSwap {
        /// The complete pre-delete conf, byte-exact (the in-memory
        /// `CONF_DELETED_PREIMAGE_FILE`, R-EGL-397-5).
        preimage_bytes: Vec<u8>,
    },
    /// Post-swap, nothing proven (`f1-ii`).
    PostSwapUnproven,
    /// The direct-lane flush step proved the revoked flows gone
    /// (`DISALLOW_HOST_FLUSH_PROVEN`).
    PostSwapFlushProven,
    /// `verify_policy` returned success (`DISALLOW_HOST_POLICY_VERIFIED`).
    PostSwapPolicyVerified,
    /// The post-verification confirmation returned clean
    /// (`DISALLOW_HOST_KILL_PROVEN`).
    PostSwapKillProven,
    /// The success continuation (`trap - EXIT`, `DISALLOW_HOST_CTX`
    /// cleared): the lane is disarmed; a disclose on it is silent by
    /// construction.
    Completed,
}

impl DisallowHostProgress {
    /// Whether the nft swap committed (`(( ENSURE_POLICY_SWAPPED ))`)
    /// — every post-swap rung, and only those.
    #[must_use]
    fn is_post_swap(&self) -> bool {
        matches!(
            self,
            Self::PostSwapUnproven
                | Self::PostSwapFlushProven
                | Self::PostSwapPolicyVerified
                | Self::PostSwapKillProven
        )
    }
}

/// The direct-lane state machine (`disallow --direct`,
/// `EGL-305`/`EGL-460`/`EGL-480`): one owned value replaces
/// `DISALLOW_HOST_CTX/HOST/PORT/CONF`, `CONF_DELETED_PREIMAGE_FILE`,
/// `CONF_DELETED_COMMITTED`, `REVOKE_PENDING_*`, and the four
/// `DISALLOW_HOST_*_PROVEN` globals.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct DisallowHostState {
    profile: ProfileName,
    conf_path: PathBuf,
    host: DirectHost,
    port: Port,
    pin_ips: Vec<StrictIpv4>,
    pending_unwind: Option<PendingRevocationUnwind>,
    progress: DisallowHostProgress,
}

impl DisallowHostState {
    /// Arm the pre-delete window (`DISALLOW_HOST_CTX` + the rule's
    /// coordinates; `egresslock:9934-9937`).
    #[must_use]
    pub fn new(profile: ProfileName, conf_path: PathBuf, host: DirectHost, port: Port) -> Self {
        Self {
            profile,
            conf_path,
            host,
            port,
            pin_ips: Vec::new(),
            pending_unwind: None,
            progress: DisallowHostProgress::PreDelete,
        }
    }

    /// The rule's live pinned addresses, unioned with the existing
    /// `.revoke-pending` record when one is armed
    /// (`revoke_pending_write`, EGL-480-D2): the member flush inside
    /// the re-ensure severs exactly this set.
    pub fn set_pin_ips(&mut self, ips: Vec<StrictIpv4>) {
        self.pin_ips = ips;
    }

    /// The armed member set (the flush step's `pin_ips`).
    #[must_use]
    pub fn pin_ips(&self) -> &[StrictIpv4] {
        &self.pin_ips
    }

    /// The armed run's own pending key (the heal/confirm skip and the
    /// post-verification confirmation's clear target).
    #[must_use]
    pub fn pin_key(&self) -> PinKey {
        PinKey {
            host: self.host.clone(),
            port: self.port,
        }
    }

    /// Whether the lane reached `DISALLOW_HOST_KILL_PROVEN` (or the
    /// disarmed success continuation) — the `removed:` line's gate.
    #[must_use]
    pub fn is_kill_proven(&self) -> bool {
        matches!(
            self.progress,
            DisallowHostProgress::PostSwapKillProven | DisallowHostProgress::Completed
        )
    }

    /// Record the rewind token for the pre-delete pending-revocation
    /// write (`revoke_pending_write`, EGL-480-D2 — the record exists
    /// BEFORE the delete, so an interruption anywhere past this
    /// point is recoverable).
    pub fn arm_pending_unwind(&mut self, pending: PendingRevocationUnwind) {
        self.pending_unwind = Some(pending);
    }

    /// The conf delete is committed (`CONF_DELETED_COMMITTED=1`) with
    /// the byte-exact pre-delete conf held for the S1 restore.
    pub fn mark_conf_deleted(&mut self, preimage_bytes: Vec<u8>) {
        if matches!(self.progress, DisallowHostProgress::PreDelete) {
            self.progress = DisallowHostProgress::DeletedPreSwap { preimage_bytes };
        }
    }

    /// The nft swap committed (`ENSURE_POLICY_SWAPPED=1`).
    pub fn mark_swapped(&mut self) {
        if matches!(self.progress, DisallowHostProgress::DeletedPreSwap { .. }) {
            self.progress = DisallowHostProgress::PostSwapUnproven;
        }
    }

    /// The direct-lane flush step proved the revoked flows gone
    /// (`DISALLOW_HOST_FLUSH_PROVEN=1`, EGL-460-D3).
    pub fn mark_flush_proven(&mut self) {
        if matches!(self.progress, DisallowHostProgress::PostSwapUnproven) {
            self.progress = DisallowHostProgress::PostSwapFlushProven;
        }
    }

    /// The post-swap policy verify returned success
    /// (`DISALLOW_HOST_POLICY_VERIFIED=1`).
    pub fn mark_policy_verified(&mut self) {
        if matches!(self.progress, DisallowHostProgress::PostSwapFlushProven) {
            self.progress = DisallowHostProgress::PostSwapPolicyVerified;
        }
    }

    /// The post-verification confirmation returned clean
    /// (`DISALLOW_HOST_KILL_PROVEN=1`).
    pub fn mark_kill_proven(&mut self) {
        if matches!(self.progress, DisallowHostProgress::PostSwapPolicyVerified) {
            self.progress = DisallowHostProgress::PostSwapKillProven;
        }
    }

    /// The success continuation (`trap - EXIT`; `:9971-9976`) — the
    /// lane disarms and the caller prints its own `removed:` line.
    pub fn mark_completed(&mut self) {
        self.progress = DisallowHostProgress::Completed;
    }

    /// The current rung.
    #[must_use]
    pub fn progress(&self) -> &DisallowHostProgress {
        &self.progress
    }

    /// `revoke_pending_unwind` parity (`:3026-3066`, EGL-480-D2) —
    /// the die-free rewind of this run's pending-revocation record:
    /// restores the token's prior line byte-for-byte, or drops the
    /// entry when the key had no prior line. A corrupt or absent
    /// record is left exactly as found (the trap never dies); the
    /// token is consumed only when the rewind landed.
    fn unwind_pending_record(&mut self) {
        let Some(pending) = self.pending_unwind.as_ref() else {
            return;
        };
        let Ok(bytes) = fs::read(&pending.path) else {
            return; // absent record: nothing this run wrote remains
        };
        let record = match RevokePendingRecord::scan_bytes(&bytes) {
            RevokePendingScan::Present(record) => record,
            // Corrupt (2) and absent (1) both return with the write
            // still armed — the honest side of a die-free rewind.
            RevokePendingScan::Corrupt(_) | RevokePendingScan::Absent => return,
        };
        match unwind_pending_entry(&record, &pending.token) {
            None => {
                // The record became empty — unlink it (best-effort;
                // a failed unlink leaves the entry armed).
                if fs::remove_file(&pending.path).is_ok() {
                    self.pending_unwind = None;
                }
            }
            Some(rest) => {
                if rest == record {
                    // The key is already gone from the file — the
                    // Bash found=0 path clears the write without a
                    // rewrite.
                    self.pending_unwind = None;
                    return;
                }
                if atomic_write(
                    &AtomicWriteSpec {
                        path: pending.path.clone(),
                        dir_sync: true,
                        mode: 0o600,
                    },
                    &rest.to_bytes(),
                )
                .is_ok()
                {
                    self.pending_unwind = None;
                }
            }
        }
    }

    /// `disallow_host_failure_disclose` parity (`:2028-2102`) — the
    /// EGL-305 recovery, verbatim. Pre-delete: the silent rewind. The
    /// pre-swap rungs: the S1 restore (plus the record rewind and the
    /// anchor note), the durability-uncertain restore (record
    /// retained, EGL-781-D2), or the S2 pair. The post-swap rungs:
    /// the `EGL-460-D6` ladder with the F5/F7 gateway fact, each rung
    /// claiming only what the run proved.
    fn disclose_failure(
        &mut self,
        tracker: &EnsureUnwindTracker,
        scope: &ScopePrefix,
        lines: &mut Vec<String>,
    ) {
        // The unwind calls below need `&mut self`, so every field the
        // frozen strings name is taken by value first.
        let profile = self.profile.clone();
        let host = self.host.clone();
        let port = self.port;
        let anchor = KitObjectNames::for_profile(&profile)
            .anchor_name()
            .to_owned();
        // The rung is matched on a clone — the frozen ladder never
        // re-reads it.
        let progress = self.progress.clone();
        match progress {
            DisallowHostProgress::PreDelete => {
                // EGL-305-D6 / EGL-480-D2: nothing was mutated — the
                // pending record unwinds die-free and silently.
                self.unwind_pending_record();
            }
            DisallowHostProgress::DeletedPreSwap { preimage_bytes } => {
                let conf_display = self.conf_path.display();
                match restore_conf_preimage(&self.conf_path, &preimage_bytes) {
                    PreimageRestoreOutcome::Restored => {
                        lines.push(format!(
                            "disallow --direct: nothing was revoked — the reinstall failed \
                             before the policy was replaced and the rule was put back — \
                             state: rule restored, ruleset not replaced (the rule is back in \
                             the config; the revocation ended no connection) — next action: \
                             fix the underlying failure, then retry: egresslock disallow \
                             {profile} {host}:{port} --direct"
                        ));
                        // The rule is back, so the revocation did not
                        // commit — restore the record's prior line (or
                        // drop its entry); die-free.
                        self.unwind_pending_record();
                        if tracker.removed_contains(&anchor) {
                            lines.push(format!(
                                "disallow --direct: note: the failed reinstall removed \
                                 containers it had started for profile '{profile}' — if the \
                                 profile is not running now, start it again {scope}egresslock \
                                 ensure {profile}"
                            ));
                        }
                    }
                    PreimageRestoreOutcome::Failed => {
                        lines.push(format!(
                            "disallow --direct: nothing was revoked — the reinstall failed \
                             before the policy was replaced, and the rule could not be put \
                             back — state: config line removed, ruleset not replaced (the \
                             revocation ended no connection) — next action: fix the underlying \
                             failure, then put the rule back and retry: egresslock allow \
                             {profile} {host}:{port} --direct, then egresslock disallow \
                             {profile} {host}:{port} --direct"
                        ));
                        lines.push(format!(
                            "disallow --direct: warning: a pending-revocation record is in \
                             place, so a plain 'egresslock ensure {profile}' will finish the \
                             revocation (it removes the rule from the firewall and ends the \
                             connections the policy no longer allows). To abort instead, \
                             restore the rule first (the allow command above)."
                        ));
                        // R-EGL-397-5 F4: the preimage has served its
                        // purpose once the partial state is disclosed —
                        // the in-memory copy is dropped with the state.
                    }
                    PreimageRestoreOutcome::DurabilityUncertain { errno } => {
                        // EGL-781: the restore rename landed, but its
                        // parent-directory fsync failed. Disclose the
                        // true on-disk state and keep `.revoke-pending`
                        // armed (fail-closed): a crash that drops the
                        // unsynced restore is finished by the next
                        // ensure, while a surviving rule is seen accepted
                        // and cleared without dropping allowed flows.
                        lines.push(format!(
                            "disallow --direct: nothing was revoked — the reinstall failed \
                             before the policy was replaced and the rule was put back in \
                             {conf_display}, but the parent-directory fsync failed (error \
                             {errno}), so the restore may not survive a crash — state: rule \
                             restored (durability unconfirmed — directory fsync failed with \
                             error {errno}), ruleset not replaced (the rule is back in the \
                             config; the revocation ended no connection) — next action: \
                             inspect {conf_display} before running ensure or retrying: fix \
                             the underlying failure, then either retry: egresslock disallow \
                             {profile} {host}:{port} --direct or clear the pending record: \
                             egresslock ensure {profile}"
                        ));
                        lines.push(format!(
                            "disallow --direct: warning: a pending-revocation record is still \
                             in place, so a plain 'egresslock ensure {profile}' will finish \
                             the revocation if a crash dropped the restored rule (it removes \
                             the rule from the firewall and ends the connections the policy \
                             no longer allows); if the restored rule survives, the ensure sees \
                             it accepted and clears the record without dropping allowed \
                             connections. To abort instead, restore the rule first: \
                             egresslock allow {profile} {host}:{port} --direct"
                        ));
                        if tracker.removed_contains(&anchor) {
                            lines.push(format!(
                                "disallow --direct: note: the failed reinstall removed \
                                 containers it had started for profile '{profile}' — if the \
                                 profile is not running now, start it again {scope}egresslock \
                                 ensure {profile}"
                            ));
                        }
                    }
                }
            }
            rung if rung.is_post_swap() => {
                // R-EGL-460-6 F5/F7: the gateway fact is this run's
                // own verification result, and cleanup (step 1) has
                // already run — a gateway the cleanup removed is
                // named as removed, not as running.
                let names = KitObjectNames::for_profile(&profile);
                let gwname = names.gateway_name();
                let gw_state = if tracker.gateway_verified() {
                    if tracker.removed_contains(gwname) {
                        "gateway verified, then removed by this run's cleanup"
                    } else {
                        "gateway verified"
                    }
                } else {
                    "gateway not verified"
                };
                // The shared drop-unauthorized tail of the three
                // proven rungs (one frozen echo, embedded newline).
                let tail = format!(
                    "next action: fix the failure above, then run {scope}egresslock ensure \
                     {profile}\nif a connection the policy no longer allows is believed to \
                     have survived, end it after that ensure with a command that drops the \
                     connections on port {port} the policy no longer allows, keeps the \
                     connections the policy still allows, then checks none remain (safe to \
                     run again): run {scope}egresslock drop-unauthorized {profile} {port}"
                );
                match rung {
                    DisallowHostProgress::PostSwapKillProven => lines.push(format!(
                        "disallow --direct: the rule is out of the firewall and this run ended \
                         the connections it could observe were no longer allowed — state: \
                         conf line removed, ruleset swapped, conntrack check clean for the \
                         connections this run could observe, {gw_state}; {tail}"
                    )),
                    DisallowHostProgress::PostSwapPolicyVerified => lines.push(format!(
                        "disallow --direct: the revocation is unconfirmed — the rule is out of \
                         the firewall and the policy is verified, but this run did not prove \
                         the connections it could observe were ended — state: conf line \
                         removed, ruleset swapped and policy verified, {gw_state}; {tail}"
                    )),
                    DisallowHostProgress::PostSwapFlushProven => lines.push(format!(
                        "disallow --direct: the revocation is unverified — the config line is \
                         removed and the firewall was swapped, but the policy was not \
                         verified, so the rule may still be in the firewall and the \
                         connections this run could observe are not proven ended — state: \
                         conf line removed, ruleset swapped but not verified, {gw_state}; \
                         {tail}"
                    )),
                    // f1-ii: no early proof — the half-done partial
                    // state with its own recovery (no gateway fact,
                    // no scope prefix on the recovery command).
                    _ => lines.push(format!(
                        "disallow --direct: the revocation is only half done — the rule is out \
                         of the firewall, but the connections that were open were not ended — \
                         state: conf line removed, ruleset swapped, conntrack not proven \
                         clean; next action: end the leftover connections: egresslock \
                         drop-unauthorized {profile} {port} (drops the connections on port \
                         {port} the policy no longer allows, keeps the connections the \
                         policy still allows, then checks none remain; safe to run again)"
                    )),
                }
            }
            // The disarmed success continuation — disclose never
            // runs on success; defensive silence for it and any
            // future non-post-swap state.
            _ => {}
        }
    }
}

/// The three outcomes of the S1 preimage restore (EGL-781-D2):
/// `Restored` (the rename landed and its directory fsync succeeded),
/// `DurabilityUncertain` (the rename landed but the parent-directory
/// fsync failed — the rule is back on disk, but a crash may revert it),
/// or `Failed` (a pre-rename refusal: symlink/non-file/stat failure or
/// another `FsError`).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum PreimageRestoreOutcome {
    Restored,
    DurabilityUncertain { errno: i32 },
    Failed,
}

/// `conf_restore_allow_host` parity (`egresslock:10728-10747`) — the
/// die-free S1 restore: never flatten a symlink (EGL-539-D1), never
/// move into a non-file, and put back the byte-exact pre-delete conf
/// with one same-directory atomic write that preserves the conf's
/// existing mode. Best-effort: every pre-rename failure is the
/// caller's S2, while a post-rename directory-fsync failure is the
/// honest durability-uncertain arm (EGL-781-D2).
fn restore_conf_preimage(conf: &Path, preimage_bytes: &[u8]) -> PreimageRestoreOutcome {
    let Ok(link_meta) = fs::symlink_metadata(conf) else {
        return PreimageRestoreOutcome::Failed;
    };
    if link_meta.is_symlink() || !link_meta.is_file() {
        return PreimageRestoreOutcome::Failed;
    }
    let mode = fs::metadata(conf)
        .map(|m| m.mode() & 0o777)
        .unwrap_or(0o600);
    match atomic_write(
        &AtomicWriteSpec {
            path: conf.to_path_buf(),
            dir_sync: true,
            mode,
        },
        preimage_bytes,
    ) {
        Ok(()) => PreimageRestoreOutcome::Restored,
        Err(FsError::DirSync { errno, .. }) => {
            PreimageRestoreOutcome::DurabilityUncertain { errno }
        }
        Err(_) => PreimageRestoreOutcome::Failed,
    }
}

// --- the proxy lane (EGL-389 / EGL-394 / EGL-395) -----------------------

/// The one bounded retry between the two restore attempts
/// (`sleep 0.5`, `egresslock:2117`).
pub const DEFAULT_RESTORE_RETRY_INTERVAL: Duration = Duration::from_millis(500);

/// The proxy-lane state machine (`disallow <entries>`,
/// `EGL-389`/`EGL-394`/`EGL-395`): one owned value replacing
/// `DISALLOW_PROXY_CTX/SRC/BACKUP/ENTRIES/COMMITTED` and the
/// `GW_APPLY_*` triple the disclosure selects on.
///
/// The `HardLinkBackup` is frozen BEFORE the rewrite (EGL-389-D1);
/// the state is armed but stays silent until the atomic rewrite lands
/// ([`DisallowProxyState::mark_source_committed`]).
/// The `HardLinkBackup` handle has no `Clone`/`PartialEq` by design
/// (one owned pre-image per lane), so the state carries none either —
/// it holds the one frozen backup as an owned [`Option`] the success
/// continuation consumes
/// ([`DisallowProxyState::remove_backup_on_success`], `:10437-10438`).
pub struct DisallowProxyState {
    profile: ProfileName,
    src: PathBuf,
    src_display: String,
    backup: Option<HardLinkBackup>,
    entries: Vec<String>,
    committed: bool,
    apply_progress: Option<GatewayApplyProgress>,
    restore_retry_interval: Duration,
    /// Signal-time twin of the restore branch (EGL-701 D1): armed when
    /// the source commit lands, disarmed before the normal unwind or
    /// as soon as the apply commits.
    restore_signal: Option<SignalCleanup>,
}

impl DisallowProxyState {
    /// Arm the pre-rewrite window with the frozen pre-image
    /// (`egresslock:10392-10399`): silent until
    /// [`DisallowProxyState::mark_source_committed`].
    #[must_use]
    pub fn new(
        profile: ProfileName,
        src: PathBuf,
        backup: HardLinkBackup,
        entries: Vec<String>,
    ) -> Self {
        Self {
            src_display: src.display().to_string(),
            profile,
            src,
            backup: Some(backup),
            entries,
            committed: false,
            apply_progress: None,
            restore_retry_interval: DEFAULT_RESTORE_RETRY_INTERVAL,
            restore_signal: None,
        }
    }

    /// Override the bounded restore-retry wait (tests pin it to zero).
    pub fn set_restore_retry_interval(&mut self, interval: Duration) {
        self.restore_retry_interval = interval;
    }

    /// The atomic rewrite landed (`DISALLOW_PROXY_COMMITTED=1`,
    /// `:10419`) — the disclosure window opens. Never called on a
    /// failed rewrite (that path dies with its own named message and
    /// the state stays silent).
    pub fn mark_source_committed(&mut self) {
        self.committed = true;
        // EGL-701 D1: from here until the apply commits (or the normal
        // unwind takes over), a signal must put the pre-image back and
        // name the restore. The handler cannot probe containers, so
        // the message uses the honest "could not be determined" state.
        let Some(backup_path) = self.backup.as_ref().map(|b| b.path().to_path_buf()) else {
            return;
        };
        let (ok, err) = self.signal_restore_messages(&backup_path);
        self.restore_signal = SignalCleanup::disallow_restore(&backup_path, &self.src, &ok, &err);
    }

    /// The two pre-formatted signal-time disclosures for the source
    /// commit window (EGL-701 D1 / EGL-782). The failure arm matches
    /// the documented `ensure --replace-gateway` recovery contract:
    /// plain `ensure` only reloads the running gateway, so established
    /// proxied sessions to the revoked destinations may keep running
    /// until they close.
    fn signal_restore_messages(&self, backup_path: &Path) -> (String, String) {
        let ok = format!(
            "disallow: nothing was revoked — the reinstall failed before the new allowlist was \
             applied and the allowlist was put back — state: allowlist restored; gateway \
             container state could not be determined — next action: fix the underlying \
             failure, then retry: egresslock disallow {profile} {entries}\n",
            profile = self.profile,
            entries = self.entries.join(" ")
        );
        let err = format!(
            "disallow: the reinstall was interrupted by a signal after the allowlist was \
             rewritten, and the allowlist could not be put back — state: the requested \
             entries are no longer in {src}; the previous file is kept at {backup} — next \
             action: inspect it, then either put the entries back and retry, or apply the \
             removal by replacing the gateway (this drops every proxied session on the \
             profile): egresslock ensure --replace-gateway {profile}; a plain \"egresslock \
             ensure {profile}\" only reloads the running gateway, so established proxied \
             sessions to those destinations may keep running until they close\n",
            src = self.src_display,
            backup = backup_path.display(),
            profile = self.profile
        );
        (ok, err)
    }

    /// Record how far the follow-up apply reached (`GW_APPLY_*`):
    /// `None` — the apply never started (or a proven pre-publication
    /// failure rolled back, `GW_APPLY_COMMITTED != 1`) — selects the
    /// restore branch; `PublicationUnknown` — S-P4, never restore;
    /// `CommittedUnactivated` — S-P5; `Activated` — the committed
    /// branch. A committed apply also owns the gateway name on the
    /// caller's tracker (EGL-394 R2).
    pub fn record_apply_progress(&mut self, progress: GatewayApplyProgress) {
        // EGL-701 D1: once publication/activation is no longer
        // provably pre-commit, a signal must not restore the source
        // (the normal disclosure keeps the rewritten file too).
        if progress != GatewayApplyProgress::PreCommit {
            self.restore_signal.take();
        }
        self.apply_progress = Some(progress);
    }

    /// The success continuation (`:10435-10439`) — the lane disarms
    /// (the caller consumes the backup with
    /// [`DisallowProxyState::remove_backup_on_success`]) and prints its
    /// own `removed:` lines.
    pub fn mark_completed(&mut self) {
        self.committed = false;
        self.apply_progress = None;
        self.restore_signal.take();
    }

    /// Unlink the frozen backup once the follow-up apply has committed
    /// (`rm -f "${src}.egresslock-disallow-backup.$$" || true`,
    /// `:10437-10438`, EGL-389-D6): best-effort by contract, and the
    /// backup is only ever consumed on the success continuation — a
    /// failed run keeps it on disk as the recovery artifact.
    pub fn remove_backup_on_success(&mut self) {
        self.restore_signal.take();
        if let Some(backup) = self.backup.take() {
            backup.remove_on_success();
        }
    }

    /// Disarm the signal-time restore before the normal failure unwind
    /// runs (EGL-701 D1): the unwind's own retry owns the pre-image
    /// from here, so a signal must not race it to the backup rename.
    pub fn disarm_signal_cleanup(&mut self) {
        self.restore_signal.take();
    }

    /// `disallow_proxy_failure_disclose` parity (`:2186-2292`) — the
    /// EGL-389 recovery, verbatim, keyed on the apply progress, the
    /// tracker's owned/removed sets, and the ternary container
    /// observers. Pre-commit stays silent; committed never restores.
    fn disclose_failure<B: RuntimeBackend>(
        &mut self,
        tracker: &EnsureUnwindTracker,
        backend: &B,
        scope: &ScopePrefix,
        lines: &mut Vec<String>,
    ) {
        if !self.committed {
            return;
        }
        let profile = &self.profile;
        let src = &self.src_display;
        let entries = self.entries.join(" ");
        let names = KitObjectNames::for_profile(profile);
        let gwname = names.gateway_name();
        let anchor = names.anchor_name();
        let obs = observe_container_liveness(backend, gwname);
        // EGL-394: every restore-failure state whose next action is a
        // plain `ensure` while a gateway may still be serving the
        // removed entries must carry the surviving-session warning.
        let sp2w = format!(
            "disallow: warning: a plain 'egresslock ensure {profile}' will apply the removal \
             from {src} by reloading the running gateway — established proxied sessions to \
             those destinations may keep running until they close; restore the entries first \
             if that was not the intent. To drop those sessions (this drops every proxied \
             session on the profile), run {scope}egresslock ensure --replace-gateway {profile}"
        );
        // EGL-737 D3: the six could-not-put-back variants name the
        // retained hard-link pre-image — the recovery artifact for a
        // committed rewrite. One shared fragment so the phrase and path
        // cannot drift between variants; empty when no handle survives.
        let kept = self
            .backup
            .as_ref()
            .map(|backup| format!("; the previous file is kept at {}", backup.path().display()))
            .unwrap_or_default();
        match self.apply_progress {
            // EGL-395 S-P4: the rename outcome was not provable —
            // never claim the old policy is live, never restore, and
            // key the variant on the container-state observation.
            Some(GatewayApplyProgress::PublicationUnknown) => {
                let sp4 = format!(
                    "disallow: the reinstall could not confirm whether the new configuration \
                     was published — state: the requested entries are no longer in {src};"
                );
                let sp4_next = format!(
                    "next action: inspect the gateway, then either put the entries back and \
                     retry:\nrun {scope}egresslock allow {profile} {entries}\nthen run \
                     {scope}egresslock disallow {profile} {entries}\nor keep the removal and \
                     apply it:\nrun {scope}egresslock ensure {profile}\na plain ensure \
                     applies the removal by reloading the running gateway, so established \
                     proxied sessions to those destinations may keep running until they \
                     close; to drop those sessions (this drops every proxied session on the \
                     profile), run {scope}egresslock ensure --replace-gateway {profile}"
                );
                if tracker.removed_contains(gwname) {
                    lines.push(format!(
                        "{sp4} gateway container '{gwname}' was removed (it is not serving \
                         anything) — next action: inspect the gateway, then apply the current \
                         configuration {scope}egresslock ensure {profile}"
                    ));
                } else if obs == ContainerLiveness::NotRunning {
                    lines.push(format!(
                        "{sp4} gateway container not running — next action: inspect the \
                         gateway, then apply the current configuration {scope}egresslock \
                         ensure {profile}"
                    ));
                } else {
                    // unknown and running share one state-true
                    // variant (`:2217-2220`).
                    lines.push(format!(
                        "{sp4} the deployed configuration may or may not have been replaced; \
                         {}the previous configuration may still be active — {sp4_next}",
                        if obs == ContainerLiveness::Unknown {
                            "the gateway container state could not be determined; "
                        } else {
                            ""
                        }
                    ));
                }
            }
            // The restore branch: the apply never committed (or never
            // started) — put the source pre-image back. The backup is
            // only absent on the success continuation (never a
            // disclose target) or after its best-effort remove.
            None | Some(GatewayApplyProgress::PreCommit) => {
                if self.backup.as_ref().is_some_and(|backup| {
                    disallow_proxy_restore_source(
                        &self.src,
                        backup.path(),
                        self.restore_retry_interval,
                    )
                }) {
                    let state = if tracker.removed_contains(gwname) {
                        format!(
                            "gateway container '{gwname}' removed by the failed apply's \
                             cleanup (connections through it ended)"
                        )
                    } else if obs == ContainerLiveness::Running {
                        "gateway container running".to_owned()
                    } else if obs == ContainerLiveness::Unknown {
                        "gateway container state could not be determined".to_owned()
                    } else {
                        "gateway container not running".to_owned()
                    };
                    lines.push(format!(
                        "disallow: nothing was revoked — the reinstall failed before the new \
                         allowlist was applied and the allowlist was put back — state: \
                         allowlist restored; {state} — next action: fix the underlying \
                         failure, then retry: egresslock disallow {profile} {entries}"
                    ));
                } else if tracker.removed_contains(gwname) {
                    lines.push(format!(
                        "disallow: the reinstall failed before the new allowlist was applied, \
                         and the allowlist could not be put back after a retry — state: the \
                         requested entries are no longer in {src}{kept}; gateway container \
                         '{gwname}' removed by the failed apply's cleanup (it is not serving \
                         anything) — next action: fix the underlying failure, then apply the \
                         current configuration {scope}egresslock ensure {profile}"
                    ));
                } else if tracker.owned_contains(gwname) && obs == ContainerLiveness::Running {
                    lines.push(format!(
                        "disallow: the reinstall failed before the new allowlist was applied, \
                         and the allowlist could not be put back after a retry — state: the \
                         requested entries are no longer in {src}{kept}; gateway container \
                         '{gwname}' still running (its removal failed) — next action: fix the \
                         underlying failure, then apply the current configuration \
                         {scope}egresslock ensure {profile}"
                    ));
                    lines.push(sp2w);
                } else if tracker.owned_contains(gwname) && obs == ContainerLiveness::Unknown {
                    lines.push(format!(
                        "disallow: the reinstall failed before the new allowlist was applied, \
                         and the allowlist could not be put back after a retry — state: the \
                         requested entries are no longer in {src}{kept}; gateway container state \
                         could not be determined (its removal failed or was not confirmed; it \
                         may still be serving them) — next action: fix the underlying failure, \
                         then apply the current configuration {scope}egresslock ensure \
                         {profile}"
                    ));
                    lines.push(sp2w);
                } else if obs == ContainerLiveness::NotRunning {
                    lines.push(format!(
                        "disallow: the reinstall failed before the new allowlist was applied, \
                         and the allowlist could not be put back after a retry — state: the \
                         requested entries are no longer in {src}{kept}; gateway container not \
                         running — next action: fix the underlying failure, then apply the \
                         current configuration {scope}egresslock ensure {profile}"
                    ));
                } else if !tracker.owned_contains(gwname) && obs == ContainerLiveness::Running {
                    lines.push(format!(
                        "disallow: nothing was revoked — the reinstall failed before the new \
                         allowlist was applied, and the allowlist could not be put back after \
                         a retry — state: the requested entries are no longer in {src}{kept}; this \
                         attempt did not restart or replace the running gateway, which still \
                         serves them — next action: fix the underlying failure, then either \
                         put the entries back and retry:\nrun {scope}egresslock allow \
                         {profile} {entries}\nthen run {scope}egresslock disallow {profile} \
                         {entries}\nor keep the removal and apply it:\nrun {scope}egresslock \
                         ensure {profile}"
                    ));
                    lines.push(sp2w);
                } else {
                    lines.push(format!(
                        "disallow: nothing was revoked — the reinstall failed before the new \
                         allowlist was applied, and the allowlist could not be put back after \
                         a retry — state: the requested entries are no longer in {src}{kept}; \
                         gateway container state could not be determined (it may still be \
                         serving them) — next action: fix the underlying failure, then either \
                         put the entries back and retry:\nrun {scope}egresslock allow {profile} \
                         {entries}\nthen run {scope}egresslock disallow {profile} {entries}\nor \
                         keep the removal and apply it:\nrun {scope}egresslock ensure {profile}"
                    ));
                    lines.push(sp2w);
                }
            }
            // EGL-395 S-P5: publication committed, activation not
            // proved — one state-true variant covers every running or
            // indeterminate container.
            Some(GatewayApplyProgress::CommittedUnactivated) => {
                if tracker.removed_contains(gwname) {
                    lines.push(format!(
                        "disallow: the new allowlist was written into the gateway's \
                         configuration, but the reinstall failed after that — state: the \
                         requested entries are no longer in {src}; gateway container \
                         '{gwname}' removed by the failed reinstall's cleanup (it is not \
                         serving anything) — next action: fix the underlying failure, then \
                         apply the current configuration {scope}egresslock ensure {profile}"
                    ));
                } else if obs == ContainerLiveness::NotRunning {
                    lines.push(format!(
                        "disallow: the new allowlist was written into the gateway's \
                         configuration, but the reinstall failed after that — state: the \
                         requested entries are no longer in {src}; gateway container \
                         '{gwname}' not running (its removal was not confirmed) — next \
                         action: fix the underlying failure, then apply the current \
                         configuration {scope}egresslock ensure {profile}"
                    ));
                } else {
                    lines.push(format!(
                        "disallow: the new allowlist was written into the gateway's \
                         configuration, but this run could not confirm the running gateway \
                         loaded it — state: the requested entries are no longer in {src}; \
                         {}the previous configuration may still be active — next action: run \
                         {scope}egresslock ensure {profile}",
                        if obs == ContainerLiveness::Unknown {
                            "the gateway container state could not be determined; "
                        } else {
                            ""
                        }
                    ));
                    // The EGL-394 surviving-session warning, in the
                    // S-P5 wording (`:2271`/`:2274`).
                    lines.push(sp2w);
                }
            }
            // Committed and activated: never restore — name the state
            // and the recovery (`:2276-2287`).
            Some(GatewayApplyProgress::Activated) => {
                if tracker.removed_contains(gwname) {
                    lines.push(format!(
                        "disallow: the new allowlist was written into the gateway's \
                         configuration, but the reinstall failed after that — state: the \
                         requested entries are no longer in {src}; gateway container \
                         '{gwname}' removed by the failed reinstall's cleanup (it is not \
                         serving anything) — next action: fix the underlying failure, then \
                         apply the current configuration {scope}egresslock ensure {profile}"
                    ));
                } else if tracker.owned_contains(gwname) {
                    // S-P3n only when the name is provably not
                    // registered (the EGL-217 cleanup skipped it); a
                    // failed `ps -a` is unknown, never "absent".
                    if obs == ContainerLiveness::NotRunning
                        && observe_container_registration(backend, gwname)
                            == ContainerRegistration::Absent
                    {
                        lines.push(format!(
                            "disallow: the new allowlist was written into the gateway's \
                             configuration, but the reinstall failed after that — state: the \
                             requested entries are no longer in {src}; gateway container \
                             '{gwname}' not running (its removal was not confirmed) — next \
                             action: fix the underlying failure, then apply the current \
                             configuration {scope}egresslock ensure {profile}"
                        ));
                    } else {
                        lines.push(format!(
                            "disallow: the new allowlist was written into the gateway's \
                             configuration, but the reinstall failed after that — state: the \
                             requested entries are no longer in {src}; gateway container \
                             '{gwname}' still running (its removal failed) — next action: fix \
                             the underlying failure, then remove the gateway by hand \
                             {scope}podman rm -f {gwname}\nthen apply the current \
                             configuration {scope}egresslock ensure {profile}"
                        ));
                    }
                } else {
                    lines.push(format!(
                        "disallow: the new allowlist was written into the gateway's \
                         configuration, but the reinstall failed after that — state: the \
                         requested entries are no longer in {src}; the new allowlist is in \
                         the gateway's configuration — next action: fix the underlying \
                         failure, then apply the current configuration {scope}egresslock \
                         ensure {profile}"
                    ));
                }
            }
        }
        if tracker.removed_contains(anchor) {
            lines.push(format!(
                "disallow: note: the failed reinstall removed containers it had started for \
                 profile '{profile}' — if the profile is not running now, start it again \
                 {scope}egresslock ensure {profile}"
            ));
        }
    }
}

/// `disallow_proxy_restore_source` parity (`egresslock:2112-2138`) —
/// the pre-image restore by same-directory rename, one bounded retry:
/// a destination that is not a plain file or symlink (a directory,
/// R-EGL-389-2 F1) is a host-level failure — the backup is retained.
/// Success is the post-state, never `mv`'s exit status: once the
/// backup is gone and a file or symlink is at `src`, the pre-image is
/// back — even when the rename landed and then returned nonzero
/// (EGL-473).
fn disallow_proxy_restore_source(src: &Path, backup: &Path, retry_interval: Duration) -> bool {
    // `[[ -e "$backup" || -L "$backup" ]]` — a dangling backup link
    // still counts (the `-L` arm).
    let backup_exists = fs::metadata(backup).is_ok() || fs::symlink_metadata(backup).is_ok();
    if !backup_exists {
        return false;
    }
    for attempt in 1..=2 {
        // `-e && ! -f && ! -L` — the leaf-destination refusal (each
        // test follows symlinks except `-L` itself).
        let e = fs::metadata(src).is_ok();
        let f = fs::metadata(src).is_ok_and(|m| m.is_file());
        let l = fs::symlink_metadata(src).is_ok_and(|m| m.is_symlink());
        if e && !f && !l {
            if attempt == 1 {
                std::thread::sleep(retry_interval);
            }
            continue;
        }
        // `mv -T -f` — a plain rename onto the destination (never a
        // move-into); errors are ignored and the post-state decides.
        let _ = fs::rename(backup, src);
        let backup_gone = fs::metadata(backup).is_err() && fs::symlink_metadata(backup).is_err();
        let src_leaf = fs::metadata(src).is_ok_and(|m| m.is_file())
            || fs::symlink_metadata(src).is_ok_and(|m| m.is_symlink());
        if backup_gone && src_leaf {
            return true;
        }
        if attempt == 1 {
            std::thread::sleep(retry_interval);
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::backend::RuntimeError;
    use crate::mock::{MockBackend, MockOp, MockValue};
    use egl_model::pins::{union_pending_entry, PinKey};
    use egl_sys::fs::{set_dirsync_fail_for_path, set_dirsync_fails, HardLinkBackup};
    use egl_sys::signal::MAX_SIGNAL_MESSAGE;
    use std::os::unix::fs::PermissionsExt;
    use std::str::FromStr;

    const NFT: &str = "/usr/sbin/nft";

    fn profile() -> ProfileName {
        ProfileName::from_str("main").unwrap()
    }

    fn scope() -> ScopePrefix {
        ScopePrefix::from_account(0, None)
    }

    fn scratch_dir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir()
            .join("opencode")
            .join(format!("egl682-unwind-{tag}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("scratch dir");
        dir
    }

    /// Clear the injected directory-sync failure hooks even when an
    /// assertion panics, so `--test-threads=1` cannot leak one into the
    /// next test on the same thread.
    struct ClearInjectedFailures;

    impl Drop for ClearInjectedFailures {
        fn drop(&mut self) {
            set_dirsync_fails(false);
            set_dirsync_fail_for_path(None, 0, 0);
        }
    }

    /// A cleanup harness with a scripted `ps` list answer.
    fn unwind_harness(ps_names: MockValue) -> (MockBackend, EnsureUnwindTracker) {
        let mock = MockBackend::new();
        mock.set_op_responder(Box::new(move |op| match op {
            MockOp::PsNames { .. } => Some(ps_names.clone()),
            MockOp::RmForceRetry { .. } => Some(MockValue::Void),
            _ => None,
        }));
        (mock, EnsureUnwindTracker::new())
    }

    // --- EnsureUnwindTracker: EGL-217 owned-only removal ---------------

    #[test]
    fn cleanup_removes_only_registered_owned_names() {
        let mock = MockBackend::new();
        mock.set_op_responder(Box::new(|op| match op {
            MockOp::PsNames {
                include_stopped, ..
            } if *include_stopped => Some(MockValue::StrList(vec![
                "egresslock-anchor-main".to_owned(),
                "unrelated".to_owned(),
            ])),
            _ => None,
        }));
        let mut tracker = EnsureUnwindTracker::new();
        tracker.own_container("egresslock-anchor-main");
        tracker.own_container("egresslock-gateway-main");
        tracker.own_container("egresslock-gateway-main"); // idempotent
        let mut lines = Vec::new();
        tracker.ensure_cleanup(&mock, &mut lines);
        // Only the anchor is registered; the gateway name is absent
        // from `ps -a` and is skipped.
        assert_eq!(
            lines,
            vec!["removed container 'egresslock-anchor-main' (rm -f)"]
        );
        assert_eq!(tracker.removed_containers(), ["egresslock-anchor-main"]);
        assert_eq!(tracker.owned_containers().len(), 2);
    }

    #[test]
    fn cleanup_removal_failure_names_the_manual_command() {
        let mock = MockBackend::new();
        mock.set_op_responder(Box::new(|op| match op {
            MockOp::PsNames { .. } => {
                Some(MockValue::StrList(
                    vec!["egresslock-anchor-main".to_owned()],
                ))
            }
            MockOp::RmForceRetry { name } if name == "egresslock-anchor-main" => {
                Some(MockValue::Err(RuntimeError::CommandFailed {
                    command: "podman rm -f".to_owned(),
                    status_code: Some(125),
                    stderr: "cannot remove a running container".to_owned(),
                }))
            }
            _ => None,
        }));
        let mut tracker = EnsureUnwindTracker::new();
        tracker.own_container("egresslock-anchor-main");
        let mut lines = Vec::new();
        tracker.ensure_cleanup(&mock, &mut lines);
        assert_eq!(
            lines,
            vec![concat!(
                "cleanup: removal failed: cannot remove a running container — container ",
                "'egresslock-anchor-main' could not be removed and may still be running; ",
                "remove it manually: 'podman rm -f egresslock-anchor-main'"
            )
            .to_owned()]
        );
        assert!(tracker.removed_containers().is_empty());
    }

    #[test]
    fn wedged_ps_attempts_removal_of_every_owned_name() {
        let mock = MockBackend::new();
        mock.set_op_responder(Box::new(|op| match op {
            MockOp::PsNames { .. } => Some(MockValue::Err(RuntimeError::TimedOut {
                limit: Duration::from_secs(5),
                killed_after_grace: false,
            })),
            MockOp::RmForceRetry { .. } => Some(MockValue::Void),
            _ => None,
        }));
        let mut tracker = EnsureUnwindTracker::new();
        tracker.own_container("a");
        tracker.own_container("b");
        let mut lines = Vec::new();
        tracker.ensure_cleanup(&mock, &mut lines);
        assert_eq!(
            lines,
            vec![
                "removed container 'a' (rm -f)".to_owned(),
                "removed container 'b' (rm -f)".to_owned(),
            ]
        );
    }

    #[test]
    fn direct_flush_step_window_suppresses_container_removal() {
        // The oracle DOES list the owned container, so deleting the
        // EGL-460-D5 window guard would remove it and emit the removal
        // line — the empty result below is the guard's effect, not a
        // vacuous "nothing was registered".
        let (mock, mut tracker) =
            unwind_harness(MockValue::StrList(
                vec!["egresslock-anchor-main".to_owned()],
            ));
        tracker.own_container("egresslock-anchor-main");
        tracker.enter_direct_flush_step();
        let mut lines = Vec::new();
        tracker.ensure_cleanup(&mock, &mut lines);
        assert!(lines.is_empty());
        assert!(tracker.removed_containers().is_empty());
        // Outside the window the same registered name is removed —
        // proving the mock's answer is removable and the window is
        // the only reason it survived above.
        tracker.exit_direct_flush_step();
        let mut lines = Vec::new();
        tracker.ensure_cleanup(&mock, &mut lines);
        assert_eq!(
            lines,
            vec!["removed container 'egresslock-anchor-main' (rm -f)"]
        );
        assert_eq!(tracker.removed_containers(), ["egresslock-anchor-main"]);
    }

    // --- EnsureUnwindTracker: EGL-707 signal disclosures -----------------

    #[test]
    fn signal_state_arms_one_disclosure_per_unique_owned_name() {
        let mut tracker = EnsureUnwindTracker::new();
        tracker.own_container("a");
        assert_eq!(
            tracker.signal_slot_count(),
            0,
            "an unattached tracker arms no signal slots"
        );
        tracker.attach_signal_state(&profile(), false);
        tracker.own_container("a");
        tracker.own_container("a"); // idempotent: no second slot
        tracker.own_container("b");
        assert_eq!(tracker.signal_slot_count(), 2, "one slot per unique name");
        tracker.arm_pin_signal_disclosure();
        tracker.arm_pin_signal_disclosure(); // idempotent
        assert_eq!(tracker.signal_slot_count(), 3, "the pin slot arms once");
        tracker.disarm_pin_signal_disclosure();
        assert_eq!(tracker.signal_slot_count(), 2);
        tracker.disarm_signal_disclosures();
        assert_eq!(
            tracker.signal_slot_count(),
            0,
            "the success twin disarms all"
        );
    }

    #[test]
    fn signal_lines_are_byte_pinned_and_fit_the_slot() {
        let profile = profile();
        let container = container_signal_line(&profile, "egresslock-anchor-main");
        assert_eq!(
            container,
            concat!(
                "ensure: a signal stopped this run — container 'egresslock-anchor-main' ",
                "(started or replaced by this run) may still be running; next action: ",
                "re-run egresslock ensure main to converge the profile\n"
            )
        );
        assert!(container.len() <= MAX_SIGNAL_MESSAGE);
        let pin = pin_signal_line(&profile, false);
        assert_eq!(
            pin,
            concat!(
                "ensure: this run applied new firewall rules for profile 'main' but was ",
                "stopped by a signal before it updated the pin record (the stored list of ",
                "allowed addresses) — state: not probed (the run was stopped before it could ",
                "check); the pin record may not match — note: a later \"egresslock verify ",
                "main\" names a pin-record mismatch if the stored list differs, and can pass ",
                "if the stored pins already match or the profile has no allow-hosts — next ",
                "action: re-run egresslock ensure main\n"
            )
        );
        assert!(pin.len() <= MAX_SIGNAL_MESSAGE);
        let lane = pin_signal_line(&profile, true);
        assert_eq!(
            lane,
            concat!(
                "ensure: this run applied new firewall rules for profile 'main' but was ",
                "stopped by a signal before it updated the pin record (the stored list of ",
                "allowed addresses) — state: not probed (the run was stopped before it could ",
                "check); the pin record may not match — note: a later \"egresslock verify ",
                "main\" names a pin-record mismatch if the stored list differs, and can pass ",
                "if the stored pins already match or the profile has no allow-hosts\n"
            )
        );
        assert!(lane.len() <= MAX_SIGNAL_MESSAGE);
        assert!(
            !lane.contains("next action"),
            "the in-lane variant drops the next-action tail"
        );
    }

    /// EGL-707 F4 / EGL-751 P1 / EGL-782: the pin line grows three
    /// bytes per profile byte (`473 + 3*|profile|`), so derive the
    /// longest name whose line still fits the fixed signal slot after
    /// EGL-782 raised `MSG_LEN` to 1024. Pin that boundary: a later
    /// line edit that pushed it over would silently start cutting the
    /// honesty tail for names that fit today. Longer names are the
    /// pre-existing `encode_msg` truncation the F4 row records (no
    /// profile-name cap is added).
    #[test]
    fn signal_lines_fit_the_longest_supported_profile_name() {
        let one = ProfileName::from_str("p").unwrap();
        let fixed = pin_signal_line(&one, false).len() - 3;
        let name_len = (MAX_SIGNAL_MESSAGE - fixed) / 3;
        let name = "p".repeat(name_len);
        let maximal = ProfileName::from_str(&name).unwrap();
        let pin = pin_signal_line(&maximal, false);
        assert_eq!(
            pin.len(),
            fixed + 3 * name_len,
            "the pin line grows three bytes per profile byte"
        );
        assert!(pin.len() <= MAX_SIGNAL_MESSAGE);
        assert!(
            pin.len() + 3 > MAX_SIGNAL_MESSAGE,
            "this is the longest profile name whose pin line still fits"
        );
        assert!(
            pin.ends_with(&format!("next action: re-run egresslock ensure {name}\n")),
            "the longest fitting line keeps its full honesty tail: {pin}"
        );
        let lane = pin_signal_line(&maximal, true);
        assert!(lane.len() <= MAX_SIGNAL_MESSAGE);
        let anchor = format!("egresslock-anchor-{name}");
        let container = container_signal_line(&maximal, &anchor);
        assert!(container.len() <= MAX_SIGNAL_MESSAGE);
        assert!(container.ends_with(&format!(
            "re-run egresslock ensure {name} to converge the profile\n"
        )));
    }

    // --- EnsureUnwindTracker: EGL-391 pin-state disclosure --------------

    #[test]
    fn pin_disclose_probes_the_chain_only_through_a_running_holder() {
        let mock = MockBackend::new();
        mock.set_op_responder(Box::new(|op| match op {
            MockOp::PsNames {
                include_stopped, ..
            } if !include_stopped => {
                Some(MockValue::StrList(
                    vec!["egresslock-anchor-main".to_owned()],
                ))
            }
            _ => None,
        }));
        mock.set_responder(Box::new(|argv, _stdin| {
            let line = argv
                .iter()
                .map(|a| a.to_string_lossy().into_owned())
                .collect::<Vec<_>>()
                .join(" ");
            if line == format!("{NFT} list chain inet egresslock p_main") {
                Ok(crate::backend::CommandOutput {
                    status_code: Some(0),
                    stdout: b"table inet egresslock".to_vec(),
                    stderr: Vec::new(),
                })
            } else {
                panic!("unexpected unshare argv: {line}");
            }
        }));
        let mut swapped = EnsureUnwindTracker::new();
        swapped.record_swap_progress(SwapProgress::SwappedPinsUncommitted);
        swapped.record_readback_proven(true);
        let mut lines = Vec::new();
        swapped.pin_state_disclose(
            &mock,
            Path::new(NFT),
            &profile(),
            &scope(),
            false,
            &mut lines,
        );
        assert_eq!(lines.len(), 1);
        assert!(lines[0].starts_with(concat!(
            "ensure: this run applied new firewall rules for profile 'main' but did not ",
            "update the pin record (the stored list of allowed addresses) — state: firewall ",
            "rules are present (holder container running);"
        )));
        assert!(lines[0].ends_with(concat!(
            "note: a later \"egresslock verify main\" names a pin-record mismatch if the ",
            "stored list differs, and can pass if the stored pins already match or the ",
            "profile has no allow-hosts — next action: fix the underlying failure, then ",
            "inspect and re-run as the account: egresslock ensure main"
        )));
        // EGL-737 D1: the default (no recorded evidence) is the
        // unproven lead, with the same state clause and tail.
        let mut unproven = EnsureUnwindTracker::new();
        unproven.record_swap_progress(SwapProgress::SwappedPinsUncommitted);
        let mut lines = Vec::new();
        unproven.pin_state_disclose(
            &mock,
            Path::new(NFT),
            &profile(),
            &scope(),
            false,
            &mut lines,
        );
        assert_eq!(lines.len(), 1);
        assert!(lines[0].starts_with(concat!(
            "ensure: this run could not confirm it applied new firewall rules for profile ",
            "'main' and did not update the pin record (the stored list of allowed addresses) ",
            "— state: firewall rules are present (holder container running);"
        )));
        assert!(lines[0].ends_with(concat!(
            "note: a later \"egresslock verify main\" names a pin-record mismatch if the ",
            "stored list differs, and can pass if the stored pins already match or the ",
            "profile has no allow-hosts — next action: fix the underlying failure, then ",
            "inspect and re-run as the account: egresslock ensure main"
        )));
        // Pre-swap and pinned runs stay silent.
        let mut quiet = Vec::new();
        EnsureUnwindTracker::new().pin_state_disclose(
            &mock,
            Path::new(NFT),
            &profile(),
            &scope(),
            false,
            &mut quiet,
        );
        let mut pinned = EnsureUnwindTracker::new();
        pinned.record_swap_progress(SwapProgress::SwappedAndPinned);
        pinned.pin_state_disclose(
            &mock,
            Path::new(NFT),
            &profile(),
            &scope(),
            false,
            &mut quiet,
        );
        assert!(quiet.is_empty());
    }

    #[test]
    fn pin_disclose_classifies_absent_chain_and_read_failures() {
        let mock = MockBackend::new();
        mock.set_op_responder(Box::new(|op| match op {
            MockOp::PsNames {
                include_stopped, ..
            } if !include_stopped => {
                Some(MockValue::StrList(
                    vec!["egresslock-anchor-main".to_owned()],
                ))
            }
            _ => None,
        }));
        mock.set_responder(Box::new(|_argv, _stdin| {
            Ok(crate::backend::CommandOutput {
                status_code: Some(1),
                stdout: Vec::new(),
                stderr: b"No such file or directory".to_vec(),
            })
        }));
        let mut tracker = EnsureUnwindTracker::new();
        tracker.record_swap_progress(SwapProgress::SwappedPinsUncommitted);
        let mut lines = Vec::new();
        tracker.pin_state_disclose(
            &mock,
            Path::new(NFT),
            &profile(),
            &scope(),
            false,
            &mut lines,
        );
        assert!(
            lines[0].contains("state: firewall chain absent (holder container running);"),
            "{}",
            lines[0]
        );

        // A different failure keeps the unreadable wording, and a
        // failed ps keeps the unknown wording without probing nft.
        mock.set_responder(Box::new(|_argv, _stdin| {
            Ok(crate::backend::CommandOutput {
                status_code: Some(1),
                stdout: Vec::new(),
                stderr: b"Operation not permitted".to_vec(),
            })
        }));
        let mut lines = Vec::new();
        tracker.pin_state_disclose(
            &mock,
            Path::new(NFT),
            &profile(),
            &scope(),
            false,
            &mut lines,
        );
        assert!(
            lines[0]
                .contains("state: firewall presence could not be read (holder container running);"),
            "{}",
            lines[0]
        );

        mock.set_op_responder(Box::new(|op| match op {
            MockOp::PsNames { .. } => {
                Some(MockValue::Err(RuntimeError::Unsupported("ps".to_owned())))
            }
            _ => None,
        }));
        let mut lines = Vec::new();
        tracker.pin_state_disclose(
            &mock,
            Path::new(NFT),
            &profile(),
            &scope(),
            false,
            &mut lines,
        );
        assert!(
            lines[0].contains(
                "state: firewall presence could not be read (holder container state unknown);"
            ),
            "{}",
            lines[0]
        );
        let mut lines = Vec::new();
        // A not-running holder never reaches the chain probe.
        mock.set_op_responder(Box::new(|op| match op {
            MockOp::PsNames { .. } => Some(MockValue::StrList(Vec::new())),
            _ => None,
        }));
        tracker.pin_state_disclose(
            &mock,
            Path::new(NFT),
            &profile(),
            &scope(),
            false,
            &mut lines,
        );
        assert!(
            lines[0].contains("state: firewall not proved live (holder container not running);"),
            "{}",
            lines[0]
        );
    }

    #[test]
    fn pin_disclose_suppresses_the_next_action_inside_a_lane() {
        let mock = MockBackend::new();
        mock.set_op_responder(Box::new(|op| match op {
            MockOp::PsNames { .. } => Some(MockValue::StrList(Vec::new())),
            _ => None,
        }));
        let mut tracker = EnsureUnwindTracker::new();
        tracker.record_swap_progress(SwapProgress::SwappedPinsUncommitted);
        let mut lines = Vec::new();
        tracker.pin_state_disclose(
            &mock,
            Path::new(NFT),
            &profile(),
            &scope(),
            true,
            &mut lines,
        );
        assert_eq!(lines.len(), 1);
        assert!(!lines[0].contains("next action"), "{}", lines[0]);
    }

    // --- run_failure_unwind ordering ------------------------------------

    #[test]
    fn failure_unwind_orders_cleanup_lane_then_pin_disclosure() {
        let mock = MockBackend::new();
        mock.set_op_responder(Box::new(|op| match op {
            MockOp::PsNames {
                include_stopped, ..
            } => {
                if *include_stopped {
                    Some(MockValue::StrList(
                        vec!["egresslock-anchor-main".to_owned()],
                    ))
                } else {
                    Some(MockValue::StrList(Vec::new()))
                }
            }
            MockOp::RmForceRetry { .. } => Some(MockValue::Void),
            _ => None,
        }));
        let mut tracker = EnsureUnwindTracker::new();
        tracker.own_container("egresslock-anchor-main");
        tracker.record_swap_progress(SwapProgress::SwappedPinsUncommitted);
        let mut host = DisallowHostState::new(
            profile(),
            scratch_dir("order").join("egresslock.conf"),
            DirectHost::from_str("example.com").unwrap(),
            Port::from_str("443").unwrap(),
        );
        host.mark_conf_deleted(b"preimage".to_vec());
        host.mark_swapped();
        let lines = tracker.run_failure_unwind(
            &mock,
            Path::new(NFT),
            &profile(),
            &scope(),
            Some(DisallowLane::Host(&mut host)),
        );
        // (1) the cleanup line, (2) the lane's f1-ii line, (3) the pin
        // line with its next-action tail suppressed.
        assert_eq!(lines.len(), 3);
        assert_eq!(
            lines[0],
            "removed container 'egresslock-anchor-main' (rm -f)"
        );
        assert!(lines[1].starts_with("disallow --direct: the revocation is only half done"));
        // EGL-737 D1: no readback evidence recorded -> unproven lead.
        assert!(lines[2]
            .starts_with("ensure: this run could not confirm it applied new firewall rules"));
        assert!(!lines[2].contains("next action"), "{}", lines[2]);
    }

    // --- DisallowHostState: EGL-480 pre-delete silent unwind ------------

    #[test]
    fn pre_delete_failure_unwinds_the_pending_record_silently() {
        let dir = scratch_dir("predelete");
        let pending_path = dir.join("main.revoke-pending");
        let key = PinKey {
            host: DirectHost::from_str("example.com").unwrap(),
            port: Port::from_str("443").unwrap(),
        };
        // A prior entry for another host exists; this run's union
        // wrote a fresh entry for the target.
        let (record, _union, token) = union_pending_entry(
            None,
            key.clone(),
            &[egl_model::net::StrictIpv4::from_str("203.0.113.7").unwrap()],
        )
        .unwrap();
        fs::write(&pending_path, record.to_bytes()).unwrap();
        let mut host = DisallowHostState::new(
            profile(),
            dir.join("egresslock.conf"),
            key.host.clone(),
            key.port,
        );
        host.arm_pending_unwind(PendingRevocationUnwind {
            path: pending_path.clone(),
            token,
        });
        let tracker = EnsureUnwindTracker::new();
        let mut lines = Vec::new();
        host.disclose_failure(&tracker, &scope(), &mut lines);
        assert!(lines.is_empty());
        // The fresh entry is gone: the rewind dropped it and the
        // record became empty, so the file is unlinked.
        assert!(!pending_path.exists());
    }

    #[test]
    fn pending_unwind_restores_a_prior_line_byte_for_byte() {
        let dir = scratch_dir("priorline");
        let pending_path = dir.join("main.revoke-pending");
        let key = PinKey {
            host: DirectHost::from_str("example.com").unwrap(),
            port: Port::from_str("443").unwrap(),
        };
        let other_key = PinKey {
            host: DirectHost::from_str("other.example").unwrap(),
            port: Port::from_str("8443").unwrap(),
        };
        // A prior record holds an older union for the same key.
        let ip = |s: &str| egl_model::net::StrictIpv4::from_str(s).unwrap();
        let (prior, _, _) = union_pending_entry(None, key.clone(), &[ip("198.51.100.1")]).unwrap();
        fs::write(&pending_path, prior.to_bytes()).unwrap();
        let (record, _, token) = union_pending_entry(
            Some(&prior),
            key.clone(),
            &[ip("198.51.100.1"), ip("198.51.100.2")],
        )
        .unwrap();
        fs::write(&pending_path, record.to_bytes()).unwrap();
        let mut host = DisallowHostState::new(
            profile(),
            dir.join("egresslock.conf"),
            key.host.clone(),
            key.port,
        );
        host.arm_pending_unwind(PendingRevocationUnwind {
            path: pending_path.clone(),
            token,
        });
        // Also prove an unrelated entry survives the rewind.
        let (with_other, _, _) =
            union_pending_entry(Some(&record), other_key, &[ip("203.0.113.9")]).unwrap();
        fs::write(&pending_path, with_other.to_bytes()).unwrap();
        let tracker = EnsureUnwindTracker::new();
        let mut lines = Vec::new();
        host.disclose_failure(&tracker, &scope(), &mut lines);
        assert!(lines.is_empty());
        // The rewind restored the prior line byte-for-byte and kept
        // the unrelated entry.
        let bytes = fs::read(&pending_path).unwrap();
        let mut expected = prior.to_bytes();
        expected.extend_from_slice(b"other.example|8443 203.0.113.9\n");
        assert_eq!(bytes, expected);
    }

    // --- DisallowHostState: EGL-305 S1 / S2 ------------------------------

    #[test]
    fn deleted_pre_swap_failure_restores_the_preimage_s1() {
        let dir = scratch_dir("s1");
        let conf = dir.join("egresslock.conf");
        let preimage = b"rule allow-host example.com 443\n".to_vec();
        fs::write(&conf, &preimage).unwrap();
        fs::set_permissions(&conf, fs::Permissions::from_mode(0o640)).unwrap();
        let pending_path = dir.join("main.revoke-pending");
        let key = PinKey {
            host: DirectHost::from_str("example.com").unwrap(),
            port: Port::from_str("443").unwrap(),
        };
        let (record, _, token) = union_pending_entry(
            None,
            key.clone(),
            &[egl_model::net::StrictIpv4::from_str("203.0.113.7").unwrap()],
        )
        .unwrap();
        fs::write(&pending_path, record.to_bytes()).unwrap();

        // The delete rewrote the conf; the failed reinstall follows.
        fs::write(&conf, b"rule allow-host other.example 8443\n").unwrap();
        let mut host = DisallowHostState::new(profile(), conf.clone(), key.host.clone(), key.port);
        host.arm_pending_unwind(PendingRevocationUnwind {
            path: pending_path.clone(),
            token,
        });
        host.mark_conf_deleted(preimage.clone());
        let mut tracker = EnsureUnwindTracker::new();
        tracker.own_container("egresslock-anchor-main");
        let mut lines = Vec::new();
        // Cleanup already removed the anchor before the lane ran.
        tracker
            .removed_containers
            .push("egresslock-anchor-main".to_owned());
        host.disclose_failure(&tracker, &scope(), &mut lines);
        assert_eq!(lines.len(), 2);
        assert_eq!(
            lines[0],
            concat!(
                "disallow --direct: nothing was revoked — the reinstall failed before the ",
                "policy was replaced and the rule was put back — state: rule restored, ",
                "ruleset not replaced (the rule is back in the config; the revocation ended ",
                "no connection) — next action: fix the underlying failure, then retry: ",
                "egresslock disallow main example.com:443 --direct"
            )
            .to_owned()
        );
        assert_eq!(
            lines[1],
            concat!(
                "disallow --direct: note: the failed reinstall removed containers it had ",
                "started for profile 'main' — if the profile is not running now, start it ",
                "again as the account: egresslock ensure main"
            )
            .to_owned()
        );
        // The conf is byte-exact back and the pending record is gone.
        assert_eq!(fs::read(&conf).unwrap(), preimage);
        assert!(!pending_path.exists());
    }

    #[test]
    fn deleted_pre_swap_restore_failure_discloses_s2_and_keeps_the_record() {
        let dir = scratch_dir("s2");
        let conf = dir.join("egresslock.conf");
        // EGL-539-D1: the trap must never flatten a link — a symlinked
        // conf makes the restore fail and selects S2.
        let real = dir.join("real.conf");
        fs::write(&real, b"rule allow-host example.com 443\n").unwrap();
        std::os::unix::fs::symlink("real.conf", &conf).unwrap();
        let pending_path = dir.join("main.revoke-pending");
        let key = PinKey {
            host: DirectHost::from_str("example.com").unwrap(),
            port: Port::from_str("443").unwrap(),
        };
        let (record, _, token) = union_pending_entry(
            None,
            key.clone(),
            &[egl_model::net::StrictIpv4::from_str("203.0.113.7").unwrap()],
        )
        .unwrap();
        fs::write(&pending_path, record.to_bytes()).unwrap();
        let mut host = DisallowHostState::new(profile(), conf.clone(), key.host.clone(), key.port);
        host.arm_pending_unwind(PendingRevocationUnwind {
            path: pending_path.clone(),
            token,
        });
        host.mark_conf_deleted(b"preimage".to_vec());
        let tracker = EnsureUnwindTracker::new();
        let mut lines = Vec::new();
        host.disclose_failure(&tracker, &scope(), &mut lines);
        assert_eq!(lines.len(), 2);
        assert_eq!(
            lines[0],
            concat!(
                "disallow --direct: nothing was revoked — the reinstall failed before the ",
                "policy was replaced, and the rule could not be put back — state: config ",
                "line removed, ruleset not replaced (the revocation ended no connection) — ",
                "next action: fix the underlying failure, then put the rule back and retry: ",
                "egresslock allow main example.com:443 --direct, then egresslock disallow ",
                "main example.com:443 --direct"
            )
            .to_owned()
        );
        assert_eq!(
            lines[1],
            concat!(
                "disallow --direct: warning: a pending-revocation record is in place, so a ",
                "plain 'egresslock ensure main' will finish the revocation (it removes the ",
                "rule from the firewall and ends the connections the policy no longer ",
                "allows). To abort instead, restore the rule first (the allow command above)."
            )
            .to_owned()
        );
        // The link is intact and the record stays armed.
        assert!(fs::symlink_metadata(&conf).unwrap().is_symlink());
        assert!(pending_path.exists());
    }

    /// EGL-781 R2: `FsError::DirSync` from the preimage restore is the
    /// honest durability-uncertain arm, not S2: the restored rule is on
    /// disk, the record stays armed (fail-closed), and the disclosure
    /// names both outcomes without claiming "config line removed".
    #[test]
    fn deleted_pre_swap_restore_dirsync_failure_discloses_durability_uncertain() {
        let dir = scratch_dir("s1-dirsync");
        let conf = dir.join("egresslock.conf");
        let preimage = b"rule allow-host example.com 443\n".to_vec();
        fs::write(&conf, &preimage).unwrap();
        fs::set_permissions(&conf, fs::Permissions::from_mode(0o640)).unwrap();
        let pending_path = dir.join("main.revoke-pending");
        let key = PinKey {
            host: DirectHost::from_str("example.com").unwrap(),
            port: Port::from_str("443").unwrap(),
        };
        let (record, _, token) = union_pending_entry(
            None,
            key.clone(),
            &[egl_model::net::StrictIpv4::from_str("203.0.113.7").unwrap()],
        )
        .unwrap();
        fs::write(&pending_path, record.to_bytes()).unwrap();
        // The delete rewrote the conf; the failed reinstall triggers the
        // restore, whose own rename lands but whose directory fsync fails.
        fs::write(&conf, b"rule allow-host other.example 8443\n").unwrap();
        let mut host = DisallowHostState::new(profile(), conf.clone(), key.host.clone(), key.port);
        host.arm_pending_unwind(PendingRevocationUnwind {
            path: pending_path.clone(),
            token,
        });
        host.mark_conf_deleted(preimage.clone());
        let mut tracker = EnsureUnwindTracker::new();
        tracker
            .removed_containers
            .push("egresslock-anchor-main".to_owned());
        let mut lines = Vec::new();
        let _clear = ClearInjectedFailures;
        set_dirsync_fail_for_path(Some(&conf), 0, 1);
        host.disclose_failure(&tracker, &scope(), &mut lines);
        let conf_display = conf.display();
        assert_eq!(lines.len(), 3);
        assert_eq!(
            lines[0],
            format!(
                "disallow --direct: nothing was revoked — the reinstall failed before the \
                 policy was replaced and the rule was put back in {conf_display}, but the \
                 parent-directory fsync failed (error 13), so the restore may not survive a \
                 crash — state: rule restored (durability unconfirmed — directory fsync failed \
                 with error 13), ruleset not replaced (the rule is back in the config; the \
                 revocation ended no connection) — next action: inspect {conf_display} before \
                 running ensure or retrying: fix the underlying failure, then either retry: \
                 egresslock disallow main example.com:443 --direct or clear the pending record: \
                 egresslock ensure main"
            )
        );
        assert_eq!(
            lines[1],
            concat!(
                "disallow --direct: warning: a pending-revocation record is still in place, so ",
                "a plain 'egresslock ensure main' will finish the revocation if a crash dropped ",
                "the restored rule (it removes the rule from the firewall and ends the ",
                "connections the policy no longer allows); if the restored rule survives, the ",
                "ensure sees it accepted and clears the record without dropping allowed ",
                "connections. To abort instead, restore the rule first: egresslock allow main ",
                "example.com:443 --direct"
            )
            .to_owned()
        );
        assert_eq!(
            lines[2],
            concat!(
                "disallow --direct: note: the failed reinstall removed containers it had ",
                "started for profile 'main' — if the profile is not running now, start it ",
                "again as the account: egresslock ensure main"
            )
            .to_owned()
        );
        // The restore rename landed on disk, and the pending record was
        // NOT unwound (fail-closed).
        assert_eq!(fs::read(&conf).unwrap(), preimage);
        assert_eq!(fs::read(&pending_path).unwrap(), record.to_bytes());
    }

    // --- DisallowHostState: EGL-460 post-swap rungs + F5/F7 --------------

    #[test]
    fn post_swap_rungs_render_the_460_ladder_with_f5_and_f7() {
        let tracker_plain = EnsureUnwindTracker::new();
        let rungs = [
            (
                DisallowHostProgress::PostSwapUnproven,
                "disallow --direct: the revocation is only half done",
                "conntrack not proven clean",
            ),
            (
                DisallowHostProgress::PostSwapFlushProven,
                "disallow --direct: the revocation is unverified",
                "gateway not verified",
            ),
            (
                DisallowHostProgress::PostSwapPolicyVerified,
                "disallow --direct: the revocation is unconfirmed",
                "gateway not verified",
            ),
            (
                DisallowHostProgress::PostSwapKillProven,
                "disallow --direct: the rule is out of the firewall and this run ended the \
                 connections it could observe were no longer allowed",
                "gateway not verified",
            ),
        ];
        for (rung, prefix, fact) in rungs {
            let mut host = DisallowHostState::new(
                profile(),
                PathBuf::from("/conf/egresslock.conf"),
                DirectHost::from_str("example.com").unwrap(),
                Port::from_str("443").unwrap(),
            );
            host.progress = rung.clone();
            let mut lines = Vec::new();
            host.disclose_failure(&tracker_plain, &scope(), &mut lines);
            assert_eq!(lines.len(), 1, "{rung:?}");
            assert!(lines[0].starts_with(prefix), "{rung:?}: {}", lines[0]);
            assert!(lines[0].contains(fact), "{rung:?}: {}", lines[0]);
        }
        // f1-ii carries no gateway fact and no drop-unauthorized tail.
        let mut host = DisallowHostState::new(
            profile(),
            PathBuf::from("/conf/egresslock.conf"),
            DirectHost::from_str("example.com").unwrap(),
            Port::from_str("443").unwrap(),
        );
        host.progress = DisallowHostProgress::PostSwapUnproven;
        let mut lines = Vec::new();
        host.disclose_failure(&tracker_plain, &scope(), &mut lines);
        assert!(!lines[0].contains("gateway"), "{}", lines[0]);
        assert!(
            lines[0].contains(
                "next action: end the leftover connections: egresslock drop-unauthorized main \
                 443 (drops the connections on port 443"
            ),
            "{}",
            lines[0]
        );

        // F5: a verified gateway that survived cleanup.
        let mut verified = EnsureUnwindTracker::new();
        verified.mark_gateway_verified();
        let mut host = DisallowHostState::new(
            profile(),
            PathBuf::from("/conf/egresslock.conf"),
            DirectHost::from_str("example.com").unwrap(),
            Port::from_str("443").unwrap(),
        );
        host.progress = DisallowHostProgress::PostSwapPolicyVerified;
        let mut lines = Vec::new();
        host.disclose_failure(&verified, &scope(), &mut lines);
        assert!(
            lines[0].contains("ruleset swapped and policy verified, gateway verified;"),
            "{}",
            lines[0]
        );

        // F7: a verified gateway the cleanup removed.
        let mut verified_removed = EnsureUnwindTracker::new();
        verified_removed.mark_gateway_verified();
        verified_removed
            .removed_containers
            .push("egresslock-gateway-main".to_owned());
        let mut lines = Vec::new();
        host.disclose_failure(&verified_removed, &scope(), &mut lines);
        assert!(
            lines[0].contains("gateway verified, then removed by this run's cleanup"),
            "{}",
            lines[0]
        );
        // The proven rungs' shared tail names the scoped commands.
        assert!(
            lines[0].contains(
                "next action: fix the failure above, then run as the account: egresslock \
                 ensure main\nif a connection the policy no longer allows is believed to \
                 have survived"
            ),
            "{}",
            lines[0]
        );
        assert!(
            lines[0].ends_with("run as the account: egresslock drop-unauthorized main 443"),
            "{}",
            lines[0]
        );
    }

    // --- DisallowProxyState: restore branch -------------------------------

    /// EGL-782 R3: the signal-time restore-failure guidance prescribes
    /// the documented `ensure --replace-gateway` recovery with the
    /// surviving-session warning, and the expanded text fits the
    /// raised `MSG_LEN` slot with realistic 120+ char paths (no
    /// silent `encode_msg` truncation).
    #[test]
    fn disallow_signal_restore_error_prescribes_replace_gateway_without_truncation() {
        let dir = scratch_dir("signal-msg");
        let pad_len = 120usize.saturating_sub(dir.as_os_str().len() + 1 + "main-allowlist".len());
        let confdir = dir.join("p".repeat(pad_len));
        fs::create_dir_all(&confdir).unwrap();
        let src = confdir.join("main-allowlist");
        fs::write(&src, b"example.test\nkeep.test\n").unwrap();
        let src_display = src.display().to_string();
        assert!(
            src_display.len() >= 120,
            "a realistic path length: {}",
            src_display.len()
        );
        let backup = HardLinkBackup::freeze_next_to(&src).unwrap();
        let backup_path = backup.path().to_path_buf();
        let proxy =
            DisallowProxyState::new(profile(), src, backup, vec!["example.test".to_owned()]);
        let (ok, err) = proxy.signal_restore_messages(&backup_path);
        assert!(
            ok.len() <= MAX_SIGNAL_MESSAGE,
            "the restore-success line fits the slot: {} > {}",
            ok.len(),
            MAX_SIGNAL_MESSAGE
        );
        assert!(
            err.len() <= MAX_SIGNAL_MESSAGE,
            "the restore-failure line with realistic paths must fit without truncation: {} > {}",
            err.len(),
            MAX_SIGNAL_MESSAGE
        );
        assert!(
            err.contains("egresslock ensure --replace-gateway main"),
            "the prescribed recovery replaces the gateway: {err}"
        );
        assert!(
            err.contains("this drops every proxied session on the profile"),
            "the session-disruption warning is present: {err}"
        );
        assert!(
            err.contains(
                "a plain \"egresslock ensure main\" only reloads the running gateway, so \
                 established proxied sessions to those destinations may keep running until \
                 they close"
            ),
            "the plain-ensure caveat is present: {err}"
        );
        assert!(err.ends_with('\n'), "one-line disclosure keeps its newline");
    }

    #[test]
    fn proxy_uncommitted_and_completed_states_stay_silent() {
        let dir = scratch_dir("silent");
        let src = dir.join("allowlist");
        fs::write(&src, b"a.example\n").unwrap();
        let backup = HardLinkBackup::freeze_next_to(&src).unwrap();
        let mut proxy =
            DisallowProxyState::new(profile(), src.clone(), backup, vec!["a.example".to_owned()]);
        let mock = MockBackend::new();
        let tracker = EnsureUnwindTracker::new();
        let mut lines = Vec::new();
        proxy.disclose_failure(&tracker, &mock, &scope(), &mut lines);
        assert!(lines.is_empty());
        // A completed (disarmed) lane stays silent even when asked.
        proxy.mark_source_committed();
        proxy.mark_completed();
        let mut lines = Vec::new();
        proxy.disclose_failure(&tracker, &mock, &scope(), &mut lines);
        assert!(lines.is_empty());
        assert!(src.exists());
    }

    #[test]
    fn proxy_pre_commit_restore_success_discloses_nothing_was_revoked() {
        let dir = scratch_dir("restore-ok");
        let src = dir.join("allowlist");
        let preimage = b"a.example\nb.example\n".to_vec();
        fs::write(&src, &preimage).unwrap();
        let backup = HardLinkBackup::freeze_next_to(&src).unwrap();
        // The rewrite landed (entry replacement, as the apply path's
        // atomic_write does); the apply failed before commit.
        atomic_write(
            &AtomicWriteSpec {
                path: src.clone(),
                dir_sync: false,
                mode: 0o600,
            },
            b"b.example\n",
        )
        .unwrap();
        let mut proxy =
            DisallowProxyState::new(profile(), src.clone(), backup, vec!["a.example".to_owned()]);
        proxy.set_restore_retry_interval(Duration::ZERO);
        proxy.mark_source_committed();
        let mock = MockBackend::new();
        mock.set_op_responder(Box::new(|op| match op {
            MockOp::PsNames {
                include_stopped, ..
            } if !include_stopped => Some(MockValue::StrList(vec![
                "egresslock-gateway-main".to_owned()
            ])),
            _ => None,
        }));
        let tracker = EnsureUnwindTracker::new();
        let mut lines = Vec::new();
        proxy.disclose_failure(&tracker, &mock, &scope(), &mut lines);
        assert_eq!(lines.len(), 1);
        assert_eq!(
            lines[0],
            concat!(
                "disallow: nothing was revoked — the reinstall failed before the new ",
                "allowlist was applied and the allowlist was put back — state: allowlist ",
                "restored; gateway container running — next action: fix the underlying ",
                "failure, then retry: egresslock disallow main a.example"
            )
            .to_owned()
        );
        assert_eq!(fs::read(&src).unwrap(), preimage);
    }

    #[test]
    fn proxy_restore_failure_selects_sp2_variants_by_ownership_and_liveness() {
        // Owned + running: the container survived the failed cleanup.
        let dir = scratch_dir("sp2s");
        let src = dir.join("allowlist");
        fs::write(&src, b"b.example\n").unwrap();
        let backup = HardLinkBackup::freeze_next_to(&src).unwrap();
        let backup_path = backup.path().to_path_buf();
        let mut proxy =
            DisallowProxyState::new(profile(), src.clone(), backup, vec!["a.example".to_owned()]);
        proxy.set_restore_retry_interval(Duration::ZERO);
        proxy.mark_source_committed();
        let mock = MockBackend::new();
        mock.set_op_responder(Box::new(|op| match op {
            MockOp::PsNames {
                include_stopped, ..
            } if !include_stopped => Some(MockValue::StrList(vec![
                "egresslock-gateway-main".to_owned()
            ])),
            _ => None,
        }));
        let mut tracker = EnsureUnwindTracker::new();
        tracker.own_container("egresslock-gateway-main");
        let mut lines = Vec::new();
        proxy.disclose_failure(&tracker, &mock, &scope(), &mut lines);
        assert_eq!(lines.len(), 2);
        assert!(lines[0].contains(&format!(
            concat!(
                "the requested entries are no longer in {}; the previous file is kept at {}; ",
                "gateway container 'egresslock-gateway-main' still running (its removal ",
                "failed) — next action"
            ),
            src.display(),
            backup_path.display()
        )));
        assert!(lines[1].starts_with(
            "disallow: warning: a plain 'egresslock ensure main' will apply the removal "
        ));

        // Not owned + running: the pre-existing gateway still serves.
        let mut lines = Vec::new();
        let stranger = EnsureUnwindTracker::new();
        proxy.disclose_failure(&stranger, &mock, &scope(), &mut lines);
        assert_eq!(lines.len(), 2);
        assert!(lines[0].contains(&format!(
            concat!(
                "the previous file is kept at {}; this attempt did not restart or replace ",
                "the running gateway, which still serves them"
            ),
            backup_path.display()
        )));
        assert!(lines[1].starts_with("disallow: warning:"));

        // Not running: no sp2w on that variant.
        mock.set_op_responder(Box::new(|op| match op {
            MockOp::PsNames { .. } => Some(MockValue::StrList(Vec::new())),
            _ => None,
        }));
        let mut lines = Vec::new();
        proxy.disclose_failure(&stranger, &mock, &scope(), &mut lines);
        assert_eq!(lines.len(), 1);
        assert!(lines[0].contains(&format!(
            concat!("the previous file is kept at {}; gateway container not running — next action"),
            backup_path.display()
        )));

        // Owned + unknown: the removal failed or was not confirmed.
        mock.set_op_responder(Box::new(|op| match op {
            MockOp::PsNames { .. } => Some(MockValue::Err(RuntimeError::TimedOut {
                limit: Duration::from_secs(1),
                killed_after_grace: false,
            })),
            _ => None,
        }));
        let mut lines = Vec::new();
        proxy.disclose_failure(&tracker, &mock, &scope(), &mut lines);
        assert_eq!(lines.len(), 2);
        assert!(lines[0].contains(&format!(
            concat!(
                "the previous file is kept at {}; gateway container state could not be ",
                "determined (its removal failed or was not confirmed; it may still be ",
                "serving them) — next action"
            ),
            backup_path.display()
        )));
        assert!(lines[1].starts_with("disallow: warning:"));

        // Not owned + unknown: the fallback variant.
        let mut lines = Vec::new();
        proxy.disclose_failure(&stranger, &mock, &scope(), &mut lines);
        assert_eq!(lines.len(), 2);
        assert!(lines[0].contains(&format!(
            concat!(
                "the previous file is kept at {}; gateway container state could not be ",
                "determined (it may still be serving them) — next action"
            ),
            backup_path.display()
        )));
        assert!(lines[1].starts_with("disallow: warning:"));
    }

    #[test]
    fn proxy_restore_failure_removed_gateway_names_the_cleanup() {
        let dir = scratch_dir("sp2r");
        let src = dir.join("allowlist");
        fs::write(&src, b"b.example\n").unwrap();
        let backup = HardLinkBackup::freeze_next_to(&src).unwrap();
        let backup_path = backup.path().to_path_buf();
        let mut proxy =
            DisallowProxyState::new(profile(), src.clone(), backup, vec!["a.example".to_owned()]);
        proxy.set_restore_retry_interval(Duration::ZERO);
        proxy.mark_source_committed();
        let mock = MockBackend::new();
        mock.set_op_responder(Box::new(|op| match op {
            MockOp::PsNames { .. } => Some(MockValue::StrList(Vec::new())),
            _ => None,
        }));
        let mut tracker = EnsureUnwindTracker::new();
        tracker
            .removed_containers
            .push("egresslock-gateway-main".to_owned());
        let mut lines = Vec::new();
        proxy.disclose_failure(&tracker, &mock, &scope(), &mut lines);
        assert_eq!(lines.len(), 1);
        assert!(lines[0].contains(&format!(
            concat!(
                "the requested entries are no longer in {}; the previous file is kept at {}; ",
                "gateway container 'egresslock-gateway-main' removed by the failed apply's ",
                "cleanup (it is not serving anything) — next action"
            ),
            src.display(),
            backup_path.display()
        )));
    }

    // --- DisallowProxyState: S-P4 (PublicationUnknown) -------------------

    #[test]
    fn proxy_publication_unknown_renders_sp4_by_observation() {
        let dir = scratch_dir("sp4");
        let src = dir.join("allowlist");
        fs::write(&src, b"b.example\n").unwrap();
        let backup = HardLinkBackup::freeze_next_to(&src).unwrap();
        let mut proxy =
            DisallowProxyState::new(profile(), src.clone(), backup, vec!["a.example".to_owned()]);
        proxy.mark_source_committed();
        proxy.record_apply_progress(GatewayApplyProgress::PublicationUnknown);
        let mock = MockBackend::new();
        mock.set_op_responder(Box::new(|op| match op {
            MockOp::PsNames { .. } => Some(MockValue::StrList(Vec::new())),
            _ => None,
        }));
        let mut tracker = EnsureUnwindTracker::new();
        tracker
            .removed_containers
            .push("egresslock-gateway-main".to_owned());
        let mut lines = Vec::new();
        proxy.disclose_failure(&tracker, &mock, &scope(), &mut lines);
        assert_eq!(lines.len(), 1);
        assert_eq!(
            lines[0],
            format!(
                concat!(
                    "disallow: the reinstall could not confirm whether the new configuration ",
                    "was published — state: the requested entries are no longer in {}; ",
                    "gateway container 'egresslock-gateway-main' was removed (it is not serving ",
                    "anything) — next action: inspect the gateway, then apply the current ",
                    "configuration as the account: egresslock ensure main"
                ),
                src.display()
            )
        );
        // The source is NOT restored under S-P4.
        assert_eq!(fs::read(&src).unwrap(), b"b.example\n".to_vec());

        // Not-running variant; then the unknown/running shared variant
        // with the sp4_next multi-line tail.
        let mut lines = Vec::new();
        let stranger = EnsureUnwindTracker::new();
        proxy.disclose_failure(&stranger, &mock, &scope(), &mut lines);
        assert_eq!(lines.len(), 1);
        assert!(lines[0].contains("gateway container not running — next action"));

        mock.set_op_responder(Box::new(|op| match op {
            MockOp::PsNames { .. } => Some(MockValue::Err(RuntimeError::TimedOut {
                limit: Duration::from_secs(1),
                killed_after_grace: false,
            })),
            _ => None,
        }));
        let mut lines = Vec::new();
        proxy.disclose_failure(&stranger, &mock, &scope(), &mut lines);
        assert_eq!(lines.len(), 1);
        assert!(lines[0].contains(concat!(
            "the deployed configuration may or may not have been replaced; the gateway ",
            "container state could not be determined; the previous configuration may ",
            "still be active — next action: inspect the gateway, then either put the ",
            "entries back and retry:"
        )));
        assert!(
            lines[0].contains("run as the account: egresslock allow main a.example\n"),
            "{}",
            lines[0]
        );
        assert!(
            lines[0].ends_with("run as the account: egresslock ensure --replace-gateway main"),
            "{}",
            lines[0]
        );

        mock.set_op_responder(Box::new(|op| match op {
            MockOp::PsNames { .. } => Some(MockValue::StrList(vec![
                "egresslock-gateway-main".to_owned()
            ])),
            _ => None,
        }));
        let mut lines = Vec::new();
        proxy.disclose_failure(&stranger, &mock, &scope(), &mut lines);
        assert_eq!(lines.len(), 1);
        assert!(lines[0].contains(
            "the deployed configuration may or may not have been replaced; the previous \
             configuration may still be active — next action:"
        ));
    }

    // --- DisallowProxyState: S-P5 (CommittedUnactivated) ------------------

    #[test]
    fn proxy_committed_unactivated_renders_sp5() {
        let dir = scratch_dir("sp5");
        let src = dir.join("allowlist");
        let src_display = src.display().to_string();
        fs::write(&src, b"b.example\n").unwrap();
        let backup = HardLinkBackup::freeze_next_to(&src).unwrap();
        let mut proxy =
            DisallowProxyState::new(profile(), src, backup, vec!["a.example".to_owned()]);
        proxy.mark_source_committed();
        proxy.record_apply_progress(GatewayApplyProgress::CommittedUnactivated);
        let mock = MockBackend::new();
        mock.set_op_responder(Box::new(|op| match op {
            MockOp::PsNames { .. } => Some(MockValue::StrList(vec![
                "egresslock-gateway-main".to_owned()
            ])),
            _ => None,
        }));
        let tracker = EnsureUnwindTracker::new();
        let mut lines = Vec::new();
        proxy.disclose_failure(&tracker, &mock, &scope(), &mut lines);
        assert_eq!(lines.len(), 2);
        assert_eq!(
            lines[0],
            format!(
                concat!(
                    "disallow: the new allowlist was written into the gateway's configuration, ",
                    "but this run could not confirm the running gateway loaded it — state: the ",
                    "requested entries are no longer in {}; the previous configuration ",
                    "may still be active — next action: run as the account: egresslock ensure ",
                    "main"
                ),
                src_display
            )
        );
        assert!(lines[1].starts_with("disallow: warning:"));

        // Not-running keeps its own string and carries no warning.
        mock.set_op_responder(Box::new(|op| match op {
            MockOp::PsNames { .. } => Some(MockValue::StrList(Vec::new())),
            _ => None,
        }));
        let mut lines = Vec::new();
        proxy.disclose_failure(&tracker, &mock, &scope(), &mut lines);
        assert_eq!(lines.len(), 1);
        assert!(lines[0].contains(
            "gateway container 'egresslock-gateway-main' not running (its removal was not \
             confirmed) — next action"
        ));
    }

    // --- DisallowProxyState: the committed Activated branch ---------------

    #[test]
    fn proxy_activated_branch_selects_sp3_sp3n_and_the_not_owned_cell() {
        let dir = scratch_dir("sp3");
        let src = dir.join("allowlist");
        let src_display = src.display().to_string();
        fs::write(&src, b"b.example\n").unwrap();
        let backup = HardLinkBackup::freeze_next_to(&src).unwrap();
        let mut proxy =
            DisallowProxyState::new(profile(), src, backup, vec!["a.example".to_owned()]);
        proxy.mark_source_committed();
        proxy.record_apply_progress(GatewayApplyProgress::Activated);
        let mock = MockBackend::new();
        mock.set_op_responder(Box::new(|op| match op {
            MockOp::PsNames { .. } => Some(MockValue::StrList(vec![
                "egresslock-gateway-main".to_owned()
            ])),
            _ => None,
        }));
        // Owned + running (registered): the removal failed — the
        // by-hand rm line.
        let mut tracker = EnsureUnwindTracker::new();
        tracker.own_container("egresslock-gateway-main");
        let mut lines = Vec::new();
        proxy.disclose_failure(&tracker, &mock, &scope(), &mut lines);
        assert_eq!(lines.len(), 1);
        assert!(lines[0].contains(concat!(
            "gateway container 'egresslock-gateway-main' still running (its removal failed) ",
            "— next action: fix the underlying failure, then remove the gateway by hand as ",
            "the account: podman rm -f egresslock-gateway-main\nthen apply the current ",
            "configuration as the account: egresslock ensure main"
        )));

        // Owned + not running + provably absent: S-P3n. Both probe
        // arms answer empty (the `include_stopped` distinction is
        // irrelevant for this scripted container list).
        mock.set_op_responder(Box::new(|op| match op {
            MockOp::PsNames { .. } => Some(MockValue::StrList(Vec::new())),
            _ => None,
        }));
        let mut lines = Vec::new();
        proxy.disclose_failure(&tracker, &mock, &scope(), &mut lines);
        assert_eq!(lines.len(), 1);
        assert!(lines[0].contains(
            "gateway container 'egresslock-gateway-main' not running (its removal was not \
             confirmed) — next action"
        ));

        // Owned + not running + unknown registration: never claim
        // S-P3n on a failed `ps -a`.
        mock.set_op_responder(Box::new(|op| match op {
            MockOp::PsNames {
                include_stopped, ..
            } => {
                if *include_stopped {
                    Some(MockValue::Err(RuntimeError::TimedOut {
                        limit: Duration::from_secs(1),
                        killed_after_grace: false,
                    }))
                } else {
                    Some(MockValue::StrList(Vec::new()))
                }
            }
            _ => None,
        }));
        let mut lines = Vec::new();
        proxy.disclose_failure(&tracker, &mock, &scope(), &mut lines);
        assert_eq!(lines.len(), 1);
        assert!(
            lines[0].contains("still running (its removal failed)"),
            "{}",
            lines[0]
        );

        // Not owned: the plain committed cell.
        let stranger = EnsureUnwindTracker::new();
        let mut lines = Vec::new();
        proxy.disclose_failure(&stranger, &mock, &scope(), &mut lines);
        assert_eq!(lines.len(), 1);
        assert!(lines[0].contains(&format!(
            concat!(
                "the requested entries are no longer in {}; the new allowlist is in the ",
                "gateway's configuration — next action"
            ),
            src_display
        )));
    }

    #[test]
    fn proxy_anchor_note_names_the_removed_anchor() {
        let dir = scratch_dir("anchor-note");
        let src = dir.join("allowlist");
        fs::write(&src, b"b.example\n").unwrap();
        let backup = HardLinkBackup::freeze_next_to(&src).unwrap();
        let mut proxy =
            DisallowProxyState::new(profile(), src, backup, vec!["a.example".to_owned()]);
        proxy.mark_source_committed();
        proxy.record_apply_progress(GatewayApplyProgress::Activated);
        let mock = MockBackend::new();
        mock.set_op_responder(Box::new(|op| match op {
            MockOp::PsNames { .. } => Some(MockValue::StrList(Vec::new())),
            _ => None,
        }));
        let mut tracker = EnsureUnwindTracker::new();
        tracker
            .removed_containers
            .push("egresslock-anchor-main".to_owned());
        let mut lines = Vec::new();
        proxy.disclose_failure(&tracker, &mock, &scope(), &mut lines);
        // The not-owned committed cell plus the anchor note.
        assert_eq!(lines.len(), 2);
        assert_eq!(
            lines[1],
            concat!(
                "disallow: note: the failed reinstall removed containers it had started ",
                "for profile 'main' — if the profile is not running now, start it again as ",
                "the account: egresslock ensure main"
            )
            .to_owned()
        );
    }

    // --- disallow_proxy_restore_source unit behavior ---------------------

    #[test]
    fn restore_source_renames_the_backup_onto_a_leaf_destination() {
        let dir = scratch_dir("restore-unit");
        let src = dir.join("allowlist");
        let preimage = b"a.example\n".to_vec();
        fs::write(&src, &preimage).unwrap();
        let backup = HardLinkBackup::freeze_next_to(&src).unwrap();
        // The apply path rewrites the conf by entry replacement
        // (`atomic_write`: temp + rename), so the hard-linked backup
        // keeps the pre-image inode — an in-place `fs::write` would
        // rewrite the shared inode instead.
        atomic_write(
            &AtomicWriteSpec {
                path: src.clone(),
                dir_sync: false,
                mode: 0o600,
            },
            b"rewritten\n",
        )
        .unwrap();
        assert!(disallow_proxy_restore_source(
            &src,
            backup.path(),
            Duration::ZERO
        ));
        assert_eq!(fs::read(&src).unwrap(), preimage);
        assert!(!backup.path().exists());
    }

    #[test]
    fn restore_source_refuses_a_directory_destination_and_keeps_the_backup() {
        let dir = scratch_dir("restore-dir");
        let src = dir.join("allowlist");
        fs::write(&src, b"a.example\n").unwrap();
        let backup = HardLinkBackup::freeze_next_to(&src).unwrap();
        fs::remove_file(&src).unwrap();
        fs::create_dir(&src).unwrap();
        assert!(!disallow_proxy_restore_source(
            &src,
            backup.path(),
            Duration::ZERO
        ));
        // The backup is retained for a by-hand recovery.
        assert!(backup.path().exists());
        assert!(src.is_dir());
    }

    #[test]
    fn restore_source_replaces_a_symlink_destination_without_flattening_it() {
        let dir = scratch_dir("restore-link");
        let src = dir.join("allowlist");
        fs::write(&src, b"a.example\n").unwrap();
        let backup = HardLinkBackup::freeze_next_to(&src).unwrap();
        // The rewrite left a symlink at src (`-e && ! -f && ! -L` is
        // false, so the leaf check passes) — `mv -T` renames onto the
        // link entry itself, never dereferencing it into the target
        // directory.
        fs::remove_file(&src).unwrap();
        std::os::unix::fs::symlink("elsewhere", &src).unwrap();
        assert!(disallow_proxy_restore_source(
            &src,
            backup.path(),
            Duration::ZERO
        ));
        // The link entry was replaced by the restored pre-image file —
        // not followed into (or left as) the "elsewhere" symlink.
        assert!(fs::symlink_metadata(&src).unwrap().is_file());
        assert_eq!(fs::read(&src).unwrap(), b"a.example\n".to_vec());
        assert!(!backup.path().exists());
    }

    #[test]
    fn restore_source_fails_without_a_backup() {
        let dir = scratch_dir("restore-nobackup");
        let src = dir.join("allowlist");
        fs::write(&src, b"a.example\n").unwrap();
        let missing = dir.join("allowlist.egresslock-disallow-backup.9999");
        assert!(!disallow_proxy_restore_source(
            &src,
            &missing,
            Duration::ZERO
        ));
    }

    // --- transitions never regress ---------------------------------------

    #[test]
    fn host_progress_transitions_are_ordered_and_non_regressing() {
        let mut host = DisallowHostState::new(
            profile(),
            PathBuf::from("/conf/egresslock.conf"),
            DirectHost::from_str("example.com").unwrap(),
            Port::from_str("443").unwrap(),
        );
        // Skipping the delete keeps PreDelete.
        host.mark_swapped();
        assert_eq!(*host.progress(), DisallowHostProgress::PreDelete);
        host.mark_conf_deleted(b"pre".to_vec());
        assert!(matches!(
            *host.progress(),
            DisallowHostProgress::DeletedPreSwap { .. }
        ));
        // A kill-proof before the swap does not jump rungs.
        host.mark_kill_proven();
        assert!(matches!(
            *host.progress(),
            DisallowHostProgress::DeletedPreSwap { .. }
        ));
        host.mark_swapped();
        host.mark_flush_proven();
        host.mark_policy_verified();
        host.mark_kill_proven();
        assert_eq!(*host.progress(), DisallowHostProgress::PostSwapKillProven);
        host.mark_completed();
        // A disclose on the disarmed lane is silent.
        let tracker = EnsureUnwindTracker::new();
        let mut lines = Vec::new();
        host.disclose_failure(&tracker, &scope(), &mut lines);
        assert!(lines.is_empty());
    }

    // --- keep the unused helper honest ------------------------------------

    #[test]
    fn unwind_harness_wires_ps_and_rm_answers() {
        let (mock, mut tracker) = unwind_harness(MockValue::StrList(vec!["a".to_owned()]));
        tracker.own_container("a");
        let mut lines = Vec::new();
        tracker.ensure_cleanup(&mock, &mut lines);
        assert_eq!(lines, vec!["removed container 'a' (rm -f)"]);
    }
}
