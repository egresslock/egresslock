//! The stdin `nft -f -` installer, `.pins` witness writer, live policy
//! verifier, and pin-capture seam (EGL-679 P2/D2).
//!
//! Bash-parity sources (frozen at `v0.13.0`):
//! - `profile_bridge_if` (`:2397-2426`): the network's bridge
//!   interface via `podman network inspect --format
//!   '{{.NetworkInterface}}'` (any failure is the empty name), the
//!   kernel ifname grammar `^[A-Za-z0-9][A-Za-z0-9._-]{0,14}$`, and
//!   the `ip -br link` first-token confirmation inside the rootless
//!   netns — no `grep -q` pipeline (SIGPIPE/pipefail race, the awk
//!   walk reads the whole listing).
//! - `ensure_pin_target_check` (`:2788-2806`, EGL-391-D5): BEFORE any
//!   `nft` write the `<profile>.pins` target must be absent or a
//!   regular file — a symlink or other non-regular object is refused
//!   with the firewall unchanged. (Bash's EGL-391-D6 disallow-context
//!   tail suppression is a caller-context concern and lands with the
//!   disallow lane; this engine always names the ensure remedy.)
//! - `install_policy` (`:4550-4684`) + `write_pin_record`
//!   (`:2681-2780`): the batch is built IN MEMORY and fed to literal
//!   `nft -f -` over fd 0 (EGL-652-D1: never `-f <path>`, never
//!   `/dev/stdin`, zero `/tmp` staging, EGL-664); the swap is marked
//!   the instant `-f -` accepts (EGL-305) before the best-effort
//!   legacy `p_gw_egress` flush/delete; the `.pins` witness commits
//!   only after a non-empty readback whose pin accepts match the
//!   resolved sets positionally (count, then per-position
//!   dport/daddr), or — for a zero-rule profile — after removing a
//!   stale record with the non-fatal S7 warning.
//! - `verify_policy` (`:4739-5024`): the exact 7-step order —
//!   network presence -> the EGL-98-D2 stale-unpolicied window
//!   (chain-missing text vs hard probe) -> anchor running -> `nft
//!   list ruleset` foreign early forward hooks (ARC-52-D3 / EGL-588,
//!   never deleting anything here) -> the shared `p_v6deny` compare
//!   with a traditional diff as detail -> the profile chain
//!   (`.pins`-driven positional zip, then the full in-memory
//!   canonical compare that proves the listing for EGL-460-D6) ->
//!   unexpected chains LAST (EGL-481-D2).
//! - `ensure_remove_unexpected_chains` (`:4970-5005`): each
//!   unexpected chain is flushed then deleted (each action named; a
//!   failed read is silent and left for verify), and a removed kit
//!   `p_<suffix>` chain's `d_<suffix>` set is deleted best-effort
//!   AFTER the chain (EGL-376-D-TEARDOWN — a referenced set is busy).
//! - `live_pin_daddr` (`:3131-3274`, EGL-296): the `disallow
//!   --direct` lane proves a non-empty live chain read, parses the
//!   pin record, and verifies FULL positional agreement across every
//!   configured rule (count, then per-position dport/daddr) before
//!   returning the target rule's live slice — nothing was changed on
//!   any refusal.
//!
//! Documented deltas from the frozen Bash text (all fail-closed or
//! caller-owned):
//! - Every `$(ensure_scope_prefix)` account rendering is the literal
//!   `egresslock <verb> <profile>` here; the CLI layer owns the
//!   account framing (Chunk 1.6 OPERATOR_STATE_MAP). The CLI
//!   renderers are `apply_scope_hints` and `verify_failure_lines`
//!   (`cmds/common.rs`), `network_error_line` (`cmds/ensure.rs`),
//!   and [`bridge_failure_lines`]; a runtime hint is operator-visible
//!   only when the CLI routes it through one of them, so a new hint
//!   must land there at the same time as its `Display` arm (EGL-705
//!   D5).
//! - The Bash `/tmp` staging failure messages (`:4563/:4613` and the
//!   S9 family `:4819-4859`) are replaced by their in-memory
//!   equivalents — EGL-664 removes the staged files those strings
//!   described.
//! - Bash reads the profile chain twice on the verify path
//!   (`verify_profile_chain` once, `verify_expected_rules` again);
//!   this engine reads it once and reuses the snapshot (a single
//!   consistent listing — one fewer netns read).
//! - The anchor liveness check is Bash's `rt_ps` listing walk
//!   (`ps_names(false, None)`, `egresslock:4758`): EGL-702 aligns the
//!   engine with the frozen `rt_container_running` oracle after the
//!   EGL-679 `inspect_format` short-cut diverged from it (and left
//!   extra `inspectlog` rows in `tests/lib.sh`).
//! - The pin-record error cores come from the EGL-677
//!   `PinRecordError` Display strings and are composed as
//!   `verify: {core} for profile '{p}' — re-run egresslock ensure {p}`
//!   (Bash inlines the record path and slightly different per-variant
//!   wording; the composition keeps the searchable symptom phrases).
//! - A tampered record whose same host carries disagreeing per-port
//!   sets (impossible from `from_resolved`) fails this engine's full
//!   canonical compare, where Bash's per-key emit would verify green
//!   — a fail-closed tightening.

use std::collections::BTreeMap;
use std::ffi::{OsStr, OsString};
use std::fmt;
use std::path::{Path, PathBuf};

use egl_model::compiler::{
    compile_expected_profile_chain, compile_expected_v6deny_chain, compile_nft_install_batch,
    nft_chain_name, validate_bridge_if, CompileError, NFT_TABLE, NFT_V6DENY_CHAIN,
};
use egl_model::diff::format_traditional_diff;
use egl_model::net::{Port, StrictIpv4};
use egl_model::nft::{
    canonicalize_nft_chain, extract_chain_pin_accepts, scan_early_foreign_forward_hooks,
    unexpected_table_chains_with_expected, ForeignForwardHook,
};
use egl_model::pins::{PinBuildError, PinKey, PinRecord, PinRecordError};
use egl_model::policy::{DirectHost, DirectRule, ProfileConfig, ProfileName};
use egl_sys::fs::{atomic_write, AtomicWriteSpec};

use crate::backend::{CommandOutput, RuntimeBackend};
use crate::dns::resolve_host_ipv4_set;
use crate::kit::KitObjectNames;

/// The install ladder (EGL-679 D2): how far a `install_profile_policy`
/// run reached.
///
/// [`InstallOutcome::progress`] is [`SwapProgress::SwappedAndPinned`]
/// on success; an [`FirewallError`] maps back onto the ladder via
/// [`FirewallError::progress`] — pre-swap refusals (resolution, the
/// EGL-391-D5 target check, batch build) never touched the ruleset,
/// post-swap failures (readback, zip, the witness write) left the
/// swapped ruleset committed but unpinned. Chunk 1.6's
/// OPERATOR_STATE_MAP discloses the distinction (EGL-305).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum SwapProgress {
    /// Nothing was installed — the refusal preceded the swap.
    PreSwap,
    /// The atomic `nft -f -` batch was accepted, but the `.pins`
    /// witness is not committed (an error path: the swap happened,
    /// the record did not).
    SwappedPinsUncommitted,
    /// The `.pins` witness is committed (or the zero-rule profile's
    /// stale record was removed).
    SwappedAndPinned,
}

/// The result of a successful [`install_profile_policy`] run.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct InstallOutcome {
    /// How far the run reached (always
    /// [`SwapProgress::SwappedAndPinned`] on the `Ok` path).
    pub progress: SwapProgress,
    /// Every unique `DirectHost` resolved this run, in
    /// dotted-string-sorted order per host (EGL-219-D2) — the exact
    /// sets the installed chain and the `.pins` record committed.
    pub resolved_pins: BTreeMap<DirectHost, Vec<StrictIpv4>>,
    /// Non-fatal operator lines (DNS truncation notes, the S7
    /// stale-record warning) — the caller owns the stderr surface.
    pub notes: Vec<String>,
}

/// The result of a successful [`verify_profile_policy`] run.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct VerifiedPolicy {
    /// The canonical listing this run PROVED (EGL-460-D6): the
    /// direct-lane confirmation consumes it instead of a fresh
    /// `nft list chain` read.
    pub proved_canonical_chain: String,
    /// The verified `.pins` record (`None` for a zero-rule profile —
    /// EGL-391-D5 exempts it from the record).
    pub verified_pins: Option<PinRecord>,
}

/// The named outcome of [`remove_unexpected_chains`] (Bash returns
/// rc; each action prints its own line).
#[derive(Clone, PartialEq, Eq, Debug, Default)]
pub struct UnexpectedChainRemoval {
    /// One `ensure: ...` line per action, in listing order.
    pub notes: Vec<String>,
    /// False when any removal failed (Bash's rc 1).
    pub all_removed: bool,
}

/// Every refusal the install and pin-capture lanes can name.
///
/// Display strings keep the frozen Bash operator text (without the
/// `Error: ` prefix the CLI layer adds); the capture family keeps the
/// `disallow --direct` frames with their embedded newline before the
/// `then retry` line.
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum FirewallError {
    /// EGL-391-D5: `<profile>.pins` is a symbolic link.
    PinTargetSymlink { profile: ProfileName, path: PathBuf },
    /// EGL-391-D5: `<profile>.pins` exists but is not a regular file.
    PinTargetNotRegular { profile: ProfileName, path: PathBuf },
    /// EGL-793 F10: the pin record target could not be inspected for
    /// a reason other than absence (e.g. `EACCES` on the state path).
    /// Refused before the swap rather than treated as absent.
    PinTargetUnreadable {
        profile: ProfileName,
        path: PathBuf,
        reason: String,
    },
    /// The bridge interface could not be resolved (`profile_bridge_if`
    /// refusal, empty/missing/multi-line/ungrammatical name).
    BridgeUnresolvable {
        profile: ProfileName,
        network: String,
        got: String,
    },
    /// The bridge interface exists in the network config but was not
    /// confirmed inside the rootless netns.
    BridgeUnconfirmed {
        profile: ProfileName,
        network: String,
        bridge_if: String,
    },
    /// EGL-120-D1: an allow-host resolved to the empty set — nothing
    /// was built or installed.
    UnresolvedHost { host: DirectHost },
    /// The egl-model compiler refused the batch (EGL-664: the
    /// in-memory replacement of Bash's staged-file failure).
    BatchCompile {
        profile: ProfileName,
        core: CompileError,
    },
    /// EGL-695-D1: a pre-install `nft list chain` probe failed for a
    /// reason other than "the chain does not exist" — the install
    /// refuses before any `nft -f -` write rather than guessing the
    /// chain is absent and appending rules to a live chain.
    ChainProbeFailed {
        profile: ProfileName,
        chain: String,
        rc: Option<i32>,
        output: String,
    },
    /// The literal `nft -f -` swap failed (fail closed).
    NftInstallFailed { profile: ProfileName },
    /// The post-swap readback failed or was empty (`write_pin_record`
    /// `:2701-2702`).
    ReadbackFailed { profile: ProfileName },
    /// `PinRecord::from_resolved` refused the record this run itself
    /// would emit (defense-in-depth; the resolver pre-checked every
    /// set).
    PinRecordBuild {
        profile: ProfileName,
        core: PinBuildError,
    },
    /// The readback's pin-accept count does not cover the conf
    /// entries (`:2740`).
    PinAcceptCountMismatch {
        profile: ProfileName,
        expected: usize,
        found: usize,
    },
    /// The readback's k-th accept carries the wrong dport (`:2752`).
    PinAcceptPortMismatch {
        profile: ProfileName,
        index: usize,
        got_port: Port,
        rule: DirectRule,
    },
    /// The readback's k-th accept carries the wrong daddr (`:2755`).
    PinAcceptDaddrMismatch {
        profile: ProfileName,
        index: usize,
        got_daddr: StrictIpv4,
        expected: StrictIpv4,
        rule: DirectRule,
    },
    /// The atomic `.pins` write failed (`:2766`).
    PinsWriteFailed { profile: ProfileName, path: PathBuf },
    /// `live_pin_daddr`: the live chain read failed or was empty.
    LiveChainUnreadable {
        profile: ProfileName,
        rule: DirectRule,
    },
    /// `live_pin_daddr`: the `.pins` record is missing.
    PinRecordMissing {
        profile: ProfileName,
        rule: DirectRule,
    },
    /// `live_pin_daddr`: the `.pins` record exists but its read
    /// failed (`:3157` — "cannot read <path>").
    PinRecordReadFailed {
        profile: ProfileName,
        rule: DirectRule,
        path: PathBuf,
    },
    /// `live_pin_daddr`: the `.pins` record did not parse or does not
    /// cover the conf (the EGL-677 core composed into the
    /// `disallow --direct` frame).
    PinRecordUnreadable {
        profile: ProfileName,
        rule: DirectRule,
        core: PinRecordError,
    },
    /// `live_pin_daddr`: live accept count disagrees with the record.
    DirectCountMismatch {
        profile: ProfileName,
        rule: DirectRule,
        expected: usize,
        found: usize,
    },
    /// `live_pin_daddr`: a live accept carries the wrong dport.
    DirectPortOrder {
        profile: ProfileName,
        rule: DirectRule,
        config_entry: DirectRule,
        got_port: Port,
    },
    /// `live_pin_daddr`: a live accept carries the wrong daddr.
    DirectDaddr {
        profile: ProfileName,
        rule: DirectRule,
        config_entry: DirectRule,
        record_set: String,
        got_daddr: StrictIpv4,
    },
    /// `live_pin_daddr`: the target rule is not among the profile's
    /// configured direct rules.
    DirectRuleNotFound {
        profile: ProfileName,
        rule: DirectRule,
    },
}

impl FirewallError {
    /// Whether this refusal happened AFTER the atomic `nft -f -`
    /// swap was accepted (the ruleset is the new one; only the
    /// witness/record step failed) — the EGL-305 disclosure seam.
    #[must_use]
    pub fn is_post_swap(&self) -> bool {
        matches!(
            self,
            Self::ReadbackFailed { .. }
                | Self::PinRecordBuild { .. }
                | Self::PinAcceptCountMismatch { .. }
                | Self::PinAcceptPortMismatch { .. }
                | Self::PinAcceptDaddrMismatch { .. }
                | Self::PinsWriteFailed { .. }
        )
    }

    /// The install ladder position this refusal maps to.
    #[must_use]
    pub fn progress(&self) -> SwapProgress {
        if self.is_post_swap() {
            SwapProgress::SwappedPinsUncommitted
        } else {
            SwapProgress::PreSwap
        }
    }

    /// Whether the post-swap readback PROVED this run's new rules are
    /// installed (EGL-737 D1): the chain listing was read and its pin
    /// accepts matched the sets this run resolved. Only the two
    /// record-commit refusals happen after that comparison; every other
    /// kind — including the readback failures themselves — leaves the
    /// apply unproven. The total `match` makes a future variant an
    /// explicit choice; the safe default is unproven.
    #[must_use]
    pub fn readback_proven(&self) -> bool {
        match self {
            Self::PinRecordBuild { .. } | Self::PinsWriteFailed { .. } => true,
            Self::PinTargetSymlink { .. }
            | Self::PinTargetNotRegular { .. }
            | Self::PinTargetUnreadable { .. }
            | Self::BridgeUnresolvable { .. }
            | Self::BridgeUnconfirmed { .. }
            | Self::UnresolvedHost { .. }
            | Self::BatchCompile { .. }
            | Self::ChainProbeFailed { .. }
            | Self::NftInstallFailed { .. }
            | Self::ReadbackFailed { .. }
            | Self::PinAcceptCountMismatch { .. }
            | Self::PinAcceptPortMismatch { .. }
            | Self::PinAcceptDaddrMismatch { .. }
            | Self::LiveChainUnreadable { .. }
            | Self::PinRecordMissing { .. }
            | Self::PinRecordReadFailed { .. }
            | Self::PinRecordUnreadable { .. }
            | Self::DirectCountMismatch { .. }
            | Self::DirectPortOrder { .. }
            | Self::DirectDaddr { .. }
            | Self::DirectRuleNotFound { .. } => false,
        }
    }
}

impl fmt::Display for FirewallError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::PinTargetSymlink { profile, path } => write!(
                f,
                "the pin record path {} is a symbolic link; refusing to replace it \
                 (the firewall was not changed; move it aside and re-run egresslock ensure {profile})",
                path.display()
            ),
            Self::PinTargetNotRegular { profile, path } => write!(
                f,
                "the pin record path {} is not a regular file; refusing to replace it \
                 (the firewall was not changed; move it aside and re-run egresslock ensure {profile})",
                path.display()
            ),
            Self::PinTargetUnreadable {
                profile,
                path,
                reason,
            } => write!(
                f,
                "the pin record path {} could not be inspected ({reason}); refusing to replace \
                 it (the firewall was not changed; check the state directory permissions and \
                 re-run egresslock ensure {profile})",
                path.display()
            ),
            Self::BridgeUnresolvable {
                profile,
                network,
                got,
            } => write!(
                f,
                "cannot resolve the bridge interface of {network} (got '{got}'); \
                 ensure owns network creation — run egresslock ensure {profile}"
            ),
            Self::BridgeUnconfirmed {
                profile,
                network,
                bridge_if,
            } => write!(
                f,
                "bridge interface '{bridge_if}' of {network} not confirmed in the \
                 rootless netns (ip -br link); fail closed — run egresslock ensure {profile}"
            ),
            Self::UnresolvedHost { host } => write!(f, "cannot resolve {host}"),
            Self::BatchCompile { profile, core } => write!(
                f,
                "cannot build the nft policy batch for profile '{profile}' in memory: \
                 the firewall is unchanged ({core})"
            ),
            Self::ChainProbeFailed {
                profile,
                chain,
                rc,
                output,
            } => {
                let rc = rc.map_or_else(|| "unavailable".to_owned(), |rc| rc.to_string());
                let output = if output.is_empty() {
                    "(no output)"
                } else {
                    output.as_str()
                };
                write!(
                    f,
                    "cannot probe the nft chain '{chain}' for profile '{profile}' in the \
                     rootless netns (rc={rc}): {output}; the firewall was not changed — \
                     check pasta/podman health, then re-run egresslock ensure {profile}"
                )
            }
            Self::NftInstallFailed { profile } => write!(
                f,
                "nft policy install failed for profile '{profile}' (fail closed)"
            ),
            Self::ReadbackFailed { profile } => write!(
                f,
                "cannot record the installed pins for profile '{profile}' (the \
                 just-installed firewall rules could not be read back — fail closed)"
            ),
            Self::PinRecordBuild { profile, core } => write!(
                f,
                "cannot record the installed pins for profile '{profile}' ({core})"
            ),
            Self::PinAcceptCountMismatch {
                profile,
                expected,
                found,
            } => write!(
                f,
                "cannot record the installed pins for profile '{profile}' (conf entries \
                 consume {expected} pin accepts, chain has {found} — fail closed)"
            ),
            Self::PinAcceptPortMismatch {
                profile,
                index,
                got_port,
                rule,
            } => write!(
                f,
                "cannot record the installed pins for profile '{profile}' (chain accept \
                 {index} dport {got_port}, conf entry {host}:{port} — fail closed)",
                host = rule.host,
                port = rule.port
            ),
            Self::PinAcceptDaddrMismatch {
                profile,
                index,
                got_daddr,
                expected,
                rule,
            } => write!(
                f,
                "cannot record the installed pins for profile '{profile}' (chain accept \
                 {index} daddr {got_daddr}, expected set member {expected} for {host}:{port} \
                 — fail closed)",
                host = rule.host,
                port = rule.port
            ),
            Self::PinsWriteFailed { profile, path } => write!(
                f,
                "cannot write the pin record {} for profile '{profile}': the stored list \
                 of allowed addresses was not updated by this run",
                path.display()
            ),
            Self::LiveChainUnreadable { profile, rule } => write!(
                f,
                "disallow --direct: profile '{profile}' has no installed firewall rules, \
                 or they cannot be read — nothing was changed; re-run egresslock ensure {profile}\n\
                 then retry egresslock disallow {profile} {host}:{port} --direct",
                host = rule.host,
                port = rule.port
            ),
            Self::PinRecordMissing { profile, rule } => write!(
                f,
                "disallow --direct: pin record unreadable for profile '{profile}' (missing \
                 file) — re-run egresslock ensure {profile} (rule {host}:{port})",
                host = rule.host,
                port = rule.port
            ),
            Self::PinRecordReadFailed {
                profile,
                rule,
                path,
            } => write!(
                f,
                "disallow --direct: pin record unreadable for profile '{profile}' (cannot \
                 read {}) — re-run egresslock ensure {profile} (rule {host}:{port})",
                path.display(),
                host = rule.host,
                port = rule.port
            ),
            Self::PinRecordUnreadable {
                profile,
                rule,
                core,
            } => write!(
                f,
                "disallow --direct: pin record unreadable for profile '{profile}' ({}) — \
                 re-run egresslock ensure {profile} (rule {host}:{port})",
                core.capture_detail(),
                host = rule.host,
                port = rule.port
            ),
            Self::DirectCountMismatch {
                profile,
                rule,
                expected,
                found,
            } => write!(
                f,
                "disallow --direct: the installed direct rules for profile '{profile}' no \
                 longer match its pin record — expected {expected}, found {found} (direct rule \
                 count mismatch); nothing was changed; re-run egresslock ensure {profile}\n\
                 then retry egresslock disallow {profile} {host}:{port} --direct",
                host = rule.host,
                port = rule.port
            ),
            Self::DirectPortOrder {
                profile,
                rule,
                config_entry,
                got_port,
            } => write!(
                f,
                "disallow --direct: the installed direct rules for profile '{profile}' are \
                 in a different order than the config — config expects {cfg_host}:{cfg_port}, \
                 the installed rule has port {got_port} (direct rule port order mismatch); \
                 nothing was changed; re-run egresslock ensure {profile}\n\
                 then retry egresslock disallow {profile} {host}:{port} --direct",
                cfg_host = config_entry.host,
                cfg_port = config_entry.port,
                host = rule.host,
                port = rule.port
            ),
            Self::DirectDaddr {
                profile,
                rule,
                config_entry,
                record_set,
                got_daddr,
            } => write!(
                f,
                "disallow --direct: a pinned address for {cfg_host}:{cfg_port} no longer \
                 matches the installed rule in profile '{profile}' — pin record: {record_set}, \
                 installed rule: {got_daddr} (direct pin daddr mismatch); nothing was changed; \
                 re-run egresslock ensure {profile}\n\
                 then retry egresslock disallow {profile} {host}:{port} --direct",
                cfg_host = config_entry.host,
                cfg_port = config_entry.port,
                host = rule.host,
                port = rule.port
            ),
            Self::DirectRuleNotFound { profile, rule } => write!(
                f,
                "disallow --direct: cannot find direct rule {host}:{port} in the installed \
                 rules for profile '{profile}' — nothing was changed; re-run egresslock ensure {profile}\n\
                 then retry egresslock disallow {profile} {host}:{port} --direct",
                host = rule.host,
                port = rule.port
            ),
        }
    }
}

impl FirewallError {
    /// The S8 pin-target refusal inside an armed `disallow` lane: the
    /// frozen context suppresses the plain-`ensure` next action (the
    /// lane's own restore/retry advice leads), leaving the state
    /// clause and its closing parenthesis.
    #[must_use]
    pub fn pin_target_lane_line(&self) -> Option<String> {
        match self {
            Self::PinTargetSymlink { path, .. } => Some(format!(
                "the pin record path {} is a symbolic link; refusing to replace it \
                 (the firewall was not changed)",
                path.display()
            )),
            Self::PinTargetNotRegular { path, .. } => Some(format!(
                "the pin record path {} is not a regular file; refusing to replace it \
                 (the firewall was not changed)",
                path.display()
            )),
            Self::PinTargetUnreadable { path, reason, .. } => Some(format!(
                "the pin record path {} could not be inspected ({reason}); refusing to replace \
                 it (the firewall was not changed)",
                path.display()
            )),
            _ => None,
        }
    }
}

impl std::error::Error for FirewallError {}

/// Every drift and read-failure the verify lane can name, in the
/// exact Bash step order (`verify_policy` `:4739-5024`).
///
/// The first line of each Display text is byte-identical to the
/// frozen Bash symptom line (minus the caller-owned account prefix);
/// diff-bearing variants append the `details:` line and the
/// traditional diff, and multi-item variants print one line per
/// item. Display never emits a trailing newline.
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum VerifyFailure {
    /// Step 1: the network object is gone (`:4742`).
    NetworkMissing {
        profile: ProfileName,
        network: String,
    },
    /// Step 2: the EGL-98-D2 stale-unpolicied window (`:4754`).
    StaleUnpolicied { profile: ProfileName },
    /// Step 3: the anchor container is not running (`:4759`).
    AnchorNotRunning {
        profile: ProfileName,
        anchor: String,
    },
    /// Step 2's hard probe failure (`:4730`) — the chain could not be
    /// probed at all (named, never a drift claim).
    HardProbe {
        profile: ProfileName,
        rc: Option<i32>,
        output: String,
    },
    /// Step 4: the ruleset listing could not be read (`:5111`).
    RulesetUnreadable { profile: ProfileName },
    /// Step 4: the ruleset listing could not be attributed (`:5235`).
    /// `hooks` carries the foreign hooks that were already attributable
    /// before the bad detail was reached: the frozen walk prints those
    /// lines first, then the cannot-attribute line (`:5241-5259`).
    RulesetAttribution {
        profile: ProfileName,
        hooks: Vec<ForeignForwardHook>,
    },
    /// Step 4: foreign early forward-hook chains (`:5246`), one line
    /// each — verify never deletes anything (ensure owns cleanup).
    ForeignHooks { hooks: Vec<ForeignForwardHook> },
    /// Step 5: the shared v6-deny chain mismatch (`:4782-4784`).
    V6ChainMismatch { profile: ProfileName, diff: String },
    /// Step 6: the `.pins` record is missing (`:2818`).
    PinRecordMissing { profile: ProfileName },
    /// Step 6: the `.pins` record did not parse or verify (the
    /// EGL-677 core composed into the verify frame).
    PinRecord {
        profile: ProfileName,
        core: PinRecordError,
    },
    /// Step 6: live accept count vs the record (`:3702`).
    DirectCountMismatch {
        profile: ProfileName,
        expected: usize,
        found: usize,
    },
    /// Step 6: a live accept's dport disagrees with the config order
    /// (`:3713`).
    DirectPortOrder {
        profile: ProfileName,
        rule: DirectRule,
        got_port: Port,
    },
    /// Step 6: a live accept's daddr disagrees with the record
    /// member (`:3725`).
    DirectDaddr {
        profile: ProfileName,
        rule: DirectRule,
        record_set: String,
        got_daddr: StrictIpv4,
    },
    /// Step 6: the expected ruleset could not be built in memory (the
    /// EGL-664 replacement of Bash's S9 staged-file failure).
    ExpectedEmit { profile: ProfileName },
    /// Step 6, verify path only: the bridge interface is resolved live
    /// at the emit point (`compiled_rules` `:4408-4417`) — AFTER the
    /// pin-record witness, so a missing network or a torn record keeps
    /// its own earlier named failure. The frozen surface is the
    /// CLI-owned two-line `Error:` pair (`:2411`/`:2422` + `:4414`,
    /// scope-prefixed); this Display is the scope-less fallback, one
    /// line per frozen line. The core is boxed to keep
    /// `VerifyFailure` inside `clippy::result_large_err`'s bound.
    BridgeUnresolved {
        profile: ProfileName,
        core: Box<FirewallError>,
    },
    /// Step 6: the full canonical compare failed (`:4867-4869`).
    ProfileChainMismatch {
        profile: ProfileName,
        chain: String,
        diff: String,
    },
    /// Step 7: the table listing could not be read (`:4952`) — a read
    /// fault, never a drift claim.
    TableUnreadable { profile: ProfileName },
    /// Step 7 (LAST, EGL-481-D2): unexpected chains, one line each
    /// (`:4962-4963`; both remedies stay on the one printed line).
    UnexpectedChains {
        profile: ProfileName,
        conf_dir_display: String,
        chains: Vec<String>,
    },
}

impl fmt::Display for VerifyFailure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NetworkMissing { profile, network } => write!(
                f,
                "verify: network {network} missing — run egresslock ensure {profile}"
            ),
            Self::StaleUnpolicied { profile } => write!(
                f,
                "verify: network exists but policy does not — run egresslock ensure {profile}"
            ),
            Self::AnchorNotRunning { anchor, .. } => {
                write!(f, "verify: anchor {anchor} not running")
            }
            Self::HardProbe {
                profile,
                rc,
                output,
            } => {
                let rc = rc.map_or_else(|| "unavailable".to_owned(), |rc| rc.to_string());
                let output = if output.is_empty() {
                    "(no output)"
                } else {
                    output.as_str()
                };
                write!(
                    f,
                    "cannot probe the nft policy for profile '{profile}' in the rootless \
                     netns (rc={rc}): {output}; check pasta/podman health — run egresslock \
                     ensure {profile}"
                )
            }
            Self::RulesetUnreadable { profile } => write!(
                f,
                "verify: cannot read the nft ruleset; the policy could not be checked \
                 (exit 1) — no drift result was determined; retry: egresslock verify {profile}"
            ),
            Self::RulesetAttribution { profile, hooks } => {
                for hook in hooks {
                    writeln!(
                        f,
                        "verify: foreign forward-hook chain '{chain}' in table \
                         '{family} {table}' (priority {prio}) runs at or before the profile \
                         chains (-150) — its drop would silently override this kit's accepts. \
                         Not managed by this kit: remove it or move it later in the hook.",
                        chain = hook.chain,
                        family = hook.family,
                        table = hook.table,
                        prio = hook.raw_priority
                    )?;
                }
                write!(
                    f,
                    "verify: cannot attribute the nft ruleset listing to a table and chain; \
                     the policy could not be checked (exit 1) — no drift result was determined; \
                     retry: egresslock verify {profile}"
                )
            }
            Self::ForeignHooks { hooks } => {
                let mut first = true;
                for hook in hooks {
                    if !first {
                        writeln!(f)?;
                    }
                    first = false;
                    write!(
                        f,
                        "verify: foreign forward-hook chain '{chain}' in table \
                         '{family} {table}' (priority {prio}) runs at or before the profile \
                         chains (-150) — its drop would silently override this kit's accepts. \
                         Not managed by this kit: remove it or move it later in the hook.",
                        chain = hook.chain,
                        family = hook.family,
                        table = hook.table,
                        prio = hook.raw_priority
                    )?;
                }
                Ok(())
            }
            Self::V6ChainMismatch { profile, diff } => {
                write!(
                    f,
                    "verify: shared v6-deny chain missing or does not match the expected \
                     policy (the live chain is not what this engine would install now — often \
                     after an upgrade) — run egresslock ensure {profile}\n\
                     details: chain diff — \"<\" is the expected shared IPv6 deny chain, \
                     \">\" is the live one"
                )?;
                write_diff_body(f, diff)
            }
            Self::PinRecordMissing { profile } => write!(
                f,
                "verify: pin record missing for profile '{profile}' — re-run egresslock \
                 ensure {profile}"
            ),
            Self::PinRecord { profile, core } => write!(
                f,
                "verify: pin record corrupt for profile '{profile}' ({}) — re-run \
                 egresslock ensure {profile}",
                core.verify_detail()
            ),
            Self::DirectCountMismatch {
                profile,
                expected,
                found,
            } => write!(
                f,
                "verify: direct rule count mismatch for profile '{profile}' (config: \
                 {expected}, chain: {found}) — re-run egresslock ensure {profile}"
            ),
            Self::DirectPortOrder {
                profile,
                rule,
                got_port,
            } => write!(
                f,
                "verify: direct rule port order mismatch for profile '{profile}' (config \
                 {host}:{port}, chain dport {got_port}) — re-run egresslock ensure {profile}",
                host = rule.host,
                port = rule.port
            ),
            Self::DirectDaddr {
                profile,
                rule,
                record_set,
                got_daddr,
            } => write!(
                f,
                "verify: direct pin daddr mismatch for {host}:{port} (record: {record_set}, \
                 chain: {got_daddr}) — re-run egresslock ensure {profile}",
                host = rule.host,
                port = rule.port
            ),
            Self::ExpectedEmit { profile } => write!(
                f,
                "verify: cannot build the expected ruleset for profile '{profile}' in \
                 memory; the policy could not be checked (exit 1)"
            ),
            Self::BridgeUnresolved { profile, core } => {
                if let Some([first, second]) = bridge_failure_lines(profile, "", core) {
                    write!(f, "{first}\n{second}")
                } else {
                    // Only reachable if the variant were built with a
                    // non-bridge core (defense-in-depth: it never is).
                    write!(
                        f,
                        "{}",
                        Self::ExpectedEmit {
                            profile: profile.clone()
                        }
                    )
                }
            }
            Self::ProfileChainMismatch {
                profile,
                chain,
                diff,
            } => {
                write!(
                    f,
                    "verify: policy chain {chain} does not match the expected ruleset (the \
                     live chain is not what this engine would install now — often after an \
                     upgrade or a conf change) — run egresslock ensure {profile}\n\
                     details: ruleset diff — \"<\" is the expected ruleset, \">\" is the live one"
                )?;
                write_diff_body(f, diff)
            }
            Self::TableUnreadable { profile } => write!(
                f,
                "verify: cannot read the egresslock firewall table; the policy could not be \
                 checked (exit 1) — no drift result was determined; retry: egresslock verify \
                 {profile}"
            ),
            Self::UnexpectedChains {
                profile,
                conf_dir_display,
                chains,
            } => {
                let mut first = true;
                for name in chains {
                    if !first {
                        writeln!(f)?;
                    }
                    first = false;
                    write!(
                        f,
                        "verify: unexpected chain '{name}' in the egresslock firewall table \
                         (no profile config in {conf_dir_display} defines it) — to remove it, \
                         run egresslock ensure {profile}\n\
                         or remove it yourself podman unshare --rootless-netns nft flush chain \
                         inet egresslock '{name}' && podman unshare --rootless-netns nft \
                         delete chain inet egresslock '{name}'"
                    )?;
                }
                Ok(())
            }
        }
    }
}

impl std::error::Error for VerifyFailure {}

/// The diff is supporting detail: `format_traditional_diff` already
/// `\n`-terminates every line; strip the final newline so the
/// composite Display never ends on one.
fn write_diff_body(f: &mut fmt::Formatter<'_>, diff: &str) -> fmt::Result {
    if !diff.is_empty() {
        writeln!(f)?;
        f.write_str(diff.trim_end_matches('\n'))?;
    }
    Ok(())
}

/// The combined `2>&1` capture approximation: stdout, then stderr
/// after a joining newline (the netns probes only `contains`-match
/// their output).
fn combined_output_text(out: &CommandOutput) -> String {
    let mut text = String::from_utf8_lossy(&out.stdout).into_owned();
    if !out.stderr.is_empty() {
        if !text.is_empty() {
            text.push('\n');
        }
        text.push_str(&String::from_utf8_lossy(&out.stderr));
    }
    text
}

/// The three-state answer of a `nft list chain` probe (EGL-695-D1).
///
/// The old boolean probe folded every failure into "the chain does not
/// exist yet", so a transient netlink/spawn failure omitted the
/// `flush chain` line from the install batch and appended the new
/// rules to a chain that was still there. Absence now needs the
/// kernel's own `"No such file or directory"` text; anything else is
/// [`ChainProbe::Unreadable`] and the install refuses before any
/// `nft -f -` write.
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum ChainProbe {
    /// The chain (or its table) does not exist: the probe answered
    /// nonzero carrying `"No such file or directory"`.
    Absent { rc: Option<i32>, output: String },
    /// The chain exists; carries the `nft list chain` stdout listing.
    Present(String),
    /// The probe could not answer: a spawn failure, or an `nft`
    /// nonzero exit for any reason other than absence.
    Unreadable { rc: Option<i32>, output: String },
}

/// `nft list chain inet egresslock <chain>` classified as
/// [`ChainProbe`] (EGL-695-D1).
///
/// The absence test is the same combined-stdout+stderr
/// `"No such file or directory"` match `check_profile_stale_unpolicied`
/// already relies on (both the real kernel `nft` and `tests/lib.sh`
/// print it for a missing table or chain).
#[must_use]
pub fn probe_chain<B: RuntimeBackend>(backend: &B, nft_bin: &Path, chain: &str) -> ChainProbe {
    let argv = [
        nft_bin.as_os_str(),
        OsStr::new("list"),
        OsStr::new("chain"),
        OsStr::new("inet"),
        OsStr::new(NFT_TABLE),
        OsStr::new(chain),
    ];
    match backend.unshare_netns(&argv, None) {
        Ok(out) if out.is_success() => {
            ChainProbe::Present(String::from_utf8_lossy(&out.stdout).into_owned())
        }
        Ok(out) => {
            let output = combined_output_text(&out);
            if output.contains("No such file or directory") {
                ChainProbe::Absent {
                    rc: out.status_code,
                    output,
                }
            } else {
                ChainProbe::Unreadable {
                    rc: out.status_code,
                    output,
                }
            }
        }
        Err(err) => ChainProbe::Unreadable {
            rc: None,
            output: err.to_string(),
        },
    }
}

/// [`probe_chain`] reduced to existence, refusing a probe that could
/// not answer (EGL-695-D1).
///
/// # Errors
/// [`FirewallError::ChainProbeFailed`] on [`ChainProbe::Unreadable`]
/// — never a guessed "absent".
pub fn chain_exists_or_fail<B: RuntimeBackend>(
    backend: &B,
    nft_bin: &Path,
    chain: &str,
    profile: &ProfileName,
) -> Result<bool, FirewallError> {
    match probe_chain(backend, nft_bin, chain) {
        ChainProbe::Absent { .. } => Ok(false),
        ChainProbe::Present(_) => Ok(true),
        ChainProbe::Unreadable { rc, output } => Err(FirewallError::ChainProbeFailed {
            profile: profile.clone(),
            chain: chain.to_owned(),
            rc,
            output,
        }),
    }
}

/// The kernel ifname grammar (`:2407`): `^[A-Za-z0-9][A-Za-z0-9._-]{0,14}$`
/// — <= 15 bytes, no whitespace, no quotes, no leading `-`.
fn valid_kernel_ifname(name: &str) -> bool {
    let mut chars = name.chars();
    match chars.next() {
        Some(c) if c.is_ascii_alphanumeric() => {}
        _ => return false,
    }
    name.len() <= 15 && chars.all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
}

/// The kit chain-name shape `^p_[a-z0-9][a-z0-9_]*$` whose matching
/// `d_<suffix>` set is removed after the chain (EGL-376-D-TEARDOWN).
fn is_kit_profile_chain(name: &str) -> bool {
    let Some(rest) = name.strip_prefix("p_") else {
        return false;
    };
    let mut chars = rest.chars();
    match chars.next() {
        Some(c) if c.is_ascii_lowercase() || c.is_ascii_digit() => {}
        _ => return false,
    }
    chars.all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_')
}

/// Resolve the profile network's bridge interface (`profile_bridge_if`
/// parity, `:2397-2426`).
///
/// Reads `{{.NetworkInterface}}` from the network inspect (any
/// failure is the empty name), validates the kernel ifname grammar,
/// confirms the interface inside the rootless netns with one
/// `ip -br link` first-token walk, and hands the name to the
/// egl-model validator (EGL-141-D1).
///
/// # Errors
/// [`FirewallError::BridgeUnresolvable`] on an empty, missing,
/// multi-line, or ungrammatical name; [`FirewallError::BridgeUnconfirmed`]
/// when the netns does not list it; [`FirewallError::BatchCompile`]
/// if the egl-model validator refuses it (defense-in-depth — the
/// grammar above is tighter).
pub fn resolve_profile_bridge_if<B: RuntimeBackend>(
    backend: &B,
    profile: &ProfileName,
) -> Result<String, FirewallError> {
    let kit = KitObjectNames::for_profile(profile);
    let network = kit.network_name().to_owned();
    let ifc = backend
        .network_inspect(&network, Some("{{.NetworkInterface}}"))
        .unwrap_or_default();
    if !valid_kernel_ifname(&ifc) {
        let got = if ifc.is_empty() {
            "(empty)".to_owned()
        } else {
            ifc.clone()
        };
        return Err(FirewallError::BridgeUnresolvable {
            profile: profile.clone(),
            network,
            got,
        });
    }
    let argv = [OsStr::new("ip"), OsStr::new("-br"), OsStr::new("link")];
    let links = backend
        .unshare_netns(&argv, None)
        .map(|out| String::from_utf8_lossy(&out.stdout).into_owned())
        .unwrap_or_default();
    let confirmed = links
        .lines()
        .any(|line| line.split_whitespace().next() == Some(ifc.as_str()));
    if !confirmed {
        return Err(FirewallError::BridgeUnconfirmed {
            profile: profile.clone(),
            network,
            bridge_if: ifc,
        });
    }
    if let Err(core) = validate_bridge_if(&ifc) {
        return Err(FirewallError::BatchCompile {
            profile: profile.clone(),
            core,
        });
    }
    Ok(ifc)
}

/// The frozen two-line bridge-resolution failure surface
/// (`profile_bridge_if` `:2411`/`:2422` + `compiled_rules` `:4414`),
/// with the caller-rendered account scope prefix embedded in the
/// recovery hints (`ensure_scope_prefix`, `:1336-1348` — the runtime
/// cannot know the account). Shared by the `rules` verb and the verify
/// verbs so the pair cannot drift between them.
///
/// `None` for a non-bridge core (the caller owns that rendering).
pub fn bridge_failure_lines(
    profile: &ProfileName,
    scope: &str,
    core: &FirewallError,
) -> Option<[String; 2]> {
    let name = profile.as_str();
    let first = match core {
        FirewallError::BridgeUnresolvable { network, got, .. } => format!(
            "Error: cannot resolve the bridge interface of {network} (got '{got}'); \
             ensure owns network creation — run {scope}egresslock ensure {name}"
        ),
        FirewallError::BridgeUnconfirmed {
            network, bridge_if, ..
        } => format!(
            "Error: bridge interface '{bridge_if}' of {network} not confirmed in the \
             rootless netns (ip -br link); fail closed"
        ),
        _ => return None,
    };
    let second = format!(
        "Error: policy emit aborted for profile '{name}' (bridge interface unresolved, \
         fail closed) — next action: run {scope}egresslock ensure {name}"
    );
    Some([first, second])
}

/// Whether the directory components of `pin_path` in the canonical
/// profile-state layout are real directories (no symlink or
/// non-directory component). Used as the runtime-layer defense for the
/// zero-rule stale-record unlink (EGL-793 F9); the CLI validates the
/// full account state chain before calling the installer.
fn pin_state_path_is_safe(pin_path: &Path) -> bool {
    let is_real_dir = |path: &Path| {
        std::fs::symlink_metadata(path)
            .map(|meta| meta.is_dir() && !meta.file_type().is_symlink())
            .unwrap_or(false)
    };
    let Some(profile_dir) = pin_path.parent() else {
        return false;
    };
    let Some(profiles_dir) = profile_dir.parent() else {
        return false;
    };
    if !is_real_dir(profile_dir) {
        return false;
    }
    // Flat test/legacy seams (`<dir>/<name>.pins`) have no `profiles`
    // component; the immediate parent check above is all they carry.
    if profiles_dir.file_name() != Some(OsStr::new("profiles")) {
        return true;
    }
    if !is_real_dir(profiles_dir) {
        return false;
    }
    let mut current = profiles_dir.parent();
    for expected in ["egresslock", "state", ".local"] {
        let Some(ancestor) = current else {
            break;
        };
        if ancestor.file_name() != Some(OsStr::new(expected)) {
            // Not the canonical chain (or a shorter test seam): the
            // checked `profiles`/`<profile>` components still hold.
            break;
        }
        if !is_real_dir(ancestor) {
            return false;
        }
        current = ancestor.parent();
    }
    true
}

/// The EGL-391-D5 pre-swap target check (`ensure_pin_target_check`
/// parity, `:2788-2806`).
///
/// When `expect_record` is false (a zero-rule profile) nothing is
/// checked. Otherwise a `<profile>.pins` target that exists must be a
/// regular file — a symlink (including a dangling one) or any other
/// non-regular object is refused with the firewall unchanged, BEFORE
/// any `nft` write.
///
/// # Errors
/// [`FirewallError::PinTargetSymlink`] / [`FirewallError::PinTargetNotRegular`] /
/// [`FirewallError::PinTargetUnreadable`].
pub fn check_pin_record_target(
    profile: &ProfileName,
    pin_path: &Path,
    expect_record: bool,
) -> Result<(), FirewallError> {
    if !expect_record {
        return Ok(());
    }
    let meta = match std::fs::symlink_metadata(pin_path) {
        Ok(meta) => meta,
        // Only ENOENT proves the target absent. Any other metadata
        // error (EACCES, ENOTDIR, …) refuses before the swap (F10).
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(err) => {
            return Err(FirewallError::PinTargetUnreadable {
                profile: profile.clone(),
                path: pin_path.to_path_buf(),
                reason: err.to_string(),
            });
        }
    };
    let ftype = meta.file_type();
    if ftype.is_symlink() {
        return Err(FirewallError::PinTargetSymlink {
            profile: profile.clone(),
            path: pin_path.to_path_buf(),
        });
    }
    if !ftype.is_file() {
        return Err(FirewallError::PinTargetNotRegular {
            profile: profile.clone(),
            path: pin_path.to_path_buf(),
        });
    }
    Ok(())
}

/// The memory-to-stdin `nft -f -` installer plus `.pins` witness
/// (`install_policy` + `write_pin_record` parity, `:2681-2780`,
/// `:4550-4684`; EGL-679 D2).
///
/// Order (the EGL-391-D4 barrier — every refusal before the swap
/// leaves the ruleset untouched):
/// 1. The EGL-391-D5 target check.
/// 2. Resolve every unique `DirectHost` once (an empty set aborts
///    `PreSwap`, EGL-120-D1).
/// 3. Probe `p_v6deny` / `p_<profile>` existence (rc 0 == exists;
///    EGL-695-D1: a probe that cannot answer refuses before the
///    batch is built).
/// 4. Build the atomic batch in memory and feed it to literal
///    `[nft, "-f", "-"]` over fd 0 (EGL-652-D1 — never a file path,
///    never a `/tmp` staging file, EGL-664).
/// 5. Mark the swap (EGL-305) and notify the caller once (EGL-707 D3 —
///    the signal-time pin-record disclosure window), then best-effort
///    legacy `p_gw_egress` flush/delete.
/// 6. Commit the witness: a zero-rule profile removes a stale record
///    (the S7 warning is non-fatal); otherwise the readback must be
///    non-empty and its pin accepts must match the resolved sets
///    positionally (count, then per-position dport/daddr), and the
///    record is written atomically (mode `0o600`, dir fsync).
///
/// # Errors
/// [`FirewallError`] — check [`FirewallError::is_post_swap`] (or
/// [`FirewallError::progress`]) for the EGL-305 disclosure.
pub fn install_profile_policy<B: RuntimeBackend>(
    backend: &B,
    nft_bin: &Path,
    profile: &ProfileConfig,
    bridge_if: &str,
    pin_path: &Path,
    env_lookup: impl Fn(&str) -> Option<OsString>,
    mut notify_swapped: impl FnMut(),
) -> Result<InstallOutcome, FirewallError> {
    let mut notes: Vec<String> = Vec::new();
    // (1) EGL-391-D5: refuse a non-writable witness target pre-swap.
    check_pin_record_target(&profile.name, pin_path, !profile.direct_rules.is_empty())?;
    // (2) Resolve every unique host once; an empty set aborts pre-swap.
    let mut resolved: BTreeMap<DirectHost, Vec<StrictIpv4>> = BTreeMap::new();
    for rule in &profile.direct_rules {
        if resolved.contains_key(&rule.host) {
            continue;
        }
        let set = resolve_host_ipv4_set(&rule.host, |var| env_lookup(var));
        if let Some(note) = &set.truncation_note {
            notes.push(note.clone());
        }
        if set.ips.is_empty() {
            return Err(FirewallError::UnresolvedHost {
                host: rule.host.clone(),
            });
        }
        resolved.insert(rule.host.clone(), set.ips);
    }
    // (3) Existence probes drive the batch's conditional flush lines.
    // EGL-695-D1: a probe that cannot answer refuses BEFORE the
    // batch is built, so a transient netlink/spawn failure can never
    // be read as "absent" and append rules to a live chain.
    let chain = nft_chain_name(&profile.name);
    let v6_exists = chain_exists_or_fail(backend, nft_bin, NFT_V6DENY_CHAIN, &profile.name)?;
    let profile_chain_exists = chain_exists_or_fail(backend, nft_bin, &chain, &profile.name)?;
    // (4) EGL-652-D1 + EGL-664: one atomic batch, built in memory,
    // streamed over fd 0 to literal `nft -f -`.
    let batch = compile_nft_install_batch(
        profile,
        bridge_if,
        &resolved,
        v6_exists,
        profile_chain_exists,
    )
    .map_err(|core| FirewallError::BatchCompile {
        profile: profile.name.clone(),
        core,
    })?;
    let argv = [nft_bin.as_os_str(), OsStr::new("-f"), OsStr::new("-")];
    let out = backend
        .unshare_netns_stdin(&argv, None, Some(batch.as_bytes()))
        .map_err(|_| FirewallError::NftInstallFailed {
            profile: profile.name.clone(),
        })?;
    if !out.is_success() {
        return Err(FirewallError::NftInstallFailed {
            profile: profile.name.clone(),
        });
    }
    // (4b) EGL-707 D3: the atomic swap is committed. Notify the caller
    // once, before the `.pins` commit, so it can arm the signal-time
    // pin-record disclosure for exactly this window (the handler
    // cannot see this function's progress).
    notify_swapped();
    // (5) EGL-305: the swap is committed — the legacy cleanup is
    // best-effort and never fails the run.
    for verb in ["flush", "delete"] {
        let argv = [
            nft_bin.as_os_str(),
            OsStr::new(verb),
            OsStr::new("chain"),
            OsStr::new("inet"),
            OsStr::new(NFT_TABLE),
            OsStr::new("p_gw_egress"),
        ];
        drop(backend.unshare_netns(&argv, None));
    }
    // (6) Commit the `.pins` witness.
    if profile.direct_rules.is_empty() {
        // A zero-rule profile keeps no record: remove a stale one
        // (the S7 warning is non-fatal, EGL-391-D5). EGL-793 F9: never
        // follow a symlinked state component to unlink a record in
        // another profile's tree.
        if std::fs::symlink_metadata(pin_path).is_ok() {
            if !pin_state_path_is_safe(pin_path) {
                notes.push(format!(
                    "warning: could not remove the stale pin record {} after the policy \
                     changed to no allow-hosts: the profile state path is not a real \
                     directory tree (refusing to follow a symlink); the policy and gateway \
                     are as installed, and verify does not use the pin record for a profile \
                     with no allow-hosts",
                    pin_path.display()
                ));
            } else if std::fs::remove_file(pin_path).is_err() {
                notes.push(format!(
                    "warning: could not remove the stale pin record {} after the policy \
                     changed to no allow-hosts; the policy and gateway are as installed, and \
                     verify does not use the pin record for a profile with no allow-hosts",
                    pin_path.display()
                ));
            }
        }
        return Ok(InstallOutcome {
            progress: SwapProgress::SwappedAndPinned,
            resolved_pins: resolved,
            notes,
        });
    }
    let raw = match probe_chain(backend, nft_bin, &chain) {
        ChainProbe::Present(raw) => raw,
        // The design's readback rule (D2): only a present listing is
        // a readback; absence and an unreadable probe both fail.
        ChainProbe::Absent { .. } | ChainProbe::Unreadable { .. } => {
            return Err(FirewallError::ReadbackFailed {
                profile: profile.name.clone(),
            });
        }
    };
    if raw.is_empty() {
        return Err(FirewallError::ReadbackFailed {
            profile: profile.name.clone(),
        });
    }
    let canon = canonicalize_nft_chain(&raw);
    let accepts = extract_chain_pin_accepts(&canon, profile.subnet, profile.gateway.ip);
    let expected_total: usize = profile
        .direct_rules
        .iter()
        .map(|rule| resolved[&rule.host].len())
        .sum();
    if accepts.len() != expected_total {
        return Err(FirewallError::PinAcceptCountMismatch {
            profile: profile.name.clone(),
            expected: expected_total,
            found: accepts.len(),
        });
    }
    let mut index = 0usize;
    for rule in &profile.direct_rules {
        for member in &resolved[&rule.host] {
            let Some((got_daddr, got_port)) = accepts.get(index).copied() else {
                // The count check makes this unreachable; the zip
                // stays bounds-safe regardless.
                return Err(FirewallError::PinAcceptCountMismatch {
                    profile: profile.name.clone(),
                    expected: expected_total,
                    found: accepts.len(),
                });
            };
            if got_port != rule.port {
                return Err(FirewallError::PinAcceptPortMismatch {
                    profile: profile.name.clone(),
                    index,
                    got_port,
                    rule: rule.clone(),
                });
            }
            if got_daddr != *member {
                return Err(FirewallError::PinAcceptDaddrMismatch {
                    profile: profile.name.clone(),
                    index,
                    got_daddr,
                    expected: *member,
                    rule: rule.clone(),
                });
            }
            index += 1;
        }
    }
    let bytes = PinRecord::from_resolved(&profile.direct_rules, &resolved).map_err(|core| {
        FirewallError::PinRecordBuild {
            profile: profile.name.clone(),
            core,
        }
    })?;
    atomic_write(
        &AtomicWriteSpec {
            path: pin_path.to_path_buf(),
            dir_sync: true,
            mode: 0o600,
        },
        &bytes,
    )
    .map_err(|_| FirewallError::PinsWriteFailed {
        profile: profile.name.clone(),
        path: pin_path.to_path_buf(),
    })?;
    Ok(InstallOutcome {
        progress: SwapProgress::SwappedAndPinned,
        resolved_pins: resolved,
        notes,
    })
}

/// The EGL-98-D2 stale-unpolicied window probe
/// (`profile_stale_unpolicied` parity, `:4709-4732`).
///
/// `Ok(true)` iff the network exists and the profile chain probe
/// exits nonzero carrying `No such file or directory` (the torn
/// window between network creation and policy install);
/// `Ok(false)` when the chain exists (rc 0) or the network is absent
/// (no probe at all); any other probe failure is the named
/// hard-probe refusal — never a drift claim.
///
/// # Errors
/// [`VerifyFailure::HardProbe`].
pub fn check_profile_stale_unpolicied<B: RuntimeBackend>(
    backend: &B,
    nft_bin: &Path,
    profile: &ProfileName,
    network_exists: bool,
) -> Result<bool, VerifyFailure> {
    if !network_exists {
        return Ok(false);
    }
    let chain = nft_chain_name(profile);
    match probe_chain(backend, nft_bin, &chain) {
        ChainProbe::Present(_) => Ok(false),
        ChainProbe::Absent { .. } => Ok(true),
        ChainProbe::Unreadable { rc, output } => Err(VerifyFailure::HardProbe {
            profile: profile.clone(),
            rc,
            output,
        }),
    }
}

/// The live policy verification (`verify_policy` parity,
/// `:4739-5024`) — the exact 7-step Bash order:
///
/// 1. network presence (`network_inspect` rc),
/// 2. the EGL-98-D2 stale-unpolicied window,
/// 3. the anchor container running (`ps_names(false, None)`, the
///    frozen `rt_container_running` listing walk),
/// 4. `nft list ruleset` + the foreign early forward-hook walk
///    (ARC-52-D3 / EGL-588 — verify never deletes anything),
/// 5. the shared `p_v6deny` exact-content compare,
/// 6. the profile chain: the `.pins` record first when
///    `direct_rules` is non-empty (ARC-12-D1 as amended by
///    EGL-140-D1 — the record is the daddr witness, never live DNS),
///    the positional count/port/daddr zip against the live accepts,
///    then the full in-memory canonical compare that proves the
///    listing (EGL-460-D6),
/// 7. unexpected table chains LAST (EGL-481-D2).
///
/// `expected_chains` is the caller-derived EGL-481 expected set: the
/// shared `p_v6deny` chain plus the chain name of every `*.conf`
/// basename in the conf dir (raw basenames, EGL-481-D2 — including
/// `all.conf`/unusable names `ProfileName` cannot express), so the
/// CLI derives it and passes chain-name strings here.
///
/// `bridge_if` carries the EGL-515-D3 run-scope cache semantics across
/// the two callers: the ensure path resolves the bridge ONCE before
/// the swap and passes `Some` (every later emit this run reuses the
/// bound name — `GW_BRIDGE_IF_CACHE` parity, zero re-probes), while the
/// verify path passes `None` and step 6 resolves it live at the emit
/// point (`compiled_rules` `:4408-4417`), AFTER the pin-record witness
/// — a missing network or a torn record keeps its own earlier named
/// failure, never a bridge line. A live resolution refusal is
/// [`VerifyFailure::BridgeUnresolved`]; the exact two-line `Error:`
/// surface is CLI-owned ([`bridge_failure_lines`]).
///
/// # Errors
/// [`VerifyFailure`], one cause per refusal.
#[allow(clippy::too_many_arguments)]
pub fn verify_profile_policy<B: RuntimeBackend>(
    backend: &B,
    nft_bin: &Path,
    profile: &ProfileConfig,
    bridge_if: Option<&str>,
    pin_path: &Path,
    expected_chains: &[String],
    conf_dir_display: &str,
) -> Result<VerifiedPolicy, VerifyFailure> {
    let p = &profile.name;
    let kit = KitObjectNames::for_profile(p);
    let chain = nft_chain_name(p);
    // (1) network presence.
    let network_exists = backend.network_inspect(kit.network_name(), None).is_ok();
    if !network_exists {
        return Err(VerifyFailure::NetworkMissing {
            profile: p.clone(),
            network: kit.network_name().to_owned(),
        });
    }
    // (2) the stale-unpolicied window (EGL-98-D2).
    if check_profile_stale_unpolicied(backend, nft_bin, p, true)? {
        return Err(VerifyFailure::StaleUnpolicied { profile: p.clone() });
    }
    // (3) the anchor container (the frozen `rt_container_running`
    // listing walk: `rt_ps` names, never an inspect format).
    let anchor_running = backend
        .ps_names(false, None)
        .map(|names| names.iter().any(|n| n == kit.anchor_name()))
        .unwrap_or(false);
    if !anchor_running {
        return Err(VerifyFailure::AnchorNotRunning {
            profile: p.clone(),
            anchor: kit.anchor_name().to_owned(),
        });
    }
    // (4) foreign early forward hooks (ARC-52-D3 / EGL-588).
    let ruleset_argv = [
        nft_bin.as_os_str(),
        OsStr::new("list"),
        OsStr::new("ruleset"),
    ];
    let ruleset = match backend.unshare_netns(&ruleset_argv, None) {
        Ok(out) if out.is_success() => String::from_utf8_lossy(&out.stdout).into_owned(),
        _ => return Err(VerifyFailure::RulesetUnreadable { profile: p.clone() }),
    };
    let scan = scan_early_foreign_forward_hooks(&ruleset);
    if scan.attribution_failed {
        return Err(VerifyFailure::RulesetAttribution {
            profile: p.clone(),
            hooks: scan.hooks,
        });
    }
    if !scan.hooks.is_empty() {
        return Err(VerifyFailure::ForeignHooks { hooks: scan.hooks });
    }
    // (5) the shared v6-deny chain: exact ordered content.
    let v6_expected = compile_expected_v6deny_chain();
    let v6_listing = match probe_chain(backend, nft_bin, NFT_V6DENY_CHAIN) {
        ChainProbe::Present(raw) => raw,
        // Absent canonicalizes to the empty chain: the existing
        // mismatch diff is the frozen answer for a missing chain.
        ChainProbe::Absent { .. } => String::new(),
        // A probe that cannot answer is a named refusal, never a
        // drift claim (EGL-695 F3 / EGL-696 D2).
        ChainProbe::Unreadable { rc, output } => {
            return Err(VerifyFailure::HardProbe {
                profile: p.clone(),
                rc,
                output,
            })
        }
    };
    let v6_actual = canonicalize_nft_chain(&v6_listing);
    if v6_actual != v6_expected {
        return Err(VerifyFailure::V6ChainMismatch {
            profile: p.clone(),
            diff: format_traditional_diff(&v6_expected, &v6_actual),
        });
    }
    // (6) the profile chain: one read, canonicalized exactly as the
    // deep compare does; the listing this run proves is returned.
    let actual = match probe_chain(backend, nft_bin, &chain) {
        ChainProbe::Present(raw) => canonicalize_nft_chain(&raw),
        ChainProbe::Absent { .. } => canonicalize_nft_chain(""),
        ChainProbe::Unreadable { rc, output } => {
            return Err(VerifyFailure::HardProbe {
                profile: p.clone(),
                rc,
                output,
            })
        }
    };
    let mut verified_pins: Option<PinRecord> = None;
    if !profile.direct_rules.is_empty() {
        let bytes = match std::fs::read(pin_path) {
            Ok(bytes) => bytes,
            Err(_) => return Err(VerifyFailure::PinRecordMissing { profile: p.clone() }),
        };
        let record =
            PinRecord::parse_and_verify(&bytes, &profile.direct_rules).map_err(|core| {
                VerifyFailure::PinRecord {
                    profile: p.clone(),
                    core,
                }
            })?;
        // The positional zip (`verify_expected_rules` parity,
        // `:3693-3728`): the count is the sum over conf ENTRIES of
        // each entry's record-set size (a legal duplicate rule counts
        // twice), then every live accept must match its entry's port
        // and its record member in order.
        let accepts = extract_chain_pin_accepts(&actual, profile.subnet, profile.gateway.ip);
        let mut rule_sets: Vec<(DirectRule, Vec<StrictIpv4>)> = Vec::new();
        let mut expected_total = 0usize;
        for rule in &profile.direct_rules {
            let key = PinKey {
                host: rule.host.clone(),
                port: rule.port,
            };
            let set: Vec<StrictIpv4> = match record.get(&key) {
                Some(set) => set.to_vec(),
                // Defense-in-depth: parse_and_verify already proved
                // coverage (`:2861` + `:3693` both check it).
                None => {
                    return Err(VerifyFailure::PinRecord {
                        profile: p.clone(),
                        core: PinRecordError::MissingEntry { rule: rule.clone() },
                    })
                }
            };
            expected_total += set.len();
            rule_sets.push((rule.clone(), set));
        }
        if expected_total != accepts.len() {
            return Err(VerifyFailure::DirectCountMismatch {
                profile: p.clone(),
                expected: expected_total,
                found: accepts.len(),
            });
        }
        let mut index = 0usize;
        for (rule, set) in &rule_sets {
            for member in set {
                let Some((got_daddr, got_port)) = accepts.get(index).copied() else {
                    return Err(VerifyFailure::DirectCountMismatch {
                        profile: p.clone(),
                        expected: expected_total,
                        found: accepts.len(),
                    });
                };
                if got_port != rule.port {
                    return Err(VerifyFailure::DirectPortOrder {
                        profile: p.clone(),
                        rule: rule.clone(),
                        got_port,
                    });
                }
                if got_daddr != *member {
                    return Err(VerifyFailure::DirectDaddr {
                        profile: p.clone(),
                        rule: rule.clone(),
                        record_set: join_space_joined(set),
                        got_daddr,
                    });
                }
                index += 1;
            }
        }
        verified_pins = Some(record);
    }
    // The full canonical compare — the expected ruleset's pins come
    // from the record (ARC-12-D1/EGL-140-D1), never live DNS.
    let mut record_map: BTreeMap<DirectHost, Vec<StrictIpv4>> = BTreeMap::new();
    if let Some(record) = &verified_pins {
        for (key, set) in record.entries() {
            record_map
                .entry(key.host.clone())
                .or_insert_with(|| set.to_vec());
        }
    }
    // The bridge is resolved live HERE on the verify path (`None`):
    // the frozen compiler runs at the very end of
    // `verify_expected_rules` (`:3749-3753`), after the pin-record
    // witness — never before steps 1-5. The ensure path bound the name
    // once before the swap (`GW_BRIDGE_IF_CACHE` parity, EGL-515-D3).
    let bridge = match bridge_if {
        Some(bound) => bound.to_owned(),
        None => match resolve_profile_bridge_if(backend, p) {
            Ok(name) => name,
            Err(core) => {
                return Err(match core {
                    FirewallError::BridgeUnresolvable { .. }
                    | FirewallError::BridgeUnconfirmed { .. } => VerifyFailure::BridgeUnresolved {
                        profile: p.clone(),
                        core: Box::new(core),
                    },
                    // The egl-model validator refusal is
                    // defense-in-depth behind the tighter kernel
                    // grammar above; the emit-refusal line is the
                    // honest mapping.
                    _ => VerifyFailure::ExpectedEmit { profile: p.clone() },
                });
            }
        },
    };
    let expected = compile_expected_profile_chain(profile, &bridge, &record_map)
        .map_err(|_| VerifyFailure::ExpectedEmit { profile: p.clone() })?;
    if actual != expected {
        return Err(VerifyFailure::ProfileChainMismatch {
            profile: p.clone(),
            chain,
            diff: format_traditional_diff(&expected, &actual),
        });
    }
    // (7) unexpected chains LAST (EGL-481-D2): a failed table read is
    // its own named not-drift line.
    let table_argv = [
        nft_bin.as_os_str(),
        OsStr::new("list"),
        OsStr::new("table"),
        OsStr::new("inet"),
        OsStr::new(NFT_TABLE),
    ];
    let table = match backend.unshare_netns(&table_argv, None) {
        Ok(out) if out.is_success() => String::from_utf8_lossy(&out.stdout).into_owned(),
        _ => return Err(VerifyFailure::TableUnreadable { profile: p.clone() }),
    };
    let chains = unexpected_table_chains_with_expected(&table, expected_chains);
    if !chains.is_empty() {
        return Err(VerifyFailure::UnexpectedChains {
            profile: p.clone(),
            conf_dir_display: conf_dir_display.to_owned(),
            chains,
        });
    }
    Ok(VerifiedPolicy {
        proved_canonical_chain: actual,
        verified_pins,
    })
}

/// One record set rendered the way the Bash messages render it
/// (space-joined, the entry's whole set).
fn join_space_joined(set: &[StrictIpv4]) -> String {
    set.iter()
        .map(|ip| ip.to_string())
        .collect::<Vec<_>>()
        .join(" ")
}

/// Remove every unexpected chain from the kit table
/// (`ensure_remove_unexpected_chains` parity, `:4970-5005`,
/// EGL-481-D3).
///
/// A failed table read is silent here (verify owns that named line).
/// Each unexpected chain is flushed then deleted — each action named
/// — and a removed kit `p_<suffix>` chain's `d_<suffix>` set is
/// deleted best-effort AFTER the chain (EGL-376-D-TEARDOWN).
///
/// `expected_chains` is the caller-derived EGL-481 expected set: the
/// shared `p_v6deny` chain plus the chain name of every `*.conf`
/// basename in the conf dir (raw basenames, EGL-481-D2).
pub fn remove_unexpected_chains<B: RuntimeBackend>(
    backend: &B,
    nft_bin: &Path,
    conf_dir_display: &str,
    expected_chains: &[String],
) -> UnexpectedChainRemoval {
    let table_argv = [
        nft_bin.as_os_str(),
        OsStr::new("list"),
        OsStr::new("table"),
        OsStr::new("inet"),
        OsStr::new(NFT_TABLE),
    ];
    let listing = match backend.unshare_netns(&table_argv, None) {
        Ok(out) if out.is_success() => String::from_utf8_lossy(&out.stdout).into_owned(),
        // Bash: a failed read leaves the cleanup silently; verify
        // names the read fault.
        _ => {
            return UnexpectedChainRemoval {
                notes: Vec::new(),
                all_removed: true,
            }
        }
    };
    let unexpected = unexpected_table_chains_with_expected(&listing, expected_chains);
    let mut notes = Vec::new();
    let mut all_removed = true;
    for name in &unexpected {
        let flushed = verb_on_chain(backend, nft_bin, "flush", name);
        let deleted = verb_on_chain(backend, nft_bin, "delete", name);
        if flushed && deleted {
            notes.push(format!(
                "ensure: removed unexpected chain '{name}' from the egresslock firewall \
                 table (no profile config in {conf_dir_display} defines it)"
            ));
            // EGL-376-D-TEARDOWN: the matching d_<profile> set,
            // best-effort, only AFTER the chain (a referenced set is
            // busy; a leftover set has no enforcement effect).
            if is_kit_profile_chain(name) {
                let set_name = format!("d_{}", &name[2..]);
                let argv = [
                    nft_bin.as_os_str(),
                    OsStr::new("delete"),
                    OsStr::new("set"),
                    OsStr::new("inet"),
                    OsStr::new(NFT_TABLE),
                    OsStr::new(&set_name),
                ];
                drop(backend.unshare_netns(&argv, None));
            }
        } else {
            notes.push(format!(
                "ensure: could not remove unexpected chain '{name}' from the egresslock \
                 firewall table — remove it: podman unshare --rootless-netns nft flush chain \
                 inet {NFT_TABLE} '{name}' && podman unshare --rootless-netns nft delete chain \
                 inet {NFT_TABLE} '{name}'"
            ));
            all_removed = false;
        }
    }
    UnexpectedChainRemoval { notes, all_removed }
}

/// One `nft <verb> chain inet egresslock <name>` best-effort call.
fn verb_on_chain<B: RuntimeBackend>(backend: &B, nft_bin: &Path, verb: &str, name: &str) -> bool {
    let argv = [
        nft_bin.as_os_str(),
        OsStr::new(verb),
        OsStr::new("chain"),
        OsStr::new("inet"),
        OsStr::new(NFT_TABLE),
        OsStr::new(name),
    ];
    backend
        .unshare_netns(&argv, None)
        .map(|out| out.is_success())
        .unwrap_or(false)
}

/// Capture the target rule's live pinned addresses
/// (`live_pin_daddr` parity, `:3131-3274`, EGL-296 — the
/// `disallow --direct` lane).
///
/// Nothing is mutated: the live chain read must be rc 0 AND
/// non-empty; the `.pins` record must parse and cover every conf
/// entry; the live accepts must agree with the record positionally
/// across EVERY configured rule (count, then per-position
/// dport/daddr) — full agreement is proven before the caller touches
/// the conf. Only then is the target rule's live slice returned (the
/// addresses the chain currently pins for it, in order).
///
/// # Errors
/// [`FirewallError`] — every refusal keeps the frozen Bash
/// `disallow --direct` frame with its embedded `then retry` line.
pub fn capture_live_pin_daddrs<B: RuntimeBackend>(
    backend: &B,
    nft_bin: &Path,
    profile: &ProfileConfig,
    pin_path: &Path,
    target: &DirectRule,
) -> Result<Vec<StrictIpv4>, FirewallError> {
    let p = &profile.name;
    let chain = nft_chain_name(p);
    // (1) EGL-696 F1/EGL-751 D3: one chain probe; only a non-empty
    // rc-0 listing is the live chain. `Present("")` — an empty rc-0
    // read is never a valid chain listing — plus `Absent` and
    // `Unreadable` all fail closed.
    let raw = match probe_chain(backend, nft_bin, &chain) {
        ChainProbe::Present(raw) if !raw.is_empty() => raw,
        _ => {
            return Err(FirewallError::LiveChainUnreadable {
                profile: p.clone(),
                rule: target.clone(),
            })
        }
    };
    // (2) the pin record (EGL-296: it, not live DNS, is the witness).
    // The frozen `live_pin_daddr` distinguishes `[[ ! -f ]]` (missing
    // file) from a failed read of an existing regular file ("cannot
    // read <path>", `:3153-3157`).
    if !pin_path.is_file() {
        return Err(FirewallError::PinRecordMissing {
            profile: p.clone(),
            rule: target.clone(),
        });
    }
    let bytes = match std::fs::read(pin_path) {
        Ok(bytes) => bytes,
        Err(_) => {
            return Err(FirewallError::PinRecordReadFailed {
                profile: p.clone(),
                rule: target.clone(),
                path: pin_path.to_path_buf(),
            })
        }
    };
    let record =
        PinRecord::parse_for_live_capture(&bytes, &profile.direct_rules).map_err(|core| {
            FirewallError::PinRecordUnreadable {
                profile: p.clone(),
                rule: target.clone(),
                core,
            }
        })?;
    // (3) full positional agreement across every configured rule,
    // before any conf mutation. The target's slice starts after the
    // sets of every entry configured before it.
    let canon = canonicalize_nft_chain(&raw);
    let accepts = extract_chain_pin_accepts(&canon, profile.subnet, profile.gateway.ip);
    let mut rule_sets: Vec<(DirectRule, Vec<StrictIpv4>)> = Vec::new();
    let mut want_total = 0usize;
    let mut start: Option<usize> = None;
    for rule in &profile.direct_rules {
        let key = PinKey {
            host: rule.host.clone(),
            port: rule.port,
        };
        let set: Vec<StrictIpv4> = match record.get(&key) {
            Some(set) => set.to_vec(),
            None => {
                return Err(FirewallError::PinRecordUnreadable {
                    profile: p.clone(),
                    rule: target.clone(),
                    core: PinRecordError::MissingEntry { rule: rule.clone() },
                })
            }
        };
        if rule.host == target.host && rule.port == target.port {
            start = Some(want_total);
        }
        want_total += set.len();
        rule_sets.push((rule.clone(), set));
    }
    let start = start.ok_or_else(|| FirewallError::DirectRuleNotFound {
        profile: p.clone(),
        rule: target.clone(),
    })?;
    if want_total != accepts.len() {
        return Err(FirewallError::DirectCountMismatch {
            profile: p.clone(),
            rule: target.clone(),
            expected: want_total,
            found: accepts.len(),
        });
    }
    let mut index = 0usize;
    for (rule, set) in &rule_sets {
        for member in set {
            let Some((got_daddr, got_port)) = accepts.get(index).copied() else {
                return Err(FirewallError::DirectCountMismatch {
                    profile: p.clone(),
                    rule: target.clone(),
                    expected: want_total,
                    found: accepts.len(),
                });
            };
            if got_port != rule.port {
                return Err(FirewallError::DirectPortOrder {
                    profile: p.clone(),
                    rule: target.clone(),
                    config_entry: rule.clone(),
                    got_port,
                });
            }
            if got_daddr != *member {
                return Err(FirewallError::DirectDaddr {
                    profile: p.clone(),
                    rule: target.clone(),
                    config_entry: rule.clone(),
                    record_set: join_space_joined(set),
                    got_daddr,
                });
            }
            index += 1;
        }
    }
    // (4) the target's live slice — the record's own key is the
    // target by construction (start was found above).
    let target_n = rule_sets
        .iter()
        .find(|(rule, _)| rule.host == target.host && rule.port == target.port)
        .map(|(_, set)| set.len())
        .unwrap_or(0);
    Ok(accepts
        .iter()
        .skip(start)
        .take(target_n)
        .map(|(daddr, _)| *daddr)
        .collect())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mock::{MockBackend, MockOp, MockValue};
    use crate::RuntimeError;
    use std::cell::Cell;
    use std::collections::BTreeMap;
    use std::ffi::{OsStr, OsString};
    use std::os::unix::fs::PermissionsExt;
    use std::str::FromStr;
    use std::sync::atomic::{AtomicU64, Ordering};

    const NFT: &str = "/usr/sbin/nft";

    static DIR_SEQ: AtomicU64 = AtomicU64::new(0);

    fn fresh_dir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "egl-fw-{tag}-{}-{}",
            std::process::id(),
            DIR_SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn ok_out(stdout: &str) -> CommandOutput {
        CommandOutput {
            status_code: Some(0),
            stdout: stdout.as_bytes().to_vec(),
            stderr: Vec::new(),
        }
    }

    fn fail_out(rc: i32, text: &str) -> CommandOutput {
        CommandOutput {
            status_code: Some(rc),
            stdout: Vec::new(),
            stderr: text.as_bytes().to_vec(),
        }
    }

    fn toks(argv: &[&OsStr]) -> Vec<String> {
        argv.iter()
            .map(|a| a.to_string_lossy().into_owned())
            .collect()
    }

    fn ip(s: &str) -> StrictIpv4 {
        StrictIpv4::from_str(s).unwrap()
    }

    fn port(v: u16) -> Port {
        Port::try_from(v).unwrap()
    }

    fn rule(host: &str, port_val: u16) -> DirectRule {
        DirectRule {
            host: DirectHost::from_str(host).unwrap(),
            port: port(port_val),
        }
    }

    fn profile_with(rules: Vec<DirectRule>) -> ProfileConfig {
        use egl_model::net::ProfileSubnet;
        let mut profile = ProfileConfig::new(
            ProfileName::from_str("main").unwrap(),
            ProfileSubnet::from_str("10.10.0.0/24").unwrap(),
            egl_model::policy::GatewayConfig {
                ip: ip("10.10.0.1"),
                port: port(3128),
            },
        );
        profile.direct_rules = rules;
        profile
    }

    fn one_rule_profile() -> ProfileConfig {
        profile_with(vec![rule("198.51.100.7", 443)])
    }

    fn resolved_for(profile: &ProfileConfig) -> BTreeMap<DirectHost, Vec<StrictIpv4>> {
        let mut map = BTreeMap::new();
        for r in &profile.direct_rules {
            if let DirectHost::Ip(addr) = r.host {
                map.insert(r.host.clone(), vec![addr]);
            }
        }
        map
    }

    /// The minimal readback listing whose pin accepts cover the
    /// one-rule profile (DNS-to-bridge and gateway-hop lines included
    /// so the extractor's exclusions are exercised).
    fn one_rule_readback(daddr: &str, dport: u16) -> String {
        format!(
            "table inet egresslock {{\n\
             chain p_main {{\n\
             type filter hook forward priority -150; policy accept;\n\
             ip saddr 10.10.0.0/24 iifname \"podman9\" ct state established,related counter accept\n\
             ip saddr 10.10.0.0/24 iifname \"podman9\" ip daddr 10.10.0.1 meta l4proto {{ tcp, udp }} th dport 53 counter accept\n\
             ip saddr 10.10.0.0/24 iifname \"podman9\" ip daddr {daddr} tcp dport {dport} counter accept\n\
             }}\n}}"
        )
    }

    fn no_env(_: &str) -> Option<OsString> {
        None
    }

    // --- resolve_profile_bridge_if -------------------------------------

    #[test]
    fn bridge_if_resolves_inspects_and_confirms() {
        let mock = MockBackend::new();
        mock.push_data_response("podman9".to_owned());
        mock.set_responder(Box::new(|argv, _| {
            let t = toks(argv);
            assert_eq!(t, vec!["ip", "-br", "link"]);
            Ok(ok_out(
                "lo               UNKNOWN        00:00:00:00:00:00\n\
                 podman9          UP             02:11:22:33:44:55",
            ))
        }));
        assert_eq!(
            resolve_profile_bridge_if(&mock, &ProfileName::from_str("main").unwrap()).unwrap(),
            "podman9"
        );
        assert_eq!(
            mock.calls(),
            vec![
                "network_inspect egresslock-main format={{.NetworkInterface}}".to_owned(),
                "unshare_netns ip -br link timeout=none".to_owned(),
            ]
        );
    }

    #[test]
    fn bridge_if_refuses_empty_or_ungrammatical_names() {
        for bad in [
            "",
            "podman 9",
            "has\"quote",
            "-leading",
            "way_too_long_interface",
        ] {
            let mock = MockBackend::new();
            mock.push_data_response(bad.to_owned());
            let err = resolve_profile_bridge_if(&mock, &ProfileName::from_str("main").unwrap())
                .unwrap_err();
            assert!(
                matches!(err, FirewallError::BridgeUnresolvable { .. }),
                "expected BridgeUnresolvable for {bad:?}, got {err:?}"
            );
            let got = if bad.is_empty() { "(empty)" } else { bad };
            assert_eq!(
                err.to_string(),
                format!(
                    "cannot resolve the bridge interface of egresslock-main (got '{got}'); \
                     ensure owns network creation — run egresslock ensure main"
                )
            );
        }
    }

    #[test]
    fn bridge_if_refuses_unconfirmed_interface() {
        let mock = MockBackend::new();
        mock.push_data_response("podman9".to_owned());
        mock.set_responder(Box::new(|_, _| Ok(ok_out("lo UNKNOWN 00:00:00:00:00:00"))));
        let err =
            resolve_profile_bridge_if(&mock, &ProfileName::from_str("main").unwrap()).unwrap_err();
        assert!(matches!(err, FirewallError::BridgeUnconfirmed { .. }));
        assert_eq!(
            err.to_string(),
            "bridge interface 'podman9' of egresslock-main not confirmed in the rootless \
             netns (ip -br link); fail closed — run egresslock ensure main"
        );
    }

    // --- check_pin_record_target ---------------------------------------

    #[test]
    fn pin_target_check_refuses_symlink_and_non_regular_pre_swap() {
        let dir = fresh_dir("target");
        let profile = ProfileName::from_str("main").unwrap();
        // Absent target: fine.
        assert!(check_pin_record_target(&profile, &dir.join("absent.pins"), true).is_ok());
        // Regular file: fine.
        let regular = dir.join("regular.pins");
        std::fs::write(&regular, b"old\n").unwrap();
        assert!(check_pin_record_target(&profile, &regular, true).is_ok());
        // Symlink (even a dangling one): refused, EGL-391-D5.
        let symlinked = dir.join("link.pins");
        std::os::unix::fs::symlink(&regular, &symlinked).unwrap();
        let err = check_pin_record_target(&profile, &symlinked, true).unwrap_err();
        assert_eq!(
            err.to_string(),
            format!(
                "the pin record path {} is a symbolic link; refusing to replace it (the \
                 firewall was not changed; move it aside and re-run egresslock ensure main)",
                symlinked.display()
            )
        );
        // Non-regular (a directory): refused.
        let dir_target = dir.join("dir.pins");
        std::fs::create_dir(&dir_target).unwrap();
        let err = check_pin_record_target(&profile, &dir_target, true).unwrap_err();
        assert_eq!(
            err.to_string(),
            format!(
                "the pin record path {} is not a regular file; refusing to replace it (the \
                 firewall was not changed; move it aside and re-run egresslock ensure main)",
                dir_target.display()
            )
        );
        // A zero-rule profile is exempt even over a symlink.
        assert!(check_pin_record_target(&profile, &symlinked, false).is_ok());

        // EGL-793 F10: a metadata error other than absence is a
        // refusal, not "absent" — ENOTDIR (a file in the parent chain)
        // and EACCES (unreadable parent, non-root only).
        let file_parent = dir.join("not-a-dir");
        std::fs::write(&file_parent, b"x").unwrap();
        let obscured = file_parent.join("main.pins");
        let err = check_pin_record_target(&profile, &obscured, true).unwrap_err();
        assert!(
            matches!(err, FirewallError::PinTargetUnreadable { .. }),
            "{err:?}"
        );
        assert!(err.to_string().contains("could not be inspected"), "{err}");
        assert!(err.pin_target_lane_line().is_some());
        assert!(!err.is_post_swap());
        if egl_sys::process::effective_uid() != 0 {
            let private = dir.join("private");
            std::fs::create_dir(&private).unwrap();
            std::fs::set_permissions(
                &private,
                std::os::unix::fs::PermissionsExt::from_mode(0o000),
            )
            .unwrap();
            let hidden = private.join("main.pins");
            let err = check_pin_record_target(&profile, &hidden, true).unwrap_err();
            assert!(
                matches!(err, FirewallError::PinTargetUnreadable { .. }),
                "{err:?}"
            );
            std::fs::set_permissions(
                &private,
                std::os::unix::fs::PermissionsExt::from_mode(0o700),
            )
            .unwrap();
        }
    }

    // --- install_profile_policy ----------------------------------------

    /// The scripted install exchange: existence probes miss, the
    /// stdin swap accepts, the legacy cleanup runs, then the readback
    /// returns `listing`.
    fn install_with_readback(
        listing: &str,
    ) -> (MockBackend, PathBuf, Result<InstallOutcome, FirewallError>) {
        let mock = MockBackend::new();
        let main_probes = Cell::new(0u32);
        let listing = listing.to_owned();
        mock.set_responder(Box::new(move |argv, _| {
            let t = toks(argv);
            if t.contains(&"-f".to_owned()) {
                return Ok(ok_out(""));
            }
            if t.contains(&"list".to_owned()) && t.contains(&"chain".to_owned()) {
                if t[5] == "p_v6deny" {
                    return Ok(fail_out(1, "Error: No such file or directory"));
                }
                let n = main_probes.get();
                main_probes.set(n + 1);
                if n == 0 {
                    return Ok(fail_out(1, "Error: No such file or directory"));
                }
                return Ok(ok_out(&listing));
            }
            Ok(ok_out(""))
        }));
        let dir = fresh_dir("install");
        let pin_path = dir.join("main.pins");
        let result = install_profile_policy(
            &mock,
            Path::new(NFT),
            &one_rule_profile(),
            "podman9",
            &pin_path,
            no_env,
            || {},
        );
        (mock, pin_path, result)
    }

    #[test]
    fn install_swaps_over_stdin_and_commits_the_witness() {
        let profile = one_rule_profile();
        let resolved = resolved_for(&profile);
        let expected_batch =
            compile_nft_install_batch(&profile, "podman9", &resolved, false, false).unwrap();
        let (mock, pin_path, result) =
            install_with_readback(&one_rule_readback("198.51.100.7", 443));
        let outcome = result.unwrap();
        assert_eq!(outcome.progress, SwapProgress::SwappedAndPinned);
        assert_eq!(outcome.resolved_pins, resolved);
        assert!(outcome.notes.is_empty());
        // EGL-652: the literal `nft -f -` argv and the exact batch
        // bytes over fd 0 — never a file path, never /tmp staging.
        assert!(mock
            .calls()
            .iter()
            .any(|c| c == "unshare_netns /usr/sbin/nft -f - timeout=none"));
        // The probes and the readback share the unshare seam without a
        // payload; exactly one call carried the batch bytes over fd 0.
        let payloads: Vec<Vec<u8>> = mock
            .recorded_stdin()
            .into_iter()
            .flatten()
            .filter(|b| !b.is_empty())
            .collect();
        assert_eq!(payloads, vec![expected_batch.into_bytes()]);
        // The EGL-305 ladder position of a successful run.
        assert!(!mock.calls().iter().any(|c| c.contains("/tmp/egresslock")));
        // The .pins witness: exact record bytes, mode 0o600.
        let expected_record = PinRecord::from_resolved(&profile.direct_rules, &resolved).unwrap();
        assert_eq!(
            std::fs::read(&pin_path).unwrap(),
            expected_record,
            "the .pins witness was written with the resolved record"
        );
        let mode = std::fs::metadata(&pin_path).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
    }

    #[test]
    fn install_refuses_symlink_pin_target_before_any_swap() {
        let mock = MockBackend::new();
        let dir = fresh_dir("swapref");
        let real = dir.join("real.pins");
        std::fs::write(&real, b"old\n").unwrap();
        let pin_path = dir.join("main.pins");
        std::os::unix::fs::symlink(&real, &pin_path).unwrap();
        let err = install_profile_policy(
            &mock,
            Path::new(NFT),
            &one_rule_profile(),
            "podman9",
            &pin_path,
            no_env,
            || {},
        )
        .unwrap_err();
        assert!(matches!(err, FirewallError::PinTargetSymlink { .. }));
        // EGL-391-D5 + EGL-652: nothing ran — the refusal preceded
        // the swap, so no `nft` call (and no stdin payload) exists.
        assert!(mock.calls().is_empty());
        assert!(mock.recorded_stdin().is_empty());
        assert_eq!(err.progress(), SwapProgress::PreSwap);
    }

    #[test]
    fn install_notifies_the_swap_once_and_only_after_it_commits() {
        // A pre-swap refusal (the symlink pin target) must not notify.
        let mock = MockBackend::new();
        let dir = fresh_dir("notify");
        let real = dir.join("real.pins");
        std::fs::write(&real, b"old\n").unwrap();
        let pin_path = dir.join("main.pins");
        std::os::unix::fs::symlink(&real, &pin_path).unwrap();
        let pre = Cell::new(0u32);
        let err = install_profile_policy(
            &mock,
            Path::new(NFT),
            &one_rule_profile(),
            "podman9",
            &pin_path,
            no_env,
            || pre.set(pre.get() + 1),
        )
        .unwrap_err();
        assert!(matches!(err, FirewallError::PinTargetSymlink { .. }));
        assert_eq!(pre.get(), 0, "a pre-swap refusal must not notify");

        // A post-swap readback failure: the swap committed, notify once.
        let mock = MockBackend::new();
        let probes = Cell::new(0u32);
        mock.set_responder(Box::new(move |argv, _| {
            let t = toks(argv);
            if t.contains(&"-f".to_owned()) {
                return Ok(ok_out(""));
            }
            if t.contains(&"list".to_owned()) && t.contains(&"chain".to_owned()) {
                if t[5] == "p_v6deny" {
                    return Ok(fail_out(1, "Error: No such file or directory"));
                }
                let n = probes.get();
                probes.set(n + 1);
                if n == 0 {
                    return Ok(fail_out(1, "Error: No such file or directory"));
                }
                return Ok(ok_out(""));
            }
            Ok(ok_out(""))
        }));
        let post = Cell::new(0u32);
        let err = install_profile_policy(
            &mock,
            Path::new(NFT),
            &one_rule_profile(),
            "podman9",
            &dir.join("post.pins"),
            no_env,
            || post.set(post.get() + 1),
        )
        .unwrap_err();
        assert!(matches!(err, FirewallError::ReadbackFailed { .. }));
        assert!(err.is_post_swap());
        assert_eq!(post.get(), 1, "the committed swap notifies exactly once");

        // The atomic swap itself failing must never notify (EGL-707
        // R-EGL-707-2 F1): the pin line claims new rules were applied,
        // so the notification may only fire after the `nft -f -`
        // accept. Moving the call before that exec reddens this leg.
        let mock = MockBackend::new();
        mock.set_responder(Box::new(|argv, _| {
            let t = toks(argv);
            if t.contains(&"-f".to_owned()) {
                return Ok(fail_out(1, "Syntax error"));
            }
            Ok(fail_out(1, "Error: No such file or directory"))
        }));
        let swap_failed = Cell::new(0u32);
        let err = install_profile_policy(
            &mock,
            Path::new(NFT),
            &one_rule_profile(),
            "podman9",
            &dir.join("swap-failed.pins"),
            no_env,
            || swap_failed.set(swap_failed.get() + 1),
        )
        .unwrap_err();
        assert!(matches!(err, FirewallError::NftInstallFailed { .. }));
        assert!(!err.is_post_swap());
        assert_eq!(
            swap_failed.get(),
            0,
            "a failed swap must not notify: no rules were applied"
        );
    }

    #[test]
    fn install_aborts_pre_swap_on_unresolvable_host() {
        let mock = MockBackend::new();
        let env = |k: &str| -> Option<OsString> {
            match k {
                "EGRESSLOCK_KIT_ALLOW_NON_ROOT" => Some("1".into()),
                "ARCMOCK_DNS_BASE" => Some("listed.test=10.0.0.1".into()),
                "EGRESSLOCK_MOCK_DNS" => Some("nope.example=".into()),
                _ => None,
            }
        };
        let dir = fresh_dir("unres");
        let err = install_profile_policy(
            &mock,
            Path::new(NFT),
            &profile_with(vec![rule("nope.example", 443)]),
            "podman9",
            &dir.join("main.pins"),
            env,
            || {},
        )
        .unwrap_err();
        assert!(matches!(err, FirewallError::UnresolvedHost { .. }));
        assert_eq!(err.to_string(), "cannot resolve nope.example");
        // EGL-120-D1: nothing was built or installed.
        assert!(mock.calls().is_empty());
        assert_eq!(err.progress(), SwapProgress::PreSwap);
    }

    #[test]
    fn install_failure_is_named_and_pre_swap() {
        // The probes answer "absent"; the `nft -f -` swap is what fails.
        let mock = MockBackend::new();
        mock.set_responder(Box::new(|argv, _| {
            let t = toks(argv);
            if t.contains(&"-f".to_owned()) {
                return Ok(fail_out(1, "Syntax error"));
            }
            Ok(fail_out(1, "Error: No such file or directory"))
        }));
        let dir = fresh_dir("swapfail");
        let err = install_profile_policy(
            &mock,
            Path::new(NFT),
            &one_rule_profile(),
            "podman9",
            &dir.join("main.pins"),
            no_env,
            || {},
        )
        .unwrap_err();
        assert!(matches!(err, FirewallError::NftInstallFailed { .. }));
        assert_eq!(
            err.to_string(),
            "nft policy install failed for profile 'main' (fail closed)"
        );
        assert!(!err.is_post_swap());
    }

    #[test]
    fn install_refuses_an_unreadable_chain_probe_before_any_swap() {
        // EGL-695-D1/M1: a pre-install `list chain` that fails for a
        // reason other than absence must refuse, never read as
        // "absent" (which would omit `flush chain` and append rules
        // to the live chain).
        for unreadable in ["v6deny", "profile"] {
            let mock = MockBackend::new();
            let unreadable = unreadable == "v6deny";
            mock.set_responder(Box::new(move |argv, _| {
                let t = toks(argv);
                if t.contains(&"-f".to_owned()) {
                    return Ok(ok_out(""));
                }
                if t.contains(&"list".to_owned()) && t.contains(&"chain".to_owned()) {
                    let is_v6 = t[5] == "p_v6deny";
                    if is_v6 == unreadable {
                        return Ok(fail_out(1, "netlink refused"));
                    }
                    return Ok(fail_out(1, "Error: No such file or directory"));
                }
                Ok(ok_out(""))
            }));
            let dir = fresh_dir("probeunreadable");
            let err = install_profile_policy(
                &mock,
                Path::new(NFT),
                &one_rule_profile(),
                "podman9",
                &dir.join("main.pins"),
                no_env,
                || {},
            )
            .unwrap_err();
            let chain = if unreadable { "p_v6deny" } else { "p_main" };
            assert_eq!(
                err,
                FirewallError::ChainProbeFailed {
                    profile: ProfileName::from_str("main").unwrap(),
                    chain: chain.to_owned(),
                    rc: Some(1),
                    output: "netlink refused".to_owned(),
                }
            );
            assert_eq!(
                err.to_string(),
                format!(
                    "cannot probe the nft chain '{chain}' for profile 'main' in the rootless \
                     netns (rc=1): netlink refused; the firewall was not changed — check \
                     pasta/podman health, then re-run egresslock ensure main"
                )
            );
            assert!(!err.is_post_swap());
            // The falsifying instrument for EGL-697 G1/M1: the
            // refusal precedes the batch, so `nft -f -` never ran.
            assert!(!mock
                .calls()
                .iter()
                .any(|c| c.contains("unshare_netns /usr/sbin/nft -f -")));
            assert!(mock.recorded_stdin().iter().all(Option::is_none));
        }
    }

    #[test]
    fn install_refuses_a_spawn_failed_chain_probe() {
        // A backend spawn error has no rc or output but is still
        // Unreadable, never "absent".
        let mock = MockBackend::new();
        mock.set_responder(Box::new(|_, _| Err(RuntimeError::MissingRuntime)));
        let dir = fresh_dir("probespawn");
        let err = install_profile_policy(
            &mock,
            Path::new(NFT),
            &one_rule_profile(),
            "podman9",
            &dir.join("main.pins"),
            no_env,
            || {},
        )
        .unwrap_err();
        assert!(matches!(
            err,
            FirewallError::ChainProbeFailed { rc: None, .. }
        ));
        assert_eq!(
            err.to_string(),
            "cannot probe the nft chain 'p_v6deny' for profile 'main' in the rootless netns \
             (rc=unavailable): the container runtime is not installed or not executable; the \
             firewall was not changed — check pasta/podman health, then re-run egresslock ensure \
             main"
        );
        assert!(!mock
            .calls()
            .iter()
            .any(|c| c.contains("unshare_netns /usr/sbin/nft -f -")));
        assert!(mock.recorded_stdin().iter().all(Option::is_none));
    }

    #[test]
    fn probe_chain_distinguishes_absent_present_and_unreadable() {
        let mock = MockBackend::new();
        // rc 0: Present, carrying the stdout listing.
        let listing = "table inet egresslock {\n\tchain p_main {\n\t}\n}";
        mock.set_responder(Box::new(|_, _| Ok(ok_out(listing))));
        assert_eq!(
            probe_chain(&mock, Path::new(NFT), "p_main"),
            ChainProbe::Present(listing.to_owned())
        );

        // The kernel's missing table/chain text: Absent.
        let mock = MockBackend::new();
        mock.set_responder(Box::new(|_, _| {
            Ok(fail_out(1, "Error: No such file or directory"))
        }));
        assert_eq!(
            probe_chain(&mock, Path::new(NFT), "p_main"),
            ChainProbe::Absent {
                rc: Some(1),
                output: "Error: No such file or directory".to_owned(),
            }
        );

        // Any other nonzero answer: Unreadable with rc and output.
        let mock = MockBackend::new();
        mock.set_responder(Box::new(|_, _| Ok(fail_out(1, "netlink refused"))));
        assert_eq!(
            probe_chain(&mock, Path::new(NFT), "p_main"),
            ChainProbe::Unreadable {
                rc: Some(1),
                output: "netlink refused".to_owned(),
            }
        );

        // A spawn error: Unreadable carrying the runtime error detail.
        let mock = MockBackend::new();
        mock.set_responder(Box::new(|_, _| Err(RuntimeError::MissingRuntime)));
        assert_eq!(
            probe_chain(&mock, Path::new(NFT), "p_main"),
            ChainProbe::Unreadable {
                rc: None,
                output: "the container runtime is not installed or not executable".to_owned(),
            }
        );
    }

    #[test]
    fn install_readback_failure_is_post_swap() {
        let (mock, _, result) = install_with_readback("");
        let err = result.unwrap_err();
        assert!(matches!(err, FirewallError::ReadbackFailed { .. }));
        assert_eq!(
            err.to_string(),
            "cannot record the installed pins for profile 'main' (the just-installed \
             firewall rules could not be read back — fail closed)"
        );
        assert!(err.is_post_swap());
        assert_eq!(err.progress(), SwapProgress::SwappedPinsUncommitted);
        // EGL-737 D1: a failed readback proves nothing about the apply.
        assert!(!err.readback_proven());
        // The swap itself DID happen (EGL-305): the stdin call ran.
        assert!(mock
            .recorded_stdin()
            .iter()
            .any(|p| p.as_ref().is_some_and(|b| !b.is_empty())));
    }

    #[test]
    fn install_readback_refuses_absent_or_unreadable_post_swap_reads() {
        // D2's readback rule: only a Present listing is a readback;
        // Absent and Unreadable both fail closed (today's
        // pre-refactor readback rule).
        for failure in ["Error: No such file or directory", "netlink refused"] {
            let mock = MockBackend::new();
            let main_probes = Cell::new(0u32);
            mock.set_responder(Box::new(move |argv, _| {
                let t = toks(argv);
                if t.contains(&"-f".to_owned()) {
                    return Ok(ok_out(""));
                }
                if t.contains(&"list".to_owned()) && t.contains(&"chain".to_owned()) {
                    if t[5] == "p_v6deny" {
                        return Ok(fail_out(1, "Error: No such file or directory"));
                    }
                    let n = main_probes.get();
                    main_probes.set(n + 1);
                    if n == 0 {
                        return Ok(fail_out(1, "Error: No such file or directory"));
                    }
                    return Ok(fail_out(1, failure));
                }
                Ok(ok_out(""))
            }));
            let dir = fresh_dir("readback-refused");
            let err = install_profile_policy(
                &mock,
                Path::new(NFT),
                &one_rule_profile(),
                "podman9",
                &dir.join("main.pins"),
                no_env,
                || {},
            )
            .unwrap_err();
            assert!(
                matches!(err, FirewallError::ReadbackFailed { .. }),
                "{failure}: {err:?}"
            );
            assert!(err.is_post_swap());
        }
    }

    #[test]
    fn install_zip_mismatches_fail_closed_with_bash_text() {
        // Count: the chain carries one accept too many.
        let (_, _, result) = install_with_readback(&format!(
            "{}\n\
             ip saddr 10.10.0.0/24 iifname \"podman9\" ip daddr 203.0.113.99 tcp dport 443 \
             counter accept",
            one_rule_readback("198.51.100.7", 443)
        ));
        let err = result.unwrap_err();
        assert_eq!(
            err.to_string(),
            "cannot record the installed pins for profile 'main' (conf entries consume 1 \
             pin accepts, chain has 2 — fail closed)"
        );
        assert!(err.is_post_swap());

        // Port order: the single accept answers a different dport.
        let (_, _, result) = install_with_readback(&one_rule_readback("198.51.100.7", 8443));
        let err = result.unwrap_err();
        assert!(matches!(err, FirewallError::PinAcceptPortMismatch { .. }));
        assert_eq!(
            err.to_string(),
            "cannot record the installed pins for profile 'main' (chain accept 0 dport 8443, \
             conf entry 198.51.100.7:443 — fail closed)"
        );

        // Daddr: the accept pins a foreign address.
        let (_, _, result) = install_with_readback(&one_rule_readback("203.0.113.5", 443));
        let err = result.unwrap_err();
        assert!(matches!(err, FirewallError::PinAcceptDaddrMismatch { .. }));
        assert_eq!(
            err.to_string(),
            "cannot record the installed pins for profile 'main' (chain accept 0 daddr \
             203.0.113.5, expected set member 198.51.100.7 for 198.51.100.7:443 — fail closed)"
        );
    }

    #[test]
    fn readback_proven_only_after_the_accept_comparison() {
        let profile = ProfileName::from_str("main").unwrap();
        let host = DirectHost::from_str("198.51.100.7").unwrap();
        // Unproven: the readback itself failed ...
        let (_, _, result) = install_with_readback("");
        let err = result.unwrap_err();
        assert!(matches!(err, FirewallError::ReadbackFailed { .. }));
        assert!(!err.readback_proven());
        // ... or its accepts did not match (count, port, daddr).
        let (_, _, result) = install_with_readback(&format!(
            "{}\n\
             ip saddr 10.10.0.0/24 iifname \"podman9\" ip daddr 203.0.113.99 tcp dport 443 \
             counter accept",
            one_rule_readback("198.51.100.7", 443)
        ));
        let err = result.unwrap_err();
        assert!(matches!(err, FirewallError::PinAcceptCountMismatch { .. }));
        assert!(!err.readback_proven());
        let (_, _, result) = install_with_readback(&one_rule_readback("198.51.100.7", 8443));
        let err = result.unwrap_err();
        assert!(matches!(err, FirewallError::PinAcceptPortMismatch { .. }));
        assert!(!err.readback_proven());
        let (_, _, result) = install_with_readback(&one_rule_readback("203.0.113.5", 443));
        let err = result.unwrap_err();
        assert!(matches!(err, FirewallError::PinAcceptDaddrMismatch { .. }));
        assert!(!err.readback_proven());

        // Proven: both record-commit refusals sit after the matched readback.
        let build = FirewallError::PinRecordBuild {
            profile: profile.clone(),
            core: PinBuildError::EmptyResolvedSet { host: host.clone() },
        };
        assert!(build.readback_proven());
        let write = FirewallError::PinsWriteFailed {
            profile,
            path: PathBuf::from("/tmp/main.pins"),
        };
        assert!(write.readback_proven());

        // A pre-swap refusal never proves an apply either.
        let unresolved = FirewallError::UnresolvedHost { host };
        assert!(!unresolved.readback_proven());
    }

    #[test]
    fn zero_rule_install_removes_stale_pins_with_s7_warning_on_failure() {
        // A stale regular record is removed silently.
        let mock = MockBackend::new();
        let dir = fresh_dir("zero");
        let pin_path = dir.join("main.pins");
        std::fs::write(&pin_path, b"old.host|443 10.0.0.1\n").unwrap();
        mock.set_responder(Box::new(|argv, _| {
            let t = toks(argv);
            if t.contains(&"-f".to_owned()) {
                return Ok(ok_out(""));
            }
            Ok(fail_out(1, "Error: No such file or directory"))
        }));
        let outcome = install_profile_policy(
            &mock,
            Path::new(NFT),
            &profile_with(Vec::new()),
            "podman9",
            &pin_path,
            no_env,
            || {},
        )
        .unwrap();
        assert_eq!(outcome.progress, SwapProgress::SwappedAndPinned);
        assert!(outcome.notes.is_empty());
        assert!(!pin_path.exists());

        // A stale non-removable record (a directory) warns S7 and
        // still succeeds — the warning is never an ensure failure.
        let mock = MockBackend::new();
        let dir = fresh_dir("zeros7");
        let pin_path = dir.join("main.pins");
        std::fs::create_dir(&pin_path).unwrap();
        mock.set_responder(Box::new(|argv, _| {
            let t = toks(argv);
            if t.contains(&"-f".to_owned()) {
                return Ok(ok_out(""));
            }
            Ok(fail_out(1, "Error: No such file or directory"))
        }));
        let outcome = install_profile_policy(
            &mock,
            Path::new(NFT),
            &profile_with(Vec::new()),
            "podman9",
            &pin_path,
            no_env,
            || {},
        )
        .unwrap();
        assert_eq!(outcome.progress, SwapProgress::SwappedAndPinned);
        assert_eq!(
            outcome.notes,
            vec![format!(
                "warning: could not remove the stale pin record {} after the policy changed \
                 to no allow-hosts; the policy and gateway are as installed, and verify does \
                 not use the pin record for a profile with no allow-hosts",
                pin_path.display()
            )]
        );
        assert!(pin_path.is_dir());
    }

    /// EGL-793 F9: the zero-rule stale-record unlink never follows a
    /// symlinked per-profile state directory into another tree.
    #[test]
    fn zero_rule_install_does_not_unlink_through_a_symlinked_profile_dir() {
        let mock = MockBackend::new();
        mock.set_responder(Box::new(|argv, _| {
            let t = toks(argv);
            if t.contains(&"-f".to_owned()) {
                return Ok(ok_out(""));
            }
            Ok(fail_out(1, "Error: No such file or directory"))
        }));
        let dir = fresh_dir("zero-symlink");
        let victim = dir.join("victim");
        std::fs::create_dir(&victim).unwrap();
        let victim_pin = victim.join("pins");
        std::fs::write(&victim_pin, b"victim-record").unwrap();
        let profiles = dir.join(".local/state/egresslock/profiles");
        std::fs::create_dir_all(&profiles).unwrap();
        std::os::unix::fs::symlink(&victim, profiles.join("main")).unwrap();
        let pin_path = profiles.join("main/pins");
        let outcome = install_profile_policy(
            &mock,
            Path::new(NFT),
            &profile_with(Vec::new()),
            "podman9",
            &pin_path,
            no_env,
            || {},
        )
        .unwrap();
        assert_eq!(outcome.progress, SwapProgress::SwappedAndPinned);
        assert_eq!(outcome.notes.len(), 1, "{:?}", outcome.notes);
        assert!(
            outcome.notes[0].contains("refusing to follow a symlink"),
            "{:?}",
            outcome.notes
        );
        assert_eq!(
            std::fs::read(&victim_pin).unwrap(),
            b"victim-record",
            "the stale-record cleanup must not delete through the link"
        );
        assert!(std::fs::symlink_metadata(profiles.join("main"))
            .unwrap()
            .file_type()
            .is_symlink());
    }

    // --- verify_profile_policy -----------------------------------------

    /// Script the running-anchor answer for the step-3 `ps_names`
    /// walk (EGL-702: the verify path no longer inspects a format).
    fn anchor_running(mock: &MockBackend) {
        mock.set_op_responder(Box::new(|op| match op {
            MockOp::PsNames { .. } => {
                Some(MockValue::StrList(
                    vec!["egresslock-anchor-main".to_owned()],
                ))
            }
            _ => None,
        }));
    }

    /// The full green-state exchange: every step scripted, the live
    /// chain exactly the expected canonical text.
    fn green_exchange(profile: &ProfileConfig, live_chain: String) -> MockBackend {
        let mock = MockBackend::new();
        mock.push_data_response(String::new()); // network_inspect: present
        anchor_running(&mock);
        let v6 = compile_expected_v6deny_chain();
        let live = live_chain;
        mock.set_responder(Box::new(move |argv, _| {
            let t = toks(argv);
            if t.contains(&"ruleset".to_owned()) {
                return Ok(ok_out(
                    "table inet egresslock {\n\
                     \tchain p_v6deny {\n\t\ttype filter hook forward priority -160; policy \
                     accept;\n\t\tmeta nfproto ipv6 counter drop\n\t}\n}",
                ));
            }
            if t.contains(&"table".to_owned()) {
                return Ok(ok_out(
                    "table inet egresslock {\n\
                     \tchain p_v6deny {\n\t\ttype filter hook forward priority -160; policy \
                     accept;\n\t}\n\
                     \tchain p_main {\n\t\ttype filter hook forward priority -150; policy \
                     accept;\n\t}\n}",
                ));
            }
            if t[5] == "p_v6deny" {
                return Ok(ok_out(&v6));
            }
            Ok(ok_out(&live))
        }));
        let _ = profile;
        mock
    }

    fn record_map_of(record: &PinRecord) -> BTreeMap<DirectHost, Vec<StrictIpv4>> {
        let mut map = BTreeMap::new();
        for (key, set) in record.entries() {
            map.entry(key.host.clone()).or_insert_with(|| set.to_vec());
        }
        map
    }

    #[test]
    fn verify_green_state_proves_the_canonical_chain() {
        let profile = one_rule_profile();
        let resolved = resolved_for(&profile);
        let record_bytes = PinRecord::from_resolved(&profile.direct_rules, &resolved).unwrap();
        let record = PinRecord::parse_and_verify(&record_bytes, &profile.direct_rules).unwrap();
        let expected =
            compile_expected_profile_chain(&profile, "podman9", &record_map_of(&record)).unwrap();
        let mock = green_exchange(&profile, expected.clone());
        let dir = fresh_dir("vgreen");
        let pin_path = dir.join("main.pins");
        std::fs::write(&pin_path, &record_bytes).unwrap();
        let names = vec![
            NFT_V6DENY_CHAIN.to_owned(),
            nft_chain_name(&ProfileName::from_str("main").unwrap()),
        ];
        let verified = verify_profile_policy(
            &mock,
            Path::new(NFT),
            &profile,
            Some("podman9"),
            &pin_path,
            &names,
            "/tmp/confdir",
        )
        .unwrap();
        assert_eq!(verified.proved_canonical_chain, expected);
        assert!(verified.verified_pins.is_some());
        // EGL-460-D6 seam: exactly one profile-chain read (the stale
        // probe's rc-0 listing plus this run's single snapshot).
        let chain_reads = mock
            .calls()
            .iter()
            .filter(|c| c.contains("list chain inet egresslock p_main"))
            .count();
        assert_eq!(chain_reads, 2, "stale probe + the proved snapshot");
    }

    #[test]
    fn verify_names_the_missing_network() {
        let mock = MockBackend::new();
        mock.push_data_error(RuntimeError::MissingRuntime);
        let profile = one_rule_profile();
        let dir = fresh_dir("vnet");
        // `None` pins the step-6 ordering claim: a missing network is
        // named BEFORE any bridge attempt (the mock has no queued
        // inspect answer, so a premature bridge probe would surface as
        // its own unresolvable refusal instead).
        let err = verify_profile_policy(
            &mock,
            Path::new(NFT),
            &profile,
            None,
            &dir.join("main.pins"),
            &[],
            "/tmp/confdir",
        )
        .unwrap_err();
        assert!(matches!(err, VerifyFailure::NetworkMissing { .. }));
        assert_eq!(
            err.to_string(),
            "verify: network egresslock-main missing — run egresslock ensure main"
        );
    }

    #[test]
    fn verify_resolves_the_bridge_live_at_step_six() {
        let profile = one_rule_profile();
        let resolved = resolved_for(&profile);
        let record_bytes = PinRecord::from_resolved(&profile.direct_rules, &resolved).unwrap();
        let record = PinRecord::parse_and_verify(&record_bytes, &profile.direct_rules).unwrap();
        let expected =
            compile_expected_profile_chain(&profile, "podman9", &record_map_of(&record)).unwrap();
        // Green through steps 1-5 and the pin-record witness; the live
        // bridge inspect then answers with a flag-shaped name the
        // kernel grammar rejects.
        let mock = green_exchange(&profile, expected);
        mock.push_data_response("podman 9".to_owned());
        let dir = fresh_dir("vbridge");
        let pin_path = dir.join("main.pins");
        std::fs::write(&pin_path, &record_bytes).unwrap();
        let names = vec![
            NFT_V6DENY_CHAIN.to_owned(),
            nft_chain_name(&ProfileName::from_str("main").unwrap()),
        ];
        let err = verify_profile_policy(
            &mock,
            Path::new(NFT),
            &profile,
            None,
            &pin_path,
            &names,
            "/tmp/confdir",
        )
        .unwrap_err();
        let VerifyFailure::BridgeUnresolved { profile: _, core } = &err else {
            panic!("expected BridgeUnresolved, got {err:?}");
        };
        assert!(matches!(&**core, FirewallError::BridgeUnresolvable { .. }));
        // The scope-less Display fallback: one line per frozen line.
        assert_eq!(
            err.to_string(),
            "Error: cannot resolve the bridge interface of egresslock-main (got 'podman 9'); \
             ensure owns network creation — run egresslock ensure main\n\
             Error: policy emit aborted for profile 'main' (bridge interface unresolved, fail \
             closed) — next action: run egresslock ensure main"
        );
        // The CLI-owned surface with the account scope prefix embedded.
        let [first, second] =
            bridge_failure_lines(&profile.name, "as acct: ", core).expect("bridge core");
        assert_eq!(
            first,
            "Error: cannot resolve the bridge interface of egresslock-main (got 'podman 9'); \
             ensure owns network creation — run as acct: egresslock ensure main"
        );
        assert_eq!(
            second,
            "Error: policy emit aborted for profile 'main' (bridge interface unresolved, fail \
             closed) — next action: run as acct: egresslock ensure main"
        );
    }

    #[test]
    fn verify_bound_bridge_never_reprobes() {
        let profile = one_rule_profile();
        let resolved = resolved_for(&profile);
        let record_bytes = PinRecord::from_resolved(&profile.direct_rules, &resolved).unwrap();
        let record = PinRecord::parse_and_verify(&record_bytes, &profile.direct_rules).unwrap();
        let expected =
            compile_expected_profile_chain(&profile, "podman9", &record_map_of(&record)).unwrap();
        // The ensure path passes Some: no extra network_inspect happens
        // — the data queue holds only the two green answers, so a
        // re-probe would consume an unqueued response and refuse.
        let mock = green_exchange(&profile, expected);
        let dir = fresh_dir("vbound");
        let pin_path = dir.join("main.pins");
        std::fs::write(&pin_path, &record_bytes).unwrap();
        let names = vec![
            NFT_V6DENY_CHAIN.to_owned(),
            nft_chain_name(&ProfileName::from_str("main").unwrap()),
        ];
        verify_profile_policy(
            &mock,
            Path::new(NFT),
            &profile,
            Some("podman9"),
            &pin_path,
            &names,
            "/tmp/confdir",
        )
        .unwrap();
    }

    #[test]
    fn verify_stale_unpolicied_window_vs_hard_probe() {
        let profile = one_rule_profile();
        // The torn EGL-98 window: the network exists, the chain is
        // gone (the exact kernel text).
        let mock = MockBackend::new();
        mock.push_data_response(String::new());
        mock.set_responder(Box::new(|_, _| {
            Ok(fail_out(1, "Error: No such file or directory"))
        }));
        let dir = fresh_dir("vstale");
        let err = verify_profile_policy(
            &mock,
            Path::new(NFT),
            &profile,
            Some("podman9"),
            &dir.join("main.pins"),
            &[],
            "/tmp/confdir",
        )
        .unwrap_err();
        assert!(matches!(err, VerifyFailure::StaleUnpolicied { .. }));
        assert_eq!(
            err.to_string(),
            "verify: network exists but policy does not — run egresslock ensure main"
        );

        // A hard probe failure (nonzero rc without the kernel text)
        // is its own named refusal, never a drift claim.
        let mock = MockBackend::new();
        mock.push_data_response(String::new());
        mock.set_responder(Box::new(|_, _| {
            Ok(fail_out(1, "netlink: the netns is unreachable"))
        }));
        let dir = fresh_dir("vhard");
        let err = verify_profile_policy(
            &mock,
            Path::new(NFT),
            &profile,
            Some("podman9"),
            &dir.join("main.pins"),
            &[],
            "/tmp/confdir",
        )
        .unwrap_err();
        assert!(matches!(err, VerifyFailure::HardProbe { .. }));
        assert_eq!(
            err.to_string(),
            "cannot probe the nft policy for profile 'main' in the rootless netns (rc=1): \
             netlink: the netns is unreachable; check pasta/podman health — run egresslock \
             ensure main"
        );

        // A spawn failure renders rc=unavailable with no output.
        let mock = MockBackend::new();
        mock.push_data_response(String::new());
        mock.set_responder(Box::new(|_, _| Err(RuntimeError::MissingRuntime)));
        let dir = fresh_dir("vspawn");
        let err = verify_profile_policy(
            &mock,
            Path::new(NFT),
            &profile,
            Some("podman9"),
            &dir.join("main.pins"),
            &[],
            "/tmp/confdir",
        )
        .unwrap_err();
        assert_eq!(
            err.to_string(),
            "cannot probe the nft policy for profile 'main' in the rootless netns \
             (rc=unavailable): the container runtime is not installed or not executable; check \
             pasta/podman health — run egresslock ensure main"
        );
    }

    #[test]
    fn verify_names_a_stopped_anchor() {
        let mock = MockBackend::new();
        mock.push_data_response(String::new());
        // No `PsNames` responder: the running list is empty, so the
        // anchor is not running (EGL-702 step-3 `ps_names` walk).
        let profile = one_rule_profile();
        let dir = fresh_dir("vanchor");
        let err = verify_profile_policy(
            &mock,
            Path::new(NFT),
            &profile,
            Some("podman9"),
            &dir.join("main.pins"),
            &[],
            "/tmp/confdir",
        )
        .unwrap_err();
        assert!(matches!(err, VerifyFailure::AnchorNotRunning { .. }));
        assert_eq!(
            err.to_string(),
            "verify: anchor egresslock-anchor-main not running"
        );
    }

    #[test]
    fn verify_fails_closed_on_unreadable_or_foreign_ruleset() {
        let profile = one_rule_profile();
        // An unreadable ruleset is a not-drift line: the stale probe
        // SUCCEEDS (the chain is present), and the `list ruleset`
        // read itself refuses.
        let mock = MockBackend::new();
        mock.push_data_response(String::new());
        anchor_running(&mock);
        mock.set_responder(Box::new(|argv, _| {
            let t = toks(argv);
            if t.contains(&"chain".to_owned()) {
                return Ok(ok_out("table inet egresslock {\n\tchain p_main {\n\t}\n}"));
            }
            Ok(fail_out(1, "netlink refused"))
        }));
        let dir = fresh_dir("vrs");
        let err = verify_profile_policy(
            &mock,
            Path::new(NFT),
            &profile,
            Some("podman9"),
            &dir.join("main.pins"),
            &[],
            "/tmp/confdir",
        )
        .unwrap_err();
        assert!(matches!(err, VerifyFailure::RulesetUnreadable { .. }));
        assert_eq!(
            err.to_string(),
            "verify: cannot read the nft ruleset; the policy could not be checked (exit 1) \
             — no drift result was determined; retry: egresslock verify main"
        );

        // EGL-588: a foreign early forward-hook chain fails closed —
        // its drop would silently override this kit's accepts.
        let mock = MockBackend::new();
        mock.push_data_response(String::new());
        anchor_running(&mock);
        mock.set_responder(Box::new(|argv, _| {
            let t = toks(argv);
            if t.contains(&"ruleset".to_owned()) {
                return Ok(ok_out(
                    "table inet leftover {\n\
                     \tchain evilhook {\n\
                     \t\ttype filter hook forward priority -300; policy drop;\n\
                     \t}\n\
                     }\n\
                     table inet egresslock {\n\
                     \tchain p_v6deny {\n\t\ttype filter hook forward priority -160; policy \
                     accept;\n\t}\n}",
                ));
            }
            Ok(ok_out(""))
        }));
        let dir = fresh_dir("vforeign");
        let err = verify_profile_policy(
            &mock,
            Path::new(NFT),
            &profile,
            Some("podman9"),
            &dir.join("main.pins"),
            &[],
            "/tmp/confdir",
        )
        .unwrap_err();
        assert!(matches!(err, VerifyFailure::ForeignHooks { .. }));
        assert_eq!(
            err.to_string(),
            "verify: foreign forward-hook chain 'evilhook' in table 'inet leftover' \
             (priority -300) runs at or before the profile chains (-150) — its drop would \
             silently override this kit's accepts. Not managed by this kit: remove it or \
             move it later in the hook."
        );
    }

    #[test]
    fn verify_names_the_v6_deny_drift_with_a_diff() {
        let profile = one_rule_profile();
        let mock = MockBackend::new();
        mock.push_data_response(String::new());
        anchor_running(&mock);
        mock.set_responder(Box::new(|argv, _| {
            let t = toks(argv);
            if t.contains(&"ruleset".to_owned()) {
                return Ok(ok_out(""));
            }
            if t[5] == "p_v6deny" {
                // The drifted shared chain: the drop is gone.
                return Ok(ok_out(
                    "table inet egresslock {\n\tchain p_v6deny {\n\t\ttype filter hook \
                     forward priority -160; policy accept;\n\t}\n}",
                ));
            }
            Ok(ok_out(""))
        }));
        let dir = fresh_dir("vv6");
        let err = verify_profile_policy(
            &mock,
            Path::new(NFT),
            &profile,
            Some("podman9"),
            &dir.join("main.pins"),
            &[],
            "/tmp/confdir",
        )
        .unwrap_err();
        assert!(matches!(err, VerifyFailure::V6ChainMismatch { .. }));
        let text = err.to_string();
        assert!(
            text.starts_with(
                "verify: shared v6-deny chain missing or does not match the expected policy \
                 (the live chain is not what this engine would install now — often after an \
                 upgrade) — run egresslock ensure main"
            ),
            "got: {text}"
        );
        assert!(text.contains(
            "details: chain diff — \"<\" is the expected shared IPv6 deny chain, \">\" is \
             the live one"
        ));
        assert!(text.contains("< meta nfproto ipv6 counter drop"));
    }

    #[test]
    fn verify_refuses_an_unreadable_chain_read_instead_of_claiming_drift() {
        let profile = one_rule_profile();

        // Step 5: the shared v6-deny read cannot answer -> the named
        // hard-probe refusal, never a chain-mismatch diff (EGL-695 F3).
        let mock = MockBackend::new();
        mock.push_data_response(String::new());
        anchor_running(&mock);
        mock.set_responder(Box::new(|argv, _| {
            let t = toks(argv);
            if t.contains(&"ruleset".to_owned()) {
                return Ok(ok_out(""));
            }
            if t[5] == "p_v6deny" {
                return Ok(fail_out(1, "netlink refused"));
            }
            Ok(ok_out(""))
        }));
        let dir = fresh_dir("vunreadable-v6");
        let err = verify_profile_policy(
            &mock,
            Path::new(NFT),
            &profile,
            Some("podman9"),
            &dir.join("main.pins"),
            &[],
            "/tmp/confdir",
        )
        .unwrap_err();
        assert!(matches!(err, VerifyFailure::HardProbe { .. }), "{err:?}");
        let text = err.to_string();
        assert!(
            text.starts_with(
                "cannot probe the nft policy for profile 'main' in the rootless \
                              netns (rc=1): netlink refused;"
            ),
            "got: {text}"
        );
        assert!(!text.contains("details: chain diff"), "got: {text}");

        // Step 6: an unreadable profile read is the same refusal and
        // never a `ProfileChainMismatch` diff.
        let mock = MockBackend::new();
        mock.push_data_response(String::new());
        anchor_running(&mock);
        let v6 = compile_expected_v6deny_chain();
        let p_main_reads = std::sync::atomic::AtomicUsize::new(0);
        mock.set_responder(Box::new(move |argv, _| {
            let t = toks(argv);
            if t.contains(&"ruleset".to_owned()) {
                return Ok(ok_out(""));
            }
            if t[5] == "p_v6deny" {
                return Ok(ok_out(&v6));
            }
            // Step 2's stale-unpolicied probe answers present; the
            // step-6 read then cannot answer.
            let read = p_main_reads.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            if read == 0 {
                Ok(ok_out(""))
            } else {
                Ok(fail_out(1, "netlink refused"))
            }
        }));
        let dir = fresh_dir("vunreadable-profile");
        let err = verify_profile_policy(
            &mock,
            Path::new(NFT),
            &profile,
            Some("podman9"),
            &dir.join("main.pins"),
            &[],
            "/tmp/confdir",
        )
        .unwrap_err();
        assert!(matches!(err, VerifyFailure::HardProbe { .. }), "{err:?}");
        let text = err.to_string();
        assert!(
            text.contains("cannot probe the nft policy for profile 'main'"),
            "{text}"
        );
        assert!(!text.contains("details: ruleset diff"), "{text}");

        // An absent chain still takes the frozen mismatch-diff answer
        // (`Absent` canonicalizes to the empty chain).
        let mock = MockBackend::new();
        mock.push_data_response(String::new());
        anchor_running(&mock);
        mock.set_responder(Box::new(|argv, _| {
            let t = toks(argv);
            if t.contains(&"ruleset".to_owned()) {
                return Ok(ok_out(""));
            }
            if t[5] == "p_v6deny" {
                return Ok(fail_out(1, "Error: No such file or directory"));
            }
            Ok(ok_out(""))
        }));
        let dir = fresh_dir("vabsent-v6");
        let err = verify_profile_policy(
            &mock,
            Path::new(NFT),
            &profile,
            Some("podman9"),
            &dir.join("main.pins"),
            &[],
            "/tmp/confdir",
        )
        .unwrap_err();
        assert!(
            matches!(err, VerifyFailure::V6ChainMismatch { .. }),
            "{err:?}"
        );
        assert!(err.to_string().contains("details: chain diff"));
    }

    #[test]
    fn verify_pin_record_drives_the_zip_and_names_every_tamper() {
        let profile = one_rule_profile();
        let resolved = resolved_for(&profile);
        let record_bytes = PinRecord::from_resolved(&profile.direct_rules, &resolved).unwrap();
        let record = PinRecord::parse_and_verify(&record_bytes, &profile.direct_rules).unwrap();
        let expected =
            compile_expected_profile_chain(&profile, "podman9", &record_map_of(&record)).unwrap();

        // A missing record file.
        let mock = green_exchange(&profile, expected.clone());
        let dir = fresh_dir("vmiss");
        let err = verify_profile_policy(
            &mock,
            Path::new(NFT),
            &profile,
            Some("podman9"),
            &dir.join("main.pins"),
            &[],
            "/tmp/confdir",
        )
        .unwrap_err();
        assert_eq!(
            err.to_string(),
            "verify: pin record missing for profile 'main' — re-run egresslock ensure main"
        );

        // A corrupt record (the EGL-677 core composed).
        let mock = green_exchange(&profile, expected.clone());
        let dir = fresh_dir("vcorrupt");
        let pin_path = dir.join("main.pins");
        std::fs::write(&pin_path, b"not a record line\n").unwrap();
        let err = verify_profile_policy(
            &mock,
            Path::new(NFT),
            &profile,
            Some("podman9"),
            &pin_path,
            &[],
            "/tmp/confdir",
        )
        .unwrap_err();
        assert!(matches!(err, VerifyFailure::PinRecord { .. }));
        assert_eq!(
            err.to_string(),
            "verify: pin record corrupt for profile 'main' (line: 'not a record line') — \
             re-run egresslock ensure main"
        );

        // A live chain with one accept too many.
        let extra = format!(
            "{expected}\n\
             ip saddr 10.10.0.0/24 iifname \"podman9\" ip daddr 203.0.113.99 tcp dport 443 \
             counter accept"
        );
        let mock = green_exchange(&profile, extra);
        let dir = fresh_dir("vcount");
        let pin_path = dir.join("main.pins");
        std::fs::write(&pin_path, &record_bytes).unwrap();
        let err = verify_profile_policy(
            &mock,
            Path::new(NFT),
            &profile,
            Some("podman9"),
            &pin_path,
            &[],
            "/tmp/confdir",
        )
        .unwrap_err();
        assert!(matches!(err, VerifyFailure::DirectCountMismatch { .. }));
        assert_eq!(
            err.to_string(),
            "verify: direct rule count mismatch for profile 'main' (config: 1, chain: 2) — \
             re-run egresslock ensure main"
        );

        // A live accept answering a different port.
        let wrong_port = expected.replace(
            "tcp dport 443 counter accept",
            "tcp dport 8443 counter accept",
        );
        let mock = green_exchange(&profile, wrong_port);
        let dir = fresh_dir("vport");
        let pin_path = dir.join("main.pins");
        std::fs::write(&pin_path, &record_bytes).unwrap();
        let err = verify_profile_policy(
            &mock,
            Path::new(NFT),
            &profile,
            Some("podman9"),
            &pin_path,
            &[],
            "/tmp/confdir",
        )
        .unwrap_err();
        assert!(matches!(err, VerifyFailure::DirectPortOrder { .. }));
        assert_eq!(
            err.to_string(),
            "verify: direct rule port order mismatch for profile 'main' (config \
             198.51.100.7:443, chain dport 8443) — re-run egresslock ensure main"
        );

        // A live accept pinning a foreign address.
        let wrong_daddr = expected.replace(
            "ip daddr 198.51.100.7 tcp dport 443 counter accept",
            "ip daddr 203.0.113.5 tcp dport 443 counter accept",
        );
        let mock = green_exchange(&profile, wrong_daddr);
        let dir = fresh_dir("vdaddr");
        let pin_path = dir.join("main.pins");
        std::fs::write(&pin_path, &record_bytes).unwrap();
        let err = verify_profile_policy(
            &mock,
            Path::new(NFT),
            &profile,
            Some("podman9"),
            &pin_path,
            &[],
            "/tmp/confdir",
        )
        .unwrap_err();
        assert!(matches!(err, VerifyFailure::DirectDaddr { .. }));
        assert_eq!(
            err.to_string(),
            "verify: direct pin daddr mismatch for 198.51.100.7:443 (record: 198.51.100.7, \
             chain: 203.0.113.5) — re-run egresslock ensure main"
        );
    }

    #[test]
    fn verify_names_the_profile_chain_drift_with_a_diff() {
        let profile = one_rule_profile();
        let resolved = resolved_for(&profile);
        let record_bytes = PinRecord::from_resolved(&profile.direct_rules, &resolved).unwrap();
        let record = PinRecord::parse_and_verify(&record_bytes, &profile.direct_rules).unwrap();
        let expected =
            compile_expected_profile_chain(&profile, "podman9", &record_map_of(&record)).unwrap();
        // The zip agrees (the pin accept is intact) but the terminal
        // subnet drop was removed — the full compare fails.
        let lines: Vec<&str> = expected.lines().collect();
        let drifted = lines[..lines.len() - 1].join("\n");
        let mock = green_exchange(&profile, drifted);
        let dir = fresh_dir("vdrift");
        let pin_path = dir.join("main.pins");
        std::fs::write(&pin_path, &record_bytes).unwrap();
        let err = verify_profile_policy(
            &mock,
            Path::new(NFT),
            &profile,
            Some("podman9"),
            &pin_path,
            &[],
            "/tmp/confdir",
        )
        .unwrap_err();
        assert!(matches!(err, VerifyFailure::ProfileChainMismatch { .. }));
        let text = err.to_string();
        assert!(
            text.starts_with(
                "verify: policy chain p_main does not match the expected ruleset (the live \
                 chain is not what this engine would install now — often after an upgrade or \
                 a conf change) — run egresslock ensure main"
            ),
            "got: {text}"
        );
        assert!(text.contains(
            "details: ruleset diff — \"<\" is the expected ruleset, \">\" is the live one"
        ));
        assert!(text.contains("< ip saddr 10.10.0.0/24 counter drop"));
    }

    #[test]
    fn verify_fails_on_unexpected_chains_last_and_names_the_table_read_fault() {
        let profile = one_rule_profile();
        let resolved = resolved_for(&profile);
        let record_bytes = PinRecord::from_resolved(&profile.direct_rules, &resolved).unwrap();
        let record = PinRecord::parse_and_verify(&record_bytes, &profile.direct_rules).unwrap();
        let expected =
            compile_expected_profile_chain(&profile, "podman9", &record_map_of(&record)).unwrap();

        // EGL-481-D2: a foreign chain in the kit table fails on its
        // PRESENCE alone — the walk runs last.
        let mock = green_exchange(&profile, expected.clone());
        // Re-script the table read to carry the foreign chain.
        let expected_walk = expected.clone();
        mock.set_responder(Box::new(move |argv, _| {
            let t = toks(argv);
            if t.contains(&"ruleset".to_owned()) {
                return Ok(ok_out(""));
            }
            if t.contains(&"table".to_owned()) {
                return Ok(ok_out(
                    "table inet egresslock {\n\
                     \tchain p_v6deny {\n\t\ttype filter hook forward priority -160; policy \
                     accept;\n\t}\n\
                     \tchain p_main {\n\t\ttype filter hook forward priority -150; policy \
                     accept;\n\t}\n\
                     \tchain p_evil {\n\t\ttype filter hook forward priority -150; policy \
                     accept;\n\t}\n}",
                ));
            }
            if t[5] == "p_v6deny" {
                return Ok(ok_out(&v6_text()));
            }
            Ok(ok_out(&expected_walk))
        }));
        let names = vec![
            NFT_V6DENY_CHAIN.to_owned(),
            nft_chain_name(&ProfileName::from_str("main").unwrap()),
        ];
        let dir = fresh_dir("vchains");
        let pin_path = dir.join("main.pins");
        std::fs::write(&pin_path, &record_bytes).unwrap();
        let err = verify_profile_policy(
            &mock,
            Path::new(NFT),
            &profile,
            Some("podman9"),
            &pin_path,
            &names,
            "/tmp/confdir",
        )
        .unwrap_err();
        assert!(matches!(err, VerifyFailure::UnexpectedChains { .. }));
        assert_eq!(
            err.to_string(),
            "verify: unexpected chain 'p_evil' in the egresslock firewall table (no profile \
             config in /tmp/confdir defines it) — to remove it, run egresslock ensure main\n\
             or remove it yourself podman unshare --rootless-netns nft flush chain inet \
             egresslock 'p_evil' && podman unshare --rootless-netns nft delete chain inet \
             egresslock 'p_evil'"
        );

        // A failed table read is its own named not-drift line.
        let mock = MockBackend::new();
        mock.push_data_response(String::new());
        anchor_running(&mock);
        mock.set_responder(Box::new(move |argv, _| {
            let t = toks(argv);
            if t.contains(&"table".to_owned()) {
                return Ok(fail_out(1, "netlink refused"));
            }
            if t.contains(&"ruleset".to_owned()) {
                return Ok(ok_out(""));
            }
            if t[5] == "p_v6deny" {
                return Ok(ok_out(&v6_text()));
            }
            Ok(ok_out(&expected))
        }));
        let dir = fresh_dir("vtable");
        let pin_path = dir.join("main.pins");
        std::fs::write(&pin_path, &record_bytes).unwrap();
        let err = verify_profile_policy(
            &mock,
            Path::new(NFT),
            &profile,
            Some("podman9"),
            &pin_path,
            &names,
            "/tmp/confdir",
        )
        .unwrap_err();
        assert!(matches!(err, VerifyFailure::TableUnreadable { .. }));
        assert_eq!(
            err.to_string(),
            "verify: cannot read the egresslock firewall table; the policy could not be \
             checked (exit 1) — no drift result was determined; retry: egresslock verify main"
        );
    }

    fn v6_text() -> String {
        compile_expected_v6deny_chain()
    }

    // --- remove_unexpected_chains -------------------------------------

    #[test]
    fn remove_unexpected_chains_flushes_deletes_and_cleans_the_drop_set() {
        let mock = MockBackend::new();
        mock.set_responder(Box::new(|argv, _| {
            let t = toks(argv);
            if t.contains(&"list".to_owned()) && t.contains(&"table".to_owned()) {
                return Ok(ok_out(
                    "table inet egresslock {\n\
                     \tchain p_v6deny {\n\t}\n\
                     \tchain p_main {\n\t}\n\
                     \tchain p_old {\n\t}\n\
                     \tchain foreign_chain {\n\t}\n}",
                ));
            }
            Ok(ok_out(""))
        }));
        let names = vec![
            NFT_V6DENY_CHAIN.to_owned(),
            nft_chain_name(&ProfileName::from_str("main").unwrap()),
        ];
        let outcome = remove_unexpected_chains(&mock, Path::new(NFT), "/tmp/confdir", &names);
        assert!(outcome.all_removed);
        assert_eq!(
            outcome.notes,
            vec![
                "ensure: removed unexpected chain 'p_old' from the egresslock firewall table \
                 (no profile config in /tmp/confdir defines it)"
                    .to_owned(),
                "ensure: removed unexpected chain 'foreign_chain' from the egresslock firewall \
                 table (no profile config in /tmp/confdir defines it)"
                    .to_owned(),
            ]
        );
        let recorded = mock.calls();
        let calls = recorded.iter().map(String::as_str).collect::<Vec<_>>();
        // EGL-376-D-TEARDOWN: the kit-shaped p_old chain's d_old set
        // is deleted best-effort AFTER the chain; the foreign chain's
        // is not (it is not kit-shaped).
        assert!(calls
            .iter()
            .any(|c| c.contains("flush chain inet egresslock p_old")));
        assert!(calls
            .iter()
            .any(|c| c.contains("delete chain inet egresslock p_old")));
        assert!(calls
            .iter()
            .any(|c| c.contains("delete set inet egresslock d_old")));
        // The foreign chain is not kit-shaped: no drop set of its own
        // is deleted (the only delete-set call is d_old's).
        assert!(calls
            .iter()
            .filter(|c| c.contains("delete set"))
            .all(|c| c.contains("d_old")));

        // A failed removal is its own named line and fails the run.
        let mock = MockBackend::new();
        mock.set_responder(Box::new(|argv, _| {
            let t = toks(argv);
            if t.contains(&"list".to_owned()) && t.contains(&"table".to_owned()) {
                return Ok(ok_out("table inet egresslock {\n\tchain p_evil {\n\t}\n}"));
            }
            if t.contains(&"flush".to_owned()) {
                return Ok(ok_out(""));
            }
            Ok(fail_out(1, "Error: no such chain"))
        }));
        let outcome = remove_unexpected_chains(&mock, Path::new(NFT), "/tmp/confdir", &names);
        assert!(!outcome.all_removed);
        assert_eq!(
            outcome.notes,
            vec![
                "ensure: could not remove unexpected chain 'p_evil' from the egresslock \
                 firewall table — remove it: podman unshare --rootless-netns nft flush chain \
                 inet egresslock 'p_evil' && podman unshare --rootless-netns nft delete chain \
                 inet egresslock 'p_evil'"
                    .to_owned()
            ]
        );

        // A failed table read is silent (verify owns the named line).
        let mock = MockBackend::new();
        mock.set_responder(Box::new(|_, _| Ok(fail_out(1, "netlink refused"))));
        let outcome = remove_unexpected_chains(&mock, Path::new(NFT), "/tmp/confdir", &names);
        assert!(outcome.all_removed);
        assert!(outcome.notes.is_empty());
    }

    // --- capture_live_pin_daddrs ---------------------------------------

    fn two_rule_profile() -> ProfileConfig {
        profile_with(vec![rule("198.51.100.7", 443), rule("203.0.113.5", 8443)])
    }

    /// Two rules, a two-member record for the first: the listing's
    /// accepts agree with the record positionally.
    fn capture_exchange(listing: &str) -> (MockBackend, PathBuf) {
        let mock = MockBackend::new();
        let listing = listing.to_owned();
        mock.set_responder(Box::new(move |argv, _| {
            let t = toks(argv);
            assert!(t.contains(&"list".to_owned()) && t.contains(&"chain".to_owned()));
            Ok(ok_out(&listing))
        }));
        let dir = fresh_dir("cap");
        let pin_path = dir.join("main.pins");
        std::fs::write(
            &pin_path,
            b"198.51.100.7|443 198.51.100.10 198.51.100.20\n\
              203.0.113.5|8443 203.0.113.5\n",
        )
        .unwrap();
        (mock, pin_path)
    }

    fn capture_listing(first: &[&str], second_port: u16, second_daddr: &str) -> String {
        let mut lines = String::new();
        for daddr in first {
            lines.push_str(&format!(
                "ip saddr 10.10.0.0/24 iifname \"podman9\" ip daddr {daddr} tcp dport 443 \
                 counter accept\n"
            ));
        }
        lines.push_str(&format!(
            "ip saddr 10.10.0.0/24 iifname \"podman9\" ip daddr {second_daddr} tcp dport \
             {second_port} counter accept"
        ));
        lines
    }

    #[test]
    fn capture_returns_the_target_rules_live_slice() {
        let profile = two_rule_profile();
        let listing = capture_listing(&["198.51.100.10", "198.51.100.20"], 8443, "203.0.113.5");
        let (mock, pin_path) = capture_exchange(&listing);
        let live = capture_live_pin_daddrs(
            &mock,
            Path::new(NFT),
            &profile,
            &pin_path,
            &rule("198.51.100.7", 443),
        )
        .unwrap();
        assert_eq!(live, vec![ip("198.51.100.10"), ip("198.51.100.20")]);
        // The second rule's slice is positional: it starts after the
        // first rule's set.
        let live = capture_live_pin_daddrs(
            &mock,
            Path::new(NFT),
            &profile,
            &pin_path,
            &rule("203.0.113.5", 8443),
        )
        .unwrap();
        assert_eq!(live, vec![ip("203.0.113.5")]);
    }

    #[test]
    fn capture_refuses_an_unreadable_or_empty_chain() {
        let profile = two_rule_profile();
        // An empty rc-0 read is an absent chain (Bash `[[ -n "$raw" ]]`
        // after command substitution); whitespace-only output is NOT —
        // it walks on and fails the positional count instead.
        let (mock, pin_path) = capture_exchange("");
        let err = capture_live_pin_daddrs(
            &mock,
            Path::new(NFT),
            &profile,
            &pin_path,
            &rule("198.51.100.7", 443),
        )
        .unwrap_err();
        assert!(matches!(err, FirewallError::LiveChainUnreadable { .. }));
        assert_eq!(
            err.to_string(),
            "disallow --direct: profile 'main' has no installed firewall rules, or they \
             cannot be read — nothing was changed; re-run egresslock ensure main\n\
             then retry egresslock disallow main 198.51.100.7:443 --direct"
        );
        // A nonzero read rc refuses identically.
        let mock = MockBackend::new();
        mock.set_responder(Box::new(|_, _| Ok(fail_out(1, "netlink refused"))));
        let dir = fresh_dir("caprc");
        let pin_path = dir.join("main.pins");
        std::fs::write(&pin_path, b"198.51.100.7|443 198.51.100.7\n").unwrap();
        let err = capture_live_pin_daddrs(
            &mock,
            Path::new(NFT),
            &profile,
            &pin_path,
            &rule("198.51.100.7", 443),
        )
        .unwrap_err();
        assert!(matches!(err, FirewallError::LiveChainUnreadable { .. }));
    }

    #[test]
    fn capture_refuses_a_missing_or_corrupt_record() {
        let profile = two_rule_profile();
        let dir = fresh_dir("caprec");
        // Missing file.
        let mock = MockBackend::new();
        mock.set_responder(Box::new(|_, _| Ok(ok_out("chain p_main {\n}"))));
        let err = capture_live_pin_daddrs(
            &mock,
            Path::new(NFT),
            &profile,
            &dir.join("main.pins"),
            &rule("198.51.100.7", 443),
        )
        .unwrap_err();
        assert!(matches!(err, FirewallError::PinRecordMissing { .. }));
        assert_eq!(
            err.to_string(),
            "disallow --direct: pin record unreadable for profile 'main' (missing file) — \
             re-run egresslock ensure main (rule 198.51.100.7:443)"
        );
        // A corrupt line (the EGL-677 core composed).
        let pin_path = dir.join("main.pins");
        std::fs::write(&pin_path, b"garbage line\n").unwrap();
        let err = capture_live_pin_daddrs(
            &mock,
            Path::new(NFT),
            &profile,
            &pin_path,
            &rule("198.51.100.7", 443),
        )
        .unwrap_err();
        assert!(matches!(err, FirewallError::PinRecordUnreadable { .. }));
        assert_eq!(
            err.to_string(),
            "disallow --direct: pin record unreadable for profile 'main' (corrupt line: \
             'garbage line') — re-run egresslock ensure main (rule 198.51.100.7:443)"
        );
    }

    #[test]
    fn capture_refuses_count_port_and_daddr_disagreement() {
        let profile = two_rule_profile();
        // Count: the listing lost one of the first rule's members.
        let listing = capture_listing(&["198.51.100.10"], 8443, "203.0.113.5");
        let (mock, pin_path) = capture_exchange(&listing);
        let err = capture_live_pin_daddrs(
            &mock,
            Path::new(NFT),
            &profile,
            &pin_path,
            &rule("198.51.100.7", 443),
        )
        .unwrap_err();
        assert!(matches!(err, FirewallError::DirectCountMismatch { .. }));
        assert_eq!(
            err.to_string(),
            "disallow --direct: the installed direct rules for profile 'main' no longer match \
             its pin record — expected 3, found 2 (direct rule count mismatch); nothing was \
             changed; re-run egresslock ensure main\n\
             then retry egresslock disallow main 198.51.100.7:443 --direct"
        );

        // Port order: the first rule's second member answers 8443.
        let listing =
            "ip saddr 10.10.0.0/24 iifname \"podman9\" ip daddr 198.51.100.10 tcp dport 443 \
             counter accept\n\
             ip saddr 10.10.0.0/24 iifname \"podman9\" ip daddr 198.51.100.20 tcp dport 8443 \
             counter accept\n\
             ip saddr 10.10.0.0/24 iifname \"podman9\" ip daddr 203.0.113.5 tcp dport 8443 \
             counter accept"
                .to_owned();
        let (mock, pin_path) = capture_exchange(&listing);
        let err = capture_live_pin_daddrs(
            &mock,
            Path::new(NFT),
            &profile,
            &pin_path,
            &rule("198.51.100.7", 443),
        )
        .unwrap_err();
        assert!(matches!(err, FirewallError::DirectPortOrder { .. }));
        assert_eq!(
            err.to_string(),
            "disallow --direct: the installed direct rules for profile 'main' are in a \
             different order than the config — config expects 198.51.100.7:443, the \
             installed rule has port 8443 (direct rule port order mismatch); nothing was \
             changed; re-run egresslock ensure main\n\
             then retry egresslock disallow main 198.51.100.7:443 --direct"
        );

        // Daddr: the first rule's second member pins a foreign
        // address (the record set is rendered whole).
        let listing = capture_listing(&["198.51.100.10", "203.0.113.99"], 8443, "203.0.113.5");
        let (mock, pin_path) = capture_exchange(&listing);
        let err = capture_live_pin_daddrs(
            &mock,
            Path::new(NFT),
            &profile,
            &pin_path,
            &rule("198.51.100.7", 443),
        )
        .unwrap_err();
        assert!(matches!(err, FirewallError::DirectDaddr { .. }));
        assert_eq!(
            err.to_string(),
            "disallow --direct: a pinned address for 198.51.100.7:443 no longer matches the \
             installed rule in profile 'main' — pin record: 198.51.100.10 198.51.100.20, \
             installed rule: 203.0.113.99 (direct pin daddr mismatch); nothing was changed; \
             re-run egresslock ensure main\n\
             then retry egresslock disallow main 198.51.100.7:443 --direct"
        );
    }

    #[test]
    fn capture_refuses_a_target_not_in_the_config() {
        let profile = two_rule_profile();
        let listing = capture_listing(&["198.51.100.10", "198.51.100.20"], 8443, "203.0.113.5");
        let (mock, pin_path) = capture_exchange(&listing);
        let err = capture_live_pin_daddrs(
            &mock,
            Path::new(NFT),
            &profile,
            &pin_path,
            &rule("198.51.100.99", 443),
        )
        .unwrap_err();
        assert!(matches!(err, FirewallError::DirectRuleNotFound { .. }));
        assert_eq!(
            err.to_string(),
            "disallow --direct: cannot find direct rule 198.51.100.99:443 in the installed \
             rules for profile 'main' — nothing was changed; re-run egresslock ensure main\n\
             then retry egresslock disallow main 198.51.100.99:443 --direct"
        );
    }
}
