//! The conntrack severance & port-reconcile engine
//! (`REVOCATION_INVARIANT.md`, EGL-679 P3/D3).
//!
//! Bash-parity sources (frozen at `v0.13.0`):
//! - `conntrack_probe` (`:1437-1460`): the `-C` pre-mutation probe —
//!   a denied/unavailable ctnetlink fails the revocation closed
//!   BEFORE any conf delete or `.revoke-pending` write (R9: nothing
//!   changed).
//! - `conntrack_flush_and_assert` (`:3291-3418`): the EGL-313
//!   two-direction severance. Forward rows (`-L -p tcp --dport P -d
//!   DIP`) are deleted by exact original tuple, scoped to the
//!   profile subnet MINUS the gateway source; the EGL-312 peer
//!   direction (`--sport P -s DIP`, the reversed-orig shape an
//!   incoming packet mints under kernel loose-TCP pickup) is scoped
//!   to the workload end (original `dst` in subnet). Each leg ends
//!   with a witness re-read asserting ZERO in-scope survivors —
//!   every observed state is a survivor (EGL-297: no reply-less
//!   exception, no `ESTABLISHED` filter). Every nonzero `-L` rc is
//!   unreadable = fail closed named (EGL-231-R2: no text exception).
//!   The `-D` rc stays advisory (EGL-231-D2): `": 0 flow entries have
//!   been deleted."` is the normal no-live-flow case; any other
//!   nonzero collects a `warn:` line.
//! - `conntrack_accepted_set` / `conntrack_reconcile_port`
//!   (`:3453-3636`, EGL-307/EGL-311/EGL-295): the accepted set comes
//!   from the post-swap chain (a failed read, an empty/garbled
//!   listing, or one missing the `established,related` baseline is
//!   UNUSABLE — no flush runs on an unestablished accepted set), and
//!   the revoked PORT (never wider — the rule is `host:port`) is
//!   reconciled across `--dport` and `--sport` in a flush pass and,
//!   when armed, a witness pass that fails closed naming every
//!   unauthorized candidate.
//! - `flush_revoked_members` (`:8031-8093`, EGL-502-D1): the member
//!   leg plus the port reconcile under one of two named bases.
//!   `LiveChain` reads the post-swap chain; on ANY unusable read
//!   every captured member flushes (doubt severs, the EGL-139
//!   backstop). `ProvedCanonical` (EGL-460-D6) derives both legs'
//!   accepted sets from the canonical listing `verify` already
//!   proved — ZERO live `nft` reads, never a fallback to `LiveChain`.
//! - `ensure_confirm_pending_revocations` (`:8194-8240`,
//!   EGL-480-D3): each non-armed `.revoke-pending` entry is confirmed
//!   against the proved basis and only then cleared (atomically,
//!   unlinking the record when the last entry goes); a failed flush
//!   leaves the entry for the next ensure to retry. A missing, empty,
//!   or corrupt record is a no-op (Bash returns 0 on every non-zero
//!   scan rc).
//!
//! Documented tightenings (fail-closed, none reachable with
//! Bash-legal rows): a row only parses when every captured address is
//! a strict IPv4 and every captured port is `1..=65535` in canonical
//! decimal after leading-zero normalization (EGL-362: `dport=0443`
//! parses to `Port(443)`, so a leading-zero row is still caught as a
//! survivor; Bash's looser `[0-9]+`/`[0-9.]+` captures relied on the
//! downstream scope compare to drop nonsense), and a backend spawn
//! failure renders as `rc=unavailable` instead of a numeric rc.

use std::ffi::OsStr;
use std::fmt;
use std::path::{Path, PathBuf};
use std::str::FromStr;

use egl_model::compiler::{nft_chain_name, NFT_TABLE};
use egl_model::net::{Port, ProfileSubnet, StrictIpv4};
use egl_model::nft::{
    canonicalize_nft_chain, chain_accepted_daddrs, chain_has_established_baseline,
};
use egl_model::pins::{clear_pending_entry, PinKey, RevokePendingRecord, RevokePendingScan};
use egl_model::policy::ProfileName;

use egl_sys::fs::{atomic_write, AtomicWriteSpec};

use crate::backend::{CommandOutput, RuntimeBackend, RuntimeError};
use crate::firewall::{probe_chain, ChainProbe};

/// One parsed `conntrack -L` TCP row, keyed on the FIRST (original
/// direction) `src=`/`dst=`/`sport=`/`dport=` tuple — the fields
/// `-d`/`--dport` select.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct ConntrackTcpTuple {
    /// The original-direction source (the workload for forward rows).
    pub src: StrictIpv4,
    /// The original-direction destination (the peer/service).
    pub dst: StrictIpv4,
    /// The original-direction source port.
    pub sport: Port,
    /// The original-direction destination port.
    pub dport: Port,
}

/// The revocation scope: the profile's own subnet minus its gateway
/// source (EGL-313 — a sibling profile's independently authorized
/// entry for the same daddr:dport is never touched).
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct ConntrackScope {
    /// The profile the revoked rule belonged to (named in messages).
    pub profile: ProfileName,
    /// The profile subnet — the discovery and delete scope.
    pub subnet: ProfileSubnet,
    /// The gateway's own address — never a flush target's source.
    pub gateway_ip: StrictIpv4,
}

/// Where the accepted-daddr set comes from
/// (EGL-502-D2's two named bases).
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum AcceptedBasis {
    /// Read the post-swap live chain (the EGL-307 guard; an unusable
    /// read severs every captured member on doubt).
    LiveChain,
    /// Derive both legs from the canonical listing
    /// `verify_profile_policy` already proved (EGL-460-D6 — zero
    /// live `nft` reads, never a fallback to [`Self::LiveChain`]).
    /// An empty basis admits no daddr (doubt severs).
    ProvedCanonical(String),
}

/// A severance / reconcile failure — every class is fail closed
/// (`die` parity; the caller owns the `removed:` gate).
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum ConntrackError {
    /// The pre-mutation `-C` probe failed (`conntrack_probe`).
    ProbeFailed {
        /// The probe's nonzero exit status, or `None` when the spawn
        /// itself failed.
        rc: Option<i32>,
        /// The probe's combined output.
        output: String,
    },
    /// A nonzero `-L` read (EGL-231-R2): unreadable = fail closed
    /// named, regardless of any text the read carried.
    ReadUnproven {
        /// The read's nonzero exit status (`None` = spawn failure).
        rc: Option<i32>,
        /// The read's combined output (`(no output)` renders empty).
        output: String,
        /// The scoped re-run command (`podman unshare
        /// --rootless-netns <bin> -L …`).
        next_action: String,
    },
    /// The post-swap port reconcile's enumerate read failed
    /// (`conntrack_reconcile_port` parity, `:3548`). The frozen
    /// reconcile spells the state `conntrack unproven` where the
    /// member reads spell it `ct unproven`.
    ReconcileReadUnproven {
        /// The read's nonzero exit status (`None` = spawn failure).
        rc: Option<i32>,
        /// The read's combined output (`(no output)` renders empty).
        output: String,
        /// The scoped re-run command (`podman unshare
        /// --rootless-netns <bin> -L …`).
        next_action: String,
    },
    /// EGL-297: an in-scope row survived the forward deletes — the
    /// revoked flow is not proven gone.
    SurvivorForward {
        /// The flushed destination.
        dip: StrictIpv4,
        /// The flushed port.
        dport: Port,
        /// The surviving row, verbatim.
        row: String,
        /// The `drop-unauthorized <profile> <port>` recovery command.
        next_action: String,
    },
    /// EGL-297/EGL-312: an in-scope reversed-orig row survived the
    /// peer deletes.
    SurvivorPeer {
        /// The flushed destination (the peer side).
        dip: StrictIpv4,
        /// The flushed port.
        dport: Port,
        /// The surviving row, verbatim.
        row: String,
        /// The same `drop-unauthorized <profile> <port>` recovery
        /// command (the verb reconciles the peer direction too).
        next_action: String,
    },
    /// EGL-311: the post-swap chain read itself failed (rc != 0) —
    /// named before any enumerate/flush.
    ChainReadFailed {
        /// The profile being reconciled.
        profile: ProfileName,
        /// The revoked port.
        port: Port,
        /// The read's nonzero exit status (`None` = spawn failure).
        rc: Option<i32>,
        /// The read's combined output.
        output: String,
        /// The inspect-what-is-left remediation segment.
        next_action: String,
    },
    /// EGL-311: the post-swap chain came back empty, garbled, or
    /// missing its `established,related` baseline.
    ChainUnusable {
        /// The profile being reconciled.
        profile: ProfileName,
        /// The revoked port.
        port: Port,
        /// The inspect-what-is-left remediation segment.
        next_action: String,
    },
    /// EGL-295: the witness pass found unauthorized candidates.
    UnauthorizedSurvivors {
        /// The reconciled port.
        port: Port,
        /// Every unauthorized candidate daddr, first-seen order.
        daddrs: Vec<StrictIpv4>,
        /// The safe-to-repeat recovery command.
        retry_command: String,
    },
    /// The proved severance could not be cleared from
    /// `.revoke-pending` (`revoke_pending_clear_entry`'s die).
    ClearFailed {
        /// The record path.
        path: PathBuf,
        /// The profile the record belongs to.
        profile: ProfileName,
    },
}

impl fmt::Display for ConntrackError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ProbeFailed { rc, output } => write!(
                f,
                "conntrack probe failed in the rootless netns (rc={}): {}",
                rc_text(*rc),
                or_no_output(output)
            ),
            Self::ReadUnproven {
                rc,
                output,
                next_action,
            } => write!(
                f,
                "cannot read the rootless netns conntrack table (rc={}): {}; state: conf line removed, ruleset swapped, ct unproven; next action: {next_action}",
                rc_text(*rc),
                or_no_output(output)
            ),
            Self::ReconcileReadUnproven {
                rc,
                output,
                next_action,
            } => write!(
                f,
                "cannot read the rootless netns conntrack table (rc={}): {}; state: conf line removed, ruleset swapped, conntrack unproven; next action: {next_action}",
                rc_text(*rc),
                or_no_output(output)
            ),
            Self::SurvivorForward {
                dip,
                dport,
                row,
                next_action,
            } => write!(
                f,
                "the revoked direct rule's flow to {dip}:{dport} still has a live conntrack entry: {row}; state: conf line removed, ruleset swapped, conntrack entry persists (the revoked flow is not proven gone) — next action: end the leftover connections: {next_action}"
            ),
            Self::SurvivorPeer {
                dip,
                dport,
                row,
                next_action,
            } => write!(
                f,
                "the revoked direct rule's flow from {dip}:{dport} still has a live conntrack entry (the peer's direction): {row}; state: conf line removed, ruleset swapped, conntrack entry persists (the revoked flow is not proven gone) — next action: end the leftover connections: {next_action}"
            ),
            Self::ChainReadFailed {
                profile,
                port: _,
                rc,
                output,
                next_action,
            } => write!(
                f,
                "cannot read the firewall rules for profile '{profile}' after the rule was removed (rc={}): {}; state: conf line removed, ruleset swapped, conntrack unproven; next action: {next_action}",
                rc_text(*rc),
                or_no_output(output)
            ),
            Self::ChainUnusable {
                profile,
                port: _,
                next_action,
            } => write!(
                f,
                "the firewall rules for profile '{profile}' came back empty, incomplete, or unusable after the rule was removed; state: conf line removed, ruleset swapped, conntrack unproven; next action: {next_action}"
            ),
            Self::UnauthorizedSurvivors {
                port,
                daddrs,
                retry_command,
            } => {
                let list = daddrs
                    .iter()
                    .map(ToString::to_string)
                    .collect::<Vec<_>>()
                    .join(" ");
                write!(
                    f,
                    "the connections on port {port} to {list} still have live conntrack entries and the policy does not allow them; state: conf line removed, ruleset swapped, some connections remain; next action: run the same command again (safe to repeat): {retry_command}"
                )
            }
            Self::ClearFailed { path, profile } => write!(
                f,
                "cannot clear the finished revocation from the pending-revocation record ({}) for profile '{profile}': the connections were proven ended, but the record could not be updated — retry later egresslock ensure {profile}",
                path.display()
            ),
        }
    }
}

impl std::error::Error for ConntrackError {}

fn rc_text(rc: Option<i32>) -> String {
    rc.map_or_else(|| "unavailable".to_owned(), |n| n.to_string())
}

fn or_no_output(output: &str) -> &str {
    if output.is_empty() {
        "(no output)"
    } else {
        output
    }
}

/// Parse one `conntrack -L` TCP row (`parse_conntrack_tcp_row`
/// parity, `:3327` / `:3348` / `tests/test-engine.sh:14496`).
///
/// Handles both shapes — `tcp 6 <timeout> <STATE> src=… dst=… sport=…
/// dport=…` (the ctnetlink `-L` dump, EGL-231-D1) and the
/// procfs/mock `ipv4 2 ` prefix — admits any `[A-Z_0-9]+` state
/// (`SYN_SENT2` included, EGL-297), and canonicalizes the captured
/// ports numerically so a leading-zero `dport=0443` row still equals
/// `Port(443)` (EGL-362). Trailing fields (the reply tuple, `[ASSURED]`,
/// marks) are ignored, exactly like the unanchored Bash regex. Returns
/// `None` for every non-TCP, short, or non-strict row.
#[must_use]
pub fn parse_conntrack_tcp_row(line: &str) -> Option<ConntrackTcpTuple> {
    let toks: Vec<&str> = line.split_ascii_whitespace().collect();
    let mut i = 0;
    if toks.first() == Some(&"ipv4") {
        // The procfs/mock prefix carries the family number 2 (IPv4).
        if toks.get(1) != Some(&"2") {
            return None;
        }
        i = 2;
    }
    if toks.get(i) != Some(&"tcp") {
        return None;
    }
    // Proto number and timeout are bare digit fields.
    for offset in [1, 2] {
        let tok = toks.get(i + offset)?;
        if tok.is_empty() || !tok.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
    }
    let state = toks.get(i + 3)?;
    if state.is_empty()
        || !state
            .bytes()
            .all(|b| b.is_ascii_uppercase() || b == b'_' || b.is_ascii_digit())
    {
        return None;
    }
    let src = field_ipv4(toks.get(i + 4).copied(), "src=")?;
    let dst = field_ipv4(toks.get(i + 5).copied(), "dst=")?;
    let sport = field_port(toks.get(i + 6).copied(), "sport=")?;
    let dport = field_port(toks.get(i + 7).copied(), "dport=")?;
    Some(ConntrackTcpTuple {
        src,
        dst,
        sport,
        dport,
    })
}

fn field_ipv4(tok: Option<&str>, prefix: &str) -> Option<StrictIpv4> {
    StrictIpv4::from_str(tok?.strip_prefix(prefix)?).ok()
}

fn field_port(tok: Option<&str>, prefix: &str) -> Option<Port> {
    Port::from_str(tok?.strip_prefix(prefix)?).ok()
}

/// The combined stdout+stderr text of a command (the Bash `2>&1`
/// capture), trailing newlines stripped like command substitution.
fn combined_text(out: &CommandOutput) -> String {
    let mut text = String::from_utf8_lossy(&out.stdout).into_owned();
    if !out.stderr.is_empty() {
        if !text.is_empty() {
            text.push('\n');
        }
        text.push_str(&String::from_utf8_lossy(&out.stderr));
    }
    text.trim_end_matches('\n').to_owned()
}

fn last_line(text: &str) -> &str {
    text.lines().last().unwrap_or("")
}

/// The normal no-live-flow `-D` banner (EGL-231-D2, delimited match).
const ZERO_DELETED: &str = ": 0 flow entries have been deleted.";

/// EGL-313: `ip` lies inside the subnet's occupied range.
fn subnet_contains(subnet: ProfileSubnet, ip: StrictIpv4) -> bool {
    let range = subnet.occupied_range();
    ip.bits() >= range.first().bits() && ip.bits() <= range.last().bits()
}

fn osvec<'a>(bin: &'a Path, args: &'a [&'a str]) -> Vec<&'a OsStr> {
    let mut argv = vec![bin.as_os_str()];
    argv.extend(args.iter().map(OsStr::new));
    argv
}

fn run_netns<B: RuntimeBackend>(
    backend: &B,
    argv: &[&OsStr],
) -> Result<CommandOutput, RuntimeError> {
    backend.unshare_netns(argv, None)
}

/// The `-C` pre-mutation probe (`conntrack_probe` parity,
/// `:1437-1460`): verifies `conntrack` answers inside the rootless
/// netns BEFORE any conf delete or `.revoke-pending` write (R9 — a
/// revocation that cannot prove flow severance aborts with nothing
/// changed).
///
/// # Errors
/// [`ConntrackError::ProbeFailed`] on a nonzero probe.
pub fn probe_conntrack_capable<B: RuntimeBackend>(
    backend: &B,
    conntrack_bin: &Path,
) -> Result<(), ConntrackError> {
    let out = run_netns(backend, &osvec(conntrack_bin, &["-C"])).map_err(|e| {
        ConntrackError::ProbeFailed {
            rc: None,
            output: e.to_string(),
        }
    })?;
    if !out.is_success() {
        return Err(ConntrackError::ProbeFailed {
            rc: out.status_code,
            output: combined_text(&out),
        });
    }
    Ok(())
}

/// One scoped conntrack read (`-L`); a nonzero rc or a spawn failure
/// is unreadable = fail closed named (EGL-231-R2).
fn conntrack_read<B: RuntimeBackend>(
    backend: &B,
    conntrack_bin: &Path,
    args: &[&str],
    next_action: String,
) -> Result<String, ConntrackError> {
    let out = run_netns(backend, &osvec(conntrack_bin, args)).map_err(|e| {
        ConntrackError::ReadUnproven {
            rc: None,
            output: e.to_string(),
            next_action: next_action.clone(),
        }
    })?;
    if !out.is_success() {
        return Err(ConntrackError::ReadUnproven {
            rc: out.status_code,
            output: combined_text(&out),
            next_action,
        });
    }
    Ok(String::from_utf8_lossy(&out.stdout).into_owned())
}

/// One port-reconcile read; a failure reuses [`ConntrackError::ReadUnproven`]'s
/// payload but carries the frozen reconcile state spelling
/// (`conntrack unproven`, `:3548`).
fn conntrack_read_reconcile<B: RuntimeBackend>(
    backend: &B,
    conntrack_bin: &Path,
    args: &[&str],
    next_action: String,
) -> Result<String, ConntrackError> {
    conntrack_read(backend, conntrack_bin, args, next_action).map_err(|err| match err {
        ConntrackError::ReadUnproven {
            rc,
            output,
            next_action,
        } => ConntrackError::ReconcileReadUnproven {
            rc,
            output,
            next_action,
        },
        other => other,
    })
}

/// The EGL-139-D2/EGL-313 severance: delete every in-scope row for
/// the revoked `dip`:`dport` pair in BOTH directions and prove none
/// survives (`conntrack_flush_and_assert` parity, `:3291-3418`).
///
/// Forward rows (`-L -p tcp --dport P -d DIP`) are deleted by exact
/// original tuple when `src` is inside the profile subnet and is not
/// the gateway source; peer rows (`-L -p tcp --sport P -s DIP`,
/// EGL-312) when the original `dst` is the in-subnet workload end.
/// Each leg ends with a witness re-read: any in-scope row in ANY TCP
/// state is a survivor (EGL-297). `-D` exits are advisory — the
/// `": 0 flow entries have been deleted."` banner is the normal
/// no-live-flow case (the match is tail-anchored, exactly the
/// `:3334`/`:3395` `*banner` glob: trailing newlines are stripped
/// from the captured text, and only an output ENDING in the
/// delimited banner is tolerated); other nonzero exits collect
/// `warn:` lines in `warnings` (the caller owns the stderr surface).
///
/// # Errors
/// [`ConntrackError::ReadUnproven`] on any nonzero `-L`, or
/// [`ConntrackError::SurvivorForward`] / [`ConntrackError::SurvivorPeer`]
/// naming the surviving row and the `drop-unauthorized` recovery.
pub fn conntrack_flush_and_assert<B: RuntimeBackend>(
    backend: &B,
    conntrack_bin: &Path,
    scope: &ConntrackScope,
    dip: StrictIpv4,
    dport: Port,
    warnings: &mut Vec<String>,
) -> Result<(), ConntrackError> {
    let drop_cmd = format!(
        "egresslock drop-unauthorized {} {dport} (drops the connections on port {dport} the policy no longer allows, keeps the connections the policy still allows, then checks none remain; safe to run again)",
        scope.profile
    );
    let dip_s = dip.to_string();
    let dport_s = dport.to_string();
    // (a) forward enumeration, scoped delete, (c) witness.
    let list_args = [
        "-L",
        "-p",
        "tcp",
        "--dport",
        dport_s.as_str(),
        "-d",
        dip_s.as_str(),
    ];
    let read_fwd = || {
        conntrack_read(
            backend,
            conntrack_bin,
            &list_args,
            format!(
                "podman unshare --rootless-netns {} -L -p tcp --dport {dport} -d {dip}",
                conntrack_bin.display()
            ),
        )
    };
    let out = read_fwd()?;
    for row in out.lines().filter_map(parse_conntrack_tcp_row) {
        if row.dst != dip || row.dport != dport {
            continue;
        }
        if !subnet_contains(scope.subnet, row.src) || row.src == scope.gateway_ip {
            continue; // EGL-313: a sibling profile's or gateway's row.
        }
        let src_s = row.src.to_string();
        let sport_s = row.sport.to_string();
        let del_args = [
            "-D",
            "-p",
            "tcp",
            "-s",
            src_s.as_str(),
            "--sport",
            sport_s.as_str(),
            "-d",
            dip_s.as_str(),
            "--dport",
            dport_s.as_str(),
        ];
        let out = run_netns(backend, &osvec(conntrack_bin, &del_args)).map_err(|e| {
            ConntrackError::ReadUnproven {
                rc: None,
                output: e.to_string(),
                next_action: format!(
                    "podman unshare --rootless-netns {} -L -p tcp --dport {dport} -d {dip}",
                    conntrack_bin.display()
                ),
            }
        })?;
        if !out.is_success() {
            let text = combined_text(&out);
            if !text.ends_with(ZERO_DELETED) {
                warnings.push(format!(
                    "warn: conntrack delete for {dip}:{dport} failed: {}",
                    last_line(&text)
                ));
            }
        }
    }
    let out = read_fwd()?;
    if let Some(row) = out.lines().find(|line| {
        parse_conntrack_tcp_row(line).is_some_and(|row| {
            subnet_contains(scope.subnet, row.src) && row.src != scope.gateway_ip
        })
    }) {
        return Err(ConntrackError::SurvivorForward {
            dip,
            dport,
            row: row.to_owned(),
            next_action: drop_cmd.clone(),
        });
    }
    // EGL-312: the peer direction — the reversed-orig shape an
    // incoming packet mints; the workload end (original dst) must be
    // in THIS profile's subnet.
    let rev_args = [
        "-L",
        "-p",
        "tcp",
        "--sport",
        dport_s.as_str(),
        "-s",
        dip_s.as_str(),
    ];
    let read_rev = || {
        conntrack_read(
            backend,
            conntrack_bin,
            &rev_args,
            format!(
                "podman unshare --rootless-netns {} -L -p tcp --sport {dport} -s {dip}",
                conntrack_bin.display()
            ),
        )
    };
    let out = read_rev()?;
    for row in out.lines().filter_map(parse_conntrack_tcp_row) {
        if row.src != dip || row.sport != dport {
            continue;
        }
        if !subnet_contains(scope.subnet, row.dst) {
            continue;
        }
        let src_s = row.src.to_string();
        let sport_s = row.sport.to_string();
        let dst_s = row.dst.to_string();
        let rdport_s = row.dport.to_string();
        let del_args = [
            "-D",
            "-p",
            "tcp",
            "-s",
            src_s.as_str(),
            "--sport",
            sport_s.as_str(),
            "-d",
            dst_s.as_str(),
            "--dport",
            rdport_s.as_str(),
        ];
        let out = run_netns(backend, &osvec(conntrack_bin, &del_args)).map_err(|e| {
            ConntrackError::ReadUnproven {
                rc: None,
                output: e.to_string(),
                next_action: format!(
                    "podman unshare --rootless-netns {} -L -p tcp --sport {dport} -s {dip}",
                    conntrack_bin.display()
                ),
            }
        })?;
        if !out.is_success() {
            let text = combined_text(&out);
            if !text.ends_with(ZERO_DELETED) {
                warnings.push(format!(
                    "warn: conntrack delete for the peer's direction of {dip}:{dport} failed: {}",
                    last_line(&text)
                ));
            }
        }
    }
    let out = read_rev()?;
    if let Some(row) = out.lines().find(|line| {
        parse_conntrack_tcp_row(line).is_some_and(|row| {
            row.src == dip && row.sport == dport && subnet_contains(scope.subnet, row.dst)
        })
    }) {
        return Err(ConntrackError::SurvivorPeer {
            dip,
            dport,
            row: row.to_owned(),
            next_action: drop_cmd,
        });
    }
    Ok(())
}

/// The live accepted-set read (`conntrack_accepted_set` parity,
/// `:3453-3468`): rc 0 + non-empty + baseline-gated canonical text,
/// walked for the port's accepted daddrs.
enum AcceptedRead {
    Ok(Vec<StrictIpv4>),
    ReadFailed { rc: Option<i32>, output: String },
    Unusable,
}

fn accepted_set_live<B: RuntimeBackend>(
    backend: &B,
    nft_bin: &Path,
    scope: &ConntrackScope,
    port: Port,
) -> AcceptedRead {
    let chain = nft_chain_name(&scope.profile);
    let raw = match probe_chain(backend, nft_bin, &chain) {
        ChainProbe::Present(raw) => raw,
        // The frozen refusal text carries the probe's rc and output
        // (the `cannot read the firewall rules …` line is
        // byte-identical; EGL-696 D2). A spawn failure carries the
        // runtime error detail.
        ChainProbe::Absent { rc, output } | ChainProbe::Unreadable { rc, output } => {
            return AcceptedRead::ReadFailed {
                rc,
                output: output.trim_end_matches('\n').to_owned(),
            }
        }
    };
    if raw.is_empty() {
        return AcceptedRead::Unusable;
    }
    let canon = canonicalize_nft_chain(&raw);
    if canon.is_empty() || !chain_has_established_baseline(&canon) {
        return AcceptedRead::Unusable;
    }
    AcceptedRead::Ok(chain_accepted_daddrs(&canon, scope.subnet, port))
}

/// The EGL-311 inspect-what-is-left remediation segment (shared by
/// both chain-failure classes).
fn inspect_segment(
    nft_bin: &Path,
    conntrack_bin: &Path,
    profile: &ProfileName,
    port: Port,
) -> String {
    let chain = nft_chain_name(profile);
    format!(
        "the rule is already out and the firewall already replaced, but any connection left on port {port} cannot be checked against the removed rule while the rules are unreadable — inspect what is left: podman unshare --rootless-netns {} list chain inet {NFT_TABLE} {chain}; podman unshare --rootless-netns {} -L -p tcp --dport {port}; then delete a leftover by hand: podman unshare --rootless-netns {} -D -p tcp --dport {port} -d DESTINATION",
        nft_bin.display(),
        conntrack_bin.display(),
        conntrack_bin.display()
    )
}

/// The EGL-295 post-swap port reconcile (`conntrack_reconcile_port`
/// parity, `:3480-3636`): the revoked PORT (never wider) across both
/// directions, in a flush pass and — when `witness` — a second pass
/// that fails closed on any unauthorized candidate.
///
/// `pin_ips` are the already-flushed members (forward-pass skip);
/// `retry_command` names the safe-to-repeat recovery for the witness
/// die. Under [`AcceptedBasis::LiveChain`] each pass re-reads the
/// post-swap chain under the EGL-307/EGL-311 gate; under
/// [`AcceptedBasis::ProvedCanonical`] both passes derive the accepted
/// set from the proved listing with ZERO live reads.
///
/// # Errors
/// [`ConntrackError::ChainReadFailed`] / [`ConntrackError::ChainUnusable`]
/// (LiveChain basis), [`ConntrackError::ReadUnproven`] on any nonzero
/// `-L`, or [`ConntrackError::UnauthorizedSurvivors`] when the
/// witness pass finds candidates.
#[allow(clippy::too_many_arguments)]
pub fn conntrack_reconcile_port<B: RuntimeBackend>(
    backend: &B,
    conntrack_bin: &Path,
    nft_bin: &Path,
    scope: &ConntrackScope,
    port: Port,
    pin_ips: &[StrictIpv4],
    witness: bool,
    retry_command: &str,
    basis: &AcceptedBasis,
    warnings: &mut Vec<String>,
) -> Result<(), ConntrackError> {
    for pass in [false, true] {
        if pass && !witness {
            break;
        }
        // (1) the accepted set — the chain (or the proved basis) is
        // the authority for what is accepted now, never the pin
        // record (a tampered record must not steer a flush).
        let accepted: Vec<StrictIpv4> = match basis {
            AcceptedBasis::ProvedCanonical(canon) => {
                chain_accepted_daddrs(canon, scope.subnet, port)
            }
            AcceptedBasis::LiveChain => match accepted_set_live(backend, nft_bin, scope, port) {
                AcceptedRead::Ok(list) => list,
                AcceptedRead::ReadFailed { rc, output } => {
                    return Err(ConntrackError::ChainReadFailed {
                        profile: scope.profile.clone(),
                        port,
                        rc,
                        output,
                        next_action: inspect_segment(nft_bin, conntrack_bin, &scope.profile, port),
                    })
                }
                AcceptedRead::Unusable => {
                    return Err(ConntrackError::ChainUnusable {
                        profile: scope.profile.clone(),
                        port,
                        next_action: inspect_segment(nft_bin, conntrack_bin, &scope.profile, port),
                    })
                }
            },
        };
        // (2) enumerate the port's entries, both directions.
        let port_s = port.to_string();
        let fwd = conntrack_read_reconcile(
            backend,
            conntrack_bin,
            &["-L", "-p", "tcp", "--dport", port_s.as_str()],
            format!(
                "podman unshare --rootless-netns {} -L -p tcp --dport {port}",
                conntrack_bin.display()
            ),
        )?;
        // The frozen reverse enumerate keeps the member wording
        // (`ct unproven`, `:3564`), unlike the forward read above.
        let rev = conntrack_read(
            backend,
            conntrack_bin,
            &["-L", "-p", "tcp", "--sport", port_s.as_str()],
            format!(
                "podman unshare --rootless-netns {} -L -p tcp --sport {port}",
                conntrack_bin.display()
            ),
        )?;
        // (3) candidates, state-agnostic, first-seen order.
        let mut cands: Vec<StrictIpv4> = Vec::new();
        for row in fwd.lines().filter_map(parse_conntrack_tcp_row) {
            if cands.contains(&row.dst) {
                continue;
            }
            if accepted.contains(&row.dst) {
                continue;
            }
            if pin_ips.contains(&row.dst) {
                continue;
            }
            if row.src == scope.gateway_ip {
                continue;
            }
            if !subnet_contains(scope.subnet, row.src) {
                continue;
            }
            cands.push(row.dst);
        }
        for row in rev.lines().filter_map(parse_conntrack_tcp_row) {
            if row.sport != port {
                continue;
            }
            if cands.contains(&row.src) {
                continue;
            }
            if accepted.contains(&row.src) {
                continue;
            }
            if row.src == scope.gateway_ip {
                continue;
            }
            if !subnet_contains(scope.subnet, row.dst) {
                continue;
            }
            cands.push(row.src);
        }
        if pass {
            // The witness pass: zero unauthorized candidates survive.
            if !cands.is_empty() {
                return Err(ConntrackError::UnauthorizedSurvivors {
                    port,
                    daddrs: cands,
                    retry_command: retry_command.to_owned(),
                });
            }
        } else {
            for cand in cands {
                conntrack_flush_and_assert(backend, conntrack_bin, scope, cand, port, warnings)?;
            }
        }
    }
    Ok(())
}

/// The member leg plus the port reconcile under one named basis
/// (`flush_revoked_members` parity, `:8031-8093`, EGL-502-D1).
///
/// A member the accepted set still carries through another remaining
/// grant (a sibling rule, the gateway hop, or the DNS-to-bridge
/// accept on the same port) is skipped silently. Under
/// [`AcceptedBasis::LiveChain`] an unusable accepted-set read flushes
/// EVERY captured member (doubt severs, the EGL-139 backstop); under
/// [`AcceptedBasis::ProvedCanonical`] both legs derive from the
/// proved listing with zero live `nft` reads (EGL-460-D6). The port
/// reconcile runs unconditionally in every lane.
///
/// # Errors
/// As [`conntrack_reconcile_port`] and
/// [`conntrack_flush_and_assert`].
#[allow(clippy::too_many_arguments)]
pub fn flush_revoked_members<B: RuntimeBackend>(
    backend: &B,
    conntrack_bin: &Path,
    nft_bin: &Path,
    scope: &ConntrackScope,
    port: Port,
    pin_ips: &[StrictIpv4],
    basis: &AcceptedBasis,
    warnings: &mut Vec<String>,
) -> Result<(), ConntrackError> {
    // Basis prep: where the accepted set comes from.
    let mut accepted: Option<Vec<StrictIpv4>> = Some(Vec::new());
    match basis {
        AcceptedBasis::LiveChain => {
            if !pin_ips.is_empty() {
                accepted = match accepted_set_live(backend, nft_bin, scope, port) {
                    AcceptedRead::Ok(list) => Some(list),
                    // Doubt severs: the reconcile below fails closed
                    // named (EGL-311) after the member flush.
                    AcceptedRead::ReadFailed { .. } | AcceptedRead::Unusable => None,
                };
            }
        }
        AcceptedBasis::ProvedCanonical(canon) => {
            // An empty/unset canon admits no member as accepted, so
            // every captured member flushes (doubt severs).
            accepted = Some(chain_accepted_daddrs(canon, scope.subnet, port));
        }
    }
    if !pin_ips.is_empty() {
        for pin_ip in pin_ips {
            if let Some(list) = &accepted {
                if list.contains(pin_ip) {
                    continue;
                }
            }
            conntrack_flush_and_assert(backend, conntrack_bin, scope, *pin_ip, port, warnings)?;
        }
    }
    conntrack_reconcile_port(
        backend,
        conntrack_bin,
        nft_bin,
        scope,
        port,
        pin_ips,
        false,
        "",
        basis,
        warnings,
    )
}

#[cfg(test)]
thread_local! {
    static CLEAR_FAILS: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

#[cfg(test)]
fn set_clear_fails(fail: bool) {
    CLEAR_FAILS.with(|flag| flag.set(fail));
}

/// The post-verification confirmation of every non-armed
/// `.revoke-pending` entry (`ensure_confirm_pending_revocations`
/// parity, `:8194-8240`, EGL-480-D3).
///
/// Each entry (except `skip` — the armed run's own key, whose
/// unioned set that run's flush/confirmation owns) is confirmed
/// against the proved canonical basis and only then cleared
/// (atomically, mode `0o600`, unlinking the record when the last
/// entry goes). A failed flush dies named with the record intact —
/// the next ensure retries. A missing, empty, or corrupt record is
/// a no-op (Bash returns 0 on every non-zero scan rc).
///
/// # Errors
/// As [`flush_revoked_members`], or
/// [`ConntrackError::ClearFailed`] when a proven entry cannot be
/// cleared.
#[allow(clippy::too_many_arguments)]
pub fn confirm_pending_revocations<B: RuntimeBackend>(
    backend: &B,
    conntrack_bin: &Path,
    nft_bin: &Path,
    pending_path: &Path,
    scope: &ConntrackScope,
    skip: Option<&PinKey>,
    proved_canonical: &str,
    warnings: &mut Vec<String>,
) -> Result<(), ConntrackError> {
    // The scan trichotomy: anything but a present, parseable record
    // is a no-op (missing/empty = Absent; a non-regular shape or
    // malformed content is Corrupt — Bash skips both silently).
    let bytes = match std::fs::read(pending_path) {
        Ok(bytes) => bytes,
        Err(_) => return Ok(()),
    };
    let record = match RevokePendingRecord::scan_bytes(&bytes) {
        RevokePendingScan::Present(record) => record,
        RevokePendingScan::Absent | RevokePendingScan::Corrupt(_) => return Ok(()),
    };
    let mut current = record.clone();
    let basis = AcceptedBasis::ProvedCanonical(proved_canonical.to_owned());
    for entry in record.entries() {
        if skip.is_some_and(|key| key == &entry.key) {
            continue;
        }
        let port = entry.key.port;
        flush_revoked_members(
            backend,
            conntrack_bin,
            nft_bin,
            scope,
            port,
            &entry.ips,
            &basis,
            warnings,
        )?;
        // Only a proven severance may claim clean: the clear happens
        // after the flush, and a failed clear leaves the entry.
        let (was_present, remaining) = clear_pending_entry(&current, &entry.key);
        if !was_present {
            continue;
        }
        #[cfg(test)]
        if CLEAR_FAILS.with(std::cell::Cell::get) {
            return Err(ConntrackError::ClearFailed {
                path: pending_path.to_path_buf(),
                profile: scope.profile.clone(),
            });
        }
        match remaining {
            None => {
                std::fs::remove_file(pending_path).map_err(|_| ConntrackError::ClearFailed {
                    path: pending_path.to_path_buf(),
                    profile: scope.profile.clone(),
                })?;
                current = RevokePendingRecord::default();
            }
            Some(rest) => {
                atomic_write(
                    &AtomicWriteSpec {
                        path: pending_path.to_path_buf(),
                        dir_sync: true,
                        mode: 0o600,
                    },
                    &rest.to_bytes(),
                )
                .map_err(|_| ConntrackError::ClearFailed {
                    path: pending_path.to_path_buf(),
                    profile: scope.profile.clone(),
                })?;
                current = rest;
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mock::MockBackend;
    use egl_model::policy::DirectHost;
    use std::cell::RefCell;
    use std::collections::BTreeMap;
    use std::rc::Rc;

    const NFT: &str = "/usr/sbin/nft";
    const CT: &str = "/usr/sbin/conntrack";
    const PORT: u16 = 443;

    fn scope() -> ConntrackScope {
        ConntrackScope {
            profile: ProfileName::from_str("main").unwrap(),
            subnet: ProfileSubnet::from_str("10.10.0.0/24").unwrap(),
            gateway_ip: StrictIpv4::from_str("10.10.0.1").unwrap(),
        }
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

    /// A shared argv log + call counter keyed by the exact argv line.
    #[derive(Clone)]
    struct Log {
        seen: Rc<RefCell<BTreeMap<String, usize>>>,
        lines: Rc<RefCell<Vec<String>>>,
    }

    impl Log {
        fn new() -> Self {
            Self {
                seen: Rc::new(RefCell::new(BTreeMap::new())),
                lines: Rc::new(RefCell::new(Vec::new())),
            }
        }
        /// Record one call; true the FIRST time this exact argv runs.
        fn record(&self, argv: &[&OsStr]) -> bool {
            let line = toks(argv).join(" ");
            self.lines.borrow_mut().push(line.clone());
            let mut seen = self.seen.borrow_mut();
            let n = seen.entry(line).or_insert(0);
            *n += 1;
            *n == 1
        }
        fn calls(&self) -> Vec<String> {
            self.lines.borrow().clone()
        }
        fn nft_calls(&self) -> Vec<String> {
            self.calls()
                .into_iter()
                .filter(|c| c.starts_with(NFT))
                .collect()
        }
    }

    fn ip(s: &str) -> StrictIpv4 {
        StrictIpv4::from_str(s).unwrap()
    }

    fn port(v: u16) -> Port {
        Port::try_from(v).unwrap()
    }

    // --- parse_conntrack_tcp_row --------------------------------------

    #[test]
    fn parses_both_prefix_shapes_and_trailing_fields() {
        let live = "tcp 6 431999 ESTABLISHED src=10.10.0.5 dst=203.0.113.10 sport=40000 dport=443 src=203.0.113.10 dst=10.10.0.5 sport=443 dport=40000 [ASSURED] mark=0 use=1";
        assert_eq!(
            parse_conntrack_tcp_row(live),
            Some(ConntrackTcpTuple {
                src: ip("10.10.0.5"),
                dst: ip("203.0.113.10"),
                sport: port(40000),
                dport: port(443),
            })
        );
        let procfs =
            "ipv4 2 tcp 6 118 SYN_SENT src=10.10.0.9 dst=198.51.100.7 sport=51000 dport=443";
        assert_eq!(
            parse_conntrack_tcp_row(procfs),
            Some(ConntrackTcpTuple {
                src: ip("10.10.0.9"),
                dst: ip("198.51.100.7"),
                sport: port(51000),
                dport: port(443),
            })
        );
    }

    #[test]
    fn admits_syn_sent2_and_canonicalizes_leading_zero_ports() {
        // EGL-297: the digit-bearing SYN_SENT2 state is a legal row.
        // EGL-362: `dport=0443` is Port(443) numerically.
        let row = "tcp 6 60 SYN_SENT2 src=10.10.0.5 dst=203.0.113.10 sport=41000 dport=0443";
        assert_eq!(
            parse_conntrack_tcp_row(row),
            Some(ConntrackTcpTuple {
                src: ip("10.10.0.5"),
                dst: ip("203.0.113.10"),
                sport: port(41000),
                dport: port(443),
            })
        );
    }

    #[test]
    fn refuses_non_tcp_short_and_malformed_rows() {
        assert!(parse_conntrack_tcp_row("").is_none());
        assert!(parse_conntrack_tcp_row(
            "udp 17 30 UNREPLIED src=10.10.0.5 dst=203.0.113.10 sport=40000 dport=53"
        )
        .is_none());
        // Wrong family number in the procfs prefix.
        assert!(parse_conntrack_tcp_row(
            "ipv4 6 tcp 6 30 ESTABLISHED src=10.10.0.5 dst=1.2.3.4 sport=1 dport=2"
        )
        .is_none());
        // Missing dport field.
        assert!(
            parse_conntrack_tcp_row("tcp 6 30 ESTABLISHED src=10.10.0.5 dst=1.2.3.4 sport=1")
                .is_none()
        );
        // Lowercase state token.
        assert!(parse_conntrack_tcp_row(
            "tcp 6 30 established src=10.10.0.5 dst=1.2.3.4 sport=1 dport=2"
        )
        .is_none());
        // Non-digits proto/timeout fields.
        assert!(parse_conntrack_tcp_row(
            "tcp six 30 ESTABLISHED src=10.10.0.5 dst=1.2.3.4 sport=1 dport=2"
        )
        .is_none());
        // Non-strict address in a captured field.
        assert!(parse_conntrack_tcp_row(
            "tcp 6 30 ESTABLISHED src=999.1.1.1 dst=1.2.3.4 sport=1 dport=2"
        )
        .is_none());
    }

    // --- probe_conntrack_capable ---------------------------------------

    #[test]
    fn conntrack_probe_fails_closed_on_nonzero() {
        let mock = MockBackend::new();
        mock.push_unshare_response(ok_out(""));
        probe_conntrack_capable(&mock, Path::new(CT)).unwrap();

        let mock = MockBackend::new();
        mock.push_unshare_response(fail_out(1, "ctnetlink: not permitted"));
        let err = probe_conntrack_capable(&mock, Path::new(CT)).unwrap_err();
        assert_eq!(
            err.to_string(),
            "conntrack probe failed in the rootless netns (rc=1): ctnetlink: not permitted"
        );
        assert!(matches!(err, ConntrackError::ProbeFailed { .. }));
    }

    // --- conntrack_flush_and_assert ------------------------------------

    #[test]
    fn forward_and_peer_legs_delete_only_in_scope_rows() {
        let mock = MockBackend::new();
        let log = Log::new();
        let log2 = log.clone();
        mock.set_responder(Box::new(move |argv, _| {
            let first = log2.record(argv);
            let t = toks(argv);
            assert_eq!(t[0], CT);
            if t.contains(&"-D".to_string()) {
                return Ok(ok_out(""));
            }
            let fwd_scoped = t.contains(&"--dport".to_string()) && t.contains(&"-d".to_string());
            let peer_scoped = t.contains(&"--sport".to_string()) && t.contains(&"-s".to_string());
            if fwd_scoped && first {
                // Row A in-scope; row B a sibling profile's; row C the
                // gateway source — only A may be deleted.
                return Ok(ok_out(
                    "tcp 6 431999 ESTABLISHED src=10.10.0.5 dst=203.0.113.10 sport=40000 dport=443\n\
                     tcp 6 431999 ESTABLISHED src=10.20.0.5 dst=203.0.113.10 sport=40001 dport=443\n\
                     tcp 6 431999 ESTABLISHED src=10.10.0.1 dst=203.0.113.10 sport=40002 dport=443\n",
                ));
            }
            if peer_scoped && first {
                // Row D in-subnet workload end; row E foreign.
                return Ok(ok_out(
                    "tcp 6 431999 ESTABLISHED src=203.0.113.10 dst=10.10.0.5 sport=443 dport=40000\n\
                     tcp 6 431999 ESTABLISHED src=203.0.113.10 dst=10.20.0.5 sport=443 dport=40000\n",
                ));
            }
            Ok(ok_out(""))
        }));
        let mut warnings = Vec::new();
        conntrack_flush_and_assert(
            &mock,
            Path::new(CT),
            &scope(),
            ip("203.0.113.10"),
            port(PORT),
            &mut warnings,
        )
        .unwrap();
        assert!(warnings.is_empty());
        let deletes: Vec<String> = log
            .calls()
            .into_iter()
            .filter(|c| c.contains(" -D "))
            .collect();
        assert_eq!(
            deletes,
            vec![
                format!("{CT} -D -p tcp -s 10.10.0.5 --sport 40000 -d 203.0.113.10 --dport 443"),
                format!("{CT} -D -p tcp -s 203.0.113.10 --sport 443 -d 10.10.0.5 --dport 40000"),
            ]
        );
    }

    #[test]
    fn nonzero_list_reads_fail_closed_named() {
        // EGL-231-R2: a nonzero -L is unreadable even when it carries
        // a plausible summary line.
        let mock = MockBackend::new();
        mock.set_responder(Box::new(|argv, _| {
            let t = toks(argv);
            let out = fail_out(
                1,
                "conntrack v1.4.0 (conntrack-tools): 0 flow entries have been set.",
            );
            let _ = &t;
            Ok(out)
        }));
        let err = conntrack_flush_and_assert(
            &mock,
            Path::new(CT),
            &scope(),
            ip("203.0.113.10"),
            port(PORT),
            &mut Vec::new(),
        )
        .unwrap_err();
        match err {
            ConntrackError::ReadUnproven {
                rc,
                ref output,
                ref next_action,
            } => {
                assert_eq!(rc, Some(1));
                assert!(output.contains("0 flow entries"));
                assert!(
                    next_action.contains(&format!("{CT} -L -p tcp --dport 443 -d 203.0.113.10"))
                );
                assert!(err
                    .to_string()
                    .contains("cannot read the rootless netns conntrack table (rc=1):"));
            }
            other => panic!("expected ReadUnproven, got {other:?}"),
        }
    }

    #[test]
    fn survivors_in_either_direction_fail_closed() {
        // EGL-297: a SYN_SENT2 survivor (any state) in the witness
        // read is the completion gate.
        let mock = MockBackend::new();
        mock.set_responder(Box::new(|argv, _| {
            let t = toks(argv);
            if t.contains(&"-D".to_string()) {
                return Ok(ok_out(""));
            }
            let fwd_scoped = t.contains(&"--dport".to_string()) && t.contains(&"-d".to_string());
            let survivor =
                "tcp 6 60 SYN_SENT2 src=10.10.0.5 dst=203.0.113.10 sport=41000 dport=0443";
            if fwd_scoped {
                return Ok(ok_out(survivor));
            }
            Ok(ok_out(""))
        }));
        let err = conntrack_flush_and_assert(
            &mock,
            Path::new(CT),
            &scope(),
            ip("203.0.113.10"),
            port(PORT),
            &mut Vec::new(),
        )
        .unwrap_err();
        let text = err.to_string();
        assert!(text.contains(
            "the revoked direct rule's flow to 203.0.113.10:443 still has a live conntrack entry"
        ));
        assert!(text.contains(survivor_line()));
        assert!(text.contains("egresslock drop-unauthorized main 443"));

        // The peer-direction survivor names its own line.
        let mock = MockBackend::new();
        mock.set_responder(Box::new(|argv, _| {
            let t = toks(argv);
            if t.contains(&"-D".to_string()) {
                return Ok(ok_out(""));
            }
            let peer_scoped = t.contains(&"--sport".to_string()) && t.contains(&"-s".to_string());
            if peer_scoped {
                return Ok(ok_out(
                    "tcp 6 431999 ESTABLISHED src=203.0.113.10 dst=10.10.0.5 sport=443 dport=40000",
                ));
            }
            Ok(ok_out(""))
        }));
        let err = conntrack_flush_and_assert(
            &mock,
            Path::new(CT),
            &scope(),
            ip("203.0.113.10"),
            port(PORT),
            &mut Vec::new(),
        )
        .unwrap_err();
        assert!(err.to_string().contains(
            "the revoked direct rule's flow from 203.0.113.10:443 still has a live conntrack entry (the peer's direction)"
        ));
    }

    fn survivor_line() -> &'static str {
        "tcp 6 60 SYN_SENT2 src=10.10.0.5 dst=203.0.113.10 sport=41000 dport=0443"
    }

    #[test]
    fn zero_deleted_banner_is_tolerated_other_failures_warn() {
        // The flush's scoped delete found the live row once; every
        // -D exit is scripted per scenario below.
        let live_row =
            "tcp 6 431999 ESTABLISHED src=10.10.0.5 dst=203.0.113.10 sport=40000 dport=443";
        let run = |delete_out: &str| -> Vec<String> {
            let mock = MockBackend::new();
            let log = Log::new();
            let log2 = log.clone();
            let delete_out = delete_out.to_owned();
            mock.set_responder(Box::new(move |argv, _| {
                let first = log2.record(argv);
                let t = toks(argv);
                if t.contains(&"-D".to_string()) {
                    return Ok(fail_out(1, &delete_out));
                }
                let fwd_scoped =
                    t.contains(&"--dport".to_string()) && t.contains(&"-d".to_string());
                if fwd_scoped && first {
                    return Ok(ok_out(live_row));
                }
                Ok(ok_out(""))
            }));
            let mut warnings = Vec::new();
            conntrack_flush_and_assert(
                &mock,
                Path::new(CT),
                &scope(),
                ip("203.0.113.10"),
                port(PORT),
                &mut warnings,
            )
            .unwrap();
            warnings
        };
        // A banner that is NOT the tail does not tolerate (the
        // :3334 match is the glob `*": 0 flow entries ..."`, anchored
        // to the END of the captured output) — one warn, naming the
        // last output line.
        assert_eq!(
            run("conntrack: 0 flow entries have been deleted.\n\
                 conntrack: delete failed: netlink error"),
            vec![
                "warn: conntrack delete for 203.0.113.10:443 failed: conntrack: delete failed: netlink error"
                    .to_owned()
            ]
        );
        // The glob `*` spans newlines: a multi-line output ENDING in
        // the delimited banner is the tolerated tail (Bash parity).
        assert!(run("conntrack: 1 flow entries have been deleted.\n\
             conntrack: 0 flow entries have been deleted.")
        .is_empty());
        // The exact single banner is the normal no-live-flow case.
        assert!(run("conntrack: 0 flow entries have been deleted.").is_empty());
    }

    // --- conntrack_reconcile_port --------------------------------------

    /// A healthy canonical chain listing that still accepts
    /// `10.10.0.5:443` (through another grant) but not the rotated
    /// `198.51.100.7`.
    fn healthy_chain() -> String {
        "type filter hook forward priority -150; policy accept;\n\
         ip saddr 10.10.0.0/24 iifname \"podman9\" ct state established,related counter accept\n\
         ip saddr 10.10.0.0/24 iifname \"podman9\" ip daddr 10.10.0.1 meta l4proto {{ tcp, udp }} th dport 53 counter accept\n\
         ip saddr 10.10.0.0/24 iifname \"podman9\" ip daddr 10.10.0.5 tcp dport 443 counter accept"
            .to_owned()
    }

    #[test]
    fn live_reconcile_flushes_unaccepted_and_keeps_accepted() {
        let mock = MockBackend::new();
        let log = Log::new();
        let log2 = log.clone();
        mock.set_responder(Box::new(move |argv, _| {
            let t = toks(argv);
            if t[0] == NFT {
                log2.record(argv);
                return Ok(ok_out(&healthy_chain()));
            }
            let first = log2.record(argv);
            if t.contains(&"-D".to_string()) {
                return Ok(ok_out(""));
            }
            // Scoped reads inside the per-candidate flush (first
            // sighting only — the witness re-read sees a clean table).
            let fwd_scoped = t.contains(&"--dport".to_string()) && t.contains(&"-d".to_string());
            let rev_scoped = t.contains(&"--sport".to_string()) && t.contains(&"-s".to_string());
            if fwd_scoped && first {
                return Ok(ok_out(
                    "tcp 6 431999 ESTABLISHED src=10.10.0.9 dst=10.10.0.5 sport=40000 dport=443\n\
                     tcp 6 431999 ESTABLISHED src=10.10.0.9 dst=198.51.100.7 sport=40001 dport=443\n\
                     tcp 6 431999 ESTABLISHED src=10.10.0.1 dst=8.8.8.8 sport=40002 dport=443\n",
                ));
            }
            if rev_scoped && first {
                // The peer of an unaccepted src, workload end in
                // subnet.
                return Ok(ok_out(
                    "tcp 6 431999 ESTABLISHED src=198.51.100.7 dst=10.10.0.9 sport=443 dport=40003",
                ));
            }
            // Port-wide reads (no -d/-s scoping).
            let fwd_port = t.contains(&"--dport".to_string()) && !t.contains(&"-d".to_string());
            let rev_port = t.contains(&"--sport".to_string()) && !t.contains(&"-s".to_string());
            if fwd_port && first {
                // 10.10.0.5 still accepted; the rotated 198.51.100.7
                // is not; a gateway-source row is skipped.
                return Ok(ok_out(
                    "tcp 6 431999 ESTABLISHED src=10.10.0.9 dst=10.10.0.5 sport=40000 dport=443\n\
                     tcp 6 431999 ESTABLISHED src=10.10.0.9 dst=198.51.100.7 sport=40001 dport=443\n\
                     tcp 6 431999 ESTABLISHED src=10.10.0.1 dst=8.8.8.8 sport=40002 dport=443\n",
                ));
            }
            if rev_port && first {
                // The peer of an unaccepted src, workload end in
                // subnet.
                return Ok(ok_out(
                    "tcp 6 431999 ESTABLISHED src=198.51.100.7 dst=10.10.0.9 sport=443 dport=40003",
                ));
            }
            Ok(ok_out(""))
        }));
        let sc = scope();
        let mut warnings = Vec::new();
        conntrack_reconcile_port(
            &mock,
            Path::new(CT),
            Path::new(NFT),
            &sc,
            port(PORT),
            &[ip("10.10.0.4")],
            false,
            "",
            &AcceptedBasis::LiveChain,
            &mut warnings,
        )
        .unwrap();
        assert!(warnings.is_empty());
        // One live chain read (flush pass, no witness).
        assert_eq!(
            log.nft_calls(),
            vec![format!("{NFT} list chain inet egresslock p_main")]
        );
        // The rotated address was flushed in both orientations; the
        // accepted 10.10.0.5 and the pin member were not.
        let deletes: Vec<String> = log
            .calls()
            .into_iter()
            .filter(|c| c.contains(" -D "))
            .collect();
        assert!(deletes.contains(&format!(
            "{CT} -D -p tcp -s 10.10.0.9 --sport 40001 -d 198.51.100.7 --dport 443"
        )));
        assert!(deletes.contains(&format!(
            "{CT} -D -p tcp -s 198.51.100.7 --sport 443 -d 10.10.0.9 --dport 40003"
        )));
        assert!(deletes
            .iter()
            .all(|d| !d.contains("10.10.0.5") && !d.contains("10.10.0.4")));
    }

    #[test]
    fn witness_pass_fails_closed_on_candidates() {
        let mock = MockBackend::new();
        mock.set_responder(Box::new(|argv, _| {
            let t = toks(argv);
            if t[0] == NFT {
                return Ok(ok_out(&healthy_chain()));
            }
            if t.contains(&"-D".to_string()) {
                return Ok(ok_out(""));
            }
            let fwd_port = t.contains(&"--dport".to_string()) && !t.contains(&"-d".to_string());
            if fwd_port {
                // The witness re-read still sees the unauthorized row
                // (the flush pass "deleted" it but it reappears).
                return Ok(ok_out(
                    "tcp 6 431999 ESTABLISHED src=10.10.0.9 dst=198.51.100.7 sport=40001 dport=443",
                ));
            }
            Ok(ok_out(""))
        }));
        let err = conntrack_reconcile_port(
            &mock,
            Path::new(CT),
            Path::new(NFT),
            &scope(),
            port(PORT),
            &[],
            true,
            "egresslock drop-unauthorized main 443",
            &AcceptedBasis::LiveChain,
            &mut Vec::new(),
        )
        .unwrap_err();
        match err {
            ConntrackError::UnauthorizedSurvivors {
                ref port,
                ref daddrs,
                ref retry_command,
            } => {
                assert_eq!(port.value(), PORT);
                assert_eq!(daddrs, &vec![ip("198.51.100.7")]);
                assert_eq!(retry_command, "egresslock drop-unauthorized main 443");
                assert!(err.to_string().contains(
                    "the connections on port 443 to 198.51.100.7 still have live conntrack entries and the policy does not allow them"
                ));
            }
            other => panic!("expected UnauthorizedSurvivors, got {other:?}"),
        }
    }

    #[test]
    fn live_basis_chain_failures_fail_closed_named() {
        // A failed chain read (EGL-311) dies before any flush.
        let mock = MockBackend::new();
        mock.set_responder(Box::new(|argv, _| {
            let t = toks(argv);
            if t[0] == NFT {
                return Ok(fail_out(1, "Error: cache initialization failed"));
            }
            panic!("no conntrack call may run when the chain read failed")
        }));
        let err = conntrack_reconcile_port(
            &mock,
            Path::new(CT),
            Path::new(NFT),
            &scope(),
            port(PORT),
            &[],
            false,
            "",
            &AcceptedBasis::LiveChain,
            &mut Vec::new(),
        )
        .unwrap_err();
        assert!(err.to_string().contains(
            "cannot read the firewall rules for profile 'main' after the rule was removed (rc=1)"
        ));
        assert!(err.to_string().contains("inspect what is left"));

        // An absent chain is also a READ FAILURE here, never the
        // UNUSABLE "no accepts" class (EGL-696 D2) — the frozen text
        // carries the probe's rc and the kernel's missing-chain line.
        let mock = MockBackend::new();
        mock.set_responder(Box::new(|argv, _| {
            let t = toks(argv);
            if t[0] == NFT {
                return Ok(fail_out(1, "Error: No such file or directory"));
            }
            panic!("no conntrack call may run on an absent chain")
        }));
        let err = conntrack_reconcile_port(
            &mock,
            Path::new(CT),
            Path::new(NFT),
            &scope(),
            port(PORT),
            &[],
            false,
            "",
            &AcceptedBasis::LiveChain,
            &mut Vec::new(),
        )
        .unwrap_err();
        assert!(matches!(err, ConntrackError::ChainReadFailed { .. }));
        assert_eq!(
            err.to_string(),
            "cannot read the firewall rules for profile 'main' after the rule was removed \
             (rc=1): Error: No such file or directory; state: conf line removed, ruleset \
             swapped, conntrack unproven; next action: the rule is already out and the firewall \
             already replaced, but any connection left on port 443 cannot be checked against \
             the removed rule while the rules are unreadable — inspect what is left: podman \
             unshare --rootless-netns /usr/sbin/nft list chain inet egresslock p_main; podman \
             unshare --rootless-netns /usr/sbin/conntrack -L -p tcp --dport 443; then delete a \
             leftover by hand: podman unshare --rootless-netns /usr/sbin/conntrack -D -p tcp \
             --dport 443 -d DESTINATION"
        );

        // An empty listing is UNUSABLE, not "no accepts".
        let mock = MockBackend::new();
        mock.set_responder(Box::new(|argv, _| {
            let t = toks(argv);
            if t[0] == NFT {
                return Ok(ok_out(""));
            }
            panic!("no conntrack call may run on an unusable chain")
        }));
        let err = conntrack_reconcile_port(
            &mock,
            Path::new(CT),
            Path::new(NFT),
            &scope(),
            port(PORT),
            &[],
            false,
            "",
            &AcceptedBasis::LiveChain,
            &mut Vec::new(),
        )
        .unwrap_err();
        assert!(err.to_string().contains(
            "the firewall rules for profile 'main' came back empty, incomplete, or unusable after the rule was removed"
        ));

        // A chain missing the established/related baseline is
        // unusable too (EGL-307).
        let mock = MockBackend::new();
        mock.set_responder(Box::new(|argv, _| {
            let t = toks(argv);
            if t[0] == NFT {
                return Ok(ok_out(
                    "type filter hook forward priority -150; policy accept;\n\
                     ip saddr 10.10.0.0/24 iifname \"podman9\" ip daddr 10.10.0.5 tcp dport 443 counter accept",
                ));
            }
            panic!("no conntrack call may run on an unestablished chain")
        }));
        let err = conntrack_reconcile_port(
            &mock,
            Path::new(CT),
            Path::new(NFT),
            &scope(),
            port(PORT),
            &[],
            false,
            "",
            &AcceptedBasis::LiveChain,
            &mut Vec::new(),
        )
        .unwrap_err();
        assert!(matches!(err, ConntrackError::ChainUnusable { .. }));
    }

    // --- flush_revoked_members -----------------------------------------

    #[test]
    fn live_basis_doubt_severs_every_member_on_unusable_read() {
        let mock = MockBackend::new();
        let log = Log::new();
        let log2 = log.clone();
        mock.set_responder(Box::new(move |argv, _| {
            let t = toks(argv);
            if t[0] == NFT {
                log2.record(argv);
                // The post-swap chain read fails — doubt severs.
                return Ok(fail_out(1, "nft: broken pipe"));
            }
            log2.record(argv);
            if t.contains(&"-D".to_string()) {
                return Ok(ok_out(""));
            }
            Ok(ok_out(""))
        }));
        let sc = scope();
        let mut warnings = Vec::new();
        let err = flush_revoked_members(
            &mock,
            Path::new(CT),
            Path::new(NFT),
            &sc,
            port(PORT),
            &[ip("10.10.0.5"), ip("10.10.0.6")],
            &AcceptedBasis::LiveChain,
            &mut warnings,
        )
        .unwrap_err();
        // Both members flushed (doubt severs — the accepted set could
        // not be proved), then the reconcile fails closed named.
        let fwd_scoped: Vec<String> = log
            .calls()
            .into_iter()
            .filter(|c| c.contains("--dport 443") && c.contains("-d 10.10.0."))
            .collect();
        assert_eq!(fwd_scoped.len(), 4, "both members enumerated + witnessed");
        assert!(matches!(err, ConntrackError::ChainReadFailed { .. }));
    }

    #[test]
    fn proved_canonical_takes_zero_nft_reads_and_keeps_accepted() {
        let mock = MockBackend::new();
        let log = Log::new();
        let log2 = log.clone();
        mock.set_responder(Box::new(move |argv, _| {
            let t = toks(argv);
            if t[0] == NFT {
                log2.record(argv);
                panic!("the proved basis takes zero live nft reads (EGL-460-D6)");
            }
            let first = log2.record(argv);
            if t.contains(&"-D".to_string()) {
                return Ok(ok_out(""));
            }
            // The member flush's scoped read: the rotated member's
            // live row (first sighting only — the witness re-read
            // sees a clean table; the peer read sees none).
            let fwd_scoped = t.contains(&"--dport".to_string()) && t.contains(&"-d".to_string());
            if fwd_scoped && first {
                return Ok(ok_out(
                    "tcp 6 431999 ESTABLISHED src=10.10.0.5 dst=198.51.100.7 sport=40000 dport=443",
                ));
            }
            Ok(ok_out(""))
        }));
        let sc = scope();
        let mut warnings = Vec::new();
        flush_revoked_members(
            &mock,
            Path::new(CT),
            Path::new(NFT),
            &sc,
            port(PORT),
            &[ip("10.10.0.5"), ip("198.51.100.7")],
            &AcceptedBasis::ProvedCanonical(healthy_chain()),
            &mut warnings,
        )
        .unwrap();
        assert!(log.nft_calls().is_empty());
        // The accepted member was skipped; the unaccepted rotated
        // member was flushed.
        let deletes: Vec<String> = log
            .calls()
            .into_iter()
            .filter(|c| c.contains(" -D "))
            .collect();
        assert_eq!(
            deletes,
            vec![format!(
                "{CT} -D -p tcp -s 10.10.0.5 --sport 40000 -d 198.51.100.7 --dport 443"
            )]
        );
    }

    // --- confirm_pending_revocations -----------------------------------

    fn pending_dir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "egl-ct-confirm-{tag}-{}-{}",
            std::process::id(),
            line!()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn key(host: &str, p: u16) -> PinKey {
        PinKey {
            host: DirectHost::from_str(host).unwrap(),
            port: port(p),
        }
    }

    #[test]
    fn clean_confirmation_unlinks_the_record() {
        let dir = pending_dir("clean");
        let path = dir.join("main.revoke-pending");
        std::fs::write(&path, b"old.test|443 198.51.100.7\n").unwrap();
        let mock = MockBackend::new();
        mock.set_responder(Box::new(|argv, _| {
            let t = toks(argv);
            assert!(t[0] == CT, "the proved basis takes no nft reads");
            if t.contains(&"-D".to_string()) {
                return Ok(ok_out(""));
            }
            Ok(ok_out(""))
        }));
        let sc = scope();
        confirm_pending_revocations(
            &mock,
            Path::new(CT),
            Path::new(NFT),
            &path,
            &sc,
            None,
            &healthy_chain(),
            &mut Vec::new(),
        )
        .unwrap();
        assert!(!path.exists(), "the last entry's clear unlinks the record");
    }

    #[test]
    fn failed_flush_leaves_the_record_intact() {
        let dir = pending_dir("fail");
        let path = dir.join("main.revoke-pending");
        let bytes = b"old.test|443 198.51.100.7\n";
        std::fs::write(&path, bytes).unwrap();
        let mock = MockBackend::new();
        mock.set_responder(Box::new(|argv, _| {
            let t = toks(argv);
            if t.contains(&"-D".to_string()) {
                return Ok(ok_out(""));
            }
            // The forward witness sees a survivor: the severance is
            // unproven, so the entry must survive for the next ensure.
            Ok(ok_out(
                "tcp 6 431999 ESTABLISHED src=10.10.0.9 dst=198.51.100.7 sport=40000 dport=443",
            ))
        }));
        let sc = scope();
        let err = confirm_pending_revocations(
            &mock,
            Path::new(CT),
            Path::new(NFT),
            &path,
            &sc,
            None,
            &healthy_chain(),
            &mut Vec::new(),
        );
        assert!(err.is_err());
        assert_eq!(
            std::fs::read(&path).unwrap(),
            bytes,
            "an unproven severance leaves the record byte-for-byte intact"
        );
    }

    #[test]
    fn failed_clear_keeps_the_record_and_names_the_cause() {
        // EGL-702 F2: the static engine clears the record with
        // unlink(2)/atomic_write, so the harness's PATH `rm` shim is
        // inert; this is the in-process pin for the injected clear
        // failure (the record must survive for the next ensure).
        let dir = pending_dir("clear-fail");
        let path = dir.join("main.revoke-pending");
        let bytes = b"old.test|443 198.51.100.7\n";
        std::fs::write(&path, bytes).unwrap();
        let mock = MockBackend::new();
        mock.set_responder(Box::new(|argv, _| {
            let t = toks(argv);
            assert!(t[0] == CT, "the proved basis takes no nft reads");
            Ok(ok_out(""))
        }));
        let sc = scope();
        set_clear_fails(true);
        let err = confirm_pending_revocations(
            &mock,
            Path::new(CT),
            Path::new(NFT),
            &path,
            &sc,
            None,
            &healthy_chain(),
            &mut Vec::new(),
        )
        .unwrap_err();
        set_clear_fails(false);
        assert!(matches!(err, ConntrackError::ClearFailed { .. }));
        assert_eq!(
            std::fs::read(&path).unwrap(),
            bytes,
            "a failed clear leaves the record byte-for-byte intact"
        );
    }

    #[test]
    fn armed_key_is_skipped_and_corrupt_records_are_noops() {
        let dir = pending_dir("skip");
        let path = dir.join("main.revoke-pending");
        std::fs::write(
            &path,
            b"armed.test|443 10.10.0.5\nother.test|443 198.51.100.7\n",
        )
        .unwrap();
        let mock = MockBackend::new();
        let log = Log::new();
        let log2 = log.clone();
        mock.set_responder(Box::new(move |argv, _| {
            log2.record(argv);
            let t = toks(argv);
            if t.contains(&"-D".to_string()) {
                return Ok(ok_out(""));
            }
            Ok(ok_out(""))
        }));
        let sc = scope();
        let skip = key("armed.test", PORT);
        confirm_pending_revocations(
            &mock,
            Path::new(CT),
            Path::new(NFT),
            &path,
            &sc,
            Some(&skip),
            &healthy_chain(),
            &mut Vec::new(),
        )
        .unwrap();
        // The armed run owns its own key: no flush ran for it. The
        // remaining record carries exactly the armed entry.
        assert_eq!(
            std::fs::read_to_string(&path).unwrap(),
            "armed.test|443 10.10.0.5\n"
        );
        // Only the non-armed member was a flush target.
        let fwd_scoped: Vec<String> = log
            .calls()
            .into_iter()
            .filter(|c| c.contains("--dport 443") && c.contains("-d 198.51.100.7"))
            .collect();
        assert!(!fwd_scoped.is_empty());
        let reverse_scoped: Vec<String> = log
            .calls()
            .into_iter()
            .filter(|c| c.contains("--dport 443") && c.contains("-d 10.10.0.5"))
            .collect();
        assert!(reverse_scoped.is_empty());

        // A corrupt record is a silent no-op (Bash returns 0).
        let dir = pending_dir("corrupt");
        let path = dir.join("main.revoke-pending");
        std::fs::write(&path, b"not a valid pending line\n").unwrap();
        let mock = MockBackend::new();
        let log = Log::new();
        let log2 = log.clone();
        mock.set_responder(Box::new(move |argv, _| {
            log2.record(argv);
            Ok(ok_out(""))
        }));
        confirm_pending_revocations(
            &mock,
            Path::new(CT),
            Path::new(NFT),
            &path,
            &scope(),
            None,
            &healthy_chain(),
            &mut Vec::new(),
        )
        .unwrap();
        assert!(log.calls().is_empty());
        assert_eq!(
            std::fs::read_to_string(&path).unwrap(),
            "not a valid pending line\n"
        );

        // A missing record: no calls at all.
        let dir = pending_dir("missing");
        confirm_pending_revocations(
            &mock,
            Path::new(CT),
            Path::new(NFT),
            &dir.join("absent.revoke-pending"),
            &scope(),
            None,
            &healthy_chain(),
            &mut Vec::new(),
        )
        .unwrap();
        assert!(log.calls().is_empty());
    }
}
