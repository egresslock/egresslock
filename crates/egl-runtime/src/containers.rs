//! Kit container convergence — `ensure_anchor`, `ensure_gateway`,
//! and the read-only gateway image / rebuild-floor / running-gateway
//! probes (EGL-681 P3/D3, port of `egresslock:2306-2367,
//! 5256-5419, 7496-7521, 7700-7812`).
//!
//! - **Converged short-circuits are caps-aware** (EGL-206-D2b): a
//!   running anchor/gateway whose live hardening is wrong or
//!   unreadable falls through to replacement, never a blessing
//!   (EGL-123-D3 MAC-pin pattern).
//! - **`--replace-gateway` preflights BEFORE any removal**
//!   (EGL-223-D3): a missing or checkpoint-annotated image dies
//!   named with the running gateway intact.
//! - **A failed gateway start keeps the anchor alive**
//!   (EGL-223-D9): the error names the static-IP conflict shape; the
//!   fix is a full re-run, never an in-function anchor recycle.
//! - **A replaced gateway is stopped before it is removed** (EGL-779
//!   D2): on the explicit `--replace-gateway` path, a bounded,
//!   best-effort `stop` lets the image's `shutdown_lifetime` close
//!   established proxied sessions while the netns is alive, so the
//!   documented drop is client-observable; `rm_force_retry` stays the
//!   authority. The non-flag recovery path keeps its bare `rm -f`: a
//!   failed removal there must leave the old gateway *running*
//!   (EGL-389/EGL-553's S-P2s disclosure), so it must not be stopped
//!   first.
//! - **Ownership is registered BEFORE the spawn** (EGL-217 M2/R1):
//!   the `on_own` callback fires before `run_detached`, so a failed
//!   run that still registered the name (ARC-5 partial storage) is
//!   swept by the caller's unwind guard — a reused container is
//!   never owned.
//! - **`PollPolicy` is injectable** (D3): production waits
//!   20×500ms (anchor) / 120×500ms (gateway); unit tests pass
//!   `Duration::ZERO` and complete sub-second without wall-clock
//!   sleeps.
//! - **The image advisories are pure Rust** (EGL-487/EGL-547): the
//!   `date -u -d`/`date -u '+%s'` subprocesses become real
//!   calendar validation (Howard Hinnant civil-days math), and the
//!   running-gateway row keeps its deterministic bytewise sort and
//!   `UNKNOWN` precedence.
//!
//! Documented deltas from the frozen Bash text:
//! - The `started anchor <name>` / `--replace-gateway` notice lines
//!   are caller-owned `on_notice` callbacks: `ensure_anchor` fires
//!   the start line immediately after a successful `run_detached`
//!   (before the wait and the caps assertion, so a later refusal
//!   cannot drop it — EGL-705 D3), and `ensure_gateway` fires the
//!   replace notice before the removal. The CLI layer owns
//!   stdout/stderr framing (Chunk 1.6).
//! - A raw anchor `run_detached` failure dies through
//!   [`ContainerLifecycleError::AnchorStartFailed`] (Bash exited with
//!   podman's raw stderr and no named message).
//! - The EGL-547 advisory interpolates its `ScopePrefix` parameter
//!   directly (the runtime knows it there). Every other
//!   `$(ensure_scope_prefix)` rendering drops the prefix: the
//!   recovery command starts at the literal command, and the CLI
//!   renderer inserts the caller-owned prefix on every operator path
//!   (`cmds/common.rs::apply_scope_hints`, `network_error_line`,
//!   `verify_failure_lines`, [`crate::firewall::bridge_failure_lines`])
//!   — a new runtime hint must be routed through one of them, never
//!   printed from a bare `Display` (EGL-705 D5).

use std::ffi::OsStr;
use std::fmt;
use std::path::Path;
use std::time::Duration;

use egl_model::net::gw_mac;
use egl_model::policy::ProfileConfig;

use crate::backend::RuntimeBackend;
use crate::batch::{run_gw_batch, BatchOp, BatchRc, BatchSpec};
use crate::context::ScopePrefix;
use crate::hardening::{
    assert_kit_caps_or_remove, preflight_checkpoint_image, read_live_caps_state, HardeningError,
    KitCapsState, MissingImagePolicy,
};
use crate::kit::KitObjectNames;

/// The wait policy for container liveness/health polls (D3).
///
/// [`PollPolicy::production`] is the Bash budget (anchor 20×500ms,
/// gateway 120×500ms); unit tests construct a zero-interval policy so
/// failure paths complete without wall-clock sleeps.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct PollPolicy {
    /// The sleep between poll attempts.
    pub interval: Duration,
    /// Anchor liveness attempts (Bash `seq 1 20`).
    pub anchor_attempts: u32,
    /// Gateway health attempts (Bash `seq 1 120`).
    pub gateway_attempts: u32,
}

impl PollPolicy {
    /// The production budget: 500ms polls, 20 anchor attempts (10s),
    /// 120 gateway attempts (60s — container start + `squid -z` +
    /// port bind).
    #[must_use]
    pub const fn production() -> Self {
        Self {
            interval: Duration::from_millis(500),
            anchor_attempts: 20,
            gateway_attempts: 120,
        }
    }
}

/// What one ensure call did.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum ContainerEnsureOutcome {
    /// A running, healthy, correctly-hardened container already
    /// existed — nothing was started (the Bash silent return).
    ReusedExisting,
    /// This call started (or replaced) the container.
    StartedNew,
}

/// The named refusals of anchor/gateway convergence.
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum ContainerLifecycleError {
    /// The anchor's `run_detached` itself failed (Bash exited with
    /// the raw runtime stderr; the name is registered and owned —
    /// the caller's unwind guard sweeps it).
    AnchorStartFailed {
        /// The anchor container name.
        anchor: String,
        /// The runtime failure's own wording.
        detail: String,
    },
    /// The anchor never reached running state inside the poll budget.
    AnchorNotRunning {
        /// The anchor container name.
        anchor: String,
    },
    /// The gateway image is absent from the local store
    /// (`build-gateway` owns building it; ensure never pulls).
    GatewayImageMissing {
        /// The image ref.
        image: String,
    },
    /// The gateway's `run_detached` failed — the static-IP conflict
    /// shape (EGL-223-D9: the anchor holder stays alive; re-run
    /// ensure, never recycle the anchor in-place).
    GatewayStartFailed {
        /// The gateway's configured static IP.
        gw_ip: String,
        /// The runtime failure's own wording (the frozen `podman run`
        /// stderr was inherited, so the operator saw it above the
        /// `die`; the captured form keeps it on the same diagnostic).
        detail: String,
    },
    /// The gateway never answered its proxy port inside the poll
    /// budget.
    GatewayHealthTimeout {
        /// The gateway container name.
        gwname: String,
        /// The proxy port.
        port: u16,
    },
    /// A hardening guard refused the container (already includes the
    /// EGL-208 removal outcome).
    Hardening(HardeningError),
}

impl fmt::Display for ContainerLifecycleError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::AnchorStartFailed { anchor, detail } => {
                write!(
                    f,
                    "starting the anchor container '{anchor}' failed: {detail}"
                )
            }
            Self::AnchorNotRunning { anchor } => {
                write!(f, "anchor container '{anchor}' did not reach running state")
            }
            Self::GatewayImageMissing { image } => {
                write!(
                    f,
                    "gateway image {image} not found; build it: egresslock build-gateway"
                )
            }
            Self::GatewayStartFailed { gw_ip, detail } => {
                write!(f, "gateway start failed (static IP {gw_ip} conflict?)")?;
                if !detail.is_empty() {
                    write!(f, ": {detail}")?;
                }
                Ok(())
            }
            Self::GatewayHealthTimeout { gwname, port } => write!(
                f,
                "gateway container '{gwname}' did not become healthy (proxy not answering on \
                 {port})"
            ),
            Self::Hardening(err) => write!(f, "{err}"),
        }
    }
}

impl std::error::Error for ContainerLifecycleError {}

/// The runtime failure's own wording for an operator message.
fn failure_detail(err: &crate::backend::RuntimeError) -> String {
    let stderr = err.stderr_detail();
    if stderr.is_empty() {
        err.to_string()
    } else {
        stderr.to_owned()
    }
}

/// True when `name` shows in the running-container list (`rt_ps`
/// parity — an unreadable list reads as not-running here; the
/// disclosure path owns its own third state).
fn container_running<B: RuntimeBackend>(backend: &B, name: &str) -> bool {
    backend
        .ps_names(false, None)
        .is_ok_and(|names| names.iter().any(|n| n == name))
}

/// The direct loopback proxy liveness probe (`gw_probe` parity,
/// `egresslock:7502-7508`): the proxy must answer a TCP connect on
/// its port — never the image HEALTHCHECK state.
fn gw_probe<B: RuntimeBackend>(backend: &B, gwname: &str, port: u16) -> bool {
    let script = format!("exec 3<>/dev/tcp/127.0.0.1/{port}");
    backend
        .exec(
            gwname,
            &[OsStr::new("bash"), OsStr::new("-c"), OsStr::new(&script)],
            None,
        )
        .map(|out| out.is_success())
        .unwrap_or(false)
}

/// The converged-gateway predicate (`gw_gateway_health_ok` parity,
/// `egresslock:7515-7521`): one EGL-515 batch window — the loopback
/// TCP probe (which is also the running oracle: a stopped container
/// fails the exec) plus the live caps state.
fn gw_gateway_health_ok<B: RuntimeBackend>(backend: &B, gwname: &str, port: u16) -> bool {
    let port_str = port.to_string();
    let response = run_gw_batch(
        backend,
        gwname,
        &[
            BatchSpec {
                key: "probe",
                op: BatchOp::TcpProbe,
                arg: &port_str,
            },
            BatchSpec {
                key: "caps",
                op: BatchOp::Pid1Caps,
                arg: "/proc/1/status",
            },
        ],
    );
    response.rc("probe") == BatchRc::Zero && response.caps_state("caps") == KitCapsState::Ok
}

/// Converge the profile's anchor container (`ensure_anchor` parity,
/// `egresslock:2306-2367`).
///
/// The converged short-circuit is caps-aware (EGL-206-D2b): only a
/// running anchor with clean live hardening is reused — silently,
/// exactly as the Bash early return. Anything else is replaced:
/// best-effort remove, the checkpoint-annotation preflight with the
/// anchor's `PullIfMissing` policy (R-EGL-206-2 #1), `on_own(anchor)`
/// BEFORE the spawn (EGL-217 M2/R1), the hardened `run_detached`
/// argv (`--network <net> --ip <anchor_ip> --cap-drop=all
/// --security-opt=no-new-privileges --restart=always <img> sleep
/// 86400`), then `on_notice` with the `started anchor <name>` line
/// (the frozen `:2355` order: the moment the run is accepted, before
/// the wait and the caps assertion), the liveness poll, then the live
/// caps assertion (EGL-208 — a bad-hardening container is removed
/// before the error returns).
///
/// `on_notice` is the caller-owned stdout seam (EGL-705 D3): a start
/// that later fails the wait or hardening check still announced
/// itself, exactly as the frozen engine does.
pub fn ensure_anchor<B: RuntimeBackend>(
    backend: &B,
    profile: &ProfileConfig,
    anchor_image: &str,
    poll: &PollPolicy,
    mut on_own: impl FnMut(&str),
    mut on_notice: impl FnMut(&str),
) -> Result<ContainerEnsureOutcome, ContainerLifecycleError> {
    let kit = KitObjectNames::for_profile(&profile.name);
    let anchor = kit.anchor_name();
    // EGL-206-D2b: a running anchor whose live hardening is wrong or
    // unreadable falls through to replacement instead of being
    // blessed (EGL-123-D3 pattern).
    if container_running(backend, anchor)
        && read_live_caps_state(backend, anchor) == KitCapsState::Ok
    {
        return Ok(ContainerEnsureOutcome::ReusedExisting);
    }
    // Stale stopped anchor from an interrupted run.
    let _ = backend.rm_force_retry(anchor);
    // EGL-206-D2a: refuse a checkpoint-annotated image before the
    // run; pull the digest-pinned fallback first when it is not in
    // the local store (the refusal stays preventative on
    // first-create).
    preflight_checkpoint_image(
        backend,
        anchor_image,
        "anchor image",
        MissingImagePolicy::PullIfMissing,
    )
    .map_err(ContainerLifecycleError::Hardening)?;
    // EGL-217 (M2, R1): this run owns the anchor it is about to
    // start — marked BEFORE the run so a failed rt_run that still
    // registered the name (ARC-5 partial storage) is cleaned up by
    // the caller's unwind guard. The short-circuit above returned
    // already: a reused anchor is never owned.
    on_own(anchor);
    let anchor_ip = profile.subnet.anchor_ip().to_string();
    let network = kit.network_name();
    let run = backend.run_detached(
        anchor,
        &[
            OsStr::new("--network"),
            OsStr::new(network),
            OsStr::new("--ip"),
            OsStr::new(&anchor_ip),
            OsStr::new("--cap-drop=all"),
            OsStr::new("--security-opt=no-new-privileges"),
            OsStr::new("--restart=always"),
            OsStr::new(anchor_image),
            OsStr::new("sleep"),
            OsStr::new("86400"),
        ],
    );
    if let Err(err) = run {
        return Err(ContainerLifecycleError::AnchorStartFailed {
            anchor: anchor.to_owned(),
            detail: failure_detail(&err),
        });
    }
    // ARC-69-D3: announce only the create — a silent ensure_anchor
    // was indistinguishable from reuse. EGL-705 D3: fire it HERE,
    // immediately after the accepted run, before the wait and the
    // live caps assertion, so a later refusal cannot drop the line
    // (the frozen `:2355` order).
    on_notice(&format!("started anchor {anchor}"));
    // Give Podman a moment to report it as running before we rely on
    // it (EGL-206-D2b: wait-until-running, then assert live
    // hardening on the success path).
    for _ in 0..poll.anchor_attempts {
        if container_running(backend, anchor) {
            break;
        }
        std::thread::sleep(poll.interval);
    }
    if !container_running(backend, anchor) {
        return Err(ContainerLifecycleError::AnchorNotRunning {
            anchor: anchor.to_owned(),
        });
    }
    assert_kit_caps_or_remove(backend, anchor, "anchor")
        .map_err(ContainerLifecycleError::Hardening)?;
    Ok(ContainerEnsureOutcome::StartedNew)
}

/// Converge the profile's gateway container (`ensure_gateway`
/// parity, `egresslock:7748-7812`, with `gw_start` `:7700-7729`).
///
/// - Converged short-circuit (only when `!replace_gateway`): one
///   batch window proves the proxy port AND the live caps, and the
///   live MAC must equal the kit-derived pin (EGL-123-D3 — a
///   mismatch is identity drift, never a blessed profile).
/// - `replace_gateway` preflights the image BEFORE any removal
///   (EGL-223-D3) and returns the replace notice for the caller's
///   stderr.
/// - The recovery path keeps rm-then-exists; ownership is marked
///   after the remove and before the exists check, so a die there
///   finds nothing registered to remove.
/// - A failed start names the static-IP conflict and keeps the
///   anchor holder alive (EGL-223-D9).
pub fn ensure_gateway<B: RuntimeBackend>(
    backend: &B,
    profile: &ProfileConfig,
    gw_image: &str,
    replace_gateway: bool,
    poll: &PollPolicy,
    mut on_own: impl FnMut(&str),
    mut on_notice: impl FnMut(&str),
) -> Result<ContainerEnsureOutcome, ContainerLifecycleError> {
    let kit = KitObjectNames::for_profile(&profile.name);
    let gwname = kit.gateway_name();
    let port = profile.gateway.port.value();
    let gw_ip = profile.gateway.ip;
    // EGL-123-D3 + EGL-206-D2b: running + probe is not sufficient —
    // the live MAC must match the kit-derived pin and the live
    // hardening must be clean, or this falls through to replacement.
    if !replace_gateway
        && gw_gateway_health_ok(backend, gwname, port)
        && gw_mac_ok(backend, profile, gwname)
    {
        return Ok(ContainerEnsureOutcome::ReusedExisting);
    }
    // EGL-681 F1: the replace notice is a caller-supplied callback so
    // it reaches the operator's stderr BEFORE `rm_force_retry` — even
    // when a later step (start, health wait, caps) fails, the operator
    // still learns the running gateway was replaced. The frozen Bash
    // echoed it at the same point (`egresslock:7781`) but the `die`
    // paths of a Rust return-value carrier would swallow it.
    if replace_gateway {
        if !backend.image_exists(gw_image).unwrap_or(false) {
            return Err(ContainerLifecycleError::GatewayImageMissing {
                image: gw_image.to_owned(),
            });
        }
        preflight_checkpoint_image(
            backend,
            gw_image,
            "gateway image",
            MissingImagePolicy::RequireLocal,
        )
        .map_err(ContainerLifecycleError::Hardening)?;
        on_notice(&format!(
            "gateway '{gwname}' --replace-gateway — replacing the running container (profile \
             sessions will drop)"
        ));
        // EGL-779 D2: stop the old gateway before removing it. `rm -f`
        // SIGKILLs Squid and bypasses the image's graceful-stop window
        // (`shutdown_lifetime 2 seconds`), leaving the peer to the netns
        // teardown race; a bounded SIGTERM lets Squid close established
        // sessions while the netns is still alive. Best-effort: a stop
        // error (or a missing container) changes nothing downstream, and
        // `rm_force_retry` stays the authority. This sits inside the
        // explicit replace branch only: the non-flag recovery path's
        // failed removal must leave the old gateway *running*
        // (EGL-389/EGL-553 S-P2s), so it keeps its bare `rm -f`.
        let _ = backend.stop(gwname, 5);
    }
    // Best-effort clear of a stale name (an IPAM conflict leaves the
    // name in container storage, ARC-5).
    let _ = backend.rm_force_retry(gwname);
    // EGL-217 (M2, R1): the old gateway is gone and any new one is
    // this run's — marked for the caller's unwind guard. A refusal
    // at the image-exists check below finds nothing registered to
    // remove.
    on_own(gwname);
    if !replace_gateway && !backend.image_exists(gw_image).unwrap_or(false) {
        return Err(ContainerLifecycleError::GatewayImageMissing {
            image: gw_image.to_owned(),
        });
    }
    // gw_start (`:7700-7729`): exist-check then inspect then run —
    // the preflight order EGL-206-D2a pins.
    preflight_checkpoint_image(
        backend,
        gw_image,
        "gateway image",
        MissingImagePolicy::RequireLocal,
    )
    .map_err(ContainerLifecycleError::Hardening)?;
    let _ = backend.rm_force_retry(gwname);
    let mac = gw_mac(&profile.name, gw_ip).to_string();
    let network = kit.network_name();
    let ip_str = gw_ip.to_string();
    let run = backend.run_detached(
        gwname,
        &[
            OsStr::new("--network"),
            OsStr::new(network),
            OsStr::new("--ip"),
            OsStr::new(&ip_str),
            OsStr::new("--mac-address"),
            OsStr::new(&mac),
            OsStr::new("--restart=always"),
            OsStr::new("--cap-drop=all"),
            OsStr::new("--security-opt=no-new-privileges"),
            OsStr::new(gw_image),
        ],
    );
    if let Err(err) = run {
        // EGL-223-D9 (S2): KEEP the anchor holder. The fix is a
        // full re-run of ensure (holder -> policy -> gateway), never
        // an in-function anchor recycle.
        return Err(ContainerLifecycleError::GatewayStartFailed {
            gw_ip: ip_str,
            detail: failure_detail(&err),
        });
    }
    // 60s budget: container start + squid -z + port bind, then
    // assert live hardening on the success path.
    for _ in 0..poll.gateway_attempts {
        if container_running(backend, gwname) && gw_probe(backend, gwname, port) {
            break;
        }
        std::thread::sleep(poll.interval);
    }
    if !(container_running(backend, gwname) && gw_probe(backend, gwname, port)) {
        return Err(ContainerLifecycleError::GatewayHealthTimeout {
            gwname: gwname.to_owned(),
            port,
        });
    }
    assert_kit_caps_or_remove(backend, gwname, "gateway")
        .map_err(ContainerLifecycleError::Hardening)?;
    Ok(ContainerEnsureOutcome::StartedNew)
}

/// The live MAC of a container on its class network (empty when
/// inspect fails) — `gw_live_mac` parity (`egresslock:7733-7735`).
fn gw_live_mac<B: RuntimeBackend>(backend: &B, gwname: &str, network: &str) -> String {
    backend
        .inspect_format(
            gwname,
            &format!("{{{{(index .NetworkSettings.Networks \"{network}\").MacAddress}}}}"),
        )
        .unwrap_or_default()
}

/// MAC identity check (EGL-123-D3, `gw_mac_ok` parity): a gateway
/// whose live MAC differs from the kit-derived pin is identity
/// drift, not a converged profile.
fn gw_mac_ok<B: RuntimeBackend>(backend: &B, profile: &ProfileConfig, gwname: &str) -> bool {
    let names = KitObjectNames::for_profile(&profile.name);
    let network = names.network_name();
    let live = gw_live_mac(backend, gwname, network);
    live == gw_mac(&profile.name, profile.gateway.ip).to_string()
}

/// The image-state probe shared by `doctor` and `build-gateway`
/// (`gw_probe_state` parity, EGL-226, `egresslock:5273-5295`).
///
/// Read-only: the first `sha256:<hex>` line of the Containerfile is
/// the deployed pin (a digest-less Containerfile is `None`,
/// EGL-222), and a present image contributes its base-digest label
/// and created stamp (`<no value>` stripped per EGL-254).
#[derive(Clone, PartialEq, Eq, Debug, Default)]
pub struct GatewayImageProbe {
    /// Whether the tagged image exists locally.
    pub present: bool,
    /// The deployed pin from the Containerfile, when it has one.
    pub containerfile_pin: Option<String>,
    /// The image's `org.opencontainers.image.base.digest` label.
    pub image_base_digest: Option<String>,
    /// The image's `Created` stamp (the full template output tail).
    pub image_created: Option<String>,
}

/// Read the gateway image state (`gw_probe_state` parity).
#[must_use]
pub fn probe_gateway_image_state<B: RuntimeBackend>(
    backend: &B,
    tagged_image: &str,
    containerfile: &Path,
) -> GatewayImageProbe {
    let mut probe = GatewayImageProbe::default();
    if containerfile.is_file() {
        // `|| true`: a digest-less Containerfile is a None pin.
        if let Ok(text) = std::fs::read_to_string(containerfile) {
            probe.containerfile_pin = first_sha256_digest(&text);
        }
    }
    if !backend.image_exists(tagged_image).unwrap_or(false) {
        return probe;
    }
    probe.present = true;
    if let Ok(raw) = backend.image_inspect_format(
        tagged_image,
        "{{index .Config.Labels \"org.opencontainers.image.base.digest\"}} {{.Created}}",
    ) {
        // EGL-254: Go template index of a missing key prints the
        // literal "<no value>" — strip it before the split so the
        // pre-label branch fires.
        let ins = raw.strip_prefix("<no value>").unwrap_or(&raw);
        if ins.is_empty() {
            return probe;
        }
        match ins.split_once(' ') {
            Some((base, created)) => {
                probe.image_base_digest = Some(base.to_owned());
                probe.image_created = Some(created.to_owned());
            }
            None => probe.image_base_digest = Some(ins.to_owned()),
        }
    }
    probe
}

/// The first `sha256:[0-9a-f]{64}` token in a Containerfile.
fn first_sha256_digest(text: &str) -> Option<String> {
    let bytes = text.as_bytes();
    let mut i = 0usize;
    while let Some(at) = text[i..].find("sha256:") {
        let start = i + at + "sha256:".len();
        if bytes.len() >= start + 64
            && bytes[start..start + 64]
                .iter()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(b))
        {
            return Some(format!("sha256:{}", &text[start..start + 64]));
        }
        i = start;
    }
    None
}

/// Validate one `YYYY-MM-DD` against the real UTC calendar (pure
/// Rust, `date -u -d <line> '+%Y-%m-%d'` round-trip parity,
/// EGL-487).
#[must_use]
pub fn parse_iso_date_utc(s: &str) -> Option<(i32, u8, u8)> {
    let bytes = s.as_bytes();
    if bytes.len() != 10
        || bytes[4] != b'-'
        || bytes[7] != b'-'
        || !bytes
            .iter()
            .enumerate()
            .all(|(i, b)| (i == 4 || i == 7) || b.is_ascii_digit())
    {
        return None;
    }
    let year: i32 = s[0..4].parse().ok()?;
    let month: u8 = s[5..7].parse().ok()?;
    let day: u8 = s[8..10].parse().ok()?;
    if !(1..=12).contains(&month) {
        return None;
    }
    if day < 1 || day > days_in_month(year, month) {
        return None;
    }
    Some((year, month, day))
}

/// Days in one month of a Gregorian year.
const fn days_in_month(year: i32, month: u8) -> u8 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => {
            if is_leap_year(year) {
                29
            } else {
                28
            }
        }
        _ => 0,
    }
}

/// The Gregorian leap-year rule.
const fn is_leap_year(year: i32) -> bool {
    (year % 4 == 0 && year % 100 != 0) || year % 400 == 0
}

/// Days since 1970-01-01 for one proleptic-Gregorian date (Howard
/// Hinnant's `days_from_civil` — exact, no subprocess, EGL-487).
#[must_use]
pub const fn days_since_unix_epoch(year: i32, month: u8, day: u8) -> i64 {
    let month_u = month as i64;
    let day_u = day as i64;
    let y = if month_u <= 2 {
        year as i64 - 1
    } else {
        year as i64
    };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let mp = if month_u > 2 {
        month_u - 3
    } else {
        month_u + 9
    };
    let doy = (153 * mp + 2) / 5 + day_u - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

/// The kit's security rebuild floor — one ISO date in a file beside
/// the image's Containerfile, `#` comments and blank lines allowed
/// (`image_security_floor_date` parity, `egresslock:5300-5315`).
/// Missing, unreadable or unparseable data yields no floor (never a
/// guess).
#[must_use]
pub fn read_security_floor_date(path: &Path) -> Option<(i32, u8, u8)> {
    if !path.is_file() {
        return None;
    }
    let text = std::fs::read_to_string(path).ok()?;
    for line in text.lines() {
        let line = line.split('#').next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        // The first content line decides — valid date or no floor.
        return parse_iso_date_utc(line);
    }
    None
}

/// The rc-neutral rebuild advisory (EGL-487,
/// `image_rebuild_notice` parity, `egresslock:5337-5355`): at most
/// one `rebuild:` line; a recorded floor wins over the 30-day
/// backstop so the specific reason stays legible.
///
/// Called only when the image's base label matches the deployed pin
/// (a moved pin has its own stale line). `now_utc_secs` is the
/// caller's current UTC epoch time — the one clock read this pure
/// function needs.
#[must_use]
pub fn evaluate_image_rebuild_notice(
    probe: &GatewayImageProbe,
    label: &str,
    floor_file: &Path,
    now_utc_secs: i64,
    remedy: &str,
    pointer: &str,
) -> Option<String> {
    let base = probe.image_base_digest.as_deref()?;
    let pin = probe.containerfile_pin.as_deref()?;
    let created = probe.image_created.as_deref().unwrap_or("");
    if base.is_empty() || pin.is_empty() || base != pin {
        return None;
    }
    if created.len() < 10 {
        return None;
    }
    let built = parse_iso_date_utc(&created[..10])?;
    let built_str = format!("{:04}-{:02}-{:02}", built.0, built.1, built.2);
    if let Some(floor) = read_security_floor_date(floor_file) {
        if built < floor {
            let floor_str = format!("{:04}-{:02}-{:02}", floor.0, floor.1, floor.2);
            return Some(format!(
                "  rebuild: {label} image built {built_str} is older than the kit's security \
                 rebuild floor {floor_str} — rebuild in the account shell: {remedy} {pointer}"
            ));
        }
    }
    // EGL-487 backstop: UTC, date precision, strictly more than
    // `max_age` days.
    const MAX_AGE_DAYS: i64 = 30;
    let built_secs = days_since_unix_epoch(built.0, built.1, built.2) * 86_400;
    if now_utc_secs - built_secs > MAX_AGE_DAYS * 86_400 {
        return Some(format!(
            "  rebuild: {label} image built {built_str} is more than {MAX_AGE_DAYS} days old — \
             refresh it in the account shell: {remedy}, and check for a newer egresslock release \
             {pointer}"
        ));
    }
    None
}

/// The doctor's rc-neutral running-gateway advisory (EGL-547,
/// `running_gateway_advisory` parity, `egresslock:5366-5419`).
///
/// Compares each running `egresslock-gateway-<profile>` container's
/// image ID to the tagged image's ID. At most one `running gateway:`
/// line; `None` when no gateway runs, when every ID matches, or
/// when the caller skipped it. D10: an unreadable list, tagged ID,
/// or candidate inspect prints one `UNKNOWN` row and never a partial
/// profile list. Read-only: no conf load, no exec, no build/run/rm.
#[must_use]
pub fn check_running_gateway_advisory<B: RuntimeBackend>(
    backend: &B,
    tagged_image: &str,
    rebuild_first: bool,
    scope: &ScopePrefix,
) -> Option<String> {
    // D10: an unreadable list prints one UNKNOWN row, never a
    // partial profile list.
    let names = match backend.ps_names(false, None) {
        Ok(names) => names,
        Err(_) => {
            return Some(
                "running gateway: UNKNOWN — cannot compare to the built image (podman ps failed)"
                    .to_owned(),
            );
        }
    };
    let mut gw_names: Vec<String> = names
        .into_iter()
        .filter(|name| match name.strip_prefix("egresslock-gateway-") {
            // D9: a bare prefix is not a profile.
            Some(profile) => !profile.is_empty(),
            None => false,
        })
        .collect();
    if gw_names.is_empty() {
        return None;
    }
    // D9: bytewise-sorted profile list for a deterministic row; D10
    // reads candidates in the same order so the first inspect
    // failure is stable (LC_ALL=C sort parity — Rust's str ordering
    // is bytewise).
    gw_names.sort_unstable();

    // D10: a blank or `<no value>` tagged ID is unreadable.
    let tagged_id = match backend.image_inspect_format(tagged_image, "{{.Id}}") {
        Ok(id) if !id.trim().is_empty() && !id.starts_with("<no value>") => id,
        _ => {
            return Some(
                "running gateway: UNKNOWN — cannot compare to the built image (could not read \
                 the built image ID)"
                    .to_owned(),
            );
        }
    };

    let mut differing: Vec<&str> = Vec::new();
    for name in &gw_names {
        let cid = backend
            .inspect_format(name, "{{.Image}}")
            .ok()
            .filter(|cid| !cid.trim().is_empty() && !cid.starts_with("<no value>"));
        let cid = match cid {
            Some(cid) => cid,
            None => {
                return Some(format!(
                    "running gateway: UNKNOWN — cannot compare to the built image (could not \
                     inspect {name})"
                ));
            }
        };
        if cid != tagged_id {
            differing.push(name.strip_prefix("egresslock-gateway-").unwrap_or(name));
        }
    }
    if differing.is_empty() {
        return None;
    }

    let joined = differing.join(", ");
    let verb = if differing.len() == 1 { "runs" } else { "run" };
    let remedy = if rebuild_first {
        "rebuild first (above), then replace these profiles".to_owned()
    } else {
        format!(
            "replace only, once per listed profile: run {scope}egresslock ensure --replace-gateway \
             PROFILE"
        )
    };
    Some(format!(
        "running gateway: {joined} {verb} a different image — {remedy}"
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::backend::{CommandOutput, RuntimeError};
    use crate::mock::{MockBackend, MockOp, MockValue};
    use egl_model::net::{Port, ProfileSubnet, StrictIpv4};
    use egl_model::policy::{GatewayConfig, ProfileName};
    use std::str::FromStr;

    fn test_profile() -> ProfileConfig {
        // 10.10.0.0/24: gateway .1, anchor .254, gw static ip .10.
        let subnet = ProfileSubnet::from_str("10.10.0.0/24").unwrap();
        ProfileConfig::new(
            ProfileName::from_str("main").unwrap(),
            subnet,
            GatewayConfig {
                ip: StrictIpv4::from_str("10.10.0.10").unwrap(),
                port: Port::from_str("3128").unwrap(),
                allowlist_filename: "main-allowlist".to_owned(),
            },
        )
    }

    fn fast_poll() -> PollPolicy {
        PollPolicy {
            interval: Duration::ZERO,
            anchor_attempts: 3,
            gateway_attempts: 3,
        }
    }

    fn exec_stdout(body: &str) -> MockValue {
        MockValue::Output(CommandOutput {
            status_code: Some(0),
            stdout: body.as_bytes().to_vec(),
            stderr: Vec::new(),
        })
    }

    const CAPS_OK: &str = "CapEff:\t0000000000000000\nNoNewPrivs:\t1\n";

    #[test]
    fn poll_policy_production_matches_the_bash_budgets() {
        let poll = PollPolicy::production();
        assert_eq!(poll.interval, Duration::from_millis(500));
        assert_eq!(poll.anchor_attempts, 20);
        assert_eq!(poll.gateway_attempts, 120);
    }

    #[test]
    fn ensure_anchor_short_circuits_on_a_converged_hardened_anchor() {
        let mock = MockBackend::new();
        mock.set_op_responder(Box::new(|op| match op {
            MockOp::PsNames { .. } => {
                Some(MockValue::StrList(
                    vec!["egresslock-anchor-main".to_owned()],
                ))
            }
            MockOp::Exec { argv, .. } => {
                assert_eq!(argv, &["cat".to_owned(), "/proc/1/status".to_owned()]);
                Some(exec_stdout(CAPS_OK))
            }
            _ => None,
        }));
        let mut owned = Vec::new();
        let outcome = ensure_anchor(
            &mock,
            &test_profile(),
            "localhost/anchor:1",
            &fast_poll(),
            |name| owned.push(name.to_owned()),
            |_| {},
        )
        .unwrap();
        assert_eq!(outcome, ContainerEnsureOutcome::ReusedExisting);
        assert!(owned.is_empty(), "a reused anchor is never owned");
        assert!(mock
            .calls()
            .iter()
            .any(|c| c == "ps_names include_stopped=false timeout=none"));
        // No remove, no preflight, no run.
        assert!(!mock.calls().iter().any(|c| c.starts_with("rm_force")));
        assert!(!mock.calls().iter().any(|c| c.starts_with("image_exists")));
        assert!(!mock.calls().iter().any(|c| c.starts_with("run_detached")));
    }

    #[test]
    fn ensure_anchor_replaces_a_running_anchor_whose_live_caps_are_bad() {
        // EGL-206-D2b, pinned for EGL-681 F2: the converged
        // short-circuit requires MORE than "running" — a running
        // anchor whose live hardening is bad (or unreadable) falls
        // through to replacement instead of being blessed.
        let mock = MockBackend::new();
        let exec_counter = std::rc::Rc::new(std::cell::Cell::new(0u32));
        let exec_counter_clone = exec_counter.clone();
        mock.set_op_responder(Box::new(move |op| match op {
            // The anchor reports as running at EVERY ps poll.
            MockOp::PsNames { .. } => {
                Some(MockValue::StrList(
                    vec!["egresslock-anchor-main".to_owned()],
                ))
            }
            MockOp::RmForceRetry { .. } => Some(MockValue::Void),
            MockOp::ImageExists { .. } => Some(MockValue::Bool(true)),
            MockOp::ImageInspectFormat { .. } => Some(MockValue::Str(String::new())),
            MockOp::RunDetached { name, args } => {
                assert_eq!(name, "egresslock-anchor-main");
                assert_eq!(
                    args,
                    &[
                        "--network".to_owned(),
                        "egresslock-main".to_owned(),
                        "--ip".to_owned(),
                        "10.10.0.254".to_owned(),
                        "--cap-drop=all".to_owned(),
                        "--security-opt=no-new-privileges".to_owned(),
                        "--restart=always".to_owned(),
                        "localhost/anchor:1".to_owned(),
                        "sleep".to_owned(),
                        "86400".to_owned(),
                    ]
                );
                Some(MockValue::Str("id-1".to_owned()))
            }
            MockOp::Exec { .. } => {
                // Call 0 is the converged check: the RUNNING anchor's
                // live caps are bad, so reuse is refused. Call 1 is
                // the post-run assert on the replacement: healthy.
                let n = exec_counter_clone.get();
                exec_counter_clone.set(n + 1);
                Some(exec_stdout(if n == 0 {
                    "CapEff:\t0000000000000005\nNoNewPrivs:\t1\n"
                } else {
                    CAPS_OK
                }))
            }
            _ => None,
        }));
        let mut owned = Vec::new();
        let outcome = ensure_anchor(
            &mock,
            &test_profile(),
            "localhost/anchor:1",
            &fast_poll(),
            |name| owned.push(name.to_owned()),
            |_| {},
        )
        .unwrap();
        assert_eq!(outcome, ContainerEnsureOutcome::StartedNew);
        assert_eq!(owned, vec!["egresslock-anchor-main".to_owned()]);
        // The stale anchor was removed and a replacement run.
        assert!(mock
            .calls()
            .iter()
            .any(|c| c == "rm_force_retry egresslock-anchor-main"));
        assert!(mock
            .calls()
            .iter()
            .any(|c| c.starts_with("run_detached egresslock-anchor-main")));
    }

    #[test]
    fn ensure_anchor_replaces_a_bad_caps_anchor_with_pre_spawn_ownership() {
        // A bad-caps (or stopped) anchor is replaced: the new one
        // runs healthy, and ownership is registered before the run.
        let mock = MockBackend::new();
        let counter = std::rc::Rc::new(std::cell::Cell::new(0u32));
        let counter_clone = counter.clone();
        mock.set_op_responder(Box::new(move |op| match op {
            MockOp::PsNames { .. } => {
                let n = counter_clone.get();
                counter_clone.set(n + 1);
                // The converged check (call 0) says not running; the
                // post-run polls (calls 1+) say running.
                Some(MockValue::StrList(if n == 0 {
                    Vec::new()
                } else {
                    vec!["egresslock-anchor-main".to_owned()]
                }))
            }
            MockOp::RmForceRetry { .. } => Some(MockValue::Void),
            MockOp::ImageExists { .. } => Some(MockValue::Bool(true)),
            MockOp::ImageInspectFormat { .. } => Some(MockValue::Str(String::new())),
            MockOp::RunDetached { name, args } => {
                assert_eq!(name, "egresslock-anchor-main");
                assert_eq!(
                    args,
                    &[
                        "--network".to_owned(),
                        "egresslock-main".to_owned(),
                        "--ip".to_owned(),
                        "10.10.0.254".to_owned(),
                        "--cap-drop=all".to_owned(),
                        "--security-opt=no-new-privileges".to_owned(),
                        "--restart=always".to_owned(),
                        "localhost/anchor:1".to_owned(),
                        "sleep".to_owned(),
                        "86400".to_owned(),
                    ]
                );
                Some(MockValue::Str("id-1".to_owned()))
            }
            // The REPLACEMENT anchor is healthy.
            MockOp::Exec { .. } => Some(exec_stdout(CAPS_OK)),
            _ => None,
        }));
        let mut owned = Vec::new();
        let outcome = ensure_anchor(
            &mock,
            &test_profile(),
            "localhost/anchor:1",
            &fast_poll(),
            |name| owned.push(name.to_owned()),
            |_| {},
        )
        .unwrap();
        assert_eq!(outcome, ContainerEnsureOutcome::StartedNew);
        assert_eq!(owned, vec!["egresslock-anchor-main".to_owned()]);
        // EGL-217 R1: ownership is registered BEFORE run_detached —
        // proven by the recording order (ps/exec/rm happen after).
        let calls = mock.calls();
        let run_pos = calls
            .iter()
            .position(|c| c.starts_with("run_detached egresslock-anchor-main"))
            .expect("run recorded");
        assert!(calls[..run_pos]
            .iter()
            .any(|c| c.starts_with("rm_force_retry")));
        assert!(calls[..run_pos]
            .iter()
            .any(|c| c.starts_with("image_exists")));
        // The caps assert ran after the run.
        assert!(calls[run_pos + 1..]
            .iter()
            .any(|c| c.starts_with("exec egresslock-anchor-main cat /proc/1/status")));
    }

    #[test]
    fn ensure_anchor_times_out_when_the_container_never_runs() {
        let mock = MockBackend::new();
        mock.set_op_responder(Box::new(|op| match op {
            MockOp::PsNames { .. } => Some(MockValue::StrList(Vec::new())),
            MockOp::RmForceRetry { .. } => Some(MockValue::Void),
            MockOp::ImageExists { .. } => Some(MockValue::Bool(true)),
            MockOp::ImageInspectFormat { .. } => Some(MockValue::Str(String::new())),
            MockOp::RunDetached { .. } => Some(MockValue::Str("id-1".to_owned())),
            _ => None,
        }));
        let mut owned = Vec::new();
        let err = ensure_anchor(
            &mock,
            &test_profile(),
            "localhost/anchor:1",
            &fast_poll(),
            |name| owned.push(name.to_owned()),
            |_| {},
        )
        .unwrap_err();
        assert_eq!(
            err.to_string(),
            "anchor container 'egresslock-anchor-main' did not reach running state"
        );
        // The failed run's name stays owned for the unwind guard.
        assert_eq!(owned, vec!["egresslock-anchor-main".to_owned()]);
    }

    #[test]
    fn ensure_anchor_removes_a_bad_hardening_start_and_fails_named() {
        // The REPLACED anchor also comes up with bad hardening:
        // EGL-208 removes it before the named failure returns.
        let mock = MockBackend::new();
        let counter = std::rc::Rc::new(std::cell::Cell::new(0u32));
        let counter_clone = counter.clone();
        mock.set_op_responder(Box::new(move |op| match op {
            MockOp::PsNames { .. } => {
                let n = counter_clone.get();
                counter_clone.set(n + 1);
                // The converged check (call 0) says not running; the
                // post-run polls (calls 1+) say running.
                Some(MockValue::StrList(if n == 0 {
                    Vec::new()
                } else {
                    vec!["egresslock-anchor-main".to_owned()]
                }))
            }
            MockOp::RmForceRetry { .. } => Some(MockValue::Void),
            MockOp::ImageExists { .. } => Some(MockValue::Bool(true)),
            MockOp::ImageInspectFormat { .. } => Some(MockValue::Str(String::new())),
            MockOp::RunDetached { .. } => Some(MockValue::Str("id-1".to_owned())),
            MockOp::Exec { .. } => Some(exec_stdout("CapEff:\t0000000000000005\nNoNewPrivs:\t1\n")),
            MockOp::RmForce { .. } => Some(MockValue::Void),
            _ => None,
        }));
        let mut owned = Vec::new();
        let err = ensure_anchor(
            &mock,
            &test_profile(),
            "localhost/anchor:1",
            &fast_poll(),
            |name| owned.push(name.to_owned()),
            |_| {},
        )
        .unwrap_err();
        match err {
            ContainerLifecycleError::Hardening(inner) => {
                assert_eq!(
                    inner.to_string(),
                    "anchor container 'egresslock-anchor-main' CapEff is '0000000000000005' \
                     (expected all-zero) — the launch-time --cap-drop=all did not take effect \
                     (CVE-2026-94603 flag-discard class); replace the container/image; removed \
                     container 'egresslock-anchor-main' (rm -f)"
                );
            }
            other => panic!("expected Hardening, got {other:?}"),
        }
        assert_eq!(owned, vec!["egresslock-anchor-main".to_owned()]);
        assert!(mock
            .calls()
            .iter()
            .any(|c| c == "rm_force egresslock-anchor-main"));
    }

    #[test]
    fn ensure_anchor_announces_the_start_before_the_caps_assertion() {
        // EGL-705 D3: the `started anchor <name>` notice fires the
        // moment the run is accepted, BEFORE the wait/caps assertion —
        // a start that fails its live-hardening check still announced
        // itself, exactly as the frozen `:2355` order.
        let mock = MockBackend::new();
        let events = std::rc::Rc::new(std::cell::RefCell::new(Vec::<String>::new()));
        let events_for_responder = events.clone();
        let counter = std::rc::Rc::new(std::cell::Cell::new(0u32));
        let counter_clone = counter.clone();
        mock.set_op_responder(Box::new(move |op| match op {
            MockOp::PsNames { .. } => {
                let n = counter_clone.get();
                counter_clone.set(n + 1);
                // The converged check (call 0) says not running; the
                // post-run polls (calls 1+) say running.
                Some(MockValue::StrList(if n == 0 {
                    Vec::new()
                } else {
                    vec!["egresslock-anchor-main".to_owned()]
                }))
            }
            MockOp::RmForceRetry { .. } => Some(MockValue::Void),
            MockOp::ImageExists { .. } => Some(MockValue::Bool(true)),
            MockOp::ImageInspectFormat { .. } => Some(MockValue::Str(String::new())),
            MockOp::RunDetached { .. } => Some(MockValue::Str("id-1".to_owned())),
            MockOp::Exec { .. } => Some(exec_stdout("CapEff:\t0000000000000005\nNoNewPrivs:\t1\n")),
            MockOp::RmForce { .. } => {
                events_for_responder
                    .borrow_mut()
                    .push("rm_force".to_owned());
                Some(MockValue::Void)
            }
            _ => None,
        }));
        let mut notices = Vec::new();
        let events_for_notice = events.clone();
        let err = ensure_anchor(
            &mock,
            &test_profile(),
            "localhost/anchor:1",
            &fast_poll(),
            |_| {},
            |notice| {
                events_for_notice.borrow_mut().push("notice".to_owned());
                notices.push(notice.to_owned());
            },
        )
        .unwrap_err();
        assert!(matches!(err, ContainerLifecycleError::Hardening(_)));
        assert_eq!(notices, ["started anchor egresslock-anchor-main"]);
        // The notice precedes the caps-failure removal.
        assert_eq!(
            *events.borrow(),
            ["notice".to_owned(), "rm_force".to_owned()]
        );
    }

    #[test]
    fn ensure_anchor_names_a_failed_run_and_stays_owned() {
        let mock = MockBackend::new();
        mock.set_op_responder(Box::new(|op| match op {
            MockOp::PsNames { .. } => Some(MockValue::StrList(Vec::new())),
            MockOp::RmForceRetry { .. } => Some(MockValue::Void),
            MockOp::ImageExists { .. } => Some(MockValue::Bool(true)),
            MockOp::ImageInspectFormat { .. } => Some(MockValue::Str(String::new())),
            MockOp::RunDetached { .. } => Some(MockValue::Err(RuntimeError::CommandFailed {
                command: "podman run".to_owned(),
                status_code: Some(125),
                stderr: "name already in use".to_owned(),
            })),
            _ => None,
        }));
        let mut owned = Vec::new();
        let err = ensure_anchor(
            &mock,
            &test_profile(),
            "localhost/anchor:1",
            &fast_poll(),
            |name| owned.push(name.to_owned()),
            |_| {},
        )
        .unwrap_err();
        assert_eq!(
            err.to_string(),
            "starting the anchor container 'egresslock-anchor-main' failed: name already in use"
        );
        // ARC-5 partial storage: the name was registered owned even
        // though the run failed — the unwind guard must sweep it.
        assert_eq!(owned, vec!["egresslock-anchor-main".to_owned()]);
    }

    #[test]
    fn ensure_anchor_refuses_a_checkpoint_annotated_anchor_image() {
        let mock = MockBackend::new();
        mock.set_op_responder(Box::new(|op| match op {
            MockOp::PsNames { .. } => Some(MockValue::StrList(Vec::new())),
            MockOp::RmForceRetry { .. } => Some(MockValue::Void),
            MockOp::ImageExists { .. } => Some(MockValue::Bool(true)),
            MockOp::ImageInspectFormat { .. } => Some(MockValue::Str("criu".to_owned())),
            _ => None,
        }));
        let mut owned = Vec::new();
        let err = ensure_anchor(
            &mock,
            &test_profile(),
            "localhost/anchor:1",
            &fast_poll(),
            |name| owned.push(name.to_owned()),
            |_| {},
        )
        .unwrap_err();
        assert!(
            err.to_string().contains(
                "anchor image image 'localhost/anchor:1' carries the container-checkpoint annotation"
            ),
            "checkpoint refusal wording: {err}"
        );
        // The refusal is preventative: nothing was spawned or owned.
        assert!(owned.is_empty());
        assert!(!mock.calls().iter().any(|c| c.starts_with("run_detached")));
    }

    fn batch_ok_backend() -> MockBackend {
        let mock = MockBackend::new();
        mock.set_op_responder(Box::new(|op| match op {
            MockOp::Exec { argv, .. } => {
                if argv.iter().any(|a| a.contains("EGL-515 batch v1")) {
                    return Some(exec_stdout("probe\t0\t\ncaps\t0\t0000000000000000 1\n"));
                }
                if argv.iter().any(|a| a.contains("/dev/tcp/127.0.0.1/3128")) {
                    return Some(exec_stdout(""));
                }
                Some(exec_stdout(CAPS_OK))
            }
            _ => None,
        }));
        mock
    }

    #[test]
    fn ensure_gateway_short_circuits_on_health_caps_and_mac() {
        let mock = batch_ok_backend();
        let profile = test_profile();
        let want_mac = gw_mac(&profile.name, profile.gateway.ip).to_string();
        mock.set_op_responder(Box::new(move |op| match op {
            MockOp::Exec { argv, .. } => {
                if argv.iter().any(|a| a.contains("EGL-515 batch v1")) {
                    return Some(exec_stdout("probe\t0\t\ncaps\t0\t0000000000000000 1\n"));
                }
                Some(exec_stdout(CAPS_OK))
            }
            MockOp::InspectFormat { container, format } => {
                assert_eq!(container, "egresslock-gateway-main");
                assert_eq!(
                    format,
                    "{{(index .NetworkSettings.Networks \"egresslock-main\").MacAddress}}"
                );
                Some(MockValue::Str(want_mac.clone()))
            }
            _ => None,
        }));
        let mut owned = Vec::new();
        let mut notices = Vec::new();
        let outcome = ensure_gateway(
            &mock,
            &profile,
            "localhost/egresslock-gateway:latest",
            false,
            &fast_poll(),
            |name| owned.push(name.to_owned()),
            |notice| notices.push(notice.to_owned()),
        )
        .unwrap();
        assert_eq!(outcome, ContainerEnsureOutcome::ReusedExisting);
        assert!(notices.is_empty());
        assert!(owned.is_empty(), "a converged gateway is never owned");
        // The one-window batch: probe P 3128 + caps C — no separate
        // rm/run/inspect beyond the MAC read.
        assert!(mock
            .calls()
            .iter()
            .any(|c| c.contains("egl515-batch probe P 3128 caps C /proc/1/status")));
        assert!(!mock.calls().iter().any(|c| c.starts_with("run_detached")));
        assert!(
            !mock.calls().iter().any(|c| c.starts_with("stop ")),
            "a converged gateway is never stopped"
        );
    }

    #[test]
    fn ensure_gateway_replaces_on_mac_drift_with_the_pinned_mac() {
        // EGL-123-D3: a healthy gateway whose live MAC drifted falls
        // through to replacement, and the replacement runs with the
        // kit-derived MAC.
        let mock = MockBackend::new();
        let profile = test_profile();
        let want_mac = gw_mac(&profile.name, profile.gateway.ip).to_string();
        let want_mac_clone = want_mac.clone();
        mock.set_op_responder(Box::new(move |op| match op {
            MockOp::Exec { argv, .. } => {
                if argv.iter().any(|a| a.contains("EGL-515 batch v1")) {
                    return Some(exec_stdout("probe\t0\t\ncaps\t0\t0000000000000000 1\n"));
                }
                if argv.iter().any(|a| a.contains("/dev/tcp/")) {
                    return Some(exec_stdout(""));
                }
                Some(exec_stdout(CAPS_OK))
            }
            MockOp::InspectFormat { .. } => {
                // The live MAC is a random pre-upgrade one.
                Some(MockValue::Str("02:11:22:33:44:55".to_owned()))
            }
            MockOp::RmForceRetry { .. } => Some(MockValue::Void),
            MockOp::ImageExists { .. } => Some(MockValue::Bool(true)),
            MockOp::ImageInspectFormat { .. } => Some(MockValue::Str(String::new())),
            MockOp::RunDetached { name, args } => {
                assert_eq!(name, "egresslock-gateway-main");
                assert_eq!(args[4], "--mac-address");
                assert_eq!(args[5], want_mac_clone);
                Some(MockValue::Str("id-1".to_owned()))
            }
            MockOp::PsNames { .. } => Some(MockValue::StrList(vec![
                "egresslock-gateway-main".to_owned()
            ])),
            _ => None,
        }));
        let mut owned = Vec::new();
        let mut notices = Vec::new();
        let outcome = ensure_gateway(
            &mock,
            &profile,
            "localhost/egresslock-gateway:latest",
            false,
            &fast_poll(),
            |name| owned.push(name.to_owned()),
            |notice| notices.push(notice.to_owned()),
        )
        .unwrap();
        assert_eq!(outcome, ContainerEnsureOutcome::StartedNew);
        assert!(notices.is_empty(), "no replace notice without the flag");
        assert_eq!(owned, vec!["egresslock-gateway-main".to_owned()]);
        // The full pinned argv, in Bash's exact order.
        assert!(mock.calls().iter().any(|c| c.contains(&format!(
            "run_detached egresslock-gateway-main --network egresslock-main --ip 10.10.0.10 \
             --mac-address {want_mac} --restart=always --cap-drop=all \
             --security-opt=no-new-privileges localhost/egresslock-gateway:latest"
        ))));
        // EGL-779: the non-flag recovery path keeps its bare rm -f — a
        // stop there would break the EGL-389/EGL-553 failed-removal
        // contract (the old gateway must stay running).
        assert!(
            !mock.calls().iter().any(|c| c.starts_with("stop ")),
            "the non-flag recovery path must not stop the old gateway"
        );
    }

    #[test]
    fn ensure_gateway_replaces_on_bad_caps_even_when_probe_answers() {
        // EGL-206-D2b: the converged predicate is caps-aware.
        let mock = MockBackend::new();
        mock.set_op_responder(Box::new(|op| match op {
            MockOp::Exec { argv, .. } => {
                if argv.iter().any(|a| a.contains("EGL-515 batch v1")) {
                    return Some(exec_stdout("probe\t0\t\ncaps\t0\t0000000000000005 1\n"));
                }
                if argv.iter().any(|a| a.contains("/dev/tcp/")) {
                    return Some(exec_stdout(""));
                }
                Some(exec_stdout(CAPS_OK))
            }
            MockOp::RmForceRetry { .. } => Some(MockValue::Void),
            MockOp::ImageExists { .. } => Some(MockValue::Bool(true)),
            MockOp::ImageInspectFormat { .. } => Some(MockValue::Str(String::new())),
            MockOp::RunDetached { .. } => Some(MockValue::Str("id-1".to_owned())),
            MockOp::PsNames { .. } => Some(MockValue::StrList(vec![
                "egresslock-gateway-main".to_owned()
            ])),
            _ => None,
        }));
        let mut owned = Vec::new();
        let outcome = ensure_gateway(
            &mock,
            &test_profile(),
            "localhost/egresslock-gateway:latest",
            false,
            &fast_poll(),
            |name| owned.push(name.to_owned()),
            |_| {},
        )
        .unwrap();
        assert_eq!(outcome, ContainerEnsureOutcome::StartedNew);
        assert_eq!(owned, vec!["egresslock-gateway-main".to_owned()]);
    }

    #[test]
    fn gateway_health_requires_live_caps_even_when_the_probe_answers() {
        use crate::mock::{MockBackend, MockOp};

        // N7: the TCP probe answering is not enough — the converged
        // predicate also requires CapEff all-zero / NoNewPrivs 1.
        let mock = MockBackend::new();
        mock.set_op_responder(Box::new(|op| match op {
            MockOp::Exec { argv, .. } if argv.iter().any(|a| a.contains("EGL-515 batch v1")) => {
                Some(exec_stdout("probe\t0\t\ncaps\t0\t0000000000000005 1\n"))
            }
            _ => None,
        }));
        assert!(!gw_gateway_health_ok(
            &mock,
            "egresslock-gateway-main",
            3128
        ));

        // Positive control: the same probe with clean caps is healthy.
        let mock = MockBackend::new();
        mock.set_op_responder(Box::new(|op| match op {
            MockOp::Exec { argv, .. } if argv.iter().any(|a| a.contains("EGL-515 batch v1")) => {
                Some(exec_stdout("probe\t0\t\ncaps\t0\t0000000000000000 1\n"))
            }
            _ => None,
        }));
        assert!(gw_gateway_health_ok(&mock, "egresslock-gateway-main", 3128));
    }

    #[test]
    fn replace_gateway_preflights_before_any_removal() {
        // R3: a missing image dies with the running gateway intact —
        // zero rm_force calls.
        let mock = MockBackend::new();
        mock.set_op_responder(Box::new(|op| match op {
            MockOp::ImageExists { image } => {
                assert_eq!(image, "localhost/egresslock-gateway:latest");
                Some(MockValue::Bool(false))
            }
            _ => None,
        }));
        let mut owned = Vec::new();
        let err = ensure_gateway(
            &mock,
            &test_profile(),
            "localhost/egresslock-gateway:latest",
            true,
            &fast_poll(),
            |name| owned.push(name.to_owned()),
            |_| {},
        )
        .unwrap_err();
        assert_eq!(
            err.to_string(),
            "gateway image localhost/egresslock-gateway:latest not found; build it: egresslock \
             build-gateway"
        );
        assert!(owned.is_empty());
        assert!(!mock
            .calls()
            .iter()
            .any(|c| c.starts_with("rm_force") || c.starts_with("run_detached")));

        // A checkpoint-annotated image is equally preventative.
        let mock = MockBackend::new();
        mock.set_op_responder(Box::new(|op| match op {
            MockOp::ImageExists { .. } => Some(MockValue::Bool(true)),
            MockOp::ImageInspectFormat { format, .. } => {
                assert!(format.contains("checkpoint.runtime.name"));
                Some(MockValue::Str("criu-runtime".to_owned()))
            }
            _ => None,
        }));
        let err = ensure_gateway(
            &mock,
            &test_profile(),
            "localhost/egresslock-gateway:latest",
            true,
            &fast_poll(),
            |_| {},
            |_| {},
        )
        .unwrap_err();
        assert!(err
            .to_string()
            .contains("carries the container-checkpoint annotation"));
        assert!(!mock
            .calls()
            .iter()
            .any(|c| c.starts_with("rm_force") || c.starts_with("run_detached")));
    }

    #[test]
    fn replace_gateway_emits_the_notice_and_replaces() {
        let mock = MockBackend::new();
        let profile = test_profile();
        let want_mac = gw_mac(&profile.name, profile.gateway.ip).to_string();
        let want_mac_clone = want_mac.clone();
        mock.set_op_responder(Box::new(move |op| match op {
            MockOp::Exec { argv, .. } => {
                if argv.iter().any(|a| a.contains("EGL-515 batch v1")) {
                    return Some(exec_stdout("probe\t0\t\ncaps\t0\t0000000000000000 1\n"));
                }
                if argv.iter().any(|a| a.contains("/dev/tcp/")) {
                    return Some(exec_stdout(""));
                }
                Some(exec_stdout(CAPS_OK))
            }
            MockOp::InspectFormat { .. } => {
                // The converged check is skipped on the flag path, so
                // this arm only serves if something reads the MAC.
                Some(MockValue::Str(want_mac_clone.clone()))
            }
            MockOp::RmForceRetry { .. } => Some(MockValue::Void),
            MockOp::ImageExists { .. } => Some(MockValue::Bool(true)),
            MockOp::ImageInspectFormat { .. } => Some(MockValue::Str(String::new())),
            MockOp::RunDetached { .. } => Some(MockValue::Str("id-1".to_owned())),
            MockOp::PsNames { .. } => Some(MockValue::StrList(vec![
                "egresslock-gateway-main".to_owned()
            ])),
            _ => None,
        }));
        let mut owned = Vec::new();
        let mut notices = Vec::new();
        let outcome = ensure_gateway(
            &mock,
            &profile,
            "localhost/egresslock-gateway:latest",
            true,
            &fast_poll(),
            |name| owned.push(name.to_owned()),
            |notice| notices.push(notice.to_owned()),
        )
        .unwrap();
        assert_eq!(outcome, ContainerEnsureOutcome::StartedNew);
        assert_eq!(
            notices,
            vec![
                "gateway 'egresslock-gateway-main' --replace-gateway — replacing the running \
                 container (profile sessions will drop)"
                    .to_owned()
            ]
        );
        assert_eq!(owned, vec!["egresslock-gateway-main".to_owned()]);
    }

    #[test]
    fn replace_gateway_stops_before_rm_and_tolerates_a_stop_error() {
        // EGL-779 D2: the replace path stops the old gateway (bounded,
        // 5 s grace) after the notice and before the first rm; a stop
        // error is best-effort and the replacement still converges.
        let mock = MockBackend::new();
        let profile = test_profile();
        let want_mac = gw_mac(&profile.name, profile.gateway.ip).to_string();
        let want_mac_clone = want_mac.clone();
        mock.set_op_responder(Box::new(move |op| match op {
            MockOp::Stop { .. } => Some(MockValue::Err(RuntimeError::CommandFailed {
                command: "podman stop".to_owned(),
                status_code: Some(1),
                stderr: "simulated stop failure".to_owned(),
            })),
            MockOp::Exec { argv, .. } => {
                if argv.iter().any(|a| a.contains("EGL-515 batch v1")) {
                    return Some(exec_stdout("probe\t0\t\ncaps\t0\t0000000000000000 1\n"));
                }
                if argv.iter().any(|a| a.contains("/dev/tcp/")) {
                    return Some(exec_stdout(""));
                }
                Some(exec_stdout(CAPS_OK))
            }
            MockOp::InspectFormat { .. } => Some(MockValue::Str(want_mac_clone.clone())),
            MockOp::RmForceRetry { .. } => Some(MockValue::Void),
            MockOp::ImageExists { .. } => Some(MockValue::Bool(true)),
            MockOp::ImageInspectFormat { .. } => Some(MockValue::Str(String::new())),
            MockOp::RunDetached { .. } => Some(MockValue::Str("id-1".to_owned())),
            MockOp::PsNames { .. } => Some(MockValue::StrList(vec![
                "egresslock-gateway-main".to_owned()
            ])),
            _ => None,
        }));
        let mut notices = Vec::new();
        let mut notice_calls_at = 0usize;
        let outcome = ensure_gateway(
            &mock,
            &profile,
            "localhost/egresslock-gateway:latest",
            true,
            &fast_poll(),
            |_| {},
            |notice| {
                notices.push(notice.to_owned());
                notice_calls_at = mock.calls().len();
            },
        )
        .unwrap();
        assert_eq!(outcome, ContainerEnsureOutcome::StartedNew);
        assert_eq!(notices.len(), 1);
        let calls = mock.calls();
        let stop_index = calls
            .iter()
            .position(|c| c.starts_with("stop "))
            .expect("stop recorded");
        let rm_index = calls
            .iter()
            .position(|c| c.starts_with("rm_force_retry "))
            .expect("rm_force_retry recorded");
        assert_eq!(calls[stop_index], "stop egresslock-gateway-main grace=5");
        assert!(
            notice_calls_at <= stop_index,
            "notice must precede the stop"
        );
        assert!(stop_index < rm_index, "stop must precede rm_force_retry");
        // The stop error did not abort the replacement.
        assert!(calls
            .iter()
            .any(|c| c.starts_with("run_detached egresslock-gateway-main")));
    }

    #[test]
    fn a_failed_gateway_start_names_the_static_ip_conflict_and_keeps_the_anchor() {
        let mock = MockBackend::new();
        mock.set_op_responder(Box::new(|op| match op {
            MockOp::Exec { argv, .. } => {
                if argv.iter().any(|a| a.contains("EGL-515 batch v1")) {
                    return Some(exec_stdout("probe\t0\t\ncaps\t0\t0000000000000000 1\n"));
                }
                Some(exec_stdout(CAPS_OK))
            }
            MockOp::RmForceRetry { .. } => Some(MockValue::Void),
            MockOp::ImageExists { .. } => Some(MockValue::Bool(true)),
            MockOp::ImageInspectFormat { .. } => Some(MockValue::Str(String::new())),
            MockOp::RunDetached { .. } => Some(MockValue::Err(RuntimeError::CommandFailed {
                command: "podman run".to_owned(),
                status_code: Some(125),
                stderr: "IPAM error: address already in use".to_owned(),
            })),
            _ => None,
        }));
        let mut owned = Vec::new();
        let err = ensure_gateway(
            &mock,
            &test_profile(),
            "localhost/egresslock-gateway:latest",
            false,
            &fast_poll(),
            |name| owned.push(name.to_owned()),
            |_| {},
        )
        .unwrap_err();
        assert_eq!(
            err.to_string(),
            "gateway start failed (static IP 10.10.0.10 conflict?): IPAM error: address \
             already in use"
        );
        // EGL-223-D9: the anchor holder is a different container and
        // is never touched here.
        assert_eq!(owned, vec!["egresslock-gateway-main".to_owned()]);
        assert!(!mock.calls().iter().any(|c| c.contains("anchor")));
    }

    #[test]
    fn a_never_healthy_gateway_times_out_named() {
        let mock = MockBackend::new();
        mock.set_op_responder(Box::new(|op| match op {
            MockOp::Exec { argv, .. } => {
                if argv.iter().any(|a| a.contains("EGL-515 batch v1")) {
                    return Some(exec_stdout("probe\t0\t\ncaps\t0\t0000000000000000 1\n"));
                }
                // The direct probe exec never succeeds.
                Some(MockValue::Output(CommandOutput {
                    status_code: Some(1),
                    stdout: Vec::new(),
                    stderr: Vec::new(),
                }))
            }
            MockOp::RmForceRetry { .. } => Some(MockValue::Void),
            MockOp::ImageExists { .. } => Some(MockValue::Bool(true)),
            MockOp::ImageInspectFormat { .. } => Some(MockValue::Str(String::new())),
            MockOp::RunDetached { .. } => Some(MockValue::Str("id-1".to_owned())),
            MockOp::PsNames { .. } => Some(MockValue::StrList(vec![
                "egresslock-gateway-main".to_owned()
            ])),
            _ => None,
        }));
        let err = ensure_gateway(
            &mock,
            &test_profile(),
            "localhost/egresslock-gateway:latest",
            false,
            &fast_poll(),
            |_| {},
            |_| {},
        )
        .unwrap_err();
        assert_eq!(
            err.to_string(),
            "gateway container 'egresslock-gateway-main' did not become healthy (proxy not \
             answering on 3128)"
        );
    }

    #[test]
    fn replace_gateway_notice_fires_before_rm_even_when_health_wait_fails() {
        // EGL-681 F1: the replace notice is a pre-removal stderr event,
        // not a return value — a gateway that never becomes healthy
        // still leaves the operator knowing their running container
        // was replaced (a die() after the rm must not swallow it).
        let mock = MockBackend::new();
        mock.set_op_responder(Box::new(|op| match op {
            MockOp::Exec { argv, .. } => {
                if argv.iter().any(|a| a.contains("EGL-515 batch v1")) {
                    return Some(exec_stdout("probe\t0\t\ncaps\t0\t0000000000000000 1\n"));
                }
                // The direct probe exec never succeeds.
                Some(MockValue::Output(CommandOutput {
                    status_code: Some(1),
                    stdout: Vec::new(),
                    stderr: Vec::new(),
                }))
            }
            MockOp::RmForceRetry { .. } => Some(MockValue::Void),
            MockOp::ImageExists { .. } => Some(MockValue::Bool(true)),
            MockOp::ImageInspectFormat { .. } => Some(MockValue::Str(String::new())),
            MockOp::RunDetached { .. } => Some(MockValue::Str("id-1".to_owned())),
            MockOp::PsNames { .. } => Some(MockValue::StrList(vec![
                "egresslock-gateway-main".to_owned()
            ])),
            _ => None,
        }));
        let mut owned = Vec::new();
        let mut notices = Vec::new();
        let mut notice_calls_at = 0usize;
        let err = ensure_gateway(
            &mock,
            &test_profile(),
            "localhost/egresslock-gateway:latest",
            true,
            &fast_poll(),
            |name| owned.push(name.to_owned()),
            |notice| {
                notices.push(notice.to_owned());
                notice_calls_at = mock.calls().len();
            },
        )
        .unwrap_err();
        assert_eq!(
            err.to_string(),
            "gateway container 'egresslock-gateway-main' did not become healthy (proxy not \
             answering on 3128)"
        );
        assert_eq!(
            notices,
            vec![
                "gateway 'egresslock-gateway-main' --replace-gateway — replacing the running \
                 container (profile sessions will drop)"
                    .to_owned()
            ]
        );
        assert_eq!(owned, vec!["egresslock-gateway-main".to_owned()]);
        // The notice reached the operator BEFORE the old container was
        // removed: at notice time the rm_force had not been issued yet
        // (the call log had not reached the rm entry).
        let rm_index = mock
            .calls()
            .iter()
            .position(|c| c.starts_with("rm_force"))
            .expect("rm_force recorded");
        assert!(
            notice_calls_at <= rm_index,
            "notice must precede rm_force_retry"
        );
    }

    #[test]
    fn the_recovery_path_refuses_a_missing_local_image() {
        // !replace_gateway: the rm happened, ownership was marked,
        // and the exists check dies — nothing was spawned.
        let mock = MockBackend::new();
        mock.set_op_responder(Box::new(|op| match op {
            MockOp::Exec { argv, .. } => {
                if argv.iter().any(|a| a.contains("EGL-515 batch v1")) {
                    return Some(exec_stdout("probe\t1\t\ncaps\t2\t\n"));
                }
                Some(exec_stdout(CAPS_OK))
            }
            MockOp::RmForceRetry { .. } => Some(MockValue::Void),
            MockOp::ImageExists { .. } => Some(MockValue::Bool(false)),
            _ => None,
        }));
        let mut owned = Vec::new();
        let err = ensure_gateway(
            &mock,
            &test_profile(),
            "localhost/egresslock-gateway:latest",
            false,
            &fast_poll(),
            |name| owned.push(name.to_owned()),
            |_| {},
        )
        .unwrap_err();
        assert_eq!(
            err.to_string(),
            "gateway image localhost/egresslock-gateway:latest not found; build it: egresslock \
             build-gateway"
        );
        assert_eq!(owned, vec!["egresslock-gateway-main".to_owned()]);
        assert!(!mock.calls().iter().any(|c| c.starts_with("run_detached")));
    }

    #[test]
    fn parse_iso_date_utc_validates_the_real_calendar() {
        assert_eq!(parse_iso_date_utc("2024-02-29"), Some((2024, 2, 29)));
        assert_eq!(parse_iso_date_utc("2000-02-29"), Some((2000, 2, 29)));
        assert_eq!(parse_iso_date_utc("2026-02-29"), None, "2026 is not leap");
        assert_eq!(parse_iso_date_utc("2023-02-29"), None);
        assert_eq!(parse_iso_date_utc("1900-02-29"), None, "1900 is not leap");
        assert_eq!(parse_iso_date_utc("2026-11-30"), Some((2026, 11, 30)));
        assert_eq!(parse_iso_date_utc("2026-04-31"), None, "April has 30 days");
        assert_eq!(parse_iso_date_utc("2026-13-01"), None);
        assert_eq!(parse_iso_date_utc("2026-00-10"), None);
        assert_eq!(parse_iso_date_utc("2026-01-00"), None);
        assert_eq!(parse_iso_date_utc("2026-1-1"), None, "zero-padded only");
        assert_eq!(parse_iso_date_utc("26-01-01"), None);
        assert_eq!(parse_iso_date_utc("2026-01-01T00:00:00Z"), None);
        assert_eq!(parse_iso_date_utc(""), None);
        assert_eq!(parse_iso_date_utc("0000-01-01"), Some((0, 1, 1)));
    }

    #[test]
    fn days_since_epoch_matches_known_values() {
        assert_eq!(days_since_unix_epoch(1970, 1, 1), 0);
        assert_eq!(days_since_unix_epoch(1970, 1, 2), 1);
        assert_eq!(days_since_unix_epoch(1969, 12, 31), -1);
        assert_eq!(days_since_unix_epoch(2024, 2, 29), 19_782);
        assert_eq!(days_since_unix_epoch(2026, 11, 30), 20_787);
        // Round-trips through the parse.
        let (y, m, d) = parse_iso_date_utc("2026-11-30").unwrap();
        assert_eq!(days_since_unix_epoch(y, m, d), 20_787);
    }

    #[test]
    fn read_security_floor_date_skips_comments_and_blanks() {
        let dir = std::env::temp_dir().join("egl681-floor-tests");
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("SECURITY_FLOOR");

        std::fs::write(
            &path,
            "# maintained by the release checklist\n\n  2026-06-01  \n",
        )
        .unwrap();
        assert_eq!(read_security_floor_date(&path), Some((2026, 6, 1)));

        // A `#` comment on the same line as the date.
        std::fs::write(&path, "2026-06-01 # mid-year floor\n").unwrap();
        assert_eq!(read_security_floor_date(&path), Some((2026, 6, 1)));

        // The first content line decides; later dates do not matter.
        std::fs::write(&path, "\nnot-a-date\n2026-06-01\n").unwrap();
        assert_eq!(read_security_floor_date(&path), None);

        // An invalid calendar date is no floor (never a guess).
        std::fs::write(&path, "2026-02-30\n").unwrap();
        assert_eq!(read_security_floor_date(&path), None);

        // Missing file / directory: no floor.
        assert_eq!(read_security_floor_date(&dir.join("absent")), None);
    }

    fn write_floor(dir: &std::path::PathBuf, date: &str) -> std::path::PathBuf {
        std::fs::create_dir_all(dir).unwrap();
        let path = dir.join("SECURITY_FLOOR");
        std::fs::write(&path, format!("{date}\n")).unwrap();
        path
    }

    fn rebuild_probe(created: &str, base: Option<&str>, pin: Option<&str>) -> GatewayImageProbe {
        GatewayImageProbe {
            present: true,
            containerfile_pin: pin.map(str::to_owned),
            image_base_digest: base.map(str::to_owned),
            image_created: Some(created.to_owned()),
        }
    }

    #[test]
    fn rebuild_notice_floor_wins_then_age_backstop() {
        let dir = std::env::temp_dir().join("egl681-notice-tests");
        let _ = std::fs::remove_dir_all(&dir);

        // The base label must equal the deployed pin, else no line.
        let floor = write_floor(&dir, "2026-06-01");
        assert_eq!(
            evaluate_image_rebuild_notice(
                &rebuild_probe(
                    "2026-01-02T03:04:05Z",
                    Some("sha256:abc"),
                    Some("sha256:other")
                ),
                "gateway",
                &floor,
                0,
                "podman build",
                "docs/setup/gateway.md",
            ),
            None,
            "base != pin: no rebuild line"
        );

        // A build older than the floor names the floor.
        let notice = evaluate_image_rebuild_notice(
            &rebuild_probe(
                "2026-01-02T03:04:05Z",
                Some("sha256:abc"),
                Some("sha256:abc"),
            ),
            "gateway",
            &floor,
            0,
            "egresslock build-gateway",
            "(docs/setup/gateway-image.md)",
        )
        .unwrap();
        assert_eq!(
            notice,
            "  rebuild: gateway image built 2026-01-02 is older than the kit's security rebuild \
             floor 2026-06-01 — rebuild in the account shell: egresslock build-gateway \
             (docs/setup/gateway-image.md)"
        );

        // No floor on file: the 30-day backstop decides. 2026-11-30
        // minus 40 days is older than 30.
        let absent_floor = dir.join("no-such-floor");
        let now = days_since_unix_epoch(2026, 11, 30) * 86_400;
        let notice = evaluate_image_rebuild_notice(
            &rebuild_probe(
                "2026-10-15T00:00:00Z",
                Some("sha256:abc"),
                Some("sha256:abc"),
            ),
            "gateway",
            &absent_floor,
            now,
            "egresslock build-gateway",
            "(docs/setup/gateway-image.md)",
        )
        .unwrap();
        assert_eq!(
            notice,
            "  rebuild: gateway image built 2026-10-15 is more than 30 days old — refresh it in \
             the account shell: egresslock build-gateway, and check for a newer egresslock \
             release (docs/setup/gateway-image.md)"
        );
        // A fresh build (2 days old) stays silent.
        assert_eq!(
            evaluate_image_rebuild_notice(
                &rebuild_probe(
                    "2026-11-28T00:00:00Z",
                    Some("sha256:abc"),
                    Some("sha256:abc")
                ),
                "gateway",
                &absent_floor,
                now,
                "egresslock build-gateway",
                "(docs/setup/gateway-image.md)",
            ),
            None
        );
        // Exactly 30 days is not "more than 30".
        assert_eq!(
            evaluate_image_rebuild_notice(
                &rebuild_probe(
                    "2026-10-31T00:00:00Z",
                    Some("sha256:abc"),
                    Some("sha256:abc")
                ),
                "gateway",
                &absent_floor,
                now,
                "egresslock build-gateway",
                "(docs/setup/gateway-image.md)",
            ),
            None
        );
        // A garbage created stamp stays silent.
        assert_eq!(
            evaluate_image_rebuild_notice(
                &rebuild_probe("not-a-date", Some("sha256:abc"), Some("sha256:abc")),
                "gateway",
                &absent_floor,
                now,
                "egresslock build-gateway",
                "(docs/setup/gateway-image.md)",
            ),
            None
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn probe_gateway_image_state_reads_pin_label_and_created() {
        let dir = std::env::temp_dir().join("egl681-probe-tests");
        std::fs::create_dir_all(&dir).unwrap();
        let cf = dir.join("Containerfile");
        std::fs::write(
            &cf,
            "FROM debian:bookworm-slim@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef\nRUN apt-get update\n",
        )
        .unwrap();

        let mock = MockBackend::new();
        mock.set_op_responder(Box::new(|op| match op {
            MockOp::ImageExists { .. } => Some(MockValue::Bool(true)),
            MockOp::ImageInspectFormat { format, .. } => {
                assert!(format.contains("org.opencontainers.image.base.digest"));
                Some(MockValue::Str(
                    "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef \
                     2026-10-01T12:00:00Z"
                        .to_owned(),
                ))
            }
            _ => None,
        }));
        let probe = probe_gateway_image_state(&mock, "localhost/egresslock-gateway:latest", &cf);
        assert!(probe.present);
        assert_eq!(
            probe.containerfile_pin.as_deref(),
            Some("sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef")
        );
        assert_eq!(
            probe.image_base_digest.as_deref(),
            Some("sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef")
        );
        assert_eq!(probe.image_created.as_deref(), Some("2026-10-01T12:00:00Z"));

        // A missing image keeps the pin but reports absent.
        let mock = MockBackend::new();
        mock.set_op_responder(Box::new(|op| match op {
            MockOp::ImageExists { .. } => Some(MockValue::Bool(false)),
            _ => None,
        }));
        let probe = probe_gateway_image_state(&mock, "localhost/egresslock-gateway:latest", &cf);
        assert!(!probe.present);
        assert!(probe.image_base_digest.is_none());
        assert!(probe.containerfile_pin.is_some());

        // EGL-254: a literal `<no value>` prefix is stripped, but the
        // template's separator space remains — Bash's `${ins%% *}` on
        // " <created>" yields an EMPTY base and the split branch still
        // fires, keeping the created stamp.
        let mock = MockBackend::new();
        mock.set_op_responder(Box::new(|op| match op {
            MockOp::ImageExists { .. } => Some(MockValue::Bool(true)),
            MockOp::ImageInspectFormat { .. } => {
                Some(MockValue::Str("<no value> 2026-10-01T12:00:00Z".to_owned()))
            }
            _ => None,
        }));
        let probe = probe_gateway_image_state(&mock, "localhost/egresslock-gateway:latest", &cf);
        assert_eq!(probe.image_base_digest.as_deref(), Some(""));
        assert_eq!(probe.image_created.as_deref(), Some("2026-10-01T12:00:00Z"));

        // A digest-less Containerfile is a None pin.
        let cf2 = dir.join("NoDigest");
        std::fs::write(&cf2, "FROM debian:bookworm-slim\n").unwrap();
        let mock = MockBackend::new();
        let probe = probe_gateway_image_state(&mock, "img", &cf2);
        assert_eq!(probe.containerfile_pin, None);
        // A missing Containerfile likewise.
        let probe = probe_gateway_image_state(&mock, "img", &dir.join("absent"));
        assert_eq!(probe.containerfile_pin, None);
        // EGL-681 F3: leave the temp dir as we found it.
        let _ = std::fs::remove_dir_all(&dir);
    }

    fn advisory_backend(
        running: Vec<String>,
        tagged_id: &str,
        live_ids: Vec<(String, String)>,
    ) -> MockBackend {
        let mock = MockBackend::new();
        let running_clone = running.clone();
        let tagged_id = tagged_id.to_owned();
        let live_ids = live_ids
            .iter()
            .map(|(a, b)| (a.clone(), b.clone()))
            .collect::<Vec<_>>();
        mock.set_op_responder(Box::new(move |op| match op {
            MockOp::PsNames { .. } => Some(MockValue::StrList(running_clone.clone())),
            MockOp::ImageInspectFormat { format, .. } => {
                assert_eq!(format, "{{.Id}}");
                Some(MockValue::Str(tagged_id.to_owned()))
            }
            MockOp::InspectFormat { container, format } => {
                assert_eq!(format, "{{.Image}}");
                match live_ids.iter().find(|(name, _)| name == container) {
                    Some((_, id)) => Some(MockValue::Str(id.clone())),
                    None => Some(MockValue::Err(RuntimeError::CommandFailed {
                        command: "podman inspect".to_owned(),
                        status_code: Some(125),
                        stderr: "no such container".to_owned(),
                    })),
                }
            }
            _ => None,
        }));
        mock
    }

    const GW_PREFIX: &str = "egresslock-gateway-";

    #[test]
    fn running_gateway_advisory_is_silent_without_gateways_or_with_matches() {
        // no gateway runs
        let mock = advisory_backend(vec!["other-ctr".to_owned()], "sha256:tagged", vec![]);
        assert_eq!(
            check_running_gateway_advisory(&mock, "img", false, &scope()),
            None
        );

        // every running gateway matches the tagged ID
        let mock = advisory_backend(
            vec![format!("{GW_PREFIX}main")],
            "sha256:tagged",
            vec![(format!("{GW_PREFIX}main"), "sha256:tagged".to_owned())],
        );
        assert_eq!(
            check_running_gateway_advisory(&mock, "img", false, &scope()),
            None
        );

        // a bare prefix is not a profile
        let mock = advisory_backend(vec![GW_PREFIX.to_owned()], "sha256:tagged", vec![]);
        assert_eq!(
            check_running_gateway_advisory(&mock, "img", false, &scope()),
            None
        );
    }

    fn scope() -> ScopePrefix {
        ScopePrefix::from_account(1000, Some("alice"))
    }

    #[test]
    fn running_gateway_advisory_reports_a_ps_failure_as_unknown() {
        let mock = MockBackend::new();
        mock.set_op_responder(Box::new(|op| match op {
            MockOp::PsNames { .. } => Some(MockValue::Err(RuntimeError::CommandFailed {
                command: "podman ps".to_owned(),
                status_code: Some(125),
                stderr: "socket closed".to_owned(),
            })),
            _ => None,
        }));
        assert_eq!(
            check_running_gateway_advisory(&mock, "img", false, &scope()),
            Some(
                "running gateway: UNKNOWN — cannot compare to the built image (podman ps failed)"
                    .to_owned()
            )
        );
    }

    #[test]
    fn running_gateway_advisory_reports_unreadable_ids_as_unknown() {
        // The tagged image ID read fails.
        let mock = MockBackend::new();
        mock.set_op_responder(Box::new(|op| match op {
            MockOp::PsNames { .. } => Some(MockValue::StrList(vec![format!("{GW_PREFIX}main")])),
            MockOp::ImageInspectFormat { .. } => {
                Some(MockValue::Err(RuntimeError::CommandFailed {
                    command: "podman image inspect".to_owned(),
                    status_code: Some(125),
                    stderr: "no such image".to_owned(),
                }))
            }
            _ => None,
        }));
        assert_eq!(
            check_running_gateway_advisory(&mock, "img", false, &scope()),
            Some(
                "running gateway: UNKNOWN — cannot compare to the built image (could not read the \
                 built image ID)"
                    .to_owned()
            )
        );

        // A blank tagged ID is equally unreadable.
        let mock = advisory_backend(
            vec![format!("{GW_PREFIX}main")],
            "   ",
            vec![(format!("{GW_PREFIX}main"), "x".to_owned())],
        );
        assert_eq!(
            check_running_gateway_advisory(&mock, "img", false, &scope()),
            Some(
                "running gateway: UNKNOWN — cannot compare to the built image (could not read the \
                 built image ID)"
                    .to_owned()
            )
        );

        // A candidate inspect failure names the first sorted
        // candidate and never a partial list.
        let mock = advisory_backend(
            vec![format!("{GW_PREFIX}zeta"), format!("{GW_PREFIX}alpha")],
            "sha256:tagged",
            vec![],
        );
        assert_eq!(
            check_running_gateway_advisory(&mock, "img", false, &scope()),
            Some(
                "running gateway: UNKNOWN — cannot compare to the built image (could not inspect \
                 egresslock-gateway-alpha)"
                    .to_owned()
            )
        );
    }

    #[test]
    fn running_gateway_advisory_lists_sorted_differing_profiles() {
        // Two differing profiles, bytewise-sorted, plural verb, and
        // the scoped replace remedy.
        let mock = advisory_backend(
            vec![
                format!("{GW_PREFIX}zeta"),
                format!("{GW_PREFIX}alpha"),
                "unrelated".to_owned(),
            ],
            "sha256:tagged",
            vec![
                (format!("{GW_PREFIX}zeta"), "sha256:old".to_owned()),
                (format!("{GW_PREFIX}alpha"), "sha256:old".to_owned()),
            ],
        );
        assert_eq!(
            check_running_gateway_advisory(&mock, "img", false, &scope()),
            Some(
                "running gateway: alpha, zeta run a different image — replace only, once per \
                 listed profile: run as alice: egresslock ensure --replace-gateway PROFILE"
                    .to_owned()
            )
        );

        // One differing profile: singular verb.
        let mock = advisory_backend(
            vec![format!("{GW_PREFIX}main")],
            "sha256:tagged",
            vec![(format!("{GW_PREFIX}main"), "sha256:old".to_owned())],
        );
        assert_eq!(
            check_running_gateway_advisory(&mock, "img", false, &scope()),
            Some(
                "running gateway: main runs a different image — replace only, once per listed \
                 profile: run as alice: egresslock ensure --replace-gateway PROFILE"
                    .to_owned()
            )
        );

        // rebuild-first: the remedy points at the rebuild row.
        let mock = advisory_backend(
            vec![format!("{GW_PREFIX}main")],
            "sha256:tagged",
            vec![(format!("{GW_PREFIX}main"), "sha256:old".to_owned())],
        );
        assert_eq!(
            check_running_gateway_advisory(&mock, "img", true, &scope()),
            Some(
                "running gateway: main runs a different image — rebuild first (above), then \
                 replace these profiles"
                    .to_owned()
            )
        );
    }

    #[test]
    fn gw_mac_matches_the_pinned_identity_shape() {
        // The MAC pin is hermetic from conf identity and both the
        // run argv and the converged check use it.
        let profile = test_profile();
        let mac = gw_mac(&profile.name, profile.gateway.ip);
        assert!(mac.to_string().starts_with("02:"));
        assert_eq!(mac.to_string().split(':').count(), 6);
    }
}
