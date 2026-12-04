//! Gateway verification — `verify_gateway` (`EGL-682` P2/D2, port of
//! `egresslock:7814-7993` plus the `EGL-393` live-token check
//! `:6222-6438`).
//!
//! The seven-step proof, every named refusal keeping its frozen
//! order and wording:
//!
//! 1. `gw_running` (a failed `ps` reads as not-running; the
//!    disclosure paths own their own third state).
//! 2. One `inspect` template answering attachment + IP + MAC in the
//!    same read window (`EGL-515 D3`): attached to the kit network,
//!    the static IP, and the kit-derived pinned MAC (`EGL-123-D3` —
//!    a drifted MAC means the gateway's own egress falls to the
//!    terminal drop).
//! 3. The bound layout (or ONE fail-closed probe on a standalone
//!    verify) + `squid -k parse` with the `EGL-283` classification:
//!    only rc 1 against a still-running container is a parse
//!    rejection; anything else names the container/exec failure.
//! 4. One batch window: PID 1 argv (`EGL-394 F3`), the bound
//!    generation, and the bound `%d:%i %s %z` stat identity
//!    (`EGL-394 F1`).
//! 5. The in-memory `EGL-393` deployed-token recompute: extract the
//!    exact 5-line probe block, strip it, validate every quoted
//!    content-addressed reference, batch the group hashes + the
//!    loopback GET + the PID 1 hardening pair, and re-derive
//!    `SHA-256("EGL-393 live-probe v1\n" + body + "manifest\n" +
//!    manifest)` — **zero host disk writes**.
//! 6. The base64 HTTP `302` `Location` parse: the running Squid
//!    must serve the deployed token.
//! 7. The live `CapEff`/`NoNewPrivs` pair from the container's own
//!    PID 1 (`EGL-206-D2b`).
//!
//! Documented deltas from the frozen Bash text:
//! - The Bash `mktemp -d` staging dir (and its two error lines,
//!   "could not create a host temporary directory" / "could not be
//!   checksummed") is gone entirely: the conf read, the block
//!   extraction, and the token recompute are pure in-memory byte
//!   operations (D2 — `verify_gateway` never writes to the host).
//! - A backend failure (no exec status at all) renders the layout
//!   probe and parse refusals as `rc no-status`; Bash always had a
//!   numeric `$?` from `podman`. Same fail-closed direction.

use std::ffi::OsStr;
use std::fmt;

use egl_model::net::gw_mac;
use egl_model::policy::ProfileConfig;
use egl_model::sha256::{sha256, to_hex};

use crate::backend::RuntimeBackend;
use crate::batch::{run_gw_batch, BatchOp, BatchRc, BatchSpec, GenerationState};
use crate::context::ScopePrefix;
use crate::hardening::{format_caps_problem, KitCapsState};
use crate::kit::KitObjectNames;

use super::b64::decode_base64_standard;
use super::{
    combined_output, detect_gateway_layout, failure_detail, is_content_addressed_group_name,
    is_stat_ident, BoundGatewayState,
};

/// The RFC 2606 `.invalid` domain the live probe redirects to
/// (`GW_LIVE_PROBE_DOMAIN`, `egresslock:985`): reserved, so an
/// allowlist entry for it can never be forwarded; the dest-only
/// deny is the enforcement.
pub const GW_LIVE_PROBE_DOMAIN: &str = "egresslock-probe.invalid";

/// The `EGL-515 D3` single-read-window network template
/// (`egresslock:7837`): one `inspect` answers attachment, IP, and
/// MAC together.
const NET_INSPECT_TEMPLATE: &str = concat!(
    "{{range $k,$v := .NetworkSettings.Networks}}",
    "{{$k}}|{{$v.IPAddress}}|{{$v.MacAddress}}{{println}}{{end}}"
);

/// The 5-line `EGL-393-LIVE-PROBE` block markers and fixed lines.
const PROBE_BEGIN: &str = "# EGL-393-LIVE-PROBE BEGIN v1";
const PROBE_END: &str = "# EGL-393-LIVE-PROBE END";
const PROBE_ACL: &str = "acl egl393_probe_dst dstdomain -n ";
const PROBE_DENY: &str = "http_access deny egl393_probe_dst";

// --- the error contract ----------------------------------------------------

/// The named refusals of [`verify_gateway`] — one variant per frozen
/// `verify:` line, each rendering the exact Bash wording.
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum GatewayVerifyErrorKind {
    /// `verify: gateway $gwname not running`.
    NotRunning,
    /// `verify: gateway not attached to $net`.
    NotAttached {
        /// The kit network name.
        network: String,
    },
    /// `verify: gateway IP is '$actual', expected $expected`.
    IpMismatch {
        /// The observed IP.
        actual: String,
        /// The profile's static gateway IP.
        expected: String,
    },
    /// `verify: gateway MAC is '$actual', expected '$expected'`.
    MacMismatch {
        /// The observed MAC.
        actual: String,
        /// The kit-derived pinned MAC (`EGL-123-D3`).
        expected: String,
    },
    /// The standalone layout probe failed (fail closed; the probe's
    /// rc and detail render into the not-exec-able line).
    LayoutProbe {
        /// The probe's preserved exit status (`None` = the exec
        /// itself did not answer).
        rc: Option<i32>,
        /// The probe's combined output detail.
        detail: String,
    },
    /// `rc 1` against a still-running container — the deployed
    /// config is invalid (`EGL-283`).
    SquidConfigInvalid {
        /// The parse's combined output.
        detail: String,
    },
    /// Every other nonzero parse rc — the container/exec failed
    /// (`EGL-283`).
    NotExecutable {
        /// The parse's preserved exit status (`None` = no status).
        rc: Option<i32>,
        /// The parse's combined output detail.
        detail: String,
    },
    /// The PID 1 argv batch record refused (`EGL-394 F3`).
    Pid1NotSquid,
    /// The deployed generation is not the candidate this run
    /// published.
    GenerationMismatch,
    /// The deployed stat identity changed after the running
    /// gateway loaded it (`EGL-394 F1`).
    ConfIdentChanged,
    /// The deployed conf could not be read for the token check.
    DeployedConfUnreadable,
    /// The deployed config has no (or a malformed) live-probe
    /// block — an older egresslock generated it.
    NoLiveProbeBlock,
    /// The deployed config does not match the token embedded in it
    /// (edited after generation, or a bad reference shape).
    EditedConfig,
    /// A referenced allowlist group could not be read.
    GroupUnreadable {
        /// The group basename.
        name: String,
    },
    /// A referenced group no longer matches the checksum in its
    /// name (edited or corrupted in place).
    GroupCorrupted {
        /// The group basename.
        name: String,
    },
    /// The loopback GET did not return the live-probe redirect.
    LiveProbeFailed,
    /// The running gateway serves a different configuration than
    /// the deployed one.
    LiveTokenMismatch,
    /// The live PID 1 hardening pair is not `ok` (`EGL-206-D2b`);
    /// `problem` is the rendered `kit_caps_problem_msg` wording.
    CapsProblem {
        /// The rendered problem line.
        problem: String,
    },
}

/// One verification failure: the frozen `verify:` line plus the
/// identity fields that line names (the profile/scope of the
/// recovery tail, the gateway container, and — once the layout is
/// known — its cfgdir).
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct GatewayVerifyError {
    /// The profile that was verified.
    pub profile: String,
    /// The rendered account scope prefix (`ensure_scope_prefix`).
    pub scope: String,
    /// The gateway container name.
    pub gateway: String,
    /// The bound/probed config dir (`None` until the layout is
    /// known — the layout-probe refusal precedes it).
    pub cfgdir: Option<&'static str>,
    /// The named refusal.
    pub kind: GatewayVerifyErrorKind,
}

impl GatewayVerifyError {
    /// The exact frozen recovery tail (empty for the lines the Bash
    /// leaves without one).
    fn tail(&self) -> String {
        let with_tail = !matches!(
            &self.kind,
            GatewayVerifyErrorKind::NotRunning
                | GatewayVerifyErrorKind::NotAttached { .. }
                | GatewayVerifyErrorKind::IpMismatch { .. }
                | GatewayVerifyErrorKind::MacMismatch { .. }
                | GatewayVerifyErrorKind::SquidConfigInvalid { .. }
                | GatewayVerifyErrorKind::CapsProblem { .. }
        );
        if with_tail {
            format!("; re-run {}egresslock ensure {}", self.scope, self.profile)
        } else {
            String::new()
        }
    }
}

impl fmt::Display for GatewayVerifyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let gwname = &self.gateway;
        let cfgdir = self.cfgdir.unwrap_or_default();
        let tail = self.tail();
        match &self.kind {
            GatewayVerifyErrorKind::NotRunning => {
                write!(f, "verify: gateway {gwname} not running")
            }
            GatewayVerifyErrorKind::NotAttached { network } => {
                write!(f, "verify: gateway not attached to {network}")
            }
            GatewayVerifyErrorKind::IpMismatch { actual, expected } => {
                write!(f, "verify: gateway IP is '{actual}', expected {expected}")
            }
            GatewayVerifyErrorKind::MacMismatch { actual, expected } => {
                write!(
                    f,
                    "verify: gateway MAC is '{actual}', expected '{expected}'"
                )
            }
            GatewayVerifyErrorKind::LayoutProbe { rc, detail } => write!(
                f,
                "verify: gateway container '{gwname}' not exec-able (config-directory probe \
                 rc={}; stopped or mid-restart — e.g. a concurrent ensure); detail: \
                 {detail}{tail}",
                rc.map_or_else(|| "no-status".to_owned(), |n| n.to_string())
            ),
            GatewayVerifyErrorKind::SquidConfigInvalid { detail } => {
                write!(f, "verify: gateway squid config invalid: {detail}")
            }
            GatewayVerifyErrorKind::NotExecutable { rc, detail } => write!(
                f,
                "verify: gateway container '{gwname}' not exec-able (rc={}; stopped or \
                 mid-restart — e.g. a concurrent ensure); detail: {detail}{tail}",
                rc.map_or_else(|| "no-status".to_owned(), |n| n.to_string())
            ),
            GatewayVerifyErrorKind::Pid1NotSquid => write!(
                f,
                "verify: gateway PID 1 is not Squid started on {cfgdir}/squid.conf (the instance \
                 was replaced or started on a different configuration){tail}"
            ),
            GatewayVerifyErrorKind::GenerationMismatch => write!(
                f,
                "verify: the deployed gateway configuration is not the candidate this run \
                 published (the gateway or its configuration changed during the apply){tail}"
            ),
            GatewayVerifyErrorKind::ConfIdentChanged => write!(
                f,
                "verify: the deployed gateway configuration changed after the running gateway \
                 loaded it (it was replaced or rewritten during the apply){tail}"
            ),
            GatewayVerifyErrorKind::DeployedConfUnreadable => write!(
                f,
                "verify: gateway container '{gwname}' could not read the deployed configuration \
                 {cfgdir}/squid.conf (stopped or mid-restart — e.g. a concurrent \
                 ensure){tail}"
            ),
            GatewayVerifyErrorKind::NoLiveProbeBlock => write!(
                f,
                "verify: the deployed gateway configuration has no live configuration check (it \
                 was generated by an older egresslock){tail}"
            ),
            GatewayVerifyErrorKind::EditedConfig => write!(
                f,
                "verify: the deployed gateway configuration does not match the token embedded in \
                 it (it was edited after generation){tail}"
            ),
            GatewayVerifyErrorKind::GroupUnreadable { name } => write!(
                f,
                "verify: the deployed gateway allowlist file '{name}' could not be read{tail}"
            ),
            GatewayVerifyErrorKind::GroupCorrupted { name } => write!(
                f,
                "verify: the deployed gateway allowlist file '{name}' no longer matches the \
                 checksum in its name (it was edited or corrupted in place){tail}"
            ),
            GatewayVerifyErrorKind::LiveProbeFailed => write!(
                f,
                "verify: the running gateway did not return the live configuration check \
                 redirect (it may be serving an earlier configuration or be mid-reload, e.g. a \
                 concurrent ensure){tail}"
            ),
            GatewayVerifyErrorKind::LiveTokenMismatch => write!(
                f,
                "verify: the running gateway is serving a different configuration than the \
                 deployed {cfgdir}/squid.conf (the running Squid did not load the deployed \
                 configuration){tail}"
            ),
            GatewayVerifyErrorKind::CapsProblem { problem } => {
                write!(f, "verify: {problem}")
            }
        }
    }
}

impl std::error::Error for GatewayVerifyError {}

// --- the proof -------------------------------------------------------------

/// Verify the running gateway end to end (`verify_gateway` parity,
/// `egresslock:7814-7993`): running → attachment/IP/MAC → bound (or
/// once-probed) layout + `squid -k parse` (`EGL-283`) → PID 1 argv +
/// bound generation + stat identity → the in-memory `EGL-393`
/// deployed-token recompute → the base64 `302` live-token match →
/// the live PID 1 caps pair.
///
/// `bound` is `Some` inside an ensure (the apply's layout,
/// generation, and stat identity are enforced with zero re-probes,
/// `R-EGL-369-10 F1`); a standalone verify probes the layout once
/// and checks only what a fresh read can prove.
///
/// Zero host disk writes: the deployed conf read, the probe-block
/// extraction, and the token recompute are pure in-memory byte
/// operations (D2).
///
/// # Errors
/// [`GatewayVerifyError`] — the exact frozen `verify:` line.
// The error carries the full disclosure context (profile, scope,
// gateway, kind); it is constructed once on the failure path and
// never cloned — its size is not on any hot path, so the boxed
// reshape clippy suggests would only add an allocation per failure.
#[allow(clippy::result_large_err)]
pub fn verify_gateway<B: RuntimeBackend>(
    backend: &B,
    profile: &ProfileConfig,
    bound: Option<&BoundGatewayState>,
    scope: &ScopePrefix,
) -> Result<(), GatewayVerifyError> {
    let names = KitObjectNames::for_profile(&profile.name);
    let gwname = names.gateway_name().to_owned();
    let network = names.network_name().to_owned();
    let port = profile.gateway.port.value();
    let ip = profile.gateway.ip.to_dotted();
    let expected_mac = gw_mac(&profile.name, profile.gateway.ip).to_string();
    let mk_err = |kind, cfgdir| GatewayVerifyError {
        profile: profile.name.as_str().to_owned(),
        scope: scope.as_str().to_owned(),
        gateway: gwname.clone(),
        cfgdir,
        kind,
    };

    // 1. The running oracle: an unreadable list reads as
    //    not-running (the disclosure paths own their third state).
    if !gw_running(backend, &gwname) {
        return Err(mk_err(GatewayVerifyErrorKind::NotRunning, None));
    }

    // 2. EGL-515 D3: attachment + IP + MAC in one read window.
    let netinfo = backend
        .inspect_format(&gwname, NET_INSPECT_TEMPLATE)
        .unwrap_or_default();
    let mut net_ip = String::new();
    let mut net_mac = String::new();
    let mut found_net = false;
    for row in netinfo.lines() {
        let mut fields = row.splitn(3, '|');
        let row_name = fields.next().unwrap_or_default();
        if row_name.is_empty() {
            continue;
        }
        if row_name == network {
            found_net = true;
            net_ip = fields.next().unwrap_or_default().to_owned();
            net_mac = fields
                .next()
                .unwrap_or_default()
                .trim_end_matches('\r')
                .to_owned();
            break;
        }
    }
    if !found_net {
        return Err(mk_err(
            GatewayVerifyErrorKind::NotAttached { network },
            None,
        ));
    }
    if net_ip != ip {
        return Err(mk_err(
            GatewayVerifyErrorKind::IpMismatch {
                actual: net_ip,
                expected: ip,
            },
            None,
        ));
    }
    if net_mac != expected_mac {
        return Err(mk_err(
            GatewayVerifyErrorKind::MacMismatch {
                actual: net_mac,
                expected: expected_mac,
            },
            None,
        ));
    }

    // 3. The bound layout, or ONE fail-closed probe on a standalone
    //    verify (R-EGL-369-10 F1 / EGL-369-D3).
    let layout = match bound.map(|b| b.layout) {
        Some(layout) => layout,
        None => {
            let probe = detect_gateway_layout(backend, &gwname);
            match probe.layout {
                Some(layout) => layout,
                None => {
                    return Err(mk_err(
                        GatewayVerifyErrorKind::LayoutProbe {
                            rc: probe.rc,
                            detail: probe.detail,
                        },
                        None,
                    ))
                }
            }
        }
    };
    let cfgdir = layout.as_cfgdir();
    let conf_path = format!("{cfgdir}/squid.conf");

    // `squid -k parse -f` on the DEPLOYED bytes — its own direct
    // exec, never a batch record (EGL-283 keeps the multi-line
    // detail). Only rc 1 against a still-running container is a
    // parse rejection; anything else names the container/exec
    // failure.
    let parse_out = backend.exec(
        &gwname,
        &[
            OsStr::new("squid"),
            OsStr::new("-k"),
            OsStr::new("parse"),
            OsStr::new("-f"),
            OsStr::new(&conf_path),
        ],
        None,
    );
    let (parse_rc, parse_detail) = match &parse_out {
        Ok(out) if out.is_success() => (Some(0), String::new()),
        Ok(out) => (out.status_code, combined_output(out)),
        Err(err) => (None, failure_detail(err)),
    };
    if parse_rc != Some(0) {
        if parse_rc == Some(1) && gw_running(backend, &gwname) {
            return Err(mk_err(
                GatewayVerifyErrorKind::SquidConfigInvalid {
                    detail: parse_detail,
                },
                Some(cfgdir),
            ));
        }
        return Err(mk_err(
            GatewayVerifyErrorKind::NotExecutable {
                rc: parse_rc,
                detail: parse_detail,
            },
            Some(cfgdir),
        ));
    }

    // 4. EGL-394 F3/F1: PID 1 argv + the bound generation + the
    //    bound stat identity, one batch window.
    let spec = [
        BatchSpec {
            key: "argv",
            op: BatchOp::Pid1ReloadArgv,
            arg: cfgdir,
        },
        BatchSpec {
            key: "verify.h",
            op: BatchOp::Sha256,
            arg: &conf_path,
        },
        BatchSpec {
            key: "verify.e",
            op: BatchOp::Exists,
            arg: &conf_path,
        },
        BatchSpec {
            key: "verify.l",
            op: BatchOp::Symlink,
            arg: &conf_path,
        },
        BatchSpec {
            key: "verify.i",
            op: BatchOp::StatIdent,
            arg: &conf_path,
        },
    ];
    let resp = run_gw_batch(backend, &gwname, &spec);
    if resp.rc("argv") != BatchRc::Zero {
        return Err(mk_err(GatewayVerifyErrorKind::Pid1NotSquid, Some(cfgdir)));
    }
    if let Some(bound) = bound {
        match resp.generation_value("verify") {
            Some(GenerationState::Present(got)) if got == bound.generation_sha256 => {}
            _ => {
                return Err(mk_err(
                    GatewayVerifyErrorKind::GenerationMismatch,
                    Some(cfgdir),
                ))
            }
        }
        let ident = resp.payload("verify.i");
        if resp.rc("verify.i") != BatchRc::Zero
            || !is_stat_ident(ident)
            || ident != bound.conf_stat_ident
        {
            return Err(mk_err(
                GatewayVerifyErrorKind::ConfIdentChanged,
                Some(cfgdir),
            ));
        }
    }

    // 5. EGL-393-D2: the deployed token, recomputed in memory.
    let deployed = live_token_read(backend, &gwname, cfgdir, port)
        .map_err(|kind| mk_err(kind, Some(cfgdir)))?;
    // 6. The running gateway must serve that same token.
    if deployed.live_token != deployed.token {
        return Err(mk_err(
            GatewayVerifyErrorKind::LiveTokenMismatch,
            Some(cfgdir),
        ));
    }
    // 7. EGL-206-D2b: the launch-time hardening pair, live from the
    //    container's own PID 1 (the same batch window as the GET).
    if deployed.caps != KitCapsState::Ok {
        return Err(mk_err(
            GatewayVerifyErrorKind::CapsProblem {
                problem: format_caps_problem("gateway", &gwname, &deployed.caps),
            },
            Some(cfgdir),
        ));
    }
    Ok(())
}

/// `gw_running` parity: the running-container oracle (an unreadable
/// list reads as not-running; the disclosure paths own their own
/// third state).
fn gw_running<B: RuntimeBackend>(backend: &B, gwname: &str) -> bool {
    backend
        .ps_names(false, None)
        .map(|names| names.iter().any(|n| n == gwname))
        .unwrap_or(false)
}

// --- the EGL-393 in-memory token check -------------------------------------

/// One `gw_live_token` answer: the recomputed deployed token, the
/// live token the running gateway served, and the live caps state.
struct DeployedLiveToken {
    token: String,
    live_token: String,
    caps: KitCapsState,
}

/// `gw_live_token` parity (`egresslock:6222-6384`) minus every host
/// temp file (D2): the deployed conf read, the probe-block
/// extraction, the reference validation, the group-hash batch, and
/// the token recompute — all in memory. The batch carries the group
/// hashes, the loopback GET, and the PID 1 hardening pair in ONE
/// exec window; its group records are consumed first, the live
/// records only after the deployed-token proof (the Bash error
/// order).
fn live_token_read<B: RuntimeBackend>(
    backend: &B,
    gwname: &str,
    cfgdir: &str,
    port: u16,
) -> Result<DeployedLiveToken, GatewayVerifyErrorKind> {
    // The deployed bytes — one exec `cat`, no host file.
    let conf = match backend.exec(
        gwname,
        &[
            OsStr::new("cat"),
            OsStr::new(&format!("{cfgdir}/squid.conf")),
        ],
        None,
    ) {
        Ok(out) if out.is_success() => out.stdout,
        _ => return Err(GatewayVerifyErrorKind::DeployedConfUnreadable),
    };

    // The exact 5-line probe block: exactly one BEGIN, exactly one
    // END, END == BEGIN + 4, and the whole block strictly before
    // the first `http_access ` line (`egresslock:6245-6261`).
    let lines = split_lines(&conf);
    let begin_line = line_number(&lines, PROBE_BEGIN);
    let end_line = line_number(&lines, PROBE_END);
    let first_access = lines
        .iter()
        .position(|l| l.starts_with(b"http_access "))
        .map(|i| i + 1);
    let (begin, end) = match (begin_line, end_line, first_access) {
        (Some(b), Some(e), Some(fa)) if e == b + 4 && b < fa => (b, e),
        // A malformed or absent block is the older-egresslock
        // refusal, never an "edited" claim.
        _ => return Err(GatewayVerifyErrorKind::NoLiveProbeBlock),
    };
    let block: Vec<&[u8]> = lines[begin - 1..begin + 4].to_vec();
    let Some(token) = probe_block_token(&block) else {
        return Err(GatewayVerifyErrorKind::NoLiveProbeBlock);
    };

    // The body: the conf minus the block, every remaining line
    // newline-terminated (the sed parity).
    let mut body: Vec<u8> = Vec::with_capacity(conf.len());
    for line in lines[..begin - 1].iter().chain(lines[end..].iter()) {
        body.extend_from_slice(line);
        body.push(b'\n');
    }

    // Every quoted `"<cfgdir>/allowlist.…"` reference in the body
    // (the Bash `grep -oE` charset, LC_ALL=C sorted, deduped).
    let refs = quoted_body_refs(&body, cfgdir);
    for reference in &refs {
        let name = reference.rsplit('/').next().unwrap_or_default();
        if reference != &format!("{cfgdir}/{name}") || !is_content_addressed_group_name(name) {
            return Err(GatewayVerifyErrorKind::EditedConfig);
        }
    }

    // One batch: the group hashes + the loopback GET + the PID 1
    // hardening pair (EGL-515: the probe result and the caps proof
    // belong to the instance that served the token).
    let group_keys: Vec<String> = refs
        .iter()
        .enumerate()
        .map(|(i, _)| format!("g{i}.h"))
        .collect();
    let live_arg = format!("{port}|http://{GW_LIVE_PROBE_DOMAIN}/|{GW_LIVE_PROBE_DOMAIN}");
    let mut spec: Vec<BatchSpec<'_>> = Vec::new();
    for (i, reference) in refs.iter().enumerate() {
        spec.push(BatchSpec {
            key: &group_keys[i],
            op: BatchOp::Sha256,
            arg: reference,
        });
    }
    spec.push(BatchSpec {
        key: "live.g",
        op: BatchOp::LiveHttpGet,
        arg: &live_arg,
    });
    spec.push(BatchSpec {
        key: "live.c",
        op: BatchOp::Pid1Caps,
        arg: "/proc/1/status",
    });
    let resp = run_gw_batch(backend, gwname, &spec);

    // The group records first: every deployed-config error keeps
    // its old precedence over the live reads.
    let mut manifest = Vec::new();
    for (i, reference) in refs.iter().enumerate() {
        let name = reference.rsplit('/').next().unwrap_or_default();
        let key = format!("g{i}.h");
        if resp.rc(&key) != BatchRc::Zero {
            return Err(GatewayVerifyErrorKind::GroupUnreadable {
                name: name.to_owned(),
            });
        }
        let hash = resp.payload(&key);
        if hash.len() != 64
            || !hash
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        {
            return Err(GatewayVerifyErrorKind::GroupUnreadable {
                name: name.to_owned(),
            });
        }
        if name.rsplit('.').next().unwrap_or_default() != hash {
            return Err(GatewayVerifyErrorKind::GroupCorrupted {
                name: name.to_owned(),
            });
        }
        manifest.extend_from_slice(hash.as_bytes());
        manifest.extend_from_slice(b"  ");
        manifest.extend_from_slice(name.as_bytes());
        manifest.push(b'\n');
    }

    // The token preimage, exactly the Bash `token_input`:
    // "EGL-393 live-probe v1\n" + body + "manifest\n" + manifest.
    let mut token_input = Vec::with_capacity(body.len() + manifest.len() + 32);
    token_input.extend_from_slice(b"EGL-393 live-probe v1\n");
    token_input.extend_from_slice(&body);
    token_input.extend_from_slice(b"manifest\n");
    token_input.extend_from_slice(&manifest);
    let expected = to_hex(&sha256(&token_input));
    if token != expected {
        return Err(GatewayVerifyErrorKind::EditedConfig);
    }

    // The deployed token is proven; NOW the live records are read
    // (a probe failure names the running instance). An unreadable
    // or absent record is never a passing token.
    let live_token = match resp.rc("live.g") {
        BatchRc::Zero => decode_base64_standard(resp.payload("live.g").as_bytes())
            .and_then(|raw| parse_live_response(&raw)),
        _ => None,
    };
    let Some(live_token) = live_token else {
        return Err(GatewayVerifyErrorKind::LiveProbeFailed);
    };
    Ok(DeployedLiveToken {
        token,
        live_token,
        caps: resp.caps_state("live.c"),
    })
}

/// Split bytes into lines (a trailing newline does not create a
/// final empty line; a final unterminated line counts, like `grep`).
fn split_lines(bytes: &[u8]) -> Vec<&[u8]> {
    let mut lines: Vec<&[u8]> = bytes.split(|b| *b == b'\n').collect();
    if bytes.ends_with(b"\n") {
        lines.pop();
    }
    lines
}

/// The 1-based number of the FIRST line equal to `needle`, and the
/// total count (the BEGIN/END lines must be unique).
fn line_number(lines: &[&[u8]], needle: &str) -> Option<usize> {
    let needle = needle.as_bytes();
    let total = lines.iter().copied().filter(|l| *l == needle).count();
    if total != 1 {
        return None;
    }
    lines
        .iter()
        .copied()
        .position(|l| l == needle)
        .map(|i| i + 1)
}

/// The embedded token, `Some(64hex)` only when the 5 block lines are
/// byte-exact (the `token_re` parity).
fn probe_block_token(block: &[&[u8]]) -> Option<String> {
    if block.len() != 5 {
        return None;
    }
    if block[0] != PROBE_BEGIN.as_bytes()
        || block[4] != PROBE_END.as_bytes()
        || block[3] != PROBE_DENY.as_bytes()
        || block[1] != format!("{PROBE_ACL}{GW_LIVE_PROBE_DOMAIN}").as_bytes()
    {
        return None;
    }
    let l3 = std::str::from_utf8(block[2]).ok()?;
    let prefix = format!("deny_info 302:http://{GW_LIVE_PROBE_DOMAIN}/live/");
    let rest = l3.strip_prefix(&prefix)?;
    let token = rest.strip_suffix(" egl393_probe_dst")?;
    let ok = token.len() == 64
        && token
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b));
    ok.then(|| token.to_owned())
}

/// The Bash `grep -oE "\"$cfgdir/allowlist\.[A-Za-z0-9._-]+\"" | tr -d
/// '"' | LC_ALL=C sort -u` parity: quoted refs whose whole body is
/// the `[A-Za-z0-9._-]` charset, byte-sorted, deduped.
fn quoted_body_refs(body: &[u8], cfgdir: &str) -> Vec<String> {
    let needle = format!("\"{cfgdir}/allowlist.");
    let needle = needle.as_bytes();
    let allowed = |b: u8| b.is_ascii_alphanumeric() || b == b'.' || b == b'_' || b == b'-';
    let mut refs: Vec<String> = Vec::new();
    let mut pos = 0;
    while let Some(hit) = find_at(body, needle, pos) {
        let mut end = hit + needle.len();
        while end < body.len() && allowed(body[end]) {
            end += 1;
        }
        if end < body.len() && body[end] == b'"' {
            if let Ok(reference) = std::str::from_utf8(&body[hit + 1..end]) {
                if !refs.contains(&reference.to_owned()) {
                    refs.push(reference.to_owned());
                }
            }
            pos = end + 1;
        } else {
            // Not a quoted ref of this family — keep scanning.
            pos = hit + 1;
        }
    }
    refs.sort();
    refs
}

/// `find` with an explicit start offset.
fn find_at(haystack: &[u8], needle: &[u8], from: usize) -> Option<usize> {
    if from >= haystack.len() || needle.len() > haystack.len() - from {
        return None;
    }
    haystack[from..]
        .windows(needle.len())
        .position(|w| w == needle)
        .map(|i| i + from)
}

/// `gw_live_probe_parse` parity (`egresslock:6406-6438`): a
/// `HTTP/1.[01] 302` status line, a case-insensitive `Location:
/// http://<domain>/live/<64hex>` header, and nothing after the
/// blank line. `None` on any other response — an unreadable or
/// absent record is never a passing token.
fn parse_live_response(raw: &[u8]) -> Option<String> {
    let text = String::from_utf8_lossy(raw);
    let mut lines = text.lines();
    let first = lines.next()?;
    let first = first.strip_suffix('\r').unwrap_or(first);
    // ^HTTP/1\.[01][[:space:]]302([[:space:]]|$)
    let mut chars = first.chars();
    for expected in ['H', 'T', 'T', 'P', '/', '1', '.'] {
        if chars.next() != Some(expected) {
            return None;
        }
    }
    if !matches!(chars.next(), Some(v) if v == '0' || v == '1') {
        return None;
    }
    if !matches!(chars.next(), Some(c) if c.is_whitespace()) {
        return None;
    }
    let rest: String = chars.collect();
    let after_status = rest.strip_prefix("302")?;
    if !(after_status.is_empty() || after_status.starts_with(|c: char| c.is_whitespace())) {
        return None;
    }
    // Headers until the blank line; a case-insensitive `location:`.
    let mut location: Option<String> = None;
    for line in lines {
        let line = line.strip_suffix('\r').unwrap_or(line);
        if line.is_empty() {
            break;
        }
        if line.len() >= "location:".len() && line[..9].eq_ignore_ascii_case("location:") {
            let value = &line[9..];
            location = Some(
                value
                    .trim_matches(|c: char| c.is_ascii_whitespace())
                    .to_owned(),
            );
        }
    }
    let loc = location?;
    let prefix = format!("http://{GW_LIVE_PROBE_DOMAIN}/live/");
    let token = loc.strip_prefix(&prefix)?;
    let ok = token.len() == 64
        && token
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b));
    ok.then(|| token.to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::backend::{CommandOutput, RuntimeError};
    use crate::gateway::GatewayLayout;
    use crate::mock::{MockBackend, MockOp, MockValue};
    use egl_model::net::{Port, StrictIpv4};
    use egl_model::policy::{GatewayConfig, ProfileName};
    use std::str::FromStr;

    const CFGDIR: &str = "/etc/squid/egresslock";
    const SCOPE: &str = "as the account: ";

    fn profile() -> ProfileConfig {
        ProfileConfig {
            name: ProfileName::from_str("main").unwrap(),
            subnet: "10.87.0.0/24".parse().unwrap(),
            gateway: GatewayConfig {
                ip: StrictIpv4::from_str("10.87.0.250").unwrap(),
                port: Port::try_from(3128u16).unwrap(),
                allowlist_filename: "main-allowlist".to_owned(),
            },
            read_timeout_secs: 900,
            direct_rules: Vec::new(),
        }
    }

    fn gwname() -> String {
        "egresslock-gateway-main".to_owned()
    }

    /// The EGL-515 D3 attachment inspect answer the happy paths and
    /// later-step failure tests need: the right network, the right IP,
    /// and the engine's deterministic gateway MAC.
    fn netinfo_line() -> String {
        let p = profile();
        format!(
            "egresslock-main|10.87.0.250|{}\n",
            gw_mac(&p.name, p.gateway.ip)
        )
    }

    fn scope() -> ScopePrefix {
        ScopePrefix::from_account(0, None)
    }

    fn ok_out(stdout: &[u8]) -> MockValue {
        MockValue::Output(CommandOutput {
            status_code: Some(0),
            stdout: stdout.to_vec(),
            stderr: Vec::new(),
        })
    }

    fn rc_out(rc: i32, stdout: &str) -> MockValue {
        MockValue::Output(CommandOutput {
            status_code: Some(rc),
            stdout: stdout.as_bytes().to_vec(),
            stderr: Vec::new(),
        })
    }

    fn err() -> MockValue {
        MockValue::Err(RuntimeError::TimedOut {
            limit: std::time::Duration::from_secs(30),
            killed_after_grace: false,
        })
    }

    /// A tiny standard-alphabet base64 encoder for the `G` payloads.
    fn b64_encode(bytes: &[u8]) -> String {
        const TABLE: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        let mut out = String::new();
        for chunk in bytes.chunks(3) {
            let b = [
                chunk[0],
                *chunk.get(1).unwrap_or(&0),
                *chunk.get(2).unwrap_or(&0),
            ];
            let n = (u32::from(b[0]) << 16) | (u32::from(b[1]) << 8) | u32::from(b[2]);
            out.push(TABLE[(n >> 18) as usize & 63] as char);
            out.push(TABLE[(n >> 12) as usize & 63] as char);
            out.push(match chunk.len() {
                1 => '=',
                _ => TABLE[(n >> 6) as usize & 63] as char,
            });
            out.push(match chunk.len() {
                3 => TABLE[n as usize & 63] as char,
                _ => '=',
            });
        }
        out
    }

    /// The conf body plus the probe block carrying the token the
    /// body+manifest hash to — inserted strictly before the first
    /// `http_access ` line, exactly the generator's placement.
    fn build_conf(body: &str, groups: &[(String, String)]) -> (Vec<u8>, String) {
        let mut manifest = String::new();
        for (name, hash) in groups {
            manifest.push_str(&format!("{hash}  {name}\n"));
        }
        let token_input = format!("EGL-393 live-probe v1\n{body}manifest\n{manifest}");
        let token = to_hex(&sha256(token_input.as_bytes()));
        let block = [
            "# EGL-393-LIVE-PROBE BEGIN v1".to_owned(),
            format!("acl egl393_probe_dst dstdomain -n {GW_LIVE_PROBE_DOMAIN}"),
            format!("deny_info 302:http://{GW_LIVE_PROBE_DOMAIN}/live/{token} egl393_probe_dst"),
            "http_access deny egl393_probe_dst".to_owned(),
            "# EGL-393-LIVE-PROBE END".to_owned(),
        ];
        let mut lines: Vec<String> = body.lines().map(str::to_owned).collect();
        let first_access = lines
            .iter()
            .position(|l| l.starts_with("http_access "))
            .map(|i| i + 1)
            .unwrap_or(lines.len());
        for (offset, block_line) in block.iter().enumerate() {
            lines.insert(first_access - 1 + offset, block_line.clone());
        }
        let mut conf = lines.join("\n");
        conf.push('\n');
        (conf.into_bytes(), token)
    }

    /// One `allowlist.domains.<sha>` group: (quoted reference,
    /// basename, sha256-hex of the content).
    fn group(content: &str) -> (String, String, String) {
        let hash = to_hex(&sha256(content.as_bytes()));
        let name = format!("allowlist.domains.{hash}");
        (format!("\"{CFGDIR}/{name}\""), name, hash)
    }

    fn http_302(token: &str) -> String {
        format!(
            "HTTP/1.1 302 Found\r\nLocation: http://{GW_LIVE_PROBE_DOMAIN}/live/{token}\r\n\r\n"
        )
    }

    fn batch_record(key: &str, rc: i32, payload: &str) -> String {
        format!("{key}\t{rc}\t{payload}\n")
    }

    /// The body text referencing the given groups.
    fn body(groups: &[(String, String, String)]) -> String {
        let mut text = String::from("acl egl_local src 10.87.0.0/24\n");
        for (reference, _, _) in groups {
            text.push_str(&format!("acl egl_dst dstdomain -n {reference}\n"));
        }
        text.push_str("http_access allow egl_local\n");
        text
    }

    /// The scripted happy-path responder for a conf+groups fixture
    /// (the given `live_http` is served as the `G` record).
    fn script_backend(
        conf: &[u8],
        groups: &[(String, String, String)],
        live_http: String,
    ) -> MockBackend {
        let conf_sha = to_hex(&sha256(conf));
        let conf = conf.to_vec();
        let groups = groups.to_vec();
        let mock = MockBackend::new();
        mock.set_op_responder(Box::new(move |op| match op {
            MockOp::PsNames { .. } => Some(MockValue::StrList(vec![gwname()])),
            MockOp::InspectFormat { format, .. } if format.contains(".NetworkSettings") => {
                Some(MockValue::Str(netinfo_line()))
            }
            MockOp::Exec { argv, .. } => {
                let head = argv[0].as_str();
                if head == "bash" && argv[3] == "egl515-batch" {
                    // Which batch: the live-token window (it carries
                    // live.g) or the argv/verify window.
                    if argv.contains(&"live.g".to_owned()) {
                        let mut out = String::new();
                        for (i, (_, _, hash)) in groups.iter().enumerate() {
                            out.push_str(&batch_record(&format!("g{i}.h"), 0, hash));
                        }
                        out.push_str(&batch_record(
                            "live.g",
                            0,
                            &b64_encode(live_http.as_bytes()),
                        ));
                        out.push_str(&batch_record("live.c", 0, "0000000000000000 1"));
                        return Some(ok_out(out.as_bytes()));
                    }
                    let mut out = String::new();
                    out.push_str(&batch_record("argv", 0, ""));
                    out.push_str(&batch_record("verify.h", 0, &conf_sha));
                    out.push_str(&batch_record("verify.e", 0, ""));
                    out.push_str(&batch_record("verify.l", 1, ""));
                    out.push_str(&batch_record(
                        "verify.i",
                        0,
                        "6:7 1234 2026-11-30 01:02:03.456789000 +0000",
                    ));
                    return Some(ok_out(out.as_bytes()));
                }
                match head {
                    "test" => Some(rc_out(0, "")),
                    "squid" => Some(rc_out(0, "")),
                    "cat" => Some(ok_out(&conf)),
                    _ => None,
                }
            }
            _ => None,
        }));
        mock
    }

    #[test]
    fn running_attachment_ip_and_mac_are_checked_in_order() {
        let p = profile();
        let scope = scope();
        // Not running.
        let mock = MockBackend::new();
        mock.set_op_responder(Box::new(|op| match op {
            MockOp::PsNames { .. } => Some(MockValue::StrList(vec![])),
            _ => None,
        }));
        let e = verify_gateway(&mock, &p, None, &scope).unwrap_err();
        assert!(matches!(e.kind, GatewayVerifyErrorKind::NotRunning));
        assert_eq!(
            e.to_string(),
            "verify: gateway egresslock-gateway-main not running"
        );

        // Attached, wrong IP.
        let mock = MockBackend::new();
        mock.set_op_responder(Box::new(|op| match op {
            MockOp::PsNames { .. } => Some(MockValue::StrList(vec![gwname()])),
            MockOp::InspectFormat { .. } => Some(MockValue::Str(
                "egresslock-main|10.87.0.1|02:11:22:33:44:55\n".to_owned(),
            )),
            _ => None,
        }));
        let e = verify_gateway(&mock, &p, None, &scope).unwrap_err();
        assert!(matches!(e.kind, GatewayVerifyErrorKind::IpMismatch { .. }));
        assert_eq!(
            e.to_string(),
            "verify: gateway IP is '10.87.0.1', expected 10.87.0.250"
        );

        // Right IP, drifted MAC (EGL-123-D3).
        let mock = MockBackend::new();
        mock.set_op_responder(Box::new(|op| match op {
            MockOp::PsNames { .. } => Some(MockValue::StrList(vec![gwname()])),
            MockOp::InspectFormat { .. } => Some(MockValue::Str(
                "egresslock-main|10.87.0.250|02:aa:bb:cc:dd:ee\n".to_owned(),
            )),
            _ => None,
        }));
        let e = verify_gateway(&mock, &p, None, &scope).unwrap_err();
        let expected_mac = gw_mac(&p.name, p.gateway.ip).to_string();
        assert_eq!(
            e.to_string(),
            format!("verify: gateway MAC is '02:aa:bb:cc:dd:ee', expected '{expected_mac}'")
        );

        // Attached to a different network.
        let mock = MockBackend::new();
        mock.set_op_responder(Box::new(|op| match op {
            MockOp::PsNames { .. } => Some(MockValue::StrList(vec![gwname()])),
            MockOp::InspectFormat { .. } => Some(MockValue::Str(
                "other-net|10.87.0.250|02:11:22:33:44:55\n".to_owned(),
            )),
            _ => None,
        }));
        let e = verify_gateway(&mock, &p, None, &scope).unwrap_err();
        assert!(matches!(e.kind, GatewayVerifyErrorKind::NotAttached { .. }));
        assert_eq!(
            e.to_string(),
            "verify: gateway not attached to egresslock-main"
        );
    }

    #[test]
    fn layout_probe_and_parse_follow_the_egl283_classification() {
        let p = profile();
        let scope = scope();
        // The layout probe fails closed (podman rc 125).
        let mock = MockBackend::new();
        mock.set_op_responder(Box::new(|op| match op {
            MockOp::PsNames { .. } => Some(MockValue::StrList(vec![gwname()])),
            MockOp::InspectFormat { .. } => Some(MockValue::Str(netinfo_line())),
            MockOp::Exec { argv, .. } if argv[0] == "test" => {
                Some(rc_out(125, "podman: no such container"))
            }
            _ => None,
        }));
        let e = verify_gateway(&mock, &p, None, &scope).unwrap_err();
        assert_eq!(
            e.to_string(),
            format!(
                "verify: gateway container 'egresslock-gateway-main' not exec-able \
                 (config-directory probe rc=125; stopped or mid-restart — e.g. a concurrent \
                 ensure); detail: podman: no such container; re-run {SCOPE}egresslock ensure main"
            )
        );
        // A backend failure renders rc no-status, same direction.
        let mock = MockBackend::new();
        mock.set_op_responder(Box::new(|op| match op {
            MockOp::PsNames { .. } => Some(MockValue::StrList(vec![gwname()])),
            MockOp::InspectFormat { .. } => Some(MockValue::Str(netinfo_line())),
            MockOp::Exec { argv, .. } if argv[0] == "test" => Some(err()),
            _ => None,
        }));
        let e = verify_gateway(&mock, &p, None, &scope).unwrap_err();
        assert!(e
            .to_string()
            .contains("config-directory probe rc=no-status"));

        // rc 1 against a running container: the invalid-config line
        // carries the parse detail and no re-run tail.
        let mock = MockBackend::new();
        mock.set_op_responder(Box::new(|op| match op {
            MockOp::PsNames { .. } => Some(MockValue::StrList(vec![gwname()])),
            MockOp::InspectFormat { .. } => Some(MockValue::Str(netinfo_line())),
            MockOp::Exec { argv, .. } if argv[0] == "test" => Some(rc_out(0, "")),
            MockOp::Exec { argv, .. } if argv[0] == "squid" => {
                Some(rc_out(1, "line 3: FATAL acl parse error"))
            }
            _ => None,
        }));
        let e = verify_gateway(&mock, &p, None, &scope).unwrap_err();
        assert!(matches!(
            e.kind,
            GatewayVerifyErrorKind::SquidConfigInvalid { .. }
        ));
        assert_eq!(
            e.to_string(),
            "verify: gateway squid config invalid: line 3: FATAL acl parse error"
        );

        // rc 125 is the container/exec failure line.
        let mock = MockBackend::new();
        mock.set_op_responder(Box::new(|op| match op {
            MockOp::PsNames { .. } => Some(MockValue::StrList(vec![gwname()])),
            MockOp::InspectFormat { .. } => Some(MockValue::Str(netinfo_line())),
            MockOp::Exec { argv, .. } if argv[0] == "test" => Some(rc_out(0, "")),
            MockOp::Exec { argv, .. } if argv[0] == "squid" => {
                Some(rc_out(125, "Error: can't exec squid"))
            }
            _ => None,
        }));
        let e = verify_gateway(&mock, &p, None, &scope).unwrap_err();
        assert_eq!(
            e.to_string(),
            format!(
                "verify: gateway container 'egresslock-gateway-main' not exec-able (rc=125; \
                 stopped or mid-restart — e.g. a concurrent ensure); detail: Error: can't exec \
                 squid; re-run {SCOPE}egresslock ensure main"
            )
        );
    }

    #[test]
    fn bound_generation_and_ident_are_enforced_without_a_probe() {
        let p = profile();
        let scope = scope();
        let bound = BoundGatewayState {
            layout: GatewayLayout::Egresslock,
            generation_sha256: "a".repeat(64),
            conf_stat_ident: "6:7 1234 2026-11-30 01:02:03.456789000 +0000".to_owned(),
        };
        // argv refuses first (EGL-394 F3) — and the layout is never
        // probed with a bound state.
        let mock = MockBackend::new();
        mock.set_op_responder(Box::new(|op| match op {
            MockOp::PsNames { .. } => Some(MockValue::StrList(vec![gwname()])),
            MockOp::InspectFormat { .. } => Some(MockValue::Str(netinfo_line())),
            MockOp::Exec { argv, .. } if argv[0] == "squid" => Some(rc_out(0, "")),
            MockOp::Exec { argv, .. } if argv[3] == "egl515-batch" => Some(ok_out(
                "argv\t1\t\nverify.h\t0\tzz\nverify.e\t1\t\nverify.l\t1\t\nverify.i\t2\t\n"
                    .as_bytes(),
            )),
            _ => None,
        }));
        let e = verify_gateway(&mock, &p, Some(&bound), &scope).unwrap_err();
        assert_eq!(
            e.to_string(),
            format!(
                "verify: gateway PID 1 is not Squid started on /etc/squid/egresslock/squid.conf \
                 (the instance was replaced or started on a different configuration); re-run \
                 {SCOPE}egresslock ensure main"
            )
        );
        assert!(!mock
            .calls()
            .iter()
            .any(|c| c.contains(" test -d /etc/squid/egresslock")));

        // Generation mismatch.
        let mock = MockBackend::new();
        mock.set_op_responder(Box::new(|op| match op {
            MockOp::PsNames { .. } => Some(MockValue::StrList(vec![gwname()])),
            MockOp::InspectFormat { .. } => Some(MockValue::Str(netinfo_line())),
            MockOp::Exec { argv, .. } if argv[0] == "squid" => Some(rc_out(0, "")),
            MockOp::Exec { argv, .. } if argv[3] == "egl515-batch" => Some(ok_out(
                "argv\t0\t\nverify.h\t0\tzz\nverify.e\t1\t\nverify.l\t1\t\nverify.i\t2\t\n"
                    .as_bytes(),
            )),
            _ => None,
        }));
        let e = verify_gateway(&mock, &p, Some(&bound), &scope).unwrap_err();
        assert!(matches!(e.kind, GatewayVerifyErrorKind::GenerationMismatch));
        assert_eq!(
            e.to_string(),
            format!(
                "verify: the deployed gateway configuration is not the candidate this run \
                 published (the gateway or its configuration changed during the apply); re-run \
                 {SCOPE}egresslock ensure main"
            )
        );

        // Stat identity changed (EGL-394 F1): same bytes, new inode.
        let mock = MockBackend::new();
        mock.set_op_responder(Box::new(|op| match op {
            MockOp::PsNames { .. } => Some(MockValue::StrList(vec![gwname()])),
            MockOp::InspectFormat { .. } => Some(MockValue::Str(netinfo_line())),
            MockOp::Exec { argv, .. } if argv[0] == "squid" => Some(rc_out(0, "")),
            MockOp::Exec { argv, .. } if argv[3] == "egl515-batch" => Some(ok_out(
                format!(
                    "argv\t0\t\nverify.h\t0\t{}\nverify.e\t1\t\nverify.l\t1\t\nverify.i\t0\t\
                     6:8 1234 2026-11-30 01:02:03.456789000 +0000\n",
                    "a".repeat(64)
                )
                .as_bytes(),
            )),
            _ => None,
        }));
        let e = verify_gateway(&mock, &p, Some(&bound), &scope).unwrap_err();
        assert!(matches!(e.kind, GatewayVerifyErrorKind::ConfIdentChanged));
        assert_eq!(
            e.to_string(),
            format!(
                "verify: the deployed gateway configuration changed after the running gateway \
                 loaded it (it was replaced or rewritten during the apply); re-run \
                 {SCOPE}egresslock ensure main"
            )
        );
    }

    #[test]
    fn happy_path_recomputes_the_token_and_matches_the_live_one() {
        let p = profile();
        let scope = scope();
        let g = group("example.org\n");
        let (conf, token) = build_conf(
            &body(std::slice::from_ref(&g)),
            &[(g.1.clone(), g.2.clone())],
        );
        let mock = script_backend(&conf, &[g], http_302(&token));
        verify_gateway(&mock, &p, None, &scope).unwrap();
    }

    #[test]
    fn happy_path_with_bound_state_and_no_groups() {
        let p = profile();
        let scope = scope();
        let (conf, token) = build_conf(&body(&[]), &[]);
        let bound = BoundGatewayState {
            layout: GatewayLayout::Egresslock,
            generation_sha256: to_hex(&sha256(&conf)),
            conf_stat_ident: "6:7 1234 2026-11-30 01:02:03.456789000 +0000".to_owned(),
        };
        let mock = script_backend(&conf, &[], http_302(&token));
        verify_gateway(&mock, &p, Some(&bound), &scope).unwrap();
    }

    #[test]
    fn deployed_conf_read_failure_names_the_container() {
        let p = profile();
        let scope = scope();
        let mock = MockBackend::new();
        mock.set_op_responder(Box::new(|op| match op {
            MockOp::PsNames { .. } => Some(MockValue::StrList(vec![gwname()])),
            MockOp::InspectFormat { .. } => Some(MockValue::Str(netinfo_line())),
            MockOp::Exec { argv, .. } if argv[0] == "test" => Some(rc_out(0, "")),
            MockOp::Exec { argv, .. } if argv[0] == "squid" => Some(rc_out(0, "")),
            MockOp::Exec { argv, .. } if argv[0] == "cat" => Some(err()),
            MockOp::Exec { argv, .. } if argv[3] == "egl515-batch" => Some(ok_out(
                "argv\t0\t\nverify.h\t0\tzz\nverify.e\t1\t\nverify.l\t1\t\nverify.i\t2\t\n"
                    .as_bytes(),
            )),
            _ => None,
        }));
        let e = verify_gateway(&mock, &p, None, &scope).unwrap_err();
        assert!(matches!(
            e.kind,
            GatewayVerifyErrorKind::DeployedConfUnreadable
        ));
        assert_eq!(
            e.to_string(),
            format!(
                "verify: gateway container 'egresslock-gateway-main' could not read the deployed \
                 configuration /etc/squid/egresslock/squid.conf (stopped or mid-restart — e.g. \
                 a concurrent ensure); re-run {SCOPE}egresslock ensure main"
            )
        );
    }

    #[test]
    fn missing_or_malformed_probe_block_is_the_older_egresslock_line() {
        let p = profile();
        let scope = scope();
        // No block at all.
        let plain = body(&[]).into_bytes();
        let mock = script_backend(&plain, &[], http_302(&"a".repeat(64)));
        let e = verify_gateway(&mock, &p, None, &scope).unwrap_err();
        assert!(matches!(e.kind, GatewayVerifyErrorKind::NoLiveProbeBlock));
        assert_eq!(
            e.to_string(),
            format!(
                "verify: the deployed gateway configuration has no live configuration check (it \
                 was generated by an older egresslock); re-run {SCOPE}egresslock ensure main"
            )
        );

        // A block placed AFTER the first http_access line is
        // malformed (begin_line < first_access fails).
        let (conf, token) = build_conf("http_access allow all\nacl x src 1\n", &[]);
        let text = String::from_utf8_lossy(&conf).into_owned();
        let begin = text.find(PROBE_BEGIN).expect("block");
        let end = text.find(PROBE_END).expect("block end") + PROBE_END.len();
        let block = &text[begin..end];
        let head = &text[..begin];
        let tail = &text[end..];
        let malformed = format!("{head}{tail}{block}\n");
        let mock = script_backend(malformed.as_bytes(), &[], http_302(&token));
        let e = verify_gateway(&mock, &p, None, &scope).unwrap_err();
        assert!(matches!(e.kind, GatewayVerifyErrorKind::NoLiveProbeBlock));
    }

    #[test]
    fn edited_deployed_config_fails_the_token_recompute() {
        let p = profile();
        let scope = scope();
        let g = group("example.org\n");
        let (conf, token) = build_conf(
            &body(std::slice::from_ref(&g)),
            &[(g.1.clone(), g.2.clone())],
        );
        // The deployed conf gained one line after generation.
        let mut edited = conf.clone();
        edited.extend_from_slice(b"# late edit\n");
        let mock = script_backend(&edited, std::slice::from_ref(&g), http_302(&token));
        let e = verify_gateway(&mock, &p, None, &scope).unwrap_err();
        assert!(matches!(e.kind, GatewayVerifyErrorKind::EditedConfig));
        assert_eq!(
            e.to_string(),
            format!(
                "verify: the deployed gateway configuration does not match the token embedded in \
                 it (it was edited after generation); re-run {SCOPE}egresslock ensure main"
            )
        );

        // An unsafe quoted reference shape is the same refusal.
        let text = String::from_utf8_lossy(&conf).into_owned();
        let needle = format!("\"{CFGDIR}/allowlist.");
        let at = text.find(&needle).expect("one ref");
        let name_start = at + needle.len();
        let name_end = text[name_start..].find('"').expect("close") + name_start;
        let mut text = text;
        text.replace_range(at..name_end + 1, &format!("\"{CFGDIR}/allowlist.evil\""));
        let mock = script_backend(text.as_bytes(), &[], http_302(&token));
        let e = verify_gateway(&mock, &p, None, &scope).unwrap_err();
        assert!(matches!(e.kind, GatewayVerifyErrorKind::EditedConfig));
    }

    #[test]
    fn group_record_failures_keep_their_precedence() {
        let p = profile();
        let scope = scope();
        let g = group("example.org\n");
        let (conf, _token) = build_conf(
            &body(std::slice::from_ref(&g)),
            &[(g.1.clone(), g.2.clone())],
        );
        // Unreadable group (the batch record is a probe error).
        let conf = conf.clone();
        let mock = MockBackend::new();
        mock.set_op_responder(Box::new(move |op| match op {
            MockOp::PsNames { .. } => Some(MockValue::StrList(vec![gwname()])),
            MockOp::InspectFormat { .. } => Some(MockValue::Str(netinfo_line())),
            MockOp::Exec { argv, .. } if argv[0] == "test" => Some(rc_out(0, "")),
            MockOp::Exec { argv, .. } if argv[0] == "squid" => Some(rc_out(0, "")),
            MockOp::Exec { argv, .. } if argv[0] == "cat" => Some(ok_out(&conf)),
            MockOp::Exec { argv, .. } if argv.contains(&"live.g".to_owned()) => {
                Some(ok_out("g0.h\t2\t\nlive.g\t0\t\nlive.c\t0\t\n".as_bytes()))
            }
            MockOp::Exec { argv, .. } if argv[3] == "egl515-batch" => Some(ok_out(
                "argv\t0\t\nverify.h\t0\tzz\nverify.e\t1\t\nverify.l\t1\t\nverify.i\t2\t\n"
                    .as_bytes(),
            )),
            _ => None,
        }));
        let e = verify_gateway(&mock, &p, None, &scope).unwrap_err();
        assert!(matches!(
            e.kind,
            GatewayVerifyErrorKind::GroupUnreadable { .. }
        ));
        assert_eq!(
            e.to_string(),
            format!(
                "verify: the deployed gateway allowlist file '{}' could not be read; re-run \
                 {SCOPE}egresslock ensure main",
                g.1
            )
        );

        // Corrupted group: the served hash no longer matches the
        // checksum in the name.
        let (conf, token) = build_conf(
            &body(std::slice::from_ref(&g)),
            &[(g.1.clone(), g.2.clone())],
        );
        let wrong_hash = "b".repeat(64);
        let mock = script_backend(
            &conf,
            &[(g.0.clone(), g.1.clone(), wrong_hash)],
            http_302(&token),
        );
        let e = verify_gateway(&mock, &p, None, &scope).unwrap_err();
        assert!(matches!(
            e.kind,
            GatewayVerifyErrorKind::GroupCorrupted { .. }
        ));
        let (conf, _) = build_conf(
            &body(std::slice::from_ref(&g)),
            &[(g.1.clone(), g.2.clone())],
        );
        let g_again = group("example.org\n");
        assert_eq!(
            e.to_string(),
            format!(
                "verify: the deployed gateway allowlist file '{}' no longer matches the checksum \
                 in its name (it was edited or corrupted in place); re-run {SCOPE}egresslock \
                 ensure main",
                g_again.1
            )
        );
        let _ = conf;
    }

    #[test]
    fn live_redirect_and_token_mismatch_are_named() {
        let p = profile();
        let scope = scope();
        let (conf, token) = build_conf(&body(&[]), &[]);
        // A 403 is never a passing token.
        let mock = script_backend(&conf, &[], "HTTP/1.1 403 Forbidden\r\n\r\n".to_owned());
        let e = verify_gateway(&mock, &p, None, &scope).unwrap_err();
        assert!(matches!(e.kind, GatewayVerifyErrorKind::LiveProbeFailed));
        assert_eq!(
            e.to_string(),
            format!(
                "verify: the running gateway did not return the live configuration check \
                 redirect (it may be serving an earlier configuration or be mid-reload, e.g. a \
                 concurrent ensure); re-run {SCOPE}egresslock ensure main"
            )
        );
        // A wrong-token 302: the running instance is stale.
        let other = to_hex(&sha256(b"a different configuration\n"));
        let mock = script_backend(&conf, &[], http_302(&other));
        let e = verify_gateway(&mock, &p, None, &scope).unwrap_err();
        assert!(matches!(e.kind, GatewayVerifyErrorKind::LiveTokenMismatch));
        assert_eq!(
            e.to_string(),
            format!(
                "verify: the running gateway is serving a different configuration than the \
                 deployed /etc/squid/egresslock/squid.conf (the running Squid did not load the \
                 deployed configuration); re-run {SCOPE}egresslock ensure main"
            )
        );
        let _ = token;
    }

    #[test]
    fn live_caps_failure_renders_the_gateway_problem() {
        let p = profile();
        let scope = scope();
        let (conf, token) = build_conf(&body(&[]), &[]);
        // BadCapEff on the live PID 1 pair.
        let conf = conf.clone();
        let live_http = http_302(&token);
        let mock = MockBackend::new();
        mock.set_op_responder(Box::new(move |op| match op {
            MockOp::PsNames { .. } => Some(MockValue::StrList(vec![gwname()])),
            MockOp::InspectFormat { .. } => Some(MockValue::Str(netinfo_line())),
            MockOp::Exec { argv, .. } if argv[0] == "test" => Some(rc_out(0, "")),
            MockOp::Exec { argv, .. } if argv[0] == "squid" => Some(rc_out(0, "")),
            MockOp::Exec { argv, .. } if argv[0] == "cat" => Some(ok_out(&conf)),
            MockOp::Exec { argv, .. } if argv.contains(&"live.g".to_owned()) => Some(ok_out(
                format!(
                    "live.g\t0\t{}\nlive.c\t0\t0000000000000005 1\n",
                    b64_encode(live_http.as_bytes())
                )
                .as_bytes(),
            )),
            MockOp::Exec { argv, .. } if argv[3] == "egl515-batch" => Some(ok_out(
                "argv\t0\t\nverify.h\t0\tzz\nverify.e\t1\t\nverify.l\t1\t\nverify.i\t2\t\n"
                    .as_bytes(),
            )),
            _ => None,
        }));
        let e = verify_gateway(&mock, &p, None, &scope).unwrap_err();
        match &e.kind {
            GatewayVerifyErrorKind::CapsProblem { problem } => {
                assert_eq!(
                    problem,
                    "gateway container 'egresslock-gateway-main' CapEff is \
                     '0000000000000005' (expected all-zero) — the launch-time --cap-drop=all did \
                     not take effect (CVE-2026-94603 flag-discard class); replace the \
                     container/image"
                );
            }
            other => panic!("expected CapsProblem, got {other:?}"),
        }
        assert!(e.to_string().starts_with("verify: gateway container"));
        assert!(!e.to_string().contains("re-run"));
    }

    #[test]
    fn quoted_body_refs_match_the_bash_charset_and_sort() {
        let sha = "a".repeat(64);
        let conf = format!(
            "acl a dstdomain -n \"{CFGDIR}/allowlist.domains.{sha}\"\n\
             acl b dstdomain -n \"{CFGDIR}/allowlist.p443.{sha}\"\n\
             acl a2 dstdomain -n \"{CFGDIR}/allowlist.domains.{sha}\"\n\
             acl x dstdomain -n \"{CFGDIR}/allowlist.evil$\"\n",
        );
        let refs = quoted_body_refs(conf.as_bytes(), CFGDIR);
        // The `$` breaks the quoted-ref charset: the last one never
        // matched; the domains/p443 pair is byte-sorted and deduped.
        assert_eq!(
            refs,
            vec![
                format!("{CFGDIR}/allowlist.domains.{sha}"),
                format!("{CFGDIR}/allowlist.p443.{sha}"),
            ]
        );
    }

    #[test]
    fn live_response_parser_is_exact() {
        let token = "b".repeat(64);
        // A canonical 302 with CRLF headers.
        let raw = format!(
            "HTTP/1.1 302 Found\r\nLocation: http://{GW_LIVE_PROBE_DOMAIN}/live/{token}\r\n\r\nbody"
        );
        assert_eq!(
            parse_live_response(raw.as_bytes()).as_deref(),
            Some(token.as_str())
        );
        // Case-insensitive location, tolerant value whitespace, LF
        // only — but exactly one space between version and status
        // (`^HTTP/1\.[01][[:space:]]302`, like the Bash regex).
        let raw = format!(
            "HTTP/1.0 302 x\nCONTENT-LENGTH: 0\nlocation:  \
             http://{GW_LIVE_PROBE_DOMAIN}/live/{token} \n\ntrailer"
        );
        assert_eq!(
            parse_live_response(raw.as_bytes()).as_deref(),
            Some(token.as_str())
        );
        // Every deviation refuses.
        for bad in [
            &b"HTTP/1.1 403 Forbidden\r\n\r\n"[..],
            b"HTTP/1.1 301 Moved\r\n\r\n",
            b"HTTP/1.1 302 Found\r\n\r\n",
            b"HTTP/2 302\r\n\r\n",
        ] {
            assert_eq!(
                parse_live_response(bad),
                None,
                "{:?}",
                String::from_utf8_lossy(bad)
            );
        }
        let upper = format!(
            "HTTP/1.1 302\r\nLocation: http://{GW_LIVE_PROBE_DOMAIN}/live/{}\r\n\r\n",
            "C".repeat(64)
        );
        assert_eq!(parse_live_response(upper.as_bytes()), None);
        let short =
            format!("HTTP/1.1 302\r\nLocation: http://{GW_LIVE_PROBE_DOMAIN}/live/abc\r\n\r\n");
        assert_eq!(parse_live_response(short.as_bytes()), None);
        // Empty input.
        assert_eq!(parse_live_response(b""), None);
    }

    #[test]
    fn probe_block_token_requires_byte_exact_lines() {
        let token = "c".repeat(64);
        let acl_line = format!("acl egl393_probe_dst dstdomain -n {GW_LIVE_PROBE_DOMAIN}");
        let deny_line =
            format!("deny_info 302:http://{GW_LIVE_PROBE_DOMAIN}/live/{token} egl393_probe_dst");
        let block: Vec<&[u8]> = vec![
            "# EGL-393-LIVE-PROBE BEGIN v1".as_bytes(),
            acl_line.as_bytes(),
            deny_line.as_bytes(),
            "http_access deny egl393_probe_dst".as_bytes(),
            "# EGL-393-LIVE-PROBE END".as_bytes(),
        ];
        assert_eq!(probe_block_token(&block).as_deref(), Some(token.as_str()));
        // A wrong acl destination refuses.
        let mut bad = block.clone();
        bad[1] = b"acl egl393_probe_dst dstdomain -n other.invalid";
        assert_eq!(probe_block_token(&bad), None);
        // An uppercase hex token refuses.
        let upper_deny = format!(
            "deny_info 302:http://{GW_LIVE_PROBE_DOMAIN}/live/{} egl393_probe_dst",
            "C".repeat(64)
        );
        let mut bad = block.clone();
        bad[2] = upper_deny.as_bytes();
        assert_eq!(probe_block_token(&bad), None);
        assert_eq!(probe_block_token(&[]), None);
    }
}
