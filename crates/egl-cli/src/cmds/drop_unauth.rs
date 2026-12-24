//! `egresslock drop-unauthorized PROFILE PORT` (Chunk 1.6c,
//! EGL-686 D2 / EGL-317, ER-EGL-305-3 F1): the operator recovery
//! for a `disallow --direct` that failed after the ruleset swap —
//! ends leftover connections on the revoked port that the live
//! policy no longer allows, through the same selection model the
//! success path used (earlier DNS addresses, accepted destinations,
//! gateway-source rows, peer direction — `conntrack_reconcile_port`,
//! `egresslock:3627-3636`), and prints the completion line only
//! after a fresh witness pass finds no targeted residue. Safe to
//! repeat; conntrack only; already under the exclusive engine lock.

use std::io::{self, Write};
use std::str::FromStr;

use crate::preflight::ParsedConf;
use egl_model::diag::ExitCode;
use egl_model::net::Port;
use egl_runtime::backend::RuntimeBackend;
use egl_runtime::conntrack::{conntrack_reconcile_port, AcceptedBasis, ConntrackScope};

use super::common::resolve_tool;
use crate::preflight::EnvSource;
use egl_runtime::bins::NetnsTool;

/// The `cmd_drop_unauthorized` entry (`egresslock:10784-10808`).
///
/// `conf` is the engine's resolved profile config; `port` is the
/// raw argv token (already `cfg_is_port`-validated by the argv
/// shape check) — the handler canonicalizes it
/// (`0443` → `443`, R-EGL-310-16 F3) so the readback, the deletes,
/// and the survivor witness all name the same port.
pub fn cmd_drop_unauthorized<B: RuntimeBackend>(
    backend: &B,
    env: &dyn EnvSource,
    conf: &ParsedConf,
    port: &str,
    stderr: &mut dyn Write,
    stdout: &mut dyn Write,
) -> io::Result<ExitCode> {
    let profile = &conf.profile.name;
    // `cfg_port_canon`: canonical decimal, validated pre-lock — a
    // failure here is the unreachable class and renders the frozen
    // argv line.
    let port = match Port::from_str(port) {
        Ok(port) => port,
        Err(_) => {
            writeln!(stderr, "Error: invalid port '{port}' (expected 1-65535).")?;
            return Ok(ExitCode::Usage);
        }
    };
    let nft_bin = match resolve_tool(NetnsTool::Nft, env) {
        Ok(bin) => bin,
        Err(err) => {
            writeln!(stderr, "Error: {err}")?;
            return Ok(ExitCode::FailClosed);
        }
    };
    let conntrack_bin = match resolve_tool(NetnsTool::Conntrack, env) {
        Ok(bin) => bin,
        Err(err) => {
            writeln!(stderr, "Error: {err}")?;
            return Ok(ExitCode::FailClosed);
        }
    };
    // The reconcile basis is the LIVE post-swap chain (EGL-502-D2):
    // this is recovery, not a proved run.
    let scope = ConntrackScope {
        profile: profile.clone(),
        subnet: conf.profile.subnet,
        gateway_ip: conf.profile.gateway.ip,
    };
    let retry_command = format!("egresslock drop-unauthorized {} {}", profile.as_str(), port);
    let mut warnings: Vec<String> = Vec::new();
    let reconciled = conntrack_reconcile_port(
        backend,
        &conntrack_bin,
        &nft_bin,
        &scope,
        port,
        // No pin addresses to skip: the caller's `pin_ips` argument
        // is only for the re-ensure flush; this is the bare port.
        &[],
        // The witness pass fails closed on any unauthorized
        // candidate (EGL-295) — the completion line is unreachable
        // while a targeted connection remains.
        true,
        &retry_command,
        &AcceptedBasis::LiveChain,
        &mut warnings,
    );
    for warning in &warnings {
        writeln!(stderr, "{warning}")?;
    }
    match reconciled {
        Ok(()) => {
            writeln!(
                stdout,
                "drop-unauthorized: no leftover connection on port {port} remains that profile \
                 '{}' does not allow, for the connections this run could observe",
                profile.as_str()
            )?;
            Ok(ExitCode::Ok)
        }
        Err(err) => {
            writeln!(stderr, "Error: {err}")?;
            Ok(ExitCode::FailClosed)
        }
    }
}
