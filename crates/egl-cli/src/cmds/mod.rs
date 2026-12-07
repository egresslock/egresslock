//! The engine verb handlers (`cmd_*`, Chunk 1.6a).
//!
//! Each handler assumes the shared preflight already ran
//! (`require_nonroot` → `argv_shape_check` → `AccountLock` →
//! conf resolution, `crate::preflight`): a handler receives typed
//! arguments, the resolved account, and the parsed profile config,
//! and owns only its own Bash-parity diagnostics and output.

pub mod allow;
pub mod build_gateway;
pub mod common;
pub mod denied;
pub mod doctor;
pub mod drop_unauth;
pub mod ensure;
pub mod init;
pub mod read;
pub mod teardown;
pub mod verify;

use std::io::Write;
use std::path::Path;

use egl_runtime::backend::RuntimeBackend;
use egl_runtime::context::ScopePrefix;
use egl_sys::process::AccountIdentity;

use crate::preflight::EnvSource;
use crate::stdio::VerbBudgets;

/// The shared profile-verb run context (EGL-696-D4): the account,
/// confdir, budgets, scope, and both sinks — built once in
/// [`crate::engine::profile_class`] and threaded by `&mut`. Residual
/// specifics (the parsed conf, verb arguments, the lock, stdin, the
/// resolved `nft` path, trackers) stay parameters.
pub(crate) struct RunCtx<'a, B: RuntimeBackend> {
    pub backend: &'a B,
    pub env: &'a dyn EnvSource,
    pub account: &'a AccountIdentity,
    pub confdir: &'a Path,
    pub budgets: &'a VerbBudgets,
    pub scope: &'a ScopePrefix,
    pub stderr: &'a mut dyn Write,
    pub stdout: &'a mut dyn Write,
}

/// The single-value emission belt (`emit_token`,
/// `egresslock:8672-8700`): machine-readable outputs are validated
/// before printing so a command substitution can never ingest an
/// internal invariant violation. The error string carries the exact
/// frozen `Error: internal: …` line; the caller renders it to stderr
/// and fails closed (rc 1).
pub(crate) fn emit_token(value: &str, kind: TokenKind) -> Result<String, String> {
    let ok = match kind {
        TokenKind::Ipv4 => crate::argv::cfg_is_ipv4(value),
        TokenKind::Port => crate::argv::cfg_is_port(value),
        TokenKind::NoProxy => {
            let mut parts = value.split(',');
            parts.next().is_some_and(no_proxy_member_ok) && parts.all(no_proxy_member_ok)
        }
        TokenKind::NetName => match value.strip_prefix("egresslock-") {
            Some(rest) => {
                !rest.is_empty()
                    && rest
                        .chars()
                        .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
            }
            None => false,
        },
    };
    if !ok {
        let what = match kind {
            TokenKind::Ipv4 => format!("invalid gateway IP '{value}'"),
            TokenKind::Port => format!("invalid gateway port '{value}'"),
            TokenKind::NoProxy => format!("invalid NO_PROXY value '{value}'"),
            TokenKind::NetName => format!("invalid network name '{value}'"),
        };
        return Err(format!("Error: internal: {what}"));
    }
    Ok(value.to_owned())
}

/// The belt kinds `emit_token` validates (`egresslock:8676-8714`).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum TokenKind {
    /// `cfg_is_ipv4` — `HTTP_PROXY`'s host literal.
    Ipv4,
    /// `cfg_is_port` — decimal (leading zeros tolerated).
    Port,
    /// The `NO_PROXY` comma list (`^\.?[A-Za-z0-9][A-Za-z0-9._-]*(,…)*$`).
    NoProxy,
    /// `^egresslock-[a-z0-9-]+$` — a derived Podman network name.
    NetName,
}

/// `^\.?[A-Za-z0-9][A-Za-z0-9._-]*$` — one `NO_PROXY` list member
/// (`egresslock:8710-8711`): an optional leading dot, an alphanumeric
/// head, then the DNS-ish body.
fn no_proxy_member_ok(s: &str) -> bool {
    let s = s.strip_prefix('.').unwrap_or(s);
    let mut chars = s.chars();
    match chars.next() {
        Some(head) if head.is_ascii_alphanumeric() => {
            chars.all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
        }
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn emit_token_passes_the_frozen_grammars() {
        for (value, kind) in [
            ("10.100.0.2", TokenKind::Ipv4),
            ("0.0.0.0", TokenKind::Ipv4),
            ("3128", TokenKind::Port),
            // `cfg_is_port` tolerates leading-zero spellings.
            ("0443", TokenKind::Port),
            ("localhost,127.0.0.1", TokenKind::NoProxy),
            (".example.com,api.service_1", TokenKind::NoProxy),
            ("egresslock-main", TokenKind::NetName),
            ("egresslock-a9-z", TokenKind::NetName),
        ] {
            assert_eq!(emit_token(value, kind), Ok(value.to_owned()), "{value}");
        }
    }

    #[test]
    fn emit_token_refuses_with_the_exact_internal_lines() {
        for (value, kind, line) in [
            (
                "10.0.0.256",
                TokenKind::Ipv4,
                "Error: internal: invalid gateway IP '10.0.0.256'",
            ),
            (
                "010.0.0.1",
                TokenKind::Ipv4,
                "Error: internal: invalid gateway IP '010.0.0.1'",
            ),
            (
                "1.2.3",
                TokenKind::Ipv4,
                "Error: internal: invalid gateway IP '1.2.3'",
            ),
            (
                "0",
                TokenKind::Port,
                "Error: internal: invalid gateway port '0'",
            ),
            (
                "99999",
                TokenKind::Port,
                "Error: internal: invalid gateway port '99999'",
            ),
            (
                "3128x",
                TokenKind::Port,
                "Error: internal: invalid gateway port '3128x'",
            ),
            (
                "-bad",
                TokenKind::NoProxy,
                "Error: internal: invalid NO_PROXY value '-bad'",
            ),
            (
                "a,,b",
                TokenKind::NoProxy,
                "Error: internal: invalid NO_PROXY value 'a,,b'",
            ),
            (
                "a,b,",
                TokenKind::NoProxy,
                "Error: internal: invalid NO_PROXY value 'a,b,'",
            ),
            (
                "podman0",
                TokenKind::NetName,
                "Error: internal: invalid network name 'podman0'",
            ),
            (
                "egresslock-",
                TokenKind::NetName,
                "Error: internal: invalid network name 'egresslock-'",
            ),
            (
                "egresslock-Up",
                TokenKind::NetName,
                "Error: internal: invalid network name 'egresslock-Up'",
            ),
            (
                "",
                TokenKind::NetName,
                "Error: internal: invalid network name ''",
            ),
        ] {
            assert_eq!(emit_token(value, kind), Err(line.to_owned()), "{value}");
        }
    }

    #[test]
    fn no_proxy_members_take_an_optional_leading_dot() {
        for ok in ["localhost", ".example.com", "a1._-x", "127.0.0.1"] {
            assert!(no_proxy_member_ok(ok), "{ok}");
        }
        for bad in ["", "-bad", ".-bad", "sp ace", "exämple"] {
            assert!(!no_proxy_member_ok(bad), "{bad}");
        }
    }
}
