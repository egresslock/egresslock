//! Profile network convergence — the ARC-11/ARC-67 overlap scan and
//! the strict 5-field `ensure_network` check (EGL-681 P1/D1).
//!
//! Port of the frozen-Bash `ensure_no_overlap` / `ensure_network`
//! pair (`egresslock:1683-1770`) onto the [`RuntimeBackend`] seam,
//! with every host `grep`/`sed` subprocess replaced by the pure-Rust
//! [`parse_podman_network_inspect`] scanner (D1):
//! - **Fail closed loudly on a failed `network ls`** (ARC-67-D3): the
//!   overlap pre-check refuses to run as vacuous —
//!   [`NetworkError::ListFailed`] names the failure and the podman
//!   probe command.
//! - **Foreign subnets parse relaxed** (`cidr_parse_any` parity,
//!   `egl-model::net::AddressRange`, any prefix `0..=32`, canonical
//!   or not): a foreign network the profile policy would reject is
//!   still a collision and fails ensure, never a silent skip
//!   (R-011-1 finding 1).
//! - **The overlap operand is the profile's USABLE range**
//!   (`bridge_gateway()..=anchor_ip()`, Bash `CIDR_FIRST..=CIDR_LAST`)
//!   against each foreign network's occupied range — exact u32 bounds
//!   per `egresslock:1688/:1704`.
//! - **An existing profile network must match exactly** (R-003-3/4/7
//!   finding 4): `driver bridge`, exactly one subnet equal to the
//!   configured CIDR, the standard bridge gateway, IPv6 disabled —
//!   anything else fails closed with the recreate remediation and
//!   never deletes a network running containers may still hold.
//!
//! The scanner handles real Podman JSON (compact or pretty-printed)
//! AND the `tests/lib.sh:1658-1680` mock inspect output, whose
//! line-by-line Bash ancestry left it without the `{` after `[` —
//! a structural JSON parser would reject exactly the test corpus the
//! kit's regression suite pins (D1).
//!
//! EGL-709: once containers attach, real Podman also emits nested
//! `"containers"` / `"ipam_options"` / `"lease_range"` objects whose
//! `"subnets"` entries carry `"ipnet"` (not `"subnet"`). The scanner
//! therefore tracks `{}` depth outside string literals and reads the
//! profile fields only at the top-level network-object depth (and only
//! inside the `"subnets"` array's immediate element objects), so an
//! attached container can never inflate the subnet count.
//!
//! Documented deltas from the frozen Bash text (all fail-closed
//! tightenings or caller-owned renderings):
//! - The five network-drift renderings drop the
//!   `$(ensure_scope_prefix)` — the remediation commands start at
//!   `podman network rm`, and the CLI caller inserts the account
//!   prefix (`cmds/ensure.rs::network_error_line`). A bare `Display`
//!   print loses the account, so any new drift hint must be routed
//!   through that renderer (EGL-705 D5; same rule as `firewall.rs`).
//! - An existing network whose JSON omits `ipv6_enabled` entirely is
//!   REFUSED (Bash's grep only fails on `true|True`, so an absent key
//!   passed); real Podman and the kit mock both always emit it.
//! - A failed `rt_network_create` dies through
//!   [`NetworkError::CreateFailed`] (Bash exits with podman's raw
//!   stderr and no named message).

use std::fmt;
use std::str::FromStr;

use egl_model::net::AddressRange;
use egl_model::policy::ProfileConfig;

use crate::backend::RuntimeBackend;
use crate::kit::KitObjectNames;

/// One parsed `subnets` entry of a Podman network inspect.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct InspectedSubnet {
    /// The subnet CIDR exactly as printed (non-canonical spellings
    /// are preserved for the error messages).
    pub subnet: String,
    /// The gateway Podman recorded for this subnet, when present.
    pub gateway: Option<String>,
}

/// The fields the profile tool depends on, extracted from one
/// `podman network inspect` document.
#[derive(Clone, PartialEq, Eq, Debug, Default)]
pub struct InspectedNetwork {
    /// The `driver` value (`"bridge"` is the only one the policy's
    /// forward path supports, R-003-7 finding 4).
    pub driver: Option<String>,
    /// The first `ipv6_enabled` boolean exactly as printed.
    pub ipv6_enabled: Option<bool>,
    /// True when ANY `ipv6_enabled` occurrence reads `true`/`True`
    /// (the Bash `:1759` whole-document grep parity).
    pub ipv6_any_true: bool,
    /// The `(subnet, gateway)` pairs inside `"subnets": [...]`, in
    /// document order.
    pub subnets: Vec<InspectedSubnet>,
}

/// Extract the profile-relevant fields from a Podman network inspect
/// document (pure Rust, D1).
///
/// A key/value scanner, not a structural JSON parser: it walks
/// `"key"` tokens and reads the value that follows each `:`, so real
/// Podman output (compact or pretty) and the `tests/lib.sh` mock
/// output (missing `{`) parse identically. JSON string escapes are
/// honored inside quoted values, and `{}` depth is tracked outside
/// string literals (EGL-709): `driver`, `ipv6_enabled`, and `subnets`
/// are read only at the top-level network-object depth (1 for real
/// JSON, 0 for the brace-less mock), while `ipv6_any_true` keeps the
/// whole-document fail-closed parity. `subnets` pairs are collected
/// only inside the bracketed region that follows the top-level
/// `"subnets"` key, and only from its immediate element objects.
#[must_use]
pub fn parse_podman_network_inspect(raw: &str) -> InspectedNetwork {
    let mut out = InspectedNetwork::default();
    let bytes = raw.as_bytes();
    let mut i = 0usize;
    let mut brace_depth = 0usize;
    let mut saw_root_brace = false;
    let mut seen_key = false;
    while let Some((key_start, key_len, depth)) = next_key_token_scoped(
        bytes,
        &mut i,
        &mut brace_depth,
        &mut saw_root_brace,
        &mut seen_key,
    ) {
        // Real Podman JSON wraps the network object in `{}`/`[{}]`, so
        // its keys sit one brace deep; the brace-less mock's keys sit
        // at depth 0. Nested `containers`/`ipam_options` keys are
        // deeper and must never win.
        let target_depth = usize::from(saw_root_brace);
        let key = decode_json_string(&raw[key_start + 1..key_start + 1 + key_len]);
        match key.as_str() {
            "driver" => {
                if depth == target_depth {
                    if let Some(value) = next_string_value(bytes, &mut i) {
                        if out.driver.is_none() {
                            out.driver = Some(value);
                        }
                    }
                }
            }
            "ipv6_enabled" => {
                if let Some(value) = next_boolean_value(bytes, &mut i) {
                    // Bash's acceptance grep only fails on
                    // true|True; record every spelling seen, at any
                    // depth (the `:1759` whole-document parity).
                    if matches!(value.as_str(), "true" | "True") {
                        out.ipv6_any_true = true;
                    }
                    if depth == target_depth && out.ipv6_enabled.is_none() {
                        out.ipv6_enabled = Some(value == "true" || value == "True");
                    }
                }
            }
            "subnets" if depth == target_depth => {
                out.subnets.extend(subnets_pairs(bytes, &mut i));
            }
            _ => {}
        }
    }
    out
}

/// The next `"key"` token starting at or after `*i`; advances `*i`
/// past it (or to the end) and yields the raw (unescaped) span plus
/// the `{}` depth at the token.
///
/// Structural braces are counted only outside JSON string literals
/// (the scan below consumes a whole quoted span at a time, so braces
/// and brackets inside values never perturb depth). `saw_root_brace`
/// records whether a `{` preceded the first key token — real Podman
/// JSON — as opposed to the brace-less `tests/lib.sh` mock.
fn next_key_token_scoped(
    bytes: &[u8],
    i: &mut usize,
    brace_depth: &mut usize,
    saw_root_brace: &mut bool,
    seen_key: &mut bool,
) -> Option<(usize, usize, usize)> {
    while *i < bytes.len() {
        match bytes[*i] {
            b'{' => {
                if !*seen_key {
                    *saw_root_brace = true;
                }
                *brace_depth += 1;
                *i += 1;
            }
            b'}' => {
                *brace_depth = brace_depth.saturating_sub(1);
                *i += 1;
            }
            b'"' => {
                let start = *i;
                let mut j = start + 1;
                while j < bytes.len() {
                    match bytes[j] {
                        b'\\' => j += 2,
                        b'"' => {
                            *i = j + 1;
                            *seen_key = true;
                            return Some((start, j - start - 1, *brace_depth));
                        }
                        _ => j += 1,
                    }
                }
                break;
            }
            _ => *i += 1,
        }
    }
    *i = bytes.len();
    None
}

/// The next `"key"` token starting at or after `*i`; advances `*i`
/// past it (or to the end) and yields the raw (unescaped) span.
fn next_key_token(bytes: &[u8], i: &mut usize) -> Option<(usize, usize)> {
    while *i < bytes.len() {
        if bytes[*i] == b'"' {
            let start = *i;
            let mut j = start + 1;
            while j < bytes.len() {
                match bytes[j] {
                    b'\\' => j += 2,
                    b'"' => {
                        // Only a closing quote counts; the caller
                        // decides whether a `:` value follows.
                        *i = j + 1;
                        return Some((start, j - start - 1));
                    }
                    _ => j += 1,
                }
            }
            break;
        }
        *i += 1;
    }
    *i = bytes.len();
    None
}

/// Skip whitespace, expect `:`, skip whitespace again.
fn expect_colon(bytes: &[u8], i: &mut usize) -> bool {
    let mut j = *i;
    while j < bytes.len() && bytes[j].is_ascii_whitespace() {
        j += 1;
    }
    if j >= bytes.len() || bytes[j] != b':' {
        return false;
    }
    j += 1;
    while j < bytes.len() && bytes[j].is_ascii_whitespace() {
        j += 1;
    }
    *i = j;
    true
}

/// The `"value"` string after a key's colon (JSON escapes honored).
fn next_string_value(bytes: &[u8], i: &mut usize) -> Option<String> {
    if !expect_colon(bytes, i) || *i >= bytes.len() || bytes[*i] != b'"' {
        return None;
    }
    let start = *i + 1;
    let mut j = start;
    while j < bytes.len() {
        match bytes[j] {
            b'\\' => j += 2,
            b'"' => {
                *i = j + 1;
                return Some(decode_json_string(
                    std::str::from_utf8(&bytes[start..j]).ok()?,
                ));
            }
            _ => j += 1,
        }
    }
    None
}

/// The bare `true`/`false`/`True` token after a key's colon.
fn next_boolean_value(bytes: &[u8], i: &mut usize) -> Option<String> {
    if !expect_colon(bytes, i) {
        return None;
    }
    let start = *i;
    let mut j = start;
    while j < bytes.len() && bytes[j].is_ascii_alphabetic() {
        j += 1;
    }
    if j == start {
        return None;
    }
    *i = j;
    Some(std::str::from_utf8(&bytes[start..j]).ok()?.to_owned())
}

/// The `(subnet, gateway)` pairs inside the `"subnets": [ ... ]`
/// region, in document order; `*i` is left after the matching `]`.
///
/// Only the array's immediate element objects count (EGL-709): a pair
/// is emitted when an element at `elem_brace_depth == 1` closes and it
/// carried an actual `"subnet"` key. Nested objects such as
/// `"lease_range": {"start_ip": ..., "end_ip": ...}` and the attached
/// containers' `"ipnet"` + `"gateway"` interface entries never produce
/// a phantom subnet. A `"gateway"` printed before its `"subnet"` binds
/// to that subnet because both fields are held per element.
fn subnets_pairs(bytes: &[u8], i: &mut usize) -> Vec<InspectedSubnet> {
    let mut pairs = Vec::new();
    if !expect_colon(bytes, i) || *i >= bytes.len() || bytes[*i] != b'[' {
        return pairs;
    }
    *i += 1;
    let mut bracket_depth = 1usize;
    let mut elem_brace_depth = 0usize;
    let mut cur_subnet: Option<String> = None;
    let mut cur_gateway: Option<String> = None;
    while *i < bytes.len() && bracket_depth > 0 {
        match bytes[*i] {
            b'[' => {
                bracket_depth += 1;
                *i += 1;
            }
            b']' => {
                bracket_depth -= 1;
                *i += 1;
                if bracket_depth == 0 {
                    break;
                }
            }
            b'{' => {
                elem_brace_depth += 1;
                *i += 1;
            }
            b'}' => {
                elem_brace_depth = elem_brace_depth.saturating_sub(1);
                *i += 1;
                if bracket_depth == 1 && elem_brace_depth == 0 {
                    if let Some(subnet) = cur_subnet.take() {
                        pairs.push(InspectedSubnet {
                            subnet,
                            gateway: cur_gateway.take(),
                        });
                    } else {
                        // An element with a gateway but no subnet (an
                        // attached container's `ipnet` entry) is not a
                        // profile subnet.
                        cur_gateway = None;
                    }
                }
            }
            b'"' => {
                let Some((key_start, key_len)) = next_key_token(bytes, i) else {
                    break;
                };
                let key = decode_json_string(
                    std::str::from_utf8(&bytes[key_start + 1..key_start + 1 + key_len])
                        .unwrap_or(""),
                );
                if bracket_depth == 1 && elem_brace_depth == 1 {
                    match key.as_str() {
                        "subnet" => {
                            // One subnet per element; a second one flushes
                            // the first (document order wins).
                            if let Some(done) = cur_subnet.take() {
                                pairs.push(InspectedSubnet {
                                    subnet: done,
                                    gateway: cur_gateway.take(),
                                });
                            }
                            if let Some(value) = next_string_value(bytes, i) {
                                cur_subnet = Some(value);
                            }
                        }
                        "gateway" => {
                            if let Some(value) = next_string_value(bytes, i) {
                                cur_gateway = Some(value);
                            }
                        }
                        _ => {}
                    }
                }
            }
            _ => *i += 1,
        }
    }
    if let Some(done) = cur_subnet.take() {
        pairs.push(InspectedSubnet {
            subnet: done,
            gateway: cur_gateway.take(),
        });
    }
    pairs
}

/// Decode a JSON string body (the span between the quotes).
fn decode_json_string(body: &str) -> String {
    if !body.contains('\\') {
        return body.to_owned();
    }
    let mut out = String::with_capacity(body.len());
    let mut chars = body.chars();
    while let Some(ch) = chars.next() {
        if ch != '\\' {
            out.push(ch);
            continue;
        }
        match chars.next() {
            Some('n') => out.push('\n'),
            Some('t') => out.push('\t'),
            Some('r') => out.push('\r'),
            Some(other) => out.push(other),
            None => out.push('\\'),
        }
    }
    out
}

/// Refuse `ensure` when the profile's subnet overlaps any other
/// Podman network this account can see (ARC-11-D1/D2, ARC-67-D3).
///
/// Fail-closed contract, in Bash's exact shape (`egresslock:1683-1711`):
/// a failed `network ls` is a loud refusal (never an empty scan); an
/// individual foreign inspect failure is skipped (the network stays
/// invisible, exactly as Bash's `|| true`); every `"subnet"` the
/// foreign document lists parses RELAXED (`AddressRange`, any
/// prefix, canonical or not) and overlaps the profile's USABLE range
/// (`bridge_gateway..=anchor_ip`). The profile's own network is
/// exempt — it is the network being converged.
pub fn ensure_no_subnet_overlap<B: RuntimeBackend>(
    backend: &B,
    profile: &ProfileConfig,
) -> Result<(), NetworkError> {
    let names = backend
        .network_ls(None)
        .map_err(|e| NetworkError::ListFailed {
            detail: failure_detail(&e),
        })?;
    let kit = KitObjectNames::for_profile(&profile.name);
    let want = profile.subnet.to_string();
    // The profile's USABLE range (bridge gateway .. anchor), the exact
    // operand Bash passes to cidr_overlaps (`:1688/:1704`).
    let target = AddressRange::from_bits(
        profile.subnet.bridge_gateway().bits(),
        profile.subnet.anchor_ip().bits(),
    );
    for name in &names {
        if name == kit.network_name() {
            continue;
        }
        // An individual inspect error is invisible, never fatal here
        // (Bash `rt_network_inspect ... || true`, `:1698`).
        let Ok(raw) = backend.network_inspect(name, None) else {
            continue;
        };
        for sub in &parse_podman_network_inspect(&raw).subnets {
            if sub.subnet.is_empty() {
                continue;
            }
            if let Ok(foreign) = AddressRange::from_str(&sub.subnet) {
                if target.overlaps(foreign) {
                    return Err(NetworkError::SubnetOverlap {
                        profile: profile.name.as_str().to_owned(),
                        want: want.clone(),
                        foreign_net: name.clone(),
                        foreign_sub: sub.subnet.clone(),
                    });
                }
            }
            // A foreign subnet the relaxed parser rejects (Bash rc 1)
            // is skipped — same as `cidr_parse_any` failing.
        }
    }
    Ok(())
}

/// What `ensure_network` did: the profile network either matches this
/// profile's fixed IPv4-only definition exactly, or is created
/// cleanly (EGL-515 D3 one-inspect window).
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum NetworkEnsureOutcome {
    /// An existing network matched all five checks — reused silently.
    ReusedExisting,
    /// The network was absent (or unreadable) and created with the
    /// profile's fixed subnet and standard bridge gateway.
    Created {
        /// The network name (`egresslock-<profile>`).
        network: String,
        /// The configured subnet.
        subnet: egl_model::net::ProfileSubnet,
        /// The standard bridge gateway the policy rules assume.
        gateway: egl_model::net::StrictIpv4,
    },
}

/// The named refusals of profile network convergence.
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum NetworkError {
    /// `podman network ls` failed — the overlap pre-check cannot run
    /// and refuses loudly (ARC-67-D3).
    ListFailed {
        /// The runtime failure's own wording.
        detail: String,
    },
    /// A foreign Podman network occupies overlapping address space.
    SubnetOverlap {
        /// The profile being converged.
        profile: String,
        /// The profile's configured subnet.
        want: String,
        /// The colliding network's name.
        foreign_net: String,
        /// The colliding subnet exactly as the foreign network printed it.
        foreign_sub: String,
    },
    /// The existing network is not a `bridge` driver network.
    NotBridge {
        /// The network name.
        network: String,
        /// The profile being converged.
        profile: String,
    },
    /// The existing network carries a subnet count other than one.
    SubnetCount {
        /// The network name.
        network: String,
        /// The profile being converged.
        profile: String,
        /// The subnet count found.
        count: usize,
        /// The one subnet the profile requires.
        want: String,
    },
    /// The existing network's single subnet differs from the config.
    SubnetMismatch {
        /// The network name.
        network: String,
        /// The profile being converged.
        profile: String,
        /// The configured subnet.
        want: String,
    },
    /// The existing network's gateway is not the standard bridge
    /// gateway the DNS allow targets.
    GatewayMismatch {
        /// The network name.
        network: String,
        /// The profile being converged.
        profile: String,
        /// The gateway the policy rules assume.
        want: String,
    },
    /// The existing network has IPv6 enabled.
    Ipv6Enabled {
        /// The network name.
        network: String,
        /// The profile being converged.
        profile: String,
    },
    /// Creating the network failed.
    CreateFailed {
        /// The network name.
        network: String,
        /// The runtime failure's own wording.
        detail: String,
    },
}

impl fmt::Display for NetworkError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ListFailed { detail } => write!(
                f,
                "cannot list Podman networks; the subnet-overlap pre-check cannot run \
                 (fail closed): {detail}; check that Podman works for this account: \
                 podman network ls; then re-run this command"
            ),
            Self::SubnetOverlap {
                want,
                foreign_net,
                foreign_sub,
                ..
            } => write!(
                f,
                "profile subnet {want} overlaps existing Podman network '{foreign_net}' \
                 (subnet {foreign_sub}); overlapping routes in one rootless netns are never \
                 benign. Pick a different subnet in the profile config, or remove the \
                 colliding network if it is a leftover:\n  podman network rm '{foreign_net}'"
            ),
            Self::NotBridge { network, profile } => write!(
                f,
                "network '{network}' exists but is not a bridge network; restricted profiles \
                 require driver bridge. Remove and recreate it:\n  podman network rm \
                 '{network}' && egresslock ensure '{profile}'"
            ),
            Self::SubnetCount {
                network,
                profile,
                count,
                want,
            } => write!(
                f,
                "network '{network}' exists with {count} subnets; restricted\nprofiles require \
                 exactly one ({want}). Remove and recreate it:\n  podman network rm '{network}' \
                 && egresslock ensure '{profile}'"
            ),
            Self::SubnetMismatch {
                network,
                profile,
                want,
            } => write!(
                f,
                "network '{network}' exists with a different subnet than the fixed\nprofile \
                 configuration ({want}). Remove and recreate it:\n  podman network rm \
                 '{network}' && egresslock ensure '{profile}'\n(or inspect it with: podman \
                 network inspect '{network}')"
            ),
            Self::GatewayMismatch {
                network,
                profile,
                want,
            } => write!(
                f,
                "network '{network}' exists with an unexpected gateway (expected {want}); the \
                 policy rules assume it. Remove and recreate it:\n  podman network rm \
                 '{network}' && egresslock ensure '{profile}'"
            ),
            Self::Ipv6Enabled { network, profile } => write!(
                f,
                "network '{network}' exists with IPv6 enabled; restricted profiles\nare \
                 IPv4-only. Remove and recreate it:\n  podman network rm '{network}' && \
                 egresslock ensure '{profile}'"
            ),
            Self::CreateFailed { network, detail } => {
                write!(f, "creating Podman network '{network}' failed: {detail}")
            }
        }
    }
}

impl std::error::Error for NetworkError {}

/// The runtime failure's own wording for an operator message: the
/// command's trimmed stderr when it has one, else the taxonomy
/// rendering (Bash captured the raw combined output, `2>&1`).
// Public for `egl-cli`'s `init` verb, which embeds the same detail in
// its single upfront `network_ls` refusal (EGL-383).
pub fn failure_detail(err: &crate::backend::RuntimeError) -> String {
    let stderr = err.stderr_detail();
    if stderr.is_empty() {
        err.to_string()
    } else {
        stderr.to_owned()
    }
}

/// Converge the profile's Podman network: run the overlap scan on
/// both the create and reuse paths (`:1717`), then either bless an
/// exactly-matching existing network or create it with the fixed
/// subnet and the standard bridge gateway (ARC-11-D3 — Netavark
/// cannot pick any other address).
pub fn ensure_profile_network<B: RuntimeBackend>(
    backend: &B,
    profile: &ProfileConfig,
) -> Result<NetworkEnsureOutcome, NetworkError> {
    ensure_no_subnet_overlap(backend, profile)?;
    let kit = KitObjectNames::for_profile(&profile.name);
    let net = kit.network_name();
    let want = profile.subnet.to_string();
    let want_gw = profile.subnet.bridge_gateway();
    // A failed read means "no usable existing network" — fall through
    // to create, exactly as the old existence probe did (EGL-515 D3).
    if let Ok(raw) = backend.network_inspect(net, None) {
        let info = parse_podman_network_inspect(&raw);
        // Bash's exact check order (`:1735-1763`): driver, subnet
        // count, subnet value, gateway, IPv6 — each die is terminal.
        if info.driver.as_deref() != Some("bridge") {
            return Err(NetworkError::NotBridge {
                network: net.to_owned(),
                profile: profile.name.as_str().to_owned(),
            });
        }
        if info.subnets.len() != 1 {
            return Err(NetworkError::SubnetCount {
                network: net.to_owned(),
                profile: profile.name.as_str().to_owned(),
                count: info.subnets.len(),
                want: want.clone(),
            });
        }
        if info.subnets[0].subnet != want {
            return Err(NetworkError::SubnetMismatch {
                network: net.to_owned(),
                profile: profile.name.as_str().to_owned(),
                want: want.clone(),
            });
        }
        if info.subnets[0].gateway.as_deref() != Some(&want_gw.to_string()) {
            return Err(NetworkError::GatewayMismatch {
                network: net.to_owned(),
                profile: profile.name.as_str().to_owned(),
                want: want_gw.to_string(),
            });
        }
        if info.ipv6_enabled != Some(false) || info.ipv6_any_true {
            return Err(NetworkError::Ipv6Enabled {
                network: net.to_owned(),
                profile: profile.name.as_str().to_owned(),
            });
        }
        return Ok(NetworkEnsureOutcome::ReusedExisting);
    }
    backend
        .network_create(net, &want, &want_gw.to_string())
        .map_err(|e| NetworkError::CreateFailed {
            network: net.to_owned(),
            detail: failure_detail(&e),
        })?;
    Ok(NetworkEnsureOutcome::Created {
        network: net.to_owned(),
        subnet: profile.subnet,
        gateway: want_gw,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::backend::RuntimeError;
    use crate::mock::{MockBackend, MockOp, MockValue};
    use egl_model::net::{ProfileSubnet, StrictIpv4};
    use egl_model::policy::{GatewayConfig, ProfileName};
    use std::str::FromStr;

    fn profile_for(subnet: &str) -> ProfileConfig {
        let subnet = ProfileSubnet::from_str(subnet).unwrap();
        let gw_ip = StrictIpv4::from_bits(subnet.bridge_gateway().bits() + 5);
        ProfileConfig::new(
            ProfileName::from_str("main").unwrap(),
            subnet,
            GatewayConfig {
                ip: gw_ip,
                port: egl_model::net::Port::from_str("3128").unwrap(),
                allowlist_filename: "main-allowlist".to_owned(),
            },
        )
    }

    const REAL_COMPACT: &str = "[{\"name\":\"egresslock-main\",\"driver\":\"bridge\",\"ipv6_enabled\":false,\"subnets\":[{\"subnet\":\"10.10.0.0/24\",\"gateway\":\"10.10.0.1\"}]}]";

    const REAL_PRETTY: &str = "[
     {
          \"name\": \"egresslock-main\",
          \"driver\": \"bridge\",
          \"ipv6_enabled\": false,
          \"subnets\": [
               {
                    \"subnet\": \"10.10.0.0/24\",
                    \"gateway\": \"10.10.0.1\"
               }
          ]
     }
]";

    /// `tests/lib.sh:1658-1680` shape: no `{` after `[`, fields on
    /// their own lines, `}` printed without a trailing comma/newline.
    const MOCK_SHAPE: &str = "[
     \"name\": \"egresslock-main\",
     \"network_interface\": \"egresslock-main\",
     \"driver\": \"bridge\",
     \"subnets\": [
          {
               \"subnet\": \"10.10.0.0/24\",
               \"gateway\": \"10.10.0.1\"
          }
     ],
     \"ipv6_enabled\": false
]";

    /// `podman network inspect egresslock-main` on Podman 5.4.2 once
    /// the anchor and gateway containers are attached (EGL-709): the
    /// nested interface entries carry `"ipnet"` + `"gateway"` (never
    /// `"subnet"`), the top-level object carries `ipam_options`, and
    /// each top-level subnet carries a nested `lease_range` object.
    /// The nested `subnets` keys used to inflate the count to 3.
    const PODMAN_542_ATTACHED: &str = r#"[
     {
          "name": "egresslock-main",
          "id": "8b3f9a0c1d2e3f405162738495a6b7c8d9e0f1a2b3c4d5e6f708192a3b4c5d6e",
          "driver": "bridge",
          "network_interface": "podman1",
          "created": "2026-12-02T23:41:07.123456789Z",
          "subnets": [
               {
                    "subnet": "10.199.0.0/24",
                    "gateway": "10.199.0.1",
                    "lease_range": {
                         "start_ip": "10.199.0.2",
                         "end_ip": "10.199.0.253"
                    }
               }
          ],
          "ipv6_enabled": false,
          "internal": false,
          "dns_enabled": true,
          "ipam_options": {
               "driver": "host-local"
          },
          "containers": {
               "0f1e2d3c4b5a69788796a5b4c3d2e1f0": {
                    "name": "egresslock-anchor-main",
                    "interfaces": {
                         "eth0": {
                              "subnets": [
                                   {
                                        "ipnet": "10.199.0.254/24",
                                        "gateway": "10.199.0.1"
                                   }
                              ]
                         }
                    }
               },
               "a1b2c3d4e5f60718293a4b5c6d7e8f90": {
                    "name": "egresslock-gateway-main",
                    "interfaces": {
                         "eth0": {
                              "subnets": [
                                   {
                                        "ipnet": "10.199.0.250/24",
                                        "gateway": "10.199.0.1"
                                   }
                              ]
                         }
                    }
               }
          }
     }
]"#;

    /// `PODMAN_542_ATTACHED` with `containers` and `ipam_options`
    /// hoisted BEFORE the top-level `driver`/`subnets`, plus `{`, `}`,
    /// `[`, `]`, and an escaped quote inside string values (R1/R2).
    const PODMAN_542_PERMUTED: &str = r#"[
     {
          "name": "egresslock-main",
          "containers": {
               "cid0": {
                    "name": "egresslock-anchor-main",
                    "interfaces": {
                         "eth0": {
                              "subnets": [
                                   {
                                        "ipnet": "10.199.0.254/24",
                                        "gateway": "10.199.0.1"
                                   }
                              ]
                         }
                    }
               }
          },
          "ipam_options": { "driver": "host-local" },
          "labels": {
               "note": "brace { } bracket [ ] inside a string",
               "escaped": "a \" quote { } must not perturb depth"
          },
          "driver": "bridge",
          "subnets": [
               {
                    "subnet": "10.199.0.0/24",
                    "gateway": "10.199.0.1"
               }
          ],
          "ipv6_enabled": false
     }
]"#;

    /// Two REAL top-level subnets plus an attached container: the
    /// refusal must count exactly the two top-level entries.
    const PODMAN_542_TWO_SUBNETS: &str = r#"[{"name":"egresslock-main","driver":"bridge","subnets":[{"subnet":"10.199.0.0/24","gateway":"10.199.0.1"},{"subnet":"10.199.9.0/24","gateway":"10.199.9.1"}],"ipv6_enabled":false,"ipam_options":{"driver":"host-local"},"containers":{"cid0":{"name":"egresslock-anchor-main","interfaces":{"eth0":{"subnets":[{"ipnet":"10.199.0.254/24","gateway":"10.199.0.1"}]}}}}}]"#;

    fn attached_profile() -> ProfileConfig {
        profile_for("10.199.0.0/24")
    }

    #[test]
    fn scanner_reads_real_compact_pretty_and_mock_shapes() {
        for raw in [REAL_COMPACT, REAL_PRETTY, MOCK_SHAPE] {
            let info = parse_podman_network_inspect(raw);
            assert_eq!(info.driver.as_deref(), Some("bridge"), "driver in {raw:?}");
            assert_eq!(info.ipv6_enabled, Some(false), "ipv6 in {raw:?}");
            assert!(!info.ipv6_any_true, "ipv6 any in {raw:?}");
            assert_eq!(
                info.subnets,
                vec![InspectedSubnet {
                    subnet: "10.10.0.0/24".to_owned(),
                    gateway: Some("10.10.0.1".to_owned()),
                }],
                "subnets in {raw:?}"
            );
        }
    }

    #[test]
    fn scanner_ignores_attached_container_and_nested_objects() {
        for raw in [PODMAN_542_ATTACHED, PODMAN_542_PERMUTED] {
            let info = parse_podman_network_inspect(raw);
            assert_eq!(
                info.driver.as_deref(),
                Some("bridge"),
                "nested ipam driver must not win in {raw:?}"
            );
            assert_eq!(info.ipv6_enabled, Some(false), "ipv6 in {raw:?}");
            assert!(!info.ipv6_any_true, "ipv6 any in {raw:?}");
            assert_eq!(
                info.subnets,
                vec![InspectedSubnet {
                    subnet: "10.199.0.0/24".to_owned(),
                    gateway: Some("10.199.0.1".to_owned()),
                }],
                "attached-container ipnet entries must not become subnets in {raw:?}"
            );
        }
    }

    #[test]
    fn scanner_never_emits_a_phantom_subnet_from_ipnet() {
        // The attached-container interface element shape placed in the
        // top-level array: an entry carrying `ipnet` + `gateway` but no
        // `subnet` is not a profile subnet (D1).
        let raw = r#"{"driver":"bridge","ipv6_enabled":false,"subnets":[{"ipnet":"10.199.0.254/24","gateway":"10.199.0.1"},{"subnet":"10.199.0.0/24","gateway":"10.199.0.1"}]}"#;
        let info = parse_podman_network_inspect(raw);
        assert_eq!(
            info.subnets,
            vec![InspectedSubnet {
                subnet: "10.199.0.0/24".to_owned(),
                gateway: Some("10.199.0.1".to_owned()),
            }]
        );
    }

    #[test]
    fn scanner_binds_gateway_printed_before_subnet() {
        // Field order inside a subnets element is not fixed: the
        // per-element slots bind either order (D1).
        let raw = r#"{"driver":"bridge","ipv6_enabled":false,"subnets":[{"gateway":"10.199.0.1","subnet":"10.199.0.0/24"}]}"#;
        let info = parse_podman_network_inspect(raw);
        assert_eq!(
            info.subnets,
            vec![InspectedSubnet {
                subnet: "10.199.0.0/24".to_owned(),
                gateway: Some("10.199.0.1".to_owned()),
            }]
        );
    }

    #[test]
    fn ensure_network_reuses_a_match_with_containers_attached() {
        // EGL-709 live shape: the first ensure creates the network and
        // the anchor/gateway attach; the idempotent re-ensure must
        // still see exactly one subnet and reuse it.
        let mock = existing_network_mock(PODMAN_542_ATTACHED.to_owned());
        let outcome = ensure_profile_network(&mock, &attached_profile()).unwrap();
        assert_eq!(outcome, NetworkEnsureOutcome::ReusedExisting);
    }

    #[test]
    fn ensure_network_counts_only_real_top_level_subnets() {
        // Falsifying mutation check: a parser that counts the nested
        // container interface `ipnet` entry reports 3 (or 4), never 2.
        let mock = existing_network_mock(PODMAN_542_TWO_SUBNETS.to_owned());
        let err = ensure_profile_network(&mock, &attached_profile()).unwrap_err();
        assert!(
            matches!(err, NetworkError::SubnetCount { count: 2, .. }),
            "expected exactly two top-level subnets, got {err:?}"
        );
    }

    #[test]
    fn scanner_keeps_multi_subnet_order_and_gateway_drift() {
        let raw = "[
     \"driver\": \"bridge\",
     \"subnets\": [
          {
               \"subnet\": \"10.10.0.0/24\",
               \"gateway\": \"10.10.9.9\"
          },
          {
               \"subnet\": \"10.10.1.0/24\",
               \"gateway\": \"10.10.1.1\"
          }
     ],
     \"ipv6_enabled\": false
]";
        let info = parse_podman_network_inspect(raw);
        assert_eq!(info.subnets.len(), 2);
        assert_eq!(info.subnets[0].subnet, "10.10.0.0/24");
        assert_eq!(info.subnets[0].gateway.as_deref(), Some("10.10.9.9"));
        assert_eq!(info.subnets[1].subnet, "10.10.1.0/24");
        assert_eq!(info.subnets[1].gateway.as_deref(), Some("10.10.1.1"));
    }

    #[test]
    fn scanner_flags_ipv6_true_anywhere() {
        let raw = "{\"ipv6_enabled\": false, \"subnets\": [], \"x\": {\"ipv6_enabled\": true}}";
        let info = parse_podman_network_inspect(raw);
        assert!(info.ipv6_any_true);
        assert_eq!(info.ipv6_enabled, Some(false));
        // A missing key reads as absent, never as a default.
        assert_eq!(parse_podman_network_inspect("[]").driver, None);
    }

    #[test]
    fn scanner_honors_json_escapes() {
        let raw =
            r#"{"driver":"br\"idge","subnets":[{"subnet":"10.0.0.0/8","gateway":"10.0.0.1"}]}"#;
        let info = parse_podman_network_inspect(raw);
        assert_eq!(info.driver.as_deref(), Some("br\"idge"));
        assert_eq!(info.subnets[0].subnet, "10.0.0.0/8");
    }

    #[test]
    fn overlap_scan_fails_closed_loudly_when_ls_fails() {
        let mock = MockBackend::new();
        mock.set_op_responder(Box::new(|op| match op {
            MockOp::NetworkLs { .. } => Some(MockValue::Err(RuntimeError::CommandFailed {
                command: "podman network ls".to_owned(),
                status_code: Some(125),
                stderr: "cannot connect to podman socket".to_owned(),
            })),
            _ => None,
        }));
        let err = ensure_no_subnet_overlap(&mock, &profile_for("10.10.0.0/24")).unwrap_err();
        match &err {
            NetworkError::ListFailed { detail } => {
                assert_eq!(detail, "cannot connect to podman socket");
            }
            other => panic!("expected ListFailed, got {other:?}"),
        }
        assert_eq!(
            err.to_string(),
            "cannot list Podman networks; the subnet-overlap pre-check cannot run (fail closed): \
             cannot connect to podman socket; check that Podman works for this account: podman \
             network ls; then re-run this command"
        );
    }

    #[test]
    fn overlap_scan_refuses_canonical_foreign_overlap() {
        let mock = MockBackend::new();
        let profile = profile_for("10.10.0.0/24");
        mock.set_op_responder(Box::new(|op| match op {
            MockOp::NetworkLs { .. } => {
                Some(MockValue::StrList(vec!["other-net".to_owned()]))
            }
            MockOp::NetworkInspect { .. } => Some(MockValue::Str(
                "{\"driver\":\"bridge\",\"ipv6_enabled\":false,\"subnets\":[{\"subnet\":\"10.10.0.128/25\",\"gateway\":\"10.10.0.129\"}]}".to_owned(),
            )),
            _ => None,
        }));
        let err = ensure_no_subnet_overlap(&mock, &profile).unwrap_err();
        let rendered = err.to_string();
        match err {
            NetworkError::SubnetOverlap {
                profile,
                want,
                foreign_net,
                foreign_sub,
            } => {
                assert_eq!(profile, "main");
                assert_eq!(want, "10.10.0.0/24");
                assert_eq!(foreign_net, "other-net");
                assert_eq!(foreign_sub, "10.10.0.128/25");
            }
            other => panic!("expected SubnetOverlap, got {other:?}"),
        }
        // The usable-range operand: the network and broadcast address
        // themselves are NOT part of the target range.
        assert!(rendered.contains("podman network rm 'other-net'"));
    }

    #[test]
    fn overlap_scan_refuses_non_canonical_foreign_subnet() {
        // R-011-1: `10.199.0.5/25` is non-canonical (masks to
        // 10.199.0.0/25, inside the profile's usable range); the
        // strict parser would reject it, the scan must not skip it.
        let mock = MockBackend::new();
        let profile = profile_for("10.199.0.0/24");
        mock.set_op_responder(Box::new(|op| match op {
            MockOp::NetworkLs { .. } => Some(MockValue::StrList(vec!["foreign".to_owned()])),
            MockOp::NetworkInspect { .. } => Some(MockValue::Str(
                "{\"subnets\":[{\"subnet\":\"10.199.0.5/25\",\"gateway\":\"10.199.0.1\"}]}"
                    .to_owned(),
            )),
            _ => None,
        }));
        assert!(matches!(
            ensure_no_subnet_overlap(&mock, &profile).unwrap_err(),
            NetworkError::SubnetOverlap { foreign_sub, .. } if foreign_sub == "10.199.0.5/25"
        ));
    }

    #[test]
    fn overlap_scan_skips_own_network_and_disjoint_networks() {
        let mock = MockBackend::new();
        let profile = profile_for("10.10.0.0/24");
        mock.set_op_responder(Box::new(|op| match op {
            MockOp::NetworkLs { .. } => Some(MockValue::StrList(vec![
                "egresslock-main".to_owned(),
                "podman".to_owned(),
                "sibling".to_owned(),
            ])),
            MockOp::NetworkInspect { network, .. } => {
                let cidr = if network == "sibling" {
                    "10.11.0.0/24"
                } else {
                    "10.88.0.0/16"
                };
                Some(MockValue::Str(format!(
                    "{{\"subnets\":[{{\"subnet\":\"{cidr}\"}}]}}"
                )))
            }
            _ => None,
        }));
        assert!(ensure_no_subnet_overlap(&mock, &profile).is_ok());
    }

    #[test]
    fn overlap_scan_ignores_individual_inspect_failures() {
        let mock = MockBackend::new();
        let profile = profile_for("10.10.0.0/24");
        mock.set_op_responder(Box::new(|op| match op {
            MockOp::NetworkLs { .. } => Some(MockValue::StrList(vec!["half-broken".to_owned()])),
            MockOp::NetworkInspect { .. } => Some(MockValue::Err(RuntimeError::CommandFailed {
                command: "podman network inspect half-broken".to_owned(),
                status_code: Some(125),
                stderr: "network not found".to_owned(),
            })),
            _ => None,
        }));
        assert!(ensure_no_subnet_overlap(&mock, &profile).is_ok());
    }

    #[test]
    fn ensure_network_reuses_an_exact_match() {
        let mock = MockBackend::new();
        let profile = profile_for("10.10.0.0/24");
        mock.set_op_responder(Box::new(|op| match op {
            MockOp::NetworkLs { .. } => {
                Some(MockValue::StrList(vec!["egresslock-main".to_owned()]))
            }
            MockOp::NetworkInspect { .. } => Some(MockValue::Str(REAL_PRETTY.to_owned())),
            _ => None,
        }));
        let outcome = ensure_profile_network(&mock, &profile).unwrap();
        assert_eq!(outcome, NetworkEnsureOutcome::ReusedExisting);
        // No create call on the reuse path.
        assert!(!mock.calls().iter().any(|c| c.starts_with("network_create")));
    }

    #[test]
    fn ensure_network_creates_when_absent_or_unreadable() {
        let mock = MockBackend::new();
        let profile = profile_for("10.10.0.0/24");
        mock.set_op_responder(Box::new(|op| match op {
            MockOp::NetworkLs { .. } => Some(MockValue::StrList(Vec::new())),
            MockOp::NetworkInspect { .. } => Some(MockValue::Err(RuntimeError::CommandFailed {
                command: "podman network inspect egresslock-main".to_owned(),
                status_code: Some(125),
                stderr: "network not found".to_owned(),
            })),
            MockOp::NetworkCreate {
                network,
                subnet_cidr,
                gateway_ip,
            } => {
                assert_eq!(network, "egresslock-main");
                assert_eq!(subnet_cidr, "10.10.0.0/24");
                assert_eq!(gateway_ip, "10.10.0.1");
                Some(MockValue::Void)
            }
            _ => None,
        }));
        let outcome = ensure_profile_network(&mock, &profile).unwrap();
        match outcome {
            NetworkEnsureOutcome::Created {
                network,
                subnet,
                gateway,
            } => {
                assert_eq!(network, "egresslock-main");
                assert_eq!(subnet.to_string(), "10.10.0.0/24");
                assert_eq!(gateway.to_string(), "10.10.0.1");
            }
            other => panic!("expected Created, got {other:?}"),
        }
        // The scan ran first (the create path is scanned too).
        assert!(mock.calls().iter().any(|c| c == "network_ls timeout=none"));
    }

    fn existing_network_mock(raw: String) -> MockBackend {
        let mock = MockBackend::new();
        mock.set_op_responder(Box::new(move |op| match op {
            MockOp::NetworkLs { .. } => {
                Some(MockValue::StrList(vec!["egresslock-main".to_owned()]))
            }
            MockOp::NetworkInspect { .. } => Some(MockValue::Str(raw.clone())),
            _ => None,
        }));
        mock
    }

    #[test]
    fn ensure_network_refuses_driver_subnet_ipv6_and_gateway_drift() {
        let profile = profile_for("10.10.0.0/24");

        // driver drift (R-003-7 finding 4: macvlan would bypass the
        // bridge forward path entirely).
        let mock = existing_network_mock(
            "{\"driver\":\"macvlan\",\"ipv6_enabled\":false,\"subnets\":[{\"subnet\":\"10.10.0.0/24\",\"gateway\":\"10.10.0.1\"}]}".to_owned(),
        );
        let err = ensure_profile_network(&mock, &profile).unwrap_err();
        assert!(matches!(err, NetworkError::NotBridge { .. }));
        assert_eq!(
            err.to_string(),
            "network 'egresslock-main' exists but is not a bridge network; restricted profiles \
             require driver bridge. Remove and recreate it:\n  podman network rm \
             'egresslock-main' && egresslock ensure 'main'"
        );

        // multi-subnet refusal — Bash's exact wrapped text.
        let mock = existing_network_mock(
            "{\"driver\":\"bridge\",\"ipv6_enabled\":false,\"subnets\":[{\"subnet\":\"10.10.0.0/24\",\"gateway\":\"10.10.0.1\"},{\"subnet\":\"10.10.9.0/24\",\"gateway\":\"10.10.9.1\"}]}".to_owned(),
        );
        let err = ensure_profile_network(&mock, &profile).unwrap_err();
        assert!(matches!(err, NetworkError::SubnetCount { count: 2, .. }));
        assert_eq!(
            err.to_string(),
            "network 'egresslock-main' exists with 2 subnets; restricted\nprofiles require \
             exactly one (10.10.0.0/24). Remove and recreate it:\n  podman network rm \
             'egresslock-main' && egresslock ensure 'main'"
        );

        // subnet drift.
        let mock = existing_network_mock(
            "{\"driver\":\"bridge\",\"ipv6_enabled\":false,\"subnets\":[{\"subnet\":\"10.99.0.0/24\",\"gateway\":\"10.99.0.1\"}]}".to_owned(),
        );
        let err = ensure_profile_network(&mock, &profile).unwrap_err();
        assert!(matches!(err, NetworkError::SubnetMismatch { .. }));
        assert_eq!(
            err.to_string(),
            "network 'egresslock-main' exists with a different subnet than the fixed\nprofile \
             configuration (10.10.0.0/24). Remove and recreate it:\n  podman network rm \
             'egresslock-main' && egresslock ensure 'main'\n(or inspect it with: podman network \
             inspect 'egresslock-main')"
        );

        // gateway drift (the DNS allow targets the standard one).
        let mock = existing_network_mock(
            "{\"driver\":\"bridge\",\"ipv6_enabled\":false,\"subnets\":[{\"subnet\":\"10.10.0.0/24\",\"gateway\":\"10.10.0.254\"}]}".to_owned(),
        );
        let err = ensure_profile_network(&mock, &profile).unwrap_err();
        assert!(matches!(err, NetworkError::GatewayMismatch { .. }));
        assert_eq!(
            err.to_string(),
            "network 'egresslock-main' exists with an unexpected gateway (expected 10.10.0.1); \
             the policy rules assume it. Remove and recreate it:\n  podman network rm \
             'egresslock-main' && egresslock ensure 'main'"
        );

        // IPv6 enabled — Bash's wrapped text.
        let mock = existing_network_mock(
            "{\"driver\":\"bridge\",\"ipv6_enabled\":true,\"subnets\":[{\"subnet\":\"10.10.0.0/24\",\"gateway\":\"10.10.0.1\"}]}".to_owned(),
        );
        let err = ensure_profile_network(&mock, &profile).unwrap_err();
        assert!(matches!(err, NetworkError::Ipv6Enabled { .. }));
        assert_eq!(
            err.to_string(),
            "network 'egresslock-main' exists with IPv6 enabled; restricted profiles\nare \
             IPv4-only. Remove and recreate it:\n  podman network rm 'egresslock-main' && \
             egresslock ensure 'main'"
        );

        // The tightening: an ipv6_enabled key that is absent refuses
        // (Bash's grep would pass it).
        let mock = existing_network_mock(
            "{\"driver\":\"bridge\",\"subnets\":[{\"subnet\":\"10.10.0.0/24\",\"gateway\":\"10.10.0.1\"}]}".to_owned(),
        );
        assert!(matches!(
            ensure_profile_network(&mock, &profile).unwrap_err(),
            NetworkError::Ipv6Enabled { .. }
        ));
    }

    #[test]
    fn ensure_network_runs_the_overlap_scan_on_the_reuse_path() {
        // EGL-67/:1717 parity: the exists-and-matches path scans too —
        // a colliding network created later still fails ensure.
        let mock = MockBackend::new();
        let profile = profile_for("10.10.0.0/24");
        mock.set_op_responder(Box::new(|op| match op {
            MockOp::NetworkLs { .. } => Some(MockValue::StrList(vec![
                "egresslock-main".to_owned(),
                "colliding".to_owned(),
            ])),
            MockOp::NetworkInspect { network, .. } => {
                let cidr = if network == "colliding" {
                    "10.10.0.0/23"
                } else {
                    "10.10.0.0/24"
                };
                Some(MockValue::Str(format!(
                    "{{\"driver\":\"bridge\",\"ipv6_enabled\":false,\"subnets\":[{{\"subnet\":\"{cidr}\",\"gateway\":\"10.10.0.1\"}}]}}"
                )))
            }
            _ => None,
        }));
        assert!(matches!(
            ensure_profile_network(&mock, &profile).unwrap_err(),
            NetworkError::SubnetOverlap { foreign_net, .. } if foreign_net == "colliding"
        ));
    }

    #[test]
    fn ensure_network_names_a_failed_create() {
        let mock = MockBackend::new();
        let profile = profile_for("10.10.0.0/24");
        mock.set_op_responder(Box::new(|op| match op {
            MockOp::NetworkLs { .. } => Some(MockValue::StrList(Vec::new())),
            MockOp::NetworkInspect { .. } => Some(MockValue::Err(RuntimeError::CommandFailed {
                command: "podman network inspect egresslock-main".to_owned(),
                status_code: Some(125),
                stderr: "not found".to_owned(),
            })),
            MockOp::NetworkCreate { .. } => Some(MockValue::Err(RuntimeError::CommandFailed {
                command: "podman network create".to_owned(),
                status_code: Some(1),
                stderr: "invalid network name".to_owned(),
            })),
            _ => None,
        }));
        let err = ensure_profile_network(&mock, &profile).unwrap_err();
        assert!(matches!(err, NetworkError::CreateFailed { .. }));
        assert_eq!(
            err.to_string(),
            "creating Podman network 'egresslock-main' failed: invalid network name"
        );
    }
}
