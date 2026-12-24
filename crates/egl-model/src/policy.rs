//! Policy grammar and configuration seed types (D3).
//!
//! Bash-parity sources:
//! - Profile names — the conf loader's grammar check
//!   (`egresslock:3924-3936`): `^[a-z0-9][a-z0-9-]*$`, capped at 63
//!   bytes (EGL-811), with `all` reserved by `teardown all` and
//!   `v6deny` reserved by the shared IPv6-deny chain.
//! - Host / allowlist grammar — `allow_entry_ok`
//!   (`egresslock:9619-9639`), `denied_entry_ok`
//!   (`egresslock:9650-9660`), and the conf `allow-host` arm
//!   (`egresslock:3990-4026`): optional leading `.` suffix wildcard,
//!   first char after it ASCII alnum, remaining chars
//!   `[A-Za-z0-9._-]`, **no trailing dot**, non-IPv4 for proxy
//!   allowlist entries — probed after stripping an optional leading
//!   dot so `.10.1.2.3` is `Ipv4Literal`, not a suffix wildcard
//!   (ARC-51, `tests/test-engine.sh:4799`) — `<= 253` bytes total and `1..=63` bytes per
//!   dot-separated label after stripping the leading dot, and `${`
//!   rejected as the removed env-var interpolation feature (EGL-454).
//!
//! The seed types (`ProfileConfig`, `GenerationDigest`,
//! `CompiledGeneration`) carry the shapes Chunks 1.4–1.6 fill in; they
//! are validated value types now so later chunks only add loaders and
//! compilers around them.

use std::fmt;
use std::str::FromStr;

use crate::net::{Port, PortError, StrictIpv4};

/// Maximum profile-name length in bytes (EGL-811): 63 characters.
///
/// Linux `NAME_MAX` is 255 bytes and derived names add fixed prefixes
/// (`egresslock-proxy-<p>.env` adds 21 bytes — 84 at 63 chars;
/// container/gateway names add up to 19), so a 63-byte cap keeps every
/// derived path/component well under the OS limit while leaving the
/// 1023-byte signal lines intact.
pub const PROFILE_NAME_MAX_LEN: usize = 63;

/// A profile name: `^[a-z0-9][a-z0-9-]*$` and 1..=63 bytes, never a
/// reserved word.
///
/// A leading `-` would read as a flag-like token in argv (ARC-59-D1);
/// uppercase and underscores were never loadable.
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Debug)]
pub struct ProfileName(String);

impl ProfileName {
    /// The name as written.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// The canonical profile-name syntax contract: ASCII
    /// `^[a-z0-9][a-z0-9-]{0,62}$` — 1..=63 bytes, first byte
    /// `[a-z0-9]`, remaining bytes `[a-z0-9-]`.
    ///
    /// Reserved words (`all`, `v6deny`) satisfy this syntax and are a
    /// separate check ([`Self::reserved_reason`]). This is the single
    /// source of truth every CLI/setup boundary delegates to (EGL-811
    /// D1); pre-cap cleanup paths that must name an existing >63-byte
    /// profile use their own explicit escape hatch instead.
    #[must_use]
    pub fn is_valid_syntax(s: &str) -> bool {
        let bytes = s.as_bytes();
        if bytes.is_empty() || bytes.len() > PROFILE_NAME_MAX_LEN {
            return false;
        }
        let first_ok = bytes[0].is_ascii_lowercase() || bytes[0].is_ascii_digit();
        first_ok
            && bytes[1..]
                .iter()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'-')
    }

    /// Which reservation a token hits, if any — kept public so call
    /// sites can emit the exact Bash messages that name the consumer
    /// (`teardown all` / the `p_v6deny` chain) before falling back to
    /// the generic grammar error.
    #[must_use]
    pub fn reserved_reason(name: &str) -> Option<&'static str> {
        match name {
            "all" => Some("'all' is used by 'egresslock teardown all'"),
            "v6deny" => Some("'v6deny' derives the shared IPv6-deny chain 'p_v6deny'"),
            _ => None,
        }
    }
}

impl fmt::Display for ProfileName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Parse failure for [`ProfileName`].
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum ProfileNameError {
    /// Not `^[a-z0-9][a-z0-9-]*$` within 1..=63 bytes.
    Syntax,
    /// `all` or `v6deny` — reserved words, never profile names
    /// (`egresslock:3924-3936`).
    Reserved,
}

impl fmt::Display for ProfileNameError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Syntax => f.write_str(
                "invalid profile name (expected [a-z0-9][a-z0-9-]*, 1-63 chars, must not start with '-')",
            ),
            Self::Reserved => f.write_str(
                "profile name is reserved (it names a teardown selector or the shared IPv6-deny chain); rename this profile and its conf file",
            ),
        }
    }
}

impl std::error::Error for ProfileNameError {}

impl FromStr for ProfileName {
    type Err = ProfileNameError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        if Self::reserved_reason(s).is_some() {
            return Err(ProfileNameError::Reserved);
        }
        if !Self::is_valid_syntax(s) {
            return Err(ProfileNameError::Syntax);
        }
        Ok(Self(s.to_owned()))
    }
}

/// A host token: an exact name or a leading-dot suffix wildcard
/// (`cfg_host_literal` + the conf `allow-host` arm parity).
///
/// IPv4-literal *shape* is allowed here (a `allow-host` destination may
/// be an IP); the proxy allowlist rejects it separately
/// ([`AllowEntry`]). A leftover `${VAR}` is the removed interpolation
/// feature, not hostname syntax, and fails with its own error
/// (EGL-454) — the engine never reads its environment to pick a
/// destination.
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Debug)]
pub struct DomainPattern(String);

impl DomainPattern {
    /// The pattern exactly as written (a leading `.` keeps its
    /// suffix meaning; callers never normalize stored policy text).
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// True if this is a leading-dot suffix pattern (`.example.com`)
    /// rather than an exact name.
    #[must_use]
    pub fn is_suffix(&self) -> bool {
        self.0.starts_with('.')
    }
}

impl fmt::Display for DomainPattern {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Parse failure for [`DomainPattern`].
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum DomainError {
    /// A leftover `${VAR}` / `${VAR:-default}` (EGL-454): write the
    /// host as a literal name; site-specific confs are generated
    /// outside egresslock.
    EnvInterpolation,
    /// Not `^\.?[A-Za-z0-9][A-Za-z0-9._-]*$`.
    Syntax,
    /// Trailing dot (`name.`, `.name.`) — squid can never match it
    /// (EGL-147-D2); reject, do not normalize.
    TrailingDot,
    /// Host longer than 253 bytes after stripping the leading dot.
    TooLong,
    /// A `.`-separated label outside `1..=63` bytes (`a..b` included).
    LabelLength,
}

impl fmt::Display for DomainError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::EnvInterpolation => f.write_str(
                "env-var interpolation is not supported; write the host as a literal name (no ${VAR})",
            ),
            Self::Syntax => f.write_str(
                "invalid host name (expected optional leading '.' then a letter/digit, then letters, digits, '.', '_' or '-')",
            ),
            Self::TrailingDot => {
                f.write_str("host has a trailing dot — entries are bare names")
            }
            Self::TooLong => {
                f.write_str("host exceeds DNS length limits (host must be at most 253 bytes)")
            }
            Self::LabelLength => f.write_str(
                "host exceeds DNS length limits (each dot-separated part must be 1-63 bytes)",
            ),
        }
    }
}

impl std::error::Error for DomainError {}

impl FromStr for DomainPattern {
    type Err = DomainError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        // EGL-454 first: name the removed feature.
        if s.contains("${") {
            return Err(DomainError::EnvInterpolation);
        }
        let bytes = s.as_bytes();
        if bytes.is_empty() {
            return Err(DomainError::Syntax);
        }
        // Optional leading '.' suffix wildcard, then the body: first
        // char ASCII alnum, rest in [A-Za-z0-9._-].
        let body: &[u8] = if bytes[0] == b'.' { &bytes[1..] } else { bytes };
        let shape_ok = body.first().is_some_and(|b| b.is_ascii_alphanumeric())
            && body[1..]
                .iter()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'));
        if !shape_ok {
            return Err(DomainError::Syntax);
        }
        // Trailing dot is checked BEFORE stripping the leading dot, so
        // `.name.` is trailing-dot while `.name` stays a valid suffix.
        if bytes.last() == Some(&b'.') {
            return Err(DomainError::TrailingDot);
        }
        let probe = s.strip_prefix('.').unwrap_or(s);
        if probe.len() > 253 {
            return Err(DomainError::TooLong);
        }
        for label in probe.split('.') {
            // A trailing dot was already rejected, so an empty label
            // here is a mid-name one (`a..b`).
            if label.is_empty() || label.len() > 63 {
                return Err(DomainError::LabelLength);
            }
        }
        Ok(Self(s.to_owned()))
    }
}

/// A `allow-host` destination: a strict IPv4 address or a
/// [`DomainPattern`]. An IPv4-shaped token that fails strict parsing
/// (`10.0.0.256`) stays acceptable as a domain-shaped host — exactly
/// what the Bash charset grammar allows.
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Debug)]
pub enum DirectHost {
    Ip(StrictIpv4),
    Domain(DomainPattern),
}

impl fmt::Display for DirectHost {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Ip(ip) => write!(f, "{ip}"),
            Self::Domain(d) => write!(f, "{d}"),
        }
    }
}

/// Parse failure for [`DirectHost`].
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct DirectHostError(pub DomainError);

impl fmt::Display for DirectHostError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(f)
    }
}

impl std::error::Error for DirectHostError {}

impl FromStr for DirectHost {
    type Err = DirectHostError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        // Strict IPv4 first: dotted-quad shape also passes the host
        // grammar, so the order decides the type.
        if let Ok(ip) = StrictIpv4::from_str(s) {
            return Ok(Self::Ip(ip));
        }
        DomainPattern::from_str(s)
            .map(Self::Domain)
            .map_err(DirectHostError)
    }
}

/// One `allow-host HOST:PORT` direct rule.
#[derive(Clone, PartialEq, Eq, Hash, Debug)]
pub struct DirectRule {
    pub host: DirectHost,
    pub port: Port,
}

impl fmt::Display for DirectRule {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "allow-host {}:{}", self.host, self.port)
    }
}

/// Parse failure for [`DirectRule`].
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum DirectRuleError {
    /// The rule token is not `HOST:PORT`.
    MissingPort,
    /// The host half failed the host grammar.
    Host(DomainError),
    /// The port half failed port parsing.
    Port(PortError),
}

impl fmt::Display for DirectRuleError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MissingPort => f.write_str("allow-host needs HOST:PORT"),
            Self::Host(e) => write!(f, "{e}"),
            Self::Port(e) => write!(f, "{e}"),
        }
    }
}

impl std::error::Error for DirectRuleError {}

impl FromStr for DirectRule {
    type Err = DirectRuleError;

    /// Parse the `HOST:PORT` token of a conf `allow-host` rule
    /// (splitting at the last colon, `egresslock:3996-4005`).
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let (host, port) = match s.rsplit_once(':') {
            Some((h, p)) if !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()) => {
                (h, Some(Port::from_str(p).map_err(DirectRuleError::Port)?))
            }
            Some(_) => return Err(DirectRuleError::MissingPort),
            None => (s, None),
        };
        let host = DirectHost::from_str(host).map_err(|e| DirectRuleError::Host(e.0))?;
        let port = port.ok_or(DirectRuleError::MissingPort)?;
        Ok(Self { host, port })
    }
}

/// One proxy allowlist entry: `name` or `name:port`, never an IPv4
/// literal (`allow_entry_ok` parity, ARC-51: hiding IPv4 403s made the
/// EGL-17 incident undiagnosable).
#[derive(Clone, PartialEq, Eq, Hash, Debug)]
pub struct AllowEntry {
    pub host: DomainPattern,
    pub port: Option<Port>,
}

impl fmt::Display for AllowEntry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.port {
            Some(p) => write!(f, "{}:{}", self.host, p),
            None => write!(f, "{}", self.host),
        }
    }
}

/// Parse failure for [`AllowEntry`].
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum AllowEntryError {
    /// Neither the `HOST[:PORT]` shapes matched.
    Syntax,
    /// Host-grammar failure (env interpolation, charset, trailing dot,
    /// DNS length caps).
    Host(DomainError),
    /// The port half failed port parsing.
    Port(PortError),
    /// An IPv4 literal — never an allowlist entry.
    Ipv4Literal,
}

impl fmt::Display for AllowEntryError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Syntax => f.write_str("invalid allowlist entry (expected HOST or HOST:PORT)"),
            Self::Host(e) => write!(f, "{e}"),
            Self::Port(e) => write!(f, "{e}"),
            Self::Ipv4Literal => f.write_str(
                "an IPv4 address is not an allowlist entry (the deny log lists IPv4 candidates separately)",
            ),
        }
    }
}

impl std::error::Error for AllowEntryError {}

impl FromStr for AllowEntry {
    type Err = AllowEntryError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        // Split at the last colon only when a digit-only tail follows
        // (the host charset never contains ':'); anything else with a
        // colon is a shape error.
        let (host_str, port_str) = match s.rsplit_once(':') {
            Some((h, p)) if !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()) => (h, Some(p)),
            Some(_) => return Err(AllowEntryError::Syntax),
            None => (s, None),
        };
        // `allow_entry_ok`'s two regexes pin the whole token before
        // any split: the host part is never empty and never contains
        // a second colon (`a:b:443`, `:443`) — plain shape rejects,
        // never a host/port classification.
        if host_str.is_empty() || host_str.contains(':') {
            return Err(AllowEntryError::Syntax);
        }
        let port = match port_str {
            Some(p) => Some(Port::from_str(p).map_err(AllowEntryError::Port)?),
            None => None,
        };
        // cfg_host_literal runs before the charset grammar (EGL-454).
        if host_str.contains("${") {
            return Err(AllowEntryError::Host(DomainError::EnvInterpolation));
        }
        let host = DomainPattern::from_str(host_str).map_err(AllowEntryError::Host)?;
        // An IPv4 literal host is rejected after the grammar checks,
        // exactly where `cfg_is_ipv4` sits in `allow_entry_ok` —
        // which strips `${host#.}` before the probe, so a leading-dot
        // suffix spelling of an IPv4 literal (`.10.1.2.3`) is
        // `Ipv4Literal`, never a wildcard (ARC-51,
        // `tests/test-engine.sh:4799`).
        let probe = host.as_str().strip_prefix('.').unwrap_or(host.as_str());
        if StrictIpv4::from_str(probe).is_ok() {
            return Err(AllowEntryError::Ipv4Literal);
        }
        Ok(Self { host, port })
    }
}

/// One deny-log candidate: an allowlist entry OR an IPv4 literal
/// `host[:port]` (`denied_entry_ok` parity, EGL-18-D1 — keeping IPv4
/// candidates visible is what made the EGL-17 incident diagnosable).
#[derive(Clone, PartialEq, Eq, Hash, Debug)]
pub enum DeniedCandidate {
    Entry(AllowEntry),
    Ipv4 {
        host: StrictIpv4,
        port: Option<Port>,
    },
}

impl fmt::Display for DeniedCandidate {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Entry(e) => write!(f, "{e}"),
            Self::Ipv4 { host, port } => match port {
                Some(p) => write!(f, "{host}:{p}"),
                None => write!(f, "{host}"),
            },
        }
    }
}

/// Parse failure for [`DeniedCandidate`].
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum DeniedCandidateError {
    /// Neither the allowlist grammar nor the strict IPv4 branch
    /// matched (injection payloads fail both).
    Syntax,
}

impl fmt::Display for DeniedCandidateError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(
            "not a valid deny-log candidate (expected a name, name:port, or IPv4 host[:port])",
        )
    }
}

impl std::error::Error for DeniedCandidateError {}

impl FromStr for DeniedCandidate {
    type Err = DeniedCandidateError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        if let Ok(entry) = AllowEntry::from_str(s) {
            return Ok(Self::Entry(entry));
        }
        // IPv4 branch: optional port after the last colon, then a
        // strict IPv4 host.
        let (host_str, port) = match s.rsplit_once(':') {
            Some((h, p)) if !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()) => (
                h,
                Some(Port::from_str(p).map_err(|_| DeniedCandidateError::Syntax)?),
            ),
            Some(_) => return Err(DeniedCandidateError::Syntax),
            None => (s, None),
        };
        let host = StrictIpv4::from_str(host_str).map_err(|_| DeniedCandidateError::Syntax)?;
        Ok(Self::Ipv4 { host, port })
    }
}

/// The gateway endpoint of a profile (EGL-181-D1; v1 `profile.conf`
/// `[network]` gateway fields).
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct GatewayConfig {
    pub ip: StrictIpv4,
    pub port: Port,
}

/// One loaded profile (`profile NAME SUBNET` block + its rules).
///
/// Seed type for Chunk 1.4's conf loader: field-level validation lives
/// in the member types; cross-field checks (gateway IP inside the
/// subnet's usable range) land with the loader that has both values.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct ProfileConfig {
    pub name: ProfileName,
    pub subnet: crate::net::ProfileSubnet,
    pub gateway: GatewayConfig,
    /// Squid read_timeout override (EGL-116); positive integer
    /// seconds, default 900.
    pub read_timeout_secs: u32,
    pub direct_rules: Vec<DirectRule>,
}

/// The default `read_timeout` in seconds (EGL-116).
pub const DEFAULT_READ_TIMEOUT_SECS: u32 = 900;

impl ProfileConfig {
    /// A profile with the default read timeout and no direct rules.
    #[must_use]
    pub fn new(
        name: ProfileName,
        subnet: crate::net::ProfileSubnet,
        gateway: GatewayConfig,
    ) -> Self {
        Self {
            name,
            subnet,
            gateway,
            read_timeout_secs: DEFAULT_READ_TIMEOUT_SECS,
            direct_rules: Vec::new(),
        }
    }
}

/// BL-2 generation identity: the SHA-256 digest binding a compiled
/// policy generation to its inputs (EGL-503). Displayed as lowercase
/// hex.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub struct GenerationDigest([u8; 32]);

impl GenerationDigest {
    /// Wrap a raw digest.
    #[must_use]
    pub const fn from_digest(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    /// The raw digest bytes.
    #[must_use]
    pub const fn as_bytes(self) -> [u8; 32] {
        self.0
    }
}

impl fmt::Display for GenerationDigest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&crate::sha256::to_hex(&self.0))
    }
}

/// One compiled policy generation (BL-2): the digest plus the exact
/// compiled artifacts, so `verify` can compare live state against a
/// pinned generation (EGL-678 fills these in from
/// [`crate::compiler::compile_generation`]).
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct CompiledGeneration {
    /// The `BL-2` digest binding this generation's exact effective
    /// firewall + proxy policy.
    pub digest: GenerationDigest,
    /// The compiled single-transaction nftables batch text
    /// (EGL-106-D2).
    pub nft_batch: String,
    /// The compiled squid.conf text (EGL-393 probe block spliced).
    pub squid_conf: String,
    /// The profile chain's expected canonical text
    /// (`verify_profile_chain`'s compare target).
    pub expected_profile_chain: String,
    /// The content-addressed Squid ACL group files the config
    /// references (EGL-395).
    pub squid_groups: Vec<crate::compiler::SquidAclGroup>,
    /// The `EGL-393` live-probe token embedded in `squid_conf`.
    pub live_probe_token: String,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn profile_name_grammar_and_reservations() {
        for ok in ["main", "ci-runner", "a", "0", "profile2", "x-0-y"] {
            assert!(ProfileName::from_str(ok).is_ok(), "should accept {ok}");
            assert!(ProfileName::is_valid_syntax(ok));
        }
        for bad in [
            "Main", "-main", "_x", "main_x", "main x", "", "main.x", "Öffnen",
        ] {
            assert_eq!(
                ProfileName::from_str(bad).unwrap_err(),
                ProfileNameError::Syntax,
                "should reject {bad:?}"
            );
            assert!(!ProfileName::is_valid_syntax(bad), "syntax: {bad:?}");
        }
        // EGL-811: 1..=63-byte cap; 64 and 256 fail syntax.
        let max = "p".repeat(PROFILE_NAME_MAX_LEN);
        assert_eq!(max.len(), 63);
        assert!(ProfileName::from_str(&max).is_ok(), "63-byte name accepted");
        assert!(ProfileName::is_valid_syntax(&max));
        let over = "p".repeat(PROFILE_NAME_MAX_LEN + 1);
        assert_eq!(
            ProfileName::from_str(&over).unwrap_err(),
            ProfileNameError::Syntax
        );
        assert!(!ProfileName::is_valid_syntax(&over));
        let huge = "p".repeat(256);
        assert_eq!(
            ProfileName::from_str(&huge).unwrap_err(),
            ProfileNameError::Syntax
        );
        assert!(!ProfileName::is_valid_syntax(&huge));
        // Reserved words (teardown selector / v6deny chain).
        for reserved in ["all", "v6deny"] {
            assert_eq!(
                ProfileName::from_str(reserved).unwrap_err(),
                ProfileNameError::Reserved,
                "should be Reserved: {reserved}"
            );
            assert!(ProfileName::reserved_reason(reserved).is_some());
            assert!(ProfileName::is_valid_syntax(reserved));
        }
        assert!(ProfileName::reserved_reason("main").is_none());
        assert_eq!(
            ProfileNameError::Syntax.to_string(),
            "invalid profile name (expected [a-z0-9][a-z0-9-]*, 1-63 chars, must not start with '-')"
        );
    }

    #[test]
    fn domain_pattern_grammar() {
        for ok in [
            "example.com",
            ".example.com",
            "a",
            "host-name.example",
            "a_b.example.com",
            "10.0.0.256", // fails strict IPv4, passes host grammar
            "a-b-c",
        ] {
            assert!(DomainPattern::from_str(ok).is_ok(), "should accept {ok}");
        }
        let suffix = DomainPattern::from_str(".example.com").unwrap();
        assert!(suffix.is_suffix());
        assert_eq!(suffix.as_str(), ".example.com");
        let exact = DomainPattern::from_str("example.com").unwrap();
        assert!(!exact.is_suffix());

        // EGL-454: dedicated interpolation error.
        assert_eq!(
            DomainPattern::from_str("${VAR}").unwrap_err(),
            DomainError::EnvInterpolation
        );
        assert_eq!(
            DomainPattern::from_str("host${VAR:-x}.com").unwrap_err(),
            DomainError::EnvInterpolation
        );
        // Charset: first char after optional '.' must be alnum.
        for bad in [
            "-abc", ".-abc", "_abc", ".", ".-a", "exa mple", "a;b", "a`b`",
        ] {
            assert_eq!(
                DomainPattern::from_str(bad).unwrap_err(),
                DomainError::Syntax,
                "should be Syntax for {bad:?}"
            );
        }
        // Trailing dot — after the charset regex (Bash order,
        // egresslock:4009-4017), so `.name.` passes the charset and
        // is then trailing-dot; a bare `.` fails the charset first and
        // stays Syntax (it is in the group above).
        for bad in ["name.", ".name.", "a.b."] {
            assert_eq!(
                DomainPattern::from_str(bad).unwrap_err(),
                DomainError::TrailingDot,
                "should be TrailingDot for {bad:?}"
            );
        }
        // DNS length caps (ARC-32-D2). The over-length fixture has no
        // trailing dot — a trailing dot would hit the EGL-147 reject
        // first (Bash checks the dot before arc32_dns_len_ok).
        let too_long = format!(
            "{}.{}.{}.{}",
            "a".repeat(63),
            "b".repeat(63),
            "c".repeat(63),
            "d".repeat(63)
        ); // 255 bytes
        assert_eq!(
            DomainPattern::from_str(&too_long).unwrap_err(),
            DomainError::TooLong
        );
        let label64 = format!("{}.com", "a".repeat(64));
        assert_eq!(
            DomainPattern::from_str(&label64).unwrap_err(),
            DomainError::LabelLength
        );
        // Mid-name empty label.
        assert_eq!(
            DomainPattern::from_str("a..b").unwrap_err(),
            DomainError::LabelLength
        );
        // 63-byte labels are the cap, and 253 bytes is the cap.
        assert!(DomainPattern::from_str(&format!("{}.com", "a".repeat(63))).is_ok());
        let max_host = format!(
            "{}.{}.{}.{}",
            "a".repeat(63),
            "b".repeat(63),
            "c".repeat(63),
            "d".repeat(61)
        ); // 63+63+63+61 + 3 dots = 253 bytes, every label <= 63
        assert!(DomainPattern::from_str(&max_host).is_ok());
        let over = format!("{}.{}", "a".repeat(63), "c".repeat(190)); // 254 bytes
        assert_eq!(
            DomainPattern::from_str(&over).unwrap_err(),
            DomainError::TooLong
        );
    }

    #[test]
    fn allow_entry_grammar() {
        let e = AllowEntry::from_str("example.com:443").unwrap();
        assert_eq!(e.host.as_str(), "example.com");
        assert_eq!(e.port.map(Port::value), Some(443));
        // `:0443` canonicalizes to 443.
        let e2 = AllowEntry::from_str(".example.com:0443").unwrap();
        assert_eq!(e2.to_string(), ".example.com:443");
        assert!(e2.host.is_suffix());
        // Bare name, no port.
        assert_eq!(AllowEntry::from_str("example.com").unwrap().port, None);
        // IPv4 literals are never allowlist entries (ARC-51).
        assert_eq!(
            AllowEntry::from_str("10.0.0.1").unwrap_err(),
            AllowEntryError::Ipv4Literal
        );
        assert_eq!(
            AllowEntry::from_str("10.0.0.1:443").unwrap_err(),
            AllowEntryError::Ipv4Literal
        );
        // `010.0.0.1` is NOT strict IPv4 (leading zero), so it stays a
        // legal domain-shaped entry — bug-for-bug Bash parity
        // (`cfg_is_ipv4` rejects it too).
        assert!(AllowEntry::from_str("010.0.0.1").is_ok());
        // A leading-dot suffix spelling of an IPv4 literal is still an
        // IPv4 literal (`allow_entry_ok` strips `${host#.}` before the
        // probe — ARC-51, `tests/test-engine.sh:4799`).
        assert_eq!(
            AllowEntry::from_str(".10.1.2.3").unwrap_err(),
            AllowEntryError::Ipv4Literal
        );
        assert_eq!(
            AllowEntry::from_str(".10.1.2.3:443").unwrap_err(),
            AllowEntryError::Ipv4Literal
        );
        // A leading dot on a non-IPv4 host keeps its wildcard meaning.
        assert!(AllowEntry::from_str(".example.com").is_ok());
        // Trailing dot and env interpolation.
        assert_eq!(
            AllowEntry::from_str("name.").unwrap_err(),
            AllowEntryError::Host(DomainError::TrailingDot)
        );
        assert_eq!(
            AllowEntry::from_str("${VAR}:443").unwrap_err(),
            AllowEntryError::Host(DomainError::EnvInterpolation)
        );
        // Port errors classify through.
        assert_eq!(
            AllowEntry::from_str("example.com:99999").unwrap_err(),
            AllowEntryError::Port(PortError::Range)
        );
        // Bad shapes.
        for bad in ["a:", "a:b:443", "a:443:1", ""] {
            assert_eq!(
                AllowEntry::from_str(bad).unwrap_err(),
                AllowEntryError::Syntax,
                "should be Syntax for {bad:?}"
            );
        }
    }

    #[test]
    fn denied_candidate_grammar() {
        // Allowlist branch.
        assert!(matches!(
            DeniedCandidate::from_str("example.com:443").unwrap(),
            DeniedCandidate::Entry(_)
        ));
        // IPv4 branch with and without port; leading-zero port still
        // canonicalizes.
        match DeniedCandidate::from_str("10.0.0.1:0443").unwrap() {
            DeniedCandidate::Ipv4 { host, port } => {
                assert_eq!(host.to_dotted(), "10.0.0.1");
                assert_eq!(port.map(Port::value), Some(443));
            }
            other => panic!("expected Ipv4, got {other:?}"),
        }
        match DeniedCandidate::from_str("198.51.100.9").unwrap() {
            DeniedCandidate::Ipv4 { host, port } => {
                assert_eq!(host.to_dotted(), "198.51.100.9");
                assert!(port.is_none());
            }
            other => panic!("expected Ipv4, got {other:?}"),
        }
        // Injection payloads fail both branches.
        for bad in ["foo;rm", "a`b`", "-x", "010.0.0.9:44;3", "a:b"] {
            assert!(
                DeniedCandidate::from_str(bad).is_err(),
                "should reject {bad:?}"
            );
        }
    }

    #[test]
    fn direct_host_and_rule_grammar() {
        match DirectHost::from_str("10.0.0.1").unwrap() {
            DirectHost::Ip(ip) => assert_eq!(ip.to_dotted(), "10.0.0.1"),
            other => panic!("expected Ip, got {other:?}"),
        }
        // Non-strict dotted shape falls through to the domain branch.
        match DirectHost::from_str("10.0.0.256").unwrap() {
            DirectHost::Domain(d) => assert_eq!(d.as_str(), "10.0.0.256"),
            other => panic!("expected Domain, got {other:?}"),
        }
        assert!(DirectHost::from_str("example.com").is_ok());
        assert!(DirectHost::from_str("-bad").is_err());
        let rule = DirectRule::from_str("example.com:0443").unwrap();
        assert_eq!(rule.to_string(), "allow-host example.com:443");
        assert_eq!(
            DirectRule::from_str("example.com").unwrap_err(),
            DirectRuleError::MissingPort
        );
        assert_eq!(
            DirectRule::from_str("example.com:0").unwrap_err(),
            DirectRuleError::Port(PortError::Range)
        );
    }

    #[test]
    fn seed_types_carry_values() {
        use crate::net::ProfileSubnet;
        let conf = ProfileConfig::new(
            ProfileName::from_str("ci-runner").unwrap(),
            ProfileSubnet::from_str("10.20.0.0/24").unwrap(),
            GatewayConfig {
                ip: StrictIpv4::from_str("10.20.0.1").unwrap(),
                port: Port::from_str("3128").unwrap(),
            },
        );
        assert_eq!(conf.read_timeout_secs, DEFAULT_READ_TIMEOUT_SECS);
        assert_eq!(conf.read_timeout_secs, 900);
        assert!(conf.direct_rules.is_empty());
        assert_eq!(conf.name.as_str(), "ci-runner");

        let digest = GenerationDigest::from_digest(crate::sha256::sha256(b"seed"));
        let gen = CompiledGeneration {
            digest,
            nft_batch: "table inet filter {}".to_owned(),
            squid_conf: "http_port 3128".to_owned(),
            expected_profile_chain: "type filter hook forward priority -150; policy accept;"
                .to_owned(),
            squid_groups: Vec::new(),
            live_probe_token: crate::sha256::to_hex(&crate::sha256::sha256(b"token")).to_owned(),
        };
        assert_eq!(
            gen.digest.to_string(),
            crate::sha256::to_hex(&crate::sha256::sha256(b"seed"))
        );
        assert_eq!(gen.nft_batch, "table inet filter {}");
        assert_eq!(
            gen.expected_profile_chain,
            "type filter hook forward priority -150; policy accept;"
        );
        assert!(gen.squid_groups.is_empty());
        assert_eq!(
            gen.live_probe_token,
            crate::sha256::to_hex(&crate::sha256::sha256(b"token"))
        );
    }
}
