//! Conf-independent argv shape checks (`argv_shape_check` port,
//! EGL-228-D2).
//!
//! The frozen Bash engine validates each verb's flag/positional shape
//! BEFORE the account lock and any conf read (`egresslock:11772-12126`
//! and the shared parsers `denied_parse_common` `:8965`,
//! `lane_cmd_parse`/`lane_direct_parse` `:9770-9860`,
//! `validate_host_port` `:10463-10489`,
//! `validate_allow_entry` `:9636-9702`), so a usage error is a stable
//! rc 2 whether the confdir, passwd, or lock state is broken. This
//! module ports those parsers byte-for-byte: every rejection emits the
//! exact frozen stderr lines (rc 2), and every success returns the
//! typed argv the handler (this chunk and 1.6b/c/d) consumes — with one
//! deliberate acceptance divergence, the `network` count check
//! (EGL-450, see the quirks below).
//!
//! Quirks kept on purpose (each pinned by a test):
//! - `network` counts positionals (EGL-450), so a quoted empty extra is
//!   rejected with the named usage error; this is one deliberate
//!   acceptance divergence from the frozen Bash engine, which tested the
//!   second token's emptiness only and accepted `network p ""`.
//! - A quoted empty positional `""` is a real token for
//!   `ensure`/`allowlist` (usage error) but is silently skipped by the
//!   lane parsers' `[[ -z "$profile" ]]` assignment
//!   (`egresslock allow "" x` is "requires a destination", not a
//!   profile error).
//! - `proxy-env`'s unknown-token error is a single line (no usage).
//! - `teardown --runtime` outranks every other teardown shape, and the
//!   exact `all --yes --yes` duplicate gets the shared "only once"
//!   wording.

use egl_model::net::Port;
use egl_model::policy::ProfileName;

/// A usage-class argv rejection: the exact stderr lines, in order, rc 2
/// (every `argv_shape_check` arm exits 2 in the frozen engine).
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct ShapeError {
    /// Exact lines, without trailing newlines.
    pub lines: Vec<String>,
}

impl ShapeError {
    /// Build from an exact line list.
    #[must_use]
    pub fn new<I, S>(lines: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        Self {
            lines: lines.into_iter().map(Into::into).collect(),
        }
    }

    /// Append usage lines to an error (the `denied_usage` /
    /// `lane_cmd_usage` shape: cause first, usage after).
    #[must_use]
    fn with_lines(mut self, extra: Vec<String>) -> Self {
        self.lines.extend(extra);
        self
    }
}

/// `usage_error_command` (`egresslock:135-139`): cause + usage line +
/// help pointer — the three-line form shared by the `verify --ensured`
/// and `doctor` shape checks.
#[must_use]
pub fn usage_error_command(cause: &str, usage_line: &str, topic: &str) -> ShapeError {
    ShapeError::new([
        format!("Error: {cause}"),
        format!("usage: {usage_line}"),
        format!("run 'egresslock help {topic}' for details."),
    ])
}

/// The typed argv of one engine verb after
/// [`argv_shape_check`] accepted it. Handlers (this chunk's read verbs
/// and the 1.6b/c/d ports) consume the parsed fields instead of
/// re-deriving them.
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum VerbArgs {
    /// `ensure [--replace-gateway] PROFILE|all [--yes]` (EGL-563-D4 /
    /// EGL-584-D1).
    Ensure {
        /// `--replace-gateway` seen (at most once).
        replace_gateway: bool,
        /// `--yes` seen (only valid with `all`).
        yes: bool,
        /// The one profile token (`all` for the fan-out).
        profile: String,
    },
    /// `verify PROFILE | all | --ensured`.
    Verify(VerifyTarget),
    /// `network PROFILE`.
    Network { profile: String },
    /// `proxy-env PROFILE [token]`.
    ProxyEnv {
        profile: String,
        token: Option<ProxyEnvToken>,
    },
    /// `rules PROFILE`.
    Rules { profile: String },
    /// `allowlist [--direct] PROFILE`.
    Allowlist { direct: bool, profile: String },
    /// `allowlist-direct PROFILE` (hidden shortcut, EGL-310-D2).
    AllowlistDirect { profile: String },
    /// `denied [--direct] PROFILE [--all] [--days N]` (EGL-376).
    Denied(DeniedArgs),
    /// `allow|disallow [--direct] PROFILE DEST...` (EGL-365).
    Lane {
        /// The canonical lane verb for messages (`allow`/`disallow`).
        verb: &'static str,
        /// `--direct` was seen.
        direct: bool,
        /// The first positional (already grammar-checked by the conf
        /// resolver later; shape only pins "exactly one profile").
        profile: String,
        /// The destinations, raw tokens (each validated by the lane
        /// grammar on success).
        dests: Vec<String>,
    },
    /// `allow-direct|disallow-direct|allow-host|disallow-host PROFILE
    /// HOST:PORT` — the EGL-365-D9 shortcut shape.
    LaneDirect {
        /// The canonical lane verb (`allow`/`disallow`).
        verb: &'static str,
        /// The one profile token.
        profile: String,
        /// The one validated `host:port` destination (port canonical
        /// decimal).
        dest: String,
    },
    /// `drop-unauthorized PROFILE PORT`.
    DropUnauthorized { profile: String, port: String },
    /// `teardown PROFILE|all [--yes]|--orphans`.
    Teardown(TeardownTarget),
    /// `list` (no arguments).
    List,
    /// Verbs with no pre-lock shape arm in the frozen engine (`init`,
    /// `doctor`, `build-gateway`, `help`): the Bash `*) ;;` no-op.
    /// `init` parses its flags inside the lock; `doctor`'s EGL-594
    /// check lives in its dispatch arm.
    Passthrough,
}

/// `verify`'s one target.
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum VerifyTarget {
    /// `verify --ensured`.
    Ensured,
    /// `verify all`.
    All,
    /// `verify PROFILE`.
    Profile(String),
}

/// `proxy-env`'s optional second token.
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum ProxyEnvToken {
    /// The `proxyip` disclosure token.
    ProxyIp,
    /// The `proxyport` disclosure token.
    ProxyPort,
    /// The `noproxy` disclosure token.
    NoProxy,
    /// `--out` or `--out=PATH` (the path is resolved by the handler:
    /// bare `--out` derives the XDG default, `:8784`).
    Out { path: Option<String> },
}

/// The `denied` argv shape (`denied_parse_common`, EGL-376-D-ARGV).
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct DeniedArgs {
    /// `--direct` was seen (at most once).
    pub direct: bool,
    /// `--all` was seen (gateway-log view).
    pub all: bool,
    /// The literal `--days` value (already validated as a non-negative
    /// integer; the default 14 is the handler's business).
    pub days: Option<String>,
    /// The one profile token.
    pub profile: String,
}

/// `teardown`'s one target (EGL-519).
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum TeardownTarget {
    /// A named profile (grammar-checked `[a-z0-9][a-z0-9-]*`).
    Profile(String),
    /// `all [--yes]`.
    All { yes: bool },
    /// `--orphans`.
    Orphans,
}

/// A validated direct-lane destination: the host as typed (leading dot
/// kept) and the canonical decimal port (`validate_host_port` parity).
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct DirectDest {
    /// The host half, exactly as typed (a leading `.` suffix spelling
    /// is preserved for the handlers' pin records).
    pub host: String,
    /// The canonical decimal port.
    pub port: Port,
}

// --- shared grammar predicates (Bash parity, zero subprocesses) ------

/// The canonical profile token grammar (`^[a-z0-9][a-z0-9-]*$`,
/// 1..=63 bytes): delegates to [`ProfileName::is_valid_syntax`]
/// (EGL-811 D1) so the CLI/conf resolver, init, and setup boundaries
/// share one predicate and cannot drift.
#[must_use]
pub fn profile_token_ok(s: &str) -> bool {
    ProfileName::is_valid_syntax(s)
}

/// Pre-cap cleanup profile token grammar for explicit
/// `egresslock teardown <name>` (EGL-811 D3): `^[a-z0-9][a-z0-9-]*$`,
/// 1..=255 bytes (Linux `NAME_MAX`).
///
/// This deliberate escape hatch lets `teardown <name>` remove every
/// possible pre-v0.16 profile name (a v0.15 flat `<name>.conf` could be
/// up to 250 bytes) even though creation/load boundaries now cap names
/// at 63 bytes. It still rejects bad syntax, `v6deny`, and impossible
/// `>=256`-byte `ENAMETOOLONG` tokens at the CLI edge (rc 2).
#[must_use]
pub fn teardown_profile_token_ok(s: &str) -> bool {
    let b = s.as_bytes();
    if b.is_empty() || b.len() > 255 {
        return false;
    }
    let first_ok = b[0].is_ascii_lowercase() || b[0].is_ascii_digit();
    first_ok
        && b[1..]
            .iter()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == b'-')
}

/// `cfg_is_port` (`egresslock:3827`): digits only, 1-5 significant
/// digits after zero-strip, value 1-65535 — [`Port::from_str`] is the
/// checked-in parity twin.
#[must_use]
pub fn cfg_is_port(token: &str) -> bool {
    token.parse::<Port>().is_ok()
}

/// `cfg_is_ipv4` (`egresslock:3848`): four 1-3 digit groups, no
/// leading-zero spellings (`010` would read as octal), each <= 255.
#[must_use]
pub fn cfg_is_ipv4(s: &str) -> bool {
    let octet_ok = |p: &str| {
        let b = p.as_bytes();
        !b.is_empty()
            && b.len() <= 3
            && b.iter().all(u8::is_ascii_digit)
            && !(b.len() > 1 && b[0] == b'0')
            && p.parse::<u16>().is_ok_and(|v| v <= 255)
    };
    let parts: Vec<&str> = s.split('.').collect();
    parts.len() == 4 && parts.iter().all(|p| octet_ok(p))
}

/// `arc32_dns_len_ok` (`egresslock:9598`): host <= 253 bytes, each
/// dot-separated label 1..=63 (a mid-name empty label fails; trailing
/// dots are rejected earlier by the callers' grammars, so the split
/// parity holds for every reachable input).
#[must_use]
pub fn arc32_dns_len_ok(host: &str) -> bool {
    host.len() <= 253 && host.split('.').all(|label| (1..=63).contains(&label.len()))
}

/// One byte of the host charset `[A-Za-z0-9._-]`.
fn is_host_char(c: u8) -> bool {
    c.is_ascii_alphanumeric() || matches!(c, b'.' | b'_' | b'-')
}

/// `^\.?[A-Za-z0-9][A-Za-z0-9._-]*$` — the bare-host half of the
/// entry grammars (first char alnum, never `-`; a leading `.` is the
/// ARC-31 suffix spelling).
fn host_shape(s: &str) -> bool {
    let b = s.as_bytes();
    let start = usize::from(b.first() == Some(&b'.'));
    if b.len() <= start || !b[start].is_ascii_alphanumeric() {
        return false;
    }
    b[start + 1..].iter().all(|c| is_host_char(*c))
}

/// `^\.?[A-Za-z0-9][A-Za-z0-9._-]*:[0-9]+$` — the `host:port` entry
/// grammar, split at the (single, class-excluded) colon. Returns the
/// host half (leading dot kept) and the raw port digits.
fn hostport_shape(s: &str) -> Option<(&str, &str)> {
    let (host, port) = s.rsplit_once(':')?;
    if port.is_empty() || !port.bytes().all(|b: u8| b.is_ascii_digit()) {
        return None;
    }
    host_shape(host).then_some((host, port))
}

/// `${entry%:*}` — everything before the last colon (the whole token
/// when there is none).
fn host_part(entry: &str) -> &str {
    match entry.rsplit_once(':') {
        Some((h, _)) => h,
        None => entry,
    }
}

/// `${s#.}` — strip one leading dot.
fn strip_leading_dot(s: &str) -> &str {
    s.strip_prefix('.').unwrap_or(s)
}

/// `allow_entry_ok` (`egresslock:9627`): host or host:port grammar,
/// port 1-65535, no trailing dot on the host, DNS length caps, and
/// never an IPv4 literal (ARC-51-D1). Silent predicate.
#[must_use]
pub fn allow_entry_ok(entry: &str) -> bool {
    if let Some((_, port)) = hostport_shape(entry) {
        if !cfg_is_port(port) {
            return false;
        }
    } else if !host_shape(entry) {
        return false;
    }
    let probe = host_part(entry);
    if probe.ends_with('.') {
        return false;
    }
    let probe = strip_leading_dot(probe);
    !cfg_is_ipv4(probe) && arc32_dns_len_ok(probe)
}

// --- validate_host_port / validate_allow_entry ----------------------

/// `validate_host_port` (`egresslock:10463`): the direct lane's one
/// destination — colon required (no default port), host grammar with
/// a named trailing-dot refusal, port 1-65535 canonicalized, DNS caps
/// on the dot-stripped host. Usage class (rc 2 via the caller).
pub fn validate_host_port(entry: &str) -> Result<DirectDest, ShapeError> {
    let err1 = |msg: String| Err::<DirectDest, ShapeError>(ShapeError::new([msg]));
    if !entry.contains(':') {
        return err1(format!(
            "Error: the direct path requires host:port — there is no default port (got '{entry}')."
        ));
    }
    let Some((host, port_raw)) = hostport_shape(entry) else {
        return err1(format!(
            "Error: invalid direct entry '{entry}' (expected host:port)"
        ));
    };
    if host.ends_with('.') {
        return err1(format!(
            "Error: host '{host}' has a trailing dot — direct entries are bare names"
        ));
    }
    let Ok(port) = port_raw.parse::<Port>() else {
        return err1(format!(
            "Error: invalid port in direct entry '{entry}' (expected 1-65535)"
        ));
    };
    if !arc32_dns_len_ok(strip_leading_dot(host)) {
        return err1(format!(
            "Error: host '{host}' exceeds DNS length limits (host <= 253 bytes, labels <= 63)"
        ));
    }
    Ok(DirectDest {
        host: host.to_string(),
        port,
    })
}

/// `validate_allow_entry` (`egresslock:9636`): turn a failed
/// [`allow_entry_ok`] into the specific frozen error, naming the
/// canonical direct-lane retry when `<cmd> <profile>` context is
/// given (EGL-365).
pub fn validate_allow_entry(
    entry: &str,
    cmd: Option<&str>,
    profile: &str,
) -> Result<(), ShapeError> {
    if allow_entry_ok(entry) {
        return Ok(());
    }
    let err1 = |msg: String| Err::<(), ShapeError>(ShapeError::new([msg]));
    // EGL-147-D2: name a trailing dot before any IPv4/DNS-length
    // branch, for the shape the operator typed.
    let combined_grammar = hostport_shape(entry).is_some() || host_shape(entry);
    if host_part(entry).ends_with('.') && combined_grammar {
        return err1(format!(
            "Error: allowlist entry '{entry}' has a trailing dot — dstdomain entries are bare names; requests with trailing dots are normalized by the gateway"
        ));
    }
    if let Some((host, port)) = hostport_shape(entry) {
        let probe = strip_leading_dot(host);
        let msg = if !cfg_is_port(port) {
            format!("Error: invalid port in entry '{entry}'")
        } else if !arc32_dns_len_ok(probe) {
            format!(
                "Error: allowlist entry '{entry}' exceeds DNS length limits (host <= 253 bytes, labels <= 63)"
            )
        } else if let Some(cmd) = cmd {
            format!(
                "Error: allowlist entry '{entry}' is an IPv4 literal; the proxy path cannot carry it — retry with --direct: egresslock {cmd} {profile} {probe}:{port} --direct"
            )
        } else {
            format!(
                "Error: allowlist entry '{entry}' is an IPv4 literal; the proxy path cannot carry it — use --direct: egresslock allow PROFILE {probe}:{port} --direct"
            )
        };
        return err1(msg);
    }
    if host_shape(entry) {
        let probe = strip_leading_dot(entry);
        let msg = if !arc32_dns_len_ok(probe) {
            format!(
                "Error: allowlist entry '{entry}' exceeds DNS length limits (host <= 253 bytes, labels <= 63)"
            )
        } else if let Some(cmd) = cmd {
            format!(
                "Error: allowlist entry '{entry}' is an IPv4 literal; the proxy path cannot carry it — the direct path requires a port, e.g. retry with: egresslock {cmd} {profile} {probe}:443 --direct"
            )
        } else {
            format!(
                "Error: allowlist entry '{entry}' is an IPv4 literal; the proxy path cannot carry it — the direct path requires a port, e.g. use: egresslock allow PROFILE {probe}:443 --direct"
            )
        };
        return err1(msg);
    }
    err1(format!(
        "Error: invalid allowlist entry '{entry}' (expected host or host:port)"
    ))
}

// --- per-verb parsers ----------------------------------------------

const ENSURE_USAGE: [&str; 2] = [
    "usage: egresslock ensure [--replace-gateway] PROFILE",
    "       egresslock ensure [--replace-gateway] all [--yes]",
];

/// The `ensure` arm (`egresslock:4-63`).
fn parse_ensure(rest: &[String]) -> Result<VerbArgs, ShapeError> {
    let mut replace_gateway = false;
    let mut yes = false;
    let mut yes_before = false;
    let mut profile = String::new();
    for arg in rest {
        if arg == "--replace-gateway" {
            if replace_gateway {
                return Err(ShapeError::new(
                    ["Error: ensure takes --replace-gateway only once."]
                        .into_iter()
                        .chain(ENSURE_USAGE),
                ));
            }
            replace_gateway = true;
        } else if arg == "--yes" {
            if yes {
                return Err(ShapeError::new(
                    ["Error: ensure takes --yes only once."]
                        .into_iter()
                        .chain(ENSURE_USAGE),
                ));
            }
            // EGL-584-D1: `--yes all` (pre-positional) is a position
            // error; `all --yes` is the working form.
            if profile.is_empty() {
                yes_before = true;
            }
            yes = true;
        } else if arg.is_empty() {
            return Err(ShapeError::new(
                ["Error: ensure takes one profile name."]
                    .into_iter()
                    .chain(ENSURE_USAGE),
            ));
        } else if arg.starts_with('-') {
            return Err(ShapeError::new(
                ["Error: ensure takes --replace-gateway or --yes only."]
                    .into_iter()
                    .chain(ENSURE_USAGE),
            ));
        } else if !profile.is_empty() {
            return Err(ShapeError::new(
                ["Error: ensure takes one profile name."]
                    .into_iter()
                    .chain(ENSURE_USAGE),
            ));
        } else {
            profile.clone_from(arg);
        }
    }
    if profile.is_empty() {
        return Err(ShapeError::new([
            "Error: ensure requires a profile name.",
            "usage: egresslock ensure PROFILE",
        ]));
    }
    // EGL-563-D7: --yes is a confirmation for the all fan-out only.
    if yes && profile != "all" {
        return Err(ShapeError::new(
            ["Error: --yes is only for 'egresslock ensure all'; nothing was changed."]
                .into_iter()
                .chain(ENSURE_USAGE),
        ));
    }
    if yes && profile == "all" && yes_before {
        return Err(ShapeError::new(
            ["Error: --yes goes after 'all': egresslock ensure all --yes; nothing was changed."]
                .into_iter()
                .chain(ENSURE_USAGE),
        ));
    }
    Ok(VerbArgs::Ensure {
        replace_gateway,
        yes,
        profile,
    })
}

/// The `verify` arm (`egresslock:65-97`).
fn parse_verify(rest: &[String]) -> Result<VerbArgs, ShapeError> {
    const FLAT: &str = "usage: egresslock verify PROFILE, all, or --ensured";
    let target = match rest.first().map(String::as_str) {
        Some("--ensured") => {
            if rest.len() != 1 {
                return Err(usage_error_command(
                    "verify --ensured takes no profile argument.",
                    "egresslock verify --ensured",
                    "verify",
                ));
            }
            VerifyTarget::Ensured
        }
        Some("all") => {
            if rest.len() > 1 {
                return Err(ShapeError::new([
                    "Error: verify all takes no extra arguments.".to_string(),
                    FLAT.to_string(),
                ]));
            }
            VerifyTarget::All
        }
        first => {
            let Some(first) = first.filter(|s| !s.is_empty()) else {
                return Err(ShapeError::new([
                    "Error: verify requires a profile name.".to_string(),
                    "usage: egresslock verify PROFILE".to_string(),
                    "       egresslock verify all".to_string(),
                    "       egresslock verify --ensured   (profiles with a running anchor)"
                        .to_string(),
                ]));
            };
            if first.starts_with('-') {
                return Err(ShapeError::new([
                    format!("Error: unknown verify option '{first}' (accepted: PROFILE, all, --ensured)."),
                    FLAT.to_string(),
                ]));
            }
            if rest.len() > 1 {
                return Err(ShapeError::new([
                    "Error: verify takes no extra arguments.".to_string(),
                    FLAT.to_string(),
                ]));
            }
            VerifyTarget::Profile(first.to_string())
        }
    };
    Ok(VerbArgs::Verify(target))
}

/// The `network` arm (`egresslock:11869-11880`) — the profile is required and
/// every extra token is rejected by count (EGL-450; the EGL-379
/// convention). Deliberate divergence from the frozen Bash, which
/// accepted the quoted-empty extra (`network p ""`).
fn parse_network(rest: &[String]) -> Result<VerbArgs, ShapeError> {
    const USAGE: &str = "usage: egresslock network PROFILE";
    let Some(profile) = rest.first().filter(|s| !s.is_empty()) else {
        return Err(ShapeError::new([
            "Error: network requires a profile name.".to_string(),
            USAGE.to_string(),
        ]));
    };
    if rest.len() > 1 {
        return Err(ShapeError::new([
            "Error: network takes no extra arguments.".to_string(),
            USAGE.to_string(),
        ]));
    }
    Ok(VerbArgs::Network {
        profile: profile.clone(),
    })
}

/// The `proxy-env` arm (`egresslock:110-145`): count/presence checks
/// (EGL-246 R-EGL-246-3 F3), the `--out` space-form outranking the
/// generic at-most-one message (D14), and a single-line unknown-token
/// refusal.
fn parse_proxy_env(rest: &[String]) -> Result<VerbArgs, ShapeError> {
    const USAGE: &str =
        "usage: egresslock proxy-env PROFILE [proxyip, proxyport, noproxy, or --out[=PATH]]";
    // The missing-profile arm alone prints the short usage line
    // (`egresslock:11883-11884`); every other arm prints the long form.
    const PROFILE_USAGE: &str = "usage: egresslock proxy-env PROFILE";
    let Some(profile) = rest.first().filter(|s| !s.is_empty()) else {
        return Err(ShapeError::new([
            "Error: proxy-env requires a profile name.".to_string(),
            PROFILE_USAGE.to_string(),
        ]));
    };
    if rest.get(1).map(String::as_str) == Some("--out") && rest.len() >= 3 {
        return Err(ShapeError::new([
            "Error: --out takes no separate argument (use --out=PATH).".to_string(),
            USAGE.to_string(),
        ]));
    }
    if rest.len() > 2 {
        return Err(ShapeError::new([
            "Error: proxy-env takes at most one argument (a token or an --out form).".to_string(),
            USAGE.to_string(),
        ]));
    }
    let token = match rest.get(1).map(String::as_str) {
        None => None,
        Some("proxyip") => Some(ProxyEnvToken::ProxyIp),
        Some("proxyport") => Some(ProxyEnvToken::ProxyPort),
        Some("noproxy") => Some(ProxyEnvToken::NoProxy),
        Some("--out") => Some(ProxyEnvToken::Out { path: None }),
        Some(t) => {
            let Some(path) = t.strip_prefix("--out=") else {
                return Err(ShapeError::new([format!(
                    "Error: unknown proxy-env token '{t}' (expected: proxyip, proxyport, noproxy)."
                )]));
            };
            if path.is_empty() {
                return Err(ShapeError::new([
                    "Error: --out= requires a path.".to_string(),
                    USAGE.to_string(),
                ]));
            }
            Some(ProxyEnvToken::Out {
                path: Some(path.to_string()),
            })
        }
    };
    Ok(VerbArgs::ProxyEnv {
        profile: profile.clone(),
        token,
    })
}

/// The `rules` arm (`egresslock:11917-11928`) — count checks, the same
/// convention `network` uses (EGL-379, extended by EGL-450), so a
/// quoted `""` extra is rejected.
fn parse_rules(rest: &[String]) -> Result<VerbArgs, ShapeError> {
    const USAGE: &str = "usage: egresslock rules PROFILE";
    let Some(profile) = rest.first().filter(|s| !s.is_empty()) else {
        return Err(ShapeError::new([
            "Error: rules requires a profile name.".to_string(),
            USAGE.to_string(),
        ]));
    };
    if rest.len() > 1 {
        return Err(ShapeError::new([
            "Error: rules takes no extra arguments.".to_string(),
            USAGE.to_string(),
        ]));
    }
    Ok(VerbArgs::Rules {
        profile: profile.clone(),
    })
}

/// The `allowlist` arm (`egresslock:158-197`, EGL-310).
fn parse_allowlist(rest: &[String]) -> Result<VerbArgs, ShapeError> {
    const USAGE: &str = "usage: egresslock allowlist [--direct] PROFILE";
    let usage_err = |cause: &str| {
        Err::<VerbArgs, ShapeError>(ShapeError::new([cause.to_string(), USAGE.to_string()]))
    };
    let mut direct = false;
    let mut profile = String::new();
    for arg in rest {
        if arg == "--direct" {
            if direct {
                return usage_err("Error: allowlist takes --direct only once.");
            }
            direct = true;
        } else if arg == "--all" {
            return usage_err(
                "Error: unknown allowlist option '--all' (only --direct is accepted).",
            );
        } else if arg.starts_with('-') {
            return usage_err(&format!(
                "Error: unknown allowlist option '{arg}' (only --direct is accepted)."
            ));
        } else if arg.is_empty() || !profile.is_empty() {
            // Both arms carry the same line in the frozen engine —
            // an empty positional and a second name are the same
            // usage error (`egresslock:9458-9467`).
            return usage_err("Error: allowlist takes one profile name.");
        } else {
            profile.clone_from(arg);
        }
    }
    if profile.is_empty() {
        return usage_err("Error: allowlist requires a profile name.");
    }
    Ok(VerbArgs::Allowlist { direct, profile })
}

/// The `allowlist-direct` arm (`egresslock:198-231`, EGL-310-D2) — the
/// hidden shortcut's errors name the canonical form. An empty
/// positional counts as no profile (the Bash loop assigns it to the
/// empty slot, a no-op).
fn parse_allowlist_direct(rest: &[String]) -> Result<VerbArgs, ShapeError> {
    const USAGE: &str = "usage: egresslock allowlist PROFILE --direct";
    let usage_err = |cause: &str| {
        Err::<VerbArgs, ShapeError>(ShapeError::new([cause.to_string(), USAGE.to_string()]))
    };
    let mut profile = String::new();
    let mut count = 0usize;
    for arg in rest {
        if arg == "--direct" {
            return usage_err("Error: the direct view is already selected; drop --direct.");
        } else if arg.starts_with('-') {
            return usage_err(&format!(
                "Error: unknown allowlist-direct option '{arg}' (the direct view takes no flags)."
            ));
        } else if arg.is_empty() {
            return usage_err("Error: allowlist-direct takes one profile name.");
        } else {
            count += 1;
            profile.clone_from(arg);
        }
    }
    if count == 0 {
        return usage_err("Error: allowlist-direct requires a profile name.");
    }
    if count > 1 {
        return usage_err("Error: allowlist-direct takes one profile name.");
    }
    Ok(VerbArgs::AllowlistDirect { profile })
}

/// `denied_usage` (`egresslock:10-18`): the gateway-log view, the
/// direct view, or both.
fn denied_usage(direct: bool) -> Vec<String> {
    match direct {
        true => vec!["usage: egresslock denied [--direct] PROFILE".to_string()],
        false => vec![
            "usage: egresslock denied PROFILE [--all] [--days N]".to_string(),
            "usage: egresslock denied [--direct] PROFILE".to_string(),
        ],
    }
}

/// `^(0|[1-9][0-9]*)$` — the non-negative integer grammar shared by
/// `--days` (and, in 1.6c, `EGRESSLOCK_DENIED_MAX_BYTES`).
#[must_use]
pub fn nonneg_int(s: &str) -> bool {
    if s == "0" {
        return true;
    }
    let b = s.as_bytes();
    !b.is_empty() && b[0].is_ascii_digit() && b[0] != b'0' && b[1..].iter().all(u8::is_ascii_digit)
}

/// `denied_usage`-shaped error: cause line + the view's usage line(s).
fn denied_err(cause: &str, direct: bool) -> ShapeError {
    ShapeError::new([cause.to_string()]).with_lines(denied_usage(direct))
}

/// `denied_parse_common` (`egresslock:20-86`, EGL-376-D-ARGV): one
/// profile, `--direct` at most once (before or after), `--all`/`--days`
/// for the gateway log only, `--days` a non-negative integer. Shared
/// by the pre-dispatch filter and the 1.6c handler.
pub fn denied_parse_common(rest: &[String]) -> Result<DeniedArgs, ShapeError> {
    let mut direct = false;
    let mut all = false;
    let mut days_seen = false;
    let mut days_value = String::new();
    let mut profile = String::new();
    let mut it = rest.iter();
    while let Some(arg) = it.next() {
        // The usage form follows the loop position: once --direct is
        // seen, every later error names the direct view only.
        if arg == "--direct" {
            if direct {
                return Err(denied_err("Error: denied takes --direct only once.", true));
            }
            direct = true;
        } else if arg == "--all" {
            all = true;
        } else if arg == "--days" {
            let Some(value) = it.next() else {
                return Err(denied_err("Error: --days requires a value.", direct));
            };
            days_seen = true;
            days_value.clone_from(value);
        } else if arg.starts_with('-') {
            return Err(denied_err(
                "Error: denied takes --all, --days N, and/or --direct.",
                direct,
            ));
        } else if arg.is_empty() || !profile.is_empty() {
            // The frozen engine's two arms share one line: an empty
            // positional and a second name are the same usage error
            // (`egresslock:9894-9903`).
            return Err(denied_err("Error: denied takes one profile name.", direct));
        } else {
            profile.clone_from(arg);
        }
    }
    if profile.is_empty() {
        return Err(denied_err("Error: denied requires a profile name.", direct));
    }
    if direct && (all || days_seen) {
        return Err(denied_err(
            "Error: --direct reads the direct-path drop record; --all and --days apply to the gateway (proxy) log only.",
            true,
        ));
    }
    if days_seen && !nonneg_int(&days_value) {
        return Err(ShapeError::new([
            "Error: --days must be a non-negative integer (0 = no time limit).".to_string(),
        ]));
    }
    Ok(DeniedArgs {
        direct,
        all,
        days: days_seen.then_some(days_value),
        profile,
    })
}

/// `lane_cmd_usage` (`egresslock:113-119`).
fn lane_usage(verb: &str, direct: bool) -> Vec<String> {
    match direct {
        true => vec![format!(
            "usage: egresslock {verb} --direct PROFILE HOST:PORT"
        )],
        false => vec![format!(
            "usage: egresslock {verb} [--direct] PROFILE HOST[:PORT] [HOST[:PORT] ...]"
        )],
    }
}

/// The protocol-flag refusal shared by both lane parsers
/// (`egresslock:137, 190`) — one line, no usage.
fn protocol_flag_error(arg: &str, verb: &str) -> ShapeError {
    ShapeError::new([format!(
        "Error: {arg} is not a {verb} option — protocol flags (--http/--https/--proxy) are not accepted; a port stays in the destination (e.g. egresslock {verb} PROFILE example.com:8443) and --direct selects the direct path."
    )])
}

/// `lane_cmd_parse` (`egresslock:121-174`, EGL-365): the
/// `allow|disallow` shape — `--direct` at most once, N proxy
/// destinations or exactly one host:port direct destination. An empty
/// positional is absorbed by the profile slot (Bash `[[ -z ]]` quirk).
pub fn lane_cmd_parse(verb: &'static str, rest: &[String]) -> Result<VerbArgs, ShapeError> {
    let mut direct = false;
    let mut profile = String::new();
    let mut dests: Vec<String> = Vec::new();
    for arg in rest {
        if arg == "--direct" {
            if direct {
                return Err(ShapeError::new(
                    [format!("Error: {verb} takes --direct only once.")]
                        .into_iter()
                        .chain(lane_usage(verb, false)),
                ));
            }
            direct = true;
        } else if arg == "--http" || arg == "--https" || arg == "--proxy" {
            return Err(protocol_flag_error(arg, verb));
        } else if arg.starts_with('-') {
            return Err(ShapeError::new(
                [format!(
                    "Error: unknown {verb} option '{arg}' (only --direct is accepted)."
                )]
                .into_iter()
                .chain(lane_usage(verb, direct)),
            ));
        } else if profile.is_empty() {
            profile.clone_from(arg);
        } else {
            dests.push(arg.clone());
        }
    }
    let require = |cause: &str, direct: bool| {
        Err::<VerbArgs, _>(
            ShapeError::new([cause.to_string()]).with_lines(lane_usage(verb, direct)),
        )
    };
    if profile.is_empty() {
        return require(&format!("Error: {verb} requires a profile name."), direct);
    }
    if dests.is_empty() {
        return require(&format!("Error: {verb} requires a destination."), direct);
    }
    if direct {
        if dests.len() > 1 {
            return Err(ShapeError::new(
                ["Error: --direct takes exactly one host:port.".to_string()]
                    .into_iter()
                    .chain(lane_usage(verb, true)),
            ));
        }
        validate_host_port(&dests[0])?;
    } else {
        for entry in &dests {
            validate_allow_entry(entry, Some(verb), &profile)?;
        }
    }
    Ok(VerbArgs::Lane {
        verb,
        direct,
        profile,
        dests,
    })
}

/// `lane_direct_parse` (`egresslock:177-220`, EGL-365-D9): the
/// shortcut/alias shape — no flags, exactly one host:port, messages
/// naming the canonical lane verb.
pub fn lane_direct_parse(verb: &'static str, rest: &[String]) -> Result<VerbArgs, ShapeError> {
    let mut profile = String::new();
    let mut dests: Vec<String> = Vec::new();
    for arg in rest {
        if arg == "--direct" {
            return Err(ShapeError::new(
                ["Error: the direct path is already selected; drop --direct.".to_string()]
                    .into_iter()
                    .chain(lane_usage(verb, true)),
            ));
        } else if arg == "--http" || arg == "--https" || arg == "--proxy" {
            return Err(protocol_flag_error(arg, verb));
        } else if arg.starts_with('-') {
            return Err(ShapeError::new(
                [format!(
                    "Error: unknown {verb} option '{arg}' (the direct path takes no flags)."
                )]
                .into_iter()
                .chain(lane_usage(verb, true)),
            ));
        } else if profile.is_empty() {
            profile.clone_from(arg);
        } else {
            dests.push(arg.clone());
        }
    }
    let require = |cause: &str| {
        Err::<VerbArgs, _>(ShapeError::new([cause.to_string()]).with_lines(lane_usage(verb, true)))
    };
    if profile.is_empty() {
        return require(&format!("Error: {verb} requires a profile name."));
    }
    if dests.is_empty() {
        return require(&format!("Error: {verb} requires a destination."));
    }
    if dests.len() > 1 {
        return require(&format!("Error: {verb} takes exactly one host:port."));
    }
    validate_host_port(&dests[0])?;
    Ok(VerbArgs::LaneDirect {
        verb,
        profile,
        dest: dests.remove(0),
    })
}

/// The `drop-unauthorized` arm (`egresslock:252-272`).
fn parse_drop_unauthorized(rest: &[String]) -> Result<VerbArgs, ShapeError> {
    const USAGE: &str = "usage: egresslock drop-unauthorized PROFILE PORT";
    let Some(profile) = rest.first().filter(|s| !s.is_empty()) else {
        return Err(ShapeError::new([
            "Error: drop-unauthorized requires a profile name.".to_string(),
            USAGE.to_string(),
        ]));
    };
    let Some(port) = rest.get(1).filter(|s| !s.is_empty()) else {
        return Err(ShapeError::new([
            "Error: drop-unauthorized requires a port.".to_string(),
            USAGE.to_string(),
        ]));
    };
    if rest.len() > 2 {
        return Err(ShapeError::new([
            "Error: drop-unauthorized takes exactly one port.".to_string(),
            USAGE.to_string(),
        ]));
    }
    if !cfg_is_port(port) {
        return Err(ShapeError::new([format!(
            "Error: invalid port '{port}' (expected 1-65535)."
        )]));
    }
    Ok(VerbArgs::DropUnauthorized {
        profile: profile.clone(),
        port: port.clone(),
    })
}

/// The `teardown` arm (`egresslock:273-345`) — the exact frozen arm
/// order: missing arg, retired `--runtime`, `all` (duplicate `--yes`
/// before the shared acceptance message), `--orphans`, named-extra
/// three-way split, lone `--yes`, `v6deny` reservation, grammar.
fn parse_teardown(rest: &[String]) -> Result<VerbArgs, ShapeError> {
    const USAGE: &str = "usage: egresslock teardown PROFILE, all [--yes], or --orphans";
    let usage_err = |cause: &str| {
        Err::<VerbArgs, ShapeError>(ShapeError::new([cause.to_string(), USAGE.to_string()]))
    };
    let Some(first) = rest.first().filter(|s| !s.is_empty()) else {
        return usage_err("Error: teardown requires an argument.");
    };
    // EGL-519-D5/D12: the retired --runtime form is caught before
    // every other shape (extra tokens included).
    if first == "--runtime" {
        return Err(ShapeError::new([
            "Error: teardown --runtime was replaced; it no longer runs.".to_string(),
            "Use 'egresslock teardown PROFILE' to remove one profile (it works without its config), or 'egresslock teardown --orphans' to remove kit objects no profile config owns.".to_string(),
            USAGE.to_string(),
        ]));
    }
    if first == "all" {
        // EGL-584-D2/P4: the exact duplicate gets the "only once"
        // wording; every other extra keeps the shared message.
        if rest.len() == 3 && rest[1] == "--yes" && rest[2] == "--yes" {
            return usage_err("Error: teardown takes --yes only once.");
        }
        if rest.len() > 2 || (rest.len() == 2 && rest[1] != "--yes") {
            return usage_err("Error: teardown all accepts only --yes.");
        }
        return Ok(VerbArgs::Teardown(TeardownTarget::All {
            yes: rest.len() == 2,
        }));
    }
    if first == "--orphans" {
        if rest.len() > 1 {
            return Err(ShapeError::new([
                "Error: teardown --orphans takes no other arguments.".to_string(),
                "usage: egresslock teardown --orphans".to_string(),
            ]));
        }
        return Ok(VerbArgs::Teardown(TeardownTarget::Orphans));
    }
    if rest.len() > 1 {
        // EGL-584-D1: `--yes all` is a position error; a `--yes`
        // elsewhere keeps the scope message.
        let cause = if first == "--yes" && rest[1] == "all" {
            "Error: --yes goes after 'all': egresslock teardown all --yes; nothing was removed."
        } else if rest[1] == "--yes" || first == "--yes" {
            "Error: --yes is only for 'egresslock teardown all'; nothing was removed."
        } else {
            "Error: teardown takes no extra arguments."
        };
        return usage_err(cause);
    }
    if first == "--yes" {
        return usage_err(
            "Error: --yes is only for 'egresslock teardown all'; nothing was removed.",
        );
    }
    // EGL-519-F5: `v6deny` derives the shared p_v6deny chain.
    if first == "v6deny" {
        return usage_err(
            "Error: 'v6deny' is reserved for the shared IPv6-deny chain and cannot be torn down as a profile; nothing was removed.",
        );
    }
    if !teardown_profile_token_ok(first) {
        return Err(ShapeError::new([format!(
            "Error: invalid profile name '{first}' (expected [a-z0-9][a-z0-9-]*, 1-63 chars, must not start with '-')."
        )]));
    }
    Ok(VerbArgs::Teardown(TeardownTarget::Profile(
        first.to_string(),
    )))
}

/// The `list` arm (`egresslock:346-352`) — a count check, so even a
/// quoted empty extra is refused.
fn parse_list(rest: &[String]) -> Result<VerbArgs, ShapeError> {
    if !rest.is_empty() {
        return Err(ShapeError::new([
            "Error: list takes no extra arguments.".to_string(),
            "usage: egresslock list".to_string(),
        ]));
    }
    Ok(VerbArgs::List)
}

/// `argv_shape_check <command> <args-after-command...>`
/// (`egresslock:11772-12126`): validate the verb's argv shape
/// conf-independently. Rejections carry the exact frozen stderr lines
/// (rc 2); successes return the typed argv. Verbs with no shape arm
/// (`init`, `doctor`, `build-gateway`, anything unknown) keep the
/// Bash `*) ;;` no-op as [`VerbArgs::Passthrough`].
///
/// # Errors
/// [`ShapeError`] — the caller prints each line to stderr and exits 2.
pub fn argv_shape_check(cmd: &str, rest: &[String]) -> Result<VerbArgs, ShapeError> {
    match cmd {
        "ensure" => parse_ensure(rest),
        "verify" => parse_verify(rest),
        "network" => parse_network(rest),
        "proxy-env" => parse_proxy_env(rest),
        "rules" => parse_rules(rest),
        "allowlist" => parse_allowlist(rest),
        "allowlist-direct" => parse_allowlist_direct(rest),
        "denied" => denied_parse_common(rest).map(VerbArgs::Denied),
        "allow" | "disallow" => {
            lane_cmd_parse(if cmd == "allow" { "allow" } else { "disallow" }, rest)
        }
        "allow-direct" | "allow-host" => lane_direct_parse("allow", rest),
        "disallow-direct" | "disallow-host" => lane_direct_parse("disallow", rest),
        "drop-unauthorized" => parse_drop_unauthorized(rest),
        "teardown" => parse_teardown(rest),
        "list" => parse_list(rest),
        _ => Ok(VerbArgs::Passthrough),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fmt::Write as _;

    fn strs(list: &[&str]) -> Vec<String> {
        list.iter().map(|s| (*s).to_string()).collect()
    }

    fn shape(cmd: &str, list: &[&str]) -> Result<VerbArgs, ShapeError> {
        argv_shape_check(cmd, &strs(list))
    }

    fn lines(err: &ShapeError) -> String {
        let mut out = String::new();
        for line in &err.lines {
            let _ = writeln!(out, "{line}");
        }
        out
    }

    fn expect_lines(cmd: &str, list: &[&str], expected: &str) {
        let err = shape(cmd, list).expect_err("must be a shape error");
        assert_eq!(lines(&err), expected, "{cmd} {list:?}");
    }

    // --- ensure ------------------------------------------------------

    #[test]
    fn ensure_shapes() {
        assert_eq!(
            shape("ensure", &["main"]).unwrap(),
            VerbArgs::Ensure {
                replace_gateway: false,
                yes: false,
                profile: "main".into()
            }
        );
        assert_eq!(
            shape("ensure", &["--replace-gateway", "all", "--yes"]).unwrap(),
            VerbArgs::Ensure {
                replace_gateway: true,
                yes: true,
                profile: "all".into()
            }
        );
        expect_lines(
            "ensure",
            &["--replace-gateway", "--replace-gateway", "main"],
            "Error: ensure takes --replace-gateway only once.\n\
             usage: egresslock ensure [--replace-gateway] PROFILE\n\
             \x20      egresslock ensure [--replace-gateway] all [--yes]\n",
        );
        expect_lines(
            "ensure",
            &["--yes", "--yes", "all"],
            "Error: ensure takes --yes only once.\n\
             usage: egresslock ensure [--replace-gateway] PROFILE\n\
             \x20      egresslock ensure [--replace-gateway] all [--yes]\n",
        );
        expect_lines(
            "ensure",
            &[],
            "Error: ensure requires a profile name.\n\
             usage: egresslock ensure PROFILE\n",
        );
        expect_lines(
            "ensure",
            &[""],
            "Error: ensure takes one profile name.\n\
             usage: egresslock ensure [--replace-gateway] PROFILE\n\
             \x20      egresslock ensure [--replace-gateway] all [--yes]\n",
        );
        expect_lines(
            "ensure",
            &["--wat", "main"],
            "Error: ensure takes --replace-gateway or --yes only.\n\
             usage: egresslock ensure [--replace-gateway] PROFILE\n\
             \x20      egresslock ensure [--replace-gateway] all [--yes]\n",
        );
        expect_lines(
            "ensure",
            &["a", "b"],
            "Error: ensure takes one profile name.\n\
             usage: egresslock ensure [--replace-gateway] PROFILE\n\
             \x20      egresslock ensure [--replace-gateway] all [--yes]\n",
        );
        expect_lines(
            "ensure",
            &["--yes", "main"],
            "Error: --yes is only for 'egresslock ensure all'; nothing was changed.\n\
             usage: egresslock ensure [--replace-gateway] PROFILE\n\
             \x20      egresslock ensure [--replace-gateway] all [--yes]\n",
        );
        expect_lines(
            "ensure",
            &["--yes", "all"],
            "Error: --yes goes after 'all': egresslock ensure all --yes; nothing was changed.\n\
             usage: egresslock ensure [--replace-gateway] PROFILE\n\
             \x20      egresslock ensure [--replace-gateway] all [--yes]\n",
        );
        // `main --yes` is the scope error, not the position error.
        expect_lines(
            "ensure",
            &["all", "--yes", "--yes"],
            "Error: ensure takes --yes only once.\n\
             usage: egresslock ensure [--replace-gateway] PROFILE\n\
             \x20      egresslock ensure [--replace-gateway] all [--yes]\n",
        );
    }

    // --- verify ------------------------------------------------------

    #[test]
    fn verify_shapes() {
        assert_eq!(
            shape("verify", &["main"]).unwrap(),
            VerbArgs::Verify(VerifyTarget::Profile("main".into()))
        );
        assert_eq!(
            shape("verify", &["all"]).unwrap(),
            VerbArgs::Verify(VerifyTarget::All)
        );
        assert_eq!(
            shape("verify", &["--ensured"]).unwrap(),
            VerbArgs::Verify(VerifyTarget::Ensured)
        );
        expect_lines(
            "verify",
            &["--ensured", "x"],
            "Error: verify --ensured takes no profile argument.\n\
             usage: egresslock verify --ensured\n\
             run 'egresslock help verify' for details.\n",
        );
        expect_lines(
            "verify",
            &["all", "x"],
            "Error: verify all takes no extra arguments.\n\
             usage: egresslock verify PROFILE, all, or --ensured\n",
        );
        expect_lines(
            "verify",
            &[],
            "Error: verify requires a profile name.\n\
             usage: egresslock verify PROFILE\n\
             \x20      egresslock verify all\n\
             \x20      egresslock verify --ensured   (profiles with a running anchor)\n",
        );
        expect_lines(
            "verify",
            &[""],
            "Error: verify requires a profile name.\n\
             usage: egresslock verify PROFILE\n\
             \x20      egresslock verify all\n\
             \x20      egresslock verify --ensured   (profiles with a running anchor)\n",
        );
        expect_lines(
            "verify",
            &["--wat"],
            "Error: unknown verify option '--wat' (accepted: PROFILE, all, --ensured).\n\
             usage: egresslock verify PROFILE, all, or --ensured\n",
        );
        expect_lines(
            "verify",
            &["p", "x"],
            "Error: verify takes no extra arguments.\n\
             usage: egresslock verify PROFILE, all, or --ensured\n",
        );
    }

    // --- network / rules / list: the presence-vs-count split ---------

    #[test]
    fn network_rejects_every_extra_token_like_rules() {
        // EGL-450: network uses the EGL-379 count convention, so a quoted
        // empty extra is a real token and is rejected like any other.
        assert_eq!(
            shape("network", &["p"]).unwrap(),
            VerbArgs::Network {
                profile: "p".into()
            }
        );
        expect_lines(
            "network",
            &["p", ""],
            "Error: network takes no extra arguments.\n\
             usage: egresslock network PROFILE\n",
        );
        expect_lines(
            "network",
            &["p", "", "x"],
            "Error: network takes no extra arguments.\n\
             usage: egresslock network PROFILE\n",
        );
        expect_lines(
            "network",
            &["p", "x"],
            "Error: network takes no extra arguments.\n\
             usage: egresslock network PROFILE\n",
        );
        expect_lines(
            "network",
            &[],
            "Error: network requires a profile name.\n\
             usage: egresslock network PROFILE\n",
        );
        // The presence error keeps priority over the count error.
        expect_lines(
            "network",
            &["", "x"],
            "Error: network requires a profile name.\n\
             usage: egresslock network PROFILE\n",
        );
        // rules/list use count checks.
        expect_lines(
            "rules",
            &["p", ""],
            "Error: rules takes no extra arguments.\n\
             usage: egresslock rules PROFILE\n",
        );
        expect_lines(
            "list",
            &[""],
            "Error: list takes no extra arguments.\n\
             usage: egresslock list\n",
        );
        assert_eq!(
            shape("rules", &["p"]).unwrap(),
            VerbArgs::Rules {
                profile: "p".into()
            }
        );
        assert_eq!(shape("list", &[]).unwrap(), VerbArgs::List);
    }

    // --- proxy-env ---------------------------------------------------

    #[test]
    fn proxy_env_shapes() {
        assert_eq!(
            shape("proxy-env", &["p"]).unwrap(),
            VerbArgs::ProxyEnv {
                profile: "p".into(),
                token: None
            }
        );
        assert_eq!(
            shape("proxy-env", &["p", "proxyip"]).unwrap(),
            VerbArgs::ProxyEnv {
                profile: "p".into(),
                token: Some(ProxyEnvToken::ProxyIp)
            }
        );
        assert_eq!(
            shape("proxy-env", &["p", "--out"]).unwrap(),
            VerbArgs::ProxyEnv {
                profile: "p".into(),
                token: Some(ProxyEnvToken::Out { path: None })
            }
        );
        assert_eq!(
            shape("proxy-env", &["p", "--out=/tmp/x.env"]).unwrap(),
            VerbArgs::ProxyEnv {
                profile: "p".into(),
                token: Some(ProxyEnvToken::Out {
                    path: Some("/tmp/x.env".into())
                })
            }
        );
        expect_lines(
            "proxy-env",
            &["p", "--out", "/tmp/x.env"],
            "Error: --out takes no separate argument (use --out=PATH).\n\
             usage: egresslock proxy-env PROFILE [proxyip, proxyport, noproxy, or --out[=PATH]]\n",
        );
        expect_lines(
            "proxy-env",
            &["p", "a", "b"],
            "Error: proxy-env takes at most one argument (a token or an --out form).\n\
             usage: egresslock proxy-env PROFILE [proxyip, proxyport, noproxy, or --out[=PATH]]\n",
        );
        expect_lines(
            "proxy-env",
            &["p", "--out="],
            "Error: --out= requires a path.\n\
             usage: egresslock proxy-env PROFILE [proxyip, proxyport, noproxy, or --out[=PATH]]\n",
        );
        // The unknown-token refusal is single-line (no usage).
        expect_lines(
            "proxy-env",
            &["p", ""],
            "Error: unknown proxy-env token '' (expected: proxyip, proxyport, noproxy).\n",
        );
        expect_lines(
            "proxy-env",
            &[],
            "Error: proxy-env requires a profile name.\n\
             usage: egresslock proxy-env PROFILE\n",
        );
    }

    // --- allowlist / allowlist-direct --------------------------------

    #[test]
    fn allowlist_shapes() {
        assert_eq!(
            shape("allowlist", &["--direct", "p"]).unwrap(),
            VerbArgs::Allowlist {
                direct: true,
                profile: "p".into()
            }
        );
        expect_lines(
            "allowlist",
            &["--direct", "--direct", "p"],
            "Error: allowlist takes --direct only once.\n\
             usage: egresslock allowlist [--direct] PROFILE\n",
        );
        expect_lines(
            "allowlist",
            &["--all", "p"],
            "Error: unknown allowlist option '--all' (only --direct is accepted).\n\
             usage: egresslock allowlist [--direct] PROFILE\n",
        );
        expect_lines(
            "allowlist",
            &["a", "b"],
            "Error: allowlist takes one profile name.\n\
             usage: egresslock allowlist [--direct] PROFILE\n",
        );
        expect_lines(
            "allowlist",
            &[],
            "Error: allowlist requires a profile name.\n\
             usage: egresslock allowlist [--direct] PROFILE\n",
        );
        expect_lines(
            "allowlist-direct",
            &["p", "--direct"],
            "Error: the direct view is already selected; drop --direct.\n\
             usage: egresslock allowlist PROFILE --direct\n",
        );
        expect_lines(
            "allowlist-direct",
            &["p", "q"],
            "Error: allowlist-direct takes one profile name.\n\
             usage: egresslock allowlist PROFILE --direct\n",
        );
        assert_eq!(
            shape("allowlist-direct", &["p"]).unwrap(),
            VerbArgs::AllowlistDirect {
                profile: "p".into()
            }
        );
    }

    // --- denied ------------------------------------------------------

    #[test]
    fn denied_shapes() {
        assert_eq!(
            denied_parse_common(&strs(&["p"])).unwrap(),
            DeniedArgs {
                direct: false,
                all: false,
                days: None,
                profile: "p".into()
            }
        );
        assert_eq!(
            denied_parse_common(&strs(&["--direct", "p"])).unwrap(),
            DeniedArgs {
                direct: true,
                all: false,
                days: None,
                profile: "p".into()
            }
        );
        assert_eq!(
            denied_parse_common(&strs(&["p", "--all", "--days", "7"])).unwrap(),
            DeniedArgs {
                direct: false,
                all: true,
                days: Some("7".into()),
                profile: "p".into()
            }
        );
        expect_lines(
            "denied",
            &["--direct", "--direct", "p"],
            "Error: denied takes --direct only once.\n\
             usage: egresslock denied [--direct] PROFILE\n",
        );
        // Once --direct is seen, later errors name the direct view.
        expect_lines(
            "denied",
            &["--direct", "a", "b"],
            "Error: denied takes one profile name.\n\
             usage: egresslock denied [--direct] PROFILE\n",
        );
        expect_lines(
            "denied",
            &["a", "b"],
            "Error: denied takes one profile name.\n\
             usage: egresslock denied PROFILE [--all] [--days N]\n\
             usage: egresslock denied [--direct] PROFILE\n",
        );
        expect_lines(
            "denied",
            &["--days"],
            "Error: --days requires a value.\n\
             usage: egresslock denied PROFILE [--all] [--days N]\n\
             usage: egresslock denied [--direct] PROFILE\n",
        );
        expect_lines(
            "denied",
            &["--direct", "--days"],
            "Error: --days requires a value.\n\
             usage: egresslock denied [--direct] PROFILE\n",
        );
        expect_lines(
            "denied",
            &["--direct", "p", "--all"],
            "Error: --direct reads the direct-path drop record; --all and --days apply to the gateway (proxy) log only.\n\
             usage: egresslock denied [--direct] PROFILE\n",
        );
        expect_lines(
            "denied",
            &["p", "--days", "x"],
            "Error: --days must be a non-negative integer (0 = no time limit).\n",
        );
        // --days 0 is valid.
        assert_eq!(
            denied_parse_common(&strs(&["p", "--days", "0"]))
                .unwrap()
                .days,
            Some("0".into())
        );
        expect_lines(
            "denied",
            &["--wat", "p"],
            "Error: denied takes --all, --days N, and/or --direct.\n\
             usage: egresslock denied PROFILE [--all] [--days N]\n\
             usage: egresslock denied [--direct] PROFILE\n",
        );
        expect_lines(
            "denied",
            &[],
            "Error: denied requires a profile name.\n\
             usage: egresslock denied PROFILE [--all] [--days N]\n\
             usage: egresslock denied [--direct] PROFILE\n",
        );
    }

    // --- allow / disallow / shortcuts ----------------------------------

    #[test]
    fn lane_shapes() {
        assert_eq!(
            shape("allow", &["p", "example.com"]).unwrap(),
            VerbArgs::Lane {
                verb: "allow",
                direct: false,
                profile: "p".into(),
                dests: vec!["example.com".into()]
            }
        );
        assert_eq!(
            shape("disallow", &["--direct", "p", "example.com:443"]).unwrap(),
            VerbArgs::Lane {
                verb: "disallow",
                direct: true,
                profile: "p".into(),
                dests: vec!["example.com:443".into()]
            }
        );
        expect_lines(
            "allow",
            &["--direct", "--direct", "p", "h:443"],
            "Error: allow takes --direct only once.\n\
             usage: egresslock allow [--direct] PROFILE HOST[:PORT] [HOST[:PORT] ...]\n",
        );
        expect_lines(
            "allow",
            &["p", "--https", "h:443"],
            "Error: --https is not a allow option — protocol flags (--http/--https/--proxy) are not accepted; a port stays in the destination (e.g. egresslock allow PROFILE example.com:8443) and --direct selects the direct path.\n",
        );
        expect_lines(
            "disallow",
            &["--wat", "p", "h:443"],
            "Error: unknown disallow option '--wat' (only --direct is accepted).\n\
             usage: egresslock disallow [--direct] PROFILE HOST[:PORT] [HOST[:PORT] ...]\n",
        );
        expect_lines(
            "allow",
            &[],
            "Error: allow requires a profile name.\n\
             usage: egresslock allow [--direct] PROFILE HOST[:PORT] [HOST[:PORT] ...]\n",
        );
        expect_lines(
            "allow",
            &["p"],
            "Error: allow requires a destination.\n\
             usage: egresslock allow [--direct] PROFILE HOST[:PORT] [HOST[:PORT] ...]\n",
        );
        expect_lines(
            "allow",
            &["--direct", "p", "a:443", "b:443"],
            "Error: --direct takes exactly one host:port.\n\
             usage: egresslock allow --direct PROFILE HOST:PORT\n",
        );
        // The Bash `[[ -z "$profile" ]]` quirk: an empty positional is
        // absorbed, so `allow "" x` is a destination-less error.
        expect_lines(
            "allow",
            &["", "x"],
            "Error: allow requires a destination.\n\
             usage: egresslock allow [--direct] PROFILE HOST[:PORT] [HOST[:PORT] ...]\n",
        );
        // `allow p ""` pushes the empty token to the dests.
        expect_lines(
            "allow",
            &["p", ""],
            "Error: invalid allowlist entry '' (expected host or host:port)\n",
        );
    }

    #[test]
    fn lane_direct_shapes() {
        assert_eq!(
            shape("allow-direct", &["p", "example.com:443"]).unwrap(),
            VerbArgs::LaneDirect {
                verb: "allow",
                profile: "p".into(),
                dest: "example.com:443".into()
            }
        );
        assert_eq!(
            shape("disallow-host", &["p", "h:8443"]).unwrap(),
            VerbArgs::LaneDirect {
                verb: "disallow",
                profile: "p".into(),
                dest: "h:8443".into()
            }
        );
        expect_lines(
            "allow-host",
            &["p", "--direct"],
            "Error: the direct path is already selected; drop --direct.\n\
             usage: egresslock allow --direct PROFILE HOST:PORT\n",
        );
        expect_lines(
            "allow-direct",
            &["p", "a:443", "b:443"],
            "Error: allow takes exactly one host:port.\n\
             usage: egresslock allow --direct PROFILE HOST:PORT\n",
        );
        expect_lines(
            "disallow-direct",
            &[],
            "Error: disallow requires a profile name.\n\
             usage: egresslock disallow --direct PROFILE HOST:PORT\n",
        );
        expect_lines(
            "allow-direct",
            &["p"],
            "Error: allow requires a destination.\n\
             usage: egresslock allow --direct PROFILE HOST:PORT\n",
        );
    }

    // --- validate_host_port ---------------------------------------------

    #[test]
    fn direct_entry_grammar() {
        let ok = validate_host_port("example.com:0443").unwrap();
        assert_eq!(ok.host, "example.com");
        assert_eq!(ok.port.to_string(), "443");
        // Leading-dot suffix spelling is preserved for the pin record.
        let ok = validate_host_port(".example.com:443").unwrap();
        assert_eq!(ok.host, ".example.com");
        expect_hostport(
            "example.com",
            "Error: the direct path requires host:port — there is no default port (got 'example.com').\n",
        );
        expect_hostport(
            "-bad:443",
            "Error: invalid direct entry '-bad:443' (expected host:port)\n",
        );
        expect_hostport(
            "example.com.:443",
            "Error: host 'example.com.' has a trailing dot — direct entries are bare names\n",
        );
        expect_hostport(
            "example.com:99999",
            "Error: invalid port in direct entry 'example.com:99999' (expected 1-65535)\n",
        );
        expect_hostport(
            "example.com:abc",
            "Error: invalid direct entry 'example.com:abc' (expected host:port)\n",
        );
        let long_host = format!("{}.example.com", "a".repeat(64));
        expect_hostport(
            &format!("{long_host}:443"),
            &format!(
                "Error: host '{long_host}' exceeds DNS length limits (host <= 253 bytes, labels <= 63)\n"
            ),
        );
    }

    fn expect_hostport(entry: &str, expected: &str) {
        let err = validate_host_port(entry).expect_err("must be rejected");
        let mut out = String::new();
        for line in &err.lines {
            let _ = writeln!(out, "{line}");
        }
        assert_eq!(out, expected, "entry {entry:?}");
    }

    // --- validate_allow_entry ------------------------------------------

    #[test]
    fn allow_entry_classification() {
        assert!(validate_allow_entry("example.com", Some("allow"), "p").is_ok());
        assert!(validate_allow_entry("example.com:0443", Some("allow"), "p").is_ok());
        assert!(validate_allow_entry(".example.com", None, "PROFILE").is_ok());
        expect_entry(
            "example.com.",
            Some("allow"),
            "Error: allowlist entry 'example.com.' has a trailing dot — dstdomain entries are bare names; requests with trailing dots are normalized by the gateway\n",
        );
        expect_entry(
            "1.2.3.4:443",
            Some("allow"),
            "Error: allowlist entry '1.2.3.4:443' is an IPv4 literal; the proxy path cannot carry it — retry with --direct: egresslock allow p 1.2.3.4:443 --direct\n",
        );
        expect_entry(
            "1.2.3.4",
            Some("disallow"),
            "Error: allowlist entry '1.2.3.4' is an IPv4 literal; the proxy path cannot carry it — the direct path requires a port, e.g. retry with: egresslock disallow p 1.2.3.4:443 --direct\n",
        );
        expect_entry(
            "1.2.3.4:443",
            None,
            "Error: allowlist entry '1.2.3.4:443' is an IPv4 literal; the proxy path cannot carry it — use --direct: egresslock allow PROFILE 1.2.3.4:443 --direct\n",
        );
        expect_entry(
            "example.com:99999",
            None,
            "Error: invalid port in entry 'example.com:99999'\n",
        );
        expect_entry(
            "foo..bar",
            None,
            "Error: allowlist entry 'foo..bar' exceeds DNS length limits (host <= 253 bytes, labels <= 63)\n",
        );
        expect_entry(
            "foo;rm",
            None,
            "Error: invalid allowlist entry 'foo;rm' (expected host or host:port)\n",
        );
        expect_entry(
            "",
            None,
            "Error: invalid allowlist entry '' (expected host or host:port)\n",
        );
        // The raw port spelling is echoed, not canonicalized.
        expect_entry(
            "1.2.3.4:0443",
            Some("allow"),
            "Error: allowlist entry '1.2.3.4:0443' is an IPv4 literal; the proxy path cannot carry it — retry with --direct: egresslock allow p 1.2.3.4:0443 --direct\n",
        );
    }

    fn expect_entry(entry: &str, cmd: Option<&str>, expected: &str) {
        let err = validate_allow_entry(entry, cmd, "p").expect_err("must be rejected");
        let mut out = String::new();
        for line in &err.lines {
            let _ = writeln!(out, "{line}");
        }
        assert_eq!(out, expected, "entry {entry:?} cmd {cmd:?}");
    }

    // --- drop-unauthorized ----------------------------------------------

    #[test]
    fn drop_unauthorized_shapes() {
        assert_eq!(
            shape("drop-unauthorized", &["p", "443"]).unwrap(),
            VerbArgs::DropUnauthorized {
                profile: "p".into(),
                port: "443".into()
            }
        );
        // Leading-zero spelling passes cfg_is_port and stays raw.
        assert_eq!(
            shape("drop-unauthorized", &["p", "0443"]).unwrap(),
            VerbArgs::DropUnauthorized {
                profile: "p".into(),
                port: "0443".into()
            }
        );
        expect_lines(
            "drop-unauthorized",
            &["p", ""],
            "Error: drop-unauthorized requires a port.\n\
             usage: egresslock drop-unauthorized PROFILE PORT\n",
        );
        expect_lines(
            "drop-unauthorized",
            &["p", "443", "x"],
            "Error: drop-unauthorized takes exactly one port.\n\
             usage: egresslock drop-unauthorized PROFILE PORT\n",
        );
        expect_lines(
            "drop-unauthorized",
            &["p", "0"],
            "Error: invalid port '0' (expected 1-65535).\n",
        );
        expect_lines(
            "drop-unauthorized",
            &["p", "99999"],
            "Error: invalid port '99999' (expected 1-65535).\n",
        );
        // A 20-digit token cannot wrap into range (R-EGL-310-6 F3).
        expect_lines(
            "drop-unauthorized",
            &["p", "18446744073709551617"],
            "Error: invalid port '18446744073709551617' (expected 1-65535).\n",
        );
    }

    // --- teardown -------------------------------------------------------

    #[test]
    fn teardown_shapes() {
        assert_eq!(
            shape("teardown", &["p"]).unwrap(),
            VerbArgs::Teardown(TeardownTarget::Profile("p".into()))
        );
        assert_eq!(
            shape("teardown", &["all"]).unwrap(),
            VerbArgs::Teardown(TeardownTarget::All { yes: false })
        );
        assert_eq!(
            shape("teardown", &["all", "--yes"]).unwrap(),
            VerbArgs::Teardown(TeardownTarget::All { yes: true })
        );
        assert_eq!(
            shape("teardown", &["--orphans"]).unwrap(),
            VerbArgs::Teardown(TeardownTarget::Orphans)
        );
        expect_lines(
            "teardown",
            &[],
            "Error: teardown requires an argument.\n\
             usage: egresslock teardown PROFILE, all [--yes], or --orphans\n",
        );
        expect_lines(
            "teardown",
            &["--runtime", "p"],
            "Error: teardown --runtime was replaced; it no longer runs.\n\
             Use 'egresslock teardown PROFILE' to remove one profile (it works without its config), or 'egresslock teardown --orphans' to remove kit objects no profile config owns.\n\
             usage: egresslock teardown PROFILE, all [--yes], or --orphans\n",
        );
        expect_lines(
            "teardown",
            &["all", "--yes", "--yes"],
            "Error: teardown takes --yes only once.\n\
             usage: egresslock teardown PROFILE, all [--yes], or --orphans\n",
        );
        expect_lines(
            "teardown",
            &["all", "x"],
            "Error: teardown all accepts only --yes.\n\
             usage: egresslock teardown PROFILE, all [--yes], or --orphans\n",
        );
        expect_lines(
            "teardown",
            &["--orphans", "x"],
            "Error: teardown --orphans takes no other arguments.\n\
             usage: egresslock teardown --orphans\n",
        );
        expect_lines(
            "teardown",
            &["--yes", "all"],
            "Error: --yes goes after 'all': egresslock teardown all --yes; nothing was removed.\n\
             usage: egresslock teardown PROFILE, all [--yes], or --orphans\n",
        );
        expect_lines(
            "teardown",
            &["p", "--yes"],
            "Error: --yes is only for 'egresslock teardown all'; nothing was removed.\n\
             usage: egresslock teardown PROFILE, all [--yes], or --orphans\n",
        );
        expect_lines(
            "teardown",
            &["--yes", "x"],
            "Error: --yes is only for 'egresslock teardown all'; nothing was removed.\n\
             usage: egresslock teardown PROFILE, all [--yes], or --orphans\n",
        );
        expect_lines(
            "teardown",
            &["p", "x"],
            "Error: teardown takes no extra arguments.\n\
             usage: egresslock teardown PROFILE, all [--yes], or --orphans\n",
        );
        expect_lines(
            "teardown",
            &["--yes"],
            "Error: --yes is only for 'egresslock teardown all'; nothing was removed.\n\
             usage: egresslock teardown PROFILE, all [--yes], or --orphans\n",
        );
        expect_lines(
            "teardown",
            &["v6deny"],
            "Error: 'v6deny' is reserved for the shared IPv6-deny chain and cannot be torn down as a profile; nothing was removed.\n\
             usage: egresslock teardown PROFILE, all [--yes], or --orphans\n",
        );
        expect_lines(
            "teardown",
            &["Bad_Name"],
            "Error: invalid profile name 'Bad_Name' (expected [a-z0-9][a-z0-9-]*, 1-63 chars, must not start with '-').\n",
        );
        // EGL-811 D3: explicit teardown keeps the pre-cap cleanup escape
        // hatch (1..=255 bytes); 256 is an impossible NAME_MAX token.
        for len in [64usize, 250] {
            let name = "p".repeat(len);
            assert_eq!(
                shape("teardown", &[&name]).unwrap(),
                VerbArgs::Teardown(TeardownTarget::Profile(name))
            );
        }
        let too_long = "p".repeat(256);
        expect_lines(
            "teardown",
            &[too_long.as_str()],
            &format!(
                "Error: invalid profile name '{too_long}' (expected [a-z0-9][a-z0-9-]*, 1-63 chars, must not start with '-').\n"
            ),
        );
    }

    // --- shared predicates ----------------------------------------------

    #[test]
    fn grammar_predicates() {
        assert!(profile_token_ok("main"));
        assert!(profile_token_ok("0-a"));
        assert!(!profile_token_ok("-main"));
        assert!(!profile_token_ok("Main"));
        assert!(!profile_token_ok(""));
        assert!(!profile_token_ok("a_b"));
        // EGL-811: shared syntax cap at 63; teardown cleanup allows 255.
        assert!(profile_token_ok(&"p".repeat(63)));
        assert!(!profile_token_ok(&"p".repeat(64)));
        assert!(!profile_token_ok(&"p".repeat(256)));
        assert!(teardown_profile_token_ok(&"p".repeat(64)));
        assert!(teardown_profile_token_ok(&"p".repeat(250)));
        assert!(!teardown_profile_token_ok(&"p".repeat(256)));
        assert!(!teardown_profile_token_ok("-main"));
        assert!(!teardown_profile_token_ok(""));
        assert!(!teardown_profile_token_ok("a_b"));

        assert!(cfg_is_port("443"));
        assert!(cfg_is_port("0443"));
        assert!(!cfg_is_port("0"));
        assert!(!cfg_is_port("99999"));
        assert!(!cfg_is_port("44x"));
        assert!(!cfg_is_port(""));

        assert!(cfg_is_ipv4("1.2.3.4"));
        assert!(cfg_is_ipv4("0.0.0.0"));
        assert!(!cfg_is_ipv4("01.2.3.4"));
        assert!(!cfg_is_ipv4("256.1.1.1"));
        assert!(!cfg_is_ipv4("1.2.3"));
        assert!(!cfg_is_ipv4("1.2.3.4.5"));

        assert!(arc32_dns_len_ok("a.b"));
        assert!(!arc32_dns_len_ok("a..b"));
        assert!(!arc32_dns_len_ok(&format!("{}.com", "a".repeat(250))));

        assert!(allow_entry_ok("example.com"));
        assert!(allow_entry_ok(".example.com"));
        assert!(allow_entry_ok("example.com:443"));
        assert!(!allow_entry_ok("1.2.3.4"));
        assert!(!allow_entry_ok("example.com."));
        assert!(!allow_entry_ok("a:b:443"));

        assert!(nonneg_int("0"));
        assert!(nonneg_int("14"));
        assert!(!nonneg_int(""));
        assert!(!nonneg_int("00"));
        assert!(!nonneg_int("0x1"));
    }

    // --- passthrough -----------------------------------------------------

    #[test]
    fn verbs_without_a_shape_arm_pass_through() {
        for verb in ["init", "doctor", "build-gateway", "help", "unknown"] {
            assert_eq!(
                shape(verb, &["x"]).unwrap(),
                VerbArgs::Passthrough,
                "{verb}"
            );
        }
    }
}
