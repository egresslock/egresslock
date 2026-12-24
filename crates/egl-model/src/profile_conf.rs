//! v1 `profile.conf` INI parser and canonical starter renderer (EGL-794
//! D1/D2/D6).
//!
//! File shape (`profiles/<name>/profile.conf`, profile name from the
//! directory name):
//!
//! ```ini
//! schema = 1
//!
//! [network]
//! subnet = 10.199.0.0/24
//! gateway_ip = 10.199.0.2
//! gateway_port = 3128
//!
//! [gateway]
//! read_timeout = 900
//!
//! [policy]
//! ```
//!
//! Closed grammar (fail-closed, zero I/O, zero external crates):
//! - `#` comments are stripped on `&[u8]` before UTF-8 conversion;
//!   comment bytes containing embedded NULs are ignored safely, while
//!   active text containing a NUL byte or invalid UTF-8 fails closed
//!   with a line-attributed error.
//! - Top-level (before any `[section]`): **only** `schema = 1` is
//!   allowed; it is required exactly once and any other value (or a
//!   missing declaration) fails closed.
//! - Sections: `[network]` is required; `[gateway]` and `[policy]` are
//!   optional (`[policy]` currently accepts zero keys). Duplicate
//!   section headers and unknown sections fail closed.
//! - `[network]` keys: `subnet`, `gateway_ip`, `gateway_port` (all
//!   required). `gateway_ip` must be strictly between the subnet's
//!   bridge gateway (first usable) and the anchor address (last
//!   usable).
//! - `[gateway]` key: optional `read_timeout`, positive canonical
//!   `u32` (default [`DEFAULT_READ_TIMEOUT_SECS`]).
//! - Duplicate keys, unknown keys, missing `=`, empty values, and
//!   `${` interpolation tokens fail closed.
//!
//! This module is additive for `EGL-794`; `EGL-795` cuts the CLI over
//! and retires the legacy `conf.rs` grammar.

use std::fmt;
use std::str::FromStr;

use crate::diag::ExitCode;
use crate::net::{Port, ProfileSubnet, StrictIpv4};
use crate::policy::{
    DirectRule, GatewayConfig, ProfileConfig, ProfileName, DEFAULT_READ_TIMEOUT_SECS,
};

/// The supported `profile.conf` schema version (D1).
pub const PROFILE_CONF_SCHEMA: u32 = 1;

/// One parsed v1 `profile.conf`.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct ProfileConfV1 {
    /// Profile name, supplied by the caller from the profile directory
    /// name (never read from the file).
    pub name: ProfileName,
    /// `[network] subnet`.
    pub subnet: ProfileSubnet,
    /// `[network] gateway_ip`.
    pub gateway_ip: StrictIpv4,
    /// `[network] gateway_port`.
    pub gateway_port: Port,
    /// `[gateway] read_timeout` (defaults to 900).
    pub read_timeout_secs: u32,
}

impl ProfileConfV1 {
    /// Convert to the existing [`ProfileConfig`] seed type consumed by
    /// the BL-2 compiler (D1).
    #[must_use]
    pub fn into_profile_config(self, direct_rules: Vec<DirectRule>) -> ProfileConfig {
        ProfileConfig {
            name: self.name,
            subnet: self.subnet,
            gateway: GatewayConfig {
                ip: self.gateway_ip,
                port: self.gateway_port,
            },
            read_timeout_secs: self.read_timeout_secs,
            direct_rules,
        }
    }
}

/// One v1 `profile.conf` parse failure (D2). Every failure maps to
/// [`ExitCode::Usage`] (rc 2).
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct ProfileConfError {
    /// Path as the operator sees it (used in the `Error:` prefix).
    pub path_display: String,
    /// 1-based line number; `0` for whole-file errors such as a
    /// missing `schema` or a missing `[network]` section.
    pub line: usize,
    /// Human-readable cause.
    pub reason: String,
    /// The raw offending line (no LF, UTF-8 lossy) when the failure is
    /// line-attributed.
    pub offending_line: Option<String>,
    /// Optional `  fix:` remediation lines.
    pub fixes: Vec<String>,
}

impl ProfileConfError {
    /// Render the clean operator message (no trailing newline):
    /// `Error: <path>:<line>: <reason>` plus optional offending line
    /// and fixes.
    #[must_use]
    pub fn render(&self) -> String {
        let mut out = format!(
            "Error: {}:{}: {}",
            self.path_display, self.line, self.reason
        );
        if let Some(raw) = &self.offending_line {
            out.push_str("\n  offending line: ");
            out.push_str(raw);
        }
        for fix in &self.fixes {
            out.push_str("\n  fix: ");
            out.push_str(fix);
        }
        out
    }

    /// Every config parse failure is a usage error (rc 2).
    #[must_use]
    pub fn exit_code(&self) -> ExitCode {
        ExitCode::Usage
    }
}

impl fmt::Display for ProfileConfError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.render())
    }
}

impl std::error::Error for ProfileConfError {}

/// Build a whole-file error (`line = 0`, no offending line).
fn whole_file_error(path_display: &str, reason: String, fixes: Vec<String>) -> ProfileConfError {
    ProfileConfError {
        path_display: path_display.to_owned(),
        line: 0,
        reason,
        offending_line: None,
        fixes,
    }
}

/// Build a line-attributed error carrying the raw line.
fn line_error(
    path_display: &str,
    line: usize,
    reason: String,
    raw_no_lf: &[u8],
    fixes: Vec<String>,
) -> ProfileConfError {
    ProfileConfError {
        path_display: path_display.to_owned(),
        line,
        reason,
        offending_line: Some(String::from_utf8_lossy(raw_no_lf).into_owned()),
        fixes,
    }
}

/// POSIX whitespace for INI line trimming (`[[:space:]]` parity).
fn is_ini_space(b: u8) -> bool {
    matches!(b, b' ' | b'\t' | b'\x0b' | b'\x0c' | b'\r' | b'\n')
}

/// Trim POSIX whitespace from both ends of a UTF-8 line view.
fn trim_ini(s: &str) -> &str {
    s.trim_matches(|c: char| c.is_ascii() && is_ini_space(c as u8))
}

/// Character-set check for a parsed INI key (`[a-z][a-z0-9_]*`).
fn key_shape_ok(key: &str) -> bool {
    let mut bytes = key.bytes();
    let Some(first) = bytes.next() else {
        return false;
    };
    first.is_ascii_lowercase()
        && bytes.all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
}

/// Parse one v1 `profile.conf` from raw bytes (D1, closed grammar).
///
/// `profile_name` is the directory-derived name ([`ProfileName`] is
/// already validated); `conf_display` feeds error attribution.
///
/// # Errors
/// A line-attributed [`ProfileConfError`] (line `0` for whole-file
/// errors) whenever the file is not a strict `schema = 1` config.
pub fn parse_profile_conf_bytes(
    bytes: &[u8],
    profile_name: ProfileName,
    conf_display: &str,
) -> Result<ProfileConfV1, ProfileConfError> {
    #[derive(Clone, Copy, PartialEq, Eq)]
    enum Section {
        Top,
        Network,
        Gateway,
        Policy,
    }

    if bytes.starts_with(&[0xEF, 0xBB, 0xBF]) {
        let first_line = bytes
            .split_inclusive(|&b| b == b'\n')
            .next()
            .unwrap_or(bytes);
        let no_lf = first_line.strip_suffix(b"\n").unwrap_or(first_line);
        return Err(line_error(
            conf_display,
            1,
            "file starts with a UTF-8 BOM (EF BB BF); re-save as UTF-8 without BOM".to_owned(),
            no_lf,
            Vec::new(),
        ));
    }

    let mut current = Section::Top;
    let mut schema_seen = false;
    let mut network_seen = false;
    let mut gateway_seen = false;
    let mut policy_seen = false;

    let mut subnet: Option<ProfileSubnet> = None;
    // Keep the source metadata for post-loop cross-field range checking
    // so `gateway_ip` can precede `subnet` in the file and still be
    // attributed to its own line.
    let mut gateway_ip: Option<(StrictIpv4, usize, String)> = None;
    let mut gateway_port: Option<Port> = None;
    let mut read_timeout: Option<u32> = None;

    for (index, span) in bytes.split_inclusive(|&b| b == b'\n').enumerate() {
        let line_no = index + 1;
        let no_lf = span.strip_suffix(b"\n").unwrap_or(span);
        // Strip comments on raw bytes before any UTF-8 conversion so a
        // comment tail with NUL/non-UTF-8 is ignored safely.
        let active = no_lf.split(|&b| b == b'#').next().unwrap_or(no_lf);
        if active.contains(&0) {
            return Err(line_error(
                conf_display,
                line_no,
                "profile.conf line's active text contains a NUL byte or is not valid UTF-8"
                    .to_owned(),
                no_lf,
                Vec::new(),
            ));
        }
        let Ok(view_text) = std::str::from_utf8(active) else {
            return Err(line_error(
                conf_display,
                line_no,
                "profile.conf line's active text contains a NUL byte or is not valid UTF-8"
                    .to_owned(),
                no_lf,
                Vec::new(),
            ));
        };
        let view = trim_ini(view_text);
        if view.is_empty() {
            continue;
        }
        if view.contains("${") {
            return Err(line_error(
                conf_display,
                line_no,
                "env-var interpolation is not supported in profile.conf (no ${VAR})".to_owned(),
                no_lf,
                vec![
                    "write the value literally; generate site-specific configs outside egresslock"
                        .to_owned(),
                ],
            ));
        }

        // Section header: flat, exactly one of the three known names.
        if view.starts_with('[') {
            let (section, name) = match view {
                "[network]" => (Section::Network, "network"),
                "[gateway]" => (Section::Gateway, "gateway"),
                "[policy]" => (Section::Policy, "policy"),
                _ => {
                    return Err(line_error(
                        conf_display,
                        line_no,
                        format!(
                            "unknown or invalid section header '{view}' (expected [network], [gateway], or [policy])"
                        ),
                        no_lf,
                        Vec::new(),
                    ));
                }
            };
            let already = match section {
                Section::Network => network_seen,
                Section::Gateway => gateway_seen,
                Section::Policy => policy_seen,
                Section::Top => false,
            };
            if already {
                return Err(line_error(
                    conf_display,
                    line_no,
                    format!("duplicate section header '[{name}]'"),
                    no_lf,
                    Vec::new(),
                ));
            }
            match section {
                Section::Network => network_seen = true,
                Section::Gateway => gateway_seen = true,
                Section::Policy => policy_seen = true,
                Section::Top => {}
            }
            current = section;
            continue;
        }

        // `key = value`, trimmed ASCII whitespace around `=`.
        let Some((key_raw, value_raw)) = view.split_once('=') else {
            return Err(line_error(
                conf_display,
                line_no,
                format!("invalid profile.conf line '{view}' (expected 'key = value')"),
                no_lf,
                Vec::new(),
            ));
        };
        let key = trim_ini(key_raw);
        let value = trim_ini(value_raw);
        if key.is_empty() {
            return Err(line_error(
                conf_display,
                line_no,
                "missing key before '=' in profile.conf".to_owned(),
                no_lf,
                Vec::new(),
            ));
        }
        if value.is_empty() {
            return Err(line_error(
                conf_display,
                line_no,
                format!("empty value for key '{key}' in profile.conf"),
                no_lf,
                Vec::new(),
            ));
        }
        if !key_shape_ok(key) {
            return Err(line_error(
                conf_display,
                line_no,
                format!("invalid key '{key}' in profile.conf (expected [a-z][a-z0-9_]*)"),
                no_lf,
                Vec::new(),
            ));
        }

        match current {
            Section::Top => {
                if key != "schema" {
                    return Err(line_error(
                        conf_display,
                        line_no,
                        format!("key '{key}' is not allowed before a section (only 'schema = 1')"),
                        no_lf,
                        Vec::new(),
                    ));
                }
                if schema_seen {
                    return Err(line_error(
                        conf_display,
                        line_no,
                        "duplicate 'schema' declaration".to_owned(),
                        no_lf,
                        Vec::new(),
                    ));
                }
                if value != "1" {
                    return Err(line_error(
                        conf_display,
                        line_no,
                        format!("unsupported profile.conf schema '{value}' (expected schema = 1)"),
                        no_lf,
                        Vec::new(),
                    ));
                }
                schema_seen = true;
            }
            Section::Network => match key {
                "subnet" => {
                    if subnet.is_some() {
                        return Err(line_error(
                            conf_display,
                            line_no,
                            "duplicate key 'subnet' in section [network]".to_owned(),
                            no_lf,
                            Vec::new(),
                        ));
                    }
                    let parsed = ProfileSubnet::from_str(value).map_err(|e| {
                        line_error(
                            conf_display,
                            line_no,
                            format!("invalid subnet '{value}': {e}"),
                            no_lf,
                            Vec::new(),
                        )
                    })?;
                    subnet = Some(parsed);
                }
                "gateway_ip" => {
                    if gateway_ip.is_some() {
                        return Err(line_error(
                            conf_display,
                            line_no,
                            "duplicate key 'gateway_ip' in section [network]".to_owned(),
                            no_lf,
                            Vec::new(),
                        ));
                    }
                    let parsed = StrictIpv4::from_str(value).map_err(|e| {
                        line_error(
                            conf_display,
                            line_no,
                            format!("invalid gateway_ip '{value}': {e}"),
                            no_lf,
                            Vec::new(),
                        )
                    })?;
                    gateway_ip =
                        Some((parsed, line_no, String::from_utf8_lossy(no_lf).into_owned()));
                }
                "gateway_port" => {
                    if gateway_port.is_some() {
                        return Err(line_error(
                            conf_display,
                            line_no,
                            "duplicate key 'gateway_port' in section [network]".to_owned(),
                            no_lf,
                            Vec::new(),
                        ));
                    }
                    if !is_canonical_decimal(value) {
                        return Err(line_error(
                            conf_display,
                            line_no,
                            format!(
                                "invalid gateway_port '{value}' (expected canonical decimal 1-65535, no leading zeros)"
                            ),
                            no_lf,
                            Vec::new(),
                        ));
                    }
                    let parsed = Port::from_str(value).map_err(|e| {
                        line_error(
                            conf_display,
                            line_no,
                            format!("invalid gateway_port '{value}': {e}"),
                            no_lf,
                            Vec::new(),
                        )
                    })?;
                    gateway_port = Some(parsed);
                }
                _ => {
                    return Err(line_error(
                        conf_display,
                        line_no,
                        format!("unknown key '{key}' in section [network]"),
                        no_lf,
                        Vec::new(),
                    ));
                }
            },
            Section::Gateway => match key {
                "read_timeout" => {
                    if read_timeout.is_some() {
                        return Err(line_error(
                            conf_display,
                            line_no,
                            "duplicate key 'read_timeout' in section [gateway]".to_owned(),
                            no_lf,
                            Vec::new(),
                        ));
                    }
                    if !is_canonical_decimal(value) {
                        return Err(line_error(
                            conf_display,
                            line_no,
                            format!(
                                "invalid read_timeout '{value}' (expected a positive integer of seconds, >= 1; no suffixes or leading zeros)"
                            ),
                            no_lf,
                            Vec::new(),
                        ));
                    }
                    let parsed = u32::from_str(value).map_err(|_| {
                        line_error(
                            conf_display,
                            line_no,
                            format!(
                                "invalid read_timeout '{value}' (expected a positive integer of seconds, >= 1; no suffixes or leading zeros)"
                            ),
                            no_lf,
                            Vec::new(),
                        )
                    })?;
                    read_timeout = Some(parsed);
                }
                _ => {
                    return Err(line_error(
                        conf_display,
                        line_no,
                        format!("unknown key '{key}' in section [gateway]"),
                        no_lf,
                        Vec::new(),
                    ));
                }
            },
            Section::Policy => {
                return Err(line_error(
                    conf_display,
                    line_no,
                    format!("unknown key '{key}' in section [policy] (no keys are defined yet)"),
                    no_lf,
                    Vec::new(),
                ));
            }
        }
    }

    if !schema_seen {
        return Err(whole_file_error(
            conf_display,
            "missing required schema declaration (expected 'schema = 1' at the top of profile.conf)"
                .to_owned(),
            vec!["add 'schema = 1' before the first section".to_owned()],
        ));
    }
    if !network_seen {
        return Err(whole_file_error(
            conf_display,
            "missing required [network] section".to_owned(),
            vec!["add a [network] section with subnet, gateway_ip, and gateway_port".to_owned()],
        ));
    }
    let Some(subnet) = subnet else {
        return Err(whole_file_error(
            conf_display,
            "missing required key 'subnet' in section [network]".to_owned(),
            Vec::new(),
        ));
    };
    let Some((gateway_ip_value, gateway_ip_line, gateway_ip_raw)) = gateway_ip else {
        return Err(whole_file_error(
            conf_display,
            "missing required key 'gateway_ip' in section [network]".to_owned(),
            Vec::new(),
        ));
    };
    let Some(gateway_port_value) = gateway_port else {
        return Err(whole_file_error(
            conf_display,
            "missing required key 'gateway_port' in section [network]".to_owned(),
            Vec::new(),
        ));
    };

    // Strictly between the bridge gateway (first usable) and the anchor
    // (last usable): network, broadcast, and both derived boundary
    // addresses are refused, matching the legacy conf rule.
    let first = subnet.bridge_gateway().bits();
    let last = subnet.anchor_ip().bits();
    if gateway_ip_value.bits() <= first || gateway_ip_value.bits() >= last {
        return Err(ProfileConfError {
            path_display: conf_display.to_owned(),
            line: gateway_ip_line,
            reason: format!(
                "gateway_ip '{gateway_ip_value}' is outside the usable range of profile subnet '{subnet}' (must be strictly between the bridge gateway '{}' and the anchor address '{}')",
                subnet.bridge_gateway(),
                subnet.anchor_ip()
            ),
            offending_line: Some(gateway_ip_raw),
            fixes: Vec::new(),
        });
    }

    Ok(ProfileConfV1 {
        name: profile_name,
        subnet,
        gateway_ip: gateway_ip_value,
        gateway_port: gateway_port_value,
        read_timeout_secs: read_timeout.unwrap_or(DEFAULT_READ_TIMEOUT_SECS),
    })
}

/// `^[1-9][0-9]*$` over a UTF-8 token (canonical positive decimal, no
/// leading zeros or suffixes).
fn is_canonical_decimal(s: &str) -> bool {
    let bytes = s.as_bytes();
    !bytes.is_empty()
        && bytes[0].is_ascii_digit()
        && bytes[0] != b'0'
        && bytes.iter().all(u8::is_ascii_digit)
}

/// Render the canonical commented starter `profile.conf` for a
/// [`ProfileConfV1`] (for `init` / `egresslock-setup --init-conf` /
/// `EGL-795`). The rendered bytes re-parse to the same values.
#[must_use]
pub fn render_starter_profile_conf(conf: &ProfileConfV1) -> String {
    format!(
        "# egresslock profile configuration (schema v1).\n\
         # Profile name comes from this profile's directory name: {name}\n\
         schema = {schema}\n\
         \n\
         [network]\n\
         # Profile subnet: IPv4 CIDR, prefix 8-29, canonical network address.\n\
         subnet = {subnet}\n\
         # Gateway address: strictly between the bridge gateway (first usable)\n\
         # address and the anchor address (last usable).\n\
         gateway_ip = {gateway_ip}\n\
         # Gateway TCP port: canonical decimal 1-65535.\n\
         gateway_port = {gateway_port}\n\
         \n\
         [gateway]\n\
         # Squid read timeout in seconds (positive integer, default 900).\n\
         read_timeout = {read_timeout}\n\
         \n\
         [policy]\n",
        name = conf.name,
        schema = PROFILE_CONF_SCHEMA,
        subnet = conf.subnet,
        gateway_ip = conf.gateway_ip,
        gateway_port = conf.gateway_port,
        read_timeout = conf.read_timeout_secs,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn name(s: &str) -> ProfileName {
        ProfileName::from_str(s).expect("test profile name")
    }

    fn parse(bytes: &[u8]) -> Result<ProfileConfV1, ProfileConfError> {
        parse_profile_conf_bytes(bytes, name("main"), "/profiles/main/profile.conf")
    }

    fn sample_conf() -> ProfileConfV1 {
        ProfileConfV1 {
            name: name("main"),
            subnet: ProfileSubnet::from_str("10.199.0.0/24").expect("subnet"),
            gateway_ip: StrictIpv4::from_str("10.199.0.2").expect("gateway ip"),
            gateway_port: Port::from_str("3128").expect("gateway port"),
            read_timeout_secs: 900,
        }
    }

    #[test]
    fn parses_schema_v1_with_sections_and_comments() {
        let bytes = b"# starter\nschema = 1 # inline comment\n\n[network]\nsubnet = 10.199.0.0/24\ngateway_ip = 10.199.0.2\ngateway_port = 3128\n\n[policy]\n";
        let parsed = parse(bytes).expect("valid v1 conf");
        assert_eq!(parsed.name.as_str(), "main");
        assert_eq!(parsed.subnet.to_string(), "10.199.0.0/24");
        assert_eq!(parsed.gateway_ip.to_dotted(), "10.199.0.2");
        assert_eq!(parsed.gateway_port.value(), 3128);
        assert_eq!(parsed.read_timeout_secs, DEFAULT_READ_TIMEOUT_SECS);
        assert_eq!(parsed.read_timeout_secs, 900);
    }

    #[test]
    fn parses_explicit_read_timeout_and_optional_gateway_section() {
        let bytes = b"schema = 1\n[network]\nsubnet = 10.10.0.0/24\ngateway_ip = 10.10.0.2\ngateway_port = 3128\n[gateway]\nread_timeout = 1800\n";
        let parsed = parse(bytes).expect("valid");
        assert_eq!(parsed.read_timeout_secs, 1800);

        let minimal =
            b"schema=1\n[network]\nsubnet=10.10.0.0/24\ngateway_ip=10.10.0.2\ngateway_port=3128\n";
        let parsed = parse(minimal).expect("whitespace around = is optional");
        assert_eq!(parsed.read_timeout_secs, 900);
    }

    #[test]
    fn into_profile_config_preserves_fields_and_direct_rules() {
        let conf = sample_conf();
        let rules = vec![DirectRule::from_str("example.com:443").expect("rule")];
        let config = conf.into_profile_config(rules.clone());
        assert_eq!(config.name.as_str(), "main");
        assert_eq!(config.subnet.to_string(), "10.199.0.0/24");
        assert_eq!(config.gateway.ip.to_dotted(), "10.199.0.2");
        assert_eq!(config.gateway.port.value(), 3128);
        assert_eq!(config.read_timeout_secs, 900);
        assert_eq!(config.direct_rules, rules);
    }

    #[test]
    fn starter_render_round_trips() {
        let conf = sample_conf();
        let rendered = render_starter_profile_conf(&conf);
        assert!(rendered.contains("schema = 1"));
        assert!(rendered.contains("[network]"));
        assert!(rendered.contains("[gateway]"));
        assert!(rendered.contains("[policy]"));
        assert!(rendered.contains("subnet = 10.199.0.0/24"));
        assert!(rendered.contains("gateway_ip = 10.199.0.2"));
        assert!(rendered.contains("gateway_port = 3128"));
        assert!(rendered.contains("read_timeout = 900"));
        let reparsed = parse(rendered.as_bytes()).expect("starter re-parses");
        assert_eq!(reparsed, conf);
    }

    #[test]
    fn legacy_indented_conf_fixture_is_refused() {
        // R2: an unmigrated legacy flat conf must never parse as v1
        // (it has no schema/sections and uses indented directives).
        let legacy: &[u8] =
            b"profile main 10.199.0.0/24\n    gateway 10.199.0.2 3128 main-allowlist\n";
        let err = parse(legacy).expect_err("legacy conf must fail closed");
        assert!(err.line > 0, "line-attributed failure expected: {err:?}");
        assert!(
            err.reason.contains("expected 'key = value'") || err.reason.contains("section"),
            "unexpected reason: {}",
            err.reason
        );
        assert_eq!(err.exit_code(), ExitCode::Usage);
    }

    #[test]
    fn missing_or_wrong_schema_fails_closed() {
        let missing =
            b"[network]\nsubnet = 10.10.0.0/24\ngateway_ip = 10.10.0.2\ngateway_port = 3128\n";
        let err = parse(missing).expect_err("missing schema");
        assert_eq!(err.line, 0);
        assert!(err.reason.contains("schema = 1"), "{}", err.reason);
        assert_eq!(err.exit_code(), ExitCode::Usage);

        let wrong = b"schema = 2\n[network]\nsubnet = 10.10.0.0/24\ngateway_ip = 10.10.0.2\ngateway_port = 3128\n";
        let err = parse(wrong).expect_err("wrong schema");
        assert_eq!(err.line, 1);
        assert!(err.reason.contains("unsupported"), "{}", err.reason);
        assert!(err.reason.contains("schema = 1"), "{}", err.reason);
        assert_eq!(
            err.offending_line.as_deref(),
            Some("schema = 2"),
            "line attribution"
        );

        let dup = b"schema = 1\nschema = 1\n[network]\nsubnet = 10.10.0.0/24\ngateway_ip = 10.10.0.2\ngateway_port = 3128\n";
        let err = parse(dup).expect_err("duplicate schema");
        assert_eq!(err.line, 2);
        assert!(err.reason.contains("duplicate"), "{}", err.reason);
    }

    #[test]
    fn malformed_sections_keys_and_values_fail_closed() {
        let cases: &[(&[u8], usize, &str)] = &[
            (
                b"schema = 1\n[network]\nsubnet = 10.10.0.0/24\ngateway_ip = 10.10.0.2\ngateway_port = 3128\n[network]\n",
                6,
                "duplicate section",
            ),
            (
                b"schema = 1\n[network]\nsubnet = 10.10.0.0/24\ngateway_ip = 10.10.0.2\ngateway_port = 3128\n[bogus]\n",
                6,
                "unknown or invalid section",
            ),
            (
                b"schema = 1\n[network]\nsubnet = 10.10.0.0/24\nsubnet = 10.10.1.0/24\ngateway_ip = 10.10.0.2\ngateway_port = 3128\n",
                4,
                "duplicate key 'subnet'",
            ),
            (
                b"schema = 1\n[network]\nsubnet = 10.10.0.0/24\ngateway_ip = 10.10.0.2\ngateway_port = 3128\nextra = 1\n",
                6,
                "unknown key 'extra'",
            ),
            (
                b"schema = 1\n[network]\nsubnet = 10.10.0.0/24\ngateway_ip = 10.10.0.2\ngateway_port 3128\n",
                5,
                "expected 'key = value'",
            ),
            (
                b"schema = 1\n[network]\nsubnet = 10.10.0.0/24\ngateway_ip = 10.10.0.2\ngateway_port = \n",
                5,
                "empty value",
            ),
            (
                b"schema = 1\n[network]\nsubnet = ${SUBNET}\ngateway_ip = 10.10.0.2\ngateway_port = 3128\n",
                3,
                "interpolation",
            ),
            (
                b"schema = 1\n[network]\nsubnet = 10.10.0.0/24\ngateway_ip = 10.10.0.2\ngateway_port = 03128\n",
                5,
                "no leading zeros",
            ),
            (
                b"schema = 1\n[network]\nsubnet = 10.10.0.0/24\ngateway_ip = 10.10.0.2\ngateway_port = 3128\n[gateway]\nread_timeout = 0\n",
                7,
                "read_timeout",
            ),
            (
                b"schema = 1\n[network]\nsubnet = 10.10.0.0/24\ngateway_ip = 10.10.0.2\ngateway_port = 3128\n[policy]\nuses = x\n",
                7,
                "unknown key 'uses'",
            ),
        ];
        for (bytes, line, needle) in cases {
            let err = parse(bytes).expect_err("must fail closed");
            assert_eq!(err.line, *line, "line for {needle}: {err:?}");
            assert!(
                err.reason.contains(needle),
                "expected {needle:?} in {:?}",
                err.reason
            );
            assert!(err.offending_line.is_some());
            assert!(err.render().contains("Error: /profiles/main/profile.conf:"));
            assert_eq!(err.exit_code(), ExitCode::Usage);
        }

        // Missing [network] is a whole-file error at line 0.
        let err = parse(b"schema = 1\n").expect_err("missing network");
        assert_eq!(err.line, 0);
        assert!(err.reason.contains("[network]"), "{}", err.reason);

        // Missing required [network] keys are whole-file errors too.
        let err = parse(b"schema = 1\n[network]\n").expect_err("missing keys");
        assert_eq!(err.line, 0);
        assert!(err.reason.contains("subnet"), "{}", err.reason);
    }

    #[test]
    fn nuls_and_invalid_utf8_are_ignored_in_comments_and_refused_in_active_text() {
        let ok = parse(
            b"schema = 1 # metadata\0tail\n[network]\nsubnet = 10.10.0.0/24\ngateway_ip = 10.10.0.2\ngateway_port = 3128\n",
        )
        .expect("NUL in comment is ignored");
        assert_eq!(ok.gateway_port.value(), 3128);

        let nul_active = parse(
            b"schema = 1\n[network]\nsubnet = 10.10.0.\0/24\ngateway_ip = 10.10.0.2\ngateway_port = 3128\n",
        )
        .expect_err("NUL in active text");
        assert_eq!(nul_active.line, 3);
        assert!(nul_active.reason.contains("NUL"), "{}", nul_active.reason);

        let bad_utf8 = parse(
            b"schema = 1\n[network]\nsubnet = 10.10.0.0/24\ngateway_ip = 10.10.0.2\ngateway_port = \xff\n",
        )
        .expect_err("non-UTF-8 active text");
        assert_eq!(bad_utf8.line, 5);
        assert!(bad_utf8.reason.contains("UTF-8"), "{}", bad_utf8.reason);
    }

    #[test]
    fn gateway_ip_boundaries_are_refused_strictly() {
        // /24 usable: network .0, bridge gateway .1, anchor .254,
        // broadcast .255. Only strictly interior addresses are valid.
        for bad in ["10.10.0.0", "10.10.0.1", "10.10.0.254", "10.10.0.255"] {
            let conf = format!(
                "schema = 1\n[network]\nsubnet = 10.10.0.0/24\ngateway_ip = {bad}\ngateway_port = 3128\n"
            );
            let err = parse(conf.as_bytes()).expect_err("boundary refused");
            assert_eq!(err.line, 4, "attributed to gateway_ip line for {bad}");
            assert!(
                err.reason.contains("outside the usable range"),
                "{}",
                err.reason
            );
            assert!(err.offending_line.is_some());
        }
        let ok = b"schema = 1\n[network]\nsubnet = 10.10.0.0/24\ngateway_ip = 10.10.0.2\ngateway_port = 3128\n";
        assert!(parse(ok).is_ok());
    }

    #[test]
    fn bom_prefixed_profile_conf_is_refused_at_line_one() {
        let path = "/profiles/main/profile.conf";
        let cases: &[&[u8]] = &[
            b"\xEF\xBB\xBFschema = 1\n[network]\nsubnet = 10.10.0.0/24\ngateway_ip = 10.10.0.2\ngateway_port = 3128\n",
            b"\xEF\xBB\xBF# comment\nschema = 1\n[network]\nsubnet = 10.10.0.0/24\ngateway_ip = 10.10.0.2\ngateway_port = 3128\n",
            b"\xEF\xBB\xBF\n",
            b"\xEF\xBB\xBF",
        ];
        for bytes in cases {
            let err = parse_profile_conf_bytes(bytes, name("main"), path)
                .expect_err("BOM-prefixed conf must fail closed");
            assert_eq!(err.line, 1);
            assert!(
                err.reason
                    .contains("file starts with a UTF-8 BOM (EF BB BF)"),
                "{}",
                err.reason
            );
            assert!(err.reason.contains("re-save as UTF-8 without BOM"));
            assert!(err.offending_line.is_some());
            assert_eq!(err.path_display, path);
            assert_eq!(err.exit_code(), ExitCode::Usage);
            assert!(err.render().starts_with(&format!("Error: {path}:1: ")));
        }

        // Without a BOM the same content still parses unchanged.
        let clean = b"schema = 1\n[network]\nsubnet = 10.10.0.0/24\ngateway_ip = 10.10.0.2\ngateway_port = 3128\n";
        assert!(parse(clean).is_ok());
    }

    #[test]
    fn future_policy_schema_compatibility_matrix() {
        // A newer schema is refused fail-closed, naming the supported one
        // even when realistic future [policy] directives accompany it.
        for directive in [
            "dns = restricted",
            "private_destinations = deny",
            "gateway_egress = restricted",
        ] {
            let conf = format!(
                "schema = 2\n[network]\nsubnet = 10.10.0.0/24\ngateway_ip = 10.10.0.2\ngateway_port = 3128\n[policy]\n{directive}\n"
            );
            let err = parse(conf.as_bytes()).expect_err("schema = 2 must fail closed");
            assert_eq!(err.line, 1, "schema = 2 line for {directive}: {err:?}");
            assert!(err.reason.contains("schema = 1"), "{}", err.reason);
            assert_eq!(err.exit_code(), ExitCode::Usage);
        }

        // Future [policy] keys are refused as unknown keys within schema 1.
        for (directive, key) in [
            ("dns = restricted", "dns"),
            ("private_destinations = deny", "private_destinations"),
            ("gateway_egress = restricted", "gateway_egress"),
        ] {
            let conf = format!(
                "schema = 1\n[network]\nsubnet = 10.10.0.0/24\ngateway_ip = 10.10.0.2\ngateway_port = 3128\n[policy]\n{directive}\n"
            );
            let err = parse(conf.as_bytes()).expect_err("future [policy] key refused");
            assert_eq!(err.line, 7, "policy line for {key}: {err:?}");
            let needle = format!("unknown key '{key}' in section [policy]");
            assert!(err.reason.contains(&needle), "{}", err.reason);
            assert_eq!(err.exit_code(), ExitCode::Usage);
        }

        // Duplicate keys/sections and unknown sections fail closed.
        let refused: &[(&[u8], usize, &str)] = &[
            (
                b"schema = 1\n[network]\nsubnet = 10.10.0.0/24\nsubnet = 10.10.1.0/24\ngateway_ip = 10.10.0.2\ngateway_port = 3128\n",
                4,
                "duplicate key 'subnet'",
            ),
            (
                b"schema = 1\n[network]\nsubnet = 10.10.0.0/24\ngateway_ip = 10.10.0.2\ngateway_port = 3128\n[gateway]\nread_timeout = 900\nread_timeout = 1800\n",
                8,
                "duplicate key 'read_timeout'",
            ),
            (
                b"schema = 1\n[network]\nsubnet = 10.10.0.0/24\ngateway_ip = 10.10.0.2\ngateway_port = 3128\n[policy]\n[policy]\n",
                7,
                "duplicate section header '[policy]'",
            ),
            (
                b"schema = 1\n[network]\nsubnet = 10.10.0.0/24\ngateway_ip = 10.10.0.2\ngateway_port = 3128\n[dns]\n",
                6,
                "unknown or invalid section header '[dns]'",
            ),
        ];
        for (bytes, line, needle) in refused {
            let err = parse(bytes).expect_err("must fail closed");
            assert_eq!(err.line, *line, "line for {needle}: {err:?}");
            assert!(
                err.reason.contains(needle),
                "expected {needle:?} in {:?}",
                err.reason
            );
            assert_eq!(err.exit_code(), ExitCode::Usage);
        }

        // Omitted optional sections ([gateway], [policy]) are accepted.
        let minimal =
            b"schema = 1\n[network]\nsubnet = 10.10.0.0/24\ngateway_ip = 10.10.0.2\ngateway_port = 3128\n";
        let parsed = parse(minimal).expect("minimal schema v1 profile.conf");
        assert_eq!(parsed.read_timeout_secs, DEFAULT_READ_TIMEOUT_SECS);
        assert_eq!(parsed.gateway_port.value(), 3128);
    }
}
