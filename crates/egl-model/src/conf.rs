//! Byte-safe `<profile>.conf` parser, confdir aggregator check, and
//! byte-preserving surgical editor (EGL-677 P1/D1).
//!
//! Bash-parity sources (frozen at `v0.13.0`):
//! - Conf errors — `config_error` (`egresslock:3789-3800`): every conf
//!   failure is `ErrorClass::Usage` (`ExitCode::Usage = 2`) rendered as
//!   `Error: <conf>:<line>: <reason>` plus an optional
//!   `  offending line: <raw>` and `  fix: <text>` lines.
//! - Line scanning — `load_config` (`egresslock:4107-4161`): the `#`
//!   comment is stripped on `&[u8]` **before** any UTF-8 conversion, so
//!   comment bytes containing embedded NULs (`# metadata\0tail`,
//!   `tests/test-engine.sh:19807`) parse as empty active text, whereas
//!   active directive tokens containing `b'\0'` or non-UTF-8 bytes
//!   fail closed at that line (D1 — Bash `read` silently dropped NULs;
//!   the Rust engine refuses what it cannot represent exactly).
//! - Directives — `profile` (`cfg_profile`, `:3904`, one block per file
//!   EGL-323), `gateway` (`cfg_gateway`, `:4040`, mandatory at block
//!   close EGL-366, strictly inside `(first_usable, last_usable)`
//!   `:4050-4051`, `<profile>-allowlist` EGL-381), `rule` (`cfg_rule`,
//!   `:3978`, retired `gateway-only` EGL-585, `${` refusal EGL-454,
//!   canonical ports R-EGL-310-16), `read-timeout` (`cfg_read_timeout`,
//!   `:4092`, EGL-116), retired `creds` (ARC-11-D4 `:3964`) and
//!   `no-proxy` (EGL-367-D3 `:4081`).
//! - Aggregate — cross-file duplicate profile check (ARC-37-D3,
//!   `:3941-3942`) and the basename/profile match
//!   (`conf_require_basename`, `:11645`).
//! - Surgical editor — `conf_line_is_allow_host` (`:10523-10541`,
//!   `#`-stripped, `:0443` == `:443`), `conf_insert_allow_host`
//!   (`:10560`, ARC-38-D3 validate-before-commit) and
//!   `conf_delete_allow_host` (`:10623`, R-EGL-397-5 F3/F4
//!   line-address filter). The editors work on raw `&[u8]` line spans
//!   so embedded NULs, inline comments, and an unterminated final line
//!   survive untouched — the EGL-476 byte-preservation contract on both
//!   insert and delete.

use std::str::FromStr;

use crate::net::{Port, ProfileSubnet, StrictIpv4, SubnetError};
use crate::policy::{
    DirectHost, DirectRule, GatewayConfig, ProfileConfig, ProfileName, ProfileNameError,
    DEFAULT_READ_TIMEOUT_SECS,
};

/// One parsed `<profile>.conf`: the loaded profile plus the line
/// numbers of retired `rule gateway-only` lines (`egresslock doctor`
/// reports them on demand, EGL-585-D2).
///
/// `profile_line` / `profile_raw_line` keep the opening `profile` line
/// (number + raw bytes without the LF) so
/// [`aggregate_parsed_confs`] can attribute a cross-file duplicate to
/// the exact Bash line, and so later chunks can name the block in
/// operator messages.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct ParsedConf {
    pub profile: ProfileConfig,
    /// Line numbers (1-based) of `rule gateway-only` lines inside the
    /// block — silently ignored on load, reported by `doctor`
    /// (EGL-585).
    pub retired_gateway_only_lines: Vec<usize>,
    /// 1-based line number of the opening `profile` line.
    pub profile_line: usize,
    /// The opening `profile` line's raw bytes (no LF) — the Bash
    /// `offending line:` text for cross-file duplicate errors.
    pub profile_raw_line: String,
}

/// A conf load failure — every class is a usage error
/// (`ExitCode::Usage`, `config_error` parity).
///
/// `render()` reproduces the frozen Bash stderr bytes: one
/// `Error: <conf>:<line>: <reason>` line, then the optional
/// `  offending line: <raw>` line, then one `  fix: <fix>` line per
/// remediation. The basename/profile mismatch is the one standalone
/// error (`conf_require_basename` prints its own `Error:` line with no
/// `<conf>:<line>:` attribution) — it renders bare via the private
/// flag while keeping the pinned public fields.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct ConfParseError {
    /// The conf path as the operator sees it (`Error:` prefix text).
    pub conf_display: String,
    /// 1-based line number; `0` for whole-file errors.
    pub line: usize,
    /// The reason text (Bash-exact).
    pub reason: String,
    /// The raw line (no LF, UTF-8 lossy) when the error is
    /// line-attributed.
    pub offending_line: Option<String>,
    /// `  fix:` remediation lines (Bash-exact, may be multi-line
    /// strings — Bash `printf` renders embedded newlines verbatim).
    pub fixes: Vec<String>,
    /// Private: render without the `<conf>:<line>:` attribution (the
    /// standalone basename mismatch). Always false for errors built by
    /// this module; public-field equality keeps working.
    standalone: bool,
}

impl ConfParseError {
    /// The exact Bash stderr text for this error (no trailing newline;
    /// the emitter owns line framing).
    #[must_use]
    pub fn render(&self) -> String {
        let mut out = if self.standalone {
            format!("Error: {}", self.reason)
        } else {
            format!(
                "Error: {}:{}: {}",
                self.conf_display, self.line, self.reason
            )
        };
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

    /// The exit class of every conf error: usage (rc 2).
    #[must_use]
    pub fn exit_code(self) -> crate::diag::ExitCode {
        crate::diag::ExitCode::Usage
    }

    /// The standalone `conf_require_basename` mismatch
    /// (`egresslock:11645`, byte-exact) — public constructor for the
    /// CLI's aggregate path, which must run the cross-file duplicate
    /// check (the frozen loader fires it during the second file's
    /// load, `egresslock:3941-3942`) BEFORE the per-file basename
    /// rule, in that exact order.
    #[must_use]
    pub fn basename_mismatch(conf_display: &str, profile_name: &str) -> Self {
        Self {
            conf_display: String::new(),
            line: 0,
            reason: format!(
                "config name/profile mismatch: '{conf_display}' defines profile '{profile_name}' but the file must be named '{profile_name}.conf' (one profile per file; basename = profile)"
            ),
            offending_line: None,
            fixes: Vec::new(),
            standalone: true,
        }
    }
}

impl std::fmt::Display for ConfParseError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.render())
    }
}

impl std::error::Error for ConfParseError {}

/// Build a line-attributed `config_error`.
fn err_at(
    conf_display: &str,
    line: usize,
    reason: String,
    raw_no_lf: Option<&[u8]>,
) -> ConfParseError {
    ConfParseError {
        conf_display: conf_display.to_owned(),
        line,
        reason,
        offending_line: raw_no_lf.map(|b| String::from_utf8_lossy(b).into_owned()),
        fixes: Vec::new(),
        standalone: false,
    }
}

/// Build a line-attributed `config_error` with `fix:` lines.
fn err_at_fixes(
    conf_display: &str,
    line: usize,
    reason: String,
    raw_no_lf: Option<&[u8]>,
    fixes: Vec<String>,
) -> ConfParseError {
    let mut e = err_at(conf_display, line, reason, raw_no_lf);
    e.fixes = fixes;
    e
}

/// The failing outcome of a surgical conf edit (D1).
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum ConfEditError {
    /// The named profile block does not exist in the conf (insert
    /// only; the Bash delete reports not-present instead,
    /// `egresslock:10685`).
    ProfileBlockNotFound {
        conf_display: String,
        profile: String,
    },
    /// The inserted rule would make the conf invalid (ARC-38-D3:
    /// the candidate buffer is validated with
    /// [`parse_conf_bytes`] before it is ever returned; the frozen
    /// Bash refused the same way, `egresslock:10603`).
    InsertInvalidResultingConf(ConfParseError),
    /// The removal would make the conf invalid (ARC-38-D3,
    /// `egresslock:10701`).
    DeleteInvalidResultingConf(ConfParseError),
}

impl std::fmt::Display for ConfEditError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::ProfileBlockNotFound {
                conf_display,
                profile,
            } => write!(
                f,
                "internal: profile block '{profile}' not found in {conf_display}"
            ),
            Self::InsertInvalidResultingConf(_) => {
                f.write_str("direct rule would produce an invalid config; nothing written")
            }
            Self::DeleteInvalidResultingConf(_) => {
                f.write_str("direct-rule removal would produce an invalid config; nothing written")
            }
        }
    }
}

impl std::error::Error for ConfEditError {}

/// Parse one `<profile>.conf` from raw bytes — zero I/O, zero
/// reserialization (`load_config` parity, `egresslock:4107-4161`).
///
/// * `conf_display` / `conf_dir_display` feed the error text exactly
///   like Bash's `ENGINE_CONF_NAME` and the loader's resolved `dir`.
/// * `expected_basename` — `Some(base)` checks the
///   `conf_require_basename` rule (`:11645`): the file's basename
///   (minus `.conf`) must equal the profile it defines. `None` skips
///   it (the surgical editors validate candidates the same way Bash's
///   plain `load_config "$tmp"` did).
/// * `ensure_scope_prefix` splices into the EGL-366 remediation line
///   where Bash printed `$(ensure_scope_prefix)`. It is display-only
///   text; the pure model never reads the process environment
///   (`egl-model` module contract).
///
/// The `#` comment is stripped on `&[u8]` before UTF-8 conversion
/// (D1): comment bytes with embedded NULs are ignored safely, while
/// active text containing a NUL or non-UTF-8 bytes fails closed at
/// that line — Bash `read` silently dropped NULs; the engine refuses
/// what it cannot represent exactly.
///
/// # Errors
/// A [`ConfParseError`] with Bash-exact `render()` text; every class
/// exits `Usage` (rc 2).
pub fn parse_conf_bytes(
    bytes: &[u8],
    conf_display: &str,
    conf_dir_display: &str,
    expected_basename: Option<&str>,
    ensure_scope_prefix: &str,
) -> Result<ParsedConf, ConfParseError> {
    // The one open profile block (EGL-323: a second `profile` line
    // fails closed, so at most one block is ever open).
    let mut open: Option<OpenBlock> = None;

    for (n, no_lf) in lines_no_lf(bytes) {
        // Strip from the first `#` on the raw bytes (D1), then trim
        // ASCII whitespace (`cfg_trim`).
        let active = no_lf.split(|&b| b == b'#').next().unwrap_or(no_lf);
        let view_bytes = cfg_trim(active);
        if view_bytes.is_empty() {
            continue;
        }
        // Fail closed on active text the engine cannot represent
        // exactly (NUL bytes / non-UTF-8). Bash `read` dropped NULs;
        // this is a deliberate fail-closed tightening (D1).
        let view = match std::str::from_utf8(view_bytes) {
            Ok(s) if !s.contains('\0') => s,
            Ok(_) | Err(_) => {
                return Err(err_at(
                    conf_display,
                    n,
                    "conf line's active text contains a NUL byte or is not valid UTF-8".to_owned(),
                    Some(no_lf),
                ));
            }
        };

        if is_no_proxy_line(view) {
            // EGL-367-D3: retired, hard error — inside or outside a
            // block, bare or valued.
            return Err(err_at_fixes(
                conf_display,
                n,
                "the 'no-proxy' directive was removed: NO_PROXY is now derived from the profile's direct pins (localhost,127.0.0.1 plus its IPv4 direct pins). egresslock never wrote this line, so it cannot have arrived from an upgrade".to_owned(),
                Some(no_lf),
                vec![
                    "delete this line — there is nothing to replace: proxy-env emits NO_PROXY automatically".to_owned(),
                    "for HTTP(S) by name, put the destination on the profile's Squid allowlist: egresslock allow PROFILE HOST[:PORT]".to_owned(),
                    "non-HTTP clients (ssh, git-over-SSH, rsync) ignore proxy env and need no NO_PROXY entry".to_owned(),
                ],
            ));
        }

        if let Some(_rest) = view.strip_prefix("profile ") {
            let block = parse_profile_directive(conf_display, n, no_lf, view, &open)?;
            open = Some(block);
        } else if view.starts_with("creds ") {
            // ARC-11-D4: dedicated retired error, never a generic
            // unknown directive.
            return Err(err_at(
                conf_display,
                n,
                "the 'creds' directive was removed; update this config — delete the line, credential injection is the consumer's decision. If this file is a deployed copy, re-run your deployment script (e.g. copy_files.sh) instead of editing".to_owned(),
                Some(no_lf),
            ));
        } else if let Some(rest) = view.strip_prefix("rule ") {
            parse_rule_directive(conf_display, n, no_lf, view, rest, open.as_mut())?;
        } else if let Some(_rest) = view.strip_prefix("gateway ") {
            parse_gateway_directive(
                conf_display,
                n,
                no_lf,
                view,
                conf_dir_display,
                open.as_mut(),
            )?;
        } else if let Some(_rest) = view.strip_prefix("read-timeout ") {
            parse_read_timeout_directive(conf_display, n, no_lf, view, open.as_mut())?;
        } else {
            return Err(err_at(
                conf_display,
                n,
                "unknown directive".to_owned(),
                Some(no_lf),
            ));
        }
    }

    // Block close (EOF): EGL-366-D3 mandatory gateway, EGL-116 default
    // read timeout.
    let block = match open.take() {
        Some(block) => block,
        // EGL-323-era whole-file error, attributed to line 0 exactly
        // like `config_error 0 "config defines no profiles"`.
        None => {
            return Err(err_at(
                conf_display,
                0,
                "config defines no profiles".to_owned(),
                None,
            ));
        }
    };
    if !block.has_gw {
        let second_usable = StrictIpv4::from_bits(block.subnet.network().bits() + 2);
        let name = block.name.as_str();
        let dir = if conf_dir_display.is_empty() {
            "."
        } else {
            conf_dir_display
        };
        return Err(ConfParseError {
            conf_display: conf_display.to_owned(),
            // EGL-366-D3/R-008-1: attributed to the OPENING profile
            // line, never to the EOF cursor.
            line: block.block_line,
            reason: format!(
                "profile '{name}' has no 'gateway' directive; every profile needs a gateway (a direct-only profile is not a supported mode)."
            ),
            offending_line: Some(block.block_raw.clone()),
            fixes: vec![
                format!(
                    "add a gateway line to this conf, e.g.: gateway {second_usable} 3128 {name}-allowlist\n       ({second_usable} is an example address — any unused address strictly between the bridge gateway (first usable) and the anchor (last usable) works; 'egresslock init' uses the subnet's second usable one on a fresh profile)"
                ),
                format!(
                    "create {dir}/{name}-allowlist next to this conf (a new empty 0600 file allows no proxied destinations; if it already exists, review its entries first), then run {ensure_scope_prefix}egresslock ensure {name}"
                ),
            ],
            standalone: false,
        });
    }
    let parsed = ParsedConf {
        profile: ProfileConfig {
            name: block.name,
            subnet: block.subnet,
            gateway: block.gateway.expect("has_gw implies gateway"),
            read_timeout_secs: block.read_timeout.unwrap_or(DEFAULT_READ_TIMEOUT_SECS),
            direct_rules: block.rules,
        },
        retired_gateway_only_lines: block.retired,
        profile_line: block.block_line,
        profile_raw_line: block.block_raw,
    };
    // `conf_require_basename` parity (`:11645`) — a standalone usage
    // error printed after a successful load.
    if let Some(base) = expected_basename {
        if base != parsed.profile.name.as_str() {
            return Err(ConfParseError {
                conf_display: String::new(),
                line: 0,
                reason: format!(
                    "config name/profile mismatch: '{conf_display}' defines profile '{}' but the file must be named '{0}.conf' (one profile per file; basename = profile)",
                    parsed.profile.name.as_str()
                ),
                offending_line: None,
                fixes: Vec::new(),
                standalone: true,
            });
        }
    }
    Ok(parsed)
}

/// The loader's one open `profile` block (`EGL-181-D2` aggregator
/// state, collapsed into a value type).
struct OpenBlock {
    name: ProfileName,
    subnet: ProfileSubnet,
    block_line: usize,
    block_raw: String,
    has_gw: bool,
    gateway: Option<GatewayConfig>,
    read_timeout: Option<u32>,
    rules: Vec<DirectRule>,
    retired: Vec<usize>,
}

/// `no-proxy` bare or followed by whitespace (`no-proxy[[:space:]]*`).
fn is_no_proxy_line(view: &str) -> bool {
    if view == "no-proxy" {
        return true;
    }
    view.len() > "no-proxy".len()
        && view.starts_with("no-proxy")
        && is_cfg_space(view.as_bytes()["no-proxy".len()])
}

/// POSIX `[[:space:]]` for the conf grammar — the exact set Bash's
/// regexes and default `IFS` accept. Rust's `is_ascii_whitespace`
/// omits vertical tab (`0x0b`), which `[[:space:]]` includes.
fn is_cfg_space(b: u8) -> bool {
    matches!(b, b' ' | b'\t' | b'\x0b' | b'\x0c' | b'\r' | b'\n')
}

/// Trim POSIX whitespace from both ends of a raw conf line (`cfg_trim`
/// parity, `egresslock:3894`).
fn cfg_trim(bytes: &[u8]) -> &[u8] {
    let start = bytes
        .iter()
        .position(|b| !is_cfg_space(*b))
        .unwrap_or(bytes.len());
    let end = bytes
        .iter()
        .rposition(|b| !is_cfg_space(*b))
        .map_or(start, |p| p + 1);
    &bytes[start..end]
}

/// Trim POSIX whitespace from the start (`^[[:space:]]*` parity).
fn cfg_trim_start(bytes: &[u8]) -> &[u8] {
    let start = bytes
        .iter()
        .position(|b| !is_cfg_space(*b))
        .unwrap_or(bytes.len());
    &bytes[start..]
}

/// Split into 1-based `(line_no, line_bytes_without_lf)` — an empty
/// input yields no lines and a trailing empty segment after the final
/// LF is never a line (`while IFS= read -r raw || [[ -n "$raw" ]]`
/// parity).
fn lines_no_lf(bytes: &[u8]) -> impl Iterator<Item = (usize, &[u8])> {
    bytes
        .split_inclusive(|&b| b == b'\n')
        .enumerate()
        .map(|(i, span)| {
            let no_lf = span.strip_suffix(b"\n").unwrap_or(span);
            (i + 1, no_lf)
        })
}

/// Whitespace-split fields of a trimmed directive line (`read -r`
/// parity: any POSIX-whitespace run is one separator, including
/// vertical tab).
fn fields(view: &str) -> Vec<&str> {
    view.split(|c: char| c.is_ascii() && is_cfg_space(c as u8))
        .filter(|field| !field.is_empty())
        .collect()
}

/// The `profile <name> <subnet>` arm (`cfg_profile`, `:3904`).
fn parse_profile_directive(
    conf_display: &str,
    n: usize,
    no_lf: &[u8],
    view: &str,
    open: &Option<OpenBlock>,
) -> Result<OpenBlock, ConfParseError> {
    // EGL-323: one profile block per file.
    if let Some(prev) = open {
        return Err(err_at(
            conf_display,
            n,
            format!(
                "one profile per conf file: '{}' is already defined at line {}; put each profile in its own conf file",
                prev.name, prev.block_line
            ),
            Some(no_lf),
        ));
    }
    let f = fields(view);
    let name_tok = f.get(1).copied().unwrap_or("");
    let subnet_tok = f.get(2).copied().unwrap_or("");
    if f.len() > 3 {
        return Err(err_at(
            conf_display,
            n,
            "unexpected trailing text after subnet".to_owned(),
            Some(no_lf),
        ));
    }
    // ARC-59-D1 grammar + EGL-380/EGL-573 reservations, each with the
    // conf arm's exact wording.
    let name = match ProfileName::from_str(name_tok) {
        Ok(name) => name,
        Err(ProfileNameError::Reserved) => {
            let reason = if name_tok == "all" {
                "profile name 'all' is reserved (the word is used by 'egresslock teardown all'); rename this profile and its conf file"
            } else {
                "profile name 'v6deny' is reserved (the name derives the shared IPv6-deny chain 'p_v6deny'); rename this profile and its conf file"
            };
            return Err(err_at(conf_display, n, reason.to_owned(), Some(no_lf)));
        }
        Err(ProfileNameError::Syntax) => {
            return Err(err_at(
                conf_display,
                n,
                format!(
                    "invalid profile name '{name_tok}' (expected [a-z0-9][a-z0-9-]*, must not start with '-')"
                ),
                Some(no_lf),
            ));
        }
    };
    // ARC-11-D3: prefix 8..=29, canonical network address — the
    // 3-way `cidr_parse` error wording.
    let subnet = match ProfileSubnet::from_str(subnet_tok) {
        Ok(subnet) => subnet,
        Err(SubnetError::PrefixRange) => {
            return Err(err_at(
                conf_display,
                n,
                format!("invalid subnet '{subnet_tok}' (prefix length must be between 8 and 29)"),
                Some(no_lf),
            ));
        }
        Err(SubnetError::HostBitsSet) => {
            return Err(err_at(
                conf_display,
                n,
                format!(
                    "invalid subnet '{subnet_tok}' (not the canonical network address; host bits must be zero)"
                ),
                Some(no_lf),
            ));
        }
        Err(SubnetError::Syntax) => {
            return Err(err_at(
                conf_display,
                n,
                format!("invalid subnet '{subnet_tok}' (expected IPv4 CIDR like 192.0.2.0/24)"),
                Some(no_lf),
            ));
        }
    };
    Ok(OpenBlock {
        name,
        subnet,
        block_line: n,
        block_raw: String::from_utf8_lossy(no_lf).into_owned(),
        has_gw: false,
        gateway: None,
        read_timeout: None,
        rules: Vec::new(),
        retired: Vec::new(),
    })
}

/// The `rule <kind>` arm (`cfg_rule`, `:3978`).
fn parse_rule_directive(
    conf_display: &str,
    n: usize,
    no_lf: &[u8],
    view: &str,
    rest: &str,
    open: Option<&mut OpenBlock>,
) -> Result<(), ConfParseError> {
    let block = match open {
        Some(block) => block,
        None => {
            return Err(err_at(
                conf_display,
                n,
                "'rule' outside a profile block".to_owned(),
                Some(no_lf),
            ));
        }
    };
    // Only the exact token retires (EGL-585); `rule  gateway-only`
    // (extra leading space) and `rule gateway-only <extra>` stay
    // unknown-rule errors, exactly like the Bash prefix strip.
    if rest == "gateway-only" {
        block.retired.push(n);
        return Ok(());
    }
    if !rest.starts_with("allow-host ") {
        return Err(err_at(
            conf_display,
            n,
            format!("unknown rule kind '{rest}' (expected allow-host HOST:PORT)"),
            Some(no_lf),
        ));
    }
    // `read -r _ _ host rest <<<"$line"`: the third field is the
    // HOST:PORT token; a fourth field is trailing text.
    let f = fields(view);
    let host_tok = f.get(2).copied().unwrap_or("");
    if f.len() > 3 {
        return Err(err_at(
            conf_display,
            n,
            "unexpected trailing text".to_owned(),
            Some(no_lf),
        ));
    }
    // EGL-454-D2: host fields are literals — checked on the combined
    // HOST:PORT token, before the colon split, exactly like
    // `cfg_host_literal`.
    if host_tok.contains("${") {
        return Err(err_at_fixes(
            conf_display,
            n,
            "env-var interpolation is not supported".to_owned(),
            Some(no_lf),
            vec!["write the host as a literal name (no ${VAR}); generate site-specific confs outside egresslock".to_owned()],
        ));
    }
    let Some((host_part, port_tok)) = host_tok.rsplit_once(':') else {
        return Err(err_at(
            conf_display,
            n,
            "allow-host needs HOST:PORT".to_owned(),
            Some(no_lf),
        ));
    };
    let port = match Port::from_str(port_tok) {
        Ok(port) => port,
        Err(_) => {
            return Err(err_at(
                conf_display,
                n,
                format!("invalid port '{port_tok}' (expected 1-65535)"),
                Some(no_lf),
            ));
        }
    };
    // ARC-59-D1 host grammar (`^\.?[A-Za-z0-9][A-Za-z0-9._-]*$`).
    if !host_grammar_ok(host_part) {
        return Err(err_at(
            conf_display,
            n,
            format!("invalid host name '{host_part}'"),
            Some(no_lf),
        ));
    }
    // EGL-147-D2: trailing dot — reject, do not normalize.
    if host_part.ends_with('.') {
        return Err(err_at(
            conf_display,
            n,
            format!("host '{host_part}' has a trailing dot — entries are bare names"),
            Some(no_lf),
        ));
    }
    // ARC-32-D2: DNS length caps on the dot-stripped host.
    let probe = host_part.strip_prefix('.').unwrap_or(host_part);
    if !dns_len_ok(probe) {
        return Err(err_at(
            conf_display,
            n,
            format!(
                "host '{host_part}' exceeds DNS length limits (host <= 253 bytes, labels <= 63)"
            ),
            Some(no_lf),
        ));
    }
    // Strict IPv4 first, then the domain grammar (`DirectHost`
    // order); every check above already passed, so this cannot
    // classify differently than the frozen arm.
    let host = match DirectHost::from_str(host_part) {
        Ok(host) => host,
        Err(_) => {
            return Err(err_at(
                conf_display,
                n,
                format!("invalid host name '{host_part}'"),
                Some(no_lf),
            ));
        }
    };
    // Ordered, repeatable (the engine deduplicates at compile time).
    block.rules.push(DirectRule { host, port });
    Ok(())
}

/// The `gateway <ip> <port> <path>` arm (`cfg_gateway`, `:4040`).
fn parse_gateway_directive(
    conf_display: &str,
    n: usize,
    no_lf: &[u8],
    view: &str,
    conf_dir_display: &str,
    open: Option<&mut OpenBlock>,
) -> Result<(), ConfParseError> {
    let block = match open {
        Some(block) => block,
        None => {
            return Err(err_at(
                conf_display,
                n,
                "'gateway' outside a profile block".to_owned(),
                Some(no_lf),
            ));
        }
    };
    if block.has_gw {
        return Err(err_at(
            conf_display,
            n,
            format!("duplicate 'gateway' directive in profile '{}'", block.name),
            Some(no_lf),
        ));
    }
    let f = fields(view);
    let ip_tok = f.get(1).copied().unwrap_or("");
    let port_tok = f.get(2).copied().unwrap_or("");
    let path_tok = f.get(3).copied().unwrap_or("");
    if f.len() > 4 {
        return Err(err_at(
            conf_display,
            n,
            "unexpected trailing text".to_owned(),
            Some(no_lf),
        ));
    }
    let ip = match StrictIpv4::from_str(ip_tok) {
        Ok(ip) => ip,
        Err(_) => {
            return Err(err_at(
                conf_display,
                n,
                format!("invalid gateway IP '{ip_tok}'"),
                Some(no_lf),
            ));
        }
    };
    // Strictly between the bridge gateway (first usable) and the
    // anchor (last usable) — network, broadcast, and both derived
    // addresses are refused (`:4050-4051`).
    let first = block.subnet.bridge_gateway().bits();
    let last = block.subnet.anchor_ip().bits();
    if ip.bits() <= first || ip.bits() >= last {
        return Err(err_at(
            conf_display,
            n,
            format!(
                "gateway IP '{ip}' is outside the usable range of profile subnet '{}' (must not be the network address, the bridge gateway, or the anchor address)",
                block.subnet
            ),
            Some(no_lf),
        ));
    }
    let port = match Port::from_str(port_tok) {
        Ok(port) => port,
        Err(_) => {
            return Err(err_at(
                conf_display,
                n,
                format!("invalid gateway port '{port_tok}' (expected 1-65535)"),
                Some(no_lf),
            ));
        }
    };
    // EGL-381-D2: the allowlist is the conf's co-located sibling,
    // named exactly `<profile>-allowlist` — IP and port checks stay
    // first (D2 pin).
    let expected = format!("{}-allowlist", block.name);
    if path_tok != expected {
        return Err(err_at_fixes(
            conf_display,
            n,
            format!(
                "invalid gateway allowlist '{path_tok}' (expected '{expected}', the file next to this conf)"
            ),
            Some(no_lf),
            vec![
                format!("name the allowlist '{expected}' (the file next to this conf)"),
                format!(
                    "before changing the line, compare '{conf_dir_display}/{expected}' with the named file: copy the entries you intend into '{expected}' (mode 0600) and merge into an existing file, never overwrite it blindly"
                ),
                "if the named file belongs to another profile, sits outside this confdir, or is still used by another conf, keep it in place and copy its entries — do not move a shared or externally owned file".to_owned(),
            ],
        ));
    }
    block.gateway = Some(GatewayConfig {
        ip,
        port,
        allowlist_filename: path_tok.to_owned(),
    });
    block.has_gw = true;
    Ok(())
}

/// The `read-timeout <seconds>` arm (`cfg_read_timeout`, `:4092`).
fn parse_read_timeout_directive(
    conf_display: &str,
    n: usize,
    no_lf: &[u8],
    view: &str,
    open: Option<&mut OpenBlock>,
) -> Result<(), ConfParseError> {
    let block = match open {
        Some(block) => block,
        None => {
            return Err(err_at(
                conf_display,
                n,
                "'read-timeout' outside a profile block".to_owned(),
                Some(no_lf),
            ));
        }
    };
    if block.read_timeout.is_some() {
        return Err(err_at(
            conf_display,
            n,
            format!(
                "duplicate 'read-timeout' directive in profile '{}'",
                block.name
            ),
            Some(no_lf),
        ));
    }
    let f = fields(view);
    let val_tok = f.get(1).copied().unwrap_or("");
    if f.len() > 2 {
        return Err(err_at(
            conf_display,
            n,
            "unexpected trailing text after read-timeout".to_owned(),
            Some(no_lf),
        ));
    }
    // EGL-116-D1: `^[1-9][0-9]*$`, u32 — no suffixes, no leading
    // zeros (R-011-1 octal discipline).
    let valid = !val_tok.is_empty()
        && val_tok.as_bytes()[0].is_ascii_digit()
        && val_tok.as_bytes()[0] != b'0'
        && val_tok.bytes().all(|b| b.is_ascii_digit())
        && u32::from_str(val_tok).is_ok();
    if !valid {
        return Err(err_at(
            conf_display,
            n,
            format!("invalid read-timeout '{val_tok}' (expected a positive integer of seconds, >= 1; no suffixes)"),
            Some(no_lf),
        ));
    }
    block.read_timeout = Some(u32::from_str(val_tok).expect("shape checked above"));
    Ok(())
}

/// `^\.?[A-Za-z0-9][A-Za-z0-9._-]*$` — the conf `allow-host` host
/// grammar (ARC-59-D1; identical to [`crate::policy::DomainPattern`]'s
/// charset, checked here first so the Bash-exact `$val` wording wins).
fn host_grammar_ok(s: &str) -> bool {
    let b = s.as_bytes();
    let body: &[u8] = if b.first() == Some(&b'.') { &b[1..] } else { b };
    match body.first() {
        Some(c) if c.is_ascii_alphanumeric() => {}
        _ => return false,
    }
    body[1..]
        .iter()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'.' | b'_' | b'-'))
}

/// `arc32_dns_len_ok` parity (`:9598`): host <= 253 bytes, every
/// dot-separated label 1..=63.
fn dns_len_ok(probe: &str) -> bool {
    probe.len() <= 253
        && probe
            .split('.')
            .all(|label| (1..=63).contains(&label.len()))
}

/// Aggregate already-parsed confs (ARC-37-D3): a profile name may be
/// defined in one conf file only — the second file's load fails with
/// the current file's prefix and names the earlier one, exactly like
/// the in-loader check (`egresslock:3941-3942`).
///
/// # Errors
/// A [`ConfParseError`] attributed to the later file's
/// `profile` line with its raw offending line.
pub fn aggregate_parsed_confs(
    confs: Vec<(String, ParsedConf)>,
) -> Result<Vec<ParsedConf>, ConfParseError> {
    let mut out = Vec::with_capacity(confs.len());
    let mut seen: Vec<(String, String)> = Vec::with_capacity(confs.len());
    for (display, parsed) in confs {
        let name = parsed.profile.name.as_str().to_owned();
        if let Some((_, earlier)) = seen.iter().find(|(n, _)| *n == name) {
            return Err(ConfParseError {
                conf_display: display,
                line: parsed.profile_line,
                reason: format!(
                    "duplicate profile name '{name}' across configs (also in '{earlier}')"
                ),
                offending_line: Some(parsed.profile_raw_line.clone()),
                fixes: Vec::new(),
                standalone: false,
            });
        }
        seen.push((name, display));
        out.push(parsed);
    }
    Ok(out)
}

/// Does this raw conf line (no LF) spell the given `allow-host` rule?
/// (`conf_line_is_allow_host` + `conf_line_parsed` parity,
/// `egresslock:10506-10541`.)
///
/// The `#`-stripped, whitespace-trimmed view must match
/// `rule <ws+> allow-host <ws+> <host>:<port_digits>` where the host
/// equals `target.host` byte-for-byte and the port digits parse to
/// `target.port` — so the established `:0443` spelling counts as
/// `:443`, while a fully commented-out line parses to empty and never
/// matches.
#[must_use]
pub fn conf_line_matches_direct_rule(raw_line_no_lf: &[u8], target: &DirectRule) -> bool {
    let active = raw_line_no_lf
        .split(|&b| b == b'#')
        .next()
        .unwrap_or(raw_line_no_lf);
    let view = cfg_trim(active);
    // `rule <ws+> allow-host <ws+> <host>:<port>` — exactly three
    // whitespace-separated tokens.
    let mut toks = view.split(|&b| is_cfg_space(b)).filter(|t| !t.is_empty());
    if toks.next() != Some(b"rule".as_slice()) {
        return false;
    }
    if toks.next() != Some(b"allow-host".as_slice()) {
        return false;
    }
    let Some(hp) = toks.next() else {
        return false;
    };
    if toks.next().is_some() {
        return false;
    }
    // Split at the last colon: host part, port digits.
    let Some(pos) = hp.iter().rposition(|&b| b == b':') else {
        return false;
    };
    let host = &hp[..pos];
    let port_digits = &hp[pos + 1..];
    // Byte-for-byte host identity (never a normalized comparison).
    if host != target.host.to_string().as_bytes() {
        return false;
    }
    match Port::from_str(std::str::from_utf8(port_digits).unwrap_or("")) {
        Ok(p) => p == target.port,
        Err(_) => false,
    }
}

/// The raw `profile <name> ...` header of a block, if this line is
/// one (`^[[:space:]]*profile[[:space:]]+([a-z0-9][a-z0-9-]*)[[:space:]]+`
/// parity — note: applied to the RAW bytes, never `#`-stripped, so a
/// commented-out header never opens or closes a block).
fn profile_header_name(raw_line_no_lf: &[u8]) -> Option<&[u8]> {
    let rest = cfg_trim_start(raw_line_no_lf);
    let rest = rest.strip_prefix(b"profile")?;
    // `[[:space:]]+` between the keyword and the name.
    if rest.is_empty() || !is_cfg_space(rest[0]) {
        return None;
    }
    let after_ws = cfg_trim_start(rest);
    // `([a-z0-9][a-z0-9-]*)` — a leading `-` (flag-like token) or an
    // uppercase name is not a header, exactly like the Bash regex.
    let first = *after_ws.first()?;
    if !(first.is_ascii_lowercase() || first.is_ascii_digit()) {
        return None;
    }
    let name_len = after_ws
        .iter()
        .position(|b| !(b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'-'))
        .unwrap_or(after_ws.len());
    // The trailing `[[:space:]]+` is part of the pattern: a header
    // always has whitespace after the name.
    match after_ws.get(name_len) {
        Some(&b) if is_cfg_space(b) => Some(&after_ws[..name_len]),
        _ => None,
    }
}

/// Does the named profile's block already contain this rule?
/// (`conf_insert_allow_host`'s presence scan, `egresslock:10570`.)
#[must_use]
pub fn has_direct_rule(conf_bytes: &[u8], profile: &ProfileName, target: &DirectRule) -> bool {
    let mut in_block = false;
    for (_, no_lf) in lines_no_lf(conf_bytes) {
        match profile_header_name(no_lf) {
            Some(name) => in_block = name == profile.as_str().as_bytes(),
            None => {
                if in_block && conf_line_matches_direct_rule(no_lf, target) {
                    return true;
                }
            }
        }
    }
    false
}

/// The insert result (D1): either the rewritten bytes or the untouched
/// no-op.
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum ConfInsertOutcome {
    /// The new conf bytes — validated by [`parse_conf_bytes`] before
    /// being returned (ARC-38-D3).
    Inserted(Vec<u8>),
    /// A matching line already exists in the block; nothing was
    /// modified.
    AlreadyPresent,
}

/// The delete result (D1).
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum ConfDeleteOutcome {
    /// The new conf bytes with every matching line span omitted,
    /// validated by [`parse_conf_bytes`] before being returned
    /// (ARC-38-D3).
    Deleted(Vec<u8>),
    /// No line in the block matched; nothing was modified.
    NotPresent,
}

/// The rendered insert line: `    rule allow-host <host>:<canon_port>\n`
/// (`egresslock:10562`, the `exp.l2` contract,
/// `tests/test-engine.sh:19684`).
fn inserted_rule_line(rule: &DirectRule) -> Vec<u8> {
    format!("    rule allow-host {}:{}\n", rule.host, rule.port).into_bytes()
}

/// Splice the rule line at the current end of `out`, healing an
/// unterminated previous line first (BUG-002: never glue the rule
/// onto the last line's bytes).
fn splice_rule_line(out: &mut Vec<u8>, rule_line: &[u8]) {
    if !out.is_empty() && *out.last().expect("checked non-empty") != b'\n' {
        out.push(b'\n');
    }
    out.extend_from_slice(rule_line);
}

/// Insert one `rule allow-host <host>:<port>` line as the LAST line
/// of the named profile's block — byte-preserving (D1, closes
/// EGL-476 on the insert side).
///
/// Every raw line span (embedded NULs, inline comments, an
/// unterminated final line) is copied verbatim; the new rule line is
/// spliced at the end of the target block, and the candidate buffer
/// is validated with [`parse_conf_bytes`] before it is returned
/// (ARC-38-D3 fail closed). Returns
/// [`ConfInsertOutcome::AlreadyPresent`] — without touching a single
/// byte — when any line in the block already spells the rule
/// (`:0443` == `:443`).
///
/// # Errors
/// [`ConfEditError::ProfileBlockNotFound`] when the conf has no block
/// for the profile, or `InsertInvalidResultingConf` when the candidate
/// fails validation.
pub fn insert_direct_rule(
    conf_bytes: &[u8],
    conf_display: &str,
    conf_dir_display: &str,
    profile: &ProfileName,
    rule: &DirectRule,
) -> Result<ConfInsertOutcome, ConfEditError> {
    let rule_line = inserted_rule_line(rule);
    let mut out: Vec<u8> = Vec::with_capacity(conf_bytes.len() + rule_line.len());
    let mut in_block = false;
    let mut found_block = false;
    let mut present = false;
    for span in conf_bytes.split_inclusive(|&b| b == b'\n') {
        let no_lf = span.strip_suffix(b"\n").unwrap_or(span);
        match profile_header_name(no_lf) {
            Some(name) => {
                // Block transition: the target block ends where the
                // next header begins.
                if in_block && found_block && !present {
                    splice_rule_line(&mut out, &rule_line);
                }
                in_block = name == profile.as_str().as_bytes();
                if in_block {
                    found_block = true;
                }
            }
            None => {
                if in_block && conf_line_matches_direct_rule(no_lf, rule) {
                    present = true;
                }
            }
        }
        // The raw span is copied verbatim — LF and embedded bytes
        // (NULs) included.
        out.extend_from_slice(span);
    }
    // EOF closes the last open block.
    if in_block && found_block && !present {
        splice_rule_line(&mut out, &rule_line);
    }
    if present {
        return Ok(ConfInsertOutcome::AlreadyPresent);
    }
    if !found_block {
        return Err(ConfEditError::ProfileBlockNotFound {
            conf_display: conf_display.to_owned(),
            profile: profile.as_str().to_owned(),
        });
    }
    match parse_conf_bytes(&out, conf_display, conf_dir_display, None, "") {
        Ok(_) => Ok(ConfInsertOutcome::Inserted(out)),
        Err(e) => Err(ConfEditError::InsertInvalidResultingConf(e)),
    }
}

/// Delete every line in the named profile's block that spells the
/// target rule — a line-address byte filter, not a reserialization
/// (R-EGL-397-5 F3, closes EGL-476 on the delete side).
///
/// Every OTHER line span — embedded NULs and an unterminated final
/// line included — is copied byte-for-byte; only the matched spans
/// (their trailing LF included) are omitted. Returns
/// [`ConfDeleteOutcome::NotPresent`] when nothing matched. The
/// candidate is validated with [`parse_conf_bytes`] before it is
/// returned (ARC-38-D3).
///
/// # Errors
/// `DeleteInvalidResultingConf` when the candidate fails validation.
pub fn delete_direct_rule(
    conf_bytes: &[u8],
    conf_display: &str,
    conf_dir_display: &str,
    profile: &ProfileName,
    target: &DirectRule,
) -> Result<ConfDeleteOutcome, ConfEditError> {
    let mut out: Vec<u8> = Vec::with_capacity(conf_bytes.len());
    let mut in_block = false;
    let mut found = false;
    for span in conf_bytes.split_inclusive(|&b| b == b'\n') {
        let no_lf = span.strip_suffix(b"\n").unwrap_or(span);
        match profile_header_name(no_lf) {
            Some(name) => in_block = name == profile.as_str().as_bytes(),
            None => {
                if in_block && conf_line_matches_direct_rule(no_lf, target) {
                    // Omit the whole matched span (its LF included).
                    found = true;
                    continue;
                }
            }
        }
        out.extend_from_slice(span);
    }
    if !found {
        return Ok(ConfDeleteOutcome::NotPresent);
    }
    match parse_conf_bytes(&out, conf_display, conf_dir_display, None, "") {
        Ok(_) => Ok(ConfDeleteOutcome::Deleted(out)),
        Err(e) => Err(ConfEditError::DeleteInvalidResultingConf(e)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rule(host: &str, port: u16) -> DirectRule {
        DirectRule {
            host: DirectHost::from_str(host).expect("test host"),
            port: Port::try_from(port).expect("test port"),
        }
    }

    fn name(s: &str) -> ProfileName {
        ProfileName::from_str(s).expect("test profile name")
    }

    // The EGL-397 direct-identity fixture (`tests/test-engine.sh:19551`)
    // plus the R-EGL-397-5 F3 NUL tail.
    const FIXTURE: &[u8] = b"profile p397 10.199.140.0/24\n    rule allow-host literal.example.test:21\n    rule allow-host comment.example.test:22 # ssh\n    rule allow-host nospace.example.test:23#tight\n    rule allow-host dup.example.test:24 # first spelling\n    rule allow-host dup.example.test:024\n    # rule allow-host outonly.example.test:25\n    rule allow-host keep.example.test:26 # unrelated neighbor\n    gateway 10.199.140.2 3128 p397-allowlist\n# metadata\0tail";

    fn parse_fixture() -> ParsedConf {
        parse_conf_bytes(FIXTURE, "p397.conf", "/conf.d", None, "").expect("fixture parses")
    }

    #[test]
    fn valid_conf_parses_with_default_read_timeout_and_ordered_rules() {
        let parsed = parse_fixture();
        let p = &parsed.profile;
        assert_eq!(p.name.as_str(), "p397");
        assert_eq!(p.subnet.to_string(), "10.199.140.0/24");
        assert_eq!(p.gateway.ip.to_dotted(), "10.199.140.2".to_owned());
        assert_eq!(p.gateway.port.value(), 3128);
        assert_eq!(p.gateway.allowlist_filename.as_str(), "p397-allowlist");
        assert_eq!(p.read_timeout_secs, DEFAULT_READ_TIMEOUT_SECS);
        assert_eq!(p.read_timeout_secs, 900);
        // Ordered, repeatable — the `:024` spelling canonicalizes to 24.
        let hosts: Vec<String> = p.direct_rules.iter().map(|r| r.to_string()).collect();
        assert_eq!(
            hosts,
            vec![
                "allow-host literal.example.test:21",
                "allow-host comment.example.test:22",
                "allow-host nospace.example.test:23",
                "allow-host dup.example.test:24",
                "allow-host dup.example.test:24",
                "allow-host keep.example.test:26",
            ]
        );
        assert!(parsed.retired_gateway_only_lines.is_empty());
        assert_eq!(parsed.profile_line, 1);
        assert_eq!(parsed.profile_raw_line, "profile p397 10.199.140.0/24");
    }

    #[test]
    fn explicit_read_timeout_and_retired_gateway_only_lines() {
        let conf = b"profile main 10.10.0.0/24\n    read-timeout 1800\n    rule gateway-only\n    rule gateway-only\n    gateway 10.10.0.2 3128 main-allowlist\n";
        let parsed = parse_conf_bytes(conf, "main.conf", "/conf.d", None, "").unwrap();
        assert_eq!(parsed.profile.read_timeout_secs, 1800);
        // EGL-585: silently ignored on load, line numbers recorded.
        assert_eq!(parsed.retired_gateway_only_lines, vec![3, 4]);
        // `rule gateway-only <extra>` stays an unknown rule (rc 2).
        let conf2 = b"profile main 10.10.0.0/24\n    rule gateway-only extra\n    gateway 10.10.0.2 3128 main-allowlist\n";
        let err = parse_conf_bytes(conf2, "main.conf", "/conf.d", None, "").unwrap_err();
        assert_eq!(
            err.reason,
            "unknown rule kind 'gateway-only extra' (expected allow-host HOST:PORT)"
        );
    }

    #[test]
    fn missing_gateway_at_block_close_is_attributed_to_the_opening_line() {
        // EGL-366-D3: attributed to block_line with the two fix
        // lines; the example address is the SECOND usable one.
        let conf = b"profile main 10.10.0.0/24\n    rule allow-host example.com:443\n";
        let err = parse_conf_bytes(
            conf,
            "/conf.d/main.conf",
            "/conf.d",
            None,
            "as the account: ",
        )
        .unwrap_err();
        assert_eq!(err.line, 1);
        assert_eq!(
            err.render(),
            "Error: /conf.d/main.conf:1: profile 'main' has no 'gateway' directive; every profile needs a gateway (a direct-only profile is not a supported mode).\n  offending line: profile main 10.10.0.0/24\n  fix: add a gateway line to this conf, e.g.: gateway 10.10.0.2 3128 main-allowlist\n       (10.10.0.2 is an example address — any unused address strictly between the bridge gateway (first usable) and the anchor (last usable) works; 'egresslock init' uses the subnet's second usable one on a fresh profile)\n  fix: create /conf.d/main-allowlist next to this conf (a new empty 0600 file allows no proxied destinations; if it already exists, review its entries first), then run as the account: egresslock ensure main"
        );
    }

    #[test]
    fn second_profile_block_is_refused() {
        // EGL-323: one profile per conf file.
        let conf = b"profile a 10.10.0.0/24\n    gateway 10.10.0.2 3128 a-allowlist\nprofile b 10.20.0.0/24\n";
        let err = parse_conf_bytes(conf, "a.conf", "/conf.d", None, "").unwrap_err();
        assert_eq!(err.line, 3);
        assert_eq!(
            err.reason,
            "one profile per conf file: 'a' is already defined at line 1; put each profile in its own conf file"
        );
    }

    #[test]
    fn gateway_ip_boundaries_are_refused_strictly() {
        // network / bridge / anchor / broadcast are all refused; a
        // strictly-inside address passes (R2, `:4050-4051`).
        for ip in ["10.10.0.0", "10.10.0.1", "10.10.0.254", "10.10.0.255"] {
            let conf = format!("profile main 10.10.0.0/24\n    gateway {ip} 3128 main-allowlist\n");
            let err =
                parse_conf_bytes(conf.as_bytes(), "main.conf", "/conf.d", None, "").unwrap_err();
            assert_eq!(
                err.reason,
                format!("gateway IP '{ip}' is outside the usable range of profile subnet '10.10.0.0/24' (must not be the network address, the bridge gateway, or the anchor address)"),
                "should refuse {ip}"
            );
        }
        let ok = b"profile main 10.10.0.0/24\n    gateway 10.10.0.2 3128 main-allowlist\n";
        assert!(parse_conf_bytes(ok, "main.conf", "/conf.d", None, "").is_ok());
    }

    #[test]
    fn gateway_allowlist_name_mismatch_renders_the_three_fixes() {
        // EGL-381-D2 with the confdir's display path in the compare
        // line.
        let conf = b"profile main 10.10.0.0/24\n    gateway 10.10.0.2 3128 wrong-allowlist\n";
        let err = parse_conf_bytes(conf, "/conf.d/main.conf", "/conf.d", None, "").unwrap_err();
        assert_eq!(err.line, 2);
        assert_eq!(
            err.render(),
            "Error: /conf.d/main.conf:2: invalid gateway allowlist 'wrong-allowlist' (expected 'main-allowlist', the file next to this conf)\n  offending line:     gateway 10.10.0.2 3128 wrong-allowlist\n  fix: name the allowlist 'main-allowlist' (the file next to this conf)\n  fix: before changing the line, compare '/conf.d/main-allowlist' with the named file: copy the entries you intend into 'main-allowlist' (mode 0600) and merge into an existing file, never overwrite it blindly\n  fix: if the named file belongs to another profile, sits outside this confdir, or is still used by another conf, keep it in place and copy its entries — do not move a shared or externally owned file"
        );
    }

    #[test]
    fn retired_creds_and_no_proxy_directives_fail_named() {
        // ARC-11-D4: dedicated `creds` error.
        let conf = b"creds user pass\n";
        let err = parse_conf_bytes(conf, "main.conf", "/conf.d", None, "").unwrap_err();
        assert_eq!(
            err.reason,
            "the 'creds' directive was removed; update this config — delete the line, credential injection is the consumer's decision. If this file is a deployed copy, re-run your deployment script (e.g. copy_files.sh) instead of editing"
        );
        // EGL-367-D3: bare and valued, inside or outside a block.
        for line in [
            "no-proxy",
            "no-proxy 1",
            "profile main 10.10.0.0/24\nno-proxy",
        ] {
            let conf = line.as_bytes();
            let err = parse_conf_bytes(conf, "/x/main.conf", "/x", None, "").unwrap_err();
            assert!(
                err.reason
                    .starts_with("the 'no-proxy' directive was removed: NO_PROXY is now derived"),
                "should refuse {line:?}"
            );
            assert_eq!(err.fixes.len(), 3);
            assert_eq!(err.fixes[1], "for HTTP(S) by name, put the destination on the profile's Squid allowlist: egresslock allow PROFILE HOST[:PORT]");
        }
        // `no-proxyx` is a plain unknown directive.
        let err = parse_conf_bytes(b"no-proxyx", "m.conf", "/x", None, "").unwrap_err();
        assert_eq!(err.reason, "unknown directive");
    }

    #[test]
    fn env_interpolation_is_refused_with_its_own_error() {
        // EGL-454-D2: the ${ guard runs before the colon split.
        let conf = b"profile main 10.10.0.0/24\n    rule allow-host ${VAR}:443\n    gateway 10.10.0.2 3128 main-allowlist\n";
        let err = parse_conf_bytes(conf, "main.conf", "/conf.d", None, "").unwrap_err();
        assert_eq!(err.line, 2);
        assert_eq!(err.reason, "env-var interpolation is not supported");
        assert_eq!(
            err.fixes,
            vec!["write the host as a literal name (no ${VAR}); generate site-specific confs outside egresslock".to_owned()]
        );
    }

    #[test]
    fn empty_conf_fails_at_line_zero() {
        let err = parse_conf_bytes(b"", "/x/main.conf", "/x", None, "").unwrap_err();
        assert_eq!(err.line, 0);
        assert_eq!(
            err.render(),
            "Error: /x/main.conf:0: config defines no profiles"
        );
        // Whitespace/comment-only conf is the same class.
        let err =
            parse_conf_bytes(b"# nothing here\n\n", "/x/main.conf", "/x", None, "").unwrap_err();
        assert_eq!(err.reason, "config defines no profiles");
    }

    #[test]
    fn cross_file_duplicate_profile_is_refused_by_the_aggregator() {
        // ARC-37-D3: attributed to the later file's profile line,
        // naming the earlier file.
        let a = parse_conf_bytes(
            b"profile main 10.10.0.0/24\n    gateway 10.10.0.2 3128 main-allowlist\n",
            "/conf.d/first.conf",
            "/conf.d",
            None,
            "",
        )
        .unwrap();
        let b = parse_conf_bytes(
            b"profile main 10.20.0.0/24\n    gateway 10.20.0.2 3128 main-allowlist\n",
            "/conf.d/second.conf",
            "/conf.d",
            None,
            "",
        )
        .unwrap();
        let err = aggregate_parsed_confs(vec![
            ("/conf.d/first.conf".to_owned(), a),
            ("/conf.d/second.conf".to_owned(), b),
        ])
        .unwrap_err();
        assert_eq!(err.conf_display, "/conf.d/second.conf");
        assert_eq!(err.line, 1);
        assert_eq!(
            err.render(),
            "Error: /conf.d/second.conf:1: duplicate profile name 'main' across configs (also in '/conf.d/first.conf')\n  offending line: profile main 10.20.0.0/24"
        );
        // Distinct names aggregate fine.
        let c = parse_conf_bytes(
            b"profile other 10.30.0.0/24\n    gateway 10.30.0.2 3128 other-allowlist\n",
            "/conf.d/other.conf",
            "/conf.d",
            None,
            "",
        )
        .unwrap();
        let ok = aggregate_parsed_confs(vec![
            (
                "/conf.d/first.conf".to_owned(),
                parse_conf_bytes(
                    b"profile main 10.10.0.0/24\n    gateway 10.10.0.2 3128 main-allowlist\n",
                    "/conf.d/first.conf",
                    "/conf.d",
                    None,
                    "",
                )
                .unwrap(),
            ),
            ("/conf.d/other.conf".to_owned(), c),
        ]);
        assert!(ok.is_ok());
        assert_eq!(ok.expect("checked above").len(), 2);
    }

    #[test]
    fn expected_basename_mismatch_renders_the_standalone_error() {
        let conf = b"profile other 10.10.0.0/24\n    gateway 10.10.0.2 3128 other-allowlist\n";
        // `conf_require_basename` runs after a successful load.
        let err = parse_conf_bytes(conf, "/x/main.conf", "/x", Some("main"), "").unwrap_err();
        assert_eq!(
            err.render(),
            "Error: config name/profile mismatch: '/x/main.conf' defines profile 'other' but the file must be named 'other.conf' (one profile per file; basename = profile)"
        );
        // Matching basename passes.
        let ok = parse_conf_bytes(conf, "/x/other.conf", "/x", Some("other"), "");
        assert!(ok.is_ok());
    }

    #[test]
    fn non_utf8_active_text_fails_closed_but_nul_comments_are_ignored() {
        // Active text with a non-UTF-8 byte fails at that line.
        let conf = b"profile main 10.10.0.0/24\n    rule allow-host a\xffb:443\n";
        let err = parse_conf_bytes(conf, "main.conf", "/x", None, "").unwrap_err();
        assert_eq!(err.line, 2);
        assert!(err.reason.contains("NUL byte or is not valid UTF-8"));
        // A NUL in ACTIVE text fails closed too (Bash `read` dropped
        // it; the engine refuses what it cannot represent exactly).
        let conf = b"profile main 10.10.0.0/24\n    rule allo\0w-host a:443\n";
        assert!(parse_conf_bytes(conf, "main.conf", "/x", None, "").is_err());
        // Comment bytes with NULs are stripped before UTF-8 decoding
        // (D1, `tests/test-engine.sh:19807`): the fixture parses.
        assert!(parse_fixture().profile.direct_rules.len() == 6);
    }

    #[test]
    fn leading_zero_port_spellings_canonicalize() {
        // `:0443` == `:443` on load (R-EGL-310-16 F2).
        let conf = b"profile main 10.10.0.0/24\n    rule allow-host example.com:0443\n    gateway 10.10.0.2 03128 main-allowlist\n";
        let parsed = parse_conf_bytes(conf, "main.conf", "/x", None, "").unwrap();
        assert_eq!(parsed.profile.direct_rules[0].port.to_string(), "443");
        assert_eq!(parsed.profile.gateway.port.to_string(), "3128");
        // Invalid ports keep the Bash wording.
        let conf = b"profile main 10.10.0.0/24\n    rule allow-host a:99999\n    gateway 10.10.0.2 3128 main-allowlist\n";
        let err = parse_conf_bytes(conf, "main.conf", "/x", None, "").unwrap_err();
        assert_eq!(err.reason, "invalid port '99999' (expected 1-65535)");
    }

    #[test]
    fn posix_whitespace_including_vertical_tab_separates_directives() {
        // Bash trims and splits `[[:space:]]`, which includes vertical
        // tab; Rust's `is_ascii_whitespace` omits it (0x0b). A
        // VT-prefixed gateway and a VT-separated profile header must
        // load exactly as the frozen engine loads them (EGL-381 4).
        let conf = b"profile main 10.10.0.0/24\n\x0b    gateway 10.10.0.2 3128 main-allowlist\n";
        let parsed = parse_conf_bytes(conf, "main.conf", "/x", None, "").unwrap();
        assert_eq!(parsed.profile.gateway.port.to_string(), "3128");
        let conf = b"\x0bprofile main\x0b10.10.0.0/24\n    gateway 10.10.0.2 3128 main-allowlist\n";
        let parsed = parse_conf_bytes(conf, "main.conf", "/x", None, "").unwrap();
        assert_eq!(parsed.profile.name.as_str(), "main");
    }

    #[test]
    fn rule_and_gateway_errors_match_bash_wording() {
        let cases: &[(&[u8], &str, usize, &str)] = &[
            (
                b"rule allow-host a:443\n",
                "rule outside block",
                1,
                "'rule' outside a profile block",
            ),
            (
                b"gateway 10.0.0.2 3128 x-allowlist\n",
                "gateway outside block",
                1,
                "'gateway' outside a profile block",
            ),
            (
                b"read-timeout 30\n",
                "read-timeout outside block",
                1,
                "'read-timeout' outside a profile block",
            ),
            (
                b"flurb\n",
                "unknown directive",
                1,
                "unknown directive",
            ),
            (
                b"profile main 10.10.0.0/24\n    rule allow-host\n    gateway 10.10.0.2 3128 main-allowlist\n",
                "rule allow-host without args",
                2,
                "unknown rule kind 'allow-host' (expected allow-host HOST:PORT)",
            ),
            (
                b"profile main 10.10.0.0/24\n    rule allow-host a\n    gateway 10.10.0.2 3128 main-allowlist\n",
                "missing port",
                2,
                "allow-host needs HOST:PORT",
            ),
            (
                b"profile main 10.10.0.0/24\n    rule allow-host a b:443\n    gateway 10.10.0.2 3128 main-allowlist\n",
                "trailing text",
                2,
                "unexpected trailing text",
            ),
            (
                b"profile main 10.10.0.0/24 extra\n",
                "profile trailing text",
                1,
                "unexpected trailing text after subnet",
            ),
            (
                b"profile -bad 10.10.0.0/24\n",
                "bad name grammar",
                1,
                "invalid profile name '-bad' (expected [a-z0-9][a-z0-9-]*, must not start with '-')",
            ),
            (
                b"profile all 10.10.0.0/24\n",
                "reserved all",
                1,
                "profile name 'all' is reserved (the word is used by 'egresslock teardown all'); rename this profile and its conf file",
            ),
            (
                b"profile v6deny 10.10.0.0/24\n",
                "reserved v6deny",
                1,
                "profile name 'v6deny' is reserved (the name derives the shared IPv6-deny chain 'p_v6deny'); rename this profile and its conf file",
            ),
            (
                b"profile main 10.10.0.1/24\n",
                "host bits set",
                1,
                "invalid subnet '10.10.0.1/24' (not the canonical network address; host bits must be zero)",
            ),
            (
                b"profile main 10.10.0.0/7\n",
                "prefix range",
                1,
                "invalid subnet '10.10.0.0/7' (prefix length must be between 8 and 29)",
            ),
            (
                b"profile main 10.10.0.0\n",
                "cidr syntax",
                1,
                "invalid subnet '10.10.0.0' (expected IPv4 CIDR like 192.0.2.0/24)",
            ),
        ];
        for (conf, label, want_line, want_reason) in cases {
            let err = parse_conf_bytes(conf, "m.conf", "/x", None, "").unwrap_err();
            assert_eq!(err.line, *want_line, "line for {label}");
            assert_eq!(&err.reason, want_reason, "reason for {label}");
        }
    }

    #[test]
    fn conf_line_matches_direct_rule_identity() {
        let target = rule("dup.example.test", 24);
        // Exact, leading-whitespace, inline-comment, and tight-comment
        // spellings all match; `:024` == `:24`.
        for line in [
            &b"rule allow-host dup.example.test:24"[..],
            b"    rule allow-host dup.example.test:24",
            b"    rule allow-host dup.example.test:24 # first spelling",
            b"    rule allow-host dup.example.test:24#tight",
            b"    rule allow-host dup.example.test:024",
            b"\t rule \t allow-host \t dup.example.test:0024 \t",
        ] {
            assert!(
                conf_line_matches_direct_rule(line, &target),
                "should match {line:?}"
            );
        }
        // Fully commented-out lines never match (parse-to-empty).
        for line in [
            &b"    # rule allow-host dup.example.test:24"[..],
            b"#rule allow-host dup.example.test:24",
            // Wrong host / port / shape.
            b"    rule allow-host other.example.test:24",
            b"    rule allow-host dup.example.test:25",
            b"    rule allow-host dup.example.test:24 extra",
            b"    allow-host dup.example.test:24",
            b"    rule allow-host dup.example.test:",
            b"    rule allow-host dup.example.test:2x4",
        ] {
            assert!(
                !conf_line_matches_direct_rule(line, &target),
                "should NOT match {line:?}"
            );
        }
        // Whitespace RUNS between tokens are one separator in the
        // Bash regex (`[[:space:]]+`), so the double-space spelling
        // is the same rule.
        assert!(conf_line_matches_direct_rule(
            b"    rule  allow-host dup.example.test:24",
            &target
        ));
        // Byte-for-byte host identity — the IP host must be spelled
        // exactly as the target.
        let ip_target = rule("10.0.0.5", 443);
        assert!(conf_line_matches_direct_rule(
            b"    rule allow-host 10.0.0.5:443",
            &ip_target
        ));
        assert!(!conf_line_matches_direct_rule(
            b"    rule allow-host 010.0.0.5:443",
            &ip_target
        ));
    }

    #[test]
    fn has_direct_rule_scans_only_the_named_block() {
        let p397 = name("p397");
        assert!(has_direct_rule(
            FIXTURE,
            &p397,
            &rule("dup.example.test", 24)
        ));
        assert!(has_direct_rule(
            FIXTURE,
            &p397,
            &rule("keep.example.test", 26)
        ));
        // Commented-out only — absent.
        assert!(!has_direct_rule(
            FIXTURE,
            &p397,
            &rule("outonly.example.test", 25)
        ));
        // Not in the file at all.
        assert!(!has_direct_rule(
            FIXTURE,
            &p397,
            &rule("never.example.test", 99)
        ));
    }

    #[test]
    fn insert_appends_at_block_end_and_preserves_every_other_byte() {
        // EGL-476 insert side: the rule lands at the end of the
        // target block, after the unterminated NUL comment line, with
        // a healed LF — every other byte untouched.
        let p397 = name("p397");
        let outonly = rule("outonly.example.test", 25);
        let out = match insert_direct_rule(FIXTURE, "p397.conf", "/conf.d", &p397, &outonly)
            .expect("insert ok")
        {
            ConfInsertOutcome::Inserted(out) => out,
            ConfInsertOutcome::AlreadyPresent => panic!("rule is commented out, not present"),
        };
        let mut expected = FIXTURE.to_vec();
        // The last byte of the block is not an LF (unterminated
        // `# metadata\0tail`) — heal, then splice the rule line.
        expected.push(b'\n');
        expected.extend_from_slice(b"    rule allow-host outonly.example.test:25\n");
        assert_eq!(out, expected);
        // The candidate is valid: it re-parses with the new rule.
        let reparsed = parse_conf_bytes(&out, "p397.conf", "/conf.d", None, "").unwrap();
        assert_eq!(reparsed.profile.direct_rules.len(), 7);
        assert_eq!(
            reparsed.profile.direct_rules[6].to_string(),
            "allow-host outonly.example.test:25"
        );
    }

    #[test]
    fn insert_is_already_present_when_any_spelling_matches() {
        let p397 = name("p397");
        // The `:024` spelling makes the rule already present — zero
        // bytes changed.
        let dup = rule("dup.example.test", 24);
        assert_eq!(
            insert_direct_rule(FIXTURE, "p397.conf", "/conf.d", &p397, &dup).unwrap(),
            ConfInsertOutcome::AlreadyPresent
        );
        assert!(has_direct_rule(FIXTURE, &p397, &dup));
    }

    #[test]
    fn multi_block_conf_insert_fails_closed_like_bash() {
        // A multi-block conf never validates (one profile per file,
        // EGL-323): Bash's `load_config "$tmp"` gate dies "direct rule
        // would produce an invalid config" — the candidate is
        // discarded and the caller keeps the original bytes.
        let conf = b"profile main 10.10.0.0/24\n    rule allow-host a.test:1\n    gateway 10.10.0.2 3128 main-allowlist\nprofile other 10.20.0.0/24\n    gateway 10.20.0.2 3128 other-allowlist\n";
        match insert_direct_rule(
            conf,
            "main.conf",
            "/conf.d",
            &name("main"),
            &rule("b.test", 2),
        ) {
            Err(ConfEditError::InsertInvalidResultingConf(err)) => {
                assert!(err.reason.contains("one profile per conf file"));
                // The spliced rule line shifts the sibling header down.
                assert_eq!(err.line, 5);
            }
            other => panic!("expected InsertInvalidResultingConf, got {other:?}"),
        }
    }

    #[test]
    fn insert_splices_at_eof_past_commented_out_headers() {
        // A commented-out header never opens or closes a block: the
        // rule lands at EOF, and the commented-out rule never counts
        // as present (ARC-38-D3 + EGL-397-D1).
        let conf = b"profile main 10.10.0.0/24\n    rule allow-host a.test:1\n    gateway 10.10.0.2 3128 main-allowlist\n# profile other 10.20.0.0/24\n#     rule allow-host b.test:2\n";
        let out = match insert_direct_rule(
            conf,
            "main.conf",
            "/conf.d",
            &name("main"),
            &rule("b.test", 2),
        )
        .unwrap()
        {
            ConfInsertOutcome::Inserted(out) => out,
            other => panic!("expected insert, got {other:?}"),
        };
        assert_eq!(
            String::from_utf8(out).unwrap(),
            "profile main 10.10.0.0/24\n    rule allow-host a.test:1\n    gateway 10.10.0.2 3128 main-allowlist\n# profile other 10.20.0.0/24\n#     rule allow-host b.test:2\n    rule allow-host b.test:2\n"
        );
    }

    #[test]
    fn insert_into_a_missing_block_is_a_named_error() {
        let err = insert_direct_rule(
            b"profile main 10.10.0.0/24\n    gateway 10.10.0.2 3128 main-allowlist\n",
            "main.conf",
            "/conf.d",
            &name("ghost"),
            &rule("a.test", 1),
        )
        .unwrap_err();
        assert_eq!(
            err.to_string(),
            "internal: profile block 'ghost' not found in main.conf"
        );
    }

    #[test]
    fn insert_ignores_commented_out_block_headers() {
        // A commented-out header never opens a block for the scanner
        // (the header regex runs on RAW bytes).
        let conf = b"#profile ghost 10.99.0.0/24\nprofile main 10.10.0.0/24\n    gateway 10.10.0.2 3128 main-allowlist\n";
        let err = insert_direct_rule(
            conf,
            "main.conf",
            "/conf.d",
            &name("ghost"),
            &rule("a.test", 1),
        )
        .unwrap_err();
        assert!(matches!(err, ConfEditError::ProfileBlockNotFound { .. }));
        // Inserting into the real block still works beside it.
        assert!(matches!(
            insert_direct_rule(
                conf,
                "main.conf",
                "/conf.d",
                &name("main"),
                &rule("a.test", 1)
            )
            .unwrap(),
            ConfInsertOutcome::Inserted(_)
        ));
    }

    #[test]
    fn insert_and_delete_refuse_candidates_that_do_not_reparse() {
        // ARC-38-D3: the post-edit re-parse gate fails closed on a
        // source conf that was already invalid (the CLI always loads
        // first, so this is defense-in-depth — the same property the
        // Bash `load_config "$tmp"` gate had). The delete case needs
        // a matching line: an absent rule returns NotPresent without
        // ever building a candidate (Bash rc 1 before the temp).
        let conf =
            b"profile main 10.10.0.0/24\n    rule allow-host a.test:1\n    read-timeout 1x\n    gateway 10.10.0.2 3128 main-allowlist\n";
        let err = insert_direct_rule(
            conf,
            "main.conf",
            "/conf.d",
            &name("main"),
            &rule("b.test", 2),
        )
        .unwrap_err();
        assert!(matches!(err, ConfEditError::InsertInvalidResultingConf(_)));
        let err = delete_direct_rule(
            conf,
            "main.conf",
            "/conf.d",
            &name("main"),
            &rule("a.test", 1),
        )
        .unwrap_err();
        assert!(matches!(err, ConfEditError::DeleteInvalidResultingConf(_)));
    }

    #[test]
    fn delete_removes_every_matching_span_and_preserves_other_bytes() {
        // R-EGL-397-5 F3 / the exp.l6 contract: the unrelated final
        // NUL line without a trailing newline survives byte-for-byte.
        let p397 = name("p397");
        let keep = rule("keep.example.test", 26);
        let out = match delete_direct_rule(FIXTURE, "p397.conf", "/conf.d", &p397, &keep).unwrap() {
            ConfDeleteOutcome::Deleted(out) => out,
            ConfDeleteOutcome::NotPresent => panic!("rule is present"),
        };
        let expected: Vec<u8> = FIXTURE
            .split_inclusive(|&b| b == b'\n')
            .filter(|span| {
                span != b"    rule allow-host keep.example.test:26 # unrelated neighbor\n"
            })
            .flat_map(|span| span.to_vec())
            .collect();
        assert_eq!(out, expected);
        // The NUL tail survives byte-exact, unterminated.
        assert!(out.ends_with(b"# metadata\0tail"));
        assert_eq!(out.iter().filter(|b| **b == 0).count(), 1);
    }

    #[test]
    fn delete_removes_both_equivalent_port_spellings() {
        // EGL-305: every equivalent spelling (`:24` and `:024`) goes
        // in one pass.
        let p397 = name("p397");
        let out = match delete_direct_rule(
            FIXTURE,
            "p397.conf",
            "/conf.d",
            &p397,
            &rule("dup.example.test", 24),
        )
        .unwrap()
        {
            ConfDeleteOutcome::Deleted(out) => out,
            other => panic!("expected delete, got {other:?}"),
        };
        let text = String::from_utf8_lossy(&out);
        assert!(!text.contains("dup.example.test"));
        // Everything else is still there, in order.
        assert!(text.contains("literal.example.test:21"));
        assert!(text.contains("keep.example.test:26"));
    }

    #[test]
    fn delete_is_not_present_for_absent_rules_and_missing_blocks() {
        let p397 = name("p397");
        assert_eq!(
            delete_direct_rule(
                FIXTURE,
                "p397.conf",
                "/conf.d",
                &p397,
                &rule("never.example.test", 99)
            )
            .unwrap(),
            ConfDeleteOutcome::NotPresent
        );
        // Commented-out only — not present.
        assert_eq!(
            delete_direct_rule(
                FIXTURE,
                "p397.conf",
                "/conf.d",
                &p397,
                &rule("outonly.example.test", 25)
            )
            .unwrap(),
            ConfDeleteOutcome::NotPresent
        );
        // A missing block is not-present for delete (the Bash delete
        // reports rc 1, never a not-found die).
        assert_eq!(
            delete_direct_rule(
                FIXTURE,
                "p397.conf",
                "/conf.d",
                &name("ghost"),
                &rule("a.test", 1)
            )
            .unwrap(),
            ConfDeleteOutcome::NotPresent
        );
    }

    #[test]
    fn multi_block_conf_delete_fails_closed_like_bash() {
        // R1: the line-address filter only ever omits spans inside
        // the named block — and a multi-block conf never validates
        // anyway (EGL-323): Bash's `load_config "$tmp"` gate dies
        // "direct-rule removal would produce an invalid config".
        let conf = b"profile main 10.10.0.0/24\n    rule allow-host a.test:1\n    gateway 10.10.0.2 3128 main-allowlist\nprofile other 10.10.1.0/24\n    rule allow-host a.test:1\n    gateway 10.10.1.2 3128 other-allowlist\n";
        match delete_direct_rule(conf, "m.conf", "/x", &name("other"), &rule("a.test", 1)) {
            Err(ConfEditError::DeleteInvalidResultingConf(err)) => {
                assert!(err.reason.contains("one profile per conf file"));
                assert_eq!(err.line, 4);
            }
            other => panic!("expected DeleteInvalidResultingConf, got {other:?}"),
        }
    }

    #[test]
    fn unterminated_final_line_still_inserts_with_healed_lf() {
        // BUG-002 heal: the block's last byte is not LF, so the rule
        // is never glued onto the unterminated gateway line — a `\n`
        // is spliced first, and the rule still validates.
        let conf = b"profile main 10.10.0.0/24\n    rule allow-host a.test:1\n    gateway 10.10.0.2 3128 main-allowlist";
        let out =
            match insert_direct_rule(conf, "main.conf", "/x", &name("main"), &rule("b.test", 2))
                .unwrap()
            {
                ConfInsertOutcome::Inserted(out) => out,
                other => panic!("expected insert, got {other:?}"),
            };
        assert_eq!(
            out,
            b"profile main 10.10.0.0/24\n    rule allow-host a.test:1\n    gateway 10.10.0.2 3128 main-allowlist\n    rule allow-host b.test:2\n".to_vec()
        );
    }
}
