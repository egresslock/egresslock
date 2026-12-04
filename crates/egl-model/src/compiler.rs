//! Pure `BL-2` firewall & Squid compiler (EGL-678 P1/D1).
//!
//! Bash-parity sources (frozen at `v0.13.0`):
//! - Object names — `network_of`/`chain_of`/`set_of`
//!   (`egresslock:1350-1354`): `TABLE = "egresslock"`, the shared
//!   `p_v6deny` chain, `chain_of(p) = p_<name with - as _>`, and the
//!   per-profile drop-record set `d_<name>`.
//! - Profile rule order — `compiled_rules` (`egresslock:4394-4508`):
//!   counted anti-spoof drop first (EGL-141-D2), the saddr+bridge
//!   scoped established/related accept, the bridge-gateway DNS allow
//!   (ARC-11-D3, first usable address), the mandatory gateway-hop
//!   accept (EGL-554-D1/D5), one accept per resolved pin member in
//!   conf order (EGL-219-D1), the gateway own-egress MAC+IP+bridge
//!   exemption (ARC-2-D4, EGL-123-D2, EGL-141-D1), the non-terminal
//!   drop-set recorder (EGL-376-D-RECORD — never combined with a
//!   verdict on one line), and the terminal subnet drop last.
//! - Atomic single-transaction install batch — `policy_install_file`
//!   (`egresslock:4548-4610`, EGL-106-D2): optional `flush chain`
//!   lines ONLY for chains the existence probe found, then ONE
//!   `table inet egresslock { ... }` block carrying `p_v6deny`, the
//!   `d_<profile>` set declaration (EGL-376-D-SET), and the profile
//!   chain. A rule-generation failure returns `Err` — never a
//!   partial batch.
//! - Squid config + content-addressed ACL groups + live-probe token —
//!   `gw_generate_config` (`egresslock:5571-5741`): byte-for-byte
//!   body, `allowlist.domains.<sha256>` / `allowlist.p<port>.<sha256>`
//!   groups (EGL-395-D1) with `dstdomain -n` on every ACL
//!   (EGL-146-D1), per-port grouping by the DECIMAL port value
//!   (EGL-365-D11), the `<sha256>  <basename>` manifest in
//!   `LC_ALL=C` basename order, the `EGL-393` live-probe token
//!   preimage, and the 5-line probe block spliced immediately after
//!   `cache deny all`.
//! - `GW_DNS_NAMESERVERS` validation — the override check
//!   (`egresslock:5588-5606`, ARC-56-D1): single-space-separated
//!   non-whitespace tokens only, every token a strict IPv4 (the
//!   Bash `cfg_is_ipv4` also rejects leading-zero octets, so the
//!   canonical rendering is byte-identical to the accepted
//!   spellings).
//! - `BL-2` generation digest: domain-separated
//!   `SHA-256("EGL-BL2 generation v1\n<expected profile chain>\nsquid\n<squid_conf>\nmanifest\n<manifest>")`
//!   binding the exact effective firewall + proxy policy generation
//!   in [`crate::policy::CompiledGeneration`].
//!
//! Deliberate tightenings over the Bash emitters (fail-closed, none
//! reachable with engine-legal inputs): the bridge interface is
//! validated before emission (Bash resolved it live and would have
//! died mid-substitution), and the two display strings embedded in
//! the Squid config reject control bytes (and, for the config-dir
//! reference context, `"`) instead of interpolating them raw.

use std::collections::BTreeMap;
use std::fmt;
use std::str::FromStr;

use crate::net::{gw_mac, Port, StrictIpv4};
use crate::policy::{AllowEntry, CompiledGeneration, DirectHost, ProfileConfig, ProfileName};
use crate::sha256::{sha256, to_hex};

/// The kit's nftables table name (`TABLE`, `egresslock:946`).
pub const NFT_TABLE: &str = "egresslock";

/// The shared IPv6-deny chain (`p_v6deny`, `egresslock:985` area).
pub const NFT_V6DENY_CHAIN: &str = "p_v6deny";

/// The reserved live-probe domain (`GW_LIVE_PROBE_DOMAIN`,
/// `egresslock:985`).
pub const GW_LIVE_PROBE_DOMAIN: &str = "egresslock-probe.invalid";

/// The default `GW_DNS_NAMESERVERS` value (`egresslock:5588`): the
/// pasta DNS forwarder address.
pub const DEFAULT_GW_DNS_NAMESERVERS: &str = "169.254.1.1";

/// `chain_of` parity: `p_<profile name with - replaced by _>`.
#[must_use]
pub fn nft_chain_name(profile: &ProfileName) -> String {
    format!("p_{}", profile.as_str().replace('-', "_"))
}

/// `set_of` parity: `d_<profile name with - replaced by _>`
/// (EGL-376-D-SET).
#[must_use]
pub fn nft_drop_set_name(profile: &ProfileName) -> String {
    format!("d_{}", profile.as_str().replace('-', "_"))
}

/// Compile failure for the pure policy compiler.
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum CompileError {
    /// The bridge interface is empty or contains a `"`, whitespace, or
    /// a control character — it is interpolated into
    /// `iifname "<bridge>"`, so it must be a bare printable token
    /// (EGL-678 R1: netns interface text can never inject `nft`
    /// syntax).
    InvalidBridgeIf { bridge_if: String },
    /// A conf `allow-host` rule has no resolved pin set (or an empty
    /// one). Bash died mid-substitution here (`allow_host_resolve_hint`
    /// then rc 1, EGL-120-D1); the pure compiler refuses before any
    /// emission.
    MissingResolvedHost(DirectHost),
    /// The allowlist source path display is empty or carries control
    /// bytes — it is embedded in the generated Squid header comment.
    InvalidAllowlistSrc { display: String },
    /// The detected config-dir display is empty or carries a `"` or
    /// control bytes — it is interpolated into quoted ACL file
    /// references.
    InvalidCfgDir { display: String },
    /// The generated Squid body lacks the `cache deny all` anchor the
    /// EGL-393 splice targets. Unreachable: the body is self-emitted.
    MissingProbeAnchor,
}

impl fmt::Display for CompileError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidBridgeIf { bridge_if } => write!(
                f,
                "invalid bridge interface '{bridge_if}' (expected a non-empty printable name without quotes or whitespace)"
            ),
            Self::MissingResolvedHost(host) => write!(
                f,
                "cannot resolve {host} (the allow-host rule has no resolved pin set — re-run egresslock ensure)"
            ),
            Self::InvalidAllowlistSrc { display } => write!(
                f,
                "invalid allowlist path '{display}' (control characters are not allowed)"
            ),
            Self::InvalidCfgDir { display } => write!(
                f,
                "invalid gateway config dir '{display}' (quotes and control characters are not allowed)"
            ),
            Self::MissingProbeAnchor => f.write_str(
                "cannot splice the EGL-393 live-probe block (the generated config lacks its 'cache deny all' anchor)",
            ),
        }
    }
}

impl std::error::Error for CompileError {}

/// `GW_DNS_NAMESERVERS` validation failure (ARC-56-D1).
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum GwDnsError {
    /// Not `^[^[:space:]]+( [^[:space:]]+)*$`: leading/trailing/
    /// doubled whitespace or a non-space whitespace character.
    NotSingleSpaced,
    /// A token that is not a strict IPv4 address.
    InvalidIpv4 { token: String },
}

impl fmt::Display for GwDnsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotSingleSpaced => f.write_str(
                "GW_DNS_NAMESERVERS must be a single-space-separated list of IPv4 addresses",
            ),
            Self::InvalidIpv4 { token } => write!(
                f,
                "GW_DNS_NAMESERVERS entry '{token}' is not a valid IPv4 address"
            ),
        }
    }
}

impl std::error::Error for GwDnsError {}

/// Validate the bridge interface token (`iifname "<bridge>"`).
///
/// Non-empty, ASCII printable, and free of `"` — no whitespace or
/// control bytes by construction (the `nft` context is a quoted
/// string, so a `"` would close it early and any control byte could
/// shift lines).
///
/// # Errors
/// [`CompileError::InvalidBridgeIf`] on any violation.
pub fn validate_bridge_if(bridge_if: &str) -> Result<(), CompileError> {
    let bad = bridge_if.is_empty()
        || bridge_if
            .bytes()
            .any(|b| !(0x21..=0x7E).contains(&b) || b == b'"');
    if bad {
        return Err(CompileError::InvalidBridgeIf {
            bridge_if: bridge_if.to_owned(),
        });
    }
    Ok(())
}

/// Parse the `GW_DNS_NAMESERVERS` override (ARC-56-D1,
/// `egresslock:5588-5606`).
///
/// `None` and `Some("")` mean the default `[169.254.1.1]` (Bash's
/// `:-` default covers unset AND empty). Otherwise the value must be
/// single-space-separated non-whitespace tokens (`^[^[:space:]]+(
/// [^[:space:]]+)*$` parity: tabs, doubled/leading/trailing spaces
/// are rejected), and every token must be a strict IPv4 address.
///
/// # Errors
/// [`GwDnsError::NotSingleSpaced`] on shape violations,
/// [`GwDnsError::InvalidIpv4`] on the first non-IPv4 token.
pub fn parse_gw_dns_nameservers(raw: Option<&str>) -> Result<Vec<StrictIpv4>, GwDnsError> {
    let raw = match raw {
        None | Some("") => return Ok(vec![default_dns()]),
        Some(v) => v,
    };
    let mut servers = Vec::new();
    for token in raw.split(' ') {
        if token.is_empty() || token.bytes().any(is_ascii_space) {
            return Err(GwDnsError::NotSingleSpaced);
        }
        servers.push(
            StrictIpv4::from_str(token).map_err(|_| GwDnsError::InvalidIpv4 {
                token: token.to_owned(),
            })?,
        );
    }
    Ok(servers)
}

fn default_dns() -> StrictIpv4 {
    StrictIpv4::from_str(DEFAULT_GW_DNS_NAMESERVERS).expect("literal address parses")
}

/// Compile the profile's ordered `nft` rule list
/// (`compiled_rules` parity, `egresslock:4394-4508`).
///
/// The 8-step sequence (each returned line is one `nft` rule):
/// (1) counted anti-spoof drop (EGL-141-D2); (2) saddr+bridge
/// scoped established/related accept; (3) bridge-gateway DNS allow
/// (`meta l4proto { tcp, udp } th dport 53`, ARC-11-D3); (4)
/// mandatory gateway-hop accept (EGL-554); (5) one accept per
/// resolved pin member per `allow-host` rule in conf order
/// (EGL-219-D1); (6) gateway own-egress MAC+IP+bridge exemption
/// (ARC-2-D4); (7) the non-terminal drop-set recorder (EGL-376 —
/// bare `counter`, never a verdict on the same line); (8) the
/// terminal interface-unscoped subnet drop.
///
/// # Errors
/// [`CompileError::InvalidBridgeIf`] via [`validate_bridge_if`], or
/// [`CompileError::MissingResolvedHost`] when a `direct_rules` host
/// has no (or an empty) entry in `resolved_pins` — Bash's
/// EGL-120-D1 capture-and-check, hoisted to a whole-function refusal
/// so no partial rule list ever exists.
pub fn compile_profile_rules(
    profile: &ProfileConfig,
    bridge_if: &str,
    resolved_pins: &BTreeMap<DirectHost, Vec<StrictIpv4>>,
) -> Result<Vec<String>, CompileError> {
    validate_bridge_if(bridge_if)?;
    let subnet = profile.subnet.to_string();
    let set = nft_drop_set_name(&profile.name);
    let dns_gw = profile.subnet.bridge_gateway();
    let gw_ip = profile.gateway.ip;
    let gw_port = profile.gateway.port;
    let gw_mac = gw_mac(&profile.name, gw_ip);
    let mut rules = vec![
        format!("iifname != \"{bridge_if}\" ip saddr {subnet} counter drop"),
        format!(
            "ip saddr {subnet} iifname \"{bridge_if}\" ct state established,related counter accept"
        ),
        format!(
            "ip saddr {subnet} iifname \"{bridge_if}\" ip daddr {dns_gw} meta l4proto {{ tcp, udp }} th dport 53 counter accept"
        ),
        format!(
            "ip saddr {subnet} iifname \"{bridge_if}\" ip daddr {gw_ip} tcp dport {gw_port} counter accept"
        ),
    ];
    for rule in &profile.direct_rules {
        let members = resolved_pins
            .get(&rule.host)
            .ok_or_else(|| CompileError::MissingResolvedHost(rule.host.clone()))?;
        if members.is_empty() {
            return Err(CompileError::MissingResolvedHost(rule.host.clone()));
        }
        for member in members {
            rules.push(format!(
                "ip saddr {subnet} iifname \"{bridge_if}\" ip daddr {member} tcp dport {} counter accept",
                rule.port
            ));
        }
    }
    rules.push(format!(
        "ip saddr {gw_ip} iifname \"{bridge_if}\" ether saddr {gw_mac} counter accept"
    ));
    rules.push(format!(
        "ip saddr {subnet} ip protocol tcp update @{set} {{ ip daddr . tcp dport }} counter"
    ));
    rules.push(format!("ip saddr {subnet} counter drop"));
    Ok(rules)
}

/// The shared IPv6-deny chain's expected canonical text
/// (`verify_v6deny_chain`'s two-line compare, `egresslock:4782-4796`):
/// no trailing newline — Bash's `$(printf ...)` strips it before the
/// equality check.
#[must_use]
pub fn compile_expected_v6deny_chain() -> String {
    "type filter hook forward priority -160; policy accept;\nmeta nfproto ipv6 counter drop"
        .to_owned()
}

/// The profile chain's expected canonical text
/// (`verify_profile_chain`'s compare, `egresslock:4790-4868`): the
/// hook/priority/policy header plus the ordered rules, no trailing
/// newline — Bash's `$(cat "$pinfile")` strips it.
///
/// # Errors
/// As [`compile_profile_rules`].
pub fn compile_expected_profile_chain(
    profile: &ProfileConfig,
    bridge_if: &str,
    resolved_pins: &BTreeMap<DirectHost, Vec<StrictIpv4>>,
) -> Result<String, CompileError> {
    let rules = compile_profile_rules(profile, bridge_if, resolved_pins)?;
    Ok(format!(
        "type filter hook forward priority -150; policy accept;\n{}",
        rules.join("\n")
    ))
}

/// Build the single atomic `nft -f -` install batch
/// (`policy_install_file` parity, `egresslock:4548-4610`, EGL-106-D2):
/// optional `flush chain` lines only for chains the existence probe
/// found (flushing a missing chain fails the batch), then ONE
/// `table inet egresslock {` transaction carrying the shared
/// `p_v6deny` chain, the per-profile drop-record set declaration
/// (EGL-376-D-SET: re-declaring keeps existing elements), and the
/// profile chain. Chain rules are emitted at column 0 exactly like
/// Bash's `policy_emit` (the listing indents them; canonicalization
/// de-indents). Trailing newline included.
///
/// # Errors
/// As [`compile_profile_rules`] — a rule-generation failure refuses
/// the whole batch (no partial file, EGL-120-D1).
pub fn compile_nft_install_batch(
    profile: &ProfileConfig,
    bridge_if: &str,
    resolved_pins: &BTreeMap<DirectHost, Vec<StrictIpv4>>,
    v6_chain_exists: bool,
    profile_chain_exists: bool,
) -> Result<String, CompileError> {
    let rules = compile_profile_rules(profile, bridge_if, resolved_pins)?;
    let chain = nft_chain_name(&profile.name);
    let set = nft_drop_set_name(&profile.name);
    let mut lines: Vec<String> = Vec::new();
    if v6_chain_exists {
        lines.push(format!("flush chain inet {NFT_TABLE} {NFT_V6DENY_CHAIN}"));
    }
    if profile_chain_exists {
        lines.push(format!("flush chain inet {NFT_TABLE} {chain}"));
    }
    lines.push(format!("table inet {NFT_TABLE} {{"));
    lines.push(format!("    chain {NFT_V6DENY_CHAIN} {{"));
    lines.push("        type filter hook forward priority -160; policy accept;".to_owned());
    lines.push("        meta nfproto ipv6 counter drop".to_owned());
    lines.push("    }".to_owned());
    lines.push(format!("    set {set} {{"));
    lines.push("        type ipv4_addr . inet_service".to_owned());
    lines.push("        flags dynamic,timeout".to_owned());
    lines.push("        size 16384".to_owned());
    lines.push("        timeout 24h".to_owned());
    lines.push("    }".to_owned());
    lines.push(format!("    chain {chain} {{"));
    lines.push("        type filter hook forward priority -150; policy accept;".to_owned());
    lines.extend(rules);
    lines.push("    }".to_owned());
    lines.push("}".to_owned());
    let mut batch = lines.join("\n");
    batch.push('\n');
    Ok(batch)
}

/// One content-addressed Squid ACL group file (EGL-395-D1):
/// `allowlist.domains.<sha256>` or `allowlist.p<port>.<sha256>`,
/// where the hash covers the exact staged bytes.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct SquidAclGroup {
    /// The staged file's basename.
    pub basename: String,
    /// The exact file bytes (one dstdomain entry per line).
    pub content: Vec<u8>,
    /// Lowercase hex SHA-256 of `content` — also the basename's
    /// suffix.
    pub sha256_hex: String,
}

/// The generated Squid bundle: the final config text plus the staged
/// group files it references.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct SquidBundle {
    /// The full generated `squid.conf` text (EGL-393 probe block
    /// spliced), trailing newline included.
    pub squid_conf: String,
    /// Stage-order groups: the no-port `allowlist.domains.*` group
    /// first (if any), then one `allowlist.p<port>.*` group per port
    /// in first-seen order.
    pub groups: Vec<SquidAclGroup>,
    /// The EGL-393 manifest: one `"<sha256>  <basename>\n"` line per
    /// referenced group, `LC_ALL=C` basename-sorted (byte order).
    pub manifest: String,
    /// The EGL-393 live-probe token (64-hex).
    pub live_probe_token: String,
}

/// `gw_group_name_ok` parity (`egresslock:5746-5752`): the basename
/// must be one of the two content-addressed shapes
/// (`^allowlist\.(domains|p[1-9][0-9]{0,4})\.[0-9a-f]{64}$`) AND its
/// 64-hex suffix must equal the SHA-256 of the exact bytes.
#[must_use]
pub fn verify_group_basename_and_bytes(basename: &str, bytes: &[u8]) -> bool {
    // ^allowlist\.(domains|p[1-9][0-9]{0,4})\.[0-9a-f]{64}$
    let Some(rest) = basename.strip_prefix("allowlist.") else {
        return false;
    };
    let Some((kind, sha)) = rest.rsplit_once('.') else {
        return false;
    };
    let kind_ok = kind == "domains" || {
        match kind.strip_prefix('p') {
            Some(digits) => {
                (1..=5).contains(&digits.len())
                    && digits.as_bytes()[0].is_ascii_digit()
                    && digits.as_bytes()[0] != b'0'
                    && digits.bytes().all(|b| b.is_ascii_digit())
            }
            None => false,
        }
    };
    let sha_ok = sha.len() == 64
        && sha
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b));
    kind_ok && sha_ok && sha == to_hex(&sha256(bytes))
}

/// Compile the full Squid config bundle (`gw_generate_config`
/// parity, `egresslock:5571-5741`).
///
/// - `folded_entries` is the scanned allowlist's folded view
///   (port-less entries join `allowlist.domains.<sha256>`; explicit
///   ports group by decimal [`Port::value`] in first-seen order into
///   `allowlist.p<port>.<sha256>`; an EMPTY allowlist produces zero
///   groups — no phantom allow rule, EGL-376's empty-allowlist
///   guard).
/// - `gw_dns` is the parsed [`parse_gw_dns_nameservers`] result
///   (rendered single-space-joined; accepted spellings are already
///   canonical, so this is byte-identical to Bash's raw re-echo).
/// - Every `dstdomain` ACL carries `-n` (EGL-146-D1); the EGL-393
///   token hashes the pre-splice body plus the manifest; the probe
///   block is spliced immediately after `cache deny all`.
///
/// # Errors
/// [`CompileError::InvalidAllowlistSrc`] / [`CompileError::InvalidCfgDir`]
/// on control-byte (or quote, for the config dir) display strings —
/// Bash interpolated both raw; the pure compiler refuses them before
/// any text exists. [`CompileError::MissingProbeAnchor`] is
/// unreachable (the body is self-emitted with the anchor).
pub fn compile_squid_bundle(
    profile: &ProfileConfig,
    allowlist_src_display: &str,
    cfg_dir_display: &str,
    folded_entries: &[AllowEntry],
    gw_dns: &[StrictIpv4],
) -> Result<SquidBundle, CompileError> {
    if allowlist_src_display.is_empty()
        || allowlist_src_display.bytes().any(|b| b.is_ascii_control())
    {
        return Err(CompileError::InvalidAllowlistSrc {
            display: allowlist_src_display.to_owned(),
        });
    }
    if cfg_dir_display.is_empty()
        || cfg_dir_display
            .bytes()
            .any(|b| b.is_ascii_control() || b == b'"')
    {
        return Err(CompileError::InvalidCfgDir {
            display: cfg_dir_display.to_owned(),
        });
    }
    let subnet = profile.subnet.to_string();
    let gw_port = profile.gateway.port;
    let dns_line = if gw_dns.is_empty() {
        DEFAULT_GW_DNS_NAMESERVERS.to_owned()
    } else {
        gw_dns
            .iter()
            .map(|ip| ip.to_dotted())
            .collect::<Vec<_>>()
            .join(" ")
    };

    // Body: header block through `acl profile_subnet src <subnet>`
    // (byte-exact heredoc parity, comments included).
    let mut body = String::new();
    body.push_str(&format!(
        "# Generated by egresslock from {allowlist_src_display} — do not edit.\n"
    ));
    body.push_str(&format!("http_port {gw_port}\n"));
    body.push_str(
        "# Explicit (never silent stock inherit): the idle origin-response timer\n\
         # that closes long silent non-streaming requests.\n",
    );
    body.push_str(&format!(
        "read_timeout {} seconds\n",
        profile.read_timeout_secs
    ));
    body.push_str("pid_filename /tmp/squid.pid\n");
    body.push_str(&format!("dns_nameservers {dns_line}\n"));
    body.push_str("shutdown_lifetime 2 seconds\n");
    body.push_str("coredump_dir /var/spool/squid\n");
    body.push_str("access_log stdio:/var/log/squid/access.log\n");
    body.push_str("cache_log /var/log/squid/cache.log\n");
    body.push_str("cache deny all\n");
    body.push('\n');
    body.push_str(&format!("acl profile_subnet src {subnet}\n"));

    // Group 1: port-less entries -> allowlist.domains.<sha256>.
    let mut groups: Vec<SquidAclGroup> = Vec::new();
    let no_port: Vec<&AllowEntry> = folded_entries.iter().filter(|e| e.port.is_none()).collect();
    if !no_port.is_empty() {
        let mut content = Vec::new();
        for entry in &no_port {
            content.extend_from_slice(entry.host.as_str().as_bytes());
            content.push(b'\n');
        }
        let sha = to_hex(&sha256(&content));
        let basename = format!("allowlist.domains.{sha}");
        body.push_str(&format!(
            "acl allowlist dstdomain -n \"{cfg_dir_display}/{basename}\"\n"
        ));
        body.push_str("acl port_443 port 443\n");
        body.push_str("http_access allow profile_subnet allowlist port_443\n");
        groups.push(SquidAclGroup {
            basename,
            content,
            sha256_hex: sha,
        });
    }

    // Group 2+: explicit ports, grouped by decimal value (EGL-365-D11)
    // in first-seen order.
    let mut seen_ports: Vec<Port> = Vec::new();
    for entry in folded_entries {
        if let Some(p) = entry.port {
            if !seen_ports.contains(&p) {
                seen_ports.push(p);
            }
        }
    }
    for port in &seen_ports {
        let members: Vec<&AllowEntry> = folded_entries
            .iter()
            .filter(|e| e.port.as_ref() == Some(port))
            .collect();
        let mut content = Vec::new();
        for entry in &members {
            content.extend_from_slice(entry.host.as_str().as_bytes());
            content.push(b'\n');
        }
        let sha = to_hex(&sha256(&content));
        let basename = format!("allowlist.p{}.{}", port.value(), sha);
        body.push_str(&format!(
            "acl allowlist_p{port} dstdomain -n \"{cfg_dir_display}/{basename}\"\n"
        ));
        body.push_str(&format!("acl port_p{port} port {port}\n"));
        body.push_str(&format!(
            "http_access allow profile_subnet allowlist_p{port} port_p{port}\n"
        ));
        groups.push(SquidAclGroup {
            basename,
            content,
            sha256_hex: sha,
        });
    }

    body.push_str("http_access deny all\n");

    // Manifest: "<sha256>  <basename>\n" per referenced group,
    // LC_ALL=C basename order (byte-sorted, deduplicated — the
    // content-addressed names already carry the bytes' hash, so
    // name-dedup is line-dedup).
    let mut names: Vec<&str> = groups.iter().map(|g| g.basename.as_str()).collect();
    names.sort_unstable();
    names.dedup();
    let mut manifest = String::new();
    for name in names {
        let sha = &name[name.rfind('.').expect("shaped above") + 1..];
        manifest.push_str(&format!("{sha}  {name}\n"));
    }

    // EGL-393 live-probe token: hashes THIS body (one trailing
    // newline) plus the manifest.
    let mut preimage = Vec::new();
    preimage.extend_from_slice(b"EGL-393 live-probe v1\n");
    preimage.extend_from_slice(body.as_bytes());
    preimage.extend_from_slice(b"manifest\n");
    preimage.extend_from_slice(manifest.as_bytes());
    let live_probe_token = to_hex(&sha256(&preimage));

    // Splice the 5-line dest-only probe block immediately after
    // `cache deny all` (before `acl profile_subnet`).
    let mut conf_lines: Vec<String> = Vec::new();
    let mut spliced = false;
    for line in body.lines() {
        conf_lines.push(line.to_owned());
        if !spliced && line == "cache deny all" {
            conf_lines.push("# EGL-393-LIVE-PROBE BEGIN v1".to_owned());
            conf_lines.push(format!(
                "acl egl393_probe_dst dstdomain -n {GW_LIVE_PROBE_DOMAIN}"
            ));
            conf_lines.push(format!(
                "deny_info 302:http://{GW_LIVE_PROBE_DOMAIN}/live/{live_probe_token} egl393_probe_dst"
            ));
            conf_lines.push("http_access deny egl393_probe_dst".to_owned());
            conf_lines.push("# EGL-393-LIVE-PROBE END".to_owned());
            spliced = true;
        }
    }
    if !spliced {
        return Err(CompileError::MissingProbeAnchor);
    }
    let mut squid_conf = conf_lines.join("\n");
    squid_conf.push('\n');

    Ok(SquidBundle {
        squid_conf,
        groups,
        manifest,
        live_probe_token,
    })
}

/// All inputs of one compiled policy generation (borrowed; the caller
/// owns every value).
#[derive(Clone, Copy, Debug)]
pub struct GenerationInputs<'a> {
    /// The loaded profile (name, subnet, gateway, read timeout,
    /// ordered `allow-host` rules).
    pub profile: &'a ProfileConfig,
    /// The live-resolved bridge interface name
    /// (`PROFILE_BRIDGE_IF`).
    pub bridge_if: &'a str,
    /// The ensure-time resolved pin sets, keyed by `allow-host`
    /// destination.
    pub resolved_pins: &'a BTreeMap<DirectHost, Vec<StrictIpv4>>,
    /// Whether the shared `p_v6deny` chain exists (the install
    /// batch's flush probe).
    pub v6_chain_exists: bool,
    /// Whether this profile's chain exists (the install batch's
    /// flush probe).
    pub profile_chain_exists: bool,
    /// The allowlist source path as displayed to the operator (the
    /// Squid header comment).
    pub allowlist_src_display: &'a str,
    /// The detected gateway config dir (`/etc/squid/egresslock`).
    pub cfg_dir_display: &'a str,
    /// The scanned allowlist's folded view.
    pub folded_entries: &'a [AllowEntry],
    /// The parsed `GW_DNS_NAMESERVERS` override.
    pub gw_dns: &'a [StrictIpv4],
}

/// Compile one whole policy generation into a
/// [`CompiledGeneration`]: the atomic `nft` install batch, the
/// expected profile chain, the Squid bundle (config, groups, token),
/// and the `BL-2` [`crate::policy::GenerationDigest`] over the
/// domain-separated preimage
/// `"EGL-BL2 generation v1\n<expected profile chain>\nsquid\n<squid_conf>\nmanifest\n<manifest>"`.
///
/// # Errors
/// As [`compile_nft_install_batch`] and [`compile_squid_bundle`].
pub fn compile_generation(
    inputs: GenerationInputs<'_>,
) -> Result<CompiledGeneration, CompileError> {
    let nft_batch = compile_nft_install_batch(
        inputs.profile,
        inputs.bridge_if,
        inputs.resolved_pins,
        inputs.v6_chain_exists,
        inputs.profile_chain_exists,
    )?;
    let expected_profile_chain =
        compile_expected_profile_chain(inputs.profile, inputs.bridge_if, inputs.resolved_pins)?;
    let bundle = compile_squid_bundle(
        inputs.profile,
        inputs.allowlist_src_display,
        inputs.cfg_dir_display,
        inputs.folded_entries,
        inputs.gw_dns,
    )?;
    let mut preimage = Vec::new();
    preimage.extend_from_slice(b"EGL-BL2 generation v1\n");
    preimage.extend_from_slice(expected_profile_chain.as_bytes());
    preimage.extend_from_slice(b"\nsquid\n");
    preimage.extend_from_slice(bundle.squid_conf.as_bytes());
    preimage.extend_from_slice(b"\nmanifest\n");
    preimage.extend_from_slice(bundle.manifest.as_bytes());
    let digest = crate::policy::GenerationDigest::from_digest(sha256(&preimage));
    Ok(CompiledGeneration {
        digest,
        nft_batch,
        squid_conf: bundle.squid_conf,
        expected_profile_chain,
        squid_groups: bundle.groups,
        live_probe_token: bundle.live_probe_token,
    })
}

fn is_ascii_space(b: u8) -> bool {
    matches!(b, b' ' | b'\t' | b'\x0b' | b'\x0c' | b'\r' | b'\n')
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::net::ProfileSubnet;
    use crate::policy::{DirectRule, DomainPattern, GatewayConfig};

    fn fixture_profile() -> ProfileConfig {
        let mut conf = ProfileConfig::new(
            ProfileName::from_str("ci-runner").unwrap(),
            ProfileSubnet::from_str("10.20.0.0/24").unwrap(),
            GatewayConfig {
                ip: StrictIpv4::from_str("10.20.0.2").unwrap(),
                port: Port::from_str("3128").unwrap(),
                allowlist_filename: "ci-runner-allowlist".to_owned(),
            },
        );
        conf.direct_rules
            .push(DirectRule::from_str("api.example.com:443").unwrap());
        conf.direct_rules
            .push(DirectRule::from_str("10.0.0.5:8443").unwrap());
        conf
    }

    fn fixture_pins() -> BTreeMap<DirectHost, Vec<StrictIpv4>> {
        let mut pins = BTreeMap::new();
        pins.insert(
            DirectHost::from_str("api.example.com").unwrap(),
            vec![
                StrictIpv4::from_str("192.0.2.10").unwrap(),
                StrictIpv4::from_str("192.0.2.11").unwrap(),
            ],
        );
        pins.insert(
            DirectHost::from_str("10.0.0.5").unwrap(),
            vec![StrictIpv4::from_str("10.0.0.5").unwrap()],
        );
        pins
    }

    fn fixture_entries() -> Vec<AllowEntry> {
        [
            ("example.com", None::<u16>),
            (".cdn.example", None),
            ("api.example", None),
            ("service.example", Some(8443u16)),
            ("other.example", Some(673u16)),
        ]
        .iter()
        .map(|(host, port)| AllowEntry {
            host: DomainPattern::from_str(host).unwrap(),
            port: port.map(|p| Port::from_str(&p.to_string()).unwrap()),
        })
        .collect()
    }

    fn fixture_dns() -> Vec<StrictIpv4> {
        parse_gw_dns_nameservers(Some("169.254.1.1 10.0.0.53")).unwrap()
    }

    /// Frozen-Bash golden (mocked-engine harness, `compiled_rules`,
    /// profile ci-runner, bridge podman1).
    const GOLDEN_RULES: &str = "\
iifname != \"podman1\" ip saddr 10.20.0.0/24 counter drop
ip saddr 10.20.0.0/24 iifname \"podman1\" ct state established,related counter accept
ip saddr 10.20.0.0/24 iifname \"podman1\" ip daddr 10.20.0.1 meta l4proto { tcp, udp } th dport 53 counter accept
ip saddr 10.20.0.0/24 iifname \"podman1\" ip daddr 10.20.0.2 tcp dport 3128 counter accept
ip saddr 10.20.0.0/24 iifname \"podman1\" ip daddr 192.0.2.10 tcp dport 443 counter accept
ip saddr 10.20.0.0/24 iifname \"podman1\" ip daddr 192.0.2.11 tcp dport 443 counter accept
ip saddr 10.20.0.0/24 iifname \"podman1\" ip daddr 10.0.0.5 tcp dport 8443 counter accept
ip saddr 10.20.0.2 iifname \"podman1\" ether saddr 02:fa:ee:5b:d4:53 counter accept
ip saddr 10.20.0.0/24 ip protocol tcp update @d_ci_runner { ip daddr . tcp dport } counter
ip saddr 10.20.0.0/24 counter drop";

    #[test]
    fn bash_golden_profile_rules_and_expected_chain() {
        let profile = fixture_profile();
        let pins = fixture_pins();
        let rules = compile_profile_rules(&profile, "podman1", &pins).unwrap();
        assert_eq!(rules.join("\n"), GOLDEN_RULES);
        // gw_mac parity pinned by the golden's MAC exemption line.
        assert_eq!(
            gw_mac(&profile.name, profile.gateway.ip).to_string(),
            "02:fa:ee:5b:d4:53"
        );
        let chain = compile_expected_profile_chain(&profile, "podman1", &pins).unwrap();
        assert_eq!(
            chain,
            format!("type filter hook forward priority -150; policy accept;\n{GOLDEN_RULES}")
        );
        assert_eq!(
            compile_expected_v6deny_chain(),
            "type filter hook forward priority -160; policy accept;\nmeta nfproto ipv6 counter drop"
        );
    }

    #[test]
    fn bash_golden_install_batch_all_four_combinations() {
        let profile = fixture_profile();
        let pins = fixture_pins();
        let rules = compile_profile_rules(&profile, "podman1", &pins).unwrap();
        let table_block = format!(
            "table inet egresslock {{\n    \
chain p_v6deny {{\n        type filter hook forward priority -160; policy accept;\n        \
meta nfproto ipv6 counter drop\n    }}\n    \
set d_ci_runner {{\n        type ipv4_addr . inet_service\n        flags dynamic,timeout\n        size 16384\n        timeout 24h\n    }}\n    \
chain p_ci_runner {{\n        type filter hook forward priority -150; policy accept;\n{}\n    }}\n}}\n",
            rules.join("\n")
        );
        // Frozen-Bash goldens: the flush lines appear only for chains
        // the existence probe found (EGL-106-D2).
        assert_eq!(
            compile_nft_install_batch(&profile, "podman1", &pins, true, true).unwrap(),
            format!(
                "flush chain inet egresslock p_v6deny\nflush chain inet egresslock p_ci_runner\n{table_block}"
            )
        );
        assert_eq!(
            compile_nft_install_batch(&profile, "podman1", &pins, true, false).unwrap(),
            format!("flush chain inet egresslock p_v6deny\n{table_block}")
        );
        assert_eq!(
            compile_nft_install_batch(&profile, "podman1", &pins, false, true).unwrap(),
            format!("flush chain inet egresslock p_ci_runner\n{table_block}")
        );
        assert_eq!(
            compile_nft_install_batch(&profile, "podman1", &pins, false, false).unwrap(),
            table_block
        );
    }

    #[test]
    fn missing_resolved_host_fails_closed() {
        let profile = fixture_profile();
        let mut pins = fixture_pins();
        pins.remove(&DirectHost::from_str("10.0.0.5").unwrap());
        let err = compile_profile_rules(&profile, "podman1", &pins).unwrap_err();
        assert_eq!(
            err,
            CompileError::MissingResolvedHost(DirectHost::from_str("10.0.0.5").unwrap())
        );
        // An empty resolved set is the same named refusal.
        let mut empty = fixture_pins();
        empty.insert(DirectHost::from_str("10.0.0.5").unwrap(), Vec::new());
        assert_eq!(
            compile_profile_rules(&profile, "podman1", &empty).unwrap_err(),
            CompileError::MissingResolvedHost(DirectHost::from_str("10.0.0.5").unwrap())
        );
        // Same refusal from the batch/chain/generation wrappers.
        assert!(compile_nft_install_batch(&profile, "podman1", &pins, true, true).is_err());
        assert!(compile_expected_profile_chain(&profile, "podman1", &pins).is_err());
    }

    #[test]
    fn bridge_if_injection_is_refused() {
        assert_eq!(validate_bridge_if("podman1"), Ok(()));
        for bad in [
            "",
            "po dman",
            "po\"dman",
            "po\tdman",
            "podman\n",
            "pödman",
            "pod\x7fman",
        ] {
            assert!(
                validate_bridge_if(bad).is_err(),
                "should reject bridge_if {bad:?}"
            );
            let profile = fixture_profile();
            let pins = fixture_pins();
            assert!(
                compile_profile_rules(&profile, bad, &pins).is_err(),
                "compiler should refuse bridge_if {bad:?}"
            );
        }
    }

    #[test]
    fn gw_dns_nameserver_validation() {
        assert_eq!(
            parse_gw_dns_nameservers(None).unwrap(),
            vec![StrictIpv4::from_str("169.254.1.1").unwrap()]
        );
        assert_eq!(
            parse_gw_dns_nameservers(Some("")).unwrap(),
            vec![StrictIpv4::from_str("169.254.1.1").unwrap()]
        );
        let dns = parse_gw_dns_nameservers(Some("169.254.1.1 10.0.0.53")).unwrap();
        assert_eq!(
            dns,
            vec![
                StrictIpv4::from_str("169.254.1.1").unwrap(),
                StrictIpv4::from_str("10.0.0.53").unwrap()
            ]
        );
        for bad in [
            " 169.254.1.1",
            "169.254.1.1 ",
            "169.254.1.1  10.0.0.53",
            "169.254.1.1\t10.0.0.53",
            "169.254.1.1 10.0.0.256",
            "169.254.1.1 010.0.0.53",
            "example.invalid",
        ] {
            assert!(
                parse_gw_dns_nameservers(Some(bad)).is_err(),
                "should reject GW_DNS_NAMESERVERS {bad:?}"
            );
        }
        // A double space is the shape error, a bad token the IPv4
        // error — each names itself.
        assert_eq!(
            parse_gw_dns_nameservers(Some("169.254.1.1  10.0.0.53")).unwrap_err(),
            GwDnsError::NotSingleSpaced
        );
        assert_eq!(
            parse_gw_dns_nameservers(Some("169.254.1.1 10.0.0.256")).unwrap_err(),
            GwDnsError::InvalidIpv4 {
                token: "10.0.0.256".to_owned()
            }
        );
    }

    /// Frozen-Bash golden: the full generated squid.conf (fixture
    /// entries, two DNS servers). The token line pins the EGL-393
    /// preimage byte-for-byte against `gw_generate_config`.
    const GOLDEN_SQUID_CONF: &str = "\
# Generated by egresslock from /home/op/.config/egresslock/ci-runner-allowlist — do not edit.\n\
http_port 3128\n\
# Explicit (never silent stock inherit): the idle origin-response timer\n\
# that closes long silent non-streaming requests.\n\
read_timeout 900 seconds\n\
pid_filename /tmp/squid.pid\n\
dns_nameservers 169.254.1.1 10.0.0.53\n\
shutdown_lifetime 2 seconds\n\
coredump_dir /var/spool/squid\n\
access_log stdio:/var/log/squid/access.log\n\
cache_log /var/log/squid/cache.log\n\
cache deny all\n\
# EGL-393-LIVE-PROBE BEGIN v1\n\
acl egl393_probe_dst dstdomain -n egresslock-probe.invalid\n\
deny_info 302:http://egresslock-probe.invalid/live/4e6383fba9cf15e931d4f8b50c9bc2d3881f5c84d5118a47bfd648dedd1fe2cf egl393_probe_dst\n\
http_access deny egl393_probe_dst\n\
# EGL-393-LIVE-PROBE END\n\
\n\
acl profile_subnet src 10.20.0.0/24\n\
acl allowlist dstdomain -n \"/etc/squid/egresslock/allowlist.domains.f0f81ec757e729072437bf9ad33cfea54ea59cd9ccd908655d268b3fec04614d\"\n\
acl port_443 port 443\n\
http_access allow profile_subnet allowlist port_443\n\
acl allowlist_p8443 dstdomain -n \"/etc/squid/egresslock/allowlist.p8443.0f6b59344151106a8964669088a2137ac221b84dc40a4ef390f3badcb77286e8\"\n\
acl port_p8443 port 8443\n\
http_access allow profile_subnet allowlist_p8443 port_p8443\n\
acl allowlist_p673 dstdomain -n \"/etc/squid/egresslock/allowlist.p673.3812fba71462759b2556d9c3467293a9fbfe33ea6eded541bb6b77bcbf9233ba\"\n\
acl port_p673 port 673\n\
http_access allow profile_subnet allowlist_p673 port_p673\n\
http_access deny all\n";

    #[test]
    fn bash_golden_squid_bundle() {
        let profile = fixture_profile();
        let entries = fixture_entries();
        let dns = fixture_dns();
        let bundle = compile_squid_bundle(
            &profile,
            "/home/op/.config/egresslock/ci-runner-allowlist",
            "/etc/squid/egresslock",
            &entries,
            &dns,
        )
        .unwrap();
        assert_eq!(bundle.squid_conf, GOLDEN_SQUID_CONF);
        // Stage order: domains group first, then ports first-seen
        // (8443 before 673), one file per group.
        let names: Vec<&str> = bundle.groups.iter().map(|g| g.basename.as_str()).collect();
        assert_eq!(
            names,
            vec![
                "allowlist.domains.f0f81ec757e729072437bf9ad33cfea54ea59cd9ccd908655d268b3fec04614d",
                "allowlist.p8443.0f6b59344151106a8964669088a2137ac221b84dc40a4ef390f3badcb77286e8",
                "allowlist.p673.3812fba71462759b2556d9c3467293a9fbfe33ea6eded541bb6b77bcbf9233ba",
            ]
        );
        // Group bytes pinned against the staged Bash files.
        assert_eq!(
            String::from_utf8(bundle.groups[0].content.clone()).unwrap(),
            "example.com\n.cdn.example\napi.example\n"
        );
        assert_eq!(
            String::from_utf8(bundle.groups[1].content.clone()).unwrap(),
            "service.example\n"
        );
        assert_eq!(
            String::from_utf8(bundle.groups[2].content.clone()).unwrap(),
            "other.example\n"
        );
        for group in &bundle.groups {
            assert_eq!(group.sha256_hex, to_hex(&sha256(&group.content)));
            assert!(verify_group_basename_and_bytes(
                &group.basename,
                &group.content
            ));
        }
        // Manifest: basename byte order (domains < p673 < p8443),
        // "<sha>  <name>\n" per line.
        assert_eq!(
            bundle.manifest,
            "f0f81ec757e729072437bf9ad33cfea54ea59cd9ccd908655d268b3fec04614d  \
allowlist.domains.f0f81ec757e729072437bf9ad33cfea54ea59cd9ccd908655d268b3fec04614d\n\
3812fba71462759b2556d9c3467293a9fbfe33ea6eded541bb6b77bcbf9233ba  \
allowlist.p673.3812fba71462759b2556d9c3467293a9fbfe33ea6eded541bb6b77bcbf9233ba\n\
0f6b59344151106a8964669088a2137ac221b84dc40a4ef390f3badcb77286e8  \
allowlist.p8443.0f6b59344151106a8964669088a2137ac221b84dc40a4ef390f3badcb77286e8\n"
        );
        // EGL-393 token pinned against the frozen Bash computation.
        assert_eq!(
            bundle.live_probe_token,
            "4e6383fba9cf15e931d4f8b50c9bc2d3881f5c84d5118a47bfd648dedd1fe2cf"
        );
        // Deterministic: identical inputs, identical bundle.
        let again = compile_squid_bundle(
            &profile,
            "/home/op/.config/egresslock/ci-runner-allowlist",
            "/etc/squid/egresslock",
            &entries,
            &dns,
        )
        .unwrap();
        assert_eq!(bundle, again);
    }

    /// Frozen-Bash golden: an EMPTY folded allowlist emits zero
    /// groups (no phantom allow rule), the manifest is empty, and
    /// the probe block still splices. Default DNS (empty override).
    #[test]
    fn bash_golden_empty_allowlist_bundle() {
        let profile = fixture_profile();
        let dns = parse_gw_dns_nameservers(Some("")).unwrap();
        let bundle = compile_squid_bundle(
            &profile,
            "/home/op/.config/egresslock/ci-runner-allowlist",
            "/etc/squid/egresslock",
            &[],
            &dns,
        )
        .unwrap();
        assert!(bundle.groups.is_empty());
        assert_eq!(bundle.manifest, "");
        assert_eq!(
            bundle.live_probe_token,
            "c84d59c78ad5a7811d33bae96f2c5ddbf19b7b2000de4f92aebc5d648085ad98"
        );
        assert_eq!(
            bundle.squid_conf,
            "\
# Generated by egresslock from /home/op/.config/egresslock/ci-runner-allowlist — do not edit.\n\
http_port 3128\n\
# Explicit (never silent stock inherit): the idle origin-response timer\n\
# that closes long silent non-streaming requests.\n\
read_timeout 900 seconds\n\
pid_filename /tmp/squid.pid\n\
dns_nameservers 169.254.1.1\n\
shutdown_lifetime 2 seconds\n\
coredump_dir /var/spool/squid\n\
access_log stdio:/var/log/squid/access.log\n\
cache_log /var/log/squid/cache.log\n\
cache deny all\n\
# EGL-393-LIVE-PROBE BEGIN v1\n\
acl egl393_probe_dst dstdomain -n egresslock-probe.invalid\n\
deny_info 302:http://egresslock-probe.invalid/live/c84d59c78ad5a7811d33bae96f2c5ddbf19b7b2000de4f92aebc5d648085ad98 egl393_probe_dst\n\
http_access deny egl393_probe_dst\n\
# EGL-393-LIVE-PROBE END\n\
\n\
acl profile_subnet src 10.20.0.0/24\n\
http_access deny all\n"
        );
    }

    #[test]
    fn group_basename_contract() {
        let bytes = b"example.com\n";
        let sha = to_hex(&sha256(bytes));
        let good = format!("allowlist.domains.{sha}");
        assert!(verify_group_basename_and_bytes(&good, bytes));
        let good_port = format!("allowlist.p443.{sha}");
        assert!(verify_group_basename_and_bytes(&good_port, bytes));
        // Hash mismatch: same shape, other bytes.
        assert!(!verify_group_basename_and_bytes(&good, b"other\n"));
        // Shape violations.
        for bad in [
            format!("allowlist.p0443.{sha}"),
            format!("allowlist.p0.{sha}"),
            format!("allowlist.p.{sha}"),
            format!("allowlist.p123456.{sha}"),
            format!("allowlist.domains.{}", sha.to_uppercase()),
            format!("allowlist.other.{sha}"),
            format!("notallowlist.domains.{sha}"),
            format!("allowlist.domains.{}extra", &sha[..63]),
            "allowlist.domains".to_owned(),
        ] {
            assert!(
                !verify_group_basename_and_bytes(&bad, bytes),
                "should reject basename {bad}"
            );
        }
    }

    #[test]
    fn squid_bundle_rejects_injected_display_strings() {
        let profile = fixture_profile();
        let entries = fixture_entries();
        let dns = fixture_dns();
        for src in ["", "/path/\nrm -rf", "/path/\u{7f}"] {
            assert_eq!(
                compile_squid_bundle(&profile, src, "/etc/squid/egresslock", &entries, &dns)
                    .unwrap_err(),
                CompileError::InvalidAllowlistSrc {
                    display: src.to_owned()
                }
            );
        }
        for cfg in ["", "/etc/squid/egl\"resslock", "/etc/squid/\nx"] {
            assert_eq!(
                compile_squid_bundle(&profile, "/src", cfg, &entries, &dns).unwrap_err(),
                CompileError::InvalidCfgDir {
                    display: cfg.to_owned()
                }
            );
        }
    }

    #[test]
    fn compile_generation_binds_the_bl2_digest() {
        let profile = fixture_profile();
        let pins = fixture_pins();
        let entries = fixture_entries();
        let dns = fixture_dns();
        let inputs = GenerationInputs {
            profile: &profile,
            bridge_if: "podman1",
            resolved_pins: &pins,
            v6_chain_exists: true,
            profile_chain_exists: false,
            allowlist_src_display: "/home/op/.config/egresslock/ci-runner-allowlist",
            cfg_dir_display: "/etc/squid/egresslock",
            folded_entries: &entries,
            gw_dns: &dns,
        };
        let gen = compile_generation(inputs).unwrap();
        assert_eq!(
            gen.nft_batch,
            compile_nft_install_batch(&profile, "podman1", &pins, true, false).unwrap()
        );
        assert_eq!(
            gen.expected_profile_chain,
            compile_expected_profile_chain(&profile, "podman1", &pins).unwrap()
        );
        assert_eq!(
            gen.live_probe_token,
            "4e6383fba9cf15e931d4f8b50c9bc2d3881f5c84d5118a47bfd648dedd1fe2cf"
        );
        // BL-2 preimage pinned: tag + expected chain + squid conf +
        // manifest, domain-separated.
        let mut names: Vec<&str> = gen
            .squid_groups
            .iter()
            .map(|g| g.basename.as_str())
            .collect();
        names.sort_unstable();
        names.dedup();
        let manifest: String = names
            .iter()
            .map(|n| {
                let sha = &n[n.rfind('.').expect("shaped above") + 1..];
                format!("{sha}  {n}\n")
            })
            .collect();
        let mut preimage = Vec::new();
        preimage.extend_from_slice(b"EGL-BL2 generation v1\n");
        preimage.extend_from_slice(gen.expected_profile_chain.as_bytes());
        preimage.extend_from_slice(b"\nsquid\n");
        preimage.extend_from_slice(gen.squid_conf.as_bytes());
        preimage.extend_from_slice(b"\nmanifest\n");
        preimage.extend_from_slice(manifest.as_bytes());
        assert_eq!(gen.digest.to_string(), to_hex(&sha256(&preimage)));
        // Deterministic across calls.
        let again = compile_generation(inputs).unwrap();
        assert_eq!(gen.digest, again.digest);
        // A different bridge changes the generation (and its digest).
        let other = GenerationInputs {
            bridge_if: "podman3",
            ..inputs
        };
        assert_ne!(compile_generation(other).unwrap().digest, gen.digest);
    }
}
