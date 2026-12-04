//! Pure `nft` listing analyzers (EGL-678 P2/D2).
//!
//! Bash-parity sources (frozen at `v0.13.0`):
//! - `canonicalize` (`egresslock:5026-5051`): trim ASCII whitespace
//!   per line, normalize `counter packets N bytes M` -> `counter`,
//!   `priority mangle - 10` -> `priority -160`,
//!   `priority mangle;` -> `priority -150;`, drop ONLY the listing's
//!   structure lines (`table `/`chain `/`}`/empty), preserving rule
//!   order (EGL-481-D1 drop-only filter: every unexpected leading
//!   token survives so tampered rules fail verify — X-34).
//! - `conntrack_accepted_set` (`:3454-3482`): a chain without the
//!   `ct state established,related counter accept` baseline is
//!   unusable.
//! - `chain_accepted_daddrs` (`:3425-3442`, EGL-307 /
//!   `REVOCATION_INVARIANT.md`): the two accept shapes the compiler
//!   emits — the TCP pin/gateway-hop shape and the port-53 DNS
//!   shape. Co-located with [`crate::compiler`] so revocation and
//!   compilation cannot drift.
//! - The pin-accept walk (`write_pin_record` / `verify_expected_rules`
//!   / `live_pin_daddr`, `:2711-2720`, `:3681-3691`, `:3201-3209`):
//!   same TCP shape, excluding the gateway hop's `ip == gw_ip`.
//! - `nft_table_chain_names` / `nft_table_set_names`
//!   (`:4881-4901`, EGL-518-D4 / EGL-376-D-TEARDOWN) and
//!   `unexpected_chains` (`:4911-4929`, EGL-502-D3 / EGL-481).
//! - `nft_priority_value` (`:5060-5086`): named priority aliases
//!   (`raw=-300`, `mangle=-150`, `dstnat=-100`, `filter=0`,
//!   `srcnat=100`, `security=225`) with `+/-offset` forms.
//! - The `EGL-588` foreign forward-hook state machine
//!   (`verify_no_early_foreign_hooks`' awk, `:5115-5254`,
//!   ARC-52-D3): quote-stripping with cross-line string state,
//!   exact `table <fam> <tbl> {` / `chain <ch> {` header shapes at
//!   the right depth, `device <name>` before `priority`, and a
//!   fail-closed `Err` on EVERY unattributable shape (unclosed
//!   quote, depth mismatch, nested/malformed header, duplicate
//!   forward hook, unparseable priority on ANY hook including this
//!   kit's own table). Exemptions: `inet egresslock` and hooks with
//!   priority > -150 (Netavark's `filter` = 0).
//! - `parse_denied_direct_set` (`denied_direct_parse_sorted` +
//!   `cmd_denied_direct`'s header cut, `:9236-9300`, `:9332-9341`,
//!   EGL-376): capacity from the pre-`elements` header, the
//!   `elements = { ... }` block with comma/pending continuation
//!   handling, per-element `timeout`/`expires` stripping, strict
//!   octet/port validation (leading zeros, ranges), numeric
//!   `(ip, port)` sort.
//!
//! Deliberate tightenings over the Bash text tools (fail-closed,
//! none reachable with engine-legal or real-`nft` output): the
//! subnet match in the accepted-daddr walks is a LITERAL string
//! compare (Bash interpolated the CIDR into a regex, so its dots
//! were wildcards), an accept line whose captured daddr or dport is
//! not a strict address/port is skipped instead of echoed raw (the
//! downstream count/zip checks then fail closed), a captured port
//! compares numerically (nft never prints leading zeros), a
//! `priority` offset that overflows 64-bit arithmetic fails closed
//! (Bash's `$(( ))` silently wrapped), the drop-set parser
//! deduplicates entries (an nft set cannot hold duplicates; only a
//! crafted listing could), and a declared `size` that does not fit
//! 64 bits is treated as absent (Bash's arithmetic wrapped to a
//! garbage threshold).

use std::fmt;
use std::str::FromStr;

use crate::compiler::NFT_TABLE;
use crate::net::{Port, ProfileSubnet, StrictIpv4};
use crate::policy::ProfileName;

/// ASCII `[[:space:]]` (POSIX): the exact set the Bash regexes and
/// `awk` splits match — never Unicode whitespace.
fn is_ascii_space(b: u8) -> bool {
    matches!(b, b' ' | b'\t' | b'\x0b' | b'\x0c' | b'\r' | b'\n')
}

fn trim_ascii(s: &str) -> &str {
    let bytes = s.as_bytes();
    let start = bytes
        .iter()
        .position(|b| !is_ascii_space(*b))
        .unwrap_or(bytes.len());
    let end = bytes
        .iter()
        .rposition(|b| !is_ascii_space(*b))
        .map_or(start, |p| p + 1);
    &s[start..end]
}

fn is_ascii_control(b: u8) -> bool {
    b < 0x20 || b == 0x7f
}

/// Split on ASCII whitespace RUNS (the `awk` `/[[:space:]]+/`
/// separator semantics), dropping the empty pieces runs produce.
fn split_ws_runs(line: &str) -> Vec<&str> {
    line.split(|c: char| c.is_ascii() && is_ascii_space(c as u8))
        .filter(|p| !p.is_empty())
        .collect()
}

/// One `s/counter packets [0-9]+ bytes [0-9]+/counter/` per line
/// (sed without `g`): the LEFTMOST fully-matching occurrence — a
/// candidate whose digits do not follow is retried from the next
/// byte, exactly like the regex engine.
fn normalize_counter(line: &str) -> String {
    const NEEDLE: &str = "counter packets ";
    let bytes = line.as_bytes();
    let mut from = 0;
    while let Some(rel) = line[from..].find(NEEDLE) {
        let pos = from + rel;
        let rest = &bytes[pos + NEEDLE.len()..];
        let n = rest.iter().take_while(|b| b.is_ascii_digit()).count();
        if n == 0 {
            from = pos + 1;
            continue;
        }
        let Some(tail) = line[pos + NEEDLE.len() + n..].strip_prefix(" bytes ") else {
            from = pos + 1;
            continue;
        };
        let m = tail.bytes().take_while(|b| b.is_ascii_digit()).count();
        if m == 0 {
            from = pos + 1;
            continue;
        }
        return format!("{}counter{}", &line[..pos], &tail[m..]);
    }
    line.to_owned()
}

/// Canonicalize an `nft` chain listing to its semantic content,
/// preserving rule order (`canonicalize` parity, `egresslock:5026-5051`).
///
/// Real output indents rules and expands counters/priority aliases;
/// this trims each line's ASCII whitespace, normalizes the counter
/// and `mangle` priority spellings, and drops only the `table `/`
/// chain `/`}`/empty structure lines — every rule line is kept, so
/// a reordered or tampered rule set compares unequal (R-003-7 /
/// EGL-481-D1). The result carries no trailing newline: Bash's
/// command substitution stripped it before every equality check.
#[must_use]
pub fn canonicalize_nft_chain(raw_listing: &str) -> String {
    let mut out: Vec<String> = Vec::new();
    for line in raw_listing.split('\n') {
        let trimmed = trim_ascii(line);
        let normalized = normalize_counter(trimmed)
            .replacen("priority mangle - 10", "priority -160", 1)
            .replacen("priority mangle;", "priority -150;", 1);
        // `grep -vE '^(table |chain |\}|$)'` — drop ONLY the listing's
        // structure; every other leading token survives (X-34).
        let is_structure = normalized.is_empty()
            || normalized.starts_with("table ")
            || normalized.starts_with("chain ")
            || normalized.starts_with('}');
        if !is_structure {
            out.push(normalized);
        }
    }
    out.join("\n")
}

/// A chain is unusable unless the saddr+bridge established/related
/// baseline accept survives (`conntrack_accepted_set`'s grep,
/// `egresslock:3478`).
#[must_use]
pub fn chain_has_established_baseline(canon_chain: &str) -> bool {
    canon_chain
        .lines()
        .any(|l| l.contains("ct state established,related counter accept"))
}

/// The daddr set a canonical chain accepts for `port`
/// (`chain_accepted_daddrs` parity, `egresslock:3425-3442`, EGL-307).
///
/// Matches both emitted accept shapes — the TCP
/// `ip saddr <subnet> iifname "<dev>" ip daddr <ip> tcp dport <port>
/// counter accept` and the DNS
/// `ip saddr <subnet> iifname "<dev>" ip daddr <ip> meta l4proto
/// { tcp, udp } th dport <port> counter accept` — returning the
/// captured daddrs in order. A new accept shape in
/// [`crate::compiler::compile_profile_rules`] must join THIS walk
/// (they stay paired; `REVOCATION_INVARIANT.md`).
///
/// Tightenings (documented in the module doc): the subnet is matched
/// literally, and a captured daddr that is not a strict IPv4 is
/// skipped (never emitted by the compiler; its absence makes the
/// downstream count/zip checks fail closed).
#[must_use]
pub fn chain_accepted_daddrs(
    canon_chain: &str,
    subnet: ProfileSubnet,
    port: Port,
) -> Vec<StrictIpv4> {
    let mut out = Vec::new();
    for line in canon_chain.lines() {
        for shape in [PinShape::Tcp, PinShape::Dns] {
            if let Some((daddr, dport)) = match_pin_shape(line, &subnet.to_string(), shape) {
                // Numeric compare (nft never prints leading zeros).
                if dport.parse::<u16>() == Ok(port.value()) {
                    if let Ok(ip) = StrictIpv4::from_str(daddr) {
                        out.push(ip);
                    }
                }
                break;
            }
        }
    }
    out
}

/// The pin-accept walk shared by `write_pin_record`,
/// `verify_expected_rules`, and `live_pin_daddr`
/// (`egresslock:2711-2720`, `:3681-3691`, `:3201-3209`): every TCP
/// accept of the pin shape, excluding the DNS-to-bridge rule and the
/// static gateway hop (`ip == gw_ip`), in order.
#[must_use]
pub fn extract_chain_pin_accepts(
    canon_chain: &str,
    subnet: ProfileSubnet,
    gw_ip: StrictIpv4,
) -> Vec<(StrictIpv4, Port)> {
    let mut out = Vec::new();
    for line in canon_chain.lines() {
        if let Some((daddr, dport)) = match_pin_shape(line, &subnet.to_string(), PinShape::Tcp) {
            let Ok(ip) = StrictIpv4::from_str(daddr) else {
                continue;
            };
            if ip == gw_ip {
                continue;
            }
            // The Bash walk captured the rendered spelling and zipped
            // it against the canonical decimal strings, so a captured
            // port nft could not have printed (leading zeros) is
            // skipped — the downstream count check fails closed.
            if dport.parse::<u16>().is_ok_and(|v| v.to_string() == dport) {
                if let Ok(port) = Port::from_str(dport) {
                    out.push((ip, port));
                }
            }
        }
    }
    out
}

/// The EGL-365-D14 resolve-hint walk: every TCP accept of the pin
/// shape in order, excluding ONLY the actual gateway hop
/// (`daddr == gw_ip` AND `dport == gw_port`). Unlike
/// [`extract_chain_pin_accepts`], a service hosted on the gateway IP
/// at another port is a real direct pin (R-EGL-365-18 F-A).
#[must_use]
pub fn extract_chain_pin_accepts_excluding_gateway_hop(
    canon_chain: &str,
    subnet: ProfileSubnet,
    gw_ip: StrictIpv4,
    gw_port: Port,
) -> Vec<(StrictIpv4, Port)> {
    let mut out = Vec::new();
    for line in canon_chain.lines() {
        if let Some((daddr, dport)) = match_pin_shape(line, &subnet.to_string(), PinShape::Tcp) {
            let Ok(ip) = StrictIpv4::from_str(daddr) else {
                continue;
            };
            if dport.parse::<u16>().is_ok_and(|v| v.to_string() == dport) {
                if let Ok(port) = Port::from_str(dport) {
                    if ip == gw_ip && port == gw_port {
                        continue;
                    }
                    out.push((ip, port));
                }
            }
        }
    }
    out
}

#[derive(Clone, Copy)]
enum PinShape {
    Tcp,
    Dns,
}

/// Match `^ip saddr <subnet> iifname "<dev>" ip daddr <daddr> …$`
/// for one shape, returning the raw captured daddr/dport tokens.
fn match_pin_shape<'a>(line: &'a str, subnet: &str, shape: PinShape) -> Option<(&'a str, &'a str)> {
    let prefix = format!("ip saddr {subnet} iifname \"");
    let rest = line.strip_prefix(&prefix)?;
    let close = rest.find('"')?;
    if close == 0 {
        return None; // `[^"]+` requires a non-empty device token
    }
    let after_quote = rest.get(close + 1..)?;
    let after_quote = after_quote.strip_prefix(" ip daddr ")?;
    let daddr_end = after_quote
        .bytes()
        .position(|b| !(b.is_ascii_digit() || b == b'.'))
        .unwrap_or(after_quote.len());
    let daddr = &after_quote[..daddr_end];
    if daddr.is_empty() {
        return None;
    }
    let tail = match shape {
        PinShape::Tcp => after_quote[daddr_end..].strip_prefix(" tcp dport ")?,
        PinShape::Dns => {
            after_quote[daddr_end..].strip_prefix(" meta l4proto { tcp, udp } th dport ")?
        }
    };
    let n = tail.bytes().take_while(|b| b.is_ascii_digit()).count();
    let dport = &tail[..n];
    if n > 0 && &tail[n..] == " counter accept" {
        Some((daddr, dport))
    } else {
        None
    }
}

/// The chain-header walk (`nft_table_chain_names`,
/// `egresslock:4881-4893`, EGL-518-D4): every `chain <name> {`
/// header in a table listing, in listing order. Sets, maps, and
/// rule lines are ignored; the caller owns readability.
#[must_use]
pub fn nft_table_chain_names(table_listing: &str) -> Vec<String> {
    object_names(table_listing, "chain")
}

/// The set-name walk (`nft_table_set_names`, `egresslock:4896-4901`,
/// EGL-376-D-TEARDOWN): every `set <name> {` header, in listing
/// order — separate from the chain walk so a drop-record set is
/// never reported as a foreign chain.
#[must_use]
pub fn nft_table_set_names(table_listing: &str) -> Vec<String> {
    object_names(table_listing, "set")
}

/// `^[[:space:]]*(chain|set)[[:space:]]+([^[:space:]{}]+)` parity.
fn object_names(table_listing: &str, keyword: &str) -> Vec<String> {
    let mut out = Vec::new();
    for line in table_listing.split('\n') {
        let is_ws = |c: char| c.is_ascii() && is_ascii_space(c as u8);
        let trimmed = line.trim_start_matches(is_ws);
        let Some(rest) = trimmed.strip_prefix(keyword) else {
            continue;
        };
        let Some(first) = rest.bytes().next() else {
            continue;
        };
        if !is_ascii_space(first) {
            continue; // `chainsaw` / `setx` are not object headers
        }
        let after_ws = rest.trim_start_matches(is_ws);
        let name_end = after_ws
            .bytes()
            .position(|b| is_ascii_space(b) || b == b'{' || b == b'}')
            .unwrap_or(after_ws.len());
        if name_end > 0 {
            out.push(after_ws[..name_end].to_owned());
        }
    }
    out
}

/// The EGL-481 unexpected-chain enumeration against a caller-derived
/// expected-chain list (`unexpected_chains` parity,
/// `egresslock:4911-4929`, EGL-502-D3): live chain names not in
/// `expected_chains`, in listing order — a foreign chain (empty,
/// populated, or hooked) is a live writer the engine did not install.
///
/// The caller owns the derivation: EGL-481-D2 pins the expected set as
/// the raw `*.conf` basenames (including `all.conf`/unusable names
/// that `ProfileName` cannot express), so this takes chain-name
/// strings rather than parsed profile names.
#[must_use]
pub fn unexpected_table_chains_with_expected(
    table_listing: &str,
    expected_chains: &[String],
) -> Vec<String> {
    nft_table_chain_names(table_listing)
        .into_iter()
        .filter(|name| !expected_chains.contains(name))
        .collect()
}

/// The shared EGL-481 unexpected-chain enumeration
/// (`unexpected_chains` parity, `egresslock:4911-4929`,
/// EGL-502-D3): live chain names not expected for the shared
/// `p_v6deny` chain plus every configured profile's own chain, in
/// listing order — a foreign chain (empty, populated, or hooked) is
/// a live writer the engine did not install.
#[must_use]
pub fn unexpected_table_chains(
    table_listing: &str,
    conf_profile_names: &[ProfileName],
) -> Vec<String> {
    let mut expected: Vec<String> = vec![crate::compiler::NFT_V6DENY_CHAIN.to_owned()];
    expected.extend(
        conf_profile_names
            .iter()
            .map(crate::compiler::nft_chain_name),
    );
    unexpected_table_chains_with_expected(table_listing, &expected)
}

/// Numeric value of an `nft` `priority <spec>` rendering
/// (`nft_priority_value` parity, `egresslock:5060-5086`): bare
/// signed integers, or a named alias optionally followed by
/// `<sign>[ws]<digits>`. `None` means the spec cannot be judged.
///
/// Tightening: an offset that overflows 64-bit arithmetic returns
/// `None` (Bash's `$(( ))` silently wrapped to a nonsense value the
/// exemption check then compared; real `nft` never prints one).
#[must_use]
pub fn nft_priority_value(spec: &str) -> Option<i64> {
    let spec = trim_ascii(spec);
    if spec.is_empty() {
        return None;
    }
    let bytes = spec.as_bytes();
    // `^-?[0-9]+$`
    let digits = if bytes[0] == b'-' { &bytes[1..] } else { bytes };
    if !digits.is_empty() && digits.iter().all(|b| b.is_ascii_digit()) {
        return spec.parse::<i64>().ok();
    }
    // `^([a-z]+)[[:space:]]+([+-])[[:space:]]*([0-9]+)$` — when the
    // whole spec does not take the alias+offset shape, the BASE is
    // the entire spec (a bare alias like `mangle`).
    let mut base = spec;
    let mut offset: i64 = 0;
    if let Some(space) = spec.bytes().position(is_ascii_space) {
        let head = &spec[..space];
        if !head.is_empty() && head.bytes().all(|b| b.is_ascii_lowercase()) {
            let tail = trim_ascii_start(&spec[space..]);
            let sign = *tail.as_bytes().first()?;
            if sign == b'+' || sign == b'-' {
                let value = trim_ascii_start(&tail[1..]);
                if !value.is_empty() && value.bytes().all(|b| b.is_ascii_digit()) {
                    let magnitude: i64 = value.parse().ok()?;
                    offset = if sign == b'-' {
                        magnitude.checked_neg()?
                    } else {
                        magnitude
                    };
                    base = head;
                }
            }
        }
    }
    let anchor: i64 = match base {
        "raw" => -300,
        "mangle" => -150,
        "dstnat" => -100,
        "filter" => 0,
        "srcnat" => 100,
        "security" => 225,
        _ => return None,
    };
    anchor.checked_add(offset)
}

fn trim_ascii_start(s: &str) -> &str {
    let start = s
        .as_bytes()
        .iter()
        .position(|b| !is_ascii_space(*b))
        .unwrap_or(s.len());
    &s[start..]
}

/// One foreign `FORWARD`-hook base chain found in a ruleset listing.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct ForeignForwardHook {
    /// The nft family (`inet`, `ip`, …).
    pub family: String,
    /// The declaring table's name.
    pub table: String,
    /// The base chain's name.
    pub chain: String,
    /// The priority spec as printed (whitespace-collapsed).
    pub raw_priority: String,
    /// The resolved numeric priority (<= -150: at or before this
    /// kit's profile chains).
    pub priority_val: i64,
}

/// The `EGL-588` fail-closed verdict: the ruleset listing cannot be
/// attributed to tables and chains (unclosed quote, brace depth
/// mismatch, nested/malformed header, duplicate forward hook, or
/// unparseable priority) — no drift result is ever reported as
/// green.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct RulesetAttributionError;

impl fmt::Display for RulesetAttributionError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(
            "cannot attribute the nft ruleset listing to a table and chain; the policy could not be checked",
        )
    }
}

impl std::error::Error for RulesetAttributionError {}

/// The step-4 scan result: every attributable foreign hook seen before
/// the first unattributable detail, plus the attribution verdict.
///
/// The frozen walk (`egresslock:5241-5259`) prints each foreign-hook
/// line as it iterates the already-collected hits, then prints the
/// cannot-attribute line when a later priority does not parse. A
/// single `Result` cannot carry the warnings that preceded the error,
/// so the runtime takes both halves from here and renders them in
/// order — one line never hides the other.
#[derive(Clone, PartialEq, Eq, Debug, Default)]
pub struct ForeignHookScan {
    /// Foreign hooks attributable in listing order (already filtered
    /// to priority <= -150 outside the kit table).
    pub hooks: Vec<ForeignForwardHook>,
    /// At least one hit's priority could not be parsed; the listing
    /// is unattributable. Hooks collected before it stay present.
    pub attribution_failed: bool,
}

/// Fail closed on early foreign `FORWARD` hooks
/// (`verify_no_early_foreign_hooks`' awk parity, `egresslock:5115-5254`,
/// ARC-52-D3 + EGL-588).
///
/// `nft` accept is NOT terminal across base chains: another table's
/// forward-hook drop at the same or earlier priority silently
/// overrides this kit's accepts. This walks the whole
/// `nft list ruleset` with a quote-stripping, depth-tracking state
/// machine and returns every foreign `type filter hook forward` base
/// chain at priority <= -150, in listing order. Exempt: this kit's
/// own `inet egresslock` table and later-priority hooks (Netavark's
/// `filter` = 0).
///
/// A structurally bad listing (unclosed quote/brace, malformed
/// header) has no trustworthy hits at all; an unparseable priority
/// stops the walk at that hit but keeps the hooks that preceded it —
/// exactly the frozen two-line output.
#[must_use]
pub fn scan_early_foreign_forward_hooks(ruleset: &str) -> ForeignHookScan {
    let mut scan = ForeignHookScan::default();
    if ruleset.is_empty() {
        return scan;
    }
    let mut st = ScanState::default();
    let mut hits: Vec<(String, String, String, String)> = Vec::new();
    for line in ruleset.split('\n') {
        st.scan_line(line, &mut hits);
    }
    if st.in_quote || st.depth != 0 {
        st.bad = true;
    }
    if st.bad {
        // The frozen awk exits 2 before the hit loop: a structurally
        // unattributable listing yields no hook warnings.
        scan.attribution_failed = true;
        return scan;
    }
    for (family, table, chain, raw_priority) in hits {
        let Some(priority_val) = nft_priority_value(&raw_priority) else {
            scan.attribution_failed = true;
            break;
        };
        if family == "inet" && table == NFT_TABLE {
            continue;
        }
        if priority_val > -150 {
            continue;
        }
        scan.hooks.push(ForeignForwardHook {
            family,
            table,
            chain,
            raw_priority,
            priority_val,
        });
    }
    scan
}

/// The strict form of [`scan_early_foreign_forward_hooks`]: hooks or
/// an attribution error, with no partial list.
///
/// # Errors
/// [`RulesetAttributionError`] on ANY unattributable shape — a
/// comment can never fake a header (quoted data is stripped before
/// structure matching), a truncated listing is never "no foreign
/// hooks", and an unparseable priority fails closed even on this
/// kit's own chains.
pub fn find_early_foreign_forward_hooks(
    ruleset: &str,
) -> Result<Vec<ForeignForwardHook>, RulesetAttributionError> {
    let scan = scan_early_foreign_forward_hooks(ruleset);
    if scan.attribution_failed {
        return Err(RulesetAttributionError);
    }
    Ok(scan.hooks)
}

#[derive(Default)]
struct ScanState {
    /// Inside a `"..."` string (survives across lines: a newline
    /// inside a string is data).
    in_quote: bool,
    /// The previous character inside a string was a backslash.
    escaped: bool,
    /// Current brace depth (0 = above any table, 1 = table body,
    /// 2 = chain body, >2 = nested set/map/anonymous-set block).
    depth: i64,
    in_chain: bool,
    in_forward: bool,
    family: String,
    table: String,
    chain: String,
    priority: String,
    bad: bool,
}

impl ScanState {
    fn scan_line(&mut self, line: &str, hits: &mut Vec<(String, String, String, String)>) {
        // Rule 1: an unquoted line that starts a header is judged as
        // one — a table/chain name with a newline renders its
        // remainder as such a line, so the exact-token rule applies
        // here, BEFORE quote stripping.
        if !self.in_quote && starts_header(line) {
            let tokens = split_ws_runs(trim_ascii_start(line));
            if tokens.first().is_some_and(|t| *t == "table") {
                if self.depth != 0
                    || tokens.len() < 4
                    || tokens[3] != "{"
                    || tokens[1].bytes().any(|b| b == b'"' || is_ascii_control(b))
                    || tokens[2].bytes().any(|b| b == b'"' || is_ascii_control(b))
                {
                    self.bad = true;
                    return;
                }
                self.family = tokens[1].to_owned();
                self.table = tokens[2].to_owned();
                self.depth = 1;
                self.in_chain = false;
                self.in_forward = false;
                self.priority.clear();
            } else {
                if self.depth != 1
                    || self.in_chain
                    || tokens.len() < 3
                    || tokens[2] != "{"
                    || tokens[1].bytes().any(|b| b == b'"' || is_ascii_control(b))
                {
                    self.bad = true;
                    return;
                }
                self.chain = tokens[1].to_owned();
                self.depth = 2;
                self.in_chain = true;
                self.in_forward = false;
                self.priority.clear();
            }
            return;
        }
        let stripped = self.strip_quotes(line);
        // A close brace at the start of the stripped line, followed
        // by one whitespace byte or end-of-line (a SEARCH — content
        // after that one space does not matter).
        if is_close_brace_line(&stripped) {
            if self.depth == 2 {
                if self.in_chain {
                    if self.in_forward {
                        hits.push((
                            self.family.clone(),
                            self.table.clone(),
                            self.chain.clone(),
                            self.priority.clone(),
                        ));
                    }
                    self.in_chain = false;
                }
                self.depth = 1;
            } else if self.depth == 1 {
                if self.in_chain || self.family.is_empty() {
                    self.bad = true;
                    return;
                }
                self.depth = 0;
                self.family.clear();
                self.table.clear();
            } else if self.depth > 2 {
                self.depth -= 1;
            } else {
                self.bad = true;
            }
            return;
        }
        // The exact chain-declaration shape: leading space, exact
        // tokens, optional `device <name>` before `priority`.
        if let Some(rest) = strip_forward_declaration(&stripped) {
            let rest = strip_optional_device(&rest);
            let Some(spec) = priority_clause(&rest) else {
                self.bad = true;
                return;
            };
            if !self.in_chain || self.in_forward {
                self.bad = true;
                return;
            }
            self.in_forward = true;
            self.priority = spec;
            return;
        }
        // A forward declaration that is not the exact shape is not
        // foreign grammar to guess at — unattributable.
        if starts_loose_forward(&stripped) {
            self.bad = true;
            return;
        }
        // Track table-level blocks and inline anonymous-set braces
        // so only a real close ends one.
        let opens = stripped.bytes().filter(|b| *b == b'{').count() as i64;
        let closes = stripped.bytes().filter(|b| *b == b'}').count() as i64;
        self.depth += opens - closes;
        if self.depth < 0
            || (self.in_chain && self.depth < 2)
            || (!self.in_chain && !self.family.is_empty() && self.depth < 1)
        {
            self.bad = true;
            self.depth = 0;
        }
    }

    /// The awk `strip` parity: remove quoted regions, with the
    /// in-string/escape state surviving across lines.
    fn strip_quotes(&mut self, line: &str) -> String {
        if !self.in_quote && !line.contains('"') {
            return line.to_owned();
        }
        let mut out = String::new();
        for c in line.chars() {
            if self.in_quote {
                if self.escaped {
                    self.escaped = false;
                } else if c == '\\' {
                    self.escaped = true;
                } else if c == '"' {
                    self.in_quote = false;
                }
            } else if c == '"' {
                self.in_quote = true;
                self.escaped = false;
            } else {
                out.push(c);
            }
        }
        out
    }
}

/// `^[[:space:]]*(table|chain)[[:space:]]` — judged before stripping:
/// a word at end-of-line (no trailing whitespace byte) is NOT a
/// header, exactly like the awk regex.
fn starts_header(line: &str) -> bool {
    let trimmed = trim_ascii_start(line);
    let bytes = trimmed.as_bytes();
    (bytes.starts_with(b"table") || bytes.starts_with(b"chain"))
        && bytes.get(5).is_some_and(|b| is_ascii_space(*b))
}

/// `^[[:space:]]*\}([[:space:]]|$)` on the stripped line — a SEARCH,
/// so a `}` followed by one whitespace byte then ANY content is a
/// close line.
fn is_close_brace_line(stripped: &str) -> bool {
    let trimmed = trim_ascii_start(stripped);
    let bytes = trimmed.as_bytes();
    bytes.first() == Some(&b'}') && (bytes.len() == 1 || is_ascii_space(bytes[1]))
}

/// `^[[:space:]]+type[[:space:]]+filter[[:space:]]+hook[[:space:]]+forward([[:space:]]|$)`
/// — leading whitespace REQUIRED (the chain body always indents),
/// then the exact token run. Returns the remainder after the
/// whitespace run that follows `forward` (the shape check needs a
/// whitespace byte or end-of-line there; `strip_word` enforcing a
/// trailing run covers both).
fn strip_forward_declaration(stripped: &str) -> Option<String> {
    if !stripped
        .as_bytes()
        .first()
        .is_some_and(|b| is_ascii_space(*b))
    {
        return None;
    }
    let rest = strip_word(trim_ascii_start(stripped), "type")?;
    let rest = strip_word(&rest, "filter")?;
    let rest = strip_word(&rest, "hook")?;
    let rest = strip_word(&rest, "forward")?;
    Some(rest)
}

/// Strip `word` + a whitespace run from the head of `s`.
fn strip_word(s: &str, word: &str) -> Option<String> {
    let rest = s.strip_prefix(word)?;
    let first = rest.as_bytes().first()?;
    if !is_ascii_space(*first) {
        return None;
    }
    Some(trim_ascii_start(rest).to_owned())
}

/// The optional `device <name>` token (nft(8) renders device-bound
/// base chains as `hook forward device <name> priority <val>`):
/// after `device[[:space:]]+`, either `priority` follows directly
/// (a quoted device name was already stripped, collapsing the token)
/// or one more token — the device name — is dropped with its
/// trailing whitespace run.
fn strip_optional_device(rest: &str) -> String {
    let Some(after) = rest.strip_prefix("device") else {
        return rest.to_owned();
    };
    if !after.as_bytes().first().is_some_and(|b| is_ascii_space(*b)) {
        return rest.to_owned();
    }
    let after_device = trim_ascii_start(after);
    // `^priority([[:space:]]|;)` — the remainder is already the
    // priority clause.
    let is_priority = after_device.strip_prefix("priority").is_some_and(|tail| {
        tail.as_bytes()
            .first()
            .is_some_and(|b| is_ascii_space(*b) || *b == b';')
    });
    if is_priority {
        return after_device.to_owned();
    }
    // `^[^[:space:];]+[[:space:]]+` — drop the device-name token.
    let tok_end = after_device
        .bytes()
        .position(|b| is_ascii_space(b) || b == b';')
        .unwrap_or(after_device.len());
    if tok_end < after_device.len() && is_ascii_space(after_device.as_bytes()[tok_end]) {
        return trim_ascii_start(&after_device[tok_end..]).to_owned();
    }
    after_device.to_owned()
}

/// `^priority[[:space:]]+[^;]+;` — validate the shape and return the
/// spec with whitespace runs collapsed to single spaces (the awk's
/// `match` + `gsub` + trim extraction; a spec that collapses to
/// nothing never passes the caller's fail-closed rules).
fn priority_clause(rest: &str) -> Option<String> {
    let after = rest.strip_prefix("priority")?;
    if !after.as_bytes().first().is_some_and(|b| is_ascii_space(*b)) {
        return None;
    }
    let spec = trim_ascii_start(after);
    let end = spec.find(';')?;
    if end == 0 {
        return None;
    }
    Some(collapse_ws(&spec[..end]))
}

fn collapse_ws(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut in_run = false;
    for c in s.chars() {
        if c.is_ascii() && is_ascii_space(c as u8) {
            if !in_run {
                out.push(' ');
                in_run = true;
            }
        } else {
            out.push(c);
            in_run = false;
        }
    }
    trim_ascii(&out).to_owned()
}

/// `^[[:space:]]*type[[:space:]]+filter[[:space:]]+hook[[:space:]]+forward`
/// — any forward declaration that did NOT take the exact shape.
fn starts_loose_forward(stripped: &str) -> bool {
    let trimmed = trim_ascii_start(stripped);
    strip_word(trimmed, "type")
        .and_then(|r| strip_word(&r, "filter"))
        .and_then(|r| strip_word(&r, "hook"))
        .is_some_and(|r| r.starts_with("forward"))
}

/// One parsed drop-record set listing (EGL-376).
#[derive(Clone, PartialEq, Eq, Debug, Default)]
pub struct ParsedDropSet {
    /// The declared `size <N>` capacity from the set header, when
    /// present (the full-record warning's threshold).
    pub capacity: Option<usize>,
    /// The set's `(address, port)` entries, numerically sorted by
    /// `(ip bits, port value)` and deduplicated — an nft set cannot
    /// hold duplicates; only a crafted listing could.
    pub entries: Vec<(StrictIpv4, Port)>,
}

/// Parse an `nft list set` listing of the per-profile drop-record set
/// (`denied_direct_parse_sorted` + `cmd_denied_direct`'s header cut,
/// `egresslock:9236-9297`, `:9340-9350`, EGL-376).
///
/// The capacity comes from the header lines before the line-anchored
/// `elements =` assignment (never a substring match — a set named
/// `d_elements` must not truncate the header), so a per-element
/// `timeout` never reads as the set default. The `elements = { … }`
/// block is parsed with the awk's comma/pending continuation
/// semantics, per-element `timeout`/`expires` stripping, strict octet
/// validation (no leading zeros, <= 255, exactly four), and port
/// validation (decimal, no leading-zero spellings kept, 1..= 65535).
/// Unparseable elements are skipped — the Bash view listed only
/// well-formed entries.
///
/// Tightening: a declared `size` whose digits do not fit 64 bits is
/// treated as absent (Bash's `$(( ))` silently wrapped to a garbage
/// threshold; real `nft` never prints one).
#[must_use]
pub fn parse_denied_direct_set(set_listing: &str) -> ParsedDropSet {
    ParsedDropSet {
        capacity: header_capacity(set_listing),
        entries: parse_elements(set_listing),
    }
}

/// `(^|[[:space:]])size[[:space:]]+([0-9]+)` over the header blob —
/// the lines before the line-anchored `elements =` assignment, with
/// the joining newline counting as a space (Bash regex over the
/// multi-line string). Leftmost match.
fn header_capacity(set_listing: &str) -> Option<usize> {
    let mut header = String::new();
    for line in set_listing.split('\n') {
        if is_elements_assignment(line) {
            break;
        }
        header.push_str(line);
        header.push('\n');
    }
    let bytes = header.as_bytes();
    for i in 0..bytes.len() {
        if !(i == 0 || is_ascii_space(bytes[i - 1])) || !bytes[i..].starts_with(b"size") {
            continue;
        }
        let after = &bytes[i + 4..];
        let ws = after.iter().take_while(|b| is_ascii_space(**b)).count();
        if ws == 0 {
            continue; // `size[[:space:]]+` — at least one space
        }
        let digits = &after[ws..];
        let n = digits.iter().take_while(|b| b.is_ascii_digit()).count();
        if n == 0 {
            continue;
        }
        let digits = std::str::from_utf8(&digits[..n]).ok()?;
        return digits.parse::<usize>().ok();
    }
    None
}

/// `^[[:space:]]*elements[[:space:]]*=` — the header CUT: ends the
/// capacity header without requiring the block's `{` (a malformed
/// `elements =` line still stops the header scan, exactly like the
/// Bash header awk).
fn is_elements_assignment(line: &str) -> bool {
    let trimmed = trim_ascii_start(line);
    let Some(rest) = trimmed.strip_prefix("elements") else {
        return false;
    };
    trim_ascii_start(rest).starts_with('=')
}

/// `^[[:space:]]*elements[[:space:]]*=[[:space:]]*\{` — the block
/// START (the awk's stricter shape).
fn is_elements_block_start(line: &str) -> bool {
    let trimmed = trim_ascii_start(line);
    let Some(rest) = trimmed.strip_prefix("elements") else {
        return false;
    };
    let rest = trim_ascii_start(rest);
    let Some(rest) = rest.strip_prefix('=') else {
        return false;
    };
    trim_ascii_start(rest).starts_with('{')
}

/// The `elements = { ... }` block entries, numerically sorted by
/// `(ip bits, port value)` and deduplicated.
fn parse_elements(set_listing: &str) -> Vec<(StrictIpv4, Port)> {
    let mut entries: Vec<(StrictIpv4, Port)> = Vec::new();
    let mut in_elements = false;
    let mut pending = String::new();
    for line in set_listing.split('\n') {
        if !in_elements {
            if is_elements_block_start(line) {
                in_elements = true;
                // Cut through the FIRST `{` (everything before it is
                // header — `sub(/^[^{]*\{/)`).
                let brace = line.find('{').expect("block start verified `{`");
                process_element_line(
                    &line[brace + 1..],
                    &mut pending,
                    &mut in_elements,
                    &mut entries,
                );
            }
            continue;
        }
        process_element_line(line, &mut pending, &mut in_elements, &mut entries);
    }
    entries.sort_by_key(|(ip, port)| (ip.bits(), port.value()));
    entries.dedup();
    entries
}

/// One line of the `elements = { ... }` block (awk semantics: a
/// closing `}` at line end ends the block; a fragment without a
/// trailing comma is `pending` and concatenates — no separator —
/// with the next line).
fn process_element_line(
    line: &str,
    pending: &mut String,
    in_elements: &mut bool,
    entries: &mut Vec<(StrictIpv4, Port)>,
) {
    let trimmed_end = trim_ascii_end(line);
    let closing = trimmed_end.ends_with('}');
    // `sub(/\}[[:space:]]*$/, "", line)` — the closing brace (and
    // any trailing whitespace) is not element text.
    let text = if closing {
        &trimmed_end[..trimmed_end.len() - 1]
    } else {
        line
    };
    let mut s = String::with_capacity(pending.len() + text.len());
    s.push_str(pending);
    s.push_str(text);
    let parts: Vec<&str> = s.split(',').collect();
    // awk: without a closing brace the LAST comma-free fragment
    // stays pending (concatenated with the next line, no
    // separator); a closing line emits every fragment.
    let emitted: &[&str] = if closing {
        &parts[..]
    } else {
        let (last, rest) = parts.split_last().expect("split yields a part");
        *pending = (*last).to_owned();
        rest
    };
    for part in emitted {
        if let Some((ip, port)) = parse_element(part) {
            entries.push((ip, port));
        }
    }
    if closing {
        *pending = String::new();
        *in_elements = false;
    }
}

fn trim_ascii_end(s: &str) -> &str {
    let end = s
        .as_bytes()
        .iter()
        .rposition(|b| !is_ascii_space(*b))
        .map_or(0, |p| p + 1);
    &s[..end]
}

/// One element: `<ip> . <port>` with optional `timeout <dur>` /
/// `expires <dur>` decorations (each stripped once, timeout first).
fn parse_element(part: &str) -> Option<(StrictIpv4, Port)> {
    let mut s = trim_ascii(part).to_owned();
    if s.is_empty() {
        return None;
    }
    for word in ["timeout", "expires"] {
        if let Some((start, end)) = find_decoration(&s, word) {
            s.replace_range(start..end, "");
        }
    }
    // Split on `[[:space:]]+\.[[:space:]]+` — exactly two parts.
    let dot = find_spaced_dot(&s)?;
    // The separator is `<ws>.<ws>`; the two sides exclude the dot
    // byte (verified ASCII by `find_spaced_dot`, so the slices are
    // boundary-safe) and are trimmed below.
    let ip_tok = &s[..dot];
    let port_tok = &s[dot + 1..];
    let ip = StrictIpv4::from_str(trim_ascii(ip_tok)).ok()?;
    let port_digits = trim_ascii(port_tok);
    if port_digits.is_empty() || !port_digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let key = port_digits.trim_start_matches('0');
    if key.is_empty() || key.len() > 5 {
        return None;
    }
    let value: u32 = key.parse().ok()?;
    if !(1..=65535).contains(&value) {
        return None;
    }
    Some((ip, Port::from_str(&value.to_string()).ok()?))
}

/// Find the first `[[:space:]]+<word>[[:space:]]+[^[:space:]]+` and
/// return its `(start, end)` byte range — `start` at the word, `end`
/// after the value token (the leading whitespace run is left in
/// place; the caller trims, so the parse is unchanged).
fn find_decoration(s: &str, word: &str) -> Option<(usize, usize)> {
    let bytes = s.as_bytes();
    let word = word.as_bytes();
    for i in 0..bytes.len() {
        // `[[:space:]]+<word>` — a space byte BEFORE the word is
        // required (a leading `timeout` is not a decoration).
        if !(i > 0 && is_ascii_space(bytes[i - 1])) || !bytes[i..].starts_with(word) {
            continue;
        }
        let after = i + word.len();
        let ws = bytes[after..]
            .iter()
            .take_while(|b| is_ascii_space(**b))
            .count();
        if ws == 0 {
            continue; // `<word>[[:space:]]+` — at least one space
        }
        let value = &bytes[after + ws..];
        let n = value.iter().take_while(|b| !is_ascii_space(**b)).count();
        if n == 0 {
            continue; // `[^[:space:]]+` — the value token is non-empty
        }
        return Some((i, after + ws + n));
    }
    None
}

/// Find the first `[[:space:]]+\.[[:space:]]+` and return the index
/// of the `.`.
fn find_spaced_dot(s: &str) -> Option<usize> {
    let bytes = s.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'.'
            && i > 0
            && is_ascii_space(bytes[i - 1])
            && bytes.get(i + 1).is_some_and(|b| is_ascii_space(*b))
        {
            return Some(i);
        }
        i += 1;
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Frozen-Bash golden: a realistic `nft list chain` listing
    /// (indented rules, expanded counters, named priorities).
    const RAW_CHAIN_LISTING: &str = "\
table inet egresslock {
\tchain p_ci_runner {
\t\ttype filter hook forward priority mangle; policy accept;
\t\tiifname != \"podman1\" ip saddr 10.20.0.0/24 counter packets 17 bytes 2048 drop
\t\tip saddr 10.20.0.0/24 iifname \"podman1\" ct state established,related counter packets 5 bytes 300 accept
\t\tip saddr 10.20.0.0/24 iifname \"podman1\" ip daddr 10.20.0.1 meta l4proto { tcp, udp } th dport 53 counter packets 2 bytes 240 accept
\t\tip saddr 10.20.0.0/24 iifname \"podman1\" ip daddr 10.20.0.2 tcp dport 3128 counter packets 1 bytes 60 accept
\t\tip saddr 10.20.0.0/24 iifname \"podman1\" ip daddr 192.0.2.10 tcp dport 443 counter packets 9 bytes 990 accept
\t\tip saddr 10.20.0.0/24 iifname \"podman1\" ip daddr 192.0.2.11 tcp dport 443 counter packets 3 bytes 330 accept
\t\tip saddr 10.20.0.0/24 iifname \"podman1\" ip daddr 10.0.0.5 tcp dport 8443 counter packets 4 bytes 440 accept
\t\tip saddr 10.20.0.2 iifname \"podman1\" ether saddr 02:11:22:33:44:55 counter packets 0 bytes 0 accept
\t\tip saddr 10.20.0.0/24 ip protocol tcp update @d_ci_runner { ip daddr . tcp dport } counter packets 7 bytes 700
\t\tip saddr 10.20.0.0/24 counter packets 12 bytes 1440 drop
\t}
}";

    const GOLDEN_CANONICAL_CHAIN: &str = "\
type filter hook forward priority -150; policy accept;
iifname != \"podman1\" ip saddr 10.20.0.0/24 counter drop
ip saddr 10.20.0.0/24 iifname \"podman1\" ct state established,related counter accept
ip saddr 10.20.0.0/24 iifname \"podman1\" ip daddr 10.20.0.1 meta l4proto { tcp, udp } th dport 53 counter accept
ip saddr 10.20.0.0/24 iifname \"podman1\" ip daddr 10.20.0.2 tcp dport 3128 counter accept
ip saddr 10.20.0.0/24 iifname \"podman1\" ip daddr 192.0.2.10 tcp dport 443 counter accept
ip saddr 10.20.0.0/24 iifname \"podman1\" ip daddr 192.0.2.11 tcp dport 443 counter accept
ip saddr 10.20.0.0/24 iifname \"podman1\" ip daddr 10.0.0.5 tcp dport 8443 counter accept
ip saddr 10.20.0.2 iifname \"podman1\" ether saddr 02:11:22:33:44:55 counter accept
ip saddr 10.20.0.0/24 ip protocol tcp update @d_ci_runner { ip daddr . tcp dport } counter
ip saddr 10.20.0.0/24 counter drop";

    #[test]
    fn bash_golden_canonicalize_chain_listing() {
        assert_eq!(
            canonicalize_nft_chain(RAW_CHAIN_LISTING),
            GOLDEN_CANONICAL_CHAIN
        );
        assert!(chain_has_established_baseline(GOLDEN_CANONICAL_CHAIN));
    }

    #[test]
    fn bash_golden_canonicalize_v6_listing() {
        let raw_v6 = "table inet egresslock {\n\tchain p_v6deny {\n\t\ttype filter hook forward priority mangle - 10; policy accept;\n\t\tmeta nfproto ipv6 counter packets 8 bytes 1280 drop\n\t}\n}";
        assert_eq!(
            canonicalize_nft_chain(raw_v6),
            "type filter hook forward priority -160; policy accept;\nmeta nfproto ipv6 counter drop"
        );
    }

    #[test]
    fn bash_golden_canonicalize_keeps_unexpected_leading_tokens() {
        // X-34 live-miss regression: a tampered rule's leading token
        // is NOT dropped — verify compares it and fails.
        let raw_tamper = "table inet egresslock {\n\tchain p_ci_runner {\n\t\ttype filter hook forward priority mangle; policy accept;\n\t\tmeta mark set 0x42 counter packets 1 bytes 60\n\t\toifname \"eth0\" counter accept\n\t}\n}";
        assert_eq!(
            canonicalize_nft_chain(raw_tamper),
            "type filter hook forward priority -150; policy accept;\nmeta mark set 0x42 counter\noifname \"eth0\" counter accept"
        );
        // A ruleset diff then renders the tamper class.
        let expected = "type filter hook forward priority -150; policy accept;\nmeta mark set 0x42 counter\noifname \"eth0\" counter accept";
        let actual = "type filter hook forward priority -150; policy accept;";
        let diff = crate::diff::format_traditional_diff(expected, actual);
        assert!(diff.contains("meta mark set 0x42 counter"), "{diff}");
        assert!(diff.contains("oifname \"eth0\" counter accept"), "{diff}");
    }

    #[test]
    fn canonicalize_drops_only_structure_and_preserves_order() {
        // Order matters (nft first-match semantics); a reordered
        // accept/drop must compare unequal.
        assert_eq!(canonicalize_nft_chain(""), "");
        assert_eq!(canonicalize_nft_chain("\n\n  \n"), "");
        assert_eq!(
            canonicalize_nft_chain("table inet x {\nchain y {\n}\n}"),
            ""
        );
        let a = "chain c {\nrule a\nrule b\n}";
        let b = "chain c {\nrule b\nrule a\n}";
        assert_ne!(canonicalize_nft_chain(a), canonicalize_nft_chain(b));
        // `chain {` (brace directly attached) is still structural.
        assert_eq!(canonicalize_nft_chain("chain x {\nrule\n}"), "rule");
        // Counter normalization is the FIRST match only, unanchored.
        assert_eq!(
            canonicalize_nft_chain("x counter packets 3 bytes 9 y"),
            "x counter y"
        );
    }

    fn subnet() -> ProfileSubnet {
        ProfileSubnet::from_str("10.20.0.0/24").unwrap()
    }

    #[test]
    fn bash_golden_chain_accepted_daddrs() {
        // Frozen-Bash goldens (chain_accepted_daddrs over the
        // canonical compiled chain, profile ci-runner).
        let d443 = chain_accepted_daddrs(GOLDEN_CANONICAL_CHAIN, subnet(), port(443));
        assert_eq!(
            d443,
            vec![
                StrictIpv4::from_str("192.0.2.10").unwrap(),
                StrictIpv4::from_str("192.0.2.11").unwrap()
            ]
        );
        assert_eq!(
            chain_accepted_daddrs(GOLDEN_CANONICAL_CHAIN, subnet(), port(53)),
            vec![StrictIpv4::from_str("10.20.0.1").unwrap()]
        );
        assert_eq!(
            chain_accepted_daddrs(GOLDEN_CANONICAL_CHAIN, subnet(), port(8443)),
            vec![StrictIpv4::from_str("10.0.0.5").unwrap()]
        );
        // The gateway hop matches its own port (Bash parity: the
        // walk is shape-keyed, not rule-class-keyed).
        assert_eq!(
            chain_accepted_daddrs(GOLDEN_CANONICAL_CHAIN, subnet(), port(3128)),
            vec![StrictIpv4::from_str("10.20.0.2").unwrap()]
        );
        // A port nothing accepts is empty; DNS shape only pairs at 53.
        assert!(chain_accepted_daddrs(GOLDEN_CANONICAL_CHAIN, subnet(), port(9999)).is_empty());
    }

    fn port(v: u16) -> Port {
        Port::from_str(&v.to_string()).unwrap()
    }

    #[test]
    fn extract_chain_pin_accepts_excludes_the_gateway_hop() {
        let gw_ip = StrictIpv4::from_str("10.20.0.2").unwrap();
        let pins = extract_chain_pin_accepts(GOLDEN_CANONICAL_CHAIN, subnet(), gw_ip);
        assert_eq!(
            pins,
            vec![
                (StrictIpv4::from_str("192.0.2.10").unwrap(), port(443)),
                (StrictIpv4::from_str("192.0.2.11").unwrap(), port(443)),
                (StrictIpv4::from_str("10.0.0.5").unwrap(), port(8443)),
            ]
        );
        // A tampered daddr spelling the strict grammar refuses is
        // skipped (the downstream count checks fail closed).
        let tampered =
            "ip saddr 10.20.0.0/24 iifname \"x\" ip daddr 999.1.1.1 tcp dport 443 counter accept";
        assert!(extract_chain_pin_accepts(tampered, subnet(), gw_ip).is_empty());
    }

    #[test]
    fn extract_chain_pin_accepts_skips_a_non_canonical_port_spelling() {
        let gw_ip = StrictIpv4::from_str("10.20.0.2").unwrap();
        let shape = |dport: &str| {
            format!(
                "ip saddr 10.20.0.0/24 iifname \"podman1\" ip daddr 192.0.2.10 \
                 tcp dport {dport} counter accept"
            )
        };
        // nft never prints leading zeros; a captured `00080` is not
        // the canonical decimal string and must be skipped (G8).
        assert!(extract_chain_pin_accepts(&shape("00080"), subnet(), gw_ip).is_empty());
        // The canonical spelling of the same port is accepted.
        assert_eq!(
            extract_chain_pin_accepts(&shape("80"), subnet(), gw_ip),
            vec![(StrictIpv4::from_str("192.0.2.10").unwrap(), port(80))]
        );
    }

    #[test]
    fn bash_golden_table_chain_and_set_names_and_unexpected() {
        let listing = "table inet egresslock {\n\tchain p_v6deny {\n\t\ttype filter hook forward priority -160; policy accept;\n\t}\n\tchain p_ci_runner {\n\t\ttype filter hook forward priority -150; policy accept;\n\t}\n\tchain p_evil {\n\t\ttype filter hook forward priority 0; policy accept;\n\t}\n\tset d_ci_runner {\n\t\ttype ipv4_addr . inet_service\n\t}\n\tset d_evil {\n\t\ttype ipv4_addr . inet_service\n\t}\n}";
        assert_eq!(
            nft_table_chain_names(listing),
            vec!["p_v6deny", "p_ci_runner", "p_evil"]
        );
        assert_eq!(nft_table_set_names(listing), vec!["d_ci_runner", "d_evil"]);
        let conf = vec![ProfileName::from_str("ci-runner").expect("valid name")];
        // p_evil is unexpected against the ci-runner conf...
        assert_eq!(unexpected_table_chains(listing, &conf), vec!["p_evil"]);
        // ...but a conf profile named evil owns it.
        let conf2 = vec![
            ProfileName::from_str("ci-runner").expect("valid name"),
            ProfileName::from_str("evil").expect("valid name"),
        ];
        assert!(unexpected_table_chains(listing, &conf2).is_empty());
    }

    #[test]
    fn bash_golden_priority_values() {
        // Frozen-Bash goldens (nft_priority_value).
        assert_eq!(nft_priority_value("raw"), Some(-300));
        assert_eq!(nft_priority_value("mangle"), Some(-150));
        assert_eq!(nft_priority_value("dstnat"), Some(-100));
        assert_eq!(nft_priority_value("filter"), Some(0));
        assert_eq!(nft_priority_value("srcnat"), Some(100));
        assert_eq!(nft_priority_value("security"), Some(225));
        assert_eq!(nft_priority_value("-150"), Some(-150));
        assert_eq!(nft_priority_value("0"), Some(0));
        assert_eq!(nft_priority_value("mangle - 10"), Some(-160));
        // Whitespace runs collapse before the sign; no space is
        // required after it.
        assert_eq!(nft_priority_value("mangle -  10"), Some(-160));
        assert_eq!(nft_priority_value("filter + 100"), Some(100));
        assert_eq!(nft_priority_value("raw + 200"), Some(-100));
        assert_eq!(nft_priority_value("dstnat - 50"), Some(-150));
        assert_eq!(nft_priority_value("mangle ;"), None);
        assert_eq!(nft_priority_value(""), None);
        assert_eq!(nft_priority_value("weird"), None);
        assert_eq!(nft_priority_value("dstnat- 50"), None);
        assert_eq!(nft_priority_value("Raw - 10"), None);
        // Documented tightening: Bash wrapped this to
        // -7766279631452242069 (a nonsense value the exemption
        // check then compared); the pure parser fails closed.
        assert_eq!(nft_priority_value("mangle - 99999999999999999999"), None);
    }

    /// Frozen-Bash golden: the healthy ruleset (this kit's table +
    /// a Netavark-style `filter` = 0 forward hook + a comment
    /// spoofing braces/headers inside a quoted string) is green.
    const HEALTHY_RULESET: &str = "\
table inet filter {
\tchain INPUT {
\t\ttype filter hook input priority filter; policy accept;
\t}
\tchain FORWARD {
\t\ttype filter hook forward priority filter; policy accept;
\t\toifname \"podman0\" ip saddr 10.20.0.0/24 counter accept
\t\tcomment \"chain fake { table ip evil { chain x {\"
\t}
}
table inet egresslock {
\tchain p_v6deny {
\t\ttype filter hook forward priority -160; policy accept;
\t\tmeta nfproto ipv6 counter drop
\t}
\tset d_ci_runner {
\t\ttype ipv4_addr . inet_service
\t\tflags dynamic,timeout
\t\tsize 16384
\t\ttimeout 24h
\t\telements = { 10.9.9.9 . 443 timeout 1h }
\t}
\tchain p_ci_runner {
\t\ttype filter hook forward priority -150; policy accept;
\t\tiifname != \"podman1\" ip saddr 10.20.0.0/24 counter drop
\t\tip saddr 10.20.0.0/24 ip protocol tcp update @d_ci_runner { ip daddr . tcp dport } counter
\t\tip saddr 10.20.0.0/24 counter drop
\t}
}";

    #[test]
    fn bash_golden_healthy_ruleset_has_no_foreign_hooks() {
        assert_eq!(
            find_early_foreign_forward_hooks(HEALTHY_RULESET),
            Ok(Vec::new())
        );
        // Empty listing: no hooks, no error.
        assert_eq!(find_early_foreign_forward_hooks(""), Ok(Vec::new()));
    }

    #[test]
    fn bash_golden_foreign_early_hook_is_flagged() {
        let ruleset = "table ip leftover_policy {\n\tchain BLOCK_EGRESS {\n\t\ttype filter hook forward priority mangle - 10; policy accept;\n\t\tcounter drop\n\t}\n}\ntable inet filter {\n\tchain FORWARD {\n\t\ttype filter hook forward priority filter; policy accept;\n\t}\n}";
        let hooks = find_early_foreign_forward_hooks(ruleset).unwrap();
        assert_eq!(hooks.len(), 1);
        assert_eq!(hooks[0].family, "ip");
        assert_eq!(hooks[0].table, "leftover_policy");
        assert_eq!(hooks[0].chain, "BLOCK_EGRESS");
        assert_eq!(hooks[0].raw_priority, "mangle - 10");
        assert_eq!(hooks[0].priority_val, -160);
    }

    #[test]
    fn an_unparseable_later_priority_keeps_the_earlier_hooks() {
        // `egresslock:5241-5259` parity (ARC-52 F3): the frozen walk
        // prints an earlier foreign-hook line before tripping over a
        // later bad priority, then prints cannot-attribute. The scan
        // must carry both halves so the runtime emits both lines.
        let ruleset = "table ip aa_hit {\n\tchain p_hit {\n\t\ttype filter hook forward priority -160; policy accept;\n\t}\n}\ntable ip zz_bad {\n\tchain p_badprio {\n\t\ttype filter hook forward priority bogus; policy accept;\n\t}\n}";
        let scan = scan_early_foreign_forward_hooks(ruleset);
        assert!(scan.attribution_failed);
        assert_eq!(scan.hooks.len(), 1);
        assert_eq!(scan.hooks[0].chain, "p_hit");
        // A structurally bad listing yields no partial hits.
        let truncated = "table ip aa_hit {\n\tchain p_hit {\n\t\ttype filter hook forward priority -160; policy accept;\n\t}\n";
        let scan = scan_early_foreign_forward_hooks(truncated);
        assert!(scan.attribution_failed);
        assert!(scan.hooks.is_empty());
    }

    #[test]
    fn bash_golden_device_bound_hook_is_flagged() {
        // `hook forward device "podman0" priority -200;` — the
        // quoted device name is stripped first, so the token after
        // `device` collapses to `priority`.
        let ruleset = "table inet netavark {\n\tchain FORWARD {\n\t\ttype filter hook forward device \"podman0\" priority -200; policy accept;\n\t\tcounter accept\n\t}\n}";
        let hooks = find_early_foreign_forward_hooks(ruleset).unwrap();
        assert_eq!(hooks.len(), 1);
        assert_eq!(hooks[0].chain, "FORWARD");
        assert_eq!(hooks[0].table, "netavark");
        assert_eq!(hooks[0].raw_priority, "-200");
        assert_eq!(hooks[0].priority_val, -200);
        // An UNQUOTED device name takes the one-extra-token path.
        let ruleset2 = "table inet netavark {\n\tchain FORWARD {\n\t\ttype filter hook forward device br0 priority -200; policy accept;\n\t}\n}";
        let hooks2 = find_early_foreign_forward_hooks(ruleset2).unwrap();
        assert_eq!(hooks2.len(), 1);
        assert_eq!(hooks2[0].raw_priority, "-200");
    }

    #[test]
    fn unattributable_rulesets_fail_closed() {
        // Unclosed quote (the string state survives to EOF).
        let unclosed = "table inet filter {\n\tchain FORWARD {\n\t\ttype filter hook forward priority filter; policy accept;\n\t\tcomment \"never closed\n\t}\n}";
        assert_eq!(
            find_early_foreign_forward_hooks(unclosed),
            Err(RulesetAttributionError)
        );
        // Stray close brace above any table.
        let stray = "table inet filter {\n\tchain FORWARD {\n\t\ttype filter hook forward priority filter; policy accept;\n\t}\n}\n}";
        assert_eq!(
            find_early_foreign_forward_hooks(stray),
            Err(RulesetAttributionError)
        );
        // Duplicate forward hook in one chain.
        let dup = "table inet filter {\n\tchain FWD {\n\t\ttype filter hook forward priority filter; policy accept;\n\t\ttype filter hook forward priority filter; policy accept;\n\t}\n}";
        assert_eq!(
            find_early_foreign_forward_hooks(dup),
            Err(RulesetAttributionError)
        );
        // Unparseable priority on ANY forward hook (even this kit's
        // own table — the parse happens before the exemption).
        let bad_kit_prio = "table inet egresslock {\n\tchain p_ci_runner {\n\t\ttype filter hook forward priority weird-name-x; policy accept;\n\t}\n}";
        assert_eq!(
            find_early_foreign_forward_hooks(bad_kit_prio),
            Err(RulesetAttributionError)
        );
        // Truncated listing: table never closed.
        let truncated = "table inet filter {\n\tchain FORWARD {\n\t\ttype filter hook forward priority filter; policy accept;";
        assert_eq!(
            find_early_foreign_forward_hooks(truncated),
            Err(RulesetAttributionError)
        );
        // Nested table header.
        let nested = "table inet a {\n\ttable inet b {\n\t}\n}";
        assert_eq!(
            find_early_foreign_forward_hooks(nested),
            Err(RulesetAttributionError)
        );
        // A forward declaration at column 0 (no indent) is not the
        // exact chain-declaration shape.
        let flat = "table inet filter {\n\tchain F {\ntype filter hook forward priority filter; policy accept;\n\t}\n}";
        assert_eq!(
            find_early_foreign_forward_hooks(flat),
            Err(RulesetAttributionError)
        );
        // A quoted string can never fake a header — but an
        // UNQUOTED line starting with `table` mid-listing is judged
        // as one (and fails the depth rule).
        let fake_header = "table inet filter {\n\tchain F {\n\t\ttype filter hook forward priority filter; policy accept;\n\t\ttable ip fake {\n\t}\n}";
        assert_eq!(
            find_early_foreign_forward_hooks(fake_header),
            Err(RulesetAttributionError)
        );
        // Comment-spoofed braces are DATA: the stripped line keeps
        // no braces, so depth stays consistent.
        let spoof = "table inet egresslock {\n\tchain p_ci_runner {\n\t\ttype filter hook forward priority -150; policy accept;\n\t\tcomment \"fake } chain q {\"\n\t}\n}";
        assert_eq!(find_early_foreign_forward_hooks(spoof), Ok(Vec::new()));
    }

    /// Frozen-Bash golden: the EGL-376 drop-set listing.
    const DROP_SET_LISTING: &str = "\
set d_ci_runner {
\ttype ipv4_addr . inet_service
\tsize 16384
\tflags dynamic,timeout
\ttimeout 24h
\telements = { 10.9.9.9 . 443 timeout 1h expires \"2126-11-30 12:00:00\",
\t\t10.0.0.5 . 8443,
\t\t10.0.0.5 . 0443,
\t\t010.0.0.7 . 443,
\t\t10.0.0.999 . 443,
\t\t1.2.3.4 . 0,
\t\t1.2.3.4 . 65536,
\t\t5.5.5.5 . 5 . 55,
\t\t9.9.9.9 . 673 expires \"2126-11-30 13:00:00\"
\t\t10.1.1.1 . 80, 10.1.1.1 . 80
\t}
}";

    #[test]
    fn bash_golden_parse_denied_direct_set() {
        let parsed = parse_denied_direct_set(DROP_SET_LISTING);
        assert_eq!(parsed.capacity, Some(16384));
        // Frozen-Bash golden: strict validation drops the leading-
        // zero octet, the >255 octet, ports 0 and 65536, and the
        // 3-part tuple; `0443` canonicalizes to 443.
        assert_eq!(
            parsed.entries,
            vec![
                (StrictIpv4::from_str("10.0.0.5").unwrap(), port(443)),
                (StrictIpv4::from_str("10.0.0.5").unwrap(), port(8443)),
                (StrictIpv4::from_str("10.1.1.1").unwrap(), port(80)),
            ]
        );
        // Documented tightening: the awk pipeline kept duplicates;
        // an nft set cannot hold them, so the pure parser dedups.
        let dup_listing = "set d_x {\n\tsize 8\n\telements = { 10.0.0.5 . 443, 10.0.0.5 . 443 }\n}";
        let dup = parse_denied_direct_set(dup_listing);
        assert_eq!(
            dup.entries,
            vec![(StrictIpv4::from_str("10.0.0.5").unwrap(), port(443))]
        );
        assert_eq!(dup.capacity, Some(8));
    }

    #[test]
    fn parse_denied_direct_set_header_and_empty_cases() {
        // Capacity from the header, cut at the line-anchored
        // `elements =` — a per-element timeout never reads as the
        // set default; a set named `d_elements` must not truncate.
        let listing = "set d_ci_runner {\n\ttype ipv4_addr . inet_service\n\tflags dynamic,timeout\n\tsize 4096\n\ttimeout 24h\n\telements = { 10.2.2.2 . 443 timeout 1h }\n}";
        let parsed = parse_denied_direct_set(listing);
        assert_eq!(parsed.capacity, Some(4096));
        assert_eq!(
            parsed.entries,
            vec![(StrictIpv4::from_str("10.2.2.2").unwrap(), port(443))]
        );
        // No elements block: capacity still parses, entries empty.
        let no_elements = "set d_ci_runner {\n\ttype ipv4_addr . inet_service\n\tsize 16384\n\tflags dynamic,timeout\n\ttimeout 24h\n}";
        let parsed = parse_denied_direct_set(no_elements);
        assert_eq!(parsed.capacity, Some(16384));
        assert!(parsed.entries.is_empty());
        // A `size`-less header: capacity None.
        let no_size = "set d_ci_runner {\n\telements = { 10.0.0.1 . 80 }\n}";
        let parsed = parse_denied_direct_set(no_size);
        assert_eq!(parsed.capacity, None);
        assert_eq!(
            parsed.entries,
            vec![(StrictIpv4::from_str("10.0.0.1").unwrap(), port(80))]
        );
        // Numeric (ip, port) sort order.
        let unsorted =
            "set d_x {\n\telements = { 10.0.0.9 . 443, 10.0.0.2 . 8443, 10.0.0.2 . 80 }\n}";
        let sorted = parse_denied_direct_set(unsorted);
        assert_eq!(
            sorted.entries,
            vec![
                (StrictIpv4::from_str("10.0.0.2").unwrap(), port(80)),
                (StrictIpv4::from_str("10.0.0.2").unwrap(), port(8443)),
                (StrictIpv4::from_str("10.0.0.9").unwrap(), port(443)),
            ]
        );
    }
}
