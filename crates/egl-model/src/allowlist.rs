//! Proxy allowlist scanner and surgical `&[u8]` add/remove transforms
//! (EGL-677 P2/D2).
//!
//! Bash-parity sources (frozen at `v0.13.0`):
//! - Scanner — `gw_allowlist_scan` (`egresslock:5440-5518`): the `#`
//!   comment is stripped on `&[u8]` before UTF-8 decoding (comment
//!   bytes with NULs are ignored safely), all ASCII whitespace is
//!   removed (`tr -d '[:space:]'`), empty results are skipped, and
//!   each entry is validated in Bash's exact branch order: port
//!   validity, trailing dot (EGL-147-D2), IPv4 literal (ARC-51 — the
//!   probe strips the leading dot, so `.10.1.2.3` is rejected), DNS
//!   length caps (ARC-32-D2), then fold/stored output.
//! - Fold — `:443` / `:0443` group into the bare HTTPS host; every
//!   other port folds to its canonical decimal value
//!   (R-EGL-310-16/EGL-365-D11); `Stored` keeps the raw
//!   whitespace-stripped spelling as entered (EGL-375-D3).
//! - Add — `cmd_allow` (`:10051-10231`): exact full-line presence
//!   (`grep -qxF`, `:10037`), the clean no-op without staging
//!   (EGL-392-D2 `:10074-10093`), the BUG-002 missing-final-LF heal
//!   (`:10170-10181`), and argv/file batch dedup (`:10186-10199`).
//! - Remove — `cmd_disallow` (`:10286-10288`, `:10360-10373`): every
//!   entry must exist as an exact line, then matching line spans are
//!   filtered out while every other byte is preserved verbatim
//!   (ARC-30-D2 — the byte-exact tightening of the Bash line filter).

use std::str::FromStr;

use crate::net::Port;
use crate::policy::{AllowEntry, ProfileName};

/// One scanned allowlist: both read views of the same file.
#[derive(Clone, PartialEq, Eq, Debug, Default)]
pub struct ScannedAllowlist {
    /// `Stored` view (EGL-375-D3): each entry exactly as entered
    /// (whitespace-stripped, leading dots and `:0443` spellings
    /// included) — the `egresslock allowlist <profile>` read view.
    pub stored_entries: Vec<String>,
    /// `Folded` view: typed entries with canonical decimal ports and
    /// the 443 group folded to a bare host — the compiler's input.
    pub folded_entries: Vec<AllowEntry>,
}

/// One validation failure from [`scan_allowlist_bytes`] — each arm
/// carries the raw whitespace-stripped entry so
/// [`AllowlistScanError::render_for_ensure`] can name it exactly like
/// the frozen Bash die.
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum AllowlistScanError {
    /// `cfg_is_port` failed on the `HOST:PORT` branch.
    InvalidPort { entry: String },
    /// EGL-147-D2: `name.` / `name.:443` — squid can never match a
    /// trailing-dot entry.
    TrailingDot { entry: String },
    /// ARC-51-D1: an IPv4 literal with a port — the raw port spelling
    /// is kept for the runnable recovery command.
    Ipv4LiteralWithPort {
        entry: String,
        bare_ip: crate::net::StrictIpv4,
        port: String,
    },
    /// ARC-51-D1: a bare IPv4 literal.
    Ipv4LiteralBare {
        entry: String,
        bare_ip: crate::net::StrictIpv4,
    },
    /// ARC-32-D2: host > 253 bytes or a label outside 1..=63.
    DnsLength { entry: String },
    /// Neither the `HOST:PORT` nor the bare `HOST` shape.
    InvalidSyntax { entry: String },
}

impl AllowlistScanError {
    /// The exact frozen-Bash operator line for `ensure`
    /// (`gw_allowlist_scan`'s die text, `egresslock:5460-5515`,
    /// prefixed like `die`: `Error: <text>`; exit class 1).
    #[must_use]
    pub fn render_for_ensure(&self, profile: &ProfileName, allowlist_path_display: &str) -> String {
        match self {
            Self::InvalidPort { entry } => {
                format!("Error: invalid port in allowlist entry '{entry}'")
            }
            Self::TrailingDot { entry } => format!(
                "Error: allowlist entry '{entry}' has a trailing dot — dstdomain entries are bare names; requests with trailing dots are normalized by the gateway"
            ),
            Self::Ipv4LiteralWithPort {
                entry,
                bare_ip,
                port,
            } => format!(
                "Error: allowlist entry '{entry}' is an IPv4 literal; the proxy path cannot carry it — remove that line from {allowlist_path_display}, then add the direct pin: egresslock allow {profile} {bare_ip}:{port} --direct"
            ),
            Self::Ipv4LiteralBare { entry, bare_ip } => format!(
                "Error: allowlist entry '{entry}' is an IPv4 literal; the proxy path cannot carry it — remove that line from {allowlist_path_display}, then add a direct pin with the service port (e.g. egresslock allow {profile} {bare_ip}:443 --direct)"
            ),
            Self::DnsLength { entry } => format!(
                "Error: allowlist entry '{entry}' exceeds DNS length limits (host <= 253 bytes, labels <= 63)"
            ),
            Self::InvalidSyntax { entry } => {
                format!("Error: invalid allowlist entry '{entry}' (expected host or host:port)")
            }
        }
    }
}

impl std::fmt::Display for AllowlistScanError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Display without a profile/path context (unit-facing); the
        // operator line is `render_for_ensure`.
        f.write_str(&self.render_for_ensure(
            &ProfileName::from_str("PROFILE").expect("literal parses"),
            "<allowlist>",
        ))
    }
}

impl std::error::Error for AllowlistScanError {}

/// Scan an allowlist file's raw bytes into both read views
/// (`gw_allowlist_scan` parity, `egresslock:5440-5518`).
///
/// Each line is stripped from its first `#` **on `&[u8]`** before any
/// UTF-8 decoding, all ASCII whitespace is removed, and empty results
/// are skipped. Entries are validated in Bash's exact branch order
/// and pushed to both views. The first invalid entry aborts the scan
/// — Bash `die`d mid-file, and a pure function reports the failure
/// whole.
///
/// # Errors
/// The first invalid entry as an [`AllowlistScanError`].
pub fn scan_allowlist_bytes(bytes: &[u8]) -> Result<ScannedAllowlist, AllowlistScanError> {
    let mut out = ScannedAllowlist::default();
    for line in bytes.split_inclusive(|&b| b == b'\n') {
        let no_lf = line.strip_suffix(b"\n").unwrap_or(line);
        let active = no_lf.split(|&b| b == b'#').next().unwrap_or(no_lf);
        // `tr -d '[:space:]'`: remove ALL ASCII whitespace, anywhere.
        let entry_bytes: Vec<u8> = active
            .iter()
            .copied()
            .filter(|b| !b.is_ascii_whitespace())
            .collect();
        if entry_bytes.is_empty() {
            continue;
        }
        // The grammar is ASCII-only, so non-UTF-8 bytes are an
        // invalid-syntax refusal, not a decode failure.
        scan_entry(&entry_bytes, &mut out)?;
    }
    Ok(out)
}

/// Validate one whitespace-stripped entry and push both views
/// (`gw_allowlist_scan`'s two branches, in order).
fn scan_entry(entry_bytes: &[u8], out: &mut ScannedAllowlist) -> Result<(), AllowlistScanError> {
    let entry = String::from_utf8_lossy(entry_bytes).into_owned();
    // Branch 1: `^\.?[A-Za-z0-9][A-Za-z0-9._-]*:[0-9]+$`.
    if let Some(colon) = entry_bytes.iter().rposition(|&b| b == b':') {
        let host = &entry_bytes[..colon];
        let port_digits = &entry_bytes[colon + 1..];
        if !port_digits.is_empty()
            && port_digits.iter().all(|b| b.is_ascii_digit())
            && host_grammar_ok(host)
        {
            // cfg_is_port first — both failure classes are the same
            // Bash message.
            let port_tok = std::str::from_utf8(port_digits).unwrap_or("");
            let port = match Port::from_str(port_tok) {
                Ok(port) => port,
                Err(_) => {
                    return Err(AllowlistScanError::InvalidPort { entry });
                }
            };
            let host_str = std::str::from_utf8(host).unwrap_or("");
            // EGL-147-D2: trailing dot on the host part.
            if host_str.ends_with('.') {
                return Err(AllowlistScanError::TrailingDot { entry });
            }
            // ARC-51-D1: the probe strips the leading dot —
            // `.10.1.2.3` is an IPv4 literal, never an allowlist
            // entry.
            let probe = host_str.strip_prefix('.').unwrap_or(host_str);
            if let Ok(bare_ip) = crate::net::StrictIpv4::from_str(probe) {
                return Err(AllowlistScanError::Ipv4LiteralWithPort {
                    entry,
                    bare_ip,
                    port: port_tok.to_owned(),
                });
            }
            // ARC-32-D2: DNS length caps on the probe.
            if !dns_len_ok(probe) {
                return Err(AllowlistScanError::DnsLength { entry });
            }
            push_folded(out, host_str, Some(port));
            out.stored_entries.push(entry);
            return Ok(());
        }
    }
    // Branch 2: `^\.?[A-Za-z0-9][A-Za-z0-9._-]*$`.
    if host_grammar_ok(entry_bytes) {
        let entry_str = std::str::from_utf8(entry_bytes).unwrap_or("");
        if entry_str.ends_with('.') {
            return Err(AllowlistScanError::TrailingDot { entry });
        }
        let probe = entry_str.strip_prefix('.').unwrap_or(entry_str);
        if let Ok(bare_ip) = crate::net::StrictIpv4::from_str(probe) {
            return Err(AllowlistScanError::Ipv4LiteralBare { entry, bare_ip });
        }
        if !dns_len_ok(probe) {
            return Err(AllowlistScanError::DnsLength { entry });
        }
        push_folded(out, entry_str, None);
        out.stored_entries.push(entry);
        return Ok(());
    }
    Err(AllowlistScanError::InvalidSyntax { entry })
}

/// Push the typed folded view: 443 (any accepted spelling) folds to a
/// bare host, every other port keeps its canonical decimal value
/// (`:5490-5496`).
fn push_folded(out: &mut ScannedAllowlist, host_str: &str, port: Option<Port>) {
    let folded_port = match port {
        Some(p) if p.value() == 443 => None,
        other => other,
    };
    // The entry passed every check, so the parse cannot fail; keep
    // the typed value construction honest anyway.
    if let Ok(host) = crate::policy::DomainPattern::from_str(host_str) {
        out.folded_entries.push(AllowEntry {
            host,
            port: folded_port,
        });
    }
}

/// `^\.?[A-Za-z0-9][A-Za-z0-9._-]*$` (`allow_entry_ok`'s charset
/// regexes, byte form).
fn host_grammar_ok(bytes: &[u8]) -> bool {
    let body: &[u8] = if bytes.first() == Some(&b'.') {
        &bytes[1..]
    } else {
        bytes
    };
    match body.first() {
        Some(c) if c.is_ascii_alphanumeric() => {}
        _ => return false,
    }
    body[1..]
        .iter()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'.' | b'_' | b'-'))
}

/// `arc32_dns_len_ok` parity (`egresslock:9598`).
fn dns_len_ok(probe: &str) -> bool {
    probe.len() <= 253
        && probe
            .split('.')
            .all(|label| (1..=63).contains(&label.len()))
}

/// Per-argv-item result of a planned add (`cmd_allow`'s result
/// lines: `added: <entry> to <src>` / `entry already present:
/// <entry>`).
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum AllowAddItemStatus {
    /// The entry was appended to the candidate bytes.
    Added(String),
    /// The entry was already an exact line (in the source or earlier
    /// in this batch) — nothing appended for it.
    AlreadyPresent(String),
}

/// One planned allowlist add — pure `&[u8]` transform, composable
/// with `egl_sys::fs::commit_staged_allowlist` (D2).
///
/// `new_bytes: None` is the EGL-392-D2 clean no-op: every requested
/// entry is already an exact line AND the source is empty or
/// LF-terminated, so no staging or write is needed at all.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct AllowlistAddPlan {
    pub new_bytes: Option<Vec<u8>>,
    pub statuses: Vec<AllowAddItemStatus>,
}

/// Exact full-line presence (`grep -qxF` parity): some line of the
/// file equals the entry's bytes (a final line without a trailing LF
/// still counts).
fn exact_line_present(bytes: &[u8], entry: &str) -> bool {
    bytes
        .split_inclusive(|&b| b == b'\n')
        .any(|span| span.strip_suffix(b"\n").unwrap_or(span) == entry.as_bytes())
}

/// Plan an `allow` transform on the allowlist bytes (D2):
///
/// * exact full-line presence decides per item;
/// * the clean no-op returns `new_bytes: None` (EGL-392-D2);
/// * otherwise the source is copied byte-for-byte, a missing final LF
///   is healed with exactly ONE newline (BUG-002 — never glue a new
///   entry onto an unterminated line), and each absent entry is
///   appended, deduplicating across the file and the batch.
///
/// Entries are pre-validated argv tokens (the CLI validates before
/// planning; an entry containing a LF cannot be an allowlist token).
#[must_use]
pub fn plan_allowlist_add(src_bytes: &[u8], entries: &[&str]) -> AllowlistAddPlan {
    let need_rewrite = (!src_bytes.is_empty() && src_bytes.last() != Some(&b'\n'))
        || entries.iter().any(|e| !exact_line_present(src_bytes, e));
    if !need_rewrite {
        // Clean no-op: a full read proved every entry present and the
        // source needs no heal — no staging, no write.
        return AllowlistAddPlan {
            new_bytes: None,
            statuses: entries
                .iter()
                .map(|e| AllowAddItemStatus::AlreadyPresent((*e).to_owned()))
                .collect(),
        };
    }
    let mut candidate = src_bytes.to_vec();
    // BUG-002: heal a truncated file with exactly one newline, in the
    // same transaction as the append.
    if !candidate.is_empty() && candidate.last() != Some(&b'\n') {
        candidate.push(b'\n');
    }
    let mut statuses = Vec::with_capacity(entries.len());
    for entry in entries {
        // Presence is re-checked against the candidate so file lines
        // AND earlier argv items both dedup (`:10186-10199`).
        if exact_line_present(&candidate, entry) {
            statuses.push(AllowAddItemStatus::AlreadyPresent((*entry).to_owned()));
        } else {
            candidate.extend_from_slice(entry.as_bytes());
            candidate.push(b'\n');
            statuses.push(AllowAddItemStatus::Added((*entry).to_owned()));
        }
    }
    AllowlistAddPlan {
        new_bytes: Some(candidate),
        statuses,
    }
}

/// Plan a `disallow` transform on the allowlist bytes (D2):
///
/// * every entry must exist as an exact full line — a missing entry
///   is the Bash refusal `entry not present: <e> (proxy path)`
///   (`egresslock:10286-10288`, exit class 1, the caller renders the
///   `Error:` line);
/// * then every matching line span (its LF included) is filtered out
///   while every non-matching byte — embedded NULs and an
///   unterminated final line included — is preserved verbatim
///   (ARC-30-D2 line filter, tightened to byte-exactness so an
///   unrelated final line can never gain or lose its newline).
///
/// # Errors
/// The first missing entry as `entry not present: <e> (proxy path)`.
pub fn plan_allowlist_remove(
    src_bytes: &[u8],
    entries_to_remove: &[&str],
) -> Result<Vec<u8>, String> {
    for entry in entries_to_remove {
        if !exact_line_present(src_bytes, entry) {
            return Err(format!("entry not present: {entry} (proxy path)"));
        }
    }
    let mut out: Vec<u8> = Vec::with_capacity(src_bytes.len());
    for span in src_bytes.split_inclusive(|&b| b == b'\n') {
        let no_lf = span.strip_suffix(b"\n").unwrap_or(span);
        if entries_to_remove.iter().any(|e| no_lf == e.as_bytes()) {
            continue;
        }
        out.extend_from_slice(span);
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn profile() -> ProfileName {
        ProfileName::from_str("main").expect("test profile")
    }

    #[test]
    fn scan_returns_stored_and_folded_views() {
        let bytes = b"example.com\nhost:443\nh2:0443\nh3:0673\n.example.org:443 # comment\n\n   \n# only a comment\nnul.example # embedded NUL in comment\0\n";
        let scan = scan_allowlist_bytes(bytes).expect("valid entries");
        // Stored view (EGL-375-D3): raw spellings, as entered.
        assert_eq!(
            scan.stored_entries,
            vec![
                "example.com",
                "host:443",
                "h2:0443",
                "h3:0673",
                ".example.org:443",
                "nul.example",
            ]
        );
        // Folded view: 443/0443 -> bare host; 0673 -> canonical 673.
        let folded: Vec<String> = scan.folded_entries.iter().map(|e| e.to_string()).collect();
        assert_eq!(
            folded,
            vec![
                "example.com",
                "host",
                "h2",
                "h3:673",
                ".example.org",
                "nul.example",
            ]
        );
        // An embedded NUL in ACTIVE text (before any `#`) fails
        // closed: Bash's `read` silently dropped NULs; the Rust
        // scanner refuses an entry it cannot represent exactly (the
        // EGL-677 tightening, same posture as the conf parser).
        let err = scan_allowlist_bytes(b"n\0ne # active text holds a NUL\n").unwrap_err();
        assert!(matches!(err, AllowlistScanError::InvalidSyntax { .. }));
    }

    #[test]
    fn scan_strips_comments_and_whitespace_before_validation() {
        // `# metadata\0tail` is stripped on bytes — the NUL never
        // reaches validation; tabs inside entries are removed
        // (`tr -d`).
        let bytes = b"# metadata\0tail\n  h\to:443  # inline\n";
        let scan = scan_allowlist_bytes(bytes).expect("parses");
        assert_eq!(scan.stored_entries, vec!["ho:443".to_owned()]);
        // An unterminated final entry still scans.
        let scan2 = scan_allowlist_bytes(b"last.example").expect("parses");
        assert_eq!(scan2.stored_entries, vec!["last.example".to_owned()]);
    }

    #[test]
    fn scan_rejects_in_bash_branch_order() {
        // Port validity precedes everything else in the HOST:PORT
        // branch.
        let err = scan_allowlist_bytes(b"a.com:99999\n").unwrap_err();
        assert!(matches!(err, AllowlistScanError::InvalidPort { .. }));
        assert_eq!(
            err.render_for_ensure(&profile(), "/x/main-allowlist"),
            "Error: invalid port in allowlist entry 'a.com:99999'"
        );
        // Trailing dot (both branches, same wording).
        let err = scan_allowlist_bytes(b"name.\n").unwrap_err();
        assert!(matches!(err, AllowlistScanError::TrailingDot { .. }));
        let err = scan_allowlist_bytes(b"name.:443\n").unwrap_err();
        assert!(matches!(err, AllowlistScanError::TrailingDot { .. }));
        // ARC-51: a leading-dot IPv4 literal is recovered as bare.
        let err = scan_allowlist_bytes(b".10.1.2.3\n").unwrap_err();
        match &err {
            AllowlistScanError::Ipv4LiteralBare { bare_ip, .. } => {
                assert_eq!(bare_ip.to_dotted(), "10.1.2.3");
            }
            other => panic!("expected Ipv4LiteralBare, got {other:?}"),
        }
        assert_eq!(
            err.render_for_ensure(&profile(), "/x/main-allowlist"),
            "Error: allowlist entry '.10.1.2.3' is an IPv4 literal; the proxy path cannot carry it — remove that line from /x/main-allowlist, then add a direct pin with the service port (e.g. egresslock allow main 10.1.2.3:443 --direct)"
        );
        // ARC-51 with a port keeps the raw spelling in the recovery
        // command (the tests/test-engine.sh:4799 fixtures).
        let err = scan_allowlist_bytes(b"203.0.113.7:11434\n").unwrap_err();
        assert_eq!(
            err.render_for_ensure(&profile(), "/x/main-allowlist"),
            "Error: allowlist entry '203.0.113.7:11434' is an IPv4 literal; the proxy path cannot carry it — remove that line from /x/main-allowlist, then add the direct pin: egresslock allow main 203.0.113.7:11434 --direct"
        );
        let err = scan_allowlist_bytes(b".203.0.113.7:11434\n").unwrap_err();
        match &err {
            AllowlistScanError::Ipv4LiteralWithPort { bare_ip, port, .. } => {
                assert_eq!(bare_ip.to_dotted(), "203.0.113.7");
                assert_eq!(port, "11434");
            }
            other => panic!("expected Ipv4LiteralWithPort, got {other:?}"),
        }
        // DNS length caps.
        let long = format!("{}.com", "a".repeat(64));
        let err = scan_allowlist_bytes(format!("{long}\n").as_bytes()).unwrap_err();
        assert!(matches!(err, AllowlistScanError::DnsLength { .. }));
        // Invalid syntax (both shapes fail).
        for bad in ["a:b:443", ":443", "a:", "-x"] {
            let err = scan_allowlist_bytes(format!("{bad}\n").as_bytes()).unwrap_err();
            assert!(
                matches!(err, AllowlistScanError::InvalidSyntax { .. }),
                "expected InvalidSyntax for {bad:?}"
            );
        }
        // `tr -d '[:space:]'` parity: inner whitespace is REMOVED
        // before validation, so `a b` is the valid entry `ab` (never
        // an invalid-syntax refusal).
        let scan = scan_allowlist_bytes(b"a b\n").unwrap();
        assert_eq!(scan.stored_entries, vec!["ab".to_owned()]);
        let err = scan_allowlist_bytes(b"\xff\xfe\n").unwrap_err();
        assert!(matches!(err, AllowlistScanError::InvalidSyntax { .. }));
    }

    #[test]
    fn scan_accepts_leading_dot_suffixes_and_uppercase() {
        let scan = scan_allowlist_bytes(b".Example.COM\ninner.example.com:8443\n").unwrap();
        assert_eq!(scan.stored_entries[0], ".Example.COM");
        assert_eq!(scan.folded_entries[0].to_string(), ".Example.COM");
        assert_eq!(scan.folded_entries[1].to_string(), "inner.example.com:8443");
    }

    #[test]
    fn plan_add_clean_no_op_needs_no_bytes() {
        // EGL-392-D2: all present + LF-terminated (or empty) source.
        let src = b"example.com\nkeep:443\n";
        let plan = plan_allowlist_add(src, &["keep:443"]);
        assert_eq!(plan.new_bytes, None);
        assert_eq!(
            plan.statuses,
            vec![AllowAddItemStatus::AlreadyPresent("keep:443".to_owned())]
        );
        // Batch fully present, too.
        let plan = plan_allowlist_add(src, &["example.com", "keep:443"]);
        assert_eq!(plan.new_bytes, None);
        assert_eq!(plan.statuses.len(), 2);
    }

    #[test]
    fn plan_add_heals_a_missing_final_lf_exactly_once() {
        // BUG-002: the unterminated line keeps its bytes and gains
        // exactly one newline; the new entry lands on its own line.
        let src = b"keep\0me # tail with NUL";
        let plan = plan_allowlist_add(src, &["new.example"]);
        let out = plan.new_bytes.expect("rewrite needed");
        assert_eq!(out, b"keep\0me # tail with NUL\nnew.example\n".to_vec());
        assert_eq!(
            plan.statuses,
            vec![AllowAddItemStatus::Added("new.example".to_owned())]
        );
    }

    #[test]
    fn plan_add_appends_to_lf_terminated_source_verbatim() {
        let src = b"one\0\0\n# comment\0x\n";
        let plan = plan_allowlist_add(src, &["new.example", "n2:443"]);
        let out = plan.new_bytes.expect("rewrite needed");
        assert_eq!(
            out,
            b"one\0\0\n# comment\0x\nnew.example\nn2:443\n".to_vec()
        );
    }

    #[test]
    fn plan_add_dedups_across_file_and_batch() {
        // File presence, then in-batch duplicates.
        let src = b"already.example\n";
        let plan = plan_allowlist_add(src, &["already.example", "dup.example", "dup.example"]);
        let out = plan.new_bytes.expect("rewrite needed");
        assert_eq!(out, b"already.example\ndup.example\n".to_vec());
        assert_eq!(
            plan.statuses,
            vec![
                AllowAddItemStatus::AlreadyPresent("already.example".to_owned()),
                AllowAddItemStatus::Added("dup.example".to_owned()),
                AllowAddItemStatus::AlreadyPresent("dup.example".to_owned()),
            ]
        );
    }

    #[test]
    fn plan_add_to_empty_source_appends_all() {
        let plan = plan_allowlist_add(b"", &["a.example", "b.example:443"]);
        let out = plan.new_bytes.expect("rewrite needed");
        assert_eq!(out, b"a.example\nb.example:443\n".to_vec());
        assert_eq!(plan.statuses.len(), 2);
        // No entries on an empty source is a clean no-op.
        let plan = plan_allowlist_add(b"", &[]);
        assert_eq!(plan.new_bytes, None);
        assert!(plan.statuses.is_empty());
    }

    #[test]
    fn plan_add_presence_is_exact_full_line() {
        // `grep -qxF` parity: substrings and off-by-whitespace lines
        // are absent.
        let src = b"example.com\nexample.com:443\n example.com\n";
        let plan = plan_allowlist_add(src, &["example"]);
        let out = plan.new_bytes.expect("must rewrite");
        assert_eq!(
            out,
            b"example.com\nexample.com:443\n example.com\nexample\n".to_vec()
        );
        // An entry matching the final unterminated line still counts
        // as present (grep matches it), but the missing final LF
        // forces a staged heal rewrite — not the clean no-op.
        let plan = plan_allowlist_add(b"example.com", &["example.com"]);
        let out = plan.new_bytes.expect("must heal the missing LF");
        assert_eq!(out, b"example.com\n".to_vec());
        // All present AND the source ends with a newline: the clean
        // no-op (EGL-392-D2 — nothing is staged or written).
        let plan = plan_allowlist_add(b"example.com\n", &["example.com"]);
        assert_eq!(plan.new_bytes, None);
    }

    #[test]
    fn plan_remove_refuses_a_missing_entry_first() {
        let src = b"keep.example\n";
        let err = plan_allowlist_remove(src, &["missing.example"]).unwrap_err();
        assert_eq!(err, "entry not present: missing.example (proxy path)");
        // Presence is checked for every entry before any filtering.
        let err = plan_allowlist_remove(src, &["keep.example", "missing.example"]).unwrap_err();
        assert_eq!(err, "entry not present: missing.example (proxy path)");
    }

    #[test]
    fn plan_remove_filters_exact_lines_and_preserves_other_bytes() {
        // Byte-exact filter: the unrelated NUL line keeps its bytes
        // and its missing final newline (ARC-30-D2).
        let src = b"one\0\0\n# comment\0x\nkeep.example\nfinal\0";
        let out = plan_allowlist_remove(src, &["keep.example"]).expect("present");
        assert_eq!(out, b"one\0\0\n# comment\0x\nfinal\0".to_vec());
        // Removing the last entry leaves an empty file.
        let src = b"only.example\n";
        let out = plan_allowlist_remove(src, &["only.example"]).expect("present");
        assert_eq!(out, Vec::<u8>::new());
        // An unterminated final line is removed wholly.
        let src = b"keep\nlast";
        let out = plan_allowlist_remove(src, &["last"]).expect("present");
        assert_eq!(out, b"keep\n".to_vec());
        // Duplicate argv entries are harmless.
        let src = b"a\nb\n";
        let out = plan_allowlist_remove(src, &["a", "a", "b"]).expect("present");
        assert_eq!(out, Vec::<u8>::new());
    }

    #[test]
    fn plan_remove_never_touches_partial_or_commented_matches() {
        // `# keep.example` is a different line; `keep.example:443` is
        // not `keep.example`.
        let src = b"# keep.example\nkeep.example:443\nkeep.example\n";
        let out = plan_allowlist_remove(src, &["keep.example"]).expect("present");
        assert_eq!(out, b"# keep.example\nkeep.example:443\n".to_vec());
    }
}
