//! v1 unified same-line `key=value` allowlist parser and surgical
//! byte-preserving editor for `proxy.allowlist` and `direct.allowlist`
//! (EGL-794 D2/D3/D4/D5/D6).
//!
//! Grammar (identical for both lanes):
//!
//! ```text
//! <target> [key=value ...] [# free-form human comment]
//! ```
//!
//! Tokenization rules (comments and NUL/UTF-8 checks run on `&[u8]`
//! before strict UTF-8 validation of the active token text):
//! - `#` outside double quotes starts a human comment to end-of-line;
//!   `#` inside a quoted value (`why="see #123"`) is part of the
//!   value.
//! - Token 0 is the target, separated from attributes by ASCII
//!   space/tab. A bare `<target>` with zero attributes is valid.
//! - Attributes are `key=value` with `key` in `[a-z][a-z0-9_-]*`;
//!   duplicate keys on one line and unknown keys fail closed.
//! - Values are either unquoted non-empty `[A-Za-z0-9._:/+-]+` or
//!   double-quoted with only `\"` and `\\` escapes (control bytes
//!   `< 0x20` and `0x7f` are refused inside quotes).
//!
//! Closed initial attribute schema ([`AllowlistAttrs`]):
//! - `added`, `review_by`: strict calendar dates `YYYY-MM-DD` (real
//!   month/day/leap-year validation). `review_by` is strictly advisory
//!   metadata and never affects enforcement.
//! - `project`: `[a-z0-9][a-z0-9._-]*`, 1..=64 bytes.
//! - `why`: non-empty human string, 1..=256 bytes, trimmed non-empty.
//!
//! `until` is intentionally not accepted: it fails closed as an unknown
//! attribute until enforced expiration ships.
//!
//! Proxy targets use the existing [`AllowEntry`] validation rules and
//! fold the `:443` group (`:443`/`:0443` -> bare HTTPS host) while
//! preserving the stored target spelling. Direct targets use the
//! existing [`DirectRule`] rules (`HOST:PORT` required, canonical
//! port). Metadata attributes never enter compiled policy; only
//! targets do (D5).
//!
//! Surgical editors match on target identity (ignoring trailing
//! attributes/comments; canonical port equality, so `:0443` == `:443`)
//! and copy every untouched line span byte-for-byte, healing a missing
//! final newline with exactly one `\n` (BUG-002) and re-parsing the
//! candidate before returning `Ok` (validate-before-commit).

use std::fmt;
use std::str::FromStr;

use crate::diag::ExitCode;
use crate::policy::{AllowEntry, AllowEntryError, DirectRule, DirectRuleError, ProfileName};

/// A strict calendar date `YYYY-MM-DD` (proleptic Gregorian calendar,
/// leap years included).
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Debug)]
pub struct CalendarDate {
    year: u16,
    month: u8,
    day: u8,
}

impl CalendarDate {
    /// Construct and validate a calendar date (`year` 1..=9999,
    /// month 1..=12, day valid for that month/leap year).
    ///
    /// # Errors
    /// [`CalendarDateError::InvalidDate`] when the fields are out of
    /// range or the day does not exist in that month.
    pub fn from_ymd(year: u16, month: u8, day: u8) -> Result<Self, CalendarDateError> {
        if !(1..=9999).contains(&year) || !(1..=12).contains(&month) {
            return Err(CalendarDateError::InvalidDate);
        }
        let max_day = days_in_month(year, month);
        if !(1..=max_day).contains(&day) {
            return Err(CalendarDateError::InvalidDate);
        }
        Ok(Self { year, month, day })
    }

    /// The four-digit year.
    #[must_use]
    pub const fn year(self) -> u16 {
        self.year
    }

    /// The month `1..=12`.
    #[must_use]
    pub const fn month(self) -> u8 {
        self.month
    }

    /// The day of month `1..=31`.
    #[must_use]
    pub const fn day(self) -> u8 {
        self.day
    }
}

impl fmt::Display for CalendarDate {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{:04}-{:02}-{:02}", self.year, self.month, self.day)
    }
}

/// Parse failure for [`CalendarDate`].
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum CalendarDateError {
    /// Not exactly `YYYY-MM-DD` ASCII digits with two hyphens.
    Syntax,
    /// Well-shaped but not a real calendar date (month/day out of
    /// range or impossible day such as `2026-02-29`).
    InvalidDate,
}

impl fmt::Display for CalendarDateError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Syntax => {
                f.write_str("expected YYYY-MM-DD (four-digit year, two-digit month/day)")
            }
            Self::InvalidDate => f.write_str("not a valid calendar date"),
        }
    }
}

impl std::error::Error for CalendarDateError {}

impl FromStr for CalendarDate {
    type Err = CalendarDateError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let bytes = s.as_bytes();
        if bytes.len() != 10
            || bytes[4] != b'-'
            || bytes[7] != b'-'
            || !bytes[..4].iter().all(u8::is_ascii_digit)
            || !bytes[5..7].iter().all(u8::is_ascii_digit)
            || !bytes[8..].iter().all(u8::is_ascii_digit)
        {
            return Err(CalendarDateError::Syntax);
        }
        let year = u16::from_str(&s[..4]).map_err(|_| CalendarDateError::Syntax)?;
        let month = u8::from_str(&s[5..7]).map_err(|_| CalendarDateError::Syntax)?;
        let day = u8::from_str(&s[8..]).map_err(|_| CalendarDateError::Syntax)?;
        Self::from_ymd(year, month, day)
    }
}

/// Days in `month` of `year` (1-based month already shape-checked by
/// callers or handled defensively).
fn days_in_month(year: u16, month: u8) -> u8 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => {
            let leap = (year % 4 == 0 && year % 100 != 0) || year % 400 == 0;
            if leap {
                29
            } else {
                28
            }
        }
        _ => 0,
    }
}

/// Typed attributes attached to one allowlist line (D3). All fields
/// default to `None`; absent attributes are omitted from rendered
/// lines and never affect compiled policy (D5).
#[derive(Clone, PartialEq, Eq, Debug, Default)]
pub struct AllowlistAttrs {
    /// Date this allowlist entry was added (`added`, strict
    /// `YYYY-MM-DD`).
    pub added: Option<CalendarDate>,
    /// Strictly advisory review date (`YYYY-MM-DD`); never affects
    /// enforcement.
    pub review_by: Option<CalendarDate>,
    /// Project tag `[a-z0-9][a-z0-9._-]*`, 1..=64 bytes.
    pub project: Option<String>,
    /// Free-form human reason, 1..=256 bytes, trimmed non-empty.
    pub why: Option<String>,
}

/// One parsed proxy allowlist line: stored spelling + folded
/// [`AllowEntry`] + typed attributes.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct ProxyAllowlistEntryV1 {
    /// Target token exactly as written (e.g. `host:0443`).
    pub stored_target: String,
    /// Folded typed entry: canonical decimal ports and `:443`/`:0443`
    /// folded to a bare HTTPS host (existing `AllowEntry` read-view
    /// contract).
    pub entry: AllowEntry,
    /// Validated same-line attributes.
    pub attrs: AllowlistAttrs,
}

/// One parsed direct allowlist line: stored spelling + typed
/// [`DirectRule`] + attributes.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct DirectAllowlistEntryV1 {
    /// Target token exactly as written (e.g. `host:0443`).
    pub stored_target: String,
    /// Validated direct rule (`HOST:PORT` required).
    pub rule: DirectRule,
    /// Validated same-line attributes.
    pub attrs: AllowlistAttrs,
}

/// Insert input for the proxy lane: a target token plus attributes.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct ProxyEntrySpec {
    /// Target token (`HOST` or `HOST:PORT`, validated by the proxy
    /// lane rules when inserted).
    pub target: String,
    /// Attributes to render in canonical order after the target.
    pub attrs: AllowlistAttrs,
}

/// One v1 allowlist parse or edit failure (D2). Every failure maps to
/// [`ExitCode::Usage`] (rc 2) for config errors; runtime load failures
/// render through [`AllowlistV1Error::render_for_ensure`].
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct AllowlistV1Error {
    /// Path as the operator sees it (used in the `Error:` prefix).
    pub path_display: String,
    /// 1-based line number; `0` for whole-file/whole-request errors.
    pub line: usize,
    /// Human-readable cause.
    pub reason: String,
    /// Raw offending line (no LF, UTF-8 lossy) when line-attributed.
    pub offending_line: Option<String>,
    /// Optional `  fix:` remediation lines.
    pub fixes: Vec<String>,
}

impl AllowlistV1Error {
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

    /// Runtime allowlist load-failure rendering (existing `ensure`
    /// semantics: one `Error: ...` line; path/line attribution is
    /// carried in the shared render).
    #[must_use]
    pub fn render_for_ensure(&self) -> String {
        self.render()
    }

    /// Every allowlist config error is a usage error (rc 2).
    #[must_use]
    pub fn exit_code(&self) -> ExitCode {
        ExitCode::Usage
    }
}

impl fmt::Display for AllowlistV1Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.render())
    }
}

impl std::error::Error for AllowlistV1Error {}

/// Whole-file / whole-request error (`line = 0`).
fn whole_err(path_display: &str, reason: String, fixes: Vec<String>) -> AllowlistV1Error {
    AllowlistV1Error {
        path_display: path_display.to_owned(),
        line: 0,
        reason,
        offending_line: None,
        fixes,
    }
}

/// Line-scoped error context shared by the tokenizer and target
/// validators.
struct LineCtx<'a> {
    path: &'a str,
    line: usize,
    raw: &'a [u8],
}

impl LineCtx<'_> {
    fn err(&self, reason: impl Into<String>) -> AllowlistV1Error {
        self.err_fixes(reason, Vec::new())
    }

    fn err_fixes(&self, reason: impl Into<String>, fixes: Vec<String>) -> AllowlistV1Error {
        AllowlistV1Error {
            path_display: self.path.to_owned(),
            line: self.line,
            reason: reason.into(),
            offending_line: Some(String::from_utf8_lossy(self.raw).into_owned()),
            fixes,
        }
    }
}

fn target_err(
    ctx: Option<&LineCtx<'_>>,
    path_display: &str,
    reason: String,
    fixes: Vec<String>,
) -> AllowlistV1Error {
    match ctx {
        Some(c) => c.err_fixes(reason, fixes),
        None => whole_err(path_display, reason, fixes),
    }
}

/// Strip from the first `#` outside a double-quoted value, on raw
/// bytes. Handles only the `\"`/`\\` escapes defined by the quoted
/// value grammar.
fn strip_comment_bytes(no_lf: &[u8]) -> &[u8] {
    let mut in_quote = false;
    let mut escaped = false;
    for (i, &b) in no_lf.iter().enumerate() {
        if in_quote {
            if escaped {
                escaped = false;
            } else if b == b'\\' {
                escaped = true;
            } else if b == b'"' {
                in_quote = false;
            }
        } else if b == b'"' {
            in_quote = true;
        } else if b == b'#' {
            return &no_lf[..i];
        }
    }
    no_lf
}

/// Trim ASCII space/tab from both ends (line-leading/trailing
/// horizontal whitespace; all other control bytes stay visible to
/// validation and fail closed).
fn trim_hspace(s: &str) -> &str {
    s.trim_matches(|c| c == ' ' || c == '\t')
}

/// `key`: `[a-z][a-z0-9_-]*`.
fn attr_key_ok(key: &str) -> bool {
    let mut bytes = key.bytes();
    let Some(first) = bytes.next() else {
        return false;
    };
    first.is_ascii_lowercase()
        && bytes.all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_' || b == b'-')
}

/// Unquoted value charset: `[A-Za-z0-9._:/+-]+`.
fn unquoted_value_ok(value: &str) -> bool {
    !value.is_empty()
        && value.bytes().all(|b| {
            b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b':' | b'/' | b'+' | b'-')
        })
}

/// Project tag pattern: `[a-z0-9][a-z0-9._-]*`, 1..=64 bytes.
fn project_ok(value: &str) -> bool {
    let bytes = value.as_bytes();
    if bytes.is_empty() || bytes.len() > 64 {
        return false;
    }
    let first_ok = bytes[0].is_ascii_lowercase() || bytes[0].is_ascii_digit();
    first_ok
        && bytes[1..].iter().all(|b| {
            b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'_' | b'-')
        })
}

/// Why human string: 1..=256 bytes, trimmed non-empty.
fn why_ok(value: &str) -> bool {
    !value.is_empty() && value.len() <= 256 && !value.trim().is_empty()
}

/// Lexical attribute value after quote decoding.
enum AttrValue {
    Unquoted(String),
    Quoted(String),
}

impl AttrValue {
    fn as_str(&self) -> &str {
        match self {
            Self::Unquoted(s) | Self::Quoted(s) => s,
        }
    }
}

/// Parse a double-quoted value starting at the opening quote (`idx`);
/// returns the decoded value and the byte index just past the closing
/// quote.
fn parse_quoted_value(
    line: &str,
    start: usize,
    key: &str,
    ctx: &LineCtx<'_>,
) -> Result<(String, usize), AllowlistV1Error> {
    let bytes = line.as_bytes();
    let len = bytes.len();
    let mut i = start + 1;
    let mut decoded: Vec<u8> = Vec::new();
    loop {
        if i >= len {
            return Err(ctx.err(format!(
                "unclosed double quote in allowlist attribute '{key}'"
            )));
        }
        let b = bytes[i];
        if b == b'"' {
            let s = String::from_utf8(decoded).expect("input line was valid UTF-8");
            return Ok((s, i + 1));
        }
        if b == b'\\' {
            if i + 1 >= len {
                return Err(ctx.err(format!("unclosed escape in allowlist attribute '{key}'")));
            }
            let next = bytes[i + 1];
            match next {
                b'"' => decoded.push(b'"'),
                b'\\' => decoded.push(b'\\'),
                _ => {
                    let ch = line[i + 1..].chars().next().unwrap_or('?');
                    return Err(ctx.err(format!(
                        "invalid escape '\\{ch}' in allowlist attribute '{key}' (only \\\" and \\\\ are supported)"
                    )));
                }
            }
            i += 2;
            continue;
        }
        if b < 0x20 || b == 0x7f {
            return Err(ctx.err(format!(
                "control character in quoted allowlist attribute '{key}'"
            )));
        }
        decoded.push(b);
        i += 1;
    }
}

/// Apply a decoded attribute value to the typed schema, validating its
/// type strictly (closed key set checked by the caller).
fn apply_attr_value(
    attrs: &mut AllowlistAttrs,
    key: &str,
    value: &AttrValue,
    ctx: &LineCtx<'_>,
) -> Result<(), AllowlistV1Error> {
    let s = value.as_str();
    match key {
        "added" => {
            let date = CalendarDate::from_str(s).map_err(|e| {
                ctx.err(format!(
                    "invalid 'added' date '{s}': {e} (expected YYYY-MM-DD)"
                ))
            })?;
            attrs.added = Some(date);
        }
        "review_by" => {
            let date = CalendarDate::from_str(s).map_err(|e| {
                ctx.err(format!(
                    "invalid 'review_by' date '{s}': {e} (expected YYYY-MM-DD)"
                ))
            })?;
            attrs.review_by = Some(date);
        }
        "project" => {
            if !project_ok(s) {
                return Err(ctx.err(format!(
                    "invalid 'project' value '{s}' (expected [a-z0-9][a-z0-9._-]*, 1-64 bytes)"
                )));
            }
            attrs.project = Some(s.to_owned());
        }
        "why" => {
            if !why_ok(s) {
                return Err(ctx.err(
                    "invalid 'why' value (expected a non-empty human string of 1-256 bytes)"
                        .to_owned(),
                ));
            }
            attrs.why = Some(s.to_owned());
        }
        _ => {
            return Err(ctx.err(format!("unknown allowlist attribute '{key}'")));
        }
    }
    Ok(())
}

/// Split one trimmed active line into target + validated attributes.
fn parse_line_tokens<'a>(
    line: &'a str,
    ctx: &LineCtx<'_>,
) -> Result<(&'a str, AllowlistAttrs), AllowlistV1Error> {
    let bytes = line.as_bytes();
    let len = bytes.len();
    let mut idx = 0;
    while idx < len && matches!(bytes[idx], b' ' | b'\t') {
        idx += 1;
    }
    let target_start = idx;
    while idx < len && !matches!(bytes[idx], b' ' | b'\t') {
        idx += 1;
    }
    let target = &line[target_start..idx];

    let mut attrs = AllowlistAttrs::default();
    let mut seen_keys: Vec<String> = Vec::new();
    loop {
        while idx < len && matches!(bytes[idx], b' ' | b'\t') {
            idx += 1;
        }
        if idx >= len {
            break;
        }
        let key_start = idx;
        while idx < len && !matches!(bytes[idx], b'=' | b' ' | b'\t') {
            idx += 1;
        }
        if idx >= len || bytes[idx] != b'=' {
            let tok = &line[key_start..idx];
            return Err(ctx.err(format!(
                "invalid allowlist attribute '{tok}' (expected key=value)"
            )));
        }
        let key = &line[key_start..idx];
        if key.is_empty() {
            return Err(ctx.err("missing key before '=' in allowlist attribute"));
        }
        if !attr_key_ok(key) {
            return Err(ctx.err(format!(
                "invalid allowlist attribute key '{key}' (expected [a-z][a-z0-9_-]*)"
            )));
        }
        if seen_keys.iter().any(|k| k == key) {
            return Err(ctx.err(format!("duplicate allowlist attribute '{key}'")));
        }
        if !matches!(key, "added" | "review_by" | "project" | "why") {
            return Err(ctx.err(format!("unknown allowlist attribute '{key}'")));
        }
        seen_keys.push(key.to_owned());
        idx += 1; // skip '='

        if idx >= len || matches!(bytes[idx], b' ' | b'\t') {
            return Err(ctx.err(format!("allowlist attribute '{key}' has an empty value")));
        }
        let value = if bytes[idx] == b'"' {
            let (decoded, after) = parse_quoted_value(line, idx, key, ctx)?;
            if after < len && !matches!(bytes[after], b' ' | b'\t') {
                return Err(ctx.err(format!(
                    "unexpected character after quoted value for allowlist attribute '{key}'"
                )));
            }
            idx = after;
            AttrValue::Quoted(decoded)
        } else {
            let value_start = idx;
            while idx < len && !matches!(bytes[idx], b' ' | b'\t') {
                idx += 1;
            }
            let raw = &line[value_start..idx];
            if !unquoted_value_ok(raw) {
                return Err(ctx.err(format!(
                    "invalid unquoted value '{raw}' for allowlist attribute '{key}' (allowed: A-Za-z0-9._:/+-)"
                )));
            }
            AttrValue::Unquoted(raw.to_owned())
        };
        apply_attr_value(&mut attrs, key, &value, ctx)?;
    }
    Ok((target, attrs))
}

/// Parse the proxy lane target and fold `:443`/`:0443` to the bare
/// HTTPS group (existing allowlist read-view semantics), preserving
/// `stored_target` as written.
fn parse_proxy_target_parts(
    target: &str,
    profile: &ProfileName,
    path_display: &str,
    ctx: Option<&LineCtx<'_>>,
) -> Result<(String, AllowEntry), AllowlistV1Error> {
    match AllowEntry::from_str(target) {
        Ok(mut entry) => {
            if matches!(entry.port, Some(p) if p.value() == 443) {
                entry.port = None;
            }
            Ok((target.to_owned(), entry))
        }
        Err(AllowEntryError::Ipv4Literal) => {
            let (host_part, port_part) = match target.rsplit_once(':') {
                Some((h, p)) if !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()) => {
                    (h, Some(p))
                }
                _ => (target, None),
            };
            let bare = host_part.strip_prefix('.').unwrap_or(host_part);
            let fixes = match port_part {
                Some(port) => vec![format!(
                    "remove that line from {path_display}, then add the direct pin: egresslock allow {profile} {bare}:{port} --direct"
                )],
                None => vec![format!(
                    "remove that line from {path_display}, then add a direct pin with the service port (e.g. egresslock allow {profile} {bare}:443 --direct)"
                )],
            };
            Err(target_err(
                ctx,
                path_display,
                format!(
                    "allowlist entry '{target}' is an IPv4 literal; the proxy path cannot carry it"
                ),
                fixes,
            ))
        }
        Err(AllowEntryError::Syntax) => Err(target_err(
            ctx,
            path_display,
            format!("invalid proxy allowlist target '{target}' (expected HOST or HOST:PORT)"),
            Vec::new(),
        )),
        Err(AllowEntryError::Host(e)) => Err(target_err(
            ctx,
            path_display,
            format!("invalid proxy allowlist target '{target}': {e}"),
            Vec::new(),
        )),
        Err(AllowEntryError::Port(e)) => Err(target_err(
            ctx,
            path_display,
            format!("invalid proxy allowlist target '{target}': {e}"),
            Vec::new(),
        )),
    }
}

/// Parse the direct lane target (`HOST:PORT` required, exact existing
/// [`DirectRule`] validation rules).
fn parse_direct_target_parts(
    target: &str,
    path_display: &str,
    ctx: Option<&LineCtx<'_>>,
) -> Result<(String, DirectRule), AllowlistV1Error> {
    match DirectRule::from_str(target) {
        Ok(rule) => Ok((target.to_owned(), rule)),
        Err(DirectRuleError::MissingPort) => Err(target_err(
            ctx,
            path_display,
            format!("invalid direct allowlist target '{target}' (expected HOST:PORT)"),
            Vec::new(),
        )),
        Err(DirectRuleError::Host(e)) => Err(target_err(
            ctx,
            path_display,
            format!("invalid direct allowlist target '{target}': {e}"),
            Vec::new(),
        )),
        Err(DirectRuleError::Port(e)) => Err(target_err(
            ctx,
            path_display,
            format!("invalid direct allowlist target '{target}': {e}"),
            Vec::new(),
        )),
    }
}

/// Internal proxy line parser retaining each entry's 1-based line
/// number for byte-span removal.
fn parse_proxy_lines(
    bytes: &[u8],
    profile: &ProfileName,
    path_display: &str,
) -> Result<Vec<(usize, ProxyAllowlistEntryV1)>, AllowlistV1Error> {
    if bytes.starts_with(&[0xEF, 0xBB, 0xBF]) {
        let first_line = bytes
            .split_inclusive(|&b| b == b'\n')
            .next()
            .unwrap_or(bytes);
        let no_lf = first_line.strip_suffix(b"\n").unwrap_or(first_line);
        let ctx = LineCtx {
            path: path_display,
            line: 1,
            raw: no_lf,
        };
        return Err(
            ctx.err("file starts with a UTF-8 BOM (EF BB BF); re-save as UTF-8 without BOM")
        );
    }
    let mut out = Vec::new();
    for (index, span) in bytes.split_inclusive(|&b| b == b'\n').enumerate() {
        let line_no = index + 1;
        let no_lf = span.strip_suffix(b"\n").unwrap_or(span);
        let ctx = LineCtx {
            path: path_display,
            line: line_no,
            raw: no_lf,
        };
        let active = strip_comment_bytes(no_lf);
        if active.contains(&0) {
            return Err(
                ctx.err("allowlist line's active text contains a NUL byte or is not valid UTF-8")
            );
        }
        let Ok(active_str) = std::str::from_utf8(active) else {
            return Err(
                ctx.err("allowlist line's active text contains a NUL byte or is not valid UTF-8")
            );
        };
        let trimmed = trim_hspace(active_str);
        if trimmed.is_empty() {
            continue;
        }
        let (target, attrs) = parse_line_tokens(trimmed, &ctx)?;
        let (stored_target, entry) =
            parse_proxy_target_parts(target, profile, path_display, Some(&ctx))?;
        out.push((
            line_no,
            ProxyAllowlistEntryV1 {
                stored_target,
                entry,
                attrs,
            },
        ));
    }
    Ok(out)
}

/// Internal direct line parser retaining line numbers.
fn parse_direct_lines(
    bytes: &[u8],
    path_display: &str,
) -> Result<Vec<(usize, DirectAllowlistEntryV1)>, AllowlistV1Error> {
    if bytes.starts_with(&[0xEF, 0xBB, 0xBF]) {
        let first_line = bytes
            .split_inclusive(|&b| b == b'\n')
            .next()
            .unwrap_or(bytes);
        let no_lf = first_line.strip_suffix(b"\n").unwrap_or(first_line);
        let ctx = LineCtx {
            path: path_display,
            line: 1,
            raw: no_lf,
        };
        return Err(
            ctx.err("file starts with a UTF-8 BOM (EF BB BF); re-save as UTF-8 without BOM")
        );
    }
    let mut out = Vec::new();
    for (index, span) in bytes.split_inclusive(|&b| b == b'\n').enumerate() {
        let line_no = index + 1;
        let no_lf = span.strip_suffix(b"\n").unwrap_or(span);
        let ctx = LineCtx {
            path: path_display,
            line: line_no,
            raw: no_lf,
        };
        let active = strip_comment_bytes(no_lf);
        if active.contains(&0) {
            return Err(
                ctx.err("allowlist line's active text contains a NUL byte or is not valid UTF-8")
            );
        }
        let Ok(active_str) = std::str::from_utf8(active) else {
            return Err(
                ctx.err("allowlist line's active text contains a NUL byte or is not valid UTF-8")
            );
        };
        let trimmed = trim_hspace(active_str);
        if trimmed.is_empty() {
            continue;
        }
        let (target, attrs) = parse_line_tokens(trimmed, &ctx)?;
        let (stored_target, rule) = parse_direct_target_parts(target, path_display, Some(&ctx))?;
        out.push((
            line_no,
            DirectAllowlistEntryV1 {
                stored_target,
                rule,
                attrs,
            },
        ));
    }
    Ok(out)
}

/// Parse a v1 `proxy.allowlist` from raw bytes (D3).
///
/// # Errors
/// The first invalid line/target/attribute as an
/// [`AllowlistV1Error`], attributed to `path_display:line`.
pub fn parse_proxy_allowlist(
    bytes: &[u8],
    profile: &ProfileName,
    path_display: &str,
) -> Result<Vec<ProxyAllowlistEntryV1>, AllowlistV1Error> {
    Ok(parse_proxy_lines(bytes, profile, path_display)?
        .into_iter()
        .map(|(_, entry)| entry)
        .collect())
}

/// Parse a v1 `direct.allowlist` from raw bytes (D3).
///
/// # Errors
/// The first invalid line/target/attribute as an
/// [`AllowlistV1Error`], attributed to `path_display:line`.
pub fn parse_direct_allowlist(
    bytes: &[u8],
    path_display: &str,
) -> Result<Vec<DirectAllowlistEntryV1>, AllowlistV1Error> {
    Ok(parse_direct_lines(bytes, path_display)?
        .into_iter()
        .map(|(_, entry)| entry)
        .collect())
}

/// Validate caller-supplied attributes and render them in canonical
/// order: `project`, `added`, `review_by`, `why` (D4).
fn format_attrs(attrs: &AllowlistAttrs) -> Result<String, String> {
    if let Some(project) = &attrs.project {
        if !project_ok(project) {
            return Err(format!(
                "invalid project '{project}' (expected [a-z0-9][a-z0-9._-]*, 1-64 bytes)"
            ));
        }
    }
    if let Some(why) = &attrs.why {
        if !why_ok(why) {
            return Err(
                "invalid why value (expected a non-empty human string of 1-256 bytes)".to_owned(),
            );
        }
        if why.bytes().any(|b| b < 0x20 || b == 0x7f) {
            return Err("invalid why value (control characters are not allowed)".to_owned());
        }
    }
    let mut parts: Vec<String> = Vec::new();
    if let Some(project) = &attrs.project {
        parts.push(format!("project={project}"));
    }
    if let Some(added) = attrs.added {
        parts.push(format!("added={added}"));
    }
    if let Some(review_by) = attrs.review_by {
        parts.push(format!("review_by={review_by}"));
    }
    if let Some(why) = &attrs.why {
        parts.push(format!("why={}", encode_why(why)));
    }
    Ok(parts.join(" "))
}

/// Quote a `why` value when it contains anything outside the unquoted
/// charset (spaces, quotes, `#`, non-ASCII); escapes `\"` and `\\`.
fn encode_why(why: &str) -> String {
    if unquoted_value_ok(why) {
        return why.to_owned();
    }
    let mut out = String::with_capacity(why.len() + 2);
    out.push('"');
    for c in why.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            _ => out.push(c),
        }
    }
    out.push('"');
    out
}

/// Render one target + attribute line (`<target>[ key=value ...]\n`).
fn render_insert_line(target: &str, attrs: &AllowlistAttrs) -> Result<Vec<u8>, String> {
    let attr_text = format_attrs(attrs)?;
    if attr_text.is_empty() {
        Ok(format!("{target}\n").into_bytes())
    } else {
        Ok(format!("{target} {attr_text}\n").into_bytes())
    }
}

/// Append pending lines to `src`, healing an unterminated final line
/// with exactly one `\n` first (BUG-002).
fn splice_pending(src: &[u8], pending: &[u8]) -> Vec<u8> {
    let mut candidate = Vec::with_capacity(src.len() + pending.len() + 1);
    candidate.extend_from_slice(src);
    if !candidate.is_empty() && candidate.last() != Some(&b'\n') {
        candidate.push(b'\n');
    }
    candidate.extend_from_slice(pending);
    candidate
}

/// Insert one or more proxy entries, matching presence by target
/// identity (ignoring existing attributes/comments; folded canonical
/// target so `:0443` == `:443` and `host:443` == bare `host`).
///
/// Untouched lines are copied byte-for-byte; a missing final LF is
/// healed with exactly one newline before appending; the candidate is
/// re-parsed before returning `Ok`. Already-present targets are skipped
/// (clean no-op, source bytes returned unchanged).
///
/// # Errors
/// An [`AllowlistV1Error`] for invalid source bytes, an invalid target
/// or attribute, or a candidate that fails the re-parse gate.
pub fn insert_proxy_entries(
    bytes: &[u8],
    profile: &ProfileName,
    path_display: &str,
    items: &[ProxyEntrySpec],
) -> Result<Vec<u8>, AllowlistV1Error> {
    let parsed = parse_proxy_lines(bytes, profile, path_display)?;
    let mut existing: Vec<AllowEntry> = parsed
        .iter()
        .map(|(_, entry)| entry.entry.clone())
        .collect();
    let mut pending: Vec<u8> = Vec::new();
    for item in items {
        let (_, folded) = parse_proxy_target_parts(&item.target, profile, path_display, None)?;
        let line = render_insert_line(&item.target, &item.attrs).map_err(|reason| {
            whole_err(
                path_display,
                format!(
                    "invalid allowlist attributes for '{}': {reason}",
                    item.target
                ),
                Vec::new(),
            )
        })?;
        if existing.contains(&folded) {
            continue;
        }
        existing.push(folded);
        pending.extend_from_slice(&line);
    }
    if pending.is_empty() {
        return Ok(bytes.to_vec());
    }
    let candidate = splice_pending(bytes, &pending);
    // ARC-38-D3 validate-before-commit: never hand back a buffer the
    // v1 parser refuses.
    parse_proxy_allowlist(&candidate, profile, path_display)?;
    Ok(candidate)
}

/// Remove every proxy line whose target identity matches any requested
/// target (ignoring trailing attributes/comments; folded canonical
/// target so `:0443` == `:443`). Every non-matching line span —
/// including embedded NULs in comments and an unterminated final line
/// — is preserved byte-for-byte. A missing requested target fails
/// closed.
///
/// # Errors
/// An [`AllowlistV1Error`] for invalid source bytes, an invalid target
/// spelling, a target not present, or a candidate that fails the
/// re-parse gate.
pub fn remove_proxy_entries(
    bytes: &[u8],
    profile: &ProfileName,
    path_display: &str,
    targets: &[&str],
) -> Result<Vec<u8>, AllowlistV1Error> {
    let parsed = parse_proxy_lines(bytes, profile, path_display)?;
    let mut requested: Vec<AllowEntry> = Vec::with_capacity(targets.len());
    for target in targets {
        let (_, folded) = parse_proxy_target_parts(target, profile, path_display, None)?;
        if !parsed.iter().any(|(_, entry)| entry.entry == folded) {
            return Err(whole_err(
                path_display,
                format!("entry not present: {target} (proxy path)"),
                Vec::new(),
            ));
        }
        requested.push(folded);
    }
    let mut out: Vec<u8> = Vec::with_capacity(bytes.len());
    for (index, span) in bytes.split_inclusive(|&b| b == b'\n').enumerate() {
        let line_no = index + 1;
        let matched = parsed
            .iter()
            .any(|(n, entry)| *n == line_no && requested.contains(&entry.entry));
        if !matched {
            out.extend_from_slice(span);
        }
    }
    parse_proxy_allowlist(&out, profile, path_display)?;
    Ok(out)
}

/// Insert one direct entry (`<host>:<canonical port>` + canonical
/// attribute order), matching presence by target identity (exact
/// host bytes + canonical port so `:0443` == `:443`).
///
/// Untouched lines are copied byte-for-byte; a missing final LF is
/// healed exactly once; the candidate is re-parsed before returning
/// `Ok`. An already-present rule returns the source bytes unchanged.
///
/// # Errors
/// An [`AllowlistV1Error`] for invalid source bytes, invalid
/// attributes, or a candidate that fails the re-parse gate.
pub fn insert_direct_entry(
    bytes: &[u8],
    path_display: &str,
    rule: &DirectRule,
    attrs: &AllowlistAttrs,
) -> Result<Vec<u8>, AllowlistV1Error> {
    let parsed = parse_direct_lines(bytes, path_display)?;
    let target = format!("{}:{}", rule.host, rule.port);
    let line = render_insert_line(&target, attrs).map_err(|reason| {
        whole_err(
            path_display,
            format!("invalid allowlist attributes for '{target}': {reason}"),
            Vec::new(),
        )
    })?;
    if parsed.iter().any(|(_, entry)| entry.rule == *rule) {
        return Ok(bytes.to_vec());
    }
    let candidate = splice_pending(bytes, &line);
    parse_direct_allowlist(&candidate, path_display)?;
    Ok(candidate)
}

/// Remove every direct line whose target identity matches `rule`
/// (exact host bytes + canonical port so `:0443` == `:443`), ignoring
/// trailing attributes/comments and preserving every unrelated byte.
/// A missing rule fails closed.
///
/// # Errors
/// An [`AllowlistV1Error`] for invalid source bytes, a rule not
/// present, or a candidate that fails the re-parse gate.
pub fn remove_direct_entry(
    bytes: &[u8],
    path_display: &str,
    rule: &DirectRule,
) -> Result<Vec<u8>, AllowlistV1Error> {
    let parsed = parse_direct_lines(bytes, path_display)?;
    if !parsed.iter().any(|(_, entry)| entry.rule == *rule) {
        let target = format!("{}:{}", rule.host, rule.port);
        return Err(whole_err(
            path_display,
            format!("entry not present: {target} (direct path)"),
            Vec::new(),
        ));
    }
    let mut out: Vec<u8> = Vec::with_capacity(bytes.len());
    for (index, span) in bytes.split_inclusive(|&b| b == b'\n').enumerate() {
        let line_no = index + 1;
        let matched = parsed
            .iter()
            .any(|(n, entry)| *n == line_no && entry.rule == *rule);
        if !matched {
            out.extend_from_slice(span);
        }
    }
    parse_direct_allowlist(&out, path_display)?;
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn profile() -> ProfileName {
        ProfileName::from_str("main").expect("test profile")
    }

    fn date(s: &str) -> CalendarDate {
        CalendarDate::from_str(s).expect("test date")
    }

    #[test]
    fn calendar_dates_validate_real_months_and_leap_years() {
        for ok in [
            "2024-02-29",
            "2000-02-29",
            "2026-12-31",
            "2026-01-01",
            "0001-01-01",
        ] {
            let d = CalendarDate::from_str(ok).expect("valid date");
            assert_eq!(d.to_string(), ok);
        }
        for bad in [
            "2026-02-29", // non-leap
            "1900-02-29", // century non-leap
            "2026-13-01",
            "2026-00-10",
            "2026-04-31",
            "2026-01-00",
            "2026-01-32",
            "2026-1-01",
            "2026/01/01",
            "20260101",
            "0000-01-01",
            "2026-01-01x",
        ] {
            assert!(
                CalendarDate::from_str(bad).is_err(),
                "should reject {bad:?}"
            );
        }
        assert_eq!(
            CalendarDate::from_str("2026-1-01").unwrap_err(),
            CalendarDateError::Syntax
        );
        assert_eq!(
            CalendarDate::from_str("2026-02-29").unwrap_err(),
            CalendarDateError::InvalidDate
        );
        assert!(CalendarDate::from_ymd(2024, 2, 29).is_ok());
        assert!(CalendarDate::from_ymd(2026, 2, 29).is_err());
    }

    #[test]
    fn parses_proxy_allowlist_with_attrs_and_preserves_stored_fold() {
        let bytes = b"# header comment\0tail\n\
example.com\n\
host:443\n\
h2:0443\n\
h3:0673\n\
.example.org:443 # comment\n\
\n\
   # only a comment\n\
api.example.com project=alpha added=2024-02-29 review_by=2026-12-31 why=\"see #42\" # trailing\n";
        let parsed = parse_proxy_allowlist(bytes, &profile(), "/profiles/main/proxy.allowlist")
            .expect("valid entries");
        let stored: Vec<&str> = parsed.iter().map(|e| e.stored_target.as_str()).collect();
        assert_eq!(
            stored,
            vec![
                "example.com",
                "host:443",
                "h2:0443",
                "h3:0673",
                ".example.org:443",
                "api.example.com",
            ]
        );
        let folded: Vec<String> = parsed.iter().map(|e| e.entry.to_string()).collect();
        assert_eq!(
            folded,
            vec![
                "example.com",
                "host",
                "h2",
                "h3:673",
                ".example.org",
                "api.example.com",
            ]
        );
        // Why keeps the quoted # and drops the trailing comment.
        assert_eq!(parsed[5].attrs.why.as_deref(), Some("see #42"));
        assert_eq!(parsed[5].attrs.project.as_deref(), Some("alpha"));
        assert_eq!(parsed[5].attrs.added, Some(date("2024-02-29")));
        assert_eq!(parsed[5].attrs.review_by, Some(date("2026-12-31")));
        assert_eq!(parsed[5].entry.to_string(), "api.example.com");
    }

    #[test]
    fn parses_direct_allowlist_and_requires_host_port() {
        let bytes = b"10.0.0.1:443\n\
example.com:0443 project=ci added=2026-01-01 why=\"daily fetch\" # pinned\n";
        let parsed = parse_direct_allowlist(bytes, "/profiles/main/direct.allowlist")
            .expect("valid direct entries");
        assert_eq!(parsed[0].stored_target, "10.0.0.1:443");
        assert_eq!(parsed[0].rule.to_string(), "allow-host 10.0.0.1:443");
        assert_eq!(parsed[1].stored_target, "example.com:0443");
        assert_eq!(parsed[1].rule.to_string(), "allow-host example.com:443");
        assert_eq!(parsed[1].attrs.project.as_deref(), Some("ci"));
        assert_eq!(parsed[1].attrs.why.as_deref(), Some("daily fetch"));

        // Bare host without :PORT fails closed, as do CIDR ranges.
        let err = parse_direct_allowlist(b"example.com\n", "/d/direct.allowlist")
            .expect_err("missing port");
        assert_eq!(err.line, 1);
        assert!(err.reason.contains("HOST:PORT"), "{}", err.reason);

        let err = parse_direct_allowlist(b"10.0.0.0/24:443\n", "/d/direct.allowlist")
            .expect_err("CIDR rejected");
        assert_eq!(err.line, 1);
        assert!(
            err.reason.contains("invalid direct allowlist target"),
            "{}",
            err.reason
        );
    }

    #[test]
    fn attrs_fail_closed_on_unknown_duplicate_bad_dates_and_quotes() {
        let path = "/p/proxy.allowlist";
        let cases: &[(&[u8], usize, &str)] = &[
            (
                b"example.com untl=2026-12-01\n",
                1,
                "unknown allowlist attribute 'untl'",
            ),
            (
                b"example.com project=a project=b\n",
                1,
                "duplicate allowlist attribute 'project'",
            ),
            (b"example.com added=2026-02-29\n", 1, "invalid 'added' date"),
            (
                b"example.com review_by=2026-13-01\n",
                1,
                "invalid 'review_by' date",
            ),
            (
                b"example.com until=2027-01-15\n",
                1,
                "unknown allowlist attribute 'until'",
            ),
            (b"example.com why=\"unclosed\n", 1, "unclosed double quote"),
            (b"example.com why=\"bad \\n escape\"\n", 1, "invalid escape"),
            (b"example.com why=\"tab\there\"\n", 1, "control character"),
            (b"example.com project=Bad\n", 1, "invalid 'project' value"),
            (
                b"example.com project=a b\n",
                1,
                "invalid allowlist attribute 'b'",
            ),
            (b"example.com why=hello!\n", 1, "invalid unquoted value"),
            (b"example.com project=\n", 1, "empty value"),
            (b"example.com =x\n", 1, "missing key"),
            (
                b"example.com Added=2026-01-01\n",
                1,
                "invalid allowlist attribute key",
            ),
            (
                b"example.com why=\"a\"x\n",
                1,
                "unexpected character after quoted value",
            ),
            (b"example.com why=\"\"\n", 1, "invalid 'why' value"),
        ];
        for (bytes, line, needle) in cases {
            let err = parse_proxy_allowlist(bytes, &profile(), path).expect_err("must fail");
            assert_eq!(err.line, *line, "line for {needle}: {err:?}");
            assert!(
                err.reason.contains(needle),
                "expected {needle:?} in {:?}",
                err.reason
            );
            assert!(err.offending_line.is_some());
            assert_eq!(err.path_display, path);
            assert_eq!(err.exit_code(), ExitCode::Usage);
            assert_eq!(err.render_for_ensure(), err.render());
            assert!(err.render().starts_with(&format!("Error: {path}:{line}: ")));
        }

        // Over-length project (65) and why (257) are rejected.
        let long_project = format!("example.com project={}\n", "a".repeat(65));
        let err = parse_proxy_allowlist(long_project.as_bytes(), &profile(), path)
            .expect_err("long project");
        assert!(err.reason.contains("invalid 'project'"), "{}", err.reason);
        let long_why = format!("example.com why={}\n", "a".repeat(257));
        let err =
            parse_proxy_allowlist(long_why.as_bytes(), &profile(), path).expect_err("long why");
        assert!(err.reason.contains("invalid 'why'"), "{}", err.reason);
        // 64/256 are accepted.
        let max_project = format!("example.com project={}\n", "a".repeat(64));
        assert!(parse_proxy_allowlist(max_project.as_bytes(), &profile(), path).is_ok());
        let max_why = format!("example.com why={}\n", "a".repeat(256));
        assert!(parse_proxy_allowlist(max_why.as_bytes(), &profile(), path).is_ok());
    }

    #[test]
    fn quoted_hash_comment_and_comment_nuls_are_handled_correctly() {
        let bytes =
            b"a.example why=\"see #42\" # trailing\0comment\nb.example # comment with NUL\0x\n";
        let parsed = parse_proxy_allowlist(bytes, &profile(), "/p/proxy.allowlist").expect("valid");
        assert_eq!(parsed.len(), 2);
        assert_eq!(parsed[0].attrs.why.as_deref(), Some("see #42"));
        assert_eq!(parsed[1].stored_target, "b.example");
        // Escapes decode to quote/backslash and round-trip.
        let escaped = parse_proxy_allowlist(
            b"c.example why=\"say \\\"hi\\\" \\\\ #1\"\n",
            &profile(),
            "/p/proxy.allowlist",
        )
        .expect("escapes");
        assert_eq!(escaped[0].attrs.why.as_deref(), Some("say \"hi\" \\ #1"));
    }

    #[test]
    fn active_nul_invalid_utf8_and_bad_proxy_targets_fail_closed() {
        let err = parse_proxy_allowlist(b"n\0ne # active\n", &profile(), "/p/proxy.allowlist")
            .expect_err("active NUL");
        assert_eq!(err.line, 1);
        assert!(err.reason.contains("NUL"), "{}", err.reason);

        let err = parse_proxy_allowlist(b"\xff\xfe\n", &profile(), "/p/proxy.allowlist")
            .expect_err("invalid UTF-8");
        assert_eq!(err.line, 1);
        assert!(err.reason.contains("UTF-8"), "{}", err.reason);

        // Proxy rejects IPv4 literals with the runnable --direct hint.
        let err = parse_proxy_allowlist(b"203.0.113.7:11434\n", &profile(), "/p/proxy.allowlist")
            .expect_err("IPv4 literal");
        assert!(err.reason.contains("IPv4 literal"), "{}", err.reason);
        assert_eq!(err.fixes.len(), 1);
        assert!(
            err.fixes[0].contains("egresslock allow main 203.0.113.7:11434 --direct"),
            "{:?}",
            err.fixes
        );
        let err = parse_proxy_allowlist(b"203.0.113.7\n", &profile(), "/p/proxy.allowlist")
            .expect_err("bare IPv4 literal");
        assert!(
            err.fixes[0].contains("egresslock allow main 203.0.113.7:443 --direct"),
            "{:?}",
            err.fixes
        );
        // `.10.1.2.3` leading-dot IPv4 is still refused (ARC-51).
        let err = parse_proxy_allowlist(b".10.1.2.3:443\n", &profile(), "/p/proxy.allowlist")
            .expect_err("dot IPv4 literal");
        assert!(
            err.fixes[0].contains("egresslock allow main 10.1.2.3:443 --direct"),
            "{:?}",
            err.fixes
        );

        // Trailing dot, interpolation, bad port and syntax refuse.
        for (bad, needle) in [
            ("name.\n", "trailing dot"),
            ("${VAR}:443\n", "interpolation"),
            ("a.com:99999\n", "port"),
            ("a:b:443\n", "expected host"),
        ] {
            let err = parse_proxy_allowlist(bad.as_bytes(), &profile(), "/p/proxy.allowlist")
                .expect_err("bad proxy target");
            assert!(
                err.reason.to_lowercase().contains(needle),
                "expected {needle:?} in {:?}",
                err.reason
            );
        }
    }

    #[test]
    fn insert_proxy_heals_lf_formats_attrs_and_ignores_present_identity() {
        let path = "/p/proxy.allowlist";
        // Unterminated final line + NUL-in-comment + existing :0443
        // entry with attrs.
        let src: &[u8] =
            b"# meta\0tail\nkeep.example\nold.example:0443 project=legacy # c\nlast.example";
        let attrs = AllowlistAttrs {
            project: Some("newproj".to_owned()),
            added: Some(date("2026-01-02")),
            review_by: Some(date("2026-12-31")),
            why: Some("say \"hi\" #1".to_owned()),
        };
        let out = insert_proxy_entries(
            src,
            &profile(),
            path,
            &[ProxyEntrySpec {
                target: "new.example:8443".to_owned(),
                attrs,
            }],
        )
        .expect("insert ok");
        let expected_prefix = b"# meta\0tail\nkeep.example\nold.example:0443 project=legacy # c\nlast.example\nnew.example:8443 project=newproj added=2026-01-02 review_by=2026-12-31 why=\"say \\\"hi\\\" #1\"\n";
        assert_eq!(out, expected_prefix.to_vec());
        // Candidate re-parses, preserving attrs.
        let reparsed = parse_proxy_allowlist(&out, &profile(), path).expect("reparses");
        assert_eq!(
            reparsed.last().expect("new").stored_target,
            "new.example:8443"
        );
        assert_eq!(
            reparsed.last().expect("new").attrs.why.as_deref(),
            Some("say \"hi\" #1")
        );

        // Identity presence: existing `old.example:0443` matches a
        // request for `old.example:443` and for bare `old.example`
        // (443 folds to bare HTTPS); source bytes returned unchanged.
        let noop = insert_proxy_entries(
            src,
            &profile(),
            path,
            &[
                ProxyEntrySpec {
                    target: "old.example:443".to_owned(),
                    attrs: AllowlistAttrs::default(),
                },
                ProxyEntrySpec {
                    target: "old.example".to_owned(),
                    attrs: AllowlistAttrs::default(),
                },
            ],
        )
        .expect("no-op ok");
        assert_eq!(noop, src.to_vec());
    }

    #[test]
    fn insert_proxy_heals_unterminated_line_and_dedups_batch() {
        let path = "/p/proxy.allowlist";
        let src = b"last.example";
        let out = insert_proxy_entries(
            src,
            &profile(),
            path,
            &[
                ProxyEntrySpec {
                    target: "one.example".to_owned(),
                    attrs: AllowlistAttrs::default(),
                },
                ProxyEntrySpec {
                    target: "one.example:443".to_owned(),
                    attrs: AllowlistAttrs::default(),
                },
            ],
        )
        .expect("insert ok");
        assert_eq!(out, b"last.example\none.example\n".to_vec());
    }

    #[test]
    fn remove_proxy_matches_identity_with_attrs_and_preserves_other_bytes() {
        let path = "/p/proxy.allowlist";
        let src: &[u8] = b"# comment\0x\nkeep.example\nremove.example:0443 project=x added=2026-01-01 # why\ntail.example";
        let out =
            remove_proxy_entries(src, &profile(), path, &["remove.example:443"]).expect("removed");
        // The matching line span (including its LF) disappears; every
        // other byte (NUL comment, unterminated final line) is exact.
        assert_eq!(out, b"# comment\0x\nkeep.example\ntail.example".to_vec());

        // Bare host identity vs :443 fold removes the :0443 line.
        let src2: &[u8] = b"a.example:0443\nb.example\n";
        let out = remove_proxy_entries(src2, &profile(), path, &["a.example"]).expect("removed");
        assert_eq!(out, b"b.example\n".to_vec());

        // Missing entry fails closed at line 0.
        let err =
            remove_proxy_entries(src, &profile(), path, &["missing.example"]).expect_err("missing");
        assert_eq!(err.line, 0);
        assert_eq!(
            err.reason,
            "entry not present: missing.example (proxy path)"
        );
    }

    #[test]
    fn insert_and_remove_direct_entries_are_byte_preserving_and_identity_based() {
        let path = "/p/direct.allowlist";
        let src: &[u8] = b"# note\0x\n10.0.0.1:443 project=old\nkeep.example:8443";
        let rule = DirectRule::from_str("example.com:0443").expect("rule");
        let attrs = AllowlistAttrs {
            why: Some("daily #fetch".to_owned()),
            project: Some("ci".to_owned()),
            added: Some(date("2026-02-28")),
            review_by: None,
        };
        let out = insert_direct_entry(src, path, &rule, &attrs).expect("insert");
        assert_eq!(
            out,
            b"# note\0x\n10.0.0.1:443 project=old\nkeep.example:8443\nexample.com:443 project=ci added=2026-02-28 why=\"daily #fetch\"\n".to_vec()
        );
        let reparsed = parse_direct_allowlist(&out, path).expect("reparses");
        assert_eq!(reparsed.last().expect("new").rule, rule);
        assert_eq!(
            reparsed.last().expect("new").attrs.why.as_deref(),
            Some("daily #fetch")
        );

        // Already present by identity (:0443 == :443) -> unchanged.
        let noop =
            insert_direct_entry(b"example.com:0443 # x\n", path, &rule, &attrs).expect("no-op");
        assert_eq!(noop, b"example.com:0443 # x\n".to_vec());

        // Removal matches :0443 against :443 and removes attributes too,
        // preserving comment NULs and an unterminated final line.
        let remove_src: &[u8] =
            b"# note\0x\nkeep.example:443\nremove.example:0443 project=x # comment\ntail.example:443";
        let remove_rule = DirectRule::from_str("remove.example:443").expect("rule");
        let out = remove_direct_entry(remove_src, path, &remove_rule).expect("removed");
        assert_eq!(
            out,
            b"# note\0x\nkeep.example:443\ntail.example:443".to_vec()
        );

        // Missing direct rule fails closed.
        let err =
            remove_direct_entry(b"keep.example:443\n", path, &remove_rule).expect_err("missing");
        assert_eq!(err.line, 0);
        assert_eq!(
            err.reason,
            "entry not present: remove.example:443 (direct path)"
        );
    }

    #[test]
    fn insert_rejects_invalid_attrs_and_cleans_quotes() {
        let path = "/p/proxy.allowlist";
        let bad_attrs = AllowlistAttrs {
            project: Some("UPPER".to_owned()),
            ..AllowlistAttrs::default()
        };
        let err = insert_proxy_entries(
            b"",
            &profile(),
            path,
            &[ProxyEntrySpec {
                target: "example.com".to_owned(),
                attrs: bad_attrs,
            }],
        )
        .expect_err("invalid project");
        assert_eq!(err.line, 0);
        assert!(err.reason.contains("invalid project"), "{}", err.reason);

        // A valid why with quotes/backslashes/# renders quoted and
        // round-trips to the exact string.
        let why = "src: \"a\"\\b #9".to_owned();
        let attrs = AllowlistAttrs {
            why: Some(why.clone()),
            ..AllowlistAttrs::default()
        };
        let out = insert_proxy_entries(
            b"",
            &profile(),
            path,
            &[ProxyEntrySpec {
                target: "example.com".to_owned(),
                attrs,
            }],
        )
        .expect("insert");
        let parsed = parse_proxy_allowlist(&out, &profile(), path).expect("parses");
        assert_eq!(parsed[0].attrs.why.as_deref(), Some(why.as_str()));
    }

    #[test]
    fn bom_prefixed_allowlists_are_refused_at_line_one() {
        let proxy_path = "/profiles/main/proxy.allowlist";
        let proxy_cases: &[&[u8]] = &[
            b"\xEF\xBB\xBFapi.example.test:443\n",
            b"\xEF\xBB\xBF# comment\napi.example.test:443\n",
            b"\xEF\xBB\xBF\n",
            b"\xEF\xBB\xBF",
        ];
        for bytes in proxy_cases {
            let err = parse_proxy_allowlist(bytes, &profile(), proxy_path)
                .expect_err("BOM-prefixed proxy allowlist must fail closed");
            assert_eq!(err.line, 1);
            assert!(
                err.reason
                    .contains("file starts with a UTF-8 BOM (EF BB BF)"),
                "{}",
                err.reason
            );
            assert!(err.reason.contains("re-save as UTF-8 without BOM"));
            assert!(err.offending_line.is_some());
            assert_eq!(err.path_display, proxy_path);
            assert_eq!(err.exit_code(), ExitCode::Usage);
            assert!(err
                .render()
                .starts_with(&format!("Error: {proxy_path}:1: ")));
        }

        let direct_path = "/profiles/main/direct.allowlist";
        let direct_cases: &[&[u8]] = &[
            b"\xEF\xBB\xBFapi.example.test:443\n",
            b"\xEF\xBB\xBF# comment\napi.example.test:443\n",
            b"\xEF\xBB\xBF\n",
            b"\xEF\xBB\xBF",
        ];
        for bytes in direct_cases {
            let err = parse_direct_allowlist(bytes, direct_path)
                .expect_err("BOM-prefixed direct allowlist must fail closed");
            assert_eq!(err.line, 1);
            assert!(
                err.reason
                    .contains("file starts with a UTF-8 BOM (EF BB BF)"),
                "{}",
                err.reason
            );
            assert!(err.reason.contains("re-save as UTF-8 without BOM"));
            assert!(err.offending_line.is_some());
            assert_eq!(err.path_display, direct_path);
            assert_eq!(err.exit_code(), ExitCode::Usage);
            assert!(err
                .render()
                .starts_with(&format!("Error: {direct_path}:1: ")));
        }

        // Without a BOM the same entries still parse unchanged.
        let ok = parse_proxy_allowlist(b"api.example.test:443\n", &profile(), "/p/proxy.allowlist")
            .expect("clean proxy parses");
        assert_eq!(ok.len(), 1);
        let ok = parse_direct_allowlist(b"api.example.test:443\n", "/p/direct.allowlist")
            .expect("clean direct parses");
        assert_eq!(ok.len(), 1);
    }

    #[test]
    fn future_allowlist_attributes_fail_closed() {
        use std::collections::BTreeMap;

        use crate::compiler::{compile_generation, GenerationInputs};
        use crate::net::{Port, ProfileSubnet, StrictIpv4};
        use crate::policy::{DirectHost, GatewayConfig, ProfileConfig};

        let proxy_path = "/p/proxy.allowlist";
        let direct_path = "/p/direct.allowlist";
        let rejected: &[(&str, &str)] = &[
            ("until=2027-01-15", "unknown allowlist attribute 'until'"),
            ("trust=private", "unknown allowlist attribute 'trust'"),
            ("methods=GET", "unknown allowlist attribute 'methods'"),
            ("upload=deny", "unknown allowlist attribute 'upload'"),
            (
                "review_by=2027-01-15 review_by=2027-02-01",
                "duplicate allowlist attribute 'review_by'",
            ),
            (
                "review_by=2026-02-29",
                "invalid 'review_by' date '2026-02-29'",
            ),
        ];
        for (attrs, needle) in rejected {
            let proxy_line = format!("api.example.com {attrs}\n");
            let err = parse_proxy_allowlist(proxy_line.as_bytes(), &profile(), proxy_path)
                .expect_err("proxy future/invalid attribute must fail closed");
            assert_eq!(err.line, 1, "proxy {attrs}: {err:?}");
            assert!(err.reason.contains(needle), "proxy {attrs}: {}", err.reason);
            assert_eq!(err.exit_code(), ExitCode::Usage);
            assert!(err.offending_line.is_some());

            let direct_line = format!("db.internal:5432 {attrs}\n");
            let err = parse_direct_allowlist(direct_line.as_bytes(), direct_path)
                .expect_err("direct future/invalid attribute must fail closed");
            assert_eq!(err.line, 1, "direct {attrs}: {err:?}");
            assert!(
                err.reason.contains(needle),
                "direct {attrs}: {}",
                err.reason
            );
            assert_eq!(err.exit_code(), ExitCode::Usage);
            assert!(err.offending_line.is_some());
        }

        let proxy_bare =
            parse_proxy_allowlist(b"api.example.com\n", &profile(), proxy_path).expect("bare");
        let proxy_attrs = parse_proxy_allowlist(
            b"api.example.com added=2026-01-01 review_by=2027-01-15 project=alpha why=\"quarterly review\"\n",
            &profile(),
            proxy_path,
        )
        .expect("valid metadata");
        assert_eq!(proxy_attrs[0].attrs.added, Some(date("2026-01-01")));
        assert_eq!(proxy_attrs[0].attrs.review_by, Some(date("2027-01-15")));
        assert_eq!(proxy_attrs[0].attrs.project.as_deref(), Some("alpha"));
        assert_eq!(
            proxy_attrs[0].attrs.why.as_deref(),
            Some("quarterly review")
        );
        assert_eq!(proxy_bare[0].stored_target, proxy_attrs[0].stored_target);
        assert_eq!(proxy_bare[0].entry, proxy_attrs[0].entry);

        let direct_bare =
            parse_direct_allowlist(b"db.internal:5432\n", direct_path).expect("bare direct");
        let direct_attrs = parse_direct_allowlist(
            b"db.internal:5432 added=2026-01-01 review_by=2027-01-15 project=alpha why=\"quarterly review\"\n",
            direct_path,
        )
        .expect("valid direct metadata");
        assert_eq!(direct_attrs[0].attrs.added, Some(date("2026-01-01")));
        assert_eq!(direct_attrs[0].attrs.review_by, Some(date("2027-01-15")));
        assert_eq!(direct_attrs[0].attrs.project.as_deref(), Some("alpha"));
        assert_eq!(
            direct_attrs[0].attrs.why.as_deref(),
            Some("quarterly review")
        );
        assert_eq!(direct_bare[0].stored_target, direct_attrs[0].stored_target);
        assert_eq!(direct_bare[0].rule, direct_attrs[0].rule);

        // R3: metadata stays out of compiled policy: attaching or changing
        // metadata must not alter the compiled generation digest/output.
        let base_profile = ProfileConfig::new(
            profile(),
            ProfileSubnet::from_str("10.20.0.0/24").expect("subnet"),
            GatewayConfig {
                ip: StrictIpv4::from_str("10.20.0.2").expect("gateway ip"),
                port: Port::from_str("3128").expect("gateway port"),
            },
        );
        let dns: Vec<StrictIpv4> = Vec::new();
        let no_pins: BTreeMap<DirectHost, Vec<StrictIpv4>> = BTreeMap::new();
        let compile_proxy = |entries: &[AllowEntry]| {
            compile_generation(GenerationInputs {
                profile: &base_profile,
                bridge_if: "podman1",
                resolved_pins: &no_pins,
                v6_chain_exists: false,
                profile_chain_exists: false,
                allowlist_src_display: proxy_path,
                cfg_dir_display: "/etc/squid/egresslock",
                folded_entries: entries,
                gw_dns: &dns,
            })
            .expect("proxy generation compiles")
        };
        let bare_entries: Vec<AllowEntry> =
            proxy_bare.iter().map(|entry| entry.entry.clone()).collect();
        let attr_entries: Vec<AllowEntry> = proxy_attrs
            .iter()
            .map(|entry| entry.entry.clone())
            .collect();
        assert_eq!(compile_proxy(&bare_entries), compile_proxy(&attr_entries));

        let mut direct_conf_bare = base_profile.clone();
        direct_conf_bare.direct_rules =
            direct_bare.iter().map(|entry| entry.rule.clone()).collect();
        let mut direct_conf_attrs = base_profile;
        direct_conf_attrs.direct_rules = direct_attrs
            .iter()
            .map(|entry| entry.rule.clone())
            .collect();
        let mut direct_pins: BTreeMap<DirectHost, Vec<StrictIpv4>> = BTreeMap::new();
        direct_pins.insert(
            DirectHost::from_str("db.internal").expect("direct host"),
            vec![StrictIpv4::from_str("192.0.2.20").expect("pinned ip")],
        );
        let empty_entries: Vec<AllowEntry> = Vec::new();
        let compile_direct = |conf: &ProfileConfig| {
            compile_generation(GenerationInputs {
                profile: conf,
                bridge_if: "podman1",
                resolved_pins: &direct_pins,
                v6_chain_exists: false,
                profile_chain_exists: false,
                allowlist_src_display: proxy_path,
                cfg_dir_display: "/etc/squid/egresslock",
                folded_entries: &empty_entries,
                gw_dns: &dns,
            })
            .expect("direct generation compiles")
        };
        assert_eq!(
            compile_direct(&direct_conf_bare),
            compile_direct(&direct_conf_attrs)
        );
    }
}
