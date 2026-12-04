//! `.pins` and `.revoke-pending` wire codecs (EGL-677 P3/D3).
//!
//! Bash-parity sources (frozen at `v0.13.0`):
//! - Shared wire line grammar `<host>|<port> <ip1>[ <ip2>...]`
//!   (EGL-219-D7): the record readers `read_pin_record`
//!   (`egresslock:2806-2875`), `revoke_pending_scan` (`:2886-2924`) and
//!   `live_pin_daddr` (`:3161-3196`) all match
//!   `^([^|[:space:]]+)\|([0-9]+)[[:space:]]+([0-9.]+( [0-9.]+)*)$`:
//!   a non-empty `|`- and whitespace-free host token, one `|`, a digit
//!   port, at least one ASCII whitespace, then a single-space-joined
//!   address set. Only truly empty lines are skipped — a
//!   whitespace-only line fails the grammar and is corrupt.
//! - Duplicate keys: identical duplicate lines collapse first-wins
//!   (the conf `allow-host` grammar is "ordered, repeatable", so the
//!   ensure's own writer may emit the identical line twice); a
//!   DISAGREEING duplicate (different set value, compared in order) is
//!   a named corrupt — stricter than silent last-wins, consistent with
//!   EGL-140's fail-closed posture. A repeated address within one
//!   line is a non-canonical set the engine never writes — corrupt.
//! - `.pins` coverage (`read_pin_record`, `:2836-2875`): every conf
//!   `allow-host` entry must have a record key (`missing entry`) and
//!   the record must hold no extra key (`stale entry`) — except a
//!   zero-allow-host profile, which is exempt (EGL-391-D5: verify
//!   never consults the record there).
//! - `write_pin_record` (`:2681-2763`) emits one line per conf entry
//!   in conf order: `"<host>|<port> <ip1> <ip2>...\n"`, each line's
//!   set taken from the per-ensure resolved cache.
//! - `.revoke-pending` (EGL-480-D2/D3): missing and empty are ABSENT
//!   (a crashed clear leaves an empty file; it is not an unfinished
//!   revocation); anything else malformed is CORRUPT (fail closed).
//!   `revoke_pending_write` (`:2940-3014`) unions same-key captures
//!   order-stably (captured addresses first, then prior unseen
//!   members — never drops a member) and caches the prior line
//!   byte-for-byte; `revoke_pending_unwind` (`:3019-3066`) is the
//!   die-free restore; `revoke_pending_clear_entry` (`:3070-3110`)
//!   drops the finished key, removing the file when the last entry
//!   goes.
//!
//! Deliberate tightenings over the Bash regexes (fail-closed, per the
//! EGL-677 research): the port must be the CANONICAL decimal spelling
//! (`0443` is corrupt — Bash's `[0-9]+` accepted it, but the writer
//! only ever emits canonical), every address token must be a strict
//! canonical IPv4 (`1.2.3.4.5` / `01.2.3.4` are corrupt), and a
//! non-UTF-8 line is corrupt (rendered lossily in the error) where
//! Bash matched bytes loosely.

use std::collections::BTreeMap;
use std::fmt;
use std::str::FromStr;

use crate::net::{Port, StrictIpv4};
use crate::policy::{DirectHost, DirectRule};

/// One record key: `<host>|<port>` on the wire.
#[derive(Clone, PartialEq, Eq, Hash, Debug)]
pub struct PinKey {
    pub host: DirectHost,
    pub port: Port,
}

impl fmt::Display for PinKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}|{}", self.host, self.port)
    }
}

/// A `.pins` record: ordered, unique `(key, address set)` entries —
/// identical duplicate lines collapsed first-wins, each set non-empty
/// and duplicate-free (EGL-219-D7).
#[derive(Clone, PartialEq, Eq, Debug, Default)]
pub struct PinRecord {
    entries: Vec<(PinKey, Vec<StrictIpv4>)>,
}

/// A `.pins` parse or coverage failure (`read_pin_record` /
/// `live_pin_daddr` parity — every class is fail-closed corrupt).
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum PinRecordError {
    /// A line that does not match the wire grammar, holds a
    /// non-canonical port, a non-strict address token, or non-UTF-8
    /// bytes (`line` is the UTF-8 lossy spelling, no LF).
    CorruptLine { line: String },
    /// A repeated address within one line — a non-canonical set the
    /// engine never writes.
    RepeatedAddress { line: String },
    /// The same key twice with different (order-sensitive) set values.
    DisagreeingDuplicateKey { host: DirectHost, port: Port },
    /// A conf `allow-host` rule with no record key.
    MissingEntry { rule: DirectRule },
    /// A record key that matches no conf `allow-host` rule.
    StaleEntry { host: DirectHost, port: Port },
}

impl fmt::Display for PinRecordError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            // The parenthetical cores of the frozen verify/die
            // messages (`read_pin_record`, `live_pin_daddr`); the
            // caller owns the `verify:` / `disallow --direct:` frame.
            Self::CorruptLine { line } => {
                write!(f, "pin record corrupt (line: '{line}')")
            }
            Self::RepeatedAddress { line } => {
                write!(f, "pin record corrupt (repeated address in line: '{line}')")
            }
            Self::DisagreeingDuplicateKey { host, port } => {
                write!(
                    f,
                    "pin record corrupt (disagreeing duplicate key for {host}:{port})"
                )
            }
            Self::MissingEntry { rule } => {
                write!(
                    f,
                    "pin record corrupt (missing entry for {}:{})",
                    rule.host, rule.port
                )
            }
            Self::StaleEntry { host, port } => {
                write!(f, "pin record corrupt (stale entry for {host}:{port})")
            }
        }
    }
}

impl PinRecordError {
    /// The parenthetical detail of the frozen `read_pin_record`
    /// verify message (`egresslock:2839-2875`): the caller owns the
    /// `verify: pin record corrupt for profile '...' (...)` frame.
    #[must_use]
    pub fn verify_detail(&self) -> String {
        match self {
            Self::CorruptLine { line } => format!("line: '{line}'"),
            Self::RepeatedAddress { line } => {
                format!("repeated address in line: '{line}'")
            }
            Self::DisagreeingDuplicateKey { host, port } => {
                format!("disagreeing duplicate key for {host}:{port}")
            }
            Self::MissingEntry { rule } => {
                format!("missing entry for {}:{}", rule.host, rule.port)
            }
            Self::StaleEntry { host, port } => format!("stale entry for {host}:{port}"),
        }
    }

    /// The parenthetical detail of the frozen `live_pin_daddr`
    /// disallow message (`egresslock:3153-3256`). The corrupt-line
    /// spelling differs from the verify reader ("corrupt line" vs
    /// "line") and a coverage gap is "no entry for" there.
    #[must_use]
    pub fn capture_detail(&self) -> String {
        match self {
            Self::CorruptLine { line } => format!("corrupt line: '{line}'"),
            Self::MissingEntry { rule } => {
                format!("no entry for {}:{}", rule.host, rule.port)
            }
            other => other.verify_detail(),
        }
    }
}

impl std::error::Error for PinRecordError {}

/// A `.pins` build failure (`write_pin_record` parity — the record is
/// only ever written from the per-ensure resolved-set cache).
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum PinBuildError {
    /// A conf entry's host has no resolved set cached.
    MissingResolvedSet { host: DirectHost },
    /// A conf entry's resolved set is empty.
    EmptyResolvedSet { host: DirectHost },
    /// A conf entry's resolved set repeats an address — the record
    /// this build would emit is one its own reader rejects.
    RepeatedResolvedAddress { host: DirectHost },
}

impl fmt::Display for PinBuildError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MissingResolvedSet { host } => {
                write!(f, "no resolved set cached for {host} — fail closed")
            }
            Self::EmptyResolvedSet { host } => {
                write!(f, "the resolved set for {host} is empty")
            }
            Self::RepeatedResolvedAddress { host } => {
                write!(f, "the resolved set for {host} repeats an address")
            }
        }
    }
}

impl std::error::Error for PinBuildError {}

/// One `.revoke-pending` entry: the parsed key and captured set plus
/// the exact scanned line (no LF) — unwind restores `raw_line`
/// byte-for-byte (EGL-480-D2).
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct RevokePendingEntry {
    pub key: PinKey,
    pub ips: Vec<StrictIpv4>,
    /// The exact line as scanned (spacing preserved); a freshly
    /// unioned entry carries its canonical serialization.
    pub raw_line: String,
}

/// A `.revoke-pending` record: ordered unique entries, each keeping
/// its raw line (EGL-480-D2/D3).
#[derive(Clone, PartialEq, Eq, Debug, Default)]
pub struct RevokePendingRecord {
    entries: Vec<RevokePendingEntry>,
}

/// The `revoke_pending_scan` trichotomy: missing/empty is `Absent`
/// (a crashed clear leaves an empty file — not an unfinished
/// revocation), malformed is `Corrupt` (fail closed), anything else
/// is `Present`.
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum RevokePendingScan {
    Absent,
    Present(RevokePendingRecord),
    /// The offending line (UTF-8 lossy, no LF) — Bash's rc-2 carried
    /// no detail; this names the line the operator must inspect.
    Corrupt(String),
}

/// The die-free rewind token for one `union_pending_entry` write
/// (EGL-480-D2): `prior_line` is the entry's pre-write line
/// (`None` when the key was absent), restored byte-for-byte.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct RevokeUnwindToken {
    pub key: PinKey,
    pub prior_line: Option<String>,
}

/// A pending-revocation record update failure.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum RevokeRecordError {
    /// The revoked rule's captured address set is empty
    /// (`revoke_pending_write`, `:2962`).
    EmptyCapture,
}

impl fmt::Display for RevokeRecordError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::EmptyCapture => f.write_str(
                "cannot record the pending revocation: the revoked rule's address set is empty",
            ),
        }
    }
}

impl std::error::Error for RevokeRecordError {}

// --- shared wire grammar ------------------------------------------------

/// One scanned wire entry before duplicate collapse.
#[derive(Clone, PartialEq, Eq, Debug)]
struct WireEntry {
    raw_line: String,
    key: PinKey,
    ips: Vec<StrictIpv4>,
}

/// Per-line wire-grammar failure kind; the scan level attaches the
/// offending line (UTF-8 lossy, no LF).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum WireLineKind {
    Corrupt,
    RepeatedAddress,
}

/// Per-line wire-grammar failure; the payload is the offending line
/// (UTF-8 lossy, no LF).
#[derive(Clone, PartialEq, Eq, Debug)]
enum WireLineError {
    Corrupt(String),
    RepeatedAddress(String),
}

impl PinRecord {
    /// Parse and bidirectionally verify a `.pins` record
    /// (`read_pin_record` parity): every conf rule covered, no stale
    /// extra key. A zero-rule profile is exempt from both checks
    /// (EGL-391-D5 — verify never consults the record there).
    pub fn parse_and_verify(
        bytes: &[u8],
        expected_rules: &[DirectRule],
    ) -> Result<Self, PinRecordError> {
        let record = Self::parse_wire(bytes)?;
        if expected_rules.is_empty() {
            return Ok(record);
        }
        record.coverage(expected_rules)?;
        for (key, _) in &record.entries {
            let covered = expected_rules
                .iter()
                .any(|r| r.host == key.host && r.port == key.port);
            if !covered {
                return Err(PinRecordError::StaleEntry {
                    host: key.host.clone(),
                    port: key.port,
                });
            }
        }
        Ok(record)
    }

    /// Parse a `.pins` record for live capture (`live_pin_daddr`
    /// parity, `:3161-3196`): same line/duplicate checks plus conf
    /// coverage — without failing on extra stale keys first.
    pub fn parse_for_live_capture(
        bytes: &[u8],
        expected_rules: &[DirectRule],
    ) -> Result<Self, PinRecordError> {
        let record = Self::parse_wire(bytes)?;
        record.coverage(expected_rules)?;
        Ok(record)
    }

    /// The ordered `(key, set)` entries after first-wins collapse.
    #[must_use]
    pub fn entries(&self) -> &[(PinKey, Vec<StrictIpv4>)] {
        &self.entries
    }

    /// The address set for `key`, if present.
    #[must_use]
    pub fn get(&self, key: &PinKey) -> Option<&[StrictIpv4]> {
        self.entries
            .iter()
            .find(|(k, _)| k == key)
            .map(|(_, ips)| ips.as_slice())
    }

    /// The exact bytes `write_pin_record` emits: one
    /// `<host>|<port> <ips>` line per entry, each newline-terminated.
    #[must_use]
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::new();
        for (key, ips) in &self.entries {
            out.extend_from_slice(key.to_string().as_bytes());
            for ip in ips {
                out.push(b' ');
                out.extend_from_slice(ip.to_string().as_bytes());
            }
            out.push(b'\n');
        }
        out
    }

    /// Build the record bytes from the conf rules and the per-ensure
    /// resolved-set cache (`write_pin_record` parity: one line per
    /// conf entry in conf order — including repeated rules, whose
    /// identical lines the reader collapses).
    pub fn from_resolved(
        expected_rules: &[DirectRule],
        resolved_by_host: &BTreeMap<DirectHost, Vec<StrictIpv4>>,
    ) -> Result<Vec<u8>, PinBuildError> {
        let mut out = Vec::new();
        for rule in expected_rules {
            let ips = resolved_by_host.get(&rule.host);
            let Some(ips) = ips else {
                return Err(PinBuildError::MissingResolvedSet {
                    host: rule.host.clone(),
                });
            };
            if ips.is_empty() {
                return Err(PinBuildError::EmptyResolvedSet {
                    host: rule.host.clone(),
                });
            }
            for (i, ip) in ips.iter().enumerate() {
                if ips[..i].contains(ip) {
                    return Err(PinBuildError::RepeatedResolvedAddress {
                        host: rule.host.clone(),
                    });
                }
            }
            out.extend_from_slice(rule.host.to_string().as_bytes());
            out.push(b'|');
            out.extend_from_slice(rule.port.to_string().as_bytes());
            for ip in ips {
                out.push(b' ');
                out.extend_from_slice(ip.to_string().as_bytes());
            }
            out.push(b'\n');
        }
        Ok(out)
    }

    /// Parse the wire grammar and collapse identical duplicate keys
    /// first-wins; a disagreeing duplicate (order-sensitive set
    /// compare, like Bash's string compare) fails corrupt.
    fn parse_wire(bytes: &[u8]) -> Result<Self, PinRecordError> {
        let entries = scan_wire_entries(bytes).map_err(wire_err_to_pin_err)?;
        let mut collapsed: Vec<(PinKey, Vec<StrictIpv4>)> = Vec::new();
        for WireEntry { key, ips, .. } in entries {
            if let Some((_, prior)) = collapsed.iter_mut().find(|(k, _)| *k == key) {
                if *prior != ips {
                    return Err(PinRecordError::DisagreeingDuplicateKey {
                        host: key.host,
                        port: key.port,
                    });
                }
            } else {
                collapsed.push((key, ips));
            }
        }
        Ok(Self { entries: collapsed })
    }

    /// Every conf rule must have a record key (coverage before any
    /// count/skip return — `live_pin_daddr` D9/D12).
    fn coverage(&self, expected_rules: &[DirectRule]) -> Result<(), PinRecordError> {
        for rule in expected_rules {
            let key = PinKey {
                host: rule.host.clone(),
                port: rule.port,
            };
            if self.get(&key).is_none() {
                return Err(PinRecordError::MissingEntry { rule: rule.clone() });
            }
        }
        Ok(())
    }
}

impl RevokePendingRecord {
    /// The `revoke_pending_scan` trichotomy over raw record bytes:
    /// missing/empty (or only empty lines) is [`RevokePendingScan::Absent`],
    /// malformed content is [`RevokePendingScan::Corrupt`], and valid
    /// entries (identical duplicates collapsed first-wins, each
    /// keeping its raw line) are [`RevokePendingScan::Present`].
    #[must_use]
    pub fn scan_bytes(bytes: &[u8]) -> RevokePendingScan {
        let entries = match scan_wire_entries(bytes) {
            Ok(entries) => entries,
            Err(WireLineError::Corrupt(line)) => return RevokePendingScan::Corrupt(line),
            Err(WireLineError::RepeatedAddress(line)) => {
                return RevokePendingScan::Corrupt(line);
            }
        };
        let mut record = Self::default();
        for WireEntry { raw_line, key, ips } in entries {
            if let Some(prior) = record.entries.iter().find(|e| e.key == key) {
                if prior.ips != ips {
                    return RevokePendingScan::Corrupt(raw_line);
                }
                continue;
            }
            record
                .entries
                .push(RevokePendingEntry { key, ips, raw_line });
        }
        if record.entries.is_empty() {
            RevokePendingScan::Absent
        } else {
            RevokePendingScan::Present(record)
        }
    }

    /// The ordered entries after first-wins collapse.
    #[must_use]
    pub fn entries(&self) -> &[RevokePendingEntry] {
        &self.entries
    }

    /// The record's bytes: each entry's raw line (spacing preserved)
    /// plus one newline — byte-stable across union/unwind/clear of
    /// unrelated entries.
    #[must_use]
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::new();
        for entry in &self.entries {
            out.extend_from_slice(entry.raw_line.as_bytes());
            out.push(b'\n');
        }
        out
    }
}

/// Union one revocation capture into the pending record
/// (`revoke_pending_write` parity, EGL-480-D2/D3): this capture's
/// addresses first (duplicates collapsed in order), then the prior
/// entry's unseen members appended — order-stable, never drops a
/// member. Returns the updated record, the union set (the caller's
/// flush/confirmation scope), and the byte-exact rewind token.
///
/// `existing` is `None` when no record is present (a fresh record is
/// created with the single entry).
pub fn union_pending_entry(
    existing: Option<&RevokePendingRecord>,
    key: PinKey,
    captured_ips: &[StrictIpv4],
) -> Result<(RevokePendingRecord, Vec<StrictIpv4>, RevokeUnwindToken), RevokeRecordError> {
    if captured_ips.is_empty() {
        return Err(RevokeRecordError::EmptyCapture);
    }
    let mut union_ips = Vec::new();
    for ip in captured_ips {
        if !union_ips.contains(ip) {
            union_ips.push(*ip);
        }
    }
    let mut record = existing.cloned().unwrap_or_default();
    let mut prior_line = None;
    let mut found = false;
    for entry in &mut record.entries {
        if entry.key != key {
            continue;
        }
        prior_line = Some(entry.raw_line.clone());
        for ip in &entry.ips {
            if !union_ips.contains(ip) {
                union_ips.push(*ip);
            }
        }
        entry.ips = union_ips.clone();
        entry.raw_line = wire_line(&key, &union_ips);
        found = true;
        break;
    }
    if !found {
        record.entries.push(RevokePendingEntry {
            key: key.clone(),
            ips: union_ips.clone(),
            raw_line: wire_line(&key, &union_ips),
        });
    }
    let token = RevokeUnwindToken { key, prior_line };
    Ok((record, union_ips, token))
}

/// The die-free rewind for a not-committed union
/// (`revoke_pending_unwind` parity, EGL-480-D2): restores the
/// token's prior line byte-for-byte, or drops the entry when the key
/// had no prior line. `None` means the record became empty — the
/// caller unlinks `<profile>.revoke-pending`. A key missing from
/// `current` (or a token whose prior line cannot be re-parsed —
/// impossible by construction) leaves the record unchanged.
#[must_use]
pub fn unwind_pending_entry(
    current: &RevokePendingRecord,
    token: &RevokeUnwindToken,
) -> Option<RevokePendingRecord> {
    let Some(pos) = current.entries.iter().position(|e| e.key == token.key) else {
        return Some(current.clone());
    };
    let Some(prior_line) = token.prior_line.as_ref() else {
        let mut entries = current.entries.clone();
        entries.remove(pos);
        return if entries.is_empty() {
            None
        } else {
            Some(RevokePendingRecord { entries })
        };
    };
    match parse_wire_line(prior_line) {
        Ok((key, ips)) if key == token.key => {
            let mut entries = current.entries.clone();
            entries[pos] = RevokePendingEntry {
                key,
                ips,
                raw_line: prior_line.clone(),
            };
            Some(RevokePendingRecord { entries })
        }
        // Unreachable by construction (the token's prior line was
        // scanned valid); leave the record, as Bash leaves it when
        // an unwind step fails.
        _ => Some(current.clone()),
    }
}

/// Drop one finished entry (`revoke_pending_clear_entry` parity,
/// EGL-480-D3/D5): `(was_present, remaining)`. `remaining` is `None`
/// when the entry was the last (the caller unlinks the record file)
/// or when nothing needed clearing — both are no-op writes for the
/// caller.
#[must_use]
pub fn clear_pending_entry(
    current: &RevokePendingRecord,
    key: &PinKey,
) -> (bool, Option<RevokePendingRecord>) {
    let Some(pos) = current.entries.iter().position(|e| e.key == *key) else {
        return (false, None);
    };
    let mut entries = current.entries.clone();
    entries.remove(pos);
    if entries.is_empty() {
        (true, None)
    } else {
        (true, Some(RevokePendingRecord { entries }))
    }
}

/// Scan raw record bytes into wire entries in file order (only truly
/// empty lines skipped; whitespace-only lines are corrupt, exactly
/// like the frozen Bash readers).
fn scan_wire_entries(bytes: &[u8]) -> Result<Vec<WireEntry>, WireLineError> {
    let mut out = Vec::new();
    for line in bytes.split(|&b| b == b'\n') {
        if line.is_empty() {
            continue;
        }
        let raw_line = String::from_utf8_lossy(line).into_owned();
        let Ok(text) = std::str::from_utf8(line) else {
            return Err(WireLineError::Corrupt(raw_line));
        };
        match parse_wire_line(text) {
            Ok((key, ips)) => out.push(WireEntry { raw_line, key, ips }),
            Err(WireLineKind::Corrupt) => return Err(WireLineError::Corrupt(raw_line)),
            Err(WireLineKind::RepeatedAddress) => {
                return Err(WireLineError::RepeatedAddress(raw_line));
            }
        }
    }
    Ok(out)
}

/// Parse one `<host>|<port> <ip...>` line (EGL-219-D7 grammar,
/// tightened to canonical port spellings and strict IPv4 tokens).
fn parse_wire_line(line: &str) -> Result<(PinKey, Vec<StrictIpv4>), WireLineKind> {
    let (host_str, rest) = line.split_once('|').ok_or(WireLineKind::Corrupt)?;
    if host_str.is_empty()
        || host_str
            .bytes()
            .any(|b| b == b'|' || b.is_ascii_whitespace())
    {
        return Err(WireLineKind::Corrupt);
    }
    let rest_bytes = rest.as_bytes();
    // <port digits> then a mandatory whitespace run then the set.
    let Some(port_end) = rest_bytes.iter().position(|&b| !b.is_ascii_digit()) else {
        return Err(WireLineKind::Corrupt);
    };
    // `port_end` is a found index, so the byte exists: a found
    // non-digit that is not whitespace (e.g. a second `|`) is
    // corrupt, and a digit-only tail (no address set) is corrupt.
    if !rest_bytes[port_end].is_ascii_whitespace() {
        return Err(WireLineKind::Corrupt);
    }
    let set_start = port_end
        + rest_bytes[port_end..]
            .iter()
            .position(|&b| !b.is_ascii_whitespace())
            .ok_or(WireLineKind::Corrupt)?;
    let port_str = &rest[..port_end];
    let port = Port::from_str(port_str).map_err(|_| WireLineKind::Corrupt)?;
    if port_str != port.to_string() {
        // Canonical decimal only (`0443` is corrupt — the writer only
        // ever emits canonical spellings).
        return Err(WireLineKind::Corrupt);
    }
    let host = DirectHost::from_str(host_str).map_err(|_| WireLineKind::Corrupt)?;
    // The set is single-space-joined with no leading/trailing gap
    // (`[0-9.]+( [0-9.]+)*`).
    let set_str = &rest[set_start..];
    if set_str
        .bytes()
        .any(|b| b != b' ' && b.is_ascii_whitespace())
    {
        return Err(WireLineKind::Corrupt);
    }
    let mut ips = Vec::new();
    for token in set_str.split(' ') {
        let ip = StrictIpv4::from_str(token).map_err(|_| WireLineKind::Corrupt)?;
        if ips.contains(&ip) {
            return Err(WireLineKind::RepeatedAddress);
        }
        ips.push(ip);
    }
    Ok((PinKey { host, port }, ips))
}

/// The canonical serialization of one wire entry.
fn wire_line(key: &PinKey, ips: &[StrictIpv4]) -> String {
    let mut line = key.to_string();
    for ip in ips {
        line.push(' ');
        line.push_str(&ip.to_string());
    }
    line
}

fn wire_err_to_pin_err(err: WireLineError) -> PinRecordError {
    match err {
        WireLineError::Corrupt(line) => PinRecordError::CorruptLine { line },
        WireLineError::RepeatedAddress(line) => PinRecordError::RepeatedAddress { line },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key(host: &str, port: u16) -> PinKey {
        PinKey {
            host: DirectHost::from_str(host).unwrap(),
            port: Port::try_from(port).unwrap(),
        }
    }

    fn rule(host: &str, port: u16) -> DirectRule {
        DirectRule {
            host: DirectHost::from_str(host).unwrap(),
            port: Port::try_from(port).unwrap(),
        }
    }

    fn ip(text: &str) -> StrictIpv4 {
        StrictIpv4::from_str(text).unwrap()
    }

    #[test]
    fn pin_record_round_trip() {
        let bytes = b"api.example.com|443 192.0.2.10 192.0.2.11\n10.0.0.5|8080 203.0.113.7\n";
        let rules = [rule("api.example.com", 443), rule("10.0.0.5", 8080)];
        let record = PinRecord::parse_and_verify(bytes, &rules).unwrap();
        assert_eq!(record.entries().len(), 2);
        assert_eq!(
            record.get(&key("api.example.com", 443)),
            Some(&[ip("192.0.2.10"), ip("192.0.2.11")][..])
        );
        assert_eq!(record.to_bytes(), bytes);
    }

    #[test]
    fn pin_record_ip_host_key_and_unterminated_final_line() {
        // An unterminated final line parses (the Bash `read` loop's
        // `|| [[ -n "$line" ]]` tail) and serializes newline-terminated.
        let bytes = b"api.example.com|443 192.0.2.10\n10.0.0.5|8080 203.0.113.7";
        let rules = [rule("api.example.com", 443), rule("10.0.0.5", 8080)];
        let record = PinRecord::parse_and_verify(bytes, &rules).unwrap();
        assert_eq!(
            record.to_bytes(),
            b"api.example.com|443 192.0.2.10\n10.0.0.5|8080 203.0.113.7\n"
        );
    }

    #[test]
    fn pin_record_identical_duplicates_collapse_first_wins() {
        let bytes = b"a.example|443 1.2.3.4\na.example|443 1.2.3.4\nb.example|80 5.6.7.8\n";
        let rules = [rule("a.example", 443), rule("b.example", 80)];
        let record = PinRecord::parse_and_verify(bytes, &rules).unwrap();
        assert_eq!(record.entries().len(), 2);
        // First-wins keeps the first line's position.
        assert_eq!(record.entries()[0].0, key("a.example", 443));
    }

    #[test]
    fn pin_record_disagreeing_duplicate_key_refused() {
        let bytes = b"a.example|443 1.2.3.4\na.example|443 5.6.7.8\n";
        let err = PinRecord::parse_and_verify(bytes, &[rule("a.example", 443)]).unwrap_err();
        assert_eq!(
            err,
            PinRecordError::DisagreeingDuplicateKey {
                host: DirectHost::from_str("a.example").unwrap(),
                port: Port::try_from(443).unwrap(),
            }
        );
        // Order-sensitive set compare, like Bash's string compare.
        let bytes = b"a.example|443 1.2.3.4 5.6.7.8\na.example|443 5.6.7.8 1.2.3.4\n";
        let err = PinRecord::parse_and_verify(bytes, &[rule("a.example", 443)]).unwrap_err();
        assert!(matches!(
            err,
            PinRecordError::DisagreeingDuplicateKey { .. }
        ));
    }

    #[test]
    fn pin_record_repeated_address_refused() {
        let bytes = b"a.example|443 1.2.3.4 1.2.3.4\n";
        let err = PinRecord::parse_and_verify(bytes, &[rule("a.example", 443)]).unwrap_err();
        assert_eq!(
            err,
            PinRecordError::RepeatedAddress {
                line: "a.example|443 1.2.3.4 1.2.3.4".to_owned()
            }
        );
        // Strict tokens have a unique canonical spelling, so an
        // alternate spelling of the same address is a corrupt token,
        // not a repeat.
        let bytes = b"a.example|443 1.2.3.4 01.2.3.4\n";
        assert!(matches!(
            PinRecord::parse_and_verify(bytes, &[rule("a.example", 443)]),
            Err(PinRecordError::CorruptLine { .. })
        ));
    }

    #[test]
    fn pin_record_coverage_missing_and_stale() {
        let bytes = b"a.example|443 1.2.3.4\nc.example|80 5.6.7.8\n";
        // Missing fires FIRST (Bash checks every conf rule is covered
        // before scanning for stale keys): a conf rule with no record
        // key.
        let err =
            PinRecord::parse_and_verify(bytes, &[rule("a.example", 443), rule("b.example", 80)])
                .unwrap_err();
        assert_eq!(
            err,
            PinRecordError::MissingEntry {
                rule: rule("b.example", 80)
            }
        );
        // Stale: all conf rules covered, but the record holds an
        // extra key.
        let err = PinRecord::parse_and_verify(bytes, &[rule("a.example", 443)]).unwrap_err();
        assert_eq!(
            err,
            PinRecordError::StaleEntry {
                host: DirectHost::from_str("c.example").unwrap(),
                port: Port::try_from(80).unwrap(),
            }
        );
        // Port-partitioned keys never alias: same host, other port.
        let err =
            PinRecord::parse_and_verify(bytes, &[rule("a.example", 443), rule("c.example", 9)])
                .unwrap_err();
        assert!(matches!(err, PinRecordError::MissingEntry { .. }));
    }

    #[test]
    fn pin_record_zero_rule_profile_exempt() {
        // EGL-391-D5: verify never consults the record for a profile
        // with no allow-hosts — content is accepted unchecked.
        let bytes = b"a.example|443 1.2.3.4\n";
        let record = PinRecord::parse_and_verify(bytes, &[]).unwrap();
        assert_eq!(record.entries().len(), 1);
    }

    #[test]
    fn pin_record_live_capture_ignores_stale() {
        let bytes = b"a.example|443 1.2.3.4\nb.example|80 5.6.7.8\n";
        // Coverage still enforced…
        let err = PinRecord::parse_for_live_capture(
            bytes,
            &[rule("a.example", 443), rule("c.example", 9)],
        )
        .unwrap_err();
        assert!(matches!(err, PinRecordError::MissingEntry { .. }));
        // …but an extra stale key is not a live-capture failure.
        let record = PinRecord::parse_for_live_capture(bytes, &[rule("a.example", 443)]).unwrap();
        assert_eq!(record.entries().len(), 2);
        // Zero rules trivially covered.
        assert!(PinRecord::parse_for_live_capture(bytes, &[]).is_ok());
    }

    #[test]
    fn pin_record_corrupt_line_grammar() {
        let cases: &[&[u8]] = &[
            // Non-canonical port spelling.
            b"a.example|0443 1.2.3.4\n",
            // Out-of-range port.
            b"a.example|65536 1.2.3.4\n",
            // Zero port.
            b"a.example|0 1.2.3.4\n",
            // Non-strict address tokens.
            b"a.example|443 1.2.3.4.5\n",
            b"a.example|443 01.2.3.4\n",
            b"a.example|443 300.1.1.1\n",
            // No address set / no separator / no pipe / empty host.
            b"a.example|443\n",
            b"a.example|4431.2.3.4\n",
            b"a.example 443 1.2.3.4\n",
            b"|443 1.2.3.4\n",
            // Whitespace inside the host token.
            b"a ex|443 1.2.3.4\n",
            // Set separators must be single spaces.
            b"a.example|443 1.2.3.4  5.6.7.8\n",
            b"a.example|443 1.2.3.4 5.6.7.8 \n",
            b"a.example|443 1.2.3.4\t5.6.7.8\n",
            // A second pipe can never parse.
            b"a.example|443|x 1.2.3.4\n",
            // Non-UTF-8 bytes fail closed (Bash matched loosely).
            b"a.example\xff|443 1.2.3.4\n",
            // A whitespace-only line is corrupt, not skipped.
            b"a.example|443 1.2.3.4\n   \n",
        ];
        for bytes in cases {
            let err = PinRecord::parse_and_verify(bytes, &[rule("a.example", 443)]).unwrap_err();
            assert!(
                matches!(err, PinRecordError::CorruptLine { .. }),
                "expected CorruptLine for {bytes:?}, got {err:?}"
            );
        }
    }

    #[test]
    fn pin_record_grammar_acceptances() {
        // Multi-space/tab between the port and the first address
        // (`[[:space:]]+`), empty lines skipped, IP hosts, long sets.
        let bytes = b"a.example|443 \t 1.2.3.4 5.6.7.8 10.0.0.9\n\n10.0.0.5|80 203.0.113.7\n";
        let rules = [rule("a.example", 443), rule("10.0.0.5", 80)];
        let record = PinRecord::parse_and_verify(bytes, &rules).unwrap();
        assert_eq!(
            record.get(&key("a.example", 443)),
            Some(&[ip("1.2.3.4"), ip("5.6.7.8"), ip("10.0.0.9")][..])
        );
        // to_bytes re-serializes canonically.
        assert_eq!(
            record.to_bytes(),
            b"a.example|443 1.2.3.4 5.6.7.8 10.0.0.9\n10.0.0.5|80 203.0.113.7\n"
        );
    }

    #[test]
    fn pin_record_from_resolved_emits_conf_order() {
        let rules = [
            rule("b.example", 80),
            rule("a.example", 443),
            // A repeated conf rule emits its identical line twice
            // (the reader collapses identical duplicates first-wins).
            rule("b.example", 80),
        ];
        let mut resolved = BTreeMap::new();
        resolved.insert(
            DirectHost::from_str("a.example").unwrap(),
            vec![ip("192.0.2.10"), ip("192.0.2.11")],
        );
        resolved.insert(
            DirectHost::from_str("b.example").unwrap(),
            vec![ip("203.0.113.7")],
        );
        let bytes = PinRecord::from_resolved(&rules, &resolved).unwrap();
        assert_eq!(
            bytes,
            b"b.example|80 203.0.113.7\na.example|443 192.0.2.10 192.0.2.11\nb.example|80 203.0.113.7\n"
        );
        // The emitted bytes parse back to the same record the
        // collapsed reader produces.
        let record = PinRecord::parse_and_verify(&bytes, &rules).unwrap();
        assert_eq!(record.entries().len(), 2);
    }

    #[test]
    fn pin_record_from_resolved_error_paths() {
        let rules = [rule("a.example", 443), rule("b.example", 80)];
        // Missing resolved set.
        let mut resolved = BTreeMap::new();
        resolved.insert(
            DirectHost::from_str("b.example").unwrap(),
            vec![ip("203.0.113.7")],
        );
        let err = PinRecord::from_resolved(&rules, &resolved).unwrap_err();
        assert_eq!(
            err,
            PinBuildError::MissingResolvedSet {
                host: DirectHost::from_str("a.example").unwrap()
            }
        );
        // Empty resolved set.
        resolved.insert(DirectHost::from_str("a.example").unwrap(), Vec::new());
        let err = PinRecord::from_resolved(&rules, &resolved).unwrap_err();
        assert_eq!(
            err,
            PinBuildError::EmptyResolvedSet {
                host: DirectHost::from_str("a.example").unwrap()
            }
        );
        // Repeated address in the resolved set.
        resolved.insert(
            DirectHost::from_str("a.example").unwrap(),
            vec![ip("192.0.2.10"), ip("192.0.2.10")],
        );
        let err = PinRecord::from_resolved(&rules, &resolved).unwrap_err();
        assert_eq!(
            err,
            PinBuildError::RepeatedResolvedAddress {
                host: DirectHost::from_str("a.example").unwrap()
            }
        );
    }

    #[test]
    fn revoke_scan_absent_shapes() {
        // Missing and empty are ABSENT (a crashed clear leaves an
        // empty file); only-empty-lines content is absent too.
        assert_eq!(
            RevokePendingRecord::scan_bytes(b""),
            RevokePendingScan::Absent
        );
        assert_eq!(
            RevokePendingRecord::scan_bytes(b"\n\n"),
            RevokePendingScan::Absent
        );
    }

    #[test]
    fn revoke_scan_present_preserves_raw_lines() {
        // The raw line (including a multi-space tail after the port)
        // is kept for byte-exact unwind; to_bytes is byte-stable.
        let bytes = b"a.example|443  1.2.3.4\nb.example|80 5.6.7.8 6.6.6.6\n";
        let RevokePendingScan::Present(record) = RevokePendingRecord::scan_bytes(bytes) else {
            panic!("expected Present");
        };
        assert_eq!(record.entries().len(), 2);
        assert_eq!(record.entries()[0].raw_line, "a.example|443  1.2.3.4");
        assert_eq!(record.entries()[0].ips, vec![ip("1.2.3.4")]);
        assert_eq!(
            record.entries()[1].key,
            PinKey {
                host: DirectHost::from_str("b.example").unwrap(),
                port: Port::try_from(80).unwrap()
            }
        );
        assert_eq!(record.to_bytes(), bytes);
        // Identical duplicate lines collapse first-wins, and the
        // rewrite drops the duplicate (the Bash writer never emits
        // one; its reader would collapse it too).
        let dup = b"a.example|443  1.2.3.4\nb.example|80 5.6.7.8 6.6.6.6\na.example|443  1.2.3.4\n";
        let RevokePendingScan::Present(record) = RevokePendingRecord::scan_bytes(dup) else {
            panic!("expected Present");
        };
        assert_eq!(record.entries().len(), 2);
        assert_eq!(record.to_bytes(), bytes);
    }

    #[test]
    fn revoke_scan_corrupt_shapes() {
        // A whitespace-only line, a malformed line, a non-canonical
        // port, a repeated address, and a disagreeing duplicate key
        // are all CORRUPT (fail closed), naming the offending line.
        let cases: &[&[u8]] = &[
            b"   \n",
            b"a.example|443\n",
            b"a.example|443 1.2.3.4.5\n",
            b"a.example|0443 1.2.3.4\n",
            b"a.example|443 1.2.3.4 1.2.3.4\n",
            b"a.example|443 1.2.3.4\na.example|443 5.6.7.8\n",
            b"a.example\xff|443 1.2.3.4\n",
        ];
        for bytes in cases {
            let RevokePendingScan::Corrupt(line) = RevokePendingRecord::scan_bytes(bytes) else {
                panic!("expected Corrupt for {bytes:?}");
            };
            assert!(!line.is_empty(), "offending line must be named");
        }
    }

    #[test]
    fn revoke_union_creates_record_and_token() {
        let k = key("a.example", 443);
        let captured = [ip("1.2.3.4"), ip("1.2.3.4"), ip("5.6.7.8")];
        let (record, union_ips, token) = union_pending_entry(None, k.clone(), &captured).unwrap();
        assert_eq!(record.entries().len(), 1);
        // Captured duplicates collapse in order.
        assert_eq!(union_ips, vec![ip("1.2.3.4"), ip("5.6.7.8")]);
        assert_eq!(
            record.entries()[0].raw_line,
            "a.example|443 1.2.3.4 5.6.7.8"
        );
        assert_eq!(token.key, k);
        assert_eq!(token.prior_line, None);
        assert_eq!(record.to_bytes(), b"a.example|443 1.2.3.4 5.6.7.8\n");
    }

    #[test]
    fn revoke_union_empty_capture_refused() {
        let err = union_pending_entry(None, key("a.example", 443), &[]).unwrap_err();
        assert_eq!(err, RevokeRecordError::EmptyCapture);
    }

    #[test]
    fn revoke_union_replaces_in_place_and_appends_new_keys() {
        let bytes = b"a.example|443  1.2.3.4\nb.example|80 5.6.7.8\n";
        let RevokePendingScan::Present(record) = RevokePendingRecord::scan_bytes(bytes) else {
            panic!("expected Present");
        };
        // Same-key union: captured first, then prior unseen members.
        let (updated, union_ips, token) = union_pending_entry(
            Some(&record),
            key("a.example", 443),
            &[ip("5.6.7.8"), ip("1.2.3.4"), ip("10.0.0.9")],
        )
        .unwrap();
        assert_eq!(
            union_ips,
            vec![ip("5.6.7.8"), ip("1.2.3.4"), ip("10.0.0.9")]
        );
        assert_eq!(token.prior_line.as_deref(), Some("a.example|443  1.2.3.4"));
        assert_eq!(updated.entries().len(), 2);
        // The replaced entry keeps its position and gains a canonical
        // line; the sibling keeps its exact raw bytes.
        assert_eq!(
            updated.entries()[0].raw_line,
            "a.example|443 5.6.7.8 1.2.3.4 10.0.0.9"
        );
        assert_eq!(updated.entries()[1].raw_line, "b.example|80 5.6.7.8");
        // A fresh key is appended at the end, never reordered.
        let (updated2, _, token2) =
            union_pending_entry(Some(&updated), key("c.example", 9), &[ip("9.9.9.9")]).unwrap();
        assert_eq!(token2.prior_line, None);
        assert_eq!(updated2.entries().len(), 3);
        assert_eq!(updated2.entries()[2].raw_line, "c.example|9 9.9.9.9");
    }

    #[test]
    fn revoke_unwind_restores_byte_exact_prior_line() {
        let bytes = b"a.example|443  1.2.3.4\nb.example|80 5.6.7.8\n";
        let RevokePendingScan::Present(record) = RevokePendingRecord::scan_bytes(bytes) else {
            panic!("expected Present");
        };
        let (updated, _, token) =
            union_pending_entry(Some(&record), key("a.example", 443), &[ip("10.0.0.9")]).unwrap();
        // The union changed the record bytes…
        assert_ne!(updated.to_bytes(), bytes.to_vec());
        // …and the unwind restores them byte-for-byte (spacing kept).
        let Some(restored) = unwind_pending_entry(&updated, &token) else {
            panic!("unwind must keep the record");
        };
        assert_eq!(restored.to_bytes(), bytes.to_vec());
    }

    #[test]
    fn revoke_unwind_drops_fresh_entry_and_unlinks_last() {
        // Union onto an absent record, then unwind: the fresh entry
        // goes and the record becomes empty (caller unlinks the file).
        let k = key("a.example", 443);
        let (record, _, token) = union_pending_entry(None, k.clone(), &[ip("1.2.3.4")]).unwrap();
        assert_eq!(
            unwind_pending_entry(&record, &token),
            None,
            "the last entry's unwind unlinks the record"
        );
        // Same key, prior entry still present: unwind drops just the
        // unioned key, keeping the sibling.
        let bytes = b"b.example|80 5.6.7.8\n";
        let RevokePendingScan::Present(record) = RevokePendingRecord::scan_bytes(bytes) else {
            panic!("expected Present");
        };
        let (updated, _, token) =
            union_pending_entry(Some(&record), k.clone(), &[ip("1.2.3.4")]).unwrap();
        let Some(restored) = unwind_pending_entry(&updated, &token) else {
            panic!("unwind must keep the sibling entry");
        };
        assert_eq!(restored.to_bytes(), bytes.to_vec());
    }

    #[test]
    fn revoke_unwind_missing_key_leaves_record() {
        let bytes = b"a.example|443 1.2.3.4\n";
        let RevokePendingScan::Present(record) = RevokePendingRecord::scan_bytes(bytes) else {
            panic!("expected Present");
        };
        let token = RevokeUnwindToken {
            key: key("other.example", 80),
            prior_line: None,
        };
        let Some(unchanged) = unwind_pending_entry(&record, &token) else {
            panic!("a missing key must leave the record");
        };
        assert_eq!(unchanged, record);
    }

    #[test]
    fn revoke_clear_entry_transitions() {
        let bytes = b"a.example|443 1.2.3.4\nb.example|80 5.6.7.8\n";
        let RevokePendingScan::Present(record) = RevokePendingRecord::scan_bytes(bytes) else {
            panic!("expected Present");
        };
        // Absent key: no-op.
        assert_eq!(
            clear_pending_entry(&record, &key("c.example", 9)),
            (false, None)
        );
        // Present key, siblings remain.
        let (was_present, remaining) = clear_pending_entry(&record, &key("a.example", 443));
        assert!(was_present);
        let Some(remaining) = remaining else {
            panic!("the sibling entry must remain");
        };
        assert_eq!(remaining.to_bytes(), b"b.example|80 5.6.7.8\n");
        // Last entry: the caller unlinks the record.
        let (was_present, remaining) = clear_pending_entry(&remaining, &key("b.example", 80));
        assert!(was_present);
        assert_eq!(remaining, None);
    }

    #[test]
    fn revoke_multi_run_union_unwind_union_clear() {
        // R3: the crash-recovery state machine over one key — a
        // failed disallow run never drops an earlier unsevered member.
        let k = key("a.example", 443);

        // First run captures two addresses and crashes post-write.
        let (record1, union1, token1) =
            union_pending_entry(None, k.clone(), &[ip("1.2.3.4"), ip("5.6.7.8")]).unwrap();
        assert_eq!(union1, vec![ip("1.2.3.4"), ip("5.6.7.8")]);

        // Second run unions an overlapping capture: prior members
        // survive, order is captured-first, and the earlier token
        // still unwinds against the unioned record.
        let (record2, union2, token2) =
            union_pending_entry(Some(&record1), k.clone(), &[ip("5.6.7.8"), ip("10.0.0.9")])
                .unwrap();
        assert_eq!(union2, vec![ip("5.6.7.8"), ip("10.0.0.9"), ip("1.2.3.4")]);
        assert_eq!(record2.entries()[0].ips, union2);
        assert_eq!(
            token2.prior_line.as_deref(),
            Some("a.example|443 1.2.3.4 5.6.7.8")
        );
        // Unwinding the FIRST token against the twice-unioned record
        // restores the pre-first-write state (the key had no prior
        // line) — an empty record, i.e. unlink.
        assert_eq!(unwind_pending_entry(&record2, &token1), None);

        // Third run unions again from scratch, then the revocation is
        // confirmed and the entry clears.
        let (record3, _, _) = union_pending_entry(None, k.clone(), &[ip("5.6.7.8")]).unwrap();
        let (was_present, remaining) = clear_pending_entry(&record3, &k);
        assert!(was_present);
        assert_eq!(remaining, None);
    }

    #[test]
    fn pin_key_display_is_the_wire_token() {
        assert_eq!(key("a.example", 443).to_string(), "a.example|443");
        assert_eq!(
            PinKey {
                host: DirectHost::from_str("10.0.0.5").unwrap(),
                port: Port::try_from(8080).unwrap(),
            }
            .to_string(),
            "10.0.0.5|8080"
        );
    }

    #[test]
    fn pin_record_error_display_cores() {
        // The parenthetical cores of the frozen verify messages.
        assert_eq!(
            PinRecordError::CorruptLine {
                line: "x".to_owned()
            }
            .to_string(),
            "pin record corrupt (line: 'x')"
        );
        assert_eq!(
            PinRecordError::MissingEntry {
                rule: rule("a.example", 443)
            }
            .to_string(),
            "pin record corrupt (missing entry for a.example:443)"
        );
        assert_eq!(
            PinRecordError::StaleEntry {
                host: DirectHost::from_str("a.example").unwrap(),
                port: Port::try_from(443).unwrap(),
            }
            .to_string(),
            "pin record corrupt (stale entry for a.example:443)"
        );
    }
}
