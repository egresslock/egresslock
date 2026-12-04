//! `egresslock denied [--direct] PROFILE [--all] [--days N]`
//! (Chunk 1.6c, EGL-686 D3 / EGL-252 / EGL-376): the pure-Rust
//! detect-and-allow view over the two denial records.
//!
//! The proxy view streams the gateway container's Squid
//! `access.log` — sized with `stat -c %s`, read tail-biased
//! (`tail -c <max+1>` over the cap, `cat` under it; the +1 is a
//! boundary probe, a non-empty first record is a partial line and
//! is dropped) — through the awk-twin parser
//! ([`parse_denied_log`]): `$4` starting `TCP_DENIED/` or
//! `TCP_DENIED_ABORTED/`, the reserved live-probe host
//! ([`GW_LIVE_PROBE_DOMAIN`], EGL-393-D4) dropped BEFORE
//! `had_denied` is touched, the `--days` window (`cutoff =
//! now - days*86400`), `CONNECT` normalization, `http(s)://`
//! normalization (`:80` / `:443`, userinfo and IPv6 skipped),
//! first-seen dedupe, and the
//! [`crate::argv::allow_entry_ok`] || [`denied_entry_ok`] emit
//! filter (EGL-18-D1: a well-formed IPv4 literal is a real
//! destination). Port-aware allowlist coverage ([`omit_covered`],
//! ARC-31/ARC-41-D3) hides the covered entries unless `--all`.
//!
//! The `--direct` view reads the profile's nft drop-set
//! (`d_<profile>`) through the same unprivileged netns read path,
//! with the EGL-376 three-way classification of a failed
//! `list set` (`list table` probe → set-header check), the
//! full-record capacity warning, and the sorted `IP:PORT` listing
//! ([`egl_model::nft::parse_denied_direct_set`]).
//!
//! Zero `awk`/`sort`/`grep` subprocesses: everything runs
//! in-process over the read bytes.

use std::ffi::OsStr;
use std::io::{self, Write};
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use egl_model::allowlist::scan_allowlist_bytes;
use egl_model::compiler::{nft_drop_set_name, GW_LIVE_PROBE_DOMAIN, NFT_TABLE};
use egl_model::conf::ParsedConf;
use egl_model::diag::ExitCode;
use egl_model::nft::parse_denied_direct_set;
use egl_model::policy::{AllowEntry, ProfileName};
use egl_runtime::backend::RuntimeBackend;
use egl_runtime::context::ScopePrefix;
use egl_runtime::kit::KitObjectNames;

use super::common::{read_allowlist_bytes, resolve_tool};
use crate::argv::{allow_entry_ok, cfg_is_ipv4, cfg_is_port, nonneg_int, DeniedArgs};
use crate::preflight::EnvSource;
use egl_runtime::bins::NetnsTool;

/// The default `EGRESSLOCK_DENIED_MAX_BYTES` (32 MiB, equal to the
/// rotation default — `egresslock:9048`).
const DEFAULT_MAX_BYTES: u64 = 33_554_432;

/// The gateway log path inside the container (`egresslock:9085`).
const ACCESS_LOG: &str = "/var/log/squid/access.log";

/// `denied_shared_note` (`egresslock:9304-9306`, EGL-376-D-OUT):
/// every successful `denied` view prints the same one-line caveat on
/// stderr BEFORE its stdout entries.
fn denied_shared_note(stderr: &mut dyn Write) -> io::Result<()> {
    writeln!(
        stderr,
        "note: this view covers one lane and may be incomplete — a short or empty list is not \
         proof nothing was denied. See: egresslock help denied."
    )
}

/// The `denied` engine entry (`cmd_denied`, `egresslock:9374-9441`).
///
/// The `EGRESSLOCK_DENIED_MAX_BYTES` validation runs AFTER the
/// `--direct` early return (`denied_parse_args` parity): the direct
/// view never reads the gateway log, so an invalid cap cannot
/// refuse it.
#[allow(clippy::too_many_arguments)]
pub fn cmd_denied<B: RuntimeBackend>(
    backend: &B,
    env: &dyn EnvSource,
    confdir: &Path,
    conf: &ParsedConf,
    args: &DeniedArgs,
    scope: &ScopePrefix,
    stderr: &mut dyn Write,
    stdout: &mut dyn Write,
) -> io::Result<ExitCode> {
    let profile = &conf.profile.name;
    if args.direct {
        return cmd_denied_direct(backend, env, profile, scope, stderr, stdout);
    }
    // EGL-376-D-ARGV / ARC-32-D1 (EGL-252): the byte cap — unset or
    // empty is the default, `^(0|[1-9][0-9]*)$` or rc 2, `0` uncapped.
    let max_bytes = match env.lookup("EGRESSLOCK_DENIED_MAX_BYTES") {
        None => DEFAULT_MAX_BYTES,
        Some(raw) if raw.is_empty() => DEFAULT_MAX_BYTES,
        Some(raw) => {
            let text = raw.to_str().unwrap_or_default();
            if !nonneg_int(text) {
                writeln!(
                    stderr,
                    "Error: EGRESSLOCK_DENIED_MAX_BYTES must be a non-negative integer (bytes; 0 \
                     = uncapped)."
                )?;
                return Ok(ExitCode::Usage);
            }
            // A valid grammar that overflows `u64` never truncates
            // (the Bash arithmetic wrapped to the same no-truncate
            // observable).
            text.parse::<u64>().unwrap_or(u64::MAX)
        }
    };
    // ARC-42-D1: the window in epoch seconds; `now` from the host
    // clock, `--days 0` the full log.
    let days_text = args.days.clone().unwrap_or_else(|| "14".to_owned());
    let days: u64 = days_text.parse().unwrap_or(u64::MAX);
    let cutoff = if days_text == "0" {
        0
    } else {
        unix_now().saturating_sub(days.saturating_mul(86_400))
    };
    // The caveat precedes every read note and every stdout entry.
    denied_shared_note(stderr)?;
    let log = denied_collect(backend, profile, max_bytes, cutoff);
    // ARC-32-D1: `bytes == 0` is the container-down/empty contract.
    if log.read_bytes == 0 {
        writeln!(stdout, "no gateway log (container down or no denials yet)")?;
        return Ok(ExitCode::Ok);
    }
    if log.truncated {
        writeln!(
            stderr,
            "note: only the newest {max_bytes} bytes of the gateway log were read \
             (EGRESSLOCK_DENIED_MAX_BYTES); older entries were not listed — set \
             EGRESSLOCK_DENIED_MAX_BYTES=0 for the full log"
        )?;
    }
    let entries = log.entries;
    if entries.is_empty() {
        // ARC-42-D3: the window produced nothing but the log HAS
        // denials — name the window (the silent-empty trap from
        // ARC-41), and never when no denial was seen at all.
        if log.had_denied && days_text != "0" {
            writeln!(
                stderr,
                "note: no denials in the last {days_text} days (older entries exist; denied \
                 PROFILE --days 0)"
            )?;
        }
        return Ok(ExitCode::Ok);
    }
    if args.all {
        // `--all` prints the raw union.
        for entry in &entries {
            writeln!(stdout, "{entry}")?;
        }
        return Ok(ExitCode::Ok);
    }
    // ARC-31 (port-aware, ARC-41-D3): omit only entries the
    // allowlist covers ON THE SAME PORT; a 443 entry never hides a
    // `:80` denial. The shared read helper carries the missing /
    // unreadable dies; the scan carries the invalid-entry die.
    let allowlist_bytes = match read_allowlist_bytes(confdir, &conf.profile) {
        Ok(bytes) => bytes,
        Err(line) => {
            writeln!(stderr, "{line}")?;
            return Ok(ExitCode::FailClosed);
        }
    };
    let scanned = match scan_allowlist_bytes(&allowlist_bytes) {
        Ok(scanned) => scanned,
        Err(err) => {
            let src_display = confdir
                .join(&conf.profile.gateway.allowlist_filename)
                .display()
                .to_string();
            writeln!(
                stderr,
                "{}",
                err.render_for_ensure(&conf.profile.name, &src_display)
            )?;
            return Ok(ExitCode::FailClosed);
        }
    };
    let uncovered = omit_covered(&entries, &scanned.folded_entries);
    for entry in &uncovered {
        writeln!(stdout, "{entry}")?;
    }
    Ok(ExitCode::Ok)
}

// --- the proxy view (EGL-252 / ARC-32 / ARC-41 / EGL-393) -------------

/// One parsed gateway log: the emit candidates, the meta flags.
struct DeniedLog {
    /// The deduped, grammar-filtered denial candidates, first-seen
    /// order (the paste loop feeds `allow` verbatim).
    entries: Vec<String>,
    /// A workload denial (never the live probe) was seen — the
    /// `--days` window note's gate (ARC-42-D3).
    had_denied: bool,
    /// The read was tail-truncated (`tail -c <max+1>`).
    truncated: bool,
    /// Bytes the parser consumed (`length($0)+1` per record) — `0`
    /// is the container-down / empty-log contract.
    read_bytes: u64,
}

/// `denied_collect` (`egresslock:9065-9173`): size the log, read it
/// (tail-biased over the cap), and parse it with the awk twin —
/// `cutoff` is the `--days` window (0 disables it).
fn denied_collect<B: RuntimeBackend>(
    backend: &B,
    profile: &ProfileName,
    max_bytes: u64,
    cutoff: u64,
) -> DeniedLog {
    let gwname = KitObjectNames::for_profile(profile)
        .gateway_name()
        .to_owned();
    let log_path = OsStr::new(ACCESS_LOG);
    // The producer sizes the log first; a spawn failure, a nonzero
    // rc, or a non-numeric size all fall through to the whole-file
    // read (`|| true`, `:9085`).
    let mut truncated = false;
    if max_bytes > 0 {
        let stat_argv = [
            OsStr::new("stat"),
            OsStr::new("-c"),
            OsStr::new("%s"),
            log_path,
        ];
        if let Ok(out) = backend.exec(&gwname, &stat_argv, None) {
            if out.is_success() {
                // Command substitution strips the trailing newlines;
                // the size must be all digits (`^[0-9]+$`, `:9086`).
                let text = String::from_utf8_lossy(&out.stdout);
                let text = text.trim_end_matches('\n');
                if !text.is_empty() && text.bytes().all(|b| b.is_ascii_digit()) {
                    if let Ok(size) = text.parse::<u64>() {
                        if size > max_bytes {
                            truncated = true;
                        }
                    }
                }
            }
        }
    }
    // The read: `tail -c (max + 1)` over the cap (the +1 is the
    // boundary probe), `cat` under it or when uncapped. A failed
    // read streams nothing — `read_bytes == 0` carries it.
    let bytes: Vec<u8> = if truncated {
        let n = max_bytes.saturating_add(1).to_string();
        let argv = [
            OsStr::new("tail"),
            OsStr::new("-c"),
            OsStr::new(&n),
            log_path,
        ];
        backend
            .exec(&gwname, &argv, None)
            .map(|out| out.stdout)
            .unwrap_or_default()
    } else {
        let argv = [OsStr::new("cat"), log_path];
        backend
            .exec(&gwname, &argv, None)
            .map(|out| out.stdout)
            .unwrap_or_default()
    };
    parse_denied_log_with(&bytes, truncated, cutoff)
}

/// The awk twin (`egresslock:9115-9171`): the streaming deny parser.
///
/// Field map (Squid native `access.log`): `$1` ts, `$4` code/status,
/// `$6` method, `$7` url. The `GW_LIVE_PROBE_DOMAIN` host (any
/// method, any port) is dropped BEFORE `had_denied` is touched
/// (EGL-393-D4) — a probe-only log is NOT a workload denial. `CONNECT`
/// urls strip their trailing `:port` and emit bare; `http(s)://` urls
/// cut at the first `/ ? #`, skip userinfo (`@`) and IPv6 (`[…]`),
/// fold `:443` to bare, and default `:80` for plain `http`. The
/// scheme strip is case-sensitive exactly like the frozen `sub()`
/// (an upper-case `HTTPS://` url keeps its bytes and then fails the
/// emit filter).
fn parse_denied_log_with(bytes: &[u8], truncated: bool, cutoff: u64) -> DeniedLog {
    let mut log = DeniedLog {
        entries: Vec::new(),
        had_denied: false,
        truncated,
        read_bytes: 0,
    };
    let mut seen: Vec<String> = Vec::new();
    for (idx, no_lf) in bytes
        .split_inclusive(|&b| b == b'\n')
        .map(|span| span.strip_suffix(b"\n").unwrap_or(span))
        .enumerate()
    {
        // `read += length($0) + 1` — every record counts.
        log.read_bytes += no_lf.len() as u64 + 1;
        // The boundary probe: with a truncated read, a non-empty
        // first record is a partial line and is dropped (an empty
        // one means the window starts on a line boundary and is
        // kept — contributing nothing).
        if idx == 0 && truncated && !no_lf.is_empty() {
            continue;
        }
        // The awk reads bytes; the field grammar is ASCII, so a
        // lossy UTF-8 view only ever differs on shapes the emit
        // filter skips anyway.
        let line_text = String::from_utf8_lossy(no_lf);
        let fields: Vec<&str> = line_text.split_ascii_whitespace().collect();
        let field = |i: usize| fields.get(i).copied().unwrap_or("");
        // `$4 ~ /^TCP_DENIED(_ABORTED)?\//` (EGL-259 keeps the
        // client-close-race `TCP_DENIED_ABORTED` shape).
        let code = field(3);
        if !(code.starts_with("TCP_DENIED/") || code.starts_with("TCP_DENIED_ABORTED/")) {
            continue;
        }
        let method = field(5);
        let url = field(6);
        let mut h = String::new();
        let mut host = String::new();
        let mut rest = String::new();
        let mut port = String::new();
        let mut http = false;
        let mut probe = false;
        if method == "CONNECT" {
            h = strip_trailing_colon_port(url).to_owned();
            probe = h.eq_ignore_ascii_case(GW_LIVE_PROBE_DOMAIN);
        } else {
            let u = url.to_ascii_lowercase();
            http = u.starts_with("http://") || u.starts_with("https://");
            if http {
                rest = strip_http_scheme(url).to_owned();
                if let Some(pos) = rest.find(['/', '?', '#']) {
                    rest.truncate(pos);
                }
                if !rest.contains('@') && !rest.starts_with('[') {
                    host = rest.clone();
                    port = if u.starts_with("http://") {
                        "80"
                    } else {
                        "443"
                    }
                    .to_owned();
                    if let Some((hp, pp)) = split_trailing_colon_port(&rest) {
                        host = hp.to_owned();
                        port = pp.to_owned();
                    }
                    if !host.is_empty() {
                        probe = host.eq_ignore_ascii_case(GW_LIVE_PROBE_DOMAIN);
                    }
                }
            }
        }
        // EGL-393-D4: the probe drop precedes `had = 1`.
        if probe {
            continue;
        }
        log.had_denied = true;
        // ARC-42: the `--days` window (`$1+0`, the leading decimal
        // prefix — a non-numeric ts reads 0 and is filtered).
        if cutoff != 0 && ts_of(field(0)) < cutoff {
            continue;
        }
        if method == "CONNECT" {
            emit(&mut log, &mut seen, h);
            continue;
        }
        if !http {
            continue;
        }
        if rest.contains('@') || rest.starts_with('[') || host.is_empty() {
            continue;
        }
        if port == "443" {
            emit(&mut log, &mut seen, host);
        } else {
            emit(&mut log, &mut seen, format!("{host}:{port}"));
        }
    }
    log
}

/// `emit(s) { if (!seen[s]++) print s }` — the first-seen dedupe,
/// then the ARC-57/EGL-18-D1 emit filter (a malformed log line must
/// not print a string the `allow` grammar rejects).
fn emit(log: &mut DeniedLog, seen: &mut Vec<String>, candidate: String) {
    if seen.contains(&candidate) {
        return;
    }
    seen.push(candidate.clone());
    if allow_entry_ok(&candidate) || denied_entry_ok(&candidate) {
        log.entries.push(candidate);
    }
}

/// `denied_entry_ok` (`egresslock:9645-9654`, EGL-18-D1): the
/// deny-log twin of [`allow_entry_ok`] — a valid allowlist entry, or
/// a well-formed IPv4 literal `host[:port]` (the port half, when a
/// colon is present, must be `cfg_is_port`). Injection payloads fail
/// both branches.
fn denied_entry_ok(candidate: &str) -> bool {
    if allow_entry_ok(candidate) {
        return true;
    }
    let host = match candidate.rsplit_once(':') {
        Some((host, port)) => {
            if !cfg_is_port(port) {
                return false;
            }
            host
        }
        None => candidate,
    };
    cfg_is_ipv4(host)
}

/// `sub(/:[0-9]+$/, "", h)` — strip the trailing `:digits` (an
/// anchored match at the last colon whose digits reach the end).
fn strip_trailing_colon_port(s: &str) -> &str {
    match s.rfind(':') {
        Some(pos) => {
            let digits = &s[pos + 1..];
            if !digits.is_empty() && digits.bytes().all(|b| b.is_ascii_digit()) {
                &s[..pos]
            } else {
                s
            }
        }
        None => s,
    }
}

/// `sub(/^https?:\/\//, "", rest)` — the case-SENSITIVE scheme
/// strip on the original-case url.
fn strip_http_scheme(s: &str) -> &str {
    if let Some(rest) = s.strip_prefix("https://") {
        rest
    } else if let Some(rest) = s.strip_prefix("http://") {
        rest
    } else {
        s
    }
}

/// `match(rest, /:[0-9]+$/)` — split the cut rest into
/// `(host, port)` at its trailing `:digits`.
fn split_trailing_colon_port(s: &str) -> Option<(&str, &str)> {
    let pos = s.rfind(':')?;
    let digits = &s[pos + 1..];
    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    Some((&s[..pos], digits))
}

/// `$1+0` — the awk string→number coercion (the leading decimal
/// prefix; anything else reads 0).
fn ts_of(field: &str) -> u64 {
    let digits: &str = field
        .split(|c: char| !c.is_ascii_digit())
        .next()
        .unwrap_or_default();
    if digits.is_empty() {
        return 0;
    }
    // A leading-zero-adjacent or overflowing ts reads saturated —
    // the filter then skips it, exactly like awk's numeric compare.
    let n = digits.trim_start_matches('0');
    if n.is_empty() {
        return 0;
    }
    n.parse().unwrap_or(u64::MAX)
}

/// `denied_omit_covered` (`egresslock:9175-9217`, ARC-41-D3): the
/// port-aware coverage filter. The allowlist folds into per-port
/// exact and leading-dot suffix groups (the bare host / `:443`
/// entries are the 443 group); a denial `host[:port]` (no port =
/// the 443 group) is covered iff an exact entry names its host on
/// the same port, or a suffix entry matches it or any subdomain.
fn omit_covered(denials: &[String], allowlist: &[AllowEntry]) -> Vec<String> {
    let mut exact: Vec<(String, Vec<String>)> = Vec::new();
    let mut suffix: Vec<(String, Vec<String>)> = Vec::new();
    let push = |map: &mut Vec<(String, Vec<String>)>, port: &str, host: String| {
        if let Some(entry) = map.iter_mut().find(|(p, _)| p == port) {
            entry.1.push(host);
        } else {
            map.push((port.to_owned(), vec![host]));
        }
    };
    for entry in allowlist {
        let port = match entry.port {
            Some(port) => port.to_string(),
            // The folded 443 group (a bare host and an explicit
            // `:443` are the same group).
            None => "443".to_owned(),
        };
        let host = entry.host.as_str();
        if entry.host.is_suffix() && host.len() > 1 {
            // `suf[$port]+=" ${h#.}"` — the suffix without its dot.
            push(&mut suffix, &port, host[1..].to_owned());
        } else {
            push(&mut exact, &port, host.to_owned());
        }
    }
    let covered = |denial: &str| {
        let (dhost, dport) = match denial.rsplit_once(':') {
            Some((host, port)) => (host, port),
            None => (denial, "443"),
        };
        let exact_hosts = exact
            .iter()
            .find(|(port, _)| port == dport)
            .map(|(_, hosts)| hosts)
            .cloned()
            .unwrap_or_default();
        if exact_hosts.iter().any(|host| host == dhost) {
            return true;
        }
        let suffixes = suffix
            .iter()
            .find(|(port, _)| port == dport)
            .map(|(_, hosts)| hosts)
            .cloned()
            .unwrap_or_default();
        suffixes
            .iter()
            .any(|s| dhost == s.as_str() || dhost.ends_with(&format!(".{s}")))
    };
    denials
        .iter()
        .filter(|denial| !covered(denial))
        .cloned()
        .collect()
}

/// `date +%s` parity — the sweep/cleanup `now`, saturating at 0.
fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_secs())
        .unwrap_or(0)
}

// --- the direct view (EGL-376) ---------------------------------------

/// The `denied --direct` engine entry (`cmd_denied_direct`,
/// `egresslock:9324-9372`): read the drop-set through the same
/// unprivileged netns path, classify a failed `list set` three ways
/// (a failed `list table` probe or a present set header is a read
/// failure — never a "no record" claim; a readable table without
/// the set is the pre-feature policy), warn when the record is
/// full, caveat, and list the sorted `IP:PORT` entries.
fn cmd_denied_direct<B: RuntimeBackend>(
    backend: &B,
    env: &dyn EnvSource,
    profile: &ProfileName,
    scope: &ScopePrefix,
    stderr: &mut dyn Write,
    stdout: &mut dyn Write,
) -> io::Result<ExitCode> {
    let name = profile.as_str();
    let nft_bin = match resolve_tool(NetnsTool::Nft, env) {
        Ok(bin) => bin,
        Err(err) => {
            writeln!(stderr, "Error: {err}")?;
            return Ok(ExitCode::FailClosed);
        }
    };
    let set = nft_drop_set_name(profile);
    let set_argv = [
        nft_bin.as_os_str(),
        OsStr::new("list"),
        OsStr::new("set"),
        OsStr::new("inet"),
        OsStr::new(NFT_TABLE),
        OsStr::new(set.as_str()),
    ];
    let listing = match backend.unshare_netns(&set_argv, None) {
        Ok(out) if out.is_success() => String::from_utf8_lossy(&out.stdout).into_owned(),
        // A spawn failure and a nonzero rc take the same branch
        // (the rc is not carried into any message; the classify
        // probe owns the distinction, `:9327-9338`).
        _ => {
            return denied_direct_classify(backend, &nft_bin, name, &set, scope, stderr);
        }
    };
    let parsed = parse_denied_direct_set(&listing);
    if parsed.entries.is_empty() {
        // D-OUT: stdout stays EMPTY (the paste loop feeds `allow`).
        denied_shared_note(stderr)?;
        writeln!(
            stderr,
            "no direct-path TCP drops recorded for profile '{name}' (the list is empty or its \
             entries have expired)"
        )?;
        return Ok(ExitCode::Ok);
    }
    // D-OUT: the full-record warning is stderr, exactly once,
    // BEFORE the shared caveat — `size` is the listing's own value,
    // so a pre-upgrade set fits its own cap (`:9363-9368`).
    if let Some(size) = parsed.capacity {
        if parsed.entries.len() >= size {
            writeln!(
                stderr,
                "warning: the direct-path drop record for profile '{name}' is full ({size} \
                 entries); destinations denied after it filled were dropped but are not listed."
            )?;
        }
    }
    denied_shared_note(stderr)?;
    for (ip, port) in &parsed.entries {
        writeln!(stdout, "{ip}:{port}")?;
    }
    Ok(ExitCode::Ok)
}

/// The EGL-376 three-way classification of a failed `list set`
/// (`egresslock:9329-9338`): a failed `list table` probe or a table
/// that carries the set header means the read failed while the set
/// exists (`denied_direct_read_error`, naming the resolved nft
/// path — never a bare `nft`); a readable table WITHOUT the set is
/// the pre-feature policy (name `ensure`).
#[allow(clippy::too_many_arguments)]
fn denied_direct_classify<B: RuntimeBackend>(
    backend: &B,
    nft_bin: &Path,
    name: &str,
    set: &str,
    scope: &ScopePrefix,
    stderr: &mut dyn Write,
) -> io::Result<ExitCode> {
    let read_error = || {
        format!(
            "Error: cannot read the direct-path drop record for profile '{name}' in the rootless \
             network namespace; next action: run: podman unshare --rootless-netns {} list table \
             inet {}",
            nft_bin.display(),
            NFT_TABLE
        )
    };
    let table_argv = [
        nft_bin.as_os_str(),
        OsStr::new("list"),
        OsStr::new("table"),
        OsStr::new("inet"),
        OsStr::new(NFT_TABLE),
    ];
    // ONE probe (`netns_nft list table`): a failed read is a read
    // failure; a readable table is greped for the set header.
    let table_listing = match backend.unshare_netns(&table_argv, None) {
        Ok(out) if out.is_success() => String::from_utf8_lossy(&out.stdout).into_owned(),
        _ => {
            writeln!(stderr, "{}", read_error())?;
            return Ok(ExitCode::FailClosed);
        }
    };
    if set_header_present(&table_listing, set) {
        writeln!(stderr, "{}", read_error())?;
        return Ok(ExitCode::FailClosed);
    }
    writeln!(
        stderr,
        "Error: the firewall rules installed for profile '{name}' do not keep a direct-path drop \
         record; next action: run {}egresslock ensure {name}",
        scope.as_str()
    )?;
    Ok(ExitCode::FailClosed)
}

/// The set-header line check (`grep -qE
/// "^[[:space:]]*set[[:space:]]+${set}([[:space:]]|\{)"`): some line
/// declares the named set — whitespace-indented `set`, whitespace,
/// the set name, then a delimiter or the opening brace.
fn set_header_present(table_listing: &str, set: &str) -> bool {
    table_listing.lines().any(|line| {
        let Some(rest) = line.trim_start().strip_prefix("set") else {
            return false;
        };
        let after_ws = rest.trim_start();
        if after_ws.len() == rest.len() {
            return false; // `set[[:space:]]+` — at least one space
        }
        let Some(after_set) = after_ws.strip_prefix(set) else {
            return false;
        };
        // `([[:space:]]|\{)` — the next byte is whitespace or the
        // opening brace.
        matches!(after_set.as_bytes().first(), Some(b) if b.is_ascii_whitespace() || *b == b'{')
    })
}

// --- unit tests -------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_parser_is_the_awk_twin() {
        let ts = 1_800_000_000u64;
        let line = |ts: u64, code: &str, method: &str, url: &str| {
            format!("{ts}  1 10.100.0.5 {code} 123 {method} {url} - DIRECT/-\n")
        };
        let mut log = String::new();
        // A covered CONNECT denial (the 443 group).
        log.push_str(&line(
            ts + 1,
            "TCP_DENIED/403",
            "CONNECT",
            "example.com:443",
        ));
        // A non-443 CONNECT denial — kept verbatim.
        log.push_str(&line(
            ts + 2,
            "TCP_DENIED/403",
            "CONNECT",
            "api.example:8443",
        ));
        // TCP_DENIED_ABORTED (EGL-259).
        log.push_str(&line(
            ts + 3,
            "TCP_DENIED_ABORTED/403",
            "CONNECT",
            "denied.example:443",
        ));
        // Plain http defaults to :80.
        log.push_str(&line(
            ts + 4,
            "TCP_DENIED/403",
            "GET",
            "http://plain.example/x",
        ));
        // A `:80` denial through the bare `example.com` host — the
        // 443 entry must NOT cover it (ARC-41-D3).
        log.push_str(&line(
            ts + 5,
            "TCP_DENIED/403",
            "GET",
            "http://example.com/x",
        ));
        // The reserved live-probe host (EGL-393-D4) — dropped BEFORE
        // had_denied, any method, any case.
        log.push_str(&line(
            ts + 6,
            "TCP_DENIED/403",
            "CONNECT",
            "egresslock-probe.invalid:443",
        ));
        log.push_str(&line(
            ts + 7,
            "TCP_DENIED/403",
            "GET",
            "https://EGRESSLOCK-PROBE.INVALID/x",
        ));
        // Userinfo and IPv6 — skipped.
        log.push_str(&line(
            ts + 8,
            "TCP_DENIED/403",
            "GET",
            "http://user@evil.example/x",
        ));
        log.push_str(&line(ts + 9, "TCP_DENIED/403", "GET", "http://[::1]/x"));
        // A duplicate — deduped.
        log.push_str(&line(
            ts + 10,
            "TCP_DENIED/403",
            "CONNECT",
            "api.example:8443",
        ));
        // Not a deny code.
        log.push_str(&line(ts + 11, "TCP_MISS/200", "CONNECT", "ok.example:443"));
        // An old entry (outside the window below).
        log.push_str(&line(
            ts - 40 * 86_400,
            "TCP_DENIED/403",
            "CONNECT",
            "old.example:443",
        ));
        // An explicit non-443 http port survives.
        log.push_str(&line(
            ts + 12,
            "TCP_DENIED/403",
            "GET",
            "http://deny4.example:8080/x",
        ));

        let parsed = parse_denied_log_with(log.as_bytes(), false, 0);
        // ARC-41: CONNECT entries stay hostname-only — the trailing
        // `:port` is stripped from the url before emit.
        assert_eq!(
            parsed.entries,
            [
                "example.com",
                "api.example",
                "denied.example",
                "plain.example:80",
                "example.com:80",
                "old.example",
                "deny4.example:8080",
            ]
        );
        assert!(parsed.had_denied);
        assert_eq!(parsed.read_bytes, log.len() as u64);

        // The `--days` window (`$1+0 < cutoff`): the 40-day-old
        // entry filters out, the fresh ones stay.
        let windowed = parse_denied_log_with(log.as_bytes(), false, ts.saturating_sub(10 * 86_400));
        assert_eq!(
            windowed.entries,
            [
                "example.com",
                "api.example",
                "denied.example",
                "plain.example:80",
                "example.com:80",
                "deny4.example:8080",
            ]
        );
        assert!(windowed.had_denied);

        // A probe-only log is NOT a workload denial (no days note
        // rides on it).
        let probe_only = line(
            ts,
            "TCP_DENIED/403",
            "CONNECT",
            "egresslock-probe.invalid:443",
        );
        let parsed = parse_denied_log_with(probe_only.as_bytes(), false, 0);
        assert!(parsed.entries.is_empty());
        assert!(!parsed.had_denied);
    }

    #[test]
    fn the_truncated_boundary_probe_drops_the_partial_first_record() {
        // Window starting mid-line: the first record is partial,
        // dropped whole — the count still accumulates.
        let one =
            b"1800000000  1 10.100.0.5 TCP_DENIED/403 123 CONNECT drop.example:443 - DIRECT/-\n";
        let parsed = parse_denied_log_with(&one[3..], true, 0);
        assert!(parsed.entries.is_empty());
        assert!(!parsed.had_denied);
        assert_eq!(parsed.read_bytes, one.len() as u64 - 3);
        // The same line as a window starting at byte 0 is STILL a
        // non-empty first record — a truncated read never proves it
        // complete, so it drops too (the frozen awk cannot know the
        // window aligns).
        let parsed = parse_denied_log_with(one, true, 0);
        assert!(parsed.entries.is_empty());
        assert!(!parsed.had_denied);
        // Window starting ON the newline (the +1 boundary): the
        // first record is EMPTY, kept, contributing nothing — the
        // complete line after it parses.
        let with_junk = b"junk\n1800000000  1 10.100.0.5 TCP_DENIED/403 123 CONNECT keep.example:443 - DIRECT/-\n";
        let window = &with_junk[4..];
        let parsed = parse_denied_log_with(window, true, 0);
        assert_eq!(parsed.entries, ["keep.example"]);
        assert!(parsed.had_denied);
        assert_eq!(parsed.read_bytes, window.len() as u64);
    }

    #[test]
    fn the_ipv4_twin_admits_literals_and_rejects_injection() {
        // A well-formed IPv4 literal passes (EGL-18-D1).
        assert!(denied_entry_ok("192.0.2.9"));
        assert!(denied_entry_ok("192.0.2.9:443"));
        assert!(allow_entry_ok("example.com"));
        // A dotted-quad outside the IPv4 grammar (an octet over
        // 255) is a legal hostname shape — only true literals are
        // rejected (ARC-51), so the frozen grammars accept it.
        assert!(allow_entry_ok("1.2.3.256"));
        // Injection and malformed shapes fail BOTH branches.
        for bad in ["1.2.3.256:x", "foo;rm", "1.2.3.4:x", "192.0.2.9:0", "-bad"] {
            assert!(!denied_entry_ok(bad), "{bad}");
        }
    }

    #[test]
    fn coverage_is_port_aware_and_suffix_aware() {
        let entry = |raw: &str| -> AllowEntry {
            let scanned = scan_allowlist_bytes(raw.as_bytes()).unwrap();
            scanned.folded_entries[0].clone()
        };
        let allowlist = vec![
            entry("example.com"),      // the folded 443 group
            entry("api.example:0443"), // folds to the 443 group too
            entry("plain.example:80"), // an explicit :80
            entry(".svc.example:443"), // a suffix on 443
        ];
        // A bare-host denial (the 443 group) is covered exactly and
        // by suffix; a :80 denial is NOT covered by the 443 entries
        // (ARC-41-D3) — the :80 group needs its own entry.
        let uncovered = omit_covered(
            &[
                "example.com".to_owned(),
                "sub.svc.example".to_owned(),
                "plain.example:80".to_owned(),
                "plain.example".to_owned(),
                "plain.example:8080".to_owned(),
            ],
            &allowlist,
        );
        assert_eq!(uncovered, ["plain.example", "plain.example:8080"]);
    }

    #[test]
    fn the_set_header_check_matches_only_the_named_set() {
        let listing = "table inet egresslock {\n\tchain p_main {\n\t}\n\tset d_main {\n\t\ttype \
                       ipv4_addr\n\t}\n}\n";
        assert!(set_header_present(listing, "d_main"));
        assert!(!set_header_present(listing, "d_other"));
        // A set name that only prefixes the real one (`d_elements`)
        // must not match a `d_element` header either way.
        let listing = "table inet egresslock {\n\tset d_element {\n\t}\n}\n";
        assert!(!set_header_present(listing, "d_elements"));
        // No set at all.
        assert!(!set_header_present(
            "table inet egresslock {\n}\n",
            "d_main"
        ));
    }
}
