//! In-process IPv4 DNS set resolution (`resolve_set` parity,
//! `egresslock:1616-1651`, EGL-679 P1/D1).
//!
//! Bash-parity sources (frozen at `v0.13.0`):
//! - `resolve_set` resolves one host to its deduplicated IPv4 A set,
//!   sorted lexicographically by DOTTED-DECIMAL STRING (`LC_ALL=C
//!   sort -u`, EGL-219-D2 — `"10.0.0.10" < "10.0.0.2"`, whereas a
//!   numeric `u32` sort would disagree with every `.pins` the frozen
//!   Bash engine ever wrote). More than [`DNS_SET_MAX`] addresses
//!   truncate with the exact stderr note, never a failure (a host
//!   that works under first-A must not start failing); an empty set
//!   is returned as-is — the fail-closed emptiness checks (the
//!   EGL-120-D1 hint) live in the ensure/install caller.
//! - An IPv4 literal host never consults a resolver (ARC-51-D2 — the
//!   mock `getent ahostsv4` answers a dotted quad from the literal
//!   itself, and the production resolver does the same).
//! - Kit test mode (`EGRESSLOCK_KIT_ALLOW_NON_ROOT == "1"`) honors the
//!   `tests/lib.sh:805-883` mock `getent` harness in the exact
//!   precedence: `$ARCMOCK_STATE/dns-seq-<host>` pops line 1 (with
//!   the optional `dns-queries.log` append), then the
//!   `ARCMOCK_DNS_BASE` + `EGRESSLOCK_MOCK_DNS` `'+'`-separated map
//!   (an empty value means the host no longer resolves), falling back
//!   to the system resolver only when neither mock knob is set.
//! - Production (`EGRESSLOCK_KIT_ALLOW_NON_ROOT` off) ignores every
//!   `ARCMOCK_*` / `EGRESSLOCK_MOCK_DNS` variable completely
//!   (EGL-491) and calls `(host, 0).to_socket_addrs()`, filtering
//!   IPv4.
//!
//! Documented tightenings (fail-closed, none reachable with
//! Bash-legal harness inputs): a mock address token that is not a
//! strict canonical IPv4 is skipped (the mock can echo any dotted
//! quad it is asked for; the engine's own writers only ever emit
//! strict addresses, so a skipped token can only shrink a mock set),
//! and a `dns-seq` pop whose rewrite fails treats the host as
//! unresolvable — never a stale repeat of the popped line.

use std::collections::BTreeMap;
use std::ffi::OsString;
use std::net::ToSocketAddrs;
use std::path::{Path, PathBuf};
use std::str::FromStr;

use egl_model::net::StrictIpv4;
use egl_model::policy::{DirectHost, DomainPattern};

/// The maximum address count one pin set may carry (`DNS_SET_MAX`,
/// `egresslock:1614`).
pub const DNS_SET_MAX: usize = 16;

/// One host's resolved IPv4 set (the `resolve_set` output plus its
/// optional truncation note).
#[derive(Clone, PartialEq, Eq, Debug, Default)]
pub struct ResolvedHostSet {
    /// The deduplicated, dotted-string-sorted address set, truncated
    /// to [`DNS_SET_MAX`] members. Empty = unresolvable (the caller
    /// owns the fail-closed EGL-120-D1 refusal).
    pub ips: Vec<StrictIpv4>,
    /// The exact stderr note a truncating resolve emits
    /// (`resolve_set`, `:1647`), `None` when the set fit.
    pub truncation_note: Option<String>,
}

/// Resolve `host` to its IPv4 A set (`resolve_set` parity:
/// [`ResolvedHostSet`] with an empty `ips` for an unresolvable host —
/// rc 0 always; the caller fails closed).
///
/// An IPv4-literal host short-circuits to the address itself
/// (ARC-51-D2). A domain host consults the EGL-491-gated mock-DNS
/// harness in kit test mode (see the module doc for the exact
/// precedence) or the system resolver otherwise, then deduplicates
/// and sorts the result by ASCII dotted-decimal string
/// (EGL-219-D2), truncating to [`DNS_SET_MAX`] with the named note.
#[must_use]
pub fn resolve_host_ipv4_set(
    host: &DirectHost,
    env_lookup: impl Fn(&str) -> Option<OsString>,
) -> ResolvedHostSet {
    match host {
        // ARC-51-D2: an IPv4 pin is the address itself — no resolver,
        // no mock, no environment read at all.
        DirectHost::Ip(ip) => ResolvedHostSet {
            ips: vec![*ip],
            truncation_note: None,
        },
        DirectHost::Domain(dom) => resolve_domain_set(dom, &env_lookup),
    }
}

/// The domain arm: mock-harness precedence in kit test mode
/// (`tests/lib.sh:831-882`), the system resolver otherwise.
fn resolve_domain_set(
    dom: &DomainPattern,
    env_lookup: &dyn Fn(&str) -> Option<OsString>,
) -> ResolvedHostSet {
    let host = dom.as_str();
    let kit_test_mode = env_lookup("EGRESSLOCK_KIT_ALLOW_NON_ROOT").is_some_and(|v| v == "1");
    let raw: Vec<StrictIpv4> = if !kit_test_mode {
        // EGL-491: production ignores every mock knob.
        resolve_system(host)
    } else {
        resolve_kit_test(host, env_lookup)
    };
    finish_set(host, raw)
}

/// `(host, 0).to_socket_addrs()` filtered to IPv4; any failure is an
/// empty set (the `|| true` capture, `egresslock:1626`).
fn resolve_system(host: &str) -> Vec<StrictIpv4> {
    match (host, 0u16).to_socket_addrs() {
        Ok(addrs) => addrs
            .filter_map(|a| match a {
                std::net::SocketAddr::V4(v4) => Some(StrictIpv4::from_bits(u32::from(*v4.ip()))),
                std::net::SocketAddr::V6(_) => None,
            })
            .collect(),
        Err(_) => Vec::new(),
    }
}

/// The kit-test-mode precedence: the `dns-seq-<host>` pop first, then
/// the `ARCMOCK_DNS_BASE` + `EGRESSLOCK_MOCK_DNS` map, then the
/// system resolver when neither mock knob is active.
fn resolve_kit_test(host: &str, env_lookup: &dyn Fn(&str) -> Option<OsString>) -> Vec<StrictIpv4> {
    // EGL-219-D14: the stateful-resolver seam. `-s` = exists AND
    // non-empty, so a popped-empty file never serves again.
    if let Some(state) = non_empty_env("ARCMOCK_STATE", env_lookup) {
        let seq = PathBuf::from(&state).join(format!("dns-seq-{host}"));
        if is_non_empty_file(&seq) {
            return pop_dns_seq(&seq, host);
        }
    }
    // The `'+'`-separated multi-A map. Either variable being set
    // (non-empty) activates the mock lane; an unlisted or empty-valued
    // host is unresolvable there — exactly the mock `getent`'s exit 2.
    let base = non_empty_env("ARCMOCK_DNS_BASE", env_lookup);
    let override_ = non_empty_env("EGRESSLOCK_MOCK_DNS", env_lookup);
    if base.is_some() || override_.is_some() {
        let map = mock_dns_map(base.as_deref(), override_.as_deref());
        match map.get(host) {
            Some(value) if !value.is_empty() => {
                // The optional lookup log (base path included,
                // `tests/lib.sh:874-876`).
                if let Some(state) = non_empty_env("ARCMOCK_STATE", env_lookup) {
                    append_query_log(&PathBuf::from(&state).join("dns-queries.log"), host, value);
                }
                value
                    .split('+')
                    .filter_map(|tok| StrictIpv4::from_str(tok).ok())
                    .collect()
            }
            _ => Vec::new(),
        }
    } else {
        resolve_system(host)
    }
}

/// Serve (and pop) `$ARCMOCK_STATE/dns-seq-<host>` line 1: the first
/// line answers this lookup and the remainder is rewritten; a failed
/// rewrite treats the host as unresolvable (fail closed — never a
/// stale repeat). The popped line's `'+'`-joined value is logged to
/// `dns-queries.log` when that file exists — including an empty pop
/// (`tests/lib.sh:852-866`).
fn pop_dns_seq(seq: &Path, host: &str) -> Vec<StrictIpv4> {
    let bytes = match std::fs::read(seq) {
        Ok(bytes) => bytes,
        Err(_) => return Vec::new(),
    };
    let text = String::from_utf8_lossy(&bytes).into_owned();
    let (first, rest) = match text.split_once('\n') {
        Some((first, rest)) => (first.to_owned(), rest.to_owned()),
        None => (text, String::new()),
    };
    // The pop's append happens BEFORE the emptiness read, exactly like
    // the mock's printf placement.
    if let Some(dir) = seq.parent() {
        append_query_log(&dir.join("dns-queries.log"), host, &first);
    }
    // `sed -i '1d'` rewrites the file to exactly the remainder.
    if std::fs::write(seq, rest.as_bytes()).is_err() {
        return Vec::new();
    }
    if first.is_empty() {
        return Vec::new();
    }
    first
        .split('+')
        .filter_map(|tok| StrictIpv4::from_str(tok).ok())
        .collect()
}

/// The `'k=v,k=v'` mock map (a pair without `=` maps the whole token
/// to itself, like Bash's `%%=`/`#*=` pair split).
fn mock_dns_map(base: Option<&str>, override_: Option<&str>) -> BTreeMap<String, String> {
    let mut map = BTreeMap::new();
    for pairs in [base, override_].into_iter().flatten() {
        for pair in pairs.split(',') {
            if pair.is_empty() {
                continue;
            }
            let (key, value) = match pair.split_once('=') {
                Some((k, v)) => (k, v),
                None => (pair, pair),
            };
            map.insert(key.to_owned(), value.to_owned());
        }
    }
    map
}

/// Append `<host>=<value>\n` to the lookup log when it exists (the
/// mock's `[[ -f ... ]]` gate). A failed append never fails the
/// lookup (the mock's `>>` has no guard either way).
fn append_query_log(log: &Path, host: &str, value: &str) {
    if log.is_file() {
        use std::io::Write as _;
        if let Ok(mut file) = std::fs::OpenOptions::new().append(true).open(log) {
            let _ = writeln!(file, "{host}={value}");
        }
    }
}

fn non_empty_env(var: &str, env_lookup: &dyn Fn(&str) -> Option<OsString>) -> Option<String> {
    env_lookup(var)
        .filter(|v| !v.is_empty())
        .map(|v| v.to_string_lossy().into_owned())
}

fn is_non_empty_file(path: &Path) -> bool {
    match std::fs::metadata(path) {
        Ok(meta) => meta.is_file() && meta.len() > 0,
        Err(_) => false,
    }
}

/// Deduplicate, sort by dotted-decimal string, and apply the
/// [`DNS_SET_MAX`] cap with the named note.
fn finish_set(host: &str, raw: Vec<StrictIpv4>) -> ResolvedHostSet {
    let mut unique: Vec<StrictIpv4> = Vec::new();
    for ip in raw {
        if !unique.contains(&ip) {
            unique.push(ip);
        }
    }
    // EGL-219-D2: the dotted STRING is the sort key, not the u32.
    let mut keys: Vec<(String, StrictIpv4)> = unique
        .into_iter()
        .map(|ip| {
            let key = ip.to_dotted();
            (key, ip)
        })
        .collect();
    keys.sort_by(|a, b| a.0.cmp(&b.0));
    let total = keys.len();
    let truncation_note = if total > DNS_SET_MAX {
        Some(format!(
            "note: {host} resolves to {total} addresses; pinning the first {DNS_SET_MAX} (DNS_SET_MAX), sorted"
        ))
    } else {
        None
    };
    let ips = keys
        .into_iter()
        .take(DNS_SET_MAX)
        .map(|(_, ip)| ip)
        .collect();
    ResolvedHostSet {
        ips,
        truncation_note,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;
    use std::fs;
    use std::str::FromStr;

    type Env = BTreeMap<String, String>;

    fn lookup(env: &Env, key: &str) -> Option<OsString> {
        env.get(key).map(|v| OsString::from(v.as_str()))
    }

    fn resolver(env: &Env) -> impl Fn(&str) -> Option<OsString> + '_ {
        |k| lookup(env, k)
    }

    fn domain(host: &str) -> DirectHost {
        DirectHost::from_str(host).unwrap()
    }

    /// A unique temp dir per test (kit-mode fixtures are per-state).
    fn temp_dir(tag: &str) -> PathBuf {
        let dir =
            std::env::temp_dir().join(format!("egl-dns-{tag}-{}-{}", std::process::id(), line!()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("temp dir");
        dir
    }

    #[test]
    fn ipv4_literal_short_circuits_without_any_environment() {
        let host = DirectHost::from_str("10.1.2.3").unwrap();
        let got = resolve_host_ipv4_set(&host, |_| None);
        assert_eq!(
            got,
            ResolvedHostSet {
                ips: vec![StrictIpv4::from_str("10.1.2.3").unwrap()],
                truncation_note: None
            }
        );
        // Even with every mock knob armed: the literal never consults
        // them (ARC-51-D2).
        let env: Env = [
            ("EGRESSLOCK_KIT_ALLOW_NON_ROOT".to_owned(), "1".to_owned()),
            ("EGRESSLOCK_MOCK_DNS".to_owned(), "10.9.9.9".to_owned()),
        ]
        .into_iter()
        .collect();
        let got = resolve_host_ipv4_set(&host, resolver(&env));
        assert_eq!(got.ips, vec![StrictIpv4::from_str("10.1.2.3").unwrap()]);
    }

    #[test]
    fn mock_addresses_sort_by_dotted_string_not_numeric() {
        // EGL-219-D2: "10.0.0.10" < "10.0.0.2" as strings; a u32 sort
        // would put 10.0.0.2 first and disagree with every .pins.
        let env: Env = [
            ("EGRESSLOCK_KIT_ALLOW_NON_ROOT".to_owned(), "1".to_owned()),
            (
                "EGRESSLOCK_MOCK_DNS".to_owned(),
                "svc.test=10.0.0.2+10.0.0.10+9.9.9.9".to_owned(),
            ),
        ]
        .into_iter()
        .collect();
        let got = resolve_host_ipv4_set(&domain("svc.test"), resolver(&env));
        assert_eq!(
            got.ips,
            vec![
                StrictIpv4::from_str("10.0.0.10").unwrap(),
                StrictIpv4::from_str("10.0.0.2").unwrap(),
                StrictIpv4::from_str("9.9.9.9").unwrap(),
            ]
        );
        assert!(got.truncation_note.is_none());
        // A repeated address collapses (sort -u parity).
        let env: Env = [
            ("EGRESSLOCK_KIT_ALLOW_NON_ROOT".to_owned(), "1".to_owned()),
            (
                "EGRESSLOCK_MOCK_DNS".to_owned(),
                "svc.test=10.0.0.2+10.0.0.2".to_owned(),
            ),
        ]
        .into_iter()
        .collect();
        let got = resolve_host_ipv4_set(&domain("svc.test"), resolver(&env));
        assert_eq!(got.ips, vec![StrictIpv4::from_str("10.0.0.2").unwrap()]);
    }

    #[test]
    fn dns_set_max_truncates_with_the_named_note() {
        let mut value = String::new();
        for i in 1..=20u32 {
            if i > 1 {
                value.push('+');
            }
            // 10.0.0.1 .. 10.0.0.20 — sorted, the first 16 by string.
            value.push_str(&format!("10.0.0.{i}"));
        }
        let env: Env = [
            ("EGRESSLOCK_KIT_ALLOW_NON_ROOT".to_owned(), "1".to_owned()),
            (
                "EGRESSLOCK_MOCK_DNS".to_owned(),
                format!("big.test={value}"),
            ),
        ]
        .into_iter()
        .collect();
        let got = resolve_host_ipv4_set(&domain("big.test"), resolver(&env));
        assert_eq!(got.ips.len(), DNS_SET_MAX);
        // LC_ALL=C STRING order: "10.0.0.1" < "10.0.0.10" .. "10.0.0.19"
        // < "10.0.0.2" < "10.0.0.20" < "10.0.0.3" .. — the first 16
        // members end at "10.0.0.5" (a numeric sort would end at
        // "10.0.0.16" and disagree with Bash's .pins).
        assert_eq!(got.ips[0], StrictIpv4::from_str("10.0.0.1").unwrap());
        assert_eq!(got.ips[15], StrictIpv4::from_str("10.0.0.5").unwrap());
        assert_eq!(
            got.truncation_note.as_deref(),
            Some("note: big.test resolves to 20 addresses; pinning the first 16 (DNS_SET_MAX), sorted")
        );
        // Exactly 16: no note.
        let mut value16 = String::new();
        for i in 1..=16u32 {
            if i > 1 {
                value16.push('+');
            }
            value16.push_str(&format!("10.0.0.{i}"));
        }
        let env: Env = [
            ("EGRESSLOCK_KIT_ALLOW_NON_ROOT".to_owned(), "1".to_owned()),
            (
                "EGRESSLOCK_MOCK_DNS".to_owned(),
                format!("fit.test={value16}"),
            ),
        ]
        .into_iter()
        .collect();
        let got = resolve_host_ipv4_set(&domain("fit.test"), resolver(&env));
        assert_eq!(got.ips.len(), DNS_SET_MAX);
        assert!(got.truncation_note.is_none());
    }

    #[test]
    fn production_ignores_every_mock_variable() {
        // EGL-491: the mock knobs must not steer a production resolve.
        // "localhost" resolves offline via /etc/hosts, so the system
        // arm is exercised without network dependence.
        let env: Env = [
            (
                "ARCMOCK_DNS_BASE".to_owned(),
                "localhost=10.9.9.9".to_owned(),
            ),
            (
                "EGRESSLOCK_MOCK_DNS".to_owned(),
                "localhost=10.8.8.8".to_owned(),
            ),
        ]
        .into_iter()
        .collect();
        let got = resolve_host_ipv4_set(&domain("localhost"), resolver(&env));
        assert!(
            !got.ips.is_empty(),
            "localhost resolves via /etc/hosts on every CI image"
        );
        assert!(
            !got.ips.contains(&StrictIpv4::from_str("10.9.9.9").unwrap()),
            "the ARCMOCK address must never leak into production"
        );
        assert!(
            !got.ips.contains(&StrictIpv4::from_str("10.8.8.8").unwrap()),
            "the EGRESSLOCK_MOCK_DNS address must never leak into production"
        );
        // An unresolvable production host is an EMPTY set (rc 0 always
        // — the caller fails closed).
        let got = resolve_host_ipv4_set(&domain("no-such.invalid"), |k| {
            (k == "ARCMOCK_DNS_BASE").then(|| OsString::from("no-such.invalid=10.0.0.1"))
        });
        assert!(got.ips.is_empty());
    }

    #[test]
    fn kit_mode_empty_value_and_unlisted_host_are_unresolvable() {
        // The override wins over the base map; an empty value means
        // "no longer resolves"; an unlisted host is exit 2.
        let env: Env = [
            ("EGRESSLOCK_KIT_ALLOW_NON_ROOT".to_owned(), "1".to_owned()),
            ("ARCMOCK_DNS_BASE".to_owned(), "a.test=10.0.0.1".to_owned()),
            ("EGRESSLOCK_MOCK_DNS".to_owned(), "a.test=".to_owned()),
        ]
        .into_iter()
        .collect();
        let got = resolve_host_ipv4_set(&domain("a.test"), resolver(&env));
        assert!(got.ips.is_empty());
        let got = resolve_host_ipv4_set(&domain("b.test"), resolver(&env));
        assert!(got.ips.is_empty());
        // Without any mock knob the kit-mode lookup falls back to the
        // system resolver (offline via /etc/hosts).
        let env: Env = [("EGRESSLOCK_KIT_ALLOW_NON_ROOT".to_owned(), "1".to_owned())]
            .into_iter()
            .collect();
        let got = resolve_host_ipv4_set(&domain("localhost"), resolver(&env));
        assert!(!got.ips.is_empty());
    }

    #[test]
    fn kit_mode_dns_seq_pop_serves_in_order_and_logs() {
        let state = temp_dir("seq");
        let host = "rotate.test";
        fs::write(
            state.join(format!("dns-seq-{host}")),
            "10.0.0.1+10.0.0.2\n10.0.0.5\n",
        )
        .unwrap();
        fs::write(state.join("dns-queries.log"), "").unwrap();
        let env: Env = [
            ("EGRESSLOCK_KIT_ALLOW_NON_ROOT".to_owned(), "1".to_owned()),
            ("ARCMOCK_STATE".to_owned(), state.display().to_string()),
            // The seq file wins over the map.
            ("EGRESSLOCK_MOCK_DNS".to_owned(), format!("{host}=10.9.9.9")),
        ]
        .into_iter()
        .collect();

        let first = resolve_host_ipv4_set(&domain(host), resolver(&env));
        assert_eq!(
            first.ips,
            vec![
                StrictIpv4::from_str("10.0.0.1").unwrap(),
                StrictIpv4::from_str("10.0.0.2").unwrap(),
            ]
        );
        // The pop rewrote the file to the remainder.
        assert_eq!(
            fs::read_to_string(state.join(format!("dns-seq-{host}"))).unwrap(),
            "10.0.0.5\n"
        );
        let second = resolve_host_ipv4_set(&domain(host), resolver(&env));
        assert_eq!(second.ips, vec![StrictIpv4::from_str("10.0.0.5").unwrap()]);
        // The seq file is now empty: `-s` skips it, the map answers.
        let third = resolve_host_ipv4_set(&domain(host), resolver(&env));
        assert_eq!(third.ips, vec![StrictIpv4::from_str("10.9.9.9").unwrap()]);
        // Every served answer was appended to the lookup log.
        assert_eq!(
            fs::read_to_string(state.join("dns-queries.log")).unwrap(),
            format!("{host}=10.0.0.1+10.0.0.2\n{host}=10.0.0.5\n{host}=10.9.9.9\n")
        );
    }

    #[test]
    fn kit_mode_seq_base_answers_log_when_log_is_absent() {
        // The `[[ -f dns-queries.log ]]` gate: no log file, no append,
        // and the lookup still answers.
        let state = temp_dir("nolog");
        let host = "nolog.test";
        let env: Env = [
            ("EGRESSLOCK_KIT_ALLOW_NON_ROOT".to_owned(), "1".to_owned()),
            ("ARCMOCK_STATE".to_owned(), state.display().to_string()),
            ("EGRESSLOCK_MOCK_DNS".to_owned(), format!("{host}=10.0.0.7")),
        ]
        .into_iter()
        .collect();
        let got = resolve_host_ipv4_set(&domain(host), resolver(&env));
        assert_eq!(got.ips, vec![StrictIpv4::from_str("10.0.0.7").unwrap()]);
        assert!(!state.join("dns-queries.log").exists());
    }

    #[test]
    fn kit_mode_unparseable_mock_tokens_are_skipped() {
        // The mock can echo any dotted quad it is asked for; the
        // engine only ever pins strict addresses.
        let env: Env = [
            ("EGRESSLOCK_KIT_ALLOW_NON_ROOT".to_owned(), "1".to_owned()),
            (
                "EGRESSLOCK_MOCK_DNS".to_owned(),
                "odd.test=10.0.0.3+999.999.999.999+10.0.0.4".to_owned(),
            ),
        ]
        .into_iter()
        .collect();
        let got = resolve_host_ipv4_set(&domain("odd.test"), resolver(&env));
        assert_eq!(
            got.ips,
            vec![
                StrictIpv4::from_str("10.0.0.3").unwrap(),
                StrictIpv4::from_str("10.0.0.4").unwrap(),
            ]
        );
    }

    #[test]
    fn resolved_host_set_default_and_shape() {
        let got: ResolvedHostSet = ResolvedHostSet::default();
        assert!(got.ips.is_empty());
        assert!(got.truncation_note.is_none());
        assert_eq!(DNS_SET_MAX, 16);
    }
}
