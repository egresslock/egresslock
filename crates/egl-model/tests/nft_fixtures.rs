//! Multi-state real-tool fixture corpus for the `nft` analyzers
//! (EGL-712, `TESTING.md` "Multi-state real-tool fixtures (EGL-709)").
//!
//! Every fixture is compiled in with `include_str!`, so the suite runs
//! from any CWD and inside the git-less `egresslock_public` snapshot:
//! `cargo test --workspace --offline --locked` stays self-contained.
//! The corpus is a verbatim scrubbed Debian 13 `captured-vm` session,
//! refreshed only through `vm-capture-fixtures.sh` (EGL-752); the
//! `provisional-synthetic` token is retired for this corpus.

use egl_model::nft::{
    canonicalize_nft_chain, find_early_foreign_forward_hooks, nft_table_chain_names,
    nft_table_set_names, parse_denied_direct_set, scan_early_foreign_forward_hooks,
    ForeignForwardHook,
};

/// One `MANIFEST.txt` row (the seven closed columns).
struct Fixture {
    file: String,
    tool: String,
    state: String,
    provenance: String,
    tool_version: String,
    distro: String,
    captured_date: String,
}

fn manifest_rows(text: &str) -> Vec<Fixture> {
    text.lines()
        .filter(|line| !line.trim().is_empty() && !line.starts_with('#'))
        .map(|line| {
            let cols: Vec<&str> = line.split('\t').collect();
            assert_eq!(cols.len(), 7, "MANIFEST row must have 7 columns: {line:?}");
            Fixture {
                file: cols[0].to_owned(),
                tool: cols[1].to_owned(),
                state: cols[2].to_owned(),
                provenance: cols[3].to_owned(),
                tool_version: cols[4].to_owned(),
                distro: cols[5].to_owned(),
                captured_date: cols[6].to_owned(),
            }
        })
        .collect()
}

macro_rules! fixture {
    ($path:literal) => {
        ($path, include_str!(concat!("fixtures/nft/", $path)))
    };
}

/// Every fixture file, compiled in (so a dangling MANIFEST entry or a
/// silently omitted fixture fails the suite).
const FIXTURES: &[(&str, &str)] = &[
    fixture!("cold/chain.txt"),
    fixture!("cold/table.txt"),
    fixture!("cold/set.txt"),
    fixture!("cold/ruleset.txt"),
    fixture!("active/chain.txt"),
    fixture!("active/table.txt"),
    fixture!("active/set.txt"),
    fixture!("active/ruleset.txt"),
    fixture!("degraded/chain.txt"),
    fixture!("degraded/table.txt"),
    fixture!("degraded/set.txt"),
    fixture!("degraded/ruleset.txt"),
];

const MANIFEST: &str = include_str!("fixtures/nft/MANIFEST.txt");

fn fixture_text(path: &str) -> &'static str {
    FIXTURES
        .iter()
        .find(|(name, _)| *name == path)
        .map(|(_, text)| *text)
        .unwrap_or_else(|| panic!("fixture not compiled in: {path}"))
}

fn set_entries(raw: &str) -> Vec<String> {
    parse_denied_direct_set(raw)
        .entries
        .iter()
        .map(|(ip, port)| format!("{ip}:{port}"))
        .collect()
}

#[test]
fn manifest_covers_every_state_and_fixture_file() {
    let rows = manifest_rows(MANIFEST);
    assert_eq!(
        rows.len(),
        FIXTURES.len(),
        "MANIFEST row count must equal the compiled fixture list"
    );

    for state in ["cold", "active", "degraded"] {
        assert!(
            rows.iter().any(|row| row.state == state),
            "MANIFEST omits the required {state} state"
        );
    }

    for row in &rows {
        assert_eq!(row.tool, "nft", "wrong tool for {}", row.file);
        assert_eq!(
            row.provenance, "captured-vm",
            "provenance must be captured-vm for {}",
            row.file
        );
        assert!(
            !row.tool_version.is_empty(),
            "missing tool_version for {}",
            row.file
        );
        assert!(!row.distro.is_empty(), "missing distro for {}", row.file);
        assert!(
            !row.captured_date.is_empty(),
            "missing captured_date for {}",
            row.file
        );
        fixture_text(&row.file);
    }

    for (path, _) in FIXTURES {
        assert!(
            rows.iter().any(|row| row.file == *path),
            "fixture {path} is silent in MANIFEST"
        );
    }
}

#[test]
fn cold_state_parses_as_an_idle_table() {
    let canon = canonicalize_nft_chain(fixture_text("cold/chain.txt"));
    assert_eq!(canon, "", "an empty kit chain canonicalizes to no rules");

    let table = fixture_text("cold/table.txt");
    assert_eq!(nft_table_chain_names(table), vec!["p_main".to_owned()]);
    assert_eq!(nft_table_set_names(table), vec!["d_main".to_owned()]);

    let set = parse_denied_direct_set(fixture_text("cold/set.txt"));
    assert_eq!(set.capacity, Some(65536));
    assert!(set.entries.is_empty(), "cold drop set must be empty");

    let scan = scan_early_foreign_forward_hooks(fixture_text("cold/ruleset.txt"));
    assert!(scan.hooks.is_empty(), "cold ruleset has no foreign hooks");
    assert!(!scan.attribution_failed);
}

#[test]
fn active_state_parses_counters_elements_and_sibling_chains() {
    let canon = canonicalize_nft_chain(fixture_text("active/chain.txt"));
    let expected = "\
type filter hook forward priority -150; policy accept;\n\
ct state established,related counter accept\n\
ip saddr 10.199.85.0/24 iifname \"egl-main0\" ip daddr 203.0.113.10 tcp dport 443 counter accept\n\
ip saddr 10.199.85.0/24 iifname \"egl-main0\" ip daddr 192.0.2.53 meta l4proto { tcp, udp } th dport 53 counter accept\n\
ip saddr 10.199.85.0/24 iifname \"egl-main0\" ip daddr 198.51.100.7 tcp dport 8443 counter drop";
    assert_eq!(canon, expected);

    let table = fixture_text("active/table.txt");
    assert_eq!(
        nft_table_chain_names(table),
        vec!["p_main".to_owned(), "p_v6deny".to_owned()]
    );
    assert_eq!(nft_table_set_names(table), vec!["d_main".to_owned()]);

    let set = parse_denied_direct_set(fixture_text("active/set.txt"));
    assert_eq!(set.capacity, Some(65536));
    assert_eq!(
        set_entries(fixture_text("active/set.txt")),
        vec![
            "192.0.2.53:53".to_owned(),
            "198.51.100.7:8443".to_owned(),
            "203.0.113.10:443".to_owned(),
        ]
    );

    let scan = scan_early_foreign_forward_hooks(fixture_text("active/ruleset.txt"));
    assert!(
        scan.hooks.is_empty(),
        "a later-priority Netavark filter chain is not a foreign hook"
    );
    assert!(!scan.attribution_failed);
}

#[test]
fn degraded_state_parses_drift_and_edge_shapes() {
    let canon = canonicalize_nft_chain(fixture_text("degraded/chain.txt"));
    assert!(
        canon.starts_with("type filter hook forward priority -160; policy drop;"),
        "the named `mangle - 10` priority must normalize in the degraded listing: {canon:?}"
    );
    assert!(canon.contains("counter accept"), "{canon:?}");

    let table = fixture_text("degraded/table.txt");
    assert_eq!(
        nft_table_chain_names(table),
        vec!["p_main".to_owned(), "foreign_chain".to_owned()]
    );
    assert_eq!(nft_table_set_names(table), vec!["d_broken".to_owned()]);

    let set = parse_denied_direct_set(fixture_text("degraded/set.txt"));
    assert_eq!(set.capacity, Some(1024));
    assert_eq!(
        set_entries(fixture_text("degraded/set.txt")),
        vec!["10.199.85.9:8443".to_owned(), "203.0.113.20:443".to_owned()],
        "the captured drop set carries exactly these two elements"
    );

    let scan = scan_early_foreign_forward_hooks(fixture_text("degraded/ruleset.txt"));
    assert!(!scan.attribution_failed);
    assert_eq!(
        scan.hooks,
        vec![ForeignForwardHook {
            family: "inet".to_owned(),
            table: "foreign".to_owned(),
            chain: "early".to_owned(),
            raw_priority: "-200".to_owned(),
            priority_val: -200,
        }]
    );
    assert_eq!(
        find_early_foreign_forward_hooks(fixture_text("degraded/ruleset.txt")).unwrap(),
        vec![ForeignForwardHook {
            family: "inet".to_owned(),
            table: "foreign".to_owned(),
            chain: "early".to_owned(),
            raw_priority: "-200".to_owned(),
            priority_val: -200,
        }]
    );
    assert_eq!(
        find_early_foreign_forward_hooks(fixture_text("degraded/ruleset.txt")).unwrap(),
        scan.hooks
    );
}
