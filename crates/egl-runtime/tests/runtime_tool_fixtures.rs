//! Multi-state real-tool fixture corpus for the `podman` and
//! `conntrack` parsers (EGL-712, `TESTING.md` "Multi-state real-tool
//! fixtures (EGL-709)").
//!
//! `include_str!` keeps the suite CWD-independent and buildable in the
//! git-less `egresslock_public` snapshot. The corpus is a verbatim
//! scrubbed Debian 13 `captured-vm` session, refreshed only through
//! `vm-capture-fixtures.sh` (EGL-752); the `provisional-synthetic` token
//! is retired for this corpus.

use egl_model::advisory::parse_podman_semver;
use egl_runtime::conntrack::parse_conntrack_tcp_row;
use egl_runtime::network::parse_podman_network_inspect;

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
    ($dir:literal, $path:literal) => {
        ($path, include_str!(concat!("fixtures/", $dir, "/", $path)))
    };
}

const PODMAN_FIXTURES: &[(&str, &str)] = &[
    fixture!("podman", "cold/inspect.json"),
    fixture!("podman", "cold/version.txt"),
    fixture!("podman", "active/inspect.json"),
    fixture!("podman", "active/version.txt"),
    fixture!("podman", "degraded/inspect.json"),
    fixture!("podman", "degraded/version.txt"),
];

const CONNTRACK_FIXTURES: &[(&str, &str)] = &[
    fixture!("conntrack", "cold/list.txt"),
    fixture!("conntrack", "active/list.txt"),
    fixture!("conntrack", "degraded/list.txt"),
];

const PODMAN_MANIFEST: &str = include_str!("fixtures/podman/MANIFEST.txt");
const CONNTRACK_MANIFEST: &str = include_str!("fixtures/conntrack/MANIFEST.txt");

fn fixture_text<'a>(fixtures: &'a [(&str, &'static str)], path: &str) -> &'a str {
    fixtures
        .iter()
        .find(|(name, _)| *name == path)
        .map(|(_, text)| *text)
        .unwrap_or_else(|| panic!("fixture not compiled in: {path}"))
}

fn assert_manifest(manifest: &str, fixtures: &[(&str, &'static str)], tool: &str) {
    let rows = manifest_rows(manifest);
    assert_eq!(
        rows.len(),
        fixtures.len(),
        "{tool} MANIFEST row count must equal the compiled fixture list"
    );
    for state in ["cold", "active", "degraded"] {
        assert!(
            rows.iter().any(|row| row.state == state),
            "{tool} MANIFEST omits the required {state} state"
        );
    }
    for row in &rows {
        assert_eq!(row.tool, tool, "wrong tool for {}", row.file);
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
        fixture_text(fixtures, &row.file);
    }
    for (path, _) in fixtures {
        assert!(
            rows.iter().any(|row| row.file == *path),
            "{tool} fixture {path} is silent in MANIFEST"
        );
    }
}

fn conntrack_rows(raw: &str) -> Vec<(String, String, u16, u16)> {
    raw.lines()
        .filter_map(parse_conntrack_tcp_row)
        .map(|row| {
            (
                row.src.to_dotted(),
                row.dst.to_dotted(),
                row.sport.value(),
                row.dport.value(),
            )
        })
        .collect()
}

#[test]
fn manifests_cover_every_state_and_fixture_file() {
    assert_manifest(PODMAN_MANIFEST, PODMAN_FIXTURES, "podman");
    assert_manifest(CONNTRACK_MANIFEST, CONNTRACK_FIXTURES, "conntrack");
}

#[test]
fn cold_state_parses_an_unattached_network() {
    let network = parse_podman_network_inspect(fixture_text(PODMAN_FIXTURES, "cold/inspect.json"));
    assert_eq!(network.driver.as_deref(), Some("bridge"));
    assert_eq!(network.ipv6_enabled, Some(false));
    assert!(!network.ipv6_any_true);
    assert_eq!(network.subnets.len(), 1, "one profile subnet");
    assert_eq!(network.subnets[0].subnet, "10.199.85.0/24");
    assert_eq!(network.subnets[0].gateway.as_deref(), Some("10.199.85.1"));

    assert_eq!(
        parse_podman_semver(fixture_text(PODMAN_FIXTURES, "cold/version.txt")),
        Some((5, 4, 2)),
        "the cold capture pins the parsed podman version"
    );
    assert_eq!(
        conntrack_rows(fixture_text(CONNTRACK_FIXTURES, "cold/list.txt")).len(),
        0,
        "the cold capture has no TCP rows"
    );
}

#[test]
fn active_state_does_not_count_nested_container_subnets() {
    let network =
        parse_podman_network_inspect(fixture_text(PODMAN_FIXTURES, "active/inspect.json"));
    assert_eq!(network.driver.as_deref(), Some("bridge"));
    assert_eq!(network.ipv6_enabled, Some(false));
    assert_eq!(
        network.subnets.len(),
        1,
        "the nested `containers`/`ipnet` objects must never inflate the subnet count: {:?}",
        network.subnets
    );
    assert_eq!(network.subnets[0].subnet, "10.199.85.0/24");
    assert_eq!(
        parse_podman_semver(fixture_text(PODMAN_FIXTURES, "active/version.txt")),
        Some((5, 4, 2)),
        "the active capture pins the parsed podman version"
    );

    let active_raw = fixture_text(CONNTRACK_FIXTURES, "active/list.txt");
    assert_eq!(
        conntrack_rows(active_raw).len(),
        3,
        "the active capture has exactly three generated TCP rows"
    );
    assert_eq!(
        conntrack_rows(active_raw),
        vec![
            ("127.0.0.1".to_owned(), "127.0.0.1".to_owned(), 57472, 38231),
            ("127.0.0.1".to_owned(), "127.0.0.1".to_owned(), 57458, 38231),
            ("127.0.0.1".to_owned(), "127.0.0.1".to_owned(), 57448, 38231),
        ],
        "every captured TCP tuple parses verbatim, ordered by the transcript"
    );
}

#[test]
fn degraded_state_parses_drift_and_rejects_malformed_rows() {
    let network =
        parse_podman_network_inspect(fixture_text(PODMAN_FIXTURES, "degraded/inspect.json"));
    assert_eq!(network.driver.as_deref(), Some("bridge"));
    assert_eq!(network.ipv6_enabled, Some(true));
    assert!(network.ipv6_any_true);
    assert_eq!(network.subnets.len(), 2, "multi-subnet drift is kept");

    assert_eq!(
        parse_podman_semver(fixture_text(PODMAN_FIXTURES, "degraded/version.txt")),
        Some((5, 4, 2)),
        "the degraded capture pins the parsed podman version"
    );

    let degraded_raw = fixture_text(CONNTRACK_FIXTURES, "degraded/list.txt");
    assert_eq!(
        degraded_raw
            .lines()
            .filter(|line| !line.trim().is_empty())
            .count(),
        2,
        "the degraded capture is two real UDP rows"
    );
    assert_eq!(
        conntrack_rows(degraded_raw).len(),
        0,
        "a UDP listing has no TCP rows: every wrong-family row is rejected"
    );
}
