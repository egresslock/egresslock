//! The shared Podman advisory table (`PODMAN_ADVISORY_TABLE`,
//! `podman_version_number` / `podman_version_compare` /
//! `podman_advisory_ids` parity, `egresslock:12246-12304`, EGL-415,
//! EGL-564, EGL-687 D1).
//!
//! The `doctor` verb (`egresslock doctor`) and the Chunk 1.7
//! `egresslock-setup doctor` both render this table: one definition so
//! the advisory ids and ranges can never drift between binaries.
//!
//! Advisory only: distro backports make the ranges a heuristic, never
//! a fail-closed verdict, and an unparseable version is silent. The
//! ranges live here (and in `docs/reference/threat-model.md`); the
//! operator line names the advisory, never a restatement of the range.

/// One known-vulnerable Podman advisory row.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct PodmanAdvisory {
    /// The advisory id (`CVE-…`).
    pub id: &'static str,
    /// Inclusive dotted-version ranges (`lo`, `hi`); both bounds are
    /// inclusive and the `hi` may be a sentinel (`6.1.99` = any
    /// `6.1.x`, fixed in `6.2.0`).
    pub ranges: &'static [(&'static str, &'static str)],
}

/// The two shipped advisories, in emission order
/// (`PODMAN_ADVISORY_TABLE`, `egresslock:12262-12265`).
pub const PODMAN_ADVISORY_TABLE: [PodmanAdvisory; 2] = [
    PodmanAdvisory {
        id: "CVE-2026-94603",
        ranges: &[("4.4.0", "5.8.7"), ("6.0.0", "6.1.2")],
    },
    PodmanAdvisory {
        id: "CVE-2026-111361",
        // `0.0.0` is the truthful low bound (the advisory has no
        // Podman lower bound); `6.1.99` is the "any 6.1.x" sentinel.
        ranges: &[("0.0.0", "5.8.9"), ("6.0.0", "6.1.99")],
    },
];

/// Parse the first `major.minor.patch` run in a version line
/// (`podman_version_number`, `egresslock:12249-12253`).
///
/// The frozen regex is unanchored — `podman version 5.4.2` yields
/// `(5, 4, 2)` — and the surrounding text is ignored. The numeric
/// components are parsed as decimal (`10#` parity: leading zeros are
/// fine, overflow is no parse).
#[must_use]
pub fn parse_podman_semver(line: &str) -> Option<(u32, u32, u32)> {
    let bytes = line.as_bytes();
    let mut start = 0usize;
    while start < bytes.len() {
        if !bytes[start].is_ascii_digit() {
            start += 1;
            continue;
        }
        // Find the next dot, then the next dot, with digits between.
        let mut cursor = start;
        let mut parts = [0u32; 3];
        let mut ok = true;
        for (index, part) in parts.iter_mut().enumerate() {
            let digits_start = cursor;
            while cursor < bytes.len() && bytes[cursor].is_ascii_digit() {
                cursor += 1;
            }
            if cursor == digits_start {
                ok = false;
                break;
            }
            let text = &line[digits_start..cursor];
            match text.parse::<u32>() {
                Ok(value) => *part = value,
                Err(_) => {
                    ok = false;
                    break;
                }
            }
            if index < 2 {
                if cursor < bytes.len() && bytes[cursor] == b'.' {
                    cursor += 1;
                } else {
                    ok = false;
                    break;
                }
            }
        }
        if ok {
            return Some((parts[0], parts[1], parts[2]));
        }
        start += 1;
    }
    None
}

/// Compare two dotted versions numerically
/// (`podman_version_compare`, `egresslock:12267-12288`).
#[must_use]
pub fn compare_versions(a: (u32, u32, u32), b: (u32, u32, u32)) -> std::cmp::Ordering {
    a.cmp(&b)
}

/// The advisories whose inclusive ranges contain `version`, in table
/// order (`podman_advisory_ids`, `egresslock:12290-12313`).
#[must_use]
pub fn matching_podman_advisories(version: (u32, u32, u32)) -> Vec<&'static str> {
    let mut matches = Vec::new();
    for advisory in &PODMAN_ADVISORY_TABLE {
        for (lo, hi) in advisory.ranges {
            let (Some(lo), Some(hi)) = (parse_podman_semver(lo), parse_podman_semver(hi)) else {
                continue;
            };
            if version >= lo && version <= hi {
                matches.push(advisory.id);
                break;
            }
        }
    }
    matches
}

/// Render the rc-neutral `podman_cve:` advisory line(s) for a
/// `podman --version` capture (`egresslock:12330-12338`). At most one
/// line per matching advisory; unparseable output is silent.
#[must_use]
pub fn podman_advisory_lines(version_line: &str) -> Vec<String> {
    let Some(version) = parse_podman_semver(version_line) else {
        return Vec::new();
    };
    let rendered = format!("{}.{}.{}", version.0, version.1, version.2);
    matching_podman_advisories(version)
        .into_iter()
        .map(|id| {
            format!(
                "podman_cve: Podman {rendered} is in a known-vulnerable range for {id} — \
                 prefer a fixed release or the distribution's backport; advisory only"
            )
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cmp::Ordering;

    #[test]
    fn semver_parse_is_the_unachored_first_match() {
        assert_eq!(parse_podman_semver("podman version 5.4.2"), Some((5, 4, 2)));
        assert_eq!(
            parse_podman_semver("podman version 5.4.2\nbuilt 1.2.3"),
            Some((5, 4, 2))
        );
        // Leading zeros are decimal, never octal.
        assert_eq!(parse_podman_semver("v05.04.02"), Some((5, 4, 2)));
        // A two-component prefix is not a match.
        assert_eq!(parse_podman_semver("podman 5.4"), None);
        assert_eq!(parse_podman_semver("podman 5"), None);
        assert_eq!(parse_podman_semver(""), None);
        assert_eq!(parse_podman_semver("podman version dev"), None);
        // A huge component is no parse (never a wrapped number).
        assert_eq!(parse_podman_semver("1.2.99999999999999999999"), None);
    }

    #[test]
    fn version_compare_is_numeric_per_component() {
        assert_eq!(compare_versions((4, 3, 9), (4, 4, 0)), Ordering::Less);
        assert_eq!(compare_versions((5, 8, 7), (5, 8, 7)), Ordering::Equal);
        assert_eq!(compare_versions((6, 0, 0), (5, 99, 99)), Ordering::Greater);
    }

    #[test]
    fn advisory_boundaries_are_inclusive() {
        // CVE-2026-94603: 4.4.0..=5.8.7, 6.0.0..=6.1.2;
        // CVE-2026-111361: 0.0.0..=5.8.9, 6.0.0..=6.1.99.
        for (version, expected) in [
            ((4, 3, 9), vec!["CVE-2026-111361"]),
            ((4, 4, 0), vec!["CVE-2026-94603", "CVE-2026-111361"]),
            ((5, 8, 7), vec!["CVE-2026-94603", "CVE-2026-111361"]),
            ((5, 8, 8), vec!["CVE-2026-111361"]),
            ((5, 8, 9), vec!["CVE-2026-111361"]),
            ((5, 8, 10), vec![]),
            ((6, 0, 0), vec!["CVE-2026-94603", "CVE-2026-111361"]),
            ((6, 1, 2), vec!["CVE-2026-94603", "CVE-2026-111361"]),
            ((6, 1, 3), vec!["CVE-2026-111361"]),
            ((6, 1, 99), vec!["CVE-2026-111361"]),
            ((6, 2, 0), vec![]),
        ] {
            assert_eq!(
                matching_podman_advisories(version),
                expected,
                "version {version:?}"
            );
        }
    }

    #[test]
    fn advisory_lines_name_the_id_and_never_the_range() {
        assert_eq!(
            podman_advisory_lines("podman version 5.4.2"),
            vec![
                "podman_cve: Podman 5.4.2 is in a known-vulnerable range for CVE-2026-94603 — \
                 prefer a fixed release or the distribution's backport; advisory only"
                    .to_owned(),
                "podman_cve: Podman 5.4.2 is in a known-vulnerable range for CVE-2026-111361 — \
                 prefer a fixed release or the distribution's backport; advisory only"
                    .to_owned(),
            ]
        );
        // Fixed versions and unparseable output stay silent.
        assert!(podman_advisory_lines("podman version 6.2.0").is_empty());
        assert!(podman_advisory_lines("podman version dev").is_empty());
    }
}
