//! The `EGRESSLOCK_*` startup environment census (EGL-405) and the
//! test-mode gate warning (EGL-491).
//!
//! Presence-based, stderr-only, and value-blind: an empty value counts
//! as set (like EGL-385), names are emitted `LC_ALL=C` sorted and
//! deduplicated, and **values are never read or echoed**. Known names
//! are silent; a retired name warns with EGL-385's line; a deprecated
//! name warns that it is still read; any other `EGRESSLOCK_*` name is
//! unknown. The census list is the full-tree list from the frozen Bash
//! engine (`egresslock:12994-13032`) — engine knobs, wrapper vars,
//! setup/kit hooks, and battery/VM-harness/build channels — so the
//! kit's own plumbing never warns.
//!
//! EGL-491: `EGRESSLOCK_KIT_ALLOW_NON_ROOT` gates every test-harness
//! override; the gate is the exact `== "1"` predicate, so any other
//! set value (empty included) leaves test mode off and the hooks inert
//! — warn once, presence-based, never echoing the value.

use std::collections::BTreeSet;
use std::fmt;

/// The known-name census — the exact frozen Bash list
/// (`egresslock:12994-13035`): 42 names, one per line, in Bash array
/// order. (The ticket prose says "43-var"; the normative Bash source
/// it cites has 42 — this list is the bug-for-bug contract.)
pub const KNOWN_EGRESSLOCK_ENV: [&str; 42] = [
    "EGRESSLOCK_ALLOW_ROOT",
    "EGRESSLOCK_ANCHOR_IMAGE",
    "EGRESSLOCK_DENIED_MAX_BYTES",
    "EGRESSLOCK_GW_CLEANUP_GRACE",
    "EGRESSLOCK_GW_IMAGE",
    "EGRESSLOCK_GW_LOG_MAX_BYTES",
    "EGRESSLOCK_KIT_ALLOW_NON_ROOT",
    "EGRESSLOCK_LOCK_WAIT",
    "EGRESSLOCK_SHARE",
    "EGRESSLOCK_SKIP_NETNS_PROBE",
    "EGRESSLOCK_USERNS_SYSCTL",
    "EGRESSLOCK_ACCOUNT_HOME",
    "EGRESSLOCK_APPARMOR_D",
    "EGRESSLOCK_APPARMOR_MODULE_DIR",
    "EGRESSLOCK_APPARMOR_PROFILES",
    "EGRESSLOCK_DEB_KEEP_STAGE",
    "EGRESSLOCK_DEB_LIBDIR",
    "EGRESSLOCK_DEB_OUT",
    "EGRESSLOCK_DEB_UNIT_DIR",
    "EGRESSLOCK_DEFAULT_UNIT_DIR",
    "EGRESSLOCK_DIR",
    "EGRESSLOCK_ETC_UNIT_DIR",
    "EGRESSLOCK_HARNESS_TIMEOUT",
    "EGRESSLOCK_MARKER_FILE",
    "EGRESSLOCK_MOCK_DNS",
    "EGRESSLOCK_PATH_BINDIR",
    "EGRESSLOCK_PATH_SBINDIR",
    "EGRESSLOCK_PROFILE",
    "EGRESSLOCK_PROFILES",
    "EGRESSLOCK_SYSTEMCTL",
    "EGRESSLOCK_TARBALL_OUT",
    "EGRESSLOCK_TCG_BUDGET_MULT",
    "EGRESSLOCK_TEST_BATTERY_RESULT",
    "EGRESSLOCK_TEST_NFT_ISOLATION",
    "EGRESSLOCK_TEST_SECTIONS",
    "EGRESSLOCK_TEST_SHARDED",
    "EGRESSLOCK_TEST_SHARD_PROGRESS",
    "EGRESSLOCK_TEST_SHARD_RESULT",
    "EGRESSLOCK_TEST_TRACK",
    "EGRESSLOCK_UB_BIN",
    "EGRESSLOCK_UNIT_DIR",
    "EGRESSLOCK_UNIT_SRC",
];

/// Retired names — set but never read (EGL-385: `EGRESSLOCK_CONF` and
/// the legacy prefix alias).
pub const RETIRED_EGRESSLOCK_ENV: [&str; 2] = ["EGRESSLOCK_CONF", "EGRESSLOCK_LEGACY_PREFIX"];

/// Deprecated names — empty on purpose: no deprecated `EGRESSLOCK_*`
/// name has shipped yet.
pub const DEPRECATED_EGRESSLOCK_ENV: [&str; 0] = [];

/// The environment prefix the census scans.
pub const EGRESSLOCK_ENV_PREFIX: &str = "EGRESSLOCK_";

/// The test-mode gate variable (EGL-491).
pub const KIT_ALLOW_NON_ROOT: &str = "EGRESSLOCK_KIT_ALLOW_NON_ROOT";

/// One startup environment warning, rendered exactly as the Bash
/// engine renders it (stderr only; rc, stdout, and dispatch unchanged).
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Debug)]
pub enum EnvWarning {
    /// A retired variable is set but no longer read.
    Retired(String),
    /// A deprecated variable is set and still read.
    Deprecated(String),
    /// An unrecognized `EGRESSLOCK_*` variable is set.
    Unknown(String),
    /// `EGRESSLOCK_KIT_ALLOW_NON_ROOT` is set but is not the exact
    /// value `1`, so test mode is off (EGL-491).
    KitAllowNonRootNotOne,
}

impl fmt::Display for EnvWarning {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Retired(name) => write!(f, "Warning: {name} is retired and is no longer read."),
            Self::Deprecated(name) => {
                write!(f, "Warning: {name} is deprecated but is still read.")
            }
            Self::Unknown(name) => write!(
                f,
                "Warning: {name} is not a recognized EGRESSLOCK_ variable; it is not read. Check the spelling, or unset it if it is a leftover."
            ),
            Self::KitAllowNonRootNotOne => write!(
                f,
                "Warning: EGRESSLOCK_KIT_ALLOW_NON_ROOT is set but is not the exact value 1, so test mode is off; test-harness overrides are ignored."
            ),
        }
    }
}

/// Scan `EGRESSLOCK_*` variables and produce the startup warnings.
///
/// `vars` is any iterable of `(name, value)` pairs — the process
/// environment in the engine, fixtures in tests. Values are used only
/// for the EGL-491 `== "1"` gate and are never rendered. The census
/// warnings come out `LC_ALL=C` sorted (byte order) and deduplicated;
/// the EGL-491 warning, if any, is last — the Bash emission order.
#[must_use]
pub fn scan_egresslock_env<I, K, V>(vars: I) -> Vec<EnvWarning>
where
    I: IntoIterator<Item = (K, V)>,
    K: AsRef<str>,
    V: AsRef<str>,
{
    let mut prefixed: BTreeSet<String> = BTreeSet::new();
    let mut kit_value: Option<String> = None;
    for (name, value) in vars {
        let name = name.as_ref();
        if !name.starts_with(EGRESSLOCK_ENV_PREFIX) {
            continue;
        }
        prefixed.insert(name.to_owned());
        if name == KIT_ALLOW_NON_ROOT {
            // The only value the scan ever consults (EGL-491).
            kit_value = Some(value.as_ref().to_owned());
        }
    }
    let mut out = Vec::new();
    for name in &prefixed {
        // BTreeSet iteration is byte order — the LC_ALL=C sort.
        if KNOWN_EGRESSLOCK_ENV.contains(&name.as_str()) {
            // Known names are silent.
            continue;
        }
        if RETIRED_EGRESSLOCK_ENV.contains(&name.as_str()) {
            out.push(EnvWarning::Retired(name.clone()));
            continue;
        }
        if DEPRECATED_EGRESSLOCK_ENV.contains(&name.as_str()) {
            out.push(EnvWarning::Deprecated(name.clone()));
            continue;
        }
        out.push(EnvWarning::Unknown(name.clone()));
    }
    // EGL-491: exact `== "1"` gate; empty or any other set value warns.
    if let Some(value) = kit_value {
        if value != "1" {
            out.push(EnvWarning::KitAllowNonRootNotOne);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::Path;

    fn pairs(vars: &[(&str, &str)]) -> Vec<(String, String)> {
        vars.iter()
            .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
            .collect()
    }

    /// Parse one `name=( … )` Bash array block out of the frozen
    /// engine script: the entries between the `name=(` line and its
    /// closing paren, one name per line, `#` comments stripped — the
    /// same explicit block the `tests/test-engine.sh` D8 drift guard
    /// reads (`egresslock:12994-13046`).
    fn parse_bash_env_array(text: &str, name: &str) -> Vec<String> {
        let opener = format!("{name}=(");
        let mut out = Vec::new();
        let mut inside = false;
        for line in text.lines() {
            let trimmed = line.trim();
            if !inside {
                if trimmed == opener {
                    inside = true;
                }
                continue;
            }
            if trimmed == ")" {
                break;
            }
            let entry = trimmed.split('#').next().unwrap_or("").trim();
            if !entry.is_empty() {
                out.push(entry.to_owned());
            }
        }
        out
    }

    /// EGL-671 F1 (closed by EGL-674 D5) / EGL-704 D1: the census is
    /// asserted standalone — 42 known names, 2 retired, 0 deprecated,
    /// every entry a unique `EGRESSLOCK_`-prefixed identifier, and the
    /// three lists disjoint. The frozen root `egresslock` Bash is gone
    /// from `HEAD` (and from the tag-less public snapshot), so the
    /// cross-check is opt-in: when `EGRESSLOCK_BASH_ORACLE_DIR` points
    /// at an extracted `v0.13.0-bash-final` tree, the same arrays are
    /// also pinned name-for-name (and in Bash array order) against the
    /// oracle. Mutating one character of any entry on either side turns
    /// this test red.
    #[test]
    fn known_census_is_well_formed_and_optionally_matches_the_frozen_bash_arrays() {
        assert_eq!(KNOWN_EGRESSLOCK_ENV.len(), 42);
        assert_eq!(RETIRED_EGRESSLOCK_ENV.len(), 2);
        assert!(
            DEPRECATED_EGRESSLOCK_ENV.is_empty(),
            "no deprecated EGRESSLOCK_* name has shipped"
        );
        let mut seen = std::collections::BTreeSet::new();
        for name in KNOWN_EGRESSLOCK_ENV
            .iter()
            .chain(RETIRED_EGRESSLOCK_ENV.iter())
            .chain(DEPRECATED_EGRESSLOCK_ENV.iter())
        {
            assert!(
                name.starts_with(EGRESSLOCK_ENV_PREFIX) && name.len() > EGRESSLOCK_ENV_PREFIX.len(),
                "census entry {name:?} is not a prefixed EGRESSLOCK_ name"
            );
            assert!(
                name.bytes()
                    .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_'),
                "census entry {name:?} is not an uppercase identifier"
            );
            assert!(seen.insert(*name), "duplicate census entry {name:?}");
        }

        let Some(dir) = std::env::var_os("EGRESSLOCK_BASH_ORACLE_DIR") else {
            return;
        };
        let bash = Path::new(&dir).join("egresslock");
        let text = std::fs::read_to_string(&bash).unwrap_or_else(|e| {
            panic!(
                "EGRESSLOCK_BASH_ORACLE_DIR is set but the frozen Bash engine at '{}' \
                 cannot be read: {e}",
                bash.display()
            )
        });
        let known = parse_bash_env_array(&text, "egresslock_known_env");
        let retired = parse_bash_env_array(&text, "egresslock_retired_env");
        let deprecated = parse_bash_env_array(&text, "egresslock_deprecated_env");

        assert_eq!(
            KNOWN_EGRESSLOCK_ENV.as_slice(),
            known.as_slice(),
            "KNOWN_EGRESSLOCK_ENV diverges from the frozen egresslock_known_env array"
        );
        assert_eq!(
            RETIRED_EGRESSLOCK_ENV.as_slice(),
            retired.as_slice(),
            "RETIRED_EGRESSLOCK_ENV diverges from the frozen egresslock_retired_env array"
        );
        assert!(
            deprecated.is_empty(),
            "egresslock_deprecated_env must be empty while no deprecated name has shipped"
        );
        assert_eq!(
            DEPRECATED_EGRESSLOCK_ENV.len(),
            deprecated.len(),
            "the deprecated census length must stay pinned at 0/empty"
        );
    }

    /// Every `.rs` file under `dir`, recursively (the crates live at
    /// `<repo>/crates/<crate>/src/...`).
    fn rust_sources(dir: &Path, out: &mut Vec<std::path::PathBuf>) {
        let Ok(entries) = std::fs::read_dir(dir) else {
            return;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            if path.is_dir() {
                rust_sources(&path, out);
            } else if path.extension().is_some_and(|ext| ext == "rs") {
                out.push(path);
            }
        }
    }

    /// The production sources the two census self-scans read, with
    /// their text: the `crates/**` walk minus `tests/` path components
    /// (integration harnesses) and minus files loaded by an out-of-line
    /// `#[cfg(test)] mod name;` declaration (EGL-722 D2).
    fn production_sources() -> Vec<(std::path::PathBuf, String)> {
        let crates = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../..")
            .join("crates");
        let mut paths = Vec::new();
        rust_sources(&crates, &mut paths);
        let mut sources = Vec::new();
        for path in paths {
            if path
                .components()
                .any(|component| component.as_os_str() == "tests")
            {
                continue;
            }
            let text = std::fs::read_to_string(&path).unwrap_or_else(|e| {
                panic!(
                    "cannot read '{}' for the census source scan: {e}",
                    path.display()
                )
            });
            sources.push((path, text));
        }
        let mut test_only = std::collections::BTreeSet::new();
        for (path, text) in &sources {
            test_only.extend(out_of_line_test_modules(path, text));
        }
        sources.retain(|(path, _)| !test_only.contains(path));
        assert!(
            sources.len() > 20,
            "the source scan found only {} production Rust files under '{}' — the walk is broken",
            sources.len(),
            crates.display()
        );
        sources
    }

    /// The files an out-of-line `#[cfg(test)] mod name;` declaration in
    /// `text` loads, resolved like rustc: `name.rs` beside `lib.rs`,
    /// `main.rs`, or `mod.rs`, and under the stem's directory beside
    /// any other module file.
    fn out_of_line_test_modules(path: &Path, text: &str) -> Vec<std::path::PathBuf> {
        let mut out = Vec::new();
        let mut pending_cfg_test = false;
        for line in text.lines() {
            let trimmed = line.trim_start();
            // A commented-out declaration is not a declaration.
            if trimmed.starts_with("//") {
                continue;
            }
            if trimmed.starts_with("#[cfg(test)]") {
                pending_cfg_test = true;
                continue;
            }
            if !pending_cfg_test {
                continue;
            }
            pending_cfg_test = false;
            let Some(name) = trimmed
                .strip_prefix("mod ")
                .and_then(|rest| rest.strip_suffix(';'))
                .map(str::trim)
            else {
                continue;
            };
            if name.is_empty() || !name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_') {
                continue;
            }
            let Some(dir) = path.parent() else {
                continue;
            };
            let stem = path
                .file_stem()
                .and_then(|stem| stem.to_str())
                .unwrap_or("");
            let mut bases = vec![dir.to_path_buf()];
            if !matches!(stem, "lib" | "main" | "mod") {
                bases.push(dir.join(stem));
            }
            for base in bases {
                out.push(base.join(format!("{name}.rs")));
                out.push(base.join(name).join("mod.rs"));
            }
        }
        out
    }

    /// Feed every production line of `text` to `visit` with its 0-based
    /// line number. Test-only code stays out: an inline
    /// `#[cfg(test)] mod ... { }` body is skipped whole — the scan
    /// resumes after its column-0 closing brace, so production items
    /// that follow an inline test module still count — and a whole-line
    /// `//` comment is prose, not a lookup or a literal.
    fn for_each_production_line(text: &str, mut visit: impl FnMut(usize, &str)) {
        let mut pending_cfg_test = false;
        let mut in_test_module = false;
        for (lineno, line) in text.lines().enumerate() {
            let trimmed = line.trim_start();
            if in_test_module {
                if line == "}" {
                    in_test_module = false;
                }
                continue;
            }
            if trimmed.starts_with("#[cfg(test)]") {
                pending_cfg_test = true;
                continue;
            }
            if pending_cfg_test {
                pending_cfg_test = false;
                if trimmed.starts_with("mod ") && trimmed.ends_with('{') {
                    in_test_module = true;
                    continue;
                }
            }
            if trimmed.starts_with("//") {
                continue;
            }
            visit(lineno, line);
        }
    }

    /// EGL-694 D1 pin: every `EGRESSLOCK_*` name the engine looks up in
    /// the process environment is a name the startup census declares.
    ///
    /// The shape this prevents: a Rust-only
    /// `EGRESSLOCK_NETNS_PROBE_TIMEOUT` lookup that the 42-name
    /// `KNOWN_EGRESSLOCK_ENV` does not contain, so the binary warns
    /// "it is not read" and then reads it. Only literal arguments of
    /// the lookup seams are scanned (`.lookup(`, `var_os(`,
    /// `env_lookup(`); warning fixtures that deliberately name an
    /// unknown variable are not lookups and stay allowed. Identifier
    /// arguments — a `const`, a parameter, a helper call — are EGL-722's
    /// concern: its declaredness pin audits every `EGRESSLOCK_*`
    /// spelling, so a name a seam reads through a binding is caught at
    /// the binding's declaration. Test-only code is out of scope:
    /// `tests/` files, inline `#[cfg(test)]` modules, and out-of-line
    /// `#[cfg(test)] mod name;` files. Harness switches such as
    /// `EGRESSLOCK_BASH_ORACLE_DIR` never reach an engine process.
    #[test]
    fn every_egresslock_lookup_literal_is_in_the_census() {
        let markers = [".lookup(\"", "var_os(\"", "env_lookup(\""];
        let mut offenders = Vec::new();
        for (path, text) in production_sources() {
            for_each_production_line(&text, |lineno, line| {
                for marker in markers {
                    for (pos, _) in line.match_indices(marker) {
                        let rest = &line[pos + marker.len()..];
                        let name = rest.split('"').next().unwrap_or("");
                        if !name.starts_with(EGRESSLOCK_ENV_PREFIX) || name == EGRESSLOCK_ENV_PREFIX
                        {
                            continue;
                        }
                        if !KNOWN_EGRESSLOCK_ENV.contains(&name) {
                            offenders.push(format!(
                                "{}:{}: {name} is looked up but absent from KNOWN_EGRESSLOCK_ENV",
                                path.display(),
                                lineno + 1
                            ));
                        }
                    }
                }
            });
        }
        assert!(
            offenders.is_empty(),
            "an EGRESSLOCK_* lookup outside the census would warn 'it is not read' while \
             reading it:\n{}",
            offenders.join("\n")
        );
    }

    /// The leading `[A-Za-z0-9_]` run of `s` — the census token of a
    /// source spelling such as `EGRESSLOCK_FOO=1` or `EGRESSLOCK_FOO is`.
    fn leading_name_token(s: &str) -> &str {
        let end = s
            .find(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
            .unwrap_or(s.len());
        &s[..end]
    }

    /// EGL-722 D1 pin: every `EGRESSLOCK_*` spelling in production
    /// source is a declared census name, so a name read through an
    /// identifier cannot slip past the seam pin.
    ///
    /// The seam pin above sees only literal seam arguments; a name
    /// reached as `env_lookup(KIT_ALLOW_NON_ROOT)` — the `const` at
    /// `env.rs:83` — or carried by a helper call is invisible to it.
    /// A name that is read must be spelled somewhere: at the read site
    /// or at the declaration of the binding that feeds it. So this pin
    /// audits every string literal starting `EGRESSLOCK_`: its leading
    /// `[A-Za-z0-9_]` token must be in `KNOWN_EGRESSLOCK_ENV`,
    /// `RETIRED_EGRESSLOCK_ENV`, or `DEPRECATED_EGRESSLOCK_ENV`; the
    /// bare prefix (`EGRESSLOCK_ENV_PREFIX`) is the one skip. Matching
    /// the leading token rather than the whole literal keeps
    /// name-embedded spellings green — the test-mode prefix
    /// `"EGRESSLOCK_KIT_ALLOW_NON_ROOT=1"` and diagnostics that open
    /// with the name. Runtime-composed names (`format!`/`concat!`) and
    /// a const-fed read of a retired name sit outside both pins; the
    /// literal-hit floor below keeps a broken matcher from passing
    /// vacuously.
    #[test]
    fn every_egresslock_literal_in_the_source_is_declared() {
        let mut hits = 0usize;
        let mut offenders = Vec::new();
        for (path, text) in production_sources() {
            for_each_production_line(&text, |lineno, line| {
                for (pos, _) in line.match_indices("\"EGRESSLOCK_") {
                    let token = leading_name_token(&line[pos + 1..]);
                    hits += 1;
                    if token == EGRESSLOCK_ENV_PREFIX {
                        continue;
                    }
                    if KNOWN_EGRESSLOCK_ENV.contains(&token)
                        || RETIRED_EGRESSLOCK_ENV.contains(&token)
                        || DEPRECATED_EGRESSLOCK_ENV.contains(&token)
                    {
                        continue;
                    }
                    offenders.push(format!(
                        "{}:{}: {token} is spelled in production source but is not a declared \
                         census name",
                        path.display(),
                        lineno + 1
                    ));
                }
            });
        }
        assert!(
            hits > 50,
            "the source scan found only {hits} EGRESSLOCK_* literals — the matcher is broken"
        );
        assert!(
            offenders.is_empty(),
            "an EGRESSLOCK_* spelling outside the census would warn 'it is not read' while \
             being read:\n{}",
            offenders.join("\n")
        );
    }

    /// EGL-702 R3: the public snapshot's Gate 3 (`snapshot-public.sh`
    /// `fleet_grep`) scans the staged tree for fleet facts. Keep the
    /// Rust workspace clean *before* the 1.8c snapshot by running the
    /// same predicate over `crates/`, `Cargo.toml`, `Cargo.lock`, and
    /// `.cargo/` in-process.
    ///
    /// The needles are assembled at runtime (like `fleet_grep`'s own
    /// parts-split) so this test's source cannot match itself.
    #[test]
    fn workspace_carries_no_fleet_facts() {
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
        let needles = [
            ["coding-", "agent"].concat(),
            ["home.", "arpa"].concat(),
            ["192.", "168."].concat(),
            ["onyx", "org"].concat(),
            ["ni", "tro"].concat(),
            ["haz", "mat"].concat(),
        ];
        let mut files = Vec::new();
        for entry in ["Cargo.toml", "Cargo.lock"] {
            files.push(root.join(entry));
        }
        collect_files(&root.join("crates"), &mut files);
        collect_files(&root.join(".cargo"), &mut files);
        assert!(
            files.len() > 20,
            "the fleet-fact scan found only {} files under '{}' — the walk is broken",
            files.len(),
            root.display()
        );
        let mut offenders = Vec::new();
        for path in &files {
            let Ok(bytes) = std::fs::read(path) else {
                continue;
            };
            let text = String::from_utf8_lossy(&bytes).to_lowercase();
            for needle in &needles {
                if text.contains(needle) {
                    offenders.push(format!("{}: contains a fleet fact", path.display()));
                    break;
                }
            }
            if let Some(hit) = rfc1918_172(&text) {
                offenders.push(format!("{}: contains {hit}", path.display()));
            }
        }
        assert!(
            offenders.is_empty(),
            "the public snapshot's fleet_grep would fail on this workspace:\n{}",
            offenders.join("\n")
        );
    }

    fn collect_files(dir: &Path, out: &mut Vec<std::path::PathBuf>) {
        let Ok(entries) = std::fs::read_dir(dir) else {
            return;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            if path.is_dir() {
                collect_files(&path, out);
            } else {
                out.push(path);
            }
        }
    }

    /// The `172.(1[6-9]|2[0-9]|3[01])\.` arm of `fleet_grep`.
    fn rfc1918_172(lower: &str) -> Option<String> {
        let bytes = lower.as_bytes();
        for (idx, _) in lower.match_indices("172.") {
            let rest = &bytes[idx + 4..];
            if rest.len() >= 3
                && rest[0].is_ascii_digit()
                && rest[1].is_ascii_digit()
                && rest[2] == b'.'
            {
                let octet = u32::from(rest[0] - b'0') * 10 + u32::from(rest[1] - b'0');
                if (16..=31).contains(&octet) {
                    return Some(format!("172.{octet}."));
                }
            }
        }
        None
    }

    #[test]
    fn known_census_is_silent_for_every_name() {
        // The gate var is a known name, but the EGL-491 gate is
        // separate from the census: pin it to its exact-1 value so
        // the census silence is what this test measures.
        let vars: Vec<(String, String)> = KNOWN_EGRESSLOCK_ENV
            .iter()
            .map(|n| {
                let value = if *n == KIT_ALLOW_NON_ROOT { "1" } else { "x" };
                ((*n).to_owned(), value.to_owned())
            })
            .collect();
        // The frozen Bash array's length (the ticket prose says 43;
        // the normative Bash source carries 42).
        assert_eq!(KNOWN_EGRESSLOCK_ENV.len(), 42);
        assert!(scan_egresslock_env(vars).is_empty());
    }

    #[test]
    fn retired_and_unknown_warn_with_exact_lines() {
        let warnings = scan_egresslock_env(pairs(&[
            ("EGRESSLOCK_CONF", ""),
            ("EGRESSLOCK_LEGACY_PREFIX", ""),
            ("EGRESSLOCK_NOPE", "value-that-must-not-appear"),
            ("PATH", "/bin"),
            ("OTHER", "x"),
        ]));
        assert_eq!(
            warnings,
            vec![
                EnvWarning::Retired("EGRESSLOCK_CONF".to_owned()),
                EnvWarning::Retired("EGRESSLOCK_LEGACY_PREFIX".to_owned()),
                EnvWarning::Unknown("EGRESSLOCK_NOPE".to_owned()),
            ]
        );
        assert_eq!(
            warnings[0].to_string(),
            "Warning: EGRESSLOCK_CONF is retired and is no longer read."
        );
        assert_eq!(
            warnings[2].to_string(),
            "Warning: EGRESSLOCK_NOPE is not a recognized EGRESSLOCK_ variable; it is not read. Check the spelling, or unset it if it is a leftover."
        );
    }

    #[test]
    fn census_is_sorted_and_deduplicated_and_blind_to_values() {
        let warnings = scan_egresslock_env(pairs(&[
            ("EGRESSLOCK_ZZZ", "secret"),
            ("EGRESSLOCK_CONF", "secret"),
            ("EGRESSLOCK_AAA", "secret"),
            ("EGRESSLOCK_AAA", "duplicate"),
        ]));
        // Byte order is per NAME (the Bash `LC_ALL=C sort -u` over
        // `compgen -e`): the warning kinds interleave, they are not
        // grouped (egresslock:13098).
        assert_eq!(
            warnings,
            vec![
                EnvWarning::Unknown("EGRESSLOCK_AAA".to_owned()),
                EnvWarning::Retired("EGRESSLOCK_CONF".to_owned()),
                EnvWarning::Unknown("EGRESSLOCK_ZZZ".to_owned()),
            ]
        );
        for w in &warnings {
            let text = w.to_string();
            assert!(!text.contains("secret"), "value leaked: {text}");
        }
    }

    #[test]
    fn kit_allow_non_root_gate_is_exact_one() {
        // Exact 1: silent, even alongside warnings.
        assert!(scan_egresslock_env(pairs(&[(KIT_ALLOW_NON_ROOT, "1")])).is_empty());
        // Set but not 1 — including empty — warns.
        for value in ["0", "", "yes", "01", " 1"] {
            let warnings = scan_egresslock_env(pairs(&[(KIT_ALLOW_NON_ROOT, value)]));
            assert_eq!(
                warnings,
                vec![EnvWarning::KitAllowNonRootNotOne],
                "value {value:?}"
            );
        }
        // The value is never echoed. (The fixed warning text happens
        // to contain " 1" after "value", so the canary is a token that
        // appears nowhere in the line.)
        let warnings = scan_egresslock_env(pairs(&[(KIT_ALLOW_NON_ROOT, "S3CRET-CANARY")]));
        assert_eq!(warnings, vec![EnvWarning::KitAllowNonRootNotOne]);
        assert!(!warnings[0].to_string().contains("S3CRET-CANARY"));
        // Unset: no warning.
        assert!(scan_egresslock_env(pairs(&[])).is_empty());
        // Emission order: census warnings first, EGL-491 last.
        let warnings = scan_egresslock_env(pairs(&[
            (KIT_ALLOW_NON_ROOT, "0"),
            ("EGRESSLOCK_MYSTERY", "1"),
        ]));
        assert_eq!(warnings.len(), 2);
        assert!(matches!(warnings[0], EnvWarning::Unknown(_)));
        assert_eq!(warnings[1], EnvWarning::KitAllowNonRootNotOne);
    }
}
