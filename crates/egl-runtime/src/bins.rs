//! `nft` / `conntrack` binary resolution (`nft_bin` / `conntrack_bin`
//! parity, `egresslock:1358-1434`, EGL-679 P1/D1).
//!
//! Bash-parity sources (frozen at `v0.13.0`):
//! - `NFT_BIN` / `CONNTRACK_BIN` override: a value that starts with `-`
//!   would read as a flag in `podman unshare … "<bin>"`, so it is
//!   refused fail-closed (ARC-59-D1); the value must be an executable
//!   file. An EMPTY value stays unset (the default resolution runs).
//! - Otherwise `command -v nft|conntrack` walks `PATH` for an
//!   executable file, else the `/usr/sbin/<tool>` fallback (often
//!   missing from a non-root `PATH`).
//! - EGL-378-D6: the resolved binary is the command word of the
//!   netns spawn, which execs from `/` — a RELATIVE path (a relative
//!   `NFT_BIN`/`CONNTRACK_BIN` or a relative `PATH` entry) keeps its
//!   invocation-directory meaning by absolutizing against the CALLER's
//!   cwd, before any backend `chdir("/")`s.
//!
//! Tightenings (fail-closed, none reachable with Bash-legal inputs):
//! the executable check requires a REGULAR file with an execute mode
//! bit (`command -v` also admits directory-shaped hits), and no
//! resolution step ever returns a relative path.

use std::ffi::{OsStr, OsString};
use std::fmt;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

/// The kit's two netns tools (`nft_bin` / `conntrack_bin` parity).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum NetnsTool {
    /// `nft` — the firewall installer/reader (`NFT_BIN`).
    Nft,
    /// `conntrack` — the ctnetlink seam (`CONNTRACK_BIN`, EGL-139-D2).
    Conntrack,
}

impl NetnsTool {
    /// The override environment variable (`NFT_BIN` / `CONNTRACK_BIN`).
    #[must_use]
    pub const fn env_var(self) -> &'static str {
        match self {
            Self::Nft => "NFT_BIN",
            Self::Conntrack => "CONNTRACK_BIN",
        }
    }

    /// The bare program name searched on `PATH`.
    #[must_use]
    pub const fn program(self) -> &'static str {
        match self {
            Self::Nft => "nft",
            Self::Conntrack => "conntrack",
        }
    }

    /// The `command -v`-miss fallback location (`/usr/sbin` is often
    /// missing from a non-root `PATH`).
    #[must_use]
    pub fn sbin_fallback(self) -> PathBuf {
        PathBuf::from("/usr/sbin").join(self.program())
    }

    /// The install hint the frozen `die` lines carry.
    #[must_use]
    pub const fn install_hint(self) -> &'static str {
        match self {
            Self::Nft => "nftables not found; install it: sudo apt install nftables",
            Self::Conntrack => "conntrack not found; install it: sudo apt install conntrack",
        }
    }
}

/// Binary-resolution failure (every class is fail-closed `rc 1`).
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum ToolResolveError {
    /// The override value starts with `-` — it would read as a flag in
    /// the netns spawn argv (ARC-59-D1).
    StartsWithDash { var: &'static str, value: String },
    /// The override value is not an executable regular file.
    NotExecutable { var: &'static str, value: String },
    /// No usable binary: the override was unset/empty, no `PATH` entry
    /// held an executable, and the `/usr/sbin` fallback is absent.
    NotFound { hint: &'static str },
}

impl fmt::Display for ToolResolveError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::StartsWithDash { var, value } => {
                write!(f, "{var} value must not start with '-' (got '{value}')")
            }
            Self::NotExecutable { var, value } => {
                write!(f, "{var}='{value}' is not executable")
            }
            Self::NotFound { hint } => f.write_str(hint),
        }
    }
}

impl std::error::Error for ToolResolveError {}

/// Resolve the netns tool's binary (`nft_bin` / `conntrack_bin`
/// parity, ARC-59-D1 + EGL-378-D6).
///
/// Order: the `NFT_BIN` / `CONNTRACK_BIN` override (non-empty values
/// only — leading-`-` and non-executable values are refused
/// fail-closed), then the first executable `nft` / `conntrack` on
/// `PATH`, then `/usr/sbin/<tool>`, then
/// [`ToolResolveError::NotFound`]. A relative result is absolutized
/// against `cwd` — the caller's recorded relative-path basis — before
/// any backend changes directory.
///
/// # Errors
/// [`ToolResolveError`] on every refusal above; the resolution is
/// fail-closed, never a degraded bare command word.
pub fn resolve_netns_tool(
    tool: NetnsTool,
    cwd: &Path,
    env_lookup: impl Fn(&str) -> Option<OsString>,
) -> Result<PathBuf, ToolResolveError> {
    resolve_impl(tool, cwd, env_lookup, &PathBuf::from("/usr/sbin"))
}

fn resolve_impl(
    tool: NetnsTool,
    cwd: &Path,
    env_lookup: impl Fn(&str) -> Option<OsString>,
    sbin_dir: &Path,
) -> Result<PathBuf, ToolResolveError> {
    let var = tool.env_var();
    // Empty == unset (the `[[ -n "${…_BIN:-}" ]]` gate).
    if let Some(value) = env_lookup(var).filter(|v| !v.is_empty()) {
        if value.as_os_str().as_bytes().first() == Some(&b'-') {
            return Err(ToolResolveError::StartsWithDash {
                var,
                value: value.to_string_lossy().into_owned(),
            });
        }
        // EGL-378: probe the value with its invocation-directory
        // meaning — `command -v` sees a relative spelling against the
        // process cwd, which IS the `cwd` the caller passes here (the
        // resolution runs before any backend `chdir("/")`s).
        let path = absolutize(PathBuf::from(&value), cwd);
        if !is_executable_file(&path) {
            return Err(ToolResolveError::NotExecutable {
                var,
                value: value.to_string_lossy().into_owned(),
            });
        }
        return Ok(path);
    }
    if let Some(path) = env_lookup("PATH").filter(|v| !v.is_empty()) {
        for dir in split_path(&value_to_string(&path)) {
            let candidate = absolutize(PathBuf::from(dir).join(tool.program()), cwd);
            if is_executable_file(&candidate) {
                return Ok(candidate);
            }
        }
    }
    let fallback = sbin_dir.join(tool.program());
    if is_executable_file(&fallback) {
        return Ok(fallback);
    }
    Err(ToolResolveError::NotFound {
        hint: tool.install_hint(),
    })
}

/// `command -v` walks the colon-separated `PATH` (an empty entry is
/// the POSIX current directory — including a trailing `:`).
pub(crate) fn split_path(path: &str) -> impl Iterator<Item = &str> {
    path.split(':')
        .map(|entry| if entry.is_empty() { "." } else { entry })
}

fn value_to_string(value: &OsString) -> String {
    value.to_string_lossy().into_owned()
}

/// A regular file with at least one execute mode bit.
#[must_use]
pub fn is_executable_file(path: &Path) -> bool {
    match std::fs::metadata(path) {
        Ok(meta) => meta.is_file() && (meta.permissions().mode() & 0o111) != 0,
        Err(_) => false,
    }
}

/// `command -v <program>` over an explicit `PATH` value: the first
/// executable regular file named `program`, with relative `PATH`
/// entries (and a relative match) absolutized against `cwd` (the
/// EGL-378 invocation-directory basis). `None` when nothing matches.
#[must_use]
pub fn which_on_path(program: &str, cwd: &Path, path: Option<&OsStr>) -> Option<PathBuf> {
    let path = path?;
    for dir in split_path(&path.to_string_lossy()) {
        let candidate = absolutize(PathBuf::from(dir).join(program), cwd);
        if is_executable_file(&candidate) {
            return Some(candidate);
        }
    }
    None
}

/// EGL-378-D6: a relative resolution keeps its invocation-directory
/// meaning by joining onto the caller's cwd (no normalization — the
/// Bash `$PWD/`-prefix parity keeps `./`-shaped spellings working).
pub(crate) fn absolutize(path: PathBuf, cwd: &Path) -> PathBuf {
    if path.is_absolute() {
        path
    } else {
        cwd.join(path)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;
    use std::fs;

    /// A unique temp dir for fixture binaries.
    fn temp_dir(tag: &str) -> PathBuf {
        let dir =
            std::env::temp_dir().join(format!("egl-bins-{tag}-{}-{}", std::process::id(), line!()));
        fs::create_dir_all(&dir).expect("temp dir");
        dir
    }

    /// Create an executable fake `<dir>/<name>` and return its path.
    fn fake_bin(dir: &Path, name: &str) -> PathBuf {
        let path = dir.join(name);
        fs::write(&path, b"#!/bin/sh\nexit 0\n").expect("write fake bin");
        make_executable(&path);
        path
    }

    fn make_executable(path: &Path) {
        let mut perms = fs::metadata(path).unwrap().permissions();
        perms.set_mode(0o755);
        fs::set_permissions(path, perms).unwrap();
    }

    fn lookup(map: &BTreeMap<String, String>, key: &str) -> Option<OsString> {
        map.get(key).map(|v| OsString::from(v.as_str()))
    }

    #[test]
    fn override_resolves_and_leading_dash_is_refused() {
        let dir = temp_dir("override");
        let nft = fake_bin(&dir, "nft");
        let cwd = Path::new("/caller/cwd");

        // A valid absolute override.
        let mut env: BTreeMap<String, String> = BTreeMap::new();
        env.insert("NFT_BIN".into(), nft.to_string_lossy().into_owned());
        let got = resolve_netns_tool(NetnsTool::Nft, cwd, |k| lookup(&env, k)).unwrap();
        assert_eq!(got, nft);

        // ARC-59-D1: a leading '-' reads as a flag in the spawn argv.
        env.insert("NFT_BIN".into(), "-evil".into());
        assert_eq!(
            resolve_netns_tool(NetnsTool::Nft, cwd, |k| lookup(&env, k)).unwrap_err(),
            ToolResolveError::StartsWithDash {
                var: "NFT_BIN",
                value: "-evil".into()
            }
        );

        // Same guards on the conntrack side.
        let mut env2: BTreeMap<String, String> = BTreeMap::new();
        env2.insert("CONNTRACK_BIN".into(), "--nope".into());
        assert_eq!(
            resolve_netns_tool(NetnsTool::Conntrack, cwd, |k| lookup(&env2, k)).unwrap_err(),
            ToolResolveError::StartsWithDash {
                var: "CONNTRACK_BIN",
                value: "--nope".into()
            }
        );
    }

    #[test]
    fn override_must_be_an_executable_file() {
        let dir = temp_dir("nonexec");
        let plain = dir.join("nft");
        fs::write(&plain, b"not executable").unwrap();
        let mut env: BTreeMap<String, String> = BTreeMap::new();
        env.insert("NFT_BIN".into(), plain.to_string_lossy().into_owned());
        assert_eq!(
            resolve_netns_tool(NetnsTool::Nft, Path::new("/"), |k| lookup(&env, k)).unwrap_err(),
            ToolResolveError::NotExecutable {
                var: "NFT_BIN",
                value: plain.to_string_lossy().into_owned()
            }
        );
        // A directory with execute bits is not a usable binary.
        let sub = dir.join("adir");
        fs::create_dir_all(&sub).unwrap();
        make_executable(&sub);
        env.insert("NFT_BIN".into(), sub.to_string_lossy().into_owned());
        assert!(matches!(
            resolve_netns_tool(NetnsTool::Nft, Path::new("/"), |k| lookup(&env, k)),
            Err(ToolResolveError::NotExecutable { .. })
        ));
    }

    #[test]
    fn empty_override_falls_through_to_path_and_sbin() {
        let dir = temp_dir("paths");
        let bin_dir = dir.join("bins");
        fs::create_dir_all(&bin_dir).unwrap();
        let nft = fake_bin(&bin_dir, "nft");
        fake_bin(&bin_dir, "conntrack");
        let sbin = dir.join("sbin");
        fs::create_dir_all(&sbin).unwrap();
        let sbin_conntrack = fake_bin(&sbin, "conntrack");

        // Empty NFT_BIN == unset (the `:-` gate), PATH wins.
        let mut env: BTreeMap<String, String> = BTreeMap::new();
        env.insert("NFT_BIN".into(), String::new());
        env.insert("PATH".into(), bin_dir.to_string_lossy().into_owned());
        let cwd = Path::new("/caller");
        let got = resolve_netns_tool(NetnsTool::Nft, cwd, |k| lookup(&env, k)).unwrap();
        assert_eq!(got, nft);

        // No PATH at all: the /usr/sbin fallback shape resolves.
        env.remove("PATH");
        env.remove("NFT_BIN");
        let got = resolve_impl(NetnsTool::Conntrack, cwd, |k| lookup(&env, k), &sbin).unwrap();
        assert_eq!(got, sbin_conntrack);
    }

    #[test]
    fn first_path_hit_wins_and_relative_paths_absolutize() {
        let dir = temp_dir("firsthit");
        let a = dir.join("a");
        let b = dir.join("b");
        fs::create_dir_all(&a).unwrap();
        fs::create_dir_all(&b).unwrap();
        let nft_a = fake_bin(&a, "nft");
        fake_bin(&b, "nft");
        let env: BTreeMap<String, String> = [(
            "PATH".to_owned(),
            format!("{}:{}", a.display(), b.display()),
        )]
        .into_iter()
        .collect();
        let got = resolve_netns_tool(NetnsTool::Nft, Path::new("/"), |k| lookup(&env, k)).unwrap();
        assert_eq!(got, nft_a);

        // EGL-378: a relative PATH entry (POSIX `.` or `./bins`)
        // resolves against the CALLER cwd, not the backend's `/`.
        let cwd = dir.join("cwd-root");
        fs::create_dir_all(&cwd).unwrap();
        // Place the fake inside cwd-relative `./bins`.
        let in_cwd = cwd.join("bins");
        fs::create_dir_all(&in_cwd).unwrap();
        let rel_nft = fake_bin(&in_cwd, "nft");
        let env: BTreeMap<String, String> = [("PATH".to_owned(), "./bins".to_owned())]
            .into_iter()
            .collect();
        let got = resolve_netns_tool(NetnsTool::Nft, &cwd, |k| lookup(&env, k)).unwrap();
        assert_eq!(got, cwd.join("./bins/nft"));
        assert_eq!(got.canonicalize().unwrap(), rel_nft.canonicalize().unwrap());

        // A relative NFT_BIN keeps the same meaning.
        let env: BTreeMap<String, String> = [("NFT_BIN".to_owned(), "bins/nft".to_owned())]
            .into_iter()
            .collect();
        let got = resolve_netns_tool(NetnsTool::Nft, &cwd, |k| lookup(&env, k)).unwrap();
        assert_eq!(got, cwd.join("bins/nft"));
        assert_eq!(got.canonicalize().unwrap(), rel_nft.canonicalize().unwrap());
        // The same relative PATH entry from an unrelated cwd resolves
        // against THAT cwd (EGL-378) and so misses the fixture.
        let env: BTreeMap<String, String> = [("PATH".to_owned(), "./bins".to_owned())]
            .into_iter()
            .collect();
        let missing_sbin = temp_dir("missing-sbin2");
        let err = resolve_impl(
            NetnsTool::Nft,
            Path::new("/"),
            |k| lookup(&env, k),
            &missing_sbin,
        );
        assert!(matches!(err, Err(ToolResolveError::NotFound { .. })));
    }

    #[test]
    fn empty_path_element_means_the_caller_cwd() {
        let dir = temp_dir("emptypath");
        let cwd = dir.join("cwd");
        fs::create_dir_all(&cwd).unwrap();
        let nft = fake_bin(&cwd, "nft");
        let sbin = temp_dir("emptypath-sbin");

        // POSIX: an empty PATH element is the current directory. The
        // leading empty element must find `<cwd>/nft`; the trailing
        // `/nonexistent` entry must not matter (G10).
        let env: BTreeMap<String, String> = [("PATH".to_owned(), ":/nonexistent".to_owned())]
            .into_iter()
            .collect();
        let got = resolve_impl(NetnsTool::Nft, &cwd, |k| lookup(&env, k), &sbin).unwrap();
        assert_eq!(got, cwd.join("./nft"));
        assert_eq!(got.canonicalize().unwrap(), nft.canonicalize().unwrap());

        // Unset and empty PATH stay fail-closed: no implicit "." or
        // fallback search path is synthesized (EGL-690 F34).
        for path in [None, Some(String::new())] {
            let mut env: BTreeMap<String, String> = BTreeMap::new();
            if let Some(path) = path {
                env.insert("PATH".into(), path);
            }
            assert!(matches!(
                resolve_impl(NetnsTool::Nft, &cwd, |k| lookup(&env, k), &sbin),
                Err(ToolResolveError::NotFound { .. })
            ));
        }
    }

    #[test]
    fn not_found_names_the_install_hint() {
        let empty = temp_dir("missing");
        let env: BTreeMap<String, String> = [("PATH".to_owned(), empty.display().to_string())]
            .into_iter()
            .collect();
        let sbin = temp_dir("missing-sbin");
        let err =
            resolve_impl(NetnsTool::Nft, Path::new("/"), |k| lookup(&env, k), &sbin).unwrap_err();
        assert_eq!(
            err,
            ToolResolveError::NotFound {
                hint: "nftables not found; install it: sudo apt install nftables"
            }
        );
        assert_eq!(
            err.to_string(),
            "nftables not found; install it: sudo apt install nftables"
        );
        let err = resolve_impl(
            NetnsTool::Conntrack,
            Path::new("/"),
            |k| lookup(&env, k),
            &sbin,
        )
        .unwrap_err();
        assert_eq!(
            err,
            ToolResolveError::NotFound {
                hint: "conntrack not found; install it: sudo apt install conntrack"
            }
        );
    }

    #[test]
    fn var_and_program_spellings() {
        assert_eq!(NetnsTool::Nft.env_var(), "NFT_BIN");
        assert_eq!(NetnsTool::Conntrack.env_var(), "CONNTRACK_BIN");
        assert_eq!(NetnsTool::Nft.program(), "nft");
        assert_eq!(NetnsTool::Conntrack.program(), "conntrack");
        assert_eq!(
            NetnsTool::Nft.sbin_fallback(),
            PathBuf::from("/usr/sbin/nft")
        );
        assert_eq!(
            NetnsTool::Conntrack.sbin_fallback(),
            PathBuf::from("/usr/sbin/conntrack")
        );
        let err = ToolResolveError::StartsWithDash {
            var: "NFT_BIN",
            value: "-x".into(),
        };
        assert_eq!(
            err.to_string(),
            "NFT_BIN value must not start with '-' (got '-x')"
        );
        let err = ToolResolveError::NotExecutable {
            var: "CONNTRACK_BIN",
            value: "/nope".into(),
        };
        assert_eq!(err.to_string(), "CONNTRACK_BIN='/nope' is not executable");
    }
}
