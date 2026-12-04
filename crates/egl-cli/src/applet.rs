//! `argv[0]` dispatch (D7) and the shared wrapper-kit resolution
//! (ARC-16-D4, EGL-176-D2, EGL-687 D3).

use std::collections::BTreeMap;
use std::ffi::{OsStr, OsString};
use std::path::{Path, PathBuf};

use egl_runtime::bins::is_executable_file;
use egl_runtime::podman::PodmanBackend;

/// Which shipped entrypoint this process is.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Applet {
    /// The engine (`egresslock`) — also the default when `argv[0]` is
    /// anything unrecognized (a path-invoked engine need not have a
    /// PATH wrapper).
    Egresslock,
    /// `egresslock-setup` (Chunk 1.7 ports it).
    EgresslockSetup,
    /// `egresslock-verify` (Chunk 1.6 wires `verify --ensured`).
    EgresslockVerify,
    /// `egresslock-start` (Chunk 1.6 wires ensure + exec).
    EgresslockStart,
}

impl Applet {
    /// Dispatch on the file stem of `argv[0]`: an exact
    /// `egresslock-setup` / `egresslock-verify` / `egresslock-start`
    /// match selects that applet; everything else (including
    /// `egresslock` and any unknown spelling) is the engine.
    #[must_use]
    pub fn from_arg0(arg0: &OsStr) -> Self {
        let bytes = arg0.as_encoded_bytes();
        let stem: &[u8] = match bytes.rsplit(|b| *b == b'/').next() {
            Some(stem) => stem,
            None => bytes,
        };
        match stem {
            b"egresslock-setup" => Self::EgresslockSetup,
            b"egresslock-verify" => Self::EgresslockVerify,
            b"egresslock-start" => Self::EgresslockStart,
            _ => Self::Egresslock,
        }
    }

    /// The applet's shipped stem (diagnostics and tests).
    #[must_use]
    pub const fn stem(self) -> &'static str {
        match self {
            Self::Egresslock => "egresslock",
            Self::EgresslockSetup => "egresslock-setup",
            Self::EgresslockVerify => "egresslock-verify",
            Self::EgresslockStart => "egresslock-start",
        }
    }
}

/// The applet's own directory as invoked: `argv[0]`'s parent, made
/// absolute against the current directory when relative. Unlike
/// `current_exe`, this keeps a symlinked install's directory (the
/// Bash `dirname "$0"` basis) — no canonicalization.
#[must_use]
pub fn applet_dir(argv0: &OsStr) -> PathBuf {
    let parent = Path::new(argv0)
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .map(Path::to_path_buf)
        .unwrap_or_else(|| PathBuf::from("."));
    let absolute = if parent.is_absolute() {
        parent
    } else {
        std::env::current_dir()
            .map(|cwd| cwd.join(&parent))
            .unwrap_or(parent)
    };
    // Drop `.` components so an invocation such as `./kit/egresslock`
    // yields `/abs/kit`, not `/abs/./kit`: the path is operator-facing
    // (build-gateway names `-f <dir>/gateway/Containerfile`) and must
    // be the canonical-looking spelling without resolving symlinks.
    let mut cleaned = PathBuf::new();
    for component in absolute.components() {
        if component != std::path::Component::CurDir {
            cleaned.push(component.as_os_str());
        }
    }
    cleaned
}

/// The one rule for "where the kit lives" (EGL-690 F18): the applet's
/// own directory when it carries the kit's neighbor assets
/// (`gateway/Containerfile`, `VERSION`, `VERSION_BASE`, or `docs`),
/// else the canonical executable directory.
///
/// This keeps the Bash `dirname "$0"` basis for a symlinked kit
/// (`scratch/egresslock -> .../target/.../egresslock` beside
/// `scratch/gateway/`, `scratch/VERSION`, `scratch/docs/`) while a
/// bare compiled binary invoked from `target/<triple>/release/` keeps
/// resolving its repo-layout assets through
/// [`crate::version::current_exe_dir`] (which follows the real file).
#[must_use]
pub fn kit_neighbor_dir(argv0: &OsStr) -> PathBuf {
    // A bare `argv[0]` (PATH lookup) has no `dirname` of its own: the
    // kernel hands a native binary the caller's word unchanged, while
    // a Bash script reached the same way still sees the resolved path
    // in `$0`. Treating the bare word's dirname as `.` would bind the
    // kit to whatever directory happened to launch the engine (the
    // checkout, for the test battery), so the executable's own
    // directory is the only honest basis.
    let has_dirname = Path::new(argv0)
        .parent()
        .is_some_and(|parent| !parent.as_os_str().is_empty());
    let applet = if has_dirname {
        applet_dir(argv0)
    } else {
        crate::version::current_exe_dir()
    };
    let has_assets = applet.join("gateway/Containerfile").is_file()
        || applet.join("VERSION").is_file()
        || applet.join("VERSION_BASE").is_file()
        || applet.join("docs").is_dir();
    if has_assets {
        applet
    } else {
        crate::version::current_exe_dir()
    }
}

/// The ARC-16-D4 engine-directory chain shared by `egresslock-verify`
/// and `egresslock-start`: non-empty `EGRESSLOCK_DIR` > `/opt/egresslock`
/// (when `/opt/egresslock/egresslock` is executable) > the applet's own
/// directory (`dirname "$0"`).
#[must_use]
pub fn resolve_kit_dir(env_dir: Option<&OsStr>, argv0: &OsStr) -> PathBuf {
    if let Some(dir) = env_dir.filter(|value| !value.is_empty()) {
        return PathBuf::from(dir);
    }
    if is_executable_file(Path::new("/opt/egresslock/egresslock")) {
        return PathBuf::from("/opt/egresslock");
    }
    // Same bare-`argv[0]` rule as [`kit_neighbor_dir`]: `.` is the
    // launcher's CWD, not the applet's directory.
    let has_dirname = Path::new(argv0)
        .parent()
        .is_some_and(|parent| !parent.as_os_str().is_empty());
    if has_dirname {
        applet_dir(argv0)
    } else {
        crate::version::current_exe_dir()
    }
}

/// The resolved `$kit_dir/egresslock` tool path.
#[must_use]
pub fn resolve_kit_engine_tool(env_dir: Option<&OsStr>, argv0: &OsStr) -> PathBuf {
    resolve_kit_dir(env_dir, argv0).join("egresslock")
}

/// The forced XDG runtime directory (`ARC-16-D9.1`):
/// `/run/user/<euid>`, never an inherited value.
#[must_use]
pub fn forced_xdg_runtime_dir() -> String {
    format!("/run/user/{}", egl_sys::process::effective_uid())
}

/// A live `PodmanBackend` whose child environment carries the forced
/// `XDG_RUNTIME_DIR` (`ARC-16-D9.1`). The caller's CWD is captured
/// before any `chdir("/")`, so relative path-valued podman settings
/// keep their invocation-directory meaning (`EGL-378-D5`).
///
/// # Errors
/// [`egl_runtime::RuntimeError::Unsupported`] when the invocation
/// directory cannot be resolved.
pub fn backend_with_forced_runtime_dir(
    xdg_runtime_dir: &str,
) -> Result<PodmanBackend, egl_runtime::RuntimeError> {
    let cwd = std::env::current_dir().map_err(|error| {
        egl_runtime::RuntimeError::Unsupported(format!(
            "resolving the caller's working directory ({error}); it is needed to keep the \
             runtime's path-valued environment settings at their invocation-directory meaning"
        ))
    })?;
    let env: BTreeMap<String, OsString> = std::env::vars_os()
        .filter_map(|(name, value)| name.into_string().ok().map(|name| (name, value)))
        .collect();
    let mut env = env;
    env.insert(
        "XDG_RUNTIME_DIR".to_owned(),
        OsString::from(xdg_runtime_dir),
    );
    Ok(PodmanBackend::new(cwd, env))
}

#[cfg(test)]
mod helper_tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;
    use std::sync::atomic::{AtomicU64, Ordering};

    static SEQ: AtomicU64 = AtomicU64::new(0);

    fn scratch(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "egl-cli-applet-{}-{}-{name}",
            std::process::id(),
            SEQ.fetch_add(1, Ordering::SeqCst)
        ));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn explicit_kit_dir_wins_over_the_applet_dir() {
        let dir = scratch("explicit");
        assert_eq!(
            resolve_kit_dir(
                Some(dir.as_os_str()),
                OsStr::new("/opt/egresslock/egresslock-verify")
            ),
            dir
        );
        // An empty EGRESSLOCK_DIR is unset (the `-n` gate).
        let resolved = resolve_kit_dir(
            Some(OsStr::new("")),
            OsStr::new("/nonexistent/x/egresslock-verify"),
        );
        assert_eq!(resolved, PathBuf::from("/nonexistent/x"));
    }

    #[test]
    fn the_applet_dir_is_absolute_and_keeps_the_symlink_directory() {
        let dir = scratch("appletdir");
        let applet = dir.join("egresslock-verify");
        std::fs::write(&applet, b"x").unwrap();
        let mut perms = std::fs::metadata(&applet).unwrap().permissions();
        perms.set_mode(0o755);
        std::fs::set_permissions(&applet, perms).unwrap();
        assert_eq!(applet_dir(applet.as_os_str()), dir);
        // A bare name resolves against the current directory.
        let name = OsStr::new("egresslock-verify");
        assert!(applet_dir(name).is_absolute());
    }

    #[test]
    fn kit_neighbor_dir_prefers_an_applet_dir_with_kit_assets() {
        // EGL-690 F18: a symlinked kit directory (`scratch/egresslock
        // -> target/.../release/egresslock` beside `scratch/VERSION`,
        // `scratch/gateway/`, `scratch/docs/`) resolves to the
        // symlink's directory, not the real binary's release dir.
        let scratch_dir = scratch("kit-neighbors");
        let kit = scratch_dir.join("kit");
        let release = scratch_dir.join("target/x86_64-unknown-linux-musl/release");
        std::fs::create_dir_all(kit.join("gateway")).unwrap();
        std::fs::create_dir_all(&release).unwrap();
        std::fs::write(kit.join("gateway/Containerfile"), "FROM scratch\n").unwrap();
        std::fs::write(kit.join("VERSION"), "1.2.3\n").unwrap();
        std::fs::write(release.join("egresslock"), b"elf").unwrap();
        std::os::unix::fs::symlink(release.join("egresslock"), kit.join("egresslock")).unwrap();
        let argv0 = kit.join("egresslock");
        assert_eq!(kit_neighbor_dir(argv0.as_os_str()), kit);

        // A directory with none of the neighbor assets falls back to
        // the canonical executable directory.
        let bare = scratch("kit-bare");
        assert_eq!(
            kit_neighbor_dir(bare.join("egresslock").as_os_str()),
            crate::version::current_exe_dir()
        );

        // A bare PATH-lookup word has no applet directory: `dirname`
        // is `.`, which is the launcher's CWD, never the kit. The
        // executable's own directory is the fallback (EGL-702).
        assert_eq!(
            kit_neighbor_dir(OsStr::new("egresslock")),
            crate::version::current_exe_dir()
        );
    }

    #[test]
    fn the_tool_is_kit_dir_join_egresslock() {
        let dir = scratch("tool");
        assert_eq!(
            resolve_kit_engine_tool(Some(dir.as_os_str()), OsStr::new("egresslock-verify")),
            dir.join("egresslock")
        );
    }

    #[test]
    fn xdg_runtime_dir_is_forced_from_the_effective_uid() {
        assert_eq!(
            forced_xdg_runtime_dir(),
            format!("/run/user/{}", egl_sys::process::effective_uid())
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn applet(arg0: &str) -> Applet {
        Applet::from_arg0(OsStr::new(arg0))
    }

    #[test]
    fn exact_stems_dispatch_their_applets() {
        assert_eq!(applet("egresslock"), Applet::Egresslock);
        assert_eq!(applet("egresslock-setup"), Applet::EgresslockSetup);
        assert_eq!(applet("egresslock-verify"), Applet::EgresslockVerify);
        assert_eq!(applet("egresslock-start"), Applet::EgresslockStart);
    }

    #[test]
    fn paths_dispatch_on_the_file_stem() {
        assert_eq!(
            applet("/opt/egresslock/egresslock-setup"),
            Applet::EgresslockSetup
        );
        assert_eq!(applet("./egresslock-verify"), Applet::EgresslockVerify);
        assert_eq!(applet("target/release/egresslock"), Applet::Egresslock);
    }

    #[test]
    fn unknown_stems_default_to_the_engine() {
        // A path-invoked engine need not have a PATH wrapper; the
        // engine is the fail-safe default, never a usage crash.
        assert_eq!(applet("wrapper-tool"), Applet::Egresslock);
        assert_eq!(applet("egresslock-setup2"), Applet::Egresslock);
        assert_eq!(applet(""), Applet::Egresslock);
        assert_eq!(applet("/usr/bin/env"), Applet::Egresslock);
    }
}
