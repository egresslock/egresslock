//! `egresslock-setup` path resolution: the `ExecStart` prefix lead,
//! the skew-guarded share tree, the caller-CWD absolutizer, and the
//! standalone `build-gateway` exec alias.
//!
//! Byte-for-byte port of `egresslock-setup:651-694` (prefix),
//! `:884-912` (share), `:1825-1833` (abs_path), and `:3854-3868`
//! (build-gateway).

use std::io::{self, Write};
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};

use egl_model::diag::ExitCode;
use egl_runtime::bins::is_executable_file;

use super::env::SetupEnv;

/// The `sed -n "s|^ExecStart=\(.*\)/egresslock-verify$|\1|p"` probe:
/// first matching line's captured prefix, or `None`.
#[must_use]
pub fn exec_start_prefix(unit_file: &Path) -> Option<String> {
    let text = std::fs::read(unit_file).ok()?;
    let text = String::from_utf8_lossy(&text);
    text.lines().find_map(|line| {
        let value = line.strip_prefix("ExecStart=")?;
        let prefix = value.strip_suffix("/egresslock-verify")?;
        Some(prefix.to_owned())
    })
}

/// Derive the deployed prefix (`egresslock-setup:651-694`).
///
/// `EGL-37`/`D37-1`: a derived prefix is a lead only; a stale `/etc`
/// unit pointing at a dead install loses to a live `.deb` unit. The
/// gated explicit `EGRESSLOCK_UNIT_DIR` hook suppresses both the deb
/// fallback and the stale retry (`EGL-434-D3`).
#[must_use]
pub fn resolve_prefix(
    env: &SetupEnv,
    cli_prefix: &str,
    prefix_explicit: bool,
    account: &str,
) -> String {
    let mut prefix = cli_prefix.to_owned();
    let unit_file = |dir: &Path| dir.join("egresslock-verify@.service");
    if prefix.is_empty() {
        prefix = exec_start_prefix(&unit_file(&env.unit_dir())).unwrap_or_default();
        if prefix.is_empty() && env.unit_dir_override.is_none() {
            prefix = exec_start_prefix(&unit_file(&env.deb_unit_dir_default)).unwrap_or_default();
        }
    }
    if !prefix_explicit
        && !account.is_empty()
        && !prefix.is_empty()
        && !Path::new(&prefix).join("egresslock").is_file()
        && env.unit_dir_override.is_none()
    {
        let deb_prefix =
            exec_start_prefix(&unit_file(&env.deb_unit_dir_default)).unwrap_or_default();
        if !deb_prefix.is_empty()
            && Path::new(&deb_prefix).join("egresslock").is_file()
            && deb_prefix != prefix
        {
            prefix = deb_prefix;
        }
    }
    if prefix.is_empty() {
        prefix = "/opt/egresslock".to_owned();
    }
    prefix
}

/// `ARC-22-D1` share resolution (`egresslock-setup:884-910`): explicit
/// hook -> explicit prefix (self-contained, `EGL-80-L7`) -> `.deb`
/// share -> prefix -> kit tree -> prefix.
#[must_use]
pub fn resolve_share_dir(
    env: &SetupEnv,
    prefix: &str,
    prefix_explicit: bool,
    exe_dir: &Path,
) -> PathBuf {
    if let Some(share) = &env.share_override {
        return share.clone();
    }
    if prefix_explicit {
        return PathBuf::from(prefix);
    }
    if Path::new("/usr/share/egresslock/examples").is_dir() {
        return PathBuf::from("/usr/share/egresslock");
    }
    let prefix_dir = PathBuf::from(prefix);
    if prefix_dir.join("examples").is_dir() {
        return prefix_dir;
    }
    if exe_dir.join("examples").is_dir() {
        return exe_dir.to_path_buf();
    }
    prefix_dir
}

/// `abs_path` (`egresslock-setup:1825-1833`): absolutize against the
/// caller's CWD before any account-side `chdir`.
///
/// The frozen helper has two arms, both mirrored here:
/// - `realpath -m -- "$p"` when `command -v realpath` finds it: `.`
///   and `..` are normalized and symlink components in the existing
///   prefix of the relative spelling are resolved, without requiring
///   the leaf to exist (R-EGL-692-2 F4);
/// - `printf '%s/%s\n' "$(pwd -P)" "$p"` when it is absent: the
///   physical CWD joined with the spelling, with no normalization.
///
/// An absolute spelling is returned untouched (`[[ "$p" == /* ]]`).
#[must_use]
pub fn abs_path_from_caller_cwd(path: &str, cwd: &Path) -> String {
    abs_path_via(path, cwd, which("realpath", cwd).as_deref())
}

/// [`abs_path_from_caller_cwd`] with the frozen `command -v realpath`
/// decision injected, so both arms are testable.
fn abs_path_via(path: &str, cwd: &Path, realpath: Option<&Path>) -> String {
    if path.starts_with('/') {
        return path.to_owned();
    }
    if let Some(realpath) = realpath {
        if let Ok(output) = std::process::Command::new(realpath)
            .arg("-m")
            .arg("--")
            .arg(path)
            .current_dir(cwd)
            .output()
        {
            if output.status.success() {
                // `$(...)` strips every trailing newline; `realpath`
                // prints exactly one.
                return String::from_utf8_lossy(&output.stdout)
                    .trim_end_matches('\n')
                    .to_owned();
            }
        }
    }
    // The frozen no-`realpath` arm: `$(pwd -P)/$p`, raw spelling.
    let physical = cwd.canonicalize().unwrap_or_else(|_| cwd.to_path_buf());
    format!("{}/{}", physical.display(), path)
}

/// The standalone `build-gateway` exec alias
/// (`egresslock-setup:3854-3868`, `EGL-222-D3/D9`).
///
/// On success the process is replaced and this never returns; a failed
/// `exec` is a fail-closed rc 1 with a named cause.
///
/// # Errors
/// Only the output sink (the exec itself is reported as an exit code).
pub fn build_gw_standalone(
    prefix: &str,
    gw_force: bool,
    stderr: &mut dyn Write,
) -> io::Result<ExitCode> {
    let engine = Path::new(prefix).join("egresslock");
    if !is_executable_file(&engine) {
        writeln!(
            stderr,
            "egresslock-setup: build-gateway: no engine at {} (install the kit first: install-kit.sh, or the egresslock package)",
            engine.display()
        )?;
        return Ok(ExitCode::FailClosed);
    }
    let mut command = std::process::Command::new(&engine);
    command.arg("build-gateway");
    if gw_force {
        command.arg("--force");
    }
    let error = command.exec();
    writeln!(
        stderr,
        "egresslock-setup: build-gateway: cannot exec {}: {error}",
        engine.display()
    )?;
    Ok(ExitCode::FailClosed)
}

/// `command -v <program>` over the process `PATH`
/// (`egl_runtime::bins::which_on_path` with the caller's CWD).
#[must_use]
pub fn which(program: &str, cwd: &Path) -> Option<PathBuf> {
    let path = std::env::var_os("PATH");
    egl_runtime::bins::which_on_path(program, cwd, path.as_deref())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::preflight::MapEnv;
    use std::sync::atomic::{AtomicU64, Ordering};

    static SEQ: AtomicU64 = AtomicU64::new(0);

    fn scratch(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "egl-setup-paths-{tag}-{}-{}",
            std::process::id(),
            SEQ.fetch_add(1, Ordering::SeqCst)
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn env_with(vars: &[(&str, &str)]) -> SetupEnv {
        let mut map = MapEnv::new(1000).set("EGRESSLOCK_KIT_ALLOW_NON_ROOT", "1");
        for (name, value) in vars {
            map = map.set(name, value);
        }
        SetupEnv::resolve(&map, &mut io::sink()).unwrap().unwrap()
    }

    fn unit(dir: &Path, prefix: &str) {
        std::fs::create_dir_all(dir).unwrap();
        std::fs::write(
            dir.join("egresslock-verify@.service"),
            format!("[Service]\nExecStart={prefix}/egresslock-verify\n"),
        )
        .unwrap();
    }

    #[test]
    fn exec_start_parses_the_first_matching_line_greedily() {
        let dir = scratch("execstart");
        let file = dir.join("u.service");
        std::fs::write(
            &file,
            "ExecStart=/opt/a/egresslock-verify\nExecStart=/opt/b/egresslock-verify\n",
        )
        .unwrap();
        assert_eq!(exec_start_prefix(&file).as_deref(), Some("/opt/a"));
        std::fs::write(&file, "ExecStart=/opt/a/egresslock-verify --timer\n").unwrap();
        assert_eq!(exec_start_prefix(&file), None);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn prefix_derivation_deb_fallback_stale_retry_and_default() {
        let root = scratch("prefix");
        let etc = root.join("etc");
        let deb = root.join("deb");
        // 1. /etc wins when present.
        unit(&etc, "/opt/live");
        let env = env_with(&[
            ("EGRESSLOCK_DEFAULT_UNIT_DIR", etc.to_str().unwrap()),
            ("EGRESSLOCK_DEB_UNIT_DIR", deb.to_str().unwrap()),
        ]);
        assert_eq!(resolve_prefix(&env, "", false, ""), "/opt/live");

        // 2. Deb fallback when /etc is empty.
        let env = env_with(&[
            (
                "EGRESSLOCK_DEFAULT_UNIT_DIR",
                root.join("none").to_str().unwrap(),
            ),
            ("EGRESSLOCK_DEB_UNIT_DIR", deb.to_str().unwrap()),
        ]);
        unit(&deb, "/usr/lib/egresslock");
        assert_eq!(resolve_prefix(&env, "", false, ""), "/usr/lib/egresslock");

        // 3. Stale /etc -> live .deb retry with an account.
        let stale = root.join("stale");
        let live = root.join("live");
        unit(&stale, stale.to_str().unwrap());
        unit(&live, live.to_str().unwrap());
        std::fs::write(live.join("egresslock"), "#!/bin/sh\n").unwrap();
        let env = env_with(&[
            ("EGRESSLOCK_DEFAULT_UNIT_DIR", stale.to_str().unwrap()),
            ("EGRESSLOCK_DEB_UNIT_DIR", live.to_str().unwrap()),
        ]);
        let live_str = live.to_str().unwrap().to_owned();
        let stale_str = stale.to_str().unwrap().to_owned();
        assert_eq!(resolve_prefix(&env, "", false, "acct"), live_str);
        // ... but not without an account operand.
        assert_eq!(resolve_prefix(&env, "", false, ""), stale_str);

        // 4. The explicit hook suppresses both heuristics.
        let env = env_with(&[
            ("EGRESSLOCK_UNIT_DIR", root.join("empty").to_str().unwrap()),
            ("EGRESSLOCK_DEFAULT_UNIT_DIR", stale.to_str().unwrap()),
            ("EGRESSLOCK_DEB_UNIT_DIR", live.to_str().unwrap()),
        ]);
        assert_eq!(resolve_prefix(&env, "", false, "acct"), "/opt/egresslock");

        // 5. Nothing at all.
        let env = env_with(&[
            (
                "EGRESSLOCK_DEFAULT_UNIT_DIR",
                root.join("none").to_str().unwrap(),
            ),
            (
                "EGRESSLOCK_DEB_UNIT_DIR",
                root.join("none2").to_str().unwrap(),
            ),
        ]);
        assert_eq!(resolve_prefix(&env, "", false, ""), "/opt/egresslock");
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn share_resolution_prefers_hook_then_explicit_prefix_then_deb() {
        let root = scratch("share");
        let env = env_with(&[("EGRESSLOCK_SHARE", "/tmp/hooked")]);
        assert_eq!(
            resolve_share_dir(&env, "/opt/x", false, &root),
            PathBuf::from("/tmp/hooked")
        );
        let env = env_with(&[]);
        // An explicit prefix is self-contained even without examples.
        assert_eq!(
            resolve_share_dir(&env, "/opt/x", true, &root),
            PathBuf::from("/opt/x")
        );
        // Implicit: prefix examples, then exe-dir examples, then prefix.
        std::fs::create_dir_all(root.join("examples")).unwrap();
        assert_eq!(resolve_share_dir(&env, "/opt/x", false, &root), root);
        let empty = scratch("share-prefix");
        assert_eq!(
            resolve_share_dir(&env, "/opt/x", false, &empty),
            PathBuf::from("/opt/x")
        );
        let _ = std::fs::remove_dir_all(&root);
        let _ = std::fs::remove_dir_all(&empty);
    }

    #[test]
    fn abs_path_matches_realpath_m_and_the_pwd_p_fallback() {
        let root = scratch("abs");
        let cwd = root.join("cwd");
        let target = root.join("target");
        std::fs::create_dir_all(&cwd).unwrap();
        std::fs::create_dir_all(target.join("sub")).unwrap();
        std::os::unix::fs::symlink(&target, root.join("link")).unwrap();
        // The frozen early return: an absolute spelling is untouched.
        assert_eq!(abs_path_from_caller_cwd("/a/../b", &cwd), "/a/../b");

        // `realpath -m` arm: a symlink in the existing prefix of the
        // relative name is resolved (`../link/x` -> <target>/x), which
        // the old CWD-only lexical join got wrong (F4).
        let realpath = which("realpath", &cwd);
        if let Some(realpath) = realpath.as_deref() {
            assert_eq!(
                abs_path_via("../link/x", &cwd, Some(realpath)),
                target.join("x").to_string_lossy()
            );
            // Every spelling matches the host `realpath -m` byte for
            // byte (including its `..`/symlink corner cases).
            for spelling in [
                "../link/sub/../x",
                "a/./b/../c",
                "missing/../q",
                "../../x",
                ".",
            ] {
                let expected = std::process::Command::new(realpath)
                    .arg("-m")
                    .arg("--")
                    .arg(spelling)
                    .current_dir(&cwd)
                    .output()
                    .unwrap();
                assert!(expected.status.success(), "{spelling}");
                assert_eq!(
                    abs_path_via(spelling, &cwd, Some(realpath)),
                    String::from_utf8_lossy(&expected.stdout).trim_end_matches('\n'),
                    "{spelling}"
                );
            }
        }

        // No-`realpath` arm: `pwd -P` (physical CWD) + the raw spelling,
        // with no `.`/`..` normalization.
        let link_cwd = root.join("link-cwd");
        std::os::unix::fs::symlink(&cwd, &link_cwd).unwrap();
        let physical = cwd.canonicalize().unwrap();
        assert_eq!(
            abs_path_via("x/../y", &link_cwd, None),
            format!("{}/x/../y", physical.display())
        );
        let _ = std::fs::remove_dir_all(&root);
    }
}
