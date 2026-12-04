//! EGL-378: absolutize podman's path-valued environment at the
//! caller's CWD.
//!
//! Podman resolves these settings at startup against the inherited
//! CWD, but every runtime command executes from `/` (D1/D5), so a
//! non-empty relative value would silently change meaning. `rt_`
//! primitives call [`absolutize_podman_env`] first — parity with the
//! Bash `rt_absolutize_podman_env` (`egresslock:1017-1028`): keep the
//! invocation-directory meaning, leave empty values (podman's
//! defaults) and absolute values untouched, and never touch relative
//! `PATH` entries (D6 accepted edge: command words resolve via the
//! child's `PATH` from `/`).

use std::collections::BTreeMap;
use std::ffi::OsString;
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::path::Path;

/// The 12 podman path-valued environment variables, in the Bash
/// adapter's order.
pub const PODMAN_PATH_ENV_VARS: &[&str; 12] = &[
    "CONTAINERS_CONF",
    "CONTAINERS_CONF_OVERRIDE",
    "CONTAINERS_REGISTRIES_CONF",
    "CONTAINERS_STORAGE_CONF",
    "CONTAINERS_HELPER_BINARY_DIR",
    "PODMAN_CONNECTIONS_CONF",
    "CONTAINER_SSHKEY",
    "REGISTRY_AUTH_FILE",
    "TMPDIR",
    "XDG_CONFIG_HOME",
    "XDG_DATA_HOME",
    "XDG_RUNTIME_DIR",
];

/// Absolutize every non-empty relative value of
/// [`PODMAN_PATH_ENV_VARS`] in `env` against `cwd`.
///
/// Mirrors the Bash join exactly: the CWD with ONE trailing slash
/// stripped (`${PWD%/}`), then `<cwd>/<value>` — so `cwd = /` and
/// value `x` join to `/x`, and `cwd = /srv/` joins to `/srv/x`.
/// Absent keys are skipped; empty and absolute values are unchanged.
pub fn absolutize_podman_env(cwd: &Path, env: &mut BTreeMap<String, OsString>) {
    // Bash `${PWD%/}`: strip one trailing slash ("" for a bare "/").
    let cwd_bytes = cwd.as_os_str().as_bytes();
    let cwd_stripped: &[u8] = cwd_bytes.strip_suffix(b"/").unwrap_or(cwd_bytes);
    for var in PODMAN_PATH_ENV_VARS {
        let Some(value) = env.get_mut(*var) else {
            continue;
        };
        let value_bytes = value.as_bytes();
        if value_bytes.is_empty() || value_bytes[0] == b'/' {
            continue;
        }
        let mut joined = Vec::with_capacity(cwd_stripped.len() + 1 + value_bytes.len());
        joined.extend_from_slice(cwd_stripped);
        joined.push(b'/');
        joined.extend_from_slice(value_bytes);
        *value = OsString::from_vec(joined);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::ffi::OsStr;

    fn env_from(pairs: &[(&str, &str)]) -> BTreeMap<String, OsString> {
        pairs
            .iter()
            .map(|(k, v)| ((*k).to_owned(), OsString::from(*v)))
            .collect()
    }

    #[test]
    fn relative_values_resolve_against_the_caller_cwd() {
        let cwd = Path::new("/srv/app");
        let mut env = env_from(&[
            ("CONTAINERS_CONF", "containers.conf"),
            ("XDG_RUNTIME_DIR", "run/egl"),
            ("TMPDIR", "tmp/scratch"),
        ]);
        absolutize_podman_env(cwd, &mut env);
        assert_eq!(
            env.get("CONTAINERS_CONF").unwrap().as_os_str(),
            "/srv/app/containers.conf"
        );
        assert_eq!(
            env.get("XDG_RUNTIME_DIR").unwrap().as_os_str(),
            "/srv/app/run/egl"
        );
        assert_eq!(
            env.get("TMPDIR").unwrap().as_os_str(),
            "/srv/app/tmp/scratch"
        );
    }

    #[test]
    fn absolute_and_empty_values_keep_their_meaning() {
        let cwd = Path::new("/srv/app");
        let mut env = env_from(&[
            ("CONTAINERS_CONF", "/etc/containers/containers.conf"),
            ("TMPDIR", ""),
            ("XDG_CONFIG_HOME", "/home/u/.config"),
        ]);
        absolutize_podman_env(cwd, &mut env);
        assert_eq!(
            env.get("CONTAINERS_CONF").unwrap().as_os_str(),
            "/etc/containers/containers.conf"
        );
        assert_eq!(env.get("TMPDIR").unwrap().as_os_str(), "");
        assert_eq!(
            env.get("XDG_CONFIG_HOME").unwrap().as_os_str(),
            "/home/u/.config"
        );
    }

    #[test]
    fn the_trailing_slash_join_matches_bash_pwd_stripping() {
        // cwd "/" -> "/x" (Bash: printf '%s/%s' "" x).
        let mut env = env_from(&[("CONTAINERS_CONF", "x")]);
        absolutize_podman_env(Path::new("/"), &mut env);
        assert_eq!(env.get("CONTAINERS_CONF").unwrap().as_os_str(), "/x");
        // cwd "/srv/" -> "/srv/x" (one trailing slash stripped).
        let mut env = env_from(&[("CONTAINERS_CONF", "x")]);
        absolutize_podman_env(Path::new("/srv/"), &mut env);
        assert_eq!(env.get("CONTAINERS_CONF").unwrap().as_os_str(), "/srv/x");
    }

    #[test]
    fn every_listed_var_is_rewritten_when_relative() {
        let mut env: BTreeMap<String, OsString> = PODMAN_PATH_ENV_VARS
            .iter()
            .map(|v| ((*v).to_owned(), OsString::from("rel")))
            .collect();
        absolutize_podman_env(Path::new("/base"), &mut env);
        assert_eq!(PODMAN_PATH_ENV_VARS.len(), 12);
        for var in PODMAN_PATH_ENV_VARS {
            assert_eq!(
                env.get(*var).unwrap().as_os_str(),
                OsStr::new("/base/rel"),
                "var {var} was not absolutized"
            );
        }
    }

    #[test]
    fn non_path_variables_and_absent_keys_are_untouched() {
        let mut env = env_from(&[
            ("PATH", "relative/bin"),
            ("HOME", "relhome"),
            ("EGRESSLOCK_PROFILE", "main"),
        ]);
        absolutize_podman_env(Path::new("/base"), &mut env);
        assert_eq!(env.get("PATH").unwrap().as_os_str(), "relative/bin");
        assert_eq!(env.get("HOME").unwrap().as_os_str(), "relhome");
        assert_eq!(env.get("EGRESSLOCK_PROFILE").unwrap().as_os_str(), "main");
        // An absent CONTAINERS_CONF stays absent (no default invented).
        let mut env: BTreeMap<String, OsString> = BTreeMap::new();
        absolutize_podman_env(Path::new("/base"), &mut env);
        assert!(env.is_empty());
    }
}
