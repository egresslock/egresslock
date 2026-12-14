//! The runtime backend trait — the frozen `rt_*` vocabulary
//! (`RUNTIME_BACKEND_CONTRACT.md` D3, extended by EGL-206-D2a
//! `rt_image_pull`, EGL-222-D8 `rt_image_build`).

use std::ffi::OsStr;
use std::fmt;
use std::path::Path;
use std::time::Duration;

use crate::capabilities::BackendCapability;

/// The captured result of one runtime command.
///
/// `status_code` is the shell-compatible `128 + signal` when the
/// command died to a signal (the live `PodmanBackend` maps it from
/// `ExitStatusExt::signal()`; a fixture may still answer `None` when
/// no class is known); stdout and stderr are raw bytes (runtime
/// output is never assumed UTF-8).
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct CommandOutput {
    /// The command's exit status; a signal death is the
    /// shell-compatible `128 + signal` (the live backend), and a
    /// fixture may still answer `None` when no class is known.
    pub status_code: Option<i32>,
    /// Raw stdout bytes.
    pub stdout: Vec<u8>,
    /// Raw stderr bytes.
    pub stderr: Vec<u8>,
}

impl CommandOutput {
    /// True when the command exited with status 0.
    #[must_use]
    pub fn is_success(&self) -> bool {
        self.status_code == Some(0)
    }
}

/// A backend failure, through the common error taxonomy (invariant
/// 10): no raw runtime exit code becomes a core branch; adapter
/// failures surface as prefixed operator messages and `rc 1`
/// fail-closed behavior at the call sites that own the wording.
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum RuntimeError {
    /// The container runtime is not installed / not executable.
    MissingRuntime,
    /// The command exceeded its timeout and was stopped.
    TimedOut {
        /// The bound that expired.
        limit: Duration,
        /// True when the child ignored `SIGTERM` and had to be
        /// `SIGKILL`ed after the 1 s grace (`EGL-583`): the
        /// `egresslock-verify` timeout narrative names that fact,
        /// while an external early `SIGKILL` (a signal exit status
        /// `128 + 9`, never this variant) stays on the generic
        /// broken-netns path.
        killed_after_grace: bool,
    },
    /// The command ran and failed (status `None` = killed by signal).
    ///
    /// `stderr` is the command's trimmed UTF-8 lossy stderr detail
    /// (EGL-680 D2) so diagnostics can include the runtime's own
    /// wording without re-running the command; use
    /// [`RuntimeError::stderr_detail`] to read it.
    CommandFailed {
        command: String,
        status_code: Option<i32>,
        stderr: String,
    },
    /// A required capability is missing — fail unsupported (invariant
    /// 7), never degrade silently.
    Unsupported(String),
}

impl RuntimeError {
    /// The command's stderr detail for a [`RuntimeError::CommandFailed`]
    /// (already trimmed), or `""` for every other variant — a one-line
    /// way for diagnostics to append the runtime's own wording
    /// (EGL-680 D2).
    #[must_use]
    pub fn stderr_detail(&self) -> &str {
        match self {
            Self::CommandFailed { stderr, .. } => stderr,
            _ => "",
        }
    }
}

impl fmt::Display for RuntimeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MissingRuntime => {
                f.write_str("the container runtime is not installed or not executable")
            }
            Self::TimedOut { limit, .. } => write!(
                f,
                "the container-runtime command did not finish within {} seconds and was stopped",
                limit.as_secs()
            ),
            Self::CommandFailed {
                command,
                status_code,
                ..
            } => match status_code {
                Some(code) => write!(f, "`{command}` failed with exit status {code}"),
                None => write!(f, "`{command}` was killed by a signal"),
            },
            Self::Unsupported(what) => {
                write!(f, "{what} is not supported by this runtime backend")
            }
        }
    }
}

impl std::error::Error for RuntimeError {}

/// One container-runtime backend.
///
/// Implementations own every runtime invocation; core policy code
/// never calls the runtime directly (the Bash grep-gate's property,
/// structural in Rust). Runtime commands execute from `/` — the
/// caller's CWD is not part of the interface (EGL-378); call sites
/// pass already-absolutized environment maps.
///
/// The methods map one-to-one onto the Bash `rt_*` primitives:
/// presence/metadata (`have_runtime`, `capabilities`, `version`,
/// `network_backend_info`), netns execution (`unshare_netns`, the
/// stdin-carrying `unshare_netns_stdin`),
/// images (`image_exists`, `image_inspect_format`, `image_pull`,
/// `image_build`), networks (`network_ls`, `network_inspect`,
/// `network_create`, `network_rm`), containers (`ps_names`,
/// `run_detached`, `rm_force`, `rm_force_retry`, `exec`, `cp`,
/// `restart`, `stop`, `inspect_format`).
pub trait RuntimeBackend {
    /// True when the runtime binary is present and usable
    /// (`rt_have_runtime`).
    fn have_runtime(&self) -> bool;

    /// The backend's declared capability flags (`rt_capabilities`).
    fn capabilities(&self) -> &'static [BackendCapability];

    /// The runtime's version string (`rt_version`).
    fn version(&self) -> Result<String, RuntimeError>;

    /// The runtime's network backend description (`rt_info`, the
    /// netavark row doctor prints).
    fn network_backend_info(&self) -> Result<String, RuntimeError>;

    /// Run `argv` inside the rootless netns (`rt_unshare`) — the
    /// no-stdin default delegation over [`Self::unshare_netns_stdin`].
    ///
    /// Existing callers stay source-compatible; a backend with one
    /// unified netns spawn method (the Chunk 1.5 `PodmanBackend`)
    /// implements only [`Self::unshare_netns_stdin`].
    fn unshare_netns(
        &self,
        argv: &[&OsStr],
        timeout: Option<Duration>,
    ) -> Result<CommandOutput, RuntimeError> {
        self.unshare_netns_stdin(argv, timeout, None)
    }

    /// Run `argv` inside the rootless netns with optional stdin bytes
    /// (`rt_unshare` + the EGL-652 `nft -f -` fd-0 seam).
    ///
    /// `Some(bytes)` writes `bytes` to the child's fd 0 — the literal
    /// `-f -` stdin form reads an already-open descriptor and never
    /// opens a path, which is the SELinux `iptables_t` compatibility
    /// contract (EGL-652-D1: no file argument, no `/dev/stdin`, no
    /// fallback). `None` inherits no piped stdin, exactly like the
    /// Bash `rt_unshare`.
    fn unshare_netns_stdin(
        &self,
        argv: &[&OsStr],
        timeout: Option<Duration>,
        stdin: Option<&[u8]>,
    ) -> Result<CommandOutput, RuntimeError>;

    /// True when the image exists locally (`rt_image_exists`).
    fn image_exists(&self, image: &str) -> Result<bool, RuntimeError>;

    /// One `--format` value from `image inspect` (`rt_image_inspect`,
    /// EGL-206-D2a).
    fn image_inspect_format(&self, image: &str, format: &str) -> Result<String, RuntimeError>;

    /// Pull the image (`rt_image_pull`, EGL-206-D2a).
    fn image_pull(&self, image: &str) -> Result<(), RuntimeError>;

    /// Build the image from a Containerfile (`rt_image_build`,
    /// EGL-222-D8). `extra_args` are appended verbatim (e.g.
    /// `--force`-class build flags).
    ///
    /// The live backend streams the build's stdout/stderr into the
    /// process's own streams (the Bash `podman build` inheritance,
    /// EGL-687 R4/F1), so build progress is visible live; its failure
    /// carries no captured `stderr` detail because the output was
    /// already shown. A fixture backend may still return a
    /// [`RuntimeError`] with detail.
    fn image_build(
        &self,
        image: &str,
        containerfile: &Path,
        context_dir: &Path,
        extra_args: &[&OsStr],
    ) -> Result<(), RuntimeError>;

    /// Every network name (`rt_network_ls`).
    fn network_ls(&self, timeout: Option<Duration>) -> Result<Vec<String>, RuntimeError>;

    /// One `network inspect` (`rt_network_inspect`); `format` renders
    /// a `--format` template when given.
    fn network_inspect(&self, network: &str, format: Option<&str>) -> Result<String, RuntimeError>;

    /// Create the network with the given subnet and gateway
    /// (`rt_network_create`).
    fn network_create(
        &self,
        network: &str,
        subnet_cidr: &str,
        gateway_ip: &str,
    ) -> Result<(), RuntimeError>;

    /// Remove the network (`rt_network_rm`).
    fn network_rm(&self, network: &str) -> Result<(), RuntimeError>;

    /// The names of running (optionally also stopped) containers
    /// (`rt_ps`).
    fn ps_names(
        &self,
        include_stopped: bool,
        timeout: Option<Duration>,
    ) -> Result<Vec<String>, RuntimeError>;

    /// Run a detached container named `name` (`rt_run`); returns the
    /// container id.
    fn run_detached(&self, name: &str, args: &[&OsStr]) -> Result<String, RuntimeError>;

    /// Remove a container by name, forcibly (`rt_rm`).
    fn rm_force(&self, name: &str) -> Result<(), RuntimeError>;

    /// Remove with the bounded retry the teardown path uses
    /// (`rt_rm` + retry).
    fn rm_force_retry(&self, name: &str) -> Result<(), RuntimeError>;

    /// Run `argv` inside the container (`rt_exec`).
    fn exec(
        &self,
        container: &str,
        argv: &[&OsStr],
        timeout: Option<Duration>,
    ) -> Result<CommandOutput, RuntimeError>;

    /// Copy files into/out of a container (`rt_cp`); the last element
    /// of `sources_and_dest` is the destination.
    fn cp(&self, sources_and_dest: &[&OsStr]) -> Result<(), RuntimeError>;

    /// Restart a container with a stop grace period (`rt_restart`).
    fn restart(&self, container: &str, grace_secs: u32) -> Result<(), RuntimeError>;

    /// Stop a container with a stop grace period (`podman stop -t`).
    ///
    /// The explicit `--replace-gateway` path uses this before
    /// `rm_force_retry` (EGL-779 D2): SIGTERM lets the image's
    /// `shutdown_lifetime` close established proxied sessions while the
    /// netns is still alive, so the peer observes the documented drop.
    /// Best-effort — the caller keeps `rm_force_retry` as the authority.
    /// The implementation bounds the runtime CLI itself (EGL-779 F8), so
    /// a runtime that accepts the stop and then wedges returns an `Err`
    /// instead of blocking the caller before the removal.
    fn stop(&self, container: &str, grace_secs: u32) -> Result<(), RuntimeError>;

    /// One `--format` value from container inspect (`rt_inspect`).
    fn inspect_format(&self, container: &str, format: &str) -> Result<String, RuntimeError>;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn command_output_success_and_display_taxonomy() {
        assert!(CommandOutput {
            status_code: Some(0),
            stdout: Vec::new(),
            stderr: Vec::new(),
        }
        .is_success());
        assert!(!CommandOutput {
            status_code: None,
            stdout: Vec::new(),
            stderr: Vec::new(),
        }
        .is_success());

        assert_eq!(
            RuntimeError::TimedOut {
                limit: Duration::from_secs(30),
                killed_after_grace: false,
            }
            .to_string(),
            "the container-runtime command did not finish within 30 seconds and was stopped"
        );
        assert_eq!(
            RuntimeError::CommandFailed {
                command: "podman network ls".to_owned(),
                status_code: Some(125),
                stderr: String::new(),
            }
            .to_string(),
            "`podman network ls` failed with exit status 125"
        );
        assert_eq!(
            RuntimeError::CommandFailed {
                command: "podman ps".to_owned(),
                status_code: None,
                stderr: String::new(),
            }
            .to_string(),
            "`podman ps` was killed by a signal"
        );
        assert_eq!(
            RuntimeError::MissingRuntime.to_string(),
            "the container runtime is not installed or not executable"
        );
    }

    #[test]
    fn command_failed_carries_trimmed_stderr_detail() {
        let err = RuntimeError::CommandFailed {
            command: "podman network inspect egresslock-main".to_owned(),
            status_code: Some(125),
            stderr: "Error: unable to connect to Podman\n".to_owned(),
        };
        assert_eq!(err.stderr_detail(), "Error: unable to connect to Podman\n");
        // Every other variant answers with the empty detail.
        assert_eq!(RuntimeError::MissingRuntime.stderr_detail(), "");
        assert_eq!(
            RuntimeError::TimedOut {
                limit: Duration::from_secs(5),
                killed_after_grace: true,
            }
            .stderr_detail(),
            ""
        );
        assert_eq!(
            RuntimeError::Unsupported("x".to_owned()).stderr_detail(),
            ""
        );
    }
}
