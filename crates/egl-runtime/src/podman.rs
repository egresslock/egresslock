//! The live `PodmanBackend` — every container-runtime call behind the
//! frozen `rt_*` vocabulary (EGL-680 D2, Chunk 1.5a).
//!
//! Bash-parity contract (`RUNTIME_BACKEND_CONTRACT.md` invariants,
//! `egresslock:1017-1215`, `tests/lib.sh:889-946`):
//!
//! - **Execution from `/`** (EGL-378, EGL-645): every spawn sets
//!   `current_dir("/")`. Rootless podman re-enters the inherited CWD
//!   at startup as the account; a directory the account cannot
//!   traverse kills the call before any work. The caller's CWD is
//!   still honored for *meaning*: the 12 path-valued podman
//!   environment variables are absolutized against the caller's CWD
//!   up front ([`absolutize_podman_env`]), so a relative value keeps
//!   its invocation-directory sense instead of silently changing
//!   once the child runs from `/`.
//! - **`O_CLOEXEC` lock safety** (EGL-227 D10, EGL-645): the engine
//!   holds its `engine.lock` `flock(2)` across the whole spawn, and
//!   the runtime child (and its daemonized `conmon`/`pasta`
//!   grandchildren) inherit **no** lock fd — Rust `std` opens files
//!   close-on-exec, and `Command` pipes are `O_CLOEXEC` on Linux.
//!   The Bash adapter needed an explicit `exec 9>&-`; here the close
//!   is the default and the engine keeps its fd.
//! - **Exact argv** pinned by real Podman and `tests/lib.sh`:
//!   singular `{{.Name}}` on `network ls` (ARC-67-D1), `--format`
//!   before the name on `network inspect` but after it on
//!   `inspect`, `-a` before `--format` on `ps`, `-t` immediately
//!   after `build` (EGL-38), `-d --name` on `run`.
//! - **In-process timeout** (D1, EGL-78 / EGL-415 / EGL-519): bounded
//!   calls poll `try_wait()` against a monotonic deadline while
//!   scoped reader threads drain `stdout`/`stderr` (a full 64 KiB
//!   pipe can never wedge the wait); on expiry the child's process
//!   group gets `SIGTERM`, then up to 1 s grace, then `SIGKILL` via
//!   [`egl_sys::process::signal_process_group`], then an
//!   unconditional `wait()` reap — zero `timeout(1)` host
//!   dependency, `timeout -k 1` parity (helpers cannot hold the
//!   capture pipes past the bound).
//! - **stderr preservation** (D2): a failed command's stderr is kept
//!   (trimmed, lossy UTF-8) on [`RuntimeError::CommandFailed`] via
//!   [`RuntimeError::stderr_detail`], so diagnostics quote podman's
//!   own wording without re-running the command.
//! - **build-output inheritance** (EGL-687 R4/F1): `image_build`
//!   streams podman's stdout/stderr into the engine's own streams
//!   (the Bash `rt_image_build` inheritance) instead of capturing
//!   them — build progress is visible live and the failure hint's
//!   "build output above" is true for both streams.

use std::collections::BTreeMap;
use std::ffi::{OsStr, OsString};
use std::io::{self, Read, Write};
use std::os::unix::process::{CommandExt, ExitStatusExt};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use egl_sys::process::{signal_process_group, ProcessSignal};

use crate::backend::{CommandOutput, RuntimeBackend, RuntimeError};
use crate::bins::{absolutize, is_executable_file, split_path};
use crate::capabilities::{BackendCapability, REQUIRED_CAPABILITIES};
use crate::podman_env::absolutize_podman_env;

/// The `SIGTERM` -> `SIGKILL` grace period — GNU `timeout -k 1`
/// parity (D1).
const KILL_GRACE: Duration = Duration::from_secs(1);

/// Wall-clock allowance on top of `podman stop -t <grace>` before the
/// in-process watchdog treats the CLI as wedged (EGL-779 F8). The
/// runtime spends up to `<grace>` seconds inside its own
/// SIGTERM->SIGKILL escalation, so the bound is the grace plus this
/// allowance; a stalled runtime then returns a best-effort `Err`
/// instead of hanging the replace before `rm -f`.
const STOP_DEADLINE_SLACK: Duration = Duration::from_secs(1);

/// First `try_wait()` poll backoff; grows 2 ms -> 5 ms -> 15 ms.
const POLL_BACKOFF_START: Duration = Duration::from_millis(2);
const POLL_BACKOFF_STEP: Duration = Duration::from_millis(5);
const POLL_BACKOFF_CAP: Duration = Duration::from_millis(15);

/// Linux `ETXTBSY` — `execve` refuses a binary held open for write.
/// Arch-invariant across every Linux ABI (EGL-683 D1).
const ETXTBSY_ERRNO: i32 = 26;
/// Bounded `ETXTBSY` spawn retries: transient sibling-fork write-fd
/// races clear in microseconds; a genuinely busy runtime must fail
/// closed instead of spinning (R1).
const ETXTBSY_MAX_RETRIES: u32 = 50;
const ETXTBSY_RETRY_SLEEP: Duration = Duration::from_millis(2);

/// Map a runtime-spawn failure to its fail-closed error: a missing
/// or unrunnable runtime is [`RuntimeError::MissingRuntime`],
/// everything else (an exhausted `ETXTBSY` budget included) is
/// [`RuntimeError::Unsupported`] naming the raw spawn error.
fn spawn_error(e: io::Error) -> RuntimeError {
    match e.kind() {
        io::ErrorKind::NotFound | io::ErrorKind::PermissionDenied => RuntimeError::MissingRuntime,
        _ => RuntimeError::Unsupported(format!("spawning the container runtime: {e}")),
    }
}

/// The live podman runtime adapter.
///
/// Construct with [`PodmanBackend::from_process_env`] (the real
/// process environment and CWD) or [`PodmanBackend::new`] (a
/// deterministic caller CWD and environment map — the unit-test seam).
/// Construction is infallible: a missing runtime binary is a
/// [`RuntimeBackend::have_runtime`] answer of `false`, and any spawn
/// then fails closed as [`RuntimeError::MissingRuntime`].
pub struct PodmanBackend {
    /// The caller's working directory — the invocation-directory
    /// basis for relative `PATH` entries and podman's path-valued
    /// environment settings (EGL-378). Kept for diagnostics and
    /// re-resolution.
    #[allow(dead_code)]
    caller_cwd: PathBuf,
    /// The child's complete environment, already absolutized
    /// (EGL-378) — passed verbatim with `env_clear()`.
    env: BTreeMap<String, OsString>,
    /// The resolved runtime program (an absolute path when the
    /// `PATH` search found one, else the bare `podman` word — a
    /// spawn then fails closed as [`RuntimeError::MissingRuntime`]).
    podman_program: OsString,
    /// Whether the `PATH` search found an executable `podman`
    /// (`rt_have_runtime` parity).
    runtime_present: bool,
}

impl PodmanBackend {
    /// The deterministic constructor: absolutize podman's path-valued
    /// environment against `caller_cwd` (EGL-378) and resolve the
    /// `podman` program against the map's `PATH` (relative `PATH`
    /// entries resolve against `caller_cwd`, so a test or user `PATH`
    /// containing a relative dir still finds the runtime once every
    /// command executes from `/`).
    #[must_use]
    pub fn new(caller_cwd: PathBuf, raw_env: BTreeMap<String, OsString>) -> Self {
        let mut env = raw_env;
        absolutize_podman_env(&caller_cwd, &mut env);
        let (podman_program, runtime_present) = resolve_podman_program(&caller_cwd, &env);
        Self {
            caller_cwd,
            env,
            podman_program,
            runtime_present,
        }
    }

    /// Build from the real process state: the caller's CWD and the
    /// full inherited environment.
    ///
    /// # Errors
    /// [`RuntimeError::Unsupported`] when the working directory
    /// cannot be resolved — the seam needs it to keep path-valued
    /// runtime settings at their invocation-directory meaning.
    pub fn from_process_env() -> Result<Self, RuntimeError> {
        let cwd = std::env::current_dir().map_err(|e| {
            RuntimeError::Unsupported(format!(
                "resolving the caller's working directory ({e}); it is needed to keep the \
                 runtime's path-valued environment settings at their invocation-directory meaning"
            ))
        })?;
        // Env names that are not valid UTF-8 cannot be podman's
        // well-known settings keys; keep the map keyed by `String` and
        // skip those (their values are passed through no other way).
        let env: BTreeMap<String, OsString> = std::env::vars_os()
            .filter_map(|(name, value)| name.into_string().ok().map(|name| (name, value)))
            .collect();
        Ok(Self::new(cwd, env))
    }

    /// The unified spawn engine: one `podman` child from `/`, with
    /// piped stdout/stderr drained concurrently and an optional
    /// monotonic deadline enforced in-process (D1).
    ///
    /// `subargs` is the argv after the program word; `stdin` is the
    /// fd-0 payload for `unshare_netns_stdin` (`nft -f -` reads an
    /// already-open descriptor — EGL-652), else the child takes no
    /// stdin. The returned [`CommandOutput`] is raw — interpretation
    /// (exit-status mapping, trailing-newline trimming) belongs to
    /// the trait methods.
    fn run_podman(
        &self,
        subargs: &[&OsStr],
        timeout: Option<Duration>,
        stdin: Option<&[u8]>,
    ) -> Result<CommandOutput, RuntimeError> {
        ensure_root_accessible()?;
        let mut command = Command::new(&self.podman_program);
        command
            .args(subargs)
            .current_dir("/")
            .env_clear()
            .envs(&self.env)
            // A bounded command gets its own process group so a
            // timeout can terminate helpers that inherited the
            // capture pipes (GNU `timeout(1)` parity, EGL-702): a
            // watchdog that only killed the direct child still
            // waited on the pipe EOF for the helper's lifetime.
            .process_group(0)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .stdin(if stdin.is_some() {
                Stdio::piped()
            } else {
                Stdio::null()
            });
        let mut child = spawn_with_etxtbsy_retry(command)?;
        wait_with_pipes(&mut child, timeout, stdin)
    }

    /// One runtime command whose output is INHERITED rather than
    /// captured — the Bash `rt_in_root` stream inheritance for
    /// `podman build` (`rt_image_build`).
    ///
    /// The build runs for minutes and writes its step/`apt`
    /// diagnostics to both pipes; capturing them until completion
    /// hides all progress and, on failure, drops the stdout half of
    /// the evidence the retry hint points at (EGL-687 R4/F1). The
    /// returned failure therefore carries no stderr detail: the
    /// operator already saw the live output above the error line.
    fn stream_podman(&self, subargs: &[&OsStr]) -> Result<(), RuntimeError> {
        ensure_root_accessible()?;
        let mut command = Command::new(&self.podman_program);
        command
            .args(subargs)
            .current_dir("/")
            .env_clear()
            .envs(&self.env)
            .stdout(Stdio::inherit())
            .stderr(Stdio::inherit())
            .stdin(Stdio::null());
        let mut child = spawn_with_etxtbsy_retry(command)?;
        let status = child.wait().map_err(wait_failure)?;
        if status.success() {
            return Ok(());
        }
        Err(command_failed(
            subargs,
            status
                .code()
                .or_else(|| status.signal().map(|signal| 128 + signal)),
            b"",
        ))
    }

    /// One runtime command that must succeed: the raw output on
    /// status 0, [`RuntimeError::CommandFailed`] (stderr preserved)
    /// on every other completion.
    fn checked(
        &self,
        subargs: &[&OsStr],
        timeout: Option<Duration>,
    ) -> Result<CommandOutput, RuntimeError> {
        let out = self.run_podman(subargs, timeout, None)?;
        if out.is_success() {
            return Ok(out);
        }
        Err(command_failed(subargs, out.status_code, &out.stderr))
    }

    /// One string-returning command (`$(...)` parity: trailing
    /// newlines stripped from the capture).
    fn string_call(&self, subargs: &[&OsStr]) -> Result<String, RuntimeError> {
        let out = self.checked(subargs, None)?;
        Ok(trim_trailing_newlines(&out.stdout))
    }
}

/// Resolve the `podman` program word from the map's `PATH`
/// (`rt_have_runtime` parity, D2): the first executable regular file
/// named `podman`, with relative `PATH` entries absolutized against
/// the caller's CWD so the child's later `chdir("/")` cannot strand
/// them. Returns the bare `"podman"` word plus `false` when nothing
/// matched.
fn resolve_podman_program(caller_cwd: &Path, env: &BTreeMap<String, OsString>) -> (OsString, bool) {
    if let Some(path_value) = env.get("PATH") {
        for dir in split_path(&path_value.to_string_lossy()) {
            let candidate = absolutize(PathBuf::from(dir).join("podman"), caller_cwd);
            if is_executable_file(&candidate) {
                return (candidate.into_os_string(), true);
            }
        }
    }
    (OsString::from("podman"), false)
}

/// EGL-378-D1: every runtime command runs from `/`. A `/` the account
/// cannot even stat is a broken host — refuse before any spawn, fail
/// closed (the Bash `cd / ||` guard).
fn ensure_root_accessible() -> Result<(), RuntimeError> {
    std::fs::metadata("/").map(|_| ()).map_err(|e| {
        RuntimeError::Unsupported(format!(
            "running the container runtime from / because the host root directory is not \
             accessible as this account ({e}); check that / is accessible as this account: \
             ls /; if that fails the host root is broken — repair it, then re-run (this is \
             not a kit reinstall)"
        ))
    })
}

/// Spawn with the EGL-683 D1 `ETXTBSY` retry budget.
///
/// On Linux, a sibling thread's fork can briefly clone an open write
/// descriptor onto a freshly written (mock) runtime binary; `execve`
/// then fails `ETXTBSY` until the forked child reaches its own
/// `execve` and `O_CLOEXEC` drops the copy (typically
/// microseconds). Retry only that transient window with a bounded
/// budget, then fail closed as before — a runtime held open for
/// write indefinitely still fails.
fn spawn_with_etxtbsy_retry(mut command: Command) -> Result<Child, RuntimeError> {
    // EGL-701 F9 / EGL-707 D6: reset the inherited termination
    // dispositions in the child before `execve`, so a cgroup/group
    // signal in the fork→exec window cannot run this process's armed
    // cleanup (including the signal-time disclosure writes) twice.
    egl_sys::signal::reset_child_dispositions_on_exec(&mut command);
    // EGL-743 P1: the test-only probe registers *second*, so it runs
    // after the reset above. Deleting the reset call leaves the probe
    // delivering SIGTERM to a child that still holds this process's
    // handler and armed slots — the leak the P1 leg must observe.
    #[cfg(test)]
    {
        egl_sys::signal::stage_test_fork_window_sigterm(&mut command);
    }
    for _ in 0..ETXTBSY_MAX_RETRIES {
        match command.spawn() {
            Ok(spawned) => return Ok(spawned),
            Err(e) if e.raw_os_error() == Some(ETXTBSY_ERRNO) => {
                std::thread::sleep(ETXTBSY_RETRY_SLEEP);
            }
            Err(e) => return Err(spawn_error(e)),
        }
    }
    // Budget spent: still busy — one last attempt maps the error
    // (ETXTBSY included) to the fail-closed verdict.
    command.spawn().map_err(spawn_error)
}

/// The bounded wait: concurrent pipe drains plus the in-process
/// `SIGTERM` -> 1 s -> `SIGKILL` escalation (D1, EGL-78).
///
/// Unbounded (`timeout == None`) is a plain blocking `wait()`. Bounded
/// polls `try_wait()` with 2 -> 5 -> 15 ms backoff against a
/// monotonic deadline; on expiry the child is asked to exit
/// (`SIGTERM`), given [`KILL_GRACE`] to comply, killed (`SIGKILL`) if
/// it does not, and reaped unconditionally — then the call fails as
/// [`RuntimeError::TimedOut`] regardless of how the child left, the
/// `timeout(1)` rc-124 parity. `killed_after_grace` records whether
/// the `SIGKILL` was actually needed (`EGL-583`), so callers can
/// distinguish a TERM-ignoring hang from a prompt timeout.
///
/// A signal death that is NOT this bounded escalation (an external
/// `kill -9` mid-window, for example) surfaces as the shell-compatible
/// `128 + signal` status code via `ExitStatusExt::signal()` — never as
/// a `TimedOut`.
fn wait_with_pipes(
    child: &mut Child,
    timeout: Option<Duration>,
    stdin: Option<&[u8]>,
) -> Result<CommandOutput, RuntimeError> {
    let child_stdin = child.stdin.take();
    let child_stdout = child.stdout.take();
    let child_stderr = child.stderr.take();

    std::thread::scope(|scope| -> Result<CommandOutput, RuntimeError> {
        // The stdin writer owns the pipe: write, then drop -> EOF for
        // `nft -f -`. A `BrokenPipe` means the child exited early —
        // the bytes that mattered were delivered or unwanted.
        if let Some(mut pipe) = child_stdin {
            scope.spawn(move || {
                if let Some(bytes) = stdin {
                    let _ = pipe.write_all(bytes);
                }
            });
        }
        // Reader threads run concurrently with the wait so a full
        // 64 KiB pipe can never deadlock the deadline; a read error
        // keeps the partial bytes (the exit status carries the
        // failure, exactly like a Bash `$(...)` capture).
        let stdout_reader = child_stdout.map(|mut pipe| {
            scope.spawn(move || {
                let mut bytes = Vec::new();
                let _ = pipe.read_to_end(&mut bytes);
                bytes
            })
        });
        let stderr_reader = child_stderr.map(|mut pipe| {
            scope.spawn(move || {
                let mut bytes = Vec::new();
                let _ = pipe.read_to_end(&mut bytes);
                bytes
            })
        });

        let status = match timeout {
            None => child.wait().map_err(wait_failure)?,
            Some(limit) => {
                let deadline = Instant::now() + limit;
                let mut backoff = POLL_BACKOFF_START;
                loop {
                    if let Some(status) = child.try_wait().map_err(wait_failure)? {
                        break status;
                    }
                    let now = Instant::now();
                    if now >= deadline {
                        // Deadline exceeded: escalate, reap, fail —
                        // even a child that exits during the grace
                        // still timed out (rc-124 parity).
                        let _ = signal_process_group(child.id(), ProcessSignal::Terminate);
                        let grace_end = now + KILL_GRACE;
                        let mut grace_backoff = POLL_BACKOFF_START;
                        while Instant::now() < grace_end {
                            if child.try_wait().map_err(wait_failure)?.is_some() {
                                break;
                            }
                            sleep_at_most(grace_backoff, grace_end);
                            grace_backoff = grow_backoff(grace_backoff);
                        }
                        let killed_after_grace = child.try_wait().map_err(wait_failure)?.is_none();
                        if killed_after_grace {
                            let _ = signal_process_group(child.id(), ProcessSignal::Kill);
                        }
                        // Reap unconditionally: no zombie left behind.
                        let _ = child.wait();
                        return Err(RuntimeError::TimedOut {
                            limit,
                            killed_after_grace,
                        });
                    }
                    sleep_at_most(backoff, deadline);
                    backoff = grow_backoff(backoff);
                }
            }
        };

        let stdout = stdout_reader
            .and_then(|handle| handle.join().ok())
            .unwrap_or_default();
        let stderr = stderr_reader
            .and_then(|handle| handle.join().ok())
            .unwrap_or_default();
        // EGL-687 D2: a signal death reports the shell-compatible
        // `128 + signal` (e.g. `137` for an external `SIGKILL`), so a
        // probe killed mid-window is distinguishable from a clean rc
        // and from the bounded Timeout path.
        Ok(CommandOutput {
            status_code: status
                .code()
                .or_else(|| status.signal().map(|signal| 128 + signal)),
            stdout,
            stderr,
        })
    })
}

/// A `wait`/`try_wait` failure is a spawn-class breakage: the command
/// never produced a trustworthy status, so nothing here may guess one.
fn wait_failure(e: io::Error) -> RuntimeError {
    RuntimeError::Unsupported(format!("waiting for the container runtime child: {e}"))
}

/// Sleep `backoff`, never past `deadline`.
fn sleep_at_most(backoff: Duration, deadline: Instant) {
    let now = Instant::now();
    if now < deadline {
        std::thread::sleep(backoff.min(deadline.saturating_duration_since(now)));
    }
}

/// The 2 ms -> 5 ms -> 15 ms poll ladder.
fn grow_backoff(backoff: Duration) -> Duration {
    match backoff {
        POLL_BACKOFF_START => POLL_BACKOFF_STEP,
        POLL_BACKOFF_STEP => POLL_BACKOFF_CAP,
        _ => POLL_BACKOFF_CAP,
    }
}

/// The `RuntimeError::CommandFailed` for one failed completion, with
/// the command rendered as `podman <subargs...>` (the frozen
/// diagnostic spelling) and stderr kept as trimmed lossy UTF-8.
fn command_failed(subargs: &[&OsStr], status_code: Option<i32>, stderr: &[u8]) -> RuntimeError {
    RuntimeError::CommandFailed {
        command: command_string(subargs),
        status_code,
        stderr: String::from_utf8_lossy(stderr).trim().to_owned(),
    }
}

/// `podman <subargs...>`, space-joined lossily — the `command` field
/// Bash diagnostics quote.
fn command_string(subargs: &[&OsStr]) -> String {
    let mut rendered = String::from("podman");
    for arg in subargs {
        rendered.push(' ');
        rendered.push_str(&arg.to_string_lossy());
    }
    rendered
}

/// Strip trailing newlines from a command-substitution-style capture
/// (`$(...)` parity): every trailing `\n` goes, taking a directly
/// preceding `\r` with it.
fn trim_trailing_newlines(bytes: &[u8]) -> String {
    let mut end = bytes.len();
    while end > 0 && bytes[end - 1] == b'\n' {
        end -= 1;
        if end > 0 && bytes[end - 1] == b'\r' {
            end -= 1;
        }
    }
    String::from_utf8_lossy(&bytes[..end]).into_owned()
}

/// Split a name-listing capture into non-empty lines.
fn output_lines(bytes: &[u8]) -> Vec<String> {
    String::from_utf8_lossy(bytes)
        .lines()
        .filter(|line| !line.is_empty())
        .map(str::to_owned)
        .collect()
}

impl RuntimeBackend for PodmanBackend {
    fn have_runtime(&self) -> bool {
        self.runtime_present
    }

    fn capabilities(&self) -> &'static [BackendCapability] {
        REQUIRED_CAPABILITIES
    }

    fn version(&self) -> Result<String, RuntimeError> {
        self.string_call(&[OsStr::new("--version")])
    }

    fn network_backend_info(&self) -> Result<String, RuntimeError> {
        self.string_call(&[
            OsStr::new("info"),
            OsStr::new("--format"),
            OsStr::new("{{.Host.NetworkBackend}}"),
        ])
    }

    fn unshare_netns_stdin(
        &self,
        argv: &[&OsStr],
        timeout: Option<Duration>,
        stdin: Option<&[u8]>,
    ) -> Result<CommandOutput, RuntimeError> {
        let mut subargs = vec![OsStr::new("unshare"), OsStr::new("--rootless-netns")];
        subargs.extend(argv.iter().copied());
        self.run_podman(&subargs, timeout, stdin)
    }

    fn image_exists(&self, image: &str) -> Result<bool, RuntimeError> {
        let subargs = [OsStr::new("image"), OsStr::new("exists"), OsStr::new(image)];
        let out = self.run_podman(&subargs, None, None)?;
        match out.status_code {
            Some(0) => Ok(true),
            Some(1) => Ok(false),
            // rc 125 (broken store/daemon) must not masquerade as a
            // clean boolean: callers that only need "missing" use
            // `.unwrap_or(false)`; callers that care inspect the error.
            status => Err(command_failed(&subargs, status, &out.stderr)),
        }
    }

    fn image_inspect_format(&self, image: &str, format: &str) -> Result<String, RuntimeError> {
        self.string_call(&[
            OsStr::new("image"),
            OsStr::new("inspect"),
            OsStr::new("--format"),
            OsStr::new(format),
            OsStr::new(image),
        ])
    }

    fn image_pull(&self, image: &str) -> Result<(), RuntimeError> {
        self.checked(&[OsStr::new("pull"), OsStr::new(image)], None)
            .map(|_| ())
    }

    fn image_build(
        &self,
        image: &str,
        containerfile: &Path,
        context_dir: &Path,
        extra_args: &[&OsStr],
    ) -> Result<(), RuntimeError> {
        // EGL-38: `-t` immediately after `build` is pinned by
        // tests/test-kit.sh; `--format docker` keeps one artifact
        // shape; extra flags append verbatim.
        let mut subargs = vec![
            OsStr::new("build"),
            OsStr::new("-t"),
            OsStr::new(image),
            OsStr::new("--format"),
            OsStr::new("docker"),
            OsStr::new("-f"),
            containerfile.as_os_str(),
            context_dir.as_os_str(),
        ];
        subargs.extend(extra_args.iter().copied());
        // EGL-687 R4/F1: Bash `rt_image_build` inherits stdout/stderr,
        // so step/apt progress is live and "build output above" holds
        // for both streams on failure. Capture would hide progress
        // and silently drop podman's stdout diagnostics.
        self.stream_podman(&subargs)
    }

    fn network_ls(&self, timeout: Option<Duration>) -> Result<Vec<String>, RuntimeError> {
        // ARC-67-D1: `{{.Name}}` singular — `{{.Names}}` is the ps
        // field and real podman errors on it.
        let out = self.checked(
            &[
                OsStr::new("network"),
                OsStr::new("ls"),
                OsStr::new("--format"),
                OsStr::new("{{.Name}}"),
            ],
            timeout,
        )?;
        Ok(output_lines(&out.stdout))
    }

    fn network_inspect(&self, network: &str, format: Option<&str>) -> Result<String, RuntimeError> {
        // `--format <tpl>` BEFORE the name (tests/lib.sh:1651 pins
        // the flag order).
        let subargs = match format {
            Some(tpl) => vec![
                OsStr::new("network"),
                OsStr::new("inspect"),
                OsStr::new("--format"),
                OsStr::new(tpl),
                OsStr::new(network),
            ],
            None => vec![
                OsStr::new("network"),
                OsStr::new("inspect"),
                OsStr::new(network),
            ],
        };
        let out = self.checked(&subargs, None)?;
        Ok(trim_trailing_newlines(&out.stdout))
    }

    fn network_create(
        &self,
        network: &str,
        subnet_cidr: &str,
        gateway_ip: &str,
    ) -> Result<(), RuntimeError> {
        self.checked(
            &[
                OsStr::new("network"),
                OsStr::new("create"),
                OsStr::new("--subnet"),
                OsStr::new(subnet_cidr),
                OsStr::new("--gateway"),
                OsStr::new(gateway_ip),
                OsStr::new(network),
            ],
            None,
        )
        .map(|_| ())
    }

    fn network_rm(&self, network: &str) -> Result<(), RuntimeError> {
        self.checked(
            &[OsStr::new("network"), OsStr::new("rm"), OsStr::new(network)],
            None,
        )
        .map(|_| ())
    }

    fn ps_names(
        &self,
        include_stopped: bool,
        timeout: Option<Duration>,
    ) -> Result<Vec<String>, RuntimeError> {
        // `-a` BEFORE `--format` (tests/lib.sh:1824/1832 pins the
        // order).
        let subargs = if include_stopped {
            vec![
                OsStr::new("ps"),
                OsStr::new("-a"),
                OsStr::new("--format"),
                OsStr::new("{{.Names}}"),
            ]
        } else {
            vec![
                OsStr::new("ps"),
                OsStr::new("--format"),
                OsStr::new("{{.Names}}"),
            ]
        };
        let out = self.checked(&subargs, timeout)?;
        Ok(output_lines(&out.stdout))
    }

    fn run_detached(&self, name: &str, args: &[&OsStr]) -> Result<String, RuntimeError> {
        let mut subargs = vec![
            OsStr::new("run"),
            OsStr::new("-d"),
            OsStr::new("--name"),
            OsStr::new(name),
        ];
        subargs.extend(args.iter().copied());
        let out = self.checked(&subargs, None)?;
        Ok(trim_trailing_newlines(&out.stdout))
    }

    fn rm_force(&self, name: &str) -> Result<(), RuntimeError> {
        self.checked(
            &[OsStr::new("rm"), OsStr::new("-f"), OsStr::new(name)],
            None,
        )
        .map(|_| ())
    }

    fn rm_force_retry(&self, name: &str) -> Result<(), RuntimeError> {
        // EGL-97: a conmon-wedged container often removes cleanly on
        // a retry; "gone from a readable ps listing" is success; an
        // unreadable probe retries too (fail closed). Two preliminary
        // attempts, then one final rm whose result is the caller's.
        for _ in 0..2 {
            if self.rm_force(name).is_ok() {
                return Ok(());
            }
            if let Ok(names) = self.ps_names(true, None) {
                if !names.iter().any(|n| n == name) {
                    return Ok(());
                }
            }
            std::thread::sleep(Duration::from_millis(500));
        }
        self.rm_force(name)
    }

    fn exec(
        &self,
        container: &str,
        argv: &[&OsStr],
        timeout: Option<Duration>,
    ) -> Result<CommandOutput, RuntimeError> {
        let mut subargs = vec![OsStr::new("exec"), OsStr::new(container)];
        subargs.extend(argv.iter().copied());
        // Raw output: the caller owns the status interpretation
        // (`rt_exec` parity — the rc is the caller's to check).
        self.run_podman(&subargs, timeout, None)
    }

    fn cp(&self, sources_and_dest: &[&OsStr]) -> Result<(), RuntimeError> {
        let mut subargs = vec![OsStr::new("cp")];
        subargs.extend(sources_and_dest.iter().copied());
        self.checked(&subargs, None).map(|_| ())
    }

    fn restart(&self, container: &str, grace_secs: u32) -> Result<(), RuntimeError> {
        self.checked(
            &[
                OsStr::new("restart"),
                OsStr::new("-t"),
                OsStr::new(grace_secs.to_string().as_str()),
                OsStr::new(container),
            ],
            None,
        )
        .map(|_| ())
    }

    fn stop(&self, container: &str, grace_secs: u32) -> Result<(), RuntimeError> {
        // EGL-779 D2: `podman stop -t <grace>` (the same SIGTERM-then-
        // SIGKILL shape as `restart -t`, without the start). The
        // caller treats a failure as best-effort.
        //
        // EGL-779 F8: `-t` bounds only Podman's container-stop grace,
        // not the CLI itself. Give the spawn the in-process watchdog
        // (grace + CLI slack) so a wedged runtime returns a tolerated
        // `Err` and the caller still reaches `rm_force_retry`.
        let limit = Duration::from_secs(u64::from(grace_secs)) + STOP_DEADLINE_SLACK;
        self.checked(
            &[
                OsStr::new("stop"),
                OsStr::new("-t"),
                OsStr::new(grace_secs.to_string().as_str()),
                OsStr::new(container),
            ],
            Some(limit),
        )
        .map(|_| ())
    }

    fn inspect_format(&self, container: &str, format: &str) -> Result<String, RuntimeError> {
        // The container name BEFORE `--format` (tests/lib.sh:1846
        // pins the flag order — the opposite of network inspect).
        self.string_call(&[
            OsStr::new("inspect"),
            OsStr::new(container),
            OsStr::new("--format"),
            OsStr::new(format),
        ])
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::ops::Deref;
    use std::os::unix::fs::PermissionsExt;
    use std::sync::atomic::{AtomicU64, Ordering};

    /// Unique scratch-dir sequence — per process, monotonic, and
    /// distinct for every call (the old `line!()` inside the helper
    /// was the constant 660 for every caller, so same-named tags
    /// collided across parallel runs; EGL-683 D1).
    static SCRATCH_SEQ: AtomicU64 = AtomicU64::new(0);

    /// A unique scratch dir per test and call, deleted (with its
    /// contents) when the binding drops.
    fn scratch_dir(tag: &str) -> ScratchDir {
        let dir = std::env::temp_dir().join(format!(
            "egl-podman-{tag}-{}-{}",
            std::process::id(),
            SCRATCH_SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir_all(&dir).expect("scratch dir");
        ScratchDir(dir)
    }

    /// RAII guard keeping [`scratch_dir`]'s cleanup honest: tests
    /// bind it for their whole body, so no `egl-podman-*` residue
    /// survives the suite (EGL-683 D1).
    struct ScratchDir(PathBuf);

    impl Deref for ScratchDir {
        type Target = Path;

        fn deref(&self) -> &Path {
            &self.0
        }
    }

    impl Drop for ScratchDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    /// Write an executable fake `podman` into `dir` and return it.
    fn write_podman(dir: &Path, body: &str) -> PathBuf {
        let path = dir.join("podman");
        // EGL-683 D1: write, fsync, and CLOSE before the chmod — the
        // write descriptor must be gone before any thread can execve
        // this path (a fork racing the close clones it and makes
        // every other thread's execve fail ETXTBSY).
        let mut file = fs::File::create(&path).expect("create mock podman");
        file.write_all(format!("#!/bin/sh\n{body}").as_bytes())
            .expect("write mock podman");
        file.sync_all().expect("sync mock podman");
        drop(file);
        let mut perms = fs::metadata(&path).unwrap().permissions();
        perms.set_mode(0o755);
        fs::set_permissions(&path, perms).unwrap();
        path
    }

    /// The env map for a backend whose `PATH` starts at `bin_dir`.
    fn env_with_path(bin_dir: &Path, pairs: &[(&str, &str)]) -> BTreeMap<String, OsString> {
        let mut env = BTreeMap::new();
        env.insert(
            "PATH".to_owned(),
            OsString::from(format!("{}:/usr/bin:/bin", bin_dir.display())),
        );
        for (key, value) in pairs {
            env.insert((*key).to_owned(), OsString::from(*value));
        }
        env
    }

    /// A mock that logs `PWD` plus its argv and answers every method
    /// with a canned success/shape.
    const CANNED_MOCK: &str = r#"
[ -n "${EGLTEST_LOG:-}" ] && { printf '%s\n' "$PWD"; printf '%s\n' "$@"; } >> "$EGLTEST_LOG"
case "$1" in
  --version) echo "podman version 5.4.0"; exit 0;;
  info) echo netavark; exit 0;;
  unshare) [ -n "${EGLTEST_UNSHARE_STDIN:-}" ] && cat > "$EGLTEST_UNSHARE_STDIN"; exit 0;;
  image) case "$2" in
      exists) exit 0;;
      inspect) echo img-field; exit 0;;
  esac;;
  pull) exit 0;;
  build) exit 0;;
  network) case "$2" in
      ls) printf 'net-a\nnet-b\n'; exit 0;;
      inspect) echo net-json; exit 0;;
      create|rm) exit 0;;
  esac;;
  ps) printf 'c1\nc2\n'; exit 0;;
  run) echo deadbeef; exit 0;;
  rm) exit 0;;
  exec) exit 0;;
  cp) exit 0;;
  restart) exit 0;;
  stop) exit 0;;
  inspect) echo ctr-field; exit 0;;
esac
echo "mock podman: unsupported invocation: $*" >&2
exit 2
"#;

    #[test]
    fn every_method_spawns_the_exact_frozen_argv_from_root() {
        let dir = scratch_dir("argv");
        write_podman(&dir, CANNED_MOCK);
        let log = dir.join("argv.log");
        let env = env_with_path(
            &dir,
            &[("EGLTEST_LOG", log.to_str().expect("log path utf-8"))],
        );
        let backend = PodmanBackend::new(PathBuf::from("/nonexistent-cwd"), env);
        assert!(backend.have_runtime());
        assert_eq!(backend.capabilities(), REQUIRED_CAPABILITIES.as_slice());

        // Presence / metadata.
        assert_eq!(backend.version().unwrap(), "podman version 5.4.0");
        assert_eq!(backend.network_backend_info().unwrap(), "netavark");
        // Netns execution (the no-stdin trait default delegates).
        let out = backend
            .unshare_netns(
                &[OsStr::new("nft"), OsStr::new("-f"), OsStr::new("-")],
                None,
            )
            .unwrap();
        assert!(out.is_success());
        // Images.
        assert!(backend.image_exists("alpine:3.22").unwrap());
        assert_eq!(
            backend
                .image_inspect_format("alpine:3.22", "{{.Id}}")
                .unwrap(),
            "img-field"
        );
        backend.image_pull("alpine:3.22").unwrap();
        backend
            .image_build(
                "gw:latest",
                Path::new("/cf"),
                Path::new("/ctx"),
                &[OsStr::new("--no-cache")],
            )
            .unwrap();
        // Networks.
        assert_eq!(
            backend.network_ls(Some(Duration::from_secs(5))).unwrap(),
            vec!["net-a".to_owned(), "net-b".to_owned()]
        );
        assert_eq!(
            backend
                .network_inspect("egresslock-main", Some("{{.NetworkInterface}}"))
                .unwrap(),
            "net-json"
        );
        assert_eq!(
            backend.network_inspect("egresslock-main", None).unwrap(),
            "net-json"
        );
        backend
            .network_create("egresslock-main", "10.10.0.0/24", "10.10.0.1")
            .unwrap();
        backend.network_rm("egresslock-main").unwrap();
        // Containers.
        assert_eq!(
            backend.ps_names(false, None).unwrap(),
            vec!["c1".to_owned(), "c2".to_owned()]
        );
        assert_eq!(
            backend
                .ps_names(true, Some(Duration::from_secs(5)))
                .unwrap(),
            vec!["c1".to_owned(), "c2".to_owned()]
        );
        assert_eq!(
            backend
                .run_detached(
                    "egresslock-anchor-main",
                    &[
                        OsStr::new("--network"),
                        OsStr::new("n"),
                        OsStr::new("--ip"),
                        OsStr::new("10.10.0.2"),
                    ],
                )
                .unwrap(),
            "deadbeef"
        );
        backend.rm_force("egresslock-anchor-main").unwrap();
        let exec_out = backend
            .exec("c1", &[OsStr::new("true")], Some(Duration::from_secs(3)))
            .unwrap();
        assert!(exec_out.is_success());
        backend.cp(&[OsStr::new("a"), OsStr::new("b")]).unwrap();
        backend.restart("c1", 10).unwrap();
        backend.stop("c1", 10).unwrap();
        assert_eq!(
            backend.inspect_format("c1", "{{.State.Running}}").unwrap(),
            "ctr-field"
        );
        // The retry loop's first rm succeeds against the canned mock.
        backend.rm_force_retry("c1").unwrap();

        let log_text = fs::read_to_string(&log).expect("argv log readable");
        let expected: Vec<&str> = vec![
            // Every call starts from /.
            "/",
            "--version",
            "/",
            "info",
            "--format",
            "{{.Host.NetworkBackend}}",
            "/",
            "unshare",
            "--rootless-netns",
            "nft",
            "-f",
            "-",
            "/",
            "image",
            "exists",
            "alpine:3.22",
            "/",
            "image",
            "inspect",
            "--format",
            "{{.Id}}",
            "alpine:3.22",
            "/",
            "pull",
            "alpine:3.22",
            "/",
            "build",
            "-t",
            "gw:latest",
            "--format",
            "docker",
            "-f",
            "/cf",
            "/ctx",
            "--no-cache",
            "/",
            "network",
            "ls",
            "--format",
            "{{.Name}}",
            "/",
            "network",
            "inspect",
            "--format",
            "{{.NetworkInterface}}",
            "egresslock-main",
            "/",
            "network",
            "inspect",
            "egresslock-main",
            "/",
            "network",
            "create",
            "--subnet",
            "10.10.0.0/24",
            "--gateway",
            "10.10.0.1",
            "egresslock-main",
            "/",
            "network",
            "rm",
            "egresslock-main",
            "/",
            "ps",
            "--format",
            "{{.Names}}",
            "/",
            "ps",
            "-a",
            "--format",
            "{{.Names}}",
            "/",
            "run",
            "-d",
            "--name",
            "egresslock-anchor-main",
            "--network",
            "n",
            "--ip",
            "10.10.0.2",
            "/",
            "rm",
            "-f",
            "egresslock-anchor-main",
            "/",
            "exec",
            "c1",
            "true",
            "/",
            "cp",
            "a",
            "b",
            "/",
            "restart",
            "-t",
            "10",
            "c1",
            "/",
            "stop",
            "-t",
            "10",
            "c1",
            "/",
            "inspect",
            "c1",
            "--format",
            "{{.State.Running}}",
            "/",
            "rm",
            "-f",
            "c1",
        ];
        assert_eq!(log_text.lines().collect::<Vec<_>>(), expected);
    }

    #[test]
    fn unshare_netns_stdin_streams_bytes_and_sends_eof() {
        let dir = scratch_dir("stdin");
        let captured = dir.join("stdin-capture");
        write_podman(&dir, CANNED_MOCK);
        let env = env_with_path(
            &dir,
            &[("EGLTEST_UNSHARE_STDIN", captured.to_str().expect("path"))],
        );
        let backend = PodmanBackend::new(PathBuf::from("/"), env);
        let batch = b"table inet egresslock {\n}\n";
        let out = backend
            .unshare_netns_stdin(
                &[OsStr::new("nft"), OsStr::new("-f"), OsStr::new("-")],
                None,
                Some(batch),
            )
            .expect("unshare with stdin");
        assert!(out.is_success());
        assert_eq!(fs::read(&captured).expect("captured stdin"), batch);
        // No stdin: the child sees an empty fd 0 (Stdio::null), not a
        // pipe — cat still sees EOF immediately.
        backend
            .unshare_netns_stdin(&[OsStr::new("true")], None, None)
            .expect("unshare without stdin");
        assert_eq!(
            fs::read(&captured).expect("captured again"),
            Vec::<u8>::new()
        );
    }

    #[test]
    fn env_paths_absolutize_against_the_caller_cwd_and_spawn_from_root() {
        let base = scratch_dir("envabs");
        let cwd = base.join("caller");
        fs::create_dir_all(&cwd).expect("caller cwd");
        let bin = base.join("bin");
        fs::create_dir_all(&bin).expect("bin dir");
        let log = base.join("env.log");
        write_podman(
            &bin,
            &format!(
                r#"printf '%s\n' "$PWD" "$CONTAINERS_CONF" "$XDG_RUNTIME_DIR" >> '{}'
exit 0"#,
                log.display()
            ),
        );
        let mut env = env_with_path(&bin, &[]);
        env.insert(
            "CONTAINERS_CONF".to_owned(),
            OsString::from("conf/rel.conf"),
        );
        env.insert("XDG_RUNTIME_DIR".to_owned(), OsString::from("run/egl"));
        let backend = PodmanBackend::new(cwd.clone(), env);
        backend.network_ls(None).expect("call succeeds from /");
        let expected = format!(
            "/\n{}/conf/rel.conf\n{}/run/egl\n",
            cwd.display(),
            cwd.display()
        );
        assert_eq!(fs::read_to_string(&log).unwrap(), expected);
    }

    #[test]
    fn a_relative_path_entry_resolves_the_runtime_against_the_caller_cwd() {
        let base = scratch_dir("relpath");
        let cwd = base.join("caller");
        let relbin = cwd.join("relbin");
        fs::create_dir_all(&relbin).expect("relative bin dir");
        write_podman(&relbin, "exit 0");
        // A RELATIVE PATH entry: resolves against the caller cwd,
        // never against the spawn's `/`.
        let mut env: BTreeMap<String, OsString> = BTreeMap::new();
        env.insert("PATH".to_owned(), OsString::from("relbin"));
        let backend = PodmanBackend::new(cwd.clone(), env);
        assert!(backend.have_runtime());
        backend.version().expect("the runtime is reachable from /");
    }

    #[test]
    fn missing_runtime_fails_closed_as_missing_runtime() {
        let dir = scratch_dir("missing");
        fs::create_dir_all(&*dir).expect("empty dir");
        // A PATH holding no podman at all.
        let mut env: BTreeMap<String, OsString> = BTreeMap::new();
        env.insert("PATH".to_owned(), OsString::from(dir.to_str().unwrap()));
        let backend = PodmanBackend::new(PathBuf::from("/"), env);
        assert!(!backend.have_runtime());
        assert_eq!(backend.version().unwrap_err(), RuntimeError::MissingRuntime);
    }

    #[test]
    fn from_process_env_builds_a_backend() {
        // The real process env: construction must succeed (the
        // caller's cwd resolves); presence is whatever PATH says.
        let backend = PodmanBackend::from_process_env();
        assert!(backend.is_ok());
        let _ = backend.expect("from_process_env").have_runtime();
    }

    #[test]
    fn image_exists_maps_exit_status_exactly_and_keeps_stderr() {
        let dir = scratch_dir("imgexists");
        write_podman(
            &dir,
            r#"case "$1" in image) case "$2" in
  exists)
      [ "${EGLTEST_RC:-0}" = 125 ] && echo "Error: storage is broken" >&2
      exit "${EGLTEST_RC:-0}";;
esac;; esac
exit 2"#,
        );
        let mut env = env_with_path(&dir, &[("EGLTEST_RC", "0")]);
        let backend =
            |env: &BTreeMap<String, OsString>| PodmanBackend::new(PathBuf::from("/"), env.clone());
        assert!(backend(&env).image_exists("img").unwrap());
        env.insert("EGLTEST_RC".to_owned(), OsString::from("1"));
        assert!(!backend(&env).image_exists("img").unwrap());
        // rc 125 is a failure, not a silent "absent" — and callers
        // that only need "missing" can still `.unwrap_or(false)`.
        env.insert("EGLTEST_RC".to_owned(), OsString::from("125"));
        let err = backend(&env).image_exists("img").unwrap_err();
        assert!(matches!(
            &err,
            RuntimeError::CommandFailed {
                command,
                status_code: Some(125),
                stderr,
            } if command == "podman image exists img"
                && stderr == "Error: storage is broken"
        ));
        assert_eq!(
            err.to_string(),
            "`podman image exists img` failed with exit status 125"
        );
        assert!(!err.stderr_detail().is_empty());
    }

    #[test]
    fn failed_commands_carry_stderr_detail() {
        let dir = scratch_dir("stderr");
        write_podman(
            &dir,
            r#"case "$1" in rm) echo "Error: cannot remove a running container" >&2; exit 2;; esac
exit 2"#,
        );
        let env = env_with_path(&dir, &[]);
        let backend = PodmanBackend::new(PathBuf::from("/"), env);
        let err = backend.rm_force("c1").unwrap_err();
        assert!(matches!(
            &err,
            RuntimeError::CommandFailed {
                status_code: Some(2),
                ..
            }
        ));
        assert_eq!(
            err.stderr_detail(),
            "Error: cannot remove a running container"
        );
        assert_eq!(
            err.to_string(),
            "`podman rm -f c1` failed with exit status 2"
        );
    }

    #[test]
    fn a_child_surviving_its_deadline_ignores_sigterm_and_dies_to_sigkill() {
        let dir = scratch_dir("kill");
        // The child installs its SIGTERM ignore BEFORE flagging
        // readiness (a term sent during execve lands on the default
        // disposition), and its sleep holds no pipes.
        let ready = dir.join("trap-ready");
        write_podman(
            &dir,
            &format!(
                r#"case "$1" in exec)
  trap '' TERM
  echo ready > '{}'
  sleep 300 >/dev/null 2>&1 </dev/null &
  wait $!
;; esac
exit 2"#,
                ready.display()
            ),
        );
        let env = env_with_path(&dir, &[]);
        let backend = PodmanBackend::new(PathBuf::from("/"), env);
        // The call runs on its own thread: the deadline clock starts
        // at the spawn, while THIS thread waits for the trap-install
        // marker (a term sent during execve lands on the default
        // disposition — readiness must be proven before the kill
        // path is credited).
        let started = Instant::now();
        let call = std::thread::spawn(move || {
            backend.exec(
                "c1",
                &[OsStr::new("true")],
                Some(Duration::from_millis(300)),
            )
        });
        let mut ready_seen = false;
        for _ in 0..600 {
            if ready.exists() {
                ready_seen = true;
                break;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        assert!(ready_seen, "child never installed its SIGTERM ignore");
        let err = call.join().expect("call thread").unwrap_err();
        let elapsed = started.elapsed();
        // EGL-583/EGL-687: the child ignored TERM, so the timeout
        // witness records that the deadline KILL was required.
        assert_eq!(
            err,
            RuntimeError::TimedOut {
                limit: Duration::from_millis(300),
                killed_after_grace: true,
            }
        );
        // The full grace ran before the kill.
        assert!(
            elapsed >= Duration::from_millis(1300),
            "grace before SIGKILL: {elapsed:?}"
        );
        assert!(elapsed < Duration::from_secs(10), "no wedge: {elapsed:?}");
        let _ = fs::remove_file(&ready);
    }

    #[test]
    fn a_prompt_child_exits_on_sigterm_within_the_grace() {
        let dir = scratch_dir("term");
        let mark = dir.join("term-mark");
        let ready = dir.join("trap-ready");
        write_podman(
            &dir,
            &format!(
                r#"case "$1" in exec)
  trap 'echo term > "{m}"; exit 0' TERM
  echo ready > "{r}"
  sleep 300 >/dev/null 2>&1 </dev/null &
  wait $!
;; esac
exit 2"#,
                m = mark.display(),
                r = ready.display()
            ),
        );
        let env = env_with_path(&dir, &[]);
        let backend = PodmanBackend::new(PathBuf::from("/"), env);
        // Same readiness discipline as the SIGKILL test: the TERM
        // must land on an installed trap, not on execve.
        let call = std::thread::spawn(move || {
            backend.exec(
                "c1",
                &[OsStr::new("true")],
                Some(Duration::from_millis(200)),
            )
        });
        let mut ready_seen = false;
        for _ in 0..600 {
            if ready.exists() {
                ready_seen = true;
                break;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        assert!(ready_seen, "child never installed its SIGTERM trap");
        let err = call.join().expect("call thread").unwrap_err();
        // Deadline exceeded -> SIGTERM: the child complies (marker
        // written), the call still fails as TimedOut (rc-124 parity)
        // without the EGL-583 grace-kill clause.
        assert_eq!(
            err,
            RuntimeError::TimedOut {
                limit: Duration::from_millis(200),
                killed_after_grace: false,
            }
        );
        assert!(mark.exists(), "the child saw the SIGTERM");
        let _ = fs::remove_file(&ready);
        let _ = fs::remove_file(&mark);
    }

    #[test]
    fn a_wedged_stop_is_bounded_and_reported_as_a_timeout() {
        // EGL-779 F8: `podman stop -t <grace>` can accept the request
        // and then wedge before returning. The in-process watchdog
        // (grace + CLI slack) must bound it and return the tolerated
        // `TimedOut`, so `ensure --replace-gateway` still reaches
        // `rm_force_retry` instead of hanging forever.
        let dir = scratch_dir("stop-hang");
        write_podman(
            &dir,
            r#"case "$1" in stop) sleep 300;; esac
exit 2"#,
        );
        let env = env_with_path(&dir, &[]);
        let backend = PodmanBackend::new(PathBuf::from("/"), env);
        let (tx, rx) = std::sync::mpsc::channel();
        let started = Instant::now();
        std::thread::spawn(move || {
            let _ = tx.send(backend.stop("wedged-gateway", 1));
        });
        let err = rx
            .recv_timeout(Duration::from_secs(5))
            .expect("a wedged stop must be bounded by the in-process deadline")
            .unwrap_err();
        let elapsed = started.elapsed();
        match err {
            RuntimeError::TimedOut { limit, .. } => {
                assert_eq!(limit, Duration::from_secs(1) + STOP_DEADLINE_SLACK)
            }
            other => panic!("expected a bounded TimedOut, got {other:?}"),
        }
        assert!(elapsed < Duration::from_secs(5), "stop wedge: {elapsed:?}");
    }

    #[test]
    fn a_signal_death_reports_the_shell_128_plus_signal_status() {
        let dir = scratch_dir("signalrc");
        write_podman(
            &dir,
            r#"case "$1" in exec) kill -9 $$;; esac
exit 2"#,
        );
        let env = env_with_path(&dir, &[]);
        let backend = PodmanBackend::new(PathBuf::from("/"), env);
        // EGL-687 D2: an external SIGKILL (mid-window or otherwise)
        // is a plain non-zero completion with the shell class 137 —
        // never a Timeout.
        let out = backend
            .exec("c1", &[OsStr::new("true")], Some(Duration::from_secs(5)))
            .expect("a signal death is still a completed call");
        assert_eq!(out.status_code, Some(137));
        assert!(!out.is_success());
    }

    #[test]
    fn large_outputs_on_both_pipes_never_deadlock_the_wait() {
        let dir = scratch_dir("pipes");
        // > 128 KiB on stdout AND stderr (the 64 KiB pipe buffer is
        // the deadlock threshold without concurrent drains).
        write_podman(
            &dir,
            r#"case "$1" in exec)
  head -c 150000 /dev/zero | tr '\0' 'x'
  head -c 150000 /dev/zero | tr '\0' 'x' >&2
  exit 0
;; esac
exit 2"#,
        );
        let env = env_with_path(&dir, &[]);
        let backend = PodmanBackend::new(PathBuf::from("/"), env);
        let out = backend
            .exec("c1", &[OsStr::new("true")], None)
            .expect("both pipes drained");
        assert_eq!(out.stdout.len(), 150_000);
        assert_eq!(out.stderr.len(), 150_000);
        assert!(out.stdout.iter().all(|b| *b == b'x'));
        assert!(out.stderr.iter().all(|b| *b == b'x'));
    }

    #[test]
    fn rm_force_retry_recovers_when_the_name_is_gone_from_ps() {
        let dir = scratch_dir("rmgone");
        let log = dir.join("argv.log");
        let count = dir.join("rm-count");
        write_podman(
            &dir,
            &format!(
                r#"printf '%s\n' "$*" >> '{}'
case "$1" in
  rm)
      n=$(($(cat '{c}' 2>/dev/null || echo 0)+1))
      echo "$n" > '{c}'
      exit 1
  ;;
  ps) printf 'other\n'; exit 0;;
esac
exit 2"#,
                log.display(),
                c = count.display()
            ),
        );
        let env = env_with_path(&dir, &[]);
        let backend = PodmanBackend::new(PathBuf::from("/"), env);
        // rm fails, but the container is gone from ps: success after
        // exactly one rm and one ps probe (EGL-97 "gone is success").
        backend
            .rm_force_retry("c1")
            .expect("gone from a readable ps listing is success");
        let calls = fs::read_to_string(&log).expect("call log");
        assert_eq!(
            calls, "rm -f c1\nps -a --format {{.Names}}\n",
            "one rm, one readable probe, no retry sleep"
        );
    }

    #[test]
    fn rm_force_retry_returns_the_final_error_when_the_name_persists() {
        let dir = scratch_dir("rmwedged");
        let log = dir.join("argv.log");
        write_podman(
            &dir,
            &format!(
                r#"printf '%s\n' "$*" >> '{}'
case "$1" in
  rm) exit 1;;
  ps) printf 'c1\nother\n'; exit 0;;
esac
exit 2"#,
                log.display()
            ),
        );
        let env = env_with_path(&dir, &[]);
        let backend = PodmanBackend::new(PathBuf::from("/"), env);
        let err = backend.rm_force_retry("c1").unwrap_err();
        // The caller owns the FINAL rm's result verbatim.
        assert!(matches!(
            &err,
            RuntimeError::CommandFailed { command, status_code: Some(1), .. }
                if command == "podman rm -f c1"
        ));
        let calls = fs::read_to_string(&log).expect("call log");
        assert_eq!(
            calls,
            "rm -f c1\nps -a --format {{.Names}}\n\
             rm -f c1\nps -a --format {{.Names}}\n\
             rm -f c1\n"
        );
    }

    #[test]
    fn rm_force_retry_treats_an_unreadable_ps_as_reason_to_retry() {
        let dir = scratch_dir("rmpserr");
        let log = dir.join("argv.log");
        write_podman(
            &dir,
            &format!(
                r#"printf '%s\n' "$*" >> '{}'
case "$1" in
  rm) exit 1;;
  ps) exit 125;;
esac
exit 2"#,
                log.display()
            ),
        );
        let env = env_with_path(&dir, &[]);
        let backend = PodmanBackend::new(PathBuf::from("/"), env);
        // The probe failing must not read as "gone" (fail closed):
        // two retries, then the final error.
        assert!(backend.rm_force_retry("c1").is_err());
        let calls = fs::read_to_string(&log).expect("call log");
        assert_eq!(
            calls,
            "rm -f c1\nps -a --format {{.Names}}\n\
             rm -f c1\nps -a --format {{.Names}}\n\
             rm -f c1\n"
        );
    }

    #[test]
    fn children_do_not_inherit_the_account_lock_and_the_engine_keeps_it_across_the_spawn() {
        // EGL-645 / EGL-227 D10: while the engine holds engine.lock,
        // a runtime child must see the lock HELD (the close-on-exec
        // property must never drop the engine's own lock), and a
        // daemonized grandchild must not keep the flock after the
        // engine releases it (no account lockout).
        let base = scratch_dir("cloexec");
        let home = base.join("home");
        let bin = base.join("bin");
        fs::create_dir_all(&home).expect("scratch home");
        fs::create_dir_all(&bin).expect("bin dir");
        let lock_log = base.join("lock-witness.log");
        write_podman(
            &bin,
            &format!(
                r#"if flock -n '{lock}' true 2>/dev/null; then
    echo free >> '{log}'
else
    echo busy >> '{log}'
fi
sh -c 'sleep 10' >/dev/null 2>&1 </dev/null &
exit 0"#,
                lock = egl_sys::process::engine_lock_path(&home).display(),
                log = lock_log.display()
            ),
        );
        let env = env_with_path(&bin, &[]);
        let account = egl_sys::process::AccountIdentity {
            name: "testuser".to_owned(),
            uid: egl_sys::process::effective_uid(),
            gid: egl_sys::process::effective_gid(),
            home: home.clone(),
        };
        let egl_sys::lock::ExclusiveLockOutcome::Held { guard, .. } =
            egl_sys::lock::acquire_exclusive_lock_for_account(&account, 0)
                .expect("engine lock acquired");
        let backend = PodmanBackend::new(PathBuf::from("/"), env);
        backend
            .exec("c1", &[OsStr::new("true")], None)
            .expect("runtime child ran");
        // The child ran while the engine still held the lock — the
        // mock's non-blocking flock probe must have FAILED.
        assert_eq!(
            fs::read_to_string(&lock_log).expect("witness log"),
            "busy\n",
            "the engine must keep its account lock across the spawn"
        );
        // Release; the daemonized grandchild (sleep 10) is still
        // alive — a fresh exclusive acquire must succeed, proving no
        // lock fd leaked into the runtime child or its grandchild.
        drop(guard);
        egl_sys::lock::acquire_exclusive_lock_for_account(&account, 0)
            .expect("no lock fd was inherited by the runtime child");
    }

    #[test]
    fn trailing_newline_trimming_matches_command_substitution() {
        assert_eq!(trim_trailing_newlines(b"podman 5.4\n"), "podman 5.4");
        assert_eq!(trim_trailing_newlines(b"v\n\n\n"), "v");
        assert_eq!(trim_trailing_newlines(b"crlf\r\n"), "crlf");
        assert_eq!(trim_trailing_newlines(b"no newline"), "no newline");
        assert_eq!(trim_trailing_newlines(b""), "");
        // A bare trailing \r without \n stays (Bash keeps it).
        assert_eq!(trim_trailing_newlines(b"cr\r"), "cr\r");
    }

    #[test]
    fn output_lines_drop_empty_lines() {
        assert_eq!(
            output_lines(b"net-a\n\nnet-b\n\n"),
            vec!["net-a".to_owned(), "net-b".to_owned()]
        );
        assert_eq!(output_lines(b""), Vec::<String>::new());
        assert_eq!(output_lines(b"\n\n"), Vec::<String>::new());
    }

    /// R1 regression (EGL-683): 16 sibling threads doing
    /// write-then-exec spawn cycles in the SAME process reproduce
    /// the cross-thread fork race — a sibling's fork clones the
    /// briefly-open write descriptor onto the freshly written mock
    /// and execve fails ETXTBSY until that child execs. The bounded
    /// retry must absorb every such window: zero spawn failures.
    #[test]
    fn concurrent_write_then_exec_spawns_never_fail_with_etxtbsy() {
        const THREADS: usize = 16;
        const ITERATIONS: usize = 25;
        let mut handles = Vec::with_capacity(THREADS);
        for _ in 0..THREADS {
            handles.push(std::thread::spawn(|| {
                for _ in 0..ITERATIONS {
                    let dir = scratch_dir("stress");
                    write_podman(&dir, "echo ok");
                    let env = env_with_path(&dir, &[]);
                    let backend = PodmanBackend::new(PathBuf::from("/"), env);
                    backend
                        .version()
                        .expect("write-then-exec spawn under full parallel load");
                }
            }));
        }
        for handle in handles {
            handle.join().expect("stress thread panicked");
        }
    }

    /// EGL-743 P1 (D1): a forked runtime child must never run the
    /// parent's cleanup in the fork→exec window. The one-shot probe
    /// delivers `SIGTERM` there — after `spawn_with_etxtbsy_retry`'s
    /// child-disposition reset, before `execve` — so deleting that
    /// reset call leaves the child holding the inherited handler and
    /// armed slots: the leg sees the parent's file unlinked and its
    /// disclosure written, while the child still dies `128 + 15`
    /// (shell 143). A control spawn through the same helper proves the
    /// seam is a real `execve` path, not a mocked `Command`.
    #[test]
    fn a_forked_child_never_runs_the_parents_cleanup_before_exec() {
        let dir = scratch_dir("forkwindow");
        let armed_file = dir.join("armed-temp");
        let marker = dir.join("exec-marker");
        let stderr_path = dir.join("child-stderr");
        fs::write(&armed_file, b"x").expect("armed file");
        let disclosure = "egl743-p1: the parent's cleanup leaked into a forked child\n";
        let stderr = fs::File::create(&stderr_path).expect("stderr capture");

        // Arm a real cleanup slot in THIS process: both the installed
        // handler and the visible slot are inherited across fork.
        let _file_guard =
            egl_sys::signal::SignalCleanup::unlink_file(&armed_file).expect("arm file slot");
        let _disclose_guard =
            egl_sys::signal::SignalCleanup::disclose(disclosure).expect("arm disclose slot");

        let mut command = Command::new("/bin/sh");
        command
            .args(["-c", &format!("printf exec > '{}'", marker.display())])
            .stdout(Stdio::null())
            .stderr(Stdio::from(stderr));
        egl_sys::signal::arm_test_fork_window_sigterm();
        let mut child = spawn_with_etxtbsy_retry(command).expect("fork-window spawn");
        let out = wait_with_pipes(&mut child, None, None).expect("wait for the fork-window child");
        assert_eq!(
            out.status_code,
            Some(143),
            "the fork-window SIGTERM death is the shell 143"
        );
        assert!(
            armed_file.exists(),
            "the child must not consume the parent's armed slot"
        );
        assert!(
            !marker.exists(),
            "the probe fires before execve, so the child never runs the program"
        );
        let child_stderr = fs::read_to_string(&stderr_path).expect("child stderr");
        assert!(
            !child_stderr.contains(disclosure),
            "the child must not write the parent's disclosure; got: {child_stderr}"
        );

        // Control: with no probe armed, the same helper and program
        // exec normally — the fatal leg above is a real spawn path.
        let mut control = Command::new("/bin/sh");
        control
            .args(["-c", &format!("printf exec > '{}'", marker.display())])
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        let status = spawn_with_etxtbsy_retry(control)
            .expect("control spawn")
            .wait()
            .expect("control wait");
        assert!(
            status.success(),
            "the control child execve'd and exited 0: {status:?}"
        );
        assert!(marker.exists(), "the control child reached execve");
    }

    /// R1 regression (EGL-683): a runtime binary held open for write
    /// across the whole retry budget is NOT transient — the loop must
    /// exhaust (~50 x 2ms), fail closed as `Unsupported` naming
    /// `Text file busy`, and never wedge the call.
    #[test]
    fn a_persistently_busy_runtime_fails_closed_within_the_retry_budget() {
        let dir = scratch_dir("busy");
        let path = write_podman(&dir, "echo ok");
        let held = fs::OpenOptions::new()
            .write(true)
            .open(&path)
            .expect("open mock podman for write");
        let env = env_with_path(&dir, &[]);
        let backend = PodmanBackend::new(PathBuf::from("/"), env);
        let started = Instant::now();
        let err = backend.version().unwrap_err();
        let elapsed = started.elapsed();
        drop(held);
        assert!(
            matches!(
                &err,
                RuntimeError::Unsupported(message)
                    if message.contains("spawning the container runtime")
                        && message.contains("Text file busy")
            ),
            "fail-closed Unsupported naming the busy runtime: {err:?}"
        );
        // The full budget burned (50 sleeps of >= 2ms each) before
        // failing closed — proving retries happened, not an
        // immediate give-up.
        assert!(
            elapsed >= Duration::from_millis(95),
            "retry budget honored: {elapsed:?}"
        );
        // Bounded: far under the Bash grace, no wedge (R1).
        assert!(
            elapsed < Duration::from_millis(500),
            "fails closed promptly: {elapsed:?}"
        );
    }
}
