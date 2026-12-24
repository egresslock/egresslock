//! The account engine lock — the `O_CLOEXEC` `flock(2)` protocol
//! (Chunk 1.3a, EGL-673).
//!
//! One in-process replacement for the Bash `flock(1)` + fd 9 baseline
//! (`egresslock:12176-12224`), keyed to the target account's passwd
//! home:
//!
//! - Every lock fd is opened by Rust `std` (which sets `O_CLOEXEC`)
//!   and verified via `fcntl(F_GETFD)` ([`has_cloexec`]): a runtime
//!   helper child (`pasta`, `slirp4netns`) can never inherit the
//!   account lock past `execve` (EGL-645, R1/D4).
//! - Root acquiring a *target account's* lock fixes ownership with
//!   fd-based `fchown`/`fchmod` on the state-dir components it
//!   created and on the lock files — each fixup open refusing
//!   symlinked or non-directory components (`O_NOFOLLOW |
//!   O_DIRECTORY`) — so root `egresslock-setup` never strands a
//!   `root:root` lock path that locks the account out later, and a
//!   race-swapped component is refused, never followed (EGL-316,
//!   D4, R6).
//! - The wait is a bounded `flock(LOCK_EX|LOCK_NB)` monotonic poll
//!   (5→10→25 ms backoff) — no `SIGALRM`, no `flock(1)` subprocess
//!   (D3). Writers time out fail-closed naming the holder; `verify`
//!   degrades to lock-free rather than wedge the 15-minute timer
//!   (EGL-227 D5).
//! - The `pid=… mode=… started=…` holder record is diagnostic: a
//!   full filesystem after the kernel lock is already held produces
//!   [`HolderRecordWarning`] instead of aborting the run
//!   (EGL-391-D2, D5), and the exclusive holder truncates it so the
//!   file stays one line (EGL-227 D11).
//! - Shared `verify` holders serialize `gw_log_cap` behind a
//!   non-blocking exclusive `log-cap.lock` (`EGL-315`, D6); a
//!   degraded (lock-free) `verify` never touches the gateway logs,
//!   and the lock order is strictly `engine.lock -> log-cap.lock`.

use std::ffi::{c_int, c_uint};
use std::fs::{File, OpenOptions};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::os::unix::io::AsRawFd;
use std::path::{Path, PathBuf};
use std::thread::sleep;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use egl_model::diag::DiagError;

use crate::error::SysError;
use crate::process::{self, format_iso8601_local, AccountIdentity};

// --- raw Linux constants (musl/glibc ABI numbers; no libc crate) ---

/// `flock(2)` operations.
const LOCK_SH: c_int = 1;
const LOCK_EX: c_int = 2;
const LOCK_NB: c_int = 4;
const LOCK_UN: c_int = 8;

/// `fcntl(F_GETFD)` and the close-on-exec flag.
const F_GETFD: c_int = 1;
const FD_CLOEXEC: c_int = 1;

/// `EINTR` — retry the non-blocking attempt.
const EINTR: i32 = 4;
/// `EWOULDBLOCK` (Linux `EAGAIN`) — someone else holds the lock.
const EWOULDBLOCK: i32 = 11;
/// `ENOSPC` — the injected holder-record failure in tests (R3).
#[cfg(test)]
const ENOSPC: i32 = 28;

/// `O_NOFOLLOW` — arch-exact: `x86_64` places `O_DIRECTORY`/
/// `O_NOFOLLOW` above the legacy `O_LARGEFILE` bit, while
/// `aarch64` (and the other asm-generic targets) uses the lower
/// values. Verified against
/// `/usr/include/x86_64-linux-musl/bits/fcntl.h`
/// (`O_NOFOLLOW 0400000`) and the asm-generic numbering
/// (`O_NOFOLLOW 0100000`); the `aarch64-unknown-linux-musl` release
/// build in the EGL-673 gate links against this constant.
/// Shared `pub(crate)` so Chunk 1.3b's `fs` seam reuses it (EGL-674).
#[cfg(target_arch = "x86_64")]
pub(crate) const O_NOFOLLOW: i32 = 0o400000;
/// asm-generic `O_NOFOLLOW` (aarch64, riscv64, …) — see the `x86_64`
/// arm for the numbering rationale.
#[cfg(not(target_arch = "x86_64"))]
pub(crate) const O_NOFOLLOW: i32 = 0o100000;

/// `O_DIRECTORY` — the same arch split as [`O_NOFOLLOW`]: verified
/// against `/usr/include/x86_64-linux-musl/bits/fcntl.h`
/// (`O_DIRECTORY 0200000`) and
/// `/usr/include/aarch64-linux-gnu/asm/fcntl.h`
/// (`O_DIRECTORY 040000`). The root fixup open pairs it with
/// `O_NOFOLLOW` so a component swapped between its create and the
/// fixup is refused at the open — on Linux, with `O_DIRECTORY` set,
/// every non-directory (symlinks included) fails `ENOTDIR` and is
/// never followed — before any `fchown` (EGL-316, R6/F1).
#[cfg(target_arch = "x86_64")]
pub(crate) const O_DIRECTORY: i32 = 0o200000;
/// asm-generic `O_DIRECTORY` (aarch64, riscv64, …) — see the
/// `x86_64` arm for the numbering rationale.
#[cfg(not(target_arch = "x86_64"))]
pub(crate) const O_DIRECTORY: i32 = 0o40000;

extern "C" {
    fn flock(fd: c_int, operation: c_int) -> c_int;
    // C-variadic by POSIX; `F_GETFD` passes no further argument.
    fn fcntl(fd: c_int, cmd: c_int, ...) -> c_int;
    fn fchown(fd: c_int, owner: c_uint, group: c_uint) -> c_int;
    fn fchmod(fd: c_int, mode: c_uint) -> c_int;
}

/// Which command class is acquiring the engine lock — selects the
/// `EGRESSLOCK_LOCK_WAIT` default (matching `egresslock:12186-12190`).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum LockPurpose {
    /// Engine mutators (`ensure`, `allow`, `disallow`,
    /// `allow-direct`, `disallow-direct`, `allow-host`,
    /// `disallow-host`, `drop-unauthorized`, `teardown`, `init`) —
    /// default wait 30 s.
    Mutator,
    /// `verify` / `verify --ensured` — default wait 5 s, then
    /// degrade to lock-free instead of failing.
    Verify,
}

impl LockPurpose {
    /// The `EGRESSLOCK_LOCK_WAIT` default for this purpose
    /// (`30` mutator / `5` verify, matching the Bash baseline).
    #[must_use]
    pub const fn default_wait_secs(self) -> u64 {
        match self {
            Self::Mutator => 30,
            Self::Verify => 5,
        }
    }
}

/// Which lock strength an acquire takes.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum LockMode {
    /// `LOCK_SH` — concurrent readers (`verify`).
    Shared,
    /// `LOCK_EX` — one writer (the mutation verbs).
    Exclusive,
}

impl LockMode {
    /// The `flock(2)` operation for this mode.
    const fn flock_op(self) -> c_int {
        match self {
            Self::Shared => LOCK_SH,
            Self::Exclusive => LOCK_EX,
        }
    }

    /// The holder-record `mode=` word for this mode
    /// (`read` / `write`, matching `egresslock:12215`).
    const fn holder_word(self) -> &'static str {
        match self {
            Self::Shared => "read",
            Self::Exclusive => "write",
        }
    }
}

/// Parse `EGRESSLOCK_LOCK_WAIT` (D3, matching `egresslock:12193`).
///
/// `None` or empty → the purpose default (Bash
/// `${EGRESSLOCK_LOCK_WAIT:-30}` / `:-5` parity). A non-empty value of
/// one or more ASCII digits (leading zeros allowed — Bash accepts
/// `^[0-9]+$`) parses as seconds, capped at one year so a
/// `Duration`/`Instant` deadline can never overflow. Anything else is
/// a fail-closed diagnostic with the exact Bash wording.
pub fn parse_lock_wait_secs(
    raw: Option<&std::ffi::OsStr>,
    purpose: LockPurpose,
) -> Result<u64, DiagError> {
    let Some(raw) = raw else {
        return Ok(purpose.default_wait_secs());
    };
    if raw.is_empty() {
        return Ok(purpose.default_wait_secs());
    }
    let digits = raw.as_bytes();
    let all_digits = !digits.is_empty() && digits.iter().all(u8::is_ascii_digit);
    if !all_digits {
        return Err(invalid_lock_wait(raw));
    }
    // Skip leading zeros so "00"/"05" parse like Bash; anything that
    // still exceeds u64 is an unusable value, not a wait.
    let significant = digits.iter().position(|b| *b != b'0').unwrap_or(0);
    if digits.len() - significant > 20 {
        return Err(invalid_lock_wait(raw));
    }
    let secs = digits[significant..]
        .iter()
        .fold(0u128, |acc, b| acc * 10 + u128::from(*b - b'0'));
    const MAX_WAIT_SECS: u128 = 86_400 * 365;
    if secs > u128::from(u64::MAX) {
        return Err(invalid_lock_wait(raw));
    }
    Ok(secs.min(MAX_WAIT_SECS) as u64)
}

/// The exact Bash die wording (`egresslock:12193`), as a fail-closed
/// diagnostic (`ExitCode::FailClosed = 1`).
fn invalid_lock_wait(raw: &std::ffi::OsStr) -> DiagError {
    DiagError::fail_closed(format!(
        "EGRESSLOCK_LOCK_WAIT must be a non-negative integer number of seconds (got '{}')",
        raw.to_string_lossy()
    ))
}

/// A failure while acquiring the engine lock — every variant fails
/// closed (the caller never proceeds unserialized).
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum LockError {
    /// `<home>/.local/state/egresslock` (or one of its profile state
    /// directories) could not be created, or an existing component of
    /// it is a symlink / not a directory (refused without following it
    /// — D4).
    StateDirCreate { path: PathBuf, reason: String },
    /// A read/cleanup path found an existing state component that is a
    /// symlink or not a directory (EGL-793 F9) — refused without
    /// creating or deleting anything.
    StateDirInvalid { path: PathBuf, reason: String },
    /// The lock file could not be opened, or its root-for-account
    /// ownership fixup failed (EGL-316) — including `ELOOP` when
    /// `engine.lock` itself is a symlink (`O_NOFOLLOW`).
    OpenLock { path: PathBuf, reason: String },
    /// The bounded wait expired while another holder kept the lock;
    /// `holder` is the sanitized last holder-record line or
    /// `"unknown"`.
    Contended {
        lock_path: PathBuf,
        waited_secs: u64,
        holder: String,
    },
}

impl LockError {
    /// The operator diagnostic — fail-closed class, one cause per
    /// line, the exact shipped wording
    /// (`docs/troubleshooting/concurrent-commands.md`).
    #[must_use]
    pub fn to_diag_error(&self) -> DiagError {
        match self {
            Self::StateDirCreate { path, reason } => DiagError::fail_closed(format!(
                "cannot create the account state directory {} ({}) (fail closed)",
                path.display(),
                reason
            )),
            Self::StateDirInvalid { path, reason } => DiagError::fail_closed(format!(
                "refusing the account state path {} ({}) (fail closed)",
                path.display(),
                reason
            )),
            Self::OpenLock { path, reason } => DiagError::fail_closed(format!(
                "cannot open the account lock {} ({}) (fail closed)",
                path.display(),
                reason
            )),
            Self::Contended {
                lock_path,
                waited_secs,
                holder,
            } => DiagError::fail_closed(format!(
                "another egresslock command is running for this account \
(waited {waited_secs}s for the account lock; {lock}; holder: {holder}); \
re-run when it finishes",
                lock = lock_path.display(),
            )),
        }
    }
}

impl std::fmt::Display for LockError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.to_diag_error().to_string())
    }
}

impl std::error::Error for LockError {}

/// The EGL-391-D2 side channel: the kernel lock is held, but the
/// diagnostic holder record could not be written (e.g. `ENOSPC`).
/// Never fatal — print [`HolderRecordWarning::to_stderr_line`] and
/// keep running.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct HolderRecordWarning {
    lock_path: PathBuf,
}

impl HolderRecordWarning {
    /// The exact `S1` stderr line (`egresslock:12215-12223`,
    /// `docs/troubleshooting/concurrent-commands.md`).
    #[must_use]
    pub fn to_stderr_line(&self) -> String {
        format!(
            "warning: the account lock could not record who holds it ({}): \
the lock is held for this run; a later \"another egresslock command is running\" \
message may show \"holder: unknown\" or a stale record",
            self.lock_path.display()
        )
    }

    /// The lock file the record could not be written to.
    #[must_use]
    pub fn lock_path(&self) -> &Path {
        &self.lock_path
    }
}

/// A held `engine.lock`. Dropping the guard releases the kernel
/// `flock` deterministically — normal return, `?` early exit, or
/// unwind alike (the sole fd closes; nothing can counterfeit the
/// type outside this crate).
#[derive(Debug)]
pub struct EngineLockGuard {
    file: File,
}

impl Drop for EngineLockGuard {
    fn drop(&mut self) {
        // Explicit unlock before close documents the release and
        // stays correct even if a future change ever dups the fd.
        // Errors are ignored: closing the sole fd below releases the
        // lock regardless.
        // SAFETY: `self.file` owns a live fd for this guard's whole
        // lifetime; `LOCK_UN` touches only that fd.
        let _ = unsafe { flock(self.file.as_raw_fd(), LOCK_UN) };
    }
}

/// A held `log-cap.lock` (EGL-315) — same release-on-drop contract
/// as [`EngineLockGuard`].
#[derive(Debug)]
pub struct LogCapLockGuard {
    file: File,
}

impl Drop for LogCapLockGuard {
    fn drop(&mut self) {
        // SAFETY: see `EngineLockGuard::drop`.
        let _ = unsafe { flock(self.file.as_raw_fd(), LOCK_UN) };
    }
}

/// A successful exclusive acquire — mutators and root
/// `egresslock-setup` account writers. Mirrors the
/// [`VerifyLockOutcome::Held`] shape so call sites read uniformly;
/// every failure is `Err(LockError)` (fail closed).
#[derive(Debug)]
pub enum ExclusiveLockOutcome {
    /// The lock is held for the guard's lifetime.
    Held {
        /// The RAII guard — drop to release.
        guard: EngineLockGuard,
        /// The holder record could not be written (EGL-391-D2):
        /// print [`HolderRecordWarning::to_stderr_line`] and continue.
        warning: Option<HolderRecordWarning>,
    },
}

/// A `verify`-path engine-lock acquire (EGL-227 D5/D11).
#[derive(Debug)]
pub enum VerifyLockOutcome {
    /// The shared lock is held — inspect state consistently.
    Held {
        /// The RAII guard — drop to release.
        guard: EngineLockGuard,
        /// The holder record could not be written (EGL-391-D2).
        warning: Option<HolderRecordWarning>,
    },
    /// A writer kept the lock through the short wait: proceed
    /// lock-free and strictly read-only — never call
    /// [`VerifyLockOutcome::try_acquire_log_cap`], never touch the
    /// gateway logs (EGL-315).
    DegradedUnlocked,
}

impl VerifyLockOutcome {
    /// Try to take the `EGL-315` log-cap mutex for this `verify`
    /// run (D6).
    ///
    /// `DegradedUnlocked` → always `None` (a writer owns the account;
    /// the degraded run must stay read-only). `Held` → a single
    /// non-blocking `flock(LOCK_EX|LOCK_NB)` on
    /// `<home>/.local/state/egresslock/log-cap.lock`: `Some` means
    /// this run caps the gateway logs (`gw_log_cap`), `None` means
    /// another `verify` already is, or the lock could not be taken —
    /// log capping is best-effort maintenance and never a `verify`
    /// failure mode (`D10`). Lock order is strictly
    /// `engine.lock -> log-cap.lock`, never reversed.
    #[must_use]
    pub fn try_acquire_log_cap(&self, account: &AccountIdentity) -> Option<LogCapLockGuard> {
        match self {
            // A degraded run must not mutate gateway state at all.
            Self::DegradedUnlocked => None,
            Self::Held { .. } => try_lock_log_cap(account),
        }
    }
}

/// `true` when the fd carries `FD_CLOEXEC` — the `EGL-645` seam
/// check. Rust `std` opens Unix files close-on-exec; this verifies
/// it (test assertion + `debug_assert!` in the acquire paths).
pub fn has_cloexec(file: &File) -> Result<bool, SysError> {
    // SAFETY: `file` owns a live fd; `F_GETFD` passes no further
    // argument and reads only the fd-table entry.
    let flags = unsafe { fcntl(file.as_raw_fd(), F_GETFD) };
    if flags < 0 {
        return Err(SysError::Errno(
            io::Error::last_os_error().raw_os_error().unwrap_or(0),
        ));
    }
    Ok(flags & FD_CLOEXEC != 0)
}

/// Open a lock file: `read` + `append` + `create`, mode `0o600`,
/// `O_NOFOLLOW` (never follow a symlinked lock path), and `O_CLOEXEC`
/// (set by `std` on Unix; verified by [`has_cloexec`]).
///
/// `O_APPEND` makes holder-record writes land atomically at EOF for
/// concurrent shared readers, and the exclusive holder's
/// `set_len(0)` + append write rewrites the single record line at
/// offset 0.
fn open_lock_file(path: &Path) -> Result<File, io::Error> {
    OpenOptions::new()
        .read(true)
        .append(true)
        .create(true)
        .mode(0o600)
        .custom_flags(O_NOFOLLOW)
        .open(path)
}

/// The errno of the last failed OS call as a `SysError`.
fn last_errno() -> SysError {
    SysError::Errno(io::Error::last_os_error().raw_os_error().unwrap_or(0))
}

/// Root-for-account fixup (EGL-316, D4): when the caller is root and
/// the target account is not, chown `fd` to `account.uid:account.gid`
/// so root `egresslock-setup` never leaves a `root:root` lock file
/// the account cannot open or truncate later. A passed-in `euid`
/// (not a second syscall) keeps the decision unit-testable.
fn fixup_lock_ownership_for_root(
    euid: u32,
    file: &File,
    account: &AccountIdentity,
) -> Result<(), SysError> {
    if euid != 0 || account.uid == 0 {
        return Ok(());
    }
    let fd = file.as_raw_fd();
    // SAFETY: `fd` is a live owned descriptor; `fchown`/`fchmod` act
    // on that descriptor only — no path component can be a symlink.
    if unsafe { fchown(fd, account.uid, account.gid) } != 0 {
        return Err(last_errno());
    }
    // Also normalize the mode in case a pre-existing file (or a
    // defaulting parent ACL) left group/other bits set.
    if unsafe { fchmod(fd, 0o600) } != 0 {
        return Err(last_errno());
    }
    Ok(())
}

/// Create `<home>/.local/state/egresslock`, refusing symlinked or
/// non-directory components without ever following them (D4), and
/// fixing each component **immediately after its own `mkdir`** when
/// running as root for another account (EGL-316 / EGL-673 F10): a
/// deeper `mkdir` failure can never strand an earlier component as
/// `root:root`.
///
/// Public for the root-safe `gateway-build.log` directory validation
/// (EGL-793 D4) and the per-profile state directory helper.
pub fn ensure_state_dir_for_account(account: &AccountIdentity) -> Result<PathBuf, LockError> {
    ensure_state_dir_with_euid(account, process::effective_uid())
}

/// Create `<home>/.local/state/egresslock/profiles/<profile>` (`0700`),
/// refusing symlinked or non-directory components without following
/// them (EGL-793 D2). The account-level state directory must already
/// validate through [`ensure_state_dir_for_account`]; the `profiles`
/// and `<profile>` components then get the same symlink refusal,
/// account-traversal check, and root-for-account ownership fixup.
pub fn ensure_profile_state_dir(
    account: &AccountIdentity,
    profile: &str,
) -> Result<PathBuf, LockError> {
    ensure_profile_state_dir_with_euid(account, profile, process::effective_uid())
}

/// Validate the per-profile state path without creating anything
/// (EGL-793 F9): every existing component from `.local` through
/// `profiles/<profile>` must be a real directory, never a symlink or
/// another file type. A missing component is the ordinary absent
/// shape (the read/cleanup paths create nothing).
pub fn validate_profile_state_dir(
    account: &AccountIdentity,
    profile: &str,
) -> Result<(), LockError> {
    if profile.is_empty() || profile == "." || profile == ".." || profile.contains('/') {
        return Err(LockError::StateDirInvalid {
            path: process::profile_state_dir(&account.home, profile),
            reason: "profile name is not a single path component".to_owned(),
        });
    }
    let mut current = account.home.clone();
    for component in [".local", "state", "egresslock", "profiles", profile] {
        current = current.join(component);
        match std::fs::symlink_metadata(&current) {
            Ok(meta) if meta.file_type().is_symlink() => {
                return Err(LockError::StateDirInvalid {
                    path: current,
                    reason: "refusing to follow a symlink in the account state path".to_owned(),
                });
            }
            Ok(meta) if meta.is_dir() => {}
            Ok(_) => {
                return Err(LockError::StateDirInvalid {
                    path: current,
                    reason: "exists but is not a directory".to_owned(),
                });
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
            Err(e) => {
                return Err(LockError::StateDirInvalid {
                    path: current,
                    reason: format!("cannot inspect it: {e}"),
                });
            }
        }
    }
    Ok(())
}

/// The euid-parameterized body of [`ensure_profile_state_dir`].
fn ensure_profile_state_dir_with_euid(
    account: &AccountIdentity,
    profile: &str,
    euid: u32,
) -> Result<PathBuf, LockError> {
    if profile.is_empty() || profile == "." || profile == ".." || profile.contains('/') {
        return Err(LockError::StateDirCreate {
            path: process::profile_state_dir(&account.home, profile),
            reason: "profile name is not a single path component".to_owned(),
        });
    }
    let state_dir = ensure_state_dir_with_euid(account, euid)?;
    let mut current = state_dir;
    for (component, require_write) in [("profiles", false), (profile, true)] {
        current = current.join(component);
        ensure_state_child_dir_with_euid(account, &current, euid, require_write)?;
    }
    Ok(current)
}

/// Validate or create one child state directory (`0700`) with the same
/// symlink/non-directory refusal and root-for-account fixup as the
/// account state path itself (EGL-793 D2). An existing directory must
/// also be traversable by the account, and (for the per-profile leaf,
/// `require_write`) writable — otherwise a pin commit would fail only
/// after the policy swap (EGL-793 F10).
fn ensure_state_child_dir_with_euid(
    account: &AccountIdentity,
    current: &Path,
    euid: u32,
    require_write: bool,
) -> Result<(), LockError> {
    match std::fs::symlink_metadata(current) {
        Ok(meta) if meta.file_type().is_symlink() => Err(LockError::StateDirCreate {
            path: current.to_owned(),
            reason: "refusing to follow a symlink in the account state path".to_owned(),
        }),
        Ok(meta) if meta.is_dir() => {
            if account.uid != 0 {
                if !process::account_can_traverse(current, account) {
                    return Err(LockError::StateDirCreate {
                        path: current.to_owned(),
                        reason: format!(
                            "exists but {} cannot traverse it (check its ownership and \
                             permissions)",
                            account.name
                        ),
                    });
                }
                if require_write && !process::account_can_write(current, account) {
                    return Err(LockError::StateDirCreate {
                        path: current.to_owned(),
                        reason: format!(
                            "exists but {} cannot write it (check its ownership and \
                             permissions)",
                            account.name
                        ),
                    });
                }
            }
            Ok(())
        }
        Ok(_) => Err(LockError::StateDirCreate {
            path: current.to_owned(),
            reason: "exists but is not a directory".to_owned(),
        }),
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            std::fs::DirBuilder::new()
                .mode(0o700)
                .create(current)
                .map_err(|e| LockError::StateDirCreate {
                    path: current.to_owned(),
                    reason: e.to_string(),
                })?;
            fixup_created_dir_for_root(euid, current, account)
        }
        Err(e) => Err(LockError::StateDirCreate {
            path: current.to_owned(),
            reason: e.to_string(),
        }),
    }
}

// Test-only failure injection after a component's immediate fixup
// (EGL-673 F10): proves an earlier created component is already fixed
// up when the next step fails.
#[cfg(test)]
thread_local! {
    static FAIL_AFTER_COMPONENT: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// The euid-parameterized body of [`ensure_state_dir_for_account`]
/// (the root decision stays unit-testable without privileges).
fn ensure_state_dir_with_euid(account: &AccountIdentity, euid: u32) -> Result<PathBuf, LockError> {
    let state_dir = process::engine_state_dir(&account.home);
    let mut current = account.home.clone();
    // Cumulative components: `<home>/.local`, then `/state`, then
    // `/egresslock` (each name is appended to the previous component).
    #[cfg(test)]
    let mut component_index = 0usize;
    for component in [".local", "state", "egresslock"] {
        current = current.join(component);
        match std::fs::symlink_metadata(&current) {
            // A symlink never gets followed, even to a directory —
            // `symlink_metadata` reports the link itself.
            Ok(meta) if meta.file_type().is_symlink() => {
                return Err(LockError::StateDirCreate {
                    path: current,
                    reason: "refusing to follow a symlink in the account state path".to_owned(),
                });
            }
            Ok(meta) if meta.is_dir() => {
                // EGL-691 F12 (mirrors the F2/F8 confdir probe): an
                // existing component can still be unreachable for the
                // target account — e.g. `.local` left `root:root 0700`
                // by earlier root tooling. The frozen account-side
                // `mkdir -p` fails closed in that state, so a root
                // writer must not create the lock state inside a tree
                // the account cannot search. `X_OK` (traverse), not
                // `R_OK`: opening `<component>/state` needs search
                // permission.
                if euid == 0
                    && account.uid != 0
                    && !process::account_can_traverse(&current, account)
                {
                    return Err(LockError::StateDirCreate {
                        path: current,
                        reason: format!(
                            "exists but {} cannot traverse it (check its ownership and \
                             permissions)",
                            account.name
                        ),
                    });
                }
            }
            Ok(_) => {
                return Err(LockError::StateDirCreate {
                    path: current,
                    reason: "exists but is not a directory".to_owned(),
                });
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                std::fs::DirBuilder::new()
                    .mode(0o700)
                    .create(&current)
                    .map_err(|e| LockError::StateDirCreate {
                        path: current.clone(),
                        reason: e.to_string(),
                    })?;
                // EGL-673 F10: open + fchown/fchmod THIS component now,
                // before the next mkdir can fail and leave it root-owned.
                fixup_created_dir_for_root(euid, &current, account)?;
                #[cfg(test)]
                {
                    component_index += 1;
                    if FAIL_AFTER_COMPONENT.with(std::cell::Cell::get) == component_index {
                        return Err(LockError::StateDirCreate {
                            path: current,
                            reason: "injected failure after this component".to_owned(),
                        });
                    }
                }
            }
            Err(e) => {
                return Err(LockError::StateDirCreate {
                    path: current,
                    reason: e.to_string(),
                });
            }
        }
    }
    Ok(state_dir)
}

/// Chown/chmod one directory component this call just created to the
/// target account when root runs for another account (EGL-316, D4;
/// EGL-673 F3/F10) — fd-based (`fchown`/`fchmod` on an opened
/// directory fd), never a path-based `chown`. The fixup open carries
/// `O_NOFOLLOW | O_DIRECTORY` (`O_CLOEXEC` is set by `std`), so a
/// component race-swapped between its create and this fixup is refused
/// at the open (on Linux, with `O_DIRECTORY` set, every non-directory
/// — symlinks included — fails `ENOTDIR` and is never followed)
/// instead of redirecting root's `fchown` at an attacker-chosen inode
/// (R6/F1); the passed-in `euid` keeps the root decision
/// unit-testable.
fn fixup_created_dir_for_root(
    euid: u32,
    dir: &Path,
    account: &AccountIdentity,
) -> Result<(), LockError> {
    if euid != 0 || account.uid == 0 {
        return Ok(());
    }
    let fd = OpenOptions::new()
        .read(true)
        .custom_flags(O_NOFOLLOW | O_DIRECTORY)
        .open(dir)
        .map_err(|e| LockError::StateDirCreate {
            path: dir.to_owned(),
            reason: format!("cannot open it for the account-ownership fixup: {e}"),
        })?;
    // SAFETY: `fd` is a live descriptor opened with
    // `O_NOFOLLOW | O_DIRECTORY` — a symlink or non-directory is
    // refused at the open, so `fchown`/`fchmod` can only ever act on a
    // directory component this call created.
    if unsafe { fchown(fd.as_raw_fd(), account.uid, account.gid) } != 0 {
        return Err(LockError::StateDirCreate {
            path: dir.to_owned(),
            reason: format!(
                "cannot change its ownership to the target account (uid {}): {}",
                account.uid,
                io::Error::last_os_error()
            ),
        });
    }
    if unsafe { fchmod(fd.as_raw_fd(), 0o700) } != 0 {
        return Err(LockError::StateDirCreate {
            path: dir.to_owned(),
            reason: format!(
                "cannot change its mode to 0700: {}",
                io::Error::last_os_error()
            ),
        });
    }
    Ok(())
}

/// One non-blocking `flock(2)` attempt on a live fd.
fn flock_once(file: &File, op: c_int) -> io::Result<()> {
    // SAFETY: `file` owns a live fd; `flock` takes no caller memory.
    let rc = unsafe { flock(file.as_raw_fd(), op | LOCK_NB) };
    if rc == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

/// The bounded `LOCK_NB` poll (D3): back off 5 → 10 → 25 ms (capped)
/// against a monotonic `Instant` deadline — wall-clock jumps cannot
/// extend the wait, and no `SIGALRM`/thread is involved. `wait_secs
/// == 0` is a single attempt.
fn wait_for_flock(file: &File, op: c_int, wait_secs: u64) -> Result<(), io::Error> {
    // Defense in depth: even a caller that skipped the parser cannot
    // push `Instant + Duration` into overflow (a one-year wait cap).
    const MAX_WAIT_SECS: u64 = 86_400 * 365;
    let deadline = Instant::now() + Duration::from_secs(wait_secs.min(MAX_WAIT_SECS));
    let mut backoff = Duration::from_millis(5);
    loop {
        match flock_once(file, op) {
            Ok(()) => return Ok(()),
            Err(e) if e.raw_os_error() == Some(EINTR) => {
                if Instant::now() >= deadline {
                    return Err(e);
                }
                continue;
            }
            Err(e) if e.raw_os_error() == Some(EWOULDBLOCK) => {
                let now = Instant::now();
                if now >= deadline {
                    return Err(e);
                }
                let remaining = deadline.saturating_duration_since(now);
                sleep(backoff.min(remaining));
                backoff = (backoff * 2).min(Duration::from_millis(25));
            }
            Err(e) => return Err(e),
        }
    }
}

// Test-only holder-record failure injection (R3): while set, every
// holder-record write fails with `ENOSPC` so the guard-plus-warning
// path is provable without root or a full filesystem.
#[cfg(test)]
thread_local! {
    static HOLDER_WRITE_FAILS: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

/// Write the one-line holder record (`EGL-227` / `EGL-391-D2`).
fn write_holder_record(file: &mut File, record: &str) -> io::Result<()> {
    #[cfg(test)]
    if HOLDER_WRITE_FAILS.with(std::cell::Cell::get) {
        return Err(io::Error::from_raw_os_error(ENOSPC));
    }
    file.write_all(record.as_bytes())
}

/// The sanitized last non-empty line of `engine.lock`, bounded to the
/// final 4 KiB — the `holder:` tail of the contended diagnostic
/// (EGL-391-D2 / R3). Corrupted bytes render lossily, control
/// characters (including terminal escapes) become spaces, and an
/// empty or unreadable file reports `unknown`: a corrupted lock file
/// cannot inject anything into the operator's terminal.
fn read_holder_tail(file: &mut File) -> String {
    const TAIL: u64 = 4096;
    let len = match file.metadata() {
        Ok(meta) => meta.len(),
        Err(_) => return "unknown".to_owned(),
    };
    let start = len.saturating_sub(TAIL);
    if file.seek(SeekFrom::Start(start)).is_err() {
        return "unknown".to_owned();
    }
    let mut bytes = Vec::new();
    if file.take(TAIL).read_to_end(&mut bytes).is_err() {
        return "unknown".to_owned();
    }
    let text = String::from_utf8_lossy(&bytes);
    let line = text
        .lines()
        .rev()
        .find(|line| !line.trim().is_empty())
        .unwrap_or("");
    let cleaned: String = line
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect();
    let cleaned = cleaned.trim();
    if cleaned.is_empty() {
        "unknown".to_owned()
    } else {
        cleaned.to_owned()
    }
}

/// The shared acquire pipeline, minus the mode-specific outcomes.
enum Acquired {
    /// The kernel lock is held on `file`; write the holder record and
    /// wrap the fd.
    Held(File),
    /// A shared acquire timed out (EGL-227 D5) — degrade, holding
    /// nothing.
    SharedTimedOut,
}

/// Acquire `engine.lock` for `account` in `mode` (D3/D4/D5).
fn acquire_engine_lock(
    account: &AccountIdentity,
    mode: LockMode,
    wait_secs: u64,
) -> Result<Acquired, LockError> {
    ensure_state_dir_for_account(account)?;
    let lock_path = process::engine_lock_path(&account.home);
    let mut file = open_lock_file(&lock_path).map_err(|e| LockError::OpenLock {
        path: lock_path.clone(),
        reason: e.to_string(),
    })?;
    // EGL-645: the fd must be close-on-exec; `std` guarantees it on
    // Unix and this assert keeps any regression loud in debug/test.
    debug_assert!(matches!(has_cloexec(&file), Ok(true)));
    // EGL-316: root acting for another account fixes ownership on
    // the open fd — never a path-based chown.
    fixup_lock_ownership_for_root(process::effective_uid(), &file, account).map_err(|e| {
        LockError::OpenLock {
            path: lock_path.clone(),
            reason: format!("cannot set the target account's ownership (EGL-316): {e}"),
        }
    })?;
    match wait_for_flock(&file, mode.flock_op(), wait_secs) {
        Ok(()) => Ok(Acquired::Held(file)),
        // The wait budget ran out against a live holder. For shared
        // mode that is EGL-227 D5's degradation; for writers it is
        // the fail-closed contended error naming the holder. EINTR
        // can only surface here after the deadline, i.e. the same
        // exhausted budget.
        Err(e)
            if mode == LockMode::Shared
                && matches!(e.raw_os_error(), Some(EWOULDBLOCK) | Some(EINTR)) =>
        {
            Ok(Acquired::SharedTimedOut)
        }
        Err(e) if matches!(e.raw_os_error(), Some(EWOULDBLOCK) | Some(EINTR)) => {
            let holder = read_holder_tail(&mut file);
            Err(LockError::Contended {
                lock_path,
                waited_secs: wait_secs,
                holder,
            })
        }
        // A genuine flock(2) failure (ENOLCK, EBADF, …) is an open
        // failure, not contention — fail closed without pretending
        // another command runs.
        Err(e) => Err(LockError::OpenLock {
            path: lock_path,
            reason: format!("flock(2) failed: {e}"),
        }),
    }
}

/// Write the holder record for a now-held lock, producing the
/// EGL-391-D2 warning instead of an error when it fails.
///
/// Exclusive holders truncate first (EGL-227 D11 — the record stays
/// one line; shared readers never truncate). With `O_APPEND` the
/// write then lands at offset 0 for the exclusive case and at EOF
/// for the shared case. `set_len` and the write share one non-fatal
/// path: once the kernel lock is held, a full disk never aborts the
/// run.
fn record_holder(file: &mut File, lock_path: &Path, mode: LockMode) -> Option<HolderRecordWarning> {
    let started = format_iso8601_local(now_unix_secs());
    let record = format!(
        "pid={} mode={} started={}\n",
        process::current_pid(),
        mode.holder_word(),
        started
    );
    let outcome = if mode == LockMode::Exclusive {
        file.set_len(0)
            .and_then(|()| write_holder_record(file, &record))
    } else {
        write_holder_record(file, &record)
    };
    match outcome {
        Ok(()) => None,
        Err(_) => Some(HolderRecordWarning {
            lock_path: lock_path.to_owned(),
        }),
    }
}

/// The wall clock in Unix seconds for the `started=` stamp; a
/// pre-epoch clock (never in practice) stamps the epoch itself.
fn now_unix_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

/// Take the engine lock exclusively — engine mutators and root
/// `egresslock-setup` account writers (EGL-316). Fails closed on
/// contention naming the holder.
pub fn acquire_exclusive_lock_for_account(
    account: &AccountIdentity,
    wait_secs: u64,
) -> Result<ExclusiveLockOutcome, LockError> {
    let lock_path = process::engine_lock_path(&account.home);
    match acquire_engine_lock(account, LockMode::Exclusive, wait_secs)? {
        Acquired::Held(mut file) => {
            let warning = record_holder(&mut file, &lock_path, LockMode::Exclusive);
            Ok(ExclusiveLockOutcome::Held {
                guard: EngineLockGuard { file },
                warning,
            })
        }
        // The shared-only degradation path is unreachable here.
        Acquired::SharedTimedOut => unreachable!("exclusive acquires never degrade"),
    }
}

/// Take the engine lock shared for `verify` / `verify --ensured`
/// (EGL-227 D5): degrade to lock-free on writer contention instead
/// of failing.
pub fn acquire_verify_lock_for_account(
    account: &AccountIdentity,
    wait_secs: u64,
) -> Result<VerifyLockOutcome, LockError> {
    let lock_path = process::engine_lock_path(&account.home);
    match acquire_engine_lock(account, LockMode::Shared, wait_secs)? {
        Acquired::Held(mut file) => {
            let warning = record_holder(&mut file, &lock_path, LockMode::Shared);
            Ok(VerifyLockOutcome::Held {
                guard: EngineLockGuard { file },
                warning,
            })
        }
        Acquired::SharedTimedOut => Ok(VerifyLockOutcome::DegradedUnlocked),
    }
}

/// The EGL-315 mutex attempt (D6): one non-blocking exclusive
/// `flock` on `log-cap.lock`. `None` on contention or any open/lock
/// error — best-effort maintenance, never a `verify` failure mode.
///
/// Public (EGL-685): the CLI's verify path must attempt the same
/// mutex while it holds `AccountLock::Shared` (`gated_log_cap`) — a
/// shared account lock holder cannot use the
/// `VerifyLockOutcome::try_acquire_log_cap` method (that requires
/// the engine's `Held` state), so it calls this directly and applies
/// the same skip-on-contention semantics. Ensure holds `Exclusive`
/// and caps unconditionally, without this mutex.
pub fn try_lock_log_cap(account: &AccountIdentity) -> Option<LogCapLockGuard> {
    let path = process::log_cap_lock_path(&account.home);
    let file = open_lock_file(&path).ok()?;
    debug_assert!(matches!(has_cloexec(&file), Ok(true)));
    // EGL-316 (D4): root acting for another account fixes ownership
    // best-effort — a root-owned log-cap.lock would silently suppress
    // the account's own later verify rotation. A failed fixup still
    // returns the held lock: this run caps correctly, and log capping
    // never becomes a verify failure mode (D6).
    let _ = fixup_lock_ownership_for_root(process::effective_uid(), &file, account);
    match flock_once(&file, LOCK_EX) {
        Ok(()) => Some(LogCapLockGuard { file }),
        Err(_) => None,
    }
}

// --- host gateway stage liveness lock (EGL-682 D1, EGL-466/EGL-664) ---

/// The probe outcome for one existing host-gateway-stage `.lock`
/// (EGL-682 D1): the sweep side of the liveness contract.
#[derive(Debug)]
pub enum StageLockProbe {
    /// No `.lock` exists under the stage directory — it is not
    /// lock-protected (a crashed pre-lock `v0.13.0`/test fixture);
    /// age-only rules govern it.
    NoLockFile,
    /// A live process holds the lock — `flock` answered
    /// `EWOULDBLOCK`. Kernel-proven liveness (even a sharded lock
    /// domain under `EGRESSLOCK_GW_CLEANUP_GRACE=0` with an aged
    /// `mtime`): the stage is never reaped (`EGL-466` closed).
    HeldByLiveProcess,
    /// The probe itself acquired the lock — no live holder exists.
    /// The returned [`File`] owns the lock until dropped, so the
    /// sweep may act and release by dropping it.
    Acquired(File),
}

/// Create `<stage>/.lock` and acquire the stage liveness lock: one
/// non-blocking `flock(LOCK_EX | LOCK_NB)` on a `0600` `O_NOFOLLOW`
/// fd (Rust `std` sets `O_CLOEXEC`; verified by [`has_cloexec`]).
///
/// The fd is held for the lifetime of the caller's stage guard — a
/// concurrent sweep's [`probe_stage_liveness_lock`] then observes
/// [`StageLockProbe::HeldByLiveProcess`] and keeps the stage
/// unconditionally. On any error (including `EWOULDBLOCK`, which
/// cannot happen for a fresh `O_CREAT` path but is honest to report)
/// nothing is left held.
pub fn acquire_stage_liveness_lock(path: &Path) -> Result<File, io::Error> {
    let file = open_lock_file(path)?;
    debug_assert!(matches!(has_cloexec(&file), Ok(true)));
    flock_once(&file, LOCK_EX)?;
    Ok(file)
}

/// Probe one existing `<stage>/.lock` WITHOUT creating it: a live
/// concurrent apply proves itself by holding the lock, so a
/// non-blocking `flock(LOCK_EX | LOCK_NB)` answer of `EWOULDBLOCK`
/// means **live — never reap**; a successful acquisition means no
/// holder exists and the caller's age rule decides (EGL-682 D1).
///
/// A missing `.lock` is reported, not an error — the sweep's age
/// rule still governs such stages.
pub fn probe_stage_liveness_lock(path: &Path) -> io::Result<StageLockProbe> {
    let file = match OpenOptions::new()
        .read(true)
        .custom_flags(O_NOFOLLOW)
        .open(path)
    {
        Ok(file) => file,
        // A missing `.lock` is reported, not an error — the sweep's
        // age rule still governs such stages, and the probe never
        // creates anything.
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(StageLockProbe::NoLockFile),
        Err(e) => return Err(e),
    };
    match flock_once(&file, LOCK_EX) {
        Ok(()) => Ok(StageLockProbe::Acquired(file)),
        // `flock` reports a held lock as `EWOULDBLOCK`, which Rust
        // classifies as `ErrorKind::WouldBlock`.
        Err(e) if e.kind() == io::ErrorKind::WouldBlock => Ok(StageLockProbe::HeldByLiveProcess),
        Err(e) => Err(e),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::ffi::OsStr;
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    use std::process::Command;

    /// A scratch account rooted at a unique temp dir under
    /// `/tmp/opencode` (approved external scratch space — never the
    /// repo tree, never the harness-managed `/tmp` itself).
    fn scratch_account(tag: &str) -> AccountIdentity {
        let dir = std::env::temp_dir()
            .join("opencode")
            .join(format!("egl673-{tag}-{}", std::process::id()));
        let home = dir.join("home");
        std::fs::create_dir_all(&home).expect("scratch home");
        AccountIdentity {
            name: format!("egl673-{tag}"),
            uid: process::effective_uid(),
            gid: process::effective_gid(),
            home,
        }
    }

    /// The account as root would see it (a different uid) — for the
    /// ownership-fixup decision tests. The fixup itself is expected
    /// to fail EPERM as a non-root process, which is exactly the
    /// failure branch under test.
    fn root_view(account: &AccountIdentity, other_uid: u32) -> AccountIdentity {
        AccountIdentity {
            uid: other_uid,
            ..account.clone()
        }
    }

    /// True when this process can switch to a real uid other than 0 (a
    /// full root uid map). A single-uid user namespace (`unshare -r`)
    /// maps only the caller's uid, so the uid-12345 ownership fixtures
    /// are not executable there (EGL-691 F20).
    fn a_second_uid_is_mapped() -> bool {
        std::fs::read_to_string("/proc/self/uid_map").is_ok_and(|text| {
            text.lines().any(|line| {
                let fields: Vec<&str> = line.split_whitespace().collect();
                fields.len() == 3 && fields[2].parse::<u64>().is_ok_and(|count| count > 1)
            })
        })
    }

    #[test]
    fn lock_wait_parses_defaults_valid_and_invalid() {
        let m = LockPurpose::Mutator;
        let v = LockPurpose::Verify;
        // Defaults (Bash ${EGRESSLOCK_LOCK_WAIT:-30} / :-5).
        assert_eq!(parse_lock_wait_secs(None, m), Ok(30));
        assert_eq!(parse_lock_wait_secs(None, v), Ok(5));
        assert_eq!(parse_lock_wait_secs(Some(OsStr::new("")), m), Ok(30));
        // Valid integers, including Bash's leading zeros.
        assert_eq!(parse_lock_wait_secs(Some(OsStr::new("0")), m), Ok(0));
        assert_eq!(parse_lock_wait_secs(Some(OsStr::new("15")), v), Ok(15));
        assert_eq!(parse_lock_wait_secs(Some(OsStr::new("05")), v), Ok(5));
        assert_eq!(parse_lock_wait_secs(Some(OsStr::new("00")), m), Ok(0));
        // Huge-but-valid values cap at one year, never panic.
        assert_eq!(
            parse_lock_wait_secs(Some(OsStr::new("999999999999")), m),
            Ok(86_400 * 365)
        );
        // Invalid values fail closed with the exact Bash wording.
        for bad in ["-1", "abc", "1.5", "1x", " "] {
            let err = parse_lock_wait_secs(Some(OsStr::new(bad)), m).unwrap_err();
            assert_eq!(
                err.to_string(),
                format!(
                    "Error: EGRESSLOCK_LOCK_WAIT must be a non-negative integer \
number of seconds (got '{bad}')"
                ),
            );
            assert_eq!(err.exit_code(), egl_model::diag::ExitCode::FailClosed);
        }
        // A digit string that cannot fit any wait is refused too.
        assert!(parse_lock_wait_secs(
            Some(OsStr::new("99999999999999999999999999999999999999")),
            m
        )
        .is_err());
    }

    #[test]
    fn exclusive_lock_writes_one_line_holder_record() {
        let account = scratch_account("exclusive-record");
        let outcome = acquire_exclusive_lock_for_account(&account, 0).expect("uncontended acquire");
        let (guard, warning) = match outcome {
            ExclusiveLockOutcome::Held { guard, warning } => (guard, warning),
        };
        assert!(warning.is_none());

        // Simulate earlier holders' multi-line history, then have a
        // second exclusive acquire truncate it to one line (D11).
        drop(guard);
        let lock_path = process::engine_lock_path(&account.home);
        std::fs::write(
            &lock_path,
            "pid=1 mode=write started=2020-01-01T00:00:00+00:00\n\
             pid=2 mode=write started=2021-01-01T00:00:00+00:00\n",
        )
        .expect("seed stale records");
        let outcome = acquire_exclusive_lock_for_account(&account, 0).expect("second acquire");
        drop(outcome);
        let content = std::fs::read_to_string(&lock_path).expect("record readable");
        assert_eq!(
            content.lines().count(),
            1,
            "the exclusive holder truncates prior records: {content:?}"
        );
        let line = content.lines().next().unwrap_or_default();
        assert!(line.starts_with(&format!("pid={} ", process::current_pid())));
        assert!(line.contains("mode=write started="));
        // `date -Is` shape: YYYY-MM-DDTHH:MM:SS±HH:MM (25 chars).
        let started = line.split("started=").nth(1).unwrap_or_default();
        let stamp = started.as_bytes();
        assert_eq!(stamp.len(), 25, "ISO-8601 stamp: {started:?}");
        assert!(
            stamp[0..4].iter().all(u8::is_ascii_digit),
            "four-digit year: {started:?}"
        );
        assert_eq!(stamp[10], b'T', "date/time separator: {started:?}");
        let offset = &stamp[19..25];
        assert!(
            (offset[0] == b'+' || offset[0] == b'-') && offset[3] == b':',
            "±HH:MM local offset: {started:?}"
        );
    }

    #[test]
    fn second_writer_times_out_with_exact_contended_message() {
        let account = scratch_account("contended");
        let first =
            acquire_exclusive_lock_for_account(&account, 0).expect("first writer takes the lock");

        // A second exclusive acquire (new open file description)
        // times out immediately and names the holder.
        let err = acquire_exclusive_lock_for_account(&account, 0).unwrap_err();
        let lock_path = process::engine_lock_path(&account.home);
        match err.clone() {
            LockError::Contended {
                lock_path: path,
                waited_secs,
                holder,
            } => {
                assert_eq!(path, lock_path);
                assert_eq!(waited_secs, 0);
                assert!(
                    holder.starts_with(&format!(
                        "pid={} mode=write started=",
                        process::current_pid()
                    )),
                    "holder names the live writer: {holder:?}"
                );
            }
            other => panic!("expected Contended, got {other:?}"),
        }
        // The exact shipped operator line.
        assert_eq!(
            err.to_diag_error().to_string(),
            format!(
                "Error: another egresslock command is running for this account \
(waited 0s for the account lock; {}; holder: {}); re-run when it finishes",
                lock_path.display(),
                {
                    // Re-read for the expected message: the first
                    // holder's record line.
                    std::fs::read_to_string(&lock_path)
                        .expect("record readable")
                        .trim()
                        .to_owned()
                }
            )
        );
        drop(first);
        // Released on drop: an immediate re-acquire succeeds.
        acquire_exclusive_lock_for_account(&account, 0).expect("lock released with the guard");
    }

    #[test]
    fn shared_readers_coexist_but_block_writers() {
        let account = scratch_account("shared");
        let writer =
            acquire_exclusive_lock_for_account(&account, 0).expect("writer holds the lock");
        // Shared under an exclusive writer: degrade, holding nothing.
        match acquire_verify_lock_for_account(&account, 0).expect("no error") {
            VerifyLockOutcome::DegradedUnlocked => {}
            VerifyLockOutcome::Held { .. } => panic!("writer active — must degrade"),
        }
        drop(writer);

        // EGL-227 D11: shared readers never truncate — seed a stale
        // multi-line history and confirm the readers append to it.
        let lock_path = process::engine_lock_path(&account.home);
        std::fs::write(
            &lock_path,
            "pid=1 mode=write started=2020-01-01T00:00:00+00:00\n\
             pid=2 mode=write started=2021-01-01T00:00:00+00:00\n",
        )
        .expect("seed stale records");

        // Shared + shared coexist; both write holder records.
        let first = acquire_verify_lock_for_account(&account, 0).expect("first reader");
        let second = acquire_verify_lock_for_account(&account, 0).expect("second reader");
        let VerifyLockOutcome::Held { warning, .. } = &second else {
            panic!("both shared holders acquire");
        };
        assert!(warning.is_none());
        let content = std::fs::read_to_string(&lock_path).expect("record readable");
        let lines: Vec<&str> = content.lines().collect();
        assert_eq!(lines.len(), 4, "append, never truncate: {content:?}");
        assert!(
            lines[2].contains("mode=read") && lines[3].contains("mode=read"),
            "reader records appended: {content:?}"
        );
        // A writer still times out against two readers (wait 0).
        assert!(matches!(
            acquire_exclusive_lock_for_account(&account, 0),
            Err(LockError::Contended { .. })
        ));
        drop(first);
        drop(second);
        acquire_exclusive_lock_for_account(&account, 0)
            .expect("writer succeeds after readers drop");
    }

    #[test]
    fn lock_wait_polls_until_the_holder_releases() {
        let account = scratch_account("wait");
        let (ready_tx, ready_rx) = std::sync::mpsc::channel();
        let (release_tx, release_rx) = std::sync::mpsc::channel();
        let holder_account = account.clone();
        let holder = std::thread::spawn(move || {
            let guard = acquire_exclusive_lock_for_account(&holder_account, 0)
                .expect("holder takes the lock");
            ready_tx.send(()).expect("signal ready");
            release_rx
                .recv_timeout(Duration::from_secs(10))
                .expect("release signal");
            drop(guard);
        });
        ready_rx
            .recv_timeout(Duration::from_secs(10))
            .expect("holder ready");

        // A zero wait is still a single attempt: fail immediately.
        assert!(matches!(
            acquire_exclusive_lock_for_account(&account, 0),
            Err(LockError::Contended { .. })
        ));

        // A positive wait polls the same live holder and acquires once
        // it releases. The holder is released only after the acquirer
        // is running, so the wait window is the one under test.
        let acquirer_account = account.clone();
        let started = std::sync::Arc::new(std::sync::Barrier::new(2));
        let acquirer_started = started.clone();
        let acquirer = std::thread::spawn(move || {
            acquirer_started.wait();
            let begun = Instant::now();
            let result = acquire_exclusive_lock_for_account(&acquirer_account, 2);
            (result.map(|_| ()), begun.elapsed())
        });
        started.wait();
        // 20 ms is the ticket's witness window: the acquirer has had
        // ample time to enter the poll loop while the holder is live.
        std::thread::sleep(Duration::from_millis(20));
        release_tx.send(()).expect("release the holder");

        let (result, elapsed) = acquirer.join().expect("acquirer thread");
        result.expect("a 2 s wait acquires after the holder releases");
        assert!(
            elapsed >= Duration::from_millis(10),
            "the positive wait was exercised: {elapsed:?}"
        );
        holder.join().expect("holder thread");
    }

    #[test]
    fn cloexec_holds_and_children_never_inherit_the_lock() {
        let account = scratch_account("cloexec");
        let ExclusiveLockOutcome::Held { guard, warning } =
            acquire_exclusive_lock_for_account(&account, 0).expect("acquire");
        assert!(warning.is_none());
        // The guard owns the only fd; verify FD_CLOEXEC through it.
        let EngineLockGuard { file } = &guard;
        assert_eq!(has_cloexec(file), Ok(true));
        // A long-lived child exists while the parent holds the lock.
        let mut child = Command::new("/bin/sh")
            .arg("-c")
            .arg("sleep 10")
            .spawn()
            .expect("spawn child");
        // Parent releases; the child keeps running. If the fd leaked
        // past execve, the kernel lock would live on in the child
        // and this acquire would block (EGL-645 / R1).
        drop(guard);
        acquire_exclusive_lock_for_account(&account, 0)
            .expect("lock is free despite the live child");
        let _ = child.kill();
        let _ = child.wait();
    }

    #[test]
    fn log_cap_lock_serializes_shared_verifiers() {
        let account = scratch_account("logcap");
        // Degraded verify never touches the log-cap lock, even when
        // it is completely free (EGL-315).
        assert!(VerifyLockOutcome::DegradedUnlocked
            .try_acquire_log_cap(&account)
            .is_none());

        let writer =
            acquire_exclusive_lock_for_account(&account, 0).expect("writer blocks verifiers");
        drop(writer);

        let first = acquire_verify_lock_for_account(&account, 0).expect("first shared verify");
        let second = acquire_verify_lock_for_account(&account, 0).expect("second shared verify");
        let cap = first
            .try_acquire_log_cap(&account)
            .expect("first verifier caps the logs");
        assert!(
            second.try_acquire_log_cap(&account).is_none(),
            "second verifier skips gw_log_cap"
        );
        let lock_path = process::log_cap_lock_path(&account.home);
        assert!(lock_path.is_file(), "log-cap.lock exists");
        assert_eq!(
            std::fs::symlink_metadata(&lock_path)
                .expect("log-cap.lock stat")
                .permissions()
                .mode()
                & 0o777,
            0o600
        );
        drop(cap);
        // Released: the next verifier can take it.
        assert!(second.try_acquire_log_cap(&account).is_some());
        drop(first);
        drop(second);
    }

    #[test]
    fn symlinked_state_paths_and_lock_files_are_refused() {
        let account = scratch_account("symlink");
        let state = process::engine_state_dir(&account.home);
        std::fs::create_dir_all(&state).expect("state dir");
        std::fs::write(state.join("target"), " precious ").expect("target content");

        // A symlinked engine.lock is refused without following it.
        let lock = process::engine_lock_path(&account.home);
        std::os::unix::fs::symlink(state.join("target"), &lock).expect("symlink the lock");
        assert!(matches!(
            acquire_exclusive_lock_for_account(&account, 0),
            Err(LockError::OpenLock { .. })
        ));
        assert_eq!(
            std::fs::read_to_string(state.join("target")).expect("untouched"),
            " precious "
        );

        // A symlinked state directory is refused, target untouched.
        let home2 = account.home.parent().unwrap().join("home2");
        std::fs::create_dir_all(&home2).expect("home2");
        std::fs::write(home2.join("outside"), "data").expect("outside content");
        std::os::unix::fs::symlink(home2.join("outside"), home2.join(".local")).unwrap();
        let account2 = AccountIdentity {
            home: home2.clone(),
            ..account.clone()
        };
        let err = acquire_exclusive_lock_for_account(&account2, 0).unwrap_err();
        assert!(matches!(err, LockError::StateDirCreate { .. }));
        assert_eq!(
            std::fs::read_to_string(home2.join("outside")).unwrap(),
            "data"
        );
    }

    #[test]
    fn holder_record_failure_keeps_the_lock_and_warns() {
        let account = scratch_account("holder-enospc");
        HOLDER_WRITE_FAILS.with(|f| f.set(true));
        let outcome = acquire_exclusive_lock_for_account(&account, 0);
        HOLDER_WRITE_FAILS.with(|f| f.set(false));
        let ExclusiveLockOutcome::Held { guard, warning } =
            outcome.expect("ENOSPC never aborts the serialized run (EGL-391-D2)");
        let warning = warning.expect("the failed record surfaces as a warning");
        let lock_path = process::engine_lock_path(&account.home);
        assert_eq!(warning.lock_path(), lock_path);
        // The exact S1 stderr line.
        assert_eq!(
            warning.to_stderr_line(),
            format!(
                "warning: the account lock could not record who holds it ({}): \
the lock is held for this run; a later \"another egresslock command is running\" \
message may show \"holder: unknown\" or a stale record",
                lock_path.display()
            )
        );
        // The guard is genuinely held: a contender still gets the
        // contended error, with holder "unknown" (empty file).
        assert!(matches!(
            acquire_exclusive_lock_for_account(&account, 0),
            Err(LockError::Contended { holder, .. }) if holder == "unknown"
        ));
        drop(guard);
        acquire_exclusive_lock_for_account(&account, 0).expect("released on drop");
    }

    #[test]
    fn contended_holder_tail_is_sanitized() {
        let account = scratch_account("sanitized");
        let writer =
            acquire_exclusive_lock_for_account(&account, 0).expect("writer holds the lock");
        // Corrupt the record while the writer holds the lock: raw
        // control characters, an ANSI escape, invalid UTF-8 bytes.
        let lock_path = process::engine_lock_path(&account.home);
        std::fs::write(
            &lock_path,
            b"pid=1 mode=write started=\x1b[31m\xf0\x28\x9c bad\n",
        )
        .expect("corrupt the record");
        match acquire_exclusive_lock_for_account(&account, 0).unwrap_err() {
            LockError::Contended { holder, .. } => {
                // No control character (and specifically no ESC) can
                // survive into the operator's terminal (R3); invalid
                // UTF-8 renders lossily as U+FFFD.
                assert!(
                    !holder.chars().any(char::is_control),
                    "control bytes are stripped: {holder:?}"
                );
                // The printable part stays — the tail is still useful.
                assert!(
                    holder.contains("[31m") && holder.contains("bad"),
                    "printable tail kept: {holder:?}"
                );
            }
            other => panic!("expected Contended, got {other:?}"),
        }
        drop(writer);
    }

    #[test]
    fn state_dir_refuses_a_preexisting_component_the_account_cannot_traverse() {
        if process::effective_uid() == 0 {
            // EGL-691 F20 (EGL-702): the mode-bit fixture is
            // meaningless to a real root euid (root traverses 0400),
            // and the simulated-root path needs a non-root probe.
            return;
        }
        // EGL-691 F12 (mirrors the F2/F8 confdir probe): a component
        // that already exists is accepted only when the account can
        // search it. 0400 is the false-accept state (readable, not
        // searchable); 0100 is the false-refuse state (searchable,
        // not readable) and stays accepted.
        let account = scratch_account("traverse");
        let local = account.home.join(".local");
        std::fs::create_dir_all(&local).expect("pre-existing .local");
        std::fs::set_permissions(&local, std::fs::Permissions::from_mode(0o400)).expect("0400");
        let err = ensure_state_dir_with_euid(&account, 0).unwrap_err();
        assert!(matches!(err, LockError::StateDirCreate { .. }), "{err:?}");
        assert!(
            err.to_string().contains("cannot traverse it"),
            "the refusal names the unreachable component: {err}"
        );
        assert!(
            !local.join("state").exists(),
            "nothing is created inside an unreachable tree"
        );

        // 0100: traversable but unreadable — accepted. Pre-create the
        // remaining components (a non-root test process cannot mkdir
        // inside a 0100 directory; root could), then confirm the walk
        // accepts the traversable-but-unreadable component.
        std::fs::set_permissions(&local, std::fs::Permissions::from_mode(0o700)).expect("0700");
        std::fs::create_dir_all(local.join("state/egresslock")).expect("pre-create state");
        std::fs::set_permissions(&local, std::fs::Permissions::from_mode(0o100)).expect("0100");
        let state = ensure_state_dir_with_euid(&account, 0).expect("traversable accepted");
        assert_eq!(state, local.join("state/egresslock"));
        assert_eq!(
            std::fs::metadata(&local)
                .expect("local stat")
                .permissions()
                .mode()
                & 0o777,
            0o100,
            "an existing operator-set mode is not rewritten"
        );

        // A pre-existing `/state` 0400 is refused the same way.
        std::fs::set_permissions(&local, std::fs::Permissions::from_mode(0o700)).expect("0700");
        std::fs::set_permissions(local.join("state"), std::fs::Permissions::from_mode(0o400))
            .expect("state 0400");
        let err = ensure_state_dir_with_euid(&account, 0).unwrap_err();
        assert!(matches!(err, LockError::StateDirCreate { .. }), "{err:?}");
        assert!(err.to_string().contains("cannot traverse it"), "{err}");

        std::fs::set_permissions(local.join("state"), std::fs::Permissions::from_mode(0o700))
            .expect("restore");
        let _ = std::fs::remove_dir_all(&account.home);
    }

    #[test]
    fn ownership_fixup_paths_respect_the_root_decision() {
        if process::effective_uid() == 0 {
            // EGL-691 F20 (EGL-702): the fixture pins the non-root
            // decision seam with a simulated euid 0; a real root euid
            // takes the privilege-dropping branch instead.
            return;
        }
        let account = scratch_account("ownership");
        // Non-root for self: no-op, and the created state dir + lock
        // stay owned by the caller (verified through the acquire
        // path below succeeding with unchanged ownership).
        let me = process::effective_uid();
        assert!(fixup_created_dir_for_root(me, &account.home.join(".local"), &account).is_ok());
        // Non-root for another account: also a no-op by decision —
        // the euid gate, not the fs, decides.
        let other = root_view(&account, 12_345);
        assert!(fixup_created_dir_for_root(me, &account.home.join(".local"), &other).is_ok());

        // The root decision with a non-root process exercises the
        // failure branch cleanly (EPERM), never a silent pass.
        let created_dir = account.home.join(".local");
        std::fs::create_dir_all(&created_dir).expect("created dir to fix up");
        let err = fixup_created_dir_for_root(0, &created_dir, &other).unwrap_err();
        assert!(matches!(err, LockError::StateDirCreate { .. }), "{err:?}");
        assert!(
            err.to_string().contains("cannot change its ownership"),
            "{err}"
        );

        // The full acquire path as non-root: state dir mode 0700 and
        // lock 0600, owned by the caller.
        let ExclusiveLockOutcome::Held { .. } =
            acquire_exclusive_lock_for_account(&account, 0).expect("acquire");
        let state = process::engine_state_dir(&account.home);
        let state_meta = std::fs::symlink_metadata(&state).expect("state stat");
        assert_eq!(state_meta.mode() & 0o777, 0o700);
        assert_eq!(state_meta.uid(), me);
        let lock_meta =
            std::fs::symlink_metadata(process::engine_lock_path(&account.home)).expect("lock stat");
        assert_eq!(lock_meta.mode() & 0o777, 0o600);
        assert_eq!(lock_meta.uid(), me);
    }

    #[test]
    fn partial_state_dir_creation_fixes_each_component_immediately() {
        // EGL-673 F10: the deferred-fixup bug left `.local` root-owned
        // when a deeper mkdir failed. With per-component immediate
        // fixup, a failure on component 1 stops before component 2 is
        // created, and a failure on component 2 leaves component 1
        // already fixed up.
        let account = scratch_account("partial");

        // A failure injected immediately after component 1's fixup must
        // stop before component 2 exists.
        FAIL_AFTER_COMPONENT.with(|f| f.set(1));
        let err = ensure_state_dir_with_euid(&account, process::effective_uid()).unwrap_err();
        FAIL_AFTER_COMPONENT.with(|f| f.set(0));
        assert!(matches!(err, LockError::StateDirCreate { .. }), "{err:?}");
        let local = account.home.join(".local");
        assert!(local.is_dir(), "the first component was created");
        assert!(
            !local.join("state").exists(),
            "a failed fixup stops the next component"
        );

        // Root-capable positive evidence: after component 1's injected
        // failure, `.local` is already owned by the account (the
        // deferred-fixup bug would have left it root:root / unfixed).
        if process::effective_uid() == 0 && a_second_uid_is_mapped() {
            let base = std::env::temp_dir()
                .join("opencode")
                .join(format!("egl691-f10-root-{}", std::process::id()));
            let home = base.join("home");
            std::fs::create_dir_all(&home).expect("root home");
            let account = AccountIdentity {
                name: "egl-f10-root".to_owned(),
                uid: 12_345,
                gid: 12_345,
                home: home.clone(),
            };
            FAIL_AFTER_COMPONENT.with(|f| f.set(1));
            let err = ensure_state_dir_with_euid(&account, 0).unwrap_err();
            FAIL_AFTER_COMPONENT.with(|f| f.set(0));
            assert!(matches!(err, LockError::StateDirCreate { .. }), "{err:?}");
            let meta = std::fs::symlink_metadata(home.join(".local")).expect("local stat");
            assert_eq!(
                meta.uid(),
                12_345,
                "component 1 fixed up before the failure"
            );
            assert_eq!(meta.gid(), 12_345);
            assert_eq!(meta.mode() & 0o777, 0o700);
            assert!(!home.join(".local/state").exists());
            let _ = std::fs::remove_dir_all(&base);
        }
    }

    #[test]
    fn fixup_open_refuses_swapped_components_without_root() {
        // R6/F1: the fixup open must refuse a component swapped after
        // its create — a symlink (to a file or a directory) or a
        // regular file — so root's `fchown` can never act on an
        // attacker-chosen inode. The refusal is privilege-independent
        // (the flags act at the open), which is exactly what makes
        // it testable from a non-root process: the simulated-root
        // decision (euid 0) passes the gate, and the open is what
        // fails. On this kernel `O_NOFOLLOW | O_DIRECTORY` refuses
        // every non-directory — symlinks included — with `ENOTDIR`
        // (the classic `O_NOFOLLOW` `ELOOP` surfaces only without
        // `O_DIRECTORY`, as the lock-file refusal test pins); what
        // matters here is the refused-not-followed shape: an open
        // that followed the swap would fail later at the `fchown`
        // ("cannot change its ownership"), not here at the open.
        let account = scratch_account("fixup-refuse");
        let other = root_view(&account, 12_345);
        let refuse = |swapped: &PathBuf| {
            let err = fixup_created_dir_for_root(0, swapped, &other).unwrap_err();
            assert!(matches!(err, LockError::StateDirCreate { .. }), "{err:?}");
            assert!(
                err.to_string()
                    .contains("cannot open it for the account-ownership fixup"),
                "{err}"
            );
            assert!(err.to_string().contains("os error 20"), "ENOTDIR: {err}");
        };

        // A swapped symlink to an attacker-chosen file: refused at
        // the open, and the target's bytes are never touched.
        let victim_file = account.home.join("victim");
        std::fs::write(&victim_file, "attacker-chosen data").expect("victim file");
        let swapped_link = account.home.join(".local");
        std::os::unix::fs::symlink(&victim_file, &swapped_link).expect("swapped symlink");
        refuse(&swapped_link);
        assert_eq!(
            std::fs::read_to_string(&victim_file).unwrap(),
            "attacker-chosen data"
        );

        // A swapped symlink to an attacker-chosen directory (the
        // strongest R6 shape, e.g. `/etc`): also refused, with the
        // directory left untouched.
        let victim_dir = account.home.join("victim-dir");
        std::fs::create_dir(&victim_dir).expect("victim dir");
        std::fs::write(victim_dir.join("keep"), "kept").expect("victim dir content");
        let swapped_dirlink = account.home.join("state");
        std::os::unix::fs::symlink(&victim_dir, &swapped_dirlink).expect("swapped dir symlink");
        refuse(&swapped_dirlink);
        assert_eq!(
            std::fs::read_to_string(victim_dir.join("keep")).unwrap(),
            "kept"
        );

        // A swapped regular file: refused too — the fixup never
        // opens anything that is not a directory.
        let swapped_file = account.home.join(".local2");
        std::fs::write(&swapped_file, "not a directory").expect("swapped file");
        refuse(&swapped_file);
    }

    #[test]
    fn lock_error_diag_classes_are_fail_closed() {
        let e = LockError::Contended {
            lock_path: PathBuf::from("/home/u/.local/state/egresslock/engine.lock"),
            waited_secs: 30,
            holder: "unknown".to_owned(),
        };
        assert_eq!(
            e.to_diag_error().exit_code(),
            egl_model::diag::ExitCode::FailClosed
        );
        assert!(e
            .to_string()
            .starts_with("Error: another egresslock command"));
        let e = LockError::StateDirCreate {
            path: PathBuf::from("/home/u/.local/state/egresslock"),
            reason: "exists but is not a directory".to_owned(),
        };
        assert_eq!(
            e.to_diag_error().exit_code(),
            egl_model::diag::ExitCode::FailClosed
        );
    }

    #[test]
    fn profile_state_dir_creates_0700_components_and_refuses_symlinks() {
        let account = scratch_account("profile-state");
        let profile_dir =
            ensure_profile_state_dir(&account, "main").expect("create profile state dir");
        assert_eq!(
            profile_dir,
            process::profile_state_dir(&account.home, "main")
        );
        for path in [
            profile_dir.parent().expect("profiles dir").to_path_buf(),
            profile_dir.clone(),
        ] {
            let meta = std::fs::symlink_metadata(&path).expect("state component stat");
            assert!(meta.is_dir(), "{} is a directory", path.display());
            assert_eq!(meta.mode() & 0o777, 0o700, "{} is 0700", path.display());
        }

        // An already-existing profile state dir is accepted.
        assert_eq!(
            ensure_profile_state_dir(&account, "main").expect("idempotent"),
            profile_dir
        );

        // A symlinked `profiles` component is refused, never followed.
        let home2 = account.home.parent().unwrap().join("home2");
        std::fs::create_dir_all(&home2).unwrap();
        std::fs::create_dir_all(home2.join(".local/state/egresslock")).unwrap();
        let victim = home2.join("victim");
        std::fs::create_dir(&victim).unwrap();
        std::fs::write(victim.join("keep"), "kept").unwrap();
        std::os::unix::fs::symlink(&victim, home2.join(".local/state/egresslock/profiles"))
            .unwrap();
        let account2 = AccountIdentity {
            home: home2.clone(),
            ..account.clone()
        };
        let err = ensure_profile_state_dir(&account2, "main").unwrap_err();
        assert!(matches!(err, LockError::StateDirCreate { .. }), "{err:?}");
        assert!(err.to_string().contains("symlink"), "{err}");
        assert_eq!(
            std::fs::read_to_string(victim.join("keep")).unwrap(),
            "kept"
        );
        assert!(
            !victim.join("main").exists(),
            "nothing created through link"
        );

        // A symlinked per-profile component is refused too.
        let home3 = account.home.parent().unwrap().join("home3");
        std::fs::create_dir_all(home3.join(".local/state/egresslock/profiles")).unwrap();
        let victim3 = home3.join("victim3");
        std::fs::create_dir(&victim3).unwrap();
        std::os::unix::fs::symlink(
            &victim3,
            home3.join(".local/state/egresslock/profiles/main"),
        )
        .unwrap();
        let account3 = AccountIdentity {
            home: home3.clone(),
            ..account.clone()
        };
        let err = ensure_profile_state_dir(&account3, "main").unwrap_err();
        assert!(matches!(err, LockError::StateDirCreate { .. }), "{err:?}");

        // A non-directory component is refused, and a profile name that
        // is not a single path component is rejected before any write.
        std::fs::write(home3.join(".local/state/egresslock/profiles/other"), "file").unwrap();
        let err = ensure_profile_state_dir(&account3, "other").unwrap_err();
        assert!(matches!(err, LockError::StateDirCreate { .. }), "{err:?}");
        let err = ensure_profile_state_dir(&account3, "../escape").unwrap_err();
        assert!(matches!(err, LockError::StateDirCreate { .. }), "{err:?}");
        assert!(!home3
            .join(".local/state/egresslock/profiles/escape")
            .exists());

        // The root-for-account traversal guard applies to the child
        // components (simulated euid 0, no privileges needed).
        let home4 = account.home.parent().unwrap().join("home4");
        std::fs::create_dir_all(home4.join(".local/state/egresslock/profiles")).unwrap();
        std::fs::set_permissions(
            home4.join(".local/state/egresslock/profiles"),
            std::fs::Permissions::from_mode(0o400),
        )
        .unwrap();
        let account4 = root_view(
            &AccountIdentity {
                home: home4.clone(),
                ..account.clone()
            },
            12_345,
        );
        let err = ensure_profile_state_dir_with_euid(&account4, "main", 0).unwrap_err();
        assert!(matches!(err, LockError::StateDirCreate { .. }), "{err:?}");
        assert!(err.to_string().contains("cannot traverse it"), "{err}");
        std::fs::set_permissions(
            home4.join(".local/state/egresslock/profiles"),
            std::fs::Permissions::from_mode(0o700),
        )
        .unwrap();

        let _ = std::fs::remove_dir_all(account.home.parent().unwrap());
    }

    #[test]
    fn validate_profile_state_dir_refuses_symlinks_and_non_dirs_without_creating() {
        let account = scratch_account("validate-profile");
        let dir = account.home.parent().unwrap().to_path_buf();

        // Missing state: valid, and nothing is created.
        validate_profile_state_dir(&account, "main").expect("missing state path is absent");
        assert!(!account.home.join(".local").exists());

        // Symlinked `.local`: refused with StateDirInvalid.
        let victim = dir.join("victim");
        std::fs::create_dir(&victim).unwrap();
        std::fs::write(victim.join("pins"), b"keep").unwrap();
        std::os::unix::fs::symlink(&victim, account.home.join(".local")).unwrap();
        let err = validate_profile_state_dir(&account, "main").unwrap_err();
        assert!(matches!(err, LockError::StateDirInvalid { .. }), "{err:?}");
        assert!(err.to_string().contains("symlink"), "{err}");
        std::fs::remove_file(account.home.join(".local")).unwrap();

        // Symlinked `profiles` component: refused.
        std::fs::create_dir_all(account.home.join(".local/state/egresslock")).unwrap();
        std::os::unix::fs::symlink(
            &victim,
            account.home.join(".local/state/egresslock/profiles"),
        )
        .unwrap();
        let err = validate_profile_state_dir(&account, "main").unwrap_err();
        assert!(matches!(err, LockError::StateDirInvalid { .. }), "{err:?}");
        std::fs::remove_file(account.home.join(".local/state/egresslock/profiles")).unwrap();

        // A regular file at `profiles/<p>`: refused (not a directory).
        let profiles = account.home.join(".local/state/egresslock/profiles");
        std::fs::create_dir(&profiles).unwrap();
        let profile_path = profiles.join("main");
        std::fs::write(&profile_path, b"file").unwrap();
        let err = validate_profile_state_dir(&account, "main").unwrap_err();
        assert!(matches!(err, LockError::StateDirInvalid { .. }), "{err:?}");
        assert!(err.to_string().contains("not a directory"), "{err}");
        std::fs::remove_file(&profile_path).unwrap();

        // Real directories validate and still create nothing new.
        std::fs::create_dir(&profile_path).unwrap();
        validate_profile_state_dir(&account, "main").expect("real chain validates");
        assert!(!profile_path.join("pins").exists());

        // EGL-793 F10: an existing profile directory the account
        // cannot write is refused by the writer helper.
        std::fs::set_permissions(&profile_path, std::fs::Permissions::from_mode(0o500)).unwrap();
        let check_account = if process::effective_uid() == 0 {
            if !a_second_uid_is_mapped() {
                std::fs::set_permissions(&profile_path, std::fs::Permissions::from_mode(0o700))
                    .unwrap();
                let _ = std::fs::remove_dir_all(&dir);
                return;
            }
            let mut account = root_view(&account, 12_345);
            account.name = process::lookup_account_by_uid(process::effective_uid())
                .expect("self account name")
                .name;
            std::os::unix::fs::chown(&profile_path, Some(12_345), Some(account.gid))
                .expect("chown fixture profile dir");
            account
        } else {
            account.clone()
        };
        let err = ensure_profile_state_dir(&check_account, "main").unwrap_err();
        assert!(matches!(err, LockError::StateDirCreate { .. }), "{err:?}");
        assert!(err.to_string().contains("cannot write it"), "{err}");
        std::fs::set_permissions(&profile_path, std::fs::Permissions::from_mode(0o700)).unwrap();

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn stage_liveness_lock_proves_a_live_holder_and_releases_on_drop() {
        // EGL-682 D1 / EGL-466: while a stage guard holds the lock,
        // the sweep's probe must answer HeldByLiveProcess — kernel
        // liveness, never an mtime guess. After the guard drops, the
        // probe acquires (no holder), and a missing path reports
        // NoLockFile without creating anything.
        let dir = std::env::temp_dir()
            .join("opencode")
            .join(format!("egl682-stage-lock-{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("scratch dir");
        let lock_path = dir.join(".lock");

        assert!(matches!(
            probe_stage_liveness_lock(&lock_path).expect("probe missing"),
            StageLockProbe::NoLockFile
        ));
        assert!(!lock_path.exists(), "the probe never creates the lock");

        let guard = acquire_stage_liveness_lock(&lock_path).expect("acquire");
        assert!(matches!(
            probe_stage_liveness_lock(&lock_path).expect("probe held"),
            StageLockProbe::HeldByLiveProcess
        ));
        // The lock file is 0600 and the fd is close-on-exec.
        let meta = std::fs::symlink_metadata(&lock_path).expect("lock stat");
        assert_eq!(meta.mode() & 0o777, 0o600);
        assert!(has_cloexec(&guard).expect("cloexec"));

        drop(guard);
        let probe = probe_stage_liveness_lock(&lock_path).expect("probe free");
        assert!(matches!(probe, StageLockProbe::Acquired(_)));
        // Dropping the probe releases the lock again (the sweep owns
        // it only for its own decision window).
        drop(probe);
        let guard2 = acquire_stage_liveness_lock(&lock_path).expect("re-acquire");
        drop(guard2);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn stage_liveness_lock_refuses_a_symlinked_lock_path() {
        // `O_NOFOLLOW` on both halves: a symlinked `.lock` is
        // refused at the open, never followed into an
        // attacker-chosen inode.
        let dir = std::env::temp_dir()
            .join("opencode")
            .join(format!("egl682-stage-link-{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("scratch dir");
        let victim = dir.join("victim");
        std::fs::write(&victim, "attacker bytes").expect("victim");
        let lock_path = dir.join(".lock");
        std::os::unix::fs::symlink(&victim, &lock_path).expect("symlink");
        assert!(acquire_stage_liveness_lock(&lock_path).is_err());
        assert!(probe_stage_liveness_lock(&lock_path).is_err());
        assert_eq!(
            std::fs::read_to_string(&victim).expect("victim intact"),
            "attacker bytes"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }
}
