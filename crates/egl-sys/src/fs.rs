//! Crash-safe atomic storage — the `fsync` + rename seam
//! (Chunk 1.3b, EGL-674).
//!
//! One in-process replacement for the Bash `mktemp` + `mv -T` +
//! `ln` plumbing the frozen engine uses for every state/conf write:
//!
//! - [`atomic_write`] — the co-located state/conf atomic replacement
//!   (`write_pin_record` `egresslock:2681`, `revoke_pending_write`
//!   `:2958`, `conf_add_allow_host` `:10601`, `conf_delete_allow_host`
//!   `:10634`): sibling `O_CREAT|O_EXCL|O_NOFOLLOW` temp, `fchmod`,
//!   `write_all`, `fsync`, a pre-rename target recheck that refuses a
//!   symlink/directory, `rename(2)`, and the parent-directory `fsync`
//!   (EGL-391-D5, EGL-539-D1, D3).
//! - [`publish_no_clobber`] — the `egresslock init` / `egresslock-setup
//!   --init-conf` starter contract (`egresslock:10905`): stage, then
//!   `hard_link` so an existing file, dangling symlink, or directory is
//!   NEVER overwritten — `link(2)` fails `EEXIST` on every one of them
//!   (EGL-555 / EGL-433, D2), with the non-hardlink filesystem fallback
//!   only on `EXDEV`/`EPERM`/`ENOSYS`/`EOPNOTSUPP` and only when the
//!   target is confirmed absent (EGL-555-D3).
//! - [`commit_staged_allowlist`] — the `allow`/`disallow` rewrite
//!   (`egresslock:10109` / `:10291`): a verified owner-only `0700`
//!   sibling stage directory, a `0600` candidate that gets the
//!   source's `(mode, uid, gid)` only immediately before the rename,
//!   a single in-memory source snapshot (`ARC-30-D2`), and a
//!   post-rename stage cleanup failure reported as a warning instead
//!   of a refusal (EGL-392, EGL-402-D3/D4).
//! - [`HardLinkBackup`] — the `EGL-389` zero-space pre-image freeze:
//!   `hard_link` beside the source before the rewrite, `restore()` by
//!   same-directory rename if the downstream apply fails,
//!   `remove_on_success()` once it commits.
//! - [`write_user_output_0600`] — the `proxy-env --out` untrusted
//!   target gate (`proxy_env_write_out` `egresslock:8805-8930`,
//!   EGL-246 / EGL-387 / EGL-424): newline refusal, canonical-parent
//!   rewrite, the kernel `(dev, ino)` identity proof, owner +
//!   world/group-writable refusals in that order, and the late
//!   directory/symlink recheck before the rename — returning the
//!   canonicalized path for stdout (EGL-387-D6).
//!
//! Posture (D1–D3): zero external crates — the random temp names use
//! Linux `getrandom(2)` (with a `/dev/urandom` fallback only on
//! `ENOSYS`); every temp is `O_CREAT|O_EXCL|O_NOFOLLOW` with an RAII
//! unlink on drop; atomic replacement is `std::fs::rename` and
//! no-clobber publication is `std::fs::hard_link` — never `renameat2`,
//! which is absent from `musl` libc (verified against the
//! `x86_64`/`aarch64` `musl` sysroots in the EGL-674 research pass);
//! and every mutator ends with a parent-directory `sync_all` so a
//! power loss cannot lose the new directory entry (D3). All staging
//! happens in private/co-located directories — zero `/tmp` paths
//! (EGL-664).
//!
//! The `O_NOFOLLOW` constant is the arch-exact one shared with
//! [`crate::lock`] (EGL-673), and the directory `fsync` deliberately
//! uses plain `File::open` + an `is_dir` check instead of raw
//! `O_DIRECTORY`, so no arch-divergent constants enter this module.

use std::ffi::{c_char, c_int, c_uint, c_void};
use std::ffi::{CString, OsStr, OsString};
use std::fmt;
use std::fs::{File, OpenOptions};
use std::io::{self, ErrorKind, Read, Write};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt};
use std::os::unix::io::AsRawFd;
use std::path::{Path, PathBuf};

use egl_model::diag::DiagError;

use crate::error::SysError;
use crate::lock::O_NOFOLLOW;
use crate::process::{current_pid, effective_uid};
use crate::signal::SignalCleanup;

// --- raw Linux constants (ABI numbers; no libc crate) ---

/// `EINTR` — retry the interrupted call.
const EINTR: i32 = 4;
/// `EPERM` — operation not permitted (also a non-hardlink filesystem).
const EPERM: i32 = 1;
/// `EXDEV` — cross-device link: the filesystem does not do hard links.
const EXDEV: i32 = 18;
/// `EEXIST` — the exclusive temp name collided (retry with a new one).
const EEXIST: i32 = 17;
/// `ENOSYS` — `getrandom(2)` is not wired up on this kernel.
const ENOSYS: i32 = 38;
/// `ENOTDIR` — a component of the path is not a directory.
const ENOTDIR: i32 = 20;
/// `EOPNOTSUPP` — the filesystem does not support hard links (95 on
/// every Linux arch; the divergent-number errno family is not involved).
const EOPNOTSUPP: i32 = 95;
/// `O_NONBLOCK` — `00004000` on both x86_64 and asm-generic Linux
/// (`/usr/include/*/asm/fcntl.h`); paired with the leaf open so a FIFO
/// cannot block root's build-log open, and rejected by the fstat
/// regular-file check (EGL-793 F14).
const O_NONBLOCK: i32 = 0o4000;
/// `EFBIG` — the write crossed `RLIMIT_FSIZE` (27 on every Linux
/// arch); pinned by the SIGXFSZ/rlimit test.
#[cfg(test)]
const EFBIG: i32 = 27;
/// `EACCES` — permission denied (the injected stage-cleanup and
/// rename failures).
#[cfg(any(test, feature = "test-hooks"))]
const EACCES: i32 = 13;

/// `SIGXFSZ` — the signal the kernel raises on a write past
/// `RLIMIT_FSIZE`. The default disposition kills the process, so the
/// staging windows ignore it and take the `EFBIG` error instead
/// (mirroring the Bash `trap '' XFSZ` around every staged copy).
const SIGXFSZ: c_int = 25;
/// `SIG_IGN` — the kernel's ignore-disposition sentinel word.
const SIG_IGN: usize = 1;

/// `access(2)` modes for the writable-parent check.
const W_OK: c_int = 2;
const X_OK: c_int = 1;

/// How many fresh random names one exclusive-create attempt may burn
/// through before the collision (or the underlying error) is reported.
const NAME_ATTEMPTS: usize = 8;

extern "C" {
    fn getrandom(buf: *mut c_void, buflen: usize, flags: c_uint) -> isize;
    fn fchmod(fd: c_int, mode: c_uint) -> c_int;
    fn fchown(fd: c_int, owner: c_uint, group: c_uint) -> c_int;
    fn access(path: *const c_char, mode: c_int) -> c_int;
    // C-variadic signal APIs differ across CRTs; `signal(2)` is the
    // plain one and only ever receives the SIG_IGN sentinel or a
    // previously returned disposition word here.
    fn signal(sig: c_int, handler: usize) -> usize;
}

/// The errno of the last failed OS call, as a plain ABI number.
fn errno_now() -> i32 {
    io::Error::last_os_error().raw_os_error().unwrap_or(0)
}

/// The ABI errno of a reported [`io::Error`], or 0 when the standard
/// library raised it without an OS code.
fn raw_errno(e: &io::Error) -> i32 {
    e.raw_os_error().unwrap_or(0)
}

/// The ABI errno inside a [`SysError`], or 0 for its typed variants.
fn sys_errno(e: &SysError) -> i32 {
    match e {
        SysError::Errno(code) => *code,
        _ => 0,
    }
}

/// A cryptographic 12-character `[0-9a-z]` name suffix from
/// `getrandom(2)` (D1).
///
/// `flags = 0` blocks until the kernel CSPRNG is seeded, so no
/// fallback-to-weak naming is possible; `EINTR` is retried, and only an
/// `ENOSYS` kernel (pre-3.17) falls back to reading `/dev/urandom`.
/// Twelve base-36 characters carry ~62 bits, so the `EEXIST` retry
/// budget in the callers is effectively never spent.
pub fn random_suffix_12() -> Result<[u8; 12], SysError> {
    let mut raw = [0u8; 12];
    let mut filled = 0usize;
    while filled < raw.len() {
        // SAFETY: `raw[filled..]` is a valid writable region of
        // `raw.len() - filled` bytes for the duration of the call, and
        // `getrandom` writes only into it.
        let rc = unsafe {
            getrandom(
                raw[filled..].as_mut_ptr().cast::<c_void>(),
                raw.len() - filled,
                0,
            )
        };
        if rc > 0 {
            filled += rc as usize;
            continue;
        }
        if rc == 0 {
            // Linux never returns 0 with a non-empty buffer; fail
            // closed rather than loop on a broken libc.
            return Err(SysError::Errno(0));
        }
        let code = errno_now();
        if code == EINTR {
            continue;
        }
        if code == ENOSYS {
            fill_from_dev_urandom(&mut raw)?;
            break;
        }
        return Err(SysError::Errno(code));
    }
    const ALPHABET: &[u8; 36] = b"0123456789abcdefghijklmnopqrstuvwxyz";
    let mut out = [0u8; 12];
    for (slot, byte) in out.iter_mut().zip(raw) {
        *slot = ALPHABET[usize::from(byte) % ALPHABET.len()];
    }
    Ok(out)
}

/// The `ENOSYS` fallback: `/dev/urandom` never blocks or hits EOF, so
/// one `read_exact` fills the buffer.
fn fill_from_dev_urandom(buf: &mut [u8]) -> Result<(), SysError> {
    let mut file = File::open("/dev/urandom").map_err(|e| SysError::Errno(raw_errno(&e)))?;
    file.read_exact(buf)
        .map_err(|e| SysError::Errno(raw_errno(&e)))
}

/// A fresh random suffix as a printable string (all 12 bytes are
/// ASCII by construction).
fn rand_str() -> Result<String, SysError> {
    let suffix = random_suffix_12()?;
    Ok(String::from_utf8_lossy(&suffix).into_owned())
}

/// Ignore `SIGXFSZ` for the rest of the process, exactly once.
///
/// A write that crosses `RLIMIT_FSIZE` raises `SIGXFSZ` whose default
/// disposition terminates the process; the frozen Bash engine replaces
/// that with a checked failure by ignoring the signal around the copy
/// (`trap '' XFSZ`, `egresslock:10175`). Signal dispositions are
/// process-wide on Linux, so a guard that restored the previous
/// disposition on drop would let one thread's restore clobber a
/// sibling thread's active ignore window (EGL-688-D2). Installing
/// `SIG_IGN` idempotently and never restoring it matches `trap ''`:
/// every oversized write anywhere in the process surfaces as a clean
/// `EFBIG` for the rest of the process instead of an uncatchable
/// signal death.
fn ignore_sigxfsz() {
    static IGNORE_SIGXFSZ: std::sync::Once = std::sync::Once::new();
    IGNORE_SIGXFSZ.call_once(|| {
        // SAFETY: `signal(2)` with the `SIG_IGN` sentinel installs the
        // kernel's ignore disposition for `SIGXFSZ`. The handler
        // argument is the sentinel constant, never called by anyone,
        // and the one-shot `Once` means concurrent callers cannot
        // interleave a restore with this install.
        unsafe { signal(SIGXFSZ, SIG_IGN) };
    });
}

/// The containing directory of `path` — the same directory the temp
/// file and the `fsync` belong to. A bare filename stages in `.`
/// (Bash `mktemp` beside the target, EGL-246-D11/D19).
fn parent_dir(path: &Path) -> PathBuf {
    match path.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent.to_owned(),
        _ => PathBuf::from("."),
    }
}

/// `path` with `suffix` appended to its final spelling — the sibling
/// names the frozen engine derives from the source itself
/// (`${src}.egresslock-stage.XXXXXX`, `${src}.egresslock-disallow-backup.$$`).
fn sibling_with_suffix(path: &Path, suffix: &str) -> PathBuf {
    let mut name: OsString = path.as_os_str().to_owned();
    name.push(suffix);
    PathBuf::from(name)
}

/// One staged temp file: opened `O_CREAT|O_EXCL|O_NOFOLLOW` (with
/// `O_CLOEXEC`, which `std` sets on Unix), `fchmod`ed immediately so
/// neither the umask nor an inherited default ACL can widen it, and
/// unlinked again on drop unless the caller disarms it after the
/// commit rename (D1).
struct TempFileGuard {
    path: PathBuf,
    armed: bool,
    /// Signal-time twin of the `Drop` unlink (EGL-701 D1): armed while
    /// the temp exists, disarmed on the commit rename.
    signal: Option<SignalCleanup>,
}

impl TempFileGuard {
    /// Create `.<stem>.egl-tmp.<rand12>` inside `parent`, retrying on
    /// `EEXIST` with a fresh cryptographic name.
    fn create(parent: &Path, stem: &str, mode: u32) -> Result<(Self, File), FsError> {
        #[cfg(test)]
        if TEMP_CREATE_FAILS.with(std::cell::Cell::get) {
            return Err(FsError::TempCreate {
                path: parent.to_owned(),
                errno: EACCES,
            });
        }
        let mut last: Option<PathBuf> = None;
        for _ in 0..NAME_ATTEMPTS {
            let suffix = rand_str().map_err(|e| FsError::TempCreate {
                path: parent.to_owned(),
                errno: sys_errno(&e),
            })?;
            let mut name: OsString = OsString::from(".");
            name.push(stem);
            name.push(".egl-tmp.");
            name.push(&suffix);
            let path = parent.join(name);
            last = Some(path.clone());
            match open_exclusive(&path, mode) {
                Ok(file) => return Ok((Self::finish(path, &file, mode)?, file)),
                Err(e) if e.kind() == ErrorKind::AlreadyExists => continue,
                Err(e) => {
                    return Err(FsError::TempCreate {
                        path,
                        errno: raw_errno(&e),
                    })
                }
            }
        }
        Err(FsError::TempCreate {
            path: last.unwrap_or_else(|| parent.join(".egl-tmp")),
            errno: EEXIST,
        })
    }

    /// Create exactly `parent/<name>` (no random part) — for the
    /// allowlist candidate, whose name the frozen engine fixes inside
    /// the already-private stage directory (`egresslock:10143`).
    fn create_exact(parent: &Path, name: &str, mode: u32) -> Result<(Self, File), FsError> {
        #[cfg(test)]
        if TEMP_CREATE_FAILS.with(std::cell::Cell::get) {
            return Err(FsError::TempCreate {
                path: parent.join(name),
                errno: EACCES,
            });
        }
        let path = parent.join(name);
        match open_exclusive(&path, mode) {
            Ok(file) => Ok((Self::finish(path, &file, mode)?, file)),
            Err(e) => Err(FsError::TempCreate {
                path,
                errno: raw_errno(&e),
            }),
        }
    }

    /// The shared post-open half: build the armed guard (so a failure
    /// below still unlinks the temp), then force the mode on the fd.
    fn finish(path: PathBuf, file: &File, mode: u32) -> Result<Self, FsError> {
        let signal = SignalCleanup::unlink_file(&path);
        let guard = Self {
            path,
            armed: true,
            signal,
        };
        #[cfg(test)]
        if TEMP_CHMOD_FAILS.with(std::cell::Cell::get) {
            return Err(FsError::TempChmod {
                path: guard.path.clone(),
                errno: EACCES,
            });
        }
        // SAFETY: `file` owns a live fd; `fchmod` acts on that
        // descriptor only — no path component can be a symlink.
        if unsafe { fchmod(file.as_raw_fd(), mode) } != 0 {
            return Err(FsError::TempChmod {
                path: guard.path.clone(),
                errno: errno_now(),
            });
        }
        Ok(guard)
    }

    /// The staged path (the rename source).
    fn path(&self) -> &Path {
        &self.path
    }

    /// Stop the drop-unlink: call only after the staged inode has been
    /// renamed or published elsewhere, so dropping the guard cannot
    /// unlink the committed file.
    fn disarm(&mut self) {
        self.armed = false;
        self.signal.take();
    }
}

impl Drop for TempFileGuard {
    fn drop(&mut self) {
        if self.armed {
            // Best-effort: a failure here only leaves the temp to a
            // later cleanup, never touches the target.
            let _ = std::fs::remove_file(&self.path);
        }
    }
}

/// `O_WRONLY|O_CREAT|O_EXCL` + `O_NOFOLLOW` + the `std` `O_CLOEXEC`,
/// with the initial mode the caller asked for (the `fchmod` right after
/// the open is what actually pins it — the create mode is umask-masked).
fn open_exclusive(path: &Path, mode: u32) -> io::Result<File> {
    OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(mode)
        .custom_flags(O_NOFOLLOW)
        .open(path)
}

/// The post-commit directory `fsync` (D3): opens the containing
/// directory and calls `sync_all`, so the rename/link/unlink that
/// just happened survives a power loss on ext4/xfs.
///
/// Deliberately plain `File::open` plus an `is_dir` check instead of a
/// raw `O_DIRECTORY` flag: `O_DIRECTORY` carries arch-divergent ABI
/// numbers (`0o200000` on `x86_64` vs `0o40000` on `aarch64`), and the
/// `is_dir` verification on the opened descriptor is the same
/// guarantee without any arch-specific constant.
fn sync_parent_dir(parent: &Path) -> Result<(), FsError> {
    #[cfg(any(test, feature = "test-hooks"))]
    if DIRSYNC_FAILS.with(std::cell::Cell::get) {
        return Err(FsError::DirSync {
            path: parent.to_owned(),
            errno: EACCES,
        });
    }
    let dir_file = File::open(parent).map_err(|e| FsError::DirSync {
        path: parent.to_owned(),
        errno: raw_errno(&e),
    })?;
    let meta = dir_file.metadata().map_err(|e| FsError::DirSync {
        path: parent.to_owned(),
        errno: raw_errno(&e),
    })?;
    if !meta.is_dir() {
        return Err(FsError::DirSync {
            path: parent.to_owned(),
            errno: ENOTDIR,
        });
    }
    dir_file.sync_all().map_err(|e| FsError::DirSync {
        path: parent.to_owned(),
        errno: raw_errno(&e),
    })
}

/// The verified owner-only `0700` sibling staging directory
/// (EGL-392-D2 / EGL-402-D3).
///
/// Created beside the source (never `/tmp`, EGL-664), forced to
/// `0o700` on its descriptor so the umask cannot widen it, and then
/// verified via `symlink_metadata` to be exactly `(0o700,
/// effective_uid())` — the same inspection the frozen engine makes
/// before trusting its stage (`egresslock:10136-10144`).
struct PrivateStageDir {
    path: PathBuf,
    /// Set once [`PrivateStageDir::finish_cleanup`] has run: the
    /// explicit removal (and its warning) owns the outcome, so
    /// `Drop` must not retry it.
    finalized: bool,
    /// Signal-time twin of `remove_dir_all` (EGL-701 D1): unlinks the
    /// fixed staged child then `rmdir`s the verified private directory.
    /// `remove_dir_all` itself is not async-signal-safe.
    signal: Option<SignalCleanup>,
}

impl PrivateStageDir {
    fn create_beside(src: &Path) -> Result<Self, FsError> {
        let mut last: Option<PathBuf> = None;
        for _ in 0..NAME_ATTEMPTS {
            let suffix = rand_str().map_err(|e| FsError::StageDirCreate {
                path: src.to_owned(),
                errno: sys_errno(&e),
            })?;
            let path = sibling_with_suffix(src, &format!(".egresslock-stage.{suffix}"));
            last = Some(path.clone());
            match std::fs::DirBuilder::new().mode(0o700).create(&path) {
                Ok(()) => {
                    let mut stage = Self {
                        path,
                        finalized: false,
                        signal: None,
                    };
                    stage.pin_mode_and_verify()?;
                    let candidate = stage.path.join("candidate");
                    stage.signal = SignalCleanup::stage_dir(&stage.path, Some(candidate.as_path()));
                    return Ok(stage);
                }
                Err(e) if e.kind() == ErrorKind::AlreadyExists => continue,
                Err(e) => {
                    return Err(FsError::StageDirCreate {
                        path,
                        errno: raw_errno(&e),
                    })
                }
            }
        }
        Err(FsError::StageDirCreate {
            path: last.unwrap_or_else(|| sibling_with_suffix(src, ".egresslock-stage")),
            errno: EEXIST,
        })
    }

    /// Force `0o700` on the directory's own descriptor (the create
    /// mode is umask-masked, and a parent default POSIX ACL can widen
    /// the group class) and verify `(mode, uid)` on the path — refusing
    /// a race-swapped component instead of trusting the name we chose.
    fn pin_mode_and_verify(&self) -> Result<(), FsError> {
        let dir_file = OpenOptions::new()
            .read(true)
            .custom_flags(O_NOFOLLOW)
            .open(&self.path)
            .map_err(|e| FsError::StageDirCreate {
                path: self.path.clone(),
                errno: raw_errno(&e),
            })?;
        // SAFETY: `dir_file` owns a live fd; `fchmod` acts on that
        // descriptor only.
        if unsafe { fchmod(dir_file.as_raw_fd(), 0o700) } != 0 {
            return Err(FsError::StageDirCreate {
                path: self.path.clone(),
                errno: errno_now(),
            });
        }
        // Test-only race: the path is replaced after the descriptor
        // `fchmod`, exactly the component swap the `(mode, uid)`
        // verification exists to refuse.
        #[cfg(test)]
        if let Some(mode) = STAGE_DIR_SWAP_MODE.with(std::cell::Cell::take) {
            let _ = std::fs::remove_dir(&self.path);
            if std::fs::DirBuilder::new()
                .mode(mode)
                .create(&self.path)
                .is_ok()
            {
                let _ = std::fs::set_permissions(
                    &self.path,
                    std::os::unix::fs::PermissionsExt::from_mode(mode),
                );
            }
        }
        let meta = std::fs::symlink_metadata(&self.path).map_err(|e| FsError::StageDirCreate {
            path: self.path.clone(),
            errno: raw_errno(&e),
        })?;
        if meta.mode() & 0o7777 != 0o700 || meta.uid() != effective_uid() {
            return Err(FsError::StageDirNotPrivate {
                path: self.path.clone(),
                found_mode: meta.mode() & 0o7777,
                found_uid: meta.uid(),
            });
        }
        Ok(())
    }

    /// Remove the stage directory on an explicit exit path and report
    /// the state it was in when removal failed. `Drop` stays the
    /// last-resort best-effort cleanup for a path that never reaches
    /// this call (a panic or an early return inside `create_beside`).
    fn finish_cleanup(&mut self, state: StageCleanupState) -> Option<StageCleanupWarning> {
        self.finalized = true;
        // Keep the signal slot armed through the removal: a signal that
        // interrupts `remove_dir_all` still gets the handler's
        // `unlink`+`rmdir`, then dies. Disarm only once the removal
        // returned (success or the warning's leftover).
        let removed = remove_stage_dir(&self.path);
        self.signal.take();
        match removed {
            Ok(()) => None,
            Err(_) => Some(StageCleanupWarning {
                path: self.path.clone(),
                state,
            }),
        }
    }
}

impl Drop for PrivateStageDir {
    fn drop(&mut self) {
        // Best-effort on every path: an explicit exit path calls
        // [`PrivateStageDir::finish_cleanup`] first and owns the
        // warning; this only covers a path that never got there.
        if !self.finalized {
            let _ = remove_stage_dir(&self.path);
        }
    }
}

/// Stage-directory removal, with the test-only injected failure that
/// pins the `EGL-402-D4` post-commit warning path and the `EGL-699`
/// refusal-path variants.
fn remove_stage_dir(path: &Path) -> io::Result<()> {
    #[cfg(any(test, feature = "test-hooks"))]
    if STAGE_CLEANUP_FAILS.with(std::cell::Cell::get) {
        return Err(io::Error::from_raw_os_error(EACCES));
    }
    std::fs::remove_dir_all(path)
}

#[cfg(any(test, feature = "test-hooks"))]
thread_local! {
    static STAGE_CLEANUP_FAILS: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

/// Test-only: force every stage-directory removal on this thread to
/// fail with `EACCES`, so the `EGL-699` cleanup-warning variants are
/// provable without root or a full filesystem. Compiled only for
/// `cfg(test)` or the `test-hooks` feature (never a release build).
#[cfg(any(test, feature = "test-hooks"))]
#[doc(hidden)]
pub fn set_stage_cleanup_fails(fail: bool) {
    STAGE_CLEANUP_FAILS.with(|flag| flag.set(fail));
}

/// Test-only: force commit renames (staged allowlist and atomic
/// writes) to fail with `EACCES`, so the `EGL-699` S25/S4
/// backup-kept disclosure and the pre-rename refusal paths are
/// provable without a contrived filesystem race. Compiled only for
/// `cfg(test)` or the `test-hooks` feature (never a release build).
#[cfg(any(test, feature = "test-hooks"))]
#[doc(hidden)]
pub fn set_rename_fails(fail: bool) {
    RENAME_FAILS.with(|flag| flag.set(fail));
}

#[cfg(any(test, feature = "test-hooks"))]
thread_local! {
    static RENAME_FAILS: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    static DIRSYNC_FAILS: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    static TEMP_WRITE_FAILS: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    static DIRSYNC_FAIL_TARGET: std::cell::RefCell<Option<(PathBuf, usize, usize)>> =
        const { std::cell::RefCell::new(None) };
}

/// Test-only: force the commit rename to succeed but the following
/// parent-directory fsync to fail with `EACCES`, so the `EGL-715`
/// durability-uncertain backup-retention path is provable without a
/// contrived filesystem fault. Compiled only for `cfg(test)` or the
/// `test-hooks` feature (never a release build).
#[cfg(any(test, feature = "test-hooks"))]
#[doc(hidden)]
pub fn set_dirsync_fails(fail: bool) {
    DIRSYNC_FAILS.with(|flag| flag.set(fail));
}

/// Test-only targeted directory-sync failure: for atomic writes whose
/// destination path equals `target`, skip the next `skip` parent-directory
/// fsyncs and then fail the next `times` with `EACCES`. `None` (or
/// `times == 0`) disables and clears the hook. Compiled only for
/// `cfg(test)` or the `test-hooks` feature (never a release build), and
/// reset by tests so thread-local state cannot leak.
#[cfg(any(test, feature = "test-hooks"))]
#[doc(hidden)]
pub fn set_dirsync_fail_for_path(target: Option<&Path>, skip: usize, times: usize) {
    DIRSYNC_FAIL_TARGET.with(|slot| {
        *slot.borrow_mut() = match target {
            Some(path) if times > 0 => Some((path.to_owned(), skip, times)),
            _ => None,
        };
    });
}

/// Test-only: consume one targeted directory-sync failure when `target`
/// matches the configured path and its skip budget is exhausted.
#[cfg(any(test, feature = "test-hooks"))]
fn take_targeted_dirsync_failure(target: &Path) -> bool {
    DIRSYNC_FAIL_TARGET.with(|slot| {
        let mut slot = slot.borrow_mut();
        let exhausted = {
            let Some((path, skip, remaining)) = slot.as_mut() else {
                return false;
            };
            if path.as_path() != target || *remaining == 0 {
                return false;
            }
            if *skip > 0 {
                *skip -= 1;
                return false;
            }
            *remaining -= 1;
            *remaining == 0
        };
        if exhausted {
            *slot = None;
        }
        true
    })
}

/// Test-only: force temp `write_all` (staged candidate and atomic
/// writes) to fail with `EACCES`, so the `EGL-726` pre-commit refusal
/// (`Unchanged` cleanup arm) and the atomic-write pre-rename refusal
/// paths are provable at the CLI without a contrived filesystem fault.
/// Compiled only for `cfg(test)` or the `test-hooks` feature (never a
/// release build).
#[cfg(any(test, feature = "test-hooks"))]
#[doc(hidden)]
pub fn set_temp_write_fails(fail: bool) {
    TEMP_WRITE_FAILS.with(|flag| flag.set(fail));
}

// --- EGL-702 F2: test-only failure seams for the remaining staged-write
// refusal paths (source stat/read, temp create/chmod, backup create).
// These are `cfg(test)` only: the black-box harness cannot inject them
// into a static ELF, so the unit tests below are the pin the harness
// skip text names.

#[cfg(test)]
thread_local! {
    static INSPECT_FAILS: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    static READ_SOURCE_FAILS: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    static TEMP_CREATE_FAILS: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    static TEMP_CHMOD_FAILS: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    static BACKUP_CREATE_FAILS: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

#[cfg(test)]
fn set_inspect_fails(fail: bool) {
    INSPECT_FAILS.with(|flag| flag.set(fail));
}

#[cfg(test)]
fn set_read_source_fails(fail: bool) {
    READ_SOURCE_FAILS.with(|flag| flag.set(fail));
}

#[cfg(test)]
fn set_temp_create_fails(fail: bool) {
    TEMP_CREATE_FAILS.with(|flag| flag.set(fail));
}

#[cfg(test)]
fn set_temp_chmod_fails(fail: bool) {
    TEMP_CHMOD_FAILS.with(|flag| flag.set(fail));
}

#[cfg(test)]
fn set_backup_create_fails(fail: bool) {
    BACKUP_CREATE_FAILS.with(|flag| flag.set(fail));
}

// --- EGL-697 test-only race seams for the late shape/identity gates ---
//
// The pre-rename rechecks are only observable when something swaps the
// path between the two checks. These hooks are `cfg(test)` (used by
// this module's unit tests only), so they never compile into any
// release or test-hooks build.

/// What a test swaps the atomic-write target to after the pre-check.
#[cfg(test)]
#[derive(Clone, Debug)]
enum AtomicTargetSwap {
    /// Make the target a directory.
    Directory,
    /// Make the target a symlink to this path.
    Symlink(PathBuf),
}

#[cfg(test)]
thread_local! {
    static ATOMIC_TARGET_SWAP: std::cell::RefCell<Option<AtomicTargetSwap>> =
        const { std::cell::RefCell::new(None) };
    static STAGE_DIR_SWAP_MODE: std::cell::Cell<Option<u32>> =
        const { std::cell::Cell::new(None) };
    static RAW_PARENT_RETARGET: std::cell::RefCell<Option<PathBuf>> =
        const { std::cell::RefCell::new(None) };
    static LATE_TARGET_DIRECTORY: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

#[cfg(test)]
fn set_atomic_target_swap(swap: AtomicTargetSwap) {
    ATOMIC_TARGET_SWAP.with(|slot| *slot.borrow_mut() = Some(swap));
}

#[cfg(test)]
fn take_atomic_target_swap() -> Option<AtomicTargetSwap> {
    ATOMIC_TARGET_SWAP.with(|slot| slot.borrow_mut().take())
}

#[cfg(test)]
fn set_stage_dir_swap_mode(mode: u32) {
    STAGE_DIR_SWAP_MODE.with(|slot| slot.set(Some(mode)));
}

#[cfg(test)]
fn set_raw_parent_retarget(target: PathBuf) {
    RAW_PARENT_RETARGET.with(|slot| *slot.borrow_mut() = Some(target));
}

#[cfg(test)]
fn take_raw_parent_retarget() -> Option<PathBuf> {
    RAW_PARENT_RETARGET.with(|slot| slot.borrow_mut().take())
}

#[cfg(test)]
fn set_late_target_directory() {
    LATE_TARGET_DIRECTORY.with(|slot| slot.set(true));
}

// --- atomic_write (EGL-391 / EGL-539) ---

/// What an atomic write must produce (unchanged since the Chunk 1.2a
/// seed, EGL-671).
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct AtomicWriteSpec {
    /// Destination path (the rename target).
    pub path: PathBuf,
    /// Also fsync the containing directory after the rename, so a
    /// crash cannot lose the new link (required for policy and pin
    /// files).
    pub dir_sync: bool,
    /// Target file mode (e.g. `0o600` for policy files).
    pub mode: u32,
}

/// Atomically write `bytes` to `spec.path` (write temp → fsync →
/// rename, then directory fsync when `spec.dir_sync`).
///
/// The contract is the frozen engine's co-located state/conf write
/// (`egresslock:2681` / `:2958` / `:10601` / `:10634`): the target may
/// be a regular file (replaced atomically) or missing (created); a
/// symlink or directory target is refused before any temp exists, and
/// the pre-rename recheck refuses a shape swapped mid-write — the
/// referent is never touched and no partial state is ever visible
/// (EGL-391-D5, EGL-539-D1).
pub fn atomic_write(spec: &AtomicWriteSpec, bytes: &[u8]) -> Result<(), FsError> {
    classify_target_for_replacement(&spec.path)?;
    let parent = parent_dir(&spec.path);
    let stem = spec
        .path
        .file_name()
        .map(|name| name.to_string_lossy().into_owned())
        .unwrap_or_else(|| "egl-file".to_owned());
    let (mut temp, mut file) = TempFileGuard::create(&parent, &stem, spec.mode)?;
    ignore_sigxfsz();
    #[cfg(any(test, feature = "test-hooks"))]
    if TEMP_WRITE_FAILS.with(std::cell::Cell::get) {
        return Err(FsError::TempWrite {
            path: temp.path().to_owned(),
            errno: EACCES,
        });
    }
    file.write_all(bytes).map_err(|e| FsError::TempWrite {
        path: temp.path().to_owned(),
        errno: raw_errno(&e),
    })?;
    file.sync_all().map_err(|e| FsError::TempWrite {
        path: temp.path().to_owned(),
        errno: raw_errno(&e),
    })?;
    drop(file);
    // The late gate: whatever replaced or repointed the target since
    // the pre-check, it is never followed or clobbered (R1).
    #[cfg(test)]
    if let Some(swap) = take_atomic_target_swap() {
        match swap {
            AtomicTargetSwap::Directory => {
                let _ = std::fs::create_dir(&spec.path);
            }
            AtomicTargetSwap::Symlink(target) => {
                let _ = std::os::unix::fs::symlink(target, &spec.path);
            }
        }
    }
    classify_target_for_replacement(&spec.path)?;
    #[cfg(any(test, feature = "test-hooks"))]
    if RENAME_FAILS.with(std::cell::Cell::get) {
        return Err(FsError::RenameFailed {
            path: spec.path.clone(),
            errno: EACCES,
        });
    }
    std::fs::rename(temp.path(), &spec.path).map_err(|e| FsError::RenameFailed {
        path: spec.path.clone(),
        errno: raw_errno(&e),
    })?;
    temp.disarm();
    if spec.dir_sync {
        #[cfg(any(test, feature = "test-hooks"))]
        if take_targeted_dirsync_failure(&spec.path) {
            return Err(FsError::DirSync {
                path: parent,
                errno: EACCES,
            });
        }
        sync_parent_dir(&parent)?;
    }
    Ok(())
}

/// The target classification both sides of an atomic write agree on:
/// a regular file may be replaced; a missing target may be created;
/// a symlink, directory, or any other shape is a typed refusal.
fn classify_target_for_replacement(path: &Path) -> Result<(), FsError> {
    match std::fs::symlink_metadata(path) {
        Ok(meta) if meta.file_type().is_symlink() => Err(FsError::SymlinkTarget {
            path: path.to_owned(),
        }),
        Ok(meta) if !meta.is_file() => Err(FsError::NonRegularTarget {
            path: path.to_owned(),
        }),
        Ok(_) => Ok(()),
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(()),
        Err(e) => Err(FsError::Inspect {
            path: path.to_owned(),
            errno: raw_errno(&e),
        }),
    }
}

// --- publish_no_clobber (EGL-555 / EGL-433) ---

/// What already sits at the no-clobber publication target — the exact
/// shape an `EEXIST` from `link(2)` classifies, so the caller's
/// refusal can name it (a hard link is never attempted onto any of
/// them again, and none of them is ever overwritten).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum ExistingPathKind {
    /// A regular file owns the name.
    RegularFile,
    /// A symlink whose referent does not exist.
    DanglingSymlink,
    /// A symlink whose referent is a regular file.
    LiveSymlinkToFile,
    /// A directory, a symlink to one, or any other non-regular shape.
    DirectoryOrOther,
}

/// The failure classes of [`publish_no_clobber`].
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum PublishError {
    /// The name is taken; `kind` says what holds it, and nothing was
    /// written (the staged temp is gone and the holder is untouched).
    AlreadyExists {
        /// The publication target.
        target: PathBuf,
        /// What the kernel refused to hard-link onto.
        kind: ExistingPathKind,
    },
    /// Staging the bytes failed (temp create/write/fsync, or the
    /// parent-directory fsync after a successful publication).
    Staging(FsError),
    /// The non-hardlink filesystem fallback (`EGL-555-D3`) ran and its
    /// rename failed; the target was confirmed absent first, so this
    /// leaves no holder behind either.
    Fallback(FsError),
}

impl fmt::Display for PublishError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::AlreadyExists { target, kind } => write!(
                f,
                "'{}' already exists ({}); it is never overwritten",
                target.display(),
                kind.short_description()
            ),
            Self::Staging(e) => write!(f, "{e}"),
            Self::Fallback(e) => write!(f, "cannot publish the file: {e}"),
        }
    }
}

impl std::error::Error for PublishError {}

impl ExistingPathKind {
    /// The plain-language holder description.
    #[must_use]
    fn short_description(self) -> &'static str {
        match self {
            Self::RegularFile => "a regular file",
            Self::DanglingSymlink => "a symbolic link that points at nothing",
            Self::LiveSymlinkToFile => "a symbolic link to a file",
            Self::DirectoryOrOther => "a directory or another non-file",
        }
    }
}

/// Publish `bytes` to `target` once, without ever overwriting
/// anything (`EGL-555`, EGL-433 — the `egresslock init` /
/// `egresslock-setup --init-conf` starter contract,
/// `egresslock:10905`).
///
/// The bytes are staged and fsynced beside the target, then published
/// with `link(2)` — the kernel refuses `EEXIST` against a regular
/// file, a dangling symlink, a directory, or a symlink to one alike,
/// so no overwrite path exists. On a filesystem without hard links
/// (`EXDEV`/`EPERM`/`ENOSYS`/`EOPNOTSUPP`) the `EGL-555-D3` fallback
/// renames instead, and only after `symlink_metadata` confirmed the
/// target is absent.
pub fn publish_no_clobber(
    target: &Path,
    bytes: &[u8],
    mode: u32,
    dir_sync: bool,
) -> Result<(), PublishError> {
    publish_no_clobber_impl(target, bytes, mode, dir_sync, None, effective_uid())
}

/// Publish `bytes` to `target` once, without clobbering, with the
/// staged inode owned by `account_uid:account_gid` at publication time
/// (EGL-691 F14).
///
/// The temp inode is `fchmod`ed and (when root acts for another
/// account) `fchown`ed on its open `O_CREAT | O_EXCL | O_NOFOLLOW`
/// descriptor **before** `link(2)` publishes it, so a live
/// `main.conf`/`main-allowlist` never starts as `root:root 0600` and a
/// crash/`fchown` failure can never strand a root-owned target. A
/// failed `fchown` aborts with the target still absent.
pub fn publish_no_clobber_for_account(
    target: &Path,
    bytes: &[u8],
    mode: u32,
    dir_sync: bool,
    account_uid: u32,
    account_gid: u32,
) -> Result<(), PublishError> {
    publish_no_clobber_impl(
        target,
        bytes,
        mode,
        dir_sync,
        Some((account_uid, account_gid)),
        effective_uid(),
    )
}

fn publish_no_clobber_impl(
    target: &Path,
    bytes: &[u8],
    mode: u32,
    dir_sync: bool,
    owner: Option<(u32, u32)>,
    euid: u32,
) -> Result<(), PublishError> {
    let parent = parent_dir(target);
    let stem = target
        .file_name()
        .map(|name| name.to_string_lossy().into_owned())
        .unwrap_or_else(|| "egl-file".to_owned());
    let (mut temp, mut file) =
        TempFileGuard::create(&parent, &stem, mode).map_err(PublishError::Staging)?;
    if let Some((account_uid, account_gid)) = owner {
        pin_temp_file_for_account(&file, temp.path(), mode, account_uid, account_gid, euid)
            .map_err(PublishError::Staging)?;
    }
    ignore_sigxfsz();
    file.write_all(bytes).map_err(|e| {
        PublishError::Staging(FsError::TempWrite {
            path: temp.path().to_owned(),
            errno: raw_errno(&e),
        })
    })?;
    file.sync_all().map_err(|e| {
        PublishError::Staging(FsError::TempWrite {
            path: temp.path().to_owned(),
            errno: raw_errno(&e),
        })
    })?;
    drop(file);
    match std::fs::hard_link(temp.path(), target) {
        Ok(()) => {
            // The inode is now reachable at the target; drop the
            // staging name (the rename-class guard disarm does not
            // apply — the unlink is the point here).
            let _ = std::fs::remove_file(temp.path());
            temp.disarm();
            if dir_sync {
                sync_parent_dir(&parent).map_err(PublishError::Staging)?;
            }
            Ok(())
        }
        Err(e) if e.kind() == ErrorKind::AlreadyExists => Err(PublishError::AlreadyExists {
            target: target.to_owned(),
            kind: classify_existing(target),
        }),
        Err(e) => {
            let errno = raw_errno(&e);
            let target_absent = matches!(
                std::fs::symlink_metadata(target),
                Err(probe) if probe.kind() == ErrorKind::NotFound
            );
            if matches!(errno, EXDEV | EPERM | ENOSYS | EOPNOTSUPP) && target_absent {
                std::fs::rename(temp.path(), target).map_err(|e| {
                    PublishError::Fallback(FsError::RenameFailed {
                        path: target.to_owned(),
                        errno: raw_errno(&e),
                    })
                })?;
                temp.disarm();
                if dir_sync {
                    sync_parent_dir(&parent).map_err(PublishError::Staging)?;
                }
                return Ok(());
            }
            // F2 (R-EGL-674-2): this arm classifies a `link(2)`
            // failure — the temp was never renamed onto anything, so
            // the typed refusal names the link, not a rename.
            Err(PublishError::Staging(FsError::LinkFailed {
                path: target.to_owned(),
                errno,
            }))
        }
    }
}

/// Pin the staged temp's mode and (when root acts for another
/// account) its owner on the open `O_CREAT | O_EXCL | O_NOFOLLOW`
/// descriptor, before `link(2)`/the fallback rename publishes it.
/// `euid` is a seam so the root-for-account branch is testable from an
/// unprivileged process; a failed `fchown` returns [`FsError::TempChown`]
/// and the armed [`TempFileGuard`] unlinks the temp.
fn pin_temp_file_for_account(
    file: &File,
    path: &Path,
    mode: u32,
    account_uid: u32,
    account_gid: u32,
    euid: u32,
) -> Result<(), FsError> {
    // SAFETY: `file` owns a live fd; `fchmod`/`fchown` act on that
    // descriptor, never through a path component.
    if unsafe { fchmod(file.as_raw_fd(), mode) } != 0 {
        return Err(FsError::TempChmod {
            path: path.to_owned(),
            errno: errno_now(),
        });
    }
    if euid == 0
        && account_uid != 0
        && unsafe { fchown(file.as_raw_fd(), account_uid, account_gid) } != 0
    {
        return Err(FsError::TempChown {
            path: path.to_owned(),
            errno: errno_now(),
        });
    }
    Ok(())
}

/// Classify what holds an existing publication target — by the link
/// itself first, then (for a symlink) by its referent.
fn classify_existing(target: &Path) -> ExistingPathKind {
    let Ok(meta) = std::fs::symlink_metadata(target) else {
        // The holder vanished between `link(2)` and this look —
        // unclassifiable, so the caller reports the safe catch-all.
        return ExistingPathKind::DirectoryOrOther;
    };
    if meta.file_type().is_symlink() {
        return match std::fs::metadata(target) {
            Ok(referent) if referent.is_file() => ExistingPathKind::LiveSymlinkToFile,
            Ok(_) => ExistingPathKind::DirectoryOrOther,
            Err(_) => ExistingPathKind::DanglingSymlink,
        };
    }
    if meta.is_file() {
        return ExistingPathKind::RegularFile;
    }
    ExistingPathKind::DirectoryOrOther
}

// --- commit_staged_allowlist + HardLinkBackup (EGL-392 / EGL-402 / EGL-389) ---

/// Which metadata a staged allowlist rewrite commits with.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum AllowlistRewritePolicy {
    /// The `egresslock allow` contract (EGL-392): only a regular
    /// `0600` source is rewritten, and the replacement is `0600`.
    Strict0600,
    /// The `egresslock disallow` contract (EGL-402): a regular
    /// source's exact `(mode, uid, gid)` is preserved on the
    /// replacement — but only when the source's group class is no
    /// wider than its other class (`EGL-402-D2`): preserving a
    /// wider group class would set the POSIX ACL mask to that class,
    /// activating a named entry inherited from the parent
    /// directory's default ACL.
    PreserveRegularMetadata,
}

/// The source state at the moment a stage directory could not be
/// removed (EGL-699): the warning's state clause must tell the truth
/// about whether the allowlist was replaced.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum StageCleanupState {
    /// A refusal before the commit: the allowlist was not changed.
    Unchanged,
    /// The `allow` commit renamed the replacement into place.
    Replaced,
    /// The `disallow` commit renamed the replacement into place.
    Disallowed,
    /// The commit rename failed: the source may or may not have been
    /// replaced (the S25 ambiguity).
    Ambiguous,
}

/// The rename is the commit; a stage-directory that cannot be removed
/// afterward is a warning, never a refusal (EGL-392-D4 / EGL-402-D4).
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct StageCleanupWarning {
    /// The stage directory that is still on disk.
    pub path: PathBuf,
    /// The source state the warning must disclose (EGL-699).
    pub state: StageCleanupState,
}

impl fmt::Display for StageCleanupWarning {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let path = self.path.display();
        match self.state {
            StageCleanupState::Unchanged => write!(
                f,
                "the allowlist was not changed, but the private staging directory '{path}' could not be removed (it may hold staged copies of the allowlist; deleting it does not change the live allowlist; delete it by hand)"
            ),
            StageCleanupState::Replaced => write!(
                f,
                "the allowlist was replaced, but the private staging directory '{path}' could not be removed (it may hold staged copies of the allowlist; deleting it does not change the live allowlist; delete it by hand)"
            ),
            StageCleanupState::Disallowed => write!(
                f,
                "the private staging directory '{path}' could not be removed (it may hold staged copies of the allowlist; deleting it does not change the live allowlist; delete it by hand once no egresslock command is running); inspect the allowlist before retrying"
            ),
            StageCleanupState::Ambiguous => write!(
                f,
                "the private staging directory '{path}' could not be removed; the source may or may not have been replaced — inspect it before retrying (it may hold staged copies of the allowlist; deleting it does not change the live allowlist; delete it by hand)"
            ),
        }
    }
}

/// The outcome of a committed allowlist rewrite.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct StagedAllowlistOutcome {
    /// `Some` when the committed write left its stage directory
    /// behind — a warning the caller must surface, not a failure.
    pub cleanup_warning: Option<StageCleanupWarning>,
}

/// The failure classes of [`commit_staged_allowlist`]: every OS-side
/// refusal is an [`FsError`]; the caller's transform reports its own
/// error type unchanged.
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum StagedAllowlistError<E> {
    /// The OS seam refused (typed, with the exact path named).
    Fs(FsError),
    /// The caller's transform of the source snapshot failed — the
    /// allowlist was not changed.
    Transform(E),
}

impl<E: fmt::Display> fmt::Display for StagedAllowlistError<E> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Fs(e) => write!(f, "{e}"),
            Self::Transform(e) => write!(
                f,
                "cannot build the replacement allowlist: {e} (the allowlist was not changed)"
            ),
        }
    }
}

impl<E> From<FsError> for StagedAllowlistError<E> {
    fn from(e: FsError) -> Self {
        Self::Fs(e)
    }
}

impl<E: fmt::Display + fmt::Debug> std::error::Error for StagedAllowlistError<E> {}

/// A failed staged allowlist rewrite: the typed error plus the
/// stage-cleanup warning that must be surfaced alongside it (EGL-699).
/// The warning is `Some` when the stage directory could not be
/// removed; a refusal path that cleaned up has `None`.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct StagedAllowlistFailure<E> {
    /// The refusal itself.
    pub error: StagedAllowlistError<E>,
    /// `Some` when the refused rewrite left its stage directory
    /// behind — a warning the caller must surface, not a second
    /// failure.
    pub cleanup_warning: Option<StageCleanupWarning>,
    /// EGL-715: the retained pre-image backup when
    /// [`commit_staged_allowlist_with_backup`] failed after the
    /// rename commit path began (`RenameFailed`/`DirSync`). `None`
    /// on every pre-staging/staging/late-shape refusal — the backup
    /// is only frozen after the staged metadata verified, and a
    /// late shape refusal unlinks it again.
    pub backup_path: Option<PathBuf>,
}

impl<E> From<StagedAllowlistError<E>> for StagedAllowlistFailure<E> {
    fn from(error: StagedAllowlistError<E>) -> Self {
        Self {
            error,
            cleanup_warning: None,
            backup_path: None,
        }
    }
}

/// Rewrite the allowlist at `src` through the private-`0700` staging
/// window (EGL-392 / EGL-402) and commit it with one rename.
///
/// The flow is the frozen engine's (`egresslock:10109` / `:10291`):
/// classify the source (a symlink or non-regular file is refused
/// before anything is staged; under [`AllowlistRewritePolicy::Strict0600`]
/// so is any mode other than `0600`; under
/// [`AllowlistRewritePolicy::PreserveRegularMetadata`] so is any
/// mode whose group class differs from its other class, the
/// `EGL-402-D2` gate), refuse a source this account could not have
/// written (`EGL-402-D3` / `EGL-392`), stage inside a verified
/// owner-only `0700` sibling directory, read the source exactly once
/// into the snapshot `transform` sees (`ARC-30-D2` — the live source
/// is never re-read), write the transform's bytes at `0600`, land the
/// source's `(mode, uid, gid)` on the candidate immediately before the
/// rename and verify all three on its descriptor, re-check the source
/// shape one last time, rename, fsync the directory, and remove the
/// stage — a post-commit removal failure is [`StageCleanupWarning`],
/// not an error, and a refusal-path removal failure is returned
/// alongside the error in [`StagedAllowlistFailure`] (EGL-699).
///
/// The `EGL-389` pre-image backup is the caller's to freeze: call
/// [`HardLinkBackup::freeze_next_to`] on `src` before this function
/// and `restore()`/`remove_on_success()` after it, exactly like
/// `cmd_disallow` arms its trap around the rewrite. Callers that must
/// not freeze the backup before the pre-staging gates run use
/// [`commit_staged_allowlist_with_backup`] instead (EGL-715).
pub fn commit_staged_allowlist<E>(
    src: &Path,
    policy: AllowlistRewritePolicy,
    transform: impl FnOnce(&[u8]) -> Result<Vec<u8>, E>,
) -> Result<StagedAllowlistOutcome, StagedAllowlistFailure<E>> {
    commit_staged_allowlist_impl(src, policy, false, transform).map(|(outcome, _backup)| outcome)
}

/// EGL-715: like [`commit_staged_allowlist`], but freeze the
/// [`HardLinkBackup`] pre-image **inside** the staged-commit window —
/// after every pre-staging gate (including `SourceNotWritable`) and
/// after the staged copy's `(mode, uid, gid)` verified, immediately
/// before the late shape re-check and the rename. Nothing is staged
/// and no backup exists on a pre-staging or staging refusal.
///
/// A late shape refusal unlinks the freshly frozen backup before
/// returning. A `RenameFailed`/`DirSync` refusal keeps it on disk and
/// returns its path in [`StagedAllowlistFailure::backup_path`] (the
/// S25/S4 recovery artifact). On success the caller receives the
/// frozen backup so it can `restore()` or `remove_on_success()` it.
///
/// # Errors
/// The pre-staging/staging/late-shape refusal classes of
/// [`commit_staged_allowlist`], plus a failed backup freeze
/// ([`FsError::BackupCreate`]).
pub fn commit_staged_allowlist_with_backup<E>(
    src: &Path,
    policy: AllowlistRewritePolicy,
    transform: impl FnOnce(&[u8]) -> Result<Vec<u8>, E>,
) -> Result<(StagedAllowlistOutcome, HardLinkBackup), StagedAllowlistFailure<E>> {
    match commit_staged_allowlist_impl(src, policy, true, transform)? {
        (outcome, Some(backup)) => Ok((outcome, backup)),
        // The `freeze_backup` seam is the only way a with-backup commit
        // can succeed, and it always returns the frozen pre-image.
        (_, None) => unreachable!("a with-backup commit must freeze its pre-image"),
    }
}

/// The shared pre-staging gates and stage-directory lifecycle of
/// [`commit_staged_allowlist`] / [`commit_staged_allowlist_with_backup`].
fn commit_staged_allowlist_impl<E>(
    src: &Path,
    policy: AllowlistRewritePolicy,
    freeze_backup: bool,
    transform: impl FnOnce(&[u8]) -> Result<Vec<u8>, E>,
) -> Result<(StagedAllowlistOutcome, Option<HardLinkBackup>), StagedAllowlistFailure<E>> {
    use AllowlistRewritePolicy::{PreserveRegularMetadata, Strict0600};

    // EGL-392-D4 / EGL-402-D1: classify before staging — the source
    // bytes, mode, owner and ACLs stay untouched on every refusal.
    #[cfg(test)]
    if INSPECT_FAILS.with(std::cell::Cell::get) {
        return Err(StagedAllowlistError::Fs(FsError::Inspect {
            path: src.to_owned(),
            errno: EACCES,
        })
        .into());
    }
    let src_meta = std::fs::symlink_metadata(src).map_err(|e| {
        StagedAllowlistFailure::from(StagedAllowlistError::Fs(FsError::Inspect {
            path: src.to_owned(),
            errno: raw_errno(&e),
        }))
    })?;
    if src_meta.file_type().is_symlink() {
        return Err(StagedAllowlistError::Fs(FsError::SymlinkTarget {
            path: src.to_owned(),
        })
        .into());
    }
    if !src_meta.is_file() {
        return Err(StagedAllowlistError::Fs(FsError::NonRegularTarget {
            path: src.to_owned(),
        })
        .into());
    }
    let src_mode = src_meta.mode() & 0o7777;
    if policy == Strict0600 && src_mode != 0o600 {
        return Err(StagedAllowlistError::Fs(FsError::UnexpectedMode {
            path: src.to_owned(),
            actual: src_mode,
        })
        .into());
    }
    // EGL-402-D2: the frozen `disallow` gate, verbatim arithmetic
    // (`egresslock:10312`) — the group class must equal the other
    // class before the exact numeric mode may be preserved. `chmod`
    // (and our `fchmod`) sets the POSIX ACL mask to the group class,
    // so a wider group class can activate a named entry inherited
    // from the parent directory's default ACL. Refused before any
    // stage directory exists.
    if policy == PreserveRegularMetadata && ((src_mode >> 3) & 0o7) != (src_mode & 0o7) {
        return Err(StagedAllowlistError::Fs(FsError::GroupClassTooWide {
            path: src.to_owned(),
            actual: src_mode,
        })
        .into());
    }
    let target_mode = match policy {
        Strict0600 => 0o600,
        PreserveRegularMetadata => src_mode,
    };
    let src_uid = source_uid(&src_meta);
    let src_gid = src_meta.gid();

    // EGL-402-D3 / EGL-392: refuse a source this account could not have
    // written before staging and before any pre-image backup. The gate
    // runs after the mode/group-class refusals so their symptom keys
    // keep precedence, and `PreserveRegularMetadata` accepts an owned
    // read-only source (`writable || src_uid == euid`).
    if !allowlist_source_writable_ok(policy, path_is_writable(src), src_uid, effective_uid()) {
        return Err(StagedAllowlistError::Fs(FsError::SourceNotWritable {
            path: src.to_owned(),
        })
        .into());
    }

    let mut stage = PrivateStageDir::create_beside(src)
        .map_err(|e| StagedAllowlistFailure::from(StagedAllowlistError::Fs(e)))?;

    let result = commit_staged_allowlist_in_stage(
        src,
        target_mode,
        src_uid,
        src_gid,
        &stage,
        freeze_backup,
        transform,
    );

    // EGL-699: the cleanup warning's state clause must match what the
    // commit actually did. A rename failure is the S25 ambiguity; a
    // directory-fsync failure is after the rename (the source was
    // replaced, durability is what is unproven); every other refusal
    // is pre-commit.
    let committed_state = match policy {
        Strict0600 => StageCleanupState::Replaced,
        PreserveRegularMetadata => StageCleanupState::Disallowed,
    };
    let state = match &result {
        Ok(_) => committed_state,
        Err(StagedAllowlistFailure {
            error: StagedAllowlistError::Fs(FsError::RenameFailed { .. }),
            ..
        }) => StageCleanupState::Ambiguous,
        Err(StagedAllowlistFailure {
            error: StagedAllowlistError::Fs(FsError::DirSync { .. }),
            ..
        }) => committed_state,
        Err(_) => StageCleanupState::Unchanged,
    };
    let cleanup_warning = stage.finish_cleanup(state);
    match result {
        Ok(backup) => Ok((StagedAllowlistOutcome { cleanup_warning }, backup)),
        Err(mut failure) => {
            failure.cleanup_warning = cleanup_warning;
            Err(failure)
        }
    }
}

/// The staging window after the source gates: snapshot, transform,
/// candidate, metadata, optional pre-image freeze, re-check, rename,
/// and directory fsync. The caller owns the stage directory and its
/// cleanup warning.
fn commit_staged_allowlist_in_stage<E>(
    src: &Path,
    target_mode: u32,
    src_uid: u32,
    src_gid: u32,
    stage: &PrivateStageDir,
    freeze_backup: bool,
    transform: impl FnOnce(&[u8]) -> Result<Vec<u8>, E>,
) -> Result<Option<HardLinkBackup>, StagedAllowlistFailure<E>> {
    // ARC-30-D2: one snapshot of the source; the transform reads this
    // and the live source is never consulted again.
    #[cfg(test)]
    if READ_SOURCE_FAILS.with(std::cell::Cell::get) {
        return Err(StagedAllowlistFailure::from(StagedAllowlistError::Fs(
            FsError::ReadSource {
                path: src.to_owned(),
                errno: EACCES,
            },
        )));
    }
    let snapshot = std::fs::read(src).map_err(|e| {
        StagedAllowlistFailure::from(StagedAllowlistError::Fs(FsError::ReadSource {
            path: src.to_owned(),
            errno: raw_errno(&e),
        }))
    })?;
    let transformed = transform(&snapshot)
        .map_err(|e| StagedAllowlistFailure::from(StagedAllowlistError::Transform(e)))?;

    // The staged candidate is `0600` for its whole lifetime; the
    // source metadata lands on it only immediately before the rename.
    let (mut candidate, mut file) = TempFileGuard::create_exact(&stage.path, "candidate", 0o600)
        .map_err(|e| StagedAllowlistFailure::from(StagedAllowlistError::Fs(e)))?;
    ignore_sigxfsz();
    #[cfg(any(test, feature = "test-hooks"))]
    if TEMP_WRITE_FAILS.with(std::cell::Cell::get) {
        return Err(StagedAllowlistFailure::from(StagedAllowlistError::Fs(
            FsError::TempWrite {
                path: candidate.path().to_owned(),
                errno: EACCES,
            },
        )));
    }
    file.write_all(&transformed).map_err(|e| {
        StagedAllowlistFailure::from(StagedAllowlistError::Fs(FsError::TempWrite {
            path: candidate.path().to_owned(),
            errno: raw_errno(&e),
        }))
    })?;
    file.sync_all().map_err(|e| {
        StagedAllowlistFailure::from(StagedAllowlistError::Fs(FsError::TempWrite {
            path: candidate.path().to_owned(),
            errno: raw_errno(&e),
        }))
    })?;

    // EGL-392-D4 / EGL-402-D2: apply the source uid/gid (the Bash
    // order — chown, then the exact numeric mode), then verify all
    // three on the descriptor (fstat) before the rename is possible.
    // SAFETY: `file` owns a live fd; `fchown`/`fchmod` act on that
    // descriptor only.
    if unsafe { fchown(file.as_raw_fd(), src_uid, src_gid) } != 0 {
        return Err(StagedAllowlistFailure::from(StagedAllowlistError::Fs(
            FsError::TempChown {
                path: candidate.path().to_owned(),
                errno: errno_now(),
            },
        )));
    }
    if unsafe { fchmod(file.as_raw_fd(), target_mode) } != 0 {
        return Err(StagedAllowlistFailure::from(StagedAllowlistError::Fs(
            FsError::TempChmod {
                path: candidate.path().to_owned(),
                errno: errno_now(),
            },
        )));
    }
    let cand_meta = file.metadata().map_err(|e| {
        StagedAllowlistFailure::from(StagedAllowlistError::Fs(FsError::Inspect {
            path: candidate.path().to_owned(),
            errno: raw_errno(&e),
        }))
    })?;
    let found_mode = cand_meta.mode() & 0o7777;
    if found_mode != target_mode || cand_meta.uid() != src_uid || cand_meta.gid() != src_gid {
        return Err(StagedAllowlistFailure::from(StagedAllowlistError::Fs(
            FsError::MetadataMismatch {
                path: candidate.path().to_owned(),
                found_mode,
                found_uid: cand_meta.uid(),
                found_gid: cand_meta.gid(),
            },
        )));
    }
    drop(file);

    // EGL-715: freeze the pre-image only after the staged copy's
    // metadata verified, immediately before the late shape re-check
    // and the rename — never on a pre-staging or staging refusal.
    let backup = if freeze_backup {
        Some(
            HardLinkBackup::freeze_next_to(src)
                .map_err(|e| StagedAllowlistFailure::from(StagedAllowlistError::Fs(e)))?,
        )
    } else {
        None
    };

    // EGL-402-D3: the source is re-checked after the backup and
    // immediately before the rename — a late symlink (or directory,
    // or a vanished file) is never replaced. A late-shape refusal
    // unlinks the freshly frozen backup: the source did not change.
    let shape = match std::fs::symlink_metadata(src) {
        Ok(meta) if meta.is_file() && !meta.file_type().is_symlink() => Ok(()),
        Ok(_) => Err(StagedAllowlistError::Fs(FsError::TargetChangedShape {
            path: src.to_owned(),
        })),
        Err(e) if e.kind() == ErrorKind::NotFound => {
            Err(StagedAllowlistError::Fs(FsError::TargetChangedShape {
                path: src.to_owned(),
            }))
        }
        Err(e) => Err(StagedAllowlistError::Fs(FsError::Inspect {
            path: src.to_owned(),
            errno: raw_errno(&e),
        })),
    };
    if let Err(error) = shape {
        if let Some(backup) = backup {
            backup.remove_on_success();
        }
        return Err(StagedAllowlistFailure::from(error));
    }
    #[cfg(any(test, feature = "test-hooks"))]
    if RENAME_FAILS.with(std::cell::Cell::get) {
        return Err(StagedAllowlistFailure {
            error: StagedAllowlistError::Fs(FsError::RenameFailed {
                path: src.to_owned(),
                errno: EACCES,
            }),
            cleanup_warning: None,
            backup_path: backup.as_ref().map(|b| b.path().to_owned()),
        });
    }
    if let Err(e) = std::fs::rename(candidate.path(), src) {
        return Err(StagedAllowlistFailure {
            error: StagedAllowlistError::Fs(FsError::RenameFailed {
                path: src.to_owned(),
                errno: raw_errno(&e),
            }),
            cleanup_warning: None,
            backup_path: backup.as_ref().map(|b| b.path().to_owned()),
        });
    }
    candidate.disarm();
    // D3: the rename is durable before the caller can rely on it. The
    // backup is retained for the caller's recovery on a fsync failure.
    if let Err(error) = sync_parent_dir(&parent_dir(src)) {
        return Err(StagedAllowlistFailure {
            error: StagedAllowlistError::Fs(error),
            cleanup_warning: None,
            backup_path: backup.as_ref().map(|b| b.path().to_owned()),
        });
    }
    Ok(backup)
}

/// The `EGL-389` pre-image backup: a zero-space hard link to the
/// source, frozen beside it before a rewrite commits.
///
/// `restore()` puts the exact pre-image inode back with a
/// same-directory rename (plus the directory fsync) when a downstream
/// apply fails; `remove_on_success()` unlinks the backup once the
/// apply commits. The frozen engine's twin is
/// `"${src}.egresslock-disallow-backup.$$"` (`egresslock:10371-10376`);
/// the same name family with a cryptographic suffix makes a collision
/// retry-proof. On any failure the backup is deliberately left on
/// disk — it is the recovery artifact, never cleanup.
#[derive(Debug)]
pub struct HardLinkBackup {
    src: PathBuf,
    path: PathBuf,
}

impl HardLinkBackup {
    /// Freeze the current bytes of `src` under a sibling backup name.
    pub fn freeze_next_to(src: &Path) -> Result<Self, FsError> {
        #[cfg(test)]
        if BACKUP_CREATE_FAILS.with(std::cell::Cell::get) {
            return Err(FsError::BackupCreate {
                path: src.to_owned(),
                errno: EACCES,
            });
        }
        let pid = current_pid();
        let mut last: Option<PathBuf> = None;
        for _ in 0..NAME_ATTEMPTS {
            let suffix = rand_str().map_err(|e| FsError::BackupCreate {
                path: src.to_owned(),
                errno: sys_errno(&e),
            })?;
            let path =
                sibling_with_suffix(src, &format!(".egresslock-disallow-backup.{pid}.{suffix}"));
            last = Some(path.clone());
            match std::fs::hard_link(src, &path) {
                Ok(()) => {
                    return Ok(Self {
                        src: src.to_owned(),
                        path,
                    })
                }
                Err(e) if e.kind() == ErrorKind::AlreadyExists => continue,
                Err(e) => {
                    return Err(FsError::BackupCreate {
                        path,
                        errno: raw_errno(&e),
                    })
                }
            }
        }
        Err(FsError::BackupCreate {
            path: last.unwrap_or_else(|| sibling_with_suffix(src, ".egresslock-disallow-backup")),
            errno: EEXIST,
        })
    }

    /// The backup's path (the EGL-389 disclosure names it).
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Put the frozen pre-image back: `rename` the backup onto the
    /// source and fsync the directory — the exact inode and bytes that
    /// existed before the rewrite (`EGL-389-D1`).
    ///
    /// Consumes the backup. On failure the backup file stays on disk
    /// for a by-hand recovery, matching the frozen engine's
    /// disclosure contract.
    pub fn restore(self) -> Result<(), FsError> {
        let parent = parent_dir(&self.path);
        std::fs::rename(&self.path, &self.src).map_err(|e| FsError::RenameFailed {
            path: self.src.clone(),
            errno: raw_errno(&e),
        })?;
        sync_parent_dir(&parent)
    }

    /// Unlink the backup once the downstream apply has committed
    /// (`EGL-389-D6`). Best-effort by contract: a leftover backup is
    /// inert and the frozen engine removes it with `rm -f … || true`.
    pub fn remove_on_success(self) {
        let _ = std::fs::remove_file(&self.path);
    }
}

// --- write_user_output_0600 (EGL-246 / EGL-387 / EGL-424) ---

/// The typed refusals of [`write_user_output_0600`] — one variant per
/// named `die` line in `proxy_env_write_out` (`egresslock:8805-8930`),
/// in the exact check order, so Chunk 1.6 can emit byte-identical
/// diagnostics.
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum UserOutError {
    /// The target (or its canonical parent) contains a newline or a
    /// NUL — unsupported, fail closed before any directory work
    /// (`EGL-387 R-EGL-387-6 F2`).
    ContainsNewlineOrNul,
    /// The typed parent cannot be resolved to the canonical parent:
    /// `canonicalize` failed, or the kernel `(dev, ino)` identity
    /// check proved it is a different directory (`EGL-424`). `raw_dir`
    /// is the typed spelling, exactly as the operator passed it.
    /// A missing FINAL component is not this variant — GNU `realpath`
    /// tolerates it and the frozen engine names it through the
    /// directory check ([`UserOutError::MissingOrNotDir`],
    /// `EGL-702 R-EGL-702-4 F8`).
    UnresolvableParent {
        /// The typed directory spelling that could not be resolved.
        raw_dir: PathBuf,
    },
    /// The canonical parent exists but is not a directory (no implicit
    /// mkdir — fail closed).
    MissingOrNotDir {
        /// The canonical parent that is not a directory.
        dir: PathBuf,
    },
    /// The canonical parent is not owned by this account or not
    /// writable by it (`[[ -O "$dir" && -w "$dir" ]]`).
    NotOwnedOrWritable {
        /// The canonical parent that fails the ownership/write gate.
        dir: PathBuf,
    },
    /// The canonical parent is world-writable (`0o002`) — checked
    /// first so the stable `world-writable` symptom key keeps
    /// precedence even when the group bit is set too.
    WorldWritableParent {
        /// The world-writable canonical parent.
        dir: PathBuf,
    },
    /// The canonical parent is group-writable (`0o020`).
    GroupWritableParent {
        /// The group-writable canonical parent.
        dir: PathBuf,
    },
    /// The target is a directory (the raw spelling names one, or the
    /// checked path did at the late gate).
    TargetIsDirectory {
        /// The target spelling that is a directory.
        target: PathBuf,
    },
    /// The target is a symbolic link — never followed, never
    /// overwritten.
    TargetIsSymlink {
        /// The checked (canonical-parent) spelling that is a symlink.
        target: PathBuf,
    },
    /// The `0600` temp could not be staged beside the target.
    CannotCreateTemp {
        /// The checked target.
        target: PathBuf,
        /// The OS errno.
        errno: i32,
    },
    /// The staged temp could not be pinned to mode `0600`.
    CannotSetMode {
        /// The checked target.
        target: PathBuf,
        /// The OS errno.
        errno: i32,
    },
    /// The bytes could not be written, fsynced, or renamed onto the
    /// target (the shared "check free space and write permission"
    /// failure class).
    CannotWriteTarget {
        /// The checked target.
        target: PathBuf,
        /// The OS errno.
        errno: i32,
    },
}

impl fmt::Display for UserOutError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ContainsNewlineOrNul => write!(
                f,
                "target path contains a newline (unsupported path — pass a path without a newline; fail closed)"
            ),
            Self::UnresolvableParent { raw_dir } => write!(
                f,
                "cannot resolve target directory '{}' (check the path spelling and that its parent exists as a directory; if both are correct, the system resolved the parent to a different directory — pass --out=PATH in another existing directory; fail closed)",
                raw_dir.display()
            ),
            Self::MissingOrNotDir { dir } => write!(
                f,
                "target directory '{}' is missing or not a directory (no implicit mkdir — fail closed)",
                dir.display()
            ),
            Self::NotOwnedOrWritable { dir } => write!(
                f,
                "target directory '{}' is not owned or writable by this account (pass --out=PATH in a directory this account owns and can write to; fail closed)",
                dir.display()
            ),
            Self::WorldWritableParent { dir } => write!(
                f,
                "target directory '{}' is world-writable (pass a directory only this account can write to — fail closed)",
                dir.display()
            ),
            Self::GroupWritableParent { dir } => write!(
                f,
                "target directory '{}' is group-writable (pass a directory only this account can write to — fail closed)",
                dir.display()
            ),
            Self::TargetIsDirectory { target } => write!(
                f,
                "target '{}' is a directory (pass a file path)",
                target.display()
            ),
            Self::TargetIsSymlink { target } => write!(
                f,
                "target '{}' is a symlink (pass a plain file path — fail closed)",
                target.display()
            ),
            Self::CannotCreateTemp { target, errno } => write!(
                f,
                "cannot create temp beside '{}' (check free space and write permission in that directory, then retry; fail closed) [error {errno}]",
                target.display()
            ),
            Self::CannotSetMode { target, errno } => write!(
                f,
                "cannot set 0600 on the temp beside '{}' (use a target on a filesystem that supports owner-only (0600) file permissions; fail closed) [error {errno}]",
                target.display()
            ),
            Self::CannotWriteTarget { target, errno } => write!(
                f,
                "cannot write '{}' (check free space and write permission in that directory, then retry; fail closed) [error {errno}]",
                target.display()
            ),
        }
    }
}

impl std::error::Error for UserOutError {}

impl UserOutError {
    /// The fail-closed diagnostic for this refusal — every
    /// `proxy-env --out` gate failure is class fail-closed (the
    /// unsafe state was not created).
    #[must_use]
    pub fn to_diag_error(&self) -> DiagError {
        DiagError::fail_closed(self.to_string())
    }
}

/// Write the `proxy-env --out` assignments to an operator-chosen path
/// at mode `0600`, and return the canonicalized target for stdout
/// (`EGL-387-D6`).
///
/// The check sequence is exactly `proxy_env_write_out`
/// (`egresslock:8805-8926`): newline refusal; split the typed target
/// into its typed parent and basename (`.` / `/` defaults,
/// `EGL-246-D11/D19`); canonicalize the typed parent (a missing FINAL
/// component resolves through its existing prefix and is refused as
/// `MissingOrNotDir` — `EGL-702 R-EGL-702-4 F8`, like GNU `realpath`);
/// newline refusal
/// on the canonical path; the directory check; the kernel
/// `(dev, ino)` identity proof that the typed parent IS the canonical
/// one (`EGL-424` — immune to a `realpath` that pops `afile/..`
/// lexically); the owner and writable gate (`access(W_OK|X_OK)` so
/// read-only mounts and ACLs match); the world-writable refusal before
/// the group-writable one; the target directory refusal; the D6
/// rewrite to `<canonical_dir>/<basename>`; a `0600` staged write;
/// the late directory (follows symlink-to-dir) then symlink recheck;
/// the `rename(2)`; the directory fsync.
///
/// The returned [`PathBuf`] is the checked path — for a symlinked
/// parent, stdout names the referent.
pub fn write_user_output_0600(raw_target: &OsStr, bytes: &[u8]) -> Result<PathBuf, UserOutError> {
    // EGL-387 R-EGL-387-6 F2: refuse before any directory work — a
    // newline would make command substitution name a different file.
    let raw_bytes = raw_target.as_bytes();
    if raw_bytes.contains(&b'\n') || raw_bytes.contains(&b'\0') {
        return Err(UserOutError::ContainsNewlineOrNul);
    }
    let raw = Path::new(raw_target);

    // EGL-246-D11/D19: split the TYPED spelling on its last `/` — the
    // parent is `.` for a bare name and `/` for a root-level one.
    let (raw_dir, basename) = split_typed_dir_basename(raw_bytes);

    // EGL-387 F1 / EGL-424: canonicalization, not the security check.
    // EGL-702 R-EGL-702-4 F8: GNU `realpath` (no `-e`/`-m`) tolerates a
    // missing FINAL component and the frozen engine then refuses it with
    // the `-d` / `MissingOrNotDir` wording; `std::fs::canonicalize`
    // requires the whole path to exist. Split the difference exactly:
    // a missing last component whose existing prefix resolves is named
    // by `MissingOrNotDir` on the canonical parent + the missing leaf,
    // and every other unresolved shape (missing or non-directory
    // intermediate component, a `.`/`..` last component, a dangling
    // symlink, a loop) keeps the `UnresolvableParent` refusal — GNU
    // `realpath` fails those too.
    let canonical_dir = match std::fs::canonicalize(&raw_dir) {
        Ok(dir) => dir,
        Err(_) => {
            let leaf_absent = std::fs::symlink_metadata(&raw_dir)
                .is_err_and(|e| e.kind() == std::io::ErrorKind::NotFound);
            match missing_leaf_name(&raw_dir).filter(|_| leaf_absent) {
                Some(leaf) => {
                    let parent = raw_dir
                        .parent()
                        .filter(|p| !p.as_os_str().is_empty())
                        .unwrap_or(Path::new("."));
                    return match std::fs::canonicalize(parent) {
                        Ok(parent) => Err(UserOutError::MissingOrNotDir {
                            dir: parent.join(leaf),
                        }),
                        Err(_) => Err(UserOutError::UnresolvableParent {
                            raw_dir: raw_dir.clone(),
                        }),
                    };
                }
                None => {
                    return Err(UserOutError::UnresolvableParent {
                        raw_dir: raw_dir.clone(),
                    })
                }
            }
        }
    };
    if canonical_dir.as_os_str().as_bytes().contains(&b'\n') {
        return Err(UserOutError::ContainsNewlineOrNul);
    }
    // Test-only race: the typed parent is retargeted after the
    // canonicalize but before the kernel `(dev, ino)` identity proof.
    #[cfg(test)]
    if let Some(target) = take_raw_parent_retarget() {
        let _ = std::fs::remove_file(&raw_dir);
        let _ = std::os::unix::fs::symlink(target, &raw_dir);
    }
    let canon_meta =
        std::fs::metadata(&canonical_dir).map_err(|_| UserOutError::MissingOrNotDir {
            dir: canonical_dir.clone(),
        })?;
    if !canon_meta.is_dir() {
        return Err(UserOutError::MissingOrNotDir {
            dir: canonical_dir.clone(),
        });
    }

    // EGL-424: the kernel decides where the typed parent leads. A
    // conforming `realpath` refuses `afile/..` with ENOTDIR and the
    // canonicalize above failed; a lexical one did not, and this
    // device+inode comparison still refuses before any write.
    let raw_meta = std::fs::metadata(&raw_dir).map_err(|_| UserOutError::UnresolvableParent {
        raw_dir: raw_dir.clone(),
    })?;
    if raw_meta.dev() != canon_meta.dev() || raw_meta.ino() != canon_meta.ino() {
        return Err(UserOutError::UnresolvableParent {
            raw_dir: raw_dir.clone(),
        });
    }

    // EGL-246-D19 / EGL-387-D2: the parent must be this account's own
    // writable directory — `access(W_OK|X_OK)` matches the Bash
    // `-w` (effective-access) semantics on read-only mounts and ACLs.
    if canon_meta.uid() != effective_uid() || !dir_is_writable_x(&canonical_dir) {
        return Err(UserOutError::NotOwnedOrWritable {
            dir: canonical_dir.clone(),
        });
    }
    // World write (002) is checked before group write (020) so the
    // stable `world-writable` symptom key keeps precedence.
    let dir_mode = canon_meta.mode();
    if dir_mode & 0o002 != 0 {
        return Err(UserOutError::WorldWritableParent {
            dir: canonical_dir.clone(),
        });
    }
    if dir_mode & 0o020 != 0 {
        return Err(UserOutError::GroupWritableParent {
            dir: canonical_dir.clone(),
        });
    }
    // This gate is also the spelling guard: a target with no file
    // basename (`dir/`, `.`, `..`) names a directory right here, when
    // it exists at all.
    if is_directory(raw) {
        return Err(UserOutError::TargetIsDirectory {
            target: raw.to_owned(),
        });
    }

    // EGL-387-D6: rewrite to the path actually checked — a consumer
    // opening the returned path lands in the directory whose mode was
    // verified. Symlink parents still work; stdout names the referent.
    let stem = basename.to_string_lossy().into_owned();
    let checked_target = canonical_dir.join(basename);
    let (mut temp, mut file) =
        TempFileGuard::create(&canonical_dir, &stem, 0o600).map_err(|e| match e {
            FsError::TempChmod { errno, .. } => UserOutError::CannotSetMode {
                target: checked_target.clone(),
                errno,
            },
            other => UserOutError::CannotCreateTemp {
                target: checked_target.clone(),
                errno: other.errno_payload(),
            },
        })?;
    ignore_sigxfsz();
    file.write_all(bytes)
        .map_err(|e| UserOutError::CannotWriteTarget {
            target: checked_target.clone(),
            errno: raw_errno(&e),
        })?;
    file.sync_all()
        .map_err(|e| UserOutError::CannotWriteTarget {
            target: checked_target.clone(),
            errno: raw_errno(&e),
        })?;
    drop(file);

    // Late-arriving shapes (EGL-246 R-EGL-246-3 F2): a directory is
    // never replaced and a symlink is never followed. `-d` follows a
    // symlink-to-dir, so it runs BEFORE `-L`, exactly like
    // `egresslock:8906-8913`.
    #[cfg(test)]
    if LATE_TARGET_DIRECTORY.with(std::cell::Cell::take) {
        let _ = std::fs::create_dir(&checked_target);
    }
    if is_directory(&checked_target) {
        return Err(UserOutError::TargetIsDirectory {
            target: checked_target.clone(),
        });
    }
    if is_symlink(&checked_target) {
        return Err(UserOutError::TargetIsSymlink {
            target: checked_target.clone(),
        });
    }
    std::fs::rename(temp.path(), &checked_target).map_err(|e| UserOutError::CannotWriteTarget {
        target: checked_target.clone(),
        errno: raw_errno(&e),
    })?;
    temp.disarm();
    // D3: the new directory entry is durable before stdout names it.
    sync_parent_dir(&canonical_dir).map_err(|e| UserOutError::CannotWriteTarget {
        target: checked_target.clone(),
        errno: e.errno_payload(),
    })?;
    Ok(checked_target)
}

/// Split a raw target spelling on its last `/` — byte-exact, like
/// Bash's `${target%/*}` / `${target##*/}`: the parent of a bare name
/// is `.`, the parent of a root-level name is `/`.
fn split_typed_dir_basename(raw: &[u8]) -> (PathBuf, OsString) {
    match raw.iter().rposition(|&b| b == b'/') {
        Some(pos) => {
            let dir: &[u8] = if pos == 0 { b"/" } else { &raw[..pos] };
            (
                PathBuf::from(OsStr::from_bytes(dir)),
                OsString::from(OsStr::from_bytes(&raw[pos + 1..])),
            )
        }
        None => (PathBuf::from("."), OsString::from(OsStr::from_bytes(raw))),
    }
}

/// The final component of `raw_dir` when it is a plain name (missing
/// but not `.`, `..`, or a bare root) — the only shape GNU `realpath`
/// tolerates when absent (`EGL-702 R-EGL-702-4 F8`).
fn missing_leaf_name(raw_dir: &Path) -> Option<OsString> {
    let bytes = raw_dir.as_os_str().as_bytes();
    let end = bytes.iter().rposition(|&b| b != b'/')? + 1;
    let start = bytes[..end]
        .iter()
        .rposition(|&b| b == b'/')
        .map_or(0, |p| p + 1);
    let leaf = &bytes[start..end];
    if leaf == b"." || leaf == b".." {
        return None;
    }
    Some(OsStr::from_bytes(leaf).to_os_string())
}

/// `[[ -d "$path" ]]` — follows symlinks; a missing or non-directory
/// path is simply false.
fn is_directory(path: &Path) -> bool {
    std::fs::metadata(path)
        .map(|meta| meta.is_dir())
        .unwrap_or(false)
}

/// `[[ -L "$path" ]]` — the link itself, never the referent.
fn is_symlink(path: &Path) -> bool {
    std::fs::symlink_metadata(path)
        .map(|meta| meta.file_type().is_symlink())
        .unwrap_or(false)
}

/// `access(dir, W_OK | X_OK)` with the `EINTR` retry — the effective
/// access the kernel grants this account, matching the Bash `-w`
/// test on read-only mounts and ACL-bearing directories.
fn dir_is_writable_x(dir: &Path) -> bool {
    let Ok(typed) = CString::new(dir.as_os_str().as_bytes()) else {
        // An embedded NUL cannot appear here (the raw target was
        // NUL-checked and the canonical path is kernel-produced), but
        // refusing a malformed path is the fail-closed answer anyway.
        return false;
    };
    loop {
        // SAFETY: `typed` is a live NUL-terminated C string for the
        // duration of the call; `access` reads only it.
        let rc = unsafe { access(typed.as_ptr(), W_OK | X_OK) };
        if rc == 0 {
            return true;
        }
        if errno_now() == EINTR {
            continue;
        }
        return false;
    }
}

/// `access(path, W_OK)` with the same `EINTR` retry as
/// [`dir_is_writable_x`] — the `EGL-402-D3` / `EGL-392` writable-source
/// gate (the frozen `[[ -w "$src" ]]`): the effective access the kernel
/// grants this account, read-only mounts and ACLs included.
fn path_is_writable(path: &Path) -> bool {
    #[cfg(any(test, feature = "test-hooks"))]
    if SOURCE_NOT_WRITABLE.with(std::cell::Cell::get) {
        return false;
    }
    let Ok(typed) = CString::new(path.as_os_str().as_bytes()) else {
        // An embedded NUL cannot name the checked source; fail closed.
        return false;
    };
    loop {
        // SAFETY: `typed` is a live NUL-terminated C string for the
        // duration of the call; `access` reads only it.
        let rc = unsafe { access(typed.as_ptr(), W_OK) };
        if rc == 0 {
            return true;
        }
        if errno_now() == EINTR {
            continue;
        }
        return false;
    }
}

/// The policy-specific writable-source predicate (`EGL-402-D3` /
/// `EGL-392`), matching the frozen Bash checks exactly:
/// `Strict0600` (`allow`, `egresslock:10120`) requires `-w`;
/// `PreserveRegularMetadata` (`disallow`, `egresslock:10323`) accepts
/// `-w` or an owned source (`!(! -w && ! -O)`) because the
/// same-directory rename still replaces an owned read-only file.
#[must_use]
fn allowlist_source_writable_ok(
    policy: AllowlistRewritePolicy,
    writable: bool,
    src_uid: u32,
    euid: u32,
) -> bool {
    match policy {
        AllowlistRewritePolicy::Strict0600 => writable,
        AllowlistRewritePolicy::PreserveRegularMetadata => writable || src_uid == euid,
    }
}

#[cfg(any(test, feature = "test-hooks"))]
thread_local! {
    static SOURCE_NOT_WRITABLE: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    static SOURCE_UID_OVERRIDE: std::cell::Cell<Option<u32>> = const { std::cell::Cell::new(None) };
}

/// Test-only: force the `access(W_OK)` writable-source probe to fail,
/// so a foreign-unwritable refusal is provable in an unprivileged test
/// process. Compiled only for `cfg(test)` or the `test-hooks` feature
/// (never a release build).
#[cfg(any(test, feature = "test-hooks"))]
#[doc(hidden)]
pub fn set_source_not_writable(fail: bool) {
    SOURCE_NOT_WRITABLE.with(|flag| flag.set(fail));
}

/// Test-only: override the uid read from the source metadata, so the
/// owned/foreign branch of [`allowlist_source_writable_ok`] is
/// provable in an unprivileged test process. Compiled only for
/// `cfg(test)` or the `test-hooks` feature (never a release build).
#[cfg(any(test, feature = "test-hooks"))]
#[doc(hidden)]
pub fn set_source_uid_override(uid: Option<u32>) {
    SOURCE_UID_OVERRIDE.with(|slot| slot.set(uid));
}

/// The source uid the writable-source gate sees (`EGL-715`): the real
/// metadata uid, or the test-only override.
fn source_uid(meta: &std::fs::Metadata) -> u32 {
    #[cfg(any(test, feature = "test-hooks"))]
    if let Some(uid) = SOURCE_UID_OVERRIDE.with(std::cell::Cell::get) {
        return uid;
    }
    meta.uid()
}

// --- account-owned setup writers (EGL-691) ---

/// Create exactly one directory at `path` with mode `0700`, then pin
/// the mode and (when root acts for another account) the owner on the
/// directory's own descriptor (`O_NOFOLLOW | O_DIRECTORY`). The
/// component is never followed or chowned by path.
///
/// # Errors
/// The underlying `mkdir(2)`/`open(2)`/`fchmod(2)`/`fchown(2)` errno
/// as an [`io::Error`].
pub fn create_dir_0700_for_account(
    path: &Path,
    account_uid: u32,
    account_gid: u32,
) -> io::Result<()> {
    std::fs::DirBuilder::new().mode(0o700).create(path)?;
    match pin_dir_0700_for_account(path, account_uid, account_gid) {
        Ok(()) => Ok(()),
        Err(e) => {
            // Never leave a root-owned component stranded: the
            // directory was created by this call and is still empty.
            let _ = std::fs::remove_dir(path);
            Err(e)
        }
    }
}

/// Create exactly one directory at `path` with mode `0755` (masked by
/// the caller's umask, like the Bash `mkdir -p "$home/.config"` this
/// replaces), then hand it to the target account when root acts for
/// another account. Used for the `.config` parent only: the account
/// confdir leaf stays [`create_dir_0700_for_account`].
///
/// # Errors
/// The underlying `mkdir(2)`/`open(2)`/`fchown(2)` errno.
pub fn create_dir_0755_for_account(
    path: &Path,
    account_uid: u32,
    account_gid: u32,
) -> io::Result<()> {
    std::fs::DirBuilder::new().mode(0o755).create(path)?;
    if effective_uid() == 0 && account_uid != 0 {
        let result = OpenOptions::new()
            .read(true)
            .custom_flags(O_NOFOLLOW | crate::lock::O_DIRECTORY)
            .open(path)
            .and_then(|dir| {
                // SAFETY: `dir` owns a live `O_NOFOLLOW | O_DIRECTORY`
                // descriptor; `fchown` acts on it, never through a path.
                if unsafe { fchown(dir.as_raw_fd(), account_uid, account_gid) } != 0 {
                    Err(io::Error::last_os_error())
                } else {
                    Ok(())
                }
            });
        if let Err(e) = result {
            // Never strand a root-owned parent: this call created it.
            let _ = std::fs::remove_dir(path);
            return Err(e);
        }
    }
    Ok(())
}

/// Pin an existing directory's mode (and root-for-account owner) via
/// an `O_NOFOLLOW | O_DIRECTORY` descriptor.
///
/// # Errors
/// The underlying `open(2)`/`fchmod(2)`/`fchown(2)` errno.
pub fn pin_dir_0700_for_account(path: &Path, account_uid: u32, account_gid: u32) -> io::Result<()> {
    let dir = OpenOptions::new()
        .read(true)
        .custom_flags(O_NOFOLLOW | crate::lock::O_DIRECTORY)
        .open(path)?;
    // SAFETY: `dir` owns a live descriptor opened with
    // `O_NOFOLLOW | O_DIRECTORY`; the calls act on that descriptor
    // only.
    if unsafe { fchmod(dir.as_raw_fd(), 0o700) } != 0 {
        return Err(io::Error::last_os_error());
    }
    if effective_uid() == 0 && account_uid != 0 {
        // SAFETY: same live descriptor; `fchown` cannot follow a link.
        if unsafe { fchown(dir.as_raw_fd(), account_uid, account_gid) } != 0 {
            return Err(io::Error::last_os_error());
        }
    }
    Ok(())
}

/// Write `bytes` to a **new** file at `path` (`O_CREAT|O_EXCL|
/// O_NOFOLLOW`), mode `0600`, `fsync`ed, then chowned to the target
/// account when root acts for another account. An existing path is
/// never overwritten.
///
/// # Errors
/// The underlying `open(2)`/`write(2)`/`fsync(2)`/`fchmod(2)`/
/// `fchown(2)` errno.
pub fn write_new_file_0600_for_account(
    path: &Path,
    bytes: &[u8],
    account_uid: u32,
    account_gid: u32,
) -> io::Result<()> {
    let mut file = open_exclusive(path, 0o600)?;
    ignore_sigxfsz();
    file.write_all(bytes)?;
    file.sync_all()?;
    // SAFETY: `file` owns a live descriptor; `fchmod`/`fchown` act on
    // that descriptor, never through a path.
    if unsafe { fchmod(file.as_raw_fd(), 0o600) } != 0 {
        return Err(io::Error::last_os_error());
    }
    if effective_uid() == 0 && account_uid != 0 {
        // SAFETY: same live descriptor.
        if unsafe { fchown(file.as_raw_fd(), account_uid, account_gid) } != 0 {
            return Err(io::Error::last_os_error());
        }
    }
    Ok(())
}

/// Open the account's `gateway-build.log` for the `egresslock-setup
/// init` step-4 build: `O_NOFOLLOW | O_NONBLOCK | O_CREAT | O_TRUNC |
/// O_WRONLY`, mode `0644` (masked by the caller's umask, exactly like
/// the frozen shell redirection), and chowned to the target account
/// when root acts for another account. A symlink at `path` is refused
/// (`ELOOP`) instead of followed, so a root/account build can never
/// truncate an attacker-chosen target (EGL-693 D2). `O_NONBLOCK`
/// keeps a FIFO from blocking the open, and the descriptor is fstat'ed
/// to require a regular file before any write/chown (EGL-793 F14).
///
/// # Errors
/// The underlying `open(2)`/`fstat(2)`/`fchown(2)` errno, or
/// `InvalidInput` when the opened object is not a regular file.
pub fn open_gateway_build_log_for_account(
    path: &Path,
    account_uid: u32,
    account_gid: u32,
) -> io::Result<File> {
    let file = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o644)
        .custom_flags(O_NOFOLLOW | O_NONBLOCK)
        .open(path)?;
    // fstat on the open descriptor: a FIFO/device/directory is refused
    // (a FIFO with no reader already failed ENXIO at the non-blocking
    // open; one with a reader lands here).
    let meta = file.metadata()?;
    if !meta.is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!(
                "the gateway build log target {} is not a regular file (refusing)",
                path.display()
            ),
        ));
    }
    if effective_uid() == 0 && account_uid != 0 {
        // SAFETY: `file` owns a live descriptor; `fchown` acts on that
        // descriptor, never through a path.
        if unsafe { fchown(file.as_raw_fd(), account_uid, account_gid) } != 0 {
            return Err(io::Error::last_os_error());
        }
    }
    Ok(file)
}

/// `fsync(2)` a directory so a just-committed pair survives a power
/// loss.
///
/// Opened `O_NOFOLLOW | O_DIRECTORY` (EGL-691 F14): a symlink at the
/// path is refused (`ELOOP`) instead of followed, and a non-directory
/// fails `ENOTDIR` at the open. The descriptor then has no path
/// component left to swap before the fsync.
///
/// # Errors
/// The `open(2)`/`fsync(2)` errno as an [`io::Error`].
pub fn fsync_dir(path: &Path) -> io::Result<()> {
    let dir = OpenOptions::new()
        .read(true)
        .custom_flags(O_NOFOLLOW | crate::lock::O_DIRECTORY)
        .open(path)?;
    dir.sync_all()
}

// --- FsError ---

/// A typed failure from the crash-safe storage seam. Every refusal
/// names the path it refused and the ABI errno where one applies; the
/// target (or its referent) is untouched on every variant.
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum FsError {
    /// The target exists but is not a regular file (a directory, or
    /// another shape) — nothing was staged (EGL-391-D5 / EGL-539-D1).
    NonRegularTarget {
        /// The refused target.
        path: PathBuf,
    },
    /// The target (or source) is a symbolic link — never followed,
    /// never overwritten.
    SymlinkTarget {
        /// The refused symlink.
        path: PathBuf,
    },
    /// The source's mode is not the one the policy requires (only a
    /// regular `0600` allowlist is rewritten, EGL-392-D4).
    UnexpectedMode {
        /// The refused source.
        path: PathBuf,
        /// The mode that was found.
        actual: u32,
    },
    /// The source's group class differs from its other class — the
    /// `EGL-402-D2` gate: preserving that mode would set the POSIX
    /// ACL mask to the group class, activating any named entry
    /// inherited from the parent directory's default ACL. Refused
    /// before anything is staged.
    GroupClassTooWide {
        /// The refused source.
        path: PathBuf,
        /// The mode that was found.
        actual: u32,
    },
    /// This account could not have written the source (`EGL-402-D3` /
    /// `EGL-392`): the `[[ -w "$src" ]]` gate for `allow` and the
    /// `! -w && ! -O` gate for `disallow`, checked before anything is
    /// staged and before the pre-image backup is frozen.
    SourceNotWritable {
        /// The refused source.
        path: PathBuf,
    },
    /// Inspecting a path failed before anything was staged.
    Inspect {
        /// The path that could not be inspected.
        path: PathBuf,
        /// The OS errno.
        errno: i32,
    },
    /// The single source snapshot could not be read.
    ReadSource {
        /// The source that could not be read.
        path: PathBuf,
        /// The OS errno.
        errno: i32,
    },
    /// The exclusive temp could not be created (or no name was free).
    TempCreate {
        /// The temp path (or its parent) that failed.
        path: PathBuf,
        /// The OS errno.
        errno: i32,
    },
    /// Writing or fsyncing the staged temp failed — zero partial
    /// commit (`ENOSPC`/`EFBIG`/`EIO` land here).
    TempWrite {
        /// The staged temp.
        path: PathBuf,
        /// The OS errno.
        errno: i32,
    },
    /// The staged temp could not be pinned to its mode.
    TempChmod {
        /// The staged temp.
        path: PathBuf,
        /// The OS errno.
        errno: i32,
    },
    /// The staged temp could not take the preserved owner/group.
    TempChown {
        /// The staged temp.
        path: PathBuf,
        /// The OS errno.
        errno: i32,
    },
    /// The private staging directory could not be created or pinned.
    StageDirCreate {
        /// The staging directory.
        path: PathBuf,
        /// The OS errno.
        errno: i32,
    },
    /// The staging directory failed its `(0o700, effective_uid)`
    /// verification — it is not owner-only, so it is never trusted.
    StageDirNotPrivate {
        /// The staging directory.
        path: PathBuf,
        /// The mode that was found.
        found_mode: u32,
        /// The uid that was found.
        found_uid: u32,
    },
    /// The staged copy's `(mode, uid, gid)` did not verify before the
    /// rename (EGL-392 / EGL-402).
    MetadataMismatch {
        /// The staged copy.
        path: PathBuf,
        /// The mode that was found.
        found_mode: u32,
        /// The uid that was found.
        found_uid: u32,
        /// The gid that was found.
        found_gid: u32,
    },
    /// The target changed shape between the checks and the rename —
    /// the commit never happened (EGL-402-D3).
    TargetChangedShape {
        /// The target that changed.
        path: PathBuf,
    },
    /// The commit rename failed.
    RenameFailed {
        /// The rename target.
        path: PathBuf,
        /// The OS errno.
        errno: i32,
    },
    /// The no-clobber `link(2)` publication failed outside the
    /// `EEXIST` classification and the `EGL-555-D3` fallback set —
    /// nothing was published and nothing existing was touched.
    LinkFailed {
        /// The publication target.
        path: PathBuf,
        /// The OS errno.
        errno: i32,
    },
    /// The parent-directory fsync failed (the commit may be visible
    /// but is not yet power-loss durable).
    DirSync {
        /// The directory that could not be fsynced.
        path: PathBuf,
        /// The OS errno.
        errno: i32,
    },
    /// The `EGL-389` pre-image hard link could not be frozen.
    BackupCreate {
        /// The backup path that failed.
        path: PathBuf,
        /// The OS errno.
        errno: i32,
    },
}

impl fmt::Display for FsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NonRegularTarget { path } => write!(
                f,
                "cannot replace '{}': it is not a regular file (nothing was changed)",
                path.display()
            ),
            Self::SymlinkTarget { path } => write!(
                f,
                "cannot rewrite '{}': it is a symbolic link (nothing was changed; edit the file it points to by hand while no egresslock command is running)",
                path.display()
            ),
            Self::UnexpectedMode { path, actual } => write!(
                f,
                "cannot rewrite '{}': its mode is {:o}, not 0600, and this command replaces a regular 0600 allowlist only; run: chmod 600 -- {} ; then retry the same command",
                path.display(),
                actual,
                path.display()
            ),
            Self::GroupClassTooWide { path, actual } => write!(
                f,
                "cannot rewrite '{}': its mode is {:o}, and this rewrite preserves a regular allowlist's exact mode only when its group permissions are no wider than its other permissions (for example 0600, 0644, 0400 or 0444). A wider group permission can activate an access entry inherited from the parent directory's default ACL (an extra access list that new files there inherit), which would give another account access the allowlist does not allow; this command does not read ACLs and cannot rule that out. Nothing was changed. fix: chmod 600 -- {} ; then retry the same command",
                path.display(),
                actual,
                path.display()
            ),
            Self::SourceNotWritable { path } => write!(
                f,
                "cannot write {} (the allowlist is not writable by this account)",
                path.display()
            ),
            Self::Inspect { path, errno } => write!(
                f,
                "cannot inspect '{}' (error {errno}; nothing was changed)",
                path.display()
            ),
            Self::ReadSource { path, errno } => write!(
                f,
                "cannot read '{}' (error {errno}; nothing was changed)",
                path.display()
            ),
            Self::TempCreate { path, errno } => write!(
                f,
                "cannot create the staged temp at '{}' (error {errno}; nothing was changed)",
                path.display()
            ),
            Self::TempWrite { path, errno } => write!(
                f,
                "cannot write the staged temp '{}' (error {errno}; nothing was changed)",
                path.display()
            ),
            Self::TempChmod { path, errno } => write!(
                f,
                "cannot set the mode on the staged temp '{}' (error {errno}; nothing was changed)",
                path.display()
            ),
            Self::TempChown { path, errno } => write!(
                f,
                "cannot preserve the owner and group on the staged temp '{}' (error {errno}; nothing was changed)",
                path.display()
            ),
            Self::StageDirCreate { path, errno } => write!(
                f,
                "cannot create the private staging directory '{}' (error {errno}; nothing was changed)",
                path.display()
            ),
            Self::StageDirNotPrivate {
                path,
                found_mode,
                found_uid,
            } => write!(
                f,
                "private staging directory '{}' is not an owner-only 0700 directory (found mode {:o}, uid {found_uid}; nothing was changed)",
                path.display(),
                found_mode
            ),
            Self::MetadataMismatch {
                path,
                found_mode,
                found_uid,
                found_gid,
            } => write!(
                f,
                "cannot verify the staged copy's metadata at '{}' (found mode {:o}, uid {found_uid}, gid {found_gid}; nothing was changed)",
                path.display(),
                found_mode
            ),
            Self::TargetChangedShape { path } => write!(
                f,
                "cannot replace '{}': it changed shape before the commit (nothing was changed)",
                path.display()
            ),
            Self::RenameFailed { path, errno } => write!(
                f,
                "cannot replace '{}' with the staged file (the rename failed with error {errno}; the original is intact)",
                path.display()
            ),
            Self::LinkFailed { path, errno } => write!(
                f,
                "cannot publish '{}' (creating the hard link failed with error {errno}; nothing was published and no existing file was touched)",
                path.display()
            ),
            Self::DirSync { path, errno } => write!(
                f,
                "cannot make the change at '{}' durable (directory fsync failed with error {errno})",
                path.display()
            ),
            Self::BackupCreate { path, errno } => write!(
                f,
                "cannot back up the file before the rewrite (error {errno} at '{}')",
                path.display()
            ),
        }
    }
}

impl std::error::Error for FsError {}

impl FsError {
    /// The fail-closed diagnostic for this failure — every storage
    /// refusal leaves the safe state in place.
    #[must_use]
    pub fn to_diag_error(&self) -> DiagError {
        DiagError::fail_closed(self.to_string())
    }

    /// The ABI errno where this failure carries one (0 otherwise).
    #[must_use]
    fn errno_payload(&self) -> i32 {
        match self {
            Self::Inspect { errno, .. }
            | Self::ReadSource { errno, .. }
            | Self::TempCreate { errno, .. }
            | Self::TempWrite { errno, .. }
            | Self::TempChmod { errno, .. }
            | Self::TempChown { errno, .. }
            | Self::StageDirCreate { errno, .. }
            | Self::RenameFailed { errno, .. }
            | Self::LinkFailed { errno, .. }
            | Self::DirSync { errno, .. }
            | Self::BackupCreate { errno, .. } => *errno,
            Self::NonRegularTarget { .. }
            | Self::SymlinkTarget { .. }
            | Self::UnexpectedMode { .. }
            | Self::GroupClassTooWide { .. }
            | Self::SourceNotWritable { .. }
            | Self::StageDirNotPrivate { .. }
            | Self::MetadataMismatch { .. }
            | Self::TargetChangedShape { .. } => 0,
        }
    }
}

impl From<FsError> for DiagError {
    fn from(e: FsError) -> Self {
        e.to_diag_error()
    }
}

// --- tests ---

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    #[cfg(test)]
    #[repr(C)]
    struct RLimit {
        cur: u64,
        max: u64,
    }

    #[cfg(test)]
    extern "C" {
        fn getrlimit(resource: c_int, rlim: *mut RLimit) -> c_int;
        fn setrlimit(resource: c_int, rlim: *const RLimit) -> c_int;
        fn umask(mask: c_uint) -> c_uint;
    }

    /// Linux `RLIMIT_FSIZE` (same ABI number on every arch).
    #[cfg(test)]
    const RLIMIT_FSIZE: c_int = 1;

    /// `SIG_DFL` — the kernel's default-disposition sentinel word.
    #[cfg(test)]
    const SIG_DFL: usize = 0;

    /// A unique scratch directory under `/tmp/opencode` (approved
    /// external scratch space — never the repo tree, never the
    /// harness-managed `/tmp` itself).
    fn scratch(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir()
            .join("opencode")
            .join(format!("egl674-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("scratch dir");
        dir
    }

    /// Every staging artifact our primitives may leave in `dir`
    /// (temp files, stage directories) — a refusal must leave none
    /// (R1/R3). Pre-image backups are excluded: they persist on
    /// purpose until `remove_on_success` or a by-hand recovery.
    fn leftovers(dir: &Path) -> Vec<String> {
        let mut found = Vec::new();
        let entries = std::fs::read_dir(dir).expect("read dir");
        for entry in entries {
            let name = entry
                .expect("dir entry")
                .file_name()
                .to_string_lossy()
                .into_owned();
            if name.contains(".egl-tmp.") || name.contains(".egresslock-stage.") {
                found.push(name);
            }
        }
        found.sort();
        found
    }

    fn mode_of(path: &Path) -> u32 {
        std::fs::symlink_metadata(path).expect("stat").mode() & 0o7777
    }

    fn inode_of(path: &Path) -> u64 {
        std::fs::symlink_metadata(path).expect("stat").ino()
    }

    fn make_dir_mode(path: &Path, mode: u32) {
        if !path.exists() {
            std::fs::create_dir(path).expect("create dir");
        }
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).expect("chmod dir");
    }

    // -- random_suffix_12 --

    #[test]
    fn random_suffix_is_12_ascii_base36_characters() {
        let a = random_suffix_12().expect("suffix");
        let b = random_suffix_12().expect("suffix");
        assert_eq!(a.len(), 12);
        for byte in a.iter().chain(b.iter()) {
            assert!(
                byte.is_ascii_digit() || byte.is_ascii_lowercase(),
                "non-base36 byte {byte:?}"
            );
        }
        // 36^12 draws; a repeat would be a CSPRNG failure.
        assert_ne!(a, b);
    }

    // -- atomic_write (verification 1) --

    #[test]
    fn atomic_write_creates_a_missing_file_at_0600_under_a_permissive_umask() {
        let dir = scratch("aw-create");
        // SAFETY: `umask(2)` reads and returns the previous mask for
        // the calling process; 0o022 cannot mask any 0600-mode create.
        let previous = unsafe { umask(0o022) };
        let spec = AtomicWriteSpec {
            path: dir.join("pin"),
            dir_sync: true,
            mode: 0o600,
        };
        let result = atomic_write(&spec, b"pin bytes\n");
        // SAFETY: restore the ambient mask before any assertion can
        // fail the test.
        unsafe { umask(previous) };
        result.expect("atomic write");
        let wrote = dir.join("pin");
        assert_eq!(std::fs::read(&wrote).expect("read"), b"pin bytes\n");
        assert_eq!(mode_of(&wrote), 0o600);
        assert!(
            leftovers(&dir).is_empty(),
            "leftovers: {:?}",
            leftovers(&dir)
        );
    }

    #[test]
    fn atomic_write_replaces_a_regular_file_and_refuses_every_other_shape() {
        let dir = scratch("aw-shapes");
        let target = dir.join("pin");
        std::fs::write(&target, "old record\n").expect("seed target");
        let old_inode = inode_of(&target);
        let spec = AtomicWriteSpec {
            path: target.clone(),
            dir_sync: true,
            mode: 0o600,
        };
        atomic_write(&spec, b"new record\n").expect("replace regular file");
        assert_eq!(std::fs::read(&target).expect("read"), b"new record\n");
        assert_eq!(mode_of(&target), 0o600);
        assert_ne!(
            inode_of(&target),
            old_inode,
            "the replace is a rename, not a rewrite"
        );
        assert!(
            leftovers(&dir).is_empty(),
            "leftovers: {:?}",
            leftovers(&dir)
        );

        // A live symlink: refused, referent untouched.
        let referent = dir.join("referent");
        std::fs::write(&referent, "precious").expect("seed referent");
        let live = dir.join("live-symlink");
        std::os::unix::fs::symlink(&referent, &live).expect("symlink");
        let spec = AtomicWriteSpec {
            path: live.clone(),
            dir_sync: true,
            mode: 0o600,
        };
        assert_eq!(
            atomic_write(&spec, b"evil").unwrap_err(),
            FsError::SymlinkTarget { path: live.clone() }
        );
        assert_eq!(std::fs::read(&referent).expect("read"), b"precious");
        assert!(is_symlink(&live));
        assert!(
            leftovers(&dir).is_empty(),
            "leftovers: {:?}",
            leftovers(&dir)
        );

        // A dangling symlink: refused, the link itself untouched.
        let dangling = dir.join("dangling");
        std::os::unix::fs::symlink(dir.join("nowhere"), &dangling).expect("dangling symlink");
        let spec = AtomicWriteSpec {
            path: dangling.clone(),
            dir_sync: true,
            mode: 0o600,
        };
        assert_eq!(
            atomic_write(&spec, b"evil").unwrap_err(),
            FsError::SymlinkTarget {
                path: dangling.clone()
            }
        );
        assert!(is_symlink(&dangling));
        assert!(
            leftovers(&dir).is_empty(),
            "leftovers: {:?}",
            leftovers(&dir)
        );

        // A directory: refused, contents intact.
        let as_dir = dir.join("as-dir");
        std::fs::create_dir(&as_dir).expect("mkdir");
        std::fs::write(as_dir.join("keep"), "kept").expect("seed dir content");
        let spec = AtomicWriteSpec {
            path: as_dir.clone(),
            dir_sync: true,
            mode: 0o600,
        };
        assert_eq!(
            atomic_write(&spec, b"evil").unwrap_err(),
            FsError::NonRegularTarget {
                path: as_dir.clone()
            }
        );
        assert_eq!(std::fs::read(as_dir.join("keep")).expect("read"), b"kept");
        assert!(
            leftovers(&dir).is_empty(),
            "leftovers: {:?}",
            leftovers(&dir)
        );
    }

    #[test]
    fn atomic_write_refuses_a_target_swapped_between_the_precheck_and_rename() {
        let dir = scratch("aw-late-swap");
        let target = dir.join("pin");
        let spec = AtomicWriteSpec {
            path: target.clone(),
            dir_sync: true,
            mode: 0o600,
        };

        // A directory that appears after the pre-check is refused by
        // the late re-check, not handed to rename(2).
        set_atomic_target_swap(AtomicTargetSwap::Directory);
        assert_eq!(
            atomic_write(&spec, b"new record\n").unwrap_err(),
            FsError::NonRegularTarget {
                path: target.clone()
            }
        );
        assert!(target.is_dir(), "the late directory is left untouched");
        assert!(
            leftovers(&dir).is_empty(),
            "leftovers: {:?}",
            leftovers(&dir)
        );
        std::fs::remove_dir(&target).expect("remove late dir");

        // A symlink that appears after the pre-check is refused; the
        // link itself and its referent are never clobbered.
        let referent = dir.join("referent");
        std::fs::write(&referent, "precious").expect("seed referent");
        set_atomic_target_swap(AtomicTargetSwap::Symlink(referent.clone()));
        assert_eq!(
            atomic_write(&spec, b"new record\n").unwrap_err(),
            FsError::SymlinkTarget {
                path: target.clone()
            }
        );
        assert!(is_symlink(&target), "the late symlink is left untouched");
        assert_eq!(std::fs::read(&referent).expect("read"), b"precious");
        assert!(
            leftovers(&dir).is_empty(),
            "leftovers: {:?}",
            leftovers(&dir)
        );
    }

    /// The env marker that makes the self-spawned `RLIMIT_FSIZE` child
    /// run the capped body instead of re-spawning itself (EGL-688-D1).
    const RLIMIT_FSIZE_CHILD_ENV: &str = "EGL_SYS_RLIMIT_FSIZE_CHILD";

    #[test]
    fn oversized_write_fails_efbig_without_sigxfsz_death() {
        // D1: `setrlimit(RLIMIT_FSIZE)` is process-wide, so lowering
        // the cap inside the multi-threaded libtest binary would let a
        // sibling test's >4 KiB write die with `SIGXFSZ`. Run the
        // capped body alone in a self-spawned child process instead.
        if std::env::var(RLIMIT_FSIZE_CHILD_ENV).as_deref() != Ok("1") {
            let exe = std::env::current_exe().expect("current test binary");
            let output = std::process::Command::new(&exe)
                .args([
                    "--exact",
                    "fs::tests::oversized_write_fails_efbig_without_sigxfsz_death",
                    "--nocapture",
                ])
                .env(RLIMIT_FSIZE_CHILD_ENV, "1")
                .output()
                .expect("spawn the RLIMIT_FSIZE child");
            // R1: a filter that matches zero tests exits green, so the
            // libtest summary must prove the child body actually ran.
            let stdout = String::from_utf8_lossy(&output.stdout);
            let stderr = String::from_utf8_lossy(&output.stderr);
            assert!(
                output.status.success(),
                "RLIMIT_FSIZE child failed ({:?})\nstdout:\n{stdout}\nstderr:\n{stderr}",
                output.status
            );
            assert!(
                stdout.contains("1 passed"),
                "RLIMIT_FSIZE child ran no test\nstdout:\n{stdout}\nstderr:\n{stderr}"
            );
            return;
        }

        // F2 (R-EGL-688-3): the child inherits the parent test
        // binary's signal dispositions across `execve`, so a sibling
        // `fs::tests::*` test that already ran `ignore_sigxfsz()`
        // leaves `SIGXFSZ = SIG_IGN` installed here — which would mask
        // a write path that lost its own `ignore_sigxfsz()` and turn
        // the pin green in a full-suite run order. Start from the
        // kernel default so the "no `SIGXFSZ` death" leg is
        // falsifiable in every run order; the child's own `Once` is
        // still uninitialized at this point.
        //
        // Only the self-spawned child (spawned above with `--exact`,
        // so at most one test runs in this process) may reset the
        // process-wide disposition. An externally exported
        // `EGL_SYS_RLIMIT_FSIZE_CHILD=1` (F3/R2) makes the
        // multi-threaded libtest parent enter this branch; restoring
        // `SIG_DFL` there would clobber the `SIG_IGN` the parent's
        // `Once` already installed and re-open the very race this
        // ticket closes.
        //
        // SAFETY: `signal(SIGXFSZ, SIG_DFL)` restores the default
        // disposition; the argument is the sentinel constant, never a
        // handler pointer.
        if std::env::args_os().any(|arg| arg == "--exact") {
            unsafe { signal(SIGXFSZ, SIG_DFL) };
        }

        let dir = scratch("aw-efbig");
        let target = dir.join("pin");
        let mut before = RLimit { cur: 0, max: 0 };
        // SAFETY: `before` is a valid writable two-word struct; both
        // CRTs lay `struct rlimit` out as two `u64`s on 64-bit Linux.
        assert_eq!(unsafe { getrlimit(RLIMIT_FSIZE, &mut before) }, 0);
        let capped = RLimit {
            cur: 4096,
            max: before.max,
        };
        // SAFETY: lowering the soft limit to 4096 is unprivileged; the
        // saved `before` restores it below.
        assert_eq!(unsafe { setrlimit(RLIMIT_FSIZE, &capped) }, 0);
        let spec = AtomicWriteSpec {
            path: target.clone(),
            dir_sync: true,
            mode: 0o600,
        };
        let payload = vec![b'x'; 64 * 1024];
        let result = atomic_write(&spec, &payload);
        // SAFETY: restore the real limit before any assertion runs.
        assert_eq!(unsafe { setrlimit(RLIMIT_FSIZE, &before) }, 0);
        // SIGXFSZ was ignored for the write window, so the process is
        // alive and the failure is the checked EFBIG.
        assert!(
            matches!(result, Err(FsError::TempWrite { errno: EFBIG, .. })),
            "expected TempWrite(EFBIG), got {result:?}"
        );
        assert!(!target.exists(), "no partial commit");
        assert!(
            leftovers(&dir).is_empty(),
            "leftovers: {:?}",
            leftovers(&dir)
        );
    }

    // -- publish_no_clobber (verification 2) --

    #[test]
    fn publish_no_clobber_publishes_once_and_classifies_every_existing_shape() {
        let dir = scratch("pub");
        let target = dir.join("starter");
        publish_no_clobber(&target, b"starter bytes\n", 0o600, true).expect("publish");
        assert_eq!(std::fs::read(&target).expect("read"), b"starter bytes\n");
        assert_eq!(mode_of(&target), 0o600);
        assert!(
            leftovers(&dir).is_empty(),
            "leftovers: {:?}",
            leftovers(&dir)
        );

        // A second publish never overwrites the holder.
        assert_eq!(
            publish_no_clobber(&target, b"evil\n", 0o600, true).unwrap_err(),
            PublishError::AlreadyExists {
                target: target.clone(),
                kind: ExistingPathKind::RegularFile,
            }
        );
        assert_eq!(std::fs::read(&target).expect("read"), b"starter bytes\n");
        assert!(
            leftovers(&dir).is_empty(),
            "leftovers: {:?}",
            leftovers(&dir)
        );

        // A dangling symlink: classified, link and referent untouched.
        let dangling = dir.join("dangling");
        std::os::unix::fs::symlink(dir.join("nowhere"), &dangling).expect("dangling symlink");
        assert_eq!(
            publish_no_clobber(&dangling, b"evil\n", 0o600, true).unwrap_err(),
            PublishError::AlreadyExists {
                target: dangling.clone(),
                kind: ExistingPathKind::DanglingSymlink,
            }
        );
        assert!(is_symlink(&dangling));
        assert!(!dir.join("nowhere").exists());

        // A live symlink to a file: classified, referent untouched.
        let referent = dir.join("referent");
        std::fs::write(&referent, "precious").expect("seed referent");
        let live = dir.join("live");
        std::os::unix::fs::symlink(&referent, &live).expect("symlink");
        assert_eq!(
            publish_no_clobber(&live, b"evil\n", 0o600, true).unwrap_err(),
            PublishError::AlreadyExists {
                target: live.clone(),
                kind: ExistingPathKind::LiveSymlinkToFile,
            }
        );
        assert_eq!(std::fs::read(&referent).expect("read"), b"precious");

        // A directory (and a symlink to one): classified, intact.
        let as_dir = dir.join("as-dir");
        std::fs::create_dir(&as_dir).expect("mkdir");
        assert_eq!(
            publish_no_clobber(&as_dir, b"evil\n", 0o600, true).unwrap_err(),
            PublishError::AlreadyExists {
                target: as_dir.clone(),
                kind: ExistingPathKind::DirectoryOrOther,
            }
        );
        let dirlink = dir.join("dirlink");
        std::os::unix::fs::symlink(&as_dir, &dirlink).expect("dir symlink");
        assert_eq!(
            publish_no_clobber(&dirlink, b"evil\n", 0o600, true).unwrap_err(),
            PublishError::AlreadyExists {
                target: dirlink,
                kind: ExistingPathKind::DirectoryOrOther,
            }
        );
        assert!(
            leftovers(&dir).is_empty(),
            "leftovers: {:?}",
            leftovers(&dir)
        );
    }

    #[test]
    fn publish_for_account_aborts_before_link_when_the_temp_chown_fails() {
        // F14: the account-owned temp is chowned before `link(2)`; a
        // failed `fchown` aborts with the target still absent (never
        // a `root:root` publication). The euid seam simulates root so
        // the root-for-account branch runs in this unprivileged test
        // process.
        if effective_uid() == 0 {
            // Real root can chown; the root-gated success path needs
            // the root venue.
            return;
        }
        let dir = scratch("pub-owner");
        let target = dir.join("main.conf");
        let err = publish_no_clobber_impl(
            &target,
            b"starter\n",
            0o600,
            true,
            Some((12_345, 12_345)),
            0,
        )
        .unwrap_err();
        assert!(
            matches!(err, PublishError::Staging(FsError::TempChown { .. })),
            "expected TempChown, got {err:?}"
        );
        assert!(!target.exists(), "target must stay absent");
        assert!(
            leftovers(&dir).is_empty(),
            "the armed temp guard unlinks: {:?}",
            leftovers(&dir)
        );
    }

    // -- commit_staged_allowlist + HardLinkBackup (verification 3) --

    #[test]
    fn commit_staged_allowlist_strict0600_gates_and_rewrites_via_a_private_stage_dir() {
        let dir = scratch("allow-strict");
        let src = dir.join("allowlist");

        // A 0644 source is refused before any staging exists.
        std::fs::write(&src, "a\n").expect("seed");
        std::fs::set_permissions(&src, std::fs::Permissions::from_mode(0o644)).expect("chmod");
        assert_eq!(
            commit_staged_allowlist(&src, AllowlistRewritePolicy::Strict0600, |_| {
                Ok::<_, &'static str>(b"never\n".to_vec())
            })
            .unwrap_err()
            .error,
            StagedAllowlistError::Fs(FsError::UnexpectedMode {
                path: src.clone(),
                actual: 0o644,
            })
        );
        assert_eq!(std::fs::read(&src).expect("read"), b"a\n");
        assert!(
            leftovers(&dir).is_empty(),
            "leftovers: {:?}",
            leftovers(&dir)
        );

        // A symlink source is refused the same way.
        let referent = dir.join("referent");
        std::fs::write(&referent, "precious").expect("seed referent");
        let link = dir.join("link");
        std::os::unix::fs::symlink(&referent, &link).expect("symlink");
        assert_eq!(
            commit_staged_allowlist(&link, AllowlistRewritePolicy::Strict0600, |_| {
                Ok::<_, &'static str>(b"never\n".to_vec())
            })
            .unwrap_err()
            .error,
            StagedAllowlistError::Fs(FsError::SymlinkTarget { path: link })
        );
        assert_eq!(std::fs::read(&referent).expect("read"), b"precious");
        assert!(
            leftovers(&dir).is_empty(),
            "leftovers: {:?}",
            leftovers(&dir)
        );

        // A regular 0600 source rewrites through the private stage.
        std::fs::write(&src, "alpha\n").expect("seed");
        std::fs::set_permissions(&src, std::fs::Permissions::from_mode(0o600)).expect("chmod");
        let before_inode = inode_of(&src);
        let outcome =
            commit_staged_allowlist(&src, AllowlistRewritePolicy::Strict0600, |snapshot| {
                let mut out = snapshot.to_vec();
                out.extend_from_slice(b"bravo\n");
                Ok::<_, &'static str>(out)
            })
            .expect("commit");
        assert!(outcome.cleanup_warning.is_none());
        assert_eq!(std::fs::read(&src).expect("read"), b"alpha\nbravo\n");
        assert_eq!(mode_of(&src), 0o600);
        assert_ne!(inode_of(&src), before_inode);
        let meta = std::fs::symlink_metadata(&src).expect("stat");
        assert_eq!(meta.uid(), effective_uid(), "uid preserved");
        assert_eq!(meta.gid(), crate::process::effective_gid(), "gid preserved");
        assert!(
            leftovers(&dir).is_empty(),
            "leftovers: {:?}",
            leftovers(&dir)
        );
    }

    #[test]
    fn commit_staged_allowlist_refuses_a_stage_dir_swapped_to_a_wider_mode() {
        let dir = scratch("allow-stage-swap");
        let src = dir.join("allowlist");
        std::fs::write(&src, "alpha\n").expect("seed");
        std::fs::set_permissions(&src, std::fs::Permissions::from_mode(0o600)).expect("chmod 0600");

        // The path is replaced after the descriptor `fchmod` with a
        // 0750 directory: the `(mode, uid)` verification refuses it.
        set_stage_dir_swap_mode(0o750);
        let failure = commit_staged_allowlist(&src, AllowlistRewritePolicy::Strict0600, |_| {
            Ok::<_, &'static str>(b"never\n".to_vec())
        })
        .unwrap_err();
        match failure.error {
            StagedAllowlistError::Fs(FsError::StageDirNotPrivate {
                path,
                found_mode,
                found_uid,
            }) => {
                assert!(
                    path.to_string_lossy().contains(".egresslock-stage."),
                    "the swapped stage is named: {path:?}"
                );
                assert_eq!(found_mode, 0o750);
                assert_eq!(found_uid, effective_uid());
            }
            other => panic!("expected StageDirNotPrivate, got {other:?}"),
        }
        assert_eq!(std::fs::read(&src).expect("read"), b"alpha\n");
        assert!(
            leftovers(&dir).is_empty(),
            "leftovers: {:?}",
            leftovers(&dir)
        );
    }

    #[test]
    fn commit_staged_allowlist_preserves_exact_regular_metadata() {
        let dir = scratch("allow-preserve");
        let src = dir.join("allowlist");
        std::fs::write(&src, "keep\ndrop\n").expect("seed");
        // 0644 is one of EGL-402-D2's example modes: the group class
        // equals the other class, so the exact mode may be preserved.
        std::fs::set_permissions(&src, std::fs::Permissions::from_mode(0o644))
            .expect("chmod to 0644");
        let outcome = commit_staged_allowlist(
            &src,
            AllowlistRewritePolicy::PreserveRegularMetadata,
            |snapshot| {
                let kept: Vec<u8> = snapshot
                    .split(|&b| b == b'\n')
                    .filter(|line| !line.is_empty() && *line != b"drop".as_slice())
                    .flat_map(|line| [line, b"\n"].concat())
                    .collect();
                Ok::<_, &'static str>(kept)
            },
        )
        .expect("commit");
        assert!(outcome.cleanup_warning.is_none());
        assert_eq!(std::fs::read(&src).expect("read"), b"keep\n");
        assert_eq!(mode_of(&src), 0o644, "the exact numeric mode is preserved");

        // 0400 is a second EGL-402 example: an owned read-only source
        // is still replaceable by the same-directory rename.
        std::fs::set_permissions(&src, std::fs::Permissions::from_mode(0o400)).expect("chmod");
        commit_staged_allowlist(
            &src,
            AllowlistRewritePolicy::PreserveRegularMetadata,
            |snapshot| Ok::<_, &'static str>(snapshot.to_vec()),
        )
        .expect("commit");
        assert_eq!(mode_of(&src), 0o400);
        assert!(
            leftovers(&dir).is_empty(),
            "leftovers: {:?}",
            leftovers(&dir)
        );
    }

    // EGL-702 F2: the black-box harness cannot inject these failures
    // into a static ELF (no PATH shim reaches the in-process syscalls),
    // so these unit tests are the named pins the harness skip text
    // points at.

    fn seed_0644(dir: &Path, name: &str, bytes: &[u8]) -> PathBuf {
        let src = dir.join(name);
        std::fs::write(&src, bytes).expect("seed");
        std::fs::set_permissions(&src, std::fs::Permissions::from_mode(0o644))
            .expect("chmod to 0644");
        src
    }

    #[test]
    fn commit_staged_allowlist_names_a_stat_failure_and_writes_nothing() {
        let dir = scratch("allow-inspect-fail");
        let src = seed_0644(&dir, "allowlist", b"keep\n");
        let before = std::fs::read(&src).expect("read");
        set_inspect_fails(true);
        let error = commit_staged_allowlist(
            &src,
            AllowlistRewritePolicy::PreserveRegularMetadata,
            |snapshot| Ok::<_, &'static str>(snapshot.to_vec()),
        )
        .unwrap_err()
        .error;
        set_inspect_fails(false);
        assert!(matches!(
            error,
            StagedAllowlistError::Fs(FsError::Inspect { .. })
        ));
        assert_eq!(std::fs::read(&src).expect("read"), before);
        assert!(
            leftovers(&dir).is_empty(),
            "leftovers: {:?}",
            leftovers(&dir)
        );
    }

    #[test]
    fn commit_staged_allowlist_names_a_source_read_failure_and_leaves_the_source_untouched() {
        let dir = scratch("allow-read-fail");
        let src = seed_0644(&dir, "allowlist", b"keep\n");
        let before = std::fs::read(&src).expect("read");
        set_read_source_fails(true);
        let error = commit_staged_allowlist(
            &src,
            AllowlistRewritePolicy::PreserveRegularMetadata,
            |snapshot| Ok::<_, &'static str>(snapshot.to_vec()),
        )
        .unwrap_err()
        .error;
        set_read_source_fails(false);
        assert!(matches!(
            error,
            StagedAllowlistError::Fs(FsError::ReadSource { .. })
        ));
        assert_eq!(std::fs::read(&src).expect("read"), before);
        assert!(
            leftovers(&dir).is_empty(),
            "leftovers: {:?}",
            leftovers(&dir)
        );
    }

    #[test]
    fn commit_staged_allowlist_names_a_temp_create_failure() {
        let dir = scratch("allow-tempcreate-fail");
        let src = seed_0644(&dir, "allowlist", b"keep\n");
        let before = std::fs::read(&src).expect("read");
        set_temp_create_fails(true);
        let error = commit_staged_allowlist(
            &src,
            AllowlistRewritePolicy::PreserveRegularMetadata,
            |snapshot| Ok::<_, &'static str>(snapshot.to_vec()),
        )
        .unwrap_err()
        .error;
        set_temp_create_fails(false);
        assert!(matches!(
            error,
            StagedAllowlistError::Fs(FsError::TempCreate { .. })
        ));
        assert_eq!(std::fs::read(&src).expect("read"), before);
        assert!(
            leftovers(&dir).is_empty(),
            "leftovers: {:?}",
            leftovers(&dir)
        );
    }

    #[test]
    fn commit_staged_allowlist_names_a_temp_chmod_failure() {
        let dir = scratch("allow-tempchmod-fail");
        let src = seed_0644(&dir, "allowlist", b"keep\n");
        let before = std::fs::read(&src).expect("read");
        set_temp_chmod_fails(true);
        let error = commit_staged_allowlist(
            &src,
            AllowlistRewritePolicy::PreserveRegularMetadata,
            |snapshot| Ok::<_, &'static str>(snapshot.to_vec()),
        )
        .unwrap_err()
        .error;
        set_temp_chmod_fails(false);
        assert!(matches!(
            error,
            StagedAllowlistError::Fs(FsError::TempChmod { .. })
        ));
        assert_eq!(std::fs::read(&src).expect("read"), before);
        assert!(
            leftovers(&dir).is_empty(),
            "leftovers: {:?}",
            leftovers(&dir)
        );
    }

    #[test]
    fn hard_link_backup_names_a_create_failure() {
        let dir = scratch("backup-create-fail");
        let src = seed_0644(&dir, "allowlist", b"keep\n");
        set_backup_create_fails(true);
        let error = HardLinkBackup::freeze_next_to(&src).unwrap_err();
        set_backup_create_fails(false);
        assert!(matches!(error, FsError::BackupCreate { .. }));
        let backups: Vec<String> = std::fs::read_dir(&dir)
            .expect("read dir")
            .filter_map(Result::ok)
            .map(|entry| entry.file_name().to_string_lossy().into_owned())
            .filter(|name| name.contains(".egresslock-disallow-backup."))
            .collect();
        assert!(backups.is_empty(), "no backup may be left: {backups:?}");
        assert_eq!(std::fs::read(&src).expect("read"), b"keep\n");
    }

    #[test]
    fn commit_staged_allowlist_refuses_a_group_class_wider_than_the_other_class() {
        let dir = scratch("allow-groupclass");
        let src = dir.join("allowlist");
        // Every mode the frozen engine refuses at `egresslock:10312`
        // (the group class differs from the other class), including
        // the reviewer's F1 pin set and the group-narrower mirror
        // case — the frozen gate is `!=`, not "wider only".
        for mode in [0o640, 0o660, 0o664, 0o750, 0o406] {
            std::fs::write(&src, format!("alpha {mode:o}\n")).expect("seed");
            std::fs::set_permissions(&src, std::fs::Permissions::from_mode(mode)).expect("chmod");
            let before_bytes = std::fs::read(&src).expect("read");
            let before_inode = inode_of(&src);
            let error = commit_staged_allowlist(
                &src,
                AllowlistRewritePolicy::PreserveRegularMetadata,
                |snapshot| Ok::<_, &'static str>(snapshot.to_vec()),
            )
            .unwrap_err()
            .error;
            assert_eq!(
                error,
                StagedAllowlistError::Fs(FsError::GroupClassTooWide {
                    path: src.clone(),
                    actual: mode,
                }),
                "mode {mode:o} must be refused"
            );
            // Refused before staging: bytes, mode and inode intact.
            assert_eq!(std::fs::read(&src).expect("read"), before_bytes);
            assert_eq!(mode_of(&src), mode);
            assert_eq!(inode_of(&src), before_inode);
            assert!(
                leftovers(&dir).is_empty(),
                "leftovers: {:?}",
                leftovers(&dir)
            );
        }

        // The refusal Display carries the EGL-402-D2 hazard text and
        // the `chmod 600 -- <src>` fix line.
        let text = FsError::GroupClassTooWide {
            path: src.clone(),
            actual: 0o640,
        }
        .to_string();
        assert!(text.contains("group permissions are no wider"));
        assert!(text.contains("default ACL"));
        assert!(text.contains("Nothing was changed."));
        assert!(text.contains("chmod 600 -- "));
        assert!(text.contains(src.to_string_lossy().as_ref()));
    }

    /// Every `.egresslock-disallow-backup.*` sibling in `dir`
    /// (EGL-715: the pre-image artifact is excluded from `leftovers`
    /// because success-path tests hand-clean it).
    fn backups_in(dir: &Path) -> Vec<String> {
        std::fs::read_dir(dir)
            .expect("read dir")
            .filter_map(Result::ok)
            .map(|entry| entry.file_name().to_string_lossy().into_owned())
            .filter(|name| name.contains(".egresslock-disallow-backup."))
            .collect()
    }

    #[test]
    fn allowlist_source_writable_ok_matches_the_frozen_per_policy_gate() {
        use AllowlistRewritePolicy::{PreserveRegularMetadata, Strict0600};

        // Strict0600 (`allow`, `egresslock:10120`): only `-w` counts —
        // ownership does not make a read-only source rewritable.
        assert!(allowlist_source_writable_ok(Strict0600, true, 1000, 1000));
        assert!(!allowlist_source_writable_ok(Strict0600, false, 1000, 1000));
        assert!(allowlist_source_writable_ok(Strict0600, true, 12_345, 1000));
        assert!(!allowlist_source_writable_ok(
            Strict0600, false, 12_345, 1000
        ));

        // PreserveRegularMetadata (`disallow`, `egresslock:10323`):
        // `writable || src_uid == euid` — an owned read-only source
        // (0400/0444) is replaceable by the same-directory rename; a
        // foreign read-only source is not.
        for (writable, src_uid, euid, want) in [
            (true, 1000, 1000, true),
            (true, 12_345, 1000, true),
            (false, 1000, 1000, true),
            (false, 12_345, 1000, false),
        ] {
            assert_eq!(
                allowlist_source_writable_ok(PreserveRegularMetadata, writable, src_uid, euid),
                want,
                "writable={writable} src_uid={src_uid} euid={euid}"
            );
        }
    }

    #[test]
    fn source_not_writable_display_matches_the_frozen_wording() {
        let path = PathBuf::from("/conf/main-allowlist");
        let error = FsError::SourceNotWritable { path: path.clone() };
        assert_eq!(
            error.to_string(),
            "cannot write /conf/main-allowlist (the allowlist is not writable by this account)"
        );
        assert_eq!(error.errno_payload(), 0);
        assert!(error
            .to_diag_error()
            .to_string()
            .contains("cannot write /conf/main-allowlist"));
    }

    #[test]
    fn commit_staged_allowlist_strict0600_reports_owned_0400_as_unexpected_mode() {
        // EGL-715 D1 precedence: the Strict0600 mode gate runs before
        // the writable gate, so an owned 0400 source keeps the frozen
        // `UnexpectedMode` refusal (not `SourceNotWritable`).
        let dir = scratch("allow-strict-0400");
        let src = dir.join("allowlist");
        std::fs::write(&src, "alpha\n").expect("seed");
        std::fs::set_permissions(&src, std::fs::Permissions::from_mode(0o400))
            .expect("chmod to 0400");
        let before_inode = inode_of(&src);
        assert_eq!(
            commit_staged_allowlist(&src, AllowlistRewritePolicy::Strict0600, |_| {
                Ok::<_, &'static str>(b"never\n".to_vec())
            })
            .unwrap_err()
            .error,
            StagedAllowlistError::Fs(FsError::UnexpectedMode {
                path: src.clone(),
                actual: 0o400,
            })
        );
        assert_eq!(std::fs::read(&src).expect("read"), b"alpha\n");
        assert_eq!(inode_of(&src), before_inode);
        assert!(backups_in(&dir).is_empty(), "no backup on a mode refusal");
        assert!(
            leftovers(&dir).is_empty(),
            "leftovers: {:?}",
            leftovers(&dir)
        );
    }

    #[test]
    fn commit_staged_allowlist_preserve_metadata_replaces_owned_0444() {
        // EGL-715 D1: `PreserveRegularMetadata` accepts an owned
        // read-only source (`writable || src_uid == euid`) — the
        // same-directory rename still replaces it, keeping 0444.
        let dir = scratch("allow-preserve-0444");
        let src = dir.join("allowlist");
        std::fs::write(&src, "keep\n").expect("seed");
        std::fs::set_permissions(&src, std::fs::Permissions::from_mode(0o444))
            .expect("chmod to 0444");
        let before_inode = inode_of(&src);
        commit_staged_allowlist(
            &src,
            AllowlistRewritePolicy::PreserveRegularMetadata,
            |snapshot| Ok::<_, &'static str>(snapshot.to_vec()),
        )
        .expect("an owned read-only source is replaceable");
        assert_eq!(std::fs::read(&src).expect("read"), b"keep\n");
        assert_eq!(mode_of(&src), 0o444);
        assert_ne!(inode_of(&src), before_inode);
        assert!(
            leftovers(&dir).is_empty(),
            "leftovers: {:?}",
            leftovers(&dir)
        );
    }

    #[test]
    fn commit_staged_allowlist_with_backup_refuses_foreign_unwritable_before_staging() {
        // EGL-715 D1/D2: the writable-source gate runs before the
        // stage directory and before the pre-image freeze, so the
        // foreign-unwritable refusal is the named `SourceNotWritable`
        // (not a `BackupCreate` EPERM under fs.protected_hardlinks=1)
        // and leaves zero stage/backup files.
        let dir = scratch("allow-backup-foreign");
        let src = seed_0644(&dir, "allowlist", b"keep\n");
        let before = std::fs::read(&src).expect("read");
        let _clear = ClearInjectedFailures;
        set_source_not_writable(true);
        set_source_uid_override(Some(12_345));
        // A failing backup seam must never be reached: the gate is
        // ahead of the freeze.
        set_backup_create_fails(true);
        let failure = commit_staged_allowlist_with_backup(
            &src,
            AllowlistRewritePolicy::PreserveRegularMetadata,
            |snapshot| Ok::<_, &'static str>(snapshot.to_vec()),
        )
        .unwrap_err();
        assert_eq!(
            failure.error,
            StagedAllowlistError::Fs(FsError::SourceNotWritable { path: src.clone() })
        );
        assert!(failure.backup_path.is_none());
        assert!(failure.cleanup_warning.is_none());
        assert_eq!(std::fs::read(&src).expect("read"), before);
        assert!(backups_in(&dir).is_empty(), "no backup on the source gate");
        assert!(
            leftovers(&dir).is_empty(),
            "leftovers: {:?}",
            leftovers(&dir)
        );
    }

    #[test]
    fn commit_staged_allowlist_with_backup_leaves_zero_backups_on_refusals() {
        let dir = scratch("allow-backup-refusals");
        let _clear = ClearInjectedFailures;

        // A pre-staging symlink refusal: no stage, no backup.
        let referent = dir.join("referent");
        std::fs::write(&referent, "precious").expect("seed referent");
        let link = dir.join("link");
        std::os::unix::fs::symlink(&referent, &link).expect("symlink");
        let failure = commit_staged_allowlist_with_backup(
            &link,
            AllowlistRewritePolicy::PreserveRegularMetadata,
            |snapshot| Ok::<_, &'static str>(snapshot.to_vec()),
        )
        .unwrap_err();
        assert_eq!(
            failure.error,
            StagedAllowlistError::Fs(FsError::SymlinkTarget { path: link.clone() })
        );
        assert!(failure.backup_path.is_none());
        assert_eq!(std::fs::read(&referent).expect("read"), b"precious");
        assert!(
            backups_in(&dir).is_empty(),
            "no backup on a symlink refusal"
        );

        // A pre-staging group-class refusal: no stage, no backup.
        let group = dir.join("group");
        std::fs::write(&group, "alpha\n").expect("seed");
        std::fs::set_permissions(&group, std::fs::Permissions::from_mode(0o640))
            .expect("chmod to 0640");
        let failure = commit_staged_allowlist_with_backup(
            &group,
            AllowlistRewritePolicy::PreserveRegularMetadata,
            |snapshot| Ok::<_, &'static str>(snapshot.to_vec()),
        )
        .unwrap_err();
        assert_eq!(
            failure.error,
            StagedAllowlistError::Fs(FsError::GroupClassTooWide {
                path: group.clone(),
                actual: 0o640,
            })
        );
        assert!(failure.backup_path.is_none());

        // A staging refusal (temp create): no backup, and the stage
        // is cleaned up.
        let staging = seed_0644(&dir, "staging", b"keep\n");
        set_temp_create_fails(true);
        let failure = commit_staged_allowlist_with_backup(
            &staging,
            AllowlistRewritePolicy::PreserveRegularMetadata,
            |snapshot| Ok::<_, &'static str>(snapshot.to_vec()),
        )
        .unwrap_err();
        set_temp_create_fails(false);
        assert!(matches!(
            failure.error,
            StagedAllowlistError::Fs(FsError::TempCreate { .. })
        ));
        assert!(failure.backup_path.is_none());
        assert_eq!(std::fs::read(&staging).expect("read"), b"keep\n");

        assert!(backups_in(&dir).is_empty(), "no backup on any refusal");
        assert!(
            leftovers(&dir).is_empty(),
            "leftovers: {:?}",
            leftovers(&dir)
        );
    }

    #[test]
    fn commit_staged_allowlist_with_backup_unlinks_the_backup_on_a_late_shape_refusal() {
        // EGL-715 D2: a late symlink refusal happens after the backup
        // freeze; the just-frozen backup is unlinked again and the
        // failure names no backup.
        let dir = scratch("allow-backup-late-shape");
        let src = seed_0644(&dir, "allowlist", b"alpha\n");
        let referent = dir.join("referent");
        std::fs::write(&referent, "precious").expect("seed referent");
        let failure = commit_staged_allowlist_with_backup(
            &src,
            AllowlistRewritePolicy::PreserveRegularMetadata,
            |snapshot| {
                let mut out = snapshot.to_vec();
                out.extend_from_slice(b"bravo\n");
                std::fs::remove_file(&src).expect("remove the source in the transform");
                std::os::unix::fs::symlink(&referent, &src).expect("late symlink");
                Ok::<_, &'static str>(out)
            },
        )
        .unwrap_err();
        assert_eq!(
            failure.error,
            StagedAllowlistError::Fs(FsError::TargetChangedShape { path: src.clone() })
        );
        assert!(failure.backup_path.is_none());
        assert!(is_symlink(&src), "the late symlink is never replaced");
        assert_eq!(std::fs::read(&referent).expect("read"), b"precious");
        assert!(
            backups_in(&dir).is_empty(),
            "the late-shape refusal unlinks its backup"
        );
        assert!(
            leftovers(&dir).is_empty(),
            "leftovers: {:?}",
            leftovers(&dir)
        );
    }

    #[test]
    fn commit_staged_allowlist_with_backup_retains_the_preimage_on_a_rename_failure() {
        let dir = scratch("allow-backup-rename");
        let src = seed_0644(&dir, "allowlist", b"keep\ndrop\n");
        let pre_inode = inode_of(&src);
        let _clear = ClearInjectedFailures;
        set_rename_fails(true);
        let failure = commit_staged_allowlist_with_backup(
            &src,
            AllowlistRewritePolicy::PreserveRegularMetadata,
            |snapshot| {
                let kept: Vec<u8> = snapshot
                    .split(|&b| b == b'\n')
                    .filter(|line| !line.is_empty() && *line != b"drop".as_slice())
                    .flat_map(|line| [line, b"\n"].concat())
                    .collect();
                Ok::<_, &'static str>(kept)
            },
        )
        .unwrap_err();
        assert!(matches!(
            failure.error,
            StagedAllowlistError::Fs(FsError::RenameFailed { .. })
        ));
        let backup_path = failure
            .backup_path
            .expect("rename failure retains the backup");
        assert!(backup_path
            .to_string_lossy()
            .contains(".egresslock-disallow-backup."));
        assert_eq!(
            std::fs::read(&backup_path).expect("read backup"),
            b"keep\ndrop\n"
        );
        assert_eq!(
            inode_of(&backup_path),
            pre_inode,
            "the exact pre-image inode"
        );
        assert_eq!(
            std::fs::read(&src).expect("read"),
            b"keep\ndrop\n",
            "the failed rename left the source untouched"
        );
        assert!(failure.cleanup_warning.is_none(), "the stage was removed");
        assert!(
            leftovers(&dir).is_empty(),
            "leftovers: {:?}",
            leftovers(&dir)
        );
        assert_eq!(backups_in(&dir).len(), 1);
        std::fs::remove_file(&backup_path).expect("hand-clean backup");
        assert!(backups_in(&dir).is_empty());
    }

    #[test]
    fn commit_staged_allowlist_with_backup_retains_the_preimage_on_a_dirsync_failure() {
        let dir = scratch("allow-backup-dirsync");
        let src = seed_0644(&dir, "allowlist", b"keep\ndrop\n");
        let pre_inode = inode_of(&src);
        let _clear = ClearInjectedFailures;
        set_dirsync_fails(true);
        let failure = commit_staged_allowlist_with_backup(
            &src,
            AllowlistRewritePolicy::PreserveRegularMetadata,
            |snapshot| {
                let kept: Vec<u8> = snapshot
                    .split(|&b| b == b'\n')
                    .filter(|line| !line.is_empty() && *line != b"drop".as_slice())
                    .flat_map(|line| [line, b"\n"].concat())
                    .collect();
                Ok::<_, &'static str>(kept)
            },
        )
        .unwrap_err();
        assert!(matches!(
            failure.error,
            StagedAllowlistError::Fs(FsError::DirSync { .. })
        ));
        let backup_path = failure
            .backup_path
            .expect("directory-fsync failure retains the backup");
        assert_eq!(
            std::fs::read(&backup_path).expect("read backup"),
            b"keep\ndrop\n"
        );
        assert_eq!(
            inode_of(&backup_path),
            pre_inode,
            "the exact pre-image inode"
        );
        assert_eq!(
            std::fs::read(&src).expect("read"),
            b"keep\n",
            "the rename landed before the directory fsync failed"
        );
        assert_eq!(mode_of(&src), 0o644);
        assert!(failure.cleanup_warning.is_none(), "the stage was removed");
        assert!(
            leftovers(&dir).is_empty(),
            "leftovers: {:?}",
            leftovers(&dir)
        );
        assert_eq!(backups_in(&dir).len(), 1);
        std::fs::remove_file(&backup_path).expect("hand-clean backup");
        assert!(backups_in(&dir).is_empty());
    }

    #[test]
    fn commit_staged_allowlist_with_backup_returns_the_frozen_preimage_on_success() {
        let dir = scratch("allow-backup-success");
        let src = seed_0644(&dir, "allowlist", b"keep\ndrop\n");
        let pre_inode = inode_of(&src);
        let (outcome, backup) = commit_staged_allowlist_with_backup(
            &src,
            AllowlistRewritePolicy::PreserveRegularMetadata,
            |snapshot| {
                let kept: Vec<u8> = snapshot
                    .split(|&b| b == b'\n')
                    .filter(|line| !line.is_empty() && *line != b"drop".as_slice())
                    .flat_map(|line| [line, b"\n"].concat())
                    .collect();
                Ok::<_, &'static str>(kept)
            },
        )
        .expect("commit");
        assert!(outcome.cleanup_warning.is_none());
        assert_eq!(std::fs::read(&src).expect("read"), b"keep\n");
        assert_eq!(mode_of(&src), 0o644);
        assert_eq!(inode_of(backup.path()), pre_inode);
        assert_eq!(std::fs::read(backup.path()).expect("read"), b"keep\ndrop\n");
        assert_eq!(backups_in(&dir).len(), 1);
        backup.remove_on_success();
        assert!(backups_in(&dir).is_empty());
        assert!(
            leftovers(&dir).is_empty(),
            "leftovers: {:?}",
            leftovers(&dir)
        );
    }

    #[test]
    fn fs_error_link_failed_names_the_link_mechanism_not_a_rename() {
        // F2 (R-EGL-674-2): a `link(2)` failure must not be reported
        // as a rename failure. The variant itself is the regression
        // pin — `publish_no_clobber`'s non-`EEXIST`, non-fallback arm
        // is typed `FsError::LinkFailed` (compile-checked; no venue
        // filesystem refuses `link(2)` outside the fallback errno set
        // after staging succeeded, so no natural-errno test applies).
        let link_error = FsError::LinkFailed {
            path: PathBuf::from("/conf/egresslock.conf"),
            errno: 5,
        };
        let text = link_error.to_string();
        assert!(text.contains("hard link failed"), "text: {text}");
        assert!(!text.contains("rename"), "text: {text}");
        assert_eq!(link_error.errno_payload(), 5);
        // And it never reads as the rename variant's text.
        let rename_error = FsError::RenameFailed {
            path: PathBuf::from("/conf/egresslock.conf"),
            errno: 5,
        };
        assert_ne!(link_error.to_string(), rename_error.to_string());
    }

    #[test]
    fn commit_staged_allowlist_transform_failure_leaves_the_source_untouched() {
        let dir = scratch("allow-transform");
        let src = dir.join("allowlist");
        std::fs::write(&src, "alpha\n").expect("seed");
        std::fs::set_permissions(&src, std::fs::Permissions::from_mode(0o600)).expect("chmod");
        let before_inode = inode_of(&src);
        assert_eq!(
            commit_staged_allowlist(&src, AllowlistRewritePolicy::Strict0600, |_| {
                Err::<Vec<u8>, _>("transform exploded")
            })
            .unwrap_err()
            .error,
            StagedAllowlistError::Transform("transform exploded")
        );
        assert_eq!(std::fs::read(&src).expect("read"), b"alpha\n");
        assert_eq!(inode_of(&src), before_inode);
        assert!(
            leftovers(&dir).is_empty(),
            "leftovers: {:?}",
            leftovers(&dir)
        );
    }

    #[test]
    fn commit_staged_allowlist_refuses_a_source_swapped_to_a_symlink_before_the_rename() {
        let dir = scratch("allow-late-source");
        let src = dir.join("allowlist");
        std::fs::write(&src, "alpha\n").expect("seed");
        std::fs::set_permissions(&src, std::fs::Permissions::from_mode(0o600)).expect("chmod");
        let referent = dir.join("referent");
        std::fs::write(&referent, "precious").expect("seed referent");

        // The transform is the window between the source gates and the
        // pre-rename re-check: swap the source to a symlink there.
        let result =
            commit_staged_allowlist(&src, AllowlistRewritePolicy::Strict0600, |snapshot| {
                let mut out = snapshot.to_vec();
                out.extend_from_slice(b"bravo\n");
                std::fs::remove_file(&src).expect("remove the source in the transform");
                std::os::unix::fs::symlink(&referent, &src).expect("late symlink");
                Ok::<_, &'static str>(out)
            });
        assert_eq!(
            result.unwrap_err().error,
            StagedAllowlistError::Fs(FsError::TargetChangedShape { path: src.clone() })
        );
        assert!(is_symlink(&src), "the late symlink is never replaced");
        assert_eq!(std::fs::read(&referent).expect("read"), b"precious");
        assert!(
            leftovers(&dir).is_empty(),
            "leftovers: {:?}",
            leftovers(&dir)
        );
    }

    /// Clear both injected-failure flags even when an assertion
    /// panics, so a `--test-threads=1` run cannot leak a flag into the
    /// next test on the same thread.
    struct ClearInjectedFailures;

    impl Drop for ClearInjectedFailures {
        fn drop(&mut self) {
            STAGE_CLEANUP_FAILS.with(|flag| flag.set(false));
            RENAME_FAILS.with(|flag| flag.set(false));
            DIRSYNC_FAILS.with(|flag| flag.set(false));
            TEMP_WRITE_FAILS.with(|flag| flag.set(false));
            set_dirsync_fail_for_path(None, 0, 0);
            set_source_not_writable(false);
            set_source_uid_override(None);
        }
    }

    #[test]
    fn commit_staged_allowlist_reports_a_stage_cleanup_failure_as_a_warning() {
        let dir = scratch("allow-cleanup");
        let src = dir.join("allowlist");
        std::fs::write(&src, "alpha\n").expect("seed");
        std::fs::set_permissions(&src, std::fs::Permissions::from_mode(0o600)).expect("chmod");
        let _clear = ClearInjectedFailures;
        STAGE_CLEANUP_FAILS.with(|flag| flag.set(true));
        let outcome =
            commit_staged_allowlist(&src, AllowlistRewritePolicy::Strict0600, |snapshot| {
                Ok::<_, &'static str>(snapshot.to_vec())
            });
        // The rename is the commit: it happened, and the cleanup
        // failure is the non-fatal EGL-402-D4 warning.
        let outcome = outcome.expect("committed");
        let warning = outcome.cleanup_warning.expect("warning");
        assert_eq!(warning.state, StageCleanupState::Replaced);
        assert_eq!(
            warning.to_string(),
            format!(
                "the allowlist was replaced, but the private staging directory '{}' could not be removed (it may hold staged copies of the allowlist; deleting it does not change the live allowlist; delete it by hand)",
                warning.path.display()
            )
        );
        assert!(warning
            .path
            .to_string_lossy()
            .contains(".egresslock-stage."));
        assert_eq!(std::fs::read(&src).expect("read"), b"alpha\n");
        // Hand-clean the simulated-failure leftover.
        std::fs::remove_dir_all(&warning.path).expect("hand-clean stage dir");
        assert!(
            leftovers(&dir).is_empty(),
            "leftovers: {:?}",
            leftovers(&dir)
        );
    }

    #[test]
    fn stage_cleanup_warning_wording_pins_each_state() {
        let path = PathBuf::from("/conf/main-allowlist.egresslock-stage.abc");
        let render = |state| {
            StageCleanupWarning {
                path: path.clone(),
                state,
            }
            .to_string()
        };
        assert_eq!(
            render(StageCleanupState::Unchanged),
            "the allowlist was not changed, but the private staging directory '/conf/main-allowlist.egresslock-stage.abc' could not be removed (it may hold staged copies of the allowlist; deleting it does not change the live allowlist; delete it by hand)"
        );
        assert_eq!(
            render(StageCleanupState::Replaced),
            "the allowlist was replaced, but the private staging directory '/conf/main-allowlist.egresslock-stage.abc' could not be removed (it may hold staged copies of the allowlist; deleting it does not change the live allowlist; delete it by hand)"
        );
        assert_eq!(
            render(StageCleanupState::Disallowed),
            "the private staging directory '/conf/main-allowlist.egresslock-stage.abc' could not be removed (it may hold staged copies of the allowlist; deleting it does not change the live allowlist; delete it by hand once no egresslock command is running); inspect the allowlist before retrying"
        );
        assert_eq!(
            render(StageCleanupState::Ambiguous),
            "the private staging directory '/conf/main-allowlist.egresslock-stage.abc' could not be removed; the source may or may not have been replaced — inspect it before retrying (it may hold staged copies of the allowlist; deleting it does not change the live allowlist; delete it by hand)"
        );
    }

    #[test]
    fn commit_staged_allowlist_reports_a_cleanup_failure_on_a_pre_commit_refusal() {
        let dir = scratch("allow-cleanup-refusal");
        let src = dir.join("allowlist");
        std::fs::write(&src, "alpha\n").expect("seed");
        std::fs::set_permissions(&src, std::fs::Permissions::from_mode(0o600)).expect("chmod");
        let _clear = ClearInjectedFailures;
        STAGE_CLEANUP_FAILS.with(|flag| flag.set(true));
        let failure = commit_staged_allowlist(&src, AllowlistRewritePolicy::Strict0600, |_| {
            Err::<Vec<u8>, _>("transform exploded")
        })
        .unwrap_err();
        assert_eq!(
            failure.error,
            StagedAllowlistError::Transform("transform exploded")
        );
        let warning = failure.cleanup_warning.expect("warning");
        assert_eq!(warning.state, StageCleanupState::Unchanged);
        assert_eq!(
            warning.to_string(),
            format!(
                "the allowlist was not changed, but the private staging directory '{}' could not be removed (it may hold staged copies of the allowlist; deleting it does not change the live allowlist; delete it by hand)",
                warning.path.display()
            )
        );
        // The refusal left the source untouched; the stage (which
        // holds no committed state) is the only leftover.
        assert_eq!(std::fs::read(&src).expect("read"), b"alpha\n");
        std::fs::remove_dir_all(&warning.path).expect("hand-clean stage dir");
    }

    #[test]
    fn commit_staged_allowlist_reports_a_disallow_cleanup_failure_with_the_inspect_tail() {
        let dir = scratch("disallow-cleanup");
        let src = dir.join("allowlist");
        std::fs::write(&src, "alpha\n").expect("seed");
        std::fs::set_permissions(&src, std::fs::Permissions::from_mode(0o600)).expect("chmod");
        let _clear = ClearInjectedFailures;
        STAGE_CLEANUP_FAILS.with(|flag| flag.set(true));
        let outcome = commit_staged_allowlist(
            &src,
            AllowlistRewritePolicy::PreserveRegularMetadata,
            |snapshot| Ok::<_, &'static str>(snapshot.to_vec()),
        );
        let warning = outcome
            .expect("committed")
            .cleanup_warning
            .expect("warning");
        assert_eq!(warning.state, StageCleanupState::Disallowed);
        assert_eq!(
            warning.to_string(),
            format!(
                "the private staging directory '{}' could not be removed (it may hold staged copies of the allowlist; deleting it does not change the live allowlist; delete it by hand once no egresslock command is running); inspect the allowlist before retrying",
                warning.path.display()
            )
        );
        std::fs::remove_dir_all(&warning.path).expect("hand-clean stage dir");
    }

    #[test]
    fn commit_staged_allowlist_reports_an_ambiguous_cleanup_warning_on_a_rename_failure() {
        let dir = scratch("allow-cleanup-rename");
        let src = dir.join("allowlist");
        std::fs::write(&src, "alpha\n").expect("seed");
        std::fs::set_permissions(&src, std::fs::Permissions::from_mode(0o600)).expect("chmod");
        let _clear = ClearInjectedFailures;
        RENAME_FAILS.with(|flag| flag.set(true));
        STAGE_CLEANUP_FAILS.with(|flag| flag.set(true));
        let failure =
            commit_staged_allowlist(&src, AllowlistRewritePolicy::Strict0600, |snapshot| {
                Ok::<_, &'static str>(snapshot.to_vec())
            })
            .unwrap_err();
        assert!(matches!(
            failure.error,
            StagedAllowlistError::Fs(FsError::RenameFailed { .. })
        ));
        let warning = failure.cleanup_warning.expect("warning");
        assert_eq!(warning.state, StageCleanupState::Ambiguous);
        assert!(warning
            .to_string()
            .contains("the source may or may not have been replaced — inspect it before retrying"));
        // The failed rename left the source untouched.
        assert_eq!(std::fs::read(&src).expect("read"), b"alpha\n");
        std::fs::remove_dir_all(&warning.path).expect("hand-clean stage dir");
    }

    #[test]
    fn hard_link_backup_freezes_and_restores_the_exact_preimage_inode() {
        let dir = scratch("backup");
        let src = dir.join("allowlist");
        std::fs::write(&src, "one\ntwo\n").expect("seed");
        std::fs::set_permissions(&src, std::fs::Permissions::from_mode(0o600)).expect("chmod");
        let preimage_inode = inode_of(&src);

        // Freeze: a zero-space hard link — same inode, sibling name.
        let backup = HardLinkBackup::freeze_next_to(&src).expect("freeze");
        assert!(backup
            .path()
            .to_string_lossy()
            .contains(".egresslock-disallow-backup."));
        assert_eq!(inode_of(backup.path()), preimage_inode);

        // Commit the rewrite: the source gains a new inode.
        commit_staged_allowlist(
            &src,
            AllowlistRewritePolicy::PreserveRegularMetadata,
            |_| Ok::<_, &'static str>(b"one\n".to_vec()),
        )
        .expect("commit");
        assert_eq!(std::fs::read(&src).expect("read"), b"one\n");
        assert_ne!(inode_of(&src), preimage_inode);
        assert_eq!(
            inode_of(backup.path()),
            preimage_inode,
            "the backup still holds the pre-image"
        );

        // The downstream apply failed: restore the exact pre-image.
        let backup_path = backup.path().to_owned();
        backup.restore().expect("restore");
        assert_eq!(inode_of(&src), preimage_inode, "the same inode is back");
        assert_eq!(std::fs::read(&src).expect("read"), b"one\ntwo\n");
        assert!(!backup_path.exists(), "restore consumed the backup link");

        // The success path: freeze, commit, remove the backup.
        let backup = HardLinkBackup::freeze_next_to(&src).expect("freeze again");
        commit_staged_allowlist(
            &src,
            AllowlistRewritePolicy::PreserveRegularMetadata,
            |_| Ok::<_, &'static str>(b"one\n".to_vec()),
        )
        .expect("commit again");
        let backup_path = backup.path().to_owned();
        backup.remove_on_success();
        assert!(!backup_path.exists(), "the backup is gone on success");
        assert!(
            leftovers(&dir).is_empty(),
            "leftovers: {:?}",
            leftovers(&dir)
        );
    }

    // -- write_user_output_0600 (verification 4) --

    #[test]
    fn write_user_output_happy_path_writes_0600_and_returns_the_canonical_target() {
        let dir = scratch("userout-happy");
        make_dir_mode(&dir, 0o700);
        let target = dir.join("out.env");
        let returned =
            write_user_output_0600(target.as_os_str(), b"EGRESSLOCK=1\n").expect("write");
        assert_eq!(
            returned,
            dir.canonicalize().expect("canonical").join("out.env")
        );
        assert_eq!(std::fs::read(&target).expect("read"), b"EGRESSLOCK=1\n");
        assert_eq!(mode_of(&target), 0o600);
        assert!(
            leftovers(&dir).is_empty(),
            "leftovers: {:?}",
            leftovers(&dir)
        );
    }

    #[test]
    fn write_user_output_rejects_newlines_and_nul_in_the_target() {
        let dir = scratch("userout-newline");
        make_dir_mode(&dir, 0o700);
        assert_eq!(
            write_user_output_0600(OsStr::from_bytes(b"out\nname"), b"x").unwrap_err(),
            UserOutError::ContainsNewlineOrNul
        );
        assert_eq!(
            write_user_output_0600(OsStr::from_bytes(b"out\0name"), b"x").unwrap_err(),
            UserOutError::ContainsNewlineOrNul
        );
        assert!(
            leftovers(&dir).is_empty(),
            "leftovers: {:?}",
            leftovers(&dir)
        );
    }

    #[test]
    fn write_user_output_names_a_missing_final_component_with_the_frozen_wording() {
        // EGL-702 R-EGL-702-4 F8: GNU `realpath` (no -e/-m) tolerates a
        // missing FINAL component, so the frozen engine refuses it with
        // the `-d` wording on the canonical path; `canonicalize` alone
        // is stricter. The Rust engine must name the same refusal, with
        // no implicit mkdir and no temp litter.
        let dir = scratch("userout-missing-leaf");
        make_dir_mode(&dir, 0o700);
        let missing = dir.join("absent");
        let canonical_missing = dir.canonicalize().expect("canonical").join("absent");
        let err = write_user_output_0600(missing.join("f.env").as_os_str(), b"x").unwrap_err();
        assert_eq!(
            err,
            UserOutError::MissingOrNotDir {
                dir: canonical_missing.clone(),
            }
        );
        assert_eq!(
            err.to_string(),
            format!(
                "target directory '{}' is missing or not a directory (no implicit mkdir — fail closed)",
                canonical_missing.display()
            )
        );
        assert!(!missing.exists(), "no implicit mkdir");
        assert!(
            leftovers(&dir).is_empty(),
            "leftovers: {:?}",
            leftovers(&dir)
        );
    }

    #[test]
    fn write_user_output_names_a_temp_chmod_failure_and_leaves_no_litter() {
        // The frozen engine's `chmod 600 "$tmp"` failure contract
        // (`cannot set 0600 ...`) — the static ELF does the fchmod
        // in-process, so this unit pin replaces the egl246 PATH-shim
        // leg (`EGL-702 R-EGL-702-4 F8`).
        let dir = scratch("userout-chmod-fail");
        make_dir_mode(&dir, 0o700);
        let target = dir.join("out.env");
        let checked = dir.canonicalize().expect("canonical").join("out.env");
        set_temp_chmod_fails(true);
        let err = write_user_output_0600(target.as_os_str(), b"data\n").unwrap_err();
        set_temp_chmod_fails(false);
        assert_eq!(
            err,
            UserOutError::CannotSetMode {
                target: checked,
                errno: EACCES,
            }
        );
        assert!(!target.exists(), "the failed temp is never renamed");
        assert!(
            leftovers(&dir).is_empty(),
            "leftovers: {:?}",
            leftovers(&dir)
        );
    }

    #[test]
    fn write_user_output_rejects_unresolvable_parents() {
        let dir = scratch("userout-parents");
        make_dir_mode(&dir, 0o700);

        // A missing INTERMEDIATE component is unresolvable (GNU
        // `realpath` requires every non-final component): the typed
        // parent must never be lexically normalized before `..`.
        let intermediate: OsString = sibling_with_suffix(&dir, "/missing/../out").into_os_string();
        assert_eq!(
            write_user_output_0600(intermediate.as_os_str(), b"x").unwrap_err(),
            UserOutError::UnresolvableParent {
                raw_dir: sibling_with_suffix(&dir, "/missing/.."),
            }
        );

        // A dangling symlink at the typed parent is unresolvable too
        // (`realpath` follows it and fails) — never a missing leaf.
        let dangling = dir.join("dangling");
        std::os::unix::fs::symlink(dir.join("not-there"), &dangling).expect("symlink");
        assert_eq!(
            write_user_output_0600(dangling.join("out").as_os_str(), b"x").unwrap_err(),
            UserOutError::UnresolvableParent {
                raw_dir: dangling.clone(),
            }
        );

        // `afile/..` lexical-pop: the kernel refuses the traversal
        // where a lexical canonicalizer would not (EGL-424).
        let file = dir.join("afile");
        std::fs::write(&file, "regular file").expect("seed afile");
        let traversal: OsString = sibling_with_suffix(&file, "/../out").into_os_string();
        assert_eq!(
            write_user_output_0600(traversal.as_os_str(), b"x").unwrap_err(),
            UserOutError::UnresolvableParent {
                raw_dir: sibling_with_suffix(&file, "/.."),
            }
        );

        // A regular file as the typed parent: resolvable, but not a
        // directory (no implicit mkdir).
        let file_target: OsString = sibling_with_suffix(&file, "/out").into_os_string();
        assert!(matches!(
            write_user_output_0600(file_target.as_os_str(), b"x").unwrap_err(),
            UserOutError::MissingOrNotDir { .. }
        ));
        assert!(
            leftovers(&dir).is_empty(),
            "leftovers: {:?}",
            leftovers(&dir)
        );
    }

    #[test]
    fn write_user_output_refuses_writable_by_others_parents_in_order() {
        if effective_uid() == 0 {
            // EGL-691 F20 (EGL-702): root bypasses the mode-bit
            // predicates this fixture pins; the venue cannot exercise
            // the non-root refusal — skip, never fail.
            return;
        }
        let dir = scratch("userout-modes");
        let world = dir.join("world");
        make_dir_mode(&world, 0o777);
        // 0777 carries the group bit too: the world-writable symptom
        // key keeps precedence (checked first).
        assert_eq!(
            write_user_output_0600(world.join("out").as_os_str(), b"x").unwrap_err(),
            UserOutError::WorldWritableParent {
                dir: world.canonicalize().expect("canonical"),
            }
        );
        let group = dir.join("group");
        make_dir_mode(&group, 0o770);
        assert_eq!(
            write_user_output_0600(group.join("out").as_os_str(), b"x").unwrap_err(),
            UserOutError::GroupWritableParent {
                dir: group.canonicalize().expect("canonical"),
            }
        );
        // Owned but not writable: the `-O && -w` gate.
        let readonly = dir.join("readonly");
        make_dir_mode(&readonly, 0o500);
        assert!(matches!(
            write_user_output_0600(readonly.join("out").as_os_str(), b"x").unwrap_err(),
            UserOutError::NotOwnedOrWritable { .. }
        ));
        assert!(
            leftovers(&dir).is_empty(),
            "leftovers: {:?}",
            leftovers(&dir)
        );
    }

    #[test]
    fn write_user_output_refuses_directory_and_symlink_targets() {
        let dir = scratch("userout-targets");
        make_dir_mode(&dir, 0o700);
        let as_dir = dir.join("as-dir");
        std::fs::create_dir(&as_dir).expect("mkdir");
        // The raw spelling names a directory.
        assert_eq!(
            write_user_output_0600(as_dir.as_os_str(), b"x").unwrap_err(),
            UserOutError::TargetIsDirectory {
                target: as_dir.clone(),
            }
        );
        // Trailing-slash and dot spellings name the same directory.
        let trailing_slash: OsString = sibling_with_suffix(&as_dir, "/").into_os_string();
        assert!(matches!(
            write_user_output_0600(trailing_slash.as_os_str(), b"x").unwrap_err(),
            UserOutError::TargetIsDirectory { .. }
        ));
        let trailing_dot: OsString = sibling_with_suffix(&as_dir, "/.").into_os_string();
        assert!(matches!(
            write_user_output_0600(trailing_dot.as_os_str(), b"x").unwrap_err(),
            UserOutError::TargetIsDirectory { .. }
        ));
        // A symlink target: never followed, never replaced.
        let referent = dir.join("referent");
        std::fs::write(&referent, "precious").expect("seed referent");
        let link = dir.join("link");
        std::os::unix::fs::symlink(&referent, &link).expect("symlink");
        assert_eq!(
            write_user_output_0600(link.as_os_str(), b"x").unwrap_err(),
            UserOutError::TargetIsSymlink {
                target: dir.canonicalize().expect("canonical").join("link"),
            }
        );
        assert_eq!(std::fs::read(&referent).expect("read"), b"precious");
        assert!(
            leftovers(&dir).is_empty(),
            "leftovers: {:?}",
            leftovers(&dir)
        );
    }

    #[test]
    fn write_user_output_resolves_a_symlinked_parent_to_the_canonical_path() {
        let dir = scratch("userout-symparent");
        let real = dir.join("real");
        make_dir_mode(&real, 0o700);
        let link = dir.join("parent-link");
        std::os::unix::fs::symlink(&real, &link).expect("symlink the parent");
        let returned = write_user_output_0600(link.join("out.env").as_os_str(), b"data\n")
            .expect("write through the symlinked parent");
        // EGL-387-D6: stdout names the referent — the directory whose
        // mode the gate actually verified.
        assert_eq!(
            returned,
            real.canonicalize().expect("canonical").join("out.env")
        );
        assert_eq!(
            std::fs::read(real.join("out.env")).expect("read"),
            b"data\n"
        );
        assert!(
            leftovers(&real).is_empty(),
            "leftovers: {:?}",
            leftovers(&real)
        );
    }

    #[test]
    fn write_user_output_refuses_a_parent_retargeted_after_canonicalization() {
        let dir = scratch("userout-race-parent");
        let real = dir.join("real");
        make_dir_mode(&real, 0o700);
        let other = dir.join("other");
        make_dir_mode(&other, 0o700);
        let link = dir.join("parent-link");
        std::os::unix::fs::symlink(&real, &link).expect("symlink the typed parent");

        // The canonicalize sees `real`; the typed parent is then
        // repointed at `other`. The kernel `(dev, ino)` identity proof
        // must refuse before anything is written to either directory.
        set_raw_parent_retarget(other.clone());
        assert_eq!(
            write_user_output_0600(link.join("out.env").as_os_str(), b"data\n").unwrap_err(),
            UserOutError::UnresolvableParent {
                raw_dir: link.clone(),
            }
        );
        assert!(!real.join("out.env").exists());
        assert!(!other.join("out.env").exists());
        assert!(
            leftovers(&real).is_empty(),
            "leftovers: {:?}",
            leftovers(&real)
        );
    }

    #[test]
    fn write_user_output_refuses_a_target_that_becomes_a_directory_late() {
        let dir = scratch("userout-late-dir");
        make_dir_mode(&dir, 0o700);
        let target = dir.join("out.env");
        let checked = dir.canonicalize().expect("canonical").join("out.env");

        // A directory that appears after the temp write is refused by
        // the late `-d` re-check, never handed to rename(2).
        set_late_target_directory();
        assert_eq!(
            write_user_output_0600(target.as_os_str(), b"data\n").unwrap_err(),
            UserOutError::TargetIsDirectory {
                target: checked.clone(),
            }
        );
        assert!(checked.is_dir(), "the late directory is left untouched");
        assert!(
            leftovers(&dir).is_empty(),
            "leftovers: {:?}",
            leftovers(&dir)
        );
    }

    // -- fsync_dir / sync_parent_dir --

    #[test]
    fn fsync_dir_refuses_a_symlink_and_a_non_directory() {
        // F14: the directory fsync opens `O_NOFOLLOW | O_DIRECTORY`,
        // so a swapped symlink is never followed and a regular file
        // fails at the open.
        let dir = scratch("fsyncdir");
        let real = dir.join("real");
        std::fs::create_dir(&real).expect("real dir");
        fsync_dir(&real).expect("a real directory fsyncs");
        let link = dir.join("link");
        std::os::unix::fs::symlink(&real, &link).expect("symlink");
        assert!(fsync_dir(&link).is_err(), "a symlink is refused");
        let file = dir.join("file");
        std::fs::write(&file, "not a dir").expect("seed file");
        assert_eq!(
            fsync_dir(&file).unwrap_err().raw_os_error(),
            Some(ENOTDIR),
            "a regular file is not a directory"
        );
    }

    #[test]
    fn sync_parent_dir_rejects_a_regular_file() {
        let dir = scratch("dirsync");
        let file = dir.join("not-a-dir");
        std::fs::write(&file, "file").expect("seed file");
        assert!(matches!(
            sync_parent_dir(&file).unwrap_err(),
            FsError::DirSync { errno: ENOTDIR, .. }
        ));
    }

    #[test]
    fn open_gateway_build_log_refuses_a_fifo_without_blocking() {
        // EGL-793 F14: a FIFO at the build-log path must not block
        // root's open; the non-blocking open and fstat regular-file
        // check both refuse it promptly.
        use std::sync::mpsc;
        use std::time::Duration;
        #[cfg(test)]
        extern "C" {
            fn mkfifo(path: *const c_char, mode: c_uint) -> c_int;
        }
        let dir = scratch("buildlog-fifo");
        let fifo = dir.join("gateway-build.log");
        let cpath = CString::new(fifo.as_os_str().as_bytes()).expect("fifo path");
        // SAFETY: `cpath` is a live NUL-terminated path; mkfifo creates
        // the named FIFO with the requested mode.
        assert_eq!(
            unsafe { mkfifo(cpath.as_ptr(), 0o600) },
            0,
            "mkfifo failed: {}",
            io::Error::last_os_error()
        );

        // No reader: O_WRONLY|O_NONBLOCK must fail immediately (ENXIO)
        // instead of waiting for a peer.
        let (tx, rx) = mpsc::channel();
        let fifo_clone = fifo.clone();
        let handle = std::thread::spawn(move || {
            let result = open_gateway_build_log_for_account(&fifo_clone, 0, 0);
            let _ = tx.send(result.map(|_| ()));
        });
        match rx.recv_timeout(Duration::from_secs(2)) {
            Ok(Err(err)) => {
                assert_ne!(
                    err.kind(),
                    ErrorKind::InvalidInput,
                    "open should fail first"
                );
            }
            Ok(Ok(())) => panic!("a FIFO must never open as a regular build log"),
            Err(_) => panic!("open blocked on a FIFO past 2 s (F14 regression)"),
        }
        handle.join().expect("thread");

        // With a reader attached the non-blocking open succeeds, so
        // the fstat regular-file check owns the refusal.
        let _reader = OpenOptions::new()
            .read(true)
            .custom_flags(O_NONBLOCK)
            .open(&fifo)
            .expect("open FIFO read end");
        let err = open_gateway_build_log_for_account(&fifo, 0, 0)
            .expect_err("a FIFO with a reader must still be refused");
        assert_eq!(err.kind(), ErrorKind::InvalidInput, "{err}");
        assert!(
            err.to_string().contains("not a regular file"),
            "the refusal names the non-regular target: {err}"
        );

        // A real regular file still opens normally.
        let regular = dir.join("regular.log");
        let file = open_gateway_build_log_for_account(&regular, 0, 0).expect("regular log");
        assert!(file.metadata().expect("metadata").is_file());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
