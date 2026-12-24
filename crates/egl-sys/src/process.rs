//! Process/account identity via direct libc calls (D5).
//!
//! Replaces Bash's `getent passwd "$(id -u)" | cut` and
//! `getent passwd "$account"` subprocess spawns with in-process
//! `getpwuid_r` / `getpwnam_r` — thread-safe, static-musl friendly,
//! and never reading `$HOME` (EGL-415-D9).
//!
//! Chunk 1.3a (EGL-673 D1/D2) adds:
//! - [`AccountIdentity`] — the full passwd record (name, uid, gid,
//!   home) both by uid and by username, for account-run `egresslock`
//!   and root-run `egresslock-setup` (EGL-316);
//! - [`resolve_engine_account`] — the single entry point callers use,
//!   with the `EGL-491` test-mode seam (`EGRESSLOCK_KIT_ALLOW_NON_ROOT
//!   == "1"`) that honors `ARCMOCK_PASSWD_HOME` /
//!   `ARCMOCK_PASSWD_MISSING` only in the kit's non-root test mode —
//!   production ignores every env override;
//! - [`format_iso8601_local`] — the holder-record `started=` stamp via
//!   `localtime_r`, replacing the `date -Is` subprocess (EGL-673 D2);
//! - the account state-path helpers (`engine_state_dir`,
//!   [`engine_lock_path`], [`log_cap_lock_path`]) shared by the lock
//!   protocol in [`crate::lock`].
//!
//! Chunk 1.5a (EGL-680 D1) adds:
//! - [`ProcessSignal`] / [`signal_child_pid`] — the in-process
//!   child-signal primitive (`SIGTERM` -> `SIGKILL`) behind the
//!   bounded runtime-command runner, replacing host GNU `timeout(1)`
//!   (EGL-78, EGL-415, EGL-519). Signal numbers are the
//!   arch-invariant POSIX/Linux values (`SIGTERM = 15`,
//!   `SIGKILL = 9`, identical on x86_64, aarch64, riscv64, arm, s390x,
//!   powerpc), so no per-arch table is needed.

use std::ffi::{c_char, c_int, c_long, c_uint, c_ulong};
use std::ffi::{CStr, CString, OsStr, OsString};
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};

use crate::error::SysError;

/// Linux `ERANGE` — the passwd lookups' "buffer too small, grow and
/// retry" signal (same ABI number on musl and glibc).
const ERANGE: c_int = 34;

/// Linux `ESRCH` — `kill(2)`'s "no such process" (same ABI number on
/// musl and glibc): the child already exited, nothing left to signal.
const ESRCH: c_int = 3;

/// Linux `EINVAL` — the rejected-argument errno returned up front for
/// `pid == 0` / negative-shaped pids (same ABI number on musl and
/// glibc).
const EINVAL: c_int = 22;

/// Initial passwd buffer size; grown on `ERANGE`. musl serves these
/// entries from /etc/passwd, so 4 KiB covers every realistic line.
const PASSWD_BUF_INITIAL: usize = 4096;

/// Retry cap for the `ERANGE` growth loop (1 MiB — a passwd line this
/// long is a broken host, not a size problem).
const PASSWD_BUF_CAP: usize = 1 << 20;

/// `struct passwd` — field order identical on musl and glibc
/// (name, passwd, uid, gid, gecos, dir, shell; `uid_t`/`gid_t` are
/// `unsigned int` on both).
#[repr(C)]
struct Passwd {
    pw_name: *const c_char,
    pw_passwd: *const c_char,
    pw_uid: c_uint,
    pw_gid: c_uint,
    pw_gecos: *const c_char,
    pw_dir: *const c_char,
    pw_shell: *const c_char,
}

/// `struct tm` — layout identical on musl and glibc (nine `int`
/// fields, then `tm_gmtoff` as `long`, then `char *tm_zone`; verified
/// against `/usr/include/x86_64-linux-musl/time.h` and the glibc
/// headers in the EGL-673 research pass).
#[repr(C)]
struct Tm {
    tm_sec: c_int,
    tm_min: c_int,
    tm_hour: c_int,
    tm_mday: c_int,
    tm_mon: c_int,
    tm_year: c_int,
    tm_wday: c_int,
    tm_yday: c_int,
    tm_isdst: c_int,
    tm_gmtoff: c_long,
    tm_zone: *const c_char,
}

extern "C" {
    fn geteuid() -> c_uint;
    fn getegid() -> c_uint;
    fn getpwuid_r(
        uid: c_uint,
        pwd: *mut Passwd,
        buf: *mut c_char,
        buflen: usize,
        result: *mut *mut Passwd,
    ) -> c_int;
    fn getpwnam_r(
        name: *const c_char,
        pwd: *mut Passwd,
        buf: *mut c_char,
        buflen: usize,
        result: *mut *mut Passwd,
    ) -> c_int;
    fn localtime_r(timep: *const i64, result: *mut Tm) -> *mut Tm;
    // Only the tests swap `TZ` mid-process; see
    // `refresh_timezone_rules` in the test module.
    #[cfg(test)]
    fn tzset();
    fn kill(pid: c_int, sig: c_int) -> c_int;
}

/// The effective uid (Bash `id -u` replacement).
#[must_use]
pub fn effective_uid() -> u32 {
    // SAFETY: `geteuid` takes no arguments, touches no caller memory,
    // and returns a plain integer — there is nothing to get wrong.
    unsafe { geteuid() }
}

/// The effective gid (used for the `EGL-491` synthetic test-mode
/// identity and root setup fixups).
#[must_use]
pub fn effective_gid() -> u32 {
    // SAFETY: same shape as `geteuid` — no arguments, no caller
    // memory, plain integer return.
    unsafe { getegid() }
}

/// The current process id (the `pid=` half of the holder record).
#[must_use]
pub fn current_pid() -> u32 {
    std::process::id()
}

/// One POSIX signal the bounded runtime-command runner may deliver to
/// a spawned child (EGL-680 D1).
///
/// The numbers are the arch-invariant Linux/POSIX assignments
/// (`SIGTERM = 15`, `SIGKILL = 9`), verified identical on x86_64,
/// aarch64, riscv64, arm, s390x, and powerpc — no per-arch table.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum ProcessSignal {
    /// `SIGTERM (15)` — ask the child to exit.
    Terminate,
    /// `SIGKILL (9)` — remove the child unconditionally.
    Kill,
}

impl ProcessSignal {
    /// The arch-invariant signal number.
    #[must_use]
    pub const fn number(self) -> c_int {
        match self {
            Self::Terminate => 15,
            Self::Kill => 9,
        }
    }
}

/// Deliver `signal` to the child process `pid` via `kill(2)`
/// (EGL-680 D1 — the in-process `timeout -k 1` replacement).
///
/// Guards, in order:
/// - `pid == 0` and `pid > i32::MAX` are refused up front with
///   `EINVAL`: `kill(0, …)` would signal the caller's own process
///   group and a negative-shaped pid a whole process group — an
///   accident that must be unreachable, not handled.
/// - `ESRCH` (the child already exited and was reaped) is
///   [`Ok(())`]: "already gone" is the goal state of a kill, and the
///   bounded runner treats a reaped child as success so its
///   `SIGTERM -> SIGKILL` escalation stays idempotent.
/// - every other errno is returned as [`SysError::Errno`].
///
/// # Errors
/// [`SysError::Errno(EINVAL)`] for the pid guard; [`SysError::Errno`]
/// with the kernel's errno otherwise.
pub fn signal_child_pid(pid: u32, signal: ProcessSignal) -> Result<(), SysError> {
    if pid == 0 || pid > i32::MAX as u32 {
        // Never let a pid-shaped accident reach kill(2): pid 0 (and
        // any negative int, which a u32 > i32::MAX would become)
        // addresses a process GROUP, not one child.
        return Err(SysError::Errno(EINVAL));
    }
    // SAFETY: `pid` is a validated positive `c_int`; `sig` is 15 or
    // 9 (arch-invariant). `kill` takes no caller memory and acts only
    // on the addressed process.
    let rc = unsafe { kill(pid as c_int, signal.number()) };
    if rc == 0 {
        return Ok(());
    }
    let errno = std::io::Error::last_os_error().raw_os_error().unwrap_or(0);
    if errno == ESRCH {
        // The child already exited: the signal's job is done.
        return Ok(());
    }
    Err(SysError::Errno(errno))
}

/// Deliver `signal` to the process group led by `pgid` via
/// `kill(-pgid, …)` — the GNU `timeout(1)` process-group parity for
/// the bounded runtime-command runner (EGL-702).
///
/// A timed-out `podman` may have spawned helpers that inherited its
/// stdout/stderr pipes. Signalling only the direct child leaves them
/// holding those pipes (and the captured command substitution) open
/// long past the bound; `timeout(1)`, which the frozen engine used,
/// signals the whole group it created. The runner spawns each bounded
/// child with `process_group(0)`, so `pgid == child.id()` is a group
/// this engine owns.
///
/// Guards mirror [`signal_child_pid`]: `pgid == 0` and
/// `pgid > i32::MAX` are refused with `EINVAL`; `ESRCH` (the group is
/// already empty) is [`Ok(())`].
///
/// # Errors
/// [`SysError::Errno(EINVAL)`] for the pid guard; [`SysError::Errno`]
/// with the kernel's errno otherwise.
pub fn signal_process_group(pgid: u32, signal: ProcessSignal) -> Result<(), SysError> {
    if pgid == 0 || pgid > i32::MAX as u32 {
        return Err(SysError::Errno(EINVAL));
    }
    // SAFETY: `pgid` is validated positive and in `c_int` range; the
    // negation addresses exactly the group the child leads (set up by
    // `CommandExt::process_group(0)`), never the caller's group. `sig`
    // is 15 or 9. `kill` takes no caller memory.
    let rc = unsafe { kill(-(pgid as c_int), signal.number()) };
    if rc == 0 {
        return Ok(());
    }
    let errno = std::io::Error::last_os_error().raw_os_error().unwrap_or(0);
    if errno == ESRCH {
        return Ok(());
    }
    Err(SysError::Errno(errno))
}

/// The full passwd record for one account (EGL-673 D1).
///
/// `home` comes from the passwd database, never from `$HOME`
/// (EGL-415-D9); `name` is the account name root `egresslock-setup`
/// serializes for (EGL-316).
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct AccountIdentity {
    /// The passwd account name.
    pub name: String,
    /// The passwd uid.
    pub uid: u32,
    /// The passwd gid.
    pub gid: u32,
    /// The passwd home directory.
    pub home: PathBuf,
}

/// How [`lookup_passwd`] reaches the passwd database.
enum PasswdLookup<'a> {
    /// `getpwuid_r` — the running account.
    ByUid(u32),
    /// `getpwnam_r` — a target account by name.
    ByName(&'a CStr),
}

/// One reentrant passwd lookup with the shared `ERANGE` growth loop.
fn lookup_passwd(lookup: PasswdLookup<'_>) -> Result<AccountIdentity, SysError> {
    let mut capacity = PASSWD_BUF_INITIAL;
    loop {
        let mut buffer = vec![0u8; capacity];
        let mut passwd: Passwd = Passwd {
            pw_name: std::ptr::null(),
            pw_passwd: std::ptr::null(),
            pw_uid: 0,
            pw_gid: 0,
            pw_gecos: std::ptr::null(),
            pw_dir: std::ptr::null(),
            pw_shell: std::ptr::null(),
        };
        let mut result: *mut Passwd = std::ptr::null_mut();
        // SAFETY: `passwd` is a properly aligned, fully initialized
        // `repr(C)` struct; `buffer` is a valid writable slice of
        // `capacity` bytes for the lifetime of this call; `result` is
        // a valid out-pointer. Both `_r` variants are thread-safe
        // (they are the reentrant forms) and write only into these
        // locations.
        let rc = match lookup {
            PasswdLookup::ByUid(uid) => unsafe {
                getpwuid_r(
                    uid,
                    &mut passwd,
                    buffer.as_mut_ptr().cast::<c_char>(),
                    capacity,
                    &mut result,
                )
            },
            PasswdLookup::ByName(name) => unsafe {
                getpwnam_r(
                    name.as_ptr(),
                    &mut passwd,
                    buffer.as_mut_ptr().cast::<c_char>(),
                    capacity,
                    &mut result,
                )
            },
        };
        if rc == 0 {
            if result.is_null() {
                return Err(match lookup {
                    PasswdLookup::ByUid(uid) => SysError::AccountNotFound(uid),
                    PasswdLookup::ByName(name) => {
                        SysError::AccountNameNotFound(name.to_string_lossy().into_owned())
                    }
                });
            }
            // SAFETY: on success with a non-null `result`, the
            // `passwd` fields point into `buffer` (NUL-terminated C
            // strings). Both fields are read here, inside `buffer`'s
            // lifetime.
            let dir = unsafe { CStr::from_ptr(passwd.pw_dir) };
            let name = unsafe { CStr::from_ptr(passwd.pw_name) };
            return Ok(AccountIdentity {
                name: name.to_string_lossy().into_owned(),
                uid: passwd.pw_uid,
                gid: passwd.pw_gid,
                home: PathBuf::from(OsStr::from_bytes(dir.to_bytes())),
            });
        }
        if rc == ERANGE {
            capacity *= 2;
            if capacity > PASSWD_BUF_CAP {
                return Err(SysError::Errno(ERANGE));
            }
            continue;
        }
        return Err(SysError::Errno(rc));
    }
}

/// The passwd record for `uid` via `getpwuid_r` (EGL-673 D1).
///
/// Reads `/etc/passwd` in-process — no `getent(1)` subprocess, no
/// dynamic NSS in a static musl binary. The caller's `$HOME` is never
/// consulted (EGL-415-D9). Returns [`SysError::AccountNotFound`] when
/// the uid has no passwd entry.
pub fn lookup_account_by_uid(uid: u32) -> Result<AccountIdentity, SysError> {
    lookup_passwd(PasswdLookup::ByUid(uid))
}

/// The passwd record for the account `name` via `getpwnam_r`
/// (EGL-316, EGL-673 D1).
///
/// An empty name or a name containing an embedded NUL never reaches
/// `getpwnam_r`: an embedded NUL would silently truncate the C string
/// and could match the *wrong* account, so both are refused up front
/// with [`SysError::AccountNameNotFound`].
pub fn lookup_account_by_name(name: &str) -> Result<AccountIdentity, SysError> {
    if name.is_empty() || name.contains('\0') {
        return Err(SysError::AccountNameNotFound(name.to_owned()));
    }
    // `name` has no interior NUL, so this cannot fail; the match
    // keeps the panic-free contract if that invariant ever changes.
    let cname = match CString::new(name.as_bytes()) {
        Ok(cname) => cname,
        Err(_) => return Err(SysError::AccountNameNotFound(name.to_owned())),
    };
    lookup_passwd(PasswdLookup::ByName(&cname))
}

/// Resolve the account an engine command runs for (EGL-673 D1 /
/// EGL-491).
///
/// Production — every `env_lookup("EGRESSLOCK_KIT_ALLOW_NON_ROOT")`
/// other than `"1"` — ignores `ARCMOCK_PASSWD_HOME`,
/// `ARCMOCK_PASSWD_MISSING`, and `EGRESSLOCK_ACCOUNT_HOME` completely
/// and resolves by the effective uid through the passwd database.
///
/// Kit non-root test mode (`EGRESSLOCK_KIT_ALLOW_NON_ROOT == "1"`) —
/// only then — honors the Bash harness overrides: a non-empty
/// `ARCMOCK_PASSWD_MISSING` yields [`SysError::AccountNotFound`], a
/// non-empty `ARCMOCK_PASSWD_HOME` yields the synthetic `testuser`
/// identity rooted at that path, and otherwise the passwd database
/// applies.
pub fn resolve_engine_account(
    env_lookup: impl Fn(&str) -> Option<OsString>,
) -> Result<AccountIdentity, SysError> {
    let test_mode = env_lookup("EGRESSLOCK_KIT_ALLOW_NON_ROOT").as_deref() == Some(OsStr::new("1"));
    if !test_mode {
        return lookup_account_by_uid(effective_uid());
    }
    if let Some(missing) = env_lookup("ARCMOCK_PASSWD_MISSING") {
        if !missing.is_empty() {
            return Err(SysError::AccountNotFound(effective_uid()));
        }
    }
    if let Some(home) = env_lookup("ARCMOCK_PASSWD_HOME") {
        if !home.is_empty() {
            return Ok(AccountIdentity {
                name: "testuser".to_owned(),
                uid: effective_uid(),
                gid: effective_gid(),
                home: PathBuf::from(home),
            });
        }
    }
    lookup_account_by_uid(effective_uid())
}

// --- Chunk 1.7a: setup account resolution + privilege drop (EGL-691) ---

/// `CLONE_NEWNS` — the mount-namespace flag for `unshare(2)` (same
/// value on every Linux arch).
const CLONE_NEWNS: c_int = 0x0002_0000;
/// `MS_BIND`, `MS_REC`, `MS_PRIVATE` — the `mount(2)` flags for the
/// private staged-pair validation mount (same values on every Linux
/// arch).
const MS_BIND: c_ulong = 4096;
const MS_REC: c_ulong = 16_384;
const MS_PRIVATE: c_ulong = 1 << 18;
/// `EPERM` — the irreversible-drop proof (`setresuid(0, 0, 0)`).
const EPERM: i32 = 1;
/// `R_OK`/`W_OK`/`X_OK` — the `access(2)` read/write/search modes.
const R_OK: c_int = 4;
const W_OK: c_int = 2;
const X_OK: c_int = 1;
/// `EINTR` — `waitpid(2)` retry.
const EINTR_WAIT: c_int = 4;
/// `WIFEXITED`/`WEXITSTATUS` for a raw wait status (Linux encoding).
const fn wifexited(status: c_int) -> bool {
    status & 0x7f == 0
}
const fn wexitstatus(status: c_int) -> c_int {
    (status >> 8) & 0xff
}

extern "C" {
    fn getgrouplist(
        user: *const c_char,
        group: c_uint,
        groups: *mut c_uint,
        ngroups: *mut c_int,
    ) -> c_int;
    fn setgroups(size: usize, list: *const c_uint) -> c_int;
    fn setresgid(rgid: c_uint, egid: c_uint, sgid: c_uint) -> c_int;
    fn setresuid(ruid: c_uint, euid: c_uint, suid: c_uint) -> c_int;
    fn getresgid(rgid: *mut c_uint, egid: *mut c_uint, sgid: *mut c_uint) -> c_int;
    fn getresuid(ruid: *mut c_uint, euid: *mut c_uint, suid: *mut c_uint) -> c_int;
    fn unshare(flags: c_int) -> c_int;
    fn mount(
        source: *const c_char,
        target: *const c_char,
        fstype: *const c_char,
        flags: c_ulong,
        data: *const std::ffi::c_void,
    ) -> c_int;
    fn chdir(path: *const c_char) -> c_int;
    fn access(path: *const c_char, mode: c_int) -> c_int;
    fn fork() -> c_int;
    fn waitpid(pid: c_int, status: *mut c_int, options: c_int) -> c_int;
    fn _exit(status: c_int) -> !;
}

/// Why `egresslock-setup` could not resolve its target account
/// (EGL-673 F6 / EGL-691).
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum SetupAccountError {
    /// The account has no passwd entry (or its name is unusable).
    NoSuchAccount(String),
    /// Non-root test mode was requested but `EGRESSLOCK_ACCOUNT_HOME`
    /// is unset or empty.
    MissingTestHome,
    /// A passwd lookup failed for a reason other than "not found".
    Lookup(SysError),
}

impl SetupAccountError {
    /// The exact frozen-script diagnostic line (no `Error:` prefix —
    /// the setup applet prints it verbatim).
    #[must_use]
    pub fn to_setup_line(&self) -> String {
        match self {
            Self::NoSuchAccount(name) => format!("egresslock-setup: no such account: {name}"),
            Self::MissingTestHome => {
                "egresslock-setup: non-root test mode requires EGRESSLOCK_ACCOUNT_HOME".to_owned()
            }
            Self::Lookup(err) => format!("egresslock-setup: {err}"),
        }
    }
}

impl std::fmt::Display for SetupAccountError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.to_setup_line())
    }
}

impl std::error::Error for SetupAccountError {}

/// The resolved target account plus the two facts the setup callers
/// need to reproduce `egresslock-setup:856-868` exactly.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct SetupAccount {
    /// The passwd (or synthetic test-mode) identity.
    pub account: AccountIdentity,
    /// `Some("EGRESSLOCK_ACCOUNT_HOME")` when the hook was set but
    /// ignored because production (or non-test) rules apply.
    pub ignored_account_home_hook: Option<String>,
    /// True only for the non-root kit hook: children must receive
    /// `ARCMOCK_PASSWD_HOME` + `EGRESSLOCK_KIT_ALLOW_NON_ROOT=1`.
    pub non_root_test_mode: bool,
}

/// Resolve the account `egresslock-setup` acts for (EGL-673 F6).
///
/// Production (`effective_uid() == 0 || !test_mode`) looks the name up
/// in the passwd database and reports the ignored
/// `EGRESSLOCK_ACCOUNT_HOME` hook exactly like
/// `egl491_warn_ignored_hook`. Non-root test mode (`euid != 0 &&
/// test_mode`) synthesizes the virtual identity from the hook and
/// fails closed when the hook is missing or empty.
///
/// # Errors
/// [`SetupAccountError::NoSuchAccount`] / [`SetupAccountError::MissingTestHome`]
/// / [`SetupAccountError::Lookup`].
pub fn resolve_setup_account(
    account_name: &str,
    test_mode: bool,
    env_lookup: impl Fn(&str) -> Option<OsString>,
) -> Result<SetupAccount, SetupAccountError> {
    let hook = env_lookup("EGRESSLOCK_ACCOUNT_HOME").filter(|value| !value.is_empty());
    if effective_uid() == 0 || !test_mode {
        return match lookup_account_by_name(account_name) {
            Ok(account) => Ok(SetupAccount {
                account,
                // `egl491_warn_ignored_hook` is silent while the kit
                // test flag is on; only a production-shaped run warns.
                ignored_account_home_hook: if test_mode {
                    None
                } else {
                    hook.map(|_| "EGRESSLOCK_ACCOUNT_HOME".to_owned())
                },
                non_root_test_mode: false,
            }),
            Err(SysError::AccountNameNotFound(name)) => Err(SetupAccountError::NoSuchAccount(name)),
            Err(other) => Err(SetupAccountError::Lookup(other)),
        };
    }
    let Some(home) = hook else {
        return Err(SetupAccountError::MissingTestHome);
    };
    Ok(SetupAccount {
        account: AccountIdentity {
            name: account_name.to_owned(),
            uid: effective_uid(),
            gid: effective_gid(),
            home: PathBuf::from(home),
        },
        ignored_account_home_hook: None,
        non_root_test_mode: true,
    })
}

/// A failed account-command preparation (never a failed command run).
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum AccountExecError {
    /// A path that will cross the C ABI contains an embedded NUL.
    InvalidPath(PathBuf),
    /// `getgrouplist(3)` failed in the parent (before `fork`).
    GroupLookup(SysError),
    /// A mount overlay was requested without root.
    OverlayRequiresRoot,
}

impl std::fmt::Display for AccountExecError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::InvalidPath(path) => {
                write!(f, "path contains an embedded NUL: {}", path.display())
            }
            Self::GroupLookup(err) => write!(f, "cannot resolve supplementary groups: {err}"),
            Self::OverlayRequiresRoot => {
                f.write_str("a private mount namespace requires running as root")
            }
        }
    }
}

impl std::error::Error for AccountExecError {}

/// The two directories of a `CLONE_NEWNS` validation mount: `stage`
/// is bind-mounted over `target` before the account command runs.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct MountOverlay {
    /// The staging directory holding the candidate pair.
    pub stage: PathBuf,
    /// The live destination confdir the engine must see.
    pub target: PathBuf,
}

/// Pre-fork supplementary group resolution (D1): `getgrouplist`
/// allocates/reads NSS state, which is unsafe after `fork()`.
fn supplementary_groups(name: &str, gid: u32) -> Result<Vec<u32>, SysError> {
    if name.is_empty() || name.contains('\0') {
        return Err(SysError::AccountNameNotFound(name.to_owned()));
    }
    let cname = CString::new(name.as_bytes())
        .map_err(|_| SysError::AccountNameNotFound(name.to_owned()))?;
    let mut size: c_int = 32;
    loop {
        let mut groups = vec![0u32; size.max(1) as usize];
        let mut actual = size;
        // SAFETY: `cname` is a NUL-terminated account name; `groups`
        // is a writable buffer of `actual` `gid_t`s; `actual` is a
        // valid in/out length. `getgrouplist` writes only into those.
        let rc = unsafe { getgrouplist(cname.as_ptr(), gid, groups.as_mut_ptr(), &mut actual) };
        if rc >= 0 {
            groups.truncate(actual.max(0) as usize);
            return Ok(groups);
        }
        if actual <= size {
            return Err(SysError::Errno(ERANGE));
        }
        size = actual;
    }
}

/// The account's login shell from the passwd database, or `/bin/sh`
/// (the frozen `runuser` login environment's default).
fn account_shell(account: &AccountIdentity) -> PathBuf {
    match lookup_account_by_name(&account.name) {
        Ok(found) if found.uid == account.uid => {
            // `lookup_account_by_name` deliberately keeps only the
            // fields the engine needs; the shell is a setup-child
            // nicety, so a second direct passwd read is acceptable.
            passwd_shell_for_name(&account.name).unwrap_or_else(|| PathBuf::from("/bin/sh"))
        }
        _ => PathBuf::from("/bin/sh"),
    }
}

/// One `getpwnam_r` for the shell field (pre-fork only).
fn passwd_shell_for_name(name: &str) -> Option<PathBuf> {
    let cname = CString::new(name.as_bytes()).ok()?;
    let mut capacity = PASSWD_BUF_INITIAL;
    loop {
        let mut buffer = vec![0u8; capacity];
        let mut passwd: Passwd = Passwd {
            pw_name: std::ptr::null(),
            pw_passwd: std::ptr::null(),
            pw_uid: 0,
            pw_gid: 0,
            pw_gecos: std::ptr::null(),
            pw_dir: std::ptr::null(),
            pw_shell: std::ptr::null(),
        };
        let mut result: *mut Passwd = std::ptr::null_mut();
        // SAFETY: same contract as `lookup_passwd`; `buffer` outlives
        // the returned C-string read.
        let rc = unsafe {
            getpwnam_r(
                cname.as_ptr(),
                &mut passwd,
                buffer.as_mut_ptr().cast::<c_char>(),
                capacity,
                &mut result,
            )
        };
        if rc == 0 {
            if result.is_null() || passwd.pw_shell.is_null() {
                return None;
            }
            // SAFETY: on success the shell pointer refers into
            // `buffer`, still alive here.
            let shell = unsafe { CStr::from_ptr(passwd.pw_shell) };
            let shell = PathBuf::from(OsStr::from_bytes(shell.to_bytes()));
            return Some(shell);
        }
        if rc == ERANGE {
            capacity *= 2;
            if capacity > PASSWD_BUF_CAP {
                return None;
            }
            continue;
        }
        return None;
    }
}

/// Configure `std::process::Command`s to run as a target account
/// (EGL-691 D1).
///
/// In root mode every child is staged with `env_clear` + a sanitized
/// identity environment and a `pre_exec` closure that performs only
/// async-signal-safe syscalls: optional `unshare(CLONE_NEWNS)` ->
/// `mount(MS_REC|MS_PRIVATE)` -> `mount(MS_BIND)`, then
/// `setgroups` -> `setresgid` -> `setresuid` -> `getres*` verification
/// -> `setuid(0)` `EPERM` proof -> `chdir(home)`. Supplementary groups
/// are resolved in the parent before `fork`.
///
/// Non-root test mode skips every credential/mount call, sets the
/// child's CWD to the synthetic home, and injects
/// `ARCMOCK_PASSWD_HOME` + `EGRESSLOCK_KIT_ALLOW_NON_ROOT=1`.
#[derive(Clone, Debug)]
pub struct AccountExec {
    account: AccountIdentity,
    non_root_test_mode: bool,
}

impl AccountExec {
    /// Build a runner for `account`.
    #[must_use]
    pub fn new(account: AccountIdentity, non_root_test_mode: bool) -> Self {
        Self {
            account,
            non_root_test_mode,
        }
    }

    /// The target identity.
    #[must_use]
    pub fn account(&self) -> &AccountIdentity {
        &self.account
    }

    /// Apply the sanitized environment and (root mode) the privilege
    /// drop to `cmd`. Callers add arguments/output redirection after
    /// this returns and before `spawn`/`output`/`status`.
    ///
    /// Root (`effective_uid() == 0`) always takes the drop path; the
    /// `non_root_test_mode` flag is honored only for a non-root caller
    /// (EGL-691 F13).
    ///
    /// # Errors
    /// [`AccountExecError`] for an embedded NUL, a group-lookup
    /// failure, or an overlay requested without root.
    pub fn configure(
        &self,
        cmd: &mut std::process::Command,
        overlay: Option<&MountOverlay>,
    ) -> Result<(), AccountExecError> {
        self.configure_for_euid(cmd, overlay, effective_uid())
    }

    /// The euid-parameterized body of [`Self::configure`]: the
    /// root-vs-account decision is unit-testable from an unprivileged
    /// test process (the same seam `setup::ensure_component` and
    /// `egl_sys::lock` use).
    ///
    /// EGL-691 F13: `effective_uid() == 0` is checked FIRST. Root
    /// always takes the `pre_exec` privilege-drop (and
    /// `CLONE_NEWNS`) path; the non-root kit hook can never bypass it,
    /// even when `non_root_test_mode` is set (the frozen
    /// `egresslock-setup:2039,2239` root checks are unconditional).
    fn configure_for_euid(
        &self,
        cmd: &mut std::process::Command,
        overlay: Option<&MountOverlay>,
        euid: u32,
    ) -> Result<(), AccountExecError> {
        use std::os::unix::process::CommandExt;

        let home = path_cstring(&self.account.home)?;
        let shell = account_shell(&self.account);
        let path = std::env::var_os("PATH").unwrap_or_else(|| {
            OsString::from("/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin")
        });

        cmd.env_clear();
        cmd.env("HOME", &self.account.home);
        cmd.env("USER", &self.account.name);
        cmd.env("LOGNAME", &self.account.name);
        cmd.env("SHELL", &shell);
        cmd.env("XDG_RUNTIME_DIR", format!("/run/user/{}", self.account.uid));
        cmd.env("PATH", &path);

        if euid != 0 {
            // A non-root caller cannot change credentials; it is
            // refused by the setup preflight, but keep the runner
            // honest rather than silently claiming a drop. Only the
            // non-root kit hook injects the virtual-passwd home.
            if overlay.is_some() {
                return Err(AccountExecError::OverlayRequiresRoot);
            }
            cmd.current_dir(&self.account.home);
            if self.non_root_test_mode {
                // The Bash harness kept the caller's mock state in the
                // account child (`ARCMOCK_STATE`, DNS sequences, ...);
                // `env_clear` above would otherwise strand every mock
                // the child execs. Forward only the harness namespace.
                for (name, value) in std::env::vars_os() {
                    if name.to_string_lossy().starts_with("ARCMOCK_") {
                        cmd.env(name, value);
                    }
                }
                cmd.env("ARCMOCK_PASSWD_HOME", &self.account.home);
                cmd.env("EGRESSLOCK_KIT_ALLOW_NON_ROOT", "1");
            }
            return Ok(());
        }

        let groups = supplementary_groups(&self.account.name, self.account.gid)
            .map_err(AccountExecError::GroupLookup)?;
        let overlay_c = match overlay {
            Some(overlay) => Some((
                path_cstring(&overlay.stage)?,
                path_cstring(&overlay.target)?,
            )),
            None => None,
        };
        let uid = self.account.uid;
        let gid = self.account.gid;

        // SAFETY: `pre_exec` runs in the forked child before `execve`.
        // The closure captures only pre-built `CString`s and plain
        // integers, allocates nothing, takes no locks, and calls only
        // async-signal-safe syscalls (`unshare`, `mount`, `setgroups`,
        // `setresgid`, `setresuid`, `getres*`, `chdir`, `_exit`). A
        // failure terminates the child with the documented sentinel:
        // 125 = mount-namespace setup, 126 = credential drop/chdir.
        unsafe {
            cmd.pre_exec(move || {
                // EGL-701 F9 / EGL-707 D6: the child must not run the
                // parent's armed signal handler between fork and exec.
                crate::signal::reset_child_signal_dispositions();
                if let Some((stage, target)) = &overlay_c {
                    if unshare(CLONE_NEWNS) != 0 {
                        _exit(125);
                    }
                    if mount(
                        c"none".as_ptr(),
                        c"/".as_ptr(),
                        std::ptr::null(),
                        MS_REC | MS_PRIVATE,
                        std::ptr::null(),
                    ) != 0
                    {
                        _exit(125);
                    }
                    if mount(
                        stage.as_ptr(),
                        target.as_ptr(),
                        std::ptr::null(),
                        MS_BIND,
                        std::ptr::null(),
                    ) != 0
                    {
                        _exit(125);
                    }
                }
                if setgroups(groups.len(), groups.as_ptr()) != 0 {
                    _exit(126);
                }
                if setresgid(gid, gid, gid) != 0 {
                    _exit(126);
                }
                if setresuid(uid, uid, uid) != 0 {
                    _exit(126);
                }
                let (mut rg, mut eg, mut sg) = (0u32, 0u32, 0u32);
                let (mut ru, mut eu, mut su) = (0u32, 0u32, 0u32);
                if getresgid(&mut rg, &mut eg, &mut sg) != 0
                    || getresuid(&mut ru, &mut eu, &mut su) != 0
                {
                    _exit(126);
                }
                if rg != gid || eg != gid || sg != gid || ru != uid || eu != uid || su != uid {
                    _exit(126);
                }
                if uid != 0 {
                    // Irreversibility proof: after a full drop the
                    // saved uid is gone, so regaining 0 must be EPERM.
                    if setresuid(0, 0, 0) != -1 {
                        _exit(126);
                    }
                    if std::io::Error::last_os_error().raw_os_error() != Some(EPERM) {
                        _exit(126);
                    }
                }
                if chdir(home.as_ptr()) != 0 {
                    _exit(126);
                }
                Ok(())
            });
        }
        Ok(())
    }
}

/// A path as a NUL-terminated C string; embedded NULs are refused.
fn path_cstring(path: &Path) -> Result<CString, AccountExecError> {
    CString::new(path.as_os_str().as_bytes())
        .map_err(|_| AccountExecError::InvalidPath(path.to_owned()))
}

/// Can the target account read `path`? (`egresslock-setup:2084-2090`)
///
/// Non-root callers use `access(2)` directly (they *are* the account).
/// Root callers fork a no-allocation child that drops credentials with
/// only async-signal-safe syscalls and calls `access(R_OK)` — never
/// `runuser(1)` / `test(1)`, and no post-`fork` NSS/allocator risk even
/// in a multi-threaded test binary.
#[must_use]
pub fn account_can_read(path: &Path, account: &AccountIdentity) -> bool {
    account_can_access(path, account, R_OK)
}

/// Can the target account traverse `path` (search a directory)?
///
/// This is the directory predicate for `import`/`--init-conf`: a pair
/// inside a component the account cannot `X_OK` is unreachable even
/// when the component itself is readable (`open("<dir>/<file>")`
/// needs search permission, not read permission). Same euid-aware
/// probe shape as [`account_can_read`] (`X_OK` inside the forked,
/// credential-dropped child when root acts for another account).
#[must_use]
pub fn account_can_traverse(path: &Path, account: &AccountIdentity) -> bool {
    account_can_access(path, account, X_OK)
}

/// Can the target account write `path`?
///
/// Same euid-aware probe as [`account_can_read`] (`W_OK` inside the
/// forked, credential-dropped child when root acts for another
/// account). `egresslock-setup init` uses it before opening the
/// step-4 build log: the log is opened by the calling process (root
/// under `sudo`) but must land where the account can write it, exactly
/// as the frozen account-side redirection requires.
#[must_use]
pub fn account_can_write(path: &Path, account: &AccountIdentity) -> bool {
    account_can_access(path, account, W_OK)
}

fn account_can_access(path: &Path, account: &AccountIdentity, mode: c_int) -> bool {
    let Ok(cpath) = path_cstring(path) else {
        return false;
    };
    if effective_uid() != 0 || account.uid == 0 {
        // SAFETY: `cpath` is a live NUL-terminated path; `access`
        // touches only the path.
        return unsafe { access(cpath.as_ptr(), mode) } == 0;
    }
    let Ok(groups) = supplementary_groups(&account.name, account.gid) else {
        return false;
    };
    let uid = account.uid;
    let gid = account.gid;
    // SAFETY: `fork` duplicates the process. The child executes only
    // async-signal-safe syscalls on pre-built pointers and `_exit`s;
    // it never touches the allocator, stdio, or locks. The parent
    // waits for that child.
    unsafe {
        let pid = fork();
        if pid < 0 {
            return false;
        }
        if pid == 0 {
            if setgroups(groups.len(), groups.as_ptr()) != 0 {
                _exit(2);
            }
            if setresgid(gid, gid, gid) != 0 {
                _exit(2);
            }
            if setresuid(uid, uid, uid) != 0 {
                _exit(2);
            }
            let rc = access(cpath.as_ptr(), mode);
            _exit(if rc == 0 { 0 } else { 1 });
        }
        let mut status: c_int = 0;
        loop {
            let rc = waitpid(pid, &mut status, 0);
            if rc == pid {
                return wifexited(status) && wexitstatus(status) == 0;
            }
            if rc < 0 && std::io::Error::last_os_error().raw_os_error() == Some(EINTR_WAIT) {
                continue;
            }
            return false;
        }
    }
}

/// The passwd-database home directory for `uid` (the EGL-671 seam,
/// now delegating to [`lookup_account_by_uid`]).
pub fn account_home_for_uid(uid: u32) -> Result<PathBuf, SysError> {
    lookup_account_by_uid(uid).map(|account| account.home)
}

/// The effective account's home directory (see
/// [`account_home_for_uid`]).
pub fn account_home() -> Result<PathBuf, SysError> {
    account_home_for_uid(effective_uid())
}

/// `<account_home>/.local/state/egresslock` — the per-account state
/// directory that holds the engine lock files, the gateway build log,
/// and the per-profile engine state records.
#[must_use]
pub fn engine_state_dir(account_home: &Path) -> PathBuf {
    account_home.join(".local/state/egresslock")
}

/// `<account_home>/.local/state/egresslock/engine.lock`.
#[must_use]
pub fn engine_lock_path(account_home: &Path) -> PathBuf {
    engine_state_dir(account_home).join("engine.lock")
}

/// `<account_home>/.local/state/egresslock/log-cap.lock` — the
/// `EGL-315` companion lock serializing `gw_log_cap` between shared
/// `verify` holders.
#[must_use]
pub fn log_cap_lock_path(account_home: &Path) -> PathBuf {
    engine_state_dir(account_home).join("log-cap.lock")
}

/// `<account_home>/.local/state/egresslock/profiles/<profile>` — the
/// per-profile state directory holding `pins` and `revoke-pending`.
#[must_use]
pub fn profile_state_dir(account_home: &Path, profile: &str) -> PathBuf {
    engine_state_dir(account_home)
        .join("profiles")
        .join(profile)
}

/// `<account_home>/.local/state/egresslock/profiles/<profile>/pins` —
/// the committed pin-record witness for a profile's `allow-host` rules.
#[must_use]
pub fn pin_record_path(account_home: &Path, profile: &str) -> PathBuf {
    profile_state_dir(account_home, profile).join("pins")
}

/// `<account_home>/.local/state/egresslock/profiles/<profile>/revoke-pending`
/// — the durable pending-revocation record for an unfinished
/// `disallow --direct` run.
#[must_use]
pub fn revoke_pending_path(account_home: &Path, profile: &str) -> PathBuf {
    profile_state_dir(account_home, profile).join("revoke-pending")
}

/// `<account_home>/.local/state/egresslock/gateway-build.log` — the
/// output of the last `egresslock-setup init` gateway image build.
#[must_use]
pub fn gateway_build_log_path(account_home: &Path) -> PathBuf {
    engine_state_dir(account_home).join("gateway-build.log")
}

/// Format `unix_secs` as a local-time ISO-8601 stamp
/// (`YYYY-MM-DDTHH:MM:SS±HH:MM`, the `date -Is` shape) via
/// `localtime_r` in-process (EGL-673 D2 — zero subprocesses).
///
/// `localtime_r` is thread-safe and uses the process's locale-time
/// rules (`TZ` / `/etc/localtime`). Per POSIX it does not re-read a
/// changed `TZ`; a real process never changes its own `TZ` mid-run,
/// so the rules are effectively fixed at process start. If it ever
/// refuses the input (only reachable for `tm_year`-overflowing
/// epochs), a pure-Rust UTC rendering is used so the caller always
/// gets a well-formed stamp.
#[must_use]
pub fn format_iso8601_local(unix_secs: i64) -> String {
    let mut tm = Tm {
        tm_sec: 0,
        tm_min: 0,
        tm_hour: 0,
        tm_mday: 0,
        tm_mon: 0,
        tm_year: 0,
        tm_wday: 0,
        tm_yday: 0,
        tm_isdst: 0,
        tm_gmtoff: 0,
        tm_zone: std::ptr::null(),
    };
    // SAFETY: `unix_secs` is a valid `time_t` for the duration of the
    // call and `tm` is a fully initialized, properly aligned
    // `repr(C)` struct; `localtime_r` writes only into `tm`.
    let out = unsafe { localtime_r(&unix_secs, &mut tm) };
    if out.is_null() {
        return format_iso8601_utc(unix_secs);
    }
    let year = i64::from(tm.tm_year) + 1900;
    let gmtoff: i64 = tm.tm_gmtoff;
    let (sign, offset) = if gmtoff < 0 {
        ('-', -gmtoff)
    } else {
        ('+', gmtoff)
    };
    format!(
        "{year:04}-{mon:02}-{day:02}T{hour:02}:{min:02}:{sec:02}{sign}{oh:02}:{om:02}",
        mon = tm.tm_mon + 1,
        day = tm.tm_mday,
        hour = tm.tm_hour,
        min = tm.tm_min,
        sec = tm.tm_sec,
        oh = offset / 3600,
        om = (offset % 3600) / 60,
    )
}

/// Pure-Rust UTC fallback used only if `localtime_r` fails (see
/// [`format_iso8601_local`]).
///
/// Civil-from-days per Howard Hinnant's `chrono`-compatible algorithm
/// — no libc, valid for the full `i64` second range.
fn format_iso8601_utc(unix_secs: i64) -> String {
    let days = unix_secs.div_euclid(86_400);
    let secs_of_day = unix_secs.rem_euclid(86_400);
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if month <= 2 { y + 1 } else { y };
    format!(
        "{year:04}-{month:02}-{day:02}T{hour:02}:{min:02}:{sec:02}+00:00",
        hour = secs_of_day / 3600,
        min = (secs_of_day % 3600) / 60,
        sec = secs_of_day % 60,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::Path;

    /// Re-read the process timezone rules. glibc initializes the zone
    /// on the first `localtime`-family call and, per POSIX, does not
    /// re-read a changed `TZ` inside `localtime_r` — a real process
    /// never changes its own `TZ`, so only these tests (which swap
    /// zones deterministically) need the refresh.
    fn refresh_timezone_rules() {
        // SAFETY: `tzset` takes no arguments and touches only
        // libc-internal timezone state.
        unsafe { tzset() };
    }

    /// An env lookup that answers from a fixed table — the tests never
    /// touch the real process environment (the production path must be
    /// provable without mutating global state).
    fn env_from<'a>(table: &'a [(&'a str, &'a str)]) -> impl Fn(&str) -> Option<OsString> + 'a {
        move |key| {
            table
                .iter()
                .find(|(k, _)| *k == key)
                .map(|(_, v)| OsString::from(*v))
        }
    }

    #[test]
    fn account_home_matches_passwd_database() {
        // The lookup must agree with the account's /etc/passwd entry
        // and must not depend on $HOME (EGL-415-D9). Reading
        // /etc/passwd here is test evidence, not product I/O.
        let passwd = std::fs::read_to_string("/etc/passwd").expect("/etc/passwd readable");
        let uid = effective_uid();
        let expected = passwd.lines().find_map(|line| {
            let fields: Vec<&str> = line.split(':').collect();
            if fields.len() >= 6 && fields[2].parse::<u32>() == Ok(uid) {
                Some(fields[5].to_owned())
            } else {
                None
            }
        });
        // An environment without a passwd entry for the running uid
        // has nothing to compare against; the not-found path below
        // covers that class.
        if let Some(expected) = expected {
            let home = account_home().expect("getpwuid_r lookup succeeds");
            assert_eq!(home, Path::new(&expected));
        }
        // A made-up uid has no entry — fail closed, no panic.
        assert!(matches!(
            account_home_for_uid(u32::MAX),
            Err(SysError::AccountNotFound(_))
        ));
    }

    #[test]
    fn lookup_by_uid_and_by_name_agree() {
        let by_uid = lookup_account_by_uid(effective_uid()).expect("passwd entry for self");
        let by_name =
            lookup_account_by_name(&by_uid.name).expect("getpwnam_r finds the same account");
        assert_eq!(by_uid, by_name);
        assert_eq!(by_name.uid, effective_uid());
        assert_eq!(account_home_for_uid(by_name.uid), Ok(by_name.home.clone()));
    }

    #[test]
    fn lookup_by_name_rejects_bad_names() {
        // Unknown account: fail closed naming the account.
        assert!(matches!(
            lookup_account_by_name("egl-no-such-account-egl673"),
            Err(SysError::AccountNameNotFound(name)) if name == "egl-no-such-account-egl673"
        ));
        // An embedded NUL must never reach getpwnam_r (it would
        // truncate the C string and could match the wrong account).
        assert!(matches!(
            lookup_account_by_name("root\0evil"),
            Err(SysError::AccountNameNotFound(name)) if name == "root\0evil"
        ));
        assert!(matches!(
            lookup_account_by_name(""),
            Err(SysError::AccountNameNotFound(name)) if name.is_empty()
        ));
    }

    #[test]
    fn resolve_engine_account_gates_test_mode_on_allow_non_root() {
        // Production: the mock overrides are present but must be
        // ignored completely — the real passwd entry wins.
        let production = env_from(&[
            ("EGRESSLOCK_KIT_ALLOW_NON_ROOT", "0"),
            ("ARCMOCK_PASSWD_HOME", "/nonexistent/egl673-mock-home"),
            ("ARCMOCK_PASSWD_MISSING", "1"),
        ]);
        let resolved = resolve_engine_account(production).expect("real lookup in production");
        assert_eq!(
            resolved,
            lookup_account_by_uid(effective_uid()).expect("passwd entry for self")
        );

        let unset: &[(&str, &str)] = &[];
        assert_eq!(
            resolve_engine_account(env_from(unset)).expect("real lookup"),
            lookup_account_by_uid(effective_uid()).expect("passwd entry for self")
        );
    }

    #[test]
    fn resolve_engine_account_honors_test_mode_overrides() {
        // Test mode: ARCMOCK_PASSWD_MISSING wins first.
        let missing = env_from(&[
            ("EGRESSLOCK_KIT_ALLOW_NON_ROOT", "1"),
            ("ARCMOCK_PASSWD_MISSING", "1"),
            ("ARCMOCK_PASSWD_HOME", "/ignored"),
        ]);
        assert!(matches!(
            resolve_engine_account(missing),
            Err(SysError::AccountNotFound(uid)) if uid == effective_uid()
        ));

        // Test mode with a home override: the synthetic identity.
        let home = env_from(&[
            ("EGRESSLOCK_KIT_ALLOW_NON_ROOT", "1"),
            ("ARCMOCK_PASSWD_HOME", "/var/tmp/egl673-mock-home"),
        ]);
        let resolved = resolve_engine_account(home).expect("synthetic test identity");
        assert_eq!(resolved.name, "testuser");
        assert_eq!(resolved.uid, effective_uid());
        assert_eq!(resolved.gid, effective_gid());
        assert_eq!(resolved.home, Path::new("/var/tmp/egl673-mock-home"));

        // Test mode with neither override set: the real lookup.
        let bare = env_from(&[("EGRESSLOCK_KIT_ALLOW_NON_ROOT", "1")]);
        assert_eq!(
            resolve_engine_account(bare).expect("real lookup in test mode"),
            lookup_account_by_uid(effective_uid()).expect("passwd entry for self")
        );
    }

    #[test]
    fn state_paths_join_under_the_account_home() {
        let home = Path::new("/home/egl-user");
        assert_eq!(
            engine_state_dir(home),
            Path::new("/home/egl-user/.local/state/egresslock")
        );
        assert_eq!(
            engine_lock_path(home),
            Path::new("/home/egl-user/.local/state/egresslock/engine.lock")
        );
        assert_eq!(
            log_cap_lock_path(home),
            Path::new("/home/egl-user/.local/state/egresslock/log-cap.lock")
        );
        assert_eq!(
            engine_lock_path(home).parent(),
            Some(Path::new("/home/egl-user/.local/state/egresslock"))
        );
        assert_eq!(
            profile_state_dir(home, "main"),
            Path::new("/home/egl-user/.local/state/egresslock/profiles/main")
        );
        assert_eq!(
            pin_record_path(home, "main"),
            Path::new("/home/egl-user/.local/state/egresslock/profiles/main/pins")
        );
        assert_eq!(
            revoke_pending_path(home, "main"),
            Path::new("/home/egl-user/.local/state/egresslock/profiles/main/revoke-pending")
        );
        assert_eq!(
            gateway_build_log_path(home),
            Path::new("/home/egl-user/.local/state/egresslock/gateway-build.log")
        );
    }

    #[test]
    fn iso8601_matches_the_date_is_shape() {
        // Deterministic zones: fix TZ before any localtime_r use.
        // This is the only test in the workspace that reads the
        // process timezone, so there is no concurrent TZ access.
        std::env::set_var("TZ", "UTC");
        refresh_timezone_rules();
        assert_eq!(format_iso8601_local(0), "1970-01-01T00:00:00+00:00");
        assert_eq!(
            format_iso8601_local(1_700_000_000),
            "2023-11-14T22:13:20+00:00"
        );

        // A zone with a negative whole-hour offset pins the sign and
        // the ±HH:MM rendering (mirrors `date -Is` on that host).
        std::env::set_var("TZ", "America/New_York");
        refresh_timezone_rules();
        assert_eq!(format_iso8601_local(0), "1969-12-31T19:00:00-05:00");

        // A zone with a positive non-zero offset.
        std::env::set_var("TZ", "Asia/Tokyo");
        refresh_timezone_rules();
        assert_eq!(format_iso8601_local(0), "1970-01-01T09:00:00+09:00");

        std::env::remove_var("TZ");
        refresh_timezone_rules();
    }

    #[test]
    fn iso8601_utc_fallback_covers_the_full_range() {
        assert_eq!(format_iso8601_utc(0), "1970-01-01T00:00:00+00:00");
        assert_eq!(format_iso8601_utc(-1), "1969-12-31T23:59:59+00:00");
        assert_eq!(
            format_iso8601_utc(1_700_000_000),
            "2023-11-14T22:13:20+00:00"
        );
        // Far past/future stays well-formed instead of panicking.
        assert!(format_iso8601_utc(i64::MIN).starts_with('-'));
        assert!(format_iso8601_utc(i64::MAX).contains('+'));
    }

    #[test]
    fn signal_child_pid_refuses_process_group_pids() {
        use super::{signal_child_pid, ProcessSignal};
        // pid 0 would signal the caller's whole process group; the
        // u32 > i32::MAX shapes become negative c_ints (group pids).
        for bad in [0u32, u32::MAX, (i32::MAX as u32) + 1] {
            assert_eq!(
                signal_child_pid(bad, ProcessSignal::Terminate),
                Err(SysError::Errno(22)),
                "pid {bad} must be refused as EINVAL"
            );
            assert_eq!(
                signal_child_pid(bad, ProcessSignal::Kill),
                Err(SysError::Errno(22))
            );
        }
        // The first legal pid above the guard line still works shape-wise
        // (it addresses a nonexistent process — ESRCH is Ok).
        assert_eq!(
            signal_child_pid(i32::MAX as u32, ProcessSignal::Terminate),
            Ok(())
        );
    }

    #[test]
    fn signal_process_group_refuses_pid_zero_and_out_of_range() {
        use super::{signal_process_group, ProcessSignal};
        for bad in [0u32, u32::MAX, (i32::MAX as u32) + 1] {
            assert_eq!(
                signal_process_group(bad, ProcessSignal::Terminate),
                Err(SysError::Errno(22)),
                "pgid {bad} must be refused as EINVAL"
            );
        }
        // A nonexistent-but-legal group is already gone: ESRCH -> Ok.
        assert_eq!(
            signal_process_group(i32::MAX as u32, ProcessSignal::Terminate),
            Ok(())
        );
    }

    #[test]
    fn signal_process_group_delivers_to_the_group_leader() {
        use super::{signal_process_group, ProcessSignal};
        use std::os::unix::process::{CommandExt, ExitStatusExt};
        use std::process::Command;
        let mut child = Command::new("/bin/sh")
            .arg("-c")
            .arg("exec sleep 30")
            .process_group(0)
            .spawn()
            .expect("spawn group leader");
        let pgid = child.id();
        signal_process_group(pgid, ProcessSignal::Terminate).expect("SIGTERM to the group");
        let status = child.wait().expect("wait group leader");
        assert_eq!(status.signal(), Some(15));
    }

    #[test]
    fn signal_child_pid_treats_a_reaped_child_as_done() {
        use super::{signal_child_pid, ProcessSignal};
        use std::process::Command;
        let mut child = Command::new("/bin/sh")
            .arg("-c")
            .arg("exit 0")
            .spawn()
            .expect("spawn short-lived child");
        let pid = child.id();
        let _ = child.wait();
        // The pid is gone; ESRCH must surface as Ok (idempotent kill).
        assert_eq!(signal_child_pid(pid, ProcessSignal::Kill), Ok(()));
        assert_eq!(signal_child_pid(pid, ProcessSignal::Terminate), Ok(()));
    }

    #[test]
    fn signal_child_pid_delivers_sigterm_and_sigkill() {
        use super::{signal_child_pid, ProcessSignal};
        use std::os::unix::process::ExitStatusExt;
        use std::process::Command;
        // A prompt child dies to SIGTERM (signal 15).
        let mut child = Command::new("/bin/sh")
            .arg("-c")
            .arg("sleep 30")
            .spawn()
            .expect("spawn sigterm child");
        signal_child_pid(child.id(), ProcessSignal::Terminate).expect("SIGTERM delivered");
        let status = child.wait().expect("wait sigterm child");
        assert_eq!(status.signal(), Some(15), "child died to SIGTERM");

        // A SIGTERM-ignoring child survives TERM and dies to SIGKILL
        // (signal 9) — the `timeout -k 1` escalation order. The child
        // writes a readiness mark AFTER installing its trap: a TERM
        // sent before execve finishes lands on the default
        // disposition (execve keeps the signal pending), which would
        // make this a spawn-race test instead of an ignore test.
        let mark = std::env::temp_dir().join(format!(
            "egl-signal-ready-{}-{}",
            std::process::id(),
            line!()
        ));
        let script = format!("trap '' TERM; echo ready > '{}'; sleep 30", mark.display());
        let mut child = Command::new("/bin/sh")
            .arg("-c")
            .arg(&script)
            .spawn()
            .expect("spawn sigkill child");
        let mut ready = false;
        for _ in 0..200 {
            if mark.exists() {
                ready = true;
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        assert!(ready, "sigkill child never reported its trap installed");
        signal_child_pid(child.id(), ProcessSignal::Terminate).expect("SIGTERM delivered");
        std::thread::sleep(std::time::Duration::from_millis(100));
        let still_alive = child.try_wait().expect("try_wait sigkill child");
        assert!(still_alive.is_none(), "child ignored SIGTERM");
        signal_child_pid(child.id(), ProcessSignal::Kill).expect("SIGKILL delivered");
        let status = child.wait().expect("wait sigkill child");
        assert_eq!(status.signal(), Some(9), "child died to SIGKILL");
        let _ = std::fs::remove_file(&mark);
    }

    // --- Chunk 1.7a: setup account + privilege drop (EGL-691) ---

    #[test]
    fn resolve_setup_account_production_ignores_the_hook() {
        // Production (unset test flag) always resolves the passwd
        // account and reports the ignored hook.
        let env = env_from(&[
            ("EGRESSLOCK_KIT_ALLOW_NON_ROOT", "0"),
            ("EGRESSLOCK_ACCOUNT_HOME", "/tmp/ignored"),
        ]);
        let resolved = resolve_setup_account("root", false, env).expect("root resolves");
        assert_eq!(resolved.account.name, "root");
        assert_eq!(resolved.account.uid, 0);
        assert_eq!(
            resolved.ignored_account_home_hook.as_deref(),
            Some("EGRESSLOCK_ACCOUNT_HOME")
        );
        assert!(!resolved.non_root_test_mode);

        // An empty hook is silent.
        let env = env_from(&[("EGRESSLOCK_ACCOUNT_HOME", "")]);
        let resolved = resolve_setup_account("root", false, env).expect("root resolves");
        assert!(resolved.ignored_account_home_hook.is_none());

        // Unknown account is the frozen line.
        let env = env_from(&[]);
        let err = resolve_setup_account("egl691-no-such", false, env).unwrap_err();
        assert_eq!(
            err.to_setup_line(),
            "egresslock-setup: no such account: egl691-no-such"
        );
    }

    #[test]
    fn resolve_setup_account_non_root_test_mode_uses_the_hook() {
        if effective_uid() == 0 {
            // The root branch above is authoritative; this shape is
            // only reachable for a non-root harness.
            return;
        }
        let env = env_from(&[
            ("EGRESSLOCK_KIT_ALLOW_NON_ROOT", "1"),
            ("EGRESSLOCK_ACCOUNT_HOME", "/tmp/egl691-test-home"),
        ]);
        let resolved = resolve_setup_account("virtual", true, env).expect("synthetic identity");
        assert_eq!(resolved.account.name, "virtual");
        assert_eq!(resolved.account.uid, effective_uid());
        assert_eq!(resolved.account.gid, effective_gid());
        assert_eq!(resolved.account.home, Path::new("/tmp/egl691-test-home"));
        assert!(resolved.non_root_test_mode);
        assert!(resolved.ignored_account_home_hook.is_none());

        // Missing or empty hook fails closed with the frozen line.
        for table in [
            vec![("EGRESSLOCK_KIT_ALLOW_NON_ROOT", "1")],
            vec![
                ("EGRESSLOCK_KIT_ALLOW_NON_ROOT", "1"),
                ("EGRESSLOCK_ACCOUNT_HOME", ""),
            ],
        ] {
            let env = env_from(&table);
            let err = resolve_setup_account("virtual", true, env).unwrap_err();
            assert_eq!(
                err.to_setup_line(),
                "egresslock-setup: non-root test mode requires EGRESSLOCK_ACCOUNT_HOME"
            );
        }
    }

    /// True when this process can switch to at least one real uid
    /// other than 0 (a full root uid map). A single-uid user namespace
    /// (`unshare -r`) maps only the caller's uid; root-venue tests that
    /// drop to `nobody`/uid 12345 are not executable there.
    fn a_second_uid_is_mapped() -> bool {
        std::fs::read_to_string("/proc/self/uid_map").is_ok_and(|text| {
            text.lines().any(|line| {
                let fields: Vec<&str> = line.split_whitespace().collect();
                fields.len() == 3 && fields[2].parse::<u64>().is_ok_and(|count| count > 1)
            })
        })
    }

    #[test]
    fn account_exec_test_mode_sanitizes_env_and_chdirs() {
        if effective_uid() == 0 {
            // EGL-691 F20 (EGL-702): under uid 0 the F13 gate takes
            // the real credential-drop path instead of the non-root
            // kit hook this fixture pins. The venue cannot exercise
            // the hook — skip, never fail.
            return;
        }
        use std::process::Command;
        let base = std::env::temp_dir().join(format!("egl691-exec-{}", std::process::id()));
        let home = base.join("home");
        std::fs::create_dir_all(&home).expect("home");
        // A caller CWD the account cannot traverse: if the runner
        // leaked it instead of chdir-ing, the child would fail.
        let private_cwd = base.join("private-cwd");
        std::fs::create_dir_all(&private_cwd).expect("cwd");
        // (chmod only matters when we are not root; the chdir proof is
        // still that the child's `pwd` is the home.)
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&private_cwd, std::fs::Permissions::from_mode(0o700))
            .expect("chmod cwd");

        let account = AccountIdentity {
            name: "egl691-testuser".to_owned(),
            uid: effective_uid(),
            gid: effective_gid(),
            home: home.clone(),
        };
        let exec = AccountExec::new(account, true);
        let mut cmd = Command::new("/bin/sh");
        cmd.args([
            "-c",
            "printf '%s|%s|%s|%s|%s|%s|%s' \"$PWD\" \"$HOME\" \"$USER\" \"$LOGNAME\" \
             \"$XDG_RUNTIME_DIR\" \"$ARCMOCK_PASSWD_HOME\" \"$EGRESSLOCK_KIT_ALLOW_NON_ROOT\"",
        ]);
        // Set the inaccessible caller CWD first; `configure` must
        // replace it with the account home.
        cmd.current_dir(&private_cwd);
        exec.configure(&mut cmd, None).expect("configure");
        let output = cmd.output().expect("run child");
        assert!(output.status.success(), "{output:?}");
        let text = String::from_utf8(output.stdout).expect("utf8");
        assert_eq!(
            text,
            format!(
                "{}|{}|{}|{}|/run/user/{}|{}|1",
                home.display(),
                home.display(),
                "egl691-testuser",
                "egl691-testuser",
                effective_uid(),
                home.display()
            )
        );
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn account_can_read_respects_the_account() {
        let base = std::env::temp_dir().join(format!("egl691-read-{}", std::process::id()));
        std::fs::create_dir_all(&base).expect("base");
        use std::os::unix::fs::PermissionsExt;
        let readable = base.join("readable");
        let unreadable = base.join("unreadable");
        std::fs::write(&readable, "ok").expect("readable");
        std::fs::write(&unreadable, "no").expect("unreadable");
        std::fs::set_permissions(&readable, std::fs::Permissions::from_mode(0o600)).expect("0600");
        std::fs::set_permissions(&unreadable, std::fs::Permissions::from_mode(0o000))
            .expect("0000");
        let account = AccountIdentity {
            name: lookup_account_by_uid(effective_uid()).expect("self").name,
            uid: effective_uid(),
            gid: effective_gid(),
            home: base.clone(),
        };
        assert!(account_can_read(&readable, &account));
        if effective_uid() != 0 {
            assert!(!account_can_read(&unreadable, &account));
        }
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn account_can_traverse_checks_search_permission() {
        // F8: a directory's `R_OK` and `X_OK` differ, and the writers
        // need search permission to open a pair by name. `0400` is the
        // false-accept state (readable, untraversable) and `0100` the
        // false-refuse state (traversable, unreadable).
        let base = std::env::temp_dir().join(format!("egl691-traverse-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(&base).expect("base");
        use std::os::unix::fs::PermissionsExt;
        let readable_only = base.join("readable-only");
        let traverse_only = base.join("traverse-only");
        std::fs::create_dir(&readable_only).expect("readable-only dir");
        std::fs::create_dir(&traverse_only).expect("traverse-only dir");
        std::fs::set_permissions(&readable_only, std::fs::Permissions::from_mode(0o400))
            .expect("0400");
        std::fs::set_permissions(&traverse_only, std::fs::Permissions::from_mode(0o100))
            .expect("0100");
        let account = AccountIdentity {
            name: lookup_account_by_uid(effective_uid()).expect("self").name,
            uid: effective_uid(),
            gid: effective_gid(),
            home: base.clone(),
        };
        if effective_uid() != 0 {
            assert!(
                !account_can_traverse(&readable_only, &account),
                "0400 has no search bit"
            );
            assert!(
                account_can_traverse(&traverse_only, &account),
                "0100 is traversable"
            );
        }
        std::fs::set_permissions(&readable_only, std::fs::Permissions::from_mode(0o700))
            .expect("restore");
        std::fs::set_permissions(&traverse_only, std::fs::Permissions::from_mode(0o700))
            .expect("restore");
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn account_can_write_checks_write_permission() {
        // The step-4 build-log guard: the log is opened by the caller
        // (root under `sudo`), so the account's own `W_OK` is the
        // predicate the frozen account-side redirection applies.
        let base = std::env::temp_dir().join(format!("egl693-write-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(&base).expect("base");
        use std::os::unix::fs::PermissionsExt;
        let writable = base.join("writable");
        let readonly = base.join("readonly");
        std::fs::write(&writable, "ok").expect("writable");
        std::fs::write(&readonly, "no").expect("readonly");
        std::fs::set_permissions(&writable, std::fs::Permissions::from_mode(0o600)).expect("0600");
        std::fs::set_permissions(&readonly, std::fs::Permissions::from_mode(0o400)).expect("0400");
        let account = AccountIdentity {
            name: lookup_account_by_uid(effective_uid()).expect("self").name,
            uid: effective_uid(),
            gid: effective_gid(),
            home: base.clone(),
        };
        assert!(account_can_write(&writable, &account));
        if effective_uid() != 0 {
            assert!(
                !account_can_write(&readonly, &account),
                "0400 is not writable"
            );
        }
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn root_euid_forces_the_drop_path_even_in_test_mode() {
        // F13: `non_root_test_mode = true` must not bypass the root
        // privilege drop / mount-overlay path. The euid seam simulates
        // root from this (normally unprivileged) test process: the old
        // order early-returned into `ARCMOCK_PASSWD_HOME` mode and
        // refused an overlay with `OverlayRequiresRoot`.
        use std::process::Command;
        let base = std::env::temp_dir().join(format!("egl691-rootgate-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let home = base.join("home");
        std::fs::create_dir_all(&home).expect("home");
        let self_account = lookup_account_by_uid(effective_uid()).expect("passwd entry for self");
        let account = AccountIdentity {
            name: self_account.name,
            uid: effective_uid(),
            gid: effective_gid(),
            home: home.clone(),
        };
        let exec = AccountExec::new(account, true);

        let mut cmd = Command::new("/bin/sh");
        exec.configure_for_euid(&mut cmd, None, 0)
            .expect("root euid takes the drop path, not the kit hook");
        let envs: Vec<String> = cmd
            .get_envs()
            .map(|(key, value)| {
                format!(
                    "{}={}",
                    key.to_string_lossy(),
                    value
                        .map(|v| v.to_string_lossy().into_owned())
                        .unwrap_or_default()
                )
            })
            .collect();
        for forbidden in ["ARCMOCK_PASSWD_HOME=", "EGRESSLOCK_KIT_ALLOW_NON_ROOT="] {
            assert!(
                !envs.iter().any(|entry| entry.starts_with(forbidden)),
                "root must not enter the virtual-passwd hook: {envs:?}"
            );
        }
        if effective_uid() != 0 {
            // The pre_exec credential drop really ran: as an
            // unprivileged process `setgroups` fails with the
            // documented 126 sentinel. The old order exited 0 with the
            // hook environment instead.
            let output = cmd.output().expect("run child");
            assert_eq!(
                output.status.code(),
                Some(126),
                "root path must attempt the credential drop: {output:?}"
            );
        } else {
            // Root venue: the child either completes the real drop
            // (and sees no hook env) or, in a single-uid user
            // namespace where `setgroups` is denied, fails closed
            // with 126. The old order ran successfully WITH the hook.
            let mut cmd = Command::new("/bin/sh");
            cmd.args(["-c", "printf '%s' \"${ARCMOCK_PASSWD_HOME:-none}\""]);
            exec.configure_for_euid(&mut cmd, None, 0)
                .expect("configure the root drop");
            let output = cmd.output().expect("run child");
            match output.status.code() {
                Some(0) => assert_eq!(
                    String::from_utf8_lossy(&output.stdout),
                    "none",
                    "the real drop must not inject the hook env: {output:?}"
                ),
                Some(126) => {}
                other => panic!("unexpected root drop status {other:?}: {output:?}"),
            }
        }

        // The root-only mount-overlay path is selected as well (the
        // old order returned `OverlayRequiresRoot` while the hook was
        // on).
        let stage = base.join("stage");
        let target = base.join("target");
        std::fs::create_dir_all(&stage).expect("stage");
        std::fs::create_dir_all(&target).expect("target");
        let overlay = MountOverlay { stage, target };
        let mut cmd = Command::new("/bin/sh");
        exec.configure_for_euid(&mut cmd, Some(&overlay), 0)
            .expect("root euid selects the mount-overlay path");
        if effective_uid() != 0 {
            // `unshare(CLONE_NEWNS)` (or the drop) fails closed with
            // the documented 125/126 sentinel, never the hook path.
            let output = cmd.output().expect("run overlay child");
            assert!(
                matches!(output.status.code(), Some(125 | 126)),
                "root overlay path must attempt the namespace/drop: {output:?}"
            );
        }
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn root_privilege_drop_and_mount_overlay_are_real() {
        if effective_uid() != 0 || !a_second_uid_is_mapped() {
            // Root-gated evidence; the non-root suite still proves
            // the decision gates and the sanitized environment. A
            // single-uid user namespace (e.g. `unshare -r`) maps only
            // the caller's uid, so a drop to `nobody` cannot be
            // observed there — the venue, not the code (EGL-691 F20).
            return;
        }
        use std::os::unix::fs::PermissionsExt;
        use std::process::Command;
        let Some(mut nobody) = lookup_account_by_name("nobody").ok() else {
            return;
        };
        // F16: Debian/Ubuntu passwd gives `nobody` the `/nonexistent`
        // home, which would fail the post-drop `chdir` (`_exit(126)`)
        // before any assertion. Clone the identity with a freshly
        // created 0755 home instead, and keep the scratch traversable
        // for `nobody` regardless of the caller's umask.
        let base = std::env::temp_dir().join(format!("egl691-overlay-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let home = base.join("home");
        std::fs::create_dir_all(&home).expect("home");
        for dir in [&base, &home] {
            std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o755))
                .expect("chmod scratch");
        }
        nobody.home = home.clone();
        let exec = AccountExec::new(nobody.clone(), false);
        let mut cmd = Command::new("/bin/sh");
        cmd.args([
            "-c",
            "printf '%s|%s|%s|%s' \"$(id -ru)\" \"$(id -rg)\" \"$(id -G)\" \"$PWD\"",
        ]);
        exec.configure(&mut cmd, None).expect("configure");
        let output = cmd.output().expect("run dropped child");
        assert!(output.status.success(), "{output:?}");
        let text = String::from_utf8_lossy(&output.stdout);
        assert!(
            text.starts_with(&format!("{}|{}|", nobody.uid, nobody.gid)),
            "{text}"
        );
        assert!(text.contains(&nobody.home.display().to_string()), "{text}");
        // F16: the supplementary root group must be gone after the
        // drop (`id -G` lists every group, including the primary).
        let groups = text.split('|').nth(2).unwrap_or_default();
        assert!(
            !groups.split_whitespace().any(|gid| gid == "0"),
            "supplementary root group survived the drop: {text}"
        );

        // Mount overlay: the child must see the staged bytes at the
        // live target path, and the host target stays untouched.
        let stage = base.join("stage");
        let target = base.join("target");
        std::fs::create_dir_all(&stage).expect("stage");
        std::fs::create_dir_all(&target).expect("target");
        for dir in [&stage, &target] {
            std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o755))
                .expect("chmod overlay dirs");
        }
        std::fs::write(stage.join("marker"), "staged").expect("stage marker");
        std::fs::write(target.join("marker"), "live").expect("target marker");
        for marker in [stage.join("marker"), target.join("marker")] {
            std::fs::set_permissions(&marker, std::fs::Permissions::from_mode(0o644))
                .expect("chmod marker");
        }
        let overlay = MountOverlay {
            stage: stage.clone(),
            target: target.clone(),
        };
        let mut cmd = Command::new("/bin/sh");
        cmd.args(["-c", &format!("cat {}", target.join("marker").display())]);
        let exec = AccountExec::new(nobody, false);
        exec.configure(&mut cmd, Some(&overlay)).expect("configure");
        let output = cmd.output().expect("run overlay child");
        if output.status.code() == Some(125) {
            // The host denies CLONE_NEWNS (unprivileged container):
            // the sentinel path is the documented fail-closed shape.
            let _ = std::fs::remove_dir_all(&base);
            return;
        }
        assert!(output.status.success(), "{output:?}");
        assert_eq!(String::from_utf8_lossy(&output.stdout).trim(), "staged");
        assert_eq!(
            std::fs::read_to_string(target.join("marker")).expect("live marker"),
            "live"
        );
        let _ = std::fs::remove_dir_all(&base);
    }
}
