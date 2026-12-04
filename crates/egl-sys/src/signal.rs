//! Async-signal-safe cleanup registry (EGL-701 D1).
//!
//! The frozen engine's cleanup machinery is trap-driven: `cmd_ensure`,
//! `cmd_allow` and `cmd_disallow` arm EXIT/INT/HUP/TERM traps, so an
//! interrupted run still puts the allowlist pre-image back, removes its
//! private staging directory, and names the state. The Rust port's
//! `Drop` guards and [`crate::fs::TempFileGuard`] are only reached on a
//! normal return — a signal kills the process with the kernel's default
//! disposition and skips every destructor.
//!
//! This module is the signal-time equivalent of those traps:
//!
//! - a fixed table of [`MAX_SIGNAL_SLOTS`] cleanup slots, each holding
//!   pre-encoded fixed-size paths and stderr messages;
//! - two process-wide `AtomicU8` bitmasks: `ALLOCATED_MASK` (normal
//!   thread slot ownership) and `ACTIVE_MASK` (handler visibility);
//! - one handler installed for `SIGINT`/`SIGTERM`/`SIGHUP`/`SIGQUIT`
//!   whose body performs only `signal-safety(7)` calls — `unlink`,
//!   `rmdir`, `rename`, `write`, `sigaction`, `sigprocmask`, `raise`,
//!   `_exit` — then restores `SIG_DFL` and re-raises, preserving
//!   `WIFSIGNALED` and `$? == 128 + signal`.
//!
//! Arming protocol (normal thread): claim a free bit in
//! `ALLOCATED_MASK`, populate every fixed buffer, then publish the slot
//! with `ACTIVE_MASK.fetch_or(1 << i, Ordering::Release)`. A signal
//! before the publish ignores the slot; after it, every byte is
//! visible. Disarming clears `ACTIVE_MASK` first (`AcqRel`), then
//! releases `ALLOCATED_MASK`, so the handler never observes a slot
//! being rewritten. The buffers are arrays of `AtomicU8`, not plain
//! bytes: the handler and the interrupted thread then access the same
//! memory with defined ordering instead of a data race.
//!
//! The handler skips any signal whose current disposition is `SIG_IGN`
//! (the POSIX `&` background-job mask for `SIGINT`/`SIGQUIT`), matching
//! the frozen `test-engine.sh` `SIG_IGN` leg. Every public constructor
//! is best-effort: a path that cannot fit in the fixed buffer, or a
//! full table, simply leaves that resource on its normal `Drop` path.

use std::ffi::{c_char, c_int, c_void};
use std::os::unix::ffi::OsStrExt;
use std::path::Path;
use std::ptr;
use std::sync::atomic::{AtomicBool, AtomicU8, AtomicUsize, Ordering};
use std::sync::Once;

/// How many cleanup resources may be armed at once. The deepest
/// staging window is the disallow rewrite: the private stage, its
/// `candidate`, and (after the commit) the pre-image restore guard —
/// plus one atomic-write temp. Four covers every in-flight set;
/// a fifth arm is silently left to `Drop`.
pub const MAX_SIGNAL_SLOTS: usize = 4;

/// The fixed path length: `PATH_MAX` on Linux is 4096 including NUL.
const PATH_LEN: usize = 4096;
/// The fixed stderr-message length (pre-formatted at arm time).
const MSG_LEN: usize = 768;

/// `SIGINT` (same number on every Linux arch).
const SIGINT: c_int = 2;
/// `SIGQUIT`.
const SIGQUIT: c_int = 3;
/// `SIGHUP`.
const SIGHUP: c_int = 1;
/// `SIGTERM`.
const SIGTERM: c_int = 15;

/// The kernel's default-disposition sentinel word.
const SIG_DFL: usize = 0;
/// The kernel's ignore-disposition sentinel word.
const SIG_IGN: usize = 1;

/// `SIG_UNBLOCK` for [`sigprocmask`].
const SIG_UNBLOCK: c_int = 1;

/// `STDERR_FILENO`.
const STDERR_FILENO: c_int = 2;

/// The slot payload kinds. `0` is an unpopulated/released slot; a
/// non-zero kind is written before the slot's `ACTIVE` bit.
const KIND_EMPTY: u8 = 0;
const KIND_UNLINK_FILE: u8 = 1;
const KIND_STAGE_DIR: u8 = 2;
const KIND_DISALLOW_RESTORE: u8 = 3;

/// One pre-allocated cleanup slot. Every field is atomic so the
/// signal handler and normal thread share it with defined ordering.
struct SignalSlot {
    path_a: [AtomicU8; PATH_LEN],
    path_b: [AtomicU8; PATH_LEN],
    path_c: [AtomicU8; PATH_LEN],
    msg_ok: [AtomicU8; MSG_LEN],
    msg_ok_len: AtomicUsize,
    msg_err: [AtomicU8; MSG_LEN],
    msg_err_len: AtomicUsize,
    kind: AtomicU8,
}

impl SignalSlot {
    const fn new() -> Self {
        Self {
            path_a: [const { AtomicU8::new(0) }; PATH_LEN],
            path_b: [const { AtomicU8::new(0) }; PATH_LEN],
            path_c: [const { AtomicU8::new(0) }; PATH_LEN],
            msg_ok: [const { AtomicU8::new(0) }; MSG_LEN],
            msg_ok_len: AtomicUsize::new(0),
            msg_err: [const { AtomicU8::new(0) }; MSG_LEN],
            msg_err_len: AtomicUsize::new(0),
            kind: AtomicU8::new(KIND_EMPTY),
        }
    }

    fn clear(&self) {
        for byte in &self.path_a {
            byte.store(0, Ordering::Relaxed);
        }
        for byte in &self.path_b {
            byte.store(0, Ordering::Relaxed);
        }
        for byte in &self.path_c {
            byte.store(0, Ordering::Relaxed);
        }
        for byte in &self.msg_ok {
            byte.store(0, Ordering::Relaxed);
        }
        for byte in &self.msg_err {
            byte.store(0, Ordering::Relaxed);
        }
        self.msg_ok_len.store(0, Ordering::Relaxed);
        self.msg_err_len.store(0, Ordering::Relaxed);
        self.kind.store(KIND_EMPTY, Ordering::Relaxed);
    }
}

/// The fixed slot table. `static` so the handler can reach it without
/// allocation or locking.
static SLOTS: [SignalSlot; MAX_SIGNAL_SLOTS] = [
    SignalSlot::new(),
    SignalSlot::new(),
    SignalSlot::new(),
    SignalSlot::new(),
];

/// Slot ownership (normal thread): one bit per reserved slot.
static ALLOCATED_MASK: AtomicU8 = AtomicU8::new(0);
/// Slot visibility (handler): one bit per fully populated slot.
static ACTIVE_MASK: AtomicU8 = AtomicU8::new(0);
/// Re-entry guard for the handler (a second, different signal while
/// one cleanup body is running).
static IN_HANDLER: AtomicBool = AtomicBool::new(false);
/// One-shot handler installation.
static INSTALL: Once = Once::new();

/// The libc `sigset_t` Linux layout (128 bytes on every supported
/// arch/target; only used empty or with one bit added).
#[repr(C)]
struct SigSet {
    bits: [u64; 16],
}

impl SigSet {
    const fn empty() -> Self {
        Self { bits: [0; 16] }
    }
}

/// The libc `struct sigaction` layout shared by glibc and musl on the
/// supported targets: handler union word, 128-byte signal set, flags,
/// restorer. Only the handler word and flags are ever read/written.
#[repr(C)]
struct SigAction {
    sa_sigaction: usize,
    sa_mask: SigSet,
    sa_flags: c_int,
    sa_restorer: usize,
}

impl SigAction {
    const fn with_handler(handler: usize) -> Self {
        Self {
            sa_sigaction: handler,
            sa_mask: SigSet::empty(),
            sa_flags: 0,
            sa_restorer: 0,
        }
    }
}

extern "C" {
    fn sigaction(sig: c_int, act: *const SigAction, oldact: *mut SigAction) -> c_int;
    fn sigemptyset(set: *mut SigSet) -> c_int;
    fn sigaddset(set: *mut SigSet, sig: c_int) -> c_int;
    fn sigprocmask(how: c_int, set: *const SigSet, oldset: *mut SigSet) -> c_int;
    fn raise(sig: c_int) -> c_int;
    fn _exit(status: c_int) -> !;
    fn unlink(path: *const c_char) -> c_int;
    fn rmdir(path: *const c_char) -> c_int;
    fn rename(old: *const c_char, new: *const c_char) -> c_int;
    fn write(fd: c_int, buf: *const c_void, count: usize) -> isize;
}

/// Install the one handler for each tracked signal, preserving an
/// inherited `SIG_IGN` disposition (POSIX background `&` masks
/// `SIGINT`/`SIGQUIT`; pinned by the frozen suite).
fn install_handlers() {
    INSTALL.call_once(|| {
        let handler = handle_termination_signal as extern "C" fn(c_int) as usize;
        for sig in [SIGHUP, SIGINT, SIGQUIT, SIGTERM] {
            let mut old = SigAction::with_handler(SIG_DFL);
            // SAFETY: `sigaction` with a NULL `act` only reads the
            // current disposition into `old`; `old` is a live, fully
            // initialized `struct sigaction`.
            let queried = unsafe { sigaction(sig, ptr::null(), &mut old) } == 0;
            if queried && old.sa_sigaction == SIG_IGN {
                continue;
            }
            let act = SigAction::with_handler(handler);
            // SAFETY: `act` is a live, fully initialized
            // `struct sigaction` whose handler is the `extern "C" fn`
            // below; the kernel copies it before `sigaction` returns.
            unsafe { sigaction(sig, &act, ptr::null_mut()) };
        }
    });
}

/// Copy `src` into the fixed `[AtomicU8]` path buffer, NUL-terminating
/// it. `false` when the path cannot fit (the caller then leaves the
/// resource to its normal `Drop`).
fn encode_path(dst: &[AtomicU8], src: &Path) -> bool {
    let bytes = src.as_os_str().as_bytes();
    if bytes.len() >= dst.len() || bytes.contains(&0) {
        return false;
    }
    // The whole buffer was cleared by `SignalSlot::clear`; write the
    // bytes and the terminator. Relaxed stores are ordered before the
    // ACTIVE release by the arming protocol.
    for (slot, byte) in dst.iter().zip(bytes.iter()) {
        slot.store(*byte, Ordering::Relaxed);
    }
    dst[bytes.len()].store(0, Ordering::Relaxed);
    true
}

/// Copy a pre-formatted stderr message into the fixed buffer. A
/// message longer than the slot is truncated: the cleanup itself must
/// stay armed even when an operator's argv/path spelling is unusually
/// long.
fn encode_msg(dst: &[AtomicU8], len: &AtomicUsize, src: &str) -> bool {
    let bytes = src.as_bytes();
    let keep = bytes.len().min(dst.len() - 1);
    for (slot, byte) in dst.iter().zip(bytes[..keep].iter()) {
        slot.store(*byte, Ordering::Relaxed);
    }
    len.store(keep, Ordering::Relaxed);
    true
}

/// Claim one free slot and publish it. `populate` runs while the slot
/// is allocated but not yet ACTIVE.
fn arm_slot(populate: impl FnOnce(&SignalSlot) -> bool) -> Option<SignalCleanup> {
    install_handlers();
    let mask = (1u8 << MAX_SIGNAL_SLOTS) - 1;
    let mut current = ALLOCATED_MASK.load(Ordering::Relaxed);
    let index = loop {
        let free = !current & mask;
        if free == 0 {
            return None;
        }
        let bit = free.trailing_zeros();
        match ALLOCATED_MASK.compare_exchange_weak(
            current,
            current | (1 << bit),
            Ordering::AcqRel,
            Ordering::Relaxed,
        ) {
            Ok(_) => break bit as usize,
            Err(seen) => current = seen,
        }
    };
    let slot = &SLOTS[index];
    slot.clear();
    if !populate(slot) {
        ALLOCATED_MASK.fetch_and(!(1 << index), Ordering::AcqRel);
        return None;
    }
    ACTIVE_MASK.fetch_or(1 << index, Ordering::Release);
    Some(SignalCleanup {
        index,
        active: true,
    })
}

/// One armed cleanup slot; `Drop` disarms it. Constructors are
/// best-effort and return `None` when the table is full or a path does
/// not fit.
pub struct SignalCleanup {
    index: usize,
    active: bool,
}

impl SignalCleanup {
    /// Unlink one temp file (`TempFileGuard`).
    #[must_use]
    pub fn unlink_file(path: &Path) -> Option<Self> {
        arm_slot(|slot| {
            if !encode_path(&slot.path_a, path) {
                return false;
            }
            slot.kind.store(KIND_UNLINK_FILE, Ordering::Relaxed);
            true
        })
    }

    /// Remove a private staging directory: unlink its known staged
    /// children, then `rmdir` the directory itself. `PrivateStageDir`
    /// pre-registers the fixed `candidate` name; the candidate's own
    /// `TempFileGuard` also arms (higher slot, processed first).
    #[must_use]
    pub fn stage_dir(dir: &Path, child: Option<&Path>) -> Option<Self> {
        arm_slot(|slot| {
            if !encode_path(&slot.path_a, dir) {
                return false;
            }
            if let Some(child) = child {
                if !encode_path(&slot.path_b, child) {
                    return false;
                }
            }
            slot.kind.store(KIND_STAGE_DIR, Ordering::Relaxed);
            true
        })
    }

    /// Restore the `disallow` pre-image on a signal: rename the
    /// hard-link backup onto the allowlist, then write the matching
    /// pre-formatted one-line S-P disclosure to stderr.
    #[must_use]
    pub fn disallow_restore(backup: &Path, target: &Path, ok: &str, err: &str) -> Option<Self> {
        arm_slot(|slot| {
            if !encode_path(&slot.path_a, backup) || !encode_path(&slot.path_b, target) {
                return false;
            }
            if !encode_msg(&slot.msg_ok, &slot.msg_ok_len, ok)
                || !encode_msg(&slot.msg_err, &slot.msg_err_len, err)
            {
                return false;
            }
            slot.kind.store(KIND_DISALLOW_RESTORE, Ordering::Relaxed);
            true
        })
    }

    /// Disarm this guard (also runs from `Drop`).
    pub fn disarm(&mut self) {
        if !self.active {
            return;
        }
        self.active = false;
        let bit = 1 << self.index;
        // Visibility first: the handler must never see a slot while
        // its buffers are being rewritten or released. Then release
        // the slot for reuse.
        ACTIVE_MASK.fetch_and(!bit, Ordering::AcqRel);
        ALLOCATED_MASK.fetch_and(!bit, Ordering::AcqRel);
    }
}

impl Drop for SignalCleanup {
    fn drop(&mut self) {
        self.disarm();
    }
}

/// The pointer to a non-empty fixed path buffer, or NULL.
fn path_ptr(slot: &SignalSlot, which: fn(&SignalSlot) -> &[AtomicU8; PATH_LEN]) -> *const c_char {
    let buf = which(slot);
    if buf[0].load(Ordering::Relaxed) == 0 {
        ptr::null()
    } else {
        buf.as_ptr().cast::<c_char>()
    }
}

/// Write one pre-formatted message slot to stderr (best effort; a
/// short write is not retried — the message is one line).
fn write_msg(buf: &[AtomicU8; MSG_LEN], len: &AtomicUsize) {
    let count = len.load(Ordering::Relaxed);
    if count > 0 {
        // SAFETY: `buf` is a live fixed array; `AtomicU8` has the same
        // size/alignment/validity as `u8`, and the handler only reads
        // the first `count` bytes that were stored before the slot's
        // ACTIVE release.
        unsafe { write(STDERR_FILENO, buf.as_ptr().cast::<c_void>(), count) };
    }
}

/// `fn` ordering: restore the default disposition, unblock the signal,
/// and re-raise so the process still dies `WIFSIGNALED` with
/// `$? == 128 + signal`. Falls back to `_exit(128 + signal)` if
/// `raise` returns.
extern "C" fn handle_termination_signal(sig: c_int) {
    if IN_HANDLER.swap(true, Ordering::Acquire) {
        // A second signal while a cleanup body is running: never run
        // a second cleanup pass re-entrantly.
        // SAFETY: `_exit` is async-signal-safe and never returns.
        unsafe { _exit(128 + sig) };
    }

    let active = ACTIVE_MASK.load(Ordering::Acquire);
    let mut index = MAX_SIGNAL_SLOTS;
    while index > 0 {
        index -= 1;
        if active & (1 << index) == 0 {
            continue;
        }
        let slot = &SLOTS[index];
        match slot.kind.load(Ordering::Relaxed) {
            KIND_UNLINK_FILE => {
                let path = path_ptr(slot, |s| &s.path_a);
                if !path.is_null() {
                    // SAFETY: `path` points at a NUL-terminated fixed
                    // buffer; `unlink` only reads it.
                    unsafe { unlink(path) };
                }
            }
            KIND_STAGE_DIR => {
                let child = path_ptr(slot, |s| &s.path_b);
                if !child.is_null() {
                    // SAFETY: NUL-terminated fixed buffer, read-only.
                    unsafe { unlink(child) };
                }
                let witness = path_ptr(slot, |s| &s.path_c);
                if !witness.is_null() {
                    // SAFETY: NUL-terminated fixed buffer, read-only.
                    unsafe { unlink(witness) };
                }
                let dir = path_ptr(slot, |s| &s.path_a);
                if !dir.is_null() {
                    // SAFETY: NUL-terminated fixed buffer, read-only.
                    unsafe { rmdir(dir) };
                }
            }
            KIND_DISALLOW_RESTORE => {
                let backup = path_ptr(slot, |s| &s.path_a);
                let target = path_ptr(slot, |s| &s.path_b);
                if !backup.is_null() && !target.is_null() {
                    // SAFETY: two NUL-terminated fixed buffers, read-only.
                    let restored = unsafe { rename(backup, target) } == 0;
                    if restored {
                        write_msg(&slot.msg_ok, &slot.msg_ok_len);
                    } else {
                        write_msg(&slot.msg_err, &slot.msg_err_len);
                    }
                }
            }
            _ => {}
        }
    }

    let act = SigAction::with_handler(SIG_DFL);
    // SAFETY: `act` is a live SIG_DFL action; no handler is called
    // after the disposition changes.
    unsafe { sigaction(sig, &act, ptr::null_mut()) };
    let mut set = SigSet::empty();
    // SAFETY: `set` is a live fixed sigset; these calls only write it.
    unsafe {
        sigemptyset(&mut set);
        sigaddset(&mut set, sig);
        sigprocmask(SIG_UNBLOCK, &set, ptr::null_mut());
        raise(sig);
        // `raise` only returns if the signal is still blocked or its
        // disposition is not `SIG_DFL` — never continue with cleanup
        // state half-consumed.
        _exit(128 + sig);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::os::unix::process::ExitStatusExt;
    use std::path::PathBuf;
    use std::process::Command;

    fn scratch(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("egl701-signal-{tag}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("scratch");
        dir
    }

    #[test]
    fn the_table_arms_four_and_reuses_a_released_slot() {
        let dir = scratch("slots");
        let guards: Vec<SignalCleanup> = (0..MAX_SIGNAL_SLOTS)
            .map(|i| {
                SignalCleanup::unlink_file(&dir.join(format!("f{i}"))).expect("slot available")
            })
            .collect();
        assert!(
            SignalCleanup::unlink_file(&dir.join("overflow")).is_none(),
            "a full table refuses the fifth guard"
        );
        drop(guards);
        assert!(
            SignalCleanup::unlink_file(&dir.join("reused")).is_some(),
            "drop releases the slot"
        );
        let _ = fs::remove_dir_all(&dir);
    }

    /// Rapid arm/disarm churn plus a real self-signal. The child is the
    /// same libtest binary, run exactly once; the parent asserts the
    /// handler removed the file and re-raised `SIGTERM` (`WIFSIGNALED`).
    #[test]
    fn the_handler_unlinks_and_reraises_with_sigterm() {
        let dir = std::env::var_os("EGL701_SIGNAL_DIR")
            .map(PathBuf::from)
            .unwrap_or_else(|| scratch("child"));
        let file = dir.join("temp");
        let stage = dir.join("allowlist.egresslock-stage.abc");
        if std::env::var_os("EGL701_SIGNAL_CHILD").is_some() {
            fs::write(&file, b"x").expect("temp");
            fs::create_dir(&stage).expect("stage");
            let candidate = stage.join("candidate");
            fs::write(&candidate, b"x").expect("candidate");
            for _ in 0..1_000 {
                let guard = SignalCleanup::unlink_file(&file).expect("arm");
                drop(guard);
            }
            let _file_guard = SignalCleanup::unlink_file(&file).expect("arm file");
            let _stage_guard =
                SignalCleanup::stage_dir(&stage, Some(&candidate)).expect("arm stage");
            // SAFETY: plain `raise` in a test child; the armed handler
            // performs the cleanup and re-raises with SIG_DFL.
            unsafe { raise(SIGTERM) };
            panic!("raise(SIGTERM) returned");
        }

        let status = Command::new(std::env::current_exe().expect("current_exe"))
            .args([
                "--exact",
                "signal::tests::the_handler_unlinks_and_reraises_with_sigterm",
                "--nocapture",
            ])
            .env("EGL701_SIGNAL_CHILD", "1")
            .env("EGL701_SIGNAL_DIR", &dir)
            .status()
            .expect("spawn child test");
        assert_eq!(
            status.signal(),
            Some(SIGTERM),
            "the handler re-raises with SIG_DFL: {status:?}"
        );
        assert!(!file.exists(), "the handler unlinked the temp file");
        assert!(!stage.exists(), "the handler removed the stage directory");
        let _ = fs::remove_dir_all(&dir);
    }
}
