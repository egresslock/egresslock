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
//! - one handler installed for `TRACKED_SIGNALS`, the catchable-fatal
//!   set the frozen `EXIT` trap covered (EGL-742 D1), whose body
//!   performs only `signal-safety(7)` calls — `unlink`, `rmdir`,
//!   `rename`, `write`, `sigaction`, `sigprocmask`, `raise`, `_exit` —
//!   then restores `SIG_DFL` and re-raises, preserving `WIFSIGNALED`
//!   and `$? == 128 + signal`.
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
//! The handler skips any Tier-A signal whose current disposition is
//! `SIG_IGN` (the POSIX `&` background-job mask for `SIGINT`/`SIGQUIT`),
//! matching the frozen `test-engine.sh` `SIG_IGN` leg, and leaves any
//! ignored or foreign-handler Tier-B signal alone (D2/D3). A caught
//! disposition cannot survive `execve`, so the only non-default,
//! non-ignored Tier-B disposition at install time is the Rust runtime's
//! own stack-overflow handler on `SIGSEGV`/`SIGBUS`; that pair is
//! claimed so the frozen death-after-cleanup parity holds for the two
//! fault signals. `SIGPIPE` stays `SIG_IGN` under the Rust runtime and
//! `SIGXFSZ` is ignored by the staged-write guard (`ignore_sigxfsz`,
//! the frozen `trap '' XFSZ`), so those two never unwind: a broken
//! pipe/oversized write is an ordinary `EPIPE`/`EFBIG` error rather
//! than a cleanup-then-death (deliberate divergence, EGL-742 D4).
//! Every public
//! constructor is best-effort: a path that cannot fit in the fixed
//! buffer, or a full table, simply leaves that resource on its normal
//! `Drop` path.

use std::ffi::{c_char, c_int, c_void};
use std::os::unix::ffi::OsStrExt;
use std::path::Path;
use std::ptr;
use std::sync::atomic::{AtomicBool, AtomicU8, AtomicUsize, Ordering};
use std::sync::Once;
#[cfg(test)]
use std::sync::{Mutex, MutexGuard};

/// How many cleanup resources may be armed at once. The deepest
/// staging window is the disallow rewrite: the private stage, its
/// `candidate`, and (after the commit) the pre-image restore guard —
/// plus one atomic-write temp. The ensure shape adds one disclosure
/// slot per owned container (anchor + gateway) and the post-swap pin
/// line (EGL-707 D2), so eight covers every in-flight set; a ninth
/// arm is silently left to `Drop`.
pub const MAX_SIGNAL_SLOTS: usize = 8;

/// The fixed path length: `PATH_MAX` on Linux is 4096 including NUL.
const PATH_LEN: usize = 4096;
/// The fixed stderr-message length (pre-formatted at arm time).
/// EGL-782: 1024 bytes keeps the full `disallow` interrupted-recovery
/// guidance (including two realistic paths and the
/// `--replace-gateway` + surviving-session warning) untruncated.
const MSG_LEN: usize = 1024;
/// The longest message a disclosure slot can carry (`MSG_LEN` minus
/// the NUL terminator): composed lines are pinned below this bound.
pub const MAX_SIGNAL_MESSAGE: usize = MSG_LEN - 1;

/// `SIGINT` (same number on every Linux arch).
const SIGINT: c_int = 2;
/// `SIGQUIT`.
const SIGQUIT: c_int = 3;
/// `SIGHUP`.
const SIGHUP: c_int = 1;
/// `SIGTERM`.
const SIGTERM: c_int = 15;
/// `SIGILL`.
const SIGILL: c_int = 4;
/// `SIGTRAP`.
const SIGTRAP: c_int = 5;
/// `SIGABRT`.
const SIGABRT: c_int = 6;
/// `SIGBUS`.
const SIGBUS: c_int = 7;
/// `SIGFPE`.
const SIGFPE: c_int = 8;
/// `SIGUSR1`.
const SIGUSR1: c_int = 10;
/// `SIGSEGV`.
const SIGSEGV: c_int = 11;
/// `SIGUSR2`.
const SIGUSR2: c_int = 12;
/// `SIGPIPE`.
const SIGPIPE: c_int = 13;
/// `SIGALRM`.
const SIGALRM: c_int = 14;
/// `SIGXCPU`.
const SIGXCPU: c_int = 24;
/// `SIGXFSZ`.
const SIGXFSZ: c_int = 25;
/// `SIGVTALRM`.
const SIGVTALRM: c_int = 26;
/// `SIGSYS`.
const SIGSYS: c_int = 31;

/// The kernel's default-disposition sentinel word.
const SIG_DFL: usize = 0;
/// The kernel's ignore-disposition sentinel word.
const SIG_IGN: usize = 1;

/// `SA_ONSTACK` — the Rust runtime's stack-overflow handler sets it.
const SA_ONSTACK: c_int = 0x0800_0000;

/// How a tracked signal is claimed at install time.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Tier {
    /// Claimed unless the inherited disposition is `SIG_IGN` (the
    /// POSIX background-job mask).
    A,
    /// Claimed only when the signal is not ignored and carries no
    /// foreign handler.
    B,
}

/// One row of the shared tracked table.
struct TrackedSignal {
    sig: c_int,
    tier: Tier,
}

/// The one shared tracked table (EGL-742 D1/D2): exactly the
/// catchable-fatal signals the frozen `v0.13.0-bash-final` `EXIT` trap
/// covered, in two tiers. `install_handlers()` and
/// `reset_child_signal_dispositions()` both walk it — never keep a
/// second list. Excluded and documented as such: `SIGKILL`/`SIGSTOP`
/// (uncatchable), `SIGCHLD`/`SIGWINCH`/`SIGURG` (default-ignored),
/// `SIGCONT` and `SIGTSTP`/`SIGTTIN`/`SIGTTOU` (job control), and
/// `SIGSTKFLT`/`SIGPROF`/`SIGIO`/`SIGPWR` (the frozen engine skipped
/// them; parity).
const TRACKED_SIGNALS: &[TrackedSignal] = &[
    TrackedSignal {
        sig: SIGHUP,
        tier: Tier::A,
    },
    TrackedSignal {
        sig: SIGINT,
        tier: Tier::A,
    },
    TrackedSignal {
        sig: SIGQUIT,
        tier: Tier::A,
    },
    TrackedSignal {
        sig: SIGTERM,
        tier: Tier::A,
    },
    TrackedSignal {
        sig: SIGILL,
        tier: Tier::B,
    },
    TrackedSignal {
        sig: SIGTRAP,
        tier: Tier::B,
    },
    TrackedSignal {
        sig: SIGABRT,
        tier: Tier::B,
    },
    TrackedSignal {
        sig: SIGBUS,
        tier: Tier::B,
    },
    TrackedSignal {
        sig: SIGFPE,
        tier: Tier::B,
    },
    TrackedSignal {
        sig: SIGSEGV,
        tier: Tier::B,
    },
    TrackedSignal {
        sig: SIGUSR1,
        tier: Tier::B,
    },
    TrackedSignal {
        sig: SIGUSR2,
        tier: Tier::B,
    },
    TrackedSignal {
        sig: SIGPIPE,
        tier: Tier::B,
    },
    TrackedSignal {
        sig: SIGALRM,
        tier: Tier::B,
    },
    TrackedSignal {
        sig: SIGXCPU,
        tier: Tier::B,
    },
    TrackedSignal {
        sig: SIGXFSZ,
        tier: Tier::B,
    },
    TrackedSignal {
        sig: SIGVTALRM,
        tier: Tier::B,
    },
    TrackedSignal {
        sig: SIGSYS,
        tier: Tier::B,
    },
];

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
const KIND_DISCLOSE: u8 = 4;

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

/// Install the one handler for each tracked signal. Tier A preserves
/// an inherited `SIG_IGN` disposition (POSIX background `&` masks
/// `SIGINT`/`SIGQUIT`; pinned by the frozen suite). Tier B claims only
/// a signal that is not ignored and carries no foreign handler; the
/// Rust runtime's own stack-overflow handler on `SIGSEGV`/`SIGBUS`
/// (installed after `execve`, identified by the shared `SA_ONSTACK`
/// handler pair) is claimed so the frozen death-after-cleanup parity
/// holds for the fault signals (EGL-742 D1/D3).
fn install_handlers() {
    INSTALL.call_once(|| {
        let handler = handle_termination_signal as extern "C" fn(c_int) as usize;
        let runtime_fault_handler = runtime_fault_handler_address();
        for tracked in TRACKED_SIGNALS {
            let mut old = SigAction::with_handler(SIG_DFL);
            // SAFETY: `sigaction` with a NULL `act` only reads the
            // current disposition into `old`; `old` is a live, fully
            // initialized `struct sigaction`.
            let queried = unsafe { sigaction(tracked.sig, ptr::null(), &mut old) } == 0;
            match tracked.tier {
                Tier::A => {
                    if queried && old.sa_sigaction == SIG_IGN {
                        continue;
                    }
                }
                Tier::B => {
                    if !queried || old.sa_sigaction == SIG_IGN {
                        continue;
                    }
                    let runtime_fault = matches!(tracked.sig, SIGSEGV | SIGBUS)
                        && Some(old.sa_sigaction) == runtime_fault_handler;
                    if old.sa_sigaction != SIG_DFL && !runtime_fault {
                        continue;
                    }
                }
            }
            let act = SigAction::with_handler(handler);
            // SAFETY: `act` is a live, fully initialized
            // `struct sigaction` whose handler is the `extern "C" fn`
            // below; the kernel copies it before `sigaction` returns.
            unsafe { sigaction(tracked.sig, &act, ptr::null_mut()) };
        }
    });
}

/// The Rust runtime installs one `SA_ONSTACK | SA_SIGINFO` handler for
/// both `SIGSEGV` and `SIGBUS` before `main` (its stack-overflow
/// guard). Return its address when both dispositions are the same live
/// handler; this is the only non-default, non-ignored Tier-B
/// disposition `execve` can hand a Rust CLI (caught dispositions reset
/// to `SIG_DFL` on exec), and claiming it keeps the frozen
/// death-after-cleanup parity for the fault signals (EGL-742 D1/D3).
fn runtime_fault_handler_address() -> Option<usize> {
    let mut segv = SigAction::with_handler(SIG_DFL);
    let mut bus = SigAction::with_handler(SIG_DFL);
    // SAFETY: both calls only read the current dispositions into
    // live, fully initialized `struct sigaction`s.
    let queried = unsafe {
        sigaction(SIGSEGV, ptr::null(), &mut segv) == 0
            && sigaction(SIGBUS, ptr::null(), &mut bus) == 0
    };
    if !queried
        || segv.sa_sigaction != bus.sa_sigaction
        || segv.sa_sigaction == SIG_DFL
        || segv.sa_sigaction == SIG_IGN
        || segv.sa_flags & SA_ONSTACK == 0
        || bus.sa_flags & SA_ONSTACK == 0
    {
        return None;
    }
    Some(segv.sa_sigaction)
}

/// Reset to `SIG_DFL` the tracked dispositions that currently hold
/// this process's handler, in a forked child before `execve`
/// (EGL-701 F9 / EGL-707 D6 / EGL-742 D2): a child inherits the armed
/// handler across the fork→execve window, so a cgroup/group signal
/// there would run this process's cleanup — including the new
/// disclosure writes — in the child. An inherited `SIG_IGN` and a
/// handler this process did not install are left alone (the POSIX
/// background-job mask, and a foreign handler, Bash parity).
///
/// Async-signal-safe by construction: `sigaction(2)` only, no
/// allocation, no locks — call from `Command::pre_exec` or an
/// account-runner `pre_exec` closure.
pub fn reset_child_signal_dispositions() {
    let handler = handle_termination_signal as extern "C" fn(c_int) as usize;
    for tracked in TRACKED_SIGNALS {
        let mut old = SigAction::with_handler(SIG_DFL);
        // SAFETY: `sigaction` with a NULL `act` only reads the current
        // disposition into `old`; `old` is a live, fully initialized
        // `struct sigaction`.
        let queried = unsafe { sigaction(tracked.sig, ptr::null(), &mut old) } == 0;
        if !queried || old.sa_sigaction != handler {
            continue;
        }
        let act = SigAction::with_handler(SIG_DFL);
        // SAFETY: `act` is a live, fully initialized `struct sigaction`
        // with the `SIG_DFL` sentinel; the kernel copies it.
        unsafe { sigaction(tracked.sig, &act, ptr::null_mut()) };
    }
}

/// Safe wrapper around `Command::pre_exec` for
/// [`reset_child_signal_dispositions`] (EGL-701 F9 / EGL-707 D6).
///
/// The runtime crate forbids `unsafe`, so the one `pre_exec` call
/// lives here; the closure is async-signal-safe by construction.
pub fn reset_child_dispositions_on_exec(command: &mut std::process::Command) {
    // The only dangerous inheritance is a handler with a cleanup slot
    // visible to it: that is what duplicates the parent's unwind in a
    // signal-killed child. With no ACTIVE slot the handler body is a
    // no-op re-raise, so skip the `pre_exec` registration and keep the
    // common spawn's fast path.
    if ACTIVE_MASK.load(Ordering::Acquire) == 0 {
        return;
    }
    use std::os::unix::process::CommandExt;
    // SAFETY: `pre_exec` requires the closure to be async-signal-safe
    // between fork and execve; it calls only `sigaction(2)` (no
    // allocation, no locks) and returns `Ok`.
    unsafe {
        command.pre_exec(|| {
            reset_child_signal_dispositions();
            Ok(())
        });
    }
}

#[cfg(any(test, feature = "test-hooks"))]
thread_local! {
    /// One-shot fork-window probe armed by the EGL-743 P1 leg.
    static TEST_FORK_WINDOW_SIGTERM: std::cell::Cell<bool> =
        const { std::cell::Cell::new(false) };
}

/// Test-only: arm a one-shot fork→exec probe on this thread. The next
/// [`stage_test_fork_window_sigterm`] call registers a `pre_exec` that
/// makes the forked child deliver `SIGTERM` to itself *after* the
/// child-disposition reset and *before* `execve` — the inheritance
/// window EGL-743 P1 must pin deterministically. Compiled only for
/// `cfg(test)` or the `test-hooks` feature (never a release build).
#[cfg(any(test, feature = "test-hooks"))]
#[doc(hidden)]
pub fn arm_test_fork_window_sigterm() {
    TEST_FORK_WINDOW_SIGTERM.with(|armed| armed.set(true));
}

/// Test-only: register the armed fork-window probe on `command`
/// (one-shot). Must run on the arming thread, *after*
/// [`reset_child_dispositions_on_exec`]: `pre_exec` closures execute in
/// registration order, so the child reset runs first. Deleting that
/// reset call then leaves this probe parking the child on the inherited
/// handler, and the P1 leg observes the leaked cleanup. Compiled only
/// for `cfg(test)` or the `test-hooks` feature (never a release build).
#[cfg(any(test, feature = "test-hooks"))]
#[doc(hidden)]
pub fn stage_test_fork_window_sigterm(command: &mut std::process::Command) {
    if !TEST_FORK_WINDOW_SIGTERM.with(|armed| armed.replace(false)) {
        return;
    }
    use std::os::unix::process::CommandExt;
    // SAFETY: `pre_exec` requires the closure to be async-signal-safe
    // between fork and execve; `raise(2)` is on the signal-safety(7)
    // list (no allocation, no locks). A successful raise never returns.
    unsafe {
        command.pre_exec(|| {
            raise(SIGTERM);
            Ok(())
        });
    }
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
    // One bit per slot; `1u8 << 8` would overflow the mask type at the
    // current table size (EGL-707 D2), so shift the all-ones word down.
    let mask = u8::MAX >> (u8::BITS as usize - MAX_SIGNAL_SLOTS);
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

    /// Write one pre-encoded one-line stderr message when the signal
    /// lands; no filesystem action (EGL-707 D2). The trailing newline
    /// is part of `msg`.
    #[must_use]
    pub fn disclose(msg: &str) -> Option<Self> {
        arm_slot(|slot| {
            encode_msg(&slot.msg_ok, &slot.msg_ok_len, msg);
            slot.kind.store(KIND_DISCLOSE, Ordering::Relaxed);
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
        #[cfg(test)]
        assert_disarm_window_ordering();
        ALLOCATED_MASK.fetch_and(!bit, Ordering::AcqRel);
    }
}

#[cfg(test)]
thread_local! {
    /// EGL-743 P2 / EGL-751 R2: opt-in for the disarm-window probe.
    /// The probe compares two separate atomic loads, so a concurrent
    /// arm/disarm between them reads as a swapped pair; it is sound
    /// only in the P2 child, which runs this one test in its own
    /// single-threaded process. Every other test disarms (notably the
    /// `fs::tests` `TempFileGuard` churn) without the probe.
    static DISARM_WINDOW_PROBE: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

#[cfg(test)]
fn enable_disarm_window_probe() {
    DISARM_WINDOW_PROBE.with(|flag| flag.set(true));
}

/// EGL-743 P2 (D2): the in-window invariant of [`SignalCleanup::disarm`].
/// A released-for-reuse slot bit must never stay handler-visible:
/// `ACTIVE_MASK & !ALLOCATED_MASK == 0` at every step. A check *after*
/// both releases sees `(0, 0)` under either order, so only this read
/// between them falsifies a swapped pair in a single-threaded process.
#[cfg(test)]
fn assert_disarm_window_ordering() {
    if !DISARM_WINDOW_PROBE.with(std::cell::Cell::get) {
        return;
    }
    let active = ACTIVE_MASK.load(Ordering::Acquire);
    let allocated = ALLOCATED_MASK.load(Ordering::Acquire);
    assert_eq!(
        active & !allocated,
        0,
        "EGL-743 P2: a slot released for reuse stayed handler-visible \
         (ACTIVE_MASK={active:#010b}, ALLOCATED_MASK={allocated:#010b}); \
         clear ACTIVE_MASK before ALLOCATED_MASK in disarm()"
    );
}

impl Drop for SignalCleanup {
    fn drop(&mut self) {
        self.disarm();
    }
}

impl std::fmt::Debug for SignalCleanup {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SignalCleanup")
            .field("index", &self.index)
            .field("active", &self.active)
            .finish()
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
            KIND_DISCLOSE => {
                write_msg(&slot.msg_ok, &slot.msg_ok_len);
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
    use std::io::{Read, Write};
    use std::os::fd::{AsRawFd, FromRawFd};
    use std::os::unix::process::ExitStatusExt;
    use std::path::PathBuf;
    use std::process::{Command, Stdio};
    use std::time::{Duration, Instant};

    /// EGL-751 D1 (EGL-707 F5): serialises every unit test that reads
    /// or mutates the process-global signal state (`SLOTS`,
    /// `ALLOCATED_MASK`, dispositions) in *this* process. A poisoned
    /// lock still runs — one failing assertion must not cascade-poison
    /// its siblings. Legs whose global-state work runs in a spawned
    /// child process (the pattern below) take the lock there too, so
    /// the discipline holds if one ever moves in-process.
    static TEST_SERIAL: Mutex<()> = Mutex::new(());

    fn serial() -> MutexGuard<'static, ()> {
        TEST_SERIAL.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn scratch(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("egl701-signal-{tag}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("scratch");
        dir
    }

    /// EGL-751 F1 / R4: a normal-exit single-test child must prove it ran
    /// the named leg. Libtest exits 0 after running zero tests when the
    /// `--exact` filter matches nothing, so the exit status alone is not
    /// evidence; the summary must name the test and report one pass.
    fn assert_child_ran_test(output: &std::process::Output, test_name: &str, context: &str) {
        let stdout = String::from_utf8_lossy(&output.stdout);
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(
            output.status.success(),
            "{context} failed ({:?})\nstdout:\n{stdout}\nstderr:\n{stderr}",
            output.status
        );
        assert!(
            stdout.contains(&format!("test {test_name} ... ok")),
            "{context}: child did not run {test_name}\nstdout:\n{stdout}\nstderr:\n{stderr}"
        );
        assert!(
            stdout.contains("1 passed; 0 failed"),
            "{context}: child reported no passing leg\nstdout:\n{stdout}\nstderr:\n{stderr}"
        );
    }

    /// EGL-782 R3: the raised message slot holds a full
    /// `MAX_SIGNAL_MESSAGE`-byte disclosure (including the
    /// `--replace-gateway` guidance with realistic paths) without
    /// `encode_msg` truncating it.
    #[test]
    fn msg_slot_holds_the_full_disallow_recovery_message_length() {
        const { assert!(MAX_SIGNAL_MESSAGE >= 1023, "EGL-782: MSG_LEN is 1024 bytes") };
        let text = "d".repeat(MAX_SIGNAL_MESSAGE);
        let dst = [const { AtomicU8::new(0) }; MSG_LEN];
        let len = AtomicUsize::new(0);
        assert!(encode_msg(&dst, &len, &text));
        assert_eq!(len.load(Ordering::Relaxed), text.len());
        assert_eq!(dst[text.len() - 1].load(Ordering::Relaxed), b'd');
        assert_eq!(dst[text.len()].load(Ordering::Relaxed), 0);
    }

    /// EGL-707 F5 / EGL-751 D1: the cap leg asserts on the
    /// process-global slot table, so it runs in its own child process.
    /// Sibling `fs::tests` arm `TempFileGuard` slots in the parent test
    /// binary, and no in-process lock held only by the signal tests can
    /// exclude them; a single-test child starts with a free table.
    #[test]
    fn the_table_arms_eight_and_reuses_a_released_slot() {
        const TEST_NAME: &str = "signal::tests::the_table_arms_eight_and_reuses_a_released_slot";
        let dir = std::env::var_os("EGL751_SLOTS_DIR")
            .map(PathBuf::from)
            .unwrap_or_else(|| scratch("slots"));
        if std::env::var_os("EGL751_SLOTS_CHILD").is_some() {
            let _serial = serial();
            assert_eq!(MAX_SIGNAL_SLOTS, 8, "EGL-707 D2 pins the table size");
            let guards: Vec<SignalCleanup> = (0..8)
                .map(|i| {
                    SignalCleanup::unlink_file(&dir.join(format!("f{i}"))).expect("slot available")
                })
                .collect();
            assert!(
                SignalCleanup::unlink_file(&dir.join("overflow")).is_none(),
                "a full table refuses the ninth guard"
            );
            drop(guards);
            assert!(
                SignalCleanup::unlink_file(&dir.join("reused")).is_some(),
                "drop releases the slot"
            );
            return;
        }

        let output = Command::new(std::env::current_exe().expect("current_exe"))
            .args(["--exact", TEST_NAME, "--nocapture"])
            .env("EGL751_SLOTS_CHILD", "1")
            .env("EGL751_SLOTS_DIR", &dir)
            .output()
            .expect("spawn slot-cap child");
        let _ = fs::remove_dir_all(&dir);
        assert_child_ran_test(&output, TEST_NAME, "child slot-cap probe");
    }

    /// EGL-743 P2 (D2): `disarm()` must clear handler visibility before
    /// releasing ownership — the `disarm()` window probe asserts
    /// `ACTIVE_MASK & !ALLOCATED_MASK == 0` between the two releases
    /// (a check after both sees `(0, 0)` under either order, so only
    /// the in-window read falsifies a swapped pair). The behavioural
    /// half then proves a disarmed slot runs no cleanup action on a
    /// later signal. Runs in a child process so no other test's slots
    /// share the masks.
    #[test]
    fn a_disarmed_slot_stays_handler_invisible_and_runs_no_cleanup() {
        let dir = std::env::var_os("EGL743_DISARM_DIR")
            .map(PathBuf::from)
            .unwrap_or_else(|| scratch("disarmed"));
        let file = dir.join("disarmed-temp");
        let disclosure = "egl743-p2: a disarmed slot must stay silent\n";
        if std::env::var_os("EGL743_DISARM_CHILD").is_some() {
            let _serial = serial();
            enable_disarm_window_probe();
            fs::write(&file, b"x").expect("temp");
            let mut file_guard = SignalCleanup::unlink_file(&file).expect("arm file");
            let mut disclose_guard = SignalCleanup::disclose(disclosure).expect("arm disclose");
            // The window probe inside each `disarm()` is the swap
            // falsifier; a swapped pair panics here.
            file_guard.disarm();
            disclose_guard.disarm();
            // SAFETY: plain `raise` in a test child; the disarmed
            // slots are handler-invisible, so only the default
            // disposition (restored and re-raised) runs.
            unsafe { raise(SIGTERM) };
            panic!("raise(SIGTERM) returned");
        }

        let output = Command::new(std::env::current_exe().expect("current_exe"))
            .args([
                "--exact",
                "signal::tests::a_disarmed_slot_stays_handler_invisible_and_runs_no_cleanup",
                "--nocapture",
            ])
            .env("EGL743_DISARM_CHILD", "1")
            .env("EGL743_DISARM_DIR", &dir)
            .output()
            .expect("spawn child test");
        assert_eq!(
            output.status.signal(),
            Some(SIGTERM),
            "a disarmed slot still lets the handler re-raise: {:?}, stderr: {}",
            output.status,
            String::from_utf8_lossy(&output.stderr)
        );
        assert!(file.exists(), "a disarmed slot unlinks nothing");
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(
            !stderr.contains(disclosure),
            "a disarmed slot writes no disclosure; got: {stderr}"
        );
        let _ = fs::remove_dir_all(&dir);
    }

    /// EGL-743 P3 (D3): a second tracked signal during a cleanup pass
    /// must not run a second pass. fd 2 is a stderr pipe pre-filled to
    /// leave room for exactly one small line, so the pass writes that
    /// line once, then blocks on the next disclosure; the parent (after
    /// seeing the first slot's unlink, i.e. the pass is running) sends
    /// a nested `SIGTERM`. The shipped guard `_exit(128+15)`s at once:
    /// one pass, one line, one unlink, and the last slot never runs.
    /// With the guard disabled the nested pass re-writes the line and
    /// blocks forever — the bounded wait turns that into a failure.
    #[test]
    fn a_second_signal_during_a_cleanup_pass_runs_one_pass_and_exits_128_plus_sig() {
        const TEST_NAME: &str = "signal::tests::\
            a_second_signal_during_a_cleanup_pass_runs_one_pass_and_exits_128_plus_sig";
        let dir = std::env::var_os("EGL743_P3_DIR")
            .map(PathBuf::from)
            .unwrap_or_else(|| scratch("p3-reentry"));
        let ready = dir.join("ready");
        let first_unlink = dir.join("unlinked-first");
        let untouched = dir.join("must-stay");
        let one_line = "egl743-p3: one pass line\n";
        let blocked_line = "egl743-p3: blocked line\n";

        if std::env::var_os("EGL743_P3_CHILD").is_some() {
            let _serial = serial();
            fs::write(&first_unlink, b"x").expect("first file");
            fs::write(&untouched, b"x").expect("untouched file");
            // Allocation is lowest-slot-first and the handler runs
            // highest-slot-first, so the armed pass is: unlink
            // first_unlink; write one_line; write blocked_line (blocks
            // on the full pipe); never reach untouched.
            let _untouched_guard = SignalCleanup::unlink_file(&untouched).expect("arm untouched");
            let _blocked_guard = SignalCleanup::disclose(blocked_line).expect("arm blocked");
            let _line_guard = SignalCleanup::disclose(one_line).expect("arm one line");
            let _first_guard = SignalCleanup::unlink_file(&first_unlink).expect("arm first");
            // Armed and ready: the parent may now watch the pass run.
            fs::write(&ready, b"x").expect("ready marker");
            // SAFETY: plain `raise` in a test child; the first pass
            // blocks in its disclosure write on the full stderr pipe.
            unsafe { raise(SIGUSR1) };
            panic!("raise(SIGUSR1) returned");
        }

        let (mut reader, writer) = pipe_pair();
        let capacity = pipe_capacity(&writer);
        let filler = vec![b'.'; capacity - one_line.len()];
        (&writer).write_all(&filler).expect("fill stderr pipe");
        let mut command = Command::new(std::env::current_exe().expect("current_exe"));
        command
            .args(["--exact", TEST_NAME, "--nocapture"])
            .env("EGL743_P3_CHILD", "1")
            .env("EGL743_P3_DIR", &dir)
            .stdout(Stdio::null())
            .stderr(Stdio::from(writer));
        let mut child = command.spawn().expect("spawn reentry child");
        // The Command keeps its stdio handle; close the parent's copy
        // of the pipe write end so the drain below reaches EOF.
        drop(command);

        // Wait for the child to arm the slots, then for the handler's
        // highest slot to unlink first_unlink: seeing it gone proves
        // the pass is running with IN_HANDLER set.
        let mut armed = false;
        for _ in 0..500 {
            if ready.exists() {
                armed = true;
                break;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        let mut entered = false;
        for _ in 0..500 {
            if armed && !first_unlink.exists() {
                entered = true;
                break;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        if !entered {
            let _ = child.kill();
            let _ = child.wait();
            let _ = fs::remove_dir_all(&dir);
            panic!("the cleanup pass never entered (first slot not unlinked)");
        }
        crate::process::signal_child_pid(child.id(), crate::process::ProcessSignal::Terminate)
            .expect("nested SIGTERM");
        let deadline = Instant::now() + Duration::from_secs(5);
        let mut status = None;
        while Instant::now() < deadline {
            if let Some(seen) = child.try_wait().expect("try_wait") {
                status = Some(seen);
                break;
            }
            std::thread::sleep(Duration::from_millis(5));
        }
        let status = match status {
            Some(status) => status,
            None => {
                let _ = child.kill();
                let _ = child.wait();
                let _ = fs::remove_dir_all(&dir);
                panic!("the nested entry must `_exit(128+sig)`; a re-entrant pass blocks");
            }
        };
        let mut stderr = Vec::new();
        reader.read_to_end(&mut stderr).expect("drain stderr");
        let stderr = String::from_utf8_lossy(&stderr);
        assert_eq!(
            status.code(),
            Some(128 + SIGTERM),
            "the nested path exits `_exit(128+sig)` (D3): {status:?}, stderr: {stderr}"
        );
        assert!(!first_unlink.exists(), "the pass's first unlink ran once");
        assert!(
            untouched.exists(),
            "the blocked pass never reached the last slot"
        );
        assert_eq!(
            stderr.matches(one_line).count(),
            1,
            "exactly one disclosure line from one pass; stderr: {stderr}"
        );
        assert!(
            !stderr.contains(blocked_line),
            "the blocked line must not be written; stderr: {stderr}"
        );
        let _ = fs::remove_dir_all(&dir);
    }

    /// A real anonymous pipe (EGL-743 P3 stages a full fd 2).
    fn pipe_pair() -> (fs::File, fs::File) {
        extern "C" {
            fn pipe(fds: *mut c_int) -> c_int;
        }
        let mut fds = [0 as c_int; 2];
        // SAFETY: `fds` is a live two-element array; `pipe` fills it
        // with two fresh owned descriptors.
        let rc = unsafe { pipe(fds.as_mut_ptr()) };
        assert_eq!(rc, 0, "pipe(2)");
        // SAFETY: both fds were just returned by `pipe` and are
        // wrapped exactly once.
        unsafe { (fs::File::from_raw_fd(fds[0]), fs::File::from_raw_fd(fds[1])) }
    }

    /// The buffer capacity of [`pipe_pair`]'s write end (Linux
    /// `F_GETPIPE_SZ`).
    fn pipe_capacity(writer: &fs::File) -> usize {
        extern "C" {
            fn fcntl(fd: c_int, cmd: c_int, ...) -> c_int;
        }
        const F_GETPIPE_SZ: c_int = 1032;
        // SAFETY: `F_GETPIPE_SZ` only reads the pipe capacity from a
        // live pipe descriptor; no variadic argument is consumed.
        let capacity = unsafe { fcntl(writer.as_raw_fd(), F_GETPIPE_SZ) };
        assert!(capacity > 0, "F_GETPIPE_SZ failed: {capacity}");
        capacity as usize
    }

    /// Rapid arm/disarm churn plus a real self-signal. The child is the
    /// same libtest binary, run exactly once; the parent asserts the
    /// handler removed the files, wrote the pre-encoded disclosure
    /// byte-exact to stderr, and re-raised `SIGTERM` (`WIFSIGNALED`).
    #[test]
    fn the_handler_unlinks_discloses_and_reraises_with_sigterm() {
        let dir = std::env::var_os("EGL701_SIGNAL_DIR")
            .map(PathBuf::from)
            .unwrap_or_else(|| scratch("child"));
        let file = dir.join("temp");
        let stage = dir.join("allowlist.egresslock-stage.abc");
        let disclosure = "egl707-signal-test: the pre-encoded disclosure line\n";
        if std::env::var_os("EGL701_SIGNAL_CHILD").is_some() {
            let _serial = serial();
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
            let _disclose_guard = SignalCleanup::disclose(disclosure).expect("arm disclose");
            // SAFETY: plain `raise` in a test child; the armed handler
            // performs the cleanup and re-raises with SIG_DFL.
            unsafe { raise(SIGTERM) };
            panic!("raise(SIGTERM) returned");
        }

        let output = Command::new(std::env::current_exe().expect("current_exe"))
            .args([
                "--exact",
                "signal::tests::the_handler_unlinks_discloses_and_reraises_with_sigterm",
                "--nocapture",
            ])
            .env("EGL701_SIGNAL_CHILD", "1")
            .env("EGL701_SIGNAL_DIR", &dir)
            .output()
            .expect("spawn child test");
        assert_eq!(
            output.status.signal(),
            Some(SIGTERM),
            "the handler re-raises with SIG_DFL: {:?}",
            output.status
        );
        assert!(!file.exists(), "the handler unlinked the temp file");
        assert!(!stage.exists(), "the handler removed the stage directory");
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(
            stderr.contains(disclosure),
            "the handler wrote the disclosure byte-exact, got: {stderr}"
        );
        let _ = fs::remove_dir_all(&dir);
    }

    /// EGL-701 F9 / EGL-707 D6 / EGL-742 D2: the child-reset helper
    /// returns the Tier-A tracked dispositions to `SIG_DFL` but
    /// preserves an inherited `SIG_IGN`. Runs in a child process so the
    /// parent's real dispositions (and the parallel test binary) are
    /// untouched.
    #[test]
    fn the_child_reset_restores_sig_dfl_and_keeps_sig_ign() {
        const TEST_NAME: &str = "signal::tests::the_child_reset_restores_sig_dfl_and_keeps_sig_ign";
        if std::env::var_os("EGL701_RESET_CHILD").is_some() {
            let _serial = serial();
            // The inherited ignore the POSIX background-job shell sets.
            let ignore = SigAction::with_handler(SIG_IGN);
            // SAFETY: live action; restoring SIG_IGN for this child only.
            unsafe { sigaction(SIGINT, &ignore, ptr::null_mut()) };
            install_handlers();
            reset_child_signal_dispositions();
            for (sig, want) in [
                (SIGHUP, SIG_DFL),
                (SIGINT, SIG_IGN),
                (SIGQUIT, SIG_DFL),
                (SIGTERM, SIG_DFL),
            ] {
                let mut now = SigAction::with_handler(0);
                // SAFETY: `now` is a live action queried by NULL `act`.
                let queried = unsafe { sigaction(sig, ptr::null(), &mut now) } == 0;
                assert!(queried, "query sig {sig}");
                assert_eq!(now.sa_sigaction, want, "disposition of signal {sig}");
            }
            return;
        }
        let output = Command::new(std::env::current_exe().expect("current_exe"))
            .args(["--exact", TEST_NAME, "--nocapture"])
            .env("EGL701_RESET_CHILD", "1")
            .output()
            .expect("spawn child test");
        assert_child_ran_test(&output, TEST_NAME, "child helper probe");
    }

    fn disposition(sig: c_int) -> Option<usize> {
        let mut now = SigAction::with_handler(SIG_DFL);
        // SAFETY: `now` is a live action queried by NULL `act`.
        (unsafe { sigaction(sig, ptr::null(), &mut now) } == 0).then_some(now.sa_sigaction)
    }

    /// A plain foreign handler: the marker a Tier-B install must not
    /// overwrite (EGL-742 R2).
    extern "C" fn foreign_handler(_sig: c_int) {}

    /// EGL-742 D1/R2: the shared table is exactly the frozen-covered
    /// catchable-fatal set in two tiers, and every excluded set stays
    /// absent. Deleting or moving a row reddens this leg (and the
    /// multicall per-signal leg).
    #[test]
    fn the_tracked_table_is_exactly_the_frozen_covered_set() {
        const SIGKILL: c_int = 9;
        const SIGSTKFLT: c_int = 16;
        const SIGCHLD: c_int = 17;
        const SIGCONT: c_int = 18;
        const SIGSTOP: c_int = 19;
        const SIGTSTP: c_int = 20;
        const SIGTTIN: c_int = 21;
        const SIGTTOU: c_int = 22;
        const SIGURG: c_int = 23;
        const SIGPROF: c_int = 27;
        const SIGWINCH: c_int = 28;
        const SIGIO: c_int = 29;
        const SIGPWR: c_int = 30;

        let (tier_a, tier_b): (Vec<c_int>, Vec<c_int>) =
            TRACKED_SIGNALS
                .iter()
                .fold((Vec::new(), Vec::new()), |(mut a, mut b), tracked| {
                    match tracked.tier {
                        Tier::A => a.push(tracked.sig),
                        Tier::B => b.push(tracked.sig),
                    }
                    (a, b)
                });
        assert_eq!(
            tier_a,
            vec![SIGHUP, SIGINT, SIGQUIT, SIGTERM],
            "Tier A is the frozen four"
        );
        assert_eq!(
            tier_b,
            vec![
                SIGILL, SIGTRAP, SIGABRT, SIGBUS, SIGFPE, SIGSEGV, SIGUSR1, SIGUSR2, SIGPIPE,
                SIGALRM, SIGXCPU, SIGXFSZ, SIGVTALRM, SIGSYS
            ],
            "Tier B is the frozen-covered remainder"
        );
        for excluded in [
            SIGKILL, SIGSTOP, SIGCHLD, SIGWINCH, SIGURG, SIGCONT, SIGTSTP, SIGTTIN, SIGTTOU,
            SIGSTKFLT, SIGPROF, SIGIO, SIGPWR,
        ] {
            assert!(
                !tier_a.contains(&excluded) && !tier_b.contains(&excluded),
                "signal {excluded} is excluded by EGL-742 D1"
            );
        }
    }

    /// EGL-742 R1/R2 census, in a child process so the parent's real
    /// dispositions are untouched: after install, every tracked signal
    /// reads back as our handler or as an explicitly preserved
    /// `SIG_IGN`/foreign disposition, and every excluded signal is
    /// untouched. The fake foreign handler on `SIGUSR1` pins D3; the
    /// Rust runtime's own `SIGSEGV`/`SIGBUS` pair must be claimed or
    /// the fault-signal parity is lost.
    #[test]
    fn install_claims_the_tracked_set_and_preserves_skips() {
        const TEST_NAME: &str = "signal::tests::install_claims_the_tracked_set_and_preserves_skips";
        if std::env::var_os("EGL742_CENSUS_CHILD").is_none() {
            let output = Command::new(std::env::current_exe().expect("current_exe"))
                .args(["--exact", TEST_NAME, "--nocapture"])
                .env("EGL742_CENSUS_CHILD", "1")
                .output()
                .expect("spawn child test");
            assert_child_ran_test(&output, TEST_NAME, "child census probe");
            return;
        }

        let _serial = serial();
        const SIGSTKFLT: c_int = 16;
        const SIGCHLD: c_int = 17;
        const SIGCONT: c_int = 18;
        const SIGTSTP: c_int = 20;
        const SIGTTIN: c_int = 21;
        const SIGTTOU: c_int = 22;
        const SIGURG: c_int = 23;
        const SIGPROF: c_int = 27;
        const SIGWINCH: c_int = 28;
        const SIGIO: c_int = 29;
        const SIGPWR: c_int = 30;
        const EXCLUDED: [c_int; 11] = [
            SIGSTKFLT, SIGCHLD, SIGCONT, SIGTSTP, SIGTTIN, SIGTTOU, SIGURG, SIGPROF, SIGWINCH,
            SIGIO, SIGPWR,
        ];

        let handler = handle_termination_signal as extern "C" fn(c_int) as usize;
        let foreign = foreign_handler as extern "C" fn(c_int) as usize;
        let act = SigAction::with_handler(foreign);
        // SAFETY: live action; this child only.
        unsafe { sigaction(SIGUSR1, &act, ptr::null_mut()) };

        let runtime_fault = runtime_fault_handler_address();
        let before: Vec<(c_int, Option<usize>)> = TRACKED_SIGNALS
            .iter()
            .map(|tracked| (tracked.sig, disposition(tracked.sig)))
            .collect();
        let excluded_before: Vec<(c_int, Option<usize>)> = EXCLUDED
            .iter()
            .map(|&sig| (sig, disposition(sig)))
            .collect();

        install_handlers();

        for (tracked, (sig, before)) in TRACKED_SIGNALS.iter().zip(before) {
            let after = disposition(sig).expect("query after install");
            match tracked.tier {
                Tier::A => {
                    if before == Some(SIG_IGN) {
                        assert_eq!(after, SIG_IGN, "Tier A preserves inherited SIG_IGN: {sig}");
                    } else {
                        assert_eq!(after, handler, "Tier A claimed: {sig}");
                    }
                }
                Tier::B => {
                    let claimable = before == Some(SIG_DFL)
                        || (runtime_fault.is_some()
                            && before == runtime_fault
                            && matches!(sig, SIGSEGV | SIGBUS));
                    if claimable {
                        assert_eq!(after, handler, "Tier B claimed: {sig}");
                    } else {
                        assert_eq!(
                            after,
                            before.expect("query before"),
                            "Tier B preserves an ignored/foreign disposition: {sig}"
                        );
                    }
                }
            }
        }
        assert_eq!(
            disposition(SIGUSR1),
            Some(foreign),
            "the fake foreign Tier-B handler is not stolen"
        );
        assert_eq!(
            disposition(SIGSEGV),
            Some(handler),
            "the Rust runtime's SIGSEGV stack-overflow handler is claimed"
        );
        assert_eq!(
            disposition(SIGBUS),
            Some(handler),
            "the Rust runtime's SIGBUS stack-overflow handler is claimed"
        );
        assert_eq!(
            disposition(SIGPIPE),
            Some(SIG_IGN),
            "the Rust runtime's SIGPIPE ignore is preserved"
        );
        for (sig, before) in excluded_before {
            assert_eq!(
                disposition(sig),
                before,
                "excluded signal {sig} must stay untouched"
            );
        }
    }

    /// EGL-742 D2/D3: the child reset flips exactly the dispositions
    /// this process installed back to `SIG_DFL`; a foreign Tier-B
    /// handler is left alone. Runs in a child process.
    #[test]
    fn the_child_reset_clears_our_tier_b_handler_and_keeps_a_foreign_one() {
        const TEST_NAME: &str =
            "signal::tests::the_child_reset_clears_our_tier_b_handler_and_keeps_a_foreign_one";
        if std::env::var_os("EGL742_RESET_CHILD").is_none() {
            let output = Command::new(std::env::current_exe().expect("current_exe"))
                .args(["--exact", TEST_NAME, "--nocapture"])
                .env("EGL742_RESET_CHILD", "1")
                .output()
                .expect("spawn child test");
            assert_child_ran_test(&output, TEST_NAME, "child reset probe");
            return;
        }

        let _serial = serial();
        let handler = handle_termination_signal as extern "C" fn(c_int) as usize;
        let foreign = foreign_handler as extern "C" fn(c_int) as usize;
        let act = SigAction::with_handler(foreign);
        // SAFETY: live action; this child only.
        unsafe { sigaction(SIGUSR1, &act, ptr::null_mut()) };
        install_handlers();
        assert_eq!(
            disposition(SIGUSR1),
            Some(foreign),
            "install leaves a foreign Tier-B handler alone"
        );
        assert_eq!(
            disposition(SIGUSR2),
            Some(handler),
            "install claims a default Tier-B signal"
        );

        reset_child_signal_dispositions();
        assert_eq!(
            disposition(SIGUSR1),
            Some(foreign),
            "the child reset leaves the foreign handler alone"
        );
        assert_eq!(
            disposition(SIGUSR2),
            Some(SIG_DFL),
            "the child reset returns our Tier-B handler to SIG_DFL"
        );
        assert_eq!(
            disposition(SIGTERM),
            Some(SIG_DFL),
            "the child reset returns our Tier-A handler to SIG_DFL"
        );
    }
}
