//! # egl-sys — the thin OS boundary (EGL-671, Chunk 1.2a P3)
//!
//! The only crate in the workspace that may contain `unsafe`
//! (decision D2). It isolates the raw Linux/POSIX surface —
//! `geteuid`/`getpwuid_r`/`getpwnam_r`, the `flock(2)` account lock
//! (Chunk 1.3a, EGL-673), and atomic `fsync` storage (Chunk 1.3b,
//! EGL-674) — behind safe wrappers, so `egl-model`, `egl-runtime`, and
//! `egl-cli` carry `#![forbid(unsafe_code)]` and remain free of FFI.
//!
//! Zero external crates (D1): hand-declared C-ABI items only. The
//! `struct passwd` field order is identical on musl and glibc
//! (name, passwd, uid, gid, gecos, dir, shell), and `uid_t` is
//! `unsigned int` on both, so one `#[repr(C)]` definition serves both
//! CRTs.
//!
//! EGL-415-D9: account lookups go through `getpwuid_r` — never
//! `$HOME`, never spawning `getent`. In a static musl binary,
//! `getpwuid_r` reads `/etc/passwd` in-process (musl's NSS is
//! file-based), which matches the local system accounts the kit
//! creates on Debian/Ubuntu/Fedora; non-/etc/passwd NSS accounts are a
//! Chunk 1.7/1.8 packaging question, tracked in the ticket design
//! (D5).
//!
//! Chunk 1.7a (EGL-691) adds the `egresslock-setup` privilege
//! boundary: [`process::resolve_setup_account`],
//! [`process::AccountExec`] (pre-fork `getgrouplist` +
//! async-signal-safe `setgroups`/`setresgid`/`setresuid`/`getres*`/
//! `chdir` `pre_exec`, optional `CLONE_NEWNS` validation mount), and
//! [`process::account_can_read`] / [`process::account_can_traverse`] /
//! [`process::account_can_write`]; [`fs`] gains account-owned
//! `0700` directory / `0600` file writers and a directory `fsync`.

#![deny(unsafe_op_in_unsafe_fn)]

pub mod error;
pub mod fs;
pub mod lock;
pub mod process;
pub mod signal;

pub use error::SysError;
