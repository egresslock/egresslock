//! EGL-729 — the root-gated legs of the Rust engine, executed for real.
//!
//! Every `euid == 0` root-for-account branch in the engine was previously
//! code-shape evidence only: CI and the harness refuse uid 0, and the
//! synthetic-uid fixtures (`EGL-691 F20`) deliberately skip under real
//! root. This integration target runs the shipped writers as real `uid 0`
//! against a real `/etc/passwd` account (`egltest` by default) inside the
//! harness QEMU guest. The seven legs are the EGL-673/674/691/693 root
//! rows consolidated by the ticket:
//!
//! 1. `ensure_state_dir_for_account` + exclusive lock `fchown`/`fchmod`
//!    (EGL-673 F3/F10), and that the account can then lock the file.
//! 2. `publish_no_clobber_for_account` / `create_dir_0755_for_account` /
//!    `pin_dir_0700_for_account` ownership under a permissive parent
//!    default POSIX ACL (EGL-674 F6).
//! 3. `AccountExec` real `setresuid`/`setresgid`/`setsgroups` drop and the
//!    `unshare(CLONE_NEWNS)` -> `MS_REC|MS_PRIVATE` -> `MS_BIND` staging
//!    overlay (EGL-691 F1/F3).
//! 4. `open_gateway_build_log_for_account` `fchown`/`O_NOFOLLOW` and the
//!    `egresslock-setup` confdir traverse guard (EGL-693 F5).
//! 5. `ensure_state_dir_for_account`'s live `uid 0` traverse guard
//!    (EGL-691 F8/F12).
//! 6. EGL-793 D2/R1: `ensure_profile_state_dir` root-for-account
//!    ownership of `profiles/<p>` and symlink refusal in the state path.
//! 7. EGL-793 F13/R1: the real init bundle/applet run as root against
//!    a symlinked `.local/state/egresslock` refuses before writing the
//!    build log, then succeeds against the real state directory with an
//!    account-owned `gateway-build.log`.
//!
//! Invoked as a static musl test binary by the private root-venue VM
//! harness:
//!
//! ```text
//! EGRESSLOCK_REQUIRE_ROOT_VENUE=1 EGRESSLOCK_ROOT_TEST_ACCOUNT=egltest \
//!     ./root_venue-<hash> --test-threads=1
//! ```
//!
//! `EGRESSLOCK_REQUIRE_ROOT_VENUE=1` is the fail-closed switch (R1): a
//! non-root `euid`, a missing account, or a missing `setfacl` panics
//! instead of reporting green with zero root assertions. Without it the
//! suite prints a named `SKIP root-venue: ...` line and returns, so the
//! normal non-root workspace run stays green.

use std::fmt::Write as _;
use std::fs;
use std::io::Write as _;
use std::os::unix::fs::{chown, MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicU64, Ordering};

use egl_cli::preflight::EnvSource;
use egl_cli::setup::env::SetupEnv;
use egl_cli::setup::init_bundle::run_init_bundle;
use egl_cli::setup::{ensure_account_confdir_0700, SetupContext};
use egl_model::diag::ExitCode;
use egl_sys::fs::{
    create_dir_0700_for_account, create_dir_0755_for_account, open_gateway_build_log_for_account,
    pin_dir_0700_for_account, publish_no_clobber_for_account,
};
use egl_sys::lock::{
    acquire_exclusive_lock_for_account, ensure_profile_state_dir, ensure_state_dir_for_account,
    ExclusiveLockOutcome, LockError,
};
use egl_sys::process::{
    account_can_read, effective_uid, lookup_account_by_name, AccountExec, AccountIdentity,
    MountOverlay,
};

/// The default real account created by the harness cloud-init.
const DEFAULT_ACCOUNT: &str = "egltest";

static SEQ: AtomicU64 = AtomicU64::new(0);

/// The resolved root venue, or `None` for a named non-root/absent-venue
/// skip (unless `EGRESSLOCK_REQUIRE_ROOT_VENUE=1`, which panics).
struct Venue {
    require: bool,
    account: AccountIdentity,
}

impl Venue {
    fn discover() -> Option<Self> {
        let require = std::env::var("EGRESSLOCK_REQUIRE_ROOT_VENUE").as_deref() == Ok("1");
        if effective_uid() != 0 {
            if require {
                panic!(
                    "EGRESSLOCK_REQUIRE_ROOT_VENUE=1 but effective_uid != 0 \
                     (the root-venue legs never executed)"
                );
            }
            println!("SKIP root-venue: effective_uid != 0");
            return None;
        }
        let name = std::env::var("EGRESSLOCK_ROOT_TEST_ACCOUNT")
            .unwrap_or_else(|_| DEFAULT_ACCOUNT.to_owned());
        let account = match lookup_account_by_name(&name) {
            Ok(account) => account,
            Err(error) => {
                if require {
                    panic!(
                        "EGRESSLOCK_REQUIRE_ROOT_VENUE=1 but root test account \
                         '{name}' does not resolve: {error:?}"
                    );
                }
                println!("SKIP root-venue: account '{name}' does not resolve ({error:?})");
                return None;
            }
        };
        if account.uid == 0 || account.gid == 0 {
            if require {
                panic!(
                    "EGRESSLOCK_REQUIRE_ROOT_VENUE=1 but account '{}' is root-owned \
                     (uid={}, gid={})",
                    account.name, account.uid, account.gid
                );
            }
            println!(
                "SKIP root-venue: account '{}' is root-owned (uid={}, gid={})",
                account.name, account.uid, account.gid
            );
            return None;
        }
        if !account.home.is_dir() {
            if require {
                panic!(
                    "EGRESSLOCK_REQUIRE_ROOT_VENUE=1 but account home {} is missing",
                    account.home.display()
                );
            }
            println!(
                "SKIP root-venue: account home {} is missing",
                account.home.display()
            );
            return None;
        }
        if require && !tool_available("setfacl") {
            panic!(
                "EGRESSLOCK_REQUIRE_ROOT_VENUE=1 but setfacl (acl package) is missing; \
                 re-provision the guest (vm-boot.sh --provision)"
            );
        }
        Some(Self { require, account })
    }

    fn account_in(&self, home: &Path) -> AccountIdentity {
        AccountIdentity {
            name: self.account.name.clone(),
            uid: self.account.uid,
            gid: self.account.gid,
            home: home.to_owned(),
        }
    }
}

/// A scratch directory under the real account's home, owned by the
/// account, removed (with its mode restored to `0700` first) on drop
/// (R3). A panic mid-leg cannot leave an unremovable tree behind.
struct Scratch {
    path: PathBuf,
}

impl Scratch {
    fn new(venue: &Venue, tag: &str) -> Self {
        let path = venue.account.home.join(format!(
            ".egl729-scratch-{tag}-{}-{}",
            std::process::id(),
            SEQ.fetch_add(1, Ordering::SeqCst)
        ));
        let _ = fs::remove_dir_all(&path);
        create_dir_0700_for_account(&path, venue.account.uid, venue.account.gid)
            .unwrap_or_else(|e| panic!("create scratch {}: {e}", path.display()));
        Self { path }
    }

    fn join(&self, name: &str) -> PathBuf {
        self.path.join(name)
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        if !self.path.exists() {
            return;
        }
        // Restore search permission on every directory before the
        // recursive removal: a leg may have left a 0400/0100 component.
        let _ = fs::set_permissions(&self.path, fs::Permissions::from_mode(0o700));
        if let Ok(entries) = fs::read_dir(&self.path) {
            for entry in entries.flatten() {
                let path = entry.path();
                if path.is_dir() {
                    let _ = fs::set_permissions(&path, fs::Permissions::from_mode(0o700));
                }
            }
        }
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn tool_available(name: &str) -> bool {
    Command::new(name)
        .arg("--version")
        .output()
        .map(|out| out.status.success())
        .unwrap_or(false)
}

fn mode(path: &Path) -> u32 {
    fs::metadata(path)
        .unwrap_or_else(|e| panic!("stat {}: {e}", path.display()))
        .permissions()
        .mode()
        & 0o777
}

fn owner(path: &Path) -> (u32, u32) {
    let meta = fs::metadata(path).unwrap_or_else(|e| panic!("stat {}: {e}", path.display()));
    (meta.uid(), meta.gid())
}

fn assert_owner(path: &Path, account: &AccountIdentity, expected_mode: u32) {
    assert_eq!(
        owner(path),
        (account.uid, account.gid),
        "{} must be owned {}:{}",
        path.display(),
        account.uid,
        account.gid
    );
    assert_eq!(
        mode(path),
        expected_mode,
        "{} must be mode {expected_mode:o}",
        path.display()
    );
}

/// Run `script` through `AccountExec` as the account (root mode: real
/// credential drop, optional mount overlay).
fn run_as(
    _venue: &Venue,
    account: &AccountIdentity,
    script: &str,
    overlay: Option<&MountOverlay>,
) -> Output {
    let exec = AccountExec::new(account.clone(), false);
    let mut cmd = Command::new("/bin/sh");
    cmd.args(["-c", script]);
    exec.configure(&mut cmd, overlay)
        .unwrap_or_else(|e| panic!("configure AccountExec: {e}"));
    cmd.output()
        .unwrap_or_else(|e| panic!("run AccountExec child: {e}"))
}

fn stdout_of(output: &Output) -> String {
    String::from_utf8_lossy(&output.stdout).into_owned()
}

fn setfacl(args: &[&str]) {
    let out = Command::new("setfacl")
        .args(args)
        .output()
        .unwrap_or_else(|e| panic!("run setfacl {args:?}: {e}"));
    assert!(
        out.status.success(),
        "setfacl {args:?} failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
}

fn getfacl(path: &Path) -> String {
    let out = Command::new("getfacl")
        .arg("-p")
        .arg(path)
        .output()
        .unwrap_or_else(|e| panic!("run getfacl {}: {e}", path.display()));
    assert!(
        out.status.success(),
        "getfacl {} failed: {}",
        path.display(),
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).into_owned()
}

/// Whether the effective ACL grants foreign read or write (R2): a
/// defaulting parent ACL may leave a `group::rwx` text entry, but the
/// `fchmod(0600)` must have driven the mask to `---` (the effective
/// group/other permissions). Falls back to the plain `group::` bits
/// when the file carries no extended ACL at all.
///
/// A predicate, not an assert: Leg 2 evaluates it on the pre-existing
/// `0644` sibling (the negative control that must come back `true`) as
/// well as the published `0600` files (which must come back `false`),
/// so deleting the `fchmod` in `pin_temp_file_for_account` cannot leave
/// the mask assertion vacuous (EGL-729 R2/F2).
fn acl_grants_foreign_read_write(path: &Path) -> bool {
    let acl = getfacl(path);
    let perms_after = |prefix: &str| -> Option<String> {
        acl.lines()
            .find_map(|line| line.strip_prefix(prefix).map(str::to_owned))
    };
    let grants = |perms: &str| perms.contains('r') || perms.contains('w');
    if let Some(mask) = perms_after("mask::") {
        if grants(&mask) {
            return true;
        }
    } else if let Some(group) = perms_after("group::") {
        if grants(&group) {
            return true;
        }
    }
    perms_after("other::").is_some_and(|other| grants(&other))
}

// --- Leg 1: state-dir/lock fchown+fchmod (EGL-673 F3/F10) ----------------

#[test]
fn leg1_state_dir_and_lock_fchown() {
    let Some(venue) = Venue::discover() else {
        return;
    };
    let scratch = Scratch::new(&venue, "leg1");
    let account = venue.account_in(&scratch.path);

    let outcome = acquire_exclusive_lock_for_account(&account, 0).expect("root lock acquire");
    let ExclusiveLockOutcome::Held { guard, warning } = outcome;
    assert!(warning.is_none(), "holder record must be writable");

    for suffix in [".local", ".local/state", ".local/state/egresslock"] {
        assert_owner(&scratch.path.join(suffix), &account, 0o700);
    }
    let lock_path = scratch.path.join(".local/state/egresslock/engine.lock");
    assert_eq!(
        owner(&lock_path),
        (account.uid, account.gid),
        "engine.lock must be account-owned"
    );
    assert!(lock_path.is_file(), "engine.lock must be a regular file");
    drop(guard);

    // The point of the fixup: the account can now acquire the lock.
    let out = run_as(
        &venue,
        &account,
        "exec 9<>\"$HOME/.local/state/egresslock/engine.lock\" \
         && flock -n \"$HOME/.local/state/egresslock/engine.lock\" true",
        None,
    );
    assert!(
        out.status.success(),
        "account cannot lock the root-created state dir: {out:?}"
    );
}

// --- Leg 6: per-profile state dir ownership + symlink refusal (EGL-793) --

#[test]
fn leg6_profile_state_dir_ownership_and_symlink_refusal() {
    let Some(venue) = Venue::discover() else {
        return;
    };
    let scratch = Scratch::new(&venue, "leg6");
    let account = venue.account_in(&scratch.path);

    // A symlinked `<state_dir>` component is refused before any write,
    // and nothing is created through the link.
    let outside = scratch.join("outside-state");
    create_dir_0700_for_account(&outside, account.uid, account.gid).expect("outside dir");
    let state_parent = scratch.join(".local/state");
    create_dir_0755_for_account(&scratch.join(".local"), account.uid, account.gid)
        .expect("local dir");
    create_dir_0755_for_account(&state_parent, account.uid, account.gid).expect("state dir");
    std::os::unix::fs::symlink(&outside, state_parent.join("egresslock")).expect("state symlink");
    match ensure_state_dir_for_account(&account) {
        Err(LockError::StateDirCreate { path, reason }) => {
            assert_eq!(path, state_parent.join("egresslock"));
            assert!(
                reason.contains("refusing to follow a symlink"),
                "unexpected refusal reason: {reason}"
            );
        }
        other => panic!("expected StateDirCreate for symlinked state dir, got {other:?}"),
    }
    assert!(
        !outside.join("gateway-build.log").exists() && !outside.join("profiles").exists(),
        "nothing may be created through the state symlink"
    );
    fs::remove_file(state_parent.join("egresslock")).expect("remove state symlink");

    // Root creates `profiles/<p>` for the account: every component is
    // account-owned 0700 and the account can write the records inside.
    let profile_dir = ensure_profile_state_dir(&account, "main").expect("root profile state dir");
    assert_eq!(
        profile_dir,
        scratch.path.join(".local/state/egresslock/profiles/main")
    );
    for (path, expected_mode) in [
        (scratch.join(".local/state/egresslock"), 0o700),
        (scratch.path.join(".local/state/egresslock/profiles"), 0o700),
        (profile_dir.clone(), 0o700),
    ] {
        assert_owner(&path, &account, expected_mode);
    }
    let out = run_as(
        &venue,
        &account,
        "printf 'record' > \"$HOME/.local/state/egresslock/profiles/main/pins\" \
         && test \"$(cat \"$HOME/.local/state/egresslock/profiles/main/pins\")\" = record",
        None,
    );
    assert!(
        out.status.success(),
        "account cannot write its profile state dir: {out:?}"
    );

    // A symlinked `profiles/<p>` leaf is refused the same way.
    let outside_profile = scratch.join("outside-profile");
    create_dir_0700_for_account(&outside_profile, account.uid, account.gid)
        .expect("outside profile dir");
    std::os::unix::fs::symlink(&outside_profile, profile_dir.parent().unwrap().join("evil"))
        .expect("profile symlink");
    match ensure_profile_state_dir(&account, "evil") {
        Err(LockError::StateDirCreate { reason, .. }) => {
            assert!(
                reason.contains("refusing to follow a symlink"),
                "unexpected refusal reason: {reason}"
            );
        }
        other => panic!("expected StateDirCreate for symlinked profile dir, got {other:?}"),
    }
    assert!(
        !outside_profile.join("pins").exists(),
        "nothing may be written through the profile-state link"
    );
}

// --- Leg 7: real root init bundle/applet against state symlink (EGL-793 F13) ---

/// Minimal `EnvSource` for the root-venue init fixture (production
/// euid, fixed PATH for the stub tool lookup).
struct VenueEnv {
    vars: std::collections::BTreeMap<String, String>,
}

impl EnvSource for VenueEnv {
    fn euid(&self) -> u32 {
        effective_uid()
    }

    fn lookup(&self, name: &str) -> Option<std::ffi::OsString> {
        self.vars.get(name).map(std::ffi::OsString::from)
    }

    fn pairs(&self) -> Vec<(String, String)> {
        self.vars
            .iter()
            .map(|(name, value)| (name.clone(), value.clone()))
            .collect()
    }
}

fn write_account_file(path: &Path, content: &str, mode: u32, account: &AccountIdentity) {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).expect("fixture parent");
    }
    fs::write(path, content).unwrap_or_else(|e| panic!("write {}: {e}", path.display()));
    chown(path, Some(account.uid), Some(account.gid)).expect("chown fixture file");
    fs::set_permissions(path, fs::Permissions::from_mode(mode))
        .unwrap_or_else(|e| panic!("chmod {}: {e}", path.display()));
}

#[test]
fn leg7_init_bundle_refuses_symlinked_state_and_writes_account_owned_log() {
    let Some(venue) = Venue::discover() else {
        return;
    };
    let scratch = Scratch::new(&venue, "leg7");
    let account = venue.account_in(&scratch.path);
    let uid = account.uid;
    let gid = account.gid;

    // Fixture home: v1 profile directory, stub engine/systemctl/
    // loginctl/podman, and PATH pointing at the stubs plus the system
    // shell dirs.
    let confdir = scratch.path.join(".config/egresslock");
    create_dir_0755_for_account(&scratch.path.join(".config"), uid, gid).expect("config dir");
    create_dir_0755_for_account(&confdir, uid, gid).expect("confdir");
    let profiles = confdir.join("profiles");
    let profile_dir = profiles.join("main");
    create_dir_0700_for_account(&profiles, uid, gid).expect("profiles dir");
    create_dir_0700_for_account(&profile_dir, uid, gid).expect("profile dir");
    write_account_file(
        &profile_dir.join("profile.conf"),
        "schema = 1\n\n[network]\nsubnet = 10.100.0.0/24\ngateway_ip = 10.100.0.2\ngateway_port = 3128\n\n[policy]\n",
        0o600,
        &account,
    );
    write_account_file(&profile_dir.join("proxy.allowlist"), "", 0o600, &account);
    write_account_file(&profile_dir.join("direct.allowlist"), "", 0o600, &account);

    let prefix = scratch.join("prefix");
    create_dir_0755_for_account(&prefix, uid, gid).expect("prefix");
    write_account_file(
        &prefix.join("egresslock"),
        "#!/bin/sh\ncase \"$1\" in\n list) printf 'PROFILE SUBNET\\nmain 10.100.0.0/24\\n' ;;\n allowlist) exit 0 ;;\nesac\nexit 0\n",
        0o755,
        &account,
    );
    let bin = scratch.join("bin");
    create_dir_0755_for_account(&bin, uid, gid).expect("bin");
    write_account_file(
        &bin.join("systemctl"),
        "#!/bin/sh\nexit 0\n",
        0o755,
        &account,
    );
    write_account_file(
        &bin.join("loginctl"),
        "#!/bin/sh\nexit 0\n",
        0o755,
        &account,
    );
    write_account_file(
        &bin.join("podman"),
        "#!/bin/sh\nif [ \"$1\" = image ] && [ \"$2\" = exists ]; then exit 1; fi\nif [ \"$1\" = build ]; then echo simulated-build; exit 0; fi\nexit 0\n",
        0o755,
        &account,
    );
    let share = scratch.join("share");
    create_dir_0755_for_account(&share, uid, gid).expect("share");

    let mut vars = std::collections::BTreeMap::new();
    vars.insert(
        "PATH".to_owned(),
        format!("{}:/usr/bin:/bin", bin.display()),
    );
    let env_source = VenueEnv { vars };
    let mut resolve_err = Vec::new();
    let setup_env = SetupEnv::resolve(&env_source, &mut resolve_err)
        .expect("resolve setup env")
        .expect("setup env accepted");
    let ctx = SetupContext::new(account.clone(), prefix.clone(), share.clone(), false, 30);

    // Stage a symlinked `.local/state/egresslock`: the real init bundle
    // must fail closed at step 4 and write nothing through the link.
    let local = scratch.path.join(".local");
    create_dir_0755_for_account(&local, uid, gid).expect("local");
    create_dir_0755_for_account(&local.join("state"), uid, gid).expect("state");
    let outside = scratch.join("outside-state");
    create_dir_0700_for_account(&outside, uid, gid).expect("outside state");
    let state_link = local.join("state/egresslock");
    std::os::unix::fs::symlink(&outside, &state_link).expect("state symlink");

    let mut stdout = Vec::new();
    let mut stderr = Vec::new();
    let code = run_init_bundle(
        &ctx,
        &setup_env,
        None,
        false,
        &env_source,
        &scratch.path,
        &mut stdout,
        &mut stderr,
    )
    .expect("init bundle runs");
    let stdout_text = String::from_utf8_lossy(&stdout);
    let stderr_text = String::from_utf8_lossy(&stderr);
    assert_eq!(
        code,
        ExitCode::FailClosed,
        "stdout:\n{stdout_text}\nstderr:\n{stderr_text}"
    );
    assert!(
        stdout_text.contains("4) gateway image … FAIL"),
        "{stdout_text}"
    );
    assert!(
        stderr_text.contains("refusing to write the gateway build log")
            && stderr_text.contains("refusing to follow a symlink"),
        "{stderr_text}"
    );
    assert!(
        stderr_text.contains(&state_link.display().to_string()),
        "the refusal names the symlinked state component: {stderr_text}"
    );
    assert!(
        fs::symlink_metadata(&state_link)
            .expect("state link still present")
            .file_type()
            .is_symlink(),
        "the symlink itself is left in place"
    );
    assert!(
        !outside.join("gateway-build.log").exists() && !outside.join("profiles").exists(),
        "nothing may be written through the state symlink"
    );

    // Remove the link and run the full bundle: the root open creates an
    // account-owned regular `gateway-build.log` under the real state dir.
    fs::remove_file(&state_link).expect("remove state link");
    let mut stdout = Vec::new();
    let mut stderr = Vec::new();
    let code = run_init_bundle(
        &ctx,
        &setup_env,
        None,
        false,
        &env_source,
        &scratch.path,
        &mut stdout,
        &mut stderr,
    )
    .expect("init bundle runs");
    let stdout_text = String::from_utf8_lossy(&stdout);
    let stderr_text = String::from_utf8_lossy(&stderr);
    assert_eq!(
        code,
        ExitCode::Ok,
        "stdout:\n{stdout_text}\nstderr:\n{stderr_text}"
    );
    assert!(
        stdout_text.contains("4) gateway image … OK")
            && stdout_text.contains(&format!(
                "account '{}' is ready — it can ensure profiles now",
                account.name
            )),
        "stdout:\n{stdout_text}"
    );
    let log_path = scratch
        .path
        .join(".local/state/egresslock/gateway-build.log");
    let meta = fs::symlink_metadata(&log_path).expect("build log exists");
    assert!(meta.file_type().is_file(), "build log is a regular file");
    assert_eq!(
        owner(&log_path),
        (uid, gid),
        "root-created build log must be account-owned"
    );
    assert_eq!(meta.permissions().mode() & 0o600, 0o600);
    assert_eq!(meta.permissions().mode() & 0o022, 0);
    assert!(
        fs::read_to_string(&log_path)
            .expect("read build log")
            .contains("simulated-build"),
        "the podman build stream landed in the account log"
    );
    assert_owner(
        &scratch.path.join(".local/state/egresslock"),
        &account,
        0o700,
    );
}

// --- Leg 2: pair/starter fchown under a default POSIX ACL (EGL-674 F6) ---

#[test]
fn leg2_publish_and_dir_fchown_under_default_acl() {
    let Some(venue) = Venue::discover() else {
        return;
    };
    if !tool_available("setfacl") {
        if venue.require {
            panic!("EGRESSLOCK_REQUIRE_ROOT_VENUE=1 but setfacl is missing");
        }
        println!("SKIP root-venue: setfacl is missing");
        return;
    }
    let scratch = Scratch::new(&venue, "leg2");
    let account = venue.account_in(&scratch.path);
    let parent = scratch.join("acl-parent");
    create_dir_0755_for_account(&parent, account.uid, account.gid).expect("acl parent");
    // Permissive default ACL: a naive open(O_CREAT, 0600) would inherit
    // group/other access; publish_no_clobber_for_account must fchmod it
    // away.
    setfacl(&[
        "-d",
        "-m",
        "u::rwx,g::rwx,o::rwx",
        parent.to_str().expect("utf-8 scratch path"),
    ]);
    // A pre-existing foreign-owned sibling must be preserved untouched.
    let sibling = parent.join("foreign-sibling");
    fs::write(&sibling, b"foreign").expect("foreign sibling");
    chown(&sibling, Some(0), Some(0)).expect("chown sibling root");
    fs::set_permissions(&sibling, fs::Permissions::from_mode(0o644)).expect("chmod sibling");
    let sibling_before = (
        owner(&sibling),
        mode(&sibling),
        fs::read(&sibling).expect("read sibling"),
    );

    let published = parent.join("main.conf");
    publish_no_clobber_for_account(
        &published,
        b"profile main\n",
        0o600,
        true,
        account.uid,
        account.gid,
    )
    .expect("publish as account");
    assert_owner(&published, &account, 0o600);
    assert_eq!(fs::read(&published).unwrap(), b"profile main\n");
    // EGL-729 R2/F2 negative control: the predicate must discriminate.
    // The pre-existing `0644` sibling inherited the permissive default
    // ACL and still grants foreign read/write; the published `0600`
    // file is mask-clean. Without the first assert a broken predicate
    // (or a deleted `fchmod`) could stay green on the second.
    assert!(
        acl_grants_foreign_read_write(&sibling),
        "the 0644 sibling under the default ACL must grant foreign read/write: {}",
        sibling.display()
    );
    assert!(
        !acl_grants_foreign_read_write(&published),
        "the published 0600 file grants foreign read/write: {}",
        published.display()
    );
    if let Ok(nobody) = lookup_account_by_name("nobody") {
        assert!(
            !account_can_read(&published, &nobody),
            "a non-owner account can read the published 0600 file"
        );
    }

    let created = parent.join("created-0755");
    create_dir_0755_for_account(&created, account.uid, account.gid).expect("create 0755");
    assert_owner(&created, &account, 0o755);

    let pinned = parent.join("pinned-0700");
    fs::create_dir(&pinned).expect("pre-create pinned dir");
    pin_dir_0700_for_account(&pinned, account.uid, account.gid).expect("pin 0700");
    assert_owner(&pinned, &account, 0o700);

    let sibling_after = (
        owner(&sibling),
        mode(&sibling),
        fs::read(&sibling).expect("read sibling"),
    );
    assert_eq!(
        sibling_after, sibling_before,
        "the pre-existing foreign sibling changed"
    );
}

// --- Leg 3: AccountExec drop + mount overlay (EGL-691 F1/F3) -------------

#[test]
fn leg3_account_exec_drop_and_mount_overlay() {
    let Some(venue) = Venue::discover() else {
        return;
    };
    let account = venue.account.clone();

    let out = run_as(
        &venue,
        &account,
        "printf '%s|%s|%s|%s' \"$(id -ru)\" \"$(id -rg)\" \"$(id -G)\" \"$PWD\"",
        None,
    );
    assert!(
        out.status.success(),
        "credential-drop child failed: {out:?}"
    );
    let text = stdout_of(&out);
    let mut parts = text.split('|');
    assert_eq!(
        parts.next().unwrap_or_default().to_owned(),
        account.uid.to_string()
    );
    assert_eq!(
        parts.next().unwrap_or_default().to_owned(),
        account.gid.to_string()
    );
    let child_groups = parts.next().unwrap_or_default();
    let expected_groups = Command::new("id")
        .arg("-G")
        .arg(&account.name)
        .output()
        .expect("id -G");
    let mut child: Vec<u32> = child_groups
        .split_whitespace()
        .filter_map(|g| g.parse().ok())
        .collect();
    let mut expected: Vec<u32> = String::from_utf8_lossy(&expected_groups.stdout)
        .split_whitespace()
        .filter_map(|g| g.parse().ok())
        .collect();
    child.sort_unstable();
    child.dedup();
    expected.sort_unstable();
    expected.dedup();
    assert_eq!(child, expected, "supplementary groups after the drop");
    assert_eq!(
        parts.next().unwrap_or_default().to_owned(),
        account.home.to_string_lossy().into_owned()
    );
    assert!(
        !child_groups.split_whitespace().any(|g| g == "0"),
        "supplementary root group survived the drop: {text}"
    );

    // Mount overlay: the child sees the staged bytes at the live target
    // path; the host target is untouched, and no mount leaks back into
    // the caller's namespace (R3).
    let scratch = Scratch::new(&venue, "leg3");
    let stage = scratch.join("stage");
    let target = scratch.join("target");
    create_dir_0755_for_account(&stage, account.uid, account.gid).expect("stage dir");
    create_dir_0755_for_account(&target, account.uid, account.gid).expect("target dir");
    fs::write(stage.join("main.conf"), b"staged").expect("stage marker");
    fs::write(target.join("main.conf"), b"live").expect("target marker");
    for marker in [stage.join("main.conf"), target.join("main.conf")] {
        chown(&marker, Some(account.uid), Some(account.gid)).expect("chown marker");
        fs::set_permissions(&marker, fs::Permissions::from_mode(0o644)).expect("chmod marker");
    }
    let overlay = MountOverlay {
        stage: stage.clone(),
        target: target.clone(),
    };
    let mut script = String::new();
    let _ = write!(
        script,
        "cat '{target}/main.conf'; printf '%s' staged-write > '{target}/write-probe'; \
         printf '%s' done",
        target = target.display()
    );
    let out = run_as(&venue, &account, &script, Some(&overlay));
    if out.status.code() == Some(125) {
        if venue.require {
            panic!("EGRESSLOCK_REQUIRE_ROOT_VENUE=1 but CLONE_NEWNS is denied: {out:?}");
        }
        println!("SKIP root-venue: CLONE_NEWNS is denied on this venue");
        return;
    }
    assert!(out.status.success(), "overlay child failed: {out:?}");
    assert_eq!(stdout_of(&out), "stageddone");
    assert_eq!(
        fs::read_to_string(target.join("main.conf")).expect("live target"),
        "live",
        "the overlay child wrote through to the live target"
    );
    assert!(
        !target.join("write-probe").exists(),
        "the bind overlay did not capture the child's write"
    );
    assert_eq!(
        fs::read_to_string(stage.join("write-probe")).expect("staged write"),
        "staged-write"
    );
    let mountinfo = fs::read_to_string("/proc/self/mountinfo").expect("mountinfo");
    assert!(
        !mountinfo.contains(&target.to_string_lossy().to_string()),
        "the child's bind mount leaked into the caller's mount namespace"
    );
}

// --- Leg 4: gateway log + confdir traverse guard (EGL-693 F5) ------------

#[test]
fn leg4_gateway_log_and_confdir_traverse_guard() {
    let Some(venue) = Venue::discover() else {
        return;
    };
    let scratch = Scratch::new(&venue, "leg4");
    let account = venue.account_in(&scratch.path);

    let log = scratch.join("gateway-build.log");
    {
        let mut file = open_gateway_build_log_for_account(&log, account.uid, account.gid)
            .expect("root opens the gateway build log");
        file.write_all(b"build output\n").expect("write log");
    }
    assert_eq!(owner(&log), (account.uid, account.gid));
    let log_mode = mode(&log);
    assert_eq!(
        log_mode & 0o600,
        0o600,
        "the build log must stay owner read/write"
    );
    assert_eq!(
        log_mode & 0o022,
        0,
        "the build log must not be group/other writable"
    );
    assert_eq!(fs::read(&log).unwrap(), b"build output\n");

    // A symlinked target is refused, never truncated.
    let victim = scratch.join("victim");
    fs::write(&victim, b"keep").expect("victim");
    let link = scratch.join("gateway-build-link.log");
    std::os::unix::fs::symlink(&victim, &link).expect("symlink log");
    let err = open_gateway_build_log_for_account(&link, account.uid, account.gid)
        .expect_err("a symlinked build log must be refused");
    assert_eq!(err.raw_os_error(), Some(40), "expected ELOOP, got {err:?}");
    assert_eq!(fs::read(&victim).unwrap(), b"keep");

    // The real setup confdir writer: `root:root 0400` refuses (search is
    // denied to the account even though root has CAP_DAC_OVERRIDE), and
    // `egltest:egltest 0100` is accepted and left at its operator mode.
    let home = scratch.join("confdir-home");
    create_dir_0700_for_account(&home, account.uid, account.gid).expect("confdir home");
    let setup_account = venue.account_in(&home);
    let ctx = SetupContext::new(
        setup_account.clone(),
        scratch.join("prefix"),
        scratch.join("share"),
        false,
        1,
    );
    let config = home.join(".config");

    create_dir_0755_for_account(&config, account.uid, account.gid).expect("config dir");
    chown(&config, Some(0), Some(0)).expect("chown config root");
    fs::set_permissions(&config, fs::Permissions::from_mode(0o400)).expect("chmod config 0400");
    let err = ensure_account_confdir_0700(&ctx).expect_err("0400 root:root must be refused");
    assert_eq!(err.kind(), std::io::ErrorKind::PermissionDenied, "{err}");
    assert!(
        err.to_string()
            .contains("cannot traverse it (check its ownership and permissions)"),
        "{err}"
    );
    assert!(
        !ctx.confdir.exists(),
        "the writer created a confdir inside an unreachable tree"
    );

    fs::remove_dir(&config).expect("remove refused config");
    create_dir_0755_for_account(&config, account.uid, account.gid).expect("config dir again");
    fs::set_permissions(&config, fs::Permissions::from_mode(0o100)).expect("chmod config 0100");
    ensure_account_confdir_0700(&ctx).expect("0100 account-owned config is traversable");
    assert_eq!(
        mode(&config),
        0o100,
        "an existing operator-set component mode is never rewritten"
    );
    assert_owner(&ctx.confdir, &setup_account, 0o700);
}

// --- Leg 5: live state-dir traverse guard (EGL-691 F8/F12) ---------------

#[test]
fn leg5_state_dir_traverse_guard_live_root() {
    let Some(venue) = Venue::discover() else {
        return;
    };
    let scratch = Scratch::new(&venue, "leg5");
    let account = venue.account_in(&scratch.path);
    let local = scratch.path.join(".local");
    create_dir_0755_for_account(&local, account.uid, account.gid).expect("local dir");
    chown(&local, Some(0), Some(0)).expect("chown local root");
    fs::set_permissions(&local, fs::Permissions::from_mode(0o400)).expect("chmod local 0400");

    let err = acquire_exclusive_lock_for_account(&account, 0)
        .expect_err("root:root 0400 .local must be refused");
    match err {
        LockError::StateDirCreate { path, reason } => {
            assert_eq!(path, local);
            assert!(
                reason.contains("cannot traverse it"),
                "unexpected refusal reason: {reason}"
            );
        }
        other => panic!("expected StateDirCreate, got {other:?}"),
    }
    assert!(
        !scratch.path.join(".local/state").exists(),
        "nothing was created inside an unreachable tree"
    );

    chown(&local, Some(account.uid), Some(account.gid)).expect("chown local account");
    fs::set_permissions(&local, fs::Permissions::from_mode(0o100)).expect("chmod local 0100");
    let outcome = acquire_exclusive_lock_for_account(&account, 0)
        .expect("0100 account-owned .local is traversable");
    let ExclusiveLockOutcome::Held { guard, warning } = outcome;
    assert!(warning.is_none());
    for (suffix, expected_mode) in [
        ("state", 0o700),
        ("state/egresslock", 0o700),
        ("state/egresslock/engine.lock", 0o600),
    ] {
        let path = local.join(suffix);
        assert_eq!(
            owner(&path),
            (account.uid, account.gid),
            "{} must be account-owned",
            path.display()
        );
        assert_eq!(
            mode(&path),
            expected_mode,
            "{} mode mismatch",
            path.display()
        );
    }
    drop(guard);
}
