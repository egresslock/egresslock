//! Multicall integration tests: the four applets exercised through
//! real `argv[0]` dispatch (symlinked copies of the built binary),
//! real environment, and real process exit codes (EGL-671 R2/R3
//! vectors).

use std::ffi::OsString;
use std::os::unix::fs::symlink;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicU64, Ordering};

static SEQ: AtomicU64 = AtomicU64::new(0);

/// A symlink farm of the multicall names, plus one unknown stem to
/// pin the engine default.
fn applet_dir() -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "egl-cli-multicall-{}-{}",
        std::process::id(),
        SEQ.fetch_add(1, Ordering::SeqCst)
    ));
    std::fs::create_dir_all(&dir).expect("scratch dir");
    let bin = env!("CARGO_BIN_EXE_egresslock");
    for name in [
        "egresslock",
        "egresslock-setup",
        "egresslock-verify",
        "egresslock-start",
        "wrapper-tool",
    ] {
        symlink(bin, dir.join(name)).expect("symlink");
    }
    dir
}

fn spawn(dir: &Path, applet: &str, args: &[&str]) -> Command {
    let mut cmd = Command::new(dir.join(applet));
    cmd.args(args);
    // A deterministic census: start from an empty environment and
    // set exactly what each case needs.
    cmd.env_clear();
    cmd
}

fn run(mut cmd: Command) -> (i32, String, String) {
    // EGL-683: a sibling test thread's fork can briefly clone an open
    // write descriptor onto a freshly copied fixture binary; exec then
    // fails ETXTBSY until that child reaches its own execve. Retry the
    // same transient window the engine's runtime adapter retries.
    let output = loop {
        match cmd.output() {
            Ok(output) => break output,
            Err(error) if is_etxtbsy(&error) => {
                std::thread::sleep(std::time::Duration::from_millis(2));
            }
            Err(error) => panic!("spawn: {error:?}"),
        }
    };
    let Output {
        status,
        stdout,
        stderr,
    } = output;
    (
        status.code().unwrap_or(-1),
        String::from_utf8_lossy(&stdout).into_owned(),
        String::from_utf8_lossy(&stderr).into_owned(),
    )
}

fn is_etxtbsy(error: &std::io::Error) -> bool {
    error.raw_os_error() == Some(26)
}

fn cleanup(dir: &Path) {
    std::fs::remove_dir_all(dir).ok();
}

fn scratch(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "egl-cli-multicall-{tag}-{}-{}",
        std::process::id(),
        SEQ.fetch_add(1, Ordering::SeqCst)
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("scratch dir");
    dir
}

const V1_CONF: &str = "schema = 1\n[network]\nsubnet = 10.100.0.0/24\n\
gateway_ip = 10.100.0.2\ngateway_port = 3128\n";

fn profile_dir(home: &Path, profile: &str) -> PathBuf {
    home.join(".config/egresslock/profiles").join(profile)
}

fn profile_conf(home: &Path, profile: &str) -> PathBuf {
    profile_dir(home, profile).join("profile.conf")
}

fn proxy_allowlist(home: &Path, profile: &str) -> PathBuf {
    profile_dir(home, profile).join("proxy.allowlist")
}

/// Write a v1 profile directory for the integration fixtures.
fn write_profile(
    home: &Path,
    profile: &str,
    conf: &str,
    proxy: Option<&[u8]>,
    direct: Option<&[u8]>,
) {
    use std::os::unix::fs::PermissionsExt;
    let dir = profile_dir(home, profile);
    std::fs::create_dir_all(&dir).expect("profile dir");
    std::fs::write(dir.join("profile.conf"), conf).expect("profile.conf");
    if let Some(bytes) = proxy {
        let path = dir.join("proxy.allowlist");
        std::fs::write(&path, bytes).expect("proxy.allowlist");
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600))
            .expect("chmod proxy.allowlist");
    }
    if let Some(bytes) = direct {
        let path = dir.join("direct.allowlist");
        std::fs::write(&path, bytes).expect("direct.allowlist");
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600))
            .expect("chmod direct.allowlist");
    }
}

/// Write an executable `/bin/sh` script.
fn write_script(path: &Path, body: &str) {
    use std::os::unix::fs::PermissionsExt;
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).expect("script dir");
    }
    std::fs::write(path, format!("#!/bin/sh\n{body}")).expect("write script");
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o755)).expect("chmod script");
}

/// A kit dir with an executable stub `egresslock` and the given body.
fn stub_kit(tag: &str, body: &str) -> PathBuf {
    let kit = scratch(tag);
    write_script(&kit.join("egresslock"), body);
    kit
}

/// A shipped-kit-shaped directory for the `--version` contract: the
/// multicall ELF copied next to its applet links with a `VERSION` stamp
/// beside it (ARC-16-D5). The copy — not a symlink — keeps both
/// `argv[0]` and `/proc/self/exe` inside the staged kit, so the answer
/// cannot depend on where cargo put the build tree (EGL-750 F39).
fn kit_dir(tag: &str, stamp: &str) -> PathBuf {
    let dir = scratch(tag);
    std::fs::copy(env!("CARGO_BIN_EXE_egresslock"), dir.join("egresslock"))
        .expect("copy the multicall ELF");
    std::fs::write(dir.join("VERSION"), format!("{stamp}\n")).expect("write the kit VERSION");
    for name in [
        "egresslock-setup",
        "egresslock-verify",
        "egresslock-start",
        "wrapper-tool",
    ] {
        symlink(dir.join("egresslock"), dir.join(name)).expect("symlink");
    }
    dir
}

fn euid() -> u32 {
    egl_sys::process::effective_uid()
}

/// EGL-702: these vectors exercise the non-root kit seam
/// (`ARCMOCK_PASSWD_HOME`, scratch homes, signal traps). Under
/// `unshare -r` the engine's root guard fires before the behavior under
/// test; the root-branch coverage lives in the unit suites (EGL-691
/// F20/F12), so skip the vector instead of asserting a root shape it
/// does not model.
macro_rules! non_root_test {
    () => {
        if euid() == 0 {
            // libtest has no runtime dynamic-skip counter on stable Rust:
            // disclose the skip on stderr so a root-venue run cannot look
            // like a silent pass. EGL-729 covers the euid == 0 counterpart.
            eprintln!("SKIP non-root-kit-seam: requires effective_uid() != 0");
            return;
        }
    };
}

// ------------------------------------------------------------------
// egresslock (engine)
// ------------------------------------------------------------------

#[test]
fn engine_dispatch_via_argv0() {
    let dir = applet_dir();
    // Unknown argv[0] defaults to the engine (no PATH wrapper needed).
    let mut cmd = spawn(&dir, "wrapper-tool", &[]);
    cmd.env("TERM", "dumb");
    let (code, stdout, _) = run(cmd);
    assert_eq!(code, 0);
    assert!(stdout.starts_with("usage: egresslock COMMAND"));
    cleanup(&dir);
}

#[test]
fn engine_config_refusal_wins_over_everything() {
    let dir = applet_dir();
    for args in [
        vec!["--config"],
        vec!["--config=/tmp/x.conf"],
        vec!["ensure", "main", "--config"],
        vec!["--version", "--config"],
    ] {
        let (code, stdout, stderr) = run(spawn(&dir, "egresslock", &args));
        assert_eq!(code, 2, "rc for {args:?}");
        assert!(stdout.is_empty(), "stdout for {args:?}");
        assert!(
            stderr.starts_with(
                "Error: --config has been removed (v0.9.0); a profile's config is always ACCOUNT_HOME/.config/egresslock/profiles/PROFILE/profile.conf"
            ),
            "EGL-325 line for {args:?}: {stderr}"
        );
    }
    cleanup(&dir);
}

#[test]
fn engine_env_census_and_gate_warn_on_stderr_only() {
    let dir = applet_dir();
    let mut cmd = spawn(&dir, "egresslock", &[]);
    cmd.env("EGRESSLOCK_CONF", "/tmp/old.conf")
        .env("EGRESSLOCK_MYSTERY", "zzz")
        .env("EGRESSLOCK_KIT_ALLOW_NON_ROOT", "0")
        .env("EGRESSLOCK_PROFILE", "main"); // known: silent
    let (code, stdout, stderr) = run(cmd);
    assert_eq!(code, 0, "warnings never change the rc");
    assert!(stdout.starts_with("usage: egresslock COMMAND"));
    let lines: Vec<&str> = stderr.lines().collect();
    assert_eq!(
        lines,
        vec![
            "Warning: EGRESSLOCK_CONF is retired and is no longer read.",
            "Warning: EGRESSLOCK_MYSTERY is not a recognized EGRESSLOCK_ variable; it is not read. Check the spelling, or unset it if it is a leftover.",
            "Warning: EGRESSLOCK_KIT_ALLOW_NON_ROOT is set but is not the exact value 1, so test mode is off; test-harness overrides are ignored.",
        ],
        "census warnings, LC_ALL=C sorted, EGL-491 last: {stderr}"
    );
    // Values never leak.
    assert!(!stderr.contains("/tmp/old.conf"));
    assert!(!stderr.contains("zzz"));
    // Exact value 1: gate warning gone, everything else unchanged.
    let mut cmd = spawn(&dir, "egresslock", &[]);
    cmd.env("EGRESSLOCK_CONF", "")
        .env("EGRESSLOCK_KIT_ALLOW_NON_ROOT", "1");
    let (code, _, stderr) = run(cmd);
    assert_eq!(code, 0);
    assert_eq!(
        stderr.lines().collect::<Vec<_>>(),
        vec!["Warning: EGRESSLOCK_CONF is retired and is no longer read."],
        "empty value still counts as set (EGL-385)"
    );
    cleanup(&dir);
}

#[test]
fn engine_version_and_help() {
    // F39: `--version` is the shipped kit stamp (ARC-16-D5), so stage
    // the kit contract — the ELF copied beside its `VERSION` — instead
    // of trusting the cargo target layout. CI pins CARGO_TARGET_DIR
    // outside the tree, where the exe-relative fallback is `"dev"`.
    // The suffix keeps the expected answer out of every repo-layout
    // candidate, so a stale fallback cannot satisfy the pin either.
    let version_base =
        std::fs::read_to_string(Path::new(env!("CARGO_MANIFEST_DIR")).join("../../VERSION_BASE"))
            .expect("read the repo VERSION_BASE");
    let version_base = version_base.trim();
    assert!(!version_base.is_empty(), "VERSION_BASE is empty");
    let stamp = format!("{version_base}-staged-kit");
    let dir = kit_dir("version-kit", &stamp);
    let (code, stdout, stderr) = run(spawn(&dir, "egresslock", &["--version"]));
    assert_eq!(code, 0);
    assert!(stderr.is_empty());
    assert_eq!(stdout.lines().count(), 1, "one version line: {stdout:?}");
    assert_eq!(
        stdout.trim(),
        stamp,
        "version output must be the kit VERSION staged beside the ELF"
    );

    // -h / --help / bare `help` print the FULL one-page usage
    // (`usage()`, ARC-20-D1), rc 0, stderr clean.
    for args in [
        &["-h"] as &[&str],
        &["--help"],
        &["help"],
        &["help", "config"],
    ] {
        let (code, stdout, stderr) = run(spawn(&dir, "egresslock", args));
        assert_eq!(code, 0, "rc for {args:?}");
        assert!(stderr.is_empty(), "stderr for {args:?}");
        if *args == ["help", "config"] {
            assert!(
                stdout.starts_with("Profile configuration\n"),
                "the config topic page: {stdout:?}"
            );
        } else {
            assert!(
                stdout.starts_with("Usage:\n  egresslock COMMAND [args...]"),
                "full usage head for {args:?}: {stdout:?}"
            );
            assert!(
                stdout.contains("Run 'egresslock help COMMAND' for one command's details, or"),
                "full usage pointer for {args:?}"
            );
            assert!(
                stdout.contains(
                    "  egresslock --version                              kit stamp (or 'dev')"
                ),
                "full usage tail for {args:?}"
            );
        }
    }
    // An unknown help topic keeps the three-line usage error.
    let (code, stdout, stderr) = run(spawn(&dir, "egresslock", &["help", "wat"]));
    assert_eq!(code, 2);
    assert!(stdout.is_empty());
    assert_eq!(
        stderr,
        "Error: unknown help topic 'wat'.\n\
         usage: egresslock help [COMMAND or config or env]\n\
         run 'egresslock help' for the command list.\n"
    );
    cleanup(&dir);
}

#[test]
fn engine_bare_verb_shapes_are_usage_errors() {
    non_root_test!();
    let dir = applet_dir();
    // Bare verbs: pre-conf argv shape errors, rc 2, zero state read
    // (EGL-228-D2 — no conf, no lock, no passwd lookup).
    for (args, first) in [
        (&["ensure"][..], "Error: ensure requires a profile name."),
        (&["verify"][..], "Error: verify requires a profile name."),
        (&["teardown"][..], "Error: teardown requires an argument."),
        (&["rules"][..], "Error: rules requires a profile name."),
        (&["init"][..], "Error: init requires a profile name."),
        (
            &["drop-unauthorized"][..],
            "Error: drop-unauthorized requires a profile name.",
        ),
        (
            &["drop-unauthorized", "p"][..],
            "Error: drop-unauthorized requires a port.",
        ),
        (&["status"][..], "Error: unknown command 'status'."),
        (&["frobnicate"][..], "Error: unknown command 'frobnicate'."),
        (&["-x"][..], "Error: unknown option '-x'."),
    ] {
        let (code, stdout, stderr) = run(spawn(&dir, "egresslock", args));
        assert_eq!(code, 2, "rc for {args:?}");
        assert!(stdout.is_empty(), "stdout for {args:?}");
        assert!(
            stderr.lines().next().is_some_and(|l| l == first),
            "first line for {args:?}: {stderr}"
        );
        // The exact multi-line bytes are pinned by the argv unit
        // tests; here the rc, the clean stdout, and the first line
        // carry the contract.
    }
    // The lock-free `doctor`/`build-gateway` verbs are real now
    // (EGL-687). Isolate the synthetic account home so the D4 legacy
    // guard cannot see any real-home configs; with a clean environment
    // doctor reports the missing runtime.
    let home = scratch("doctor-missing");
    let mut doctor = spawn(&dir, "egresslock", &["doctor"]);
    doctor
        .env("EGRESSLOCK_KIT_ALLOW_NON_ROOT", "1")
        .env("ARCMOCK_PASSWD_HOME", &home);
    let (code, stdout, _) = run(doctor);
    assert_eq!(code, 1, "rc for doctor");
    assert!(stdout.contains("podman: MISSING\n"), "{stdout}");
    cleanup(&home);
    let (code, stdout, stderr) = run(spawn(&dir, "egresslock", &["build-gateway"]));
    assert_eq!(code, 1, "rc for build-gateway");
    assert!(stdout.is_empty());
    assert!(
        stderr.starts_with("Error: no gateway build context at "),
        "{stderr}"
    );
    cleanup(&dir);
}

#[test]
fn engine_lane_verbs_run_after_the_full_preflight_in_kit_mode() {
    non_root_test!();
    let dir = applet_dir();
    // The kit-test seam: a synthetic account rooted at a scratch home,
    // with one valid conf on disk.
    let home = std::env::temp_dir().join(format!("egl-cli-multicall-kit-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&home);
    write_profile(&home, "main", V1_CONF, None, None);
    // A no-op `podman` on PATH: `init` lists networks once up front
    // (EGL-383) and proceeds with an empty network set.
    let shim_dir = home.join("bin");
    std::fs::create_dir_all(&shim_dir).unwrap();
    let shim = shim_dir.join("podman");
    std::fs::write(&shim, "#!/bin/sh\nexit 0\n").unwrap();
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(&shim, std::fs::Permissions::from_mode(0o755)).unwrap();
    let kit = |args: &[&str]| {
        let mut cmd = spawn(&dir, "egresslock", args);
        cmd.env_clear()
            .env("EGRESSLOCK_KIT_ALLOW_NON_ROOT", "1")
            .env("ARCMOCK_PASSWD_HOME", &home)
            .env("PATH", &shim_dir);
        cmd
    };

    // The read verbs answer for real.
    let (code, stdout, stderr) = run(kit(&["network", "main"]));
    assert_eq!(code, 0, "{stderr}");
    assert_eq!(stdout, "egresslock-main\n");
    assert_eq!(
        stderr,
        format!("using config {}\n", profile_conf(&home, "main").display())
    );

    // EGL-686 (Chunk 1.6c): the detect-and-allow lane verbs run for
    // real AFTER the conf disclosure. `allow` hits its
    // missing-allowlist refusal before any tool resolution (the
    // proxy lane's first die), `denied` answers the container-down
    // contract for the missing gateway log (rc 0), and
    // `drop-unauthorized` is pinned through a non-executable
    // `NFT_BIN` override (ARC-59-D1) so the refusal never depends on
    // the host's tool set.
    let no_nft = home.join("no-nft");
    std::fs::write(&no_nft, b"not executable\n").unwrap();
    std::fs::set_permissions(&no_nft, std::fs::Permissions::from_mode(0o644)).unwrap();

    // `allow main h:443`: the proxy lane's missing-allowlist die.
    let (code, stdout, stderr) = run(kit(&["allow", "main", "h:443"]));
    assert_eq!(code, 1, "rc for allow: {stderr}");
    assert!(stdout.is_empty(), "stdout for allow: {stdout}");
    assert_eq!(
        stderr,
        format!(
            "using config {}\nError: proxy path: allowlist file missing: {} (expected \
             profiles/main/proxy.allowlist)\n",
            profile_conf(&home, "main").display(),
            proxy_allowlist(&home, "main").display()
        ),
        "allow refusal: {stderr}"
    );

    // `denied main`: the container-down contract — the caveat on
    // stderr, the no-log line on stdout, rc 0.
    let (code, stdout, stderr) = run(kit(&["denied", "main"]));
    assert_eq!(code, 0, "rc for denied: {stderr}");
    assert_eq!(
        stdout, "no gateway log (container down or no denials yet)\n",
        "stdout for denied: {stdout}"
    );
    assert_eq!(
        stderr,
        format!(
            "using config {}\nnote: this view covers one lane and may be incomplete — a \
             short or empty list is not proof nothing was denied. See: egresslock help denied.\n",
            profile_conf(&home, "main").display()
        ),
        "denied disclosure + caveat: {stderr}"
    );

    // `drop-unauthorized main 443`: the `nft` tool-resolution refusal.
    let mut cmd = kit(&["drop-unauthorized", "main", "443"]);
    cmd.env("NFT_BIN", &no_nft);
    let (code, stdout, stderr) = run(cmd);
    assert_eq!(code, 1, "rc for drop-unauthorized: {stderr}");
    assert!(stdout.is_empty(), "stdout for drop-unauthorized: {stdout}");
    assert_eq!(
        stderr,
        format!(
            "using config {}\nError: NFT_BIN='{}' is not executable\n",
            profile_conf(&home, "main").display(),
            no_nft.display()
        ),
        "drop-unauthorized refusal: {stderr}"
    );

    // EGL-826: verify validates the required on-disk proxy.allowlist
    // before its preflight; materialize it now that the earlier
    // allow-missing refusal has been asserted.
    write_profile(&home, "main", V1_CONF, Some(b""), None);

    // EGL-685 (1.6b) + EGL-698: `ensure`/`verify` still fail closed
    // at the `nft` tool-resolution preflight (after the ARC-26 netns
    // probe, which the no-op `podman` shim passes); `teardown` treats
    // an unresolvable `nft` as a blind listing and still sweeps
    // (EGL-519 parity), so it ends `incomplete` rc 1 instead.
    let refusal = format!("Error: NFT_BIN='{}' is not executable\n", no_nft.display());
    for argv in [vec!["ensure", "main"], vec!["verify", "main"]] {
        let mut cmd = kit(&argv);
        cmd.env("NFT_BIN", &no_nft);
        let (code, stdout, stderr) = run(cmd);
        assert_eq!(code, 1, "rc for {argv:?}: {stderr}");
        assert!(stdout.is_empty(), "stdout for {argv:?}");
        assert!(
            stderr.starts_with(&format!(
                "using config {}\n",
                profile_conf(&home, "main").display()
            )),
            "disclosure for {argv:?}: {stderr}"
        );
        assert!(stderr.ends_with(&refusal), "refusal for {argv:?}: {stderr}");
    }
    {
        let mut cmd = kit(&["teardown", "all"]);
        cmd.env("NFT_BIN", &no_nft);
        let (code, stdout, stderr) = run(cmd);
        assert_eq!(code, 1, "rc for teardown: {stderr}");
        assert_eq!(
            stderr, "teardown all: 1 profile: main\n",
            "teardown names line: {stderr}"
        );
        assert_eq!(
            stdout,
            "not present gateway egresslock-gateway-main\n\
             not present anchor egresslock-anchor-main\n\
             not present egresslock-main\n\
             note: could not read nft table inet egresslock; no firewall change was made \
             (check it: podman unshare --rootless-netns nft list table inet egresslock)\n\
             incomplete teardown: could not list every kit container, network, or firewall \
             table; some objects may remain (see the notes above)\n",
            "teardown sweep: {stdout}"
        );
    }

    // `init` writes the starter profile directory end to end.
    let (code, stdout, stderr) = run(kit(&["init", "web"]));
    assert_eq!(code, 0, "{stderr}");
    assert!(stdout.starts_with(&format!(
        "init: wrote {}\n",
        profile_conf(&home, "web").display()
    )));
    assert!(profile_conf(&home, "web").is_file());
    assert!(proxy_allowlist(&home, "web").is_file());
    assert!(profile_dir(&home, "web").join("direct.allowlist").is_file());
    let _ = std::fs::remove_dir_all(&home);
    cleanup(&dir);
}

// ------------------------------------------------------------------
// egresslock-verify
// ------------------------------------------------------------------

#[test]
fn verify_applet_dispatch() {
    let dir = applet_dir();
    let (code, stdout, _) = run(spawn(&dir, "egresslock-verify", &["-h"]));
    assert_eq!(code, 0);
    assert!(stdout.starts_with("usage: egresslock-verify"));
    let (code, _, stderr) = run(spawn(&dir, "egresslock-verify", &["extra"]));
    assert_eq!(code, 2);
    assert!(stderr.starts_with("Error: egresslock-verify takes no arguments"));
    // A missing kit engine is the named rc-1 refusal, not a stub.
    let empty = scratch("verify-empty-kit");
    let mut cmd = spawn(&dir, "egresslock-verify", &[]);
    cmd.env("EGRESSLOCK_DIR", &empty)
        .env("EGRESSLOCK_SKIP_NETNS_PROBE", "1");
    let (code, stdout, stderr) = run(cmd);
    assert_eq!(code, 1);
    assert!(stdout.is_empty());
    assert_eq!(
        stderr,
        format!(
            "egresslock-verify: egresslock not found/executable: {}\n",
            empty.join("egresslock").display()
        )
    );
    cleanup(&empty);
    cleanup(&dir);
}

#[test]
fn verify_applet_delegates_verify_ensured_with_the_forced_runtime_dir() {
    let dir = applet_dir();
    let kit = scratch("verify-kit");
    let log = kit.join("delegation.log");
    write_script(
        &kit.join("egresslock"),
        &format!(
            "printf '%s\\n' \"$@\" > '{log}'\n\
             printf 'XDG=%s\\n' \"$XDG_RUNTIME_DIR\" >> '{log}'\n\
             exit 0\n",
            log = log.display()
        ),
    );
    let mut cmd = spawn(&dir, "egresslock-verify", &[]);
    cmd.env("EGRESSLOCK_DIR", &kit)
        .env("EGRESSLOCK_SKIP_NETNS_PROBE", "1")
        // EGL-333-D6: a set profile is ignored silently, never warned.
        .env("EGRESSLOCK_PROFILE", "other");
    let (code, stdout, stderr) = run(cmd);
    assert_eq!(code, 0, "{stderr}");
    assert!(stdout.is_empty());
    assert!(stderr.is_empty(), "{stderr}");
    let delegated = std::fs::read_to_string(&log).expect("delegation log");
    assert_eq!(
        delegated.lines().collect::<Vec<_>>(),
        vec![
            "verify".to_owned(),
            "--ensured".to_owned(),
            format!("XDG=/run/user/{}", euid()),
        ],
        "the engine ran bare `verify --ensured` with the forced runtime dir"
    );
    cleanup(&kit);
    cleanup(&dir);
}

#[test]
fn verify_applet_probe_failures_keep_their_egl583_classes() {
    let dir = applet_dir();
    let kit = stub_kit("verify-probe-kit", "exit 0\n");
    // 1. An external mid-window SIGKILL is a 137 completion, never the
    //    5s timeout narrative (EGL-583 F1/F6).
    let selfkill = scratch("verify-selfkill-bin");
    write_script(
        &selfkill.join("podman"),
        "if [ \"$1\" = unshare ]; then kill -9 $$; fi\nexit 0\n",
    );
    let mut cmd = spawn(&dir, "egresslock-verify", &[]);
    cmd.env("EGRESSLOCK_DIR", &kit)
        .env("PATH", &selfkill)
        .env("EGRESSLOCK_PROFILE", "other");
    let (code, _, stderr) = run(cmd);
    assert_eq!(code, 1);
    assert!(
        stderr.contains("egresslock-verify: Error: podman rootless-netns is broken"),
        "{stderr}"
    );
    assert!(stderr.contains("rc=137)"), "{stderr}");
    assert!(!stderr.contains("netns probe timed out"), "{stderr}");
    assert!(!stderr.contains("ignored TERM"), "{stderr}");
    assert!(
        !stderr.contains("EGRESSLOCK_PROFILE"),
        "the profile is ignored silently: {stderr}"
    );

    // 2. A probe that ignores TERM is SIGKILLed after the 1s grace:
    //    the named 5s timeout plus the EGL-583 clause, no generic
    //    broken-netns blame.
    let termtrap = scratch("verify-termtrap-bin");
    write_script(
        &termtrap.join("podman"),
        "if [ \"$1\" = unshare ]; then trap '' TERM; exec sleep 30; fi\nexit 0\n",
    );
    let mut cmd = spawn(&dir, "egresslock-verify", &[]);
    cmd.env("EGRESSLOCK_DIR", &kit)
        .env("PATH", format!("{}:/usr/bin:/bin", termtrap.display()));
    let started = std::time::Instant::now();
    let (code, _, stderr) = run(cmd);
    assert_eq!(code, 1);
    assert!(
        stderr.contains("netns probe timed out after 5s"),
        "{stderr}"
    );
    assert!(
        stderr.contains("timeout -k 1 5 podman unshare --rootless-netns true"),
        "{stderr}"
    );
    assert!(
        stderr.contains("the probe ignored TERM and was killed after the 1s grace"),
        "{stderr}"
    );
    assert!(!stderr.contains("rootless-netns is broken"), "{stderr}");
    assert!(started.elapsed() < std::time::Duration::from_secs(15));

    // 3. A prompt SIGTERM timeout has no grace-kill clause.
    let hang = scratch("verify-hang-bin");
    write_script(
        &hang.join("podman"),
        "if [ \"$1\" = unshare ]; then exec sleep 30; fi\nexit 0\n",
    );
    let mut cmd = spawn(&dir, "egresslock-verify", &[]);
    cmd.env("EGRESSLOCK_DIR", &kit)
        .env("PATH", format!("{}:/usr/bin:/bin", hang.display()));
    let started = std::time::Instant::now();
    let (code, _, stderr) = run(cmd);
    assert_eq!(code, 1);
    assert!(
        stderr.contains("netns probe timed out after 5s"),
        "{stderr}"
    );
    assert!(!stderr.contains("ignored TERM"), "{stderr}");
    assert!(started.elapsed() < std::time::Duration::from_secs(15));

    // 4. An early non-zero probe exit (124 here) is the generic
    //    broken-netns block with that rc — not the timeout narrative
    //    and not the AppArmor routing.
    let early = scratch("verify-early-bin");
    write_script(
        &early.join("podman"),
        "if [ \"$1\" = unshare ]; then echo 'probe died: exit 124' >&2; exit 124; fi\nexit 0\n",
    );
    let mut cmd = spawn(&dir, "egresslock-verify", &[]);
    cmd.env("EGRESSLOCK_DIR", &kit).env("PATH", &early);
    let (code, _, stderr) = run(cmd);
    assert_eq!(code, 1);
    assert!(
        stderr.contains("egresslock-verify: Error: podman rootless-netns is broken"),
        "{stderr}"
    );
    assert!(stderr.contains("rc=124)"), "{stderr}");
    assert!(stderr.contains("probe died: exit 124"), "{stderr}");
    assert!(!stderr.contains("netns probe timed out"), "{stderr}");
    assert!(!stderr.contains("ignored TERM"), "{stderr}");
    assert!(!stderr.contains("AppArmor"), "{stderr}");

    cleanup(&selfkill);
    cleanup(&termtrap);
    cleanup(&hang);
    cleanup(&early);
    cleanup(&kit);
    cleanup(&dir);
}

#[test]
fn verify_applet_routes_the_apparmor_shape_and_uses_the_kit_docs() {
    let dir = applet_dir();
    let kit = scratch("verify-pasta-kit");
    write_script(&kit.join("egresslock"), "exit 0\n");
    for page in [
        "troubleshooting/pasta-apparmor.md",
        "troubleshooting/netns-inspection.md",
    ] {
        let path = kit.join("docs").join(page);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(&path, "guide").unwrap();
    }
    let pasta = scratch("verify-pasta-bin");
    write_script(
        &pasta.join("podman"),
        "if [ \"$1\" = unshare ]; then \
         echo 'Error: rootless netns: kill network process: permission denied' >&2; exit 126; \
         fi\nexit 0\n",
    );
    let mut cmd = spawn(&dir, "egresslock-verify", &[]);
    cmd.env("EGRESSLOCK_DIR", &kit).env("PATH", &pasta);
    let (code, _, stderr) = run(cmd);
    assert_eq!(code, 1);
    assert!(
        stderr.contains("egresslock-verify: Error: podman rootless-netns is broken"),
        "{stderr}"
    );
    assert!(
        stderr.contains("rootless netns: kill network process: permission denied"),
        "{stderr}"
    );
    assert!(
        stderr.contains("egresslock-verify:   sudo egresslock-setup apparmor check"),
        "{stderr}"
    );
    assert!(
        stderr.contains("egresslock-verify:   sudo egresslock-setup apparmor add"),
        "{stderr}"
    );
    let pasta_page = kit.join("docs/troubleshooting/pasta-apparmor.md");
    assert!(
        stderr.contains(&pasta_page.display().to_string()),
        "{stderr}"
    );
    assert!(!stderr.contains("systemctl restart user@"), "{stderr}");
    cleanup(&pasta);
    cleanup(&kit);
    cleanup(&dir);
}

// ------------------------------------------------------------------
// egresslock-start
// ------------------------------------------------------------------

#[test]
fn start_applet_requires_environment_and_consumes_no_flags() {
    let dir = applet_dir();
    // Missing EGRESSLOCK_PROFILE — even with -h on the argv (the R2
    // parity vector: the wrapper never consumes flags, so a missing
    // environment variable must refuse, not print help).
    let (code, _, stderr) = run(spawn(&dir, "egresslock-start", &["-h"]));
    assert_eq!(code, 1);
    assert_eq!(
        stderr,
        "egresslock-start: EGRESSLOCK_PROFILE is required (no site default)\n"
    );
    // Profile present, runner missing.
    let mut cmd = spawn(&dir, "egresslock-start", &[]);
    cmd.env("EGRESSLOCK_PROFILE", "main");
    let (code, _, stderr) = run(cmd);
    assert_eq!(code, 1);
    assert_eq!(
        stderr,
        "egresslock-start: RUNNER_BIN is required (no site default)\n"
    );
    // A missing kit engine is the named rc-1 refusal.
    let empty = scratch("start-empty-kit");
    let mut cmd = spawn(&dir, "egresslock-start", &[]);
    cmd.env("EGRESSLOCK_PROFILE", "main")
        .env("RUNNER_BIN", "/bin/true")
        .env("EGRESSLOCK_DIR", &empty);
    let (code, _, stderr) = run(cmd);
    assert_eq!(code, 1);
    assert_eq!(
        stderr,
        format!(
            "egresslock-start: egresslock not found/executable: {}\n",
            empty.join("egresslock").display()
        )
    );
    cleanup(&empty);
    cleanup(&dir);
}

#[test]
fn start_applet_ensures_then_execs_the_runner_with_passthrough_args() {
    let dir = applet_dir();
    let kit = scratch("start-kit");
    let ensure_log = kit.join("ensure.log");
    write_script(
        &kit.join("egresslock"),
        &format!(
            "printf '%s\\n' \"$@\" > '{log}'\n\
             printf 'XDG=%s\\n' \"$XDG_RUNTIME_DIR\" >> '{log}'\n\
             exit 0\n",
            log = ensure_log.display()
        ),
    );
    let runner = kit.join("runner");
    let runner_log = kit.join("runner.log");
    write_script(
        &runner,
        &format!(
            "printf 'ARGS=%s\\n' \"$*\" > '{log}'\n\
             printf 'PID=%s\\n' \"$$\" >> '{log}'\n\
             printf 'XDG=%s\\n' \"$XDG_RUNTIME_DIR\" >> '{log}'\n\
             exit 0\n",
            log = runner_log.display()
        ),
    );
    let mut cmd = spawn(&dir, "egresslock-start", &["-h", "--flag", "daemon", "arg"]);
    cmd.env("EGRESSLOCK_DIR", &kit)
        .env("EGRESSLOCK_PROFILE", "main")
        .env("RUNNER_BIN", &runner)
        // A polluted inherited value must be overwritten.
        .env("XDG_RUNTIME_DIR", "/tmp/wrong-runtime-dir");
    cmd.stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped());
    let child = loop {
        match cmd.spawn() {
            Ok(child) => break child,
            Err(error) if is_etxtbsy(&error) => {
                std::thread::sleep(std::time::Duration::from_millis(2));
            }
            Err(error) => panic!("spawn start applet: {error:?}"),
        }
    };
    let pid = child.id();
    let output = child.wait_with_output().expect("wait");
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert_eq!(output.status.code(), Some(0), "{stderr}");
    assert_eq!(
        stderr,
        "egresslock-start: profile 'main' ensured and verified; starting daemon\n"
    );
    let ensure = std::fs::read_to_string(&ensure_log).expect("ensure log");
    assert_eq!(
        ensure.lines().collect::<Vec<_>>(),
        vec![
            "ensure".to_owned(),
            "main".to_owned(),
            format!("XDG=/run/user/{}", euid()),
        ],
        "the ensure child ran with the forced runtime dir"
    );
    let executed = std::fs::read_to_string(&runner_log).expect("runner log");
    let lines: Vec<&str> = executed.lines().collect();
    assert_eq!(lines[0], "ARGS=-h --flag daemon arg", "args pass through");
    assert_eq!(lines[1], format!("PID={pid}"), "exec preserves the PID");
    assert_eq!(lines[2], format!("XDG=/run/user/{}", euid()));
    cleanup(&kit);
    cleanup(&dir);
}

#[test]
fn start_applet_fails_closed_without_starting_the_runner() {
    let dir = applet_dir();
    let kit = scratch("start-fail-kit");
    let ensure_log = kit.join("ensure.log");
    write_script(
        &kit.join("egresslock"),
        &format!(
            "printf 'ensure %s\\n' \"$*\" > '{log}'\nexit 7\n",
            log = ensure_log.display()
        ),
    );
    let runner_log = kit.join("runner-ran");
    let runner = kit.join("runner");
    write_script(
        &runner,
        &format!(": > '{}'\nexit 0\n", runner_log.display()),
    );
    let mut cmd = spawn(&dir, "egresslock-start", &["daemon"]);
    cmd.env("EGRESSLOCK_DIR", &kit)
        .env("EGRESSLOCK_PROFILE", "main")
        .env("RUNNER_BIN", &runner);
    let (code, stdout, stderr) = run(cmd);
    assert_eq!(code, 7, "the ensure child's status passes through");
    assert!(stdout.is_empty());
    assert!(
        !stderr.contains("starting daemon"),
        "no daemon line on failure: {stderr}"
    );
    assert!(!runner_log.exists(), "RUNNER_BIN must never start");
    assert_eq!(
        std::fs::read_to_string(&ensure_log).unwrap(),
        "ensure ensure main\n"
    );
    cleanup(&kit);
    cleanup(&dir);
}

#[test]
fn start_applet_refuses_a_non_executable_runner() {
    // F3: an exec failure fails closed with the named rc-1 diagnostic;
    // Bash's `exec` would report 126 for the same mis-set RUNNER_BIN.
    let dir = applet_dir();
    let kit = scratch("start-exec-kit");
    write_script(&kit.join("egresslock"), "exit 0\n");
    let runner = kit.join("runner");
    std::fs::write(&runner, "#!/bin/sh\nexit 0\n").unwrap();
    let mut perms = std::fs::metadata(&runner).unwrap().permissions();
    use std::os::unix::fs::PermissionsExt;
    perms.set_mode(0o644);
    std::fs::set_permissions(&runner, perms).unwrap();
    let mut cmd = spawn(&dir, "egresslock-start", &["daemon"]);
    cmd.env("EGRESSLOCK_DIR", &kit)
        .env("EGRESSLOCK_PROFILE", "main")
        .env("RUNNER_BIN", &runner);
    let (code, stdout, stderr) = run(cmd);
    assert_eq!(code, 1);
    assert!(stdout.is_empty());
    assert!(
        stderr.starts_with(
            "egresslock-start: profile 'main' ensured and verified; starting daemon\n"
        ),
        "{stderr}"
    );
    assert!(
        stderr.contains(&format!(
            "egresslock-start: cannot execute {}: Permission denied (os error 13)",
            runner.display()
        )),
        "{stderr}"
    );
    cleanup(&kit);
    cleanup(&dir);
}

// ------------------------------------------------------------------
// doctor / build-gateway (engine)
// ------------------------------------------------------------------

#[test]
fn engine_doctor_prints_rows_and_keeps_workloads_opt_in() {
    non_root_test!();
    let dir = applet_dir();
    let home = scratch("doctor-home");
    let bin = scratch("doctor-bin");
    let mut cmd = spawn(&dir, "egresslock", &["doctor"]);
    cmd.env("EGRESSLOCK_KIT_ALLOW_NON_ROOT", "1")
        .env("ARCMOCK_PASSWD_HOME", &home)
        .env("PATH", &bin);
    let (code, stdout, stderr) = run(cmd);
    assert_eq!(code, 1, "missing required tools are rc 1");
    assert!(stderr.is_empty(), "{stderr}");
    for row in [
        "podman: MISSING\n",
        "netavark: MISSING\n",
        "nft: MISSING\n",
        "conntrack: MISSING\n",
        "rootless_netns: skipped (podman MISSING)\n",
        "bridge_driver: unknown\n",
        "gateway image: skipped (podman MISSING)\n",
        "workloads: skipped (not requested; run: egresslock doctor --workloads)\n",
    ] {
        assert!(stdout.contains(row), "row {row:?}: {stdout}");
    }
    let mut cmd = spawn(&dir, "egresslock", &["doctor", "--workloads"]);
    cmd.env("EGRESSLOCK_KIT_ALLOW_NON_ROOT", "1")
        .env("ARCMOCK_PASSWD_HOME", &home)
        .env("PATH", &bin);
    let (code, stdout, _) = run(cmd);
    assert_eq!(code, 1);
    assert!(
        stdout.contains("workloads: skipped (podman MISSING)"),
        "{stdout}"
    );
    assert!(!stdout.contains("not requested"), "{stdout}");
    cleanup(&bin);
    cleanup(&home);
    cleanup(&dir);
}

/// EGL-720: pin the advisory `rootless_network_helpers` row through the
/// shipped binary, with `PATH` seeded hermetically per leg — the Bash
/// battery can only substring-match the positive shapes and cannot
/// assert `none found` without reading the host `PATH` (EGL-80-L4).
/// The five legs run independently and report together, so a one-leg
/// mutation (order, executability) names exactly that leg while a
/// row-wide mutation (rename, delete) reds all five.
#[test]
fn engine_doctor_pins_the_rootless_helpers_row_byte_exact() {
    non_root_test!();
    let dir = applet_dir();
    let home = scratch("doctor-helpers-home");

    // The whole line, including its trailing newline: `split_inclusive`
    // keeps every row's newline, so a prefix or suffix on the same line
    // cannot satisfy the equality.
    fn check_helper_row(stdout: &str, expected: &str, tag: &str) -> Result<(), String> {
        const PREFIX: &str = "rootless_network_helpers:";
        if stdout.matches(PREFIX).count() != 1 {
            return Err(format!(
                "{tag}: advisory row must appear exactly once: {stdout:?}"
            ));
        }
        let row = format!("{PREFIX} {expected}\n");
        if !stdout.split_inclusive('\n').any(|line| line == row) {
            return Err(format!(
                "{tag}: expected complete line {row:?} in {stdout:?}"
            ));
        }
        Ok(())
    }

    let doctor_stdout = |bin: &Path, tag: &str| -> Result<String, String> {
        let mut cmd = spawn(&dir, "egresslock", &["doctor"]);
        cmd.env("EGRESSLOCK_KIT_ALLOW_NON_ROOT", "1")
            .env("ARCMOCK_PASSWD_HOME", &home)
            .env("PATH", bin);
        let (code, stdout, stderr) = run(cmd);
        if code != 1 {
            return Err(format!(
                "{tag}: missing required tools are rc 1, got {code}: {stdout:?} {stderr:?}"
            ));
        }
        if !stderr.is_empty() {
            return Err(format!("{tag}: unexpected stderr: {stderr:?}"));
        }
        if stdout.contains("network_backend:") {
            return Err(format!(
                "{tag}: no row may claim a single backend: {stdout:?}"
            ));
        }
        Ok(stdout)
    };

    struct Leg {
        tag: &'static str,
        helpers: &'static [(&'static str, u32)],
        expected: &'static str,
    }
    let legs = [
        Leg {
            tag: "none",
            helpers: &[],
            expected: "none found",
        },
        Leg {
            tag: "pasta",
            helpers: &[("pasta", 0o755)],
            expected: "pasta",
        },
        Leg {
            tag: "slirp4netns",
            helpers: &[("slirp4netns", 0o755)],
            expected: "slirp4netns",
        },
        Leg {
            tag: "both",
            helpers: &[("pasta", 0o755), ("slirp4netns", 0o755)],
            expected: "pasta, slirp4netns",
        },
        Leg {
            tag: "not-exec",
            helpers: &[("pasta", 0o644)],
            expected: "none found",
        },
    ];
    let mut failures = Vec::new();
    for leg in legs {
        let bin = scratch(&format!("doctor-helpers-{}", leg.tag));
        for &(name, mode) in leg.helpers {
            let path = bin.join(name);
            std::fs::write(&path, "#!/bin/sh\n").expect("write helper");
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode))
                .expect("chmod helper");
        }
        if let Err(failure) = doctor_stdout(&bin, leg.tag)
            .and_then(|stdout| check_helper_row(&stdout, leg.expected, leg.tag))
        {
            failures.push(failure);
        }
        cleanup(&bin);
    }
    cleanup(&home);
    cleanup(&dir);
    assert!(failures.is_empty(), "legs red:\n{}", failures.join("\n"));
}

fn build_gateway_kit(tag: &str, pin: char) -> PathBuf {
    let kit = scratch(tag);
    let binary = env!("CARGO_BIN_EXE_egresslock");
    std::fs::copy(binary, kit.join("egresslock")).expect("copy engine");
    let gdir = kit.join("gateway");
    std::fs::create_dir_all(&gdir).unwrap();
    let digest: String = std::iter::repeat_n(pin, 64).collect();
    std::fs::write(
        gdir.join("Containerfile"),
        format!("FROM docker.io/library/debian:13-slim@sha256:{digest}\n"),
    )
    .unwrap();
    std::fs::write(gdir.join("security-floor"), "2000-01-01\n").unwrap();
    let _ = gdir;
    kit
}

#[test]
fn engine_build_gateway_builds_missing_images_with_no_cache() {
    non_root_test!();
    let kit = build_gateway_kit("gw-missing", '1');
    let bin = scratch("gw-missing-bin");
    let log = bin.join("podman.log");
    write_script(
        &bin.join("podman"),
        &format!(
            "printf '%s\\n' \"$*\" >> '{log}'\n\
             case \"$1\" in image) exit 1;; build) exit 0;; esac\nexit 0\n",
            log = log.display()
        ),
    );
    let home = scratch("gw-missing-home");
    let mut cmd = Command::new(kit.join("egresslock"));
    cmd.args(["build-gateway"])
        .env_clear()
        .env("EGRESSLOCK_KIT_ALLOW_NON_ROOT", "1")
        .env("EGRESSLOCK_GW_IMAGE", "localhost/test-gw:latest")
        .env("ARCMOCK_PASSWD_HOME", &home)
        .env("PATH", &bin);
    let (code, stdout, stderr) = run(cmd);
    assert_eq!(code, 0, "{stderr}");
    assert!(
        stdout.contains("Building localhost/test-gw:latest FROM 111111111111"),
        "{stdout}"
    );
    let calls = std::fs::read_to_string(&log).unwrap();
    assert!(
        calls.contains(&format!(
            "build -t localhost/test-gw:latest --format docker -f {} {} --no-cache",
            kit.join("gateway/Containerfile").display(),
            kit.join("gateway").display()
        )),
        "build argv: {calls}"
    );
    cleanup(&bin);
    cleanup(&home);
    cleanup(&kit);
}

#[test]
fn engine_build_gateway_streams_the_build_output() {
    non_root_test!();
    // R-EGL-687-2 F1: Bash `rt_image_build` inherits both streams, so
    // build progress is live and "(build output above)" is true on
    // failure. The pre-fix capture dropped podman's stdout entirely.
    let kit = build_gateway_kit("gw-stream", '6');
    let bin = scratch("gw-stream-bin");
    let fail = bin.join("fail");
    write_script(
        &bin.join("podman"),
        &format!(
            "case \"$1\" in\n\
               image) exit 1;;\n\
               build)\n\
                 echo 'STEP 1/2: apt-get update'\n\
                 echo 'STEP 2/2: apt-get install squid' >&2\n\
                 [ -f '{fail}' ] && exit 1\n\
                 exit 0;;\n\
             esac\nexit 0\n",
            fail = fail.display()
        ),
    );
    let home = scratch("gw-stream-home");
    let build = || {
        let mut cmd = Command::new(kit.join("egresslock"));
        cmd.args(["build-gateway"])
            .env_clear()
            .env("EGRESSLOCK_KIT_ALLOW_NON_ROOT", "1")
            .env("EGRESSLOCK_GW_IMAGE", "localhost/test-gw:latest")
            .env("ARCMOCK_PASSWD_HOME", &home)
            .env("PATH", &bin);
        cmd
    };

    // A successful build shows its progress on both streams.
    let (code, stdout, stderr) = run(build());
    assert_eq!(code, 0, "{stderr}");
    assert!(
        stdout.contains("Building localhost/test-gw:latest FROM 666666666666"),
        "{stdout}"
    );
    assert!(
        stdout.contains("STEP 1/2: apt-get update"),
        "build stdout was dropped: {stdout}"
    );
    assert!(
        stderr.contains("STEP 2/2: apt-get install squid"),
        "build stderr was dropped: {stderr}"
    );

    // A failed build leaves the diagnostics above the retry line on
    // BOTH streams (the line's "build output above" claim).
    std::fs::write(&fail, b"").unwrap();
    let (code, stdout, stderr) = run(build());
    assert_eq!(code, 1);
    assert!(
        stdout.contains("STEP 1/2: apt-get update"),
        "failed-build stdout was dropped: {stdout}"
    );
    assert!(
        stderr.contains("STEP 2/2: apt-get install squid"),
        "failed-build stderr: {stderr}"
    );
    assert!(stderr.contains("(build output above)"), "{stderr}");

    cleanup(&bin);
    cleanup(&home);
    cleanup(&kit);
}

#[test]
fn engine_doctor_userns_rows_and_the_ignored_override_warning() {
    non_root_test!();
    let dir = applet_dir();
    let home = scratch("doctor-userns-home");
    let bin = scratch("doctor-userns-bin");
    let sysctl = bin.join("userns");
    let doctor = |sysctl: Option<&Path>, kit: bool| {
        let mut cmd = spawn(&dir, "egresslock", &["doctor"]);
        cmd.env("ARCMOCK_PASSWD_HOME", &home).env("PATH", &bin);
        if kit {
            cmd.env("EGRESSLOCK_KIT_ALLOW_NON_ROOT", "1");
        }
        if let Some(sysctl) = sysctl {
            cmd.env("EGRESSLOCK_USERNS_SYSCTL", sysctl);
        }
        cmd
    };

    // A readable non-`1` is the required `userns: disabled` row (rc 1).
    std::fs::write(&sysctl, "0\n").unwrap();
    let (code, stdout, stderr) = run(doctor(Some(&sysctl), true));
    assert_eq!(code, 1, "{stderr}");
    assert!(stdout.contains("userns: disabled\n"), "{stdout}");
    assert!(stderr.is_empty(), "{stderr}");

    // Missing/unreadable means the kernel has no gate: enabled, rc 0
    // for this row (the other MISSING tools still fail the run).
    std::fs::remove_file(&sysctl).unwrap();
    let (_, stdout, _) = run(doctor(Some(&sysctl), true));
    assert!(
        stdout.contains("userns: enabled (kernel has no unprivileged_userns_clone gate)\n"),
        "{stdout}"
    );

    // Production ignores the test hook but warns once (EGL-491). EGL-795
    // F8 runs the D4 legacy config guard before the tool rows, so on a
    // host whose real passwd home still carries legacy `*.conf` the guard
    // legitimately refuses first and the userns hook is never resolved.
    std::fs::write(&sysctl, "1\n").unwrap();
    let (_, _, stderr) = run(doctor(Some(&sysctl), false));
    if stderr.contains("unmigrated v0.15 profile config(s)") {
        eprintln!(
            "SKIP doctor production hook-warning leg: real passwd home has an unmigrated legacy confdir"
        );
    } else {
        assert!(
            stderr.contains(
                "Warning: EGRESSLOCK_USERNS_SYSCTL is set but ignored: it is a test-harness \
                 override and requires EGRESSLOCK_KIT_ALLOW_NON_ROOT=1; the production default \
                 applies."
            ),
            "{stderr}"
        );
        assert!(
            !stderr.contains(&format!("{}", sysctl.display())),
            "the hook value never leaks: {stderr}"
        );
    }

    cleanup(&bin);
    cleanup(&home);
    cleanup(&dir);
}

#[test]
fn engine_doctor_skip_netns_probe_row_is_advisory_only() {
    non_root_test!();
    let dir = applet_dir();
    let home = scratch("doctor-skip-home");
    let bin = scratch("doctor-skip-bin");
    // A complete-enough kit: podman answers, netavark via podman info,
    // and nft/conntrack are resolvable. The probe never runs because
    // the harness knob is set.
    write_script(
        &bin.join("podman"),
        "case \"$1\" in\n\
           --version) echo 'podman version 6.2.0';;\n\
           info) echo netavark;;\n\
           *) exit 0;;\n\
         esac\nexit 0\n",
    );
    for tool in ["nft", "conntrack"] {
        write_script(&bin.join(tool), &format!("echo '{tool} version 1.0'"));
    }
    let sysctl = bin.join("userns");
    std::fs::write(&sysctl, "1\n").unwrap();
    let mut cmd = spawn(&dir, "egresslock", &["doctor"]);
    cmd.env("EGRESSLOCK_KIT_ALLOW_NON_ROOT", "1")
        .env("ARCMOCK_PASSWD_HOME", &home)
        .env("EGRESSLOCK_USERNS_SYSCTL", &sysctl)
        .env("EGRESSLOCK_SKIP_NETNS_PROBE", "1")
        .env("PATH", &bin);
    let (code, stdout, stderr) = run(cmd);
    assert_eq!(code, 0, "{stderr}\n{stdout}");
    assert!(
        stdout.contains("rootless_netns: skipped (EGRESSLOCK_SKIP_NETNS_PROBE=1)\n"),
        "{stdout}"
    );
    assert!(stderr.is_empty(), "{stderr}");

    cleanup(&bin);
    cleanup(&home);
    cleanup(&dir);
}

#[test]
fn engine_build_gateway_security_floor_and_age_lines() {
    non_root_test!();
    let kit = build_gateway_kit("gw-floor", '7');
    let bin = scratch("gw-floor-bin");
    let log = bin.join("podman.log");
    let pin = "7".repeat(64);
    let pin_file = bin.join("pin");
    let created = bin.join("created");
    std::fs::write(&pin_file, &pin).unwrap();
    std::fs::write(&created, "1999-01-01T00:00:00Z").unwrap();
    write_script(
        &bin.join("podman"),
        &format!(
            "printf '%s\\n' \"$*\" >> '{log}'\n\
             case \"$1\" in\n\
               image)\n\
                 case \"$2\" in\n\
                   exists) exit 0;;\n\
                   inspect) IFS= read -r p < '{pin_file}'; IFS= read -r c < '{created}'; \
                     printf 'sha256:%s %s\\n' \"$p\" \"$c\"; exit 0;;\n\
                 esac;;\n\
               build) exit 0;;\n\
             esac\nexit 0\n",
            log = log.display(),
            pin_file = pin_file.display(),
            created = created.display()
        ),
    );
    let home = scratch("gw-floor-home");
    let build = |force: bool| {
        let mut cmd = Command::new(kit.join("egresslock"));
        let mut args = vec!["build-gateway"];
        if force {
            args.push("--force");
        }
        cmd.args(args)
            .env_clear()
            .env("EGRESSLOCK_KIT_ALLOW_NON_ROOT", "1")
            .env("EGRESSLOCK_GW_IMAGE", "localhost/test-gw:latest")
            .env("ARCMOCK_PASSWD_HOME", &home)
            .env("PATH", &bin);
        cmd
    };

    // Below the recorded floor: the security-floor line + --no-cache.
    let (code, stdout, stderr) = run(build(false));
    assert_eq!(code, 0, "{stderr}");
    assert!(
        stdout.contains(
            "security floor: image built 1999-01-01 predates the recorded rebuild floor \
             2000-01-01 — rebuilding with --no-cache"
        ),
        "{stdout}"
    );
    assert!(
        stdout.contains("Building localhost/test-gw:latest FROM 777777777777"),
        "{stdout}"
    );
    let calls = std::fs::read_to_string(&log).unwrap();
    assert!(
        calls
            .lines()
            .any(|line| line.starts_with("build ") && line.contains(" --no-cache")),
        "{calls}"
    );

    // At/after the floor with an equal pin: up to date, no rebuild line.
    std::fs::write(&created, "2026-12-01T00:00:00Z").unwrap();
    let (code, stdout, stderr) = run(build(false));
    assert_eq!(code, 0, "{stderr}");
    assert!(
        stdout.contains("already built from deployed pin 777777777777 — use --force to rebuild"),
        "{stdout}"
    );
    assert!(!stdout.contains("security floor:"), "{stdout}");

    // --force rebuilds without the floor narrative (age is doctor-only).
    let (code, stdout, stderr) = run(build(true));
    assert_eq!(code, 0, "{stderr}");
    assert!(
        stdout.contains("Building localhost/test-gw:latest FROM 777777777777"),
        "{stdout}"
    );
    assert!(!stdout.contains("security floor:"), "{stdout}");

    cleanup(&bin);
    cleanup(&home);
    cleanup(&kit);
}

#[test]
fn engine_build_gateway_refuses_a_flag_shaped_gw_override() {
    non_root_test!();
    let kit = build_gateway_kit("gw-flag", '8');
    let mut cmd = Command::new(kit.join("egresslock"));
    cmd.args(["build-gateway"])
        .env_clear()
        .env("EGRESSLOCK_KIT_ALLOW_NON_ROOT", "1")
        .env("EGRESSLOCK_GW_IMAGE", "-evil")
        .env("PATH", "");
    let (code, stdout, stderr) = run(cmd);
    assert_eq!(code, 1);
    assert!(stdout.is_empty(), "{stdout}");
    assert_eq!(
        stderr,
        "Error: EGRESSLOCK_GW_IMAGE value must not start with '-' (got '-evil')\n"
    );
    cleanup(&kit);
}

#[test]
fn engine_build_gateway_retry_reproduces_the_honored_invocation() {
    non_root_test!();
    let kit = build_gateway_kit("gw-fail", '4');
    let bin = scratch("gw-fail-bin");
    write_script(
        &bin.join("podman"),
        "if [ \"$1\" = build ]; then echo 'Error: mock build failed' >&2; exit 1; fi\nexit 1\n",
    );
    let home = scratch("gw-fail-home");
    let image = "localhost/test gw:latest";
    let mut cmd = Command::new(kit.join("egresslock"));
    cmd.args(["build-gateway", "--force"])
        .env_clear()
        .env("EGRESSLOCK_KIT_ALLOW_NON_ROOT", "1")
        .env("EGRESSLOCK_GW_IMAGE", image)
        .env("ARCMOCK_PASSWD_HOME", &home)
        .env("PATH", &bin);
    let (code, stdout, stderr) = run(cmd);
    assert_eq!(code, 1);
    assert!(
        stdout.contains(&format!("Building {image} FROM 444444444444")),
        "{stdout}"
    );
    let retry = format!(
        "EGRESSLOCK_KIT_ALLOW_NON_ROOT=1 EGRESSLOCK_GW_IMAGE='{image}' \
         {} build-gateway --force",
        kit.join("egresslock").display()
    );
    assert!(
        stderr.contains(&format!(
            "Error: gateway image build failed for {image} (build output above); fix the cause \
             and re-run: {retry}"
        )),
        "{stderr}"
    );
    cleanup(&bin);
    cleanup(&home);
    cleanup(&kit);
}

#[test]
fn engine_build_gateway_answers_up_to_date_and_force_rebuilds() {
    non_root_test!();
    let kit = build_gateway_kit("gw-present", '2');
    let bin = scratch("gw-present-bin");
    let log = bin.join("podman.log");
    write_script(
        &bin.join("podman"),
        &format!(
            "printf '%s\\n' \"$*\" >> '{log}'\n\
             case \"$1\" in\n\
               image)\n\
                 if [ \"$2\" = exists ]; then exit 0; fi\n\
                 printf 'sha256:{} 2026-12-01T00:00:00Z\\n'\n\
                 exit 0;;\n\
               build) exit 0;;\n\
             esac\nexit 0\n",
            "2".repeat(64),
            log = log.display()
        ),
    );
    let home = scratch("gw-present-home");
    let build = |force: bool| {
        let mut cmd = Command::new(kit.join("egresslock"));
        let mut args = vec!["build-gateway"];
        if force {
            args.push("--force");
        }
        cmd.args(args)
            .env_clear()
            .env("EGRESSLOCK_KIT_ALLOW_NON_ROOT", "1")
            .env("EGRESSLOCK_GW_IMAGE", "localhost/test-gw:latest")
            .env("ARCMOCK_PASSWD_HOME", &home)
            .env("PATH", &bin);
        cmd
    };
    let (code, stdout, stderr) = run(build(false));
    assert_eq!(code, 0, "{stderr}");
    assert!(
        stdout.contains("already built from deployed pin 222222222222 — use --force to rebuild"),
        "{stdout}"
    );
    std::fs::write(&log, b"").unwrap();
    let (code, stdout, stderr) = run(build(true));
    assert_eq!(code, 0, "{stderr}");
    assert!(
        stdout.contains("Building localhost/test-gw:latest FROM 222222222222"),
        "{stdout}"
    );
    let calls = std::fs::read_to_string(&log).unwrap();
    assert!(
        calls
            .lines()
            .any(|line| line.starts_with("build ") && line.contains(" --no-cache")),
        "forced build argv: {calls}"
    );
    cleanup(&bin);
    cleanup(&home);
    cleanup(&kit);
}

#[test]
fn engine_build_gateway_without_systemctl_proceeds_and_inactive_refuses() {
    non_root_test!();
    let kit = build_gateway_kit("gw-systemd", '3');
    let bin = scratch("gw-systemd-bin");
    write_script(
        &bin.join("podman"),
        "case \"$1\" in image) exit 1;; build) exit 0;; esac\nexit 0\n",
    );
    let home = scratch("gw-systemd-home");
    let run_with = |path: &Path| {
        let mut cmd = Command::new(kit.join("egresslock"));
        cmd.args(["build-gateway"])
            .env_clear()
            .env("EGRESSLOCK_KIT_ALLOW_NON_ROOT", "1")
            .env("EGRESSLOCK_GW_IMAGE", "localhost/test-gw:latest")
            .env("ARCMOCK_PASSWD_HOME", &home)
            .env("PATH", path);
        cmd
    };
    // No systemctl: the build proceeds (a containerless host).
    let (code, stdout, stderr) = run(run_with(&bin));
    assert_eq!(code, 0, "{stderr}");
    assert!(
        stdout.contains("Building localhost/test-gw:latest"),
        "{stdout}"
    );

    // systemctl present but inactive: fail closed before any build.
    let inactive = scratch("gw-systemd-inactive");
    write_script(&inactive.join("systemctl"), "exit 1\n");
    let path = format!("{}:{}", inactive.display(), bin.display());
    let (code, stdout, stderr) = run(run_with(Path::new(&path)));
    assert_eq!(code, 1);
    assert!(stdout.is_empty());
    assert!(
        stderr.contains("egresslock: no systemd user manager for 'testuser'"),
        "{stderr}"
    );
    assert!(
        stderr.contains("loginctl enable-linger testuser"),
        "{stderr}"
    );
    cleanup(&inactive);
    cleanup(&bin);
    cleanup(&home);
    cleanup(&kit);
}

// ------------------------------------------------------------------
// egresslock-setup
// ------------------------------------------------------------------

#[test]
fn setup_applet_dispatch() {
    let dir = applet_dir();
    // No args / help: the full frozen synopsis, rc 0.
    for args in [&[] as &[&str], &["-h"], &["--help"], &["help"]] {
        let (code, stdout, stderr) = run(spawn(&dir, "egresslock-setup", args));
        assert_eq!(code, 0, "rc for {args:?}");
        assert!(
            stdout.starts_with("Usage:\n  egresslock-setup VERB [options]"),
            "stdout for {args:?}"
        );
        assert!(stderr.is_empty(), "stderr for {args:?}");
    }
    // --version answers (the intentional multicall uniformity).
    let (code, stdout, _) = run(spawn(&dir, "egresslock-setup", &["--version"]));
    assert_eq!(code, 0);
    assert!(!stdout.trim().is_empty());
    // The removed skeleton timer flags are ordinary unknown arguments
    // with no usage footer, exactly like the frozen script.
    for flag in ["--enable-timer", "--disable-timer"] {
        let (code, stdout, stderr) = run(spawn(&dir, "egresslock-setup", &[flag]));
        assert_eq!(code, 2, "rc for {flag}");
        assert!(stdout.is_empty(), "stdout for {flag}");
        assert_eq!(
            stderr,
            format!("egresslock-setup: unknown argument: {flag}\n")
        );
    }
    // `apparmor` without a sub-verb is its own usage error.
    let (code, _, stderr) = run(spawn(&dir, "egresslock-setup", &["apparmor"]));
    assert_eq!(code, 2);
    assert!(
        stderr.starts_with("egresslock-setup: apparmor needs a sub-verb: add, remove, or check")
    );
    // Unknown: usage error.
    let (code, _, stderr) = run(spawn(&dir, "egresslock-setup", &["wat"]));
    assert_eq!(code, 2);
    assert!(stderr.starts_with("egresslock-setup: unknown argument: wat"));
    cleanup(&dir);
}

// ------------------------------------------------------------------
// operator-message sanity: every diagnostic starts with a nameable
// cause line (OPERATOR_MESSAGES checks 1-3, no internal shorthand
// without a pointer).
// ------------------------------------------------------------------

#[test]
fn diagnostics_are_searchable_error_lines() {
    non_root_test!();
    let dir = applet_dir();
    let cases: Vec<(&str, &[&str], &str)> = vec![
        ("egresslock", &["bogus"], "Error: unknown command 'bogus'."),
        ("egresslock", &["--wat"], "Error: unknown option '--wat'."),
        (
            "egresslock",
            &["ensure"],
            "Error: ensure requires a profile name.",
        ),
        (
            "egresslock-start",
            &[],
            "egresslock-start: EGRESSLOCK_PROFILE is required",
        ),
        (
            "egresslock-verify",
            &["x"],
            "Error: egresslock-verify takes no arguments",
        ),
        (
            "egresslock-setup",
            &["wat"],
            "egresslock-setup: unknown argument: wat",
        ),
    ];
    for (applet, args, needle) in cases {
        let mut cmd = spawn(&dir, applet, args);
        if applet == "egresslock-start" {
            cmd.env("EGRESSLOCK_PROFILE", "").env_remove("RUNNER_BIN");
        }
        let (_, _, stderr) = run(cmd);
        assert!(
            stderr.lines().next().is_some_and(|l| l.contains(needle)),
            "{applet} {args:?}: first line should contain {needle:?}, got: {stderr}"
        );
    }
    cleanup(&dir);
}

// ------------------------------------------------------------------
// EGL-707: signal-time ensure disclosures + recovery contract
// ------------------------------------------------------------------

/// An ensure mock runtime that answers the pre-swap flow and blocks at
/// `EGL707_BLOCK`: `anchor` blocks the anchor's `podman run` (after
/// ownership is marked), `pin` blocks the post-swap chain readback
/// (after the nft swap, before the `.pins` commit).
fn ensure_podman(dir: &Path) {
    write_script(
        &dir.join("podman"),
        r#"if [ "$1" = unshare ]; then
    if [ "$3" = ip ]; then echo "podman9 UP 02:00:00:00:00:09"; exit 0; fi
    case "$4" in
        -f) : > "$EGL_MOCK_SWAP"; exit 0 ;;
        list)
            if [ -e "$EGL_MOCK_SWAP" ]; then
                if [ "$EGL707_BLOCK" = pin ]; then
                    : > "$EGL_MOCK_MARKER"
                    /bin/sleep 10 </dev/null >/dev/null 2>&1
                    exit 0
                fi
                printf '%s\n' \
                    'table inet egresslock {' \
                    'chain p_main {' \
                    'type filter hook forward priority -150; policy accept;' \
                    'ip saddr 10.100.0.0/24 iifname "podman9" ip daddr 192.0.2.10 tcp dport 443 counter accept' \
                    '}' \
                    '}'
                exit 0
            fi
            echo "Error: No such file or directory" >&2
            exit 1
            ;;
        *) exit 0 ;;
    esac
fi
if [ "$1" = network ]; then
    if [ "$2" = inspect ] && [ "$3" = --format ]; then echo "podman9"; exit 0; fi
    if [ "$2" = inspect ]; then exit 1; fi
    exit 0
fi
if [ "$1" = ps ]; then
    if [ -e "$EGL_MOCK_ANCHOR" ]; then echo "egresslock-anchor-main"; fi
    exit 0
fi
if [ "$1" = exec ]; then
    printf 'CapEff:\t0000000000000000\nNoNewPrivs:\t1\n'
    exit 0
fi
if [ "$1" = run ] && [ "$4" = egresslock-anchor-main ]; then
    : > "$EGL_MOCK_ANCHOR"
    if [ "$EGL707_BLOCK" = anchor ]; then
        : > "$EGL_MOCK_MARKER"
        /bin/sleep 10 </dev/null >/dev/null 2>&1
    fi
    exit 0
fi
if [ "$1" = run ] && [ "$4" = egresslock-gateway-main ]; then
    : > "$EGL_MOCK_GATEWAY"
    if [ "$EGL707_BLOCK" = gateway ]; then
        : > "$EGL_MOCK_MARKER"
        /bin/sleep 10 </dev/null >/dev/null 2>&1
    fi
    exit 0
fi
exit 0
"#,
    );
    write_script(&dir.join("nft"), "exit 0\n");
}

fn ensure_signal_fixture(
    tag: &str,
) -> (
    PathBuf,
    PathBuf,
    PathBuf,
    PathBuf,
    PathBuf,
    PathBuf,
    PathBuf,
) {
    let home = scratch(tag);
    write_profile(
        &home,
        "main",
        V1_CONF,
        Some(b"example.test\n"),
        Some(b"example.test:443\n"),
    );
    let shim = home.join("bin");
    std::fs::create_dir_all(&shim).unwrap();
    ensure_podman(&shim);
    let marker = home.join("blocked");
    let swap = home.join("swapped");
    let anchor = home.join("anchor-running");
    let gateway = home.join("gateway-running");
    let dir = applet_dir();
    (dir, home, shim, marker, swap, anchor, gateway)
}

fn assert_ensure_signal_discloses(tag: &str, sig: i32, block: &str) {
    use std::os::unix::process::ExitStatusExt;

    let (dir, home, shim, marker, swap, anchor, gateway) = ensure_signal_fixture(tag);
    let nft = shim.join("nft");
    let mut cmd = kit_engine(&dir, &home, &shim, &["ensure", "main"]);
    cmd.env("EGL_MOCK_MARKER", &marker)
        .env("EGL_MOCK_SWAP", &swap)
        .env("EGL_MOCK_ANCHOR", &anchor)
        .env("EGL_MOCK_GATEWAY", &gateway)
        .env("EGL707_BLOCK", block)
        .env("NFT_BIN", &nft)
        .env("ARCMOCK_DNS_BASE", "example.test=192.0.2.10")
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped());
    let mut child = cmd.spawn().expect("spawn ensure");
    wait_for_marker(&marker, &mut child);
    signal_pid(child.id(), sig);
    let output = child.wait_with_output().expect("wait");
    assert_eq!(
        output.status.signal(),
        Some(sig),
        "WIFSIGNALED({sig}) preserved: {:?}",
        output.status
    );
    let stderr = String::from_utf8_lossy(&output.stderr);
    match block {
        "anchor" => {
            assert!(
                stderr.contains(
                    "ensure: a signal stopped this run — container 'egresslock-anchor-main' \
                     (started or replaced by this run) may still be running; next action: \
                     re-run egresslock ensure main to converge the profile"
                ),
                "the owned-container signal line: {stderr}"
            );
            assert!(
                !stderr.contains("removed container"),
                "the signal handler performs no removal and claims none: {stderr}"
            );
            // EGL-707 R-EGL-707-2 F1: the anchor window precedes the
            // `nft -f` swap, so the pin line must stay silent.
            assert!(
                !stderr.contains("ensure: this run applied new firewall rules"),
                "the pre-swap anchor window must not claim an applied swap: {stderr}"
            );
        }
        "gateway" => {
            assert!(
                stderr.contains(
                    "ensure: a signal stopped this run — container 'egresslock-gateway-main' \
                     (started or replaced by this run) may still be running; next action: \
                     re-run egresslock ensure main to converge the profile"
                ),
                "the gateway-owned signal line: {stderr}"
            );
            assert!(
                !stderr.contains("removed container"),
                "the signal handler performs no removal and claims none: {stderr}"
            );
            // EGL-707 F6: the gateway window begins after the `.pins`
            // commit, so the pin-record disclosure is already disarmed
            // and must stay silent here.
            assert!(
                !stderr.contains("ensure: this run applied new firewall rules"),
                "the post-`.pins` gateway window must not claim an uncommitted pin: {stderr}"
            );
        }
        "pin" => {
            assert!(
                stderr.contains(
                    "ensure: this run applied new firewall rules for profile 'main' but was \
                     stopped by a signal before it updated the pin record"
                ),
                "the post-swap/pre-pin signal line: {stderr}"
            );
            assert!(
                stderr.contains("state: not probed (the run was stopped before it could check)"),
                "the handler never claims a probe: {stderr}"
            );
            assert!(
                stderr.contains("next action: re-run egresslock ensure main"),
                "the plain pin line carries the recovery action: {stderr}"
            );
        }
        other => panic!("unknown block point {other}"),
    }

    cleanup(&dir);
    cleanup(&home);
}

#[test]
fn ensure_sigterm_names_the_owned_container_and_reraises() {
    non_root_test!();
    assert_ensure_signal_discloses("sigterm-anchor", 15, "anchor");
}

#[test]
fn ensure_sigint_names_the_owned_container_and_reraises() {
    non_root_test!();
    assert_ensure_signal_discloses("sigint-anchor", 2, "anchor");
}

#[test]
fn ensure_sighup_names_the_owned_container_and_reraises() {
    non_root_test!();
    // EGL-707 R-EGL-707-2 F2: the cards/docs claim all four tracked
    // signals, so the two not covered above get their own legs.
    assert_ensure_signal_discloses("sighup-anchor", 1, "anchor");
}

#[test]
fn ensure_sigquit_names_the_owned_container_and_reraises() {
    non_root_test!();
    assert_ensure_signal_discloses("sigquit-anchor", 3, "anchor");
}

#[test]
fn ensure_sigterm_names_the_owned_gateway_and_reraises() {
    non_root_test!();
    // The gateway is the second owned name; its line must appear when
    // a signal lands inside the gateway's `podman run` window.
    assert_ensure_signal_discloses("sigterm-gateway", 15, "gateway");
}

#[test]
fn ensure_sigterm_in_the_pin_window_names_the_uncommitted_pin_state() {
    non_root_test!();
    assert_ensure_signal_discloses("sigterm-pin", 15, "pin");
}

/// A proxy `disallow` fixture whose re-ensure reaches the post-swap /
/// pre-pin window with the lane armed: the profile has a direct rule
/// (so the post-swap chain readback is the blocking step) and an
/// allowlist entry the disallow can remove.
fn lane_pin_signal_fixture(
    tag: &str,
) -> (
    PathBuf,
    PathBuf,
    PathBuf,
    PathBuf,
    PathBuf,
    PathBuf,
    PathBuf,
) {
    let home = scratch(tag);
    write_profile(
        &home,
        "main",
        V1_CONF,
        Some(b"example.test\nkeep.test\n"),
        Some(b"example.test:443\n"),
    );
    let shim = home.join("bin");
    std::fs::create_dir_all(&shim).unwrap();
    ensure_podman(&shim);
    let marker = home.join("blocked");
    let swap = home.join("swapped");
    let anchor = home.join("anchor-running");
    let gateway = home.join("gateway-running");
    let dir = applet_dir();
    (dir, home, shim, marker, swap, anchor, gateway)
}

#[test]
fn ensure_lane_pin_window_uses_the_in_lane_line() {
    // The root-venue workspace leg runs every suite as real uid 0; this
    // signal-window fixture spawns the engine with env_clear(), so the
    // shipped root guard refuses before the blocking preflight. Named
    // skip (EGL-729 F5 / R-EGL-729-3) so the driver can prove the guard
    // ran instead of the test silently vanishing.
    if egl_sys::process::effective_uid() == 0 {
        println!(
            "SKIP root-mock: ensure_lane_pin_window_uses_the_in_lane_line needs a non-root \
             process"
        );
        return;
    }
    use std::os::unix::process::ExitStatusExt;

    // EGL-707 R-EGL-707-2 F2: the in-lane pin variant (the lane's own
    // recovery instructions lead, so the next-action tail is dropped)
    // exercised end-to-end through a proxy `disallow` re-ensure.
    let (dir, home, shim, marker, swap, anchor, gateway) = lane_pin_signal_fixture("lane-pin");
    let nft = shim.join("nft");
    let mut cmd = kit_engine(&dir, &home, &shim, &["disallow", "main", "keep.test"]);
    cmd.env("EGL_MOCK_MARKER", &marker)
        .env("EGL_MOCK_SWAP", &swap)
        .env("EGL_MOCK_ANCHOR", &anchor)
        .env("EGL_MOCK_GATEWAY", &gateway)
        .env("EGL707_BLOCK", "pin")
        .env("NFT_BIN", &nft)
        .env("ARCMOCK_DNS_BASE", "example.test=192.0.2.10")
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped());
    let mut child = cmd.spawn().expect("spawn disallow");
    wait_for_marker(&marker, &mut child);
    signal_pid(child.id(), 15);
    let output = child.wait_with_output().expect("wait");
    assert_eq!(
        output.status.signal(),
        Some(15),
        "WIFSIGNALED(15) preserved: {:?}",
        output.status
    );
    let stderr = String::from_utf8_lossy(&output.stderr);
    let pin_line = stderr
        .lines()
        .find(|line| line.starts_with("ensure: this run applied new firewall rules"))
        .unwrap_or_else(|| panic!("the post-swap/pre-pin signal line: {stderr}"));
    assert!(
        pin_line.contains("state: not probed (the run was stopped before it could check)"),
        "the handler never claims a probe: {pin_line}"
    );
    assert!(
        pin_line.contains("or the profile has no allow-hosts"),
        "the in-lane line keeps the honesty tail: {pin_line}"
    );
    assert!(
        !pin_line.contains("next action"),
        "the in-lane variant drops the next-action tail: {pin_line}"
    );
    assert!(
        stderr.contains(
            "disallow: nothing was revoked — the reinstall failed before the new \
                         allowlist was applied and the allowlist was put back"
        ),
        "the lane's own restore disclosure leads: {stderr}"
    );
    assert_eq!(
        std::fs::read(proxy_allowlist(&home, "main")).unwrap(),
        b"example.test\nkeep.test\n",
        "the signal handler restores the disallow pre-image"
    );

    cleanup(&dir);
    cleanup(&home);
}

// Keep the unused-import lint quiet for OsString (used implicitly by
// Command envs on some toolchains).
#[allow(dead_code)]
fn _os_string_marker(_: Option<OsString>) {}

// ------------------------------------------------------------------
// EGL-701: signal-time cleanup (the frozen traps' Rust equivalent)
// ------------------------------------------------------------------

/// A blocking `podman` shim: the first `unshare` (the ensure preflight
/// after `allow`/`disallow` already mutated its source) drops the
/// marker and blocks. `sleep`'s stdio is redirected so a killed parent
/// never leaves a pipe-holding grandchild behind.
fn blocking_podman(dir: &Path) {
    write_script(
        &dir.join("podman"),
        "if [ \"$1\" = unshare ]; then\n\
         \x20 : > \"$EGL_MOCK_MARKER\"\n\
         \x20 /bin/sleep 10 </dev/null >/dev/null 2>&1\n\
         \x20 exit 0\n\
         fi\n\
         exit 0\n",
    );
}

fn kit_engine(dir: &Path, home: &Path, shim: &Path, args: &[&str]) -> Command {
    let mut cmd = spawn(dir, "egresslock", args);
    cmd.env_clear()
        .env("EGRESSLOCK_KIT_ALLOW_NON_ROOT", "1")
        .env("ARCMOCK_PASSWD_HOME", home)
        .env("PATH", shim);
    cmd
}

fn wait_for_marker(marker: &Path, child: &mut std::process::Child) {
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
    loop {
        if marker.exists() {
            return;
        }
        if let Some(status) = child.try_wait().expect("try_wait") {
            panic!("engine exited before the blocking preflight: {status:?}");
        }
        if std::time::Instant::now() >= deadline {
            let _ = child.kill();
            panic!("engine never reached the blocking preflight");
        }
        std::thread::sleep(std::time::Duration::from_millis(1));
    }
}

fn signal_pid(pid: u32, sig: i32) {
    let status = Command::new("/bin/sh")
        .arg("-c")
        .arg(format!("kill -{sig} {pid}"))
        .status()
        .expect("kill helper");
    assert!(status.success(), "kill -{sig} {pid} failed");
}

/// The `.egresslock-stage.*` / `.egresslock-disallow-backup.*`
/// leftovers under a confdir (EGL-701 R1/R2: a signal must leave none;
/// EGL-795: v1 stages/backups live beside profiles/<name>/*.allowlist).
fn rewrite_leftovers(confdir: &Path) -> Vec<String> {
    fn walk(dir: &Path, out: &mut Vec<String>, depth: usize) {
        if depth > 3 {
            return;
        }
        let Ok(entries) = std::fs::read_dir(dir) else {
            return;
        };
        for entry in entries.filter_map(Result::ok) {
            let name = entry.file_name().to_string_lossy().into_owned();
            if name.contains(".egresslock-stage.") || name.contains(".egresslock-disallow-backup.")
            {
                out.push(name);
            } else if entry.path().is_dir() {
                walk(&entry.path(), out, depth + 1);
            }
        }
    }
    let mut names = Vec::new();
    walk(confdir, &mut names, 0);
    names.sort();
    names
}

fn disallow_signal_fixture(tag: &str) -> (PathBuf, PathBuf, PathBuf, PathBuf, PathBuf) {
    let home = scratch(tag);
    let confdir = home.join(".config/egresslock");
    write_profile(
        &home,
        "main",
        V1_CONF,
        Some(b"example.test\nkeep.test\n"),
        None,
    );
    let shim = home.join("bin");
    std::fs::create_dir_all(&shim).unwrap();
    blocking_podman(&shim);
    let marker = home.join("blocked");
    let dir = applet_dir();
    (dir, home, confdir, marker, shim)
}

/// A stateful `podman` shim for the gateway-apply signal boundary
/// tests (EGL-782 P3): it models the container filesystem under
/// `$EGL_MOCK_ROOT`, lets the whole `disallow` re-ensure reach the
/// gateway apply, and blocks at `$EGL_MOCK_BLOCK`:
/// - `publish`: inside the `egl515-publish` exec (publication in
///   flight, before any rename);
/// - `restart`: inside `podman restart` (after publication is proven
///   and the source rewrite is committed).
fn gateway_apply_podman(dir: &Path) {
    write_script(
        &dir.join("podman"),
        r#"PATH=/usr/bin:/bin:/usr/sbin:/sbin
ROOT="${EGL_MOCK_ROOT:?}"
map() { case "$1" in /*) printf '%s%s' "$ROOT" "$1" ;; *) printf '%s' "$1" ;; esac; }
running() { [ -f "$ROOT/running/$1" ]; }
case "$1" in
unshare)
    if [ "$3" = ip ]; then echo "podman9 UP 02:00:00:00:00:09"; exit 0; fi
    if [ "$3" = true ]; then exit 0; fi
    case "$4" in
        -f) : > "${EGL_MOCK_SWAP:?}"; exit 0 ;;
        list)
            if [ -e "${EGL_MOCK_SWAP:?}" ]; then
                if [ "$5" = chain ]; then
                    echo "table inet egresslock { chain ${7:-p_main} { } }"
                else
                    printf '%s\n' \
                      'table inet egresslock {' \
                      '    chain p_v6deny {' \
                      '    }' \
                      '    chain p_main {' \
                      '    }' \
                      '}'
                fi
                exit 0
            fi
            echo "Error: No such file or directory" >&2
            exit 1
            ;;
        *) exit 0 ;;
    esac
    ;;
image)
    exit 0
    ;;
network)
    if [ "$2" = inspect ] && [ "$3" = --format ]; then echo "podman9"; exit 0; fi
    if [ "$2" = inspect ]; then exit 1; fi
    exit 0
    ;;
run)
    name="$4"
    mkdir -p "$ROOT/running" "$ROOT/etc/squid/egresslock"
    : > "$ROOT/running/$name"
    exit 0
    ;;
ps)
    if [ -d "$ROOT/running" ]; then
        for f in "$ROOT/running"/*; do
            [ -f "$f" ] || continue
            basename "$f"
        done
    fi
    exit 0
    ;;
rm)
    for a in "$@"; do last="$a"; done
    rm -f "$ROOT/running/$last" 2>/dev/null || true
    exit 0
    ;;
cp)
    src="$2"; dest="$3"
    cpath="${dest#*:}"
    rdest="$(map "$cpath")"
    if [ "${cpath%/}" != "$cpath" ]; then
        mkdir -p "$rdest"
        cp -R "$src" "$rdest"
    else
        mkdir -p "$(dirname "$rdest")"
        cp "$src" "$rdest"
    fi
    exit 0
    ;;
inspect)
    name="$2"
    running "$name" || { echo "Error: no such object" >&2; exit 1; }
    case "$4" in
        *StartedAt*) echo "2026-12-01T00:00:00.000000000Z" ;;
        *) : ;;
    esac
    exit 0
    ;;
restart)
    if [ "${EGL_MOCK_BLOCK:-}" = restart ]; then
        : > "${EGL_MOCK_MARKER:?}"
        exec </dev/null >/dev/null 2>&1
        /bin/sleep 5
    fi
    exit 0
    ;;
stop)
    exit 0
    ;;
exec)
    name="$2"; shift 2
    running "$name" || { echo "Error: can only create exec sessions on running containers: container state improper" >&2; exit 125; }
    if [ "$1" = test ] && [ "$2" = -d ]; then exit 0; fi
    if [ "$1" = mktemp ] && [ "$2" = -d ]; then
        tmpl="$3"
        unique="${tmpl%XXXXXX}m$$"
        mkdir -p "$(map "${unique%/*}")"
        mkdir -p "$(map "$unique")"
        printf '%s\n' "$unique"
        exit 0
    fi
    if [ "$1" = cat ] && [ "$2" = /proc/1/status ]; then
        printf 'CapEff:\t0000000000000000\nNoNewPrivs:\t1\n'
        exit 0
    fi
    if [ "$1" = squid ]; then exit 0; fi
    if [ "$1" = ln ]; then
        src="$(map "$3")"; dst="$(map "$4")"
        mkdir -p "$(dirname "$dst")"
        ln -T "$src" "$dst"
        exit $?
    fi
    if [ "$1" = rm ]; then
        shift
        for a in "$@"; do
            case "$a" in -*) continue ;; esac
            rm -rf "$(map "$a")"
        done
        exit 0
    fi
    if [ "$1" = bash ] && [ "$2" = -c ]; then
        script="$3"
        case "$script" in
            *"EGL-515 publish v1"*)
                if [ "${EGL_MOCK_BLOCK:-}" = publish ]; then
                    : > "${EGL_MOCK_MARKER:?}"
                    exec </dev/null >/dev/null 2>&1
                    /bin/sleep 5
                fi
                w="$(map "$5")"; s="$(map "$6")"; d="$(map "$7")"; st="$(map "$8")"
                rm -f -- "$w" >/dev/null 2>&1 || true
                mv -T -- "$s" "$d" || exit $?
                rm -rf -- "$st" >/dev/null 2>&1 || true
                exit 0
                ;;
            *"EGL-515 batch v1"*)
                shift 4
                while [ $# -gt 0 ]; do
                    key="$1"; op="$2"; arg="$3"; shift 3
                    p="$(map "$arg")"
                    rc=0; out=""
                    case "$op" in
                        e) [ -e "$p" ] || rc=1 ;;
                        L) [ -L "$p" ] || rc=1 ;;
                        f) [ -f "$p" ] || rc=1 ;;
                        h)
                            if [ -f "$p" ]; then
                                out="$(sha256sum -- "$p" 2>/dev/null)" || rc=2
                                out="${out%%[[:space:]]*}"
                            else
                                rc=1
                            fi
                            ;;
                        i)
                            if [ -e "$p" ]; then
                                out="$(stat -c '%d:%i %s %z' -- "$p" 2>/dev/null)" || rc=2
                            else
                                rc=1
                            fi
                            ;;
                        s)
                            if [ -e "$p" ]; then
                                out="$(stat -c '%d:%i %s' -- "$p" 2>/dev/null)" || rc=2
                            else
                                rc=1
                            fi
                            ;;
                        P) rc=0 ;;
                        C) out="0000000000000000 1" ;;
                        A) rc=0 ;;
                        B) rc=1 ;;
                        *) rc=2 ;;
                    esac
                    case "$rc" in 0|1) ;; *) rc=2 ;; esac
                    printf '%s\t%s\t%s\n' "$key" "$rc" "$out"
                done
                exit 0
                ;;
            *"EGL-515 reload"*) exit 0 ;;
            *"exec 3<>/dev/tcp/"*) exit 0 ;;
            *"kill -HUP"*) exit 0 ;;
            *) exit 0 ;;
        esac
    fi
    exit 0
    ;;
*) exit 0 ;;
esac
"#,
    );
}

fn gateway_boundary_fixture(tag: &str) -> (PathBuf, PathBuf, PathBuf, PathBuf, PathBuf, PathBuf) {
    let home = scratch(tag);
    let confdir = home.join(".config/egresslock");
    write_profile(
        &home,
        "main",
        V1_CONF,
        Some(b"example.test\nkeep.test\n"),
        None,
    );
    let shim = home.join("bin");
    std::fs::create_dir_all(&shim).unwrap();
    gateway_apply_podman(&shim);
    write_script(&shim.join("nft"), "exit 0\n");
    let root = home.join("container");
    std::fs::create_dir_all(root.join("etc/squid/egresslock")).unwrap();
    let marker = home.join("blocked");
    let swap = home.join("swapped");
    let dir = applet_dir();
    let _ = swap;
    (dir, home, confdir, marker, shim, root)
}

fn spawn_gateway_boundary(
    dir: &Path,
    home: &Path,
    shim: &Path,
    root: &Path,
    marker: &Path,
    block: &str,
) -> std::process::Child {
    let mut cmd = Command::new("/bin/sh");
    cmd.arg("-c")
        .arg("ulimit -c 0; exec \"$0\" \"$@\"")
        .arg(dir.join("egresslock"))
        .args(["disallow", "main", "example.test"])
        .env_clear()
        .env("EGRESSLOCK_KIT_ALLOW_NON_ROOT", "1")
        .env("ARCMOCK_PASSWD_HOME", home)
        .env("PATH", shim)
        .env("NFT_BIN", shim.join("nft"))
        .env("EGL_MOCK_ROOT", root)
        .env("EGL_MOCK_MARKER", marker)
        .env("EGL_MOCK_SWAP", home.join("swapped"))
        .env("EGL_MOCK_BLOCK", block)
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped());
    cmd.spawn().expect("spawn disallow")
}

fn disallow_backup_paths(confdir: &Path) -> Vec<PathBuf> {
    fn walk(dir: &Path, out: &mut Vec<PathBuf>, depth: usize) {
        if depth > 3 {
            return;
        }
        let Ok(entries) = std::fs::read_dir(dir) else {
            return;
        };
        for entry in entries.filter_map(Result::ok) {
            let path = entry.path();
            if path.file_name().is_some_and(|name| {
                name.to_string_lossy()
                    .contains(".egresslock-disallow-backup.")
            }) {
                out.push(path);
            } else if path.is_dir() {
                walk(&path, out, depth + 1);
            }
        }
    }
    let mut paths = Vec::new();
    walk(confdir, &mut paths, 0);
    paths.sort();
    paths
}

fn assert_disallow_not_restored_at_gateway_boundary(tag: &str, block: &str) {
    use std::os::unix::process::ExitStatusExt;

    let (dir, home, confdir, marker, shim, root) = gateway_boundary_fixture(tag);
    let allowlist = proxy_allowlist(&home, "main");
    let mut child = spawn_gateway_boundary(&dir, &home, &shim, &root, &marker, block);
    wait_for_marker(&marker, &mut child);
    assert_eq!(
        std::fs::read(&allowlist).unwrap(),
        b"keep.test\n",
        "the rewrite is committed before the {block} boundary"
    );
    let backups_before = disallow_backup_paths(&confdir);
    assert_eq!(
        backups_before.len(),
        1,
        "the frozen pre-image backup must exist before the signal: {:?}",
        std::fs::read_dir(profile_dir(&home, "main"))
            .unwrap()
            .filter_map(Result::ok)
            .map(|e| e.file_name())
            .collect::<Vec<_>>()
    );
    signal_pid(child.id(), 15);
    let output = child.wait_with_output().expect("wait");
    assert_eq!(
        output.status.signal(),
        Some(15),
        "WIFSIGNALED(15) preserved: {:?}; stderr: {}",
        output.status,
        String::from_utf8_lossy(&output.stderr)
    );
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert_eq!(
        std::fs::read(&allowlist).unwrap(),
        b"keep.test\n",
        "a signal during {block} must NOT restore the revoked allowlist; stderr: {stderr}"
    );
    let backups_after = disallow_backup_paths(&confdir);
    assert_eq!(
        backups_after, backups_before,
        "the pre-image backup is retained as the recovery artifact"
    );
    assert_eq!(
        std::fs::read(&backups_after[0]).unwrap(),
        b"example.test\nkeep.test\n",
        "the retained backup still holds the pre-disallow pre-image"
    );
    assert!(
        !stderr.contains("allowlist was put back"),
        "the signal handler did not run the pre-image restore: {stderr}"
    );

    cleanup(&dir);
    cleanup(&home);
}

#[test]
fn disallow_sigterm_during_publication_keeps_the_revoked_allowlist() {
    non_root_test!();
    assert_disallow_not_restored_at_gateway_boundary("pub-boundary", "publish");
}

#[test]
fn disallow_sigterm_during_gateway_restart_keeps_the_revoked_allowlist() {
    non_root_test!();
    assert_disallow_not_restored_at_gateway_boundary("restart-boundary", "restart");
}

fn spawn_disallow_direct(
    dir: &Path,
    home: &Path,
    shim: &Path,
    marker: &Path,
) -> std::process::Child {
    // `ulimit -c 0` keeps a deliberately-induced fatal signal from
    // writing a host core file (TESTING.md "Induced deaths are
    // non-coring"); `exec` keeps the observed pid the engine's.
    let mut cmd = Command::new("/bin/sh");
    cmd.arg("-c")
        .arg("ulimit -c 0; exec \"$0\" \"$@\"")
        .arg(dir.join("egresslock"))
        .args(["disallow", "main", "example.test"])
        .env_clear()
        .env("EGRESSLOCK_KIT_ALLOW_NON_ROOT", "1")
        .env("ARCMOCK_PASSWD_HOME", home)
        .env("PATH", shim);
    cmd.env("EGL_MOCK_MARKER", marker)
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped());
    cmd.spawn().expect("spawn disallow")
}

fn assert_disallow_restored(tag: &str, sig: i32) {
    use std::os::unix::fs::MetadataExt;
    use std::os::unix::process::ExitStatusExt;

    let (dir, home, confdir, marker, shim) = disallow_signal_fixture(tag);
    let allowlist = proxy_allowlist(&home, "main");
    // Capture the pre-image before spawning: the child rewrites the live
    // allowlist before blocking at the marker, so reading it after spawn can
    // race with that rewrite.
    let before_bytes = std::fs::read(&allowlist).unwrap();
    let before_ino = std::fs::metadata(&allowlist).unwrap().ino();
    let mut child = spawn_disallow_direct(&dir, &home, &shim, &marker);

    wait_for_marker(&marker, &mut child);
    // The source commit must already have landed: the frozen engine's
    // post-commit kill restores the pre-image, not the rewrite.
    assert_eq!(
        std::fs::read(&allowlist).unwrap(),
        b"keep.test\n",
        "the rewrite is committed before the blocking preflight"
    );
    signal_pid(child.id(), sig);
    let output = child.wait_with_output().expect("wait");
    assert_eq!(
        output.status.signal(),
        Some(sig),
        "WIFSIGNALED({sig}) preserved: {:?}; stderr: {}",
        output.status,
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(
        std::fs::read(&allowlist).unwrap(),
        before_bytes,
        "the pre-image bytes are restored"
    );
    assert_eq!(
        std::fs::metadata(&allowlist).unwrap().ino(),
        before_ino,
        "the restored file is the frozen pre-image inode"
    );
    assert_eq!(
        rewrite_leftovers(&confdir),
        Vec::<String>::new(),
        "no stage dir or backup survives the signal"
    );
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains(
            "disallow: nothing was revoked — the reinstall failed before the new allowlist was \
             applied and the allowlist was put back — state: allowlist restored;"
        ),
        "the signal-time S-P restore disclosure: {stderr}"
    );
    assert!(
        stderr.contains("gateway container state could not be determined"),
        "the signal handler cannot probe the container, so the state stays honest: {stderr}"
    );

    cleanup(&dir);
    cleanup(&home);
}

#[test]
fn disallow_sigterm_restores_the_preimage_and_reraises() {
    non_root_test!();
    assert_disallow_restored("sigterm", 15);
}

#[test]
fn disallow_sigint_restores_the_preimage_and_reraises() {
    non_root_test!();
    assert_disallow_restored("sigint", 2);
}

/// EGL-742 D1/R1: every tracked signal that can kill the run restores
/// the disallow pre-image, discloses the S-P line, leaves no
/// stage/backup, and still dies by the signal (`128 + sig`). The list
/// is deliberately literal rather than the production table: deleting
/// a `TRACKED_SIGNALS` row must redden its leg, which a loop over that
/// table could not do. `SIGPIPE` (Rust runtime ignore) and `SIGXFSZ`
/// (`ignore_sigxfsz`, the frozen `trap '' XFSZ`) are the two preserved
/// ignores; their own leg pins that divergence (D4).
#[test]
fn disallow_restores_the_preimage_for_every_tracked_signal() {
    non_root_test!();
    // EGL-742 F2: `ulimit -c 0` does not suppress a piped
    // core_pattern (`TESTING.md`); on such a host, skip only the
    // signals whose default disposition dumps core (SIGQUIT included)
    // rather than spamming the host's core collector. Every non-core
    // tracked signal still proves the handler.
    let piped_core = std::fs::read_to_string("/proc/sys/kernel/core_pattern")
        .map(|pattern| pattern.trim_start().starts_with('|'))
        .unwrap_or(false);
    let core_default = [
        "quit", "ill", "trap", "abrt", "bus", "fpe", "segv", "xcpu", "sys",
    ];
    let mut executed = 0;
    for (name, sig) in [
        ("hup", 1),
        ("int", 2),
        ("quit", 3),
        ("ill", 4),
        ("trap", 5),
        ("abrt", 6),
        ("bus", 7),
        ("fpe", 8),
        ("usr1", 10),
        ("segv", 11),
        ("usr2", 12),
        ("alrm", 14),
        ("term", 15),
        ("xcpu", 24),
        ("vtalrm", 26),
        ("sys", 31),
    ] {
        if piped_core && core_default.contains(&name) {
            eprintln!(
                "skip: SIG{sig} has a core-dumping default and this host pipes cores \
                 (/proc/sys/kernel/core_pattern starts with '|')"
            );
            continue;
        }
        assert_disallow_restored(&format!("tracked-{name}"), sig);
        executed += 1;
    }
    assert_eq!(
        executed,
        if piped_core { 7 } else { 16 },
        "the non-core tracked signals must still run on a core-piping host"
    );
}

/// EGL-742 D4: two tracked Tier-B signals stay ignored by design, so
/// the install must not claim them. `SIGPIPE` is the Rust runtime's
/// ignore; `SIGXFSZ` is `ignore_sigxfsz` (the frozen `trap '' XFSZ`,
/// which turns an oversized staged write into `EFBIG`). A broken pipe
/// and an XFSZ stay the normal error path instead of the frozen
/// engine's cleanup-then-death; a later tracked signal still unwinds.
#[test]
fn disallow_preserved_ignores_stay_ignored_and_a_later_signal_unwinds() {
    non_root_test!();
    use std::os::unix::process::ExitStatusExt;

    let (dir, home, confdir, marker, shim) = disallow_signal_fixture("sigignored");
    let allowlist = proxy_allowlist(&home, "main");
    let before = std::fs::read(&allowlist).unwrap();
    let mut child = spawn_disallow_direct(&dir, &home, &shim, &marker);
    wait_for_marker(&marker, &mut child);
    for (name, sig) in [("PIPE", 13), ("XFSZ", 25)] {
        signal_pid(child.id(), sig);
        std::thread::sleep(std::time::Duration::from_millis(150));
        assert!(
            child.try_wait().expect("try_wait").is_none(),
            "the preserved SIG{name} ignore holds (no death, no cleanup)"
        );
    }
    // Finish deterministically through the installed TERM handler.
    signal_pid(child.id(), 15);
    let output = child.wait_with_output().expect("wait");
    assert_eq!(output.status.signal(), Some(15), "{:?}", output.status);
    assert_eq!(std::fs::read(&allowlist).unwrap(), before);
    assert_eq!(rewrite_leftovers(&confdir), Vec::<String>::new());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains(
            "disallow: nothing was revoked — the reinstall failed before the new allowlist was \
             applied and the allowlist was put back — state: allowlist restored;"
        ),
        "the later tracked signal still restores the pre-image: {stderr}"
    );

    cleanup(&dir);
    cleanup(&home);
}

#[test]
fn inherited_sigint_ignore_is_preserved() {
    non_root_test!();
    use std::os::unix::process::ExitStatusExt;

    let (dir, home, confdir, marker, shim) = disallow_signal_fixture("sigign");
    let allowlist = proxy_allowlist(&home, "main");
    let before = std::fs::read(&allowlist).unwrap();
    // The run is launched through a shell that sets SIG_IGN before
    // exec, the POSIX background-job mask the frozen suite pins.
    let mut cmd = Command::new("/bin/sh");
    cmd.arg("-c")
        .arg(format!(
            "trap '' INT; exec '{}' disallow main example.test",
            dir.join("egresslock").display()
        ))
        .env_clear()
        .env("EGRESSLOCK_KIT_ALLOW_NON_ROOT", "1")
        .env("ARCMOCK_PASSWD_HOME", &home)
        .env("PATH", &shim)
        .env("EGL_MOCK_MARKER", &marker)
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped());
    let mut child = cmd.spawn().expect("spawn ignored-INT disallow");
    wait_for_marker(&marker, &mut child);
    signal_pid(child.id(), 2);
    std::thread::sleep(std::time::Duration::from_millis(150));
    assert!(
        child.try_wait().expect("try_wait").is_none(),
        "an inherited SIG_IGN stays ignored (no handler installed)"
    );
    // Finish deterministically through the installed TERM handler.
    signal_pid(child.id(), 15);
    let output = child.wait_with_output().expect("wait");
    assert_eq!(output.status.signal(), Some(15), "{:?}", output.status);
    assert_eq!(std::fs::read(&allowlist).unwrap(), before);
    assert_eq!(rewrite_leftovers(&confdir), Vec::<String>::new());

    cleanup(&dir);
    cleanup(&home);
}

fn assert_allow_signal_removes_the_stage(sig: i32) {
    use std::os::unix::fs::MetadataExt;
    use std::os::unix::process::ExitStatusExt;

    let home = scratch("allow-stage-signal");
    let confdir = home.join(".config/egresslock");
    // A large valid comment line keeps the private stage window open
    // long enough to land the signal inside it deterministically; the
    // leading '#' makes v1 parsing O(1) per line regardless of size.
    let mut body = vec![b'#'; 48 * 1024 * 1024];
    body.push(b'\n');
    write_profile(&home, "main", V1_CONF, Some(&body), None);
    let allowlist = proxy_allowlist(&home, "main");
    let before = std::fs::read(&allowlist).unwrap();
    let before_ino = std::fs::metadata(&allowlist).unwrap().ino();

    let shim = home.join("bin");
    std::fs::create_dir_all(&shim).unwrap();
    blocking_podman(&shim);
    let marker = home.join("blocked");
    let dir = applet_dir();
    let mut cmd = kit_engine(&dir, &home, &shim, &["allow", "main", "new.test:8080"]);
    cmd.env("EGL_MOCK_MARKER", &marker)
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped());
    let mut child = cmd.spawn().expect("spawn allow");

    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(20);
    loop {
        let staged = std::fs::read_dir(profile_dir(&home, "main"))
            .expect("profile dir")
            .any(|entry| {
                entry
                    .map(|e| {
                        e.file_name()
                            .to_string_lossy()
                            .starts_with("proxy.allowlist.egresslock-stage.")
                    })
                    .unwrap_or(false)
            });
        if staged {
            break;
        }
        if let Some(status) = child.try_wait().expect("try_wait") {
            panic!("engine exited before the stage window: {status:?}");
        }
        if std::time::Instant::now() >= deadline {
            let _ = child.kill();
            panic!("engine never created the private stage directory");
        }
        std::thread::sleep(std::time::Duration::from_millis(1));
    }
    signal_pid(child.id(), sig);
    let output = child.wait_with_output().expect("wait");
    assert_eq!(
        output.status.signal(),
        Some(sig),
        "WIFSIGNALED({sig}): {:?}",
        output.status
    );
    assert_eq!(
        rewrite_leftovers(&confdir),
        Vec::<String>::new(),
        "the signal handler removes the stage dir and its candidate"
    );
    assert_eq!(
        std::fs::read(&allowlist).unwrap(),
        before,
        "a signal inside the staging window leaves the source unchanged"
    );
    assert_eq!(
        std::fs::metadata(&allowlist).unwrap().ino(),
        before_ino,
        "the source inode is untouched"
    );

    cleanup(&dir);
    cleanup(&home);
}

#[test]
fn allow_sigterm_removes_the_stage_directory_and_reraises() {
    non_root_test!();
    assert_allow_signal_removes_the_stage(15);
}

#[test]
fn allow_sigint_removes_the_stage_directory_and_reraises() {
    non_root_test!();
    assert_allow_signal_removes_the_stage(2);
}
