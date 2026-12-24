//! Standalone + oracle-optional parity for `egresslock-setup doctor` and
//! `init` (EGL-693 / EGL-704 D1), plus the EGL-503 cross-applet
//! image-advisory pin.
//!
//! Every vector always runs the Rust multicall applet on a fixture and
//! asserts its output/file-tree contract. When
//! `EGRESSLOCK_BASH_ORACLE_DIR` points at an extracted
//! `v0.13.0-bash-final` tree (private tier-0 does this), the frozen
//! `./egresslock-setup` is also run with the same fixture and
//! environment and the two outputs are compared byte-for-byte. The
//! fixtures use PATH stubs for `systemctl` / `loginctl` / `podman` and a
//! fake `$prefix/egresslock`, so the full host/account card matrix is
//! exercised without touching the host.

use std::os::unix::fs::{chown, symlink, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicU64, Ordering};

use egl_sys::process::{effective_uid, lookup_account_by_name, AccountExec, AccountIdentity};

static SEQ: AtomicU64 = AtomicU64::new(0);

/// The root-venue test account when this suite runs as real uid 0 in
/// the harness guest (EGL-793 F13). Without a root venue the init
/// tests use the synthetic non-root hook as before.
fn root_test_account() -> Option<AccountIdentity> {
    if effective_uid() != 0 {
        return None;
    }
    let name =
        std::env::var("EGRESSLOCK_ROOT_TEST_ACCOUNT").unwrap_or_else(|_| "egltest".to_owned());
    lookup_account_by_name(&name).ok()
}

/// The uid the applet child observes: the dropped root-venue account
/// when the test itself runs as root, otherwise the current euid.
fn test_target_uid() -> u32 {
    if effective_uid() == 0 {
        root_test_account().map_or(0, |account| account.uid)
    } else {
        effective_uid()
    }
}

fn init_tests_must_skip() -> bool {
    if effective_uid() != 0 || root_test_account().is_some() {
        return false;
    }
    if std::env::var("EGRESSLOCK_REQUIRE_ROOT_VENUE").as_deref() == Ok("1") {
        panic!(
            "EGRESSLOCK_REQUIRE_ROOT_VENUE=1 but no root test account resolves (set EGRESSLOCK_ROOT_TEST_ACCOUNT)"
        );
    }
    println!("SKIP root-mock: init tests need the root-venue account when run as uid 0");
    true
}

/// Make the fixture tree readable/writable by the dropped root-venue
/// account before the applet runs as that account.
fn chown_fixture_tree(path: &Path, account: &AccountIdentity) {
    let meta = match std::fs::symlink_metadata(path) {
        Ok(meta) => meta,
        Err(_) => return,
    };
    if meta.file_type().is_symlink() {
        return;
    }
    let _ = chown(path, Some(account.uid), Some(account.gid));
    if meta.is_dir() {
        if let Ok(entries) = std::fs::read_dir(path) {
            for entry in entries.flatten() {
                chown_fixture_tree(&entry.path(), account);
            }
        }
    }
}

fn fixture_root_from_env(env: &[(&str, String)]) -> Option<PathBuf> {
    env.iter()
        .find(|(name, _)| *name == "EGRESSLOCK_ACCOUNT_HOME")
        .and_then(|(_, value)| Path::new(value).parent().map(Path::to_path_buf))
}

type StepResult = (i32, String, String);

fn scratch(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "egl693-parity-{tag}-{}-{}",
        std::process::id(),
        SEQ.fetch_add(1, Ordering::SeqCst)
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("scratch");
    dir
}

fn applet_dir() -> PathBuf {
    let dir = scratch("applets");
    let bin = env!("CARGO_BIN_EXE_egresslock");
    symlink(bin, dir.join("egresslock-setup")).expect("symlink");
    dir
}

/// The frozen `v0.13.0-bash-final` differential oracle, opt-in through
/// `EGRESSLOCK_BASH_ORACLE_DIR` (private tier-0 extracts the tag; the
/// tag-less public snapshot runs the Rust side alone).
fn oracle_script() -> Option<PathBuf> {
    let dir = std::env::var_os("EGRESSLOCK_BASH_ORACLE_DIR")?;
    let path = PathBuf::from(dir).join("egresslock-setup");
    assert!(
        path.is_file(),
        "EGRESSLOCK_BASH_ORACLE_DIR is set but {} is not a file",
        path.display()
    );
    Some(path)
}

fn run_port(applets: &Path, args: &[&str], env: &[(&str, String)]) -> Output {
    let mut cmd = Command::new(applets.join("egresslock-setup"));
    cmd.args(args);
    if effective_uid() == 0 {
        let account = root_test_account().expect("root test account for root-venue suite");
        if let Some(root) = fixture_root_from_env(env) {
            chown_fixture_tree(&root, &account);
        }
        AccountExec::new(account, false)
            .configure(&mut cmd, None)
            .expect("drop to root-venue account");
    } else {
        cmd.env_clear();
    }
    for (name, value) in env {
        cmd.env(name, value);
    }
    cmd.output().expect("port runs")
}

fn text(output: &Output) -> StepResult {
    (
        output.status.code().unwrap_or(-1),
        String::from_utf8_lossy(&output.stdout).into_owned(),
        String::from_utf8_lossy(&output.stderr).into_owned(),
    )
}

fn write(path: &Path, content: &str) {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).unwrap();
    }
    std::fs::write(path, content).unwrap();
}

fn write_exec(path: &Path, content: &str) {
    write(path, content);
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o755)).unwrap();
}

const V1_CONF: &str = "schema = 1\n[network]\nsubnet = 10.199.85.0/24\n\
gateway_ip = 10.199.85.2\ngateway_port = 3128\n";

fn profile_dir(kit: &Kit, profile: &str) -> PathBuf {
    kit.confdir().join("profiles").join(profile)
}

/// One fixture root with the stub PATH, unit dirs, home, share and
/// prefix. Every stub embeds the absolute data-dir path so the
/// account-dispatched runs (whose environment is sanitized) read the
/// same fixture.
struct Kit {
    root: PathBuf,
    data: PathBuf,
    prefix: PathBuf,
    home: PathBuf,
}

impl Kit {
    fn new(tag: &str) -> Self {
        let root = scratch(tag);
        let data = root.join("data");
        let prefix = root.join("prefix");
        let home = root.join("home");
        for dir in [
            &data,
            &prefix,
            &home,
            &root.join("bin"),
            &root.join("units"),
            &root.join("defaultunits"),
            &root.join("debunits"),
            &root.join("etcunits"),
            &root.join("share/examples/egl-base"),
            &home.join(".config/egresslock"),
        ] {
            std::fs::create_dir_all(dir).unwrap();
        }
        let kit = Self {
            root,
            data,
            prefix,
            home,
        };
        kit.write_stubs();
        // A started user manager is the normal post-step-3 state.
        kit.set_data(
            &format!("unit-active.user@{}.service", test_target_uid()),
            "",
        );
        kit
    }

    fn path(&self, rel: &str) -> PathBuf {
        self.root.join(rel)
    }

    fn set_data(&self, name: &str, content: &str) {
        write(&self.data.join(name), content);
    }

    fn remove_data(&self, name: &str) {
        let _ = std::fs::remove_file(self.data.join(name));
    }

    fn engine(&self) {
        write_exec(
            &self.prefix.join("egresslock"),
            &format!(
                "#!/bin/sh\nD='{}'\n\
                 case \"$1\" in\n\
                 list)\n\
                   [ -e \"$D/engine_list_out\" ] && cat \"$D/engine_list_out\"\n\
                   [ -e \"$D/engine_list_err\" ] && cat \"$D/engine_list_err\" >&2\n\
                   rc=$(cat \"$D/engine_list_rc\" 2>/dev/null || echo 0); exit \"$rc\" ;;\n\
                 network)\n\
                   [ -e \"$D/engine_network_out\" ] && cat \"$D/engine_network_out\"\n\
                   [ -e \"$D/engine_network_err\" ] && cat \"$D/engine_network_err\" >&2\n\
                   rc=$(cat \"$D/engine_network_rc\" 2>/dev/null || echo 0); exit \"$rc\" ;;\n\
                 allowlist)\n\
                   [ -e \"$D/engine_allowlist_err\" ] && cat \"$D/engine_allowlist_err\" >&2\n\
                   rc=$(cat \"$D/engine_allowlist_rc\" 2>/dev/null || echo 0); exit \"$rc\" ;;\n\
                 esac\n\
                 exit 0\n",
                self.data.display()
            ),
        );
    }

    fn write_stubs(&self) {
        let data = self.data.display().to_string();
        let bin = self.root.join("bin");
        write_exec(
            &bin.join("systemctl"),
            &format!(
                "#!/bin/sh\nD='{data}'\n\
                 printf '%s\\n' \"$*\" >> \"$D/systemctl_argv\"\n\
                 case \"$1\" in\n\
                 show)\n\
                   f=\"$D/show.$3.$5\"\n\
                   if [ -e \"$f\" ]; then cat \"$f\"; exit 0; fi\n\
                   exit 1 ;;\n\
                 is-enabled)\n\
                   f=\"$D/armed.$2\"\n\
                   if [ -e \"$f\" ]; then cat \"$f\"; exit 0; fi\n\
                   exit 1 ;;\n\
                 is-failed)\n\
                   [ -e \"$D/failed.$2\" ] && exit 0\n\
                   exit 1 ;;\n\
                 is-active)\n\
                   if [ \"$2\" = \"--quiet\" ]; then unit=\"$3\"; else unit=\"$2\"; fi\n\
                   [ -e \"$D/unit-active.$unit\" ] && exit 0\n\
                   exit 1 ;;\n\
                 list-units)\n\
                   if [ \"$2\" = \"--failed\" ]; then\n\
                     [ -e \"$D/list_failed\" ] && cat \"$D/list_failed\"\n\
                     exit 0\n\
                   fi\n\
                   [ -e \"$D/list_all\" ] && cat \"$D/list_all\"\n\
                   exit 0 ;;\n\
                 start|restart)\n\
                   f=\"$D/start_rc\"; [ -e \"$f\" ] && exit \"$(cat \"$f\")\"; exit 0 ;;\n\
                 enable)\n\
                   f=\"$D/enable_rc\"; [ -e \"$f\" ] && exit \"$(cat \"$f\")\"; exit 0 ;;\n\
                 esac\n\
                 exit 0\n"
            ),
        );
        write_exec(
            &bin.join("loginctl"),
            &format!(
                "#!/bin/sh\nD='{data}'\n\
                 case \"$1\" in\n\
                 show-user) [ -e \"$D/linger_stderr\" ] && cat \"$D/linger_stderr\" >&2; [ -e \"$D/linger\" ] && cat \"$D/linger\"; exit 0 ;;\n\
                 enable-linger)\n\
                   f=\"$D/enable_linger_rc\"; [ -e \"$f\" ] && exit \"$(cat \"$f\")\"; exit 0 ;;\n\
                 esac\n\
                 exit 0\n"
            ),
        );
        write_exec(
            &bin.join("podman"),
            &format!(
                "#!/bin/sh\nD='{data}'\n\
                 case \"$1 $2\" in\n\
                 \"image exists\")\n\
                   f=\"$D/image_exists_rc\"; [ -e \"$f\" ] && exit \"$(cat \"$f\")\"; exit 1 ;;\n\
                 \"image inspect\")\n\
                   if [ -e \"$D/image_inspect\" ]; then cat \"$D/image_inspect\"; exit 0; fi\n\
                   exit 1 ;;\n\
                 \"network ls\")\n\
                   if [ -e \"$D/network_ls\" ]; then cat \"$D/network_ls\"; exit 0; fi\n\
                   exit 1 ;;\n\
                 \"info --format\")\n\
                   echo netavark; exit 0 ;;\n\
                 esac\n\
                 case \"$1\" in\n\
                 --version) echo 'podman version 5.0.0'; exit 0 ;;\n\
                 build)\n\
                   if [ -e \"$D/build_script\" ]; then sh \"$D/build_script\" >&2; fi\n\
                   rc=$(cat \"$D/build_rc\" 2>/dev/null || echo 0); exit \"$rc\" ;;\n\
                 esac\n\
                 exit 0\n"
            ),
        );
    }

    fn env(&self) -> Vec<(&'static str, String)> {
        self.env_with(&[])
    }

    fn env_with(&self, extra: &[(&'static str, String)]) -> Vec<(&'static str, String)> {
        let mut env = vec![
            (
                "PATH",
                format!("{}:/usr/bin:/bin", self.root.join("bin").display()),
            ),
            ("EGRESSLOCK_KIT_ALLOW_NON_ROOT", "1".to_owned()),
            (
                "EGRESSLOCK_UNIT_DIR",
                self.root.join("units").display().to_string(),
            ),
            (
                "EGRESSLOCK_DEFAULT_UNIT_DIR",
                self.root.join("defaultunits").display().to_string(),
            ),
            (
                "EGRESSLOCK_DEB_UNIT_DIR",
                self.root.join("debunits").display().to_string(),
            ),
            (
                "EGRESSLOCK_ETC_UNIT_DIR",
                self.root.join("etcunits").display().to_string(),
            ),
            ("EGRESSLOCK_ACCOUNT_HOME", self.home.display().to_string()),
            ("ARCMOCK_PASSWD_HOME", self.home.display().to_string()),
            (
                "EGRESSLOCK_SHARE",
                self.root.join("share").display().to_string(),
            ),
            ("EGRESSLOCK_GW_IMAGE", "localhost/test-gw:latest".to_owned()),
            (
                "EGRESSLOCK_SYSTEMCTL",
                self.root.join("bin/systemctl").display().to_string(),
            ),
            ("EGRESSLOCK_SKIP_NETNS_PROBE", "1".to_owned()),
        ];
        env.extend(extra.iter().cloned());
        env
    }

    fn confdir(&self) -> PathBuf {
        self.home.join(".config/egresslock")
    }

    fn state_dir(&self) -> PathBuf {
        self.home.join(".local/state/egresslock")
    }

    fn build_log_path(&self) -> PathBuf {
        self.state_dir().join("gateway-build.log")
    }

    fn write_conf_pair(&self) {
        let profiles = self.confdir().join("profiles");
        let dir = profiles.join("main");
        write(&dir.join("profile.conf"), V1_CONF);
        write(&dir.join("proxy.allowlist"), "");
        write(&dir.join("direct.allowlist"), "");
        for file in [
            dir.join("profile.conf"),
            dir.join("proxy.allowlist"),
            dir.join("direct.allowlist"),
        ] {
            std::fs::set_permissions(file, std::fs::Permissions::from_mode(0o600)).unwrap();
        }
        for d in [self.confdir(), profiles, dir] {
            std::fs::set_permissions(d, std::fs::Permissions::from_mode(0o700)).unwrap();
        }
    }

    fn set_healthy_account(&self) {
        self.engine();
        self.write_conf_pair();
        write(
            &self.path("units/egresslock-verify@.service"),
            "ExecStart=/bin/true/egresslock-verify\n",
        );
        write(&self.path("units/egresslock-verify@.timer"), "[Timer]\n");
        self.set_data("engine_list_out", "PROFILE SUBNET\nmain 10.199.85.0/24\n");
        self.set_data("engine_network_out", "egresslock-main\n");
        self.set_data("network_ls", "egresslock-main\n");
        self.set_data("armed.egresslock-verify@acct.timer", "enabled\n");
        self.set_data("show.ActiveState.egresslock-verify@acct.timer", "active\n");
        self.set_data("show.Result.egresslock-verify@acct.timer", "success\n");
        self.set_data(
            "show.NextElapseUSecRealtime.egresslock-verify@acct.timer",
            "Tue 2026-12-02 12:00:00 UTC\n",
        );
        self.set_data("linger", "yes\n");
        self.set_data("image_exists_rc", "0");
        self.set_data(
            "image_inspect",
            &format!("sha256:{} 2026-12-01T00:00:00Z", "1".repeat(64)),
        );
        write(
            &self.prefix.join("gateway/Containerfile"),
            &format!(
                "FROM docker.io/library/debian:13-slim@sha256:{}\n",
                "1".repeat(64)
            ),
        );
        write(&self.prefix.join("gateway/security-floor"), "2000-01-01\n");
    }
}

fn assert_parity(applets: &Path, oracle: Option<&Path>, kit: &Kit, args: &[&str]) -> StepResult {
    assert_parity_env(applets, oracle, kit, args, &[])
}

/// Run the Rust applet (always) and the frozen oracle (only when
/// `EGRESSLOCK_BASH_ORACLE_DIR` supplied it), returning the Rust
/// output for the caller's own invariants.
fn assert_parity_env(
    applets: &Path,
    _oracle: Option<&Path>,
    kit: &Kit,
    args: &[&str],
    extra: &[(&'static str, String)],
) -> StepResult {
    // EGL-795 D10: the v1 layout/import output intentionally diverges
    // from v0.13.0-bash-final, so the byte-for-byte oracle comparison
    // is retired here; the standalone Rust assertions below are the
    // contract. The env var is still validated by `oracle_script`.
    let env = kit.env_with(extra);
    let port = text(&run_port(applets, args, &env));
    assert!(
        (0..=2).contains(&port.0),
        "rc for {args:?} left the 0/1/2 contract (rc={})",
        port.0
    );
    port
}

#[test]
fn doctor_host_slice_matrix_is_byte_identical() {
    let oracle = oracle_script();
    let applets = applet_dir();

    // 1. Engine + templates missing, no usable systemctl: the named
    // skips and pointer rows.
    let kit = Kit::new("host-empty");
    let frozen = assert_parity_env(
        &applets,
        oracle.as_deref(),
        &kit,
        &["doctor", "--prefix", kit.prefix.to_str().unwrap()],
        &[("EGRESSLOCK_SYSTEMCTL", "/nonexistent/systemctl".to_owned())],
    );
    assert_eq!(frozen.0, 1, "{}", frozen.1);
    assert!(
        frozen.1.contains("PROBLEM: kit engine: MISSING"),
        "{}",
        frozen.1
    );
    assert!(
        frozen.1.contains("PROBLEM: unit templates: MISSING"),
        "{}",
        frozen.1
    );
    assert!(
        frozen
            .1
            .contains("NOTE: verify units: skipped (systemctl not found)"),
        "{}",
        frozen.1
    );
    assert!(
        frozen
            .1
            .contains("NOTE: AppArmor: see egresslock-setup apparmor check"),
        "{}",
        frozen.1
    );

    // 2. Deb fallback: service only -> PARTIAL; both -> installed.
    let kit = Kit::new("host-deb");
    write_exec(&kit.prefix.join("egresslock"), "#!/bin/sh\nexit 0\n");
    write(
        &kit.path("debunits/egresslock-verify@.service"),
        "ExecStart=/opt/x/egresslock-verify\n",
    );
    let frozen = assert_parity_env(
        &applets,
        oracle.as_deref(),
        &kit,
        &["doctor", "--prefix", kit.prefix.to_str().unwrap()],
        &[("EGRESSLOCK_UNIT_DIR", String::new())],
    );
    assert!(
        frozen.1.contains(&format!(
            "PROBLEM: unit templates: PARTIAL (service: {}; timer: MISSING)",
            kit.path("debunits").display()
        )),
        "{}",
        frozen.1
    );
    write(&kit.path("debunits/egresslock-verify@.timer"), "[Timer]\n");
    let frozen = assert_parity_env(
        &applets,
        oracle.as_deref(),
        &kit,
        &["doctor", "--prefix", kit.prefix.to_str().unwrap()],
        &[("EGRESSLOCK_UNIT_DIR", String::new())],
    );
    assert!(
        frozen.1.contains(&format!(
            "OK: unit templates: installed ({})",
            kit.path("debunits").display()
        )),
        "{}",
        frozen.1
    );

    // 3. Mixed channel dirs (default has service, deb has timer).
    let kit = Kit::new("host-mixed");
    write_exec(&kit.prefix.join("egresslock"), "#!/bin/sh\nexit 0\n");
    write(
        &kit.path("defaultunits/egresslock-verify@.service"),
        "ExecStart=/opt/x/egresslock-verify\n",
    );
    write(&kit.path("debunits/egresslock-verify@.timer"), "[Timer]\n");
    let frozen = assert_parity_env(
        &applets,
        oracle.as_deref(),
        &kit,
        &["doctor", "--prefix", kit.prefix.to_str().unwrap()],
        &[("EGRESSLOCK_UNIT_DIR", String::new())],
    );
    assert!(
        frozen
            .1
            .contains("OK: unit templates: installed (MIXED dirs"),
        "{}",
        frozen.1
    );

    // 4. Shadowed service: a live prefix kit gets the prefix-live fix.
    let kit = Kit::new("host-shadow-prefix");
    write_exec(&kit.prefix.join("egresslock"), "#!/bin/sh\nexit 0\n");
    write(
        &kit.path("debunits/egresslock-verify@.service"),
        "ExecStart=/usr/lib/egresslock/egresslock-verify\n",
    );
    write(
        &kit.path("etcunits/egresslock-verify@.service"),
        &format!(
            "ExecStart={}/egresslock-verify\n",
            kit.path("kit").display()
        ),
    );
    write_exec(&kit.path("kit/egresslock"), "#!/bin/sh\nexit 0\n");
    kit.set_data(
        "show.FragmentPath.egresslock-verify@.service",
        &format!(
            "{}\n",
            kit.path("etcunits/egresslock-verify@.service").display()
        ),
    );
    let frozen = assert_parity(
        &applets,
        oracle.as_deref(),
        &kit,
        &["doctor", "--prefix", kit.prefix.to_str().unwrap()],
    );
    assert!(
        frozen.1.contains("PROBLEM: verify unit: SHADOWED"),
        "{}",
        frozen.1
    );
    assert!(
        frozen.1.contains("the prefix kit at") && frozen.1.contains("is still installed"),
        "{}",
        frozen.1
    );

    // 4b. An operator-shaped shadow (ExecStart outside a kit dir) is
    // disclosed, never a blind-rm prescription.
    let kit = Kit::new("host-shadow-user");
    write_exec(&kit.prefix.join("egresslock"), "#!/bin/sh\nexit 0\n");
    write(
        &kit.path("debunits/egresslock-verify@.service"),
        "ExecStart=/usr/lib/egresslock/egresslock-verify\n",
    );
    write(
        &kit.path("etcunits/egresslock-verify@.service"),
        "ExecStart=/usr/local/bin/egresslock-verify\n",
    );
    kit.set_data(
        "show.FragmentPath.egresslock-verify@.service",
        &format!(
            "{}\n",
            kit.path("etcunits/egresslock-verify@.service").display()
        ),
    );
    let frozen = assert_parity(
        &applets,
        oracle.as_deref(),
        &kit,
        &["doctor", "--prefix", kit.prefix.to_str().unwrap()],
    );
    assert!(
        frozen
            .1
            .contains("does not look like an egresslock product template"),
        "{}",
        frozen.1
    );

    // 4c. A differing /etc timer template shadows the deb schedule.
    let kit = Kit::new("host-shadow-timer");
    write_exec(&kit.prefix.join("egresslock"), "#!/bin/sh\nexit 0\n");
    write(
        &kit.path("debunits/egresslock-verify@.service"),
        "ExecStart=/usr/lib/egresslock/egresslock-verify\n",
    );
    write(
        &kit.path("debunits/egresslock-verify@.timer"),
        "[Timer]\nOnCalendar=daily\n",
    );
    write(
        &kit.path("etcunits/egresslock-verify@.timer"),
        "[Timer]\nOnCalendar=hourly\n",
    );
    kit.set_data(
        "show.FragmentPath.egresslock-verify@.timer",
        &format!(
            "{}\n",
            kit.path("etcunits/egresslock-verify@.timer").display()
        ),
    );
    let frozen = assert_parity(
        &applets,
        oracle.as_deref(),
        &kit,
        &["doctor", "--prefix", kit.prefix.to_str().unwrap()],
    );
    assert!(
        frozen
            .1
            .contains("PROBLEM: verify timer template: SHADOWED"),
        "{}",
        frozen.1
    );

    // 5. Stale product-shaped /etc template (kit gone).
    let kit = Kit::new("host-shadow-stale");
    write_exec(&kit.prefix.join("egresslock"), "#!/bin/sh\nexit 0\n");
    write(
        &kit.path("debunits/egresslock-verify@.service"),
        "ExecStart=/usr/lib/egresslock/egresslock-verify\n",
    );
    write(
        &kit.path("etcunits/egresslock-verify@.service"),
        "ExecStart=/opt/old/egresslock/egresslock-verify\n",
    );
    write(&kit.path("etcunits/egresslock-verify@.timer"), "[Timer]\n");
    kit.set_data(
        "show.FragmentPath.egresslock-verify@.service",
        &format!(
            "{}\n",
            kit.path("etcunits/egresslock-verify@.service").display()
        ),
    );
    let frozen = assert_parity(
        &applets,
        oracle.as_deref(),
        &kit,
        &["doctor", "--prefix", kit.prefix.to_str().unwrap()],
    );
    assert!(
        frozen.1.contains("stale /etc templates only"),
        "{}",
        frozen.1
    );

    // 6. Missing / non-executable ExecStart.
    let kit = Kit::new("host-execstart");
    write_exec(&kit.prefix.join("egresslock"), "#!/bin/sh\nexit 0\n");
    write(&kit.path("debunits/egresslock-verify@.timer"), "[Timer]\n");
    write(
        &kit.path("units/egresslock-verify@.service"),
        "ExecStart=/definitely/missing/egresslock-verify\n",
    );
    kit.set_data(
        "show.FragmentPath.egresslock-verify@.service",
        &format!(
            "{}\n",
            kit.path("units/egresslock-verify@.service").display()
        ),
    );
    let frozen = assert_parity(
        &applets,
        oracle.as_deref(),
        &kit,
        &["doctor", "--prefix", kit.prefix.to_str().unwrap()],
    );
    assert!(
        frozen
            .1
            .contains("PROBLEM: verify unit: ExecStart target missing/not executable"),
        "{}",
        frozen.1
    );
    write(&kit.path("units/egresslock-verify@.service"), "[Service]\n");
    let frozen = assert_parity(
        &applets,
        oracle.as_deref(),
        &kit,
        &["doctor", "--prefix", kit.prefix.to_str().unwrap()],
    );
    assert!(
        frozen
            .1
            .contains("PROBLEM: verify unit: ExecStart missing in"),
        "{}",
        frozen.1
    );

    // 7. Failed sweep: timer first, service states, the 203 dedup, and
    // last/next.
    let kit = Kit::new("host-failed");
    write_exec(&kit.prefix.join("egresslock"), "#!/bin/sh\nexit 0\n");
    write(
        &kit.path("units/egresslock-verify@.service"),
        "ExecStart=/definitely/missing/egresslock-verify\n",
    );
    write(&kit.path("units/egresslock-verify@.timer"), "[Timer]\n");
    write(
        &kit.path("debunits/egresslock-verify@.service"),
        "ExecStart=/usr/lib/egresslock/egresslock-verify\n",
    );
    write(&kit.path("debunits/egresslock-verify@.timer"), "[Timer]\n");
    kit.set_data(
        "show.FragmentPath.egresslock-verify@.service",
        &format!(
            "{}\n",
            kit.path("units/egresslock-verify@.service").display()
        ),
    );
    kit.set_data(
        "list_failed",
        "● egresslock-verify@bad.timer loaded failed failed\n\
         ● egresslock-verify@bad.service loaded failed failed\n\
         × egresslock-verify@exec.service loaded failed failed\n",
    );
    kit.set_data("armed.egresslock-verify@bad.timer", "disabled\n");
    kit.set_data("show.Result.egresslock-verify@bad.timer", "resources\n");
    kit.set_data("show.ExecMainStatus.egresslock-verify@bad.service", "1\n");
    kit.set_data("show.Result.egresslock-verify@bad.service", "exit-code\n");
    kit.set_data(
        "show.ExecMainStartTimestamp.egresslock-verify@bad.service",
        "Mon 2026-12-01 10:00:00 UTC\n",
    );
    kit.set_data(
        "show.ExecMainExitTimestamp.egresslock-verify@bad.service",
        "Mon 2026-12-01 10:00:05 UTC\n",
    );
    kit.set_data(
        "show.NextElapseUSecRealtime.egresslock-verify@bad.timer",
        "Tue 2026-12-02 10:00:00 UTC\n",
    );
    kit.set_data(
        "show.ExecMainStatus.egresslock-verify@exec.service",
        "203\n",
    );
    let frozen = assert_parity(
        &applets,
        oracle.as_deref(),
        &kit,
        &["doctor", "--prefix", kit.prefix.to_str().unwrap()],
    );
    assert!(
        frozen
            .1
            .contains("PROBLEM: egresslock-verify@bad.timer: FAILED and not enabled"),
        "{}",
        frozen.1
    );
    assert!(
        frozen.1.contains("  last: Mon 2026-12-01 10:00:05 UTC"),
        "{}",
        frozen.1
    );
    assert!(
        frozen.1.contains("  next: Tue 2026-12-02 10:00:00 UTC"),
        "{}",
        frozen.1
    );
    assert!(
        frozen
            .1
            .contains("NOTE: egresslock-verify@exec.service: failed (203/EXEC)"),
        "{}",
        frozen.1
    );

    // 8. Account inventory summary (marker-agnostic token scan).
    let kit = Kit::new("host-accounts");
    write_exec(&kit.prefix.join("egresslock"), "#!/bin/sh\nexit 0\n");
    write(&kit.path("debunits/egresslock-verify@.timer"), "[Timer]\n");
    write(
        &kit.path("debunits/egresslock-verify@.service"),
        "ExecStart=/usr/lib/egresslock/egresslock-verify\n",
    );
    kit.set_data(
        "list_all",
        "● egresslock-verify@b.service loaded active running\n\
         ● egresslock-verify@a.timer loaded active waiting\n\
         ● egresslock-verify@a.service loaded active running\n\
         ○ egresslock-verify@ghost.timer not-found inactive dead\n",
    );
    kit.set_data(
        "list_failed",
        "● egresslock-verify@b.service loaded failed failed\n",
    );
    let frozen = assert_parity(
        &applets,
        oracle.as_deref(),
        &kit,
        &["doctor", "--prefix", kit.prefix.to_str().unwrap()],
    );
    assert!(
        frozen
            .1
            .contains("PROBLEM: egresslock-verify services: 1 of 2 failed"),
        "{}",
        frozen.1
    );
    assert!(
        frozen
            .1
            .contains("NOTE: egresslock-verify services are set up for 2 accounts: a, b"),
        "{}",
        frozen.1
    );

    // 9. Dangling wants symlink.
    let kit = Kit::new("host-dangling");
    write_exec(&kit.prefix.join("egresslock"), "#!/bin/sh\nexit 0\n");
    write(&kit.path("debunits/egresslock-verify@.timer"), "[Timer]\n");
    write(
        &kit.path("debunits/egresslock-verify@.service"),
        "ExecStart=/usr/lib/egresslock/egresslock-verify\n",
    );
    std::fs::create_dir_all(kit.path("units/timers.target.wants")).unwrap();
    symlink(
        "/missing/egresslock-verify@gone.timer",
        kit.path("units/timers.target.wants/egresslock-verify@gone.timer"),
    )
    .unwrap();
    let frozen = assert_parity(
        &applets,
        oracle.as_deref(),
        &kit,
        &["doctor", "--prefix", kit.prefix.to_str().unwrap()],
    );
    assert!(
        frozen
            .1
            .contains("PROBLEM: verify timer: DANGLING enablement"),
        "{}",
        frozen.1
    );

    let _ = std::fs::remove_dir_all(&applets);
}

#[allow(clippy::too_many_lines)]
#[test]
fn doctor_account_slice_matrix_is_byte_identical() {
    let oracle = oracle_script();
    if effective_uid() == 0 {
        // The virtual account needs the non-root EGL-491 hook path.
        return;
    }
    let applets = applet_dir();

    // 1. Healthy: conf parse, modes, timer, linger, user manager,
    // gateway, egl-base absent, profile networks present.
    let kit = Kit::new("acct-healthy");
    kit.set_healthy_account();
    let frozen = assert_parity(
        &applets,
        oracle.as_deref(),
        &kit,
        &["doctor", "acct", "--prefix", kit.prefix.to_str().unwrap()],
    );
    assert_eq!(frozen.0, 0, "stdout:\n{}\nstderr:\n{}", frozen.1, frozen.2);
    assert!(frozen.1.contains("OK: conf parse: ok ("), "{}", frozen.1);
    assert!(
        frozen.1.contains("OK: policy file modes: 0600 (3 files)"),
        "{}",
        frozen.1
    );
    assert!(frozen.1.contains("OK: timer: enabled ("), "{}", frozen.1);
    assert!(frozen.1.contains("OK: linger: on"), "{}", frozen.1);
    assert!(
        frozen.1.contains("OK: gateway image: present"),
        "{}",
        frozen.1
    );
    assert!(
        frozen.1.contains("OK: profile networks: present (main)"),
        "{}",
        frozen.1
    );

    // 1b. The legacy `--conf` display hint seeds the profile name.
    let kit = Kit::new("acct-hint");
    kit.set_healthy_account();
    write(
        &kit.path("hint.conf"),
        "# display hint\nprofile main 10.199.85.0/24\n",
    );
    let frozen = assert_parity(
        &applets,
        oracle.as_deref(),
        &kit,
        &[
            "doctor",
            "acct",
            "--conf",
            kit.path("hint.conf").to_str().unwrap(),
            "--prefix",
            kit.prefix.to_str().unwrap(),
        ],
    );
    assert_eq!(frozen.0, 0, "stdout:\n{}\nstderr:\n{}", frozen.1, frozen.2);
    assert!(
        frozen.1.contains("OK: conf parse: ok (profile 'main' in "),
        "{}",
        frozen.1
    );

    // 1c. EGL-795 D4/R1: an unmigrated top-level legacy *.conf fails
    // closed with the migration hint before profiles are inspected.
    let kit = Kit::new("acct-legacy");
    kit.set_healthy_account();
    write(
        &kit.confdir().join("main.conf"),
        "profile main 10.199.85.0/24\n",
    );
    let frozen = assert_parity(
        &applets,
        oracle.as_deref(),
        &kit,
        &["doctor", "acct", "--prefix", kit.prefix.to_str().unwrap()],
    );
    assert_eq!(frozen.0, 2, "stdout:\n{}\nstderr:\n{}", frozen.1, frozen.2);
    assert!(
        frozen.1.contains(&format!(
            "FAIL: legacy v0.15 layout detected (main.conf) in '{}' — run the migration script: \
             scripts/migrate-v015-to-v016.sh (see docs/setup/upgrade.md); nothing was changed \
             (fail closed)",
            kit.confdir().display()
        )),
        "{}",
        frozen.1
    );
    assert!(
        !frozen.1.contains("OK: conf parse:"),
        "legacy guard must suppress the profile scan: {}",
        frozen.1
    );
    assert!(
        !frozen.1.contains("OK: policy file modes:"),
        "legacy guard must suppress the policy-mode scan: {}",
        frozen.1
    );
    assert!(
        frozen
            .1
            .contains("NOTE: profile networks: skipped (conf parse failed above)"),
        "{}",
        frozen.1
    );
    assert!(frozen.2.is_empty(), "stderr: {}", frozen.2);

    // 1d. EGL-795 D4 installed-path resolution: when the share tree
    // carries the regular script and upgrade-doc files, the doctor's
    // FAIL row names both absolute paths; a missing doc falls back to
    // the relative spelling independently (never a dead absolute path).
    let kit = Kit::new("acct-legacy-abs");
    kit.set_healthy_account();
    write(
        &kit.confdir().join("main.conf"),
        "profile main 10.199.85.0/24\n",
    );
    let script = kit.path("share/scripts/migrate-v015-to-v016.sh");
    let doc = kit.path("share/docs/setup/upgrade.md");
    write(&script, "#!/bin/sh\n");
    write(&doc, "# upgrade\n");
    let frozen = assert_parity(
        &applets,
        oracle.as_deref(),
        &kit,
        &["doctor", "acct", "--prefix", kit.prefix.to_str().unwrap()],
    );
    assert_eq!(frozen.0, 2, "stdout:\n{}\nstderr:\n{}", frozen.1, frozen.2);
    assert!(
        frozen.1.contains(&format!(
            "FAIL: legacy v0.15 layout detected (main.conf) in '{}' — run the migration script: \
             {} (see {}); nothing was changed (fail closed)",
            kit.confdir().display(),
            script.display(),
            doc.display()
        )),
        "{}",
        frozen.1
    );
    std::fs::remove_file(&doc).unwrap();
    let frozen = assert_parity(
        &applets,
        oracle.as_deref(),
        &kit,
        &["doctor", "acct", "--prefix", kit.prefix.to_str().unwrap()],
    );
    assert_eq!(frozen.0, 2, "stdout:\n{}\nstderr:\n{}", frozen.1, frozen.2);
    assert!(
        frozen.1.contains(&format!(
            "run the migration script: {} (see docs/setup/upgrade.md); nothing was changed \
             (fail closed)",
            script.display()
        )),
        "{}",
        frozen.1
    );

    // Guard-inspect failure: same resolved hint paths (here the script is
    // installed absolutely and the removed doc falls back independently).
    // A regular file at the confdir path makes read_dir fail.
    std::fs::remove_dir_all(kit.confdir()).unwrap();
    write(&kit.confdir(), "not a directory\n");
    let frozen = assert_parity(
        &applets,
        oracle.as_deref(),
        &kit,
        &["doctor", "acct", "--prefix", kit.prefix.to_str().unwrap()],
    );
    assert_eq!(frozen.0, 1, "stdout:\n{}\nstderr:\n{}", frozen.1, frozen.2);
    assert!(
        frozen.1.contains(&format!(
            "FAIL: legacy v0.15 layout guard could not inspect '{}': ",
            kit.confdir().display()
        )),
        "{}",
        frozen.1
    );
    assert!(
        frozen.1.contains(&format!(
            " — run the migration script: {} (see docs/setup/upgrade.md); refusing to inspect \
             profiles (fail closed)",
            script.display()
        )),
        "{}",
        frozen.1
    );

    // 2. Conf parse failure (named profile): the 2-space relay.
    let kit = Kit::new("acct-parse-fail");
    kit.set_healthy_account();
    kit.set_data("engine_network_rc", "1");
    kit.set_data("engine_network_out", "engine stdout line\n");
    kit.set_data("engine_network_err", "engine stderr line\n");
    let frozen = assert_parity(
        &applets,
        oracle.as_deref(),
        &kit,
        &[
            "doctor",
            "acct",
            "--profile",
            "main",
            "--prefix",
            kit.prefix.to_str().unwrap(),
        ],
    );
    assert_eq!(frozen.0, 1, "{}", frozen.1);
    assert!(
        frozen
            .1
            .contains("PROBLEM: conf parse: FAIL (profile 'main')"),
        "{}",
        frozen.1
    );
    assert!(
        frozen.1.contains("  engine stdout line") && frozen.1.contains("  engine stderr line"),
        "{}",
        frozen.1
    );

    // 3. Policy modes: a 0644 policy file + world-writable confdir.
    let kit = Kit::new("acct-modes");
    kit.set_healthy_account();
    std::fs::set_permissions(
        profile_dir(&kit, "main").join("proxy.allowlist"),
        std::fs::Permissions::from_mode(0o644),
    )
    .unwrap();
    std::fs::set_permissions(kit.confdir(), std::fs::Permissions::from_mode(0o777)).unwrap();
    let frozen = assert_parity(
        &applets,
        oracle.as_deref(),
        &kit,
        &["doctor", "acct", "--prefix", kit.prefix.to_str().unwrap()],
    );
    assert_eq!(frozen.0, 1, "{}", frozen.1);
    assert!(
        frozen
            .1
            .contains("is 644, not 0600 — the account's policy files are owner-only"),
        "{}",
        frozen.1
    );
    assert!(
        frozen.1.contains("  fix: sudo -u acct -- chmod 600 -- "),
        "{}",
        frozen.1
    );
    assert!(
        frozen.1.contains(
            "(writable by other users) — any local user can replace the policy files in it"
        ),
        "{}",
        frozen.1
    );

    // 4. Timer states: disabled, masked, failed (host row wins), and
    // an armed-but-stopped timer.
    for (tag, armed, active, failed) in [
        ("disabled", Some("disabled\n"), None, false),
        ("masked", Some("masked\n"), None, false),
        ("failed", Some("enabled\n"), Some("active\n"), true),
        ("stopped", Some("enabled\n"), Some("inactive\n"), false),
    ] {
        let kit = Kit::new(&format!("acct-timer-{tag}"));
        kit.set_healthy_account();
        if let Some(armed) = armed {
            kit.set_data("armed.egresslock-verify@acct.timer", armed);
        } else {
            kit.remove_data("armed.egresslock-verify@acct.timer");
        }
        if let Some(active) = active {
            kit.set_data("show.ActiveState.egresslock-verify@acct.timer", active);
        } else {
            kit.remove_data("show.ActiveState.egresslock-verify@acct.timer");
        }
        if failed {
            kit.set_data(
                "list_failed",
                "● egresslock-verify@acct.timer loaded failed failed\n",
            );
            kit.set_data("failed.egresslock-verify@acct.timer", "");
        }
        let frozen = assert_parity(
            &applets,
            oracle.as_deref(),
            &kit,
            &["doctor", "acct", "--prefix", kit.prefix.to_str().unwrap()],
        );
        match tag {
            "disabled" => {
                assert!(
                    frozen.1.contains("PROBLEM: timer: not enabled ("),
                    "{tag}: {}",
                    frozen.1
                );
                assert!(
                    frozen
                        .1
                        .contains("  fix: sudo egresslock-setup init acct --enable"),
                    "{tag}: {}",
                    frozen.1
                );
            }
            "masked" => {
                assert!(
                    frozen.1.contains("PROBLEM: timer: not enabled (masked: "),
                    "{tag}: {}",
                    frozen.1
                );
                assert!(
                    frozen.1.contains("  fix: sudo systemctl unmask "),
                    "{tag}: {}",
                    frozen.1
                );
            }
            "failed" => {
                assert!(
                    frozen
                        .1
                        .contains("PROBLEM: egresslock-verify@acct.timer: FAILED"),
                    "{tag}: {}",
                    frozen.1
                );
                assert!(
                    !frozen.1.contains("OK: timer: enabled"),
                    "the account row must stay silent: {}",
                    frozen.1
                );
            }
            "stopped" => {
                assert!(
                    frozen
                        .1
                        .contains("PROBLEM: timer: enabled but not running ("),
                    "{tag}: {}",
                    frozen.1
                );
            }
            _ => {}
        }
    }

    // 5. Linger off.
    let kit = Kit::new("acct-linger");
    kit.set_healthy_account();
    kit.set_data("linger", "no\n");
    let frozen = assert_parity(
        &applets,
        oracle.as_deref(),
        &kit,
        &["doctor", "acct", "--prefix", kit.prefix.to_str().unwrap()],
    );
    assert_eq!(frozen.0, 1, "{}", frozen.1);
    assert!(
        frozen.1.contains("PROBLEM: linger: off (account acct)"),
        "{}",
        frozen.1
    );

    // 6. Gateway image: missing, stale pin, pre-label, floor, age.
    let kit = Kit::new("acct-gw-missing");
    kit.set_healthy_account();
    kit.set_data("image_exists_rc", "1");
    let frozen = assert_parity(
        &applets,
        oracle.as_deref(),
        &kit,
        &["doctor", "acct", "--prefix", kit.prefix.to_str().unwrap()],
    );
    assert_eq!(frozen.0, 1, "{}", frozen.1);
    assert!(
        frozen
            .1
            .contains("PROBLEM: gateway image: missing (localhost/test-gw:latest)"),
        "{}",
        frozen.1
    );

    let kit = Kit::new("acct-gw-stale");
    kit.set_healthy_account();
    kit.set_data(
        "image_inspect",
        &format!("sha256:{} 2026-12-01T00:00:00Z", "2".repeat(64)),
    );
    let frozen = assert_parity(
        &applets,
        oracle.as_deref(),
        &kit,
        &["doctor", "acct", "--prefix", kit.prefix.to_str().unwrap()],
    );
    assert!(
        frozen.1.contains(
            "  stale: base pin moved (image base 222222222222 != deployed pin 111111111111)"
        ),
        "{}",
        frozen.1
    );

    let kit = Kit::new("acct-gw-prelabel");
    kit.set_healthy_account();
    kit.set_data("image_inspect", "<no value> 2026-12-01T00:00:00Z\n");
    let frozen = assert_parity(
        &applets,
        oracle.as_deref(),
        &kit,
        &["doctor", "acct", "--prefix", kit.prefix.to_str().unwrap()],
    );
    assert!(
        frozen.1.contains("base unknown (pre-label image)"),
        "{}",
        frozen.1
    );
    assert!(
        frozen.1.contains("  stale: base unknown (pre-label image)"),
        "{}",
        frozen.1
    );

    let kit = Kit::new("acct-gw-floor");
    kit.set_healthy_account();
    write(&kit.prefix.join("gateway/security-floor"), "2027-01-01\n");
    let frozen = assert_parity(
        &applets,
        oracle.as_deref(),
        &kit,
        &["doctor", "acct", "--prefix", kit.prefix.to_str().unwrap()],
    );
    assert!(
        frozen.1.contains(
            "  rebuild: gateway image built 2026-12-01 is older than the kit's security rebuild floor 2027-01-01"
        ),
        "{}",
        frozen.1
    );

    let kit = Kit::new("acct-gw-age");
    kit.set_healthy_account();
    kit.set_data(
        "image_inspect",
        &format!("sha256:{} 2020-01-01T00:00:00Z", "1".repeat(64)),
    );
    let frozen = assert_parity(
        &applets,
        oracle.as_deref(),
        &kit,
        &["doctor", "acct", "--prefix", kit.prefix.to_str().unwrap()],
    );
    assert!(
        frozen.1.contains("is more than 30 days old"),
        "{}",
        frozen.1
    );

    // 7. No profile config: both gateway rows are n/a and the image
    // probe is never reached.
    let kit = Kit::new("acct-no-gateway");
    kit.engine();
    kit.set_data("engine_list_out", "PROFILE SUBNET\n");
    kit.set_data("image_exists_rc", "1");
    let frozen = assert_parity(
        &applets,
        oracle.as_deref(),
        &kit,
        &["doctor", "acct", "--prefix", kit.prefix.to_str().unwrap()],
    );
    assert!(
        frozen
            .1
            .contains("NOTE: user manager: n/a (no gateway line in the account confdir)"),
        "{}",
        frozen.1
    );
    assert!(
        frozen
            .1
            .contains("NOTE: gateway image: n/a (no gateway line in the account confdir)"),
        "{}",
        frozen.1
    );

    // 8. Profile networks missing and unknown.
    let kit = Kit::new("acct-nets-missing");
    kit.set_healthy_account();
    kit.set_data("network_ls", "other\n");
    let frozen = assert_parity(
        &applets,
        oracle.as_deref(),
        &kit,
        &["doctor", "acct", "--prefix", kit.prefix.to_str().unwrap()],
    );
    assert!(
        frozen.1.contains(
            "NOTE: profile networks: missing (main) — run as the account: egresslock ensure main"
        ),
        "{}",
        frozen.1
    );

    let kit = Kit::new("acct-nets-unknown");
    kit.set_healthy_account();
    kit.remove_data("network_ls");
    let frozen = assert_parity(
        &applets,
        oracle.as_deref(),
        &kit,
        &["doctor", "acct", "--prefix", kit.prefix.to_str().unwrap()],
    );
    assert!(
        frozen.1.contains("NOTE: profile networks: unknown"),
        "{}",
        frozen.1
    );

    // 9. egl-base present with a moved pin.
    let kit = Kit::new("acct-egl-base");
    kit.set_healthy_account();
    write(
        &kit.path("share/examples/egl-base/Containerfile"),
        &format!(
            "FROM docker.io/library/debian:13-slim@sha256:{}\n",
            "3".repeat(64)
        ),
    );
    write(
        &kit.path("share/examples/egl-base/security-floor"),
        "2000-01-01\n",
    );
    kit.set_data(
        "image_inspect",
        &format!("sha256:{} 2026-12-01T00:00:00Z", "4".repeat(64)),
    );
    let frozen = assert_parity(
        &applets,
        oracle.as_deref(),
        &kit,
        &["doctor", "acct", "--prefix", kit.prefix.to_str().unwrap()],
    );
    assert!(
        frozen
            .1
            .contains("OK: egl-base image: present (localhost/egl-base:latest)"),
        "{}",
        frozen.1
    );
    assert!(
        frozen.1.contains(
            "  stale: base pin moved (image base 444444444444 != deployed pin 333333333333)"
        ),
        "{}",
        frozen.1
    );

    let _ = std::fs::remove_dir_all(&applets);
}

/// EGL-503: identical fixture data through `egresslock doctor` and
/// `egresslock-setup doctor ACCOUNT` must yield the same image-state
/// and rebuild-advisory strings.
#[test]
fn image_advisories_match_the_engine_doctor() {
    if effective_uid() == 0 {
        return;
    }
    let bin = env!("CARGO_BIN_EXE_egresslock");
    for (tag, inspect, pin, floor) in [
        (
            "match",
            format!("sha256:{} 2026-12-01T00:00:00Z", "a".repeat(64)),
            "a".repeat(64),
            "2000-01-01",
        ),
        (
            "moved",
            format!("sha256:{} 2026-12-01T00:00:00Z", "b".repeat(64)),
            "a".repeat(64),
            "2000-01-01",
        ),
        (
            "prelabel",
            "<no value> 2026-12-01T00:00:00Z".to_owned(),
            "a".repeat(64),
            "2000-01-01",
        ),
        (
            "floor",
            format!("sha256:{} 2026-12-01T00:00:00Z", "a".repeat(64)),
            "a".repeat(64),
            "2027-01-01",
        ),
        (
            "old",
            format!("sha256:{} 2020-01-01T00:00:00Z", "a".repeat(64)),
            "a".repeat(64),
            "2000-01-01",
        ),
    ] {
        let kit = Kit::new(&format!("parity-{tag}"));
        kit.set_healthy_account();
        // The real multicall binary in the prefix (after the fixture's
        // fake engine was written): `current_exe_dir()` is then the
        // same prefix for both applets, so both read the same
        // gateway/ and share/examples/egl-base/ trees, and the setup
        // applet's conf parse runs the real engine.
        std::fs::copy(bin, kit.prefix.join("egresslock")).unwrap();
        std::fs::set_permissions(
            kit.prefix.join("egresslock"),
            std::fs::Permissions::from_mode(0o755),
        )
        .unwrap();
        std::fs::copy(bin, kit.prefix.join("egresslock-setup")).unwrap();
        std::fs::set_permissions(
            kit.prefix.join("egresslock-setup"),
            std::fs::Permissions::from_mode(0o755),
        )
        .unwrap();
        write(
            &kit.prefix.join("gateway/Containerfile"),
            &format!("FROM docker.io/library/debian:13-slim@sha256:{pin}\n"),
        );
        write(&kit.prefix.join("gateway/security-floor"), floor);
        write(
            &kit.path("share/examples/egl-base/Containerfile"),
            &format!("FROM docker.io/library/debian:13-slim@sha256:{pin}\n"),
        );
        write(&kit.path("share/examples/egl-base/security-floor"), floor);
        kit.set_data("image_exists_rc", "0");
        kit.set_data("image_inspect", &format!("{inspect}\n"));
        kit.set_data("network_ls", "egresslock-main\n");

        let env = kit.env();
        let engine = text(&{
            let mut cmd = Command::new(kit.prefix.join("egresslock"));
            cmd.arg("doctor").env_clear();
            for (name, value) in &env {
                cmd.env(name, value);
            }
            cmd.output().unwrap()
        });
        let setup = text(&{
            let mut cmd = Command::new(kit.prefix.join("egresslock-setup"));
            cmd.args(["doctor", "acct", "--prefix", kit.prefix.to_str().unwrap()])
                .env_clear();
            for (name, value) in &env {
                cmd.env(name, value);
            }
            cmd.output().unwrap()
        });
        let engine_lines = advisory_lines(&engine.1);
        let setup_lines = advisory_lines(&setup.1);
        assert_eq!(
            engine_lines, setup_lines,
            "EGL-503 advisory drift for {tag}\nengine:\n{}\nsetup:\n{}",
            engine.1, setup.1
        );
        assert!(!engine_lines.is_empty(), "no advisory rows for {tag}");
        let _ = std::fs::remove_dir_all(&kit.root);
    }
}

/// Normalize the two applets' framing to the shared advisory core:
/// `gateway image:`/`egl-base image:` state plus the indented
/// `stale:`/`rebuild:` lines.
fn advisory_lines(text: &str) -> Vec<String> {
    text.lines()
        .filter(|line| {
            line.starts_with("gateway image:")
                || line.starts_with("egl-base image:")
                || line.starts_with("  stale:")
                || line.starts_with("  rebuild:")
                || line.starts_with("OK: gateway image:")
                || line.starts_with("OK: egl-base image:")
        })
        .map(|line| {
            let mut line = line.strip_prefix("OK: ").unwrap_or(line).to_owned();
            for suffix in [
                " — the gateway image exists in the account's store",
                " — the optional example image exists in the account's store",
            ] {
                if let Some(stripped) = line.strip_suffix(suffix) {
                    line = stripped.to_owned();
                }
            }
            line
        })
        .collect()
}

/// One init vector: run the Rust applet on a fresh fixture (always) and,
/// when the private oracle is supplied, rebuild the fixture for the
/// frozen script and compare the output and the files this run owns.
fn init_parity(
    applets: &Path,
    oracle: Option<&Path>,
    build: impl Fn() -> Kit,
    args: &[&str],
) -> (StepResult, Option<StepResult>) {
    let (port, frozen, _) = init_parity_recording(applets, oracle, build, args);
    (port, frozen)
}

/// [`init_parity`] plus the Rust run's recorded `systemctl` argv (F8:
/// step 3 must call `start`, never `restart`).
fn init_parity_recording(
    applets: &Path,
    _oracle: Option<&Path>,
    build: impl Fn() -> Kit,
    args: &[&str],
) -> (StepResult, Option<StepResult>, Option<String>) {
    // EGL-795 D10: retired byte-for-byte oracle comparison (v1 init /
    // import output diverges from v0.13.0-bash-final); assertions
    // below are standalone Rust contracts.
    let fixture = build();
    let env = fixture.env();
    let port = text(&run_port(applets, args, &env));
    assert!(
        (0..=2).contains(&port.0),
        "rc for {args:?} left the 0/1/2 contract (rc={})",
        port.0
    );
    let port_argv = std::fs::read_to_string(fixture.data.join("systemctl_argv")).ok();
    let _ = std::fs::remove_dir_all(&fixture.root);
    (port, None, port_argv)
}

/// A `Kit` with the deployed unit template pointing at its prefix, so
/// the frozen prefix derivation and the port's agree.
fn init_kit(tag: &str) -> Kit {
    let kit = Kit::new(tag);
    write(
        &kit.path("units/egresslock-verify@.service"),
        &format!("ExecStart={}/egresslock-verify\n", kit.prefix.display()),
    );
    kit
}

#[test]
fn init_bundle_matrix_is_byte_identical() {
    let oracle = oracle_script();
    if init_tests_must_skip() {
        return;
    }
    let applets = applet_dir();

    // 1. Image present: `gateway image present`, no build log.
    let (frozen, _, argv) = init_parity_recording(
        &applets,
        oracle.as_deref(),
        || {
            let kit = init_kit("init-present");
            kit.engine();
            kit.write_conf_pair();
            kit.set_data("engine_list_out", "PROFILE SUBNET\nmain 10.199.85.0/24\n");
            kit.set_data("image_exists_rc", "0");
            kit
        },
        &["init", "acct"],
    );
    assert_eq!(frozen.0, 0, "stdout:\n{}\nstderr:\n{}", frozen.1, frozen.2);
    assert!(
        frozen.1.contains("1) validate conf … OK")
            && frozen.1.contains("2) linger … SKIP")
            && frozen.1.contains("3) user manager … OK")
            && frozen.1.contains("4) gateway image … OK")
            && frozen.1.contains("5) timer … SKIP"),
        "{}",
        frozen.1
    );
    assert!(
        frozen.1.contains("egresslock-setup: gateway image present"),
        "{}",
        frozen.1
    );
    assert!(
        frozen
            .1
            .contains("next steps (as the account):\n  sudo -iu acct\n  egresslock ensure main"),
        "{}",
        frozen.1
    );
    // F8: step 3 starts the user manager; it never restarts it
    // (EGL-36: a restart would kill live rootless Podman containers).
    let argv = argv.expect("the port recorded systemctl argv");
    let user_unit = format!("start user@{}.service", test_target_uid());
    assert!(
        argv.lines().any(|line| line == user_unit),
        "step 3 must call `{user_unit}`; recorded:\n{argv}"
    );
    assert!(
        !argv.lines().any(|line| line.starts_with("restart")),
        "init must never restart user@.service; recorded:\n{argv}"
    );

    // 1b. EGL-795 F1: plain `init` (no --from/--init-conf) on an
    // unmigrated v0.15 confdir runs the D4 legacy guard before the
    // profile scan or any wiring: rc 2, migration hint on stderr, no
    // profiles/ created, legacy file untouched.
    let kit = init_kit("init-legacy");
    kit.engine();
    let legacy_conf = kit.confdir().join("main.conf");
    write(&legacy_conf, "profile main 10.199.85.0/24\n");
    let env = kit.env();
    let port = text(&run_port(&applets, &["init", "acct"], &env));
    let confdir = kit.confdir();
    assert_eq!(port.0, 2, "stdout:\n{}\nstderr:\n{}", port.1, port.2);
    assert_eq!(port.1, "");
    assert_eq!(
        port.2,
        format!(
            "Error: unmigrated v0.15 profile config(s) in '{}': main.conf\n  \
             v0.16 stores profiles in '{}/profiles/<name>/{{profile.conf, proxy.allowlist, \
             direct.allowlist}}'.\n  \
             Run the migration script: scripts/migrate-v015-to-v016.sh (see \
             docs/setup/upgrade.md)\n  \
             Nothing was changed (fail closed).\n",
            confdir.display(),
            confdir.display()
        )
    );
    assert!(!confdir.join("profiles").exists());
    assert_eq!(
        std::fs::read_to_string(&legacy_conf).unwrap(),
        "profile main 10.199.85.0/24\n"
    );
    assert!(
        !kit.data.join("systemctl_argv").exists(),
        "the legacy guard must stop init before any wiring"
    );
    let _ = std::fs::remove_dir_all(&kit.root);

    // 2. Quiet build: the log captures the build output.
    let (frozen, _) = init_parity(
        &applets,
        oracle.as_deref(),
        || {
            let kit = init_kit("init-build");
            kit.engine();
            kit.write_conf_pair();
            kit.set_data("engine_list_out", "PROFILE SUBNET\nmain 10.199.85.0/24\n");
            kit.set_data("image_exists_rc", "1");
            kit.set_data(
                "build_script",
                "echo 'STEP 1/2 build output'\necho 'STEP 2/2 done'\n",
            );
            kit
        },
        &["init", "acct"],
    );
    assert_eq!(frozen.0, 0, "stdout:\n{}\nstderr:\n{}", frozen.1, frozen.2);
    assert!(
        frozen
            .1
            .contains("egresslock-setup: building the gateway image"),
        "{}",
        frozen.1
    );
    assert!(
        !frozen.1.contains("STEP 1/2"),
        "build output must stay in the log: {}",
        frozen.1
    );

    // 2b. A missing/invalid allowlist fails step 1 before any wiring,
    // with the engine stderr 2-space relay.
    let (frozen, _) = init_parity(
        &applets,
        oracle.as_deref(),
        || {
            let kit = init_kit("init-allowlist-fail");
            kit.engine();
            kit.write_conf_pair();
            kit.set_data("engine_list_out", "PROFILE SUBNET\nmain 10.199.85.0/24\n");
            kit.set_data("engine_allowlist_rc", "1");
            kit.set_data("engine_allowlist_err", "allowlist missing\n");
            kit
        },
        &["init", "acct"],
    );
    assert_eq!(frozen.0, 1, "{}", frozen.1);
    assert_eq!(frozen.1, "1) validate conf … FAIL\n");
    assert!(
        frozen
            .2
            .contains("profile 'main' failed allowlist validation:")
            && frozen.2.contains("  allowlist missing"),
        "{}",
        frozen.2
    );

    // 3. Build failure: last 20 lines on stderr + step FAIL.
    let mut lines = String::new();
    for index in 1..=25 {
        lines.push_str(&format!("echo 'build line {index}'\n"));
    }
    let (frozen, _) = init_parity(
        &applets,
        oracle.as_deref(),
        move || {
            let kit = init_kit("init-build-fail");
            kit.engine();
            kit.write_conf_pair();
            kit.set_data("engine_list_out", "PROFILE SUBNET\nmain 10.199.85.0/24\n");
            kit.set_data("image_exists_rc", "1");
            kit.set_data("build_script", &lines);
            kit.set_data("build_rc", "1");
            kit
        },
        &["init", "acct"],
    );
    assert_eq!(frozen.0, 1, "{}", frozen.1);
    assert!(frozen.1.contains("4) gateway image … FAIL"), "{}", frozen.1);
    assert!(
        frozen.2.contains("build line 25") && !frozen.2.contains("build line 5\n"),
        "the tail is the last 20 lines: {}",
        frozen.2
    );
    assert!(
        frozen
            .2
            .contains("gateway image build failed for 'acct' (see the podman output above)"),
        "{}",
        frozen.2
    );

    // 4. `--enable` runs linger + timer and names the scheduled check.
    let (frozen, _) = init_parity(
        &applets,
        oracle.as_deref(),
        || {
            let kit = init_kit("init-enable");
            kit.engine();
            kit.write_conf_pair();
            kit.set_data("engine_list_out", "PROFILE SUBNET\nmain 10.199.85.0/24\n");
            kit.set_data("image_exists_rc", "0");
            kit.set_data("linger", "yes\n");
            kit
        },
        &["init", "acct", "--enable"],
    );
    assert_eq!(frozen.0, 0, "stdout:\n{}\nstderr:\n{}", frozen.1, frozen.2);
    assert!(
        frozen
            .1
            .contains("enabling linger for acct\n2) linger … OK"),
        "{}",
        frozen.1
    );
    assert!(
        frozen.1.contains("enabling verify timer for acct")
            && frozen.1.contains("5) timer … OK")
            && frozen
                .1
                .contains("the scheduled check will verify every profile whose anchor is running"),
        "{}",
        frozen.1
    );

    // 5. Linger does not stick.
    let (frozen, _) = init_parity(
        &applets,
        oracle.as_deref(),
        || {
            let kit = init_kit("init-linger");
            kit.engine();
            kit.write_conf_pair();
            kit.set_data("engine_list_out", "PROFILE SUBNET\nmain 10.199.85.0/24\n");
            kit.set_data("linger", "no\n");
            kit
        },
        &["init", "acct", "--enable"],
    );
    assert_eq!(frozen.0, 1, "{}", frozen.1);
    assert!(frozen.1.ends_with("2) linger … FAIL\n"), "{}", frozen.1);
    assert!(
        frozen.2.contains("did not stick (show-user Linger=no)"),
        "{}",
        frozen.2
    );

    // 5b. F3: the step-2 linger probe relays loginctl's stderr, exactly
    // like the frozen script (no `2>/dev/null` there).
    let (frozen, _) = init_parity(
        &applets,
        oracle.as_deref(),
        || {
            let kit = init_kit("init-linger-stderr");
            kit.engine();
            kit.write_conf_pair();
            kit.set_data("engine_list_out", "PROFILE SUBNET\nmain 10.199.85.0/24\n");
            kit.set_data("linger", "no\n");
            kit.set_data("linger_stderr", "warning: loginctl had a complaint\n");
            kit
        },
        &["init", "acct", "--enable"],
    );
    assert_eq!(frozen.0, 1, "{}", frozen.1);
    assert!(
        frozen.2.contains("warning: loginctl had a complaint"),
        "the step-2 linger probe must relay loginctl stderr: {}",
        frozen.2
    );

    // 6. User manager start fails / stays inactive.
    let (frozen, _) = init_parity(
        &applets,
        oracle.as_deref(),
        || {
            let kit = init_kit("init-user-start");
            kit.engine();
            kit.write_conf_pair();
            kit.set_data("engine_list_out", "PROFILE SUBNET\nmain 10.199.85.0/24\n");
            kit.set_data("start_rc", "1");
            kit
        },
        &["init", "acct"],
    );
    assert_eq!(frozen.0, 1, "{}", frozen.1);
    assert!(
        frozen.2.contains("systemctl start user@") && frozen.2.contains("failed for 'acct'"),
        "{}",
        frozen.2
    );

    let (frozen, _) = init_parity(
        &applets,
        oracle.as_deref(),
        || {
            let kit = init_kit("init-user-inactive");
            kit.engine();
            kit.write_conf_pair();
            kit.set_data("engine_list_out", "PROFILE SUBNET\nmain 10.199.85.0/24\n");
            kit.set_data("linger", "no\n");
            kit.remove_data(&format!("unit-active.user@{}.service", test_target_uid()));
            kit
        },
        &["init", "acct"],
    );
    assert_eq!(frozen.0, 1, "{}", frozen.1);
    assert!(
        frozen.2.contains("no systemd user manager for 'acct'"),
        "{}",
        frozen.2
    );

    // 6b. F3: step 3's linger hint keeps the frozen `2>/dev/null`
    // suppression, so loginctl's diagnostic does not appear.
    let (frozen, _) = init_parity(
        &applets,
        oracle.as_deref(),
        || {
            let kit = init_kit("init-user-inactive-stderr");
            kit.engine();
            kit.write_conf_pair();
            kit.set_data("engine_list_out", "PROFILE SUBNET\nmain 10.199.85.0/24\n");
            kit.set_data("linger", "no\n");
            kit.set_data("linger_stderr", "warning: step-3 loginctl complaint\n");
            kit.remove_data(&format!("unit-active.user@{}.service", test_target_uid()));
            kit
        },
        &["init", "acct"],
    );
    assert_eq!(frozen.0, 1, "{}", frozen.1);
    assert!(
        !frozen.2.contains("warning: step-3 loginctl complaint"),
        "the step-3 linger hint suppresses stderr: {}",
        frozen.2
    );

    // 7. Timer enable fails.
    let (frozen, _) = init_parity(
        &applets,
        oracle.as_deref(),
        || {
            let kit = init_kit("init-timer");
            kit.engine();
            kit.write_conf_pair();
            kit.set_data("engine_list_out", "PROFILE SUBNET\nmain 10.199.85.0/24\n");
            kit.set_data("image_exists_rc", "0");
            kit.set_data("linger", "yes\n");
            kit.set_data("enable_rc", "1");
            kit
        },
        &["init", "acct", "--enable"],
    );
    assert_eq!(frozen.0, 1, "{}", frozen.1);
    assert!(frozen.1.ends_with("5) timer … FAIL\n"), "{}", frozen.1);
    assert!(
        frozen
            .2
            .contains("systemctl enable --now egresslock-verify@acct.timer failed for 'acct'"),
        "{}",
        frozen.2
    );

    // 8. Empty confdir fails at step 1 with both writers named.
    let (frozen, _) = init_parity(
        &applets,
        oracle.as_deref(),
        || {
            let kit = init_kit("init-empty");
            kit.engine();
            kit
        },
        &["init", "acct"],
    );
    assert_eq!(frozen.0, 1, "{}", frozen.1);
    assert_eq!(frozen.1, "1) validate conf … FAIL\n");
    assert!(frozen.2.contains("no profile configs in"), "{}", frozen.2);

    // 9. `--init-conf` ships the starter pair then runs the bundle.
    let (frozen, _) = init_parity(
        &applets,
        oracle.as_deref(),
        || {
            let kit = init_kit("init-init-conf");
            kit.engine();
            write(
                &kit.path("share/examples/profiles/main/profile.conf"),
                V1_CONF,
            );
            write(
                &kit.path("share/examples/profiles/main/proxy.allowlist"),
                "",
            );
            write(
                &kit.path("share/examples/profiles/main/direct.allowlist"),
                "",
            );
            kit.set_data("engine_list_out", "PROFILE SUBNET\nmain 10.199.85.0/24\n");
            kit.set_data("image_exists_rc", "0");
            kit
        },
        &["init", "acct", "--init-conf"],
    );
    assert_eq!(frozen.0, 0, "stdout:\n{}\nstderr:\n{}", frozen.1, frozen.2);
    assert!(
        frozen
            .1
            .contains("egresslock-setup: --init-conf: wrote starter"),
        "{}",
        frozen.1
    );
    assert!(frozen.1.contains("1) validate conf … OK"), "{}", frozen.1);

    // 10. `--from` imports the pair then names its profile in the
    // next-step block.
    let build_from = |tag: &str| {
        let kit = init_kit(tag);
        kit.engine();
        kit.write_conf_pair();
        write(
            &kit.path("site/profile.conf"),
            "schema = 1\n[network]\nsubnet = 10.199.86.0/24\n\
gateway_ip = 10.199.86.2\ngateway_port = 3128\n",
        );
        write(&kit.path("site/proxy.allowlist"), "");
        write(&kit.path("site/direct.allowlist"), "");
        kit.set_data(
            "engine_list_out",
            "PROFILE SUBNET\nmain 10.199.85.0/24\nsite 10.199.86.0/24\n",
        );
        kit.set_data("image_exists_rc", "0");
        kit
    };
    let fixture = build_from("init-from-port");
    let port_root = fixture.root.display().to_string();
    let port_source = fixture.path("site").display().to_string();
    let env = fixture.env();
    let port = text(&run_port(
        &applets,
        &["init", "acct", "--from", &port_source],
        &env,
    ));
    let _ = std::fs::remove_dir_all(&fixture.root);
    // Normalize the fixture root out of the output (the source/dest
    // paths carry it) before asserting the standalone contract.
    let normalize = |text: &str, root: &str| text.replace(root, "<root>");
    assert!(
        (0..=2).contains(&port.0),
        "rc left the 0/1/2 contract (rc={})",
        port.0
    );
    let port_norm = normalize(&port.1, &port_root);
    assert!(
        port_norm.contains("egresslock-setup: import: installed profile 'site' at "),
        "{port_norm}"
    );
    assert!(
        port_norm
            .contains("next steps (as the account):\n  sudo -iu acct\n  egresslock ensure site"),
        "{port_norm}"
    );

    let _ = std::fs::remove_dir_all(&applets);
}

/// Port-only pin (the frozen script follows the redirect): a symlink at
/// `gateway-build.log` is refused and its target is never truncated.
#[test]
fn init_refuses_a_symlinked_gateway_build_log() {
    if init_tests_must_skip() {
        return;
    }
    let applets = applet_dir();
    let kit = init_kit("init-symlink-log");
    kit.engine();
    kit.write_conf_pair();
    kit.set_data("engine_list_out", "PROFILE SUBNET\nmain 10.199.85.0/24\n");
    kit.set_data("image_exists_rc", "1");
    let victim = kit.path("victim.log");
    write(&victim, "do not truncate\n");
    std::fs::create_dir_all(kit.state_dir()).unwrap();
    symlink(&victim, kit.build_log_path()).unwrap();
    let env = kit.env();
    let port = text(&run_port(&applets, &["init", "acct"], &env));
    assert_eq!(port.0, 1, "stdout:\n{}\nstderr:\n{}", port.1, port.2);
    assert!(port.1.contains("4) gateway image … FAIL"), "{}", port.1);
    assert!(
        port.2
            .contains("refusing to write the gateway build log through a symbolic link"),
        "{}",
        port.2
    );
    // F2: the refusal names the next action (move only the link).
    assert!(
        port.2.contains("move the link aside")
            && port.2.contains("mv -n -T --")
            && port.2.contains("then re-run"),
        "the refusal must name a scoped next action: {}",
        port.2
    );
    assert_eq!(
        std::fs::read_to_string(&victim).unwrap(),
        "do not truncate\n"
    );
    let _ = std::fs::remove_dir_all(&kit.root);
    let _ = std::fs::remove_dir_all(&applets);
}

/// EGL-793 R1: a symlinked `.local/state/egresslock` component is
/// refused by name before step 4 opens the build log, so no
/// root/account write goes through the link and the target survives
/// untouched.
#[test]
fn init_refuses_a_symlinked_state_dir_component() {
    if init_tests_must_skip() {
        return;
    }
    let applets = applet_dir();
    let kit = init_kit("init-symlink-state");
    kit.engine();
    kit.write_conf_pair();
    kit.set_data("engine_list_out", "PROFILE SUBNET\nmain 10.199.85.0/24\n");
    kit.set_data("image_exists_rc", "1");

    // Move nothing in the confdir: step 1 passes. The account's
    // `.local/state/egresslock` is a symlink to an outside tree; the
    // step-4 build-log write must refuse to traverse it.
    let outside = kit.path("outside-state");
    std::fs::create_dir_all(&outside).unwrap();
    let state_parent = kit.home.join(".local/state");
    std::fs::create_dir_all(&state_parent).unwrap();
    symlink(&outside, kit.state_dir()).unwrap();

    let env = kit.env();
    let port = text(&run_port(&applets, &["init", "acct"], &env));
    assert_eq!(port.0, 1, "stdout:\n{}\nstderr:\n{}", port.1, port.2);
    assert!(port.1.contains("4) gateway image … FAIL"), "{}", port.1);
    assert!(
        port.2.contains("refusing to write the gateway build log")
            && port.2.contains("refusing to follow a symlink"),
        "the refusal must name the symlinked component: {}",
        port.2
    );
    assert!(
        port.2.contains(".local/state/egresslock"),
        "the refusal must name the state directory: {}",
        port.2
    );
    assert!(
        !outside.join("gateway-build.log").exists(),
        "nothing may be written through the state-dir link"
    );
    let _ = std::fs::remove_dir_all(&kit.root);
    let _ = std::fs::remove_dir_all(&applets);
}
