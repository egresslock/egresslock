//! Multi-state real-tool fixture corpus for the `systemctl` and
//! `podman` workload parsers behind the two doctor cards (EGL-712,
//! `TESTING.md` "Multi-state real-tool fixtures (EGL-709)").
//!
//! The fixtures are compiled in with `include_str!` (public-snapshot and
//! CWD independent) and replayed through a stub `systemctl`
//! (`EGRESSLOCK_SYSTEMCTL`) and a stub `podman` on `PATH`; the suite
//! asserts the cold/active/degraded rows each state produces. The corpus
//! is `provisional-synthetic` until the tracked VM-capture follow-up
//! replaces it with `captured-vm` transcripts.

use std::os::unix::fs::{symlink, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicU64, Ordering};

static SEQ: AtomicU64 = AtomicU64::new(0);

/// One `MANIFEST.txt` row (the seven closed columns).
struct Fixture {
    file: String,
    tool: String,
    state: String,
    provenance: String,
    tool_version: String,
    distro: String,
    captured_date: String,
}

fn manifest_rows(text: &str) -> Vec<Fixture> {
    text.lines()
        .filter(|line| !line.trim().is_empty() && !line.starts_with('#'))
        .map(|line| {
            let cols: Vec<&str> = line.split('\t').collect();
            assert_eq!(cols.len(), 7, "MANIFEST row must have 7 columns: {line:?}");
            Fixture {
                file: cols[0].to_owned(),
                tool: cols[1].to_owned(),
                state: cols[2].to_owned(),
                provenance: cols[3].to_owned(),
                tool_version: cols[4].to_owned(),
                distro: cols[5].to_owned(),
                captured_date: cols[6].to_owned(),
            }
        })
        .collect()
}

macro_rules! fixture {
    ($dir:literal, $path:literal) => {
        ($path, include_str!(concat!("fixtures/", $dir, "/", $path)))
    };
}

const SYSTEMCTL_FIXTURES: &[(&str, &str)] = &[
    fixture!(
        "systemctl",
        "cold/is-enabled.egresslock-verify@egltest.timer"
    ),
    fixture!(
        "systemctl",
        "cold/rc.is-enabled.egresslock-verify@egltest.timer"
    ),
    fixture!(
        "systemctl",
        "cold/is-failed.egresslock-verify@egltest.timer"
    ),
    fixture!(
        "systemctl",
        "cold/rc.is-failed.egresslock-verify@egltest.timer"
    ),
    fixture!(
        "systemctl",
        "cold/show.ActiveState.egresslock-verify@egltest.timer"
    ),
    fixture!(
        "systemctl",
        "cold/show.Result.egresslock-verify@egltest.timer"
    ),
    fixture!(
        "systemctl",
        "cold/show.NextElapseUSecRealtime.egresslock-verify@egltest.timer"
    ),
    fixture!("systemctl", "cold/list-units.failed.txt"),
    fixture!("systemctl", "cold/list-units.all.txt"),
    fixture!(
        "systemctl",
        "active/is-enabled.egresslock-verify@egltest.timer"
    ),
    fixture!(
        "systemctl",
        "active/rc.is-enabled.egresslock-verify@egltest.timer"
    ),
    fixture!(
        "systemctl",
        "active/is-failed.egresslock-verify@egltest.timer"
    ),
    fixture!(
        "systemctl",
        "active/rc.is-failed.egresslock-verify@egltest.timer"
    ),
    fixture!(
        "systemctl",
        "active/show.ActiveState.egresslock-verify@egltest.timer"
    ),
    fixture!(
        "systemctl",
        "active/show.Result.egresslock-verify@egltest.timer"
    ),
    fixture!(
        "systemctl",
        "active/show.NextElapseUSecRealtime.egresslock-verify@egltest.timer"
    ),
    fixture!("systemctl", "active/list-units.failed.txt"),
    fixture!("systemctl", "active/list-units.all.txt"),
    fixture!(
        "systemctl",
        "degraded/is-enabled.egresslock-verify@egltest.timer"
    ),
    fixture!(
        "systemctl",
        "degraded/rc.is-enabled.egresslock-verify@egltest.timer"
    ),
    fixture!(
        "systemctl",
        "degraded/show.ActiveState.egresslock-verify@egltest.timer"
    ),
    fixture!(
        "systemctl",
        "degraded/show.Result.egresslock-verify@egltest.timer"
    ),
    fixture!(
        "systemctl",
        "degraded/show.NextElapseUSecRealtime.egresslock-verify@egltest.timer"
    ),
    fixture!("systemctl", "degraded/list-units.failed.txt"),
    fixture!("systemctl", "degraded/list-units.all.txt"),
    fixture!(
        "systemctl",
        "degraded/is-failed.egresslock-verify@egltest.timer"
    ),
    fixture!(
        "systemctl",
        "degraded/rc.is-failed.egresslock-verify@egltest.timer"
    ),
];

const PODMAN_WORKLOAD_FIXTURES: &[(&str, &str)] = &[
    fixture!("podman_workload", "cold/ps.txt"),
    fixture!("podman_workload", "active/ps.txt"),
    fixture!("podman_workload", "active/inspect.workload1.txt"),
    fixture!("podman_workload", "active/inspect.workload2.txt"),
    fixture!("podman_workload", "active/exec.workload1.status.txt"),
    fixture!("podman_workload", "active/exec.workload2.status.txt"),
    fixture!("podman_workload", "degraded/ps.txt"),
    fixture!("podman_workload", "degraded/inspect.wl-host.txt"),
    fixture!("podman_workload", "degraded/exec.wl-host.status.txt"),
];

const SYSTEMCTL_MANIFEST: &str = include_str!("fixtures/systemctl/MANIFEST.txt");
const PODMAN_WORKLOAD_MANIFEST: &str = include_str!("fixtures/podman_workload/MANIFEST.txt");

/// True while the committed systemctl corpus is still the synthetic
/// seed (no VM capture has refreshed it). The degraded seed pins the
/// failed+masked row; a captured-vm refresh may only be masked.
fn systemctl_seed_corpus() -> bool {
    manifest_rows(SYSTEMCTL_MANIFEST)
        .iter()
        .all(|row| row.provenance == "provisional-synthetic")
}

fn assert_manifest(manifest: &str, fixtures: &[(&str, &str)], tool: &str) {
    let rows = manifest_rows(manifest);
    assert_eq!(
        rows.len(),
        fixtures.len(),
        "{tool} MANIFEST row count must equal the compiled fixture list"
    );
    for state in ["cold", "active", "degraded"] {
        assert!(
            rows.iter().any(|row| row.state == state),
            "{tool} MANIFEST omits the required {state} state"
        );
    }
    for row in &rows {
        assert_eq!(row.tool, tool, "wrong tool for {}", row.file);
        assert!(
            matches!(
                row.provenance.as_str(),
                "captured-vm" | "provisional-synthetic"
            ),
            "provenance outside the closed vocabulary for {}: {:?}",
            row.file,
            row.provenance
        );
        assert!(
            !row.tool_version.is_empty(),
            "missing tool_version for {}",
            row.file
        );
        assert!(!row.distro.is_empty(), "missing distro for {}", row.file);
        assert!(
            !row.captured_date.is_empty(),
            "missing captured_date for {}",
            row.file
        );
        assert!(
            fixtures.iter().any(|(path, _)| *path == row.file),
            "MANIFEST names a fixture that is not compiled in: {}",
            row.file
        );
    }
    for (path, _) in fixtures {
        assert!(
            rows.iter().any(|row| row.file == *path),
            "{tool} fixture {path} is silent in MANIFEST"
        );
    }
}

#[test]
fn manifests_cover_every_state_and_fixture_file() {
    assert_manifest(SYSTEMCTL_MANIFEST, SYSTEMCTL_FIXTURES, "systemctl");
    assert_manifest(PODMAN_WORKLOAD_MANIFEST, PODMAN_WORKLOAD_FIXTURES, "podman");
}

fn scratch(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "egl712-fixtures-{tag}-{}-{}",
        std::process::id(),
        SEQ.fetch_add(1, Ordering::SeqCst)
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("scratch");
    dir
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

/// Write the embedded `state/` fixtures into `dest` under their basenames
/// (the replay directory the stubs read).
fn materialize_state(fixtures: &[(&str, &str)], state: &str, dest: &Path) {
    std::fs::create_dir_all(dest).unwrap();
    let mut written = 0usize;
    for (path, content) in fixtures {
        if let Some(name) = path.strip_prefix(&format!("{state}/")) {
            write(&dest.join(name), content);
            written += 1;
        }
    }
    assert!(written > 0, "no fixtures for state {state}");
}

fn applet_setup_dir() -> PathBuf {
    let dir = scratch("applets");
    let bin = env!("CARGO_BIN_EXE_egresslock");
    symlink(bin, dir.join("egresslock-setup")).expect("symlink");
    dir
}

/// One scratch kit that satisfies the healthy host + account slices.
struct Kit {
    root: PathBuf,
    data: PathBuf,
    prefix: PathBuf,
    home: PathBuf,
    units: PathBuf,
}

impl Kit {
    fn new(tag: &str, systemctl_fixture_dir: &Path) -> Self {
        let root = scratch(tag);
        let data = root.join("data");
        let prefix = root.join("prefix");
        let home = root.join("home");
        let units = root.join("units");
        for dir in [
            &data,
            &prefix,
            &home.join(".config/egresslock"),
            &units,
            &root.join("defaultunits"),
            &root.join("debunits"),
            &root.join("etcunits"),
            &root.join("bin"),
            &root.join("share/examples/egl-base"),
        ] {
            std::fs::create_dir_all(dir).unwrap();
        }
        let kit = Self {
            root,
            data,
            prefix,
            home,
            units,
        };
        kit.write_engine_and_conf();
        kit.write_stubs(systemctl_fixture_dir);
        kit
    }

    fn write_engine_and_conf(&self) {
        write_exec(
            &self.prefix.join("egresslock"),
            "#!/bin/sh\n\
             case \"$1\" in\n\
             list) printf 'PROFILE SUBNET\\nmain 10.199.85.0/24\\n' ;;\n\
             *) exit 0 ;;\n\
             esac\n\
             exit 0\n",
        );
        write(
            &self.units.join("egresslock-verify@.service"),
            "ExecStart=/bin/true/egresslock-verify\n",
        );
        write(&self.units.join("egresslock-verify@.timer"), "[Timer]\n");
        let confdir = self.home.join(".config/egresslock");
        write(&confdir.join("main.conf"), "profile main 10.199.85.0/24\n");
        write(&confdir.join("main-allowlist"), "");
        for file in ["main.conf", "main-allowlist"] {
            std::fs::set_permissions(confdir.join(file), std::fs::Permissions::from_mode(0o600))
                .unwrap();
        }
        std::fs::set_permissions(&confdir, std::fs::Permissions::from_mode(0o700)).unwrap();
    }

    fn write_stubs(&self, systemctl_fixture_dir: &Path) {
        let data = self.data.display().to_string();
        let bin = self.root.join("bin");
        write_exec(
            &bin.join("systemctl"),
            &format!(
                "#!/bin/sh\nD='{data}'\nF='{}'\n\
                 case \"$1\" in\n\
                 show) f=\"$F/show.$3.$5\"; if [ -e \"$f\" ]; then cat \"$f\"; exit 0; fi; exit 1 ;;\n\
                 is-enabled) f=\"$F/is-enabled.$2\"; if [ -e \"$f\" ]; then cat \"$f\"; rc=0; [ -e \"$F/rc.is-enabled.$2\" ] && rc=$(cat \"$F/rc.is-enabled.$2\"); exit \"$rc\"; fi; exit 1 ;;\n\
                 is-failed) f=\"$F/is-failed.$2\"; if [ -e \"$f\" ]; then cat \"$f\"; rc=1; [ -e \"$F/rc.is-failed.$2\" ] && rc=$(cat \"$F/rc.is-failed.$2\"); exit \"$rc\"; fi; exit 1 ;;\n\
                 is-active) if [ \"$2\" = \"--quiet\" ]; then unit=\"$3\"; else unit=\"$2\"; fi; [ -e \"$D/unit-active.$unit\" ] && exit 0; exit 1 ;;\n\
                 list-units) if [ \"$2\" = \"--failed\" ]; then cat \"$F/list-units.failed.txt\"; exit 0; fi; cat \"$F/list-units.all.txt\"; exit 0 ;;\n\
                 esac\n\
                 exit 0\n",
                systemctl_fixture_dir.display()
            ),
        );
        write_exec(
            &bin.join("loginctl"),
            "#!/bin/sh\ncase \"$1\" in\nshow-user) printf 'yes\\n'; exit 0 ;;\nenable-linger) exit 0 ;;\nesac\nexit 0\n",
        );
        write_exec(
            &bin.join("podman"),
            "#!/bin/sh\ncase \"$1\" in\nnetwork) exit 0 ;;\nimage) exit 1 ;;\nesac\nexit 0\n",
        );
    }

    fn env(&self) -> Vec<(&'static str, String)> {
        vec![
            (
                "PATH",
                format!("{}:/usr/bin:/bin", self.root.join("bin").display()),
            ),
            ("EGRESSLOCK_KIT_ALLOW_NON_ROOT", "1".to_owned()),
            ("EGRESSLOCK_UNIT_DIR", self.units.display().to_string()),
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
        ]
    }
}

fn run_setup_doctor(kit: &Kit) -> Output {
    let applets = applet_setup_dir();
    let mut cmd = Command::new(applets.join("egresslock-setup"));
    cmd.args([
        "doctor",
        "egltest",
        "--prefix",
        kit.prefix.to_str().unwrap(),
    ])
    .env_clear();
    for (name, value) in kit.env() {
        cmd.env(name, value);
    }
    cmd.output().expect("setup doctor runs")
}

fn text(output: &Output) -> String {
    format!(
        "rc={}\n--- stdout ---\n{}\n--- stderr ---\n{}",
        output.status.code().unwrap_or(-1),
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    )
}

#[test]
fn systemctl_timer_rows_follow_the_fixture_state() {
    // cold: the fresh-install template is not loaded yet.
    let cold = Kit::new("systemctl-cold", &materialize("cold"));
    let out = run_setup_doctor(&cold);
    let rendered = text(&out);
    assert!(
        rendered
            .contains("PROBLEM: timer: not enabled (not-found: egresslock-verify@egltest.timer)"),
        "cold state must report the unloaded template: {rendered}"
    );
    assert!(
        !rendered.contains("OK: timer: enabled"),
        "cold state must not claim an armed timer: {rendered}"
    );

    // active: the unit+timer replay is enabled and running.
    let active = Kit::new("systemctl-active", &materialize("active"));
    let out = run_setup_doctor(&active);
    let rendered = text(&out);
    assert_eq!(
        out.status.code(),
        Some(0),
        "active kit must be healthy: {rendered}"
    );
    assert!(
        rendered.contains("OK: timer: enabled (egresslock-verify@egltest.timer)"),
        "active state must report the armed timer: {rendered}"
    );
    assert!(
        !rendered.contains("FAILED"),
        "active state must not report a failed timer: {rendered}"
    );

    // degraded: a masked/failed timer must be reported, not skipped.
    // The seed corpus pins the failed+masked row; a captured-vm refresh
    // can only guarantee the runtime-mask (a masked timer is not
    // necessarily failed), so it accepts either spelling.
    let degraded = Kit::new("systemctl-degraded", &materialize("degraded"));
    let out = run_setup_doctor(&degraded);
    let rendered = text(&out);
    assert_eq!(
        out.status.code(),
        Some(1),
        "degraded state must fail closed: {rendered}"
    );
    if systemctl_seed_corpus() {
        assert!(
            rendered.contains(
                "PROBLEM: egresslock-verify@egltest.timer: FAILED and masked — systemd will not start it until it is unmasked"
            ),
            "degraded seed state must report the masked, failed timer: {rendered}"
        );
    } else {
        assert!(
            rendered.contains("egresslock-verify@egltest.timer") && rendered.contains("masked"),
            "degraded state must report the masked timer: {rendered}"
        );
    }
    assert!(
        rendered.contains("  fix: sudo systemctl unmask "),
        "degraded state must name the unmask remedy: {rendered}"
    );
}

/// Materialize one embedded state directory into a fresh scratch dir.
fn materialize(state: &str) -> PathBuf {
    let dir = scratch(&format!("state-{state}"));
    materialize_state(SYSTEMCTL_FIXTURES, state, &dir);
    dir
}

fn materialize_workload(state: &str) -> PathBuf {
    let dir = scratch(&format!("workload-{state}"));
    materialize_state(PODMAN_WORKLOAD_FIXTURES, state, &dir);
    dir
}

/// One workload-doctor kit: a stub `podman` replaying the state files.
struct WorkloadKit {
    root: PathBuf,
    home: PathBuf,
}

impl WorkloadKit {
    fn new(tag: &str, state_dir: &Path) -> Self {
        let root = scratch(tag);
        let home = root.join("home");
        for dir in [&root.join("bin"), &home] {
            std::fs::create_dir_all(dir).unwrap();
        }
        write(&root.join("userns"), "1\n");
        write_exec(
            &root.join("bin/podman"),
            &format!(
                "#!/bin/sh\nD='{}'\n\
                 case \"$1\" in\n\
                 --version) printf 'podman version 5.4.2\\n'; exit 0 ;;\n\
                 info) printf 'netavark\\n'; exit 0 ;;\n\
                 ps) cat \"$D/ps.txt\"; exit 0 ;;\n\
                 inspect) f=\"$D/inspect.$2.txt\"; if [ -e \"$f\" ]; then cat \"$f\"; exit 0; fi; exit 1 ;;\n\
                 exec) f=\"$D/exec.$2.status.txt\"; if [ -e \"$f\" ]; then cat \"$f\"; exit 0; fi; exit 1 ;;\n\
                 network) exit 0 ;;\n\
                 image) exit 1 ;;\n\
                 esac\n\
                 exit 0\n",
                state_dir.display()
            ),
        );
        Self { root, home }
    }

    fn env(&self) -> Vec<(&'static str, String)> {
        vec![
            (
                "PATH",
                format!("{}:/usr/bin:/bin", self.root.join("bin").display()),
            ),
            ("EGRESSLOCK_KIT_ALLOW_NON_ROOT", "1".to_owned()),
            (
                "EGRESSLOCK_USERNS_SYSCTL",
                self.root.join("userns").display().to_string(),
            ),
            ("EGRESSLOCK_SKIP_NETNS_PROBE", "1".to_owned()),
            ("HOME", self.home.display().to_string()),
        ]
    }
}

fn run_doctor(kit: &WorkloadKit) -> Output {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_egresslock"));
    cmd.args(["doctor", "--workloads"]).env_clear();
    for (name, value) in kit.env() {
        cmd.env(name, value);
    }
    cmd.output().expect("doctor runs")
}

#[test]
fn workload_rows_follow_the_fixture_state() {
    // cold: no running containers means no workload advisory row.
    let cold = WorkloadKit::new("workload-cold", &materialize_workload("cold"));
    let out = run_doctor(&cold);
    let rendered = text(&out);
    assert!(
        rendered.contains("podman: podman version 5.4.2"),
        "the cold replay must reach the podman stub: {rendered}"
    );
    assert!(
        !rendered.contains("workloads: UNKNOWN"),
        "cold state must read an empty ps listing, not fail: {rendered}"
    );
    assert!(
        !rendered.contains("running workload(s)"),
        "cold state must not invent workloads: {rendered}"
    );

    // active: both dual-homed workload inspect records parse into rows.
    let active = WorkloadKit::new("workload-active", &materialize_workload("active"));
    let out = run_doctor(&active);
    let rendered = text(&out);
    assert!(
        rendered.contains("workloads: 2 running workload(s)"),
        "active state must count both workloads: {rendered}"
    );
    assert!(
        rendered.contains("  workload1: dual-homed (2 networks)"),
        "active workload1 must parse both networks: {rendered}"
    );
    assert!(
        rendered.contains("  workload2: dual-homed (2 networks)"),
        "active workload2 must parse both networks: {rendered}"
    );

    // degraded: a host-network workload is named as network-mode drift.
    let degraded = WorkloadKit::new("workload-degraded", &materialize_workload("degraded"));
    let out = run_doctor(&degraded);
    let rendered = text(&out);
    assert!(
        rendered.contains("  wl-host: network mode host"),
        "degraded host-network workload must be reported: {rendered}"
    );
}
