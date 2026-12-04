//! Standalone + oracle-optional parity for the `egresslock-setup` port
//! (EGL-692 / EGL-704 D1).
//!
//! Every vector always runs the Rust multicall applet and asserts its
//! contract; when `EGRESSLOCK_BASH_ORACLE_DIR` points at an extracted
//! `v0.13.0-bash-final` tree (private tier-0 does this), the frozen
//! `./egresslock-setup` is run with the SAME environment (and, for the
//! AppArmor vectors, an identically rebuilt fixture root) and the two
//! outputs are compared byte-for-byte. The AppArmor vectors also compare
//! the resulting file tree (every profile, local include, backup and
//! mode) so the pure-Rust editor is pinned as a true inverse, not just
//! as matching output.

use std::collections::BTreeMap;
use std::os::unix::fs::{symlink, MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicU64, Ordering};

/// One verb's (rc, stdout, stderr).
type StepResult = (i32, String, String);
/// Every file under the fixture root: relative path -> (mode, bytes).
type Tree = BTreeMap<String, (u32, String)>;

/// The marked compatibility patch's start line (mirrors
/// `setup::apparmor::PATCH_BEGIN`, which is not public to integration
/// tests).
const PATCH_BEGIN: &str = "# begin egresslock-setup --apparmor compatibility patch";

static SEQ: AtomicU64 = AtomicU64::new(0);

fn scratch(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "egl692-parity-{tag}-{}-{}",
        std::process::id(),
        SEQ.fetch_add(1, Ordering::SeqCst)
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("scratch");
    dir
}

/// The multicall symlink farm (the `tests/multicall.rs` convention).
fn applet_dir() -> PathBuf {
    let dir = scratch("applets");
    let bin = env!("CARGO_BIN_EXE_egresslock");
    symlink(bin, dir.join("egresslock-setup")).expect("symlink");
    dir
}

/// The frozen `v0.13.0-bash-final` differential oracle. It is opt-in:
/// private tier-0 extracts the tag into `EGRESSLOCK_BASH_ORACLE_DIR`
/// (the tag-less public snapshot has no Bash scripts), so `cargo test`
/// stays standalone by default and still runs the live A/B comparison
/// in the private tree.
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

fn run_bash(script: &Path, args: &[&str], env: &[(&str, String)]) -> Output {
    let mut cmd = Command::new("bash");
    cmd.arg(script).args(args).env_clear();
    for (name, value) in env {
        cmd.env(name, value);
    }
    cmd.output().expect("frozen setup runs")
}

fn run_port(applets: &Path, args: &[&str], env: &[(&str, String)]) -> Output {
    let mut cmd = Command::new(applets.join("egresslock-setup"));
    cmd.args(args).env_clear();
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

/// Compare one vector. `env` values are formatted with `{root}` for the
/// fixture vectors so the two runs see the identical absolute paths.
/// The Rust applet always runs and its rc is asserted to be one of the
/// applet contract's three codes; the frozen script is run and compared
/// byte-for-byte only when `EGRESSLOCK_BASH_ORACLE_DIR` supplies it.
fn assert_rust_and_optional_oracle_parity(
    applets: &Path,
    oracle: Option<&Path>,
    args: &[&str],
    env: &[(&str, String)],
    context: &str,
) -> StepResult {
    let port = text(&run_port(applets, args, env));
    assert!(
        (0..=2).contains(&port.0),
        "rc for {context}: {args:?} left the 0/1/2 contract (rc={})",
        port.0
    );
    if let Some(script) = oracle {
        let frozen = text(&run_bash(script, args, env));
        assert_eq!(port.0, frozen.0, "rc for {context}: {args:?}");
        assert_eq!(port.1, frozen.1, "stdout for {context}: {args:?}");
        assert_eq!(port.2, frozen.2, "stderr for {context}: {args:?}");
    }
    port
}

/// Base PATH for the tool subprocesses (`id`, `sed`, `grep`, ...).
fn base_env() -> Vec<(&'static str, String)> {
    vec![("PATH", "/usr/bin:/bin".to_owned())]
}

#[test]
fn the_whole_help_and_usage_surface_is_byte_identical() {
    let oracle = oracle_script();
    let applets = applet_dir();
    // Deliberately absent: `--version`. Frozen `egresslock-setup` had no
    // `--version` arm, but Chunk 1.2a (EGL-666) gave every multicall
    // applet one; the Rust applet answers it (rc 0), so it is the one
    // intentional surface difference from the frozen script.
    let vectors: &[&[&str]] = &[
        &[],
        &["-h"],
        &["--help"],
        &["help"],
        &["help", "init"],
        &["help", "import"],
        &["help", "doctor"],
        &["help", "build-gateway"],
        &["help", "apparmor"],
        &["help", "env"],
        &["help", "env", "test"],
        &["help", "wat"],
        &["help", "init", "extra"],
        &["help", "env", "extra"],
        &["help", "env", "test", "extra"],
        &["init", "--help"],
        &["import", "-h"],
        &["doctor", "--help"],
        &["build-gateway", "--help"],
        &["apparmor", "--help"],
        &["apparmor", "add", "--help"],
        &["apparmor", "remove", "-h"],
        &["apparmor", "check", "--help"],
        &["apparmor"],
        &["apparmor", "wat"],
        &["wat"],
        &["--wat"],
        &["--enable-timer"],
        &["--disable-timer"],
        &["init", "--from"],
        &["--account"],
        &["--conf"],
        &["--from"],
        &["--allowlist"],
        &["--profile"],
        &["--prefix"],
    ];
    for args in vectors {
        assert_rust_and_optional_oracle_parity(
            &applets,
            oracle.as_deref(),
            args,
            &base_env(),
            "help/usage",
        );
    }
    let _ = std::fs::remove_dir_all(&applets);
}

#[test]
fn the_conflict_matrix_and_root_gates_are_byte_identical() {
    let oracle = oracle_script();
    let applets = applet_dir();
    let vectors: &[&[&str]] = &[
        // verb x legacy mode flag, in SETUP_VERBS order.
        &["init", "acct", "--doctor"],
        &["import", "acct", "--from", "x", "--apparmor-add"],
        &["doctor", "--build-gateway"],
        &["build-gateway", "--apparmor-check"],
        &["apparmor", "add", "--apparmor-remove"],
        &["apparmor", "add", "--doctor"],
        // --profile presence gates (EGL-333-F4).
        &["init", "acct", "--profile", ""],
        &["build-gateway", "--profile", "p"],
        &["apparmor", "add", "--profile", "p"],
        // mutual exclusions and build-gateway bundle flags.
        &["--apparmor-add", "--apparmor-remove"],
        &["--doctor", "--apparmor-check"],
        &["--build-gateway", "--account", "acct"],
        &["--build-gateway", "--enable"],
        &["--build-gateway", "--init-conf"],
        &["--build-gateway", "--conf", ""],
        &["--build-gateway", "--from", "x"],
        &["--build-gateway", "--allowlist", "a"],
        &["--build-gateway", "--apparmor-add"],
        &["--build-gateway", "--doctor"],
        &["--force"],
        &["--doctor", "--force"],
        &["import", "acct", "--force", "--conf", "c"],
        // import vs init surface.
        &["import", "acct", "--conf", "c"],
        &["import", "acct", "--profile", "p"],
        &["import", "acct", "--init-conf"],
        &["import", "acct", "--enable"],
        &["import", "acct"],
        &["init", "acct", "--allowlist", "a"],
        &["doctor", "--allowlist", "a"],
        &["doctor", "--from", "x"],
        &["apparmor", "add", "--from", "x"],
        &["init", "acct", "--from", "x", "--init-conf"],
        // account naming (EGL-581).
        &["init", "acct", "--account", "other"],
        &["init", "all"],
        &["doctor", "all"],
        &["--account", "all", "--doctor"],
        &["init"],
        &["import"],
        &["--conf", "c"],
        &["--build-gateway"],
        // --conf on init (the retired alias).
        &["init", "acct", "--conf", "c"],
        // profile grammar/reserved words on doctor.
        &["doctor", "--profile", "../x"],
        &["doctor", "--profile", "ALL"],
        &["doctor", "--profile", "all"],
        &["doctor", "--profile", "v6deny"],
        // The non-root root gate and the `doctor ACCOUNT` quirk. These
        // only exercise the root gate from a non-root test runner; as
        // root they reach the EGL-693 doctor/init stubs (deliberate).
        &["init", "acct"],
    ];
    let mut vectors: Vec<&[&str]> = vectors.to_vec();
    if egl_sys::process::effective_uid() != 0 {
        vectors.push(&["doctor", "acct"]);
        vectors.push(&["doctor", "acct", "--profile", "p"]);
    }
    for args in &vectors {
        assert_rust_and_optional_oracle_parity(
            &applets,
            oracle.as_deref(),
            args,
            &base_env(),
            "conflict/root",
        );
    }
    let _ = std::fs::remove_dir_all(&applets);
}

#[test]
fn the_egl491_startup_census_and_arc59_refusal_are_byte_identical() {
    let oracle = oracle_script();
    let applets = applet_dir();
    let vectors: &[&[&str]] = &[&[], &["-h"], &["help", "env"], &["help", "env", "test"]];
    let environments: Vec<Vec<(&str, String)>> = vec![
        {
            let mut env = base_env();
            env.push(("EGRESSLOCK_KIT_ALLOW_NON_ROOT", "true".to_owned()));
            env
        },
        {
            let mut env = base_env();
            env.push(("EGRESSLOCK_SHARE", "/tmp/ignored-share".to_owned()));
            env
        },
        {
            let mut env = base_env();
            env.push(("EGRESSLOCK_UNIT_DIR", "/tmp/ignored-units".to_owned()));
            env.push((
                "EGRESSLOCK_DEFAULT_UNIT_DIR",
                "/tmp/ignored-default".to_owned(),
            ));
            env.push(("EGRESSLOCK_DEB_UNIT_DIR", "/tmp/ignored-deb".to_owned()));
            env.push(("EGRESSLOCK_ETC_UNIT_DIR", "/tmp/ignored-etc".to_owned()));
            env.push(("EGRESSLOCK_GW_IMAGE", "localhost/ignored:1".to_owned()));
            env
        },
        {
            let mut env = base_env();
            env.push(("EGRESSLOCK_KIT_ALLOW_NON_ROOT", "1".to_owned()));
            env.push(("EGRESSLOCK_GW_IMAGE", "--force".to_owned()));
            env
        },
        {
            let mut env = base_env();
            env.push(("EGRESSLOCK_KIT_ALLOW_NON_ROOT", "1".to_owned()));
            env.push(("EGRESSLOCK_APPARMOR_D", "/tmp/ignored-aa".to_owned()));
            env.push((
                "EGRESSLOCK_APPARMOR_MODULE_DIR",
                "/tmp/ignored-mod".to_owned(),
            ));
            env
        },
    ];
    for env in &environments {
        for args in vectors {
            assert_rust_and_optional_oracle_parity(
                &applets,
                oracle.as_deref(),
                args,
                env,
                "startup census",
            );
        }
    }
    let _ = std::fs::remove_dir_all(&applets);
}

// ------------------------------------------------------------------
// AppArmor fixtures: identical root rebuilt for each side.
// ------------------------------------------------------------------

/// What the fixture's mock `apparmor_parser -p` flattens to: the
/// profile text plus the local rule when the marker block is present.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Scenario {
    /// A distro profile with no local include: add installs the
    /// marked compatibility patch.
    CompatAdd,
    /// A distro profile that natively includes the local fragment.
    NativeAdd,
    /// pasta not enforced: add skips, check says not required.
    PastaNotEnforced,
    /// No AppArmor module at all: add skips, check is not-applicable.
    AppArmorAbsent,
    /// AppArmor on, listing unreadable: check is CHECK UNKNOWN.
    ListingUnreadable,
    /// The listing path is a mode-readable but unreadable *directory*:
    /// `-r` passes, the `grep`/read fails with EISDIR. Pins the
    /// `readable_by`-true but `read_to_string` Err -> UNKNOWN arm
    /// (R-EGL-692-2 F3).
    ListingIsDirectory,
    /// No shipped snippet: add refuses before writing.
    MissingSnippet,
    /// An operator-written unmarked rule: remove refuses.
    UnmarkedRule,
    /// A profile with no brace attached to the pasta header: the
    /// compatibility insert refuses (EGL-20-D4).
    NoBrace,
    /// pasta enforced but podman has no profile line (known unlabeled):
    /// the apply note and the not-required verdict.
    PodmanUnlabeled,
    /// Module present but switched off (`N`): nothing to patch.
    ModuleDisabled,
    /// An EGL-14 legacy block and its loadable non-dot backup.
    LegacyBlock,
    /// `apparmor_parser -p` never shows the rule: add fails after the
    /// write, and the check still reads the files.
    RuleNotLoaded,
    /// `apparmor_parser -p` always shows the rule: remove fails the
    /// negative check (EGL-23-D3).
    RuleStuck,
    /// The distro profile comments out its local include (`# include`):
    /// AppArmor ignores it, so check must not false-green and add must
    /// not skip the reload (`R-EGL-692-5` F10).
    CommentedInclude,
    /// `#include <local/usr.bin.pasta> # distro comment`: the frozen
    /// install guard matches, so add writes/reloads instead of a silent
    /// rc 1 (`R-EGL-692-5` F11).
    TrailingCommentInclude,
    /// An existing patch marker with a trailing comment: the same
    /// already-present guard (`R-EGL-692-5` F11).
    MarkedTrailingComment,
    /// `apparmor_parser -p` prints the rule then exits non-zero: the
    /// post-reload check fails closed (`R-EGL-692-5` F12).
    ParserPartialFailure,
    /// A noisy `aa-status --enabled` must not leak into the report
    /// (`R-EGL-692-5` F13).
    NoisyAaStatus,
    /// A mid-line block marker in the local include is not a block
    /// start: remove is a silent no-op (`R-EGL-692-5` F14).
    MidlineMarker,
}

struct Fixture {
    root: PathBuf,
}

impl Fixture {
    fn build(&self, scenario: Scenario) {
        let root = &self.root;
        let aa = root.join("aa");
        let share = root.join("share/apparmor");
        let module = root.join("mod/parameters");
        let bin = root.join("bin");
        for dir in [&aa, &share, &module, &bin] {
            std::fs::create_dir_all(dir).unwrap();
        }
        // The distro profile.
        match scenario {
            Scenario::NativeAdd | Scenario::LegacyBlock | Scenario::MidlineMarker => std::fs::write(
                aa.join("usr.bin.pasta"),
                "/usr/bin/pasta {\n  #include <local/usr.bin.pasta>\n  ^foo {\n  }\n}\n",
            )
            .unwrap(),
            Scenario::CommentedInclude => std::fs::write(
                aa.join("usr.bin.pasta"),
                "/usr/bin/pasta {\n  # include <local/usr.bin.pasta>\n  ^foo {\n  }\n}\n",
            )
            .unwrap(),
            Scenario::TrailingCommentInclude => std::fs::write(
                aa.join("usr.bin.pasta"),
                "/usr/bin/pasta {\n  #include <local/usr.bin.pasta> # distro comment\n  ^foo {\n  }\n}\n",
            )
            .unwrap(),
            Scenario::MarkedTrailingComment => std::fs::write(
                aa.join("usr.bin.pasta"),
                format!(
                    "/usr/bin/pasta {{\n  {PATCH_BEGIN} # distro comment\n  ^foo {{\n  }}\n}}\n"
                ),
            )
            .unwrap(),
            Scenario::NoBrace => {
                std::fs::write(aa.join("usr.bin.pasta"), "/usr/bin/pasta\n").unwrap();
            }
            Scenario::PastaNotEnforced | Scenario::ModuleDisabled => {}
            Scenario::AppArmorAbsent | Scenario::NoisyAaStatus => {
                std::fs::remove_dir_all(root.join("mod")).unwrap();
            }
            _ => std::fs::write(
                aa.join("usr.bin.pasta"),
                "/usr/bin/pasta {\n  #include <abstractions/base>\n  ^foo {\n    /x r,\n  }\n}\n",
            )
            .unwrap(),
        }
        // The shipped local rule (absent in MissingSnippet).
        if !matches!(scenario, Scenario::MissingSnippet) {
            std::fs::write(
                share.join("usr.bin.pasta.local"),
                "  signal (receive) set=term peer=podman,\n",
            )
            .unwrap();
        }
        // The local include, when the scenario has one.
        match scenario {
            Scenario::UnmarkedRule => {
                std::fs::create_dir_all(aa.join("local")).unwrap();
                std::fs::write(
                    aa.join("local/usr.bin.pasta"),
                    "/etc/foo r,\nsignal (receive) set=term peer=podman,\n",
                )
                .unwrap();
            }
            Scenario::CommentedInclude => {
                // The rule is in the local file, but the profile only
                // comments the include out: add must fail the loaded
                // check rather than report success.
                std::fs::create_dir_all(aa.join("local")).unwrap();
                std::fs::write(
                    aa.join("local/usr.bin.pasta"),
                    "/etc/foo r,\nsignal (receive) set=term peer=podman,\n",
                )
                .unwrap();
            }
            Scenario::MidlineMarker => {
                std::fs::create_dir_all(aa.join("local")).unwrap();
                std::fs::write(
                    aa.join("local/usr.bin.pasta"),
                    "# operator note: # begin egresslock-setup --apparmor\n/etc/foo r,\n",
                )
                .unwrap();
            }
            Scenario::LegacyBlock => {
                std::fs::create_dir_all(aa.join("local")).unwrap();
                std::fs::write(
                    aa.join("local/usr.bin.pasta"),
                    "/etc/foo r,\n# added by egresslock-setup --apparmor\n\
                     signal (receive) set=term peer=podman,\n",
                )
                .unwrap();
                std::fs::write(
                    aa.join("usr.bin.pasta.egresslock-bak"),
                    "legacy loadable backup\n",
                )
                .unwrap();
            }
            Scenario::NativeAdd => {
                std::fs::create_dir_all(aa.join("local")).unwrap();
            }
            _ => {}
        }
        // Kernel listing. The absent-module scenario has no listing at
        // all, so the module probe is the only authority.
        let profiles = root.join("profiles");
        if matches!(
            scenario,
            Scenario::AppArmorAbsent | Scenario::ModuleDisabled | Scenario::NoisyAaStatus
        ) {
            let _ = std::fs::remove_file(&profiles);
        } else {
            let listing = match scenario {
                Scenario::PastaNotEnforced => "podman (unconfined)\n".to_owned(),
                Scenario::PodmanUnlabeled => "pasta (enforce)\n".to_owned(),
                _ => "pasta (enforce)\npodman (unconfined)\n".to_owned(),
            };
            std::fs::write(&profiles, listing).unwrap();
        }
        if matches!(scenario, Scenario::ListingUnreadable) {
            std::fs::set_permissions(&profiles, std::fs::Permissions::from_mode(0o000)).unwrap();
        }
        if matches!(scenario, Scenario::ListingIsDirectory) {
            // `-r` is true (mode 0444) but `read_to_string`/`grep` fail
            // with EISDIR -> UNKNOWN, never "not enforced".
            std::fs::remove_file(&profiles).unwrap();
            std::fs::create_dir(&profiles).unwrap();
            std::fs::set_permissions(&profiles, std::fs::Permissions::from_mode(0o444)).unwrap();
        }
        // Module enabled state.
        if matches!(scenario, Scenario::ModuleDisabled) {
            std::fs::write(module.join("enabled"), "N\n").unwrap();
        } else if !matches!(scenario, Scenario::AppArmorAbsent | Scenario::NoisyAaStatus) {
            std::fs::write(module.join("enabled"), "Y\n").unwrap();
        }
        // Mock binaries: `command -v` finds them, `-p` flattens the
        // profile plus the local rule only while the marker block is
        // present, and `-r` succeeds.
        let local = aa.join("local/usr.bin.pasta");
        // The mock's `-p` output is the distro profile plus the local
        // rule exactly when the marker block is present, except for
        // the negative-check scenarios.
        let (emit_rule, parser_rc) = match scenario {
            Scenario::RuleNotLoaded => ("false".to_owned(), 0),
            Scenario::RuleStuck => ("true".to_owned(), 0),
            Scenario::ParserPartialFailure => ("true".to_owned(), 1),
            _ => (
                format!(
                    "grep -q 'begin egresslock-setup --apparmor' '{}' 2>/dev/null",
                    local.display()
                ),
                0,
            ),
        };
        let mock = format!(
            "#!/bin/sh\n\
             case \"$1\" in\n\
             -p)\n\
               cat \"$2\" 2>/dev/null\n\
               {emit_rule} && echo 'signal (receive) set=term peer=podman,'\n\
               exit {parser_rc} ;;\n\
             *) exit 0 ;;\n\
             esac\n"
        );
        std::fs::write(bin.join("apparmor_parser"), mock).unwrap();
        std::fs::set_permissions(
            bin.join("apparmor_parser"),
            std::fs::Permissions::from_mode(0o755),
        )
        .unwrap();
        let aa_status = if matches!(scenario, Scenario::NoisyAaStatus) {
            "#!/bin/sh\nprintf 'aa-status stdout noise\\n'\n\
             printf 'aa-status stderr noise\\n' >&2\nexit 1\n"
        } else {
            "#!/bin/sh\nexit 1\n"
        };
        std::fs::write(bin.join("aa-status"), aa_status).unwrap();
        std::fs::set_permissions(
            bin.join("aa-status"),
            std::fs::Permissions::from_mode(0o755),
        )
        .unwrap();
    }

    fn env(&self, extra: &[(&'static str, String)]) -> Vec<(&'static str, String)> {
        let root = self.root.to_str().unwrap().to_owned();
        let mut env = vec![
            ("PATH", format!("{root}/bin:/usr/bin:/bin")),
            ("EGRESSLOCK_KIT_ALLOW_NON_ROOT", "1".to_owned()),
            ("EGRESSLOCK_APPARMOR_D", format!("{root}/aa")),
            ("EGRESSLOCK_APPARMOR_MODULE_DIR", format!("{root}/mod")),
            ("EGRESSLOCK_APPARMOR_PROFILES", format!("{root}/profiles")),
            ("EGRESSLOCK_SHARE", format!("{root}/share")),
            ("EGRESSLOCK_UNIT_DIR", format!("{root}/units")),
            ("EGRESSLOCK_GW_IMAGE", "localhost/test-gw:1".to_owned()),
        ];
        env.extend(extra.iter().cloned());
        env
    }
}

/// Every file under `root`: relative path, mode and bytes.
fn snapshot(root: &Path) -> Tree {
    fn walk(root: &Path, dir: &Path, out: &mut Tree) {
        let Ok(entries) = std::fs::read_dir(dir) else {
            return;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            let rel = path.strip_prefix(root).unwrap().display().to_string();
            let meta = match std::fs::symlink_metadata(&path) {
                Ok(meta) => meta,
                Err(_) => continue,
            };
            if meta.is_dir() {
                out.insert(format!("{rel}/"), (meta.mode() & 0o777, String::new()));
                walk(root, &path, out);
            } else if meta.file_type().is_symlink() {
                out.insert(
                    rel,
                    (
                        meta.mode() & 0o777,
                        format!("->{}", std::fs::read_link(&path).unwrap().display()),
                    ),
                );
            } else {
                let bytes = std::fs::read(&path).unwrap_or_default();
                out.insert(
                    rel,
                    (
                        meta.mode() & 0o777,
                        String::from_utf8_lossy(&bytes).into_owned(),
                    ),
                );
            }
        }
    }
    let mut out = BTreeMap::new();
    walk(root, root, &mut out);
    out
}

/// [`snapshot`] with the fixture root normalized to `<root>`, so two
/// fresh fixtures at different temp paths compare equal.
fn normalized_snapshot(root: &Path) -> Tree {
    let base = root.display().to_string();
    snapshot(root)
        .into_iter()
        .map(|(path, (mode, body))| (path, (mode, body.replace(&base, "<root>"))))
        .collect()
}

/// The CompatAdd fixture plus what the account gate needs: a file at
/// `<prefix>/egresslock` (the EGL-38 engine check) and the hook home.
fn account_fixture_env(root: &Path) -> Vec<(&'static str, String)> {
    let fixture = Fixture {
        root: root.to_path_buf(),
    };
    fixture.build(Scenario::CompatAdd);
    let prefix = root.join("prefix");
    let units = root.join("units");
    std::fs::create_dir_all(&prefix).unwrap();
    std::fs::create_dir_all(&units).unwrap();
    std::fs::write(prefix.join("egresslock"), "#!/bin/sh\n").unwrap();
    std::fs::write(
        units.join("egresslock-verify@.service"),
        format!("ExecStart={}/egresslock-verify\n", prefix.display()),
    )
    .unwrap();
    fixture.env(&[(
        "EGRESSLOCK_ACCOUNT_HOME",
        root.join("home").display().to_string(),
    )])
}

fn assert_apparmor_parity(
    applets: &Path,
    oracle: Option<&Path>,
    scenario: Scenario,
    steps: &[&[&str]],
) {
    // The Rust applet always runs all steps on a fresh fixture; its
    // contract is asserted standalone. The frozen editor is replayed on
    // a second fresh fixture only when the private oracle is supplied,
    // and then every rc/stdout/stderr byte and the resulting tree are
    // compared.
    let root = scratch("aa-fixture");
    let port_root = root.display().to_string();
    let fixture = Fixture { root: root.clone() };
    fixture.build(scenario);
    let env = fixture.env(&[]);
    let mut port_results = Vec::new();
    for args in steps {
        let result = text(&run_port(applets, args, &env));
        assert!(
            (0..=2).contains(&result.0),
            "rc for {args:?} {scenario:?} left the 0/1/2 contract (rc={})",
            result.0
        );
        port_results.push(result);
    }
    let port_snap = normalized_snapshot(&root);
    assert_final_apparmor_state(scenario, &root);
    let _ = std::fs::remove_dir_all(&root);

    let Some(script) = oracle else {
        return;
    };
    let bash_root = scratch("aa-oracle");
    let bash_root_str = bash_root.display().to_string();
    let fixture = Fixture {
        root: bash_root.clone(),
    };
    fixture.build(scenario);
    let env = fixture.env(&[]);
    let mut frozen_results = Vec::new();
    for args in steps {
        frozen_results.push(text(&run_bash(script, args, &env)));
    }
    let bash_snap = normalized_snapshot(&bash_root);
    let _ = std::fs::remove_dir_all(&bash_root);

    for (index, (port, frozen)) in port_results.iter().zip(frozen_results.iter()).enumerate() {
        let port_out = port.1.replace(&port_root, "<root>");
        let frozen_out = frozen.1.replace(&bash_root_str, "<root>");
        let port_err = port.2.replace(&port_root, "<root>");
        let frozen_err = frozen.2.replace(&bash_root_str, "<root>");
        assert_eq!(port.0, frozen.0, "rc for step {index} {scenario:?}");
        assert_eq!(port_out, frozen_out, "stdout for step {index} {scenario:?}");
        assert_eq!(port_err, frozen_err, "stderr for step {index} {scenario:?}");
    }
    assert_eq!(port_snap, bash_snap, "file tree for {scenario:?}");
}

/// Post-state invariants for the two scenarios whose step lists finish
/// with a successful remove: the marked compatibility block is gone from
/// the local include and the distro profile still includes it.
fn assert_final_apparmor_state(scenario: Scenario, root: &Path) {
    if !matches!(scenario, Scenario::CompatAdd | Scenario::LegacyBlock) {
        return;
    }
    let local = root.join("aa/local/usr.bin.pasta");
    let profile = root.join("aa/usr.bin.pasta");
    let local_body = std::fs::read_to_string(&local)
        .unwrap_or_else(|e| panic!("{scenario:?}: local include missing: {e}"));
    assert!(
        !local_body.contains(PATCH_BEGIN),
        "{scenario:?}: compatibility marker survived the remove"
    );
    assert!(
        !local_body.contains("# added by egresslock-setup --apparmor"),
        "{scenario:?}: legacy marker survived the remove"
    );
    if scenario == Scenario::LegacyBlock {
        let profile_body = std::fs::read_to_string(&profile).expect("distro profile exists");
        assert!(
            profile_body.contains("#include <local/usr.bin.pasta>"),
            "{scenario:?}: distro profile lost its native local include"
        );
    }
}

#[test]
fn apparmor_add_and_remove_match_the_frozen_editor() {
    let oracle = oracle_script();
    let applets = applet_dir();
    // add (compat patch) -> idempotent add -> check -> remove ->
    // idempotent remove -> check.
    assert_apparmor_parity(
        &applets,
        oracle.as_deref(),
        Scenario::CompatAdd,
        &[
            &["apparmor", "add"],
            &["apparmor", "add"],
            &["apparmor", "check"],
            &["apparmor", "remove"],
            &["apparmor", "remove"],
            &["apparmor", "check"],
        ],
    );
    // A profile that already references its local fragment: no patch.
    assert_apparmor_parity(
        &applets,
        oracle.as_deref(),
        Scenario::NativeAdd,
        &[&["apparmor", "add"], &["apparmor", "remove"]],
    );
    // The legacy flat aliases run the same actions.
    assert_apparmor_parity(
        &applets,
        oracle.as_deref(),
        Scenario::CompatAdd,
        &[
            &["--apparmor-add"],
            &["--apparmor-check"],
            &["--apparmor-remove"],
        ],
    );
    // An EGL-14 legacy block + loadable non-dot backup: migration and
    // the legacy strip.
    assert_apparmor_parity(
        &applets,
        oracle.as_deref(),
        Scenario::LegacyBlock,
        &[
            &["apparmor", "add"],
            &["apparmor", "check"],
            &["apparmor", "remove"],
        ],
    );
    let _ = std::fs::remove_dir_all(&applets);
}

#[test]
fn apparmor_check_and_add_refusals_match_the_frozen_editor() {
    let oracle = oracle_script();
    let applets = applet_dir();
    for (scenario, steps) in [
        (
            Scenario::PastaNotEnforced,
            vec![&["apparmor", "add"] as &[&str], &["apparmor", "check"]],
        ),
        (
            Scenario::AppArmorAbsent,
            vec![&["apparmor", "add"], &["apparmor", "check"]],
        ),
        (
            Scenario::ListingUnreadable,
            vec![&["apparmor", "add"], &["apparmor", "check"]],
        ),
        (
            Scenario::ListingIsDirectory,
            vec![&["apparmor", "add"], &["apparmor", "check"]],
        ),
        (
            Scenario::MissingSnippet,
            vec![&["apparmor", "add"], &["apparmor", "check"]],
        ),
        (
            Scenario::UnmarkedRule,
            vec![&["apparmor", "check"], &["apparmor", "remove"]],
        ),
        (
            Scenario::NoBrace,
            vec![&["apparmor", "add"], &["apparmor", "check"]],
        ),
        (
            Scenario::PodmanUnlabeled,
            vec![&["apparmor", "add"], &["apparmor", "check"]],
        ),
        (
            Scenario::ModuleDisabled,
            vec![&["apparmor", "add"], &["apparmor", "check"]],
        ),
        (
            Scenario::RuleNotLoaded,
            vec![&["apparmor", "add"], &["apparmor", "check"]],
        ),
        (
            Scenario::RuleStuck,
            vec![&["apparmor", "add"], &["apparmor", "remove"]],
        ),
        (
            Scenario::CommentedInclude,
            vec![&["apparmor", "add"], &["apparmor", "check"]],
        ),
        (
            Scenario::TrailingCommentInclude,
            vec![&["apparmor", "add"], &["apparmor", "check"]],
        ),
        (
            Scenario::MarkedTrailingComment,
            vec![&["apparmor", "add"], &["apparmor", "check"]],
        ),
        (
            Scenario::ParserPartialFailure,
            vec![&["apparmor", "add"], &["apparmor", "check"]],
        ),
        (
            Scenario::NoisyAaStatus,
            vec![&["apparmor", "add"], &["apparmor", "check"]],
        ),
        (
            Scenario::MidlineMarker,
            vec![&["apparmor", "check"], &["apparmor", "remove"]],
        ),
    ] {
        assert_apparmor_parity(&applets, oracle.as_deref(), scenario, &steps);
    }
    let _ = std::fs::remove_dir_all(&applets);
}

#[test]
fn apparmor_with_an_account_runs_the_action_then_the_account_bundle() {
    let oracle = oracle_script();
    if egl_sys::process::effective_uid() == 0 {
        // The virtual account needs the non-root EGL-491 hook path; a
        // root runner stops at the passwd lookup on both sides before
        // the AppArmor action (the same venue limit the doctor vectors
        // record).
        return;
    }
    let applets = applet_dir();
    for args in [
        &["apparmor", "add", "--account", "acct"] as &[&str],
        &["--apparmor-add", "--account", "acct"],
    ] {
        // The Rust applet always applies the AppArmor mutation and then
        // enters the account bundle (EGL-693), on its own fixture.
        let root = scratch("aa-account");
        let port_root = root.display().to_string();
        let env = account_fixture_env(&root);
        let port = text(&run_port(&applets, args, &env));
        let port_tree = normalized_snapshot(&root);
        let _ = std::fs::remove_dir_all(&root);
        assert!(
            (0..=2).contains(&port.0),
            "rc for {args:?} left the 0/1/2 contract (rc={})",
            port.0
        );
        assert!(
            port.1.ends_with("1) validate conf … FAIL\n"),
            "account bundle stdout for {args:?}: {}",
            port.1
        );

        let Some(script) = oracle.as_deref() else {
            continue;
        };
        let bash_root = scratch("aa-account-oracle");
        let bash_root_str = bash_root.display().to_string();
        let env = account_fixture_env(&bash_root);
        let frozen = text(&run_bash(script, args, &env));
        let frozen_tree = normalized_snapshot(&bash_root);
        let _ = std::fs::remove_dir_all(&bash_root);
        // Both apply the same AppArmor mutation and then enter the
        // account bundle: byte-identical output, rc and tree.
        assert_eq!(port.0, frozen.0, "rc for {args:?}");
        assert_eq!(
            port.1.replace(&port_root, "<root>"),
            frozen.1.replace(&bash_root_str, "<root>"),
            "stdout for {args:?}"
        );
        assert_eq!(
            port.2.replace(&port_root, "<root>"),
            frozen.2.replace(&bash_root_str, "<root>"),
            "stderr for {args:?}"
        );
        assert_eq!(port_tree, frozen_tree, "file tree for {args:?}");
    }
    let _ = std::fs::remove_dir_all(&applets);
}

#[test]
fn the_standalone_build_gateway_recovers_or_execs_the_engine() {
    let oracle = oracle_script();
    let applets = applet_dir();
    // Missing engine: never reaches exec; the named remedy is exact.
    let root = scratch("gw-missing");
    let env = vec![
        ("PATH", "/usr/bin:/bin".to_owned()),
        ("EGRESSLOCK_KIT_ALLOW_NON_ROOT", "1".to_owned()),
        ("EGRESSLOCK_UNIT_DIR", format!("{}/units", root.display())),
    ];
    for args in [&["build-gateway"] as &[&str], &["build-gateway", "--force"]] {
        let port = assert_rust_and_optional_oracle_parity(
            &applets,
            oracle.as_deref(),
            args,
            &env,
            "gw missing",
        );
        assert_eq!(port.0, 1, "rc for {args:?}");
        assert!(port.1.is_empty(), "stdout for {args:?}: {}", port.1);
        assert!(
            port.2.contains("build-gateway: no engine at")
                && port.2.contains("install the kit first"),
            "stderr for {args:?}: {}",
            port.2
        );
    }
    let _ = std::fs::remove_dir_all(&root);

    // Present engine: the applet replaces itself with the same
    // `$prefix/egresslock build-gateway [--force]` invocation.
    for force in [false, true] {
        let root = scratch("gw-present");
        let prefix = root.join("prefix");
        let units = root.join("units");
        std::fs::create_dir_all(&prefix).unwrap();
        std::fs::create_dir_all(&units).unwrap();
        std::fs::write(
            prefix.join("egresslock"),
            "#!/bin/sh\nprintf 'engine:%s\\n' \"$*\"\n",
        )
        .unwrap();
        std::fs::set_permissions(
            prefix.join("egresslock"),
            std::fs::Permissions::from_mode(0o755),
        )
        .unwrap();
        std::fs::write(
            units.join("egresslock-verify@.service"),
            format!("ExecStart={}/egresslock-verify\n", prefix.display()),
        )
        .unwrap();
        let env = vec![
            ("PATH", "/usr/bin:/bin".to_owned()),
            ("EGRESSLOCK_KIT_ALLOW_NON_ROOT", "1".to_owned()),
            ("EGRESSLOCK_UNIT_DIR", units.display().to_string()),
            ("EGRESSLOCK_GW_IMAGE", "localhost/test-gw:1".to_owned()),
        ];
        let args: &[&str] = if force {
            &["build-gateway", "--force"]
        } else {
            &["build-gateway"]
        };
        let port = assert_rust_and_optional_oracle_parity(
            &applets,
            oracle.as_deref(),
            args,
            &env,
            "gw present",
        );
        let expected = if force {
            "engine:build-gateway --force\n"
        } else {
            "engine:build-gateway\n"
        };
        assert_eq!(port.0, 0, "rc for {args:?}");
        assert_eq!(port.1, expected, "stdout for {args:?}");
        let _ = std::fs::remove_dir_all(&root);
    }
    let _ = std::fs::remove_dir_all(&applets);
}
