//! The `egresslock-setup` synopsis and its seven help pages.
//!
//! The v1 profile-directory pages (`init`, `import`, `doctor`, `env`)
//! intentionally diverge from the frozen Bash heredocs (EGL-795 D9/D10)
//! and are pinned standalone by unit tests and
//! `tests/setup_cli.rs::the_whole_help_and_usage_surface_is_pinned`.
//! Help never touches host state: no root gate, no account read
//! (ARC-20-D1).

use std::io::{self, Write};

/// The one-page verb summary (`usage()`, `egresslock-setup:132-169`),
/// printed by a bare invocation, `-h`/`--help`, and `help`.
pub const SETUP_USAGE: &str = r#"Usage:
  egresslock-setup VERB [options]

egresslock-setup — one-command per-account setup (run as root).

Verbs:
  egresslock-setup init ACCOUNT [--from PROFILE_DIR] [--profile NAME] [--init-conf]
                                        wire one account: validate profiles, linger, gateway image, timer
  egresslock-setup import ACCOUNT --from PROFILE_DIR [--profile NAME] [--allowlist PATH] [--force]
                                        copy one profile directory into the account confdir (staged, profile.conf last; a differing or torn profile needs --force)
  egresslock-setup doctor [ACCOUNT] [--profile PROFILE]
                                        read-only kit/account state check with fix commands; --profile narrows inspection
  egresslock-setup build-gateway [--force]     account-shell gateway image build
  egresslock-setup apparmor add, remove, or check   pasta AppArmor amendment (check is read-only)
  egresslock-setup help [VERB]               this list / one verb's details

checks:
  egresslock doctor                      host env (podman/nft/userns)
  egresslock-setup doctor [ACCOUNT]      kit/account wiring
  egresslock-setup apparmor check        pasta AppArmor patch
  egresslock verify PROFILE              profile runtime (fail-closed)

Run 'egresslock-setup help VERB' for one verb's details
(init, import, doctor, build-gateway, apparmor, or env).
Legacy flag forms (--doctor, --build-gateway, --apparmor-*, the
flag-only account bundle) keep working. --account NAME is still
accepted as a hidden alias of the positional ACCOUNT on init, import,
and doctor.

Exit codes: 0 ok, 1 preflight/validation failure, 2 usage error.
"#;

/// `help init` (`egresslock-setup:173-241`).
pub const TOPIC_INIT: &str = r#"egresslock-setup init ACCOUNT [--from PROFILE_DIR] [--profile NAME] [--init-conf] [--prefix PATH]

Wire one account: resolve and validate the profile directories already
in the fixed config directory, and (with --enable) arm linger, the
gateway image, and the verify timer. No conf path is required. Run as
ROOT; the account steps run AS THE ACCOUNT, via runuser, always from
the account's own home (runuser chdir-fails when the account cannot
traverse the caller's CWD, e.g. an operator checkout under a 0700 home).

Steps, in execution order:
  0. With --init-conf: ship the v1 starter profile
     (examples/profiles/main/{profile.conf, proxy.allowlist,
     direct.allowlist}) from the deployed prefix into the account's
     profiles/main/ directory — ONLY when profile.conf is missing.
     Never overwrites; never heals an existing profile's missing
     proxy.allowlist. Each file is staged and published no-clobber
     (profile.conf last), never copied onto a live path.
     With --from: import the profile directory first (see
     `help import`); import refusals stop init before anything is
     wired. --from and --init-conf are mutually exclusive.
  1. Validates every profiles/<name>/profile.conf and its required
     proxy.allowlist (presence/readability). An empty profiles/ tree
     fails closed and names --init-conf / import --from. A pathless
     init never writes a conf. An unmigrated v0.15 confdir (top-level
     *.conf files) is refused fail-closed with the migration script
     hint before anything is wired.
  2. With --enable: enables linger for the account (moved
     before the gateway build so the account-side build
     is never linger-less; fails closed if it does not stick).
  3. Starts the account's systemd user manager (user@UID.service) so
     a never-logged-in account can run the gateway image build in
     step 4.
  4. Builds the gateway image into the account's Podman store from the
     deployed --prefix if the image is missing.
  5. With --enable: enables+starts egresslock-verify@ACCOUNT.timer
     (linger above keeps /run/user/UID alive outside login
     sessions for the timer's egresslock-verify).

The run prints one `N) name … status` line per step; the first FAIL
is the last line printed (fail-closed stop).

Arguments and flags:
  ACCOUNT           target account (required)
  --account NAME    legacy alias of ACCOUNT (still accepted; pass the
                    same value in both forms only)
  --from PROFILE_DIR import this profile directory first, then wire
                    (default profile name is the directory basename;
                    see `help import`)
  --profile NAME     destination profile name (default: --from's
                    directory basename; valid with --from only)
  --init-conf       ship the starter profile directory from the
                    deployed prefix into
                    ~/.config/egresslock/profiles/main/ when
                    profile.conf is missing (never overwrites;
                    refuses a torn profile); the starter's profile is
                    `main`
  --prefix PATH     deployed kit prefix (default: derived from the
                    installed unit template, else /opt/egresslock);
                    pass only for a kit deployed elsewhere
  --enable          enable+start egresslock-verify@ACCOUNT.timer
                    AND enable linger for the account (fails
                    closed if linger does not stick)

There is no named verify mode. The timer always verifies every profile
in the account's profiles/ directory; `--profile` is a `doctor` flag
only (it narrows that read-only inspection) and is rejected here (rc 2).

Examples:
  sudo egresslock-setup init ACCOUNT --init-conf --enable
  sudo egresslock-setup init ACCOUNT --from /opt/site/ci-profile --enable
  sudo egresslock-setup init ACCOUNT --enable

Exit codes: 0 ok, 1 preflight/validation failure, 2 usage error.
"#;

/// `help import` (`egresslock-setup:243-300`).
pub const TOPIC_IMPORT: &str = r#"egresslock-setup import ACCOUNT --from PROFILE_DIR [--profile NAME] [--allowlist PATH] [--force] [--prefix PATH]

Copy one profile directory into the account's fixed config directory
(~/.config/egresslock/profiles/<name>/). --from must name a directory
containing readable regular files:
  - profile.conf      required; v1 INI (schema = 1)
  - proxy.allowlist   required unless --allowlist PATH overrides it
  - direct.allowlist  optional; when absent an empty 0600 file is
                      materialized
Passing a regular file such as main.conf or profile.conf is refused
(rc 2, naming that --from expects a profile directory). Run as ROOT.

The destination profile name defaults to --from's directory basename
and is overridable with --profile NAME (validated as a profile name;
`all` and `v6deny` are reserved and refused).

Profile rules:
  - absent destination      install the whole profile directory
                            atomically (0700 dir, 0600 files)
  - identical content       no-op, rc 0
  - differing or torn       refuse, rc 1, destination untouched
                            (a torn profile has only part of the trio)
  - --force                 replace the three policy files in an
                            existing profile directory, allowlists
                            first and profile.conf last, with a
                            pre-backup and rollback (never heals a
                            torn profile by writing only the missing
                            half; every destination file must be a
                            regular file or absent)
  - non-regular entry       refuse, rc 1, nothing moved or deleted
                            (a directory, symbolic link, or special
                            file; --force does not apply)
The profile directory is staged in the destination confdir as
account-owned 0700 dirs / 0600 files and validated as the account
with the deployed engine (network, allowlist, and allowlist --direct)
before commit. Root mode validates through a private mount namespace
(`unshare -m`); a host that denies it fails closed before the
destination is touched. Import does not write into the confdir beyond
the staged then committed profile directory, alter linger/timer/user@,
or run ensure. A failed commit restores the pre-run bytes; when
restore itself fails the preserved .import-backup.* directory is named
and the run fails closed.

An unmigrated v0.15 confdir (top-level *.conf files) is refused before
anything is staged: run scripts/migrate-v015-to-v016.sh (see
docs/setup/upgrade.md).

Arguments and flags:
  ACCOUNT            target account (required)
  --account NAME     legacy alias of ACCOUNT (still accepted; pass the
                     same value in both forms only)
  --from PROFILE_DIR profile directory to import (required; directory
                     with profile.conf, proxy.allowlist, and optional
                     direct.allowlist)
  --profile NAME     destination profile name (default: --from's
                     directory basename)
  --allowlist PATH   override the source proxy.allowlist (the
                     destination is still
                     profiles/<name>/proxy.allowlist)
  --force            replace a differing or torn destination profile
                     (regular files only; refused for a directory,
                     symbolic link, or special file)
  --prefix PATH      deployed kit prefix (validation engine); pass
                     only for a kit deployed elsewhere

Examples:
  sudo egresslock-setup import ACCOUNT --from /opt/site/ci-profile
  sudo egresslock-setup import ACCOUNT --from /srv/egress/ci-profile --force

Exit codes: 0 ok, 1 preflight/validation failure or refusal, 2 usage error.
"#;

/// `help doctor` (`egresslock-setup:302-347`).
pub const TOPIC_DOCTOR: &str = r#"egresslock-setup doctor [ACCOUNT] [--profile PROFILE] [--prefix PATH]

Kit/account install state check with the command that fixes each
missing item (read-only; rc nonzero when a required item is missing or
a policy file is not owner-only). Two questions, two binaries: the host
environment probe
(podman/netavark/nft/unprivileged userns) is the ENGINE's
`egresslock doctor`; kit/account install state is `doctor` HERE.

Host slice without an account operand: engine present at the derived
prefix, unit templates installed, verify-unit health (shadowed /etc
fragment, ExecStart target, failed instances, dangling timer wants —
rc 1 on any; named skip without systemctl). With ACCOUNT it adds: conf
parses, policy file modes (profile.conf, proxy.allowlist, and
direct.allowlist when present are 0600; profiles/ and each
profiles/<name>/ directory are 0700; a confdir writable by other users
is reported), timer enabled, linger on, and (gateway confs)
user@UID.service active + gateway image present. An unmigrated v0.15
confdir (top-level *.conf files) fails closed with a migration hint
before profiles are inspected. AppArmor is one pointer line at
apparmor check (its strings stay there). The optional egl-base example
image gets its own rc-neutral row when it exists.

This verb inspects the same every-profile scope the timer verifies:
every profiles/<name>/profile.conf in the fixed confdir. --profile
narrows the inspection to exactly profiles/PROFILE/profile.conf (a
single-profile look); it does not change what the timer verifies.

Arguments and flags:
  ACCOUNT         optional account operand: add the account slice
                  (conf parse, policy file modes, timer, linger, user
                  manager, gateway image, egl-base image); needs root
                  (sudo) to read the account state
  --account NAME  legacy alias of ACCOUNT (still accepted; pass the same
                  value in both forms only)
  --profile NAME  inspect exactly profiles/NAME/profile.conf in the
                  account slice (default: every profile directory in
                  the fixed confdir)
  --prefix PATH   deployed kit prefix (default: derived from the
                  installed unit template, else /opt/egresslock);
                  pass only for a kit deployed elsewhere

Example:
  sudo egresslock-setup doctor ACCOUNT
  sudo egresslock-setup doctor ACCOUNT --profile PROFILE

Exit codes: 0 ok, 1 preflight/validation failure, 2 usage error.
"#;

/// `help build-gateway` (`egresslock-setup:349-371`).
pub const TOPIC_BUILD_GATEWAY: &str = r#"egresslock-setup build-gateway [--force] [--prefix PATH]

Account-shell gateway build: builds the gateway image from the
deployed gateway/ directory next to the engine into the invoking
user's Podman store (an exec alias of `egresslock build-gateway`).
--force rebuilds even when the image matches the deployed pin.
Requires an already-active user manager (session or linger) and fails
closed otherwise; never starts user@, never enables linger. Cannot be
combined with the init bundle (the root account bundle builds via
runuser).

Arguments and flags:
  --force         rebuild even when the image matches the deployed pin
  --prefix PATH   deployed kit prefix; pass only when the kit
                  is deployed elsewhere

Example:
  egresslock-setup build-gateway

Exit codes: 0 ok, 1 preflight/validation failure, 2 usage error.
"#;

/// `help apparmor` (`egresslock-setup:373-455`).
pub const TOPIC_APPARMOR: &str = r#"egresslock-setup apparmor add, remove, or check

pasta AppArmor amendment management (an action, not a flag family;
exactly one sub-verb).

  add      apply the shipped pasta SIGTERM rule (root; may be
           combined with the init bundle or used alone): resolves the
           distro pasta profile /etc/apparmor.d/usr.bin.pasta (or
           .../pasta — names vary by packaging) and writes the rule
           into the local include that profile names (idempotent),
           then apparmor_parser -r's the RESOLVED profile. If the
           distro profile has no local include, a marked egresslock
           compatibility include is added (backed up first) so the
           rule actually loads. After reload the rule is verified
           present in the loaded profile. (The legacy verb-less flag
           spellings are dropped from the help — aliases keep
           running them.)
  remove   unapply instead of apply — strip ONLY the marker-scoped
           block this tool appended from the resolved local include
           (and the legacy local/usr.bin.pasta path; never rm the
           file, operator lines stay), then apparmor_parser -r when
           the profile is present. Idempotent (rc 0 when already
           gone); an unmarked signal rule is never guessed at (rc 1).
  check    report AppArmor/pasta amendment health; read-only and safe
           to run unprivileged, but run it as root for the full
           verdict: where the AppArmor policy listing is root-only, an
           unprivileged run reports CHECK UNKNOWN (rc 1). Rows printed:
             AppArmor: enabled / not installed (no AppArmor in this
               kernel) / installed, but not enabled / not enabled
             pasta enforcement: enforced / NOT enforced / unknown / n/a
             podman label: labeled / unlabeled / unknown
             pasta amendment: required on this host / not required
               on this host / condition unknown
             pasta profile: found / missing file
             pasta local extension: present / MISSING
             egresslock rule in local file: absent / present
             Summary: CHECK OK / CHECK FAILED / CHECK UNKNOWN
           Row notes:
             - AppArmor: "not installed" (no module in this kernel)
               and "installed, but not enabled" are known facts, not
               UNKNOWN; nothing can apply there, so the check exits 0.
               "not enabled" alone stays for an unverified kernel
               state (rc 1).
             - podman label: any mode counts as labeled — the
               label, not the mode, is the discriminator; kernel
               listing only, so non-root on root-only kernels
               reports unknown, never a guess. On a host with no
               AppArmor the label is known unlabeled, with the reason.
             - pasta amendment: "required" means pasta is enforced
               and podman is labeled; "not required" covers a podman
               that is unlabeled, pasta that is not enforced, or no
               AppArmor (not installed / not enabled); verify a
               condition unknown with
               `podman unshare --rootless-netns true` as the
               account.
             - pasta local extension and the egresslock rule:
               present rows may be stock or egresslock; the
               separate compatibility-patch line is dropped —
               patch state is the `(egresslock)` ownership here.
             - Summary triggers: CHECK OK = patch applied or not
               needed; CHECK FAILED = patch incomplete or needed;
               CHECK UNKNOWN = run as root if apparmor policy is
               not visible to the current user.
             - rc agrees with the summary — OK 0, FAILED 1,
               UNKNOWN 1; unknown components never print a green
               summary.
           Exits nonzero when a required element is missing. (The
           `doctor` name is the kit/account state check — see
           `egresslock-setup help doctor`.)

Without the add/remove action AppArmor is never touched; if pasta is
enforced, one stderr hint points at the add verb.

Arguments and flags:
  add, remove, or check   the action (exactly one required)

Example:
  sudo egresslock-setup apparmor check

Exit codes: 0 ok, 1 preflight/validation failure, 2 usage error.
"#;

/// `help env` (`egresslock-setup:457-483`).
pub const TOPIC_ENV: &str = r#"Kit data locations, environment overrides, and defaults for the
setup tool.

Kit data locations: examples and the apparmor snippet are
resolved share-first — /usr/share/egresslock (the .deb layout), else
the directory holding this script (= the deployed prefix, or an
egresslock/ checkout/tree). The ENGINE always comes from the deployed
prefix.

Profile storage: the starter profile ships from
examples/profiles/main/{profile.conf, proxy.allowlist, direct.allowlist};
imports land one directory per profile at
~/.config/egresslock/profiles/<name>/.

Environment:
  EGRESSLOCK_APPARMOR_PROFILES=FILE  kernel profiles listing to probe
                             for AppArmor checks (default:
                             /sys/kernel/security/apparmor/profiles;
                             a root run always reads the kernel
                             listing; non-root runs may point it at a
                             copied listing)

Defaults that are not parameter-changeable:
  - --init-conf dest: ~/.config/egresslock/profiles/main/ with
    profile.conf, proxy.allowlist, and direct.allowlist (empty
    fail-closed starters, 0600 files in a 0700 directory), all copied
    as the account
  - account-side steps run as the account from its own home

Test-harness overrides (not operator options) live in
`egresslock-setup help env test`.
"#;

/// `help env test` (`egresslock-setup:485-539`).
pub const TOPIC_ENV_TEST: &str = r#"Test-harness overrides (not operator options) for the setup tool:

These are test harness only: no shipped workflow tells an operator to
set them. Do not set them for a production install. Overrides below
marked `requires EGRESSLOCK_KIT_ALLOW_NON_ROOT=1` are ignored without
it: the production default applies, and the setup tool warns when it
ignores a set override.

  EGRESSLOCK_SHARE=DIR         kit share directory override (default:
                             /usr/share/egresslock, else the directory
                             holding this script; tests only; requires
                             EGRESSLOCK_KIT_ALLOW_NON_ROOT=1)
  EGRESSLOCK_GW_IMAGE            gateway image (default:
                             localhost/egresslock-gateway:latest;
                             requires EGRESSLOCK_KIT_ALLOW_NON_ROOT=1)
  EGRESSLOCK_KIT_ALLOW_NON_ROOT=1   allow non-root runs (tests only);
                             test mode is off by default — only
                             exactly 1 turns it on, and any other
                             value (e.g. true) warns and leaves
                             test mode off
  EGRESSLOCK_UNIT_DIR=DIR      unit template dir for prefix derivation
                             in test mode (default: /etc/systemd/system;
                             requires EGRESSLOCK_KIT_ALLOW_NON_ROOT=1;
                             EXPLICIT hook — suppresses the deb fallback
                             and the stale-prefix retry, only when the
                             flag is set)
  EGRESSLOCK_DEFAULT_UNIT_DIR=DIR  harness-only override of the
                             DEFAULT /etc probe path (heuristic-
                             preserving: deb fallback + stale-prefix
                             retry still run; requires
                             EGRESSLOCK_KIT_ALLOW_NON_ROOT=1)
  EGRESSLOCK_ETC_UNIT_DIR=DIR  harness-only override of the /etc
                             load-precedence path in the doctor
                             shadow gate (default: /etc/systemd/system;
                             requires EGRESSLOCK_KIT_ALLOW_NON_ROOT=1)
  EGRESSLOCK_DEB_UNIT_DIR=DIR  harness-only override of the deb
                             unit dir in doctor shadow checks
                             (default: /usr/lib/systemd/system;
                             requires EGRESSLOCK_KIT_ALLOW_NON_ROOT=1)
  EGRESSLOCK_APPARMOR_D=DIR    AppArmor profile dir for tests
                             (default: /etc/apparmor.d; requires
                             EGRESSLOCK_KIT_ALLOW_NON_ROOT=1)
  EGRESSLOCK_APPARMOR_MODULE_DIR=DIR  AppArmor kernel module dir for
                             tests (default: /sys/module/apparmor;
                             requires EGRESSLOCK_KIT_ALLOW_NON_ROOT=1;
                             the DIR's parameters/enabled file, or its
                             absence, picks the kernel state)
  EGRESSLOCK_SYSTEMCTL=PATH    systemctl binary for tests
                             (default: systemctl on the PATH;
                             requires EGRESSLOCK_KIT_ALLOW_NON_ROOT=1)
  EGRESSLOCK_ACCOUNT_HOME=DIR  account home override in test mode
                             (requires EGRESSLOCK_KIT_ALLOW_NON_ROOT=1)
"#;

/// The six publicly named help topics, in the frozen dispatch order
/// (`egresslock-setup:600`). `env test` is the hidden seventh page
/// (EGL-410) and is matched as a two-token pair before this list.
pub const HELP_TOPICS: &[&str] = &[
    "init",
    "import",
    "doctor",
    "build-gateway",
    "apparmor",
    "env",
];

/// Write the summary (`usage()`).
pub fn setup_usage(out: &mut (impl Write + ?Sized)) -> io::Result<()> {
    out.write_all(SETUP_USAGE.as_bytes())
}

/// Write one help page; the caller validates the topic first
/// (`help_topic`'s `*` arm is a fail-closed bound in Bash, and every
/// caller here is already bounded by [`HELP_TOPICS`] / the hidden
/// pair).
pub fn help_topic(topic: &str, out: &mut (impl Write + ?Sized)) -> io::Result<()> {
    let page = match topic {
        "init" => TOPIC_INIT,
        "import" => TOPIC_IMPORT,
        "doctor" => TOPIC_DOCTOR,
        "build-gateway" => TOPIC_BUILD_GATEWAY,
        "apparmor" => TOPIC_APPARMOR,
        "env" => TOPIC_ENV,
        "env test" => TOPIC_ENV_TEST,
        _ => SETUP_USAGE,
    };
    out.write_all(page.as_bytes())
}

/// `help_topic`'s documented failure page (the `*` arm): the exact
/// two-line diagnostic plus the summary on stderr, rc 2
/// (`egresslock-setup:541-548`).
///
/// # Errors
/// Only the output sink.
pub fn unknown_topic(topic: &str, stderr: &mut (impl Write + ?Sized)) -> io::Result<()> {
    writeln!(stderr, "Error: unknown help topic '{topic}'.")?;
    setup_usage(stderr)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn render(page: &str) -> String {
        let mut buf: Vec<u8> = Vec::new();
        help_topic(page, &mut buf).unwrap();
        String::from_utf8(buf).unwrap()
    }

    #[test]
    fn every_page_starts_with_its_synopsis_and_ends_with_exit_codes() {
        for topic in HELP_TOPICS {
            let page = render(topic);
            let expected = match *topic {
                "env" => "Kit data locations",
                other => {
                    assert!(
                        page.starts_with(&format!("egresslock-setup {other}")),
                        "{other} page starts with its own synopsis"
                    );
                    "egresslock-setup"
                }
            };
            assert!(page.starts_with(expected), "{topic} page start");
            if *topic == "env" {
                // The env page has no exit-code footer.
                continue;
            }
            assert!(
                page.trim_end().ends_with("2 usage error."),
                "{topic} page ends with the exit-code line"
            );
        }
        let env_test = render("env test");
        assert!(env_test.starts_with("Test-harness overrides"));
        let usage = {
            let mut buf: Vec<u8> = Vec::new();
            setup_usage(&mut buf).unwrap();
            String::from_utf8(buf).unwrap()
        };
        assert!(usage.starts_with("Usage:\n  egresslock-setup VERB [options]"));
        assert!(usage.trim_end().ends_with("2 usage error."));
    }

    #[test]
    fn unknown_topic_is_the_documented_usage_error() {
        let mut buf: Vec<u8> = Vec::new();
        unknown_topic("wat", &mut buf).unwrap();
        let text = String::from_utf8(buf).unwrap();
        assert!(text.starts_with("Error: unknown help topic 'wat'.\nUsage:\n"));
    }

    #[test]
    fn the_import_summary_states_the_real_profile_dir_commit() {
        // EGL-566/EGL-795 D9: the summary is the one-line gist of
        // `help import`'s v1 profile-directory rules — staged,
        // profile.conf committed last, and `--force` is the only
        // replacement path.
        let line = "copy one profile directory into the account confdir (staged, profile.conf last; a differing or torn profile needs --force)";
        assert!(
            SETUP_USAGE.lines().any(|l| l.trim_start() == line),
            "the import summary line is present exactly:\n{SETUP_USAGE}"
        );
        assert!(
            !SETUP_USAGE.contains("never clobbers"),
            "the old atomic/never-clobbers oversell is gone:\n{SETUP_USAGE}"
        );
    }

    #[test]
    fn the_v1_pages_document_the_profile_directory_layout() {
        for topic in ["init", "import", "doctor", "env"] {
            let page = render(topic);
            assert!(
                page.contains("profiles/") || page.contains("profile.conf"),
                "{topic} page must document the v1 profile layout:\n{page}"
            );
        }
        let init = render("init");
        assert!(init.contains("profiles/main/"));
        assert!(init.contains("--from PROFILE_DIR"));
        let import = render("import");
        assert!(import.contains("--from PROFILE_DIR"));
        assert!(import.contains("profile.conf"));
        assert!(import.contains("proxy.allowlist"));
        assert!(import.contains("direct.allowlist"));
        assert!(!import.contains("PROFILE.conf"));
        let doctor = render("doctor");
        assert!(doctor.contains("profiles/<name>/"));
        assert!(doctor.contains("profiles/PROFILE/profile.conf"));
        let env = render("env");
        assert!(env.contains("profiles/main/"));
        assert!(!env.contains("main-allowlist"));
    }
}
