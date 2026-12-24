//! The shared runtime-context helpers (EGL-680 D3, Chunk 1.5a) — the
//! four seams every Chunk 1.5b/c and Chunk 1.6 verb consumes:
//!
//! - [`ScopePrefix`] — the `$(ensure_scope_prefix)` rendering
//!   (`egresslock:1336-1348`, EGL-346/EGL-443): a recovery hint
//!   copied from a journal must be a runnable command as printed, so
//!   the account scope leads the command and the command ends its
//!   line.
//! - [`IgnoredHookTracker`] — the EGL-491 once-per-name discard
//!   warning for test-harness overrides (`egresslock:1543-1553`): a
//!   gated hook set without the test flag is discarded, the discard
//!   says so exactly once, and the value is never echoed.
//! - [`resolve_docs_base`] / [`format_docs_hint`] — the EGL-556
//!   installed-docs base with the EGL-487-D5 skew guard
//!   (`egresslock:1560-1597`): the message names a page the reader
//!   can open on THIS host, and a prefix/checkout engine never reads
//!   another install's docs.
//! - [`probe_rootless_netns`] — the ARC-26 netns preflight
//!   (`egresslock:1462-1520`): bounded in-process (EGL-78-D1, no
//!   `timeout(1)` dependency), a timeout is a named failure, and a
//!   failed probe reports podman's own error routed by signature —
//!   the EGL-347-D1 AppArmor shape rule with the `cannot chdir to`
//!   exclusion.
//!
//! Rendering discipline: every message here is the *body* — the
//! caller (Chunk 1.6 CLI) owns the `Error: `/`Warning: ` line
//! framing through `egl_model::diag::DiagError`, matching the Bash
//! split between the `netns_probe_failure` emitter and its callers.

use std::collections::BTreeSet;
use std::ffi::OsStr;
use std::fmt;
use std::path::{Path, PathBuf};
use std::time::Duration;

use egl_model::env::KIT_ALLOW_NON_ROOT;
use egl_sys::process::{effective_uid, lookup_account_by_uid};

use crate::backend::{RuntimeBackend, RuntimeError};

/// The default probe bound (EGL-78-D1/D2): 5 seconds, the frozen Bash
/// engine's `timeout 5` / local `probe_timeout=5` (EGL-78-D3) —
/// re-aligned by EGL-684 D1 so the tests that assert `netns probe
/// timed out after 5s` and a `< 15s` elapsed bound
/// (`tests/test-engine.sh:1589`, ARC-26; `tests/test-kit.sh:475,502`,
/// EGL-85) hold for the Rust runner too. A healthy
/// `podman unshare --rootless-netns true` answers in well under a
/// second; the bound exists only to turn a wedge into a named
/// failure.
///
/// EGL-694 D1: the frozen Bash `probe_timeout=5` was a local constant,
/// never an environment variable. The accidental
/// `EGRESSLOCK_NETNS_PROBE_TIMEOUT` lookup (EGL-680) is gone, so this
/// fixed constant is the only source of truth; the 42-name
/// `EGRESSLOCK_*` census stays exact and a set
/// `EGRESSLOCK_NETNS_PROBE_TIMEOUT` honestly warns that it is not read.
pub const DEFAULT_NETNS_PROBE_TIMEOUT: Duration = Duration::from_secs(5);

/// The account scope prefix for recovery hints (EGL-346/EGL-443).
///
/// Rendered with [`Display`] or [`ScopePrefix::as_str`]; always ends
/// with `": "` so `format!("{prefix}podman rm -f gw")` is a command
/// the operator can paste.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct ScopePrefix(String);

impl ScopePrefix {
    /// `"as <name>: "` when `euid != 0` and `account_name` is
    /// non-empty, else `"as the account: "` — the engine runs as the
    /// account (`require_nonroot`), and the root escape hatch must
    /// never advertise root as a runner.
    #[must_use]
    pub fn from_account(euid: u32, account_name: Option<&str>) -> Self {
        match (euid != 0, account_name.filter(|name| !name.is_empty())) {
            (true, Some(name)) => Self(format!("as {name}: ")),
            _ => Self("as the account: ".to_owned()),
        }
    }

    /// The rendered prefix, always ending in `": "`.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for ScopePrefix {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// The EGL-491 once-per-name discard warning state.
///
/// A test-harness hook that is set without the test flag is discarded
/// with one exact warning per variable name; the value is never
/// echoed (it may be a secret or an untrusted string) and nothing
/// here reads the process environment — the caller owns the gate
/// value and passes each hook explicitly.
#[derive(Default, Debug)]
pub struct IgnoredHookTracker {
    /// The variable names already warned, per the Bash
    /// `egl491_warned_hooks` list.
    seen: BTreeSet<String>,
}

impl IgnoredHookTracker {
    /// The EGL-491 discard warning for one hook, or `None`.
    ///
    /// `Some(warning)` exactly when `kit_test_mode` is off, `value`
    /// is set and non-empty, and `var_name` has not been warned
    /// yet. The warning never contains `value`.
    pub fn check_var(
        &mut self,
        kit_test_mode: bool,
        var_name: &str,
        value: Option<&OsStr>,
    ) -> Option<String> {
        if kit_test_mode {
            return None;
        }
        let value = value?;
        if value.is_empty() {
            return None;
        }
        if !self.seen.insert(var_name.to_owned()) {
            return None;
        }
        Some(format!(
            "Warning: {var_name} is set but ignored: it is a test-harness override and \
             requires {KIT_ALLOW_NON_ROOT}=1; the production default applies."
        ))
    }
}

/// The EGL-556 share-root candidate chain, in resolution order.
///
/// Pure on purpose (the EGL-487-D5 skew guard is decision logic, not
/// filesystem state): the test-mode share override, the engine's own
/// directory (checkout, tarball, prefix), and — only when the engine
/// runs from the deb libdir — the deb share tree. Callers then check
/// the candidate on disk (the docs base takes the first existing
/// directory; EGL-795 D4 takes the first candidate carrying the
/// regular file it names).
#[must_use]
pub fn share_candidates(
    exe_dir: Option<&Path>,
    kit_test_mode: bool,
    share_override: Option<&OsStr>,
) -> Vec<PathBuf> {
    let mut candidates = Vec::new();
    if kit_test_mode {
        // The override only ever contributes a base in test mode;
        // otherwise it is discarded with the EGL-491 warning.
        if let Some(share) = share_override.filter(|value| !value.is_empty()) {
            candidates.push(PathBuf::from(share));
        }
    }
    if let Some(exe_dir) = exe_dir {
        candidates.push(exe_dir.to_path_buf());
        // The EGL-487-D5 skew guard: a prefix/checkout engine never
        // reads another install's share tree.
        if exe_dir == Path::new("/usr/lib/egresslock") {
            candidates.push(PathBuf::from("/usr/share/egresslock"));
        }
    }
    candidates
}

/// The EGL-556 docs-base candidate chain, in resolution order.
///
/// Pure on purpose (the EGL-487-D5 skew guard is decision logic, not
/// filesystem state): the test-mode share override, the engine's own
/// directory (checkout, tarball, prefix), and — only when the engine
/// runs from the deb libdir — the deb share tree. Resolution then
/// takes the first candidate that is an existing directory.
fn docs_candidates(
    exe_dir: Option<&Path>,
    kit_test_mode: bool,
    share_override: Option<&OsStr>,
) -> Vec<PathBuf> {
    share_candidates(exe_dir, kit_test_mode, share_override)
        .into_iter()
        .map(|share| share.join("docs"))
        .collect()
}

/// Resolve the installed docs base (EGL-556).
///
/// `exe_dir` is the engine binary's directory (`None` when it cannot
/// be resolved — the Bash `cd`-failure shape). `share_override` is
/// the raw `EGRESSLOCK_SHARE` value: honored as `<share>/docs` in
/// test mode, otherwise discarded through `tracker` (EGL-491 — the
/// warning is returned, never printed here). The result is
/// `(base, hook_warning)`: the first existing-directory candidate,
/// and the EGL-491 warning when the override was set and discarded.
///
/// The caller owns emission, and the caller that keeps one tracker
/// for the whole invocation also owns dedup across every call — the
/// Bash equivalent (`egl491_warned_hooks`) is per script invocation.
#[must_use]
pub fn resolve_docs_base(
    exe_dir: Option<&Path>,
    kit_test_mode: bool,
    share_override: Option<&OsStr>,
    tracker: &mut IgnoredHookTracker,
) -> (Option<PathBuf>, Option<String>) {
    let hook_warning = tracker.check_var(kit_test_mode, "EGRESSLOCK_SHARE", share_override);
    let base = docs_candidates(exe_dir, kit_test_mode, share_override)
        .into_iter()
        .find(|candidate| candidate.is_dir());
    (base, hook_warning)
}

/// One docs pointer (EGL-556-D4): `"<title>: <absolute page>"` only
/// when `<base>/<page>` is a regular file, else `"<title>"` — a path
/// the operator cannot open is worse than a name.
#[must_use]
pub fn format_docs_hint(docs_base: Option<&Path>, page: &str, title: &str) -> String {
    match docs_base {
        Some(base) if base.join(page).is_file() => {
            format!("{title}: {}", base.join(page).display())
        }
        _ => title.to_owned(),
    }
}

/// Why the rootless-netns preflight failed (ARC-26, EGL-78-D1/D3).
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum NetnsProbeError {
    /// The probe exceeded its bound and was killed — a hang is a
    /// named failure, never a wedge. The `Display` form follows the
    /// frozen named-failure skeleton (EGL-78-D3: `egresslock:1523`,
    /// `egresslock-verify:160`, `egresslock:12457`) with the
    /// in-process adaptation — the `timeout 5` word is dropped
    /// because the bound is enforced by the runner, and the bound
    /// renders dynamically — while the `ps -u` hint stays only as a
    /// sentence clearly appended after the frozen text
    /// (R-EGL-680-2 F1).
    TimedOut {
        /// The bound, in seconds.
        secs: u64,
        /// The account name (or uid string) for the `ps -u` hint.
        user: String,
    },
    /// The probe ran and failed. `message` is the exact frozen
    /// `netns_probe_failure` block (`egresslock:1468-1495`) without
    /// its leading `Error: ` — the caller's `DiagError` adds it.
    /// `hook_warning` is the EGL-491 `EGRESSLOCK_SHARE` discard
    /// warning that arose while resolving the block's docs hints, if
    /// any; the caller prints it before the failure block, and the
    /// caller's tracker owns cross-call dedup.
    Failed {
        /// The frozen failure block.
        message: String,
        /// The EGL-491 warning from the docs-base resolution, if the
        /// override was set and discarded.
        hook_warning: Option<String>,
    },
}

impl fmt::Display for NetnsProbeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TimedOut { secs, user } => write!(
                f,
                "netns probe timed out after {secs}s \
                 (probe: 'podman unshare --rootless-netns true'); the rootless netns is not \
                 answering — check pasta/podman health before retrying; a wedged pasta or \
                 rootless-netns helper may be holding the user namespace — inspect \
                 'ps -u {user}'"
            ),
            Self::Failed { message, .. } => f.write_str(message),
        }
    }
}

impl std::error::Error for NetnsProbeError {}

/// The exact frozen `netns_probe_failure` block
/// (`egresslock:1468-1495`), without the leading `Error: `.
///
/// `rc` is the probe's exit status (Bash `$?`; spawn-level failures
/// map to their shell classes at the call site). `output` is the
/// probe's captured diagnostic text — trailing newlines are trimmed,
/// matching the Bash command substitution, and every remaining line
/// is indented two spaces. The EGL-347-D1 route: the AppArmor shape
/// rule (`rc == 126` or "permission denied", case-insensitive) with
/// the `cannot chdir to` exclusion; anything else gets the generic
/// podman-output guidance. Docs hints render through
/// [`format_docs_hint`] — bare titles when no docs base resolves.
#[must_use]
pub fn format_netns_probe_failure(rc: i32, output: &str, docs_base: Option<&Path>) -> String {
    let pasta_hint =
        |title: &str| format_docs_hint(docs_base, "troubleshooting/pasta-apparmor.md", title);
    let netns_hint =
        |title: &str| format_docs_hint(docs_base, "troubleshooting/netns-inspection.md", title);

    let mut block = String::new();
    block.push_str("podman rootless-netns is broken for this user (probe:\n");
    block.push_str(&format!(
        "  'podman unshare --rootless-netns true', rc={rc}):\n"
    ));
    // Command-substitution parity: trailing newlines never survive
    // the capture, and the output is stderr (podman's own wording —
    // a probe `true` has no stdout story worth interleaving).
    let output = output.trim_end_matches('\n');
    if output.is_empty() {
        block.push_str("  (probe printed no output)\n");
    } else {
        for line in output.split('\n') {
            block.push_str(&format!("  {line}\n"));
        }
    }
    let ci_contains = |haystack: &str, needle: &str| {
        haystack
            .to_ascii_lowercase()
            .contains(&needle.to_ascii_lowercase())
    };
    if (rc == 126 || ci_contains(output, "permission denied"))
        && !ci_contains(output, "cannot chdir to")
    {
        // EGL-347-D1: the doctor's shape rule, one rule for all three
        // surfaces. The checker is the only AppArmor source; this
        // branch routes its whole tri-state (EGL-39 / D39-3).
        block.push_str(
            "Check whether AppArmor is the cause: sudo egresslock-setup apparmor check\n",
        );
        block.push_str("  If it reports \"podman label: labeled\" and\n");
        block.push_str("  \"pasta amendment: required on this host\", run:\n");
        block.push_str("  sudo egresslock-setup apparmor add\n");
        block.push_str("  If it reports \"podman label: unlabeled\" or\n");
        block.push_str("  \"pasta amendment: not required ...\", this is not AppArmor:\n");
        block.push_str(&format!(
            "  check the account session — see {}\n",
            pasta_hint("the pasta/AppArmor troubleshooting page")
        ));
        block.push_str("  If it reports \"condition unknown\", see\n");
        block.push_str(&format!(
            "  {}\n",
            pasta_hint("the pasta/AppArmor troubleshooting page (Diagnosis)")
        ));
        block.push_str("Then re-run the probe. If it still fails, see\n");
        block.push_str(&format!(
            "{}\n",
            pasta_hint("the pasta/AppArmor troubleshooting page")
        ));
    } else {
        // A `cannot chdir to` line is rc 126 and contains "permission
        // denied", but the probe never looked at AppArmor: no claim
        // here.
        block.push_str("Check podman's output above; for shared-netns checks see\n");
        block.push_str(&format!(
            "{}\n",
            netns_hint("the shared-netns troubleshooting page")
        ));
    }
    block.push_str("Do NOT reinstall the kit — nothing is installed wrong.");
    block
}

/// The account name for the `ps -u <user>` hint — passwd lookup with
/// the uid string as the fallback (a broken NSS never breaks the
/// diagnostic).
fn current_user_name() -> String {
    let uid = effective_uid();
    lookup_account_by_uid(uid)
        .map(|account| account.name)
        .unwrap_or_else(|_| uid.to_string())
}

/// The EGL-491 test-mode gate from the process environment — the
/// exact `== "1"` predicate (`kit_test_mode`, `egresslock:1539`).
fn kit_test_mode_from_env() -> bool {
    std::env::var_os(KIT_ALLOW_NON_ROOT).is_some_and(|value| value == "1")
}

/// The ARC-26 netns preflight, bounded in-process (EGL-78-D1/D3).
///
/// Runs `podman unshare --rootless-netns true` through the backend
/// with the given bound. A green probe is `Ok(())`. A timeout is
/// [`NetnsProbeError::TimedOut`] — a named failure, never a wedge.
/// Any other failure is [`NetnsProbeError::Failed`] carrying the
/// frozen `netns_probe_failure` block: probe rc and stderr preserved,
/// spawn-level failures mapped to their Bash shell classes
/// (`MissingRuntime` → rc 127, the command-not-found class;
/// `Unsupported` → rc 1 with the adapter's remediation text, the
/// `rt_in_root` `cd /`-failure parity; a signal-killed probe →
/// `128 + signal` from the live backend's `ExitStatusExt::signal()`
/// mapping, e.g. `137` for `SIGKILL`).
///
/// `EGRESSLOCK_SKIP_NETNS_PROBE=1` short-circuits green — the
/// per-call test knob whose meaning EGL-78-D4 froze. The Bash
/// `timeout(1)`-required gate is gone by design: the bound is
/// enforced in-process (EGL-680 D1).
pub fn probe_rootless_netns<B: RuntimeBackend>(
    backend: &B,
    timeout: Duration,
) -> Result<(), NetnsProbeError> {
    // EGL-74 / EGL-78-D4: the mock-harness escape hatch keeps its
    // exact `== "1"` meaning.
    if std::env::var_os("EGRESSLOCK_SKIP_NETNS_PROBE").is_some_and(|value| value == "1") {
        return Ok(());
    }
    // The docs base for the failure block's hints is resolved only on
    // the failure paths — the Bash probe formats hints exclusively
    // inside `netns_probe_failure`, and a green or timed-out probe
    // never consults the docs tree.
    let failed = |rc: i32, output: String| -> NetnsProbeError {
        let mut tracker = IgnoredHookTracker::default();
        let exe_dir = std::env::current_exe()
            .ok()
            .and_then(|exe| exe.parent().map(Path::to_path_buf));
        let (docs_base, hook_warning) = resolve_docs_base(
            exe_dir.as_deref(),
            kit_test_mode_from_env(),
            std::env::var_os("EGRESSLOCK_SHARE").as_deref(),
            &mut tracker,
        );
        NetnsProbeError::Failed {
            message: format_netns_probe_failure(rc, &output, docs_base.as_deref()),
            hook_warning,
        }
    };
    match backend.unshare_netns(&[OsStr::new("true")], Some(timeout)) {
        Ok(out) if out.is_success() => Ok(()),
        Err(RuntimeError::TimedOut { .. }) => Err(NetnsProbeError::TimedOut {
            secs: timeout.as_secs(),
            user: current_user_name(),
        }),
        // The Bash shell's command-not-found wording and rc class.
        Err(RuntimeError::MissingRuntime) => {
            Err(failed(127, "podman: command not found".to_owned()))
        }
        // `rt_in_root`'s `cd /` failure exits 1 with its own error
        // text — the probe captures it like any other probe output.
        Err(RuntimeError::Unsupported(remediation)) => Err(failed(1, remediation)),
        Err(RuntimeError::CommandFailed {
            status_code,
            stderr,
            ..
        }) => Err(failed(status_code.unwrap_or(128), stderr)),
        Ok(out) => Err(failed(
            out.status_code.unwrap_or(128),
            String::from_utf8_lossy(&out.stderr).into_owned(),
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::backend::CommandOutput;
    use crate::mock::{MockBackend, UnshareResponder};
    use std::fs;

    /// A unique scratch dir per test.
    fn scratch_dir(tag: &str) -> PathBuf {
        let dir =
            std::env::temp_dir().join(format!("egl-ctx-{tag}-{}-{}", std::process::id(), line!()));
        fs::create_dir_all(&dir).expect("scratch dir");
        dir
    }

    #[test]
    fn scope_prefix_names_the_account_or_the_generic_fallback() {
        // EGL-346/EGL-443: the root escape hatch never advertises root
        // as a runner; a missing account name degrades to the
        // generic scope, never an empty one.
        assert_eq!(
            ScopePrefix::from_account(0, Some("root")).to_string(),
            "as the account: "
        );
        assert_eq!(
            ScopePrefix::from_account(1000, Some("alice")).to_string(),
            "as alice: "
        );
        assert_eq!(
            ScopePrefix::from_account(1000, None).to_string(),
            "as the account: "
        );
        assert_eq!(
            ScopePrefix::from_account(1000, Some("")).to_string(),
            "as the account: "
        );
        // The command ends its line: the prefix is paste-ready.
        assert_eq!(
            format!(
                "{}podman rm -f gw",
                ScopePrefix::from_account(1000, Some("alice"))
            ),
            "as alice: podman rm -f gw"
        );
        assert_eq!(
            ScopePrefix::from_account(1000, Some("bob")).as_str(),
            "as bob: "
        );
    }

    #[test]
    fn ignored_hook_warnings_fire_once_per_name_without_echoing_the_value() {
        let mut tracker = IgnoredHookTracker::default();
        // Test mode is silent — the hook is honored, not discarded.
        assert_eq!(
            tracker.check_var(true, "EGRESSLOCK_ANCHOR_IMAGE", Some(OsStr::new("secret"))),
            None
        );
        // Absent and empty values are silent (the Bash `-z` guard).
        assert_eq!(
            tracker.check_var(false, "EGRESSLOCK_ANCHOR_IMAGE", None),
            None
        );
        assert_eq!(
            tracker.check_var(false, "EGRESSLOCK_ANCHOR_IMAGE", Some(OsStr::new(""))),
            None
        );
        // The one exact warning, never containing the value.
        let warning = tracker
            .check_var(
                false,
                "EGRESSLOCK_ANCHOR_IMAGE",
                Some(OsStr::new("secret-image-tag")),
            )
            .expect("first discard warns");
        assert_eq!(
            warning,
            "Warning: EGRESSLOCK_ANCHOR_IMAGE is set but ignored: it is a test-harness \
             override and requires EGRESSLOCK_KIT_ALLOW_NON_ROOT=1; the production default \
             applies."
        );
        assert!(!warning.contains("secret-image-tag"));
        // Once per name, even with a different value.
        assert_eq!(
            tracker.check_var(false, "EGRESSLOCK_ANCHOR_IMAGE", Some(OsStr::new("other"))),
            None
        );
        // A second name still warns.
        assert!(tracker
            .check_var(false, "EGRESSLOCK_GW_IMAGE", Some(OsStr::new("x")))
            .is_some());
    }

    #[test]
    fn docs_candidates_follow_the_egl556_chain_with_the_deb_skew_guard() {
        // Test mode: the share override is the first candidate.
        let test_share = docs_candidates(
            Some(Path::new("/opt/checkout")),
            true,
            Some(OsStr::new("/tmp/share")),
        );
        assert_eq!(
            test_share,
            vec![
                Path::new("/tmp/share").join("docs"),
                Path::new("/opt/checkout").join("docs"),
            ]
        );
        // Production: the override never contributes a base.
        let prod_share = docs_candidates(
            Some(Path::new("/opt/checkout")),
            false,
            Some(OsStr::new("/tmp/share")),
        );
        assert_eq!(prod_share, vec![Path::new("/opt/checkout").join("docs")]);
        // The EGL-487-D5 skew guard: only the deb libdir sees the
        // deb share tree; a prefix engine never reads another
        // install's docs.
        let deb = docs_candidates(Some(Path::new("/usr/lib/egresslock")), false, None);
        assert_eq!(
            deb,
            vec![
                Path::new("/usr/lib/egresslock").join("docs"),
                PathBuf::from("/usr/share/egresslock/docs"),
            ]
        );
        let prefix = docs_candidates(Some(Path::new("/usr/local/lib/egresslock")), false, None);
        assert_eq!(
            prefix,
            vec![Path::new("/usr/local/lib/egresslock").join("docs")]
        );
        // An unresolvable engine directory contributes nothing, and
        // an empty share override is no override at all.
        assert!(docs_candidates(None, true, None).is_empty());
        assert_eq!(
            docs_candidates(None, true, Some(OsStr::new(""))),
            Vec::<PathBuf>::new()
        );
    }

    #[test]
    fn resolve_docs_base_picks_the_first_existing_candidate_and_carries_the_hook_warning() {
        let dir = scratch_dir("docsbase");
        let engine_dir = dir.join("engine");
        let share = dir.join("share");
        fs::create_dir_all(engine_dir.join("docs")).expect("engine docs");
        fs::create_dir_all(share.join("docs")).expect("share docs");

        // Production: the override is discarded with the EGL-491
        // warning, and the engine's own docs still resolve.
        let mut tracker = IgnoredHookTracker::default();
        let (base, warning) = resolve_docs_base(
            Some(&engine_dir),
            false,
            Some(share.as_os_str()),
            &mut tracker,
        );
        assert_eq!(base, Some(engine_dir.join("docs")));
        assert_eq!(
            warning.as_deref(),
            Some(
                "Warning: EGRESSLOCK_SHARE is set but ignored: it is a test-harness override \
                 and requires EGRESSLOCK_KIT_ALLOW_NON_ROOT=1; the production default applies."
            )
        );
        // Once: a second resolution through the same tracker is quiet.
        let (_, warning_again) = resolve_docs_base(
            Some(&engine_dir),
            false,
            Some(share.as_os_str()),
            &mut tracker,
        );
        assert_eq!(warning_again, None);

        // Test mode: the override wins while it exists.
        let (base, warning) = resolve_docs_base(
            Some(&engine_dir),
            true,
            Some(share.as_os_str()),
            &mut IgnoredHookTracker::default(),
        );
        assert_eq!(base, Some(share.join("docs")));
        assert_eq!(warning, None);

        // Nothing exists: no base, and the warning only when an
        // override was actually discarded.
        let (base, warning) = resolve_docs_base(
            Some(&dir.join("absent")),
            false,
            None,
            &mut IgnoredHookTracker::default(),
        );
        assert_eq!(base, None);
        assert_eq!(warning, None);
        let (_, warning) = resolve_docs_base(
            Some(&dir.join("absent")),
            false,
            Some(OsStr::new("")),
            &mut IgnoredHookTracker::default(),
        );
        assert_eq!(warning, None);
    }

    #[test]
    fn format_docs_hint_appends_the_absolute_page_only_for_a_regular_file() {
        let dir = scratch_dir("hint");
        let base = dir.join("docs");
        let page = base.join("troubleshooting").join("pasta-apparmor.md");
        fs::create_dir_all(page.parent().expect("page dir")).expect("page dir");
        fs::write(&page, "guide").expect("page file");

        assert_eq!(
            format_docs_hint(
                Some(&base),
                "troubleshooting/pasta-apparmor.md",
                "the pasta/AppArmor troubleshooting page"
            ),
            format!(
                "the pasta/AppArmor troubleshooting page: {}",
                page.display()
            )
        );
        // A missing page degrades to the title alone.
        assert_eq!(
            format_docs_hint(Some(&base), "troubleshooting/absent.md", "the absent page"),
            "the absent page"
        );
        // No base at all: the title alone.
        assert_eq!(
            format_docs_hint(None, "troubleshooting/pasta-apparmor.md", "the title"),
            "the title"
        );
    }

    #[test]
    fn the_timeout_probe_message_names_the_seconds_and_the_user() {
        // R-EGL-680-2 F1: the frozen named-failure skeleton
        // (EGL-78-D3 — `egresslock:1523`, `egresslock-verify:160`)
        // with the in-process adaptation — the `timeout 5` word is
        // gone and the bound renders dynamically — and the `ps -u`
        // hint appended after the frozen text.
        let err = NetnsProbeError::TimedOut {
            secs: 30,
            user: "alice".to_owned(),
        };
        assert_eq!(
            err.to_string(),
            "netns probe timed out after 30s (probe: 'podman unshare \
             --rootless-netns true'); the rootless netns is not answering — check \
             pasta/podman health before retrying; a wedged pasta or rootless-netns helper \
             may be holding the user namespace — inspect 'ps -u alice'"
        );
    }

    #[test]
    fn netns_probe_failure_routes_apparmor_by_signature_with_the_chdir_exclusion() {
        // The exact frozen block (egresslock:1468-1495), bare titles
        // (no docs base), rc 126 AppArmor shape.
        assert_eq!(
            format_netns_probe_failure(126, "Error: pasta setup denied\n", None),
            "podman rootless-netns is broken for this user (probe:\n  'podman unshare \
             --rootless-netns true', rc=126):\n  Error: pasta setup denied\nCheck whether \
             AppArmor is the cause: sudo egresslock-setup apparmor check\n  If it reports \
             \"podman label: labeled\" and\n  \"pasta amendment: required on this host\", \
             run:\n  sudo egresslock-setup apparmor add\n  If it reports \"podman label: \
             unlabeled\" or\n  \"pasta amendment: not required ...\", this is not \
             AppArmor:\n  check the account session — see the pasta/AppArmor troubleshooting \
             page\n  If it reports \"condition unknown\", see\n  the pasta/AppArmor \
             troubleshooting page (Diagnosis)\nThen re-run the probe. If it still fails, \
             see\nthe pasta/AppArmor troubleshooting page\nDo NOT reinstall the kit — \
             nothing is installed wrong."
        );
        // "permission denied" alone routes to AppArmor, whatever the rc.
        let by_text = format_netns_probe_failure(1, "pasta: Permission Denied\n", None);
        assert!(by_text.starts_with("podman rootless-netns is broken for this user"));
        assert!(by_text.contains("Check whether AppArmor is the cause"));
        assert!(by_text.contains("rc=1):"));
        // EGL-347-D1 exclusion: a `cannot chdir to` line is rc 126 AND
        // contains "permission denied", but the probe never looked at
        // AppArmor — no claim here.
        assert_eq!(
            format_netns_probe_failure(126, "cannot chdir to /root: Permission denied", None),
            "podman rootless-netns is broken for this user (probe:\n  'podman unshare \
             --rootless-netns true', rc=126):\n  cannot chdir to /root: Permission \
             denied\nCheck podman's output above; for shared-netns checks see\nthe \
             shared-netns troubleshooting page\nDo NOT reinstall the kit — nothing is \
             installed wrong."
        );
        // Empty output renders the no-output line; other failures get
        // the generic branch.
        assert_eq!(
            format_netns_probe_failure(2, "", None),
            "podman rootless-netns is broken for this user (probe:\n  'podman unshare \
             --rootless-netns true', rc=2):\n  (probe printed no output)\nCheck podman's \
             output above; for shared-netns checks see\nthe shared-netns troubleshooting \
             page\nDo NOT reinstall the kit — nothing is installed wrong."
        );
        // Trailing newlines are trimmed (command-substitution
        // parity); multi-line output indents every line.
        assert_eq!(
            format_netns_probe_failure(3, "first\nsecond\n\n", None),
            "podman rootless-netns is broken for this user (probe:\n  'podman unshare \
             --rootless-netns true', rc=3):\n  first\n  second\nCheck podman's output \
             above; for shared-netns checks see\nthe shared-netns troubleshooting \
             page\nDo NOT reinstall the kit — nothing is installed wrong."
        );
    }

    #[test]
    fn netns_probe_failure_appends_resolved_docs_pages_to_the_titles() {
        let dir = scratch_dir("hinted");
        let base = dir.join("docs");
        for page in [
            "troubleshooting/pasta-apparmor.md",
            "troubleshooting/netns-inspection.md",
        ] {
            let path = base.join(page);
            fs::create_dir_all(path.parent().expect("page dir")).expect("page dir");
            fs::write(&path, "guide").expect("page file");
        }
        let apparmor = format_netns_probe_failure(126, "permission denied", Some(&base));
        assert!(apparmor.contains(&format!(
            "  check the account session — see the pasta/AppArmor troubleshooting page: {}",
            base.join("troubleshooting/pasta-apparmor.md").display()
        )));
        let generic = format_netns_probe_failure(9, "nope", Some(&base));
        assert!(generic.contains(&format!(
            "the shared-netns troubleshooting page: {}",
            base.join("troubleshooting/netns-inspection.md").display()
        )));
    }

    #[test]
    fn a_green_probe_passes_with_the_configured_deadline() {
        // The deadline the caller configured is the deadline the
        // probe used, and only the probe ran.
        let backend = MockBackend::new();
        probe_rootless_netns(&backend, Duration::from_secs(5)).expect("green probe");
        assert_eq!(
            backend.calls(),
            vec!["unshare_netns true timeout=5".to_owned()]
        );
    }

    #[test]
    fn a_failed_probe_keeps_the_rc_and_routes_by_signature() {
        let backend = MockBackend::new();
        backend.push_unshare_response(CommandOutput {
            status_code: Some(126),
            stdout: Vec::new(),
            stderr: b"Error: pasta setup: permission denied\n".to_vec(),
        });
        let err = probe_rootless_netns(&backend, Duration::from_secs(5)).unwrap_err();
        let NetnsProbeError::Failed {
            message,
            hook_warning,
        } = &err
        else {
            panic!("a failed probe is a Failed, not {err:?}");
        };
        assert_eq!(hook_warning, &None);
        assert!(message.contains("rc=126):"));
        assert!(message.contains("  Error: pasta setup: permission denied"));
        assert!(message.contains("Check whether AppArmor is the cause"));
        // The stored block has no "Error: " lead — the caller's
        // DiagError owns the framing.
        assert!(!message.starts_with("Error: "));
    }

    #[test]
    fn a_timed_out_probe_is_a_named_failure_with_the_account() {
        let backend = MockBackend::new();
        let responder: UnshareResponder = Box::new(|_argv, _stdin| {
            Err(RuntimeError::TimedOut {
                limit: Duration::from_secs(5),
                killed_after_grace: false,
            })
        });
        backend.set_responder(responder);
        let err = probe_rootless_netns(&backend, Duration::from_secs(5)).unwrap_err();
        let NetnsProbeError::TimedOut { secs: 5, user } = err else {
            panic!("a timed-out probe is a TimedOut, not {err:?}");
        };
        // The passwd lookup falls back to the uid string, never an
        // empty hint.
        assert!(!user.is_empty());
    }

    #[test]
    fn spawn_level_failures_map_to_their_shell_rc_classes() {
        // MissingRuntime → the command-not-found class, rc 127.
        let backend = MockBackend::new();
        let responder: UnshareResponder =
            Box::new(|_argv, _stdin| Err(RuntimeError::MissingRuntime));
        backend.set_responder(responder);
        let err = probe_rootless_netns(&backend, Duration::from_secs(5)).unwrap_err();
        let NetnsProbeError::Failed { message, .. } = err else {
            panic!("a missing runtime is a Failed, not {err:?}");
        };
        assert!(message.contains("rc=127):"));
        assert!(message.contains("  podman: command not found"));

        // Unsupported → the rt_in_root cd-failure parity, rc 1, with
        // the adapter's remediation text as the probe output.
        let backend = MockBackend::new();
        let responder: UnshareResponder = Box::new(|_argv, _stdin| {
            Err(RuntimeError::Unsupported(
                "cannot change directory to / before running the container runtime".to_owned(),
            ))
        });
        backend.set_responder(responder);
        let err = probe_rootless_netns(&backend, Duration::from_secs(5)).unwrap_err();
        let NetnsProbeError::Failed { message, .. } = err else {
            panic!("an unsupported spawn is a Failed, not {err:?}");
        };
        assert!(message.contains("rc=1):"));
        assert!(message.contains("  cannot change directory to /"));
        // No "permission denied" in the remediation: generic branch.
        assert!(message.contains("Check podman's output above"));
    }
}
