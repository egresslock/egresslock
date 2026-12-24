//! The shared engine preflight: `require_nonroot` (ARC-25), the
//! verb-keyed account lock (EGL-227), and conf resolution
//! (`resolve_conf_for`, EGL-325/ARC-37) — the spine every Chunk 1.6
//! verb runs after [`crate::argv::argv_shape_check`].
//!
//! Frozen-Bash ordering kept byte-for-byte:
//! 1. `require_nonroot` (`egresslock:1319`, rc 1 when euid 0 without
//!    `EGRESSLOCK_ALLOW_ROOT=1`).
//! 2. `acquire_engine_lock` (`egresslock:12183`): mutators/init
//!    exclusive (default wait 30 s), `verify` shared (5 s, degrading
//!    lock-free), read verbs no lock at all — the lock stage resolves
//!    the account and dies with the lock wording.
//! 3. `resolve_conf_for` (`egresslock:12128`): `probe_named_conf`
//!    validates the profile token BEFORE the confdir join (EGL-325
//!    n4), refuses `all` (EGL-380) and `v6deny` (EGL-573), then one
//!    `using config(s)` stderr disclosure (EGL-117) and a fail-closed
//!    load; `aggregate_configs` loads every `*.conf` in LC_ALL=C
//!    order. The conf stage resolves the account and dies with the
//!    config-directory wording.
//!
//! Reconciliations (frozen engine vs ticket wording):
//! - EGL-795 cuts over to per-profile directories
//!   `~/.config/egresslock/profiles/<name>/{profile.conf,
//!   proxy.allowlist, direct.allowlist}` with a fail-closed top-level
//!   legacy `*.conf` guard before every named/aggregate load.

use std::ffi::OsString;
use std::fs;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::str::FromStr;

use egl_model::allowlist_v1::parse_direct_allowlist;
use egl_model::diag::ExitCode;
use egl_model::policy::{DirectRule, ProfileConfig, ProfileName, ProfileNameError};
use egl_model::profile_conf::parse_profile_conf_bytes;
use egl_sys::error::SysError;
use egl_sys::lock::{
    acquire_exclusive_lock_for_account, acquire_verify_lock_for_account, parse_lock_wait_secs,
    EngineLockGuard, ExclusiveLockOutcome, LockError, LockPurpose, VerifyLockOutcome,
};
use egl_sys::process::{resolve_engine_account, AccountIdentity};

/// The injectable environment seam: production reads the process
/// (`[`ProcessEnv`]`), tests inject a fixed view so no test mutates
/// global process state.
pub trait EnvSource {
    /// The effective uid (`require_nonroot` and the account lookup).
    fn euid(&self) -> u32;
    /// One variable lookup (`EGRESSLOCK_ALLOW_ROOT`,
    /// `EGRESSLOCK_LOCK_WAIT`, the kit-test overrides).
    fn lookup(&self, name: &str) -> Option<OsString>;
    /// All `(name, value)` pairs for the EGL-405 census scan.
    fn pairs(&self) -> Vec<(String, String)>;
}

/// The production [`EnvSource`]: the real process environment.
#[derive(Clone, Copy, Default)]
pub struct ProcessEnv;

impl EnvSource for ProcessEnv {
    fn euid(&self) -> u32 {
        egl_sys::process::effective_uid()
    }

    fn lookup(&self, name: &str) -> Option<OsString> {
        std::env::var_os(name)
    }

    fn pairs(&self) -> Vec<(String, String)> {
        // Non-UTF-8 values pass lossily: values are only ever
        // consulted for the EGL-491 `== "1"` gate and never rendered,
        // and a lossy conversion of "1" is still "1".
        std::env::vars_os()
            .filter_map(|(name, value)| {
                let name = name.into_string().ok()?;
                let value = value
                    .into_string()
                    .unwrap_or_else(|e| e.to_string_lossy().into_owned());
                Some((name, value))
            })
            .collect()
    }
}

/// A deterministic [`EnvSource`] for crate unit tests: an injected
/// uid plus a variable map, following the kit-test conventions
/// (`EGRESSLOCK_KIT_ALLOW_NON_ROOT=1` + `ARCMOCK_PASSWD_HOME`).
#[cfg(test)]
#[derive(Clone)]
pub(crate) struct MapEnv {
    uid: u32,
    vars: std::collections::BTreeMap<String, OsString>,
}

#[cfg(test)]
impl MapEnv {
    pub(crate) fn new(uid: u32) -> Self {
        Self {
            uid,
            vars: std::collections::BTreeMap::new(),
        }
    }

    pub(crate) fn set(mut self, name: &str, value: &str) -> Self {
        self.vars.insert(name.to_string(), OsString::from(value));
        self
    }
}

#[cfg(test)]
impl EnvSource for MapEnv {
    fn euid(&self) -> u32 {
        self.uid
    }

    fn lookup(&self, name: &str) -> Option<OsString> {
        self.vars.get(name).cloned()
    }

    fn pairs(&self) -> Vec<(String, String)> {
        self.vars
            .iter()
            .map(|(k, v)| (k.clone(), v.to_string_lossy().into_owned()))
            .collect()
    }
}

/// One loaded profile (the CLI-side wrapper around [`ProfileConfig`],
/// replacing the retired legacy `conf::ParsedConf`).
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct ParsedConf {
    /// The parsed profile configuration (profile name from the
    /// directory name; direct rules from `direct.allowlist`).
    pub profile: ProfileConfig,
}

/// A preflight failure: the exact stderr lines plus the exit class.
/// Nothing has run when this is returned (fail closed).
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum PreflightError {
    /// `require_nonroot` refused root (rc 1, ARC-25).
    RootRefused,
    /// The account could not be resolved at the lock stage (rc 1) —
    /// the frozen `engine_lock_path` die wording.
    LockAccountMissing(u32),
    /// The account could not be resolved at the conf stage (rc 1) —
    /// the frozen `confdir_default` die wording.
    ConfAccountMissing(u32),
    /// An account lookup failed some other way (rc 1) — no frozen
    /// wording exists for a broken passwd database mid-lookup.
    AccountLookup(String),
    /// `EGRESSLOCK_LOCK_WAIT` is not a non-negative integer (rc 1).
    LockWait(String),
    /// The engine lock could not be taken (rc 1) — contention names
    /// the holder; every other failure is fail-closed.
    Lock(String),
    /// The profile token failed the pre-join grammar (rc 2,
    /// EGL-325 n4).
    InvalidProfileToken(String),
    /// The profile token is `all` (rc 2, EGL-380).
    AllReserved,
    /// The profile token is `v6deny` (rc 2, EGL-573).
    V6DenyReserved,
    /// An unmigrated top-level legacy `*.conf` was found (rc 2, D4).
    LegacyFlatConf(Vec<String>),
    /// The legacy `*.conf` guard could not inspect the confdir (rc 1,
    /// fail closed — cannot prove no legacy configs exist).
    LegacyGuardRead { path: String, reason: String },
    /// The named `profile.conf` does not exist (rc 2).
    NamedConfMissing {
        /// The candidate path as displayed to the operator.
        candidate: String,
        /// The account confdir as displayed.
        confdir: String,
    },
    /// No profile directories exist under `<confdir>/profiles` (rc 2).
    NoConfs(String),
    /// A non-`NotFound` error reading `<confdir>/profiles` (rc 1).
    ProfilesRead { path: String, reason: String },
    /// A non-directory entry inside `<confdir>/profiles` (rc 2).
    ProfileEntryNotDir { path: String, profiles: String },
    /// The policy file exists but cannot be read due to permissions (rc 2).
    UnreadablePolicyFile(String),
    /// A policy file read failed for a non-permission reason (rc 1).
    PolicyRead { path: String, reason: String },
    /// `direct.allowlist` is a symlink/directory/special file (rc 2).
    DirectAllowlistKind { path: String, kind: String },
    /// The config failed to parse or failed a load-time rule (rc 2) —
    /// rendered without adding a frame.
    ConfParse(String),
}

impl PreflightError {
    /// The exact stderr lines, in order (no trailing newlines).
    #[must_use]
    pub fn lines(&self) -> Vec<String> {
        match self {
            Self::RootRefused => vec![
                "Error: egresslock must run as the account, not root — root's Podman store/netns is separate from every account's. Use 'sudo -iu ACCOUNT -- egresslock ...'."
                    .to_string(),
            ],
            Self::LockAccountMissing(uid) => vec![format!(
                "Error: cannot resolve the account home for the account lock (getent passwd {uid} returned nothing); refusing to run unserialized"
            )],
            Self::ConfAccountMissing(uid) => vec![format!(
                "Error: cannot resolve the account home for the config directory (getent passwd {uid} returned nothing); refusing to guess a config directory"
            )],
            Self::AccountLookup(reason) => vec![format!(
                "Error: cannot resolve the account for this command: {reason}"
            )],
            Self::LockWait(msg) | Self::Lock(msg) => msg.split('\n').map(str::to_string).collect(),
            Self::InvalidProfileToken(token) => vec![format!(
                "Error: invalid profile name '{token}' (expected [a-z0-9][a-z0-9-]*, 1-63 chars, must not start with '-')."
            )],
            Self::AllReserved => vec![
                "Error: profile name 'all' is reserved (the word is used by 'egresslock teardown all'); rename this profile and its conf file."
                    .to_string(),
            ],
            Self::V6DenyReserved => vec![
                "Error: profile name 'v6deny' is reserved (the name derives the shared IPv6-deny chain 'p_v6deny'); rename this profile and its conf file."
                    .to_string(),
            ],
            Self::LegacyFlatConf(lines) => lines.clone(),
            Self::LegacyGuardRead { path, reason } => vec![format!(
                "Error: cannot inspect the config directory '{path}' for legacy v0.15 profile configs: {reason}; refusing to continue (fail closed)"
            )],
            Self::NamedConfMissing { candidate, confdir } => vec![
                format!("Error: no profile config: '{candidate}' not found"),
                format!(
                    "Each profile lives in the account config directory as profiles/<name>/profile.conf (this account's config directory is '{confdir}'). If you expected a config to be found, make sure you are running as the dedicated account (not root) and that the profile directory is in place — 'egresslock init NAME' or 'egresslock-setup init --init-conf' creates them."
                ),
            ],
            Self::NoConfs(profiles) => vec![
                format!("Error: no profile config: no profiles in '{profiles}'"),
                format!(
                    "Checked '{profiles}' for profile directories (profiles/<name>/profile.conf). If you expected a config to be found, make sure you are running as the dedicated account (not root) and that the profile directory is in place — 'egresslock init NAME' or 'egresslock-setup init --init-conf' creates them."
                ),
            ],
            Self::ProfilesRead { path, reason } => vec![format!(
                "Error: cannot read the profiles directory '{path}': {reason}; refusing to continue (fail closed)"
            )],
            Self::ProfileEntryNotDir { path, profiles } => vec![
                format!("Error: profile entry '{path}' in '{profiles}' is not a directory"),
                "Each profile lives in '<confdir>/profiles/<name>/'; remove or fix the stray entry (fail closed)."
                    .to_string(),
            ],
            Self::UnreadablePolicyFile(path) => vec![format!(
                "Error: policy file cannot be read: {path} (check the file's permissions)"
            )],
            Self::PolicyRead { path, reason } => vec![format!(
                "Error: cannot read the policy file '{path}': {reason}"
            )],
            Self::DirectAllowlistKind { path, kind } => vec![format!(
                "Error: direct allowlist '{path}' is a {kind}, not a regular file; refusing (fail closed)"
            )],
            Self::ConfParse(rendered) => rendered.split('\n').map(str::to_string).collect(),
        }
    }

    /// The exit class: every config/usage refusal is rc 2, every
    /// account/lock/runtime failure is rc 1 (`fail closed`).
    #[must_use]
    pub const fn exit_code(&self) -> ExitCode {
        match self {
            Self::RootRefused
            | Self::LockAccountMissing(_)
            | Self::ConfAccountMissing(_)
            | Self::AccountLookup(_)
            | Self::LockWait(_)
            | Self::Lock(_)
            | Self::LegacyGuardRead { .. }
            | Self::ProfilesRead { .. }
            | Self::PolicyRead { .. } => ExitCode::FailClosed,
            Self::InvalidProfileToken(_)
            | Self::AllReserved
            | Self::V6DenyReserved
            | Self::LegacyFlatConf(_)
            | Self::NamedConfMissing { .. }
            | Self::NoConfs(_)
            | Self::ProfileEntryNotDir { .. }
            | Self::UnreadablePolicyFile(_)
            | Self::DirectAllowlistKind { .. }
            | Self::ConfParse(_) => ExitCode::Usage,
        }
    }
}

/// `require_nonroot` (`egresslock:1319`): refuse euid 0 unless
/// `EGRESSLOCK_ALLOW_ROOT` is exactly `1` (ARC-25).
///
/// # Errors
/// [`PreflightError::RootRefused`] — rc 1, nothing ran.
pub fn require_nonroot(env: &dyn EnvSource) -> Result<(), PreflightError> {
    let allow_root = env
        .lookup("EGRESSLOCK_ALLOW_ROOT")
        .is_some_and(|v| v == *std::ffi::OsStr::new("1"));
    if env.euid() == 0 && !allow_root {
        return Err(PreflightError::RootRefused);
    }
    Ok(())
}

/// Which lock class a verb takes (`egresslock:12186-12190`).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum VerbLock {
    /// Mutators + `init` + `teardown`: exclusive, default wait 30 s.
    Mutator,
    /// `verify` / `verify --ensured`: shared, default wait 5 s,
    /// degrade to lock-free on a writer's timeout.
    Verify,
    /// `list`, `network`, `proxy-env`, `rules`, `allowlist`,
    /// `allowlist-direct`, `denied`, `doctor`, `build-gateway`: no
    /// lock, and no account resolution at this stage.
    None,
}

/// The verb → lock-class table (`egresslock:12186-12190`).
#[must_use]
pub fn verb_lock(verb: &str) -> VerbLock {
    match verb {
        "ensure" | "allow" | "disallow" | "allow-direct" | "disallow-direct" | "allow-host"
        | "disallow-host" | "drop-unauthorized" | "teardown" | "init" => VerbLock::Mutator,
        "verify" => VerbLock::Verify,
        _ => VerbLock::None,
    }
}

/// Which stage needs the account first — it decides the die wording
/// (the frozen engine resolves the account lazily, once per run).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum AccountStage {
    /// `acquire_engine_lock` → `engine_lock_path`.
    Lock,
    /// `resolve_conf_for` → `confdir_default`.
    Conf,
}

/// Resolve the account the command runs for, with the stage's die
/// wording (`engine_lock_path` / `confdir_default`).
///
/// # Errors
/// rc 1 with the exact frozen line, or an honest lookup failure.
pub fn resolve_account(
    env: &dyn EnvSource,
    stage: AccountStage,
) -> Result<AccountIdentity, PreflightError> {
    let other = |err: &SysError| PreflightError::AccountLookup(err.to_string());
    match resolve_engine_account(|name| env.lookup(name)) {
        Ok(account) => Ok(account),
        Err(SysError::AccountNotFound(uid)) => match stage {
            AccountStage::Lock => Err(PreflightError::LockAccountMissing(uid)),
            AccountStage::Conf => Err(PreflightError::ConfAccountMissing(uid)),
        },
        Err(err) => Err(other(&err)),
    }
}

/// A held engine lock. Dropping the guard releases it; the caller
/// keeps the value alive for the whole verb run.
#[derive(Debug)]
pub enum AccountLock {
    /// Exclusive (mutator) hold.
    Exclusive(EngineLockGuard),
    /// Shared (`verify`) hold.
    Shared(EngineLockGuard),
    /// A writer outlasted the 5 s wait: proceed strictly read-only.
    DegradedUnlocked,
}

/// `acquire_engine_lock` (`egresslock:12183-12224`): verb-keyed mode
/// and wait, fail closed on contention. A holder record that cannot
/// be written is diagnostic-only: its `warning:` line is printed to
/// `stderr` here, exactly where the frozen engine prints it inside
/// the acquisition (EGL-391-D2) — the lock stays held. Lock-free
/// verbs resolve nothing and take nothing.
///
/// # Errors
/// rc 1 — an invalid `EGRESSLOCK_LOCK_WAIT`, an unresolvable account,
/// or a lock failure (contention names the holder).
pub fn acquire_engine_lock(
    env: &dyn EnvSource,
    verb: &str,
    stderr: &mut dyn Write,
) -> Result<Option<AccountLock>, PreflightError> {
    let class = verb_lock(verb);
    if class == VerbLock::None {
        // Bash `*) return 0` — no account resolution here.
        return Ok(None);
    }
    let purpose = match class {
        VerbLock::Mutator => LockPurpose::Mutator,
        VerbLock::Verify => LockPurpose::Verify,
        VerbLock::None => unreachable!("handled above"),
    };
    // The wait parses before the account lookup, matching Bash order.
    let wait_secs = parse_lock_wait_secs(env.lookup("EGRESSLOCK_LOCK_WAIT").as_deref(), purpose)
        .map_err(|err| PreflightError::LockWait(err.to_string()))?;
    let account = resolve_account(env, AccountStage::Lock)?;
    match class {
        VerbLock::Mutator => {
            let outcome = acquire_exclusive_lock_for_account(&account, wait_secs)
                .map_err(|err: LockError| PreflightError::Lock(err.to_string()))?;
            // Exclusive acquires never degrade (the shared-only
            // degradation path is verify's). The holder record
            // warning is diagnostic (EGL-391-D2): print and keep — a
            // failed stderr write never aborts the run (Bash `|| true`).
            let ExclusiveLockOutcome::Held { guard, warning } = outcome;
            if let Some(warning) = &warning {
                let _ = writeln!(stderr, "{}", warning.to_stderr_line());
            }
            Ok(Some(AccountLock::Exclusive(guard)))
        }
        VerbLock::Verify => {
            let outcome = acquire_verify_lock_for_account(&account, wait_secs)
                .map_err(|err: LockError| PreflightError::Lock(err.to_string()))?;
            Ok(Some(match outcome {
                VerifyLockOutcome::Held { guard, warning } => {
                    // Diagnostic-only, EGL-391-D2 (Bash `|| true`).
                    if let Some(warning) = &warning {
                        let _ = writeln!(stderr, "{}", warning.to_stderr_line());
                    }
                    AccountLock::Shared(guard)
                }
                VerifyLockOutcome::DegradedUnlocked => AccountLock::DegradedUnlocked,
            }))
        }
        VerbLock::None => unreachable!("handled above"),
    }
}

/// The account confdir (`confdir_default`, EGL-325):
/// `<passwd-home>/.config/egresslock`.
#[must_use]
pub fn confdir_for(account: &AccountIdentity) -> PathBuf {
    account.home.join(".config/egresslock")
}

/// The aggregate disclosure mode (EGL-563-D2): `list` and
/// `verify --ensured` print the count; `verify all` and
/// `ensure all` print the resolved profile names.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum NamesMode {
    /// `(N profiles)`.
    Count,
    /// `(N profiles: a, b)` / `(1 profile: a)`, falling back to the
    /// count when a basename is not a usable profile name.
    Names,
}

impl NamesMode {
    /// `aggregate_configs`'s second argument.
    #[must_use]
    pub const fn bash_arg(self) -> &'static str {
        match self {
            Self::Count => "",
            Self::Names => "names",
        }
    }
}

/// Run the D4 legacy flat `*.conf` guard before any profile scan/load.
fn legacy_guard(
    confdir: &Path,
    guard: &mut crate::cmds::common::LegacyGuard<'_>,
) -> Result<(), PreflightError> {
    match guard.check(confdir) {
        Ok(Some(refusal)) => {
            let mut lines = Vec::new();
            if let Some(warning) = refusal.warning {
                lines.push(warning);
            }
            lines.extend(refusal.lines);
            Err(PreflightError::LegacyFlatConf(lines))
        }
        Ok(None) => Ok(()),
        Err(err) => Err(PreflightError::LegacyGuardRead {
            path: confdir.display().to_string(),
            reason: err.to_string(),
        }),
    }
}

/// Map the existing profile-token refusal classes (shared by named and
/// aggregate scans).
fn profile_name_for(profile: &str) -> Result<ProfileName, PreflightError> {
    if !crate::argv::profile_token_ok(profile) {
        return Err(PreflightError::InvalidProfileToken(profile.to_string()));
    }
    if profile == "all" {
        return Err(PreflightError::AllReserved);
    }
    if profile == "v6deny" {
        return Err(PreflightError::V6DenyReserved);
    }
    ProfileName::from_str(profile).map_err(|err| match err {
        ProfileNameError::Reserved => PreflightError::InvalidProfileToken(profile.to_string()),
        ProfileNameError::Syntax => PreflightError::InvalidProfileToken(profile.to_string()),
    })
}

/// Read one `direct.allowlist` if present (EGL-795 D2): genuine
/// `NotFound` means zero direct rules; a symlink, directory, special
/// file, permission refusal, read error, or malformed syntax is
/// refused fail-closed.
fn load_direct_allowlist(
    confdir: &Path,
    profile: &ProfileName,
) -> Result<Vec<DirectRule>, PreflightError> {
    let path = crate::cmds::common::direct_allowlist_path(confdir, profile.as_str());
    let display = path.display().to_string();
    let meta = match fs::symlink_metadata(&path) {
        Ok(meta) => meta,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(err) if err.kind() == io::ErrorKind::PermissionDenied => {
            return Err(PreflightError::UnreadablePolicyFile(display));
        }
        Err(err) => {
            return Err(PreflightError::PolicyRead {
                path: display,
                reason: err.to_string(),
            });
        }
    };
    let file_type = meta.file_type();
    if file_type.is_symlink() {
        return Err(PreflightError::DirectAllowlistKind {
            path: display,
            kind: "symbolic link".to_owned(),
        });
    }
    if !file_type.is_file() {
        let kind = if file_type.is_dir() {
            "directory".to_owned()
        } else {
            "special file".to_owned()
        };
        return Err(PreflightError::DirectAllowlistKind {
            path: display,
            kind,
        });
    }
    let bytes = match fs::read(&path) {
        Ok(bytes) => bytes,
        Err(err) if err.kind() == io::ErrorKind::PermissionDenied => {
            return Err(PreflightError::UnreadablePolicyFile(display));
        }
        Err(err) => {
            return Err(PreflightError::PolicyRead {
                path: display,
                reason: err.to_string(),
            });
        }
    };
    parse_direct_allowlist(&bytes, &display)
        .map(|entries| entries.into_iter().map(|entry| entry.rule).collect())
        .map_err(|err| PreflightError::ConfParse(err.render()))
}

/// Load one named profile's `profile.conf` + optional `direct.allowlist`.
fn load_named_profile(confdir: &Path, profile: &ProfileName) -> Result<ParsedConf, PreflightError> {
    let candidate = crate::cmds::common::profile_conf_path(confdir, profile.as_str());
    let display = candidate.display().to_string();
    let confdir_display = confdir.display().to_string();
    let present = fs::metadata(&candidate)
        .map(|meta| meta.is_file())
        .unwrap_or(false);
    if !present {
        return Err(PreflightError::NamedConfMissing {
            candidate: display,
            confdir: confdir_display,
        });
    }
    let bytes = read_conf_bytes(&candidate, &display)?;
    let parsed = parse_profile_conf_bytes(&bytes, profile.clone(), &display)
        .map_err(|err| PreflightError::ConfParse(err.render()))?;
    let direct_rules = load_direct_allowlist(confdir, profile)?;
    Ok(ParsedConf {
        profile: parsed.into_profile_config(direct_rules),
    })
}

/// Reload one profile after a direct-allowlist mutation (the allow/
/// disallow re-ensure tail, EGL-795 D6): reads `profile.conf` plus the
/// fresh `direct.allowlist` with no disclosure line. Errors render as
/// their stderr lines joined with newlines (already `Error: `-prefixed
/// where applicable).
pub(crate) fn reload_named_profile(
    confdir: &Path,
    profile: &ProfileName,
) -> Result<ParsedConf, String> {
    load_named_profile(confdir, profile).map_err(|err| err.lines().join("\n"))
}

/// `probe_named_conf` (EGL-795 D3): grammar + reserved refusals
/// pre-join, D4 legacy guard, the `using config` disclosure, then a
/// fail-closed load of `profile.conf` + optional `direct.allowlist`.
///
/// # Errors
/// rc 2 for every config/usage refusal, rc 1 for an honest read
/// failure.
pub fn probe_named_conf(
    confdir: &Path,
    profile: &str,
    _scope_prefix: &str,
    stderr: &mut dyn Write,
) -> Result<ParsedConf, PreflightError> {
    let mut guard = crate::cmds::common::LegacyGuard::Relative;
    probe_named_conf_with_guard(confdir, profile, _scope_prefix, &mut guard, stderr)
}

/// [`probe_named_conf`] with an explicit D4 legacy-guard context (the
/// engine threads its EGL-556 share-root chain here).
pub(crate) fn probe_named_conf_with_guard(
    confdir: &Path,
    profile: &str,
    _scope_prefix: &str,
    guard: &mut crate::cmds::common::LegacyGuard<'_>,
    stderr: &mut dyn Write,
) -> Result<ParsedConf, PreflightError> {
    // EGL-325 n4: validate BEFORE the confdir join.
    let profile_name = profile_name_for(profile)?;
    legacy_guard(confdir, guard)?;
    let candidate = crate::cmds::common::profile_conf_path(confdir, profile_name.as_str());
    let display = candidate.display().to_string();
    let confdir_display = confdir.display().to_string();
    // `[[ -f "$candidate" ]]` parity: any stat failure is "missing".
    let present = fs::metadata(&candidate)
        .map(|meta| meta.is_file())
        .unwrap_or(false);
    if !present {
        return Err(PreflightError::NamedConfMissing {
            candidate: display,
            confdir: confdir_display,
        });
    }
    // EGL-117-D1: exactly one disclosure line, stderr, every time.
    writeln!(stderr, "using config {display}").map_err(|e| PreflightError::PolicyRead {
        path: display.clone(),
        reason: e.to_string(),
    })?;
    let bytes = read_conf_bytes(&candidate, &display)?;
    let parsed = parse_profile_conf_bytes(&bytes, profile_name.clone(), &display)
        .map_err(|err| PreflightError::ConfParse(err.render()))?;
    let direct_rules = load_direct_allowlist(confdir, &profile_name)?;
    Ok(ParsedConf {
        profile: parsed.into_profile_config(direct_rules),
    })
}

/// Read a policy file's bytes with the unreadable-permission mapping.
fn read_conf_bytes(path: &Path, display: &str) -> Result<Vec<u8>, PreflightError> {
    match fs::File::open(path) {
        Ok(mut file) => {
            let mut bytes = Vec::new();
            match std::io::Read::read_to_end(&mut file, &mut bytes) {
                Ok(_) => Ok(bytes),
                Err(e) => Err(PreflightError::PolicyRead {
                    path: display.to_string(),
                    reason: e.to_string(),
                }),
            }
        }
        Err(e) if e.kind() == io::ErrorKind::PermissionDenied => {
            Err(PreflightError::UnreadablePolicyFile(display.to_string()))
        }
        Err(e) => Err(PreflightError::PolicyRead {
            path: display.to_string(),
            reason: e.to_string(),
        }),
    }
}

/// `aggregate_configs` (EGL-795 D3): D4 legacy guard, scan
/// `<confdir>/profiles/` for non-dotfile directories in LC_ALL=C byte
/// order, one disclosure line, then fail-closed loads of each
/// directory's `profile.conf` + optional `direct.allowlist`.
///
/// # Errors
/// rc 2 when no profiles exist or any load/name fails; rc 1 for an
/// honest directory/read failure.
pub fn aggregate_configs(
    confdir: &Path,
    mode: NamesMode,
    _scope_prefix: &str,
    stderr: &mut dyn Write,
) -> Result<Vec<ParsedConf>, PreflightError> {
    let mut guard = crate::cmds::common::LegacyGuard::Relative;
    aggregate_configs_with_guard(confdir, mode, _scope_prefix, &mut guard, stderr)
}

/// [`aggregate_configs`] with an explicit D4 legacy-guard context.
pub(crate) fn aggregate_configs_with_guard(
    confdir: &Path,
    mode: NamesMode,
    _scope_prefix: &str,
    guard: &mut crate::cmds::common::LegacyGuard<'_>,
    stderr: &mut dyn Write,
) -> Result<Vec<ParsedConf>, PreflightError> {
    legacy_guard(confdir, guard)?;
    let profiles = crate::cmds::common::profiles_dir(confdir);
    let profiles_display = profiles.display().to_string();
    let entries = match fs::read_dir(&profiles) {
        Ok(read) => read,
        Err(err) if err.kind() == io::ErrorKind::NotFound => {
            return Err(PreflightError::NoConfs(profiles_display));
        }
        Err(err) => {
            return Err(PreflightError::ProfilesRead {
                path: profiles_display,
                reason: err.to_string(),
            });
        }
    };
    let mut dirs: Vec<(String, PathBuf)> = Vec::new();
    for entry in entries {
        let entry = entry.map_err(|err| PreflightError::ProfilesRead {
            path: profiles_display.clone(),
            reason: err.to_string(),
        })?;
        let raw_name = entry.file_name();
        if raw_name.as_encoded_bytes().starts_with(b".") {
            continue;
        }
        let path = entry.path();
        match fs::metadata(&path) {
            Ok(meta) if meta.is_dir() => {}
            Ok(_) => {
                return Err(PreflightError::ProfileEntryNotDir {
                    path: path.display().to_string(),
                    profiles: profiles_display.clone(),
                });
            }
            Err(err) if err.kind() == io::ErrorKind::NotFound => {
                // Dangling symlink inside profiles/.
                return Err(PreflightError::ProfileEntryNotDir {
                    path: path.display().to_string(),
                    profiles: profiles_display.clone(),
                });
            }
            Err(err) => {
                return Err(PreflightError::ProfilesRead {
                    path: path.display().to_string(),
                    reason: err.to_string(),
                });
            }
        }
        let name = raw_name.to_string_lossy().into_owned();
        dirs.push((name, path));
    }
    dirs.sort_by(|a, b| a.0.cmp(&b.0));
    if dirs.is_empty() {
        return Err(PreflightError::NoConfs(profiles_display));
    }

    // EGL-563-D2 / EGL-795: the names mode lists the resolved profiles,
    // unless a basename is not a usable profile name (fallback to count).
    let disclosure = match mode {
        NamesMode::Count => {
            format!(
                "using configs in {profiles_display} ({} profiles)",
                dirs.len()
            )
        }
        NamesMode::Names => {
            let mut names: Vec<String> = Vec::new();
            let mut usable = true;
            for (name, _) in &dirs {
                if crate::argv::profile_token_ok(name) && name != "all" {
                    names.push(name.clone());
                } else {
                    usable = false;
                    break;
                }
            }
            if usable {
                if names.len() == 1 {
                    format!(
                        "using configs in {profiles_display} (1 profile: {})",
                        names[0]
                    )
                } else {
                    format!(
                        "using configs in {profiles_display} ({} profiles: {})",
                        names.len(),
                        names.join(", ")
                    )
                }
            } else {
                format!(
                    "using configs in {profiles_display} ({} profiles)",
                    dirs.len()
                )
            }
        }
    };
    writeln!(stderr, "{disclosure}").map_err(|e| PreflightError::PolicyRead {
        path: profiles_display.clone(),
        reason: e.to_string(),
    })?;

    let mut parsed: Vec<ParsedConf> = Vec::with_capacity(dirs.len());
    for (name, _) in &dirs {
        let profile_name = profile_name_for(name)?;
        parsed.push(load_named_profile(confdir, &profile_name)?);
    }
    Ok(parsed)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;
    use std::fs;
    use std::os::unix::fs::PermissionsExt;

    #[derive(Clone, Debug, Default)]
    struct TestEnv {
        uid: u32,
        vars: BTreeMap<String, OsString>,
    }

    impl TestEnv {
        fn new(uid: u32) -> Self {
            Self {
                uid,
                vars: BTreeMap::new(),
            }
        }

        fn set(mut self, name: &str, value: &str) -> Self {
            self.vars.insert(name.to_string(), OsString::from(value));
            self
        }
    }

    impl EnvSource for TestEnv {
        fn euid(&self) -> u32 {
            self.uid
        }

        fn lookup(&self, name: &str) -> Option<OsString> {
            self.vars.get(name).cloned()
        }

        fn pairs(&self) -> Vec<(String, String)> {
            self.vars
                .iter()
                .map(|(k, v)| (k.clone(), v.to_string_lossy().into_owned()))
                .collect()
        }
    }

    fn render(err: &PreflightError) -> String {
        let mut out = String::new();
        for line in err.lines() {
            out.push_str(&line);
            out.push('\n');
        }
        out
    }

    fn tempdir(tag: &str) -> PathBuf {
        let dir =
            std::env::temp_dir().join(format!("egl684-preflight-{tag}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn scope() -> String {
        "as the account: ".to_string()
    }

    const MAIN_CONF: &str = "schema = 1\n\n[network]\nsubnet = 10.100.0.0/24\ngateway_ip = 10.100.0.2\ngateway_port = 3128\n\n[gateway]\nread_timeout = 30\n\n[policy]\n";

    fn write_profile(confdir: &Path, name: &str, conf: &str) -> PathBuf {
        let dir = confdir.join("profiles").join(name);
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join("profile.conf"), conf).unwrap();
        dir
    }

    fn write_conf(confdir: &Path, name: &str, conf: &str) {
        let _ = write_profile(confdir, name, conf);
    }

    // --- require_nonroot -----------------------------------------------

    #[test]
    fn root_is_refused_unless_the_escape_hatch_is_exact() {
        assert_eq!(
            render(&require_nonroot(&TestEnv::new(0)).unwrap_err()),
            "Error: egresslock must run as the account, not root — root's Podman store/netns is separate from every account's. Use 'sudo -iu ACCOUNT -- egresslock ...'.\n"
        );
        assert_eq!(
            require_nonroot(&TestEnv::new(0).set("EGRESSLOCK_ALLOW_ROOT", "1")).unwrap(),
            ()
        );
        assert!(require_nonroot(&TestEnv::new(0).set("EGRESSLOCK_ALLOW_ROOT", "true")).is_err());
        assert!(require_nonroot(&TestEnv::new(1000)).is_ok());
    }

    // --- verb lock table -------------------------------------------------

    #[test]
    fn the_verb_lock_table_matches_the_bash_classes() {
        for verb in [
            "ensure",
            "allow",
            "disallow",
            "allow-direct",
            "disallow-direct",
            "allow-host",
            "disallow-host",
            "drop-unauthorized",
            "teardown",
            "init",
        ] {
            assert_eq!(verb_lock(verb), VerbLock::Mutator, "{verb}");
        }
        assert_eq!(verb_lock("verify"), VerbLock::Verify);
        for verb in [
            "list",
            "network",
            "proxy-env",
            "rules",
            "allowlist",
            "allowlist-direct",
            "denied",
            "doctor",
            "build-gateway",
        ] {
            assert_eq!(verb_lock(verb), VerbLock::None, "{verb}");
        }
    }

    // --- lock account stage ------------------------------------------------

    #[test]
    fn an_unresolvable_account_dies_with_the_stage_wording() {
        let uid = egl_sys::process::effective_uid();
        let home = tempdir("missing-home");
        let env = TestEnv::new(uid)
            .set("EGRESSLOCK_KIT_ALLOW_NON_ROOT", "1")
            .set(
                "ARCMOCK_PASSWD_MISSING",
                home.join("nonexistent").to_str().unwrap(),
            );
        let lock_err = resolve_account(&env, AccountStage::Lock).unwrap_err();
        assert_eq!(
            render(&lock_err),
            format!(
                "Error: cannot resolve the account home for the account lock (getent passwd {uid} returned nothing); refusing to run unserialized\n"
            )
        );
        assert_eq!(lock_err.exit_code(), ExitCode::FailClosed);
        let conf_err = resolve_account(&env, AccountStage::Conf).unwrap_err();
        assert_eq!(
            render(&conf_err),
            format!(
                "Error: cannot resolve the account home for the config directory (getent passwd {uid} returned nothing); refusing to guess a config directory\n"
            )
        );
        assert_eq!(conf_err.exit_code(), ExitCode::FailClosed);
    }

    #[test]
    fn the_lock_takes_kit_test_accounts_and_waits() {
        let home = tempdir("lock-home");
        let env = TestEnv::new(1000)
            .set("EGRESSLOCK_KIT_ALLOW_NON_ROOT", "1")
            .set("ARCMOCK_PASSWD_HOME", home.to_str().unwrap());
        let held = acquire_engine_lock(&env, "network", &mut Vec::new()).unwrap();
        assert!(held.is_none(), "network takes no lock");
        let held = acquire_engine_lock(&env, "ensure", &mut Vec::new()).unwrap();
        assert!(held.is_some(), "ensure takes the exclusive lock");
        let env_bad_wait = TestEnv::new(1000)
            .set("EGRESSLOCK_KIT_ALLOW_NON_ROOT", "1")
            .set("ARCMOCK_PASSWD_HOME", home.to_str().unwrap())
            .set("EGRESSLOCK_LOCK_WAIT", "soon");
        let err = acquire_engine_lock(&env_bad_wait, "ensure", &mut Vec::new()).unwrap_err();
        assert_eq!(
            render(&err),
            "Error: EGRESSLOCK_LOCK_WAIT must be a non-negative integer number of seconds (got 'soon')\n"
        );
        assert_eq!(err.exit_code(), ExitCode::FailClosed);
    }

    // --- probe_named_conf ---------------------------------------------------

    #[test]
    fn probe_named_conf_refuses_before_the_join() {
        let dir = tempdir("probe");
        write_conf(&dir, "main", MAIN_CONF);
        let mut stderr = Vec::new();
        let err = probe_named_conf(&dir, "../other/secret", &scope(), &mut stderr).unwrap_err();
        assert_eq!(
            render(&err),
            "Error: invalid profile name '../other/secret' (expected [a-z0-9][a-z0-9-]*, 1-63 chars, must not start with '-').\n"
        );
        // EGL-811: 63-byte names pass the token boundary; 64 and 256 fail
        // with the canonical refusal (before the conf lookup/join).
        let max = "p".repeat(63);
        let over = "p".repeat(64);
        let huge = "p".repeat(256);
        assert!(
            !render(&probe_named_conf(&dir, &max, &scope(), &mut stderr).unwrap_err())
                .contains("invalid profile name"),
            "63-byte token passes syntax (lookup failure is not a syntax refusal)"
        );
        for bad in [&over, &huge] {
            assert_eq!(
                render(&probe_named_conf(&dir, bad, &scope(), &mut stderr).unwrap_err()),
                format!(
                    "Error: invalid profile name '{bad}' (expected [a-z0-9][a-z0-9-]*, 1-63 chars, must not start with '-').\n"
                )
            );
        }
        assert!(stderr.is_empty(), "no disclosure for a refused token");
        assert_eq!(
            render(&probe_named_conf(&dir, "all", &scope(), &mut stderr).unwrap_err()),
            "Error: profile name 'all' is reserved (the word is used by 'egresslock teardown all'); rename this profile and its conf file.\n"
        );
        assert_eq!(
            render(&probe_named_conf(&dir, "v6deny", &scope(), &mut stderr).unwrap_err()),
            "Error: profile name 'v6deny' is reserved (the name derives the shared IPv6-deny chain 'p_v6deny'); rename this profile and its conf file.\n"
        );
        assert_eq!(err.exit_code(), ExitCode::Usage);
    }

    #[test]
    fn probe_named_conf_discloses_then_loads_profile_and_optional_direct() {
        let dir = tempdir("probe-load");
        let pdir = write_profile(&dir, "main", MAIN_CONF);
        let mut stderr = Vec::new();
        let parsed = probe_named_conf(&dir, "main", &scope(), &mut stderr).unwrap();
        assert_eq!(parsed.profile.name.as_str(), "main");
        assert_eq!(parsed.profile.read_timeout_secs, 30);
        assert!(parsed.profile.direct_rules.is_empty());
        assert_eq!(
            String::from_utf8(stderr).unwrap(),
            format!("using config {}\n", pdir.join("profile.conf").display())
        );

        // direct.allowlist is optional on read; present -> loaded rules.
        fs::write(
            pdir.join("direct.allowlist"),
            b"api.example.com:443 project=ci#comment\n10.0.0.5:8443\n",
        )
        .unwrap();
        let parsed = probe_named_conf(&dir, "main", &scope(), &mut Vec::new()).unwrap();
        assert_eq!(parsed.profile.direct_rules.len(), 2);
        assert_eq!(
            parsed.profile.direct_rules[0].to_string(),
            "allow-host api.example.com:443"
        );
    }

    #[test]
    fn a_missing_conf_prints_the_two_line_message() {
        let dir = tempdir("probe-missing");
        let mut stderr = Vec::new();
        let err = probe_named_conf(&dir, "main", &scope(), &mut stderr).unwrap_err();
        let out = render(&err);
        let want = format!(
            "Error: no profile config: '{}' not found\nEach profile lives in the account config directory as profiles/<name>/profile.conf (this account's config directory is '{}'). If you expected a config to be found, make sure you are running as the dedicated account (not root) and that the profile directory is in place — 'egresslock init NAME' or 'egresslock-setup init --init-conf' creates them.\n",
            dir.join("profiles/main/profile.conf").display(),
            dir.display()
        );
        assert_eq!(out, want);
        assert_eq!(err.exit_code(), ExitCode::Usage);
        assert!(stderr.is_empty());
    }

    #[test]
    fn an_unreadable_conf_is_rc_2_after_the_disclosure() {
        let dir = tempdir("probe-unreadable");
        let pdir = write_profile(&dir, "main", MAIN_CONF);
        let conf = pdir.join("profile.conf");
        fs::set_permissions(&conf, fs::Permissions::from_mode(0o000)).unwrap();
        let mut stderr = Vec::new();
        if !nobody_can_read(&conf) {
            let err = probe_named_conf(&dir, "main", &scope(), &mut stderr).unwrap_err();
            assert_eq!(
                render(&err),
                format!(
                    "Error: policy file cannot be read: {} (check the file's permissions)\n",
                    conf.display()
                )
            );
            assert_eq!(err.exit_code(), ExitCode::Usage);
            assert_eq!(
                String::from_utf8(stderr).unwrap(),
                format!("using config {}\n", conf.display())
            );
        }
    }

    fn nobody_can_read(conf: &Path) -> bool {
        fs::File::open(conf).is_ok()
    }

    #[test]
    fn a_malformed_conf_is_rc_2_with_the_line_attributed_detail() {
        let dir = tempdir("probe-bad");
        let pdir = write_profile(&dir, "main", "schema = 2\n[network]\n");
        let conf = pdir.join("profile.conf");
        let mut stderr = Vec::new();
        let err = probe_named_conf(&dir, "main", &scope(), &mut stderr).unwrap_err();
        let out = render(&err);
        assert!(
            out.starts_with(&format!("Error: {}:1: ", conf.display())),
            "{out}"
        );
        assert!(out.contains("offending line: schema = 2"), "{out}");
        assert_eq!(err.exit_code(), ExitCode::Usage);
        assert_eq!(
            String::from_utf8(stderr).unwrap(),
            format!("using config {}\n", conf.display())
        );
    }

    #[test]
    fn direct_allowlist_special_files_fail_closed() {
        let dir = tempdir("direct-kinds");
        let pdir = write_profile(&dir, "main", MAIN_CONF);
        let direct = pdir.join("direct.allowlist");
        // Symlink (even to a regular file) is refused.
        fs::write(dir.join("target"), b"example.com:443\n").unwrap();
        std::os::unix::fs::symlink(dir.join("target"), &direct).unwrap();
        let err = probe_named_conf(&dir, "main", &scope(), &mut Vec::new()).unwrap_err();
        assert_eq!(
            render(&err),
            format!(
                "Error: direct allowlist '{}' is a symbolic link, not a regular file; refusing (fail closed)\n",
                direct.display()
            )
        );
        assert_eq!(err.exit_code(), ExitCode::Usage);
        fs::remove_file(&direct).unwrap();
        // Directory is refused.
        fs::create_dir(&direct).unwrap();
        let err = probe_named_conf(&dir, "main", &scope(), &mut Vec::new()).unwrap_err();
        assert!(matches!(err, PreflightError::DirectAllowlistKind { .. }));
        assert_eq!(err.exit_code(), ExitCode::Usage);
        fs::remove_dir(&direct).unwrap();
        // Malformed direct.allowlist is rc2 with the line-attributed render.
        fs::write(&direct, "example.com\n").unwrap();
        let err = probe_named_conf(&dir, "main", &scope(), &mut Vec::new()).unwrap_err();
        assert!(matches!(err, PreflightError::ConfParse(_)));
        assert!(render(&err).contains("HOST:PORT"), "{}", render(&err));
        assert_eq!(err.exit_code(), ExitCode::Usage);
    }

    #[test]
    fn legacy_top_level_conf_guard_fails_closed_before_scan() {
        let dir = tempdir("legacy-guard");
        write_conf(&dir, "main", MAIN_CONF);
        fs::write(dir.join("main.conf"), b"legacy\n").unwrap();
        std::os::unix::fs::symlink(dir.join("gone"), dir.join("dangling.conf")).unwrap();
        let mut stderr = Vec::new();
        let err = probe_named_conf(&dir, "main", &scope(), &mut stderr).unwrap_err();
        assert!(matches!(err, PreflightError::LegacyFlatConf(_)));
        assert_eq!(err.exit_code(), ExitCode::Usage);
        assert!(stderr.is_empty(), "no disclosure on guard refusal");
        let out = render(&err);
        assert!(
            out.starts_with(&format!(
                "Error: unmigrated v0.15 profile config(s) in '{}': dangling.conf, main.conf\n",
                dir.display()
            )),
            "{out}"
        );
        assert!(out.contains("scripts/migrate-v015-to-v016.sh"), "{out}");
        assert!(
            out.ends_with("  Nothing was changed (fail closed).\n"),
            "{out}"
        );
        // A directory ending .conf is not a legacy config.
        let dir2 = tempdir("legacy-guard-dir");
        write_conf(&dir2, "main", MAIN_CONF);
        fs::create_dir(dir2.join("dir.conf")).unwrap();
        assert!(probe_named_conf(&dir2, "main", &scope(), &mut Vec::new()).is_ok());
    }

    // --- aggregate_configs ---------------------------------------------------

    #[test]
    fn an_empty_confdir_is_the_two_line_aggregate_error() {
        let dir = tempdir("agg-empty");
        let mut stderr = Vec::new();
        let err = aggregate_configs(&dir, NamesMode::Count, &scope(), &mut stderr).unwrap_err();
        let out = render(&err);
        let profiles = dir.join("profiles");
        let want = format!(
            "Error: no profile config: no profiles in '{}'\nChecked '{}' for profile directories (profiles/<name>/profile.conf). If you expected a config to be found, make sure you are running as the dedicated account (not root) and that the profile directory is in place — 'egresslock init NAME' or 'egresslock-setup init --init-conf' creates them.\n",
            profiles.display(),
            profiles.display()
        );
        assert_eq!(out, want);
        assert_eq!(err.exit_code(), ExitCode::Usage);
        // An existing but empty profiles dir is the same NoConfs error.
        fs::create_dir_all(&profiles).unwrap();
        let err = aggregate_configs(&dir, NamesMode::Count, &scope(), &mut stderr).unwrap_err();
        assert!(matches!(err, PreflightError::NoConfs(_)));
    }

    #[test]
    fn aggregate_discloses_counts_and_names_in_byte_order() {
        let dir = tempdir("agg-mode");
        write_conf(
            &dir,
            "b",
            "schema = 1\n[network]\nsubnet = 10.101.0.0/24\ngateway_ip = 10.101.0.2\ngateway_port = 3128\n",
        );
        write_conf(
            &dir,
            "a",
            "schema = 1\n[network]\nsubnet = 10.100.0.0/24\ngateway_ip = 10.100.0.2\ngateway_port = 3128\n",
        );
        // Dotfile dir is invisible; a directory named `z.conf` is a
        // valid profile name? It contains a dot -> invalid profile token
        // only if loaded, so use a dotfile instead here.
        fs::create_dir(dir.join("profiles/.hidden")).unwrap();

        let mut stderr = Vec::new();
        let confs = aggregate_configs(&dir, NamesMode::Count, &scope(), &mut stderr).unwrap();
        assert_eq!(confs.len(), 2);
        assert_eq!(confs[0].profile.name.as_str(), "a");
        assert_eq!(confs[1].profile.name.as_str(), "b");
        let profiles = dir.join("profiles");
        assert_eq!(
            String::from_utf8(stderr).unwrap(),
            format!("using configs in {} (2 profiles)\n", profiles.display())
        );

        let mut stderr = Vec::new();
        aggregate_configs(&dir, NamesMode::Names, &scope(), &mut stderr).unwrap();
        assert_eq!(
            String::from_utf8(stderr).unwrap(),
            format!(
                "using configs in {} (2 profiles: a, b)\n",
                profiles.display()
            )
        );
    }

    #[test]
    fn one_conf_prints_the_singular_names_form() {
        let dir = tempdir("agg-one");
        write_conf(&dir, "main", MAIN_CONF);
        let mut stderr = Vec::new();
        aggregate_configs(&dir, NamesMode::Names, &scope(), &mut stderr).unwrap();
        assert_eq!(
            String::from_utf8(stderr).unwrap(),
            format!(
                "using configs in {} (1 profile: main)\n",
                dir.join("profiles").display()
            )
        );
    }

    #[test]
    fn an_unusable_dirname_falls_back_to_the_count() {
        let dir = tempdir("agg-fallback");
        write_conf(&dir, "main", MAIN_CONF);
        write_conf(&dir, "Other", MAIN_CONF);
        let mut stderr = Vec::new();
        let err = aggregate_configs(&dir, NamesMode::Names, &scope(), &mut stderr).unwrap_err();
        assert_eq!(err.exit_code(), ExitCode::Usage);
        assert_eq!(
            String::from_utf8(stderr).unwrap(),
            format!(
                "using configs in {} (2 profiles)\n",
                dir.join("profiles").display()
            )
        );
        assert!(matches!(err, PreflightError::InvalidProfileToken(_)));
    }

    #[test]
    fn aggregate_enforces_the_63_byte_profile_name_cap() {
        let dir = tempdir("agg-cap");
        let max = "p".repeat(63);
        let over = "p".repeat(64);
        // 255 is the largest single-component directory name Linux can
        // create; the 256-byte token refusal is covered by the named
        // probe test above (no filesystem entry can hold it).
        let huge = "p".repeat(255);
        write_conf(&dir, &max, MAIN_CONF);
        let mut stderr = Vec::new();
        let confs = aggregate_configs(&dir, NamesMode::Names, &scope(), &mut stderr).unwrap();
        assert_eq!(confs.len(), 1);
        assert_eq!(confs[0].profile.name.as_str(), max);
        assert_eq!(
            String::from_utf8(stderr).unwrap(),
            format!(
                "using configs in {} (1 profile: {max})\n",
                dir.join("profiles").display()
            )
        );

        for bad in [&over, &huge] {
            let d = tempdir("agg-cap-bad");
            write_conf(&d, bad, MAIN_CONF);
            let mut stderr = Vec::new();
            let err = aggregate_configs(&d, NamesMode::Names, &scope(), &mut stderr).unwrap_err();
            assert_eq!(err.exit_code(), ExitCode::Usage);
            assert_eq!(
                String::from_utf8(stderr).unwrap(),
                format!(
                    "using configs in {} (1 profiles)\n",
                    d.join("profiles").display()
                ),
                "a capped-out basename falls back to the count disclosure"
            );
            assert_eq!(
                render(&err),
                format!(
                    "Error: invalid profile name '{bad}' (expected [a-z0-9][a-z0-9-]*, 1-63 chars, must not start with '-').\n"
                )
            );
        }
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn non_directory_entries_in_profiles_fail_closed() {
        let dir = tempdir("agg-stray");
        write_conf(&dir, "main", MAIN_CONF);
        fs::create_dir_all(dir.join("profiles")).unwrap();
        fs::write(dir.join("profiles/stray"), b"x").unwrap();
        let err = aggregate_configs(&dir, NamesMode::Count, &scope(), &mut Vec::new()).unwrap_err();
        assert!(matches!(err, PreflightError::ProfileEntryNotDir { .. }));
        assert_eq!(err.exit_code(), ExitCode::Usage);
        fs::remove_file(dir.join("profiles/stray")).unwrap();
        std::os::unix::fs::symlink(dir.join("profiles/gone"), dir.join("profiles/dangling"))
            .unwrap();
        let err = aggregate_configs(&dir, NamesMode::Count, &scope(), &mut Vec::new()).unwrap_err();
        assert!(matches!(err, PreflightError::ProfileEntryNotDir { .. }));
    }

    #[test]
    fn a_directory_without_profile_conf_fails_named_missing() {
        let dir = tempdir("agg-missing-conf");
        write_conf(&dir, "good", MAIN_CONF);
        fs::create_dir_all(dir.join("profiles/empty")).unwrap();
        let err = aggregate_configs(&dir, NamesMode::Count, &scope(), &mut Vec::new()).unwrap_err();
        assert!(matches!(err, PreflightError::NamedConfMissing { .. }));
        assert_eq!(err.exit_code(), ExitCode::Usage);
    }

    #[test]
    fn the_disclosure_precedes_any_load_failure() {
        let dir = tempdir("agg-badload");
        write_conf(&dir, "good", MAIN_CONF);
        write_conf(&dir, "bad", "this is not a profile block\n");
        let mut stderr = Vec::new();
        let err = aggregate_configs(&dir, NamesMode::Count, &scope(), &mut stderr).unwrap_err();
        assert_eq!(err.exit_code(), ExitCode::Usage);
        assert_eq!(
            String::from_utf8(stderr).unwrap(),
            format!(
                "using configs in {} (2 profiles)\n",
                dir.join("profiles").display()
            )
        );
    }
}
