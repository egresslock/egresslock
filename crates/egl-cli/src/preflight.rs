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
//! - An unreadable conf is rc **2** (`egresslock:4111-4114`, EGL-310),
//!   not the rc 1 the ticket's R2 row guessed.
//! - `aggregate_configs` performs no cross-file subnet-overlap check
//!   at load time (`egresslock:11715-11764`); overlap is the ensure-time
//!   Podman scan (`egl_runtime::network`). The cross-file duplicate
//!   profile-name check is here (via [`aggregate_parsed_confs`]).

use std::ffi::OsString;
use std::fs;
use std::io::{self, Write};
use std::path::{Path, PathBuf};

use egl_model::conf::{aggregate_parsed_confs, parse_conf_bytes, ConfParseError, ParsedConf};
use egl_model::diag::ExitCode;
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
    /// The named conf does not exist (rc 2, the two-line
    /// missing-config message).
    NamedConfMissing {
        /// The candidate path as displayed to the operator.
        candidate: String,
        /// The account confdir as displayed.
        confdir: String,
    },
    /// No `*.conf` in the confdir (rc 2, the two-line aggregate
    /// variant).
    NoConfs(String),
    /// The conf exists but cannot be read (rc 2, EGL-310).
    UnreadableConf(String),
    /// The conf could not be read for a non-permission reason (rc 1,
    /// honest fail-closed; Bash had no named cause for this class).
    ConfRead { path: String, reason: String },
    /// The conf failed to parse or failed a load-time rule (rc 2) —
    /// rendered by [`ConfParseError::render`].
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
            // `DiagError`/`LockError` renderings already carry the
            // `Error: ` prefix (and optional `  fix:` lines).
            Self::LockWait(msg) | Self::Lock(msg) => msg.split('\n').map(str::to_string).collect(),
            Self::InvalidProfileToken(token) => vec![format!(
                "Error: invalid profile name '{token}' (expected [a-z0-9][a-z0-9-]*, must not start with '-')."
            )],
            Self::AllReserved => vec![
                "Error: profile name 'all' is reserved (the word is used by 'egresslock teardown all'); rename this profile and its conf file."
                    .to_string(),
            ],
            Self::V6DenyReserved => vec![
                "Error: profile name 'v6deny' is reserved (the name derives the shared IPv6-deny chain 'p_v6deny'); rename this profile and its conf file."
                    .to_string(),
            ],
            Self::NamedConfMissing { candidate, confdir } => vec![
                format!("Error: no profile config: '{candidate}' not found"),
                format!(
                    "Each profile lives in the account config directory as PROFILE.conf (this account's config directory is '{confdir}'). If you expected a config to be found, make sure you are running as the dedicated account (not root) and that the profile file is in place — 'egresslock init NAME' or 'egresslock-setup init --init-conf' creates them."
                ),
            ],
            Self::NoConfs(confdir) => vec![
                format!("Error: no profile config: no *.conf in '{confdir}'"),
                format!(
                    "Checked '{confdir}' for *.conf (this account's config directory). If you expected a config to be found, make sure you are running as the dedicated account (not root) and that the profile file is in place — 'egresslock init NAME' or 'egresslock-setup init --init-conf' creates them."
                ),
            ],
            Self::UnreadableConf(path) => vec![format!(
                "Error: config file cannot be read: {path} (check the file's permissions)"
            )],
            Self::ConfRead { path, reason } => vec![format!(
                "Error: cannot read the profile config '{path}': {reason}"
            )],
            // `ConfParseError::render` is already the exact frozen
            // stderr text; split it back into lines for the emitter.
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
            | Self::ConfRead { .. } => ExitCode::FailClosed,
            Self::InvalidProfileToken(_)
            | Self::AllReserved
            | Self::V6DenyReserved
            | Self::NamedConfMissing { .. }
            | Self::NoConfs(_)
            | Self::UnreadableConf(_)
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

/// `probe_named_conf` (`egresslock:11670-11704`): grammar + reserved
/// refusals pre-join, the `using config` disclosure, then a
/// fail-closed load with the basename rule.
///
/// # Errors
/// rc 2 for every config/usage refusal, rc 1 for an honest read
/// failure.
pub fn probe_named_conf(
    confdir: &Path,
    profile: &str,
    scope_prefix: &str,
    stderr: &mut dyn Write,
) -> Result<ParsedConf, PreflightError> {
    // EGL-325 n4: validate BEFORE the confdir join.
    if !crate::argv::profile_token_ok(profile) {
        return Err(PreflightError::InvalidProfileToken(profile.to_string()));
    }
    // EGL-380: 'all' is the teardown keyword, never a profile.
    if profile == "all" {
        return Err(PreflightError::AllReserved);
    }
    // EGL-573: 'v6deny' derives the shared chain.
    if profile == "v6deny" {
        return Err(PreflightError::V6DenyReserved);
    }
    let candidate = confdir.join(format!("{profile}.conf"));
    let display = candidate.display().to_string();
    let confdir_display = confdir.display().to_string();
    // `[[ -f "$candidate" ]]` parity: any stat failure is "missing".
    let present = fs::metadata(&candidate)
        .map(|m| m.is_file())
        .unwrap_or(false);
    if !present {
        return Err(PreflightError::NamedConfMissing {
            candidate: display,
            confdir: confdir_display,
        });
    }
    // EGL-117-D1: exactly one disclosure line, stderr, every time.
    writeln!(stderr, "using config {display}").map_err(|e| PreflightError::ConfRead {
        path: display.clone(),
        reason: e.to_string(),
    })?;
    let bytes = read_conf_bytes(&candidate, &display)?;
    parse_conf_bytes(
        &bytes,
        &display,
        &confdir_display,
        Some(profile),
        scope_prefix,
    )
    .map_err(|err| PreflightError::ConfParse(err.render()))
}

/// Read a conf's bytes with the EGL-310 unreadable mapping.
fn read_conf_bytes(path: &Path, display: &str) -> Result<Vec<u8>, PreflightError> {
    match fs::File::open(path) {
        Ok(mut file) => {
            let mut bytes = Vec::new();
            match std::io::Read::read_to_end(&mut file, &mut bytes) {
                Ok(_) => Ok(bytes),
                // A read that fails after passing the open is not the
                // EGL-310 permissions class; fail closed with the
                // real reason.
                Err(e) => Err(PreflightError::ConfRead {
                    path: display.to_string(),
                    reason: e.to_string(),
                }),
            }
        }
        Err(e) if e.kind() == io::ErrorKind::PermissionDenied => {
            Err(PreflightError::UnreadableConf(display.to_string()))
        }
        Err(e) => Err(PreflightError::ConfRead {
            path: display.to_string(),
            reason: e.to_string(),
        }),
    }
}

/// `aggregate_configs` (`egresslock:11715-11764`, ARC-37-D3/D4):
/// every `*.conf` in the confdir (non-recursive, no dotfiles — the
/// Bash `*` glob), LC_ALL=C order, one `using configs in` disclosure,
/// fail-closed loads with the per-file basename rule and the
/// cross-file duplicate rule.
///
/// # Errors
/// rc 2 when the confdir yields no conf or any load fails; rc 1 for
/// an honest read failure.
pub fn aggregate_configs(
    confdir: &Path,
    mode: NamesMode,
    scope_prefix: &str,
    stderr: &mut dyn Write,
) -> Result<Vec<ParsedConf>, PreflightError> {
    // Bash glob parity: no match (or an unreadable dir) yields the
    // literal pattern, which `-f` rejects — every read_dir failure is
    // the empty set.
    let mut paths: Vec<PathBuf> = fs::read_dir(confdir)
        .map(|entries| {
            entries
                .filter_map(Result::ok)
                .map(|entry| entry.path())
                .filter(|path| {
                    // `*` never matches a leading dot, and `[[ -f ]]`
                    // keeps regular files only.
                    let Some(name) = path.file_name() else {
                        return false;
                    };
                    let bytes = name.as_encoded_bytes();
                    !bytes.starts_with(b".") && bytes.ends_with(b".conf")
                })
                .filter(|path| fs::metadata(path).map(|m| m.is_file()).unwrap_or(false))
                .collect()
        })
        .unwrap_or_default();
    // LC_ALL=C byte order on the file name — equivalent to sorting
    // the full path (the confdir is the common prefix).
    paths.sort_by(|a, b| a.file_name().cmp(&b.file_name()));

    let confdir_display = confdir.display().to_string();
    if paths.is_empty() {
        return Err(PreflightError::NoConfs(confdir_display));
    }

    // EGL-563-D2: the names mode lists the resolved profiles, unless
    // a basename is not a usable profile name (grammar or `all`).
    let disclosure = match mode {
        NamesMode::Count => {
            format!(
                "using configs in {confdir_display} ({} profiles)",
                paths.len()
            )
        }
        NamesMode::Names => {
            let mut names: Vec<String> = Vec::new();
            let mut usable = true;
            for path in &paths {
                let base = conf_base_name(path);
                if crate::argv::profile_token_ok(&base) && base != "all" {
                    names.push(base);
                } else {
                    usable = false;
                    break;
                }
            }
            if usable {
                if names.len() == 1 {
                    format!(
                        "using configs in {confdir_display} (1 profile: {})",
                        names[0]
                    )
                } else {
                    format!(
                        "using configs in {confdir_display} ({} profiles: {})",
                        names.len(),
                        names.join(", ")
                    )
                }
            } else {
                format!(
                    "using configs in {confdir_display} ({} profiles)",
                    paths.len()
                )
            }
        }
    };
    writeln!(stderr, "{disclosure}").map_err(|e| PreflightError::ConfRead {
        path: confdir_display.clone(),
        reason: e.to_string(),
    })?;

    let mut parsed: Vec<(String, ParsedConf)> = Vec::with_capacity(paths.len());
    for path in &paths {
        let display = path.display().to_string();
        let base = conf_base_name(path);
        let bytes = read_conf_bytes(path, &display)?;
        // Frozen loader order, per file: the cross-file duplicate
        // fires DURING this file's load (`egresslock:3941`) — before
        // `conf_require_basename` runs for it — so parse without the
        // basename rule, duplicate-check, then basename-check.
        let one = parse_conf_bytes(&bytes, &display, &confdir_display, None, scope_prefix)
            .map_err(|err| PreflightError::ConfParse(err.render()))?;
        let mut so_far = parsed.clone();
        so_far.push((display.clone(), one.clone()));
        aggregate_parsed_confs(so_far).map_err(|err| PreflightError::ConfParse(err.render()))?;
        if one.profile.name.as_str() != base {
            return Err(PreflightError::ConfParse(
                ConfParseError::basename_mismatch(&display, one.profile.name.as_str()).render(),
            ));
        }
        parsed.push((display, one));
    }
    Ok(parsed.into_iter().map(|(_, conf)| conf).collect())
}

/// `conf_basename`: the file name without the `.conf` suffix (a file
/// that does not end in `.conf` never reaches this point).
fn conf_base_name(path: &Path) -> String {
    let name = path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default();
    name.strip_suffix(".conf").unwrap_or(&name).to_string()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;
    use std::fs;

    /// A fixed injected environment (never mutates process state).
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

    fn write_conf(dir: &Path, name: &str, body: &str) {
        fs::write(dir.join(format!("{name}.conf")), body).unwrap();
    }

    fn scope() -> String {
        "as the account: ".to_string()
    }

    const MAIN_CONF: &str =
        "profile main 10.100.0.0/24\ngateway 10.100.0.2 3128 main-allowlist\nread-timeout 30\n";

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
        // Any other value keeps the refusal (the exact `== 1` gate).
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
        // Kit-test mode with an explicit missing marker: the mock
        // produces AccountNotFound without touching /etc/passwd. The
        // uid in the message is the REAL effective uid (the resolver
        // reads it itself), so build the expectation from it.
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
        // Kit-test mode with a synthetic account: an exclusive lock
        // must actually be taken under the temp home.
        let home = tempdir("lock-home");
        let env = TestEnv::new(1000)
            .set("EGRESSLOCK_KIT_ALLOW_NON_ROOT", "1")
            .set("ARCMOCK_PASSWD_HOME", home.to_str().unwrap());
        let held = acquire_engine_lock(&env, "network", &mut Vec::new()).unwrap();
        assert!(held.is_none(), "network takes no lock");
        let held = acquire_engine_lock(&env, "ensure", &mut Vec::new()).unwrap();
        assert!(held.is_some(), "ensure takes the exclusive lock");
        // An invalid wait fails before the account lookup.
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
        // A traversal-shaped token never reaches the filesystem.
        let err = probe_named_conf(&dir, "../other/secret", &scope(), &mut stderr).unwrap_err();
        assert_eq!(
            render(&err),
            "Error: invalid profile name '../other/secret' (expected [a-z0-9][a-z0-9-]*, must not start with '-').\n"
        );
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
    fn probe_named_conf_discloses_then_loads() {
        let dir = tempdir("probe-load");
        write_conf(&dir, "main", MAIN_CONF);
        let mut stderr = Vec::new();
        let parsed = probe_named_conf(&dir, "main", &scope(), &mut stderr).unwrap();
        assert_eq!(parsed.profile.name.as_str(), "main");
        assert_eq!(
            String::from_utf8(stderr).unwrap(),
            format!("using config {}\n", dir.join("main.conf").display())
        );
    }

    #[test]
    fn a_missing_conf_prints_the_two_line_message() {
        let dir = tempdir("probe-missing");
        let mut stderr = Vec::new();
        let err = probe_named_conf(&dir, "main", &scope(), &mut stderr).unwrap_err();
        let out = render(&err);
        let want = format!(
            "Error: no profile config: '{}' not found\nEach profile lives in the account config directory as PROFILE.conf (this account's config directory is '{}'). If you expected a config to be found, make sure you are running as the dedicated account (not root) and that the profile file is in place — 'egresslock init NAME' or 'egresslock-setup init --init-conf' creates them.\n",
            dir.join("main.conf").display(),
            dir.display()
        );
        assert_eq!(out, want);
        assert_eq!(err.exit_code(), ExitCode::Usage);
        assert!(stderr.is_empty());
    }

    #[test]
    fn an_unreadable_conf_is_rc_2_after_the_disclosure() {
        let dir = tempdir("probe-unreadable");
        let conf = dir.join("main.conf");
        fs::write(&conf, MAIN_CONF).unwrap();
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&conf, fs::Permissions::from_mode(0o000)).unwrap();
        let mut stderr = Vec::new();
        // The load runs with the real process permission model: the
        // unreadable file is a permissions failure after the
        // disclosure (EGL-310).
        if !nobody_can_read(&conf) {
            let err = probe_named_conf(&dir, "main", &scope(), &mut stderr).unwrap_err();
            assert_eq!(
                render(&err),
                format!(
                    "Error: config file cannot be read: {} (check the file's permissions)\n",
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

    /// True when the current process can read a 0000 file anyway
    /// (euid 0 / CAP_DAC_OVERRIDE) — such runs skip the class check.
    fn nobody_can_read(conf: &Path) -> bool {
        fs::File::open(conf).is_ok()
    }

    #[test]
    fn a_malformed_conf_is_rc_2_with_the_bash_detail() {
        let dir = tempdir("probe-bad");
        let conf = dir.join("main.conf");
        fs::write(
            &conf,
            "profile other 10.100.0.0/24\ngateway 10.100.0.2 3128 other-allowlist\n",
        )
        .unwrap();
        let mut stderr = Vec::new();
        let err = probe_named_conf(&dir, "main", &scope(), &mut stderr).unwrap_err();
        let out = render(&err);
        // The standalone basename mismatch (conf_require_basename).
        assert!(
            out.starts_with(&format!(
                "Error: config name/profile mismatch: '{}' defines profile 'other' but the file must be named 'other.conf'",
                conf.display()
            )),
            "got: {out}"
        );
        assert!(out.contains("one profile per file; basename = profile"));
        assert_eq!(err.exit_code(), ExitCode::Usage);
        assert_eq!(
            String::from_utf8(stderr).unwrap(),
            format!("using config {}\n", conf.display())
        );
    }

    // --- aggregate_configs ---------------------------------------------------

    #[test]
    fn an_empty_confdir_is_the_two_line_aggregate_error() {
        let dir = tempdir("agg-empty");
        let mut stderr = Vec::new();
        let err = aggregate_configs(&dir, NamesMode::Count, &scope(), &mut stderr).unwrap_err();
        let out = render(&err);
        let want = format!(
            "Error: no profile config: no *.conf in '{}'\nChecked '{}' for *.conf (this account's config directory). If you expected a config to be found, make sure you are running as the dedicated account (not root) and that the profile file is in place — 'egresslock init NAME' or 'egresslock-setup init --init-conf' creates them.\n",
            dir.display(),
            dir.display()
        );
        assert_eq!(out, want);
        assert_eq!(err.exit_code(), ExitCode::Usage);
    }

    #[test]
    fn aggregate_discloses_counts_and_names_in_byte_order() {
        let dir = tempdir("agg-mode");
        write_conf(
            &dir,
            "b",
            "profile b 10.101.0.0/24\ngateway 10.101.0.2 3128 b-allowlist\n",
        );
        write_conf(
            &dir,
            "a",
            "profile a 10.100.0.0/24\ngateway 10.100.0.2 3128 a-allowlist\n",
        );
        // A dotfile and a directory must be invisible to the glob.
        fs::write(dir.join(".hidden.conf"), "profile x 10.1.0.0/24\n").unwrap();
        fs::create_dir(dir.join("z.conf")).unwrap();

        let mut stderr = Vec::new();
        let confs = aggregate_configs(&dir, NamesMode::Count, &scope(), &mut stderr).unwrap();
        assert_eq!(confs.len(), 2);
        assert_eq!(
            String::from_utf8(stderr).unwrap(),
            format!("using configs in {} (2 profiles)\n", dir.display())
        );

        let mut stderr = Vec::new();
        aggregate_configs(&dir, NamesMode::Names, &scope(), &mut stderr).unwrap();
        assert_eq!(
            String::from_utf8(stderr).unwrap(),
            format!("using configs in {} (2 profiles: a, b)\n", dir.display())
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
            format!("using configs in {} (1 profile: main)\n", dir.display())
        );
    }

    #[test]
    fn an_unusable_basename_falls_back_to_the_count() {
        let dir = tempdir("agg-fallback");
        write_conf(&dir, "main", MAIN_CONF);
        // `Other.conf` cannot be a valid profile file (the grammar is
        // lowercase): the names disclosure falls back to the count
        // BEFORE the load fails closed on the basename rule.
        write_conf(
            &dir,
            "Other",
            "profile other 10.103.0.0/24\ngateway 10.103.0.2 3128 other-allowlist\n",
        );
        let mut stderr = Vec::new();
        let err = aggregate_configs(&dir, NamesMode::Names, &scope(), &mut stderr).unwrap_err();
        assert_eq!(err.exit_code(), ExitCode::Usage);
        assert_eq!(
            String::from_utf8(stderr).unwrap(),
            format!("using configs in {} (2 profiles)\n", dir.display())
        );
        let out = render(&err);
        assert!(
            out.contains(&format!(
                "config name/profile mismatch: '{}' defines profile 'other' but the file must be named 'other.conf'",
                dir.join("Other.conf").display()
            )),
            "got: {out}"
        );
    }

    #[test]
    fn duplicate_profiles_across_confs_fail_closed() {
        let dir = tempdir("agg-dup");
        // Both files must parse cleanly on their own so the ONLY
        // failure is the cross-file duplicate (which the frozen
        // loader fires during the second file's load, before the
        // basename rule would reject `zdup.conf` as a second `dup`
        // file). Byte order loads the valid `dup.conf` first.
        write_conf(
            &dir,
            "dup",
            "profile dup 10.100.0.0/24\ngateway 10.100.0.2 3128 dup-allowlist\n",
        );
        write_conf(
            &dir,
            "zdup",
            "profile dup 10.101.0.0/24\ngateway 10.101.0.2 3128 dup-allowlist\n",
        );
        let mut stderr = Vec::new();
        let err = aggregate_configs(&dir, NamesMode::Count, &scope(), &mut stderr).unwrap_err();
        let out = render(&err);
        assert!(
            out.contains("duplicate profile name 'dup' across configs (also in '"),
            "got: {out}"
        );
        assert!(out.contains("offending line: profile dup"));
        assert_eq!(err.exit_code(), ExitCode::Usage);
    }

    #[test]
    fn the_disclosure_precedes_any_load_failure() {
        let dir = tempdir("agg-badload");
        write_conf(&dir, "good", MAIN_CONF);
        fs::write(dir.join("bad.conf"), "this is not a profile block\n").unwrap();
        let mut stderr = Vec::new();
        let err = aggregate_configs(&dir, NamesMode::Count, &scope(), &mut stderr).unwrap_err();
        assert_eq!(err.exit_code(), ExitCode::Usage);
        assert_eq!(
            String::from_utf8(stderr).unwrap(),
            format!("using configs in {} (2 profiles)\n", dir.display())
        );
    }
}
