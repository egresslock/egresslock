//! The `egresslock-setup` applet (Chunk 1.7).
//!
//! The parser ([`argv`]), the seven help pages ([`help`]), the startup
//! hook census and path resolution ([`env`], [`paths`]) and the pure-
//! Rust AppArmor surface ([`apparmor`]) are byte-exact ports of the
//! frozen Bash script (`egresslock-setup`), pinned by the differential
//! harness in `tests/setup_cli.rs`. [`import`] (EGL-691), [`init_conf`]
//! (EGL-691), [`doctor`] and [`init_bundle`] (EGL-693) complete the
//! applet: zero fail-closed stubs remain.

pub mod apparmor;
pub mod argv;
pub mod doctor;
pub mod env;
pub mod help;
pub mod import;
pub mod init_bundle;
pub mod init_conf;
pub mod paths;

use std::ffi::OsStr;
use std::io::{self, Write};
#[cfg(test)]
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use egl_model::diag::ExitCode;
use egl_sys::fs::{create_dir_0700_for_account, create_dir_0755_for_account};
use egl_sys::lock::{
    acquire_exclusive_lock_for_account, parse_lock_wait_secs, EngineLockGuard,
    ExclusiveLockOutcome, LockPurpose,
};
use egl_sys::process::{
    account_can_traverse, effective_uid, resolve_setup_account, AccountExec, AccountIdentity,
};

use crate::applet::kit_neighbor_dir;
use crate::preflight::{EnvSource, ProcessEnv};
use crate::version;

/// Immutable per-run context shared by the Chunk 1.7a setup writers
/// (EGL-691). EGL-692 resolves the account/prefix/share and passes
/// them here; EGL-693 calls the two writers from the `init` bundle.
#[derive(Clone, Debug)]
pub struct SetupContext {
    /// The target account (passwd identity or synthetic test mode).
    pub account: AccountIdentity,
    /// `<account.home>/.config/egresslock`.
    pub confdir: PathBuf,
    /// The deployed kit prefix (`$prefix/egresslock` is the validator).
    pub prefix: PathBuf,
    /// The resolved share tree (`<share_dir>/examples` holds starters).
    pub share_dir: PathBuf,
    /// True only for the non-root kit hook.
    pub non_root_test_mode: bool,
    /// `EGRESSLOCK_LOCK_WAIT` seconds (30 default for writers).
    pub lock_wait_secs: u64,
}

impl SetupContext {
    /// Build the context and derive the fixed confdir from the
    /// account home.
    #[must_use]
    pub fn new(
        account: AccountIdentity,
        prefix: PathBuf,
        share_dir: PathBuf,
        non_root_test_mode: bool,
        lock_wait_secs: u64,
    ) -> Self {
        let confdir = account.home.join(".config/egresslock");
        Self {
            account,
            confdir,
            prefix,
            share_dir,
            non_root_test_mode,
            lock_wait_secs,
        }
    }

    /// `<share_dir>/examples` — the shipped starter pair.
    #[must_use]
    pub fn examples_dir(&self) -> PathBuf {
        self.share_dir.join("examples")
    }
}

/// One engine run as the account, with stdout/stderr captured
/// separately and the `$(...)` trailing-newline strip applied to
/// stdout. The init bundle and the doctor share it so both applets
/// report engine output identically.
pub(crate) struct EngineCapture {
    /// True on exit status 0.
    pub success: bool,
    /// Captured stdout with trailing newlines stripped.
    pub stdout: String,
    /// Raw captured stderr.
    pub stderr: Vec<u8>,
}

/// Run `$prefix/egresslock <args>` as the account.
pub(crate) fn run_engine_capture(ctx: &SetupContext, args: &[&str]) -> EngineCapture {
    let mut command = Command::new(ctx.prefix.join("egresslock"));
    command
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let exec = AccountExec::new(ctx.account.clone(), ctx.non_root_test_mode);
    if let Err(err) = exec.configure(&mut command, None) {
        return EngineCapture {
            success: false,
            stdout: String::new(),
            stderr: format!("Error: {err}\n").into_bytes(),
        };
    }
    // Test builds only: a sibling test thread's fork can briefly clone
    // an open write descriptor onto a freshly written mock engine
    // (`$prefix/egresslock`), and `execve` then fails `ETXTBSY` until
    // that child reaches its own `execve` (the EGL-683 class; the
    // import writer retries the same window).
    #[cfg(test)]
    {
        for _ in 0..50 {
            match command.output() {
                Err(err) if err.raw_os_error() == Some(26) => {
                    std::thread::sleep(std::time::Duration::from_millis(2));
                }
                result => return engine_capture(result),
            }
        }
    }
    engine_capture(command.output())
}

fn engine_capture(result: io::Result<std::process::Output>) -> EngineCapture {
    match result {
        Ok(output) => EngineCapture {
            success: output.status.success(),
            stdout: trim_command_capture(&output.stdout).to_owned(),
            stderr: output.stderr,
        },
        Err(err) => EngineCapture {
            success: false,
            stdout: String::new(),
            stderr: format!("Error: cannot run the engine: {err}\n").into_bytes(),
        },
    }
}

/// `$(...)` capture parity: trailing newlines (and a directly
/// preceding `\r`) are stripped.
fn trim_command_capture(bytes: &[u8]) -> &str {
    let mut end = bytes.len();
    while end > 0 && bytes[end - 1] == b'\n' {
        end -= 1;
        if end > 0 && bytes[end - 1] == b'\r' {
            end -= 1;
        }
    }
    std::str::from_utf8(&bytes[..end]).unwrap_or("")
}

/// Parse `EGRESSLOCK_LOCK_WAIT` for the setup writers with the engine
/// preflight's rules (`EGL-316`: identical to `preflight.rs`, mutator
/// default `30s`). An invalid value prints the exact fail-closed
/// diagnostic and returns `ExitCode::FailClosed`.
///
/// # Errors
/// Only the output sink.
fn resolve_lock_wait_secs(
    source: &dyn EnvSource,
    stderr: &mut dyn Write,
) -> io::Result<Result<u64, ExitCode>> {
    match parse_lock_wait_secs(
        source.lookup("EGRESSLOCK_LOCK_WAIT").as_deref(),
        LockPurpose::Mutator,
    ) {
        Ok(secs) => Ok(Ok(secs)),
        Err(err) => {
            writeln!(stderr, "{err}")?;
            Ok(Err(ExitCode::FailClosed))
        }
    }
}

/// Acquire the exclusive account lock for a setup writer, printing
/// the exact contended diagnostic or the EGL-391-D2 holder warning.
///
/// # Errors
/// `Err(ExitCode::FailClosed)` after the diagnostic is printed.
pub(crate) fn acquire_writer_lock(
    ctx: &SetupContext,
    stderr: &mut dyn Write,
) -> io::Result<Result<EngineLockGuard, ExitCode>> {
    // Harness-only: `EGRESSLOCK_ACCOUNT_HOME` may name a synthetic home
    // that does not exist yet. The production passwd home always exists;
    // the frozen Bash fixture created the synthetic one on first write.
    // Best-effort here (the lock's own walk reports a real failure).
    if ctx.non_root_test_mode {
        let _ = std::fs::create_dir_all(&ctx.account.home);
    }
    match acquire_exclusive_lock_for_account(&ctx.account, ctx.lock_wait_secs) {
        Ok(ExclusiveLockOutcome::Held { guard, warning }) => {
            if let Some(warning) = warning {
                writeln!(stderr, "{}", warning.to_stderr_line())?;
            }
            Ok(Ok(guard))
        }
        Err(err) => {
            writeln!(stderr, "{err}")?;
            Ok(Err(ExitCode::FailClosed))
        }
    }
}

/// Ensure `<home>/.config` and `<home>/.config/egresslock` exist as
/// `0700` directories owned by the account (EGL-691 D3).
///
/// Each existing component is inspected without following symlinks;
/// only a directory is accepted, and when root acts for another
/// account the account must be able to traverse it (`X_OK`, F8). Newly
/// created components are pinned to `0700` on their own descriptor and
/// `fchown`ed to the account when root acts for another account (R3).
///
/// Public for the EGL-729 root-venue integration test
/// (`crates/egl-cli/tests/root_venue.rs`), which must exercise the real
/// `euid 0` confdir writer against a real `/etc/passwd` account rather
/// than a synthetic-uid fixture.
///
/// # Errors
/// [`io::Error`] naming the refused/failed component.
pub fn ensure_account_confdir_0700(ctx: &SetupContext) -> io::Result<()> {
    ensure_account_confdir_0700_for_euid(ctx, effective_uid())
}

/// The euid-parameterized body of [`ensure_account_confdir_0700`]: the
/// root-vs-account decision is unit-testable from an unprivileged test
/// process (the same seam `egl_sys::lock` uses for the EGL-673 fixup).
fn ensure_account_confdir_0700_for_euid(ctx: &SetupContext, euid: u32) -> io::Result<()> {
    let config = ctx.account.home.join(".config");
    ensure_component(&config, &ctx.account, euid, 0o755)?;
    ensure_component(&ctx.confdir, &ctx.account, euid, 0o700)
}

/// Ensure `<confdir>/profiles` exists as a `0700` account-owned,
/// symlink-refused directory (EGL-795 D7/D8).
///
/// # Errors
/// Any refusal/failure creating or inspecting the component.
pub(crate) fn ensure_account_profiles_dir(ctx: &SetupContext) -> io::Result<PathBuf> {
    ensure_account_confdir_0700(ctx)?;
    let profiles = ctx.confdir.join("profiles");
    ensure_component(&profiles, &ctx.account, effective_uid(), 0o700)?;
    Ok(profiles)
}

/// EGL-795 D4: run the fail-closed top-level legacy `*.conf` guard for
/// the setup writers and doctor, printing the refusal lines on stdout
/// (doctor) or stderr (writers) and mapping the exit class. The hint
/// paths resolve against the already-computed `SetupContext::share_dir`
/// (absolute only when the regular file exists, else relative).
pub(crate) fn legacy_guard_confdir(
    ctx: &SetupContext,
    stderr: &mut dyn Write,
) -> io::Result<Option<ExitCode>> {
    let mut guard = crate::cmds::common::LegacyGuard::ShareDir(&ctx.share_dir);
    match guard.check(&ctx.confdir) {
        Ok(Some(refusal)) => {
            crate::cmds::common::write_legacy_refusal(&refusal, stderr)?;
            Ok(Some(ExitCode::Usage))
        }
        Ok(None) => Ok(None),
        Err(err) => {
            writeln!(
                stderr,
                "Error: cannot inspect the config directory '{}' for legacy v0.15 profile configs: \
                 {err}; refusing to continue (fail closed)",
                ctx.confdir.display()
            )?;
            Ok(Some(ExitCode::FailClosed))
        }
    }
}

fn ensure_component(
    path: &Path,
    account: &AccountIdentity,
    euid: u32,
    create_mode: u32,
) -> io::Result<()> {
    match std::fs::symlink_metadata(path) {
        Ok(meta) if meta.file_type().is_symlink() => Err(io::Error::other(format!(
            "refusing to follow a symlink at {}",
            path.display()
        ))),
        Ok(meta) if meta.is_dir() => {
            // Existing directories keep their operator-set mode; no
            // surprise chmod. The creation path pins everything it
            // creates.
            //
            // EGL-691 F2/R6/F8: a component can exist and still be
            // unreachable for the account (e.g. `.config` left
            // `root:root 0700` by earlier root tooling, or `0400`
            // readable but not searchable). The frozen script's
            // account-side `mkdir -p` fails closed in that state, so
            // root must not publish a pair into a tree the account
            // cannot traverse. The predicate is `X_OK` (search), not
            // `R_OK`: opening `<component>/<file>` needs search
            // permission, and a `0100`-style component the account can
            // traverse is good enough. `account_can_traverse` is the
            // euid-aware probe (a forked, credential-dropped
            // `access(X_OK)` when root acts for another account).
            if euid == 0 && account.uid != 0 && !account_can_traverse(path, account) {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    format!(
                        "{} exists but {} cannot traverse it (check its ownership and permissions)",
                        path.display(),
                        account.name
                    ),
                ));
            }
            Ok(())
        }
        Ok(_) => Err(io::Error::other(format!(
            "{} exists and is not a directory",
            path.display()
        ))),
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            // The `.config` parent keeps the ambient 0755 shape (Bash
            // `mkdir -p "$home/.config"`); the confdir leaf is 0700.
            let created = if create_mode == 0o700 {
                create_dir_0700_for_account(path, account.uid, account.gid)
            } else {
                create_dir_0755_for_account(path, account.uid, account.gid)
            };
            created.map_err(|e| {
                io::Error::new(e.kind(), format!("cannot create {}: {e}", path.display()))
            })
        }
        Err(e) => Err(io::Error::new(
            e.kind(),
            format!("cannot inspect {}: {e}", path.display()),
        )),
    }
}

/// Render a path for a copy-paste shell line exactly like Bash
/// `printf '%q'` (EGL-433): safe characters stay bare, ASCII
/// whitespace/metacharacters get a backslash, and any control or
/// non-ASCII byte switches the whole string to `$'...'` with the
/// Bash escape set.
#[must_use]
pub fn bash_printf_q(input: &str) -> String {
    if input.is_empty() {
        return "''".to_owned();
    }
    let bytes = input.as_bytes();
    let needs_c_quote = bytes.iter().any(|b| *b < 0x20 || *b >= 0x7f);
    if needs_c_quote {
        let mut out = String::from("$'");
        for &b in bytes {
            match b {
                0x07 => out.push_str("\\a"),
                0x08 => out.push_str("\\b"),
                0x09 => out.push_str("\\t"),
                0x0a => out.push_str("\\n"),
                0x0b => out.push_str("\\v"),
                0x0c => out.push_str("\\f"),
                0x0d => out.push_str("\\r"),
                0x1b => out.push_str("\\E"),
                b'\\' => out.push_str("\\\\"),
                b'\'' => out.push_str("\\'"),
                0x20..=0x7e => out.push(b as char),
                other => out.push_str(&format!("\\{other:03o}")),
            }
        }
        out.push('\'');
        return out;
    }
    let mut out = String::new();
    for &b in bytes {
        let safe = b.is_ascii_alphanumeric()
            || matches!(
                b,
                b'_' | b'.' | b'/' | b':' | b'@' | b'%' | b'+' | b'=' | b'-' | b'#' | b'~'
            );
        if safe {
            out.push(b as char);
        } else {
            out.push('\\');
            out.push(b as char);
        }
    }
    out
}

/// Run the setup applet over `argv0` and `args` (argv[0] excluded).
pub fn run_setup(argv0: &std::ffi::OsStr, args: &[std::ffi::OsString]) -> i32 {
    let cwd = std::env::current_dir().unwrap_or_default();
    let exe_dir = kit_neighbor_dir(argv0);
    match setup_exit(
        &ProcessEnv,
        args,
        &cwd,
        &exe_dir,
        &mut io::stdout(),
        &mut io::stderr(),
    ) {
        Ok(code) => code.as_i32(),
        Err(io_err) => {
            let _ = writeln!(io::stderr(), "Error: cannot write output: {io_err}");
            ExitCode::FailClosed.as_i32()
        }
    }
}

/// One usage error with the summary footer (`usage >&2; exit 2`).
fn usage_error(stderr: &mut dyn Write, line: &str) -> io::Result<ExitCode> {
    if !line.is_empty() {
        writeln!(stderr, "{line}")?;
    }
    help::setup_usage(stderr)?;
    Ok(ExitCode::Usage)
}

/// The setup flow, parameterized on the environment, the invocation
/// directory and the output sinks.
///
/// The order is the frozen script's, deliberately: startup hook census
/// -> parse -> prefix lead -> conflict gates -> root gate -> account
/// home -> share tree -> AppArmor -> the account-side verbs.
///
/// # Errors
/// Only the output sinks; every policy refusal is an [`ExitCode`].
pub fn setup_exit(
    source: &dyn EnvSource,
    args: &[std::ffi::OsString],
    cwd: &Path,
    exe_dir: &Path,
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
) -> io::Result<ExitCode> {
    // --- EGL-491 startup census, before any help or parse output -----
    let setup_env = match env::SetupEnv::resolve(source, stderr)? {
        Ok(resolved) => resolved,
        Err(code) => return Ok(code),
    };

    // The intentional multicall uniformity (EGL-666): the frozen
    // `egresslock-setup` had no `--version` arm; the Rust applet
    // answers it like its three siblings.
    if args.len() == 1 && args[0] == OsStr::new("--version") {
        writeln!(stdout, "{}", version::resolve_version(exe_dir))?;
        return Ok(ExitCode::Ok);
    }

    let mut cli = match argv::parse(args, stdout, stderr)? {
        argv::ParseOutcome::Run(cli) => *cli,
        argv::ParseOutcome::Exit(code) => return Ok(code),
    };
    let prefix = paths::resolve_prefix(&setup_env, &cli.prefix, cli.prefix_explicit, &cli.account);

    // --- conflict matrix (`egresslock-setup:695-830`) ----------------
    if cli.verb.is_some() && cli.legacy_mode {
        return usage_error(
            stderr,
            &format!(
                "egresslock-setup: {} is a verb: run 'egresslock-setup {}'",
                cli.legacy_flag, cli.legacy_form
            ),
        );
    }
    let profile_flag_allowed = cli.verb == Some(argv::Verb::Doctor)
        || cli.verb == Some(argv::Verb::Import)
        || cli.doctor
        || (cli.verb == Some(argv::Verb::Init) && !cli.from_src.is_empty());
    if cli.profile_flag && !profile_flag_allowed {
        return usage_error(
            stderr,
            "egresslock-setup: --profile is a doctor flag only (inspection narrowing); the verify timer checks every profile. Use: egresslock-setup doctor ACCOUNT --profile NAME",
        );
    }
    if cli.aa_add && cli.aa_remove {
        return usage_error(
            stderr,
            "egresslock-setup: --apparmor-add and --apparmor-remove are mutually exclusive",
        );
    }
    if cli.doctor && (cli.apparmor || cli.aa_check) {
        return usage_error(
            stderr,
            "egresslock-setup: --doctor cannot be combined with the AppArmor actions (its AppArmor row points at --apparmor-check)",
        );
    }
    if cli.buildgw {
        // D38-3: the standalone build runs in the account's own shell.
        let bad: [(&str, bool); 10] = [
            ("account", !cli.account.is_empty()),
            ("enable", cli.enable),
            ("init-conf", cli.init_conf),
            ("conf", !cli.conf.is_empty()),
            ("from", !cli.from_src.is_empty()),
            ("allowlist", !cli.allowlist_src.is_empty()),
            ("import-force", cli.import_force),
            ("apparmor", cli.apparmor),
            ("apparmor-check", cli.aa_check),
            ("doctor", cli.doctor),
        ];
        for (name, active) in bad {
            if active {
                return usage_error(
                    stderr,
                    &format!(
                        "egresslock-setup: --build-gateway cannot be combined with --{name} (the root --account bundle builds via runuser; --build-gateway is the account-shell form)"
                    ),
                );
            }
        }
    }
    if cli.gw_force && !cli.buildgw {
        return usage_error(
            stderr,
            "egresslock-setup: --force is only valid with the build-gateway verb (egresslock-setup build-gateway --force)",
        );
    }
    if cli.verb == Some(argv::Verb::Import) {
        if !cli.conf.is_empty() || cli.conf_flag {
            return usage_error(
                stderr,
                "egresslock-setup: import takes --from, not --conf (import ACCOUNT --from PROFILE_DIR)",
            );
        }
        if cli.init_conf || cli.enable {
            return usage_error(
                stderr,
                "egresslock-setup: --init-conf/--enable belong to init; import only copies the profile directory",
            );
        }
        if cli.from_src.is_empty() {
            return usage_error(
                stderr,
                "egresslock-setup: import requires --from PROFILE_DIR",
            );
        }
    } else {
        if !cli.allowlist_src.is_empty() {
            return usage_error(
                stderr,
                "egresslock-setup: --allowlist is an import flag (use: egresslock-setup import ACCOUNT --from PATH --allowlist PATH)",
            );
        }
        if cli.import_force {
            return usage_error(
                stderr,
                "egresslock-setup: --force on init is not supported; use import --force, then init",
            );
        }
    }
    if !cli.from_src.is_empty()
        && cli.verb != Some(argv::Verb::Init)
        && cli.verb != Some(argv::Verb::Import)
    {
        return usage_error(
            stderr,
            "egresslock-setup: --from is only valid with init or import",
        );
    }
    if !cli.from_src.is_empty() && cli.init_conf {
        return usage_error(
            stderr,
            "egresslock-setup: --from and --init-conf are mutually exclusive (import an existing pair, or ship the starter)",
        );
    }
    if cli.account_flag && cli.positional_account_seen && cli.account != cli.positional_account {
        return usage_error(
            stderr,
            &format!(
                "egresslock-setup: account names differ: --account '{}' and positional '{}' (pass one form, or the same value in both)",
                cli.account, cli.positional_account
            ),
        );
    }
    cli.merge_positional_account();
    if cli.account == "all" {
        writeln!(
            stderr,
            "egresslock-setup: account name 'all' is reserved (it means every account in setup commands); use a different account name"
        )?;
        writeln!(
            stderr,
            "  fix: if this is your runner account, rename it and re-run setup (steps: docs/reference/scripts-and-environment.md)"
        )?;
        return usage_error(stderr, "");
    }
    if cli.account.is_empty() && !cli.apparmor && !cli.doctor && !cli.aa_check && !cli.buildgw {
        let line = match cli.verb {
            Some(argv::Verb::Init) => "egresslock-setup: init requires an account: egresslock-setup init ACCOUNT [--from PROFILE_DIR or --init-conf]",
            Some(argv::Verb::Import) => "egresslock-setup: import requires an account: egresslock-setup import ACCOUNT --from PROFILE_DIR",
            _ => "egresslock-setup: --account is required (or a verb: doctor, build-gateway, apparmor add, remove, or check)",
        };
        return usage_error(stderr, line);
    }

    // --- root gates (`egresslock-setup:833-851`) --------------------
    let root = setup_env.uid == 0;
    let first_gate_ok = cli.aa_check
        || cli.buildgw
        || (cli.doctor && cli.account.is_empty())
        || root
        || setup_env.test_mode;
    if !first_gate_ok {
        writeln!(stderr, "egresslock-setup: must run as root (sudo)")?;
        return Ok(ExitCode::FailClosed);
    }
    let second_gate_ok = !cli.doctor || cli.account.is_empty() || root || setup_env.test_mode;
    if !second_gate_ok {
        writeln!(
            stderr,
            "egresslock-setup: doctor with an account needs root (sudo) to read the account state"
        )?;
        return Ok(ExitCode::FailClosed);
    }

    // --- account home (`egresslock-setup:852-882`) ------------------
    let mut warnings = env::Warnings::default();
    let mut account_identity: Option<AccountIdentity> = None;
    let mut non_root_test_mode = false;
    if !cli.account.is_empty() {
        if root || !setup_env.test_mode {
            // EGL-491: the account-home override is discarded on the
            // passwd branch (warned before the lookup, as in Bash).
            if !setup_env.test_mode {
                let hook = source.lookup("EGRESSLOCK_ACCOUNT_HOME");
                warnings.ignored_hook(
                    "EGRESSLOCK_ACCOUNT_HOME",
                    hook.as_ref(),
                    setup_env.test_mode,
                    stderr,
                )?;
            }
        }
        match resolve_setup_account(&cli.account, setup_env.test_mode, |name| {
            source.lookup(name)
        }) {
            Ok(resolved) => {
                account_identity = Some(resolved.account);
                // EGL-691 F13: keep the resolver's decision (it is
                // always false under `euid 0`, even with the kit flag
                // set) instead of re-deriving it from `test_mode`.
                non_root_test_mode = resolved.non_root_test_mode;
            }
            Err(error) => {
                writeln!(stderr, "{}", error.to_setup_line())?;
                return Ok(ExitCode::FailClosed);
            }
        }
        // EGL-38: `--doctor` reports a missing engine as a row, not a
        // hard exit.
        if !cli.doctor && !Path::new(&prefix).join("egresslock").is_file() {
            writeln!(stderr, "egresslock-setup: no engine at {prefix}/egresslock")?;
            writeln!(
                stderr,
                "  .deb hosts: reinstall the current package, or pass --prefix /usr/lib/egresslock"
            )?;
            writeln!(
                stderr,
                "  prefix installs: run install-kit.sh first (or pass --prefix)"
            )?;
            return Ok(ExitCode::FailClosed);
        }
    }

    // --- share tree (`egresslock-setup:884-912`) --------------------
    let share_dir = paths::resolve_share_dir(&setup_env, &prefix, cli.prefix_explicit, exe_dir);
    let host = apparmor::AppArmorHost::detect();

    // --- AppArmor actions, then the account-setup preamble ----------
    if cli.aa_check {
        return apparmor::doctor_apparmor(&setup_env, &host, &mut warnings, stdout, stderr);
    }
    if cli.apparmor {
        let code = if cli.aa_remove {
            apparmor::unapply_apparmor(&setup_env, &host, &mut warnings, stdout, stderr)?
        } else {
            apparmor::setup_apparmor(&setup_env, &host, &share_dir, &mut warnings, stdout, stderr)?
        };
        if code != ExitCode::Ok {
            return Ok(code);
        }
    } else if !cli.account.is_empty() && !cli.doctor && !cli.buildgw {
        apparmor::account_preamble(&setup_env, &host, &mut warnings, stdout, stderr)?;
    }

    // --- the account-less closers (`egresslock-setup:1799-1816`) ----
    if cli.account.is_empty() {
        if cli.apparmor {
            return Ok(ExitCode::Ok);
        }
        if !cli.doctor && !cli.buildgw {
            writeln!(stdout, "egresslock-setup: no account setup requested")?;
            return Ok(ExitCode::Ok);
        }
    }

    // --- confdir and the legacy bundle (`egresslock-setup:1818-1877`)
    if cli.verb.is_none()
        && !cli.account.is_empty()
        && !cli.doctor
        && !cli.buildgw
        && !cli.apparmor
        && !cli.aa_check
    {
        cli.verb = Some(argv::Verb::Init);
    }
    if cli.verb == Some(argv::Verb::Init) && cli.conf_flag {
        return usage_error(
            stderr,
            "egresslock-setup: init no longer accepts --conf; use init ACCOUNT --from PATH, or import ACCOUNT --from PATH",
        );
    }
    if !cli.from_src.is_empty() {
        cli.from_src = paths::abs_path_from_caller_cwd(&cli.from_src, cwd);
    }
    if !cli.allowlist_src.is_empty() {
        cli.allowlist_src = paths::abs_path_from_caller_cwd(&cli.allowlist_src, cwd);
    }
    if !cli.conf.is_empty() {
        cli.conf = paths::abs_path_from_caller_cwd(&cli.conf, cwd);
    }
    if !cli.profile_name.is_empty() && !crate::argv::profile_token_ok(&cli.profile_name) {
        return usage_error(
            stderr,
            &format!(
                "egresslock-setup: invalid --profile '{}' (expected [a-z0-9][a-z0-9-]*, 1-63 chars, must not start with '-')",
                cli.profile_name
            ),
        );
    }
    if cli.profile_name == "all" {
        return usage_error(
            stderr,
            "egresslock-setup: profile name 'all' is reserved (the word is used by 'egresslock teardown all'); choose another name",
        );
    }
    if cli.profile_name == "v6deny" {
        return usage_error(
            stderr,
            "egresslock-setup: profile name 'v6deny' is reserved (the name derives the shared IPv6-deny chain 'p_v6deny'); choose another name",
        );
    }

    // --- dispatch ---------------------------------------------------
    if cli.doctor {
        let request = doctor::DoctorRequest {
            account: account_identity.take(),
            prefix: Path::new(&prefix),
            share_dir: &share_dir,
            unit_dir_override: setup_env.unit_dir_override.as_deref(),
            unit_dir_default: &setup_env.unit_dir_default,
            deb_unit_dir_default: &setup_env.deb_unit_dir_default,
            etc_unit_dir_default: &setup_env.etc_unit_dir_default,
            gw_img: &setup_env.gw_img,
            conf_hint: &cli.conf,
            profile_name: &cli.profile_name,
            test_mode: setup_env.test_mode,
            uid: setup_env.uid,
            cwd,
        };
        return doctor::run_doctor(&request, source, &mut warnings, stdout, stderr);
    }
    if cli.buildgw {
        return paths::build_gw_standalone(&prefix, cli.gw_force, stderr);
    }
    // EGL-316 / EGL-691 F15: the setup writers' lock wait is
    // operator-configured and parsed exactly like the engine
    // preflight (`EGRESSLOCK_LOCK_WAIT`, mutator default 30s). An
    // invalid value fails closed before any writer inspects or
    // mutates the confdir.
    let lock_wait_secs = match resolve_lock_wait_secs(source, stderr)? {
        Ok(secs) => secs,
        Err(code) => return Ok(code),
    };
    match cli.verb {
        Some(argv::Verb::Import) => {
            let account = account_identity.expect("the account resolved above");
            let ctx = SetupContext::new(
                account,
                PathBuf::from(&prefix),
                share_dir,
                non_root_test_mode,
                lock_wait_secs,
            );
            let request = import::ImportRequest {
                ctx: &ctx,
                source_dir: Path::new(&cli.from_src),
                profile_name: (!cli.profile_name.is_empty()).then_some(cli.profile_name.as_str()),
                allowlist_source: (!cli.allowlist_src.is_empty())
                    .then(|| Path::new(&cli.allowlist_src)),
                force: cli.import_force,
            };
            let outcome = import::import_pair(&request, stdout, stderr)?;
            Ok(outcome.exit)
        }
        // `init` and the account half of `apparmor add|remove --account`
        // (including the legacy `--apparmor-add/--apparmor-remove`
        // aliases) run the same numbered bundle (EGL-693). The AppArmor
        // action itself already ran above; `--init-conf` is this run's
        // optional pre-step, then the bundle.
        Some(argv::Verb::Init | argv::Verb::Apparmor) | None => {
            let account = account_identity.expect("the account resolved above");
            let ctx = SetupContext::new(
                account,
                PathBuf::from(&prefix),
                share_dir,
                non_root_test_mode,
                lock_wait_secs,
            );
            let mut imported_profile: Option<String> = None;
            if !cli.from_src.is_empty() {
                let request = import::ImportRequest {
                    ctx: &ctx,
                    source_dir: Path::new(&cli.from_src),
                    profile_name: (!cli.profile_name.is_empty())
                        .then_some(cli.profile_name.as_str()),
                    allowlist_source: None,
                    force: false,
                };
                let outcome = import::import_pair(&request, stdout, stderr)?;
                if outcome.exit != ExitCode::Ok {
                    return Ok(outcome.exit);
                }
                imported_profile = outcome.profile;
            }
            if cli.init_conf {
                let code = init_conf::init_conf_starter(&ctx, stdout, stderr)?;
                if code != ExitCode::Ok {
                    return Ok(code);
                }
            }
            init_bundle::run_init_bundle(
                &ctx,
                &setup_env,
                imported_profile.as_deref(),
                cli.enable,
                source,
                cwd,
                stdout,
                stderr,
            )
        }
        Some(argv::Verb::Doctor | argv::Verb::BuildGateway) => {
            // EGL-701 D2: a reachable-only-by-bug dispatch shape must
            // not panic (`panic = "abort"` would skip every cleanup
            // guard); name the invariant and fail closed.
            writeln!(
                stderr,
                "Error: internal: dispatch invariant violated (doctor/build-gateway reached \
                 the account bundle); the setup bundle did not run"
            )?;
            Ok(ExitCode::FailClosed)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::preflight::MapEnv;
    use std::ffi::OsString;

    fn args(list: &[&str]) -> Vec<OsString> {
        list.iter().map(OsString::from).collect()
    }

    /// EGL-691 F20 (used by EGL-702): a synthetic `egl691-*` account
    /// fixture resolves only through the non-root kit hook. Under uid
    /// 0 the production passwd branch wins by design (F13); the venue
    /// cannot exercise those fixtures — skip, never fail.
    fn skip_synthetic_root_fixture() -> bool {
        egl_sys::process::effective_uid() == 0
    }

    fn run_with(env: &MapEnv, list: &[&str]) -> (ExitCode, String, String) {
        let mut stderr: Vec<u8> = Vec::new();
        let mut stdout: Vec<u8> = Vec::new();
        let cwd = std::env::temp_dir();
        let code = setup_exit(env, &args(list), &cwd, &cwd, &mut stdout, &mut stderr).unwrap();
        (
            code,
            String::from_utf8(stdout).unwrap(),
            String::from_utf8(stderr).unwrap(),
        )
    }

    fn kit_env() -> MapEnv {
        MapEnv::new(1000).set("EGRESSLOCK_KIT_ALLOW_NON_ROOT", "1")
    }

    #[test]
    fn no_args_and_help_answer_ok() {
        let (code, stdout, stderr) = run_with(&kit_env(), &[]);
        assert_eq!(code, ExitCode::Ok);
        assert!(stdout.starts_with("Usage:\n  egresslock-setup VERB [options]"));
        assert!(stderr.is_empty());
        for list in [&["-h"] as &[&str], &["--help"], &["help"]] {
            let (code, stdout, stderr) = run_with(&kit_env(), list);
            assert_eq!(code, ExitCode::Ok, "rc for {list:?}");
            assert_eq!(stdout, help::SETUP_USAGE, "stdout for {list:?}");
            assert!(stderr.is_empty(), "stderr for {list:?}");
        }
    }

    #[test]
    fn every_help_topic_and_the_hidden_pair_answer_ok() {
        for topic in help::HELP_TOPICS {
            let (code, stdout, stderr) = run_with(&kit_env(), &["help", topic]);
            assert_eq!(code, ExitCode::Ok, "rc for {topic}");
            if *topic == "env" {
                assert!(stdout.starts_with("Kit data locations"));
            } else {
                assert!(stdout.starts_with(&format!("egresslock-setup {topic}")));
            }
            assert!(stderr.is_empty(), "stderr for {topic}");
        }
        let (code, stdout, _) = run_with(&kit_env(), &["help", "env", "test"]);
        assert_eq!(code, ExitCode::Ok);
        assert!(stdout.starts_with("Test-harness overrides"));
    }

    #[test]
    fn help_usage_errors_keep_the_frozen_shape() {
        let (code, stdout, stderr) = run_with(&kit_env(), &["help", "wat"]);
        assert_eq!(code, ExitCode::Usage);
        assert!(stdout.is_empty());
        assert!(stderr.starts_with("Error: unknown help topic 'wat'.\nUsage:\n"));
        let (code, _, stderr) = run_with(&kit_env(), &["help", "init", "extra"]);
        assert_eq!(code, ExitCode::Usage);
        assert!(stderr.starts_with("Error: egresslock-setup help takes at most one topic.\n"));
    }

    #[test]
    fn removed_timer_flags_are_unknown_arguments_without_a_usage_footer() {
        for list in [&["--enable-timer"] as &[&str], &["--disable-timer"]] {
            let (code, stdout, stderr) = run_with(&kit_env(), list);
            assert_eq!(code, ExitCode::Usage, "rc for {list:?}");
            assert!(stdout.is_empty());
            assert_eq!(
                stderr,
                format!("egresslock-setup: unknown argument: {}\n", list[0])
            );
        }
    }

    #[test]
    fn apparmor_needs_a_sub_verb_but_help_wins() {
        let (code, stdout, stderr) = run_with(&kit_env(), &["apparmor"]);
        assert_eq!(code, ExitCode::Usage);
        assert!(stdout.is_empty());
        assert!(stderr
            .starts_with("egresslock-setup: apparmor needs a sub-verb: add, remove, or check"));
        let (code, stdout, _) = run_with(&kit_env(), &["apparmor", "--help"]);
        assert_eq!(code, ExitCode::Ok);
        assert_eq!(stdout, help::TOPIC_APPARMOR);
    }

    #[test]
    fn init_on_an_empty_confdir_fails_closed_with_the_writers() {
        if skip_synthetic_root_fixture() {
            return;
        }
        let root = std::env::temp_dir().join(format!("egl693-init-empty-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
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
        let env = kit_env()
            .set(
                "EGRESSLOCK_ACCOUNT_HOME",
                root.join("home").to_str().unwrap(),
            )
            .set("EGRESSLOCK_UNIT_DIR", units.to_str().unwrap());
        let (code, stdout, stderr) = run_with(&env, &["init", "acct"]);
        assert_eq!(code, ExitCode::FailClosed);
        assert_eq!(stdout, "1) validate conf … FAIL\n");
        assert!(
            stderr.starts_with("egresslock-setup: no profile configs in "),
            "{stderr}"
        );
        assert!(
            stderr.contains("ship the starter: sudo egresslock-setup init acct --init-conf")
                && stderr.contains(
                    "or import an existing profile: sudo egresslock-setup import acct --from PROFILE_DIR"
                ),
            "{stderr}"
        );
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn lock_wait_parses_like_the_engine_preflight() {
        // F15: `EGRESSLOCK_LOCK_WAIT` is honored (0 included), absent
        // or empty keeps the 30s mutator default, and an invalid value
        // is a fail-closed diagnostic instead of being ignored.
        let parse = |value: Option<&str>| {
            let mut env = MapEnv::new(1000);
            if let Some(value) = value {
                env = env.set("EGRESSLOCK_LOCK_WAIT", value);
            }
            let mut stderr = Vec::new();
            let outcome = resolve_lock_wait_secs(&env, &mut stderr).unwrap();
            (outcome, String::from_utf8(stderr).unwrap())
        };
        assert_eq!(parse(None), (Ok(30), String::new()));
        assert_eq!(parse(Some("")), (Ok(30), String::new()));
        assert_eq!(parse(Some("0")), (Ok(0), String::new()));
        assert_eq!(parse(Some("15")), (Ok(15), String::new()));
        let (outcome, stderr) = parse(Some("not-a-number"));
        assert_eq!(outcome, Err(ExitCode::FailClosed));
        assert_eq!(
            stderr,
            "Error: EGRESSLOCK_LOCK_WAIT must be a non-negative integer number of seconds \
             (got 'not-a-number')\n"
        );
    }

    #[test]
    fn invalid_lock_wait_fails_closed_before_the_writers() {
        if skip_synthetic_root_fixture() {
            return;
        }
        // F15 wiring: a valid path reaches the bundle, an invalid
        // value stops before `SetupContext`/any writer or lock.
        let root = std::env::temp_dir().join(format!("egl691-lockwait-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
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
        let base = kit_env()
            .set(
                "EGRESSLOCK_ACCOUNT_HOME",
                root.join("home").to_str().unwrap(),
            )
            .set("EGRESSLOCK_UNIT_DIR", units.to_str().unwrap());

        let (code, _, stderr) = run_with(
            &base.clone().set("EGRESSLOCK_LOCK_WAIT", "0"),
            &["init", "acct"],
        );
        assert_eq!(code, ExitCode::FailClosed);
        assert!(
            stderr.starts_with("egresslock-setup: no profile configs in "),
            "a valid 0 must reach the bundle: {stderr}"
        );

        let (code, stdout, stderr) = run_with(
            &base.set("EGRESSLOCK_LOCK_WAIT", "not-a-number"),
            &["init", "acct"],
        );
        assert_eq!(code, ExitCode::FailClosed);
        assert_eq!(
            stderr,
            "Error: EGRESSLOCK_LOCK_WAIT must be a non-negative integer number of seconds \
             (got 'not-a-number')\n"
        );
        assert!(
            !stdout.contains("1)"),
            "no writer/bundle step may run: {stdout}"
        );
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn apparmor_with_an_account_runs_the_action_then_the_account_bundle() {
        if skip_synthetic_root_fixture() {
            return;
        }
        // R-EGL-692-2 F1 / R4: a resolvable account plus an AppArmor
        // action used to hit `unreachable!()` in the dispatch (rc 101
        // after the mutation had already been applied). The action now
        // runs, then the EGL-693 bundle starts at step 1 (an empty
        // confdir fails closed).
        let root = std::env::temp_dir().join(format!("egl693-aa-account-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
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
        let profiles = root.join("profiles");
        std::fs::create_dir_all(&root).unwrap();
        std::fs::write(&profiles, "podman (unconfined)\n").unwrap();
        let env = kit_env()
            .set(
                "EGRESSLOCK_ACCOUNT_HOME",
                root.join("home").to_str().unwrap(),
            )
            .set("EGRESSLOCK_UNIT_DIR", units.to_str().unwrap())
            .set("EGRESSLOCK_APPARMOR_PROFILES", profiles.to_str().unwrap());
        for list in [
            &["apparmor", "add", "--account", "acct"] as &[&str],
            &["--apparmor-add", "--account", "acct"],
        ] {
            let (code, stdout, stderr) = run_with(&env, list);
            assert_eq!(code, ExitCode::FailClosed, "rc for {list:?}");
            // The AppArmor action ran first (the probe's skip line),
            // then the bundle's first numbered line.
            assert_eq!(
                stdout, "AppArmor: pasta not enforced; skipping\n1) validate conf … FAIL\n",
                "stdout for {list:?}"
            );
            assert!(
                stderr.starts_with("egresslock-setup: no profile configs in "),
                "stderr for {list:?}: {stderr}"
            );
            assert!(
                !stderr.contains("internal error") && !stderr.contains("unreachable"),
                "panic text for {list:?}: {stderr}"
            );
        }
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn the_conflict_matrix_names_each_verb_form() {
        let env = kit_env();
        let cases: &[(&[&str], &str)] = &[
            (
                &["init", "acct", "--doctor"],
                "egresslock-setup: --doctor is a verb: run 'egresslock-setup doctor'",
            ),
            (
                &["--doctor", "--apparmor-check"],
                "egresslock-setup: --doctor cannot be combined with the AppArmor actions",
            ),
            (
                &["--apparmor-add", "--apparmor-remove"],
                "egresslock-setup: --apparmor-add and --apparmor-remove are mutually exclusive",
            ),
            (
                &["init", "acct", "--profile", "p"],
                "egresslock-setup: --profile is a doctor flag only",
            ),
            (
                &["--build-gateway", "--account", "acct"],
                "egresslock-setup: --build-gateway cannot be combined with --account",
            ),
            (
                &["--force"],
                "egresslock-setup: --force is only valid with the build-gateway verb",
            ),
            (
                &["import", "acct", "--conf", "c"],
                "egresslock-setup: import takes --from, not --conf",
            ),
            (
                &["import", "acct"],
                "egresslock-setup: import requires --from PROFILE_DIR",
            ),
            (
                &["init", "acct", "--allowlist", "a"],
                "egresslock-setup: --allowlist is an import flag",
            ),
            // `--force` on a non-import verb is the gateway flag, so the
            // earlier `--force is only valid with build-gateway` gate wins
            // (the `--force on init` line is the dead branch in Bash too).
            (
                &["init", "acct", "--force"],
                "egresslock-setup: --force is only valid with the build-gateway verb",
            ),
            (
                &["doctor", "--from", "x"],
                "egresslock-setup: --from is only valid with init or import",
            ),
            (
                &["init", "acct", "--from", "x", "--init-conf"],
                "egresslock-setup: --from and --init-conf are mutually exclusive",
            ),
            (
                &["init", "acct", "--account", "other"],
                "egresslock-setup: account names differ",
            ),
            (
                &["init", "all"],
                "egresslock-setup: account name 'all' is reserved",
            ),
            (&["init"], "egresslock-setup: init requires an account"),
            (
                &["--account"],
                "egresslock-setup: missing value for --account",
            ),
        ];
        for (list, needle) in cases {
            let (code, stdout, stderr) = run_with(&env, list);
            assert_eq!(code, ExitCode::Usage, "rc for {list:?}");
            assert!(stdout.is_empty(), "stdout for {list:?}");
            assert!(
                stderr.starts_with(needle),
                "stderr for {list:?}: expected {needle:?}, got {stderr:?}"
            );
            if *list == ["--account"] {
                // A missing flag value has no usage footer in the
                // frozen script (`egresslock-setup:612-623`).
                assert_eq!(stderr, "egresslock-setup: missing value for --account\n");
            } else {
                assert!(
                    stderr.contains("Usage:\n  egresslock-setup VERB"),
                    "usage footer for {list:?}"
                );
            }
        }
    }

    #[test]
    fn the_profile_reserved_words_and_grammar_are_usage_errors() {
        let env = kit_env();
        for (value, needle) in [
            ("../x", "egresslock-setup: invalid --profile '../x'"),
            ("all", "egresslock-setup: profile name 'all' is reserved"),
            (
                "v6deny",
                "egresslock-setup: profile name 'v6deny' is reserved",
            ),
        ] {
            let (code, _, stderr) = run_with(&env, &["doctor", "--profile", value]);
            assert_eq!(code, ExitCode::Usage, "{value}");
            assert!(stderr.starts_with(needle), "{value}: {stderr}");
        }
        // EGL-811: 64 and 256 byte --profile values are usage refusals with
        // the canonical parenthetical; 63 bytes passes the syntax gate.
        for bad in ["p".repeat(64), "p".repeat(256)] {
            let (code, _, stderr) = run_with(&env, &["doctor", "--profile", &bad]);
            assert_eq!(code, ExitCode::Usage, "len {}", bad.len());
            assert!(
                stderr.starts_with(&format!(
                    "egresslock-setup: invalid --profile '{bad}' (expected [a-z0-9][a-z0-9-]*, 1-63 chars, must not start with '-')"
                )),
                "stderr: {stderr}"
            );
        }
        let max = "p".repeat(63);
        let (_, _, stderr) = run_with(&env, &["doctor", "--profile", &max]);
        assert!(
            !stderr.contains("invalid --profile"),
            "63-byte profile passes syntax: {stderr}"
        );
    }

    #[test]
    fn the_root_gate_and_the_doctor_account_quirk_match_bash() {
        // A non-root, non-test-mode `doctor ACCOUNT` fails the FIRST
        // gate, exactly like `egresslock-setup:839-843` (the ticket's
        // reconciliation note).
        let env = MapEnv::new(1000);
        let (code, _, stderr) = run_with(&env, &["doctor", "acct"]);
        assert_eq!(code, ExitCode::FailClosed);
        assert_eq!(stderr, "egresslock-setup: must run as root (sudo)\n");
        // `doctor` without an account is the rootless host slice; a
        // second operand is still the unknown-argument usage error.
        let (code, _, stderr) = run_with(&env, &["doctor", "acct", "extra"]);
        assert_eq!(code, ExitCode::Usage, "second operand is unknown: {stderr}");
        assert!(stderr.starts_with("egresslock-setup: unknown argument: extra"));
    }

    // --- the Chunk 1.7a confdir writer (EGL-691 D3, F2/F4) ---

    fn confdir_context(tag: &str) -> (PathBuf, SetupContext) {
        let root = std::env::temp_dir().join(format!(
            "egl691-confdir-{tag}-{}-{}",
            std::process::id(),
            egl_sys::fs::random_suffix_12()
                .map(|s| String::from_utf8_lossy(&s).into_owned())
                .unwrap_or_else(|_| "x".to_owned())
        ));
        let _ = std::fs::remove_dir_all(&root);
        let home = root.join("home");
        std::fs::create_dir_all(&home).unwrap();
        let account = AccountIdentity {
            name: format!("egl691-{tag}"),
            uid: egl_sys::process::effective_uid(),
            gid: egl_sys::process::effective_gid(),
            home: home.clone(),
        };
        let ctx = SetupContext::new(account, root.join("prefix"), root.join("share"), true, 0);
        (root, ctx)
    }

    #[test]
    fn confdir_creation_keeps_the_config_parent_at_the_ambient_mode() {
        // EGL-408: only the confdir leaf is forced to 0700; the
        // `.config` parent is created like `mkdir -p` would (mkdir
        // mode masked by umask), so compare it with a control mkdir
        // under the same umask instead of pinning 0755.
        use std::os::unix::fs::PermissionsExt;
        let (root, ctx) = confdir_context("configmode");
        ensure_account_confdir_0700(&ctx).expect("confdir created");
        let control = root.join("control");
        std::fs::create_dir(&control).expect("control dir");
        let mode = |p: &Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
        assert_eq!(
            mode(&ctx.account.home.join(".config")),
            mode(&control),
            "the .config parent keeps the ambient mkdir mode"
        );
        assert_eq!(mode(&ctx.confdir), 0o700, "the confdir leaf stays 0700");
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn confdir_creation_refuses_planted_symlink_components() {
        // F4/R3: never follow a pre-planted `.config` or
        // `.config/egresslock` link. Both components are inspected with
        // `symlink_metadata` and refused before any write, so a root
        // writer can never create/chown through an attacker-chosen
        // inode.
        let (root, ctx) = confdir_context("symlink");
        let victim = root.join("victim");
        std::fs::create_dir(&victim).unwrap();
        std::fs::write(victim.join("keep"), "kept").unwrap();

        std::os::unix::fs::symlink(&victim, ctx.account.home.join(".config")).unwrap();
        let err = ensure_account_confdir_0700(&ctx).unwrap_err();
        assert!(
            err.to_string().contains("refusing to follow a symlink at"),
            "{err}"
        );
        assert!(
            !victim.join("egresslock").exists(),
            "the link is not followed"
        );

        std::fs::remove_file(ctx.account.home.join(".config")).unwrap();
        std::fs::create_dir(ctx.account.home.join(".config")).unwrap();
        std::os::unix::fs::symlink(&victim, ctx.account.home.join(".config/egresslock")).unwrap();
        let err = ensure_account_confdir_0700(&ctx).unwrap_err();
        assert!(
            err.to_string().contains("refusing to follow a symlink at"),
            "{err}"
        );
        assert_eq!(
            std::fs::read_to_string(victim.join("keep")).unwrap(),
            "kept"
        );
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn root_writer_refuses_an_existing_component_the_account_cannot_open() {
        if skip_synthetic_root_fixture() {
            return;
        }
        // F2/R6/F8: root acting for uid 12345 must refuse a pre-existing
        // `.config` the account cannot traverse (the frozen script's
        // account-side `mkdir -p` fails closed there), and must accept a
        // traversable existing component without chmod-ing it. The F8
        // pair: `0400` (readable, not searchable) is refused; `0100`
        // (searchable, not readable) is accepted.
        let (root, mut ctx) = confdir_context("unreachable");
        ctx.account.uid = 12_345;
        ctx.account.gid = 12_345;
        let config = ctx.account.home.join(".config");
        std::fs::create_dir(&config).unwrap();

        // 0400: `R_OK` succeeds but `X_OK` fails — refused (old `R_OK`
        // probe accepted this and stranded an unreachable pair).
        std::fs::set_permissions(&config, std::fs::Permissions::from_mode(0o400)).unwrap();
        // A simulated root euid keeps the decision testable here; when
        // the suite really runs as root, `account_can_traverse` drops
        // credentials for the fork probe and fails the same way.
        let err = ensure_account_confdir_0700_for_euid(&ctx, 0).unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::PermissionDenied, "{err}");
        assert!(
            err.to_string()
                .contains("cannot traverse it (check its ownership and permissions)"),
            "{err}"
        );
        assert!(err.to_string().contains(&ctx.account.name), "{err}");
        assert!(!ctx.confdir.exists(), "nothing inside an unreachable tree");

        // 0100: `X_OK` succeeds but `R_OK` fails — accepted; a pair
        // opened by name through the traversable component works.
        std::fs::set_permissions(&config, std::fs::Permissions::from_mode(0o700)).unwrap();
        std::fs::create_dir(ctx.confdir.clone()).unwrap();
        std::fs::set_permissions(&ctx.confdir, std::fs::Permissions::from_mode(0o700)).unwrap();
        std::fs::set_permissions(&config, std::fs::Permissions::from_mode(0o100)).unwrap();
        ensure_account_confdir_0700_for_euid(&ctx, 0).expect("a traversable component is accepted");
        assert_eq!(
            std::fs::metadata(&config).unwrap().permissions().mode() & 0o777,
            0o100,
            "operator-set mode is not rewritten"
        );
        assert!(ctx.confdir.is_dir());
        std::fs::set_permissions(&config, std::fs::Permissions::from_mode(0o700)).unwrap();
        let _ = std::fs::remove_dir_all(&root);
    }
}
