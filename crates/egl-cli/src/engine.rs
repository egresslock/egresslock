//! The `egresslock` engine applet: the frozen Bash dispatch spine.
//!
//! Startup order matches the frozen engine exactly
//! (`egresslock:12978-13296`):
//! 1. `--config` refusal in **any** argv position (EGL-325,
//!    `egresslock:12978-12984`) — usage class, rc 2, before anything
//!    else runs.
//! 2. The `EGRESSLOCK_*` environment census warnings (EGL-405) and
//!    the EGL-491 test-mode gate warning — stderr only; rc, stdout,
//!    and dispatch unchanged.
//! 3. `--version` as the first argument (ARC-16-D5).
//! 4. The first dispatch pass (`:13111-13189`): `init` (root guard →
//!    exclusive lock), `doctor`/`build-gateway` (root guard), the
//!    profile-class verbs (root guard → `argv_shape_check` →
//!    verb-keyed account lock → conf resolution, EGL-228-D2/EGL-117),
//!    and nothing for everyone else.
//! 5. The second dispatch pass (`:13191-13296`): the verb handlers,
//!    `-h`/`--help` (full usage), bare/no args (short synopsis), and
//!    the unknown-option/unknown-command usage errors.
//!
//! The runner is parameterized over an injectable environment
//! ([`crate::preflight::EnvSource`]) and runtime backend
//! ([`egl_runtime::backend::RuntimeBackend`]) so every branch is
//! unit-testable without mutating process state.

use std::ffi::{OsStr, OsString};
use std::io::{self, Write};

use crate::applet;
use crate::argv::{argv_shape_check, VerbArgs, VerifyTarget};
use crate::cmds;
use crate::help;
use crate::preflight::ParsedConf;
use crate::preflight::{
    self, acquire_engine_lock, confdir_for, probe_named_conf_with_guard, resolve_account,
    AccountStage, EnvSource, NamesMode, PreflightError,
};
use crate::stdio::{StdinSource, VerbBudgets};
use crate::usage;
use crate::version;
use egl_model::diag::ExitCode;
use egl_model::env::scan_egresslock_env;
use egl_runtime::backend::RuntimeBackend;
use egl_runtime::context::{IgnoredHookTracker, ScopePrefix};
use egl_runtime::podman::PodmanBackend;

/// The EGL-325 refusal line, byte-identical to the frozen engine
/// (`egresslock:12981`).
const CONFIG_REMOVED_MESSAGE: &str = "--config has been removed (v0.9.0); a profile's config is always ACCOUNT_HOME/.config/egresslock/profiles/PROFILE/profile.conf (no file selector, no config-directory option).";

/// True if `arg` is `--config` or `--config=…` (EGL-325: rejected in
/// ANY argv position, not only the first token — the old parsers
/// silently ignored a trailing one).
#[must_use]
pub fn is_config_selector(arg: &OsStr) -> bool {
    let bytes = arg.as_encoded_bytes();
    bytes == b"--config" || bytes.starts_with(b"--config=")
}

/// Run the engine applet over `argv0` and `args` (argv[0] excluded)
/// and return the exit code.
pub fn run_engine(argv0: &OsStr, args: &[OsString]) -> i32 {
    let env = preflight::ProcessEnv;
    // The live runtime adapter: infallible to construct, side-effect
    // free (a missing runtime surfaces at the first backend call,
    // fail closed). Only an unresolvable invocation directory
    // (an unlinked cwd) can fail — the honest fail-closed line.
    let backend = match PodmanBackend::from_process_env() {
        Ok(backend) => backend,
        Err(err) => {
            let _ = writeln!(
                io::stderr(),
                "Error: cannot resolve the invocation directory for the container runtime \
                 ({err}); fail closed"
            );
            return ExitCode::FailClosed.as_i32();
        }
    };
    match engine_exit(
        argv0,
        args,
        &env,
        &backend,
        &mut crate::stdio::ProcessStdin,
        &crate::stdio::VerbBudgets::production(),
        &mut io::stderr(),
        &mut io::stdout(),
    ) {
        Ok(code) => code.as_i32(),
        Err(io_err) => {
            // stderr/stdout broken: nothing more can be reported; fail
            // closed rather than exiting 0 with an unread message.
            let _ = writeln!(io::stderr(), "Error: cannot write output: {io_err}");
            ExitCode::FailClosed.as_i32()
        }
    }
}

/// The engine flow, parameterized on the environment, the runtime
/// backend, the stdin source (the `all` confirmation gates), the
/// per-run time budgets, and the output sinks for testability.
/// stdout carries the verb outputs; every diagnostic goes to stderr
/// (Bash parity: usage and errors are stderr, `--version` and help
/// text are stdout).
#[allow(clippy::too_many_arguments)]
pub fn engine_exit<B: RuntimeBackend>(
    argv0: &OsStr,
    args: &[OsString],
    env: &dyn EnvSource,
    backend: &B,
    stdin: &mut dyn StdinSource,
    budgets: &VerbBudgets,
    stderr: &mut dyn Write,
    stdout: &mut dyn Write,
) -> io::Result<ExitCode> {
    // 1. EGL-325: refuse the removed config selector anywhere in argv.
    for arg in args {
        if is_config_selector(arg) {
            writeln!(stderr, "Error: {CONFIG_REMOVED_MESSAGE}")?;
            usage::short_usage(stderr)?;
            return Ok(ExitCode::Usage);
        }
    }

    // 2. EGL-405 census + EGL-491 gate — stderr only, never a rc
    //    change, before --version and dispatch so every invocation
    //    sees them.
    for warning in scan_egresslock_env(env.pairs()) {
        writeln!(stderr, "{warning}")?;
    }

    // 3. --version (ARC-16-D5) — before the dispatch passes. The kit
    //    basis is the one rule of EGL-690 F18 (argv[0]'s directory
    //    when it carries kit assets, else the canonical exe dir).
    let kit_dir = applet::kit_neighbor_dir(argv0);
    if args
        .first()
        .is_some_and(|arg| arg == OsStr::new("--version"))
    {
        writeln!(stdout, "{}", version::resolve_version(&kit_dir))?;
        return Ok(ExitCode::Ok);
    }

    // 4/5. The two dispatch passes over the first argument.
    let Some(first) = args.first() else {
        // No args: the concise synopsis (ARC-20-D1).
        usage::short_usage(stdout)?;
        return Ok(ExitCode::Ok);
    };
    let verb = first.to_string_lossy().into_owned();
    let rest: Vec<String> = args[1..]
        .iter()
        .map(|arg| arg.to_string_lossy().into_owned())
        .collect();
    match verb.as_str() {
        // First-pass exception arms (`:13112-13130`).
        "init" => {
            if let Err(err) = preflight::require_nonroot(env) {
                return preflight_fail(err, stderr);
            }
            // The lock is acquired BEFORE cmd_init parses its flags
            // (`:13116-13117`) — init usage errors run serialized.
            if let Err(err) = acquire_engine_lock(env, "init", stderr) {
                return preflight_fail(err, stderr);
            }
            let account = match resolve_account(env, AccountStage::Conf) {
                Ok(account) => account,
                Err(err) => return preflight_fail(err, stderr),
            };
            let confdir = confdir_for(&account);
            let scope = ScopePrefix::from_account(env.euid(), Some(&account.name));
            let mut tracker = IgnoredHookTracker::default();
            let mut legacy = cmds::common::LegacyGuard::Engine {
                env,
                kit_dir: Some(&kit_dir),
                tracker: &mut tracker,
            };
            cmds::init::cmd_init_with_guard(
                &rest,
                &account,
                &confdir,
                backend,
                scope.as_str(),
                &mut legacy,
                stdout,
                stderr,
            )
        }
        "doctor" => {
            if let Err(err) = preflight::require_nonroot(env) {
                return preflight_fail(err, stderr);
            }
            // EGL-594: exactly one optional flag; every other token
            // (a duplicate or an extra positional included) stays a
            // usage error (`:13276-13288`).
            let workloads_flag = rest.len() == 1 && rest[0] == "--workloads";
            if !workloads_flag && !rest.is_empty() {
                for line in crate::argv::usage_error_command(
                    "doctor takes no arguments other than --workloads.",
                    "egresslock doctor [--workloads]",
                    "doctor",
                )
                .lines
                {
                    writeln!(stderr, "{line}")?;
                }
                return Ok(ExitCode::Usage);
            }
            cmds::doctor::cmd_doctor(
                workloads_flag,
                &kit_dir,
                env,
                backend,
                budgets,
                stderr,
                stdout,
            )
        }
        "build-gateway" => {
            if let Err(err) = preflight::require_nonroot(env) {
                return preflight_fail(err, stderr);
            }
            // EGL-687: bare or `--force`; every other shape is the
            // frozen usage error (`:12828-12836`).
            let force = match rest.as_slice() {
                [] => false,
                [flag] if flag == "--force" => true,
                _ => {
                    for line in crate::argv::usage_error_command(
                        "build-gateway takes no arguments other than --force.",
                        "egresslock build-gateway [--force]",
                        "build-gateway",
                    )
                    .lines
                    {
                        writeln!(stderr, "{line}")?;
                    }
                    return Ok(ExitCode::Usage);
                }
            };
            cmds::build_gateway::cmd_build_gateway(force, &kit_dir, env, backend, stderr, stdout)
        }
        // The profile-class commands (`:13135-13189`): COMMANDS minus
        // the exception arms above. One list keeps this gate and the
        // user-facing names from drifting.
        verb if usage::ENGINE_COMMANDS.contains(&verb) => profile_class(
            verb, &rest, &kit_dir, env, backend, stdin, budgets, stderr, stdout,
        ),
        // The second-pass fallthrough for everything else
        // (`:13291-13296`).
        "help" => help::run_help(&args[1..], stdout, stderr),
        "-h" | "--help" => {
            usage::full_usage(stdout)?;
            Ok(ExitCode::Ok)
        }
        "" => {
            usage::short_usage(stdout)?;
            Ok(ExitCode::Ok)
        }
        verb if verb.starts_with('-') => {
            writeln!(stderr, "Error: unknown option '{verb}'.")?;
            usage::short_usage(stderr)?;
            Ok(ExitCode::Usage)
        }
        verb => {
            writeln!(stderr, "Error: unknown command '{verb}'.")?;
            usage::short_usage(stderr)?;
            Ok(ExitCode::Usage)
        }
    }
}

/// The profile-class pipeline (`:13135-13189` + the second-pass
/// handlers): root guard → pre-lock/pre-conf `argv_shape_check` →
/// verb-keyed account lock → conf resolution → the verb handler.
#[allow(clippy::too_many_arguments)]
fn profile_class<B: RuntimeBackend>(
    verb: &str,
    rest: &[String],
    kit_dir: &std::path::Path,
    env: &dyn EnvSource,
    backend: &B,
    stdin: &mut dyn StdinSource,
    budgets: &VerbBudgets,
    stderr: &mut dyn Write,
    stdout: &mut dyn Write,
) -> io::Result<ExitCode> {
    // ARC-25: fail closed when run as root.
    if let Err(err) = preflight::require_nonroot(env) {
        return preflight_fail(err, stderr);
    }
    // EGL-228-D2: argv shape is validated BEFORE the lock or any conf
    // read, so rc 2 usage errors are deterministic even when the
    // confdir/passwd/lock state is broken (R1).
    let verb_args = match argv_shape_check(verb, rest) {
        Ok(parsed) => parsed,
        Err(err) => {
            for line in err.lines {
                writeln!(stderr, "{line}")?;
            }
            return Ok(ExitCode::Usage);
        }
    };
    // EGL-227/EGL-673: the verb-keyed account lock (mutators
    // exclusive 30 s, verify shared 5 s degrading, read verbs none).
    // The holder-record warning prints inside the acquisition. The
    // guard is HELD for the whole verb run — it drops at scope exit,
    // after the handler returns (the Bash flock releases on script
    // exit; the handlers' internal re-invocations never re-take it).
    let lock = match acquire_engine_lock(env, verb, stderr) {
        Ok(lock) => lock,
        Err(err) => return preflight_fail(err, stderr),
    };

    // The account is resolved once for EVERY profile-class verb —
    // teardown included: its conf-less handlers still derive the
    // confdir (`confdir_default`, `:11633`), so its die keeps the
    // conf-stage wording.
    let account = match resolve_account(env, AccountStage::Conf) {
        Ok(account) => account,
        Err(err) => return preflight_fail(err, stderr),
    };
    let confdir = confdir_for(&account);
    let scope = ScopePrefix::from_account(env.euid(), Some(&account.name));

    // EGL-795 D4: thread the EGL-556 share-root chain into the legacy
    // config guard (lazily; ordinary commands never consult the hook).
    let mut hook_tracker = IgnoredHookTracker::default();
    let mut legacy_guard = cmds::common::LegacyGuard::Engine {
        env,
        kit_dir: Some(kit_dir),
        tracker: &mut hook_tracker,
    };

    // EGL-519-D3/D4/D8: no teardown form loads a conf — teardown is
    // the conf-less recovery path. Everyone else resolves the
    // account confdir (`:12128-12159`) exactly once per run.
    enum Conf {
        Named(ParsedConf),
        Aggregate(Vec<ParsedConf>),
    }
    let resolved: Option<Conf> = if verb == "teardown" {
        None
    } else {
        // `resolve_conf_for` (`:12128-12159`): the aggregate modes for
        // list / verify --ensured (count) and verify all / ensure all
        // (names, EGL-563-D2); the named probe for every other form.
        let aggregate_mode = match (&verb_args, verb) {
            (VerbArgs::Verify(VerifyTarget::Ensured), _) => Some(NamesMode::Count),
            (VerbArgs::Verify(VerifyTarget::All), _) => Some(NamesMode::Names),
            (VerbArgs::Ensure { profile, .. }, _) if profile == "all" => Some(NamesMode::Names),
            (_, "list") => Some(NamesMode::Count),
            _ => None,
        };
        Some(match aggregate_mode {
            Some(mode) => match preflight::aggregate_configs_with_guard(
                &confdir,
                mode,
                scope.as_str(),
                &mut legacy_guard,
                stderr,
            ) {
                Ok(confs) => Conf::Aggregate(confs),
                Err(err) => return preflight_fail(err, stderr),
            },
            None => {
                let target = profile_target(&verb_args);
                match probe_named_conf_with_guard(
                    &confdir,
                    target,
                    scope.as_str(),
                    &mut legacy_guard,
                    stderr,
                ) {
                    Ok(conf) => Conf::Named(conf),
                    Err(err) => return preflight_fail(err, stderr),
                }
            }
        })
    };

    // EGL-696-D4: one run context for every handler below; residual
    // specifics stay parameters.
    let mut ctx = cmds::RunCtx {
        backend,
        env,
        account: &account,
        confdir: &confdir,
        budgets,
        scope: &scope,
        stderr,
        stdout,
    };

    // The second-pass dispatch: the read/starter handlers, the
    // implemented verbs of this chunk, and honest stubs for the
    // detect-and-allow/diagnostic chunks.
    match (&verb_args, resolved.as_ref()) {
        (VerbArgs::Network { profile }, _) => {
            cmds::read::cmd_network(profile, &mut *ctx.stdout, &mut *ctx.stderr)
        }
        (VerbArgs::List, Some(Conf::Aggregate(confs))) => {
            cmds::read::cmd_list(confs, &mut *ctx.stdout)
        }
        (VerbArgs::Rules { .. }, Some(Conf::Named(conf))) => cmds::read::cmd_rules(
            conf,
            backend,
            env,
            scope.as_str(),
            &mut *ctx.stdout,
            &mut *ctx.stderr,
        ),
        (VerbArgs::ProxyEnv { token, .. }, Some(Conf::Named(conf))) => cmds::read::cmd_proxy_env(
            &conf.profile,
            token.as_ref(),
            env,
            &mut *ctx.stdout,
            &mut *ctx.stderr,
        ),
        (VerbArgs::Allowlist { direct, .. }, Some(Conf::Named(conf))) => cmds::read::cmd_allowlist(
            &conf.profile,
            &confdir,
            *direct,
            &mut *ctx.stdout,
            &mut *ctx.stderr,
        ),
        (VerbArgs::AllowlistDirect { .. }, Some(Conf::Named(conf))) => cmds::read::cmd_allowlist(
            &conf.profile,
            &confdir,
            true,
            &mut *ctx.stdout,
            &mut *ctx.stderr,
        ),
        // EGL-685 (1.6b): the lifecycle verbs. The closing
        // operator-obligations note (`:13217`) prints after a
        // SUCCESSFUL explicit ensure only — the internal 1.6c/1.6d
        // re-ensure callers never reach this dispatch.
        (
            VerbArgs::Ensure {
                replace_gateway, ..
            },
            Some(Conf::Named(conf)),
        ) => {
            let code = cmds::ensure::ensure_profile(
                &mut ctx,
                conf,
                *replace_gateway,
                // A plain explicit ensure never arms a lane nor
                // forces the gateway restart (1.6c's tail owns both).
                false,
                None,
            )?;
            if code == ExitCode::Ok {
                cmds::ensure::operator_obligations_note(kit_dir, env, &mut *ctx.stderr)?;
            }
            Ok(code)
        }
        (
            VerbArgs::Ensure {
                replace_gateway,
                yes,
                ..
            },
            Some(Conf::Aggregate(confs)),
        ) => {
            let code =
                cmds::ensure::cmd_ensure_all(&mut ctx, confs, *replace_gateway, *yes, stdin)?;
            if code == ExitCode::Ok {
                cmds::ensure::operator_obligations_note(kit_dir, env, &mut *ctx.stderr)?;
            }
            Ok(code)
        }
        (VerbArgs::Verify(VerifyTarget::Profile(_)), Some(Conf::Named(conf))) => {
            let Some(lock) = lock.as_ref() else {
                return dispatch_invariant_failure(
                    &mut *ctx.stderr,
                    "verify did not hold the account lock",
                );
            };
            cmds::verify::cmd_verify(&mut ctx, conf, lock)
        }
        (VerbArgs::Verify(VerifyTarget::All), Some(Conf::Aggregate(confs))) => {
            let Some(lock) = lock.as_ref() else {
                return dispatch_invariant_failure(
                    &mut *ctx.stderr,
                    "verify did not hold the account lock",
                );
            };
            cmds::verify::cmd_verify_all(&mut ctx, confs, lock)
        }
        (VerbArgs::Verify(VerifyTarget::Ensured), Some(Conf::Aggregate(confs))) => {
            let Some(lock) = lock.as_ref() else {
                return dispatch_invariant_failure(
                    &mut *ctx.stderr,
                    "verify did not hold the account lock",
                );
            };
            cmds::verify::cmd_verify_ensured(&mut ctx, confs, lock)
        }
        // EGL-519-D3: teardown loads no conf — the conf-less recovery
        // path, run under the exclusive lock it already holds.
        (VerbArgs::Teardown(target), _) => {
            cmds::teardown::cmd_teardown_with_guard(&mut ctx, target, stdin, &mut legacy_guard)
        }
        // EGL-686 (1.6c): the detect-and-allow lane verbs and
        // `denied` / `drop-unauthorized`. The lane verbs own the
        // full mutation + re-ensure tail (the closing
        // operator-obligations note is the explicit-ensure
        // dispatch's only — the internal re-ensure callers never
        // reach it); `denied` and `drop-unauthorized` are read-only
        // views over the two denial records.
        (
            VerbArgs::Lane {
                verb,
                direct,
                dests,
                ..
            },
            Some(Conf::Named(conf)),
        ) => cmds::allow::cmd_lane(&mut ctx, conf, verb, *direct, dests),
        (VerbArgs::LaneDirect { verb, dest, .. }, Some(Conf::Named(conf))) => {
            cmds::allow::cmd_lane_direct(&mut ctx, conf, verb, dest)
        }
        (VerbArgs::Denied(args), Some(Conf::Named(conf))) => {
            cmds::denied::cmd_denied(&mut ctx, conf, args)
        }
        (VerbArgs::DropUnauthorized { port, .. }, Some(Conf::Named(conf))) => {
            cmds::drop_unauth::cmd_drop_unauthorized(
                backend,
                env,
                conf,
                port,
                &mut *ctx.stderr,
                &mut *ctx.stdout,
            )
        }
        // The impossible shapes: only `teardown` skips the conf
        // stage; the aggregate/named modes are keyed to the verb
        // forms above (`aggregate_mode`).
        (VerbArgs::Ensure { .. } | VerbArgs::Verify(_), None) => {
            dispatch_invariant_failure(&mut *ctx.stderr, "ensure/verify resolved no conf stage")
        }
        (VerbArgs::Verify(VerifyTarget::Profile(_)), Some(Conf::Aggregate(_))) => {
            dispatch_invariant_failure(
                &mut *ctx.stderr,
                "verify PROFILE resolved the aggregate mode",
            )
        }
        (VerbArgs::Verify(VerifyTarget::All | VerifyTarget::Ensured), Some(Conf::Named(_))) => {
            dispatch_invariant_failure(
                &mut *ctx.stderr,
                "verify all / --ensured resolved a named probe",
            )
        }
        // `argv_shape_check` types every profile-class verb; the
        // passthrough arm is the non-profile-class verbs' and must
        // never reach the profile-class dispatch.
        (VerbArgs::Passthrough, _) => dispatch_invariant_failure(
            &mut *ctx.stderr,
            "a passthrough verb reached the profile dispatch",
        ),
        (_, _) => dispatch_invariant_failure(
            &mut *ctx.stderr,
            "argv_shape_check produced an unhandled shape",
        ),
    }
}

/// The `_e223_arg2` positional-skip resolver's typed equivalent
/// (`:12263-12286`): the profile token the named-probe resolves.
/// Every profile-class shape carries it (byte-verified against the
/// frozen `argv_shape_check` vectors).
fn profile_target(parsed: &VerbArgs) -> &str {
    match parsed {
        VerbArgs::Ensure { profile, .. } => profile,
        VerbArgs::Verify(VerifyTarget::Profile(profile)) => profile,
        VerbArgs::Network { profile } => profile,
        VerbArgs::ProxyEnv { profile, .. } => profile,
        VerbArgs::Rules { profile } => profile,
        VerbArgs::Allowlist { profile, .. } => profile,
        VerbArgs::AllowlistDirect { profile } => profile,
        VerbArgs::Denied(args) => &args.profile,
        VerbArgs::Lane { profile, .. } => profile,
        VerbArgs::LaneDirect { profile, .. } => profile,
        VerbArgs::DropUnauthorized { profile, .. } => profile,
        // The aggregate/teardown forms never reach the named probe.
        VerbArgs::Verify(VerifyTarget::Ensured | VerifyTarget::All)
        | VerbArgs::List
        | VerbArgs::Teardown(_)
        | VerbArgs::Passthrough => "",
    }
}

/// A reachable-only-by-bug dispatch shape: name the invariant and
/// fail closed (rc 1) instead of `unreachable!()` — the release
/// profile is `panic = "abort"`, so a panic here would skip every
/// cleanup guard (EGL-701 D2 / EGL-690 F4).
fn dispatch_invariant_failure(stderr: &mut dyn Write, detail: &str) -> io::Result<ExitCode> {
    writeln!(
        stderr,
        "Error: internal: dispatch invariant violated ({detail}); the command did not run"
    )?;
    Ok(ExitCode::FailClosed)
}

/// Render a preflight failure's exact lines and map its exit class.
fn preflight_fail(err: PreflightError, stderr: &mut dyn Write) -> io::Result<ExitCode> {
    for line in err.lines() {
        writeln!(stderr, "{line}")?;
    }
    Ok(err.exit_code())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::help::topic_page;
    use crate::preflight::MapEnv;
    use egl_runtime::backend::CommandOutput;
    use egl_runtime::mock::MockBackend;
    use std::fs;
    use std::os::unix::fs::PermissionsExt;
    use std::path::{Path, PathBuf};

    /// The preflight test fixture profile, plus one IP-literal
    /// allow-host (deterministic: no DNS in unit tests, ARC-51-D2).
    const MAIN_CONF: &str = "schema = 1\n[network]\nsubnet = 10.100.0.0/24\n\
gateway_ip = 10.100.0.2\ngateway_port = 3128\n[gateway]\nread_timeout = 30\n";
    const PINNED_CONF: &str = MAIN_CONF;

    fn args(list: &[&str]) -> Vec<OsString> {
        list.iter().map(OsString::from).collect()
    }

    /// A fresh scratch dir (the preflight convention).
    fn tempdir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("egl684-engine-{tag}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    /// The kit-test environment: synthetic `testuser` rooted at
    /// `home`, non-root, clean census.
    fn kit_env(home: &Path) -> MapEnv {
        MapEnv::new(1000)
            .set("EGRESSLOCK_KIT_ALLOW_NON_ROOT", "1")
            .set("ARCMOCK_PASSWD_HOME", home.to_str().unwrap())
    }

    fn confdir(home: &Path) -> PathBuf {
        home.join(".config/egresslock")
    }

    fn write_conf(home: &Path, profile: &str, body: &str) {
        let dir = confdir(home).join("profiles").join(profile);
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join("profile.conf"), body).unwrap();
    }

    fn write_direct_allowlist(home: &Path, profile: &str, body: &str) {
        let dir = confdir(home).join("profiles").join(profile);
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join("direct.allowlist"), body).unwrap();
    }

    fn render_usage(f: fn(&mut Vec<u8>) -> io::Result<()>) -> String {
        let mut buf = Vec::new();
        f(&mut buf).unwrap();
        String::from_utf8(buf).unwrap()
    }

    /// Run the engine over one argv and collect both sinks (a
    /// non-TTY stdin and the zero-wait test budgets).
    fn run(list: &[&str], env: &MapEnv, backend: &MockBackend) -> (ExitCode, String, String) {
        run_stdin(list, env, backend, crate::stdio::ScriptedStdin::pipe())
    }

    /// [`run`] with a scripted stdin (the `all` confirmation gates).
    fn run_stdin(
        list: &[&str],
        env: &MapEnv,
        backend: &MockBackend,
        stdin: crate::stdio::ScriptedStdin,
    ) -> (ExitCode, String, String) {
        let mut stderr: Vec<u8> = Vec::new();
        let mut stdout: Vec<u8> = Vec::new();
        let mut stdin = stdin;
        let code = engine_exit(
            OsStr::new("/nonexistent/egresslock"),
            &args(list),
            env,
            backend,
            &mut stdin,
            &crate::stdio::VerbBudgets::instant(),
            &mut stderr,
            &mut stdout,
        )
        .unwrap();
        (
            code,
            String::from_utf8(stdout).unwrap(),
            String::from_utf8(stderr).unwrap(),
        )
    }

    // --- startup order ---------------------------------------------

    #[test]
    fn the_config_selector_refuses_before_the_census_and_dispatch() {
        let home = tempdir("config-refusal");
        let env = MapEnv::new(1000)
            // A census-visible unknown variable: the refusal must
            // beat the census warning (EGL-325 before EGL-405).
            .set("EGRESSLOCK_MYSTERY", "zzz");
        let want = format!(
            "Error: --config has been removed (v0.9.0); a profile's config is always \
             ACCOUNT_HOME/.config/egresslock/profiles/PROFILE/profile.conf (no file selector, \
             no config-directory option).\n{}",
            render_usage(usage::short_usage)
        );
        for list in [
            vec!["--config"],
            vec!["--config=/tmp/x.conf"],
            vec!["ensure", "main", "--config"],
            vec!["--version", "--config"],
            vec!["-h", "--config=x"],
        ] {
            let (code, stdout, stderr) = run(&list, &env, &MockBackend::new());
            assert_eq!(code, ExitCode::Usage, "rc for {list:?}");
            assert!(stdout.is_empty(), "stdout for {list:?}");
            assert_eq!(stderr, want, "stderr for {list:?}");
        }
        let _ = fs::remove_dir_all(&home);
    }

    #[test]
    fn no_args_and_an_empty_first_token_print_the_short_synopsis() {
        let home = tempdir("bare");
        let env = kit_env(&home);
        let want = render_usage(usage::short_usage);
        for list in [&[] as &[&str], &[""]] {
            let (code, stdout, stderr) = run(list, &env, &MockBackend::new());
            assert_eq!(code, ExitCode::Ok, "rc for {list:?}");
            assert!(stderr.is_empty(), "stderr for {list:?}");
            assert_eq!(stdout, want, "stdout for {list:?}");
        }
        let _ = fs::remove_dir_all(&home);
    }

    #[test]
    fn version_first_answers_one_stamp_line() {
        let home = tempdir("version");
        let env = kit_env(&home);
        let (code, stdout, stderr) = run(&["--version"], &env, &MockBackend::new());
        assert_eq!(code, ExitCode::Ok);
        assert!(stderr.is_empty());
        assert_eq!(stdout.lines().count(), 1, "one line: {stdout:?}");
        assert!(!stdout.trim().is_empty());
        // Not first: `rules` is a known verb, so this is its profile
        // token refusal at conf resolution — the --version arm only
        // fires on argv[1].
        let (code, _, stderr) = run(&["rules", "--version"], &env, &MockBackend::new());
        assert_eq!(code, ExitCode::Usage);
        assert_eq!(
            stderr,
            "Error: invalid profile name '--version' (expected [a-z0-9][a-z0-9-]*, 1-63 chars, must not \
             start with '-').\n"
        );
        let _ = fs::remove_dir_all(&home);
    }

    #[test]
    fn the_help_forms_print_the_pinned_pages() {
        let home = tempdir("help");
        let env = kit_env(&home);
        let full = render_usage(usage::full_usage);
        for list in [&["-h"] as &[&str], &["--help"], &["help"]] {
            let (code, stdout, stderr) = run(list, &env, &MockBackend::new());
            assert_eq!(code, ExitCode::Ok, "rc for {list:?}");
            assert!(stderr.is_empty(), "stderr for {list:?}");
            assert_eq!(stdout, full, "stdout for {list:?}");
        }
        // One known topic routes to its frozen page.
        let (code, stdout, stderr) = run(&["help", "rules"], &env, &MockBackend::new());
        assert_eq!(code, ExitCode::Ok);
        assert!(stderr.is_empty());
        assert_eq!(stdout, topic_page("rules").unwrap_or_default());
        // An unknown topic is the three-line usage error.
        let (code, _, stderr) = run(&["help", "bogus"], &env, &MockBackend::new());
        assert_eq!(code, ExitCode::Usage);
        assert_eq!(
            stderr,
            "Error: unknown help topic 'bogus'.\n\
             usage: egresslock help [COMMAND or config or env]\n\
             run 'egresslock help' for the command list.\n"
        );
        let _ = fs::remove_dir_all(&home);
    }

    #[test]
    fn unknown_commands_options_and_the_retired_status_are_usage_errors() {
        let home = tempdir("unknown");
        let env = kit_env(&home);
        let short = render_usage(usage::short_usage);
        for (list, first) in [
            (vec!["frobnicate"], "Error: unknown command 'frobnicate'."),
            (vec!["status"], "Error: unknown command 'status'."),
            (vec!["-x"], "Error: unknown option '-x'."),
        ] {
            let (code, stdout, stderr) = run(&list, &env, &MockBackend::new());
            assert_eq!(code, ExitCode::Usage, "rc for {list:?}");
            assert!(stdout.is_empty(), "stdout for {list:?}");
            assert_eq!(stderr, format!("{first}\n{short}"), "stderr for {list:?}");
        }
        let _ = fs::remove_dir_all(&home);
    }

    // --- the root guard ---------------------------------------------

    #[test]
    fn root_is_refused_before_any_lock_or_conf_read() {
        // The root-venue workspace leg runs every suite as real uid 0;
        // this fixture fakes euid 0 through MapEnv while the engine's
        // root-for-account paths consult the REAL euid, so the
        // assertions below invert. Named skip (EGL-729 F5 /
        // R-EGL-729-3) so the driver can prove the guard ran instead
        // of the test silently vanishing.
        if egl_sys::process::effective_uid() == 0 {
            println!(
                "SKIP root-mock: root_is_refused_before_any_lock_or_conf_read needs a \
                 non-root process"
            );
            return;
        }
        let home = tempdir("root");
        let env = MapEnv::new(0);
        for list in [
            vec!["ensure", "main"],
            vec!["list"],
            vec!["rules", "main"],
            vec!["teardown", "all"],
            vec!["init", "p"],
            vec!["doctor"],
        ] {
            let (code, stdout, stderr) = run(&list, &env, &MockBackend::new());
            assert_eq!(code, ExitCode::FailClosed, "rc for {list:?}");
            assert!(stdout.is_empty(), "stdout for {list:?}");
            assert_eq!(
                stderr,
                "Error: egresslock must run as the account, not root — root's Podman \
                 store/netns is separate from every account's. Use 'sudo -iu ACCOUNT -- \
                 egresslock ...'.\n",
                "stderr for {list:?}"
            );
        }
        // The exact escape hatch clears it: doctor is real now and
        // runs (rc 1 here only because the empty MapEnv has no PATH).
        let env = MapEnv::new(0)
            .set("EGRESSLOCK_ALLOW_ROOT", "1")
            .set("EGRESSLOCK_KIT_ALLOW_NON_ROOT", "1")
            .set("ARCMOCK_PASSWD_HOME", home.to_str().unwrap());
        let (code, stdout, stderr) = run(&["doctor"], &env, &MockBackend::new());
        assert_eq!(code, ExitCode::FailClosed, "stderr: {stderr}");
        assert!(stdout.starts_with("podman: mock-runtime 1.0\n"), "{stdout}");
        assert!(stderr.is_empty(), "{stderr}");
        let _ = fs::remove_dir_all(&home);
    }

    // --- EGL-228-D2: shape before lock and conf ----------------------

    #[test]
    fn shape_errors_run_before_the_lock_and_any_conf_read() {
        let home = tempdir("shape");
        write_conf(&home, "main", MAIN_CONF);
        let env = kit_env(&home);
        for (list, want) in [
            (
                vec!["ensure"],
                "Error: ensure requires a profile name.\nusage: egresslock ensure PROFILE\n",
            ),
            (
                vec!["verify"],
                "Error: verify requires a profile name.\n\
                 usage: egresslock verify PROFILE\n\
                 \x20      egresslock verify all\n\
                 \x20      egresslock verify --ensured   (profiles with a running anchor)\n",
            ),
            (
                vec!["rules"],
                "Error: rules requires a profile name.\nusage: egresslock rules PROFILE\n",
            ),
            (
                vec!["teardown"],
                "Error: teardown requires an argument.\n\
                 usage: egresslock teardown PROFILE, all [--yes], or --orphans\n",
            ),
            (
                vec!["list", "x"],
                "Error: list takes no extra arguments.\nusage: egresslock list\n",
            ),
            (
                vec!["drop-unauthorized", "main"],
                "Error: drop-unauthorized requires a port.\n\
                 usage: egresslock drop-unauthorized PROFILE PORT\n",
            ),
        ] {
            let (code, stdout, stderr) = run(&list, &env, &MockBackend::new());
            assert_eq!(code, ExitCode::Usage, "rc for {list:?}");
            assert!(stdout.is_empty(), "stdout for {list:?}");
            assert_eq!(stderr, want, "stderr for {list:?}");
            assert!(
                !stderr.contains("using config"),
                "no disclosure for {list:?}"
            );
        }
        // A valid conf existed the whole time: no lock state either.
        assert!(
            !home.join(".local/state/egresslock").exists(),
            "no lock dir for shape errors"
        );
        let _ = fs::remove_dir_all(&home);
    }

    /// The anchor for the one recorded refusal-wording divergence
    /// (EGL-811): the immutable `v0.13.0-bash-final` tag still prints
    /// the pre-cap invalid-profile-name parenthetical, while D2
    /// standardizes the wording to state `1-63 chars`. Only the
    /// anchored line is aligned; the new wording is owned by the
    /// `egl-model` `ProfileNameError::Syntax` unit pin.
    const INVALID_PROFILE_NAME_ANCHOR: &str = "Error: invalid profile name ";

    /// Align the frozen invalid-profile-name refusal line to the port's
    /// printed line. Only the first line carrying the anchor is
    /// replaced, and only while both sides print one; any other input is
    /// returned unchanged, so a missing anchor on either side falls back
    /// to the raw byte comparison and reds — fail-closed both ways.
    fn align_invalid_profile_name_line(frozen: &str, port: &str) -> String {
        let Some(port_line) = port
            .lines()
            .find(|line| line.contains(INVALID_PROFILE_NAME_ANCHOR))
        else {
            return frozen.to_owned();
        };
        let Some(anchor) = frozen.find(INVALID_PROFILE_NAME_ANCHOR) else {
            return frozen.to_owned();
        };
        let start = frozen[..anchor].rfind('\n').map_or(0, |i| i + 1);
        let end = frozen[anchor..]
            .find('\n')
            .map_or(frozen.len(), |i| anchor + i);
        format!("{}{port_line}{}", &frozen[..start], &frozen[end..])
    }

    #[test]
    fn the_invalid_profile_name_alignment_is_line_scoped_and_fail_closed() {
        let frozen = "head\nError: invalid profile name '../x' (expected \
                      [a-z0-9][a-z0-9-]*, must not start with '-').\ntail\n";
        let port = "head\nError: invalid profile name '../x' (expected \
                    [a-z0-9][a-z0-9-]*, 1-63 chars, must not start with '-').\ntail\n";
        assert_eq!(align_invalid_profile_name_line(frozen, port), port);

        // A missing anchor on either side leaves the frozen bytes
        // untouched, so the raw comparison still reds instead of
        // silently passing.
        assert_eq!(
            align_invalid_profile_name_line(frozen, "head\ntail\n"),
            frozen
        );
        assert_eq!(
            align_invalid_profile_name_line("head\ntail\n", port),
            "head\ntail\n"
        );

        // Only the first anchored line moves; a second one stays frozen
        // and therefore still compares.
        assert_eq!(
            align_invalid_profile_name_line(&format!("{frozen}{frozen}"), &format!("{port}{port}")),
            format!("{port}{frozen}")
        );
    }

    /// EGL-684 R-EGL-684-2 F2 / EGL-704 D1: the `argv_shape_check`
    /// rejection vectors run standalone against the Rust applet — every
    /// vector is a usage error (rc 2), empty stdout, and a named
    /// `Error:` line, decided before the lock or any conf read. One
    /// rejection vector per profile-class verb plus the high-value
    /// extras — the F1 arm itself (bare `proxy-env`), the retired
    /// `--runtime` form, the duplicate `--yes`, `--yes` scope misuse, a
    /// quoted empty positional (EGL-246 F3), and the `--out` space-form
    /// shepherd. When `EGRESSLOCK_BASH_ORACLE_DIR` points at an
    /// extracted `v0.13.0-bash-final`, the same vectors are also pinned
    /// byte-for-byte against the frozen engine.
    #[test]
    fn shape_vectors_are_rejected_and_optionally_match_the_frozen_engine() {
        // Scrub the engine-facing env so the census is clean on both
        // sides; the vectors below never reach the account, the lock,
        // or a conf read, so nothing else can differ.
        let scrub: Vec<String> = std::env::vars()
            .map(|(key, _)| key)
            .filter(|key| key.starts_with("EGRESSLOCK_") || key.starts_with("ARCMOCK_"))
            .collect();
        let env = MapEnv::new(1000);
        let vectors: &[&[&str]] = &[
            // One rejection vector per profile-class verb.
            &["ensure"],
            &["verify"],
            &["network"],
            &["proxy-env"],
            &["rules"],
            &["allowlist"],
            &["allowlist-direct"],
            &["denied"],
            &["allow"],
            &["disallow"],
            &["allow-direct"],
            &["disallow-direct"],
            &["allow-host"],
            &["disallow-host"],
            &["drop-unauthorized"],
            &["list", "x"],
            &["teardown"],
            // Extras: the arms a per-verb sweep could miss.
            &["teardown", "--runtime"],
            &["teardown", "all", "--yes", "--yes"],
            &["ensure", "--yes", "p"],
            &["ensure", ""],
            &["proxy-env", "p", "a", "b"],
            &["proxy-env", "p", "--out", "x"],
            &["allowlist-direct", "--direct"],
            &["verify", "--ensured", "x"],
            // EGL-684 F5 / EGL-692: the `init`, `doctor` and
            // `build-gateway` shape arms (the 25 profile-class vectors
            // above never reach these verbs). Every vector here is a
            // rejection or an empty-value shape error, so nothing is
            // written and no lock or conf read runs.
            &["init"],
            &["init", "--subnet", ""],
            &["init", "--subnet="],
            &["init", "p", "--subnet"],
            &["init", "p", "--subnet", "300.1.2.3/24"],
            &["init", "p", "--subnet", "10.199.0.5/24"],
            &["init", "../x"],
            &["init", "all"],
            &["init", "v6deny"],
            &["init", "p", "extra"],
            &["doctor", "x"],
            &["build-gateway", "foo"],
            &["build-gateway", "--x"],
        ];
        for list in vectors {
            let (code, stdout, stderr) = run(list, &env, &MockBackend::new());
            assert_eq!(code, ExitCode::Usage, "rc for {list:?}");
            assert!(stdout.is_empty(), "stdout for {list:?}: {stdout}");
            assert!(
                stderr.starts_with("Error: "),
                "stderr for {list:?} is not a named error: {stderr}"
            );
            if let Some(dir) = std::env::var_os("EGRESSLOCK_BASH_ORACLE_DIR") {
                let script = std::path::Path::new(&dir).join("egresslock");
                assert!(
                    script.is_file(),
                    "EGRESSLOCK_BASH_ORACLE_DIR is set but {} is not a file",
                    script.display()
                );
                // EGL-702: the differential oracle is the frozen
                // script's non-root dispatch. Under `unshare -r` both
                // sides are root and the frozen `ensure` root guard
                // (rc 1) precedes the shape rejection, so the non-root
                // vector is not comparable.
                if egl_sys::process::effective_uid() != 0 {
                    let mut command = std::process::Command::new("bash");
                    command.arg(&script).args(list.iter().copied());
                    for key in &scrub {
                        command.env_remove(key);
                    }
                    let out = command.output().expect("frozen engine runs");
                    assert_eq!(
                        out.status.code(),
                        Some(code.as_i32()),
                        "oracle rc for {list:?}"
                    );
                    assert_eq!(
                        String::from_utf8_lossy(&out.stdout).into_owned(),
                        stdout,
                        "oracle stdout for {list:?}"
                    );
                    let frozen_stderr = String::from_utf8_lossy(&out.stderr);
                    assert_eq!(
                        align_invalid_profile_name_line(&frozen_stderr, &stderr),
                        stderr,
                        "oracle stderr for {list:?}"
                    );
                }
            }
        }
    }

    #[test]
    fn every_engine_command_is_implemented_after_chunk_1_6() {
        let home = tempdir("no-stubs");
        let env = kit_env(&home);
        assert_eq!(usage::ENGINE_COMMANDS.len(), 20);
        for verb in usage::ENGINE_COMMANDS {
            let (_, _, stderr) = run(&[verb], &env, &MockBackend::new());
            assert!(
                !stderr.contains("not yet implemented in the Rust skeleton"),
                "verb {verb} is still a stub: {stderr}"
            );
        }
        let _ = fs::remove_dir_all(&home);
    }

    // --- doctor / build-gateway run AFTER the root guard -------------

    #[test]
    fn doctor_prints_the_required_rows_and_checks_the_workloads_shape() {
        // The root-venue workspace leg runs every suite as real uid 0;
        // this fixture's synthetic non-root identity is indistinguishable
        // from the real euid on the root-for-account paths, so the
        // rows/shape assertions invert. Named skip (EGL-729 F5 /
        // R-EGL-729-3) so the driver can prove the guard ran.
        if egl_sys::process::effective_uid() == 0 {
            println!(
                "SKIP root-mock: doctor_prints_the_required_rows_and_checks_the_workloads_shape \
                 needs a non-root process"
            );
            return;
        }
        let home = tempdir("doctor");
        let env = kit_env(&home);
        for (rest, workloads_pointer) in [(&[] as &[&str], true), (&["--workloads"], false)] {
            let mut list = vec!["doctor"];
            list.extend(rest.iter().copied());
            let backend = MockBackend::new();
            let (code, stdout, stderr) = run(&list, &env, &backend);
            // The empty injected PATH leaves the required host tools
            // MISSING (rc 1); the rows themselves are the contract.
            assert_eq!(code, ExitCode::FailClosed, "rc for {list:?}");
            assert!(stderr.is_empty(), "stderr for {list:?}: {stderr}");
            for row in [
                "podman: mock-runtime 1.0\n",
                "netavark: present (podman NetworkBackend: mock-backend)\n",
                "nft: MISSING\n",
                "conntrack: MISSING\n",
                "rootless_netns: ok\n",
                "gateway image: missing (localhost/egresslock-gateway:latest)\n",
            ] {
                assert!(stdout.contains(row), "row {row:?} for {list:?}: {stdout}");
            }
            assert_eq!(
                stdout.contains(
                    "workloads: skipped (not requested; run: egresslock doctor --workloads)"
                ),
                workloads_pointer,
                "workloads pointer for {list:?}: {stdout}"
            );
        }
        // The EGL-594 refusal, exactly once, for every bad shape.
        for rest in [
            vec!["--workloads", "x"],
            vec!["--workloads", "--workloads"],
            vec!["x"],
        ] {
            let mut argv = vec!["doctor"];
            argv.extend(rest.iter().copied());
            let (code, stdout, stderr) = run(&argv, &env, &MockBackend::new());
            assert_eq!(code, ExitCode::Usage, "rc for {argv:?}");
            assert!(stdout.is_empty());
            assert_eq!(
                stderr,
                "Error: doctor takes no arguments other than --workloads.\n\
                 usage: egresslock doctor [--workloads]\n\
                 run 'egresslock help doctor' for details.\n",
                "stderr for {argv:?}"
            );
        }
        let _ = fs::remove_dir_all(&home);
    }

    #[test]
    fn build_gateway_runs_after_the_root_guard_and_checks_its_shape() {
        let home = tempdir("build-gateway");
        let env = kit_env(&home);
        // The unit-test binary has no neighbor gateway/ context: the
        // honest named refusal, not a stub, and no stdout.
        let (code, stdout, stderr) = run(&["build-gateway"], &env, &MockBackend::new());
        assert_eq!(code, ExitCode::FailClosed);
        assert!(stdout.is_empty());
        assert!(
            stderr.starts_with("Error: no gateway build context at "),
            "{stderr}"
        );
        assert!(
            stderr.ends_with("(the gateway/ directory must sit next to the engine)\n"),
            "{stderr}"
        );
        // The `--force` shape gate (EGL-687): anything else is usage.
        for rest in [&["--wat"] as &[&str], &["--force", "x"], &["x"]] {
            let mut argv = vec!["build-gateway"];
            argv.extend(rest.iter().copied());
            let (code, stdout, stderr) = run(&argv, &env, &MockBackend::new());
            assert_eq!(code, ExitCode::Usage, "rc for {argv:?}");
            assert!(stdout.is_empty());
            assert_eq!(
                stderr,
                "Error: build-gateway takes no arguments other than --force.\n\
                 usage: egresslock build-gateway [--force]\n\
                 run 'egresslock help build-gateway' for details.\n",
                "stderr for {argv:?}"
            );
        }
        let _ = fs::remove_dir_all(&home);
    }

    // --- init: parse errors under the lock, then the writer ---------

    #[test]
    fn init_parse_errors_run_under_the_lock() {
        let home = tempdir("init-parse");
        let env = kit_env(&home);
        for (list, want) in [
            (
                vec!["init"],
                "Error: init requires a profile name.\n\
                 usage: egresslock init NAME [--subnet CIDR]\n",
            ),
            (vec!["init", "--wat"], "Error: unknown init option '--wat'.\n"),
            (
                vec!["init", "--subnet"],
                "Error: --subnet requires a CIDR.\n",
            ),
            (
                vec!["init", "a", "b"],
                "Error: init takes one profile name.\n",
            ),
            (
                vec!["init", "Bad"],
                "Error: invalid profile name 'Bad' (expected [a-z0-9][a-z0-9-]*, 1-63 chars, must not start with '-').\n",
            ),
            (
                vec!["init", "all"],
                "Error: profile name 'all' is reserved (the word is used by 'egresslock teardown all'); choose another name.\n",
            ),
            (
                vec!["init", "v6deny"],
                "Error: profile name 'v6deny' is reserved (the name derives the shared IPv6-deny chain 'p_v6deny'); choose another name.\n",
            ),
        ] {
            let (code, stdout, stderr) = run(&list, &env, &MockBackend::new());
            assert_eq!(code, ExitCode::Usage, "rc for {list:?}");
            assert!(stdout.is_empty(), "stdout for {list:?}");
            assert_eq!(stderr, want, "stderr for {list:?}");
        }
        // Nothing was created by any parse refusal.
        assert!(!confdir(&home).exists());
        let _ = fs::remove_dir_all(&home);
    }

    #[test]
    fn init_writes_the_starter_pair_and_never_overwrites() {
        let home = tempdir("init-write");
        let env = kit_env(&home);
        let (code, stdout, stderr) = run(&["init", "web"], &env, &MockBackend::new());
        let confdir = confdir(&home);
        let profile_dir = confdir.join("profiles/web");
        let conf = profile_dir.join("profile.conf");
        let allowlist = profile_dir.join("proxy.allowlist");
        let direct = profile_dir.join("direct.allowlist");
        assert_eq!(code, ExitCode::Ok, "rc: {stderr}");
        assert!(stderr.is_empty());
        assert_eq!(
            stdout,
            format!(
                "init: wrote {}\n\
                 init: wrote {} (empty proxy allowlist — deny all)\n\
                 init: wrote {} (empty direct allowlist — deny all)\n\
                 init: next: run as testuser: egresslock ensure web\n",
                conf.display(),
                allowlist.display(),
                direct.display()
            )
        );
        assert_eq!(
            fs::read_to_string(&conf).unwrap(),
            "# egresslock profile configuration (schema v1).\n\
             # Profile name comes from this profile's directory name: web\n\
             schema = 1\n\
             \n\
             [network]\n\
             # Profile subnet: IPv4 CIDR, prefix 8-29, canonical network address.\n\
             subnet = 10.199.0.0/24\n\
             # Gateway address: strictly between the bridge gateway (first usable)\n\
             # address and the anchor address (last usable).\n\
             gateway_ip = 10.199.0.2\n\
             # Gateway TCP port: canonical decimal 1-65535.\n\
             gateway_port = 3128\n\
             \n\
             [gateway]\n\
             # Squid read timeout in seconds (positive integer, default 900).\n\
             read_timeout = 900\n\
             \n\
             [policy]\n"
        );
        assert_eq!(fs::read(&allowlist).unwrap(), Vec::<u8>::new());
        assert_eq!(fs::read(&direct).unwrap(), Vec::<u8>::new());
        for path in [&conf, &allowlist, &direct] {
            let mode = fs::metadata(path).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o600, "mode of {path:?}");
        }
        for dir in [&confdir, &confdir.join("profiles"), &profile_dir] {
            assert_eq!(
                fs::metadata(dir).unwrap().permissions().mode() & 0o777,
                0o700,
                "mode of {dir:?}"
            );
        }
        // Re-run: never overwrite, fail closed.
        let (code, stdout, stderr) = run(&["init", "web"], &env, &MockBackend::new());
        assert_eq!(code, ExitCode::FailClosed);
        assert!(stdout.is_empty());
        assert_eq!(
            stderr,
            format!(
                "Error: profile 'web' already exists ({}); init never overwrites.\n  \
                 to replace it, teardown + archive the profile directory first (see the policy \
                 reference's profile lifecycle).\n",
                profile_dir.display()
            )
        );
        let _ = fs::remove_dir_all(&home);
    }

    // --- conf resolution failures -----------------------------------

    #[test]
    fn a_missing_conf_is_the_two_line_rc_2_refusal() {
        let home = tempdir("missing-conf");
        let env = kit_env(&home);
        let confdir = confdir(&home);
        let (code, stdout, stderr) = run(&["rules", "main"], &env, &MockBackend::new());
        assert_eq!(code, ExitCode::Usage);
        assert!(stdout.is_empty());
        assert_eq!(
            stderr,
            format!(
                "Error: no profile config: '{}' not found\n\
                 Each profile lives in the account config directory as \
                 profiles/<name>/profile.conf (this account's config directory is '{}'). If \
                 you expected a config to be found, make sure you are running as the dedicated \
                 account (not root) and that the profile directory is in place — 'egresslock \
                 init NAME' or 'egresslock-setup init --init-conf' creates them.\n",
                confdir.join("profiles/main/profile.conf").display(),
                confdir.display()
            )
        );
        // The aggregate variant (list over an empty confdir).
        let (code, stdout, stderr) = run(&["list"], &env, &MockBackend::new());
        assert_eq!(code, ExitCode::Usage);
        assert!(stdout.is_empty());
        assert_eq!(
            stderr,
            format!(
                "Error: no profile config: no profiles in '{}'\n\
                 Checked '{}' for profile directories (profiles/<name>/profile.conf). If you \
                 expected a config to be found, make sure you are running as the dedicated \
                 account (not root) and that the profile directory is in place — 'egresslock \
                 init NAME' or 'egresslock-setup init --init-conf' creates them.\n",
                confdir.join("profiles").display(),
                confdir.join("profiles").display()
            )
        );
        let _ = fs::remove_dir_all(&home);
    }

    // --- the read verbs ----------------------------------------------

    #[test]
    fn network_list_and_proxy_env_print_their_tokens_and_rows() {
        let home = tempdir("read-verbs");
        write_conf(&home, "main", MAIN_CONF);
        write_conf(
            &home,
            "b",
            "schema = 1\n[network]\nsubnet = 10.101.0.0/24\n\
             gateway_ip = 10.101.0.2\ngateway_port = 3128\n",
        );
        let env = kit_env(&home);
        let confdir = confdir(&home);

        let (code, stdout, stderr) = run(&["network", "main"], &env, &MockBackend::new());
        assert_eq!(code, ExitCode::Ok);
        assert_eq!(stdout, "egresslock-main\n");
        assert_eq!(
            stderr,
            format!(
                "using config {}\n",
                confdir.join("profiles/main/profile.conf").display()
            )
        );

        let (code, stdout, stderr) = run(&["list"], &env, &MockBackend::new());
        assert_eq!(code, ExitCode::Ok);
        let row =
            |name: &str, net: &str, sub: &str| format!("{:<14} {:<22} {:<16}\n", name, net, sub);
        // LC_ALL=C byte order: b.conf loads before main.conf.
        assert_eq!(
            stdout,
            format!(
                "{}{}{}",
                row("NAME", "NETWORK", "SUBNET"),
                row("b", "egresslock-b", "10.101.0.0/24"),
                row("main", "egresslock-main", "10.100.0.0/24"),
            )
        );
        assert_eq!(
            stderr,
            format!(
                "using configs in {} (2 profiles)\n",
                confdir.join("profiles").display()
            )
        );

        let (code, stdout, stderr) = run(&["proxy-env", "main"], &env, &MockBackend::new());
        assert_eq!(code, ExitCode::Ok);
        let assignments = "HTTP_PROXY=http://10.100.0.2:3128\nHTTPS_PROXY=http://10.100.0.2:3128\n\
             http_proxy=http://10.100.0.2:3128\nhttps_proxy=http://10.100.0.2:3128\n\
             NO_PROXY=localhost,127.0.0.1\nno_proxy=localhost,127.0.0.1\n";
        assert_eq!(stdout, assignments);
        assert_eq!(
            stderr,
            format!(
                "using config {}\n",
                confdir.join("profiles/main/profile.conf").display()
            )
        );

        // The machine tokens stay belt-validated single values.
        for (token, value) in [
            ("proxyip", "10.100.0.2"),
            ("proxyport", "3128"),
            ("noproxy", "localhost,127.0.0.1"),
        ] {
            let (code, stdout, _) = run(&["proxy-env", "main", token], &env, &MockBackend::new());
            assert_eq!(code, ExitCode::Ok, "rc for {token}");
            assert_eq!(stdout, format!("{value}\n"), "stdout for {token}");
        }
        let _ = fs::remove_dir_all(&home);
    }

    #[test]
    fn allowlist_prints_the_stored_view_or_fails_closed_on_the_file() {
        let home = tempdir("allowlist");
        write_conf(&home, "main", MAIN_CONF);
        let env = kit_env(&home);
        let confdir = confdir(&home);
        let src = confdir.join("profiles/main/proxy.allowlist");

        // Missing: fail closed, nothing on stdout.
        let (code, stdout, stderr) = run(&["allowlist", "main"], &env, &MockBackend::new());
        assert_eq!(code, ExitCode::FailClosed);
        assert!(stdout.is_empty());
        assert_eq!(
            stderr,
            format!(
                "using config {}\nError: allowlist file missing: {} (expected \
                 profiles/main/proxy.allowlist)\n",
                confdir.join("profiles/main/profile.conf").display(),
                src.display()
            )
        );

        fs::write(&src, "example.com\nservice.example:8443\n").unwrap();
        let (code, stdout, stderr) = run(&["allowlist", "main"], &env, &MockBackend::new());
        assert_eq!(code, ExitCode::Ok);
        assert_eq!(
            stdout,
            "profile 'main' — 2 proxy entries from the allowlist file (the proxy resolves \
             each entry per request):\nexample.com\nservice.example:8443\n"
        );
        assert_eq!(
            stderr,
            format!(
                "using config {}\n",
                confdir.join("profiles/main/profile.conf").display()
            )
        );

        // The direct lane reads direct.allowlist, never profile.conf.
        let (code, stdout, _) = run(
            &["allowlist", "main", "--direct"],
            &env,
            &MockBackend::new(),
        );
        assert_eq!(code, ExitCode::Ok);
        assert_eq!(
            stdout,
            "profile 'main' — 0 direct entries from the direct.allowlist (pinned to \
             addresses at ensure; traffic is not proxied):\n"
        );
        let _ = fs::remove_dir_all(&home);
    }

    // --- rules: live bridge + pins, fail closed ----------------------

    #[test]
    fn rules_print_the_golden_policy_with_the_mock_bridge() {
        let home = tempdir("rules-golden");
        write_conf(&home, "main", PINNED_CONF);
        write_direct_allowlist(&home, "main", "10.0.0.5:8443\n");
        let env = kit_env(&home);
        let backend = MockBackend::new();
        // resolve_profile_bridge_if: network_inspect then ip -br link.
        backend.push_data_response("mockbr0".to_owned());
        backend.push_unshare_response(CommandOutput {
            status_code: Some(0),
            stdout: b"mockbr0               ether    02:11:22:33:44:55    ... bridge\n\
                      lo                     ether    00:00:00:00:00:00\n"
                .to_vec(),
            stderr: Vec::new(),
        });
        let (code, stdout, stderr) = run(&["rules", "main"], &env, &backend);
        assert_eq!(code, ExitCode::Ok, "rc: {stderr}");
        assert_eq!(
            stderr,
            format!(
                "using config {}\n",
                confdir(&home).join("profiles/main/profile.conf").display()
            )
        );
        // The frozen compiled_rules golden for profile main
        // (10.100.0.0/24, gw 10.100.0.2:3128, one IP-literal pin
        // 10.0.0.5:8443, bridge mockbr0). The gateway exemption MAC is
        // the kit pin: 02: + the first five SHA-256("main|10.100.0.2")
        // bytes = 94679071… (egl-model's sha256sum parity test).
        assert_eq!(
            stdout,
            concat!(
                "iifname != \"mockbr0\" ip saddr 10.100.0.0/24 counter drop\n",
                "ip saddr 10.100.0.0/24 iifname \"mockbr0\" ct state established,related counter accept\n",
                "ip saddr 10.100.0.0/24 iifname \"mockbr0\" ip daddr 10.100.0.1 meta l4proto { tcp, udp } th dport 53 counter accept\n",
                "ip saddr 10.100.0.0/24 iifname \"mockbr0\" ip daddr 10.100.0.2 tcp dport 3128 counter accept\n",
                "ip saddr 10.100.0.0/24 iifname \"mockbr0\" ip daddr 10.0.0.5 tcp dport 8443 counter accept\n",
                "ip saddr 10.100.0.2 iifname \"mockbr0\" ether saddr 02:94:67:90:71:49 counter accept\n",
                "ip saddr 10.100.0.0/24 ip protocol tcp update @d_main { ip daddr . tcp dport } counter\n",
                "ip saddr 10.100.0.0/24 counter drop\n",
            )
        );
        let _ = fs::remove_dir_all(&home);
    }

    #[test]
    fn rules_fail_closed_when_the_bridge_cannot_be_resolved() {
        let home = tempdir("rules-bridge");
        write_conf(&home, "main", PINNED_CONF);
        write_direct_allowlist(&home, "main", "10.0.0.5:8443\n");
        let env = kit_env(&home);
        // Default mock: inspect yields "" (unresolvable), and even a
        // returned-but-unconfirmed name fails the netns check.
        let (code, stdout, stderr) = run(&["rules", "main"], &env, &MockBackend::new());
        assert_eq!(code, ExitCode::FailClosed);
        assert!(stdout.is_empty());
        assert_eq!(
            stderr,
            format!(
                "using config {}\n\
                 Error: cannot resolve the bridge interface of egresslock-main (got '(empty)'); \
                 ensure owns network creation — run as testuser: egresslock ensure main\n\
                 Error: policy emit aborted for profile 'main' (bridge interface unresolved, fail \
                 closed) — next action: run as testuser: egresslock ensure main\n",
                confdir(&home).join("profiles/main/profile.conf").display()
            )
        );

        let backend = MockBackend::new();
        backend.push_data_response("mockbr1".to_owned());
        let (code, stdout, stderr) = run(&["rules", "main"], &env, &backend);
        assert_eq!(code, ExitCode::FailClosed);
        assert!(stdout.is_empty());
        assert_eq!(
            stderr,
            format!(
                "using config {}\n\
                 Error: bridge interface 'mockbr1' of egresslock-main not confirmed in the rootless \
                 netns (ip -br link); fail closed\n\
                 Error: policy emit aborted for profile 'main' (bridge interface unresolved, fail \
                 closed) — next action: run as testuser: egresslock ensure main\n",
                confdir(&home).join("profiles/main/profile.conf").display()
            )
        );
        let _ = fs::remove_dir_all(&home);
    }

    #[test]
    fn rules_fail_closed_when_an_allow_host_cannot_resolve() {
        let home = tempdir("rules-dns");
        write_conf(&home, "main", MAIN_CONF);
        write_direct_allowlist(&home, "main", "api.example.test:443\n");
        // Kit-test DNS lane with an unrelated entry: an unlisted host
        // is deterministically unresolvable — no live resolver.
        let env = kit_env(&home).set("EGRESSLOCK_MOCK_DNS", "other.example.test=192.0.2.1");
        let backend = MockBackend::new();
        backend.push_data_response("mockbr0".to_owned());
        backend.push_unshare_response(CommandOutput {
            status_code: Some(0),
            stdout: b"mockbr0               ether    02:11:22:33:44:55    ...\nlo  \
                     ether    00:00:00:00:00:00\n"
                .to_vec(),
            stderr: Vec::new(),
        });
        let (code, stdout, stderr) = run(&["rules", "main"], &env, &backend);
        assert_eq!(code, ExitCode::FailClosed);
        assert!(stdout.is_empty());
        // The die inside the emission substitution plus the `*`-arm
        // "unproved" hints (`allow_host_resolve_hint`, `:4351`).
        assert_eq!(
            stderr,
            format!(
                "using config {}\n\
                 Error: cannot resolve api.example.test\n\
                 hint: the name did not resolve. Whether a firewall grant for this host:port is \
                 live is not proved.\n\
                 hint: inspect: egresslock verify main\n\
                 hint: do not delete the conf line and re-ensure — that can drop a live grant \
                 without ending its flows. Do not run disallow --direct unless verify shows a \
                 matching pin record.\n",
                confdir(&home).join("profiles/main/profile.conf").display()
            )
        );
        let _ = fs::remove_dir_all(&home);
    }
}
