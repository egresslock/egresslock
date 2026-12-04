//! The `egresslock-setup` argv parser: the six verbs, the legacy flat
//! flag aliases, and the byte-exact usage-error surface
//! (`egresslock-setup:552-650`).
//!
//! The parser produces a [`SetupCli`]; every conflict gate, root gate,
//! account read and dispatch lives in [`super::run_setup`] in the same
//! order as the frozen script. Anything that exits during parsing
//! (bare invocation, `help`, `-h`/`--help`, a missing flag value, an
//! unknown token) is a [`ParseOutcome::Exit`] after its exact output.

use std::ffi::OsString;
use std::io::{self, Write};

use egl_model::diag::ExitCode;

use super::help::{self, HELP_TOPICS};

/// The six dispatch citizens in `SETUP_VERBS` order
/// (`egresslock-setup:559`).
pub const SETUP_VERBS: &[&str] = &[
    "init",
    "import",
    "doctor",
    "build-gateway",
    "apparmor",
    "help",
];

/// One parsed verb. `Help` never leaves the parser.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Verb {
    /// The account bundle.
    Init,
    /// The pair writer.
    Import,
    /// The kit/account state check.
    Doctor,
    /// The account-shell gateway build.
    BuildGateway,
    /// `apparmor add|remove|check`.
    Apparmor,
}

impl Verb {
    /// The spelling the help dispatch and the legacy-conflict messages
    /// use.
    #[must_use]
    pub fn name(self) -> &'static str {
        match self {
            Self::Init => "init",
            Self::Import => "import",
            Self::Doctor => "doctor",
            Self::BuildGateway => "build-gateway",
            Self::Apparmor => "apparmor",
        }
    }
}

/// The parsed surface: exactly the shell variables the frozen parse
/// loop sets (`egresslock-setup:73-110`).
#[derive(Clone, Debug, Default)]
pub struct SetupCli {
    /// The consumed verb (`setup_verb`); `None` is the legacy flag path.
    pub verb: Option<Verb>,
    /// `--account` / the positional operand.
    pub account: String,
    /// `--account` was seen (the legacy alias; `EGL-581-D1`).
    pub account_flag: bool,
    /// The single `ACCOUNT` operand was seen (`EGL-581-D5`).
    pub positional_account_seen: bool,
    /// The raw positional operand (before the mismatch gate).
    pub positional_account: String,
    /// `--conf` value.
    pub conf: String,
    /// `--conf` was seen, even when empty (`EGL-329`).
    pub conf_flag: bool,
    /// `--from`.
    pub from_src: String,
    /// `--allowlist`.
    pub allowlist_src: String,
    /// `--force` on `import`.
    pub import_force: bool,
    /// `--force` elsewhere (the gateway build).
    pub gw_force: bool,
    /// `--profile` value.
    pub profile_name: String,
    /// `--profile` was seen, even when empty (`EGL-333-F4`).
    pub profile_flag: bool,
    /// `--prefix` value.
    pub prefix: String,
    /// `--prefix` was seen.
    pub prefix_explicit: bool,
    /// `--enable`.
    pub enable: bool,
    /// `--init-conf`.
    pub init_conf: bool,
    /// An AppArmor add/remove action (`apparmor` in Bash).
    pub apparmor: bool,
    /// `apparmor add` / `--apparmor-add`.
    pub aa_add: bool,
    /// `apparmor remove` / `--apparmor-remove`.
    pub aa_remove: bool,
    /// `apparmor check` / `--apparmor-check`.
    pub aa_check: bool,
    /// `doctor` / `--doctor`.
    pub doctor: bool,
    /// `build-gateway` / `--build-gateway`.
    pub buildgw: bool,
    /// A legacy mode flag was seen (verb x legacy conflict).
    pub legacy_mode: bool,
    /// The conflicting legacy flag (`--doctor`, ...) named in the error.
    pub legacy_flag: &'static str,
    /// Its verb form (`doctor`, ...) named in the error.
    pub legacy_form: &'static str,
}

impl SetupCli {
    /// `--account` and the positional operand agree (or only one was
    /// given). The mismatch gate itself runs in `run_setup`.
    pub fn merge_positional_account(&mut self) {
        if self.positional_account_seen {
            self.account.clone_from(&self.positional_account);
        }
    }
}

/// The parser result: a runnable surface, or an already-printed exit.
pub enum ParseOutcome {
    /// Dispatch the parsed surface.
    Run(Box<SetupCli>),
    /// The parse answered (help/usage/error) with this exit code.
    Exit(ExitCode),
}

fn missing_value(stderr: &mut dyn Write, flag: &str) -> io::Result<ParseOutcome> {
    writeln!(stderr, "egresslock-setup: missing value for {flag}")?;
    Ok(ParseOutcome::Exit(ExitCode::Usage))
}

/// Parse the applet argv (argv[0] excluded), writing every help page
/// and usage error to the matching sink.
///
/// # Errors
/// Only the output sinks.
pub fn parse(
    args: &[OsString],
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
) -> io::Result<ParseOutcome> {
    if args.is_empty() {
        help::setup_usage(stdout)?;
        return Ok(ParseOutcome::Exit(ExitCode::Ok));
    }
    let first = args[0].to_string_lossy();
    let mut cli = SetupCli::default();
    // --- the verb is the first argument (`egresslock-setup:560-608`) ---
    if SETUP_VERBS.contains(&first.as_ref()) {
        let rest = &args[1..];
        match first.as_ref() {
            "init" => cli.verb = Some(Verb::Init),
            "import" => cli.verb = Some(Verb::Import),
            "doctor" => {
                cli.verb = Some(Verb::Doctor);
                cli.doctor = true;
            }
            "build-gateway" => {
                cli.verb = Some(Verb::BuildGateway);
                cli.buildgw = true;
            }
            "apparmor" => {
                cli.verb = Some(Verb::Apparmor);
                match rest.first().map(|a| a.to_string_lossy().into_owned()) {
                    Some(sub) if sub == "add" => {
                        cli.apparmor = true;
                        cli.aa_add = true;
                        return flag_loop(&args[2..], cli, stdout, stderr);
                    }
                    Some(sub) if sub == "remove" => {
                        cli.apparmor = true;
                        cli.aa_remove = true;
                        return flag_loop(&args[2..], cli, stdout, stderr);
                    }
                    Some(sub) if sub == "check" => {
                        cli.aa_check = true;
                        return flag_loop(&args[2..], cli, stdout, stderr);
                    }
                    // `-h|--help` stays for the flag loop (verb help wins
                    // over the missing sub-verb).
                    Some(sub) if sub == "-h" || sub == "--help" => {
                        return flag_loop(rest, cli, stdout, stderr);
                    }
                    _ => {
                        writeln!(
                            stderr,
                            "egresslock-setup: apparmor needs a sub-verb: add, remove, or check ('egresslock-setup help apparmor' has the details)"
                        )?;
                        help::setup_usage(stderr)?;
                        return Ok(ParseOutcome::Exit(ExitCode::Usage));
                    }
                }
            }
            "help" => return help_verb(rest, stdout, stderr),
            _ => unreachable!("SETUP_VERBS is exhaustive"),
        }
        return flag_loop(rest, cli, stdout, stderr);
    }
    flag_loop(args, cli, stdout, stderr)
}

/// `help` dispatch (`egresslock-setup:585-605`).
fn help_verb(
    rest: &[OsString],
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
) -> io::Result<ParseOutcome> {
    let tokens: Vec<String> = rest
        .iter()
        .map(|a| a.to_string_lossy().into_owned())
        .collect();
    if tokens.len() == 2 && tokens[0] == "env" && tokens[1] == "test" {
        help::help_topic("env test", stdout)?;
        return Ok(ParseOutcome::Exit(ExitCode::Ok));
    }
    if tokens.len() > 1 {
        writeln!(
            stderr,
            "Error: egresslock-setup help takes at most one topic."
        )?;
        help::setup_usage(stderr)?;
        return Ok(ParseOutcome::Exit(ExitCode::Usage));
    }
    let Some(topic) = tokens.first() else {
        help::setup_usage(stdout)?;
        return Ok(ParseOutcome::Exit(ExitCode::Ok));
    };
    if HELP_TOPICS.contains(&topic.as_str()) {
        help::help_topic(topic, stdout)?;
        return Ok(ParseOutcome::Exit(ExitCode::Ok));
    }
    help::unknown_topic(topic, stderr)?;
    Ok(ParseOutcome::Exit(ExitCode::Usage))
}

/// The flat flag loop (`egresslock-setup:610-650`).
fn flag_loop(
    args: &[OsString],
    mut cli: SetupCli,
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
) -> io::Result<ParseOutcome> {
    let mut i = 0;
    while i < args.len() {
        let arg = &args[i];
        let token = arg.to_string_lossy();
        // A flag that takes a value must see one at `i + 1`.
        let value = |i: usize| -> Option<String> {
            args.get(i + 1).map(|v| v.to_string_lossy().into_owned())
        };
        match token.as_ref() {
            "--account" => {
                let Some(v) = value(i) else {
                    return missing_value(stderr, "--account");
                };
                cli.account = v;
                cli.account_flag = true;
                i += 2;
            }
            "--conf" => {
                let Some(v) = value(i) else {
                    return missing_value(stderr, "--conf");
                };
                cli.conf = v;
                cli.conf_flag = true;
                i += 2;
            }
            "--from" => {
                let Some(v) = value(i) else {
                    return missing_value(stderr, "--from");
                };
                cli.from_src = v;
                i += 2;
            }
            "--allowlist" => {
                let Some(v) = value(i) else {
                    return missing_value(stderr, "--allowlist");
                };
                cli.allowlist_src = v;
                i += 2;
            }
            "--profile" => {
                let Some(v) = value(i) else {
                    return missing_value(stderr, "--profile");
                };
                cli.profile_name = v;
                cli.profile_flag = true;
                i += 2;
            }
            "--prefix" => {
                let Some(v) = value(i) else {
                    return missing_value(stderr, "--prefix");
                };
                cli.prefix = v;
                cli.prefix_explicit = true;
                i += 2;
            }
            "--enable" => {
                cli.enable = true;
                i += 1;
            }
            "--init-conf" => {
                cli.init_conf = true;
                i += 1;
            }
            "--apparmor-add" => {
                cli.apparmor = true;
                cli.aa_add = true;
                cli.legacy_mode = true;
                cli.legacy_flag = "--apparmor-add";
                cli.legacy_form = "apparmor add";
                i += 1;
            }
            "--apparmor-check" => {
                cli.aa_check = true;
                cli.legacy_mode = true;
                cli.legacy_flag = "--apparmor-check";
                cli.legacy_form = "apparmor check";
                i += 1;
            }
            "--doctor" => {
                cli.doctor = true;
                cli.legacy_mode = true;
                cli.legacy_flag = "--doctor";
                cli.legacy_form = "doctor";
                i += 1;
            }
            "--build-gateway" => {
                cli.buildgw = true;
                cli.legacy_mode = true;
                cli.legacy_flag = "--build-gateway";
                cli.legacy_form = "build-gateway";
                i += 1;
            }
            "--apparmor-remove" => {
                cli.apparmor = true;
                cli.aa_remove = true;
                cli.legacy_mode = true;
                cli.legacy_flag = "--apparmor-remove";
                cli.legacy_form = "apparmor remove";
                i += 1;
            }
            "--force" => {
                if cli.verb == Some(Verb::Import) {
                    cli.import_force = true;
                } else {
                    cli.gw_force = true;
                }
                i += 1;
            }
            "-h" | "--help" => {
                if let Some(verb) = cli.verb {
                    help::help_topic(verb.name(), stdout)?;
                } else {
                    help::setup_usage(stdout)?;
                }
                return Ok(ParseOutcome::Exit(ExitCode::Ok));
            }
            other => {
                // EGL-581-D5: one ACCOUNT operand, any single position,
                // on the three account-primary verbs.
                if !other.starts_with('-')
                    && !cli.positional_account_seen
                    && matches!(cli.verb, Some(Verb::Init | Verb::Import | Verb::Doctor))
                {
                    cli.positional_account = other.to_owned();
                    cli.positional_account_seen = true;
                    i += 1;
                    continue;
                }
                writeln!(stderr, "egresslock-setup: unknown argument: {other}")?;
                return Ok(ParseOutcome::Exit(ExitCode::Usage));
            }
        }
        let _ = &stdout;
    }
    Ok(ParseOutcome::Run(Box::new(cli)))
}
