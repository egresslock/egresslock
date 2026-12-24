//! `egresslock-setup doctor [ACCOUNT] [--profile PROFILE]` — the
//! read-only kit/account state card (`egresslock:2660-3846`, EGL-38 /
//! EGL-102 / EGL-177 / EGL-201 / EGL-345 / EGL-409 / EGL-487 /
//! EGL-503).
//!
//! The host slice (engine, unit templates, verify units, accounts,
//! pointers) runs unconditionally; the account slice (conf parse,
//! policy modes, timer, linger, gateway, `egl-base`, profile networks)
//! runs when an account operand was given. Every row is
//! `OK:`/`PROBLEM:`/`NOTE:` token-prefixed and the exit code is `1`
//! when any required item failed — doctor is a drift signal, never an
//! auto-fix: remedies are printed, never run.
//!
//! `EGL-503`: the gateway / `egl-base` image advisories call the one
//! shared [`egl_runtime::containers::probe_gateway_image_state`] +
//! [`egl_runtime::containers::evaluate_image_rebuild_notice`] core the
//! engine's `egresslock doctor` uses, through a small account-dispatched
//! [`RuntimeBackend`] adapter; the `<no value>` strip, `sha256:`
//! shortening, security-floor comparison and 30-day backstop can never
//! drift between the two applets.

use std::collections::BTreeSet;
use std::ffi::{OsStr, OsString};
use std::fs;
use std::io::{self, Write};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{SystemTime, UNIX_EPOCH};

use egl_model::diag::ExitCode;
use egl_model::policy::ProfileName;
use egl_runtime::backend::{CommandOutput, RuntimeBackend, RuntimeError};
use egl_runtime::bins::{is_executable_file, which_on_path};
use egl_runtime::capabilities::{BackendCapability, REQUIRED_CAPABILITIES};
use egl_runtime::containers::{evaluate_image_rebuild_notice, probe_gateway_image_state};
use egl_sys::process::{AccountExec, AccountIdentity};

use super::env::Warnings;
use super::{bash_printf_q, run_engine_capture, SetupContext};
use crate::preflight::EnvSource;

/// One `doctor` request resolved by the setup dispatcher.
pub(crate) struct DoctorRequest<'a> {
    /// The resolved account (`None` for the account-less host slice).
    pub account: Option<AccountIdentity>,
    /// The deployed kit prefix.
    pub prefix: &'a Path,
    /// The resolved share tree (`<share_dir>/examples` holds starters).
    pub share_dir: &'a Path,
    /// The gated explicit unit-dir hook.
    pub unit_dir_override: Option<&'a Path>,
    /// `/etc/systemd/system` (or its gated default override).
    pub unit_dir_default: &'a Path,
    /// `/usr/lib/systemd/system` (or its gated default override).
    pub deb_unit_dir_default: &'a Path,
    /// `/etc/systemd/system` (or its gated default override).
    pub etc_unit_dir_default: &'a Path,
    /// The gateway image ref.
    pub gw_img: &'a str,
    /// The legacy `--conf` display hint (absolute).
    pub conf_hint: &'a str,
    /// The explicit `--profile` (empty = aggregate).
    pub profile_name: &'a str,
    /// True only for the non-root kit hook.
    pub test_mode: bool,
    /// Effective uid (`id -u`).
    pub uid: u32,
    /// The caller's invocation directory (relative PATH entries).
    pub cwd: &'a Path,
}

/// Run the doctor card and return its exit class.
pub(crate) fn run_doctor(
    request: &DoctorRequest<'_>,
    env: &dyn EnvSource,
    warnings: &mut Warnings,
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
) -> io::Result<ExitCode> {
    let hook = env
        .lookup("EGRESSLOCK_SYSTEMCTL")
        .filter(|value| !value.is_empty());
    let systemctl_name = if request.test_mode {
        hook.as_ref()
            .map(|value| value.to_string_lossy().into_owned())
            .unwrap_or_else(|| "systemctl".to_owned())
    } else {
        warnings.ignored_hook(
            "EGRESSLOCK_SYSTEMCTL",
            hook.as_ref(),
            request.test_mode,
            stderr,
        )?;
        "systemctl".to_owned()
    };
    let env_path = env.lookup("PATH");
    let systemctl = resolve_program(&systemctl_name, request.cwd, env_path.as_deref());
    let account = request.account.clone();
    let ctx = account.as_ref().map(|account| {
        SetupContext::new(
            account.clone(),
            request.prefix.to_path_buf(),
            request.share_dir.to_path_buf(),
            request.test_mode,
            30,
        )
    });
    let confdir = ctx
        .as_ref()
        .map(|ctx| ctx.confdir.clone())
        .unwrap_or_default();

    let mut doctor = Doctor {
        account,
        ctx,
        prefix: request.prefix.to_path_buf(),
        share_dir: request.share_dir.to_path_buf(),
        unit_dir_override: request.unit_dir_override.map(Path::to_path_buf),
        unit_dir_default: request.unit_dir_default.to_path_buf(),
        deb_unit_dir_default: request.deb_unit_dir_default.to_path_buf(),
        etc_unit_dir_default: request.etc_unit_dir_default.to_path_buf(),
        gw_img: request.gw_img.to_owned(),
        conf_hint: request.conf_hint.to_owned(),
        profile_name: request.profile_name.to_owned(),
        confdir,
        test_mode: request.test_mode,
        uid: request.uid,
        env_path,
        cwd: request.cwd.to_path_buf(),
        systemctl,
        stdout,
        rc: 0,
        conf_ok: false,
        conf_profiles: Vec::new(),
        conf_files: Vec::new(),
        has_gateway: false,
        legacy_blocked: false,
        legacy_exit: None,
        verify_target_bad: false,
        probe: TimerProbe::default(),
    };
    doctor.run()
}

/// The resolved armed-state probe (`kit_verify_timer_probe`), always
/// rc 0 and row-free: the callers own the rows.
#[derive(Clone, Debug, Default)]
struct TimerProbe {
    /// Raw `is-enabled` answer (empty = probe did not answer).
    armed_state: String,
    /// `armed|disabled|masked|static|not-found|<state>|unknown`.
    armed_class: String,
    /// Timer `ActiveState` (empty = not established).
    timer_active: String,
    /// True only when the `ActiveState` lookup answered non-empty.
    timer_active_ok: bool,
    /// Timer `Result` (empty = not reported).
    timer_result: String,
    /// `NextElapseUSecRealtime` (empty = not scheduled).
    timer_next: String,
    /// True when the `NextElapseUSecRealtime` lookup answered.
    timer_next_ok: bool,
    /// True when `is-failed` said failed.
    timer_failed: bool,
}

struct Doctor<'a> {
    account: Option<AccountIdentity>,
    ctx: Option<SetupContext>,
    prefix: PathBuf,
    share_dir: PathBuf,
    unit_dir_override: Option<PathBuf>,
    unit_dir_default: PathBuf,
    deb_unit_dir_default: PathBuf,
    etc_unit_dir_default: PathBuf,
    gw_img: String,
    conf_hint: String,
    profile_name: String,
    confdir: PathBuf,
    test_mode: bool,
    uid: u32,
    env_path: Option<OsString>,
    cwd: PathBuf,
    systemctl: Option<PathBuf>,
    stdout: &'a mut dyn Write,
    rc: i32,
    conf_ok: bool,
    conf_profiles: Vec<String>,
    conf_files: Vec<PathBuf>,
    has_gateway: bool,
    legacy_blocked: bool,
    legacy_exit: Option<ExitCode>,
    verify_target_bad: bool,
    probe: TimerProbe,
}

impl Doctor<'_> {
    fn run(&mut self) -> io::Result<ExitCode> {
        self.check_engine()?;
        self.check_unit_templates()?;
        self.check_verify_units()?;
        self.check_accounts()?;
        self.check_host_pointers()?;
        if self.account.is_none() {
            return Ok(self.exit());
        }
        self.resolve_account()?;
        self.check_conf_parse()?;
        self.check_policy_modes()?;
        self.check_timer()?;
        self.check_linger()?;
        self.check_gateway()?;
        self.check_egl_base()?;
        self.check_profile_networks()?;
        Ok(self.exit())
    }

    fn exit(&self) -> ExitCode {
        if let Some(code) = self.legacy_exit {
            code
        } else if self.rc == 0 {
            ExitCode::Ok
        } else {
            ExitCode::FailClosed
        }
    }

    fn ctx(&self) -> &SetupContext {
        self.ctx
            .as_ref()
            .expect("the account slice has a setup context")
    }

    fn resolve_program(&self, name: &str) -> Option<PathBuf> {
        resolve_program(name, &self.cwd, self.env_path.as_deref())
    }

    // --- systemctl ---------------------------------------------------

    fn systemctl_output(&self, args: &[&OsStr]) -> Option<std::process::Output> {
        let program = self.systemctl.as_ref()?;
        Command::new(program)
            .args(args)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .output()
            .ok()
    }

    /// `systemctl show -p <prop> --value <unit>` → (answered, value).
    fn show(&self, property: &str, unit: &str) -> (bool, String) {
        let Some(output) = self.systemctl_output(&[
            OsStr::new("show"),
            OsStr::new("-p"),
            OsStr::new(property),
            OsStr::new("--value"),
            OsStr::new(unit),
        ]) else {
            return (false, String::new());
        };
        (
            output.status.success(),
            trim_capture(&output.stdout).to_owned(),
        )
    }

    fn is_failed(&self, unit: &str) -> bool {
        self.systemctl_output(&[OsStr::new("is-failed"), OsStr::new(unit)])
            .is_some_and(|output| output.status.success())
    }

    fn is_active_quiet(&self, unit: &str) -> bool {
        self.systemctl_output(&[
            OsStr::new("is-active"),
            OsStr::new("--quiet"),
            OsStr::new(unit),
        ])
        .is_some_and(|output| output.status.success())
    }

    // --- host slice --------------------------------------------------

    /// `kit_check_engine` (`egresslock-setup:2667-2677`).
    fn check_engine(&mut self) -> io::Result<()> {
        if self.prefix.join("egresslock").is_file() {
            writeln!(
                self.stdout,
                "OK: kit engine: present ({}) — the kit engine binary is installed",
                self.prefix.display()
            )?;
        } else {
            writeln!(
                self.stdout,
                "PROBLEM: kit engine: MISSING ({})",
                self.prefix.join("egresslock").display()
            )?;
            writeln!(
                self.stdout,
                "  fix: .deb hosts: reinstall the current package; prefix installs: re-run install-kit.sh (or pass --prefix)"
            )?;
            self.rc = 1;
        }
        Ok(())
    }

    /// `kit_check_unit_templates` (`egresslock-setup:2679-2735`).
    fn check_unit_templates(&mut self) -> io::Result<()> {
        let ud = self
            .unit_dir_override
            .clone()
            .unwrap_or_else(|| self.unit_dir_default.clone());
        let dsvc = self.deb_unit_dir_default.join("egresslock-verify@.service");
        let dtmr = self.deb_unit_dir_default.join("egresslock-verify@.timer");
        let udsvc = ud.join("egresslock-verify@.service");
        let udtmr = ud.join("egresslock-verify@.timer");
        let mut sdir: Option<PathBuf> = None;
        let mut tdir: Option<PathBuf> = None;
        if udsvc.is_file() {
            sdir = Some(ud.clone());
        } else if self.unit_dir_override.is_none() && dsvc.is_file() {
            sdir = Some(self.deb_unit_dir_default.clone());
        }
        if udtmr.is_file() {
            tdir = Some(ud);
        } else if self.unit_dir_override.is_none() && dtmr.is_file() {
            tdir = Some(self.deb_unit_dir_default.clone());
        }
        match (sdir, tdir) {
            (Some(sdir), Some(tdir)) => {
                if sdir == tdir {
                    writeln!(
                        self.stdout,
                        "OK: unit templates: installed ({}) — the verify service+timer templates are installed",
                        sdir.display()
                    )?;
                } else {
                    writeln!(
                        self.stdout,
                        "OK: unit templates: installed (MIXED dirs — service: {}; timer: {}) — the verify service+timer templates are installed",
                        sdir.display(),
                        tdir.display()
                    )?;
                    writeln!(
                        self.stdout,
                        "  check: a channel mix can shadow the package's units; confirm the loaded-fragment rows below match the channel you intend"
                    )?;
                }
            }
            (Some(sdir), None) => {
                writeln!(
                    self.stdout,
                    "PROBLEM: unit templates: PARTIAL (service: {}; timer: MISSING)",
                    sdir.display()
                )?;
                writeln!(
                    self.stdout,
                    "  fix: .deb hosts: reinstall the package; prefix installs: re-run install-kit.sh (installs both egresslock-verify@.service and .timer)"
                )?;
                self.rc = 1;
            }
            (None, Some(tdir)) => {
                writeln!(
                    self.stdout,
                    "PROBLEM: unit templates: PARTIAL (service: MISSING; timer: {})",
                    tdir.display()
                )?;
                writeln!(
                    self.stdout,
                    "  fix: .deb hosts: reinstall the package; prefix installs: re-run install-kit.sh (installs both egresslock-verify@.service and .timer)"
                )?;
                self.rc = 1;
            }
            (None, None) => {
                writeln!(
                    self.stdout,
                    "PROBLEM: unit templates: MISSING (no egresslock-verify@.service/.timer)"
                )?;
                writeln!(
                    self.stdout,
                    "  fix: .deb hosts: reinstall the package; prefix installs: re-run install-kit.sh (installs the verify unit templates)"
                )?;
                self.rc = 1;
            }
        }
        Ok(())
    }

    /// `kit_check_verify_units` (`egresslock-setup:2737-3252`).
    fn check_verify_units(&mut self) -> io::Result<()> {
        if self.systemctl.is_none() {
            writeln!(
                self.stdout,
                "NOTE: verify units: skipped (systemctl not found)"
            )?;
            return Ok(());
        }
        self.check_verify_service()?;
        self.check_verify_timer_shadow()?;
        self.check_verify_failed()?;
        self.check_verify_dangling()?;
        Ok(())
    }

    /// `kit_check_verify_service` (`egresslock-setup:3075-3129`).
    fn check_verify_service(&mut self) -> io::Result<()> {
        self.verify_target_bad = false;
        let mut frag = String::new();
        if let Some(account) = &self.account {
            frag = self
                .show(
                    "FragmentPath",
                    &format!("egresslock-verify@{}.service", account.name),
                )
                .1;
        }
        if frag.is_empty() {
            frag = self.show("FragmentPath", "egresslock-verify@.service").1;
        }
        let ud = self
            .unit_dir_override
            .clone()
            .unwrap_or_else(|| self.unit_dir_default.clone());
        if !frag.is_empty() {
            let exec_start = first_exec_start(&frag);
            let deb = self.deb_unit_dir_default.join("egresslock-verify@.service");
            let frag_path = Path::new(&frag);
            if path_under(frag_path, &self.etc_unit_dir_default)
                && deb.is_file()
                && !same_file(&deb, frag_path)
            {
                self.emit_verify_shadow(&frag, exec_start.as_deref(), &deb)?;
                self.rc = 1;
            } else {
                match exec_start.as_deref() {
                    None | Some("") => {
                        writeln!(
                            self.stdout,
                            "PROBLEM: verify unit: ExecStart missing in {frag}"
                        )?;
                        writeln!(
                            self.stdout,
                            "  fix: the template at {frag} is corrupted — reinstall the channel that owns it (prefix installs: re-run install-kit.sh; .deb hosts: reinstall the package)"
                        )?;
                        self.rc = 1;
                    }
                    Some(exec_start) => {
                        let exec_path = Path::new(exec_start);
                        if !exec_path.is_file() || !is_executable_file(exec_path) {
                            writeln!(
                                self.stdout,
                                "PROBLEM: verify unit: ExecStart target missing/not executable: {exec_start} (loaded from {frag})"
                            )?;
                            writeln!(
                                self.stdout,
                                "  fix: the unit points at an uninstalled/renamed kit — reinstall that channel (uninstalled prefix: re-run install-kit.sh, or switch to the .deb)"
                            )?;
                            self.verify_target_bad = true;
                            self.rc = 1;
                        }
                    }
                }
            }
        } else if ud.join("egresslock-verify@.service").is_file() {
            writeln!(
                self.stdout,
                "NOTE: verify unit fragment: not resolved by systemctl (template file present at {}); ExecStart/shadow rows skipped",
                ud.join("egresslock-verify@.service").display()
            )?;
            writeln!(
                self.stdout,
                "  check: sudo systemctl daemon-reload and re-run --doctor — systemd has not loaded the template (fresh install without a reload, or systemd is not running)"
            )?;
        }
        Ok(())
    }

    /// The `PROBLEM: verify unit: SHADOWED` row and its classified fix
    /// (EGL-102-D6-R5).
    fn emit_verify_shadow(
        &mut self,
        frag: &str,
        exec_start: Option<&str>,
        deb: &Path,
    ) -> io::Result<()> {
        writeln!(
            self.stdout,
            "PROBLEM: verify unit: SHADOWED — systemd loads {frag}, not the deb's {} (/etc precedence; a leftover prefix-install template defeats the deb's unit)",
            deb.display()
        )?;
        let exec_path = exec_start.unwrap_or("");
        let shadow_dir = match exec_path.rfind('/') {
            Some(index) => &exec_path[..index],
            None => exec_path,
        };
        let deb_libdir = deb
            .parent()
            .and_then(Path::parent)
            .map(|dir| dir.join("egresslock"))
            .unwrap_or_default();
        if !shadow_dir.is_empty()
            && Path::new(shadow_dir) != deb_libdir
            && (Path::new(shadow_dir).join("egresslock").exists()
                || Path::new(shadow_dir).join("VERSION").exists())
        {
            writeln!(
                self.stdout,
                "  fix: the prefix kit at {shadow_dir} is still installed — remove it: uninstall-kit.sh --prefix {shadow_dir} (from the checkout/tarball that installed it; it also removes these stale /etc templates). The .deb needs no reinstall."
            )?;
        } else if !exec_path.is_empty() && exec_path.ends_with("/egresslock/egresslock-verify") {
            let mut remove = frag.to_owned();
            let timer = format!("{}.timer", strip_suffix_or(frag, ".service"));
            if frag.ends_with(".service")
                && path_under(Path::new(&timer), &self.etc_unit_dir_default)
                && Path::new(&timer).exists()
            {
                remove.push(' ');
                remove.push_str(&timer);
            }
            writeln!(
                self.stdout,
                "  fix: stale /etc templates only (the kit that installed them is gone) — remove them: sudo rm {remove} && sudo systemctl daemon-reload. The .deb needs no reinstall."
            )?;
        } else {
            writeln!(
                self.stdout,
                "  fix: {frag} does not look like an egresslock product template (ExecStart outside a kit directory) — it may be yours; inspect it before removing anything. If it is a leftover, sudo rm {frag} && sudo systemctl daemon-reload; while it shadows the deb's unit, the package's ExecStart is not in effect."
            )?;
        }
        Ok(())
    }

    /// `kit_check_verify_timer_shadow` (`egresslock-setup:3131-3225`).
    fn check_verify_timer_shadow(&mut self) -> io::Result<()> {
        let tfrag = self.show("FragmentPath", "egresslock-verify@.timer").1;
        if path_under(Path::new(&tfrag), &self.etc_unit_dir_default) && tfrag.ends_with(".timer") {
            let tdeb = self.deb_unit_dir_default.join("egresslock-verify@.timer");
            if tdeb.is_file()
                && !same_file(&tdeb, Path::new(&tfrag))
                && !same_bytes(&tdeb, Path::new(&tfrag))
            {
                writeln!(
                    self.stdout,
                    "PROBLEM: verify timer template: SHADOWED — systemd loads {tfrag}, not the deb's {} (/etc precedence)",
                    tdeb.display()
                )?;
                writeln!(
                    self.stdout,
                    "  fix: {tfrag} does not match this package's timer template and may be yours — inspect it before removing anything; if it is a leftover from another install, sudo rm {tfrag} && sudo systemctl daemon-reload. While it shadows the deb's timer, the package's schedule is not in effect."
                )?;
                self.rc = 1;
            }
        }
        Ok(())
    }

    /// `kit_check_verify_failed` (`egresslock-setup:3131-3225`).
    fn check_verify_failed(&mut self) -> io::Result<()> {
        let mut order: Vec<String> = Vec::new();
        let mut seen: BTreeSet<String> = BTreeSet::new();
        if let Some(output) = self.systemctl_output(&[
            OsStr::new("list-units"),
            OsStr::new("--failed"),
            OsStr::new("--no-legend"),
            OsStr::new("--"),
            OsStr::new("egresslock-verify@*"),
        ]) {
            for row in trim_capture(&output.stdout).lines() {
                if row.is_empty() {
                    continue;
                }
                if let Some(token) = row
                    .split_ascii_whitespace()
                    .find(|token| token.starts_with("egresslock-verify@"))
                {
                    if let Some(account) = &self.account {
                        let service = format!("egresslock-verify@{}.service", account.name);
                        let timer = format!("egresslock-verify@{}.timer", account.name);
                        if token != service && token != timer {
                            continue;
                        }
                    }
                    if seen.insert(token.to_owned()) {
                        order.push(token.to_owned());
                    }
                }
            }
        }
        if let Some(account) = &self.account {
            for unit in [
                format!("egresslock-verify@{}.service", account.name),
                format!("egresslock-verify@{}.timer", account.name),
            ] {
                if !seen.contains(&unit) && self.is_failed(&unit) {
                    seen.insert(unit.clone());
                    order.push(unit);
                }
            }
        }
        let failset: BTreeSet<String> = order.iter().cloned().collect();
        let mut any = false;
        // Timers first: their row owns the armed state, so a failed
        // service's "see the timer row above" pointer resolves.
        for unit in order.iter().filter(|unit| unit.ends_with(".timer")) {
            self.emit_verify_failed(unit, &failset)?;
            any = true;
        }
        for unit in order.iter().filter(|unit| unit.ends_with(".service")) {
            self.emit_verify_failed(unit, &failset)?;
            any = true;
        }
        if any {
            self.rc = 1;
        }
        Ok(())
    }

    /// One failed-row emitter (`kit_emit_verify_failed`).
    fn emit_verify_failed(&mut self, unit: &str, failset: &BTreeSet<String>) -> io::Result<()> {
        let acct = strip_suffix_or(
            strip_suffix_or(
                unit.strip_prefix("egresslock-verify@").unwrap_or(unit),
                ".service",
            ),
            ".timer",
        )
        .to_owned();
        let timer = format!("egresslock-verify@{acct}.timer");
        self.probe_timer(&acct);

        if unit.ends_with(".timer") {
            match self.probe.armed_class.as_str() {
                "armed" => {
                    writeln!(
                        self.stdout,
                        "PROBLEM: {unit}: FAILED — the timer is enabled but not running ({}); the verify service did not run",
                        timer_result_text(&self.probe.timer_result)
                    )?;
                    writeln!(self.stdout, "  fix: sudo systemctl reset-failed {unit}")?;
                    writeln!(self.stdout, "  fix: sudo systemctl restart {unit}")?;
                    writeln!(self.stdout, "  inspect: sudo journalctl -u {unit} -n 20")?;
                    writeln!(self.stdout, "  note: an empty journal means the start error was rotated out; the clear + restart above still re-arms it")?;
                    writeln!(self.stdout, "  check: sudo systemctl is-active {unit}")?;
                    writeln!(self.stdout, "  check: sudo egresslock-setup doctor {acct}")?;
                }
                "disabled" => {
                    writeln!(
                        self.stdout,
                        "PROBLEM: {unit}: FAILED and not enabled — the drift-check timer is disarmed; no verify run is scheduled"
                    )?;
                    self.emit_rearm_lines(&acct)?;
                    writeln!(self.stdout, "  check: sudo egresslock-setup doctor {acct}")?;
                }
                "masked" => {
                    writeln!(
                        self.stdout,
                        "PROBLEM: {unit}: FAILED and masked — systemd will not start it until it is unmasked"
                    )?;
                    self.emit_rearm_lines(&acct)?;
                    writeln!(self.stdout, "  check: sudo egresslock-setup doctor {acct}")?;
                }
                "static" => {
                    writeln!(
                        self.stdout,
                        "PROBLEM: {unit}: FAILED and not enableable (static) — the unit template is missing or corrupt"
                    )?;
                    self.emit_rearm_lines(&acct)?;
                    writeln!(self.stdout, "  check: sudo egresslock-setup doctor {acct}")?;
                }
                "not-found" => {
                    writeln!(
                        self.stdout,
                        "PROBLEM: {unit}: FAILED and not found — the unit template is missing or corrupt"
                    )?;
                    self.emit_rearm_lines(&acct)?;
                    writeln!(self.stdout, "  check: sudo egresslock-setup doctor {acct}")?;
                }
                _ => {
                    let suffix = if self.probe.armed_state.is_empty() {
                        String::new()
                    } else {
                        format!(": {}", self.probe.armed_state)
                    };
                    writeln!(
                        self.stdout,
                        "PROBLEM: {unit}: FAILED — the timer is in a failed state (armed state unknown{suffix})"
                    )?;
                    writeln!(self.stdout, "  fix: sudo systemctl reset-failed {unit}")?;
                    writeln!(self.stdout, "  fix: sudo systemctl restart {unit}")?;
                    writeln!(self.stdout, "  check: sudo systemctl is-active {unit}")?;
                    writeln!(self.stdout, "  check: sudo egresslock-setup doctor {acct}")?;
                }
            }
            return Ok(());
        }

        let status = self.show("ExecMainStatus", unit).1;
        let result = self.show("Result", unit).1;
        let why = service_cause(&status, &result);

        if status == "203" && self.verify_target_bad {
            writeln!(
                self.stdout,
                "NOTE: {unit}: failed (203/EXEC) — explained by the verify-unit row above"
            )?;
            return Ok(());
        }

        if status == "203" {
            writeln!(self.stdout, "PROBLEM: {unit}: FAILED — {why}")?;
            self.emit_last_line(unit)?;
            self.emit_next_line()?;
            writeln!(self.stdout, "  inspect: sudo journalctl -u {unit} -n 20")?;
            writeln!(
                self.stdout,
                "  fix: fix what the journal names (a broken or unreachable ExecStart), then: sudo systemctl reset-failed {unit}"
            )?;
            writeln!(self.stdout, "  check: sudo egresslock-setup doctor {acct}")?;
            return Ok(());
        }

        match self.probe.armed_class.as_str() {
            "armed" => writeln!(self.stdout, "PROBLEM: {unit}: FAILED — {why}")?,
            "disabled" | "masked" | "static" | "not-found" => writeln!(
                self.stdout,
                "PROBLEM: {unit}: FAILED — {why}; the timer is not enabled, so no further checks are scheduled"
            )?,
            _ => writeln!(
                self.stdout,
                "PROBLEM: {unit}: FAILED — {why}; the timer's armed state could not be determined, so whether further checks are scheduled is unknown"
            )?,
        }
        self.emit_last_line(unit)?;
        self.emit_next_line()?;
        // EGL-346: a known named profile makes an exit-1 run's repair an
        // account-scoped re-ensure ahead of the re-run.
        if status == "1" {
            if let Some(account) = &self.account {
                if account.name == acct && ProfileName::is_valid_syntax(&self.profile_name) {
                    writeln!(
                        self.stdout,
                        "  fix: sudo -iu {acct} -- egresslock ensure {}",
                        self.profile_name
                    )?;
                }
            }
        }
        writeln!(self.stdout, "  fix: sudo systemctl reset-failed {unit}")?;
        writeln!(self.stdout, "  fix: sudo systemctl start {unit}")?;
        if self.probe.armed_class != "armed" {
            if failset.contains(&timer) {
                match self.probe.armed_class.as_str() {
                    "disabled" | "masked" | "static" | "not-found" => writeln!(
                        self.stdout,
                        "  fix: re-arm the timer — see its FAILED row above for the exact command"
                    )?,
                    _ => writeln!(
                        self.stdout,
                        "  fix: the timer is failed too — see its FAILED row above for the reset-failed and restart commands"
                    )?,
                }
            } else {
                self.emit_rearm_lines(&acct)?;
            }
        }
        writeln!(self.stdout, "  inspect: sudo journalctl -u {unit} -n 20")?;
        writeln!(
            self.stdout,
            "  note: an empty journal means earlier details were rotated out; the systemctl start above writes fresh output there"
        )?;
        writeln!(self.stdout, "  check: sudo egresslock-setup doctor {acct}")?;
        Ok(())
    }

    /// `kit_verify_rearm_lines` (`egresslock-setup:3350-3375`).
    fn emit_rearm_lines(&mut self, account: &str) -> io::Result<()> {
        let timer = format!("egresslock-verify@{account}.timer");
        let rearm = format!("sudo egresslock-setup init {account} --enable");
        match self.probe.armed_class.as_str() {
            "masked" => {
                writeln!(self.stdout, "  fix: sudo systemctl unmask {timer}")?;
                writeln!(self.stdout, "  fix: sudo systemctl reset-failed {timer}")?;
                writeln!(self.stdout, "  fix: {rearm}")?;
            }
            "static" | "not-found" => {
                writeln!(
                    self.stdout,
                    "  fix: reinstall the channel that owns the verify unit templates (prefix installs: re-run install-kit.sh; .deb hosts: reinstall the package)"
                )?;
                writeln!(self.stdout, "  fix: sudo systemctl daemon-reload")?;
                writeln!(self.stdout, "  fix: {rearm}")?;
            }
            "disabled" => {
                writeln!(self.stdout, "  fix: sudo systemctl reset-failed {timer}")?;
                writeln!(self.stdout, "  fix: {rearm}")?;
            }
            "unknown" => {
                writeln!(
                    self.stdout,
                    "  fix: check whether the timer is enabled: systemctl is-enabled {timer}"
                )?;
                writeln!(self.stdout, "  fix: if it is not enabled, re-arm: {rearm}")?;
            }
            _ => {
                writeln!(
                    self.stdout,
                    "  fix: check the timer state (systemd reported '{}'): sudo systemctl status {timer}",
                    self.probe.armed_state
                )?;
                writeln!(self.stdout, "  fix: if it is not enabled, re-arm: {rearm}")?;
            }
        }
        Ok(())
    }

    /// `kit_verify_last_line` (`egresslock-setup:3377-3391`).
    fn emit_last_line(&mut self, unit: &str) -> io::Result<()> {
        let (start_ok, start) = self.show("ExecMainStartTimestamp", unit);
        let (exit_ok, exit) = self.show("ExecMainExitTimestamp", unit);
        let last = if !exit.is_empty() && exit != "n/a" {
            exit
        } else if !start.is_empty() && start != "n/a" {
            start
        } else if start_ok && exit_ok {
            "never".to_owned()
        } else {
            "unknown".to_owned()
        };
        writeln!(self.stdout, "  last: {last}")
    }

    /// `kit_verify_next_line`.
    fn emit_next_line(&mut self) -> io::Result<()> {
        if !self.probe.timer_next.is_empty() && self.probe.timer_next != "n/a" {
            writeln!(self.stdout, "  next: {}", self.probe.timer_next)
        } else if self.probe.timer_next_ok {
            writeln!(self.stdout, "  next: not scheduled")
        } else {
            writeln!(self.stdout, "  next: unknown")
        }
    }

    /// `kit_verify_timer_probe` (`egresslock-setup:2770-2830`).
    fn probe_timer(&mut self, account: &str) {
        let timer = format!("egresslock-verify@{account}.timer");
        let armed_state = self
            .systemctl_output(&[OsStr::new("is-enabled"), OsStr::new(&timer)])
            .map(|output| trim_capture(&output.stdout).to_owned())
            .unwrap_or_default();
        let armed_class = match armed_state.as_str() {
            "enabled" | "enabled-runtime" => "armed",
            "disabled" => "disabled",
            "masked" | "masked-runtime" => "masked",
            "static" | "not-found" => armed_state.as_str(),
            "indirect" | "" => "unknown",
            other => other,
        }
        .to_owned();
        let (active_ok, active) = self.show("ActiveState", &timer);
        let active_ok = active_ok && !active.is_empty();
        let result = self.show("Result", &timer).1;
        let (next_ok, next) = self.show("NextElapseUSecRealtime", &timer);
        self.probe = TimerProbe {
            armed_state,
            armed_class,
            timer_active: if active_ok { active } else { String::new() },
            timer_active_ok: active_ok,
            timer_result: result,
            timer_next: if next_ok { next } else { String::new() },
            timer_next_ok: next_ok,
            timer_failed: self.is_failed(&timer),
        };
    }

    /// `kit_check_verify_dangling` (`egresslock-setup:3227-3252`).
    fn check_verify_dangling(&mut self) -> io::Result<()> {
        let ud = self
            .unit_dir_override
            .clone()
            .unwrap_or_else(|| self.unit_dir_default.clone());
        let wants = ud.join("timers.target.wants");
        let Ok(entries) = fs::read_dir(&wants) else {
            return Ok(());
        };
        let mut paths: Vec<PathBuf> = entries
            .filter_map(Result::ok)
            .map(|entry| entry.path())
            .filter(|path| {
                path.extension()
                    .is_some_and(|ext| ext == OsStr::new("timer"))
            })
            .collect();
        paths.sort_by(|a, b| a.as_os_str().as_bytes().cmp(b.as_os_str().as_bytes()));
        for path in paths {
            let Ok(link_meta) = fs::symlink_metadata(&path) else {
                continue;
            };
            if !link_meta.file_type().is_symlink() || fs::metadata(&path).is_ok() {
                continue;
            }
            let name = path
                .file_name()
                .map(|name| name.to_string_lossy().into_owned())
                .unwrap_or_default();
            writeln!(
                self.stdout,
                "PROBLEM: verify timer: DANGLING enablement — {} points at a missing template ({name})",
                path.display()
            )?;
            writeln!(
                self.stdout,
                "  systemd lists a not-found timer forever; remove the symlink: sudo rm {}",
                path.display()
            )?;
            self.rc = 1;
        }
        Ok(())
    }

    /// `kit_check_accounts` (`egresslock-setup:3289-3340`, EGL-201).
    fn check_accounts(&mut self) -> io::Result<()> {
        if self.account.is_some() || self.systemctl.is_none() {
            return Ok(());
        }
        let accounts = self.verify_accounts();
        if accounts.is_empty() {
            writeln!(
                self.stdout,
                "NOTE: no accounts have egresslock-verify services on this host"
            )?;
            return Ok(());
        }
        let mut failed: BTreeSet<String> = BTreeSet::new();
        if let Some(output) = self.systemctl_output(&[
            OsStr::new("list-units"),
            OsStr::new("--failed"),
            OsStr::new("--no-legend"),
            OsStr::new("--"),
            OsStr::new("egresslock-verify@*"),
        ]) {
            for row in trim_capture(&output.stdout).lines() {
                if row.contains("not-found") {
                    continue;
                }
                for token in row.split_ascii_whitespace() {
                    if let Some(rest) = token.strip_prefix("egresslock-verify@") {
                        if let Some(account) = rest.strip_suffix(".service") {
                            failed.insert(account.to_owned());
                            break;
                        }
                        if let Some(account) = rest.strip_suffix(".timer") {
                            failed.insert(account.to_owned());
                            break;
                        }
                    }
                }
            }
        }
        let n = accounts.len();
        let f = failed.len();
        if f == 0 {
            writeln!(
                self.stdout,
                "OK: all egresslock-verify services healthy ({n}/{n})"
            )?;
        } else {
            writeln!(
                self.stdout,
                "PROBLEM: egresslock-verify services: {f} of {n} failed"
            )?;
        }
        let noun = if n == 1 { "account" } else { "accounts" };
        writeln!(
            self.stdout,
            "NOTE: egresslock-verify services are set up for {n} {noun}: {} — to check an account: sudo egresslock-setup doctor ACCOUNT",
            accounts.join(", ")
        )?;
        Ok(())
    }

    /// `kit_verify_accounts` (`egresslock-setup:3254-3287`).
    fn verify_accounts(&self) -> Vec<String> {
        let mut accounts: BTreeSet<String> = BTreeSet::new();
        if let Some(output) = self.systemctl_output(&[
            OsStr::new("list-units"),
            OsStr::new("--all"),
            OsStr::new("--no-legend"),
            OsStr::new("--"),
            OsStr::new("egresslock-verify@*"),
        ]) {
            for row in trim_capture(&output.stdout).lines() {
                if row.contains("not-found") {
                    continue;
                }
                for token in row.split_ascii_whitespace() {
                    if let Some(rest) = token.strip_prefix("egresslock-verify@") {
                        if let Some(account) = rest.strip_suffix(".timer") {
                            accounts.insert(account.to_owned());
                            break;
                        }
                        if let Some(account) = rest.strip_suffix(".service") {
                            accounts.insert(account.to_owned());
                            break;
                        }
                    }
                }
            }
        }
        accounts.into_iter().collect()
    }

    /// `kit_check_host_pointers` (`egresslock-setup:3342-3348`).
    fn check_host_pointers(&mut self) -> io::Result<()> {
        if self.account.is_none() {
            writeln!(
                self.stdout,
                "NOTE: account wiring (conf, policy file modes, timer, linger, gateway image, egl-base image): not examined (no account operand) — run: sudo egresslock-setup doctor ACCOUNT"
            )?;
        }
        writeln!(
            self.stdout,
            "NOTE: AppArmor: see egresslock-setup apparmor check (pasta slice)"
        )
    }

    // --- account slice ----------------------------------------------

    /// `doctor_resolve_account` (EGL-795 D4/D8): run the fail-closed
    /// legacy `*.conf` guard BEFORE scanning `profiles/`, then resolve
    /// the profile.conf files to inspect.
    fn resolve_account(&mut self) -> io::Result<()> {
        let hints = crate::cmds::common::LegacyHintPaths::from_share_dir(&self.share_dir);
        match crate::cmds::common::legacy_flat_conf_refusal_with_paths(&self.confdir, &hints) {
            Ok(Some(lines)) => {
                let names = legacy_names(&lines);
                writeln!(
                    self.stdout,
                    "FAIL: legacy v0.15 layout detected ({names}) in '{}' — run the migration script: {} (see {}); nothing was changed (fail closed)",
                    self.confdir.display(),
                    hints.script,
                    hints.doc
                )?;
                self.rc = 1;
                self.legacy_blocked = true;
                self.legacy_exit = Some(ExitCode::Usage);
                self.conf_ok = false;
                self.conf_files.clear();
                self.conf_profiles.clear();
                return Ok(());
            }
            Ok(None) => {}
            Err(err) => {
                writeln!(
                    self.stdout,
                    "FAIL: legacy v0.15 layout guard could not inspect '{}': {err} — run the migration script: {} (see {}); refusing to inspect profiles (fail closed)",
                    self.confdir.display(),
                    hints.script,
                    hints.doc
                )?;
                self.rc = 1;
                self.legacy_blocked = true;
                self.legacy_exit = Some(ExitCode::FailClosed);
                self.conf_ok = false;
                self.conf_files.clear();
                self.conf_profiles.clear();
                return Ok(());
            }
        }
        if !self.conf_hint.is_empty()
            && self.profile_name.is_empty()
            && Path::new(&self.conf_hint).is_file()
        {
            if let Some(hint) = first_profile_line(Path::new(&self.conf_hint)) {
                if ProfileName::is_valid_syntax(&hint) && hint != "all" && hint != "v6deny" {
                    self.profile_name = hint;
                }
            }
        }
        self.conf_files = if self.profile_name.is_empty() {
            sorted_profile_conf_files(&self.confdir)
        } else {
            vec![self
                .confdir
                .join("profiles")
                .join(&self.profile_name)
                .join("profile.conf")]
        };
        self.has_gateway = self.conf_files.iter().any(|conf| conf.is_file());
        Ok(())
    }

    /// `kit_check_conf_parse` (EGL-795 D4/D8): v1 profile.conf paths.
    fn check_conf_parse(&mut self) -> io::Result<()> {
        if self.legacy_blocked {
            return Ok(());
        }
        if !self.profile_name.is_empty() {
            let profile = self.profile_name.clone();
            let conf_path = self
                .confdir
                .join("profiles")
                .join(&profile)
                .join("profile.conf");
            let run = run_engine_capture(self.ctx(), &["network", &profile]);
            if run.success {
                writeln!(
                    self.stdout,
                    "OK: conf parse: ok (profile '{profile}' in {}) — the account can read and parse the conf",
                    conf_path.display()
                )?;
                self.conf_ok = true;
                self.conf_profiles = vec![profile];
            } else {
                writeln!(
                    self.stdout,
                    "PROBLEM: conf parse: FAIL (profile '{profile}')"
                )?;
                write_stdout_indented(self.stdout, &run.stdout)?;
                write_stderr_indented(self.stdout, &run.stderr)?;
                if conf_path.is_file() {
                    writeln!(
                        self.stdout,
                        "  fix: correct the conf (see the engine output above)"
                    )?;
                } else {
                    writeln!(
                        self.stdout,
                        "  fix: install the profile directory with: sudo egresslock-setup import {} --from PROFILE_DIR",
                        self.account_name()
                    )?;
                    if profile == "main" {
                        writeln!(
                            self.stdout,
                            "  or ship the starter: sudo egresslock-setup init {} --init-conf",
                            self.account_name()
                        )?;
                    }
                }
                self.rc = 1;
            }
        } else {
            let run = run_engine_capture(self.ctx(), &["list"]);
            if run.success {
                writeln!(
                    self.stdout,
                    "OK: conf parse: ok ({}) — the account can read and parse the confs",
                    self.confdir.join("profiles").display()
                )?;
                self.conf_ok = true;
                self.conf_profiles = run
                    .stdout
                    .lines()
                    .skip(1)
                    .filter_map(|line| line.split_ascii_whitespace().next())
                    .map(str::to_owned)
                    .collect();
            } else {
                writeln!(
                    self.stdout,
                    "PROBLEM: conf parse: FAIL ({})",
                    self.confdir.join("profiles").display()
                )?;
                write_stdout_indented(self.stdout, &run.stdout)?;
                write_stderr_indented(self.stdout, &run.stderr)?;
                if self.conf_files.is_empty() {
                    writeln!(
                        self.stdout,
                        "  fix: ship the starter: sudo egresslock-setup init {} --init-conf",
                        self.account_name()
                    )?;
                    writeln!(
                        self.stdout,
                        "  or import an existing profile: sudo egresslock-setup import {} --from PROFILE_DIR",
                        self.account_name()
                    )?;
                } else {
                    writeln!(
                        self.stdout,
                        "  fix: correct the conf (see the engine output above)"
                    )?;
                }
                self.rc = 1;
            }
        }
        Ok(())
    }

    /// `kit_check_policy_modes` (EGL-795 D8): check 0600 modes on
    /// `profile.conf`, `proxy.allowlist`, and (if present)
    /// `direct.allowlist`, plus 0700 on `profiles/` and each
    /// `profiles/<name>/`.
    fn check_policy_modes(&mut self) -> io::Result<()> {
        if self.legacy_blocked {
            return Ok(());
        }
        let mut rc = 0;
        let mut checked = 0u32;
        let mut bad = 0;
        let mut unknown = 0;
        let mut candidates: Vec<PathBuf> = Vec::new();
        let mut dirs_to_check: Vec<PathBuf> = Vec::new();
        let profiles_dir = self.confdir.join("profiles");
        if profiles_dir.is_dir() {
            dirs_to_check.push(profiles_dir.clone());
        }
        for conf in &self.conf_files {
            if !conf.is_file() {
                continue;
            }
            candidates.push(conf.clone());
            if let Some(dir) = conf.parent() {
                candidates.push(dir.join("proxy.allowlist"));
                let direct = dir.join("direct.allowlist");
                if direct.is_file() {
                    candidates.push(direct);
                }
                if dir.is_dir() {
                    dirs_to_check.push(dir.to_path_buf());
                }
            }
        }
        for path in candidates {
            if !path.is_file() {
                continue;
            }
            let meta = match fs::metadata(&path) {
                Ok(meta) => meta,
                Err(_) => {
                    writeln!(
                        self.stdout,
                        "NOTE: policy file modes: unknown ({}) — the mode could not be read, so it was not checked",
                        path.display()
                    )?;
                    unknown = 1;
                    continue;
                }
            };
            checked += 1;
            let mode = meta.permissions().mode() & 0o7777;
            let mode_text = format!("{mode:o}");
            if mode_text != "600" {
                writeln!(
                    self.stdout,
                    "PROBLEM: policy file modes: {} is {mode_text}, not 0600 — the account's policy files are owner-only (0600), and proxy allow rewrites only a 0600 allowlist",
                    path.display()
                )?;
                writeln!(
                    self.stdout,
                    "  fix: sudo -u {} -- chmod 600 -- {}",
                    self.account_name(),
                    bash_printf_q(&path.to_string_lossy())
                )?;
                bad = 1;
            }
        }
        for dir in dirs_to_check {
            let meta = match fs::metadata(&dir) {
                Ok(meta) => meta,
                Err(_) => {
                    writeln!(
                        self.stdout,
                        "NOTE: policy file modes: unknown ({}) — the mode could not be read, so it was not checked",
                        dir.display()
                    )?;
                    unknown = 1;
                    continue;
                }
            };
            let mode = meta.permissions().mode() & 0o7777;
            if mode != 0o700 {
                writeln!(
                    self.stdout,
                    "PROBLEM: policy file modes: {} is {mode:o}, not 0700 — profile directories must be owner-only (0700)",
                    dir.display()
                )?;
                writeln!(
                    self.stdout,
                    "  fix: sudo -u {} -- chmod 700 -- {}",
                    self.account_name(),
                    bash_printf_q(&dir.to_string_lossy())
                )?;
                bad = 1;
            }
        }
        if self.confdir.is_dir() {
            match fs::metadata(&self.confdir) {
                Ok(meta) => {
                    let mode = meta.permissions().mode() & 0o7777;
                    if mode & 0o002 != 0 {
                        writeln!(
                            self.stdout,
                            "PROBLEM: policy file modes: {} is {mode:o} (writable by other users) — any local user can replace the policy files in it",
                            self.confdir.display()
                        )?;
                        writeln!(
                            self.stdout,
                            "  fix: sudo -u {} -- chmod o-w -- {}",
                            self.account_name(),
                            bash_printf_q(&self.confdir.to_string_lossy())
                        )?;
                        bad = 1;
                    }
                }
                Err(_) => {
                    writeln!(
                        self.stdout,
                        "NOTE: policy file modes: unknown ({}) — the mode could not be read, so it was not checked",
                        self.confdir.display()
                    )?;
                    unknown = 1;
                }
            }
        }
        if bad != 0 {
            rc = 1;
        }
        if bad == 0 && unknown == 0 && checked > 0 {
            writeln!(
                self.stdout,
                "OK: policy file modes: 0600 ({checked} files) — every checked policy file is owner-only"
            )?;
        }
        if rc != 0 {
            self.rc = 1;
        }
        Ok(())
    }

    /// `kit_check_timer` (`egresslock-setup:3500-3563`).
    fn check_timer(&mut self) -> io::Result<()> {
        let account = self.account_name();
        let timer = format!("egresslock-verify@{account}.timer");
        self.probe_timer(&account);
        if self.probe.timer_failed {
            return Ok(());
        }
        match self.probe.armed_class.as_str() {
            "armed" => {
                if !self.probe.timer_active_ok {
                    writeln!(
                        self.stdout,
                        "PROBLEM: timer: enabled but its running state is unknown ({timer})"
                    )?;
                    writeln!(self.stdout, "  fix: sudo systemctl status {timer}")?;
                    writeln!(
                        self.stdout,
                        "  check: sudo egresslock-setup doctor {account}"
                    )?;
                    self.rc = 1;
                } else if !self.probe.timer_active.is_empty()
                    && self.probe.timer_active != "active"
                    && self.probe.timer_active != "activating"
                    && self.probe.timer_active != "reloading"
                {
                    writeln!(
                        self.stdout,
                        "PROBLEM: timer: enabled but not running ({timer})"
                    )?;
                    writeln!(self.stdout, "  fix: sudo systemctl start {timer}")?;
                    writeln!(
                        self.stdout,
                        "  check: sudo egresslock-setup doctor {account}"
                    )?;
                    self.rc = 1;
                } else {
                    writeln!(
                        self.stdout,
                        "OK: timer: enabled ({timer}) — the drift-check timer is armed"
                    )?;
                }
            }
            "disabled" => {
                writeln!(self.stdout, "PROBLEM: timer: not enabled ({timer})")?;
                writeln!(self.stdout, "  fix: {}", init_fix(&account))?;
                self.rc = 1;
            }
            "masked" => {
                writeln!(self.stdout, "PROBLEM: timer: not enabled (masked: {timer})")?;
                writeln!(self.stdout, "  fix: sudo systemctl unmask {timer}")?;
                writeln!(self.stdout, "  fix: {}", init_fix(&account))?;
                self.rc = 1;
            }
            "static" | "not-found" => {
                writeln!(
                    self.stdout,
                    "PROBLEM: timer: not enabled ({}: {timer})",
                    self.probe.armed_class
                )?;
                writeln!(
                    self.stdout,
                    "  fix: reinstall the channel that owns the verify unit templates (prefix installs: re-run install-kit.sh; .deb hosts: reinstall the package)"
                )?;
                writeln!(self.stdout, "  fix: sudo systemctl daemon-reload")?;
                writeln!(self.stdout, "  fix: {}", init_fix(&account))?;
                self.rc = 1;
            }
            "unknown" => {
                writeln!(self.stdout, "PROBLEM: timer: armed state unknown ({timer})")?;
                writeln!(
                    self.stdout,
                    "  fix: check the timer state: systemctl is-enabled {timer}"
                )?;
                writeln!(
                    self.stdout,
                    "  fix: if it is not enabled, re-arm: {}",
                    init_fix(&account)
                )?;
                writeln!(
                    self.stdout,
                    "  check: sudo egresslock-setup doctor {account}"
                )?;
                self.rc = 1;
            }
            _ => {
                writeln!(
                    self.stdout,
                    "PROBLEM: timer: not enabled (systemd reported '{}': {timer})",
                    self.probe.armed_state
                )?;
                writeln!(
                    self.stdout,
                    "  fix: check the timer state: systemctl is-enabled {timer}"
                )?;
                writeln!(self.stdout, "  fix: {}", init_fix(&account))?;
                self.rc = 1;
            }
        }
        Ok(())
    }

    /// `kit_check_linger` (`egresslock-setup:3565-3576`).
    fn check_linger(&mut self) -> io::Result<()> {
        let account = self.account_name();
        let linger = self
            .resolve_program("loginctl")
            .and_then(|program| {
                Command::new(program)
                    .args(["show-user", &account, "-p", "Linger", "--value"])
                    .stdin(Stdio::null())
                    .stdout(Stdio::piped())
                    .stderr(Stdio::null())
                    .output()
                    .ok()
            })
            .map(|output| trim_capture(&output.stdout).to_owned())
            .unwrap_or_default();
        if linger == "yes" {
            writeln!(
                self.stdout,
                "OK: linger: on — the account's session survives logout"
            )?;
        } else {
            writeln!(self.stdout, "PROBLEM: linger: off (account {account})")?;
            writeln!(
                self.stdout,
                "  fix: sudo loginctl enable-linger {account}  (or re-run setup with --enable)"
            )?;
            self.rc = 1;
        }
        Ok(())
    }

    /// `kit_check_gateway` (`egresslock-setup:3628-3773`, EGL-503).
    fn check_gateway(&mut self) -> io::Result<()> {
        if !self.has_gateway {
            writeln!(
                self.stdout,
                "NOTE: user manager: n/a (no gateway line in the account confdir)"
            )?;
            writeln!(
                self.stdout,
                "NOTE: gateway image: n/a (no gateway line in the account confdir)"
            )?;
            return Ok(());
        }
        let account = self.account_name();
        let uid = if self.uid == 0 {
            self.account.as_ref().map_or(0, |account| account.uid)
        } else {
            self.uid
        };
        let unit = format!("user@{uid}.service");
        if self.is_active_quiet(&unit) {
            writeln!(
                self.stdout,
                "OK: user manager: active ({unit}) — the account's systemd user manager is running"
            )?;
        } else {
            writeln!(self.stdout, "PROBLEM: user manager: not active ({unit})")?;
            writeln!(self.stdout, "  fix: sudo systemctl start {unit}")?;
            self.rc = 1;
        }
        let backend = self.account_podman();
        let containerfile = self.prefix.join("gateway/Containerfile");
        let floor_file = self.prefix.join("gateway/security-floor");
        let probe = probe_gateway_image_state(&backend, &self.gw_img, &containerfile);
        if probe.present {
            let pin = probe.containerfile_pin.as_deref().unwrap_or("");
            let base = probe.image_base_digest.as_deref().unwrap_or("");
            let base_short = short_digest(base);
            let pin_short = short_digest(pin);
            let built = built_suffix(probe.image_created.as_deref());
            let mut stale: Option<String> = None;
            if !base.is_empty() {
                if !pin.is_empty() && base != pin {
                    stale = Some(format!(
                        "stale: base pin moved (image base {base_short} != deployed pin {pin_short})"
                    ));
                }
            } else if probe.image_base_digest.as_deref() == Some("") {
                stale = Some("stale: base unknown (pre-label image)".to_owned());
            }
            if !base.is_empty() {
                writeln!(
                    self.stdout,
                    "OK: gateway image: present ({}) — base {base_short}{built} — the gateway image exists in the account's store",
                    self.gw_img
                )?;
            } else if probe.image_base_digest.as_deref() == Some("") {
                writeln!(
                    self.stdout,
                    "OK: gateway image: present ({}) — base unknown (pre-label image){built} — the gateway image exists in the account's store",
                    self.gw_img
                )?;
            } else {
                writeln!(
                    self.stdout,
                    "OK: gateway image: present ({}) — base unknown — the gateway image exists in the account's store",
                    self.gw_img
                )?;
            }
            if let Some(stale) = stale {
                writeln!(
                    self.stdout,
                    "  {stale} — rebuild in the account shell: egresslock build-gateway && egresslock ensure --replace-gateway PROFILE per affected profile (see \"The gateway image\" reference page)"
                )?;
            } else if !base.is_empty() {
                if let Some(line) = evaluate_image_rebuild_notice(
                    &probe,
                    "gateway",
                    &floor_file,
                    now_utc_secs(),
                    "egresslock build-gateway --force && egresslock ensure --replace-gateway PROFILE per affected profile",
                    "(see \"The gateway image\" reference page)",
                ) {
                    writeln!(self.stdout, "{line}")?;
                }
            }
        } else {
            writeln!(
                self.stdout,
                "PROBLEM: gateway image: missing ({})",
                self.gw_img
            )?;
            writeln!(
                self.stdout,
                "  fix: sudo egresslock-setup init {account} (the bundle builds it), or in the account shell: egresslock build-gateway"
            )?;
            self.rc = 1;
        }
        Ok(())
    }

    /// `kit_check_egl_base` (`egresslock-setup:3775-3816`, EGL-487-D5).
    fn check_egl_base(&mut self) -> io::Result<()> {
        let egl_dir = self.share_dir.join("examples/egl-base");
        if !egl_dir.join("Containerfile").is_file() {
            return Ok(());
        }
        let image = "localhost/egl-base:latest";
        let backend = self.account_podman();
        let containerfile = egl_dir.join("Containerfile");
        let probe = probe_gateway_image_state(&backend, image, &containerfile);
        if !probe.present {
            return Ok(());
        }
        let pin = probe.containerfile_pin.as_deref().unwrap_or("");
        let base = probe.image_base_digest.as_deref().unwrap_or("");
        let base_short = short_digest(base);
        let pin_short = short_digest(pin);
        let built = built_suffix(probe.image_created.as_deref());
        let mut stale: Option<String> = None;
        if !base.is_empty() {
            if !pin.is_empty() && base != pin {
                stale = Some(format!(
                    "stale: base pin moved (image base {base_short} != deployed pin {pin_short})"
                ));
            }
        } else if probe.image_base_digest.as_deref() == Some("") {
            stale = Some("stale: base unknown (pre-label image)".to_owned());
        }
        let helper = egl_dir.join("build-egl-base");
        if !base.is_empty() {
            writeln!(
                self.stdout,
                "OK: egl-base image: present ({image}) — base {base_short}{built} — the optional example image exists in the account's store"
            )?;
        } else if probe.image_base_digest.as_deref() == Some("") {
            writeln!(
                self.stdout,
                "OK: egl-base image: present ({image}) — base unknown (pre-label image){built} — the optional example image exists in the account's store"
            )?;
        } else {
            writeln!(
                self.stdout,
                "OK: egl-base image: present ({image}) — base unknown — the optional example image exists in the account's store"
            )?;
        }
        if let Some(stale) = stale {
            writeln!(
                self.stdout,
                "  {stale} — rebuild in the account shell: {} (see the egl-base README)",
                helper.display()
            )?;
        } else if !base.is_empty() {
            if let Some(line) = evaluate_image_rebuild_notice(
                &probe,
                "egl-base",
                &egl_dir.join("security-floor"),
                now_utc_secs(),
                &format!("{} --force", helper.display()),
                "(see the egl-base README)",
            ) {
                writeln!(self.stdout, "{line}")?;
            }
        }
        Ok(())
    }

    /// `kit_check_profile_networks` (`egresslock-setup:3775-3816`,
    /// EGL-55-D1; rc-neutral).
    fn check_profile_networks(&mut self) -> io::Result<()> {
        if !self.conf_ok {
            writeln!(
                self.stdout,
                "NOTE: profile networks: skipped (conf parse failed above)"
            )?;
            return Ok(());
        }
        let backend = self.account_podman();
        let networks = match backend.network_ls(None) {
            Ok(networks) => networks,
            Err(_) => {
                writeln!(self.stdout, "NOTE: profile networks: unknown")?;
                return Ok(());
            }
        };
        let mut have: Vec<String> = Vec::new();
        let mut missing: Vec<String> = Vec::new();
        for profile in &self.conf_profiles {
            if profile.is_empty() {
                continue;
            }
            let run = run_engine_capture(self.ctx(), &["network", profile]);
            let netname = trim_capture(run.stdout.as_bytes());
            if run.success && networks.iter().any(|net| net.as_str() == netname) {
                have.push(profile.clone());
            } else {
                missing.push(profile.clone());
            }
        }
        if missing.is_empty() {
            writeln!(
                self.stdout,
                "OK: profile networks: present ({}) — the conf's profile networks exist (ensure has run)",
                have.join(",")
            )?;
        } else {
            let runs = missing
                .iter()
                .map(|profile| format!("egresslock ensure {profile}"))
                .collect::<Vec<_>>()
                .join("; ");
            writeln!(
                self.stdout,
                "NOTE: profile networks: missing ({}) — run as the account: {runs}",
                missing.join(" ")
            )?;
        }
        Ok(())
    }

    fn account_name(&self) -> String {
        self.account
            .as_ref()
            .map(|account| account.name.clone())
            .unwrap_or_default()
    }

    fn account_podman(&self) -> AccountPodman {
        let program = self
            .resolve_program("podman")
            .unwrap_or_else(|| PathBuf::from("podman"));
        AccountPodman::new(
            self.account
                .clone()
                .expect("the account slice resolved an account"),
            self.test_mode,
            program,
        )
    }
}

/// The account-dispatched `podman` read seam for the EGL-503 shard:
/// only the image/netlist probes the shared advisory core needs are
/// implemented; every mutating runtime method is refused as
/// unsupported (doctor is read-only).
struct AccountPodman {
    exec: AccountExec,
    program: PathBuf,
}

impl AccountPodman {
    fn new(account: AccountIdentity, non_root_test_mode: bool, program: PathBuf) -> Self {
        Self {
            exec: AccountExec::new(account, non_root_test_mode),
            program,
        }
    }

    fn run(&self, args: &[&OsStr]) -> Result<CommandOutput, RuntimeError> {
        let mut command = Command::new(&self.program);
        command
            .args(args)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        self.exec
            .configure(&mut command, None)
            .map_err(|err| RuntimeError::Unsupported(err.to_string()))?;
        let output = command.output().map_err(|err| match err.kind() {
            io::ErrorKind::NotFound | io::ErrorKind::PermissionDenied => {
                RuntimeError::MissingRuntime
            }
            _ => RuntimeError::Unsupported(format!("spawning podman: {err}")),
        })?;
        Ok(CommandOutput {
            status_code: output.status.code(),
            stdout: output.stdout,
            stderr: output.stderr,
        })
    }

    fn unsupported<T>(&self, what: &str) -> Result<T, RuntimeError> {
        Err(RuntimeError::Unsupported(format!(
            "{what} is not available in the setup account probe"
        )))
    }
}

impl RuntimeBackend for AccountPodman {
    fn have_runtime(&self) -> bool {
        is_executable_file(&self.program)
    }

    fn capabilities(&self) -> &'static [BackendCapability] {
        REQUIRED_CAPABILITIES
    }

    fn version(&self) -> Result<String, RuntimeError> {
        self.unsupported("podman --version")
    }

    fn network_backend_info(&self) -> Result<String, RuntimeError> {
        self.unsupported("podman info")
    }

    fn unshare_netns_stdin(
        &self,
        _argv: &[&OsStr],
        _timeout: Option<std::time::Duration>,
        _stdin: Option<&[u8]>,
    ) -> Result<CommandOutput, RuntimeError> {
        self.unsupported("podman unshare")
    }

    fn image_exists(&self, image: &str) -> Result<bool, RuntimeError> {
        let output = self.run(&[OsStr::new("image"), OsStr::new("exists"), OsStr::new(image)])?;
        match output.status_code {
            Some(0) => Ok(true),
            Some(1) => Ok(false),
            status => Err(RuntimeError::CommandFailed {
                command: format!("podman image exists {image}"),
                status_code: status,
                stderr: String::from_utf8_lossy(&output.stderr).into_owned(),
            }),
        }
    }

    fn image_inspect_format(&self, image: &str, format: &str) -> Result<String, RuntimeError> {
        let output = self.run(&[
            OsStr::new("image"),
            OsStr::new("inspect"),
            OsStr::new("--format"),
            OsStr::new(format),
            OsStr::new(image),
        ])?;
        if output.status_code == Some(0) {
            Ok(trim_capture(&output.stdout).to_owned())
        } else {
            Err(RuntimeError::CommandFailed {
                command: format!("podman image inspect {image}"),
                status_code: output.status_code,
                stderr: String::from_utf8_lossy(&output.stderr).into_owned(),
            })
        }
    }

    fn image_pull(&self, _image: &str) -> Result<(), RuntimeError> {
        self.unsupported("podman pull")
    }

    fn image_build(
        &self,
        _image: &str,
        _containerfile: &Path,
        _context_dir: &Path,
        _extra_args: &[&OsStr],
    ) -> Result<(), RuntimeError> {
        self.unsupported("podman build")
    }

    fn network_ls(
        &self,
        _timeout: Option<std::time::Duration>,
    ) -> Result<Vec<String>, RuntimeError> {
        let output = self.run(&[
            OsStr::new("network"),
            OsStr::new("ls"),
            OsStr::new("--format"),
            OsStr::new("{{.Name}}"),
        ])?;
        if output.status_code == Some(0) {
            Ok(String::from_utf8_lossy(&output.stdout)
                .lines()
                .filter(|line| !line.is_empty())
                .map(str::to_owned)
                .collect())
        } else {
            Err(RuntimeError::CommandFailed {
                command: "podman network ls".to_owned(),
                status_code: output.status_code,
                stderr: String::from_utf8_lossy(&output.stderr).into_owned(),
            })
        }
    }

    fn network_inspect(
        &self,
        _network: &str,
        _format: Option<&str>,
    ) -> Result<String, RuntimeError> {
        self.unsupported("podman network inspect")
    }

    fn network_create(
        &self,
        _network: &str,
        _subnet_cidr: &str,
        _gateway_ip: &str,
    ) -> Result<(), RuntimeError> {
        self.unsupported("podman network create")
    }

    fn network_rm(&self, _network: &str) -> Result<(), RuntimeError> {
        self.unsupported("podman network rm")
    }

    fn ps_names(
        &self,
        _include_stopped: bool,
        _timeout: Option<std::time::Duration>,
    ) -> Result<Vec<String>, RuntimeError> {
        self.unsupported("podman ps")
    }

    fn run_detached(&self, _name: &str, _args: &[&OsStr]) -> Result<String, RuntimeError> {
        self.unsupported("podman run")
    }

    fn rm_force(&self, _name: &str) -> Result<(), RuntimeError> {
        self.unsupported("podman rm")
    }

    fn rm_force_retry(&self, _name: &str) -> Result<(), RuntimeError> {
        self.unsupported("podman rm")
    }

    fn exec(
        &self,
        _container: &str,
        _argv: &[&OsStr],
        _timeout: Option<std::time::Duration>,
    ) -> Result<CommandOutput, RuntimeError> {
        self.unsupported("podman exec")
    }

    fn cp(&self, _sources_and_dest: &[&OsStr]) -> Result<(), RuntimeError> {
        self.unsupported("podman cp")
    }

    fn restart(&self, _container: &str, _grace_secs: u32) -> Result<(), RuntimeError> {
        self.unsupported("podman restart")
    }

    fn stop(&self, _container: &str, _grace_secs: u32) -> Result<(), RuntimeError> {
        self.unsupported("podman stop")
    }

    fn inspect_format(&self, _container: &str, _format: &str) -> Result<String, RuntimeError> {
        self.unsupported("podman inspect")
    }
}

// --- shared helpers -------------------------------------------------

/// `command -v <name>` with the caller's CWD as the relative basis: a
/// name with a slash is checked as a path, a bare name walks `PATH`.
fn resolve_program(name: &str, cwd: &Path, path: Option<&OsStr>) -> Option<PathBuf> {
    if name.contains('/') {
        let raw = Path::new(name);
        let candidate = if raw.is_absolute() {
            raw.to_path_buf()
        } else {
            cwd.join(raw)
        };
        return is_executable_file(&candidate).then_some(candidate);
    }
    which_on_path(name, cwd, path)
}

/// `$(...)` capture parity: trailing newlines (and a directly preceding
/// `\r`) are stripped.
fn trim_capture(bytes: &[u8]) -> &str {
    let mut end = bytes.len();
    while end > 0 && bytes[end - 1] == b'\n' {
        end -= 1;
        if end > 0 && bytes[end - 1] == b'\r' {
            end -= 1;
        }
    }
    std::str::from_utf8(&bytes[..end]).unwrap_or("")
}

/// `[[ "$path" == "$dir"/* ]]`.
fn path_under(path: &Path, dir: &Path) -> bool {
    path.starts_with(dir)
        && path != dir
        && path
            .strip_prefix(dir)
            .is_ok_and(|rest| !rest.as_os_str().is_empty())
}

/// Bash `-ef`: same device and inode (symlinks followed).
fn same_file(a: &Path, b: &Path) -> bool {
    match (fs::metadata(a), fs::metadata(b)) {
        (Ok(a), Ok(b)) => a.dev() == b.dev() && a.ino() == b.ino(),
        _ => false,
    }
}

/// `cmp -s <a> <b>`.
fn same_bytes(a: &Path, b: &Path) -> bool {
    match (fs::read(a), fs::read(b)) {
        (Ok(a), Ok(b)) => a == b,
        _ => false,
    }
}

/// `${value%suffix}`.
fn strip_suffix_or<'a>(value: &'a str, suffix: &str) -> &'a str {
    value.strip_suffix(suffix).unwrap_or(value)
}

/// `sed -n 's/^ExecStart=//p' <unit> | head -1 | awk '{print $1}'`.
fn first_exec_start(unit_file: &str) -> Option<String> {
    let bytes = fs::read(unit_file).ok()?;
    let text = String::from_utf8_lossy(&bytes);
    let line = text
        .lines()
        .find_map(|line| line.strip_prefix("ExecStart="))?;
    Some(
        line.split_ascii_whitespace()
            .next()
            .unwrap_or("")
            .to_owned(),
    )
}

/// `awk '$1 == "profile" { print $2; exit }' <conf>`.
fn first_profile_line(conf: &Path) -> Option<String> {
    let bytes = fs::read(conf).ok()?;
    let text = String::from_utf8_lossy(&bytes);
    for line in text.lines() {
        let mut fields = line.split_ascii_whitespace();
        if fields.next() != Some("profile") {
            continue;
        }
        return fields.next().map(str::to_owned);
    }
    None
}

/// Extract the legacy basenames shown in the D4 refusal's first line.
fn legacy_names(lines: &[String]) -> String {
    lines
        .first()
        .and_then(|line| line.rsplit_once(": ").map(|(_, tail)| tail.to_owned()))
        .unwrap_or_else(|| "legacy *.conf".to_owned())
}

/// The account's profile.conf paths under `profiles/<name>/` in
/// LC_ALL=C byte order (non-dot directories containing a
/// `profile.conf` regular file).
fn sorted_profile_conf_files(confdir: &Path) -> Vec<PathBuf> {
    let profiles = confdir.join("profiles");
    let Ok(entries) = fs::read_dir(&profiles) else {
        return Vec::new();
    };
    let mut paths: Vec<PathBuf> = entries
        .filter_map(Result::ok)
        .filter(|entry| {
            !entry.file_name().as_encoded_bytes().starts_with(b".")
                && entry.path().is_dir()
                && entry.path().join("profile.conf").is_file()
        })
        .map(|entry| entry.path().join("profile.conf"))
        .collect();
    paths.sort_by(|a, b| {
        a.parent()
            .and_then(Path::file_name)
            .map(|name| name.as_bytes())
            .cmp(
                &b.parent()
                    .and_then(Path::file_name)
                    .map(|name| name.as_bytes()),
            )
    });
    paths
}

/// `printf '%s\n' "$out" | sed 's/^/  /'` — the empty capture prints
/// one indented blank line (command substitution strips the trailing
/// newlines, the `printf '%s\n'` adds one back).
fn write_stdout_indented(out: &mut dyn Write, capture: &str) -> io::Result<()> {
    for line in capture.split('\n') {
        writeln!(out, "  {line}")?;
    }
    Ok(())
}

/// `sed 's/^/  /' <stderr-file>`: an empty file stays silent.
fn write_stderr_indented(out: &mut dyn Write, capture: &[u8]) -> io::Result<()> {
    if capture.is_empty() {
        return Ok(());
    }
    let text = String::from_utf8_lossy(capture);
    let mut lines: Vec<&str> = text.split('\n').collect();
    if lines.last() == Some(&"") {
        lines.pop();
    }
    for line in lines {
        writeln!(out, "  {line}")?;
    }
    Ok(())
}

/// `kit_verify_timer_result_text`.
fn timer_result_text(result: &str) -> String {
    match result {
        "resources" => "systemd reported a resource failure".to_owned(),
        "success" => "the last start was reported successful".to_owned(),
        "" => "the start result is unknown".to_owned(),
        other => format!("systemd reported: {other}"),
    }
}

/// `kit_verify_service_cause`.
fn service_cause(status: &str, result: &str) -> String {
    match status {
        "203" => "the verify program could not start (203/EXEC); systemd never ran it".to_owned(),
        "1" => "the verify run failed (exit 1)".to_owned(),
        "" | "0" => match result {
            "signal" => "the verify run was killed by a signal".to_owned(),
            "timeout" => "the verify run timed out".to_owned(),
            "start-limit-hit" => "the verify run hit the start rate limit".to_owned(),
            "oom-kill" => "the verify run was killed by the out-of-memory killer".to_owned(),
            "resources" => "the verify run could not start (resource failure)".to_owned(),
            "exit-code" => "the verify run failed".to_owned(),
            "success" => {
                "the verify run failed (systemd reported the last run as successful)".to_owned()
            }
            "" => "the verify run failed (status unknown)".to_owned(),
            other => format!("systemd reported: {other}"),
        },
        other => format!("the verify run failed (exited with status {other})"),
    }
}

/// `doctor_init_fix`.
fn init_fix(account: &str) -> String {
    format!("sudo egresslock-setup init {account} --enable")
}

/// Strip `sha256:` and keep the first 12 characters.
fn short_digest(value: &str) -> String {
    value
        .strip_prefix("sha256:")
        .unwrap_or(value)
        .chars()
        .take(12)
        .collect()
}

/// The `, built YYYY-MM-DD` fragment.
fn built_suffix(created: Option<&str>) -> String {
    match created {
        Some(created) if !created.is_empty() => {
            let date: String = created.chars().take(10).collect();
            format!(", built {date}")
        }
        _ => String::new(),
    }
}

/// `date +%s` parity for the age backstop.
fn now_utc_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| i64::try_from(duration.as_secs()).unwrap_or(i64::MAX))
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::preflight::MapEnv;

    #[test]
    fn the_systemctl_hook_warns_once_and_is_ignored_outside_test_mode() {
        let root = std::env::temp_dir().join(format!("egl693-doctor-hook-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(&root).unwrap();
        let env = MapEnv::new(1000)
            .set("EGRESSLOCK_SYSTEMCTL", "/tmp/ignored-systemctl")
            .set("PATH", "/nonexistent");
        let mut warnings = Warnings::default();
        let mut stdout: Vec<u8> = Vec::new();
        let mut stderr: Vec<u8> = Vec::new();
        let request = DoctorRequest {
            account: None,
            prefix: &root,
            share_dir: &root,
            unit_dir_override: None,
            unit_dir_default: &root,
            deb_unit_dir_default: &root,
            etc_unit_dir_default: &root,
            gw_img: "localhost/test:latest",
            conf_hint: "",
            profile_name: "",
            test_mode: false,
            uid: 1000,
            cwd: &root,
        };
        let code = run_doctor(&request, &env, &mut warnings, &mut stdout, &mut stderr).unwrap();
        assert_eq!(code, ExitCode::FailClosed);
        let stderr = String::from_utf8(stderr).unwrap();
        assert_eq!(
            stderr
                .matches("EGRESSLOCK_SYSTEMCTL is set but ignored")
                .count(),
            1,
            "{stderr}"
        );
        let stdout = String::from_utf8(stdout).unwrap();
        assert!(
            stdout.contains("NOTE: verify units: skipped (systemctl not found)"),
            "{stdout}"
        );
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn execstart_reads_the_first_matching_line_and_token() {
        let dir = std::env::temp_dir().join(format!("egl693-doctor-exec-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let unit = dir.join("u.service");
        fs::write(
            &unit,
            "[Service]\nExecStart = /spaced/x\nExecStart=/opt/a/egresslock-verify --timer\nExecStart=/second\n",
        )
        .unwrap();
        assert_eq!(
            first_exec_start(unit.to_str().unwrap()).as_deref(),
            Some("/opt/a/egresslock-verify")
        );
        fs::write(&unit, "[Service]\nExecStart=\n").unwrap();
        assert_eq!(
            first_exec_start(unit.to_str().unwrap()).as_deref(),
            Some("")
        );
        fs::write(&unit, "[Service]\n").unwrap();
        assert_eq!(first_exec_start(unit.to_str().unwrap()), None);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn profile_line_and_token_grammar() {
        let dir =
            std::env::temp_dir().join(format!("egl693-doctor-profile-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let conf = dir.join("x.conf");
        fs::write(&conf, "# profile nope\nprofile  main 10.0.0.0/24\n").unwrap();
        assert_eq!(first_profile_line(&conf).as_deref(), Some("main"));
        fs::write(&conf, "profile all\n").unwrap();
        assert_eq!(first_profile_line(&conf).as_deref(), Some("all"));
        assert!(ProfileName::is_valid_syntax("main"));
        assert!(ProfileName::is_valid_syntax("a-1"));
        assert!(!ProfileName::is_valid_syntax(""));
        assert!(!ProfileName::is_valid_syntax("Main"));
        assert!(!ProfileName::is_valid_syntax("a_b"));
        assert!(!ProfileName::is_valid_syntax("-a"));
        assert!(ProfileName::is_valid_syntax(&"p".repeat(63)));
        assert!(!ProfileName::is_valid_syntax(&"p".repeat(64)));
        assert!(!ProfileName::is_valid_syntax(&"p".repeat(256)));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn service_cause_and_timer_result_text_are_plain_language() {
        assert_eq!(
            service_cause("203", ""),
            "the verify program could not start (203/EXEC); systemd never ran it"
        );
        assert_eq!(service_cause("1", ""), "the verify run failed (exit 1)");
        assert_eq!(
            service_cause("0", "oom-kill"),
            "the verify run was killed by the out-of-memory killer"
        );
        assert_eq!(
            service_cause("", ""),
            "the verify run failed (status unknown)"
        );
        assert_eq!(
            service_cause("2", ""),
            "the verify run failed (exited with status 2)"
        );
        assert_eq!(
            timer_result_text("resources"),
            "systemd reported a resource failure"
        );
        assert_eq!(timer_result_text(""), "the start result is unknown");
        assert_eq!(timer_result_text("boom"), "systemd reported: boom");
    }

    #[test]
    fn indentation_matches_the_sed_printf_pair() {
        let mut out: Vec<u8> = Vec::new();
        write_stdout_indented(&mut out, "").unwrap();
        assert_eq!(String::from_utf8(out).unwrap(), "  \n");
        let mut out: Vec<u8> = Vec::new();
        write_stdout_indented(&mut out, "a\nb").unwrap();
        assert_eq!(String::from_utf8(out).unwrap(), "  a\n  b\n");
        let mut out: Vec<u8> = Vec::new();
        write_stderr_indented(&mut out, b"").unwrap();
        assert!(out.is_empty());
        let mut out: Vec<u8> = Vec::new();
        write_stderr_indented(&mut out, b"x\n\n").unwrap();
        assert_eq!(String::from_utf8(out).unwrap(), "  x\n  \n");
    }

    #[test]
    fn digest_and_built_suffix_match_the_engine_doctor() {
        assert_eq!(short_digest("sha256:0123456789abcdef"), "0123456789ab");
        assert_eq!(short_digest(""), "");
        assert_eq!(
            built_suffix(Some("2026-08-01T00:00:00Z")),
            ", built 2026-08-01"
        );
        assert_eq!(built_suffix(Some("")), "");
        assert_eq!(built_suffix(None), "");
    }

    #[test]
    fn path_under_is_component_aware() {
        assert!(path_under(
            Path::new("/etc/systemd/system/a.service"),
            Path::new("/etc/systemd/system")
        ));
        assert!(!path_under(
            Path::new("/etc/systemd/system"),
            Path::new("/etc/systemd/system")
        ));
        assert!(!path_under(
            Path::new("/etc/systemd/system2/a"),
            Path::new("/etc/systemd/system")
        ));
    }
}
