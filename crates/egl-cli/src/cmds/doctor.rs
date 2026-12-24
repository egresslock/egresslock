//! `egresslock doctor [--workloads]` (`cmd_doctor`,
//! `egresslock:12246-12816`, EGL-45/EGL-415/EGL-585/EGL-594/EGL-687).
//!
//! Conf-less host/image advisory. Required rows (`podman`, `netavark`,
//! `nft`, `conntrack`, `userns`) own the rc (`1` on any `MISSING` or
//! `userns: disabled`); every other row is advisory and rc-neutral.
//! The live workload scan is opt-in (`--workloads`); bare `doctor`
//! prints the EGL-594 pointer line instead.
//!
//! Frozen-Bash deltas, all deliberate (EGL-78-D1/D3, EGL-687):
//! - the bounded netns probe is in-process (`PodmanBackend`'s
//!   `SIGTERM` → 1 s → `SIGKILL` runner), so no `timeout(1)` gate or
//!   `timeout(1)`-absent row exists;
//! - `EGRESSLOCK_SKIP_NETNS_PROBE=1` skips the advisory probe with a
//!   named row (the harness knob, same `== "1"` meaning as the
//!   engine preflight);
//! - the bounded workload `/proc/1/status` read is the backend's
//!   in-process 5 s timeout, not `timeout 5 podman exec`.

use std::ffi::OsStr;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::time::Duration;

use egl_model::advisory::podman_advisory_lines;
use egl_model::diag::ExitCode;
use egl_runtime::backend::RuntimeBackend;
use egl_runtime::bins::{is_executable_file, which_on_path, NetnsTool};
use egl_runtime::containers::{
    check_running_gateway_advisory, evaluate_image_rebuild_notice, probe_gateway_image_state,
};
use egl_runtime::context::{format_docs_hint, resolve_docs_base, IgnoredHookTracker, ScopePrefix};
use egl_runtime::hardening::{resolve_kit_image, KitImageKind};

use crate::cmds::common::{kit_test_mode, short_digest, unix_now};
use crate::preflight::EnvSource;
use crate::stdio::VerbBudgets;

/// The default unprivileged-userns sysctl path (`egresslock:12400`).
const USERNS_SYSCTL: &str = "/proc/sys/kernel/unprivileged_userns_clone";

/// The workload `/proc/1/status` read bound (`rt_exec_bounded 5`).
const WORKLOAD_STATUS_TIMEOUT: Duration = Duration::from_secs(5);

/// One combined inspect read per running container (`WL_INSPECT_TPL`,
/// `egresslock:12319`): the raw network mode, one `net|` row per
/// attachment, then one `mount|type|source` row per mount.
const WL_INSPECT_TPL: &str = "{{.HostConfig.NetworkMode}}{{println}}\
{{range $k,$v := .NetworkSettings.Networks}}net|{{$k}}{{println}}{{end}}\
{{range .Mounts}}mount|{{.Type}}|{{.Source}}{{println}}{{end}}";

/// The engine's docs-hint trio: `(exe_dir, docs_base, tracker)`.
struct Docs<'a> {
    exe_dir: PathBuf,
    base: Option<PathBuf>,
    tracker: &'a mut IgnoredHookTracker,
}

impl Docs<'_> {
    fn hint(&self, page: &str, title: &str) -> String {
        format_docs_hint(self.base.as_deref(), page, title)
    }
}

/// Run `egresslock doctor [--workloads]` and return its exit class.
pub(crate) fn cmd_doctor<B: RuntimeBackend>(
    workloads: bool,
    kit_dir: &Path,
    env: &dyn EnvSource,
    backend: &B,
    budgets: &VerbBudgets,
    stderr: &mut dyn Write,
    stdout: &mut dyn Write,
) -> io::Result<ExitCode> {
    let mut rc = 0i32;
    let cwd = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("/"));
    let mut tracker = IgnoredHookTracker::default();

    let account = egl_sys::process::resolve_engine_account(|name| env.lookup(name)).ok();
    let scope = ScopePrefix::from_account(env.euid(), account.as_ref().map(|a| a.name.as_str()));

    // EGL-795 D4/F8: resolve the account and run the fail-closed legacy
    // guard BEFORE the host-env tool-check rows, so an unmigrated
    // operator sees the rc-2 migration hint immediately rather than
    // buried below a screen of environment diagnostics.
    {
        let mut legacy = super::common::LegacyGuard::Engine {
            env,
            kit_dir: Some(kit_dir),
            tracker: &mut tracker,
        };
        if let Some(code) = doctor_legacy_guard(env, account.as_ref(), &mut legacy, stderr)? {
            return Ok(code);
        }
    }

    let exe_dir = kit_dir.to_path_buf();
    let exe_dir = if exe_dir.as_os_str().is_empty() {
        None
    } else {
        Some(exe_dir.as_path())
    };
    let (docs_base, docs_warning) = resolve_docs_base(
        exe_dir,
        kit_test_mode(env),
        env.lookup("EGRESSLOCK_SHARE").as_deref(),
        &mut tracker,
    );
    if let Some(warning) = docs_warning {
        writeln!(stderr, "{warning}")?;
    }
    let mut docs = Docs {
        exe_dir: exe_dir.map(Path::to_path_buf).unwrap_or_default(),
        base: docs_base,
        tracker: &mut tracker,
    };

    // --- required rows -------------------------------------------------
    let mut podman_ok = true;
    let mut podman_version = String::new();
    if backend.have_runtime() {
        match backend.version() {
            Ok(version) => {
                podman_version = version;
                writeln!(stdout, "podman: {podman_version}")?;
            }
            Err(_) => {
                writeln!(stdout, "podman: present")?;
            }
        }
        for line in podman_advisory_lines(&podman_version) {
            writeln!(stdout, "{line}")?;
        }
    } else {
        writeln!(stdout, "podman: MISSING")?;
        podman_ok = false;
        rc = 1;
    }

    let backend_info = if podman_ok {
        backend.network_backend_info().unwrap_or_default()
    } else {
        String::new()
    };

    match which_on_path("netavark", &cwd, env.lookup("PATH").as_deref()) {
        Some(path) => writeln!(stdout, "netavark: {}", path.display())?,
        None if !backend_info.is_empty() => writeln!(
            stdout,
            "netavark: present (podman NetworkBackend: {backend_info})"
        )?,
        None => {
            writeln!(stdout, "netavark: MISSING")?;
            rc = 1;
        }
    }

    for tool in [NetnsTool::Nft, NetnsTool::Conntrack] {
        let row = doctor_tool_row(tool, env, &cwd);
        writeln!(stdout, "{}: {row}", tool.program())?;
        if row == "MISSING" {
            rc = 1;
        }
    }

    // `userns`: a missing/unreadable sysctl means the kernel has no
    // gate (the row stays enabled); only a readable non-`1` disables.
    let userns_path = if kit_test_mode(env) {
        env.lookup("EGRESSLOCK_USERNS_SYSCTL")
            .filter(|value| !value.is_empty())
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from(USERNS_SYSCTL))
    } else {
        if let Some(warning) = docs.tracker.check_var(
            false,
            "EGRESSLOCK_USERNS_SYSCTL",
            env.lookup("EGRESSLOCK_USERNS_SYSCTL").as_deref(),
        ) {
            writeln!(stderr, "{warning}")?;
        }
        PathBuf::from(USERNS_SYSCTL)
    };
    match std::fs::read_to_string(&userns_path) {
        Ok(raw) if raw.trim_end_matches('\n') == "1" => {
            writeln!(stdout, "userns: enabled")?;
        }
        Ok(_) => {
            writeln!(stdout, "userns: disabled")?;
            rc = 1;
        }
        Err(_) => {
            writeln!(
                stdout,
                "userns: enabled (kernel has no unprivileged_userns_clone gate)"
            )?;
        }
    }

    // --- advisory rows (never change rc) ------------------------------
    let mut helpers: Vec<&str> = Vec::new();
    for helper in ["pasta", "slirp4netns"] {
        if which_on_path(helper, &cwd, env.lookup("PATH").as_deref()).is_some() {
            helpers.push(helper);
        }
    }
    writeln!(
        stdout,
        "rootless_network_helpers: {}",
        if helpers.is_empty() {
            "none found".to_owned()
        } else {
            helpers.join(", ")
        }
    )?;

    doctor_netns_row(podman_ok, env, backend, budgets, &docs, stderr, stdout)?;

    if backend_info == "netavark" {
        writeln!(stdout, "bridge_driver: bridge")?;
    } else {
        writeln!(stdout, "bridge_driver: unknown")?;
    }

    if !doctor_image_rows(podman_ok, env, backend, &mut docs, &scope, stderr, stdout)? {
        return Ok(ExitCode::FailClosed);
    }

    doctor_workloads(
        workloads,
        podman_ok,
        env,
        backend,
        account.as_ref(),
        &docs,
        stdout,
    )?;

    doctor_conf_scan(env, account.as_ref(), stdout)?;

    Ok(if rc == 0 {
        ExitCode::Ok
    } else {
        ExitCode::FailClosed
    })
}

/// One `nft:` / `conntrack:` required row (`egresslock:12370-12405`):
/// `NFT_BIN`/`CONNTRACK_BIN` (non-empty) → `PATH` → `/usr/sbin/<tool>`,
/// then `<bin> --version` with the `present (<path>)` fallback. A miss
/// is a `MISSING` row, never an abort.
fn doctor_tool_row(tool: NetnsTool, env: &dyn EnvSource, cwd: &Path) -> String {
    let path = match env.lookup(tool.env_var()).filter(|value| !value.is_empty()) {
        Some(value) => {
            let path = PathBuf::from(&value);
            if path.is_absolute() {
                path
            } else {
                cwd.join(path)
            }
        }
        None => match which_on_path(tool.program(), cwd, env.lookup("PATH").as_deref()) {
            Some(path) => path,
            None if is_executable_file(&tool.sbin_fallback()) => tool.sbin_fallback(),
            None => return "MISSING".to_owned(),
        },
    };
    if !path.exists() {
        return "MISSING".to_owned();
    }
    let output = std::process::Command::new(&path)
        .arg("--version")
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::null())
        .output();
    let fallback = format!("present ({})", path.display());
    match output {
        Ok(out) if out.status.success() => {
            let text = trim_command_capture(&out.stdout);
            if text.is_empty() {
                // `$(cmd || echo fallback)` on a green command with
                // empty output prints nothing after `nft: `.
                String::new()
            } else {
                text
            }
        }
        Ok(out) => {
            let text = trim_command_capture(&out.stdout);
            if text.is_empty() {
                fallback
            } else {
                format!("{text}\n{fallback}")
            }
        }
        Err(_) => fallback,
    }
}

/// The advisory `rootless_netns:` row (`egresslock:12445-12474`).
fn doctor_netns_row<B: RuntimeBackend>(
    podman_ok: bool,
    env: &dyn EnvSource,
    backend: &B,
    budgets: &VerbBudgets,
    docs: &Docs<'_>,
    stderr: &mut dyn Write,
    stdout: &mut dyn Write,
) -> io::Result<()> {
    if !podman_ok {
        return writeln!(stdout, "rootless_netns: skipped (podman MISSING)");
    }
    if env
        .lookup("EGRESSLOCK_SKIP_NETNS_PROBE")
        .is_some_and(|value| value == OsStr::new("1"))
    {
        return writeln!(
            stdout,
            "rootless_netns: skipped (EGRESSLOCK_SKIP_NETNS_PROBE=1)"
        );
    }
    match backend.unshare_netns(&[OsStr::new("true")], Some(budgets.netns_probe)) {
        Ok(out) if out.is_success() => writeln!(stdout, "rootless_netns: ok"),
        Err(egl_runtime::backend::RuntimeError::TimedOut { .. }) => {
            let secs = budgets.netns_probe.as_secs();
            writeln!(
                stdout,
                "rootless_netns: fail: probe timed out after {secs}s ('timeout {secs} podman \
                 unshare --rootless-netns true'); the rootless netns is not answering"
            )?;
            writeln!(
                stderr,
                "Hint: run as the dedicated account; see {}.",
                docs.hint(
                    "troubleshooting/netns-inspection.md",
                    "the shared-netns troubleshooting page"
                )
            )
        }
        Err(err) => {
            let (probe_rc, output) = match err {
                egl_runtime::backend::RuntimeError::MissingRuntime => {
                    (127, "podman: command not found".to_owned())
                }
                egl_runtime::backend::RuntimeError::Unsupported(text) => (1, text),
                egl_runtime::backend::RuntimeError::CommandFailed {
                    status_code,
                    stderr,
                    ..
                } => (status_code.unwrap_or(128), stderr),
                // TimedOut handled above; this arm is unreachable.
                egl_runtime::backend::RuntimeError::TimedOut { .. } => (128, String::new()),
            };
            write_netns_failure(probe_rc, &output, docs, stderr, stdout)
        }
        Ok(out) => {
            let mut output = String::from_utf8_lossy(&out.stderr).into_owned();
            let stdout_text = String::from_utf8_lossy(&out.stdout);
            if !stdout_text.is_empty() {
                if !output.is_empty() && !output.ends_with('\n') {
                    output.push('\n');
                }
                output.push_str(&stdout_text);
            }
            write_netns_failure(
                out.status_code.unwrap_or(128),
                &output,
                docs,
                stderr,
                stdout,
            )
        }
    }
}

/// The failed probe row plus its one `Hint:` line, routed by the
/// EGL-347-D1 AppArmor signature.
fn write_netns_failure(
    probe_rc: i32,
    output: &str,
    docs: &Docs<'_>,
    stderr: &mut dyn Write,
    stdout: &mut dyn Write,
) -> io::Result<()> {
    let first = output.lines().next().unwrap_or("");
    writeln!(stdout, "rootless_netns: fail:{first}")?;
    let lower = output.to_ascii_lowercase();
    if (probe_rc == 126 || lower.contains("permission denied"))
        && !lower.contains("cannot chdir to")
    {
        writeln!(
            stderr,
            "Hint: run 'egresslock-setup apparmor check' for the pasta AppArmor slice."
        )
    } else {
        writeln!(
            stderr,
            "Hint: run as the dedicated account; see {}.",
            docs.hint(
                "troubleshooting/netns-inspection.md",
                "the shared-netns troubleshooting page"
            )
        )
    }
}

/// The image advisory rows (`egresslock:12486-12591`, EGL-226/EGL-487/
/// EGL-547): gateway image state, running-gateway image IDs, and the
/// optional `egl-base` example image. All rows are rc-neutral; the
/// `Ok(false)` answer is the fatal flag-shaped `EGRESSLOCK_GW_IMAGE`
/// refusal (`gw_image`'s ARC-59 die).
#[allow(clippy::too_many_arguments)]
fn doctor_image_rows<B: RuntimeBackend>(
    podman_ok: bool,
    env: &dyn EnvSource,
    backend: &B,
    docs: &mut Docs<'_>,
    scope: &ScopePrefix,
    stderr: &mut dyn Write,
    stdout: &mut dyn Write,
) -> io::Result<bool> {
    if !podman_ok {
        writeln!(stdout, "gateway image: skipped (podman MISSING)")?;
        return Ok(true);
    }
    let test_mode = kit_test_mode(env);
    let gw_image = match resolve_kit_image(
        KitImageKind::Gateway,
        test_mode,
        env.lookup("EGRESSLOCK_GW_IMAGE").as_deref(),
        docs.tracker,
    ) {
        Ok((image, warning)) => {
            if let Some(warning) = warning {
                writeln!(stderr, "{warning}")?;
            }
            image
        }
        Err(err) => {
            writeln!(stderr, "Error: {err}")?;
            return Ok(false);
        }
    };
    let gdir = docs.exe_dir.join("gateway");
    let containerfile = gdir.join("Containerfile");
    let floor_file = gdir.join("security-floor");
    let probe = probe_gateway_image_state(backend, &gw_image, &containerfile);
    let pin_short = short_digest(probe.containerfile_pin.as_deref().unwrap_or(""));
    let base = probe.image_base_digest.as_deref().unwrap_or("");
    let base_short = short_digest(base);
    let built = built_suffix(probe.image_created.as_deref());
    let mut rebuild_first = false;
    if !probe.present {
        writeln!(stdout, "gateway image: missing ({gw_image})")?;
        writeln!(
            stdout,
            "  build it in the account shell: egresslock build-gateway (see \"The gateway \
             image\" reference page)"
        )?;
    } else if !base.is_empty() {
        writeln!(
            stdout,
            "gateway image: present ({gw_image}) — base {base_short}{built}"
        )?;
        let pin = probe.containerfile_pin.as_deref().unwrap_or("");
        if !pin.is_empty() && base != pin {
            writeln!(
                stdout,
                "  stale: base pin moved (image base {base_short} != deployed pin {pin_short}) — \
                 rebuild in the account shell: egresslock build-gateway && egresslock ensure \
                 --replace-gateway PROFILE per affected profile (see \"The gateway image\" \
                 reference page)"
            )?;
            rebuild_first = true;
        } else if let Some(line) = evaluate_image_rebuild_notice(
            &probe,
            "gateway",
            &floor_file,
            i64::try_from(unix_now()).unwrap_or(i64::MAX),
            "egresslock build-gateway --force && egresslock ensure --replace-gateway PROFILE per \
             affected profile",
            "(see \"The gateway image\" reference page)",
        ) {
            writeln!(stdout, "{line}")?;
            rebuild_first = true;
        }
    } else if probe.image_base_digest.as_deref() == Some("") {
        writeln!(
            stdout,
            "gateway image: present ({gw_image}) — base unknown (pre-label image){built}"
        )?;
        writeln!(
            stdout,
            "  stale: base unknown (pre-label image) — rebuild in the account shell: egresslock \
             build-gateway && egresslock ensure --replace-gateway PROFILE per affected profile \
             (see \"The gateway image\" reference page)"
        )?;
        rebuild_first = true;
    } else {
        writeln!(stdout, "gateway image: present ({gw_image}) — base unknown")?;
    }

    if probe.present {
        if let Some(line) = check_running_gateway_advisory(backend, &gw_image, rebuild_first, scope)
        {
            writeln!(stdout, "{line}")?;
        }
    }

    // The optional egl-base example image (EGL-487-D5). The pin and
    // floor come from the same resolved directory; a prefix/checkout
    // engine never reads the deb share tree.
    let egl_dir = resolve_egl_base_dir(env, test_mode, &docs.exe_dir, docs.tracker, stderr)?;
    if let Some(egl_dir) = egl_dir {
        let containerfile = egl_dir.join("Containerfile");
        if containerfile.is_file() {
            let image = "localhost/egl-base:latest";
            let probe = probe_gateway_image_state(backend, image, &containerfile);
            if probe.present {
                let base = probe.image_base_digest.as_deref().unwrap_or("");
                let base_short = short_digest(base);
                let pin_short = short_digest(probe.containerfile_pin.as_deref().unwrap_or(""));
                let built = built_suffix(probe.image_created.as_deref());
                let helper = egl_dir.join("build-egl-base");
                if !base.is_empty() {
                    writeln!(
                        stdout,
                        "egl-base image: present ({image}) — base {base_short}{built}"
                    )?;
                    let pin = probe.containerfile_pin.as_deref().unwrap_or("");
                    if !pin.is_empty() && base != pin {
                        writeln!(
                            stdout,
                            "  stale: base pin moved (image base {base_short} != deployed pin \
                             {pin_short}) — rebuild in the account shell: {} (see the egl-base \
                             README)",
                            helper.display()
                        )?;
                    } else if let Some(line) = evaluate_image_rebuild_notice(
                        &probe,
                        "egl-base",
                        &egl_dir.join("security-floor"),
                        i64::try_from(unix_now()).unwrap_or(i64::MAX),
                        &format!("{} --force", helper.display()),
                        "(see the egl-base README)",
                    ) {
                        writeln!(stdout, "{line}")?;
                    }
                } else if probe.image_base_digest.as_deref() == Some("") {
                    writeln!(
                        stdout,
                        "egl-base image: present ({image}) — base unknown (pre-label image){built}"
                    )?;
                    writeln!(
                        stdout,
                        "  stale: base unknown (pre-label image) — rebuild in the account shell: \
                         {} (see the egl-base README)",
                        helper.display()
                    )?;
                } else {
                    writeln!(stdout, "egl-base image: present ({image}) — base unknown")?;
                }
            }
        }
    }
    Ok(true)
}

/// The EGL-487-D5 egl-base directory chain: the test-mode share hook,
/// then the engine's own `examples/egl-base`, then the deb share tree
/// only when the engine lives in the deb libdir.
fn resolve_egl_base_dir(
    env: &dyn EnvSource,
    test_mode: bool,
    exe_dir: &Path,
    tracker: &mut IgnoredHookTracker,
    stderr: &mut dyn Write,
) -> io::Result<Option<PathBuf>> {
    let share = env.lookup("EGRESSLOCK_SHARE");
    if test_mode {
        if let Some(share) = share.filter(|value| !value.is_empty()) {
            return Ok(Some(PathBuf::from(share).join("examples/egl-base")));
        }
    } else if let Some(warning) = tracker.check_var(false, "EGRESSLOCK_SHARE", share.as_deref()) {
        writeln!(stderr, "{warning}")?;
    }
    let own = exe_dir.join("examples/egl-base");
    if own.join("Containerfile").is_file() {
        return Ok(Some(own));
    }
    if exe_dir == Path::new("/usr/lib/egresslock")
        && Path::new("/usr/share/egresslock/examples/egl-base/Containerfile").is_file()
    {
        return Ok(Some(PathBuf::from(
            "/usr/share/egresslock/examples/egl-base",
        )));
    }
    Ok(None)
}

/// The advisory `workloads:` section (`egresslock:12606-12781`,
/// EGL-415/EGL-594): rc-neutral, opt-in, and best-effort.
#[allow(clippy::too_many_arguments)]
fn doctor_workloads<B: RuntimeBackend>(
    workloads: bool,
    podman_ok: bool,
    env: &dyn EnvSource,
    backend: &B,
    account: Option<&egl_sys::process::AccountIdentity>,
    docs: &Docs<'_>,
    stdout: &mut dyn Write,
) -> io::Result<()> {
    if !workloads {
        return writeln!(
            stdout,
            "workloads: skipped (not requested; run: egresslock doctor --workloads)"
        );
    }
    if !podman_ok {
        return writeln!(stdout, "workloads: skipped (podman MISSING)");
    }
    let names = match backend.ps_names(false, None) {
        Ok(names) => names,
        Err(_) => {
            return writeln!(
                stdout,
                "workloads: UNKNOWN — cannot list running containers (podman ps failed)"
            );
        }
    };
    if names.is_empty() {
        return Ok(());
    }

    let home = workload_home(env, account);
    let mut candidates = 0usize;
    let mut rows: Vec<String> = Vec::new();
    for name in &names {
        if name.starts_with("egresslock-anchor-") || name.starts_with("egresslock-gateway-") {
            continue;
        }
        let info = match backend.inspect_format(name, WL_INSPECT_TPL) {
            Ok(info) => info,
            Err(_) => {
                candidates += 1;
                rows.push(format!("  {name}: UNKNOWN — cannot inspect container"));
                continue;
            }
        };
        let (network_mode, networks, mounts) = match parse_workload_inspect(&info) {
            ParsedWorkload::Record {
                network_mode,
                networks,
                mounts,
            } => (network_mode, networks, mounts),
            ParsedWorkload::Malformed => {
                candidates += 1;
                rows.push(format!("  {name}: UNKNOWN — cannot inspect container"));
                continue;
            }
        };
        if !networks.iter().any(|net| net.starts_with("egresslock-"))
            && network_mode != "host"
            && !network_mode.starts_with("container:")
        {
            continue;
        }
        candidates += 1;
        let mut issue = String::new();
        if network_mode == "host" {
            issue.push_str("network mode host; ");
        } else if network_mode.starts_with("container:") {
            issue.push_str(&format!("network mode {network_mode}; "));
        }
        if networks.len() > 1 {
            issue.push_str(&format!("dual-homed ({} networks); ", networks.len()));
        }
        for (kind, source) in &mounts {
            if kind != "bind" {
                continue;
            }
            let source = source.strip_suffix('/').unwrap_or(source);
            if source.is_empty() || home.is_empty() {
                continue;
            }
            let policy_dir = format!("{home}/.config/egresslock");
            let config_dir = format!("{home}/.config");
            if source == home || source == config_dir || source == policy_dir {
                issue.push_str(&format!(
                    "bind-mounts {source} (policy files can enter the workload); "
                ));
            }
        }
        let status = backend.exec(
            name,
            &[OsStr::new("cat"), OsStr::new("/proc/1/status")],
            Some(WORKLOAD_STATUS_TIMEOUT),
        );
        let status = match status {
            Ok(out) if !out.stdout.is_empty() => out.stdout,
            _ => {
                rows.push(format!(
                    "  {name}: UNKNOWN — cannot read /proc/1/status inside the container"
                ));
                continue;
            }
        };
        let (caps, nnp) = parse_proc_status(&String::from_utf8_lossy(&status));
        let (Some(caps), Some(nnp)) = (caps, nnp) else {
            rows.push(format!(
                "  {name}: UNKNOWN — cannot read /proc/1/status inside the container"
            ));
            continue;
        };
        if !valid_cap_hex(&caps) || !valid_nnp(&nnp) {
            rows.push(format!(
                "  {name}: UNKNOWN — cannot read /proc/1/status inside the container"
            ));
            continue;
        }
        let mask = caps.to_ascii_lowercase();
        if !(mask.chars().all(|c| c == '0') || mask.trim_start_matches('0') == "cb") {
            issue.push_str(&format!("capabilities not dropped (CapEff {caps}); "));
        }
        if nnp != "1" {
            issue.push_str(&format!("no-new-privileges not set (NoNewPrivs {nnp}); "));
        }
        if let Some(issue) = issue.strip_suffix("; ") {
            if !issue.is_empty() {
                rows.push(format!("  {name}: {issue}"));
            }
        }
    }

    if candidates > 0 {
        let acct = account
            .map(|account| account.name.clone())
            .unwrap_or_else(|| "unknown".to_owned());
        writeln!(
            stdout,
            "workloads: {candidates} running workload(s) in account '{acct}' (a profile network, \
             the host network, or another container's network). Advisory only, not a check of \
             your next launch — see {}",
            docs.hint(
                "reference/operator-obligations.md",
                "the operator obligations checklist"
            )
        )?;
        for row in rows {
            writeln!(stdout, "{row}")?;
        }
    }
    Ok(())
}

/// The parsed one-inspect workload record.
enum ParsedWorkload {
    Record {
        network_mode: String,
        networks: Vec<String>,
        mounts: Vec<(String, String)>,
    },
    Malformed,
}

/// Parse the `WL_INSPECT_TPL` output with the R-EGL-415-3 F2 shape
/// defense: the first line is the raw network mode, `net|` rows
/// precede every `mount|` row, and any split/anomalous record makes
/// the whole read untrustworthy.
fn parse_workload_inspect(info: &str) -> ParsedWorkload {
    let mut lines = info.lines();
    let Some(network_mode) = lines.next() else {
        // The Bash here-string's empty record: an empty mode that is
        // neither a candidate nor malformed.
        return ParsedWorkload::Record {
            network_mode: String::new(),
            networks: Vec::new(),
            mounts: Vec::new(),
        };
    };
    if network_mode.starts_with("net|") || network_mode.starts_with("mount|") {
        return ParsedWorkload::Malformed;
    }
    let mut networks = Vec::new();
    let mut mounts = Vec::new();
    let mut seen_mount = false;
    for line in lines {
        if let Some(net) = line.strip_prefix("net|") {
            if seen_mount || net.is_empty() {
                return ParsedWorkload::Malformed;
            }
            networks.push(net.to_owned());
        } else if let Some(mount) = line.strip_prefix("mount|") {
            seen_mount = true;
            mounts.push(parse_mount_row(mount));
        } else {
            return ParsedWorkload::Malformed;
        }
    }
    ParsedWorkload::Record {
        network_mode: network_mode.to_owned(),
        networks,
        mounts,
    }
}

/// `IFS='|' read -r type src` over the `mount|` payload.
fn parse_mount_row(payload: &str) -> (String, String) {
    match payload.split_once('|') {
        Some((kind, source)) => (kind.to_owned(), source.to_owned()),
        None => (payload.to_owned(), String::new()),
    }
}

/// The account home for the policy bind legs: passwd first (the confdir
/// canon), `$HOME` fallback, one trailing slash normalized
/// (`egresslock:12690-12708`).
fn workload_home(
    env: &dyn EnvSource,
    account: Option<&egl_sys::process::AccountIdentity>,
) -> String {
    let raw = match account {
        Some(account) if !account.home.as_os_str().is_empty() => {
            account.home.to_string_lossy().into_owned()
        }
        _ => env
            .lookup("HOME")
            .map(|value| value.to_string_lossy().into_owned())
            .unwrap_or_default(),
    };
    if raw == "/" {
        raw
    } else {
        raw.strip_suffix('/').unwrap_or(&raw).to_owned()
    }
}

/// `awk '/^CapEff:/{print $2; exit}'` / the NoNewPrivs twin.
fn parse_proc_status(text: &str) -> (Option<String>, Option<String>) {
    let mut caps = None;
    let mut nnp = None;
    for line in text.lines() {
        let field = line.split_ascii_whitespace().nth(1).map(str::to_owned);
        if caps.is_none() && line.starts_with("CapEff:") {
            caps = field;
        } else if nnp.is_none() && line.starts_with("NoNewPrivs:") {
            nnp = field;
        }
        if caps.is_some() && nnp.is_some() {
            break;
        }
    }
    (caps, nnp)
}

fn valid_cap_hex(value: &str) -> bool {
    (1..=16).contains(&value.len()) && value.chars().all(|c| c.is_ascii_hexdigit())
}

fn valid_nnp(value: &str) -> bool {
    (1..=3).contains(&value.len()) && value.chars().all(|c| c.is_ascii_digit())
}

/// EGL-795 D4: the fail-closed legacy `*.conf` guard for
/// `egresslock doctor`. Returns `Some(rc)` after rendering the
/// refusal, or `None` when the confdir has no top-level legacy
/// configs (or is absent). Any unreadable config-dir / entry metadata
/// fails closed (rc 1).
fn doctor_legacy_guard(
    env: &dyn EnvSource,
    account: Option<&egl_sys::process::AccountIdentity>,
    guard: &mut super::common::LegacyGuard<'_>,
    stderr: &mut dyn Write,
) -> io::Result<Option<ExitCode>> {
    let home = workload_home(env, account);
    if home.is_empty() {
        return Ok(None);
    }
    let confdir = Path::new(&home).join(".config/egresslock");
    match guard.check(&confdir) {
        Ok(Some(refusal)) => {
            super::common::write_legacy_refusal(&refusal, stderr)?;
            Ok(Some(ExitCode::Usage))
        }
        Ok(None) => Ok(None),
        Err(err) => {
            writeln!(
                stderr,
                "Error: cannot inspect the config directory '{}' for legacy v0.15 profile \
                 configs: {err}; refusing to continue (fail closed)",
                confdir.display()
            )?;
            Ok(Some(ExitCode::FailClosed))
        }
    }
}

/// The EGL-585 `conf:` scan (`egresslock:12793-12813`): report every
/// leftover `rule gateway-only` line in a profile config, mirroring
/// the loader's comment-strip + trim, best effort and rc-neutral.
/// EGL-795: walks `profiles/<name>/profile.conf` only (the legacy
/// flat guard already refused top-level `*.conf`).
fn doctor_conf_scan(
    env: &dyn EnvSource,
    account: Option<&egl_sys::process::AccountIdentity>,
    stdout: &mut dyn Write,
) -> io::Result<()> {
    let home = workload_home(env, account);
    if home.is_empty() {
        return Ok(());
    }
    let confdir = Path::new(&home).join(".config/egresslock");
    let profiles = super::common::profiles_dir(&confdir);
    let Ok(entries) = std::fs::read_dir(&profiles) else {
        return Ok(());
    };
    let mut paths: Vec<PathBuf> = Vec::new();
    for entry in entries.flatten() {
        let name = entry.file_name();
        if name.as_encoded_bytes().starts_with(b".") {
            continue;
        }
        let dir = entry.path();
        if !std::fs::metadata(&dir).is_ok_and(|meta| meta.is_dir()) {
            continue;
        }
        let conf = dir.join("profile.conf");
        if std::fs::metadata(&conf).is_ok_and(|meta| meta.is_file()) {
            paths.push(conf);
        }
    }
    paths.sort_by(|a, b| a.file_name().cmp(&b.file_name()));
    for path in paths {
        // Byte-safe like the Bash `cat`: a non-UTF-8 conf still gets
        // its ASCII retired lines reported (lossy conversion only
        // affects bytes that can never match the patterns).
        let bytes = match std::fs::read(&path) {
            Ok(bytes) => bytes,
            Err(_) => continue,
        };
        let text = String::from_utf8_lossy(&bytes);
        for (index, raw) in text.lines().enumerate() {
            let line = cfg_trim(raw.split('#').next().unwrap_or(""));
            if line != "rule gateway-only" {
                continue;
            }
            writeln!(
                stdout,
                "conf: {}:{}: 'rule gateway-only' is retired and has no effect — ignore it or \
                 delete the line.",
                path.display(),
                index + 1
            )?;
        }
    }
    Ok(())
}

/// `cfg_trim`: strip leading/trailing ASCII whitespace (the loader's
/// normalization; the callers' `read` only ever feeds text).
fn cfg_trim(line: &str) -> &str {
    line.trim_matches(|c: char| c.is_ascii_whitespace())
}

/// The `, built YYYY-MM-DD` fragment, empty when the stamp is absent.
fn built_suffix(created: Option<&str>) -> String {
    match created {
        Some(created) if !created.is_empty() => {
            let date: String = created.chars().take(10).collect();
            format!(", built {date}")
        }
        _ => String::new(),
    }
}

/// `$(...)` capture parity: trailing newlines (and a directly
/// preceding `\r`) are stripped.
fn trim_command_capture(bytes: &[u8]) -> String {
    let mut end = bytes.len();
    while end > 0 && bytes[end - 1] == b'\n' {
        end -= 1;
        if end > 0 && bytes[end - 1] == b'\r' {
            end -= 1;
        }
    }
    String::from_utf8_lossy(&bytes[..end]).into_owned()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::preflight::MapEnv;
    use egl_runtime::mock::{MockBackend, MockOp, MockValue};
    use egl_sys::process::AccountIdentity;

    fn scratch(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("egl687-doctor-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn alice() -> AccountIdentity {
        AccountIdentity {
            name: "alice".to_owned(),
            uid: 1000,
            gid: 1000,
            home: PathBuf::from("/home/alice"),
        }
    }

    fn docs_for<'a>(dir: &Path, tracker: &'a mut IgnoredHookTracker) -> Docs<'a> {
        Docs {
            exe_dir: dir.to_path_buf(),
            base: None,
            tracker,
        }
    }

    #[test]
    fn conf_scan_reports_retired_lines_in_profile_confs() {
        let home = scratch("conf");
        let confdir = home.join(".config/egresslock");
        let pdir = confdir.join("profiles/c");
        std::fs::create_dir_all(&pdir).unwrap();
        let conf = pdir.join("profile.conf");
        std::fs::write(
            &conf,
            "# rule gateway-only\n\
             schema = 1\n\
             rule gateway-only\n\
             \t rule gateway-only # trailing\n\
             \t rule  gateway-only\n\
             \t rule gateway-only extra\n",
        )
        .unwrap();
        let env = MapEnv::new(1000);
        let account = AccountIdentity {
            home: home.clone(),
            ..alice()
        };
        let mut stdout = Vec::new();
        doctor_conf_scan(&env, Some(&account), &mut stdout).unwrap();
        let text = String::from_utf8(stdout).unwrap();
        let lines: Vec<&str> = text.lines().collect();
        assert_eq!(lines.len(), 2, "{text}");
        assert_eq!(
            lines[0],
            format!(
                "conf: {}:3: 'rule gateway-only' is retired and has no effect — ignore it or \
                 delete the line.",
                conf.display()
            )
        );
        assert_eq!(
            lines[1],
            format!(
                "conf: {}:4: 'rule gateway-only' is retired and has no effect — ignore it or \
                 delete the line.",
                conf.display()
            )
        );
        // A missing confdir is silent.
        let mut quiet = Vec::new();
        let no_home = AccountIdentity {
            home: scratch("conf-none"),
            ..alice()
        };
        doctor_conf_scan(&env, Some(&no_home), &mut quiet).unwrap();
        assert!(quiet.is_empty());
        let _ = std::fs::remove_dir_all(&home);
    }

    #[test]
    fn workloads_report_each_configured_issue_and_skip_unrelated_containers() {
        let backend = MockBackend::new();
        backend.set_op_responder(Box::new(|op| match op {
            MockOp::PsNames { .. } => Some(MockValue::StrList(vec![
                "workload1".to_owned(),
                "egresslock-anchor-main".to_owned(),
                "web".to_owned(),
            ])),
            MockOp::InspectFormat { container, .. } if container == "workload1" => {
                Some(MockValue::Str(
                    "host\nnet|egresslock-main\nnet|other\n\
                     mount|bind|/home/alice/.config/egresslock/\n"
                        .to_owned(),
                ))
            }
            MockOp::InspectFormat { container, .. } if container == "web" => {
                Some(MockValue::Str("bridge\n".to_owned()))
            }
            MockOp::Exec { .. } => Some(MockValue::Output(egl_runtime::CommandOutput {
                status_code: Some(0),
                stdout: b"CapEff:\t0000000000000001\nNoNewPrivs:\t0\n".to_vec(),
                stderr: Vec::new(),
            })),
            _ => None,
        }));
        let env = MapEnv::new(1000);
        let account = alice();
        let mut tracker = IgnoredHookTracker::default();
        let docs = docs_for(Path::new("/nonexistent-kit"), &mut tracker);
        let mut stdout = Vec::new();
        doctor_workloads(
            true,
            true,
            &env,
            &backend,
            Some(&account),
            &docs,
            &mut stdout,
        )
        .unwrap();
        let text = String::from_utf8(stdout).unwrap();
        let lines: Vec<&str> = text.lines().collect();
        assert_eq!(lines.len(), 2, "{text}");
        assert_eq!(
            lines[0],
            "workloads: 1 running workload(s) in account 'alice' (a profile network, the host \
             network, or another container's network). Advisory only, not a check of your next \
             launch — see the operator obligations checklist"
        );
        assert_eq!(
            lines[1],
            "  workload1: network mode host; dual-homed (2 networks); bind-mounts \
             /home/alice/.config/egresslock (policy files can enter the workload); capabilities \
             not dropped (CapEff 0000000000000001); no-new-privileges not set (NoNewPrivs 0)"
        );
    }

    #[test]
    fn workloads_malformed_or_unreadable_reads_are_unknown_rows() {
        let backend = MockBackend::new();
        backend.set_op_responder(Box::new(|op| match op {
            MockOp::PsNames { .. } => Some(MockValue::StrList(vec![
                "bad".to_owned(),
                "blind".to_owned(),
            ])),
            MockOp::InspectFormat { container, .. } if container == "bad" => {
                Some(MockValue::Str("net|egresslock-main\n".to_owned()))
            }
            MockOp::InspectFormat { .. } => {
                Some(MockValue::Err(egl_runtime::RuntimeError::CommandFailed {
                    command: "podman inspect".to_owned(),
                    status_code: Some(125),
                    stderr: String::new(),
                }))
            }
            _ => None,
        }));
        let env = MapEnv::new(1000);
        let account = alice();
        let mut tracker = IgnoredHookTracker::default();
        let docs = docs_for(Path::new("/nonexistent-kit"), &mut tracker);
        let mut stdout = Vec::new();
        doctor_workloads(
            true,
            true,
            &env,
            &backend,
            Some(&account),
            &docs,
            &mut stdout,
        )
        .unwrap();
        let text = String::from_utf8(stdout).unwrap();
        assert!(text.contains("workloads: 2 running workload(s)"), "{text}");
        assert!(
            text.contains("  bad: UNKNOWN — cannot inspect container"),
            "{text}"
        );
        assert!(
            text.contains("  blind: UNKNOWN — cannot inspect container"),
            "{text}"
        );
    }

    /// Write a gateway context (Containerfile + floor) under `dir`.
    fn gateway_context(dir: &Path, pin: &str) {
        let gdir = dir.join("gateway");
        std::fs::create_dir_all(&gdir).unwrap();
        std::fs::write(
            gdir.join("Containerfile"),
            format!("FROM docker.io/library/debian:13-slim@sha256:{pin}\n"),
        )
        .unwrap();
        std::fs::write(gdir.join("security-floor"), "2000-01-01\n").unwrap();
    }

    fn image_rows(dir: &Path, present: bool, inspect: &str) -> (io::Result<bool>, String, String) {
        let backend = MockBackend::new();
        let inspect = inspect.to_owned();
        backend.set_op_responder(Box::new(move |op| match op {
            MockOp::ImageExists { .. } => Some(MockValue::Bool(present)),
            MockOp::ImageInspectFormat { .. } => Some(MockValue::Str(inspect.clone())),
            MockOp::PsNames { .. } => Some(MockValue::StrList(Vec::new())),
            _ => None,
        }));
        let env = MapEnv::new(1000).set("EGRESSLOCK_KIT_ALLOW_NON_ROOT", "1");
        let mut tracker = IgnoredHookTracker::default();
        let mut docs = docs_for(dir, &mut tracker);
        let scope = ScopePrefix::from_account(1000, Some("alice"));
        let mut stderr = Vec::new();
        let mut stdout = Vec::new();
        let answer = doctor_image_rows(
            true,
            &env,
            &backend,
            &mut docs,
            &scope,
            &mut stderr,
            &mut stdout,
        );
        (
            answer,
            String::from_utf8(stdout).unwrap(),
            String::from_utf8(stderr).unwrap(),
        )
    }

    #[test]
    fn image_rows_missing_match_stale_prelabel_and_floor() {
        let pin = "1".repeat(64);
        // Missing: informational row + account-shell pointer.
        let dir = scratch("img-missing");
        gateway_context(&dir, &pin);
        let (answer, stdout, stderr) = image_rows(&dir, false, "");
        assert!(answer.unwrap());
        assert!(stderr.is_empty());
        assert!(
            stdout.contains("gateway image: missing (localhost/egresslock-gateway:latest)"),
            "{stdout}"
        );
        assert!(
            stdout.contains(
                "  build it in the account shell: egresslock build-gateway (see \"The gateway \
                 image\" reference page)"
            ),
            "{stdout}"
        );

        // Matching pin, below the floor: one rebuild line, no stale.
        let (answer, stdout, _) =
            image_rows(&dir, true, &format!("sha256:{pin} 1999-01-01T00:00:00Z"));
        assert!(answer.unwrap());
        assert!(
            stdout.contains("gateway image: present (localhost/egresslock-gateway:latest) — base 111111111111, built 1999-01-01"),
            "{stdout}"
        );
        assert!(
            stdout.contains(
                "  rebuild: gateway image built 1999-01-01 is older than the kit's security \
                 rebuild floor 2000-01-01 — rebuild in the account shell: egresslock \
                 build-gateway --force && egresslock ensure --replace-gateway PROFILE per \
                 affected profile (see \"The gateway image\" reference page)"
            ),
            "{stdout}"
        );
        assert!(!stdout.contains("stale:"), "{stdout}");

        // A moved pin is the stale row (no rebuild line).
        let moved = "2".repeat(64);
        let (answer, stdout, _) =
            image_rows(&dir, true, &format!("sha256:{moved} 2026-12-01T00:00:00Z"));
        assert!(answer.unwrap());
        assert!(
            stdout.contains(
                "  stale: base pin moved (image base 222222222222 != deployed pin 111111111111) \
                 — rebuild in the account shell: egresslock build-gateway && egresslock ensure \
                 --replace-gateway PROFILE per affected profile (see \"The gateway image\" \
                 reference page)"
            ),
            "{stdout}"
        );
        assert!(!stdout.contains("rebuild:"), "{stdout}");

        // Empty base with a Created stamp is the pre-label image.
        let (answer, stdout, _) = image_rows(&dir, true, " 2026-12-01T00:00:00Z");
        assert!(answer.unwrap());
        assert!(
            stdout.contains(
                "gateway image: present (localhost/egresslock-gateway:latest) — base unknown \
                 (pre-label image), built 2026-12-01"
            ),
            "{stdout}"
        );
        assert!(
            stdout.contains("stale: base unknown (pre-label image)"),
            "{stdout}"
        );

        // An unreadable/empty inspect degrades to a bare base unknown.
        let (answer, stdout, _) = image_rows(&dir, true, "");
        assert!(answer.unwrap());
        assert!(
            stdout.contains(
                "gateway image: present (localhost/egresslock-gateway:latest) — base unknown"
            ),
            "{stdout}"
        );
        assert!(!stdout.contains("pre-label"), "{stdout}");
        assert!(!stdout.contains("stale:"), "{stdout}");

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn workload_inspect_parses_the_template_shape() {
        let info = "bridge\nnet|egresslock-main\nmount|bind|/home/alice\n";
        let ParsedWorkload::Record {
            network_mode,
            networks,
            mounts,
        } = parse_workload_inspect(info)
        else {
            panic!("a shaped record parses");
        };
        assert_eq!(network_mode, "bridge");
        assert_eq!(networks, vec!["egresslock-main"]);
        assert_eq!(mounts, vec![("bind".to_owned(), "/home/alice".to_owned())]);
    }

    #[test]
    fn workload_inspect_rejects_split_or_out_of_order_records() {
        for info in [
            "net|egresslock-main\nbridge\n",
            "bridge\nmount|bind|/x\nnet|egresslock-main\n",
            "bridge\nnet|\n",
            "bridge\nbogus\n",
            "bridge\nnet|a\nmount|bind|/x\nmount|bind|/y\nnet|b\n",
        ] {
            assert!(
                matches!(parse_workload_inspect(info), ParsedWorkload::Malformed),
                "{info:?}"
            );
        }
        // The no-lines case is the empty Bash record: not malformed.
        assert!(matches!(
            parse_workload_inspect(""),
            ParsedWorkload::Record { .. }
        ));
    }

    #[test]
    fn proc_status_reads_both_rows_and_rejects_malformed_shapes() {
        assert_eq!(
            parse_proc_status("CapEff:\t0000000000000000\nNoNewPrivs:\t1\n"),
            (Some("0000000000000000".to_owned()), Some("1".to_owned()))
        );
        assert_eq!(
            parse_proc_status("CapEff:\t0xcb\nNoNewPrivs:\t0\n"),
            (Some("0xcb".to_owned()), Some("0".to_owned()))
        );
        // A bare field name has no second whitespace field.
        assert_eq!(parse_proc_status("CapEff:\n"), (None, None));
        assert!(!valid_cap_hex(""));
        assert!(!valid_cap_hex("xyz"));
        assert!(!valid_cap_hex(&"0".repeat(17)));
        assert!(!valid_nnp("1234"));
    }

    #[test]
    fn cap_mask_accepts_zero_and_the_install_shell_five_caps() {
        let ok = |caps: &str| {
            let mask = caps.to_ascii_lowercase();
            mask.chars().all(|c| c == '0') || mask.trim_start_matches('0') == "cb"
        };
        assert!(ok("0"));
        assert!(ok("0000000000000000"));
        assert!(ok("cb"));
        assert!(ok("CB"));
        assert!(ok("0cb"));
        assert!(ok("000cb"));
        assert!(!ok("1cb"));
        assert!(!ok("0cbcb"));
        assert!(!ok("deadbeef"));
    }

    #[test]
    fn digest_shortening_strips_the_algorithm_and_caps_at_twelve() {
        assert_eq!(short_digest("sha256:0123456789abcdef0123"), "0123456789ab");
        assert_eq!(short_digest("0123456789abcdef0123"), "0123456789ab");
        assert_eq!(short_digest(""), "");
        assert_eq!(
            built_suffix(Some("2026-08-01T00:00:00Z")),
            ", built 2026-08-01"
        );
        assert_eq!(built_suffix(Some("")), "");
        assert_eq!(built_suffix(None), "");
    }

    #[test]
    fn cfg_trim_strips_ascii_whitespace_only() {
        assert_eq!(cfg_trim("  rule gateway-only \t"), "rule gateway-only");
        assert_eq!(cfg_trim("\t"), "");
        assert_eq!(cfg_trim("x"), "x");
    }
}
