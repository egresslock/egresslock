//! `egresslock-setup apparmor add|remove|check` — the pure-Rust port
//! of `egresslock-setup:914-1819` (`EGL-14/15/20/21/22/23/26/29/30/39/`
//! `56/60/64/659`).
//!
//! All profile parsing, brace-depth patching, backup migration, strip
//! validation and the health matrix are plain Rust string work over an
//! injectable [`AppArmorHost`]; only the real host AppArmor binaries
//! (`aa-status`, `apparmor_parser`) are executed. Every message and
//! exit code is byte-exact against the frozen script.

use std::io::{self, Write};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use egl_model::diag::ExitCode;

use super::env::{SetupEnv, Warnings};
use super::paths::which;

/// `# begin egresslock-setup --apparmor` — the marker-scoped local rule
/// block (`egresslock-setup:1087`).
pub const BLOCK_BEGIN: &str = "# begin egresslock-setup --apparmor";
/// `# end egresslock-setup --apparmor`.
pub const BLOCK_END: &str = "# end egresslock-setup --apparmor";
/// The legacy single start line (`egresslock-setup:1089`).
pub const LEGACY_START: &str = "# added by egresslock-setup --apparmor";
/// The marked compatibility patch in the distro profile
/// (`egresslock-setup:1103`).
pub const PATCH_BEGIN: &str = "# begin egresslock-setup --apparmor compatibility patch";
/// Its closing marker (`egresslock-setup:1104`).
pub const PATCH_END: &str = "# end egresslock-setup --apparmor compatibility patch";
/// The local fragment the compatibility patch references
/// (`egresslock-setup:1362`/`:1390`).
pub const FRAGMENT: &str = "usr.bin.pasta";

/// The injected host view for the AppArmor probe.
#[derive(Clone, Debug, Default)]
pub struct AppArmorHost {
    /// `aa-status` on the `PATH`, when present (`command -v aa-status`).
    pub aa_status: Option<PathBuf>,
    /// `apparmor_parser` on the `PATH`, when present.
    pub parser: Option<PathBuf>,
}

impl AppArmorHost {
    /// Resolve the host binaries the way `command -v` does, against
    /// the process CWD.
    #[must_use]
    pub fn detect() -> Self {
        let cwd = std::env::current_dir().unwrap_or_default();
        Self {
            aa_status: which("aa-status", &cwd),
            parser: which("apparmor_parser", &cwd),
        }
    }
}

/// `apparmor_kernel_state` (`EGL-659`, `egresslock-setup:954-984`).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum KernelState {
    /// Module parameter reads `Y`, or `aa-status --enabled` proves it.
    Enabled,
    /// Module present, parameter reads `N`.
    Disabled,
    /// Kernel module directory missing and no `aa-status` proof.
    Absent,
    /// Module present but unverifiable — never a green.
    Unknown,
}

/// `pasta_enforce_state` (`egresslock-setup:922-929`).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum PastaState {
    /// `0` — enforced.
    Enforced,
    /// `1` — AppArmor on, pasta known not enforced.
    KnownNotEnforced,
    /// `2` — AppArmor on, enforcement unknown.
    Unknown,
    /// `3` — AppArmor unavailable; [`KernelState`] carries the detail.
    NotEnabled,
}

/// `podman_label_state` (`EGL-39/659`).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum PodmanState {
    /// `0` — labeled.
    Labeled,
    /// `1` — known unlabeled.
    Unlabeled,
    /// `2` — unknown.
    Unknown,
}

/// One probe result, cached exactly like the Bash globals.
#[derive(Clone, Debug)]
pub struct Probe {
    /// `apparmor_kernel_state`.
    pub kernel: KernelState,
    /// `pasta_enforce_state`.
    pub pasta: PastaState,
    /// `podman_label_state`.
    pub podman: PodmanState,
    /// `apparmor_profiles_path()`.
    pub profiles_path: PathBuf,
}

fn is_space(byte: u8) -> bool {
    matches!(byte, b' ' | b'\t' | b'\n' | 0x0b | 0x0c | b'\r')
}

fn skip_space(bytes: &[u8], mut pos: usize) -> usize {
    while pos < bytes.len() && is_space(bytes[pos]) {
        pos += 1;
    }
    pos
}

/// The EGL-15/EGL-30 signal-rule matcher (`apparmor_signal_re`):
/// `signal\s+\(?receive\)?(\s+set=\(?term\)?)?\s+peer=podman`,
/// unanchored on one line.
#[must_use]
pub fn signal_rule_matches(line: &str) -> bool {
    let bytes = line.as_bytes();
    for start in 0..bytes.len() {
        if !line.is_char_boundary(start) || !bytes[start..].starts_with(b"signal") {
            continue;
        }
        let mut pos = skip_space(bytes, start + "signal".len());
        if pos == start + "signal".len() {
            continue;
        }
        if bytes.get(pos) == Some(&b'(') {
            pos += 1;
        }
        if !bytes[pos..].starts_with(b"receive") {
            continue;
        }
        pos += b"receive".len();
        if bytes.get(pos) == Some(&b')') {
            pos += 1;
        }
        // Optional `set=(term)` group, then `peer=podman`.
        if !peer_after_bytes(bytes, pos) && !set_group_then_peer(bytes, pos) {
            continue;
        }
        return true;
    }
    false
}

/// `\s+peer=podman` at `pos` (suffix irrelevant: grep is a search).
fn peer_after_bytes(bytes: &[u8], pos: usize) -> bool {
    let after = skip_space(bytes, pos);
    after > pos && bytes[after..].starts_with(b"peer=podman")
}

fn set_group_then_peer(bytes: &[u8], pos: usize) -> bool {
    let after = skip_space(bytes, pos);
    if after == pos || !bytes[after..].starts_with(b"set=") {
        return false;
    }
    let mut cursor = after + b"set=".len();
    if bytes.get(cursor) == Some(&b'(') {
        cursor += 1;
    }
    if !bytes[cursor..].starts_with(b"term") {
        return false;
    }
    cursor += b"term".len();
    if bytes.get(cursor) == Some(&b')') {
        cursor += 1;
    }
    peer_after_bytes(bytes, cursor)
}

/// `grep -Eq "$apparmor_signal_re"` over a whole file's text.
#[must_use]
pub fn contains_signal_rule(text: &str) -> bool {
    text.split('\n').any(signal_rule_matches)
}

fn line_has_pasta_enforce(line: &str) -> bool {
    line == "pasta (enforce)" || line == "/usr/bin/pasta (enforce)"
}

fn line_has_podman_label(line: &str) -> bool {
    for prefix in ["podman", "/usr/bin/podman"] {
        if let Some(rest) = line.strip_prefix(prefix) {
            if let Some(inner) = rest.strip_prefix(" (") {
                if let Some(mode) = inner.strip_suffix(')') {
                    if !mode.contains(')') {
                        return true;
                    }
                }
            }
        }
    }
    false
}

/// The `[[ -r <file> ]]` predicate: root passes `access(R_OK)` on any
/// existing file; otherwise at least one read bit is required.
fn readable_by(path: &Path, uid: u32) -> bool {
    std::fs::metadata(path).is_ok_and(|meta| uid == 0 || meta.permissions().mode() & 0o444 != 0)
}

/// Read the kernel module's `parameters/enabled` (`probe_apparmor_kernel_state`).
fn probe_kernel_state(env: &SetupEnv, host: &AppArmorHost) -> KernelState {
    let module = env.apparmor_module_dir();
    let param = module.join("parameters/enabled");
    if let Ok(text) = std::fs::read_to_string(&param) {
        let value = text.trim_end_matches('\n');
        return match value {
            "Y" => KernelState::Enabled,
            "N" => KernelState::Disabled,
            _ => KernelState::Unknown,
        };
    }
    let aa_status_proves = host.aa_status.as_ref().is_some_and(|bin| {
        // The frozen probe is `aa-status --enabled >/dev/null 2>&1`
        // (`egresslock-setup:978`): its chatter must never reach the
        // applet's report (`R-EGL-692-5` F13).
        Command::new(bin)
            .arg("--enabled")
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .is_ok_and(|status| status.success())
    });
    if aa_status_proves {
        KernelState::Enabled
    } else if !module.exists() {
        KernelState::Absent
    } else {
        KernelState::Unknown
    }
}

/// `pasta_enforced` + `podman_labeled`, including the EGL-491 hook
/// warnings in the frozen call order.
///
/// # Errors
/// Only the output sinks.
pub fn probe(
    env: &SetupEnv,
    host: &AppArmorHost,
    warnings: &mut Warnings,
    stderr: &mut dyn Write,
) -> io::Result<Probe> {
    // `pasta_enforced`: warn the profiles hook (root only) then the
    // module hook, in the caller's shell.
    env.warn_profiles_hook(warnings, stderr)?;
    env.warn_module_hook(warnings, stderr)?;
    let profiles_path = env.apparmor_profiles_path();

    let (kernel, pasta) = if readable_by(&profiles_path, env.uid) {
        // A readable listing is authoritative and implies the module
        // is on (`egresslock-setup:1051-1055`).
        match std::fs::read_to_string(&profiles_path) {
            Ok(text) => (
                KernelState::Enabled,
                if text.split('\n').any(line_has_pasta_enforce) {
                    PastaState::Enforced
                } else {
                    PastaState::KnownNotEnforced
                },
            ),
            // EACCES despite the mode bits is UNKNOWN, never "not
            // enforced" (`egresslock-setup:1055-1070`).
            Err(_) => (KernelState::Enabled, PastaState::Unknown),
        }
    } else {
        let kernel = probe_kernel_state(env, host);
        let pasta = if kernel == KernelState::Enabled {
            PastaState::Unknown
        } else {
            PastaState::NotEnabled
        };
        (kernel, pasta)
    };

    // `podman_labeled`: same warning site (deduplicated), same listing.
    env.warn_profiles_hook(warnings, stderr)?;
    let podman = if !readable_by(&profiles_path, env.uid) {
        // `EGL-659`/D5: absent or disabled AppArmor cannot carry a
        // label, so it is a KNOWN unlabeled host.
        if matches!(kernel, KernelState::Absent | KernelState::Disabled) {
            PodmanState::Unlabeled
        } else {
            PodmanState::Unknown
        }
    } else {
        match std::fs::read_to_string(&profiles_path) {
            Ok(text) => {
                if text.split('\n').any(line_has_podman_label) {
                    PodmanState::Labeled
                } else {
                    PodmanState::Unlabeled
                }
            }
            Err(_) => PodmanState::Unknown,
        }
    };

    Ok(Probe {
        kernel,
        pasta,
        podman,
        profiles_path,
    })
}

fn dirname(path: &Path) -> PathBuf {
    path.parent().map(Path::to_path_buf).unwrap_or_default()
}

fn basename(path: &Path) -> String {
    path.file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default()
}

/// `<dir>/.<name>.egresslock-bak` (`EGL-20-D2` only ever writes the
/// leading-dot, non-loadable name).
fn dot_backup(profile: &Path) -> PathBuf {
    dirname(profile).join(format!(".{}.egresslock-bak", basename(profile)))
}

/// The legacy, loadable `<prof>.egresslock-bak` (`EGL-14`).
fn legacy_backup(profile: &Path) -> PathBuf {
    let mut name = profile.as_os_str().to_os_string();
    name.push(".egresslock-bak");
    PathBuf::from(name)
}

/// Record split that keeps bare `\r` and preserves a final
/// newline-less line (the `awk` record model).
fn records(text: &str) -> Vec<&str> {
    let mut out = Vec::new();
    let mut rest = text;
    while let Some(index) = rest.find('\n') {
        out.push(&rest[..index]);
        rest = &rest[index + 1..];
    }
    if !rest.is_empty() {
        out.push(rest);
    }
    out
}

/// `migrate_legacy_backup` (`EGL-20-D2`).
fn migrate_legacy_backup(profile: &Path) {
    if !profile.is_file() {
        return;
    }
    let legacy = legacy_backup(profile);
    let backup = dot_backup(profile);
    if legacy.exists() {
        if backup.exists() {
            let _ = std::fs::remove_file(&legacy);
        } else {
            let _ = std::fs::rename(&legacy, &backup);
        }
    }
}

/// The sed include-probe: does the profile natively reference the
/// local fragment (`^\s*#?include\s*<local/<frag>>\s*$`)?
///
/// AppArmor treats `#include` (adjacent) as a directive and `# include`
/// (space after `#`) as a comment; the frozen `sed` pattern `#\{0,1\}`
/// keeps the same distinction, so the `#` must touch `include`
/// (`R-EGL-692-5` F10).
fn native_local_include(profile_text: &str) -> Option<String> {
    for line in profile_text.split('\n') {
        let bytes = line.as_bytes();
        let mut pos = skip_space(bytes, 0);
        if bytes.get(pos) == Some(&b'#') {
            pos += 1;
        }
        if !bytes[pos..].starts_with(b"include") {
            continue;
        }
        pos = skip_space(bytes, pos + "include".len());
        if !bytes[pos..].starts_with(b"<local/") {
            continue;
        }
        pos += "<local/".len();
        let rest = &line[pos..];
        for candidate in [FRAGMENT, "pasta"] {
            if let Some(after) = rest.strip_prefix(candidate) {
                if let Some(tail) = after.strip_prefix('>') {
                    if tail.bytes().all(is_space) {
                        return Some(candidate.to_owned());
                    }
                }
            }
        }
    }
    None
}

/// The `grep -qE "^[[:space:]]*#?[[:space:]]*include[[:space:]]*<local/frag>"` probe.
fn mentions_local_include(profile_text: &str, fragment: &str) -> bool {
    for line in profile_text.split('\n') {
        let bytes = line.as_bytes();
        let mut pos = skip_space(bytes, 0);
        if bytes.get(pos) == Some(&b'#') {
            pos = skip_space(bytes, pos + 1);
        }
        if !bytes[pos..].starts_with(b"include") {
            continue;
        }
        pos = skip_space(bytes, pos + "include".len());
        if bytes[pos..].starts_with(format!("<local/{fragment}>").as_bytes()) {
            return true;
        }
    }
    false
}

/// `resolve_pasta_profile` (`ARC-72-D1`): the distro profile file and
/// the local include it names.
pub struct ResolvedProfile {
    /// `pasta_profile_file`.
    pub profile: Option<PathBuf>,
    /// `pasta_local_file`.
    pub local: Option<PathBuf>,
    /// `pasta_had_include`.
    pub had_include: bool,
}

impl ResolvedProfile {
    fn none() -> Self {
        Self {
            profile: None,
            local: None,
            had_include: false,
        }
    }
}

/// Resolve the pasta profile; the recovery message is printed on the
/// error sink (`egresslock-setup:1120-1148`).
///
/// # Errors
/// Only the output sink.
pub fn resolve_pasta_profile(aa_d: &Path, stderr: &mut dyn Write) -> io::Result<ResolvedProfile> {
    let mut resolved = ResolvedProfile::none();
    for candidate in [aa_d.join("usr.bin.pasta"), aa_d.join("pasta")] {
        if candidate.is_file() {
            if let Ok(text) = std::fs::read_to_string(&candidate) {
                if text.contains("/usr/bin/pasta") {
                    resolved.profile = Some(candidate);
                    break;
                }
            }
        }
    }
    let Some(profile) = resolved.profile.clone() else {
        writeln!(
            stderr,
            "egresslock-setup: --apparmor-add: no pasta profile found (tried: {}, {})",
            aa_d.join("usr.bin.pasta").display(),
            aa_d.join("pasta").display()
        )?;
        writeln!(
            stderr,
            "  the profile file is distro-dependent and may be missing if the pasta"
        )?;
        writeln!(stderr, "  package's conffile was removed; recover with:")?;
        writeln!(
            stderr,
            "    sudo apt-get install --reinstall -o Dpkg::Options::=\"--force-confmiss\" pasta"
        )?;
        writeln!(stderr, "  then re-run: sudo egresslock-setup apparmor add")?;
        return Ok(resolved);
    };
    let text = std::fs::read_to_string(&profile).unwrap_or_default();
    if let Some(include) = native_local_include(&text) {
        resolved.local = Some(aa_d.join("local").join(include));
        resolved.had_include = true;
    } else {
        resolved.local = Some(aa_d.join("local").join(FRAGMENT));
        resolved.had_include = false;
    }
    Ok(resolved)
}

/// The outcome of [`install_compat_include`] (`R-EGL-692-5` F11).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum InstallOutcome {
    /// The profile was rewritten with the marked compatibility patch.
    Patched,
    /// Nothing to write: the profile already carries the patch marker
    /// or a local include the frozen guard matches (including the
    /// whitespace-tolerant/commented forms). The frozen caller still
    /// sets `installed_patch=1` on this arm, so the reload and
    /// `pasta_rule_loaded` verification must still run.
    AlreadyPresent,
    /// No closing brace attached to the `/usr/bin/pasta` header
    /// (`EGL-20-D4`): nothing was written.
    NoMatchingBrace,
}

/// `install_compat_include` (`EGL-14-D1`/`EGL-20`/`EGL-26`).
///
/// Returns [`InstallOutcome::Patched`] when the distro profile changed;
/// an insertion failure is [`InstallOutcome::NoMatchingBrace`] after
/// dropping only a backup this run made (`EGL-20-D4`).
///
/// # Errors
/// File I/O failures are returned; a structural refusal is an outcome.
pub fn install_compat_include(profile: &Path, fragment: &str) -> io::Result<InstallOutcome> {
    if !profile.is_file() {
        return Ok(InstallOutcome::AlreadyPresent);
    }
    let backup = dot_backup(profile);
    migrate_legacy_backup(profile);
    let text = std::fs::read_to_string(profile)?;
    if text.contains(PATCH_BEGIN) {
        return Ok(InstallOutcome::AlreadyPresent);
    }
    if mentions_local_include(&text, fragment) {
        return Ok(InstallOutcome::AlreadyPresent);
    }
    let backup_pre = backup.exists();
    std::fs::copy(profile, &backup)?;
    let Some(patched) = insert_compat_include(&text, fragment) else {
        // EGL-20-D4: drop ONLY the backup this run made.
        if !backup_pre {
            let _ = std::fs::remove_file(&backup);
        }
        return Ok(InstallOutcome::NoMatchingBrace);
    };
    std::fs::write(profile, patched)?;
    Ok(InstallOutcome::Patched)
}

/// Insert the marked three-line patch immediately before the `}` that
/// closes the `/usr/bin/pasta` profile, tracking brace depth so a
/// `^hat { ... }` subprofile is never mistaken for the close
/// (`EGL-26-D1`). `None` when no matching brace exists.
#[must_use]
pub fn insert_compat_include(text: &str, fragment: &str) -> Option<String> {
    let mut header = false;
    let mut open = false;
    let mut depth: i64 = 0;
    let mut done = false;
    let mut out = String::new();
    for line in records(text) {
        if line.contains("/usr/bin/pasta") {
            header = true;
        }
        if header && !open && line.contains('{') {
            open = true;
        }
        if open && !done {
            let opens = line.bytes().filter(|b| *b == b'{').count() as i64;
            let closes = line.bytes().filter(|b| *b == b'}').count() as i64;
            depth += opens - closes;
            if depth <= 0 {
                out.push_str(PATCH_BEGIN);
                out.push('\n');
                out.push_str("  #include <local/");
                out.push_str(fragment);
                out.push_str(">\n");
                out.push_str(PATCH_END);
                out.push('\n');
                done = true;
            }
        }
        out.push_str(line);
        out.push('\n');
    }
    done.then_some(out)
}

/// `strip_compat_include` (`EGL-20-D3`): the precise inverse, refusing
/// a strip that would destroy the profile (`Ok(false)` after the exact
/// diagnostic).
///
/// # Errors
/// File I/O failures are returned.
pub fn strip_compat_include(profile: &Path, stderr: &mut dyn Write) -> io::Result<bool> {
    if !profile.is_file() {
        return Ok(false);
    }
    let text = std::fs::read_to_string(profile)?;
    if !text.contains(PATCH_BEGIN) {
        return Ok(false);
    }
    let mut in_block = false;
    let mut stripped = String::new();
    for line in records(&text) {
        if in_block {
            if line.starts_with(PATCH_END) {
                in_block = false;
            }
            continue;
        }
        if line.starts_with(PATCH_BEGIN) {
            in_block = true;
            continue;
        }
        stripped.push_str(line);
        stripped.push('\n');
    }
    if !stripped.contains("/usr/bin/pasta") || !stripped.contains('{') {
        writeln!(
            stderr,
            "egresslock-setup: --apparmor-remove: refusing to strip the compatibility patch from {}",
            profile.display()
        )?;
        writeln!(
            stderr,
            "  the stripped result would not be a valid pasta profile (no /usr/bin/pasta / opening brace);"
        )?;
        writeln!(stderr, "  edit the file by hand.")?;
        return Ok(false);
    }
    std::fs::write(profile, stripped)?;
    let _ = std::fs::remove_file(dot_backup(profile));
    let _ = std::fs::remove_file(legacy_backup(profile));
    Ok(true)
}

fn has_non_space(text: &str) -> bool {
    text.bytes().any(|b| !is_space(b))
}

/// Append `data` to `path` (`>>`).
fn append(path: &Path, data: &str) -> io::Result<()> {
    use std::io::Write as _;
    let mut file = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)?;
    file.write_all(data.as_bytes())
}

fn parser_reload(host: &AppArmorHost, profile: &Path, no_cache: bool) -> Option<bool> {
    let parser = host.parser.as_ref()?;
    let mut command = Command::new(parser);
    command.arg("-r");
    if no_cache {
        command.arg("-T");
        command.arg("--");
    }
    command.arg(profile);
    Some(command.status().is_ok_and(|status| status.success()))
}

/// `pasta_rule_loaded` (`EGL-14-D2`/`EGL-20-D1`/`EGL-56`).
///
/// The frozen `apparmor_parser -p "$prof" 2>/dev/null | grep -Eq ...`
/// runs under `set -o pipefail`, so a non-zero parser exit fails the
/// check even when partial output matched (`R-EGL-692-5` F12).
fn pasta_rule_loaded(host: &AppArmorHost, profile: &Path) -> bool {
    let Some(parser) = host.parser.as_ref() else {
        return false;
    };
    let Ok(out) = Command::new(parser).arg("-p").arg(profile).output() else {
        return false;
    };
    if !out.status.success() {
        return false;
    }
    let text = String::from_utf8_lossy(&out.stdout);
    contains_signal_rule(&text)
}

fn podman_noop_note(probe: &Probe, stdout: &mut dyn Write) -> io::Result<()> {
    if probe.podman == PodmanState::Unlabeled {
        writeln!(
            stdout,
            "AppArmor: the egresslock rule is in place but has no effect on this host."
        )?;
    }
    Ok(())
}

/// `setup_apparmor` (`add`, `egresslock-setup:1302-1415`).
///
/// # Errors
/// Only the output sinks.
pub fn setup_apparmor(
    env: &SetupEnv,
    host: &AppArmorHost,
    share_dir: &Path,
    warnings: &mut Warnings,
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
) -> io::Result<ExitCode> {
    let aa_d = env.apparmor_d(warnings, stderr)?;
    let probe = probe(env, host, warnings, stderr)?;
    match probe.pasta {
        PastaState::KnownNotEnforced => {
            writeln!(stdout, "AppArmor: pasta not enforced; skipping")?;
            return Ok(ExitCode::Ok);
        }
        PastaState::Unknown => {
            writeln!(
                stderr,
                "egresslock-setup: --apparmor-add: cannot determine whether pasta is AppArmor-enforced"
            )?;
            writeln!(
                stderr,
                "  ({} unreadable by this user — root-only on this kernel);",
                probe.profiles_path.display()
            )?;
            writeln!(stderr, "  refusing to skip — run as root, then re-run.")?;
            return Ok(ExitCode::FailClosed);
        }
        PastaState::NotEnabled => {
            if probe.kernel == KernelState::Absent {
                writeln!(stdout, "AppArmor: not installed; skipping")?;
            } else {
                writeln!(stdout, "AppArmor: not enabled; skipping")?;
            }
            return Ok(ExitCode::Ok);
        }
        PastaState::Enforced => {}
    }

    let snippet = share_dir.join("apparmor").join("usr.bin.pasta.local");
    if !snippet.is_file() {
        writeln!(
            stderr,
            "egresslock-setup: --apparmor-add: no pasta snippet at {}",
            snippet.display()
        )?;
        writeln!(
            stderr,
            "  the resolved share tree is incomplete; run from a complete kit tree"
        )?;
        writeln!(
            stderr,
            "  (checkout, tarball extraction, .deb, or a full install-kit prefix deploy)"
        )?;
        return Ok(ExitCode::FailClosed);
    }
    let resolved = resolve_pasta_profile(&aa_d, stderr)?;
    let Some(profile) = resolved.profile.clone() else {
        return Ok(ExitCode::FailClosed);
    };
    migrate_legacy_backup(&profile);
    let mut installed_patch = false;
    if !resolved.had_include {
        // The frozen caller sets `installed_patch=1` whenever
        // `install_compat_include` returns success — including its
        // already-present no-op arms — so the reload and loaded-rule
        // verification still run there (`R-EGL-692-5` F11).
        match install_compat_include(&profile, FRAGMENT)? {
            InstallOutcome::NoMatchingBrace => return Ok(ExitCode::FailClosed),
            InstallOutcome::Patched | InstallOutcome::AlreadyPresent => installed_patch = true,
        }
    }
    let local = resolved
        .local
        .clone()
        .unwrap_or_else(|| aa_d.join("local").join(FRAGMENT));
    let already = std::fs::read_to_string(&local)
        .ok()
        .is_some_and(|text| contains_signal_rule(&text));
    if already && !installed_patch {
        writeln!(
            stdout,
            "AppArmor: pasta local profile already allows podman SIGTERM ({})",
            local.display()
        )?;
        podman_noop_note(&probe, stdout)?;
        return Ok(ExitCode::Ok);
    }
    if !already {
        writeln!(
            stdout,
            "AppArmor: updating pasta local profile ({}) to allow podman SIGTERM",
            local.display()
        )?;
        if let Some(parent) = local.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let existing = std::fs::read_to_string(&local).unwrap_or_default();
        if has_non_space(&existing) {
            append(&local, "\n")?;
        }
        let snippet_text = std::fs::read_to_string(&snippet)?;
        let mut block = String::new();
        block.push_str(BLOCK_BEGIN);
        block.push('\n');
        block.push_str(LEGACY_START);
        block.push('\n');
        block.push_str(&snippet_text);
        block.push_str(BLOCK_END);
        block.push('\n');
        append(&local, &block)?;
    }
    if host.parser.is_none() {
        writeln!(
            stderr,
            "egresslock-setup: --apparmor-add: apparmor_parser not found; rule written but NOT reloaded"
        )?;
        return Ok(ExitCode::FailClosed);
    }
    if parser_reload(host, &profile, false) != Some(true) {
        writeln!(
            stderr,
            "egresslock-setup: --apparmor-add: apparmor_parser failed for {}; rule written but NOT reloaded",
            profile.display()
        )?;
        return Ok(ExitCode::FailClosed);
    }
    if !pasta_rule_loaded(host, &profile) {
        writeln!(
            stderr,
            "egresslock-setup: --apparmor-add: reloaded but the signal rule is NOT present in the loaded profile ({})",
            profile.display()
        )?;
        writeln!(
            stderr,
            "  the profile may not reference its local fragment; the netns probe is the final check"
        )?;
        return Ok(ExitCode::FailClosed);
    }
    writeln!(
        stdout,
        "AppArmor: pasta profile reloaded ({}). Confirm with: sudo egresslock-setup apparmor check",
        profile.display()
    )?;
    podman_noop_note(&probe, stdout)?;
    Ok(ExitCode::Ok)
}

/// The outcome of [`strip_block`] (`R-EGL-692-5` F14).
enum StripResult {
    /// No marker line at column 0. The frozen `awk` exits non-zero on
    /// `!changed` and the caller silently skips the target — it must
    /// not be confused with a remaining unmarked rule.
    Unchanged,
    /// The marked block was stripped but another unmarked signal rule
    /// remains: ambiguous ownership, leave the file untouched.
    UnmarkedRuleRemains,
    /// The stripped content, safe to write.
    Stripped(String),
}

/// Strip the marker-scoped block (and the legacy shape, and a single
/// separator blank line) from one local include file.
fn strip_block(text: &str) -> StripResult {
    let mut in_block = false;
    let mut in_legacy = false;
    let mut changed = false;
    let mut out: Vec<String> = Vec::new();
    for line in records(text) {
        if line.starts_with(BLOCK_BEGIN) {
            in_block = true;
            changed = true;
            continue;
        }
        if in_block && line.starts_with(BLOCK_END) {
            in_block = false;
            continue;
        }
        if in_block {
            continue;
        }
        if line.starts_with(LEGACY_START) {
            in_legacy = true;
            changed = true;
            continue;
        }
        if in_legacy && signal_rule_matches(line) {
            in_legacy = false;
            continue;
        }
        if in_legacy {
            continue;
        }
        out.push(line.to_owned());
    }
    if !changed {
        return StripResult::Unchanged;
    }
    // Drop a single blank line immediately before a marker line.
    let mut deduped: Vec<&str> = Vec::new();
    for (index, line) in out.iter().enumerate() {
        if line.is_empty()
            && index + 1 < out.len()
            && (out[index + 1].starts_with(BLOCK_BEGIN) || out[index + 1].starts_with(LEGACY_START))
        {
            continue;
        }
        deduped.push(line);
    }
    let mut joined = String::new();
    for line in deduped {
        joined.push_str(line);
        joined.push('\n');
    }
    if contains_signal_rule(&joined) {
        return StripResult::UnmarkedRuleRemains;
    }
    StripResult::Stripped(joined)
}

/// `unapply_apparmor` (`remove`, `egresslock-setup:1427-1546`).
///
/// # Errors
/// Only the output sinks.
pub fn unapply_apparmor(
    env: &SetupEnv,
    host: &AppArmorHost,
    warnings: &mut Warnings,
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
) -> io::Result<ExitCode> {
    let aa_d = env.apparmor_d(warnings, stderr)?;
    let resolved = resolve_pasta_profile(&aa_d, &mut io::sink())?;
    let mut targets: Vec<PathBuf> = Vec::new();
    if let Some(local) = resolved.local.as_ref().filter(|p| p.is_file()) {
        targets.push(local.clone());
    }
    let generic = aa_d.join("local").join(FRAGMENT);
    if generic.is_file() && Some(&generic) != resolved.local.as_ref() {
        targets.push(generic);
    }
    let patch_present = resolved.profile.as_ref().is_some_and(|profile| {
        profile.is_file()
            && std::fs::read_to_string(profile).is_ok_and(|text| text.contains(PATCH_BEGIN))
    });
    if targets.is_empty() && !patch_present {
        writeln!(
            stdout,
            "AppArmor: no pasta local include under {} (already gone)",
            aa_d.display()
        )?;
        return Ok(ExitCode::Ok);
    }
    let mut changed_any = false;
    let mut refused = false;
    for target in &targets {
        let text = std::fs::read_to_string(target).unwrap_or_default();
        let marked = text.contains(BLOCK_BEGIN) || text.contains(LEGACY_START);
        if !marked {
            if contains_signal_rule(&text) {
                writeln!(
                    stderr,
                    "egresslock-setup: --apparmor-remove: found an unmarked 'signal (receive) ... peer=podman'"
                )?;
                writeln!(
                    stderr,
                    "  rule in {} with no egresslock block marker; not guessing —",
                    target.display()
                )?;
                writeln!(
                    stderr,
                    "  edit the file by hand (keep any rule you wrote yourself), then re-run."
                )?;
                refused = true;
            }
            continue;
        }
        let stripped = match strip_block(&text) {
            // The frozen `awk` exits non-zero on `!changed` and the
            // caller silently skips the target (`egresslock-setup:1470`).
            StripResult::Unchanged => continue,
            StripResult::UnmarkedRuleRemains => {
                writeln!(
                    stderr,
                    "egresslock-setup: --apparmor-remove: {} still has an unmarked 'signal (receive) peer=podman'",
                    target.display()
                )?;
                writeln!(
                    stderr,
                    "  rule after stripping the egresslock block; leaving the file untouched —"
                )?;
                writeln!(stderr, "  edit it by hand if that rule is not yours.")?;
                refused = true;
                continue;
            }
            StripResult::Stripped(stripped) => stripped,
        };
        if has_non_space(&stripped) {
            std::fs::write(target, stripped)?;
        } else {
            std::fs::write(target, "")?;
        }
        changed_any = true;
        writeln!(
            stdout,
            "AppArmor: removed the egresslock pasta amendment from {}",
            target.display()
        )?;
    }
    let mut profile_changed = false;
    if let Some(profile) = resolved.profile.as_ref().filter(|p| p.is_file()) {
        if !strip_compat_include(profile, stderr)? {
            // `strip_compat_include` also returns false when there is
            // no patch to strip; only the refusal printed an error.
            if std::fs::read_to_string(profile).is_ok_and(|t| t.contains(PATCH_BEGIN)) {
                refused = true;
            }
        } else {
            profile_changed = true;
        }
    }
    if refused {
        return Ok(ExitCode::FailClosed);
    }
    if !changed_any && !profile_changed {
        writeln!(
            stdout,
            "AppArmor: no egresslock pasta amendment under {} (already gone)",
            aa_d.display()
        )?;
        return Ok(ExitCode::Ok);
    }
    let profile = resolved.profile.clone();
    if host.parser.is_some() && profile.as_ref().is_some_and(|p| p.is_file()) {
        let profile = profile.expect("checked above");
        if parser_reload(host, &profile, true) != Some(true) {
            writeln!(
                stderr,
                "egresslock-setup: --apparmor-remove: apparmor_parser failed for {}; rule stripped but NOT reloaded",
                profile.display()
            )?;
            return Ok(ExitCode::FailClosed);
        }
        if pasta_rule_loaded(host, &profile) {
            writeln!(
                stderr,
                "egresslock-setup: --apparmor-remove: the signal rule is STILL present in the profile after remove ({})",
                profile.display()
            )?;
            writeln!(
                stderr,
                "  the amendment may not have been stripped; leaving the files as-is — inspect by hand."
            )?;
            return Ok(ExitCode::FailClosed);
        }
        writeln!(
            stdout,
            "AppArmor: pasta profile reloaded ({})",
            profile.display()
        )?;
    } else {
        writeln!(
            stderr,
            "AppArmor: apparmor_parser or pasta profile missing; file updated but NOT reloaded"
        )?;
    }
    Ok(ExitCode::Ok)
}

/// `doctor_apparmor` (`check`, `egresslock-setup:1557-1753`).
///
/// # Errors
/// Only the output sinks.
pub fn doctor_apparmor(
    env: &SetupEnv,
    host: &AppArmorHost,
    warnings: &mut Warnings,
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
) -> io::Result<ExitCode> {
    let aa_d = env.apparmor_d(warnings, stderr)?;
    let probe = probe(env, host, warnings, stderr)?;
    let mut rc = ExitCode::Ok;
    match probe.pasta {
        PastaState::Enforced => {
            writeln!(stdout, "AppArmor: enabled")?;
            writeln!(stdout, "pasta enforcement: enforced")?;
        }
        PastaState::KnownNotEnforced => {
            writeln!(stdout, "AppArmor: enabled")?;
            writeln!(stdout, "pasta enforcement: NOT enforced")?;
        }
        PastaState::Unknown => {
            writeln!(stdout, "AppArmor: enabled")?;
            writeln!(stdout, "pasta enforcement: unknown")?;
            rc = ExitCode::FailClosed;
        }
        PastaState::NotEnabled => match probe.kernel {
            KernelState::Absent => {
                writeln!(
                    stdout,
                    "AppArmor: not installed (no AppArmor in this kernel)"
                )?;
                writeln!(stdout, "pasta enforcement: n/a")?;
            }
            KernelState::Disabled => {
                writeln!(stdout, "AppArmor: installed, but not enabled")?;
                writeln!(stdout, "pasta enforcement: n/a")?;
            }
            _ => {
                writeln!(stdout, "AppArmor: not enabled")?;
                writeln!(stdout, "pasta enforcement: n/a")?;
                rc = ExitCode::FailClosed;
            }
        },
    }
    let verdict = if probe.pasta == PastaState::Enforced && probe.podman == PodmanState::Labeled {
        "required on this host".to_owned()
    } else if probe.pasta == PastaState::KnownNotEnforced {
        "not required on this host (pasta not enforced)".to_owned()
    } else if probe.pasta == PastaState::NotEnabled {
        match probe.kernel {
            KernelState::Absent => {
                "not required on this host (no AppArmor on this host)".to_owned()
            }
            KernelState::Disabled => "not required on this host (AppArmor not enabled)".to_owned(),
            _ => "condition unknown (verify: podman unshare --rootless-netns true as the account)"
                .to_owned(),
        }
    } else if probe.podman == PodmanState::Unlabeled {
        "not required on this host (podman unlabeled)".to_owned()
    } else {
        "condition unknown (verify: podman unshare --rootless-netns true as the account)".to_owned()
    };
    match probe.podman {
        PodmanState::Labeled => writeln!(stdout, "podman label: labeled")?,
        PodmanState::Unlabeled => match probe.kernel {
            KernelState::Absent => {
                writeln!(stdout, "podman label: unlabeled (no AppArmor on this host)")?
            }
            KernelState::Disabled => {
                writeln!(stdout, "podman label: unlabeled (AppArmor not enabled)")?
            }
            _ => writeln!(stdout, "podman label: unlabeled")?,
        },
        PodmanState::Unknown => writeln!(stdout, "podman label: unknown")?,
    }
    writeln!(stdout, "pasta amendment: {verdict}")?;

    let mut ext_state = "MISSING";
    let mut rule_state = "absent";
    let resolved = resolve_pasta_profile(&aa_d, &mut io::sink())?;
    if let Some(profile) = resolved.profile.as_ref() {
        writeln!(stdout, "pasta profile: found ({})", profile.display())?;
        let text = std::fs::read_to_string(profile).unwrap_or_default();
        if text.contains(PATCH_BEGIN) {
            ext_state = "present";
            writeln!(stdout, "pasta local extension: present (egresslock)")?;
        } else if resolved.had_include {
            ext_state = "present";
            writeln!(stdout, "pasta local extension: present (stock)")?;
        } else {
            writeln!(stdout, "pasta local extension: MISSING")?;
            if !verdict.starts_with("not required on this host") {
                rc = ExitCode::FailClosed;
            }
        }
        let local = resolved
            .local
            .clone()
            .unwrap_or_else(|| aa_d.join("local").join(FRAGMENT));
        let local_text = std::fs::read_to_string(&local).unwrap_or_default();
        if contains_signal_rule(&local_text) {
            rule_state = "present";
            if local_text.contains(BLOCK_BEGIN) || local_text.contains(LEGACY_START) {
                writeln!(
                    stdout,
                    "egresslock rule in local file: present (egresslock)"
                )?;
            } else {
                writeln!(stdout, "egresslock rule in local file: present (stock)")?;
            }
        } else {
            writeln!(stdout, "egresslock rule in local file: absent")?;
            if !(rc == ExitCode::Ok && verdict.starts_with("not required on this host")) {
                rc = ExitCode::FailClosed;
            }
        }
    } else {
        writeln!(
            stdout,
            "pasta profile: missing file (tried {}, {})",
            aa_d.join("usr.bin.pasta").display(),
            aa_d.join("pasta").display()
        )?;
        let healthy_missing = probe.pasta == PastaState::KnownNotEnforced
            || (probe.pasta == PastaState::NotEnabled && probe.kernel != KernelState::Unknown);
        if !healthy_missing {
            rc = ExitCode::FailClosed;
        }
    }
    if probe.pasta == PastaState::Unknown
        || probe.podman == PodmanState::Unknown
        || verdict.starts_with("condition unknown")
    {
        writeln!(
            stdout,
            "Summary: CHECK UNKNOWN (run as root if apparmor policy not visible to current user)"
        )?;
        rc = ExitCode::FailClosed;
    } else if verdict == "required on this host" {
        if ext_state == "present" && rule_state == "present" {
            writeln!(stdout, "Summary: CHECK OK (AppArmor patch applied)")?;
            rc = ExitCode::Ok;
        } else if ext_state == "MISSING" && rule_state == "absent" {
            writeln!(stdout, "Summary: CHECK FAILED (AppArmor patch needed)")?;
            rc = ExitCode::FailClosed;
        } else {
            writeln!(stdout, "Summary: CHECK FAILED (AppArmor patch incomplete)")?;
            rc = ExitCode::FailClosed;
        }
    } else if rc == ExitCode::Ok {
        writeln!(stdout, "Summary: CHECK OK (AppArmor patch not needed)")?;
        rc = ExitCode::Ok;
    } else {
        writeln!(stdout, "Summary: CHECK FAILED (AppArmor patch incomplete)")?;
        rc = ExitCode::FailClosed;
    }
    Ok(rc)
}

/// The account-setup AppArmor hint/preamble (`egresslock-setup:1767-1796`).
///
/// The EGL-301 hint block goes to stderr; the EGL-39/D39-2 "no extra
/// AppArmor rule is needed" note is an informational operator line on
/// stdout, exactly as the frozen `echo` (no `>&2`) writes it.
///
/// # Errors
/// Only the output sinks.
pub fn account_preamble(
    env: &SetupEnv,
    host: &AppArmorHost,
    warnings: &mut Warnings,
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
) -> io::Result<()> {
    let probe = probe(env, host, warnings, stderr)?;
    if probe.pasta == PastaState::Enforced && probe.podman != PodmanState::Unlabeled {
        writeln!(
            stderr,
            "egresslock-setup: hint: the podman network helper (pasta) is confined by AppArmor."
        )?;
        writeln!(
            stderr,
            "  if 'podman unshare --rootless-netns true' fails as the account with"
        )?;
        writeln!(
            stderr,
            "  'kill network process: permission denied', run: sudo egresslock-setup apparmor add"
        )?;
    } else if probe.podman == PodmanState::Unlabeled && probe.pasta != PastaState::Unknown {
        writeln!(
            stdout,
            "AppArmor: this host's podman is not confined by AppArmor, so no extra AppArmor rule is needed — no action needed."
        )?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::preflight::MapEnv;
    use std::sync::atomic::{AtomicU64, Ordering};

    static SEQ: AtomicU64 = AtomicU64::new(0);

    fn scratch(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "egl-setup-aa-{tag}-{}-{}",
            std::process::id(),
            SEQ.fetch_add(1, Ordering::SeqCst)
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn signal_matcher_accepts_every_documented_spelling() {
        for line in [
            "signal receive peer=podman,",
            "signal (receive) peer=podman,",
            "  signal (receive) set=term peer=podman,",
            "signal receive set=(term) peer=podman,",
            "signal receive set=term peer=podman,",
        ] {
            assert!(signal_rule_matches(line), "{line}");
        }
        for line in [
            "signal receive peer=other,",
            "signal send peer=podman,",
            "signal receive set=kill peer=podman,",
            "# signal receive peer=podman,",
        ] {
            if line.starts_with('#') {
                // `grep -E` is unanchored: a comment line still matches
                // (the frozen rule is a text matcher, not a parser).
                assert!(signal_rule_matches(line));
            } else {
                assert!(!signal_rule_matches(line), "{line}");
            }
        }
    }

    #[test]
    fn insert_patch_lands_before_the_outer_close_after_hats() {
        let profile =
            "/usr/bin/pasta {\n  #include <abstractions/base>\n  ^foo {\n    /x r,\n  }\n}\n";
        let patched = insert_compat_include(profile, FRAGMENT).unwrap();
        let lines: Vec<&str> = patched.lines().collect();
        assert_eq!(lines.len(), 9);
        assert_eq!(lines[4], "  }", "the hat close comes first");
        assert_eq!(lines[5], PATCH_BEGIN);
        assert_eq!(lines[6], "  #include <local/usr.bin.pasta>");
        assert_eq!(lines[7], PATCH_END);
        assert_eq!(lines[8], "}", "the outer close comes last");
    }

    #[test]
    fn insert_patch_refuses_a_profile_without_a_brace() {
        assert!(insert_compat_include("/usr/bin/pasta\n", FRAGMENT).is_none());
        assert!(insert_compat_include("profile x {\n}\n", FRAGMENT).is_none());
    }

    #[test]
    fn strip_block_removes_marker_and_separator_but_keeps_operator_lines() {
        let text = "/etc/foo r,\n\n# begin egresslock-setup --apparmor\n# added by egresslock-setup --apparmor\nsignal (receive) set=term peer=podman,\n# end egresslock-setup --apparmor\n# operator line\n";
        let StripResult::Stripped(stripped) = strip_block(text) else {
            panic!("expected a stripped file");
        };
        // The separator blank line stays: the frozen second awk reads
        // the already-stripped file, where no marker line remains.
        assert_eq!(stripped, "/etc/foo r,\n\n# operator line\n");
    }

    #[test]
    fn strip_block_refuses_when_an_unmarked_rule_remains() {
        let text = "# begin egresslock-setup --apparmor\nsignal receive peer=podman,\n# end egresslock-setup --apparmor\nsignal receive peer=podman,\n";
        assert!(matches!(
            strip_block(text),
            StripResult::UnmarkedRuleRemains
        ));
    }

    #[test]
    fn strip_block_reports_unchanged_for_a_mid_line_marker() {
        // The frozen `grep` marker probe is a substring match, but the
        // `awk` block start is `index($0, begin) == 1`: a mid-line
        // marker is not a block, so remove is a silent no-op
        // (`R-EGL-692-5` F14).
        let text = "# operator note: # begin egresslock-setup --apparmor\n/etc/foo r,\n";
        assert!(matches!(strip_block(text), StripResult::Unchanged));
    }

    #[test]
    fn strip_compat_include_is_the_inverse_and_validates() {
        let dir = scratch("strip");
        let profile = dir.join("usr.bin.pasta");
        let text = "/usr/bin/pasta {\n  ^foo {\n  }\n}\n";
        std::fs::write(&profile, insert_compat_include(text, FRAGMENT).unwrap()).unwrap();
        assert!(strip_compat_include(&profile, &mut io::sink()).unwrap());
        assert_eq!(std::fs::read_to_string(&profile).unwrap(), text);
        // Already gone: no-op.
        assert!(!strip_compat_include(&profile, &mut io::sink()).unwrap());
        // A destructive strip refuses and leaves the file alone.
        std::fs::write(&profile, format!("{PATCH_BEGIN}\n/PATCH_END\n")).unwrap();
        let mut err: Vec<u8> = Vec::new();
        assert!(!strip_compat_include(&profile, &mut err).unwrap());
        assert!(String::from_utf8(err)
            .unwrap()
            .contains("refusing to strip"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn install_patch_is_idempotent_and_migrates_the_legacy_backup() {
        let dir = scratch("install");
        let profile = dir.join("usr.bin.pasta");
        std::fs::write(&profile, "/usr/bin/pasta {\n}\n").unwrap();
        std::fs::write(format!("{}.egresslock-bak", profile.display()), "old").unwrap();
        assert_eq!(
            install_compat_include(&profile, FRAGMENT).unwrap(),
            InstallOutcome::Patched
        );
        assert_eq!(
            install_compat_include(&profile, FRAGMENT).unwrap(),
            InstallOutcome::AlreadyPresent
        );
        assert!(dir.join(".usr.bin.pasta.egresslock-bak").is_file());
        assert!(!PathBuf::from(format!("{}.egresslock-bak", profile.display())).exists());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn install_patch_distinguishes_already_present_from_no_brace() {
        let dir = scratch("install-outcome");
        let profile = dir.join("usr.bin.pasta");
        // The whitespace-tolerant guard matches a trailing comment on
        // the include: no rewrite, but the caller must keep going and
        // verify the reload (`R-EGL-692-5` F11).
        std::fs::write(
            &profile,
            "/usr/bin/pasta {\n  #include <local/usr.bin.pasta> # distro comment\n}\n",
        )
        .unwrap();
        let before = std::fs::read_to_string(&profile).unwrap();
        assert_eq!(
            install_compat_include(&profile, FRAGMENT).unwrap(),
            InstallOutcome::AlreadyPresent
        );
        assert_eq!(std::fs::read_to_string(&profile).unwrap(), before);
        // A pre-marked profile with a trailing comment is the same arm.
        std::fs::write(
            &profile,
            format!("/usr/bin/pasta {{\n  {PATCH_BEGIN} # distro comment\n}}\n"),
        )
        .unwrap();
        assert_eq!(
            install_compat_include(&profile, FRAGMENT).unwrap(),
            InstallOutcome::AlreadyPresent
        );
        // A header with no closing brace is the structural refusal.
        std::fs::write(&profile, "/usr/bin/pasta\n").unwrap();
        assert_eq!(
            install_compat_include(&profile, FRAGMENT).unwrap(),
            InstallOutcome::NoMatchingBrace
        );
        assert_eq!(
            std::fs::read_to_string(&profile).unwrap(),
            "/usr/bin/pasta\n"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn native_include_requires_the_hash_to_touch_include() {
        // AppArmor: `#include` is a directive, `# include` is a
        // comment. The end-anchored frozen sed agrees (`R-EGL-692-5`
        // F10).
        assert_eq!(
            native_local_include("  # include <local/usr.bin.pasta>\n"),
            None
        );
        assert_eq!(
            native_local_include("  #include <local/usr.bin.pasta>\n").as_deref(),
            Some(FRAGMENT)
        );
        assert_eq!(
            native_local_include("include <local/pasta>\n").as_deref(),
            Some("pasta")
        );
        // A trailing comment makes it not a bare include directive.
        assert_eq!(
            native_local_include("#include <local/usr.bin.pasta> # distro comment\n"),
            None
        );
    }

    #[test]
    fn pasta_rule_loaded_requires_a_successful_parser() {
        let dir = scratch("parser-rc");
        let profile = dir.join("usr.bin.pasta");
        std::fs::write(&profile, "/usr/bin/pasta {\n}\n").unwrap();
        let script = |name: &str, rc: u8| -> PathBuf {
            let path = dir.join(name);
            std::fs::write(
                &path,
                format!(
                    "#!/bin/sh\nprintf 'signal (receive) set=term peer=podman,\\n'\nexit {rc}\n"
                ),
            )
            .unwrap();
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
            path
        };
        let host = |parser: PathBuf| AppArmorHost {
            aa_status: None,
            parser: Some(parser),
        };
        // Partial output with a non-zero parser exit must fail closed
        // (`R-EGL-692-5` F12).
        assert!(!pasta_rule_loaded(&host(script("bad-parser", 1)), &profile));
        assert!(pasta_rule_loaded(&host(script("good-parser", 0)), &profile));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn account_preamble_routes_the_not_required_note_to_stdout() {
        let dir = scratch("preamble");
        let profiles = dir.join("profiles");
        let with_listing = |listing: &str| {
            std::fs::write(&profiles, listing).unwrap();
            SetupEnv::resolve(
                &MapEnv::new(1000)
                    .set("EGRESSLOCK_KIT_ALLOW_NON_ROOT", "1")
                    .set("EGRESSLOCK_APPARMOR_PROFILES", profiles.to_str().unwrap()),
                &mut io::sink(),
            )
            .unwrap()
            .unwrap()
        };
        // Pasta enforced, podman has no profile line -> known unlabeled:
        // the frozen EGL-39/D39-2 note is an stdout `echo` (F2).
        let env = with_listing("pasta (enforce)\n");
        let mut out: Vec<u8> = Vec::new();
        let mut err: Vec<u8> = Vec::new();
        account_preamble(
            &env,
            &AppArmorHost::default(),
            &mut Warnings::default(),
            &mut out,
            &mut err,
        )
        .unwrap();
        assert_eq!(
            String::from_utf8(out).unwrap(),
            "AppArmor: this host's podman is not confined by AppArmor, so no extra AppArmor rule is needed — no action needed.\n"
        );
        assert!(err.is_empty(), "stderr: {}", String::from_utf8_lossy(&err));

        // Pasta enforced with a labeled podman: the EGL-301 hint block
        // stays on stderr and stdout no longer carries the note.
        let env = with_listing("pasta (enforce)\npodman (unconfined)\n");
        let mut out: Vec<u8> = Vec::new();
        let mut err: Vec<u8> = Vec::new();
        account_preamble(
            &env,
            &AppArmorHost::default(),
            &mut Warnings::default(),
            &mut out,
            &mut err,
        )
        .unwrap();
        assert!(out.is_empty(), "stdout: {}", String::from_utf8_lossy(&out));
        assert_eq!(
            String::from_utf8(err).unwrap(),
            "egresslock-setup: hint: the podman network helper (pasta) is confined by AppArmor.\n\
             \x20 if 'podman unshare --rootless-netns true' fails as the account with\n\
             \x20 'kill network process: permission denied', run: sudo egresslock-setup apparmor add\n"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }
}
