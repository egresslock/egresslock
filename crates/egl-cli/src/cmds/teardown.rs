//! The conf-less teardown verb handlers (Chunk 1.6b, EGL-685 D3):
//! `teardown PROFILE | all [--yes] | --orphans`
//! (`egresslock:10977-11596`, EGL-518 / EGL-519).
//!
//! Teardown loads NO config: object names derive from the profile
//! token (or the confdir's `*.conf` basenames for `all`), so a
//! missing/malformed/unreadable conf never blocks recovery — but
//! ownership is still honored: the D8 oracle reads only whether a
//! profile conf PATH exists ([`symlink_metadata`]-aware, so a
//! broken symlink still owns), a directory ending `.conf` never
//! does (F1), and a conf that is merely unreadable owns with a
//! named keep.
//!
//! Every listing is bounded at 5 s (`EGL-519-D9`): a wedged
//! podman/nft call is a named blind listing — `incomplete teardown`
//! rc 1 — never a hang, and NEVER treated as absence
//! (`EGL-536`: a blind read must not strip live protection). An
//! unresolvable `nft` binary is the same kind of blind listing
//! (`EGL-698-D1`): the frozen `td_nft` resolution `die` is swallowed
//! by its `$( … 2>/dev/null )` call sites, so the container/network
//! sweep still runs and the firewall steps are named, never skipped
//! as absent. The frozen engine bounded its listings with
//! `timeout(1)`; the port enforces the same bound with the runtime's
//! own timeout seam, so no `timeout(1)` binary is required (an
//! EGL-680 D1 delta).
//!
//! Output split (byte-verified against the frozen engine): the
//! object-action lines (`removed …` / `kept …` / `not present …`),
//! the `note:` lines the sweeps print, `incomplete …`, and
//! `no kit leftovers` are STDOUT (Bash `echo` default); the
//! `teardown all` names line, the usage/refusal/preflight lines,
//! and the invalid-basename skip notes are STDERR (`>&2` explicit).

use std::ffi::OsStr;
use std::fs;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::time::Duration;

use egl_model::compiler::{NFT_TABLE, NFT_V6DENY_CHAIN};
use egl_model::diag::ExitCode;
use egl_model::nft::{nft_table_chain_names, nft_table_set_names};
use egl_runtime::backend::RuntimeBackend;
use egl_runtime::bins::NetnsTool;
use egl_sys::lock::validate_profile_state_dir;
use egl_sys::process::{pin_record_path, profile_state_dir, revoke_pending_path};

use super::common::resolve_tool;
use crate::argv::TeardownTarget;
use crate::stdio::StdinSource;

/// The teardown listing bound (`EGL-519-D9`: 5 s, the frozen
/// `timeout -k 1 5`).
const LISTING_BOUND: Duration = Duration::from_secs(5);

/// `cmd_teardown` (`egresslock:11272-11303`): route the three forms.
/// Teardown never probes the netns (`EGL-519-D6`) and never loads a
/// conf — the dispatch resolved only the account.
#[allow(dead_code)]
pub fn cmd_teardown<B: RuntimeBackend>(
    ctx: &mut super::RunCtx<'_, B>,
    target: &TeardownTarget,
    stdin: &mut dyn StdinSource,
) -> io::Result<ExitCode> {
    let mut guard = super::common::LegacyGuard::Relative;
    cmd_teardown_with_guard(ctx, target, stdin, &mut guard)
}

/// [`cmd_teardown`] with an explicit D4 legacy-guard context (the
/// engine threads its EGL-556 share-root chain here).
pub(crate) fn cmd_teardown_with_guard<B: RuntimeBackend>(
    ctx: &mut super::RunCtx<'_, B>,
    target: &TeardownTarget,
    stdin: &mut dyn StdinSource,
    guard: &mut super::common::LegacyGuard<'_>,
) -> io::Result<ExitCode> {
    // `td_nft`'s `nft_bin` (`:1358-1390`) is resolved inside every
    // netns call in the frozen engine, and its `die` lands in the
    // caller's `$( … 2>/dev/null )` subshell and is swallowed. Keep
    // that contract (EGL-698-D1): an unresolved binary — missing, or
    // a refused `NFT_BIN` override — is a BLIND listing, never an
    // up-front refusal, so the container/network sweep still runs
    // (EGL-519 parity). The Rust seam resolves once and carries the
    // `Option` into the nft steps.
    let nft_bin = resolve_tool(NetnsTool::Nft, ctx.env).ok();
    let nft_bin = nft_bin.as_deref();
    match target {
        TeardownTarget::Profile(profile) => cmd_teardown_named(ctx, nft_bin, profile),
        TeardownTarget::All { yes } => cmd_teardown_all(ctx, nft_bin, *yes, stdin, guard),
        TeardownTarget::Orphans => cmd_teardown_orphans(ctx, nft_bin, guard),
    }
}

/// EGL-795 D4: the fail-closed top-level legacy `*.conf` guard for
/// `teardown all` / `--orphans` (explicit `teardown <name>` bypasses
/// it as the emergency escape hatch). Returns `Some(rc)` after
/// rendering the refusal, or `None` to continue.
fn teardown_legacy_guard(
    confdir: &Path,
    guard: &mut super::common::LegacyGuard<'_>,
    stderr: &mut dyn Write,
) -> io::Result<Option<ExitCode>> {
    match guard.check(confdir) {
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

/// The one bounded `ps -a` listing (`td_ps_all`, `:1105-1107`).
fn ps_all<B: RuntimeBackend>(backend: &B) -> Result<Vec<String>, ()> {
    backend.ps_names(true, Some(LISTING_BOUND)).map_err(|_| ())
}

/// The one bounded `network ls` listing (`td_network_names`).
fn network_names<B: RuntimeBackend>(backend: &B) -> Result<Vec<String>, ()> {
    backend.network_ls(Some(LISTING_BOUND)).map_err(|_| ())
}

/// `teardown_confdir_preflight` (`:11011-11024`, EGL-519-F4): a
/// present but unlistable confdir refuses before any listing or
/// action — the per-name ownership probe could otherwise read
/// through search permission and keep objects silently while the
/// glob saw zero confs. An absent confdir is the legitimate
/// zero-conf case.
///
/// EGL-784: only `ErrorKind::NotFound` proves the confdir is absent
/// (an unsearchable parent's `EACCES` is not absence), and
/// searchability (`+x`) is proved by stating `confdir/.` — on Linux
/// `read_dir` succeeds on a readable-but-non-searchable `0400`
/// directory.
///
/// `Err` carries the two exact stderr lines; the caller owns the rc
/// (`all` refuses rc 2, `--orphans` rc 1 — the frozen forms differ).
fn teardown_confdir_preflight(confdir: &Path) -> Result<(), Vec<String>> {
    let refusal = || {
        vec![
            format!(
                "Error: cannot list the config directory '{}'; cannot tell which profiles still \
                 own kit objects, so nothing was removed.",
                confdir.display()
            ),
            "Fix the directory permissions and re-run: egresslock teardown all --yes".to_owned(),
        ]
    };
    // `[[ -e ]]`: only a genuinely absent path is the legitimate
    // zero-conf case; any other metadata error cannot prove absence.
    match fs::symlink_metadata(confdir) {
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(_) => return Err(refusal()),
        Ok(_) => {}
    }
    // `[[ -d && -r && -x ]]`: read_dir proves readable; stating
    // `confdir/.` traverses into the directory and requires `+x`.
    let listable = fs::metadata(confdir).is_ok_and(|meta| meta.is_dir())
        && fs::read_dir(confdir).is_ok()
        && fs::metadata(confdir.join(".")).is_ok();
    if !listable {
        return Err(refusal());
    }
    // EGL-795 D5: if `profiles/` exists it must be a readable,
    // searchable directory (`profiles/.`), else fail closed.
    let profiles = super::common::profiles_dir(confdir);
    match fs::symlink_metadata(&profiles) {
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(_) => Err(refusal()),
        Ok(_) => {
            let ok = fs::metadata(&profiles).is_ok_and(|meta| meta.is_dir())
                && fs::read_dir(&profiles).is_ok()
                && fs::metadata(profiles.join(".")).is_ok();
            if ok {
                Ok(())
            } else {
                Err(refusal())
            }
        }
    }
}

/// The D8/D5 ownership oracle (`teardown_conf_owner`): any present
/// entry at `profiles/<profile>` owns the profile's kit objects —
/// including a broken symlink, non-directory, unreadable dir, or a
/// dir missing `profile.conf`. Only `NotFound` on `profiles` or
/// `profiles/<profile>` proves absence; any other metadata error
/// yields [`Owner::Unknown`] (keep object + shared table, fail
/// closed). A profile named `all` owns with its own note shape;
/// readability of `profile.conf` only decides silent vs named.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Owner {
    /// No profile directory entry: the caller may sweep the objects.
    None,
    /// Owned, kept silently (`profile.conf` is a readable file).
    Silent,
    /// Owned by the reserved name `all` (`profiles/all`).
    All,
    /// Owned, but `profile.conf` is missing/not a readable file.
    Unreadable,
    /// Ownership cannot be verified (permission/I/O/loop error): the
    /// object and the shared table are kept, and the run fails closed.
    Unknown,
}

fn teardown_conf_owner(confdir: &Path, profile: &str) -> Owner {
    let profiles = super::common::profiles_dir(confdir);
    match fs::symlink_metadata(&profiles) {
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Owner::None,
        Err(_) => return Owner::Unknown,
        Ok(_) => {}
    }
    if !fs::metadata(&profiles).is_ok_and(|meta| meta.is_dir()) {
        return Owner::Unknown;
    }
    let entry = super::common::profile_dir(confdir, profile);
    // Only `NotFound` proves the profile entry is absent.
    match fs::symlink_metadata(&entry) {
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Owner::None,
        Err(_) => return Owner::Unknown,
        Ok(_) => {}
    }
    if profile == "all" {
        return Owner::All;
    }
    // Any present entry owns; classify what kind of entry it is
    // without following a broken symlink into an error class.
    match fs::metadata(&entry) {
        Ok(meta) if meta.is_dir() => {}
        Ok(_) => return Owner::Unreadable,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Owner::Unreadable,
        Err(_) => return Owner::Unknown,
    }
    let conf = super::common::profile_conf_path(confdir, profile);
    match fs::symlink_metadata(&conf) {
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Owner::Unreadable,
        Err(_) => return Owner::Unknown,
        Ok(_) => {}
    }
    let readable_file =
        fs::metadata(&conf).is_ok_and(|meta| meta.is_file()) && fs::File::open(&conf).is_ok();
    if readable_file {
        Owner::Silent
    } else {
        Owner::Unreadable
    }
}

/// The `teardown all` / `--orphans` profile enumeration (D5): every
/// non-dotfile entry in `confdir/profiles/` (of any kind — a damaged
/// entry still owns) in LC_ALL=C basename order. A genuinely absent
/// profiles directory (`NotFound`) is the zero-profile case; any
/// other listing error is returned instead of collapsing to empty.
fn teardown_profile_entries(confdir: &Path) -> io::Result<Vec<PathBuf>> {
    let profiles = super::common::profiles_dir(confdir);
    let entries = match fs::read_dir(&profiles) {
        Ok(entries) => entries,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(err) => return Err(err),
    };
    let mut paths = Vec::new();
    for entry in entries {
        let entry = entry?;
        let name = entry.file_name();
        if name.as_encoded_bytes().starts_with(b".") {
            continue;
        }
        paths.push(entry.path());
    }
    paths.sort_by(|a, b| a.file_name().cmp(&b.file_name()));
    Ok(paths)
}

/// The once-per-run keep notes of the orphan sweep's ownership
/// oracle (`all_note` / `unreadable_note`, dynamic-scope flags in
/// the frozen engine), plus the EGL-784 `unknown` flag that keeps
/// the shared table and fails the sweep closed.
#[derive(Default)]
struct SweepNotes {
    all_note: bool,
    unreadable_note: bool,
    unknown_note: bool,
    unknown: bool,
}

/// `teardown_sweep_kept` (`:11064-11092`, EGL-519-D8): one
/// owned-object line plus the once-per-run note. `true` = owned
/// (kept, printed or silently); `false` = no conf path, the caller
/// may sweep it. The lines are STDOUT (plain `echo`).
fn teardown_sweep_kept(
    kind: &str,
    name: &str,
    confdir: &Path,
    profile: &str,
    notes: &mut SweepNotes,
    stdout: &mut dyn Write,
) -> io::Result<bool> {
    let conf_display = super::common::profile_dir(confdir, profile)
        .display()
        .to_string();
    match teardown_conf_owner(confdir, profile) {
        Owner::None => Ok(false),
        Owner::Silent => Ok(true),
        Owner::All => {
            writeln!(
                stdout,
                "kept {kind} {name} (profile directory '{conf_display}' exists)"
            )?;
            if !notes.all_note {
                writeln!(
                    stdout,
                    "note: 'all' is a reserved profile name, so kit objects named 'all' cannot \
                     be torn down by name; rename '{conf_display}' and its profile, then \
                     re-run: egresslock teardown --orphans"
                )?;
                notes.all_note = true;
            }
            Ok(true)
        }
        Owner::Unreadable => {
            writeln!(
                stdout,
                "kept {kind} {name} (profile directory '{conf_display}' exists but its \
                 profile.conf is missing or not readable)"
            )?;
            if !notes.unreadable_note {
                writeln!(
                    stdout,
                    "note: fix the profile directory '{conf_display}' (or remove it), then \
                     re-run: egresslock teardown --orphans"
                )?;
                notes.unreadable_note = true;
            }
            Ok(true)
        }
        Owner::Unknown => {
            writeln!(
                stdout,
                "kept {kind} {name} (cannot verify ownership of profile directory \
                 '{conf_display}')"
            )?;
            if !notes.unknown_note {
                writeln!(
                    stdout,
                    "note: cannot verify ownership of profile directory '{conf_display}'; fix \
                     the permissions on '{}' / '{conf_display}' and re-run: egresslock teardown \
                     --orphans",
                    confdir.display()
                )?;
                notes.unknown_note = true;
            }
            notes.unknown = true;
            Ok(true)
        }
    }
}

/// The table oracle (`teardown_nft_chains`, `:11577-11596`,
/// EGL-518-D4): `list tables` is the presence/readability read (the
/// exact whole declaration line); only a present table is read in
/// full. A failed read is BLIND, never absence (`EGL-536`).
enum TableRead {
    /// The table exists and its chains/sets were walked.
    Present {
        chains: Vec<String>,
        sets: Vec<String>,
    },
    /// A successful `list tables` without the exact line.
    Absent,
    /// A failed read — never a deletion basis.
    Blind,
}

fn teardown_nft_chains<B: RuntimeBackend>(backend: &B, nft_bin: Option<&Path>) -> TableRead {
    // The frozen `td_nft` wraps `nft_bin` in a command substitution;
    // a resolution `die` is swallowed by the caller's `2>/dev/null`
    // (`:11584`), so no binary means a blind listing, never absence
    // (EGL-698-D1).
    let Some(nft_bin) = nft_bin else {
        return TableRead::Blind;
    };
    let argv = [
        nft_bin.as_os_str(),
        OsStr::new("list"),
        OsStr::new("tables"),
    ];
    let Ok(tables) = backend.unshare_netns(&argv, Some(LISTING_BOUND)) else {
        return TableRead::Blind;
    };
    if !tables.is_success() {
        return TableRead::Blind;
    }
    // EGL-438-D5's exact whole declaration line — a whole-line match,
    // no trailing-whitespace tolerance (the Bash `read` compares the
    // full line).
    let expected = format!("table inet {NFT_TABLE}");
    let present = String::from_utf8_lossy(&tables.stdout)
        .lines()
        .any(|line| line == expected);
    if !present {
        return TableRead::Absent;
    }
    let argv = [
        nft_bin.as_os_str(),
        OsStr::new("list"),
        OsStr::new("table"),
        OsStr::new("inet"),
        OsStr::new(NFT_TABLE),
    ];
    let Ok(listing) = backend.unshare_netns(&argv, Some(LISTING_BOUND)) else {
        return TableRead::Blind;
    };
    if !listing.is_success() {
        return TableRead::Blind;
    }
    let listing = String::from_utf8_lossy(&listing.stdout).into_owned();
    TableRead::Present {
        chains: nft_table_chain_names(&listing),
        sets: nft_table_set_names(&listing),
    }
}

/// `cmd_teardown_named` (`egresslock:11382-11406`, EGL-519-D4/D9):
/// derive object names from the token, load no config; a
/// well-formed unknown name is an idempotent rc-0 no-op.
fn cmd_teardown_named<B: RuntimeBackend>(
    ctx: &mut super::RunCtx<'_, B>,
    nft_bin: Option<&Path>,
    target: &str,
) -> io::Result<ExitCode> {
    let (ps_blind, listed) = list_containers(ctx.backend, ctx.stdout)?;
    let (net_blind, nets) = list_networks(ctx.backend, ctx.stdout)?;
    let sweep =
        teardown_profile_objects(ctx, nft_bin, target, &listed, &nets, net_blind, ps_blind)?;
    if sweep.not_present && !sweep.removed {
        writeln!(ctx.stdout, "nothing left for profile '{target}'")?;
    }
    if ps_blind || net_blind || sweep.blind {
        writeln!(
            ctx.stdout,
            "incomplete teardown: could not list every kit container, network, or firewall \
             table; some objects may remain (see the notes above)"
        )?;
        return Ok(ExitCode::FailClosed);
    }
    Ok(ExitCode::Ok)
}

/// `cmd_teardown_all` (`egresslock:11305-11377`, EGL-519-D1/D2/D3):
/// select every `<profile>.conf` by FILE NAME (never content),
/// print the names, gate a multi-profile run behind `--yes` or a
/// TTY confirmation, then sweep each profile. rc 2 for the preflight
/// / `all.conf` / zero-conf refusals; rc 1 for the gate refusal
/// and an incomplete sweep.
fn cmd_teardown_all<B: RuntimeBackend>(
    ctx: &mut super::RunCtx<'_, B>,
    nft_bin: Option<&Path>,
    yes: bool,
    stdin: &mut dyn StdinSource,
    guard: &mut super::common::LegacyGuard<'_>,
) -> io::Result<ExitCode> {
    let confdir = ctx.confdir;
    // EGL-795 D4/D5: legacy guard and confdir preflight FIRST; if
    // either fails, nothing is removed.
    if let Some(code) = teardown_legacy_guard(confdir, guard, ctx.stderr)? {
        return Ok(code);
    }
    // EGL-519-F4: rc 2 on the `all` form.
    if let Err(lines) = teardown_confdir_preflight(confdir) {
        for line in &lines {
            writeln!(ctx.stderr, "{line}")?;
        }
        return Ok(ExitCode::Usage);
    }
    // A reserved `profiles/all` cannot be selected by name.
    let all_profile = super::common::profile_dir(confdir, "all");
    if fs::symlink_metadata(&all_profile).is_ok() {
        writeln!(
            ctx.stderr,
            "Error: refusing 'teardown all': '{}' exists, and 'all' is a reserved profile \
             name, so no profile can be selected from it.",
            all_profile.display()
        )?;
        writeln!(
            ctx.stderr,
            "Rename the profile directory (or remove it), then remove the objects it left \
             behind: egresslock teardown --orphans"
        )?;
        return Ok(ExitCode::Usage);
    }
    let profile_paths = match teardown_profile_entries(confdir) {
        Ok(paths) => paths,
        Err(_) => {
            // EGL-784: a non-NotFound listing error cannot prove
            // there are zero profiles — fail closed, nothing removed.
            writeln!(
                ctx.stderr,
                "Error: cannot list the config directory '{}'; cannot tell which profiles still \
                 own kit objects, so nothing was removed.",
                confdir.display()
            )?;
            writeln!(
                ctx.stderr,
                "Fix the directory permissions and re-run: egresslock teardown all --yes"
            )?;
            return Ok(ExitCode::FailClosed);
        }
    };
    let mut names: Vec<String> = Vec::new();
    for path in profile_paths {
        let base = path
            .file_name()
            .and_then(|name| name.to_str())
            .unwrap_or_default();
        if !base.is_empty()
            && base.starts_with(|c: char| c.is_ascii_lowercase() || c.is_ascii_digit())
            && base
                .chars()
                .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
        {
            names.push(base.to_owned());
        } else {
            writeln!(
                ctx.stderr,
                "note: skipping '{}': its directory name is not a valid profile name, so \
                 teardown cannot derive object names from it; rename it to a valid profile \
                 name to include it",
                path.display()
            )?;
        }
    }
    if names.is_empty() {
        writeln!(
            ctx.stderr,
            "Error: teardown all found no profiles in '{}'; nothing was torn down.",
            super::common::profiles_dir(confdir).display()
        )?;
        writeln!(
            ctx.stderr,
            "To remove kit objects whose profile is already gone, run: egresslock teardown \
             --orphans"
        )?;
        return Ok(ExitCode::Usage);
    }
    let n = names.len();
    let joined = names.join(", ");
    if n == 1 {
        writeln!(ctx.stderr, "teardown all: 1 profile: {joined}")?;
    } else {
        writeln!(ctx.stderr, "teardown all: {n} profiles: {joined}")?;
    }
    if n > 1 && !yes {
        if stdin.is_terminal() {
            write!(
                ctx.stderr,
                "teardown all will tear down every profile listed above; continue? [y/N] "
            )?;
            let answer = stdin.read_line();
            if !matches!(answer.as_deref(), Some("y") | Some("Y")) {
                return teardown_all_refused(n, ctx.stderr);
            }
        } else {
            return teardown_all_refused(n, ctx.stderr);
        }
    }
    let (ps_blind, listed) = list_containers(ctx.backend, ctx.stdout)?;
    let (net_blind, nets) = list_networks(ctx.backend, ctx.stdout)?;
    let mut incomplete = false;
    for profile in &names {
        let sweep =
            teardown_profile_objects(ctx, nft_bin, profile, &listed, &nets, net_blind, ps_blind)?;
        if sweep.blind {
            incomplete = true;
        }
        if sweep.not_present && !sweep.removed {
            writeln!(ctx.stdout, "nothing left for profile '{profile}'")?;
        }
    }
    if ps_blind || net_blind || incomplete {
        writeln!(
            ctx.stdout,
            "incomplete teardown: could not list every kit container, network, or firewall \
             table; some objects may remain (see the notes above)"
        )?;
        return Ok(ExitCode::FailClosed);
    }
    Ok(ExitCode::Ok)
}

/// `cmd_teardown_orphans` (`egresslock:11082-11268`, EGL-519-D5/D8):
/// remove kit objects no remaining `PROFILE.conf` owns, then the
/// shared table only when no config, kit network, kit container, or
/// profile chain remains (and the listings succeeded). Frozen
/// order: containers → networks → chains → table → summary.
fn cmd_teardown_orphans<B: RuntimeBackend>(
    ctx: &mut super::RunCtx<'_, B>,
    nft_bin: Option<&Path>,
    guard: &mut super::common::LegacyGuard<'_>,
) -> io::Result<ExitCode> {
    let confdir = ctx.confdir;
    let backend = ctx.backend;
    let stderr = &mut *ctx.stderr;
    let stdout = &mut *ctx.stdout;
    // EGL-795 D4/D5: legacy guard and confdir preflight FIRST; if
    // either fails, nothing is removed.
    if let Some(code) = teardown_legacy_guard(confdir, guard, &mut *stderr)? {
        return Ok(code);
    }
    // EGL-519-F4: rc 1 on the `--orphans` form.
    if let Err(mut lines) = teardown_confdir_preflight(confdir) {
        // The frozen `--orphans` form's fix line names `--orphans`
        // (`teardown_confdir_preflight` emits the `all` spelling).
        lines[1] =
            "Fix the directory permissions and re-run: egresslock teardown --orphans".to_owned();
        for line in &lines {
            writeln!(stderr, "{line}")?;
        }
        return Ok(ExitCode::FailClosed);
    }
    let mut found = false;
    let mut listings_ok = true;
    let mut table_present = false;
    let mut net_blind = false;
    let mut nft_blind = false;
    let mut notes = SweepNotes::default();
    let mut kept_network_names: Vec<String> = Vec::new();
    let mut kept_chains: Vec<String> = Vec::new();
    let mut foreign_chains: Vec<String> = Vec::new();
    let mut rm_failed_names: Vec<String> = Vec::new();

    // 1. Containers (`:11093-11112`).
    match ps_all(backend) {
        Ok(names) => {
            for name in &names {
                let profile = profile_of_container(name);
                let Some(profile) = profile else { continue };
                found = true;
                if teardown_sweep_kept("container", name, confdir, &profile, &mut notes, stdout)? {
                    continue;
                }
                if backend.rm_force(name).is_ok() {
                    writeln!(stdout, "removed container {name}")?;
                } else {
                    writeln!(stdout, "note: could not remove container {name}")?;
                    rm_failed_names.push(name.clone());
                }
            }
        }
        Err(()) => {
            writeln!(
                stdout,
                "note: could not list Podman containers; kit-named containers were NOT swept \
                 (remove them manually: podman ps -a, then podman rm -f NAME)"
            )?;
            listings_ok = false;
        }
    }

    // 2. Networks (`:11113-11133`).
    match network_names(backend) {
        Ok(names) => {
            for name in &names {
                let Some(profile) = name.strip_prefix("egresslock-") else {
                    continue;
                };
                if profile.is_empty()
                    || !profile
                        .chars()
                        .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
                {
                    continue;
                }
                found = true;
                if teardown_sweep_kept("network", name, confdir, profile, &mut notes, stdout)? {
                    continue;
                }
                if backend.network_rm(name).is_ok() {
                    writeln!(stdout, "removed network {name}")?;
                } else {
                    writeln!(stdout, "kept network {name} (in use)")?;
                    kept_network_names.push(name.clone());
                }
            }
        }
        Err(()) => {
            writeln!(
                stdout,
                "note: could not list Podman networks; kit-named networks were NOT swept \
                 (remove them manually: podman network rm NAME)"
            )?;
            listings_ok = false;
            net_blind = true;
        }
    }

    // 3. Profile chains + drop-record sets (`:11134-11215`).
    match teardown_nft_chains(backend, nft_bin) {
        TableRead::Blind => {
            writeln!(
                stdout,
                "note: could not list nft tables in the rootless netns; the kit firewall table \
                 was NOT swept (check it: podman unshare --rootless-netns nft list tables; \
                 remove the kit table if listed: podman unshare --rootless-netns nft delete \
                 table inet {NFT_TABLE})"
            )?;
            listings_ok = false;
            nft_blind = true;
        }
        TableRead::Absent => {}
        TableRead::Present { chains, sets } => {
            table_present = true;
            found = true;
            for chain in &chains {
                if chain == NFT_V6DENY_CHAIN {
                    continue;
                }
                let Some(base) = kit_chain_profile(chain) else {
                    foreign_chains.push(chain.clone());
                    continue;
                };
                let profile = base.replace('_', "-");
                if teardown_sweep_kept(
                    &format!("nft chain inet {NFT_TABLE}"),
                    chain,
                    confdir,
                    &profile,
                    &mut notes,
                    stdout,
                )? {
                    continue;
                }
                let network = format!("egresslock-{profile}");
                if kept_network_names.iter().any(|n| n == &network) {
                    writeln!(
                        stdout,
                        "kept nft chain inet {NFT_TABLE} {chain} (network {network} is still \
                         in use; remove the workload and re-run: egresslock teardown --orphans)"
                    )?;
                    kept_chains.push(chain.clone());
                    continue;
                }
                if net_blind {
                    // EGL-518-D5: a blind network listing may hide a
                    // workload attached to this chain's network.
                    kept_chains.push(chain.clone());
                    continue;
                }
                if nft_flush_chain(backend, nft_bin, chain)
                    && nft_delete_chain(backend, nft_bin, chain)
                {
                    writeln!(stdout, "removed nft chain inet {NFT_TABLE} {chain}")?;
                } else {
                    writeln!(
                        stdout,
                        "note: could not remove nft chain inet {NFT_TABLE} {chain}; remove it \
                         manually: podman unshare --rootless-netns nft flush chain inet \
                         {NFT_TABLE} {chain} && podman unshare --rootless-netns nft delete \
                         chain inet {NFT_TABLE} {chain}"
                    )?;
                    kept_chains.push(chain.clone());
                }
            }
            // EGL-376-D-TEARDOWN: sets are table objects and survive
            // chain deletion — sweep them AFTER the chains, from the
            // set-name walk.
            for setname in &sets {
                let Some(base) = kit_set_profile(setname) else {
                    continue;
                };
                let profile = base.replace('_', "-");
                if teardown_sweep_kept(
                    &format!("nft set inet {NFT_TABLE}"),
                    setname,
                    confdir,
                    &profile,
                    &mut notes,
                    stdout,
                )? {
                    continue;
                }
                if net_blind {
                    continue;
                }
                let chain = format!("p_{}", profile.replace('-', "_"));
                if kept_chains.iter().any(|c| c == &chain) {
                    continue;
                }
                if nft_delete_set(backend, nft_bin, setname) {
                    writeln!(stdout, "removed nft set inet {NFT_TABLE} {setname}")?;
                } else {
                    writeln!(
                        stdout,
                        "note: could not remove nft set inet {NFT_TABLE} {setname}; it expires \
                         on its own — remove it manually: podman unshare --rootless-netns nft \
                         delete set inet {NFT_TABLE} {setname}"
                    )?;
                }
            }
        }
    }

    // 4. The shared table (`:11216-11255`).
    let conf_paths = match teardown_profile_entries(confdir) {
        Ok(paths) => Some(paths),
        Err(_) => {
            // EGL-784 D3: a non-NotFound listing error cannot prove
            // there are zero profiles — keep the table, fail closed.
            listings_ok = false;
            None
        }
    };
    if notes.unknown {
        listings_ok = false;
    }
    if nft_blind {
        writeln!(
            stdout,
            "kept nft table inet {NFT_TABLE} (could not list nft tables; re-run when the \
             listing succeeds: egresslock teardown --orphans)"
        )?;
    } else if net_blind {
        if table_present {
            writeln!(
                stdout,
                "kept nft table inet {NFT_TABLE} (could not list networks; re-run when the \
                 listing succeeds: egresslock teardown --orphans)"
            )?;
        }
    } else if table_present {
        let cause = kept_table_cause(&kept_network_names, &kept_chains, &foreign_chains);
        if conf_paths.is_none() {
            writeln!(
                stdout,
                "kept nft table inet {NFT_TABLE} (could not list the config directory '{}'; \
                 fix the permissions and re-run: egresslock teardown --orphans)",
                confdir.display()
            )?;
        } else if notes.unknown {
            writeln!(
                stdout,
                "kept nft table inet {NFT_TABLE} (cannot verify ownership of configs in '{}'; \
                 fix the permissions on '{}' and re-run: egresslock teardown --orphans)",
                confdir.display(),
                confdir.display()
            )?;
        } else if let Some(cause) = cause {
            writeln!(stdout, "kept nft table inet {NFT_TABLE} ({cause})")?;
        } else if !conf_paths.as_deref().unwrap_or_default().is_empty() {
            // Expected: a remaining profile config keeps the table,
            // silently.
        } else if !rm_failed_names.is_empty() {
            // EGL-631-D1/D2: a removal that failed may have left the
            // workload attached, so the table stays; name every
            // failed container and the manual removal (a re-run alone
            // cannot clear a container `rm` could not remove).
            let joined = rm_failed_names.join(", ");
            let cmd = rm_failed_names.join(" ");
            if rm_failed_names.len() == 1 {
                writeln!(
                    stdout,
                    "kept nft table inet {NFT_TABLE} (container {joined} could not be removed; \
                     remove it and re-run: podman rm -f {cmd}, then egresslock teardown --orphans)"
                )?;
            } else {
                writeln!(
                    stdout,
                    "kept nft table inet {NFT_TABLE} (containers {joined} could not be removed; \
                     remove them and re-run: podman rm -f {cmd}, then egresslock teardown \
                     --orphans)"
                )?;
            }
        } else if nft_delete_table(backend, nft_bin) {
            writeln!(stdout, "removed nft table inet {NFT_TABLE}")?;
        } else {
            writeln!(
                stdout,
                "note: could not delete nft table inet {NFT_TABLE}; remove it manually: \
                 podman unshare --rootless-netns nft delete table inet {NFT_TABLE}"
            )?;
        }
    }

    // 5. Summary (`:11256-11268`).
    if !listings_ok {
        writeln!(
            stdout,
            "incomplete sweep: could not list every kit container, network, or firewall \
             table, or could not verify ownership of every profile config; some objects may \
             remain (see the notes above)"
        )?;
        return Ok(ExitCode::FailClosed);
    }
    if !found {
        writeln!(stdout, "no kit leftovers")?;
    }
    Ok(ExitCode::Ok)
}

/// The kept-table cause line (`:11230-11255`): the first named
/// reason a complete, readable sweep still keeps the shared table —
/// a kept network, a remaining (or failed) kit chain, or a foreign
/// chain. The failed-container cause is NOT here: the frozen engine
/// checks the remaining-config case first (EGL-631 sits after it).
fn kept_table_cause(
    kept_networks: &[String],
    kept_chains: &[String],
    foreign_chains: &[String],
) -> Option<String> {
    if !kept_networks.is_empty() {
        let joined = kept_networks.join(", ");
        if kept_networks.len() == 1 {
            return Some(format!(
                "network {joined} is still in use; remove the workload and re-run: egresslock \
                 teardown --orphans"
            ));
        }
        return Some(format!(
            "networks {joined} are still in use; remove the workloads and re-run: egresslock \
             teardown --orphans"
        ));
    }
    if let Some(chain) = kept_chains.first() {
        return Some(format!(
            "chain {chain} remains; remove it and re-run: egresslock teardown --orphans"
        ));
    }
    if let Some(chain) = foreign_chains.first() {
        return Some(format!(
            "chain {chain} is not kit-owned; inspect and remove it, then re-run: egresslock \
             teardown --orphans"
        ));
    }
    None
}

/// `teardown_profile_objects` (`:11421-11575`, ARC-69-D1 +
/// EGL-518-D2/D3/D5 + EGL-376): the per-profile sweep — gateway →
/// anchor → network (or kept-in-use) → chain (before the set,
/// EGL-376) → shared table (only when nothing but `p_v6deny`
/// remains and a FRESH network read shows zero kit networks).
struct ProfileSweep {
    /// `TD_REMOVED`: at least one object was removed.
    removed: bool,
    /// `TD_NOTPRESENT`: every object this design could observe was
    /// already gone (a keep, blind read, or failure clears it, so
    /// `nothing left` never claims state it does not own is clean).
    not_present: bool,
    /// `TD_BLIND`: a listing this profile needed was blind — the
    /// caller prints `incomplete teardown`.
    blind: bool,
    /// The profile's runtime objects were torn down cleanly enough to
    /// prune its per-profile state (`pins` / empty dir; EGL-793 D5).
    state_cleanup: bool,
    /// A gateway/anchor container removal failed — runtime teardown
    /// was not clean, so per-profile state cleanup is deferred
    /// (EGL-793 F8).
    container_failed: bool,
}

fn teardown_profile_objects<B: RuntimeBackend>(
    ctx: &mut super::RunCtx<'_, B>,
    nft_bin: Option<&Path>,
    profile: &str,
    listed: &[String],
    nets: &[String],
    net_blind: bool,
    ps_blind: bool,
) -> io::Result<ProfileSweep> {
    let mut sweep = ProfileSweep {
        removed: false,
        not_present: true,
        blind: false,
        state_cleanup: false,
        container_failed: false,
    };
    let listings = ProfileListings {
        listed,
        nets,
        net_blind,
        ps_blind,
    };
    teardown_profile_objects_inner(ctx, nft_bin, profile, &listings, &mut sweep)?;
    if sweep.container_failed {
        sweep.state_cleanup = false;
    }
    if sweep.state_cleanup && !sweep.blind && !ps_blind && !net_blind {
        cleanup_profile_state(ctx, profile)?;
    }
    Ok(sweep)
}

/// EGL-793 D5: prune the per-profile state after a clean teardown.
/// Remove `pins` (never follow a symlink; `remove_file` unlinks the
/// link itself), keep any `revoke-pending` record visible, and
/// remove the profile directory only when it is empty (`remove_dir`
/// fails harmlessly on a surviving record).
fn cleanup_profile_state<B: RuntimeBackend>(
    ctx: &mut super::RunCtx<'_, B>,
    profile: &str,
) -> io::Result<()> {
    let account = ctx.account;
    let stdout = &mut *ctx.stdout;
    // EGL-793 F9: never follow a symlinked state component into
    // another profile's tree or an external directory. Validation
    // creates nothing; a refusal skips cleanup and preserves state.
    if let Err(err) = validate_profile_state_dir(account, profile) {
        writeln!(
            stdout,
            "note: skipped profile state cleanup for profile '{profile}': {err}"
        )?;
        return Ok(());
    }
    let pin_path = pin_record_path(&account.home, profile);
    match fs::remove_file(&pin_path) {
        Ok(()) => {}
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => writeln!(
            stdout,
            "note: could not remove the pin record {} for profile '{profile}': {e}",
            pin_path.display()
        )?,
    }
    let pending_path = revoke_pending_path(&account.home, profile);
    match fs::symlink_metadata(&pending_path) {
        Ok(_) => writeln!(
            stdout,
            "note: kept the pending-revocation record {} for profile '{profile}' (finish the \
             revocation with: egresslock ensure {profile})",
            pending_path.display()
        )?,
        Err(e)
            if matches!(
                e.kind(),
                io::ErrorKind::NotFound | io::ErrorKind::NotADirectory
            ) => {}
        Err(e) => writeln!(
            stdout,
            "note: could not inspect the pending-revocation record {} for profile '{profile}': \
             {e}",
            pending_path.display()
        )?,
    }
    let state_dir = profile_state_dir(&account.home, profile);
    match fs::remove_dir(&state_dir) {
        Ok(()) => {}
        Err(e)
            if matches!(
                e.kind(),
                io::ErrorKind::NotFound
                    | io::ErrorKind::NotADirectory
                    | io::ErrorKind::DirectoryNotEmpty
            ) => {}
        Err(e) => writeln!(
            stdout,
            "note: could not remove the profile state directory {}: {e}",
            state_dir.display()
        )?,
    }
    Ok(())
}

/// The caller's container/network listings and their blind flags
/// (EGL-518-D9/D2/D5), bundled so the per-profile sweep keeps a
/// readable argument list.
struct ProfileListings<'a> {
    listed: &'a [String],
    nets: &'a [String],
    net_blind: bool,
    ps_blind: bool,
}

fn teardown_profile_objects_inner<B: RuntimeBackend>(
    ctx: &mut super::RunCtx<'_, B>,
    nft_bin: Option<&Path>,
    profile: &str,
    listings: &ProfileListings<'_>,
    sweep: &mut ProfileSweep,
) -> io::Result<()> {
    let backend = ctx.backend;
    let stdout = &mut *ctx.stdout;
    let gwname = format!("egresslock-gateway-{profile}");
    let aname = format!("egresslock-anchor-{profile}");
    let netname = format!("egresslock-{profile}");
    let chain = format!("p_{}", profile.replace('-', "_"));
    let setname = format!("d_{}", profile.replace('-', "_"));

    // EGL-519-D9: no per-object container claim on a blind listing.
    if listings.ps_blind {
        sweep.not_present = false;
    } else {
        // Gateway, then anchor: existence (membership in the
        // caller's listing) first, then rm; rm's rc decides.
        if listings.listed.iter().any(|n| n == &gwname) {
            if backend.rm_force(&gwname).is_ok() {
                writeln!(stdout, "removed gateway {gwname}")?;
                sweep.removed = true;
                sweep.not_present = false;
            } else {
                writeln!(stdout, "note: could not remove gateway {gwname}")?;
                sweep.not_present = false;
                sweep.container_failed = true;
            }
        } else {
            writeln!(stdout, "not present gateway {gwname}")?;
        }
        if listings.listed.iter().any(|n| n == &aname) {
            if backend.rm_force(&aname).is_ok() {
                writeln!(stdout, "removed anchor {aname}")?;
                sweep.removed = true;
                sweep.not_present = false;
            } else {
                writeln!(stdout, "note: could not remove anchor {aname}")?;
                sweep.not_present = false;
                sweep.container_failed = true;
            }
        } else {
            writeln!(stdout, "not present anchor {aname}")?;
        }
    }

    // EGL-518-D5: a blind network listing suppresses the network
    // line and every chain/table action — the table may still
    // police a workload on a network this listing could not see.
    if listings.net_blind {
        sweep.not_present = false;
        return Ok(());
    }
    let mut kept_net = false;
    if listings.nets.iter().any(|n| n == &netname) {
        if backend.network_rm(&netname).is_ok() {
            writeln!(stdout, "removed {netname}")?;
            sweep.removed = true;
            sweep.not_present = false;
        } else {
            writeln!(stdout, "kept {netname} (in use)")?;
            kept_net = true;
            sweep.not_present = false;
        }
    } else {
        writeln!(stdout, "not present {netname}")?;
    }

    // EGL-519-F5: a loadable profile literally named `v6deny`
    // derives the SHARED chain (the argv gate blocks the named
    // form; `teardown all` can still reach it through a conf
    // basename).
    if chain == NFT_V6DENY_CHAIN {
        writeln!(
            stdout,
            "note: profile '{profile}' collides with the shared IPv6-deny chain; the shared \
             chain and table were left in place (rename the profile)"
        )?;
        sweep.not_present = false;
        return Ok(());
    }

    // EGL-518-D2/D4: the chain read runs only after a readable
    // network listing; a failed `list tables` or `list table` is
    // blind, never absence (EGL-536).
    let chains = match teardown_nft_chains(backend, nft_bin) {
        TableRead::Blind => {
            writeln!(
                stdout,
                "note: could not read nft table inet {NFT_TABLE}; no firewall change was made \
                 (check it: podman unshare --rootless-netns nft list table inet {NFT_TABLE})"
            )?;
            sweep.not_present = false;
            sweep.blind = true;
            return Ok(());
        }
        // No kit table at all: the profile's chain cannot exist.
        // EGL-793 D5: a kept in-use network defers state cleanup
        // even when the chain/table is already absent.
        TableRead::Absent => {
            writeln!(stdout, "not present nft chain inet {NFT_TABLE} {chain}")?;
            sweep.state_cleanup = !kept_net;
            return Ok(());
        }
        TableRead::Present { chains, .. } => chains,
    };
    let present = chains.iter().any(|c| c == &chain);
    if !present {
        writeln!(stdout, "not present nft chain inet {NFT_TABLE} {chain}")?;
        // EGL-376-D-TEARDOWN: an orphan set can outlive its chain —
        // best-effort and silent, then FALL THROUGH to the table
        // step (the frozen engine does not return here).
        let _ = nft_delete_set(backend, nft_bin, &setname);
        // EGL-793 D5: a kept in-use network defers state cleanup.
        sweep.state_cleanup = !kept_net;
    } else if kept_net {
        // The attachment oracle: a kept network keeps the chain.
        writeln!(
            stdout,
            "kept nft chain inet {NFT_TABLE} {chain} (network {netname} is still in use; \
             remove the workload and re-run: egresslock teardown {profile})"
        )?;
        sweep.not_present = false;
        return Ok(());
    } else if nft_flush_chain(backend, nft_bin, &chain)
        && nft_delete_chain(backend, nft_bin, &chain)
    {
        writeln!(stdout, "removed nft chain inet {NFT_TABLE} {chain}")?;
        // EGL-376-D-TEARDOWN: chain FIRST — a referenced set is busy;
        // after the flush/delete the set is unreferenced (best-effort).
        let _ = nft_delete_set(backend, nft_bin, &setname);
        sweep.removed = true;
        sweep.not_present = false;
        sweep.state_cleanup = true;
    } else {
        // EGL-175: the flush and delete remedies share this one
        // printed line.
        writeln!(
            stdout,
            "note: could not remove nft chain inet {NFT_TABLE} {chain}; remove it manually: \
             podman unshare --rootless-netns nft flush chain inet {NFT_TABLE} {chain} && \
             podman unshare --rootless-netns nft delete chain inet {NFT_TABLE} {chain}"
        )?;
        sweep.not_present = false;
        return Ok(());
    }

    // EGL-518-D3: the table goes only when nothing but the shared
    // `p_v6deny` chain is left and a FRESH network read shows no kit
    // network. A sibling profile's chain or network keeps it
    // silently; a failed fresh read is a named keep.
    let other = chains.iter().any(|c| c != NFT_V6DENY_CHAIN && c != &chain);
    if other {
        sweep.not_present = false;
        return Ok(());
    }
    match network_names(backend) {
        Err(()) => {
            writeln!(
                stdout,
                "note: could not list Podman networks; kept nft table inet {NFT_TABLE} (a \
                 workload may still be using a kit network; re-run when the listing succeeds: \
                 egresslock teardown {profile})"
            )?;
            sweep.not_present = false;
            sweep.blind = true;
        }
        Ok(fresh) => {
            if fresh.iter().any(|n| n.starts_with("egresslock-")) {
                sweep.not_present = false;
            } else if nft_delete_table(backend, nft_bin) {
                writeln!(stdout, "removed nft table inet {NFT_TABLE}")?;
                sweep.removed = true;
                sweep.not_present = false;
            } else {
                writeln!(
                    stdout,
                    "note: could not delete nft table inet {NFT_TABLE}; remove it manually: \
                     podman unshare --rootless-netns nft delete table inet {NFT_TABLE}"
                )?;
                sweep.not_present = false;
            }
        }
    }
    Ok(())
}

/// `cmd_teardown`'s shared container listing + the one blind note
/// (`:11344-11349`): the note is STDOUT in the frozen engine
/// (`echo`, no redirect).
fn list_containers<B: RuntimeBackend>(
    backend: &B,
    stdout: &mut dyn Write,
) -> io::Result<(bool, Vec<String>)> {
    match ps_all(backend) {
        Ok(names) => Ok((false, names)),
        Err(()) => {
            writeln!(
                stdout,
                "note: could not list Podman containers; no container was removed (check \
                 them: podman ps -a)"
            )?;
            Ok((true, Vec::new()))
        }
    }
}

/// The shared network listing + the one blind note (`:11350-11355`).
fn list_networks<B: RuntimeBackend>(
    backend: &B,
    stdout: &mut dyn Write,
) -> io::Result<(bool, Vec<String>)> {
    match network_names(backend) {
        Ok(names) => Ok((false, names)),
        Err(()) => {
            writeln!(
                stdout,
                "note: could not list Podman networks; no network or firewall chain was \
                 removed (check them: podman network ls; podman unshare --rootless-netns nft \
                 list table inet {NFT_TABLE})"
            )?;
            Ok((true, Vec::new()))
        }
    }
}

/// The `teardown all` refusal (`:11337-11341`): rc 1, stderr.
fn teardown_all_refused(n: usize, stderr: &mut dyn Write) -> io::Result<ExitCode> {
    writeln!(
        stderr,
        "Error: teardown all refused: nothing was removed; {n} profiles would be torn down and \
         no confirmation was given. Re-run: egresslock teardown all --yes"
    )?;
    Ok(ExitCode::FailClosed)
}

/// `^egresslock-(gateway|anchor)-[a-z0-9-]+$` → the profile token.
/// Exactly one prefix is stripped (EGL-784 D1): a profile named
/// `egresslock-anchor-x` retains its full name from
/// `egresslock-gateway-egresslock-anchor-x`, intentionally retiring
/// the frozen Bash double-strip quirk.
fn profile_of_container(name: &str) -> Option<String> {
    let rest = name
        .strip_prefix("egresslock-gateway-")
        .or_else(|| name.strip_prefix("egresslock-anchor-"))?;
    if rest.is_empty()
        || !rest
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
    {
        return None;
    }
    Some(rest.to_owned())
}

/// `^p_[a-z0-9][a-z0-9_]*$` → the chain's profile base.
fn kit_chain_profile(chain: &str) -> Option<&str> {
    let base = chain.strip_prefix("p_")?;
    kit_object_base(base)
}

/// `^d_[a-z0-9][a-z0-9_]*$` → the set's profile base.
fn kit_set_profile(set: &str) -> Option<&str> {
    let base = set.strip_prefix("d_")?;
    kit_object_base(base)
}

fn kit_object_base(base: &str) -> Option<&str> {
    let mut chars = base.chars();
    match chars.next() {
        Some(head) if head.is_ascii_lowercase() || head.is_ascii_digit() => {}
        _ => return None,
    }
    if !chars.all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_') {
        return None;
    }
    Some(base)
}

/// One bounded `nft flush chain inet egresslock <c>` — rc 0 only.
fn nft_flush_chain<B: RuntimeBackend>(backend: &B, nft_bin: Option<&Path>, chain: &str) -> bool {
    let Some(nft_bin) = nft_bin else {
        return false;
    };
    let argv = [
        nft_bin.as_os_str(),
        OsStr::new("flush"),
        OsStr::new("chain"),
        OsStr::new("inet"),
        OsStr::new(NFT_TABLE),
        OsStr::new(chain),
    ];
    backend
        .unshare_netns(&argv, Some(LISTING_BOUND))
        .is_ok_and(|out| out.is_success())
}

/// One bounded `nft delete chain inet egresslock <c>` — rc 0 only.
fn nft_delete_chain<B: RuntimeBackend>(backend: &B, nft_bin: Option<&Path>, chain: &str) -> bool {
    let Some(nft_bin) = nft_bin else {
        return false;
    };
    let argv = [
        nft_bin.as_os_str(),
        OsStr::new("delete"),
        OsStr::new("chain"),
        OsStr::new("inet"),
        OsStr::new(NFT_TABLE),
        OsStr::new(chain),
    ];
    backend
        .unshare_netns(&argv, Some(LISTING_BOUND))
        .is_ok_and(|out| out.is_success())
}

/// One bounded `nft delete set inet egresslock <s>` — rc 0 only.
fn nft_delete_set<B: RuntimeBackend>(backend: &B, nft_bin: Option<&Path>, setname: &str) -> bool {
    let Some(nft_bin) = nft_bin else {
        return false;
    };
    let argv = [
        nft_bin.as_os_str(),
        OsStr::new("delete"),
        OsStr::new("set"),
        OsStr::new("inet"),
        OsStr::new(NFT_TABLE),
        OsStr::new(setname),
    ];
    backend
        .unshare_netns(&argv, Some(LISTING_BOUND))
        .is_ok_and(|out| out.is_success())
}

/// One bounded `nft delete table inet egresslock` — rc 0 only.
fn nft_delete_table<B: RuntimeBackend>(backend: &B, nft_bin: Option<&Path>) -> bool {
    let Some(nft_bin) = nft_bin else {
        return false;
    };
    let argv = [
        nft_bin.as_os_str(),
        OsStr::new("delete"),
        OsStr::new("table"),
        OsStr::new("inet"),
        OsStr::new(NFT_TABLE),
    ];
    backend
        .unshare_netns(&argv, Some(LISTING_BOUND))
        .is_ok_and(|out| out.is_success())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::{symlink, MetadataExt, PermissionsExt};

    fn tempdir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("egl784-td-{tag}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn chmod(path: &Path, mode: u32) {
        let mut perms = fs::metadata(path).unwrap().permissions();
        perms.set_mode(mode);
        fs::set_permissions(path, perms).unwrap();
    }

    fn make_profile(confdir: &Path, profile: &str, body: Option<&[u8]>) -> PathBuf {
        let dir = confdir.join("profiles").join(profile);
        fs::create_dir_all(&dir).unwrap();
        if let Some(body) = body {
            fs::write(dir.join("profile.conf"), body).unwrap();
        }
        dir
    }

    #[test]
    fn profile_of_container_strips_exactly_one_prefix() {
        assert_eq!(
            profile_of_container("egresslock-gateway-main").as_deref(),
            Some("main")
        );
        assert_eq!(
            profile_of_container("egresslock-anchor-main").as_deref(),
            Some("main")
        );
        assert_eq!(
            profile_of_container("egresslock-gateway-egresslock-anchor-x").as_deref(),
            Some("egresslock-anchor-x")
        );
        assert_eq!(
            profile_of_container("egresslock-anchor-egresslock-anchor-x").as_deref(),
            Some("egresslock-anchor-x")
        );
        assert_eq!(
            profile_of_container("egresslock-gateway-egresslock-gateway-x").as_deref(),
            Some("egresslock-gateway-x")
        );
        assert_eq!(profile_of_container("egresslock-gateway-"), None);
        assert_eq!(profile_of_container("egresslock-anchor-"), None);
        assert_eq!(profile_of_container("egresslock-gateway-Upper"), None);
        assert_eq!(profile_of_container("egresslock-gateway-a_b"), None);
        assert_eq!(profile_of_container("egresslock-other-main"), None);
        assert_eq!(profile_of_container("unrelated"), None);
    }

    #[test]
    fn confdir_preflight_accepts_absent_and_listable_dirs() {
        let base = tempdir("preflight-ok");
        assert!(teardown_confdir_preflight(&base.join("missing")).is_ok());
        let dir = base.join("conf");
        fs::create_dir_all(&dir).unwrap();
        assert!(teardown_confdir_preflight(&dir).is_ok());
        assert!(teardown_confdir_preflight(&dir).is_ok());
        fs::create_dir_all(dir.join("profiles")).unwrap();
        assert!(teardown_confdir_preflight(&dir).is_ok());
        let file = base.join("file");
        fs::write(&file, b"x").unwrap();
        assert!(teardown_confdir_preflight(&file).is_err());
        // profiles as a regular file fails closed.
        let bad = base.join("badprofiles");
        fs::create_dir_all(&bad).unwrap();
        fs::write(bad.join("profiles"), b"x").unwrap();
        assert!(teardown_confdir_preflight(&bad).is_err());
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn confdir_preflight_refuses_0400_confdir_and_unsearchable_profiles() {
        let base = tempdir("preflight-perm");
        if fs::metadata(&base).unwrap().uid() == 0 {
            let _ = fs::remove_dir_all(&base);
            return;
        }
        let dir = base.join("conf");
        fs::create_dir_all(&dir).unwrap();
        chmod(&dir, 0o400);
        let refused = teardown_confdir_preflight(&dir).is_err();
        chmod(&dir, 0o700);
        assert!(refused, "0400 confdir must be refused");
        let profiles = dir.join("profiles");
        fs::create_dir_all(&profiles).unwrap();
        chmod(&profiles, 0o400);
        let refused_profiles = teardown_confdir_preflight(&dir).is_err();
        chmod(&profiles, 0o700);
        assert!(refused_profiles, "0400 profiles dir must be refused");
        let parent = base.join("parent");
        fs::create_dir_all(parent.join("conf")).unwrap();
        chmod(&parent, 0o000);
        let refused_parent = teardown_confdir_preflight(&parent.join("conf")).is_err();
        chmod(&parent, 0o700);
        assert!(refused_parent, "unsearchable parent must be refused");
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn conf_owner_missing_is_none_and_present_entries_own() {
        let dir = tempdir("owner-shapes");
        assert_eq!(
            teardown_conf_owner(&dir.join("missing"), "main"),
            Owner::None
        );
        assert_eq!(teardown_conf_owner(&dir, "main"), Owner::None);
        fs::create_dir_all(dir.join("profiles")).unwrap();
        // Readable profile.conf: Owner::Silent.
        make_profile(&dir, "main", Some(b"schema = 1\n"));
        assert_eq!(teardown_conf_owner(&dir, "main"), Owner::Silent);
        // Dir missing profile.conf: still owns, Unreadable.
        make_profile(&dir, "noconf", None);
        assert_eq!(teardown_conf_owner(&dir, "noconf"), Owner::Unreadable);
        // Dangling symlink still owns with the unreadable shape.
        symlink(dir.join("gone"), dir.join("profiles/dangling")).unwrap();
        assert_eq!(teardown_conf_owner(&dir, "dangling"), Owner::Unreadable);
        // Non-directory entry owns Unreadable.
        fs::write(dir.join("profiles/afile"), b"x").unwrap();
        assert_eq!(teardown_conf_owner(&dir, "afile"), Owner::Unreadable);
        // Reserved `all` entry: Owner::All.
        make_profile(&dir, "all", Some(b"schema = 1\n"));
        assert_eq!(teardown_conf_owner(&dir, "all"), Owner::All);
        // Unreadable profile.conf file: Unreadable.
        if fs::metadata(&dir).unwrap().uid() != 0 {
            let locked = make_profile(&dir, "locked", Some(b"x"));
            let conf = locked.join("profile.conf");
            chmod(&conf, 0o000);
            let owner = teardown_conf_owner(&dir, "locked");
            chmod(&conf, 0o600);
            assert_eq!(owner, Owner::Unreadable);
        }
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn conf_owner_metadata_errors_are_unknown_never_none() {
        let dir = tempdir("owner-unknown");
        fs::create_dir_all(dir.join("profiles")).unwrap();
        // A self-referential symlink entry: metadata fails ELOOP.
        symlink(dir.join("profiles/loop"), dir.join("profiles/loop")).unwrap();
        assert_eq!(teardown_conf_owner(&dir, "loop"), Owner::Unknown);

        if fs::metadata(&dir).unwrap().uid() == 0 {
            let _ = fs::remove_dir_all(&dir);
            return;
        }
        make_profile(&dir, "main", Some(b"x"));
        // Unreadable profile directory: metadata(profile.conf) is EACCES.
        chmod(&dir.join("profiles/main"), 0o000);
        let owner = teardown_conf_owner(&dir, "main");
        chmod(&dir.join("profiles/main"), 0o700);
        assert_eq!(owner, Owner::Unknown);
        // Unsearchable profiles dir: lstat of any profile is EACCES.
        chmod(&dir.join("profiles"), 0o400);
        let owner_none = teardown_conf_owner(&dir, "other");
        chmod(&dir.join("profiles"), 0o700);
        assert_eq!(owner_none, Owner::Unknown);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn profile_entries_treats_notfound_as_empty_but_other_errors_as_err() {
        let dir = tempdir("profiles-list");
        assert!(teardown_profile_entries(&dir.join("missing"))
            .unwrap()
            .is_empty());
        let file = dir.join("not-a-dir");
        fs::write(&file, b"x").unwrap();
        assert!(teardown_profile_entries(&file).is_err());
        let conf = dir.join("conf");
        fs::create_dir_all(conf.join("profiles")).unwrap();
        make_profile(&conf, "b", Some(b"x"));
        make_profile(&conf, "a", None);
        fs::write(conf.join("profiles/.hidden"), b"x").unwrap();
        assert_eq!(
            teardown_profile_entries(&conf).unwrap(),
            vec![conf.join("profiles/a"), conf.join("profiles/b")]
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn sweep_kept_unknown_keeps_object_notes_once_and_sets_unknown() {
        let dir = tempdir("sweep-unknown");
        fs::create_dir_all(dir.join("profiles")).unwrap();
        symlink(dir.join("profiles/loop"), dir.join("profiles/loop")).unwrap();
        let mut notes = SweepNotes::default();
        let mut out = Vec::new();
        let kept = teardown_sweep_kept(
            "container",
            "egresslock-gateway-loop",
            &dir,
            "loop",
            &mut notes,
            &mut out,
        )
        .unwrap();
        let kept_again = teardown_sweep_kept(
            "container",
            "egresslock-anchor-loop",
            &dir,
            "loop",
            &mut notes,
            &mut out,
        )
        .unwrap();
        assert!(kept && kept_again && notes.unknown && notes.unknown_note);
        let conf = dir.join("profiles/loop");
        assert_eq!(
            String::from_utf8(out).unwrap(),
            format!(
                "kept container egresslock-gateway-loop (cannot verify ownership of profile \
                 directory '{}')\n\
                 note: cannot verify ownership of profile directory '{}'; fix the permissions \
                 on '{}' / '{}' and re-run: egresslock teardown --orphans\n\
                 kept container egresslock-anchor-loop (cannot verify ownership of profile \
                 directory '{}')\n",
                conf.display(),
                conf.display(),
                dir.display(),
                conf.display(),
                conf.display()
            )
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn sweep_kept_unreadable_keeps_object_and_notes_once() {
        let dir = tempdir("sweep-unreadable");
        make_profile(&dir, "p", None);
        let mut notes = SweepNotes::default();
        let mut out = Vec::new();
        let kept = teardown_sweep_kept(
            "container",
            "egresslock-gateway-p",
            &dir,
            "p",
            &mut notes,
            &mut out,
        )
        .unwrap();
        let kept_again = teardown_sweep_kept(
            "container",
            "egresslock-anchor-p",
            &dir,
            "p",
            &mut notes,
            &mut out,
        )
        .unwrap();
        assert!(kept && kept_again && notes.unreadable_note && !notes.unknown);
        let conf = dir.join("profiles/p");
        let text = String::from_utf8(out).unwrap();
        assert_eq!(
            text,
            format!(
                "kept container egresslock-gateway-p (profile directory '{}' exists but its \
                 profile.conf is missing or not readable)\n\
                 note: fix the profile directory '{}' (or remove it), then re-run: egresslock \
                 teardown --orphans\n\
                 kept container egresslock-anchor-p (profile directory '{}' exists but its \
                 profile.conf is missing or not readable)\n",
                conf.display(),
                conf.display(),
                conf.display()
            )
        );
        let _ = fs::remove_dir_all(&dir);
    }
}
