//! The Squid gateway config publication boundary — the apply half of
//! Chunk 1.5c (`EGL-682` P1/D1, port of `egresslock:6441-7271`).
//!
//! - **Host staging leaves `/tmp` forever** (`EGL-664` closed): the
//!   candidate config and its content-addressed group files stage
//!   under `<state_dir>/gw-stage.<16hex>` — a `0700` directory under
//!   the `0700` account state dir — holding a kernel
//!   `flock(LOCK_EX | LOCK_NB)` liveness lock on `.lock`
//!   (`EGL-466` closed by construction: a live concurrent apply —
//!   even across sharded lock domains with
//!   `EGRESSLOCK_GW_CLEANUP_GRACE=0` and an aged `mtime` — is never
//!   reaped; [`maint::sweep_stale_host_stages`] proves liveness with
//!   the lock, not the clock).
//! - **`CreatedGroupLinks`-only rollback** (`EGL-417`): a name enters
//!   the rollback set **only after** its `ln -T` returns 0, so a
//!   pre-existing deployed object of any type survives every failed
//!   apply.
//! - **The publication outcome is a typestate** (`EGL-395`):
//!   [`GatewayApplyProgress::PreCommit`] (proven pre-publication —
//!   rolled back, source restorable), [`PublicationUnknown`] (the
//!   rename outcome could not be proven — the source is NEVER
//!   restored and a pre-existing gateway is NEVER owned), and the
//!   committed states. Ownership marking (`on_own_gateway`) fires at
//!   the exact `GW_APPLY_COMMITTED=1; ensure_own` transition —
//!   never on `PreCommit` or `PublicationUnknown`.
//! - **Warm `SIGHUP` reload vs cold restart** (`EGL-394`): the reload
//!   is claimed only after the gateway's own `cache.log` carries the
//!   `Reconfiguring Squid Cache` + `Processing Configuration File:
//!   <cfgdir>/squid.conf` witness on the SAME stream (H2 re-stat),
//!   `StartedAt` is unchanged, and the deployed bytes still match the
//!   candidate generation AND the `%d:%i %s %z` stat identity
//!   (`EGL-394 F1`). A shrunken/replaced/prefix-changing log is
//!   TERMINAL for the attempt (`EGL-394 F2`) and falls back to
//!   `restart` with the exact warning; `disallow` passes
//!   `force_restart` so revocation drops established `CONNECT`
//!   tunnels.
//!
//! Documented deltas from the frozen Bash text:
//! - The Bash `GW_APPLY_*` global ladder is the error's
//!   [`GatewayApplyProgress`] + [`BoundGatewayState`] instead; the
//!   host stage is [`HostGatewayStage`] instead of
//!   `mktemp -d /tmp/egresslock-allowlist.XXXXXX`.
//! - A backend failure (no exec status at all) renders the
//!   config-dir probe as `rc no-status` — Bash always had a numeric
//!   `$?` from `podman`; the fail-closed direction is identical.
//! - The 5×`200ms` quiescence re-reads and 120×`500ms` activation
//!   polls ride [`GatewayApplyPolicy`] so unit tests run with zero
//!   intervals; production keeps the Bash budgets.
//!
//! [`PublicationUnknown`]: GatewayApplyProgress::PublicationUnknown

#[cfg(test)]
mod apply_tests;
pub mod b64;
pub mod maint;
pub mod verify;

pub use b64::decode_base64_standard;
pub use maint::{
    cap_gateway_logs, cleanup_gateway_config, parse_cleanup_grace, parse_nonneg_digits,
    sweep_legacy_tmp_stages, sweep_stale_host_stages, CleanupRequest, HostStageSweepReport,
    LogCapError, LogCapPolicy, DEFAULT_CLEANUP_GRACE_SECS, DEFAULT_GW_LOG_MAX_BYTES,
    GW_CLEANUP_SCRIPT,
};
pub use verify::{
    verify_gateway, GatewayVerifyError, GatewayVerifyErrorKind, GW_LIVE_PROBE_DOMAIN,
};

use std::ffi::OsStr;
use std::fmt;
use std::fs::{File, OpenOptions};
use std::io::Write;
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::os::unix::io::AsRawFd;
use std::path::{Path, PathBuf};
use std::time::Duration;

use egl_model::allowlist_v1::parse_proxy_allowlist;
use egl_model::compiler::{
    compile_squid_bundle, verify_group_basename_and_bytes, CompileError, SquidBundle,
};
use egl_model::net::StrictIpv4;
use egl_model::policy::ProfileConfig;
use egl_model::sha256::{sha256, to_hex};

use egl_sys::fs::random_suffix_12;
use egl_sys::lock::acquire_stage_liveness_lock;

use crate::backend::{RuntimeBackend, RuntimeError};
use crate::batch::{run_gw_batch, BatchOp, BatchRc, BatchSpec, GenerationState};
use crate::context::ScopePrefix;

/// The EGL-369-D3 new-layout config dir (`GatewayLayout::Egresslock`).
pub const GW_CONFIG_DIR_NEW: &str = "/etc/squid/egresslock";
/// The pre-upgrade agent layout (`GatewayLayout::AgentLegacy`).
pub const GW_CONFIG_DIR_OLD: &str = "/etc/squid/agent";

/// The container-side publication script, byte-identical to the
/// frozen heredoc (`egresslock:5938-5955`, `# EGL-515 publish v1`):
/// best-effort witness unlink + the single same-filesystem `mv -T`
/// whose exit status is the rename's; a completed rename sweeps the
/// private stage, a failed/lost result leaves it for the host's
/// quiescence sweep.
pub const GW_PUBLISH_SCRIPT: &str = r#"# EGL-515 publish v1
set -o pipefail
witness="$1"; src="$2"; dst="$3"; stage="$4"
rm -f -- "$witness" >/dev/null 2>&1 || true
mv_rc=0
mv -T -- "$src" "$dst" || mv_rc=$?
if (( mv_rc == 0 )); then
    rm -rf -- "$stage" >/dev/null 2>&1 || true
fi
exit "$mv_rc"
"#;

/// The container-side reload read window, byte-identical to the
/// frozen heredoc (`egresslock:5863-5937`, `# EGL-515 reload-read
/// v1`): the post-signal `cache.log` stat, fixed-prefix hash, witness
/// tail and H2 re-stat in one exec window.
pub const GW_RELOAD_SCRIPT: &str = r#"# EGL-515 reload-read v1
set -o pipefail
mode="$1"; shift
log=/var/log/squid/cache.log
emit() { printf '%s\t%s\t%s\n' "$1" "$2" "$3"; }
case "$mode" in
    post)
        prev_ident="$1"; before="$2"; plen="$3"; phash="$4"; cfgdir="$5"
        st=""; rc=0
        st="$(stat -c '%d:%i %s' -- "$log" 2>/dev/null)" || rc=$?
        if (( rc != 0 )); then
            emit s1 2 ""
            emit p 2 ""
            emit t 2 ""
            emit w1 2 ""
            emit w2 2 ""
            emit s2 2 ""
            exit 0
        fi
        emit s1 0 "$st"
        if (( plen > 0 )); then
            h=""; rc=0
            h="$(head -c "$plen" -- "$log" | sha256sum)" || rc=$?
            h="${h%%[[:space:]]*}"
            if (( rc != 0 )) || [[ ! "$h" =~ ^[0-9a-f]{64}$ ]]; then
                emit p 2 ""
            else
                emit p 0 "$h"
            fi
        else
            emit p 1 ""
        fi
        new=""; rc=0
        new="$(tail -c "+$((before + 1))" -- "$log" 2>/dev/null)" || rc=$?
        if (( rc != 0 )); then
            emit t 2 ""
            emit w1 2 ""
            emit w2 2 ""
        else
            emit t 0 ""
            if [[ "$new" == *"Reconfiguring Squid Cache"* ]]; then
                emit w1 0 ""
            else
                emit w1 1 ""
            fi
            if [[ "$new" == *"Processing Configuration File: $cfgdir/squid.conf (depth 0)"* ]]; then
                emit w2 0 ""
            else
                emit w2 1 ""
            fi
        fi
        st=""; rc=0
        st="$(stat -c '%d:%i %s' -- "$log" 2>/dev/null)" || rc=$?
        if (( rc != 0 )); then
            emit s2 2 ""
        else
            emit s2 0 "$st"
        fi
        ;;
    *)
        exit 2
        ;;
esac
"#;

// --- layout detection (EGL-369-D3) ---------------------------------------

/// The detected Squid config layout inside the gateway container
/// (`gw_config_dir` parity, `egresslock:5551-5561`).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum GatewayLayout {
    /// `/etc/squid/egresslock` — the EGL-369 image.
    Egresslock,
    /// `/etc/squid/agent` — the pre-upgrade image.
    AgentLegacy,
}

impl GatewayLayout {
    /// The layout's config dir.
    #[must_use]
    pub const fn as_cfgdir(self) -> &'static str {
        match self {
            Self::Egresslock => GW_CONFIG_DIR_NEW,
            Self::AgentLegacy => GW_CONFIG_DIR_OLD,
        }
    }
}

/// One `test -d /etc/squid/egresslock` probe answer. `layout` is
/// `None` on every non-`0`/`1` exec status or backend failure —
/// fail closed, with the rc preserved (`Some(0)`/`Some(1)` on the
/// detected shapes) and the exec's own stderr detail for the named
/// refusal (`egresslock:6759`, `:7864`).
#[derive(Clone, PartialEq, Eq, Debug, Default)]
pub struct LayoutProbe {
    /// The detected layout, or `None` (fail closed).
    pub layout: Option<GatewayLayout>,
    /// The probe's preserved exit status (`None` = the exec itself
    /// did not answer).
    pub rc: Option<i32>,
    /// The exec's combined output / backend failure wording.
    pub detail: String,
}

/// Probe the gateway's config layout (`gw_config_dir` parity,
/// `egresslock:5551-5561`): `test -d /etc/squid/egresslock` —
/// rc 0 → [`GatewayLayout::Egresslock`], rc 1 →
/// [`GatewayLayout::AgentLegacy`], anything else → fail closed.
#[must_use]
pub fn detect_gateway_layout<B: RuntimeBackend>(backend: &B, gwname: &str) -> LayoutProbe {
    let out = backend.exec(
        gwname,
        &[
            OsStr::new("test"),
            OsStr::new("-d"),
            OsStr::new(GW_CONFIG_DIR_NEW),
        ],
        None,
    );
    match out {
        Ok(o) if o.is_success() => LayoutProbe {
            layout: Some(GatewayLayout::Egresslock),
            rc: Some(0),
            detail: combined_output(&o),
        },
        Ok(o) if o.status_code == Some(1) => LayoutProbe {
            layout: Some(GatewayLayout::AgentLegacy),
            rc: Some(1),
            detail: combined_output(&o),
        },
        Ok(o) => LayoutProbe {
            layout: None,
            rc: o.status_code,
            detail: combined_output(&o),
        },
        Err(err) => LayoutProbe {
            layout: None,
            rc: None,
            detail: failure_detail(&err),
        },
    }
}

/// The runtime failure's own wording for a probe-detail line (the
/// `containers.rs`/`hardening.rs` `failure_detail` pattern).
pub(crate) fn failure_detail(err: &RuntimeError) -> String {
    let stderr = err.stderr_detail();
    if stderr.is_empty() {
        err.to_string()
    } else {
        stderr.to_owned()
    }
}

/// An exec's combined stdout+stderr as one trimmed string (the Bash
/// `2>&1` capture shape used by the probe-detail and `squid -k
/// parse` diagnostics).
pub(crate) fn combined_output(out: &crate::backend::CommandOutput) -> String {
    let mut text = String::from_utf8_lossy(&out.stdout).into_owned();
    if !out.stderr.is_empty() {
        if !text.is_empty() {
            text.push('\n');
        }
        text.push_str(&String::from_utf8_lossy(&out.stderr));
    }
    text.trim().to_owned()
}

// --- the host stage (EGL-466 + EGL-664 + EGL-549, D1) ---------------------

/// A named refusal from the host stage guard.
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum HostStageError {
    /// `<state_dir>` is missing or not a directory — the engine lock
    /// acquisition normally creates it; the caller holds that lock.
    StateDirUnavailable {
        /// The stage root.
        state_dir: PathBuf,
        /// The OS wording.
        detail: String,
    },
    /// The stage directory (or its `.lock`) could not be created.
    Create {
        /// The stage path.
        path: PathBuf,
        /// The OS wording.
        detail: String,
    },
    /// A staged file could not be written.
    Write {
        /// The staged file path.
        path: PathBuf,
        /// The OS wording.
        detail: String,
    },
}

impl fmt::Display for HostStageError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::StateDirUnavailable { state_dir, detail } => write!(
                f,
                "cannot create the allowlist staging dir (fail closed): the account state \
                 directory {} is unavailable: {detail}",
                state_dir.display()
            ),
            Self::Create { path, detail } => write!(
                f,
                "cannot create the allowlist staging dir (fail closed): {}: {detail}",
                path.display()
            ),
            Self::Write { path, detail } => write!(
                f,
                "cannot create the allowlist staging dir (fail closed): {}: {detail}",
                path.display()
            ),
        }
    }
}

impl std::error::Error for HostStageError {}

/// The private host-side staging directory for one apply
/// (`EGL-682` D1): `<state_dir>/gw-stage.<16hex>` (`0700`), holding a
/// kernel liveness lock on `<stage>/.lock` for the struct's whole
/// lifetime.
///
/// The stage is `0700` under the account's `0700` state dir — zero
/// `/tmp` writes (`EGL-664`). The files inside are `0644` so
/// `podman cp` transfers world-readable ACL files for the
/// container's `proxy` user (the `chmod 644` parity,
/// `egresslock:6790`). [`Drop`] removes the stage best-effort and
/// then drops the lock fd — a crashed run leaves the stage for
/// [`maint::sweep_stale_host_stages`], which reaps it only when the
/// lock is acquirable (kernel-proven not live) AND the saturating
/// age test passes (`EGL-549`).
#[derive(Debug)]
pub struct HostGatewayStage {
    dir: PathBuf,
    lock: File,
}

impl HostGatewayStage {
    /// Create the stage under `state_dir` and take its liveness
    /// lock (`O_CREAT | O_RDWR | O_NOFOLLOW`, `0600`, `O_CLOEXEC`,
    /// `flock(LOCK_EX | LOCK_NB)` — an in-use name answers
    /// `EWOULDBLOCK` and the create retries).
    pub fn create(state_dir: &Path) -> Result<Self, HostStageError> {
        let meta = std::fs::symlink_metadata(state_dir);
        match meta {
            Ok(m) if m.is_dir() => {}
            Ok(_) | Err(_) => {
                // The engine lock acquisition creates the state dir;
                // a missing dir means the caller skipped it. Create
                // one `0700` level best-effort so a read-only doctor
                // path can still stage.
                std::fs::DirBuilder::new()
                    .mode(0o700)
                    .create(state_dir)
                    .map_err(|e| HostStageError::StateDirUnavailable {
                        state_dir: state_dir.to_owned(),
                        detail: e.to_string(),
                    })?;
            }
        }
        for _ in 0..8 {
            let suffix = random_suffix_12().map(|bytes| {
                bytes
                    .iter()
                    .take(8)
                    .map(|b| format!("{b:02x}"))
                    .collect::<String>()
            });
            let suffix = match suffix {
                Ok(hex) => hex,
                Err(err) => {
                    return Err(HostStageError::Create {
                        path: state_dir.join("gw-stage.*"),
                        detail: err.to_string(),
                    })
                }
            };
            let dir = state_dir.join(format!("gw-stage.{suffix}"));
            match std::fs::DirBuilder::new().mode(0o700).create(&dir) {
                Ok(()) => {
                    let lock = acquire_stage_liveness_lock(&dir.join(".lock")).map_err(|e| {
                        let _ = std::fs::remove_dir_all(&dir);
                        HostStageError::Create {
                            path: dir.clone(),
                            detail: e.to_string(),
                        }
                    })?;
                    std::fs::DirBuilder::new()
                        .mode(0o700)
                        .create(dir.join("pub"))
                        .map_err(|e| {
                            let _ = std::fs::remove_dir_all(&dir);
                            HostStageError::Create {
                                path: dir.clone(),
                                detail: e.to_string(),
                            }
                        })?;
                    return Ok(Self { dir, lock });
                }
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(e) => {
                    return Err(HostStageError::Create {
                        path: dir,
                        detail: e.to_string(),
                    })
                }
            }
        }
        Err(HostStageError::Create {
            path: state_dir.join("gw-stage.*"),
            detail: "8 random name attempts all collided".to_owned(),
        })
    }

    /// The stage directory (the `podman cp` source root).
    #[must_use]
    pub fn dir(&self) -> &Path {
        &self.dir
    }

    /// The staged candidate config path (`<stage>/squid-gw.conf`).
    #[must_use]
    pub fn candidate_path(&self) -> PathBuf {
        self.dir.join("squid-gw.conf")
    }

    /// The staged group directory (`<stage>/pub`).
    #[must_use]
    pub fn pub_dir(&self) -> PathBuf {
        self.dir.join("pub")
    }

    /// Write the candidate config (`0644`, inside the `0700` stage).
    pub fn write_candidate(&self, bytes: &[u8]) -> Result<(), HostStageError> {
        write_file_0644(&self.candidate_path(), bytes)
    }

    /// Write one staged ACL group (`<stage>/pub/<basename>`,
    /// `0644`).
    pub fn write_group(&self, basename: &str, bytes: &[u8]) -> Result<(), HostStageError> {
        write_file_0644(&self.pub_dir().join(basename), bytes)
    }
}

impl Drop for HostGatewayStage {
    fn drop(&mut self) {
        // Best-effort exactly like the Bash `rm -rf "$stage"` on
        // every die path. Reading the fd pins the release order: the
        // stage removal happens while the liveness lock is still
        // held, and `self.lock`'s implicit close (the sole fd) then
        // releases the `flock`, making the stage sweepable.
        let _ = self.lock.as_raw_fd();
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

/// One `0600`→`0644` staged-file write (`OpenOptions` mode + write;
/// no fsync needed — the stage is an ephemeral copy source).
fn write_file_0644(path: &Path, bytes: &[u8]) -> Result<(), HostStageError> {
    let mut file = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o644)
        .open(path)
        .map_err(|e| HostStageError::Write {
            path: path.to_owned(),
            detail: e.to_string(),
        })?;
    file.write_all(bytes).map_err(|e| HostStageError::Write {
        path: path.to_owned(),
        detail: e.to_string(),
    })
}

// --- the apply contract ---------------------------------------------------

/// How far one apply reached — the typestate the unwind and
/// disclosure state machines consume (`EGL-395` / `EGL-504`).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum GatewayApplyProgress {
    /// Nothing was published (or a proven pre-publication failure
    /// was rolled back) — `disallow` may restore its source.
    PreCommit,
    /// The rename outcome could not be proven: the deployed
    /// configuration may or may not have been replaced. NEVER
    /// restore the source; NEVER own a pre-existing gateway.
    PublicationUnknown,
    /// The new config is published but activation was not proved
    /// (`S-P5`).
    CommittedUnactivated,
    /// Published and activated (reload confirmed or healthy
    /// restart on the deployed bytes).
    Activated,
}

/// Everything the bound post-apply reads (`verify`,
/// `cleanup_gateway_config`) reuse — the layout is bound ONCE per
/// run so a second probe cannot disagree mid-run
/// (`R-EGL-369-10 F1`).
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct BoundGatewayState {
    /// The detected config layout (`GW_APPLY_CFGDIR`).
    pub layout: GatewayLayout,
    /// The candidate/deployed `squid.conf` SHA-256
    /// (`GW_APPLY_GENERATION`).
    pub generation_sha256: String,
    /// The deployed file's `%d:%i %s %z` stat identity captured at
    /// the publication proof (`GW_APPLY_CONF_IDENT`, `EGL-394 F1`).
    pub conf_stat_ident: String,
}

/// How the published configuration was activated (`EGL-394`).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum GatewayActivationKind {
    /// A warm `SIGHUP` reload was proven by the `cache.log` witness.
    Reloaded,
    /// A reload was attempted but not confirmed; the restart
    /// applied the config.
    RestartedAfterReloadAttempt,
    /// The cold path (first apply / forced `disallow` restart /
    /// not a reload-shaped instance).
    RestartedCold,
}

/// A successful apply.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct GatewayApplyOutcome {
    /// The bound post-apply state for the final verify + cleanup.
    pub bound: BoundGatewayState,
    /// How the config was activated.
    pub activation: GatewayActivationKind,
    /// Non-fatal stderr lines in emission order (the reload
    /// fallback warning, the restarted-during warning, the `S-P6`
    /// lost-rename notes).
    pub notes_and_warnings: Vec<String>,
}

/// The named refusals of [`apply_gateway_allowlist`] — one variant
/// per frozen `die` line, each rendering the exact Bash wording.
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum GatewayApplyErrorKind {
    /// The `test -d` layout probe failed (`egresslock:6759`).
    LayoutProbe {
        /// The preserved probe rc (`None` = no exec status).
        rc: Option<i32>,
        /// The probe's combined output detail.
        detail: String,
    },
    /// Allowlist scan / bundle compile failed. `named` carries the
    /// scan/compiler's own `Error:` line (replayed verbatim like the
    /// Bash subshell's stderr); `None` renders the generic line.
    Generation {
        /// The already-named operator line, when there is one.
        named: Option<String>,
    },
    /// The host stage directory could not be created.
    StageCreate {
        /// The OS wording.
        detail: String,
    },
    /// A generated group basename failed its content-addressed
    /// shape check (`gw_group_name_ok`).
    GroupName {
        /// The offending basename.
        name: String,
    },
    /// The candidate references a different group set than was
    /// generated.
    GroupSetMismatch,
    /// A candidate config reference is not the detected cfgdir
    /// plus a content-addressed group name.
    UnsafeConfigRef {
        /// The offending reference.
        reference: String,
    },
    /// The container-side `mktemp -d` stage failed.
    ContainerStage,
    /// The container stage path failed its prefix/shape check.
    ContainerStagePath {
        /// The unexpected path the runtime printed.
        cstage: String,
    },
    /// `podman cp` of the group set failed.
    CopyGroups,
    /// The staged group files failed their batch verification.
    StagedFileVerify,
    /// A deployed target exists but is not a regular file.
    PublishTargetNonRegular {
        /// The group basename.
        name: String,
        /// The deployed path.
        path: String,
    },
    /// A deployed-config shape probe errored (rc 2 — never read as
    /// absent). `op` is the `test` flag (`-L`, `-f`, `-e`).
    DeployedProbe {
        /// The probe's `test` flag.
        op: &'static str,
    },
    /// An existing content-addressed file has different bytes.
    PublishByteMismatch {
        /// The group basename.
        name: String,
    },
    /// The no-clobber `ln -T` publication failed.
    NoClobberLink,
    /// The published links failed their batch verification.
    PublishedFileVerify,
    /// `podman cp` of the candidate config failed.
    CopyCandidate,
    /// The staged candidate failed its batch verification.
    StagedCandidateVerify,
    /// `cfgdir/squid.conf` is a symbolic link.
    TargetSymlink {
        /// The deployed path.
        path: String,
    },
    /// `cfgdir/squid.conf` exists but is not a regular file.
    TargetNonRegular {
        /// The deployed path.
        path: String,
    },
    /// The deployed `squid.conf` could not be read.
    TargetUnreadable {
        /// The deployed path.
        path: String,
    },
    /// `squid -k parse` rejected the staged candidate (multi-line
    /// detail preserved).
    ParseRejected {
        /// The parse's combined output.
        detail: String,
    },
    /// Proven pre-publication swap failure — rolled back
    /// (`PreCommit`; the `disallow` source may be restored).
    SwapFailedPreCommit,
    /// Publication was proven but the stat identity could not be
    /// read (`CommittedUnactivated`; the gateway IS owned).
    PublicationIdentUnreadable,
    /// The rename outcome could not be proven (`PublicationUnknown`;
    /// the gateway is NOT owned).
    PublicationUnknown,
    /// The gateway never came back healthy after the restart.
    ActivationUnhealthy {
        /// The runtime's own failure detail when the restart command
        /// itself failed (EGL-702 F4); `None` when the restart ran but
        /// the gateway never became healthy.
        cause: Option<String>,
    },
    /// The running instance did not activate the published bytes.
    ActivationMismatch {
        /// The named mismatch (`GW_ACTIVE_PROBLEM` wording).
        problem: String,
    },
}

/// One apply failure: the frozen `die` line plus the unwind contract
/// (progress + layout + generation) the caller's state machines
/// consume.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct GatewayApplyError {
    /// The profile the apply ran for (named in recovery lines).
    pub profile: String,
    /// The rendered account scope prefix (`ensure_scope_prefix`).
    pub scope: String,
    /// How far the apply reached.
    pub progress: GatewayApplyProgress,
    /// The detected layout when the probe succeeded (the cleanup's
    /// bound cfgdir).
    pub layout: Option<GatewayLayout>,
    /// The candidate generation SHA-256 once computed.
    pub generation: Option<String>,
    /// The named refusal.
    pub kind: GatewayApplyErrorKind,
}

impl GatewayApplyError {
    /// The layout's cfgdir when the probe succeeded.
    #[must_use]
    pub fn cfgdir(&self) -> Option<&'static str> {
        self.layout.map(GatewayLayout::as_cfgdir)
    }
}

impl fmt::Display for GatewayApplyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let cfgdir = self.layout.map_or("", GatewayLayout::as_cfgdir);
        let scope = &self.scope;
        let profile = &self.profile;
        match &self.kind {
            GatewayApplyErrorKind::LayoutProbe { rc, .. } => write!(
                f,
                "gateway config-directory probe failed (runtime exec test -d returned rc {}; \
                 fail closed)",
                rc.map_or_else(|| "no-status".to_owned(), |n| n.to_string())
            ),
            GatewayApplyErrorKind::Generation { named } => match named {
                Some(line) => f.write_str(line),
                None => f.write_str("allowlist generation failed (fail closed)"),
            },
            GatewayApplyErrorKind::StageCreate { detail } => {
                write!(
                    f,
                    "cannot create the allowlist staging dir (fail closed): {detail}"
                )
            }
            GatewayApplyErrorKind::GroupName { name } => write!(
                f,
                "allowlist generation failed: refusing unsafe group name '{name}' (expected \
                 allowlist.domains.SHA256 or allowlist.pPORT.SHA256)"
            ),
            GatewayApplyErrorKind::GroupSetMismatch => f.write_str(
                "allowlist generation failed: the generated config references a different group \
                 set than was generated (fail closed)",
            ),
            GatewayApplyErrorKind::UnsafeConfigRef { reference } => write!(
                f,
                "allowlist generation failed: refusing unsafe config reference '{reference}' \
                 (fail closed)"
            ),
            GatewayApplyErrorKind::ContainerStage => write!(
                f,
                "gateway allowlist staging failed (podman exec mktemp; fail closed; detected \
                 layout '{cfgdir}')"
            ),
            GatewayApplyErrorKind::ContainerStagePath { cstage } => write!(
                f,
                "gateway allowlist staging failed (unexpected stage path; fail closed; detected \
                 layout '{cfgdir}'; printed path '{cstage}')"
            ),
            GatewayApplyErrorKind::CopyGroups => write!(
                f,
                "gateway allowlist staging failed (podman cp; fail closed; detected layout \
                 '{cfgdir}')"
            ),
            GatewayApplyErrorKind::StagedFileVerify => write!(
                f,
                "gateway allowlist staging failed (staged file verification; fail closed; \
                 detected layout '{cfgdir}')"
            ),
            GatewayApplyErrorKind::PublishTargetNonRegular { name, path } => write!(
                f,
                "gateway: refusing to publish allowlist group '{name}': '{path}' exists but is \
                 not a regular file (symbolic link, directory, or other type); nothing was \
                 replaced — next action: inspect the path; do not delete the live config dir \
                 wholesale."
            ),
            GatewayApplyErrorKind::DeployedProbe { op } => write!(
                f,
                "gateway deployed-config probe failed (podman exec test {op}; fail closed; \
                 detected layout '{cfgdir}')"
            ),
            GatewayApplyErrorKind::PublishByteMismatch { name } => write!(
                f,
                "gateway: refusing to publish allowlist group '{name}': an existing \
                 content-addressed file has different bytes; nothing was replaced — next \
                 action: inspect the gateway configuration."
            ),
            GatewayApplyErrorKind::NoClobberLink => write!(
                f,
                "gateway allowlist publication failed (no-clobber link; fail closed; detected \
                 layout '{cfgdir}')"
            ),
            GatewayApplyErrorKind::PublishedFileVerify => write!(
                f,
                "gateway allowlist publication failed (published file verification; fail \
                 closed; detected layout '{cfgdir}')"
            ),
            GatewayApplyErrorKind::CopyCandidate => write!(
                f,
                "gateway config staging failed (podman cp; fail closed; detected layout \
                 '{cfgdir}')"
            ),
            GatewayApplyErrorKind::StagedCandidateVerify => write!(
                f,
                "gateway config staging failed (staged candidate verification; fail closed; \
                 detected layout '{cfgdir}')"
            ),
            GatewayApplyErrorKind::TargetSymlink { path } => write!(
                f,
                "gateway: refusing to publish the allowlist: '{path}' is a symbolic link; \
                 nothing was replaced — next action: inspect the path; do not delete the live \
                 config dir wholesale."
            ),
            GatewayApplyErrorKind::TargetNonRegular { path } => write!(
                f,
                "gateway: refusing to publish the allowlist: '{path}' exists but is not a \
                 regular file; nothing was replaced — next action: inspect the path; do not \
                 delete the live config dir wholesale."
            ),
            GatewayApplyErrorKind::TargetUnreadable { path } => write!(
                f,
                "gateway: refusing to publish the allowlist: the deployed '{path}' could not \
                 be read; nothing was replaced — next action: inspect the gateway \
                 configuration."
            ),
            GatewayApplyErrorKind::ParseRejected { detail } => write!(
                f,
                "gateway rejected the generated config (fail closed; detected layout \
                 '{cfgdir}'): {detail}"
            ),
            GatewayApplyErrorKind::SwapFailedPreCommit => write!(
                f,
                "gateway config swap failed (fail closed; detected layout '{cfgdir}')"
            ),
            GatewayApplyErrorKind::PublicationIdentUnreadable => write!(
                f,
                "gateway configuration publication was confirmed, but the deployed \
                 {cfgdir}/squid.conf could not be inspected (fail closed); the running \
                 gateway was not activated — next action: run {scope}egresslock ensure \
                 {profile}"
            ),
            GatewayApplyErrorKind::PublicationUnknown => write!(
                f,
                "gateway config publication could not be confirmed (the rename outcome or the \
                 deployed configuration could not be proven); the deployed configuration may \
                 or may not have been replaced — next action: to converge it, run \
                 {scope}egresslock ensure {profile}"
            ),
            GatewayApplyErrorKind::ActivationUnhealthy { cause } => match cause {
                Some(cause) => write!(
                    f,
                    "gateway did not come back healthy after config application ({cause}; \
                     fail closed)"
                ),
                None => f.write_str(
                    "gateway did not come back healthy after config application (fail closed)",
                ),
            },
            GatewayApplyErrorKind::ActivationMismatch { problem } => write!(
                f,
                "gateway did not activate the published configuration ({problem}; fail closed)"
            ),
        }
    }
}

impl std::error::Error for GatewayApplyError {}

/// The wait/poll budgets of one apply (the Bash `sleep 0.2`
/// quiescence re-reads and `seq 1 120` × `0.5s` activation loops),
/// injectable so unit tests run with zero intervals.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct GatewayApplyPolicy {
    /// The sleep between the 5 post-rename quiescence re-reads
    /// (Bash `sleep 0.2`).
    pub quiescence_interval: Duration,
    /// The activation poll budget (Bash `seq 1 120`).
    pub activation_attempts: u32,
    /// The sleep between activation polls (Bash `sleep 0.5`).
    pub activation_interval: Duration,
    /// The container restart stop grace (Bash `rt_restart ... 5`).
    pub restart_grace_secs: u32,
}

impl GatewayApplyPolicy {
    /// The production budgets (Bash parity).
    #[must_use]
    pub const fn production() -> Self {
        Self {
            quiescence_interval: Duration::from_millis(200),
            activation_attempts: 120,
            activation_interval: Duration::from_millis(500),
            restart_grace_secs: 5,
        }
    }

    /// Zero-wait budgets (unit tests: every failure path completes
    /// without wall-clock sleeps; the mock answers instantly).
    #[must_use]
    pub const fn instant() -> Self {
        Self {
            quiescence_interval: Duration::ZERO,
            activation_attempts: 1,
            activation_interval: Duration::ZERO,
            restart_grace_secs: 0,
        }
    }
}

/// One apply request (the caller owns the file reads and the env
/// parse; this function never touches the process environment).
#[derive(Clone, Copy, Debug)]
pub struct GatewayApplyRequest<'a> {
    /// The profile being applied (name, subnet, gateway port,
    /// `read_timeout`).
    pub profile: &'a ProfileConfig,
    /// The raw `<profile>-allowlist` bytes (scanned here).
    pub allowlist_bytes: &'a [u8],
    /// The allowlist display path (the generated header names it;
    /// scan errors name it).
    pub allowlist_src_display: &'a str,
    /// The parsed `GW_DNS_NAMESERVERS` (empty = the default line).
    pub gw_dns: &'a [StrictIpv4],
    /// `disallow` passes `true` so revocation drops established
    /// tunnels; a plain `ensure`/`allow` never sets it.
    pub force_restart: bool,
    /// The account engine state dir — the host stage root.
    pub state_dir: &'a Path,
}

/// Apply the generated allowlist config to the running gateway
/// (`gw_apply_allowlist` parity, `egresslock:6662-7271`).
///
/// Stage everything under a private [`HostGatewayStage`], validate
/// the candidate with `squid -k parse`, publish groups with
/// no-clobber `ln -T`, resolve the rename outcome into the
/// `EGL-395` publication typestate, then activate (warm `SIGHUP`
/// reload proof or cold restart).
///
/// `on_before_publish()` fires immediately before the
/// `GW_PUBLISH_SCRIPT` dispatch (`egresslock:7023` area) — after
/// `squid -k parse` succeeds and after all pre-publication probes,
/// but before the first mutation of the live gateway config. The
/// `disallow` lane uses it to disarm its signal-time pre-image
/// restore: once the publish is in flight, a signal must never put
/// the revoked allowlist back (`EGL-782`).
///
/// `on_own_gateway(gwname)` fires at the exact
/// `GW_APPLY_COMMITTED=1; ensure_own` transition — never on
/// `PreCommit` or `PublicationUnknown` (`egresslock:7103, :7113,
/// :7124-7126`).
///
/// # Errors
/// [`GatewayApplyError`] — every refusal carries its progress and
/// the detected layout.
// The error carries the full disclosure context (profile, scope,
// gateway, stage paths, kind); it is constructed once on the failure
// path and never cloned — its size is not on any hot path, so the
// boxed reshape clippy suggests would only add an allocation per
// failure.
#[allow(clippy::result_large_err)]
pub fn apply_gateway_allowlist<B: RuntimeBackend>(
    backend: &B,
    request: &GatewayApplyRequest<'_>,
    policy: &GatewayApplyPolicy,
    scope: &ScopePrefix,
    mut on_own_gateway: impl FnMut(&str),
    mut on_before_publish: impl FnMut(),
) -> Result<GatewayApplyOutcome, GatewayApplyError> {
    let profile = request.profile;
    let profile_name = profile.name.as_str().to_owned();
    let scope_str = scope.as_str().to_owned();
    let mk_err = |progress, layout: Option<GatewayLayout>, generation: Option<String>, kind| {
        GatewayApplyError {
            profile: profile_name.clone(),
            scope: scope_str.clone(),
            progress,
            layout,
            generation,
            kind,
        }
    };
    let gwname = crate::kit::KitObjectNames::for_profile(&profile.name)
        .gateway_name()
        .to_owned();
    let port = profile.gateway.port.value();

    // EGL-369-D3: bind the layout once per run (fail closed).
    let probe = detect_gateway_layout(backend, &gwname);
    let Some(layout) = probe.layout else {
        return Err(mk_err(
            GatewayApplyProgress::PreCommit,
            None,
            None,
            GatewayApplyErrorKind::LayoutProbe {
                rc: probe.rc,
                detail: probe.detail,
            },
        ));
    };
    let cfgdir = layout.as_cfgdir();

    // EGL-682 D1: stage under the account state dir, never /tmp.
    let stage = HostGatewayStage::create(request.state_dir).map_err(|e| {
        mk_err(
            GatewayApplyProgress::PreCommit,
            Some(layout),
            None,
            GatewayApplyErrorKind::StageCreate {
                detail: e.to_string(),
            },
        )
    })?;

    // Candidate compilation & pre-mutation validation
    // (`egresslock:6776-6825`): the scan failure replays its own
    // named `Error:` line; every generated basename and reference is
    // verified before any mutation.
    let bundle = compile_bundle(request, cfgdir).map_err(|named| {
        mk_err(
            GatewayApplyProgress::PreCommit,
            Some(layout),
            None,
            GatewayApplyErrorKind::Generation { named },
        )
    })?;
    for group in &bundle.groups {
        if !verify_group_basename_and_bytes(&group.basename, &group.content) {
            return Err(mk_err(
                GatewayApplyProgress::PreCommit,
                Some(layout),
                None,
                GatewayApplyErrorKind::GroupName {
                    name: group.basename.clone(),
                },
            ));
        }
    }
    let expected_refs: Vec<String> = bundle
        .groups
        .iter()
        .map(|g| format!("{cfgdir}/{}", g.basename))
        .collect();
    let refs = quoted_allowlist_refs(&bundle.squid_conf, cfgdir);
    let mut refs_sorted = refs.clone();
    refs_sorted.sort();
    let mut expected_sorted = expected_refs.clone();
    expected_sorted.sort();
    if refs_sorted != expected_sorted {
        return Err(mk_err(
            GatewayApplyProgress::PreCommit,
            Some(layout),
            None,
            GatewayApplyErrorKind::GroupSetMismatch,
        ));
    }
    for reference in &refs {
        let name = reference.rsplit('/').next().unwrap_or_default();
        if reference != &format!("{cfgdir}/{name}") || !is_content_addressed_group_name(name) {
            return Err(mk_err(
                GatewayApplyProgress::PreCommit,
                Some(layout),
                None,
                GatewayApplyErrorKind::UnsafeConfigRef {
                    reference: reference.clone(),
                },
            ));
        }
    }

    // The generation (GW_APPLY_GENERATION): SHA-256 of the exact
    // candidate bytes, in memory.
    let generation = to_hex(&sha256(bundle.squid_conf.as_bytes()));
    let generation_opt = Some(generation.clone());

    // Host stage writes: the candidate plus every group file.
    stage
        .write_candidate(bundle.squid_conf.as_bytes())
        .map_err(|e| {
            mk_err(
                GatewayApplyProgress::PreCommit,
                Some(layout),
                None,
                GatewayApplyErrorKind::StageCreate {
                    detail: e.to_string(),
                },
            )
        })?;
    for group in &bundle.groups {
        stage
            .write_group(&group.basename, &group.content)
            .map_err(|e| {
                mk_err(
                    GatewayApplyProgress::PreCommit,
                    Some(layout),
                    generation_opt.clone(),
                    GatewayApplyErrorKind::StageCreate {
                        detail: e.to_string(),
                    },
                )
            })?;
    }

    // EGL-395: private same-filesystem container stage.
    let cstage_out = backend.exec(
        &gwname,
        &[
            OsStr::new("mktemp"),
            OsStr::new("-d"),
            OsStr::new(&format!("{cfgdir}/.egresslock-stage.XXXXXX")),
        ],
        None,
    );
    let cstage = match cstage_out {
        Ok(out) if out.is_success() => {
            let printed = String::from_utf8_lossy(&out.stdout).trim().to_owned();
            let prefix = format!("{cfgdir}/.egresslock-stage.");
            if !printed.starts_with(&prefix)
                || printed.contains(char::is_whitespace)
                || printed.len() <= prefix.len()
            {
                return Err(mk_err(
                    GatewayApplyProgress::PreCommit,
                    Some(layout),
                    generation_opt.clone(),
                    GatewayApplyErrorKind::ContainerStagePath { cstage: printed },
                ));
            }
            printed
        }
        _ => {
            return Err(mk_err(
                GatewayApplyProgress::PreCommit,
                Some(layout),
                generation_opt.clone(),
                GatewayApplyErrorKind::ContainerStage,
            ))
        }
    };
    let rollback = |backend: &B, links: &[String], cstage: &str| {
        // EGL-417: only names this run successfully linked; the
        // caller owns the final stage removal.
        for name in links {
            let _ = backend.exec(
                &gwname,
                &[
                    OsStr::new("rm"),
                    OsStr::new("-f"),
                    OsStr::new(&format!("{cfgdir}/{name}")),
                ],
                None,
            );
        }
        if !cstage.is_empty() {
            let _ = backend.exec(
                &gwname,
                &[OsStr::new("rm"), OsStr::new("-rf"), OsStr::new(cstage)],
                None,
            );
        }
    };

    // EGL-417/EGL-515: one copy carries the group set into the
    // private stage; one batch verifies the staged bytes AND probes
    // the deployed targets (staged checks first — every named error
    // keeps its order).
    let mut created_links: Vec<String> = Vec::new();
    if !bundle.groups.is_empty() {
        let pub_dot = stage.pub_dir().join(".");
        let copy_dest = format!("{gwname}:{cstage}/");
        let copied = backend.cp(&[pub_dot.as_os_str(), OsStr::new(&copy_dest)]);
        if copied.is_err() {
            rollback(backend, &created_links, &cstage);
            return Err(mk_err(
                GatewayApplyProgress::PreCommit,
                Some(layout),
                generation_opt.clone(),
                GatewayApplyErrorKind::CopyGroups,
            ));
        }
    }

    // Owned key/op/arg triples — `BatchSpec` borrows its key and
    // arg, so the strings must outlive every spec that references
    // them (the loop-local `format!`s cannot).
    let mut stg_owned: Vec<(String, BatchOp, String)> = Vec::new();
    let mut pub_owned: Vec<(String, BatchOp, String)> = Vec::new();
    let mut new_owned: Vec<(String, BatchOp, String)> = Vec::new();
    for (si, group) in bundle.groups.iter().enumerate() {
        let staged = format!("{cstage}/{}", group.basename);
        let path = format!("{cfgdir}/{}", group.basename);
        for (suffix, op) in [
            ("l", BatchOp::Symlink),
            ("f", BatchOp::RegularFile),
            ("h", BatchOp::Sha256),
        ] {
            stg_owned.push((format!("v{si}.{suffix}"), op, staged.clone()));
        }
        for (suffix, op) in [
            ("l", BatchOp::Symlink),
            ("e", BatchOp::Exists),
            ("f", BatchOp::RegularFile),
            ("h", BatchOp::Sha256),
        ] {
            pub_owned.push((format!("p{si}.{suffix}"), op, path.clone()));
        }
    }
    fn to_spec(entry: &(String, BatchOp, String)) -> BatchSpec<'_> {
        BatchSpec {
            key: entry.0.as_str(),
            op: entry.1,
            arg: &entry.2,
        }
    }
    let stg_spec: Vec<BatchSpec<'_>> = stg_owned.iter().map(to_spec).collect();
    let pub_spec: Vec<BatchSpec<'_>> = pub_owned.iter().map(to_spec).collect();
    let probe_resp = if bundle.groups.is_empty() {
        None
    } else {
        let mut specs = stg_spec.clone();
        specs.extend(pub_spec.iter().copied());
        Some(run_gw_batch(backend, &gwname, &specs))
    };
    if let Some(resp) = &probe_resp {
        for (si, group) in bundle.groups.iter().enumerate() {
            let staged_ok = resp.rc(&format!("v{si}.l")) == BatchRc::One
                && resp.rc(&format!("v{si}.f")) == BatchRc::Zero
                && resp.rc(&format!("v{si}.h")) == BatchRc::Zero
                && resp.payload(&format!("v{si}.h")) == group.sha256_hex;
            if !staged_ok {
                rollback(backend, &created_links, &cstage);
                return Err(mk_err(
                    GatewayApplyProgress::PreCommit,
                    Some(layout),
                    generation_opt.clone(),
                    GatewayApplyErrorKind::StagedFileVerify,
                ));
            }
        }
        for (pi, group) in bundle.groups.iter().enumerate() {
            let path = format!("{cfgdir}/{}", group.basename);
            match resp.rc(&format!("p{pi}.l")) {
                BatchRc::Zero => {
                    rollback(backend, &created_links, &cstage);
                    return Err(mk_err(
                        GatewayApplyProgress::PreCommit,
                        Some(layout),
                        generation_opt.clone(),
                        GatewayApplyErrorKind::PublishTargetNonRegular {
                            name: group.basename.clone(),
                            path,
                        },
                    ));
                }
                BatchRc::One => {}
                BatchRc::ProbeError => {
                    rollback(backend, &created_links, &cstage);
                    return Err(mk_err(
                        GatewayApplyProgress::PreCommit,
                        Some(layout),
                        generation_opt.clone(),
                        GatewayApplyErrorKind::DeployedProbe { op: "-L" },
                    ));
                }
            }
            match resp.rc(&format!("p{pi}.e")) {
                BatchRc::Zero => {
                    if resp.rc(&format!("p{pi}.f")) == BatchRc::One {
                        rollback(backend, &created_links, &cstage);
                        return Err(mk_err(
                            GatewayApplyProgress::PreCommit,
                            Some(layout),
                            generation_opt.clone(),
                            GatewayApplyErrorKind::PublishTargetNonRegular {
                                name: group.basename.clone(),
                                path,
                            },
                        ));
                    }
                    if resp.rc(&format!("p{pi}.f")) != BatchRc::Zero {
                        rollback(backend, &created_links, &cstage);
                        return Err(mk_err(
                            GatewayApplyProgress::PreCommit,
                            Some(layout),
                            generation_opt.clone(),
                            GatewayApplyErrorKind::DeployedProbe { op: "-f" },
                        ));
                    }
                    if resp.rc(&format!("p{pi}.h")) != BatchRc::Zero
                        || resp.payload(&format!("p{pi}.h")) != group.sha256_hex
                    {
                        rollback(backend, &created_links, &cstage);
                        return Err(mk_err(
                            GatewayApplyProgress::PreCommit,
                            Some(layout),
                            generation_opt.clone(),
                            GatewayApplyErrorKind::PublishByteMismatch {
                                name: group.basename.clone(),
                            },
                        ));
                    }
                }
                // Absent target: publish with the no-clobber link,
                // and append to the created set ONLY after rc 0
                // (EGL-417).
                BatchRc::One => {
                    let linked = backend.exec(
                        &gwname,
                        &[
                            OsStr::new("ln"),
                            OsStr::new("-T"),
                            OsStr::new(&format!("{cstage}/{}", group.basename)),
                            OsStr::new(&path),
                        ],
                        None,
                    );
                    match linked {
                        Ok(out) if out.is_success() => {
                            let ni = created_links.len();
                            created_links.push(group.basename.clone());
                            new_owned.push((format!("q{ni}.l"), BatchOp::Symlink, path.clone()));
                            new_owned.push((
                                format!("q{ni}.f"),
                                BatchOp::RegularFile,
                                path.clone(),
                            ));
                            new_owned.push((format!("q{ni}.h"), BatchOp::Sha256, path.clone()));
                        }
                        _ => {
                            rollback(backend, &created_links, &cstage);
                            return Err(mk_err(
                                GatewayApplyProgress::PreCommit,
                                Some(layout),
                                generation_opt.clone(),
                                GatewayApplyErrorKind::NoClobberLink,
                            ));
                        }
                    }
                }
                BatchRc::ProbeError => {
                    rollback(backend, &created_links, &cstage);
                    return Err(mk_err(
                        GatewayApplyProgress::PreCommit,
                        Some(layout),
                        generation_opt.clone(),
                        GatewayApplyErrorKind::DeployedProbe { op: "-e" },
                    ));
                }
            }
        }
    }
    if !created_links.is_empty() {
        let new_spec: Vec<BatchSpec<'_>> = new_owned.iter().map(to_spec).collect();
        let resp = run_gw_batch(backend, &gwname, &new_spec);
        for (ni, name) in created_links.iter().enumerate() {
            let suffix = name.rsplit('.').next().unwrap_or_default();
            let ok = resp.rc(&format!("q{ni}.l")) == BatchRc::One
                && resp.rc(&format!("q{ni}.f")) == BatchRc::Zero
                && resp.rc(&format!("q{ni}.h")) == BatchRc::Zero
                && resp.payload(&format!("q{ni}.h")) == suffix;
            if !ok {
                rollback(backend, &created_links, &cstage);
                return Err(mk_err(
                    GatewayApplyProgress::PreCommit,
                    Some(layout),
                    generation_opt.clone(),
                    GatewayApplyErrorKind::PublishedFileVerify,
                ));
            }
        }
    }

    // EGL-395: stage the candidate and parse exactly those bytes
    // (`egresslock:6964-7133`).
    let candidate_copy = backend.cp(&[
        stage.candidate_path().as_os_str(),
        OsStr::new(&format!("{gwname}:{cstage}/squid.conf")),
    ]);
    if candidate_copy.is_err() {
        rollback(backend, &created_links, &cstage);
        return Err(mk_err(
            GatewayApplyProgress::PreCommit,
            Some(layout),
            generation_opt.clone(),
            GatewayApplyErrorKind::CopyCandidate,
        ));
    }
    let cand_path = format!("{cstage}/squid.conf");
    let tgt_path = format!("{cfgdir}/squid.conf");
    let spec_cand = [
        BatchSpec {
            key: "cand.l",
            op: BatchOp::Symlink,
            arg: &cand_path,
        },
        BatchSpec {
            key: "cand.f",
            op: BatchOp::RegularFile,
            arg: &cand_path,
        },
        BatchSpec {
            key: "cand.h",
            op: BatchOp::Sha256,
            arg: &cand_path,
        },
        BatchSpec {
            key: "tgt.l",
            op: BatchOp::Symlink,
            arg: &tgt_path,
        },
        BatchSpec {
            key: "tgt.e",
            op: BatchOp::Exists,
            arg: &tgt_path,
        },
        BatchSpec {
            key: "tgt.f",
            op: BatchOp::RegularFile,
            arg: &tgt_path,
        },
        BatchSpec {
            key: "tgt.h",
            op: BatchOp::Sha256,
            arg: &tgt_path,
        },
    ];
    let resp = run_gw_batch(backend, &gwname, &spec_cand);
    let cand_ok = resp.rc("cand.l") == BatchRc::One
        && resp.rc("cand.f") == BatchRc::Zero
        && resp.rc("cand.h") == BatchRc::Zero
        && resp.payload("cand.h") == generation;
    if !cand_ok {
        rollback(backend, &created_links, &cstage);
        return Err(mk_err(
            GatewayApplyProgress::PreCommit,
            Some(layout),
            generation_opt.clone(),
            GatewayApplyErrorKind::StagedCandidateVerify,
        ));
    }
    match resp.rc("tgt.l") {
        BatchRc::Zero => {
            rollback(backend, &created_links, &cstage);
            return Err(mk_err(
                GatewayApplyProgress::PreCommit,
                Some(layout),
                generation_opt.clone(),
                GatewayApplyErrorKind::TargetSymlink {
                    path: tgt_path.clone(),
                },
            ));
        }
        BatchRc::One => {}
        BatchRc::ProbeError => {
            rollback(backend, &created_links, &cstage);
            return Err(mk_err(
                GatewayApplyProgress::PreCommit,
                Some(layout),
                generation_opt.clone(),
                GatewayApplyErrorKind::DeployedProbe { op: "-L" },
            ));
        }
    };
    let old_generation = match resp.rc("tgt.e") {
        BatchRc::Zero => {
            if resp.rc("tgt.f") == BatchRc::One {
                rollback(backend, &created_links, &cstage);
                return Err(mk_err(
                    GatewayApplyProgress::PreCommit,
                    Some(layout),
                    generation_opt.clone(),
                    GatewayApplyErrorKind::TargetNonRegular {
                        path: tgt_path.clone(),
                    },
                ));
            }
            if resp.rc("tgt.f") != BatchRc::Zero {
                rollback(backend, &created_links, &cstage);
                return Err(mk_err(
                    GatewayApplyProgress::PreCommit,
                    Some(layout),
                    generation_opt.clone(),
                    GatewayApplyErrorKind::DeployedProbe { op: "-f" },
                ));
            }
            match resp.generation_value("tgt") {
                Some(GenerationState::Present(hash)) => Some(hash),
                Some(GenerationState::ProvablyAbsent) => None,
                None => {
                    rollback(backend, &created_links, &cstage);
                    return Err(mk_err(
                        GatewayApplyProgress::PreCommit,
                        Some(layout),
                        generation_opt.clone(),
                        GatewayApplyErrorKind::TargetUnreadable {
                            path: tgt_path.clone(),
                        },
                    ));
                }
            }
        }
        BatchRc::One => None,
        BatchRc::ProbeError => {
            rollback(backend, &created_links, &cstage);
            return Err(mk_err(
                GatewayApplyProgress::PreCommit,
                Some(layout),
                generation_opt.clone(),
                GatewayApplyErrorKind::DeployedProbe { op: "-e" },
            ));
        }
    };

    // `squid -k parse` on the staged bytes — its own direct exec,
    // never a batch record, never retried (EGL-283 keeps the
    // multi-line stderr detail).
    let parse_out = backend.exec(
        &gwname,
        &[
            OsStr::new("squid"),
            OsStr::new("-k"),
            OsStr::new("parse"),
            OsStr::new("-f"),
            OsStr::new(&cand_path),
        ],
        None,
    );
    match &parse_out {
        Ok(out) if out.is_success() => {}
        Ok(out) => {
            rollback(backend, &created_links, &cstage);
            return Err(mk_err(
                GatewayApplyProgress::PreCommit,
                Some(layout),
                generation_opt.clone(),
                GatewayApplyErrorKind::ParseRejected {
                    detail: combined_output(out),
                },
            ));
        }
        Err(err) => {
            rollback(backend, &created_links, &cstage);
            return Err(mk_err(
                GatewayApplyProgress::PreCommit,
                Some(layout),
                generation_opt.clone(),
                GatewayApplyErrorKind::ParseRejected {
                    detail: failure_detail(err),
                },
            ));
        }
    }

    // EGL-782: disarm the caller's signal-time pre-image restore
    // immediately before dispatching the publication script. Once the
    // rename may be in flight, a signal must leave the revoked
    // allowlist in place (the backup stays as the recovery artifact),
    // never restore the pre-image.
    on_before_publish();

    // EGL-515: the publication script (best-effort witness unlink +
    // `mv -T` + stage sweep on success). A lost client result still
    // takes the unknown-outcome path.
    let publish = backend.exec(
        &gwname,
        &[
            OsStr::new("bash"),
            OsStr::new("-c"),
            OsStr::new(GW_PUBLISH_SCRIPT),
            OsStr::new("egl515-publish"),
            OsStr::new(&format!("{cfgdir}/.egresslock-activated")),
            OsStr::new(&cand_path),
            OsStr::new(&tgt_path),
            OsStr::new(&cstage),
        ],
        None,
    );
    let mv_rc = match &publish {
        Ok(out) if out.is_success() => Some(0),
        Ok(out) => out.status_code,
        Err(_) => None,
    };

    // Publication proof: `gw_publish_read` once on rc 0, else 5
    // re-reads on the 200ms cadence.
    let mut published = false;
    let mut read = gw_publish_read(backend, &gwname, &tgt_path, &[]);
    if mv_rc == Some(0) {
        published = matches!(
            read.generation,
            Some(GenerationState::Present(ref h)) if *h == generation
        );
    } else {
        for _ in 0..5 {
            read = gw_publish_read(backend, &gwname, &tgt_path, &[]);
            if matches!(
                read.generation,
                Some(GenerationState::Present(ref h)) if *h == generation
            ) {
                published = true;
                break;
            }
            std::thread::sleep(policy.quiescence_interval);
        }
    }

    // EGL-395 quiescence: a rename that lost its client result
    // either landed (visible in the deployed bytes) or provably did
    // not (stage gone AND the deployed generation is the OLD one /
    // provably absent). Only that proof rolls back pre-commit.
    if mv_rc != Some(0) && !published {
        let swept = backend
            .exec(
                &gwname,
                &[OsStr::new("rm"), OsStr::new("-rf"), OsStr::new(&cstage)],
                None,
            )
            .map(|out| out.is_success())
            .unwrap_or(false);
        if swept {
            let spec = [
                BatchSpec {
                    key: "stage.e",
                    op: BatchOp::Exists,
                    arg: &cstage,
                },
                BatchSpec {
                    key: "stage.l",
                    op: BatchOp::Symlink,
                    arg: &cstage,
                },
            ];
            let resp = gw_publish_read(backend, &gwname, &tgt_path, &spec);
            let rc_of = |key: &str| {
                resp.extra_rcs
                    .iter()
                    .find(|(k, _)| k == key)
                    .map_or(BatchRc::ProbeError, |(_, rc)| *rc)
            };
            let stage_gone = rc_of("stage.e") == BatchRc::One && rc_of("stage.l") == BatchRc::One;
            if stage_gone {
                // EGL-515 parity (`egresslock:7067-7074`): in the
                // Bash reference every `gw_publish_read` call refreshes
                // `GW_READ_GEN` *and* `GW_READ_IDENT_OK`, so a rename
                // that lands at the sweep is proven published and
                // stat-identified by this same batch window. The
                // EGL-394 F1 capture below must read the identity from
                // the window that proved publication — not from the
                // stale pre-sweep re-read loop.
                let generation_state = resp.generation.clone();
                match generation_state {
                    Some(GenerationState::Present(ref h)) if *h == generation => {
                        published = true;
                        read = resp;
                    }
                    Some(GenerationState::ProvablyAbsent) if old_generation.is_none() => {
                        // Proven pre-publication: the old config was
                        // absent and the candidate did not land.
                        rollback(backend, &created_links, "");
                        return Err(mk_err(
                            GatewayApplyProgress::PreCommit,
                            Some(layout),
                            generation_opt.clone(),
                            GatewayApplyErrorKind::SwapFailedPreCommit,
                        ));
                    }
                    Some(GenerationState::Present(ref h)) if Some(h) == old_generation.as_ref() => {
                        rollback(backend, &created_links, "");
                        return Err(mk_err(
                            GatewayApplyProgress::PreCommit,
                            Some(layout),
                            generation_opt.clone(),
                            GatewayApplyErrorKind::SwapFailedPreCommit,
                        ));
                    }
                    _ => {}
                }
            }
        }
    }

    if !published {
        // EGL-395 S-P4: never restore the source, never own a
        // pre-existing gateway, best-effort stage removal.
        let _ = backend.exec(
            &gwname,
            &[OsStr::new("rm"), OsStr::new("-rf"), OsStr::new(&cstage)],
            None,
        );
        return Err(mk_err(
            GatewayApplyProgress::PublicationUnknown,
            Some(layout),
            generation_opt.clone(),
            GatewayApplyErrorKind::PublicationUnknown,
        ));
    }

    // EGL-394 F1: the stat identity captured with the publication
    // proof. A failed capture is committed-but-unactivated (the
    // gateway IS owned — the Bash marks it before the die).
    if read.ident.is_none() {
        on_own_gateway(&gwname);
        let _ = backend.exec(
            &gwname,
            &[OsStr::new("rm"), OsStr::new("-rf"), OsStr::new(&cstage)],
            None,
        );
        return Err(mk_err(
            GatewayApplyProgress::CommittedUnactivated,
            Some(layout),
            generation_opt.clone(),
            GatewayApplyErrorKind::PublicationIdentUnreadable,
        ));
    }
    let conf_ident = read.ident.unwrap_or_default();
    let lost_note = mv_rc != Some(0);

    // EGL-217 R2: the committed transition — ownership fires at
    // exactly `GW_APPLY_COMMITTED=1; ensure_own` (`:7113`).
    on_own_gateway(&gwname);
    if lost_note {
        let _ = backend.exec(
            &gwname,
            &[OsStr::new("rm"), OsStr::new("-rf"), OsStr::new(&cstage)],
            None,
        );
    }
    drop(stage);

    // EGL-394: activation. `disallow` forces the restart so
    // revocation severs established tunnels.
    let mut notes: Vec<String> = Vec::new();
    let activation = activate_published(
        backend,
        &gwname,
        cfgdir,
        port,
        &generation,
        &conf_ident,
        request.force_restart,
        policy,
        &mut notes,
    )
    .map_err(|(kind, problem)| {
        mk_err(
            GatewayApplyProgress::CommittedUnactivated,
            Some(layout),
            generation_opt.clone(),
            match kind {
                ActivationFailure::Unhealthy(cause) => {
                    GatewayApplyErrorKind::ActivationUnhealthy { cause }
                }
                ActivationFailure::Mismatch => GatewayApplyErrorKind::ActivationMismatch {
                    problem: problem.unwrap_or_else(|| {
                        "the running instance is not the deployed configuration".to_owned()
                    }),
                },
            },
        )
    })?;

    // EGL-395 S-P6: a lost rename result that landed — report the
    // activation that actually ran.
    if lost_note {
        let verb = match activation {
            GatewayActivationKind::Reloaded => "reloaded",
            _ => "restarted",
        };
        notes.push(format!(
            "gateway: note: podman reported an error while publishing the configuration, but \
             the deployed configuration matches the new bytes; the apply continued and {verb} \
             the running gateway to activate it."
        ));
    }

    Ok(GatewayApplyOutcome {
        bound: BoundGatewayState {
            layout,
            generation_sha256: generation,
            conf_stat_ident: conf_ident,
        },
        activation,
        notes_and_warnings: notes,
    })
}

/// The activation tail's failure shapes.
enum ActivationFailure {
    /// The activation health check failed; `Some` carries the runtime's
    /// own restart-command failure detail (EGL-702 F4).
    Unhealthy(Option<String>),
    Mismatch,
}

/// The activation half (`egresslock:7134-7270`): warm `SIGHUP`
/// reload with the `cache.log` witness + `EGL-394 F2/H2` terminal
/// guards, mid-reload restart handling, and the cold fallback with
/// its exact warnings.
#[allow(clippy::too_many_arguments)]
fn activate_published<B: RuntimeBackend>(
    backend: &B,
    gwname: &str,
    cfgdir: &str,
    port: u16,
    generation: &str,
    conf_ident: &str,
    force_restart: bool,
    policy: &GatewayApplyPolicy,
    notes: &mut Vec<String>,
) -> Result<GatewayActivationKind, (ActivationFailure, Option<String>)> {
    let port_str = port.to_string();
    let mut reload_attempted = false;
    let mut reload_wait = false;
    let mut problem = String::new();
    let mut started_before = String::new();
    let mut baseline: Option<CacheLogBaseline> = None;

    if !force_restart {
        // EGL-515: the warm gate (liveness + PID 1 argv) and the
        // pre-signal cache.log baseline ride one batch.
        let spec = [
            BatchSpec {
                key: "gate.probe",
                op: BatchOp::TcpProbe,
                arg: &port_str,
            },
            BatchSpec {
                key: "gate.argv",
                op: BatchOp::Pid1ReloadArgv,
                arg: cfgdir,
            },
            BatchSpec {
                key: "pre.b",
                op: BatchOp::CacheLogBaseline,
                arg: "/var/log/squid/cache.log",
            },
        ];
        let resp = run_gw_batch(backend, gwname, &spec);
        let gate_ok =
            resp.rc("gate.probe") == BatchRc::Zero && resp.rc("gate.argv") == BatchRc::Zero;
        if gate_ok {
            started_before = backend
                .inspect_format(gwname, "{{.State.StartedAt}}")
                .unwrap_or_default();
            if !started_before.is_empty() {
                match parse_reload_baseline(&resp, "pre.b") {
                    Some(b) => {
                        baseline = Some(b);
                        reload_attempted = true;
                        if gw_signal(backend, gwname, "HUP") {
                            reload_wait = true;
                        } else {
                            problem = "the reload signal failed".to_owned();
                        }
                    }
                    None => {
                        reload_attempted = true;
                        problem =
                            "the gateway cache log could not be read before the reload".to_owned();
                    }
                }
            } else {
                problem = "the gateway start time could not be read".to_owned();
            }
            if !reload_wait {
                // No signal was sent because a pre-signal read failed:
                // the restart that follows is unexpected on the warm
                // path. This stays INSIDE the `gate_ok` arm: a cold /
                // bootstrap instance (gate.argv != 0) takes the normal
                // legacy restart silently, never the reload-fallback
                // warning with its empty `()` problem
                // (`egresslock:7158-7191`).
                reload_attempted = true;
            }
        }
    }

    let mut reloaded = false;
    if reload_wait {
        let mut terminal = false;
        let mut restarted_during = false;
        for _ in 0..policy.activation_attempts {
            if !gw_running(backend, gwname) {
                break;
            }
            let now_started = backend
                .inspect_format(gwname, "{{.State.StartedAt}}")
                .unwrap_or_default();
            if !now_started.is_empty() && now_started != started_before {
                restarted_during = true;
                problem = "the gateway restarted while the reload was being checked".to_owned();
                break;
            }
            let Some(b) = &baseline else { break };
            match gw_reload_log_ok(backend, gwname, cfgdir, b, &started_before) {
                ReloadCheck::Ok => {
                    match active_deployed_ok(
                        backend,
                        gwname,
                        cfgdir,
                        Some(generation),
                        Some(conf_ident),
                        Some(port),
                    ) {
                        Ok(()) => {
                            reloaded = true;
                            break;
                        }
                        Err((_, true)) => {
                            problem = format!(
                                "the gateway did not answer on port {port} after the reload"
                            );
                        }
                        Err((p, false)) => {
                            problem = p;
                            terminal = true;
                        }
                    }
                }
                ReloadCheck::Problem(p) => problem = p,
                ReloadCheck::Terminal(p) => {
                    problem = p;
                    terminal = true;
                }
            }
            if terminal {
                break;
            }
            std::thread::sleep(policy.activation_interval);
        }
        if reloaded {
            return Ok(GatewayActivationKind::Reloaded);
        }
        if restarted_during {
            // The container restarted under us: wait for the new
            // instance and prove IT holds the candidate (F3).
            wait_healthy(backend, gwname, port, policy);
            if !(gw_running(backend, gwname) && gw_probe(backend, gwname, port)) {
                return Err((ActivationFailure::Unhealthy(None), None));
            }
            if active_deployed_ok(
                backend,
                gwname,
                cfgdir,
                Some(generation),
                Some(conf_ident),
                None,
            )
            .is_ok()
            {
                notes.push(
                    "warn: the gateway restarted while applying the config — proxied \
                     connections through it may have dropped; the new config is active and \
                     verified."
                        .to_owned(),
                );
                return Ok(GatewayActivationKind::RestartedAfterReloadAttempt);
            }
        }
    }

    // The cold fallback: restart, wait for health, prove the
    // deployed state. A restart that reports failure has not activated
    // anything (frozen `rt_restart` rc aborts the apply): the old
    // instance may still be running its previous live config, so
    // treating the failure as harmless and continuing to the health
    // wait would misreport the mismatch instead of the committed-
    // unactivated state (EGL-702; S-P5).
    if let Err(err) = backend.restart(gwname, policy.restart_grace_secs) {
        // Keep the runtime's own wording: the frozen engine's
        // `rt_restart` leaves podman's stderr on the terminal before
        // the health die, and the operator needs that cause.
        return Err((
            ActivationFailure::Unhealthy(Some(format!(
                "the restart failed: {}",
                failure_detail(&err)
            ))),
            None,
        ));
    }
    wait_healthy(backend, gwname, port, policy);
    if !(gw_running(backend, gwname) && gw_probe(backend, gwname, port)) {
        return Err((ActivationFailure::Unhealthy(None), None));
    }
    if let Err((p, _)) = active_deployed_ok(
        backend,
        gwname,
        cfgdir,
        Some(generation),
        Some(conf_ident),
        None,
    ) {
        return Err((ActivationFailure::Mismatch, Some(p)));
    }
    if reload_attempted {
        notes.push(format!(
            "warn: could not confirm the gateway reloaded {cfgdir}/squid.conf \
             ({problem}); restarting the gateway to apply the config — proxied connections \
             through it may drop."
        ));
        return Ok(GatewayActivationKind::RestartedAfterReloadAttempt);
    }
    Ok(GatewayActivationKind::RestartedCold)
}

/// Wait out the health budget (`gw_running && gw_probe`).
fn wait_healthy<B: RuntimeBackend>(
    backend: &B,
    gwname: &str,
    port: u16,
    policy: &GatewayApplyPolicy,
) {
    for _ in 0..policy.activation_attempts {
        if gw_running(backend, gwname) && gw_probe(backend, gwname, port) {
            break;
        }
        std::thread::sleep(policy.activation_interval);
    }
}

/// `gw_running` parity: the running-container oracle (an unreadable
/// list reads as not-running; the disclosure path owns its own
/// third state).
fn gw_running<B: RuntimeBackend>(backend: &B, gwname: &str) -> bool {
    backend
        .ps_names(false, None)
        .map(|names| names.iter().any(|n| n == gwname))
        .unwrap_or(false)
}

/// `gw_probe` parity (`egresslock:7502-7508`): the direct loopback
/// TCP-connect liveness probe (never the image HEALTHCHECK state).
fn gw_probe<B: RuntimeBackend>(backend: &B, gwname: &str, port: u16) -> bool {
    let script = format!("exec 3<>/dev/tcp/127.0.0.1/{port}");
    backend
        .exec(
            gwname,
            &[OsStr::new("bash"), OsStr::new("-c"), OsStr::new(&script)],
            None,
        )
        .map(|out| out.is_success())
        .unwrap_or(false)
}

/// `gw_signal` parity: signal the container's PID 1 (the daemon is
/// PID 1 — `squid -k` is unreliable there, `egresslock:6531-6545`).
fn gw_signal<B: RuntimeBackend>(backend: &B, gwname: &str, signal: &str) -> bool {
    let script = format!("kill -{signal} 1");
    backend
        .exec(
            gwname,
            &[OsStr::new("bash"), OsStr::new("-c"), OsStr::new(&script)],
            None,
        )
        .map(|out| out.is_success())
        .unwrap_or(false)
}

// --- publication proof (EGL-515 + EGL-394 F1) -----------------------------

/// One `gw_publish_read` answer: the deployed generation (proved
/// shapes only) and the `%d:%i %s %z` stat identity when it read
/// cleanly alongside a present generation.
#[derive(Clone, PartialEq, Eq, Debug, Default)]
pub(crate) struct PublishRead {
    /// `Some(Present(hash))` / `Some(ProvablyAbsent)` — `None` is
    /// unproved (never "absent").
    pub generation: Option<GenerationState>,
    /// The stat identity, valid-shaped only, and only when the
    /// generation is present.
    pub ident: Option<String>,
    /// The rc of every EXTRA spec, keyed as given — the stage-sweep
    /// probe (`stage.e` / `stage.l`) shares the same read window.
    pub extra_rcs: Vec<(String, BatchRc)>,
}

/// `gw_publish_read` parity (`egresslock:6086-6114`): the generation
/// triple plus `post.i` identity in one batch window, with the
/// caller's extra specs sharing the window.
pub(crate) fn gw_publish_read<B: RuntimeBackend>(
    backend: &B,
    gwname: &str,
    path: &str,
    extra: &[BatchSpec<'_>],
) -> PublishRead {
    let mut specs: Vec<BatchSpec<'_>> = extra.to_vec();
    specs.push(BatchSpec {
        key: "post.h",
        op: BatchOp::Sha256,
        arg: path,
    });
    specs.push(BatchSpec {
        key: "post.e",
        op: BatchOp::Exists,
        arg: path,
    });
    specs.push(BatchSpec {
        key: "post.l",
        op: BatchOp::Symlink,
        arg: path,
    });
    specs.push(BatchSpec {
        key: "post.i",
        op: BatchOp::StatIdent,
        arg: path,
    });
    let resp = run_gw_batch(backend, gwname, &specs);
    let Some(generation) = resp.generation_value("post") else {
        return PublishRead::default();
    };
    let extra_rcs = extra
        .iter()
        .map(|s| (s.key.to_owned(), resp.rc(s.key)))
        .collect();
    let ident = match &generation {
        GenerationState::Present(_) if resp.rc("post.i") == BatchRc::Zero => {
            let raw = resp.payload("post.i");
            if is_stat_ident(raw) {
                Some(raw.to_owned())
            } else {
                None
            }
        }
        _ => None,
    };
    PublishRead {
        generation: Some(generation),
        ident,
        extra_rcs,
    }
}

/// `^[0-9]+:[0-9]+ [0-9]+ .+$` — the `%d:%i %s %z` stat identity
/// shape (`GW_READ_IDENT` / `GW_APPLY_CONF_IDENT`).
pub(crate) fn is_stat_ident(raw: &str) -> bool {
    let mut fields = raw.splitn(3, ' ');
    let devino = fields.next().unwrap_or_default();
    let size = fields.next().unwrap_or_default();
    let rest = fields.next().unwrap_or_default();
    let devino_ok = devino
        .split_once(':')
        .map(|(d, i)| {
            !d.is_empty()
                && !i.is_empty()
                && d.bytes().all(|b| b.is_ascii_digit())
                && i.bytes().all(|b| b.is_ascii_digit())
        })
        .unwrap_or(false);
    devino_ok && !size.is_empty() && size.bytes().all(|b| b.is_ascii_digit()) && !rest.is_empty()
}

// --- the reload proof (EGL-394 F2 / H2) ----------------------------------

/// The pre-signal `cache.log` baseline (`gw_reload_pre_parse`
/// parity, `egresslock:6117-6151`).
#[derive(Clone, PartialEq, Eq, Debug, Default)]
pub(crate) struct CacheLogBaseline {
    /// `dev:ino`.
    pub ident: String,
    /// The pre-signal size.
    pub size: u64,
    /// The fixed-prefix length actually hashed (≤ 4096).
    pub prefix_len: u64,
    /// The fixed-prefix SHA-256 (empty when the log was empty).
    pub prefix: Option<String>,
}

/// Parse one batch `B` record into the reload baseline. `None` maps
/// to the named problem "the gateway cache log could not be read
/// before the reload" — a failed read is never an empty/matching
/// prefix.
pub(crate) fn parse_reload_baseline(
    resp: &crate::batch::BatchResponse,
    key: &str,
) -> Option<CacheLogBaseline> {
    if resp.rc(key) != BatchRc::Zero {
        return None;
    }
    let payload = resp.payload(key);
    let mut fields = payload.splitn(3, ' ');
    let ident = fields.next().unwrap_or_default();
    let size = fields.next().unwrap_or_default();
    let hash = fields.next().unwrap_or_default();
    let ident_ok = ident
        .split_once(':')
        .map(|(d, i)| {
            !d.is_empty()
                && !i.is_empty()
                && d.bytes().all(|b| b.is_ascii_digit())
                && i.bytes().all(|b| b.is_ascii_digit())
        })
        .unwrap_or(false);
    let size_ok = !size.is_empty() && size.bytes().all(|b| b.is_ascii_digit());
    if !ident_ok || !size_ok {
        return None;
    }
    let size: u64 = size.parse().ok()?;
    let prefix_len = size.min(4096);
    let prefix = if prefix_len > 0 {
        if hash.len() == 64 && hash.bytes().all(|b| b.is_ascii_hexdigit()) {
            Some(hash.to_owned())
        } else {
            return None;
        }
    } else {
        None
    };
    Some(CacheLogBaseline {
        ident: ident.to_owned(),
        size,
        prefix_len,
        prefix,
    })
}

/// One `gw_reload_log_ok` answer.
#[derive(Clone, PartialEq, Eq, Debug)]
pub(crate) enum ReloadCheck {
    /// The witness named the config on the same stream — the reload
    /// is confirmed.
    Ok,
    /// A retryable problem (the next poll may still confirm).
    Problem(String),
    /// Terminal for this attempt (`EGL-394 F2`): the poll must stop
    /// claiming the same attempt can still confirm.
    Terminal(String),
}

/// `gw_reload_log_ok` parity (`egresslock:6553-6647`): the
/// `GW_RELOAD_SCRIPT` window — s1 stat, fixed-prefix hash, witness
/// tail, H2 re-stat — plus the `StartedAt` re-check. A shrunken,
/// replaced, or prefix-changing log is TERMINAL.
#[allow(clippy::too_many_arguments)]
pub(crate) fn gw_reload_log_ok<B: RuntimeBackend>(
    backend: &B,
    gwname: &str,
    cfgdir: &str,
    baseline: &CacheLogBaseline,
    started_before: &str,
) -> ReloadCheck {
    let read_after = "the gateway cache log could not be read after the reload";
    let plen = baseline.prefix_len.to_string();
    let before = baseline.size.to_string();
    let prefix = baseline.prefix.clone().unwrap_or_default();
    let argv = [
        OsStr::new("bash"),
        OsStr::new("-c"),
        OsStr::new(GW_RELOAD_SCRIPT),
        OsStr::new("egl515-reload"),
        OsStr::new("post"),
        OsStr::new(&baseline.ident),
        OsStr::new(&before),
        OsStr::new(&plen),
        OsStr::new(&prefix),
        OsStr::new(cfgdir),
    ];
    let out = match backend.exec(gwname, &argv, None) {
        Ok(out) if out.is_success() => String::from_utf8_lossy(&out.stdout).into_owned(),
        _ => return ReloadCheck::Problem(read_after.to_owned()),
    };
    let keys = ["s1", "p", "t", "w1", "w2", "s2"];
    let resp = crate::batch::parse_batch_output(&keys, &out);
    if resp.rc("s1") != BatchRc::Zero {
        return ReloadCheck::Problem(read_after.to_owned());
    }
    let stat = resp.payload("s1");
    let mut fields = stat.splitn(2, ' ');
    let ident = fields.next().unwrap_or_default();
    let after = fields.next().unwrap_or_default();
    let shape_ok = ident
        .split_once(':')
        .map(|(d, i)| {
            !d.is_empty()
                && !i.is_empty()
                && d.bytes().all(|b| b.is_ascii_digit())
                && i.bytes().all(|b| b.is_ascii_digit())
        })
        .unwrap_or(false)
        && !after.is_empty()
        && after.bytes().all(|b| b.is_ascii_digit());
    if !shape_ok {
        return ReloadCheck::Problem(read_after.to_owned());
    }
    if ident != baseline.ident {
        return ReloadCheck::Terminal(
            "the gateway cache log was replaced during the reload".to_owned(),
        );
    }
    let after_size: u64 = after.parse().unwrap_or(u64::MAX);
    if after_size < baseline.size {
        return ReloadCheck::Terminal(
            "the gateway cache log was rotated during the reload".to_owned(),
        );
    }
    if baseline.prefix_len > 0 {
        if resp.rc("p") != BatchRc::Zero
            || resp.payload("p").len() != 64
            || !resp.payload("p").bytes().all(|b| b.is_ascii_hexdigit())
        {
            return ReloadCheck::Problem(read_after.to_owned());
        }
        if resp.payload("p") != baseline.prefix.as_deref().unwrap_or_default() {
            return ReloadCheck::Terminal(
                "the gateway cache log changed during the reload".to_owned(),
            );
        }
    }
    if resp.rc("t") != BatchRc::Zero {
        return ReloadCheck::Problem(read_after.to_owned());
    }
    // EGL-394 H2: re-assert the stream identity after the witness
    // read, inside the same window.
    if resp.rc("s2") != BatchRc::Zero {
        return ReloadCheck::Problem(read_after.to_owned());
    }
    let post = resp.payload("s2");
    let mut post_fields = post.splitn(2, ' ');
    let post_ident = post_fields.next().unwrap_or_default();
    let post_size = post_fields.next().unwrap_or_default();
    let post_shape_ok = post_ident
        .split_once(':')
        .map(|(d, i)| {
            !d.is_empty()
                && !i.is_empty()
                && d.bytes().all(|b| b.is_ascii_digit())
                && i.bytes().all(|b| b.is_ascii_digit())
        })
        .unwrap_or(false)
        && !post_size.is_empty()
        && post_size.bytes().all(|b| b.is_ascii_digit());
    if !post_shape_ok {
        return ReloadCheck::Problem(read_after.to_owned());
    }
    if post_ident != ident {
        return ReloadCheck::Terminal(
            "the gateway cache log was replaced during the reload".to_owned(),
        );
    }
    let post_size_num: u64 = post_size.parse().unwrap_or(u64::MAX);
    if post_size_num < baseline.size {
        return ReloadCheck::Terminal(
            "the gateway cache log was rotated during the reload".to_owned(),
        );
    }
    if resp.rc("w1") == BatchRc::ProbeError || resp.rc("w2") == BatchRc::ProbeError {
        return ReloadCheck::Problem(read_after.to_owned());
    }
    if resp.rc("w1") != BatchRc::Zero || resp.rc("w2") != BatchRc::Zero {
        return ReloadCheck::Problem(format!(
            "the gateway log did not name {cfgdir}/squid.conf after the reload"
        ));
    }
    let now_started = backend
        .inspect_format(gwname, "{{.State.StartedAt}}")
        .unwrap_or_default();
    if now_started.is_empty() || now_started != started_before {
        return ReloadCheck::Problem(
            "the gateway restarted while the reload was being checked".to_owned(),
        );
    }
    ReloadCheck::Ok
}

/// `gw_active_deployed_ok` parity (`egresslock:6591-6635`): one
/// batch window for PID 1 argv + generation + stat identity (+ the
/// loopback probe when `port` is given). `Err((problem, true))` is
/// retryable (the probe failed); `Err((problem, false))` is a
/// terminal deployed-state mismatch.
#[allow(clippy::too_many_arguments)]
pub(crate) fn active_deployed_ok<B: RuntimeBackend>(
    backend: &B,
    gwname: &str,
    cfgdir: &str,
    generation: Option<&str>,
    conf_ident: Option<&str>,
    port: Option<u16>,
) -> Result<(), (String, bool)> {
    let port_str = port.map(|p| p.to_string());
    let conf_arg = format!("{cfgdir}/squid.conf");
    let mut specs = vec![
        BatchSpec {
            key: "argv",
            op: BatchOp::Pid1ReloadArgv,
            arg: cfgdir,
        },
        BatchSpec {
            key: "active.h",
            op: BatchOp::Sha256,
            arg: &conf_arg,
        },
        BatchSpec {
            key: "active.e",
            op: BatchOp::Exists,
            arg: &conf_arg,
        },
        BatchSpec {
            key: "active.l",
            op: BatchOp::Symlink,
            arg: &conf_arg,
        },
        BatchSpec {
            key: "active.i",
            op: BatchOp::StatIdent,
            arg: &conf_arg,
        },
    ];
    if let Some(port_str) = &port_str {
        specs.push(BatchSpec {
            key: "active.probe",
            op: BatchOp::TcpProbe,
            arg: port_str,
        });
    }
    let resp = run_gw_batch(backend, gwname, &specs);
    if port.is_some() && resp.rc("active.probe") != BatchRc::Zero {
        // A failed probe is retryable, never a terminal mismatch.
        return Err(("the gateway did not answer on port".to_owned(), true));
    }
    if resp.rc("argv") != BatchRc::Zero {
        return Err((
            format!("PID 1 is not Squid started on {cfgdir}/squid.conf"),
            false,
        ));
    }
    if let Some(want) = generation {
        match resp.generation_value("active") {
            Some(GenerationState::Present(got)) if got == want => {}
            Some(GenerationState::ProvablyAbsent) | None => {
                return Err((
                    format!("the deployed {cfgdir}/squid.conf could not be read"),
                    false,
                ));
            }
            Some(GenerationState::Present(_)) => {
                return Err((
                    format!(
                        "the deployed {cfgdir}/squid.conf is not the candidate this run published"
                    ),
                    false,
                ));
            }
        }
    }
    if let Some(want) = conf_ident {
        let ident = resp.payload("active.i");
        if resp.rc("active.i") != BatchRc::Zero || !is_stat_ident(ident) {
            return Err((
                format!("the deployed {cfgdir}/squid.conf could not be inspected"),
                false,
            ));
        }
        if ident != want {
            return Err((
                format!(
                    "the deployed {cfgdir}/squid.conf changed after the running gateway loaded it"
                ),
                false,
            ));
        }
    }
    Ok(())
}

// --- candidate compilation ----------------------------------------------

/// Scan + compile the Squid bundle (`gw_generate_config` parity —
/// the EGL-677 pure compiler). `Err(Some(named))` carries the
/// scan's own `Error:` line for verbatim replay.
fn compile_bundle(
    request: &GatewayApplyRequest<'_>,
    cfgdir: &str,
) -> Result<SquidBundle, Option<String>> {
    let parsed = parse_proxy_allowlist(
        request.allowlist_bytes,
        &request.profile.name,
        request.allowlist_src_display,
    )
    .map_err(|e| Some(e.render()))?;
    let folded: Vec<egl_model::policy::AllowEntry> =
        parsed.into_iter().map(|entry| entry.entry).collect();
    compile_squid_bundle(
        request.profile,
        request.allowlist_src_display,
        cfgdir,
        &folded,
        request.gw_dns,
    )
    .map_err(|e: CompileError| Some(e.to_string()))
}

/// Every `"<cfgdir>/allowlist.…"` reference in the config text,
/// deduped (`grep -oE` + `sort -u` parity; order preserved by first
/// occurrence).
fn quoted_allowlist_refs(conf: &str, cfgdir: &str) -> Vec<String> {
    let mut refs: Vec<String> = Vec::new();
    let mut rest = conf;
    let needle = format!("\"{cfgdir}/allowlist.");
    while let Some(pos) = rest.find(&needle) {
        let after = &rest[pos + needle.len()..];
        let end = after
            .find('"')
            .map(|i| after[..i].to_owned())
            .unwrap_or_default();
        let name = end.trim_end_matches('"').to_owned();
        let full = format!("{cfgdir}/allowlist.{name}");
        if !refs.contains(&full) {
            refs.push(full);
        }
        rest = &rest[pos + needle.len() + name.len()..];
    }
    refs
}

/// `^allowlist\.(domains|p[1-9][0-9]{0,4})\.[0-9a-f]{64}$` — the
/// content-addressed group-name shape.
pub(crate) fn is_content_addressed_group_name(name: &str) -> bool {
    let Some(rest) = name.strip_prefix("allowlist.") else {
        return false;
    };
    let Some((kind, sha)) = rest.rsplit_once('.') else {
        return false;
    };
    let kind_ok = kind == "domains" || {
        match kind.strip_prefix('p') {
            Some(digits) => {
                (1..=5).contains(&digits.len())
                    && digits.as_bytes()[0].is_ascii_digit()
                    && digits.as_bytes()[0] != b'0'
                    && digits.bytes().all(|b| b.is_ascii_digit())
            }
            None => false,
        }
    };
    kind_ok
        && sha.len() == 64
        && sha
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn publish_and_reload_scripts_match_the_frozen_markers() {
        assert!(GW_PUBLISH_SCRIPT.starts_with("# EGL-515 publish v1\n"));
        assert!(GW_PUBLISH_SCRIPT.contains("mv -T -- \"$src\" \"$dst\""));
        assert!(GW_RELOAD_SCRIPT.starts_with("# EGL-515 reload-read v1\n"));
        assert!(GW_RELOAD_SCRIPT.contains("\"Reconfiguring Squid Cache\""));
        assert!(GW_RELOAD_SCRIPT
            .contains("\"Processing Configuration File: $cfgdir/squid.conf (depth 0)\""));
    }

    #[test]
    fn layouts_render_their_cfgdirs() {
        assert_eq!(
            GatewayLayout::Egresslock.as_cfgdir(),
            "/etc/squid/egresslock"
        );
        assert_eq!(GatewayLayout::AgentLegacy.as_cfgdir(), "/etc/squid/agent");
    }

    #[test]
    fn stat_ident_shape_is_exact() {
        assert!(is_stat_ident(
            "6:7 1234 2026-11-30 01:02:03.456789000 +0000"
        ));
        assert!(!is_stat_ident("6:7 1234"));
        assert!(!is_stat_ident("6 1234 tail"));
        assert!(!is_stat_ident("a:7 1234 tail"));
        assert!(!is_stat_ident("6:7 x tail"));
    }

    #[test]
    fn content_addressed_names_match_the_bash_shape() {
        let sha = "a".repeat(64);
        // The two accepted shapes.
        assert!(is_content_addressed_group_name(&format!(
            "allowlist.domains.{sha}"
        )));
        assert!(is_content_addressed_group_name(&format!(
            "allowlist.p443.{sha}"
        )));
        assert!(is_content_addressed_group_name(&format!(
            "allowlist.p1.{sha}"
        )));
        assert!(is_content_addressed_group_name(&format!(
            "allowlist.p65535.{sha}"
        )));
        // Port digit shapes the Bash regex refuses.
        assert!(!is_content_addressed_group_name(&format!(
            "allowlist.p0.{sha}"
        )));
        assert!(!is_content_addressed_group_name(&format!(
            "allowlist.p064436.{sha}"
        )));
        assert!(!is_content_addressed_group_name(&format!(
            "allowlist.p655356.{sha}"
        )));
        // Kind, case, suffix length, and separator deviations.
        assert!(!is_content_addressed_group_name(&format!(
            "allowlist.hosts.{sha}"
        )));
        assert!(!is_content_addressed_group_name(&format!(
            "allowlist.Domains.{sha}"
        )));
        assert!(!is_content_addressed_group_name("allowlist.domains.short"));
        assert!(!is_content_addressed_group_name(&format!(
            "allowlist/domains/{sha}"
        )));
        assert!(!is_content_addressed_group_name(&format!(
            "Allowlist.domains.{sha}"
        )));
    }

    #[test]
    fn quoted_refs_extract_deduped_cfgdir_refs() {
        let conf = "acl a dstdomain -n \"/etc/squid/egresslock/allowlist.domains.X\"\n\
                    acl b dstdomain -n \"/etc/squid/egresslock/allowlist.p443.Y\"\n\
                    acl a2 dstdomain -n \"/etc/squid/egresslock/allowlist.domains.X\"\n";
        let refs = quoted_allowlist_refs(conf, "/etc/squid/egresslock");
        assert_eq!(
            refs,
            vec![
                "/etc/squid/egresslock/allowlist.domains.X".to_owned(),
                "/etc/squid/egresslock/allowlist.p443.Y".to_owned(),
            ]
        );
    }

    #[test]
    fn gw_running_reads_an_unreadable_container_list_as_not_running() {
        use crate::backend::RuntimeError;
        use crate::mock::{MockBackend, MockOp, MockValue};

        // N6: a failed `ps` is never "running" — the disclosure path
        // owns its own third state.
        let mock = MockBackend::new();
        mock.set_op_responder(Box::new(|op| match op {
            MockOp::PsNames { .. } => Some(MockValue::Err(RuntimeError::TimedOut {
                limit: std::time::Duration::from_secs(1),
                killed_after_grace: false,
            })),
            _ => None,
        }));
        assert!(!gw_running(&mock, "egresslock-gateway-main"));

        // Control: the same oracle does report a listed container.
        let mock = MockBackend::new();
        mock.set_op_responder(Box::new(|op| match op {
            MockOp::PsNames { .. } => Some(MockValue::StrList(vec![
                "egresslock-gateway-main".to_owned()
            ])),
            _ => None,
        }));
        assert!(gw_running(&mock, "egresslock-gateway-main"));
    }
}
