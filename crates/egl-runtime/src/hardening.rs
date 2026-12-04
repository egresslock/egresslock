//! The `CVE-2026-94603` checkpoint-annotation preflight and the live
//! PID-1 hardening oracle (EGL-681 P2/D2, port of
//! `egresslock:1599-1618, 1819-1907`).
//!
//! Two fail-closed named guards (EGL-206):
//! - **D2a — [`preflight_checkpoint_image`]:** on affected Podman
//!   ranges an image carrying the annotation
//!   `io.podman.annotations.checkpoint.runtime.name` is interpreted
//!   as a container checkpoint and `podman run` silently discards
//!   `--cap-drop=all` / `--security-opt=no-new-privileges`. The
//!   preflight refuses such an image before EVERY kit-owned run. A
//!   missing image never reaches `run` (R-EGL-206-2 #1): the anchor's
//!   `PullIfMissing` policy pulls it first (the refusal stays
//!   preventative on first-create), the gateway's `RequireLocal`
//!   policy fails closed naming the local store.
//! - **D2b — the live caps oracle:** hardening is read from the
//!   container's PID 1 (`/proc/1/status` via `exec cat`), never from
//!   `podman inspect` (which reports what was requested, not what
//!   was applied). [`assert_kit_caps_or_remove`] (EGL-208)
//!   force-removes a container whose live hardening is wrong BEFORE
//!   returning the error — a `--restart=always` container under the
//!   gateway MAC+IP firewall exemption is never left running.
//!
//! Kit image resolution (EGL-66-D2 pinned anchor digest, ARC-59-D1
//! flag-shaped refusal, EGL-491 once-per-name discard warning) lives
//! here too: nothing in this module reads the process environment —
//! the caller owns the gate value and passes each hook explicitly.
//!
//! Documented deltas from the frozen Bash text:
//! - A literal `<no value>` from the annotation template is stripped
//!   before the emptiness check (real Podman's `index` on a map
//!   prints the empty string; the Bash `:1841` emptiness check would
//!   misreport a Go-template `<no value>` as a checkpoint annotation
//!   — same refusal either way, clearer cause here).
//! - NOT a delta: the preflight refusals below read `anchor image
//!   image '…'` / `gateway image image '…'` because the Bash callers
//!   pass a label already ending in "image" (`:2339`, `:7717`,
//!   `:7780`) and the template appends another (`:1833` …). The
//!   doubled word is the verbatim operator-text baseline this port
//!   pins; the EGL-603 P4 wording polish (deferred) is the ticket
//!   that de-duplicates it across engine and pins.

use std::ffi::OsStr;
use std::fmt;

use crate::backend::{RuntimeBackend, RuntimeError};
use crate::context::IgnoredHookTracker;

/// The digest-pinned anchor image (EGL-66-D2 / EGL-384): the
/// multi-arch OCI index digest of `alpine:3.22` — never a floating
/// third-party tag the engine would pull on demand.
pub const DEFAULT_ANCHOR_IMAGE: &str =
    "docker.io/library/alpine:3.22@sha256:14358309a308569c32bdc37e2e0e9694be33a9d99e68afb0f5ff33cc1f695dce";

/// The kit-built gateway image tag (built by `build-gateway`, never
/// pulled).
pub const DEFAULT_GW_IMAGE: &str = "localhost/egresslock-gateway:latest";

/// The Go template that reads the checkpoint-annotation
/// (CVE-2026-94603 / GHSA-2cvf-wqm6-wr9g).
pub const CHECKPOINT_ANNOTATION_FORMAT: &str =
    "{{index .Annotations \"io.podman.annotations.checkpoint.runtime.name\"}}";

/// Which kit image a caller is resolving.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum KitImageKind {
    /// The anchor's image (`EGRESSLOCK_ANCHOR_IMAGE`).
    Anchor,
    /// The gateway's image (`EGRESSLOCK_GW_IMAGE`).
    Gateway,
}

impl KitImageKind {
    /// The test-harness override variable (ARC-59 / EGL-491).
    #[must_use]
    pub const fn var_name(self) -> &'static str {
        match self {
            Self::Anchor => "EGRESSLOCK_ANCHOR_IMAGE",
            Self::Gateway => "EGRESSLOCK_GW_IMAGE",
        }
    }

    /// The pinned production default.
    #[must_use]
    pub const fn default_image(self) -> &'static str {
        match self {
            Self::Anchor => DEFAULT_ANCHOR_IMAGE,
            Self::Gateway => DEFAULT_GW_IMAGE,
        }
    }
}

/// Resolution refusals for a kit image.
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum ImageResolveError {
    /// A non-empty override that starts with `-` is a flag-shaped
    /// token in `podman run ... "<image>"` (ARC-59-D1).
    FlagShaped {
        /// The override variable name.
        var: String,
        /// The rejected value.
        value: String,
    },
}

impl fmt::Display for ImageResolveError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::FlagShaped { var, value } => {
                write!(f, "{var} value must not start with '-' (got '{value}')")
            }
        }
    }
}

impl std::error::Error for ImageResolveError {}

/// Resolve one kit image (the `anchor_image` / `gw_image` pair,
/// `egresslock:1599-1618, 5256-5266`).
///
/// In kit test mode a non-empty `env_val` wins — after the
/// ARC-59-D1 flag-shape refusal. In production the override is
/// discarded with the EGL-491 once-per-name warning (returned, never
/// printed here) and the pinned default applies. The value is never
/// echoed into the warning (it may be an untrusted string).
pub fn resolve_kit_image(
    kind: KitImageKind,
    kit_test_mode: bool,
    env_val: Option<&OsStr>,
    hooks: &mut IgnoredHookTracker,
) -> Result<(String, Option<String>), ImageResolveError> {
    if kit_test_mode {
        if let Some(value) = env_val.filter(|v| !v.is_empty()) {
            let value = value.to_string_lossy();
            if value.starts_with('-') {
                return Err(ImageResolveError::FlagShaped {
                    var: kind.var_name().to_owned(),
                    value: value.into_owned(),
                });
            }
            return Ok((value.into_owned(), None));
        }
    }
    let warning = hooks.check_var(kit_test_mode, kind.var_name(), env_val);
    Ok((kind.default_image().to_owned(), warning))
}

/// What [`preflight_checkpoint_image`] does with a missing image.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum MissingImagePolicy {
    /// Fail closed naming the local store (the gateway's image is
    /// locally built by `build-gateway`, never pulled).
    RequireLocal,
    /// Pull it first so the refusal stays preventative on
    /// first-create (R-EGL-206-2 #1 — the anchor's digest-pinned
    /// fallback would otherwise reach `podman run` unpulled).
    PullIfMissing,
}

/// The named `CVE-2026-94603` refusals plus the EGL-208 caps
/// assertion, each with the Bash operator wording.
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum HardeningError {
    /// The image is missing from the local store and the policy
    /// forbids pulling it.
    ImageMissingLocal {
        /// The human label (`"anchor image"` / `"gateway image"`).
        label: String,
        /// The image ref.
        image: String,
    },
    /// The pull the `PullIfMissing` policy attempted failed.
    ImagePullFailed {
        /// The human label.
        label: String,
        /// The image ref.
        image: String,
    },
    /// The checkpoint-annotation inspect itself failed.
    ImageInspectFailed {
        /// The human label.
        label: String,
        /// The image ref.
        image: String,
    },
    /// The image carries the checkpoint annotation — refusing to run
    /// it is the upstream workaround.
    CheckpointAnnotated {
        /// The human label.
        label: String,
        /// The image ref.
        image: String,
    },
    /// The composed EGL-208 assertion (caps problem + the removal
    /// outcome, already formatted).
    CapsAssert {
        /// The full operator message.
        message: String,
    },
}

impl fmt::Display for HardeningError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ImageMissingLocal { label, image } => write!(
                f,
                "{label} image '{image}' is missing from the local store \
                 (checkpoint-annotation preflight, CVE-2026-94603, fail closed); provide a local \
                 image that is not checkpoint-annotated"
            ),
            Self::ImagePullFailed { label, image } => write!(
                f,
                "{label} image '{image}' is not in the local store and pulling it failed \
                 (checkpoint-annotation preflight, CVE-2026-94603, fail closed); pull it \
                 manually ('podman pull {image}') and re-run ensure"
            ),
            Self::ImageInspectFailed { label, image } => write!(
                f,
                "{label} image '{image}' could not be inspected for the checkpoint annotation \
                 (CVE-2026-94603, fail closed); provide an image that is not \
                 checkpoint-annotated"
            ),
            Self::CheckpointAnnotated { label, image } => write!(
                f,
                "{label} image '{image}' carries the container-checkpoint annotation \
                 'io.podman.annotations.checkpoint.runtime.name' — Podman can interpret it as a \
                 checkpoint and silently discard requested sandbox flags such as --cap-drop=all \
                 (CVE-2026-94603 / GHSA-2cvf-wqm6-wr9g); refusing to run it. Replace the image \
                 (upstream workaround: reject images carrying the checkpoint annotation)"
            ),
            Self::CapsAssert { message } => f.write_str(message),
        }
    }
}

impl std::error::Error for HardeningError {}

/// The live hardening state of a kit container's PID 1 (EGL-206-D2b
/// / EGL-208). `Unreadable` is a NAMED state, never a skip: an
/// unreadable container is never blessed.
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum KitCapsState {
    /// `CapEff` is all-zero and `NoNewPrivs` is `1`.
    Ok,
    /// `CapEff` is not all-zero — the launch-time `--cap-drop=all`
    /// did not take effect.
    BadCapEff(String),
    /// `NoNewPrivs` is not `1` — the launch-time
    /// `--security-opt=no-new-privileges` did not take effect.
    BadNoNewPrivs(String),
    /// The read or the parse failed; the string is the named reason.
    Unreadable(String),
}

impl KitCapsState {
    /// Classify an already-extracted, non-empty `(CapEff,
    /// NoNewPrivs)` pair — the shared tail of the live read and the
    /// EGL-515 batch `C` record.
    #[must_use]
    pub fn from_caps_pair(caps: &str, nnp: &str) -> Self {
        // `^0+$` parity: only an all-zero spelling passes.
        if caps.is_empty() || !caps.bytes().all(|b| b == b'0') {
            return Self::BadCapEff(caps.to_owned());
        }
        if nnp != "1" {
            return Self::BadNoNewPrivs(nnp.to_owned());
        }
        Self::Ok
    }
}

/// Parse PID 1's `/proc/1/status` for the `CapEff`/`NoNewPrivs` pair
/// (`kit_caps_state` parity, `egresslock:1852-1873` — a pure line
/// scan; `CapBnd`/`CapPrm`/`CapInh` stay non-zero under
/// `--cap-drop=all`, so only `CapEff` is asserted).
#[must_use]
pub fn parse_proc_status_caps(raw: &str) -> KitCapsState {
    if raw.is_empty() {
        return KitCapsState::Unreadable(
            "podman exec cat /proc/1/status failed or returned no output".to_owned(),
        );
    }
    let mut caps: Option<&str> = None;
    let mut nnp: Option<&str> = None;
    for line in raw.lines() {
        if let Some(rest) = line.strip_prefix("CapEff:") {
            if caps.is_none() {
                caps = rest.split_whitespace().next();
            }
        } else if let Some(rest) = line.strip_prefix("NoNewPrivs:") {
            if nnp.is_none() {
                nnp = rest.split_whitespace().next();
            }
        }
    }
    match (caps, nnp) {
        (Some(caps), Some(nnp)) if !caps.is_empty() && !nnp.is_empty() => {
            KitCapsState::from_caps_pair(caps, nnp)
        }
        _ => KitCapsState::Unreadable(
            "CapEff/NoNewPrivs lines missing from /proc/1/status".to_owned(),
        ),
    }
}

/// Read the live caps state straight from the container
/// (`rt_exec <ctr> cat /proc/1/status`) — the start/verify oracle.
#[must_use]
pub fn read_live_caps_state<B: RuntimeBackend>(backend: &B, container: &str) -> KitCapsState {
    let out = backend.exec(
        container,
        &[OsStr::new("cat"), OsStr::new("/proc/1/status")],
        None,
    );
    match out {
        Ok(out) if out.is_success() && !out.stdout.is_empty() => {
            parse_proc_status_caps(&String::from_utf8_lossy(&out.stdout))
        }
        _ => KitCapsState::Unreadable(
            "podman exec cat /proc/1/status failed or returned no output".to_owned(),
        ),
    }
}

/// One named fail-closed message per state — the same words on the
/// ensure refusal and the verify report (`kit_caps_problem_msg`
/// parity, `egresslock:1877-1887`). `Ok` never reaches here; it
/// renders as the empty string.
#[must_use]
pub fn format_caps_problem(label: &str, container: &str, state: &KitCapsState) -> String {
    match state {
        KitCapsState::Ok => String::new(),
        KitCapsState::BadCapEff(caps) => format!(
            "{label} container '{container}' CapEff is '{caps}' (expected all-zero) — the \
             launch-time --cap-drop=all did not take effect (CVE-2026-94603 flag-discard class); \
             replace the container/image"
        ),
        KitCapsState::BadNoNewPrivs(nnp) => format!(
            "{label} container '{container}' NoNewPrivs is '{nnp}' (expected 1) — the \
             launch-time --security-opt=no-new-privileges did not take effect (CVE-2026-94603 \
             flag-discard class); replace the container/image"
        ),
        KitCapsState::Unreadable(why) => format!(
            "{label} container '{container}' hardening state unreadable ({why}) — failing closed \
             (CVE-2026-94603); override images must provide 'cat' for the /proc/1/status read"
        ),
    }
}

/// The runtime failure's own wording for an operator message.
fn failure_detail(err: &RuntimeError) -> String {
    let stderr = err.stderr_detail();
    if stderr.is_empty() {
        err.to_string()
    } else {
        stderr.to_owned()
    }
}

/// The start-path assertion (EGL-208, `assert_kit_caps` parity,
/// `egresslock:1896-1907`): die named on any non-ok state — and
/// FIRST force-remove the container, so a `--restart=always`
/// container with bad hardening is never left running under the
/// gateway MAC+IP exemption. `rm -f` defeats the restart policy and
/// frees name/IPAM; a failed removal keeps the manual-command hint.
pub fn assert_kit_caps_or_remove<B: RuntimeBackend>(
    backend: &B,
    container: &str,
    label: &str,
) -> Result<(), HardeningError> {
    let state = read_live_caps_state(backend, container);
    if state == KitCapsState::Ok {
        return Ok(());
    }
    let problem = format_caps_problem(label, container, &state);
    match backend.rm_force(container) {
        Ok(()) => Err(HardeningError::CapsAssert {
            message: format!("{problem}; removed container '{container}' (rm -f)"),
        }),
        Err(rmerr) => Err(HardeningError::CapsAssert {
            message: format!(
                "{problem}; removal failed: {rm_detail} — container '{container}' could not be \
                 removed and may still be running; remove it manually: 'podman rm -f {container}'",
                rm_detail = failure_detail(&rmerr)
            ),
        }),
    }
}

/// Refuse a checkpoint-annotated image before every kit-owned run
/// (`refuse_checkpoint_image` parity, EGL-206-D2a,
/// `egresslock:1829-1843`).
///
/// Existence first (R-EGL-206-2 #1 — a missing image does not fail
/// at `run`, podman pulls on demand): `RequireLocal` fails closed
/// naming the local store, `PullIfMissing` pulls and fails closed
/// naming the manual pull. Then the annotation inspect — only an
/// EMPTY value passes; any non-empty value (or a failed inspect)
/// refuses the image.
pub fn preflight_checkpoint_image<B: RuntimeBackend>(
    backend: &B,
    image: &str,
    label: &str,
    policy: MissingImagePolicy,
) -> Result<(), HardeningError> {
    // A failed probe is not a pass: the Bash `if ! rt_image_exists`
    // treated every failure as missing, and so does this.
    let exists = backend.image_exists(image).unwrap_or_default();
    if !exists {
        match policy {
            MissingImagePolicy::RequireLocal => {
                return Err(HardeningError::ImageMissingLocal {
                    label: label.to_owned(),
                    image: image.to_owned(),
                });
            }
            MissingImagePolicy::PullIfMissing => {
                if backend.image_pull(image).is_err() {
                    return Err(HardeningError::ImagePullFailed {
                        label: label.to_owned(),
                        image: image.to_owned(),
                    });
                }
            }
        }
    }
    let annotation = match backend.image_inspect_format(image, CHECKPOINT_ANNOTATION_FORMAT) {
        Ok(raw) => raw,
        Err(_) => {
            return Err(HardeningError::ImageInspectFailed {
                label: label.to_owned(),
                image: image.to_owned(),
            });
        }
    };
    // Real Podman's `index` on a map prints the empty string for a
    // missing key; strip a Go-template `<no value>` before the
    // emptiness check (see the module deltas).
    let annotation = annotation.strip_prefix("<no value>").unwrap_or(&annotation);
    if !annotation.is_empty() {
        return Err(HardeningError::CheckpointAnnotated {
            label: label.to_owned(),
            image: image.to_owned(),
        });
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mock::{MockBackend, MockOp, MockValue};

    fn exec_stdout(body: &str) -> MockValue {
        MockValue::Output(crate::backend::CommandOutput {
            status_code: Some(0),
            stdout: body.as_bytes().to_vec(),
            stderr: Vec::new(),
        })
    }

    #[test]
    fn defaults_are_the_pinned_digest_and_the_local_gateway_tag() {
        assert_eq!(
            DEFAULT_ANCHOR_IMAGE,
            "docker.io/library/alpine:3.22@sha256:14358309a308569c32bdc37e2e0e9694be33a9d99e68afb0f5ff33cc1f695dce"
        );
        assert!(DEFAULT_ANCHOR_IMAGE.contains("@sha256:"));
        assert_eq!(DEFAULT_GW_IMAGE, "localhost/egresslock-gateway:latest");
        assert_eq!(KitImageKind::Anchor.var_name(), "EGRESSLOCK_ANCHOR_IMAGE");
        assert_eq!(KitImageKind::Gateway.var_name(), "EGRESSLOCK_GW_IMAGE");
        assert_eq!(KitImageKind::Anchor.default_image(), DEFAULT_ANCHOR_IMAGE);
        assert_eq!(KitImageKind::Gateway.default_image(), DEFAULT_GW_IMAGE);
    }

    #[test]
    fn resolve_kit_image_honors_test_mode_overrides_and_refuses_flag_shapes() {
        let mut hooks = IgnoredHookTracker::default();

        // test mode: a non-empty override wins.
        let (img, warn) = resolve_kit_image(
            KitImageKind::Anchor,
            true,
            Some(OsStr::new("localhost/test-anchor:1")),
            &mut hooks,
        )
        .unwrap();
        assert_eq!(img, "localhost/test-anchor:1");
        assert!(warn.is_none());

        // ARC-59-D1: a leading '-' is a flag-shaped token in
        // `podman run ... "<image>"`.
        let err = resolve_kit_image(
            KitImageKind::Gateway,
            true,
            Some(OsStr::new("-evil")),
            &mut hooks,
        )
        .unwrap_err();
        assert_eq!(
            err.to_string(),
            "EGRESSLOCK_GW_IMAGE value must not start with '-' (got '-evil')"
        );

        // an empty override is absent (the default applies).
        let (img, warn) = resolve_kit_image(
            KitImageKind::Gateway,
            true,
            Some(OsStr::new("")),
            &mut hooks,
        )
        .unwrap();
        assert_eq!(img, DEFAULT_GW_IMAGE);
        assert!(warn.is_none());
    }

    #[test]
    fn resolve_kit_image_discards_prod_overrides_with_one_warning_per_name() {
        let mut hooks = IgnoredHookTracker::default();
        // production: the override is discarded, the pinned default
        // applies, and the EGL-491 warning names the variable once —
        // never the value.
        let (img, warn) = resolve_kit_image(
            KitImageKind::Anchor,
            false,
            Some(OsStr::new("secret-anchor")),
            &mut hooks,
        )
        .unwrap();
        assert_eq!(img, DEFAULT_ANCHOR_IMAGE);
        let warn = warn.expect("the discard warning is returned");
        assert_eq!(
            warn,
            "Warning: EGRESSLOCK_ANCHOR_IMAGE is set but ignored: it is a test-harness override \
             and requires EGRESSLOCK_KIT_ALLOW_NON_ROOT=1; the production default applies."
        );
        assert!(!warn.contains("secret-anchor"));
        // once per name — the second discard is silent.
        let (_, warn) = resolve_kit_image(
            KitImageKind::Anchor,
            false,
            Some(OsStr::new("secret-anchor")),
            &mut hooks,
        )
        .unwrap();
        assert!(warn.is_none());
        // the gateway name is a separate warning.
        let (_, warn) = resolve_kit_image(
            KitImageKind::Gateway,
            false,
            Some(OsStr::new("x")),
            &mut hooks,
        )
        .unwrap();
        assert!(warn.is_some());
    }

    fn preflight_backend(exists: bool, pull_ok: bool, annotation: &str) -> MockBackend {
        let mock = MockBackend::new();
        let annotation = annotation.to_owned();
        mock.set_op_responder(Box::new(move |op| match op {
            MockOp::ImageExists { .. } => Some(MockValue::Bool(exists)),
            MockOp::ImagePull { .. } => Some(if pull_ok {
                MockValue::Void
            } else {
                MockValue::Err(RuntimeError::CommandFailed {
                    command: "podman pull".to_owned(),
                    status_code: Some(125),
                    stderr: "registry unreachable".to_owned(),
                })
            }),
            MockOp::ImageInspectFormat { format, .. } => {
                assert_eq!(format, CHECKPOINT_ANNOTATION_FORMAT);
                Some(MockValue::Str(annotation.clone()))
            }
            _ => None,
        }));
        mock
    }

    #[test]
    fn preflight_requires_local_and_refuses_missing() {
        let mock = preflight_backend(false, true, "");
        let err = preflight_checkpoint_image(
            &mock,
            DEFAULT_GW_IMAGE,
            "gateway image",
            MissingImagePolicy::RequireLocal,
        )
        .unwrap_err();
        assert_eq!(
            err.to_string(),
            format!(
                "gateway image image '{img}' is missing from the local store (checkpoint-annotation \
                 preflight, CVE-2026-94603, fail closed); provide a local image that is not \
                 checkpoint-annotated",
                img = DEFAULT_GW_IMAGE
            )
        );
        // RequireLocal never pulls.
        assert!(!mock.calls().iter().any(|c| c.starts_with("image_pull")));
    }

    #[test]
    fn preflight_pulls_when_missing_and_names_a_failed_pull() {
        // the anchor's first-create path: pull, then inspect clean.
        let mock = preflight_backend(false, true, "");
        assert!(preflight_checkpoint_image(
            &mock,
            DEFAULT_ANCHOR_IMAGE,
            "anchor image",
            MissingImagePolicy::PullIfMissing
        )
        .is_ok());
        assert!(mock.calls().iter().any(|c| c == "image_pull docker.io/library/alpine:3.22@sha256:14358309a308569c32bdc37e2e0e9694be33a9d99e68afb0f5ff33cc1f695dce"));

        // a failed pull dies named.
        let mock = preflight_backend(false, false, "");
        let err = preflight_checkpoint_image(
            &mock,
            DEFAULT_ANCHOR_IMAGE,
            "anchor image",
            MissingImagePolicy::PullIfMissing,
        )
        .unwrap_err();
        assert_eq!(
            err.to_string(),
            format!(
                "anchor image image '{img}' is not in the local store and pulling it failed \
                 (checkpoint-annotation preflight, CVE-2026-94603, fail closed); pull it manually \
                 ('podman pull {img}') and re-run ensure",
                img = DEFAULT_ANCHOR_IMAGE
            )
        );
    }

    #[test]
    fn preflight_refuses_checkpoint_annotated_images_and_failed_inspects() {
        // any non-empty annotation refuses the image.
        let mock = preflight_backend(true, true, "criu-runtime");
        let err = preflight_checkpoint_image(
            &mock,
            DEFAULT_GW_IMAGE,
            "gateway image",
            MissingImagePolicy::RequireLocal,
        )
        .unwrap_err();
        assert_eq!(
            err.to_string(),
            format!(
                "gateway image image '{img}' carries the container-checkpoint annotation \
                 'io.podman.annotations.checkpoint.runtime.name' — Podman can interpret it as a \
                 checkpoint and silently discard requested sandbox flags such as --cap-drop=all \
                 (CVE-2026-94603 / GHSA-2cvf-wqm6-wr9g); refusing to run it. Replace the image \
                 (upstream workaround: reject images carrying the checkpoint annotation)",
                img = DEFAULT_GW_IMAGE
            )
        );

        // a failed inspect fails closed too.
        let mock = MockBackend::new();
        mock.set_op_responder(Box::new(|op| match op {
            MockOp::ImageExists { .. } => Some(MockValue::Bool(true)),
            MockOp::ImageInspectFormat { .. } => {
                Some(MockValue::Err(RuntimeError::CommandFailed {
                    command: "podman image inspect".to_owned(),
                    status_code: Some(125),
                    stderr: "no such image".to_owned(),
                }))
            }
            _ => None,
        }));
        let err = preflight_checkpoint_image(
            &mock,
            DEFAULT_GW_IMAGE,
            "gateway image",
            MissingImagePolicy::RequireLocal,
        )
        .unwrap_err();
        assert_eq!(
            err.to_string(),
            format!(
                "gateway image image '{img}' could not be inspected for the checkpoint annotation \
                 (CVE-2026-94603, fail closed); provide an image that is not \
                 checkpoint-annotated",
                img = DEFAULT_GW_IMAGE
            )
        );

        // a Go-template `<no value>` is stripped and passes.
        let mock = preflight_backend(true, true, "<no value>");
        assert!(preflight_checkpoint_image(
            &mock,
            DEFAULT_GW_IMAGE,
            "gateway image",
            MissingImagePolicy::RequireLocal
        )
        .is_ok());
    }

    #[test]
    fn preflight_treats_a_failed_existence_probe_as_missing() {
        // rc 125 (broken store) must not masquerade as present.
        let mock = MockBackend::new();
        mock.set_op_responder(Box::new(|op| match op {
            MockOp::ImageExists { .. } => Some(MockValue::Err(RuntimeError::CommandFailed {
                command: "podman image exists".to_owned(),
                status_code: Some(125),
                stderr: "socket closed".to_owned(),
            })),
            _ => None,
        }));
        assert!(matches!(
            preflight_checkpoint_image(
                &mock,
                DEFAULT_GW_IMAGE,
                "gateway image",
                MissingImagePolicy::RequireLocal
            )
            .unwrap_err(),
            HardeningError::ImageMissingLocal { .. }
        ));
    }

    #[test]
    fn parse_proc_status_caps_matches_the_bash_vocabulary() {
        // ok: CapEff all-zero, NoNewPrivs 1.
        let ok =
            "Name:\tsleep\nCapEff:\t0000000000000000\nCapBnd:\t000001ffffffffff\nNoNewPrivs:\t1\n";
        assert_eq!(parse_proc_status_caps(ok), KitCapsState::Ok);
        // non-zero CapEff (only CapEff is asserted; CapBnd stays
        // non-zero under --cap-drop=all).
        let bad = "CapEff:\t0000000000000005\nNoNewPrivs:\t1\n";
        assert_eq!(
            parse_proc_status_caps(bad),
            KitCapsState::BadCapEff("0000000000000005".to_owned())
        );
        // NoNewPrivs not 1.
        let nnp = "CapEff:\t0\nNoNewPrivs:\t0\n";
        assert_eq!(
            parse_proc_status_caps(nnp),
            KitCapsState::BadNoNewPrivs("0".to_owned())
        );
        // missing lines — named unreadable, never a skip.
        assert_eq!(
            parse_proc_status_caps("Name:\tsleep\n"),
            KitCapsState::Unreadable(
                "CapEff/NoNewPrivs lines missing from /proc/1/status".to_owned()
            )
        );
        assert_eq!(
            parse_proc_status_caps("CapEff:\t\nNoNewPrivs:\t\n"),
            KitCapsState::Unreadable(
                "CapEff/NoNewPrivs lines missing from /proc/1/status".to_owned()
            )
        );
        // empty read.
        assert_eq!(
            parse_proc_status_caps(""),
            KitCapsState::Unreadable(
                "podman exec cat /proc/1/status failed or returned no output".to_owned()
            )
        );
    }

    #[test]
    fn caps_problem_messages_name_state_and_remedy() {
        assert_eq!(format_caps_problem("anchor", "c", &KitCapsState::Ok), "");
        assert_eq!(
            format_caps_problem(
                "anchor",
                "egresslock-anchor-main",
                &KitCapsState::BadCapEff("0000000000000005".to_owned())
            ),
            "anchor container 'egresslock-anchor-main' CapEff is '0000000000000005' (expected \
             all-zero) — the launch-time --cap-drop=all did not take effect (CVE-2026-94603 \
             flag-discard class); replace the container/image"
        );
        assert_eq!(
            format_caps_problem(
                "gateway",
                "egresslock-gateway-main",
                &KitCapsState::BadNoNewPrivs("0".to_owned())
            ),
            "gateway container 'egresslock-gateway-main' NoNewPrivs is '0' (expected 1) — the \
             launch-time --security-opt=no-new-privileges did not take effect (CVE-2026-94603 \
             flag-discard class); replace the container/image"
        );
        assert_eq!(
            format_caps_problem(
                "anchor",
                "egresslock-anchor-main",
                &KitCapsState::Unreadable(
                    "podman exec cat /proc/1/status failed or returned no output".to_owned()
                )
            ),
            "anchor container 'egresslock-anchor-main' hardening state unreadable (podman exec \
             cat /proc/1/status failed or returned no output) — failing closed \
             (CVE-2026-94603); override images must provide 'cat' for the /proc/1/status read"
        );
    }

    #[test]
    fn assert_caps_passes_on_ok_and_removes_before_erroring() {
        // ok: no rm at all.
        let mock = MockBackend::new();
        mock.set_op_responder(Box::new(|op| match op {
            MockOp::Exec { .. } => Some(exec_stdout("CapEff:\t0000000000000000\nNoNewPrivs:\t1\n")),
            MockOp::RmForce { .. } => Some(MockValue::Void),
            _ => None,
        }));
        assert!(assert_kit_caps_or_remove(&mock, "anchor-x", "anchor").is_ok());
        assert!(!mock.calls().iter().any(|c| c.starts_with("rm_force")));

        // bad caps: rm -f BEFORE the error — the container is never
        // left running under the restart policy.
        let mock = MockBackend::new();
        mock.set_op_responder(Box::new(|op| match op {
            MockOp::Exec { .. } => Some(exec_stdout("CapEff:\t0000000000000005\nNoNewPrivs:\t1\n")),
            MockOp::RmForce { .. } => Some(MockValue::Void),
            _ => None,
        }));
        let err = assert_kit_caps_or_remove(&mock, "egresslock-anchor-main", "anchor").unwrap_err();
        assert!(mock
            .calls()
            .iter()
            .any(|c| c == "rm_force egresslock-anchor-main"));
        assert_eq!(
            err.to_string(),
            "anchor container 'egresslock-anchor-main' CapEff is '0000000000000005' (expected \
             all-zero) — the launch-time --cap-drop=all did not take effect (CVE-2026-94603 \
             flag-discard class); replace the container/image; removed container \
             'egresslock-anchor-main' (rm -f)"
        );
    }

    #[test]
    fn assert_caps_names_a_failed_removal_with_the_manual_command() {
        let mock = MockBackend::new();
        mock.set_op_responder(Box::new(|op| match op {
            MockOp::Exec { .. } => Some(exec_stdout("CapEff:\t0\nNoNewPrivs:\t0\n")),
            MockOp::RmForce { .. } => Some(MockValue::Err(RuntimeError::CommandFailed {
                command: "podman rm -f".to_owned(),
                status_code: Some(125),
                stderr: "conmon wedged".to_owned(),
            })),
            _ => None,
        }));
        let err =
            assert_kit_caps_or_remove(&mock, "egresslock-gateway-main", "gateway").unwrap_err();
        assert_eq!(
            err.to_string(),
            "gateway container 'egresslock-gateway-main' NoNewPrivs is '0' (expected 1) — the \
             launch-time --security-opt=no-new-privileges did not take effect (CVE-2026-94603 \
             flag-discard class); replace the container/image; removal failed: conmon wedged — \
             container 'egresslock-gateway-main' could not be removed and may still be running; \
             remove it manually: 'podman rm -f egresslock-gateway-main'"
        );
    }
}
