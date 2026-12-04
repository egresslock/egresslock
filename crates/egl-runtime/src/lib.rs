//! # egl-runtime — the container-runtime seam (EGL-671, Chunk 1.2a P3)
//!
//! Encodes `internal_docs/RUNTIME_BACKEND_CONTRACT.md` at compile
//! time (decision D6): the backend capability flags, the opaque kit
//! object names, the EGL-378 podman path-variable absolutizer, and the
//! complete [`RuntimeBackend`] trait — the frozen `rt_*` primitive
//! vocabulary behind which every container-runtime call lives.
//!
//! Only the [`MockBackend`] test double and the live [`PodmanBackend`]
//! are implemented across the Chunk 1.2a/1.5a seams; the shared
//! runtime-context helpers ([`crate::context`]) land with them.
//! Core policy code never invokes the runtime directly and never
//! constructs container identities — invariant 8 (opaque object
//! identity) is enforced by
//! [`crate::kit::KitObjectNames`] being the sole name constructor.
//!
//! The ten invariants, in short: one stable enforcement netns per
//! profile; policy installed before workload egress; no alternate-path
//! bypass; deterministic teardown/recovery; verify observes reality,
//! never launch success; capabilities, not runtime-name branches; no
//! silent capability degradation; opaque object identity; idempotent
//! lifecycle; the common error taxonomy. A backend that cannot
//! provide a required capability must fail unsupported
//! ([`crate::capabilities::missing_required_capabilities`]).

#![forbid(unsafe_code)]

pub mod backend;
pub mod batch;
pub mod bins;
pub mod capabilities;
pub mod conntrack;
pub mod containers;
pub mod context;
pub mod dns;
pub mod firewall;
pub mod gateway;
pub mod hardening;
pub mod kit;
pub mod mock;
pub mod network;
pub mod podman;
pub mod podman_env;
pub mod unwind;

pub use backend::{CommandOutput, RuntimeBackend, RuntimeError};
pub use batch::{
    parse_batch_output, run_gw_batch, BatchOp, BatchRc, BatchResponse, BatchSpec, GenerationState,
    GW_BATCH_SCRIPT,
};
pub use bins::{
    is_executable_file, resolve_netns_tool, which_on_path, NetnsTool, ToolResolveError,
};
pub use capabilities::{missing_required_capabilities, BackendCapability, REQUIRED_CAPABILITIES};
pub use conntrack::{
    confirm_pending_revocations, conntrack_flush_and_assert, conntrack_reconcile_port,
    flush_revoked_members, parse_conntrack_tcp_row, probe_conntrack_capable, AcceptedBasis,
    ConntrackError, ConntrackScope, ConntrackTcpTuple,
};
pub use containers::{
    check_running_gateway_advisory, ensure_anchor, ensure_gateway, evaluate_image_rebuild_notice,
    parse_iso_date_utc, probe_gateway_image_state, read_security_floor_date,
    ContainerEnsureOutcome, ContainerLifecycleError, GatewayImageProbe, PollPolicy,
};
pub use context::{
    format_docs_hint, format_netns_probe_failure, probe_rootless_netns, resolve_docs_base,
    IgnoredHookTracker, NetnsProbeError, ScopePrefix, DEFAULT_NETNS_PROBE_TIMEOUT,
};
pub use dns::{resolve_host_ipv4_set, ResolvedHostSet, DNS_SET_MAX};
pub use firewall::{
    bridge_failure_lines, capture_live_pin_daddrs, chain_exists_or_fail, check_pin_record_target,
    check_profile_stale_unpolicied, install_profile_policy, probe_chain, remove_unexpected_chains,
    resolve_profile_bridge_if, verify_profile_policy, ChainProbe, FirewallError, InstallOutcome,
    SwapProgress, UnexpectedChainRemoval, VerifiedPolicy, VerifyFailure,
};
pub use gateway::{
    apply_gateway_allowlist, cap_gateway_logs, cleanup_gateway_config, decode_base64_standard,
    detect_gateway_layout, parse_cleanup_grace, parse_nonneg_digits, sweep_legacy_tmp_stages,
    sweep_stale_host_stages, verify_gateway, BoundGatewayState, CleanupRequest,
    GatewayActivationKind, GatewayApplyError, GatewayApplyErrorKind, GatewayApplyOutcome,
    GatewayApplyPolicy, GatewayApplyProgress, GatewayApplyRequest, GatewayLayout,
    GatewayVerifyError, GatewayVerifyErrorKind, HostGatewayStage, HostStageError,
    HostStageSweepReport, LayoutProbe, LogCapError, LogCapPolicy, DEFAULT_CLEANUP_GRACE_SECS,
    DEFAULT_GW_LOG_MAX_BYTES, GW_CLEANUP_SCRIPT, GW_CONFIG_DIR_NEW, GW_CONFIG_DIR_OLD,
    GW_LIVE_PROBE_DOMAIN, GW_PUBLISH_SCRIPT, GW_RELOAD_SCRIPT,
};
pub use hardening::{
    assert_kit_caps_or_remove, format_caps_problem, parse_proc_status_caps,
    preflight_checkpoint_image, read_live_caps_state, resolve_kit_image, HardeningError,
    ImageResolveError, KitCapsState, KitImageKind, MissingImagePolicy,
    CHECKPOINT_ANNOTATION_FORMAT, DEFAULT_ANCHOR_IMAGE, DEFAULT_GW_IMAGE,
};
pub use kit::KitObjectNames;
pub use mock::{MockBackend, MockOp, MockOpResponder, MockValue};
pub use network::{
    ensure_no_subnet_overlap, ensure_profile_network, parse_podman_network_inspect,
    InspectedNetwork, InspectedSubnet, NetworkEnsureOutcome, NetworkError,
};
pub use podman::PodmanBackend;
pub use podman_env::{absolutize_podman_env, PODMAN_PATH_ENV_VARS};
pub use unwind::{
    observe_container_liveness, observe_container_registration, ContainerLiveness,
    ContainerRegistration, DisallowHostProgress, DisallowHostState, DisallowLane,
    DisallowProxyState, EnsureUnwindTracker, PendingRevocationUnwind,
    DEFAULT_RESTORE_RETRY_INTERVAL,
};
