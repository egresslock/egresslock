//! `MockBackend` — the in-memory [`RuntimeBackend`] test double.
//!
//! Records every call as `"method [detail]"` strings and returns
//! deterministic, fail-closed-lean results, so unit tests in
//! `egl-runtime` and downstream crates can exercise capability
//! checks and call sequences without spawning the real runtime. The
//! live `PodmanBackend` is Chunk 1.5 (`crates/egl-runtime/src/podman.rs`).
//!
//! EGL-679 P1/D1 adds the scripted-exchange seam the firewall and
//! conntrack unit tests need: queued [`CommandOutput`]s and a custom
//! responder for the netns spawn methods, queued string returns for
//! the `network_inspect` / `inspect_format` data methods, and the
//! recorded fd-0 payloads of every [`RuntimeBackend::unshare_netns_stdin`]
//! call — so a test can script a multi-step `nft` + `conntrack`
//! exchange and assert the exact `nft -f -` stdin bytes.
//!
//! EGL-680 P2/D2 adds the general call responder: a
//! [`MockOpResponder`] sees every non-netns call as a
//! [`MockOp`] (method plus operands) and answers it with a
//! [`MockValue`], so Chunk 1.5b/c lifecycle tests script `exec`,
//! `cp`, `image_*`, `network_*`, `ps_names`, `run_detached`,
//! `rm_force`, `restart`, and `inspect_format` exchanges without a
//! second FIFO growing per method. A responder that answers `None`
//! (or none installed) falls back to the EGL-679 queues and the
//! deterministic defaults — every existing test keeps its behavior.

use std::cell::RefCell;
use std::collections::VecDeque;
use std::ffi::OsStr;
use std::fmt;
use std::path::{Path, PathBuf};
use std::time::Duration;

use crate::backend::{CommandOutput, RuntimeBackend, RuntimeError};
use crate::capabilities::{BackendCapability, REQUIRED_CAPABILITIES};

/// A scripted responder for the mock's netns spawn methods: it sees
/// the exact argv (and any stdin bytes) and decides the outcome.
pub type UnshareResponder =
    Box<dyn Fn(&[&OsStr], Option<&[u8]>) -> Result<CommandOutput, RuntimeError>>;

/// One scripted non-netns runtime call, as the general responder sees
/// it: the method plus its operands (EGL-680 D2).
///
/// The netns spawn methods stay on their own
/// [`UnshareResponder`] seam — they carry stdin bytes and argv shapes
/// the data methods never see.
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum MockOp {
    /// `version` (`rt_version`).
    Version,
    /// `network_backend_info` (`rt_info`).
    NetworkBackendInfo,
    /// `image_exists` (`rt_image_exists`).
    ImageExists {
        /// The image ref being probed.
        image: String,
    },
    /// `image_inspect_format` (`rt_image_inspect`).
    ImageInspectFormat {
        /// The image ref.
        image: String,
        /// The Go template.
        format: String,
    },
    /// `image_pull` (`rt_image_pull`).
    ImagePull {
        /// The image ref to pull.
        image: String,
    },
    /// `image_build` (`rt_image_build`).
    ImageBuild {
        /// The `-t` tag.
        image: String,
        /// The `-f` Containerfile path.
        containerfile: PathBuf,
        /// The build context directory.
        context_dir: PathBuf,
        /// Extra build flags, verbatim.
        extra_args: Vec<String>,
    },
    /// `network_ls` (`rt_network_ls`).
    NetworkLs {
        /// The caller's deadline, when bounded.
        timeout: Option<Duration>,
    },
    /// `network_inspect` (`rt_network_inspect`).
    NetworkInspect {
        /// The network name.
        network: String,
        /// The Go template, when one is rendered.
        format: Option<String>,
    },
    /// `network_create` (`rt_network_create`).
    NetworkCreate {
        /// The network name.
        network: String,
        /// The subnet CIDR.
        subnet_cidr: String,
        /// The gateway IP.
        gateway_ip: String,
    },
    /// `network_rm` (`rt_network_rm`).
    NetworkRm {
        /// The network name.
        network: String,
    },
    /// `ps_names` (`rt_ps`).
    PsNames {
        /// Whether stopped containers are included.
        include_stopped: bool,
        /// The caller's deadline, when bounded.
        timeout: Option<Duration>,
    },
    /// `run_detached` (`rt_run`).
    RunDetached {
        /// The container name.
        name: String,
        /// The caller-owned `podman run` argv.
        args: Vec<String>,
    },
    /// `rm_force` (`rt_rm`).
    RmForce {
        /// The container name.
        name: String,
    },
    /// `rm_force_retry` (`rt_rm` + retry).
    RmForceRetry {
        /// The container name.
        name: String,
    },
    /// `exec` (`rt_exec`).
    Exec {
        /// The container name.
        container: String,
        /// The argv to run inside the container.
        argv: Vec<String>,
        /// The caller's deadline, when bounded.
        timeout: Option<Duration>,
    },
    /// `cp` (`rt_cp`).
    Cp {
        /// Sources plus destination, verbatim.
        sources_and_dest: Vec<String>,
    },
    /// `restart` (`rt_restart`).
    Restart {
        /// The container name.
        container: String,
        /// The stop grace period.
        grace_secs: u32,
    },
    /// `stop` (`podman stop -t`).
    Stop {
        /// The container name.
        container: String,
        /// The stop grace period.
        grace_secs: u32,
    },
    /// `inspect_format` (`rt_inspect`).
    InspectFormat {
        /// The container name.
        container: String,
        /// The Go template.
        format: String,
    },
}

/// The scripted answer for one [`MockOp`] (EGL-680 D2). Each method
/// accepts the kinds named on its variant; a mismatched kind fails
/// the test with a clear panic instead of degrading silently.
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum MockValue {
    /// A full [`CommandOutput`] (the `exec` answer).
    Output(CommandOutput),
    /// A boolean answer (the `image_exists` answer).
    Bool(bool),
    /// One string return (the `version` / `network_backend_info` /
    /// `image_inspect_format` / `network_inspect` / `run_detached` /
    /// `inspect_format` answers).
    Str(String),
    /// A name list (the `network_ls` / `ps_names` answers).
    StrList(Vec<String>),
    /// A void success (every `Ok(())`-shaped answer).
    Void,
    /// An error, passed through verbatim.
    Err(RuntimeError),
}

impl MockValue {
    /// The value as an `exec`-shaped answer.
    fn into_output(self, method: &str) -> Result<CommandOutput, RuntimeError> {
        match self {
            Self::Output(out) => Ok(out),
            Self::Err(e) => Err(e),
            other => panic!("MockValue {other:?} is not an exec answer (method {method})"),
        }
    }

    /// The value as a `bool`-shaped answer.
    fn into_bool(self, method: &str) -> Result<bool, RuntimeError> {
        match self {
            Self::Bool(b) => Ok(b),
            Self::Err(e) => Err(e),
            other => panic!("MockValue {other:?} is not a bool answer (method {method})"),
        }
    }

    /// The value as a `String`-shaped answer.
    fn into_string(self, method: &str) -> Result<String, RuntimeError> {
        match self {
            Self::Str(s) => Ok(s),
            Self::Err(e) => Err(e),
            other => panic!("MockValue {other:?} is not a string answer (method {method})"),
        }
    }

    /// The value as a name-list answer.
    fn into_string_list(self, method: &str) -> Result<Vec<String>, RuntimeError> {
        match self {
            Self::StrList(names) => Ok(names),
            Self::Err(e) => Err(e),
            other => panic!("MockValue {other:?} is not a name-list answer (method {method})"),
        }
    }

    /// The value as a void answer.
    fn into_void(self, method: &str) -> Result<(), RuntimeError> {
        match self {
            Self::Void => Ok(()),
            Self::Err(e) => Err(e),
            other => panic!("MockValue {other:?} is not a void answer (method {method})"),
        }
    }
}

/// The general scripted responder for every non-netns
/// [`RuntimeBackend`] method (EGL-680 D2): answer `Some(value)` to
/// script the call, or `None` to fall through to the EGL-679 queues
/// and deterministic defaults.
pub type MockOpResponder = Box<dyn Fn(&MockOp) -> Option<MockValue>>;

/// An in-memory recording backend.
pub struct MockBackend {
    have_runtime: bool,
    capabilities: &'static [BackendCapability],
    calls: RefCell<Vec<String>>,
    /// Queued results for `unshare_netns` / `unshare_netns_stdin`,
    /// consumed FIFO when no responder is set.
    queued_unshare: RefCell<VecDeque<CommandOutput>>,
    /// Queued string returns for `network_inspect` / `inspect_format`,
    /// consumed FIFO; an empty queue keeps the empty-string default.
    queued_data: RefCell<VecDeque<String>>,
    /// Queued errors for `network_inspect` / `inspect_format`,
    /// consulted FIFO BEFORE the string queue (an inspect that fails).
    queued_data_errors: RefCell<VecDeque<RuntimeError>>,
    /// The optional scripted responder (overrides the queue).
    responder: RefCell<Option<UnshareResponder>>,
    /// The optional general call responder (EGL-680 D2); consulted
    /// before the deterministic defaults and the EGL-679 queues.
    op_responder: RefCell<Option<MockOpResponder>>,
    /// The fd-0 payload (or `None`) of every unshare call, in order.
    stdin_log: RefCell<Vec<Option<Vec<u8>>>>,
}

impl Default for MockBackend {
    fn default() -> Self {
        Self::new()
    }
}

impl fmt::Debug for MockBackend {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MockBackend")
            .field("have_runtime", &self.have_runtime)
            .field("calls", &self.calls.borrow())
            .field("queued_unshare", &self.queued_unshare.borrow())
            .field("queued_data", &self.queued_data.borrow())
            .field("recorded_stdin", &self.stdin_log.borrow())
            .finish_non_exhaustive()
    }
}

impl MockBackend {
    /// A backend that has the runtime and declares every required
    /// capability.
    #[must_use]
    pub fn new() -> Self {
        Self {
            have_runtime: true,
            capabilities: REQUIRED_CAPABILITIES,
            calls: RefCell::new(Vec::new()),
            queued_unshare: RefCell::new(VecDeque::new()),
            queued_data: RefCell::new(VecDeque::new()),
            queued_data_errors: RefCell::new(VecDeque::new()),
            responder: RefCell::new(None),
            op_responder: RefCell::new(None),
            stdin_log: RefCell::new(Vec::new()),
        }
    }

    /// A backend that declares exactly `capabilities` (use `const`
    /// slices — the trait returns a `&'static` view).
    #[must_use]
    pub fn with_capabilities(capabilities: &'static [BackendCapability]) -> Self {
        Self {
            have_runtime: true,
            capabilities,
            ..Self::new()
        }
    }

    /// A backend whose runtime is missing (`have_runtime == false`).
    #[must_use]
    pub fn without_runtime() -> Self {
        Self {
            have_runtime: false,
            ..Self::new()
        }
    }

    /// Queue one result for the next `unshare_netns` /
    /// `unshare_netns_stdin` call (FIFO; a responder, when set, wins
    /// over the queue).
    pub fn push_unshare_response(&self, out: CommandOutput) {
        self.queued_unshare.borrow_mut().push_back(out);
    }

    /// Queue one string return for the next `network_inspect` /
    /// `inspect_format` call (FIFO; an empty queue keeps the
    /// empty-string default).
    pub fn push_data_response(&self, value: String) {
        self.queued_data.borrow_mut().push_back(value);
    }

    /// Queue one error for the next `network_inspect` /
    /// `inspect_format` call (FIFO, consulted BEFORE the string
    /// queue — an inspect that fails, e.g. a missing network).
    pub fn push_data_error(&self, error: RuntimeError) {
        self.queued_data_errors.borrow_mut().push_back(error);
    }

    /// Install a scripted responder for every `unshare_netns` /
    /// `unshare_netns_stdin` call (it sees the argv and any stdin
    /// bytes; its error return is passed through verbatim). Replaces
    /// any prior responder.
    pub fn set_responder(&self, responder: UnshareResponder) {
        *self.responder.borrow_mut() = Some(responder);
    }

    /// Install the general scripted responder for every non-netns
    /// method call (EGL-680 D2): it sees the call as a [`MockOp`] and
    /// answers `Some(value)` to script it, or `None` to keep the
    /// queue / default behavior. Replaces any prior op responder; the
    /// netns spawn methods stay on [`MockBackend::set_responder`].
    pub fn set_op_responder(&self, responder: MockOpResponder) {
        *self.op_responder.borrow_mut() = Some(responder);
    }

    /// The fd-0 payload (or `None`) of every unshare call, in call
    /// order — the exact `nft -f -` stdin bytes a test fed the seam.
    #[must_use]
    pub fn recorded_stdin(&self) -> Vec<Option<Vec<u8>>> {
        self.stdin_log.borrow().clone()
    }

    /// The recorded calls, in order, as `"method [detail]"` strings.
    #[must_use]
    pub fn calls(&self) -> Vec<String> {
        self.calls.borrow().clone()
    }

    fn record(&self, method: &str, detail: impl Into<String>) {
        let detail = detail.into();
        let mut calls = self.calls.borrow_mut();
        if detail.is_empty() {
            calls.push(method.to_owned());
        } else {
            calls.push(format!("{method} {detail}"));
        }
    }

    fn osvec(argv: &[&OsStr]) -> String {
        argv.iter()
            .map(|a| a.to_string_lossy())
            .collect::<Vec<_>>()
            .join(" ")
    }

    fn timeout_str(timeout: Option<Duration>) -> String {
        timeout.map_or_else(|| "none".to_owned(), |t| t.as_secs().to_string())
    }

    fn answer_unshare(
        &self,
        argv: &[&OsStr],
        stdin: Option<&[u8]>,
    ) -> Result<CommandOutput, RuntimeError> {
        if let Some(responder) = self.responder.borrow().as_ref() {
            return responder(argv, stdin);
        }
        Ok(self
            .queued_unshare
            .borrow_mut()
            .pop_front()
            .unwrap_or(CommandOutput {
                status_code: Some(0),
                stdout: Vec::new(),
                stderr: Vec::new(),
            }))
    }

    fn answer_data(&self) -> Result<String, RuntimeError> {
        if let Some(err) = self.queued_data_errors.borrow_mut().pop_front() {
            return Err(err);
        }
        Ok(self
            .queued_data
            .borrow_mut()
            .pop_front()
            .unwrap_or_default())
    }

    /// Consult the general op responder (EGL-680 D2), falling back to
    /// the deterministic `default` when it is unset or declines.
    fn resolve_op(&self, op: &MockOp, default: MockValue) -> MockValue {
        if let Some(responder) = self.op_responder.borrow().as_ref() {
            if let Some(value) = responder(op) {
                return value;
            }
        }
        default
    }
}

impl RuntimeBackend for MockBackend {
    fn have_runtime(&self) -> bool {
        self.have_runtime
    }

    fn capabilities(&self) -> &'static [BackendCapability] {
        self.capabilities
    }

    fn version(&self) -> Result<String, RuntimeError> {
        self.record("version", "");
        self.resolve_op(
            &MockOp::Version,
            MockValue::Str("mock-runtime 1.0".to_owned()),
        )
        .into_string("version")
    }

    fn network_backend_info(&self) -> Result<String, RuntimeError> {
        self.record("network_backend_info", "");
        self.resolve_op(
            &MockOp::NetworkBackendInfo,
            MockValue::Str("mock-backend".to_owned()),
        )
        .into_string("network_backend_info")
    }

    fn unshare_netns_stdin(
        &self,
        argv: &[&OsStr],
        timeout: Option<Duration>,
        stdin: Option<&[u8]>,
    ) -> Result<CommandOutput, RuntimeError> {
        self.record(
            "unshare_netns",
            format!(
                "{} timeout={}",
                Self::osvec(argv),
                Self::timeout_str(timeout)
            ),
        );
        self.stdin_log.borrow_mut().push(stdin.map(|b| b.to_vec()));
        self.answer_unshare(argv, stdin)
    }

    fn image_exists(&self, image: &str) -> Result<bool, RuntimeError> {
        self.record("image_exists", image);
        self.resolve_op(
            &MockOp::ImageExists {
                image: image.to_owned(),
            },
            MockValue::Bool(false),
        )
        .into_bool("image_exists")
    }

    fn image_inspect_format(&self, image: &str, format: &str) -> Result<String, RuntimeError> {
        self.record("image_inspect_format", format!("{image} format={format}"));
        self.resolve_op(
            &MockOp::ImageInspectFormat {
                image: image.to_owned(),
                format: format.to_owned(),
            },
            MockValue::Str(String::new()),
        )
        .into_string("image_inspect_format")
    }

    fn image_pull(&self, image: &str) -> Result<(), RuntimeError> {
        self.record("image_pull", image);
        self.resolve_op(
            &MockOp::ImagePull {
                image: image.to_owned(),
            },
            MockValue::Void,
        )
        .into_void("image_pull")
    }

    fn image_build(
        &self,
        image: &str,
        containerfile: &Path,
        context_dir: &Path,
        extra_args: &[&OsStr],
    ) -> Result<(), RuntimeError> {
        self.record(
            "image_build",
            format!(
                "{image} containerfile={} context={} extra=[{}]",
                containerfile.display(),
                context_dir.display(),
                Self::osvec(extra_args)
            ),
        );
        self.resolve_op(
            &MockOp::ImageBuild {
                image: image.to_owned(),
                containerfile: containerfile.to_owned(),
                context_dir: context_dir.to_owned(),
                extra_args: extra_args
                    .iter()
                    .map(|a| a.to_string_lossy().into_owned())
                    .collect(),
            },
            MockValue::Void,
        )
        .into_void("image_build")
    }

    fn network_ls(&self, timeout: Option<Duration>) -> Result<Vec<String>, RuntimeError> {
        self.record(
            "network_ls",
            timeout.map_or_else(
                || "timeout=none".to_owned(),
                |t| format!("timeout={}", t.as_secs()),
            ),
        );
        self.resolve_op(
            &MockOp::NetworkLs { timeout },
            MockValue::StrList(Vec::new()),
        )
        .into_string_list("network_ls")
    }

    fn network_inspect(&self, network: &str, format: Option<&str>) -> Result<String, RuntimeError> {
        self.record(
            "network_inspect",
            format!("{network} format={}", format.unwrap_or("-")),
        );
        // The general responder wins; otherwise the EGL-679 data
        // queues keep their FIFO behavior.
        if let Some(responder) = self.op_responder.borrow().as_ref() {
            if let Some(value) = responder(&MockOp::NetworkInspect {
                network: network.to_owned(),
                format: format.map(str::to_owned),
            }) {
                return value.into_string("network_inspect");
            }
        }
        self.answer_data()
    }

    fn network_create(
        &self,
        network: &str,
        subnet_cidr: &str,
        gateway_ip: &str,
    ) -> Result<(), RuntimeError> {
        self.record(
            "network_create",
            format!("{network} {subnet_cidr} {gateway_ip}"),
        );
        self.resolve_op(
            &MockOp::NetworkCreate {
                network: network.to_owned(),
                subnet_cidr: subnet_cidr.to_owned(),
                gateway_ip: gateway_ip.to_owned(),
            },
            MockValue::Void,
        )
        .into_void("network_create")
    }

    fn network_rm(&self, network: &str) -> Result<(), RuntimeError> {
        self.record("network_rm", network);
        self.resolve_op(
            &MockOp::NetworkRm {
                network: network.to_owned(),
            },
            MockValue::Void,
        )
        .into_void("network_rm")
    }

    fn ps_names(
        &self,
        include_stopped: bool,
        timeout: Option<Duration>,
    ) -> Result<Vec<String>, RuntimeError> {
        self.record(
            "ps_names",
            format!(
                "include_stopped={include_stopped} timeout={}",
                timeout.map_or_else(|| "none".to_owned(), |t| t.as_secs().to_string())
            ),
        );
        self.resolve_op(
            &MockOp::PsNames {
                include_stopped,
                timeout,
            },
            MockValue::StrList(Vec::new()),
        )
        .into_string_list("ps_names")
    }

    fn run_detached(&self, name: &str, args: &[&OsStr]) -> Result<String, RuntimeError> {
        self.record("run_detached", format!("{name} {}", Self::osvec(args)));
        self.resolve_op(
            &MockOp::RunDetached {
                name: name.to_owned(),
                args: args
                    .iter()
                    .map(|a| a.to_string_lossy().into_owned())
                    .collect(),
            },
            MockValue::Str("mock-container-id".to_owned()),
        )
        .into_string("run_detached")
    }

    fn rm_force(&self, name: &str) -> Result<(), RuntimeError> {
        self.record("rm_force", name);
        self.resolve_op(
            &MockOp::RmForce {
                name: name.to_owned(),
            },
            MockValue::Void,
        )
        .into_void("rm_force")
    }

    fn rm_force_retry(&self, name: &str) -> Result<(), RuntimeError> {
        self.record("rm_force_retry", name);
        self.resolve_op(
            &MockOp::RmForceRetry {
                name: name.to_owned(),
            },
            MockValue::Void,
        )
        .into_void("rm_force_retry")
    }

    fn exec(
        &self,
        container: &str,
        argv: &[&OsStr],
        timeout: Option<Duration>,
    ) -> Result<CommandOutput, RuntimeError> {
        self.record(
            "exec",
            format!(
                "{container} {} timeout={}",
                Self::osvec(argv),
                timeout.map_or_else(|| "none".to_owned(), |t| t.as_secs().to_string())
            ),
        );
        self.resolve_op(
            &MockOp::Exec {
                container: container.to_owned(),
                argv: argv
                    .iter()
                    .map(|a| a.to_string_lossy().into_owned())
                    .collect(),
                timeout,
            },
            MockValue::Output(CommandOutput {
                status_code: Some(0),
                stdout: Vec::new(),
                stderr: Vec::new(),
            }),
        )
        .into_output("exec")
    }

    fn cp(&self, sources_and_dest: &[&OsStr]) -> Result<(), RuntimeError> {
        self.record("cp", Self::osvec(sources_and_dest));
        self.resolve_op(
            &MockOp::Cp {
                sources_and_dest: sources_and_dest
                    .iter()
                    .map(|a| a.to_string_lossy().into_owned())
                    .collect(),
            },
            MockValue::Void,
        )
        .into_void("cp")
    }

    fn restart(&self, container: &str, grace_secs: u32) -> Result<(), RuntimeError> {
        self.record("restart", format!("{container} grace={grace_secs}"));
        self.resolve_op(
            &MockOp::Restart {
                container: container.to_owned(),
                grace_secs,
            },
            MockValue::Void,
        )
        .into_void("restart")
    }

    fn stop(&self, container: &str, grace_secs: u32) -> Result<(), RuntimeError> {
        self.record("stop", format!("{container} grace={grace_secs}"));
        self.resolve_op(
            &MockOp::Stop {
                container: container.to_owned(),
                grace_secs,
            },
            MockValue::Void,
        )
        .into_void("stop")
    }

    fn inspect_format(&self, container: &str, format: &str) -> Result<String, RuntimeError> {
        self.record("inspect_format", format!("{container} format={format}"));
        // The general responder wins; otherwise the EGL-679 data
        // queues keep their FIFO behavior.
        if let Some(responder) = self.op_responder.borrow().as_ref() {
            if let Some(value) = responder(&MockOp::InspectFormat {
                container: container.to_owned(),
                format: format.to_owned(),
            }) {
                return value.into_string("inspect_format");
            }
        }
        self.answer_data()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::capabilities::missing_required_capabilities;
    use std::ffi::OsString;

    #[test]
    fn default_mock_declares_all_required_capabilities() {
        let mock = MockBackend::new();
        assert!(mock.have_runtime());
        assert!(missing_required_capabilities(mock.capabilities()).is_empty());
    }

    #[test]
    fn capability_check_finds_a_missing_flag() {
        const NO_INSPECT: &[BackendCapability] = &[
            BackendCapability::StableSharedNetns,
            BackendCapability::Rootless,
            BackendCapability::NsJoin,
        ];
        let mock = MockBackend::with_capabilities(NO_INSPECT);
        assert_eq!(
            missing_required_capabilities(mock.capabilities()),
            vec![BackendCapability::Inspect]
        );
        assert!(mock.have_runtime());
        let gone = MockBackend::without_runtime();
        assert!(!gone.have_runtime());
    }

    #[test]
    fn calls_are_recorded_in_order() {
        let mock = MockBackend::new();
        let net = "egresslock-main";
        mock.network_rm(net).unwrap();
        mock.rm_force("egresslock-anchor-main").unwrap();
        mock.restart("egresslock-gateway-main", 10).unwrap();
        let empty: &[&OsStr] = &[];
        mock.cp(&[OsString::from("a").as_os_str()]).unwrap();
        mock.unshare_netns(empty, None).unwrap();
        assert_eq!(
            mock.calls(),
            vec![
                "network_rm egresslock-main".to_owned(),
                "rm_force egresslock-anchor-main".to_owned(),
                "restart egresslock-gateway-main grace=10".to_owned(),
                "cp a".to_owned(),
                "unshare_netns  timeout=none".to_owned(),
            ]
        );
    }

    #[test]
    fn data_returns_are_deterministic() {
        let mock = MockBackend::new();
        assert_eq!(mock.version().unwrap(), "mock-runtime 1.0");
        assert_eq!(mock.run_detached("x", &[]).unwrap(), "mock-container-id");
        assert!(mock.unshare_netns(&[], None).unwrap().is_success());
        assert_eq!(mock.network_ls(None).unwrap(), Vec::<String>::new());
        assert!(!mock.image_exists("img").unwrap());
        mock.network_create("n", "10.10.0.0/24", "10.10.0.1")
            .unwrap();
        assert_eq!(
            mock.calls().last().unwrap(),
            "network_create n 10.10.0.0/24 10.10.0.1"
        );
    }

    #[test]
    fn unshare_stdin_records_payload_and_delegates_from_unshare_netns() {
        let mock = MockBackend::new();
        let batch = b"table inet egresslock {\n}\n";
        let argv: Vec<&OsStr> = vec![OsStr::new("nft"), OsStr::new("-f"), OsStr::new("-")];
        mock.unshare_netns_stdin(&argv, None, Some(batch)).unwrap();
        // The no-stdin trait default delegates with None.
        mock.unshare_netns(&argv, None).unwrap();
        assert_eq!(mock.recorded_stdin(), vec![Some(batch.to_vec()), None]);
        // Both entry points record the same method label.
        let label = "unshare_netns nft -f - timeout=none".to_owned();
        assert_eq!(mock.calls()[..2], [label.clone(), label]);
    }

    #[test]
    fn queued_unshare_responses_are_consumed_fifo() {
        let mock = MockBackend::new();
        mock.push_unshare_response(CommandOutput {
            status_code: Some(1),
            stdout: b"probe\n".to_vec(),
            stderr: Vec::new(),
        });
        mock.push_unshare_response(CommandOutput {
            status_code: Some(0),
            stdout: b"chain listing\n".to_vec(),
            stderr: Vec::new(),
        });
        let first = mock.unshare_netns(&[OsStr::new("a")], None).unwrap();
        assert_eq!(first.status_code, Some(1));
        assert_eq!(first.stdout, b"probe\n".to_vec());
        let second = mock.unshare_netns(&[OsStr::new("b")], None).unwrap();
        assert!(second.is_success());
        // Queue exhausted: the deterministic empty success default.
        let third = mock.unshare_netns(&[OsStr::new("c")], None).unwrap();
        assert!(third.is_success());
        assert!(third.stdout.is_empty());
    }

    #[test]
    fn responder_overrides_queue_and_sees_stdin() {
        let mock = MockBackend::new();
        mock.push_unshare_response(CommandOutput {
            status_code: Some(0),
            stdout: Vec::new(),
            stderr: Vec::new(),
        });
        mock.set_responder(Box::new(|argv, stdin| {
            assert_eq!(argv.last().copied(), Some(OsStr::new("-")));
            let seen = stdin.expect("stdin bytes reach the responder");
            Ok(CommandOutput {
                status_code: Some(0),
                stdout: seen.to_vec(),
                stderr: Vec::new(),
            })
        }));
        let out = mock
            .unshare_netns_stdin(
                &[OsStr::new("nft"), OsStr::new("-f"), OsStr::new("-")],
                None,
                Some(b"batch"),
            )
            .unwrap();
        assert_eq!(out.stdout, b"batch".to_vec());
    }

    #[test]
    fn queued_data_responses_feed_inspect_and_network_calls() {
        let mock = MockBackend::new();
        mock.push_data_response("podman9".to_owned());
        mock.push_data_response("true".to_owned());
        assert_eq!(
            mock.network_inspect("egresslock-main", Some("{{.NetworkInterface}}"))
                .unwrap(),
            "podman9"
        );
        assert_eq!(
            mock.inspect_format("egresslock-anchor-main", "{{.State.Running}}")
                .unwrap(),
            "true"
        );
        // Queue exhausted: empty-string default.
        assert_eq!(mock.inspect_format("x", "{{.State.Running}}").unwrap(), "");
    }

    #[test]
    fn op_responder_scripts_every_data_shaped_call() {
        let mock = MockBackend::new();
        mock.set_op_responder(Box::new(|op| match op {
            MockOp::Version => Some(MockValue::Str("podman version 5.2.3".to_owned())),
            MockOp::NetworkBackendInfo => Some(MockValue::Str("netavark".to_owned())),
            MockOp::ImageExists { image } => Some(MockValue::Bool(
                image == "localhost/egresslock-gateway:latest",
            )),
            MockOp::ImageInspectFormat { .. } => Some(MockValue::Str("sha256:abc".to_owned())),
            MockOp::NetworkLs { .. } => {
                Some(MockValue::StrList(vec!["egresslock-main".to_owned()]))
            }
            MockOp::NetworkInspect { network, .. } => {
                Some(MockValue::Str(format!("json for {network}")))
            }
            MockOp::PsNames {
                include_stopped, ..
            } => Some(MockValue::StrList(if *include_stopped {
                vec!["gw".to_owned(), "anchor".to_owned()]
            } else {
                vec!["gw".to_owned()]
            })),
            MockOp::RunDetached { name, .. } => Some(MockValue::Str(format!("id-for-{name}"))),
            MockOp::InspectFormat { .. } => Some(MockValue::Str("true".to_owned())),
            MockOp::Exec { .. } => Some(MockValue::Output(CommandOutput {
                status_code: Some(0),
                stdout: b"batch line".to_vec(),
                stderr: Vec::new(),
            })),
            _ => None,
        }));
        assert_eq!(mock.version().unwrap(), "podman version 5.2.3");
        assert_eq!(mock.network_backend_info().unwrap(), "netavark");
        assert!(mock
            .image_exists("localhost/egresslock-gateway:latest")
            .unwrap());
        assert!(!mock.image_exists("other".to_owned().as_str()).unwrap());
        assert_eq!(
            mock.image_inspect_format("img", "{{.Id}}").unwrap(),
            "sha256:abc"
        );
        assert_eq!(mock.network_ls(None).unwrap(), vec!["egresslock-main"]);
        assert_eq!(
            mock.network_inspect("egresslock-main", None).unwrap(),
            "json for egresslock-main"
        );
        assert_eq!(mock.ps_names(false, None).unwrap(), vec!["gw"]);
        assert_eq!(mock.ps_names(true, None).unwrap(), vec!["gw", "anchor"]);
        assert_eq!(mock.run_detached("c1", &[]).unwrap(), "id-for-c1");
        assert_eq!(
            mock.inspect_format("c1", "{{.State.Running}}").unwrap(),
            "true"
        );
        let out = mock.exec("c1", &[OsStr::new("true")], None).unwrap();
        assert_eq!(out.stdout, b"batch line".to_vec());
        // Every call was still recorded in order.
        let labels: Vec<String> = mock
            .calls()
            .iter()
            .map(|c| c.split(' ').next().unwrap_or("").to_owned())
            .collect();
        assert_eq!(
            labels,
            vec![
                "version",
                "network_backend_info",
                "image_exists",
                "image_exists",
                "image_inspect_format",
                "network_ls",
                "network_inspect",
                "ps_names",
                "ps_names",
                "run_detached",
                "inspect_format",
                "exec",
            ]
        );
    }

    #[test]
    fn op_responder_scripts_void_calls_and_errors() {
        let mock = MockBackend::new();
        let seen: std::rc::Rc<std::cell::RefCell<Vec<MockOp>>> =
            std::rc::Rc::new(std::cell::RefCell::new(Vec::new()));
        let log = seen.clone();
        mock.set_op_responder(Box::new(move |op| {
            log.borrow_mut().push(op.clone());
            match op {
                MockOp::RmForce { .. } => Some(MockValue::Err(RuntimeError::CommandFailed {
                    command: "podman rm -f".to_owned(),
                    status_code: Some(1),
                    stderr: "no such container".to_owned(),
                })),
                MockOp::RmForceRetry { name } if name == "wedged" => {
                    Some(MockValue::Err(RuntimeError::CommandFailed {
                        command: "podman rm -f".to_owned(),
                        status_code: Some(125),
                        stderr: "conmon wedged".to_owned(),
                    }))
                }
                MockOp::Restart { .. } => Some(MockValue::Void),
                MockOp::Stop { .. } => Some(MockValue::Void),
                MockOp::Cp { sources_and_dest } => {
                    assert_eq!(sources_and_dest.len(), 2);
                    Some(MockValue::Void)
                }
                MockOp::ImageBuild { extra_args, .. } => {
                    assert_eq!(extra_args, &["--no-cache".to_owned()]);
                    Some(MockValue::Void)
                }
                MockOp::ImagePull { .. }
                | MockOp::NetworkCreate { .. }
                | MockOp::NetworkRm { .. }
                | MockOp::RmForceRetry { .. } => Some(MockValue::Void),
                _ => None,
            }
        }));
        assert!(mock.restart("c1", 5).is_ok());
        assert!(mock.stop("c1", 5).is_ok());
        let cf = std::path::Path::new("/tmp/Containerfile");
        let ctx = std::path::Path::new("/tmp/ctx");
        assert!(mock
            .image_build("img", cf, ctx, &[OsStr::new("--no-cache")])
            .is_ok());
        assert!(mock.image_pull("img").is_ok());
        mock.network_create("n", "10.10.0.0/24", "10.10.0.1")
            .unwrap();
        assert!(mock.network_rm("n").is_ok());
        assert!(mock.cp(&[OsStr::new("a"), OsStr::new("b")]).is_ok());
        // rm_force errors pass through verbatim, stderr intact.
        let err = mock.rm_force("c1").unwrap_err();
        assert_eq!(err.stderr_detail(), "no such container");
        assert!(mock.rm_force_retry("fine").is_ok());
        let retry_err = mock.rm_force_retry("wedged").unwrap_err();
        assert!(matches!(
            retry_err,
            RuntimeError::CommandFailed {
                status_code: Some(125),
                ..
            }
        ));
        // The responder saw every op, in call order.
        let ops = seen.borrow();
        assert_eq!(ops.len(), 10);
    }

    #[test]
    fn op_responder_declining_keeps_defaults_and_queues() {
        let mock = MockBackend::new();
        mock.set_op_responder(Box::new(|op| match op {
            // Only inspect_format is scripted; everything else falls
            // through to the deterministic defaults.
            MockOp::InspectFormat { .. } => Some(MockValue::Str("false".to_owned())),
            _ => None,
        }));
        // EGL-679 queue behavior survives a declining responder.
        mock.push_data_response("queued".to_owned());
        assert_eq!(mock.network_inspect("n", None).unwrap(), "queued");
        assert_eq!(
            mock.inspect_format("c", "{{.State.Running}}").unwrap(),
            "false"
        );
        assert!(!mock.image_exists("img").unwrap());
        assert_eq!(mock.version().unwrap(), "mock-runtime 1.0");
        assert!(mock.ps_names(true, None).unwrap().is_empty());
        assert_eq!(mock.run_detached("c", &[]).unwrap(), "mock-container-id");
    }
}
