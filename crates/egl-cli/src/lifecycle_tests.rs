//! Engine-level §Verification tests for the lifecycle verbs
//! (EGL-685/686): `ensure`, `verify`, and the conf-less
//! `teardown` (1.6b), plus the detect-and-allow lanes
//! `allow`/`disallow` (proxy and `--direct`), `drop-unauthorized`,
//! and `denied`/`denied --direct` (1.6c) run through the real
//! `engine_exit` dispatch — the account lock, the scope prefix,
//! the preflights, and the argv grammar all live — against a
//! scripted `MockBackend`.
//!
//! Two small responders keep the tests declarative:
//!
//! * [`Nft`] — the netns seam: the rootless-netns probe and the nft
//!   reads answered from a chain+set inventory, every mutation argv
//!   recorded (the call-order surface) and optionally refused.
//! * [`Rt`] — the runtime data seam: queued `ps`/`network ls` listings
//!   (first answer pops, later calls repeat the last) and per-name
//!   `rm`/`network rm` refusals.
//!
//! Every assertion pins exact frozen lines, their sink (stdout vs
//! stderr), and the rc class, per the byte-parity authority of the
//! frozen Bash engine.

use std::cell::{Cell, RefCell};
use std::collections::BTreeMap;
use std::ffi::OsStr;
use std::fs;
use std::os::unix::fs::{symlink, MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::rc::Rc;
use std::str::FromStr;

use egl_model::allowlist_v1::parse_proxy_allowlist;
use egl_model::compiler::{
    compile_expected_profile_chain, compile_expected_v6deny_chain, compile_squid_bundle,
};
use egl_model::diag::ExitCode;
use egl_model::net::{gw_mac, Port, StrictIpv4};
use egl_model::pins::PinRecord;
use egl_model::policy::{
    AllowEntry, DirectHost, DirectRule, GatewayConfig, ProfileConfig, ProfileName,
};
use egl_model::sha256::sha256;
use egl_runtime::backend::{CommandOutput, RuntimeError};
use egl_runtime::gateway::GW_LIVE_PROBE_DOMAIN;
use egl_runtime::kit::KitObjectNames;
use egl_runtime::mock::{MockBackend, MockOp, MockValue};
use egl_sys::fs::{
    set_dirsync_fail_for_path, set_dirsync_fails, set_rename_fails, set_source_not_writable,
    set_source_uid_override, set_stage_cleanup_fails, set_temp_write_fails,
};
use egl_sys::lock::try_lock_log_cap;
use egl_sys::process::AccountIdentity;

use crate::preflight::MapEnv;
use crate::stdio::{ScriptedStdin, VerbBudgets};

// --- the fixture ---------------------------------------------------

const MAIN_CONF: &str =
    "schema = 1\n[network]\nsubnet = 10.100.0.0/24\ngateway_ip = 10.100.0.2\ngateway_port = 3128\n[gateway]\nread_timeout = 30\n";

/// A fresh scratch home per test (the engine-lock isolation: every
/// test flocks inside its own `<home>`, so the suite parallelizes).
fn tempdir(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("egl685-life-{tag}-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

/// The kit-test environment: synthetic `testuser` rooted at `home`,
/// non-root, clean census, with executable `NFT_BIN`/`CONNTRACK_BIN`
/// overrides under `<home>/bin` — the lifecycle verbs resolve the
/// netns tools upfront, before any listing or action.
fn kit_env(home: &Path) -> MapEnv {
    let bin = home.join("bin");
    fs::create_dir_all(&bin).unwrap();
    for tool in ["nft", "conntrack"] {
        let path = bin.join(tool);
        fs::write(&path, "#!/bin/sh\nexit 0\n").unwrap();
        let mut perms = fs::metadata(&path).unwrap().permissions();
        perms.set_mode(0o755);
        fs::set_permissions(&path, perms).unwrap();
    }
    MapEnv::new(1000)
        .set("EGRESSLOCK_KIT_ALLOW_NON_ROOT", "1")
        .set("ARCMOCK_PASSWD_HOME", home.to_str().unwrap())
        .set("NFT_BIN", bin.join("nft").to_str().unwrap())
        .set("CONNTRACK_BIN", bin.join("conntrack").to_str().unwrap())
}

fn confdir(home: &Path) -> PathBuf {
    home.join(".config/egresslock")
}

fn state_dir(home: &Path) -> PathBuf {
    home.join(".local/state/egresslock")
}

fn state_profile_dir(home: &Path, profile: &str) -> PathBuf {
    state_dir(home).join("profiles").join(profile)
}

fn pin_path(home: &Path, profile: &str) -> PathBuf {
    state_profile_dir(home, profile).join("pins")
}

fn pending_path(home: &Path, profile: &str) -> PathBuf {
    state_profile_dir(home, profile).join("revoke-pending")
}

/// Seed a per-profile engine state file, creating its `0700` parent
/// directory as the writers do (a test fixture helper only).
fn seed_state_file(_home: &Path, path: &Path, bytes: &[u8]) {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).unwrap();
        fs::set_permissions(parent, fs::Permissions::from_mode(0o700)).unwrap();
    }
    fs::write(path, bytes).unwrap();
}

/// The EGL-117 single-conf disclosure every conf-loading verb
/// prints on stderr first.
fn profile_dir(home: &Path, profile: &str) -> PathBuf {
    confdir(home).join("profiles").join(profile)
}

fn profile_conf(home: &Path, profile: &str) -> PathBuf {
    profile_dir(home, profile).join("profile.conf")
}

fn proxy_allowlist(home: &Path, profile: &str) -> PathBuf {
    profile_dir(home, profile).join("proxy.allowlist")
}

fn direct_allowlist(home: &Path, profile: &str) -> PathBuf {
    profile_dir(home, profile).join("direct.allowlist")
}

fn using_config(home: &Path) -> String {
    format!("using config {}\n", profile_conf(home, "main").display())
}

/// The EGL-563-D2 aggregate Count-mode disclosure (`verify
/// --ensured`).
fn using_configs(home: &Path, n: usize) -> String {
    format!(
        "using configs in {} ({n} profiles)\n",
        confdir(home).join("profiles").display()
    )
}

fn write_conf(home: &Path, profile: &str, body: &str) {
    let dir = profile_dir(home, profile);
    fs::create_dir_all(&dir).unwrap();
    let conf = dir.join("profile.conf");
    fs::write(&conf, body).unwrap();
    chmod_path(&conf, 0o600);
}

fn write_direct_allowlist(home: &Path, profile: &str, body: &str) {
    let dir = profile_dir(home, profile);
    fs::create_dir_all(&dir).unwrap();
    let direct = dir.join("direct.allowlist");
    fs::write(&direct, body).unwrap();
    chmod_path(&direct, 0o600);
}

fn write_proxy_allowlist(home: &Path, profile: &str, body: &str) {
    let dir = profile_dir(home, profile);
    fs::create_dir_all(&dir).unwrap();
    let proxy = dir.join("proxy.allowlist");
    fs::write(&proxy, body).unwrap();
    chmod_path(&proxy, 0o600);
}

fn write_pinned_conf(home: &Path) {
    write_conf(home, "main", MAIN_CONF);
    write_direct_allowlist(home, "main", "10.0.0.5:8443\n");
}

fn write_two_pin_conf(home: &Path) {
    write_conf(home, "main", MAIN_CONF);
    write_direct_allowlist(home, "main", "10.0.0.5:8443\n10.0.0.6:8443\n");
}

fn write_domain_conf(home: &Path, host: &str) {
    write_conf(home, "main", MAIN_CONF);
    write_direct_allowlist(home, "main", &format!("{host}:443\n"));
}

fn args(list: &[&str]) -> Vec<std::ffi::OsString> {
    list.iter().map(std::ffi::OsString::from).collect()
}

/// Run the engine over one argv and collect both sinks (a non-TTY
/// stdin and the zero-wait test budgets).
fn run(list: &[&str], env: &MapEnv, backend: &MockBackend) -> (ExitCode, String, String) {
    run_stdin(list, env, backend, ScriptedStdin::pipe())
}

/// [`run`] with a scripted stdin (the `all` confirmation gates).
fn run_stdin(
    list: &[&str],
    env: &MapEnv,
    backend: &MockBackend,
    stdin: ScriptedStdin,
) -> (ExitCode, String, String) {
    let mut stderr: Vec<u8> = Vec::new();
    let mut stdout: Vec<u8> = Vec::new();
    let mut stdin = stdin;
    let code = crate::engine::engine_exit(
        std::ffi::OsStr::new("/nonexistent/egresslock"),
        &args(list),
        env,
        backend,
        &mut stdin,
        &VerbBudgets::instant(),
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

/// A stderr adapter for the cross-stream order proofs (EGL-681 F1):
/// it captures the stream verbatim AND appends one `notice` event to
/// the shared log the moment the replace notice lands, so the log
/// holds the true notice-vs-removal interleave.
struct NoticeStderr {
    buf: Vec<u8>,
    events: Rc<RefCell<Vec<String>>>,
    seen: bool,
}

impl std::io::Write for NoticeStderr {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.buf.extend_from_slice(buf);
        if !self.seen
            && String::from_utf8_lossy(&self.buf).contains("--replace-gateway — replacing")
        {
            self.seen = true;
            self.events.borrow_mut().push("notice".to_owned());
        }
        Ok(buf.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// [`run`] with the notice-capturing stderr adapter: returns the
/// streams plus the shared event log's snapshot.
fn run_noticing(
    list: &[&str],
    env: &MapEnv,
    backend: &MockBackend,
    events: Rc<RefCell<Vec<String>>>,
) -> (ExitCode, String, String, Vec<String>) {
    let mut stderr = NoticeStderr {
        buf: Vec::new(),
        events: events.clone(),
        seen: false,
    };
    let mut stdout: Vec<u8> = Vec::new();
    let mut stdin = ScriptedStdin::pipe();
    let code = crate::engine::engine_exit(
        std::ffi::OsStr::new("/nonexistent/egresslock"),
        &args(list),
        env,
        backend,
        &mut stdin,
        &VerbBudgets::instant(),
        &mut stderr,
        &mut stdout,
    )
    .unwrap();
    (
        code,
        String::from_utf8(stdout).unwrap(),
        String::from_utf8(stderr.buf).unwrap(),
        events.borrow().clone(),
    )
}

/// [`run`] with caller-supplied sinks — the EGL-774-D4 broken-pipe
/// probes (the post-convergence `Err(io::Error)` is returned, not
/// unwrapped).
fn run_with_sinks(
    list: &[&str],
    env: &MapEnv,
    backend: &MockBackend,
    stderr: &mut dyn std::io::Write,
    stdout: &mut dyn std::io::Write,
) -> std::io::Result<ExitCode> {
    let mut stdin = ScriptedStdin::pipe();
    crate::engine::engine_exit(
        std::ffi::OsStr::new("/nonexistent/egresslock"),
        &args(list),
        env,
        backend,
        &mut stdin,
        &VerbBudgets::instant(),
        stderr,
        stdout,
    )
}

/// The EGL-774-D4 caller-closed-pipe sink: answers `BrokenPipe` to
/// the writes it cuts (the `| grep -qF`, `| head -n 1` shape) and
/// buffers everything before the cut.
#[derive(Debug)]
struct BrokenPipeSink {
    buf: Vec<u8>,
    cut: PipeCut,
}

/// When [`BrokenPipeSink`] starts failing.
#[derive(Debug)]
enum PipeCut {
    /// Every write after `n` newlines have landed (the reader closed
    /// after line `n`).
    AfterNewlines(usize),
    /// The first write fragment starting with the prefix.
    OnPrefix(&'static str),
}

impl BrokenPipeSink {
    fn new(cut: PipeCut) -> Self {
        Self {
            buf: Vec::new(),
            cut,
        }
    }

    fn text(&self) -> String {
        String::from_utf8(self.buf.clone()).unwrap()
    }
}

impl std::io::Write for BrokenPipeSink {
    fn write(&mut self, data: &[u8]) -> std::io::Result<usize> {
        let trip = match self.cut {
            PipeCut::AfterNewlines(n) => {
                self.buf.iter().filter(|byte| **byte == b'\n').count() >= n
            }
            PipeCut::OnPrefix(prefix) => data.starts_with(prefix.as_bytes()),
        };
        if trip {
            return Err(std::io::Error::from(std::io::ErrorKind::BrokenPipe));
        }
        self.buf.extend_from_slice(data);
        Ok(data.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

// --- the scripted seams ---------------------------------------------

fn ok_out(stdout: &str) -> CommandOutput {
    CommandOutput {
        status_code: Some(0),
        stdout: stdout.as_bytes().to_vec(),
        stderr: Vec::new(),
    }
}

fn rc1_out(stderr: &str) -> CommandOutput {
    CommandOutput {
        status_code: Some(1),
        stdout: Vec::new(),
        stderr: stderr.as_bytes().to_vec(),
    }
}

fn rt_err() -> RuntimeError {
    RuntimeError::CommandFailed {
        command: "mock".to_owned(),
        status_code: Some(1),
        stderr: "mock refusal".to_owned(),
    }
}

/// The netns seam: `podman unshare` argv answered from a fixed
/// inventory. The rootless-netns probe (`true`) and every nft read
/// go green unless a `fails` arm or `probe_fails` refuses them; the
/// table listing renders the chains/sets the test
/// declares; every mutation argv is recorded and matched against the
/// `fails` arms (each a joined-argv prefix, e.g. `"delete table"`).
/// A `list chain` probe answers the chain's declared text (the
/// canonical v6 chain by default) and, for an unknown chain, rc 1
/// carrying `No such file or directory` — the stale-unpolicied
/// window — unless `hard_probe` swaps in a refusal without the
/// magic string.
struct Nft {
    /// `list tables` carries the kit table line.
    table: bool,
    chains: Vec<String>,
    sets: Vec<String>,
    fails: Vec<&'static str>,
    /// Explicit `list chain` answers: (chain, bare chain text).
    chain_text: Vec<(String, String)>,
    /// A missing-chain probe refuses without the NSR string (the
    /// hard-probe refusal).
    hard_probe: bool,
    /// `list ruleset` fails rc 1.
    fail_ruleset: bool,
    /// The ensure-swap mode: the `p_main` chain is absent until the
    /// `nft -f -` swap, then answers this text (the fresh-install
    /// seam — a deliberately wrong text opens the post-swap
    /// readback-failure window).
    swap_installs: Option<String>,
    /// Explicit `list set` answers: (set name, bare listing text) —
    /// the EGL-376 drop-set read (`denied --direct`).
    set_text: Vec<(String, String)>,
    /// Whether the `-f -` swap has been seen.
    swapped: RefCell<bool>,
    /// The rootless-netns probe (`true`) refuses rc 1.
    probe_fails: bool,
    /// Fail the Nth conntrack `-L` read (1-based) rc 1 — the one-shot
    /// post-verification confirmation knob (EGL-757 P2 leg 4).
    conntrack_read_fails_at: Option<usize>,
    /// The conntrack `-L` reads answered so far.
    conntrack_reads: Cell<usize>,
    ops: RefCell<Vec<String>>,
}

impl Nft {
    /// No kit table: `list tables` succeeds without the table line —
    /// the frozen `TableRead::Absent`.
    fn absent() -> Self {
        Self {
            table: false,
            chains: Vec::new(),
            sets: Vec::new(),
            fails: Vec::new(),
            chain_text: Vec::new(),
            set_text: Vec::new(),
            hard_probe: false,
            fail_ruleset: false,
            swap_installs: None,
            swapped: RefCell::new(false),
            probe_fails: false,
            conntrack_read_fails_at: None,
            conntrack_reads: Cell::new(0),
            ops: RefCell::new(Vec::new()),
        }
    }

    /// The table exists with the declared chains/sets.
    fn table(chains: &[&str], sets: &[&str]) -> Self {
        Self {
            table: true,
            chains: chains.iter().map(|s| (*s).to_owned()).collect(),
            sets: sets.iter().map(|s| (*s).to_owned()).collect(),
            fails: Vec::new(),
            chain_text: Vec::new(),
            set_text: Vec::new(),
            hard_probe: false,
            fail_ruleset: false,
            swap_installs: None,
            swapped: RefCell::new(false),
            probe_fails: false,
            conntrack_read_fails_at: None,
            conntrack_reads: Cell::new(0),
            ops: RefCell::new(Vec::new()),
        }
    }

    /// The rootless-netns probe (`true`) refuses rc 1.
    fn netns_probe_fails(mut self) -> Self {
        self.probe_fails = true;
        self
    }

    /// Force the joined-argv prefix `arm` to fail rc 1.
    fn fail(mut self, arm: &'static str) -> Self {
        self.fails.push(arm);
        self
    }

    /// Declare one chain's `list chain` text (registered in the
    /// inventory too).
    fn chain(mut self, name: &str, text: String) -> Self {
        let owned = name.to_owned();
        if !self.chains.contains(&owned) {
            self.chains.push(owned);
        }
        self.chain_text.push((name.to_owned(), text));
        self
    }

    /// Missing-chain probes refuse without the NSR string.
    fn hard_probe(mut self) -> Self {
        self.hard_probe = true;
        self
    }

    /// `list ruleset` fails rc 1.
    fn fail_ruleset(mut self) -> Self {
        self.fail_ruleset = true;
        self
    }

    /// Fail the Nth conntrack `-L` read (1-based) rc 1: the one-shot
    /// post-verification confirmation knob (EGL-757 P2 leg 4 — the
    /// step-9 flush must pass, the step-11a confirmation must fail).
    fn conntrack_read_fails_at(mut self, at: usize) -> Self {
        self.conntrack_read_fails_at = Some(at);
        self
    }

    /// The ensure-swap seam: `p_main` is absent until the `nft -f -`
    /// swap, then its `list chain` answers `text` (the readback
    /// compare), and the table grows the chain.
    fn swap_installs(mut self, text: String) -> Self {
        self.swap_installs = Some(text);
        self
    }

    /// Declare one set's `list set` text (registered in the table
    /// inventory too, so the EGL-376 classify probe sees its header).
    fn set(mut self, name: &str, text: String) -> Self {
        let owned = name.to_owned();
        if !self.sets.contains(&owned) {
            self.sets.push(owned);
        }
        self.set_text.push((name.to_owned(), text));
        self
    }

    /// Wire the responder onto `mock` (shared, so the test reads
    /// `ops` after the run).
    fn install(self: &Rc<Self>, mock: &MockBackend) {
        let wired = Rc::clone(self);
        mock.set_responder(Box::new(move |argv, _| wired.answer(argv)));
    }

    /// The mutation/read log: every unshare argv after the tool
    /// binary, joined with single spaces.
    fn ops(&self) -> Vec<String> {
        self.ops.borrow().clone()
    }

    fn answer(&self, argv: &[&OsStr]) -> Result<CommandOutput, RuntimeError> {
        let tail: Vec<String> = argv[1..]
            .iter()
            .map(|a| a.to_string_lossy().into_owned())
            .collect();
        let joined = tail.join(" ");
        self.ops.borrow_mut().push(joined.clone());
        // The rootless-netns probe is the bare `true` argv (the
        // backend supplies `podman unshare`), not an nft exchange.
        if argv.len() == 1 && argv[0] == OsStr::new("true") {
            return Ok(if self.probe_fails {
                rc1_out("mock netns refusal")
            } else {
                ok_out("")
            });
        }
        // Any other bare call: green.
        if tail.is_empty() {
            return Ok(ok_out(""));
        }
        // Conntrack reads share the netns seam; the green fixture
        // answers empty (no rows), and the one-shot knob refuses the
        // Nth read (the step-11a confirmation failure).
        if tail[0] == "-L" {
            let n = self.conntrack_reads.get() + 1;
            self.conntrack_reads.set(n);
            if self.conntrack_read_fails_at == Some(n) {
                return Ok(rc1_out("mock conntrack read refusal"));
            }
            return Ok(ok_out(""));
        }
        if self.fails.iter().any(|arm| joined.starts_with(arm)) {
            return Ok(rc1_out("mock nft refusal"));
        }
        // The ensure swap (`nft -f -`): the one mutation that flips
        // the swap-installed world below.
        if tail[0] == "-f" {
            if self.swap_installs.is_some() {
                *self.swapped.borrow_mut() = true;
            }
            return Ok(ok_out(""));
        }
        let swapped = *self.swapped.borrow();
        if tail[0] == "list" && tail[1] == "tables" {
            let present = if self.swap_installs.is_some() {
                swapped
            } else {
                self.table
            };
            return Ok(if present {
                ok_out("table inet egresslock\n")
            } else {
                ok_out("")
            });
        }
        if tail[0] == "list" && tail[1] == "table" {
            let mut chains = self.chains.clone();
            if self.swap_installs.is_some() && swapped && !chains.iter().any(|c| c == "p_main") {
                chains.push("p_main".to_owned());
            }
            let mut listing = String::from("table inet egresslock {\n");
            for chain in &chains {
                listing.push_str(&format!("\tchain {chain} {{\n"));
                listing.push_str("\t\ttype filter hook forward priority -150; policy accept;\n");
                listing.push_str("\t}\n");
            }
            for set in &self.sets {
                listing.push_str(&format!("\tset {set} {{\n\t\ttype ipv4_addr;\n\t}}\n"));
            }
            listing.push_str("}\n");
            return Ok(ok_out(&listing));
        }
        if tail[0] == "list" && tail[1] == "ruleset" {
            if self.fail_ruleset {
                return Ok(rc1_out("mock ruleset refusal"));
            }
            // The v6deny-only ruleset, nft-indented (the attribution
            // parser walks the real listing shape): chain header at
            // one tab, its rules at two.
            let v6 = compile_expected_v6deny_chain();
            let indented = v6
                .lines()
                .map(|line| format!("\t\t{line}"))
                .collect::<Vec<_>>()
                .join("\n");
            return Ok(ok_out(&format!(
                "table inet egresslock {{\n\tchain p_v6deny {{\n{indented}\n\t}}\n}}\n"
            )));
        }
        if tail[0] == "list" && tail[1] == "set" {
            // The EGL-376 drop-set read (`denied --direct`): the
            // declared text, or an empty read (the empty-record
            // path) for an undeclared set.
            let set = &tail[4];
            if let Some((_, text)) = self.set_text.iter().find(|(name, _)| name == set) {
                return Ok(ok_out(text));
            }
            return Ok(ok_out(""));
        }
        if tail[0] == "list" && tail[1] == "chain" {
            let chain = &tail[4];
            // The swap-installed profile chain: `chain_text`'s answer
            // before the `nft -f -` mutation (the converged ruleset
            // whose pins differ), the swap text after it — absent
            // pre-swap when no text is declared (the fresh install).
            if chain == "p_main" && self.swap_installs.is_some() {
                if swapped {
                    return Ok(ok_out(self.swap_installs.as_deref().unwrap_or_default()));
                }
                if let Some((_, text)) = self.chain_text.iter().find(|(name, _)| name == chain) {
                    return Ok(ok_out(text));
                }
                return Ok(rc1_out("Error: No such file or directory"));
            }
            if let Some((_, text)) = self.chain_text.iter().find(|(name, _)| name == chain) {
                return Ok(ok_out(text));
            }
            if chain == "p_v6deny" {
                return Ok(ok_out(&compile_expected_v6deny_chain()));
            }
            if self.chains.iter().any(|c| c == chain) {
                return Ok(ok_out(
                    "type filter hook forward priority -150; policy accept;\n",
                ));
            }
            return Ok(if self.hard_probe {
                rc1_out("mock hard probe refusal")
            } else {
                rc1_out("Error: No such file or directory")
            });
        }
        if tail[0] == "-br" && tail[1] == "link" {
            // The bridge-confirmation link listing (`ip -br link`).
            return Ok(ok_out("podman9            UP             10.100.0.1/24\n"));
        }
        // Mutations (flush/delete) and the catch-all: green.
        Ok(ok_out(""))
    }
}

/// The runtime data seam: queued `ps`/`network ls` listings (each call
/// pops the next answer; an exhausted queue repeats the last),
/// per-name `rm`/`network rm` refusals, template-keyed inspect
/// answers, and (when a green gateway is declared) the deployed-conf
/// exec answers. Every other op falls through to the mock defaults.
struct Rt {
    ps: RefCell<Vec<Vec<String>>>,
    ps_running: RefCell<Vec<Vec<String>>>,
    nets: RefCell<Vec<Vec<String>>>,
    rm_err: Vec<String>,
    net_rm_err: Vec<String>,
    /// Every `ps_names` call fails (the blind listing).
    ps_blind: bool,
    /// Every `ps_names` call at this 0-based index or later fails
    /// (a listing that goes blind MID-RUN: the caps-step probe,
    /// EGL-620 F7).
    ps_blind_from: Option<usize>,
    /// The `ps_names` calls answered so far.
    ps_calls: Cell<usize>,
    /// Every `network_ls` call fails (the blind listing).
    nets_blind: bool,
    /// Every `network_ls` call at this 0-based index or later fails
    /// (a listing that goes blind MID-RUN: the sweep's own fresh
    /// read, EGL-518-D3).
    nets_blind_from: Option<usize>,
    /// The `network_ls` calls answered so far.
    nets_calls: Cell<usize>,
    /// Network names whose `network_inspect` fails (the missing
    /// network object).
    net_inspect_missing: Vec<String>,
    /// Networks this run created (`network_create`): their inspect
    /// answers the valid JSON synthesized from the create's own
    /// subnet/gateway (the post-install liveness proof).
    created_nets: RefCell<Vec<(String, String, String)>>,
    /// The green gateway fixture (None = no container execs are
    /// scripted; the defaults answer).
    gw: Option<GreenGw>,
    /// The anchor container whose caps read is scripted.
    anchor: Option<String>,
    /// The `{{.State.Running}}` inspect answer for anchor
    /// containers (the policy-verify liveness seam; default up).
    anchor_up: bool,
    /// The anchor's live caps read answers a non-zero CapEff.
    caps_bad: bool,
    /// Containers this run started (`run_detached`): they appear in
    /// every `ps` listing and gate the gateway health answers.
    started: RefCell<Vec<String>>,
    /// The valid `network_inspect` JSON answer (the converged
    /// network's reuse proof).
    net_json: Option<String>,
    /// `image_exists` answers true (the local kit images).
    images_ok: bool,
    /// The gateway health probe stays red (the failed health wait).
    gw_unhealthy: bool,
    /// The deployed-candidate gateway fixture (the ensure green
    /// path's apply + verify answers).
    applied: Option<GreenGw>,
    /// Every apply's container-stage `mktemp -d` refuses (the
    /// pre-commit `ContainerStage` arm, `GatewayApplyProgress::
    /// PreCommit`).
    gateway_stage_fails: bool,
    /// The apply's publication is unprovable: the `egl515-publish`
    /// exec and the stage-sweep `rm -rf` refuse, and the deployed-conf
    /// read window answers a foreign digest (the S-P4
    /// `GatewayApplyProgress::PublicationUnknown` arm).
    publication_unprovable: bool,
    /// The publication-proof window proves the generation but refuses
    /// the stat identity read (`post.i` rc 1) — the S-P5
    /// `GatewayApplyProgress::CommittedUnactivated` arm (EGL-757 P2).
    publication_ident_missing: bool,
    /// The gateway `access.log` bytes (the `denied` proxy-view
    /// fixture): `stat -c %s`, `tail -c N`, and `cat` answer from
    /// them; `None` keeps the mock default (empty output — the
    /// container-down / empty-log contract).
    denied_log: Option<Vec<u8>>,
    /// The shared event log (the cross-stream order proofs): every
    /// `rm_force` lands in it; the notice-adapter appends its event.
    events: Option<Rc<RefCell<Vec<String>>>>,
}

impl Rt {
    fn new() -> Self {
        Self {
            ps: RefCell::new(Vec::new()),
            ps_running: RefCell::new(Vec::new()),
            nets: RefCell::new(Vec::new()),
            rm_err: Vec::new(),
            net_rm_err: Vec::new(),
            ps_blind: false,
            ps_blind_from: None,
            ps_calls: Cell::new(0),
            nets_blind: false,
            nets_blind_from: None,
            nets_calls: Cell::new(0),
            net_inspect_missing: Vec::new(),
            created_nets: RefCell::new(Vec::new()),
            gw: None,
            anchor: None,
            anchor_up: true,
            caps_bad: false,
            started: RefCell::new(Vec::new()),
            net_json: None,
            images_ok: false,
            gw_unhealthy: false,
            applied: None,
            gateway_stage_fails: false,
            publication_unprovable: false,
            publication_ident_missing: false,
            denied_log: None,
            events: None,
        }
    }

    /// Queue the `ps -a` answers (the include-stopped listing).
    fn ps(self, answers: &[&[&str]]) -> Self {
        *self.ps.borrow_mut() = answers
            .iter()
            .map(|a| a.iter().map(|s| (*s).to_owned()).collect())
            .collect();
        self
    }

    /// Queue the `ps` (running-only) answers.
    fn ps_running(self, answers: &[&[&str]]) -> Self {
        *self.ps_running.borrow_mut() = answers
            .iter()
            .map(|a| a.iter().map(|s| (*s).to_owned()).collect())
            .collect();
        self
    }

    /// Queue the `network ls` answers.
    fn nets(self, answers: &[&[&str]]) -> Self {
        *self.nets.borrow_mut() = answers
            .iter()
            .map(|a| a.iter().map(|s| (*s).to_owned()).collect())
            .collect();
        self
    }

    /// Refuse `rm -f` for these container names.
    fn rm_err(mut self, names: &[&str]) -> Self {
        self.rm_err = names.iter().map(|s| (*s).to_owned()).collect();
        self
    }

    /// Refuse `network rm` for these network names.
    fn net_rm_err(mut self, names: &[&str]) -> Self {
        self.net_rm_err = names.iter().map(|s| (*s).to_owned()).collect();
        self
    }

    /// Fail every `ps_names` call (the blind container listing).
    fn blind_ps(mut self) -> Self {
        self.ps_blind = true;
        self
    }

    /// Fail every `ps_names` call at this 0-based index or later —
    /// the mid-run blindness window: the early probe and policy read
    /// succeed, the point-of-use caps probe goes blind (EGL-620 F7).
    fn ps_blind_from(mut self, from: usize) -> Self {
        self.ps_blind_from = Some(from);
        self
    }

    /// Fail every `network_ls` call (the blind network listing).
    fn blind_nets(mut self) -> Self {
        self.nets_blind = true;
        self
    }

    /// Fail every `network_ls` call at this 0-based index or later —
    /// the mid-run blindness window: the caller's first listing
    /// succeeds, the sweep's FRESH read goes blind (EGL-518-D3).
    fn nets_blind_from(mut self, from: usize) -> Self {
        self.nets_blind_from = Some(from);
        self
    }

    /// Fail `network_inspect` for these network names (the missing
    /// network object).
    fn net_inspect_missing(mut self, names: &[&str]) -> Self {
        self.net_inspect_missing = names.iter().map(|s| (*s).to_owned()).collect();
        self
    }

    /// The anchor's live caps read answers a non-zero CapEff.
    fn caps_bad(mut self) -> Self {
        self.caps_bad = true;
        self
    }

    /// The anchor container whose live caps read is scripted.
    fn anchor(mut self, name: &str) -> Self {
        self.anchor = Some(name.to_owned());
        self
    }

    /// Drive the `{{.State.Running}}` inspect answer for anchor
    /// containers (the policy-verify liveness seam; default up).
    fn anchor_running(mut self, up: bool) -> Self {
        self.anchor_up = up;
        self
    }

    /// Declare the green gateway fixture for `profile` (the synthetic
    /// deployed conf, its allowlist group, the EGL-393 probe token,
    /// and the live 302) plus the anchor whose caps read goes green.
    fn with_green_gateway(mut self, profile: &ProfileConfig) -> Self {
        self.gw = Some(GreenGw::new(profile));
        self.anchor = Some(
            KitObjectNames::for_profile(&profile.name)
                .anchor_name()
                .to_owned(),
        );
        self
    }

    /// Declare the deployed-candidate gateway fixture — the conf the
    /// engine's own compiler emits for `allowlist` (the bundle the
    /// apply path stages, publishes, and finally verifies) — plus
    /// the anchor caps read.
    fn with_applied_gateway(
        mut self,
        profile: &ProfileConfig,
        allowlist_src_display: &str,
        allowlist: &[u8],
    ) -> Self {
        self.applied = Some(GreenGw::deployed_candidate(
            profile,
            allowlist_src_display,
            allowlist,
        ));
        self.anchor = Some(
            KitObjectNames::for_profile(&profile.name)
                .anchor_name()
                .to_owned(),
        );
        self
    }

    /// The valid `network_inspect` JSON (the network reuse proof).
    fn net_json(mut self, json: &str) -> Self {
        self.net_json = Some(json.to_owned());
        self
    }

    /// `image_exists` answers true for every image.
    fn images_ok(mut self) -> Self {
        self.images_ok = true;
        self
    }

    /// The gateway health probe stays red (the failed health wait).
    fn gw_unhealthy(mut self) -> Self {
        self.gw_unhealthy = true;
        self
    }

    /// Every apply's container-stage `mktemp -d` refuses (the
    /// pre-commit `ContainerStage` failure).
    fn gateway_stage_fails(mut self) -> Self {
        self.gateway_stage_fails = true;
        self
    }

    /// The apply's publication is unprovable (the S-P4
    /// `PublicationUnknown` failure): the publish exec and the
    /// stage-sweep `rm -rf` refuse, and the deployed-conf read
    /// answers a foreign generation.
    fn publication_unprovable(mut self) -> Self {
        self.publication_unprovable = true;
        self
    }

    /// The publication proof proves the generation but refuses the
    /// stat identity read (the S-P5 `CommittedUnactivated` arm).
    fn publication_ident_missing(mut self) -> Self {
        self.publication_ident_missing = true;
        self
    }

    /// Declare the gateway `access.log` bytes (the `denied`
    /// proxy-view fixture).
    fn denied_log(mut self, log: Vec<u8>) -> Self {
        self.denied_log = Some(log);
        self
    }

    /// Attach the shared event log (the cross-stream order proofs).
    fn events(mut self, events: Rc<RefCell<Vec<String>>>) -> Self {
        self.events = Some(events);
        self
    }

    fn install(self: &Rc<Self>, mock: &MockBackend) {
        let wired = Rc::clone(self);
        mock.set_op_responder(Box::new(move |op| wired.answer(op)));
    }

    fn pop(queue: &RefCell<Vec<Vec<String>>>) -> Vec<String> {
        let mut q = queue.borrow_mut();
        if q.len() > 1 {
            q.remove(0)
        } else {
            q.first().cloned().unwrap_or_default()
        }
    }

    fn answer(&self, op: &MockOp) -> Option<MockValue> {
        match op {
            MockOp::PsNames {
                include_stopped, ..
            } => {
                let call = self.ps_calls.get();
                self.ps_calls.set(call + 1);
                if self.ps_blind || self.ps_blind_from.is_some_and(|from| call >= from) {
                    return Some(MockValue::Err(rt_err()));
                }
                // Containers this run started are listed from their
                // `run_detached` on (the running AND the registered
                // view — the unwind's removal oracle).
                let queue = if *include_stopped {
                    &self.ps
                } else {
                    &self.ps_running
                };
                let mut names = Self::pop(queue);
                for name in self.started.borrow().iter() {
                    if !names.iter().any(|n| n == name) {
                        names.push(name.clone());
                    }
                }
                Some(MockValue::StrList(names))
            }
            MockOp::NetworkLs { .. } => {
                let call = self.nets_calls.get();
                self.nets_calls.set(call + 1);
                if self.nets_blind || self.nets_blind_from.is_some_and(|from| call >= from) {
                    return Some(MockValue::Err(rt_err()));
                }
                Some(MockValue::StrList(Self::pop(&self.nets)))
            }
            MockOp::NetworkInspect { network, format } => {
                if format.as_deref() == Some("{{.NetworkInterface}}") {
                    return Some(MockValue::Str("podman9".to_owned()));
                }
                if format.is_none() {
                    // A network this run created answers the valid
                    // JSON synthesized from its own create argv (the
                    // post-install liveness proof); the missing knob
                    // applies only before the create.
                    if let Some((_, subnet, gateway)) = self
                        .created_nets
                        .borrow()
                        .iter()
                        .find(|(name, _, _)| name == network)
                        .cloned()
                    {
                        return Some(MockValue::Str(format!(
                            "[{{\"name\":\"{network}\",\"driver\":\"bridge\",\
                             \"ipv6_enabled\":false,\"subnets\":[{{\"subnet\":\"{subnet}\",\
                             \"gateway\":\"{gateway}\"}}]}}]"
                        )));
                    }
                    if let Some(json) = &self.net_json {
                        return Some(MockValue::Str(json.clone()));
                    }
                }
                if self.net_inspect_missing.iter().any(|n| n == network) {
                    return Some(MockValue::Err(rt_err()));
                }
                None
            }
            MockOp::NetworkCreate {
                network,
                subnet_cidr,
                gateway_ip,
            } => {
                let mut created = self.created_nets.borrow_mut();
                if !created.iter().any(|(name, _, _)| name == network) {
                    created.push((network.clone(), subnet_cidr.clone(), gateway_ip.clone()));
                }
                None
            }
            MockOp::ImageExists { .. } => self.images_ok.then_some(MockValue::Bool(true)),
            MockOp::RunDetached { name, .. } => {
                let mut started = self.started.borrow_mut();
                if !started.iter().any(|n| n == name) {
                    started.push(name.clone());
                }
                None
            }
            MockOp::InspectFormat { container, format } => {
                if format == "{{.State.Running}}" && container.starts_with("egresslock-anchor-") {
                    return Some(MockValue::Str(
                        if self.anchor_up { "true" } else { "false" }.to_owned(),
                    ));
                }
                // The kit-derived MAC pin (EGL-123-D3): only a
                // gateway this run sees running carries it.
                if format.starts_with("{{(index .NetworkSettings.Networks") {
                    if let Some(mac) = self.live_gw_mac(container) {
                        return Some(MockValue::Str(mac));
                    }
                    return Some(MockValue::Str(String::new()));
                }
                if format.contains(".NetworkSettings") {
                    if let Some(gw) = self.gw.as_ref() {
                        return Some(MockValue::Str(gw.netinfo.clone()));
                    }
                    if let Some(gw) = self.applied.as_ref() {
                        return Some(MockValue::Str(gw.netinfo.clone()));
                    }
                }
                if format == "{{.State.StartedAt}}" {
                    return Some(MockValue::Str("2026-12-01T00:00:00.000000000Z".to_owned()));
                }
                None
            }
            MockOp::Exec {
                container, argv, ..
            } => self.answer_exec(container, argv),
            MockOp::RmForce { name } | MockOp::RmForceRetry { name } => {
                // The shared-order proof: when a log is attached,
                // every removal lands in it (the EGL-681 F1
                // notice-vs-removal interleave).
                if let Some(events) = &self.events {
                    events.borrow_mut().push(format!("rm_force {name}"));
                }
                self.rm_err
                    .iter()
                    .any(|n| n == name)
                    .then(|| MockValue::Err(rt_err()))
            }
            MockOp::NetworkRm { network } => self
                .net_rm_err
                .iter()
                .any(|n| n == network)
                .then(|| MockValue::Err(rt_err())),
            _ => None,
        }
    }

    /// The kit MAC a running gateway carries (the EGL-123-D3 pin) —
    /// `None` when the container is not a fixture gateway this run
    /// sees running.
    fn live_gw_mac(&self, container: &str) -> Option<String> {
        let fixture_gw = self
            .gw
            .as_ref()
            .or(self.applied.as_ref())
            .filter(|gw| gw.gwname == container)?;
        let running = self.gw_running(container);
        running.then(|| fixture_gw.mac.clone())
    }

    /// Whether `container` is in this run's running view: scripted
    /// in the base `ps` listing or started by this run.
    fn gw_running(&self, container: &str) -> bool {
        if self.started.borrow().iter().any(|n| n == container) {
            return true;
        }
        self.ps_running
            .borrow()
            .first()
            .map(|list| list.iter().any(|n| n == container))
            .unwrap_or(false)
    }

    /// The container exec answers: the kit containers' caps reads
    /// and, when a gateway fixture is declared, its layout probe,
    /// parse check, conf read, and every EGL-515 window.
    fn answer_exec(&self, container: &str, argv: &[String]) -> Option<MockValue> {
        let head = argv.first().map(String::as_str)?;
        // The live caps read (`cat /proc/1/status`) on any kit
        // container: the anchor and the gateway hardening gates.
        if container.starts_with("egresslock-")
            && head == "cat"
            && argv.get(1).map(String::as_str) == Some("/proc/1/status")
        {
            let body = if self.caps_bad {
                "Name: squid\nCapEff: 0000000000000001\nNoNewPrivs: 1\n"
            } else {
                "Name: squid\nCapEff: 0000000000000000\nNoNewPrivs: 1\n"
            };
            return Some(MockValue::Output(ok_out(body)));
        }
        // The loopback health probe (the standalone `exec 3<>`
        // window — never the batch script, which embeds /dev/tcp in
        // its own probe op): red only when scripted.
        if head == "bash"
            && argv
                .get(2)
                .is_some_and(|s| s.starts_with("exec 3<>/dev/tcp/"))
        {
            return if self.gw_unhealthy {
                Some(MockValue::Output(rc_out(1, "")))
            } else {
                None
            };
        }
        // The container stage dir (`mktemp -d` under the layout
        // cfgdir) — a whitespace-free path past the template prefix.
        // `gateway_stage_fails` refuses it: the pre-commit
        // `ContainerStage` arm.
        if head == "mktemp" {
            if self.gateway_stage_fails {
                return Some(MockValue::Output(rc1_out("mock mktemp refusal")));
            }
            let template = argv.get(2).map(String::as_str).unwrap_or_default();
            return Some(MockValue::Output(ok_out(&format!(
                "{}mock685",
                template.strip_suffix("XXXXXX").unwrap_or(template)
            ))));
        }
        // The `denied` gateway-log fixture (EGL-252): the stat /
        // tail -c N / cat reads of /var/log/squid/access.log answer
        // from the declared bytes.
        if let Some(log) = self.denied_log.as_ref() {
            if container.starts_with("egresslock-gateway-")
                && argv.iter().any(|a| a == "/var/log/squid/access.log")
            {
                if head == "stat" && argv.get(1).map(String::as_str) == Some("-c") {
                    return Some(MockValue::Output(ok_out(&format!("{}\n", log.len()))));
                }
                if head == "tail" && argv.get(1).map(String::as_str) == Some("-c") {
                    let n: usize = argv
                        .get(2)
                        .and_then(|s| s.parse().ok())
                        .unwrap_or(usize::MAX);
                    let start = log.len().saturating_sub(n);
                    return Some(MockValue::Output(ok_out_bytes(&log[start..])));
                }
                if head == "cat" {
                    return Some(MockValue::Output(ok_out_bytes(log)));
                }
            }
        }
        let gw = self.gw.as_ref().or(self.applied.as_ref())?;
        if container != gw.gwname {
            return None;
        }
        // The S-P4 seam: the best-effort stage sweep refuses, so a
        // lost rename can never be proven pre- or post-publication
        // (`PublicationUnknown`).
        if self.publication_unprovable
            && head == "rm"
            && argv.get(1).map(String::as_str) == Some("-rf")
            && argv
                .get(2)
                .is_some_and(|arg| arg.contains(".egresslock-stage."))
        {
            return Some(MockValue::Output(rc1_out("mock stage sweep refusal")));
        }
        if head == "bash" {
            // The S-P4 seam: the publication script refuses (the lost
            // client result); the read window below answers foreign.
            if self.publication_unprovable
                && argv.get(3).map(String::as_str) == Some("egl515-publish")
            {
                return Some(MockValue::Output(rc1_out("mock publish refusal")));
            }
            match argv.get(3).map(String::as_str) {
                Some("egl515-batch") => return self.answer_batch(argv),
                // The reload witness window (EGL-394 F2/H2): the
                // same stream identity before and after, the prefix
                // empty (a size-0 baseline), the config named.
                Some("egl515-reload") => {
                    let mut out = String::new();
                    for (key, payload) in [
                        ("s1", "6:7 0"),
                        ("p", ""),
                        ("t", ""),
                        ("w1", ""),
                        ("w2", ""),
                        ("s2", "6:7 0"),
                    ] {
                        out.push_str(&format!("{key}\t0\t{payload}\n"));
                    }
                    return Some(MockValue::Output(ok_out(&out)));
                }
                // The post-verify cleanup read: the deployed conf's
                // exact bytes and an empty directory listing.
                Some("egl515-cleanup") => {
                    return Some(MockValue::Output(ok_out(&format!(
                        "cfg 0 {}\nfind 0 \n",
                        b64_encode(&gw.conf)
                    ))));
                }
                _ => {}
            }
            return None;
        }
        match head {
            "test" => Some(MockValue::Output(rc_out(0, ""))),
            "squid" => Some(MockValue::Output(rc_out(0, ""))),
            "cat" if argv.get(1).is_some_and(|s| s.ends_with("/squid.conf")) => {
                Some(MockValue::Output(ok_out_bytes(&gw.conf)))
            }
            _ => None,
        }
    }

    /// One EGL-515 batch window (argv: `bash -c … egl515-batch key op
    /// arg …`), routed by its key set.
    fn answer_batch(&self, argv: &[String]) -> Option<MockValue> {
        let gw = self.gw.as_ref().or(self.applied.as_ref())?;
        let batch_record = |key: &str, rc: i32, payload: &str| format!("{key}\t{rc}\t{payload}\n");
        let has = |key: &str| argv.iter().any(|a| a == key);
        // The key/op/arg triples, stepped from the argv tail
        // (`egl515-batch k1 op1 arg1 k2 op2 arg2 …`).
        let triples = argv
            .iter()
            .skip(4)
            .step_by(3)
            .zip(argv.iter().skip(5).step_by(3))
            .zip(argv.iter().skip(6).step_by(3))
            .map(|((key, op), arg)| (key.as_str(), op.as_str(), arg.as_str()))
            .collect::<Vec<_>>();
        let group_sha = |arg: &str| {
            arg.rsplit('/')
                .next()
                .unwrap_or_default()
                .rsplit('.')
                .next()
                .unwrap_or_default()
                .to_owned()
        };
        let mut out = String::new();
        // The log-cap stat window: every stream absent.
        if has("access.s") {
            for key in ["access.s", "cache.s", "access.1", "cache.1"] {
                out.push_str(&batch_record(key, 1, ""));
            }
            return Some(MockValue::Output(ok_out(&out)));
        }
        // The converged health window: the loopback probe plus the
        // live caps — green only for a gateway this run sees
        // running.
        if has("probe") && has("caps") {
            let probe_rc = if self.gw_running(&gw.gwname) && !self.gw_unhealthy {
                0
            } else {
                1
            };
            out.push_str(&batch_record("probe", probe_rc, ""));
            out.push_str(&batch_record("caps", 0, "0000000000000000 1"));
            return Some(MockValue::Output(ok_out(&out)));
        }
        // The warm-reload gate: liveness, PID 1 argv, and the
        // size-0 cache.log baseline.
        if has("gate.probe") {
            out.push_str(&batch_record("gate.probe", 0, ""));
            out.push_str(&batch_record("gate.argv", 0, ""));
            out.push_str(&batch_record("pre.b", 0, "6:7 0"));
            return Some(MockValue::Output(ok_out(&out)));
        }
        // The staged/published group probe: the staged copies are
        // regular files whose hashes are their names; every
        // published target is absent (the no-clobber link follows).
        if has("v0.l") || has("p0.l") {
            for (key, op, arg) in &triples {
                let payload = match (*key, *op) {
                    (_, "h") if key.starts_with('v') => group_sha(arg),
                    _ => String::new(),
                };
                let rc = match (*key, *op) {
                    (_, "L") => 1,
                    (_, "e") => 1,
                    _ => 0,
                };
                out.push_str(&batch_record(key, rc, &payload));
            }
            return Some(MockValue::Output(ok_out(&out)));
        }
        // The created-links window: each link is a regular file
        // whose hash is its content-addressed name.
        if has("q0.l") {
            for (key, op, arg) in &triples {
                let (rc, payload) = match (*key, *op) {
                    (_, "L") => (1, String::new()),
                    (_, "h") => (0, group_sha(arg)),
                    _ => (0, String::new()),
                };
                out.push_str(&batch_record(key, rc, &payload));
            }
            return Some(MockValue::Output(ok_out(&out)));
        }
        // The candidate/target window: the staged candidate is the
        // generation, the deployed target is still absent.
        if has("cand.l") {
            for (key, op, _) in &triples {
                let (rc, payload) = match (*key, *op) {
                    ("cand.h", _) => (0, gw.conf_sha.as_str()),
                    ("tgt.h", _) => (0, gw.conf_sha.as_str()),
                    ("tgt.e", _) => (1, ""),
                    (_, "L") => (1, ""),
                    _ => (0, ""),
                };
                out.push_str(&batch_record(key, rc, payload));
            }
            return Some(MockValue::Output(ok_out(&out)));
        }
        // The publication proof: the deployed generation plus the
        // stat identity. The S-P4 seam answers a foreign generation
        // (never the candidate's), so the rename outcome stays
        // unproven.
        if has("post.h") {
            let generation = if self.publication_unprovable {
                FOREIGN_GENERATION
            } else {
                &gw.conf_sha
            };
            out.push_str(&batch_record("post.h", 0, generation));
            out.push_str(&batch_record("post.e", 0, ""));
            out.push_str(&batch_record("post.l", 1, ""));
            if self.publication_ident_missing {
                // The committed-but-unactivated seam (EGL-757 P2
                // leg 1): the generation is proven, the stat identity
                // read refuses, so `read.ident.is_none()` selects
                // `CommittedUnactivated`.
                out.push_str(&batch_record("post.i", 1, ""));
            } else {
                out.push_str(&batch_record("post.i", 0, GW_STAT_IDENT));
            }
            return Some(MockValue::Output(ok_out(&out)));
        }
        // The post-reload / post-restart deployed-state proof: the
        // REQUESTED keys only (an unrequested record would fail the
        // whole batch closed) — argv rc 0, the deployed conf hash,
        // the proved shapes, and the healthy probe.
        if has("active.h") {
            for (key, op, _) in &triples {
                let (rc, payload) = match (*key, *op) {
                    ("argv", _) => (0, String::new()),
                    ("active.h", _) => (0, gw.conf_sha.clone()),
                    ("active.e", _) => (0, String::new()),
                    ("active.l", _) => (1, String::new()),
                    ("active.i", _) => (0, GW_STAT_IDENT.to_owned()),
                    ("active.probe", _) => (0, String::new()),
                    _ => (0, String::new()),
                };
                out.push_str(&batch_record(key, rc, &payload));
            }
            return Some(MockValue::Output(ok_out(&out)));
        }
        // The live-token window.
        if has("live.g") {
            for (i, hash) in gw.group_hashes.iter().enumerate() {
                out.push_str(&batch_record(&format!("g{i}.h"), 0, hash));
            }
            out.push_str(&batch_record("live.g", 0, &gw.b64_live_http.clone()));
            out.push_str(&batch_record("live.c", 0, "0000000000000000 1"));
            return Some(MockValue::Output(ok_out(&out)));
        }
        // The deployed-conf identity window.
        out.push_str(&batch_record("argv", 0, ""));
        out.push_str(&batch_record("verify.h", 0, &gw.conf_sha));
        out.push_str(&batch_record("verify.e", 0, ""));
        out.push_str(&batch_record("verify.l", 1, ""));
        out.push_str(&batch_record("verify.i", 0, GW_STAT_IDENT));
        Some(MockValue::Output(ok_out(&out)))
    }
}

/// The `%d:%i %s %z` stat identity every deployed-conf window
/// answers (the publication proof's `post.i`, the active proof, and
/// the verify identity window must agree).
const GW_STAT_IDENT: &str = "6:7 1234 2026-11-30 01:02:03.456789000 +0000";

/// A syntactically valid generation that is never the fixture's own
/// (the S-P4 unprovable-publication answer).
const FOREIGN_GENERATION: &str = "0000000000000000000000000000000000000000000000000000000000000000";

/// The self-consistent green gateway fixture: a synthetic deployed
/// squid.conf (one content-addressed allowlist group + the EGL-393
/// probe block whose token the body+manifest hash to), the live 302
/// carrying that token, and the netinfo row with the deterministic
/// gateway MAC.
struct GreenGw {
    gwname: String,
    conf: Vec<u8>,
    conf_sha: String,
    group_hashes: Vec<String>,
    b64_live_http: String,
    netinfo: String,
    mac: String,
}

impl GreenGw {
    /// The hand-consistent deployed conf (the verify-only fixture).
    fn new(profile: &ProfileConfig) -> Self {
        let kit = KitObjectNames::for_profile(&profile.name);
        const CFGDIR: &str = "/etc/squid/egresslock";
        // One content-addressed allowlist group.
        let content = "example.org\n";
        let hash = to_hex(&sha256(content.as_bytes()));
        let name = format!("allowlist.domains.{hash}");
        let reference = format!("\"{CFGDIR}/{name}\"");
        let mut body = format!("acl egl_local src {}\n", profile.subnet);
        body.push_str(&format!("acl egl_dst dstdomain -n {reference}\n"));
        body.push_str("http_access allow egl_local\n");
        // The manifest and the EGL-393 probe token the body+manifest
        // hash to (the generator's exact placement: strictly before
        // the first `http_access ` line).
        let manifest = format!("{hash}  {name}\n");
        let token_input = format!("EGL-393 live-probe v1\n{body}manifest\n{manifest}");
        let token = to_hex(&sha256(token_input.as_bytes()));
        let block = [
            "# EGL-393-LIVE-PROBE BEGIN v1".to_owned(),
            format!("acl egl393_probe_dst dstdomain -n {GW_LIVE_PROBE_DOMAIN}"),
            format!("deny_info 302:http://{GW_LIVE_PROBE_DOMAIN}/live/{token} egl393_probe_dst"),
            "http_access deny egl393_probe_dst".to_owned(),
            "# EGL-393-LIVE-PROBE END".to_owned(),
        ];
        let mut lines: Vec<String> = body.lines().map(str::to_owned).collect();
        let first_access = lines
            .iter()
            .position(|l| l.starts_with("http_access "))
            .map(|i| i + 1)
            .unwrap_or(lines.len());
        for (offset, block_line) in block.iter().enumerate() {
            lines.insert(first_access - 1 + offset, block_line.clone());
        }
        let mut conf = lines.join("\n");
        conf.push('\n');
        let live_http = format!(
            "HTTP/1.1 302 Found\r\nLocation: http://{GW_LIVE_PROBE_DOMAIN}/live/{token}\r\n\r\n"
        );
        let mac = gw_mac(&profile.name, profile.gateway.ip).to_string();
        Self {
            gwname: kit.gateway_name().to_owned(),
            conf_sha: to_hex(&sha256(conf.as_bytes())),
            conf: conf.into_bytes(),
            group_hashes: vec![hash],
            b64_live_http: b64_encode(live_http.as_bytes()),
            netinfo: format!("{}|{}|{}\n", kit.network_name(), profile.gateway.ip, mac),
            mac,
        }
    }

    /// The deployed-candidate fixture (the ensure green path): the
    /// exact bundle the engine's own compiler emits for
    /// `allowlist` — the conf the apply stages, publishes, and
    /// finally verifies — with its manifest token and live 302.
    fn deployed_candidate(
        profile: &ProfileConfig,
        allowlist_src_display: &str,
        allowlist: &[u8],
    ) -> Self {
        let kit = KitObjectNames::for_profile(&profile.name);
        const CFGDIR: &str = "/etc/squid/egresslock";
        let parsed =
            parse_proxy_allowlist(allowlist, &profile.name, allowlist_src_display).unwrap();
        let folded: Vec<AllowEntry> = parsed.iter().map(|entry| entry.entry.clone()).collect();
        let bundle =
            compile_squid_bundle(profile, allowlist_src_display, CFGDIR, &folded, &[]).unwrap();
        let live_http = format!(
            "HTTP/1.1 302 Found\r\nLocation: http://{GW_LIVE_PROBE_DOMAIN}/live/{}\r\n\r\n",
            bundle.live_probe_token
        );
        let mac = gw_mac(&profile.name, profile.gateway.ip).to_string();
        Self {
            gwname: kit.gateway_name().to_owned(),
            conf_sha: to_hex(&sha256(bundle.squid_conf.as_bytes())),
            conf: bundle.squid_conf.into_bytes(),
            group_hashes: bundle.groups.iter().map(|g| g.sha256_hex.clone()).collect(),
            b64_live_http: b64_encode(live_http.as_bytes()),
            netinfo: format!("{}|{}|{}\n", kit.network_name(), profile.gateway.ip, mac),
            mac,
        }
    }
}

fn to_hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// A tiny standard-alphabet base64 encoder for the `live.g` payload.
fn b64_encode(bytes: &[u8]) -> String {
    const TABLE: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for chunk in bytes.chunks(3) {
        let b = [
            chunk[0],
            *chunk.get(1).unwrap_or(&0),
            *chunk.get(2).unwrap_or(&0),
        ];
        let n = (u32::from(b[0]) << 16) | (u32::from(b[1]) << 8) | u32::from(b[2]);
        out.push(TABLE[(n >> 18) as usize & 63] as char);
        out.push(TABLE[(n >> 12) as usize & 63] as char);
        out.push(match chunk.len() {
            1 => '=',
            _ => TABLE[(n >> 6) as usize & 63] as char,
        });
        out.push(match chunk.len() {
            3 => TABLE[n as usize & 63] as char,
            _ => '=',
        });
    }
    out
}

fn rc_out(rc: i32, stdout: &str) -> CommandOutput {
    CommandOutput {
        status_code: Some(rc),
        stdout: stdout.as_bytes().to_vec(),
        stderr: Vec::new(),
    }
}

fn ok_out_bytes(stdout: &[u8]) -> CommandOutput {
    CommandOutput {
        status_code: Some(0),
        stdout: stdout.to_vec(),
        stderr: Vec::new(),
    }
}

/// The `main` profile the fixture confs parse to (kept in lockstep
/// with [`MAIN_CONF`]).
fn main_profile() -> ProfileConfig {
    ProfileConfig {
        name: ProfileName::from_str("main").unwrap(),
        subnet: "10.100.0.0/24".parse().unwrap(),
        gateway: GatewayConfig {
            ip: "10.100.0.2".parse().unwrap(),
            port: egl_model::net::Port::try_from(3128u16).unwrap(),
        },
        read_timeout_secs: 30,
        direct_rules: Vec::new(),
    }
}

/// The `main` profile with one domain allow-host (the DNS-drift
/// fixture; kept in lockstep with the drift test's conf).
fn domain_profile() -> ProfileConfig {
    ProfileConfig {
        direct_rules: vec![DirectRule {
            host: DirectHost::Domain("example.com".parse().unwrap()),
            port: Port::try_from(443u16).unwrap(),
        }],
        ..main_profile()
    }
}

/// The full green policy seam for `profile`: the nft answers whose
/// chain text is the compiled canonical chain (record-basis pins for
/// a domain-rule profile).
fn green_nft(
    profile: &ProfileConfig,
    pins: &BTreeMap<DirectHost, Vec<egl_model::net::StrictIpv4>>,
) -> Nft {
    let chain = compile_expected_profile_chain(profile, "podman9", pins).unwrap();
    Nft::table(&["p_v6deny", "p_main"], &[]).chain("p_main", chain)
}

/// EGL-795 D4 / R1: an unmigrated v0.15 confdir (a regular `*.conf`
/// plus a broken symlink `dangling.conf`) refuses every profile-reading
/// engine verb with rc 2, the exact migration hint, and zero backend
/// work; explicit single-profile `teardown <name>` remains the escape
/// hatch and leaves the legacy files untouched.
#[test]
fn legacy_flat_conf_guard_refuses_engine_verbs_and_named_teardown_still_works() {
    let home = tempdir("legacy-guard-matrix");
    let dir = confdir(&home);
    fs::create_dir_all(&dir).unwrap();
    fs::write(dir.join("main.conf"), b"profile main 10.100.0.0/24\n").unwrap();
    symlink(dir.join("missing-target"), dir.join("dangling.conf")).unwrap();
    let env = kit_env(&home);
    let expected_stderr = format!(
        "Error: unmigrated v0.15 profile config(s) in '{}': dangling.conf, main.conf\n  \
         v0.16 stores profiles in '{}/profiles/<name>/{{profile.conf, proxy.allowlist, \
         direct.allowlist}}'.\n  \
         Run the migration script: scripts/migrate-v015-to-v016.sh (see \
         docs/setup/upgrade.md)\n  \
         Nothing was changed (fail closed).\n",
        dir.display(),
        dir.display()
    );
    for verb in [
        vec!["teardown", "--orphans"],
        vec!["teardown", "all", "--yes"],
        vec!["ensure", "main"],
        vec!["verify", "main"],
        vec!["list"],
        vec!["init", "newone"],
        vec!["network", "main"],
        vec!["allowlist", "main"],
        vec!["allow", "main", "example.test"],
        vec!["disallow", "main", "example.test"],
    ] {
        let backend = MockBackend::new();
        let (code, stdout, stderr) = run(&verb, &env, &backend);
        assert_eq!(code, ExitCode::Usage, "rc for {verb:?}: {stderr}");
        assert_eq!(stdout, "", "stdout for {verb:?}");
        assert_eq!(stderr, expected_stderr, "stderr for {verb:?}");
        assert!(
            backend.calls().is_empty(),
            "backend calls for {verb:?}: {:?}",
            backend.calls()
        );
        assert!(
            !dir.join("profiles").exists(),
            "guard wrote profiles/ for {verb:?}"
        );
    }
    // R1 escape hatch: explicit teardown <name> bypasses the guard.
    let backend = MockBackend::new();
    let nft = Rc::new(Nft::absent());
    nft.install(&backend);
    let (code, stdout, stderr) = run(&["teardown", "main"], &env, &backend);
    assert_eq!(code, ExitCode::Ok, "{stderr}");
    assert_eq!(stderr, "");
    assert!(
        stdout.contains("nothing left for profile 'main'\n"),
        "stdout: {stdout}"
    );
    assert_eq!(nft.ops(), ["list tables"]);
    assert!(dir.join("main.conf").is_file());
    assert!(fs::symlink_metadata(dir.join("dangling.conf")).is_ok());
    assert!(!dir.join("profiles").exists());
    let _ = fs::remove_dir_all(&home);
}

/// EGL-795 D4/F8: the legacy guard resolves installed hint paths via
/// the EGL-556 share-root chain (regular files only; relative
/// fallback independently), and `egresslock doctor` runs the guard
/// before printing any host-env tool-check rows.
#[test]
fn legacy_guard_hint_paths_resolve_and_doctor_guard_precedes_tool_rows() {
    let home = tempdir("legacy-guard-paths");
    let dir = confdir(&home);
    fs::create_dir_all(&dir).unwrap();
    fs::write(dir.join("main.conf"), b"profile main 10.100.0.0/24\n").unwrap();
    let share = home.join("share");
    let script = share.join("scripts/migrate-v015-to-v016.sh");
    let doc = share.join("docs/setup/upgrade.md");
    fs::create_dir_all(script.parent().unwrap()).unwrap();
    fs::create_dir_all(doc.parent().unwrap()).unwrap();
    fs::write(&script, b"#!/bin/sh\n").unwrap();
    fs::write(&doc, b"# upgrade\n").unwrap();
    let env = kit_env(&home).set("EGRESSLOCK_SHARE", share.to_str().unwrap());

    // F8: doctor resolves the account and guards before the tool rows.
    let (code, stdout, stderr) = run(&["doctor"], &env, &MockBackend::new());
    assert_eq!(code, ExitCode::Usage, "{stderr}");
    assert_eq!(stdout, "", "tool rows must not print before the guard");
    assert!(stderr.starts_with(&format!(
        "Error: unmigrated v0.15 profile config(s) in '{}': main.conf\n",
        dir.display()
    )));
    assert!(
        stderr.contains(&format!(
            "  Run the migration script: {} (see {})",
            script.display(),
            doc.display()
        )),
        "{stderr}"
    );

    // Removing the doc falls that half back independently; removing
    // the script falls both back to the relative spellings.
    fs::remove_file(&doc).unwrap();
    let (code, stdout, stderr) = run(&["list"], &env, &MockBackend::new());
    assert_eq!(code, ExitCode::Usage, "{stderr}");
    assert_eq!(stdout, "");
    assert!(
        stderr.contains(&format!(
            "  Run the migration script: {} (see docs/setup/upgrade.md)",
            script.display()
        )),
        "{stderr}"
    );
    fs::remove_file(&script).unwrap();
    let (code, _, stderr) = run(&["list"], &env, &MockBackend::new());
    assert_eq!(code, ExitCode::Usage, "{stderr}");
    assert!(
        stderr.contains(
            "  Run the migration script: scripts/migrate-v015-to-v016.sh (see docs/setup/upgrade.md)"
        ),
        "{stderr}"
    );
    let _ = fs::remove_dir_all(&home);
}

// --- teardown: the named form ---------------------------------------

#[test]
fn teardown_named_is_an_idempotent_no_op_when_nothing_exists() {
    let home = tempdir("td-named-noop");
    let env = kit_env(&home);
    let backend = MockBackend::new();
    let nft = Rc::new(Nft::absent());
    nft.install(&backend);
    let (code, stdout, stderr) = run(&["teardown", "main"], &env, &backend);
    assert_eq!(code, ExitCode::Ok);
    assert_eq!(stderr, "");
    assert_eq!(
        stdout,
        "not present gateway egresslock-gateway-main\n\
         not present anchor egresslock-anchor-main\n\
         not present egresslock-main\n\
         not present nft chain inet egresslock p_main\n\
         nothing left for profile 'main'\n"
    );
    // The sweep read the table once (list tables), never the listing.
    assert_eq!(nft.ops(), ["list tables"]);
    let _ = fs::remove_dir_all(&home);
}

/// EGL-793 D5 / R2: a clean named teardown removes the profile's
/// `pins` record and removes the profile state directory only when
/// it became empty — an unfinished `revoke-pending` record survives
/// with a note, never a `remove_dir_all`.
#[test]
fn teardown_named_prunes_pins_and_keeps_an_unfinished_revocation_record() {
    let home = tempdir("td-named-state");
    let env = kit_env(&home);
    let backend = MockBackend::new();
    let nft = Rc::new(Nft::absent());
    nft.install(&backend);
    let pin_path = pin_path(&home, "main");
    let pending = pending_path(&home, "main");
    seed_state_file(&home, &pin_path, b"record");
    seed_state_file(&home, &pending, b"203.0.113.7|443 192.0.2.10\n");
    let (code, stdout, stderr) = run(&["teardown", "main"], &env, &backend);
    assert_eq!(code, ExitCode::Ok);
    assert_eq!(stderr, "");
    assert_eq!(
        stdout,
        format!(
            "not present gateway egresslock-gateway-main\n\
             not present anchor egresslock-anchor-main\n\
             not present egresslock-main\n\
             not present nft chain inet egresslock p_main\n\
             note: kept the pending-revocation record {} for profile 'main' (finish the \
             revocation with: egresslock ensure main)\n\
             nothing left for profile 'main'\n",
            pending.display()
        )
    );
    assert!(
        !pin_path.exists(),
        "teardown must remove the profile pin record"
    );
    assert_eq!(
        fs::read(&pending).unwrap(),
        b"203.0.113.7|443 192.0.2.10\n",
        "teardown must preserve an unfinished revocation record"
    );
    assert!(
        state_profile_dir(&home, "main").is_dir(),
        "the non-empty profile state directory must survive"
    );
    let _ = fs::remove_dir_all(&home);
}

/// EGL-793 D5 / F3: a kept in-use network defers profile state
/// cleanup when the nft table is already absent — the regenerable
/// `pins` witness survives until the network is gone (R4).
#[test]
fn teardown_named_keeps_pins_when_a_kept_network_meets_an_absent_table() {
    let home = tempdir("td-named-kept-absent-table");
    let env = kit_env(&home);
    let backend = MockBackend::new();
    let rt = Rc::new(
        Rt::new()
            .nets(&[&["egresslock-main"]])
            .net_rm_err(&["egresslock-main"]),
    );
    rt.install(&backend);
    let nft = Rc::new(Nft::absent());
    nft.install(&backend);
    let pin_path = pin_path(&home, "main");
    seed_state_file(&home, &pin_path, b"record");
    let (code, stdout, stderr) = run(&["teardown", "main"], &env, &backend);
    assert_eq!(code, ExitCode::Ok);
    assert_eq!(stderr, "");
    assert_eq!(
        stdout,
        "not present gateway egresslock-gateway-main\n\
         not present anchor egresslock-anchor-main\n\
         kept egresslock-main (in use)\n\
         not present nft chain inet egresslock p_main\n"
    );
    assert_eq!(
        fs::read(&pin_path).unwrap(),
        b"record",
        "a kept network must defer pin-record cleanup"
    );
    assert_eq!(nft.ops(), ["list tables"]);
    let _ = fs::remove_dir_all(&home);
}

/// EGL-793 D5 / F3: the same kept-network deferral holds on the
/// table-present/chain-absent branch (R4).
#[test]
fn teardown_named_keeps_pins_when_a_kept_network_meets_an_absent_chain() {
    let home = tempdir("td-named-kept-absent-chain");
    let env = kit_env(&home);
    let backend = MockBackend::new();
    let rt = Rc::new(
        Rt::new()
            .nets(&[&["egresslock-main"]])
            .net_rm_err(&["egresslock-main"]),
    );
    rt.install(&backend);
    let nft = Rc::new(Nft::table(&["p_v6deny"], &[]));
    nft.install(&backend);
    let pin_path = pin_path(&home, "main");
    seed_state_file(&home, &pin_path, b"record");
    let (code, stdout, stderr) = run(&["teardown", "main"], &env, &backend);
    assert_eq!(code, ExitCode::Ok);
    assert_eq!(stderr, "");
    assert_eq!(
        stdout,
        "not present gateway egresslock-gateway-main\n\
         not present anchor egresslock-anchor-main\n\
         kept egresslock-main (in use)\n\
         not present nft chain inet egresslock p_main\n"
    );
    assert_eq!(
        fs::read(&pin_path).unwrap(),
        b"record",
        "a kept network must defer pin-record cleanup"
    );
    assert_eq!(
        nft.ops(),
        [
            "list tables",
            "list table inet egresslock",
            "delete set inet egresslock d_main",
        ]
    );
    let _ = fs::remove_dir_all(&home);
}

/// EGL-793 D5: with no pending revocation record, the same clean
/// teardown removes `pins` and then the now-empty profile state dir;
/// output stays byte-identical to the stateless no-op.
#[test]
fn teardown_named_removes_the_profile_state_dir_when_it_becomes_empty() {
    let home = tempdir("td-named-state-empty");
    let env = kit_env(&home);
    let backend = MockBackend::new();
    let nft = Rc::new(Nft::absent());
    nft.install(&backend);
    let pin_path = pin_path(&home, "main");
    seed_state_file(&home, &pin_path, b"record");
    let (code, stdout, stderr) = run(&["teardown", "main"], &env, &backend);
    assert_eq!(code, ExitCode::Ok);
    assert_eq!(stderr, "");
    assert_eq!(
        stdout,
        "not present gateway egresslock-gateway-main\n\
         not present anchor egresslock-anchor-main\n\
         not present egresslock-main\n\
         not present nft chain inet egresslock p_main\n\
         nothing left for profile 'main'\n"
    );
    assert!(!pin_path.exists());
    assert!(!state_profile_dir(&home, "main").exists());
    let _ = fs::remove_dir_all(&home);
}

#[test]
fn teardown_named_sweeps_gateway_anchor_network_chain_then_the_shared_table() {
    let home = tempdir("td-named-full");
    let env = kit_env(&home);
    let backend = MockBackend::new();
    let rt = Rc::new(
        Rt::new()
            .ps(&[&["egresslock-gateway-main", "egresslock-anchor-main"]])
            .nets(&[&["egresslock-main"], &[]]),
    );
    rt.install(&backend);
    let nft = Rc::new(Nft::table(&["p_v6deny", "p_main"], &["d_main"]));
    nft.install(&backend);
    let pin_path = pin_path(&home, "main");
    seed_state_file(&home, &pin_path, b"record");
    let (code, stdout, stderr) = run(&["teardown", "main"], &env, &backend);
    assert_eq!(code, ExitCode::Ok);
    assert_eq!(stderr, "");
    assert_eq!(
        stdout,
        "removed gateway egresslock-gateway-main\n\
         removed anchor egresslock-anchor-main\n\
         removed egresslock-main\n\
         removed nft chain inet egresslock p_main\n\
         removed nft table inet egresslock\n"
    );
    // EGL-91 order at the netns seam: the read pair, then chain
    // first (EGL-376: a referenced set is busy), then the set, then
    // the table.
    assert_eq!(
        nft.ops(),
        [
            "list tables",
            "list table inet egresslock",
            "flush chain inet egresslock p_main",
            "delete chain inet egresslock p_main",
            "delete set inet egresslock d_main",
            "delete table inet egresslock",
        ]
    );
    assert!(
        !pin_path.exists(),
        "a clean chain-present sweep prunes pins"
    );
    let _ = fs::remove_dir_all(&home);
}

/// EGL-757 P1.2 (EGL-747 F4): a named teardown whose gateway AND
/// anchor removals fail must NOT keep the shared table — no later
/// step reads container state, so the network/chain/table sweep still
/// runs. The two `note: could not remove …` lines name the failures;
/// the run stays rc 0 (a container rm failure is not a blind read).
#[test]
fn teardown_named_a_failed_container_removal_does_not_keep_the_table() {
    let home = tempdir("td-named-rmfail");
    let env = kit_env(&home);
    let backend = MockBackend::new();
    let rt = Rc::new(
        Rt::new()
            .ps(&[&["egresslock-gateway-main", "egresslock-anchor-main"]])
            .nets(&[&["egresslock-main"], &[]])
            .rm_err(&["egresslock-gateway-main", "egresslock-anchor-main"]),
    );
    rt.install(&backend);
    let nft = Rc::new(Nft::table(&["p_v6deny", "p_main"], &["d_main"]));
    nft.install(&backend);
    let (code, stdout, stderr) = run(&["teardown", "main"], &env, &backend);
    assert_eq!(code, ExitCode::Ok);
    assert_eq!(stderr, "");
    assert_eq!(
        stdout,
        "note: could not remove gateway egresslock-gateway-main\n\
         note: could not remove anchor egresslock-anchor-main\n\
         removed egresslock-main\n\
         removed nft chain inet egresslock p_main\n\
         removed nft table inet egresslock\n"
    );
    assert!(!stdout.contains("incomplete teardown"), "stdout: {stdout}");
    // The container failures do not disturb the sibling full-sweep
    // call order: the chain, set, and table steps still run.
    assert_eq!(
        nft.ops(),
        [
            "list tables",
            "list table inet egresslock",
            "flush chain inet egresslock p_main",
            "delete chain inet egresslock p_main",
            "delete set inet egresslock d_main",
            "delete table inet egresslock",
        ]
    );
    let _ = fs::remove_dir_all(&home);
}

#[test]
fn teardown_named_keeps_the_chain_of_a_network_still_in_use() {
    let home = tempdir("td-named-kept");
    let env = kit_env(&home);
    let backend = MockBackend::new();
    let rt = Rc::new(
        Rt::new()
            .ps(&[&["egresslock-gateway-main", "egresslock-anchor-main"]])
            .nets(&[&["egresslock-main"]])
            .net_rm_err(&["egresslock-main"]),
    );
    rt.install(&backend);
    let nft = Rc::new(Nft::table(&["p_main"], &["d_main"]));
    nft.install(&backend);
    let pin_path = pin_path(&home, "main");
    seed_state_file(&home, &pin_path, b"record");
    let (code, stdout, stderr) = run(&["teardown", "main"], &env, &backend);
    assert_eq!(code, ExitCode::Ok);
    assert_eq!(stderr, "");
    assert_eq!(
        stdout,
        "removed gateway egresslock-gateway-main\n\
         removed anchor egresslock-anchor-main\n\
         kept egresslock-main (in use)\n\
         kept nft chain inet egresslock p_main (network egresslock-main is still in use; \
         remove the workload and re-run: egresslock teardown main)\n"
    );
    // The attachment oracle: no flush, no delete, no table action.
    assert_eq!(nft.ops(), ["list tables", "list table inet egresslock"]);
    assert_eq!(fs::read(&pin_path).unwrap(), b"record");
    let _ = fs::remove_dir_all(&home);
}

#[test]
fn teardown_named_names_a_failed_chain_removal_and_stops_before_the_table() {
    let home = tempdir("td-named-chainfail");
    let env = kit_env(&home);
    let backend = MockBackend::new();
    let rt = Rc::new(Rt::new().nets(&[&["egresslock-main"]]));
    rt.install(&backend);
    let nft = Rc::new(Nft::table(&["p_main"], &["d_main"]).fail("flush chain"));
    nft.install(&backend);
    let (code, stdout, stderr) = run(&["teardown", "main"], &env, &backend);
    assert_eq!(code, ExitCode::Ok);
    assert_eq!(stderr, "");
    assert_eq!(
        stdout,
        "not present gateway egresslock-gateway-main\n\
         not present anchor egresslock-anchor-main\n\
         removed egresslock-main\n\
         note: could not remove nft chain inet egresslock p_main; remove it manually: \
         podman unshare --rootless-netns nft flush chain inet egresslock p_main && \
         podman unshare --rootless-netns nft delete chain inet egresslock p_main\n"
    );
    assert_eq!(
        nft.ops(),
        [
            "list tables",
            "list table inet egresslock",
            "flush chain inet egresslock p_main",
        ]
    );
    let _ = fs::remove_dir_all(&home);
}

#[test]
fn teardown_named_keeps_the_table_when_a_sibling_chain_remains() {
    let home = tempdir("td-named-sibling");
    let env = kit_env(&home);
    let backend = MockBackend::new();
    // F17 pin (a): the FRESH network read after the chain removal is
    // CLEAN (two answers — `pop` repeats a single-entry queue and
    // would otherwise keep the table by the network check). Only the
    // sibling `p_second` chain may keep the shared table here.
    let rt = Rc::new(Rt::new().nets(&[&["egresslock-main"], &[]]));
    rt.install(&backend);
    // `second`'s chain keeps the shared table — silently.
    let nft = Rc::new(Nft::table(&["p_v6deny", "p_main", "p_second"], &["d_main"]));
    nft.install(&backend);
    let (code, stdout, stderr) = run(&["teardown", "main"], &env, &backend);
    assert_eq!(code, ExitCode::Ok);
    assert_eq!(stderr, "");
    assert_eq!(
        stdout,
        "not present gateway egresslock-gateway-main\n\
         not present anchor egresslock-anchor-main\n\
         removed egresslock-main\n\
         removed nft chain inet egresslock p_main\n"
    );
    assert_eq!(
        nft.ops(),
        [
            "list tables",
            "list table inet egresslock",
            "flush chain inet egresslock p_main",
            "delete chain inet egresslock p_main",
            "delete set inet egresslock d_main",
        ]
    );
    let _ = fs::remove_dir_all(&home);
}

#[test]
fn teardown_named_a_blind_network_listing_never_touches_the_profile_chain() {
    let home = tempdir("td-named-netblind");
    let env = kit_env(&home);
    let backend = MockBackend::new();
    // EGL-518-D5 / EGL-536 (F14 pin 1): the network listing is blind
    // while the profile's chain is LIVE in the table — the sweep must
    // not touch the chain or the table and must end `incomplete` rc 1,
    // never treat the blind read as absence.
    let rt = Rc::new(Rt::new().blind_nets());
    rt.install(&backend);
    let nft = Rc::new(Nft::table(&["p_main"], &["d_main"]));
    nft.install(&backend);
    let pin_path = pin_path(&home, "main");
    seed_state_file(&home, &pin_path, b"record");
    let (code, stdout, stderr) = run(&["teardown", "main"], &env, &backend);
    assert_eq!(code, ExitCode::FailClosed);
    assert_eq!(stderr, "");
    assert_eq!(
        stdout,
        "note: could not list Podman networks; no network or firewall chain was removed (check \
         them: podman network ls; podman unshare --rootless-netns nft list table inet \
         egresslock)\n\
         not present gateway egresslock-gateway-main\n\
         not present anchor egresslock-anchor-main\n\
         incomplete teardown: could not list every kit container, network, or firewall table; \
         some objects may remain (see the notes above)\n"
    );
    // No nft call at all: neither the read pair nor any flush/delete.
    assert!(nft.ops().is_empty());
    assert_eq!(fs::read(&pin_path).unwrap(), b"record");
    let _ = fs::remove_dir_all(&home);
}

#[test]
fn teardown_named_keeps_the_table_when_the_fresh_network_read_still_lists_a_kit_network() {
    let home = tempdir("td-named-freshnet");
    let env = kit_env(&home);
    let backend = MockBackend::new();
    // EGL-518-D3 (F14 pin 2): the first listing saw no kit network,
    // but the FRESH read (after the chain removal) lists one — a
    // sibling workload the first listing missed. The shared table
    // stays; no `delete table` may run.
    let rt = Rc::new(Rt::new().nets(&[&[], &["egresslock-other"]]));
    rt.install(&backend);
    let nft = Rc::new(Nft::table(&["p_v6deny", "p_main"], &["d_main"]));
    nft.install(&backend);
    let (code, stdout, stderr) = run(&["teardown", "main"], &env, &backend);
    assert_eq!(code, ExitCode::Ok);
    assert_eq!(stderr, "");
    assert_eq!(
        stdout,
        "not present gateway egresslock-gateway-main\n\
         not present anchor egresslock-anchor-main\n\
         not present egresslock-main\n\
         removed nft chain inet egresslock p_main\n"
    );
    // The chain went, the table did NOT: no `delete table` op.
    assert_eq!(
        nft.ops(),
        [
            "list tables",
            "list table inet egresslock",
            "flush chain inet egresslock p_main",
            "delete chain inet egresslock p_main",
            "delete set inet egresslock d_main",
        ]
    );
    let _ = fs::remove_dir_all(&home);
}

#[test]
fn teardown_named_keeps_the_table_incomplete_when_the_fresh_network_read_goes_blind() {
    let home = tempdir("td-named-freshblind");
    let env = kit_env(&home);
    let backend = MockBackend::new();
    // EGL-518-D3 / EGL-536 (F14 pin 3): the first listing succeeded,
    // the FRESH read fails — a named keep, never a `delete table`,
    // and the run ends `incomplete` rc 1.
    let rt = Rc::new(Rt::new().nets(&[&[]]).nets_blind_from(1));
    rt.install(&backend);
    let nft = Rc::new(Nft::table(&["p_v6deny", "p_main"], &["d_main"]));
    nft.install(&backend);
    let (code, stdout, stderr) = run(&["teardown", "main"], &env, &backend);
    assert_eq!(code, ExitCode::FailClosed);
    assert_eq!(stderr, "");
    assert_eq!(
        stdout,
        "not present gateway egresslock-gateway-main\n\
         not present anchor egresslock-anchor-main\n\
         not present egresslock-main\n\
         removed nft chain inet egresslock p_main\n\
         note: could not list Podman networks; kept nft table inet egresslock (a workload may \
         still be using a kit network; re-run when the listing succeeds: egresslock teardown \
         main)\n\
         incomplete teardown: could not list every kit container, network, or firewall table; \
         some objects may remain (see the notes above)\n"
    );
    // The chain went, the table did NOT: no `delete table` op.
    assert_eq!(
        nft.ops(),
        [
            "list tables",
            "list table inet egresslock",
            "flush chain inet egresslock p_main",
            "delete chain inet egresslock p_main",
            "delete set inet egresslock d_main",
        ]
    );
    let _ = fs::remove_dir_all(&home);
}

#[test]
fn teardown_named_a_blind_nft_read_is_a_named_incomplete_refusal() {
    let home = tempdir("td-named-nftblind");
    let env = kit_env(&home);
    let backend = MockBackend::new();
    // EGL-536 / F18 pin 1: a failed `list tables` is BLIND, never
    // absence — the named read-failure note, no firewall change, and
    // `incomplete teardown` rc 1.
    let rt = Rc::new(Rt::new());
    rt.install(&backend);
    let nft = Rc::new(Nft::absent().fail("list tables"));
    nft.install(&backend);
    let pin_path = pin_path(&home, "main");
    seed_state_file(&home, &pin_path, b"record");
    let (code, stdout, stderr) = run(&["teardown", "main"], &env, &backend);
    assert_eq!(code, ExitCode::FailClosed);
    assert_eq!(stderr, "");
    assert_eq!(
        stdout,
        "not present gateway egresslock-gateway-main\n\
         not present anchor egresslock-anchor-main\n\
         not present egresslock-main\n\
         note: could not read nft table inet egresslock; no firewall change was made (check \
         it: podman unshare --rootless-netns nft list table inet egresslock)\n\
         incomplete teardown: could not list every kit container, network, or firewall table; \
         some objects may remain (see the notes above)\n"
    );
    // The failed read only: no `list table`, no flush/delete.
    assert_eq!(nft.ops(), ["list tables"]);
    assert_eq!(fs::read(&pin_path).unwrap(), b"record");
    let _ = fs::remove_dir_all(&home);
}

#[test]
fn teardown_named_a_blind_container_listing_claims_no_object_presence() {
    let home = tempdir("td-named-psblind");
    let env = kit_env(&home);
    let backend = MockBackend::new();
    // EGL-519-D9 / F18 pin 2: a blind `ps -a` listing prints no
    // gateway/anchor presence claim; the network and firewall steps
    // still run, and the run ends `incomplete` rc 1.
    let rt = Rc::new(Rt::new().blind_ps());
    rt.install(&backend);
    let nft = Rc::new(Nft::absent());
    nft.install(&backend);
    let pin_path = pin_path(&home, "main");
    seed_state_file(&home, &pin_path, b"record");
    let (code, stdout, stderr) = run(&["teardown", "main"], &env, &backend);
    assert_eq!(code, ExitCode::FailClosed);
    assert_eq!(stderr, "");
    assert_eq!(
        stdout,
        "note: could not list Podman containers; no container was removed (check them: \
         podman ps -a)\n\
         not present egresslock-main\n\
         not present nft chain inet egresslock p_main\n\
         incomplete teardown: could not list every kit container, network, or firewall table; \
         some objects may remain (see the notes above)\n"
    );
    assert_eq!(nft.ops(), ["list tables"]);
    assert_eq!(fs::read(&pin_path).unwrap(), b"record");
    let _ = fs::remove_dir_all(&home);
}

/// EGL-698-D1: an unresolvable `nft` is a BLIND listing in the named
/// form — the container and network sweeps still run, the firewall
/// notes are printed, and the run ends `incomplete teardown` rc 1.
/// The frozen `td_nft` resolution `die` is swallowed by the call
/// site's `2>/dev/null` (`egresslock:11584`), so no up-front refusal.
#[test]
fn teardown_named_missing_nft_still_sweeps_and_is_incomplete() {
    let home = tempdir("td-named-nft-missing");
    let missing = home.join("bin/nft-missing");
    // An absent override path is the deterministic resolution refusal
    // on every host (the `/usr/sbin` fallback never runs).
    let env = kit_env(&home).set("NFT_BIN", missing.to_str().unwrap());
    let backend = MockBackend::new();
    let rt = Rc::new(
        Rt::new()
            .ps(&[&["egresslock-gateway-main", "egresslock-anchor-main"]])
            .nets(&[&["egresslock-main"]]),
    );
    rt.install(&backend);
    let nft = Rc::new(Nft::table(&["p_v6deny", "p_main"], &[]));
    nft.install(&backend);
    let (code, stdout, stderr) = run(&["teardown", "main"], &env, &backend);
    assert_eq!(code, ExitCode::FailClosed);
    assert_eq!(stderr, "");
    assert_eq!(
        stdout,
        "removed gateway egresslock-gateway-main\n\
         removed anchor egresslock-anchor-main\n\
         removed egresslock-main\n\
         note: could not read nft table inet egresslock; no firewall change was made (check \
         it: podman unshare --rootless-netns nft list table inet egresslock)\n\
         incomplete teardown: could not list every kit container, network, or firewall table; \
         some objects may remain (see the notes above)\n"
    );
    // No nft argv was ever spawned: the unresolved binary short-
    // circuits to TableRead::Blind.
    assert!(nft.ops().is_empty(), "ops: {:?}", nft.ops());
    let _ = fs::remove_dir_all(&home);
}

// --- teardown: --orphans --------------------------------------------

#[test]
fn teardown_orphans_with_no_kit_objects_reports_no_leftovers() {
    let home = tempdir("td-orphans-empty");
    let env = kit_env(&home);
    let backend = MockBackend::new();
    let nft = Rc::new(Nft::absent());
    nft.install(&backend);
    let (code, stdout, stderr) = run(&["teardown", "--orphans"], &env, &backend);
    assert_eq!(code, ExitCode::Ok);
    assert_eq!(stderr, "");
    assert_eq!(stdout, "no kit leftovers\n");
    assert_eq!(nft.ops(), ["list tables"]);
    let _ = fs::remove_dir_all(&home);
}

#[test]
fn teardown_orphans_sweeps_unowned_containers_networks_chains_sets_table() {
    let home = tempdir("td-orphans-full");
    let env = kit_env(&home);
    let backend = MockBackend::new();
    let rt = Rc::new(
        Rt::new()
            .ps(&[&[
                "egresslock-gateway-old",
                "egresslock-anchor-old",
                "unrelated-app",
            ]])
            .nets(&[&["egresslock-old", "bridge-default"]]),
    );
    rt.install(&backend);
    let nft = Rc::new(Nft::table(&["p_v6deny", "p_old"], &["d_old"]));
    nft.install(&backend);
    let (code, stdout, stderr) = run(&["teardown", "--orphans"], &env, &backend);
    assert_eq!(code, ExitCode::Ok);
    assert_eq!(stderr, "");
    assert_eq!(
        stdout,
        "removed container egresslock-gateway-old\n\
         removed container egresslock-anchor-old\n\
         removed network egresslock-old\n\
         removed nft chain inet egresslock p_old\n\
         removed nft set inet egresslock d_old\n\
         removed nft table inet egresslock\n"
    );
    let _ = fs::remove_dir_all(&home);
}

#[test]
fn teardown_orphans_keeps_objects_a_remaining_conf_owns() {
    let home = tempdir("td-orphans-owned");
    write_conf(&home, "old", MAIN_CONF);
    let env = kit_env(&home);
    let backend = MockBackend::new();
    let rt = Rc::new(
        Rt::new()
            .ps(&[&[
                "egresslock-gateway-old",
                "egresslock-anchor-old",
                "egresslock-anchor-new",
            ]])
            .nets(&[&["egresslock-old", "egresslock-new"]]),
    );
    rt.install(&backend);
    let nft = Rc::new(Nft::table(
        &["p_v6deny", "p_old", "p_new"],
        &["d_old", "d_new"],
    ));
    nft.install(&backend);
    let (code, stdout, stderr) = run(&["teardown", "--orphans"], &env, &backend);
    assert_eq!(code, ExitCode::Ok);
    assert_eq!(stderr, "");
    // Everything `old.conf` owns is kept silently; the orphan `new`
    // is swept in full; the shared table stays (the remaining conf
    // keeps it — silently, no line).
    assert_eq!(
        stdout,
        "removed container egresslock-anchor-new\n\
         removed network egresslock-new\n\
         removed nft chain inet egresslock p_new\n\
         removed nft set inet egresslock d_new\n"
    );
    assert_eq!(
        nft.ops(),
        [
            "list tables",
            "list table inet egresslock",
            "flush chain inet egresslock p_new",
            "delete chain inet egresslock p_new",
            "delete set inet egresslock d_new",
        ]
    );
    let _ = fs::remove_dir_all(&home);
}

#[test]
fn teardown_orphans_keeps_the_table_for_each_named_cause() {
    // (a) a foreign chain.
    {
        let home = tempdir("td-orphans-foreign");
        let env = kit_env(&home);
        let backend = MockBackend::new();
        let nft = Rc::new(Nft::table(&["p_v6deny", "user_chain"], &[]));
        nft.install(&backend);
        let (code, stdout, stderr) = run(&["teardown", "--orphans"], &env, &backend);
        assert_eq!(code, ExitCode::Ok);
        assert_eq!(stderr, "");
        assert_eq!(
            stdout,
            "kept nft table inet egresslock (chain user_chain is not kit-owned; inspect and \
             remove it, then re-run: egresslock teardown --orphans)\n"
        );
        let _ = fs::remove_dir_all(&home);
    }
    // (b) a network still in use.
    {
        let home = tempdir("td-orphans-inuse");
        let env = kit_env(&home);
        let backend = MockBackend::new();
        let rt = Rc::new(
            Rt::new()
                .nets(&[&["egresslock-old"]])
                .net_rm_err(&["egresslock-old"]),
        );
        rt.install(&backend);
        let nft = Rc::new(Nft::table(&["p_old"], &["d_old"]));
        nft.install(&backend);
        let (code, stdout, stderr) = run(&["teardown", "--orphans"], &env, &backend);
        assert_eq!(code, ExitCode::Ok);
        assert_eq!(stderr, "");
        assert_eq!(
            stdout,
            "kept network egresslock-old (in use)\n\
             kept nft chain inet egresslock p_old (network egresslock-old is still in use; \
             remove the workload and re-run: egresslock teardown --orphans)\n\
             kept nft table inet egresslock (network egresslock-old is still in use; remove \
             the workload and re-run: egresslock teardown --orphans)\n"
        );
        let _ = fs::remove_dir_all(&home);
    }
    // (c) EGL-631: a container `rm` could not remove.
    {
        let home = tempdir("td-orphans-rmfailed");
        let env = kit_env(&home);
        let backend = MockBackend::new();
        let rt = Rc::new(
            Rt::new()
                .ps(&[&["egresslock-anchor-old"]])
                .rm_err(&["egresslock-anchor-old"]),
        );
        rt.install(&backend);
        let nft = Rc::new(Nft::table(&["p_old"], &["d_old"]));
        nft.install(&backend);
        let (code, stdout, stderr) = run(&["teardown", "--orphans"], &env, &backend);
        assert_eq!(code, ExitCode::Ok);
        assert_eq!(stderr, "");
        assert_eq!(
            stdout,
            "note: could not remove container egresslock-anchor-old\n\
             removed nft chain inet egresslock p_old\n\
             removed nft set inet egresslock d_old\n\
             kept nft table inet egresslock (container egresslock-anchor-old could not be \
             removed; remove it and re-run: podman rm -f egresslock-anchor-old, then \
             egresslock teardown --orphans)\n"
        );
        let _ = fs::remove_dir_all(&home);
    }
}

#[test]
fn teardown_orphans_removes_the_table_when_only_the_shared_v6deny_chain_remains() {
    let home = tempdir("td-orphans-v6only");
    let env = kit_env(&home);
    let backend = MockBackend::new();
    let nft = Rc::new(Nft::table(&["p_v6deny"], &[]));
    nft.install(&backend);
    let (code, stdout, stderr) = run(&["teardown", "--orphans"], &env, &backend);
    assert_eq!(code, ExitCode::Ok);
    assert_eq!(stderr, "");
    assert_eq!(stdout, "removed nft table inet egresslock\n");
    assert_eq!(
        nft.ops(),
        [
            "list tables",
            "list table inet egresslock",
            "delete table inet egresslock"
        ]
    );
    let _ = fs::remove_dir_all(&home);
}

#[test]
fn teardown_orphans_a_blind_listing_is_incomplete_rc1_never_absence() {
    let home = tempdir("td-orphans-blind");
    let env = kit_env(&home);
    let backend = MockBackend::new();
    // The ps listing fails; the note must name it, and the sweep must
    // end `incomplete` rc 1 without claiming the table absent.
    let rt = Rc::new(Rt::new().blind_ps());
    rt.install(&backend);
    let nft = Rc::new(Nft::absent());
    nft.install(&backend);
    let (code, stdout, stderr) = run(&["teardown", "--orphans"], &env, &backend);
    assert_eq!(code, ExitCode::FailClosed);
    assert_eq!(stderr, "");
    assert_eq!(
        stdout,
        "note: could not list Podman containers; kit-named containers were NOT swept (remove \
         them manually: podman ps -a, then podman rm -f NAME)\n\
         incomplete sweep: could not list every kit container, network, or firewall \
         table, or could not verify ownership of every profile config; some objects may \
         remain (see the notes above)\n"
    );
    let _ = fs::remove_dir_all(&home);
}

#[test]
fn teardown_orphans_a_blind_network_listing_is_incomplete_rc1_never_absence() {
    let home = tempdir("td-orphans-netblind");
    let env = kit_env(&home);
    let backend = MockBackend::new();
    // The network listing fails; the note must name it, no network
    // may be removed, and the sweep must end `incomplete` rc 1.
    let rt = Rc::new(Rt::new().blind_nets());
    rt.install(&backend);
    let nft = Rc::new(Nft::absent());
    nft.install(&backend);
    let (code, stdout, stderr) = run(&["teardown", "--orphans"], &env, &backend);
    assert_eq!(code, ExitCode::FailClosed);
    assert_eq!(stderr, "");
    assert_eq!(
        stdout,
        "note: could not list Podman networks; kit-named networks were NOT swept (remove \
         them manually: podman network rm NAME)\n\
         incomplete sweep: could not list every kit container, network, or firewall \
         table, or could not verify ownership of every profile config; some objects may \
         remain (see the notes above)\n"
    );
    let _ = fs::remove_dir_all(&home);
}

#[test]
fn teardown_orphans_a_blind_network_listing_keeps_kit_chains_and_the_table() {
    let home = tempdir("td-orphans-netblind-chain");
    let env = kit_env(&home);
    let backend = MockBackend::new();
    // EGL-518-D5 / EGL-536 (F14 pin 4): the network listing is blind
    // while an unowned profile chain is LIVE in the table — the
    // chain is kept (silently, EGL-518-D5) and the table is kept with
    // the named cause; no flush/delete may run, and the sweep ends
    // `incomplete` rc 1.
    let rt = Rc::new(Rt::new().blind_nets());
    rt.install(&backend);
    let nft = Rc::new(Nft::table(&["p_main"], &["d_main"]));
    nft.install(&backend);
    let (code, stdout, stderr) = run(&["teardown", "--orphans"], &env, &backend);
    assert_eq!(code, ExitCode::FailClosed);
    assert_eq!(stderr, "");
    assert_eq!(
        stdout,
        "note: could not list Podman networks; kit-named networks were NOT swept (remove \
         them manually: podman network rm NAME)\n\
         kept nft table inet egresslock (could not list networks; re-run when the listing \
         succeeds: egresslock teardown --orphans)\n\
         incomplete sweep: could not list every kit container, network, or firewall \
         table, or could not verify ownership of every profile config; some objects may \
         remain (see the notes above)\n"
    );
    // The read pair only: no chain flush/delete, no set or table
    // delete — a blind listing never authorizes a deletion.
    assert_eq!(nft.ops(), ["list tables", "list table inet egresslock"]);
    let _ = fs::remove_dir_all(&home);
}

#[test]
fn teardown_orphans_a_blind_nft_read_keeps_the_table_and_is_incomplete() {
    let home = tempdir("td-orphans-nftblind");
    let env = kit_env(&home);
    let backend = MockBackend::new();
    // EGL-536 / F18 pin 3: a failed `list tables` is BLIND — the kit
    // table was NOT swept (named note + named kept-table line) and
    // the sweep ends `incomplete` rc 1.
    let nft = Rc::new(Nft::absent().fail("list tables"));
    nft.install(&backend);
    let (code, stdout, stderr) = run(&["teardown", "--orphans"], &env, &backend);
    assert_eq!(code, ExitCode::FailClosed);
    assert_eq!(stderr, "");
    assert_eq!(
        stdout,
        "note: could not list nft tables in the rootless netns; the kit firewall table was \
         NOT swept (check it: podman unshare --rootless-netns nft list tables; remove the kit \
         table if listed: podman unshare --rootless-netns nft delete table inet egresslock)\n\
         kept nft table inet egresslock (could not list nft tables; re-run when the listing \
         succeeds: egresslock teardown --orphans)\n\
         incomplete sweep: could not list every kit container, network, or firewall \
         table, or could not verify ownership of every profile config; some objects may \
         remain (see the notes above)\n"
    );
    // The failed read only: no `list table`, no flush/delete.
    assert_eq!(nft.ops(), ["list tables"]);
    let _ = fs::remove_dir_all(&home);
}

/// EGL-698-D1: with `nft` unresolvable, the orphan sweep still
/// removes unowned kit containers and networks, reports the firewall
/// listing as blind (so the shared table is kept), and ends
/// `incomplete sweep` rc 1 — the frozen `EGL-519` order (containers
/// → networks → firewall → table → summary).
#[test]
fn teardown_orphans_missing_nft_still_sweeps_and_is_incomplete() {
    let home = tempdir("td-orphans-nft-missing");
    let missing = home.join("bin/nft-missing");
    let env = kit_env(&home).set("NFT_BIN", missing.to_str().unwrap());
    let backend = MockBackend::new();
    let rt = Rc::new(
        Rt::new()
            .ps(&[&[
                "egresslock-gateway-old",
                "egresslock-anchor-old",
                "unrelated-app",
            ]])
            .nets(&[&["egresslock-old", "bridge-default"]]),
    );
    rt.install(&backend);
    let nft = Rc::new(Nft::table(&["p_v6deny", "p_old"], &["d_old"]));
    nft.install(&backend);
    let (code, stdout, stderr) = run(&["teardown", "--orphans"], &env, &backend);
    assert_eq!(code, ExitCode::FailClosed);
    assert_eq!(stderr, "");
    assert_eq!(
        stdout,
        "removed container egresslock-gateway-old\n\
         removed container egresslock-anchor-old\n\
         removed network egresslock-old\n\
         note: could not list nft tables in the rootless netns; the kit firewall table was \
         NOT swept (check it: podman unshare --rootless-netns nft list tables; remove the kit \
         table if listed: podman unshare --rootless-netns nft delete table inet egresslock)\n\
         kept nft table inet egresslock (could not list nft tables; re-run when the listing \
         succeeds: egresslock teardown --orphans)\n\
         incomplete sweep: could not list every kit container, network, or firewall \
         table, or could not verify ownership of every profile config; some objects may \
         remain (see the notes above)\n"
    );
    assert!(nft.ops().is_empty(), "ops: {:?}", nft.ops());
    let _ = fs::remove_dir_all(&home);
}

#[test]
fn teardown_orphans_a_dangling_symlink_profile_dir_still_owns_with_the_unreadable_shape() {
    let home = tempdir("td-orphans-dangling");
    fs::create_dir_all(confdir(&home).join("profiles")).unwrap();
    let pdir = profile_dir(&home, "gone");
    std::os::unix::fs::symlink(confdir(&home).join("nope"), &pdir).unwrap();
    let env = kit_env(&home);
    let backend = MockBackend::new();
    let rt = Rc::new(Rt::new().ps(&[&["egresslock-anchor-gone"]]));
    rt.install(&backend);
    let nft = Rc::new(Nft::absent());
    nft.install(&backend);
    let (code, stdout, stderr) = run(&["teardown", "--orphans"], &env, &backend);
    assert_eq!(code, ExitCode::Ok);
    assert_eq!(stderr, "");
    assert_eq!(
        stdout,
        format!(
            "kept container egresslock-anchor-gone (profile directory '{pdir}' exists but its \
             profile.conf is missing or not readable)\n\
             note: fix the profile directory '{pdir}' (or remove it), then re-run: egresslock \
             teardown --orphans\n",
            pdir = pdir.display()
        )
    );
    let _ = fs::remove_dir_all(&home);
}

#[test]
fn teardown_orphans_keeps_the_table_for_a_dangling_symlink_profile_dir() {
    // D5: a BROKEN SYMLINK at profiles/<name> still owns the profile
    // name, so the shared table is kept (the dangling entry is a
    // present owner, never swept).
    let home = tempdir("td-orphans-dangling-table");
    fs::create_dir_all(confdir(&home).join("profiles")).unwrap();
    let pdir = profile_dir(&home, "gone");
    std::os::unix::fs::symlink(confdir(&home).join("nope"), &pdir).unwrap();
    let env = kit_env(&home);
    let backend = MockBackend::new();
    let rt = Rc::new(Rt::new());
    rt.install(&backend);
    let nft = Rc::new(Nft::table(&[], &[]));
    nft.install(&backend);
    let (code, stdout, stderr) = run(&["teardown", "--orphans"], &env, &backend);
    assert_eq!(code, ExitCode::Ok);
    assert_eq!(stderr, "");
    // The table is kept silently; the empty stdout is the pin (a
    // regression that treats the dangling dir as absent removes it).
    assert_eq!(stdout, "");
    assert!(
        !nft.ops()
            .iter()
            .any(|op| op == "delete table inet egresslock"),
        "the dangling profile dir still owns the table: {:?}",
        nft.ops()
    );
    let _ = fs::remove_dir_all(&home);
}

/// EGL-795 D5 / R2: a profile directory that exists but has lost its
/// `profile.conf` still owns its kit objects and the shared table; the
/// orphan sweep keeps them with the unreadable-shape note and never
/// treats the directory as absent.
#[test]
fn teardown_orphans_keeps_objects_for_a_profile_dir_missing_profile_conf() {
    let home = tempdir("td-orphans-missing-conf");
    let pdir = profile_dir(&home, "p");
    fs::create_dir_all(&pdir).unwrap();
    let env = kit_env(&home);
    let backend = MockBackend::new();
    let rt = Rc::new(Rt::new().ps(&[&["egresslock-anchor-p"]]));
    rt.install(&backend);
    let nft = Rc::new(Nft::table(&["p_v6deny", "p_p"], &["d_p"]));
    nft.install(&backend);
    let (code, stdout, stderr) = run(&["teardown", "--orphans"], &env, &backend);
    assert_eq!(code, ExitCode::Ok);
    assert_eq!(stderr, "");
    assert_eq!(
        stdout,
        format!(
            "kept container egresslock-anchor-p (profile directory '{pdir}' exists but its \
             profile.conf is missing or not readable)\n\
             note: fix the profile directory '{pdir}' (or remove it), then re-run: egresslock \
             teardown --orphans\n\
             kept nft chain inet egresslock p_p (profile directory '{pdir}' exists but its \
             profile.conf is missing or not readable)\n\
             kept nft set inet egresslock d_p (profile directory '{pdir}' exists but its \
             profile.conf is missing or not readable)\n",
            pdir = pdir.display()
        )
    );
    assert!(
        !backend
            .calls()
            .iter()
            .any(|call| call.starts_with("rm_force") || call.starts_with("network_rm")),
        "no destructive runtime call: {:?}",
        backend.calls()
    );
    assert!(
        !nft.ops()
            .iter()
            .any(|op| op == "delete table inet egresslock" || op.starts_with("flush chain")),
        "the damaged profile dir still owns the shared table: {:?}",
        nft.ops()
    );
    let _ = fs::remove_dir_all(&home);
}

/// EGL-795 D5 / R2: an unreadable (`0000`) `profiles/p` directory is
/// `Owner::Unknown` (objects and shared table kept, fail closed rc 1),
/// and an unreadable (`0000`) `profiles/` parent is refused by the
/// confdir preflight before any listing or removal.
#[test]
fn teardown_orphans_preserves_objects_for_unreadable_profile_dirs() {
    let probe = tempdir("td-orphans-perm-probe");
    let probe_uid = fs::metadata(&probe).unwrap().uid();
    let _ = fs::remove_dir_all(&probe);
    if probe_uid == 0 {
        return;
    }
    // Case 1: profiles/p itself is 0000 -> Owner::Unknown per object.
    {
        let home = tempdir("td-orphans-p0000");
        write_conf(&home, "p", MAIN_CONF);
        let pdir = profile_dir(&home, "p");
        let env = kit_env(&home);
        chmod_path(&pdir, 0o000);
        let backend = MockBackend::new();
        let rt = Rc::new(
            Rt::new()
                .ps(&[&["egresslock-gateway-p", "egresslock-anchor-p"]])
                .nets(&[&["egresslock-p"]]),
        );
        rt.install(&backend);
        let nft = Rc::new(Nft::table(&["p_v6deny", "p_p"], &["d_p"]));
        nft.install(&backend);
        let (code, stdout, stderr) = run(&["teardown", "--orphans"], &env, &backend);
        chmod_path(&pdir, 0o700);
        assert_eq!(code, ExitCode::FailClosed);
        assert_eq!(stderr, "");
        assert!(
            stdout.contains(&format!(
                "kept container egresslock-gateway-p (cannot verify ownership of profile \
                 directory '{}')\n",
                pdir.display()
            )),
            "stdout: {stdout}"
        );
        assert!(stdout.contains("incomplete sweep:"), "stdout: {stdout}");
        assert!(
            !backend
                .calls()
                .iter()
                .any(|call| call.starts_with("rm_force") || call.starts_with("network_rm")),
            "no destructive runtime call: {:?}",
            backend.calls()
        );
        assert!(
            !nft.ops()
                .iter()
                .any(|op| op == "delete table inet egresslock" || op.starts_with("flush chain")),
            "no destructive nft op: {:?}",
            nft.ops()
        );
        let _ = fs::remove_dir_all(&home);
    }
    // Case 2: profiles/ itself is 0000 -> preflight refusal rc 1 before
    // any listing/removal; objects and table stay untouched.
    {
        let home = tempdir("td-orphans-profiles0000");
        write_conf(&home, "p", MAIN_CONF);
        let profiles = confdir(&home).join("profiles");
        let env = kit_env(&home);
        chmod_path(&profiles, 0o000);
        let backend = MockBackend::new();
        let rt = Rc::new(
            Rt::new()
                .ps(&[&["egresslock-gateway-p"]])
                .nets(&[&["egresslock-p"]]),
        );
        rt.install(&backend);
        let nft = Rc::new(Nft::table(&["p_v6deny", "p_p"], &["d_p"]));
        nft.install(&backend);
        let (code, stdout, stderr) = run(&["teardown", "--orphans"], &env, &backend);
        chmod_path(&profiles, 0o700);
        assert_eq!(code, ExitCode::FailClosed);
        assert_eq!(stdout, "");
        assert_eq!(
            stderr,
            format!(
                "Error: cannot list the config directory '{}'; cannot tell which profiles still \
                 own kit objects, so nothing was removed.\n\
                 Fix the directory permissions and re-run: egresslock teardown --orphans\n",
                confdir(&home).display()
            )
        );
        assert!(backend.calls().is_empty(), "calls: {:?}", backend.calls());
        assert!(nft.ops().is_empty(), "ops: {:?}", nft.ops());
        let _ = fs::remove_dir_all(&home);
    }
}

/// EGL-784 R1: `profile_of_container` strips exactly one prefix, so
/// a profile named `egresslock-anchor-x` keeps its gateway rather
/// than the gateway deriving `x` and being removed as an orphan.
#[test]
fn teardown_orphans_strips_one_container_prefix_for_anchor_named_profile() {
    let home = tempdir("td-orphans-anchor-profile");
    write_conf(&home, "egresslock-anchor-x", MAIN_CONF);
    let env = kit_env(&home);
    let backend = MockBackend::new();
    let rt = Rc::new(
        Rt::new()
            .ps(&[&[
                "egresslock-gateway-egresslock-anchor-x",
                "egresslock-anchor-egresslock-anchor-x",
            ]])
            .nets(&[&["egresslock-egresslock-anchor-x"]]),
    );
    rt.install(&backend);
    let nft = Rc::new(Nft::table(
        &["p_v6deny", "p_egresslock_anchor_x"],
        &["d_egresslock_anchor_x"],
    ));
    nft.install(&backend);
    let (code, stdout, stderr) = run(&["teardown", "--orphans"], &env, &backend);
    assert_eq!(code, ExitCode::Ok);
    assert_eq!(stderr, "");
    // Everything the existing profile owns is kept silently; with the
    // old double strip the gateway derived profile `x` and the run
    // printed `removed container egresslock-gateway-egresslock-anchor-x`.
    assert_eq!(stdout, "");
    assert!(
        !backend
            .calls()
            .iter()
            .any(|call| call.starts_with("rm_force") || call.starts_with("network_rm")),
        "no destructive runtime call: {:?}",
        backend.calls()
    );
    assert_eq!(nft.ops(), ["list tables", "list table inet egresslock"]);
    let _ = fs::remove_dir_all(&home);
}

/// EGL-784 R3: when ownership cannot be verified (a symlink loop is
/// `ELOOP`, a non-NotFound metadata error), the object and the shared
/// table are kept and the sweep exits rc 1 — never `Owner::None`.
#[test]
fn teardown_orphans_owner_unknown_keeps_object_table_and_fails_closed() {
    let home = tempdir("td-orphans-owner-unknown");
    let dir = confdir(&home);
    let profiles = dir.join("profiles");
    fs::create_dir_all(&profiles).unwrap();
    symlink(profiles.join("loop"), profiles.join("loop")).unwrap();
    let env = kit_env(&home);
    let backend = MockBackend::new();
    let rt = Rc::new(
        Rt::new()
            .ps(&[&["egresslock-gateway-loop", "egresslock-anchor-loop"]])
            .nets(&[&["egresslock-loop"]]),
    );
    rt.install(&backend);
    let nft = Rc::new(Nft::table(&["p_v6deny", "p_loop"], &["d_loop"]));
    nft.install(&backend);
    let (code, stdout, stderr) = run(&["teardown", "--orphans"], &env, &backend);
    assert_eq!(code, ExitCode::FailClosed);
    assert_eq!(stderr, "");
    let pdir = profiles.join("loop");
    assert_eq!(
        stdout,
        format!(
            "kept container egresslock-gateway-loop (cannot verify ownership of profile directory '{pdir}')\n\
             note: cannot verify ownership of profile directory '{pdir}'; fix the permissions on '{dir}' / \
             '{pdir}' and re-run: egresslock teardown --orphans\n\
             kept container egresslock-anchor-loop (cannot verify ownership of profile directory '{pdir}')\n\
             kept network egresslock-loop (cannot verify ownership of profile directory '{pdir}')\n\
             kept nft chain inet egresslock p_loop (cannot verify ownership of profile directory '{pdir}')\n\
             kept nft set inet egresslock d_loop (cannot verify ownership of profile directory '{pdir}')\n\
             kept nft table inet egresslock (cannot verify ownership of configs in '{dir}'; fix \
             the permissions on '{dir}' and re-run: egresslock teardown --orphans)\n\
             incomplete sweep: could not list every kit container, network, or firewall \
             table, or could not verify ownership of every profile config; some objects may \
             remain (see the notes above)\n",
            pdir = pdir.display(),
            dir = dir.display(),
        )
    );
    assert!(
        !backend
            .calls()
            .iter()
            .any(|call| call.starts_with("rm_force") || call.starts_with("network_rm")),
        "no destructive runtime call: {:?}",
        backend.calls()
    );
    assert_eq!(nft.ops(), ["list tables", "list table inet egresslock"]);
    let _ = fs::remove_dir_all(&home);
}

/// EGL-784 F5: a confdir that becomes readable-but-non-searchable
/// (`0400`) AFTER preflight cannot collapse to "zero configs": the
/// shared table is kept, no delete is issued, and the sweep fails
/// closed rc 1.
#[test]
fn teardown_orphans_mid_run_0400_confdir_keeps_table_and_fails_closed() {
    let home = tempdir("td-orphans-midrun-0400");
    write_conf(&home, "main", MAIN_CONF);
    let dir = confdir(&home);
    if fs::metadata(&home).unwrap().uid() == 0 {
        let _ = fs::remove_dir_all(&home);
        return;
    }
    let env = kit_env(&home);
    let backend = MockBackend::new();
    let rt = Rc::new(Rt::new());
    let nft = Rc::new(Nft::table(&["p_v6deny"], &[]));
    nft.install(&backend);
    let fired = Rc::new(Cell::new(false));
    let rt_responder = Rc::clone(&rt);
    let dir_hook = dir.clone();
    let fired_hook = Rc::clone(&fired);
    backend.set_op_responder(Box::new(move |op| {
        if matches!(op, MockOp::PsNames { .. }) && !fired_hook.replace(true) {
            chmod_path(&dir_hook, 0o400);
        }
        rt_responder.answer(op)
    }));
    let (code, stdout, stderr) = run(&["teardown", "--orphans"], &env, &backend);
    chmod_path(&dir, 0o700);
    assert_eq!(code, ExitCode::FailClosed);
    assert_eq!(stderr, "");
    assert_eq!(
        stdout,
        format!(
            "kept nft table inet egresslock (could not list the config directory '{}'; fix the \
             permissions and re-run: egresslock teardown --orphans)\n\
             incomplete sweep: could not list every kit container, network, or firewall \
             table, or could not verify ownership of every profile config; some objects may \
             remain (see the notes above)\n",
            dir.display()
        )
    );
    assert!(fired.get(), "the mid-run chmod hook must fire");
    assert_eq!(nft.ops(), ["list tables", "list table inet egresslock"]);
    let _ = fs::remove_dir_all(&home);
}

// --- teardown: all --------------------------------------------------

#[test]
fn teardown_all_refuses_an_all_profile_dir_with_rc2() {
    let home = tempdir("td-all-conflict");
    write_conf(&home, "main", MAIN_CONF);
    let all_dir = confdir(&home).join("profiles/all");
    fs::create_dir_all(&all_dir).unwrap();
    let env = kit_env(&home);
    let backend = MockBackend::new();
    let nft = Rc::new(Nft::absent());
    nft.install(&backend);
    let (code, stdout, stderr) = run(&["teardown", "all"], &env, &backend);
    assert_eq!(code, ExitCode::Usage);
    assert_eq!(stdout, "");
    assert_eq!(
        stderr,
        format!(
            "Error: refusing 'teardown all': '{}' exists, and 'all' is a reserved profile \
             name, so no profile can be selected from it.\n\
             Rename the profile directory (or remove it), then remove the objects it left \
             behind: egresslock teardown --orphans\n",
            all_dir.display()
        )
    );
    // Refused before any listing.
    assert!(nft.ops().is_empty());
    let _ = fs::remove_dir_all(&home);
}

#[test]
fn teardown_all_with_zero_confs_refuses_rc2() {
    let home = tempdir("td-all-zero");
    fs::create_dir_all(confdir(&home)).unwrap();
    let env = kit_env(&home);
    let backend = MockBackend::new();
    let (code, stdout, stderr) = run(&["teardown", "all"], &env, &backend);
    assert_eq!(code, ExitCode::Usage);
    assert_eq!(stdout, "");
    assert_eq!(
        stderr,
        format!(
            "Error: teardown all found no profiles in '{}'; nothing was torn down.\n\
             To remove kit objects whose profile is already gone, run: egresslock teardown \
             --orphans\n",
            confdir(&home).join("profiles").display()
        )
    );
    let _ = fs::remove_dir_all(&home);
}

#[test]
fn teardown_all_skips_invalid_profile_dirs_and_counts_the_valid_ones() {
    let home = tempdir("td-all-basenames");
    let dir = confdir(&home).join("profiles");
    fs::create_dir_all(&dir).unwrap();
    write_conf(&home, "main", MAIN_CONF);
    // A non-dotfile directory with a dot in its basename is invalid…
    fs::create_dir_all(dir.join("weird.conf")).unwrap();
    // …and an invalid basename directory is named on stderr, not selected.
    fs::create_dir_all(dir.join("Not_A-Profile")).unwrap();
    let env = kit_env(&home);
    let backend = MockBackend::new();
    let nft = Rc::new(Nft::absent());
    nft.install(&backend);
    // One valid profile: no gate, straight to the sweep.
    let (code, stdout, stderr) = run(&["teardown", "all"], &env, &backend);
    assert_eq!(code, ExitCode::Ok);
    assert_eq!(
        stderr,
        format!(
            "note: skipping '{}': its directory name is not a valid profile name, so teardown \
             cannot derive object names from it; rename it to a valid profile name to include \
             it\n\
             note: skipping '{}': its directory name is not a valid profile name, so teardown \
             cannot derive object names from it; rename it to a valid profile name to include \
             it\n\
             teardown all: 1 profile: main\n",
            dir.join("Not_A-Profile").display(),
            dir.join("weird.conf").display()
        )
    );
    assert_eq!(
        stdout,
        "not present gateway egresslock-gateway-main\n\
         not present anchor egresslock-anchor-main\n\
         not present egresslock-main\n\
         not present nft chain inet egresslock p_main\n\
         nothing left for profile 'main'\n"
    );
    let _ = fs::remove_dir_all(&home);
}

#[test]
fn teardown_all_leaves_the_shared_v6deny_chain_alone_when_a_v6deny_conf_exists() {
    let home = tempdir("td-all-v6deny");
    write_conf(&home, "v6deny", MAIN_CONF);
    let env = kit_env(&home);
    let backend = MockBackend::new();
    // EGL-519-F5 / F17 pin (b): a loadable profile literally named
    // `v6deny` derives the SHARED chain — the collision keep must
    // stop the sweep before any nft read or flush/delete.
    let nft = Rc::new(Nft::table(&["p_v6deny", "p_other"], &["d_other"]));
    nft.install(&backend);
    let (code, stdout, stderr) = run(&["teardown", "all"], &env, &backend);
    assert_eq!(code, ExitCode::Ok);
    assert_eq!(stderr, "teardown all: 1 profile: v6deny\n");
    assert_eq!(
        stdout,
        "not present gateway egresslock-gateway-v6deny\n\
         not present anchor egresslock-anchor-v6deny\n\
         not present egresslock-v6deny\n\
         note: profile 'v6deny' collides with the shared IPv6-deny chain; the shared chain \
         and table were left in place (rename the profile)\n"
    );
    // The guard returns before the table read: no flush/delete at all.
    assert!(nft.ops().is_empty());
    let _ = fs::remove_dir_all(&home);
}

#[test]
fn teardown_all_gates_the_multi_profile_sweep_behind_yes_or_a_tty() {
    let home = tempdir("td-all-gate");
    write_conf(&home, "main", MAIN_CONF);
    write_conf(&home, "second", MAIN_CONF);
    let env = kit_env(&home);
    let refusal = |n: usize| {
        format!(
            "teardown all: {n} profiles: main, second\n\
             Error: teardown all refused: nothing was removed; {n} profiles would be torn \
             down and no confirmation was given. Re-run: egresslock teardown all --yes\n"
        )
    };
    // (a) a non-TTY stdin: refusal rc 1, nothing listed.
    {
        let backend = MockBackend::new();
        let nft = Rc::new(Nft::absent());
        nft.install(&backend);
        let (code, stdout, stderr) = run(&["teardown", "all"], &env, &backend);
        assert_eq!(code, ExitCode::FailClosed);
        assert_eq!(stdout, "");
        assert_eq!(stderr, refusal(2));
        assert!(nft.ops().is_empty());
    }
    // (b) a TTY answered "n": the prompt precedes the same refusal
    //     (the prompt is an un-newlined stderr write).
    {
        let backend = MockBackend::new();
        let (code, stdout, stderr) = run_stdin(
            &["teardown", "all"],
            &env,
            &backend,
            ScriptedStdin::tty("n"),
        );
        assert_eq!(code, ExitCode::FailClosed);
        assert_eq!(stdout, "");
        assert_eq!(
            stderr,
            "teardown all: 2 profiles: main, second\n\
             teardown all will tear down every profile listed above; continue? [y/N] \
             Error: teardown all refused: nothing was removed; 2 profiles would be torn \
             down and no confirmation was given. Re-run: egresslock teardown all --yes\n"
        );
    }
    // (c) a TTY answered "y": the sweep runs.
    {
        let backend = MockBackend::new();
        let nft = Rc::new(Nft::absent());
        nft.install(&backend);
        let (code, stdout, stderr) = run_stdin(
            &["teardown", "all"],
            &env,
            &backend,
            ScriptedStdin::tty("y"),
        );
        assert_eq!(code, ExitCode::Ok);
        // The prompt stays as the last stderr text (un-newlined).
        assert_eq!(
            stderr,
            "teardown all: 2 profiles: main, second\n\
             teardown all will tear down every profile listed above; continue? [y/N] "
        );
        assert_eq!(
            stdout,
            "not present gateway egresslock-gateway-main\n\
             not present anchor egresslock-anchor-main\n\
             not present egresslock-main\n\
             not present nft chain inet egresslock p_main\n\
             nothing left for profile 'main'\n\
             not present gateway egresslock-gateway-second\n\
             not present anchor egresslock-anchor-second\n\
             not present egresslock-second\n\
             not present nft chain inet egresslock p_second\n\
             nothing left for profile 'second'\n"
        );
    }
    // (d) `--yes` answers the gate without a TTY.
    {
        let backend = MockBackend::new();
        let (code, stdout, stderr) = run(&["teardown", "all", "--yes"], &env, &backend);
        assert_eq!(code, ExitCode::Ok);
        assert_eq!(stderr, "teardown all: 2 profiles: main, second\n");
        assert!(stdout.contains("nothing left for profile 'main'\n"));
        assert!(stdout.contains("nothing left for profile 'second'\n"));
    }
    // (e) a TTY that answers EOF (no confirmation): the refusal.
    {
        let backend = MockBackend::new();
        let nft = Rc::new(Nft::absent());
        nft.install(&backend);
        let (code, stdout, stderr) = run_stdin(
            &["teardown", "all"],
            &env,
            &backend,
            ScriptedStdin::tty_eof(),
        );
        assert_eq!(code, ExitCode::FailClosed);
        assert_eq!(stdout, "");
        assert_eq!(
            stderr,
            "teardown all: 2 profiles: main, second\n\
             teardown all will tear down every profile listed above; continue? [y/N] \
             Error: teardown all refused: nothing was removed; 2 profiles would be torn \
             down and no confirmation was given. Re-run: egresslock teardown all --yes\n"
        );
        assert!(nft.ops().is_empty());
    }
    let _ = fs::remove_dir_all(&home);
}

#[test]
fn teardown_all_and_orphans_refuse_an_unlistable_confdir_with_their_own_rc() {
    let home = tempdir("td-all-preflight");
    // A regular FILE at the confdir path: present but unlistable.
    let config = home.join(".config");
    fs::create_dir_all(&config).unwrap();
    fs::write(config.join("egresslock"), "").unwrap();
    let env = kit_env(&home);
    // EGL-795 D4 runs the legacy *.conf guard first; it cannot inspect
    // a non-directory confdir, so both forms fail closed rc 1.
    let line = format!(
        "Error: cannot inspect the config directory '{}' for legacy v0.15 profile configs: \
         Not a directory (os error 20); refusing to continue (fail closed)\n",
        config.join("egresslock").display()
    );
    for list in [vec!["teardown", "all"], vec!["teardown", "--orphans"]] {
        let backend = MockBackend::new();
        let (code, stdout, stderr) = run(&list, &env, &backend);
        assert_eq!(code, ExitCode::FailClosed, "rc for {list:?}");
        assert_eq!(stdout, "");
        assert_eq!(stderr, line, "stderr for {list:?}");
        assert!(backend.calls().is_empty(), "calls: {:?}", backend.calls());
    }
    let _ = fs::remove_dir_all(&home);
}

/// EGL-784 R2: an absent confdir (`NotFound`) still passes the
/// preflight and reaches the zero-conf `teardown all` refusal.
#[test]
fn teardown_all_with_absent_confdir_refuses_zero_confs_rc2() {
    let home = tempdir("td-all-absent");
    let env = kit_env(&home);
    let backend = MockBackend::new();
    let nft = Rc::new(Nft::absent());
    nft.install(&backend);
    let (code, stdout, stderr) = run(&["teardown", "all"], &env, &backend);
    assert_eq!(code, ExitCode::Usage);
    assert_eq!(stdout, "");
    assert_eq!(
        stderr,
        format!(
            "Error: teardown all found no profiles in '{}'; nothing was torn down.\n\
             To remove kit objects whose profile is already gone, run: egresslock teardown \
             --orphans\n",
            confdir(&home).join("profiles").display()
        )
    );
    assert!(backend.calls().is_empty(), "calls: {:?}", backend.calls());
    assert!(nft.ops().is_empty(), "ops: {:?}", nft.ops());
    let _ = fs::remove_dir_all(&home);
}

/// EGL-784 R2: a readable-but-non-searchable `0400` confdir refuses
/// both teardown forms with their own rc, before any listing or
/// removal.
#[test]
fn teardown_refuses_readable_non_searchable_confdir_with_its_own_rc() {
    let home = tempdir("td-preflight-0400");
    write_conf(&home, "main", MAIN_CONF);
    let env = kit_env(&home);
    let dir = confdir(&home);
    if fs::metadata(&home).unwrap().uid() == 0 {
        let _ = fs::remove_dir_all(&home);
        return;
    }
    chmod_path(&dir, 0o400);
    let line1 = format!(
        "Error: cannot list the config directory '{}'; cannot tell which profiles still own \
         kit objects, so nothing was removed.\n",
        dir.display()
    );
    // `--orphans` refuses rc 1 before any listing/removal.
    {
        let backend = MockBackend::new();
        let rt = Rc::new(
            Rt::new()
                .ps(&[&["egresslock-gateway-main", "egresslock-anchor-main"]])
                .nets(&[&["egresslock-main"]]),
        );
        rt.install(&backend);
        let nft = Rc::new(Nft::table(&["p_v6deny", "p_main"], &["d_main"]));
        nft.install(&backend);
        let (code, stdout, stderr) = run(&["teardown", "--orphans"], &env, &backend);
        assert_eq!(code, ExitCode::FailClosed);
        assert_eq!(stdout, "");
        assert_eq!(
            stderr,
            format!(
                "{line1}Fix the directory permissions and re-run: egresslock teardown --orphans\n"
            )
        );
        assert!(backend.calls().is_empty(), "calls: {:?}", backend.calls());
        assert!(nft.ops().is_empty(), "ops: {:?}", nft.ops());
    }
    // `all --yes` refuses rc 2 before any listing/removal.
    {
        let backend = MockBackend::new();
        let rt = Rc::new(
            Rt::new()
                .ps(&[&["egresslock-gateway-main", "egresslock-anchor-main"]])
                .nets(&[&["egresslock-main"]]),
        );
        rt.install(&backend);
        let nft = Rc::new(Nft::table(&["p_v6deny", "p_main"], &["d_main"]));
        nft.install(&backend);
        let (code, stdout, stderr) = run(&["teardown", "all", "--yes"], &env, &backend);
        assert_eq!(code, ExitCode::Usage);
        assert_eq!(stdout, "");
        assert_eq!(
            stderr,
            format!(
                "{line1}Fix the directory permissions and re-run: egresslock teardown all --yes\n"
            )
        );
        assert!(backend.calls().is_empty(), "calls: {:?}", backend.calls());
        assert!(nft.ops().is_empty(), "ops: {:?}", nft.ops());
    }
    chmod_path(&dir, 0o700);
    let _ = fs::remove_dir_all(&home);
}

/// EGL-784 R2: an unsearchable (`0000`) parent directory makes the
/// confdir metadata read `EACCES` — not `NotFound` — so both teardown
/// forms refuse with their own rc and sweep nothing.
#[test]
fn teardown_refuses_unsearchable_parent_confdir_with_its_own_rc() {
    let home = tempdir("td-preflight-parent");
    write_conf(&home, "main", MAIN_CONF);
    let env = kit_env(&home);
    let parent = home.join(".config");
    let dir = confdir(&home);
    if fs::metadata(&home).unwrap().uid() == 0 {
        let _ = fs::remove_dir_all(&home);
        return;
    }
    chmod_path(&parent, 0o000);
    // EGL-795 D4: the legacy *.conf guard cannot inspect the confdir
    // through an unsearchable parent; both forms fail closed rc 1.
    let line = format!(
        "Error: cannot inspect the config directory '{}' for legacy v0.15 profile configs: \
         Permission denied (os error 13); refusing to continue (fail closed)\n",
        dir.display()
    );
    for list in [
        vec!["teardown", "--orphans"],
        vec!["teardown", "all", "--yes"],
    ] {
        let backend = MockBackend::new();
        let rt = Rc::new(
            Rt::new()
                .ps(&[&["egresslock-gateway-main", "egresslock-anchor-main"]])
                .nets(&[&["egresslock-main"]]),
        );
        rt.install(&backend);
        let nft = Rc::new(Nft::table(&["p_v6deny", "p_main"], &["d_main"]));
        nft.install(&backend);
        let (code, stdout, stderr) = run(&list, &env, &backend);
        assert_eq!(code, ExitCode::FailClosed, "rc for {list:?}");
        assert_eq!(stdout, "");
        assert_eq!(stderr, line, "stderr for {list:?}");
        assert!(backend.calls().is_empty(), "calls: {:?}", backend.calls());
        assert!(nft.ops().is_empty(), "ops: {:?}", nft.ops());
    }
    chmod_path(&parent, 0o700);
    let _ = fs::remove_dir_all(&home);
}

/// EGL-698-D1: `teardown all --yes` keeps the frozen `EGL-519`
/// order with `nft` unresolvable — the selected profiles' container
/// and network objects are still swept, the blind firewall listing is
/// named, and the run ends `incomplete teardown` rc 1.
#[test]
fn teardown_all_missing_nft_still_sweeps_and_is_incomplete() {
    let home = tempdir("td-all-nft-missing");
    write_conf(&home, "main", MAIN_CONF);
    let missing = home.join("bin/nft-missing");
    let env = kit_env(&home).set("NFT_BIN", missing.to_str().unwrap());
    let backend = MockBackend::new();
    let rt = Rc::new(
        Rt::new()
            .ps(&[&["egresslock-gateway-main", "egresslock-anchor-main"]])
            .nets(&[&["egresslock-main"]]),
    );
    rt.install(&backend);
    let nft = Rc::new(Nft::table(&["p_v6deny", "p_main"], &[]));
    nft.install(&backend);
    let (code, stdout, stderr) = run(&["teardown", "all", "--yes"], &env, &backend);
    assert_eq!(code, ExitCode::FailClosed);
    assert_eq!(stderr, "teardown all: 1 profile: main\n");
    assert_eq!(
        stdout,
        "removed gateway egresslock-gateway-main\n\
         removed anchor egresslock-anchor-main\n\
         removed egresslock-main\n\
         note: could not read nft table inet egresslock; no firewall change was made (check \
         it: podman unshare --rootless-netns nft list table inet egresslock)\n\
         incomplete teardown: could not list every kit container, network, or firewall table; \
         some objects may remain (see the notes above)\n"
    );
    assert!(nft.ops().is_empty(), "ops: {:?}", nft.ops());
    let _ = fs::remove_dir_all(&home);
}

// --- verify: the named form -----------------------------------------

#[test]
fn verify_named_fails_when_the_network_object_is_missing() {
    let home = tempdir("vf-net-missing");
    write_conf(&home, "main", MAIN_CONF);
    write_proxy_allowlist(&home, "main", "");
    let env = kit_env(&home);
    let backend = MockBackend::new();
    let rt = Rc::new(Rt::new().net_inspect_missing(&["egresslock-main"]));
    rt.install(&backend);
    let nft = Rc::new(Nft::absent());
    nft.install(&backend);
    let (code, stdout, stderr) = run(&["verify", "main"], &env, &backend);
    assert_eq!(code, ExitCode::FailClosed);
    assert_eq!(stdout, "");
    assert_eq!(
        stderr,
        format!(
            "{}verify: network egresslock-main missing — run as testuser: egresslock ensure main\n",
            using_config(&home)
        )
    );
    let _ = fs::remove_dir_all(&home);
}

#[test]
fn verify_named_fails_when_the_stale_unpolicied_window_is_open() {
    let home = tempdir("vf-stale");
    write_conf(&home, "main", MAIN_CONF);
    write_proxy_allowlist(&home, "main", "");
    let env = kit_env(&home);
    let backend = MockBackend::new();
    let rt = Rc::new(Rt::new());
    rt.install(&backend);
    // The table exists, but `p_main` does not — the torn window
    // between network creation and policy install.
    let nft = Rc::new(Nft::table(&["p_v6deny"], &[]));
    nft.install(&backend);
    let (code, stdout, stderr) = run(&["verify", "main"], &env, &backend);
    assert_eq!(code, ExitCode::FailClosed);
    assert_eq!(stdout, "");
    assert_eq!(
        stderr,
        format!(
            "{}verify: network exists but policy does not — run as testuser: egresslock ensure main\n",
            using_config(&home)
        )
    );
    let _ = fs::remove_dir_all(&home);
}

#[test]
fn verify_named_fails_when_the_anchor_is_not_running() {
    let home = tempdir("vf-anchor-down");
    write_conf(&home, "main", MAIN_CONF);
    write_proxy_allowlist(&home, "main", "");
    let env = kit_env(&home);
    let backend = MockBackend::new();
    let rt = Rc::new(Rt::new().anchor_running(false));
    rt.install(&backend);
    // The chain probe answers green; the running listing does not
    // carry the anchor (the policy-verify step-3 `ps_names` seam,
    // EGL-702).
    let nft = Rc::new(Nft::table(&["p_v6deny", "p_main"], &[]));
    nft.install(&backend);
    let (code, stdout, stderr) = run(&["verify", "main"], &env, &backend);
    assert_eq!(code, ExitCode::FailClosed);
    assert_eq!(stdout, "");
    assert_eq!(
        stderr,
        format!(
            "{}verify: anchor egresslock-anchor-main not running\n",
            using_config(&home)
        )
    );
    let _ = fs::remove_dir_all(&home);
}

#[test]
fn verify_named_fails_on_unfinished_revocation_work() {
    let home = tempdir("vf-unfinished");
    write_conf(&home, "main", MAIN_CONF);
    write_proxy_allowlist(&home, "main", "");
    // The witness: one recorded revocation whose conf rule is gone.
    seed_state_file(
        &home,
        &pending_path(&home, "main"),
        "203.0.113.7|443 192.0.2.10\n".as_bytes(),
    );
    let env = kit_env(&home);
    let backend = MockBackend::new();
    // Steps 1-3 pass: the anchor must show in the running listing
    // (EGL-702: step 3 is the `ps_names` walk, not an inspect).
    let rt = Rc::new(Rt::new().ps_running(&[&["egresslock-anchor-main"]]));
    rt.install(&backend);
    let nft = Rc::new(green_nft(&main_profile(), &BTreeMap::new()));
    nft.install(&backend);
    let (code, stdout, stderr) = run(&["verify", "main"], &env, &backend);
    assert_eq!(code, ExitCode::FailClosed);
    assert_eq!(stdout, "");
    assert_eq!(
        stderr,
        format!(
            "{}verify: unfinished revocation for profile 'main' — rule 203.0.113.7:443 is \
             out of the config, but the revocation did not prove its connections ended \
             (state: conf line removed, ruleset swapped, conntrack unproven); finish it \
             as testuser: egresslock ensure main\n\
             if a connection the policy no longer allows is believed to have survived, \
             end it after that ensure with: run as testuser: egresslock drop-unauthorized \
             main 443\n",
            using_config(&home)
        )
    );
    let _ = fs::remove_dir_all(&home);
}

#[test]
fn verify_named_fails_on_a_corrupt_pending_record() {
    let home = tempdir("vf-corrupt");
    write_conf(&home, "main", MAIN_CONF);
    write_proxy_allowlist(&home, "main", "");
    seed_state_file(
        &home,
        &pending_path(&home, "main"),
        "not-a-wire-line\n".as_bytes(),
    );
    let env = kit_env(&home);
    let backend = MockBackend::new();
    // Steps 1-3 pass (EGL-702 step 3 is the `ps_names` walk).
    let rt = Rc::new(Rt::new().ps_running(&[&["egresslock-anchor-main"]]));
    rt.install(&backend);
    let nft = Rc::new(green_nft(&main_profile(), &BTreeMap::new()));
    nft.install(&backend);
    let (code, stdout, stderr) = run(&["verify", "main"], &env, &backend);
    assert_eq!(code, ExitCode::FailClosed);
    assert_eq!(stdout, "");
    assert_eq!(
        stderr,
        format!(
            "{}verify: the pending-revocation record ({}) for profile 'main' is unreadable or \
             corrupt — refusing to continue (fail closed): a direct revocation may be \
             unfinished; inspect the record, finish or rule out the listed revocations \
             (egresslock drop-unauthorized main PORT), then fix or remove the record and \
             retry as testuser: egresslock ensure main\n",
            using_config(&home),
            pending_path(&home, "main").display()
        )
    );
    let _ = fs::remove_dir_all(&home);
}

/// EGL-793 D2 / R2: an unreadable per-profile state parent (EACCES)
/// is fail-closed `Corrupt`, never `Absent` — verify cannot silently
/// miss an unfinished revocation record.
#[test]
fn verify_named_fails_closed_when_the_state_parent_is_unreadable() {
    let home = tempdir("vf-state-eacces");
    write_conf(&home, "main", MAIN_CONF);
    write_proxy_allowlist(&home, "main", "");
    let pending = pending_path(&home, "main");
    seed_state_file(&home, &pending, b"203.0.113.7|443 192.0.2.10\n");
    let env = kit_env(&home);
    let backend = MockBackend::new();
    let rt = Rc::new(Rt::new().ps_running(&[&["egresslock-anchor-main"]]));
    rt.install(&backend);
    let nft = Rc::new(green_nft(&main_profile(), &BTreeMap::new()));
    nft.install(&backend);
    // Root bypasses the search-permission check; keep the leg honest
    // under a root developer shell.
    if fs::metadata(&home).unwrap().uid() == 0 {
        let _ = fs::remove_dir_all(&home);
        return;
    }
    let state_profile = state_profile_dir(&home, "main");
    fs::set_permissions(&state_profile, fs::Permissions::from_mode(0o000)).unwrap();
    let (code, stdout, stderr) = run(&["verify", "main"], &env, &backend);
    fs::set_permissions(&state_profile, fs::Permissions::from_mode(0o700)).unwrap();
    assert_eq!(code, ExitCode::FailClosed);
    assert_eq!(stdout, "");
    assert_eq!(
        stderr,
        format!(
            "{}verify: the pending-revocation record ({}) for profile 'main' is unreadable or \
             corrupt — refusing to continue (fail closed): a direct revocation may be \
             unfinished; inspect the record, finish or rule out the listed revocations \
             (egresslock drop-unauthorized main PORT), then fix or remove the record and \
             retry as testuser: egresslock ensure main\n",
            using_config(&home),
            pending.display()
        )
    );
    let _ = fs::remove_dir_all(&home);
}

/// EGL-793 D2: read-only verify never creates a per-profile state
/// directory (writers alone call `ensure_profile_state_dir`).
#[test]
fn verify_named_does_not_create_a_profile_state_dir() {
    let home = tempdir("vf-no-create");
    write_conf(&home, "main", MAIN_CONF);
    write_proxy_allowlist(&home, "main", "");
    let env = kit_env(&home);
    let backend = MockBackend::new();
    let profile = main_profile();
    let rt = Rc::new(
        Rt::new()
            .with_green_gateway(&profile)
            .ps_running(&[&["egresslock-anchor-main", "egresslock-gateway-main"]]),
    );
    rt.install(&backend);
    let nft = Rc::new(green_nft(&profile, &BTreeMap::new()));
    nft.install(&backend);
    assert!(!state_profile_dir(&home, "main").exists());
    let (code, stdout, stderr) = run(&["verify", "main"], &env, &backend);
    assert_eq!(code, ExitCode::Ok, "stderr: {stderr}");
    assert_eq!(stderr, using_config(&home));
    assert_eq!(stdout, "profile 'main' policy and gateway verified\n");
    assert!(
        !state_profile_dir(&home, "main").exists(),
        "verify must not create the per-profile state directory"
    );
    assert!(
        !state_dir(&home).join("profiles").exists(),
        "verify must not create the profiles state directory"
    );
    let _ = fs::remove_dir_all(&home);
}

#[test]
fn verify_named_fails_on_bad_anchor_hardening() {
    let home = tempdir("vf-caps");
    write_conf(&home, "main", MAIN_CONF);
    write_proxy_allowlist(&home, "main", "");
    let env = kit_env(&home);
    let backend = MockBackend::new();
    let rt = Rc::new(
        Rt::new()
            .anchor("egresslock-anchor-main")
            .caps_bad()
            .ps_running(&[&["egresslock-anchor-main"]]),
    );
    rt.install(&backend);
    let nft = Rc::new(green_nft(&main_profile(), &BTreeMap::new()));
    nft.install(&backend);
    let (code, stdout, stderr) = run(&["verify", "main"], &env, &backend);
    assert_eq!(code, ExitCode::FailClosed);
    assert_eq!(stdout, "");
    assert_eq!(
        stderr,
        format!(
            "{}verify: anchor container 'egresslock-anchor-main' CapEff is \
             '0000000000000001' (expected all-zero) — the launch-time --cap-drop=all did \
             not take effect (CVE-2026-94603 flag-discard class); replace the \
             container/image\n",
            using_config(&home)
        )
    );
    let _ = fs::remove_dir_all(&home);
}

#[test]
fn verify_named_fails_when_the_gateway_is_not_running() {
    let home = tempdir("vf-gw-down");
    write_conf(&home, "main", MAIN_CONF);
    write_proxy_allowlist(&home, "main", "");
    let env = kit_env(&home);
    let backend = MockBackend::new();
    // The anchor is up (and hardened) but the gateway is not in the
    // running listing.
    let rt = Rc::new(
        Rt::new()
            .anchor("egresslock-anchor-main")
            .ps_running(&[&["egresslock-anchor-main"]]),
    );
    rt.install(&backend);
    let nft = Rc::new(green_nft(&main_profile(), &BTreeMap::new()));
    nft.install(&backend);
    let (code, stdout, stderr) = run(&["verify", "main"], &env, &backend);
    assert_eq!(code, ExitCode::FailClosed);
    assert_eq!(stdout, "");
    assert_eq!(
        stderr,
        format!(
            "{}verify: gateway egresslock-gateway-main not running\n",
            using_config(&home)
        )
    );
    let _ = fs::remove_dir_all(&home);
}

/// EGL-620 F6: the caps decision uses a point-of-use liveness
/// listing, not the pre-policy probe snapshot — an anchor that starts
/// between the early probe and the policy's own listing still gets its
/// hardening checked (never a false green).
#[test]
fn verify_named_rechecks_anchor_liveness_for_caps() {
    let home = tempdir("vf-caps-race");
    write_conf(&home, "main", MAIN_CONF);
    write_proxy_allowlist(&home, "main", "");
    let env = kit_env(&home);
    let backend = MockBackend::new();
    let profile = main_profile();
    let rt = Rc::new(
        Rt::new()
            .anchor("egresslock-anchor-main")
            .caps_bad()
            .with_green_gateway(&profile)
            // Early probe sees no anchor; the policy read and caps
            // re-probe see anchor and gateway running.
            .ps_running(&[&[], &["egresslock-anchor-main", "egresslock-gateway-main"]]),
    );
    rt.install(&backend);
    let nft = Rc::new(green_nft(&profile, &BTreeMap::new()));
    nft.install(&backend);
    let (code, stdout, stderr) = run(&["verify", "main"], &env, &backend);
    assert_eq!(code, ExitCode::FailClosed);
    assert_eq!(stdout, "");
    assert_eq!(
        stderr,
        format!(
            "{}verify: anchor container 'egresslock-anchor-main' CapEff is \
             '0000000000000001' (expected all-zero) — the launch-time --cap-drop=all did \
             not take effect (CVE-2026-94603 flag-discard class); replace the \
             container/image\n",
            using_config(&home)
        )
    );
    let _ = fs::remove_dir_all(&home);
}

/// EGL-620 F7: the point-of-use caps liveness probe fails closed on
/// its own listing error — a listing that succeeds for the early
/// probe and the policy read but goes blind at the caps step emits
/// the named refusal instead of skipping the anchor-hardening check.
#[test]
fn verify_named_refuses_a_blind_caps_step_listing() {
    let home = tempdir("vf-caps-blind");
    write_conf(&home, "main", MAIN_CONF);
    write_proxy_allowlist(&home, "main", "");
    let env = kit_env(&home);
    let backend = MockBackend::new();
    let profile = main_profile();
    // Calls 0 (early probe) and 1 (policy step 3) succeed; call 2
    // (the caps-step liveness probe) fails.
    let rt = Rc::new(
        Rt::new()
            .with_green_gateway(&profile)
            .ps_running(&[&["egresslock-anchor-main", "egresslock-gateway-main"]])
            .ps_blind_from(2),
    );
    rt.install(&backend);
    let nft = Rc::new(green_nft(&profile, &BTreeMap::new()));
    nft.install(&backend);
    let (code, stdout, stderr) = run(&["verify", "main"], &env, &backend);
    assert_eq!(code, ExitCode::FailClosed);
    assert_eq!(stdout, "");
    assert_eq!(
        stderr,
        format!(
            "{}Error: cannot list running Podman containers while checking anchor \
             'egresslock-anchor-main': mock refusal; cannot verify anchor hardening (fail \
             closed)\n",
            using_config(&home)
        )
    );
    let _ = fs::remove_dir_all(&home);
}

/// EGL-620: a failed running-container listing in the named verify
/// fails closed with the named refusal — it never silently skips the
/// anchor-hardening check.
#[test]
fn verify_named_refuses_a_blind_container_listing() {
    let home = tempdir("vf-blind-ps");
    write_conf(&home, "main", MAIN_CONF);
    write_proxy_allowlist(&home, "main", "");
    let env = kit_env(&home);
    let backend = MockBackend::new();
    let rt = Rc::new(Rt::new().blind_ps());
    rt.install(&backend);
    let nft = Rc::new(green_nft(&main_profile(), &BTreeMap::new()));
    nft.install(&backend);
    let (code, stdout, stderr) = run(&["verify", "main"], &env, &backend);
    assert_eq!(code, ExitCode::FailClosed);
    assert_eq!(stdout, "");
    assert_eq!(
        stderr,
        format!(
            "{}Error: cannot list running Podman containers while checking anchor \
             'egresslock-anchor-main': mock refusal; cannot verify anchor hardening (fail \
             closed)\n",
            using_config(&home)
        )
    );
    let _ = fs::remove_dir_all(&home);
}

#[test]
fn verify_named_green_reports_policy_and_gateway_verified() {
    let home = tempdir("vf-green");
    write_conf(&home, "main", MAIN_CONF);
    write_proxy_allowlist(&home, "main", "");
    let env = kit_env(&home);
    let backend = MockBackend::new();
    let profile = main_profile();
    let rt = Rc::new(
        Rt::new()
            .with_green_gateway(&profile)
            .ps_running(&[&["egresslock-anchor-main", "egresslock-gateway-main"]]),
    );
    rt.install(&backend);
    let nft = Rc::new(green_nft(&profile, &BTreeMap::new()));
    nft.install(&backend);
    let (code, stdout, stderr) = run(&["verify", "main"], &env, &backend);
    assert_eq!(code, ExitCode::Ok);
    assert_eq!(stderr, using_config(&home));
    assert_eq!(stdout, "profile 'main' policy and gateway verified\n");
    let _ = fs::remove_dir_all(&home);
}

#[test]
fn verify_named_fails_when_the_ruleset_listing_is_unreadable() {
    let home = tempdir("vf-ruleset");
    write_conf(&home, "main", MAIN_CONF);
    write_proxy_allowlist(&home, "main", "");
    let env = kit_env(&home);
    let backend = MockBackend::new();
    // Steps 1-3 pass (network present, chain in place, anchor up in
    // the `ps_names` listing — EGL-702); the step-4 ruleset read
    // refuses — its own named cut point, never a drift claim.
    let rt = Rc::new(Rt::new().ps_running(&[&["egresslock-anchor-main"]]));
    rt.install(&backend);
    let nft = Rc::new(green_nft(&main_profile(), &BTreeMap::new()).fail_ruleset());
    nft.install(&backend);
    let (code, stdout, stderr) = run(&["verify", "main"], &env, &backend);
    assert_eq!(code, ExitCode::FailClosed);
    assert_eq!(stdout, "");
    assert_eq!(
        stderr,
        format!(
            "{}verify: cannot read the nft ruleset; the policy could not be checked (exit 1) \
             — no drift result was determined; retry: egresslock verify main\n",
            using_config(&home)
        )
    );
    let _ = fs::remove_dir_all(&home);
}

/// EGL-698-D2: ARC-26-D3 wins over a missing `nft` in `verify` too —
/// the rootless-netns probe and its `Do NOT reinstall the kit`
/// diagnosis run first, so only that block is printed.
#[test]
fn verify_missing_nft_still_reports_the_rootless_netns_diagnosis_first() {
    let home = tempdir("vf-nft-missing-netns");
    write_conf(&home, "main", MAIN_CONF);
    write_proxy_allowlist(&home, "main", "");
    let missing = home.join("bin/nft-missing");
    let env = kit_env(&home).set("NFT_BIN", missing.to_str().unwrap());
    let backend = MockBackend::new();
    let nft = Rc::new(Nft::table(&["p_v6deny"], &[]).netns_probe_fails());
    nft.install(&backend);
    let (code, stdout, stderr) = run(&["verify", "main"], &env, &backend);
    assert_eq!(code, ExitCode::FailClosed);
    assert_eq!(stdout, "");
    assert!(stderr.starts_with(&using_config(&home)), "stderr: {stderr}");
    assert!(
        stderr.contains("Error: podman rootless-netns is broken for this user (probe:"),
        "stderr: {stderr}"
    );
    assert!(
        stderr.contains("Do NOT reinstall the kit — nothing is installed wrong."),
        "stderr: {stderr}"
    );
    assert!(!stderr.contains("NFT_BIN"), "stderr: {stderr}");
    // The probe ran; the nft resolution never produced a line.
    assert_eq!(nft.ops(), [""], "ops: {:?}", nft.ops());
    let _ = fs::remove_dir_all(&home);
}

#[test]
fn verify_green_with_dns_drift_warns_but_exits_zero() {
    let home = tempdir("vf-drift");
    write_domain_conf(&home, "example.com");
    write_proxy_allowlist(&home, "main", "");
    let profile = domain_profile();
    // The pin record: the domain pinned to one address at ensure time.
    let mut resolved: BTreeMap<DirectHost, Vec<StrictIpv4>> = BTreeMap::new();
    resolved.insert(
        profile.direct_rules[0].host.clone(),
        vec!["192.0.2.10".parse().unwrap()],
    );
    let record_bytes = PinRecord::from_resolved(&profile.direct_rules, &resolved).unwrap();
    seed_state_file(&home, &pin_path(&home, "main"), &record_bytes);
    let record = PinRecord::parse_and_verify(&record_bytes, &profile.direct_rules).unwrap();
    let mut pins: BTreeMap<DirectHost, Vec<StrictIpv4>> = BTreeMap::new();
    for (key, set) in record.entries() {
        pins.entry(key.host.clone()).or_insert_with(|| set.to_vec());
    }
    // The fresh resolve now answers a different address (warn-only,
    // ARC-12-D1/D3: never a rc change).
    let env = kit_env(&home).set("EGRESSLOCK_MOCK_DNS", "example.com=192.0.2.99");
    let backend = MockBackend::new();
    let rt = Rc::new(
        Rt::new()
            .with_green_gateway(&profile)
            .ps_running(&[&["egresslock-anchor-main", "egresslock-gateway-main"]]),
    );
    rt.install(&backend);
    let nft = Rc::new(green_nft(&profile, &pins));
    nft.install(&backend);
    let (code, stdout, stderr) = run(&["verify", "main"], &env, &backend);
    assert_eq!(code, ExitCode::Ok);
    assert_eq!(
        stderr,
        format!(
            "{}drift: host example.com resolved to 192.0.2.99 but the policy pins 192.0.2.10 \
             — re-run ensure to update\n",
            using_config(&home)
        )
    );
    assert_eq!(stdout, "profile 'main' policy and gateway verified\n");
    let _ = fs::remove_dir_all(&home);
}

// --- verify: --ensured ----------------------------------------------

#[test]
fn verify_ensured_skips_silently_when_no_anchor_and_no_network() {
    let home = tempdir("ve-idle");
    write_conf(&home, "main", MAIN_CONF);
    write_proxy_allowlist(&home, "main", "");
    let env = kit_env(&home);
    let backend = MockBackend::new();
    // The anchor is down and the network object is gone — the
    // never-ensured/teardown'd silent skip (ARC-16-D3).
    let rt = Rc::new(Rt::new().net_inspect_missing(&["egresslock-main"]));
    rt.install(&backend);
    let nft = Rc::new(Nft::absent());
    nft.install(&backend);
    let (code, stdout, stderr) = run(&["verify", "--ensured"], &env, &backend);
    assert_eq!(code, ExitCode::Ok);
    assert_eq!(stdout, "");
    assert_eq!(stderr, using_configs(&home, 1));
    let _ = fs::remove_dir_all(&home);
}

#[test]
fn verify_ensured_signals_the_post_reboot_stale_window() {
    let home = tempdir("ve-stale");
    write_conf(&home, "main", MAIN_CONF);
    write_proxy_allowlist(&home, "main", "");
    let env = kit_env(&home);
    let backend = MockBackend::new();
    // The anchor is down, the network object survives, but the
    // chain is gone — the EGL-98-D2 post-reboot drift signal, the
    // sweep timer's only one.
    let rt = Rc::new(Rt::new());
    rt.install(&backend);
    let nft = Rc::new(Nft::table(&["p_v6deny"], &[]));
    nft.install(&backend);
    let (code, stdout, stderr) = run(&["verify", "--ensured"], &env, &backend);
    assert_eq!(code, ExitCode::FailClosed);
    assert_eq!(stdout, "");
    assert_eq!(
        stderr,
        format!(
            "{}verify: network exists but policy does not — run as testuser: egresslock \
             ensure main\n",
            using_configs(&home, 1)
        )
    );
    let _ = fs::remove_dir_all(&home);
}

#[test]
fn verify_ensured_names_a_hard_probe_failure() {
    let home = tempdir("ve-hard-probe");
    write_conf(&home, "main", MAIN_CONF);
    write_proxy_allowlist(&home, "main", "");
    let env = kit_env(&home);
    let backend = MockBackend::new();
    let rt = Rc::new(Rt::new());
    rt.install(&backend);
    // The chain probe refuses without the NSR string — a named
    // hard-probe refusal, never a drift claim.
    let nft = Rc::new(Nft::table(&["p_v6deny"], &[]).hard_probe());
    nft.install(&backend);
    let (code, stdout, stderr) = run(&["verify", "--ensured"], &env, &backend);
    assert_eq!(code, ExitCode::FailClosed);
    assert_eq!(stdout, "");
    assert_eq!(
        stderr,
        format!(
            "{}Error: cannot probe the nft policy for profile 'main' in the rootless netns \
             (rc=1): mock hard probe refusal; check pasta/podman health — run as testuser: \
             egresslock ensure main\n",
            using_configs(&home, 1)
        )
    );
    let _ = fs::remove_dir_all(&home);
}

#[test]
fn verify_ensured_green_reports_each_profile_verified() {
    let home = tempdir("ve-green");
    write_conf(&home, "main", MAIN_CONF);
    write_proxy_allowlist(&home, "main", "");
    let env = kit_env(&home);
    let backend = MockBackend::new();
    let profile = main_profile();
    let rt = Rc::new(
        Rt::new()
            .with_green_gateway(&profile)
            .ps_running(&[&["egresslock-anchor-main", "egresslock-gateway-main"]]),
    );
    rt.install(&backend);
    let nft = Rc::new(green_nft(&profile, &BTreeMap::new()));
    nft.install(&backend);
    let (code, stdout, stderr) = run(&["verify", "--ensured"], &env, &backend);
    assert_eq!(code, ExitCode::Ok);
    assert_eq!(stderr, using_configs(&home, 1));
    assert_eq!(stdout, "profile 'main' verified (ensured)\n");
    let _ = fs::remove_dir_all(&home);
}

/// EGL-620: a broken container runtime must not read as "no anchors
/// running" — the sweep fails closed with the named refusal carrying
/// the runtime error detail.
#[test]
fn verify_ensured_refuses_a_blind_container_listing() {
    let home = tempdir("ve-blind-ps");
    write_conf(&home, "main", MAIN_CONF);
    write_proxy_allowlist(&home, "main", "");
    let env = kit_env(&home);
    let backend = MockBackend::new();
    let rt = Rc::new(Rt::new().blind_ps());
    rt.install(&backend);
    let nft = Rc::new(Nft::absent());
    nft.install(&backend);
    let (code, stdout, stderr) = run(&["verify", "--ensured"], &env, &backend);
    assert_eq!(code, ExitCode::FailClosed);
    assert_eq!(stdout, "");
    assert_eq!(
        stderr,
        format!(
            "{}Error: cannot list running Podman containers: mock refusal; verify --ensured \
             cannot determine which profiles have running anchors (fail closed) — check Podman \
             health: as testuser: podman ps\n",
            using_configs(&home, 1)
        )
    );
    let _ = fs::remove_dir_all(&home);
}

// --- verify: all ---------------------------------------------------

const SECOND_CONF: &str =
    "schema = 1\n[network]\nsubnet = 10.101.0.0/24\ngateway_ip = 10.101.0.2\ngateway_port = 3128\n[gateway]\nread_timeout = 30\n";

#[test]
fn verify_all_never_reaches_the_named_checks_on_a_blind_listing() {
    let home = tempdir("va-blind");
    write_conf(&home, "main", MAIN_CONF);
    write_proxy_allowlist(&home, "main", "");
    write_conf(&home, "second", SECOND_CONF);
    write_proxy_allowlist(&home, "second", "");
    let env = kit_env(&home);
    let backend = MockBackend::new();
    // EGL-563-D5: the blindness guard runs before any named check —
    // each profile gets one could-not-check line, the tally names
    // the failure.
    let rt = Rc::new(Rt::new().blind_ps());
    rt.install(&backend);
    let nft = Rc::new(Nft::absent());
    nft.install(&backend);
    let (code, stdout, stderr) = run(&["verify", "all"], &env, &backend);
    assert_eq!(code, ExitCode::FailClosed);
    assert_eq!(stdout, "");
    let line = |name: &str| {
        format!(
            "verify: profile '{name}' could not be checked: could not list Podman containers \
             (fail closed); check the Podman runtime, then re-run: egresslock verify all\n"
        )
    };
    let announce = format!(
        "using configs in {} (2 profiles: main, second)\n",
        confdir(&home).join("profiles").display()
    );
    assert_eq!(
        stderr,
        format!(
            "{announce}{}{}verify all: 2 of 2 profiles failed\n",
            line("main"),
            line("second")
        )
    );
    let _ = fs::remove_dir_all(&home);
}

#[test]
fn verify_all_tallies_one_green_and_one_failed_profile() {
    let home = tempdir("va-mixed");
    write_conf(&home, "main", MAIN_CONF);
    write_proxy_allowlist(&home, "main", "");
    write_conf(&home, "second", SECOND_CONF);
    write_proxy_allowlist(&home, "second", "");
    let env = kit_env(&home);
    let backend = MockBackend::new();
    let profile = main_profile();
    let rt = Rc::new(
        Rt::new()
            .with_green_gateway(&profile)
            .ps_running(&[&["egresslock-anchor-main", "egresslock-gateway-main"]])
            .net_inspect_missing(&["egresslock-second"]),
    );
    rt.install(&backend);
    let nft = Rc::new(green_nft(&profile, &BTreeMap::new()));
    nft.install(&backend);
    let (code, stdout, stderr) = run(&["verify", "all"], &env, &backend);
    assert_eq!(code, ExitCode::FailClosed);
    assert_eq!(stdout, "profile 'main' policy and gateway verified\n");
    let announce = format!(
        "using configs in {} (2 profiles: main, second)\n",
        confdir(&home).join("profiles").display()
    );
    assert_eq!(
        stderr,
        format!(
            "{announce}verify: network egresslock-second missing — run as testuser: egresslock \
             ensure second\nverify all: 1 of 2 profiles failed\n"
        )
    );
    let _ = fs::remove_dir_all(&home);
}

#[test]
fn verify_all_green_tallies_verified() {
    let home = tempdir("va-green");
    write_conf(&home, "main", MAIN_CONF);
    write_proxy_allowlist(&home, "main", "");
    let env = kit_env(&home);
    let backend = MockBackend::new();
    let profile = main_profile();
    let rt = Rc::new(
        Rt::new()
            .with_green_gateway(&profile)
            .ps_running(&[&["egresslock-anchor-main", "egresslock-gateway-main"]]),
    );
    rt.install(&backend);
    let nft = Rc::new(green_nft(&profile, &BTreeMap::new()));
    nft.install(&backend);
    let (code, stdout, stderr) = run(&["verify", "all"], &env, &backend);
    assert_eq!(code, ExitCode::Ok);
    assert_eq!(
        stderr,
        format!(
            "using configs in {} (1 profile: main)\n",
            confdir(&home).join("profiles").display()
        )
    );
    assert_eq!(
        stdout,
        "profile 'main' policy and gateway verified\nverify all: 1 profile verified\n"
    );
    let _ = fs::remove_dir_all(&home);
}

// --- verify: the gated log cap (EGL-315 D2) -------------------------

#[test]
fn verify_validates_the_log_cap_env_in_both_gate_states() {
    let home = tempdir("vl-logcap");
    write_conf(&home, "main", MAIN_CONF);
    write_proxy_allowlist(&home, "main", "");
    let account = AccountIdentity {
        name: "testuser".to_owned(),
        uid: 1000,
        gid: 1000,
        home: home.clone(),
    };
    let invalid = "Error: EGRESSLOCK_GW_LOG_MAX_BYTES must be a non-negative integer (bytes; 0 \
                   = no cap).\n";
    let announce = using_config(&home);
    // (a) The gate is won: the cap itself refuses the invalid env.
    {
        let env = kit_env(&home).set("EGRESSLOCK_GW_LOG_MAX_BYTES", "10x");
        let backend = MockBackend::new();
        let profile = main_profile();
        let rt = Rc::new(
            Rt::new()
                .with_green_gateway(&profile)
                .ps_running(&[&["egresslock-anchor-main", "egresslock-gateway-main"]]),
        );
        rt.install(&backend);
        let nft = Rc::new(green_nft(&profile, &BTreeMap::new()));
        nft.install(&backend);
        let (code, stdout, stderr) = run(&["verify", "main"], &env, &backend);
        assert_eq!(code, ExitCode::FailClosed);
        assert_eq!(stdout, "");
        assert_eq!(stderr, format!("{announce}{invalid}"));
    }
    // (b) The mutex is contended: the skip still validates the env —
    //     the failure is deterministic either way.
    {
        let env = kit_env(&home).set("EGRESSLOCK_GW_LOG_MAX_BYTES", "10x");
        let backend = MockBackend::new();
        let profile = main_profile();
        let rt = Rc::new(
            Rt::new()
                .with_green_gateway(&profile)
                .ps_running(&[&["egresslock-anchor-main", "egresslock-gateway-main"]]),
        );
        rt.install(&backend);
        let nft = Rc::new(green_nft(&profile, &BTreeMap::new()));
        nft.install(&backend);
        let held = try_lock_log_cap(&account);
        assert!(held.is_some(), "the test must win the log-cap mutex first");
        let (code, stdout, stderr) = run(&["verify", "main"], &env, &backend);
        assert_eq!(code, ExitCode::FailClosed);
        assert_eq!(stdout, "");
        assert_eq!(stderr, format!("{announce}{invalid}"));
        drop(held);
    }
    // (c) The mutex is contended and the env is valid: the rotation
    //     is skipped cleanly, rc unchanged.
    {
        let env = kit_env(&home);
        let backend = MockBackend::new();
        let profile = main_profile();
        let rt = Rc::new(
            Rt::new()
                .with_green_gateway(&profile)
                .ps_running(&[&["egresslock-anchor-main", "egresslock-gateway-main"]]),
        );
        rt.install(&backend);
        let nft = Rc::new(green_nft(&profile, &BTreeMap::new()));
        nft.install(&backend);
        let held = try_lock_log_cap(&account);
        assert!(held.is_some(), "the test must win the log-cap mutex first");
        let (code, stdout, stderr) = run(&["verify", "main"], &env, &backend);
        assert_eq!(code, ExitCode::Ok);
        assert_eq!(stderr, announce);
        assert_eq!(stdout, "profile 'main' policy and gateway verified\n");
        drop(held);
    }
    let _ = fs::remove_dir_all(&home);
}

// --- verify: EGL-826 proxy.allowlist validation ----------------------

/// EGL-826 D1/D3: all three verify entry points refuse a missing or
/// future-syntax on-disk `proxy.allowlist` fail closed (rc 1) with the
/// shared `Error:` attribution, before any Podman call — even while a
/// live anchor/gateway would otherwise verify green.
#[test]
fn verify_refuses_missing_or_invalid_proxy_allowlist_before_podman() {
    let cases: &[(&str, Option<&str>, &str)] = &[
        ("missing", None, "MISSING"),
        (
            "until",
            Some("api.example.com until=2027-01-15\n"),
            "unknown allowlist attribute 'until'",
        ),
        (
            "trust",
            Some("api.example.com trust=private\n"),
            "unknown allowlist attribute 'trust'",
        ),
    ];
    let verbs: &[(&str, &[&str])] = &[
        ("named", &["verify", "main"]),
        ("all", &["verify", "all"]),
        ("ensured", &["verify", "--ensured"]),
    ];
    for (case, body, needle) in cases {
        for (verb_name, verb_args) in verbs {
            let home = tempdir(&format!("vf-proxy-{case}-{verb_name}"));
            write_conf(&home, "main", MAIN_CONF);
            if let Some(body) = body {
                write_proxy_allowlist(&home, "main", body);
            }
            let env = kit_env(&home);
            let backend = MockBackend::new();
            let profile = main_profile();
            let rt = Rc::new(
                Rt::new()
                    .with_green_gateway(&profile)
                    .ps_running(&[&["egresslock-anchor-main", "egresslock-gateway-main"]]),
            );
            rt.install(&backend);
            let nft = Rc::new(green_nft(&profile, &BTreeMap::new()));
            nft.install(&backend);
            let (code, stdout, stderr) = run(verb_args, &env, &backend);
            let src = proxy_allowlist(&home, "main");
            let expected_error = match *body {
                None => format!(
                    "Error: allowlist file missing: {} (expected profiles/main/proxy.allowlist)\n",
                    src.display()
                ),
                Some(body) => format!(
                    "Error: {}:1: {needle}\n  offending line: {}\n",
                    src.display(),
                    body.trim_end()
                ),
            };
            let announce = match *verb_name {
                "named" => using_config(&home),
                "all" => format!(
                    "using configs in {} (1 profile: main)\n",
                    confdir(&home).join("profiles").display()
                ),
                _ => using_configs(&home, 1),
            };
            assert_eq!(
                code,
                ExitCode::FailClosed,
                "case {case} verb {verb_name}: stderr: {stderr}"
            );
            assert_eq!(stdout, "", "case {case} verb {verb_name}");
            assert_eq!(
                stderr,
                format!("{announce}{expected_error}"),
                "case {case} verb {verb_name}"
            );
            assert!(
                backend.calls().is_empty(),
                "case {case} verb {verb_name}: no Podman call may run on refusal: {:?}",
                backend.calls()
            );
            assert!(
                nft.ops().is_empty(),
                "case {case} verb {verb_name}: nft ops: {:?}",
                nft.ops()
            );
            let _ = fs::remove_dir_all(&home);
        }
    }
}

/// EGL-826 D3: advisory `review_by` metadata remains valid on
/// `proxy.allowlist` across all three verify entry points.
#[test]
fn verify_accepts_review_by_metadata_in_proxy_allowlist() {
    let verbs: &[(&str, &[&str])] = &[
        ("named", &["verify", "main"]),
        ("all", &["verify", "all"]),
        ("ensured", &["verify", "--ensured"]),
    ];
    for (verb_name, verb_args) in verbs {
        let home = tempdir(&format!("vf-proxy-reviewby-{verb_name}"));
        write_conf(&home, "main", MAIN_CONF);
        write_proxy_allowlist(&home, "main", "api.example.com review_by=2027-01-15\n");
        let env = kit_env(&home);
        let backend = MockBackend::new();
        let profile = main_profile();
        let rt = Rc::new(
            Rt::new()
                .with_green_gateway(&profile)
                .ps_running(&[&["egresslock-anchor-main", "egresslock-gateway-main"]]),
        );
        rt.install(&backend);
        let nft = Rc::new(green_nft(&profile, &BTreeMap::new()));
        nft.install(&backend);
        let (code, stdout, stderr) = run(verb_args, &env, &backend);
        let (expected_stdout, expected_stderr) = match *verb_name {
            "named" => (
                "profile 'main' policy and gateway verified\n".to_owned(),
                using_config(&home),
            ),
            "all" => (
                "profile 'main' policy and gateway verified\nverify all: 1 profile verified\n"
                    .to_owned(),
                format!(
                    "using configs in {} (1 profile: main)\n",
                    confdir(&home).join("profiles").display()
                ),
            ),
            _ => (
                "profile 'main' verified (ensured)\n".to_owned(),
                using_configs(&home, 1),
            ),
        };
        assert_eq!(code, ExitCode::Ok, "verb {verb_name}: stderr: {stderr}");
        assert_eq!(stdout, expected_stdout, "verb {verb_name}");
        assert_eq!(stderr, expected_stderr, "verb {verb_name}");
        let _ = fs::remove_dir_all(&home);
    }
}

// --- ensure (EGL-685 R1: the EGL-91 order document) -------------------

/// The resolved-pins map for one domain host.
fn pins_for(host: &str, ips: &[&str]) -> BTreeMap<DirectHost, Vec<StrictIpv4>> {
    let mut pins = BTreeMap::new();
    pins.insert(
        DirectHost::Domain(host.parse().unwrap()),
        ips.iter().map(|ip| ip.parse().unwrap()).collect(),
    );
    pins
}

/// The fresh-ensure nft seam: the profile chain is absent until the
/// `nft -f -` swap, then its `list chain` answers the compiled
/// canonical chain (the install readback and the policy-verify
/// compare both read it).
fn ensure_nft(profile: &ProfileConfig, pins: &BTreeMap<DirectHost, Vec<StrictIpv4>>) -> Rc<Nft> {
    let chain = compile_expected_profile_chain(profile, "podman9", pins).unwrap();
    Rc::new(Nft::table(&["p_v6deny"], &[]).swap_installs(chain))
}

/// The full fresh-ensure green-path fixture pair: the allowlist
/// file, the runtime seam (missing network → create, local images,
/// the anchor caps read, the deployed-candidate gateway whose conf
/// is the engine's own compiled bundle), and the swap-installing nft
/// seam. Returns the backend (for the call-order surface).
fn green_ensure(
    home: &Path,
    profile: &ProfileConfig,
    pins: &BTreeMap<DirectHost, Vec<StrictIpv4>>,
    allowlist: &[u8],
) -> MockBackend {
    let allowlist_path = proxy_allowlist(home, "main");
    fs::write(&allowlist_path, allowlist).unwrap();
    let src_display = allowlist_path.display().to_string();
    let backend = MockBackend::new();
    let rt = Rc::new(
        Rt::new()
            .net_inspect_missing(&["egresslock-main"])
            .images_ok()
            .with_applied_gateway(profile, &src_display, allowlist),
    );
    rt.install(&backend);
    let nft = ensure_nft(profile, pins);
    nft.install(&backend);
    backend
}

/// The valid `podman network inspect` JSON for the converged profile
/// network (the reuse proof: bridge driver, the one profile subnet,
/// its gateway, IPv6 off).
const NET_JSON: &str = concat!(
    "[{\"name\":\"egresslock-main\",\"driver\":\"bridge\",\"ipv6_enabled\":false,",
    "\"subnets\":[{\"subnet\":\"10.100.0.0/24\",\"gateway\":\"10.100.0.1\"}]}]"
);

#[test]
fn ensure_all_gates_the_multi_profile_run_behind_yes_or_a_tty() {
    let home = tempdir("es-all-gate");
    write_conf(&home, "main", MAIN_CONF);
    write_conf(&home, "second", SECOND_CONF);
    let env = kit_env(&home);
    let announce = format!(
        "using configs in {} (2 profiles: main, second)\n",
        confdir(&home).join("profiles").display()
    );
    let refusal = format!(
        "{announce}\
         Error: ensure all refused: nothing was changed; 2 profiles would be ensured and no \
         confirmation was given. Re-run as testuser: egresslock ensure all --yes\n"
    );
    // (a) A non-TTY stdin: refusal rc 1, nothing ensured.
    {
        let backend = MockBackend::new();
        let (code, stdout, stderr) = run(&["ensure", "all"], &env, &backend);
        assert_eq!(code, ExitCode::FailClosed);
        assert_eq!(stdout, "");
        assert_eq!(stderr, refusal);
        assert!(backend.calls().is_empty());
    }
    // (b) A TTY answered "n": the un-newlined prompt precedes the
    //     same refusal.
    {
        let backend = MockBackend::new();
        let (code, stdout, stderr) =
            run_stdin(&["ensure", "all"], &env, &backend, ScriptedStdin::tty("n"));
        assert_eq!(code, ExitCode::FailClosed);
        assert_eq!(stdout, "");
        assert_eq!(
            stderr,
            format!(
                "{announce}\
                 ensure all will ensure every profile listed above; continue? [y/N] \
                 Error: ensure all refused: nothing was changed; 2 profiles would be \
                 ensured and no confirmation was given. Re-run as testuser: egresslock \
                 ensure all --yes\n"
            )
        );
        assert!(backend.calls().is_empty());
    }
    // (c) A TTY answered "y": the gate passes and the first profile's
    //     own failure ends the run (never the refusal). The network
    //     create and anchor start announce; the gateway image check
    //     (no local kit image, RequireLocal) fails the run.
    {
        let backend = MockBackend::new();
        let rt = Rc::new(Rt::new().net_inspect_missing(&["egresslock-main"]));
        rt.install(&backend);
        let nft = ensure_nft(&main_profile(), &BTreeMap::new());
        nft.install(&backend);
        let (code, stdout, stderr) =
            run_stdin(&["ensure", "all"], &env, &backend, ScriptedStdin::tty("y"));
        assert_eq!(code, ExitCode::FailClosed);
        assert_eq!(
            stdout,
            "created network egresslock-main (10.100.0.0/24)\n\
             started anchor egresslock-anchor-main\n"
        );
        assert!(stderr.starts_with(&announce));
        assert!(
            stderr.contains("ensure all will ensure every profile listed above; continue? [y/N] ")
        );
        assert!(!stderr.contains("refused"));
    }
    // (d) `--yes` answers the gate without a TTY: no prompt, no
    //     refusal — the first profile's own failure ends the run.
    {
        let backend = MockBackend::new();
        let nft = Rc::new(Nft::absent());
        nft.install(&backend);
        let (code, stdout, stderr) = run(&["ensure", "all", "--yes"], &env, &backend);
        assert_eq!(code, ExitCode::FailClosed);
        assert_eq!(stdout, "");
        assert!(stderr.starts_with(&announce));
        assert!(!stderr.contains("continue?"));
        assert!(!stderr.contains("refused"));
    }
    let _ = fs::remove_dir_all(&home);
}

/// EGL-698-D2: ARC-26-D3 wins over a missing `nft` in `ensure` —
/// the rootless-netns probe and its `Do NOT reinstall the kit`
/// diagnosis run first, so a host missing both binaries gets the
/// netns report, never the nft one.
#[test]
fn ensure_missing_nft_still_reports_the_rootless_netns_diagnosis_first() {
    let home = tempdir("es-nft-missing-netns");
    write_conf(&home, "main", MAIN_CONF);
    let missing = home.join("bin/nft-missing");
    let env = kit_env(&home).set("NFT_BIN", missing.to_str().unwrap());
    let backend = MockBackend::new();
    let nft = Rc::new(Nft::table(&["p_v6deny"], &[]).netns_probe_fails());
    nft.install(&backend);
    let (code, stdout, stderr) = run(&["ensure", "main"], &env, &backend);
    assert_eq!(code, ExitCode::FailClosed);
    assert_eq!(stdout, "");
    assert!(stderr.starts_with(&using_config(&home)), "stderr: {stderr}");
    assert!(
        stderr.contains("Error: podman rootless-netns is broken for this user (probe:"),
        "stderr: {stderr}"
    );
    assert!(
        stderr.contains("Do NOT reinstall the kit — nothing is installed wrong."),
        "stderr: {stderr}"
    );
    assert!(!stderr.contains("NFT_BIN"), "stderr: {stderr}");
    // The probe ran; the nft resolution never produced a line.
    assert_eq!(nft.ops(), [""], "ops: {:?}", nft.ops());
    let _ = fs::remove_dir_all(&home);
}

/// EGL-705 D4: the EGL-702 network-drift hint keeps the caller-owned
/// account prefix on the full ensure path (the frozen `:1736-1763`
/// rendering).
#[test]
fn ensure_network_drift_hint_carries_the_account_scope() {
    let home = tempdir("es-net-scope");
    write_conf(&home, "main", MAIN_CONF);
    let env = kit_env(&home);
    let backend = MockBackend::new();
    // A macvlan network with the expected subnet: the driver is the
    // only drift (the R-003-7 finding-4 shape).
    let rt = Rc::new(Rt::new().net_json(
        "[{\"name\":\"egresslock-main\",\"driver\":\"macvlan\",\"ipv6_enabled\":false,\
         \"subnets\":[{\"subnet\":\"10.100.0.0/24\",\"gateway\":\"10.100.0.1\"}]}]",
    ));
    rt.install(&backend);
    let nft = Rc::new(Nft::table(&["p_v6deny"], &[]));
    nft.install(&backend);
    let (code, stdout, stderr) = run(&["ensure", "main"], &env, &backend);
    assert_eq!(code, ExitCode::FailClosed);
    assert_eq!(stdout, "");
    assert_eq!(
        stderr,
        format!(
            "{}\
             Error: network 'egresslock-main' exists but is not a bridge network; restricted \
             profiles require driver bridge. Remove and recreate it:\n  as testuser: podman \
             network rm 'egresslock-main' && egresslock ensure 'main'\n",
            using_config(&home)
        )
    );
    // The refusal precedes the anchor: nothing was started/owned.
    assert!(!backend
        .calls()
        .iter()
        .any(|c| c.starts_with("run_detached")));
    let _ = fs::remove_dir_all(&home);
}

/// EGL-705 F2/D3/D4: a started anchor that fails its live caps
/// assertion still announced `started anchor <name>` on stdout (the
/// frozen `:2355` order), never only the hardening error.
#[test]
fn ensure_announces_a_started_anchor_that_fails_the_caps_assertion() {
    let home = tempdir("es-caps-announce");
    write_conf(&home, "main", MAIN_CONF);
    let env = kit_env(&home);
    let backend = MockBackend::new();
    let rt = Rc::new(
        Rt::new()
            .net_inspect_missing(&["egresslock-main"])
            .images_ok()
            .caps_bad(),
    );
    rt.install(&backend);
    let nft = Rc::new(Nft::absent());
    nft.install(&backend);
    let (code, stdout, stderr) = run(&["ensure", "main"], &env, &backend);
    assert_eq!(code, ExitCode::FailClosed);
    // The announcement precedes the failure and survives on stdout.
    assert_eq!(
        stdout,
        "created network egresslock-main (10.100.0.0/24)\n\
         started anchor egresslock-anchor-main\n"
    );
    assert_eq!(
        stderr,
        format!(
            "{}\
             Error: anchor container 'egresslock-anchor-main' CapEff is '0000000000000001' \
             (expected all-zero) — the launch-time --cap-drop=all did not take effect \
             (CVE-2026-94603 flag-discard class); replace the container/image; removed \
             container 'egresslock-anchor-main' (rm -f)\n\
             removed container 'egresslock-anchor-main' (rm -f)\n",
            using_config(&home)
        )
    );
    let _ = fs::remove_dir_all(&home);
}

/// EGL-705 S1/D4: the step-3 chain-probe refusal carries the scoped
/// `then re-run` hint, and the earlier start announcement survives.
#[test]
fn ensure_names_a_chain_probe_refusal_with_the_scoped_hint() {
    let home = tempdir("es-chain-probe");
    write_conf(&home, "main", MAIN_CONF);
    let env = kit_env(&home);
    let backend = MockBackend::new();
    let rt = Rc::new(
        Rt::new()
            .net_inspect_missing(&["egresslock-main"])
            .images_ok(),
    );
    rt.install(&backend);
    // The chain probe fails without the kernel's "No such file or
    // directory" string: the step-3 refusal (EGL-695-D1).
    let nft = Rc::new(Nft::table(&["p_v6deny"], &[]).hard_probe());
    nft.install(&backend);
    let (code, stdout, stderr) = run(&["ensure", "main"], &env, &backend);
    assert_eq!(code, ExitCode::FailClosed);
    assert_eq!(
        stdout,
        "created network egresslock-main (10.100.0.0/24)\n\
         started anchor egresslock-anchor-main\n"
    );
    assert_eq!(
        stderr,
        format!(
            "{}\
             Error: cannot probe the nft chain 'p_main' for profile 'main' in the rootless \
             netns (rc=1): mock hard probe refusal; the firewall was not changed — check \
             pasta/podman health, then re-run as testuser: egresslock ensure main\n\
             removed container 'egresslock-anchor-main' (rm -f)\n",
            using_config(&home)
        )
    );
    let _ = fs::remove_dir_all(&home);
}

/// EGL-705 F3 / EGL-751 P2: the step-7 install-time chain-probe
/// refusal also carries the scoped `then re-run` hint. The step-3
/// profile-chain probe is green; the install's shared `p_v6deny`
/// probe refuses without the kernel's "No such file or directory"
/// string (the transient-fault shape).
#[test]
fn ensure_names_an_install_probe_refusal_with_the_scoped_hint() {
    let home = tempdir("es-install-probe");
    write_conf(&home, "main", MAIN_CONF);
    let env = kit_env(&home);
    let backend = MockBackend::new();
    let rt = Rc::new(
        Rt::new()
            .net_inspect_missing(&["egresslock-main"])
            .images_ok(),
    );
    rt.install(&backend);
    let nft = Rc::new(Nft::table(&["p_v6deny"], &[]).fail("list chain inet egresslock p_v6deny"));
    nft.install(&backend);
    let (code, stdout, stderr) = run(&["ensure", "main"], &env, &backend);
    assert_eq!(code, ExitCode::FailClosed);
    assert_eq!(
        stdout,
        "created network egresslock-main (10.100.0.0/24)\n\
         started anchor egresslock-anchor-main\n"
    );
    assert_eq!(
        stderr,
        format!(
            "{}\
             Error: cannot probe the nft chain 'p_v6deny' for profile 'main' in the rootless \
             netns (rc=1): mock nft refusal; the firewall was not changed — check \
             pasta/podman health, then re-run as testuser: egresslock ensure main\n\
             removed container 'egresslock-anchor-main' (rm -f)\n",
            using_config(&home)
        )
    );
    let _ = fs::remove_dir_all(&home);
}

/// EGL-696 F5 / EGL-751 D3/R1: `resolve_hint_state` maps an empty
/// rc-0 `nft list chain` read to `Unknown` (the unproved branch),
/// never the zero-pin `NeverInstalled` claim. The install resolves
/// the host before its own chain probes, so the resolve-failure hint
/// is the surface that reads the chain here.
#[test]
fn ensure_resolve_hints_treat_an_empty_chain_read_as_unproved() {
    let home = tempdir("es-resolve-empty");
    write_domain_conf(&home, "api.example.test");
    fs::write(proxy_allowlist(&home, "main"), b"api.example.test\n").unwrap();
    let env = kit_env(&home).set("EGRESSLOCK_MOCK_DNS", "other.example.test=192.0.2.1");
    let backend = MockBackend::new();
    let rt = Rc::new(
        Rt::new()
            .net_inspect_missing(&["egresslock-main"])
            .images_ok(),
    );
    rt.install(&backend);
    // Step 3 sees a present-but-empty profile chain; the install then
    // fails to resolve the host before its own chain probes, so the
    // resolve hint reads that same empty rc-0 answer.
    let nft = Rc::new(Nft::table(&["p_v6deny"], &[]).chain("p_main", String::new()));
    nft.install(&backend);
    let (code, stdout, stderr) = run(&["ensure", "main"], &env, &backend);
    assert_eq!(code, ExitCode::FailClosed);
    assert_eq!(
        stdout,
        "created network egresslock-main (10.100.0.0/24)\n\
         started anchor egresslock-anchor-main\n"
    );
    assert_eq!(
        stderr,
        format!(
            "{}\
             Error: cannot resolve api.example.test\n\
             hint: the name did not resolve. Whether a firewall grant for this host:port is \
             live is not proved.\n\
             hint: inspect: egresslock verify main\n\
             hint: do not delete the direct.allowlist line and re-ensure — that can drop a live \
             grant without ending its flows. Do not run disallow --direct unless verify \
             shows a matching pin record.\n\
             removed container 'egresslock-anchor-main' (rm -f)\n",
            using_config(&home)
        )
    );
    let _ = fs::remove_dir_all(&home);
}

#[test]
fn ensure_starts_anchor_then_policy_then_gateway_and_unwinds_on_a_later_failure() {
    let home = tempdir("es-order");
    write_conf(&home, "main", MAIN_CONF);
    // No allowlist file: the run reaches the gateway start, then
    // fails at the allowlist read — the unwind must remove both
    // containers this run started.
    let env = kit_env(&home);
    let backend = MockBackend::new();
    let rt = Rc::new(
        Rt::new()
            .net_inspect_missing(&["egresslock-main"])
            .images_ok(),
    );
    rt.install(&backend);
    let nft = ensure_nft(&main_profile(), &BTreeMap::new());
    nft.install(&backend);
    let (code, stdout, stderr) = run(&["ensure", "main"], &env, &backend);
    assert_eq!(code, ExitCode::FailClosed);
    assert_eq!(
        stdout,
        "created network egresslock-main (10.100.0.0/24)\n\
         started anchor egresslock-anchor-main\n"
    );
    assert_eq!(
        stderr,
        format!(
            "{}\
             Error: allowlist file missing: {} (expected profiles/main/proxy.allowlist)\n\
             removed container 'egresslock-anchor-main' (rm -f)\n\
             removed container 'egresslock-gateway-main' (rm -f)\n",
            using_config(&home),
            proxy_allowlist(&home, "main").display()
        )
    );
    // EGL-91 G-06: the anchor holder starts BEFORE the combined nft
    // install, the gateway only after the ruleset is swapped in.
    let calls = backend.calls();
    let pos = |needle: &str| {
        calls
            .iter()
            .position(|c| c.contains(needle))
            .unwrap_or_else(|| panic!("missing call: {needle}"))
    };
    let anchor = pos("run_detached egresslock-anchor-main");
    let swap = pos("-f - timeout=");
    let gateway = pos("run_detached egresslock-gateway-main");
    assert!(anchor < swap, "anchor before the nft swap");
    assert!(swap < gateway, "gateway after the nft swap");
    let _ = fs::remove_dir_all(&home);
}

#[test]
fn ensure_converged_reuses_every_object_and_owns_nothing() {
    let home = tempdir("es-converged");
    write_conf(&home, "main", MAIN_CONF);
    // Everything converged: the network inspect answers the valid
    // JSON, both containers are running with green hardening, the
    // health batch and the MAC pin match — and the allowlist is
    // missing, so the run fails holding nothing it must unwind.
    let env = kit_env(&home);
    let backend = MockBackend::new();
    let rt = Rc::new(
        Rt::new()
            .net_json(NET_JSON)
            .ps_running(&[&["egresslock-anchor-main", "egresslock-gateway-main"]])
            .with_green_gateway(&main_profile()),
    );
    rt.install(&backend);
    let nft = Rc::new(green_nft(&main_profile(), &BTreeMap::new()));
    nft.install(&backend);
    let (code, stdout, stderr) = run(&["ensure", "main"], &env, &backend);
    assert_eq!(code, ExitCode::FailClosed);
    assert_eq!(stdout, "");
    assert_eq!(
        stderr,
        format!(
            "{}\
             Error: allowlist file missing: {} (expected profiles/main/proxy.allowlist)\n",
            using_config(&home),
            proxy_allowlist(&home, "main").display()
        )
    );
    // Converged reuse owns nothing: no create, no start, no removal.
    let calls = backend.calls();
    assert!(!calls.iter().any(|c| c.contains("network_create")));
    assert!(!calls.iter().any(|c| c.starts_with("run_detached")));
    let _ = fs::remove_dir_all(&home);
}

#[test]
fn ensure_refuses_a_corrupt_pending_record_before_any_mutation() {
    let home = tempdir("es-corrupt");
    write_conf(&home, "main", MAIN_CONF);
    // The EGL-480-D2 refusal: a corrupt `.revoke-pending` record
    // stops the run at step 5 — after the converged network and
    // anchor (nothing owned), before the policy swap.
    seed_state_file(
        &home,
        &pending_path(&home, "main"),
        "not-a-wire-line\n".as_bytes(),
    );
    let env = kit_env(&home);
    let backend = MockBackend::new();
    let rt = Rc::new(
        Rt::new()
            .net_json(NET_JSON)
            .ps_running(&[&["egresslock-anchor-main", "egresslock-gateway-main"]])
            .with_green_gateway(&main_profile()),
    );
    rt.install(&backend);
    let nft = Rc::new(green_nft(&main_profile(), &BTreeMap::new()));
    nft.install(&backend);
    let (code, stdout, stderr) = run(&["ensure", "main"], &env, &backend);
    assert_eq!(code, ExitCode::FailClosed);
    assert_eq!(stdout, "");
    assert_eq!(
        stderr,
        format!(
            "{}\
             Error: the pending-revocation record ({}) for profile 'main' is unreadable or \
             corrupt — refusing to continue (fail closed): a direct revocation may be \
             unfinished; inspect the record, finish or rule out the listed revocations:\n\
             run as testuser: egresslock drop-unauthorized main PORT\n\
             then fix or remove the record and retry:\n\
             run as testuser: egresslock ensure main\n",
            using_config(&home),
            pending_path(&home, "main").display()
        )
    );
    // The refusal precedes the atomic apply: no swap ran.
    assert!(!backend.calls().iter().any(|c| c.contains("-f - timeout=")));
    let _ = fs::remove_dir_all(&home);
}

#[test]
fn ensure_discloses_the_uncommitted_pin_state_when_the_readback_fails() {
    let home = tempdir("es-disclose");
    write_domain_conf(&home, "example.com");
    // The post-swap readback answers an empty listing: the install
    // fails AFTER the ruleset swap (SwappedPinsUncommitted), the
    // unwind removes this run's anchor, and the EGL-391 disclosure
    // states the unproven window (EGL-737 D1: the readback is the only
    // evidence, and it failed).
    let env = kit_env(&home).set("EGRESSLOCK_MOCK_DNS", "example.com=192.0.2.10");
    let backend = MockBackend::new();
    let rt = Rc::new(
        Rt::new()
            .net_inspect_missing(&["egresslock-main"])
            .images_ok(),
    );
    rt.install(&backend);
    // The swap text is deliberately empty: the post-swap `list chain`
    // readback answers nothing, so the install fails AFTER the
    // ruleset swap (the readback window the disclosure names).
    let nft = Rc::new(Nft::table(&["p_v6deny"], &[]).swap_installs(String::new()));
    nft.install(&backend);
    let (code, stdout, stderr) = run(&["ensure", "main"], &env, &backend);
    assert_eq!(code, ExitCode::FailClosed);
    assert_eq!(
        stdout,
        "created network egresslock-main (10.100.0.0/24)\n\
         started anchor egresslock-anchor-main\n"
    );
    assert_eq!(
        stderr,
        format!(
            "{}\
             Error: cannot record the installed pins for profile 'main' (the just-installed \
             firewall rules could not be read back — fail closed)\n\
             removed container 'egresslock-anchor-main' (rm -f)\n\
             ensure: this run could not confirm it applied new firewall rules for profile \
             'main' and did not update the pin record (the stored list of allowed addresses) \
             — state: firewall rules are present (holder container running); the pin record \
             may not match — note: a later \"egresslock verify main\" names a pin-record \
             mismatch if the stored list differs, and can pass if the stored pins already \
             match or the profile has no allow-hosts — next action: fix the underlying \
             failure, then inspect and re-run as testuser: egresslock ensure main\n",
            using_config(&home)
        )
    );
    let _ = fs::remove_dir_all(&home);
}

#[test]
fn ensure_replace_gateway_notices_before_the_removal_and_fails_closed_on_health_timeout() {
    let home = tempdir("es-replace");
    write_conf(&home, "main", MAIN_CONF);
    // EGL-681 F1: the replace notice reaches stderr BEFORE the
    // removal; the health wait then fails and the unwind removes the
    // gateway this run replaced in.
    let env = kit_env(&home);
    let backend = MockBackend::new();
    let rt = Rc::new(
        Rt::new()
            .net_json(NET_JSON)
            .ps_running(&[&["egresslock-anchor-main", "egresslock-gateway-main"]])
            .with_green_gateway(&main_profile())
            .images_ok()
            .gw_unhealthy(),
    );
    rt.install(&backend);
    let nft = ensure_nft(&main_profile(), &BTreeMap::new());
    nft.install(&backend);
    let (code, stdout, stderr) = run(&["ensure", "main", "--replace-gateway"], &env, &backend);
    assert_eq!(code, ExitCode::FailClosed);
    assert_eq!(stdout, "");
    assert_eq!(
        stderr,
        format!(
            "{}\
             gateway 'egresslock-gateway-main' --replace-gateway — replacing the running \
             container (profile sessions will drop)\n\
             Error: gateway container 'egresslock-gateway-main' did not become healthy \
             (proxy not answering on 3128)\n\
             removed container 'egresslock-gateway-main' (rm -f)\n",
            using_config(&home)
        )
    );
    let _ = fs::remove_dir_all(&home);
}

#[test]
fn ensure_green_applies_the_allowlist_and_reports_ready() {
    let home = tempdir("es-green");
    write_conf(&home, "main", MAIN_CONF);
    let env = kit_env(&home);
    let backend = green_ensure(&home, &main_profile(), &BTreeMap::new(), b"example.org\n");
    let (code, stdout, stderr) = run(&["ensure", "main"], &env, &backend);
    assert_eq!(code, ExitCode::Ok);
    assert_eq!(
        stdout,
        "created network egresslock-main (10.100.0.0/24)\n\
         started anchor egresslock-anchor-main\n\
         gateway 'egresslock-gateway-main' ready (allowlist applied, health verified)\n\
         profile 'main' ready (network egresslock-main, policy verified)\n"
    );
    assert_eq!(
        stderr,
        format!(
            "{}\
             note: egresslock protects the policy, not the workload's launch settings — \
             before starting a workload, review the operator obligations checklist\n",
            using_config(&home)
        )
    );
    // EGL-91 G-06 holds on the green path too.
    let calls = backend.calls();
    let pos = |needle: &str| {
        calls
            .iter()
            .position(|c| c.contains(needle))
            .unwrap_or_else(|| panic!("missing call: {needle}"))
    };
    assert!(pos("run_detached egresslock-anchor-main") < pos("-f - timeout="));
    assert!(pos("-f - timeout=") < pos("run_detached egresslock-gateway-main"));
    let _ = fs::remove_dir_all(&home);
}

/// The EGL-774-D4 mid-body fixture: the committed pin record holds the
/// old address while this run resolves the new one, so a `refreshed:`
/// progress line lands on stdout after the two container lines.
fn refreshed_pin_ensure(home: &Path) -> (MapEnv, MockBackend) {
    write_domain_conf(home, "example.com");
    let profile = domain_profile();
    let mut resolved: BTreeMap<DirectHost, Vec<StrictIpv4>> = BTreeMap::new();
    resolved.insert(
        profile.direct_rules[0].host.clone(),
        vec!["192.0.2.10".parse().unwrap()],
    );
    let record_bytes = PinRecord::from_resolved(&profile.direct_rules, &resolved).unwrap();
    seed_state_file(home, &pin_path(home, "main"), &record_bytes);
    let env = kit_env(home).set("EGRESSLOCK_MOCK_DNS", "example.com=192.0.2.99");
    let allowlist: &[u8] = b"example.org\n";
    let allowlist_path = proxy_allowlist(home, "main");
    fs::write(&allowlist_path, allowlist).unwrap();
    let src_display = allowlist_path.display().to_string();
    let backend = MockBackend::new();
    let rt = Rc::new(
        Rt::new()
            .net_inspect_missing(&["egresslock-main"])
            .images_ok()
            .with_applied_gateway(&profile, &src_display, allowlist),
    );
    rt.install(&backend);
    let old_chain = compile_expected_profile_chain(
        &profile,
        "podman9",
        &pins_for("example.com", &["192.0.2.10"]),
    )
    .unwrap();
    let new_chain = compile_expected_profile_chain(
        &profile,
        "podman9",
        &pins_for("example.com", &["192.0.2.99"]),
    )
    .unwrap();
    let nft = Rc::new(
        Nft::table(&["p_v6deny", "p_main"], &[])
            .chain("p_main", old_chain)
            .swap_installs(new_chain),
    );
    nft.install(&backend);
    (env, backend)
}

/// EGL-774-D4: assert the unwind removed nothing after convergence.
/// The green path's own pre-start clears (`rm_force_retry` before a
/// container starts) are legitimate; an unwind removal only appears
/// AFTER the gateway started.
fn assert_no_unwind_removal(calls: &[String]) {
    let last_gw_start = calls
        .iter()
        .rposition(|call| call.starts_with("run_detached egresslock-gateway-main"))
        .expect("the gateway started");
    let removals: Vec<&String> = calls[last_gw_start..]
        .iter()
        .filter(|call| call.starts_with("rm_force"))
        .collect();
    assert!(
        removals.is_empty(),
        "a broken output stream must never unwind the verified containers: {removals:?}"
    );
}

/// EGL-774-D4 R1: a `BrokenPipe` on the closing ready write must
/// return `Err(BrokenPipe)` (rc 1 at the engine boundary) with ZERO
/// container rollback — the anchor and gateway are converged and
/// verified, and tearing them down because stdout closed is the
/// fail-closed defect this ticket fixes.
#[test]
fn ensure_ready_line_broken_pipe_never_unwinds_live_enforcement() {
    let home = tempdir("es-epipe-ready");
    write_conf(&home, "main", MAIN_CONF);
    let env = kit_env(&home);
    let backend = green_ensure(&home, &main_profile(), &BTreeMap::new(), b"example.org\n");
    let mut stdout = BrokenPipeSink::new(PipeCut::OnPrefix("gateway '"));
    let mut stderr: Vec<u8> = Vec::new();
    let result = run_with_sinks(
        &["ensure", "main"],
        &env,
        &backend,
        &mut stderr,
        &mut stdout,
    );
    let err = result.expect_err("a lost closing ready line must be Err(io::Error)");
    assert_eq!(err.kind(), std::io::ErrorKind::BrokenPipe);
    assert_eq!(
        stdout.text(),
        "created network egresslock-main (10.100.0.0/24)\n\
         started anchor egresslock-anchor-main\n"
    );
    assert_no_unwind_removal(&backend.calls());
    let _ = fs::remove_dir_all(&home);
}

/// EGL-774-D4 R1: stdout closing after line 1 (`| head -n 1`) leaves a
/// mid-body progress write (`refreshed: ...`) and the closing ready
/// write failing; the run still finishes converging and verifying,
/// returns `Err(BrokenPipe)`, and removes nothing.
#[test]
fn ensure_mid_body_broken_pipe_still_converges_without_unwind() {
    let home = tempdir("es-epipe-midbody");
    let (env, backend) = refreshed_pin_ensure(&home);
    let mut stdout = BrokenPipeSink::new(PipeCut::AfterNewlines(1));
    let mut stderr: Vec<u8> = Vec::new();
    let result = run_with_sinks(
        &["ensure", "main"],
        &env,
        &backend,
        &mut stderr,
        &mut stdout,
    );
    let err = result.expect_err("lost stdout after line 1 must be Err(io::Error)");
    assert_eq!(err.kind(), std::io::ErrorKind::BrokenPipe);
    assert_eq!(
        stdout.text(),
        "created network egresslock-main (10.100.0.0/24)\n"
    );
    let calls = backend.calls();
    assert_no_unwind_removal(&calls);
    // The run kept going past the failed mid-body write: the policy
    // install and gateway convergence both executed.
    assert!(
        calls.iter().any(|c| c.contains("-f - timeout=")),
        "the policy install must still run: {calls:?}"
    );
    assert!(
        calls
            .iter()
            .any(|c| c.starts_with("run_detached egresslock-gateway-main")),
        "the gateway must still start: {calls:?}"
    );
    let _ = fs::remove_dir_all(&home);
}

/// EGL-774-D4 R1: a mid-body write error that does NOT break the
/// closing ready write is still reported (rc 1) after convergence —
/// the deferred-error path — with zero rollback and both ready lines
/// emitted.
#[test]
fn ensure_deferred_output_error_reports_after_convergence() {
    let home = tempdir("es-epipe-deferred");
    let (env, backend) = refreshed_pin_ensure(&home);
    let mut stdout = BrokenPipeSink::new(PipeCut::OnPrefix("refreshed: host"));
    let mut stderr: Vec<u8> = Vec::new();
    let result = run_with_sinks(
        &["ensure", "main"],
        &env,
        &backend,
        &mut stderr,
        &mut stdout,
    );
    let err = result.expect_err("a lost progress line must still report after convergence");
    assert_eq!(err.kind(), std::io::ErrorKind::BrokenPipe);
    assert_eq!(
        stdout.text(),
        "created network egresslock-main (10.100.0.0/24)\n\
         started anchor egresslock-anchor-main\n\
         gateway 'egresslock-gateway-main' ready (allowlist applied, health verified)\n\
         profile 'main' ready (network egresslock-main, policy verified)\n"
    );
    let calls = backend.calls();
    assert_no_unwind_removal(&calls);
    let _ = fs::remove_dir_all(&home);
}

/// EGL-774-R5/F8: the closing ready pair must reach production
/// line-buffered stdout as ONE underlying write. The old
/// multi-argument `write!` flushed each `\n`-terminated line
/// separately, so an early-closing reader (`| grep -qF "gateway ...
/// ready"`) could EPIPE the profile line after matching and turn a
/// converged run into rc 1; a single `write_all` of the preformatted
/// pair keeps the run green.
#[test]
fn ensure_ready_pair_lands_as_one_write_under_line_buffering() {
    let home = tempdir("es-ready-pair-lines");
    write_conf(&home, "main", MAIN_CONF);
    let env = kit_env(&home);
    let backend = green_ensure(&home, &main_profile(), &BTreeMap::new(), b"example.org\n");
    let mut stdout = std::io::LineWriter::new(BrokenPipeSink::new(PipeCut::OnPrefix("profile '")));
    let mut stderr: Vec<u8> = Vec::new();
    let code = run_with_sinks(
        &["ensure", "main"],
        &env,
        &backend,
        &mut stderr,
        &mut stdout,
    )
    .expect("a ready pair the reader never cuts stays Ok");
    assert_eq!(code, ExitCode::Ok);
    let sink = stdout
        .into_inner()
        .expect("the line writer has no buffered bytes");
    assert_eq!(
        sink.text(),
        "created network egresslock-main (10.100.0.0/24)\n\
         started anchor egresslock-anchor-main\n\
         gateway 'egresslock-gateway-main' ready (allowlist applied, health verified)\n\
         profile 'main' ready (network egresslock-main, policy verified)\n"
    );
    assert_no_unwind_removal(&backend.calls());
    let _ = fs::remove_dir_all(&home);
}

/// EGL-774-F5 (anchor notice): a `BrokenPipe` on the `started anchor`
/// line is recorded and reported after convergence (rc 1), never an
/// unwind; the neighbouring lines on both sides still land.
#[test]
fn ensure_anchor_notice_broken_pipe_still_converges_without_unwind() {
    let home = tempdir("es-anchor-notice-epipe");
    write_conf(&home, "main", MAIN_CONF);
    let env = kit_env(&home);
    let backend = green_ensure(&home, &main_profile(), &BTreeMap::new(), b"example.org\n");
    let mut stdout = BrokenPipeSink::new(PipeCut::OnPrefix("started anchor"));
    let mut stderr: Vec<u8> = Vec::new();
    let err = run_with_sinks(
        &["ensure", "main"],
        &env,
        &backend,
        &mut stderr,
        &mut stdout,
    )
    .expect_err("a lost anchor notice must still report rc 1");
    assert_eq!(err.kind(), std::io::ErrorKind::BrokenPipe);
    assert_eq!(
        stdout.text(),
        "created network egresslock-main (10.100.0.0/24)\n\
         gateway 'egresslock-gateway-main' ready (allowlist applied, health verified)\n\
         profile 'main' ready (network egresslock-main, policy verified)\n"
    );
    assert_no_unwind_removal(&backend.calls());
    let _ = fs::remove_dir_all(&home);
}

/// EGL-774-F5 (replace notice): a `BrokenPipe` on the stderr
/// `--replace-gateway` notice is recorded and reported after
/// convergence (rc 1), never an unwind; stdout keeps both ready lines.
#[test]
fn ensure_replace_notice_broken_pipe_still_converges_without_unwind() {
    let home = tempdir("es-replace-notice-epipe");
    write_conf(&home, "main", MAIN_CONF);
    let env = kit_env(&home);
    let backend = green_ensure(&home, &main_profile(), &BTreeMap::new(), b"example.org\n");
    let mut stdout: Vec<u8> = Vec::new();
    let mut stderr = BrokenPipeSink::new(PipeCut::OnPrefix(
        "gateway 'egresslock-gateway-main' --replace-gateway",
    ));
    let err = run_with_sinks(
        &["ensure", "main", "--replace-gateway"],
        &env,
        &backend,
        &mut stderr,
        &mut stdout,
    )
    .expect_err("a lost replace notice must still report rc 1");
    assert_eq!(err.kind(), std::io::ErrorKind::BrokenPipe);
    assert_eq!(
        String::from_utf8(stdout).unwrap(),
        "created network egresslock-main (10.100.0.0/24)\n\
         started anchor egresslock-anchor-main\n\
         gateway 'egresslock-gateway-main' ready (allowlist applied, health verified)\n\
         profile 'main' ready (network egresslock-main, policy verified)\n"
    );
    assert_eq!(stderr.text(), using_config(&home));
    assert_no_unwind_removal(&backend.calls());
    let _ = fs::remove_dir_all(&home);
}

/// EGL-774-F5 (cleanup line): a `BrokenPipe` on the post-verify
/// `cleanup:` stderr line is recorded and reported after convergence
/// (rc 1), never an unwind; the ready pair and the earlier announce
/// still land.
#[test]
fn ensure_cleanup_line_broken_pipe_still_converges_without_unwind() {
    let home = tempdir("es-cleanup-line-epipe");
    write_conf(&home, "main", MAIN_CONF);
    let env = kit_env(&home).set("EGRESSLOCK_GW_CLEANUP_GRACE", "not-a-number");
    let backend = green_ensure(&home, &main_profile(), &BTreeMap::new(), b"example.org\n");
    let mut stdout: Vec<u8> = Vec::new();
    let mut stderr = BrokenPipeSink::new(PipeCut::OnPrefix("cleanup: warning:"));
    let err = run_with_sinks(
        &["ensure", "main"],
        &env,
        &backend,
        &mut stderr,
        &mut stdout,
    )
    .expect_err("a lost cleanup line must still report rc 1");
    assert_eq!(err.kind(), std::io::ErrorKind::BrokenPipe);
    assert_eq!(
        String::from_utf8(stdout).unwrap(),
        "created network egresslock-main (10.100.0.0/24)\n\
         started anchor egresslock-anchor-main\n\
         gateway 'egresslock-gateway-main' ready (allowlist applied, health verified)\n\
         profile 'main' ready (network egresslock-main, policy verified)\n"
    );
    assert_eq!(stderr.text(), using_config(&home));
    assert_no_unwind_removal(&backend.calls());
    let _ = fs::remove_dir_all(&home);
}

/// EGL-774-D4 R2: a REAL ensure failure still runs the unwind even
/// when stderr is a broken pipe — the failure lines and unwind lines
/// are best-effort; container rollback must never be skipped. Without
/// the fix, the first failed failure-line write aborts before `rm -f`.
#[test]
fn ensure_verify_failure_with_broken_stderr_still_unwinds_owned_containers() {
    let home = tempdir("es-epipe-unwind");
    write_conf(&home, "main", MAIN_CONF);
    let env = kit_env(&home);
    let allowlist: &[u8] = b"example.org\n";
    let allowlist_path = proxy_allowlist(&home, "main");
    fs::write(&allowlist_path, allowlist).unwrap();
    let src_display = allowlist_path.display().to_string();
    let backend = MockBackend::new();
    let rt = Rc::new(
        Rt::new()
            .net_inspect_missing(&["egresslock-main"])
            .images_ok()
            .with_applied_gateway(&main_profile(), &src_display, allowlist),
    );
    rt.install(&backend);
    // The install and apply succeed; the policy verify cannot read the
    // ruleset — a real ensure failure after both containers are owned.
    let chain =
        compile_expected_profile_chain(&main_profile(), "podman9", &BTreeMap::new()).unwrap();
    let nft = Rc::new(
        Nft::table(&["p_v6deny"], &[])
            .swap_installs(chain)
            .fail_ruleset(),
    );
    nft.install(&backend);
    let mut stdout: Vec<u8> = Vec::new();
    // The "using config" announce lands; every later stderr write (the
    // failure lines and the unwind lines) hits the closed pipe.
    let mut stderr = BrokenPipeSink::new(PipeCut::AfterNewlines(1));
    let code = run_with_sinks(
        &["ensure", "main"],
        &env,
        &backend,
        &mut stderr,
        &mut stdout,
    )
    .expect("a real ensure failure stays ExitCode::FailClosed, not Err");
    assert_eq!(code, ExitCode::FailClosed);
    let calls = backend.calls();
    assert!(
        calls
            .iter()
            .any(|c| c == "rm_force_retry egresslock-anchor-main"),
        "the owned anchor must still be rolled back: {calls:?}"
    );
    assert!(
        calls
            .iter()
            .any(|c| c == "rm_force_retry egresslock-gateway-main"),
        "the owned gateway must still be rolled back: {calls:?}"
    );
    let _ = fs::remove_dir_all(&home);
}

#[test]
fn ensure_green_replace_gateway_notices_then_reaches_ready() {
    let home = tempdir("es-replace-green");
    write_conf(&home, "main", MAIN_CONF);
    let env = kit_env(&home);
    let allowlist: &[u8] = b"example.org\n";
    let allowlist_path = proxy_allowlist(&home, "main");
    fs::write(&allowlist_path, allowlist).unwrap();
    let src_display = allowlist_path.display().to_string();
    let events: Rc<RefCell<Vec<String>>> = Rc::new(RefCell::new(Vec::new()));
    let backend = MockBackend::new();
    let rt = Rc::new(
        Rt::new()
            .net_inspect_missing(&["egresslock-main"])
            .images_ok()
            .events(events.clone())
            .with_applied_gateway(&main_profile(), &src_display, allowlist),
    );
    rt.install(&backend);
    let nft = ensure_nft(&main_profile(), &BTreeMap::new());
    nft.install(&backend);
    let (code, stdout, stderr, events) = run_noticing(
        &["ensure", "main", "--replace-gateway"],
        &env,
        &backend,
        events,
    );
    assert_eq!(code, ExitCode::Ok);
    assert_eq!(
        stdout,
        "created network egresslock-main (10.100.0.0/24)\n\
         started anchor egresslock-anchor-main\n\
         gateway 'egresslock-gateway-main' ready (allowlist applied, health verified)\n\
         profile 'main' ready (network egresslock-main, policy verified)\n"
    );
    assert_eq!(
        stderr,
        format!(
            "{}\
             gateway 'egresslock-gateway-main' --replace-gateway — replacing the running \
             container (profile sessions will drop)\n\
             note: egresslock protects the policy, not the workload's launch settings — \
             before starting a workload, review the operator obligations checklist\n",
            using_config(&home)
        )
    );
    // EGL-681 F1 on the green path: the notice precedes the removal —
    // the one interleave the streams alone cannot show. (The anchor
    // pre-start clear precedes both; the gateway is cleared once in
    // the replace arm and once more in the ordinary start path.)
    assert_eq!(
        events,
        vec![
            "rm_force egresslock-anchor-main".to_owned(),
            "notice".to_owned(),
            "rm_force egresslock-gateway-main".to_owned(),
            "rm_force egresslock-gateway-main".to_owned(),
        ]
    );
    let _ = fs::remove_dir_all(&home);
}

#[test]
fn ensure_green_heals_and_confirms_a_pending_revocation() {
    let home = tempdir("es-heal");
    write_conf(&home, "main", MAIN_CONF);
    // EGL-480-D3: a recorded revocation whose rule is out of the
    // config is flushed on the LIVE basis mid-run and cleared only
    // after the canon confirmation (the record file is gone).
    let pending = pending_path(&home, "main");
    seed_state_file(&home, &pending, "203.0.113.7|443 192.0.2.10\n".as_bytes());
    let env = kit_env(&home);
    let backend = green_ensure(&home, &main_profile(), &BTreeMap::new(), b"example.org\n");
    let (code, stdout, stderr) = run(&["ensure", "main"], &env, &backend);
    assert_eq!(code, ExitCode::Ok);
    assert_eq!(
        stdout,
        "created network egresslock-main (10.100.0.0/24)\n\
         started anchor egresslock-anchor-main\n\
         gateway 'egresslock-gateway-main' ready (allowlist applied, health verified)\n\
         profile 'main' ready (network egresslock-main, policy verified)\n"
    );
    assert_eq!(
        stderr,
        format!(
            "{}\
             note: egresslock protects the policy, not the workload's launch settings — \
             before starting a workload, review the operator obligations checklist\n",
            using_config(&home)
        )
    );
    assert!(!pending.exists(), "the confirmed record must be cleared");
    let _ = fs::remove_dir_all(&home);
}

/// EGL-705 F3 / EGL-751 P2: the step-11b pending-revocation clear
/// refusal carries the scoped `retry later` hint. The record is
/// confirmed and flushed, but the final clear cannot unlink it from
/// a now-read-only confdir; it stays for the next ensure.
#[test]
fn ensure_names_a_pending_clear_refusal_with_the_scoped_hint() {
    let home = tempdir("es-pending-clear");
    write_conf(&home, "main", MAIN_CONF);
    let pending = pending_path(&home, "main");
    seed_state_file(&home, &pending, "203.0.113.7|443 192.0.2.10\n".as_bytes());
    let env = kit_env(&home);
    let backend = green_ensure(&home, &main_profile(), &BTreeMap::new(), b"example.org\n");
    // Root bypasses the permission check; the suite runs non-root, but
    // keep the leg honest under a root developer shell.
    if fs::metadata(&home).unwrap().uid() == 0 {
        let _ = fs::remove_dir_all(&home);
        return;
    }
    // The clear's `remove_file` must fail: the record is readable, but
    // the profile state directory no longer admits writes (the
    // atomic-apply and pin targets are all earlier steps, and this
    // profile writes no pins).
    fs::set_permissions(
        state_profile_dir(&home, "main"),
        fs::Permissions::from_mode(0o500),
    )
    .unwrap();
    let (code, stdout, stderr) = run(&["ensure", "main"], &env, &backend);
    fs::set_permissions(
        state_profile_dir(&home, "main"),
        fs::Permissions::from_mode(0o700),
    )
    .unwrap();
    assert_eq!(code, ExitCode::FailClosed);
    assert_eq!(
        stdout,
        "created network egresslock-main (10.100.0.0/24)\n\
         started anchor egresslock-anchor-main\n"
    );
    assert_eq!(
        stderr,
        format!(
            "{}\
             Error: cannot clear the finished revocation from the pending-revocation record \
             ({}) for profile 'main': the connections were proven ended, but the record \
             could not be updated — retry later as testuser: egresslock ensure main\n\
             removed container 'egresslock-anchor-main' (rm -f)\n\
             removed container 'egresslock-gateway-main' (rm -f)\n",
            using_config(&home),
            pending.display()
        )
    );
    assert_eq!(
        fs::read(&pending).unwrap(),
        b"203.0.113.7|443 192.0.2.10\n",
        "a failed clear leaves the record for the next ensure"
    );
    let _ = fs::remove_dir_all(&home);
}

#[test]
fn ensure_green_announces_a_refreshed_dns_pin() {
    let home = tempdir("es-refresh");
    write_domain_conf(&home, "example.com");
    let profile = domain_profile();
    // The committed pin record still holds the old address; this
    // run's resolve answers the new one — the refreshed: line lands
    // on stdout once the policy is re-installed with it.
    let mut resolved: BTreeMap<DirectHost, Vec<StrictIpv4>> = BTreeMap::new();
    resolved.insert(
        profile.direct_rules[0].host.clone(),
        vec!["192.0.2.10".parse().unwrap()],
    );
    let record_bytes = PinRecord::from_resolved(&profile.direct_rules, &resolved).unwrap();
    seed_state_file(&home, &pin_path(&home, "main"), &record_bytes);
    let env = kit_env(&home).set("EGRESSLOCK_MOCK_DNS", "example.com=192.0.2.99");
    let allowlist: &[u8] = b"example.org\n";
    let allowlist_path = proxy_allowlist(&home, "main");
    fs::write(&allowlist_path, allowlist).unwrap();
    let src_display = allowlist_path.display().to_string();
    let backend = MockBackend::new();
    let rt = Rc::new(
        Rt::new()
            .net_inspect_missing(&["egresslock-main"])
            .images_ok()
            .with_applied_gateway(&profile, &src_display, allowlist),
    );
    rt.install(&backend);
    // The converged ruleset still carries the OLD pins pre-swap (so
    // the snapshot at step 3 reads the committed record and the
    // install re-runs); the swap installs the NEW-pins chain.
    let old_chain = compile_expected_profile_chain(
        &profile,
        "podman9",
        &pins_for("example.com", &["192.0.2.10"]),
    )
    .unwrap();
    let new_chain = compile_expected_profile_chain(
        &profile,
        "podman9",
        &pins_for("example.com", &["192.0.2.99"]),
    )
    .unwrap();
    let nft = Rc::new(
        Nft::table(&["p_v6deny", "p_main"], &[])
            .chain("p_main", old_chain)
            .swap_installs(new_chain),
    );
    nft.install(&backend);
    let (code, stdout, stderr) = run(&["ensure", "main"], &env, &backend);
    assert_eq!(code, ExitCode::Ok);
    assert_eq!(
        stdout,
        "created network egresslock-main (10.100.0.0/24)\n\
         started anchor egresslock-anchor-main\n\
         refreshed: host example.com 192.0.2.10 to 192.0.2.99 (policy re-installed with the \
         new address)\n\
         gateway 'egresslock-gateway-main' ready (allowlist applied, health verified)\n\
         profile 'main' ready (network egresslock-main, policy verified)\n"
    );
    assert_eq!(
        stderr,
        format!(
            "{}\
             note: egresslock protects the policy, not the workload's launch settings — \
             before starting a workload, review the operator obligations checklist\n",
            using_config(&home)
        )
    );
    let _ = fs::remove_dir_all(&home);
}

#[test]
fn ensure_fails_rc1_when_an_unexpected_chain_cannot_be_removed_with_no_empty_block() {
    let home = tempdir("es-removal-fail");
    write_conf(&home, "main", MAIN_CONF);
    let env = kit_env(&home);
    let profile = main_profile();
    let allowlist: &[u8] = b"example.org\n";
    let allowlist_path = proxy_allowlist(&home, "main");
    fs::write(&allowlist_path, allowlist).unwrap();
    let src_display = allowlist_path.display().to_string();
    let backend = MockBackend::new();
    let rt = Rc::new(
        Rt::new()
            .net_inspect_missing(&["egresslock-main"])
            .images_ok()
            .with_applied_gateway(&profile, &src_display, allowlist),
    );
    rt.install(&backend);
    // A leftover sibling chain the confdir does not define; its
    // delete is refused, so the heal names it and the run fails.
    let chain = compile_expected_profile_chain(&profile, "podman9", &BTreeMap::new()).unwrap();
    let nft = Rc::new(
        Nft::table(&["p_v6deny", "p_stale"], &[])
            .swap_installs(chain)
            .fail("delete chain"),
    );
    nft.install(&backend);
    let (code, stdout, stderr) = run(&["ensure", "main"], &env, &backend);
    assert_eq!(code, ExitCode::FailClosed);
    assert!(!stdout.contains("profile 'main' ready"), "{stdout}");
    assert!(
        stderr.contains(
            "ensure: could not remove unexpected chain 'p_stale' from the egresslock firewall \
             table"
        ),
        "{stderr}"
    );
    // EGL-696-D3: the typed AlreadyReported path adds no empty block;
    // every stderr line is one printed line (the unwind's own lines
    // included).
    assert!(!stderr.contains("\n\n"), "no blank block: {stderr:?}");
    let _ = fs::remove_dir_all(&home);
}

// --- the detect-and-allow lanes (Chunk 1.6c, EGL-686) -----------------
/// One conf's IP-literal direct pin (the 1.6c lane fixture).
const PIN_CONF: &str = MAIN_CONF;

/// The `main` profile with one IP-literal direct pin (the 1.6c
/// lane fixture; kept in lockstep with [`PIN_CONF`]).
fn pinned_profile() -> ProfileConfig {
    ProfileConfig {
        direct_rules: vec![DirectRule {
            host: DirectHost::Ip("10.0.0.5".parse().unwrap()),
            port: Port::try_from(8443u16).unwrap(),
        }],
        ..main_profile()
    }
}

/// The resolved-pin map of the one IP-literal pin (itself).
fn ip_pins() -> BTreeMap<DirectHost, Vec<StrictIpv4>> {
    let mut pins = BTreeMap::new();
    pins.insert(
        DirectHost::Ip("10.0.0.5".parse().unwrap()),
        vec!["10.0.0.5".parse().unwrap()],
    );
    pins
}

/// The `main` profile with two IP-literal direct pins (the
/// post-swap install-failure fixture: deleting one rule must leave
/// a live rule, otherwise the zero-rule install skips the readback).
fn two_pin_profile() -> ProfileConfig {
    ProfileConfig {
        direct_rules: vec![
            DirectRule {
                host: DirectHost::Ip("10.0.0.5".parse().unwrap()),
                port: Port::try_from(8443u16).unwrap(),
            },
            DirectRule {
                host: DirectHost::Ip("10.0.0.6".parse().unwrap()),
                port: Port::try_from(8443u16).unwrap(),
            },
        ],
        ..main_profile()
    }
}

/// The resolved-pin map of the two IP-literal pins.
fn two_ip_pins() -> BTreeMap<DirectHost, Vec<StrictIpv4>> {
    let mut pins = ip_pins();
    pins.insert(
        DirectHost::Ip("10.0.0.6".parse().unwrap()),
        vec!["10.0.0.6".parse().unwrap()],
    );
    pins
}

/// chmod a path (the fixtures' explicit modes).
fn chmod_path(path: &Path, mode: u32) {
    let mut perms = fs::metadata(path).unwrap().permissions();
    perms.set_mode(mode);
    fs::set_permissions(path, perms).unwrap();
}

/// The 1.6c green-lane fixture: the allowlist file at `0600` (the
/// proxy lanes' rewrite contract) as the PRE-mutation `disk`
/// bytes, the runtime and nft seams for a full green re-ensure of
/// `profile` (whose chain answers come from `pins`), and the
/// deployed-candidate bundle compiled from the POST-mutation
/// `bundle` bytes — the apply reads the file fresh, so the mock
/// must answer with what the mutation leaves.
fn green_lane(
    home: &Path,
    profile: &ProfileConfig,
    pins: &BTreeMap<DirectHost, Vec<StrictIpv4>>,
    disk: &[u8],
    bundle: &[u8],
) -> MockBackend {
    green_lane_with_rt(home, profile, pins, disk, bundle, Rt::new())
}

/// The [`green_lane`] fixture with a pre-configured runtime seam —
/// the apply-failure knobs (`gateway_stage_fails`,
/// `publication_unprovable`) are set before the fixture wires it.
fn green_lane_with_rt(
    home: &Path,
    profile: &ProfileConfig,
    pins: &BTreeMap<DirectHost, Vec<StrictIpv4>>,
    disk: &[u8],
    bundle: &[u8],
    rt: Rt,
) -> MockBackend {
    let allowlist_path = proxy_allowlist(home, "main");
    fs::write(&allowlist_path, disk).unwrap();
    chmod_path(&allowlist_path, 0o600);
    let src_display = allowlist_path.display().to_string();
    let backend = MockBackend::new();
    let rt = Rc::new(
        rt.net_inspect_missing(&["egresslock-main"])
            .images_ok()
            .with_applied_gateway(profile, &src_display, bundle),
    );
    rt.install(&backend);
    let chain = compile_expected_profile_chain(profile, "podman9", pins).unwrap();
    let nft = Rc::new(Nft::table(&["p_v6deny"], &[]).swap_installs(chain));
    nft.install(&backend);
    backend
}

/// The nft seam for an ALREADY-pinned world (the disallow gate:
/// the chain pre-exists with the pin, then the re-ensure swaps in
/// the fresh no-pin chain).
fn pinned_nft(old: &ProfileConfig, new: &ProfileConfig) -> Rc<Nft> {
    let old_chain = compile_expected_profile_chain(old, "podman9", &ip_pins()).unwrap();
    let new_chain = compile_expected_profile_chain(new, "podman9", &BTreeMap::new()).unwrap();
    Rc::new(
        Nft::table(&["p_v6deny"], &[])
            .chain("p_main", old_chain)
            .swap_installs(new_chain),
    )
}

/// The EGL-376 drop-set listing fixture.
const DROP_SET_LISTING: &str = "set d_main {\n\ttype ipv4_addr\n\tsize 4096\n\tflags \
                                dynamic,timeout\n\telements = { 192.0.2.30 . 443 timeout 1d, \
                                10.0.0.9 . 0443, 198.51.100.7 . 8443 expires 30m }\n}\n";

#[test]
fn allow_stages_the_bug002_heal_and_re_ensures_warm() {
    let home = tempdir("al-heal");
    write_conf(&home, "main", MAIN_CONF);
    let env = kit_env(&home);
    // 0600 source, one entry, NO trailing newline (BUG-002): the
    // append must heal exactly one newline in the same transaction.
    // The bundle fixture carries the POST-append bytes.
    let backend = green_lane(
        &home,
        &main_profile(),
        &BTreeMap::new(),
        b"service.example:443",
        b"service.example:443\napi.example:8443\n",
    );
    let (code, stdout, stderr) = run(&["allow", "main", "api.example:8443"], &env, &backend);
    let src = proxy_allowlist(&home, "main");
    assert_eq!(code, ExitCode::Ok, "rc: {stderr}");
    assert_eq!(
        stdout,
        format!(
            "path: proxy — gateway allowlist {src}\n\
             added: api.example:8443 to {src}\n\
             created network egresslock-main (10.100.0.0/24)\n\
             started anchor egresslock-anchor-main\n\
             gateway 'egresslock-gateway-main' ready (allowlist applied, health verified)\n\
             profile 'main' ready (network egresslock-main, policy verified)\n",
            src = src.display()
        )
    );
    assert_eq!(
        stderr,
        format!(
            "{using}\
             note: port 8443 is not the usual HTTP(S) port. If api.example:8443 is a non-HTTP \
             service, add a direct rule as well (this does not remove the allowlist entry):\n\
             \x20 egresslock allow main api.example:8443 --direct\n\
             re-ensuring profile 'main' ...\n",
            using = using_config(&home)
        )
    );
    // The healed source: exactly one newline, then the entry.
    assert_eq!(
        fs::read(&src).unwrap(),
        b"service.example:443\napi.example:8443\n"
    );
    // EGL-392-D4: a private source stays 0600.
    let mode = fs::metadata(&src).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o600);
    // EGL-351/R1: the proxy allow re-ensures WARM — the reload
    // window runs, and no container restart does.
    let calls = backend.calls();
    assert!(
        calls.iter().any(|c| c.contains("egl515-reload")),
        "no reload in {calls:?}"
    );
    assert!(
        !calls
            .iter()
            .any(|c| c.starts_with("restart egresslock-gateway-main")),
        "a cold restart ran: {calls:?}"
    );
    let _ = fs::remove_dir_all(&home);
}

#[test]
fn allow_clean_noop_dedupes_and_keeps_the_hint_matrix() {
    let home = tempdir("al-noop");
    write_conf(&home, "main", MAIN_CONF);
    let env = kit_env(&home);
    // Every argv shape but the hint-bearing one is silent; the
    // duplicate argv entry dedupes against the file.
    let post = b"example.com\napi.example:8443\nsub.example:0443\nbare.example\n";
    let backend = green_lane(
        &home,
        &main_profile(),
        &BTreeMap::new(),
        b"example.com\n",
        post,
    );
    let (code, stdout, stderr) = run(
        &[
            "allow",
            "main",
            "example.com",
            "api.example:8443",
            "sub.example:0443",
            "bare.example",
        ],
        &env,
        &backend,
    );
    assert_eq!(code, ExitCode::Ok, "rc: {stderr}");
    let src = proxy_allowlist(&home, "main");
    assert_eq!(
        stdout,
        format!(
            "path: proxy — gateway allowlist {src}\n\
             entry already present: example.com\n\
             added: api.example:8443 to {src}\n\
             added: sub.example:0443 to {src}\n\
             added: bare.example to {src}\n\
             created network egresslock-main (10.100.0.0/24)\n\
             started anchor egresslock-anchor-main\n\
             gateway 'egresslock-gateway-main' ready (allowlist applied, health verified)\n\
             profile 'main' ready (network egresslock-main, policy verified)\n",
            src = src.display()
        )
    );
    // Only the :8443 entry hints; :0443 folds to 443 (numeric
    // compare), and the bare entries are silent — the hint block
    // precedes the re-ensure line.
    assert_eq!(
        stderr,
        format!(
            "{using}\
             note: port 8443 is not the usual HTTP(S) port. If api.example:8443 is a non-HTTP \
             service, add a direct rule as well (this does not remove the allowlist entry):\n\
             \x20 egresslock allow main api.example:8443 --direct\n\
             re-ensuring profile 'main' ...\n",
            using = using_config(&home)
        )
    );
    assert_eq!(
        fs::read(&src).unwrap(),
        b"example.com\napi.example:8443\nsub.example:0443\nbare.example\n"
    );
    // The clean no-op path (re-run over the fresh file): no write,
    // every entry already present — and the converged world is
    // silent (no create or start announcements). The hint rides
    // the no-op path too (EGL-365-D8): the `:8443` entry still
    // names its direct-pin advice.
    let (code, stdout, stderr) = run(
        &["allow", "main", "example.com", "api.example:8443"],
        &env,
        &backend,
    );
    assert_eq!(code, ExitCode::Ok, "rc: {stderr}");
    assert_eq!(
        stdout,
        format!(
            "path: proxy — gateway allowlist {src}\n\
             entry already present: example.com\n\
             entry already present: api.example:8443\n\
             gateway 'egresslock-gateway-main' ready (allowlist applied, health verified)\n\
             profile 'main' ready (network egresslock-main, policy verified)\n",
            src = src.display()
        )
    );
    assert_eq!(
        stderr,
        format!(
            "{using}\
             note: port 8443 is not the usual HTTP(S) port. If api.example:8443 is a non-HTTP \
             service, add a direct rule as well (this does not remove the allowlist entry):\n\
             \x20 egresslock allow main api.example:8443 --direct\n\
             re-ensuring profile 'main' ...\n",
            using = using_config(&home)
        )
    );
    let _ = fs::remove_dir_all(&home);
}

#[test]
fn disallow_proxy_filters_preserves_mode_and_re_ensures_cold() {
    let home = tempdir("dl-cold");
    write_conf(&home, "main", MAIN_CONF);
    let env = kit_env(&home);
    let backend = green_lane(
        &home,
        &main_profile(),
        &BTreeMap::new(),
        b"example.com\napi.example:8443\n",
        b"api.example:8443\n",
    );
    let (code, stdout, stderr) = run(&["disallow", "main", "example.com"], &env, &backend);
    let src = proxy_allowlist(&home, "main");
    assert_eq!(code, ExitCode::Ok, "rc: {stderr}");
    assert_eq!(
        stdout,
        format!(
            "path: proxy — gateway allowlist {src}\n\
             created network egresslock-main (10.100.0.0/24)\n\
             started anchor egresslock-anchor-main\n\
             gateway 'egresslock-gateway-main' ready (allowlist applied, health verified)\n\
             profile 'main' ready (network egresslock-main, policy verified)\n\
             removed: example.com from {src}\n",
            src = src.display()
        )
    );
    assert_eq!(
        stderr,
        format!("{}re-ensuring profile 'main' ...\n", using_config(&home))
    );
    // The byte filter: only the matched line is gone, the mode is
    // the source's own 0600 (EGL-402-D2).
    assert_eq!(fs::read(&src).unwrap(), b"api.example:8443\n");
    let mode = fs::metadata(&src).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o600);
    // EGL-389-D6: the pre-image backup is unlinked on success; no
    // stage directory is left behind either.
    let leftovers = mutation_leftovers(&home);
    assert!(leftovers.is_empty(), "leftovers: {leftovers:?}");
    // EGL-351/R1: the revocation re-ensures COLD — the container
    // restart severs the established tunnels; no reload runs.
    let calls = backend.calls();
    assert!(
        calls
            .iter()
            .any(|c| c.starts_with("restart egresslock-gateway-main grace=")),
        "no cold restart in {calls:?}"
    );
    assert!(
        !calls.iter().any(|c| c.contains("egl515-reload")),
        "a warm reload ran: {calls:?}"
    );
    let _ = fs::remove_dir_all(&home);
}

/// EGL-700: the ensure preflight runs AFTER the proxy `disallow`
/// rewrite, so a netns-probe refusal must replay the EXIT trap — put
/// the hard-link pre-image back onto the allowlist and print the
/// EGL-389 S-P restore disclosure — instead of leaving a committed
/// revocation plus an undisclosed hidden backup.
#[test]
fn disallow_preflight_refusal_restores_the_pre_image_and_discloses() {
    let home = tempdir("dl-preflight-restore");
    write_conf(&home, "main", MAIN_CONF);
    let env = kit_env(&home);
    let src = proxy_allowlist(&home, "main");
    fs::write(&src, b"example.com\napi.example:8443\n").unwrap();
    chmod_path(&src, 0o600);
    let pre_inode = fs::metadata(&src).unwrap().ino();
    let backend = MockBackend::new();
    // The rootless-netns probe (`true`) refuses. No other nft argv is
    // reached: the preflight precedes the ensure body.
    let nft = Rc::new(Nft::table(&["p_v6deny"], &[]).netns_probe_fails());
    nft.install(&backend);
    let (code, stdout, stderr) = run(&["disallow", "main", "example.com"], &env, &backend);
    assert_eq!(code, ExitCode::FailClosed, "rc: {stderr}");
    assert_eq!(
        stdout,
        format!("path: proxy — gateway allowlist {}\n", src.display())
    );
    // The pre-removal bytes AND the same inode are back on the
    // allowlist (the backup hard link was renamed over it), the mode
    // is preserved, and no hidden backup or stage is left behind.
    assert_eq!(fs::read(&src).unwrap(), b"example.com\napi.example:8443\n");
    assert_eq!(fs::metadata(&src).unwrap().ino(), pre_inode);
    assert_eq!(
        fs::metadata(&src).unwrap().permissions().mode() & 0o777,
        0o600
    );
    assert_eq!(mutation_leftovers(&home), Vec::<PathBuf>::new());
    // The frozen preflight block precedes the full S-P restore line.
    assert!(
        stderr.contains("Error: podman rootless-netns is broken for this user (probe:"),
        "stderr: {stderr}"
    );
    assert!(
        stderr.contains(
            "disallow: nothing was revoked — the reinstall failed before the new allowlist was \
             applied and the allowlist was put back — state: allowlist restored; gateway \
             container not running — next action: fix the underlying failure, then retry: \
             egresslock disallow main example.com\n"
        ),
        "stderr: {stderr}"
    );
    // No later `removed:` claim reaches stdout.
    assert!(!stdout.contains("removed:"), "stdout: {stdout}");
    let _ = fs::remove_dir_all(&home);
}

/// EGL-700: the missing-`nft` refusal is the other primary preflight
/// vector — it resolves no nft path at all, so the same lane unwind
/// must run (the pin-state step is silent pre-swap).
#[test]
fn disallow_missing_nft_refusal_also_restores_the_pre_image() {
    let home = tempdir("dl-preflight-nft-missing");
    write_conf(&home, "main", MAIN_CONF);
    // Point the override at an absent file: the resolution refuses
    // deterministically, before any netns spawn, on every host.
    let missing = home.join("bin/nft-missing");
    let env = kit_env(&home).set("NFT_BIN", missing.to_str().unwrap());
    let src = proxy_allowlist(&home, "main");
    fs::write(&src, b"example.com\napi.example:8443\n").unwrap();
    chmod_path(&src, 0o600);
    let pre_inode = fs::metadata(&src).unwrap().ino();
    let backend = MockBackend::new();
    let nft = Rc::new(Nft::table(&["p_v6deny"], &[]));
    nft.install(&backend);
    let (code, stdout, stderr) = run(&["disallow", "main", "example.com"], &env, &backend);
    assert_eq!(code, ExitCode::FailClosed, "rc: {stderr}");
    assert_eq!(
        stdout,
        format!("path: proxy — gateway allowlist {}\n", src.display())
    );
    assert_eq!(fs::read(&src).unwrap(), b"example.com\napi.example:8443\n");
    assert_eq!(fs::metadata(&src).unwrap().ino(), pre_inode);
    assert_eq!(mutation_leftovers(&home), Vec::<PathBuf>::new());
    assert_eq!(
        stderr
            .lines()
            .filter(|line| line.starts_with("Error: "))
            .count(),
        1,
        "stderr: {stderr}"
    );
    assert!(
        stderr.contains(&format!(
            "Error: NFT_BIN='{}' is not executable\n",
            missing.display()
        )),
        "stderr: {stderr}"
    );
    assert!(
        stderr.contains(
            "disallow: nothing was revoked — the reinstall failed before the new allowlist was \
             applied and the allowlist was put back — state: allowlist restored; gateway \
             container not running — next action: fix the underlying failure, then retry: \
             egresslock disallow main example.com\n"
        ),
        "stderr: {stderr}"
    );
    // EGL-698-D2: the rootless-netns probe runs before the nft
    // resolution, so the green probe is the only netns spawn.
    assert_eq!(nft.ops(), [""], "ops: {:?}", nft.ops());
    let _ = fs::remove_dir_all(&home);
}

/// EGL-731 leg 1: a proxy `disallow` whose reinstall fails at the
/// container-stage `mktemp` (the apply's `PreCommit` `ContainerStage`
/// arm) must replay the EXIT trap — the hard-link pre-image back
/// byte-exact on the allowlist, no `removed:` claim, and the S-P
/// restore disclosure plus the proxy anchor note.
#[test]
fn disallow_proxy_pre_commit_apply_failure_restores_the_pre_image_and_discloses() {
    let home = tempdir("dl-pre-commit");
    write_conf(&home, "main", MAIN_CONF);
    let env = kit_env(&home);
    let src = proxy_allowlist(&home, "main");
    let pre_bytes: &[u8] = b"example.com\napi.example:8443\n";
    let backend = green_lane_with_rt(
        &home,
        &main_profile(),
        &BTreeMap::new(),
        pre_bytes,
        b"api.example:8443\n",
        Rt::new().gateway_stage_fails(),
    );
    let pre_inode = fs::metadata(&src).unwrap().ino();
    let (code, stdout, stderr) = run(&["disallow", "main", "example.com"], &env, &backend);
    assert_eq!(code, ExitCode::FailClosed, "rc: {stderr}");
    assert_eq!(
        stdout,
        format!(
            "path: proxy — gateway allowlist {}\n\
             created network egresslock-main (10.100.0.0/24)\n\
             started anchor egresslock-anchor-main\n",
            src.display()
        )
    );
    assert!(!stdout.contains("removed:"), "stdout: {stdout}");
    // The hard-link restore puts the pre-image back on its inode,
    // with the source's own mode, and leaves no stage or backup.
    assert_eq!(fs::read(&src).unwrap(), pre_bytes);
    assert_eq!(fs::metadata(&src).unwrap().ino(), pre_inode);
    assert_eq!(
        fs::metadata(&src).unwrap().permissions().mode() & 0o777,
        0o600
    );
    assert_eq!(mutation_leftovers(&home), Vec::<PathBuf>::new());
    // The stable apply key precedes the full S-P restore sentence
    // and the proxy anchor note.
    let error_at = stderr
        .find("Error: gateway allowlist staging failed (podman exec mktemp;")
        .expect("the ContainerStage refusal names its key");
    let restore = "disallow: nothing was revoked — the reinstall failed before the new allowlist \
                   was applied and the allowlist was put back — state: allowlist restored; \
                   gateway container 'egresslock-gateway-main' removed by the failed apply's \
                   cleanup (connections through it ended) — next action: fix the underlying \
                   failure, then retry: egresslock disallow main example.com\n";
    assert!(stderr.contains(restore), "stderr: {stderr}");
    let note = "disallow: note: the failed reinstall removed containers it had started for \
                profile 'main' — if the profile is not running now, start it again as testuser: \
                egresslock ensure main\n";
    assert!(stderr.contains(note), "stderr: {stderr}");
    assert!(
        error_at < stderr.find(restore).expect("restore line"),
        "stderr: {stderr}"
    );
    let _ = fs::remove_dir_all(&home);
}

/// EGL-731 leg 2: a proxy `disallow` whose publication is unprovable
/// (the S-P4 arm) must keep the rewritten allowlist and its pre-image
/// backup, never claim `removed:`, and disclose the
/// unknown-publication state plus the proxy anchor note.
#[test]
fn disallow_proxy_publication_unknown_keeps_the_removal_and_discloses() {
    let home = tempdir("dl-pub-unknown");
    write_conf(&home, "main", MAIN_CONF);
    let env = kit_env(&home);
    let src = proxy_allowlist(&home, "main");
    let pre_bytes: &[u8] = b"example.com\napi.example:8443\n";
    let backend = green_lane_with_rt(
        &home,
        &main_profile(),
        &BTreeMap::new(),
        pre_bytes,
        b"api.example:8443\n",
        Rt::new().publication_unprovable(),
    );
    let (code, stdout, stderr) = run(&["disallow", "main", "example.com"], &env, &backend);
    assert_eq!(code, ExitCode::FailClosed, "rc: {stderr}");
    assert_eq!(
        stdout,
        format!(
            "path: proxy — gateway allowlist {}\n\
             created network egresslock-main (10.100.0.0/24)\n\
             started anchor egresslock-anchor-main\n",
            src.display()
        )
    );
    assert!(!stdout.contains("removed:"), "stdout: {stdout}");
    // S-P4 never restores: the rewritten allowlist stays, and the
    // pre-image backup is kept beside it as the recovery artifact.
    assert_eq!(fs::read(&src).unwrap(), b"api.example:8443\n");
    let leftovers = mutation_leftovers(&home);
    assert_eq!(leftovers.len(), 1, "leftovers: {leftovers:?}");
    let backup = &leftovers[0];
    assert!(
        backup
            .file_name()
            .unwrap_or_default()
            .to_string_lossy()
            .contains("egresslock-disallow-backup"),
        "backup: {}",
        backup.display()
    );
    assert_eq!(fs::read(backup).unwrap(), pre_bytes);
    // The stable apply key, the full S-P4 sentence, and the anchor
    // note.
    let error_at = stderr
        .find("Error: gateway config publication could not be confirmed")
        .expect("the PublicationUnknown refusal names its key");
    let disclosure = format!(
        "disallow: the reinstall could not confirm whether the new configuration was published \
         — state: the requested entries are no longer in {src}; gateway container \
         'egresslock-gateway-main' was removed (it is not serving anything) — next action: \
         inspect the gateway, then apply the current configuration as testuser: egresslock \
         ensure main\n",
        src = src.display()
    );
    assert!(stderr.contains(&disclosure), "stderr: {stderr}");
    let note = "disallow: note: the failed reinstall removed containers it had started for \
                profile 'main' — if the profile is not running now, start it again as testuser: \
                egresslock ensure main\n";
    assert!(stderr.contains(note), "stderr: {stderr}");
    assert!(
        error_at < stderr.find(&disclosure).expect("S-P4 line"),
        "stderr: {stderr}"
    );
    let _ = fs::remove_dir_all(&home);
}

/// EGL-757 P2.1 (EGL-731 F3): a proxy `disallow` whose apply publishes
/// the new configuration but cannot read the publication identity
/// (S-P5, `CommittedUnactivated`) keeps the rewritten allowlist and
/// its pre-image backup, never claims `removed:`, and discloses the
/// unactivated state plus the EGL-394 surviving-session warning. The
/// gateway rm is refused, so the gateway stays running and the
/// disclosure names the unconfirmed activation (not "removed").
#[test]
fn disallow_proxy_committed_unactivated_keeps_the_removal_and_discloses() {
    let home = tempdir("dl-committed-unactivated");
    write_conf(&home, "main", MAIN_CONF);
    let env = kit_env(&home);
    let src = proxy_allowlist(&home, "main");
    let pre_bytes: &[u8] = b"example.com\napi.example:8443\n";
    let backend = green_lane_with_rt(
        &home,
        &main_profile(),
        &BTreeMap::new(),
        pre_bytes,
        b"api.example:8443\n",
        Rt::new()
            .publication_ident_missing()
            .rm_err(&["egresslock-gateway-main"]),
    );
    let (code, stdout, stderr) = run(&["disallow", "main", "example.com"], &env, &backend);
    assert_eq!(code, ExitCode::FailClosed, "rc: {stderr}");
    assert_eq!(
        stdout,
        format!(
            "path: proxy — gateway allowlist {}\n\
             created network egresslock-main (10.100.0.0/24)\n\
             started anchor egresslock-anchor-main\n",
            src.display()
        )
    );
    assert!(!stdout.contains("removed:"), "stdout: {stdout}");
    // S-P5 never restores: the rewritten allowlist stays, and the
    // pre-image backup is the one recovery artifact (byte-exact).
    assert_eq!(fs::read(&src).unwrap(), b"api.example:8443\n");
    let leftovers = mutation_leftovers(&home);
    assert_eq!(leftovers.len(), 1, "leftovers: {leftovers:?}");
    let backup = &leftovers[0];
    assert!(
        backup
            .file_name()
            .unwrap_or_default()
            .to_string_lossy()
            .contains("egresslock-disallow-backup"),
        "backup: {}",
        backup.display()
    );
    assert_eq!(fs::read(backup).unwrap(), pre_bytes);
    // The stable apply key precedes the full S-P5 sentence and the
    // surviving-session warning.
    let error_at = stderr
        .find(
            "Error: gateway configuration publication was confirmed, but the deployed \
             /etc/squid/egresslock/squid.conf could not be inspected",
        )
        .expect("the PublicationIdentUnreadable refusal names its key");
    let disclosure = format!(
        "disallow: the new allowlist was written into the gateway's configuration, but this run \
         could not confirm the running gateway loaded it — state: the requested entries are no \
         longer in {src}; the previous configuration may still be active — next action: run as \
         testuser: egresslock ensure main\n",
        src = src.display()
    );
    assert!(stderr.contains(&disclosure), "stderr: {stderr}");
    let warning = format!(
        "disallow: warning: a plain 'egresslock ensure main' will apply the removal from {src} \
         by reloading the running gateway — established proxied sessions to those destinations \
         may keep running until they close; restore the entries first if that was not the \
         intent. To drop those sessions (this drops every proxied session on the profile), run \
         as testuser: egresslock ensure --replace-gateway main\n",
        src = src.display()
    );
    assert!(stderr.contains(&warning), "stderr: {stderr}");
    assert!(
        error_at < stderr.find(&disclosure).expect("S-P5 line"),
        "stderr: {stderr}"
    );
    // No S-P1 / S-P4 wording leaks into the rung.
    assert!(!stderr.contains("nothing was revoked"), "stderr: {stderr}");
    assert!(
        !stderr.contains("could not confirm whether the new configuration was published"),
        "stderr: {stderr}"
    );
    assert!(
        !stderr.contains("the allowlist was put back"),
        "stderr: {stderr}"
    );
    let _ = fs::remove_dir_all(&home);
}

/// EGL-757 P2.2 (EGL-731 F3): a proxy `disallow` whose apply publishes
/// and activates the new configuration (`Activated`) but whose policy
/// verify fails discloses the committed state — the rewritten
/// allowlist stays, the pre-image backup survives, and the EGL-217
/// cleanup has removed the gateway, which the sentence names.
#[test]
fn disallow_proxy_activated_verify_failure_names_the_committed_state() {
    let home = tempdir("dl-activated-verify");
    write_conf(&home, "main", MAIN_CONF);
    let env = kit_env(&home);
    let src = proxy_allowlist(&home, "main");
    let pre_bytes: &[u8] = b"example.com\napi.example:8443\n";
    let backend = green_lane(
        &home,
        &main_profile(),
        &BTreeMap::new(),
        pre_bytes,
        b"api.example:8443\n",
    );
    // The apply and activation succeed; the verify's foreign-hook scan
    // cannot read the ruleset, so the run fails after `Activated`.
    let chain =
        compile_expected_profile_chain(&main_profile(), "podman9", &BTreeMap::new()).unwrap();
    let nft = Rc::new(
        Nft::table(&["p_v6deny"], &[])
            .swap_installs(chain)
            .fail_ruleset(),
    );
    nft.install(&backend);
    let (code, stdout, stderr) = run(&["disallow", "main", "example.com"], &env, &backend);
    assert_eq!(code, ExitCode::FailClosed, "rc: {stderr}");
    assert_eq!(
        stdout,
        format!(
            "path: proxy — gateway allowlist {}\n\
             created network egresslock-main (10.100.0.0/24)\n\
             started anchor egresslock-anchor-main\n",
            src.display()
        )
    );
    assert!(!stdout.contains("removed:"), "stdout: {stdout}");
    // The committed rewrite stays, its pre-image backup survives, and
    // neither direct-lane record exists.
    assert_eq!(fs::read(&src).unwrap(), b"api.example:8443\n");
    let leftovers = mutation_leftovers(&home);
    assert_eq!(leftovers.len(), 1, "leftovers: {leftovers:?}");
    assert_eq!(fs::read(&leftovers[0]).unwrap(), pre_bytes);
    assert!(!pending_path(&home, "main").exists());
    assert!(!pin_path(&home, "main").exists());
    // The verify failure key precedes the Activated cleanup-removed
    // sentence.
    let error_at = stderr
        .find("Error: policy verification failed for profile 'main' (fail closed)")
        .expect("the verify refusal names its key");
    let disclosure = format!(
        "disallow: the new allowlist was written into the gateway's configuration, but the \
         reinstall failed after that — state: the requested entries are no longer in {src}; \
         gateway container 'egresslock-gateway-main' removed by the failed reinstall's cleanup \
         (it is not serving anything) — next action: fix the underlying failure, then apply the \
         current configuration as testuser: egresslock ensure main\n",
        src = src.display()
    );
    assert!(stderr.contains(&disclosure), "stderr: {stderr}");
    assert!(
        error_at < stderr.find(&disclosure).expect("Activated line"),
        "stderr: {stderr}"
    );
    let _ = fs::remove_dir_all(&home);
}

/// EGL-723: the direct-lane twin of the proxy pin above — a
/// `disallow --direct` whose re-ensure preflight refuses must consume
/// the armed host lane and replay the EXIT trap: the 116-byte conf
/// pre-image back byte-exact, this run's `.revoke-pending` entry
/// rewound, no stage/backup leftovers, and the S1 restore disclosure
/// after the frozen ARC-26 refusal block.
#[test]
fn direct_disallow_preflight_refusal_restores_the_rule_and_discloses() {
    let home = tempdir("dd-preflight-restore");
    write_pinned_conf(&home);
    fs::write(proxy_allowlist(&home, "main"), b"example.org\n").unwrap();
    let profile = pinned_profile();
    let record_bytes = PinRecord::from_resolved(&profile.direct_rules, &ip_pins()).unwrap();
    seed_state_file(&home, &pin_path(&home, "main"), &record_bytes);
    let env = kit_env(&home);
    let conf = direct_allowlist(&home, "main");
    let pending = pending_path(&home, "main");
    let backend = MockBackend::new();
    // Only the bare `true` probe refuses: the chain read before it
    // still answers the pinned set, so the revocation commits before
    // the refusal lands inside the ensure preflight.
    let nft = Rc::new(
        Nft::table(&["p_v6deny"], &[])
            .chain(
                "p_main",
                compile_expected_profile_chain(&profile, "podman9", &ip_pins()).unwrap(),
            )
            .netns_probe_fails(),
    );
    nft.install(&backend);
    let (code, stdout, stderr) = run(
        &["disallow", "main", "10.0.0.5:8443", "--direct"],
        &env,
        &backend,
    );
    assert_eq!(code, ExitCode::FailClosed, "rc: {stderr}");
    // The lane discloses its target before the re-ensure; no later
    // `removed:` claim reaches stdout.
    assert_eq!(
        stdout,
        format!(
            "path: direct — firewall rule in {} (does not change client proxy settings)\n",
            conf.display()
        )
    );
    assert!(!stdout.contains("removed:"), "stdout: {stdout}");
    // The pre-removal bytes are back in direct.allowlist (the direct
    // S1 restore is one atomic write, so the inode is not asserted);
    // this run's fresh pending entry — the only one — was rewound to
    // empty and unlinked; no stage or backup is left behind.
    assert_eq!(fs::read(&conf).unwrap(), b"10.0.0.5:8443\n");
    assert_eq!(
        fs::read(profile_conf(&home, "main")).unwrap(),
        MAIN_CONF.as_bytes()
    );
    assert!(!pending.exists(), "pending record left behind");
    assert_eq!(mutation_leftovers(&home), Vec::<PathBuf>::new());
    // The frozen ARC-26 refusal block precedes the S1 restore line.
    assert!(
        stderr.contains("Error: podman rootless-netns is broken for this user (probe:"),
        "stderr: {stderr}"
    );
    assert!(
        stderr.contains(
            "disallow --direct: nothing was revoked — the reinstall failed before the policy \
             was replaced and the rule was put back — state: rule restored, ruleset not \
             replaced (the rule is back in the config; the revocation ended no connection) — \
             next action: fix the underlying failure, then retry: egresslock disallow main \
             10.0.0.5:8443 --direct\n"
        ),
        "stderr: {stderr}"
    );
    let refusal_at = stderr.find("Error: podman rootless-netns").unwrap();
    let restore_at = stderr
        .find("disallow --direct: nothing was revoked")
        .unwrap();
    assert!(refusal_at < restore_at, "stderr: {stderr}");
    let _ = fs::remove_dir_all(&home);
}

/// The `.egresslock-stage.*` / `.egresslock-disallow-backup.*`
/// leftovers anywhere under the account confdir (EGL-699 / EGL-795:
/// v1 stages and backups live beside `profiles/<name>/*.allowlist`).
fn mutation_leftovers(home: &Path) -> Vec<PathBuf> {
    fn walk(dir: &Path, out: &mut Vec<PathBuf>, depth: usize) {
        if depth > 3 {
            return;
        }
        let Ok(entries) = fs::read_dir(dir) else {
            return;
        };
        for entry in entries.filter_map(Result::ok) {
            let path = entry.path();
            let name = path.file_name().unwrap_or_default().to_string_lossy();
            if name.contains("egresslock-stage") || name.contains("egresslock-disallow-backup") {
                out.push(path);
                continue;
            }
            if path.is_dir() {
                walk(&path, out, depth + 1);
            }
        }
    }
    let mut out = Vec::new();
    walk(&confdir(home), &mut out, 0);
    out.sort();
    out
}

/// Clear both injected-failure flags even when an assertion panics,
/// so a `--test-threads=1` run cannot leak one into the next test on
/// the same thread.
struct ClearInjectedFailures;

impl Drop for ClearInjectedFailures {
    fn drop(&mut self) {
        set_rename_fails(false);
        set_dirsync_fails(false);
        set_dirsync_fail_for_path(None, 0, 0);
        set_stage_cleanup_fails(false);
        set_temp_write_fails(false);
        set_source_not_writable(false);
        set_source_uid_override(None);
    }
}

#[test]
fn allow_prints_the_replaced_stage_cleanup_warning() {
    let home = tempdir("al-stage-warn");
    write_conf(&home, "main", MAIN_CONF);
    let env = kit_env(&home);
    let backend = green_lane(
        &home,
        &main_profile(),
        &BTreeMap::new(),
        b"example.com\n",
        b"example.com\napi.example:8443\n",
    );
    let _clear = ClearInjectedFailures;
    set_stage_cleanup_fails(true);
    let (code, _stdout, stderr) = run(&["allow", "main", "api.example:8443"], &env, &backend);
    assert_eq!(code, ExitCode::Ok, "rc: {stderr}");
    let leftovers = mutation_leftovers(&home);
    assert_eq!(leftovers.len(), 1, "leftovers: {leftovers:?}");
    let stage = leftovers[0].display();
    assert!(
        stderr.contains(&format!(
            "warning: the allowlist was replaced, but the private staging directory '{stage}' \
             could not be removed (it may hold staged copies of the allowlist; deleting it does \
             not change the live allowlist; delete it by hand)\n"
        )),
        "stderr: {stderr}"
    );
    // The commit and the apply still ran.
    assert_eq!(
        fs::read(proxy_allowlist(&home, "main")).unwrap(),
        b"example.com\napi.example:8443\n"
    );
    assert!(
        stderr.contains("re-ensuring profile 'main' ..."),
        "stderr: {stderr}"
    );
    fs::remove_dir_all(&leftovers[0]).unwrap();
    let _ = fs::remove_dir_all(&home);
}

/// EGL-757 P1.1 (EGL-726 F3): the `Unchanged` cleanup arm at the CLI
/// for the `allow` lane — the mirror of the EGL-726 disallow leg. A
/// genuinely NEW entry forces the staged rewrite; the candidate write
/// and the stage cleanup both fail, so the run exits 1 with the "the
/// allowlist was not changed, but …" disclosure naming the surviving
/// stage, the source stays byte-exact, and the allow path (which never
/// freezes a pre-image) leaves no backup behind.
#[test]
fn allow_pre_commit_refusal_surfaces_the_unchanged_stage_cleanup_warning() {
    let home = tempdir("al-precommit-stage-warn");
    write_conf(&home, "main", MAIN_CONF);
    let env = kit_env(&home);
    let src = proxy_allowlist(&home, "main");
    let backend = green_lane(
        &home,
        &main_profile(),
        &BTreeMap::new(),
        b"example.com\n",
        b"example.com\napi.example:8443\n",
    );
    let _clear = ClearInjectedFailures;
    set_temp_write_fails(true);
    set_stage_cleanup_fails(true);
    let (code, stdout, stderr) = run(&["allow", "main", "api.example:8443"], &env, &backend);
    assert_eq!(code, ExitCode::FailClosed, "rc: {stderr}");
    // stdout: the lane line only — the buffered `added:` line never
    // prints on a pre-commit refusal.
    assert_eq!(
        stdout,
        format!("path: proxy — gateway allowlist {}\n", src.display())
    );
    assert!(!stdout.contains("added:"), "stdout: {stdout}");
    // The refusal line names the candidate write; exactly one
    // leftover survives: the stage directory (the candidate is
    // unlinked by its guard, and the allow lane has no backup).
    assert!(
        stderr.contains("Error: cannot write the staged temp '"),
        "stderr: {stderr}"
    );
    assert!(
        stderr.contains("(error 13; nothing was changed)"),
        "stderr: {stderr}"
    );
    let leftovers = mutation_leftovers(&home);
    assert_eq!(leftovers.len(), 1, "leftovers: {leftovers:?}");
    assert!(
        leftovers[0]
            .to_string_lossy()
            .contains(".egresslock-stage."),
        "leftovers: {leftovers:?}"
    );
    let stage = leftovers[0].display();
    assert!(
        stderr.contains(&format!(
            "warning: the allowlist was not changed, but the private staging directory '{stage}' \
             could not be removed (it may hold staged copies of the allowlist; deleting it does \
             not change the live allowlist; delete it by hand)\n"
        )),
        "stderr: {stderr}"
    );
    // The source is byte-exact and the run never reached the
    // commit/apply disclosure.
    assert_eq!(fs::read(&src).unwrap(), b"example.com\n");
    assert!(!stderr.contains("re-ensuring profile"), "stderr: {stderr}");
    fs::remove_dir_all(&leftovers[0]).unwrap();
    let _ = fs::remove_dir_all(&home);
}

#[test]
fn disallow_prints_the_inspect_before_retrying_stage_cleanup_warning() {
    let home = tempdir("dl-stage-warn");
    write_conf(&home, "main", MAIN_CONF);
    let env = kit_env(&home);
    let backend = green_lane(
        &home,
        &main_profile(),
        &BTreeMap::new(),
        b"example.com\napi.example:8443\n",
        b"api.example:8443\n",
    );
    let _clear = ClearInjectedFailures;
    set_stage_cleanup_fails(true);
    let (code, _stdout, stderr) = run(&["disallow", "main", "example.com"], &env, &backend);
    assert_eq!(code, ExitCode::Ok, "rc: {stderr}");
    let leftovers = mutation_leftovers(&home);
    assert_eq!(leftovers.len(), 1, "leftovers: {leftovers:?}");
    let stage = leftovers[0].display();
    assert!(
        stderr.contains(&format!(
            "warning: the private staging directory '{stage}' could not be removed (it may hold \
             staged copies of the allowlist; deleting it does not change the live allowlist; \
             delete it by hand once no egresslock command is running); inspect the allowlist \
             before retrying\n"
        )),
        "stderr: {stderr}"
    );
    assert_eq!(
        fs::read(proxy_allowlist(&home, "main")).unwrap(),
        b"api.example:8443\n"
    );
    fs::remove_dir_all(&leftovers[0]).unwrap();
    let _ = fs::remove_dir_all(&home);
}

/// EGL-726: the `Unchanged` cleanup arm at the CLI. A `disallow`
/// whose staged rewrite fails at the candidate write (before any
/// rename) with the stage removal also failing must exit 1 with the
/// "the allowlist was not changed, but …" disclosure naming the
/// surviving stage, leave the source byte-exact, and leave no
/// pre-image backup (the failure is pre-commit).
#[test]
fn disallow_pre_commit_refusal_surfaces_the_unchanged_stage_cleanup_warning() {
    let home = tempdir("dl-precommit-stage-warn");
    write_conf(&home, "main", MAIN_CONF);
    let env = kit_env(&home);
    let src = proxy_allowlist(&home, "main");
    let backend = green_lane(
        &home,
        &main_profile(),
        &BTreeMap::new(),
        b"example.com\napi.example:8443\n",
        b"api.example:8443\n",
    );
    let _clear = ClearInjectedFailures;
    set_temp_write_fails(true);
    set_stage_cleanup_fails(true);
    let (code, stdout, stderr) = run(&["disallow", "main", "example.com"], &env, &backend);
    assert_eq!(code, ExitCode::FailClosed, "rc: {stderr}");
    // Exactly one leftover: the surviving stage directory. The
    // candidate is unlinked on its guard's drop and no pre-image
    // backup is frozen on a pre-commit refusal.
    let leftovers = mutation_leftovers(&home);
    assert_eq!(leftovers.len(), 1, "leftovers: {leftovers:?}");
    let stage = leftovers[0].display();
    assert!(
        stderr.contains(&format!(
            "warning: the allowlist was not changed, but the private staging directory '{stage}' \
             could not be removed (it may hold staged copies of the allowlist; deleting it does \
             not change the live allowlist; delete it by hand)\n"
        )),
        "stderr: {stderr}"
    );
    // The refusal left the source byte-exact and never reached the
    // commit/apply disclosure.
    assert_eq!(fs::read(&src).unwrap(), b"example.com\napi.example:8443\n");
    assert!(!stdout.contains("removed:"), "stdout: {stdout}");
    assert!(!stderr.contains("re-ensuring profile"), "stderr: {stderr}");
    fs::remove_dir_all(&leftovers[0]).unwrap();
    let _ = fs::remove_dir_all(&home);
}

#[test]
fn disallow_rename_failure_prints_the_s25_backup_disclosure() {
    let home = tempdir("dl-rename-fail");
    write_conf(&home, "main", MAIN_CONF);
    let env = kit_env(&home);
    let src = proxy_allowlist(&home, "main");
    let backend = green_lane(
        &home,
        &main_profile(),
        &BTreeMap::new(),
        b"example.com\napi.example:8443\n",
        b"api.example:8443\n",
    );
    let _clear = ClearInjectedFailures;
    set_rename_fails(true);
    // Also fail the cleanup: the refusal path must surface the
    // ambiguous stage warning after the S25 error line (EGL-699).
    set_stage_cleanup_fails(true);
    let (code, stdout, stderr) = run(&["disallow", "main", "example.com"], &env, &backend);
    assert_eq!(code, ExitCode::FailClosed, "rc: {stderr}");
    let leftovers = mutation_leftovers(&home);
    let backups: Vec<&PathBuf> = leftovers
        .iter()
        .filter(|path| {
            path.to_string_lossy()
                .contains("egresslock-disallow-backup")
        })
        .collect();
    let stages: Vec<&PathBuf> = leftovers
        .iter()
        .filter(|path| path.to_string_lossy().contains("egresslock-stage"))
        .collect();
    assert_eq!(backups.len(), 1, "backups: {backups:?}");
    assert_eq!(stages.len(), 1, "stages: {stages:?}");
    let backup = backups[0].display();
    let src_display = src.display();
    let expected = format!(
        "Error: cannot rewrite {src_display}: the rename failed; the allowlist may be unchanged \
         or already replaced. The previous file is kept at {backup}; inspect {src_display}:\n  if \
         the revoked entry is still there, retry this command;\n  if it is gone, apply the \
         removal by replacing the gateway (this drops every proxied session on the profile) as \
         testuser: egresslock ensure --replace-gateway main\n  A plain \"egresslock ensure main\" \
         only reloads the running gateway, so established proxied sessions to those destinations \
         may keep running until they close.\n  delete {backup} when you no longer need it.\n"
    );
    assert!(stderr.contains(&expected), "stderr: {stderr}");
    let stage = stages[0].display();
    assert!(
        stderr.contains(&format!(
            "warning: the private staging directory '{stage}' could not be removed; the source \
             may or may not have been replaced — inspect it before retrying (it may hold staged \
             copies of the allowlist; deleting it does not change the live allowlist; delete it \
             by hand)\n"
        )),
        "stderr: {stderr}"
    );
    // The pre-image is retained and the source is unchanged.
    assert_eq!(
        fs::read(backups[0]).unwrap(),
        b"example.com\napi.example:8443\n"
    );
    assert_eq!(fs::read(&src).unwrap(), b"example.com\napi.example:8443\n");
    // No commit disclosure and no `removed:` line.
    assert!(!stdout.contains("removed:"), "stdout: {stdout}");
    assert!(!stderr.contains("re-ensuring profile"), "stderr: {stderr}");
    fs::remove_file(backups[0]).unwrap();
    fs::remove_dir_all(stages[0]).unwrap();
    let _ = fs::remove_dir_all(&home);
}

/// EGL-715: the disallow pre-staging foreign-unwritable refusal is
/// the named `EGL-402-D3` message, not a `BackupCreate` `EPERM`; the
/// source is untouched, nothing is staged, no backup exists, and no
/// gateway work runs.
#[test]
fn disallow_refuses_a_foreign_unwritable_source_before_staging() {
    let home = tempdir("dl-foreign-unwritable");
    write_conf(&home, "main", MAIN_CONF);
    let env = kit_env(&home);
    let src = proxy_allowlist(&home, "main");
    fs::write(&src, b"keep.example.test:443\nrevoke.example.test:8443\n").unwrap();
    chmod_path(&src, 0o644);
    let before = fs::read(&src).unwrap();
    let before_inode = fs::metadata(&src).unwrap().ino();
    let backend = MockBackend::new();
    let nft = Rc::new(Nft::absent());
    nft.install(&backend);
    let _clear = ClearInjectedFailures;
    set_source_not_writable(true);
    set_source_uid_override(Some(12_345));
    let (code, stdout, stderr) = run(
        &["disallow", "main", "revoke.example.test:8443"],
        &env,
        &backend,
    );
    assert_eq!(code, ExitCode::FailClosed, "rc: {stderr}");
    assert_eq!(stdout, "");
    assert_eq!(
        stderr,
        format!(
            "{}Error: cannot write {} (the allowlist is not writable by this account)\n",
            using_config(&home),
            src.display()
        )
    );
    assert_eq!(fs::read(&src).unwrap(), before);
    assert_eq!(fs::metadata(&src).unwrap().ino(), before_inode);
    assert_eq!(
        fs::metadata(&src).unwrap().permissions().mode() & 0o777,
        0o644
    );
    assert!(mutation_leftovers(&home).is_empty(), "nothing staged");
    assert!(backend.calls().is_empty(), "calls: {:?}", backend.calls());
    let _ = fs::remove_dir_all(&home);
}

/// EGL-715: the directory-fsync failure is the durability-uncertain
/// S25 variant — the rename landed, so the source was replaced, and
/// the retained pre-image backup is named with the restore advice.
#[test]
fn disallow_dirsync_failure_prints_the_durability_disclosure_and_retains_the_backup() {
    let home = tempdir("dl-dirsync-fail");
    write_conf(&home, "main", MAIN_CONF);
    let env = kit_env(&home);
    let src = proxy_allowlist(&home, "main");
    let backend = green_lane(
        &home,
        &main_profile(),
        &BTreeMap::new(),
        b"example.com\napi.example:8443\n",
        b"api.example:8443\n",
    );
    let _clear = ClearInjectedFailures;
    set_dirsync_fails(true);
    let (code, stdout, stderr) = run(&["disallow", "main", "example.com"], &env, &backend);
    assert_eq!(code, ExitCode::FailClosed, "rc: {stderr}");
    let leftovers = mutation_leftovers(&home);
    let backups: Vec<&PathBuf> = leftovers
        .iter()
        .filter(|path| {
            path.to_string_lossy()
                .contains("egresslock-disallow-backup")
        })
        .collect();
    let stages: Vec<&PathBuf> = leftovers
        .iter()
        .filter(|path| path.to_string_lossy().contains("egresslock-stage"))
        .collect();
    assert_eq!(backups.len(), 1, "backups: {backups:?}");
    assert!(stages.is_empty(), "stages: {stages:?}");
    let backup = backups[0].display();
    let src_display = src.display();
    let expected = format!(
        "Error: cannot make the change at {src_display} durable (directory fsync failed with \
         error 13); the allowlist was replaced, but the replacement may not survive a crash. The \
         previous file is kept at {backup}; inspect {src_display}:\n  if the revoked entry is \
         still there, retry this command;\n  if it is gone, apply the removal by replacing the \
         gateway (this drops every proxied session on the profile) as testuser: egresslock ensure \
         --replace-gateway main\n  A plain \"egresslock ensure main\" only reloads the running \
         gateway, so established proxied sessions to those destinations may keep running until \
         they close.\n  delete {backup} when you no longer need it.\n"
    );
    assert!(stderr.contains(&expected), "stderr: {stderr}");
    assert!(!stdout.contains("removed:"), "stdout: {stdout}");
    assert!(!stdout.contains("path:"), "stdout: {stdout}");
    assert!(!stderr.contains("re-ensuring profile"), "stderr: {stderr}");
    // The rename landed (the source is replaced), the pre-image is
    // retained and byte-exact.
    assert_eq!(fs::read(&src).unwrap(), b"api.example:8443\n");
    assert_eq!(
        fs::read(backups[0]).unwrap(),
        b"example.com\napi.example:8443\n"
    );
    assert_eq!(
        fs::metadata(&src).unwrap().permissions().mode() & 0o777,
        0o600
    );
    fs::remove_file(backups[0]).unwrap();
    let _ = fs::remove_dir_all(&home);
}

#[test]
fn allow_rename_failure_surfaces_the_ambiguous_stage_cleanup_warning() {
    let home = tempdir("al-rename-fail");
    write_conf(&home, "main", MAIN_CONF);
    let env = kit_env(&home);
    let src = proxy_allowlist(&home, "main");
    let backend = green_lane(
        &home,
        &main_profile(),
        &BTreeMap::new(),
        b"example.com\n",
        b"example.com\napi.example:8443\n",
    );
    let _clear = ClearInjectedFailures;
    set_rename_fails(true);
    set_stage_cleanup_fails(true);
    let (code, _stdout, stderr) = run(&["allow", "main", "api.example:8443"], &env, &backend);
    assert_eq!(code, ExitCode::FailClosed, "rc: {stderr}");
    assert!(
        stderr.contains(&format!(
            "Error: cannot replace '{}' with the staged file (the rename failed with error 13; the \
             original is intact)\n",
            src.display()
        )),
        "stderr: {stderr}"
    );
    let stages: Vec<PathBuf> = mutation_leftovers(&home)
        .into_iter()
        .filter(|path| path.to_string_lossy().contains("egresslock-stage"))
        .collect();
    assert_eq!(stages.len(), 1, "stages: {stages:?}");
    let stage = stages[0].display();
    assert!(
        stderr.contains(&format!(
            "warning: the private staging directory '{stage}' could not be removed; the source \
             may or may not have been replaced — inspect it before retrying (it may hold staged \
             copies of the allowlist; deleting it does not change the live allowlist; delete it \
             by hand)\n"
        )),
        "stderr: {stderr}"
    );
    // The failed rename left the source untouched and no backup exists
    // on the allow path.
    assert_eq!(fs::read(&src).unwrap(), b"example.com\n");
    assert!(!stderr.contains("re-ensuring profile"), "stderr: {stderr}");
    fs::remove_dir_all(&stages[0]).unwrap();
    let _ = fs::remove_dir_all(&home);
}

#[test]
fn disallow_proxy_refuses_a_missing_entry_before_any_backup() {
    let home = tempdir("dl-missing");
    write_conf(&home, "main", MAIN_CONF);
    let env = kit_env(&home);
    let src = proxy_allowlist(&home, "main");
    fs::write(&src, b"example.com\n").unwrap();
    let backend = MockBackend::new();
    let nft = Rc::new(Nft::absent());
    nft.install(&backend);
    let (code, stdout, stderr) = run(&["disallow", "main", "nope.example"], &env, &backend);
    assert_eq!(code, ExitCode::FailClosed);
    assert_eq!(stdout, "");
    assert_eq!(
        stderr,
        format!(
            "{}Error: entry not present: nope.example (proxy path)\n",
            using_config(&home)
        )
    );
    // Read-only refusal: the source is untouched and no backup or
    // stage exists.
    assert_eq!(fs::read(&src).unwrap(), b"example.com\n");
    let leftovers = mutation_leftovers(&home);
    assert!(leftovers.is_empty(), "leftovers: {leftovers:?}");
    let _ = fs::remove_dir_all(&home);
}

#[test]
fn lane_argv_refusals_name_the_exact_recoveries() {
    let home = tempdir("lane-argv");
    let env = kit_env(&home);
    // An IPv4 literal on the proxy path names the exact --direct
    // retry (EGL-365); an unknown option and a duplicate --direct
    // keep their usage lines — all pre-lock, no conf disclosure.
    for (list, want) in [
        (
            vec!["allow", "main", "1.2.3.4:443"],
            "Error: allowlist entry '1.2.3.4:443' is an IPv4 literal; the proxy path cannot \
             carry it — retry with --direct: egresslock allow main 1.2.3.4:443 --direct\n",
        ),
        (
            vec!["allow", "main", "1.2.3.4"],
            "Error: allowlist entry '1.2.3.4' is an IPv4 literal; the proxy path cannot carry \
             it — the direct path requires a port, e.g. retry with: egresslock allow main \
             1.2.3.4:443 --direct\n",
        ),
        (
            vec!["allow-host", "main", "example.com:443", "--direct"],
            concat!(
                "Error: the direct path is already selected; drop --direct.\n",
                "usage: egresslock allow --direct PROFILE HOST:PORT\n"
            ),
        ),
        (
            vec!["disallow-direct", "main", "example.com:443", "x"],
            concat!(
                "Error: disallow takes exactly one host:port.\n",
                "usage: egresslock disallow --direct PROFILE HOST:PORT\n"
            ),
        ),
    ] {
        let backend = MockBackend::new();
        let (code, stdout, stderr) = run(&list, &env, &backend);
        assert_eq!(code, ExitCode::Usage, "rc for {list:?}");
        assert!(stdout.is_empty(), "stdout for {list:?}");
        assert_eq!(stderr, want, "stderr for {list:?}");
    }
    let _ = fs::remove_dir_all(&home);
}

#[test]
fn direct_allow_inserts_the_rule_hints_and_re_ensures() {
    let home = tempdir("da-insert");
    write_conf(&home, "main", MAIN_CONF);
    let env = kit_env(&home);
    // The post-insert parse carries the pin, so the fixture's chain
    // and bundle compile for the PINNED profile (the allowlist is
    // untouched by the direct lane).
    let backend = green_lane(
        &home,
        &pinned_profile(),
        &ip_pins(),
        b"example.org\n",
        b"example.org\n",
    );
    let (code, stdout, stderr) = run(
        &["allow", "main", "10.0.0.5:8443", "--direct"],
        &env,
        &backend,
    );
    let conf = profile_conf(&home, "main");
    let direct = direct_allowlist(&home, "main");
    assert_eq!(code, ExitCode::Ok, "rc: {stderr}");
    assert_eq!(
        stdout,
        format!(
            "path: direct — firewall rule in {direct} (does not change client proxy settings)\n\
             added: 10.0.0.5:8443 to {direct}\n\
             created network egresslock-main (10.100.0.0/24)\n\
             started anchor egresslock-anchor-main\n\
             gateway 'egresslock-gateway-main' ready (allowlist applied, health verified)\n\
             profile 'main' ready (network egresslock-main, policy verified)\n",
            direct = direct.display()
        )
    );
    assert_eq!(
        stderr,
        format!(
            "{using}\
             note: IPv4 direct pins are included in proxy-env NO_PROXY; recreate running \
             workloads to pick up the new env.\n\
             re-ensuring profile 'main' ...\n",
            using = using_config(&home)
        )
    );
    // The rule landed in direct.allowlist; profile.conf was never
    // rewritten. The witness record carries the pin.
    assert_eq!(fs::read(&conf).unwrap(), MAIN_CONF.as_bytes());
    assert_eq!(fs::read(&direct).unwrap(), b"10.0.0.5:8443\n");
    assert_eq!(
        fs::metadata(&direct).unwrap().permissions().mode() & 0o777,
        0o600
    );
    assert!(pin_path(&home, "main").exists());
    // The idempotent re-run: already present, still hinted
    // (EGL-18-D2), never re-inserted — and the converged world is
    // silent (no create or start announcements).
    let (code, stdout, stderr) = run(&["allow-host", "main", "10.0.0.5:8443"], &env, &backend);
    assert_eq!(code, ExitCode::Ok, "rc: {stderr}");
    assert_eq!(
        stdout,
        format!(
            "path: direct — firewall rule in {direct} (does not change client proxy settings)\n\
             entry already present: 10.0.0.5:8443\n\
             gateway 'egresslock-gateway-main' ready (allowlist applied, health verified)\n\
             profile 'main' ready (network egresslock-main, policy verified)\n",
            direct = direct.display()
        )
    );
    assert_eq!(
        stderr,
        format!(
            "{using}\
             note: IPv4 direct pins are included in proxy-env NO_PROXY; recreate running \
             workloads to pick up the new env.\n\
             re-ensuring profile 'main' ...\n",
            using = using_config(&home)
        )
    );
    let _ = fs::remove_dir_all(&home);
}

#[test]
fn direct_disallow_proves_the_kill_and_clears_the_pending_record() {
    let home = tempdir("dd-kill");
    // The pinned world: the conf carries the rule, the witness
    // record carries its resolved set.
    write_pinned_conf(&home);
    let profile = pinned_profile();
    let record_bytes = PinRecord::from_resolved(&profile.direct_rules, &ip_pins()).unwrap();
    seed_state_file(&home, &pin_path(&home, "main"), &record_bytes);
    let env = kit_env(&home);
    let backend = green_lane(
        &home,
        &main_profile(),
        &BTreeMap::new(),
        b"example.org\n",
        b"example.org\n",
    );
    let nft = pinned_nft(&profile, &main_profile());
    nft.install(&backend);
    let (code, stdout, stderr) = run(
        &["disallow", "main", "10.0.0.5:8443", "--direct"],
        &env,
        &backend,
    );
    let conf = profile_conf(&home, "main");
    let direct = direct_allowlist(&home, "main");
    assert_eq!(code, ExitCode::Ok, "rc: {stderr}");
    assert_eq!(
        stdout,
        format!(
            "path: direct — firewall rule in {direct} (does not change client proxy settings)\n\
             created network egresslock-main (10.100.0.0/24)\n\
             started anchor egresslock-anchor-main\n\
             gateway 'egresslock-gateway-main' ready (allowlist applied, health verified)\n\
             profile 'main' ready (network egresslock-main, policy verified)\n\
             removed: 10.0.0.5:8443 from {direct}\n",
            direct = direct.display()
        )
    );
    assert_eq!(
        stderr,
        format!("{}re-ensuring profile 'main' ...\n", using_config(&home))
    );
    // The rule is gone from direct.allowlist (profile.conf was never
    // rewritten), the pending record is cleared (the run's own key
    // left an empty record → unlink), and the pin-free ruleset
    // carries no witness record either (the zero-rule ensure drops
    // it).
    assert_eq!(fs::read(&direct).unwrap(), b"");
    assert_eq!(fs::read(&conf).unwrap(), MAIN_CONF.as_bytes());
    assert!(!pending_path(&home, "main").exists());
    assert!(!pin_path(&home, "main").exists());
    let _ = fs::remove_dir_all(&home);
}

/// EGL-781 R1: a directory-fsync failure on the `<profile>.conf` delete
/// rename (the rename already landed) must record the committed delete
/// so the EXIT-trap replay runs the S1 restore and unwinds
/// `.revoke-pending` instead of silently dropping the revocation record.
#[test]
fn direct_disallow_conf_delete_dirsync_runs_s1_restore_and_unwinds_pending() {
    let home = tempdir("dd-conf-dirsync-s1");
    write_pinned_conf(&home);
    let profile = pinned_profile();
    let record_bytes = PinRecord::from_resolved(&profile.direct_rules, &ip_pins()).unwrap();
    seed_state_file(&home, &pin_path(&home, "main"), &record_bytes);
    let env = kit_env(&home);
    let backend = green_lane(
        &home,
        &main_profile(),
        &BTreeMap::new(),
        b"example.org\n",
        b"example.org\n",
    );
    let nft = pinned_nft(&profile, &main_profile());
    nft.install(&backend);
    let conf = direct_allowlist(&home, "main");
    let pending = pending_path(&home, "main");
    let _clear = ClearInjectedFailures;
    // Fail ONLY the first direct.allowlist-path directory fsync (the
    // delete rename); the preimage restore's fsync succeeds.
    set_dirsync_fail_for_path(Some(&conf), 0, 1);
    let (code, stdout, stderr) = run(
        &["disallow", "main", "10.0.0.5:8443", "--direct"],
        &env,
        &backend,
    );
    assert_eq!(code, ExitCode::FailClosed, "rc: {stderr}");
    // The delete failed before the lane's stdout disclosure.
    assert_eq!(stdout, "");
    // The S1 restore put the byte-exact preimage back and unwound the
    // pending record; the pin witness is untouched and no leftovers.
    assert_eq!(fs::read(&conf).unwrap(), b"10.0.0.5:8443\n");
    assert_eq!(
        fs::read(profile_conf(&home, "main")).unwrap(),
        MAIN_CONF.as_bytes()
    );
    assert!(!pending.exists(), "pending record left behind");
    assert_eq!(fs::read(pin_path(&home, "main")).unwrap(), record_bytes);
    assert_eq!(mutation_leftovers(&home), Vec::<PathBuf>::new());
    assert!(
        stderr.contains(&format!(
            "Error: cannot make the change at '{}' durable (directory fsync failed with error \
             13)\n",
            profile_dir(&home, "main").display()
        )),
        "stderr: {stderr}"
    );
    let restore = "disallow --direct: nothing was revoked — the reinstall failed before the \
                   policy was replaced and the rule was put back — state: rule restored, \
                   ruleset not replaced (the rule is back in the config; the revocation ended \
                   no connection) — next action: fix the underlying failure, then retry: \
                   egresslock disallow main 10.0.0.5:8443 --direct\n";
    assert!(stderr.contains(restore), "stderr: {stderr}");
    assert!(
        !stderr.contains("durability unconfirmed"),
        "stderr: {stderr}"
    );
    let _ = fs::remove_dir_all(&home);
}

/// EGL-781 R2a: a directory-fsync failure on the conf delete AND on the
/// preimage restore must leave the restored rule back on disk, disclose
/// the durability-uncertain restore with its errno (never "config line
/// removed" / "could not be put back"), and keep `.revoke-pending`.
#[test]
fn direct_disallow_conf_and_restore_dirsync_discloses_durability_uncertain() {
    let home = tempdir("dd-conf-dirsync-uncertain");
    write_pinned_conf(&home);
    let profile = pinned_profile();
    let record_bytes = PinRecord::from_resolved(&profile.direct_rules, &ip_pins()).unwrap();
    seed_state_file(&home, &pin_path(&home, "main"), &record_bytes);
    let env = kit_env(&home);
    let backend = green_lane(
        &home,
        &main_profile(),
        &BTreeMap::new(),
        b"example.org\n",
        b"example.org\n",
    );
    let nft = pinned_nft(&profile, &main_profile());
    nft.install(&backend);
    let conf = direct_allowlist(&home, "main");
    let pending = pending_path(&home, "main");
    let _clear = ClearInjectedFailures;
    // Fail the next two direct.allowlist-path directory fsyncs: the
    // delete rename and the preimage restore rename both land, then
    // fail their fsync.
    set_dirsync_fail_for_path(Some(&conf), 0, 2);
    let (code, stdout, stderr) = run(
        &["disallow", "main", "10.0.0.5:8443", "--direct"],
        &env,
        &backend,
    );
    assert_eq!(code, ExitCode::FailClosed, "rc: {stderr}");
    assert_eq!(stdout, "");
    // The restore rename landed (the rule is back on disk) but its
    // durability is unconfirmed; the pending record stays armed.
    assert_eq!(fs::read(&conf).unwrap(), b"10.0.0.5:8443\n");
    assert_eq!(fs::read(&pending).unwrap(), b"10.0.0.5|8443 10.0.0.5\n");
    assert_eq!(fs::read(pin_path(&home, "main")).unwrap(), record_bytes);
    assert_eq!(mutation_leftovers(&home), Vec::<PathBuf>::new());
    let conf_display = conf.display();
    let uncertain = format!(
        "disallow --direct: nothing was revoked — the reinstall failed before the policy was \
         replaced and the rule was put back in {conf_display}, but the parent-directory fsync \
         failed (error 13), so the restore may not survive a crash — state: rule restored \
         (durability unconfirmed — directory fsync failed with error 13), ruleset not replaced \
         (the rule is back in the config; the revocation ended no connection) — next action: \
         inspect {conf_display} before running ensure or retrying: fix the underlying failure, \
         then either retry: egresslock disallow main 10.0.0.5:8443 --direct or clear the pending \
         record: egresslock ensure main\n"
    );
    assert!(stderr.contains(&uncertain), "stderr: {stderr}");
    assert!(
        stderr.contains(
            "disallow --direct: warning: a pending-revocation record is still in place, so a \
             plain 'egresslock ensure main' will finish the revocation if a crash dropped the \
             restored rule (it removes the rule from the firewall and ends the connections the \
             policy no longer allows); if the restored rule survives, the ensure sees it \
             accepted and clears the record without dropping allowed connections. To abort \
             instead, restore the rule first: egresslock allow main 10.0.0.5:8443 --direct\n"
        ),
        "stderr: {stderr}"
    );
    assert!(
        !stderr.contains("could not be put back"),
        "stderr: {stderr}"
    );
    assert!(!stderr.contains("config line removed"), "stderr: {stderr}");
    let _ = fs::remove_dir_all(&home);
}

/// EGL-781 R2b: a post-delete ensure failure whose S1 preimage restore
/// then hits a directory-fsync failure discloses durability-uncertain,
/// leaves the restored rule on disk and keeps `.revoke-pending`.
#[test]
fn direct_disallow_post_delete_ensure_failure_with_restore_dirsync_discloses_uncertain() {
    let home = tempdir("dd-ensure-restore-dirsync");
    write_pinned_conf(&home);
    let profile = pinned_profile();
    let record_bytes = PinRecord::from_resolved(&profile.direct_rules, &ip_pins()).unwrap();
    seed_state_file(&home, &pin_path(&home, "main"), &record_bytes);
    let env = kit_env(&home);
    let conf = direct_allowlist(&home, "main");
    let pending = pending_path(&home, "main");
    let backend = green_lane(
        &home,
        &main_profile(),
        &BTreeMap::new(),
        b"example.org\n",
        b"example.org\n",
    );
    let old_chain = compile_expected_profile_chain(&profile, "podman9", &ip_pins()).unwrap();
    let new_chain =
        compile_expected_profile_chain(&main_profile(), "podman9", &BTreeMap::new()).unwrap();
    let nft = Rc::new(
        Nft::table(&["p_v6deny"], &[])
            .chain("p_main", old_chain)
            .swap_installs(new_chain)
            .fail("-f"),
    );
    nft.install(&backend);
    let _clear = ClearInjectedFailures;
    // Skip the delete's fsync (it succeeds), then fail the restore's
    // fsync after ensure's pre-swap nft install refusal.
    set_dirsync_fail_for_path(Some(&conf), 1, 1);
    let (code, stdout, stderr) = run(
        &["disallow", "main", "10.0.0.5:8443", "--direct"],
        &env,
        &backend,
    );
    assert_eq!(code, ExitCode::FailClosed, "rc: {stderr}");
    assert_eq!(
        stdout,
        format!(
            "path: direct — firewall rule in {} (does not change client proxy settings)\n\
             created network egresslock-main (10.100.0.0/24)\n\
             started anchor egresslock-anchor-main\n",
            conf.display()
        )
    );
    assert!(!stdout.contains("removed:"), "stdout: {stdout}");
    assert_eq!(fs::read(&conf).unwrap(), b"10.0.0.5:8443\n");
    assert_eq!(fs::read(&pending).unwrap(), b"10.0.0.5|8443 10.0.0.5\n");
    assert_eq!(fs::read(pin_path(&home, "main")).unwrap(), record_bytes);
    assert_eq!(mutation_leftovers(&home), Vec::<PathBuf>::new());
    assert!(
        stderr.contains("Error: nft policy install failed for profile 'main'"),
        "stderr: {stderr}"
    );
    let uncertainty = format!(
        "the rule was put back in {}, but the parent-directory fsync failed (error 13)",
        conf.display()
    );
    assert!(stderr.contains(&uncertainty), "stderr: {stderr}");
    assert!(
        stderr.contains(
            "state: rule restored (durability unconfirmed — directory fsync failed with error \
             13), ruleset not replaced"
        ),
        "stderr: {stderr}"
    );
    assert!(
        stderr.contains(
            "disallow --direct: note: the failed reinstall removed containers it had started \
             for profile 'main' — if the profile is not running now, start it again as \
             testuser: egresslock ensure main\n"
        ),
        "stderr: {stderr}"
    );
    assert!(
        !stderr.contains("could not be put back"),
        "stderr: {stderr}"
    );
    assert!(!stderr.contains("config line removed"), "stderr: {stderr}");
    let _ = fs::remove_dir_all(&home);
}

/// EGL-781 R3: a directory-fsync failure on the `.revoke-pending` write
/// (the rename already landed) must arm the pending unwind before the
/// failure replay so the renamed record is rewound/removed cleanly,
/// leaving the conf untouched.
#[test]
fn direct_disallow_pending_write_dirsync_rewinds_the_record_cleanly() {
    let home = tempdir("dd-pending-dirsync-rewind");
    write_pinned_conf(&home);
    let profile = pinned_profile();
    let record_bytes = PinRecord::from_resolved(&profile.direct_rules, &ip_pins()).unwrap();
    seed_state_file(&home, &pin_path(&home, "main"), &record_bytes);
    let env = kit_env(&home);
    let backend = green_lane(
        &home,
        &main_profile(),
        &BTreeMap::new(),
        b"example.org\n",
        b"example.org\n",
    );
    let nft = pinned_nft(&profile, &main_profile());
    nft.install(&backend);
    let conf = profile_conf(&home, "main");
    let pending = pending_path(&home, "main");
    let _clear = ClearInjectedFailures;
    // Fail ONLY the pending-record path's first directory fsync; the
    // rewind removes the fresh record without another atomic write.
    set_dirsync_fail_for_path(Some(&pending), 0, 1);
    let (code, stdout, stderr) = run(
        &["disallow", "main", "10.0.0.5:8443", "--direct"],
        &env,
        &backend,
    );
    assert_eq!(code, ExitCode::FailClosed, "rc: {stderr}");
    assert_eq!(stdout, "");
    // The conf and pin witness are untouched; the landed pending record
    // was rewound (fresh entry → empty → unlinked).
    assert_eq!(fs::read(&conf).unwrap(), PIN_CONF.as_bytes());
    assert!(!pending.exists(), "pending record left behind");
    assert_eq!(fs::read(pin_path(&home, "main")).unwrap(), record_bytes);
    assert_eq!(mutation_leftovers(&home), Vec::<PathBuf>::new());
    assert!(
        stderr.contains(&format!(
            "Error: cannot record the pending revocation for profile 'main' ({}): the rule \
             10.0.0.5:8443 was not removed and the firewall was not changed — check the account \
             state directory, then retry: egresslock disallow main 10.0.0.5:8443 --direct\n",
            pending.display()
        )),
        "stderr: {stderr}"
    );
    assert!(!stderr.contains("durability"), "stderr: {stderr}");
    assert!(!stderr.contains("re-ensuring profile"), "stderr: {stderr}");
    let _ = fs::remove_dir_all(&home);
}

/// EGL-781 R4: a persistent confdir fsync failure arms both post-rename
/// `DirSync` injections in one `disallow --direct` run (the
/// `.revoke-pending` write and the `<profile>.conf` delete). The
/// pending-record write runs first, so its landed rename fails at the
/// fsync, the pre-delete replay rewinds the record, and the conf delete
/// is never reached: rc 1, conf byte-exact, pending record gone, pin
/// witness unchanged, zero leftovers. Nothing is double-unwound or
/// stranded.
#[test]
fn direct_disallow_paired_pending_and_conf_dirsync_stays_fail_closed() {
    let home = tempdir("dd-paired-dirsync");
    write_pinned_conf(&home);
    let profile = pinned_profile();
    let record_bytes = PinRecord::from_resolved(&profile.direct_rules, &ip_pins()).unwrap();
    seed_state_file(&home, &pin_path(&home, "main"), &record_bytes);
    let env = kit_env(&home);
    let backend = green_lane(
        &home,
        &main_profile(),
        &BTreeMap::new(),
        b"example.org\n",
        b"example.org\n",
    );
    let nft = pinned_nft(&profile, &main_profile());
    nft.install(&backend);
    let conf = profile_conf(&home, "main");
    let pending = pending_path(&home, "main");
    let _clear = ClearInjectedFailures;
    // A persistent parent-directory fsync failure covers every atomic
    // write in this run — both the pending-record write and the conf
    // delete rename land and then fail their fsync.
    set_dirsync_fails(true);
    let (code, stdout, stderr) = run(
        &["disallow", "main", "10.0.0.5:8443", "--direct"],
        &env,
        &backend,
    );
    assert_eq!(code, ExitCode::FailClosed, "rc: {stderr}");
    assert_eq!(stdout, "");
    assert_eq!(fs::read(&conf).unwrap(), PIN_CONF.as_bytes());
    assert!(!pending.exists(), "pending record left behind");
    assert_eq!(fs::read(pin_path(&home, "main")).unwrap(), record_bytes);
    assert_eq!(mutation_leftovers(&home), Vec::<PathBuf>::new());
    assert!(
        stderr.contains(&format!(
            "Error: cannot record the pending revocation for profile 'main' ({}): the rule \
             10.0.0.5:8443 was not removed and the firewall was not changed — check the account \
             state directory, then retry: egresslock disallow main 10.0.0.5:8443 --direct\n",
            pending.display()
        )),
        "stderr: {stderr}"
    );
    assert!(!stderr.contains("nothing was revoked"), "stderr: {stderr}");
    assert!(!stderr.contains("durability"), "stderr: {stderr}");
    assert!(!stderr.contains("re-ensuring profile"), "stderr: {stderr}");
    let _ = fs::remove_dir_all(&home);
}

/// EGL-781 R3 control: non-`DirSync` failures on the pending-record
/// write (`TempWrite`, `RenameFailed`, both pre-rename) keep the
/// existing behavior — the conf is untouched and no pending record
/// exists or is armed.
#[test]
fn direct_disallow_pending_write_pre_rename_failure_leaves_conf_untouched() {
    let home = tempdir("dd-pending-pre-rename");
    write_pinned_conf(&home);
    let profile = pinned_profile();
    let record_bytes = PinRecord::from_resolved(&profile.direct_rules, &ip_pins()).unwrap();
    seed_state_file(&home, &pin_path(&home, "main"), &record_bytes);
    let env = kit_env(&home);
    let backend = green_lane(
        &home,
        &main_profile(),
        &BTreeMap::new(),
        b"example.org\n",
        b"example.org\n",
    );
    let nft = pinned_nft(&profile, &main_profile());
    nft.install(&backend);
    let conf = profile_conf(&home, "main");
    let pending = pending_path(&home, "main");
    for inject in [
        (set_temp_write_fails as fn(bool), "TempWrite"),
        (set_rename_fails as fn(bool), "RenameFailed"),
    ] {
        let _clear = ClearInjectedFailures;
        inject.0(true);
        let (code, stdout, stderr) = run(
            &["disallow", "main", "10.0.0.5:8443", "--direct"],
            &env,
            &backend,
        );
        assert_eq!(code, ExitCode::FailClosed, "{} rc: {stderr}", inject.1);
        assert_eq!(stdout, "", "{} stdout", inject.1);
        assert_eq!(
            fs::read(&conf).unwrap(),
            PIN_CONF.as_bytes(),
            "{}",
            inject.1
        );
        assert!(!pending.exists(), "{} pending record left behind", inject.1);
        assert_eq!(
            fs::read(pin_path(&home, "main")).unwrap(),
            record_bytes,
            "{}",
            inject.1
        );
        assert_eq!(
            mutation_leftovers(&home),
            Vec::<PathBuf>::new(),
            "{}",
            inject.1
        );
        assert!(
            stderr.contains(&format!(
                "Error: cannot record the pending revocation for profile 'main' ({}): the rule \
                 10.0.0.5:8443 was not removed and the firewall was not changed — check the \
                 account state directory, then retry: egresslock disallow main 10.0.0.5:8443 \
                 --direct\n",
                pending.display()
            )),
            "{} stderr: {stderr}",
            inject.1
        );
        assert!(
            !stderr.contains("durability"),
            "{} stderr: {stderr}",
            inject.1
        );
        assert!(
            !stderr.contains("re-ensuring profile"),
            "{} stderr: {stderr}",
            inject.1
        );
    }
    let _ = fs::remove_dir_all(&home);
}

/// EGL-757 P2.3 (EGL-731 F3): a direct `disallow` whose step-9 flush
/// is proven (`PostSwapFlushProven`) but whose gateway step then fails
/// keeps the conf removal, the `.revoke-pending` record and `.pins`,
/// and discloses the unverified revocation with the shared tail.
#[test]
fn direct_disallow_post_swap_flush_proven_keeps_the_removal_and_discloses() {
    let home = tempdir("dd-flush-proven");
    write_pinned_conf(&home);
    let profile = pinned_profile();
    let record_bytes = PinRecord::from_resolved(&profile.direct_rules, &ip_pins()).unwrap();
    seed_state_file(&home, &pin_path(&home, "main"), &record_bytes);
    let env = kit_env(&home);
    let conf = direct_allowlist(&home, "main");
    let pending = pending_path(&home, "main");
    // The gateway health wait fails AFTER the step-9 flush proof, so
    // the lane is at PostSwapFlushProven (not the f1-ii half state).
    let backend = green_lane_with_rt(
        &home,
        &main_profile(),
        &BTreeMap::new(),
        b"example.org\n",
        b"example.org\n",
        Rt::new().gw_unhealthy(),
    );
    let nft = pinned_nft(&profile, &main_profile());
    nft.install(&backend);
    let (code, stdout, stderr) = run(
        &["disallow", "main", "10.0.0.5:8443", "--direct"],
        &env,
        &backend,
    );
    assert_eq!(code, ExitCode::FailClosed, "rc: {stderr}");
    assert_eq!(
        stdout,
        format!(
            "path: direct — firewall rule in {} (does not change client proxy settings)\n\
             created network egresslock-main (10.100.0.0/24)\n\
             started anchor egresslock-anchor-main\n",
            conf.display()
        )
    );
    assert!(!stdout.contains("removed:"), "stdout: {stdout}");
    // The conf line is gone and the pending record stays. The
    // committed zero-rule install already dropped the pin witness
    // (the `.pins` commit is step 9's, before the step-10 failure).
    assert_eq!(fs::read(&conf).unwrap(), b"");
    assert_eq!(
        fs::read(profile_conf(&home, "main")).unwrap(),
        MAIN_CONF.as_bytes()
    );
    assert_eq!(fs::read(&pending).unwrap(), b"10.0.0.5|8443 10.0.0.5\n");
    assert!(
        !pin_path(&home, "main").exists(),
        "the committed zero-rule install drops the pin record"
    );
    // The gateway refusal precedes the exact PostSwapFlushProven
    // sentence and its shared drop-unauthorized tail.
    let error_at = stderr
        .find(
            "Error: gateway container 'egresslock-gateway-main' did not become healthy (proxy \
             not answering on 3128)",
        )
        .expect("the gateway health refusal names its key");
    let disclosure = "disallow --direct: the revocation is unverified — the config line is \
                      removed and the firewall was swapped, but the policy was not verified, so \
                      the rule may still be in the firewall and the connections this run could \
                      observe are not proven ended — state: conf line removed, ruleset swapped \
                      but not verified, gateway not verified; next action: fix the failure above, \
                      then run as testuser: egresslock ensure main\nif a connection the policy no \
                      longer allows is believed to have survived, end it after that ensure with a \
                      command that drops the connections on port 8443 the policy no longer \
                      allows, keeps the connections the policy still allows, then checks none \
                      remain (safe to run again): run as testuser: egresslock drop-unauthorized \
                      main 8443\n";
    assert!(stderr.contains(disclosure), "stderr: {stderr}");
    assert!(
        error_at < stderr.find(disclosure).expect("flush-proven line"),
        "stderr: {stderr}"
    );
    let _ = fs::remove_dir_all(&home);
}

/// EGL-757 P2.4 (EGL-731 F3): a direct `disallow` whose policy verify
/// succeeds but whose post-verification confirmation fails keeps the
/// conf removal, the `.revoke-pending` record and `.pins`, and
/// discloses the verified-but-unconfirmed revocation. The conntrack
/// knob fails the 7th `-L` read — the first read of the step-11a
/// confirmation (step 9 uses reads 1-6 and passes).
#[test]
fn direct_disallow_post_swap_policy_verified_keeps_the_removal_and_discloses() {
    let home = tempdir("dd-policy-verified");
    write_pinned_conf(&home);
    let profile = pinned_profile();
    let record_bytes = PinRecord::from_resolved(&profile.direct_rules, &ip_pins()).unwrap();
    seed_state_file(&home, &pin_path(&home, "main"), &record_bytes);
    let env = kit_env(&home);
    let conf = direct_allowlist(&home, "main");
    let pending = pending_path(&home, "main");
    let backend = green_lane(
        &home,
        &main_profile(),
        &BTreeMap::new(),
        b"example.org\n",
        b"example.org\n",
    );
    // Replace the green nft seam with one whose conntrack reads can
    // refuse once (the nft answers stay identical to `pinned_nft`).
    let old_chain = compile_expected_profile_chain(&profile, "podman9", &ip_pins()).unwrap();
    let new_chain =
        compile_expected_profile_chain(&main_profile(), "podman9", &BTreeMap::new()).unwrap();
    let nft = Rc::new(
        Nft::table(&["p_v6deny"], &[])
            .chain("p_main", old_chain)
            .swap_installs(new_chain)
            .conntrack_read_fails_at(7),
    );
    nft.install(&backend);
    let (code, stdout, stderr) = run(
        &["disallow", "main", "10.0.0.5:8443", "--direct"],
        &env,
        &backend,
    );
    assert_eq!(code, ExitCode::FailClosed, "rc: {stderr}");
    assert_eq!(
        stdout,
        format!(
            "path: direct — firewall rule in {} (does not change client proxy settings)\n\
             created network egresslock-main (10.100.0.0/24)\n\
             started anchor egresslock-anchor-main\n",
            conf.display()
        )
    );
    assert!(!stdout.contains("removed:"), "stdout: {stdout}");
    // The conf line is gone and the pending record stays byte-exact
    // (the confirmation failed before its clear); the step-7
    // zero-rule install already dropped the pin witness.
    assert_eq!(fs::read(&conf).unwrap(), b"");
    assert_eq!(
        fs::read(profile_conf(&home, "main")).unwrap(),
        MAIN_CONF.as_bytes()
    );
    assert_eq!(fs::read(&pending).unwrap(), b"10.0.0.5|8443 10.0.0.5\n");
    assert!(
        !pin_path(&home, "main").exists(),
        "the committed zero-rule install drops the pin record"
    );
    // The exact PostSwapPolicyVerified sentence follows its own
    // failure key and carries the shared tail.
    let disclosure = "disallow --direct: the revocation is unconfirmed — the rule is out of the \
                      firewall and the policy is verified, but this run did not prove the \
                      connections it could observe were ended — state: conf line removed, \
                      ruleset swapped and policy verified, gateway not verified; next action: fix \
                      the failure above, then run as testuser: egresslock ensure main\nif a \
                      connection the policy no longer allows is believed to have survived, end \
                      it after that ensure with a command that drops the connections on port 8443 \
                      the policy no longer allows, keeps the connections the policy still \
                      allows, then checks none remain (safe to run again): run as testuser: \
                      egresslock drop-unauthorized main 8443\n";
    assert!(stderr.contains(disclosure), "stderr: {stderr}");
    // The confirmation's read refusal is the failure above.
    assert!(
        stderr.contains("conntrack"),
        "stderr names the confirmation failure: {stderr}"
    );
    let _ = fs::remove_dir_all(&home);
}

/// EGL-731 leg 3: a direct `disallow` whose reinstall refuses the
/// literal `nft -f -` swap (the `PreSwap` install failure) must run
/// the S1 restore — the conf pre-image back byte-exact, this run's
/// `.revoke-pending` entry unwound, `.pins` untouched, no leftovers,
/// and the S1 disclosure plus the direct anchor note.
#[test]
fn direct_disallow_pre_swap_install_failure_restores_the_rule_and_discloses() {
    let home = tempdir("dd-pre-swap");
    write_pinned_conf(&home);
    let profile = pinned_profile();
    let record_bytes = PinRecord::from_resolved(&profile.direct_rules, &ip_pins()).unwrap();
    seed_state_file(&home, &pin_path(&home, "main"), &record_bytes);
    let env = kit_env(&home);
    let conf = direct_allowlist(&home, "main");
    let pending = pending_path(&home, "main");
    // The re-ensure sees the rule-free conf (the only rule was
    // revoked).
    let backend = green_lane(
        &home,
        &main_profile(),
        &BTreeMap::new(),
        b"example.org\n",
        b"example.org\n",
    );
    let old_chain = compile_expected_profile_chain(&profile, "podman9", &ip_pins()).unwrap();
    let new_chain =
        compile_expected_profile_chain(&main_profile(), "podman9", &BTreeMap::new()).unwrap();
    let nft = Rc::new(
        Nft::table(&["p_v6deny"], &[])
            .chain("p_main", old_chain)
            .swap_installs(new_chain)
            .fail("-f"),
    );
    nft.install(&backend);
    let (code, stdout, stderr) = run(
        &["disallow", "main", "10.0.0.5:8443", "--direct"],
        &env,
        &backend,
    );
    assert_eq!(code, ExitCode::FailClosed, "rc: {stderr}");
    assert_eq!(
        stdout,
        format!(
            "path: direct — firewall rule in {} (does not change client proxy settings)\n\
             created network egresslock-main (10.100.0.0/24)\n\
             started anchor egresslock-anchor-main\n",
            conf.display()
        )
    );
    assert!(!stdout.contains("removed:"), "stdout: {stdout}");
    // The S1 restore: the pre-image back byte-exact, the pending
    // record unwound (unlinked), the witness untouched.
    assert_eq!(fs::read(&conf).unwrap(), b"10.0.0.5:8443\n");
    assert_eq!(
        fs::read(profile_conf(&home, "main")).unwrap(),
        MAIN_CONF.as_bytes()
    );
    assert!(!pending.exists(), "pending record left behind");
    assert_eq!(fs::read(pin_path(&home, "main")).unwrap(), record_bytes);
    assert_eq!(mutation_leftovers(&home), Vec::<PathBuf>::new());
    // The stable install key precedes the full S1 sentence and the
    // direct anchor note.
    let error_at = stderr
        .find("Error: nft policy install failed for profile 'main'")
        .expect("the PreSwap refusal names its key");
    let restore = "disallow --direct: nothing was revoked — the reinstall failed before the \
                   policy was replaced and the rule was put back — state: rule restored, \
                   ruleset not replaced (the rule is back in the config; the revocation ended \
                   no connection) — next action: fix the underlying failure, then retry: \
                   egresslock disallow main 10.0.0.5:8443 --direct\n";
    assert!(stderr.contains(restore), "stderr: {stderr}");
    let note = "disallow --direct: note: the failed reinstall removed containers it had started \
                for profile 'main' — if the profile is not running now, start it again as \
                testuser: egresslock ensure main\n";
    assert!(stderr.contains(note), "stderr: {stderr}");
    assert!(
        error_at < stderr.find(restore).expect("S1 line"),
        "stderr: {stderr}"
    );
    let _ = fs::remove_dir_all(&home);
}

/// EGL-731 leg 4: a direct `disallow` whose swap commits but whose
/// readback cannot prove the installed pins (the
/// `SwappedPinsUncommitted` install failure) must keep the conf
/// removal, the `.revoke-pending` record and `.pins`, and disclose
/// the half-done f1-ii state.
#[test]
fn direct_disallow_post_swap_install_failure_keeps_the_removal_and_discloses() {
    let home = tempdir("dd-post-swap");
    write_two_pin_conf(&home);
    let profile = two_pin_profile();
    let record_bytes = PinRecord::from_resolved(&profile.direct_rules, &two_ip_pins()).unwrap();
    seed_state_file(&home, &pin_path(&home, "main"), &record_bytes);
    let env = kit_env(&home);
    let conf = direct_allowlist(&home, "main");
    let pending = pending_path(&home, "main");
    // The re-ensure sees the one-rule conf (10.0.0.5 stays).
    let backend = green_lane(
        &home,
        &pinned_profile(),
        &ip_pins(),
        b"example.org\n",
        b"example.org\n",
    );
    // The swap "succeeds" but keeps the OLD two-accept chain, so the
    // one-rule install's readback sees 2 accepts against 1 expected.
    let old_chain = compile_expected_profile_chain(&profile, "podman9", &two_ip_pins()).unwrap();
    let nft = Rc::new(
        Nft::table(&["p_v6deny"], &[])
            .chain("p_main", old_chain.clone())
            .swap_installs(old_chain),
    );
    nft.install(&backend);
    let (code, stdout, stderr) = run(
        &["disallow", "main", "10.0.0.6:8443", "--direct"],
        &env,
        &backend,
    );
    assert_eq!(code, ExitCode::FailClosed, "rc: {stderr}");
    assert_eq!(
        stdout,
        format!(
            "path: direct — firewall rule in {} (does not change client proxy settings)\n\
             created network egresslock-main (10.100.0.0/24)\n\
             started anchor egresslock-anchor-main\n",
            conf.display()
        )
    );
    assert!(!stdout.contains("removed:"), "stdout: {stdout}");
    // The half-done state: the revoked line is out of the conf, the
    // pending record and the pre-run witness stay byte-exact.
    assert_eq!(fs::read(&conf).unwrap(), b"10.0.0.5:8443\n");
    assert_eq!(
        fs::read(profile_conf(&home, "main")).unwrap(),
        MAIN_CONF.as_bytes()
    );
    assert_eq!(fs::read(&pending).unwrap(), b"10.0.0.6|8443 10.0.0.6\n");
    assert_eq!(fs::read(pin_path(&home, "main")).unwrap(), record_bytes);
    assert_eq!(mutation_leftovers(&home), Vec::<PathBuf>::new());
    // The stable pin-readback key precedes the f1-ii disclosure; the
    // pin-record line itself is EGL-737's wording, deliberately
    // unpinned here.
    let error_at = stderr
        .find(
            "Error: cannot record the installed pins for profile 'main' (conf entries consume 1 \
             pin accepts, chain has 2",
        )
        .expect("the SwappedPinsUncommitted refusal names its key");
    let disclosure = "disallow --direct: the revocation is only half done — the rule is out of \
                      the firewall, but the connections that were open were not ended — state: \
                      conf line removed, ruleset swapped, conntrack not proven clean; next \
                      action: end the leftover connections: egresslock drop-unauthorized main \
                      8443 (drops the connections on port 8443 the policy no longer allows, \
                      keeps the connections the policy still allows, then checks none remain; \
                      safe to run again)\n";
    assert!(stderr.contains(disclosure), "stderr: {stderr}");
    assert!(
        error_at < stderr.find(disclosure).expect("f1-ii line"),
        "stderr: {stderr}"
    );
    let _ = fs::remove_dir_all(&home);
}

#[test]
fn direct_disallow_refuses_every_gate_before_any_mutation() {
    // (a) EGL-539-D1: a symlinked conf is refused by name with its
    //     fix line, before the probe or any record.
    {
        let home = tempdir("dd-symlink");
        let pdir = profile_dir(&home, "main");
        fs::create_dir_all(&pdir).unwrap();
        fs::write(pdir.join("profile.conf"), MAIN_CONF).unwrap();
        let target = pdir.join("real-allowlist");
        fs::write(&target, b"10.0.0.5:8443\n").unwrap();
        let link = direct_allowlist(&home, "main");
        symlink(&target, &link).unwrap();
        let env = kit_env(&home);
        let backend = MockBackend::new();
        let nft = Rc::new(Nft::absent());
        nft.install(&backend);
        let (code, stdout, stderr) = run(
            &["disallow", "main", "10.0.0.5:8443", "--direct"],
            &env,
            &backend,
        );
        assert_eq!(code, ExitCode::Usage);
        assert!(stdout.is_empty());
        assert_eq!(
            stderr,
            format!(
                "{using}Error: direct allowlist '{link}' is a symbolic link, not a regular \
                 file; refusing (fail closed)\n",
                using = using_config(&home),
                link = link.display()
            )
        );
        assert_eq!(fs::read(&link).unwrap(), b"10.0.0.5:8443\n");
        assert_eq!(fs::read(&target).unwrap(), b"10.0.0.5:8443\n");
        let _ = fs::remove_dir_all(&home);
    }
    // (b) EGL-679 F1: the conntrack probe fails rc 3 — the refusal
    //     carries the flow-severance line and the install hint,
    //     nothing is mutated, no record exists.
    {
        let home = tempdir("dd-probe");
        write_pinned_conf(&home);
        fs::write(proxy_allowlist(&home, "main"), b"example.org\n").unwrap();
        let profile = pinned_profile();
        let record_bytes = PinRecord::from_resolved(&profile.direct_rules, &ip_pins()).unwrap();
        seed_state_file(&home, &pin_path(&home, "main"), &record_bytes);
        let env = kit_env(&home);
        let backend = MockBackend::new();
        let nft = Rc::new(Nft::table(&["p_v6deny", "p_main"], &[]).fail("-C"));
        nft.install(&backend);
        let (code, stdout, stderr) = run(
            &["disallow", "main", "10.0.0.5:8443", "--direct"],
            &env,
            &backend,
        );
        assert_eq!(code, ExitCode::FailClosed);
        assert!(stdout.is_empty());
        assert_eq!(
            stderr,
            format!(
                "{using}Error: conntrack probe failed in the rootless netns (rc=1): mock nft \
                 refusal\n  disallow --direct must prove flow severance after the revocation; \
                 nothing was changed.\n  Install the tool and retry: sudo apt install conntrack\n",
                using = using_config(&home)
            )
        );
        // EGL-139-D2/R2: the conf is untouched and no pending record
        // was written.
        assert_eq!(
            fs::read(profile_conf(&home, "main")).unwrap(),
            PIN_CONF.as_bytes()
        );
        assert!(!pending_path(&home, "main").exists());
        let _ = fs::remove_dir_all(&home);
    }
    // (c) The absent-rule no-op: rc 1, nothing touched.
    {
        let home = tempdir("dd-absent");
        write_conf(&home, "main", MAIN_CONF);
        fs::write(proxy_allowlist(&home, "main"), b"example.org\n").unwrap();
        let env = kit_env(&home);
        let backend = MockBackend::new();
        let nft = Rc::new(Nft::absent());
        nft.install(&backend);
        let (code, stdout, stderr) =
            run(&["disallow-host", "main", "10.0.0.5:8443"], &env, &backend);
        assert_eq!(code, ExitCode::FailClosed);
        assert!(stdout.is_empty());
        assert_eq!(
            stderr,
            format!(
                "{}Error: rule not present in profile 'main': 10.0.0.5:8443 (direct path)\n",
                using_config(&home)
            )
        );
        let _ = fs::remove_dir_all(&home);
    }
}

// --- EGL-783: broken-pipe isolation across allow/disallow -------------

/// EGL-783 R2 (proxy allow): a broken stdout (`added:`) or stderr
/// (`note: port` / `re-ensuring`) after the allowlist rewrite must
/// still run and converge the warm re-ensure, propagate the lost
/// output as `Err(BrokenPipe)` (rc 1), and keep the mutation.
#[test]
fn allow_proxy_post_mutation_broken_pipe_still_re_ensures() {
    for (i, (stdout_prefix, stderr_prefix)) in [
        (Some("added:"), None),
        (None, Some("note: port")),
        (None, Some("re-ensuring profile")),
    ]
    .into_iter()
    .enumerate()
    {
        let home = tempdir(&format!("al-epipe-post-{i}"));
        write_conf(&home, "main", MAIN_CONF);
        let env = kit_env(&home);
        let backend = green_lane(
            &home,
            &main_profile(),
            &BTreeMap::new(),
            b"service.example:443\n",
            b"service.example:443\napi.example:8443\n",
        );
        let mut stdout = BrokenPipeSink::new(match stdout_prefix {
            Some(prefix) => PipeCut::OnPrefix(prefix),
            None => PipeCut::AfterNewlines(usize::MAX),
        });
        let mut stderr = BrokenPipeSink::new(match stderr_prefix {
            Some(prefix) => PipeCut::OnPrefix(prefix),
            None => PipeCut::AfterNewlines(usize::MAX),
        });
        let err = run_with_sinks(
            &["allow", "main", "api.example:8443"],
            &env,
            &backend,
            &mut stderr,
            &mut stdout,
        )
        .expect_err("a lost post-mutation line must report rc 1");
        assert_eq!(err.kind(), std::io::ErrorKind::BrokenPipe);
        let src = proxy_allowlist(&home, "main");
        assert_eq!(
            fs::read(&src).unwrap(),
            b"service.example:443\napi.example:8443\n",
            "the rewrite must stay committed"
        );
        let calls = backend.calls();
        assert!(
            calls.iter().any(|c| c.contains("egl515-reload")),
            "the warm re-ensure must still run: {calls:?}"
        );
        assert!(
            stdout.text().contains("profile 'main' ready"),
            "the re-ensure must still reach ready: {}",
            stdout.text()
        );
        let _ = fs::remove_dir_all(&home);
    }
}

/// EGL-783 R2 (proxy allow no-op): the `AlreadyPresent` branch's
/// `entry already present:` write is also post-decision and deferred.
#[test]
fn allow_proxy_already_present_broken_pipe_still_re_ensures() {
    let home = tempdir("al-epipe-noop");
    write_conf(&home, "main", MAIN_CONF);
    let env = kit_env(&home);
    let backend = green_lane(
        &home,
        &main_profile(),
        &BTreeMap::new(),
        b"example.com\napi.example:8443\n",
        b"example.com\napi.example:8443\n",
    );
    let mut stdout = BrokenPipeSink::new(PipeCut::OnPrefix("entry already present"));
    let mut stderr: Vec<u8> = Vec::new();
    let err = run_with_sinks(
        &["allow", "main", "example.com"],
        &env,
        &backend,
        &mut stderr,
        &mut stdout,
    )
    .expect_err("a lost already-present line must report rc 1");
    assert_eq!(err.kind(), std::io::ErrorKind::BrokenPipe);
    let calls = backend.calls();
    assert!(
        calls.iter().any(|c| c.contains("egl515-reload")),
        "the warm re-ensure must still run: {calls:?}"
    );
    assert!(
        stdout.text().contains("profile 'main' ready"),
        "the re-ensure must still reach ready: {}",
        stdout.text()
    );
    let _ = fs::remove_dir_all(&home);
}

/// EGL-783 R4/F1 (proxy allow warning): a broken stderr on the S3
/// stage-cleanup warning is deferred too — the warm re-ensure still
/// runs and reaches ready, and the lost output reports rc 1.
#[test]
fn allow_proxy_cleanup_warning_broken_pipe_still_re_ensures() {
    let home = tempdir("al-epipe-warning");
    write_conf(&home, "main", MAIN_CONF);
    let env = kit_env(&home);
    let backend = green_lane(
        &home,
        &main_profile(),
        &BTreeMap::new(),
        b"example.com\n",
        b"example.com\napi.example:8443\n",
    );
    let _clear = ClearInjectedFailures;
    set_stage_cleanup_fails(true);
    let mut stdout: Vec<u8> = Vec::new();
    let mut stderr = BrokenPipeSink::new(PipeCut::OnPrefix("warning:"));
    let err = run_with_sinks(
        &["allow", "main", "api.example:8443"],
        &env,
        &backend,
        &mut stderr,
        &mut stdout,
    )
    .expect_err("a lost warning line must report rc 1");
    assert_eq!(err.kind(), std::io::ErrorKind::BrokenPipe);
    let src = proxy_allowlist(&home, "main");
    assert_eq!(
        fs::read(&src).unwrap(),
        b"example.com\napi.example:8443\n",
        "the rewrite must stay committed"
    );
    let leftovers = mutation_leftovers(&home);
    assert!(
        leftovers
            .iter()
            .all(|path| path.to_string_lossy().contains(".egresslock-stage.")),
        "only the unremovable stage dir may remain: {leftovers:?}"
    );
    let calls = backend.calls();
    assert!(
        calls.iter().any(|c| c.contains("egl515-reload")),
        "the warm re-ensure must still run: {calls:?}"
    );
    let stdout = String::from_utf8(stdout).unwrap();
    assert!(
        stdout.contains("profile 'main' ready"),
        "the re-ensure must still reach ready: {stdout}"
    );
    for path in leftovers {
        let _ = fs::remove_dir_all(path);
    }
    let _ = fs::remove_dir_all(&home);
}

/// EGL-783 P2/D1/F4 (proxy allow): a converged `ensure_profile` whose
/// closing ready write returns `Err(BrokenPipe)` must report it (rc 1)
/// and the warm re-ensure must still have run and converged.
#[test]
fn allow_proxy_converged_ensure_io_error_still_re_ensures() {
    let home = tempdir("al-epipe-ensure-err");
    write_conf(&home, "main", MAIN_CONF);
    let env = kit_env(&home);
    let backend = green_lane(
        &home,
        &main_profile(),
        &BTreeMap::new(),
        b"service.example:443\n",
        b"service.example:443\napi.example:8443\n",
    );
    let mut stdout = BrokenPipeSink::new(PipeCut::OnPrefix("gateway '"));
    let mut stderr: Vec<u8> = Vec::new();
    let err = run_with_sinks(
        &["allow", "main", "api.example:8443"],
        &env,
        &backend,
        &mut stderr,
        &mut stdout,
    )
    .expect_err("the lost ready line must report rc 1");
    assert_eq!(err.kind(), std::io::ErrorKind::BrokenPipe);
    let src = proxy_allowlist(&home, "main");
    assert_eq!(
        fs::read(&src).unwrap(),
        b"service.example:443\napi.example:8443\n",
        "the rewrite must stay committed"
    );
    let calls = backend.calls();
    assert!(
        calls.iter().any(|c| c.contains("egl515-reload")),
        "the warm re-ensure must still run: {calls:?}"
    );
    assert!(
        stdout.text().contains("added: api.example:8443 to"),
        "the added line before the ready write must still land: {}",
        stdout.text()
    );
    let _ = fs::remove_dir_all(&home);
}

/// EGL-783 R2 (direct allow): a broken stdout (`added:`) or stderr
/// (`note: IPv4` / `re-ensuring`) after the conf rewrite must still
/// re-ensure and return `Err(BrokenPipe)`.
#[test]
fn direct_allow_post_mutation_broken_pipe_still_re_ensures() {
    for (i, (stdout_prefix, stderr_prefix)) in [
        (Some("added:"), None),
        (None, Some("note: IPv4")),
        (None, Some("re-ensuring profile")),
    ]
    .into_iter()
    .enumerate()
    {
        let home = tempdir(&format!("da-epipe-post-{i}"));
        write_conf(&home, "main", MAIN_CONF);
        let env = kit_env(&home);
        let backend = green_lane(
            &home,
            &pinned_profile(),
            &ip_pins(),
            b"example.org\n",
            b"example.org\n",
        );
        let mut stdout = BrokenPipeSink::new(match stdout_prefix {
            Some(prefix) => PipeCut::OnPrefix(prefix),
            None => PipeCut::AfterNewlines(usize::MAX),
        });
        let mut stderr = BrokenPipeSink::new(match stderr_prefix {
            Some(prefix) => PipeCut::OnPrefix(prefix),
            None => PipeCut::AfterNewlines(usize::MAX),
        });
        let err = run_with_sinks(
            &["allow", "main", "10.0.0.5:8443", "--direct"],
            &env,
            &backend,
            &mut stderr,
            &mut stdout,
        )
        .expect_err("a lost post-mutation line must report rc 1");
        assert_eq!(err.kind(), std::io::ErrorKind::BrokenPipe);
        let direct = direct_allowlist(&home, "main");
        assert_eq!(
            fs::read(&direct).unwrap(),
            b"10.0.0.5:8443\n",
            "the inserted rule must stay committed"
        );
        assert_eq!(
            fs::read(profile_conf(&home, "main")).unwrap(),
            MAIN_CONF.as_bytes(),
            "profile.conf must never be rewritten"
        );
        assert!(
            stdout.text().contains("profile 'main' ready"),
            "the re-ensure must still reach ready: {}",
            stdout.text()
        );
        let _ = fs::remove_dir_all(&home);
    }
}

/// EGL-783 R2 (direct allow no-op): the `AlreadyPresent` branch's
/// `entry already present:` write is deferred too.
#[test]
fn direct_allow_already_present_broken_pipe_still_re_ensures() {
    let home = tempdir("da-epipe-noop");
    write_pinned_conf(&home);
    let env = kit_env(&home);
    let backend = green_lane(
        &home,
        &pinned_profile(),
        &ip_pins(),
        b"example.org\n",
        b"example.org\n",
    );
    let mut stdout = BrokenPipeSink::new(PipeCut::OnPrefix("entry already present"));
    let mut stderr: Vec<u8> = Vec::new();
    let err = run_with_sinks(
        &["allow", "main", "10.0.0.5:8443", "--direct"],
        &env,
        &backend,
        &mut stderr,
        &mut stdout,
    )
    .expect_err("a lost already-present line must report rc 1");
    assert_eq!(err.kind(), std::io::ErrorKind::BrokenPipe);
    assert_eq!(
        fs::read(profile_conf(&home, "main")).unwrap(),
        PIN_CONF.as_bytes()
    );
    assert!(
        stdout.text().contains("profile 'main' ready"),
        "the re-ensure must still reach ready: {}",
        stdout.text()
    );
    let _ = fs::remove_dir_all(&home);
}

/// EGL-783 P2/D1/F4 (direct allow): a converged `ensure_profile`
/// whose closing ready write returns `Err(BrokenPipe)` must report it
/// (rc 1) and the re-ensure must still have run and converged.
#[test]
fn direct_allow_converged_ensure_io_error_still_re_ensures() {
    let home = tempdir("da-epipe-ensure-err");
    write_conf(&home, "main", MAIN_CONF);
    let env = kit_env(&home);
    let backend = green_lane(
        &home,
        &pinned_profile(),
        &ip_pins(),
        b"example.org\n",
        b"example.org\n",
    );
    let mut stdout = BrokenPipeSink::new(PipeCut::OnPrefix("gateway '"));
    let mut stderr: Vec<u8> = Vec::new();
    let err = run_with_sinks(
        &["allow", "main", "10.0.0.5:8443", "--direct"],
        &env,
        &backend,
        &mut stderr,
        &mut stdout,
    )
    .expect_err("the lost ready line must report rc 1");
    assert_eq!(err.kind(), std::io::ErrorKind::BrokenPipe);
    let direct = direct_allowlist(&home, "main");
    assert_eq!(
        fs::read(&direct).unwrap(),
        b"10.0.0.5:8443\n",
        "the inserted rule must stay committed"
    );
    assert_eq!(
        fs::read(profile_conf(&home, "main")).unwrap(),
        MAIN_CONF.as_bytes(),
        "profile.conf must never be rewritten"
    );
    let calls = backend.calls();
    assert!(
        calls.iter().any(|c| c.contains("egl515-reload")),
        "the warm re-ensure must still run: {calls:?}"
    );
    assert!(
        stdout.text().contains("added: 10.0.0.5:8443"),
        "the added line before the ready write must still land: {}",
        stdout.text()
    );
    let _ = fs::remove_dir_all(&home);
}

/// EGL-783 R1 (proxy disallow): a broken stdout (`path: proxy`) or
/// stderr (`re-ensuring`) after the allowlist rewrite must still run
/// the cold re-ensure, converge the revocation, delete the pre-image
/// backup, and return `Err(BrokenPipe)`.
#[test]
fn disallow_proxy_broken_pipe_after_mutation_still_re_ensures() {
    for (i, (cut_stdout, prefix)) in [(true, "path: proxy"), (false, "re-ensuring profile")]
        .into_iter()
        .enumerate()
    {
        let home = tempdir(&format!("dl-epipe-post-{i}"));
        write_conf(&home, "main", MAIN_CONF);
        let env = kit_env(&home);
        let backend = green_lane(
            &home,
            &main_profile(),
            &BTreeMap::new(),
            b"example.com\napi.example:8443\n",
            b"api.example:8443\n",
        );
        let mut stdout = BrokenPipeSink::new(if cut_stdout {
            PipeCut::OnPrefix(prefix)
        } else {
            PipeCut::AfterNewlines(usize::MAX)
        });
        let mut stderr = BrokenPipeSink::new(if cut_stdout {
            PipeCut::AfterNewlines(usize::MAX)
        } else {
            PipeCut::OnPrefix(prefix)
        });
        let err = run_with_sinks(
            &["disallow", "main", "example.com"],
            &env,
            &backend,
            &mut stderr,
            &mut stdout,
        )
        .expect_err("a lost post-mutation line must report rc 1");
        assert_eq!(err.kind(), std::io::ErrorKind::BrokenPipe);
        let src = proxy_allowlist(&home, "main");
        assert_eq!(
            fs::read(&src).unwrap(),
            b"api.example:8443\n",
            "the revocation must stay committed"
        );
        assert_eq!(
            mutation_leftovers(&home),
            Vec::<PathBuf>::new(),
            "the pre-image backup must be cleaned up"
        );
        let calls = backend.calls();
        assert!(
            calls
                .iter()
                .any(|c| c.starts_with("restart egresslock-gateway-main grace=")),
            "the cold re-ensure must still run: {calls:?}"
        );
        assert!(
            stdout.text().contains("removed: example.com from"),
            "the success tail must still run: {}",
            stdout.text()
        );
        let _ = fs::remove_dir_all(&home);
    }
}

/// EGL-783 R1 (proxy disallow warning): a broken stderr on the S3
/// stage-cleanup warning is deferred too — the re-ensure still runs
/// and the backup is cleaned.
#[test]
fn disallow_proxy_cleanup_warning_broken_pipe_still_re_ensures() {
    let home = tempdir("dl-epipe-warning");
    write_conf(&home, "main", MAIN_CONF);
    let env = kit_env(&home);
    let backend = green_lane(
        &home,
        &main_profile(),
        &BTreeMap::new(),
        b"example.com\napi.example:8443\n",
        b"api.example:8443\n",
    );
    let _clear = ClearInjectedFailures;
    set_stage_cleanup_fails(true);
    let mut stdout: Vec<u8> = Vec::new();
    let mut stderr = BrokenPipeSink::new(PipeCut::OnPrefix("warning:"));
    let err = run_with_sinks(
        &["disallow", "main", "example.com"],
        &env,
        &backend,
        &mut stderr,
        &mut stdout,
    )
    .expect_err("a lost warning line must report rc 1");
    assert_eq!(err.kind(), std::io::ErrorKind::BrokenPipe);
    let src = proxy_allowlist(&home, "main");
    assert_eq!(fs::read(&src).unwrap(), b"api.example:8443\n");
    let leftovers = mutation_leftovers(&home);
    assert!(
        leftovers
            .iter()
            .all(|path| path.to_string_lossy().contains(".egresslock-stage.")),
        "only the unremovable stage dir may remain: {leftovers:?}"
    );
    let calls = backend.calls();
    assert!(
        calls
            .iter()
            .any(|c| c.starts_with("restart egresslock-gateway-main grace=")),
        "the cold re-ensure must still run: {calls:?}"
    );
    for path in leftovers {
        let _ = fs::remove_dir_all(path);
    }
    let _ = fs::remove_dir_all(&home);
}

/// EGL-783 D2: when `ensure_profile` converges and returns
/// `Err(BrokenPipe)` from the closing ready line, proxy disallow
/// still runs `mark_completed` + backup removal and the success tail.
#[test]
fn disallow_proxy_converged_ensure_io_error_still_cleans_backup() {
    let home = tempdir("dl-epipe-ensure-err");
    write_conf(&home, "main", MAIN_CONF);
    let env = kit_env(&home);
    let backend = green_lane(
        &home,
        &main_profile(),
        &BTreeMap::new(),
        b"example.com\napi.example:8443\n",
        b"api.example:8443\n",
    );
    let mut stdout = BrokenPipeSink::new(PipeCut::OnPrefix("gateway '"));
    let mut stderr: Vec<u8> = Vec::new();
    let err = run_with_sinks(
        &["disallow", "main", "example.com"],
        &env,
        &backend,
        &mut stderr,
        &mut stdout,
    )
    .expect_err("the lost ready line must report rc 1");
    assert_eq!(err.kind(), std::io::ErrorKind::BrokenPipe);
    let src = proxy_allowlist(&home, "main");
    assert_eq!(fs::read(&src).unwrap(), b"api.example:8443\n");
    assert_eq!(
        mutation_leftovers(&home),
        Vec::<PathBuf>::new(),
        "the backup must be removed after converged revocation"
    );
    assert!(
        stdout.text().contains("removed: example.com from"),
        "the removed tail must still run: {}",
        stdout.text()
    );
    let calls = backend.calls();
    assert!(
        calls
            .iter()
            .any(|c| c.starts_with("restart egresslock-gateway-main grace=")),
        "the cold re-ensure must still run: {calls:?}"
    );
    let _ = fs::remove_dir_all(&home);
}

/// EGL-783 R1 (direct disallow): a broken stdout (`path: direct`) or
/// stderr (`re-ensuring`) after the conf delete must still run the
/// armed re-ensure, prove the kill, clear the pending record, and
/// return `Err(BrokenPipe)`.
#[test]
fn disallow_direct_broken_pipe_after_mutation_still_re_ensures() {
    for (i, (cut_stdout, prefix)) in [(true, "path: direct"), (false, "re-ensuring profile")]
        .into_iter()
        .enumerate()
    {
        let home = tempdir(&format!("dd-epipe-post-{i}"));
        write_pinned_conf(&home);
        let profile = pinned_profile();
        let record_bytes = PinRecord::from_resolved(&profile.direct_rules, &ip_pins()).unwrap();
        seed_state_file(&home, &pin_path(&home, "main"), &record_bytes);
        let env = kit_env(&home);
        let backend = green_lane(
            &home,
            &main_profile(),
            &BTreeMap::new(),
            b"example.org\n",
            b"example.org\n",
        );
        let nft = pinned_nft(&profile, &main_profile());
        nft.install(&backend);
        let mut stdout = BrokenPipeSink::new(if cut_stdout {
            PipeCut::OnPrefix(prefix)
        } else {
            PipeCut::AfterNewlines(usize::MAX)
        });
        let mut stderr = BrokenPipeSink::new(if cut_stdout {
            PipeCut::AfterNewlines(usize::MAX)
        } else {
            PipeCut::OnPrefix(prefix)
        });
        let err = run_with_sinks(
            &["disallow", "main", "10.0.0.5:8443", "--direct"],
            &env,
            &backend,
            &mut stderr,
            &mut stdout,
        )
        .expect_err("a lost post-mutation line must report rc 1");
        assert_eq!(err.kind(), std::io::ErrorKind::BrokenPipe);
        let direct = direct_allowlist(&home, "main");
        assert_eq!(fs::read(&direct).unwrap(), b"");
        assert_eq!(
            fs::read(profile_conf(&home, "main")).unwrap(),
            MAIN_CONF.as_bytes()
        );
        assert!(!pending_path(&home, "main").exists());
        assert!(!pin_path(&home, "main").exists());
        assert_eq!(mutation_leftovers(&home), Vec::<PathBuf>::new());
        assert!(
            stdout.text().contains("profile 'main' ready"),
            "the re-ensure must still reach ready: {}",
            stdout.text()
        );
        assert!(
            stdout.text().contains("removed: 10.0.0.5:8443 from"),
            "the success tail must still run: {}",
            stdout.text()
        );
        let _ = fs::remove_dir_all(&home);
    }
}

/// EGL-783 D1/D2 (direct disallow): a converged `ensure_profile`
/// returning `Err(BrokenPipe)` still runs the post-verify tail and
/// reports the lost output.
#[test]
fn disallow_direct_converged_ensure_io_error_still_runs_tail() {
    let home = tempdir("dd-epipe-ensure-err");
    write_pinned_conf(&home);
    let profile = pinned_profile();
    let record_bytes = PinRecord::from_resolved(&profile.direct_rules, &ip_pins()).unwrap();
    seed_state_file(&home, &pin_path(&home, "main"), &record_bytes);
    let env = kit_env(&home);
    let backend = green_lane(
        &home,
        &main_profile(),
        &BTreeMap::new(),
        b"example.org\n",
        b"example.org\n",
    );
    let nft = pinned_nft(&profile, &main_profile());
    nft.install(&backend);
    let mut stdout = BrokenPipeSink::new(PipeCut::OnPrefix("gateway '"));
    let mut stderr: Vec<u8> = Vec::new();
    let err = run_with_sinks(
        &["disallow", "main", "10.0.0.5:8443", "--direct"],
        &env,
        &backend,
        &mut stderr,
        &mut stdout,
    )
    .expect_err("the lost ready line must report rc 1");
    assert_eq!(err.kind(), std::io::ErrorKind::BrokenPipe);
    assert_eq!(fs::read(direct_allowlist(&home, "main")).unwrap(), b"");
    assert_eq!(
        fs::read(profile_conf(&home, "main")).unwrap(),
        MAIN_CONF.as_bytes()
    );
    assert!(!pending_path(&home, "main").exists());
    assert!(!pin_path(&home, "main").exists());
    assert!(
        stdout.text().contains("removed: 10.0.0.5:8443 from"),
        "the removed tail must still run: {}",
        stdout.text()
    );
    let _ = fs::remove_dir_all(&home);
}

/// EGL-783 R3 (`PreDelete`): a `PreDelete` direct-lane failure with a
/// broken stderr sink still runs the tracker unwind (rewinding the
/// landed `.revoke-pending` record) and answers `Ok(FailClosed)`.
#[test]
fn direct_lane_fail_broken_stderr_still_rewinds_pending_record() {
    let home = tempdir("dd-epipe-pending-rewind");
    write_pinned_conf(&home);
    let profile = pinned_profile();
    let record_bytes = PinRecord::from_resolved(&profile.direct_rules, &ip_pins()).unwrap();
    seed_state_file(&home, &pin_path(&home, "main"), &record_bytes);
    let env = kit_env(&home);
    let backend = green_lane(
        &home,
        &main_profile(),
        &BTreeMap::new(),
        b"example.org\n",
        b"example.org\n",
    );
    let nft = pinned_nft(&profile, &main_profile());
    nft.install(&backend);
    let conf = profile_conf(&home, "main");
    let pending = pending_path(&home, "main");
    let _clear = ClearInjectedFailures;
    set_dirsync_fail_for_path(Some(&pending), 0, 1);
    let mut stderr = BrokenPipeSink::new(PipeCut::AfterNewlines(1));
    let mut stdout: Vec<u8> = Vec::new();
    let code = run_with_sinks(
        &["disallow", "main", "10.0.0.5:8443", "--direct"],
        &env,
        &backend,
        &mut stderr,
        &mut stdout,
    )
    .expect("a real direct-lane failure stays ExitCode::FailClosed");
    assert_eq!(code, ExitCode::FailClosed);
    assert_eq!(fs::read(&conf).unwrap(), PIN_CONF.as_bytes());
    assert!(!pending.exists(), "the pending record must be rewound");
    assert_eq!(fs::read(pin_path(&home, "main")).unwrap(), record_bytes);
    assert_eq!(mutation_leftovers(&home), Vec::<PathBuf>::new());
    assert_eq!(stderr.text(), using_config(&home));
    assert!(stdout.is_empty());
    let _ = fs::remove_dir_all(&home);
}

/// EGL-783 R3 (`DeletedPreSwap`): a committed conf delete followed by
/// a direct-lane failure with a broken stderr sink still restores the
/// conf preimage and unwinds the pending record, answering
/// `Ok(FailClosed)`.
#[test]
fn direct_lane_fail_broken_stderr_still_restores_conf_preimage() {
    let home = tempdir("dd-epipe-conf-restore");
    write_pinned_conf(&home);
    let profile = pinned_profile();
    let record_bytes = PinRecord::from_resolved(&profile.direct_rules, &ip_pins()).unwrap();
    seed_state_file(&home, &pin_path(&home, "main"), &record_bytes);
    let env = kit_env(&home);
    let backend = green_lane(
        &home,
        &main_profile(),
        &BTreeMap::new(),
        b"example.org\n",
        b"example.org\n",
    );
    let nft = pinned_nft(&profile, &main_profile());
    nft.install(&backend);
    let conf = direct_allowlist(&home, "main");
    let pending = pending_path(&home, "main");
    let _clear = ClearInjectedFailures;
    set_dirsync_fail_for_path(Some(&conf), 0, 1);
    let mut stderr = BrokenPipeSink::new(PipeCut::AfterNewlines(1));
    let mut stdout: Vec<u8> = Vec::new();
    let code = run_with_sinks(
        &["disallow", "main", "10.0.0.5:8443", "--direct"],
        &env,
        &backend,
        &mut stderr,
        &mut stdout,
    )
    .expect("a real direct-lane failure stays ExitCode::FailClosed");
    assert_eq!(code, ExitCode::FailClosed);
    assert_eq!(
        fs::read(&conf).unwrap(),
        b"10.0.0.5:8443\n",
        "the direct.allowlist preimage must be restored"
    );
    assert_eq!(
        fs::read(profile_conf(&home, "main")).unwrap(),
        MAIN_CONF.as_bytes(),
        "profile.conf must never be rewritten"
    );
    assert!(!pending.exists(), "the pending record must be unwound");
    assert_eq!(fs::read(pin_path(&home, "main")).unwrap(), record_bytes);
    assert_eq!(mutation_leftovers(&home), Vec::<PathBuf>::new());
    assert_eq!(stderr.text(), using_config(&home));
    assert!(stdout.is_empty());
    let _ = fs::remove_dir_all(&home);
}

#[test]
fn drop_unauthorized_canonicalizes_and_reconciles_the_port() {
    let home = tempdir("du-canon");
    write_conf(&home, "main", MAIN_CONF);
    let env = kit_env(&home);
    let backend = MockBackend::new();
    let rt = Rc::new(Rt::new());
    rt.install(&backend);
    // The chain read answers the pin-free compiled policy.
    let nft = Rc::new(green_nft(&main_profile(), &BTreeMap::new()));
    nft.install(&backend);
    let (code, stdout, stderr) = run(&["drop-unauthorized", "main", "0443"], &env, &backend);
    assert_eq!(code, ExitCode::Ok, "rc: {stderr}");
    assert_eq!(
        stdout,
        "drop-unauthorized: no leftover connection on port 443 remains that profile 'main' \
         does not allow, for the connections this run could observe\n"
    );
    // A clean reconcile is silent beyond the disclosure, and the
    // canonicalized port (0443 -> 443) named every -L read.
    assert_eq!(stderr, using_config(&home));
    assert!(
        nft.ops()
            .iter()
            .any(|op| op.contains("-L -p tcp --dport 443")),
        "no canonical -L read in {:?}",
        nft.ops()
    );
    let _ = fs::remove_dir_all(&home);
}

#[test]
fn denied_proxy_view_parses_dedupes_and_filters_by_coverage() {
    let home = tempdir("dn-proxy");
    write_conf(&home, "main", MAIN_CONF);
    let env = kit_env(&home);
    // The coverage allowlist: a bare entry (the 443 group) and an
    // explicit :80.
    let src = proxy_allowlist(&home, "main");
    fs::write(&src, b"example.com\nplain.example:80\n").unwrap();
    // The window filter compares against the REAL clock (the host
    // clock the frozen `date +%s` reads), so the fixture derives
    // its timestamps from it.
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|duration| duration.as_secs())
        .unwrap_or(0);
    let ts = now + 60;
    let log = format!(
        "{ts}  1 10.100.0.5 TCP_DENIED/403 123 CONNECT example.com:443 - DIRECT/-\n\
         {ts}  1 10.100.0.5 TCP_DENIED/403 123 CONNECT example.com:443 - DIRECT/-\n\
         {ts}  1 10.100.0.5 TCP_DENIED/403 123 CONNECT api.example:8443 - DIRECT/-\n\
         {ts}  1 10.100.0.5 TCP_DENIED_ABORTED/403 123 CONNECT denied.example:443 - DIRECT/-\n\
         {ts}  1 10.100.0.5 TCP_DENIED/403 123 GET http://plain.example/x - DIRECT/-\n\
         {ts}  1 10.100.0.5 TCP_DENIED/403 123 GET http://example.com/y - DIRECT/-\n\
         {ts}  1 10.100.0.5 TCP_DENIED/403 123 CONNECT egresslock-probe.invalid:443 - DIRECT/-\n\
         {ts}  1 10.100.0.5 TCP_DENIED/403 123 GET http://user@evil.example/x - DIRECT/-\n\
         {ts}  1 10.100.0.5 TCP_DENIED/403 123 GET http://[::1]/x - DIRECT/-\n\
         {ts}  1 10.100.0.5 TCP_DENIED/403 123 GET https://192.0.2.9/z - DIRECT/-\n",
        ts = ts
    );
    let backend = MockBackend::new();
    let rt = Rc::new(Rt::new().denied_log(log.clone().into_bytes()));
    rt.install(&backend);
    let caveat = "note: this view covers one lane and may be incomplete — a short or empty list \
                  is not proof nothing was denied. See: egresslock help denied.\n";
    let (code, stdout, stderr) = run(&["denied", "main"], &env, &backend);
    assert_eq!(code, ExitCode::Ok, "rc: {stderr}");
    // Coverage (ARC-41-D3): `example.com` (443) and `plain.example`
    // (:80) are covered entries and stay hidden; the CONNECT
    // `:8443` (emitted bare — ARC-41 keeps CONNECT hostname-only),
    // the ABORTED denial, the `:80` on an uncovered host, and the
    // IPv4 literal (EGL-18-D1) survive, deduped first-seen.
    assert_eq!(
        stdout,
        "api.example\ndenied.example\nexample.com:80\n192.0.2.9\n"
    );
    assert_eq!(stderr, format!("{}{caveat}", using_config(&home)));
    // `--all` prints the raw union (the covered pair returns).
    let (code, stdout, _) = run(&["denied", "main", "--all"], &env, &backend);
    assert_eq!(code, ExitCode::Ok);
    assert_eq!(
        stdout,
        "example.com\napi.example\ndenied.example\nplain.example:80\nexample.com:80\n192.0.2.9\n"
    );
    // The `--days` window: the 40-day-old entry appears at 0.
    let old = format!(
        "{ts}  1 10.100.0.5 TCP_DENIED/403 123 CONNECT old.example:443 - DIRECT/-\n",
        ts = ts - 40 * 86_400
    );
    let backend = MockBackend::new();
    let rt = Rc::new(Rt::new().denied_log((log.clone() + &old).into_bytes()));
    rt.install(&backend);
    let (code, stdout, stderr) = run(&["denied", "main", "--days", "30"], &env, &backend);
    assert_eq!(code, ExitCode::Ok, "rc: {stderr}");
    assert_eq!(
        stdout,
        "api.example\ndenied.example\nexample.com:80\n192.0.2.9\n"
    );
    assert_eq!(stderr, format!("{}{caveat}", using_config(&home)));
    let (code, stdout, stderr) = run(&["denied", "main", "--days", "0"], &env, &backend);
    assert_eq!(code, ExitCode::Ok, "rc: {stderr}");
    // First-seen order: the appended old line comes last.
    assert_eq!(
        stdout,
        "api.example\ndenied.example\nexample.com:80\n192.0.2.9\nold.example\n"
    );
    // The ARC-42-D3 window note: entries hidden by the window (not
    // by coverage) are named.
    let backend = MockBackend::new();
    let rt = Rc::new(Rt::new().denied_log(old.into_bytes()));
    rt.install(&backend);
    let (code, stdout, stderr) = run(&["denied", "main"], &env, &backend);
    assert_eq!(code, ExitCode::Ok, "rc: {stderr}");
    assert_eq!(stdout, "");
    assert_eq!(
        stderr,
        format!(
            "{using}{caveat}note: no denials in the last 14 days (older entries exist; denied \
             PROFILE --days 0)\n",
            using = using_config(&home)
        )
    );
    let _ = fs::remove_dir_all(&home);
}

#[test]
fn denied_proxy_view_reads_the_container_down_and_invalid_cap_cases() {
    let home = tempdir("dn-edge");
    write_conf(&home, "main", MAIN_CONF);
    let env = kit_env(&home);
    // No declared log: the exec defaults answer empty — read_bytes 0
    // is the container-down contract (stdout, rc 0).
    let backend = MockBackend::new();
    let rt = Rc::new(Rt::new());
    rt.install(&backend);
    let caveat = "note: this view covers one lane and may be incomplete — a short or empty list \
                  is not proof nothing was denied. See: egresslock help denied.\n";
    let (code, stdout, stderr) = run(&["denied", "main"], &env, &backend);
    assert_eq!(code, ExitCode::Ok, "rc: {stderr}");
    assert_eq!(
        stdout,
        "no gateway log (container down or no denials yet)\n"
    );
    assert_eq!(stderr, format!("{}{caveat}", using_config(&home)));
    // An invalid EGRESSLOCK_DENIED_MAX_BYTES is the rc 2 usage die
    // (after the --direct early return — the direct view below
    // never reads it).
    for bad in ["10x", "-1", " 5"] {
        let env = kit_env(&home).set("EGRESSLOCK_DENIED_MAX_BYTES", bad);
        let backend = MockBackend::new();
        let (code, stdout, stderr) = run(&["denied", "main"], &env, &backend);
        assert_eq!(code, ExitCode::Usage, "rc for {bad:?}");
        assert!(stdout.is_empty());
        assert_eq!(
            stderr,
            format!(
                "{}Error: EGRESSLOCK_DENIED_MAX_BYTES must be a non-negative integer (bytes; 0 \
                 = uncapped).\n",
                using_config(&home)
            )
        );
    }
    // A probe-only log is NOT a workload denial: no days note rides.
    let probe_only = b"1800000000  1 10.100.0.5 TCP_DENIED/403 123 CONNECT \
                       egresslock-probe.invalid:443 - DIRECT/-\n";
    let backend = MockBackend::new();
    let rt = Rc::new(Rt::new().denied_log(probe_only.to_vec()));
    rt.install(&backend);
    let (code, stdout, stderr) = run(&["denied", "main"], &env, &backend);
    assert_eq!(code, ExitCode::Ok, "rc: {stderr}");
    assert_eq!(stdout, "");
    assert_eq!(stderr, format!("{}{caveat}", using_config(&home)));
    let _ = fs::remove_dir_all(&home);
}

#[test]
fn denied_proxy_view_truncates_tail_biased_at_the_cap() {
    let home = tempdir("dn-cap");
    write_conf(&home, "main", MAIN_CONF);
    // The coverage allowlist (the truncation survivor is not
    // covered by it).
    let src = proxy_allowlist(&home, "main");
    fs::write(&src, b"example.org\n").unwrap();
    // One full denial line behind a junk line: the cap is sized so
    // the (max + 1) window starts mid-junk — the partial first
    // record is dropped, the complete line after it survives.
    let line = b"1800000000  1 10.100.0.5 TCP_DENIED/403 123 CONNECT api.example:8443 - DIRECT/-\n";
    let log = [b"0123456789\n".as_slice(), line.as_slice()].concat();
    let max = line.len() + 3;
    let env = kit_env(&home).set("EGRESSLOCK_DENIED_MAX_BYTES", &max.to_string());
    let backend = MockBackend::new();
    let rt = Rc::new(Rt::new().denied_log(log));
    rt.install(&backend);
    let (code, stdout, stderr) = run(&["denied", "main"], &env, &backend);
    assert_eq!(code, ExitCode::Ok, "rc: {stderr}");
    // ARC-41: the CONNECT entry is emitted hostname-only.
    assert_eq!(stdout, "api.example\n");
    assert_eq!(
        stderr,
        format!(
            "{using}\
             note: this view covers one lane and may be incomplete — a short or empty list is \
             not proof nothing was denied. See: egresslock help denied.\n\
             note: only the newest {max} bytes of the gateway log were read \
             (EGRESSLOCK_DENIED_MAX_BYTES); older entries were not listed — set \
             EGRESSLOCK_DENIED_MAX_BYTES=0 for the full log\n",
            using = using_config(&home)
        )
    );
    // The tail read asked for max + 1 (the boundary probe).
    let calls = backend.calls();
    let want_tail = format!("tail -c {} /var/log/squid/access.log", max + 1);
    assert!(
        calls.iter().any(|c| c.contains(&want_tail)),
        "no boundary-probe tail in {calls:?}"
    );
    let _ = fs::remove_dir_all(&home);
}

#[test]
fn denied_direct_lists_sorts_and_classifies() {
    let home = tempdir("dn-direct");
    write_conf(&home, "main", MAIN_CONF);
    let env = kit_env(&home);
    let caveat = "note: this view covers one lane and may be incomplete — a short or empty list \
                  is not proof nothing was denied. See: egresslock help denied.\n";
    // (a) The sorted listing: entries out of order, a leading-zero
    //     port canonicalized, timeout/expires decorations stripped.
    {
        let backend = MockBackend::new();
        let nft =
            Rc::new(Nft::table(&["p_v6deny"], &[]).set("d_main", DROP_SET_LISTING.to_owned()));
        nft.install(&backend);
        let (code, stdout, stderr) = run(&["denied", "main", "--direct"], &env, &backend);
        assert_eq!(code, ExitCode::Ok, "rc: {stderr}");
        assert_eq!(stdout, "10.0.0.9:443\n192.0.2.30:443\n198.51.100.7:8443\n");
        assert_eq!(stderr, format!("{}{caveat}", using_config(&home)));
    }
    // (b) The full-record warning (size 2, two entries) precedes the
    //     caveat; below size it is absent.
    {
        let listing = "set d_main {\n\ttype ipv4_addr\n\tsize 2\n\telements = { \
                       192.0.2.30 . 443, 10.0.0.9 . 443 }\n}\n";
        let backend = MockBackend::new();
        let nft = Rc::new(Nft::table(&["p_v6deny"], &[]).set("d_main", listing.to_owned()));
        nft.install(&backend);
        let (code, stdout, stderr) = run(&["denied", "main", "--direct"], &env, &backend);
        assert_eq!(code, ExitCode::Ok, "rc: {stderr}");
        assert_eq!(stdout, "10.0.0.9:443\n192.0.2.30:443\n");
        assert_eq!(
            stderr,
            format!(
                "{using}\
                 warning: the direct-path drop record for profile 'main' is full (2 entries); \
                 destinations denied after it filled were dropped but are not listed.\n{caveat}",
                using = using_config(&home)
            )
        );
    }
    // (c) An empty record (no elements block): stdout stays EMPTY,
    //     the caveat then the empty-record sentence, rc 0.
    {
        let backend = MockBackend::new();
        let nft = Rc::new(Nft::table(&["p_v6deny"], &[]));
        nft.install(&backend);
        let (code, stdout, stderr) = run(&["denied", "main", "--direct"], &env, &backend);
        assert_eq!(code, ExitCode::Ok, "rc: {stderr}");
        assert_eq!(stdout, "");
        assert_eq!(
            stderr,
            format!(
                "{using}{caveat}no direct-path TCP drops recorded for profile 'main' (the \
                 list is empty or its entries have expired)\n",
                using = using_config(&home)
            )
        );
    }
    // (d) The 3-way classification: a failed `list set` whose table
    //     probe also fails is the read error (naming the resolved
    //     nft path); a readable table WITH the set header is the
    //     same read error; a readable table WITHOUT it names
    //     `ensure` (rc 1, never a bare nft).
    let nft_bin = home.join("bin/nft");
    {
        let backend = MockBackend::new();
        let nft = Rc::new(
            Nft::table(&["p_v6deny"], &[])
                .fail("list set")
                .fail("list table"),
        );
        nft.install(&backend);
        let (code, stdout, stderr) = run(&["denied", "main", "--direct"], &env, &backend);
        assert_eq!(code, ExitCode::FailClosed);
        assert!(stdout.is_empty());
        assert_eq!(
            stderr,
            format!(
                "{}Error: cannot read the direct-path drop record for profile 'main' in the \
                 rootless network namespace; next action: run: podman unshare --rootless-netns \
                 {} list table inet egresslock\n",
                using_config(&home),
                nft_bin.display()
            )
        );
    }
    {
        let backend = MockBackend::new();
        let nft = Rc::new(Nft::table(&["p_v6deny"], &["d_main"]).fail("list set"));
        nft.install(&backend);
        let (code, _, stderr) = run(&["denied", "main", "--direct"], &env, &backend);
        assert_eq!(code, ExitCode::FailClosed);
        assert!(
            stderr.contains("cannot read the direct-path drop record"),
            "the set header routes the read error: {stderr}"
        );
    }
    {
        let backend = MockBackend::new();
        let nft = Rc::new(Nft::table(&["p_v6deny"], &[]).fail("list set"));
        nft.install(&backend);
        let (code, stdout, stderr) = run(&["denied", "main", "--direct"], &env, &backend);
        assert_eq!(code, ExitCode::FailClosed);
        assert!(stdout.is_empty());
        assert_eq!(
            stderr,
            format!(
                "{}Error: the firewall rules installed for profile 'main' do not keep a \
                 direct-path drop record; next action: run as testuser: egresslock ensure main\n",
                using_config(&home)
            )
        );
    }
    let _ = fs::remove_dir_all(&home);
}

// --- EGL-793 R-EGL-793-5 rework regressions (F8-F12) -------------------

/// EGL-793 F8 / R6: gateway+anchor removal failure does not count as a
/// clean teardown — the profile `pins` witness survives.
#[test]
fn teardown_named_keeps_pins_when_a_container_removal_fails() {
    let home = tempdir("td-named-rmfail-pins");
    let env = kit_env(&home);
    let backend = MockBackend::new();
    let rt = Rc::new(
        Rt::new()
            .ps(&[&["egresslock-gateway-main", "egresslock-anchor-main"]])
            .nets(&[&["egresslock-main"], &[]])
            .rm_err(&["egresslock-gateway-main", "egresslock-anchor-main"]),
    );
    rt.install(&backend);
    let nft = Rc::new(Nft::table(&["p_v6deny", "p_main"], &["d_main"]));
    nft.install(&backend);
    let pin_path = pin_path(&home, "main");
    seed_state_file(&home, &pin_path, b"record");
    let (code, stdout, stderr) = run(&["teardown", "main"], &env, &backend);
    assert_eq!(code, ExitCode::Ok, "stderr: {stderr}");
    assert_eq!(stderr, "");
    assert!(
        stdout.contains("note: could not remove gateway egresslock-gateway-main")
            && stdout.contains("note: could not remove anchor egresslock-anchor-main"),
        "{stdout}"
    );
    assert_eq!(
        fs::read(&pin_path).unwrap(),
        b"record",
        "a failed container removal must defer pin-record cleanup"
    );
    let _ = fs::remove_dir_all(&home);
}

/// EGL-793 F9 / R7: teardown refuses a symlinked per-profile state
/// directory, leaving the link and referent records untouched.
#[test]
fn teardown_named_refuses_a_symlinked_profile_state_dir() {
    let home = tempdir("td-named-symlink-profile");
    let env = kit_env(&home);
    let backend = MockBackend::new();
    let nft = Rc::new(Nft::absent());
    nft.install(&backend);
    let victim = home.join("victim-profile");
    fs::create_dir_all(&victim).unwrap();
    fs::write(victim.join("pins"), b"victim-record").unwrap();
    fs::write(victim.join("revoke-pending"), b"legacy-like-record").unwrap();
    let profiles = state_dir(&home).join("profiles");
    fs::create_dir_all(&profiles).unwrap();
    let link = profiles.join("main");
    symlink(&victim, &link).unwrap();
    let (code, stdout, stderr) = run(&["teardown", "main"], &env, &backend);
    assert_eq!(code, ExitCode::Ok, "stderr: {stderr}");
    assert_eq!(stderr, "");
    assert!(
        stdout.contains("note: skipped profile state cleanup for profile 'main'"),
        "{stdout}"
    );
    assert!(
        stdout.contains(&link.display().to_string()) && stdout.contains("symlink"),
        "the refusal names the symlinked component: {stdout}"
    );
    assert!(fs::symlink_metadata(&link)
        .unwrap()
        .file_type()
        .is_symlink());
    assert_eq!(fs::read(victim.join("pins")).unwrap(), b"victim-record");
    assert_eq!(
        fs::read(victim.join("revoke-pending")).unwrap(),
        b"legacy-like-record"
    );
    let _ = fs::remove_dir_all(&home);
}

/// EGL-793 F9 / R7: zero-rule ensure refuses a symlinked profile
/// state directory before any mutation (no stale-record cleanup or
/// pending heal through another profile's tree).
#[test]
fn ensure_refuses_a_symlinked_profile_state_dir_before_any_mutation() {
    let home = tempdir("es-symlink-profile");
    write_conf(&home, "main", MAIN_CONF);
    let victim = home.join("victim-profile");
    fs::create_dir_all(&victim).unwrap();
    fs::write(victim.join("pins"), b"victim-record").unwrap();
    fs::write(victim.join("revoke-pending"), b"not-a-wire-line\n").unwrap();
    let profiles = state_dir(&home).join("profiles");
    fs::create_dir_all(&profiles).unwrap();
    let link = profiles.join("main");
    symlink(&victim, &link).unwrap();
    let env = kit_env(&home);
    let backend = MockBackend::new();
    let (code, stdout, stderr) = run(&["ensure", "main"], &env, &backend);
    assert_eq!(code, ExitCode::FailClosed);
    assert_eq!(stdout, "");
    assert!(
        stderr.contains(&format!(
            "{}Error: refusing the account state path",
            using_config(&home)
        )),
        "{stderr}"
    );
    assert!(stderr.contains(&link.display().to_string()), "{stderr}");
    assert!(stderr.contains("symlink"), "{stderr}");
    assert!(
        backend
            .calls()
            .iter()
            .all(|call| call.starts_with("unshare_netns true")),
        "validation runs before any runtime/firewall mutation: {:?}",
        backend.calls()
    );
    assert!(fs::symlink_metadata(&link)
        .unwrap()
        .file_type()
        .is_symlink());
    assert_eq!(fs::read(victim.join("pins")).unwrap(), b"victim-record");
    assert_eq!(
        fs::read(victim.join("revoke-pending")).unwrap(),
        b"not-a-wire-line\n"
    );
    let _ = fs::remove_dir_all(&home);
}

/// EGL-793 F9 / R7: verify refuses a symlinked profile state directory
/// before reading either record.
#[test]
fn verify_named_refuses_a_symlinked_profile_state_dir() {
    let home = tempdir("vf-symlink-profile");
    write_conf(&home, "main", MAIN_CONF);
    write_proxy_allowlist(&home, "main", "");
    let victim = home.join("victim-profile");
    fs::create_dir_all(&victim).unwrap();
    fs::write(victim.join("pins"), b"victim-record").unwrap();
    fs::write(victim.join("revoke-pending"), b"not-a-wire-line\n").unwrap();
    let profiles = state_dir(&home).join("profiles");
    fs::create_dir_all(&profiles).unwrap();
    let link = profiles.join("main");
    symlink(&victim, &link).unwrap();
    let env = kit_env(&home);
    let backend = MockBackend::new();
    let rt = Rc::new(
        Rt::new()
            .with_green_gateway(&main_profile())
            .ps_running(&[&["egresslock-anchor-main", "egresslock-gateway-main"]]),
    );
    rt.install(&backend);
    let nft = Rc::new(green_nft(&main_profile(), &BTreeMap::new()));
    nft.install(&backend);
    let (code, stdout, stderr) = run(&["verify", "main"], &env, &backend);
    assert_eq!(code, ExitCode::FailClosed);
    assert_eq!(stdout, "");
    assert!(
        stderr.contains(&format!(
            "{}Error: refusing the account state path",
            using_config(&home)
        )),
        "{stderr}"
    );
    assert!(stderr.contains(&link.display().to_string()), "{stderr}");
    assert!(stderr.contains("symlink"), "{stderr}");
    assert!(fs::symlink_metadata(&link)
        .unwrap()
        .file_type()
        .is_symlink());
    assert_eq!(fs::read(victim.join("pins")).unwrap(), b"victim-record");
    assert_eq!(
        fs::read(victim.join("revoke-pending")).unwrap(),
        b"not-a-wire-line\n"
    );
    let _ = fs::remove_dir_all(&home);
}

/// EGL-793 F10 / R8: a direct-rule profile whose existing state
/// directory is not writable refuses before the nft swap, pin bytes
/// unchanged.
#[test]
fn ensure_refuses_an_unwritable_profile_state_dir_before_the_swap() {
    let home = tempdir("es-unwritable-profile");
    if fs::metadata(&home).unwrap().uid() == 0 {
        let _ = fs::remove_dir_all(&home);
        return;
    }
    write_pinned_conf(&home);
    let profile_dir = state_profile_dir(&home, "main");
    let pin_path = pin_path(&home, "main");
    seed_state_file(&home, &pin_path, b"original-pin\n");
    chmod_path(&profile_dir, 0o500);
    let env = kit_env(&home);
    let profile = pinned_profile();
    let backend = green_ensure(&home, &profile, &ip_pins(), b"example.org\n");
    let (code, stdout, stderr) = run(&["ensure", "main"], &env, &backend);
    chmod_path(&profile_dir, 0o700);
    assert_eq!(
        code,
        ExitCode::FailClosed,
        "stdout: {stdout}\nstderr: {stderr}"
    );
    assert!(
        stderr.contains("cannot write it") && stderr.contains("fail closed"),
        "{stderr}"
    );
    assert_eq!(
        fs::read(&pin_path).unwrap(),
        b"original-pin\n",
        "the pin record must be unchanged on a pre-swap refusal"
    );
    assert!(
        !backend.calls().iter().any(|c| c.contains("-f - timeout=")),
        "no nft swap may run after the state-dir validation fails: {:?}",
        backend.calls()
    );
    let _ = fs::remove_dir_all(&home);
}

/// EGL-793 F11 / R9: an obstructed profile-state component (a regular
/// file where `profiles/<p>` should be) fails closed for verify; the
/// pending-record path is never treated as absent.
#[test]
fn verify_named_fails_closed_on_an_obstructed_profile_state_path() {
    let home = tempdir("vf-obstructed-profile");
    write_conf(&home, "main", MAIN_CONF);
    write_proxy_allowlist(&home, "main", "");
    let pending = pending_path(&home, "main");
    seed_state_file(&home, &pending, b"example.com|443 192.0.2.1\n");
    let profile_dir = state_profile_dir(&home, "main");
    fs::remove_dir_all(&profile_dir).unwrap();
    fs::write(&profile_dir, b"obstructed").unwrap();
    let env = kit_env(&home);
    let backend = MockBackend::new();
    let rt = Rc::new(
        Rt::new()
            .with_green_gateway(&main_profile())
            .ps_running(&[&["egresslock-anchor-main", "egresslock-gateway-main"]]),
    );
    rt.install(&backend);
    let nft = Rc::new(green_nft(&main_profile(), &BTreeMap::new()));
    nft.install(&backend);
    let (code, stdout, stderr) = run(&["verify", "main"], &env, &backend);
    assert_eq!(code, ExitCode::FailClosed);
    assert_eq!(stdout, "");
    assert!(
        stderr.contains("refusing the account state path")
            && stderr.contains("exists but is not a directory")
            && stderr.contains("fail closed"),
        "{stderr}"
    );
    assert!(
        !stderr.contains("policy and gateway verified"),
        "an obstructed state path must never verify green: {stderr}"
    );
    let _ = fs::remove_dir_all(&home);
}

/// EGL-793 F11 / R9: the same obstruction fails zero-rule ensure before
/// any mutation.
#[test]
fn ensure_fails_closed_on_an_obstructed_profile_state_path() {
    let home = tempdir("es-obstructed-profile");
    write_conf(&home, "main", MAIN_CONF);
    let pending = pending_path(&home, "main");
    seed_state_file(&home, &pending, b"example.com|443 192.0.2.1\n");
    let profile_dir = state_profile_dir(&home, "main");
    fs::remove_dir_all(&profile_dir).unwrap();
    fs::write(&profile_dir, b"obstructed").unwrap();
    let env = kit_env(&home);
    let backend = MockBackend::new();
    let (code, stdout, stderr) = run(&["ensure", "main"], &env, &backend);
    assert_eq!(code, ExitCode::FailClosed);
    assert_eq!(stdout, "");
    assert!(
        stderr.contains("refusing the account state path")
            && stderr.contains("exists but is not a directory")
            && stderr.contains("fail closed"),
        "{stderr}"
    );
    assert!(
        backend
            .calls()
            .iter()
            .all(|call| call.starts_with("unshare_netns true")),
        "no mutation may run: {:?}",
        backend.calls()
    );
    let _ = fs::remove_dir_all(&home);
}

/// EGL-793 F12 / R10: an unmigrated legacy confdir pending record fails
/// closed with the migration hint on verify (never silently absent).
#[test]
fn verify_named_refuses_a_legacy_pending_record_with_a_migration_hint() {
    let home = tempdir("vf-legacy-pending");
    write_conf(&home, "main", MAIN_CONF);
    write_proxy_allowlist(&home, "main", "");
    let legacy = confdir(&home).join("main.revoke-pending");
    fs::write(&legacy, b"example.com|443 192.0.2.1\n").unwrap();
    let env = kit_env(&home);
    let backend = MockBackend::new();
    let rt = Rc::new(
        Rt::new()
            .with_green_gateway(&main_profile())
            .ps_running(&[&["egresslock-anchor-main", "egresslock-gateway-main"]]),
    );
    rt.install(&backend);
    let nft = Rc::new(green_nft(&main_profile(), &BTreeMap::new()));
    nft.install(&backend);
    let (code, stdout, stderr) = run(&["verify", "main"], &env, &backend);
    assert_eq!(code, ExitCode::FailClosed);
    assert_eq!(stdout, "");
    assert!(
        stderr.contains(&format!(
            "{}verify: the legacy pending-revocation record {} for profile 'main' is present",
            using_config(&home),
            legacy.display()
        )),
        "{stderr}"
    );
    assert!(
        stderr.contains("migrate") && stderr.contains("fail closed"),
        "the refusal carries the migration hint: {stderr}"
    );
    assert!(
        !stderr.contains("policy and gateway verified"),
        "a legacy pending record must never verify green: {stderr}"
    );
    assert_eq!(
        fs::read(&legacy).unwrap(),
        b"example.com|443 192.0.2.1\n",
        "the legacy record must be left untouched"
    );
    let _ = fs::remove_dir_all(&home);
}

/// EGL-793 F12 / R10: ensure refuses an unmigrated legacy pending
/// record with the migration hint before any mutation.
#[test]
fn ensure_refuses_a_legacy_pending_record_with_a_migration_hint() {
    let home = tempdir("es-legacy-pending");
    write_conf(&home, "main", MAIN_CONF);
    let legacy = confdir(&home).join("main.revoke-pending");
    fs::write(&legacy, b"example.com|443 192.0.2.1\n").unwrap();
    let env = kit_env(&home);
    let backend = MockBackend::new();
    let (code, stdout, stderr) = run(&["ensure", "main"], &env, &backend);
    assert_eq!(code, ExitCode::FailClosed);
    assert_eq!(stdout, "");
    assert!(
        stderr.contains(&format!(
            "{}Error: the legacy pending-revocation record {} for profile 'main' is present",
            using_config(&home),
            legacy.display()
        )),
        "{stderr}"
    );
    assert!(
        stderr.contains("migrate") && stderr.contains("fail closed"),
        "{stderr}"
    );
    assert!(
        backend
            .calls()
            .iter()
            .all(|call| call.starts_with("unshare_netns true")),
        "no mutation may run: {:?}",
        backend.calls()
    );
    assert_eq!(fs::read(&legacy).unwrap(), b"example.com|443 192.0.2.1\n");
    let _ = fs::remove_dir_all(&home);
}

/// EGL-795 F11 / R7: an unreadable (`0000`) sibling profile directory
/// makes the expected-chain set fail closed BEFORE any ensure mutation
/// — the sibling's live chain and drop set are never swept as
/// unexpected, and no network/anchor/policy mutation runs.
#[test]
fn ensure_fails_closed_on_an_unreadable_sibling_before_any_mutation() {
    let home = tempdir("es-unreadable-sibling");
    if fs::metadata(&home).unwrap().uid() == 0 {
        let _ = fs::remove_dir_all(&home);
        return;
    }
    write_conf(&home, "main", MAIN_CONF);
    let other = profile_dir(&home, "other");
    fs::create_dir_all(&other).unwrap();
    fs::write(other.join("profile.conf"), MAIN_CONF).unwrap();
    chmod_path(&other, 0o000);
    let env = kit_env(&home);
    let backend = MockBackend::new();
    let nft = Rc::new(Nft::table(&["p_v6deny", "p_main", "p_other"], &["d_other"]));
    nft.install(&backend);
    let (code, stdout, stderr) = run(&["ensure", "main"], &env, &backend);
    chmod_path(&other, 0o700);
    assert_eq!(code, ExitCode::FailClosed, "rc: {stderr}");
    assert_eq!(stdout, "");
    assert!(
        stderr.contains(&format!(
            "{}Error: cannot inspect the profile config '{}': ",
            using_config(&home),
            other.join("profile.conf").display()
        )),
        "{stderr}"
    );
    assert!(stderr.contains("fail closed"), "{stderr}");
    assert!(
        !stderr.contains("removed unexpected chain"),
        "the unreadable sibling must not be swept: {stderr}"
    );
    assert!(
        !nft.ops()
            .iter()
            .any(|op| op.starts_with("-f") || op.starts_with("flush") || op.starts_with("delete")),
        "no nft mutation may run: {:?}",
        nft.ops()
    );
    assert!(
        backend
            .calls()
            .iter()
            .all(|call| call.starts_with("unshare_netns true")),
        "no backend mutation may run: {:?}",
        backend.calls()
    );
    let _ = fs::remove_dir_all(&home);
}

/// EGL-795 F12 / R8: both direct verbs refuse a missing or malformed
/// required `proxy.allowlist` before touching `direct.allowlist`, the
/// pending record, or the firewall.
#[test]
fn direct_lane_requires_proxy_allowlist_before_any_mutation() {
    for (label, proxy_bytes) in [("missing", None), ("malformed", Some(&b"foo;bar\n"[..]))] {
        // allow --direct
        {
            let home = tempdir(&format!("f12-allow-{label}"));
            write_conf(&home, "main", MAIN_CONF);
            write_direct_allowlist(&home, "main", "10.0.0.5:8443\n");
            if let Some(bytes) = proxy_bytes {
                fs::write(proxy_allowlist(&home, "main"), bytes).unwrap();
            }
            let env = kit_env(&home);
            let backend = MockBackend::new();
            let (code, stdout, stderr) = run(
                &["allow", "main", "10.0.0.6:8443", "--direct"],
                &env,
                &backend,
            );
            assert_eq!(code, ExitCode::FailClosed, "{label} allow rc: {stderr}");
            assert_eq!(stdout, "");
            assert_eq!(
                fs::read(direct_allowlist(&home, "main")).unwrap(),
                b"10.0.0.5:8443\n",
                "{label} allow must not mutate direct.allowlist"
            );
            let proxy_path = proxy_allowlist(&home, "main");
            if proxy_bytes.is_none() {
                assert_eq!(
                    stderr,
                    format!(
                        "{}Error: allowlist file missing: {} (expected \
                         profiles/main/proxy.allowlist)\n",
                        using_config(&home),
                        proxy_path.display()
                    )
                );
            } else {
                assert!(stderr.starts_with(&using_config(&home)), "{stderr}");
                assert!(
                    stderr.contains(&format!("Error: {}:1:", proxy_path.display())),
                    "{stderr}"
                );
            }
            assert!(
                backend.calls().is_empty(),
                "{label} allow must not touch the backend: {:?}",
                backend.calls()
            );
            let _ = fs::remove_dir_all(&home);
        }
        // disallow --direct
        {
            let home = tempdir(&format!("f12-disallow-{label}"));
            write_conf(&home, "main", MAIN_CONF);
            write_direct_allowlist(&home, "main", "10.0.0.5:8443\n");
            if let Some(bytes) = proxy_bytes {
                fs::write(proxy_allowlist(&home, "main"), bytes).unwrap();
            }
            let env = kit_env(&home);
            let backend = MockBackend::new();
            let (code, stdout, stderr) = run(
                &["disallow", "main", "10.0.0.5:8443", "--direct"],
                &env,
                &backend,
            );
            assert_eq!(code, ExitCode::FailClosed, "{label} disallow rc: {stderr}");
            assert_eq!(stdout, "");
            assert_eq!(
                fs::read(direct_allowlist(&home, "main")).unwrap(),
                b"10.0.0.5:8443\n",
                "{label} disallow must not mutate direct.allowlist"
            );
            assert!(!pending_path(&home, "main").exists());
            let proxy_path = proxy_allowlist(&home, "main");
            if proxy_bytes.is_none() {
                assert_eq!(
                    stderr,
                    format!(
                        "{}Error: allowlist file missing: {} (expected \
                         profiles/main/proxy.allowlist)\n",
                        using_config(&home),
                        proxy_path.display()
                    )
                );
            } else {
                assert!(stderr.starts_with(&using_config(&home)), "{stderr}");
                assert!(
                    stderr.contains(&format!("Error: {}:1:", proxy_path.display())),
                    "{stderr}"
                );
            }
            assert!(
                backend.calls().is_empty(),
                "{label} disallow must not touch the backend: {:?}",
                backend.calls()
            );
            let _ = fs::remove_dir_all(&home);
        }
    }
}
