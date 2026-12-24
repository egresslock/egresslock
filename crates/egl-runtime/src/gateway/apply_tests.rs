//! The `apply_gateway_allowlist` execution battery (EGL-682 F1).
//!
//! R-EGL-682-3 F1 proved the publication/quiescence/activation state
//! machine had zero executable coverage: reviewer mutations on the
//! publication-proof predicates (`*h == generation` at the rc-0 fast
//! path and the S-P6 landed-at-sweep branch) left the suite green.
//! This module drives the whole apply path against a scripted
//! in-memory gateway ([`FakeGateway`]) that answers every
//! `exec` / `cp` / `ps_names` / `inspect_format` / `restart` call the
//! host side makes — layout binding, group staging + reuse +
//! no-clobber linking, `squid -k parse`, the `EGL-515` publish /
//! reload-read scripts, and the warm-vs-cold activation — so every
//! `EGL-395` outcome class and every rollback guarantee is pinned by
//! a test that fails when the predicates flip.
//!
//! The model is deliberately a *container-shaped* state machine, not
//! a queue of canned answers: files carry their own SHA-256 and
//! inode, `mv -T` really moves the staged candidate, the stage sweep
//! really empties the container stage, and the reload witness really
//! appends to `cache.log` — so a predicate that blesses bytes that
//! were never published (or rolls back files it did not create)
//! cannot pass.

use std::cell::{Cell, RefCell};
use std::collections::{HashMap, HashSet};
use std::path::PathBuf;
use std::rc::Rc;
use std::str::FromStr;
use std::time::Duration;

use egl_model::allowlist_v1::parse_proxy_allowlist;
use egl_model::compiler::{compile_squid_bundle, SquidBundle};
use egl_model::net::{Port, StrictIpv4};
use egl_model::policy::{GatewayConfig, ProfileConfig, ProfileName};
use egl_model::sha256::{sha256, to_hex};

use crate::backend::{CommandOutput, RuntimeError};
use crate::context::ScopePrefix;
use crate::gateway::{
    apply_gateway_allowlist, failure_detail, GatewayActivationKind, GatewayApplyErrorKind,
    GatewayApplyPolicy, GatewayApplyProgress, GatewayApplyRequest, GatewayLayout,
};
use crate::mock::{MockBackend, MockOp, MockValue};

const CFGDIR: &str = "/etc/squid/egresslock";
const CFGDIR_OLD: &str = "/etc/squid/agent";
const GWNAME: &str = "egresslock-gateway-main";
/// Two domains on 443 (which folds port-less) plus one `:80` entry —
/// exactly one `allowlist.domains.*` group and one `allowlist.p80.*`
/// group, so index-based seeding/linking below is stable.
const ALLOWLIST: &[u8] = b"example.org:443\nexample.net:443\nmirror.example:80\n";
const BAD_SHA: &str = "eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee";
const PARSE_DETAIL: &str = "2026/12/01 04:00:00| FATAL: bungled squid.conf line: acl parse failure";

/// How the publish script's `mv -T` behaves — the `EGL-395` outcome
/// axis.
#[derive(Clone, Copy, PartialEq, Eq)]
enum PublishMode {
    /// The rename completes inside the publish exec (the clean
    /// rc-0 path and the S-P6 lost-client-result-that-landed shape).
    Lands,
    /// The rename result is lost and only becomes visible when the
    /// host's stage-sweep `rm -rf` runs — the S-P6 shape whose only
    /// surviving proof is the sweep-window re-read.
    LandsOnSweep,
    /// The rename never happens (proven pre-commit or unprovable).
    Never,
}

#[derive(Clone)]
struct FakeFile {
    sha: String,
    ino: u64,
    size: u64,
}

/// A scripted container: enough filesystem model (files, symlinks,
/// the container stage, `cache.log`) to answer every probe the apply
/// path makes, plus the failure-injection knobs each test flips.
struct FakeGateway {
    cfgdir: String,
    layout_rc: i32,
    /// (basename, sha256, size) of every group the fixture compiled.
    groups: Vec<(String, String, u64)>,
    /// The candidate generation (SHA-256 of the compiled conf).
    generation: String,
    conf_len: u64,

    files: RefCell<HashMap<String, FakeFile>>,
    symlinks: RefCell<HashSet<String>>,
    dirs: RefCell<HashSet<String>>,
    cstage: RefCell<Option<String>>,
    pending_mv: Cell<bool>,
    next_ino: Cell<u64>,
    stage_no: Cell<u32>,

    running: Cell<bool>,
    listening: Cell<bool>,
    pid1_ok: Cell<bool>,
    started_at: RefCell<String>,
    cache_log: RefCell<Vec<u8>>,
    cache_ino: Cell<u64>,
    cache_present: Cell<bool>,

    parse_rc: Cell<i32>,
    parse_err: Cell<bool>,
    publish_rc: Cell<i32>,
    publish_mode: Cell<PublishMode>,
    sweep_fails: Cell<bool>,
    mktemp_fail: Cell<bool>,
    mktemp_bad_path: Cell<bool>,
    ln_fail: Cell<bool>,
    ln_bad_bytes: Cell<bool>,
    cp_groups_err: Cell<bool>,
    corrupt_staged: Cell<Option<usize>>,
    corrupt_candidate: Cell<bool>,
    probe_err_group: Cell<Option<usize>>,
    break_stat_ident: Cell<bool>,
    swap_ident_after_publish: Cell<bool>,
    reload_lands: Cell<bool>,
    reload_shrink: Cell<bool>,
    reload_replace: Cell<bool>,
    restart_during_reload: Cell<bool>,
    restart_fails: Cell<bool>,
    unhealthy_after_restart: Cell<bool>,

    /// Selective exec labels, in order (`"layout"`, `"mktemp"`,
    /// `"ln <name>"`, `"rm_f <name>"`, `"sweep"`, `"parse"`,
    /// `"publish"`, `"hup"`, `"restart"`, `"publish_mv"`).
    log: RefCell<Vec<String>>,
    i_reads_on_tgt: Cell<usize>,
    ident_swapped: Cell<bool>,
}

impl FakeGateway {
    fn new(cfgdir: &str, layout_rc: i32, bundle: &SquidBundle, generation: String) -> Self {
        let groups = bundle
            .groups
            .iter()
            .map(|g| {
                (
                    g.basename.clone(),
                    g.sha256_hex.clone(),
                    g.content.len() as u64,
                )
            })
            .collect();
        Self {
            cfgdir: cfgdir.to_owned(),
            layout_rc,
            groups,
            generation,
            conf_len: bundle.squid_conf.len() as u64,
            files: RefCell::new(HashMap::new()),
            symlinks: RefCell::new(HashSet::new()),
            dirs: RefCell::new(HashSet::new()),
            cstage: RefCell::new(None),
            pending_mv: Cell::new(false),
            next_ino: Cell::new(100),
            stage_no: Cell::new(0),
            running: Cell::new(true),
            listening: Cell::new(true),
            pid1_ok: Cell::new(true),
            started_at: RefCell::new("2026-12-01T04:00:00Z".to_owned()),
            cache_log: RefCell::new(
                b"Squid Cache (Version 5.7)\nStarting Squid HTTP proxy...\n".to_vec(),
            ),
            cache_ino: Cell::new(900),
            cache_present: Cell::new(true),
            parse_rc: Cell::new(0),
            parse_err: Cell::new(false),
            publish_rc: Cell::new(0),
            publish_mode: Cell::new(PublishMode::Lands),
            sweep_fails: Cell::new(false),
            mktemp_fail: Cell::new(false),
            mktemp_bad_path: Cell::new(false),
            ln_fail: Cell::new(false),
            ln_bad_bytes: Cell::new(false),
            cp_groups_err: Cell::new(false),
            corrupt_staged: Cell::new(None),
            corrupt_candidate: Cell::new(false),
            probe_err_group: Cell::new(None),
            break_stat_ident: Cell::new(false),
            swap_ident_after_publish: Cell::new(false),
            reload_lands: Cell::new(true),
            reload_shrink: Cell::new(false),
            reload_replace: Cell::new(false),
            restart_during_reload: Cell::new(false),
            restart_fails: Cell::new(false),
            unhealthy_after_restart: Cell::new(false),
            log: RefCell::new(Vec::new()),
            i_reads_on_tgt: Cell::new(0),
            ident_swapped: Cell::new(false),
        }
    }

    fn tgt_path(&self) -> String {
        format!("{}/squid.conf", self.cfgdir)
    }

    fn fresh_ino(&self) -> u64 {
        let ino = self.next_ino.get();
        self.next_ino.set(ino + 1);
        ino
    }

    fn seed_deployed_group(&self, idx: usize) {
        let (name, sha, size) = self.groups[idx].clone();
        self.files.borrow_mut().insert(
            format!("{}/{}", self.cfgdir, name),
            FakeFile {
                sha,
                ino: self.fresh_ino(),
                size,
            },
        );
    }

    fn seed_deployed_group_bad(&self, idx: usize) {
        let (name, _, size) = self.groups[idx].clone();
        self.files.borrow_mut().insert(
            format!("{}/{}", self.cfgdir, name),
            FakeFile {
                sha: BAD_SHA.to_owned(),
                ino: self.fresh_ino(),
                size,
            },
        );
    }

    fn seed_group_symlink(&self, idx: usize) {
        let name = self.groups[idx].0.clone();
        self.symlinks
            .borrow_mut()
            .insert(format!("{}/{}", self.cfgdir, name));
    }

    fn seed_old_conf(&self, sha: &str) {
        self.files.borrow_mut().insert(
            self.tgt_path(),
            FakeFile {
                sha: sha.to_owned(),
                ino: self.fresh_ino(),
                size: 1234,
            },
        );
    }

    fn seed_conf_symlink(&self) {
        self.symlinks.borrow_mut().insert(self.tgt_path());
    }

    fn deployed_group_path(&self, idx: usize) -> String {
        format!("{}/{}", self.cfgdir, self.groups[idx].0)
    }

    fn deployed_group_sha(&self, idx: usize) -> Option<String> {
        self.files
            .borrow()
            .get(&self.deployed_group_path(idx))
            .map(|f| f.sha.clone())
    }

    fn deployed_ident(&self) -> String {
        let files = self.files.borrow();
        let f = files.get(&self.tgt_path()).expect("deployed conf exists");
        format!(
            "17:{} {} 2026-12-01 00:00:00.000000000 +0000",
            f.ino, f.size
        )
    }

    fn record(&self, label: &str) {
        self.log.borrow_mut().push(label.to_owned());
    }

    fn log_contains(&self, needle: &str) -> bool {
        self.log.borrow().iter().any(|l| l.contains(needle))
    }

    /// The publish script's `mv -T <cstage>/squid.conf <cfgdir>/squid.conf`.
    fn do_mv(&self) {
        let src = self
            .cstage
            .borrow()
            .clone()
            .map(|c| format!("{c}/squid.conf"));
        let f = src
            .as_deref()
            .and_then(|s| self.files.borrow().get(s).cloned());
        let Some(f) = f else {
            return;
        };
        if let Some(s) = src.as_deref() {
            self.files.borrow_mut().remove(s);
        }
        let tgt = self.tgt_path();
        let ino = self.fresh_ino();
        self.files.borrow_mut().insert(
            tgt,
            FakeFile {
                sha: f.sha,
                ino,
                size: f.size,
            },
        );
        self.record("publish_mv");
    }

    fn sweep_cstage(&self) {
        if let Some(cstage) = self.cstage.borrow().clone() {
            let prefix = format!("{cstage}/");
            self.files
                .borrow_mut()
                .retain(|k, _| !k.starts_with(&prefix));
            self.dirs.borrow_mut().remove(&cstage);
        }
    }

    /// One `bash -c <GW_BATCH_SCRIPT> egl515-batch key op arg…` exec.
    fn answer_batch(&self, argv: &[String]) -> MockValue {
        let mut recs = String::new();
        let mut i = 4;
        while i + 2 < argv.len() {
            let key = argv[i].as_str();
            let opc = argv[i + 1].as_str();
            let arg = argv[i + 2].as_str();
            let (rc, payload) = self.answer_probe(opc, arg);
            recs.push_str(&format!("{key}\t{rc}\t{payload}\n"));
            i += 3;
        }
        MockValue::Output(ok_output(0, &recs))
    }

    /// One batch record, per the container script's case arms.
    fn answer_probe(&self, opc: &str, arg: &str) -> (i32, String) {
        match opc {
            "e" => {
                if let Some(idx) = self.probe_err_group.get() {
                    if arg == self.deployed_group_path(idx) {
                        return (2, String::new());
                    }
                }
                let exists = self.files.borrow().contains_key(arg)
                    || self.dirs.borrow().contains(arg)
                    || self.symlink_resolves(arg);
                (Self::rc_int(exists), String::new())
            }
            "L" => (
                Self::rc_int(self.symlinks.borrow().contains(arg)),
                String::new(),
            ),
            "f" => (
                Self::rc_int(self.files.borrow().contains_key(arg)),
                String::new(),
            ),
            "h" => {
                let files = self.files.borrow();
                match files.get(arg) {
                    Some(f) => (0, f.sha.clone()),
                    None => (1, String::new()),
                }
            }
            "i" => self.answer_stat_ident(arg),
            "B" => {
                if !self.cache_present.get() {
                    return (1, String::new());
                }
                let log = self.cache_log.borrow();
                let size = log.len() as u64;
                let plen = size.min(4096) as usize;
                let hash = if plen > 0 {
                    to_hex(&sha256(&log[..plen]))
                } else {
                    String::new()
                };
                (0, format!("17:{} {} {}", self.cache_ino.get(), size, hash))
            }
            "P" => (Self::rc_int(self.listening.get()), String::new()),
            "A" => (Self::rc_int(self.pid1_ok.get()), String::new()),
            _ => (2, String::new()),
        }
    }

    /// `test -e` on a symlink resolves through the link, like Bash.
    fn symlink_resolves(&self, arg: &str) -> bool {
        self.symlinks.borrow().contains(arg)
            && (self.files.borrow().contains_key(arg) || self.dirs.borrow().contains(arg))
    }

    /// The `i` op with the ident-swap / broken-ident injections.
    fn answer_stat_ident(&self, arg: &str) -> (i32, String) {
        if arg == self.tgt_path() {
            let n = self.i_reads_on_tgt.get() + 1;
            self.i_reads_on_tgt.set(n);
            // EGL-394 F1: the deployed conf is replaced with
            // byte-identical content on a NEW inode between the
            // publication proof and the active check.
            if self.swap_ident_after_publish.get() && n == 2 && !self.ident_swapped.get() {
                let mut files = self.files.borrow_mut();
                if let Some(f) = files.get_mut(arg) {
                    f.ino = self.fresh_ino();
                }
                self.ident_swapped.set(true);
            }
            if self.break_stat_ident.get() {
                return (0, "not an ident".to_owned());
            }
        }
        match self.files.borrow().get(arg) {
            Some(f) => (
                0,
                format!(
                    "17:{} {} 2026-12-01 00:00:00.000000000 +0000",
                    f.ino, f.size
                ),
            ),
            None => (1, String::new()),
        }
    }

    /// One `bash -c <GW_RELOAD_SCRIPT> egl515-reload post …` exec.
    fn answer_reload_read(&self, argv: &[String]) -> MockValue {
        let cfgdir = argv[9].as_str();
        let mut recs = String::new();
        if !self.cache_present.get() {
            for key in ["s1", "p", "t", "w1", "w2", "s2"] {
                recs.push_str(&format!("{key}\t2\t\n"));
            }
            return MockValue::Output(ok_output(0, &recs));
        }
        let log = self.cache_log.borrow();
        let stat = format!("17:{} {}", self.cache_ino.get(), log.len());
        recs.push_str(&format!("s1\t0\t{stat}\n"));
        let plen: usize = argv[7].parse().unwrap_or(0);
        if plen > 0 {
            let take = plen.min(log.len());
            recs.push_str(&format!("p\t0\t{}\n", to_hex(&sha256(&log[..take]))));
        } else {
            recs.push_str("p\t1\t\n");
        }
        recs.push_str("t\t0\t\n");
        let w1 = b"Reconfiguring Squid Cache";
        recs.push_str(&format!(
            "w1\t{}\t\n",
            Self::rc_int(log.windows(w1.len()).any(|w| w == w1))
        ));
        let w2 = format!("Processing Configuration File: {cfgdir}/squid.conf (depth 0)");
        recs.push_str(&format!(
            "w2\t{}\t\n",
            Self::rc_int(log.windows(w2.len()).any(|w| w == w2.as_bytes()))
        ));
        recs.push_str(&format!("s2\t0\t{stat}\n"));
        MockValue::Output(ok_output(0, &recs))
    }

    fn rc_int(ok: bool) -> i32 {
        if ok {
            0
        } else {
            1
        }
    }

    /// The general op responder entry.
    fn answer(&self, op: &MockOp) -> Option<MockValue> {
        match op {
            MockOp::Exec { argv, .. } => Some(self.answer_exec(argv)),
            MockOp::Cp { sources_and_dest } => Some(self.answer_cp(sources_and_dest)),
            MockOp::PsNames { .. } => Some(MockValue::StrList(if self.running.get() {
                vec![GWNAME.to_owned()]
            } else {
                Vec::new()
            })),
            MockOp::InspectFormat { format, .. } => {
                if format == "{{.State.StartedAt}}" {
                    Some(MockValue::Str(self.started_at.borrow().clone()))
                } else {
                    None
                }
            }
            MockOp::Restart { .. } => {
                self.record("restart");
                if self.restart_fails.get() {
                    return Some(MockValue::Err(RuntimeError::CommandFailed {
                        command: "podman restart".to_owned(),
                        status_code: Some(125),
                        stderr: "Error: mock restart failed".to_owned(),
                    }));
                }
                *self.started_at.borrow_mut() = "2026-12-01T07:00:00Z".to_owned();
                // A restart is launched on the deployed `-f` path, so
                // the fresh PID 1 passes the warm-gate argv probe even
                // when the pre-restart (bootstrap) instance did not.
                self.pid1_ok.set(true);
                if self.unhealthy_after_restart.get() {
                    self.listening.set(false);
                }
                Some(MockValue::Void)
            }
            _ => None,
        }
    }

    fn answer_cp(&self, sources_and_dest: &[String]) -> MockValue {
        let dest = sources_and_dest
            .last()
            .expect("cp carries a destination")
            .clone();
        let cstage = self.cstage.borrow().clone();
        let Some(cstage) = cstage else {
            panic!("cp before the container stage exists: {sources_and_dest:?}");
        };
        if dest.ends_with('/') {
            self.record("cp_groups");
            if self.cp_groups_err.get() {
                return MockValue::Err(RuntimeError::CommandFailed {
                    command: "podman cp".to_owned(),
                    status_code: Some(125),
                    stderr: "cp: copy failed".to_owned(),
                });
            }
            let mut files = self.files.borrow_mut();
            for (idx, (name, sha, size)) in self.groups.iter().enumerate() {
                let staged_sha = if self.corrupt_staged.get() == Some(idx) {
                    BAD_SHA.to_owned()
                } else {
                    sha.clone()
                };
                files.insert(
                    format!("{cstage}/{name}"),
                    FakeFile {
                        sha: staged_sha,
                        ino: self.fresh_ino(),
                        size: *size,
                    },
                );
            }
        } else if dest.ends_with("/squid.conf") {
            self.record("cp_candidate");
            let sha = if self.corrupt_candidate.get() {
                BAD_SHA.to_owned()
            } else {
                self.generation.clone()
            };
            self.files.borrow_mut().insert(
                format!("{cstage}/squid.conf"),
                FakeFile {
                    sha,
                    ino: self.fresh_ino(),
                    size: self.conf_len,
                },
            );
        } else {
            panic!("unexpected cp destination: {sources_and_dest:?}");
        }
        MockValue::Void
    }

    fn answer_exec(&self, argv: &[String]) -> MockValue {
        let out = |rc: i32, stdout: &str, stderr: &str| {
            MockValue::Output(CommandOutput {
                status_code: Some(rc),
                stdout: stdout.as_bytes().to_vec(),
                stderr: stderr.as_bytes().to_vec(),
            })
        };
        if argv.first().is_some_and(|a| a == "test") && argv.get(1).is_some_and(|d| d == "-d") {
            self.record("layout");
            return out(self.layout_rc, "", "");
        }
        if argv.first().is_some_and(|a| a == "mktemp") {
            self.record("mktemp");
            if self.mktemp_fail.get() {
                return out(1, "", "mktemp: failed to create directory");
            }
            let printed = if self.mktemp_bad_path.get() {
                "/tmp/evil stage".to_owned()
            } else {
                let n = self.stage_no.get();
                self.stage_no.set(n + 1);
                format!("{}/.egresslock-stage.m{n}", self.cfgdir)
            };
            self.dirs.borrow_mut().insert(printed.clone());
            *self.cstage.borrow_mut() = Some(printed.clone());
            return out(0, &printed, "");
        }
        if argv.first().is_some_and(|a| a == "squid") {
            self.record("parse");
            if self.parse_err.get() {
                return MockValue::Err(RuntimeError::TimedOut {
                    limit: Duration::from_secs(30),
                    killed_after_grace: false,
                });
            }
            return match self.parse_rc.get() {
                0 => out(0, "", ""),
                rc => out(rc, "", PARSE_DETAIL),
            };
        }
        if argv.first().is_some_and(|a| a == "ln") && argv.get(1).is_some_and(|d| d == "-T") {
            let dst = argv[3].clone();
            self.record(&format!(
                "ln {}",
                dst.rsplit('/').next().unwrap_or_default()
            ));
            if self.ln_fail.get() {
                return out(1, "", "ln: cannot create hard link: File exists");
            }
            let src = argv[2].clone();
            let staged = self.files.borrow().get(&src).cloned();
            let Some(mut f) = staged else {
                panic!("ln -T from a missing staged file: {argv:?}");
            };
            if self.ln_bad_bytes.get() {
                f.sha = BAD_SHA.to_owned();
            }
            self.files.borrow_mut().insert(dst, f);
            return out(0, "", "");
        }
        if argv.first().is_some_and(|a| a == "rm") {
            if argv.get(1).is_some_and(|d| d == "-f") {
                let path = argv[2].clone();
                self.record(&format!(
                    "rm_f {}",
                    path.rsplit('/').next().unwrap_or_default()
                ));
                self.files.borrow_mut().remove(&path);
                self.symlinks.borrow_mut().remove(&path);
                return out(0, "", "");
            }
            if argv.get(1).is_some_and(|d| d == "-rf") {
                let path = argv[2].clone();
                if self.cstage.borrow().as_deref() == Some(path.as_str()) {
                    self.record("sweep");
                    if self.pending_mv.get() {
                        self.pending_mv.set(false);
                        self.do_mv();
                    }
                    if self.sweep_fails.get() {
                        return out(1, "", "rm: permission denied");
                    }
                    self.sweep_cstage();
                    return out(0, "", "");
                }
                self.files.borrow_mut().remove(&path);
                self.dirs.borrow_mut().remove(&path);
                return out(0, "", "");
            }
        }
        if argv.first().is_some_and(|a| a == "bash") {
            let script = argv[2].as_str();
            if script.starts_with("# EGL-515 publish v1") {
                self.record("publish");
                match self.publish_mode.get() {
                    PublishMode::Lands => self.do_mv(),
                    PublishMode::LandsOnSweep => self.pending_mv.set(true),
                    PublishMode::Never => {}
                }
                if self.publish_rc.get() == 0 {
                    // The script sweeps the stage on a completed
                    // rename only; a failed/lost result leaves it for
                    // the host's quiescence sweep.
                    self.sweep_cstage();
                }
                return out(self.publish_rc.get(), "", "");
            }
            if script.starts_with("# EGL-515 batch v1") {
                return self.answer_batch(argv);
            }
            if script.starts_with("# EGL-515 reload-read v1") {
                self.record("reload_read");
                return self.answer_reload_read(argv);
            }
            if script == "kill -HUP 1" {
                self.record("hup");
                if self.restart_during_reload.get() {
                    *self.started_at.borrow_mut() = "2026-12-01T06:00:00Z".to_owned();
                } else if self.reload_replace.get() {
                    self.cache_ino.set(self.cache_ino.get() + 1);
                } else if self.reload_shrink.get() {
                    *self.cache_log.borrow_mut() = b"rot\n".to_vec();
                } else if self.reload_lands.get() {
                    let witness = format!(
                        "2026/12/01 04:00:01| Reconfiguring Squid Cache\n\
                         2026/12/01 04:00:01| Processing Configuration File: \
                         {}/squid.conf (depth 0)\n",
                        self.cfgdir
                    );
                    self.cache_log
                        .borrow_mut()
                        .extend_from_slice(witness.as_bytes());
                }
                return out(0, "", "");
            }
            if script.starts_with("exec 3<>/dev/tcp/127.0.0.1/") {
                return out(Self::rc_int(self.listening.get()), "", "");
            }
        }
        panic!("apply contract drift — unexpected exec {argv:?}");
    }
}

fn ok_output(rc: i32, stdout: &str) -> CommandOutput {
    CommandOutput {
        status_code: Some(rc),
        stdout: stdout.as_bytes().to_vec(),
        stderr: Vec::new(),
    }
}

fn scratch_dir(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir()
        .join("opencode")
        .join(format!("egl682-apply-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("scratch dir");
    dir
}

fn profile() -> ProfileConfig {
    ProfileConfig {
        name: ProfileName::from_str("main").unwrap(),
        subnet: "10.87.0.0/24".parse().unwrap(),
        gateway: GatewayConfig {
            ip: StrictIpv4::from_str("10.87.0.250").unwrap(),
            port: Port::try_from(3128u16).unwrap(),
        },
        read_timeout_secs: 900,
        direct_rules: Vec::new(),
    }
}

/// One wired-up apply fixture: the compiled bundle (so the test and
/// the code under test derive the exact same group set, shas, and
/// generation), the scripted container, and the host scratch dir.
struct Fixture {
    backend: MockBackend,
    gw: Rc<FakeGateway>,
    profile: ProfileConfig,
    state_dir: PathBuf,
    scope: ScopePrefix,
}

impl Fixture {
    fn new(tag: &str, cfgdir: &str, layout_rc: i32) -> Self {
        let profile = profile();
        let parsed =
            parse_proxy_allowlist(ALLOWLIST, &profile.name, "profiles/main/proxy.allowlist")
                .expect("allowlist fixture parses");
        let folded: Vec<egl_model::policy::AllowEntry> =
            parsed.into_iter().map(|entry| entry.entry).collect();
        let bundle = compile_squid_bundle(
            &profile,
            "profiles/main/proxy.allowlist",
            cfgdir,
            &folded,
            &[],
        )
        .expect("allowlist fixture compiles");
        let generation = to_hex(&sha256(bundle.squid_conf.as_bytes()));
        let gw = Rc::new(FakeGateway::new(
            cfgdir,
            layout_rc,
            &bundle,
            generation.clone(),
        ));
        assert!(
            gw.groups.len() >= 2,
            "the fixture allowlist must yield a reusable and a linkable group"
        );
        let backend = MockBackend::new();
        let wired = gw.clone();
        backend.set_op_responder(Box::new(move |op| wired.answer(op)));
        Self {
            backend,
            gw,
            profile,
            state_dir: scratch_dir(tag),
            scope: ScopePrefix::from_account(1000, Some("agent")),
        }
    }

    fn request(&self, force_restart: bool) -> GatewayApplyRequest<'_> {
        GatewayApplyRequest {
            profile: &self.profile,
            allowlist_bytes: ALLOWLIST,
            allowlist_src_display: "profiles/main/proxy.allowlist",
            gw_dns: &[],
            force_restart,
            state_dir: &self.state_dir,
        }
    }
}

/// Run one apply and return `(kind, own_calls)`.
fn run_apply(
    fx: &Fixture,
    force_restart: bool,
) -> (Result<(), GatewayApplyErrorKind>, Vec<String>) {
    let own: Rc<RefCell<Vec<String>>> = Rc::new(RefCell::new(Vec::new()));
    let sink = own.clone();
    let result = apply_gateway_allowlist(
        &fx.backend,
        &fx.request(force_restart),
        &GatewayApplyPolicy::instant(),
        &fx.scope,
        |gw| sink.borrow_mut().push(gw.to_owned()),
        || {},
    );
    let kind = match result {
        Ok(_) => Ok(()),
        Err(e) => Err(e.kind),
    };
    let own_calls = own.borrow().clone();
    (kind, own_calls)
}

fn sp6_note(verb: &str) -> String {
    format!(
        "gateway: note: podman reported an error while publishing the configuration, but \
         the deployed configuration matches the new bytes; the apply continued and {verb} \
         the running gateway to activate it."
    )
}

fn reload_warning(cfgdir: &str, problem: &str) -> String {
    format!(
        "warn: could not confirm the gateway reloaded {cfgdir}/squid.conf ({problem}); \
         restarting the gateway to apply the config — proxied connections through it may drop."
    )
}

// --- layout binding (EGL-369-D3) ------------------------------------------

#[test]
fn layout_probe_failure_fails_closed_before_any_staging() {
    let fx = Fixture::new("layout-125", CFGDIR, 125);
    let (kind, own) = run_apply(&fx, false);
    assert_eq!(
        kind,
        Err(GatewayApplyErrorKind::LayoutProbe {
            rc: Some(125),
            detail: String::new(),
        })
    );
    // Nothing else ran: no container stage probe, no host staging,
    // no ownership.
    assert_eq!(fx.gw.log.borrow().len(), 1);
    assert!(own.is_empty());
}

#[test]
fn agent_legacy_layout_binds_the_old_cfgdir() {
    let fx = Fixture::new("legacy", CFGDIR_OLD, 1);
    let own: Rc<RefCell<Vec<String>>> = Rc::new(RefCell::new(Vec::new()));
    let sink = own.clone();
    let out = apply_gateway_allowlist(
        &fx.backend,
        &fx.request(false),
        &GatewayApplyPolicy::instant(),
        &fx.scope,
        |gw| sink.borrow_mut().push(gw.to_owned()),
        || {},
    )
    .expect("legacy layout applies");
    assert_eq!(out.bound.layout, GatewayLayout::AgentLegacy);
    assert_eq!(own.borrow().as_slice(), [GWNAME]);
    assert!(fx
        .gw
        .files
        .borrow()
        .contains_key(&format!("{CFGDIR_OLD}/squid.conf")));
}

// --- the clean apply (EGL-417 reuse + no-clobber link + warm reload) -------

#[test]
fn happy_path_reuses_existing_groups_links_absent_ones_and_reloads_warm() {
    let fx = Fixture::new("happy", CFGDIR, 0);
    // One group already deployed byte-identically (reuse), one absent
    // (published with the no-clobber link).
    fx.gw.seed_deployed_group(0);
    let own: Rc<RefCell<Vec<String>>> = Rc::new(RefCell::new(Vec::new()));
    let sink = own.clone();
    let out = apply_gateway_allowlist(
        &fx.backend,
        &fx.request(false),
        &GatewayApplyPolicy::instant(),
        &fx.scope,
        |gw| sink.borrow_mut().push(gw.to_owned()),
        || {},
    )
    .expect("the scripted clean apply publishes and activates");

    assert_eq!(out.activation, GatewayActivationKind::Reloaded);
    assert!(out.notes_and_warnings.is_empty());
    // The gateway is owned exactly once, at the committed transition.
    assert_eq!(own.borrow().as_slice(), [GWNAME]);
    // Bound state: the compiled generation and the deployed stat
    // identity the model actually returned.
    assert_eq!(out.bound.layout, GatewayLayout::Egresslock);
    assert_eq!(out.bound.generation_sha256, fx.gw.generation);
    assert_eq!(out.bound.conf_stat_ident, fx.gw.deployed_ident());
    // The deployed conf IS the new generation.
    assert_eq!(
        fx.gw.files.borrow().get(&fx.gw.tgt_path()).unwrap().sha,
        out.bound.generation_sha256
    );
    // Reuse: only the absent group was linked; the pre-existing one
    // was never re-linked or removed.
    let lns: Vec<String> = fx
        .gw
        .log
        .borrow()
        .iter()
        .filter(|l| l.starts_with("ln "))
        .cloned()
        .collect();
    assert_eq!(lns, vec![format!("ln {}", fx.gw.groups[1].0)]);
    assert!(!fx.gw.log_contains(&format!("rm_f {}", fx.gw.groups[0].0)));
    // The linked group's deployed bytes match its staged sha.
    assert_eq!(
        fx.gw.deployed_group_sha(1).as_deref(),
        Some(fx.gw.groups[1].1.as_str())
    );
    // The container stage is gone (script-swept on the completed
    // rename) and the warm reload was used, not a restart.
    assert!(fx.gw.log_contains("hup"));
    assert!(!fx.gw.log_contains("restart"));
    assert!(fx.gw.dirs.borrow().is_empty());
}

// --- `squid -k parse` (EGL-283) --------------------------------------------

#[test]
fn parse_rejection_keeps_the_detail_rolls_back_and_never_touches_preexisting() {
    let fx = Fixture::new("parse-reject", CFGDIR, 0);
    fx.gw.seed_deployed_group(0);
    fx.gw.parse_rc.set(1);
    let (kind, own) = run_apply(&fx, false);
    assert_eq!(
        kind,
        Err(GatewayApplyErrorKind::ParseRejected {
            detail: PARSE_DETAIL.to_owned(),
        })
    );
    // PreCommit: `disallow` may restore its source; the run owned
    // nothing and published nothing.
    assert!(own.is_empty());
    assert!(!fx.gw.log_contains("publish"));
    // The just-linked group was rolled back, the pre-existing group
    // survives, and the container stage is gone.
    assert!(fx.gw.deployed_group_sha(1).is_none());
    assert!(fx.gw.deployed_group_sha(0).is_some());
    assert!(fx.gw.dirs.borrow().is_empty());
}

/// EGL-782 R2: the pre-publication hook fires exactly once after the
/// parse succeeded and immediately before the publish script dispatch.
#[test]
fn on_before_publish_fires_once_after_parse_and_before_publish() {
    let fx = Fixture::new("before-publish", CFGDIR, 0);
    fx.gw.seed_deployed_group(0);
    let calls = Rc::new(Cell::new(0usize));
    let counter = calls.clone();
    let log = &fx.gw.log;
    let out = apply_gateway_allowlist(
        &fx.backend,
        &fx.request(false),
        &GatewayApplyPolicy::instant(),
        &fx.scope,
        |_| {},
        || {
            counter.set(counter.get() + 1);
            log.borrow_mut().push("before_publish".to_owned());
        },
    )
    .expect("the clean apply publishes and activates");
    assert_eq!(out.activation, GatewayActivationKind::Reloaded);
    assert_eq!(calls.get(), 1, "the hook fires exactly once");
    let log = fx.gw.log.borrow();
    let parse = log.iter().position(|l| l == "parse").expect("parse logged");
    let hook = log
        .iter()
        .position(|l| l == "before_publish")
        .expect("hook logged");
    let publish = log
        .iter()
        .position(|l| l == "publish")
        .expect("publish logged");
    assert!(
        parse < hook && hook < publish,
        "hook must fire after parse and before publish: {log:?}"
    );
    assert_eq!(
        publish,
        hook + 1,
        "nothing runs between the hook and the publish dispatch: {log:?}"
    );
}

/// EGL-782 R2: a parse rejection fails before publication, so the
/// pre-publication hook must never fire.
#[test]
fn on_before_publish_does_not_fire_on_parse_rejection() {
    let fx = Fixture::new("before-publish-parse", CFGDIR, 0);
    fx.gw.seed_deployed_group(0);
    fx.gw.parse_rc.set(1);
    let calls = Rc::new(Cell::new(0usize));
    let counter = calls.clone();
    let err = apply_gateway_allowlist(
        &fx.backend,
        &fx.request(false),
        &GatewayApplyPolicy::instant(),
        &fx.scope,
        |_| {},
        || counter.set(counter.get() + 1),
    )
    .expect_err("a parse rejection is PreCommit");
    assert_eq!(
        err.kind,
        GatewayApplyErrorKind::ParseRejected {
            detail: PARSE_DETAIL.to_owned(),
        }
    );
    assert_eq!(calls.get(), 0, "the hook must not fire before publication");
    assert!(!fx.gw.log_contains("publish"));
}

#[test]
fn parse_exec_error_discloses_the_runtime_failure() {
    // R-EGL-682-3 F2 / matrix R6: the exec `Err(_)` arm must keep
    // the runtime failure's own wording, not an empty detail.
    let fx = Fixture::new("parse-exec-err", CFGDIR, 0);
    fx.gw.seed_deployed_group(0);
    fx.gw.parse_err.set(true);
    let (kind, _) = run_apply(&fx, false);
    let timeout = RuntimeError::TimedOut {
        limit: Duration::from_secs(30),
        killed_after_grace: false,
    };
    assert_eq!(
        kind,
        Err(GatewayApplyErrorKind::ParseRejected {
            detail: failure_detail(&timeout),
        })
    );
    let detail = match kind {
        Err(GatewayApplyErrorKind::ParseRejected { detail }) => detail,
        other => panic!("expected ParseRejected, got {other:?}"),
    };
    assert!(!detail.is_empty());
    assert_eq!(
        detail,
        "the container-runtime command did not finish within 30 seconds and was stopped"
    );
}

// --- group staging / no-clobber publication (EGL-417, EGL-515) -------------

#[test]
fn no_clobber_link_failure_rolls_back_without_touching_preexisting() {
    let fx = Fixture::new("ln-fail", CFGDIR, 0);
    fx.gw.seed_deployed_group(0);
    fx.gw.ln_fail.set(true);
    let (kind, own) = run_apply(&fx, false);
    assert_eq!(kind, Err(GatewayApplyErrorKind::NoClobberLink));
    // The failed link was never appended to the created set, so
    // rollback removed nothing the run did not create — and the
    // pre-existing deployed group survives untouched.
    assert!(own.is_empty());
    assert!(fx.gw.deployed_group_sha(0).is_some());
    assert!(fx.gw.deployed_group_sha(1).is_none());
    assert!(fx.gw.dirs.borrow().is_empty());
}

#[test]
fn published_link_verify_failure_rolls_back_the_created_link_only() {
    let fx = Fixture::new("ln-bad-bytes", CFGDIR, 0);
    fx.gw.seed_deployed_group(0);
    fx.gw.ln_bad_bytes.set(true);
    let (kind, own) = run_apply(&fx, false);
    assert_eq!(kind, Err(GatewayApplyErrorKind::PublishedFileVerify));
    // The created link exists but its bytes are wrong — rollback
    // removes exactly it, never the pre-existing group.
    assert!(fx.gw.deployed_group_sha(1).is_none());
    assert!(fx.gw.deployed_group_sha(0).is_some());
    assert!(own.is_empty());
    assert!(fx.gw.dirs.borrow().is_empty());
}

#[test]
fn deployed_group_symlink_refuses_precommit() {
    let fx = Fixture::new("group-symlink", CFGDIR, 0);
    fx.gw.seed_deployed_group(0);
    fx.gw.seed_group_symlink(1);
    let (kind, own) = run_apply(&fx, false);
    assert_eq!(
        kind,
        Err(GatewayApplyErrorKind::PublishTargetNonRegular {
            name: fx.gw.groups[1].0.clone(),
            path: fx.gw.deployed_group_path(1),
        })
    );
    // The pre-existing symlink is NOT removed by rollback.
    assert!(fx
        .gw
        .symlinks
        .borrow()
        .contains(&fx.gw.deployed_group_path(1)));
    assert!(own.is_empty());
}

#[test]
fn deployed_group_byte_mismatch_refuses_precommit() {
    let fx = Fixture::new("group-bytes", CFGDIR, 0);
    fx.gw.seed_deployed_group(0);
    fx.gw.seed_deployed_group_bad(1);
    let (kind, own) = run_apply(&fx, false);
    assert_eq!(
        kind,
        Err(GatewayApplyErrorKind::PublishByteMismatch {
            name: fx.gw.groups[1].0.clone(),
        })
    );
    // The differing deployed bytes survive — never clobbered.
    assert_eq!(fx.gw.deployed_group_sha(1).as_deref(), Some(BAD_SHA));
    assert!(own.is_empty());
}

#[test]
fn deployed_group_probe_error_fails_closed() {
    let fx = Fixture::new("group-probe-err", CFGDIR, 0);
    fx.gw.seed_deployed_group(0);
    fx.gw.probe_err_group.set(Some(1));
    let (kind, own) = run_apply(&fx, false);
    assert_eq!(kind, Err(GatewayApplyErrorKind::DeployedProbe { op: "-e" }));
    assert!(own.is_empty());
}

#[test]
fn staged_group_hash_mismatch_refuses_precommit() {
    let fx = Fixture::new("staged-corrupt", CFGDIR, 0);
    fx.gw.seed_deployed_group(0);
    fx.gw.corrupt_staged.set(Some(1));
    let (kind, own) = run_apply(&fx, false);
    assert_eq!(kind, Err(GatewayApplyErrorKind::StagedFileVerify));
    assert!(own.is_empty());
    assert!(fx.gw.deployed_group_sha(0).is_some());
}

#[test]
fn copy_groups_failure_rolls_back() {
    let fx = Fixture::new("cp-groups-err", CFGDIR, 0);
    fx.gw.seed_deployed_group(0);
    fx.gw.cp_groups_err.set(true);
    let (kind, own) = run_apply(&fx, false);
    assert_eq!(kind, Err(GatewayApplyErrorKind::CopyGroups));
    assert!(own.is_empty());
}

// --- candidate staging ------------------------------------------------------

#[test]
fn staged_candidate_hash_mismatch_refuses_precommit() {
    let fx = Fixture::new("cand-corrupt", CFGDIR, 0);
    fx.gw.seed_deployed_group(0);
    fx.gw.corrupt_candidate.set(true);
    let (kind, own) = run_apply(&fx, false);
    assert_eq!(kind, Err(GatewayApplyErrorKind::StagedCandidateVerify));
    assert!(own.is_empty());
}

#[test]
fn deployed_conf_symlink_refuses_precommit() {
    let fx = Fixture::new("conf-symlink", CFGDIR, 0);
    fx.gw.seed_conf_symlink();
    let (kind, own) = run_apply(&fx, false);
    assert_eq!(
        kind,
        Err(GatewayApplyErrorKind::TargetSymlink {
            path: fx.gw.tgt_path(),
        })
    );
    assert!(own.is_empty());
}

#[test]
fn container_stage_path_shape_is_enforced() {
    let fx = Fixture::new("mktemp-bad", CFGDIR, 0);
    fx.gw.mktemp_bad_path.set(true);
    let (kind, own) = run_apply(&fx, false);
    assert_eq!(
        kind,
        Err(GatewayApplyErrorKind::ContainerStagePath {
            cstage: "/tmp/evil stage".to_owned(),
        })
    );
    assert!(own.is_empty());
}

#[test]
fn container_stage_failure_fails_closed() {
    let fx = Fixture::new("mktemp-fail", CFGDIR, 0);
    fx.gw.mktemp_fail.set(true);
    let (kind, own) = run_apply(&fx, false);
    assert_eq!(kind, Err(GatewayApplyErrorKind::ContainerStage));
    assert!(own.is_empty());
}

// --- EGL-395 quiescence resolution ----------------------------------------

#[test]
fn lost_rename_that_landed_is_proven_by_the_re_reads_and_notes_sp6() {
    // The publish exec lost its client result (rc 1) but the rename
    // landed: the quiescence re-reads must prove the deployed bytes
    // and the apply continues (S-P6 note), never `PublicationUnknown`.
    let fx = Fixture::new("sp6-landed", CFGDIR, 0);
    fx.gw.seed_deployed_group(0);
    fx.gw.publish_rc.set(1);
    let own: Rc<RefCell<Vec<String>>> = Rc::new(RefCell::new(Vec::new()));
    let sink = own.clone();
    let out = apply_gateway_allowlist(
        &fx.backend,
        &fx.request(false),
        &GatewayApplyPolicy::instant(),
        &fx.scope,
        |gw| sink.borrow_mut().push(gw.to_owned()),
        || {},
    )
    .expect("a landed rename is published, not unknown");
    assert_eq!(out.activation, GatewayActivationKind::Reloaded);
    assert_eq!(out.notes_and_warnings, vec![sp6_note("reloaded")]);
    assert_eq!(own.borrow().as_slice(), [GWNAME]);
    assert_eq!(
        fx.gw.files.borrow().get(&fx.gw.tgt_path()).unwrap().sha,
        out.bound.generation_sha256
    );
}

#[test]
fn lost_rename_landing_at_the_sweep_is_proven_published() {
    // The rename result is lost AND the re-reads miss it — it only
    // becomes visible inside the stage-sweep proof window. This is
    // the S-P6 landed-at-sweep branch the reviewer's second mutation
    // flipped: anything but `Ok` here means the sweep-window read
    // stopped blessing the landed generation.
    let fx = Fixture::new("sp6-sweep", CFGDIR, 0);
    fx.gw.seed_deployed_group(0);
    fx.gw.publish_rc.set(1);
    fx.gw.publish_mode.set(PublishMode::LandsOnSweep);
    let own: Rc<RefCell<Vec<String>>> = Rc::new(RefCell::new(Vec::new()));
    let sink = own.clone();
    let out = apply_gateway_allowlist(
        &fx.backend,
        &fx.request(false),
        &GatewayApplyPolicy::instant(),
        &fx.scope,
        |gw| sink.borrow_mut().push(gw.to_owned()),
        || {},
    )
    .expect("the sweep-window proof publishes the landed rename");
    assert_eq!(out.activation, GatewayActivationKind::Reloaded);
    assert_eq!(out.notes_and_warnings, vec![sp6_note("reloaded")]);
    assert_eq!(own.borrow().as_slice(), [GWNAME]);
    // The swept stage is really gone.
    assert!(fx.gw.dirs.borrow().is_empty());
}

#[test]
fn proven_precommit_absence_rolls_back_created_links_only() {
    // No prior deployed conf; the rename provably never happened and
    // the swept stage is gone: proven pre-publication, rolled back,
    // `disallow` may restore its source.
    let fx = Fixture::new("precommit-absent", CFGDIR, 0);
    fx.gw.seed_deployed_group(0);
    fx.gw.publish_rc.set(1);
    fx.gw.publish_mode.set(PublishMode::Never);
    let (kind, own) = run_apply(&fx, false);
    assert_eq!(kind, Err(GatewayApplyErrorKind::SwapFailedPreCommit));
    assert!(own.is_empty());
    assert!(!fx.gw.log_contains("publish_mv"));
    // The created link was removed; the pre-existing reused group was
    // not.
    assert!(fx.gw.deployed_group_sha(1).is_none());
    assert!(fx.gw.deployed_group_sha(0).is_some());
    assert!(fx.gw.dirs.borrow().is_empty());
}

#[test]
fn proven_precommit_old_generation_rolls_back() {
    // A prior deployed conf is still provably the OLD generation
    // after the swept stage: proven pre-publication.
    let fx = Fixture::new("precommit-old", CFGDIR, 0);
    fx.gw.seed_deployed_group(0);
    fx.gw.seed_old_conf(BAD_SHA);
    fx.gw.publish_rc.set(1);
    fx.gw.publish_mode.set(PublishMode::Never);
    let (kind, own) = run_apply(&fx, false);
    assert_eq!(kind, Err(GatewayApplyErrorKind::SwapFailedPreCommit));
    assert!(own.is_empty());
    // The old deployed bytes survive, never clobbered by a rollback.
    assert_eq!(
        fx.gw.files.borrow().get(&fx.gw.tgt_path()).unwrap().sha,
        BAD_SHA
    );
    assert!(fx.gw.deployed_group_sha(0).is_some());
}

#[test]
fn unprovable_publication_is_s_p4_never_owning_never_restoring() {
    // The sweep cannot prove the stage gone: the rename outcome is
    // unknowable. S-P4 — never restore the source, never own a
    // pre-existing gateway, never roll the created links back.
    let fx = Fixture::new("sp4-unknown", CFGDIR, 0);
    fx.gw.seed_deployed_group(0);
    fx.gw.seed_old_conf(BAD_SHA);
    fx.gw.publish_rc.set(1);
    fx.gw.publish_mode.set(PublishMode::Never);
    fx.gw.sweep_fails.set(true);
    let own: Rc<RefCell<Vec<String>>> = Rc::new(RefCell::new(Vec::new()));
    let sink = own.clone();
    let err = apply_gateway_allowlist(
        &fx.backend,
        &fx.request(false),
        &GatewayApplyPolicy::instant(),
        &fx.scope,
        |gw| sink.borrow_mut().push(gw.to_owned()),
        || {},
    )
    .expect_err("an unprovable rename is never blessed");
    assert_eq!(err.kind, GatewayApplyErrorKind::PublicationUnknown);
    // The unwind contract the disclosure state machines consume.
    assert_eq!(err.progress, GatewayApplyProgress::PublicationUnknown);
    // Never owned, never killed by this run.
    assert!(own.borrow().is_empty());
    // The created link was NOT rolled back (the publication may have
    // landed) and the old deployed conf was left exactly as it was.
    assert!(fx.gw.deployed_group_sha(1).is_some());
    assert_eq!(
        fx.gw.files.borrow().get(&fx.gw.tgt_path()).unwrap().sha,
        BAD_SHA
    );
}

// --- the committed-unactivated boundary (EGL-394 F1, S-P5) ----------------

#[test]
fn unreadable_ident_is_committed_unactivated_and_owned() {
    // Publication is proven but the stat identity is unreadable: the
    // gateway IS owned (S-P5), activation never attempted.
    let fx = Fixture::new("ident-unreadable", CFGDIR, 0);
    fx.gw.seed_deployed_group(0);
    fx.gw.break_stat_ident.set(true);
    let own: Rc<RefCell<Vec<String>>> = Rc::new(RefCell::new(Vec::new()));
    let sink = own.clone();
    let err = apply_gateway_allowlist(
        &fx.backend,
        &fx.request(false),
        &GatewayApplyPolicy::instant(),
        &fx.scope,
        |gw| sink.borrow_mut().push(gw.to_owned()),
        || {},
    )
    .expect_err("an unreadable ident is committed but unactivated");
    assert_eq!(err.kind, GatewayApplyErrorKind::PublicationIdentUnreadable);
    assert_eq!(err.progress, GatewayApplyProgress::CommittedUnactivated);
    assert_eq!(own.borrow().as_slice(), [GWNAME]);
    // The new bytes ARE deployed.
    assert_eq!(
        fx.gw.files.borrow().get(&fx.gw.tgt_path()).unwrap().sha,
        err.generation.unwrap()
    );
}

#[test]
fn deployed_conf_swap_after_publication_fails_the_activation() {
    // EGL-394 F1: byte-identical replacement on a new inode between
    // the publication proof and the active check. Identical
    // SHA-256 must NOT bless it — the stat identity binds.
    let fx = Fixture::new("ident-swap", CFGDIR, 0);
    fx.gw.seed_deployed_group(0);
    fx.gw.swap_ident_after_publish.set(true);
    let own: Rc<RefCell<Vec<String>>> = Rc::new(RefCell::new(Vec::new()));
    let sink = own.clone();
    let err = apply_gateway_allowlist(
        &fx.backend,
        &fx.request(false),
        &GatewayApplyPolicy::instant(),
        &fx.scope,
        |gw| sink.borrow_mut().push(gw.to_owned()),
        || {},
    )
    .expect_err("a swapped deployed conf fails the activation proof");
    assert_eq!(
        err.kind,
        GatewayApplyErrorKind::ActivationMismatch {
            problem: format!(
                "the deployed {CFGDIR}/squid.conf changed after the running gateway loaded it"
            ),
        }
    );
    assert_eq!(err.progress, GatewayApplyProgress::CommittedUnactivated);
    assert_eq!(own.borrow().as_slice(), [GWNAME]);
    // The restart fallback really ran and still could not prove the
    // running instance held the published ident.
    assert!(fx.gw.log_contains("restart"));
}

// --- activation: warm reload, fallback restarts, cold path (EGL-394) -----

#[test]
fn cache_log_rotation_is_terminal_and_falls_back_to_restart() {
    // EGL-394 F2: a shrunken cache.log is TERMINAL — no further poll
    // may bless the reload; the fallback restart carries the exact
    // warning.
    let fx = Fixture::new("reload-shrink", CFGDIR, 0);
    fx.gw.seed_deployed_group(0);
    fx.gw.reload_shrink.set(true);
    let own: Rc<RefCell<Vec<String>>> = Rc::new(RefCell::new(Vec::new()));
    let sink = own.clone();
    let out = apply_gateway_allowlist(
        &fx.backend,
        &fx.request(false),
        &GatewayApplyPolicy::instant(),
        &fx.scope,
        |gw| sink.borrow_mut().push(gw.to_owned()),
        || {},
    )
    .expect("the fallback restart still activates the config");
    assert_eq!(
        out.activation,
        GatewayActivationKind::RestartedAfterReloadAttempt
    );
    assert_eq!(
        out.notes_and_warnings,
        vec![reload_warning(
            CFGDIR,
            "the gateway cache log was rotated during the reload"
        )]
    );
    assert_eq!(own.borrow().as_slice(), [GWNAME]);
    assert!(fx.gw.log_contains("restart"));
}

#[test]
fn cache_log_replacement_is_terminal_and_falls_back_to_restart() {
    // EGL-394 H2: the log's inode swapped — same terminal fallback.
    let fx = Fixture::new("reload-replace", CFGDIR, 0);
    fx.gw.seed_deployed_group(0);
    fx.gw.reload_replace.set(true);
    let own: Rc<RefCell<Vec<String>>> = Rc::new(RefCell::new(Vec::new()));
    let sink = own.clone();
    let out = apply_gateway_allowlist(
        &fx.backend,
        &fx.request(false),
        &GatewayApplyPolicy::instant(),
        &fx.scope,
        |gw| sink.borrow_mut().push(gw.to_owned()),
        || {},
    )
    .expect("the fallback restart still activates the config");
    assert_eq!(
        out.activation,
        GatewayActivationKind::RestartedAfterReloadAttempt
    );
    assert_eq!(
        out.notes_and_warnings,
        vec![reload_warning(
            CFGDIR,
            "the gateway cache log was replaced during the reload"
        )]
    );
    assert_eq!(own.borrow().as_slice(), [GWNAME]);
}

#[test]
fn missing_cache_log_falls_back_to_restart_with_the_problem_named() {
    let fx = Fixture::new("reload-nolog", CFGDIR, 0);
    fx.gw.seed_deployed_group(0);
    fx.gw.cache_present.set(false);
    let own: Rc<RefCell<Vec<String>>> = Rc::new(RefCell::new(Vec::new()));
    let sink = own.clone();
    let out = apply_gateway_allowlist(
        &fx.backend,
        &fx.request(false),
        &GatewayApplyPolicy::instant(),
        &fx.scope,
        |gw| sink.borrow_mut().push(gw.to_owned()),
        || {},
    )
    .expect("the fallback restart still activates the config");
    assert_eq!(
        out.activation,
        GatewayActivationKind::RestartedAfterReloadAttempt
    );
    assert_eq!(
        out.notes_and_warnings,
        vec![reload_warning(
            CFGDIR,
            "the gateway cache log could not be read before the reload"
        )]
    );
    assert_eq!(own.borrow().as_slice(), [GWNAME]);
}

#[test]
fn gateway_restart_mid_reload_waits_for_the_new_instance_and_reports() {
    // Mid-reload `StartedAt` change: the poll stops, the new instance
    // is waited out and proven on the deployed bytes — with the exact
    // dropped-connections warning, and no host-side restart.
    let fx = Fixture::new("mid-reload-restart", CFGDIR, 0);
    fx.gw.seed_deployed_group(0);
    fx.gw.restart_during_reload.set(true);
    let own: Rc<RefCell<Vec<String>>> = Rc::new(RefCell::new(Vec::new()));
    let sink = own.clone();
    let out = apply_gateway_allowlist(
        &fx.backend,
        &fx.request(false),
        &GatewayApplyPolicy::instant(),
        &fx.scope,
        |gw| sink.borrow_mut().push(gw.to_owned()),
        || {},
    )
    .expect("the restarted instance is proven on the new bytes");
    assert_eq!(
        out.activation,
        GatewayActivationKind::RestartedAfterReloadAttempt
    );
    assert_eq!(
        out.notes_and_warnings,
        vec![
            "warn: the gateway restarted while applying the config — proxied connections \
             through it may have dropped; the new config is active and verified."
                .to_owned()
        ]
    );
    assert_eq!(own.borrow().as_slice(), [GWNAME]);
    assert!(!fx.gw.log_contains("restart"));
}

#[test]
fn cold_bootstrap_gateway_restarts_silently_without_a_reload_warning() {
    // EGL-702: Squid's first start runs on the image's
    // `/etc/squid/squid.conf`, so the PID-1 argv gate fails on every
    // cold/bootstrap apply. That instance takes the normal legacy
    // restart — silently. The pre-fix placement marked the restart as
    // an attempted-and-failed reload and emitted the fallback warning
    // with an empty `()` problem.
    let fx = Fixture::new("cold-bootstrap", CFGDIR, 0);
    fx.gw.seed_deployed_group(0);
    fx.gw.pid1_ok.set(false);
    let own: Rc<RefCell<Vec<String>>> = Rc::new(RefCell::new(Vec::new()));
    let sink = own.clone();
    let out = apply_gateway_allowlist(
        &fx.backend,
        &fx.request(false),
        &GatewayApplyPolicy::instant(),
        &fx.scope,
        |gw| sink.borrow_mut().push(gw.to_owned()),
        || {},
    )
    .expect("the cold restart activates the config");
    assert_eq!(out.activation, GatewayActivationKind::RestartedCold);
    assert!(
        out.notes_and_warnings.is_empty(),
        "a cold/bootstrap restart must not carry a reload warning: {:?}",
        out.notes_and_warnings
    );
    assert!(!fx.gw.log_contains("hup"));
    assert!(!fx.gw.log_contains("reload_read"));
    assert!(fx.gw.log_contains("restart"));
    assert_eq!(own.borrow().as_slice(), [GWNAME]);
}

#[test]
fn force_restart_skips_the_warm_gate_and_cold_restarts() {
    // `disallow` passes `force_restart = true` so revocation drops
    // established CONNECT tunnels: no HUP, no reload read, one
    // restart, cold kind.
    let fx = Fixture::new("force-restart", CFGDIR, 0);
    fx.gw.seed_deployed_group(0);
    let own: Rc<RefCell<Vec<String>>> = Rc::new(RefCell::new(Vec::new()));
    let sink = own.clone();
    let out = apply_gateway_allowlist(
        &fx.backend,
        &fx.request(true),
        &GatewayApplyPolicy::instant(),
        &fx.scope,
        |gw| sink.borrow_mut().push(gw.to_owned()),
        || {},
    )
    .expect("the cold restart activates the config");
    assert_eq!(out.activation, GatewayActivationKind::RestartedCold);
    assert_eq!(own.borrow().as_slice(), [GWNAME]);
    assert!(!fx.gw.log_contains("hup"));
    assert!(!fx.gw.log_contains("reload_read"));
    assert!(fx.gw.log_contains("restart"));
}

#[test]
fn restart_that_never_comes_back_is_committed_unactivated() {
    let fx = Fixture::new("unhealthy", CFGDIR, 0);
    fx.gw.seed_deployed_group(0);
    fx.gw.unhealthy_after_restart.set(true);
    let own: Rc<RefCell<Vec<String>>> = Rc::new(RefCell::new(Vec::new()));
    let sink = own.clone();
    let err = apply_gateway_allowlist(
        &fx.backend,
        &fx.request(true),
        &GatewayApplyPolicy::instant(),
        &fx.scope,
        |gw| sink.borrow_mut().push(gw.to_owned()),
        || {},
    )
    .expect_err("a gateway that never answers is committed but unactivated");
    assert_eq!(
        err.kind,
        GatewayApplyErrorKind::ActivationUnhealthy { cause: None }
    );
    assert_eq!(err.progress, GatewayApplyProgress::CommittedUnactivated);
    assert_eq!(own.borrow().as_slice(), [GWNAME]);
}

#[test]
fn failed_restart_is_committed_unactivated_with_the_runtime_cause() {
    // EGL-702 F4: a restart command that reports failure has not
    // activated anything (the frozen `rt_restart` rc aborts the apply).
    // The refusal must stay CommittedUnactivated and carry podman's own
    // wording, not silently fall through to the health wait/mismatch.
    let fx = Fixture::new("restart-fail", CFGDIR, 0);
    fx.gw.seed_deployed_group(0);
    fx.gw.restart_fails.set(true);
    let own: Rc<RefCell<Vec<String>>> = Rc::new(RefCell::new(Vec::new()));
    let sink = own.clone();
    let err = apply_gateway_allowlist(
        &fx.backend,
        &fx.request(true),
        &GatewayApplyPolicy::instant(),
        &fx.scope,
        |gw| sink.borrow_mut().push(gw.to_owned()),
        || {},
    )
    .expect_err("a failed restart is committed but unactivated");
    assert_eq!(
        err.kind,
        GatewayApplyErrorKind::ActivationUnhealthy {
            cause: Some("the restart failed: Error: mock restart failed".to_owned())
        }
    );
    assert_eq!(err.progress, GatewayApplyProgress::CommittedUnactivated);
    assert!(
        err.to_string().contains("Error: mock restart failed"),
        "the podman cause must survive: {err}"
    );
    assert_eq!(own.borrow().as_slice(), [GWNAME]);
}
