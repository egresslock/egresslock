//! The EGL-515 batched container-probe protocol — one `podman exec`
//! window for every read-only probe the gateway lifecycle needs
//! (EGL-681 P2/D2, port of `egresslock:5761-6086`).
//!
//! [`GW_BATCH_SCRIPT`] is the container-side script VERBATIM (D2):
//! its `# EGL-515 batch v1` marker and `$0 == egl515-batch` shape are
//! matched by `tests/lib.sh:1965`'s mock dispatcher, so the Rust host
//! side must keep the exact argv contract
//! `bash -c <GW_BATCH_SCRIPT> egl515-batch <key> <op> <path>...`.
//! One exec answers the whole batch (one round trip), and the
//! fail-closed parser here keeps the whole-batch invariant:
//!
//! **A failed exec, a blank line (F4), a missing/duplicate/unknown
//! record, a payload TAB, or an rc outside `0..=2` makes EVERY
//! requested key `ProbeError` — a failed or partial batch is never
//! read as "absent"** (`gw_batch_parse` parity, `:5985-6038`).
//!
//! Documented deltas from the frozen Bash text:
//! - A batch whose output lacks one of the requested keys invalidates
//!   the WHOLE batch (`seen.len() != requested.len()`); Bash leaves
//!   the other keys' parsed values standing and only the missing key
//!   reads rc 2. Tightening, same direction as every other rule here.
//! - The reload/publish/cleanup sibling scripts (`GW_RELOAD_SCRIPT`,
//!   `GW_PUBLISH_SCRIPT`, `GW_CLEANUP_SCRIPT`) are Chunk 1.5c's
//!   (Squid config staging); only the batch protocol ships here.

use std::ffi::OsStr;

use crate::backend::RuntimeBackend;
use crate::hardening::KitCapsState;

/// The container-side batch runner, byte-identical to the Bash
/// heredoc (`egresslock:5772-5855`) — including the
/// `# EGL-515 batch v1` marker the kit mock dispatcher matches.
pub const GW_BATCH_SCRIPT: &str = r#"# EGL-515 batch v1
set -o pipefail
while (( $# )); do
    key="$1"; op="$2"; path="$3"; shift 3
    out=""; rc=0
    case "$op" in
        e) test -e "$path" || rc=$? ;;
        L) test -L "$path" || rc=$? ;;
        f) test -f "$path" || rc=$? ;;
        h) out="$(sha256sum -- "$path" 2>/dev/null)" || rc=$?
           out="${out%%[[:space:]]*}" ;;
        i) out="$(stat -c "%d:%i %s %z" -- "$path" 2>/dev/null)" || rc=$? ;;
        s) out="$(stat -c "%d:%i %s" -- "$path" 2>/dev/null)" || rc=$? ;;
        m) out="$(stat -c %Y -- "$path" 2>/dev/null)" || rc=$? ;;
        B) out="$(stat -c "%d:%i %s" -- "$path" 2>/dev/null)" || rc=$?
           if (( rc == 0 )); then
               bsz="${out##* }"
               bhash=""
               if [[ ! "$bsz" =~ ^[0-9]+$ ]]; then
                   rc=2
               elif (( bsz > 0 )); then
                   bplen=$bsz
                   (( bplen > 4096 )) && bplen=4096
                   bhash="$(head -c "$bplen" -- "$path" | sha256sum)" || rc=$?
                   bhash="${bhash%%[[:space:]]*}"
                   if (( rc != 0 )) || [[ ! "$bhash" =~ ^[0-9a-f]{64}$ ]]; then
                       rc=2
                   fi
               fi
               if (( rc == 0 )); then
                   out="$out $bhash"
               fi
           fi ;;
        P) if (exec 3<>"/dev/tcp/127.0.0.1/$path") 2>/dev/null; then rc=0; else rc=1; fi ;;
        G) gport="${path%%|*}"; grest="${path#*|}"
           gurl="${grest%%|*}"; ghost="${grest#*|}"
           if [[ "$gport" =~ ^[0-9]+$ && -n "$gurl" && -n "$ghost" ]]; then
               gout=""
               if gout="$( ( exec 3<>"/dev/tcp/127.0.0.1/$gport"
                              printf 'GET %s HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n\r\n' "$gurl" "$ghost" >&3
                              timeout 5 cat <&3 ) 2>/dev/null )"; then
                   out="$(printf '%s' "$gout" | base64 -w0)" || { rc=2; out=""; }
               else
                   rc=2
               fi
           else
               rc=2
           fi ;;
        C) st="$(cat -- "$path" 2>/dev/null)" || rc=$?
           if (( rc != 0 )) || [[ -z "$st" ]]; then
               rc=2; out=""
           else
               caps="$(awk '/^CapEff:/{print $2; exit}' <<<"$st")"
               nnp="$(awk '/^NoNewPrivs:/{print $2; exit}' <<<"$st")"
               if [[ -z "$caps" || -z "$nnp" ]]; then
                   rc=1; out=""
               else
                   out="$caps $nnp"
               fi
           fi ;;
        A) argv="$(tr "\0" "\n" < /proc/1/cmdline 2>/dev/null)" || rc=2
           if (( rc == 0 )); then
               mapfile -t av <<<"$argv"
               an=${#av[@]}; has_n=0; pair=0
               [[ "${av[0]:-}" == "squid" ]] || rc=1
               for ((ai = 0; ai < an; ai++)); do
                   [[ "${av[ai]}" == "-N" ]] && has_n=1
               done
               for ((ai = 0; ai + 1 < an; ai++)); do
                   if [[ "${av[ai]}" == "-f" && "${av[ai+1]}" == "$path/squid.conf" ]]; then
                       pair=1
                   fi
               done
               if (( rc == 0 )); then
                   if (( has_n == 1 && pair == 1 )); then rc=0; else rc=1; fi
               fi
           fi ;;
        *) rc=2 ;;
    esac
    case "$rc" in 0|1) ;; *) rc=2 ;; esac
    out="${out//$'\t'/ }"
    out="${out//$'\n'/ }"
    printf "%s\t%s\t%s\n" "$key" "$rc" "$out"
done
"#;

/// The one probe opcode vocabulary (`BatchOp::as_char` is the
/// container script's case arm).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum BatchOp {
    /// `e` — `test -e`.
    Exists,
    /// `L` — `test -L`.
    Symlink,
    /// `f` — `test -f`.
    RegularFile,
    /// `h` — `sha256sum` of the whole file.
    Sha256,
    /// `i` — `stat -c '%d:%i %s %z'`.
    StatIdent,
    /// `s` — `stat -c '%d:%i %s'`.
    StatStream,
    /// `m` — `stat -c %Y` (mtime).
    Mtime,
    /// `B` — `cache.log` `dev:ino size prefix_sha256` baseline.
    CacheLogBaseline,
    /// `P` — loopback `127.0.0.1:<port>` TCP probe.
    TcpProbe,
    /// `C` — the live `CapEff`/`NoNewPrivs` pair from `/proc/1/status`.
    Pid1Caps,
    /// `A` — PID 1 argv check (`squid -N ... -f <cfgdir>/squid.conf`).
    Pid1ReloadArgv,
    /// `G` — loopback HTTP GET, base64-encoded (`EGL-393`).
    LiveHttpGet,
}

impl BatchOp {
    /// The container script's opcode character.
    #[must_use]
    pub fn as_char(self) -> char {
        self.as_str().chars().next().unwrap_or('?')
    }

    /// The opcode as the one-character script argument.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Exists => "e",
            Self::Symlink => "L",
            Self::RegularFile => "f",
            Self::Sha256 => "h",
            Self::StatIdent => "i",
            Self::StatStream => "s",
            Self::Mtime => "m",
            Self::CacheLogBaseline => "B",
            Self::TcpProbe => "P",
            Self::Pid1Caps => "C",
            Self::Pid1ReloadArgv => "A",
            Self::LiveHttpGet => "G",
        }
    }
}

/// One batch record: the probe for `key` on `arg`.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct BatchSpec<'a> {
    /// The record key (`^[a-z0-9._]+$`).
    pub key: &'a str,
    /// The probe opcode.
    pub op: BatchOp,
    /// The probe argument (path, port, or `port|url|host`).
    pub arg: &'a str,
}

/// A batch record's outcome class: `0` read/present, `1` negative
/// answer, `2` probe error — anything else invalidates the batch.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum BatchRc {
    /// rc 0 — present / read.
    Zero,
    /// rc 1 — a proved negative answer.
    One,
    /// rc 2 — probe error (and the seeded state of every key a
    /// failed/partial batch must not bless).
    ProbeError,
}

impl BatchRc {
    /// The class of a well-formed record's rc field.
    fn from_field(field: &str) -> Option<Self> {
        match field {
            "0" => Some(Self::Zero),
            "1" => Some(Self::One),
            "2" => Some(Self::ProbeError),
            _ => None,
        }
    }
}

/// The proved generation state of one probed file set (the `h` +
/// `e`/`L` triple, `gw_batch_generation_value` parity).
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum GenerationState {
    /// The file exists and its SHA-256 is the given hex digest.
    Present(String),
    /// Both absence probes returned rc 1 — the file is provably gone.
    ProvablyAbsent,
}

/// Every requested key's `(BatchRc, payload)` after one batch
/// exchange — with the whole-batch fail-closed invariant applied.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct BatchResponse {
    /// One entry per requested key, in request order.
    entries: Vec<(String, BatchRc, String)>,
}

impl BatchResponse {
    /// The record's rc; an unrequested key answers `ProbeError`.
    #[must_use]
    pub fn rc(&self, key: &str) -> BatchRc {
        self.entries
            .iter()
            .find(|(k, _, _)| k == key)
            .map_or(BatchRc::ProbeError, |(_, rc, _)| *rc)
    }

    /// The record's payload; an unrequested key answers empty.
    #[must_use]
    pub fn payload(&self, key: &str) -> &str {
        self.entries
            .iter()
            .find(|(k, _, _)| k == key)
            .map_or("", |(_, _, payload)| payload.as_str())
    }

    /// The generation state of the `<prefix>.h` / `<prefix>.e` /
    /// `<prefix>.l` triple (`gw_batch_generation_value` parity,
    /// `:6043-6055`): `Some(Present(digest))` on a clean read,
    /// `Some(ProvablyAbsent)` when BOTH absence probes returned
    /// rc 1, and `None` whenever the read is unproved — never
    /// "absent".
    pub fn generation_value(&self, prefix: &str) -> Option<GenerationState> {
        let kh = format!("{prefix}.h");
        let ke = format!("{prefix}.e");
        let kl = format!("{prefix}.l");
        if self.rc(&kh) == BatchRc::Zero {
            let digest = self.payload(&kh);
            if is_sha256_hex(digest) {
                return Some(GenerationState::Present(digest.to_owned()));
            }
            return None;
        }
        if self.rc(&ke) == BatchRc::One && self.rc(&kl) == BatchRc::One {
            return Some(GenerationState::ProvablyAbsent);
        }
        None
    }

    /// The live hardening state of one `C` record
    /// (`gw_batch_caps_state` parity, `:6060-6085`) — the exact
    /// `kit_caps_state` vocabulary, so a failed read is a named
    /// `Unreadable` state, never `Ok`.
    #[must_use]
    pub fn caps_state(&self, key: &str) -> KitCapsState {
        match self.rc(key) {
            BatchRc::ProbeError => KitCapsState::Unreadable(
                "podman exec cat /proc/1/status failed or returned no output".to_owned(),
            ),
            BatchRc::One => KitCapsState::Unreadable(
                "CapEff/NoNewPrivs lines missing from /proc/1/status".to_owned(),
            ),
            BatchRc::Zero => {
                let payload = self.payload(key);
                let mut fields = payload.split_whitespace();
                let caps = fields.next().unwrap_or("");
                let nnp = fields.next().unwrap_or("");
                if caps.is_empty() || nnp.is_empty() {
                    return KitCapsState::Unreadable(
                        "CapEff/NoNewPrivs lines missing from /proc/1/status".to_owned(),
                    );
                }
                KitCapsState::from_caps_pair(caps, nnp)
            }
        }
    }
}

/// `^[0-9a-f]{64}$` — the only payload a `h` record may prove.
fn is_sha256_hex(s: &str) -> bool {
    s.len() == 64
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// `^[a-z0-9._]+$` — the record-key shape (`gw_batch_parse`, `:6004`).
fn is_batch_key(s: &str) -> bool {
    !s.is_empty()
        && s.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'.' || b == b'_')
}

/// Parse one batch payload against the requested keys with the
/// whole-batch fail-closed invariant (D2).
///
/// Every key starts — and on any violation ends — at
/// `(ProbeError, "")`: a missing record, a blank line (F4), an
/// unknown/duplicate/malformed key, a payload TAB, or an rc outside
/// `0..=2` invalidates the entire batch (`egresslock:5985-6038` and
/// the `:5765` missing-key guard).
#[must_use]
pub fn parse_batch_output(requested_keys: &[&str], raw_stdout: &str) -> BatchResponse {
    let seeded = |keys: &[&str]| -> Vec<(String, BatchRc, String)> {
        keys.iter()
            .map(|k| ((*k).to_owned(), BatchRc::ProbeError, String::new()))
            .collect()
    };
    let invalid = |keys: &[&str]| BatchResponse {
        entries: seeded(keys),
    };
    // A requested-key list that itself repeats is malformed: the
    // record dedupe below could never succeed.
    let mut sorted = requested_keys.to_vec();
    sorted.sort_unstable();
    sorted.dedup();
    if requested_keys.is_empty() || sorted.len() != requested_keys.len() {
        return invalid(requested_keys);
    }
    let mut entries = seeded(requested_keys);
    let mut seen: Vec<&str> = Vec::new();
    for line in raw_stdout.lines() {
        // Exactly two TABs per record: key, rc, payload — a blank
        // line (F4/D1), a short line, or a payload TAB is malformed.
        let mut fields = line.split('\t');
        let (Some(key), Some(rc_field), Some(payload), None) =
            (fields.next(), fields.next(), fields.next(), fields.next())
        else {
            return invalid(requested_keys);
        };
        if !is_batch_key(key) || !requested_keys.contains(&key) {
            return invalid(requested_keys);
        }
        let Some(rc) = BatchRc::from_field(rc_field) else {
            return invalid(requested_keys);
        };
        // A duplicate record invalidates the whole batch — the second
        // answer for one key is untrustworthy by construction.
        if seen.contains(&key) {
            return invalid(requested_keys);
        }
        seen.push(key);
        match entries.iter_mut().find(|(k, _, _)| k == key) {
            Some(slot) => {
                slot.1 = rc;
                slot.2 = payload.to_owned();
            }
            None => return invalid(requested_keys),
        }
    }
    // A missing record is a probe error for the whole batch (D2
    // tightening of the Bash seed-only behavior).
    if seen.len() != requested_keys.len() {
        return invalid(requested_keys);
    }
    BatchResponse { entries }
}

/// Run one batch against a container and parse it (the
/// `gw_ctr_batch` host side, `:6022-6039`).
///
/// The exec is `bash -c <GW_BATCH_SCRIPT> egl515-batch <key> <op>
/// <arg>...` — the exact argv `tests/lib.sh:1965` dispatches on. A
/// failed exec leaves every key at `ProbeError`, exactly as the
/// Bash `return 0` with seeded rc 2.
pub fn run_gw_batch<B: RuntimeBackend>(
    backend: &B,
    container: &str,
    specs: &[BatchSpec<'_>],
) -> BatchResponse {
    let requested: Vec<&str> = specs.iter().map(|s| s.key).collect();
    let mut argv: Vec<&OsStr> = vec![
        OsStr::new("bash"),
        OsStr::new("-c"),
        OsStr::new(GW_BATCH_SCRIPT),
        // $0 for the container script — the marker the kit mock
        // dispatcher keys on.
        OsStr::new("egl515-batch"),
    ];
    for spec in specs {
        argv.push(OsStr::new(spec.key));
        argv.push(OsStr::new(spec.op.as_str()));
        argv.push(OsStr::new(spec.arg));
    }
    let raw = match backend.exec(container, &argv, None) {
        Ok(out) if out.is_success() => String::from_utf8_lossy(&out.stdout).into_owned(),
        _ => String::new(),
    };
    parse_batch_output(&requested, &raw)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::backend::RuntimeError;
    use crate::mock::{MockBackend, MockOp, MockValue};

    fn output(body: &str) -> MockValue {
        MockValue::Output(crate::backend::CommandOutput {
            status_code: Some(0),
            stdout: body.as_bytes().to_vec(),
            stderr: Vec::new(),
        })
    }

    const KEYS: &[&str] = &["gen.h", "gen.e", "gen.l"];

    #[test]
    fn script_text_is_the_egl515_batch_v1_marker_and_argv_contract() {
        assert!(GW_BATCH_SCRIPT.starts_with("# EGL-515 batch v1\n"));
        assert!(GW_BATCH_SCRIPT.contains("printf \"%s\\t%s\\t%s\\n\" \"$key\" \"$rc\" \"$out\""));
        assert!(GW_BATCH_SCRIPT.trim_end().ends_with("done"));
        // The ops the design names all have case arms.
        for op in ['e', 'L', 'f', 'h', 'i', 's', 'm', 'B', 'P', 'C', 'A', 'G'] {
            let needle = format!("{op}) ");
            assert!(GW_BATCH_SCRIPT.contains(&needle), "missing op {op}");
        }
    }

    #[test]
    fn batch_op_chars_match_the_container_script() {
        assert_eq!(BatchOp::Exists.as_char(), 'e');
        assert_eq!(BatchOp::Symlink.as_char(), 'L');
        assert_eq!(BatchOp::RegularFile.as_char(), 'f');
        assert_eq!(BatchOp::Sha256.as_char(), 'h');
        assert_eq!(BatchOp::StatIdent.as_char(), 'i');
        assert_eq!(BatchOp::StatStream.as_char(), 's');
        assert_eq!(BatchOp::Mtime.as_char(), 'm');
        assert_eq!(BatchOp::CacheLogBaseline.as_char(), 'B');
        assert_eq!(BatchOp::TcpProbe.as_char(), 'P');
        assert_eq!(BatchOp::Pid1Caps.as_char(), 'C');
        assert_eq!(BatchOp::Pid1ReloadArgv.as_char(), 'A');
        assert_eq!(BatchOp::LiveHttpGet.as_char(), 'G');
    }

    #[test]
    fn valid_records_parse_in_any_order() {
        let raw = "gen.e\t1\t\ngen.l\t1\t\ngen.h\t0\t3f5a1c2d...\n";
        let resp = parse_batch_output(KEYS, raw);
        assert_eq!(resp.rc("gen.h"), BatchRc::Zero);
        assert_eq!(resp.payload("gen.h"), "3f5a1c2d...");
        assert_eq!(resp.rc("gen.e"), BatchRc::One);
        assert_eq!(resp.rc("gen.l"), BatchRc::One);
        // A trailing newline is the natural terminator, not a record.
        let resp = parse_batch_output(KEYS, "gen.h\t0\tx\ngen.e\t1\t\ngen.l\t1\t\n");
        assert_eq!(resp.rc("gen.h"), BatchRc::Zero);
        // A final line without its newline still parses.
        let resp = parse_batch_output(KEYS, "gen.h\t2\t\ngen.e\t1\t\ngen.l\t1\t");
        assert_eq!(resp.rc("gen.h"), BatchRc::ProbeError);
        assert_eq!(resp.rc("gen.e"), BatchRc::One);
    }

    #[test]
    fn empty_or_failed_output_leaves_every_key_probe_error() {
        let one_key: &[&str] = &["a"];
        for requested in [KEYS, one_key] {
            let resp = parse_batch_output(requested, "");
            for key in requested {
                assert_eq!(resp.rc(key), BatchRc::ProbeError);
                assert_eq!(resp.payload(key), "");
            }
        }
        // An exec that fails (non-zero status or RuntimeError) is the
        // same fail-closed shape.
        let mock = MockBackend::new();
        mock.set_op_responder(Box::new(|op| match op {
            MockOp::Exec { .. } => Some(MockValue::Output(crate::backend::CommandOutput {
                status_code: Some(125),
                stdout: b"nothing ran\n".to_vec(),
                stderr: Vec::new(),
            })),
            _ => None,
        }));
        let resp = run_gw_batch(
            &mock,
            "gw",
            &[BatchSpec {
                key: "probe",
                op: BatchOp::TcpProbe,
                arg: "3128",
            }],
        );
        assert_eq!(resp.rc("probe"), BatchRc::ProbeError);
    }

    #[test]
    fn blank_line_missing_key_unknown_duplicate_and_bad_rc_invalidate_all() {
        // blank interior line (F4)
        let resp = parse_batch_output(KEYS, "gen.h\t0\tx\n\ngen.e\t1\t\ngen.l\t1\t");
        assert_eq!(resp.rc("gen.h"), BatchRc::ProbeError);
        assert_eq!(resp.rc("gen.e"), BatchRc::ProbeError);

        // missing requested key — whole batch untrusted
        let resp = parse_batch_output(KEYS, "gen.h\t0\tx\ngen.e\t1\t");
        assert_eq!(resp.rc("gen.h"), BatchRc::ProbeError);

        // unknown key
        let resp = parse_batch_output(KEYS, "gen.h\t0\tx\ngen.e\t1\t\ngen.l\t1\tjunk\t0\t");
        assert_eq!(resp.rc("gen.h"), BatchRc::ProbeError);

        // duplicate key
        let resp = parse_batch_output(KEYS, "gen.h\t0\tx\ngen.e\t1\t\ngen.l\t1\t\ngen.l\t1\t");
        assert_eq!(resp.rc("gen.h"), BatchRc::ProbeError);
        assert_eq!(resp.rc("gen.l"), BatchRc::ProbeError);

        // rc 9 (the mock's batch-rc9 shape)
        let resp = parse_batch_output(KEYS, "gen.h\t9\t\ngen.e\t1\t\ngen.l\t1\t");
        assert_eq!(resp.rc("gen.e"), BatchRc::ProbeError);

        // a third TAB inside the payload
        let resp = parse_batch_output(KEYS, "gen.h\t0\ta\tb\ngen.e\t1\t\ngen.l\t1\t");
        assert_eq!(resp.rc("gen.h"), BatchRc::ProbeError);

        // malformed key charset (uppercase / spaces)
        let resp = parse_batch_output(KEYS, "gen.h\t0\tx\ngen.e\t1\t\ngenX\t1\t");
        assert_eq!(resp.rc("gen.h"), BatchRc::ProbeError);

        // duplicate REQUESTED keys are malformed too
        let resp = parse_batch_output(&["a", "a"], "a\t0\tx\n");
        assert_eq!(resp.rc("a"), BatchRc::ProbeError);
    }

    #[test]
    fn a_probe_error_record_is_kept_not_invalidating() {
        // rc 2 on ONE key is that key's answer; the batch is fine.
        let resp = parse_batch_output(KEYS, "gen.h\t2\t\ngen.e\t1\t\ngen.l\t1\t");
        assert_eq!(resp.rc("gen.h"), BatchRc::ProbeError);
        assert_eq!(resp.rc("gen.e"), BatchRc::One);
        // And a seeded key whose record never came stays the class of
        // the whole-batch invalidation only when MISSING — which the
        // missing-key guard above covers.
    }

    #[test]
    fn generation_value_present_absent_and_unproved() {
        let digest = "a".repeat(64);
        // present: clean h read
        let raw = format!("gen.h\t0\t{digest}\ngen.e\t1\t\ngen.l\t1\t\n");
        assert_eq!(
            parse_batch_output(KEYS, &raw)
                .generation_value("gen")
                .unwrap(),
            GenerationState::Present(digest)
        );
        // provably absent: both e and L negative
        let raw = "gen.h\t2\t\ngen.e\t1\t\ngen.l\t1\t\n";
        assert_eq!(
            parse_batch_output(KEYS, raw)
                .generation_value("gen")
                .unwrap(),
            GenerationState::ProvablyAbsent
        );
        // unproved: h failed AND e/l not both 1 — never "absent"
        let raw = "gen.h\t2\t\ngen.e\t2\t\ngen.l\t2\t\n";
        assert!(parse_batch_output(KEYS, raw)
            .generation_value("gen")
            .is_none());
        let raw = "gen.h\t2\t\ngen.e\t1\t\ngen.l\t2\t\n";
        assert!(parse_batch_output(KEYS, raw)
            .generation_value("gen")
            .is_none());
        // h rc 0 but payload is not a digest — unproved
        let raw = "gen.h\t0\tshort\ngen.e\t1\t\ngen.l\t1\t\n";
        assert!(parse_batch_output(KEYS, raw)
            .generation_value("gen")
            .is_none());
        let raw = format!("gen.h\t0\t{}\ngen.e\t1\t\ngen.l\t1\t\n", "A".repeat(64));
        assert!(parse_batch_output(KEYS, &raw)
            .generation_value("gen")
            .is_none());
    }

    #[test]
    fn batch_caps_state_maps_the_exact_kit_vocabulary() {
        // clean pair
        let resp = parse_batch_output(&["caps"], "caps\t0\t0000000000000000 1\n");
        assert_eq!(resp.caps_state("caps"), KitCapsState::Ok);
        // non-zero CapEff
        let resp = parse_batch_output(&["caps"], "caps\t0\t0000000000000005 1\n");
        assert_eq!(
            resp.caps_state("caps"),
            KitCapsState::BadCapEff("0000000000000005".to_owned())
        );
        // NoNewPrivs not 1
        let resp = parse_batch_output(&["caps"], "caps\t0\t0000000000000000 0\n");
        assert_eq!(
            resp.caps_state("caps"),
            KitCapsState::BadNoNewPrivs("0".to_owned())
        );
        // rc 1 — the status lines were missing inside the container
        let resp = parse_batch_output(&["caps"], "caps\t1\t\n");
        assert_eq!(
            resp.caps_state("caps"),
            KitCapsState::Unreadable(
                "CapEff/NoNewPrivs lines missing from /proc/1/status".to_owned()
            )
        );
        // rc 2 — the exec read itself failed
        let resp = parse_batch_output(&["caps"], "caps\t2\t\n");
        assert_eq!(
            resp.caps_state("caps"),
            KitCapsState::Unreadable(
                "podman exec cat /proc/1/status failed or returned no output".to_owned()
            )
        );
        // a payload with one field only
        let resp = parse_batch_output(&["caps"], "caps\t0\t0000000000000000\n");
        assert_eq!(
            resp.caps_state("caps"),
            KitCapsState::Unreadable(
                "CapEff/NoNewPrivs lines missing from /proc/1/status".to_owned()
            )
        );
    }

    #[test]
    fn run_gw_batch_uses_the_exact_exec_argv_contract() {
        let mock = MockBackend::new();
        mock.set_op_responder(Box::new(|op| match op {
            MockOp::Exec { argv, .. } => {
                assert_eq!(argv[0], "bash");
                assert_eq!(argv[1], "-c");
                assert!(argv[2].contains("# EGL-515 batch v1"));
                assert_eq!(argv[3], "egl515-batch");
                assert_eq!(argv[4], "probe");
                assert_eq!(argv[5], "P");
                assert_eq!(argv[6], "3128");
                assert_eq!(argv[7], "caps");
                assert_eq!(argv[8], "C");
                assert_eq!(argv[9], "/proc/1/status");
                Some(output("probe\t0\t\ncaps\t0\t0000000000000000 1\n"))
            }
            _ => None,
        }));
        let resp = run_gw_batch(
            &mock,
            "egresslock-gateway-main",
            &[
                BatchSpec {
                    key: "probe",
                    op: BatchOp::TcpProbe,
                    arg: "3128",
                },
                BatchSpec {
                    key: "caps",
                    op: BatchOp::Pid1Caps,
                    arg: "/proc/1/status",
                },
            ],
        );
        assert_eq!(resp.rc("probe"), BatchRc::Zero);
        assert_eq!(resp.caps_state("caps"), KitCapsState::Ok);
        // The recorded call shows the same argv.
        let calls = mock.calls();
        let exec_call = calls
            .iter()
            .find(|c| c.starts_with("exec "))
            .expect("one exec");
        assert!(exec_call.contains("egl515-batch probe P 3128 caps C /proc/1/status"));
    }

    #[test]
    fn run_gw_batch_passes_a_backend_error_through_as_all_probe_error() {
        let mock = MockBackend::new();
        mock.set_op_responder(Box::new(|op| match op {
            MockOp::Exec { .. } => Some(MockValue::Err(RuntimeError::TimedOut {
                limit: std::time::Duration::from_secs(30),
                killed_after_grace: false,
            })),
            _ => None,
        }));
        let resp = run_gw_batch(
            &mock,
            "gw",
            &[BatchSpec {
                key: "probe",
                op: BatchOp::TcpProbe,
                arg: "3128",
            }],
        );
        assert_eq!(resp.rc("probe"), BatchRc::ProbeError);
    }
}
