//! The read/inspection verb handlers: `network`, `list`, `rules`,
//! `proxy-env`, `allowlist`, and the hidden `allowlist-direct`
//! (`egresslock:8687-8932, 9443-9587, 10965-10975`).
//!
//! Every handler runs strictly after the shared preflight
//! (`require_nonroot` → `argv_shape_check` → lock → conf
//! resolution), so argv is typed ([`crate::argv::VerbArgs`]) and the
//! profile config is parsed. Read verbs take no lock; nothing here
//! mutates account or engine state (EGL-375-D6).

use std::ffi::OsStr;
use std::io::{self, Write};
use std::path::Path;

use crate::preflight::ParsedConf;
use egl_model::allowlist_v1::parse_proxy_allowlist;
use egl_model::compiler::compile_profile_rules;
use egl_model::diag::ExitCode;
use egl_model::policy::{DirectHost, ProfileConfig};
use egl_runtime::backend::RuntimeBackend;
use egl_runtime::dns::resolve_host_ipv4_set;
use egl_runtime::firewall::{bridge_failure_lines, resolve_profile_bridge_if};
use egl_sys::fs::write_user_output_0600;

use super::{emit_token, TokenKind};
use crate::argv::ProxyEnvToken;
use crate::preflight::EnvSource;

/// `cmd_network` (`egresslock:8922-8932`, ARC-44-D2): one
/// machine-readable token, belt-validated. The network name is
/// derived (`network_of`, `:1350`), so the belt can only fail on an
/// internal invariant violation.
pub fn cmd_network(
    profile: &str,
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
) -> io::Result<ExitCode> {
    match emit_token(&format!("egresslock-{profile}"), TokenKind::NetName) {
        Ok(netname) => {
            writeln!(stdout, "{netname}")?;
            Ok(ExitCode::Ok)
        }
        Err(line) => {
            writeln!(stderr, "{line}")?;
            Ok(ExitCode::FailClosed)
        }
    }
}

/// `cmd_list` (`egresslock:10965-10975`, ARC-11-D5): name, network,
/// subnet — one row per loaded profile in load order.
pub fn cmd_list(confs: &[ParsedConf], stdout: &mut dyn Write) -> io::Result<ExitCode> {
    writeln!(stdout, "{:<14} {:<22} {:<16}", "NAME", "NETWORK", "SUBNET")?;
    for conf in confs {
        let profile = &conf.profile;
        writeln!(
            stdout,
            "{:<14} {:<22} {:<16}",
            profile.name.as_str(),
            format!("egresslock-{}", profile.name.as_str()),
            // `%-16s` parity: a bare `Display` value can ignore the
            // width spec; pad the rendered string, which honors it.
            profile.subnet.to_string()
        )?;
    }
    Ok(ExitCode::Ok)
}

/// `cmd_rules` (`egresslock:8934-8940` → `policy_rules` →
/// `compiled_rules`, `:4395-4520`): print the policy rules the
/// install and verify paths compile — live bridge resolution and
/// allow-host resolution, both fail closed (EGL-120-D1/EGL-141-D1).
///
/// The scope-prefixed remediation lines embed the rendered
/// `ensure_scope_prefix` (`:1336-1348`), exactly like the frozen
/// engine's stderr.
pub fn cmd_rules<B: RuntimeBackend>(
    conf: &ParsedConf,
    backend: &B,
    env: &dyn EnvSource,
    scope: &str,
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
) -> io::Result<ExitCode> {
    let profile = &conf.profile;
    let name = profile.name.as_str();
    // EGL-141-D1: resolve the bridge live; a failure fails the builder
    // by rc with the bridge line first, then the abort line
    // (`compiled_rules`, `egresslock:4408-4417`) — the shared
    // two-line surface, so the `rules` verb and the engine verbs
    // cannot drift.
    let bridge = match resolve_profile_bridge_if(backend, &profile.name) {
        Ok(bridge) => bridge,
        Err(err) => {
            match bridge_failure_lines(&profile.name, scope, &err) {
                Some([first, second]) => {
                    writeln!(stderr, "{first}")?;
                    writeln!(stderr, "{second}")?;
                }
                // A non-bridge core: the generic rendering, then the
                // same abort line.
                None => {
                    writeln!(stderr, "Error: {err}")?;
                    writeln!(
                        stderr,
                        "Error: policy emit aborted for profile '{name}' (bridge interface \
                         unresolved, fail closed) — next action: run {scope}egresslock ensure \
                         {name}"
                    )?;
                }
            }
            return Ok(ExitCode::FailClosed);
        }
    };
    // EGL-219-D3: resolve each unique allow-host now, in conf order,
    // and fail closed on an empty set. The frozen engine resolves
    // lazily at emission (`resolved_dest`, `:1653-1671`) — same
    // observable order, same first-failure abort.
    let mut pins = std::collections::BTreeMap::new();
    for rule in &profile.direct_rules {
        if pins.contains_key(&rule.host) {
            continue;
        }
        let set = resolve_host_ipv4_set(&rule.host, |var| env.lookup(var));
        if let Some(note) = &set.truncation_note {
            writeln!(stderr, "{note}")?;
        }
        if set.ips.is_empty() {
            // The `die` inside the emission substitution
            // (`:4494-4495`), then the resolve-hint prose. The
            // state-dependent hint arms read the pin record and the
            // live chain (`direct_pin_state`, `:4180`); without them
            // the state is honestly "not proved", which is exactly the
            // frozen engine's `*` arm — the record/chain readers land
            // with the pin-record seam in Chunk 1.6b/c.
            writeln!(stderr, "Error: cannot resolve {}", rule.host)?;
            writeln!(
                stderr,
                "hint: the name did not resolve. Whether a firewall grant for this host:port is \
                 live is not proved."
            )?;
            writeln!(stderr, "hint: inspect: egresslock verify {name}")?;
            writeln!(
                stderr,
                "hint: do not delete the conf line and re-ensure — that can drop a live grant \
                 without ending its flows. Do not run disallow --direct unless verify shows a \
                 matching pin record."
            )?;
            return Ok(ExitCode::FailClosed);
        }
        pins.insert(rule.host.clone(), set.ips);
    }
    match compile_profile_rules(profile, &bridge, &pins) {
        Ok(lines) => {
            for line in lines {
                writeln!(stdout, "{line}")?;
            }
            Ok(ExitCode::Ok)
        }
        Err(err) => {
            writeln!(stderr, "Error: {err}")?;
            Ok(ExitCode::FailClosed)
        }
    }
}

/// `cmd_proxy_env` (`egresslock:8687-8920`, ARC-6-D3/ARC-44-D1):
/// the six assignment lines — one producer for the stdout and
/// `--out` forms so they cannot drift (EGL-246-D4) — or one
/// belt-validated machine token.
pub fn cmd_proxy_env(
    profile: &ProfileConfig,
    token: Option<&ProxyEnvToken>,
    env: &dyn EnvSource,
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
) -> io::Result<ExitCode> {
    let assignments = proxy_env_assignments(profile);
    match token {
        Some(ProxyEnvToken::Out { path }) => {
            let target = match path {
                Some(path) => path.clone(),
                // EGL-246-D2: bare `--out` targets
                // ${XDG_RUNTIME_DIR:-/run/user/<euid>}/egresslock-proxy-<p>.env
                // — a plain concatenation, not a smart join (a
                // trailing `/` in the variable stays visible).
                None => {
                    let base = match env.lookup("XDG_RUNTIME_DIR") {
                        Some(dir) if !dir.is_empty() => dir.to_string_lossy().into_owned(),
                        _ => format!("/run/user/{}", env.euid()),
                    };
                    format!("{base}/egresslock-proxy-{}.env", profile.name.as_str())
                }
            };
            match write_user_output_0600(OsStr::new(&target), assignments.as_bytes()) {
                Ok(written) => {
                    writeln!(stdout, "{}", written.display())?;
                    Ok(ExitCode::Ok)
                }
                Err(err) => {
                    writeln!(stderr, "Error: proxy-env --out: {err}")?;
                    Ok(ExitCode::FailClosed)
                }
            }
        }
        kind => {
            let (value, belt) = match kind {
                Some(ProxyEnvToken::ProxyIp) => (profile.gateway.ip.to_string(), TokenKind::Ipv4),
                Some(ProxyEnvToken::ProxyPort) => {
                    (profile.gateway.port.to_string(), TokenKind::Port)
                }
                Some(ProxyEnvToken::NoProxy) => {
                    let no_proxy = no_proxy_value(profile);
                    (no_proxy, TokenKind::NoProxy)
                }
                // The bare form (no token) prints the six lines.
                None => {
                    stdout.write_all(assignments.as_bytes())?;
                    return Ok(ExitCode::Ok);
                }
                Some(ProxyEnvToken::Out { .. }) => unreachable!("handled above"),
            };
            match emit_token(&value, belt) {
                Ok(value) => {
                    writeln!(stdout, "{value}")?;
                    Ok(ExitCode::Ok)
                }
                Err(line) => {
                    writeln!(stderr, "{line}")?;
                    Ok(ExitCode::FailClosed)
                }
            }
        }
    }
}

/// The six assignment lines, one `printf` producer
/// (`proxy_env_assignments`, `egresslock:8708-8725`).
fn proxy_env_assignments(profile: &ProfileConfig) -> String {
    let proxy = format!("http://{}:{}", profile.gateway.ip, profile.gateway.port);
    let no_proxy = no_proxy_value(profile);
    format!(
        "HTTP_PROXY={proxy}\nHTTPS_PROXY={proxy}\nhttp_proxy={proxy}\nhttps_proxy={proxy}\n\
         NO_PROXY={no_proxy}\nno_proxy={no_proxy}\n"
    )
}

/// `no_proxy_value` (`egresslock:8687-8706`, EGL-367-D1): derived,
/// never conf input — the loopback pair plus the unique IPv4 literal
/// direct pins, in conf order (EGL-18-D3). Hostname pins stay out
/// (ARC-38-D4).
fn no_proxy_value(profile: &ProfileConfig) -> String {
    let mut np = String::from("localhost,127.0.0.1");
    for rule in &profile.direct_rules {
        if let DirectHost::Ip(ip) = &rule.host {
            let host = ip.to_string();
            if !np.split(',').any(|part| part == host) {
                np.push(',');
                np.push_str(&host);
            }
        }
    }
    np
}

/// `cmd_allowlist` (`egresslock:9443-9553`, EGL-375/EGL-310): the
/// stored-entry read view of one lane under the shared header.
/// `--direct` (and the hidden `allowlist-direct` shortcut) prints the
/// profile conf's `rule allow-host` entries; the bare form scans the
/// gateway allowlist file and fails closed on a missing, unreadable,
/// or invalid file with nothing on stdout.
pub fn cmd_allowlist(
    profile: &ProfileConfig,
    confdir: &Path,
    direct: bool,
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
) -> io::Result<ExitCode> {
    let name = profile.name.as_str();
    if direct {
        let entries: Vec<String> = profile
            .direct_rules
            .iter()
            .map(|rule| format!("{}:{}", rule.host, rule.port))
            .collect();
        allowlist_render(
            name,
            "direct",
            "direct.allowlist",
            "pinned to addresses at ensure; traffic is not proxied",
            &entries,
            stdout,
        )?;
        return Ok(ExitCode::Ok);
    }
    // `profiles/<name>/proxy.allowlist` (EGL-795 D1/D2): the shared
    // read helper carries the missing/unreadable dies so the read
    // verb and the ensure apply path cannot drift.
    let bytes = match super::common::read_allowlist_bytes(confdir, profile) {
        Ok(bytes) => bytes,
        Err(line) => {
            writeln!(stderr, "{line}")?;
            return Ok(ExitCode::FailClosed);
        }
    };
    let src_display = super::common::proxy_allowlist_path(confdir, name)
        .display()
        .to_string();
    let parsed = match parse_proxy_allowlist(&bytes, &profile.name, &src_display) {
        Ok(entries) => entries,
        // EGL-795 D3: proxy.allowlist parse errors map to rc 1 with
        // the line-attributed render.
        Err(err) => {
            writeln!(stderr, "{}", err.render())?;
            return Ok(ExitCode::FailClosed);
        }
    };
    let entries: Vec<String> = parsed
        .into_iter()
        .map(|entry| entry.stored_target)
        .collect();
    allowlist_render(
        name,
        "proxy",
        "allowlist file",
        "the proxy resolves each entry per request",
        &entries,
        stdout,
    )?;
    Ok(ExitCode::Ok)
}

/// `allowlist_render` (`egresslock:9468-9484`, EGL-375-D5): the
/// shared header — count, lane, source, resolution — then the rows
/// verbatim in collected order (no sort, dedupe, or fold, D3). An
/// empty lane prints the header only.
fn allowlist_render(
    profile: &str,
    lane: &str,
    source: &str,
    resolution: &str,
    entries: &[String],
    stdout: &mut dyn Write,
) -> io::Result<()> {
    writeln!(
        stdout,
        "profile '{profile}' — {} {lane} entries from the {source} ({resolution}):",
        entries.len()
    )?;
    for entry in entries {
        writeln!(stdout, "{entry}")?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::preflight::MapEnv;
    use egl_model::net::ProfileSubnet;
    use egl_model::policy::{DirectRule, GatewayConfig, ProfileConfig};
    use std::fs;
    use std::os::unix::fs::PermissionsExt;
    use std::path::PathBuf;
    use std::str::FromStr;

    /// The preflight convention scratch dir.
    fn tempdir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("egl684-read-{tag}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn plain() -> ParsedConf {
        ParsedConf {
            profile: ProfileConfig::new(
                "main".parse().unwrap(),
                ProfileSubnet::from_str("10.100.0.0/24").unwrap(),
                GatewayConfig {
                    ip: "10.100.0.2".parse().unwrap(),
                    port: "3128".parse().unwrap(),
                },
            ),
        }
    }

    fn pinned() -> ParsedConf {
        let mut conf = plain();
        conf.profile.read_timeout_secs = 30;
        conf.profile.direct_rules = vec![
            DirectRule::from_str("api.example.com:443").unwrap(),
            DirectRule::from_str("10.0.0.5:8443").unwrap(),
            DirectRule::from_str("10.0.0.5:9443").unwrap(),
        ];
        conf
    }

    fn run_network(profile: &str) -> (ExitCode, String, String) {
        let mut out = Vec::new();
        let mut err = Vec::new();
        let code = cmd_network(profile, &mut out, &mut err).unwrap();
        (
            code,
            String::from_utf8(out).unwrap(),
            String::from_utf8(err).unwrap(),
        )
    }

    #[test]
    fn network_prints_the_derived_podman_name() {
        let (code, stdout, stderr) = run_network("main");
        assert_eq!(code, ExitCode::Ok);
        assert_eq!(stdout, "egresslock-main\n");
        assert!(stderr.is_empty());
    }

    #[test]
    fn list_prints_the_padded_rows_in_load_order() {
        let confs = [plain(), pinned()];
        let mut out = Vec::new();
        cmd_list(&confs, &mut out).unwrap();
        let row = |name: &str, sub: &str| {
            format!(
                "{:<14} {:<22} {:<16}\n",
                name,
                format!("egresslock-{name}"),
                sub
            )
        };
        // `%-16s` pads the subnet column, trailing spaces included.
        let header = format!("{:<14} {:<22} {:<16}\n", "NAME", "NETWORK", "SUBNET");
        let want = format!(
            "{}{}{}",
            header,
            row("main", "10.100.0.0/24"),
            row("main", "10.100.0.0/24")
        );
        assert_eq!(String::from_utf8(out).unwrap(), want);
    }

    #[test]
    fn no_proxy_unions_the_loopback_pair_and_unique_ip_pins() {
        let profile = pinned().profile;
        // Hostname pins stay out (ARC-38-D4); duplicates collapse.
        assert_eq!(no_proxy_value(&profile), "localhost,127.0.0.1,10.0.0.5");
        assert_eq!(no_proxy_value(&plain().profile), "localhost,127.0.0.1");
    }

    #[test]
    fn proxy_env_prints_the_six_assignments_from_one_producer() {
        let profile = pinned().profile;
        let proxy = "http://10.100.0.2:3128";
        let no_proxy = "localhost,127.0.0.1,10.0.0.5";
        assert_eq!(
            proxy_env_assignments(&profile),
            format!(
                "HTTP_PROXY={proxy}\nHTTPS_PROXY={proxy}\nhttp_proxy={proxy}\n\
                 https_proxy={proxy}\nNO_PROXY={no_proxy}\nno_proxy={no_proxy}\n"
            )
        );
        // The bare form is exactly those bytes on stdout.
        let mut out = Vec::new();
        let mut err = Vec::new();
        let env = MapEnv::new(1000);
        let code = cmd_proxy_env(&profile, None, &env, &mut out, &mut err).unwrap();
        assert_eq!(code, ExitCode::Ok);
        assert_eq!(
            String::from_utf8(out).unwrap(),
            proxy_env_assignments(&profile)
        );
        assert!(err.is_empty());
    }

    #[test]
    fn proxy_env_tokens_answer_one_belt_validated_value() {
        let profile = pinned().profile;
        let env = MapEnv::new(1000);
        for (token, value) in [
            (ProxyEnvToken::ProxyIp, "10.100.0.2"),
            (ProxyEnvToken::ProxyPort, "3128"),
            (ProxyEnvToken::NoProxy, "localhost,127.0.0.1,10.0.0.5"),
        ] {
            let mut out = Vec::new();
            let mut err = Vec::new();
            let code = cmd_proxy_env(&profile, Some(&token), &env, &mut out, &mut err).unwrap();
            assert_eq!(code, ExitCode::Ok, "{token:?}");
            assert_eq!(
                String::from_utf8(out).unwrap(),
                format!("{value}\n"),
                "{token:?}"
            );
            assert!(err.is_empty(), "{token:?}");
        }
    }

    #[test]
    fn proxy_env_out_writes_the_assignments_at_0600() {
        let dir = tempdir("out");
        let profile = plain().profile;
        // An explicit path.
        let target = dir.join("env.file");
        let env = MapEnv::new(1000);
        let mut out = Vec::new();
        let mut err = Vec::new();
        let code = cmd_proxy_env(
            &profile,
            Some(&ProxyEnvToken::Out {
                path: Some(target.to_string_lossy().into_owned()),
            }),
            &env,
            &mut out,
            &mut err,
        )
        .unwrap();
        assert_eq!(code, ExitCode::Ok, "{err:?}");
        assert!(err.is_empty());
        assert_eq!(
            String::from_utf8(out).unwrap(),
            format!("{}\n", fs::canonicalize(&target).unwrap().display())
        );
        assert_eq!(
            fs::read(&target).unwrap(),
            proxy_env_assignments(&profile).as_bytes()
        );
        assert_eq!(
            fs::metadata(&target).unwrap().permissions().mode() & 0o777,
            0o600
        );

        // Bare --out derives ${XDG_RUNTIME_DIR}/egresslock-proxy-<p>.env
        // (EGL-246-D2) — a plain concatenation of the variable's value.
        let xdg = dir.join("xdg");
        fs::create_dir(&xdg).unwrap();
        let env = MapEnv::new(1000).set("XDG_RUNTIME_DIR", xdg.to_str().unwrap());
        let mut out = Vec::new();
        let mut err = Vec::new();
        let code = cmd_proxy_env(
            &profile,
            Some(&ProxyEnvToken::Out { path: None }),
            &env,
            &mut out,
            &mut err,
        )
        .unwrap();
        assert_eq!(code, ExitCode::Ok, "{err:?}");
        let derived = xdg.join("egresslock-proxy-main.env");
        assert!(derived.is_file());
        assert_eq!(
            String::from_utf8(out).unwrap(),
            format!("{}\n", fs::canonicalize(&derived).unwrap().display())
        );
        assert_eq!(
            fs::read(&derived).unwrap(),
            proxy_env_assignments(&profile).as_bytes()
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn allowlist_prints_the_stored_proxy_view_in_collected_order() {
        let dir = tempdir("stored");
        let conf = plain();
        let src = dir.join("profiles/main/proxy.allowlist");
        fs::create_dir_all(src.parent().unwrap()).unwrap();
        fs::write(&src, "example.com\nservice.example:8443\nexample.com\n").unwrap();
        let mut out = Vec::new();
        let mut err = Vec::new();
        let code = cmd_allowlist(&conf.profile, &dir, false, &mut out, &mut err).unwrap();
        assert_eq!(code, ExitCode::Ok);
        assert!(err.is_empty());
        // No sort, no dedupe, no fold (EGL-375-D3).
        assert_eq!(
            String::from_utf8(out).unwrap(),
            "profile 'main' — 3 proxy entries from the allowlist file (the proxy resolves \
             each entry per request):\nexample.com\nservice.example:8443\nexample.com\n"
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn allowlist_direct_reads_the_profile_conf_rules() {
        let conf = pinned();
        let mut out = Vec::new();
        let mut err = Vec::new();
        let code =
            cmd_allowlist(&conf.profile, Path::new("/confs"), true, &mut out, &mut err).unwrap();
        assert_eq!(code, ExitCode::Ok);
        assert!(err.is_empty());
        assert_eq!(
            String::from_utf8(out).unwrap(),
            "profile 'main' — 3 direct entries from the direct.allowlist (pinned to addresses \
             at ensure; traffic is not proxied):\napi.example.com:443\n10.0.0.5:8443\n\
             10.0.0.5:9443\n"
        );
    }

    #[test]
    fn allowlist_fails_closed_on_a_missing_file() {
        let dir = tempdir("missing");
        let conf = plain();
        let mut out = Vec::new();
        let mut err = Vec::new();
        let code = cmd_allowlist(&conf.profile, &dir, false, &mut out, &mut err).unwrap();
        assert_eq!(code, ExitCode::FailClosed);
        assert!(out.is_empty());
        assert_eq!(
            String::from_utf8(err).unwrap(),
            format!(
                "Error: allowlist file missing: {} (expected profiles/main/proxy.allowlist)\n",
                dir.join("profiles/main/proxy.allowlist").display()
            )
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn allowlist_fails_closed_on_an_unreadable_file() {
        let dir = tempdir("unreadable");
        let conf = plain();
        let src = dir.join("profiles/main/proxy.allowlist");
        fs::create_dir_all(src.parent().unwrap()).unwrap();
        fs::write(&src, "example.com\n").unwrap();
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&src, fs::Permissions::from_mode(0o000)).unwrap();
        // The class check needs a runner without DAC_OVERRIDE.
        if fs::File::open(&src).is_ok() {
            let _ = fs::remove_dir_all(&dir);
            return;
        }
        let mut out = Vec::new();
        let mut err = Vec::new();
        let code = cmd_allowlist(&conf.profile, &dir, false, &mut out, &mut err).unwrap();
        assert_eq!(code, ExitCode::FailClosed);
        assert!(out.is_empty());
        assert_eq!(
            String::from_utf8(err).unwrap(),
            format!(
                "Error: allowlist file unreadable: {} (Permission denied) — check the file \
                 mode; the account must be able to read it\n",
                src.display()
            )
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn allowlist_fails_closed_on_an_invalid_entry() {
        let dir = tempdir("invalid");
        let conf = plain();
        let src = dir.join("profiles/main/proxy.allowlist");
        fs::create_dir_all(src.parent().unwrap()).unwrap();
        fs::write(&src, "example.com\n10.0.0.5:443\n").unwrap();
        let mut out = Vec::new();
        let mut err = Vec::new();
        let code = cmd_allowlist(&conf.profile, &dir, false, &mut out, &mut err).unwrap();
        assert_eq!(code, ExitCode::FailClosed);
        assert!(out.is_empty());
        // EGL-795 D3: line-attributed v1 editor render, rc 1.
        assert_eq!(
            String::from_utf8(err).unwrap(),
            format!(
                "Error: {}:2: allowlist entry '10.0.0.5:443' is an IPv4 literal; the proxy \
                 path cannot carry it\n  offending line: 10.0.0.5:443\n  fix: remove that \
                 line from {}, then add the direct pin: egresslock allow main 10.0.0.5:443 \
                 --direct\n",
                src.display(),
                src.display()
            )
        );
        let _ = fs::remove_dir_all(&dir);
    }
}
