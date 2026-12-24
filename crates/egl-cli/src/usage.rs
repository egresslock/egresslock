//! Usage synopses.
//!
//! [`short_usage`] reproduces the frozen Bash engine's `short_usage`
//! output byte-for-byte (`egresslock:105-118`): the same visible
//! command set (hidden aliases excluded) and the same greedy 78-column
//! wrap. [`full_usage`] reproduces the full `usage()` summary
//! (`egresslock:77-97`), built from [`CMD_INDEX`] like the Bash
//! associative array; its `init` row intentionally names the v1
//! profile directory (EGL-795 D9/D10). The per-command help pages live in
//! [`crate::help`], and the setup pages live in [`crate::setup::help`]
//! (Chunk 1.7); the verify synopsis stays a skeleton until its port.

use std::io::{self, Write};

/// Every dispatch-citizen engine verb in the frozen Bash `COMMANDS`
/// order (`egresslock:26`) — the same 20 entries; `help` dispatches
/// separately in Bash and is not part of this list.
pub const ENGINE_COMMANDS: &[&str] = &[
    "ensure",
    "verify",
    "network",
    "proxy-env",
    "rules",
    "allowlist",
    "allowlist-direct",
    "denied",
    "allow",
    "disallow",
    "allow-direct",
    "disallow-direct",
    "allow-host",
    "disallow-host",
    "drop-unauthorized",
    "init",
    "list",
    "doctor",
    "build-gateway",
    "teardown",
];

/// The usage-hidden verbs — full dispatch citizens but not advertised
/// in the summary (EGL-365-D9/EGL-310-D2: `usage_hidden`,
/// `egresslock:34-39`).
const USAGE_HIDDEN: &[&str] = &[
    "allow-direct",
    "disallow-direct",
    "allow-host",
    "disallow-host",
    "allowlist-direct",
];

/// One summary-index line per command (`CMD_INDEX`, `egresslock:46-67`)
/// — keyed by command, in `COMMANDS` order. A line is paste-inert
/// (EGL-517): placeholders are uppercase words, so a pasted line opens
/// no file and changes no state (Next-action contract, EGL-286).
pub const CMD_INDEX: &[(&str, &str)] = &[
    (
        "ensure",
        "egresslock ensure [--replace-gateway] PROFILE, all [--yes]  apply one profile, or all",
    ),
    (
        "verify",
        "egresslock verify PROFILE, all, --ensured  check a profile, every conf, or running anchors",
    ),
    (
        "network",
        "egresslock network PROFILE                        print the Podman network name",
    ),
    (
        "proxy-env",
        "egresslock proxy-env PROFILE [token]              proxy env vars, --out writes a file",
    ),
    (
        "rules",
        "egresslock rules PROFILE                          print the nftables policy",
    ),
    (
        "allowlist",
        "egresslock allowlist [--direct] PROFILE           list the configured proxy or direct entries",
    ),
    (
        "allowlist-direct",
        "egresslock allowlist-direct PROFILE               shortcut for allowlist PROFILE --direct",
    ),
    (
        "denied",
        "egresslock denied PROFILE [--all] [--days N]  egresslock denied [--direct] PROFILE  list denials",
    ),
    (
        "allow",
        "egresslock allow [--direct] PROFILE HOST...       allow a destination, or --direct to skip proxy",
    ),
    (
        "disallow",
        "egresslock disallow [--direct] PROFILE HOST...    remove a destination from one path",
    ),
    (
        "allow-direct",
        "egresslock allow-direct PROFILE HOST:PORT         shortcut for allow HOST:PORT --direct",
    ),
    (
        "disallow-direct",
        "egresslock disallow-direct PROFILE HOST:PORT      shortcut for disallow HOST:PORT --direct",
    ),
    (
        "allow-host",
        "egresslock allow-host PROFILE HOST:PORT           compatibility alias for allow --direct",
    ),
    (
        "disallow-host",
        "egresslock disallow-host PROFILE HOST:PORT        compatibility alias for disallow --direct",
    ),
    (
        "drop-unauthorized",
        "egresslock drop-unauthorized PROFILE PORT         end connections the policy no longer allows",
    ),
    (
        "init",
        "egresslock init NAME [--subnet CIDR]              write a starter profile directory",
    ),
    (
        "list",
        "egresslock list                                   list the profiles for this account",
    ),
    (
        "doctor",
        "egresslock doctor                                 probe the host environment",
    ),
    (
        "build-gateway",
        "egresslock build-gateway [--force]                rebuild the gateway image",
    ),
    (
        "teardown",
        "egresslock teardown PROFILE, all [--yes], or --orphans remove the profile's containers and network",
    ),
];

/// The verbs the summary names: `ENGINE_COMMANDS` minus hidden.
#[must_use]
pub fn visible_commands() -> Vec<&'static str> {
    ENGINE_COMMANDS
        .iter()
        .copied()
        .filter(|c| !USAGE_HIDDEN.contains(c))
        .collect()
}

/// One summary line per visible command (`CMD_INDEX` lookup, or a
/// built-in row for the two flag rows the Bash `usage()` prints last).
fn cmd_index_line(command: &str) -> &'static str {
    for (name, line) in CMD_INDEX {
        if *name == command {
            return line;
        }
    }
    unreachable!("every ENGINE_COMMANDS verb has a CMD_INDEX row")
}

/// The Bash greedy 78-column wrap (`short_usage`, `egresslock:105-118`).
fn write_wrapped(out: &mut (impl Write + ?Sized), commands: &[&str]) -> io::Result<()> {
    let mut line = String::new();
    for c in commands {
        if line.is_empty() {
            line.push_str(c);
        } else if line.len() + 1 + c.len() <= 78 {
            line.push(' ');
            line.push_str(c);
        } else {
            writeln!(out, "  {line}")?;
            line.clear();
            line.push_str(c);
        }
    }
    if !line.is_empty() {
        writeln!(out, "  {line}")?;
    }
    Ok(())
}

/// The engine's concise usage synopsis (stdout on a bare invocation
/// and `-h`/`--help`/`help` errors; stderr on usage errors).
pub fn short_usage(out: &mut (impl Write + ?Sized)) -> io::Result<()> {
    writeln!(out, "usage: egresslock COMMAND [args...]")?;
    writeln!(out, "commands:")?;
    write_wrapped(out, &visible_commands())?;
    writeln!(
        out,
        "run 'egresslock help COMMAND' for one command's details"
    )?;
    Ok(())
}

/// The engine's full one-page summary (`usage()`, `egresslock:77-97`)
/// — stdout on `-h`/`--help` and bare `help`, rc 0, touching zero
/// profile/account state (ARC-20-D1, root-safe).
pub fn full_usage(out: &mut (impl Write + ?Sized)) -> io::Result<()> {
    writeln!(out, "Usage:")?;
    writeln!(out, "  egresslock COMMAND [args...]")?;
    writeln!(out)?;
    writeln!(
        out,
        "egresslock — restricted egress for untrusted workloads."
    )?;
    writeln!(
        out,
        "Run 'egresslock help COMMAND' for one command's details, or"
    )?;
    writeln!(
        out,
        "'egresslock help config' / 'egresslock help env' for the"
    )?;
    writeln!(out, "configuration and environment reference.")?;
    writeln!(out)?;
    writeln!(out, "Commands:")?;
    for command in visible_commands() {
        writeln!(out, "  {}", cmd_index_line(command))?;
    }
    writeln!(
        out,
        "  egresslock --help / -h / help                     this list"
    )?;
    writeln!(
        out,
        "  egresslock --version                              kit stamp (or 'dev')"
    )?;
    Ok(())
}

/// The `egresslock-verify` skeleton synopsis (the verification pass
/// itself is Chunk 1.6).
pub fn verify_usage(out: &mut (impl Write + ?Sized)) -> io::Result<()> {
    writeln!(out, "usage: egresslock-verify")?;
    writeln!(
        out,
        "periodic policy verification: verifies every profile whose anchor is running"
    )?;
    writeln!(out, "options: -h, --help            print this help")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn render(f: impl FnOnce(&mut Vec<u8>) -> io::Result<()>) -> String {
        let mut buf: Vec<u8> = Vec::new();
        f(&mut buf).unwrap();
        String::from_utf8(buf).unwrap()
    }

    #[test]
    fn short_usage_matches_the_bash_engine_bytes() {
        let text = render(short_usage);
        assert_eq!(
            text,
            concat!(
                "usage: egresslock COMMAND [args...]\n",
                "commands:\n",
                "  ensure verify network proxy-env rules allowlist denied allow disallow\n",
                "  drop-unauthorized init list doctor build-gateway teardown\n",
                "run 'egresslock help COMMAND' for one command's details\n",
            )
        );
        // Visible set: hidden aliases excluded, primary verbs present.
        assert!(!text.contains("allow-host"));
        assert!(!text.contains("allowlist-direct"));
        assert!(text.contains("doctor"));
        assert!(text.contains("teardown"));
    }

    #[test]
    fn command_lists_keep_the_bash_shape() {
        assert_eq!(ENGINE_COMMANDS.len(), 20);
        let visible = visible_commands();
        assert_eq!(visible.len(), 15);
        for hidden in USAGE_HIDDEN {
            assert!(!visible.contains(hidden), "{hidden} must stay hidden");
        }
    }
}
