//! The injectable stdin seam and the per-verb time budgets
//! (EGL-685, Chunk 1.6b).
//!
//! `ensure all` and `teardown all` gate a multi-profile run behind a
//! TTY confirmation (`[[ -t 0 ]]` + one `read`, `egresslock:8281-8294`
//! / `:11343-11355`): the Bash engine reads the operator's tty
//! directly, so the port threads the same two operations through
//! [`StdinSource`] — production reads the process stdin, tests script
//! answers (and the non-TTY refusal) without mutating global state.
//!
//! [`VerbBudgets`] carries the wall-clock knobs the runtime seams
//! take (anchor/gateway polls, the gateway-apply activation budget,
//! the log-cap reopen poll, the netns-probe bound, the teardown
//! listing bound): production keeps the frozen Bash budgets, tests
//! run with zero-interval policies so every failure path completes
//! without sleeping.

use std::io::{self, IsTerminal};
use std::time::Duration;

use egl_runtime::containers::PollPolicy;
use egl_runtime::context::DEFAULT_NETNS_PROBE_TIMEOUT;
use egl_runtime::gateway::{GatewayApplyPolicy, LogCapPolicy};

/// The two stdin operations the confirmation gates need:
/// `[[ -t 0 ]]` and one `IFS= read -r`.
pub trait StdinSource {
    /// Whether stdin is a terminal (`[[ -t 0 ]]`).
    fn is_terminal(&self) -> bool;

    /// One `IFS= read -r` — the line without its trailing newline,
    /// or `None` on EOF/read failure (the Bash `|| answer="__EOF__"`
    /// class: every `None` lands in the refusal arm).
    fn read_line(&mut self) -> Option<String>;
}

/// The production [`StdinSource`]: the process stdin.
#[derive(Clone, Copy, Default)]
pub struct ProcessStdin;

impl StdinSource for ProcessStdin {
    fn is_terminal(&self) -> bool {
        io::stdin().is_terminal()
    }

    fn read_line(&mut self) -> Option<String> {
        let mut line = String::new();
        match io::stdin().read_line(&mut line) {
            // EOF: the `__EOF__` refusal arm.
            Ok(0) => None,
            // `read -r` strips the line delimiter and nothing else.
            Ok(_) => Some(line.strip_suffix('\n').unwrap_or(&line).to_owned()),
            // An unreadable stdin can never answer `y`: refuse.
            Err(_) => None,
        }
    }
}

/// A scripted [`StdinSource`] for unit tests: a fixed terminal flag
/// and a FIFO of pre-scripted answers.
#[cfg(test)]
#[derive(Clone, Debug, Default)]
pub(crate) struct ScriptedStdin {
    terminal: bool,
    answers: std::collections::VecDeque<String>,
}

#[cfg(test)]
impl ScriptedStdin {
    /// A non-TTY stdin with no answers (the CI shape).
    pub(crate) fn pipe() -> Self {
        Self {
            terminal: false,
            answers: std::collections::VecDeque::new(),
        }
    }

    /// A TTY stdin whose next `read_line` answers `answer`.
    pub(crate) fn tty(answer: &str) -> Self {
        Self {
            terminal: true,
            answers: std::collections::VecDeque::from(vec![answer.to_owned()]),
        }
    }

    /// A TTY stdin that never answers (EOF on read).
    pub(crate) fn tty_eof() -> Self {
        Self {
            terminal: true,
            answers: std::collections::VecDeque::new(),
        }
    }
}

#[cfg(test)]
impl StdinSource for ScriptedStdin {
    fn is_terminal(&self) -> bool {
        self.terminal
    }

    fn read_line(&mut self) -> Option<String> {
        self.answers.pop_front()
    }
}

/// The per-run time budgets (`cargo test` runs the same state
/// machines with zero-interval policies; `PollPolicy` has no
/// `instant()` constructor, so the test spelling is inline).
#[derive(Clone, Copy, Debug)]
pub struct VerbBudgets {
    /// The anchor/gateway liveness polls (`seq 1 20` / `seq 1 120` ×
    /// `sleep 0.5`).
    pub poll: PollPolicy,
    /// The gateway-apply quiescence + activation budget.
    pub gateway_apply: GatewayApplyPolicy,
    /// The log-cap reopen poll (`seq 1 20` × `sleep 0.25`).
    pub log_cap: LogCapPolicy,
    /// The netns-probe bound ([`DEFAULT_NETNS_PROBE_TIMEOUT`], 5 s;
    /// EGL-694 D2: every probing verb reads this one field).
    pub netns_probe: Duration,
    /// The teardown listing bound (EGL-519-D9: every `ps` /
    /// `network ls` / netns `nft` call, 5 s).
    pub teardown_listing: Duration,
}

impl VerbBudgets {
    /// The frozen Bash budgets.
    #[must_use]
    pub const fn production() -> Self {
        Self {
            poll: PollPolicy::production(),
            gateway_apply: GatewayApplyPolicy::production(),
            log_cap: LogCapPolicy::production(),
            netns_probe: DEFAULT_NETNS_PROBE_TIMEOUT,
            teardown_listing: Duration::from_secs(5),
        }
    }

    /// Zero-wait budgets (unit tests).
    #[must_use]
    pub const fn instant() -> Self {
        Self {
            poll: PollPolicy {
                interval: Duration::ZERO,
                anchor_attempts: 1,
                gateway_attempts: 1,
            },
            gateway_apply: GatewayApplyPolicy::instant(),
            log_cap: LogCapPolicy::instant(),
            netns_probe: Duration::ZERO,
            teardown_listing: Duration::ZERO,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_budgets_split_production_from_instant() {
        let prod = VerbBudgets::production();
        assert_eq!(prod.netns_probe, Duration::from_secs(5));
        assert_eq!(prod.teardown_listing, Duration::from_secs(5));
        assert_eq!(prod.poll.anchor_attempts, 20);
        assert_eq!(prod.poll.gateway_attempts, 120);
        let fast = VerbBudgets::instant();
        assert_eq!(fast.netns_probe, Duration::ZERO);
        assert_eq!(fast.poll.interval, Duration::ZERO);
        assert_eq!(fast.poll.anchor_attempts, 1);
        assert_eq!(fast.gateway_apply.activation_attempts, 1);
        assert_eq!(fast.log_cap.reopen_attempts, 1);
    }

    #[test]
    fn scripted_stdin_answers_then_fails_closed() {
        let mut stdin = ScriptedStdin::tty("y");
        assert!(stdin.is_terminal());
        assert_eq!(stdin.read_line().as_deref(), Some("y"));
        // A second read is EOF — the refusal arm.
        assert_eq!(stdin.read_line(), None);
        let mut pipe = ScriptedStdin::pipe();
        assert!(!pipe.is_terminal());
        assert_eq!(pipe.read_line(), None);
    }
}
