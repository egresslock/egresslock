//! Exit codes, operator diagnostics, and resolution disclosures.
//!
//! - `ExitCode` — the engine's three exit classes: success (0),
//!   fail-closed runtime failure (1), and usage/argument/config errors
//!   (2). Every later verb routes through these; no raw OS or runtime
//!   exit code leaks upward.
//! - `DiagError` — one clean `Error: <cause>` line plus optional
//!   `  fix:` remediation lines (R9; wording rules:
//!   `reference/OPERATOR_MESSAGES.md`).
//! - `ResolutionDisclosure` — the R7 resolution lines: which config
//!   file (or which directory of configs) a command actually used,
//!   printed to stderr every time, so a stale `--config`-era habit
//!   can never silently aim the engine at the wrong profile.

use std::fmt;
use std::path::{Path, PathBuf};

/// The engine's exit-code classes.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[repr(i32)]
pub enum ExitCode {
    /// Success.
    Ok = 0,
    /// Fail-closed runtime/policy failure — the unsafe state was not
    /// created, or verification found a mismatch.
    FailClosed = 1,
    /// Usage, argument, or config error: nothing ran.
    Usage = 2,
}

impl ExitCode {
    /// The process exit status value.
    #[must_use]
    pub const fn as_i32(self) -> i32 {
        self as i32
    }
}

impl From<ExitCode> for i32 {
    fn from(code: ExitCode) -> Self {
        code.as_i32()
    }
}

/// Which failure class a diagnostic belongs to — usage errors never
/// imply a policy failure, and vice versa (R5: one cause per line,
/// failure semantics unchanged).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum ErrorClass {
    /// Argument/config shape error: nothing ran (`ExitCode::Usage`).
    Usage,
    /// Fail-closed failure: the operation ran and refused the unsafe
    /// state (`ExitCode::FailClosed`).
    FailClosed,
}

/// One operator-facing diagnostic: a single `Error: <cause>` line and
/// optional `  fix:` lines.
///
/// ```
/// use egl_model::diag::DiagError;
/// let e = DiagError::usage_with_fixes(
///     "profile name 'all' is reserved".to_owned(),
///     &["rename this profile and its conf file".to_owned()],
/// );
/// assert_eq!(e.to_string(),
///     "Error: profile name 'all' is reserved\n  fix: rename this profile and its conf file");
/// ```
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct DiagError {
    class: ErrorClass,
    message: String,
    fixes: Vec<String>,
}

impl DiagError {
    /// A usage-class diagnostic with no remediation lines.
    #[must_use]
    pub fn usage(message: String) -> Self {
        Self {
            class: ErrorClass::Usage,
            message,
            fixes: Vec::new(),
        }
    }

    /// A usage-class diagnostic with remediation lines.
    #[must_use]
    pub fn usage_with_fixes(message: String, fixes: &[String]) -> Self {
        Self {
            class: ErrorClass::Usage,
            message,
            fixes: fixes.to_vec(),
        }
    }

    /// A fail-closed diagnostic with no remediation lines.
    #[must_use]
    pub fn fail_closed(message: String) -> Self {
        Self {
            class: ErrorClass::FailClosed,
            message,
            fixes: Vec::new(),
        }
    }

    /// A fail-closed diagnostic with remediation lines.
    #[must_use]
    pub fn fail_closed_with_fixes(message: String, fixes: &[String]) -> Self {
        Self {
            class: ErrorClass::FailClosed,
            message,
            fixes: fixes.to_vec(),
        }
    }

    /// The failure class.
    #[must_use]
    pub fn class(&self) -> ErrorClass {
        self.class
    }

    /// The exit code this diagnostic routes to.
    #[must_use]
    pub fn exit_code(&self) -> ExitCode {
        match self.class {
            ErrorClass::Usage => ExitCode::Usage,
            ErrorClass::FailClosed => ExitCode::FailClosed,
        }
    }
}

impl fmt::Display for DiagError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // No trailing newline: the emitter owns line framing (one
        // writeln per diagnostic at the call site).
        write!(f, "Error: {}", self.message)?;
        for fix in &self.fixes {
            writeln!(f)?;
            write!(f, "  fix: {fix}")?;
        }
        Ok(())
    }
}

impl std::error::Error for DiagError {}

/// The R7 resolution disclosure: what a command actually read.
///
/// Rendered to stderr, one line, every time — `disclose_resolution`
/// parity (`egresslock:11660-11670`).
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum ResolutionDisclosure {
    /// One named profile conf: `using config <path>`.
    Named(PathBuf),
    /// The account confdir aggregate: `using configs in <dir> (<N>
    /// profiles)`.
    AggregateCount { dir: PathBuf, count: usize },
    /// The aggregate with resolved names: `using configs in <dir>
    /// (N profiles: a, b, main)` / `(1 profile: main)`.
    AggregateNames { dir: PathBuf, names: Vec<String> },
}

impl fmt::Display for ResolutionDisclosure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fn display_path(path: &Path) -> std::borrow::Cow<'_, str> {
            path.to_string_lossy()
        }
        match self {
            Self::Named(path) => write!(f, "using config {}", display_path(path)),
            Self::AggregateCount { dir, count } => {
                write!(
                    f,
                    "using configs in {} ({count} profiles)",
                    display_path(dir)
                )
            }
            Self::AggregateNames { dir, names } => {
                let list = names.join(", ");
                if names.len() == 1 {
                    write!(
                        f,
                        "using configs in {} (1 profile: {list})",
                        display_path(dir)
                    )
                } else {
                    write!(
                        f,
                        "using configs in {} ({} profiles: {list})",
                        display_path(dir),
                        names.len()
                    )
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exit_codes_match_the_engine_contract() {
        assert_eq!(ExitCode::Ok.as_i32(), 0);
        assert_eq!(ExitCode::FailClosed.as_i32(), 1);
        assert_eq!(ExitCode::Usage.as_i32(), 2);
        assert_eq!(i32::from(ExitCode::FailClosed), 1);
    }

    #[test]
    fn diag_error_renders_error_line_and_fixes() {
        let e = DiagError::usage("bad token".to_owned());
        assert_eq!(e.to_string(), "Error: bad token");
        assert_eq!(e.exit_code(), ExitCode::Usage);
        assert_eq!(e.class(), ErrorClass::Usage);

        let e = DiagError::fail_closed_with_fixes(
            "policy write failed".to_owned(),
            &["re-run egresslock ensure <profile>".to_owned()],
        );
        assert_eq!(
            e.to_string(),
            "Error: policy write failed\n  fix: re-run egresslock ensure <profile>"
        );
        assert_eq!(e.exit_code(), ExitCode::FailClosed);
    }

    #[test]
    fn resolution_disclosure_renders_the_r7_lines() {
        assert_eq!(
            ResolutionDisclosure::Named(PathBuf::from("/home/u/.config/egresslock/main.conf"))
                .to_string(),
            "using config /home/u/.config/egresslock/main.conf"
        );
        assert_eq!(
            ResolutionDisclosure::AggregateCount {
                dir: PathBuf::from("/conf.d"),
                count: 3,
            }
            .to_string(),
            "using configs in /conf.d (3 profiles)"
        );
        assert_eq!(
            ResolutionDisclosure::AggregateNames {
                dir: PathBuf::from("/conf.d"),
                names: vec!["a".to_owned(), "b".to_owned(), "main".to_owned()],
            }
            .to_string(),
            "using configs in /conf.d (3 profiles: a, b, main)"
        );
        assert_eq!(
            ResolutionDisclosure::AggregateNames {
                dir: PathBuf::from("/conf.d"),
                names: vec!["main".to_owned()],
            }
            .to_string(),
            "using configs in /conf.d (1 profile: main)"
        );
    }
}
