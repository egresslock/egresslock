//! The `egl-sys` error type.

use std::fmt;

use egl_model::diag::DiagError;

/// A failure from the raw OS seam.
///
/// `Copy` was dropped in Chunk 1.3a when `AccountNameNotFound` gained
/// its account-name payload (EGL-673 D1); no EGL-671 caller matched on
/// that trait, and naming the account in the diagnostic is what the
/// operator needs to act on.
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum SysError {
    /// No passwd entry exists for the uid — the dedicated account
    /// must exist before the kit can run.
    AccountNotFound(u32),
    /// No passwd entry exists for the named account (`getpwnam_r`),
    /// or the name is not usable for a lookup (empty, embedded NUL) —
    /// root `egresslock-setup` cannot serialize on a lock for an
    /// account that does not exist (EGL-316).
    AccountNameNotFound(String),
    /// The OS call failed with this errno (Linux ABI numbering;
    /// `ERANGE` = 34 is the grow-the-buffer retry signal).
    Errno(i32),
    /// A seeded signature whose full behavior lands in Chunk 1.3
    /// (EGL-672): calling it now fails closed instead of pretending.
    Unsupported(&'static str),
}

impl fmt::Display for SysError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::AccountNotFound(uid) => write!(
                f,
                "no password entry for uid {uid} — the dedicated egresslock account must exist in /etc/passwd before the kit runs"
            ),
            Self::AccountNameNotFound(name) => write!(
                f,
                "no password entry for account '{name}' — the account must exist in /etc/passwd before the kit can act on it"
            ),
            Self::Errno(code) => write!(f, "operating-system call failed (error {code})"),
            Self::Unsupported(what) => {
                write!(f, "{what} is not implemented yet (planned for Chunk 1.3)")
            }
        }
    }
}

impl std::error::Error for SysError {}

impl SysError {
    /// The operator diagnostic for this failure — fail-closed class,
    /// one cause per line, scoped remediation.
    #[must_use]
    pub fn to_diag_error(&self) -> DiagError {
        match self {
            Self::AccountNotFound(_) => DiagError::fail_closed_with_fixes(
                self.to_string(),
                &[
                    "create the dedicated account (egresslock-setup init creates it and its config directory)"
                        .to_owned(),
                ],
            ),
            Self::AccountNameNotFound(_) => DiagError::fail_closed_with_fixes(
                self.to_string(),
                &[
                    "create the account (egresslock-setup init creates it and its config directory)"
                        .to_owned(),
                ],
            ),
            Self::Errno(_) | Self::Unsupported(_) => DiagError::fail_closed(self.to_string()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn display_and_diag_class() {
        let e = SysError::AccountNotFound(1002);
        assert!(e.to_string().contains("uid 1002"));
        assert_eq!(
            e.to_diag_error().exit_code(),
            egl_model::diag::ExitCode::FailClosed
        );

        let e = SysError::AccountNameNotFound("alice".to_owned());
        assert_eq!(
            e.to_string(),
            "no password entry for account 'alice' — the account must exist in /etc/passwd before the kit can act on it"
        );
        assert_eq!(
            e.to_diag_error().exit_code(),
            egl_model::diag::ExitCode::FailClosed
        );

        let e = SysError::Unsupported("engine lock (flock)");
        assert_eq!(
            e.to_string(),
            "engine lock (flock) is not implemented yet (planned for Chunk 1.3)"
        );
    }
}
