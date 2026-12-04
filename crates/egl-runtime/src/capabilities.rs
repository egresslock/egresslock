//! Backend capabilities (`RUNTIME_BACKEND_CONTRACT.md` D6).

use std::fmt;

/// One capability flag a backend declares (`rt_capabilities` parity).
///
/// The shipped backend declares all four, all required; a backend
/// that cannot provide a required flag must fail unsupported
/// (invariant 7), never degrade silently.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub enum BackendCapability {
    /// `stable-shared-netns` — one durable rootless netns holds the
    /// policy across ensure/verify/teardown and across container
    /// restarts.
    StableSharedNetns,
    /// `rootless` — the whole lifecycle runs unprivileged (dedicated
    /// account).
    Rootless,
    /// `ns-join` — the adapter can execute a command inside that netns
    /// (nft/conntrack/inspection).
    NsJoin,
    /// `inspect` — the adapter can answer structured questions about
    /// networks and containers.
    Inspect,
}

impl BackendCapability {
    /// The flag's wire spelling (`rt_capabilities` line).
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::StableSharedNetns => "stable-shared-netns",
            Self::Rootless => "rootless",
            Self::NsJoin => "ns-join",
            Self::Inspect => "inspect",
        }
    }
}

impl fmt::Display for BackendCapability {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Every capability the shipped backend provides, all required.
pub const REQUIRED_CAPABILITIES: &[BackendCapability; 4] = &[
    BackendCapability::StableSharedNetns,
    BackendCapability::Rootless,
    BackendCapability::NsJoin,
    BackendCapability::Inspect,
];

/// The required capabilities a backend does NOT declare — the
/// invariant-7 fail-unsupported check. Non-empty means refuse to run
/// (never degrade silently).
#[must_use]
pub fn missing_required_capabilities(declared: &[BackendCapability]) -> Vec<BackendCapability> {
    REQUIRED_CAPABILITIES
        .iter()
        .copied()
        .filter(|cap| !declared.contains(cap))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn flag_spellings_match_the_contract() {
        assert_eq!(
            BackendCapability::StableSharedNetns.as_str(),
            "stable-shared-netns"
        );
        assert_eq!(BackendCapability::Rootless.as_str(), "rootless");
        assert_eq!(BackendCapability::NsJoin.as_str(), "ns-join");
        assert_eq!(BackendCapability::Inspect.as_str(), "inspect");
    }

    #[test]
    fn all_four_flags_are_required() {
        assert_eq!(REQUIRED_CAPABILITIES.len(), 4);
        assert!(missing_required_capabilities(REQUIRED_CAPABILITIES).is_empty());
    }

    #[test]
    fn a_missing_flag_is_reported_not_degraded() {
        let declared = [
            BackendCapability::StableSharedNetns,
            BackendCapability::Rootless,
            BackendCapability::NsJoin,
        ];
        assert_eq!(
            missing_required_capabilities(&declared),
            vec![BackendCapability::Inspect]
        );
        assert_eq!(
            missing_required_capabilities(&[]),
            REQUIRED_CAPABILITIES.to_vec()
        );
    }
}
