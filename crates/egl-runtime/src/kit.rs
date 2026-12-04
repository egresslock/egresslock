//! Opaque kit object names — invariant 8.
//!
//! [`KitObjectNames::for_profile`] is the sole constructor of the
//! `egresslock-<profile>` / `egresslock-anchor-<profile>` /
//! `egresslock-gateway-<profile>` identities (the Bash adapter's
//! `network_of` / `anchor_of` / `gw_name`): core code works with a
//! profile name plus these derived names and never constructs
//! container IDs, netns paths, or network IDs itself.

use egl_model::policy::ProfileName;

/// The runtime object names of one profile.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct KitObjectNames {
    network_name: String,
    anchor_name: String,
    gateway_name: String,
}

impl KitObjectNames {
    /// Derive every kit object name for `profile`.
    #[must_use]
    pub fn for_profile(profile: &ProfileName) -> Self {
        Self {
            network_name: format!("egresslock-{}", profile.as_str()),
            anchor_name: format!("egresslock-anchor-{}", profile.as_str()),
            gateway_name: format!("egresslock-gateway-{}", profile.as_str()),
        }
    }

    /// The rootless network (`egresslock-<profile>`).
    #[must_use]
    pub fn network_name(&self) -> &str {
        &self.network_name
    }

    /// The anchor container (`egresslock-anchor-<profile>`).
    #[must_use]
    pub fn anchor_name(&self) -> &str {
        &self.anchor_name
    }

    /// The gateway container (`egresslock-gateway-<profile>`).
    #[must_use]
    pub fn gateway_name(&self) -> &str {
        &self.gateway_name
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::str::FromStr;

    #[test]
    fn names_derive_exactly_like_the_bash_adapter() {
        let names = KitObjectNames::for_profile(&ProfileName::from_str("ci-runner").unwrap());
        assert_eq!(names.network_name(), "egresslock-ci-runner");
        assert_eq!(names.anchor_name(), "egresslock-anchor-ci-runner");
        assert_eq!(names.gateway_name(), "egresslock-gateway-ci-runner");
        let names = KitObjectNames::for_profile(&ProfileName::from_str("main").unwrap());
        assert_eq!(names.network_name(), "egresslock-main");
        assert_eq!(names.anchor_name(), "egresslock-anchor-main");
        assert_eq!(names.gateway_name(), "egresslock-gateway-main");
    }
}
