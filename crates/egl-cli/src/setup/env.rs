//! `egresslock-setup` startup environment: the EGL-491 gated hook
//! census and the resolved names the rest of the applet reads.
//!
//! Every test-harness hook is resolved ONCE, at the top of the run,
//! exactly like the frozen script (`egresslock-setup:22-127`) — before
//! `-h`/`--help`/`help`, so a discarded override still warns on a run
//! that exits early. An ignored hook is indistinguishable from an unset
//! one everywhere downstream (`EGL-434-D1/D3`), and the warning is
//! deduplicated per variable name per invocation (`EGL-491-D1`).

use std::collections::BTreeSet;
use std::ffi::OsString;
use std::io::{self, Write};
use std::path::PathBuf;

use egl_model::diag::ExitCode;

use crate::preflight::EnvSource;

/// The default gateway image (`egresslock-setup:113`).
pub const DEFAULT_GW_IMAGE: &str = "localhost/egresslock-gateway:latest";
/// The default AppArmor profile directory (`egresslock-setup:1305`).
pub const DEFAULT_APPARMOR_D: &str = "/etc/apparmor.d";
/// The default AppArmor module directory (`egresslock-setup:941`).
pub const DEFAULT_APPARMOR_MODULE_DIR: &str = "/sys/module/apparmor";
/// The kernel AppArmor profile listing (`egresslock-setup:948`).
pub const DEFAULT_APPARMOR_PROFILES: &str = "/sys/kernel/security/apparmor/profiles";

/// Per-invocation EGL-491 warning dedup (`egl491_warned_hooks`).
#[derive(Default)]
pub struct Warnings {
    seen: BTreeSet<String>,
}

impl Warnings {
    /// `egl491_warn_ignored_hook`: warn once per name when a hook is
    /// set outside kit test mode; never echo the value.
    ///
    /// # Errors
    /// Only the output sink.
    pub fn ignored_hook(
        &mut self,
        name: &str,
        value: Option<&OsString>,
        test_mode: bool,
        stderr: &mut dyn Write,
    ) -> io::Result<()> {
        if value.is_none_or(|v| v.is_empty()) || test_mode {
            return Ok(());
        }
        if !self.seen.insert(name.to_owned()) {
            return Ok(());
        }
        writeln!(
            stderr,
            "egresslock-setup: WARNING - {name} is set but ignored: it is a test-harness override and requires EGRESSLOCK_KIT_ALLOW_NON_ROOT=1; the production default applies."
        )
    }
}

/// The resolved startup view (see the module docs). Raw hook values are
/// kept so the AppArmor probes can emit their own warnings at the same
/// point in the run as the frozen script.
#[derive(Debug)]
pub struct SetupEnv {
    /// `EGRESSLOCK_KIT_ALLOW_NON_ROOT == "1"`.
    pub test_mode: bool,
    /// Effective uid (`id -u`).
    pub uid: u32,
    /// Gated explicit unit dir (`EGRESSLOCK_UNIT_DIR`, test mode only).
    pub unit_dir_override: Option<PathBuf>,
    /// `/etc/systemd/system` or its gated default override.
    pub unit_dir_default: PathBuf,
    /// `/usr/lib/systemd/system` or its gated default override.
    pub deb_unit_dir_default: PathBuf,
    /// `/etc/systemd/system` or its gated default override.
    pub etc_unit_dir_default: PathBuf,
    /// The gateway image (`EGRESSLOCK_GW_IMAGE` in test mode).
    pub gw_img: String,
    /// `EGRESSLOCK_SHARE` in test mode only.
    pub share_override: Option<PathBuf>,
    /// `EGRESSLOCK_APPARMOR_D` as set (honored in test mode only; the
    /// warning is emitted at use time, not at startup).
    pub apparmor_d_raw: Option<OsString>,
    /// `EGRESSLOCK_APPARMOR_MODULE_DIR` as set (test mode only, warned
    /// at use time).
    pub apparmor_module_raw: Option<OsString>,
    /// `EGRESSLOCK_APPARMOR_PROFILES` as set (root/rootless listing
    /// override, warned at use time).
    pub apparmor_profiles_raw: Option<OsString>,
}

impl SetupEnv {
    /// Resolve the startup census, emitting the EGL-491 warnings in the
    /// frozen order and applying the `ARC-59` `-`-prefixed gateway
    /// image refusal.
    ///
    /// # Errors
    /// Only the output sink; a policy refusal is returned as
    /// `Ok(Err(ExitCode::Usage))` after its diagnostic.
    pub fn resolve(
        source: &dyn EnvSource,
        stderr: &mut dyn Write,
    ) -> io::Result<Result<Self, ExitCode>> {
        let raw_kit = source.lookup("EGRESSLOCK_KIT_ALLOW_NON_ROOT");
        let test_mode = raw_kit.as_deref() == Some(std::ffi::OsStr::new("1"));
        // EGL-491-D4: presence-based warning for a non-`1` value.
        if raw_kit.is_some() && !test_mode {
            writeln!(
                stderr,
                "egresslock-setup: WARNING - EGRESSLOCK_KIT_ALLOW_NON_ROOT is set but is not the exact value 1, so test mode is off; test-harness overrides are ignored."
            )?;
        }
        let mut warnings = Warnings::default();

        let mut gated = |name: &str| -> io::Result<Option<PathBuf>> {
            let value = source.lookup(name).filter(|v| !v.is_empty());
            if test_mode {
                Ok(value.map(PathBuf::from))
            } else {
                warnings.ignored_hook(name, value.as_ref(), test_mode, stderr)?;
                Ok(None)
            }
        };

        let unit_dir_override = gated("EGRESSLOCK_UNIT_DIR")?;
        let unit_dir_default = gated("EGRESSLOCK_DEFAULT_UNIT_DIR")?
            .unwrap_or_else(|| PathBuf::from("/etc/systemd/system"));
        let deb_unit_dir_default = gated("EGRESSLOCK_DEB_UNIT_DIR")?
            .unwrap_or_else(|| PathBuf::from("/usr/lib/systemd/system"));
        let etc_unit_dir_default = gated("EGRESSLOCK_ETC_UNIT_DIR")?
            .unwrap_or_else(|| PathBuf::from("/etc/systemd/system"));
        drop(gated);

        let gw_hook = source
            .lookup("EGRESSLOCK_GW_IMAGE")
            .filter(|v| !v.is_empty());
        let gw_img = if test_mode {
            gw_hook
                .map(|v| v.to_string_lossy().into_owned())
                .unwrap_or_else(|| DEFAULT_GW_IMAGE.to_owned())
        } else {
            warnings.ignored_hook("EGRESSLOCK_GW_IMAGE", gw_hook.as_ref(), test_mode, stderr)?;
            DEFAULT_GW_IMAGE.to_owned()
        };
        // ARC-59-D1: a flag-shaped image value would be parsed as an
        // option by the Podman invocations.
        if gw_img.starts_with('-') {
            writeln!(
                stderr,
                "egresslock-setup: EGRESSLOCK_GW_IMAGE value must not start with '-' (got '{gw_img}')"
            )?;
            return Ok(Err(ExitCode::Usage));
        }

        let share_hook = source.lookup("EGRESSLOCK_SHARE").filter(|v| !v.is_empty());
        let share_override = if test_mode {
            share_hook.map(PathBuf::from)
        } else {
            warnings.ignored_hook("EGRESSLOCK_SHARE", share_hook.as_ref(), test_mode, stderr)?;
            None
        };

        // The AppArmor hooks are resolved at their use site (the
        // warnings belong after the parse, exactly like the frozen
        // script), so keep only the raw values here.
        let apparmor_d_raw = source
            .lookup("EGRESSLOCK_APPARMOR_D")
            .filter(|v| !v.is_empty());
        let apparmor_module_raw = source
            .lookup("EGRESSLOCK_APPARMOR_MODULE_DIR")
            .filter(|v| !v.is_empty());
        // EGL-390-D1: the listing override is not gated by test mode —
        // a non-root run may point at a copied listing; a root run
        // discards it below (`profiles_path`).
        let apparmor_profiles_raw = source
            .lookup("EGRESSLOCK_APPARMOR_PROFILES")
            .filter(|v| !v.is_empty());

        Ok(Ok(Self {
            test_mode,
            uid: source.euid(),
            unit_dir_override,
            unit_dir_default,
            deb_unit_dir_default,
            etc_unit_dir_default,
            gw_img,
            share_override,
            apparmor_d_raw,
            apparmor_module_raw,
            apparmor_profiles_raw,
        }))
    }

    /// The effective unit dir for prefix derivation
    /// (`unit_dir_override:-unit_dir_default`).
    #[must_use]
    pub fn unit_dir(&self) -> PathBuf {
        self.unit_dir_override
            .clone()
            .unwrap_or_else(|| self.unit_dir_default.clone())
    }

    /// `apparmor_module_dir()` (`egresslock-setup:939-945`).
    #[must_use]
    pub fn apparmor_module_dir(&self) -> PathBuf {
        if self.test_mode {
            self.apparmor_module_raw
                .as_ref()
                .map(PathBuf::from)
                .unwrap_or_else(|| PathBuf::from(DEFAULT_APPARMOR_MODULE_DIR))
        } else {
            PathBuf::from(DEFAULT_APPARMOR_MODULE_DIR)
        }
    }

    /// `apparmor_profiles_path()` (`egresslock-setup:946-952`): a root
    /// production run always reads the kernel listing.
    #[must_use]
    pub fn apparmor_profiles_path(&self) -> PathBuf {
        if self.uid == 0 && !self.test_mode {
            PathBuf::from(DEFAULT_APPARMOR_PROFILES)
        } else {
            self.apparmor_profiles_raw
                .as_ref()
                .map(PathBuf::from)
                .unwrap_or_else(|| PathBuf::from(DEFAULT_APPARMOR_PROFILES))
        }
    }

    /// `aa_d` resolution shared by `apparmor add|remove|check`
    /// (`egresslock-setup:1303-1310` etc.), including the EGL-491
    /// warning on a production run.
    ///
    /// # Errors
    /// Only the output sink.
    pub fn apparmor_d(
        &self,
        warnings: &mut Warnings,
        stderr: &mut dyn Write,
    ) -> io::Result<PathBuf> {
        if self.test_mode {
            return Ok(self
                .apparmor_d_raw
                .as_ref()
                .map(PathBuf::from)
                .unwrap_or_else(|| PathBuf::from(DEFAULT_APPARMOR_D)));
        }
        warnings.ignored_hook(
            "EGRESSLOCK_APPARMOR_D",
            self.apparmor_d_raw.as_ref(),
            false,
            stderr,
        )?;
        Ok(PathBuf::from(DEFAULT_APPARMOR_D))
    }

    /// The EGL-491 warning the profiles probe emits from the caller's
    /// shell (`egresslock-setup:995-1000`).
    ///
    /// # Errors
    /// Only the output sink.
    pub fn warn_profiles_hook(
        &self,
        warnings: &mut Warnings,
        stderr: &mut dyn Write,
    ) -> io::Result<()> {
        if self.uid == 0 {
            warnings.ignored_hook(
                "EGRESSLOCK_APPARMOR_PROFILES",
                self.apparmor_profiles_raw.as_ref(),
                self.test_mode,
                stderr,
            )?;
        }
        Ok(())
    }

    /// The `EGRESSLOCK_APPARMOR_MODULE_DIR` warning
    /// (`egresslock-setup:1047`).
    ///
    /// # Errors
    /// Only the output sink.
    pub fn warn_module_hook(
        &self,
        warnings: &mut Warnings,
        stderr: &mut dyn Write,
    ) -> io::Result<()> {
        warnings.ignored_hook(
            "EGRESSLOCK_APPARMOR_MODULE_DIR",
            self.apparmor_module_raw.as_ref(),
            self.test_mode,
            stderr,
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::preflight::MapEnv;

    #[test]
    fn ignored_hooks_warn_once_per_name_and_never_in_test_mode() {
        let env = MapEnv::new(1000)
            .set("EGRESSLOCK_UNIT_DIR", "/tmp/u")
            .set("EGRESSLOCK_GW_IMAGE", "img:1")
            .set("EGRESSLOCK_SHARE", "/tmp/s");
        let mut buf: Vec<u8> = Vec::new();
        let resolved = SetupEnv::resolve(&env, &mut buf).unwrap().unwrap();
        let text = String::from_utf8(buf).unwrap();
        assert!(!resolved.test_mode);
        assert_eq!(resolved.unit_dir_override, None);
        assert_eq!(resolved.gw_img, DEFAULT_GW_IMAGE);
        assert_eq!(resolved.share_override, None);
        for name in [
            "EGRESSLOCK_UNIT_DIR",
            "EGRESSLOCK_GW_IMAGE",
            "EGRESSLOCK_SHARE",
        ] {
            assert_eq!(
                text.matches(&format!("{name} is set but ignored")).count(),
                1,
                "{name} warns exactly once"
            );
        }
        // Ordering: the unit dir precedes the image, which precedes the share.
        let unit = text.find("EGRESSLOCK_UNIT_DIR").unwrap();
        let img = text.find("EGRESSLOCK_GW_IMAGE").unwrap();
        let share = text.find("EGRESSLOCK_SHARE").unwrap();
        assert!(unit < img && img < share);
    }

    #[test]
    fn test_mode_honors_the_hooks_silently() {
        let env = MapEnv::new(1000)
            .set("EGRESSLOCK_KIT_ALLOW_NON_ROOT", "1")
            .set("EGRESSLOCK_UNIT_DIR", "/tmp/u")
            .set("EGRESSLOCK_GW_IMAGE", "img:1")
            .set("EGRESSLOCK_SHARE", "/tmp/s");
        let resolved = SetupEnv::resolve(&env, &mut io::sink()).unwrap().unwrap();
        assert!(resolved.test_mode);
        assert_eq!(resolved.unit_dir_override, Some(PathBuf::from("/tmp/u")));
        assert_eq!(resolved.gw_img, "img:1");
        assert_eq!(resolved.share_override, Some(PathBuf::from("/tmp/s")));
    }

    #[test]
    fn a_non_one_test_flag_warns_and_leaves_test_mode_off() {
        let env = MapEnv::new(1000).set("EGRESSLOCK_KIT_ALLOW_NON_ROOT", "true");
        let mut buf: Vec<u8> = Vec::new();
        let resolved = SetupEnv::resolve(&env, &mut buf).unwrap().unwrap();
        assert!(!resolved.test_mode);
        let text = String::from_utf8(buf).unwrap();
        assert_eq!(
            text,
            "egresslock-setup: WARNING - EGRESSLOCK_KIT_ALLOW_NON_ROOT is set but is not the exact value 1, so test mode is off; test-harness overrides are ignored.\n"
        );
    }

    #[test]
    fn a_dash_prefixed_gateway_image_is_a_usage_error() {
        let env = MapEnv::new(1000)
            .set("EGRESSLOCK_KIT_ALLOW_NON_ROOT", "1")
            .set("EGRESSLOCK_GW_IMAGE", "--force");
        let mut buf: Vec<u8> = Vec::new();
        let code = SetupEnv::resolve(&env, &mut buf).unwrap().unwrap_err();
        assert_eq!(code, ExitCode::Usage);
        assert_eq!(
            String::from_utf8(buf).unwrap(),
            "egresslock-setup: EGRESSLOCK_GW_IMAGE value must not start with '-' (got '--force')\n"
        );
    }

    #[test]
    fn production_listing_path_is_the_kernel_listing_for_root() {
        let root = MapEnv::new(0).set("EGRESSLOCK_APPARMOR_PROFILES", "/tmp/x");
        let resolved = SetupEnv::resolve(&root, &mut io::sink()).unwrap().unwrap();
        assert_eq!(
            resolved.apparmor_profiles_path(),
            PathBuf::from(DEFAULT_APPARMOR_PROFILES)
        );
        let user = MapEnv::new(1000).set("EGRESSLOCK_APPARMOR_PROFILES", "/tmp/x");
        let resolved = SetupEnv::resolve(&user, &mut io::sink()).unwrap().unwrap();
        assert_eq!(resolved.apparmor_profiles_path(), PathBuf::from("/tmp/x"));
    }
}
