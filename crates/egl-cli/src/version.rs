//! The `--version` stamp (ARC-16-D5).
//!
//! The shipped binary answers `--version` from the kit `VERSION` file
//! next to the executable (trimmed), falling back to the repo-layout
//! candidates (`<exe_dir>/../..` and `<exe_dir>/../../..`, the
//! `target/release` and `target/<triple>/release` dev layouts) and
//! then to `VERSION_BASE` in the same locations, and finally to
//! `"dev"` — exactly the frozen Bash chain plus the development-layout
//! candidates so a freshly built tree answers without an install step.

use std::path::{Path, PathBuf};

/// Candidate file names, in resolution order.
const STAMPS: [&str; 2] = ["VERSION", "VERSION_BASE"];

/// Resolve the version stamp for an executable living in `exe_dir`.
#[must_use]
pub fn resolve_version(exe_dir: &Path) -> String {
    for stamp in STAMPS {
        // `target/release` is two levels below the repo root;
        // `target/<triple>/release` is three (`EGL-702`).
        for rel in ["", "../..", "../../.."] {
            let candidate = if rel.is_empty() {
                exe_dir.join(stamp)
            } else {
                exe_dir.join(rel).join(stamp)
            };
            if let Ok(contents) = std::fs::read_to_string(&candidate) {
                let trimmed = contents.trim();
                if !trimmed.is_empty() {
                    return trimmed.to_owned();
                }
            }
        }
    }
    "dev".to_owned()
}

/// The directory of the running executable (best-effort; empty path
/// on failure, which falls through to `"dev"`).
#[must_use]
pub fn current_exe_dir() -> PathBuf {
    std::env::current_exe()
        .ok()
        .and_then(|exe| exe.parent().map(Path::to_path_buf))
        .unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    static SEQ: AtomicU64 = AtomicU64::new(0);

    /// A unique scratch dir (no external crates): /tmp + pid + seq.
    fn scratch_dir(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "egl-cli-version-{}-{}-{name}",
            std::process::id(),
            SEQ.fetch_add(1, Ordering::SeqCst)
        ));
        std::fs::create_dir_all(&dir).expect("scratch dir");
        dir
    }

    #[test]
    fn version_file_next_to_the_exe_wins() {
        let dir = scratch_dir("next-to-exe");
        std::fs::write(dir.join("VERSION"), "0.99.0-test\n").unwrap();
        std::fs::create_dir_all(dir.join("../../")).ok();
        assert_eq!(resolve_version(&dir), "0.99.0-test");
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn repo_layout_fallback_reads_two_and_three_levels_up() {
        // exe_dir/release under a fake repo root.
        let root = scratch_dir("repo-layout");
        std::fs::write(root.join("VERSION"), "1.2.3\n").unwrap();
        // `target/<triple>/release` is three levels below the root
        // (`EGL-702`): a clean static build answers without a VERSION
        // file next to the binary.
        let exe_dir = root.join("target/x86_64-unknown-linux-musl/release");
        std::fs::create_dir_all(&exe_dir).unwrap();
        assert_eq!(resolve_version(&exe_dir), "1.2.3");
        // The two-level `target/release` layout still hits.
        let exe_dir2 = root.join("target/release");
        std::fs::create_dir_all(&exe_dir2).unwrap();
        assert_eq!(resolve_version(&exe_dir2), "1.2.3");
        // A `VERSION` beside the executable always wins over the
        // repo-layout candidates.
        std::fs::write(exe_dir.join("VERSION"), "9.9.9-kit\n").unwrap();
        assert_eq!(resolve_version(&exe_dir), "9.9.9-kit");
        std::fs::remove_dir_all(&root).ok();
    }

    #[test]
    fn version_base_fallback_and_dev_default() {
        let dir = scratch_dir("version-base");
        std::fs::write(dir.join("VERSION_BASE"), "0.14.0-dev\n").unwrap();
        assert_eq!(resolve_version(&dir), "0.14.0-dev");
        let empty = scratch_dir("empty");
        assert_eq!(resolve_version(&empty), "dev");
        // A whitespace-only stamp is not a version.
        std::fs::write(empty.join("VERSION"), "  \n").unwrap();
        assert_eq!(resolve_version(&empty), "dev");
        std::fs::remove_dir_all(&dir).ok();
        std::fs::remove_dir_all(&empty).ok();
    }
}
