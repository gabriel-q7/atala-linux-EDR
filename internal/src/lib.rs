//! Atala Linux core library.
//!
//! Phase 1 scope: read-only, on-demand host inventory, configuration loading
//! and validation, health checks and SQLite persistence of inventory
//! snapshots. Nothing in this crate modifies system state other than Atala's
//! own state directory, and nothing requires privileges.

pub mod config;
pub mod health;
pub mod inventory;
pub mod platform;
pub mod storage;
pub mod time;

/// Version of the Atala core library (same as the workspace version).
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

#[cfg(test)]
pub(crate) mod testutil {
    use std::path::{Path, PathBuf};
    use std::sync::atomic::{AtomicU32, Ordering};

    static COUNTER: AtomicU32 = AtomicU32::new(0);

    /// A temporary directory removed on drop.
    pub struct TempDir(PathBuf);

    impl TempDir {
        pub fn new(tag: &str) -> Self {
            let n = COUNTER.fetch_add(1, Ordering::Relaxed);
            let path = std::env::temp_dir().join(format!(
                "atala-test-{tag}-{}-{n}-{}",
                std::process::id(),
                crate::time::now_unix()
            ));
            std::fs::create_dir_all(&path).expect("create temp dir");
            Self(path)
        }

        pub fn path(&self) -> &Path {
            &self.0
        }

        /// Write a file below the temp dir, creating parent directories.
        pub fn write(&self, rel: &str, content: &str) -> PathBuf {
            let path = self.0.join(rel.trim_start_matches('/'));
            std::fs::create_dir_all(path.parent().expect("parent")).expect("mkdir");
            std::fs::write(&path, content).expect("write fixture");
            path
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }
}
