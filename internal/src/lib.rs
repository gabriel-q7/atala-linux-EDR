//! Atala Linux core library.
//!
//! Scope: read-only, on-demand host inventory (Phase 1), the unprivileged
//! collector for sensor events and their storage (Phase 2), configuration,
//! health checks and SQLite persistence. Nothing in this crate modifies
//! system state other than Atala's own state and runtime directories, and
//! nothing requires privileges.

pub mod collector;
pub mod config;
pub mod detect;
pub mod detect_store;
pub mod event_store;
pub mod hashing;
pub mod health;
pub mod integrity;
pub mod inventory;
pub mod notify;
pub mod notify_store;
pub mod platform;
pub mod rule_state;
pub mod storage;
pub mod time;
pub mod watch;
pub mod watch_store;

/// The event and IPC schema, for callers that inspect stored events.
pub use atala_protocol as protocol;

/// Event kinds that can be stored and filtered (`atala events --kind`).
pub fn event_kinds() -> &'static [&'static str] {
    atala_protocol::event::KINDS
}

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
