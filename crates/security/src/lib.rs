//! Security features of Net4nalyzer: the security audit (checklist and score), live connections
//! and listening ports, code-signature lookup, and the persistent security event log.
//!
//! Everything here is blocking; call it from worker threads.
//!
//! * [`audit`]: [`audit::Auditor`] runs the checklist.
//! * [`connections`]: [`connections::ConnectionWatcher`] polls `nettop`.
//! * [`events`]: [`events::EventLog`] stores [`events::SecurityEvent`]s.
//! * [`geoip`]: offline IP → AS / organisation / country, and the country/AS watch list.
//! * [`inbound`]: inbound internet connections, now and logged, by country.
//! * [`worldmap`]: built-in country outlines, Japanese names and label points.
//! * [`signing`]: [`signing::SigningStatus`] lookup through `codesign`.
//! * [`scope`]: address scope and well-known port names.

pub mod audit;
pub mod connections;
pub mod events;
pub mod geoip;
pub mod inbound;
pub mod scope;
pub mod signing;
pub mod worldmap;

#[cfg(test)]
pub(crate) mod testutil {
    /// Tests that touch the store share one process-wide env var, so they run under a lock.
    static ENV: std::sync::Mutex<()> = std::sync::Mutex::new(());

    /// Runs `f` with `NET4NALYZER_DATA_DIR` pointing at a fresh temporary directory.
    pub fn with_temp_store<R>(name: &str, f: impl FnOnce() -> R) -> R {
        let _guard = ENV.lock().unwrap_or_else(|e| e.into_inner());
        let dir = std::env::temp_dir().join(format!("n4n-sec-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        // SAFETY: serialized by ENV; no other test in this crate reads the environment concurrently.
        unsafe { std::env::set_var("NET4NALYZER_DATA_DIR", &dir) };
        let r = f();
        let _ = std::fs::remove_dir_all(&dir);
        r
    }
}
