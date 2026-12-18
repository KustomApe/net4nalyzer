//! Traffic, latency, speed and local-network information for Net4nalyzer.
//!
//! Everything is blocking and synchronous; call it from worker threads. Stateful pieces are plain structs.
//!
//! # Modules and public API
//!
//! - [`bandwidth`]: [`bandwidth::read_counters`] reads per-interface 64-bit counters via
//!   `sysctl(IFMIB_IFDATA)`; [`bandwidth::BandwidthSampler`] (`new`, `select`, `sample`, `sample_at`)
//!   turns them into [`bandwidth::BandwidthSnapshot`] (rates, peaks, averages, session totals, history).
//! - [`latency`]: [`latency::ping`] / [`latency::parse_ping`], [`latency::compute_stats`] and
//!   [`latency::LatencyMonitor`] (targets, `set_gateway`, `tick`, `stats`).
//! - [`call`]: meeting-app calls: [`call::MediaSampler`] (media rates from `nettop -m udp`),
//!   [`call::CallTracker`] / [`call::CallMonitor`] (start, end, timeline, notifications),
//!   [`call::assess`] and [`call::precheck`] (quality, causes and advice).
//! - [`call_history`]: finished calls (`calls.json`) and their trends by hour, network, app and cause.
//! - [`speedtest`]: [`speedtest::run`] (`networkQuality -c`), [`speedtest::parse_result`] and the persisted
//!   [`speedtest::SpeedTestHistory`] (`speedtests.json`).
//! - [`wifi`]: [`wifi::read`] (CoreWLAN, `None` when not associated), [`wifi::interface_name`] and
//!   [`wifi::WiFiMonitor`] (signal/noise history).
//! - [`wifi_scan`]: [`wifi_scan::scan`] lists nearby networks; [`wifi_scan::loads`] and
//!   [`wifi_scan::recommend`] work out channel crowding and the quietest channel per band.
//! - [`nat`]: NAT type over STUN, carrier-grade NAT, and the IPv6 connectivity test.
//! - [`rogue`]: rogue DHCP servers, unexpected router advertisements, captive portals.
//! - [`routes`]: routing and neighbour tables, VPN services and tunnels, default-route changes.
//! - [`apps`]: [`apps::sample`] runs `nettop` for per-process throughput; [`apps::parse_nettop`] is the parser.
//! - [`info`]: [`info::read`] (addresses, gateway, DNS, MAC, MTU, connection type, attached networks,
//!   DHCP/IPv6 configs, Wi-Fi) and [`info::fetch_public_ip`] (ipify.org via curl, slow).
//! - [`connectivity`]: [`connectivity::ConnectivityLog`] turns ping rounds into LAN / line / DNS
//!   outages and uptime (`connectivity.json`).
//! - [`dns`]: [`dns::query`] (UDP/53 to one server), [`dns::compare`] (resolver timings),
//!   [`dns::check_integrity`] (NXDOMAIN redirects, rewritten answers) and [`dns::encrypted_dns`].
//! - [`traceroute`]: [`traceroute::Trace`] (`new`, `round`, `record`) probes every hop with
//!   single-TTL ICMP traceroutes in parallel and keeps MTR-style per-hop statistics;
//!   [`traceroute::Pinger`] pings one host from one long-lived ICMP socket (used by [`latency`]).
//! - [`usage`]: [`usage::UsageLog`] adds up the counters per hour and day by interface and
//!   network, survives restarts and reboots, and warns at 80% / 100% of a monthly cap (`usage.json`).
//! - [`address`]: [`address::load`] / [`address::parse`] for DHCP lease and router-advertisement details
//!   from `ipconfig getsummary`.

pub mod address;
pub mod apps;
pub mod bandwidth;
pub mod call;
pub mod call_history;
pub mod connectivity;
pub mod dns;
pub mod info;
pub mod latency;
pub mod nat;
pub mod rogue;
pub mod routes;
pub mod speedtest;
pub mod traceroute;
pub mod usage;
pub mod wifi;
pub mod wifi_scan;

#[cfg(test)]
pub(crate) mod testutil {
    /// Tests that touch the store share one process-wide env var, so they run under a lock.
    static ENV: std::sync::Mutex<()> = std::sync::Mutex::new(());

    /// Runs `f` with `NET4NALYZER_DATA_DIR` pointing at a fresh temporary directory.
    pub fn with_temp_store<R>(name: &str, f: impl FnOnce() -> R) -> R {
        let _guard = ENV.lock().unwrap_or_else(|e| e.into_inner());
        let dir = std::env::temp_dir().join(format!("n4n-traffic-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        // SAFETY: serialized by ENV; no other test in this crate reads the environment concurrently.
        unsafe { std::env::set_var("NET4NALYZER_DATA_DIR", &dir) };
        let r = f();
        let _ = std::fs::remove_dir_all(&dir);
        r
    }
}
