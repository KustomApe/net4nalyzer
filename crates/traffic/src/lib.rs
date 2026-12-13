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
//! - [`speedtest`]: [`speedtest::run`] (`networkQuality -c`), [`speedtest::parse_result`] and the persisted
//!   [`speedtest::SpeedTestHistory`] (`speedtests.json`).
//! - [`wifi`]: [`wifi::read`] (CoreWLAN, `None` when not associated), [`wifi::interface_name`] and
//!   [`wifi::WiFiMonitor`] (signal/noise history).
//! - [`apps`]: [`apps::sample`] runs `nettop` for per-process throughput; [`apps::parse_nettop`] is the parser.
//! - [`info`]: [`info::read`] (addresses, gateway, DNS, MAC, MTU, connection type, attached networks,
//!   DHCP/IPv6 configs, Wi-Fi) and [`info::fetch_public_ip`] (ipify.org via curl, slow).
//! - [`dns`]: [`dns::query`] (UDP/53 to one server), [`dns::compare`] (resolver timings),
//!   [`dns::check_integrity`] (NXDOMAIN redirects, rewritten answers) and [`dns::encrypted_dns`].
//! - [`traceroute`]: [`traceroute::Trace`] (`new`, `round`, `record`) probes every hop with
//!   single-TTL ICMP traceroutes in parallel and keeps MTR-style per-hop statistics.
//! - [`address`]: [`address::load`] / [`address::parse`] for DHCP lease and router-advertisement details
//!   from `ipconfig getsummary`.

pub mod address;
pub mod apps;
pub mod bandwidth;
pub mod dns;
pub mod info;
pub mod latency;
pub mod speedtest;
pub mod traceroute;
pub mod wifi;
