//! The LAN scan itself (`DeviceScanner.scan`): ICMP sweep, ARP cache, Bonjour, reverse DNS and the
//! active identification probes. This part only measures; merging into the remembered devices and
//! raising alerts is [`crate::DeviceBook::apply`], so the book is never locked during the slow part.

use crate::bonjour::{self, BonjourInfo};
use crate::net::LocalNetwork;
use crate::probe::{self, ProbeResult};
use crate::{oui, sys};
use net4nalyzer_common::{cmd, store};
use std::collections::{HashMap, HashSet};
use std::time::Duration;

/// How long Bonjour browses (it runs concurrently with the ping sweep).
pub const BONJOUR_SECS: u64 = 6;
const PING_WORKERS: usize = 64;
const PROBE_WORKERS: usize = 24;
const DNS_WORKERS: usize = 32;

/// Where the scan is, for a progress display. Phases arrive in this order.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ScanProgress {
    /// ICMP sweep: `done` of `total` addresses pinged.
    Pinging { done: usize, total: usize },
    /// Waiting for Bonjour to finish browsing.
    Bonjour,
    /// Reverse DNS and the OUI registry.
    Resolving,
    /// UPnP and per-device probes: `done` of `total` devices.
    Identifying { done: usize, total: usize },
}

impl ScanProgress {
    /// Japanese status text as the Swift app showed it.
    pub fn label(&self) -> String {
        match self {
            ScanProgress::Pinging { done, total } => format!("Ping で探索中 {done}/{total}"),
            ScanProgress::Bonjour => "Bonjour で名前を取得中…".to_owned(),
            ScanProgress::Resolving => "ホスト名・メーカーを照会中…".to_owned(),
            ScanProgress::Identifying { .. } => {
                "機器を識別中（UPnP・mDNS・NetBIOS・ポート）…".to_owned()
            }
        }
    }

    /// Fraction 0…1 for a determinate bar; `None` for the indeterminate phases.
    pub fn fraction(&self) -> Option<f64> {
        match *self {
            ScanProgress::Pinging { done, total } | ScanProgress::Identifying { done, total }
                if total > 0 =>
            {
                Some(done as f64 / total as f64)
            }
            _ => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ScanError {
    /// No IPv4 network to scan.
    NoNetworks,
}

impl std::fmt::Display for ScanError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ScanError::NoNetworks => write!(f, "IPv4 のローカルネットワークに接続していません。"),
        }
    }
}

impl std::error::Error for ScanError {}

/// Everything measured about one address.
#[derive(Debug, Clone, PartialEq)]
pub struct HostObservation {
    pub ip: String,
    pub interface: Option<String>,
    pub network_label: Option<String>,
    pub is_gateway: bool,
    pub is_this_device: bool,
    /// Ping round-trip time in ms; `None` if it ignored ping (found via ARP/Bonjour only).
    pub rtt: Option<f64>,
    pub ttl: Option<u8>,
    pub arp_mac: Option<String>,
    pub reverse_name: Option<String>,
    pub bonjour: Option<BonjourInfo>,
    /// `None` for this Mac itself, which isn't probed.
    pub probe: Option<ProbeResult>,
}

/// The raw result of one scan.
#[derive(Debug, Clone, PartialEq)]
pub struct ScanReport {
    /// Unix seconds when the sweep's data was merged (becomes `last_seen` / `first_seen`).
    pub scanned_at: f64,
    pub networks: Vec<LocalNetwork>,
    /// "有線 (en0) 192.0.2.0/24 · Wi-Fi (en1) …"
    pub subnet_description: String,
    /// Set when a subnet was clipped ("サブネットが大きいため…").
    pub note: Option<String>,
    pub hosts: Vec<HostObservation>,
    /// This Mac's real MAC per interface, from its DHCP request.
    pub own_macs: HashMap<String, String>,
    /// The computer's name, used as the Bonjour name of this Mac.
    pub computer_name: Option<String>,
}

/// Scans the attached networks. Takes roughly 10 to 25 seconds for /24 networks (longer for several or
/// large ones); call it from a worker thread and use `progress` for a status line. Needs the macOS Local
/// Network permission to see anything but ping replies.
pub fn scan(
    networks: &[LocalNetwork],
    progress: &mut dyn FnMut(ScanProgress),
) -> Result<ScanReport, ScanError> {
    // Hosts per network; a device belongs to the first network whose range contains it.
    let plans: Vec<(&LocalNetwork, Vec<String>)> = networks
        .iter()
        .filter_map(|n| n.hosts().map(|h| (n, h)))
        .collect();
    if plans.is_empty() {
        return Err(ScanError::NoNetworks);
    }
    let note = plans
        .iter()
        .any(|(_, h)| h.len() >= crate::net::MAX_HOSTS)
        .then(|| {
            "サブネットが大きいため、自分の周辺 1022 アドレスのみスキャンしています。".to_owned()
        });
    let subnet_description = plans
        .iter()
        .map(|(n, _)| format!("{} {}", n.label(), n.cidr()))
        .collect::<Vec<_>>()
        .join(" · ");
    let mut network_of: HashMap<&str, &LocalNetwork> = HashMap::new();
    for (n, hosts) in plans.iter().rev() {
        for ip in hosts {
            network_of.insert(ip.as_str(), n);
        }
    }
    let hosts: Vec<String> = plans.iter().flat_map(|(_, h)| h.iter().cloned()).collect();
    let own_ips: HashSet<String> = plans.iter().map(|(n, _)| n.ip.clone()).collect();
    let gateways: HashSet<String> = plans
        .iter()
        .filter_map(|(n, _)| n.gateway.clone())
        .collect();

    // The vendor registry and Bonjour work while the sweep runs.
    let oui_thread = std::thread::spawn(oui::prepare);
    let bonjour_thread =
        std::thread::spawn(|| bonjour::discover(Duration::from_secs(BONJOUR_SECS)));

    // 1. ICMP sweep.
    let total = hosts.len();
    progress(ScanProgress::Pinging { done: 0, total });
    let replies = sys::par_map(
        hosts,
        PING_WORKERS,
        |ip| (ip.clone(), sys::ping(&ip)),
        &mut |done, total| {
            progress(ScanProgress::Pinging { done, total });
        },
    );
    let alive: HashMap<String, sys::PingReply> = replies
        .into_iter()
        .filter_map(|(ip, r)| r.map(|r| (ip, r)))
        .collect();

    // 2. ARP cache (MAC addresses; also hosts that ignore ping), and this Mac's real MAC per interface.
    let arp: HashMap<String, String> = sys::arp_table(None)
        .into_iter()
        .filter(|(ip, _)| network_of.contains_key(ip.as_str()))
        .collect();
    let own_macs: HashMap<String, String> = plans
        .iter()
        .filter_map(|(n, _)| {
            let text = cmd::stdout(
                "/usr/sbin/ipconfig",
                &["getsummary", &n.interface],
                Duration::from_secs(3),
            )?;
            Some((n.interface.clone(), parse_client_mac(&text)?))
        })
        .collect();

    // 3. Bonjour names and services.
    progress(ScanProgress::Bonjour);
    let bonjour = bonjour_thread.join().unwrap_or_default();

    // 4. Reverse DNS.
    progress(ScanProgress::Resolving);
    let _ = oui_thread.join();
    let mut ips: HashSet<String> = alive.keys().cloned().collect();
    ips.extend(arp.keys().cloned());
    ips.extend(
        bonjour
            .keys()
            .filter(|ip| network_of.contains_key(ip.as_str()))
            .cloned(),
    );
    ips.extend(own_ips.iter().cloned());
    let mut ip_list: Vec<String> = ips.into_iter().collect();
    ip_list.sort_by_key(|ip| ip.parse::<std::net::Ipv4Addr>().map(u32::from).unwrap_or(0));
    let names: HashMap<String, String> = sys::par_map(
        ip_list.clone(),
        DNS_WORKERS,
        |ip| {
            let name = sys::reverse_lookup(&ip, Duration::from_secs(2));
            (ip, name)
        },
        &mut |_, _| {},
    )
    .into_iter()
    .filter_map(|(ip, n)| n.map(|n| (ip, n)))
    .collect();
    let scanned_at = store::now();

    // 5. Active identification: UPnP for everyone (from our own addresses), per-device probes in parallel.
    let targets: Vec<String> = ip_list
        .iter()
        .filter(|ip| !own_ips.contains(*ip))
        .cloned()
        .collect();
    let total = targets.len();
    progress(ScanProgress::Identifying { done: 0, total });
    let own_list: Vec<String> = own_ips.iter().cloned().collect();
    let (upnp, probes) = std::thread::scope(|s| {
        let upnp = s.spawn(|| probe::ssdp(&own_list));
        let probes = sys::par_map(
            targets,
            PROBE_WORKERS,
            |ip| (ip.clone(), probe::probe(&ip, None)),
            &mut |done, total| {
                progress(ScanProgress::Identifying { done, total });
            },
        );
        (upnp.join().unwrap_or_default(), probes)
    });
    let mut probes: HashMap<String, ProbeResult> = probes.into_iter().collect();
    for (ip, p) in &mut probes {
        p.upnp = upnp.get(ip).cloned();
    }

    let hosts = ip_list
        .into_iter()
        .map(|ip| {
            let net = network_of.get(ip.as_str());
            HostObservation {
                interface: net.map(|n| n.interface.clone()),
                network_label: net.map(|n| n.label()),
                is_gateway: gateways.contains(&ip),
                is_this_device: own_ips.contains(&ip),
                rtt: alive.get(&ip).map(|r| r.rtt),
                ttl: alive.get(&ip).and_then(|r| r.ttl),
                arp_mac: arp.get(&ip).cloned(),
                reverse_name: names.get(&ip).cloned(),
                bonjour: bonjour.get(&ip).cloned(),
                probe: probes.remove(&ip),
                ip,
            }
        })
        .collect();
    Ok(ScanReport {
        scanned_at,
        networks: plans.iter().map(|(n, _)| (*n).clone()).collect(),
        subnet_description,
        note,
        hosts,
        own_macs,
        computer_name: computer_name(),
    })
}

/// This Mac's "computer name" (System Settings → General → About → Name).
pub fn computer_name() -> Option<String> {
    cmd::stdout(
        "/usr/sbin/scutil",
        &["--get", "ComputerName"],
        Duration::from_secs(2),
    )
    .map(|s| s.trim().to_owned())
    .filter(|s| !s.is_empty())
}

/// The DHCP client hardware address in `ipconfig getsummary <iface>` / `getpacket` output
/// (`chaddr = 9c:76:e:43:7b:e9`, bytes not zero padded).
pub fn parse_client_mac(summary: &str) -> Option<String> {
    summary
        .lines()
        .find_map(|l| l.trim().strip_prefix("chaddr = "))
        .and_then(crate::mac::normalize)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_the_dhcp_client_mac() {
        let summary = "<dictionary> {\n  IPv4 : <array> {\n  }\n}\nBOOTREPLY\n  op = BOOTREPLY\n  htype = 1\n  chaddr = 2:0:5e:a:b:c\n  sname = \n";
        assert_eq!(
            parse_client_mac(summary).as_deref(),
            Some("02:00:5e:0a:0b:0c")
        );
        assert_eq!(parse_client_mac("  chaddr = 0:0:0:0:0:0\n"), None);
        assert_eq!(parse_client_mac("nothing here"), None);
    }

    #[test]
    fn progress_fraction_and_labels() {
        assert_eq!(
            ScanProgress::Pinging {
                done: 50,
                total: 200
            }
            .fraction(),
            Some(0.25)
        );
        assert_eq!(ScanProgress::Bonjour.fraction(), None);
        assert_eq!(
            ScanProgress::Pinging {
                done: 3,
                total: 254
            }
            .label(),
            "Ping で探索中 3/254"
        );
    }

    #[test]
    fn refuses_to_scan_without_networks() {
        let mut calls = 0;
        assert_eq!(scan(&[], &mut |_| calls += 1), Err(ScanError::NoNetworks));
        assert_eq!(calls, 0);
        assert_eq!(
            ScanError::NoNetworks.to_string(),
            "IPv4 のローカルネットワークに接続していません。"
        );
    }
}
