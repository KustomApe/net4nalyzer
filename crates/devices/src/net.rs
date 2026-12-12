//! The IPv4 networks this Mac is attached to (`LocalNetwork` and `NetworkInfoMonitor.attachedNetworks`).

use net4nalyzer_common::cmd;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::net::Ipv4Addr;
use std::time::Duration;

/// One IPv4 network this Mac is attached to.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct LocalNetwork {
    /// "en0", "en1"…
    pub interface: String,
    /// This Mac's address on the network.
    pub ip: String,
    pub netmask: String,
    /// Default gateway of this interface, if the routing table has one.
    pub gateway: Option<String>,
    pub is_wifi: bool,
}

impl LocalNetwork {
    /// "Wi-Fi (en1)" / "有線 (en0)".
    pub fn label(&self) -> String {
        format!(
            "{} ({})",
            if self.is_wifi { "Wi-Fi" } else { "有線" },
            self.interface
        )
    }

    /// "192.0.2.0/24".
    pub fn cidr(&self) -> String {
        match (parse_ipv4(&self.ip), parse_ipv4(&self.netmask)) {
            (Some(ip), Some(mask)) => {
                format!("{}/{}", Ipv4Addr::from(ip & mask), mask.count_ones())
            }
            _ => self.ip.clone(),
        }
    }

    /// The directed broadcast address, e.g. 192.0.2.255.
    pub fn broadcast(&self) -> Option<String> {
        broadcast(&self.ip, &self.netmask)
    }

    /// Host addresses to sweep (see [`hosts`]).
    pub fn hosts(&self) -> Option<Vec<String>> {
        hosts(&self.ip, &self.netmask)
    }
}

fn parse_ipv4(s: &str) -> Option<u32> {
    s.trim().parse::<Ipv4Addr>().ok().map(u32::from)
}

/// The subnet's directed broadcast address, e.g. 192.0.2.255 for 192.0.2.2/24.
pub fn broadcast(ip: &str, mask: &str) -> Option<String> {
    Some(Ipv4Addr::from(parse_ipv4(ip)? | !parse_ipv4(mask)?).to_string())
}

/// Most hosts swept per network.
pub const MAX_HOSTS: usize = 1022;

/// Host addresses of the subnet, excluding network and broadcast. Subnets larger than
/// [`MAX_HOSTS`] are clipped to a window around this Mac's own address.
pub fn hosts(ip: &str, mask: &str) -> Option<Vec<String>> {
    let a = parse_ipv4(ip)?;
    let m = parse_ipv4(mask)?;
    if m == 0 {
        return None;
    }
    let network = a & m;
    let bcast = network | !m;
    if bcast <= network.saturating_add(1) {
        return None;
    }
    let (mut lo, mut hi) = (network + 1, bcast - 1);
    if hi - lo > (MAX_HOSTS as u32 - 1) {
        lo = lo.max(a.saturating_sub(511));
        hi = hi.min(lo + (MAX_HOSTS as u32 - 1));
    }
    Some((lo..=hi).map(|n| Ipv4Addr::from(n).to_string()).collect())
}

/// Interface → default gateway from `netstat -rn -f inet`. The first default route listed
/// (the primary one) wins per interface.
pub fn parse_default_gateways(netstat: &str) -> Vec<(String, String)> {
    let mut out: Vec<(String, String)> = Vec::new();
    for line in netstat.lines() {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() >= 4
            && cols[0] == "default"
            && cols[1].contains('.')
            && !out.iter().any(|(i, _)| i == cols[3])
        {
            out.push((cols[3].to_owned(), cols[1].to_owned()));
        }
    }
    out
}

/// The Wi-Fi device name ("en1") from `networksetup -listallhardwareports`.
pub fn parse_wifi_device(hardware_ports: &str) -> Option<String> {
    let mut in_wifi = false;
    for line in hardware_ports.lines() {
        if let Some(port) = line.strip_prefix("Hardware Port:") {
            in_wifi = matches!(port.trim(), "Wi-Fi" | "AirPort");
        } else if in_wifi && let Some(dev) = line.strip_prefix("Device:") {
            return Some(dev.trim().to_owned());
        }
    }
    None
}

/// Raw (interface, address, netmask) triples of up, running, non-link-local IPv4 `en*` interfaces, via `getifaddrs`.
pub fn interface_addresses() -> Vec<(String, String, String)> {
    let mut out: Vec<(String, String, String)> = Vec::new();
    let mut head: *mut libc::ifaddrs = std::ptr::null_mut();
    // SAFETY: getifaddrs fills `head` with a list we free with freeifaddrs below.
    if unsafe { libc::getifaddrs(&mut head) } != 0 {
        return out;
    }
    let mut cur = head;
    while !cur.is_null() {
        // SAFETY: `cur` is a node of the list returned by getifaddrs, valid until freeifaddrs.
        let ifa = unsafe { &*cur };
        cur = ifa.ifa_next;
        // SAFETY: ifa_name is a NUL-terminated C string owned by the list.
        let name = unsafe { std::ffi::CStr::from_ptr(ifa.ifa_name) }
            .to_string_lossy()
            .into_owned();
        let up = ifa.ifa_flags & (libc::IFF_UP as u32) != 0
            && ifa.ifa_flags & (libc::IFF_RUNNING as u32) != 0;
        if !name.starts_with("en") || !up || ifa.ifa_addr.is_null() || ifa.ifa_netmask.is_null() {
            continue;
        }
        let (Some(ip), Some(mask)) = (sockaddr_v4(ifa.ifa_addr), sockaddr_v4(ifa.ifa_netmask))
        else {
            continue;
        };
        if ip.octets()[..2] == [169, 254] || out.iter().any(|(n, _, _)| *n == name) {
            continue;
        }
        out.push((name, ip.to_string(), mask.to_string()));
    }
    // SAFETY: `head` came from getifaddrs and is freed exactly once.
    unsafe { libc::freeifaddrs(head) };
    out
}

fn sockaddr_v4(sa: *const libc::sockaddr) -> Option<Ipv4Addr> {
    // SAFETY: the caller passes a non-null sockaddr from getifaddrs; family is checked before the cast.
    unsafe {
        if i32::from((*sa).sa_family) != libc::AF_INET {
            return None;
        }
        let sin = &*(sa as *const libc::sockaddr_in);
        Some(Ipv4Addr::from(u32::from_be(sin.sin_addr.s_addr)))
    }
}

/// IPv4 networks on `en*` interfaces, each with its default gateway; the primary (first default route)
/// interface comes first. Wi-Fi is recognized through `networksetup`. Fast (a few ms).
pub fn attached_networks() -> Vec<LocalNetwork> {
    let netstat = cmd::stdout(
        "/usr/sbin/netstat",
        &["-rn", "-f", "inet"],
        Duration::from_secs(3),
    )
    .unwrap_or_default();
    let gateways = parse_default_gateways(&netstat);
    let wifi = cmd::stdout(
        "/usr/sbin/networksetup",
        &["-listallhardwareports"],
        Duration::from_secs(3),
    )
    .and_then(|t| parse_wifi_device(&t));
    let by_iface: HashMap<&str, &str> = gateways
        .iter()
        .map(|(i, g)| (i.as_str(), g.as_str()))
        .collect();
    let mut nets: Vec<LocalNetwork> = interface_addresses()
        .into_iter()
        .map(|(interface, ip, netmask)| LocalNetwork {
            gateway: by_iface.get(interface.as_str()).map(|g| (*g).to_owned()),
            is_wifi: wifi.as_deref() == Some(interface.as_str()),
            interface,
            ip,
            netmask,
        })
        .collect();
    let primary = gateways.first().map(|(i, _)| i.clone());
    nets.sort_by(|a, b| {
        let key = |n: &LocalNetwork| {
            (
                primary.as_deref() != Some(n.interface.as_str()),
                n.interface.clone(),
            )
        };
        key(a).cmp(&key(b))
    });
    nets
}

#[cfg(test)]
mod tests {
    use super::*;

    fn net(ip: &str, mask: &str) -> LocalNetwork {
        LocalNetwork {
            interface: "en0".into(),
            ip: ip.into(),
            netmask: mask.into(),
            gateway: Some("192.0.2.1".into()),
            is_wifi: false,
        }
    }

    #[test]
    fn computes_cidr_and_broadcast() {
        let n = net("192.0.2.38", "255.255.255.0");
        assert_eq!(n.cidr(), "192.0.2.0/24");
        assert_eq!(n.broadcast().as_deref(), Some("192.0.2.255"));
        assert_eq!(n.label(), "有線 (en0)");
        assert_eq!(
            net("198.51.100.130", "255.255.255.192").cidr(),
            "198.51.100.128/26"
        );
        assert_eq!(net("bad", "255.255.255.0").cidr(), "bad");
    }

    #[test]
    fn lists_hosts_without_network_and_broadcast() {
        let h = hosts("192.0.2.38", "255.255.255.0").unwrap();
        assert_eq!(h.len(), 254);
        assert_eq!(h[0], "192.0.2.1");
        assert_eq!(h[253], "192.0.2.254");
        assert_eq!(hosts("192.0.2.1", "255.255.255.255"), None);
        assert_eq!(hosts("192.0.2.1", "255.255.255.254"), None);
        assert_eq!(hosts("192.0.2.1", "0.0.0.0"), None);
        assert_eq!(
            hosts("192.0.2.2", "255.255.255.252").unwrap(),
            vec!["192.0.2.1", "192.0.2.2"]
        );
    }

    #[test]
    fn clips_large_subnets_around_our_address() {
        let h = hosts("10.1.2.3", "255.255.0.0").unwrap();
        assert_eq!(h.len(), MAX_HOSTS);
        assert!(h.contains(&"10.1.2.3".to_owned()));
        let h = hosts("10.1.200.9", "255.255.0.0").unwrap();
        assert_eq!(h.len(), MAX_HOSTS);
        assert!(h.contains(&"10.1.200.9".to_owned()));
        // Near the end of the range the window stops at the last host.
        let h = hosts("10.1.255.200", "255.255.0.0").unwrap();
        assert_eq!(h.last().map(String::as_str), Some("10.1.255.254"));
    }

    #[test]
    fn reads_default_gateways_per_interface() {
        let table = "Routing tables\n\nInternet:\nDestination        Gateway            Flags               Netif Expire\n\
default            192.0.2.1          UGScg                 en0       \n\
default            198.51.100.1       UGScIg                en1       \n\
default            link#27            UCSIg               utun4       \n\
100.64/10          link#27            UCS                 utun4       \n\
default            192.0.2.9          UGScg                 en0       \n";
        assert_eq!(
            parse_default_gateways(table),
            vec![
                ("en0".to_owned(), "192.0.2.1".to_owned()),
                ("en1".to_owned(), "198.51.100.1".to_owned())
            ]
        );
    }

    #[test]
    fn finds_the_wifi_device() {
        let ports = "Hardware Port: Ethernet\nDevice: en0\nEthernet Address: 02:00:5e:00:53:01\n\n\
Hardware Port: Wi-Fi\nDevice: en1\nEthernet Address: 02:00:5e:00:53:02\n\n\
Hardware Port: Thunderbolt Bridge\nDevice: bridge0\nEthernet Address: N/A\n";
        assert_eq!(parse_wifi_device(ports).as_deref(), Some("en1"));
        assert_eq!(
            parse_wifi_device("Hardware Port: Ethernet\nDevice: en0\n"),
            None
        );
    }

    #[test]
    #[ignore = "reads this Mac's network configuration"]
    fn live_attached_networks() {
        let nets = attached_networks();
        for n in &nets {
            println!(
                "{} {} {} gw={:?} wifi={}",
                n.label(),
                n.cidr(),
                n.ip,
                n.gateway,
                n.is_wifi
            );
        }
        assert!(!nets.is_empty());
    }
}
