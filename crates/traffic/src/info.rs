//! Local addresses, gateway, DNS, MAC, MTU, connection type, attached networks and the public IP.

use crate::address::{self, AddressConfig};
use crate::wifi::{self, WiFiInfo};
use net4nalyzer_common::cmd;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::time::Duration;

/// An IPv4 network this Mac is attached to (an `en*` interface that is up and has a non-link-local address).
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct LocalNetwork {
    pub interface: String,
    pub ip: String,
    pub netmask: String,
    /// Default gateway of this interface from the routing table.
    pub gateway: Option<String>,
    pub is_wifi: bool,
}

impl LocalNetwork {
    /// "Wi-Fi (en1)" or "Wired (en0)".
    pub fn label(&self) -> String {
        format!(
            "{} ({})",
            if self.is_wifi { "Wi-Fi" } else { "Wired" },
            self.interface
        )
    }

    /// Network address in CIDR form, e.g. "192.0.2.0/24"; just the IP when it cannot be computed.
    pub fn cidr(&self) -> String {
        let (Ok(ip), Ok(mask)) = (
            self.ip.parse::<Ipv4Addr>(),
            self.netmask.parse::<Ipv4Addr>(),
        ) else {
            return self.ip.clone();
        };
        let net = Ipv4Addr::from(u32::from(ip) & u32::from(mask));
        format!("{net}/{}", u32::from(mask).count_ones())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ConnectionType {
    Wired,
    WiFi,
    /// Default route over something else (tunnel, tethering...).
    Other,
    /// No default route.
    Disconnected,
}

/// Addresses of one interface as `getifaddrs` reports them.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct InterfaceAddresses {
    pub ipv4: Option<String>,
    pub netmask: Option<String>,
    /// First non-link-local IPv6 address.
    pub ipv6: Option<String>,
    /// Hardware address as reported (macOS masks it as `02:00:00:00:00:00` for ordinary apps).
    pub mac: Option<String>,
    pub mtu: Option<u32>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct NetworkInfo {
    pub is_connected: bool,
    pub connection_type: ConnectionType,
    /// Interface of the default route, e.g. "en0".
    pub primary_interface: Option<String>,
    pub local_ipv4: Option<String>,
    pub netmask: Option<String>,
    pub local_ipv6: Option<String>,
    pub gateway: Option<String>,
    /// Global DNS servers (`State:/Network/Global/DNS`).
    pub dns_servers: Vec<String>,
    /// `None` when macOS masks it; see `mac_masked`.
    pub mac_address: Option<String>,
    /// The hardware address was reported as the placeholder `02:00:00:00:00:00`. The real one may be in
    /// `address_configs[..].client_mac`.
    pub mac_masked: bool,
    pub mtu: Option<u32>,
    /// Every attached IPv4 network, default-route interface first.
    pub local_networks: Vec<LocalNetwork>,
    /// DHCP lease and IPv6 router advertisement per attached network.
    pub address_configs: Vec<AddressConfig>,
    /// Radio details when Wi-Fi is associated (same as [`wifi::read`]).
    pub wifi: Option<WiFiInfo>,
}

/// Public addresses seen from the internet.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct PublicIp {
    pub v4: Option<String>,
    /// `None` when there is no IPv6 connectivity (or it equals `v4`).
    pub v6: Option<String>,
}

/// Value of `key: value` in `route -n get default` output.
pub fn parse_route_field(text: &str, key: &str) -> Option<String> {
    text.lines().find_map(|line| {
        let (k, v) = line.split_once(':')?;
        (k.trim() == key).then(|| v.trim().to_owned())
    })
}

/// Default gateway per interface from `netstat -rn -f inet` (first `default` row of each interface;
/// rows whose gateway is a `link#` are skipped).
pub fn parse_default_gateways(text: &str) -> HashMap<String, String> {
    let mut map = HashMap::new();
    for line in text.lines() {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() >= 4 && cols[0] == "default" && cols[1].contains('.') {
            map.entry(cols[3].to_owned())
                .or_insert_with(|| cols[1].to_owned());
        }
    }
    map
}

/// `ServerAddresses` from `scutil`'s `show State:/Network/Global/DNS` dictionary.
pub fn parse_dns_state(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut inside = false;
    for line in text.lines() {
        let t = line.trim();
        if inside {
            if t.starts_with('}') {
                break;
            }
            if let Some((_, addr)) = t.split_once(" : ") {
                out.push(addr.trim().to_owned());
            }
        } else if t.starts_with("ServerAddresses : <array>") {
            inside = true;
        }
    }
    out
}

/// Reads the global DNS servers.
pub fn dns_servers() -> Vec<String> {
    cmd::stdout(
        "/bin/sh",
        &[
            "-c",
            "echo 'show State:/Network/Global/DNS' | /usr/sbin/scutil",
        ],
        Duration::from_secs(3),
    )
    .map(|t| parse_dns_state(&t))
    .unwrap_or_default()
}

/// Reads the `getifaddrs` list into `(interface, flags, ipv4, netmask, ipv6, mac, mtu)` entries.
struct IfEntry {
    name: String,
    flags: u32,
    v4: Option<(Ipv4Addr, Option<Ipv4Addr>)>,
    v6: Option<Ipv6Addr>,
    mac: Option<[u8; 6]>,
    mtu: Option<u32>,
}

fn read_ifaddrs() -> Vec<IfEntry> {
    let mut list: *mut libc::ifaddrs = std::ptr::null_mut();
    // SAFETY: getifaddrs fills `list` with a linked list that freeifaddrs releases below.
    if unsafe { libc::getifaddrs(&mut list) } != 0 {
        return Vec::new();
    }
    let mut entries: Vec<IfEntry> = Vec::new();
    let mut cur = list;
    while !cur.is_null() {
        // SAFETY: `cur` is a node of the list returned by getifaddrs, valid until freeifaddrs.
        let ifa = unsafe { &*cur };
        cur = ifa.ifa_next;
        // SAFETY: ifa_name is a NUL-terminated string.
        let name = unsafe { std::ffi::CStr::from_ptr(ifa.ifa_name) }
            .to_string_lossy()
            .into_owned();
        let idx = match entries.iter().position(|e| e.name == name) {
            Some(i) => i,
            None => {
                entries.push(IfEntry {
                    name,
                    flags: ifa.ifa_flags,
                    v4: None,
                    v6: None,
                    mac: None,
                    mtu: None,
                });
                entries.len() - 1
            }
        };
        let entry = &mut entries[idx];
        if ifa.ifa_addr.is_null() {
            continue;
        }
        // SAFETY: ifa_addr points to a sockaddr of at least the size its family implies.
        let family = i32::from(unsafe { (*ifa.ifa_addr).sa_family });
        match family {
            libc::AF_INET if entry.v4.is_none() => {
                // SAFETY: AF_INET addresses are sockaddr_in; the netmask (when present) has the same layout.
                let ip = Ipv4Addr::from(u32::from_be(unsafe {
                    (*ifa.ifa_addr.cast::<libc::sockaddr_in>()).sin_addr.s_addr
                }));
                let mask = (!ifa.ifa_netmask.is_null()).then(|| {
                    // SAFETY: see above.
                    Ipv4Addr::from(u32::from_be(unsafe {
                        (*ifa.ifa_netmask.cast::<libc::sockaddr_in>())
                            .sin_addr
                            .s_addr
                    }))
                });
                entry.v4 = Some((ip, mask));
            }
            libc::AF_INET6 => {
                // SAFETY: AF_INET6 addresses are sockaddr_in6.
                let ip = Ipv6Addr::from(unsafe {
                    (*ifa.ifa_addr.cast::<libc::sockaddr_in6>())
                        .sin6_addr
                        .s6_addr
                });
                let link_local = ip.segments()[0] & 0xffc0 == 0xfe80;
                if !link_local && entry.v6.is_none() {
                    entry.v6 = Some(ip);
                }
            }
            libc::AF_LINK => {
                // SAFETY: AF_LINK addresses are sockaddr_dl; sdl_data holds the name then the link address,
                // and the kernel allocates the whole sockaddr, so reading `sdl_alen` bytes past the name is in bounds.
                unsafe {
                    let dl = ifa.ifa_addr.cast::<libc::sockaddr_dl>();
                    if (*dl).sdl_alen == 6 {
                        let base = std::ptr::addr_of!((*dl).sdl_data)
                            .cast::<u8>()
                            .add((*dl).sdl_nlen as usize);
                        let mut mac = [0u8; 6];
                        std::ptr::copy_nonoverlapping(base, mac.as_mut_ptr(), 6);
                        entry.mac = Some(mac);
                    }
                    if !ifa.ifa_data.is_null() {
                        entry.mtu = Some((*ifa.ifa_data.cast::<libc::if_data>()).ifi_mtu);
                    }
                }
            }
            _ => {}
        }
    }
    // SAFETY: `list` came from getifaddrs and is not used afterwards.
    unsafe { libc::freeifaddrs(list) };
    entries
}

fn format_mac(mac: [u8; 6]) -> String {
    mac.iter()
        .map(|b| format!("{b:02x}"))
        .collect::<Vec<_>>()
        .join(":")
}

/// Addresses, MAC and MTU of one interface.
pub fn interface_addresses(interface: &str) -> InterfaceAddresses {
    read_ifaddrs()
        .into_iter()
        .find(|e| e.name == interface)
        .map(|e| InterfaceAddresses {
            ipv4: e.v4.map(|(ip, _)| ip.to_string()),
            netmask: e.v4.and_then(|(_, m)| m).map(|m| m.to_string()),
            ipv6: e.v6.map(|a| a.to_string()),
            mac: e.mac.map(format_mac),
            mtu: e.mtu,
        })
        .unwrap_or_default()
}

/// IPv4 networks on `en*` interfaces that are up and running, with each interface's default gateway.
/// The `primary` (default-route) interface comes first, the rest sorted by name.
pub fn attached_networks(primary: Option<&str>) -> Vec<LocalNetwork> {
    let gateways = cmd::stdout(
        "/usr/sbin/netstat",
        &["-rn", "-f", "inet"],
        Duration::from_secs(3),
    )
    .map(|t| parse_default_gateways(&t))
    .unwrap_or_default();
    let wifi_name = wifi::interface_name();
    let up = (libc::IFF_UP | libc::IFF_RUNNING) as u32;
    let mut result: Vec<LocalNetwork> = read_ifaddrs()
        .into_iter()
        .filter(|e| e.name.starts_with("en") && e.flags & up == up)
        .filter_map(|e| {
            let (ip, mask) = e.v4?;
            let ip = ip.to_string();
            (!ip.starts_with("169.254.")).then(|| LocalNetwork {
                gateway: gateways.get(&e.name).cloned(),
                is_wifi: wifi_name.as_deref() == Some(e.name.as_str()),
                interface: e.name,
                ip,
                netmask: mask.map(|m| m.to_string()).unwrap_or_default(),
            })
        })
        .collect();
    result.sort_by(|a, b| {
        ((Some(a.interface.as_str()) != primary), &a.interface)
            .cmp(&((Some(b.interface.as_str()) != primary), &b.interface))
    });
    result
}

/// Classifies the default-route interface.
pub fn connection_type(primary: Option<&str>, wifi_interface: Option<&str>) -> ConnectionType {
    match primary {
        None => ConnectionType::Disconnected,
        Some(p) if Some(p) == wifi_interface => ConnectionType::WiFi,
        Some(p) if p.starts_with("en") => ConnectionType::Wired,
        Some(_) => ConnectionType::Other,
    }
}

/// Gathers everything that is quick to read (about 100-300 ms: `route`, `netstat`, `scutil`, one
/// `ipconfig` per network, CoreWLAN). No network access; see [`fetch_public_ip`] for that.
pub fn read() -> NetworkInfo {
    let route = cmd::stdout(
        "/sbin/route",
        &["-n", "get", "default"],
        Duration::from_secs(3),
    )
    .unwrap_or_default();
    let gateway = parse_route_field(&route, "gateway");
    let primary = parse_route_field(&route, "interface");
    let addrs = primary
        .as_deref()
        .map(interface_addresses)
        .unwrap_or_default();
    let wifi_interface = wifi::interface_name();
    let local_networks = attached_networks(primary.as_deref());
    let address_configs = address::load(&local_networks);
    let mac_masked = addrs.mac.as_deref() == Some("02:00:00:00:00:00");
    NetworkInfo {
        is_connected: primary.is_some(),
        connection_type: connection_type(primary.as_deref(), wifi_interface.as_deref()),
        primary_interface: primary,
        local_ipv4: addrs.ipv4,
        netmask: addrs.netmask,
        local_ipv6: addrs.ipv6,
        gateway,
        dns_servers: dns_servers(),
        mac_address: if mac_masked { None } else { addrs.mac },
        mac_masked,
        mtu: addrs.mtu,
        local_networks,
        address_configs,
        wifi: wifi::read(),
    }
}

/// Accepts curl's output only when it is exactly an IP address.
pub fn parse_public_ip(body: &str) -> Option<String> {
    body.trim().parse::<IpAddr>().ok().map(|ip| ip.to_string())
}

fn fetch_ip(url: &str) -> Option<String> {
    let out = cmd::run(
        "/usr/bin/curl",
        &["-s", "--max-time", "5", url],
        Duration::from_secs(7),
    )
    .ok()?;
    out.success()
        .then(|| parse_public_ip(&out.stdout))
        .flatten()
}

/// Asks ipify.org (through `/usr/bin/curl`) for the public IPv4 and IPv6 address. Slow: up to ~5 s
/// (both lookups run in parallel); each is `None` on failure or when offline.
pub fn fetch_public_ip() -> PublicIp {
    let (v4, v6) = std::thread::scope(|s| {
        let a = s.spawn(|| fetch_ip("https://api.ipify.org"));
        let b = s.spawn(|| fetch_ip("https://api6.ipify.org"));
        (a.join().ok().flatten(), b.join().ok().flatten())
    });
    let v6 = v6.filter(|v| Some(v) != v4.as_ref());
    PublicIp { v4, v6 }
}

#[cfg(test)]
mod tests {
    use super::*;

    const ROUTE: &str = "   route to: default\ndestination: default\n       mask: default\n    gateway: 192.0.2.1\n  interface: en0\n      flags: <UP,GATEWAY,DONE,STATIC,PRCLONING,GLOBAL>\n recvpipe  sendpipe  ssthresh  rtt,msec    rttvar  hopcount      mtu     expire\n       0         0         0         0         0         0      1500         0 \n";

    const NETSTAT: &str = "Routing tables\n\nInternet:\nDestination        Gateway            Flags               Netif Expire\ndefault            192.0.2.1          UGScg                 en0       \ndefault            198.51.100.1       UGScIg                en1       \ndefault            link#27            UCSIg               utun4       \n100.64/10          link#27            UCS                 utun4       \n127                127.0.0.1          UCS                   lo0       \n";

    const SCUTIL: &str = "<dictionary> {\n  SearchDomains : <array> {\n    0 : example.test\n  }\n  SearchOrder : 101000\n  ServerAddresses : <array> {\n    0 : 192.0.2.1\n    1 : 2001:db8::53\n  }\n  __ORDER__ : 0\n}\n";

    #[test]
    fn parses_route_netstat_and_dns() {
        assert_eq!(
            parse_route_field(ROUTE, "gateway").as_deref(),
            Some("192.0.2.1")
        );
        assert_eq!(
            parse_route_field(ROUTE, "interface").as_deref(),
            Some("en0")
        );
        assert_eq!(parse_route_field(ROUTE, "nothing"), None);
        let gw = parse_default_gateways(NETSTAT);
        assert_eq!(gw.get("en0").map(String::as_str), Some("192.0.2.1"));
        assert_eq!(gw.get("en1").map(String::as_str), Some("198.51.100.1"));
        assert_eq!(gw.get("utun4"), None);
        assert_eq!(parse_dns_state(SCUTIL), ["192.0.2.1", "2001:db8::53"]);
        assert!(parse_dns_state("").is_empty());
    }

    #[test]
    fn network_helpers() {
        let n = LocalNetwork {
            interface: "en1".into(),
            ip: "192.0.2.38".into(),
            netmask: "255.255.255.0".into(),
            gateway: None,
            is_wifi: true,
        };
        assert_eq!(n.cidr(), "192.0.2.0/24");
        assert_eq!(n.label(), "Wi-Fi (en1)");
        assert_eq!(
            connection_type(Some("en1"), Some("en1")),
            ConnectionType::WiFi
        );
        assert_eq!(
            connection_type(Some("en0"), Some("en1")),
            ConnectionType::Wired
        );
        assert_eq!(connection_type(Some("utun3"), None), ConnectionType::Other);
        assert_eq!(connection_type(None, None), ConnectionType::Disconnected);
        assert_eq!(
            parse_public_ip(" 203.0.113.7\n").as_deref(),
            Some("203.0.113.7")
        );
        assert_eq!(parse_public_ip("<html>error</html>"), None);
    }

    #[test]
    #[ignore = "reads the live network configuration"]
    fn live_network_info() {
        let info = read();
        println!("{info:#?}");
        assert!(info.is_connected);
        assert!(info.local_ipv4.is_some());
        assert!(!info.local_networks.is_empty());
    }

    #[test]
    #[ignore = "contacts api.ipify.org"]
    fn live_public_ip() {
        let ip = fetch_public_ip();
        println!("{ip:?}");
        assert!(ip.v4.is_some());
    }
}
