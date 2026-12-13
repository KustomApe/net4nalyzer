//! The routing tables (IPv4 / IPv6), the neighbour tables (ARP / NDP), VPN services and tunnel
//! interfaces, and which destinations go through a tunnel.

use std::time::Duration;

use net4nalyzer_common::{cmd, store};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Route {
    pub v6: bool,
    /// "default", "192.168.1", "100.64/10", "fe80::%en0/64"…
    pub destination: String,
    pub gateway: String,
    pub flags: String,
    pub interface: String,
    pub expire: Option<String>,
}

impl Route {
    pub fn is_default(&self) -> bool {
        self.destination == "default"
    }

    /// `I` flag: bound to its interface (a secondary default, not the one in use).
    pub fn is_scoped(&self) -> bool {
        self.flags.contains('I')
    }

    /// What the flags mean, in words.
    pub fn flag_words(&self) -> String {
        let mut w = Vec::new();
        for c in self.flags.chars() {
            w.push(match c {
                'U' => "有効",
                'G' => "ゲートウェイ経由",
                'H' => "ホスト宛",
                'S' => "静的",
                'D' => "リダイレクトで追加",
                'M' => "リダイレクトで変更",
                'R' => "到達不能",
                'B' => "破棄",
                'I' => "インターフェース固定",
                'W' => "クローン",
                'L' => "リンク層",
                'c' | 'C' => "クローン元",
                'g' => "代替ゲートウェイ",
                _ => continue,
            });
        }
        w.dedup();
        w.join("・")
    }
}

/// Parses `netstat -rn -f inet` / `-f inet6`.
pub fn parse_netstat(text: &str, v6: bool) -> Vec<Route> {
    let mut out = Vec::new();
    let mut in_table = false;
    for line in text.lines() {
        if line.starts_with("Destination") {
            in_table = true;
            continue;
        }
        if !in_table || line.trim().is_empty() {
            continue;
        }
        if line.starts_with("Internet") {
            in_table = false;
            continue;
        }
        let f: Vec<&str> = line.split_whitespace().collect();
        if f.len() < 4 {
            continue;
        }
        out.push(Route {
            v6,
            destination: f[0].to_owned(),
            gateway: f[1].to_owned(),
            flags: f[2].to_owned(),
            interface: f[3].to_owned(),
            expire: f.get(4).map(|s| (*s).to_owned()).filter(|s| s != "!"),
        });
    }
    out
}

/// One entry of the ARP or NDP table.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Neighbor {
    pub v6: bool,
    pub ip: String,
    /// `None` while unresolved.
    pub mac: Option<String>,
    pub interface: String,
    pub permanent: bool,
    /// NDP state letter (R reachable, S stale, D delay…), when given.
    pub state: Option<String>,
    pub router: bool,
}

/// Parses `arp -an`: "? (192.168.1.1) at 54:ce:82:4:cf:b0 on en0 ifscope [ethernet]".
pub fn parse_arp(text: &str) -> Vec<Neighbor> {
    text.lines()
        .filter_map(|l| {
            let ip = l.split_once('(')?.1.split_once(')')?.0.to_owned();
            let mac = l.split_once(" at ")?.1.split_whitespace().next()?;
            let interface = l
                .split_once(" on ")?
                .1
                .split_whitespace()
                .next()?
                .to_owned();
            Some(Neighbor {
                v6: false,
                ip,
                mac: (mac != "(incomplete)").then(|| crate::routes::pad_mac(mac)),
                interface,
                permanent: l.contains("permanent"),
                state: None,
                router: false,
            })
        })
        .collect()
}

/// "4:cf:b0" style octets padded to two digits.
pub fn pad_mac(mac: &str) -> String {
    mac.split(':')
        .map(|o| format!("{o:0>2}"))
        .collect::<Vec<_>>()
        .join(":")
}

/// Parses `ndp -an`.
pub fn parse_ndp(text: &str) -> Vec<Neighbor> {
    text.lines()
        .skip_while(|l| !l.starts_with("Neighbor"))
        .skip(1)
        .filter_map(|l| {
            let f: Vec<&str> = l.split_whitespace().collect();
            if f.len() < 4 {
                return None;
            }
            let mac = f[1];
            Some(Neighbor {
                v6: true,
                ip: f[0].to_owned(),
                mac: (mac != "(incomplete)").then(|| pad_mac(mac)),
                interface: f[2].to_owned(),
                permanent: f[3] == "permanent",
                state: f.get(4).map(|s| (*s).to_owned()),
                router: f.get(5).is_some_and(|s| s.contains('R')),
            })
        })
        .collect()
}

/// A VPN configured in System Settings.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct VpnService {
    pub name: String,
    /// e.g. "IPSec", "io.tailscale.ipn.macsys".
    pub kind: String,
    /// "Connected", "Disconnected", "Connecting"…
    pub status: String,
}

impl VpnService {
    pub fn connected(&self) -> bool {
        self.status == "Connected"
    }
}

/// Parses `scutil --nc list`.
pub fn parse_nc_list(text: &str) -> Vec<VpnService> {
    text.lines()
        .filter_map(|l| {
            let status = l.split_once('(')?.1.split_once(')')?.0.to_owned();
            let name = l.split('"').nth(1)?.to_owned();
            let kind = l
                .rsplit_once('[')
                .map(|(_, k)| {
                    k.trim_end_matches(']')
                        .trim_start_matches("VPN:")
                        .to_owned()
                })
                .unwrap_or_default();
            Some(VpnService { name, kind, status })
        })
        .collect()
}

/// A tunnel interface (utun, ipsec, ppp, gif, stf).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Tunnel {
    pub name: String,
    pub up: bool,
    pub mtu: Option<u32>,
    /// Addresses other than link-local.
    pub addresses: Vec<String>,
}

impl Tunnel {
    /// macOS keeps several utun interfaces for its own services (iCloud Private Relay, Back to
    /// My Mac…) that have only link-local addresses; one with a real address carries a VPN.
    pub fn carries_traffic(&self) -> bool {
        self.up && !self.addresses.is_empty()
    }
}

pub fn is_tunnel(name: &str) -> bool {
    ["utun", "ipsec", "ppp", "gif", "stf", "tun", "tap", "wg"]
        .iter()
        .any(|p| name.starts_with(p) && name[p.len()..].chars().all(|c| c.is_ascii_digit()))
}

/// Parses `ifconfig` output, keeping tunnel interfaces.
pub fn parse_ifconfig_tunnels(text: &str) -> Vec<Tunnel> {
    let mut out: Vec<Tunnel> = Vec::new();
    let mut current: Option<Tunnel> = None;
    for line in text.lines() {
        if !line.starts_with(['\t', ' ']) {
            if let Some(t) = current.take() {
                out.push(t);
            }
            let Some((name, rest)) = line.split_once(": flags=") else {
                continue;
            };
            if !is_tunnel(name) {
                continue;
            }
            current = Some(Tunnel {
                name: name.to_owned(),
                up: rest.contains("<UP") || rest.contains(",UP"),
                mtu: rest
                    .split_once(" mtu ")
                    .and_then(|(_, m)| m.trim().parse().ok()),
                addresses: Vec::new(),
            });
        } else if let Some(t) = current.as_mut() {
            let f: Vec<&str> = line.split_whitespace().collect();
            if f.len() >= 2 && (f[0] == "inet" || f[0] == "inet6") && !f[1].starts_with("fe80") {
                t.addresses.push(f[1].to_owned());
            }
        }
    }
    out.extend(current);
    out
}

/// The default route in use for one family.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DefaultRoute {
    pub gateway: String,
    pub interface: String,
}

/// Everything on the screen, read in one go.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct RoutingSnapshot {
    pub routes: Vec<Route>,
    pub neighbors: Vec<Neighbor>,
    pub vpns: Vec<VpnService>,
    pub tunnels: Vec<Tunnel>,
    /// Unix seconds.
    pub at: f64,
}

impl RoutingSnapshot {
    /// The default route macOS uses: the first unscoped one (netstat lists it first).
    pub fn default_route(&self, v6: bool) -> Option<DefaultRoute> {
        self.routes
            .iter()
            .filter(|r| r.v6 == v6 && r.is_default())
            .find(|r| !r.is_scoped())
            .map(|r| DefaultRoute {
                gateway: r.gateway.clone(),
                interface: r.interface.clone(),
            })
    }

    /// Routes through a tunnel interface (other than host routes to the tunnel's own address).
    pub fn tunnel_routes(&self, tunnel: &str) -> Vec<&Route> {
        self.routes
            .iter()
            .filter(|r| {
                r.interface == tunnel && !(r.flags.contains('H') && r.destination == r.gateway)
            })
            .filter(|r| !is_link_or_multicast(&r.destination))
            .collect()
    }

    /// Whether all IPv4 traffic goes through `tunnel` (its default route is the one in use).
    pub fn full_tunnel(&self, tunnel: &str) -> bool {
        self.default_route(false)
            .is_some_and(|d| d.interface == tunnel)
            || self
                .default_route(true)
                .is_some_and(|d| d.interface == tunnel)
    }
}

/// Link-local, multicast and broadcast destinations, which every interface has.
pub fn is_link_or_multicast(dest: &str) -> bool {
    dest.starts_with("fe80")
        || dest.starts_with("ff0")
        || dest.starts_with("224.0.0")
        || dest.starts_with("255.255.255.255")
        || dest.starts_with("169.254")
}

/// Reads the tables (about 100 ms; several small commands).
pub fn read() -> RoutingSnapshot {
    let t = Duration::from_secs(5);
    let run = |p: &str, a: &[&str]| cmd::stdout(p, a, t).unwrap_or_default();
    let mut routes = parse_netstat(&run("/usr/sbin/netstat", &["-rn", "-f", "inet"]), false);
    routes.extend(parse_netstat(
        &run("/usr/sbin/netstat", &["-rn", "-f", "inet6"]),
        true,
    ));
    let mut neighbors = parse_arp(&run("/usr/sbin/arp", &["-an"]));
    neighbors.extend(parse_ndp(&run("/usr/sbin/ndp", &["-an"])));
    RoutingSnapshot {
        routes,
        neighbors,
        vpns: parse_nc_list(&run("/usr/sbin/scutil", &["--nc", "list"])),
        tunnels: parse_ifconfig_tunnels(&run("/sbin/ifconfig", &[])),
        at: store::now(),
    }
}

/// A change of the default route.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RouteChange {
    pub at: f64,
    pub v6: bool,
    pub from: Option<DefaultRoute>,
    pub to: Option<DefaultRoute>,
    /// The gateway changed while the interface stayed the same: what a rogue router or a
    /// spoofed DHCP / RA would cause, rather than switching networks.
    pub suspicious: bool,
}

impl RouteChange {
    pub fn describe(&self) -> String {
        let fam = if self.v6 { "IPv6" } else { "IPv4" };
        let f = |d: &Option<DefaultRoute>| {
            d.as_ref().map_or("なし".to_owned(), |d| {
                format!("{} ({})", d.gateway, d.interface)
            })
        };
        format!(
            "{fam} のデフォルトルート: {} → {}",
            f(&self.from),
            f(&self.to)
        )
    }
}

/// Compares the defaults of two snapshots.
pub fn default_changes(before: &RoutingSnapshot, after: &RoutingSnapshot) -> Vec<RouteChange> {
    [false, true]
        .into_iter()
        .filter_map(|v6| {
            let (from, to) = (before.default_route(v6), after.default_route(v6));
            (from != to).then(|| RouteChange {
                at: after.at,
                v6,
                suspicious: matches!((&from, &to), (Some(a), Some(b)) if a.interface == b.interface),
                from,
                to,
            })
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    const NETSTAT4: &str = "Routing tables\n\nInternet:\nDestination        Gateway            Flags               Netif Expire\ndefault            192.0.2.1          UGScg                 en0       \ndefault            198.51.100.1       UGScIg                en1       \ndefault            link#27            UCSIg               utun4       \n100.64/10          link#27            UCS                 utun4       \n100.76.1.2         100.76.1.2         UH                  utun4       \n127                127.0.0.1          UCS                   lo0       \n169.254            link#20            UCS                   en0      !\n";
    const NETSTAT6: &str = "Routing tables\n\nInternet6:\nDestination                             Gateway                                 Flags               Netif Expire\ndefault                                 fe80::1%en0                             UGcg                  en0       \ndefault                                 fe80::%utun0                            UGcIg               utun0       \nfd7a:115c:a1e0::/48                     fe80::%utun4                            Uc                  utun4       \n";
    const ARP: &str = "? (192.0.2.1) at 54:ce:82:4:cf:b0 on en0 ifscope [ethernet]\n? (192.0.2.77) at (incomplete) on en0 ifscope [ethernet]\n? (224.0.0.251) at 1:0:5e:0:0:fb on en0 ifscope permanent [ethernet]\n";
    const NDP: &str = "Neighbor                                Linklayer Address  Netif Expire    St Flgs Prbs\nfe80::1%en0                             54:ce:82:4:cf:b0     en0 23h59m58s S  R\n2001:db8::5                             2:0:0:0:0:0          en0 permanent R      \n";
    const NC: &str = "Available network connection services in the current set (*=enabled):\n* (Connected)      BDCD0EB3-4839 VPN (io.tailscale.ipn.macsys) \"Tailscale\"                      [VPN:io.tailscale.ipn.macsys]\n  (Disconnected)   1234 PPP --> L2TP \"Office VPN\"   [PPP:L2TP]\n";
    const IFCONFIG: &str = "en0: flags=8863<UP,BROADCAST> mtu 1500\n\tinet 192.0.2.2 netmask 0xffffff00\nutun0: flags=8051<UP,POINTOPOINT,RUNNING,MULTICAST> mtu 1380\n\tinet6 fe80::1%utun0 prefixlen 64 scopeid 0x16\nutun4: flags=8051<UP,POINTOPOINT,RUNNING,MULTICAST> mtu 1280\n\tinet6 fe80::2%utun4 prefixlen 64\n\tinet 100.76.1.2 --> 100.76.1.2 netmask 0xffffffff\n\tinet6 fd7a:115c::1 prefixlen 48\n";

    fn snap() -> RoutingSnapshot {
        let mut routes = parse_netstat(NETSTAT4, false);
        routes.extend(parse_netstat(NETSTAT6, true));
        RoutingSnapshot {
            routes,
            neighbors: Vec::new(),
            vpns: parse_nc_list(NC),
            tunnels: parse_ifconfig_tunnels(IFCONFIG),
            at: 1.0,
        }
    }

    #[test]
    fn parses_routes_and_defaults() {
        let s = snap();
        assert_eq!(s.routes.len(), 10);
        assert_eq!(s.routes[6].expire, None);
        let d = s.default_route(false).unwrap();
        assert_eq!(
            (d.gateway.as_str(), d.interface.as_str()),
            ("192.0.2.1", "en0")
        );
        assert_eq!(s.default_route(true).unwrap().interface, "en0");
        assert!(s.routes[1].is_scoped());
        assert!(s.routes[0].flag_words().contains("ゲートウェイ経由"));
    }

    #[test]
    fn finds_vpns_and_split_tunnels() {
        let s = snap();
        assert_eq!(s.vpns.len(), 2);
        assert!(s.vpns[0].connected());
        assert_eq!(s.vpns[0].name, "Tailscale");
        assert_eq!(s.vpns[1].kind, "PPP:L2TP");
        assert_eq!(s.tunnels.len(), 2);
        assert!(!s.tunnels[0].carries_traffic());
        assert!(s.tunnels[1].carries_traffic());
        assert_eq!(s.tunnels[1].mtu, Some(1280));
        let via: Vec<&str> = s
            .tunnel_routes("utun4")
            .iter()
            .map(|r| r.destination.as_str())
            .collect();
        assert_eq!(via, ["default", "100.64/10", "fd7a:115c:a1e0::/48"]);
        assert!(!s.full_tunnel("utun4"));
        assert!(
            is_tunnel("ipsec0") && is_tunnel("ppp1") && !is_tunnel("en0") && !is_tunnel("utunx")
        );
    }

    #[test]
    fn parses_neighbours() {
        let a = parse_arp(ARP);
        assert_eq!(a.len(), 3);
        assert_eq!(a[0].mac.as_deref(), Some("54:ce:82:04:cf:b0"));
        assert_eq!(a[1].mac, None);
        assert!(a[2].permanent);
        let n = parse_ndp(NDP);
        assert_eq!(n.len(), 2);
        assert!(n[0].router);
        assert_eq!(n[0].state.as_deref(), Some("S"));
        assert!(n[1].permanent);
    }

    #[test]
    fn notices_default_route_changes() {
        let a = snap();
        let mut b = snap();
        b.at = 2.0;
        assert!(default_changes(&a, &b).is_empty());
        b.routes[0].gateway = "192.0.2.254".into();
        let c = default_changes(&a, &b);
        assert_eq!(c.len(), 1);
        assert!(c[0].suspicious);
        assert!(
            c[0].describe()
                .contains("192.0.2.1 (en0) → 192.0.2.254 (en0)")
        );
        // Switching to the VPN's default is a change of interface, not suspicious.
        let mut v = snap();
        v.routes.remove(0);
        v.routes[0].flags = "UGScg".into();
        let c = default_changes(&a, &v);
        assert!(!c[0].suspicious);
    }
}
