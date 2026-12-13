//! Rogue DHCP servers, router advertisements from unexpected routers, and captive portals.
//!
//! * DHCP: a DISCOVER and an INFORM are broadcast on each interface (from UDP 68, which macOS
//!   lets any user bind alongside configd); every distinct server identifier that answers is
//!   listed. More than one means a second DHCP server on the network. No REQUEST is ever sent,
//!   so nothing is leased.
//! * Router advertisements: the senders macOS recorded (`ipconfig`) and routers in the NDP
//!   table, per interface, compared with the ones seen before (`ra_routers.json`).
//! * Captive portal: Apple's probe page, as macOS itself checks.

use std::collections::{BTreeSet, HashMap};
use std::net::{Ipv4Addr, UdpSocket};
use std::time::{Duration, Instant};

use net4nalyzer_common::{cmd, store};
use serde::{Deserialize, Serialize};

const MAGIC_COOKIE: [u8; 4] = [99, 130, 83, 99];

/// A DHCP message type option value.
pub const DISCOVER: u8 = 1;
pub const OFFER: u8 = 2;
pub const ACK: u8 = 5;
pub const INFORM: u8 = 8;

/// Builds a BOOTREQUEST with the broadcast flag set (so answers come back as broadcasts).
pub fn dhcp_request(kind: u8, xid: u32, mac: [u8; 6], ciaddr: Ipv4Addr) -> Vec<u8> {
    let mut m = vec![0u8; 236];
    m[0] = 1; // BOOTREQUEST
    m[1] = 1; // Ethernet
    m[2] = 6;
    m[4..8].copy_from_slice(&xid.to_be_bytes());
    m[10] = 0x80; // broadcast flag
    if kind == INFORM {
        m[12..16].copy_from_slice(&ciaddr.octets());
    }
    m[28..34].copy_from_slice(&mac);
    m.extend_from_slice(&MAGIC_COOKIE);
    m.extend_from_slice(&[53, 1, kind]);
    // Parameter request list: subnet mask, router, DNS, domain name, server identifier.
    m.extend_from_slice(&[55, 5, 1, 3, 6, 15, 54]);
    m.push(255);
    while m.len() < 300 {
        m.push(0);
    }
    m
}

/// What one DHCP server answered.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DhcpServer {
    /// Option 54, else the packet's source.
    pub server: String,
    /// Where the packet came from (a relay or the server).
    pub from: String,
    /// "OFFER" or "ACK".
    pub kind: String,
    pub offered: Option<String>,
    pub router: Option<String>,
    pub dns: Vec<String>,
}

fn ipv4s(v: &[u8]) -> Vec<String> {
    v.as_chunks::<4>()
        .0
        .iter()
        .map(|c| Ipv4Addr::from(*c).to_string())
        .collect()
}

/// Parses a BOOTREPLY for transaction `xid`.
pub fn parse_reply(m: &[u8], xid: u32, from: &str) -> Option<DhcpServer> {
    if m.len() < 240 || m[0] != 2 || m[4..8] != xid.to_be_bytes() || m[236..240] != MAGIC_COOKIE {
        return None;
    }
    let yiaddr = Ipv4Addr::new(m[16], m[17], m[18], m[19]);
    let (mut kind, mut server, mut router, mut dns) = (None, None, None, Vec::new());
    let mut i = 240;
    while i < m.len() {
        let code = m[i];
        if code == 255 {
            break;
        }
        if code == 0 {
            i += 1;
            continue;
        }
        let len = usize::from(*m.get(i + 1)?);
        let v = m.get(i + 2..i + 2 + len)?;
        match code {
            53 if len == 1 => kind = Some(v[0]),
            54 => server = ipv4s(v).into_iter().next(),
            3 => router = ipv4s(v).into_iter().next(),
            6 => dns = ipv4s(v),
            _ => {}
        }
        i += 2 + len;
    }
    let kind = match kind? {
        OFFER => "OFFER",
        ACK => "ACK",
        _ => return None,
    };
    Some(DhcpServer {
        server: server.unwrap_or_else(|| from.to_owned()),
        from: from.to_owned(),
        kind: kind.to_owned(),
        offered: (!yiaddr.is_unspecified()).then(|| yiaddr.to_string()),
        router,
        dns,
    })
}

/// The result for one interface.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DhcpProbe {
    pub interface: String,
    /// One per server identifier.
    pub servers: Vec<DhcpServer>,
    pub error: Option<String>,
}

impl DhcpProbe {
    pub fn rogue(&self) -> bool {
        self.servers.len() > 1
    }
}

fn parse_mac(mac: &str) -> Option<[u8; 6]> {
    let v: Vec<u8> = mac
        .split(':')
        .filter_map(|o| u8::from_str_radix(o, 16).ok())
        .collect();
    v.try_into().ok()
}

/// Broadcasts a DISCOVER and an INFORM on `interface` and collects the answers for ~3 s.
pub fn probe_dhcp(interface: &str, local_ip: &str, mac: &str) -> DhcpProbe {
    let fail = |e: String| DhcpProbe {
        interface: interface.to_owned(),
        servers: Vec::new(),
        error: Some(e),
    };
    let (Ok(ip), Some(mac)) = (local_ip.parse::<Ipv4Addr>(), parse_mac(mac)) else {
        return fail("アドレスがありません".into());
    };
    let socket = match bind_bootpc(interface) {
        Ok(s) => s,
        Err(e) => return fail(format!("UDP 68 を使えません ({e})")),
    };
    let xid = (store::now() * 1000.0) as u32 ^ u32::from(ip);
    for kind in [DISCOVER, INFORM] {
        let _ = socket.send_to(&dhcp_request(kind, xid, mac, ip), "255.255.255.255:67");
    }
    let mut servers: Vec<DhcpServer> = Vec::new();
    let end = Instant::now() + Duration::from_secs(3);
    let mut buf = [0u8; 1500];
    while Instant::now() < end {
        let Ok((n, from)) = socket.recv_from(&mut buf) else {
            continue;
        };
        if let Some(s) = parse_reply(&buf[..n], xid, &from.ip().to_string()) {
            match servers.iter_mut().find(|x| x.server == s.server) {
                // Prefer the OFFER (it carries the offered address).
                Some(x) if x.kind == "ACK" && s.kind == "OFFER" => *x = s,
                Some(_) => {}
                None => servers.push(s),
            }
        }
    }
    DhcpProbe {
        interface: interface.to_owned(),
        error: servers.is_empty().then(|| "応答がありません".into()),
        servers,
    }
}

fn bind_bootpc(interface: &str) -> std::io::Result<UdpSocket> {
    use std::os::fd::{AsRawFd, FromRawFd};
    // SAFETY: plain socket setup on a fresh descriptor that the UdpSocket then owns.
    unsafe {
        let fd = libc::socket(libc::AF_INET, libc::SOCK_DGRAM, 0);
        if fd < 0 {
            return Err(std::io::Error::last_os_error());
        }
        let socket = UdpSocket::from_raw_fd(fd);
        let one: libc::c_int = 1;
        for opt in [libc::SO_REUSEADDR, libc::SO_REUSEPORT, libc::SO_BROADCAST] {
            libc::setsockopt(
                fd,
                libc::SOL_SOCKET,
                opt,
                &one as *const _ as *const libc::c_void,
                std::mem::size_of::<libc::c_int>() as libc::socklen_t,
            );
        }
        let name = std::ffi::CString::new(interface).map_err(std::io::Error::other)?;
        let index = libc::if_nametoindex(name.as_ptr()) as libc::c_int;
        if index > 0 {
            libc::setsockopt(
                socket.as_raw_fd(),
                libc::IPPROTO_IP,
                libc::IP_BOUND_IF,
                &index as *const _ as *const libc::c_void,
                std::mem::size_of::<libc::c_int>() as libc::socklen_t,
            );
        }
        let addr = libc::sockaddr_in {
            sin_len: std::mem::size_of::<libc::sockaddr_in>() as u8,
            sin_family: libc::AF_INET as libc::sa_family_t,
            sin_port: 68u16.to_be(),
            sin_addr: libc::in_addr { s_addr: 0 },
            sin_zero: [0; 8],
        };
        if libc::bind(
            fd,
            &addr as *const _ as *const libc::sockaddr,
            std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t,
        ) != 0
        {
            return Err(std::io::Error::last_os_error());
        }
        socket.set_read_timeout(Some(Duration::from_millis(200)))?;
        Ok(socket)
    }
}

/// A router seen advertising on an interface.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct RaRouter {
    pub interface: String,
    /// Link-local address.
    pub address: String,
    pub mac: Option<String>,
}

/// A router not seen before on its interface.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NewRouter {
    pub router: RaRouter,
    /// The MAC a known router at the same address had: set, it's a likely spoof.
    pub previous_mac: Option<String>,
}

/// Captive portal state.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum Captive {
    /// Apple's page came back as expected.
    Open,
    /// Something else answered: a login page sits in the way.
    Portal { redirect: Option<String> },
    /// The probe failed (offline, DNS blocked…).
    Unknown(String),
}

/// Reads the curl result for the probe page: body and `-w "%{http_code} %{redirect_url}"`.
pub fn classify_captive(body: &str, code: u16, redirect: Option<&str>) -> Captive {
    if code == 200 && body.contains("<TITLE>Success</TITLE>") {
        Captive::Open
    } else {
        Captive::Portal {
            redirect: redirect.filter(|r| !r.is_empty()).map(str::to_owned),
        }
    }
}

pub fn captive_portal() -> Captive {
    const MARK: &str = "\n@@N4@@";
    let format = format!("{MARK}%{{http_code}} %{{redirect_url}}");
    let out = cmd::run(
        "/usr/bin/curl",
        &[
            "-s",
            "--max-time",
            "6",
            "-A",
            "CaptiveNetworkSupport/1.0 wispr",
            "-w",
            &format,
            "http://captive.apple.com/hotspot-detect.html",
        ],
        Duration::from_secs(8),
    );
    match out {
        Ok(o) if o.success() => {
            let (body, tail) = o.stdout.rsplit_once(MARK).unwrap_or((&o.stdout, "0"));
            let (code, redirect) = tail.trim().split_once(' ').unwrap_or((tail.trim(), ""));
            classify_captive(body, code.parse().unwrap_or(0), Some(redirect))
        }
        Ok(o) => Captive::Unknown(format!("確認できません (curl {})", o.status.unwrap_or(-1))),
        Err(_) => Captive::Unknown("確認できません".into()),
    }
}

/// One full check.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RogueReport {
    pub dhcp: Vec<DhcpProbe>,
    pub routers: Vec<RaRouter>,
    pub captive: Captive,
    /// Routers that were not in the remembered set (empty on the first check of an interface).
    pub new_routers: Vec<NewRouter>,
    pub at: f64,
}

impl RogueReport {
    /// Interfaces where more than one router advertises.
    pub fn multiple_routers(&self) -> Vec<(&str, Vec<&RaRouter>)> {
        let mut by: HashMap<&str, Vec<&RaRouter>> = HashMap::new();
        for r in &self.routers {
            by.entry(r.interface.as_str()).or_default().push(r);
        }
        let mut v: Vec<_> = by.into_iter().filter(|(_, r)| r.len() > 1).collect();
        v.sort_by_key(|(i, _)| *i);
        v
    }
}

/// The routers seen per interface (`ra_routers.json`).
#[derive(Debug, Default, Serialize, Deserialize)]
pub struct RouterMemory {
    known: HashMap<String, BTreeSet<RaRouter>>,
    #[serde(skip)]
    persist: bool,
}

impl RouterMemory {
    const FILE: &'static str = "ra_routers.json";

    pub fn load() -> RouterMemory {
        let mut m: RouterMemory = store::load(Self::FILE).unwrap_or_default();
        m.persist = true;
        m
    }

    pub fn in_memory() -> RouterMemory {
        RouterMemory::default()
    }

    /// Remembers `routers`; returns those new on an interface that already had known ones.
    pub fn update(&mut self, routers: &[RaRouter]) -> Vec<NewRouter> {
        let mut fresh = Vec::new();
        let mut changed = false;
        for r in routers {
            let set = self.known.entry(r.interface.clone()).or_default();
            let first = set.is_empty();
            // The same router reported without a MAC (from the NDP table) is not new.
            let known = set.iter().any(|k| {
                k.address == r.address && (k.mac == r.mac || r.mac.is_none() || k.mac.is_none())
            });
            if !known {
                if !first {
                    let previous_mac = set
                        .iter()
                        .find(|k| k.address == r.address && k.mac.is_some())
                        .and_then(|k| k.mac.clone());
                    fresh.push(NewRouter {
                        router: r.clone(),
                        previous_mac,
                    });
                }
                set.insert(r.clone());
                changed = true;
            }
        }
        if changed && self.persist {
            let _ = store::save(Self::FILE, self);
        }
        fresh
    }
}

/// Runs every check (about 3–6 s): DHCP on each interface with an IPv4 address, the routers
/// advertising on them, and the captive portal probe. `memory` learns the routers.
pub fn check(memory: &mut RouterMemory) -> RogueReport {
    let info = crate::info::read();
    let snapshot = crate::routes::read();
    let interfaces: Vec<String> = info
        .local_networks
        .iter()
        .map(|n| n.interface.clone())
        .collect();
    let captive = std::thread::spawn(captive_portal);
    let probes: Vec<_> = info
        .address_configs
        .iter()
        .filter_map(|c| {
            let net = info
                .local_networks
                .iter()
                .find(|n| n.interface == c.interface)?;
            let mac = c.client_mac.clone()?;
            let (iface, ip) = (c.interface.clone(), net.ip.clone());
            Some(std::thread::spawn(move || probe_dhcp(&iface, &ip, &mac)))
        })
        .collect();
    let from_ra = info
        .address_configs
        .iter()
        .filter_map(|c| {
            Some(RaRouter {
                interface: c.interface.clone(),
                address: c.ra_router.clone()?,
                mac: c.ra_router_mac.clone(),
            })
        })
        .collect();
    let from_ndp = snapshot
        .neighbors
        .iter()
        .filter(|n| n.v6 && n.router && interfaces.contains(&n.interface))
        .map(|n| RaRouter {
            interface: n.interface.clone(),
            address: n.ip.clone(),
            mac: n.mac.clone(),
        })
        .collect();
    let routers = merge_routers(from_ra, from_ndp);
    let new_routers = memory.update(&routers);
    RogueReport {
        dhcp: probes.into_iter().filter_map(|h| h.join().ok()).collect(),
        routers,
        captive: captive
            .join()
            .unwrap_or(Captive::Unknown("確認できません".into())),
        new_routers,
        at: store::now(),
    }
}

/// Merges the routers from `ipconfig` (address + MAC) with NDP-table routers (address only).
pub fn merge_routers(from_ra: Vec<RaRouter>, from_ndp: Vec<RaRouter>) -> Vec<RaRouter> {
    let mut out = from_ra;
    for r in from_ndp {
        if !out.iter().any(|x| {
            x.interface == r.interface && x.address.split('%').next() == r.address.split('%').next()
        }) {
            out.push(r);
        }
    }
    for r in &mut out {
        if let Some((a, _)) = r.address.split_once('%') {
            r.address = a.to_owned();
        }
    }
    out.sort();
    out.dedup();
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn reply(xid: u32, kind: u8, server: [u8; 4], yiaddr: [u8; 4]) -> Vec<u8> {
        let mut m = vec![0u8; 236];
        m[0] = 2;
        m[4..8].copy_from_slice(&xid.to_be_bytes());
        m[16..20].copy_from_slice(&yiaddr);
        m.extend_from_slice(&MAGIC_COOKIE);
        m.extend_from_slice(&[53, 1, kind, 54, 4]);
        m.extend_from_slice(&server);
        m.extend_from_slice(&[3, 4, 192, 0, 2, 1, 6, 8, 192, 0, 2, 1, 8, 8, 8, 8, 0, 255]);
        m
    }

    #[test]
    fn builds_requests() {
        let mac = [0x02, 1, 2, 3, 4, 5];
        let d = dhcp_request(DISCOVER, 7, mac, Ipv4Addr::new(192, 0, 2, 9));
        assert_eq!(d.len(), 300);
        assert_eq!((d[0], d[10]), (1, 0x80));
        assert_eq!(&d[12..16], &[0, 0, 0, 0]);
        assert_eq!(&d[28..34], &mac);
        assert_eq!(&d[236..243], &[99, 130, 83, 99, 53, 1, DISCOVER]);
        let i = dhcp_request(INFORM, 7, mac, Ipv4Addr::new(192, 0, 2, 9));
        assert_eq!(&i[12..16], &[192, 0, 2, 9]);
        assert_eq!(
            parse_mac("54:ce:82:4:cf:b0"),
            Some([0x54, 0xce, 0x82, 4, 0xcf, 0xb0])
        );
        assert_eq!(parse_mac("nope"), None);
    }

    #[test]
    fn parses_replies() {
        let r = parse_reply(
            &reply(7, OFFER, [192, 0, 2, 1], [192, 0, 2, 50]),
            7,
            "192.0.2.1",
        )
        .unwrap();
        assert_eq!(r.server, "192.0.2.1");
        assert_eq!(r.kind, "OFFER");
        assert_eq!(r.offered.as_deref(), Some("192.0.2.50"));
        assert_eq!(r.router.as_deref(), Some("192.0.2.1"));
        assert_eq!(r.dns, ["192.0.2.1", "8.8.8.8"]);
        let a = parse_reply(&reply(7, ACK, [198, 51, 100, 7], [0; 4]), 7, "198.51.100.7").unwrap();
        assert_eq!((a.kind.as_str(), a.offered.clone()), ("ACK", None));
        assert!(parse_reply(&reply(8, OFFER, [192, 0, 2, 1], [0; 4]), 7, "x").is_none());
        assert!(parse_reply(&reply(7, 6, [192, 0, 2, 1], [0; 4]), 7, "x").is_none());
        let probe = DhcpProbe {
            interface: "en0".into(),
            servers: vec![r, a],
            error: None,
        };
        assert!(probe.rogue());
    }

    #[test]
    fn captive_and_routers() {
        let ok = "<HTML><HEAD><TITLE>Success</TITLE></HEAD><BODY>Success</BODY></HTML>";
        assert_eq!(classify_captive(ok, 200, Some("")), Captive::Open);
        assert_eq!(
            classify_captive(
                "<html>login</html>",
                302,
                Some("http://portal.example/login")
            ),
            Captive::Portal {
                redirect: Some("http://portal.example/login".into())
            }
        );
        let r = |i: &str, a: &str, m: Option<&str>| RaRouter {
            interface: i.into(),
            address: a.into(),
            mac: m.map(str::to_owned),
        };
        let merged = merge_routers(
            vec![r("en0", "fe80::1", Some("54:ce:82:04:cf:b0"))],
            vec![
                r("en0", "fe80::1%en0", None),
                r("en0", "fe80::bad%en0", None),
            ],
        );
        assert_eq!(merged.len(), 2);
        let mut mem = RouterMemory::in_memory();
        assert!(mem.update(&merged[..1]).is_empty());
        assert!(mem.update(&[r("en0", "fe80::1", None)]).is_empty());
        let fresh = mem.update(&merged);
        assert_eq!(fresh.len(), 1);
        assert_eq!(fresh[0].router.address, "fe80::bad");
        assert_eq!(fresh[0].previous_mac, None);
        // Same address, different MAC: a spoof of the known router.
        let spoof = mem.update(&[r("en0", "fe80::1", Some("02:00:00:00:00:66"))]);
        assert_eq!(spoof[0].previous_mac.as_deref(), Some("54:ce:82:04:cf:b0"));
        // A first router on a new interface is not news.
        assert!(
            mem.update(&[r("en1", "fe80::1", Some("aa:bb:cc:dd:ee:ff"))])
                .is_empty()
        );
        let report = RogueReport {
            dhcp: vec![],
            routers: merged,
            captive: Captive::Open,
            new_routers: vec![],
            at: 0.0,
        };
        assert_eq!(report.multiple_routers().len(), 1);
    }

    #[test]
    #[ignore = "broadcasts DHCP on the LAN"]
    fn live_probe() {
        let info = crate::info::read();
        for c in &info.address_configs {
            let net = info
                .local_networks
                .iter()
                .find(|n| n.interface == c.interface);
            if let (Some(n), Some(mac)) = (net, &c.client_mac) {
                println!("{:#?}", probe_dhcp(&c.interface, &n.ip, mac));
            }
        }
        println!("{:?}", captive_portal());
    }
}
