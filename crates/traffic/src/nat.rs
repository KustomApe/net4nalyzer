//! NAT behaviour from STUN (RFC 5389 / 5780), carrier-grade NAT, and an IPv6 connectivity test
//! (reachability and connect time against IPv4, address preference, path MTU).

use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpStream, ToSocketAddrs, UdpSocket};
use std::time::{Duration, Instant};

use net4nalyzer_common::cmd;
use serde::{Deserialize, Serialize};

const MAGIC: u32 = 0x2112_A442;

/// Public STUN servers. Those that answer with OTHER-ADDRESS also let us test filtering.
pub const SERVERS: [&str; 4] = [
    "stun.l.google.com:19302",
    "stun.cloudflare.com:3478",
    "stun1.l.google.com:19302",
    "stun.stunprotocol.org:3478",
];

/// A Binding Request, optionally asking the server to answer from another IP and/or port.
pub fn binding_request(txid: [u8; 12], change_ip: bool, change_port: bool) -> Vec<u8> {
    let mut m = Vec::with_capacity(28);
    m.extend_from_slice(&1u16.to_be_bytes());
    let len: u16 = if change_ip || change_port { 8 } else { 0 };
    m.extend_from_slice(&len.to_be_bytes());
    m.extend_from_slice(&MAGIC.to_be_bytes());
    m.extend_from_slice(&txid);
    if len > 0 {
        m.extend_from_slice(&3u16.to_be_bytes());
        m.extend_from_slice(&4u16.to_be_bytes());
        let flags = (u32::from(change_ip) << 2) | (u32::from(change_port) << 1);
        m.extend_from_slice(&flags.to_be_bytes());
    }
    m
}

/// What a Binding Response says.
#[derive(Debug, Clone, PartialEq)]
pub struct Binding {
    /// Our address as the server saw it.
    pub mapped: SocketAddr,
    /// The server's alternate address (RFC 5780 OTHER-ADDRESS / RFC 3489 CHANGED-ADDRESS).
    pub other: Option<SocketAddr>,
}

fn read_addr(v: &[u8], xor: bool, txid: &[u8; 12]) -> Option<SocketAddr> {
    if v.len() < 8 {
        return None;
    }
    let mut port = u16::from_be_bytes([v[2], v[3]]);
    if xor {
        port ^= (MAGIC >> 16) as u16;
    }
    match v[1] {
        1 => {
            let mut a = [v[4], v[5], v[6], v[7]];
            if xor {
                for (b, m) in a.iter_mut().zip(MAGIC.to_be_bytes()) {
                    *b ^= m;
                }
            }
            Some(SocketAddr::new(IpAddr::from(a), port))
        }
        2 if v.len() >= 20 => {
            let mut a = [0u8; 16];
            a.copy_from_slice(&v[4..20]);
            if xor {
                let mut key = MAGIC.to_be_bytes().to_vec();
                key.extend_from_slice(txid);
                for (b, k) in a.iter_mut().zip(key) {
                    *b ^= k;
                }
            }
            Some(SocketAddr::new(IpAddr::from(a), port))
        }
        _ => None,
    }
}

/// Parses a Binding Success Response for `txid`.
pub fn parse_response(m: &[u8], txid: &[u8; 12]) -> Option<Binding> {
    if m.len() < 20 || u16::from_be_bytes([m[0], m[1]]) != 0x0101 || &m[8..20] != txid {
        return None;
    }
    let len = usize::from(u16::from_be_bytes([m[2], m[3]]));
    let body = m.get(20..20 + len)?;
    let (mut xor_mapped, mut mapped, mut other) = (None, None, None);
    let mut i = 0;
    while i + 4 <= body.len() {
        let t = u16::from_be_bytes([body[i], body[i + 1]]);
        let l = usize::from(u16::from_be_bytes([body[i + 2], body[i + 3]]));
        let Some(v) = body.get(i + 4..i + 4 + l) else {
            break;
        };
        match t {
            0x0020 => xor_mapped = read_addr(v, true, txid),
            0x0001 => mapped = read_addr(v, false, txid),
            0x802c | 0x0005 => other = other.or(read_addr(v, false, txid)),
            _ => {}
        }
        i += 4 + l.div_ceil(4) * 4;
    }
    Some(Binding {
        mapped: xor_mapped.or(mapped)?,
        other,
    })
}

fn txid() -> [u8; 12] {
    let n = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0)
        ^ (u128::from(std::process::id()) << 64);
    let mut t = [0u8; 12];
    t.copy_from_slice(&n.to_le_bytes()[..12]);
    t
}

/// Sends a Binding Request from `socket` to `to` and waits for the answer (3 tries, ~1.4 s max).
pub fn bind(
    socket: &UdpSocket,
    to: SocketAddr,
    change_ip: bool,
    change_port: bool,
) -> Option<Binding> {
    let id = txid();
    let req = binding_request(id, change_ip, change_port);
    let mut buf = [0u8; 1500];
    for wait in [200u64, 400, 800] {
        socket.send_to(&req, to).ok()?;
        let end = Instant::now() + Duration::from_millis(wait);
        while Instant::now() < end {
            let _ = socket.set_read_timeout(Some(
                end.saturating_duration_since(Instant::now())
                    .max(Duration::from_millis(1)),
            ));
            match socket.recv_from(&mut buf) {
                Ok((n, _)) => {
                    if let Some(b) = parse_response(&buf[..n], &id) {
                        return Some(b);
                    }
                }
                Err(_) => break,
            }
        }
    }
    None
}

/// The NAT classes of RFC 3489, as people still name them.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum NatType {
    /// No NAT: the address the server sees is our own.
    Open,
    FullCone,
    Restricted,
    PortRestricted,
    /// A cone NAT (same mapping for every destination) whose filtering couldn't be tested.
    Cone,
    Symmetric,
    /// No STUN server answered: UDP is blocked or offline.
    Blocked,
}

impl NatType {
    pub fn label(self) -> &'static str {
        match self {
            NatType::Open => "NAT なし (グローバル IP)",
            NatType::FullCone => "フルコーン NAT",
            NatType::Restricted => "制限コーン NAT",
            NatType::PortRestricted => "ポート制限コーン NAT",
            NatType::Cone => "コーン型 NAT",
            NatType::Symmetric => "対称型 NAT",
            NatType::Blocked => "UDP 不通",
        }
    }

    /// What it means for calls, games and P2P.
    pub fn advice(self) -> &'static str {
        match self {
            NatType::Open | NatType::FullCone => {
                "外部から直接届きやすく、ビデオ通話・ゲーム・P2P は問題なくつながります。"
            }
            NatType::Restricted | NatType::PortRestricted | NatType::Cone => {
                "一般的な家庭用ルーターの動作です。ほとんどのビデオ通話・ゲームは直接つながります (相手も対称型だと中継になることがあります)。"
            }
            NatType::Symmetric => {
                "宛先ごとに外部ポートが変わるため、P2P の直接接続ができず中継サーバー経由になりやすい状態です。ゲームの「NAT タイプ: 厳しい」や通話の遅延の原因になります。"
            }
            NatType::Blocked => {
                "STUN サーバーに UDP で届きません。ファイアウォールが UDP を止めている可能性があります。"
            }
        }
    }
}

/// The STUN results.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct NatReport {
    pub nat_type: NatType,
    pub local: Option<SocketAddr>,
    /// (server, the address it saw).
    pub mapped: Vec<(String, SocketAddr)>,
    /// Whether filtering was tested (a server with OTHER-ADDRESS answered).
    pub filtering_tested: bool,
}

impl NatReport {
    pub fn public_ip(&self) -> Option<IpAddr> {
        self.mapped.first().map(|m| m.1.ip())
    }
}

/// Classifies from the observations: our local address, the mapped addresses seen by different
/// servers, and (when tested) which changed-address answers came back.
pub fn classify(
    local: Option<SocketAddr>,
    mapped: &[SocketAddr],
    filtering: Option<(bool, bool)>,
) -> NatType {
    let Some(first) = mapped.first() else {
        return NatType::Blocked;
    };
    if local.is_some_and(|l| l.ip() == first.ip()) {
        return NatType::Open;
    }
    if mapped.iter().any(|m| m != first) {
        return NatType::Symmetric;
    }
    match filtering {
        Some((true, _)) => NatType::FullCone,
        Some((false, true)) => NatType::Restricted,
        Some((false, false)) => NatType::PortRestricted,
        None => NatType::Cone,
    }
}

/// Runs the STUN tests (a few seconds).
pub fn stun_test() -> NatReport {
    let socket = match UdpSocket::bind("0.0.0.0:0") {
        Ok(s) => s,
        Err(_) => {
            return NatReport {
                nat_type: NatType::Blocked,
                local: None,
                mapped: Vec::new(),
                filtering_tested: false,
            };
        }
    };
    let mut mapped = Vec::new();
    let mut seen_ips = Vec::new();
    let mut alternate: Option<SocketAddr> = None;
    let mut local = None;
    for server in SERVERS {
        let Some(addr) = server
            .to_socket_addrs()
            .ok()
            .and_then(|mut a| a.find(SocketAddr::is_ipv4))
        else {
            continue;
        };
        if seen_ips.contains(&addr.ip()) {
            continue;
        }
        if let Some(b) = bind(&socket, addr, false, false) {
            if local.is_none() {
                // The local address the kernel picked toward the internet.
                local = UdpSocket::bind("0.0.0.0:0")
                    .ok()
                    .and_then(|s| s.connect(addr).ok().and_then(|_| s.local_addr().ok()));
            }
            seen_ips.push(addr.ip());
            mapped.push((server.to_owned(), b.mapped));
            if alternate.is_none() && b.other.is_some_and(|o| o.ip() != addr.ip()) {
                alternate = Some(addr);
            }
        }
    }
    // Filtering (RFC 5780 §4.4): ask the server to answer from another IP and port, then another port.
    let filtering = alternate.map(|server| {
        let full = bind(&socket, server, true, true).is_some();
        let ip_only = full || bind(&socket, server, false, true).is_some();
        (full, ip_only)
    });
    let addrs: Vec<SocketAddr> = mapped.iter().map(|m| m.1).collect();
    NatReport {
        nat_type: classify(local, &addrs, filtering),
        local,
        mapped,
        filtering_tested: filtering.is_some(),
    }
}

/// Private (RFC 1918) or shared (RFC 6598, 100.64.0.0/10) IPv4: not reachable from the internet.
pub fn is_private_or_shared(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => v4.is_private() || (v4.octets()[0] == 100 && v4.octets()[1] & 0xc0 == 64),
        IpAddr::V6(_) => false,
    }
}

/// Whether the connection sits behind carrier-grade NAT.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum Cgnat {
    Yes(String),
    No(String),
    Unknown,
}

/// Decides from the router's WAN address (from UPnP / NAT-PMP) and the address the internet sees.
/// `wan_missing`: the router said it has no IPv4 WAN address (0.0.0.0) although IPv4 works.
pub fn cgnat(router_wan: Option<IpAddr>, public: Option<IpAddr>, wan_missing: bool) -> Cgnat {
    if wan_missing && router_wan.is_none() && public.is_some() {
        return Cgnat::Yes(
            "ルーターが IPv4 の WAN アドレスを持たず、IPv4 は IPv6 網を通る共有方式 (MAP-E・DS-Lite など) で送られています。IPv4 アドレスを他の利用者と共有するため、使えるポートに制限があります。".into(),
        );
    }
    match (router_wan, public) {
        (Some(w), _) if is_private_or_shared(w) => Cgnat::Yes(format!(
            "ルーターの WAN 側アドレス {w} が{}のため、通信事業者側でもう一段 NAT されています。",
            if matches!(w, IpAddr::V4(v) if v.octets()[0] == 100) {
                "共有アドレス (100.64.0.0/10)"
            } else {
                "プライベートアドレス"
            }
        )),
        (Some(w), Some(p)) if w != p => Cgnat::Yes(format!(
            "ルーターの WAN 側アドレス {w} とインターネットから見たアドレス {p} が違うため、ルーターの外にもう一段 NAT があります (CGNAT・MAP-E/DS-Lite などの共有方式)。"
        )),
        (Some(w), Some(_)) => Cgnat::No(format!(
            "ルーターがグローバルアドレス {w} を直接持っています。"
        )),
        _ => Cgnat::Unknown,
    }
}

/// The IPv6 test results.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Ipv6Report {
    /// The Mac has a global IPv6 address.
    pub has_global: bool,
    /// TCP connect time to an IPv6-only host (ms); `None` if unreachable.
    pub v6_ms: Option<f64>,
    /// The same to an IPv4-only host.
    pub v4_ms: Option<f64>,
    /// Which family the resolver lists first for a dual-stack name.
    pub prefers_v6: Option<bool>,
    /// Path MTU estimates in bytes.
    pub mtu_v4: Option<u32>,
    pub mtu_v6: Option<u32>,
    /// How `mtu_v4` was found: "ping" (DF probing) or "MSS".
    pub mtu_v4_source: Option<String>,
}

impl Ipv6Report {
    /// A one-line verdict.
    pub fn verdict(&self) -> (bool, String) {
        match (self.has_global, self.v6_ms, self.v4_ms) {
            (false, _, _) => (true, "IPv6 のグローバルアドレスがありません (IPv4 のみで通信)。".into()),
            (true, None, _) => (
                false,
                "IPv6 アドレスはあるのに IPv6 のサイトに届きません。アプリが IPv6 を先に試して待たされ、表示が遅くなる原因になります。".into(),
            ),
            (true, Some(v6), Some(v4)) if v6 > v4 * 1.5 + 20.0 => (
                false,
                format!("IPv6 は使えますが IPv4 より遅い状態です ({v6:.0} ms と {v4:.0} ms)。IPv6 の経路が遠回りしている可能性があります。"),
            ),
            (true, Some(_), _) => (true, "IPv6 で問題なく通信できます。".into()),
        }
    }
}

fn connect_ms(host: &str, want_v6: bool) -> Option<f64> {
    let addr = (host, 443)
        .to_socket_addrs()
        .ok()?
        .find(|a| a.is_ipv6() == want_v6)?;
    let mut times: Vec<f64> = (0..3)
        .filter_map(|_| {
            let t = Instant::now();
            TcpStream::connect_timeout(&addr, Duration::from_secs(3))
                .ok()
                .map(|_| t.elapsed().as_secs_f64() * 1000.0)
        })
        .collect();
    times.sort_by(f64::total_cmp);
    times.get(times.len() / 2).copied()
}

/// The TCP maximum segment size negotiated with `host` over the given family.
fn tcp_mss(host: &str, want_v6: bool) -> Option<u32> {
    use std::os::fd::AsRawFd;
    let addr = (host, 443)
        .to_socket_addrs()
        .ok()?
        .find(|a| a.is_ipv6() == want_v6)?;
    let s = TcpStream::connect_timeout(&addr, Duration::from_secs(3)).ok()?;
    let mut mss: libc::c_int = 0;
    let mut len = std::mem::size_of::<libc::c_int>() as libc::socklen_t;
    // SAFETY: the fd is a live, connected TCP socket; `mss` and `len` are valid for the call.
    let r = unsafe {
        libc::getsockopt(
            s.as_raw_fd(),
            libc::IPPROTO_TCP,
            libc::TCP_MAXSEG,
            &mut mss as *mut libc::c_int as *mut libc::c_void,
            &mut len,
        )
    };
    (r == 0 && mss > 0).then_some(mss as u32)
}

fn ping_once(target: &str, payload: u32) -> bool {
    // A few packets, since some gateways drop the first of a new ICMP id.
    cmd::stdout(
        "/sbin/ping",
        &[
            "-D",
            "-c",
            "3",
            "-i",
            "0.2",
            "-t",
            "3",
            "-s",
            &payload.to_string(),
            target,
        ],
        Duration::from_secs(5),
    )
    .is_some_and(|o| parse_received(&o) > 0)
}

/// A size passes when any packet of two tries comes back (single losses are common).
fn ping_df(target: &str, payload: u32) -> bool {
    ping_once(target, payload) || ping_once(target, payload)
}

/// The "N packets received" count of ping's summary.
pub fn parse_received(out: &str) -> u32 {
    out.lines()
        .find_map(|l| {
            let i = l.find(" packets received")?;
            l[..i].rsplit(' ').next()?.parse().ok()
        })
        .unwrap_or(0)
}

/// Binary-searches the largest IPv4 packet that passes with Don't Fragment set (about 10 s).
pub fn pmtu_v4(target: &str) -> Option<u32> {
    if !ping_df(target, 56) {
        return None;
    }
    let (mut ok, mut bad) = (1200u32 - 28, 1500u32 - 28 + 1);
    if !ping_df(target, ok) {
        return None;
    }
    if ping_df(target, bad - 1) {
        return Some(1500);
    }
    while bad - ok > 1 {
        let mid = (ok + bad) / 2;
        if ping_df(target, mid) {
            ok = mid;
        } else {
            bad = mid;
        }
    }
    Some(ok + 28)
}

/// Combines the DF-ping estimate with the MSS one. A TCP connection that negotiated an MSS proves
/// packets that big pass, so the ping result (which lost packets can pull down) is never taken
/// below it.
pub fn best_mtu(ping: Option<u32>, mss: Option<u32>) -> (Option<u32>, Option<String>) {
    match (ping, mss) {
        (Some(p), Some(m)) if m > p => (Some(m), Some("MSS".into())),
        (Some(p), _) => (Some(p), Some("ping".into())),
        (None, Some(m)) => (Some(m), Some("MSS".into())),
        (None, None) => (None, None),
    }
}

/// Runs the IPv6 test. `local_v6` is the Mac's IPv6 address, if any.
pub fn ipv6_test(local_v6: Option<&str>) -> Ipv6Report {
    let has_global = local_v6
        .and_then(|a| a.split('%').next()?.parse::<std::net::Ipv6Addr>().ok())
        .is_some_and(|a| (a.segments()[0] & 0xe000) == 0x2000);
    std::thread::scope(|s| {
        let v6 = s.spawn(|| connect_ms("ipv6.google.com", true));
        let v4 = s.spawn(|| connect_ms("ipv4.google.com", false));
        let pref = s.spawn(|| {
            ("www.google.com", 443)
                .to_socket_addrs()
                .ok()?
                .next()
                .map(|a| a.is_ipv6())
        });
        let mss6 = s.spawn(|| tcp_mss("ipv6.google.com", true));
        let pmtu = s.spawn(|| pmtu_v4("8.8.8.8"));
        let mss4 = tcp_mss("ipv4.google.com", false);
        let v6_ms = v6.join().ok().flatten();
        let (mtu_v4, src) = best_mtu(pmtu.join().ok().flatten(), mss4.map(|m| m + 52));
        Ipv6Report {
            has_global,
            v6_ms,
            v4_ms: v4.join().ok().flatten(),
            prefers_v6: pref.join().ok().flatten(),
            mtu_v4,
            // MSS excludes the IPv6 + TCP headers (60) and the timestamp option (12).
            mtu_v6: mss6.join().ok().flatten().map(|m| m + 72),
            mtu_v4_source: src,
        }
    })
}

/// Shorthand for tests and callers holding an IPv4 literal.
pub fn v4(a: u8, b: u8, c: u8, d: u8) -> IpAddr {
    IpAddr::V4(Ipv4Addr::new(a, b, c, d))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builds_requests() {
        let id = [7u8; 12];
        let r = binding_request(id, false, false);
        assert_eq!(r.len(), 20);
        assert_eq!(&r[..4], &[0, 1, 0, 0]);
        assert_eq!(&r[4..8], &[0x21, 0x12, 0xa4, 0x42]);
        let c = binding_request(id, true, true);
        assert_eq!(c.len(), 28);
        assert_eq!(&c[2..4], &[0, 8]);
        assert_eq!(&c[20..28], &[0, 3, 0, 4, 0, 0, 0, 6]);
        assert_eq!(binding_request(id, false, true)[27], 2);
    }

    #[test]
    fn parses_xor_mapped_and_other_address() {
        let id = [1u8; 12];
        // XOR-MAPPED-ADDRESS 203.0.113.5:50000, OTHER-ADDRESS 198.51.100.2:3479.
        let port = 50000u16 ^ 0x2112;
        let ip = [203 ^ 0x21, 0x12, 113 ^ 0xa4, 5 ^ 0x42]; // 203.0.113.5 XOR the magic cookie
        let mut body = vec![0x00, 0x20, 0, 8, 0, 1];
        body.extend_from_slice(&port.to_be_bytes());
        body.extend_from_slice(&ip);
        body.extend_from_slice(&[0x80, 0x2c, 0, 8, 0, 1, 0x0d, 0x97, 198, 51, 100, 2]);
        let mut m = vec![0x01, 0x01];
        m.extend_from_slice(&(body.len() as u16).to_be_bytes());
        m.extend_from_slice(&MAGIC.to_be_bytes());
        m.extend_from_slice(&id);
        m.extend_from_slice(&body);
        let b = parse_response(&m, &id).unwrap();
        assert_eq!(b.mapped, "203.0.113.5:50000".parse().unwrap());
        assert_eq!(b.other, Some("198.51.100.2:3479".parse().unwrap()));
        assert!(parse_response(&m, &[2u8; 12]).is_none());
    }

    #[test]
    fn classifies() {
        let a: SocketAddr = "203.0.113.5:50000".parse().unwrap();
        let b: SocketAddr = "203.0.113.5:50001".parse().unwrap();
        let local: SocketAddr = "192.168.1.2:6000".parse().unwrap();
        assert_eq!(classify(Some(local), &[], None), NatType::Blocked);
        assert_eq!(classify(Some(local), &[a, b], None), NatType::Symmetric);
        assert_eq!(classify(Some(local), &[a, a], None), NatType::Cone);
        assert_eq!(
            classify(Some(local), &[a], Some((true, true))),
            NatType::FullCone
        );
        assert_eq!(
            classify(Some(local), &[a], Some((false, true))),
            NatType::Restricted
        );
        assert_eq!(
            classify(Some(local), &[a], Some((false, false))),
            NatType::PortRestricted
        );
        let public: SocketAddr = "203.0.113.5:6000".parse().unwrap();
        assert_eq!(classify(Some(public), &[a], None), NatType::Open);
    }

    #[test]
    fn detects_cgnat() {
        assert!(is_private_or_shared(v4(100, 64, 1, 1)));
        assert!(is_private_or_shared(v4(100, 127, 255, 1)));
        assert!(!is_private_or_shared(v4(100, 128, 0, 1)));
        assert!(is_private_or_shared(v4(10, 0, 0, 1)));
        assert!(
            matches!(cgnat(Some(v4(100, 70, 1, 1)), Some(v4(203, 0, 113, 5)), false), Cgnat::Yes(ref s) if s.contains("100.64.0.0/10"))
        );
        assert!(matches!(
            cgnat(Some(v4(198, 51, 100, 9)), Some(v4(203, 0, 113, 5)), false),
            Cgnat::Yes(_)
        ));
        assert!(matches!(
            cgnat(Some(v4(203, 0, 113, 5)), Some(v4(203, 0, 113, 5)), false),
            Cgnat::No(_)
        ));
        assert_eq!(cgnat(None, Some(v4(203, 0, 113, 5)), false), Cgnat::Unknown);
        assert!(
            matches!(cgnat(None, Some(v4(203, 0, 113, 5)), true), Cgnat::Yes(ref s) if s.contains("MAP-E"))
        );
    }

    #[test]
    fn verdicts_and_ping_output() {
        let mut r = Ipv6Report {
            has_global: true,
            v6_ms: None,
            v4_ms: Some(10.0),
            ..Default::default()
        };
        assert!(!r.verdict().0);
        r.v6_ms = Some(80.0);
        assert!(r.verdict().1.contains("遅い"));
        r.v6_ms = Some(12.0);
        assert!(r.verdict().0);
        assert_eq!(
            parse_received("3 packets transmitted, 2 packets received, 33.3% packet loss"),
            2
        );
        assert_eq!(parse_received("nothing"), 0);
        assert_eq!(best_mtu(Some(1428), Some(1460)).0, Some(1460));
        assert_eq!(best_mtu(Some(1460), Some(1440)).1.as_deref(), Some("ping"));
        assert_eq!(best_mtu(None, None), (None, None));
    }

    #[test]
    #[ignore = "talks to STUN servers and Google"]
    fn live() {
        println!("{:#?}", stun_test());
        println!("{:#?}", ipv6_test(Some("2001:db8::1")));
    }
}
