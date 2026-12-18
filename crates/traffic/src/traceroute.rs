//! An MTR-style trace: every hop on the path to a host is probed once a round and keeps its own
//! loss and round-trip statistics.
//!
//! Probes are ICMP echo requests sent from one unprivileged datagram ICMP socket
//! (`socket(AF_INET, SOCK_DGRAM, IPPROTO_ICMP)`, no root needed on macOS) with the TTL set per
//! packet. Routers on the way answer with Time Exceeded, the destination with an echo reply.
//! One socket keeps one ICMP identifier for the whole trace: NAT gateways (MAP-E and DS-Lite
//! routers especially) drop the first packets of every new ICMP identifier, so per-hop
//! `traceroute` processes would lose the destination every round.

use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr, ToSocketAddrs};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};

use crate::latency::{LatencyStats, compute_stats};

/// TTLs probed before the destination is known.
pub const MAX_HOPS: u8 = 30;
/// Results kept per hop (one per round).
pub const HISTORY: usize = 100;
/// How long a round waits for answers after its last probe.
const WAIT: Duration = Duration::from_secs(1);
/// Space between probes, so routers that rate-limit ICMP don't drop a burst.
const SPACING: Duration = Duration::from_millis(10);
/// The sequence number of the echo that opens a trace (rounds use 0…63 999).
const WARM_UP_SEQ: u16 = u16::MAX;

/// One probe's answer for one TTL. `address` is `None` when nothing answered (`*`).
#[derive(Debug, Clone, PartialEq)]
pub struct HopReply {
    pub ttl: u8,
    pub address: Option<String>,
    pub rtt: Option<f64>,
}

/// Why a trace can't run.
#[derive(Debug, Clone, PartialEq)]
pub enum TraceError {
    /// The name didn't resolve.
    UnknownHost(String),
    /// The ICMP socket could not be opened or used.
    Socket(String),
}

impl std::fmt::Display for TraceError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            TraceError::UnknownHost(h) => write!(f, "{h} の名前を解決できません"),
            TraceError::Socket(m) => write!(f, "ICMP を送れません: {m}"),
        }
    }
}

impl std::error::Error for TraceError {}

// MARK: packets

/// The Internet checksum (RFC 1071).
pub fn checksum(data: &[u8]) -> u16 {
    let mut sum: u32 = data
        .chunks(2)
        .map(|c| u32::from(u16::from_be_bytes([c[0], *c.get(1).unwrap_or(&0)])))
        .sum();
    while sum >> 16 != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

/// An ICMP (`v6` = ICMPv6) echo request with 24 bytes of payload. The kernel fills in the
/// ICMPv6 checksum; the ICMPv4 one is computed here.
pub fn echo_request(v6: bool, ident: u16, seq: u16) -> Vec<u8> {
    let mut p = vec![if v6 { 128 } else { 8 }, 0, 0, 0];
    p.extend_from_slice(&ident.to_be_bytes());
    p.extend_from_slice(&seq.to_be_bytes());
    p.extend_from_slice(b"net4nalyzer-trace-probe!");
    if !v6 {
        let c = checksum(&p);
        p[2..4].copy_from_slice(&c.to_be_bytes());
    }
    p
}

/// What an incoming ICMP message says about one of our probes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Answer {
    /// An echo reply (the destination) rather than an error from a router on the way.
    pub from_destination: bool,
    pub ident: u16,
    pub seq: u16,
}

fn be16(b: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_be_bytes([*b.get(at)?, *b.get(at + 1)?]))
}

/// Reads an ICMPv4 message as macOS delivers it on a datagram socket: with its IP header.
/// Echo replies carry our identifier and sequence; Time Exceeded and Unreachable quote our
/// probe's IP header and first 8 bytes.
pub fn parse_v4(packet: &[u8]) -> Option<Answer> {
    let ihl = usize::from(packet.first()? & 0x0f) * 4;
    let icmp = packet.get(ihl..)?;
    match *icmp.first()? {
        0 => Some(Answer {
            from_destination: true,
            ident: be16(icmp, 4)?,
            seq: be16(icmp, 6)?,
        }),
        3 | 11 => {
            let inner = icmp.get(8..)?;
            let inner_ihl = usize::from(inner.first()? & 0x0f) * 4;
            let probe = inner.get(inner_ihl..)?;
            (*probe.first()? == 8).then_some(())?;
            Some(Answer {
                from_destination: false,
                ident: be16(probe, 4)?,
                seq: be16(probe, 6)?,
            })
        }
        _ => None,
    }
}

/// Reads an ICMPv6 message (no IP header on a datagram socket). Errors quote the 40-byte IPv6
/// header of our probe, then its ICMPv6 header.
pub fn parse_v6(packet: &[u8]) -> Option<Answer> {
    match *packet.first()? {
        129 => Some(Answer {
            from_destination: true,
            ident: be16(packet, 4)?,
            seq: be16(packet, 6)?,
        }),
        1 | 3 => {
            let probe = packet.get(48..)?;
            (*probe.first()? == 128).then_some(())?;
            Some(Answer {
                from_destination: false,
                ident: be16(probe, 4)?,
                seq: be16(probe, 6)?,
            })
        }
        _ => None,
    }
}

// MARK: socket

/// An unprivileged ICMP datagram socket aimed at one address.
struct IcmpSocket {
    fd: libc::c_int,
    target: SocketAddr,
}

impl Drop for IcmpSocket {
    fn drop(&mut self) {
        // SAFETY: `fd` is a socket this struct opened and owns.
        unsafe { libc::close(self.fd) };
    }
}

fn last_error() -> String {
    std::io::Error::last_os_error().to_string()
}

impl IcmpSocket {
    fn open(target: SocketAddr) -> Result<Self, TraceError> {
        let (domain, proto) = match target {
            SocketAddr::V4(_) => (libc::AF_INET, libc::IPPROTO_ICMP),
            SocketAddr::V6(_) => (libc::AF_INET6, libc::IPPROTO_ICMPV6),
        };
        // SAFETY: plain socket(2) call; the result is checked.
        let fd = unsafe { libc::socket(domain, libc::SOCK_DGRAM, proto) };
        if fd < 0 {
            return Err(TraceError::Socket(last_error()));
        }
        Ok(IcmpSocket { fd, target })
    }

    fn v6(&self) -> bool {
        self.target.is_ipv6()
    }

    fn set_ttl(&self, ttl: u8) -> Result<(), TraceError> {
        let value = libc::c_int::from(ttl);
        let (level, name) = if self.v6() {
            (libc::IPPROTO_IPV6, libc::IPV6_UNICAST_HOPS)
        } else {
            (libc::IPPROTO_IP, libc::IP_TTL)
        };
        // SAFETY: `value` outlives the call and its size is passed.
        let rc = unsafe {
            libc::setsockopt(
                self.fd,
                level,
                name,
                (&raw const value).cast(),
                std::mem::size_of::<libc::c_int>() as libc::socklen_t,
            )
        };
        if rc != 0 {
            return Err(TraceError::Socket(last_error()));
        }
        Ok(())
    }

    fn send(&self, packet: &[u8]) -> Result<(), TraceError> {
        let rc = match self.target {
            SocketAddr::V4(a) => {
                // SAFETY: all-zero is a valid sockaddr_in that we then fill in.
                let mut sa: libc::sockaddr_in = unsafe { std::mem::zeroed() };
                sa.sin_len = std::mem::size_of::<libc::sockaddr_in>() as u8;
                sa.sin_family = libc::AF_INET as libc::sa_family_t;
                sa.sin_addr.s_addr = u32::from_ne_bytes(a.ip().octets());
                // SAFETY: `packet` and `sa` are live for the call and their lengths are passed.
                unsafe {
                    libc::sendto(
                        self.fd,
                        packet.as_ptr().cast(),
                        packet.len(),
                        0,
                        (&raw const sa).cast(),
                        std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t,
                    )
                }
            }
            SocketAddr::V6(a) => {
                // SAFETY: all-zero is a valid sockaddr_in6 that we then fill in.
                let mut sa: libc::sockaddr_in6 = unsafe { std::mem::zeroed() };
                sa.sin6_len = std::mem::size_of::<libc::sockaddr_in6>() as u8;
                sa.sin6_family = libc::AF_INET6 as libc::sa_family_t;
                sa.sin6_addr.s6_addr = a.ip().octets();
                sa.sin6_scope_id = a.scope_id();
                // SAFETY: as above.
                unsafe {
                    libc::sendto(
                        self.fd,
                        packet.as_ptr().cast(),
                        packet.len(),
                        0,
                        (&raw const sa).cast(),
                        std::mem::size_of::<libc::sockaddr_in6>() as libc::socklen_t,
                    )
                }
            }
        };
        if rc < 0 {
            return Err(TraceError::Socket(last_error()));
        }
        Ok(())
    }

    /// Waits up to `timeout` for one message; returns its bytes and sender.
    fn recv(&self, timeout: Duration) -> Option<(Vec<u8>, IpAddr)> {
        let mut pfd = libc::pollfd {
            fd: self.fd,
            events: libc::POLLIN,
            revents: 0,
        };
        let ms = timeout.as_millis().min(i32::MAX as u128) as libc::c_int;
        // SAFETY: one valid pollfd.
        if unsafe { libc::poll(&raw mut pfd, 1, ms) } <= 0 {
            return None;
        }
        let mut buf = [0u8; 1500];
        // SAFETY: all-zero is a valid sockaddr_storage for recvfrom to fill.
        let mut from: libc::sockaddr_storage = unsafe { std::mem::zeroed() };
        let mut len = std::mem::size_of::<libc::sockaddr_storage>() as libc::socklen_t;
        // SAFETY: `buf` and `from` are live and their sizes are passed.
        let n = unsafe {
            libc::recvfrom(
                self.fd,
                buf.as_mut_ptr().cast(),
                buf.len(),
                0,
                (&raw mut from).cast(),
                &raw mut len,
            )
        };
        if n <= 0 {
            return Some((Vec::new(), IpAddr::from([0, 0, 0, 0])));
        }
        let addr = match i32::from(from.ss_family) {
            libc::AF_INET => {
                // SAFETY: the family says recvfrom wrote a sockaddr_in.
                let sa: libc::sockaddr_in = unsafe { std::ptr::read((&raw const from).cast()) };
                IpAddr::from(sa.sin_addr.s_addr.to_ne_bytes())
            }
            libc::AF_INET6 => {
                // SAFETY: the family says recvfrom wrote a sockaddr_in6.
                let sa: libc::sockaddr_in6 = unsafe { std::ptr::read((&raw const from).cast()) };
                IpAddr::from(sa.sin6_addr.s6_addr)
            }
            _ => IpAddr::from([0, 0, 0, 0]),
        };
        Some((buf[..n as usize].to_vec(), addr))
    }
}

/// The address to trace: the first IPv4 address of `host`, else its first IPv6 one.
pub fn resolve(host: &str) -> Result<SocketAddr, TraceError> {
    let unknown = || TraceError::UnknownHost(host.to_owned());
    let addrs: Vec<SocketAddr> = (host, 0)
        .to_socket_addrs()
        .map_err(|_| unknown())?
        .collect();
    addrs
        .iter()
        .find(|a| a.is_ipv4())
        .or_else(|| addrs.first())
        .copied()
        .ok_or_else(unknown)
}

/// Runs the rounds of one trace: the socket, its ICMP identifier and the [`Trace`] it fills.
/// Echo requests to one host from one long-lived socket, so every ping carries the same ICMP
/// identifier. MAP-E and DS-Lite gateways drop the first packets of each new identifier, which
/// made a `ping` process per probe report loss that wasn't there.
pub struct Pinger {
    socket: IcmpSocket,
    ident: u16,
    seq: u16,
}

/// The ICMP identifier for probes to `host`, the same for every socket in this process.
///
/// MAP-E and DS-Lite gateways keep one ICMP mapping per destination: while one identifier is in
/// use towards a host, echoes with another identifier to the same host are dropped. A trace and
/// the latency pings to 1.1.1.1 with identifiers of their own therefore starved each other.
/// With one identifier per host they share the mapping and tell their replies apart by
/// sequence number ([`PING_SEQ`] for pings, below it for traces). Every ICMP datagram socket
/// gets a copy of each reply, so neither steals the other's.
pub fn ident_for(host: IpAddr) -> u16 {
    static IDENTS: std::sync::Mutex<Option<HashMap<IpAddr, u16>>> = std::sync::Mutex::new(None);
    static NEXT: std::sync::atomic::AtomicU16 = std::sync::atomic::AtomicU16::new(0);
    let mut map = IDENTS.lock().unwrap_or_else(|e| e.into_inner());
    *map.get_or_insert_with(HashMap::new)
        .entry(host)
        .or_insert_with(|| {
            (std::process::id() as u16)
                .wrapping_add(NEXT.fetch_add(0x1111, std::sync::atomic::Ordering::Relaxed))
        })
}

/// Sequence numbers of [`Pinger`]'s echoes; traces stay below (at most 999 × 64 + 64).
pub const PING_SEQ: std::ops::Range<u16> = 64_001..WARM_UP_SEQ;

/// The next ping sequence number, unique across the process: sockets to the same host share an
/// identifier and see each other's replies, so only the sequence number says whose it is.
fn next_ping_seq() -> u16 {
    static NEXT: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
    let span = u32::from(PING_SEQ.end - PING_SEQ.start);
    let n = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed) % span;
    PING_SEQ.start + n as u16
}

impl Pinger {
    /// Resolves `host`, opens the socket and sends one warm-up echo (not counted).
    pub fn new(host: &str) -> Result<Self, TraceError> {
        let target = resolve(host)?;
        let socket = IcmpSocket::open(target)?;
        socket.set_ttl(64)?;
        let p = Pinger {
            socket,
            ident: ident_for(target.ip()),
            seq: PING_SEQ.start,
        };
        let _ = p.echo(WARM_UP_SEQ, Duration::from_millis(500));
        Ok(p)
    }

    /// One echo; the round trip in ms, `None` when nothing came back within `timeout`.
    pub fn ping(&mut self, timeout: Duration) -> Option<f64> {
        self.seq = next_ping_seq();
        self.echo(self.seq, timeout)
    }

    fn echo(&self, seq: u16, timeout: Duration) -> Option<f64> {
        let v6 = self.socket.v6();
        let sent = Instant::now();
        self.socket.send(&echo_request(v6, self.ident, seq)).ok()?;
        let deadline = sent + timeout;
        while let Some((packet, _)) = self
            .socket
            .recv(deadline.saturating_duration_since(Instant::now()))
        {
            let answer = if v6 {
                parse_v6(&packet)
            } else {
                parse_v4(&packet)
            };
            if answer.is_some_and(|a| a.from_destination && a.ident == self.ident && a.seq == seq) {
                return Some(sent.elapsed().as_secs_f64() * 1000.0);
            }
            if Instant::now() >= deadline {
                break;
            }
        }
        None
    }
}

pub struct Tracer {
    socket: IcmpSocket,
    ident: u16,
    trace: Trace,
}

impl Tracer {
    /// Resolves `host` and opens the socket.
    pub fn new(host: &str) -> Result<Self, TraceError> {
        let mut trace = Trace::new(host);
        let target = resolve(&trace.host)?;
        trace.destination = Some(target.ip().to_string());
        let socket = IcmpSocket::open(target)?;
        let ident = ident_for(target.ip());
        // One full-TTL echo first opens the NAT mapping for this identifier, so the first
        // round's probes aren't the ones a gateway drops. Its answer is not recorded.
        socket.set_ttl(64)?;
        socket.send(&echo_request(socket.v6(), ident, WARM_UP_SEQ))?;
        let deadline = Instant::now() + Duration::from_millis(500);
        while let Some((packet, _)) =
            socket.recv(deadline.saturating_duration_since(Instant::now()))
        {
            let answer = if socket.v6() {
                parse_v6(&packet)
            } else {
                parse_v4(&packet)
            };
            if answer.is_some_and(|a| a.ident == ident && a.seq == WARM_UP_SEQ) {
                break;
            }
        }
        Ok(Tracer {
            socket,
            ident,
            trace,
        })
    }

    pub fn trace(&self) -> &Trace {
        &self.trace
    }

    pub fn trace_mut(&mut self) -> &mut Trace {
        &mut self.trace
    }

    /// Sends one probe per TTL in [`Trace::ttls`] and records what answers within a second of
    /// the last one. Takes about 1.3 s.
    pub fn round(&mut self) -> Result<(), TraceError> {
        let v6 = self.socket.v6();
        // Sequence numbers say which round and TTL a reply belongs to.
        let base = ((self.trace.rounds % 1000) * 64) as u16;
        let mut sent: HashMap<u16, (u8, Instant)> = HashMap::new();
        let mut replies: HashMap<u8, HopReply> = HashMap::new();
        // Answers are read as they arrive, between probes too, so their times stay accurate.
        let mut listen = |sent: &HashMap<u16, (u8, Instant)>, until: Instant| {
            while let Some((packet, from)) = self
                .socket
                .recv(until.saturating_duration_since(Instant::now()))
            {
                let answer = if v6 {
                    parse_v6(&packet)
                } else {
                    parse_v4(&packet)
                };
                let Some(a) = answer.filter(|a| a.ident == self.ident) else {
                    continue;
                };
                let Some(&(ttl, at)) = sent.get(&a.seq) else {
                    continue;
                };
                replies.entry(ttl).or_insert(HopReply {
                    ttl,
                    address: Some(from.to_string()),
                    rtt: Some(at.elapsed().as_secs_f64() * 1000.0),
                });
                if Instant::now() >= until {
                    break;
                }
            }
        };
        for ttl in self.trace.ttls() {
            let seq = base + u16::from(ttl);
            self.socket.set_ttl(ttl)?;
            self.socket.send(&echo_request(v6, self.ident, seq))?;
            sent.insert(seq, (ttl, Instant::now()));
            listen(&sent, Instant::now() + SPACING);
        }
        listen(&sent, Instant::now() + WAIT);
        let all: Vec<HopReply> = self
            .trace
            .ttls()
            .map(|ttl| {
                replies.remove(&ttl).unwrap_or(HopReply {
                    ttl,
                    address: None,
                    rtt: None,
                })
            })
            .collect();
        self.trace.record(all, None);
        Ok(())
    }
}

/// One hop's history and what it adds up to.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Hop {
    pub ttl: u8,
    /// The last address that answered for this TTL (routers can change between rounds).
    pub address: Option<String>,
    /// Reverse DNS for `address`, filled in by the caller.
    pub name: Option<String>,
    /// Every address that has answered, in first-seen order (more than one = load balancing).
    pub addresses: Vec<String>,
    /// Round-trip times in milliseconds, oldest first; `None` = no answer that round.
    pub results: Vec<Option<f64>>,
}

impl Hop {
    pub fn sent(&self) -> usize {
        self.results.len()
    }

    pub fn received(&self) -> usize {
        self.results.iter().flatten().count()
    }

    pub fn stats(&self) -> LatencyStats {
        compute_stats(&self.results).unwrap_or_default()
    }

    /// Standard deviation of the answers (MTR's StDev), `None` below two answers.
    pub fn stdev(&self) -> Option<f64> {
        let ok: Vec<f64> = self.results.iter().flatten().copied().collect();
        if ok.len() < 2 {
            return None;
        }
        let mean = ok.iter().sum::<f64>() / ok.len() as f64;
        let var = ok.iter().map(|v| (v - mean).powi(2)).sum::<f64>() / (ok.len() - 1) as f64;
        Some(var.sqrt())
    }

    /// The latest answer is far above this hop's usual time: more than double the average
    /// and at least 20 ms more.
    pub fn spiking(&self) -> bool {
        let st = self.stats();
        match (st.last, st.average) {
            (Some(last), Some(avg)) if self.received() >= 3 => {
                last > avg * 2.0 && last - avg >= 20.0
            }
            _ => false,
        }
    }

    /// Nothing has ever answered for this TTL.
    pub fn silent(&self) -> bool {
        self.address.is_none()
    }
}

/// The state of a trace to one host across rounds.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Trace {
    pub host: String,
    /// The address the host resolved to.
    pub destination: Option<String>,
    /// The TTL at which the destination answered; later TTLs are no longer probed.
    pub reached_at: Option<u8>,
    pub rounds: usize,
    pub hops: Vec<Hop>,
}

impl Trace {
    pub fn new(host: &str) -> Self {
        Trace {
            host: host.trim().to_owned(),
            ..Default::default()
        }
    }

    /// The TTLs the next round probes: up to the destination once it answered, else all.
    pub fn ttls(&self) -> std::ops::RangeInclusive<u8> {
        1..=self.reached_at.unwrap_or(MAX_HOPS)
    }

    /// Records one round of replies.
    pub fn record(&mut self, replies: Vec<HopReply>, destination: Option<String>) {
        if self.destination.is_none() {
            self.destination = destination;
        }
        self.rounds += 1;
        for r in replies {
            let i = usize::from(r.ttl.max(1) - 1);
            while self.hops.len() <= i {
                let ttl = self.hops.len() as u8 + 1;
                self.hops.push(Hop {
                    ttl,
                    // A hop that appears late missed the earlier rounds.
                    results: vec![None; self.rounds.saturating_sub(1)],
                    ..Default::default()
                });
            }
            let hop = &mut self.hops[i];
            if let Some(a) = &r.address {
                if hop.address.as_ref() != Some(a) {
                    hop.name = None;
                }
                if !hop.addresses.contains(a) {
                    hop.addresses.push(a.clone());
                }
                hop.address = Some(a.clone());
            }
            hop.results.push(r.address.as_ref().and(r.rtt));
            if hop.results.len() > HISTORY {
                hop.results.remove(0);
            }
            if r.address.is_some() && r.address == self.destination {
                self.reached_at = Some(self.reached_at.map_or(r.ttl, |t| t.min(r.ttl)));
            }
        }
        if let Some(end) = self.reached_at {
            self.hops.truncate(usize::from(end));
        } else {
            // Before the end is known, drop the run of silent TTLs past the last answer.
            let keep = self
                .hops
                .iter()
                .rposition(|h| !h.silent())
                .map_or(0, |i| i + 1);
            self.hops.truncate(keep.max(1).min(self.hops.len()));
        }
    }

    /// Addresses whose reverse name is still unknown.
    pub fn unnamed(&self) -> Vec<String> {
        self.hops
            .iter()
            .filter(|h| h.name.is_none())
            .filter_map(|h| h.address.clone())
            .collect()
    }

    /// Fills in reverse names (`address → name`).
    pub fn set_names(&mut self, names: &std::collections::HashMap<String, String>) {
        for h in &mut self.hops {
            if let Some(n) = h.address.as_ref().and_then(|a| names.get(a)) {
                h.name = Some(n.clone());
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn reply(ttl: u8, address: Option<&str>, rtt: Option<f64>) -> HopReply {
        HopReply {
            ttl,
            address: address.map(str::to_owned),
            rtt,
        }
    }

    #[test]
    fn builds_echo_requests() {
        let p = echo_request(false, 0x1234, 0x0102);
        assert_eq!(&p[..2], &[8, 0]);
        assert_eq!(&p[4..8], &[0x12, 0x34, 0x01, 0x02]);
        // A packet with a correct checksum sums to zero.
        assert_eq!(checksum(&p), 0);
        let p6 = echo_request(true, 1, 2);
        assert_eq!((p6[0], p6[2], p6[3]), (128, 0, 0));
        assert_eq!(checksum(&[0xff]), !0xff00);
    }

    /// An IPv4 header of 20 bytes with `proto` and nothing else of interest.
    fn ip4(proto: u8) -> Vec<u8> {
        let mut h = vec![0x45, 0, 0, 0, 0, 0, 0, 0, 64, proto, 0, 0];
        h.extend_from_slice(&[192, 168, 1, 1, 192, 168, 1, 2]);
        h
    }

    #[test]
    fn reads_v4_replies_and_errors() {
        let mut echo = ip4(1);
        echo.extend_from_slice(&echo_request(false, 7, 9));
        echo[20] = 0;
        assert_eq!(
            parse_v4(&echo),
            Some(Answer {
                from_destination: true,
                ident: 7,
                seq: 9
            })
        );
        let mut exceeded = ip4(1);
        exceeded.extend_from_slice(&[11, 0, 0, 0, 0, 0, 0, 0]);
        exceeded.extend(ip4(1));
        exceeded.extend_from_slice(&echo_request(false, 7, 10)[..8]);
        assert_eq!(
            parse_v4(&exceeded),
            Some(Answer {
                from_destination: false,
                ident: 7,
                seq: 10
            })
        );
        // Someone else's ping (not an echo request inside) and truncated packets are ignored.
        let mut other = exceeded.clone();
        other[48] = 17;
        assert_eq!(parse_v4(&other), None);
        assert_eq!(parse_v4(&exceeded[..30]), None);
        assert_eq!(parse_v4(&[]), None);
    }

    #[test]
    fn reads_v6_replies_and_errors() {
        let mut echo = echo_request(true, 3, 4);
        echo[0] = 129;
        assert_eq!(
            parse_v6(&echo),
            Some(Answer {
                from_destination: true,
                ident: 3,
                seq: 4
            })
        );
        let mut exceeded = vec![3, 0, 0, 0, 0, 0, 0, 0];
        exceeded.extend([0u8; 40]);
        exceeded.extend_from_slice(&echo_request(true, 3, 5)[..8]);
        assert_eq!(
            parse_v6(&exceeded),
            Some(Answer {
                from_destination: false,
                ident: 3,
                seq: 5
            })
        );
        assert_eq!(parse_v6(&exceeded[..40]), None);
    }

    #[test]
    fn resolves_literals_and_rejects_unknown_names() {
        assert_eq!(resolve("1.1.1.1").unwrap().ip().to_string(), "1.1.1.1");
        assert!(resolve("::1").unwrap().is_ipv6());
        assert!(matches!(
            resolve("no-such-host.invalid"),
            Err(TraceError::UnknownHost(_))
        ));
    }

    #[test]
    fn rounds_build_per_hop_statistics() {
        let mut t = Trace::new(" 1.1.1.1 ");
        assert_eq!(t.host, "1.1.1.1");
        assert_eq!(t.ttls(), 1..=MAX_HOPS);
        let mut first: Vec<HopReply> = (1..=MAX_HOPS).map(|ttl| reply(ttl, None, None)).collect();
        first[0] = reply(1, Some("192.168.1.1"), Some(1.0));
        first[2] = reply(3, Some("1.1.1.1"), Some(10.0));
        first[3] = reply(4, Some("1.1.1.1"), Some(11.0));
        t.record(first, Some("1.1.1.1".into()));
        assert_eq!(t.reached_at, Some(3));
        assert_eq!(t.ttls(), 1..=3);
        assert_eq!(t.hops.len(), 3);
        assert!(t.hops[1].silent());
        t.record(
            vec![
                reply(1, Some("192.168.1.1"), Some(3.0)),
                reply(2, None, None),
                reply(3, None, None),
            ],
            None,
        );
        let h1 = &t.hops[0];
        assert_eq!((h1.sent(), h1.received()), (2, 2));
        assert_eq!(h1.stats().average, Some(2.0));
        assert_eq!(t.hops[2].stats().loss_percent, 50.0);
        assert_eq!(t.unnamed(), ["192.168.1.1", "1.1.1.1"]);
        let names = [("1.1.1.1".to_owned(), "one.one.one.one".to_owned())].into();
        t.set_names(&names);
        assert_eq!(t.hops[2].name.as_deref(), Some("one.one.one.one"));
    }

    #[test]
    fn unknown_ends_keep_only_up_to_the_last_answer() {
        let mut t = Trace::new("10.9.9.9");
        t.record(
            vec![
                reply(1, Some("192.168.1.1"), Some(1.0)),
                reply(2, None, None),
                reply(3, Some("10.0.0.1"), Some(5.0)),
                reply(4, None, None),
                reply(5, None, None),
            ],
            Some("10.9.9.9".into()),
        );
        assert_eq!(t.hops.len(), 3);
        assert_eq!(t.reached_at, None);
        // A later, longer answer extends the list and back-fills the missed round.
        t.record(vec![reply(5, Some("10.0.0.9"), Some(9.0))], None);
        assert_eq!(t.hops.len(), 5);
        assert_eq!(t.hops[4].results, [None, Some(9.0)]);
    }

    #[test]
    fn spikes_and_load_balancing() {
        let mut h = Hop {
            ttl: 2,
            results: vec![Some(10.0), Some(11.0), Some(9.0), Some(10.0)],
            ..Default::default()
        };
        assert!(!h.spiking());
        h.results.push(Some(60.0));
        assert!(h.spiking());
        assert!(h.stdev().unwrap() > 20.0);
        let mut t = Trace::new("x");
        t.record(vec![reply(1, Some("10.0.0.1"), Some(1.0))], None);
        t.record(vec![reply(1, Some("10.0.0.2"), Some(1.0))], None);
        assert_eq!(t.hops[0].addresses, ["10.0.0.1", "10.0.0.2"]);
        assert_eq!(t.hops[0].address.as_deref(), Some("10.0.0.2"));
    }

    #[test]
    fn one_ident_per_host() {
        let a: IpAddr = "192.0.2.1".parse().unwrap();
        let b: IpAddr = "192.0.2.2".parse().unwrap();
        assert_eq!(ident_for(a), ident_for(a));
        assert_ne!(ident_for(a), ident_for(b));
        // Trace sequence numbers (round × 64 + TTL) never reach the pings'.
        assert!(999 * 64 + u16::from(MAX_HOPS) < PING_SEQ.start);
    }

    /// The latency pings and a trace to the same host, at once in one process: both get answers.
    #[test]
    #[ignore = "pings and traces 1.1.1.1"]
    fn pings_and_trace_share_the_host() {
        let trace = std::thread::spawn(|| {
            let mut t = Tracer::new("1.1.1.1").unwrap();
            for _ in 0..4 {
                t.round().unwrap();
            }
            t.trace().clone()
        });
        let mut a = Pinger::new("1.1.1.1").unwrap();
        let mut b = Pinger::new("1.1.1.1").unwrap();
        let mut ok = 0;
        for round in 0..6 {
            let (x, y) = (
                a.ping(Duration::from_secs(1)),
                b.ping(Duration::from_secs(1)),
            );
            println!("ping a {x:?} b {y:?}");
            // A reply meant for the other socket would show up as a near-zero time. The first
            // round may be lost while the gateway sets up the mapping.
            if round > 0 {
                ok += [x, y]
                    .iter()
                    .filter(|r| r.is_some_and(|ms| ms > 0.5))
                    .count();
            }
        }
        let t = trace.join().unwrap();
        let reached = t.hops.iter().any(|h| {
            h.address.as_deref() == Some("1.1.1.1") && h.results.iter().any(Option::is_some)
        });
        println!("trace reached the destination: {reached}");
        assert!(ok >= 9, "pings answered after the first round: {ok} of 10");
        assert!(reached);
    }

    #[test]
    #[ignore = "traces to 1.1.1.1"]
    fn live_trace() {
        let mut t = Tracer::new("1.1.1.1").unwrap();
        for _ in 0..4 {
            t.round().unwrap();
        }
        for h in &t.trace().hops {
            println!(
                "{:>2} {:<40} {:?}",
                h.ttl,
                h.address.as_deref().unwrap_or("*"),
                h.stats()
            );
        }
        assert!(t.trace().reached_at.is_some());
    }
}
