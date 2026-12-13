//! DNS diagnostics: queries sent straight to a resolver over UDP port 53 (no `dig` on macOS),
//! a speed comparison between resolvers, and checks for answers that were rewritten.
//!
//! The message format is RFC 1035; only what a lookup tool needs is parsed (A, AAAA, CNAME, MX,
//! TXT, NS, PTR, SOA; other types are shown as their type number and length).

use std::net::{IpAddr, SocketAddr, UdpSocket};
use std::time::{Duration, Instant};

use net4nalyzer_common::cmd;
use serde::{Deserialize, Serialize};

/// Record types the query screen offers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum RecordType {
    A,
    Aaaa,
    Cname,
    Mx,
    Txt,
    Ns,
}

impl RecordType {
    pub const ALL: [RecordType; 6] = [
        RecordType::A,
        RecordType::Aaaa,
        RecordType::Cname,
        RecordType::Mx,
        RecordType::Txt,
        RecordType::Ns,
    ];

    pub fn code(self) -> u16 {
        match self {
            RecordType::A => 1,
            RecordType::Ns => 2,
            RecordType::Cname => 5,
            RecordType::Mx => 15,
            RecordType::Txt => 16,
            RecordType::Aaaa => 28,
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            RecordType::A => "A",
            RecordType::Aaaa => "AAAA",
            RecordType::Cname => "CNAME",
            RecordType::Mx => "MX",
            RecordType::Txt => "TXT",
            RecordType::Ns => "NS",
        }
    }

    pub fn parse(s: &str) -> Option<RecordType> {
        RecordType::ALL
            .into_iter()
            .find(|t| t.label().eq_ignore_ascii_case(s))
    }
}

/// The name of a type code as `dig` prints it.
pub fn type_name(code: u16) -> String {
    match code {
        1 => "A".into(),
        2 => "NS".into(),
        5 => "CNAME".into(),
        6 => "SOA".into(),
        12 => "PTR".into(),
        15 => "MX".into(),
        16 => "TXT".into(),
        28 => "AAAA".into(),
        65 => "HTTPS".into(),
        n => format!("TYPE{n}"),
    }
}

/// One resource record, its data already as text (`93.184.215.14`, `10 mail.example.com`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Record {
    pub name: String,
    pub rtype: u16,
    pub ttl: u32,
    pub data: String,
}

impl Record {
    pub fn type_name(&self) -> String {
        type_name(self.rtype)
    }
}

/// A parsed response.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Message {
    pub id: u16,
    /// 0 NOERROR, 2 SERVFAIL, 3 NXDOMAIN, 5 REFUSED…
    pub rcode: u8,
    pub truncated: bool,
    pub authoritative: bool,
    pub answers: Vec<Record>,
}

/// `NOERROR`, `NXDOMAIN`… for a response code.
pub fn rcode_name(rcode: u8) -> &'static str {
    match rcode {
        0 => "NOERROR",
        1 => "FORMERR",
        2 => "SERVFAIL",
        3 => "NXDOMAIN",
        4 => "NOTIMP",
        5 => "REFUSED",
        _ => "ERROR",
    }
}

/// A recursive query for `name` and `qtype` with this message id.
pub fn build_query(id: u16, name: &str, qtype: u16) -> Option<Vec<u8>> {
    let mut q = Vec::with_capacity(32 + name.len());
    q.extend_from_slice(&id.to_be_bytes());
    q.extend_from_slice(&[0x01, 0x00]); // RD
    q.extend_from_slice(&[0, 1, 0, 0, 0, 0, 0, 0]); // one question
    let name = name.trim().trim_end_matches('.');
    if !name.is_empty() {
        for label in name.split('.') {
            if label.is_empty() || label.len() > 63 {
                return None;
            }
            q.push(label.len() as u8);
            q.extend_from_slice(label.as_bytes());
        }
    }
    q.push(0);
    if q.len() > 12 + 255 {
        return None;
    }
    q.extend_from_slice(&qtype.to_be_bytes());
    q.extend_from_slice(&[0, 1]); // IN
    Some(q)
}

fn be16(b: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_be_bytes([*b.get(at)?, *b.get(at + 1)?]))
}

fn be32(b: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_be_bytes(b.get(at..at + 4)?.try_into().ok()?))
}

/// Reads a possibly compressed name at `at`; returns it and the offset just past it.
fn read_name(msg: &[u8], mut at: usize) -> Option<(String, usize)> {
    let mut labels: Vec<String> = Vec::new();
    let mut end = None;
    // A message can't hold more pointers than bytes; this stops pointer loops.
    for _ in 0..msg.len() {
        let len = *msg.get(at)?;
        match len {
            0 => {
                let name = if labels.is_empty() {
                    ".".to_owned()
                } else {
                    labels.join(".")
                };
                return Some((name, end.unwrap_or(at + 1)));
            }
            l if l & 0xc0 == 0xc0 => {
                let target = usize::from(be16(msg, at)? & 0x3fff);
                end.get_or_insert(at + 2);
                at = target;
            }
            l if l & 0xc0 == 0 => {
                let label = msg.get(at + 1..at + 1 + usize::from(l))?;
                labels.push(String::from_utf8_lossy(label).into_owned());
                at += 1 + usize::from(l);
            }
            _ => return None,
        }
    }
    None
}

fn rdata_text(msg: &[u8], rtype: u16, start: usize, len: usize) -> Option<String> {
    let data = msg.get(start..start + len)?;
    Some(match rtype {
        1 if len == 4 => IpAddr::from(<[u8; 4]>::try_from(data).ok()?).to_string(),
        28 if len == 16 => IpAddr::from(<[u8; 16]>::try_from(data).ok()?).to_string(),
        2 | 5 | 12 => read_name(msg, start)?.0,
        15 => format!("{} {}", be16(msg, start)?, read_name(msg, start + 2)?.0),
        16 => {
            let mut parts = Vec::new();
            let mut i = 0;
            while i < data.len() {
                let l = usize::from(data[i]);
                let s = data.get(i + 1..i + 1 + l)?;
                parts.push(format!("\"{}\"", String::from_utf8_lossy(s)));
                i += 1 + l;
            }
            parts.join(" ")
        }
        6 => {
            let (mname, at) = read_name(msg, start)?;
            let (rname, at) = read_name(msg, at)?;
            format!("{mname} {rname} {}", be32(msg, at)?)
        }
        _ => format!("({len} バイト)"),
    })
}

/// Parses a response to one question.
pub fn parse_message(msg: &[u8]) -> Option<Message> {
    let id = be16(msg, 0)?;
    let flags = be16(msg, 2)?;
    if flags & 0x8000 == 0 {
        return None; // a query, not a response
    }
    let qd = be16(msg, 4)?;
    let an = be16(msg, 6)?;
    let mut at = 12;
    for _ in 0..qd {
        at = read_name(msg, at)?.1 + 4;
    }
    let mut answers = Vec::new();
    for _ in 0..an {
        let (name, next) = read_name(msg, at)?;
        let rtype = be16(msg, next)?;
        let ttl = be32(msg, next + 4)?;
        let len = usize::from(be16(msg, next + 8)?);
        let data = rdata_text(msg, rtype, next + 10, len)?;
        answers.push(Record {
            name,
            rtype,
            ttl,
            data,
        });
        at = next + 10 + len;
    }
    Some(Message {
        id,
        rcode: (flags & 0x000f) as u8,
        truncated: flags & 0x0200 != 0,
        authoritative: flags & 0x0400 != 0,
        answers,
    })
}

/// The result of asking one server.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Lookup {
    pub server: String,
    pub name: String,
    pub qtype: u16,
    /// Milliseconds until the answer.
    pub time: Option<f64>,
    pub response: Option<Message>,
    /// Why there is no response (timeout, unreachable).
    pub error: Option<String>,
}

impl Lookup {
    /// The addresses (A / AAAA data) in the answer, sorted.
    pub fn addresses(&self) -> Vec<String> {
        let mut v: Vec<String> = self
            .response
            .iter()
            .flat_map(|m| &m.answers)
            .filter(|r| r.rtype == 1 || r.rtype == 28)
            .map(|r| r.data.clone())
            .collect();
        v.sort();
        v.dedup();
        v
    }

    pub fn ok(&self) -> bool {
        self.response.as_ref().is_some_and(|m| m.rcode == 0)
    }

    /// `NOERROR` / `NXDOMAIN` / the error.
    pub fn status(&self) -> String {
        match (&self.response, &self.error) {
            (Some(m), _) => rcode_name(m.rcode).to_owned(),
            (None, Some(e)) => e.clone(),
            (None, None) => "—".to_owned(),
        }
    }
}

fn message_id() -> u16 {
    let t = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.subsec_nanos())
        .unwrap_or(0);
    (t ^ (t >> 16) ^ std::process::id()) as u16
}

/// Sends one query to `server` (an IP, port 53) and waits up to `timeout` for its answer.
pub fn query(server: &str, name: &str, qtype: u16, timeout: Duration) -> Lookup {
    let mut out = Lookup {
        server: server.to_owned(),
        name: name.trim().to_owned(),
        qtype,
        time: None,
        response: None,
        error: None,
    };
    let fail = |mut out: Lookup, e: &str| {
        out.error = Some(e.to_owned());
        out
    };
    let Ok(ip) = server.split('%').next().unwrap_or(server).parse::<IpAddr>() else {
        return fail(out, "サーバーのアドレスが不正です");
    };
    let id = message_id();
    let Some(packet) = build_query(id, &out.name, qtype) else {
        return fail(out, "名前が不正です");
    };
    let bind: SocketAddr = if ip.is_ipv6() {
        "[::]:0".parse().expect("literal")
    } else {
        "0.0.0.0:0".parse().expect("literal")
    };
    let Ok(sock) = UdpSocket::bind(bind) else {
        return fail(out, "ソケットを開けません");
    };
    if sock.connect((ip, 53)).is_err() {
        return fail(out, "経路がありません");
    }
    let started = Instant::now();
    if sock.send(&packet).is_err() {
        return fail(out, "送信できません");
    }
    let mut buf = [0u8; 4096];
    loop {
        let left = timeout.saturating_sub(started.elapsed());
        if left.is_zero() || sock.set_read_timeout(Some(left)).is_err() {
            return fail(out, "タイムアウト");
        }
        match sock.recv(&mut buf) {
            Ok(n) => {
                // Ignore stray datagrams; only our id answers this query.
                if let Some(m) = parse_message(&buf[..n]).filter(|m| m.id == id) {
                    out.time = Some(started.elapsed().as_secs_f64() * 1000.0);
                    out.response = Some(m);
                    return out;
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::ConnectionRefused => {
                return fail(out, "拒否されました");
            }
            Err(_) => return fail(out, "タイムアウト"),
        }
    }
}

// MARK: resolver comparison

/// A resolver to compare: a display name and its address.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Resolver {
    pub name: String,
    pub address: String,
    /// One of the Mac's own resolvers (from the network settings).
    pub system: bool,
}

impl Resolver {
    pub fn new(name: &str, address: &str, system: bool) -> Self {
        Resolver {
            name: name.to_owned(),
            address: address.to_owned(),
            system,
        }
    }
}

/// Well-known public resolvers.
pub fn public_resolvers() -> Vec<Resolver> {
    vec![
        Resolver::new("Cloudflare", "1.1.1.1", false),
        Resolver::new("Google", "8.8.8.8", false),
        Resolver::new("Quad9", "9.9.9.9", false),
        Resolver::new("OpenDNS", "208.67.222.222", false),
    ]
}

/// The Mac's DNS servers followed by the public ones, without duplicates.
pub fn resolvers(system: &[String]) -> Vec<Resolver> {
    let mut list: Vec<Resolver> = system
        .iter()
        .map(|a| Resolver::new("システム", a, true))
        .collect();
    for r in public_resolvers() {
        if !list.iter().any(|l| l.address == r.address) {
            list.push(r);
        }
    }
    list
}

/// Names timed in the comparison: popular sites, so answers usually come from cache as they
/// would in everyday browsing.
pub const BENCH_NAMES: [&str; 8] = [
    "www.apple.com",
    "www.google.com",
    "www.youtube.com",
    "www.amazon.co.jp",
    "www.yahoo.co.jp",
    "github.com",
    "www.wikipedia.org",
    "www.microsoft.com",
];

/// One resolver's timings in a comparison.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ResolverScore {
    pub resolver: Resolver,
    /// Answer times in ms of the queries that were answered.
    pub times: Vec<f64>,
    pub failures: usize,
}

/// The `p`-th percentile (0…100) of `values` by nearest rank.
pub fn percentile(values: &[f64], p: f64) -> Option<f64> {
    if values.is_empty() {
        return None;
    }
    let mut v = values.to_vec();
    v.sort_by(f64::total_cmp);
    let rank = ((p / 100.0) * v.len() as f64).ceil() as usize;
    Some(v[rank.clamp(1, v.len()) - 1])
}

impl ResolverScore {
    pub fn median(&self) -> Option<f64> {
        percentile(&self.times, 50.0)
    }

    pub fn p95(&self) -> Option<f64> {
        percentile(&self.times, 95.0)
    }
}

/// Times every resolver on every name in `names` (`rounds` times each), resolvers in parallel.
pub fn compare(resolvers: &[Resolver], names: &[&str], rounds: usize) -> Vec<ResolverScore> {
    std::thread::scope(|s| {
        let handles: Vec<_> = resolvers
            .iter()
            .map(|r| {
                s.spawn(move || {
                    let mut score = ResolverScore {
                        resolver: r.clone(),
                        times: Vec::new(),
                        failures: 0,
                    };
                    for _ in 0..rounds {
                        for n in names {
                            let l = query(&r.address, n, 1, Duration::from_secs(2));
                            match l.time.filter(|_| l.response.is_some()) {
                                Some(t) => score.times.push(t),
                                None => score.failures += 1,
                            }
                        }
                    }
                    score
                })
            })
            .collect();
        handles.into_iter().filter_map(|h| h.join().ok()).collect()
    })
}

// MARK: integrity

/// Names whose addresses never change: the resolvers' own anycast addresses.
pub const STABLE_NAMES: [(&str, &[&str]); 2] = [
    ("one.one.one.one", &["1.0.0.1", "1.1.1.1"]),
    ("dns.google", &["8.8.4.4", "8.8.8.8"]),
];

/// Something wrong with a resolver's answers.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum Finding {
    /// A name that doesn't exist got an address: the resolver redirects typos (ISP ads, a
    /// captive portal, or tampering).
    NxRedirect {
        resolver: Resolver,
        addresses: Vec<String>,
    },
    /// A name with fixed addresses resolved elsewhere.
    Rewritten {
        resolver: Resolver,
        name: String,
        addresses: Vec<String>,
        expected: Vec<String>,
    },
}

impl Finding {
    pub fn resolver(&self) -> &Resolver {
        match self {
            Finding::NxRedirect { resolver, .. } | Finding::Rewritten { resolver, .. } => resolver,
        }
    }

    pub fn title(&self) -> String {
        match self {
            Finding::NxRedirect { resolver, .. } => {
                format!("DNS {} が存在しない名前に応答しています", resolver.address)
            }
            Finding::Rewritten { resolver, name, .. } => {
                format!(
                    "DNS {} の {name} の応答が書き換えられています",
                    resolver.address
                )
            }
        }
    }

    pub fn detail(&self) -> String {
        match self {
            Finding::NxRedirect { addresses, .. } => format!(
                "存在しない名前に {} を返しました。プロバイダーの広告ページへの誘導、キャプティブポータル、または DNS の改ざんの可能性があります。",
                addresses.join(", ")
            ),
            Finding::Rewritten {
                addresses,
                expected,
                ..
            } => format!(
                "{} が返りました（正しくは {}）。DNS の改ざんやフィルタリングの可能性があります。",
                addresses.join(", "),
                expected.join(", ")
            ),
        }
    }
}

/// A random label under `.com` that is all but certain not to exist.
pub fn nonexistent_name() -> String {
    let mut x = u64::from(message_id()) << 32 | u64::from(std::process::id());
    x ^= std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos() as u64)
        .unwrap_or(0);
    let label: String = (0..16)
        .map(|i| {
            let v = ((x >> (i * 4)) & 0xf) as u8;
            (b'a' + v) as char
        })
        .collect();
    format!("n4n-{label}-nx.com")
}

/// Judges one resolver's answers to the integrity queries.
pub fn judge(resolver: &Resolver, nx: &Lookup, stable: &[(&str, &[&str], Lookup)]) -> Vec<Finding> {
    let mut out = Vec::new();
    if nx.response.as_ref().is_some_and(|m| m.rcode == 0) && !nx.addresses().is_empty() {
        out.push(Finding::NxRedirect {
            resolver: resolver.clone(),
            addresses: nx.addresses(),
        });
    }
    for (name, expected, l) in stable {
        let got = l.addresses();
        if l.ok() && !got.is_empty() && got.iter().any(|a| !expected.contains(&a.as_str())) {
            out.push(Finding::Rewritten {
                resolver: resolver.clone(),
                name: (*name).to_owned(),
                addresses: got,
                expected: expected.iter().map(|s| (*s).to_owned()).collect(),
            });
        }
    }
    out
}

/// Asks every resolver for a name that doesn't exist and for the stable names.
pub fn check_integrity(resolvers: &[Resolver]) -> Vec<Finding> {
    let nx_name = nonexistent_name();
    std::thread::scope(|s| {
        let handles: Vec<_> = resolvers
            .iter()
            .map(|r| {
                let nx_name = nx_name.as_str();
                s.spawn(move || {
                    let t = Duration::from_secs(3);
                    let nx = query(&r.address, nx_name, 1, t);
                    let stable: Vec<(&str, &[&str], Lookup)> = STABLE_NAMES
                        .iter()
                        .map(|(n, e)| (*n, *e, query(&r.address, n, 1, t)))
                        .collect();
                    judge(r, &nx, &stable)
                })
            })
            .collect();
        handles
            .into_iter()
            .filter_map(|h| h.join().ok())
            .flatten()
            .collect()
    })
}

/// Answers that differ between resolvers for one name: each distinct address set and who gave it.
/// Big sites answer differently by location (CDNs), so this is shown, not alarmed.
pub fn differences(lookups: &[Lookup]) -> Vec<(Vec<String>, Vec<String>)> {
    let mut groups: Vec<(Vec<String>, Vec<String>)> = Vec::new();
    for l in lookups.iter().filter(|l| l.ok()) {
        let a = l.addresses();
        match groups.iter_mut().find(|(set, _)| *set == a) {
            Some((_, who)) => who.push(l.server.clone()),
            None => groups.push((a, vec![l.server.clone()])),
        }
    }
    if groups.len() > 1 { groups } else { Vec::new() }
}

// MARK: encrypted DNS

/// Whether `profiles show` lists an encrypted-DNS payload (`com.apple.dnsSettings.managed`),
/// and its servers when the profile names them.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct EncryptedDns {
    pub profile: bool,
    /// Profile names carrying the payload.
    pub profiles: Vec<String>,
}

pub fn parse_encrypted_dns(profiles_show: &str) -> EncryptedDns {
    let mut out = EncryptedDns::default();
    let mut current_name: Option<String> = None;
    for line in profiles_show.lines() {
        let l = line.trim();
        if let Some(rest) = l.split("attribute: name: ").nth(1) {
            current_name = Some(rest.trim().to_owned());
        }
        if l.contains("type") && l.contains("com.apple.dnsSettings.managed") {
            out.profile = true;
            if let Some(n) = &current_name
                && !out.profiles.contains(n)
            {
                out.profiles.push(n.clone());
            }
        }
    }
    out
}

/// Reads the configuration profiles for an encrypted-DNS (DoH / DoT) payload.
pub fn encrypted_dns() -> EncryptedDns {
    cmd::stdout(
        "/usr/bin/profiles",
        &["show", "-type", "configuration"],
        Duration::from_secs(10),
    )
    .map(|o| parse_encrypted_dns(&o))
    .unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A response to `example.com A` with a compressed CNAME and an A record.
    fn sample_response() -> Vec<u8> {
        let mut m = build_query(0xbeef, "www.example.com", 1).unwrap();
        m[2] = 0x81;
        m[3] = 0x80; // QR RD RA, NOERROR
        m[7] = 2; // two answers
        // www.example.com CNAME example.com (pointer to offset 16: "example.com")
        m.extend_from_slice(&[0xc0, 12, 0, 5, 0, 1, 0, 0, 0x0e, 0x10, 0, 2, 0xc0, 16]);
        // example.com A 93.184.215.14, TTL 300
        m.extend_from_slice(&[0xc0, 16, 0, 1, 0, 1, 0, 0, 1, 0x2c, 0, 4, 93, 184, 215, 14]);
        m
    }

    #[test]
    fn builds_queries() {
        let q = build_query(0x1234, "example.com.", 28).unwrap();
        assert_eq!(&q[..4], &[0x12, 0x34, 0x01, 0x00]);
        assert_eq!(&q[12..25], b"\x07example\x03com\x00");
        assert_eq!(&q[25..], &[0, 28, 0, 1]);
        assert!(build_query(1, "a..b", 1).is_none());
        assert!(build_query(1, &"x".repeat(64), 1).is_none());
        assert_eq!(build_query(1, ".", 2).unwrap()[12], 0);
    }

    #[test]
    fn parses_answers_with_compression() {
        let m = parse_message(&sample_response()).unwrap();
        assert_eq!((m.id, m.rcode, m.truncated), (0xbeef, 0, false));
        assert_eq!(m.answers.len(), 2);
        assert_eq!(m.answers[0].name, "www.example.com");
        assert_eq!(m.answers[0].type_name(), "CNAME");
        assert_eq!(m.answers[0].data, "example.com");
        assert_eq!(m.answers[0].ttl, 3600);
        assert_eq!(m.answers[1].data, "93.184.215.14");
        assert_eq!(m.answers[1].ttl, 300);
        // A query is not a response; a truncated message doesn't parse.
        assert!(parse_message(&build_query(1, "a.b", 1).unwrap()).is_none());
        let r = sample_response();
        assert!(parse_message(&r[..r.len() - 3]).is_none());
    }

    #[test]
    fn parses_mx_txt_and_aaaa() {
        let mut m = build_query(7, "x.jp", 15).unwrap();
        m[2] = 0x81;
        m[3] = 0x83; // NXDOMAIN flag set to check rcode
        m[7] = 3;
        m.extend_from_slice(&[0xc0, 12, 0, 15, 0, 1, 0, 0, 0, 60, 0, 4, 0, 10, 0xc0, 12]);
        m.extend_from_slice(&[
            0xc0, 12, 0, 16, 0, 1, 0, 0, 0, 60, 0, 7, 2, b'h', b'i', 3, b'y', b'o', b'u',
        ]);
        m.extend_from_slice(&[0xc0, 12, 0, 28, 0, 1, 0, 0, 0, 60, 0, 16]);
        m.extend_from_slice(&[0x20, 1, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
        let p = parse_message(&m).unwrap();
        assert_eq!(rcode_name(p.rcode), "NXDOMAIN");
        assert_eq!(p.answers[0].data, "10 x.jp");
        assert_eq!(p.answers[1].data, "\"hi\" \"you\"");
        assert_eq!(p.answers[2].data, "2001:db8::1");
    }

    #[test]
    fn pointer_loops_do_not_hang() {
        let mut m = build_query(7, "a", 1).unwrap();
        m[2] = 0x81;
        m[7] = 1;
        let at = m.len();
        m.extend_from_slice(&[0xc0, at as u8, 0, 1, 0, 1, 0, 0, 0, 1, 0, 4, 1, 2, 3, 4]);
        assert!(parse_message(&m).is_none());
    }

    #[test]
    fn percentiles_and_scores() {
        let v = [5.0, 1.0, 3.0, 2.0, 4.0];
        assert_eq!(percentile(&v, 50.0), Some(3.0));
        assert_eq!(percentile(&v, 95.0), Some(5.0));
        assert_eq!(percentile(&[], 50.0), None);
        let list = resolvers(&["192.168.1.1".into(), "1.1.1.1".into()]);
        assert_eq!(list[0].name, "システム");
        assert!(list[1].system);
        assert_eq!(list.iter().filter(|r| r.address == "1.1.1.1").count(), 1);
    }

    fn lookup(server: &str, rcode: u8, addrs: &[&str]) -> Lookup {
        Lookup {
            server: server.into(),
            name: "n".into(),
            qtype: 1,
            time: Some(1.0),
            response: Some(Message {
                rcode,
                answers: addrs
                    .iter()
                    .map(|a| Record {
                        name: "n".into(),
                        rtype: 1,
                        ttl: 1,
                        data: (*a).into(),
                    })
                    .collect(),
                ..Default::default()
            }),
            error: None,
        }
    }

    #[test]
    fn spots_redirects_and_rewrites() {
        let r = Resolver::new("ISP", "192.168.1.1", true);
        let clean = judge(
            &r,
            &lookup("x", 3, &[]),
            &[(
                "dns.google",
                &["8.8.4.4", "8.8.8.8"],
                lookup("x", 0, &["8.8.8.8"]),
            )],
        );
        assert!(clean.is_empty());
        let bad = judge(
            &r,
            &lookup("x", 0, &["10.0.0.1"]),
            &[(
                "dns.google",
                &["8.8.4.4", "8.8.8.8"],
                lookup("x", 0, &["10.0.0.2"]),
            )],
        );
        assert_eq!(bad.len(), 2);
        assert!(matches!(bad[0], Finding::NxRedirect { .. }));
        assert!(bad[1].title().contains("dns.google"));
        assert!(bad[1].detail().contains("10.0.0.2"));
    }

    #[test]
    fn groups_differing_answers() {
        let same = [lookup("a", 0, &["1.2.3.4"]), lookup("b", 0, &["1.2.3.4"])];
        assert!(differences(&same).is_empty());
        let diff = [
            lookup("a", 0, &["1.2.3.4"]),
            lookup("b", 0, &["5.6.7.8"]),
            lookup("c", 0, &["1.2.3.4"]),
            lookup("d", 2, &[]),
        ];
        let g = differences(&diff);
        assert_eq!(g.len(), 2);
        assert_eq!(g[0].1, ["a", "c"]);
    }

    #[test]
    fn finds_encrypted_dns_profiles() {
        let out = "ape[1] attribute: name: Cloudflare DoH\nape[1]            payload[1] type\t\t\t= com.apple.dnsSettings.managed\nape[2] attribute: name: Other\nape[2]            payload[1] type\t\t\t= com.apple.wifi.managed\n";
        let e = parse_encrypted_dns(out);
        assert!(e.profile);
        assert_eq!(e.profiles, ["Cloudflare DoH"]);
        assert!(!parse_encrypted_dns("").profile);
    }

    #[test]
    #[ignore = "queries public resolvers"]
    fn live_queries() {
        let l = query("1.1.1.1", "www.apple.com", 1, Duration::from_secs(3));
        println!("{l:#?}");
        assert!(l.ok() && !l.addresses().is_empty());
        let scores = compare(&public_resolvers(), &BENCH_NAMES[..3], 1);
        for s in &scores {
            println!("{} {:?} {:?}", s.resolver.address, s.median(), s.p95());
        }
        println!("{:?}", check_integrity(&public_resolvers()));
    }
}
