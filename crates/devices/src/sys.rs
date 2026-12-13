//! Small blocking network primitives shared by the scanner, the probes and the inspector:
//! ping, the ARP table, TCP/UDP exchanges with deadlines, reverse DNS, a minimal HTTP client
//! and a bounded parallel map.

use net4nalyzer_common::cmd;
use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpStream, UdpSocket};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::mpsc;
use std::time::{Duration, Instant};

// ---------------------------------------------------------------------------------------------
// Parallelism
// ---------------------------------------------------------------------------------------------

/// Runs `f` over `items` on at most `workers` threads and returns the results in input order.
/// `on_done(finished, total)` runs on the calling thread after every finished item.
pub fn par_map<T, R, F>(
    items: Vec<T>,
    workers: usize,
    f: F,
    on_done: &mut dyn FnMut(usize, usize),
) -> Vec<R>
where
    T: Send,
    R: Send,
    F: Fn(T) -> R + Sync,
{
    let total = items.len();
    if total == 0 {
        return Vec::new();
    }
    let queue: Vec<std::sync::Mutex<Option<T>>> = items
        .into_iter()
        .map(|t| std::sync::Mutex::new(Some(t)))
        .collect();
    let next = AtomicUsize::new(0);
    let (tx, rx) = mpsc::channel::<(usize, R)>();
    let mut results: Vec<Option<R>> = (0..total).map(|_| None).collect();
    std::thread::scope(|scope| {
        for _ in 0..workers.clamp(1, total) {
            let tx = tx.clone();
            let (queue, next, f) = (&queue, &next, &f);
            scope.spawn(move || {
                loop {
                    let i = next.fetch_add(1, Ordering::Relaxed);
                    if i >= queue.len() {
                        break;
                    }
                    let item = queue[i].lock().ok().and_then(|mut g| g.take());
                    if let Some(item) = item
                        && tx.send((i, f(item))).is_err()
                    {
                        break;
                    }
                }
            });
        }
        drop(tx);
        let mut done = 0;
        for (i, r) in rx {
            results[i] = Some(r);
            done += 1;
            on_done(done, total);
        }
    });
    results.into_iter().flatten().collect()
}

// ---------------------------------------------------------------------------------------------
// Ping
// ---------------------------------------------------------------------------------------------

/// One ICMP echo reply.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct PingReply {
    /// Round-trip time in milliseconds.
    pub rtt: f64,
    pub ttl: Option<u8>,
}

/// Parses the first reply line of `ping`: "64 bytes from 192.0.2.1: icmp_seq=0 ttl=64 time=0.670 ms".
pub fn parse_ping(output: &str) -> Option<PingReply> {
    let rtt: f64 = field_after(output, "time=")?.parse().ok()?;
    let ttl = field_after(output, "ttl=").and_then(|t| t.parse().ok());
    Some(PingReply { rtt, ttl })
}

fn field_after<'a>(text: &'a str, key: &str) -> Option<&'a str> {
    let rest = &text[text.find(key)? + key.len()..];
    let end = rest
        .find(|c: char| !(c.is_ascii_digit() || c == '.'))
        .unwrap_or(rest.len());
    (end > 0).then(|| &rest[..end])
}

/// One echo request with a one second wait (`ping -c 1 -t 1`). `None` when the host does not answer.
pub fn ping(ip: &str) -> Option<PingReply> {
    let out = cmd::run(
        "/sbin/ping",
        &["-n", "-c", "1", "-t", "1", ip],
        Duration::from_secs(3),
    )
    .ok()?;
    parse_ping(&out.stdout)
}

// ---------------------------------------------------------------------------------------------
// ARP
// ---------------------------------------------------------------------------------------------

/// Parses `arp -an` ("? (192.0.2.1) at a:b:c:d:e:f on en0 ifscope [ethernet]") into IP → MAC,
/// skipping incomplete entries, broadcast, multicast, link-local and the OS-masked placeholder.
/// With `interface`, only entries learned on it.
pub fn parse_arp(output: &str, interface: Option<&str>) -> HashMap<String, String> {
    let mut table = HashMap::new();
    for line in output.lines() {
        let parts: Vec<&str> = line.split_whitespace().collect();
        if parts.len() < 6 || parts[2] != "at" {
            continue;
        }
        let (Some(open), Some(close)) = (parts[1].find('('), parts[1].find(')')) else {
            continue;
        };
        if close <= open {
            continue;
        }
        let ip = &parts[1][open + 1..close];
        if interface.is_some_and(|i| parts[5] != i) {
            continue;
        }
        if ip.starts_with("224.") || ip.starts_with("169.254.") || parts[3] == "ff:ff:ff:ff:ff:ff" {
            continue;
        }
        // `arp` prints "a:b:c" without zero padding; `normalize` also drops "(incomplete)" and the masked MAC.
        if let Some(mac) = crate::mac::normalize(parts[3]) {
            table.insert(ip.to_owned(), mac);
        }
    }
    table
}

/// The system ARP cache (`arp -an`). macOS may hide it, in which case this is empty.
pub fn arp_table(interface: Option<&str>) -> HashMap<String, String> {
    cmd::stdout("/usr/sbin/arp", &["-an"], Duration::from_secs(5))
        .map(|o| parse_arp(&o, interface))
        .unwrap_or_default()
}

// ---------------------------------------------------------------------------------------------
// TCP / UDP
// ---------------------------------------------------------------------------------------------

pub fn socket_addr(ip: &str, port: u16) -> Option<SocketAddr> {
    ip.parse::<Ipv4Addr>()
        .ok()
        .map(|a| SocketAddr::new(IpAddr::V4(a), port))
}

/// Connects with a deadline.
pub fn tcp_connect(ip: &str, port: u16, timeout: Duration) -> Option<TcpStream> {
    TcpStream::connect_timeout(&socket_addr(ip, port)?, timeout).ok()
}

/// True if a TCP connection to `ip:port` succeeds within `timeout`.
pub fn is_port_open(ip: &str, port: u16, timeout: Duration) -> bool {
    tcp_connect(ip, port, timeout).is_some()
}

/// Which of `ports` accept a connection, probed in parallel. Sorted ascending.
pub fn open_ports(ip: &str, ports: &[u16], timeout: Duration) -> Vec<u16> {
    let mut open: Vec<u16> = par_map(
        ports.to_vec(),
        ports.len().min(64),
        |p| is_port_open(ip, p, timeout).then_some(p),
        &mut |_, _| {},
    )
    .into_iter()
    .flatten()
    .collect();
    open.sort_unstable();
    open
}

/// Connects, optionally sends, and returns whatever arrives first (up to 1 KB) within `timeout` overall.
pub fn tcp_read(ip: &str, port: u16, send: Option<&[u8]>, timeout: Duration) -> Option<Vec<u8>> {
    let deadline = Instant::now() + timeout;
    let mut stream = tcp_connect(ip, port, timeout)?;
    if let Some(data) = send {
        stream.set_write_timeout(Some(timeout)).ok()?;
        stream.write_all(data).ok()?;
    }
    let left = deadline
        .saturating_duration_since(Instant::now())
        .max(Duration::from_millis(50));
    stream.set_read_timeout(Some(left)).ok()?;
    let mut buf = [0u8; 1024];
    match stream.read(&mut buf) {
        Ok(n) if n > 0 => Some(buf[..n].to_vec()),
        _ => None,
    }
}

/// Sends one datagram and returns the first reply from that host, or `None` on timeout.
pub fn udp_exchange(packet: &[u8], ip: &str, port: u16, timeout: Duration) -> Option<Vec<u8>> {
    let dest = socket_addr(ip, port)?;
    let socket = UdpSocket::bind("0.0.0.0:0").ok()?;
    socket.send_to(packet, dest).ok()?;
    let deadline = Instant::now() + timeout;
    let mut buf = [0u8; 2048];
    loop {
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return None;
        }
        socket.set_read_timeout(Some(left)).ok()?;
        match socket.recv_from(&mut buf) {
            Ok((n, from)) if from.ip() == dest.ip() && n > 0 => return Some(buf[..n].to_vec()),
            Ok(_) => continue,
            Err(_) => return None,
        }
    }
}

// ---------------------------------------------------------------------------------------------
// Reverse DNS
// ---------------------------------------------------------------------------------------------

/// Reverse DNS name of an IPv4 address with a deadline (the resolver itself has none).
/// Common local suffixes (".local", ".lan", ".home", ".localdomain") are removed.
pub fn reverse_lookup(ip: &str, timeout: Duration) -> Option<String> {
    let addr: Ipv4Addr = ip.parse().ok()?;
    let (tx, rx) = mpsc::channel();
    std::thread::spawn(move || {
        let _ = tx.send(getnameinfo_v4(addr));
    });
    let name = rx.recv_timeout(timeout).ok().flatten()?;
    let name = strip_local_suffix(&name);
    (name != ip).then_some(name)
}

/// Removes ".local", ".lan", ".home" or ".localdomain" from a host name.
pub fn strip_local_suffix(name: &str) -> String {
    for suffix in [".local", ".lan", ".home", ".localdomain"] {
        if let Some(stripped) = name.strip_suffix(suffix) {
            return stripped.to_owned();
        }
    }
    name.to_owned()
}

fn getnameinfo_v4(addr: Ipv4Addr) -> Option<String> {
    // SAFETY: zeroed sockaddr_in is a valid initial value; we then fill the fields getnameinfo reads.
    let mut sin: libc::sockaddr_in = unsafe { std::mem::zeroed() };
    sin.sin_len = std::mem::size_of::<libc::sockaddr_in>() as u8;
    sin.sin_family = libc::AF_INET as libc::sa_family_t;
    sin.sin_addr.s_addr = u32::from(addr).to_be();
    let mut host = [0 as libc::c_char; libc::NI_MAXHOST as usize];
    // SAFETY: `sin` and `host` outlive the call and the lengths passed match them.
    let rc = unsafe {
        libc::getnameinfo(
            &sin as *const libc::sockaddr_in as *const libc::sockaddr,
            std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t,
            host.as_mut_ptr(),
            host.len() as libc::socklen_t,
            std::ptr::null_mut(),
            0,
            libc::NI_NAMEREQD,
        )
    };
    if rc != 0 {
        return None;
    }
    // SAFETY: on success getnameinfo wrote a NUL-terminated string into `host`.
    Some(
        unsafe { std::ffi::CStr::from_ptr(host.as_ptr()) }
            .to_string_lossy()
            .into_owned(),
    )
}

// ---------------------------------------------------------------------------------------------
// Minimal HTTP client (plain HTTP/1.0, never follows redirects)
// ---------------------------------------------------------------------------------------------

/// A parsed HTTP response.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct HttpResponse {
    pub status: u16,
    /// Header names lowercased.
    pub headers: Vec<(String, String)>,
    /// Up to `max_body` bytes.
    pub body: Vec<u8>,
}

impl HttpResponse {
    pub fn header(&self, name: &str) -> Option<&str> {
        let name = name.to_ascii_lowercase();
        self.headers
            .iter()
            .find(|(k, _)| *k == name)
            .map(|(_, v)| v.as_str())
    }
}

/// Parses a raw HTTP response (status line, headers, body).
pub fn parse_http_response(raw: &[u8]) -> Option<HttpResponse> {
    let split = raw.windows(4).position(|w| w == b"\r\n\r\n");
    let (head, body) = match split {
        Some(i) => (&raw[..i], &raw[i + 4..]),
        None => (raw, &raw[raw.len()..]),
    };
    let head = String::from_utf8_lossy(head);
    let mut lines = head.lines();
    let status = lines.next()?.split_whitespace().nth(1)?.parse().ok()?;
    let headers = lines
        .filter_map(|l| l.split_once(':'))
        .map(|(k, v)| (k.trim().to_ascii_lowercase(), v.trim().to_owned()))
        .collect();
    Some(HttpResponse {
        status,
        headers,
        body: body.to_vec(),
    })
}

/// One plain-HTTP request to `ip:port`. `timeout` covers connecting and each read; at most `max_body` bytes are kept.
pub fn http_request(
    method: &str,
    ip: &str,
    port: u16,
    path: &str,
    timeout: Duration,
    max_body: usize,
) -> Option<HttpResponse> {
    http_send(method, ip, port, path, &[], &[], timeout, max_body)
}

/// Like [`http_request`], with extra headers and a body (`Content-Length` is added when there is one).
#[allow(clippy::too_many_arguments)]
pub fn http_send(
    method: &str,
    ip: &str,
    port: u16,
    path: &str,
    headers: &[(&str, &str)],
    body: &[u8],
    timeout: Duration,
    max_body: usize,
) -> Option<HttpResponse> {
    let deadline = Instant::now() + timeout * 2;
    let mut stream = tcp_connect(ip, port, timeout)?;
    stream.set_write_timeout(Some(timeout)).ok()?;
    let mut request = format!(
        "{method} {path} HTTP/1.0\r\nHost: {ip}:{port}\r\nUser-Agent: Net4nalyzer\r\nAccept: */*\r\nConnection: close\r\n"
    );
    for (k, v) in headers {
        request.push_str(&format!("{k}: {v}\r\n"));
    }
    if !body.is_empty() {
        request.push_str(&format!("Content-Length: {}\r\n", body.len()));
    }
    request.push_str("\r\n");
    let mut bytes = request.into_bytes();
    bytes.extend_from_slice(body);
    stream.write_all(&bytes).ok()?;
    let mut raw = Vec::new();
    let mut buf = [0u8; 4096];
    while raw.len() < max_body + 16_384 && Instant::now() < deadline {
        stream.set_read_timeout(Some(timeout)).ok()?;
        match stream.read(&mut buf) {
            Ok(0) | Err(_) => break,
            Ok(n) => raw.extend_from_slice(&buf[..n]),
        }
    }
    let mut response = parse_http_response(&raw)?;
    response.body.truncate(max_body);
    Some(response)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_ping_reply() {
        let out = "PING 192.0.2.1 (192.0.2.1): 56 data bytes\n64 bytes from 192.0.2.1: icmp_seq=0 ttl=64 time=0.670 ms\n\n--- 192.0.2.1 ping statistics ---\n1 packets transmitted, 1 packets received, 0.0% packet loss\nround-trip min/avg/max/stddev = 0.670/0.670/0.670/0.000 ms\n";
        assert_eq!(
            parse_ping(out),
            Some(PingReply {
                rtt: 0.670,
                ttl: Some(64)
            })
        );
        let timeout = "PING 192.0.2.250 (192.0.2.250): 56 data bytes\n\n--- 192.0.2.250 ping statistics ---\n1 packets transmitted, 0 packets received, 100.0% packet loss\n";
        assert_eq!(parse_ping(timeout), None);
        assert_eq!(
            parse_ping("64 bytes from 192.0.2.7: icmp_seq=0 ttl=255 time=12 ms").map(|p| p.ttl),
            Some(Some(255))
        );
    }

    #[test]
    fn parses_arp_output() {
        let out = "? (192.0.2.1) at 2:0:5e:0:53:1 on en0 ifscope [ethernet]\n\
? (192.0.2.20) at 2:0:5e:a:b:c on en0 ifscope [ethernet]\n\
? (192.0.2.30) at (incomplete) on en0 ifscope [ethernet]\n\
? (192.0.2.255) at ff:ff:ff:ff:ff:ff on en0 ifscope [ethernet]\n\
? (224.0.0.251) at 1:0:5e:0:0:fb on en0 ifscope permanent [ethernet]\n\
? (169.254.1.1) at 2:0:5e:0:0:1 on en0 ifscope [ethernet]\n\
? (192.0.2.40) at 2:0:0:0:0:0 on en0 ifscope [ethernet]\n\
? (198.51.100.7) at 2:0:5e:0:53:99 on en1 ifscope [ethernet]\n";
        let all = parse_arp(out, None);
        assert_eq!(all.len(), 3);
        assert_eq!(all["192.0.2.1"], "02:00:5e:00:53:01");
        assert_eq!(all["192.0.2.20"], "02:00:5e:0a:0b:0c");
        let en1 = parse_arp(out, Some("en1"));
        assert_eq!(en1.len(), 1);
        assert_eq!(en1["198.51.100.7"], "02:00:5e:00:53:99");
    }

    #[test]
    fn parses_http_response() {
        let raw = b"HTTP/1.1 301 Moved Permanently\r\nServer: lighttpd/1.4.59\r\nLocation: https://192.0.2.1/\r\n\r\n<html>";
        let r = parse_http_response(raw).unwrap();
        assert_eq!(r.status, 301);
        assert_eq!(r.header("server"), Some("lighttpd/1.4.59"));
        assert_eq!(r.header("Location"), Some("https://192.0.2.1/"));
        assert_eq!(r.body, b"<html>");
        assert_eq!(parse_http_response(b"garbage"), None);
    }

    #[test]
    fn strips_local_suffixes() {
        assert_eq!(strip_local_suffix("printer.local"), "printer");
        assert_eq!(strip_local_suffix("nas.lan"), "nas");
        assert_eq!(strip_local_suffix("host.example.net"), "host.example.net");
    }

    #[test]
    fn par_map_keeps_order_and_reports_progress() {
        let mut seen = Vec::new();
        let out = par_map((0..20).collect(), 4, |n: u32| n * 2, &mut |d, t| {
            seen.push((d, t))
        });
        assert_eq!(out, (0..20).map(|n| n * 2).collect::<Vec<_>>());
        assert_eq!(seen.last(), Some(&(20, 20)));
        assert_eq!(seen.len(), 20);
        assert!(par_map(Vec::<u8>::new(), 4, |n| n, &mut |_, _| {}).is_empty());
    }

    #[test]
    fn talks_to_a_local_http_and_tcp_server() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        std::thread::spawn(move || {
            for stream in listener.incoming().flatten().take(3) {
                let mut s = stream;
                let mut buf = [0u8; 512];
                let n = s.read(&mut buf).unwrap_or(0);
                if n == 0 || !buf.starts_with(b"HEAD") && !buf.starts_with(b"GET") {
                    let _ = s.write_all(b"SSH-2.0-test_1.0\r\n");
                } else {
                    let _ =
                        s.write_all(b"HTTP/1.0 200 OK\r\nServer: testd\r\n\r\n<title>Hi</title>");
                }
            }
        });
        let r = http_request("GET", "127.0.0.1", port, "/", Duration::from_secs(2), 1000).unwrap();
        assert_eq!((r.status, r.header("server")), (200, Some("testd")));
        assert!(is_port_open("127.0.0.1", port, Duration::from_secs(1)));
        assert_eq!(
            open_ports("127.0.0.1", &[port], Duration::from_secs(1)),
            vec![port]
        );
    }
}
