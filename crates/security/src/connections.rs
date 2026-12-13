//! Listening ports and live connections from `nettop` (which, unlike `lsof`, sees other users'
//! and root processes), and the events they raise: inbound connections from outside, newly opened
//! listening ports, unsigned programs talking to the internet, suspicious ports.

use crate::events::{EventKind, SecurityEvent, Severity};
use crate::scope::{AddressScope, port_name, remote_access_name, suspicious_name};
use crate::signing::{self, SigningStatus};
use net4nalyzer_common::{cmd, store};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeSet, HashMap, HashSet};
use std::time::Duration;

const BASELINE_FILE: &str = "known-listeners.json";

/// A socket waiting for connections.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct Listener {
    /// `tcp4`, `tcp6`, `udp4` or `udp6`.
    pub proto: String,
    /// Bind address; `*` means every interface.
    pub address: String,
    pub port: u16,
    pub process: String,
    pub pid: i32,
    pub signing: SigningStatus,
    pub path: Option<String>,
}

impl Listener {
    pub fn id(&self) -> String {
        format!("{}|{}|{}|{}", self.proto, self.address, self.port, self.pid)
    }

    /// Reachable from other machines (not bound to loopback only).
    pub fn is_exposed(&self) -> bool {
        AddressScope::of(&self.address) != AddressScope::Loopback || self.address == "*"
    }

    pub fn is_tcp(&self) -> bool {
        self.proto.starts_with("tcp")
    }

    pub fn service(&self) -> Option<&'static str> {
        port_name(self.port)
    }

    /// "すべてのインターフェース", "この Mac のみ", or the address.
    pub fn bind_label(&self) -> String {
        if self.address == "*" {
            "すべてのインターフェース".to_owned()
        } else if AddressScope::of(&self.address) == AddressScope::Loopback {
            "この Mac のみ".to_owned()
        } else {
            self.address.clone()
        }
    }
}

/// An established (or connecting) flow.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct NetConnection {
    pub proto: String,
    pub local_address: String,
    pub local_port: u16,
    pub remote_address: String,
    pub remote_port: u16,
    /// nettop's TCP state: `Established`, `SynSent`, `TimeWait`…; empty for UDP.
    pub state: String,
    pub process: String,
    pub pid: i32,
    /// Cumulative bytes of this flow as reported by nettop.
    pub bytes_in: f64,
    pub bytes_out: f64,
    /// The local port is one of our listening ports.
    pub inbound: bool,
    pub signing: SigningStatus,
    pub path: Option<String>,
}

impl NetConnection {
    pub fn id(&self) -> String {
        format!(
            "{}|{}|{}|{}|{}|{}",
            self.proto,
            self.local_address,
            self.local_port,
            self.remote_address,
            self.remote_port,
            self.pid
        )
    }

    pub fn scope(&self) -> AddressScope {
        AddressScope::of(&self.remote_address)
    }

    pub fn service(&self) -> Option<&'static str> {
        port_name(if self.inbound {
            self.local_port
        } else {
            self.remote_port
        })
    }

    /// Outbound to a port used by backdoors, botnets or Tor.
    pub fn is_suspicious_port(&self) -> bool {
        !self.inbound && suspicious_name(self.remote_port).is_some()
    }

    /// Japanese state label (接続中, 接続試行, 着信処理中, 終了処理中, UDP).
    pub fn state_label(&self) -> String {
        match self.state.as_str() {
            "Established" => "接続中".to_owned(),
            "SynSent" => "接続試行".to_owned(),
            "SynReceived" => "着信処理中".to_owned(),
            "CloseWait" | "FinWait1" | "FinWait2" | "TimeWait" | "Closing" | "LastAck" => {
                "終了処理中".to_owned()
            }
            "" => if self.proto.starts_with("udp") {
                "UDP"
            } else {
                "—"
            }
            .to_owned(),
            other => other.to_owned(),
        }
    }
}

/// One poll of `nettop`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ConnectionsSnapshot {
    /// Exposed first, then by port.
    pub listeners: Vec<Listener>,
    /// Inbound first, then internet before LAN before loopback, then by process.
    pub connections: Vec<NetConnection>,
    /// Reverse DNS of internet IPv4 peers resolved so far (value empty when there is no name).
    pub remote_names: HashMap<String, String>,
    /// Unix seconds.
    pub updated_at: f64,
    /// Events raised by this poll (not yet in any [`EventLog`](crate::events::EventLog); push them there).
    pub new_events: Vec<SecurityEvent>,
}

impl ConnectionsSnapshot {
    pub fn exposed_listeners(&self) -> Vec<&Listener> {
        self.listeners.iter().filter(|l| l.is_exposed()).collect()
    }

    /// Connections from other machines to a port of this Mac.
    pub fn inbound_connections(&self) -> Vec<&NetConnection> {
        self.connections
            .iter()
            .filter(|c| c.inbound && c.scope() != AddressScope::Loopback)
            .collect()
    }

    /// Exposed TCP listeners on remote-access / file-sharing ports.
    pub fn remote_access_listeners(&self) -> Vec<&Listener> {
        self.listeners
            .iter()
            .filter(|l| l.is_exposed() && l.is_tcp() && remote_access_name(l.port).is_some())
            .collect()
    }

    /// Reverse-DNS name of a peer address, if one was found.
    pub fn remote_name(&self, ip: &str) -> Option<&str> {
        self.remote_names
            .get(ip)
            .map(String::as_str)
            .filter(|n| !n.is_empty())
    }
}

// MARK: parsing

/// One socket line of `nettop`, with the process it belongs to.
#[derive(Debug, Clone, PartialEq)]
pub struct RawSocket {
    pub proto: String,
    pub local_address: String,
    pub local_port: u16,
    pub remote_address: String,
    pub remote_port: u16,
    pub state: String,
    pub process: String,
    pub pid: i32,
    pub bytes_in: f64,
    pub bytes_out: f64,
}

/// The nettop command line used by the watcher.
const NETTOP_ARGS: [&str; 6] = ["-L", "1", "-n", "-x", "-J", "state,bytes_in,bytes_out"];

/// Parses `nettop -L 1 -n -x -J state,bytes_in,bytes_out`: a process line (`name.pid,,in,out,`)
/// followed by its sockets (`tcp4 192.0.2.2:55565<->203.0.113.9:5223,Established,in,out,`).
/// IPv6 endpoints use `.` before the port.
pub fn parse_nettop(text: &str) -> Vec<RawSocket> {
    let mut out = Vec::new();
    let (mut process, mut pid) = (String::new(), 0i32);
    for line in text.lines() {
        let cols: Vec<&str> = line.split(',').collect();
        let first = cols[0];
        if first.is_empty() {
            continue;
        }
        let is_socket = ["tcp4 ", "tcp6 ", "udp4 ", "udp6 "]
            .iter()
            .any(|p| first.starts_with(p));
        if !is_socket {
            if let Some((name, p)) = first.rsplit_once('.')
                && let Ok(p) = p.parse::<i32>()
            {
                process = name.to_owned();
                pid = p;
            }
            continue;
        }
        let proto = &first[..4];
        let Some((l, r)) = first[5..].split_once("<->") else {
            continue;
        };
        let v6 = proto.ends_with('6');
        let (Some(local), Some(remote)) = (parse_endpoint(l, v6), parse_endpoint(r, v6)) else {
            continue;
        };
        let num = |i: usize| {
            cols.get(i)
                .and_then(|c| c.parse::<f64>().ok())
                .unwrap_or(0.0)
        };
        out.push(RawSocket {
            proto: proto.to_owned(),
            local_address: local.0,
            local_port: local.1,
            remote_address: remote.0,
            remote_port: remote.1,
            state: cols.get(1).copied().unwrap_or("").to_owned(),
            process: process.clone(),
            pid,
            bytes_in: num(2),
            bytes_out: num(3),
        });
    }
    out
}

/// `192.0.2.2:443`, `*:*`, `fe80::1%en0.49152`, `*.*`, `::1.8021` into (address, port). Zone ids are dropped.
pub fn parse_endpoint(s: &str, v6: bool) -> Option<(String, u16)> {
    let sep = s.rfind(if v6 { '.' } else { ':' })?;
    let mut addr = &s[..sep];
    let port = &s[sep + 1..];
    if let Some(pct) = addr.find('%') {
        addr = &addr[..pct];
    }
    let port = if port == "*" {
        0
    } else {
        port.parse().unwrap_or(0)
    };
    Some((addr.to_owned(), port))
}

/// What is known about a process.
#[derive(Debug, Clone, PartialEq)]
pub struct ProcessInfo {
    pub name: String,
    pub path: Option<String>,
    pub signing: SigningStatus,
}

/// Display name for a process: the `.app` bundle name, else the file name, else `fallback`.
pub fn process_display_name(path: Option<&str>, fallback: &str) -> String {
    let Some(path) = path else {
        return fallback.to_owned();
    };
    if let Some(app) = path.split('/').find_map(|c| c.strip_suffix(".app")) {
        return app.to_owned();
    }
    path.rsplit('/')
        .next()
        .filter(|n| !n.is_empty())
        .unwrap_or(fallback)
        .to_owned()
}

/// Splits sockets into listeners and connections, attaching process info from `procs` (by pid).
pub fn classify(
    raws: &[RawSocket],
    procs: &HashMap<i32, ProcessInfo>,
) -> (Vec<Listener>, Vec<NetConnection>) {
    let info = |r: &RawSocket| {
        procs.get(&r.pid).cloned().unwrap_or(ProcessInfo {
            name: r.process.clone(),
            path: None,
            signing: SigningStatus::Unknown,
        })
    };
    let mut listeners = Vec::new();
    let mut listen_ports: HashSet<(String, u16)> = HashSet::new();
    for r in raws {
        let is_listen = if r.proto.starts_with("tcp") {
            r.state == "Listen"
        } else {
            r.remote_address == "*" && r.local_port > 0
        };
        if !is_listen {
            continue;
        }
        let p = info(r);
        listeners.push(Listener {
            proto: r.proto.clone(),
            address: r.local_address.clone(),
            port: r.local_port,
            process: p.name,
            pid: r.pid,
            signing: p.signing,
            path: p.path,
        });
        listen_ports.insert((r.proto[..3].to_owned(), r.local_port));
    }
    let mut connections = Vec::new();
    for r in raws
        .iter()
        .filter(|r| r.remote_address != "*" && r.state != "Listen" && r.state != "Closed")
    {
        let p = info(r);
        connections.push(NetConnection {
            proto: r.proto.clone(),
            local_address: r.local_address.clone(),
            local_port: r.local_port,
            remote_address: r.remote_address.clone(),
            remote_port: r.remote_port,
            state: r.state.clone(),
            process: p.name,
            pid: r.pid,
            bytes_in: r.bytes_in,
            bytes_out: r.bytes_out,
            inbound: listen_ports.contains(&(r.proto[..3].to_owned(), r.local_port)),
            signing: p.signing,
            path: p.path,
        });
    }
    // tcp4 and tcp6 duplicates are kept: they are different sockets.
    listeners.sort_by(|a, b| {
        (!a.is_exposed(), a.port, &a.proto, a.pid, &a.address).cmp(&(
            !b.is_exposed(),
            b.port,
            &b.proto,
            b.pid,
            &b.address,
        ))
    });
    listeners.dedup();
    connections.sort_by(|a, b| {
        (!a.inbound, a.scope().sort_rank(), &a.process).cmp(&(
            !b.inbound,
            b.scope().sort_rank(),
            &b.process,
        ))
    });
    (listeners, connections)
}

// MARK: detection

/// Listeners seen before, so only new ones are reported. Persisted in `known-listeners.json`.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct ListenerBaseline {
    pub has_baseline: bool,
    pub keys: BTreeSet<String>,
}

/// Dynamic ports change on every launch, so those are keyed by process only.
pub fn baseline_key(l: &Listener) -> String {
    let port = if l.port >= 49152 {
        "dynamic".to_owned()
    } else {
        l.port.to_string()
    };
    format!("{}|{}|{}", l.process, &l.proto[..3], port)
}

/// Raises the events for one poll and updates `baseline` (the first call just learns it).
pub fn detect_events(
    listeners: &[Listener],
    connections: &[NetConnection],
    own_pid: i32,
    baseline: &mut ListenerBaseline,
) -> Vec<SecurityEvent> {
    let mut events = Vec::new();

    // 1. New exposed TCP listeners.
    let exposed: Vec<&Listener> = listeners
        .iter()
        .filter(|l| l.is_exposed() && l.is_tcp() && l.pid != own_pid)
        .collect();
    let keys: BTreeSet<String> = exposed.iter().map(|l| baseline_key(l)).collect();
    if !baseline.has_baseline {
        baseline.keys = keys;
        baseline.has_baseline = true;
    } else {
        let new: BTreeSet<String> = keys.difference(&baseline.keys).cloned().collect();
        for l in &exposed {
            let key = baseline_key(l);
            if !new.contains(&key) {
                continue;
            }
            let severity = if remote_access_name(l.port).is_some() {
                Severity::Critical
            } else {
                Severity::Warning
            };
            let service = l.service().map(|s| format!("{s} · ")).unwrap_or_default();
            let path = l
                .path
                .as_ref()
                .map(|p| format!("\n{p}"))
                .unwrap_or_default();
            events.push(
                SecurityEvent::new(
                    EventKind::Listener,
                    severity,
                    format!("新しい待ち受けポート: {} が {} 番", l.process, l.port),
                    format!(
                        "{service}{} で外部からの接続を受け付けています。署名: {}{path}",
                        l.bind_label(),
                        l.signing.label()
                    ),
                )
                .with_key(format!("listen|{key}"), 86400.0),
            );
        }
        baseline.keys.extend(new);
    }

    // 2. Inbound connections from other machines. UDP has no connection state, so only TCP is judged.
    for c in connections {
        if !(c.inbound && c.scope() != AddressScope::Loopback && c.proto.starts_with("tcp")) {
            continue;
        }
        if !(c.state == "Established" || c.state == "SynReceived") {
            continue;
        }
        let remote_access = remote_access_name(c.local_port);
        let from_internet = c.scope() == AddressScope::Internet;
        if remote_access.is_none() && !from_internet {
            continue; // LAN chatter (AirDrop, Handoff…) is normal
        }
        events.push(
            SecurityEvent::new(
                EventKind::Connection,
                if from_internet {
                    Severity::Critical
                } else {
                    Severity::Warning
                },
                format!(
                    "{} から着信: {}",
                    c.scope().label(),
                    remote_access
                        .map(str::to_owned)
                        .unwrap_or_else(|| format!("{} 番ポート", c.local_port))
                ),
                format!(
                    "{}:{} → {} (PID {}) の {} 番ポート",
                    c.remote_address, c.remote_port, c.process, c.pid, c.local_port
                ),
            )
            .with_key(format!("in|{}|{}", c.remote_address, c.local_port), 3600.0),
        );
    }

    // 3. Outbound connections to ports associated with malware/anonymizers.
    for c in connections
        .iter()
        .filter(|c| c.is_suspicious_port() && c.scope() == AddressScope::Internet)
    {
        events.push(
            SecurityEvent::new(
                EventKind::Connection,
                Severity::Warning,
                format!("不審なポートへの通信: {} → {} 番", c.process, c.remote_port),
                format!(
                    "{} · 接続先 {}",
                    suspicious_name(c.remote_port).unwrap_or(""),
                    c.remote_address
                ),
            )
            .with_key(
                format!("sus|{}|{}|{}", c.process, c.remote_address, c.remote_port),
                86400.0,
            ),
        );
    }

    // 4. Programs without a valid signature talking to the internet.
    for c in connections
        .iter()
        .filter(|c| c.scope() == AddressScope::Internet && c.pid != own_pid)
    {
        if matches!(c.signing, SigningStatus::Unsigned | SigningStatus::Invalid) {
            let path = c.path.clone().unwrap_or_default();
            events.push(
                SecurityEvent::new(
                    EventKind::Connection,
                    Severity::Warning,
                    format!(
                        "{}のプログラムが外部と通信: {}",
                        c.signing.label(),
                        c.process
                    ),
                    format!("{path} → {}:{}", c.remote_address, c.remote_port),
                )
                .with_key(
                    format!("sign|{}", c.path.as_deref().unwrap_or(&c.process)),
                    86400.0,
                ),
            );
        }
    }
    events
}

// MARK: reverse DNS

/// Reverse DNS for IPv4 addresses, in parallel, giving up after 2 seconds overall.
/// Addresses without a name are absent from the result.
pub fn reverse_lookup(ips: &[String]) -> HashMap<String, String> {
    let (tx, rx) = std::sync::mpsc::channel();
    for ip in ips {
        let (tx, ip) = (tx.clone(), ip.clone());
        std::thread::spawn(move || {
            let name = reverse_name(&ip);
            let _ = tx.send((ip, name));
        });
    }
    drop(tx);
    let deadline = std::time::Instant::now() + Duration::from_secs(2);
    let mut out = HashMap::new();
    while let Ok((ip, name)) =
        rx.recv_timeout(deadline.saturating_duration_since(std::time::Instant::now()))
    {
        if let Some(name) = name {
            out.insert(ip, name);
        }
    }
    out
}

fn reverse_name(ip: &str) -> Option<String> {
    let addr: std::net::Ipv4Addr = ip.parse().ok()?;
    // SAFETY: sockaddr_in is plain data; all-zero is a valid value we then fill in.
    let mut sa: libc::sockaddr_in = unsafe { std::mem::zeroed() };
    sa.sin_len = std::mem::size_of::<libc::sockaddr_in>() as u8;
    sa.sin_family = libc::AF_INET as libc::sa_family_t;
    sa.sin_addr.s_addr = u32::from_ne_bytes(addr.octets());
    let mut host = [0 as libc::c_char; 1025];
    // SAFETY: `sa` and `host` are live for the call and the lengths passed match them.
    let rc = unsafe {
        libc::getnameinfo(
            (&raw const sa).cast(),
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
    let name = unsafe { std::ffi::CStr::from_ptr(host.as_ptr()) }
        .to_string_lossy()
        .into_owned();
    (!name.is_empty() && name != ip).then_some(name)
}

// MARK: watcher

/// Polls `nettop`, keeps the known-listener baseline and the reverse-DNS cache.
#[derive(Debug)]
pub struct ConnectionWatcher {
    baseline: ListenerBaseline,
    names: HashMap<String, String>,
    last: Option<ConnectionsSnapshot>,
    own_pid: i32,
}

impl Default for ConnectionWatcher {
    fn default() -> Self {
        Self::new()
    }
}

impl ConnectionWatcher {
    /// Loads the persisted listener baseline.
    pub fn new() -> Self {
        ConnectionWatcher {
            baseline: store::load(BASELINE_FILE).unwrap_or_default(),
            names: HashMap::new(),
            last: None,
            own_pid: std::process::id() as i32,
        }
    }

    /// The most recent successful poll.
    pub fn last(&self) -> Option<&ConnectionsSnapshot> {
        self.last.as_ref()
    }

    /// Runs `nettop` once, resolves process signatures and new peer names, and detects events.
    /// `None` when `nettop` could not run. Takes about 0.1 s normally; the first call looks up
    /// code signatures of every process with a socket (parallel `codesign`, a few seconds at most),
    /// and unseen internet peers cost up to 2 s of reverse DNS.
    pub fn poll(&mut self) -> Option<ConnectionsSnapshot> {
        let args = &NETTOP_ARGS;
        let out = cmd::run("/usr/bin/nettop", args, Duration::from_secs(8)).ok()?;
        if out.stdout.is_empty() {
            return None;
        }
        let raws = parse_nettop(&out.stdout);
        let procs = process_infos(&raws);
        let (listeners, connections) = classify(&raws, &procs);

        let wanted: Vec<String> = {
            let mut seen = HashSet::new();
            connections
                .iter()
                .filter(|c| c.scope() == AddressScope::Internet && !c.remote_address.contains(':'))
                .map(|c| c.remote_address.clone())
                .filter(|ip| !self.names.contains_key(ip) && seen.insert(ip.clone()))
                .collect()
        };
        if !wanted.is_empty() {
            let found = reverse_lookup(&wanted);
            for ip in wanted {
                let name = found.get(&ip).cloned().unwrap_or_default();
                self.names.insert(ip, name);
            }
        }

        let before = self.baseline.clone();
        let new_events = detect_events(&listeners, &connections, self.own_pid, &mut self.baseline);
        if self.baseline != before {
            let _ = store::save(BASELINE_FILE, &self.baseline);
        }
        let snapshot = ConnectionsSnapshot {
            listeners,
            connections,
            remote_names: self.names.clone(),
            updated_at: store::now(),
            new_events,
        };
        self.last = Some(snapshot.clone());
        Some(snapshot)
    }

    /// "現在の状態を基準にする": every exposed TCP listener in the last snapshot becomes known.
    pub fn reset_listener_baseline(&mut self) {
        let keys = self
            .last
            .iter()
            .flat_map(|s| s.listeners.iter())
            .filter(|l| l.is_exposed() && l.is_tcp())
            .map(baseline_key)
            .collect();
        self.baseline = ListenerBaseline {
            has_baseline: true,
            keys,
        };
        let _ = store::save(BASELINE_FILE, &self.baseline);
    }
}

fn process_infos(raws: &[RawSocket]) -> HashMap<i32, ProcessInfo> {
    let mut by_pid: HashMap<i32, (String, Option<String>)> = HashMap::new();
    for r in raws {
        by_pid
            .entry(r.pid)
            .or_insert_with(|| (r.process.clone(), signing::process_path(r.pid)));
    }
    let mut paths: Vec<String> = by_pid.values().filter_map(|(_, p)| p.clone()).collect();
    paths.sort();
    paths.dedup();
    let statuses: HashMap<String, SigningStatus> = paths
        .iter()
        .cloned()
        .zip(signing::status_many(&paths))
        .collect();
    by_pid
        .into_iter()
        .map(|(pid, (name, path))| {
            let signing = path
                .as_ref()
                .and_then(|p| statuses.get(p).cloned())
                .unwrap_or(SigningStatus::Unknown);
            (
                pid,
                ProcessInfo {
                    name: process_display_name(path.as_deref(), &name),
                    path,
                    signing,
                },
            )
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Anonymized from `nettop -L 1 -n -x -J state,bytes_in,bytes_out` on macOS 27.
    const SAMPLE: &str = ",state,bytes_in,bytes_out,
launchd.1,,0,0,
tcp4 127.0.0.1:8021<->*:*,Listen,,,
tcp6 ::1.8021<->*.*,Listen,,,
tcp4 *:5900<->*:*,Listen,,,
tcp6 *.5900<->*.*,Listen,,,
tcp4 *:22<->*:*,Listen,,,
apsd.395,,45044,259276,
tcp4 192.0.2.2:56794<->203.0.113.28:5223,Established,45044,259276,
nesessionmanage.402,,0,0,
udp4 *:*<->*:*,,,,
kdc.406,,0,0,
udp4 *:88<->*:*,,0,0,
udp6 *.88<->*.*,,0,0,
sshd-session.900,,10,20,
tcp4 192.0.2.2:22<->203.0.113.77:50222,Established,10,20,
tcp6 fe80::1%en0.49152<->fe80::2%en0.49153,Established,1,2,
tcp4 192.0.2.2:50000<->198.51.100.5:9050,Established,1,2,
";

    fn procs(signing: SigningStatus) -> HashMap<i32, ProcessInfo> {
        [
            (1, "launchd"),
            (395, "apsd"),
            (900, "sshd-session"),
            (402, "nesessionmanage"),
            (406, "kdc"),
        ]
        .into_iter()
        .map(|(pid, n)| {
            (
                pid,
                ProcessInfo {
                    name: n.to_owned(),
                    path: Some(format!("/usr/bin/{n}")),
                    signing: signing.clone(),
                },
            )
        })
        .collect()
    }

    #[test]
    fn parses_endpoints() {
        assert_eq!(
            parse_endpoint("192.0.2.2:443", false),
            Some(("192.0.2.2".into(), 443))
        );
        assert_eq!(parse_endpoint("*:*", false), Some(("*".into(), 0)));
        assert_eq!(
            parse_endpoint("fe80::1%en0.49152", true),
            Some(("fe80::1".into(), 49152))
        );
        assert_eq!(parse_endpoint("*.*", true), Some(("*".into(), 0)));
        assert_eq!(parse_endpoint("::1.8021", true), Some(("::1".into(), 8021)));
        assert_eq!(parse_endpoint("nocolon", false), None);
    }

    #[test]
    fn parses_nettop() {
        let raws = parse_nettop(SAMPLE);
        assert_eq!(raws.len(), 12);
        assert_eq!(raws[0].process, "launchd");
        assert_eq!(raws[0].pid, 1);
        let est = raws.iter().find(|r| r.remote_port == 5223).unwrap();
        assert_eq!(
            (est.process.as_str(), est.pid, est.bytes_in, est.bytes_out),
            ("apsd", 395, 45044.0, 259276.0)
        );
        assert_eq!(est.state, "Established");
        let ssh = raws.iter().find(|r| r.process == "sshd-session").unwrap();
        assert_eq!(ssh.process, "sshd-session"); // a dash in the name, pid after the last dot
        assert_eq!(ssh.pid, 900);
    }

    #[test]
    fn classifies_listeners_and_connections() {
        let (listeners, connections) =
            classify(&parse_nettop(SAMPLE), &procs(SigningStatus::Apple));
        // Exposed first: 22, 88 udp x2, 5900 x2 (v4/v6 unique by proto), then the loopback 8021 pair.
        let exposed: Vec<_> = listeners
            .iter()
            .filter(|l| l.is_exposed())
            .map(|l| (l.port, l.proto.as_str()))
            .collect();
        assert_eq!(
            exposed,
            [
                (22, "tcp4"),
                (88, "udp4"),
                (88, "udp6"),
                (5900, "tcp4"),
                (5900, "tcp6")
            ]
        );
        assert!(
            listeners
                .iter()
                .filter(|l| !l.is_exposed())
                .all(|l| l.port == 8021)
        );
        assert_eq!(listeners.len(), 7);
        // The wildcard UDP socket with port 0 is not a listener.
        assert!(listeners.iter().all(|l| l.port != 0));
        let ssh = connections.iter().find(|c| c.remote_port == 50222).unwrap();
        assert!(ssh.inbound);
        assert_eq!(ssh.scope(), AddressScope::Internet);
        assert_eq!(ssh.service(), Some("SSH (リモートログイン)"));
        assert_eq!(ssh.state_label(), "接続中");
        let apple = connections.iter().find(|c| c.remote_port == 5223).unwrap();
        assert!(!apple.inbound);
        assert_eq!(apple.service(), Some("Apple プッシュ通知"));
        // Inbound first.
        assert!(connections[0].inbound);
        assert!(
            connections
                .iter()
                .find(|c| c.remote_port == 9050)
                .unwrap()
                .is_suspicious_port()
        );
    }

    #[test]
    fn detects_events() {
        let (listeners, connections) =
            classify(&parse_nettop(SAMPLE), &procs(SigningStatus::Unsigned));
        let mut baseline = ListenerBaseline::default();
        // First run learns the baseline and reports no listener events.
        let events = detect_events(&listeners, &connections, 4242, &mut baseline);
        assert!(baseline.has_baseline);
        assert!(events.iter().all(|e| e.kind != EventKind::Listener));
        let titles: Vec<&str> = events.iter().map(|e| e.title.as_str()).collect();
        assert!(
            titles.contains(&"インターネット から着信: SSH (リモートログイン)"),
            "{titles:?}"
        );
        assert!(titles.contains(&"不審なポートへの通信: sshd-session → 9050 番"));
        assert!(
            titles
                .iter()
                .any(|t| t.starts_with("署名なしのプログラムが外部と通信"))
        );
        let inbound = events.iter().find(|e| e.title.contains("着信")).unwrap();
        assert_eq!(inbound.severity, Severity::Critical);
        assert_eq!(inbound.key.as_deref(), Some("in|203.0.113.77|22"));

        // A new exposed listener after the baseline is reported; once.
        let mut more = listeners.clone();
        more.push(Listener {
            proto: "tcp4".into(),
            address: "*".into(),
            port: 4444,
            process: "evil".into(),
            pid: 7,
            signing: SigningStatus::Unsigned,
            path: Some("/tmp/evil".into()),
        });
        let events = detect_events(&more, &[], 4242, &mut baseline);
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].kind, EventKind::Listener);
        assert_eq!(events[0].severity, Severity::Warning);
        assert_eq!(events[0].title, "新しい待ち受けポート: evil が 4444 番");
        assert!(events[0].detail.contains("署名: 署名なし\n/tmp/evil"));
        assert!(detect_events(&more, &[], 4242, &mut baseline).is_empty());
        // Our own process's listeners are ignored.
        let own: Vec<Listener> = more
            .iter()
            .cloned()
            .map(|l| Listener { pid: 4242, ..l })
            .collect();
        assert!(
            detect_events(
                &own,
                &[],
                4242,
                &mut ListenerBaseline {
                    has_baseline: true,
                    ..Default::default()
                }
            )
            .is_empty()
        );
    }

    #[test]
    fn lan_inbound_is_only_noteworthy_on_remote_access_ports() {
        let mut c = NetConnection {
            proto: "tcp4".into(),
            local_address: "192.0.2.2".into(),
            local_port: 49200,
            remote_address: "192.168.1.50".into(),
            remote_port: 51000,
            state: "Established".into(),
            process: "rapportd".into(),
            pid: 5,
            bytes_in: 0.0,
            bytes_out: 0.0,
            inbound: true,
            signing: SigningStatus::Apple,
            path: None,
        };
        let mut b = ListenerBaseline {
            has_baseline: true,
            ..Default::default()
        };
        assert!(detect_events(&[], std::slice::from_ref(&c), 1, &mut b).is_empty());
        c.local_port = 5900;
        let e = detect_events(&[], &[c], 1, &mut b);
        assert_eq!(e.len(), 1);
        assert_eq!(e[0].severity, Severity::Warning);
        assert_eq!(e[0].title, "LAN / VPN から着信: 画面共有 (VNC)");
    }

    #[test]
    fn names_processes() {
        assert_eq!(
            process_display_name(Some("/Applications/Claude.app/Contents/MacOS/Claude"), "x"),
            "Claude"
        );
        assert_eq!(process_display_name(Some("/usr/sbin/sshd"), "x"), "sshd");
        assert_eq!(process_display_name(None, "kdc"), "kdc");
    }

    #[test]
    fn baseline_keys_ignore_dynamic_ports() {
        let l = |port| Listener {
            proto: "tcp6".into(),
            address: "*".into(),
            port,
            process: "rapportd".into(),
            pid: 1,
            signing: SigningStatus::Apple,
            path: None,
        };
        assert_eq!(baseline_key(&l(50123)), "rapportd|tcp|dynamic");
        assert_eq!(baseline_key(&l(22)), "rapportd|tcp|22");
    }

    #[test]
    #[ignore = "runs nettop and codesign"]
    fn live_poll() {
        crate::testutil::with_temp_store("live-poll", || {
            let mut w = ConnectionWatcher::new();
            let snap = w.poll().expect("nettop should run");
            println!(
                "{} listeners, {} connections, {} events",
                snap.listeners.len(),
                snap.connections.len(),
                snap.new_events.len()
            );
            for l in snap.exposed_listeners().iter().take(8) {
                println!(
                    "  listen {} {}:{} {} [{}]",
                    l.proto,
                    l.address,
                    l.port,
                    l.process,
                    l.signing.label()
                );
            }
            for c in snap.connections.iter().take(8) {
                println!(
                    "  conn {} {} -> {}:{} {} [{}] {:?}",
                    c.proto,
                    c.local_port,
                    c.remote_address,
                    c.remote_port,
                    c.process,
                    c.signing.label(),
                    snap.remote_name(&c.remote_address)
                );
            }
            assert!(!snap.listeners.is_empty());
            let second = w.poll().unwrap();
            assert!(
                second
                    .new_events
                    .iter()
                    .all(|e| e.kind != EventKind::Listener),
                "baseline learned on first poll"
            );
            w.reset_listener_baseline();
        });
    }
}
