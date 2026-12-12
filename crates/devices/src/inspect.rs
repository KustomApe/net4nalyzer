//! A closer look at one device, run on request (`Monitors/DeviceInspector.swift`): a wider port
//! check with service names and banners, what its web server says about itself, the TLS
//! certificate, and a ten-packet latency measurement.

use crate::probe::{self, TlsCertificate};
use crate::sys;
use net4nalyzer_common::{cmd, store};
use serde::{Deserialize, Serialize};
use std::time::Duration;

/// One catalog entry: port, readable service name and, for risky ones, why it deserves attention.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct CatalogEntry {
    pub port: u16,
    pub service: &'static str,
    pub risk: Option<&'static str>,
}

const fn entry(port: u16, service: &'static str, risk: Option<&'static str>) -> CatalogEntry {
    CatalogEntry {
        port,
        service,
        risk,
    }
}

/// Well-known ports a home device might open, with a readable name and, for the risky ones, why.
pub const CATALOG: [CatalogEntry; 45] = [
    entry(
        21,
        "FTP",
        Some("暗号化されないファイル転送。パスワードが平文で流れます"),
    ),
    entry(22, "SSH", None),
    entry(
        23,
        "Telnet",
        Some("暗号化されない遠隔ログイン。IoT マルウェアの主な侵入口です"),
    ),
    entry(25, "SMTP（メール送信）", None),
    entry(53, "DNS", None),
    entry(80, "HTTP（Web 管理画面など）", None),
    entry(110, "POP3", None),
    entry(111, "RPC portmapper", None),
    entry(135, "Windows RPC", None),
    entry(139, "NetBIOS セッション", None),
    entry(143, "IMAP", None),
    entry(443, "HTTPS", None),
    entry(445, "SMB（ファイル共有）", None),
    entry(515, "LPD（印刷）", None),
    entry(548, "AFP（ファイル共有）", None),
    entry(
        554,
        "RTSP（映像ストリーム）",
        Some("カメラの映像が見える可能性があります。パスワードを確認してください"),
    ),
    entry(631, "IPP（印刷）", None),
    entry(1400, "Sonos", None),
    entry(
        1883,
        "MQTT",
        Some("認証なしだとスマートホーム機器を操作される可能性があります"),
    ),
    entry(2049, "NFS", None),
    entry(3000, "Web（開発用など）", None),
    entry(3306, "MySQL", Some("データベースが LAN に公開されています")),
    entry(
        3389,
        "リモートデスクトップ (RDP)",
        Some("遠隔操作の入口です。使っていなければ無効にしてください"),
    ),
    entry(5000, "Web / UPnP (Synology など)", None),
    entry(5001, "HTTPS (Synology など)", None),
    entry(5357, "WSD（Windows のデバイス検出）", None),
    entry(
        5432,
        "PostgreSQL",
        Some("データベースが LAN に公開されています"),
    ),
    entry(
        5900,
        "VNC（画面共有）",
        Some("遠隔操作の入口です。パスワードを確認してください"),
    ),
    entry(
        6379,
        "Redis",
        Some("認証なしで読み書きできることが多いデータベースです"),
    ),
    entry(6668, "Tuya スマート家電", None),
    entry(7000, "AirPlay", None),
    entry(8000, "HTTP（代替）", None),
    entry(8008, "HTTP (Chromecast など)", None),
    entry(8009, "Chromecast", None),
    entry(8080, "HTTP（代替・プロキシ）", None),
    entry(8200, "DLNA メディアサーバー", None),
    entry(8443, "HTTPS（代替）", None),
    entry(8883, "MQTT (TLS)", None),
    entry(9000, "Web（各種管理画面）", None),
    entry(9100, "プリンター (RAW)", None),
    entry(9999, "TP-Link Kasa", None),
    entry(10000, "Webmin など", None),
    entry(32400, "Plex", None),
    entry(49152, "UPnP", None),
    entry(62078, "iPhone / iPad 同期", None),
];

const WEB_PORTS: [u16; 7] = [80, 3000, 5000, 8000, 8008, 8080, 9000];
const TLS_PORTS: [u16; 3] = [443, 5001, 8443];
/// Services that greet first, so their opening line names the software and often the version.
const GREETING_PORTS: [u16; 6] = [21, 22, 23, 25, 110, 143];

/// An open port found by the inspection.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PortInfo {
    pub port: u16,
    pub service: String,
    /// First line the service sent (SSH/FTP/SMTP…), or the web server's status and Server header.
    pub banner: Option<String>,
    /// Why an open port deserves attention on a home network.
    pub risk: Option<String>,
}

/// Latency statistics of the ping series.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct PingStats {
    pub sent: u32,
    pub received: u32,
    pub min: f64,
    pub avg: f64,
    pub max: f64,
    /// Standard deviation of the round-trip times (ping's "stddev").
    pub jitter: f64,
}

impl PingStats {
    /// Packet loss in percent.
    pub fn loss(&self) -> f64 {
        if self.sent == 0 {
            0.0
        } else {
            f64::from(self.sent - self.received) / f64::from(self.sent) * 100.0
        }
    }
}

/// The outcome of inspecting one device.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DeviceInspection {
    /// Unix seconds.
    #[serde(deserialize_with = "net4nalyzer_common::store::de_time")]
    pub date: f64,
    pub ports: Vec<PortInfo>,
    /// How many ports were checked ([`CATALOG`] length).
    pub checked_port_count: usize,
    pub ping: Option<PingStats>,
    pub web_title: Option<String>,
    /// Short TLS name (the certificate's common name).
    pub tls_name: Option<String>,
    /// Subject, issuer and validity of the TLS certificate, when a TLS port is open and answered.
    pub tls: Option<TlsCertificate>,
}

impl DeviceInspection {
    /// Open ports that carry a risk note, as (port, service, reason).
    pub fn warnings(&self) -> Vec<(u16, &str, &str)> {
        self.ports
            .iter()
            .filter_map(|p| p.risk.as_deref().map(|r| (p.port, p.service.as_str(), r)))
            .collect()
    }
}

/// Inspects `ip` (IPv4). Takes roughly 5 to 9 seconds: the port check, banners, the web page, the
/// TLS certificate and the 2-second ping series all run in parallel. Never inspect hosts you
/// don't own.
pub fn inspect(ip: &str) -> DeviceInspection {
    let mut ping_stats = None;
    let mut open = Vec::new();
    let ports: Vec<u16> = CATALOG.iter().map(|e| e.port).collect();
    std::thread::scope(|s| {
        let pinger = s.spawn(|| ping_series(ip));
        let scanner = s.spawn(|| sys::open_ports(ip, &ports, Duration::from_millis(1200)));
        open = scanner.join().unwrap_or_default();
        ping_stats = pinger.join().unwrap_or(None);
    });
    let banners = sys::par_map(
        open.clone(),
        16,
        |p| {
            let banner = if GREETING_PORTS.contains(&p) {
                greeting(ip, p)
            } else if WEB_PORTS.contains(&p) {
                web_server(ip, p)
            } else {
                None
            };
            (p, banner)
        },
        &mut |_, _| {},
    );
    let found: Vec<PortInfo> = open
        .iter()
        .map(|&p| {
            let entry = CATALOG.iter().find(|e| e.port == p);
            PortInfo {
                port: p,
                service: entry.map_or("不明", |e| e.service).to_owned(),
                banner: banners
                    .iter()
                    .find(|(bp, _)| *bp == p)
                    .and_then(|(_, b)| b.clone()),
                risk: entry.and_then(|e| e.risk).map(str::to_owned),
            }
        })
        .collect();
    let web_port = open.iter().copied().find(|p| WEB_PORTS.contains(p));
    let tls_port = open.iter().copied().find(|p| TLS_PORTS.contains(p));
    let (mut web_title, mut tls) = (None, None);
    std::thread::scope(|s| {
        let title = web_port.map(|p| s.spawn(move || probe::http_title(ip, p)));
        let cert = tls_port.map(|p| s.spawn(move || probe::tls_certificate(ip, p)));
        web_title = title.and_then(|h| h.join().ok().flatten());
        tls = cert.and_then(|h| h.join().ok().flatten());
    });
    DeviceInspection {
        date: store::now(),
        ports: found,
        checked_port_count: CATALOG.len(),
        ping: ping_stats,
        web_title,
        tls_name: tls.as_ref().map(TlsCertificate::short_name),
        tls,
    }
}

/// Ten pings, 0.2 s apart (about 2 s).
pub fn ping_series(ip: &str) -> Option<PingStats> {
    ip.parse::<std::net::Ipv4Addr>().ok()?;
    let out = cmd::run(
        "/sbin/ping",
        &["-n", "-c", "10", "-i", "0.2", "-t", "6", ip],
        Duration::from_secs(8),
    )
    .ok()?;
    parse_ping_summary(&out.stdout)
}

/// Parses ping's summary: "10 packets transmitted, 10 packets received, 0.0% packet loss" and
/// "round-trip min/avg/max/stddev = 0.6/0.7/0.9/0.1 ms" (absent when nothing came back: zeros).
pub fn parse_ping_summary(out: &str) -> Option<PingStats> {
    let tx_line = out.lines().find(|l| l.contains("packets transmitted"))?;
    let nums: Vec<u32> = tx_line
        .split(|c: char| !c.is_ascii_digit())
        .filter_map(|s| s.parse().ok())
        .collect();
    if nums.len() < 2 {
        return None;
    }
    let (sent, received) = (nums[0], nums[1]);
    let stats: Vec<f64> = match out.lines().find(|l| l.contains("min/avg/max")) {
        Some(l) => l
            .split_once('=')?
            .1
            .trim()
            .trim_end_matches("ms")
            .trim()
            .split('/')
            .filter_map(|v| v.trim().parse().ok())
            .collect(),
        None => vec![0.0; 4],
    };
    (stats.len() == 4).then(|| PingStats {
        sent,
        received,
        min: stats[0],
        avg: stats[1],
        max: stats[2],
        jitter: stats[3],
    })
}

/// The service's first line, e.g. "SSH-2.0-dropbear_2019.78".
pub fn greeting(ip: &str, port: u16) -> Option<String> {
    parse_greeting(&sys::tcp_read(ip, port, None, Duration::from_secs(2))?)
}

/// First non-empty line of what a service sent, without control characters, at most 120 characters.
pub fn parse_greeting(data: &[u8]) -> Option<String> {
    let text: String = match std::str::from_utf8(data) {
        Ok(s) => s.to_owned(),
        Err(_) => data.iter().map(|&b| b as char).collect(), // ISO Latin-1
    };
    let line = text.split(['\r', '\n']).find(|l| !l.is_empty())?;
    // Telnet negotiation and other binary greetings leave only control bytes and Latin-1 noise.
    let cleaned: String = line.chars().filter(|c| !c.is_control()).collect();
    let cleaned = cleaned.trim();
    let printable = cleaned
        .chars()
        .filter(|c| c.is_ascii_graphic() || *c == ' ')
        .count();
    (!cleaned.is_empty() && printable * 2 >= cleaned.chars().count())
        .then(|| cleaned.chars().take(120).collect())
}

/// "HTTP 200 · lighttpd/1.4.59": the status and Server header of the device's web server.
/// Redirects are reported, not followed: where a device sends you says something about it.
pub fn web_server(ip: &str, port: u16) -> Option<String> {
    // Some embedded servers drop HEAD, so fall back to GET.
    let response = ["HEAD", "GET"]
        .iter()
        .find_map(|m| sys::http_request(m, ip, port, "/", Duration::from_secs(2), 0))?;
    Some(format_web_banner(&response))
}

pub fn format_web_banner(http: &sys::HttpResponse) -> String {
    let mut first = format!("HTTP {}", http.status);
    if (300..400).contains(&http.status)
        && let Some(to) = http.header("location")
    {
        first.push_str(" → ");
        first.extend(to.chars().take(60));
    }
    let mut parts = vec![first];
    if let Some(server) = http.header("server").filter(|s| !s.is_empty()) {
        parts.push(server.to_owned());
    }
    if let Some(powered) = http.header("x-powered-by") {
        parts.push(powered.to_owned());
    }
    if http.status == 401
        && let Some(auth) = http.header("www-authenticate")
    {
        parts.push(format!(
            "認証: {}",
            auth.chars().take(60).collect::<String>()
        ));
    }
    parts.join(" · ")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sys::parse_http_response;

    #[test]
    fn catalog_has_45_unique_ports_and_the_risky_ones() {
        let mut ports: Vec<u16> = CATALOG.iter().map(|e| e.port).collect();
        ports.sort_unstable();
        ports.dedup();
        assert_eq!(ports.len(), 45);
        let risky: Vec<u16> = CATALOG
            .iter()
            .filter(|e| e.risk.is_some())
            .map(|e| e.port)
            .collect();
        assert_eq!(risky, vec![21, 23, 554, 1883, 3306, 3389, 5432, 5900, 6379]);
    }

    #[test]
    fn parses_ping_summaries() {
        let ok = "PING 192.0.2.1 (192.0.2.1): 56 data bytes\n64 bytes from 192.0.2.1: icmp_seq=0 ttl=64 time=0.670 ms\n\n--- 192.0.2.1 ping statistics ---\n10 packets transmitted, 9 packets received, 10.0% packet loss\nround-trip min/avg/max/stddev = 0.610/0.700/0.911/0.103 ms\n";
        let s = parse_ping_summary(ok).unwrap();
        assert_eq!((s.sent, s.received), (10, 9));
        assert_eq!(
            (s.min, s.avg, s.max, s.jitter),
            (0.610, 0.700, 0.911, 0.103)
        );
        assert!((s.loss() - 10.0).abs() < 1e-9);
        let none = "PING 192.0.2.250 (192.0.2.250): 56 data bytes\n\n--- 192.0.2.250 ping statistics ---\n10 packets transmitted, 0 packets received, 100.0% packet loss\n";
        let s = parse_ping_summary(none).unwrap();
        assert_eq!((s.received, s.avg, s.loss()), (0, 0.0, 100.0));
        assert_eq!(
            parse_ping_summary("ping: cannot resolve x: Unknown host"),
            None
        );
    }

    #[test]
    fn reads_banners() {
        assert_eq!(
            parse_greeting(b"SSH-2.0-dropbear_2019.78\r\n").as_deref(),
            Some("SSH-2.0-dropbear_2019.78")
        );
        assert_eq!(
            parse_greeting(b"220 ProFTPD Server (Example) [192.0.2.5]\r\n214 more\r\n").as_deref(),
            Some("220 ProFTPD Server (Example) [192.0.2.5]")
        );
        assert_eq!(
            parse_greeting(b"\r\n\r\n220 hello").as_deref(),
            Some("220 hello")
        );
        // Telnet option negotiation: IAC DO ECHO etc.
        assert_eq!(
            parse_greeting(&[0xFF, 0xFD, 0x18, 0xFF, 0xFD, 0x20, 0xFF, 0xFD, 0x23]),
            None
        );
        assert_eq!(parse_greeting(b""), None);
        assert_eq!(parse_greeting(&vec![b'a'; 300]).map(|s| s.len()), Some(120));
    }

    #[test]
    fn formats_web_banners() {
        let r = parse_http_response(
            b"HTTP/1.1 200 OK\r\nServer: lighttpd/1.4.59\r\nX-Powered-By: PHP/7.4\r\n\r\n",
        )
        .unwrap();
        assert_eq!(
            format_web_banner(&r),
            "HTTP 200 · lighttpd/1.4.59 · PHP/7.4"
        );
        let r =
            parse_http_response(b"HTTP/1.1 302 Found\r\nLocation: https://192.0.2.1/login\r\n\r\n")
                .unwrap();
        assert_eq!(format_web_banner(&r), "HTTP 302 → https://192.0.2.1/login");
        let r = parse_http_response(b"HTTP/1.0 401 Unauthorized\r\nServer: Boa\r\nWWW-Authenticate: Basic realm=\"router\"\r\n\r\n").unwrap();
        assert_eq!(
            format_web_banner(&r),
            "HTTP 401 · Boa · 認証: Basic realm=\"router\""
        );
    }

    #[test]
    fn warnings_list_risky_open_ports() {
        let inspection = DeviceInspection {
            date: 0.0,
            ports: vec![
                PortInfo {
                    port: 22,
                    service: "SSH".into(),
                    banner: None,
                    risk: None,
                },
                PortInfo {
                    port: 23,
                    service: "Telnet".into(),
                    banner: None,
                    risk: Some("x".into()),
                },
            ],
            checked_port_count: 45,
            ping: None,
            web_title: None,
            tls_name: None,
            tls: None,
        };
        assert_eq!(inspection.warnings(), vec![(23, "Telnet", "x")]);
    }

    #[test]
    #[ignore = "inspects the default gateway of this Mac"]
    fn live_inspect_gateway() {
        let nets = crate::net::attached_networks();
        let gateway = nets
            .iter()
            .find_map(|n| n.gateway.clone())
            .expect("a gateway");
        let started = std::time::Instant::now();
        let r = inspect(&gateway);
        println!(
            "inspected {gateway} in {:.1}s",
            started.elapsed().as_secs_f64()
        );
        println!("ping: {:?}", r.ping);
        println!("web title: {:?}, tls: {:?}", r.web_title, r.tls);
        for p in &r.ports {
            println!(
                "{:>5} {:<28} {:?} risk={:?}",
                p.port, p.service, p.banner, p.risk
            );
        }
        assert!(r.ping.is_some());
    }
}
