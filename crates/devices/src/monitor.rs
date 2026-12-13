//! Endpoint monitoring: HTTP(S) URLs (status, response time and its DNS / connect / TLS / first
//! byte breakdown), TCP `host:port` reachability, and TLS certificate expiry. The targets and a
//! week of results live in `monitors.json`.

use std::collections::HashMap;
use std::net::{TcpStream, ToSocketAddrs};
use std::time::{Duration, Instant};

use net4nalyzer_common::{cmd, store};
use serde::{Deserialize, Serialize};

use crate::probe;

/// Kept per monitor.
const KEEP_SECS: f64 = 7.0 * 86_400.0;
const MAX_SAMPLES: usize = 3000;
/// Warn when a certificate expires within this many days.
pub const CERT_WARN_DAYS: f64 = 14.0;
/// Consecutive failures before a monitor counts as down (one lost packet isn't an outage).
pub const DOWN_AFTER: usize = 2;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Kind {
    Http,
    Tcp,
}

/// What to check, parsed from what the user typed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Target {
    /// An http:// or https:// URL.
    Http(String),
    /// host and port; `tls` checks the certificate too (typed as `tls://host:port`).
    Tcp { host: String, port: u16, tls: bool },
}

impl Target {
    /// "https://nas.local:5001", "example.com:22", "tls://mail.example.com:993", "example.com"
    /// (taken as https://example.com).
    pub fn parse(text: &str) -> Result<Target, String> {
        let t = text.trim();
        if t.is_empty() {
            return Err("URL か ホスト:ポート を入力してください".into());
        }
        if t.starts_with("http://") || t.starts_with("https://") {
            return Ok(Target::Http(t.to_owned()));
        }
        let (tls, rest) = match t.strip_prefix("tls://") {
            Some(r) => (true, r),
            None => (false, t),
        };
        let (host, port) = match rest.rsplit_once(':') {
            Some((h, p)) if !h.contains(':') || h.ends_with(']') => (
                h.trim_matches(['[', ']']),
                p.parse::<u16>()
                    .map_err(|_| format!("ポート番号が正しくありません: {p}"))?,
            ),
            _ if tls => (rest, 443),
            _ => return Ok(Target::Http(format!("https://{rest}"))),
        };
        if host.is_empty() || host.contains('/') {
            return Err("ホスト名が正しくありません".into());
        }
        Ok(Target::Tcp {
            host: host.to_owned(),
            port,
            tls,
        })
    }

    /// The host and port whose certificate to watch, if any.
    pub fn tls_endpoint(&self) -> Option<(String, u16)> {
        match self {
            Target::Http(url) => {
                let rest = url.strip_prefix("https://")?;
                let authority = rest.split(['/', '?', '#']).next()?;
                let authority = authority.rsplit_once('@').map_or(authority, |(_, a)| a);
                Some(match authority.rsplit_once(':') {
                    Some((h, p)) if !h.contains(':') || h.ends_with(']') => {
                        (h.trim_matches(['[', ']']).to_owned(), p.parse().ok()?)
                    }
                    _ => (authority.to_owned(), 443),
                })
            }
            Target::Tcp { host, port, tls } => tls.then(|| (host.clone(), *port)),
        }
    }
}

/// One registered target.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Monitor {
    pub id: String,
    pub name: String,
    /// As typed.
    pub target: String,
    pub interval_secs: u32,
    pub enabled: bool,
}

impl Monitor {
    pub fn parsed(&self) -> Result<Target, String> {
        Target::parse(&self.target)
    }
}

/// Where the time of an HTTP request went, in milliseconds.
#[derive(Debug, Clone, Copy, PartialEq, Default, Serialize, Deserialize)]
pub struct Timing {
    pub dns: f64,
    pub connect: f64,
    pub tls: f64,
    pub first_byte: f64,
}

/// One check.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Sample {
    pub at: f64,
    pub ok: bool,
    /// Total time in ms (when it answered).
    pub ms: Option<f64>,
    /// HTTP status after redirects.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timing: Option<Timing>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// Certificate expiry as last read.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CertState {
    pub checked_at: f64,
    /// Unix seconds; `None` when no certificate could be read.
    pub expires: Option<f64>,
    pub subject: Option<String>,
    pub issuer: Option<String>,
}

impl CertState {
    pub fn days_left(&self, now: f64) -> Option<f64> {
        self.expires.map(|e| (e - now) / 86_400.0)
    }
}

/// What a check round changed, for notifications.
#[derive(Debug, Clone, PartialEq)]
pub enum Alert {
    Down { name: String, error: String },
    Up { name: String, after_secs: f64 },
    CertExpiring { name: String, days: f64 },
}

impl Alert {
    pub fn title(&self) -> String {
        match self {
            Alert::Down { name, .. } => format!("{name} がダウンしています"),
            Alert::Up { name, .. } => format!("{name} が復旧しました"),
            Alert::CertExpiring { name, days } if *days < 0.0 => {
                format!("{name} の証明書が期限切れです")
            }
            Alert::CertExpiring { name, days } => {
                format!("{name} の証明書の期限まであと {:.0} 日", days.floor())
            }
        }
    }

    pub fn body(&self) -> String {
        match self {
            Alert::Down { error, .. } => error.clone(),
            Alert::Up { after_secs, .. } => format!(
                "{} 間つながりませんでした。",
                net4nalyzer_common::format::duration(*after_secs)
            ),
            Alert::CertExpiring { .. } => "証明書を更新してください。".into(),
        }
    }
}

/// The registered monitors and their history (`monitors.json`).
#[derive(Debug, Default, Serialize, Deserialize)]
pub struct MonitorBook {
    pub monitors: Vec<Monitor>,
    #[serde(default)]
    pub history: HashMap<String, Vec<Sample>>,
    #[serde(default)]
    pub certs: HashMap<String, CertState>,
    /// Certificate expiry (Unix seconds, as a string key) already warned about, per monitor.
    #[serde(default)]
    warned_certs: HashMap<String, String>,
    /// When the current outage of each down monitor began.
    #[serde(default)]
    down_since: HashMap<String, f64>,
    #[serde(skip)]
    persist: bool,
}

impl MonitorBook {
    const FILE: &'static str = "monitors.json";

    pub fn load() -> MonitorBook {
        let mut b: MonitorBook = store::load(Self::FILE).unwrap_or_default();
        b.persist = true;
        b
    }

    pub fn in_memory() -> MonitorBook {
        MonitorBook::default()
    }

    pub fn save(&self) {
        if self.persist {
            let _ = store::save(Self::FILE, self);
        }
    }

    /// Adds or replaces (same id) a monitor. Validates the target.
    pub fn upsert(&mut self, m: Monitor) -> Result<(), String> {
        m.parsed()?;
        match self.monitors.iter_mut().find(|x| x.id == m.id) {
            Some(x) => {
                if x.target != m.target {
                    self.history.remove(&m.id);
                    self.certs.remove(&m.id);
                    self.down_since.remove(&m.id);
                }
                *x = m;
            }
            None => self.monitors.push(m),
        }
        self.save();
        Ok(())
    }

    pub fn remove(&mut self, id: &str) {
        self.monitors.retain(|m| m.id != id);
        self.history.remove(id);
        self.certs.remove(id);
        self.down_since.remove(id);
        self.warned_certs.remove(id);
        self.save();
    }

    pub fn get(&self, id: &str) -> Option<&Monitor> {
        self.monitors.iter().find(|m| m.id == id)
    }

    pub fn samples(&self, id: &str) -> &[Sample] {
        self.history.get(id).map_or(&[], Vec::as_slice)
    }

    pub fn last(&self, id: &str) -> Option<&Sample> {
        self.samples(id).last()
    }

    /// Down: the last [`DOWN_AFTER`] checks all failed.
    pub fn is_down(&self, id: &str) -> bool {
        let s = self.samples(id);
        s.len() >= DOWN_AFTER && s[s.len() - DOWN_AFTER..].iter().all(|x| !x.ok)
    }

    /// Enabled monitors that are down.
    pub fn down_count(&self) -> usize {
        self.monitors
            .iter()
            .filter(|m| m.enabled && self.is_down(&m.id))
            .count()
    }

    /// Share of successful checks since `since`, or `None` without checks.
    pub fn uptime(&self, id: &str, since: f64) -> Option<f64> {
        let s: Vec<&Sample> = self.samples(id).iter().filter(|x| x.at >= since).collect();
        (!s.is_empty()).then(|| s.iter().filter(|x| x.ok).count() as f64 / s.len() as f64)
    }

    /// Monitors whose next check is due at `now`.
    pub fn due(&self, now: f64) -> Vec<Monitor> {
        self.monitors
            .iter()
            .filter(|m| m.enabled)
            .filter(|m| {
                self.last(&m.id)
                    .is_none_or(|s| now - s.at >= f64::from(m.interval_secs) - 1.0)
            })
            .cloned()
            .collect()
    }

    /// Whether the certificate of `id` should be read again (every 12 hours).
    pub fn cert_due(&self, id: &str, now: f64) -> bool {
        self.certs
            .get(id)
            .is_none_or(|c| now - c.checked_at > 12.0 * 3600.0)
    }

    /// Adds a result and returns the alerts it raises.
    pub fn record(&mut self, id: &str, sample: Sample) -> Vec<Alert> {
        let Some(name) = self.get(id).map(|m| m.name.clone()) else {
            return Vec::new();
        };
        let was_down = self.is_down(id);
        let at = sample.at;
        let error = sample.error.clone();
        let h = self.history.entry(id.to_owned()).or_default();
        h.push(sample);
        h.retain(|s| at - s.at <= KEEP_SECS);
        if h.len() > MAX_SAMPLES {
            h.drain(..h.len() - MAX_SAMPLES);
        }
        let now_down = self.is_down(id);
        let mut alerts = Vec::new();
        if now_down && !was_down {
            let first_fail = self
                .samples(id)
                .iter()
                .rev()
                .take_while(|s| !s.ok)
                .last()
                .map_or(at, |s| s.at);
            self.down_since.insert(id.to_owned(), first_fail);
            alerts.push(Alert::Down {
                name,
                error: error.unwrap_or_else(|| "応答がありません".into()),
            });
        } else if was_down && !now_down {
            let since = self.down_since.remove(id).unwrap_or(at);
            alerts.push(Alert::Up {
                name,
                after_secs: at - since,
            });
        }
        self.save();
        alerts
    }

    /// Stores a certificate reading; warns once per certificate when it's close to expiry.
    pub fn record_cert(&mut self, id: &str, cert: CertState) -> Vec<Alert> {
        let Some(name) = self.get(id).map(|m| m.name.clone()) else {
            return Vec::new();
        };
        let mut alerts = Vec::new();
        if let (Some(days), Some(exp)) = (cert.days_left(cert.checked_at), cert.expires) {
            let key = format!("{exp:.0}");
            if days <= CERT_WARN_DAYS && self.warned_certs.get(id) != Some(&key) {
                self.warned_certs.insert(id.to_owned(), key);
                alerts.push(Alert::CertExpiring { name, days });
            }
        }
        self.certs.insert(id.to_owned(), cert);
        self.save();
        alerts
    }
}

/// Parses curl's `-w` line: "code dns connect appconnect starttransfer total" (seconds).
pub fn parse_curl_w(line: &str) -> Option<(u16, Timing, f64)> {
    let f: Vec<f64> = line
        .split_whitespace()
        .filter_map(|v| v.parse().ok())
        .collect();
    if f.len() < 6 {
        return None;
    }
    let ms = |v: f64| v * 1000.0;
    let (dns, connect, app, first, total) = (f[1], f[2], f[3], f[4], f[5]);
    Some((
        f[0] as u16,
        Timing {
            dns: ms(dns),
            connect: ms((connect - dns).max(0.0)),
            tls: if app > 0.0 {
                ms((app - connect).max(0.0))
            } else {
                0.0
            },
            first_byte: ms((first - app.max(connect)).max(0.0)),
        },
        ms(total),
    ))
}

/// What a curl exit code means.
pub fn curl_error(code: i32) -> String {
    match code {
        6 => "名前を解決できません (DNS)".into(),
        7 => "接続できません (拒否・到達不能)".into(),
        28 => "タイムアウトしました".into(),
        35 => "TLS の接続に失敗しました".into(),
        47 => "リダイレクトが多すぎます".into(),
        51 | 60 => "証明書を検証できません (期限切れ・名前の不一致・自己署名など)".into(),
        52 => "サーバーが何も返しませんでした".into(),
        56 => "受信中に切断されました".into(),
        n => format!("curl エラー {n}"),
    }
}

fn check_http(url: &str) -> Sample {
    let at = store::now();
    let out = cmd::run(
        "/usr/bin/curl",
        &[
            "-s",
            "-o",
            "/dev/null",
            "-L",
            "--max-redirs",
            "5",
            "--max-time",
            "15",
            "-A",
            "Net4nalyzer-monitor",
            "-w",
            "%{http_code} %{time_namelookup} %{time_connect} %{time_appconnect} %{time_starttransfer} %{time_total}",
            url,
        ],
        Duration::from_secs(20),
    );
    let Ok(out) = out else {
        return Sample {
            at,
            ok: false,
            ms: None,
            status: None,
            timing: None,
            error: Some("curl を実行できません".into()),
        };
    };
    let parsed = parse_curl_w(&out.stdout);
    match (out.status, parsed) {
        (Some(0), Some((code, timing, total))) => {
            let ok = (200..400).contains(&code);
            Sample {
                at,
                ok,
                ms: Some(total),
                status: Some(code),
                timing: Some(timing),
                error: (!ok).then(|| format!("HTTP {code}")),
            }
        }
        (status, _) => Sample {
            at,
            ok: false,
            ms: None,
            status: None,
            timing: None,
            error: Some(curl_error(status.unwrap_or(-1))),
        },
    }
}

fn check_tcp(host: &str, port: u16) -> Sample {
    let at = store::now();
    let t = Instant::now();
    let addrs: Vec<_> = match (host, port).to_socket_addrs() {
        Ok(a) => a.collect(),
        Err(_) => {
            return Sample {
                at,
                ok: false,
                ms: None,
                status: None,
                timing: None,
                error: Some("名前を解決できません (DNS)".into()),
            };
        }
    };
    let mut last_err = "アドレスがありません".to_owned();
    for a in addrs {
        match TcpStream::connect_timeout(&a, Duration::from_secs(5)) {
            Ok(_) => {
                return Sample {
                    at,
                    ok: true,
                    ms: Some(t.elapsed().as_secs_f64() * 1000.0),
                    status: None,
                    timing: None,
                    error: None,
                };
            }
            Err(e) => {
                last_err = match e.kind() {
                    std::io::ErrorKind::ConnectionRefused => {
                        "接続を拒否されました (ポートが閉じています)".into()
                    }
                    std::io::ErrorKind::TimedOut => "タイムアウトしました".into(),
                    _ => format!("接続できません ({e})"),
                }
            }
        }
    }
    Sample {
        at,
        ok: false,
        ms: None,
        status: None,
        timing: None,
        error: Some(last_err),
    }
}

/// Runs one check (blocks up to ~20 s).
pub fn check(m: &Monitor) -> Sample {
    match m.parsed() {
        Ok(Target::Http(url)) => check_http(&url),
        Ok(Target::Tcp { host, port, .. }) => check_tcp(&host, port),
        Err(e) => Sample {
            at: store::now(),
            ok: false,
            ms: None,
            status: None,
            timing: None,
            error: Some(e),
        },
    }
}

/// Reads the certificate of a monitor's TLS endpoint (up to ~8 s); `None` when it has none.
pub fn check_cert(m: &Monitor) -> Option<CertState> {
    let (host, port) = m.parsed().ok()?.tls_endpoint()?;
    let sni = host
        .parse::<std::net::IpAddr>()
        .is_err()
        .then_some(host.as_str());
    let cert = probe::server_certificate(&host, port, sni);
    Some(CertState {
        checked_at: store::now(),
        expires: cert.as_ref().and_then(|c| c.not_after_unix),
        subject: cert.as_ref().and_then(|c| c.common_name.clone()),
        issuer: cert.as_ref().map(|c| c.issuer.clone()),
    })
}

/// A fresh id for a new monitor.
pub fn new_id() -> String {
    format!("m{:x}", (store::now() * 1000.0) as u64)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mon(id: &str) -> Monitor {
        Monitor {
            id: id.into(),
            name: "NAS".into(),
            target: "https://nas.example:5001/".into(),
            interval_secs: 60,
            enabled: true,
        }
    }

    fn sample(at: f64, ok: bool) -> Sample {
        Sample {
            at,
            ok,
            ms: ok.then_some(12.0),
            status: None,
            timing: None,
            error: (!ok).then(|| "x".into()),
        }
    }

    #[test]
    fn parses_targets() {
        assert_eq!(
            Target::parse("https://a.example/x").unwrap(),
            Target::Http("https://a.example/x".into())
        );
        assert_eq!(
            Target::parse("a.example").unwrap(),
            Target::Http("https://a.example".into())
        );
        assert_eq!(
            Target::parse("nas.local:22").unwrap(),
            Target::Tcp {
                host: "nas.local".into(),
                port: 22,
                tls: false
            }
        );
        assert_eq!(
            Target::parse("tls://mail.example").unwrap().tls_endpoint(),
            Some(("mail.example".into(), 443))
        );
        assert_eq!(
            Target::parse("[2001:db8::1]:8443").unwrap(),
            Target::Tcp {
                host: "2001:db8::1".into(),
                port: 8443,
                tls: false
            }
        );
        assert!(Target::parse("host:abc").is_err());
        assert!(Target::parse("").is_err());
        assert_eq!(
            Target::parse("https://u@nas.example:5001/a")
                .unwrap()
                .tls_endpoint(),
            Some(("nas.example".into(), 5001))
        );
        assert_eq!(
            Target::parse("http://a.example").unwrap().tls_endpoint(),
            None
        );
        assert_eq!(Target::parse("a.example:80").unwrap().tls_endpoint(), None);
    }

    #[test]
    fn parses_curl_output() {
        let (code, t, total) = parse_curl_w("200 0.004 0.020 0.060 0.110 0.150").unwrap();
        assert_eq!(code, 200);
        assert!((t.dns - 4.0).abs() < 1e-9);
        assert!((t.connect - 16.0).abs() < 1e-9);
        assert!((t.tls - 40.0).abs() < 1e-9);
        assert!((t.first_byte - 50.0).abs() < 1e-9);
        assert!((total - 150.0).abs() < 1e-9);
        let (_, plain, _) = parse_curl_w("301 0.001 0.002 0.000 0.010 0.010").unwrap();
        assert_eq!(plain.tls, 0.0);
        assert!((plain.first_byte - 8.0).abs() < 1e-9);
        assert!(parse_curl_w("000").is_none());
        assert!(curl_error(6).contains("DNS"));
    }

    #[test]
    fn down_up_and_uptime() {
        let mut b = MonitorBook::in_memory();
        b.upsert(mon("a")).unwrap();
        assert!(b.record("a", sample(100.0, true)).is_empty());
        // A single failure isn't an outage.
        assert!(b.record("a", sample(160.0, false)).is_empty());
        assert!(!b.is_down("a"));
        let down = b.record("a", sample(220.0, false));
        assert!(matches!(&down[..], [Alert::Down { .. }]));
        assert_eq!(b.down_count(), 1);
        let up = b.record("a", sample(280.0, true));
        assert!(
            matches!(&up[..], [Alert::Up { after_secs, .. }] if (*after_secs - 120.0).abs() < 1e-9)
        );
        assert_eq!(b.down_count(), 0);
        assert_eq!(b.uptime("a", 0.0), Some(0.5));
        assert_eq!(b.uptime("a", 250.0), Some(1.0));
        assert_eq!(b.uptime("zzz", 0.0), None);
        assert!(b.due(300.0).is_empty());
        assert_eq!(b.due(340.0).len(), 1);
        // Editing the target starts a fresh history.
        let mut m = mon("a");
        m.target = "nas.example:22".into();
        b.upsert(m).unwrap();
        assert!(b.samples("a").is_empty());
        assert!(
            b.upsert(Monitor {
                target: "x:y".into(),
                ..mon("b")
            })
            .is_err()
        );
        b.remove("a");
        assert!(b.monitors.is_empty());
    }

    #[test]
    fn warns_once_per_certificate() {
        let mut b = MonitorBook::in_memory();
        b.upsert(mon("a")).unwrap();
        let now = 1_000_000.0;
        let c = |exp: f64| CertState {
            checked_at: now,
            expires: Some(exp),
            subject: None,
            issuer: None,
        };
        assert!(b.record_cert("a", c(now + 30.0 * 86_400.0)).is_empty());
        let w = b.record_cert("a", c(now + 10.0 * 86_400.0));
        assert!(
            matches!(&w[..], [Alert::CertExpiring { days, .. }] if (*days - 10.0).abs() < 1e-9)
        );
        assert!(b.record_cert("a", c(now + 10.0 * 86_400.0)).is_empty());
        // A renewed certificate that again nears expiry warns again.
        assert_eq!(b.record_cert("a", c(now + 5.0 * 86_400.0)).len(), 1);
        assert!(!b.cert_due("a", now + 3600.0));
        assert!(b.cert_due("a", now + 13.0 * 3600.0));
    }

    #[test]
    #[ignore = "talks to the internet"]
    fn live_checks() {
        let m = Monitor {
            id: "x".into(),
            name: "x".into(),
            target: "https://www.apple.com".into(),
            interval_secs: 60,
            enabled: true,
        };
        println!("{:?}", check(&m));
        println!("{:?}", check_cert(&m));
        let t = Monitor {
            target: "one.one.one.one:53".into(),
            ..m
        };
        println!("{:?}", check(&t));
    }
}
