//! Measurements for other tools: `watch` prints JSON Lines (or a table) at an interval, and
//! `metrics` renders them in the Prometheus text format, once or served on 127.0.0.1.

use std::io::{BufRead, BufReader, Write};
use std::net::{Ipv4Addr, TcpListener, TcpStream};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use net4nalyzer_common::{format, store};
use net4nalyzer_devices::DeviceBook;
use net4nalyzer_devices::monitor::MonitorBook;
use net4nalyzer_security::events::{EventLog, Severity};
use net4nalyzer_traffic::bandwidth::{BandwidthSampler, BandwidthSnapshot};
use net4nalyzer_traffic::call::{self, CallMonitor, MediaSampler};
use net4nalyzer_traffic::call_history::CallHistory;
use net4nalyzer_traffic::latency::LatencyMonitor;
use net4nalyzer_traffic::{apps, info, speedtest, wifi};
use serde_json::{Value, json};

/// Default port of `metrics --serve`. Listed in the security scope's known ports.
pub const METRICS_PORT: u16 = 9877;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Part {
    Bandwidth,
    Ping,
    Wifi,
    Call,
}

impl Part {
    fn parse(s: &str) -> Option<Part> {
        Some(match s {
            "bandwidth" | "bw" => Part::Bandwidth,
            "ping" | "latency" => Part::Ping,
            "wifi" | "wi-fi" => Part::Wifi,
            "call" | "calls" => Part::Call,
            _ => return None,
        })
    }
}

/// `watch` / `metrics` options.
#[derive(Debug, Clone, PartialEq)]
pub struct Options {
    pub parts: Vec<Part>,
    pub interval: f64,
    /// Stop after this many lines (`None`: until interrupted).
    pub count: Option<u64>,
    pub serve: bool,
    pub port: u16,
}

/// Parses `[bandwidth|ping|wifi ...] [--interval SECS] [--count N] [--serve] [--port N]`.
pub fn parse_options(args: &[&str]) -> Result<Options, String> {
    let mut o = Options {
        parts: Vec::new(),
        interval: 5.0,
        count: None,
        serve: false,
        port: METRICS_PORT,
    };
    let mut it = args.iter();
    while let Some(a) = it.next() {
        let mut value = |name: &str| it.next().copied().ok_or(format!("{name} needs a value"));
        match *a {
            "--interval" | "-i" => {
                o.interval = value("--interval")?
                    .parse()
                    .ok()
                    .filter(|v: &f64| *v >= 1.0)
                    .ok_or("--interval must be a number of seconds, at least 1")?;
            }
            "--count" | "-n" => {
                o.count = Some(
                    value("--count")?
                        .parse()
                        .map_err(|_| "--count must be a number")?,
                );
            }
            "--serve" => o.serve = true,
            "--port" => {
                o.port = value("--port")?
                    .parse()
                    .ok()
                    .filter(|p| *p > 0)
                    .ok_or("--port must be 1-65535")?;
            }
            other => match Part::parse(other) {
                Some(p) if !o.parts.contains(&p) => o.parts.push(p),
                Some(_) => {}
                None => return Err(format!("unknown target or option: {other}")),
            },
        }
    }
    if o.parts.is_empty() {
        o.parts = vec![Part::Bandwidth, Part::Ping, Part::Wifi, Part::Call];
    }
    Ok(o)
}

/// Keeps the samplers between rounds.
struct Collector {
    parts: Vec<Part>,
    bandwidth: BandwidthSampler,
    latency: LatencyMonitor,
    media: MediaSampler,
    /// Its history stays in memory: the app records the calls, so they aren't counted twice.
    calls: CallMonitor,
}

impl Collector {
    fn new(parts: &[Part]) -> Collector {
        let mut bandwidth = BandwidthSampler::new();
        bandwidth.sample();
        let mut latency = LatencyMonitor::new();
        if parts.contains(&Part::Ping) || parts.contains(&Part::Call) {
            latency.set_gateway(info::read().gateway.as_deref());
        }
        let mut media = MediaSampler::new();
        if parts.contains(&Part::Call) {
            media.sample();
        }
        Collector {
            parts: parts.to_vec(),
            bandwidth,
            latency,
            media,
            calls: CallMonitor::new(),
        }
    }

    fn has(&self, p: Part) -> bool {
        self.parts.contains(&p)
    }

    /// One round as a JSON object (ping takes up to ~2 s).
    fn round(&mut self) -> Value {
        let mut out = serde_json::Map::new();
        out.insert("time".into(), json!(store::now()));
        if self.has(Part::Ping) || self.has(Part::Call) {
            self.latency.tick();
        }
        if self.has(Part::Ping) {
            let ping: serde_json::Map<String, Value> = self
                .latency
                .stats()
                .into_iter()
                .map(|(label, s)| {
                    (
                        label,
                        json!({"rtt_ms": s.last, "avg_ms": s.average, "jitter_ms": s.jitter, "loss_percent": s.loss_percent}),
                    )
                })
                .collect();
            out.insert("ping".into(), Value::Object(ping));
        }
        let snap =
            (self.has(Part::Bandwidth) || self.has(Part::Call)).then(|| self.bandwidth.sample());
        let link = snap
            .as_ref()
            .map(|s| (s.current.download, s.current.upload));
        if self.has(Part::Bandwidth)
            && let Some(s) = snap
        {
            // Interfaces that never carried a byte (spare en*, idle tunnels) are left out.
            let used: Vec<String> = net4nalyzer_traffic::bandwidth::read_counters()
                .into_iter()
                .filter(|c| c.rx_bytes + c.tx_bytes > 0)
                .map(|c| c.name)
                .collect();
            out.insert("bandwidth".into(), bandwidth_json(&s, &used));
        }
        if self.has(Part::Wifi) {
            out.insert(
                "wifi".into(),
                match wifi::read() {
                    Some(w) => json!({
                        "interface": w.interface, "ssid": w.ssid, "rssi_dbm": w.rssi, "noise_dbm": w.noise,
                        "snr_db": w.snr(), "tx_rate_mbps": w.tx_rate, "channel": w.channel, "band": w.band,
                    }),
                    None => Value::Null,
                },
            );
        }
        if self.has(Part::Call) {
            out.insert("call".into(), self.call_round(link));
        }
        Value::Object(out)
    }

    /// Meeting-app media since the last round, the call (if any) and its assessment.
    fn call_round(&mut self, link: Option<(f64, f64)>) -> Value {
        let now = store::now();
        let flows = self.media.sample().unwrap_or_default();
        self.calls.observe(now, flows);
        let net = info::read();
        let wifi = (net.connection_type == info::ConnectionType::WiFi)
            .then(wifi::read)
            .flatten();
        // Per-process traffic costs a second of nettop: only while a meeting app moves media.
        let apps = if self.calls.flows.is_empty() {
            Vec::new()
        } else {
            apps::sample().unwrap_or_default()
        };
        let history = speedtest::SpeedTestHistory::load();
        let stats = self.latency.stats();
        let assessment = call::assess(&call::Inputs {
            media: self.calls.media(),
            link,
            speed: history.latest(),
            latency: &stats,
            wifi: wifi.as_ref(),
            apps: &apps,
            now,
        });
        let ctx = call::Context {
            internet: call::internet(&stats),
            ..Default::default()
        };
        self.calls.assessed(now, assessment.clone(), &ctx);
        let session = self.calls.session.as_ref();
        json!({
            "active": session.is_some(),
            "app": session.map(|s| s.app.id()),
            "app_name": session.map(|s| s.app.name()),
            "started": session.map(|s| s.started),
            "level": session.map(|_| assessment.level.id()),
            "issues": session.map_or(Vec::new(), |_| assessment.issues.iter().map(|i| json!({
                "cause": i.cause.id(), "level": i.level.id(), "title": i.title, "advice": i.advice,
            })).collect()),
            "media": self.calls.flows.iter().map(|f| json!({
                "app": f.app.id(), "download_bytes_per_sec": f.download, "upload_bytes_per_sec": f.upload, "server": f.server,
            })).collect::<Vec<_>>(),
        })
    }
}

fn bandwidth_json(s: &BandwidthSnapshot, used: &[String]) -> Value {
    json!({
        "download_bytes_per_sec": s.current.download,
        "upload_bytes_per_sec": s.current.upload,
        "interfaces": s.per_interface.iter().filter(|i| used.contains(&i.name)).map(|i| json!({
            "name": i.name, "download_bytes_per_sec": i.download, "upload_bytes_per_sec": i.upload,
        })).collect::<Vec<_>>(),
    })
}

/// A readable line for `watch` without `--json`.
fn human(v: &Value) -> String {
    let mut parts = vec![format::time_of_day(v["time"].as_f64().unwrap_or(0.0))];
    if let Some(b) = v.get("bandwidth") {
        parts.push(format!(
            "↓{} ↑{}",
            format::bitrate(b["download_bytes_per_sec"].as_f64().unwrap_or(0.0) * 8.0),
            format::bitrate(b["upload_bytes_per_sec"].as_f64().unwrap_or(0.0) * 8.0)
        ));
    }
    if let Some(Value::Object(p)) = v.get("ping") {
        for (label, s) in p {
            parts.push(format!("{label} {}", format::ms(s["rtt_ms"].as_f64())));
        }
    }
    if let Some(w) = v.get("wifi").filter(|w| !w.is_null()) {
        parts.push(match w["rssi_dbm"].as_i64() {
            Some(r) => format!("Wi-Fi {r} dBm"),
            None => "Wi-Fi —".into(),
        });
    }
    if let Some(c) = v.get("call") {
        parts.push(match c["app_name"].as_str() {
            Some(app) => {
                let level = c["level"].as_str().unwrap_or("");
                let mut t = format!(
                    "{app} 通話中 {}",
                    match level {
                        "poor" => "不安定",
                        "fair" => "注意",
                        _ => "良好",
                    }
                );
                if let Some(top) = c["issues"].get(0).and_then(|i| i["title"].as_str()) {
                    t.push_str(&format!(" ({top})"));
                }
                t
            }
            None => "通話なし".into(),
        });
    }
    parts.join("  ")
}

/// `net4nalyzer watch`.
pub fn watch(args: &[&str], as_json: bool) -> i32 {
    let o = match parse_options(args) {
        Ok(o) => o,
        Err(e) => {
            eprintln!(
                "{e}\nusage: net4nalyzer watch [bandwidth|ping|wifi|call ...] [--interval SECS] [--count N] [--json]"
            );
            return 2;
        }
    };
    let mut c = Collector::new(&o.parts);
    let mut n = 0;
    loop {
        let started = std::time::Instant::now();
        let v = c.round();
        let line = if as_json { v.to_string() } else { human(&v) };
        let mut out = std::io::stdout().lock();
        // A closed pipe (`| head`) ends the watch.
        if writeln!(out, "{line}").and_then(|_| out.flush()).is_err() {
            return 0;
        }
        drop(out);
        n += 1;
        if o.count.is_some_and(|c| n >= c) {
            return 0;
        }
        let wait = Duration::from_secs_f64(o.interval).saturating_sub(started.elapsed());
        std::thread::sleep(wait);
    }
}

fn escape(v: &str) -> String {
    v.replace('\\', "\\\\")
        .replace('"', "\\\"")
        .replace('\n', "\\n")
}

/// Builds a Prometheus text exposition.
#[derive(Default)]
pub struct Exposition {
    text: String,
}

impl Exposition {
    pub fn family(&mut self, name: &str, kind: &str, help: &str) {
        self.text
            .push_str(&format!("# HELP {name} {help}\n# TYPE {name} {kind}\n"));
    }

    pub fn sample(&mut self, name: &str, labels: &[(&str, &str)], value: f64) {
        self.text.push_str(name);
        if !labels.is_empty() {
            let l: Vec<String> = labels
                .iter()
                .map(|(k, v)| format!("{k}=\"{}\"", escape(v)))
                .collect();
            self.text.push_str(&format!("{{{}}}", l.join(",")));
        }
        let v = if value.is_nan() {
            "NaN".to_owned()
        } else {
            format!("{value}")
        };
        self.text.push_str(&format!(" {v}\n"));
    }

    pub fn finish(self) -> String {
        self.text
    }
}

/// Renders one round plus the stored state (devices, security events, monitors).
fn render(v: &Value, interfaces: &[(String, u64, u64)]) -> String {
    let mut e = Exposition::default();
    if let Some(b) = v.get("bandwidth") {
        e.family(
            "net4nalyzer_throughput_bytes",
            "gauge",
            "Current throughput in bytes per second.",
        );
        for i in b["interfaces"].as_array().into_iter().flatten() {
            let name = i["name"].as_str().unwrap_or("");
            e.sample(
                "net4nalyzer_throughput_bytes",
                &[("iface", name), ("direction", "rx")],
                i["download_bytes_per_sec"].as_f64().unwrap_or(0.0),
            );
            e.sample(
                "net4nalyzer_throughput_bytes",
                &[("iface", name), ("direction", "tx")],
                i["upload_bytes_per_sec"].as_f64().unwrap_or(0.0),
            );
        }
        e.family(
            "net4nalyzer_interface_bytes_total",
            "counter",
            "Bytes through the interface since boot.",
        );
        for (name, rx, tx) in interfaces {
            e.sample(
                "net4nalyzer_interface_bytes_total",
                &[("iface", name), ("direction", "rx")],
                *rx as f64,
            );
            e.sample(
                "net4nalyzer_interface_bytes_total",
                &[("iface", name), ("direction", "tx")],
                *tx as f64,
            );
        }
    }
    if let Some(Value::Object(p)) = v.get("ping") {
        e.family(
            "net4nalyzer_ping_rtt_ms",
            "gauge",
            "Last ping round-trip time in milliseconds (NaN when lost).",
        );
        for (label, s) in p {
            e.sample(
                "net4nalyzer_ping_rtt_ms",
                &[("target", label)],
                s["rtt_ms"].as_f64().unwrap_or(f64::NAN),
            );
        }
        e.family(
            "net4nalyzer_ping_loss_ratio",
            "gauge",
            "Share of recent pings lost (0-1).",
        );
        for (label, s) in p {
            e.sample(
                "net4nalyzer_ping_loss_ratio",
                &[("target", label)],
                s["loss_percent"].as_f64().unwrap_or(0.0) / 100.0,
            );
        }
    }
    if let Some(w) = v.get("wifi").filter(|w| !w.is_null()) {
        let iface = w["interface"].as_str().unwrap_or("");
        for (name, key, help) in [
            (
                "net4nalyzer_wifi_rssi_dbm",
                "rssi_dbm",
                "Wi-Fi signal strength in dBm.",
            ),
            (
                "net4nalyzer_wifi_noise_dbm",
                "noise_dbm",
                "Wi-Fi noise level in dBm.",
            ),
            (
                "net4nalyzer_wifi_tx_rate_mbps",
                "tx_rate_mbps",
                "Wi-Fi transmit rate in Mbit/s.",
            ),
        ] {
            if let Some(x) = w[key].as_f64() {
                e.family(name, "gauge", help);
                e.sample(name, &[("iface", iface)], x);
            }
        }
    }
    if let Some(c) = v.get("call") {
        render_call(&mut e, c);
    }
    render_call_history(&mut e, &CallHistory::load());
    let book = DeviceBook::load();
    e.family(
        "net4nalyzer_devices_online",
        "gauge",
        "LAN devices online at the last scan (by the app or `net4nalyzer scan`).",
    );
    e.sample(
        "net4nalyzer_devices_online",
        &[],
        book.online_count() as f64,
    );
    let log = EventLog::load();
    e.family(
        "net4nalyzer_security_events_total",
        "counter",
        "Security events in the log, by severity.",
    );
    for (sev, name) in [
        (Severity::Info, "info"),
        (Severity::Warning, "warning"),
        (Severity::Critical, "critical"),
    ] {
        let n = log.events().iter().filter(|x| x.severity == sev).count();
        e.sample(
            "net4nalyzer_security_events_total",
            &[("severity", name)],
            n as f64,
        );
    }
    let monitors = MonitorBook::load();
    if !monitors.monitors.is_empty() {
        e.family(
            "net4nalyzer_monitor_up",
            "gauge",
            "1 when the endpoint monitor's last check succeeded.",
        );
        for m in monitors.monitors.iter().filter(|m| m.enabled) {
            if let Some(l) = monitors.last(&m.id) {
                e.sample(
                    "net4nalyzer_monitor_up",
                    &[("name", &m.name), ("target", &m.target)],
                    f64::from(u8::from(l.ok)),
                );
            }
        }
        e.family(
            "net4nalyzer_monitor_response_ms",
            "gauge",
            "Response time of the endpoint monitor's last successful check.",
        );
        for m in monitors.monitors.iter().filter(|m| m.enabled) {
            if let Some(ms) = monitors.last(&m.id).and_then(|l| l.ms) {
                e.sample(
                    "net4nalyzer_monitor_response_ms",
                    &[("name", &m.name), ("target", &m.target)],
                    ms,
                );
            }
        }
    }
    e.finish()
}

fn render_call(e: &mut Exposition, c: &Value) {
    let active = c["app"].as_str();
    e.family(
        "net4nalyzer_call_active",
        "gauge",
        "1 for the meeting app in a call (media for a few seconds), 0 for the others.",
    );
    for app in call::MeetingApp::ALL {
        e.sample(
            "net4nalyzer_call_active",
            &[("app", app.id())],
            f64::from(u8::from(active == Some(app.id()))),
        );
    }
    let media = c["media"].as_array().cloned().unwrap_or_default();
    if !media.is_empty() {
        e.family(
            "net4nalyzer_call_media_bytes",
            "gauge",
            "Media of each meeting app in bytes per second (UDP, DNS/mDNS/QUIC left out).",
        );
        for m in &media {
            let app = m["app"].as_str().unwrap_or("");
            e.sample(
                "net4nalyzer_call_media_bytes",
                &[("app", app), ("direction", "rx")],
                m["download_bytes_per_sec"].as_f64().unwrap_or(0.0),
            );
            e.sample(
                "net4nalyzer_call_media_bytes",
                &[("app", app), ("direction", "tx")],
                m["upload_bytes_per_sec"].as_f64().unwrap_or(0.0),
            );
        }
    }
    e.family(
        "net4nalyzer_call_quality",
        "gauge",
        "Quality of the call in progress: 0 good, 1 fair, 2 poor (NaN when not in a call).",
    );
    let level = match c["level"].as_str() {
        Some("good") => 0.0,
        Some("fair") => 1.0,
        Some("poor") => 2.0,
        _ => f64::NAN,
    };
    e.sample("net4nalyzer_call_quality", &[], level);
    let issues = c["issues"].as_array().cloned().unwrap_or_default();
    if !issues.is_empty() {
        e.family(
            "net4nalyzer_call_issue",
            "gauge",
            "1 for each problem found in the call in progress, by cause and severity.",
        );
        for i in &issues {
            e.sample(
                "net4nalyzer_call_issue",
                &[
                    ("cause", i["cause"].as_str().unwrap_or("")),
                    ("level", i["level"].as_str().unwrap_or("")),
                ],
                1.0,
            );
        }
    }
}

/// The calls the app recorded, per app: how many and their seconds at each level.
fn render_call_history(e: &mut Exposition, history: &CallHistory) {
    let records: Vec<_> = history.records().iter().collect();
    if records.is_empty() {
        return;
    }
    let apps = net4nalyzer_traffic::call_history::by_app(&records);
    let id = |name: &str| {
        call::MeetingApp::ALL
            .into_iter()
            .find(|a| a.name() == name)
            .map_or("other", |a| a.id())
    };
    e.family(
        "net4nalyzer_calls_total",
        "counter",
        "Calls recorded by the app (30 s or longer), by meeting app.",
    );
    for g in &apps {
        e.sample(
            "net4nalyzer_calls_total",
            &[("app", id(&g.name))],
            g.calls as f64,
        );
    }
    e.family(
        "net4nalyzer_call_seconds_total",
        "counter",
        "Seconds of recorded calls at each quality level, by meeting app.",
    );
    for g in &apps {
        for level in call::Level::ALL {
            e.sample(
                "net4nalyzer_call_seconds_total",
                &[("app", id(&g.name)), ("level", level.id())],
                g.seconds[level as usize],
            );
        }
    }
}

fn counters() -> Vec<(String, u64, u64)> {
    net4nalyzer_traffic::bandwidth::read_counters()
        .into_iter()
        .filter(|c| c.rx_bytes + c.tx_bytes > 0)
        .map(|c| (c.name, c.rx_bytes, c.tx_bytes))
        .collect()
}

fn respond(stream: TcpStream, body: &Mutex<String>) {
    let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(5)));
    let mut reader = BufReader::new(&stream);
    let mut request = String::new();
    if reader.read_line(&mut request).is_err() {
        return;
    }
    // Drain the headers.
    let mut line = String::new();
    while reader.read_line(&mut line).is_ok_and(|n| n > 2) {
        line.clear();
    }
    let path = request.split_whitespace().nth(1).unwrap_or("");
    let method = request.split_whitespace().next().unwrap_or("");
    let (status, ctype, text) = match (method, path.split('?').next().unwrap_or("")) {
        ("GET" | "HEAD", "/metrics") => (
            "200 OK",
            "text/plain; version=0.0.4; charset=utf-8",
            body.lock().map(|b| b.clone()).unwrap_or_default(),
        ),
        ("GET" | "HEAD", "/") => (
            "200 OK",
            "text/plain; charset=utf-8",
            "Net4nalyzer: metrics at /metrics\n".to_owned(),
        ),
        _ => ("404 Not Found", "text/plain", "not found\n".to_owned()),
    };
    let mut s = &stream;
    let _ = write!(
        s,
        "HTTP/1.1 {status}\r\nContent-Type: {ctype}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        text.len()
    );
    if method != "HEAD" {
        let _ = s.write_all(text.as_bytes());
    }
}

/// `net4nalyzer metrics`: prints the exposition once, or with `--serve` keeps it fresh and
/// answers `GET /metrics` on 127.0.0.1 only.
pub fn metrics(args: &[&str]) -> i32 {
    let o = match parse_options(args) {
        Ok(o) => o,
        Err(e) => {
            eprintln!(
                "{e}\nusage: net4nalyzer metrics [--serve] [--port N] [--interval SECS] [bandwidth|ping|wifi|call ...]"
            );
            return 2;
        }
    };
    let mut c = Collector::new(&o.parts);
    if !o.serve {
        // Two bandwidth samples a second apart, so the rate isn't the zero of the first.
        std::thread::sleep(Duration::from_secs(1));
        print!("{}", render(&c.round(), &counters()));
        return 0;
    }
    let listener = match TcpListener::bind((Ipv4Addr::LOCALHOST, o.port)) {
        Ok(l) => l,
        Err(e) => {
            eprintln!("cannot listen on 127.0.0.1:{}: {e}", o.port);
            return 1;
        }
    };
    let body = Arc::new(Mutex::new(String::new()));
    {
        let body = body.clone();
        std::thread::spawn(move || {
            loop {
                let started = std::time::Instant::now();
                let text = render(&c.round(), &counters());
                if let Ok(mut b) = body.lock() {
                    *b = text;
                }
                std::thread::sleep(
                    Duration::from_secs_f64(o.interval).saturating_sub(started.elapsed()),
                );
            }
        });
    }
    eprintln!(
        "Serving Prometheus metrics at http://127.0.0.1:{}/metrics (every {} s). Ctrl-C to stop.",
        o.port, o.interval
    );
    for stream in listener.incoming().flatten() {
        let body = body.clone();
        std::thread::spawn(move || respond(stream, &body));
    }
    0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_options() {
        let o = parse_options(&["ping", "wifi", "--interval", "2", "--count", "3"]).unwrap();
        assert_eq!(o.parts, [Part::Ping, Part::Wifi]);
        assert_eq!((o.interval, o.count), (2.0, Some(3)));
        let d = parse_options(&[]).unwrap();
        assert_eq!(d.parts.len(), 4);
        assert_eq!(parse_options(&["call"]).unwrap().parts, [Part::Call]);
        assert_eq!((d.port, d.serve), (METRICS_PORT, false));
        assert!(parse_options(&["--interval", "0.1"]).is_err());
        assert!(parse_options(&["--interval"]).is_err());
        assert!(parse_options(&["disk"]).is_err());
        let s = parse_options(&["--serve", "--port", "9100"]).unwrap();
        assert_eq!((s.serve, s.port), (true, 9100));
    }

    #[test]
    fn renders_exposition() {
        let mut e = Exposition::default();
        e.family("x_rtt_ms", "gauge", "RTT.");
        e.sample("x_rtt_ms", &[("target", "a\"b")], 1.5);
        e.sample("x_rtt_ms", &[], f64::NAN);
        assert_eq!(
            e.finish(),
            "# HELP x_rtt_ms RTT.\n# TYPE x_rtt_ms gauge\nx_rtt_ms{target=\"a\\\"b\"} 1.5\nx_rtt_ms NaN\n"
        );
        let v = json!({
            "time": 0.0,
            "bandwidth": {"interfaces": [{"name": "en0", "download_bytes_per_sec": 10.0, "upload_bytes_per_sec": 2.0}]},
            "ping": {"Router": {"rtt_ms": 1.2, "loss_percent": 50.0}, "Google": {"rtt_ms": null, "loss_percent": 100.0}},
            "wifi": {"interface": "en1", "rssi_dbm": -55, "noise_dbm": null, "tx_rate_mbps": 866.0},
        });
        let text = render(&v, &[("en0".into(), 100, 50)]);
        for want in [
            "net4nalyzer_throughput_bytes{iface=\"en0\",direction=\"rx\"} 10\n",
            "net4nalyzer_interface_bytes_total{iface=\"en0\",direction=\"tx\"} 50\n",
            "net4nalyzer_ping_rtt_ms{target=\"Router\"} 1.2\n",
            "net4nalyzer_ping_rtt_ms{target=\"Google\"} NaN\n",
            "net4nalyzer_ping_loss_ratio{target=\"Router\"} 0.5\n",
            "net4nalyzer_wifi_rssi_dbm{iface=\"en1\"} -55\n",
            "net4nalyzer_security_events_total{severity=\"critical\"}",
            "net4nalyzer_devices_online ",
        ] {
            assert!(text.contains(want), "missing {want:?} in\n{text}");
        }
        assert!(!text.contains("noise"));
        assert!(!text.contains("net4nalyzer_call_active"));

        let in_call = json!({
            "time": 0.0,
            "call": {
                "active": true, "app": "zoom", "app_name": "Zoom", "level": "poor",
                "issues": [{"cause": "uplink_busy", "level": "poor", "title": "上り回線が混雑しています"}],
                "media": [{"app": "zoom", "download_bytes_per_sec": 250000.0, "upload_bytes_per_sec": 120000.0}],
            },
        });
        let text = render(&in_call, &[]);
        for want in [
            "net4nalyzer_call_active{app=\"zoom\"} 1\n",
            "net4nalyzer_call_active{app=\"teams\"} 0\n",
            "net4nalyzer_call_media_bytes{app=\"zoom\",direction=\"tx\"} 120000\n",
            "net4nalyzer_call_quality 2\n",
            "net4nalyzer_call_issue{cause=\"uplink_busy\",level=\"poor\"} 1\n",
        ] {
            assert!(text.contains(want), "missing {want:?} in\n{text}");
        }
        assert!(human(&in_call).contains("Zoom 通話中 不安定 (上り回線が混雑しています)"));
        let idle = json!({"time": 0.0, "call": {"active": false, "app": null, "level": null, "issues": [], "media": []}});
        assert!(render(&idle, &[]).contains("net4nalyzer_call_quality NaN\n"));
        assert!(human(&idle).contains("通話なし"));

        let mut e = Exposition::default();
        let mut h = CallHistory::in_memory();
        h.push(net4nalyzer_traffic::call_history::CallRecord {
            app: call::MeetingApp::Teams,
            started: 0.0,
            ended: 600.0,
            seconds: [500.0, 40.0, 60.0],
            downloaded: 0.0,
            uploaded: 0.0,
            causes: Vec::new(),
            hours: Vec::new(),
            network: None,
            wired: false,
            rtt: None,
            jitter: None,
            loss: None,
        });
        render_call_history(&mut e, &h);
        let text = e.finish();
        assert!(
            text.contains("net4nalyzer_calls_total{app=\"teams\"} 1\n"),
            "{text}"
        );
        assert!(text.contains("net4nalyzer_call_seconds_total{app=\"teams\",level=\"poor\"} 60\n"));
        assert!(human(&v).contains("Router 1.2"));
    }
}
