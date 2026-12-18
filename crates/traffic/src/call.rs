//! Video-call quality: which meeting app is in a call, how much its media uses, whether the link
//! keeps up, and what to do when it doesn't.
//!
//! - [`MediaSampler`] reads every UDP socket from `nettop` and turns byte counters into the media
//!   rate of each meeting app ([`MediaFlow`]). Native apps are known by their executable or bundle;
//!   calls in a browser (Google Meet, Teams on the web…) by WebRTC traffic: UDP that isn't DNS,
//!   mDNS or QUIC on 443, named after the service when the remote port is one of its media ports.
//! - [`CallTracker`] decides when a call starts and ends.
//! - [`assess`] grades the call (or, without one, the link) from the media, the link's rate, the
//!   latest speed test, the ping statistics, Wi-Fi and the other apps' traffic, and explains each
//!   problem with a cause and advice. [`precheck`] is the same before a call, with a verdict on
//!   which kind of call the line can carry.
//! - [`CallMonitor`] keeps the call's timeline and decides when to notify.

use crate::apps::{self, ProcessTraffic};
use crate::latency::{LatencyStats, ROUTER_LABEL};
use crate::speedtest::SpeedTestResult;
use crate::wifi::WiFiInfo;
use net4nalyzer_common::{cmd, format};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, VecDeque};
use std::time::Duration;

// MARK: meeting apps

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub enum MeetingApp {
    Zoom,
    Teams,
    Meet,
    Webex,
    FaceTime,
    Slack,
    Discord,
    Line,
    Chime,
    Skype,
    /// WebRTC in a browser whose service the ports don't give away.
    Browser,
}

impl MeetingApp {
    pub const ALL: [MeetingApp; 11] = [
        MeetingApp::Zoom,
        MeetingApp::Teams,
        MeetingApp::Meet,
        MeetingApp::Webex,
        MeetingApp::FaceTime,
        MeetingApp::Slack,
        MeetingApp::Discord,
        MeetingApp::Line,
        MeetingApp::Chime,
        MeetingApp::Skype,
        MeetingApp::Browser,
    ];

    /// For metric labels and JSON.
    pub fn id(self) -> &'static str {
        match self {
            MeetingApp::Zoom => "zoom",
            MeetingApp::Teams => "teams",
            MeetingApp::Meet => "meet",
            MeetingApp::Webex => "webex",
            MeetingApp::FaceTime => "facetime",
            MeetingApp::Slack => "slack",
            MeetingApp::Discord => "discord",
            MeetingApp::Line => "line",
            MeetingApp::Chime => "chime",
            MeetingApp::Skype => "skype",
            MeetingApp::Browser => "browser",
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            MeetingApp::Zoom => "Zoom",
            MeetingApp::Teams => "Microsoft Teams",
            MeetingApp::Meet => "Google Meet",
            MeetingApp::Webex => "Webex",
            MeetingApp::FaceTime => "FaceTime",
            MeetingApp::Slack => "Slack (ハドル)",
            MeetingApp::Discord => "Discord",
            MeetingApp::Line => "LINE",
            MeetingApp::Chime => "Amazon Chime",
            MeetingApp::Skype => "Skype",
            MeetingApp::Browser => "ブラウザの通話 (WebRTC)",
        }
    }
}

/// The meeting app a process belongs to, from its executable name and outermost `.app` bundle.
/// Browsers are not meeting apps here; see [`is_browser`].
pub fn identify(exe: &str, bundle: Option<&str>) -> Option<MeetingApp> {
    let exe = exe.to_ascii_lowercase();
    let bundle = bundle
        .and_then(|b| b.rsplit('/').next())
        .unwrap_or("")
        .to_ascii_lowercase();
    let either = |needle: &str| exe.contains(needle) || bundle.contains(needle);
    Some(
        if either("zoom.us") || exe == "cpthost" || exe == "caphost" {
            MeetingApp::Zoom
        } else if either("microsoft teams") || exe.starts_with("msteams") {
            MeetingApp::Teams
        } else if either("webex") || bundle.starts_with("cisco webex") {
            MeetingApp::Webex
        } else if exe == "avconferenced" || bundle == "facetime.app" {
            // FaceTime's media runs in avconferenced, not in the app.
            MeetingApp::FaceTime
        } else if bundle == "slack.app" {
            MeetingApp::Slack
        } else if bundle == "discord.app" {
            MeetingApp::Discord
        } else if bundle == "line.app" {
            MeetingApp::Line
        } else if bundle == "amazon chime.app" {
            MeetingApp::Chime
        } else if bundle.starts_with("skype") {
            MeetingApp::Skype
        } else {
            return None;
        },
    )
}

/// Browsers (and Safari's networking process), whose WebRTC traffic may be a call.
pub fn is_browser(exe: &str, bundle: Option<&str>) -> bool {
    let exe = exe.to_ascii_lowercase();
    let bundle = bundle
        .and_then(|b| b.rsplit('/').next())
        .unwrap_or("")
        .to_ascii_lowercase();
    exe == "com.apple.webkit.networking"
        || [
            "google chrome",
            "safari",
            "microsoft edge",
            "firefox",
            "arc.app",
            "brave browser",
            "vivaldi",
            "opera",
            "chromium",
        ]
        .iter()
        .any(|b| bundle.starts_with(b))
}

/// The service whose media servers listen on a remote UDP port.
pub fn service_for_port(port: u16) -> Option<MeetingApp> {
    match port {
        8801..=8810 => Some(MeetingApp::Zoom),
        19302..=19309 => Some(MeetingApp::Meet),
        3478..=3481 => Some(MeetingApp::Teams),
        9000 | 5004 => Some(MeetingApp::Webex),
        _ => None,
    }
}

/// UDP that is never call media: DNS, NTP, NetBIOS, DHCP, SSDP, mDNS and QUIC (HTTP/3).
fn is_background_port(port: u16) -> bool {
    matches!(port, 53 | 67 | 68 | 123 | 137 | 138 | 443 | 1900 | 5353)
}

// MARK: UDP sockets

/// One UDP socket line from `nettop -m udp`, with the process it belongs to.
#[derive(Debug, Clone, PartialEq)]
pub struct UdpSocket {
    pub process: String,
    pub pid: i32,
    pub local_port: u16,
    /// `None` for an unconnected socket (`*:*`), as WebRTC often uses.
    pub remote: Option<(String, u16)>,
    /// Cumulative bytes.
    pub bytes_in: f64,
    pub bytes_out: f64,
}

impl UdpSocket {
    fn key(&self) -> SocketKey {
        (self.pid, self.local_port, self.remote.clone())
    }
}

fn endpoint(s: &str, v6: bool) -> Option<(String, u16)> {
    let sep = s.rfind(if v6 { '.' } else { ':' })?;
    let (addr, port) = (&s[..sep], &s[sep + 1..]);
    if port == "*" {
        return None;
    }
    let addr = addr.split('%').next().unwrap_or(addr);
    Some((addr.to_owned(), port.parse().ok()?))
}

/// Parses `nettop -m udp -L 1 -n -x -J bytes_in,bytes_out`: a process line (`name.pid,in,out,`)
/// followed by its sockets (`udp4 192.0.2.2:55565<->203.0.113.9:8801,in,out,`). Sockets without a
/// local port (`*:*`) carry nothing and are skipped.
pub fn parse_udp(text: &str) -> Vec<UdpSocket> {
    let mut out = Vec::new();
    let (mut process, mut pid) = (String::new(), 0i32);
    for line in text.lines() {
        let cols: Vec<&str> = line.split(',').collect();
        let first = cols[0];
        if first.is_empty() {
            continue;
        }
        let v6 = first.starts_with("udp6 ");
        if !(v6 || first.starts_with("udp4 ")) {
            if let Some((name, p)) = first.rsplit_once('.')
                && let Ok(p) = p.parse::<i32>()
            {
                process = name.to_owned();
                pid = p;
            }
            continue;
        }
        let Some((l, r)) = first[5..].split_once("<->") else {
            continue;
        };
        let Some((_, local_port)) = endpoint(l, v6) else {
            continue;
        };
        let num = |i: usize| {
            cols.get(i)
                .and_then(|c| c.parse::<f64>().ok())
                .unwrap_or(0.0)
        };
        out.push(UdpSocket {
            process: process.clone(),
            pid,
            local_port,
            remote: endpoint(r, v6),
            bytes_in: num(1),
            bytes_out: num(2),
        });
    }
    out
}

// MARK: media rates

/// What one meeting app is sending and receiving right now.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct MediaFlow {
    pub app: MeetingApp,
    /// Bytes per second over the last sample.
    pub download: f64,
    pub upload: f64,
    /// Media bytes per second of each process (pid, down, up), to tell them from its other traffic.
    pub processes: Vec<(i32, f64, f64)>,
    /// The busiest remote media endpoint (`address:port`), when the socket is connected.
    pub server: Option<String>,
    /// The processes involved, by executable name.
    pub names: Vec<String>,
}

impl MediaFlow {
    pub fn total(&self) -> f64 {
        self.download + self.upload
    }

    /// Sending video rather than only audio (≈ 250 kbps and more).
    pub fn sending_video(&self) -> bool {
        self.upload * 8.0 >= 250_000.0
    }

    pub fn receiving_video(&self) -> bool {
        self.download * 8.0 >= 250_000.0
    }
}

/// A socket: its process, local port and remote endpoint (`None` when unconnected).
type SocketKey = (i32, u16, Option<(String, u16)>);

/// Turns successive `nettop` UDP readings into per-app media rates.
#[derive(Debug, Default)]
pub struct MediaSampler {
    previous: HashMap<SocketKey, (f64, f64)>,
    time: Option<f64>,
    /// pid -> (executable, bundle), looked up once per process.
    names: HashMap<i32, (String, Option<String>)>,
}

impl MediaSampler {
    pub fn new() -> Self {
        Self::default()
    }

    /// Runs `nettop` once (about 0.1 s) and returns the media of every meeting app since the last
    /// call. The first call only sets the baseline and returns an empty list. `None` if nettop failed.
    pub fn sample(&mut self) -> Option<Vec<MediaFlow>> {
        let out = cmd::stdout(
            "/usr/bin/nettop",
            &[
                "-m",
                "udp",
                "-L",
                "1",
                "-n",
                "-x",
                "-J",
                "bytes_in,bytes_out",
            ],
            Duration::from_secs(5),
        )?;
        let sockets = parse_udp(&out);
        let names = &mut self.names;
        for s in &sockets {
            names
                .entry(s.pid)
                .or_insert_with(|| match apps::executable_path(s.pid) {
                    Some(path) => apps::names_from_path(&path),
                    None => (s.process.clone(), None),
                });
        }
        let names = self.names.clone();
        Some(
            self.record(net4nalyzer_common::store::now(), &sockets, |pid| {
                names.get(&pid).cloned()
            }),
        )
    }

    /// Adds a reading taken at `time`. `name_of` gives a process's executable and bundle.
    pub fn record(
        &mut self,
        time: f64,
        sockets: &[UdpSocket],
        name_of: impl Fn(i32) -> Option<(String, Option<String>)>,
    ) -> Vec<MediaFlow> {
        let elapsed = self.time.map(|t| time - t).filter(|e| *e > 0.05);
        self.time = Some(time);
        let previous = std::mem::take(&mut self.previous);
        for s in sockets {
            self.previous.insert(s.key(), (s.bytes_in, s.bytes_out));
        }
        let Some(elapsed) = elapsed else {
            return Vec::new();
        };
        if self.names.len() > 2000 {
            self.names.clear();
        }

        struct Acc {
            down: f64,
            up: f64,
            processes: HashMap<i32, (f64, f64)>,
            servers: HashMap<String, f64>,
            names: Vec<String>,
            port_hint: Option<MeetingApp>,
        }
        let mut by_app: HashMap<(MeetingApp, bool), Acc> = HashMap::new();
        for s in sockets {
            if is_background_port(s.local_port)
                || s.remote.as_ref().is_some_and(|r| is_background_port(r.1))
            {
                continue;
            }
            let (exe, bundle) = name_of(s.pid).unwrap_or_else(|| (s.process.clone(), None));
            let hint = s.remote.as_ref().and_then(|r| service_for_port(r.1));
            let (app, browser) = match identify(&exe, bundle.as_deref()) {
                Some(app) => (app, false),
                None if is_browser(&exe, bundle.as_deref()) => (MeetingApp::Browser, true),
                None => continue,
            };
            // A socket that existed before adds what it moved since; a new one, all of it.
            let (in0, out0) = previous.get(&s.key()).copied().unwrap_or((0.0, 0.0));
            let din = (s.bytes_in - in0).max(0.0) / elapsed;
            let dout = (s.bytes_out - out0).max(0.0) / elapsed;
            if din + dout <= 0.0 {
                continue;
            }
            let acc = by_app.entry((app, browser)).or_insert_with(|| Acc {
                down: 0.0,
                up: 0.0,
                processes: HashMap::new(),
                servers: HashMap::new(),
                names: Vec::new(),
                port_hint: None,
            });
            acc.down += din;
            acc.up += dout;
            let p = acc.processes.entry(s.pid).or_default();
            p.0 += din;
            p.1 += dout;
            if let Some((addr, port)) = &s.remote {
                let key = if addr.contains(':') {
                    format!("[{addr}]:{port}")
                } else {
                    format!("{addr}:{port}")
                };
                *acc.servers.entry(key).or_default() += din + dout;
            }
            if !acc.names.contains(&exe) {
                acc.names.push(exe);
            }
            acc.port_hint = acc.port_hint.or(hint);
        }
        let mut flows: Vec<MediaFlow> = by_app
            .into_iter()
            .map(|((app, browser), acc)| {
                let app = if browser {
                    acc.port_hint.unwrap_or(MeetingApp::Browser)
                } else {
                    app
                };
                let mut processes: Vec<(i32, f64, f64)> = acc
                    .processes
                    .into_iter()
                    .map(|(pid, (d, u))| (pid, d, u))
                    .collect();
                processes.sort_by_key(|p| p.0);
                let server = acc
                    .servers
                    .into_iter()
                    .max_by(|a, b| a.1.total_cmp(&b.1))
                    .map(|s| s.0);
                MediaFlow {
                    app,
                    download: acc.down,
                    upload: acc.up,
                    processes,
                    server,
                    names: acc.names,
                }
            })
            .collect();
        flows.sort_by(|a, b| b.total().total_cmp(&a.total()));
        flows
    }
}

// MARK: call detection

/// Media at least this fast (both ways together) counts as a call: audio alone is ~60-100 kbps.
pub const CALL_MIN_RATE: f64 = 4_000.0;
/// A browser must also both send and receive this much, so a game or a stream isn't a call.
pub const BROWSER_MIN_EACH_WAY: f64 = 1_000.0;
/// Readings in a row above the threshold before a call starts.
pub const START_READINGS: u32 = 2;
/// Seconds of quiet before a call ends.
pub const END_AFTER: f64 = 20.0;

fn looks_like_call(f: &MediaFlow) -> bool {
    let browserish = matches!(f.app, MeetingApp::Browser | MeetingApp::Meet)
        || f.names.iter().any(|n| is_browser(n, None));
    f.total() >= CALL_MIN_RATE
        && (!browserish || (f.download >= BROWSER_MIN_EACH_WAY && f.upload >= BROWSER_MIN_EACH_WAY))
}

#[derive(Debug, Clone, PartialEq)]
pub enum CallEvent {
    Started(MeetingApp),
    Ended(MeetingApp),
}

/// Decides when a call starts (media for [`START_READINGS`] readings) and ends ([`END_AFTER`] quiet).
#[derive(Debug, Clone, Default)]
pub struct CallTracker {
    active: Option<(MeetingApp, f64)>,
    last_media: f64,
    streak: HashMap<MeetingApp, u32>,
}

impl CallTracker {
    /// The app in a call and when it started.
    pub fn active(&self) -> Option<(MeetingApp, f64)> {
        self.active
    }

    pub fn update(&mut self, time: f64, flows: &[MediaFlow]) -> Option<CallEvent> {
        let calling: Vec<&MediaFlow> = flows.iter().filter(|f| looks_like_call(f)).collect();
        if let Some((app, _)) = self.active {
            if calling.iter().any(|f| f.app == app) {
                self.last_media = time;
            } else if time - self.last_media >= END_AFTER {
                self.active = None;
                self.streak.clear();
                return Some(CallEvent::Ended(app));
            }
            return None;
        }
        self.streak
            .retain(|app, _| calling.iter().any(|f| f.app == *app));
        let mut started = None;
        for f in &calling {
            let n = self.streak.entry(f.app).or_default();
            *n += 1;
            if *n >= START_READINGS && started.is_none() {
                started = Some(f.app);
            }
        }
        let app = started?;
        self.active = Some((app, time));
        self.last_media = time;
        Some(CallEvent::Started(app))
    }
}

// MARK: assessment

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum Level {
    Good,
    Fair,
    Poor,
}

impl Level {
    pub const ALL: [Level; 3] = [Level::Good, Level::Fair, Level::Poor];

    /// For metric labels and JSON.
    pub fn id(self) -> &'static str {
        match self {
            Level::Good => "good",
            Level::Fair => "fair",
            Level::Poor => "poor",
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Level::Good => "良好",
            Level::Fair => "注意",
            Level::Poor => "不安定",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum Cause {
    /// The line's upload is (nearly) full.
    UplinkBusy,
    DownlinkBusy,
    /// Other apps upload / download a lot during the call.
    AppsUploading,
    AppsDownloading,
    /// The line is slower than the call needs.
    SlowUplink,
    SlowDownlink,
    /// The path inside the home / office (to the router) loses or delays packets.
    LocalNetwork,
    /// The path past the router.
    Latency,
    Jitter,
    Loss,
    /// Latency rises with load (bufferbloat).
    Bufferbloat,
    WeakWifi,
    SlowWifi,
    Band24,
    /// No answer from the internet at all.
    Offline,
}

impl Cause {
    pub fn label(self) -> &'static str {
        use Cause::*;
        match self {
            UplinkBusy => "上り回線の混雑",
            DownlinkBusy => "下り回線の混雑",
            AppsUploading => "他のアプリの送信",
            AppsDownloading => "他のアプリの受信",
            SlowUplink => "上り速度の不足",
            SlowDownlink => "下り速度の不足",
            LocalNetwork => "LAN・Wi-Fi の不安定",
            Latency => "遅延",
            Jitter => "ジッター",
            Loss => "パケットロス",
            Bufferbloat => "バッファーブロート",
            WeakWifi => "Wi-Fi の電波",
            SlowWifi => "Wi-Fi のリンク速度",
            Band24 => "2.4 GHz 帯",
            Offline => "インターネット断",
        }
    }

    /// For metric labels and CSV.
    pub fn id(self) -> &'static str {
        use Cause::*;
        match self {
            UplinkBusy => "uplink_busy",
            DownlinkBusy => "downlink_busy",
            AppsUploading => "apps_uploading",
            AppsDownloading => "apps_downloading",
            SlowUplink => "slow_uplink",
            SlowDownlink => "slow_downlink",
            LocalNetwork => "local_network",
            Latency => "latency",
            Jitter => "jitter",
            Loss => "loss",
            Bufferbloat => "bufferbloat",
            WeakWifi => "weak_wifi",
            SlowWifi => "slow_wifi",
            Band24 => "band_2_4ghz",
            Offline => "offline",
        }
    }

    /// One line on what to do, for summaries over many calls.
    pub fn hint(self) -> &'static str {
        use Cause::*;
        match self {
            UplinkBusy | AppsUploading => {
                "通話中はクラウド同期やバックアップを止め、ルーターの QoS で会議アプリを優先してください。"
            }
            DownlinkBusy | AppsDownloading => {
                "通話中のストリーミングや更新を避け、同じ回線の他の機器も確認してください。"
            }
            SlowUplink | SlowDownlink => "回線やプランの見直しを検討してください。",
            LocalNetwork | WeakWifi | SlowWifi | Band24 => {
                "有線 LAN にするか、ルーターに近い場所で 5 / 6 GHz に接続してください。"
            }
            Latency | Jitter | Loss => {
                "回線側の問題です。時間帯で変わるなら混雑、続くなら回線事業者への相談を検討してください。"
            }
            Bufferbloat => "ルーターの SQM (fq_codel / CAKE) を有効にしてください。",
            Offline => "「接続履歴」で断の範囲と時間を確認してください。",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Issue {
    pub cause: Cause,
    pub level: Level,
    pub title: String,
    /// What was measured.
    pub detail: String,
    /// What to do about it.
    pub advice: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Assessment {
    pub level: Level,
    /// Worst first.
    pub issues: Vec<Issue>,
}

impl Assessment {
    fn from(mut issues: Vec<Issue>) -> Self {
        issues.sort_by_key(|i| std::cmp::Reverse(i.level));
        Assessment {
            level: issues.iter().map(|i| i.level).max().unwrap_or(Level::Good),
            issues,
        }
    }
}

/// Thresholds on the internet round trip, jitter and loss (warning, bad). Close to Microsoft's
/// Teams network targets (RTT < 100 ms, jitter < 30 ms, loss < 1%) and ITU-T G.114's 150 ms.
pub const RTT_LIMITS: (f64, f64) = (100.0, 150.0);
pub const JITTER_LIMITS: (f64, f64) = (20.0, 40.0);
pub const LOSS_LIMITS: (f64, f64) = (1.0, 3.0);
/// A speed test older than this is not trusted as the line's capacity.
pub const SPEED_TEST_MAX_AGE: f64 = 7.0 * 86_400.0;

/// What each kind of call needs, in bits per second (download, upload); Zoom's published figures
/// for group meetings: 1080p 3.8 / 3.0 Mbps, 720p 2.6 / 1.8 Mbps, audio ~100 kbps.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum Tier {
    Unusable,
    AudioOnly,
    Video,
    HdVideo,
}

impl Tier {
    pub fn needs(self) -> (f64, f64) {
        match self {
            Tier::HdVideo => (3.8e6, 3.0e6),
            Tier::Video => (2.6e6, 1.8e6),
            Tier::AudioOnly => (0.1e6, 0.1e6),
            Tier::Unusable => (0.0, 0.0),
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Tier::HdVideo => "HD ビデオ通話 (1080p) まで快適",
            Tier::Video => "ビデオ通話 (720p) は可能",
            Tier::AudioOnly => "音声通話のみ推奨",
            Tier::Unusable => "通話は難しい状態",
        }
    }

    fn below(self) -> Tier {
        match self {
            Tier::HdVideo => Tier::Video,
            Tier::Video => Tier::AudioOnly,
            _ => Tier::Unusable,
        }
    }
}

/// Everything [`assess`] looks at. Leave out what isn't known.
#[derive(Debug, Clone, Default)]
pub struct Inputs<'a> {
    /// The call's media, when in a call.
    pub media: Option<&'a MediaFlow>,
    /// The line's current rate in bytes per second (download, upload).
    pub link: Option<(f64, f64)>,
    pub speed: Option<&'a SpeedTestResult>,
    /// Ping statistics per target, the router labelled [`ROUTER_LABEL`].
    pub latency: &'a [(String, LatencyStats)],
    /// Wi-Fi, only when it carries the traffic (not when a wired link is in use).
    pub wifi: Option<&'a WiFiInfo>,
    /// Per-process traffic (bytes per second).
    pub apps: &'a [ProcessTraffic],
    pub now: f64,
}

fn mbps(bits: f64) -> String {
    format::bitrate(bits)
}

/// The internet targets' statistics combined: the better of them, so one resolver dropping ICMP
/// doesn't look like loss.
pub fn internet(latency: &[(String, LatencyStats)]) -> Option<LatencyStats> {
    let others: Vec<&LatencyStats> = latency
        .iter()
        .filter(|(l, _)| l != ROUTER_LABEL)
        .map(|(_, s)| s)
        .collect();
    let best =
        |f: fn(&LatencyStats) -> Option<f64>| others.iter().filter_map(|s| f(s)).reduce(f64::min);
    if others.is_empty() {
        return None;
    }
    Some(LatencyStats {
        last: best(|s| s.last),
        average: best(|s| s.average),
        min: best(|s| s.min),
        max: best(|s| s.max),
        jitter: best(|s| s.jitter),
        loss_percent: others
            .iter()
            .map(|s| s.loss_percent)
            .fold(f64::INFINITY, f64::min),
    })
}

fn grade(value: f64, (warn, bad): (f64, f64)) -> Option<Level> {
    if value >= bad {
        Some(Level::Poor)
    } else if value >= warn {
        Some(Level::Fair)
    } else {
        None
    }
}

/// Other apps' traffic, with the call's own media taken out of the processes it runs in.
pub fn other_apps(apps: &[ProcessTraffic], media: Option<&MediaFlow>) -> Vec<ProcessTraffic> {
    let mut list: Vec<ProcessTraffic> = apps
        .iter()
        .map(|a| {
            let mut a = a.clone();
            if let Some(m) = media
                && let Some((_, d, u)) = m.processes.iter().find(|p| p.0 == a.pid)
            {
                a.download = (a.download - d).max(0.0);
                a.upload = (a.upload - u).max(0.0);
            }
            a
        })
        .filter(|a| {
            media.is_none_or(|m| {
                // nettop's per-process view and ours run at different times: drop the call's own
                // helpers when what is left is small.
                !m.names.contains(&a.name) || a.total() > 50_000.0
            })
        })
        .collect();
    list.sort_by(|a, b| b.total().total_cmp(&a.total()));
    list
}

fn top_names(apps: &[ProcessTraffic], rate: fn(&ProcessTraffic) -> f64) -> String {
    let mut list: Vec<&ProcessTraffic> = apps.iter().filter(|a| rate(a) >= 12_500.0).collect();
    list.sort_by(|a, b| rate(b).total_cmp(&rate(a)));
    list.iter()
        .take(3)
        .map(|a| format!("{} ({})", a.name, mbps(rate(a) * 8.0)))
        .collect::<Vec<_>>()
        .join("、")
}

/// Grades the call (or, with no media, the link) and lists the problems, worst first.
pub fn assess(inp: &Inputs) -> Assessment {
    let mut issues = Vec::new();
    fn add(
        issues: &mut Vec<Issue>,
        cause: Cause,
        level: Level,
        title: &str,
        detail: String,
        advice: &str,
    ) {
        issues.push(Issue {
            cause,
            level,
            title: title.to_owned(),
            detail,
            advice: advice.to_owned(),
        })
    }
    let speed = inp
        .speed
        .filter(|s| inp.now - s.date <= SPEED_TEST_MAX_AGE && s.download > 0.0);
    let net = internet(inp.latency);
    let router = inp
        .latency
        .iter()
        .find(|(l, _)| l == ROUTER_LABEL)
        .map(|(_, s)| s);

    // Nothing answers: everything else is moot.
    if let Some(n) = &net
        && n.loss_percent >= 100.0
    {
        add(
            &mut issues,
            Cause::Offline,
            Level::Poor,
            "インターネットに届いていません",
            "1.1.1.1・8.8.8.8 への ping がすべて失われています。".into(),
            "ルーターや回線の状態を確認してください。「接続履歴」で断の範囲 (LAN か回線か) を確認できます。",
        );
        return Assessment::from(issues);
    }

    // Line capacity vs what the call needs.
    let media = inp.media;
    if let Some(s) = speed {
        let (need_down, need_up) = match media {
            Some(m) => (
                if m.receiving_video() {
                    Tier::Video.needs().0
                } else {
                    Tier::AudioOnly.needs().0
                },
                if m.sending_video() {
                    Tier::Video.needs().1
                } else {
                    Tier::AudioOnly.needs().1
                },
            ),
            None => Tier::Video.needs(),
        };
        if s.upload < need_up {
            add(
                &mut issues,
                Cause::SlowUplink,
                if s.upload < need_up / 2.0 {
                    Level::Poor
                } else {
                    Level::Fair
                },
                "回線の上り速度が足りません",
                format!(
                    "速度テストの上り {} に対し、ビデオ通話には約 {} 必要です。",
                    mbps(s.upload),
                    mbps(need_up)
                ),
                "カメラをオフにすると上りの使用量が大きく減ります。続くようなら回線やプランの見直し、モバイル回線への切り替えを検討してください。",
            );
        }
        if s.download < need_down {
            add(
                &mut issues,
                Cause::SlowDownlink,
                if s.download < need_down / 2.0 {
                    Level::Poor
                } else {
                    Level::Fair
                },
                "回線の下り速度が足りません",
                format!(
                    "速度テストの下り {} に対し、ビデオ通話には約 {} 必要です。",
                    mbps(s.download),
                    mbps(need_down)
                ),
                "ギャラリービューをやめてスピーカービューにする、受信するビデオの画質を下げるなどで負荷を減らせます。",
            );
        }
    }

    // How full the line is right now.
    let others = other_apps(inp.apps, media);
    let others_up: f64 = others.iter().map(|a| a.upload).sum();
    let others_down: f64 = others.iter().map(|a| a.download).sum();
    let mut up_util = None;
    let mut down_util = None;
    if let (Some(s), Some((down, up))) = (speed, inp.link) {
        if s.upload > 0.0 {
            up_util = Some(up * 8.0 / s.upload);
        }
        down_util = Some(down * 8.0 / s.download);
    }
    if let Some(u) = up_util
        && let Some(level) = grade(u, (0.75, 0.9))
    {
        let who = top_names(&others, |a| a.upload);
        add(
            &mut issues,
            Cause::UplinkBusy,
            level,
            "上り回線が混雑しています",
            format!(
                "上りの使用率 {:.0}% (速度テストの上り {} に対して){}。",
                u * 100.0,
                mbps(speed.map_or(0.0, |s| s.upload)),
                if who.is_empty() {
                    String::new()
                } else {
                    format!("。主な送信元: {who}")
                }
            ),
            "通話中はクラウド同期 (iCloud・Dropbox・Google ドライブ・OneDrive)、バックアップ、大きなファイルの送信を一時停止してください。ルーターに QoS があれば会議アプリを優先にします。",
        );
    }
    if let Some(u) = down_util
        && let Some(level) = grade(u, (0.8, 0.95))
    {
        let who = top_names(&others, |a| a.download);
        add(
            &mut issues,
            Cause::DownlinkBusy,
            level,
            "下り回線が混雑しています",
            format!(
                "下りの使用率 {:.0}%{}。",
                u * 100.0,
                if who.is_empty() {
                    String::new()
                } else {
                    format!("。主な受信先: {who}")
                }
            ),
            "動画のストリーミング、OS やアプリの更新、大きなダウンロードを通話後に回してください。同じ回線を使う他の機器も確認してください。",
        );
    }
    if media.is_some() {
        // Without a speed test, other apps moving a lot is still worth a word.
        let media_up = media.map_or(0.0, |m| m.upload);
        if !issues.iter().any(|i| i.cause == Cause::UplinkBusy)
            && others_up * 8.0 >= 1e6
            && others_up >= media_up
        {
            add(
                &mut issues,
                Cause::AppsUploading,
                Level::Fair,
                "他のアプリが大量に送信しています",
                format!(
                    "通話以外の送信が {} あります: {}。",
                    mbps(others_up * 8.0),
                    top_names(&others, |a| a.upload)
                ),
                "上りが詰まると相手側で映像や音声が途切れます。同期やアップロードを通話後に回してください。",
            );
        }
        if !issues.iter().any(|i| i.cause == Cause::DownlinkBusy) && others_down * 8.0 >= 10e6 {
            add(
                &mut issues,
                Cause::AppsDownloading,
                Level::Fair,
                "他のアプリが大量に受信しています",
                format!(
                    "通話以外の受信が {} あります: {}。",
                    mbps(others_down * 8.0),
                    top_names(&others, |a| a.download)
                ),
                "ダウンロードや更新を通話後に回すと、通話の映像が安定します。",
            );
        }
    }

    // The path: inside the LAN first, then past the router.
    let lan_bad = router.and_then(|r| {
        let loss = grade(r.loss_percent, (1.0, 3.0));
        let jitter = r.jitter.and_then(|j| grade(j, (10.0, 30.0)));
        let rtt = r.average.and_then(|a| grade(a, (30.0, 100.0)));
        [loss, jitter, rtt].into_iter().flatten().max()
    });
    if let (Some(level), Some(r)) = (lan_bad, router) {
        add(
            &mut issues,
            Cause::LocalNetwork,
            level,
            "ルーターまでの通信が不安定です",
            format!(
                "ルーターへの ping: 平均 {}・ジッター {}・ロス {:.1}%。家庭内 / 社内の LAN か Wi-Fi に原因があります。",
                format::ms(r.average),
                format::ms(r.jitter),
                r.loss_percent
            ),
            "有線 LAN に切り替えるのが最も確実です。Wi-Fi ならルーターに近づく、5 GHz / 6 GHz に接続する、「周囲の Wi-Fi」で混雑の少ないチャンネルに変えてください。",
        );
    }
    if let Some(n) = &net {
        let where_ = if lan_bad.is_some() {
            "ルーターまでも不安定なので、まず LAN・Wi-Fi を改善してください。"
        } else {
            "ルーターまでは安定しているので、原因は回線 (ルーターの先) にあります。"
        };
        if let Some(level) = n.average.and_then(|a| grade(a, RTT_LIMITS)) {
            add(
                &mut issues,
                Cause::Latency,
                level,
                "遅延が大きくなっています",
                format!(
                    "インターネットへの往復時間 平均 {} (目安 {:.0} ms 未満)。{where_}",
                    format::ms(n.average),
                    RTT_LIMITS.0
                ),
                "会話のずれや話がかぶる原因になります。VPN を使っていれば切って試してください。時間帯で変わるなら回線の混雑です。",
            );
        }
        if let Some(level) = n.jitter.and_then(|j| grade(j, JITTER_LIMITS)) {
            add(
                &mut issues,
                Cause::Jitter,
                level,
                "遅延のゆらぎ (ジッター) が大きくなっています",
                format!(
                    "ジッター {} (目安 {:.0} ms 未満)。{where_}",
                    format::ms(n.jitter),
                    JITTER_LIMITS.0
                ),
                "音声のブツ切れやロボット声の原因になります。回線の混雑を減らし、Wi-Fi なら有線に切り替えてください。",
            );
        }
        if let Some(level) = grade(n.loss_percent, LOSS_LIMITS) {
            add(
                &mut issues,
                Cause::Loss,
                level,
                "パケットロスが発生しています",
                format!(
                    "ロス率 {:.1}% (目安 {:.0}% 未満)。{where_}",
                    n.loss_percent, LOSS_LIMITS.0
                ),
                "映像のフリーズや音声の欠けの原因になります。ルーターや ONU の再起動、ケーブルの確認、続くようなら回線事業者への連絡を検討してください。",
            );
        }
        // Latency that climbs with load: a large spread between the best and the average.
        if let (Some(avg), Some(min)) = (n.average, n.min)
            && avg - min >= 50.0
            && lan_bad.is_none()
        {
            add(
                &mut issues,
                Cause::Bufferbloat,
                Level::Fair,
                "混雑時に遅延が急に増えています (バッファーブロート)",
                format!(
                    "最小 {} に対し平均 {}。回線が混むとルーターの送信待ちが溜まっています。",
                    format::ms(Some(min)),
                    format::ms(Some(avg))
                ),
                "ルーターの SQM (fq_codel / CAKE) やスマートキューを有効にし、上限を回線速度の 85〜90% に設定すると大きく改善します。",
            );
        }
    }
    if let Some(s) = speed
        && let Some(rpm) = s.responsiveness
        && rpm < 200.0
        && !issues.iter().any(|i| i.cause == Cause::Bufferbloat)
    {
        add(
            &mut issues,
            Cause::Bufferbloat,
            Level::Fair,
            "回線が混むと遅延が大きく増える状態です (バッファーブロート)",
            format!(
                "速度テストの応答性 {rpm:.0} RPM (200 未満は低い)。通話中に他の通信があると遅延が跳ね上がります。"
            ),
            "ルーターの SQM (fq_codel / CAKE) やスマートキューを有効にしてください。無理なら通話中は他の大きな通信を止めてください。",
        );
    }

    // Wi-Fi.
    if let Some(w) = inp.wifi {
        // Signal under -67 dBm or an SNR under 25 dB is fair; under -75 dBm / 15 dB poor.
        let rssi = w.rssi.and_then(|r| match r {
            r if r < -75 => Some(Level::Poor),
            r if r < -67 => Some(Level::Fair),
            _ => None,
        });
        let snr = w.snr().and_then(|v| match v {
            v if v < 15 => Some(Level::Poor),
            v if v < 25 => Some(Level::Fair),
            _ => None,
        });
        if let Some(level) = rssi.max(snr) {
            add(
                &mut issues,
                Cause::WeakWifi,
                level,
                "Wi-Fi の電波が弱いか、ノイズが多い状態です",
                format!(
                    "信号 {}・SN 比 {} (目安: 信号 -67 dBm 以上、SN 比 25 dB 以上)。",
                    w.rssi.map_or("—".into(), |v| format!("{v} dBm")),
                    w.snr().map_or("—".into(), |v| format!("{v} dB"))
                ),
                "ルーターに近づく、間の壁や家電を避ける、メッシュ Wi-Fi や中継器を使う、または有線 LAN に切り替えてください。",
            );
        }
        if w.tx_rate > 0.0 && w.tx_rate < 30.0 {
            add(
                &mut issues,
                Cause::SlowWifi,
                Level::Fair,
                "Wi-Fi のリンク速度が低下しています",
                format!(
                    "リンク速度 {:.0} Mbps。電波状態が悪いと再送が増え、遅延が揺らぎます。",
                    w.tx_rate
                ),
                "ルーターに近づくか、5 GHz / 6 GHz の帯域に接続してください。",
            );
        }
        if w.band.as_deref() == Some("2.4 GHz") {
            add(
                &mut issues,
                Cause::Band24,
                Level::Fair,
                "2.4 GHz 帯に接続しています",
                format!(
                    "チャンネル {}。2.4 GHz は電子レンジや Bluetooth、近隣の Wi-Fi と干渉しやすい帯域です。",
                    w.channel.map_or("—".into(), |c| c.to_string())
                ),
                "ルーターが対応していれば 5 GHz / 6 GHz の SSID に接続してください。",
            );
        }
    }
    Assessment::from(issues)
}

/// The verdict before a call: which kind of call the line can carry and what stands in the way.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Precheck {
    pub tier: Tier,
    pub assessment: Assessment,
    /// The speed test the verdict is based on (Unix seconds); `None` without one.
    pub speed_tested_at: Option<f64>,
}

/// Judges the line before a call from the latest speed test, ping statistics and Wi-Fi.
/// Without a recent speed test the tier is judged on latency alone and capped at [`Tier::Video`].
pub fn precheck(
    speed: Option<&SpeedTestResult>,
    latency: &[(String, LatencyStats)],
    wifi: Option<&WiFiInfo>,
    now: f64,
) -> Precheck {
    let assessment = assess(&Inputs {
        speed,
        latency,
        wifi,
        now,
        ..Default::default()
    });
    let speed = speed.filter(|s| now - s.date <= SPEED_TEST_MAX_AGE && s.download > 0.0);
    let mut tier = match speed {
        Some(s) => [Tier::HdVideo, Tier::Video, Tier::AudioOnly]
            .into_iter()
            .find(|t| {
                let (d, u) = t.needs();
                s.download >= d && s.upload >= u
            })
            .unwrap_or(Tier::Unusable),
        None => Tier::Video,
    };
    let poor_path = assessment.issues.iter().any(|i| {
        i.level == Level::Poor
            && matches!(
                i.cause,
                Cause::Latency
                    | Cause::Jitter
                    | Cause::Loss
                    | Cause::LocalNetwork
                    | Cause::WeakWifi
            )
    });
    if assessment.issues.iter().any(|i| i.cause == Cause::Offline) {
        tier = Tier::Unusable;
    } else if poor_path {
        tier = tier.below();
    }
    Precheck {
        tier,
        assessment,
        speed_tested_at: speed.map(|s| s.date),
    }
}

// MARK: the call over time

/// Seconds of timeline kept for the current call.
pub const TIMELINE_SECONDS: f64 = 600.0;
/// Readings in a row at [`Level::Poor`] before notifying.
pub const NOTIFY_AFTER: u32 = 3;
/// The same cause is not notified again for this long.
pub const NOTIFY_EVERY: f64 = 300.0;

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CallPoint {
    pub time: f64,
    /// Media bytes per second.
    pub download: f64,
    pub upload: f64,
    pub level: Level,
}

/// The call in progress (or the last one).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CallSession {
    pub app: MeetingApp,
    pub started: f64,
    pub ended: Option<f64>,
    pub timeline: VecDeque<CallPoint>,
    /// Seconds spent at each level (good, fair, poor).
    pub seconds: [f64; 3],
    /// Media bytes moved.
    pub downloaded: f64,
    pub uploaded: f64,
    /// Every cause seen, with how many readings it was present.
    pub causes: Vec<(Cause, u32)>,
    /// Seconds at each level per local hour of day (0-23).
    pub hours: Vec<(u8, [f64; 3])>,
    /// The Wi-Fi network's name, "有線 LAN" and so on; the first one seen in the call.
    pub network: Option<String>,
    pub wired: bool,
    /// Sums of the internet path's average RTT, jitter and loss over the readings, and how many.
    pub path: PathSums,
}

/// Running sums for the call's average round trip, jitter and loss.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct PathSums {
    pub rtt: f64,
    pub rtt_n: u32,
    pub jitter: f64,
    pub jitter_n: u32,
    pub loss: f64,
    pub loss_n: u32,
}

impl PathSums {
    fn add(&mut self, s: &LatencyStats) {
        if let Some(v) = s.average {
            self.rtt += v;
            self.rtt_n += 1;
        }
        if let Some(v) = s.jitter {
            self.jitter += v;
            self.jitter_n += 1;
        }
        self.loss += s.loss_percent;
        self.loss_n += 1;
    }

    fn mean(sum: f64, n: u32) -> Option<f64> {
        (n > 0).then(|| sum / f64::from(n))
    }

    pub fn rtt(&self) -> Option<f64> {
        Self::mean(self.rtt, self.rtt_n)
    }

    pub fn jitter(&self) -> Option<f64> {
        Self::mean(self.jitter, self.jitter_n)
    }

    pub fn loss(&self) -> Option<f64> {
        Self::mean(self.loss, self.loss_n)
    }
}

/// Where the call runs, given with each assessment.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Context {
    /// The internet path's ping statistics (see [`internet`]).
    pub internet: Option<LatencyStats>,
    pub network: Option<String>,
    pub wired: bool,
}

/// The local hour of day (0-23) `unix` falls in.
pub fn hour_of_day(unix: f64) -> u8 {
    ((unix - format::day_start(unix)) / 3600.0)
        .floor()
        .clamp(0.0, 23.0) as u8
}

impl CallSession {
    fn new(app: MeetingApp, started: f64) -> Self {
        CallSession {
            app,
            started,
            ended: None,
            timeline: VecDeque::new(),
            seconds: [0.0; 3],
            downloaded: 0.0,
            uploaded: 0.0,
            causes: Vec::new(),
            hours: Vec::new(),
            network: None,
            wired: false,
            path: PathSums::default(),
        }
    }

    pub fn duration(&self, now: f64) -> f64 {
        self.ended.unwrap_or(now) - self.started
    }

    /// Share of the call spent at [`Level::Poor`], 0-1.
    pub fn poor_share(&self) -> f64 {
        let total: f64 = self.seconds.iter().sum();
        if total > 0.0 {
            self.seconds[2] / total
        } else {
            0.0
        }
    }
}

/// A notification to post.
#[derive(Debug, Clone, PartialEq)]
pub struct Notice {
    pub title: String,
    pub body: String,
}

/// Tracks calls, keeps the current one's timeline and decides when to notify.
#[derive(Debug, Clone, Default)]
pub struct CallMonitor {
    tracker: CallTracker,
    pub flows: Vec<MediaFlow>,
    pub session: Option<CallSession>,
    pub last: Option<CallSession>,
    pub assessment: Option<Assessment>,
    poor_streak: u32,
    notified: HashMap<Cause, f64>,
    last_time: Option<f64>,
    /// Finished calls; in memory unless replaced with a loaded one.
    pub history: crate::call_history::CallHistory,
}

impl CallMonitor {
    pub fn new() -> Self {
        Self::default()
    }

    /// The media of the app in a call, if any.
    pub fn media(&self) -> Option<&MediaFlow> {
        let app = self.session.as_ref()?.app;
        self.flows.iter().find(|f| f.app == app)
    }

    /// Feeds a media reading; starts or ends calls. Call [`assessed`](Self::assessed) after.
    pub fn observe(&mut self, now: f64, flows: Vec<MediaFlow>) -> Option<CallEvent> {
        self.flows = flows;
        let event = self.tracker.update(now, &self.flows);
        match &event {
            Some(CallEvent::Started(app)) => {
                self.session = Some(CallSession::new(*app, now));
                self.poor_streak = 0;
                self.notified.clear();
            }
            Some(CallEvent::Ended(_)) => {
                if let Some(mut s) = self.session.take() {
                    // The quiet tail before the end isn't part of the call.
                    s.ended = Some(self.tracker.last_media.clamp(s.started, now));
                    self.history
                        .push(crate::call_history::CallRecord::from_session(&s));
                    self.last = Some(s);
                }
            }
            None => {}
        }
        event
    }

    /// Records the latest assessment; returns a notification when the call has been poor for a
    /// while and the main cause wasn't reported recently.
    pub fn assessed(&mut self, now: f64, assessment: Assessment, ctx: &Context) -> Option<Notice> {
        let elapsed = self.last_time.map_or(0.0, |t| (now - t).clamp(0.0, 10.0));
        self.last_time = Some(now);
        let media = self.media().cloned();
        let mut notice = None;
        if let Some(session) = &mut self.session {
            let (down, up) = media
                .as_ref()
                .map_or((0.0, 0.0), |m| (m.download, m.upload));
            session.timeline.push_back(CallPoint {
                time: now,
                download: down,
                upload: up,
                level: assessment.level,
            });
            while session
                .timeline
                .front()
                .is_some_and(|p| p.time < now - TIMELINE_SECONDS)
            {
                session.timeline.pop_front();
            }
            session.seconds[assessment.level as usize] += elapsed;
            let hour = hour_of_day(now);
            match session.hours.iter_mut().find(|h| h.0 == hour) {
                Some(h) => h.1[assessment.level as usize] += elapsed,
                None => {
                    let mut secs = [0.0; 3];
                    secs[assessment.level as usize] = elapsed;
                    session.hours.push((hour, secs));
                }
            }
            if session.network.is_none() {
                session.network = ctx.network.clone();
                session.wired = ctx.wired;
            }
            if let Some(i) = &ctx.internet {
                session.path.add(i);
            }
            session.downloaded += down * elapsed;
            session.uploaded += up * elapsed;
            for i in &assessment.issues {
                match session.causes.iter_mut().find(|c| c.0 == i.cause) {
                    Some(c) => c.1 += 1,
                    None => session.causes.push((i.cause, 1)),
                }
            }
            if assessment.level == Level::Poor {
                self.poor_streak += 1;
            } else {
                self.poor_streak = 0;
            }
            if self.poor_streak >= NOTIFY_AFTER
                && let Some(top) = assessment.issues.first()
                && self
                    .notified
                    .get(&top.cause)
                    .is_none_or(|t| now - t >= NOTIFY_EVERY)
            {
                self.notified.insert(top.cause, now);
                notice = Some(Notice {
                    title: format!("{} の通話品質が低下しています", session.app.name()),
                    body: format!("{} — {}", top.title, top.advice),
                });
            }
        }
        self.assessment = Some(assessment);
        notice
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn identifies_meeting_apps() {
        assert_eq!(
            identify("zoom.us", Some("/Applications/zoom.us.app")),
            Some(MeetingApp::Zoom)
        );
        assert_eq!(
            identify("CptHost", Some("/Applications/zoom.us.app")),
            Some(MeetingApp::Zoom)
        );
        assert_eq!(
            identify("MSTeams", Some("/Applications/Microsoft Teams.app")),
            Some(MeetingApp::Teams)
        );
        assert_eq!(
            identify(
                "Microsoft Teams WebView Helper",
                Some("/Applications/Microsoft Teams.app")
            ),
            Some(MeetingApp::Teams)
        );
        assert_eq!(
            identify("Webex", Some("/Applications/Webex.app")),
            Some(MeetingApp::Webex)
        );
        assert_eq!(identify("avconferenced", None), Some(MeetingApp::FaceTime));
        assert_eq!(
            identify("Slack Helper", Some("/Applications/Slack.app")),
            Some(MeetingApp::Slack)
        );
        assert_eq!(
            identify(
                "Discord Helper",
                Some("/Users/a/Library/Application Support/discord/app-1/Discord.app")
            ),
            Some(MeetingApp::Discord)
        );
        assert_eq!(
            identify(
                "Google Chrome Helper",
                Some("/Applications/Google Chrome.app")
            ),
            None
        );
        assert!(is_browser(
            "Google Chrome Helper",
            Some("/Applications/Google Chrome.app")
        ));
        assert!(is_browser("com.apple.WebKit.Networking", None));
        assert!(!is_browser("Dropbox", Some("/Applications/Dropbox.app")));
        assert_eq!(service_for_port(8801), Some(MeetingApp::Zoom));
        assert_eq!(service_for_port(19305), Some(MeetingApp::Meet));
        assert_eq!(service_for_port(3478), Some(MeetingApp::Teams));
        assert_eq!(service_for_port(443), None);
    }

    const NETTOP: &str = ",bytes_in,bytes_out,\nzoom.us.900,0,0,\nudp4 192.168.1.5:50000<->203.0.113.9:8801,1000,2000,\nudp4 *:*<->*:*,,,\nGoogle Chrome H.901,0,0,\nudp4 *:51000<->*:*,500,500,\nudp4 192.168.1.5:52000<->198.51.100.1:443,90000,1000,\nudp6 fe80::1%en0.5353<->*.*,10,10,\nmDNSResponder.490,0,0,\nudp4 *:5353<->*:*,99999,99999,\n";

    #[test]
    fn parses_udp_sockets() {
        let s = parse_udp(NETTOP);
        assert_eq!(s.len(), 5);
        assert_eq!(s[0].pid, 900);
        assert_eq!(s[0].remote, Some(("203.0.113.9".into(), 8801)));
        assert_eq!((s[0].bytes_in, s[0].bytes_out), (1000.0, 2000.0));
        assert_eq!(s[1].remote, None);
        assert_eq!(s[1].local_port, 51000);
        assert_eq!(s[3].local_port, 5353);
        assert_eq!(s[4].process, "mDNSResponder");
    }

    fn names(pid: i32) -> Option<(String, Option<String>)> {
        Some(match pid {
            900 => ("zoom.us".into(), Some("/Applications/zoom.us.app".into())),
            901 => (
                "Google Chrome Helper".into(),
                Some("/Applications/Google Chrome.app".into()),
            ),
            _ => ("mDNSResponder".into(), None),
        })
    }

    #[test]
    fn media_rates_per_app() {
        let mut m = MediaSampler::new();
        assert!(m.record(0.0, &parse_udp(NETTOP), names).is_empty());
        let later = NETTOP
            .replace("8801,1000,2000", "8801,201000,102000")
            .replace("51000<->*:*,500,500", "51000<->*:*,40500,20500")
            .replace("443,90000,1000", "443,990000,1000");
        let flows = m.record(2.0, &parse_udp(&later), names);
        assert_eq!(flows.len(), 2);
        assert_eq!(flows[0].app, MeetingApp::Zoom);
        assert_eq!((flows[0].download, flows[0].upload), (100_000.0, 50_000.0));
        assert_eq!(flows[0].server.as_deref(), Some("203.0.113.9:8801"));
        assert_eq!(flows[0].processes, vec![(900, 100_000.0, 50_000.0)]);
        // QUIC on 443 is left out; the unconnected socket is WebRTC.
        assert_eq!(flows[1].app, MeetingApp::Browser);
        assert_eq!((flows[1].download, flows[1].upload), (20_000.0, 10_000.0));
    }

    #[test]
    fn browser_named_by_port() {
        let mut m = MediaSampler::new();
        let text = ",bytes_in,bytes_out,\nGoogle Chrome H.901,0,0,\nudp4 192.168.1.5:51000<->74.125.250.1:19305,0,0,\n";
        m.record(0.0, &parse_udp(text), names);
        let flows = m.record(
            1.0,
            &parse_udp(&text.replace("19305,0,0", "19305,8000,6000")),
            names,
        );
        assert_eq!(flows[0].app, MeetingApp::Meet);
    }

    fn flow(app: MeetingApp, down: f64, up: f64) -> MediaFlow {
        MediaFlow {
            app,
            download: down,
            upload: up,
            processes: vec![(900, down, up)],
            server: None,
            names: vec!["zoom.us".into()],
        }
    }

    #[test]
    fn calls_start_and_end() {
        let mut t = CallTracker::default();
        let zoom = [flow(MeetingApp::Zoom, 50_000.0, 40_000.0)];
        assert_eq!(t.update(0.0, &zoom), None);
        assert_eq!(
            t.update(2.0, &zoom),
            Some(CallEvent::Started(MeetingApp::Zoom))
        );
        assert_eq!(t.active().map(|a| a.0), Some(MeetingApp::Zoom));
        assert_eq!(t.update(4.0, &[]), None);
        assert_eq!(t.update(20.0, &zoom), None);
        assert_eq!(t.update(30.0, &[]), None);
        assert_eq!(
            t.update(40.0, &[]),
            Some(CallEvent::Ended(MeetingApp::Zoom))
        );
        // A trickle isn't a call; a browser that only receives isn't either.
        let trickle = [flow(MeetingApp::Zoom, 500.0, 500.0)];
        let stream = [flow(MeetingApp::Browser, 500_000.0, 200.0)];
        for i in 0..5 {
            assert_eq!(t.update(50.0 + i as f64, &trickle), None);
            assert_eq!(t.update(60.0 + i as f64, &stream), None);
        }
    }

    fn stats(avg: f64, min: f64, jitter: f64, loss: f64) -> LatencyStats {
        LatencyStats {
            last: Some(avg),
            average: Some(avg),
            min: Some(min),
            max: Some(avg),
            jitter: Some(jitter),
            loss_percent: loss,
        }
    }

    fn speed(down_mbps: f64, up_mbps: f64, rpm: f64) -> SpeedTestResult {
        SpeedTestResult {
            date: 1000.0,
            download: down_mbps * 1e6,
            upload: up_mbps * 1e6,
            base_rtt: Some(10.0),
            responsiveness: Some(rpm),
            interface: None,
            endpoint: None,
        }
    }

    fn wifi(rssi: i32, noise: i32, band: &str) -> WiFiInfo {
        WiFiInfo {
            interface: Some("en0".into()),
            ssid: None,
            rssi: Some(rssi),
            noise: Some(noise),
            tx_rate: 600.0,
            channel: Some(36),
            band: Some(band.into()),
            channel_width: None,
            phy_mode: None,
            security: None,
        }
    }

    fn causes(a: &Assessment) -> Vec<Cause> {
        a.issues.iter().map(|i| i.cause).collect()
    }

    #[test]
    fn healthy_call_is_good() {
        let s = speed(100.0, 20.0, 1500.0);
        let lat = vec![
            (ROUTER_LABEL.to_owned(), stats(3.0, 2.0, 1.0, 0.0)),
            ("Cloudflare".to_owned(), stats(12.0, 10.0, 2.0, 0.0)),
        ];
        let w = wifi(-50, -92, "5 GHz");
        let m = flow(MeetingApp::Zoom, 200_000.0, 150_000.0);
        let a = assess(&Inputs {
            media: Some(&m),
            link: Some((250_000.0, 160_000.0)),
            speed: Some(&s),
            latency: &lat,
            wifi: Some(&w),
            apps: &[],
            now: 2000.0,
        });
        assert_eq!(a.level, Level::Good, "{a:?}");
    }

    #[test]
    fn busy_uplink_names_the_uploader() {
        let s = speed(100.0, 5.0, 1500.0);
        let m = flow(MeetingApp::Zoom, 200_000.0, 150_000.0);
        let apps = vec![
            ProcessTraffic {
                name: "zoom.us".into(),
                pid: 900,
                download: 200_000.0,
                upload: 150_000.0,
                app_path: None,
            },
            ProcessTraffic {
                name: "Dropbox".into(),
                pid: 50,
                download: 1_000.0,
                upload: 450_000.0,
                app_path: None,
            },
        ];
        let a = assess(&Inputs {
            media: Some(&m),
            link: Some((210_000.0, 600_000.0)),
            speed: Some(&s),
            latency: &[],
            wifi: None,
            apps: &apps,
            now: 2000.0,
        });
        assert_eq!(a.level, Level::Poor);
        assert_eq!(causes(&a), vec![Cause::UplinkBusy]);
        assert!(
            a.issues[0].detail.contains("Dropbox"),
            "{}",
            a.issues[0].detail
        );
        assert!(!a.issues[0].detail.contains("zoom.us"));
    }

    #[test]
    fn line_trouble_vs_lan_trouble() {
        let line = vec![
            (ROUTER_LABEL.to_owned(), stats(3.0, 2.0, 1.0, 0.0)),
            ("Cloudflare".to_owned(), stats(180.0, 20.0, 45.0, 4.0)),
        ];
        let a = assess(&Inputs {
            latency: &line,
            now: 0.0,
            ..Default::default()
        });
        assert_eq!(a.level, Level::Poor);
        let c = causes(&a);
        assert!(
            c.contains(&Cause::Latency) && c.contains(&Cause::Jitter) && c.contains(&Cause::Loss)
        );
        assert!(c.contains(&Cause::Bufferbloat));
        assert!(!c.contains(&Cause::LocalNetwork));
        assert!(a.issues[0].detail.contains("回線"));

        let lan = vec![
            (ROUTER_LABEL.to_owned(), stats(60.0, 2.0, 35.0, 5.0)),
            ("Cloudflare".to_owned(), stats(70.0, 12.0, 30.0, 5.0)),
        ];
        let a = assess(&Inputs {
            latency: &lan,
            now: 0.0,
            ..Default::default()
        });
        assert!(causes(&a).contains(&Cause::LocalNetwork));
        assert!(!causes(&a).contains(&Cause::Bufferbloat));
    }

    #[test]
    fn one_resolver_dropping_pings_is_not_loss() {
        let lat = vec![
            ("Cloudflare".to_owned(), stats(12.0, 10.0, 2.0, 0.0)),
            ("Google".to_owned(), stats(15.0, 10.0, 2.0, 50.0)),
        ];
        let a = assess(&Inputs {
            latency: &lat,
            ..Default::default()
        });
        assert_eq!(a.level, Level::Good);
        let off = vec![("Cloudflare".to_owned(), stats(0.0, 0.0, 0.0, 100.0))];
        let a = assess(&Inputs {
            latency: &off,
            ..Default::default()
        });
        assert_eq!(causes(&a), vec![Cause::Offline]);
    }

    #[test]
    fn wifi_and_bufferbloat_warnings() {
        let s = speed(100.0, 20.0, 120.0);
        let w = wifi(-78, -90, "2.4 GHz");
        let a = assess(&Inputs {
            speed: Some(&s),
            wifi: Some(&w),
            now: 2000.0,
            ..Default::default()
        });
        assert_eq!(a.level, Level::Poor);
        assert_eq!(
            causes(&a),
            vec![Cause::WeakWifi, Cause::Bufferbloat, Cause::Band24]
        );
    }

    #[test]
    fn wifi_thresholds_are_exclusive() {
        let ok = wifi(-67, -92, "5 GHz");
        let a = assess(&Inputs {
            wifi: Some(&ok),
            ..Default::default()
        });
        assert_eq!(a.level, Level::Good, "{a:?}");
        let fair = wifi(-68, -90, "5 GHz");
        let a = assess(&Inputs {
            wifi: Some(&fair),
            ..Default::default()
        });
        assert_eq!(causes(&a), vec![Cause::WeakWifi]);
        assert_eq!(a.level, Level::Fair);
    }

    #[test]
    fn precheck_tiers() {
        let good = vec![("Cloudflare".to_owned(), stats(12.0, 10.0, 2.0, 0.0))];
        let p = precheck(Some(&speed(100.0, 20.0, 1500.0)), &good, None, 2000.0);
        assert_eq!(p.tier, Tier::HdVideo);
        let p = precheck(Some(&speed(3.0, 2.0, 1500.0)), &good, None, 2000.0);
        assert_eq!(p.tier, Tier::Video);
        let p = precheck(Some(&speed(1.0, 0.5, 1500.0)), &good, None, 2000.0);
        assert_eq!(p.tier, Tier::AudioOnly);
        assert!(causes(&p.assessment).contains(&Cause::SlowUplink));
        // Bad latency costs a tier; an old speed test is ignored.
        let bad = vec![("Cloudflare".to_owned(), stats(200.0, 180.0, 5.0, 0.0))];
        let p = precheck(Some(&speed(100.0, 20.0, 1500.0)), &bad, None, 2000.0);
        assert_eq!(p.tier, Tier::Video);
        let p = precheck(Some(&speed(100.0, 20.0, 1500.0)), &good, None, 1e9);
        assert_eq!((p.tier, p.speed_tested_at), (Tier::Video, None));
    }

    #[test]
    fn monitor_notifies_once_per_cause() {
        let mut m = CallMonitor::new();
        let zoom = vec![flow(MeetingApp::Zoom, 50_000.0, 40_000.0)];
        m.observe(0.0, zoom.clone());
        assert_eq!(
            m.observe(2.0, zoom.clone()),
            Some(CallEvent::Started(MeetingApp::Zoom))
        );
        let poor = Assessment::from(vec![Issue {
            cause: Cause::Loss,
            level: Level::Poor,
            title: "パケットロス".into(),
            detail: String::new(),
            advice: "再起動".into(),
        }]);
        let mut notices = 0;
        for i in 0..10 {
            let t = 4.0 + 2.0 * i as f64;
            m.observe(t, zoom.clone());
            if let Some(n) = m.assessed(t, poor.clone(), &Context::default()) {
                assert!(n.title.starts_with("Zoom"));
                notices += 1;
            }
        }
        assert_eq!(notices, 1);
        let s = m.session.as_ref().unwrap();
        assert_eq!(s.timeline.len(), 10);
        assert_eq!(s.causes, vec![(Cause::Loss, 10)]);
        assert!(s.poor_share() > 0.99);
        // Quiet for 20 s ends it.
        m.observe(30.0, vec![]);
        assert_eq!(
            m.observe(50.0, vec![]),
            Some(CallEvent::Ended(MeetingApp::Zoom))
        );
        assert!(m.session.is_none());
        // It ends at the last media reading, not after the quiet.
        assert_eq!(m.last.as_ref().unwrap().ended, Some(22.0));
    }

    #[test]
    #[ignore = "runs nettop"]
    fn live_media() {
        let mut m = MediaSampler::new();
        m.sample();
        std::thread::sleep(Duration::from_secs(2));
        println!("{:#?}", m.sample());
    }
}
