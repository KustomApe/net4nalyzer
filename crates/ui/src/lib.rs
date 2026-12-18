//! Net4nalyzer's window: a sidebar of sections and the selected section's screen.
//!
//! [`Ui`] is the whole window state. Background workers (in the app crate) measure and push
//! results in with `AppHandle::update`; the screens ask for work with [`Command`]s through the
//! sink the app installs with [`Ui::set_sink`].

pub mod icons;
pub use icons::tray_icon;
mod screens;
pub mod theme;
pub mod widgets;

use std::collections::HashSet;
use std::rc::Rc;
use std::sync::{Arc, Mutex};

use net4nalyzer_devices::DeviceBook;

use net4nalyzer_devices::monitor::MonitorBook;
use net4nalyzer_security::audit::AuditReport;
use net4nalyzer_security::connections::ConnectionsSnapshot;
use net4nalyzer_security::events::{EventKind, EventLog, SecurityEvent, Severity};
use net4nalyzer_traffic::apps::ProcessTraffic;
use net4nalyzer_traffic::bandwidth::BandwidthSnapshot;
use net4nalyzer_traffic::call::{self, CallMonitor, Notice};
use net4nalyzer_traffic::connectivity::ConnectivityLog;
use net4nalyzer_traffic::dns::{EncryptedDns, Finding, Lookup, RecordType, ResolverScore};
use net4nalyzer_traffic::info::{NetworkInfo, PublicIp};
use net4nalyzer_traffic::latency::{LatencyPoint, LatencyStats, Target};
use net4nalyzer_traffic::speedtest::SpeedTestResult;
use net4nalyzer_traffic::traceroute::Trace;
use net4nalyzer_traffic::usage::UsageLog;
use net4nalyzer_traffic::wifi::{WiFiInfo, WiFiPoint};
use net4nalyzer_traffic::wifi_scan::ScannedNetwork;
use rune::{Cx, El, ScrollSpec, TextEdit, col, row, spacer};
use theme::Palette;
use widgets::*;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Section {
    Dashboard,
    Bandwidth,
    Usage,
    SpeedTest,
    Latency,
    Call,
    Uptime,
    Monitors,
    Trace,
    Routes,
    Dns,
    WiFi,
    Apps,
    Devices,
    Security,
    Connections,
    InboundMap,
    PortMap,
    Events,
    Info,
}

impl Section {
    pub const ALL: [Section; 20] = [
        Section::Dashboard,
        Section::Bandwidth,
        Section::Usage,
        Section::SpeedTest,
        Section::Latency,
        Section::Call,
        Section::Uptime,
        Section::Monitors,
        Section::Trace,
        Section::Routes,
        Section::Dns,
        Section::WiFi,
        Section::Apps,
        Section::Devices,
        Section::Security,
        Section::Connections,
        Section::InboundMap,
        Section::PortMap,
        Section::Events,
        Section::Info,
    ];

    pub fn title(self) -> &'static str {
        match self {
            Section::Dashboard => "ダッシュボード",
            Section::Bandwidth => "帯域",
            Section::Usage => "通信量の履歴",
            Section::SpeedTest => "速度テスト",
            Section::Latency => "遅延 (Ping)",
            Section::Call => "通話品質",
            Section::Uptime => "接続履歴",
            Section::Monitors => "死活監視",
            Section::Trace => "経路 (トレース)",
            Section::Routes => "経路表・VPN",
            Section::Dns => "DNS 診断",
            Section::WiFi => "Wi-Fi",
            Section::Apps => "アプリ別通信",
            Section::Devices => "LAN 内のデバイス",
            Section::Security => "セキュリティ診断",
            Section::Connections => "接続・待ち受け",
            Section::InboundMap => "着信マップ",
            Section::PortMap => "ポート開放 (UPnP)",
            Section::Events => "セキュリティログ",
            Section::Info => "ネットワーク情報",
        }
    }

    pub fn slug(self) -> &'static str {
        match self {
            Section::Dashboard => "dashboard",
            Section::Bandwidth => "bandwidth",
            Section::Usage => "usage",
            Section::SpeedTest => "speedtest",
            Section::Latency => "latency",
            Section::Call => "call",
            Section::Uptime => "uptime",
            Section::Monitors => "monitors",
            Section::Trace => "trace",
            Section::Routes => "routes",
            Section::Dns => "dns",
            Section::WiFi => "wifi",
            Section::Apps => "apps",
            Section::Devices => "devices",
            Section::Security => "security",
            Section::Connections => "connections",
            Section::InboundMap => "map",
            Section::PortMap => "portmap",
            Section::Events => "events",
            Section::Info => "info",
        }
    }

    pub fn from_slug(slug: &str) -> Option<Section> {
        Section::ALL.into_iter().find(|s| s.slug() == slug)
    }
}

/// Work the screens ask the app's workers to do.
#[derive(Debug, Clone, PartialEq)]
pub enum Command {
    /// Bandwidth for one interface, or every `en*` combined (`None`).
    SelectInterface(Option<String>),
    RunSpeedTest,
    ClearSpeedHistory,
    RefreshInfo,
    RunAudit,
    ResetListenerBaseline,
    SetConnectionsEnabled(bool),
    /// Replace the countries / ASes whose connections are logged.
    SetGeoWatch(net4nalyzer_security::geoip::GeoWatch),
    ScanDevices,
    SetAutoRescan(bool),
    /// Port check, banners and pings for one device (by IP).
    InspectDevice(String),
    /// Wake-on-LAN magic packet to the device at this IP.
    WakeDevice(String),
    /// Start tracing the path to a host (replacing any running trace).
    StartTrace(String),
    StopTrace,
    /// Scan for nearby Wi-Fi networks.
    ScanWiFi,
    /// Look a name up on the system's and the public resolvers.
    DnsQuery(String, RecordType),
    /// Time the resolvers against each other.
    DnsCompare,
    /// Check the resolvers for redirected or rewritten answers.
    DnsCheck,
    /// Read the router's UPnP port mappings now.
    RefreshPortMaps,
    /// Run the STUN NAT test and the IPv6 test.
    TestNat,
    /// Look for rogue DHCP servers and router advertisements now.
    CheckRogue,
    /// Check one monitor (or all) now.
    CheckMonitors(Option<String>),

    /// Open a URL (System Settings panes use `x-apple.systempreferences:`).
    OpenUrl(String),
}

#[derive(Default)]
pub struct SpeedState {
    pub running: bool,
    pub error: Option<String>,
    pub history: Vec<SpeedTestResult>,
}

#[derive(Default)]
pub struct LatencyState {
    pub targets: Vec<Target>,
    pub points: Vec<LatencyPoint>,
    pub stats: Vec<(String, LatencyStats)>,
}

/// The trace screen: the trace being run (or the last one) and whether it is still probing.
#[derive(Default)]
pub struct TraceState {
    pub trace: Option<Trace>,
    pub running: bool,
    pub error: Option<String>,
}

/// The add / edit form of the monitoring screen.
pub struct MonitorForm {
    pub name: TextEdit,
    pub target: TextEdit,
    /// Index into the interval choices.
    pub interval: usize,
    /// The monitor being edited, or `None` when adding.
    pub editing: Option<String>,
    pub message: Option<String>,
    /// The monitor whose response-time chart is shown.
    pub selected: Option<String>,
}

impl Default for MonitorForm {
    fn default() -> Self {
        Self {
            name: TextEdit::new(""),
            target: TextEdit::new(""),
            interval: 1,
            editing: None,
            message: None,
            selected: None,
        }
    }
}

/// Routing and neighbour tables, read every 30 seconds, and the default-route changes seen.
pub struct RoutesState {
    pub snapshot: Option<net4nalyzer_traffic::routes::RoutingSnapshot>,
    pub changes: Vec<net4nalyzer_traffic::routes::RouteChange>,
    pub query: TextEdit,
    /// 0 = IPv4, 1 = IPv6.
    pub family: usize,
    /// 0 = routes, 1 = neighbours.
    pub table: usize,
}

impl Default for RoutesState {
    fn default() -> Self {
        Self {
            snapshot: None,
            changes: Vec::new(),
            query: TextEdit::new(""),
            family: 0,
            table: 0,
        }
    }
}

/// Rogue DHCP / router advertisement / captive portal check.
#[derive(Default)]
pub struct RogueState {
    pub running: bool,
    pub report: Option<net4nalyzer_traffic::rogue::RogueReport>,
}

/// NAT type and the IPv6 test, run at start and on request.
#[derive(Default)]
pub struct NatState {
    pub running: bool,
    pub nat: Option<net4nalyzer_traffic::nat::NatReport>,
    pub ipv6: Option<net4nalyzer_traffic::nat::Ipv6Report>,
}

/// The router's port mappings, read every 10 minutes.
#[derive(Default)]
pub struct PortMapState {
    pub loading: bool,
    pub report: Option<net4nalyzer_devices::portmap::PortMapReport>,
    /// Keys of mappings that appeared since the app started.
    pub new_keys: HashSet<String>,
}

/// Nearby Wi-Fi networks from the last scan.
#[derive(Default)]
pub struct WiFiScanState {
    pub scanning: bool,
    pub networks: Option<Vec<ScannedNetwork>>,
    pub error: Option<String>,
    /// Unix seconds of the last scan.
    pub at: Option<f64>,
}

/// The DNS screen: the last lookup on every resolver, the speed comparison and the checks.
#[derive(Default)]
pub struct DnsState {
    pub querying: bool,
    pub lookups: Vec<Lookup>,
    pub comparing: bool,
    pub scores: Vec<ResolverScore>,
    pub checking: bool,
    pub findings: Vec<Finding>,
    /// When the resolvers were last checked (Unix seconds).
    pub checked_at: Option<f64>,
    pub encrypted: Option<EncryptedDns>,
}

/// LAN device screen state. The book is shared with the scan worker, which locks it only to merge.
pub struct DeviceState {
    pub book: Arc<Mutex<DeviceBook>>,
    pub scanning: bool,
    pub progress: Option<(String, Option<f64>)>,
    pub error: Option<String>,
    pub inspecting: HashSet<String>,
    pub message: Option<String>,
}

impl DeviceState {
    pub fn new(book: Arc<Mutex<DeviceBook>>) -> Self {
        Self {
            book,
            scanning: false,
            progress: None,
            error: None,
            inspecting: HashSet::new(),
            message: None,
        }
    }

    pub fn book(&self) -> std::sync::MutexGuard<'_, DeviceBook> {
        self.book.lock().unwrap_or_else(|e| e.into_inner())
    }
}

/// What only the window cares about: filters, selections and open disclosures.
pub struct ViewState {
    pub listeners_all: bool,
    pub connection_filter: usize,
    /// Inbound map period: 0 now, 1 a day, 2 a week, 3 the whole log.
    pub map_range: usize,
    /// The country under the pointer on the inbound map, or the one clicked.
    pub map_hover: Option<String>,
    pub map_pinned: Option<String>,
    /// The country / AS watch list as typed.
    pub geo_watch: TextEdit,
    pub search: TextEdit,
    pub expanded: HashSet<String>,
    pub show_all_launch: bool,
    pub event_minimum: Severity,
    pub event_kind: Option<EventKind>,
    pub unread_only: bool,
    pub confirm_clear: bool,
    pub events_message: Option<String>,
    pub device_filter: usize,
    pub show_offline: bool,
    pub untrusted_only: bool,
    pub device_search: TextEdit,
    pub selected_device: Option<String>,
    pub rename: TextEdit,
    pub renaming: bool,
    pub trace_host: TextEdit,
    pub dns_name: TextEdit,
    pub dns_type: RecordType,
    /// The monthly cap in GB and its reset day, as typed.
    pub cap_gb: TextEdit,
    pub cap_day: TextEdit,
    /// 0 = every interface, n = the n-th Wi-Fi network in the usage history.
    pub cap_scope: usize,
    pub usage_range: usize,
    /// Call history period: 0 a week, 1 a month, 2 everything.
    pub call_range: usize,
}

impl Default for ViewState {
    fn default() -> Self {
        Self {
            listeners_all: false,
            connection_filter: 0,
            map_range: 1,
            map_hover: None,
            map_pinned: None,
            geo_watch: TextEdit::new(net4nalyzer_security::geoip::GeoWatch::load().text()),
            search: TextEdit::new(""),
            expanded: HashSet::new(),
            show_all_launch: false,
            event_minimum: Severity::Info,
            event_kind: None,
            unread_only: false,
            confirm_clear: false,
            events_message: None,
            device_filter: 0,
            show_offline: false,
            untrusted_only: false,
            device_search: TextEdit::new(""),
            selected_device: None,
            rename: TextEdit::new(""),
            renaming: false,
            trace_host: TextEdit::new("1.1.1.1"),
            dns_name: TextEdit::new("www.apple.com"),
            dns_type: RecordType::A,
            cap_gb: TextEdit::new(""),
            cap_day: TextEdit::new("1"),
            cap_scope: 0,
            usage_range: 1,
            call_range: 1,
        }
    }
}

pub struct Ui {
    pub section: Section,
    sink: Option<Rc<dyn Fn(Command)>>,
    pub version: String,

    pub bandwidth: Option<BandwidthSnapshot>,
    pub latency: LatencyState,
    pub trace: TraceState,
    pub dns: DnsState,
    pub portmap: PortMapState,
    pub nat: NatState,
    pub rogue: RogueState,
    pub routes: RoutesState,
    /// Endpoint monitors and their history, shared with the worker that checks them.
    pub monitors: Arc<Mutex<MonitorBook>>,
    pub monitor_form: MonitorForm,
    /// Outages and watch sessions, shared with the latency worker that feeds it.
    pub connectivity: Arc<Mutex<ConnectivityLog>>,
    pub connectivity_message: Option<String>,
    /// Data usage per hour and day, shared with the worker that adds to it each minute.
    pub usage: Arc<Mutex<UsageLog>>,
    pub usage_message: Option<String>,
    /// The outcome of the call history's CSV export.
    pub call_message: Option<String>,
    pub speed: SpeedState,
    /// Calls in meeting apps: media rates, the current call and its assessment.
    pub call: CallMonitor,
    pub wifi: Option<WiFiInfo>,
    pub wifi_history: Vec<WiFiPoint>,
    pub wifi_scan: WiFiScanState,
    pub apps: Option<Vec<ProcessTraffic>>,
    pub info: Option<NetworkInfo>,
    pub public_ip: Option<PublicIp>,

    pub devices: DeviceState,

    pub audit: Option<AuditReport>,
    pub auditing: bool,
    pub connections: Option<ConnectionsSnapshot>,
    pub connections_enabled: bool,
    /// The GeoIP database is loaded; when it was downloaded (Unix seconds).
    pub geo_ready: bool,
    pub geo_updated: Option<f64>,
    pub geo_watch: net4nalyzer_security::geoip::GeoWatch,
    pub log: EventLog,

    pub view: ViewState,
}

impl Ui {
    pub fn new(log: EventLog, book: Arc<Mutex<DeviceBook>>) -> Self {
        Self {
            section: Section::Dashboard,
            sink: None,
            version: String::new(),
            bandwidth: None,
            latency: LatencyState::default(),
            trace: TraceState::default(),
            dns: DnsState::default(),
            portmap: PortMapState::default(),
            nat: NatState::default(),
            routes: RoutesState::default(),
            rogue: RogueState::default(),
            monitors: Arc::new(Mutex::new(MonitorBook::in_memory())),
            monitor_form: MonitorForm::default(),
            connectivity: Arc::new(Mutex::new(ConnectivityLog::default())),
            connectivity_message: None,
            usage: Arc::new(Mutex::new(UsageLog::in_memory())),
            usage_message: None,
            call_message: None,
            speed: SpeedState::default(),
            call: CallMonitor::new(),
            wifi: None,
            wifi_history: Vec::new(),
            wifi_scan: WiFiScanState::default(),
            apps: None,
            info: None,
            public_ip: None,
            devices: DeviceState::new(book),
            audit: None,
            auditing: false,
            connections: None,
            connections_enabled: true,
            geo_ready: false,
            geo_updated: None,
            geo_watch: net4nalyzer_security::geoip::GeoWatch::load(),
            log,
            view: ViewState::default(),
        }
    }

    pub fn set_sink(&mut self, sink: impl Fn(Command) + 'static) {
        self.sink = Some(Rc::new(sink));
    }

    pub fn send(&self, command: Command) {
        if let Some(sink) = &self.sink {
            sink(command);
        }
    }

    /// Logs `events` and returns the ones the user wants a notification for.
    pub fn record_events(&mut self, events: Vec<SecurityEvent>) -> Vec<SecurityEvent> {
        if events.is_empty() {
            return Vec::new();
        }
        let recorded = self.log.push_all(events);
        self.log.notifiable(&recorded)
    }

    /// What the call assessment looks at, from the latest measurements.
    pub fn call_inputs(&self, now: f64) -> call::Inputs<'_> {
        call::Inputs {
            media: self.call.media(),
            link: self
                .bandwidth
                .as_ref()
                .map(|b| (b.current.download, b.current.upload)),
            speed: self.speed.history.last(),
            latency: &self.latency.stats,
            wifi: self.wifi_in_use(),
            apps: self.apps.as_deref().unwrap_or_default(),
            now,
        }
    }

    /// Feeds a reading of the meeting apps' media, grades the call and returns a notification
    /// to post, if any.
    pub fn observe_call(&mut self, now: f64, flows: Vec<call::MediaFlow>) -> Option<Notice> {
        self.call.observe(now, flows);
        let assessment = call::assess(&self.call_inputs(now));
        let ctx = self.call_context();
        self.call.assessed(now, assessment, &ctx)
    }

    /// The network the call runs on and the internet path's statistics, for the call history.
    pub fn call_context(&self) -> call::Context {
        use net4nalyzer_traffic::info::ConnectionType;
        let kind = self.info.as_ref().map(|i| i.connection_type);
        let network = match (kind, self.wifi_in_use()) {
            (Some(ConnectionType::Wired), _) => Some("有線 LAN".to_owned()),
            (_, Some(w)) => Some(w.ssid.clone().unwrap_or_else(|| "Wi-Fi".to_owned())),
            (Some(ConnectionType::Other), _) => Some("その他".to_owned()),
            _ => None,
        };
        call::Context {
            internet: call::internet(&self.latency.stats),
            network,
            wired: kind == Some(ConnectionType::Wired),
        }
    }

    /// The verdict before a call, from the latest speed test, pings and Wi-Fi.
    pub fn call_precheck(&self, now: f64) -> call::Precheck {
        call::precheck(
            self.speed.history.last(),
            &self.latency.stats,
            self.wifi_in_use(),
            now,
        )
    }

    /// Wi-Fi details when Wi-Fi carries the traffic; `None` on a wired link, even with Wi-Fi joined.
    pub fn wifi_in_use(&self) -> Option<&WiFiInfo> {
        let wifi = self.wifi.as_ref()?;
        match &self.info {
            Some(i) if i.connection_type != net4nalyzer_traffic::info::ConnectionType::WiFi => None,
            _ => Some(wifi),
        }
    }

    /// Online devices the user hasn't marked as trusted.
    pub fn untrusted_online(&self) -> usize {
        self.devices.book().untrusted_online().len()
    }

    pub fn connectivity(&self) -> std::sync::MutexGuard<'_, ConnectivityLog> {
        self.connectivity.lock().unwrap_or_else(|e| e.into_inner())
    }

    pub fn monitors(&self) -> std::sync::MutexGuard<'_, MonitorBook> {
        self.monitors.lock().unwrap_or_else(|e| e.into_inner())
    }

    pub fn usage(&self) -> std::sync::MutexGuard<'_, UsageLog> {
        self.usage.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Fills the cap fields from the saved plan (call after installing the shared usage log).
    pub fn load_plan_fields(&mut self) {
        let (plan, networks) = {
            let log = self.usage();
            (log.plan().cloned(), log.networks())
        };
        if let Some(plan) = plan {
            self.view.cap_gb = TextEdit::new(format!("{}", plan.cap as f64 / 1e9));
            self.view.cap_day = TextEdit::new(plan.reset_day.to_string());
            self.view.cap_scope = match plan.scope {
                net4nalyzer_traffic::usage::Scope::All => 0,
                net4nalyzer_traffic::usage::Scope::Network(n) => {
                    networks.iter().position(|x| *x == n).map_or(0, |i| i + 1)
                }
            };
        }
    }

    pub fn online_count(&self) -> usize {
        self.devices.book().online_count()
    }

    pub fn last_scan(&self) -> Option<f64> {
        self.devices.book().last_scan()
    }

    /// The text for the menu bar item: `⚠︎ ↓1.2M ↑340K`.
    pub fn tray_title(&self) -> String {
        use net4nalyzer_common::format::compact_byte_rate;
        let (down, up) = self
            .bandwidth
            .as_ref()
            .map_or((0.0, 0.0), |b| (b.current.download, b.current.upload));
        let warn = if self.log.unacknowledged_serious() > 0 {
            "⚠︎ "
        } else {
            ""
        };
        let outages = match self.monitors().down_count() {
            0 => String::new(),
            n => format!("✕{n} "),
        };
        format!(
            "{outages}{warn}↓{} ↑{}",
            compact_byte_rate(down),
            compact_byte_rate(up)
        )
    }
}

/// Room above the sidebar's title for the macOS traffic lights, which the full-size content view
/// draws over the window's top-left corner (`titlebar_inset` is 0 in full screen).
fn sidebar_top(titlebar_inset: f32) -> f32 {
    if titlebar_inset > 0.0 { 40.0 } else { 14.0 }
}

fn sidebar(s: &Ui, p: &Palette, titlebar_inset: f32) -> El {
    let unread = s.log.unacknowledged_serious();
    let items = Section::ALL.iter().map(|&sec| {
        let selected = s.section == sec;
        let mut item = row()
            .key(format!("nav-{}", sec.slug()))
            .role("tab")
            .label(sec.title())
            .checked(selected)
            .w_full()
            .h(28.0)
            .px(10.0)
            .gap(8.0)
            .center_y()
            .radius(6.0)
            .fill(if selected {
                p.selected
            } else {
                rune::Color::TRANSPARENT
            })
            .hover(p.hover)
            .cursor(rune::Cursor::Pointer)
            .on_press(move |s: &mut Ui| s.section = sec)
            .child(rune::icon(icons::section(sec), 15.0).color(if selected {
                p.accent
            } else {
                p.secondary
            }))
            .child(label(sec.title(), theme::BODY, p.text))
            .child(spacer());
        if sec == Section::Events && unread > 0 {
            item = item.child(badge(unread.to_string(), p.bad, rune::Color::WHITE));
        }
        item
    });
    let (dot, status) = match &s.info {
        Some(i) if i.is_connected => (p.good, format!("接続中 · {}", screens::connection_type(i))),
        Some(_) => (p.bad, "オフライン".to_owned()),
        None => (p.tertiary, "確認中…".to_owned()),
    };
    col()
        .w(210.0)
        .h_full()
        .fill(p.sidebar)
        .border_sides([0.0, 1.0, 0.0, 0.0], p.separator)
        .pt(sidebar_top(titlebar_inset))
        .px(10.0)
        .pb(12.0)
        .gap(2.0)
        .child(
            label("Net4nalyzer", theme::HEADLINE, p.secondary)
                .px(10.0)
                .pb(8.0),
        )
        .children(items)
        .child(spacer())
        .child(
            row()
                .px(10.0)
                .gap(6.0)
                .center_y()
                .child(rune::el().size(8.0, 8.0).radius(4.0).fill(dot))
                .child(label(status, theme::CAPTION, p.secondary)),
        )
        .child(
            label(s.version.clone(), theme::CAPTION, p.tertiary)
                .px(10.0)
                .pt(4.0),
        )
}

pub fn view(s: &Ui, cx: &mut Cx<Ui>) -> El {
    let p = Palette::new(cx);
    let body = col()
        .key(format!("page-{}", s.section.slug()))
        .w_full()
        .padding(20.0)
        .gap(16.0)
        .child(page_header(&p, s.section.title(), None))
        .child(screens::view(s, &p));
    row()
        .w_full()
        .h_full()
        .fill(p.bg)
        .child(sidebar(s, &p, cx.titlebar_inset()))
        .child(
            col()
                .grow(1.0)
                .h_full()
                .min_w(0.0)
                .min_h(0.0)
                .child(body.scroll(ScrollSpec::default()).grow(1.0).min_h(0.0)),
        )
}

/// The maker registered for a MAC address's OUI, when the registry is cached.
pub fn vendor_of(mac: &str) -> Option<String> {
    net4nalyzer_devices::oui::vendor(mac)
}

/// Asks where to save `contents` (a CSV) and writes it there; the outcome lands in `message`.
pub fn save_csv(
    tx: &mut rune::Tx,
    file_name: String,
    contents: String,
    message: fn(&mut Ui) -> &mut Option<String>,
) {
    let options = rune::FileDialogOptions {
        title: "CSV 書き出し".into(),
        file_name: Some(file_name),
        ..Default::default()
    }
    .filter("CSV", &["csv"]);
    tx.save_file(options, move |s: &mut Ui, result, _| {
        let note = match result {
            Ok(Some(path)) => match std::fs::write(&path, contents.as_bytes()) {
                Ok(()) => Some(format!("{} に書き出しました", path.display())),
                Err(e) => Some(format!("書き出せませんでした: {e}")),
            },
            Ok(None) => None,
            Err(e) => Some(format!("書き出せませんでした: {e}")),
        };
        *message(s) = note;
    });
}
