//! Background threads that measure and push results into the window state, and the dispatcher
//! that turns the window's [`Command`]s into work for them.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError, Sender};
use std::sync::{Arc, Mutex, OnceLock};
use std::thread;
use std::time::{Duration, Instant};

use net4nalyzer_common::{format, store};
use net4nalyzer_devices::{self as devices, AlertCategory, AlertSeverity, DeviceAlert, DeviceBook};
use net4nalyzer_devices::{monitor, portmap};
use net4nalyzer_security::audit::Auditor;
use net4nalyzer_security::connections::{self, ConnectionWatcher, Listener};
use net4nalyzer_security::events::{EventKind, SecurityEvent, Severity};
use net4nalyzer_security::geoip;
use net4nalyzer_traffic::{
    apps, bandwidth,
    bandwidth::BandwidthSampler,
    call,
    connectivity::{Change, ConnectivityLog, Observation},
    dns,
    dns::RecordType,
    info, latency,
    latency::LatencyMonitor,
    nat, rogue, routes, speedtest,
    traceroute::Tracer,
    usage::{self, UsageLog},
    wifi,
    wifi::WiFiMonitor,
    wifi_scan,
};
use net4nalyzer_ui::{Command, Ui};
use rune::{AppHandle, Tray};

use crate::notify;

/// The menu bar item, once it exists.
pub static TRAY: OnceLock<Tray> = OnceLock::new();

const AUTO_RESCAN: Duration = Duration::from_secs(120);
const AUDIT_EVERY: Duration = Duration::from_secs(600);

/// Logs events in the window state and posts the notifications the user asked for.
pub fn record(ui: &mut Ui, events: Vec<SecurityEvent>) {
    for e in ui.record_events(events) {
        notify::post(&e);
    }
    refresh_tray(ui);
}

pub fn refresh_tray(ui: &Ui) {
    if let Some(tray) = TRAY.get() {
        tray.set_title(ui.tray_title());
    }
}

/// A device alert from the LAN scanner as a security-log event.
pub fn alert_event(a: &DeviceAlert) -> SecurityEvent {
    let kind = match a.category {
        AlertCategory::Arp => EventKind::Arp,
        AlertCategory::Device => EventKind::Device,
    };
    let severity = match a.severity {
        AlertSeverity::Warning => Severity::Warning,
        AlertSeverity::Critical => Severity::Critical,
    };
    SecurityEvent::new(kind, severity, a.title.clone(), a.detail.clone())
        .with_key(a.key.clone(), a.quiet_secs)
}

/// Channels into the workers that take requests.
#[derive(Clone)]
pub struct Workers {
    handle: AppHandle<Ui>,
    interface: Sender<Option<String>>,
    info: Sender<()>,
    audit: Sender<()>,
    baseline: Sender<()>,
    connections_on: Arc<AtomicBool>,
    geo_watch: Arc<Mutex<geoip::GeoWatch>>,
    devices: Sender<DeviceJob>,
    speed_running: Arc<AtomicBool>,
    trace: Sender<Option<String>>,
    dns: Sender<DnsJob>,
    portmap: Sender<()>,
    monitor: Sender<Option<String>>,
    rogue: Sender<()>,
}

enum DnsJob {
    Query(String, RecordType),
    Compare,
    Check,
}

enum DeviceJob {
    Scan,
    SetAuto(bool),
    Inspect(String),
    Wake(String),
}

fn every(period: Duration, mut f: impl FnMut() + Send + 'static) {
    thread::spawn(move || {
        loop {
            let started = Instant::now();
            f();
            thread::sleep(period.saturating_sub(started.elapsed()));
        }
    });
}

impl Workers {
    pub fn start(
        handle: AppHandle<Ui>,
        book: Arc<Mutex<DeviceBook>>,
        connectivity: Arc<Mutex<ConnectivityLog>>,
        usage: Arc<Mutex<UsageLog>>,
        monitors: Arc<Mutex<monitor::MonitorBook>>,
    ) -> Workers {
        let gateway: Arc<Mutex<Option<String>>> = Arc::default();
        let listeners: Arc<Mutex<Vec<Listener>>> = Arc::default();

        // Bandwidth, every second; also drives the menu bar title.
        let (interface, interface_rx) = mpsc::channel::<Option<String>>();
        {
            let handle = handle.clone();
            let mut sampler = BandwidthSampler::new();
            every(Duration::from_secs(1), move || {
                while let Ok(pick) = interface_rx.try_recv() {
                    sampler.select(pick);
                }
                let snap = sampler.sample();
                handle.update(move |ui, _| {
                    ui.bandwidth = Some(snap);
                    refresh_tray(ui);
                });
            });
        }

        // Data usage, every minute: counter differences into hourly and daily buckets.
        {
            let boot = usage::boot_time();
            every(Duration::from_secs(60), move || {
                let counters = bandwidth::read_counters();
                let mut networks = std::collections::HashMap::new();
                if let Some(w) = wifi::read()
                    && let (Some(i), Some(ssid)) = (w.interface, w.ssid)
                {
                    networks.insert(i, ssid);
                }
                let level = usage.lock().unwrap_or_else(|e| e.into_inner()).record(
                    store::now(),
                    boot,
                    &counters,
                    &networks,
                );
                if let Some(level) = level {
                    notify::post_text(
                        &format!(
                            "今月のデータ使用量が上限の {}% に達しました",
                            level.percent()
                        ),
                        "Net4nalyzer の「通信量の履歴」で内訳を確認できます。",
                    );
                }
            });
        }

        // Latency, every two seconds, with the router as the first target.
        {
            let handle = handle.clone();
            let gateway = gateway.clone();
            let mut monitor = LatencyMonitor::new();
            let mut last_gateway = None;
            let mut round: u64 = 0;
            every(Duration::from_secs(2), move || {
                let gw = gateway.lock().unwrap().clone();
                if gw != last_gateway {
                    monitor.set_gateway(gw.as_deref());
                    last_gateway = gw.clone();
                }
                let new = monitor.tick();
                round += 1;
                // The connection history: every round, with a DNS check every 10 s while the
                // internet answers.
                let ok = |label: &str| new.iter().any(|p| p.target == label && p.rtt.is_some());
                let internet = new
                    .iter()
                    .any(|p| p.target != latency::ROUTER_LABEL && p.rtt.is_some());
                let dns_ok = (internet && round.is_multiple_of(5)).then(|| {
                    info::dns_servers().first().is_none_or(|server| {
                        dns::query(server, "www.apple.com", 1, Duration::from_secs(2)).ok()
                    })
                });
                let obs = Observation {
                    connected: gw.is_some() || internet,
                    gateway: gw.as_ref().map(|_| ok(latency::ROUTER_LABEL)),
                    internet,
                    dns: dns_ok,
                };
                let change = connectivity
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .observe(store::now(), obs);
                if let Some(Change::Ended(o)) = &change {
                    notify::post_text(
                        "インターネット接続が復旧しました",
                        &format!(
                            "{}状態が {} 続きました（{} から）",
                            o.kind.reach(),
                            format::duration(o.duration(store::now())),
                            format::time_of_day(o.start)
                        ),
                    );
                }
                let targets = monitor.targets().to_vec();
                let points = monitor.points().to_vec();
                let stats = monitor.stats();
                handle.update(move |ui, _| {
                    ui.latency.targets = targets;
                    ui.latency.points = points;
                    ui.latency.stats = stats;
                });
            });
        }

        // Wi-Fi, every two seconds.
        {
            let handle = handle.clone();
            let mut monitor = WiFiMonitor::new();
            every(Duration::from_secs(2), move || {
                let now = monitor.poll();
                let history = monitor.history().to_vec();
                handle.update(move |ui, _| {
                    ui.wifi = now;
                    ui.wifi_history = history;
                });
            });
        }

        // Per-process traffic, every three seconds (nettop itself takes one to two).
        {
            let handle = handle.clone();
            every(Duration::from_secs(3), move || {
                if let Some(list) = apps::sample() {
                    handle.update(move |ui, _| ui.apps = Some(list));
                }
            });
        }

        // Meeting-app media every two seconds: detects calls, grades them and notifies.
        {
            let handle = handle.clone();
            let mut sampler = call::MediaSampler::new();
            every(Duration::from_secs(2), move || {
                let Some(flows) = sampler.sample() else {
                    return;
                };
                handle.update(move |ui, _| {
                    if let Some(n) = ui.observe_call(store::now(), flows) {
                        notify::post_text(&n.title, &n.body);
                    }
                });
            });
        }

        // Network info every 30 s (or when asked); the global IP at start, on request and every 10 min.
        let (info_tx, info_rx) = mpsc::channel::<()>();
        {
            let handle = handle.clone();
            let gateway = gateway.clone();
            thread::spawn(move || {
                let mut last_public: Option<Instant> = None;
                loop {
                    let i = info::read();
                    *gateway.lock().unwrap() = i.gateway.clone();
                    handle.update(move |ui, _| ui.info = Some(i));
                    if last_public.is_none_or(|t| t.elapsed() > Duration::from_secs(600)) {
                        last_public = Some(Instant::now());
                        let ip = info::fetch_public_ip();
                        handle.update(move |ui, _| ui.public_ip = Some(ip));
                    }
                    match info_rx.recv_timeout(Duration::from_secs(30)) {
                        Ok(()) => last_public = None,
                        Err(RecvTimeoutError::Timeout) => {}
                        Err(RecvTimeoutError::Disconnected) => return,
                    }
                }
            });
        }

        // Connections every five seconds while enabled.
        let (baseline, baseline_rx) = mpsc::channel::<()>();
        let connections_on = Arc::new(AtomicBool::new(true));
        let geo_watch = Arc::new(Mutex::new(geoip::GeoWatch::load()));

        // GeoIP database: loaded (downloaded when older than a week) at start and checked daily.
        {
            let handle = handle.clone();
            thread::spawn(move || {
                loop {
                    let ok = geoip::prepare();
                    let at = geoip::downloaded_at()
                        .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                        .map(|d| d.as_secs_f64());
                    handle.update(move |ui, _| {
                        ui.geo_ready = ok;
                        ui.geo_updated = at;
                    });
                    thread::sleep(Duration::from_secs(if ok { 86_400 } else { 3_600 }));
                }
            });
        }
        let first_poll = Arc::new(AtomicBool::new(false));
        {
            let handle = handle.clone();
            let on = connections_on.clone();
            let listeners = listeners.clone();
            let first_poll = first_poll.clone();
            let geo_watch = geo_watch.clone();
            let mut watcher = ConnectionWatcher::new();
            every(Duration::from_secs(5), move || {
                while baseline_rx.try_recv().is_ok() {
                    watcher.reset_listener_baseline();
                }
                if !on.load(Ordering::Relaxed) {
                    return;
                }
                if let Some(mut snap) = watcher.poll() {
                    *listeners.lock().unwrap() = snap.listeners.clone();
                    first_poll.store(true, Ordering::Release);
                    let mut events = std::mem::take(&mut snap.new_events);
                    let watch = geo_watch.lock().unwrap_or_else(|e| e.into_inner()).clone();
                    if !watch.is_empty() {
                        events.extend(geo_events(&snap, &watch));
                    }
                    handle.update(move |ui, _| {
                        ui.connections = Some(snap);
                        record(ui, events);
                    });
                }
            });
        }

        // Security audit: shortly after the first connection poll, then every 10 minutes or on request.
        let (audit, audit_rx) = mpsc::channel::<()>();
        {
            let handle = handle.clone();
            thread::spawn(move || {
                let started = Instant::now();
                while !first_poll.load(Ordering::Acquire)
                    && started.elapsed() < Duration::from_secs(20)
                {
                    thread::sleep(Duration::from_millis(250));
                }
                let mut auditor = Auditor::new();
                loop {
                    handle.update(|ui, _| ui.auditing = true);
                    let current = listeners.lock().unwrap().clone();
                    let mut report = auditor.run(&current);
                    let events = std::mem::take(&mut report.new_events);
                    handle.update(move |ui, _| {
                        ui.audit = Some(report);
                        ui.auditing = false;
                        record(ui, events);
                    });
                    match audit_rx.recv_timeout(AUDIT_EVERY) {
                        Ok(()) | Err(RecvTimeoutError::Timeout) => {
                            while audit_rx.try_recv().is_ok() {}
                        }
                        Err(RecvTimeoutError::Disconnected) => return,
                    }
                }
            });
        }

        // The MAC vendor registry, so vendors show before the first scan too.
        thread::spawn(devices::oui::prepare);

        // LAN devices: scans (on request or every two minutes), inspections and Wake-on-LAN.
        let (devices_tx, devices_rx) = mpsc::channel::<DeviceJob>();
        {
            let handle = handle.clone();
            let book = book.clone();
            let devices_tx = devices_tx.clone();
            thread::spawn(move || device_worker(handle, book, devices_rx, devices_tx));
        }
        if book.lock().unwrap().auto_rescan() {
            let _ = devices_tx.send(DeviceJob::SetAuto(true));
        }

        // Traceroute: one round a second while a trace runs (`Some(host)` starts, `None` stops).
        let (trace_tx, trace_rx) = mpsc::channel::<Option<String>>();
        {
            let handle = handle.clone();
            thread::spawn(move || trace_worker(handle, trace_rx));
        }

        // DNS: lookups and comparisons on request; the integrity check at start and every 30 min.
        let (dns_tx, dns_rx) = mpsc::channel::<DnsJob>();
        {
            let handle = handle.clone();
            thread::spawn(move || dns_worker(handle, dns_rx));
        }

        // Routing tables every 30 seconds; default-route changes go to the security log.
        {
            let handle = handle.clone();
            let mut last: Option<routes::RoutingSnapshot> = None;
            every(Duration::from_secs(30), move || {
                let snap = routes::read();
                let changes = last
                    .as_ref()
                    .map(|l| routes::default_changes(l, &snap))
                    .unwrap_or_default();
                last = Some(snap.clone());
                handle.update(move |ui, _| {
                    let events = changes.iter().map(route_event).collect();
                    ui.routes.changes.extend(changes);
                    let n = ui.routes.changes.len();
                    if n > 50 {
                        ui.routes.changes.drain(..n - 50);
                    }
                    ui.routes.snapshot = Some(snap);
                    record(ui, events);
                });
            });
        }

        // Rogue DHCP / router advertisements / captive portal: at start, every 30 minutes, on request.
        let (rogue_tx, rogue_rx) = mpsc::channel::<()>();
        {
            let handle = handle.clone();
            thread::spawn(move || rogue_worker(handle, rogue_rx));
        }

        // Endpoint monitors: each when its interval is up, or on request.
        let (monitor_tx, monitor_rx) = mpsc::channel::<Option<String>>();
        {
            let handle = handle.clone();
            thread::spawn(move || monitor_worker(handle, monitors, monitor_rx));
        }

        // UPnP port mappings: at start, every 10 minutes and on request.
        let (portmap_tx, portmap_rx) = mpsc::channel::<()>();
        {
            let handle = handle.clone();
            thread::spawn(move || portmap_worker(handle, portmap_rx));
        }

        Workers {
            handle,
            interface,
            info: info_tx,
            audit,
            baseline,
            connections_on,
            geo_watch,
            devices: devices_tx,
            speed_running: Arc::new(AtomicBool::new(false)),
            trace: trace_tx,
            dns: dns_tx,
            portmap: portmap_tx,
            monitor: monitor_tx,
            rogue: rogue_tx,
        }
    }

    /// STUN and the IPv6 test, in parallel, each posted as it finishes.
    fn test_nat(&self) {
        let handle = self.handle.clone();
        handle.update(|ui, _| {
            ui.nat.running = true;
            ui.nat.ipv6 = None;
        });
        {
            let handle = handle.clone();
            thread::spawn(move || {
                let r = nat::stun_test();
                handle.update(move |ui, _| ui.nat.nat = Some(r));
            });
        }
        thread::spawn(move || {
            let v6 = info::read().local_ipv6;
            let r = nat::ipv6_test(v6.as_deref());
            handle.update(move |ui, _| {
                ui.nat.ipv6 = Some(r);
                ui.nat.running = false;
            });
        });
    }

    /// Runs a command from the window. Called on the main thread; never blocks.
    pub fn dispatch(&self, command: Command) {
        match command {
            Command::SelectInterface(pick) => {
                let _ = self.interface.send(pick);
            }
            Command::RunSpeedTest => self.speed_test(),
            Command::ClearSpeedHistory => {
                thread::spawn(|| {
                    let _ = speedtest::SpeedTestHistory::load().clear();
                });
            }
            Command::RefreshInfo => {
                let _ = self.info.send(());
            }
            Command::RunAudit => {
                let _ = self.audit.send(());
            }
            Command::ResetListenerBaseline => {
                let _ = self.baseline.send(());
            }
            Command::SetConnectionsEnabled(on) => self.connections_on.store(on, Ordering::Relaxed),
            Command::SetGeoWatch(w) => {
                w.save();
                *self.geo_watch.lock().unwrap_or_else(|e| e.into_inner()) = w;
            }
            Command::ScanDevices => {
                let _ = self.devices.send(DeviceJob::Scan);
            }
            Command::SetAutoRescan(on) => {
                let _ = self.devices.send(DeviceJob::SetAuto(on));
            }
            Command::InspectDevice(ip) => {
                let _ = self.devices.send(DeviceJob::Inspect(ip));
            }
            Command::WakeDevice(ip) => {
                let _ = self.devices.send(DeviceJob::Wake(ip));
            }
            Command::ScanWiFi => {
                let handle = self.handle.clone();
                thread::spawn(move || {
                    let result = wifi_scan::scan();
                    handle.update(move |ui, _| {
                        ui.wifi_scan.scanning = false;
                        ui.wifi_scan.at = Some(store::now());
                        match result {
                            Ok(list) => {
                                ui.wifi_scan.networks = Some(list);
                                ui.wifi_scan.error = None;
                            }
                            Err(e) => ui.wifi_scan.error = Some(e),
                        }
                    });
                });
            }
            Command::StartTrace(host) => {
                let _ = self.trace.send(Some(host));
            }
            Command::StopTrace => {
                let _ = self.trace.send(None);
            }
            Command::DnsQuery(name, rtype) => {
                let _ = self.dns.send(DnsJob::Query(name, rtype));
            }
            Command::DnsCompare => {
                let _ = self.dns.send(DnsJob::Compare);
            }
            Command::DnsCheck => {
                let _ = self.dns.send(DnsJob::Check);
            }
            Command::TestNat => self.test_nat(),
            Command::CheckRogue => {
                let _ = self.rogue.send(());
            }
            Command::CheckMonitors(id) => {
                let _ = self.monitor.send(id);
            }
            Command::RefreshPortMaps => {
                let _ = self.portmap.send(());
            }
            Command::OpenUrl(url) => {
                thread::spawn(move || {
                    let _ = std::process::Command::new("/usr/bin/open")
                        .arg(url)
                        .status();
                });
            }
        }
    }

    pub fn speed_test(&self) {
        if self.speed_running.swap(true, Ordering::AcqRel) {
            return;
        }
        let handle = self.handle.clone();
        let running = self.speed_running.clone();
        handle.update(|ui, _| {
            ui.speed.running = true;
            ui.speed.error = None;
        });
        thread::spawn(move || {
            let result = speedtest::run(false, None);
            let mut history = speedtest::SpeedTestHistory::load();
            let error = match result {
                Ok(r) => history.push(r).err().map(|e| e.to_string()),
                Err(e) => Some(e.to_string()),
            };
            let results = history.results().to_vec();
            running.store(false, Ordering::Release);
            handle.update(move |ui, _| {
                ui.speed.running = false;
                ui.speed.error = error;
                ui.speed.history = results;
            });
        });
    }
}

const DNS_CHECK_EVERY: Duration = Duration::from_secs(1800);

/// A DNS finding as a security-log event, logged at most once a day per resolver and kind.
pub fn dns_event(f: &dns::Finding) -> SecurityEvent {
    let kind = match f {
        dns::Finding::NxRedirect { .. } => "nx",
        dns::Finding::Rewritten { .. } => "rewrite",
    };
    let severity = if f.resolver().system {
        Severity::Critical
    } else {
        Severity::Warning
    };
    SecurityEvent::new(EventKind::Dns, severity, f.title(), f.detail())
        .with_key(format!("dns-{kind}-{}", f.resolver().address), 86_400.0)
}

/// Connections to a watched country or AS, once a day per address.
pub fn geo_events(
    snap: &connections::ConnectionsSnapshot,
    watch: &geoip::GeoWatch,
) -> Vec<SecurityEvent> {
    let mut seen = std::collections::HashSet::new();
    snap.connections
        .iter()
        .filter(|c| c.scope() == net4nalyzer_security::scope::AddressScope::Internet)
        .filter(|c| seen.insert(c.remote_address.clone()))
        .filter_map(|c| {
            let info = geoip::lookup(&c.remote_address)?;
            let why = watch.hit(&info)?;
            Some(
                SecurityEvent::new(
                    EventKind::Connection,
                    Severity::Warning,
                    format!("警告対象 ({why}) への通信: {}", c.process),
                    format!(
                        "{} ({}) が {}:{} ({} · {}) と通信しています。",
                        c.process,
                        c.pid,
                        c.remote_address,
                        c.remote_port,
                        geoip::country_name(&info.country),
                        info.as_label()
                    ),
                )
                .with_key(format!("geo-{}", c.remote_address), 86_400.0),
            )
        })
        .collect()
}

pub fn route_event(c: &routes::RouteChange) -> SecurityEvent {
    let (severity, note) = if c.suspicious {
        (
            Severity::Warning,
            " 同じインターフェースのままゲートウェイだけが変わりました。ネットワークを切り替えていないなら、偽のルーター (不正な DHCP・ルーター広告) の可能性があります。",
        )
    } else {
        (
            Severity::Info,
            " ネットワークの切り替えや VPN の接続・切断によるものです。",
        )
    };
    SecurityEvent::new(
        EventKind::Setting,
        severity,
        "デフォルトルートが変わりました",
        format!("{}。{note}", c.describe()),
    )
    .with_key(
        format!(
            "route-{}-{}",
            if c.v6 { 6 } else { 4 },
            c.to.as_ref().map_or("none".to_owned(), |d| format!(
                "{}-{}",
                d.gateway, d.interface
            ))
        ),
        600.0,
    )
}

fn monitor_worker(
    handle: AppHandle<Ui>,
    book: Arc<Mutex<monitor::MonitorBook>>,
    jobs: Receiver<Option<String>>,
) {
    let running: Arc<Mutex<std::collections::HashSet<String>>> = Default::default();
    loop {
        let forced = match jobs.recv_timeout(Duration::from_secs(5)) {
            Ok(id) => Some(id),
            Err(RecvTimeoutError::Timeout) => None,
            Err(RecvTimeoutError::Disconnected) => return,
        };
        let now = net4nalyzer_common::store::now();
        let todo: Vec<(monitor::Monitor, bool)> = {
            let b = book.lock().unwrap_or_else(|e| e.into_inner());
            let list = match &forced {
                Some(Some(id)) => b.get(id).cloned().into_iter().collect(),
                Some(None) => b.monitors.iter().filter(|m| m.enabled).cloned().collect(),
                None => b.due(now),
            };
            list.into_iter()
                .map(|m| {
                    let cert = b.cert_due(&m.id, now) || forced.is_some();
                    (m, cert)
                })
                .collect()
        };
        for (m, cert) in todo {
            if !running.lock().unwrap().insert(m.id.clone()) {
                continue;
            }
            let (handle, book, running) = (handle.clone(), book.clone(), running.clone());
            thread::spawn(move || {
                let sample = monitor::check(&m);
                let cert = if cert { monitor::check_cert(&m) } else { None };
                let mut alerts = book
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .record(&m.id, sample);
                if let Some(c) = cert {
                    alerts.extend(
                        book.lock()
                            .unwrap_or_else(|e| e.into_inner())
                            .record_cert(&m.id, c),
                    );
                }
                for a in &alerts {
                    notify::post_text(&a.title(), &a.body());
                }
                running.lock().unwrap().remove(&m.id);
                handle.update(|ui, _| refresh_tray(ui));
            });
        }
    }
}

const ROGUE_EVERY: Duration = Duration::from_secs(1800);

/// Security events for a rogue check: several DHCP servers (critical) and routers that newly
/// started advertising (a warning; critical when a known router's address now has another MAC).
pub fn rogue_events(r: &rogue::RogueReport) -> Vec<SecurityEvent> {
    let mut events = Vec::new();
    for p in r.dhcp.iter().filter(|p| p.rogue()) {
        let mut ids: Vec<&str> = p.servers.iter().map(|s| s.server.as_str()).collect();
        ids.sort_unstable();
        let list = p
            .servers
            .iter()
            .map(|s| {
                format!(
                    "{} (ゲートウェイ {}、DNS {})",
                    s.server,
                    s.router.as_deref().unwrap_or("なし"),
                    if s.dns.is_empty() {
                        "なし".to_owned()
                    } else {
                        s.dns.join(", ")
                    }
                )
            })
            .collect::<Vec<_>>()
            .join(" / ");
        events.push(
            SecurityEvent::new(
                EventKind::Rogue,
                Severity::Critical,
                format!("DHCP サーバーが {} 台応答しました ({})", p.servers.len(), p.interface),
                format!(
                    "同じネットワークで複数の DHCP サーバーが動いています: {list}。ルーター以外が答えている場合、通信先や DNS を書き換える攻撃の可能性があります。持ち込まれた機器やルーターを 2 台つないでいないか確認してください。"
                ),
            )
            .with_key(format!("rogue-dhcp-{}-{}", p.interface, ids.join(",")), 86_400.0),
        );
    }
    for new in &r.new_routers {
        let n = &new.router;
        let spoof = new.previous_mac.is_some();
        events.push(
            SecurityEvent::new(
                EventKind::Rogue,
                if spoof { Severity::Critical } else { Severity::Warning },
                format!("新しいルーターが IPv6 の経路を広告しています ({})", n.interface),
                format!(
                    "{} ({}) からのルーター広告 (RA) を初めて受け取りました。{}心当たりがなければ、偽のルーターが IPv6 の通信を横取りしようとしている可能性があります。",
                    n.address,
                    n.mac.as_deref().unwrap_or("MAC 不明"),
                    match &new.previous_mac {
                        Some(m) => format!("同じアドレスのルーターは以前 {m} でした。"),
                        None => String::new(),
                    }
                ),
            )
            .with_key(format!("rogue-ra-{}-{}", n.interface, n.address), 86_400.0),
        );
    }
    events
}

fn rogue_worker(handle: AppHandle<Ui>, jobs: Receiver<()>) {
    let mut memory = rogue::RouterMemory::load();
    loop {
        handle.update(|ui, _| ui.rogue.running = true);
        let report = rogue::check(&mut memory);
        let events = rogue_events(&report);
        handle.update(move |ui, _| {
            ui.rogue.report = Some(report);
            ui.rogue.running = false;
            record(ui, events);
        });
        match jobs.recv_timeout(ROGUE_EVERY) {
            Ok(()) | Err(RecvTimeoutError::Timeout) => {}
            Err(RecvTimeoutError::Disconnected) => return,
        }
        while jobs.try_recv().is_ok() {}
    }
}

const PORTMAP_EVERY: Duration = Duration::from_secs(600);

pub fn portmap_event(m: &portmap::PortMapping) -> SecurityEvent {
    let (severity, why) = match m.risky() {
        Some(service) => (
            Severity::Critical,
            format!(
                " {service} がインターネットから直接届く状態です。心当たりがなければルーターの UPnP 設定を確認してください。"
            ),
        ),
        None => (Severity::Warning, String::new()),
    };
    let what = if m.description.is_empty() {
        String::new()
    } else {
        format!("「{}」", m.description)
    };
    SecurityEvent::new(
        EventKind::PortMap,
        severity,
        format!(
            "ルーターに新しいポート開放: {} {}",
            m.protocol, m.external_port
        ),
        format!(
            "{} が UPnP で{what}外部ポート {} ({}) を {}:{} に転送しています。{why}",
            m.internal_client, m.external_port, m.protocol, m.internal_client, m.internal_port
        ),
    )
    .with_key(format!("portmap-{}", m.key()), 86_400.0)
}

fn portmap_worker(handle: AppHandle<Ui>, jobs: Receiver<()>) {
    let mut watch = portmap::MappingWatch::load();
    loop {
        handle.update(|ui, _| ui.portmap.loading = true);
        let gateway = info::read().gateway;
        let report = portmap::read(gateway.as_deref());
        let fresh = watch.new_mappings(&report);
        handle.update(move |ui, _| {
            ui.portmap.loading = false;
            ui.portmap
                .new_keys
                .extend(fresh.iter().map(portmap::PortMapping::key));
            ui.portmap.report = Some(report);
            record(ui, fresh.iter().map(portmap_event).collect());
        });
        match jobs.recv_timeout(PORTMAP_EVERY) {
            Ok(()) | Err(RecvTimeoutError::Timeout) => {}
            Err(RecvTimeoutError::Disconnected) => return,
        }
    }
}

fn dns_worker(handle: AppHandle<Ui>, jobs: Receiver<DnsJob>) {
    {
        let handle = handle.clone();
        thread::spawn(move || {
            let e = dns::encrypted_dns();
            handle.update(move |ui, _| ui.dns.encrypted = Some(e));
        });
    }
    let mut next_check = Instant::now();
    loop {
        let job = match jobs.recv_timeout(next_check.saturating_duration_since(Instant::now())) {
            Ok(job) => job,
            Err(RecvTimeoutError::Timeout) => DnsJob::Check,
            Err(RecvTimeoutError::Disconnected) => return,
        };
        let resolvers = dns::resolvers(&info::dns_servers());
        match job {
            DnsJob::Query(name, rtype) => {
                let lookups: Vec<dns::Lookup> = thread::scope(|s| {
                    let handles: Vec<_> = resolvers
                        .iter()
                        .map(|r| {
                            let name = name.as_str();
                            s.spawn(move || {
                                let mut l = dns::query(
                                    &r.address,
                                    name,
                                    rtype.code(),
                                    Duration::from_secs(3),
                                );
                                l.server = format!("{} ({})", r.address, r.name);
                                l
                            })
                        })
                        .collect();
                    handles.into_iter().filter_map(|h| h.join().ok()).collect()
                });
                handle.update(move |ui, _| {
                    ui.dns.querying = false;
                    ui.dns.lookups = lookups;
                });
            }
            DnsJob::Compare => {
                let handle = handle.clone();
                thread::spawn(move || {
                    let scores = dns::compare(&resolvers, &dns::BENCH_NAMES, 3);
                    handle.update(move |ui, _| {
                        ui.dns.comparing = false;
                        ui.dns.scores = scores;
                    });
                });
            }
            DnsJob::Check => {
                next_check = Instant::now() + DNS_CHECK_EVERY;
                handle.update(|ui, _| ui.dns.checking = true);
                let findings = dns::check_integrity(&resolvers);
                let events = findings.iter().map(dns_event).collect();
                handle.update(move |ui, _| {
                    ui.dns.checking = false;
                    ui.dns.findings = findings;
                    ui.dns.checked_at = Some(net4nalyzer_common::store::now());
                    record(ui, events);
                });
            }
        }
    }
}

fn trace_worker(handle: AppHandle<Ui>, jobs: Receiver<Option<String>>) {
    let mut current: Option<Tracer> = None;
    let mut next_round = Instant::now();
    loop {
        // Idle: wait for a host. Tracing: take new requests between rounds, a second apart.
        let job = if current.is_some() {
            match jobs.recv_timeout(next_round.saturating_duration_since(Instant::now())) {
                Ok(job) => Some(job),
                Err(RecvTimeoutError::Timeout) => None,
                Err(RecvTimeoutError::Disconnected) => return,
            }
        } else {
            match jobs.recv() {
                Ok(job) => Some(job),
                Err(_) => return,
            }
        };
        match job {
            Some(Some(host)) => match Tracer::new(&host) {
                Ok(t) => current = Some(t),
                Err(e) => {
                    current = None;
                    let message = e.to_string();
                    handle.update(move |ui, _| {
                        ui.trace.running = false;
                        ui.trace.error = Some(message);
                    });
                    continue;
                }
            },
            Some(None) => {
                current = None;
                handle.update(|ui, _| ui.trace.running = false);
                continue;
            }
            None => {}
        }
        let Some(tracer) = current.as_mut() else {
            continue;
        };
        next_round = Instant::now() + Duration::from_secs(1);
        match tracer.round() {
            Ok(()) => {
                let names = connections::reverse_lookup(&tracer.trace().unnamed());
                tracer.trace_mut().set_names(&names);
                let snapshot = tracer.trace().clone();
                handle.update(move |ui, _| {
                    // A stop pressed during the round wins over its result.
                    if ui.trace.running {
                        ui.trace.trace = Some(snapshot);
                    }
                });
            }
            Err(e) => {
                current = None;
                let message = e.to_string();
                handle.update(move |ui, _| {
                    ui.trace.running = false;
                    ui.trace.error = Some(message);
                });
            }
        }
    }
}

fn device_worker(
    handle: AppHandle<Ui>,
    book: Arc<Mutex<DeviceBook>>,
    jobs: Receiver<DeviceJob>,
    me: Sender<DeviceJob>,
) {
    let mut auto = false;
    let mut next_scan: Option<Instant> = None;
    loop {
        let wait = next_scan.map_or(Duration::from_secs(3600), |t| {
            t.saturating_duration_since(Instant::now())
        });
        let job = match jobs.recv_timeout(wait) {
            Ok(job) => job,
            Err(RecvTimeoutError::Timeout) => DeviceJob::Scan,
            Err(RecvTimeoutError::Disconnected) => return,
        };
        match job {
            DeviceJob::SetAuto(on) => {
                auto = on;
                // Turning it on watches from now: scan at once.
                next_scan = on.then(Instant::now);
            }
            DeviceJob::Scan => {
                // Requests queued during a scan collapse into the one that follows it.
                handle.update(|ui, _| {
                    ui.devices.scanning = true;
                    ui.devices.error = None;
                });
                let networks = devices::attached_networks();
                let progress_handle = handle.clone();
                let result = devices::scan_book(&book, &networks, &mut |p| {
                    let text = p.label();
                    let frac = p.fraction();
                    progress_handle.update(move |ui, _| ui.devices.progress = Some((text, frac)));
                });
                handle.update(move |ui, _| {
                    ui.devices.scanning = false;
                    ui.devices.progress = None;
                    match result {
                        Ok(summary) => record(ui, summary.alerts.iter().map(alert_event).collect()),
                        Err(e) => ui.devices.error = Some(e.to_string()),
                    }
                });
                next_scan = auto.then(|| Instant::now() + AUTO_RESCAN);
            }
            DeviceJob::Inspect(ip) => {
                let book = book.clone();
                let handle = handle.clone();
                thread::spawn(move || {
                    let result = devices::inspect(&ip);
                    book.lock().unwrap().set_inspection(&ip, result);
                    handle.update(move |ui, _| {
                        ui.devices.inspecting.remove(&ip);
                    });
                });
            }
            DeviceJob::Wake(ip) => {
                let (mac, network, online) = {
                    let b = book.lock().unwrap();
                    let d = b.device(&ip);
                    let mac = d.and_then(|d| d.mac.clone());
                    let iface = d.and_then(|d| d.interface.clone());
                    let net = b
                        .scanned_networks()
                        .iter()
                        .find(|n| Some(&n.interface) == iface.as_ref())
                        .cloned();
                    (mac, net, d.is_some_and(|d| d.is_online))
                };
                let sent = mac
                    .as_deref()
                    .is_some_and(|m| devices::wol::wake(m, network.as_ref()));
                let message = match (sent, online) {
                    (true, false) => {
                        format!("{ip} に起動パケットを送りました。30 秒後に再スキャンします。")
                    }
                    (true, true) => format!("{ip} に起動パケットを送りました。"),
                    (false, _) => format!(
                        "{ip} に起動パケットを送れませんでした（MAC アドレスが不明か、ネットワークに接続していません）。"
                    ),
                };
                handle.update(move |ui, _| ui.devices.message = Some(message));
                if sent && !online {
                    let me = me.clone();
                    thread::spawn(move || {
                        thread::sleep(Duration::from_secs(30));
                        let _ = me.send(DeviceJob::Scan);
                    });
                }
            }
        }
    }
}
