//! The state for headless renders (`--snap`, `--tree`): one synchronous round of real
//! measurements, with no background workers, so every screen has something to draw.

use std::sync::{Arc, Mutex};
use std::time::Duration;

use net4nalyzer_devices::DeviceBook;
use net4nalyzer_security::audit::Auditor;
use net4nalyzer_security::connections::ConnectionWatcher;
use net4nalyzer_security::events::EventLog;
use net4nalyzer_traffic::{
    apps, bandwidth::BandwidthSampler, dns, info, latency::LatencyMonitor, speedtest,
    traceroute::Tracer, wifi::WiFiMonitor,
};
use net4nalyzer_ui::Ui;

pub fn state() -> Ui {
    let mut ui = Ui::new(EventLog::load(), Arc::new(Mutex::new(DeviceBook::load())));
    ui.usage = Arc::new(Mutex::new(net4nalyzer_traffic::usage::UsageLog::load()));
    ui.monitors = Arc::new(Mutex::new(net4nalyzer_devices::monitor::MonitorBook::load()));
    ui.load_plan_fields();
    ui.connectivity = Arc::new(Mutex::new(
        net4nalyzer_traffic::connectivity::ConnectivityLog::load(),
    ));
    ui.version = env!("CARGO_PKG_VERSION").to_owned();
    ui.speed.history = speedtest::SpeedTestHistory::load().results().to_vec();

    let net = info::read();
    let mut latency = LatencyMonitor::new();
    latency.set_gateway(net.gateway.as_deref());
    let mut sampler = BandwidthSampler::new();
    let mut wifi = WiFiMonitor::new();
    let apps = std::thread::spawn(apps::sample);
    let scan = std::thread::spawn(net4nalyzer_traffic::wifi_scan::scan);
    let stun = std::thread::spawn(net4nalyzer_traffic::nat::stun_test);
    let rogue = std::thread::spawn(|| {
        net4nalyzer_traffic::rogue::check(&mut net4nalyzer_traffic::rogue::RouterMemory::in_memory())
    });
    let v6 = std::thread::spawn(|| {
        let i = net4nalyzer_traffic::info::read();
        net4nalyzer_traffic::nat::ipv6_test(i.local_ipv6.as_deref())
    });
    let portmaps = std::thread::spawn(|| {
        let gw = net4nalyzer_traffic::info::read().gateway;
        net4nalyzer_devices::portmap::read(gw.as_deref())
    });
    let trace = std::thread::spawn(|| {
        let mut t = Tracer::new("1.1.1.1").ok()?;
        for _ in 0..3 {
            t.round().ok()?;
        }
        let names = net4nalyzer_security::connections::reverse_lookup(&t.trace().unnamed());
        t.trace_mut().set_names(&names);
        Some(t.trace().clone())
    });
    let dns_state = std::thread::spawn(|| {
        let resolvers = dns::resolvers(&info::dns_servers());
        let lookups: Vec<dns::Lookup> = resolvers
            .iter()
            .map(|r| {
                let mut l = dns::query(&r.address, "www.apple.com", 1, Duration::from_secs(2));
                l.server = format!("{} ({})", r.address, r.name);
                l
            })
            .collect();
        let scores = dns::compare(&resolvers, &dns::BENCH_NAMES[..4], 1);
        let findings = dns::check_integrity(&resolvers);
        (lookups, scores, findings, dns::encrypted_dns())
    });
    for _ in 0..4 {
        sampler.sample();
        ui.wifi = wifi.poll();
        latency.tick();
        std::thread::sleep(Duration::from_millis(250));
    }
    ui.bandwidth = Some(sampler.sample());
    ui.wifi_history = wifi.history().to_vec();
    ui.latency.targets = latency.targets().to_vec();
    ui.latency.points = latency.points().to_vec();
    ui.latency.stats = latency.stats();
    ui.apps = apps.join().ok().flatten();
    ui.info = Some(net);
    ui.routes.snapshot = Some(net4nalyzer_traffic::routes::read());
    if let Some(snap) = &ui.routes.snapshot
        && let Some(d) = snap.default_route(false)
    {
        // What a switch from Wi-Fi to this network looks like in the history.
        ui.routes
            .changes
            .push(net4nalyzer_traffic::routes::RouteChange {
                at: snap.at - 3600.0,
                v6: false,
                from: Some(net4nalyzer_traffic::routes::DefaultRoute {
                    gateway: "192.168.0.1".into(),
                    interface: "en1".into(),
                }),
                to: Some(d),
                suspicious: false,
            });
    }
    ui.nat.nat = stun.join().ok();
    ui.nat.ipv6 = v6.join().ok();
    ui.rogue.report = rogue.join().ok();
    if let Ok(mut r) = portmaps.join() {
        // A sample of what a console's mapping looks like, next to the real ones.
        if r.upnp.is_some() {
            let sample = net4nalyzer_devices::portmap::PortMapping {
                remote_host: String::new(),
                external_port: 3389,
                protocol: "TCP".into(),
                internal_client: "192.168.1.40".into(),
                internal_port: 3389,
                enabled: true,
                description: "Remote Desktop".into(),
                lease_secs: 0,
            };
            ui.portmap.new_keys.insert(sample.key());
            r.mappings.insert(0, sample);
        }
        ui.portmap.report = Some(r);
    }
    if let Ok(Ok(list)) = scan.join() {
        ui.wifi_scan.networks = Some(list);
        ui.wifi_scan.at = Some(net4nalyzer_common::store::now());
    }
    ui.trace.trace = trace.join().ok().flatten();
    if let Ok((lookups, scores, findings, encrypted)) = dns_state.join() {
        ui.dns.lookups = lookups;
        ui.dns.scores = scores;
        ui.dns.findings = findings;
        ui.dns.checked_at = Some(net4nalyzer_common::store::now());
        ui.dns.encrypted = Some(encrypted);
    }

    ui.geo_ready = net4nalyzer_security::geoip::prepare();
    ui.geo_updated = Some(net4nalyzer_common::store::now());
    ui.geo_watch = net4nalyzer_security::geoip::GeoWatch::parse("RU, AS4134");
    ui.view.geo_watch = rune::TextEdit::new(ui.geo_watch.text());
    ui.view.connection_filter = 2;
    // What inbound connections from the internet look like on the map: logged ones over the
    // last days, and one open now.
    let now = net4nalyzer_common::store::now();
    for (i, (ip, port)) in [
        ("168.126.63.1", 22),
        ("168.126.63.2", 22),
        ("200.221.11.100", 3389),
        ("80.80.80.80", 5900),
        ("41.0.0.1", 22),
        ("196.200.160.1", 445),
        ("45.33.32.156", 22),
        ("1.0.0.1", 8080),
        ("9.9.9.9", 22),
        ("8.8.8.8", 22),
    ]
    .into_iter()
    .enumerate()
    {
        let mut e = net4nalyzer_security::events::SecurityEvent::new(
            net4nalyzer_security::events::EventKind::Connection,
            net4nalyzer_security::events::Severity::Critical,
            "インターネット から着信",
            format!("{ip}:50000 → sshd の {port} 番ポート"),
        )
        .with_key(format!("in|{ip}|{port}"), 0.0);
        e.date = now - 3600.0 * (2 + i * 5) as f64;
        ui.log.push_unsaved(e);
    }
    ui.public_ip = Some(net4nalyzer_traffic::info::fetch_public_ip());
    let mut watcher = ConnectionWatcher::new();
    if let Some(mut snap) = watcher.poll() {
        snap.new_events.clear();
        snap.connections.insert(
            0,
            net4nalyzer_security::connections::NetConnection {
                proto: "tcp4".into(),
                local_address: "192.168.1.10".into(),
                local_port: 22,
                remote_address: "77.88.8.8".into(),
                remote_port: 51234,
                state: "Established".into(),
                process: "sshd".into(),
                pid: 1,
                bytes_in: 4200.0,
                bytes_out: 9100.0,
                inbound: true,
                signing: net4nalyzer_security::signing::SigningStatus::Apple,
                path: None,
            },
        );
        let mut report = Auditor::new().run(&snap.listeners);
        report.new_events.clear();
        ui.audit = Some(report);
        ui.connections = Some(snap);
    }
    ui
}
