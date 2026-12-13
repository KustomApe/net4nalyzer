//! The state for headless renders (`--snap`, `--tree`): one synchronous round of real
//! measurements, with no background workers, so every screen has something to draw.

use std::sync::{Arc, Mutex};
use std::time::Duration;

use net4nalyzer_devices::DeviceBook;
use net4nalyzer_security::audit::Auditor;
use net4nalyzer_security::connections::ConnectionWatcher;
use net4nalyzer_security::events::EventLog;
use net4nalyzer_traffic::{
    apps, bandwidth::BandwidthSampler, info, latency::LatencyMonitor, speedtest,
    traceroute::Tracer, wifi::WiFiMonitor,
};
use net4nalyzer_ui::Ui;

pub fn state() -> Ui {
    let mut ui = Ui::new(EventLog::load(), Arc::new(Mutex::new(DeviceBook::load())));
    ui.version = env!("CARGO_PKG_VERSION").to_owned();
    ui.speed.history = speedtest::SpeedTestHistory::load().results().to_vec();

    let net = info::read();
    let mut latency = LatencyMonitor::new();
    latency.set_gateway(net.gateway.as_deref());
    let mut sampler = BandwidthSampler::new();
    let mut wifi = WiFiMonitor::new();
    let apps = std::thread::spawn(apps::sample);
    let trace = std::thread::spawn(|| {
        let mut t = Tracer::new("1.1.1.1").ok()?;
        for _ in 0..3 {
            t.round().ok()?;
        }
        let names = net4nalyzer_security::connections::reverse_lookup(&t.trace().unnamed());
        t.trace_mut().set_names(&names);
        Some(t.trace().clone())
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
    ui.trace.trace = trace.join().ok().flatten();

    let mut watcher = ConnectionWatcher::new();
    if let Some(mut snap) = watcher.poll() {
        snap.new_events.clear();
        let mut report = Auditor::new().run(&snap.listeners);
        report.new_events.clear();
        ui.audit = Some(report);
        ui.connections = Some(snap);
    }
    ui
}
