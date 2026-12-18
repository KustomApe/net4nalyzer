//! Net4nalyzer: the window, the menu bar item and the background measurements, or a CLI command.

mod cli;
mod export;
mod notify;
mod preview;
mod workers;

use std::sync::{Arc, Mutex};

use net4nalyzer_devices::DeviceBook;
use net4nalyzer_security::events::EventLog;
use net4nalyzer_traffic::connectivity::ConnectivityLog;
use net4nalyzer_traffic::usage::UsageLog;
use net4nalyzer_ui::{Command, Section, Ui, view};
use rune::{App, AppSpec, RunOptions, Tray, TrayEvent, TrayItem, TraySpec, WindowSpec};

const TITLE: &str = "Net4nalyzer";

fn main() {
    let mut args: Vec<String> = std::env::args().skip(1).collect();
    if args.first().is_some_and(|a| a.starts_with("-psn_")) {
        args.remove(0);
    }
    if args.first().is_some_and(|a| cli::is_command(a)) {
        std::process::exit(cli::run(&args));
    }

    let spec = AppSpec {
        scenes: &[
            ("dashboard", |s: &mut Ui| s.section = Section::Dashboard),
            ("bandwidth", |s: &mut Ui| s.section = Section::Bandwidth),
            ("usage", |s: &mut Ui| s.section = Section::Usage),
            ("speed", |s: &mut Ui| s.section = Section::SpeedTest),
            ("latency", |s: &mut Ui| s.section = Section::Latency),
            ("call", |s: &mut Ui| s.section = Section::Call),
            ("call-idle", |s: &mut Ui| {
                s.section = Section::Call;
                s.call.session = None;
            }),
            ("uptime", |s: &mut Ui| s.section = Section::Uptime),
            ("trace", |s: &mut Ui| s.section = Section::Trace),
            ("dns", |s: &mut Ui| s.section = Section::Dns),
            ("wifi", |s: &mut Ui| s.section = Section::WiFi),
            ("apps", |s: &mut Ui| s.section = Section::Apps),
            ("devices", |s: &mut Ui| s.section = Section::Devices),
            ("security", |s: &mut Ui| s.section = Section::Security),
            ("connections", |s: &mut Ui| s.section = Section::Connections),
            ("map", |s: &mut Ui| s.section = Section::InboundMap),
            ("portmap", |s: &mut Ui| s.section = Section::PortMap),
            ("routes", |s: &mut Ui| s.section = Section::Routes),
            ("monitors", |s: &mut Ui| s.section = Section::Monitors),
            ("events", |s: &mut Ui| s.section = Section::Events),
            ("info", |s: &mut Ui| s.section = Section::Info),
        ],
        ..AppSpec::new(TITLE, (1180.0, 800.0), preview::state, view)
    };

    if rune::is_headless() {
        // `--snap`, `--tree`, …: one round of real measurements, no workers or menu bar item.
        rune::run(spec);
        return;
    }

    let app = App::new(spec).keep_running();
    let handle = app.handle();
    let book = Arc::new(Mutex::new(DeviceBook::load()));
    let connectivity = Arc::new(Mutex::new(ConnectivityLog::load()));
    let usage = Arc::new(Mutex::new(UsageLog::load()));
    let monitors = Arc::new(Mutex::new(net4nalyzer_devices::monitor::MonitorBook::load()));
    let app = app.init({
        let handle = handle.clone();
        let book = book.clone();
        move || {
            let mut ui = Ui::new(EventLog::load(), book.clone());
            ui.connectivity = connectivity.clone();
            ui.usage = usage.clone();
            ui.monitors = monitors.clone();
            ui.load_plan_fields();
            ui.version = env!("CARGO_PKG_VERSION").to_owned();
            ui.call.history = net4nalyzer_traffic::call_history::CallHistory::load();
            ui.speed.history = net4nalyzer_traffic::speedtest::SpeedTestHistory::load()
                .results()
                .to_vec();
            let workers = workers::Workers::start(
                handle,
                book,
                connectivity.clone(),
                usage.clone(),
                monitors.clone(),
            );
            workers.dispatch(Command::TestNat);
            ui.set_sink(move |c: Command| workers.dispatch(c));
            ui
        }
    });

    rune::run_windows_with(RunOptions::default(), move |_| {
        match install_tray(handle.clone()) {
            Ok(tray) => {
                let _ = workers::TRAY.set(tray);
            }
            Err(e) => eprintln!("Menu bar item unavailable: {e}"),
        }
        [WindowSpec::from_app("main", app)]
    });
}

fn install_tray(handle: rune::AppHandle<Ui>) -> Result<Tray, rune::TrayError> {
    let spec = TraySpec::new("net4nalyzer", TITLE, net4nalyzer_ui::tray_icon())
        .tooltip(TITLE)
        .menu(vec![
            TrayItem::action("open", "Net4nalyzer を開く"),
            TrayItem::action("speed", "速度テストを実行"),
            TrayItem::action("scan", "LAN をスキャン"),
            TrayItem::Separator,
            TrayItem::action("quit", "Net4nalyzer を終了"),
        ]);
    Tray::new(spec, move |event| match event {
        TrayEvent::Activate { .. } => handle.open(),
        TrayEvent::Menu(id) => match id.as_str() {
            "open" => handle.open(),
            "speed" => {
                handle.update(|s, _| {
                    s.section = Section::SpeedTest;
                    s.send(Command::RunSpeedTest);
                });
                handle.open();
            }
            "scan" => {
                handle.update(|s, _| {
                    s.section = Section::Devices;
                    s.devices.scanning = true;
                    s.send(Command::ScanDevices);
                });
                handle.open();
            }
            "quit" => handle.quit(),
            _ => {}
        },
        _ => {}
    })
}
