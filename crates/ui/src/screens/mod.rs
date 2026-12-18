//! One module per sidebar section.

mod call;
mod connections;
mod dashboard;
mod devices;
mod dns;
mod events;
mod inbound_map;
mod info;
mod monitors;
mod portmap;
mod routes;
mod security;
mod trace;
mod traffic;
mod uptime;
mod usage;
mod wifi_scan;

use net4nalyzer_traffic::info::{ConnectionType, NetworkInfo};
use rune::El;

use crate::theme::Palette;
use crate::{Section, Ui};

pub fn view(s: &Ui, p: &Palette) -> El {
    match s.section {
        Section::Dashboard => dashboard::view(s, p),
        Section::Bandwidth => traffic::bandwidth(s, p),
        Section::Usage => usage::view(s, p),
        Section::SpeedTest => traffic::speed_test(s, p),
        Section::Latency => traffic::latency(s, p),
        Section::Call => call::view(s, p),
        Section::Uptime => uptime::view(s, p),
        Section::Trace => trace::view(s, p),
        Section::Dns => dns::view(s, p),
        Section::WiFi => rune::col()
            .w_full()
            .gap(16.0)
            .child(traffic::wifi(s, p))
            .child(wifi_scan::view(s, p)),
        Section::Apps => traffic::apps(s, p),
        Section::Devices => devices::view(s, p),
        Section::Security => security::view(s, p),
        Section::Connections => connections::view(s, p),
        Section::InboundMap => inbound_map::view(s, p),
        Section::PortMap => portmap::view(s, p),
        Section::Routes => routes::view(s, p),
        Section::Monitors => monitors::view(s, p),
        Section::Events => events::view(s, p),
        Section::Info => info::view(s, p),
    }
}

pub fn connection_type(i: &NetworkInfo) -> &'static str {
    match i.connection_type {
        ConnectionType::Wired => "有線 LAN",
        ConnectionType::WiFi => "Wi-Fi",
        ConnectionType::Other => "その他",
        ConnectionType::Disconnected => "未接続",
    }
}

/// The router's display name: the latency crate labels it "Router".
pub fn target_label(label: &str) -> String {
    if label == net4nalyzer_traffic::latency::ROUTER_LABEL {
        "ルーター".to_owned()
    } else {
        label.to_owned()
    }
}
