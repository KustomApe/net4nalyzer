//! Security signals the scanner detects, returned as data for the security log.

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum AlertSeverity {
    Warning,
    Critical,
}

/// Which security-log category the Swift app filed the event under.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum AlertCategory {
    /// `.arp`: gateway impersonation and ARP spoofing.
    Arp,
    /// `.device`: a new device joined.
    Device,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum AlertKind {
    /// A device never seen before (neither its IP nor its MAC) joined, after the first scan ever.
    NewDevice,
    /// The router's MAC address changed (classic man-in-the-middle sign).
    GatewayMacChanged,
    /// One MAC answers for several IPs, one of them the router.
    DuplicateMacOnGateway,
}

/// One finding; maps one-to-one onto `SecurityEventLog.record(severity, category, title, detail, key:, quiet:)`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DeviceAlert {
    pub severity: AlertSeverity,
    pub category: AlertCategory,
    pub kind: AlertKind,
    pub title: String,
    pub detail: String,
    /// De-duplication key: the log should ignore the same key again within `quiet_secs`.
    pub key: String,
    pub quiet_secs: f64,
    /// The device the alert is about.
    pub ip: String,
    pub mac: Option<String>,
}

pub(crate) const QUIET_SECS: f64 = 86_400.0;

pub(crate) fn gateway_mac_changed(ip: &str, old: &str, new: &str) -> (String, DeviceAlert) {
    let msg = format!("ルーター {ip} の MAC アドレスが {old} から {new} に変わりました");
    let alert = DeviceAlert {
        severity: AlertSeverity::Critical,
        category: AlertCategory::Arp,
        kind: AlertKind::GatewayMacChanged,
        title: "ルーターのなりすましの疑い".into(),
        detail: format!(
            "{msg}。ルーターを交換していなければ、LAN 内の機器が通信を横取りしている可能性があります。"
        ),
        key: format!("gwmac|{ip}|{new}"),
        quiet_secs: QUIET_SECS,
        ip: ip.to_owned(),
        mac: Some(new.to_owned()),
    };
    (msg, alert)
}

pub(crate) fn duplicate_gateway_mac(mac: &str, ips: &[String]) -> (String, DeviceAlert) {
    let ips_text = ips.join(", ");
    let msg = format!("MAC アドレス {mac} がルーターを含む複数の IP ({ips_text}) で応答しています");
    let alert = DeviceAlert {
        severity: AlertSeverity::Critical,
        category: AlertCategory::Arp,
        kind: AlertKind::DuplicateMacOnGateway,
        title: "ARP スプーフィングの疑い".into(),
        detail: format!("{msg}。通信が盗聴・改ざんされている可能性があります。"),
        key: format!("dupmac|{mac}|{ips_text}"),
        quiet_secs: QUIET_SECS,
        ip: ips.first().cloned().unwrap_or_default(),
        mac: Some(mac.to_owned()),
    };
    (msg, alert)
}

pub(crate) fn new_device(d: &crate::LanDevice) -> DeviceAlert {
    let facts: Vec<&str> = [
        d.vendor.as_deref(),
        d.host_name.as_deref().or(d.bonjour_name.as_deref()),
        d.network_label.as_deref(),
    ]
    .into_iter()
    .flatten()
    .collect();
    DeviceAlert {
        severity: AlertSeverity::Warning,
        category: AlertCategory::Device,
        kind: AlertKind::NewDevice,
        title: format!("新しい機器が LAN に接続しました: {}", d.ip),
        detail: format!(
            "{}\n心当たりがなければ Wi-Fi のパスワードを変更してください。",
            facts.join(" · ")
        ),
        key: format!("newdev|{}|{}", d.ip, d.mac.as_deref().unwrap_or("")),
        quiet_secs: QUIET_SECS,
        ip: d.ip.clone(),
        mac: d.mac.clone(),
    }
}
