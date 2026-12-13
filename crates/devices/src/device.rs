//! The remembered LAN device and what can be inferred from it (`LANDevice` in `DeviceScanner.swift`).

use crate::inspect::DeviceInspection;
use crate::mac::{self, MacSource};
use crate::probe::UpnpInfo;
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

/// One device on the LAN, remembered across scans (keyed by IPv4 address).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct LanDevice {
    pub ip: String,
    pub mac: Option<String>,
    /// How the MAC was learned.
    pub mac_source: Option<MacSource>,
    /// Manufacturer from the OUI registry, or "プライベートアドレス（ランダム）" for randomized MACs.
    pub vendor: Option<String>,
    /// IPv6 addresses seen for the device (from Bonjour).
    #[serde(default)]
    pub ipv6: Vec<String>,
    pub host_name: Option<String>,
    pub bonjour_name: Option<String>,
    pub model: Option<String>,
    /// Bonjour service types ("_airplay._tcp"…), sorted.
    #[serde(default)]
    pub services: Vec<String>,
    /// Latest round-trip time in ms; `None` when offline or when the device ignores ping.
    pub rtt: Option<f64>,
    #[serde(default)]
    pub is_online: bool,
    #[serde(default)]
    pub is_gateway: bool,
    #[serde(default)]
    pub is_this_device: bool,
    /// Unix seconds.
    #[serde(deserialize_with = "net4nalyzer_common::store::de_time")]
    pub first_seen: f64,
    #[serde(deserialize_with = "net4nalyzer_common::store::de_time")]
    pub last_seen: f64,
    /// User-given name.
    pub nickname: Option<String>,
    /// Interface the device was seen on ("en0"…) and a readable label ("Wi-Fi (en1)").
    pub interface: Option<String>,
    pub network_label: Option<String>,
    // Results of active identification probes.
    pub mdns_name: Option<String>,
    pub netbios_name: Option<String>,
    pub upnp: Option<UpnpInfo>,
    #[serde(default)]
    pub open_ports: Vec<u16>,
    pub tls_name: Option<String>,
    pub http_title: Option<String>,
    /// TTL of the latest ping reply.
    pub ttl: Option<u8>,
    /// Marked by the user as their own / known device. Untrusted devices are flagged.
    #[serde(default)]
    pub trusted: bool,
    /// Result of the latest on-request inspection.
    pub inspection: Option<DeviceInspection>,
}

/// Device category, for the icon and the "kind" column.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum DeviceKind {
    Router,
    Mac,
    Desktop,
    Phone,
    Tablet,
    Tv,
    Speaker,
    Printer,
    Nas,
    HomeKit,
    Camera,
    Computer,
    Appliance,
    Unknown,
}

impl DeviceKind {
    /// Japanese label as the Swift app shows it.
    pub fn label(self) -> &'static str {
        match self {
            DeviceKind::Router => "ルーター",
            DeviceKind::Mac => "Mac",
            DeviceKind::Desktop => "デスクトップ",
            DeviceKind::Phone => "スマートフォン",
            DeviceKind::Tablet => "タブレット",
            DeviceKind::Tv => "テレビ / ストリーミング",
            DeviceKind::Speaker => "スピーカー / AirPlay",
            DeviceKind::Printer => "プリンター / スキャナー",
            DeviceKind::Nas => "ファイル共有 / NAS",
            DeviceKind::HomeKit => "スマートホーム",
            DeviceKind::Camera => "カメラ",
            DeviceKind::Computer => "コンピューター",
            DeviceKind::Appliance => "家電 / IoT 機器",
            DeviceKind::Unknown => "不明",
        }
    }

    /// The SF Symbol the Swift app used; map it to your own icon set.
    pub fn symbol(self) -> &'static str {
        match self {
            DeviceKind::Router => "wifi.router",
            DeviceKind::Mac => "laptopcomputer",
            DeviceKind::Desktop => "desktopcomputer",
            DeviceKind::Phone => "iphone",
            DeviceKind::Tablet => "ipad",
            DeviceKind::Tv => "appletv",
            DeviceKind::Speaker => "hifispeaker",
            DeviceKind::Printer => "printer",
            DeviceKind::Nas => "externaldrive.connected.to.line.below",
            DeviceKind::HomeKit => "homekit",
            DeviceKind::Camera => "web.camera",
            DeviceKind::Computer => "pc",
            DeviceKind::Appliance => "powerplug",
            DeviceKind::Unknown => "questionmark.square.dashed",
        }
    }
}

impl LanDevice {
    /// A device first seen at `now`, with nothing known yet.
    pub fn new(ip: &str, now: f64) -> LanDevice {
        LanDevice {
            ip: ip.to_owned(),
            mac: None,
            mac_source: None,
            vendor: None,
            ipv6: Vec::new(),
            host_name: None,
            bonjour_name: None,
            model: None,
            services: Vec::new(),
            rtt: None,
            is_online: false,
            is_gateway: false,
            is_this_device: false,
            first_seen: now,
            last_seen: now,
            nickname: None,
            interface: None,
            network_label: None,
            mdns_name: None,
            netbios_name: None,
            upnp: None,
            open_ports: Vec::new(),
            tls_name: None,
            http_title: None,
            ttl: None,
            trusted: false,
            inspection: None,
        }
    }

    /// Trusted by the user, or this Mac itself.
    pub fn is_trusted(&self) -> bool {
        self.trusted || self.is_this_device
    }

    /// The name to show: user-given name, then what the device announces, then a guess.
    pub fn display_name(&self) -> String {
        self.nickname
            .clone()
            .or_else(|| self.bonjour_name.clone())
            .or_else(|| self.upnp.as_ref().and_then(UpnpInfo::display_name))
            .or_else(|| self.netbios_name.clone())
            .or_else(|| self.mdns_name.clone())
            .or_else(|| self.host_name.clone())
            .or_else(|| self.inferred_name())
            .unwrap_or_else(|| {
                if self.is_gateway {
                    "ルーター".to_owned()
                } else if self.is_this_device {
                    "この Mac".to_owned()
                } else {
                    self.vendor
                        .clone()
                        .unwrap_or_else(|| "不明なデバイス".to_owned())
                }
            })
    }

    fn has_port(&self, port: u16) -> bool {
        self.open_ports.contains(&port)
    }

    /// A product guess from probe results, used when the device gives no name of its own.
    pub fn inferred_name(&self) -> Option<String> {
        if self
            .tls_name
            .as_ref()
            .is_some_and(|t| t.to_uppercase().contains("TPRI"))
        {
            return Some("TP-Link スマートデバイス (Tapo/Kasa)".to_owned());
        }
        if self.has_port(62078) {
            return Some("iPhone / iPad".to_owned());
        }
        if self.has_port(8009) || self.has_port(8008) {
            return Some("Chromecast / Google TV".to_owned());
        }
        if self.has_port(9100) || self.has_port(631) {
            return Some("プリンター".to_owned());
        }
        if self.has_port(3389) {
            return Some("Windows PC".to_owned());
        }
        if self.has_port(554) {
            return Some("ネットワークカメラ / レコーダー".to_owned());
        }
        if let Some(t) = &self.http_title {
            return Some(t.clone());
        }
        self.tls_name
            .clone()
            .filter(|t| !t.is_empty() && *t != self.ip)
    }

    /// Operating system family guessed from the ping reply's TTL (on a LAN it arrives undecremented).
    pub fn os_hint(&self) -> Option<&'static str> {
        Some(match self.ttl? {
            0..=64 => "macOS / iOS / Android / Linux 系",
            65..=128 => "Windows 系",
            _ => "組み込み機器（家電・ネットワーク機器など）",
        })
    }

    /// Evidence shown in the detail pane, so a guess can be judged.
    pub fn clues(&self) -> Vec<String> {
        let mut c = Vec::new();
        if let Some(m) = &self.mac {
            c.push(format!(
                "MAC: {m}（{} より · {}）",
                self.mac_source.unwrap_or(MacSource::Arp).label(),
                mac::kind_label(m)
            ));
        }
        if let Some(n) = &self.bonjour_name {
            c.push(format!("Bonjour 名: {n}"));
        }
        if let Some(n) = &self.mdns_name {
            c.push(format!("mDNS 名: {n}"));
        }
        if let Some(n) = &self.netbios_name {
            c.push(format!("NetBIOS 名: {n}"));
        }
        if let Some(h) = &self.host_name {
            c.push(format!("DNS 逆引き: {h}"));
        }
        if let Some(u) = &self.upnp {
            let parts: Vec<&str> = [
                &u.friendly_name,
                &u.manufacturer,
                &u.model_name,
                &u.model_number,
            ]
            .into_iter()
            .filter_map(|o| o.as_deref())
            .collect();
            c.push(format!("UPnP: {}", parts.join(" / ")));
        }
        if let Some(t) = &self.tls_name {
            c.push(format!("TLS 証明書: {t}"));
        }
        if let Some(t) = &self.http_title {
            c.push(format!("Web ページ: {t}"));
        }
        if !self.open_ports.is_empty() {
            c.push(format!(
                "開いているポート: {}",
                self.open_ports
                    .iter()
                    .map(u16::to_string)
                    .collect::<Vec<_>>()
                    .join(", ")
            ));
        }
        if let (Some(ttl), Some(os)) = (self.ttl, self.os_hint()) {
            c.push(format!("TTL {ttl} → {os}"));
        }
        c
    }

    /// Sort key: the address as a number.
    pub fn ip_sort_key(&self) -> u32 {
        self.ip
            .parse::<std::net::Ipv4Addr>()
            .map(u32::from)
            .unwrap_or(0)
    }

    /// Device category from the model, Bonjour services and probe evidence.
    pub fn kind(&self) -> DeviceKind {
        if self.is_gateway {
            return DeviceKind::Router;
        }
        let m = self.model.clone().unwrap_or_default().to_lowercase();
        let s: BTreeSet<&str> = self.services.iter().map(String::as_str).collect();
        let has = |t: &str| s.contains(t);
        if self.is_this_device
            || m.starts_with("macbook")
            || m.starts_with("mac1")
            || (m.starts_with("mac") && m.contains(','))
        {
            return DeviceKind::Mac;
        }
        if ["imac", "macmini", "macpro", "macstudio"]
            .iter()
            .any(|p| m.starts_with(p))
        {
            return DeviceKind::Desktop;
        }
        if m.starts_with("iphone") {
            return DeviceKind::Phone;
        }
        if m.starts_with("ipad") {
            return DeviceKind::Tablet;
        }
        if m.starts_with("appletv") || has("_googlecast._tcp") || has("_amzn-wplay._tcp") {
            return DeviceKind::Tv;
        }
        if m.starts_with("audioaccessory") || has("_sonos._tcp") || has("_spotify-connect._tcp") {
            return DeviceKind::Speaker;
        }
        if [
            "_ipp._tcp",
            "_ipps._tcp",
            "_printer._tcp",
            "_pdl-datastream._tcp",
            "_uscan._tcp",
            "_scanner._tcp",
        ]
        .iter()
        .any(|t| has(t))
        {
            return DeviceKind::Printer;
        }
        if has("_smb._tcp") || has("_afpovertcp._tcp") || has("_nfs._tcp") {
            return DeviceKind::Nas;
        }
        if has("_hap._tcp") || has("_homekit._tcp") || has("_matter._tcp") {
            return DeviceKind::HomeKit;
        }
        if has("_airplay._tcp") || has("_raop._tcp") {
            return DeviceKind::Speaker;
        }
        if has("_companion-link._tcp") {
            return DeviceKind::Phone;
        }
        if has("_ssh._tcp") || has("_rfb._tcp") || has("_workstation._tcp") {
            return DeviceKind::Computer;
        }
        // Active probe evidence.
        let device_type = self
            .upnp
            .as_ref()
            .and_then(|u| u.device_type.as_deref())
            .unwrap_or("");
        if self.has_port(62078) {
            return DeviceKind::Phone;
        }
        if self.has_port(8008) || self.has_port(8009) || device_type.contains("MediaRenderer") {
            return DeviceKind::Tv;
        }
        if self.has_port(9100) || self.has_port(631) || device_type.contains("Printer") {
            return DeviceKind::Printer;
        }
        if self.has_port(554) {
            return DeviceKind::Camera;
        }
        if device_type.contains("MediaServer") {
            return DeviceKind::Nas;
        }
        if self
            .tls_name
            .as_ref()
            .is_some_and(|t| t.to_uppercase().contains("TPRI"))
            || self.has_port(1883)
        {
            return DeviceKind::HomeKit;
        }
        if self.has_port(3389) || self.has_port(445) || self.netbios_name.is_some() {
            return DeviceKind::Computer;
        }
        if self.ttl.is_some_and(|t| t > 128) {
            return DeviceKind::Appliance;
        }
        DeviceKind::Unknown
    }

    /// Shorthand for `kind().label()`.
    pub fn kind_label(&self) -> &'static str {
        self.kind().label()
    }
}

/// Readable name of a Bonjour service type ("_airplay._tcp" → "AirPlay"); the type itself if unknown.
pub fn service_label(service_type: &str) -> String {
    match service_type {
        "_airplay._tcp" => "AirPlay",
        "_raop._tcp" => "AirPlay オーディオ",
        "_companion-link._tcp" => "Apple 連携",
        "_device-info._tcp" => "デバイス情報",
        "_googlecast._tcp" => "Chromecast",
        "_amzn-wplay._tcp" => "Fire TV",
        "_spotify-connect._tcp" => "Spotify Connect",
        "_sonos._tcp" => "Sonos",
        "_ipp._tcp" => "印刷 (IPP)",
        "_ipps._tcp" => "印刷 (IPPS)",
        "_printer._tcp" => "印刷 (LPD)",
        "_pdl-datastream._tcp" => "印刷 (RAW)",
        "_uscan._tcp" | "_scanner._tcp" => "スキャナー",
        "_smb._tcp" => "ファイル共有 (SMB)",
        "_afpovertcp._tcp" => "ファイル共有 (AFP)",
        "_nfs._tcp" => "NFS",
        "_ssh._tcp" => "SSH",
        "_sftp-ssh._tcp" => "SFTP",
        "_rfb._tcp" => "画面共有",
        "_hap._tcp" | "_homekit._tcp" => "HomeKit",
        "_matter._tcp" => "Matter",
        "_http._tcp" => "Web",
        "_workstation._tcp" => "ワークステーション",
        "_nvstream._tcp" => "GameStream",
        other => other,
    }
    .to_owned()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dev() -> LanDevice {
        LanDevice::new("192.0.2.20", 1000.0)
    }

    #[test]
    fn names_fall_back_in_order() {
        let mut d = dev();
        assert_eq!(d.display_name(), "不明なデバイス");
        d.vendor = Some("Example".into());
        assert_eq!(d.display_name(), "Example");
        d.is_this_device = true;
        d.vendor = None;
        assert_eq!(d.display_name(), "この Mac");
        d.is_gateway = true;
        assert_eq!(d.display_name(), "ルーター");
        d.http_title = Some("Admin".into());
        assert_eq!(d.display_name(), "Admin");
        d.host_name = Some("host".into());
        assert_eq!(d.display_name(), "host");
        d.netbios_name = Some("NB".into());
        assert_eq!(d.display_name(), "NB");
        d.bonjour_name = Some("Bonjour".into());
        assert_eq!(d.display_name(), "Bonjour");
        d.nickname = Some("Mine".into());
        assert_eq!(d.display_name(), "Mine");
    }

    #[test]
    fn infers_names_and_kinds_from_ports() {
        let mut d = dev();
        d.open_ports = vec![62078];
        assert_eq!(d.inferred_name().as_deref(), Some("iPhone / iPad"));
        assert_eq!(d.kind(), DeviceKind::Phone);
        d.open_ports = vec![9100, 80];
        assert_eq!(d.kind(), DeviceKind::Printer);
        assert_eq!(d.inferred_name().as_deref(), Some("プリンター"));
        d.open_ports = vec![554];
        assert_eq!(d.kind(), DeviceKind::Camera);
        d.open_ports = vec![];
        d.tls_name = Some("TPRI-DEVICE".into());
        assert_eq!(d.kind(), DeviceKind::HomeKit);
        assert_eq!(
            d.inferred_name().as_deref(),
            Some("TP-Link スマートデバイス (Tapo/Kasa)")
        );
    }

    #[test]
    fn infers_kinds_from_models_and_services() {
        let mut d = dev();
        d.model = Some("MacBookPro18,2".into());
        assert_eq!(d.kind(), DeviceKind::Mac);
        d.model = Some("Mac14,2".into());
        assert_eq!(d.kind(), DeviceKind::Mac);
        d.model = Some("iMac21,1".into());
        assert_eq!(d.kind(), DeviceKind::Desktop);
        d.model = Some("AppleTV11,1".into());
        assert_eq!(d.kind(), DeviceKind::Tv);
        d.model = None;
        d.services = vec!["_ipp._tcp".into(), "_smb._tcp".into()];
        assert_eq!(d.kind(), DeviceKind::Printer);
        d.services = vec!["_smb._tcp".into()];
        assert_eq!(d.kind(), DeviceKind::Nas);
        d.services = vec!["_raop._tcp".into()];
        assert_eq!(d.kind(), DeviceKind::Speaker);
        d.services = vec![];
        d.ttl = Some(255);
        assert_eq!(d.kind(), DeviceKind::Appliance);
        d.is_gateway = true;
        assert_eq!(d.kind(), DeviceKind::Router);
    }

    #[test]
    fn guesses_os_from_ttl() {
        let mut d = dev();
        assert_eq!(d.os_hint(), None);
        d.ttl = Some(64);
        assert_eq!(d.os_hint(), Some("macOS / iOS / Android / Linux 系"));
        d.ttl = Some(128);
        assert_eq!(d.os_hint(), Some("Windows 系"));
        d.ttl = Some(255);
        assert!(d.os_hint().unwrap().starts_with("組み込み"));
    }

    #[test]
    fn clues_list_the_evidence() {
        let mut d = dev();
        d.mac = Some("02:00:5e:00:53:01".into());
        d.mac_source = Some(MacSource::Netbios);
        d.netbios_name = Some("OFFICE-PC".into());
        d.open_ports = vec![22, 445];
        d.ttl = Some(128);
        let c = d.clues();
        assert_eq!(
            c[0],
            "MAC: 02:00:5e:00:53:01（NetBIOS より · ランダム（プライベートアドレス））"
        );
        assert!(c.contains(&"NetBIOS 名: OFFICE-PC".to_owned()));
        assert!(c.contains(&"開いているポート: 22, 445".to_owned()));
        assert_eq!(c.last().unwrap(), "TTL 128 → Windows 系");
    }

    #[test]
    fn trust_and_sorting() {
        let mut d = dev();
        assert!(!d.is_trusted());
        d.is_this_device = true;
        assert!(d.is_trusted());
        let mut a = LanDevice::new("192.0.2.9", 0.0);
        let b = LanDevice::new("192.0.2.100", 0.0);
        assert!(a.ip_sort_key() < b.ip_sort_key());
        a.trusted = true;
        assert!(a.is_trusted());
        assert_eq!(service_label("_airplay._tcp"), "AirPlay");
        assert_eq!(service_label("_custom._tcp"), "_custom._tcp");
    }
}
