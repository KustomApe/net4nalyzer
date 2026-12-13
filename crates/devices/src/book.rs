//! The remembered devices (`devices.json`) and merging a scan into them.

use crate::alert::{self, DeviceAlert};
use crate::device::LanDevice;
use crate::inspect::DeviceInspection;
use crate::mac::{self, MacSource};
use crate::net::LocalNetwork;
use crate::scan::{self, HostObservation, ScanError, ScanProgress, ScanReport};
use crate::{oui, probe};
use net4nalyzer_common::store;
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::sync::Mutex;

/// File in the data directory.
pub const FILE_NAME: &str = "devices.json";
/// A device first seen within this long before the last scan counts as "new".
pub const NEW_WINDOW_SECS: f64 = 120.0;

#[derive(Serialize, Deserialize, Default)]
struct Stored {
    #[serde(default)]
    auto_rescan: bool,
    #[serde(default)]
    devices: Vec<LanDevice>,
}

/// What merging a scan produced.
#[derive(Debug, Clone, PartialEq)]
pub struct ScanSummary {
    /// Security signals to record (new device, router MAC change, one MAC on several IPs).
    pub alerts: Vec<DeviceAlert>,
    /// Plain-text ARP spoofing findings of this scan, to show in red above the list.
    pub spoof_warnings: Vec<String>,
    /// IPs first seen in this scan.
    pub new_ips: Vec<String>,
    pub scanned_at: f64,
}

/// The device list the Devices screen shows, with persistence of names, trust and history.
#[derive(Debug, Clone, Default)]
pub struct DeviceBook {
    devices: Vec<LanDevice>,
    auto_rescan: bool,
    last_scan: Option<f64>,
    scanned_networks: Vec<LocalNetwork>,
    subnet_description: Option<String>,
    note: Option<String>,
    spoof_warnings: Vec<String>,
    persist: bool,
}

impl DeviceBook {
    /// Loads `devices.json` (everything starts offline). A missing or unreadable file gives an empty book.
    /// Changes are saved automatically.
    pub fn load() -> DeviceBook {
        let stored: Stored = store::load(FILE_NAME)
            .or_else(|| store::load::<serde_json::Value>(FILE_NAME).and_then(from_swift))
            .unwrap_or_default();
        let mut book = DeviceBook::from_devices(stored.devices);
        book.auto_rescan = stored.auto_rescan;
        book.persist = true;
        book
    }

    /// A book that never touches the disk (tests, fixtures).
    pub fn in_memory(devices: Vec<LanDevice>) -> DeviceBook {
        DeviceBook::from_devices(devices)
    }

    fn from_devices(mut devices: Vec<LanDevice>) -> DeviceBook {
        for d in &mut devices {
            d.is_online = false;
            d.rtt = None;
        }
        devices.sort_by_key(LanDevice::ip_sort_key);
        DeviceBook {
            devices,
            ..Default::default()
        }
    }

    fn save(&self) {
        if self.persist {
            let _ = store::save(
                FILE_NAME,
                &Stored {
                    auto_rescan: self.auto_rescan,
                    devices: self.devices.clone(),
                },
            );
        }
    }

    /// All remembered devices, sorted by IP.
    pub fn devices(&self) -> &[LanDevice] {
        &self.devices
    }

    pub fn device(&self, ip: &str) -> Option<&LanDevice> {
        self.devices.iter().find(|d| d.ip == ip)
    }

    pub fn online_count(&self) -> usize {
        self.devices.iter().filter(|d| d.is_online).count()
    }

    /// Online devices that are not trusted.
    pub fn untrusted_online(&self) -> Vec<&LanDevice> {
        self.devices
            .iter()
            .filter(|d| d.is_online && !d.is_trusted())
            .collect()
    }

    /// Unix seconds of the latest scan in this session; `None` before the first one (not persisted).
    pub fn last_scan(&self) -> Option<f64> {
        self.last_scan
    }

    /// Networks of the latest scan (for the network filter and Wake-on-LAN).
    pub fn scanned_networks(&self) -> &[LocalNetwork] {
        &self.scanned_networks
    }

    /// "有線 (en0) 192.0.2.0/24 · …" of the latest scan.
    pub fn subnet_description(&self) -> Option<&str> {
        self.subnet_description.as_deref()
    }

    /// A note from the latest scan (e.g. the subnet was clipped).
    pub fn note(&self) -> Option<&str> {
        self.note.as_deref()
    }

    /// ARP spoofing findings of the latest scan.
    pub fn spoof_warnings(&self) -> &[String] {
        &self.spoof_warnings
    }

    /// The "rescan every 2 minutes" preference (the app owns the timer).
    pub fn auto_rescan(&self) -> bool {
        self.auto_rescan
    }

    pub fn set_auto_rescan(&mut self, on: bool) {
        self.auto_rescan = on;
        self.save();
    }

    /// Devices first seen during the latest scan (only meaningful after the first scan ever).
    pub fn is_new(&self, d: &LanDevice) -> bool {
        let Some(last) = self.last_scan else {
            return false;
        };
        let cutoff = last - NEW_WINDOW_SECS;
        self.devices.iter().any(|x| x.first_seen < cutoff) && d.first_seen >= cutoff
    }

    pub fn set_trusted(&mut self, ip: &str, trusted: bool) {
        if let Some(d) = self.devices.iter_mut().find(|d| d.ip == ip) {
            d.trusted = trusted;
            self.save();
        }
    }

    /// Trusts every device currently online (for a first setup at home).
    pub fn trust_all_online(&mut self) {
        for d in self.devices.iter_mut().filter(|d| d.is_online) {
            d.trusted = true;
        }
        self.save();
    }

    /// Gives a device a name; an empty name removes it.
    pub fn rename(&mut self, ip: &str, name: &str) {
        if let Some(d) = self.devices.iter_mut().find(|d| d.ip == ip) {
            let name = name.trim();
            d.nickname = (!name.is_empty()).then(|| name.to_owned());
            self.save();
        }
    }

    pub fn forget(&mut self, ip: &str) {
        self.devices.retain(|d| d.ip != ip);
        self.save();
    }

    pub fn forget_offline(&mut self) {
        self.devices.retain(|d| d.is_online);
        self.save();
    }

    /// Stores an inspection result and folds what it learned into the identification clues.
    pub fn set_inspection(&mut self, ip: &str, inspection: DeviceInspection) {
        let Some(d) = self.devices.iter_mut().find(|d| d.ip == ip) else {
            return;
        };
        let mut ports: HashSet<u16> = d.open_ports.iter().copied().collect();
        ports.extend(
            inspection
                .ports
                .iter()
                .map(|p| p.port)
                .filter(|p| probe::PROBE_PORTS.contains(p)),
        );
        let mut ports: Vec<u16> = ports.into_iter().collect();
        ports.sort_unstable();
        d.open_ports = ports;
        if d.http_title.is_none() {
            d.http_title.clone_from(&inspection.web_title);
        }
        if d.tls_name.is_none() {
            d.tls_name.clone_from(&inspection.tls_name);
        }
        d.inspection = Some(inspection);
        self.save();
    }

    /// Merges a scan into the book, marks everything else offline, saves, and returns the alerts.
    pub fn apply(&mut self, report: &ScanReport) -> ScanSummary {
        let now = report.scanned_at;
        let had_history = !self.devices.is_empty();
        let known_macs: HashSet<String> =
            self.devices.iter().filter_map(|d| d.mac.clone()).collect();
        let previous = self.devices.clone();
        let mut by_ip: HashMap<String, LanDevice> =
            self.devices.drain(..).map(|d| (d.ip.clone(), d)).collect();
        for d in by_ip.values_mut() {
            d.is_online = false;
            d.rtt = None;
        }
        let mut alerts = Vec::new();
        let mut spoof = Vec::new();
        let mut new_ips = Vec::new();
        for obs in &report.hosts {
            let is_new = !by_ip.contains_key(&obs.ip);
            let d = by_ip
                .entry(obs.ip.clone())
                .or_insert_with(|| LanDevice::new(&obs.ip, now));
            if is_new {
                new_ips.push(obs.ip.clone());
            }
            merge_host(d, obs, report, now, &previous, &mut alerts, &mut spoof);
        }
        let mut devices: Vec<LanDevice> = by_ip.into_values().collect();
        devices.sort_by_key(LanDevice::ip_sort_key);

        // One MAC answering for several IPs, one of them the router, means someone claims to be the router.
        let online: Vec<&LanDevice> = devices
            .iter()
            .filter(|d| d.is_online && d.mac.is_some())
            .collect();
        let gateway_macs: HashSet<&str> = online
            .iter()
            .filter(|d| d.is_gateway)
            .filter_map(|d| d.mac.as_deref())
            .collect();
        let mut groups: Vec<(&str, Vec<String>)> = Vec::new();
        for d in &online {
            let mac = d.mac.as_deref().unwrap_or_default();
            match groups.iter_mut().find(|(m, _)| *m == mac) {
                Some((_, ips)) => ips.push(d.ip.clone()),
                None => groups.push((mac, vec![d.ip.clone()])),
            }
        }
        for (mac, mut ips) in groups {
            if ips.len() > 1 && gateway_macs.contains(mac) {
                ips.sort();
                let (msg, a) = alert::duplicate_gateway_mac(mac, &ips);
                spoof.push(msg);
                alerts.push(a);
            }
        }

        // Devices never seen before (after the very first scan).
        if had_history {
            for d in devices
                .iter()
                .filter(|d| d.is_online && new_ips.contains(&d.ip) && !d.is_this_device)
            {
                if !d.mac.as_ref().is_some_and(|m| known_macs.contains(m)) {
                    alerts.push(alert::new_device(d));
                }
            }
        }

        self.devices = devices;
        self.last_scan = Some(now);
        self.scanned_networks.clone_from(&report.networks);
        self.subnet_description = Some(report.subnet_description.clone());
        self.note.clone_from(&report.note);
        self.spoof_warnings.clone_from(&spoof);
        self.save();
        ScanSummary {
            alerts,
            spoof_warnings: spoof,
            new_ips,
            scanned_at: now,
        }
    }
}

fn merge_host(
    d: &mut LanDevice,
    obs: &HostObservation,
    report: &ScanReport,
    now: f64,
    previous: &[LanDevice],
    alerts: &mut Vec<DeviceAlert>,
    spoof: &mut Vec<String>,
) {
    d.is_online = true;
    d.last_seen = now;
    d.rtt = obs.rtt;
    if obs.ttl.is_some() {
        d.ttl = obs.ttl;
    }
    d.is_gateway = obs.is_gateway;
    d.is_this_device = obs.is_this_device;
    d.interface.clone_from(&obs.interface);
    d.network_label.clone_from(&obs.network_label);

    if let Some(mac) = &obs.arp_mac {
        // The router's MAC changing is the classic sign of ARP spoofing (a man-in-the-middle).
        if d.is_gateway
            && let Some(old) = d.mac.clone()
            && old != *mac
            && d.mac_source.unwrap_or(MacSource::Arp) == MacSource::Arp
        {
            let (msg, a) = alert::gateway_mac_changed(&obs.ip, &old, mac);
            spoof.push(msg);
            alerts.push(a);
        }
        adopt(d, mac, MacSource::Arp, previous);
    }
    if let Some(name) = &obs.reverse_name {
        d.host_name = Some(name.clone());
    }
    if let Some(b) = &obs.bonjour {
        d.bonjour_name = b.name.clone().or(d.bonjour_name.take());
        if d.bonjour_name.is_none() && d.host_name.is_none() {
            d.bonjour_name.clone_from(&b.fallback_name);
        }
        d.model = b.model.clone().or(d.model.take());
        let mut services: Vec<String> = d
            .services
            .iter()
            .cloned()
            .chain(b.service_types.iter().cloned())
            .collect();
        services.sort();
        services.dedup();
        d.services = services;
        if d.host_name.is_none() {
            d.host_name.clone_from(&b.host_name);
        }
        if !b.ipv6.is_empty() {
            let mut v6: Vec<String> = d
                .ipv6
                .iter()
                .cloned()
                .chain(b.ipv6.iter().cloned())
                .collect();
            v6.sort();
            v6.dedup();
            d.ipv6 = v6;
        }
        if let Some(mac) = &b.mac {
            adopt(d, mac, MacSource::Airplay, previous);
        }
    }
    if d.is_this_device
        && let Some(mac) = d.interface.as_ref().and_then(|i| report.own_macs.get(i))
    {
        adopt(d, mac, MacSource::Dhcp, previous);
    }
    if let Some(mac) = d.ipv6.iter().find_map(|a| mac::from_eui64(a)) {
        adopt(d, &mac, MacSource::Eui64, previous);
    }
    if d.is_this_device && d.bonjour_name.is_none() {
        d.bonjour_name.clone_from(&report.computer_name);
    }
    if let Some(p) = &obs.probe {
        d.mdns_name = p.mdns_name.clone().or(d.mdns_name.take());
        d.netbios_name = p.netbios_name.clone().or(d.netbios_name.take());
        d.upnp = p.upnp.clone().or(d.upnp.take());
        if let Some(mac) = &p.netbios_mac {
            adopt(d, mac, MacSource::Netbios, previous);
        }
        if let Some(mac) = p.upnp.as_ref().and_then(|u| u.mac_address.as_ref()) {
            adopt(d, mac, MacSource::Upnp, previous);
        }
        d.open_ports.clone_from(&p.open_ports);
        d.tls_name = p.tls_name.clone().or(d.tls_name.take());
        d.http_title = p.http_title.clone().or(d.http_title.take());
    }
}

/// Records a MAC unless a more reliable source already gave a different one.
fn adopt(d: &mut LanDevice, mac: &str, source: MacSource, previous: &[LanDevice]) {
    if let Some(current) = &d.mac
        && current != mac
        && source.rank() > d.mac_source.unwrap_or(MacSource::Arp).rank()
    {
        return;
    }
    // A known device that moved to a new IP keeps its trust and name.
    if d.mac.is_none()
        && let Some(prior) = previous
            .iter()
            .find(|p| p.mac.as_deref() == Some(mac) && p.ip != d.ip)
    {
        d.trusted = d.trusted || prior.trusted;
        if d.nickname.is_none() {
            d.nickname.clone_from(&prior.nickname);
        }
    }
    // The same MAC from a second source keeps the more reliable label.
    if d.mac.as_deref() != Some(mac)
        || source.rank() < d.mac_source.map_or(usize::MAX, MacSource::rank)
    {
        d.mac_source = Some(source);
    }
    d.mac = Some(mac.to_owned());
    d.vendor = oui::vendor(mac);
}

/// Runs a scan and merges it into `book`, locking the book only for the quick merge at the end.
/// Blocking for 10 to 25 seconds; call from a worker thread. `progress` runs on the calling thread.
pub fn scan_book(
    book: &Mutex<DeviceBook>,
    networks: &[LocalNetwork],
    progress: &mut dyn FnMut(ScanProgress),
) -> Result<ScanSummary, ScanError> {
    let report = scan::scan(networks, progress)?;
    let mut book = book.lock().unwrap_or_else(|e| e.into_inner());
    Ok(book.apply(&report))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::alert::AlertKind;
    use crate::bonjour::BonjourInfo;
    use crate::probe::ProbeResult;

    fn net() -> LocalNetwork {
        LocalNetwork {
            interface: "en0".into(),
            ip: "192.0.2.2".into(),
            netmask: "255.255.255.0".into(),
            gateway: Some("192.0.2.1".into()),
            is_wifi: false,
        }
    }

    fn host(ip: &str) -> HostObservation {
        HostObservation {
            ip: ip.into(),
            interface: Some("en0".into()),
            network_label: Some("有線 (en0)".into()),
            is_gateway: ip == "192.0.2.1",
            is_this_device: ip == "192.0.2.2",
            rtt: Some(1.5),
            ttl: Some(64),
            arp_mac: None,
            reverse_name: None,
            bonjour: None,
            probe: None,
        }
    }

    fn report(at: f64, hosts: Vec<HostObservation>) -> ScanReport {
        ScanReport {
            scanned_at: at,
            networks: vec![net()],
            subnet_description: "有線 (en0) 192.0.2.0/24".into(),
            note: None,
            hosts,
            own_macs: HashMap::from([("en0".to_owned(), "02:00:5e:00:00:02".to_owned())]),
            computer_name: Some("Test Mac".into()),
        }
    }

    fn arp(mut h: HostObservation, mac: &str) -> HostObservation {
        h.arp_mac = Some(mac.into());
        h
    }

    #[test]
    fn first_scan_creates_devices_without_alerts() {
        let _guard = oui::TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        oui::install(HashMap::from([(
            "00005E".to_owned(),
            "Example Networks".to_owned(),
        )]));
        let mut book = DeviceBook::in_memory(vec![]);
        let mut gw = arp(host("192.0.2.1"), "00:00:5e:00:53:01");
        gw.reverse_name = Some("gateway".into());
        let s = book.apply(&report(
            1000.0,
            vec![
                gw,
                host("192.0.2.2"),
                arp(host("192.0.2.20"), "00:00:5e:00:53:20"),
            ],
        ));
        assert!(s.alerts.is_empty());
        assert_eq!(s.new_ips.len(), 3);
        assert_eq!(book.devices().len(), 3);
        let gw = book.device("192.0.2.1").unwrap();
        assert!(gw.is_gateway && gw.is_online);
        assert_eq!(gw.vendor.as_deref(), Some("Example Networks"));
        assert_eq!(gw.mac_source, Some(MacSource::Arp));
        assert_eq!(gw.display_name(), "gateway");
        let me = book.device("192.0.2.2").unwrap();
        assert_eq!(me.mac.as_deref(), Some("02:00:5e:00:00:02"));
        assert_eq!(me.mac_source, Some(MacSource::Dhcp));
        assert_eq!(me.bonjour_name.as_deref(), Some("Test Mac"));
        assert_eq!(book.last_scan(), Some(1000.0));
        assert_eq!(book.online_count(), 3);
        assert_eq!(book.untrusted_online().len(), 2); // this Mac is trusted by definition
    }

    #[test]
    fn a_new_device_after_history_raises_a_warning() {
        let mut book = DeviceBook::in_memory(vec![]);
        book.apply(&report(
            1000.0,
            vec![
                host("192.0.2.1"),
                arp(host("192.0.2.20"), "00:00:5e:00:53:20"),
            ],
        ));
        let s = book.apply(&report(
            2000.0,
            vec![
                host("192.0.2.1"),
                arp(host("192.0.2.20"), "00:00:5e:00:53:20"),
                arp(host("192.0.2.21"), "00:00:5e:00:53:21"),
            ],
        ));
        assert_eq!(s.alerts.len(), 1);
        let a = &s.alerts[0];
        assert_eq!(a.kind, AlertKind::NewDevice);
        assert_eq!(a.key, "newdev|192.0.2.21|00:00:5e:00:53:21");
        assert_eq!(a.title, "新しい機器が LAN に接続しました: 192.0.2.21");
        assert_eq!(s.new_ips, vec!["192.0.2.21"]);
        assert!(book.is_new(book.device("192.0.2.21").unwrap()));
        assert!(!book.is_new(book.device("192.0.2.20").unwrap()));
    }

    #[test]
    fn a_known_mac_on_a_new_ip_is_not_a_new_device_and_keeps_its_name() {
        let mut book = DeviceBook::in_memory(vec![]);
        book.apply(&report(
            1000.0,
            vec![arp(host("192.0.2.20"), "00:00:5e:00:53:20")],
        ));
        book.rename("192.0.2.20", "  Laptop ");
        book.set_trusted("192.0.2.20", true);
        let s = book.apply(&report(
            2000.0,
            vec![arp(host("192.0.2.50"), "00:00:5e:00:53:20")],
        ));
        assert!(s.alerts.is_empty());
        let moved = book.device("192.0.2.50").unwrap();
        assert_eq!(
            (moved.nickname.as_deref(), moved.trusted),
            (Some("Laptop"), true)
        );
        assert!(!book.device("192.0.2.20").unwrap().is_online);
    }

    #[test]
    fn gateway_mac_change_is_critical() {
        let mut book = DeviceBook::in_memory(vec![]);
        book.apply(&report(
            1000.0,
            vec![arp(host("192.0.2.1"), "00:00:5e:00:53:01")],
        ));
        let s = book.apply(&report(
            2000.0,
            vec![arp(host("192.0.2.1"), "00:00:5e:00:53:99")],
        ));
        assert_eq!(s.alerts.len(), 1);
        assert_eq!(s.alerts[0].kind, AlertKind::GatewayMacChanged);
        assert_eq!(s.alerts[0].key, "gwmac|192.0.2.1|00:00:5e:00:53:99");
        assert_eq!(
            s.spoof_warnings,
            vec![
                "ルーター 192.0.2.1 の MAC アドレスが 00:00:5e:00:53:01 から 00:00:5e:00:53:99 に変わりました"
            ]
        );
        assert_eq!(book.spoof_warnings().len(), 1);
        assert_eq!(
            book.device("192.0.2.1").unwrap().mac.as_deref(),
            Some("00:00:5e:00:53:99")
        );
    }

    #[test]
    fn one_mac_on_several_ips_including_the_gateway_is_spoofing() {
        let mut book = DeviceBook::in_memory(vec![]);
        let s = book.apply(&report(
            1000.0,
            vec![
                arp(host("192.0.2.1"), "00:00:5e:00:53:01"),
                arp(host("192.0.2.30"), "00:00:5e:00:53:01"),
                arp(host("192.0.2.31"), "00:00:5e:00:53:31"),
                arp(host("192.0.2.32"), "00:00:5e:00:53:31"),
            ],
        ));
        let kinds: Vec<_> = s.alerts.iter().map(|a| a.kind).collect();
        assert_eq!(kinds, vec![AlertKind::DuplicateMacOnGateway]);
        assert_eq!(
            s.alerts[0].key,
            "dupmac|00:00:5e:00:53:01|192.0.2.1, 192.0.2.30"
        );
    }

    #[test]
    fn a_more_reliable_mac_source_is_not_overridden() {
        let mut d = LanDevice::new("192.0.2.40", 0.0);
        adopt(&mut d, "00:00:5e:00:53:40", MacSource::Netbios, &[]);
        adopt(&mut d, "00:00:5e:00:53:41", MacSource::Eui64, &[]);
        assert_eq!(d.mac.as_deref(), Some("00:00:5e:00:53:40"));
        adopt(&mut d, "00:00:5e:00:53:42", MacSource::Arp, &[]);
        assert_eq!(
            (d.mac.as_deref(), d.mac_source),
            (Some("00:00:5e:00:53:42"), Some(MacSource::Arp))
        );
        // The same MAC again from a weaker source keeps the better label.
        adopt(&mut d, "00:00:5e:00:53:42", MacSource::Upnp, &[]);
        assert_eq!(d.mac_source, Some(MacSource::Arp));
    }

    #[test]
    fn bonjour_and_probe_results_fold_in() {
        let mut book = DeviceBook::in_memory(vec![]);
        let mut h = host("192.0.2.30");
        h.bonjour = Some(BonjourInfo {
            name: Some("Living Room TV".into()),
            model: Some("AppleTV11,1".into()),
            service_types: ["_airplay._tcp".to_owned()].into(),
            mac: Some("02:00:5e:00:53:30".into()),
            ipv6: ["fe80::1".to_owned()].into(),
            ..Default::default()
        });
        h.probe = Some(ProbeResult {
            open_ports: vec![7000, 8009],
            netbios_name: Some("TV".into()),
            ..Default::default()
        });
        book.apply(&report(1000.0, vec![h]));
        let d = book.device("192.0.2.30").unwrap();
        assert_eq!(d.display_name(), "Living Room TV");
        assert_eq!(d.mac_source, Some(MacSource::Airplay));
        assert_eq!(d.mac.as_deref(), Some("02:00:5e:00:53:30"));
        assert_eq!(d.kind(), crate::DeviceKind::Tv);
        assert_eq!(d.ipv6, vec!["fe80::1"]);
        assert_eq!(d.open_ports, vec![7000, 8009]);
        // Offline next time, but remembered.
        book.apply(&report(2000.0, vec![host("192.0.2.1")]));
        let d = book.device("192.0.2.30").unwrap();
        assert!(!d.is_online);
        assert_eq!(d.open_ports, vec![7000, 8009]);
        assert_eq!(book.untrusted_online().len(), 1);
        book.forget_offline();
        assert!(book.device("192.0.2.30").is_none());
    }

    #[test]
    fn inspection_is_stored_and_folded_into_clues() {
        let mut book = DeviceBook::in_memory(vec![LanDevice::new("192.0.2.20", 0.0)]);
        book.set_inspection(
            "192.0.2.20",
            DeviceInspection {
                date: 5.0,
                ports: vec![
                    crate::PortInfo {
                        port: 22,
                        service: "SSH".into(),
                        banner: None,
                        risk: None,
                    },
                    crate::PortInfo {
                        port: 21,
                        service: "FTP".into(),
                        banner: None,
                        risk: Some("x".into()),
                    },
                ],
                checked_port_count: 45,
                ping: None,
                web_title: Some("Admin".into()),
                tls_name: None,
                tls: None,
            },
        );
        let d = book.device("192.0.2.20").unwrap();
        assert_eq!(d.open_ports, vec![22]);
        assert_eq!(d.http_title.as_deref(), Some("Admin"));
        assert!(d.inspection.is_some());
    }

    #[test]
    fn the_stored_shape_round_trips() {
        let mut d = LanDevice::new("192.0.2.9", 1_790_000_000.0);
        d.mac = Some("00:00:5e:00:53:09".into());
        d.mac_source = Some(MacSource::Netbios);
        d.trusted = true;
        let json = serde_json::to_string(&Stored {
            auto_rescan: true,
            devices: vec![d.clone()],
        })
        .unwrap();
        assert!(json.contains("\"mac_source\":\"netbios\""));
        let back: Stored = serde_json::from_str(&json).unwrap();
        assert!(back.auto_rescan);
        assert_eq!(back.devices, vec![d]);
        // A minimal / older file still loads.
        let sparse: Stored = serde_json::from_str(
            r#"{"devices":[{"ip":"192.0.2.1","first_seen":1.0,"last_seen":2.0}]}"#,
        )
        .unwrap();
        assert_eq!(sparse.devices[0].ip, "192.0.2.1");
        assert!(!sparse.auto_rescan);
    }

    #[test]
    fn loading_resets_online_state() {
        let mut d = LanDevice::new("192.0.2.9", 1.0);
        d.is_online = true;
        d.rtt = Some(3.0);
        let book = DeviceBook::in_memory(vec![LanDevice::new("192.0.2.100", 1.0), d]);
        assert_eq!(book.devices()[0].ip, "192.0.2.9");
        assert!(!book.devices()[0].is_online && book.devices()[0].rtt.is_none());
    }
}

/// The Swift app's `devices.json`: a bare array of camelCase devices (trust and nicknames
/// included), with dates counted from 2001. Converted once; the next save writes our shape.
fn from_swift(value: serde_json::Value) -> Option<Stored> {
    fn snake(key: &str) -> String {
        let mut out = String::with_capacity(key.len() + 4);
        for c in key.chars() {
            if c.is_ascii_uppercase() {
                out.push('_');
                out.push(c.to_ascii_lowercase());
            } else {
                out.push(c);
            }
        }
        out
    }
    fn convert(v: serde_json::Value) -> serde_json::Value {
        match v {
            serde_json::Value::Object(map) => map
                .into_iter()
                .map(|(k, v)| (snake(&k), convert(v)))
                .collect(),
            serde_json::Value::Array(items) => items.into_iter().map(convert).collect(),
            v => v,
        }
    }
    let serde_json::Value::Array(items) = value else {
        return None;
    };
    let devices = items
        .into_iter()
        .filter_map(|item| serde_json::from_value::<LanDevice>(convert(item)).ok())
        .collect();
    Some(Stored {
        devices,
        ..Stored::default()
    })
}

#[cfg(test)]
mod swift_import_tests {
    use super::*;

    #[test]
    fn reads_the_swift_device_list_with_trust_nickname_and_2001_dates() {
        let json = r#"[{"ip":"192.0.2.1","mac":"aa:bb:cc:dd:ee:01","macSource":"dhcp","isGateway":true,
            "isOnline":true,"isThisDevice":false,"services":[],"openPorts":[80],"firstSeen":818512328.0,
            "lastSeen":818691458.0,"trusted":true,"nickname":"ルーター","networkLabel":"Wi-Fi (en1)",
            "upnp":{"friendlyName":"Router","modelName":"AX","manufacturer":"Example"},
            "inspection":{"date":818691464.7,"checkedPortCount":45,"ports":[{"port":80,"service":"HTTP","banner":"HTTP 200"}],
            "ping":{"sent":10,"received":10,"min":4.4,"avg":5.3,"max":8.1,"jitter":1.0}}}]"#;
        let stored = from_swift(serde_json::from_str(json).unwrap()).unwrap();
        let d = &stored.devices[0];
        assert_eq!(d.nickname.as_deref(), Some("ルーター"));
        assert!(d.trusted);
        assert_eq!(d.mac_source, Some(MacSource::Dhcp));
        assert_eq!(d.first_seen, 818_512_328.0 + store::SWIFT_EPOCH);
        assert_eq!(
            d.upnp.as_ref().unwrap().friendly_name.as_deref(),
            Some("Router")
        );
        let i = d.inspection.as_ref().unwrap();
        assert_eq!(i.checked_port_count, 45);
        assert!(i.date > 1.7e9);
    }
}
