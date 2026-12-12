//! Bonjour / DNS-SD browsing (`Monitors/BonjourDiscovery.swift`), on top of the `mdns-sd` crate.
//!
//! Needs the macOS Local Network permission: without it the browse simply finds nothing.

use mdns_sd::{ServiceDaemon, ServiceEvent, instance_name_unescaped};
use std::collections::{BTreeSet, HashMap};
use std::net::IpAddr;
use std::sync::mpsc;
use std::time::{Duration, Instant};

/// The service types browsed (same list as `NSBonjourServices` in the app's Info.plist).
pub const SERVICE_TYPES: [&str; 26] = [
    "_device-info._tcp",
    "_companion-link._tcp",
    "_airplay._tcp",
    "_raop._tcp",
    "_googlecast._tcp",
    "_amzn-wplay._tcp",
    "_spotify-connect._tcp",
    "_sonos._tcp",
    "_ipp._tcp",
    "_ipps._tcp",
    "_printer._tcp",
    "_pdl-datastream._tcp",
    "_uscan._tcp",
    "_scanner._tcp",
    "_smb._tcp",
    "_afpovertcp._tcp",
    "_nfs._tcp",
    "_ssh._tcp",
    "_sftp-ssh._tcp",
    "_rfb._tcp",
    "_hap._tcp",
    "_homekit._tcp",
    "_matter._tcp",
    "_http._tcp",
    "_workstation._tcp",
    "_nvstream._tcp",
];

/// Services whose instance name is the device's name.
const NAMING_TYPES: [&str; 18] = [
    "_device-info._tcp",
    "_companion-link._tcp",
    "_airplay._tcp",
    "_raop._tcp",
    "_googlecast._tcp",
    "_amzn-wplay._tcp",
    "_sonos._tcp",
    "_ipp._tcp",
    "_ipps._tcp",
    "_printer._tcp",
    "_pdl-datastream._tcp",
    "_uscan._tcp",
    "_scanner._tcp",
    "_smb._tcp",
    "_afpovertcp._tcp",
    "_hap._tcp",
    "_homekit._tcp",
    "_rfb._tcp",
];

/// What Bonjour (mDNS) told us about one IPv4 address.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct BonjourInfo {
    /// The device's own name (from services that are named after the device).
    pub name: Option<String>,
    /// A service instance name, e.g. "Spotify Desktop Launcher": only used when nothing better exists.
    pub fallback_name: Option<String>,
    pub host_name: Option<String>,
    pub model: Option<String>,
    pub service_types: BTreeSet<String>,
    /// AirPlay's `deviceid` / RAOP's "AABBCCDDEEFF@Name": the device's MAC address.
    pub mac: Option<String>,
    /// IPv6 addresses the same service resolved to.
    pub ipv6: BTreeSet<String>,
}

/// One resolved service instance, decoupled from the mDNS library so it can be folded and tested.
#[derive(Debug, Clone, PartialEq)]
pub struct ServiceRecord {
    /// "_airplay._tcp"
    pub service_type: String,
    /// The unescaped instance name, "Living Room" or "AABBCCDDEEFF@Living Room".
    pub instance_name: String,
    /// "living-room.local." or "living-room".
    pub host_name: String,
    pub txt: HashMap<String, String>,
    pub addresses: Vec<IpAddr>,
}

/// AirPlay/RAOP names look like "AABBCCDDEEFF@Living Room".
pub fn clean_name(name: &str) -> String {
    match name.split_once('@') {
        Some((_, rest)) => rest.to_owned(),
        None => name.to_owned(),
    }
}

/// Merges one resolved service into the per-IPv4 results.
pub fn fold_service(results: &mut HashMap<String, BonjourInfo>, svc: &ServiceRecord) {
    let ty = svc.service_type.as_str();
    let mut mac = None;
    if ty == "_raop._tcp"
        && let Some((id, _)) = svc.instance_name.split_once('@')
    {
        mac = crate::mac::parse(id);
    }
    if mac.is_none() {
        mac = svc.txt.get("deviceid").and_then(|v| crate::mac::parse(v));
    }
    // _device-info and AirPlay use "model"/"am", Google Cast uses "md" (model); some use "ty" or "product".
    let model = ["model", "am", "md", "ty", "product"]
        .iter()
        .find_map(|k| svc.txt.get(*k).filter(|v| !v.is_empty()).cloned());
    let ipv6: BTreeSet<String> = svc
        .addresses
        .iter()
        .filter(|a| a.is_ipv6())
        .map(IpAddr::to_string)
        .collect();
    let host = svc
        .host_name
        .trim_end_matches('.')
        .trim_end_matches(".local")
        .to_owned();
    for addr in &svc.addresses {
        let IpAddr::V4(v4) = addr else { continue };
        let info = results.entry(v4.to_string()).or_default();
        // Prefer the human name from device-info / companion-link, which is the device's own name.
        if NAMING_TYPES.contains(&ty) {
            if info.name.is_none() || ty == "_device-info._tcp" || ty == "_companion-link._tcp" {
                info.name = Some(clean_name(&svc.instance_name));
            }
        } else if info.fallback_name.is_none() {
            info.fallback_name = Some(clean_name(&svc.instance_name));
        }
        if info.host_name.is_none() && !host.is_empty() {
            info.host_name = Some(host.clone());
        }
        if let Some(m) = &model
            && (info.model.is_none() || ty == "_device-info._tcp")
        {
            info.model = Some(m.clone());
        }
        info.service_types.insert(ty.to_owned());
        if info.mac.is_none() {
            info.mac.clone_from(&mac);
        }
        info.ipv6.extend(ipv6.iter().cloned());
    }
}

/// Browses [`SERVICE_TYPES`] for `duration` and resolves the answers to IPv4 addresses.
/// Blocks for the whole `duration` (the scan uses 6 s). Returns nothing if the multicast socket
/// cannot be opened or the Local Network permission is missing.
pub fn discover(duration: Duration) -> HashMap<String, BonjourInfo> {
    let mut results = HashMap::new();
    let Ok(daemon) = ServiceDaemon::new() else {
        return results;
    };
    let (tx, rx) = mpsc::channel::<ServiceEvent>();
    for ty in SERVICE_TYPES {
        let Ok(receiver) = daemon.browse(&format!("{ty}.local.")) else {
            continue;
        };
        let tx = tx.clone();
        std::thread::spawn(move || {
            while let Ok(event) = receiver.recv() {
                if tx.send(event).is_err() {
                    break;
                }
            }
        });
    }
    drop(tx);
    let end = Instant::now() + duration;
    while let Some(left) = end.checked_duration_since(Instant::now()) {
        match rx.recv_timeout(left) {
            Ok(ServiceEvent::ServiceResolved(svc)) => {
                let service_type = svc
                    .ty_domain
                    .trim_end_matches('.')
                    .trim_end_matches(".local")
                    .to_owned();
                let txt = svc
                    .txt_properties
                    .iter()
                    .filter_map(|p| {
                        Some((
                            p.key().to_ascii_lowercase(),
                            String::from_utf8(p.val()?.to_vec()).ok()?,
                        ))
                    })
                    .collect();
                let record = ServiceRecord {
                    service_type,
                    instance_name: instance_name_unescaped(&svc.fullname),
                    host_name: svc.host.clone(),
                    txt,
                    addresses: svc.addresses.iter().map(|a| a.to_ip_addr()).collect(),
                };
                fold_service(&mut results, &record);
            }
            Ok(_) => {}
            Err(_) => break,
        }
    }
    // Shutting down closes the browse channels, which ends the forwarding threads.
    let _ = daemon.shutdown();
    results
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rec(
        ty: &str,
        name: &str,
        host: &str,
        txt: &[(&str, &str)],
        addrs: &[&str],
    ) -> ServiceRecord {
        ServiceRecord {
            service_type: ty.into(),
            instance_name: name.into(),
            host_name: host.into(),
            txt: txt
                .iter()
                .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
                .collect(),
            addresses: addrs.iter().map(|a| a.parse().unwrap()).collect(),
        }
    }

    #[test]
    fn folds_services_into_one_entry_per_ipv4() {
        let mut r = HashMap::new();
        fold_service(
            &mut r,
            &rec(
                "_http._tcp",
                "Web Admin",
                "nas.local.",
                &[],
                &["192.0.2.20"],
            ),
        );
        fold_service(
            &mut r,
            &rec(
                "_airplay._tcp",
                "Living Room",
                "living-room.local.",
                &[("deviceid", "02:00:5E:00:53:0A"), ("model", "AppleTV6,2")],
                &["192.0.2.30", "fe80::1"],
            ),
        );
        fold_service(
            &mut r,
            &rec(
                "_device-info._tcp",
                "Living Room TV",
                "living-room.local.",
                &[("model", "AppleTV11,1")],
                &["192.0.2.30", "fe80::1"],
            ),
        );
        fold_service(
            &mut r,
            &rec(
                "_raop._tcp",
                "02005E00530A@Living Room",
                "living-room.local.",
                &[],
                &["192.0.2.30"],
            ),
        );

        let nas = &r["192.0.2.20"];
        assert_eq!(nas.name, None);
        assert_eq!(nas.fallback_name.as_deref(), Some("Web Admin"));
        assert_eq!(nas.host_name.as_deref(), Some("nas"));

        let tv = &r["192.0.2.30"];
        assert_eq!(tv.name.as_deref(), Some("Living Room TV"));
        assert_eq!(tv.model.as_deref(), Some("AppleTV11,1"));
        assert_eq!(tv.mac.as_deref(), Some("02:00:5e:00:53:0a"));
        assert_eq!(
            tv.service_types
                .iter()
                .map(String::as_str)
                .collect::<Vec<_>>(),
            ["_airplay._tcp", "_device-info._tcp", "_raop._tcp"]
        );
        assert!(tv.ipv6.contains("fe80::1"));
        assert_eq!(r.len(), 2);
    }

    #[test]
    fn raop_prefix_gives_the_mac_and_name() {
        let mut r = HashMap::new();
        fold_service(
            &mut r,
            &rec(
                "_raop._tcp",
                "02005E00530B@Kitchen Speaker",
                "kitchen.local.",
                &[],
                &["192.0.2.31"],
            ),
        );
        let i = &r["192.0.2.31"];
        assert_eq!(i.mac.as_deref(), Some("02:00:5e:00:53:0b"));
        assert_eq!(i.name.as_deref(), Some("Kitchen Speaker"));
        assert_eq!(clean_name("plain"), "plain");
    }

    #[test]
    fn service_list_matches_the_info_plist() {
        assert_eq!(SERVICE_TYPES.len(), 26);
        assert!(NAMING_TYPES.iter().all(|t| SERVICE_TYPES.contains(t)));
    }

    #[test]
    #[ignore = "browses the local network over multicast DNS"]
    fn live_discovery() {
        let found = discover(Duration::from_secs(5));
        for (ip, i) in &found {
            println!(
                "{ip}: name={:?} model={:?} mac={:?} services={:?}",
                i.name.as_deref().or(i.fallback_name.as_deref()),
                i.model,
                i.mac,
                i.service_types
            );
        }
        println!("{} hosts", found.len());
    }
}
