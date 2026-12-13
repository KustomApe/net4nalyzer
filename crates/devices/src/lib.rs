//! LAN device discovery and identification: the logic behind the Devices screen.
//!
//! * [`net`]: the attached IPv4 networks.
//! * [`scan`]: the slow, parallel measurement (ping sweep, ARP, Bonjour, reverse DNS, probes);
//!   [`DeviceBook`]: remembered devices (`devices.json`), merging a scan, names, trust, alerts.
//! * [`probe`], [`bonjour`], [`inspect`]: the individual identification and inspection techniques.
//! * [`monitor`]: endpoint monitoring (HTTP, TCP, TLS certificate expiry).
//! * [`portmap`]: UPnP IGD port mappings, NAT-PMP external address and PCP support.
//! * [`mac`], [`oui`], [`wol`], [`csv`]: MAC helpers, the vendor registry, Wake-on-LAN, CSV export.
//!
//! Everything is blocking and thread-safe; call the slow functions from a worker thread.

pub mod alert;
pub mod bonjour;
mod book;
pub mod csv;
mod device;
pub mod inspect;
pub mod mac;
pub mod monitor;
pub mod net;
pub mod oui;
pub mod portmap;
pub mod probe;
pub mod scan;
pub mod sys;
pub mod wol;

pub use alert::{AlertCategory, AlertKind, AlertSeverity, DeviceAlert};
pub use bonjour::BonjourInfo;
pub use book::{DeviceBook, ScanSummary, scan_book};
pub use device::{DeviceKind, LanDevice, service_label};
pub use inspect::{CATALOG, DeviceInspection, PingStats, PortInfo, inspect};
pub use mac::MacSource;
pub use net::{LocalNetwork, attached_networks};
pub use probe::{TlsCertificate, UpnpInfo};
pub use scan::{ScanError, ScanProgress, ScanReport, scan};

#[cfg(test)]
mod live_tests {
    use super::*;

    /// One real scan of this Mac's attached LAN(s). Run with `NET4NALYZER_DATA_DIR` pointing at a scratch directory.
    #[test]
    #[ignore = "scans the local network (about 20 s)"]
    fn live_scan_of_the_local_lan() {
        let networks = attached_networks();
        assert!(!networks.is_empty(), "no network attached");
        let started = std::time::Instant::now();
        let mut last = String::new();
        let report = scan(&networks, &mut |p| {
            let l = p.label();
            if matches!(
                p,
                ScanProgress::Pinging { .. } | ScanProgress::Identifying { .. }
            ) && l != last
                && last.split(' ').next() == l.split(' ').next()
            {
                last = l;
                return;
            }
            if last != l {
                println!("[{:>5.1}s] {l}", started.elapsed().as_secs_f64());
            }
            last = l;
        })
        .expect("scan");
        println!(
            "scan took {:.1}s; {}",
            started.elapsed().as_secs_f64(),
            report.subnet_description
        );
        let mut book = DeviceBook::in_memory(vec![]);
        let summary = book.apply(&report);
        for d in book.devices() {
            println!(
                "{:<15} {:<17} {:<22} {:<28} {:<14} rtt={:?} ttl={:?} src={:?} ports={:?}",
                d.ip,
                d.mac.as_deref().unwrap_or("-"),
                d.vendor.as_deref().unwrap_or("-"),
                d.display_name(),
                d.kind_label(),
                d.rtt,
                d.ttl,
                d.mac_source,
                d.open_ports
            );
        }
        println!(
            "alerts: {:?}",
            summary
                .alerts
                .iter()
                .map(|a| a.title.clone())
                .collect::<Vec<_>>()
        );
        assert!(book.online_count() >= 1, "at least this Mac must be online");
        assert!(book.devices().iter().any(|d| d.is_this_device));
        let csv = csv::make(book.devices());
        assert!(csv.lines().count() >= 2);
    }
}
