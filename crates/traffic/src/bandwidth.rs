//! Per-interface traffic counters and the throughput derived from them.
//!
//! Counters come from `sysctl(IFMIB_IFDATA)` (64-bit, exact). `NET_RT_IFLIST2` is not used:
//! it returns values rounded to 1 KB and truncated to 32 bits for ordinary apps.

use net4nalyzer_common::store;
use serde::{Deserialize, Serialize};
use std::collections::VecDeque;

/// Samples kept in the history (two minutes at one sample per second).
pub const HISTORY_LENGTH: usize = 120;

/// Cumulative counters of one interface since boot.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct InterfaceCounters {
    pub name: String,
    pub rx_bytes: u64,
    pub tx_bytes: u64,
    pub rx_packets: u64,
    pub tx_packets: u64,
    pub rx_errors: u64,
    pub tx_errors: u64,
}

/// Throughput at one moment, in bytes per second.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct BandwidthSample {
    /// Unix time in seconds.
    pub time: f64,
    pub download: f64,
    pub upload: f64,
}

/// Current rate of one interface.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct InterfaceRate {
    pub name: String,
    pub download: f64,
    pub upload: f64,
}

/// Everything the bandwidth screen shows after one [`BandwidthSampler::sample`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct BandwidthSnapshot {
    /// Every non-loopback interface, sorted by name.
    pub interfaces: Vec<String>,
    /// The interface being measured; `None` = all `en*` interfaces together.
    pub selected: Option<String>,
    pub current: BandwidthSample,
    pub peak_download: f64,
    pub peak_upload: f64,
    /// Bytes received / sent since the sampler was created or reset.
    pub session_downloaded: f64,
    pub session_uploaded: f64,
    /// Mean rate over the history window (the Swift "average (2 min)" tile).
    pub average_download: f64,
    pub average_upload: f64,
    /// Counters since boot of the selected interface (`name` = "all" for the combined view).
    pub totals_since_boot: InterfaceCounters,
    /// Current rate of every interface (not only the selected one).
    pub per_interface: Vec<InterfaceRate>,
    /// Last [`HISTORY_LENGTH`] samples, oldest first. Starts pre-filled with zeros.
    pub history: Vec<BandwidthSample>,
}

/// Physical-ish interfaces: Ethernet / Wi-Fi (`en*`). Tunnels and bridges would double-count.
pub fn is_physical(name: &str) -> bool {
    name.starts_with("en")
}

/// Reads the 64-bit counters of every interface except `lo0`. Empty on failure.
pub fn read_counters() -> Vec<InterfaceCounters> {
    let mut count_mib = [
        libc::CTL_NET,
        libc::PF_LINK,
        libc::NETLINK_GENERIC,
        libc::IFMIB_SYSTEM,
        libc::IFMIB_IFCOUNT,
    ];
    let mut count: i32 = 0;
    let mut size = size_of::<i32>();
    // SAFETY: the mib array and the output buffer are valid for the lengths passed.
    let rc = unsafe {
        libc::sysctl(
            count_mib.as_mut_ptr(),
            count_mib.len() as u32,
            (&raw mut count).cast(),
            &mut size,
            std::ptr::null_mut(),
            0,
        )
    };
    if rc != 0 {
        return Vec::new();
    }
    let mut result = Vec::new();
    for index in 1..=count.max(1) {
        let mut mib = [
            libc::CTL_NET,
            libc::PF_LINK,
            libc::NETLINK_GENERIC,
            libc::IFMIB_IFDATA,
            index,
            libc::IFDATA_GENERAL,
        ];
        // SAFETY: ifmibdata is plain old data; all-zero is a valid value.
        let mut data: libc::ifmibdata = unsafe { std::mem::zeroed() };
        let mut len = size_of::<libc::ifmibdata>();
        // SAFETY: `data` is writable for `len` bytes and `mib` is a valid mib array.
        let rc = unsafe {
            libc::sysctl(
                mib.as_mut_ptr(),
                mib.len() as u32,
                (&raw mut data).cast(),
                &mut len,
                std::ptr::null_mut(),
                0,
            )
        };
        if rc != 0 {
            continue;
        }
        let raw: Vec<u8> = data
            .ifmd_name
            .iter()
            .take_while(|&&b| b != 0)
            .map(|&b| b as u8)
            .collect();
        let name = String::from_utf8_lossy(&raw).into_owned();
        if name.is_empty() || name == "lo0" {
            continue;
        }
        let d = data.ifmd_data;
        result.push(InterfaceCounters {
            name,
            rx_bytes: d.ifi_ibytes,
            tx_bytes: d.ifi_obytes,
            rx_packets: d.ifi_ipackets,
            tx_packets: d.ifi_opackets,
            rx_errors: d.ifi_ierrors,
            tx_errors: d.ifi_oerrors,
        });
    }
    result
}

/// Turns successive counter reads into rates, peaks, session totals and a history.
#[derive(Debug, Clone)]
pub struct BandwidthSampler {
    selected: Option<String>,
    previous: Option<(f64, u64, u64)>,
    previous_all: Vec<(String, u64, u64)>,
    peak_download: f64,
    peak_upload: f64,
    session_downloaded: f64,
    session_uploaded: f64,
    current: BandwidthSample,
    history: VecDeque<BandwidthSample>,
    per_interface: Vec<InterfaceRate>,
}

impl Default for BandwidthSampler {
    fn default() -> Self {
        Self::new()
    }
}

impl BandwidthSampler {
    /// A sampler measuring all `en*` interfaces, with a zero-filled history ending now.
    pub fn new() -> Self {
        let now = store::now();
        let history = (0..HISTORY_LENGTH)
            .map(|i| BandwidthSample {
                time: now - (HISTORY_LENGTH - i) as f64,
                download: 0.0,
                upload: 0.0,
            })
            .collect();
        Self {
            selected: None,
            previous: None,
            previous_all: Vec::new(),
            peak_download: 0.0,
            peak_upload: 0.0,
            session_downloaded: 0.0,
            session_uploaded: 0.0,
            current: BandwidthSample {
                time: now,
                download: 0.0,
                upload: 0.0,
            },
            history,
            per_interface: Vec::new(),
        }
    }

    pub fn selected(&self) -> Option<&str> {
        self.selected.as_deref()
    }

    /// Measures one interface (`Some("en0")`) or all `en*` together (`None`). Resets peaks and session totals.
    pub fn select(&mut self, interface: Option<String>) {
        self.selected = interface;
        self.previous = None;
        self.peak_download = 0.0;
        self.peak_upload = 0.0;
        self.session_downloaded = 0.0;
        self.session_uploaded = 0.0;
    }

    /// Reads the live counters and advances. The first call only primes the baseline (rate 0).
    pub fn sample(&mut self) -> BandwidthSnapshot {
        self.sample_at(read_counters(), store::now())
    }

    /// Like [`sample`](Self::sample) with the counters and the clock supplied by the caller.
    pub fn sample_at(&mut self, all: Vec<InterfaceCounters>, now: f64) -> BandwidthSnapshot {
        let mut names: Vec<String> = all.iter().map(|c| c.name.clone()).collect();
        names.sort();

        let chosen: Vec<&InterfaceCounters> = all
            .iter()
            .filter(|c| match &self.selected {
                None => is_physical(&c.name),
                Some(name) => &c.name == name,
            })
            .collect();
        let sum = |f: fn(&InterfaceCounters) -> u64| {
            chosen.iter().fold(0u64, |a, c| a.wrapping_add(f(c)))
        };
        let (rx, tx) = (sum(|c| c.rx_bytes), sum(|c| c.tx_bytes));
        let totals = InterfaceCounters {
            name: self.selected.clone().unwrap_or_else(|| "all".to_owned()),
            rx_bytes: rx,
            tx_bytes: tx,
            rx_packets: sum(|c| c.rx_packets),
            tx_packets: sum(|c| c.tx_packets),
            rx_errors: sum(|c| c.rx_errors),
            tx_errors: sum(|c| c.tx_errors),
        };

        // Per-interface rates against the previous read (counters going backwards count as zero).
        let dt_all = self.previous.map(|p| now - p.0).filter(|dt| *dt > 0.0);
        self.per_interface = names
            .iter()
            .map(|name| {
                let cur = all
                    .iter()
                    .find(|c| &c.name == name)
                    .expect("name came from this list");
                let prev = self.previous_all.iter().find(|p| &p.0 == name);
                let (download, upload) = match (dt_all, prev) {
                    (Some(dt), Some(p)) => (
                        cur.rx_bytes.saturating_sub(p.1) as f64 / dt,
                        cur.tx_bytes.saturating_sub(p.2) as f64 / dt,
                    ),
                    _ => (0.0, 0.0),
                };
                InterfaceRate {
                    name: name.clone(),
                    download,
                    upload,
                }
            })
            .collect();
        self.previous_all = all
            .iter()
            .map(|c| (c.name.clone(), c.rx_bytes, c.tx_bytes))
            .collect();

        let prev = self.previous.replace((now, rx, tx));
        if let Some((prev_time, prev_rx, prev_tx)) = prev {
            let dt = now - prev_time;
            if dt > 0.0 {
                let d_rx = if rx >= prev_rx {
                    (rx - prev_rx) as f64
                } else {
                    0.0
                };
                let d_tx = if tx >= prev_tx {
                    (tx - prev_tx) as f64
                } else {
                    0.0
                };
                let sample = BandwidthSample {
                    time: now,
                    download: d_rx / dt,
                    upload: d_tx / dt,
                };
                self.current = sample;
                self.session_downloaded += d_rx;
                self.session_uploaded += d_tx;
                self.peak_download = self.peak_download.max(sample.download);
                self.peak_upload = self.peak_upload.max(sample.upload);
                self.history.push_back(sample);
                while self.history.len() > HISTORY_LENGTH {
                    self.history.pop_front();
                }
            }
        }

        let n = self.history.len().max(1) as f64;
        BandwidthSnapshot {
            interfaces: names,
            selected: self.selected.clone(),
            current: self.current,
            peak_download: self.peak_download,
            peak_upload: self.peak_upload,
            session_downloaded: self.session_downloaded,
            session_uploaded: self.session_uploaded,
            average_download: self.history.iter().map(|s| s.download).sum::<f64>() / n,
            average_upload: self.history.iter().map(|s| s.upload).sum::<f64>() / n,
            totals_since_boot: totals,
            per_interface: self.per_interface.clone(),
            history: self.history.iter().copied().collect(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn c(name: &str, rx: u64, tx: u64) -> InterfaceCounters {
        InterfaceCounters {
            name: name.into(),
            rx_bytes: rx,
            tx_bytes: tx,
            rx_packets: rx / 100,
            tx_packets: tx / 100,
            rx_errors: 0,
            tx_errors: 0,
        }
    }

    #[test]
    fn rates_peaks_and_totals() {
        let mut s = BandwidthSampler::new();
        let first = s.sample_at(
            vec![
                c("en0", 1000, 500),
                c("utun4", 9_000, 9_000),
                c("en1", 0, 0),
            ],
            100.0,
        );
        assert_eq!(first.current.download, 0.0);
        assert_eq!(first.interfaces, ["en0", "en1", "utun4"]);
        assert_eq!(first.totals_since_boot.name, "all");
        assert_eq!(first.totals_since_boot.rx_bytes, 1000); // utun4 excluded
        let snap = s.sample_at(
            vec![
                c("en0", 3000, 1500),
                c("utun4", 19_000, 9_000),
                c("en1", 1000, 0),
            ],
            102.0,
        );
        assert_eq!(snap.current.download, 1500.0); // (2000 + 1000) / 2 s
        assert_eq!(snap.current.upload, 500.0);
        assert_eq!(snap.session_downloaded, 3000.0);
        assert_eq!(snap.peak_download, 1500.0);
        assert_eq!(snap.history.len(), HISTORY_LENGTH);
        assert_eq!(snap.history.last().unwrap().download, 1500.0);
        assert!((snap.average_download - 1500.0 / HISTORY_LENGTH as f64).abs() < 1e-9);
        let utun = snap
            .per_interface
            .iter()
            .find(|r| r.name == "utun4")
            .unwrap();
        assert_eq!(utun.download, 5000.0);
        // A counter that goes backwards counts as zero.
        let snap = s.sample_at(vec![c("en0", 10, 10), c("en1", 0, 0)], 103.0);
        assert_eq!(snap.current.download, 0.0);
        assert_eq!(snap.peak_download, 1500.0);
    }

    #[test]
    fn selecting_an_interface_resets_the_session() {
        let mut s = BandwidthSampler::new();
        s.sample_at(vec![c("en0", 0, 0), c("en1", 0, 0)], 1.0);
        s.sample_at(vec![c("en0", 100, 0), c("en1", 400, 0)], 2.0);
        s.select(Some("en1".into()));
        let first = s.sample_at(vec![c("en0", 100, 0), c("en1", 400, 0)], 3.0);
        assert_eq!(first.session_downloaded, 0.0);
        assert_eq!(first.peak_download, 0.0);
        assert_eq!(first.totals_since_boot.name, "en1");
        let next = s.sample_at(vec![c("en0", 100, 0), c("en1", 900, 0)], 4.0);
        assert_eq!(next.current.download, 500.0);
    }

    #[test]
    #[ignore = "reads live counters"]
    fn live_counters_and_two_samples() {
        let counters = read_counters();
        println!("{counters:#?}");
        assert!(counters.iter().any(|c| is_physical(&c.name)));
        assert!(counters.iter().any(|c| c.rx_bytes > 0));
        let mut s = BandwidthSampler::new();
        s.sample();
        std::thread::sleep(std::time::Duration::from_secs(1));
        let snap = s.sample();
        println!(
            "down {:.0} B/s up {:.0} B/s total rx {}",
            snap.current.download, snap.current.upload, snap.totals_since_boot.rx_bytes
        );
        assert!(snap.totals_since_boot.rx_bytes > 1_000_000);
    }
}
