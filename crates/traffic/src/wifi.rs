//! Wi-Fi radio details through CoreWLAN.
//!
//! Everything works without special permission except [`WiFiInfo::ssid`], which macOS only reveals to
//! apps that hold the Location Services permission (it is `None` otherwise). RSSI may also come back
//! as `None` (CoreWLAN 0) for unsigned processes.

use net4nalyzer_common::store;
use objc2_core_wlan::CWWiFiClient;
use serde::{Deserialize, Serialize};

/// Points kept by [`WiFiMonitor`] (Swift: 90, one per 2 s).
pub const HISTORY_LENGTH: usize = 90;

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct WiFiInfo {
    /// Interface name, e.g. "en1".
    pub interface: Option<String>,
    /// `None` without the Location permission (or when not associated).
    pub ssid: Option<String>,
    /// dBm. `None` when CoreWLAN reports 0 (value withheld, e.g. without Location permission, or no signal).
    pub rssi: Option<i32>,
    /// dBm. `None` when CoreWLAN reports 0.
    pub noise: Option<i32>,
    /// Mbps.
    pub tx_rate: f64,
    pub channel: Option<i32>,
    /// "2.4 GHz", "5 GHz", "6 GHz" or "Unknown".
    pub band: Option<String>,
    /// "20 MHz" ... "160 MHz" or "—".
    pub channel_width: Option<String>,
    /// e.g. "Wi-Fi 6 (802.11ax)".
    pub phy_mode: Option<String>,
    /// e.g. "WPA2 Personal".
    pub security: Option<String>,
}

/// Coarse signal quality, derived from RSSI like the Swift app (4 bars = very good).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum SignalQuality {
    VeryWeak,
    Weak,
    Fair,
    Good,
    VeryGood,
}

impl WiFiInfo {
    /// Signal-to-noise ratio in dB (needs both RSSI and noise).
    pub fn snr(&self) -> Option<i32> {
        Some(self.rssi? - self.noise?)
    }

    /// 0..=4 bars; `None` without an RSSI.
    pub fn bars(&self) -> Option<u8> {
        self.rssi.map(bars_for_rssi)
    }

    pub fn quality(&self) -> Option<SignalQuality> {
        Some(match self.bars()? {
            0 => SignalQuality::VeryWeak,
            1 => SignalQuality::Weak,
            2 => SignalQuality::Fair,
            3 => SignalQuality::Good,
            _ => SignalQuality::VeryGood,
        })
    }
}

pub fn bars_for_rssi(rssi: i32) -> u8 {
    match rssi {
        r if r >= -55 => 4,
        r if r >= -67 => 3,
        r if r >= -75 => 2,
        r if r >= -85 => 1,
        _ => 0,
    }
}

pub fn band_name(band: isize) -> &'static str {
    match band {
        1 => "2.4 GHz",
        2 => "5 GHz",
        3 => "6 GHz",
        _ => "Unknown",
    }
}

pub fn width_name(width: isize) -> &'static str {
    match width {
        1 => "20 MHz",
        2 => "40 MHz",
        3 => "80 MHz",
        4 => "160 MHz",
        _ => "—",
    }
}

pub fn phy_name(mode: isize) -> &'static str {
    match mode {
        1 => "802.11a",
        2 => "802.11b",
        3 => "802.11g",
        4 => "Wi-Fi 4 (802.11n)",
        5 => "Wi-Fi 5 (802.11ac)",
        6 => "Wi-Fi 6 (802.11ax)",
        _ => "Other",
    }
}

pub fn security_name(security: isize) -> &'static str {
    match security {
        0 => "None",
        1 => "WEP",
        2 | 3 => "WPA",
        4 => "WPA2 Personal",
        11 => "WPA3 Personal",
        13 => "WPA2/WPA3",
        7..=9 => "WPA2 Enterprise",
        12 => "WPA3 Enterprise",
        14 | 15 => "OWE",
        _ => "Unknown",
    }
}

/// Reads the default Wi-Fi interface. `None` when there is no Wi-Fi hardware, it is powered off, or it
/// is not associated (RSSI, link rate and channel all absent). Fast (a few ms).
///
/// The Swift app treated RSSI 0 as "not connected"; here a link with a transmit rate or channel still
/// counts, with `rssi: None` (macOS 27 returned RSSI 0 to an unsigned process on an associated link).
pub fn read() -> Option<WiFiInfo> {
    // SAFETY: CoreWLAN accessors are plain Objective-C getters, called on a valid retained object.
    unsafe {
        let client = CWWiFiClient::sharedWiFiClient();
        let iface = client.interface()?;
        if !iface.powerOn() {
            return None;
        }
        let nonzero = |v: isize| (v != 0).then_some(v as i32);
        let rssi = nonzero(iface.rssiValue());
        let channel = iface.wlanChannel();
        let tx_rate = iface.transmitRate();
        if rssi.is_none() && tx_rate <= 0.0 && channel.is_none() {
            return None;
        }
        Some(WiFiInfo {
            interface: iface.interfaceName().map(|s| s.to_string()),
            ssid: iface
                .ssid()
                .map(|s| s.to_string())
                .filter(|s| !s.is_empty()),
            rssi,
            noise: nonzero(iface.noiseMeasurement()),
            tx_rate,
            channel: channel.as_ref().map(|c| c.channelNumber() as i32),
            band: channel
                .as_ref()
                .map(|c| band_name(c.channelBand().0).to_owned()),
            channel_width: channel
                .as_ref()
                .map(|c| width_name(c.channelWidth().0).to_owned()),
            phy_mode: Some(phy_name(iface.activePHYMode().0).to_owned()),
            security: Some(security_name(iface.security().0).to_owned()),
        })
    }
}

/// The default Wi-Fi interface name (e.g. "en1"), even when not associated.
pub fn interface_name() -> Option<String> {
    // SAFETY: plain Objective-C getters on retained objects.
    unsafe {
        CWWiFiClient::sharedWiFiClient()
            .interface()?
            .interfaceName()
            .map(|s| s.to_string())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct WiFiPoint {
    /// Unix time in seconds.
    pub time: f64,
    pub rssi: Option<i32>,
    pub noise: Option<i32>,
}

/// Polls [`read`] and keeps the signal/noise history for the chart. Call [`poll`](Self::poll) every ~2 s.
#[derive(Debug, Clone, Default)]
pub struct WiFiMonitor {
    history: Vec<WiFiPoint>,
}

impl WiFiMonitor {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn history(&self) -> &[WiFiPoint] {
        &self.history
    }

    pub fn poll(&mut self) -> Option<WiFiInfo> {
        let info = read()?;
        self.push(store::now(), &info);
        Some(info)
    }

    pub fn push(&mut self, time: f64, info: &WiFiInfo) {
        self.history.push(WiFiPoint {
            time,
            rssi: info.rssi,
            noise: info.noise,
        });
        if self.history.len() > HISTORY_LENGTH {
            self.history.drain(..self.history.len() - HISTORY_LENGTH);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn info(rssi: i32, noise: i32) -> WiFiInfo {
        WiFiInfo {
            interface: Some("en1".into()),
            ssid: Some("ExampleWiFi".into()),
            rssi: Some(rssi),
            noise: Some(noise),
            tx_rate: 866.0,
            channel: Some(36),
            band: Some("5 GHz".into()),
            channel_width: Some("80 MHz".into()),
            phy_mode: Some("Wi-Fi 5 (802.11ac)".into()),
            security: Some("WPA2 Personal".into()),
        }
    }

    #[test]
    fn bars_and_snr() {
        assert_eq!(info(-50, -95).bars(), Some(4));
        assert_eq!(info(-55, -95).bars(), Some(4));
        assert_eq!(info(-60, -95).bars(), Some(3));
        assert_eq!(info(-70, -95).bars(), Some(2));
        assert_eq!(info(-80, -95).bars(), Some(1));
        assert_eq!(info(-90, -95).bars(), Some(0));
        assert_eq!(info(-60, -95).snr(), Some(35));
        assert_eq!(info(-60, -95).quality(), Some(SignalQuality::Good));
        let mut hidden = info(-60, -95);
        hidden.rssi = None;
        assert_eq!(
            (hidden.bars(), hidden.snr(), hidden.quality()),
            (None, None, None)
        );
    }

    #[test]
    fn names() {
        assert_eq!(band_name(2), "5 GHz");
        assert_eq!(band_name(0), "Unknown");
        assert_eq!(width_name(4), "160 MHz");
        assert_eq!(phy_name(6), "Wi-Fi 6 (802.11ax)");
        assert_eq!(phy_name(0), "Other");
        assert_eq!(security_name(13), "WPA2/WPA3");
        assert_eq!(security_name(9), "WPA2 Enterprise");
        assert_eq!(security_name(999), "Unknown");
    }

    #[test]
    fn history_is_capped() {
        let mut m = WiFiMonitor::new();
        for i in 0..(HISTORY_LENGTH + 5) {
            m.push(i as f64, &info(-60, -95));
        }
        assert_eq!(m.history().len(), HISTORY_LENGTH);
        assert_eq!(m.history()[0].time, 5.0);
    }

    #[test]
    #[ignore = "reads the live Wi-Fi interface"]
    fn live_wifi() {
        println!("interface: {:?}", interface_name());
        println!("{:#?}", read());
    }
}
