//! Nearby Wi-Fi networks (a CoreWLAN scan) and how crowded each channel is.
//!
//! macOS hides SSIDs and BSSIDs from apps without the Location Services permission; channels,
//! widths, signal and security are always there, which is all the congestion analysis needs.

use objc2_core_wlan::{CWChannelBand, CWChannelWidth, CWNetwork, CWSecurity, CWWiFiClient};
use serde::{Deserialize, Serialize};

/// A frequency band.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub enum Band {
    Ghz2,
    Ghz5,
    Ghz6,
}

impl Band {
    pub const ALL: [Band; 3] = [Band::Ghz2, Band::Ghz5, Band::Ghz6];

    pub fn label(self) -> &'static str {
        match self {
            Band::Ghz2 => "2.4 GHz",
            Band::Ghz5 => "5 GHz",
            Band::Ghz6 => "6 GHz",
        }
    }

    /// Centre frequency in MHz of a 20 MHz channel.
    pub fn frequency(self, channel: i32) -> i32 {
        match self {
            Band::Ghz2 if channel == 14 => 2484,
            Band::Ghz2 => 2407 + 5 * channel,
            Band::Ghz5 => 5000 + 5 * channel,
            Band::Ghz6 => 5950 + 5 * channel,
        }
    }

    /// The 20 MHz channels a network can sit on, for the occupancy chart.
    pub fn channels(self) -> Vec<i32> {
        match self {
            Band::Ghz2 => (1..=13).collect(),
            Band::Ghz5 => [36, 40, 44, 48, 52, 56, 60, 64]
                .into_iter()
                .chain((100..=144).step_by(4))
                .chain((149..=165).step_by(4))
                .collect(),
            Band::Ghz6 => (1..=233).step_by(4).collect(),
        }
    }

    /// Channels worth recommending: the three that don't overlap on 2.4 GHz, every channel on
    /// the others.
    pub fn candidates(self) -> Vec<i32> {
        match self {
            Band::Ghz2 => vec![1, 6, 11],
            b => b.channels(),
        }
    }
}

/// One network the scan saw.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ScannedNetwork {
    /// `None` when hidden, or without the Location permission.
    pub ssid: Option<String>,
    /// `None` without the Location permission.
    pub bssid: Option<String>,
    pub rssi: i32,
    pub noise: Option<i32>,
    pub band: Band,
    /// The primary channel.
    pub channel: i32,
    pub width_mhz: i32,
    pub security: String,
}

impl ScannedNetwork {
    /// The frequency range it occupies, in MHz.
    pub fn span(&self) -> (i32, i32) {
        span(self.band, self.channel, self.width_mhz)
    }
}

/// The frequency range a network on `channel` (primary) with `width` occupies.
///
/// On 5 and 6 GHz wide channels are fixed blocks (36–48 is one 80 MHz block). On 2.4 GHz a
/// 40 MHz network takes the 20 MHz above its primary channel, or below for channels past 7.
pub fn span(band: Band, channel: i32, width: i32) -> (i32, i32) {
    let width = width.max(20);
    let centre = band.frequency(channel);
    match band {
        Band::Ghz2 => {
            if width >= 40 {
                if channel <= 7 {
                    (centre - 10, centre + 30)
                } else {
                    (centre - 30, centre + 10)
                }
            } else {
                (centre - 10, centre + 10)
            }
        }
        Band::Ghz5 | Band::Ghz6 => {
            let first = if band == Band::Ghz5 { 36 } else { 1 };
            let n = width / 20;
            let index = (channel - first).max(0) / 4;
            let block_start = index - index % n;
            let low_channel = first + block_start * 4;
            let low = band.frequency(low_channel) - 10;
            (low, low + width)
        }
    }
}

/// How much a network at `rssi` dBm gets in the way: about 1 at -40 dBm, 0.05 at -95.
pub fn weight(rssi: i32) -> f64 {
    (f64::from(rssi + 95) / 55.0).clamp(0.05, 1.0)
}

/// The crowding on one 20 MHz channel.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ChannelLoad {
    pub band: Band,
    pub channel: i32,
    /// Sum of [`weight`]s of the networks overlapping it.
    pub score: f64,
    /// Networks overlapping it.
    pub networks: usize,
    /// Networks whose primary channel it is.
    pub primary: usize,
    /// The strongest overlapping network, dBm.
    pub strongest: Option<i32>,
}

/// The load on every channel of `band`, leaving out networks `ignore` says are your own.
pub fn loads(
    networks: &[ScannedNetwork],
    band: Band,
    ignore: impl Fn(&ScannedNetwork) -> bool,
) -> Vec<ChannelLoad> {
    band.channels()
        .into_iter()
        .map(|ch| {
            let (lo, hi) = span(band, ch, 20);
            let over: Vec<&ScannedNetwork> = networks
                .iter()
                .filter(|n| n.band == band && !ignore(n))
                .filter(|n| {
                    let (a, b) = n.span();
                    a < hi && lo < b
                })
                .collect();
            ChannelLoad {
                band,
                channel: ch,
                // `+ 0.0` turns the empty sum's -0.0 into 0.0.
                score: over.iter().map(|n| weight(n.rssi)).sum::<f64>() + 0.0,
                networks: over.len(),
                primary: over.iter().filter(|n| n.channel == ch).count(),
                strongest: over.iter().map(|n| n.rssi).max(),
            }
        })
        .collect()
}

/// The least crowded channel to suggest for a band, with the load of the channel in use.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Recommendation {
    pub band: Band,
    pub best: ChannelLoad,
    /// The load on the channel you're on, when you're on this band.
    pub current: Option<ChannelLoad>,
}

impl Recommendation {
    /// Whether moving is worth it: the current channel is clearly busier than the best one.
    pub fn should_move(&self) -> bool {
        self.current
            .as_ref()
            .is_some_and(|c| c.channel != self.best.channel && c.score > self.best.score + 0.5)
    }

    /// Why this channel, in a sentence.
    pub fn reason(&self) -> String {
        let b = &self.best;
        let mut s = if b.networks == 0 {
            format!(
                "チャンネル {} に重なるネットワークはありません。",
                b.channel
            )
        } else {
            format!(
                "チャンネル {} に重なるネットワークは {} 個で、最も強いものでも {} dBm です。",
                b.channel,
                b.networks,
                b.strongest.unwrap_or(-100)
            )
        };
        if self.band == Band::Ghz2 {
            s.push_str(" 2.4 GHz では互いに重ならない 1・6・11 から選んでいます。");
        }
        if is_dfs(self.band, b.channel) {
            s.push_str(
                " DFS チャンネルのため、気象レーダーを検知すると一時的に切り替わることがあります。",
            );
        }
        if let Some(c) = &self.current {
            if c.channel == b.channel {
                s.push_str(" 今のチャンネルがすでに最適です。");
            } else if self.should_move() {
                s.push_str(&format!(
                    " 今のチャンネル {} は {} 個と重なっていて混雑度 {:.1}（推奨は {:.1}）です。ルーターの設定でチャンネルを変えると改善する可能性があります。",
                    c.channel, c.networks, c.score, b.score
                ));
            } else {
                s.push_str(&format!(
                    " 今のチャンネル {} との差は小さく、変える必要はありません。",
                    c.channel
                ));
            }
        }
        s
    }
}

/// 5 GHz channels 52–144 must give way to radar (DFS), so they're avoided unless clearly quieter.
pub fn is_dfs(band: Band, channel: i32) -> bool {
    band == Band::Ghz5 && (52..=144).contains(&channel)
}

/// Which scanned networks are the Mac's own: the same SSID, or, when names are hidden, the
/// strongest network on the channel it is connected on.
pub fn own_network<'a>(
    networks: &'a [ScannedNetwork],
    current: Option<(Band, i32)>,
    own_ssid: Option<&'a str>,
) -> impl Fn(&ScannedNetwork) -> bool + 'a {
    let strongest_here = if own_ssid.is_none() {
        current.and_then(|(band, ch)| {
            networks
                .iter()
                .filter(|n| n.band == band && n.channel == ch)
                .max_by_key(|n| n.rssi)
        })
    } else {
        None
    };
    move |n: &ScannedNetwork| match (own_ssid, &n.ssid) {
        (Some(own), Some(s)) => own == s,
        _ => strongest_here.is_some_and(|m| m == n),
    }
}

/// The best channel of each band that has networks or that you're on. Your own network (same
/// SSID, or the connected channel when SSIDs are hidden) is left out of the crowding.
pub fn recommend(
    networks: &[ScannedNetwork],
    current: Option<(Band, i32)>,
    own_ssid: Option<&str>,
) -> Vec<Recommendation> {
    let mine = own_network(networks, current, own_ssid);
    let ignore = |n: &ScannedNetwork| mine(n);
    Band::ALL
        .into_iter()
        .filter(|b| networks.iter().any(|n| n.band == *b) || current.is_some_and(|c| c.0 == *b))
        .filter_map(|band| {
            let all = loads(networks, band, ignore);
            let candidates = band.candidates();
            let best = all
                .iter()
                .filter(|l| candidates.contains(&l.channel))
                .min_by(|a, b| {
                    let cost =
                        |l: &ChannelLoad| l.score + if is_dfs(band, l.channel) { 0.3 } else { 0.0 };
                    cost(a).total_cmp(&cost(b)).then(a.channel.cmp(&b.channel))
                })?
                .clone();
            let current = current
                .filter(|c| c.0 == band)
                .and_then(|(_, ch)| all.iter().find(|l| l.channel == ch).cloned());
            Some(Recommendation {
                band,
                best,
                current,
            })
        })
        .collect()
}

fn security_label(n: &CWNetwork) -> String {
    // SAFETY: supportsSecurity is a plain getter on a valid CWNetwork.
    let has = |s: CWSecurity| unsafe { n.supportsSecurity(s) };
    let name = if has(CWSecurity::WPA3Transition) {
        "WPA2/WPA3"
    } else if has(CWSecurity::WPA3Personal) {
        "WPA3"
    } else if has(CWSecurity::WPA3Enterprise) {
        "WPA3 Enterprise"
    } else if has(CWSecurity::WPA2Enterprise) || has(CWSecurity::Enterprise) {
        "WPA2 Enterprise"
    } else if has(CWSecurity::WPA2Personal) || has(CWSecurity::Personal) {
        "WPA2"
    } else if has(CWSecurity::WPAPersonal) || has(CWSecurity::WPAPersonalMixed) {
        "WPA"
    } else if has(CWSecurity::WEP) || has(CWSecurity::DynamicWEP) {
        "WEP"
    } else if has(CWSecurity::OWE) || has(CWSecurity::OWETransition) {
        "OWE"
    } else if has(CWSecurity::None) {
        "なし"
    } else {
        "不明"
    };
    name.to_owned()
}

/// Scans (blocks a few seconds). Falls back to the cached results when a fresh scan fails
/// (macOS limits how often apps may scan).
pub fn scan() -> Result<Vec<ScannedNetwork>, String> {
    // SAFETY: CoreWLAN calls on valid retained objects; scanning blocks this thread only.
    unsafe {
        let client = CWWiFiClient::sharedWiFiClient();
        let iface = client.interface().ok_or("Wi-Fi がありません")?;
        if !iface.powerOn() {
            return Err("Wi-Fi がオフです".into());
        }
        let set = match iface.scanForNetworksWithName_error(None) {
            Ok(set) => set,
            Err(e) => iface
                .cachedScanResults()
                .ok_or_else(|| format!("スキャンできません: {}", e.localizedDescription()))?,
        };
        let mut out = Vec::new();
        for n in set.iter() {
            let Some(ch) = n.wlanChannel() else {
                continue;
            };
            let band = match ch.channelBand() {
                CWChannelBand::Band2GHz => Band::Ghz2,
                CWChannelBand::Band5GHz => Band::Ghz5,
                CWChannelBand::Band6GHz => Band::Ghz6,
                _ => continue,
            };
            let width_mhz = match ch.channelWidth() {
                CWChannelWidth::Width40MHz => 40,
                CWChannelWidth::Width80MHz => 80,
                CWChannelWidth::Width160MHz => 160,
                _ => 20,
            };
            let noise = n.noiseMeasurement();
            out.push(ScannedNetwork {
                ssid: n.ssid().map(|s| s.to_string()).filter(|s| !s.is_empty()),
                bssid: n.bssid().map(|s| s.to_string()),
                rssi: n.rssiValue() as i32,
                noise: (noise != 0).then_some(noise as i32),
                band,
                channel: ch.channelNumber() as i32,
                width_mhz,
                security: security_label(&n),
            });
        }
        out.sort_by_key(|n| std::cmp::Reverse(n.rssi));
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn net(band: Band, channel: i32, width: i32, rssi: i32, ssid: &str) -> ScannedNetwork {
        ScannedNetwork {
            ssid: Some(ssid.into()),
            bssid: None,
            rssi,
            noise: None,
            band,
            channel,
            width_mhz: width,
            security: "WPA2".into(),
        }
    }

    #[test]
    fn spans_follow_channel_blocks() {
        assert_eq!(span(Band::Ghz2, 1, 20), (2402, 2422));
        assert_eq!(span(Band::Ghz2, 6, 40), (2427, 2467));
        assert_eq!(span(Band::Ghz2, 11, 40), (2432, 2472));
        // 80 MHz on 5 GHz: channel 44 belongs to the 36–48 block.
        assert_eq!(span(Band::Ghz5, 44, 80), (5170, 5250));
        assert_eq!(span(Band::Ghz5, 36, 20), (5170, 5190));
        assert_eq!(span(Band::Ghz5, 120, 160), (5490, 5650));
        // 6 GHz 80 MHz blocks are 1–13, 17–29, 33–45…
        assert_eq!(span(Band::Ghz6, 37, 80), (6105, 6185));
        assert_eq!(Band::Ghz2.frequency(14), 2484);
    }

    #[test]
    fn weights_strong_neighbours_more() {
        assert!(weight(-40) > weight(-70));
        assert_eq!(weight(-30), 1.0);
        assert_eq!(weight(-100), 0.05);
    }

    #[test]
    fn loads_count_overlaps() {
        let nets = [
            net(Band::Ghz2, 1, 20, -50, "a"),
            net(Band::Ghz2, 3, 20, -80, "b"),
            net(Band::Ghz5, 44, 80, -60, "c"),
        ];
        let l = loads(&nets, Band::Ghz2, |_| false);
        let ch = |c: i32| l.iter().find(|x| x.channel == c).unwrap().clone();
        assert_eq!(ch(1).networks, 2);
        assert_eq!(ch(1).primary, 1);
        assert_eq!(ch(1).strongest, Some(-50));
        assert_eq!(ch(6).networks, 1); // channel 3 reaches into 6
        assert_eq!(ch(11).networks, 0);
        let five = loads(&nets, Band::Ghz5, |_| false);
        assert!(
            five.iter()
                .filter(|x| x.networks == 1)
                .map(|x| x.channel)
                .eq([36, 40, 44, 48])
        );
    }

    #[test]
    fn recommends_the_quietest_channel_and_ignores_your_own() {
        let nets = [
            net(Band::Ghz2, 1, 20, -45, "home"),
            net(Band::Ghz2, 1, 20, -50, "x"),
            net(Band::Ghz2, 6, 20, -55, "y"),
            net(Band::Ghz2, 6, 20, -60, "z"),
            net(Band::Ghz2, 11, 20, -88, "w"),
        ];
        let r = recommend(&nets, Some((Band::Ghz2, 1)), Some("home"));
        assert_eq!(r.len(), 1);
        assert_eq!(r[0].best.channel, 11);
        assert_eq!(r[0].current.as_ref().unwrap().networks, 1);
        assert!(r[0].should_move());
        assert!(r[0].reason().contains("1・6・11"));
        // With nothing else around, staying put is best.
        let alone = recommend(&nets[..1], Some((Band::Ghz2, 1)), Some("home"));
        assert_eq!(alone[0].best.channel, 1);
        assert!(!alone[0].should_move());
        assert!(alone[0].reason().contains("すでに最適"));
        // Names hidden: the strongest network on the connected channel is taken as ours.
        let mut hidden = nets.to_vec();
        for n in &mut hidden {
            n.ssid = None;
        }
        let mine = own_network(&hidden, Some((Band::Ghz2, 1)), None);
        assert!(mine(&hidden[0]));
        assert!(!mine(&hidden[1]));
        let r = recommend(&hidden, Some((Band::Ghz2, 1)), None);
        assert_eq!(r[0].current.as_ref().unwrap().networks, 1);
        // Equally empty: a non-DFS 5 GHz channel wins.
        let five = recommend(
            &[net(Band::Ghz5, 40, 80, -56, "home")],
            Some((Band::Ghz5, 40)),
            Some("x"),
        );
        assert_eq!(five[0].best.channel, 149);
        assert_eq!(
            format!("{:.1}", loads(&[], Band::Ghz2, |_| false)[0].score),
            "0.0"
        );
    }

    #[test]
    #[ignore = "scans for Wi-Fi networks"]
    fn live_scan() {
        let nets = scan().unwrap();
        for n in &nets {
            println!("{n:?}");
        }
        for r in recommend(&nets, None, None) {
            println!("{}: {}", r.band.label(), r.reason());
        }
    }
}
