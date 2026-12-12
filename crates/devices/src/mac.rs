//! MAC address parsing and classification (`Support/MACAddress.swift`).

use serde::{Deserialize, Serialize};
use std::net::Ipv6Addr;

/// "a:b:c:d:e:f" (any zero padding) → "0a:0b:0c:0d:0e:0f"; `None` unless it is six hex bytes
/// separated by `:`, and for the all-zero and OS-masked (`02:00:00:00:00:00`) placeholders.
pub fn normalize(s: &str) -> Option<String> {
    let parts: Vec<&str> = s.trim().split(':').collect();
    if parts.len() != 6
        || !parts
            .iter()
            .all(|p| (1..=2).contains(&p.len()) && p.bytes().all(|b| b.is_ascii_hexdigit()))
    {
        return None;
    }
    let mac = parts
        .iter()
        .map(|p| format!("{:0>2}", p.to_ascii_lowercase()))
        .collect::<Vec<_>>()
        .join(":");
    (mac != "00:00:00:00:00:00" && mac != "02:00:00:00:00:00").then_some(mac)
}

/// "AA:BB:CC:DD:EE:FF", "aa-bb-…" or "AABBCCDDEEFF" → "aa:bb:cc:dd:ee:ff"; `None` for anything else
/// and for the all-zero / OS-masked placeholders.
pub fn parse(s: &str) -> Option<String> {
    let hex: String = s
        .trim()
        .chars()
        .filter(|c| *c != ':' && *c != '-')
        .collect::<String>()
        .to_ascii_lowercase();
    if hex.len() != 12 || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    let pairs: Vec<&str> = (0..6).map(|i| &hex[i * 2..i * 2 + 2]).collect();
    normalize(&pairs.join(":"))
}

/// The MAC embedded in a modified EUI-64 interface identifier (`…:aabb:ccff:fedd:eeff`), if the
/// address uses one. Devices with privacy addresses (most phones and computers) don't.
pub fn from_eui64(ipv6: &str) -> Option<String> {
    let addr: Ipv6Addr = ipv6.split('%').next()?.parse().ok()?;
    let b = addr.octets();
    if b[11] != 0xFF || b[12] != 0xFE {
        return None;
    }
    let mac = [b[8] ^ 0x02, b[9], b[10], b[13], b[14], b[15]];
    normalize(
        &mac.iter()
            .map(|x| format!("{x:02x}"))
            .collect::<Vec<_>>()
            .join(":"),
    )
}

/// True when the locally administered bit is set: a randomized "private" address
/// (iPhone, Android and Windows use one per Wi-Fi network) rather than one assigned by the maker.
pub fn is_randomized(mac: &str) -> bool {
    mac.get(..2)
        .and_then(|h| u8::from_str_radix(h, 16).ok())
        .is_some_and(|first| first & 0x02 != 0)
}

/// Human-readable kind of a MAC address, as the detail pane shows it.
pub fn kind_label(mac: &str) -> &'static str {
    if is_randomized(mac) {
        "ランダム（プライベートアドレス）"
    } else {
        "メーカー割り当て（固有）"
    }
}

/// Where a device's MAC address came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum MacSource {
    Arp,
    Netbios,
    Airplay,
    Eui64,
    Upnp,
    Dhcp,
}

impl MacSource {
    /// Reliability order, most reliable first: a MAC from a later source never replaces an earlier one.
    pub const RANK: [MacSource; 6] = [
        MacSource::Arp,
        MacSource::Dhcp,
        MacSource::Netbios,
        MacSource::Airplay,
        MacSource::Upnp,
        MacSource::Eui64,
    ];

    pub fn rank(self) -> usize {
        Self::RANK
            .iter()
            .position(|s| *s == self)
            .unwrap_or(usize::MAX)
    }

    pub fn label(self) -> &'static str {
        match self {
            MacSource::Arp => "ARP",
            MacSource::Netbios => "NetBIOS",
            MacSource::Airplay => "AirPlay (Bonjour)",
            MacSource::Eui64 => "IPv6 アドレス (EUI-64)",
            MacSource::Upnp => "UPnP",
            MacSource::Dhcp => "DHCP",
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalizes_unpadded_bytes_and_rejects_placeholders() {
        assert_eq!(
            normalize("2:0:5e:a:b:C").as_deref(),
            Some("02:00:5e:0a:0b:0c")
        );
        assert_eq!(normalize("00:00:00:00:00:00"), None);
        assert_eq!(normalize("02:00:00:00:00:00"), None);
        assert_eq!(normalize("02:00:5e:0a:0b"), None);
        assert_eq!(normalize("zz:00:5e:0a:0b:0c"), None);
    }

    #[test]
    fn parses_common_notations() {
        assert_eq!(
            parse("00-00-5E-00-53-01").as_deref(),
            Some("00:00:5e:00:53:01")
        );
        assert_eq!(parse("00005E005301").as_deref(), Some("00:00:5e:00:53:01"));
        assert_eq!(
            parse(" 00:00:5e:00:53:01 ").as_deref(),
            Some("00:00:5e:00:53:01")
        );
        assert_eq!(parse("00005E00530"), None);
        assert_eq!(parse("not a mac"), None);
        assert_eq!(parse("000000000000"), None);
    }

    #[test]
    fn extracts_mac_from_eui64_addresses() {
        assert_eq!(
            from_eui64("fe80::200:5eff:fe00:5301").as_deref(),
            Some("00:00:5e:00:53:01")
        );
        assert_eq!(
            from_eui64("2001:db8::0200:5eff:fe00:5301%en0").as_deref(),
            Some("00:00:5e:00:53:01")
        );
        // Privacy address: no ff:fe in the middle.
        assert_eq!(from_eui64("2001:db8::8c1a:2b3c:4d5e:6f70"), None);
        assert_eq!(from_eui64("192.0.2.1"), None);
    }

    #[test]
    fn tells_randomized_from_assigned() {
        assert!(is_randomized("02:00:5e:0a:0b:0c"));
        assert!(is_randomized("da:a1:19:00:00:01"));
        assert!(!is_randomized("00:00:5e:00:53:01"));
        assert!(!is_randomized("9c:76:0e:43:7b:e9"));
    }
}
