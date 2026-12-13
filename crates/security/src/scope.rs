//! Where an address is, and what well-known ports mean.

use serde::{Deserialize, Serialize};

/// Where an address is: this Mac, the local network (or a VPN range), or the internet.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum AddressScope {
    Loopback,
    Local,
    Internet,
}

impl AddressScope {
    /// Japanese label shown in the UI.
    pub fn label(self) -> &'static str {
        match self {
            AddressScope::Loopback => "この Mac 内",
            AddressScope::Local => "LAN / VPN",
            AddressScope::Internet => "インターネット",
        }
    }

    /// For sorting: the most exposed first (internet, then LAN, then loopback).
    pub fn sort_rank(self) -> u8 {
        match self {
            AddressScope::Internet => 0,
            AddressScope::Local => 1,
            AddressScope::Loopback => 2,
        }
    }

    /// Classifies an IPv4/IPv6 address (or `*`, `localhost`).
    pub fn of(address: &str) -> AddressScope {
        let a = address.to_lowercase();
        if a == "*" || a.starts_with("127.") || a == "::1" || a == "localhost" {
            return AddressScope::Loopback;
        }
        if a.contains(':') {
            // IPv6: link-local, unique-local, IPv4-mapped private.
            if a.starts_with("fe80") || a.starts_with("fc") || a.starts_with("fd") {
                return AddressScope::Local;
            }
            if let Some(rest) = a.strip_prefix("::ffff:") {
                return AddressScope::of(rest);
            }
            return AddressScope::Internet;
        }
        let parts: Vec<u32> = a.split('.').filter_map(|p| p.parse().ok()).collect();
        if parts.len() != 4 {
            return AddressScope::Internet;
        }
        match (parts[0], parts[1]) {
            (10, _) | (192, 168) | (169, 254) => AddressScope::Local,
            (172, 16..=31) => AddressScope::Local,
            (100, 64..=127) => AddressScope::Local, // CGNAT, also Tailscale
            (first, _) if first >= 224 => AddressScope::Local, // multicast / broadcast
            _ => AddressScope::Internet,
        }
    }
}

/// Remote-access and file-sharing ports: an inbound connection here means someone is using this Mac.
pub fn remote_access_name(port: u16) -> Option<&'static str> {
    Some(match port {
        22 => "SSH (リモートログイン)",
        5900 => "画面共有 (VNC)",
        3283 => "リモートマネジメント (ARD)",
        445 => "ファイル共有 (SMB)",
        548 => "ファイル共有 (AFP)",
        3031 => "リモート Apple イベント",
        3389 => "リモートデスクトップ (RDP)",
        5938 => "TeamViewer",
        7070 | 6568 => "AnyDesk",
        21 => "FTP",
        23 => "Telnet",
        _ => return None,
    })
}

/// Ports commonly used by backdoors, botnets and anonymizers.
pub fn suspicious_name(port: u16) -> Option<&'static str> {
    Some(match port {
        23 => "Telnet",
        1337 | 31337 | 20000 => "バックドアでよく使われるポート",
        4444 => "Metasploit 既定のポート",
        5555 => "ADB / バックドア",
        6666 | 6667 | 6697 => "IRC (ボットネット)",
        9001 | 9030 => "Tor",
        9050 => "Tor (SOCKS)",
        9150 => "Tor Browser",
        12345 => "NetBus",
        _ => return None,
    })
}

fn common_name(port: u16) -> Option<&'static str> {
    Some(match port {
        53 => "DNS",
        67 | 68 => "DHCP",
        80 => "HTTP",
        88 => "Kerberos",
        123 => "NTP",
        137 | 138 => "NetBIOS",
        443 => "HTTPS",
        993 => "IMAPS",
        465 => "SMTPS",
        587 => "SMTP",
        631 => "印刷 (IPP)",
        1900 => "UPnP (SSDP)",
        3306 => "MySQL",
        5000 => "AirPlay / コントロールセンター",
        5223 => "Apple プッシュ通知",
        5353 => "Bonjour (mDNS)",
        5432 => "PostgreSQL",
        6379 => "Redis",
        7000 => "AirPlay",
        8080 => "HTTP (代替)",
        8443 => "HTTPS (代替)",
        9877 => "Net4nalyzer のメトリクス (Prometheus)",
        27017 => "MongoDB",
        49152 => "AirDrop / 連携機能 (rapportd)",
        _ => return None,
    })
}

/// Name of the service usually on `port` (remote access first, then common, then suspicious).
pub fn port_name(port: u16) -> Option<&'static str> {
    remote_access_name(port)
        .or_else(|| common_name(port))
        .or_else(|| suspicious_name(port))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classifies_addresses() {
        use AddressScope::*;
        for (a, s) in [
            ("127.0.0.1", Loopback),
            ("::1", Loopback),
            ("*", Loopback),
            ("192.168.1.2", Local),
            ("10.1.2.3", Local),
            ("172.20.0.1", Local),
            ("172.32.0.1", Internet),
            ("100.100.100.100", Local),
            ("169.254.1.1", Local),
            ("224.0.0.251", Local),
            ("203.0.113.9", Internet),
            ("fe80::1", Local),
            ("fd7a:115c:a1e0::53", Local),
            ("::ffff:192.168.1.5", Local),
            ("2001:db8::1", Internet),
            ("garbage", Internet),
        ] {
            assert_eq!(AddressScope::of(a), s, "{a}");
        }
    }

    #[test]
    fn names_ports() {
        assert_eq!(port_name(22), Some("SSH (リモートログイン)"));
        assert_eq!(port_name(443), Some("HTTPS"));
        assert_eq!(port_name(9050), Some("Tor (SOCKS)"));
        assert_eq!(port_name(1), None);
    }
}
