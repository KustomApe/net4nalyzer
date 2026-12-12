//! How each attached network got its addresses: the DHCP lease (IPv4) and the router advertisement /
//! DHCPv6 (IPv6), read from `ipconfig getsummary <interface>` (no special permission needed).

use crate::info::LocalNetwork;
use net4nalyzer_common::cmd;
use serde::{Deserialize, Serialize};
use std::time::Duration;

/// A DHCP option the server sent that has no dedicated field.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DhcpOption {
    /// Raw option name from `ipconfig`, e.g. `domain_search`.
    pub name: String,
    /// English label, e.g. "Search domains" (the raw name when unknown).
    pub label: String,
    pub value: String,
}

#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
pub struct AddressConfig {
    pub interface: String,
    /// e.g. "Wi-Fi (en1)".
    pub label: String,

    // IPv4
    /// "DHCP", "Manual", "BOOTP" or "LinkLocal".
    pub method: Option<String>,
    /// e.g. "BOUND".
    pub dhcp_state: Option<String>,
    pub dhcp_server: Option<String>,
    /// Unix time (local-time strings from ipconfig converted).
    pub lease_start: Option<f64>,
    pub lease_expiry: Option<f64>,
    pub lease_seconds: Option<u64>,
    pub subnet_mask: Option<String>,
    pub router: Option<String>,
    pub router_arp_verified: Option<bool>,
    pub dns_servers: Vec<String>,
    pub domain_name: Option<String>,
    pub other_options: Vec<DhcpOption>,

    // IPv6
    /// "Automatic", "Manual" or "LinkLocal".
    pub v6_method: Option<String>,
    /// "Stateless" / "Stateful" when DHCPv6 is in use.
    pub dhcpv6_mode: Option<String>,
    /// Link-local address of the router that sent the advertisement.
    pub ra_router: Option<String>,
    /// The advertising router's real MAC (visible even where macOS hides the ARP table). Look up its
    /// vendor with the OUI table in the devices crate.
    pub ra_router_mac: Option<String>,
    pub ra_lifetime: Option<u64>,
    /// RA flags without brackets, e.g. "other" or "managed other".
    pub ra_flags: Option<String>,
    pub prefixes: Vec<String>,
    pub v6_dns: Vec<String>,
    /// DHCPv6 server's DUID link-layer address (usually the router's MAC too).
    pub dhcpv6_server_mac: Option<String>,
    /// This Mac's hardware address as sent in its DHCP request (`chaddr`): the real one, not the masked 02:00:….
    pub client_mac: Option<String>,
}

impl AddressConfig {
    /// English description of the IPv4 method.
    pub fn method_label(&self) -> Option<String> {
        Some(match self.method.as_deref()? {
            "DHCP" => "DHCP (automatic)".to_owned(),
            "Manual" => "Manual".to_owned(),
            "BOOTP" => "BOOTP".to_owned(),
            "LinkLocal" => "Link-local only (no DHCP reply)".to_owned(),
            other => other.to_owned(),
        })
    }

    /// English description of the IPv6 method.
    pub fn v6_method_label(&self) -> Option<String> {
        Some(match self.v6_method.as_deref()? {
            "Automatic" => {
                let mut s = "Automatic (SLAAC)".to_owned();
                if let Some(mode) = &self.dhcpv6_mode {
                    let mode = if mode == "Stateless" {
                        "stateless"
                    } else {
                        mode
                    };
                    s += &format!(" + DHCPv6 {mode}");
                }
                s
            }
            "Manual" => "Manual".to_owned(),
            "LinkLocal" => "Link-local only".to_owned(),
            other => other.to_owned(),
        })
    }

    pub fn has_ipv6_info(&self) -> bool {
        self.v6_method.is_some() || self.ra_router.is_some() || !self.prefixes.is_empty()
    }

    /// The MAC to look a router vendor up with: the RA source, else the DHCPv6 server's.
    pub fn router_mac(&self) -> Option<&str> {
        self.ra_router_mac
            .as_deref()
            .or(self.dhcpv6_server_mac.as_deref())
    }
}

/// Reads and parses `ipconfig getsummary` for each network. Networks it fails on are skipped. Fast (ms).
pub fn load(networks: &[LocalNetwork]) -> Vec<AddressConfig> {
    networks
        .iter()
        .filter_map(|n| {
            let text = cmd::stdout(
                "/usr/sbin/ipconfig",
                &["getsummary", &n.interface],
                Duration::from_secs(3),
            )?;
            Some(parse(&text, &n.interface, &n.label()))
        })
        .collect()
}

fn value<'a>(line: &'a str, key: &str) -> Option<&'a str> {
    line.trim()
        .strip_prefix(key)?
        .strip_prefix(" : ")
        .map(str::trim)
}

/// `MM/dd/yyyy HH:mm:ss` in local time -> Unix seconds.
pub fn parse_lease_time(s: &str) -> Option<f64> {
    let (date, time) = s.split_once(' ')?;
    let d: Vec<i32> = date
        .split('/')
        .map(|p| p.parse().ok())
        .collect::<Option<_>>()?;
    let t: Vec<i32> = time
        .split(':')
        .map(|p| p.parse().ok())
        .collect::<Option<_>>()?;
    if d.len() != 3 || t.len() != 3 {
        return None;
    }
    // SAFETY: tm is plain old data; all-zero is valid.
    let mut tm: libc::tm = unsafe { std::mem::zeroed() };
    tm.tm_mon = d[0] - 1;
    tm.tm_mday = d[1];
    tm.tm_year = d[2] - 1900;
    tm.tm_hour = t[0];
    tm.tm_min = t[1];
    tm.tm_sec = t[2];
    tm.tm_isdst = -1;
    // SAFETY: mktime only reads/normalizes the tm we own.
    let secs = unsafe { libc::mktime(&mut tm) };
    (secs != -1).then_some(secs as f64)
}

/// Zero-pads `a:b:c:d:e:f` and lowercases it; `None` unless it is a real 6-byte address
/// (all-zero and the masked `02:00:00:00:00:00` are rejected).
pub fn normalize_mac(s: &str) -> Option<String> {
    let parts: Vec<&str> = s.split(':').collect();
    if parts.len() != 6
        || !parts
            .iter()
            .all(|p| !p.is_empty() && p.len() <= 2 && u8::from_str_radix(p, 16).is_ok())
    {
        return None;
    }
    let mac = parts
        .iter()
        .map(|p| format!("{:0>2}", p.to_lowercase()))
        .collect::<Vec<_>>()
        .join(":");
    (mac != "00:00:00:00:00:00" && mac != "02:00:00:00:00:00").then_some(mac)
}

fn number(s: &str) -> Option<u64> {
    match s.strip_prefix("0x") {
        Some(hex) => u64::from_str_radix(hex, 16).ok(),
        None => s.parse().ok(),
    }
}

/// Splits `name (type): value`; the name must be `[a-z_0-9]+`.
fn dhcp_option(line: &str) -> Option<(&str, &str)> {
    let t = line.trim_start();
    let (name, rest) = t.split_once(" (")?;
    if name.is_empty()
        || !name
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_')
    {
        return None;
    }
    let (ty, value) = rest.split_once("):")?;
    if ty.is_empty()
        || !ty
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_')
    {
        return None;
    }
    Some((name, value.trim()))
}

fn option_label(name: &str) -> &str {
    match name {
        "domain_search" => "Search domains",
        "ntp_servers" | "network_time_protocol_servers" => "NTP servers",
        "host_name" => "Host name",
        "broadcast_address" => "Broadcast",
        "interface_mtu" => "MTU",
        "proxy_auto_discovery_url" => "Proxy auto-config (WPAD)",
        "classless_static_route" => "Static routes",
        "netbios_name_servers" => "WINS servers",
        "vendor_specific" => "Vendor specific",
        "time_offset" => "Time offset",
        "captive_portal_url" => "Captive portal",
        other => other,
    }
}

/// First `addr/len` token (hex digits and colons, slash, digits) in `s`.
fn find_prefix(s: &str) -> Option<String> {
    let slash = s.find('/')?;
    let head = &s[..slash];
    let start = head
        .rfind(|c: char| !(c.is_ascii_hexdigit() || c == ':'))
        .map_or(0, |i| i + 1);
    let tail = &s[slash + 1..];
    let len_end = tail
        .find(|c: char| !c.is_ascii_digit())
        .unwrap_or(tail.len());
    if start == slash || len_end == 0 {
        return None;
    }
    Some(format!("{}/{}", &head[start..], &tail[..len_end]))
}

/// Parses the output of `ipconfig getsummary <interface>`.
pub fn parse(text: &str, interface: &str, label: &str) -> AddressConfig {
    let mut c = AddressConfig {
        interface: interface.to_owned(),
        label: label.to_owned(),
        ..Default::default()
    };
    let lines: Vec<&str> = text.lines().collect();
    // The summary lists the IPv4 services first, then "IPv6 : <array>".
    let v6_start = lines
        .iter()
        .position(|l| l.trim().starts_with("IPv6 : "))
        .unwrap_or(lines.len());
    let (v4, v6) = lines.split_at(v6_start);

    for line in v4 {
        if c.method.is_none() {
            c.method = value(line, "ConfigMethod").map(str::to_owned);
        }
        if let Some(v) = value(line, "LeaseStartTime") {
            c.lease_start = parse_lease_time(v);
        }
        if let Some(v) = value(line, "LeaseExpirationTime") {
            c.lease_expiry = parse_lease_time(v);
        }
        if c.dhcp_state.is_none() {
            c.dhcp_state = value(line, "State").map(str::to_owned);
        }
        if c.router.is_none() {
            c.router = value(line, "Router").map(str::to_owned);
        }
        if let Some(v) = value(line, "RouterARPVerified") {
            c.router_arp_verified = Some(v == "TRUE");
        }
        let t = line.trim();
        if c.client_mac.is_none()
            && let Some(mac) = t.strip_prefix("chaddr = ")
        {
            c.client_mac = normalize_mac(mac);
        }
        let Some((name, raw)) = dhcp_option(line) else {
            continue;
        };
        let list: Vec<String> = raw
            .trim_matches(|c| c == '{' || c == '}')
            .split(',')
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty())
            .collect();
        match name {
            "dhcp_message_type" | "end" | "renewal_t1_time_value" | "rebinding_t2_time_value" => {}
            "subnet_mask" => c.subnet_mask = c.subnet_mask.take().or_else(|| Some(raw.to_owned())),
            "router" => {
                if c.router.is_none() {
                    c.router = list.first().cloned();
                }
            }
            "domain_name_server" => c.dns_servers = list,
            "server_identifier" => c.dhcp_server = Some(raw.to_owned()),
            "lease_time" => c.lease_seconds = number(raw),
            "domain_name" => c.domain_name = Some(raw.to_owned()),
            _ => c.other_options.push(DhcpOption {
                name: name.to_owned(),
                label: option_label(name).to_owned(),
                value: list.join(", "),
            }),
        }
    }
    if c.lease_expiry.is_none()
        && let (Some(start), Some(secs)) = (c.lease_start, c.lease_seconds)
    {
        c.lease_expiry = Some(start + secs as f64);
    }

    for line in v6 {
        let t = line.trim();
        if c.v6_method.is_none() {
            c.v6_method = value(line, "ConfigMethod").map(str::to_owned);
        }
        if let Some(v) = value(line, "Mode") {
            c.dhcpv6_mode = Some(v.to_owned());
        }
        if let Some(v) = value(line, "RouterAdvertisement") {
            // "from fe80::1, length 56, hop limit 64, lifetime 1800s, …, flags 0x40=[ other ], pref=medium"
            let parts: Vec<&str> = v.split(", ").collect();
            c.ra_router = parts.first().map(|p| p.replace("from ", ""));
            c.ra_lifetime = parts
                .iter()
                .find_map(|p| p.strip_prefix("lifetime "))
                .and_then(|l| l.trim_end_matches('s').parse().ok());
            if let (Some(a), Some(b)) = (v.find('['), v.find(']'))
                && a < b
            {
                let flags = v[a + 1..b].trim();
                c.ra_flags = (!flags.is_empty()).then(|| flags.to_owned());
            }
        }
        if t.starts_with("source link-address option")
            && let Some(mac) = t.split(' ').next_back()
        {
            c.ra_router_mac = normalize_mac(mac);
        }
        if t.starts_with("prefix info option")
            && let Some(p) = find_prefix(t)
            && !c.prefixes.contains(&p)
        {
            c.prefixes.push(p);
        }
        if t.starts_with("DNS_SERVERS")
            && let Some((_, rest)) = t.split_once(": ")
        {
            c.v6_dns = rest
                .split(' ')
                .filter(|s| !s.is_empty())
                .map(str::to_owned)
                .collect();
        }
        if t.starts_with("rdnss option")
            && let Some((_, rest)) = t.split_once("): ")
        {
            for a in rest.split([' ', ',']).filter(|a| a.contains(':')) {
                if !c.v6_dns.iter().any(|d| d == a) {
                    c.v6_dns.push(a.to_owned());
                }
            }
        }
        if t.starts_with("SERVERID")
            && let Some((_, rest)) = t.split_once("Addr ")
        {
            c.dhcpv6_server_mac = normalize_mac(rest.trim());
        }
    }
    c
}

#[cfg(test)]
mod tests {
    use super::*;

    // Real `ipconfig getsummary en0` output, anonymized (RFC 5737 / 3849 / 7042 documentation values).
    const SAMPLE: &str = "<dictionary> {
  IPv4 : <array> {
    0 : <dictionary> {
      Addresses : <array> {
        0 : 192.0.2.2
      }
      ChildServiceID : LINKLOCAL-en0
      ConfigMethod : DHCP
      DHCP : <dictionary> {
        LeaseExpirationTime : 12/13/2026 23:21:34
        LeaseStartTime : 12/12/2026 23:21:34
        Packet : op = BOOTREPLY
htype = 1
flags = 0x0
hlen = 6
hops = 0
xid = 0x518b8d34
secs = 0
ciaddr = 192.0.2.2
yiaddr = 192.0.2.2
siaddr = 0.0.0.0
giaddr = 0.0.0.0
chaddr = 0:0:5e:0:53:aa
sname = 
file = 
options:
Options count is 9
dhcp_message_type (uint8): ACK 0x5
subnet_mask (ip): 255.255.255.0
router (ip_mult): {192.0.2.1}
domain_name_server (ip_mult): {192.0.2.1, 192.0.2.53}
server_identifier (ip): 192.0.2.1
lease_time (uint32): 0x15180
domain_search (dns_namelist): {example.test}
ntp_servers (ip_mult): {192.0.2.123}
end (none): 

        State : BOUND
      }
      IsPublished : TRUE
      Router : 192.0.2.1
      RouterARPVerified : TRUE
      ServiceID : A7E08CA5-FD44-4BA4-B0F0-F0213025924D
    }
    1 : <dictionary> {
      ConfigMethod : LinkLocal
      ServiceID : LINKLOCAL-en0
    }
  }
  IPv6 : <array> {
    0 : <dictionary> {
      ConfigMethod : Automatic
      DHCPv6 : <dictionary> {
        Mode : Stateless
        Packet : DHCPv6 REPLY (7) Transaction ID 0xe11052 Length 64
Options[4] = {
  CLIENTID (1) Length 14: DUID LLT HW 1 Time 728643183 Addr 0:0:5e:0:53:aa
  SERVERID (2) Length 10: DUID LL HW 6 Addr 0:0:5e:0:53:1
  DNS_SERVERS (23) Length 16: 2001:db8::53
  <unknown> (32) Length 4:  Data 00 01 51 80
}

        State : InformComplete
      }
      RTADV : <dictionary> {
        RouterAdvertisement : from fe80::1, length 56, hop limit 64, lifetime 1800s, reachable 0ms, retransmit 0ms, flags 0x40=[ other ], pref=medium
\tsource link-address option (1), length 8 (1): 0:0:5e:0:53:1
\tprefix info option (3), length 32 (4):  2001:db8:0:1::/64, flags [ onlink auto ], valid time 55219s, pref. time 55219s
\trdnss option (25), length 24 (3): 2001:db8::53, lifetime 1800s

        State : Acquired
      }
    }
  }
  InterfaceType : Ethernet
}
";

    #[test]
    fn parses_ipv4_lease() {
        let c = parse(SAMPLE, "en0", "Wired (en0)");
        assert_eq!(c.method.as_deref(), Some("DHCP"));
        assert_eq!(c.method_label().as_deref(), Some("DHCP (automatic)"));
        assert_eq!(c.dhcp_state.as_deref(), Some("BOUND"));
        assert_eq!(c.dhcp_server.as_deref(), Some("192.0.2.1"));
        assert_eq!(c.subnet_mask.as_deref(), Some("255.255.255.0"));
        assert_eq!(c.router.as_deref(), Some("192.0.2.1"));
        assert_eq!(c.router_arp_verified, Some(true));
        assert_eq!(c.dns_servers, ["192.0.2.1", "192.0.2.53"]);
        assert_eq!(c.lease_seconds, Some(86400));
        assert_eq!(c.client_mac.as_deref(), Some("00:00:5e:00:53:aa"));
        let (start, end) = (c.lease_start.unwrap(), c.lease_expiry.unwrap());
        assert_eq!(end - start, 86400.0);
        let labels: Vec<_> = c
            .other_options
            .iter()
            .map(|o| (o.label.as_str(), o.value.as_str()))
            .collect();
        assert_eq!(
            labels,
            [
                ("Search domains", "example.test"),
                ("NTP servers", "192.0.2.123")
            ]
        );
    }

    #[test]
    fn parses_ipv6_advertisement() {
        let c = parse(SAMPLE, "en0", "Wired (en0)");
        assert!(c.has_ipv6_info());
        assert_eq!(c.v6_method.as_deref(), Some("Automatic"));
        assert_eq!(
            c.v6_method_label().as_deref(),
            Some("Automatic (SLAAC) + DHCPv6 stateless")
        );
        assert_eq!(c.ra_router.as_deref(), Some("fe80::1"));
        assert_eq!(c.ra_lifetime, Some(1800));
        assert_eq!(c.ra_flags.as_deref(), Some("other"));
        assert_eq!(c.ra_router_mac.as_deref(), Some("00:00:5e:00:53:01"));
        assert_eq!(c.dhcpv6_server_mac.as_deref(), Some("00:00:5e:00:53:01"));
        assert_eq!(c.router_mac(), Some("00:00:5e:00:53:01"));
        assert_eq!(c.prefixes, ["2001:db8:0:1::/64"]);
        assert_eq!(c.v6_dns, ["2001:db8::53"]);
    }

    #[test]
    fn helpers() {
        assert_eq!(
            normalize_mac("9c:76:e:43:7b:E9").as_deref(),
            Some("9c:76:0e:43:7b:e9")
        );
        assert_eq!(normalize_mac("02:00:00:00:00:00"), None);
        assert_eq!(normalize_mac("0:0:0:0:0:0"), None);
        assert_eq!(normalize_mac("1:2:3"), None);
        assert_eq!(normalize_mac("zz:2:3:4:5:6"), None);
        assert_eq!(number("0x1c20"), Some(7200));
        assert_eq!(
            find_prefix("x (3):  240d:f:44d:ca00::/64, flags"),
            Some("240d:f:44d:ca00::/64".into())
        );
        assert_eq!(find_prefix("no slash"), None);
        assert!(parse_lease_time("12/13/2026 23:21:34").is_some());
        assert_eq!(parse_lease_time("garbage"), None);
        assert_eq!(parse("", "en9", "x").method, None);
    }

    #[test]
    #[ignore = "reads ipconfig for en0"]
    fn live_summary() {
        let text = cmd::stdout(
            "/usr/sbin/ipconfig",
            &["getsummary", "en0"],
            Duration::from_secs(3),
        )
        .unwrap();
        println!("{:#?}", parse(&text, "en0", "en0"));
    }
}
