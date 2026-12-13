//! Active identification probes for devices that don't announce themselves over Bonjour
//! (`Monitors/DeviceProbe.swift`): unicast mDNS reverse lookup, NetBIOS node status, UPnP/SSDP
//! descriptions, open ports, the TLS certificate and the web page title.
//!
//! Everything here is blocking and each call has its own short deadline (about 1 to 5 seconds).

use crate::sys;
use net4nalyzer_common::cmd;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::time::Duration;

/// Ports whose being open says a lot about what a device is.
pub const PROBE_PORTS: [u16; 14] = [
    62078, 7000, 8008, 8009, 9100, 631, 445, 3389, 554, 22, 80, 443, 1883, 8080,
];

/// What the UPnP device description told us.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct UpnpInfo {
    pub friendly_name: Option<String>,
    pub manufacturer: Option<String>,
    pub model_name: Option<String>,
    pub model_number: Option<String>,
    pub device_type: Option<String>,
    /// A MAC address stated in the description (`<macAddress>`, or a serial number that is one).
    pub mac_address: Option<String>,
}

impl UpnpInfo {
    /// Friendly name, unless it is a generic placeholder ("UPNP IGD", "WFADevice"…); then maker + model.
    pub fn display_name(&self) -> Option<String> {
        let product = [self.manufacturer.as_deref(), self.model_name.as_deref()]
            .into_iter()
            .flatten()
            .collect::<Vec<_>>()
            .join(" ");
        if let Some(f) = &self.friendly_name {
            let lower = f.to_lowercase();
            let generic = [
                "upnp",
                "igd",
                "wfadevice",
                "gateway",
                "router",
                "mediaserver",
            ]
            .iter()
            .any(|g| lower.contains(g));
            if !generic && self.model_name.as_ref() != Some(f) {
                return Some(f.clone());
            }
        }
        if product.is_empty() {
            self.friendly_name.clone()
        } else {
            Some(product)
        }
    }
}

/// A TLS server certificate, summarized.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TlsCertificate {
    /// Distinguished name as printed by openssl, e.g. "C=US, O=Example, CN=router.example".
    pub subject: String,
    pub issuer: String,
    /// "Dec 31 19:20:01 2025 GMT"
    pub not_before: Option<String>,
    pub not_after: Option<String>,
    /// `not_after` as a Unix timestamp.
    pub not_after_unix: Option<f64>,
    /// The subject's common name.
    pub common_name: Option<String>,
}

impl TlsCertificate {
    /// A short name for the device: the common name, else the organization, else the whole subject.
    pub fn short_name(&self) -> String {
        self.common_name
            .clone()
            .or_else(|| dn_field(&self.subject, "O"))
            .unwrap_or_else(|| self.subject.clone())
    }

    /// Self-signed: subject and issuer are the same (typical for home devices).
    pub fn is_self_signed(&self) -> bool {
        self.subject == self.issuer
    }

    /// Whole days until expiry (negative once expired), relative to `now` (Unix seconds).
    pub fn days_left(&self, now: f64) -> Option<i64> {
        self.not_after_unix
            .map(|t| ((t - now) / 86_400.0).floor() as i64)
    }
}

/// What the active probes learned about one device.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct ProbeResult {
    pub mdns_name: Option<String>,
    pub netbios_name: Option<String>,
    /// The adapter address NetBIOS reports with its names (often the real MAC).
    pub netbios_mac: Option<String>,
    pub upnp: Option<UpnpInfo>,
    pub open_ports: Vec<u16>,
    pub tls_name: Option<String>,
    pub http_title: Option<String>,
}

/// Runs every per-device probe (mDNS, NetBIOS and the port check in parallel, then TLS and the
/// web page when 443 / 80 are open). About 1.5 to 8 seconds.
pub fn probe(ip: &str, upnp: Option<UpnpInfo>) -> ProbeResult {
    let (mut mdns, mut netbios, mut open) = (None, (None, None), Vec::new());
    std::thread::scope(|s| {
        let m = s.spawn(|| mdns_reverse(ip));
        let n = s.spawn(|| netbios_status(ip));
        let p = s.spawn(|| sys::open_ports(ip, &PROBE_PORTS, Duration::from_millis(1200)));
        mdns = m.join().unwrap_or(None);
        netbios = n.join().unwrap_or((None, None));
        open = p.join().unwrap_or_default();
    });
    let mut r = ProbeResult {
        mdns_name: mdns,
        netbios_name: netbios.0,
        netbios_mac: netbios.1,
        upnp,
        open_ports: open,
        ..Default::default()
    };
    std::thread::scope(|s| {
        let tls = r
            .open_ports
            .contains(&443)
            .then(|| s.spawn(|| tls_certificate(ip, 443)));
        let title = r
            .open_ports
            .contains(&80)
            .then(|| s.spawn(|| http_title(ip, 80)));
        r.tls_name = tls
            .and_then(|h| h.join().ok().flatten())
            .map(|c| c.short_name());
        r.http_title = title.and_then(|h| h.join().ok().flatten());
    });
    r
}

// ---------------------------------------------------------------------------------------------
// DNS wire helpers and unicast mDNS reverse lookup
// ---------------------------------------------------------------------------------------------

/// DNS name → wire labels ("a.b" → 1 a 1 b 0).
pub fn dns_encode_name(name: &str) -> Vec<u8> {
    let mut out = Vec::new();
    for label in name.split('.').filter(|l| !l.is_empty()) {
        out.push(label.len().min(63) as u8);
        out.extend_from_slice(&label.as_bytes()[..label.len().min(63)]);
    }
    out.push(0);
    out
}

/// Reads a possibly compressed name at `offset`; returns the name and the offset just past it.
pub fn dns_read_name(m: &[u8], offset: usize) -> Option<(String, usize)> {
    let mut labels: Vec<String> = Vec::new();
    let mut pos = offset;
    let mut end = None;
    let mut jumps = 0;
    while pos < m.len() {
        let len = m[pos] as usize;
        if len == 0 {
            pos += 1;
            break;
        }
        if len & 0xC0 == 0xC0 {
            if pos + 1 >= m.len() || jumps >= 16 {
                return None;
            }
            end.get_or_insert(pos + 2);
            pos = (len & 0x3F) << 8 | m[pos + 1] as usize;
            jumps += 1;
            continue;
        }
        if pos + 1 + len > m.len() {
            return None;
        }
        labels.push(String::from_utf8_lossy(&m[pos + 1..pos + 1 + len]).into_owned());
        pos += 1 + len;
    }
    Some((labels.join("."), end.unwrap_or(pos)))
}

/// The rdata name of the first PTR answer in a DNS response.
pub fn dns_first_ptr_answer(m: &[u8]) -> Option<String> {
    if m.len() <= 12 {
        return None;
    }
    let qd = (m[4] as usize) << 8 | m[5] as usize;
    let an = (m[6] as usize) << 8 | m[7] as usize;
    if an == 0 {
        return None;
    }
    let mut pos = 12;
    for _ in 0..qd {
        pos = dns_read_name(m, pos)?.1 + 4;
    }
    let after_name = dns_read_name(m, pos)?.1;
    if after_name + 10 > m.len() {
        return None;
    }
    let rtype = (m[after_name] as usize) << 8 | m[after_name + 1] as usize;
    if rtype != 12 {
        return None;
    }
    dns_read_name(m, after_name + 10).map(|(n, _)| n)
}

/// The PTR query for `ip`'s reverse name, as sent to port 5353.
pub fn mdns_reverse_query(ip: &str) -> Option<Vec<u8>> {
    let octets: Vec<&str> = ip.split('.').collect();
    if octets.len() != 4 {
        return None;
    }
    let qname = format!(
        "{}.in-addr.arpa",
        octets.iter().rev().copied().collect::<Vec<_>>().join(".")
    );
    let mut packet = vec![0x12, 0x34, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0];
    packet.extend(dns_encode_name(&qname));
    packet.extend([0, 12, 0, 1]); // PTR, IN
    Some(packet)
}

/// Unicast mDNS reverse lookup (works for many devices that ignore regular DNS). Waits up to 1 s.
pub fn mdns_reverse(ip: &str) -> Option<String> {
    let reply = sys::udp_exchange(&mdns_reverse_query(ip)?, ip, 5353, Duration::from_secs(1))?;
    let name = dns_first_ptr_answer(&reply)?;
    Some(
        name.trim_end_matches('.')
            .trim_end_matches(".local")
            .to_owned(),
    )
}

// ---------------------------------------------------------------------------------------------
// NetBIOS node status (Windows, Samba, NAS, some printers)
// ---------------------------------------------------------------------------------------------

/// The NBSTAT query for the wildcard name "*".
pub fn netbios_query() -> Vec<u8> {
    let mut packet: Vec<u8> = vec![0x56, 0x78, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0x20];
    let star: Vec<u8> = std::iter::once(0x2A)
        .chain(std::iter::repeat_n(0, 15))
        .collect();
    for b in star {
        packet.extend([0x41 + (b >> 4), 0x41 + (b & 0x0F)]);
    }
    packet.extend([0, 0, 0x21, 0, 1]); // NBSTAT, IN
    packet
}

/// Parses a node status response: the machine name (first unique name with suffix 0x00) and the
/// adapter MAC that follows the names (Samba reports zeros, which come back as `None`).
pub fn parse_netbios_status(r: &[u8]) -> (Option<String>, Option<String>) {
    if r.len() <= 57 {
        return (None, None);
    }
    let count = r[56] as usize;
    let mut found = None;
    for i in 0..count {
        let off = 57 + i * 18;
        if off + 18 > r.len() {
            break;
        }
        let name: String = r[off..off + 15]
            .iter()
            .map(|&b| if b.is_ascii() { b as char } else { '?' })
            .collect::<String>()
            .trim()
            .to_owned();
        let suffix = r[off + 15];
        let is_group = r[off + 16] & 0x80 != 0;
        if found.is_none() && suffix == 0 && !is_group && !name.is_empty() {
            found = Some(name);
        }
    }
    let mac_off = 57 + count * 18;
    let mac = (mac_off + 6 <= r.len())
        .then(|| {
            r[mac_off..mac_off + 6]
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect::<Vec<_>>()
                .join(":")
        })
        .and_then(|m| crate::mac::normalize(&m));
    (found, mac)
}

/// Asks `ip` for its NetBIOS names (UDP 137). Waits up to 1 s.
pub fn netbios_status(ip: &str) -> (Option<String>, Option<String>) {
    match sys::udp_exchange(&netbios_query(), ip, 137, Duration::from_secs(1)) {
        Some(r) => parse_netbios_status(&r),
        None => (None, None),
    }
}

// ---------------------------------------------------------------------------------------------
// UPnP / SSDP (routers, TVs, game consoles, media servers, NAS)
// ---------------------------------------------------------------------------------------------

const SSDP_SEARCH: &str = "M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\nMAN: \"ssdp:discover\"\r\nMX: 2\r\nST: ssdp:all\r\n\r\n";

/// The `LOCATION:` header of an SSDP response.
pub fn parse_ssdp_location(response: &str) -> Option<String> {
    response.lines().find_map(|l| {
        let (k, v) = l.split_once(':')?;
        k.trim()
            .eq_ignore_ascii_case("location")
            .then(|| v.trim().to_owned())
    })
}

/// Splits "http://192.0.2.1:49152/rootDesc.xml" into (host, port, path).
pub fn parse_http_url(url: &str) -> Option<(String, u16, String)> {
    let rest = url.strip_prefix("http://")?;
    let (authority, path) = match rest.find('/') {
        Some(i) => (&rest[..i], &rest[i..]),
        None => (rest, "/"),
    };
    let (host, port) = match authority.rsplit_once(':') {
        Some((h, p)) => (h, p.parse().ok()?),
        None => (authority, 80),
    };
    Some((host.to_owned(), port, path.to_owned()))
}

/// Multicasts an M-SEARCH from each local address (about 2.5 s each, in parallel) and fetches every
/// responder's description. Returns IP → description. Needs the Local Network permission.
pub fn ssdp(local_ips: &[String]) -> HashMap<String, UpnpInfo> {
    let per_interface = sys::par_map(
        local_ips.to_vec(),
        local_ips.len().max(1),
        |local| ssdp_search(&local),
        &mut |_, _| {},
    );
    let mut locations: HashMap<String, String> = HashMap::new();
    for found in per_interface {
        for (ip, url) in found {
            locations.entry(ip).or_insert(url);
        }
    }
    let list: Vec<(String, String)> = locations.into_iter().collect();
    let fetched = sys::par_map(
        list,
        16,
        |(ip, url)| (ip.clone(), fetch_upnp_description(&ip, &url)),
        &mut |_, _| {},
    );
    fetched
        .into_iter()
        .filter_map(|(ip, info)| info.map(|i| (ip, i)))
        .collect()
}

fn ssdp_search(local: &str) -> HashMap<String, String> {
    use std::os::fd::AsRawFd;
    let mut result = HashMap::new();
    let Ok(local_ip) = local.parse::<std::net::Ipv4Addr>() else {
        return result;
    };
    let Ok(socket) = std::net::UdpSocket::bind((local_ip, 0)) else {
        return result;
    };
    let iface = libc::in_addr {
        s_addr: u32::from(local_ip).to_be(),
    };
    // SAFETY: the fd is a live UDP socket owned by `socket`; `iface` outlives the call and the length matches its type.
    unsafe {
        libc::setsockopt(
            socket.as_raw_fd(),
            libc::IPPROTO_IP,
            libc::IP_MULTICAST_IF,
            &iface as *const libc::in_addr as *const libc::c_void,
            std::mem::size_of::<libc::in_addr>() as libc::socklen_t,
        );
    }
    let _ = socket.set_read_timeout(Some(Duration::from_millis(300)));
    for _ in 0..2 {
        let _ = socket.send_to(SSDP_SEARCH.as_bytes(), "239.255.255.250:1900");
    }
    let end = std::time::Instant::now() + Duration::from_millis(2500);
    let mut buf = [0u8; 4096];
    while std::time::Instant::now() < end {
        let Ok((n, from)) = socket.recv_from(&mut buf) else {
            continue;
        };
        let ip = from.ip().to_string();
        if result.contains_key(&ip) {
            continue;
        }
        let text = String::from_utf8_lossy(&buf[..n]);
        if let Some(url) = parse_ssdp_location(&text)
            && parse_http_url(&url).is_some_and(|(host, _, _)| host == ip)
        {
            result.insert(ip, url);
        }
    }
    result
}

fn fetch_upnp_description(ip: &str, url: &str) -> Option<UpnpInfo> {
    let (host, port, path) = parse_http_url(url)?;
    if host != ip {
        return None;
    }
    let response = sys::http_request("GET", ip, port, &path, Duration::from_secs(2), 256 * 1024)?;
    parse_upnp_description(&String::from_utf8_lossy(&response.body))
}

/// Decodes the five predefined XML entities and numeric character references.
pub fn xml_unescape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut rest = s;
    while let Some(i) = rest.find('&') {
        out.push_str(&rest[..i]);
        rest = &rest[i..];
        let Some(semi) = rest.find(';').filter(|&j| j <= 10) else {
            out.push('&');
            rest = &rest[1..];
            continue;
        };
        let entity = &rest[1..semi];
        let ch = match entity {
            "amp" => Some('&'),
            "lt" => Some('<'),
            "gt" => Some('>'),
            "quot" => Some('"'),
            "apos" => Some('\''),
            _ => entity
                .strip_prefix("#x")
                .and_then(|h| u32::from_str_radix(h, 16).ok())
                .or_else(|| entity.strip_prefix('#').and_then(|d| d.parse().ok()))
                .and_then(char::from_u32),
        };
        match ch {
            Some(c) => {
                out.push(c);
                rest = &rest[semi + 1..];
            }
            None => {
                out.push('&');
                rest = &rest[1..];
            }
        }
    }
    out.push_str(rest);
    out
}

/// Takes the first (root device) value of each interesting field of a UPnP device description.
/// `None` when it names neither a friendly name, a model nor a manufacturer.
pub fn parse_upnp_description(xml: &str) -> Option<UpnpInfo> {
    let mut info = UpnpInfo::default();
    let mut rest = xml;
    while let Some(lt) = rest.find('<') {
        rest = &rest[lt + 1..];
        let Some(gt) = rest.find('>') else { break };
        let tag = &rest[..gt];
        rest = &rest[gt + 1..];
        if tag.starts_with(['/', '?', '!']) || tag.ends_with('/') {
            continue;
        }
        let name = tag.split_whitespace().next().unwrap_or("");
        let name = name.rsplit(':').next().unwrap_or(name);
        let text_end = rest.find('<').unwrap_or(rest.len());
        let value = xml_unescape(rest[..text_end].trim());
        if value.is_empty() {
            continue;
        }
        let slot = match name {
            "friendlyName" => &mut info.friendly_name,
            "manufacturer" => &mut info.manufacturer,
            "modelName" => &mut info.model_name,
            "modelNumber" => &mut info.model_number,
            "deviceType" => &mut info.device_type,
            "macAddress" | "MACAddress" | "serialNumber" => {
                if info.mac_address.is_none() {
                    info.mac_address = crate::mac::parse(&value);
                }
                continue;
            }
            _ => continue,
        };
        if slot.is_none() {
            *slot = Some(value);
        }
    }
    (info.friendly_name.is_some() || info.model_name.is_some() || info.manufacturer.is_some())
        .then_some(info)
}

// ---------------------------------------------------------------------------------------------
// Web page title
// ---------------------------------------------------------------------------------------------

/// The text of the first `<title>` (1 to 120 characters, no nested tags), trimmed.
pub fn extract_title(html: &str) -> Option<String> {
    let lower = html.to_ascii_lowercase();
    let start = lower.find("<title")?;
    let open_end = start + lower[start..].find('>')? + 1;
    let close = open_end + lower[open_end..].find("</title>")?;
    let raw = &html[open_end..close];
    if raw.contains('<') || raw.is_empty() || raw.chars().count() > 120 {
        return None;
    }
    let title = raw.trim();
    (!title.is_empty()).then(|| title.to_owned())
}

/// The `<title>` of `http://ip:port/`. Waits up to 2 s plus the transfer.
pub fn http_title(ip: &str, port: u16) -> Option<String> {
    let response = sys::http_request("GET", ip, port, "/", Duration::from_secs(2), 65_536)?;
    extract_title(&String::from_utf8_lossy(&response.body))
}

// ---------------------------------------------------------------------------------------------
// TLS certificate (via /usr/bin/openssl s_client)
// ---------------------------------------------------------------------------------------------

/// Fetches the server certificate of `ip:port` with `openssl s_client`. Only reads it: nothing is
/// sent over the untrusted connection. Takes up to about 5 s.
pub fn tls_certificate(ip: &str, port: u16) -> Option<TlsCertificate> {
    ip.parse::<std::net::Ipv4Addr>().ok()?;
    server_certificate(ip, port, None)
}

/// Fetches the certificate a server presents on `host:port`; `sni` names the site to ask for
/// (needed for hosts serving several sites). `host` may be a name or an address.
pub fn server_certificate(host: &str, port: u16, sni: Option<&str>) -> Option<TlsCertificate> {
    let target = if host.contains(':') && !host.starts_with('[') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    };
    let mut args = vec!["s_client", "-connect", &target];
    if let Some(name) = sni {
        args.extend(["-servername", name]);
    }
    let out = cmd::run("/usr/bin/openssl", &args, Duration::from_secs(8)).ok()?;
    let mut cert = parse_s_client(&out.stdout)?;
    // macOS's LibreSSL doesn't print validity in the chain: ask `openssl x509` about the PEM instead.
    if cert.not_after.is_none()
        && let Some(pem) = extract_pem(&out.stdout)
        && let Some((before, after)) = x509_dates(&pem)
    {
        cert.not_after_unix = parse_openssl_date(&after);
        cert.not_before = Some(before);
        cert.not_after = Some(after);
    }
    Some(cert)
}

/// The first PEM certificate block in `openssl s_client` output.
pub fn extract_pem(output: &str) -> Option<String> {
    let start = output.find("-----BEGIN CERTIFICATE-----")?;
    let end_marker = "-----END CERTIFICATE-----";
    let end = start + output[start..].find(end_marker)? + end_marker.len();
    Some(format!("{}\n", &output[start..end]))
}

/// (notBefore, notAfter) of a PEM certificate, via `openssl x509 -noout -dates`.
fn x509_dates(pem: &str) -> Option<(String, String)> {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.subsec_nanos())
        .unwrap_or(0);
    let path = std::env::temp_dir().join(format!("n4-cert-{}-{nanos}.pem", std::process::id()));
    std::fs::write(&path, pem).ok()?;
    let out = cmd::run(
        "/usr/bin/openssl",
        &["x509", "-noout", "-dates", "-in", &path.to_string_lossy()],
        Duration::from_secs(3),
    );
    let _ = std::fs::remove_file(&path);
    parse_x509_dates(&out.ok()?.stdout)
}

/// "notBefore=Nov 15 01:57:17 2019 GMT\nnotAfter=Apr 19 01:57:17 2036 GMT".
pub fn parse_x509_dates(text: &str) -> Option<(String, String)> {
    let get = |key: &str| {
        text.lines()
            .find_map(|l| l.strip_prefix(key))
            .map(|v| v.trim().to_owned())
    };
    Some((get("notBefore=")?, get("notAfter=")?))
}

/// Normalizes a DN to "C=US, O=Example, CN=host": LibreSSL prints "/C=US/O=Example/CN=host".
pub fn format_dn(dn: &str) -> String {
    match dn.strip_prefix('/') {
        Some(rest) => rest.split('/').collect::<Vec<_>>().join(", "),
        None => dn.to_owned(),
    }
}

/// Reads the leaf entry of the "Certificate chain" section of `openssl s_client` output:
/// ` 0 s:<subject>`, `   i:<issuer>`, `   v:NotBefore: …; NotAfter: …`.
pub fn parse_s_client(output: &str) -> Option<TlsCertificate> {
    let mut lines = output
        .lines()
        .skip_while(|l| l.trim() != "Certificate chain");
    lines.next()?;
    let mut subject = None;
    let mut issuer = None;
    let (mut not_before, mut not_after) = (None, None);
    for line in lines {
        let t = line.trim();
        if let Some(s) = t.strip_prefix("0 s:") {
            subject = Some(s.trim().to_owned());
        } else if t.starts_with("1 s:") || t == "---" {
            break;
        } else if subject.is_some() {
            if let Some(i) = t.strip_prefix("i:") {
                issuer = Some(i.trim().to_owned());
            } else if let Some(v) = t.strip_prefix("v:")
                && let Some((b, a)) = v.split_once(';')
            {
                not_before = b
                    .trim()
                    .strip_prefix("NotBefore:")
                    .map(|s| s.trim().to_owned());
                not_after = a
                    .trim()
                    .strip_prefix("NotAfter:")
                    .map(|s| s.trim().to_owned());
            }
        }
    }
    let subject = format_dn(&subject?);
    Some(TlsCertificate {
        common_name: dn_field(&subject, "CN"),
        issuer: format_dn(&issuer.unwrap_or_default()),
        not_after_unix: not_after.as_deref().and_then(parse_openssl_date),
        not_before,
        not_after,
        subject,
    })
}

/// A field of a distinguished name printed by openssl ("C=US, O=Example, CN=host", also the
/// older "/C=US/O=Example/CN=host" and the spaced "CN = host" forms).
pub fn dn_field(dn: &str, key: &str) -> Option<String> {
    let parts: Vec<&str> = if dn.starts_with('/') {
        dn.split('/').collect()
    } else {
        dn.split(", ").collect()
    };
    parts.iter().find_map(|p| {
        let (k, v) = p.split_once('=')?;
        (k.trim() == key)
            .then(|| v.trim().to_owned())
            .filter(|v| !v.is_empty())
    })
}

/// "Dec 21 19:20:01 2026 GMT" → Unix seconds.
pub fn parse_openssl_date(s: &str) -> Option<f64> {
    let parts: Vec<&str> = s.split_whitespace().collect();
    if parts.len() < 4 {
        return None;
    }
    let month = [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ]
    .iter()
    .position(|m| *m == parts[0])? as i64
        + 1;
    let day: i64 = parts[1].parse().ok()?;
    let year: i64 = parts[3].parse().ok()?;
    let mut hms = parts[2].split(':').map(|x| x.parse::<i64>().ok());
    let (h, m, sec) = (hms.next()??, hms.next()??, hms.next()??);
    // Days from civil date (Howard Hinnant's algorithm).
    let y = if month <= 2 { year - 1 } else { year };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let doy = (153 * (month + if month > 2 { -3 } else { 9 }) + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146_097 + doe - 719_468;
    Some((days * 86_400 + h * 3600 + m * 60 + sec) as f64)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn netbios_query_has_the_wildcard_name() {
        let q = netbios_query();
        assert_eq!(q.len(), 50);
        assert_eq!(&q[12..14], &[0x20, b'C']);
        assert_eq!(&q[14..16], b"KA");
        assert!(q[16..45].iter().all(|b| *b == b'A'));
        assert_eq!(&q[45..], &[0, 0, 0x21, 0, 1]);
    }

    /// A node status response as RFC 1002 lays it out, with generic names and a documentation MAC.
    fn netbios_response(names: &[(&str, u8, u16)], mac: [u8; 6]) -> Vec<u8> {
        let mut r = vec![0x56, 0x78, 0x84, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0x20];
        r.extend_from_slice(b"CKAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA");
        r.extend([0, 0, 0x21, 0, 1, 0, 0, 0, 0]);
        r.extend([0, (names.len() * 18 + 46) as u8]);
        r.push(names.len() as u8);
        for (name, suffix, flags) in names {
            let mut n = [b' '; 15];
            n[..name.len()].copy_from_slice(name.as_bytes());
            r.extend(n);
            r.push(*suffix);
            r.extend(flags.to_be_bytes());
        }
        r.extend(mac);
        r.extend(vec![0u8; 40]);
        r
    }

    #[test]
    fn parses_netbios_node_status() {
        let r = netbios_response(
            &[
                ("OFFICE-PC", 0x00, 0x0400),
                ("WORKGROUP", 0x00, 0x8400),
                ("OFFICE-PC", 0x20, 0x0400),
            ],
            [0x02, 0x00, 0x5e, 0x00, 0x53, 0x01],
        );
        let (name, mac) = parse_netbios_status(&r);
        assert_eq!(name.as_deref(), Some("OFFICE-PC"));
        assert_eq!(mac.as_deref(), Some("02:00:5e:00:53:01"));
    }

    #[test]
    fn samba_zero_mac_is_ignored_and_groups_are_skipped() {
        let r = netbios_response(
            &[("WORKGROUP", 0x00, 0x8400), ("NAS", 0x00, 0x0400)],
            [0; 6],
        );
        assert_eq!(parse_netbios_status(&r), (Some("NAS".to_owned()), None));
        assert_eq!(parse_netbios_status(&[0u8; 20]), (None, None));
        // Truncated in the middle of the names.
        assert_eq!(parse_netbios_status(&r[..70]).1, None);
    }

    #[test]
    fn builds_and_reads_dns_packets() {
        let q = mdns_reverse_query("192.0.2.7").unwrap();
        assert_eq!(
            &q[12..],
            b"\x01\x37\x01\x32\x01\x30\x03192\x07in-addr\x04arpa\x00\x00\x0c\x00\x01".as_slice()
        );
        // A response echoing the question and answering with a compressed PTR name.
        let mut r = vec![0x12, 0x34, 0x84, 0, 0, 1, 0, 1, 0, 0, 0, 0];
        r.extend(&q[12..]);
        r.extend([0xC0, 12, 0, 12, 0, 1, 0, 0, 0, 120, 0, 13]);
        r.extend(dns_encode_name("living-room.local"));
        assert_eq!(
            dns_first_ptr_answer(&r).as_deref(),
            Some("living-room.local")
        );
        // A self-referencing compression pointer must not loop.
        let mut evil = r.clone();
        evil[12] = 0xC0;
        evil[13] = 12;
        assert_eq!(dns_first_ptr_answer(&evil), None);
        assert_eq!(mdns_reverse_query("not-an-ip"), None);
    }

    const ROOT_DESC: &str = r#"<?xml version="1.0"?>
<root xmlns="urn:schemas-upnp-org:device-1-0">
  <specVersion><major>1</major><minor>0</minor></specVersion>
  <device>
    <deviceType>urn:schemas-upnp-org:device:InternetGatewayDevice:1</deviceType>
    <friendlyName>Example &amp; Co Router</friendlyName>
    <manufacturer>Example Networks</manufacturer>
    <modelName>EX-1000</modelName>
    <modelNumber>1000</modelNumber>
    <serialNumber>02005E005301</serialNumber>
    <deviceList>
      <device>
        <deviceType>urn:schemas-upnp-org:device:WANDevice:1</deviceType>
        <friendlyName>WANDevice</friendlyName>
      </device>
    </deviceList>
  </device>
</root>"#;

    #[test]
    fn parses_a_upnp_root_description() {
        let info = parse_upnp_description(ROOT_DESC).unwrap();
        assert_eq!(info.friendly_name.as_deref(), Some("Example & Co Router"));
        assert_eq!(info.manufacturer.as_deref(), Some("Example Networks"));
        assert_eq!(info.model_name.as_deref(), Some("EX-1000"));
        assert_eq!(
            info.device_type.as_deref(),
            Some("urn:schemas-upnp-org:device:InternetGatewayDevice:1")
        );
        assert_eq!(info.mac_address.as_deref(), Some("02:00:5e:00:53:01"));
    }

    #[test]
    fn serial_number_that_is_a_mac_is_taken() {
        let xml = "<root><device><friendlyName>TV</friendlyName><serialNumber>00005E005301</serialNumber><MACAddress>00:00:5e:00:53:02</MACAddress></device></root>";
        assert_eq!(
            parse_upnp_description(xml).unwrap().mac_address.as_deref(),
            Some("00:00:5e:00:53:01")
        );
        assert_eq!(
            parse_upnp_description(
                "<root><device><serialNumber>ABC123</serialNumber></device></root>"
            ),
            None
        );
    }

    #[test]
    fn display_name_skips_generic_friendly_names() {
        let mut info = UpnpInfo {
            friendly_name: Some("UPNP IGD".into()),
            manufacturer: Some("Example".into()),
            model_name: Some("EX-1".into()),
            ..Default::default()
        };
        assert_eq!(info.display_name().as_deref(), Some("Example EX-1"));
        info.friendly_name = Some("Living Room TV".into());
        assert_eq!(info.display_name().as_deref(), Some("Living Room TV"));
        info.friendly_name = Some("EX-1".into());
        assert_eq!(info.display_name().as_deref(), Some("Example EX-1"));
    }

    #[test]
    fn reads_ssdp_responses() {
        let response = "HTTP/1.1 200 OK\r\nCACHE-CONTROL: max-age=1800\r\nLOCATION: http://192.0.2.1:49152/rootDesc.xml\r\nSERVER: Linux/4.4 UPnP/1.1 miniupnpd/2.1\r\nST: upnp:rootdevice\r\nUSN: uuid:00000000-0000-0000-0000-000000000000::upnp:rootdevice\r\n\r\n";
        let location = parse_ssdp_location(response).unwrap();
        assert_eq!(
            parse_http_url(&location),
            Some(("192.0.2.1".to_owned(), 49152, "/rootDesc.xml".to_owned()))
        );
        assert_eq!(
            parse_http_url("http://192.0.2.9/desc"),
            Some(("192.0.2.9".to_owned(), 80, "/desc".to_owned()))
        );
        assert_eq!(parse_http_url("https://192.0.2.9/"), None);
        assert_eq!(parse_ssdp_location("HTTP/1.1 200 OK\r\n\r\n"), None);
    }

    #[test]
    fn unescapes_xml_entities() {
        assert_eq!(
            xml_unescape("A &amp; B &lt;1&gt; &#65;&#x42; &bogus; &"),
            "A & B <1> AB &bogus; &"
        );
    }

    #[test]
    fn extracts_titles() {
        assert_eq!(
            extract_title("<html><HEAD><TITLE>  Example Router  </TITLE></head>").as_deref(),
            Some("Example Router")
        );
        assert_eq!(
            extract_title("<title lang=\"en\">NAS</title>").as_deref(),
            Some("NAS")
        );
        assert_eq!(extract_title("<title></title>"), None);
        assert_eq!(extract_title("<title><b>x</b></title>"), None);
        assert_eq!(extract_title("<p>no title</p>"), None);
    }

    pub(crate) const S_CLIENT: &str = "Connecting to 192.0.2.1\nCan't use SSL_get_servername\ndepth=0 C=US, O=Example Networks, CN=router.example.test\nverify error:num=18:self-signed certificate\nverify return:1\ndepth=0 C=US, O=Example Networks, CN=router.example.test\nverify return:1\nCONNECTED(00000003)\n---\nCertificate chain\n 0 s:C=US, O=Example Networks, CN=router.example.test\n   i:C=US, O=Example Networks, CN=router.example.test\n   a:PKEY: rsaEncryption, 2048 (bit); sigalg: RSA-SHA256\n   v:NotBefore: Jan  1 00:00:00 2025 GMT; NotAfter: Dec 21 19:20:01 2026 GMT\n---\nServer certificate\n-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\nsubject=C=US, O=Example Networks, CN=router.example.test\n";

    #[test]
    fn parses_s_client_chain() {
        let c = parse_s_client(S_CLIENT).unwrap();
        assert_eq!(c.common_name.as_deref(), Some("router.example.test"));
        assert_eq!(c.short_name(), "router.example.test");
        assert!(c.is_self_signed());
        assert_eq!(c.not_before.as_deref(), Some("Jan  1 00:00:00 2025 GMT"));
        assert_eq!(c.not_after.as_deref(), Some("Dec 21 19:20:01 2026 GMT"));
        assert_eq!(c.not_after_unix, Some(1_797_880_801.0));
        assert_eq!(c.days_left(1_797_880_801.0 - 86_400.0 * 10.5), Some(10));
        assert_eq!(parse_s_client("connect:errno=61\n"), None);
    }

    /// What macOS's own /usr/bin/openssl (LibreSSL) prints: slash-style names and no validity line.
    const S_CLIENT_LIBRESSL: &str = "CONNECTED(00000003)\nwrite W BLOCK\n---\nCertificate chain\n 0 s:/C=US/ST=Example/O=Example Networks/CN=192.0.2.1/emailAddress=admin@example.test\n   i:/C=US/ST=Example/O=Example Networks/emailAddress=admin@example.test\n---\nServer certificate\n-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\nsubject=/C=US/CN=192.0.2.1\n";

    #[test]
    fn parses_libressl_output_and_validity_dates() {
        let c = parse_s_client(S_CLIENT_LIBRESSL).unwrap();
        assert_eq!(
            c.subject,
            "C=US, ST=Example, O=Example Networks, CN=192.0.2.1, emailAddress=admin@example.test"
        );
        assert_eq!(
            c.issuer,
            "C=US, ST=Example, O=Example Networks, emailAddress=admin@example.test"
        );
        assert_eq!(c.common_name.as_deref(), Some("192.0.2.1"));
        assert!(!c.is_self_signed());
        assert_eq!(c.not_after, None);
        assert_eq!(
            extract_pem(S_CLIENT_LIBRESSL).as_deref(),
            Some("-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n")
        );
        assert_eq!(
            parse_x509_dates(
                "notBefore=Nov 15 01:57:17 2019 GMT\nnotAfter=Apr 19 01:57:17 2036 GMT\n"
            ),
            Some((
                "Nov 15 01:57:17 2019 GMT".to_owned(),
                "Apr 19 01:57:17 2036 GMT".to_owned()
            ))
        );
        assert_eq!(parse_x509_dates("unable to load certificate"), None);
    }

    #[test]
    fn reads_distinguished_names() {
        assert_eq!(
            dn_field("C=US, O=Cloudflare, Inc., CN=host", "CN").as_deref(),
            Some("host")
        );
        assert_eq!(
            dn_field("/C=US/O=Example/CN=old-style", "CN").as_deref(),
            Some("old-style")
        );
        assert_eq!(
            dn_field("CN = spaced, O = X", "CN").as_deref(),
            Some("spaced")
        );
        assert_eq!(dn_field("C=US", "CN"), None);
    }

    #[test]
    fn parses_openssl_dates() {
        assert_eq!(parse_openssl_date("Jan  1 00:00:00 1970 GMT"), Some(0.0));
        assert_eq!(
            parse_openssl_date("Mar  1 00:00:00 2000 GMT"),
            Some(951_868_800.0)
        );
        assert_eq!(parse_openssl_date("garbage"), None);
    }
}
