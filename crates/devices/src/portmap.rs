//! Port mappings the router has opened to the internet: UPnP IGD (SSDP + SOAP), plus the
//! external address over NAT-PMP and whether the router speaks PCP.
//!
//! Game consoles, NAS boxes and IoT devices often open ports through UPnP without asking; this
//! lists them so they can be seen and new ones noticed.

use std::collections::HashSet;
use std::net::UdpSocket;
use std::time::{Duration, Instant};

use net4nalyzer_common::store;
use serde::{Deserialize, Serialize};

use crate::probe::{parse_http_url, parse_ssdp_location, parse_upnp_description, xml_unescape};
use crate::sys;

/// The router's UPnP Internet Gateway Device.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct UpnpGateway {
    /// Where its description lives.
    pub location: String,
    pub name: Option<String>,
    pub model: Option<String>,
    /// e.g. `urn:schemas-upnp-org:service:WANIPConnection:1`.
    pub service: String,
    pub control_url: String,
}

/// One port the router forwards from the internet to a LAN device.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PortMapping {
    /// Empty: anyone on the internet may connect.
    pub remote_host: String,
    pub external_port: u16,
    /// "TCP" or "UDP".
    pub protocol: String,
    pub internal_client: String,
    pub internal_port: u16,
    pub enabled: bool,
    pub description: String,
    /// Seconds left; 0 = until removed.
    pub lease_secs: u32,
}

impl PortMapping {
    /// What is exposed: the protocol, device, port and app. The external port is left out, since
    /// apps such as Tailscale keep opening new ones for the same thing.
    pub fn key(&self) -> String {
        format!(
            "{}->{}:{} {}",
            self.protocol, self.internal_client, self.internal_port, self.description
        )
    }

    /// A service often attacked when reachable from the internet.
    pub fn risky(&self) -> Option<&'static str> {
        Some(match self.internal_port {
            21 => "FTP",
            22 => "SSH",
            23 => "Telnet",
            445 => "SMB (ファイル共有)",
            139 => "NetBIOS",
            1433 => "SQL Server",
            3306 => "MySQL",
            3389 => "リモートデスクトップ",
            5900 => "VNC (画面共有)",
            _ => return None,
        })
    }
}

/// The NAT-PMP answer to "what is my external address".
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct NatPmp {
    pub external_ip: String,
    /// Seconds since the router's mapping table was reset (usually since it booted).
    pub epoch: u32,
}

/// Everything read from the router in one go.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct PortMapReport {
    pub gateway: Option<String>,
    pub upnp: Option<UpnpGateway>,
    /// Why UPnP gave nothing (not found, refused…).
    pub upnp_error: Option<String>,
    /// From UPnP `GetExternalIPAddress`.
    pub external_ip: Option<String>,
    /// UPnP answered 0.0.0.0: the router has no IPv4 WAN address of its own (MAP-E, DS-Lite).
    #[serde(default)]
    pub wan_missing: bool,
    pub natpmp: Option<NatPmp>,
    pub natpmp_error: Option<String>,
    /// The router answered a PCP (RFC 6887) request.
    pub pcp: bool,
    pub mappings: Vec<PortMapping>,
    /// Unix seconds.
    pub at: f64,
}

impl PortMapReport {
    /// The external address, from UPnP or else NAT-PMP.
    pub fn external(&self) -> Option<&str> {
        self.external_ip
            .as_deref()
            .or(self.natpmp.as_ref().map(|n| n.external_ip.as_str()))
    }
}

const IGD_TYPES: [&str; 2] = [
    "urn:schemas-upnp-org:device:InternetGatewayDevice:1",
    "urn:schemas-upnp-org:device:InternetGatewayDevice:2",
];

/// Finds the IGD by SSDP (about 2 s) and returns its description URL. Prefers the gateway's
/// answer when several devices respond.
pub fn discover(gateway: Option<&str>) -> Option<String> {
    let socket = UdpSocket::bind("0.0.0.0:0").ok()?;
    socket
        .set_read_timeout(Some(Duration::from_millis(250)))
        .ok()?;
    let mut targets = vec!["239.255.255.250:1900".to_owned()];
    if let Some(g) = gateway {
        targets.push(format!("{g}:1900"));
    }
    for st in IGD_TYPES {
        let search = format!(
            "M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\nMAN: \"ssdp:discover\"\r\nMX: 2\r\nST: {st}\r\n\r\n"
        );
        for t in &targets {
            let _ = socket.send_to(search.as_bytes(), t.as_str());
        }
    }
    let end = Instant::now() + Duration::from_millis(2200);
    let mut first = None;
    let mut buf = [0u8; 2048];
    while Instant::now() < end {
        let Ok((n, from)) = socket.recv_from(&mut buf) else {
            continue;
        };
        let text = String::from_utf8_lossy(&buf[..n]);
        let Some(url) = parse_ssdp_location(&text) else {
            continue;
        };
        if gateway == Some(from.ip().to_string().as_str()) {
            return Some(url);
        }
        first.get_or_insert(url);
    }
    first
}

/// The `<serviceType>`/`<controlURL>` pairs of a description, and its `<URLBase>`.
pub fn parse_services(xml: &str) -> (Vec<(String, String)>, Option<String>) {
    let mut out = Vec::new();
    let mut rest = xml;
    while let Some(i) = rest.find("<service>") {
        rest = &rest[i + 9..];
        let end = rest.find("</service>").unwrap_or(rest.len());
        let block = &rest[..end];
        if let (Some(t), Some(c)) = (
            xml_value(block, "serviceType"),
            xml_value(block, "controlURL"),
        ) {
            out.push((t, c));
        }
        rest = &rest[end..];
    }
    (out, xml_value(xml, "URLBase"))
}

/// Picks the WAN connection service (IP before PPP, newest version first).
pub fn wan_service(services: &[(String, String)]) -> Option<(String, String)> {
    let rank = |t: &str| {
        if t.contains(":WANIPConnection:2") {
            0
        } else if t.contains(":WANIPConnection:") {
            1
        } else if t.contains(":WANPPPConnection:") {
            2
        } else {
            9
        }
    };
    services
        .iter()
        .filter(|(t, _)| rank(t) < 9)
        .min_by_key(|(t, _)| rank(t))
        .cloned()
}

/// Makes a control URL absolute against the description's location (or `<URLBase>`).
pub fn resolve_url(location: &str, base: Option<&str>, url: &str) -> String {
    if url.starts_with("http://") {
        return url.to_owned();
    }
    let base = base
        .filter(|b| b.starts_with("http://"))
        .unwrap_or(location);
    let Some((host, port, path)) = parse_http_url(base) else {
        return url.to_owned();
    };
    if url.starts_with('/') {
        format!("http://{host}:{port}{url}")
    } else {
        let dir = &path[..path.rfind('/').map_or(0, |i| i + 1)];
        let dir = if dir.is_empty() { "/" } else { dir };
        format!("http://{host}:{port}{dir}{url}")
    }
}

/// The text of the first element whose local name (namespace prefix ignored) is `name`.
pub fn xml_value(xml: &str, name: &str) -> Option<String> {
    let mut rest = xml;
    while let Some(lt) = rest.find('<') {
        rest = &rest[lt + 1..];
        let gt = rest.find('>')?;
        let tag = &rest[..gt];
        rest = &rest[gt + 1..];
        if tag.starts_with('/') || tag.ends_with('/') {
            continue;
        }
        let tag_name = tag.split_whitespace().next().unwrap_or("");
        let local = tag_name.rsplit(':').next().unwrap_or(tag_name);
        if local == name {
            let end = rest.find("</")?;
            return Some(xml_unescape(rest[..end].trim()));
        }
    }
    None
}

/// A SOAP request body for `action` of `service`.
pub fn soap_body(service: &str, action: &str, args: &[(&str, &str)]) -> String {
    let args: String = args
        .iter()
        .map(|(k, v)| format!("<{k}>{v}</{k}>"))
        .collect();
    format!(
        "<?xml version=\"1.0\"?>\r\n<s:Envelope xmlns:s=\"http://schemas.xmlsoap.org/soap/envelope/\" s:encodingStyle=\"http://schemas.xmlsoap.org/soap/encoding/\"><s:Body><u:{action} xmlns:u=\"{service}\">{args}</u:{action}></s:Body></s:Envelope>\r\n"
    )
}

/// The outcome of one SOAP call: the response XML, or the UPnP error code and text.
pub enum SoapResult {
    Ok(String),
    Fault(u32, String),
    Failed,
}

fn soap(gw: &UpnpGateway, action: &str, args: &[(&str, &str)]) -> SoapResult {
    let Some((host, port, path)) = parse_http_url(&gw.control_url) else {
        return SoapResult::Failed;
    };
    let body = soap_body(&gw.service, action, args);
    let soap_action = format!("\"{}#{action}\"", gw.service);
    let Some(r) = sys::http_send(
        "POST",
        &host,
        port,
        &path,
        &[
            ("Content-Type", "text/xml; charset=\"utf-8\""),
            ("SOAPAction", &soap_action),
        ],
        body.as_bytes(),
        Duration::from_secs(3),
        256 * 1024,
    ) else {
        return SoapResult::Failed;
    };
    parse_soap(r.status, &String::from_utf8_lossy(&r.body))
}

/// Splits a SOAP response into success or a UPnP fault.
pub fn parse_soap(status: u16, xml: &str) -> SoapResult {
    if status == 200 {
        return SoapResult::Ok(xml.to_owned());
    }
    match xml_value(xml, "errorCode").and_then(|c| c.parse().ok()) {
        Some(code) => {
            SoapResult::Fault(code, xml_value(xml, "errorDescription").unwrap_or_default())
        }
        None => SoapResult::Failed,
    }
}

/// Reads a `GetGenericPortMappingEntry` response.
pub fn parse_mapping(xml: &str) -> Option<PortMapping> {
    let v = |n: &str| xml_value(xml, n).unwrap_or_default();
    Some(PortMapping {
        remote_host: v("NewRemoteHost"),
        external_port: v("NewExternalPort").parse().ok()?,
        protocol: v("NewProtocol").to_uppercase(),
        internal_client: v("NewInternalClient"),
        internal_port: v("NewInternalPort").parse().ok()?,
        enabled: v("NewEnabled") != "0",
        description: v("NewPortMappingDescription"),
        lease_secs: v("NewLeaseDuration").parse().unwrap_or(0),
    })
}

/// Fetches the IGD's description and finds its WAN service.
pub fn gateway_from(location: &str) -> Result<UpnpGateway, String> {
    let (host, port, path) = parse_http_url(location).ok_or("不正な URL")?;
    let r = sys::http_request(
        "GET",
        &host,
        port,
        &path,
        Duration::from_secs(3),
        512 * 1024,
    )
    .ok_or("UPnP の説明を取得できません")?;
    let xml = String::from_utf8_lossy(&r.body);
    let (services, base) = parse_services(&xml);
    let (service, control) =
        wan_service(&services).ok_or("WAN 接続サービスがありません (IGD ではない機器)")?;
    let info = parse_upnp_description(&xml);
    Ok(UpnpGateway {
        location: location.to_owned(),
        name: info.as_ref().and_then(|i| i.display_name()),
        model: info.as_ref().and_then(|i| i.model_name.clone()),
        control_url: resolve_url(location, base.as_deref(), &control),
        service,
    })
}

/// Reads the external address and every mapping (up to 512) over UPnP.
pub fn upnp_mappings(gw: &UpnpGateway) -> Result<(Option<String>, Vec<PortMapping>), String> {
    let external = match soap(gw, "GetExternalIPAddress", &[]) {
        SoapResult::Ok(xml) => xml_value(&xml, "NewExternalIPAddress").filter(|s| !s.is_empty()),
        _ => None,
    };
    let mut out = Vec::new();
    for i in 0..512u32 {
        let index = i.to_string();
        match soap(
            gw,
            "GetGenericPortMappingEntry",
            &[("NewPortMappingIndex", &index)],
        ) {
            SoapResult::Ok(xml) => match parse_mapping(&xml) {
                Some(m) => out.push(m),
                None => break,
            },
            // 713 SpecifiedArrayIndexInvalid (and 714/402 on some routers): past the end.
            SoapResult::Fault(713 | 714 | 402 | 501, _) => break,
            SoapResult::Fault(606, _) => {
                return Err(
                    "ルーターが一覧の取得を許可していません (606 Action not authorized)".into(),
                );
            }
            SoapResult::Fault(code, text) => {
                if i == 0 {
                    return Err(format!("一覧を取得できません ({code} {text})"));
                }
                break;
            }
            SoapResult::Failed => {
                if i == 0 {
                    return Err("ルーターが応答しません".into());
                }
                break;
            }
        }
    }
    Ok((external, out))
}

/// Parses a NAT-PMP external address response (RFC 6886 §3.2).
pub fn parse_natpmp(r: &[u8]) -> Result<NatPmp, String> {
    if r.len() < 12 || r[0] != 0 || r[1] != 128 {
        return Err("不正な応答".into());
    }
    let result = u16::from_be_bytes([r[2], r[3]]);
    if result != 0 {
        return Err(match result {
            1 => "対応していないバージョン".into(),
            2 => "許可されていません (無効化)".into(),
            3 => "ルーターが外部アドレスを持っていません".into(),
            n => format!("エラー {n}"),
        });
    }
    Ok(NatPmp {
        epoch: u32::from_be_bytes([r[4], r[5], r[6], r[7]]),
        external_ip: std::net::Ipv4Addr::new(r[8], r[9], r[10], r[11]).to_string(),
    })
}

/// Asks the gateway (UDP 5351) for its external address, retrying with back-off (~1.75 s max).
pub fn natpmp(gateway: &str) -> Result<NatPmp, String> {
    let s = UdpSocket::bind("0.0.0.0:0").map_err(|e| e.to_string())?;
    s.connect((gateway, 5351)).map_err(|e| e.to_string())?;
    let mut buf = [0u8; 64];
    for wait in [250u64, 500, 1000] {
        let _ = s.send(&[0, 0]);
        let _ = s.set_read_timeout(Some(Duration::from_millis(wait)));
        if let Ok(n) = s.recv(&mut buf) {
            return parse_natpmp(&buf[..n]);
        }
    }
    Err("応答なし (NAT-PMP 非対応)".into())
}

/// A PCP ANNOUNCE request (RFC 6887 §14.1) from `client`.
pub fn pcp_announce(client: std::net::Ipv4Addr) -> [u8; 24] {
    let mut r = [0u8; 24];
    r[0] = 2;
    r[18..20].copy_from_slice(&[0xff, 0xff]);
    r[20..24].copy_from_slice(&client.octets());
    r
}

/// Whether the gateway answers PCP (a version-2 response).
pub fn pcp(gateway: &str) -> bool {
    let Ok(s) = UdpSocket::bind("0.0.0.0:0") else {
        return false;
    };
    if s.connect((gateway, 5351)).is_err() {
        return false;
    }
    let client = match s.local_addr().map(|a| a.ip()) {
        Ok(std::net::IpAddr::V4(ip)) => ip,
        _ => return false,
    };
    let mut buf = [0u8; 1100];
    for wait in [250u64, 500] {
        let _ = s.send(&pcp_announce(client));
        let _ = s.set_read_timeout(Some(Duration::from_millis(wait)));
        if let Ok(n) = s.recv(&mut buf) {
            return n >= 4 && buf[0] == 2 && buf[1] == 0x80;
        }
    }
    false
}

/// Reads everything (about 2–5 s). `gateway` is the default gateway's address.
pub fn read(gateway: Option<&str>) -> PortMapReport {
    let mut report = PortMapReport {
        gateway: gateway.map(str::to_owned),
        at: store::now(),
        ..Default::default()
    };
    let (upnp, (pmp, has_pcp)) = std::thread::scope(|s| {
        let pmp = s.spawn(|| match gateway {
            Some(g) => (Some(natpmp(g)), pcp(g)),
            None => (None, false),
        });
        let upnp = (|| {
            let location =
                discover(gateway).ok_or("UPnP のルーターが見つかりません (無効か非対応)")?;
            let gw = gateway_from(&location)?;
            let r = upnp_mappings(&gw);
            Ok::<_, String>((gw, r))
        })();
        (upnp, pmp.join().unwrap_or((None, false)))
    });
    match upnp {
        Ok((gw, Ok((external, mappings)))) => {
            report.upnp = Some(gw);
            // Routers behind MAP-E / DS-Lite (or not yet online) answer 0.0.0.0.
            report.wan_missing = external.as_deref() == Some("0.0.0.0");
            report.external_ip = external.filter(|e| e != "0.0.0.0");
            report.mappings = mappings;
        }
        Ok((gw, Err(e))) => {
            report.upnp = Some(gw);
            report.upnp_error = Some(e);
        }
        Err(e) => report.upnp_error = Some(e),
    }
    match pmp {
        Some(Ok(n)) => report.natpmp = Some(n),
        Some(Err(e)) => report.natpmp_error = Some(e),
        None => report.natpmp_error = Some("デフォルトゲートウェイがありません".into()),
    }
    report.pcp = has_pcp;
    report
}

/// The mappings seen before (`portmaps.json`), to notice new ones.
#[derive(Debug, Default, Serialize, Deserialize)]
pub struct MappingWatch {
    known: HashSet<String>,
    /// The first successful read is the baseline: nothing in it is "new".
    started: bool,
    #[serde(skip)]
    persist: bool,
}

impl MappingWatch {
    const FILE: &'static str = "portmaps.json";

    pub fn load() -> Self {
        let mut w: MappingWatch = store::load(Self::FILE).unwrap_or_default();
        w.persist = true;
        w
    }

    pub fn in_memory() -> Self {
        Self::default()
    }

    /// The mappings not seen before. Only reads where UPnP worked count.
    pub fn new_mappings(&mut self, report: &PortMapReport) -> Vec<PortMapping> {
        if report.upnp.is_none() || report.upnp_error.is_some() {
            return Vec::new();
        }
        let fresh: Vec<PortMapping> = report
            .mappings
            .iter()
            .filter(|m| !self.known.contains(&m.key()))
            .cloned()
            .collect();
        let first = !self.started;
        self.started = true;
        self.known.extend(fresh.iter().map(PortMapping::key));
        if self.persist && (first || !fresh.is_empty()) {
            let _ = store::save(Self::FILE, self);
        }
        if first { Vec::new() } else { fresh }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const DESC: &str = r#"<?xml version="1.0"?>
<root xmlns="urn:schemas-upnp-org:device-1-0">
<device><deviceType>urn:schemas-upnp-org:device:InternetGatewayDevice:1</deviceType>
<friendlyName>Home Router</friendlyName><manufacturer>Example</manufacturer><modelName>XR-1</modelName>
<deviceList><device><deviceType>urn:schemas-upnp-org:device:WANDevice:1</deviceType>
<serviceList><service><serviceType>urn:schemas-upnp-org:service:WANCommonInterfaceConfig:1</serviceType><controlURL>/ctl/CmnIfCfg</controlURL></service></serviceList>
<deviceList><device><serviceList>
<service><serviceType>urn:schemas-upnp-org:service:WANPPPConnection:1</serviceType><controlURL>/ctl/PPP</controlURL></service>
<service><serviceType>urn:schemas-upnp-org:service:WANIPConnection:1</serviceType><serviceId>urn:upnp-org:serviceId:WANIPConn1</serviceId><controlURL>ctl/IPConn</controlURL></service>
</serviceList></device></deviceList></device></deviceList></device></root>"#;

    const ENTRY: &str = r#"<?xml version="1.0"?><s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/"><s:Body><u:GetGenericPortMappingEntryResponse xmlns:u="urn:schemas-upnp-org:service:WANIPConnection:1"><NewRemoteHost></NewRemoteHost><NewExternalPort>3074</NewExternalPort><NewProtocol>UDP</NewProtocol><NewInternalPort>3074</NewInternalPort><NewInternalClient>192.168.1.23</NewInternalClient><NewEnabled>1</NewEnabled><NewPortMappingDescription>Xbox &amp; party</NewPortMappingDescription><NewLeaseDuration>0</NewLeaseDuration></u:GetGenericPortMappingEntryResponse></s:Body></s:Envelope>"#;

    const FAULT: &str = r#"<s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/"><s:Body><s:Fault><faultcode>s:Client</faultcode><faultstring>UPnPError</faultstring><detail><UPnPError xmlns="urn:schemas-upnp-org:control-1-0"><errorCode>713</errorCode><errorDescription>SpecifiedArrayIndexInvalid</errorDescription></UPnPError></detail></s:Fault></s:Body></s:Envelope>"#;

    #[test]
    fn finds_the_wan_service() {
        let (services, base) = parse_services(DESC);
        assert_eq!(services.len(), 3);
        assert_eq!(base, None);
        let (t, c) = wan_service(&services).unwrap();
        assert!(t.ends_with("WANIPConnection:1"));
        assert_eq!(c, "ctl/IPConn");
        assert_eq!(
            resolve_url("http://192.0.2.1:5000/desc/root.xml", None, &c),
            "http://192.0.2.1:5000/desc/ctl/IPConn"
        );
        assert_eq!(
            resolve_url("http://192.0.2.1:5000/root.xml", None, "/ctl/PPP"),
            "http://192.0.2.1:5000/ctl/PPP"
        );
        assert_eq!(
            resolve_url(
                "http://192.0.2.1/x.xml",
                Some("http://192.0.2.1:49000/"),
                "upnp/ctl"
            ),
            "http://192.0.2.1:49000/upnp/ctl"
        );
    }

    #[test]
    fn parses_soap_entries_and_faults() {
        let SoapResult::Ok(xml) = parse_soap(200, ENTRY) else {
            panic!()
        };
        let m = parse_mapping(&xml).unwrap();
        assert_eq!(m.external_port, 3074);
        assert_eq!(m.protocol, "UDP");
        assert_eq!(m.internal_client, "192.168.1.23");
        assert_eq!(m.description, "Xbox & party");
        assert!(m.enabled);
        assert_eq!(m.lease_secs, 0);
        assert_eq!(m.key(), "UDP->192.168.1.23:3074 Xbox & party");
        assert!(m.risky().is_none());
        assert!(
            matches!(parse_soap(500, FAULT), SoapResult::Fault(713, ref t) if t == "SpecifiedArrayIndexInvalid")
        );
        assert!(matches!(parse_soap(500, "oops"), SoapResult::Failed));
        let body = soap_body(
            "urn:x:1",
            "GetGenericPortMappingEntry",
            &[("NewPortMappingIndex", "0")],
        );
        assert!(body.contains("<u:GetGenericPortMappingEntry xmlns:u=\"urn:x:1\"><NewPortMappingIndex>0</NewPortMappingIndex>"));
    }

    #[test]
    fn parses_natpmp_and_builds_pcp() {
        let ok = [0, 128, 0, 0, 0, 0, 1, 0, 203, 0, 113, 7];
        assert_eq!(
            parse_natpmp(&ok).unwrap(),
            NatPmp {
                external_ip: "203.0.113.7".into(),
                epoch: 256
            }
        );
        assert!(parse_natpmp(&[0, 128, 0, 2, 0, 0, 0, 0, 0, 0, 0, 0]).is_err());
        assert!(parse_natpmp(&[0, 129]).is_err());
        let p = pcp_announce("192.0.2.5".parse().unwrap());
        assert_eq!(p[0], 2);
        assert_eq!(p[1], 0);
        assert_eq!(&p[16..24], &[0, 0, 0xff, 0xff, 192, 0, 2, 5]);
    }

    #[test]
    fn notices_new_mappings_after_the_baseline() {
        let m = |port: u16| PortMapping {
            remote_host: String::new(),
            external_port: port,
            protocol: "TCP".into(),
            internal_client: "192.0.2.9".into(),
            internal_port: port,
            enabled: true,
            description: String::new(),
            lease_secs: 3600,
        };
        let gw = UpnpGateway {
            location: String::new(),
            name: None,
            model: None,
            service: String::new(),
            control_url: String::new(),
        };
        let mut report = PortMapReport {
            upnp: Some(gw),
            mappings: vec![m(80)],
            ..Default::default()
        };
        let mut w = MappingWatch::in_memory();
        assert!(w.new_mappings(&report).is_empty());
        report.mappings.push(m(3389));
        let fresh = w.new_mappings(&report);
        assert_eq!(fresh.len(), 1);
        assert_eq!(fresh[0].risky(), Some("リモートデスクトップ"));
        assert!(w.new_mappings(&report).is_empty());
        // Another external port for the same thing is not news.
        let mut again = m(3389);
        again.external_port = 13389;
        report.mappings.push(again);
        assert!(w.new_mappings(&report).is_empty());
        // A failed read neither alerts nor forgets.
        let failed = PortMapReport::default();
        assert!(w.new_mappings(&failed).is_empty());
    }

    #[test]
    fn xml_values_ignore_prefixes() {
        assert_eq!(xml_value("<a:B>x</a:B>", "B").as_deref(), Some("x"));
        assert_eq!(xml_value("<B/><B> y </B>", "B").as_deref(), Some("y"));
        assert_eq!(xml_value("<C>1</C>", "B"), None);
    }

    #[test]
    #[ignore = "talks to the router"]
    fn live_read() {
        let gw = net4nalyzer_common::cmd::stdout(
            "/sbin/route",
            &["-n", "get", "default"],
            Duration::from_secs(3),
        )
        .and_then(|t| {
            t.lines()
                .find_map(|l| l.trim().strip_prefix("gateway: ").map(str::to_owned))
        });
        println!("{:#?}", read(gw.as_deref()));
    }
}
