//! Inbound connections from the internet, gathered by country for the inbound map: the ones open
//! now (from the latest [`ConnectionsSnapshot`]) and the ones logged earlier (the `in|ADDRESS|PORT`
//! events in the security log).

use std::collections::{BTreeSet, HashMap};

use crate::connections::ConnectionsSnapshot;
use crate::events::{EventKind, SecurityEvent};
use crate::geoip::AsInfo;
use crate::scope::AddressScope;

/// One address that connected to this Mac.
#[derive(Debug, Clone, PartialEq)]
pub struct Peer {
    pub address: String,
    pub info: Option<AsInfo>,
    /// Local ports it connected to.
    pub ports: BTreeSet<u16>,
    /// Connections open now.
    pub live: usize,
    /// Logged inbound events in the period.
    pub logged: usize,
    /// Unix seconds of the latest sighting.
    pub last: f64,
}

/// Every peer from one country.
#[derive(Debug, Clone, PartialEq)]
pub struct CountryInbound {
    /// ISO 3166 alpha-2; empty when unknown.
    pub code: String,
    /// Most recent first.
    pub peers: Vec<Peer>,
}

impl CountryInbound {
    pub fn live(&self) -> usize {
        self.peers.iter().map(|p| p.live).sum()
    }

    pub fn logged(&self) -> usize {
        self.peers.iter().map(|p| p.logged).sum()
    }

    /// Connections open now plus logged ones: the size of its marker.
    pub fn weight(&self) -> usize {
        self.live() + self.logged()
    }

    pub fn last(&self) -> f64 {
        self.peers.iter().map(|p| p.last).fold(0.0, f64::max)
    }

    pub fn ports(&self) -> BTreeSet<u16> {
        self.peers
            .iter()
            .flat_map(|p| p.ports.iter().copied())
            .collect()
    }
}

/// `in|203.0.113.7|22` → (address, port).
pub fn parse_key(key: &str) -> Option<(&str, u16)> {
    let rest = key.strip_prefix("in|")?;
    let (address, port) = rest.rsplit_once('|')?;
    Some((address, port.parse().ok()?))
}

/// Inbound connections from internet addresses: open now in `snapshot`, and logged in `events`
/// since `since` (Unix seconds; `None` leaves the log out). `lookup` gives an address's AS and
/// country. Countries with the most connections first; the unknown country last.
pub fn gather(
    snapshot: Option<&ConnectionsSnapshot>,
    events: &[SecurityEvent],
    since: Option<f64>,
    lookup: impl Fn(&str) -> Option<AsInfo>,
) -> Vec<CountryInbound> {
    let mut peers: HashMap<String, Peer> = HashMap::new();
    let mut add = |address: &str, port: u16, live: bool, at: f64| {
        if AddressScope::of(address) != AddressScope::Internet {
            return;
        }
        let p = peers.entry(address.to_owned()).or_insert_with(|| Peer {
            address: address.to_owned(),
            info: None,
            ports: BTreeSet::new(),
            live: 0,
            logged: 0,
            last: 0.0,
        });
        p.ports.insert(port);
        if live {
            p.live += 1;
        } else {
            p.logged += 1;
        }
        p.last = p.last.max(at);
    };
    if let Some(snap) = snapshot {
        for c in snap.connections.iter().filter(|c| c.inbound) {
            add(&c.remote_address, c.local_port, true, snap.updated_at);
        }
    }
    if let Some(since) = since {
        for e in events
            .iter()
            .filter(|e| e.kind == EventKind::Connection && e.date >= since)
        {
            if let Some((address, port)) = e.key.as_deref().and_then(parse_key) {
                add(address, port, false, e.date);
            }
        }
    }

    let mut countries: HashMap<String, Vec<Peer>> = HashMap::new();
    for (_, mut p) in peers {
        p.info = lookup(&p.address);
        let code = p
            .info
            .as_ref()
            .map(|i| i.country.clone())
            .unwrap_or_default();
        countries.entry(code).or_default().push(p);
    }
    let mut out: Vec<CountryInbound> = countries
        .into_iter()
        .map(|(code, mut peers)| {
            peers.sort_by(|a, b| {
                (b.live > 0)
                    .cmp(&(a.live > 0))
                    .then(b.last.total_cmp(&a.last))
                    .then(a.address.cmp(&b.address))
            });
            CountryInbound { code, peers }
        })
        .collect();
    out.sort_by(|a, b| {
        a.code
            .is_empty()
            .cmp(&b.code.is_empty())
            .then(b.live().cmp(&a.live()))
            .then(b.weight().cmp(&a.weight()))
            .then(a.code.cmp(&b.code))
    });
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::connections::NetConnection;
    use crate::events::Severity;
    use crate::signing::SigningStatus;

    fn conn(remote: &str, local_port: u16, inbound: bool) -> NetConnection {
        NetConnection {
            proto: "tcp4".into(),
            local_address: "192.168.1.10".into(),
            local_port,
            remote_address: remote.into(),
            remote_port: 50000,
            state: "Established".into(),
            process: "sshd".into(),
            pid: 1,
            bytes_in: 0.0,
            bytes_out: 0.0,
            inbound,
            signing: SigningStatus::Apple,
            path: None,
        }
    }

    fn event(key: &str, date: f64) -> SecurityEvent {
        let mut e = SecurityEvent::new(EventKind::Connection, Severity::Critical, "t", "d")
            .with_key(key, 3600.0);
        e.date = date;
        e
    }

    fn lookup(ip: &str) -> Option<AsInfo> {
        let country = match ip {
            "203.0.113.7" | "203.0.113.8" => "CN",
            "198.51.100.1" => "US",
            _ => return None,
        };
        Some(AsInfo {
            asn: 64500,
            country: country.into(),
            org: "Example".into(),
        })
    }

    #[test]
    fn parses_event_keys() {
        assert_eq!(parse_key("in|203.0.113.7|22"), Some(("203.0.113.7", 22)));
        assert_eq!(parse_key("in|2001:db8::1|443"), Some(("2001:db8::1", 443)));
        assert_eq!(parse_key("listen|tcp4|*|22"), None);
        assert_eq!(parse_key("in|203.0.113.7|x"), None);
    }

    #[test]
    fn groups_live_and_logged_by_country() {
        let snap = ConnectionsSnapshot {
            listeners: vec![],
            connections: vec![
                conn("203.0.113.7", 22, true),
                conn("198.51.100.1", 443, false), // outbound: left out
                conn("192.168.1.20", 22, true),   // LAN: left out
            ],
            remote_names: Default::default(),
            updated_at: 1000.0,
            new_events: vec![],
        };
        let events = vec![
            event("in|203.0.113.8|5900", 900.0),
            event("in|203.0.113.7|22", 800.0),
            event("in|198.51.100.1|22", 100.0), // before the period
            event("in|192.0.2.99|22", 950.0),   // unknown country
            event("listen|tcp4|*|22", 950.0),
        ];
        let out = gather(Some(&snap), &events, Some(500.0), lookup);
        let codes: Vec<&str> = out.iter().map(|c| c.code.as_str()).collect();
        assert_eq!(codes, ["CN", ""]);
        let cn = &out[0];
        assert_eq!((cn.live(), cn.logged(), cn.weight()), (1, 2, 3));
        assert_eq!(cn.peers[0].address, "203.0.113.7"); // live first
        assert_eq!(cn.ports().into_iter().collect::<Vec<_>>(), [22, 5900]);
        assert_eq!(cn.last(), 1000.0);

        // Live only.
        let now = gather(Some(&snap), &events, None, lookup);
        assert_eq!(now.len(), 1);
        assert_eq!(now[0].weight(), 1);
    }
}
