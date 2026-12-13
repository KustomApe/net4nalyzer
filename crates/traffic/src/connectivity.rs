//! Connection history: outages of the local network, the internet line and DNS, worked out from
//! the latency pings, with how long the app was watching so uptime can be computed.
//!
//! Persisted in `connectivity.json`.

use net4nalyzer_common::{format, store};
use serde::{Deserialize, Serialize};

const FILE: &str = "connectivity.json";
/// Outages kept (oldest dropped).
pub const LIMIT: usize = 2000;
/// A watch session that resumes within this many seconds continues the previous one.
const SESSION_GAP: f64 = 180.0;
/// Sessions are kept this long (seconds).
const KEEP_SESSIONS: f64 = 400.0 * 86_400.0;

/// Where the connection broke.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum OutageKind {
    /// The router didn't answer (or there was no network at all): Wi-Fi, cable or router.
    Lan,
    /// The router answered but nothing beyond it: the line or the provider.
    Internet,
    /// Addresses on the internet answered but names didn't resolve.
    Dns,
}

impl OutageKind {
    pub fn label(self) -> &'static str {
        match self {
            OutageKind::Lan => "LAN (ルーターまで)",
            OutageKind::Internet => "回線 (ルーターの先)",
            OutageKind::Dns => "DNS のみ",
        }
    }

    /// How far packets got.
    pub fn reach(self) -> &'static str {
        match self {
            OutageKind::Lan => "ルーターに届かない",
            OutageKind::Internet => "ルーターまでは届くが、インターネットに届かない",
            OutageKind::Dns => "インターネットには届くが、名前解決に失敗",
        }
    }
}

/// One outage. `end` is `None` while it lasts.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Outage {
    pub start: f64,
    pub end: Option<f64>,
    pub kind: OutageKind,
}

impl Outage {
    /// Seconds it lasted, or has lasted until `now`.
    pub fn duration(&self, now: f64) -> f64 {
        (self.end.unwrap_or(now) - self.start).max(0.0)
    }

    /// The part of it inside `[from, to)`, in seconds.
    pub fn overlap(&self, from: f64, to: f64, now: f64) -> f64 {
        let end = self.end.unwrap_or(now).min(to);
        (end - self.start.max(from)).max(0.0)
    }
}

/// A span of time the app was watching.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct Session {
    pub start: f64,
    pub end: f64,
}

/// What one round of pings saw. `gateway` is `None` when there is no router to ping;
/// `dns` is `None` when it wasn't checked this round.
#[derive(Debug, Clone, Copy, PartialEq, Default)]
pub struct Observation {
    pub connected: bool,
    pub gateway: Option<bool>,
    pub internet: bool,
    pub dns: Option<bool>,
}

impl Observation {
    /// The kind of outage this round shows, `None` when all is well. A round that didn't check
    /// DNS can't show a DNS outage.
    pub fn problem(&self) -> Option<OutageKind> {
        if !self.connected || self.gateway == Some(false) {
            return Some(OutageKind::Lan);
        }
        if !self.internet {
            return Some(if self.gateway.is_none() {
                OutageKind::Lan
            } else {
                OutageKind::Internet
            });
        }
        if self.dns == Some(false) {
            return Some(OutageKind::Dns);
        }
        None
    }
}

/// What [`ConnectivityLog::observe`] changed.
#[derive(Debug, Clone, PartialEq)]
pub enum Change {
    Started(Outage),
    /// The outage ended (its `end` is set).
    Ended(Outage),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct Stored {
    #[serde(default)]
    outages: Vec<Outage>,
    #[serde(default)]
    sessions: Vec<Session>,
    #[serde(default = "default_threshold")]
    threshold: u32,
}

fn default_threshold() -> u32 {
    3
}

/// The outage history and the state machine that feeds it.
#[derive(Debug, Clone)]
pub struct ConnectivityLog {
    outages: Vec<Outage>,
    sessions: Vec<Session>,
    threshold: u32,
    /// Consecutive bad rounds and the first one's time and kind.
    failing: Option<(u32, f64, OutageKind)>,
    good_streak: u32,
    last_save: f64,
    /// Off for logs that live only in memory (tests).
    persist: bool,
}

impl Default for ConnectivityLog {
    fn default() -> Self {
        ConnectivityLog::from_stored(Stored {
            outages: Vec::new(),
            sessions: Vec::new(),
            threshold: default_threshold(),
        })
    }
}

/// Choices for "consecutive failed rounds before it counts as an outage".
pub const THRESHOLDS: [u32; 4] = [2, 3, 5, 10];

impl ConnectivityLog {
    fn from_stored(s: Stored) -> Self {
        ConnectivityLog {
            outages: s.outages,
            sessions: s.sessions,
            threshold: s.threshold.max(1),
            failing: None,
            good_streak: 0,
            last_save: 0.0,
            persist: true,
        }
    }

    /// Reads `connectivity.json`. An outage still open from a previous run is closed at the end
    /// of that run's last session: what happened after is unknown.
    pub fn load() -> Self {
        let mut log = store::load::<Stored>(FILE).map_or_else(Self::default, Self::from_stored);
        let last_end = log.sessions.last().map(|s| s.end);
        for o in &mut log.outages {
            if o.end.is_none() {
                o.end = Some(last_end.unwrap_or(o.start).max(o.start));
            }
        }
        log
    }

    pub fn save(&self) {
        if !self.persist {
            return;
        }
        let _ = store::save(
            FILE,
            &Stored {
                outages: self.outages.clone(),
                sessions: self.sessions.clone(),
                threshold: self.threshold,
            },
        );
    }

    /// Outages, oldest first.
    pub fn outages(&self) -> &[Outage] {
        &self.outages
    }

    pub fn sessions(&self) -> &[Session] {
        &self.sessions
    }

    /// Consecutive failed rounds (about 2 s each) before an outage is recorded.
    pub fn threshold(&self) -> u32 {
        self.threshold
    }

    pub fn set_threshold(&mut self, n: u32) {
        self.threshold = n.max(1);
        self.save();
    }

    /// The outage going on now, if any.
    pub fn current(&self) -> Option<&Outage> {
        self.outages.last().filter(|o| o.end.is_none())
    }

    /// Extends the watch session to `now` (or starts one).
    fn watch(&mut self, now: f64) {
        match self.sessions.last_mut() {
            Some(s) if now - s.end <= SESSION_GAP && now >= s.end => s.end = now,
            _ => self.sessions.push(Session {
                start: now,
                end: now,
            }),
        }
        self.sessions.retain(|s| s.end >= now - KEEP_SESSIONS);
    }

    /// Feeds one round. Returns what changed; saves on changes and once a minute otherwise.
    pub fn observe(&mut self, now: f64, obs: Observation) -> Option<Change> {
        self.watch(now);
        let change = match obs.problem() {
            Some(kind) => {
                self.good_streak = 0;
                let (n, since, first_kind) = match self.failing {
                    Some((n, since, k)) => (n + 1, since, k),
                    None => (1, now, kind),
                };
                // The worst place it broke during the streak names the outage (LAN < line < DNS).
                let kind = worst(first_kind, kind);
                self.failing = Some((n, since, kind));
                match self.outages.last_mut() {
                    Some(o) if o.end.is_none() => {
                        o.kind = worst(o.kind, kind);
                        None
                    }
                    _ if n >= self.threshold => {
                        let o = Outage {
                            start: since,
                            end: None,
                            kind,
                        };
                        self.outages.push(o.clone());
                        if self.outages.len() > LIMIT {
                            self.outages.remove(0);
                        }
                        Some(Change::Started(o))
                    }
                    _ => None,
                }
            }
            None => {
                self.failing = None;
                self.good_streak += 1;
                match self.outages.last_mut() {
                    // Two good rounds in a row end it, dated at the first.
                    Some(o) if o.end.is_none() && self.good_streak >= 2 => {
                        o.end = Some(now - 2.0_f64.min(now - o.start));
                        Some(Change::Ended(o.clone()))
                    }
                    _ => None,
                }
            }
        };
        if change.is_some() || now - self.last_save >= 60.0 {
            self.last_save = now;
            self.save();
        }
        change
    }

    /// Seconds watched within `[from, to)`.
    pub fn watched(&self, from: f64, to: f64) -> f64 {
        self.sessions
            .iter()
            .map(|s| (s.end.min(to) - s.start.max(from)).max(0.0))
            .sum()
    }

    /// Seconds of outage within `[from, to)`.
    pub fn down(&self, from: f64, to: f64, now: f64) -> f64 {
        self.outages.iter().map(|o| o.overlap(from, to, now)).sum()
    }

    /// Uptime in percent over `[from, to)`, `None` when the app wasn't watching then.
    pub fn uptime(&self, from: f64, to: f64, now: f64) -> Option<f64> {
        let watched = self.watched(from, to);
        if watched < 1.0 {
            return None;
        }
        let down = self.down(from, to, now).min(watched);
        Some((1.0 - down / watched) * 100.0)
    }

    /// Outages that overlap `[from, to)`, newest first.
    pub fn outages_between(&self, from: f64, to: f64, now: f64) -> Vec<&Outage> {
        self.outages
            .iter()
            .rev()
            .filter(|o| o.start < to && o.end.unwrap_or(now) >= from)
            .collect()
    }

    /// The history as CSV (UTF-8 with BOM, CRLF): 開始, 終了, 継続秒, 種類, 状況.
    pub fn to_csv(&self, now: f64) -> String {
        let mut lines = vec!["開始,終了,継続秒,種類,状況".to_owned()];
        for o in self.outages.iter().rev() {
            lines.push(format!(
                "{},{},{:.0},{},{}",
                format::timestamp(o.start),
                o.end
                    .map(format::timestamp)
                    .unwrap_or_else(|| "継続中".into()),
                o.duration(now),
                o.kind.label(),
                o.kind.reach()
            ));
        }
        format!("\u{FEFF}{}\r\n", lines.join("\r\n"))
    }

    /// `接続履歴-20261213-1405.csv`.
    pub fn csv_filename() -> String {
        let compact: String = format::timestamp(store::now())
            .chars()
            .filter(|c| c.is_ascii_digit())
            .collect();
        format!("接続履歴-{}-{}.csv", &compact[..8], &compact[8..12])
    }
}

fn rank(k: OutageKind) -> u8 {
    match k {
        OutageKind::Lan => 0,
        OutageKind::Internet => 1,
        OutageKind::Dns => 2,
    }
}

/// The nearer break of the two: a LAN outage explains a line outage, which explains DNS.
fn worst(a: OutageKind, b: OutageKind) -> OutageKind {
    if rank(a) <= rank(b) { a } else { b }
}

#[cfg(test)]
mod tests {
    use super::*;

    const OK: Observation = Observation {
        connected: true,
        gateway: Some(true),
        internet: true,
        dns: None,
    };
    const LINE_DOWN: Observation = Observation {
        connected: true,
        gateway: Some(true),
        internet: false,
        dns: None,
    };
    const ROUTER_DOWN: Observation = Observation {
        connected: true,
        gateway: Some(false),
        internet: false,
        dns: None,
    };

    fn temp_log() -> ConnectivityLog {
        ConnectivityLog {
            persist: false,
            ..ConnectivityLog::default()
        }
    }

    #[test]
    fn classifies_rounds() {
        assert_eq!(OK.problem(), None);
        assert_eq!(LINE_DOWN.problem(), Some(OutageKind::Internet));
        assert_eq!(ROUTER_DOWN.problem(), Some(OutageKind::Lan));
        let offline = Observation::default();
        assert_eq!(offline.problem(), Some(OutageKind::Lan));
        let dns = Observation {
            dns: Some(false),
            ..OK
        };
        assert_eq!(dns.problem(), Some(OutageKind::Dns));
        let no_router = Observation {
            gateway: None,
            internet: false,
            ..OK
        };
        assert_eq!(no_router.problem(), Some(OutageKind::Lan));
    }

    #[test]
    fn needs_a_streak_to_start_and_two_good_rounds_to_end() {
        let mut log = temp_log();
        assert_eq!(log.threshold(), 3);
        assert_eq!(log.observe(0.0, OK), None);
        assert_eq!(log.observe(2.0, LINE_DOWN), None);
        assert_eq!(log.observe(4.0, LINE_DOWN), None);
        // A single good round resets the streak.
        assert_eq!(log.observe(6.0, OK), None);
        assert_eq!(log.observe(8.0, LINE_DOWN), None);
        assert_eq!(log.observe(10.0, ROUTER_DOWN), None);
        match log.observe(12.0, LINE_DOWN) {
            Some(Change::Started(o)) => {
                assert_eq!(o.start, 8.0);
                assert_eq!(o.kind, OutageKind::Lan);
            }
            other => panic!("{other:?}"),
        }
        assert!(log.current().is_some());
        assert_eq!(log.observe(14.0, OK), None);
        match log.observe(16.0, OK) {
            Some(Change::Ended(o)) => assert_eq!(o.end, Some(14.0)),
            other => panic!("{other:?}"),
        }
        assert!(log.current().is_none());
        assert_eq!(log.outages().len(), 1);
    }

    #[test]
    fn uptime_counts_only_watched_time() {
        let mut log = temp_log();
        for t in (0..=100).map(|i| f64::from(i) * 2.0) {
            let obs = if (50.0..70.0).contains(&t) {
                LINE_DOWN
            } else {
                OK
            };
            log.observe(t, obs);
        }
        // Down from 50 to 70 (ended at the first good round), watched 0…200.
        assert_eq!(log.watched(0.0, 1000.0), 200.0);
        assert_eq!(log.down(0.0, 1000.0, 200.0), 20.0);
        assert_eq!(log.uptime(0.0, 1000.0, 200.0), Some(90.0));
        assert_eq!(log.uptime(500.0, 1000.0, 200.0), None);
        // A gap longer than the session gap starts a new session.
        log.observe(1000.0, OK);
        assert_eq!(log.sessions().len(), 2);
        assert_eq!(log.outages_between(0.0, 60.0, 1000.0).len(), 1);
        assert!(log.outages_between(80.0, 90.0, 1000.0).is_empty());
    }

    #[test]
    fn persists_and_closes_open_outages() {
        crate::testutil::with_temp_store("connectivity", || {
            let mut log = ConnectivityLog::load();
            log.set_threshold(2);
            log.observe(100.0, ROUTER_DOWN);
            log.observe(102.0, ROUTER_DOWN);
            log.observe(130.0, ROUTER_DOWN);
            log.save();
            let again = ConnectivityLog::load();
            assert_eq!(again.threshold(), 2);
            assert_eq!(again.outages().len(), 1);
            assert_eq!(again.outages()[0].end, Some(130.0));
            let csv = again.to_csv(200.0);
            assert!(csv.starts_with("\u{FEFF}開始,終了,継続秒,種類,状況\r\n"));
            assert!(csv.contains(",30,LAN (ルーターまで),"));
        });
    }
}
