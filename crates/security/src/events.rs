//! The security event log: things worth a look (a new device, an inbound connection, a changed
//! setting…), persisted in `security-events.json`, with acknowledge, notification preferences
//! (`security-prefs.json`) and CSV export.

use net4nalyzer_common::{format, store};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};

const EVENTS_FILE: &str = "security-events.json";
const PREFS_FILE: &str = "security-prefs.json";
/// The log keeps at most this many events (oldest dropped).
pub const LIMIT: usize = 2000;
/// Default dedupe window for events that carry a key: one hour.
pub const DEFAULT_QUIET_SECS: f64 = 3600.0;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    Info,
    Warning,
    Critical,
}

impl Severity {
    pub const ALL: [Severity; 3] = [Severity::Info, Severity::Warning, Severity::Critical];

    /// Japanese label: 情報 / 注意 / 警告.
    pub fn label(self) -> &'static str {
        match self {
            Severity::Info => "情報",
            Severity::Warning => "注意",
            Severity::Critical => "警告",
        }
    }
}

/// The kind of thing an event is about (Swift: `Category`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum EventKind {
    Device,
    Connection,
    Listener,
    Setting,
    Account,
    Persistence,
    Arp,
    Dns,
    PortMap,
    /// Rogue DHCP servers and unexpected router advertisements.
    Rogue,
}

impl EventKind {
    pub const ALL: [EventKind; 10] = [
        EventKind::Device,
        EventKind::Connection,
        EventKind::Listener,
        EventKind::Setting,
        EventKind::Account,
        EventKind::Persistence,
        EventKind::Arp,
        EventKind::Dns,
        EventKind::PortMap,
        EventKind::Rogue,
    ];

    /// Japanese label.
    pub fn label(self) -> &'static str {
        match self {
            EventKind::Device => "LAN の機器",
            EventKind::Connection => "着信・通信",
            EventKind::Listener => "待ち受けポート",
            EventKind::Setting => "設定の変化",
            EventKind::Account => "アカウント・ログイン",
            EventKind::Persistence => "自動起動",
            EventKind::Arp => "なりすまし",
            EventKind::Dns => "DNS",
            EventKind::PortMap => "ポート開放",
            EventKind::Rogue => "不正な DHCP・RA",
        }
    }
}

/// One logged event.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SecurityEvent {
    /// Unique within the log.
    pub id: String,
    /// Unix seconds.
    #[serde(deserialize_with = "net4nalyzer_common::store::de_time")]
    pub date: f64,
    /// The Swift app stored severity as 0/1/2.
    #[serde(deserialize_with = "de_severity")]
    pub severity: Severity,
    /// The Swift app called it `category`.
    #[serde(alias = "category")]
    pub kind: EventKind,
    pub title: String,
    pub detail: String,
    pub acknowledged: bool,
    /// Deduplication key: an event whose key was logged less than `quiet_secs` ago is dropped.
    pub key: Option<String>,
    /// Dedupe window for `key`. Not persisted.
    #[serde(skip, default = "default_quiet")]
    pub quiet_secs: f64,
}

fn de_severity<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Severity, D::Error> {
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum Stored {
        Name(Severity),
        Swift(u8),
    }
    match Stored::deserialize(d)? {
        Stored::Name(s) => Ok(s),
        Stored::Swift(n) => Severity::ALL
            .get(usize::from(n))
            .copied()
            .ok_or_else(|| serde::de::Error::custom(format!("severity {n}"))),
    }
}

fn default_quiet() -> f64 {
    DEFAULT_QUIET_SECS
}

static SEQ: AtomicU64 = AtomicU64::new(0);

impl SecurityEvent {
    /// A new, unacknowledged event dated now. Use this for anything the app wants to log
    /// (LAN scanner alerts: `EventKind::Device` / `EventKind::Arp`).
    pub fn new(
        kind: EventKind,
        severity: Severity,
        title: impl Into<String>,
        detail: impl Into<String>,
    ) -> Self {
        let now = store::now();
        SecurityEvent {
            id: format!(
                "{:x}-{:x}",
                (now * 1000.0) as u64,
                SEQ.fetch_add(1, Ordering::Relaxed)
            ),
            date: now,
            severity,
            kind,
            title: title.into(),
            detail: detail.into(),
            acknowledged: false,
            key: None,
            quiet_secs: DEFAULT_QUIET_SECS,
        }
    }

    /// Sets the dedupe key; the same key is ignored for `quiet_secs` after it was last logged.
    pub fn with_key(mut self, key: impl Into<String>, quiet_secs: f64) -> Self {
        self.key = Some(key.into());
        self.quiet_secs = quiet_secs;
        self
    }

    /// Warning or worse.
    pub fn is_serious(&self) -> bool {
        self.severity >= Severity::Warning
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct Prefs {
    notify: bool,
    notify_threshold: Severity,
}

impl Default for Prefs {
    fn default() -> Self {
        Prefs {
            notify: true,
            notify_threshold: Severity::Warning,
        }
    }
}

/// Persistent log of security events (newest first) and the notification preferences.
#[derive(Debug)]
pub struct EventLog {
    events: Vec<SecurityEvent>,
    prefs: Prefs,
    last_by_key: HashMap<String, f64>,
}

impl Default for EventLog {
    fn default() -> Self {
        Self::load()
    }
}

impl EventLog {
    /// Reads the log and preferences from the data directory (empty / defaults when missing).
    pub fn load() -> Self {
        EventLog {
            events: store::load(EVENTS_FILE).unwrap_or_default(),
            prefs: store::load(PREFS_FILE).unwrap_or_default(),
            last_by_key: HashMap::new(),
        }
    }

    /// Events, newest first.
    pub fn events(&self) -> &[SecurityEvent] {
        &self.events
    }

    pub fn unacknowledged(&self) -> Vec<&SecurityEvent> {
        self.events.iter().filter(|e| !e.acknowledged).collect()
    }

    /// Unreviewed events of Warning or Critical severity; the menu bar shows ⚠︎ while this is above zero.
    pub fn unacknowledged_serious(&self) -> usize {
        self.events
            .iter()
            .filter(|e| !e.acknowledged && e.is_serious())
            .count()
    }

    /// Records `event` unless its key is still quiet; saves. Returns the recorded event.
    pub fn push(&mut self, event: SecurityEvent) -> Option<SecurityEvent> {
        let recorded = self.insert(event);
        if recorded.is_some() {
            self.save();
        }
        recorded
    }

    /// [`push`](Self::push) for several events with a single save; returns those actually recorded,
    /// in the order given. Pass the result to [`notifiable`](Self::notifiable).
    pub fn push_all(
        &mut self,
        events: impl IntoIterator<Item = SecurityEvent>,
    ) -> Vec<SecurityEvent> {
        let recorded: Vec<_> = events.into_iter().filter_map(|e| self.insert(e)).collect();
        if !recorded.is_empty() {
            self.save();
        }
        recorded
    }

    /// [`push`](Self::push) without saving, for headless previews' sample events.
    pub fn push_unsaved(&mut self, event: SecurityEvent) -> Option<SecurityEvent> {
        self.insert(event)
    }

    fn insert(&mut self, mut event: SecurityEvent) -> Option<SecurityEvent> {
        if let Some(key) = &event.key {
            let last = self.last_by_key.get(key).copied().or_else(|| {
                self.events
                    .iter()
                    .find(|e| e.key.as_ref() == Some(key))
                    .map(|e| e.date)
            });
            if last.is_some_and(|l| event.date - l < event.quiet_secs) {
                return None;
            }
            self.last_by_key.insert(key.clone(), event.date);
        }
        event.acknowledged = false;
        self.events.insert(0, event.clone());
        self.events.truncate(LIMIT);
        Some(event)
    }

    pub fn acknowledge(&mut self, id: &str) {
        if let Some(e) = self.events.iter_mut().find(|e| e.id == id) {
            e.acknowledged = true;
            self.save();
        }
    }

    pub fn acknowledge_all(&mut self) {
        for e in &mut self.events {
            e.acknowledged = true;
        }
        self.save();
    }

    pub fn clear(&mut self) {
        self.events.clear();
        self.save();
    }

    /// Writes the events to `security-events.json` (errors are ignored: the log is best effort).
    pub fn save(&self) {
        let _ = store::save(EVENTS_FILE, &self.events);
    }

    // MARK: notifications

    /// Whether macOS notifications are wanted (default on).
    pub fn notify(&self) -> bool {
        self.prefs.notify
    }

    /// Lowest severity that is notified (default Warning).
    pub fn notify_threshold(&self) -> Severity {
        self.prefs.notify_threshold
    }

    pub fn set_notify(&mut self, on: bool) {
        self.prefs.notify = on;
        let _ = store::save(PREFS_FILE, &self.prefs);
    }

    pub fn set_notify_threshold(&mut self, severity: Severity) {
        self.prefs.notify_threshold = severity;
        let _ = store::save(PREFS_FILE, &self.prefs);
    }

    /// Which of the just-recorded `new` events to post as macOS notifications (none when
    /// notifications are off; otherwise those at or above the threshold).
    /// Notification title: `[{severity.label()}] {title}`, body: `detail`, sound for Critical.
    pub fn notifiable(&self, new: &[SecurityEvent]) -> Vec<SecurityEvent> {
        if !self.prefs.notify {
            return Vec::new();
        }
        new.iter()
            .filter(|e| e.severity >= self.prefs.notify_threshold)
            .cloned()
            .collect()
    }

    // MARK: export

    /// Suggested file name: `セキュリティログ-20261213-1405.csv`.
    pub fn csv_filename() -> String {
        let stamp = format::timestamp(store::now());
        let compact: String = stamp.chars().filter(|c| c.is_ascii_digit()).collect();
        format!("セキュリティログ-{}-{}.csv", &compact[..8], &compact[8..12])
    }

    /// All events as CSV (UTF-8 with BOM, CRLF), header: 日時, 重要度, 分類, 内容, 詳細, 確認済み.
    pub fn to_csv(&self) -> String {
        events_to_csv(&self.events)
    }

    pub fn export_csv(&self, path: &std::path::Path) -> std::io::Result<()> {
        std::fs::write(path, self.to_csv())
    }
}

/// CSV text for `events` (see [`EventLog::to_csv`]).
pub fn events_to_csv(events: &[SecurityEvent]) -> String {
    let mut lines = vec![
        ["日時", "重要度", "分類", "内容", "詳細", "確認済み"]
            .map(csv_escape)
            .join(","),
    ];
    for e in events {
        let ts = format::timestamp(e.date);
        let ack = if e.acknowledged { "はい" } else { "" };
        lines.push(
            [
                ts.as_str(),
                e.severity.label(),
                e.kind.label(),
                &e.title,
                &e.detail,
                ack,
            ]
            .map(csv_escape)
            .join(","),
        );
    }
    format!("\u{FEFF}{}\r\n", lines.join("\r\n"))
}

/// RFC 4180 quoting; also neutralizes cells that spreadsheets would run as formulas.
pub fn csv_escape(value: &str) -> String {
    let mut v = value.to_owned();
    if v.starts_with(['=', '+', '-', '@', '\t', '\r']) {
        v.insert(0, '\'');
    }
    if v.contains([',', '"', '\r', '\n']) {
        v = format!("\"{}\"", v.replace('"', "\"\""));
    }
    v
}

#[cfg(test)]
mod tests {
    use super::*;

    use crate::testutil::with_temp_store;

    fn ev(sev: Severity, title: &str) -> SecurityEvent {
        SecurityEvent::new(EventKind::Device, sev, title, "detail")
    }

    #[test]
    fn dedupes_by_key_and_persists() {
        with_temp_store("dedupe", || {
            let mut log = EventLog::load();
            assert!(
                log.push(ev(Severity::Warning, "a").with_key("k", 3600.0))
                    .is_some()
            );
            assert!(
                log.push(ev(Severity::Warning, "b").with_key("k", 3600.0))
                    .is_none()
            );
            assert!(log.push(ev(Severity::Info, "c")).is_some());
            assert_eq!(log.events().len(), 2);
            assert_eq!(log.events()[0].title, "c");
            // A restart still knows the key.
            let mut again = EventLog::load();
            assert_eq!(again.events().len(), 2);
            assert!(
                again
                    .push(ev(Severity::Warning, "d").with_key("k", 3600.0))
                    .is_none()
            );
            assert!(
                again
                    .push(ev(Severity::Warning, "e").with_key("k", 0.0))
                    .is_some()
            );
        });
    }

    #[test]
    fn counts_unacknowledged_serious() {
        with_temp_store("ack", || {
            let mut log = EventLog::load();
            log.push_all([
                ev(Severity::Info, "i"),
                ev(Severity::Warning, "w"),
                ev(Severity::Critical, "c"),
            ]);
            assert_eq!(log.unacknowledged_serious(), 2);
            let id = log
                .events()
                .iter()
                .find(|e| e.title == "w")
                .unwrap()
                .id
                .clone();
            log.acknowledge(&id);
            assert_eq!(log.unacknowledged_serious(), 1);
            log.acknowledge_all();
            assert_eq!(log.unacknowledged_serious(), 0);
            assert!(log.unacknowledged().is_empty());
            log.clear();
            assert!(EventLog::load().events().is_empty());
        });
    }

    #[test]
    fn notification_preferences() {
        with_temp_store("notify", || {
            let mut log = EventLog::load();
            assert!(log.notify());
            assert_eq!(log.notify_threshold(), Severity::Warning);
            let new = vec![
                ev(Severity::Info, "i"),
                ev(Severity::Warning, "w"),
                ev(Severity::Critical, "c"),
            ];
            let titles = |v: Vec<SecurityEvent>| v.into_iter().map(|e| e.title).collect::<Vec<_>>();
            assert_eq!(titles(log.notifiable(&new)), ["w", "c"]);
            log.set_notify_threshold(Severity::Critical);
            assert_eq!(titles(log.notifiable(&new)), ["c"]);
            log.set_notify(false);
            assert!(log.notifiable(&new).is_empty());
            let reloaded = EventLog::load();
            assert!(!reloaded.notify());
            assert_eq!(reloaded.notify_threshold(), Severity::Critical);
        });
    }

    #[test]
    fn caps_the_log() {
        with_temp_store("cap", || {
            let mut log = EventLog::load();
            log.push_all((0..LIMIT + 5).map(|i| ev(Severity::Info, &i.to_string())));
            assert_eq!(log.events().len(), LIMIT);
            assert_eq!(log.events()[0].title, (LIMIT + 4).to_string());
        });
    }

    #[test]
    fn csv_is_escaped() {
        assert_eq!(csv_escape("plain"), "plain");
        assert_eq!(csv_escape("a,b"), "\"a,b\"");
        assert_eq!(csv_escape("say \"hi\""), "\"say \"\"hi\"\"\"");
        assert_eq!(csv_escape("=SUM(A1)"), "'=SUM(A1)");
        let mut e = ev(Severity::Critical, "ルーター, 変化");
        e.acknowledged = true;
        let csv = events_to_csv(&[e]);
        assert!(csv.starts_with("\u{FEFF}日時,重要度,分類,内容,詳細,確認済み\r\n"));
        assert!(csv.contains(",警告,LAN の機器,\"ルーター, 変化\",detail,はい\r\n"));
        assert!(EventLog::csv_filename().starts_with("セキュリティログ-20"));
    }
}

#[cfg(test)]
mod swift_import_tests {
    use super::*;

    #[test]
    fn reads_events_written_by_the_swift_app() {
        let json = r#"[{"acknowledged":false,"category":"connection","id":"A","severity":2,"date":818707016.3,
            "detail":"d","title":"t","key":"k"}]"#;
        let events: Vec<SecurityEvent> = serde_json::from_str(json).unwrap();
        assert_eq!(events[0].severity, Severity::Critical);
        assert_eq!(events[0].kind, EventKind::Connection);
        assert!(events[0].date > 1.7e9);
        // Our own shape still round-trips.
        let back: Vec<SecurityEvent> =
            serde_json::from_str(&serde_json::to_string(&events).unwrap()).unwrap();
        assert_eq!(back, events);
    }
}
