//! Finished calls, kept in `calls.json`, and what they add up to: by hour of day, by network,
//! by app and by cause, with plain-language findings ("calls between 18:00 and 21:00 are
//! unstable 28% of the time").

use crate::call::{CallSession, Cause, Level, MeetingApp, PathSums};
use net4nalyzer_common::{format, store};
use serde::{Deserialize, Serialize};

/// File name inside the app's data directory.
pub const STORE_FILE: &str = "calls.json";
/// Calls kept.
pub const MAX_RECORDS: usize = 1000;
/// Shorter calls (a test, a misdetection) are not kept.
pub const MIN_DURATION: f64 = 30.0;
/// A cause counts for a call when it was present this share of the call's readings, or more.
pub const CAUSE_SHARE: f64 = 0.1;
/// Groups (an hour band, a network) need this much call time before findings are drawn from them.
pub const MIN_GROUP_SECONDS: f64 = 600.0;

/// One finished call.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CallRecord {
    pub app: MeetingApp,
    /// Unix seconds.
    pub started: f64,
    pub ended: f64,
    /// Seconds at each level (good, fair, poor).
    pub seconds: [f64; 3],
    /// Media bytes.
    pub downloaded: f64,
    pub uploaded: f64,
    /// Causes with the number of readings they were present in.
    pub causes: Vec<(Cause, u32)>,
    /// Seconds at each level per local hour of day.
    #[serde(default)]
    pub hours: Vec<(u8, [f64; 3])>,
    #[serde(default)]
    pub network: Option<String>,
    #[serde(default)]
    pub wired: bool,
    /// Averages over the call of the internet path's RTT and jitter (ms) and loss (%).
    #[serde(default)]
    pub rtt: Option<f64>,
    #[serde(default)]
    pub jitter: Option<f64>,
    #[serde(default)]
    pub loss: Option<f64>,
}

impl CallRecord {
    pub fn from_session(s: &CallSession) -> Self {
        let path: &PathSums = &s.path;
        CallRecord {
            app: s.app,
            started: s.started,
            ended: s.ended.unwrap_or(s.started),
            seconds: s.seconds,
            downloaded: s.downloaded,
            uploaded: s.uploaded,
            causes: s.causes.clone(),
            hours: s.hours.clone(),
            network: s.network.clone(),
            wired: s.wired,
            rtt: path.rtt(),
            jitter: path.jitter(),
            loss: path.loss(),
        }
    }

    pub fn duration(&self) -> f64 {
        (self.ended - self.started).max(0.0)
    }

    /// Seconds that were assessed (close to the duration).
    pub fn measured(&self) -> f64 {
        self.seconds.iter().sum()
    }

    /// Share of the call at [`Level::Poor`], 0-1.
    pub fn poor_share(&self) -> f64 {
        share(self.seconds[2], self.measured())
    }

    /// The worst level that lasted at least a tenth of the call.
    pub fn level(&self) -> Level {
        let total = self.measured();
        if share(self.seconds[2], total) >= 0.1 {
            Level::Poor
        } else if share(self.seconds[1] + self.seconds[2], total) >= 0.1 {
            Level::Fair
        } else {
            Level::Good
        }
    }

    /// Causes present in at least [`CAUSE_SHARE`] of the readings (one reading per ~2 s), most
    /// frequent first.
    pub fn main_causes(&self) -> Vec<Cause> {
        let readings = self
            .causes
            .iter()
            .map(|c| c.1)
            .max()
            .unwrap_or(0)
            .max((self.measured() / 2.0) as u32)
            .max(1);
        let mut list: Vec<(Cause, u32)> = self
            .causes
            .iter()
            .filter(|c| f64::from(c.1) / f64::from(readings) >= CAUSE_SHARE)
            .copied()
            .collect();
        list.sort_by_key(|c| std::cmp::Reverse(c.1));
        list.into_iter().map(|c| c.0).collect()
    }

    /// Where the call ran: the Wi-Fi network, "有線 LAN", or "不明".
    pub fn place(&self) -> String {
        self.network.clone().unwrap_or_else(|| "不明".to_owned())
    }
}

fn share(part: f64, total: f64) -> f64 {
    if total > 0.0 { part / total } else { 0.0 }
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
struct Data {
    calls: Vec<CallRecord>,
}

/// The stored calls, oldest first.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct CallHistory {
    data: Data,
    persist: bool,
}

impl CallHistory {
    pub fn load() -> Self {
        CallHistory {
            data: store::load(STORE_FILE).unwrap_or_default(),
            persist: true,
        }
    }

    /// A history that is never written to disk.
    pub fn in_memory() -> Self {
        CallHistory::default()
    }

    pub fn records(&self) -> &[CallRecord] {
        &self.data.calls
    }

    /// Calls that ended at or after `from`.
    pub fn since(&self, from: f64) -> Vec<&CallRecord> {
        self.data.calls.iter().filter(|r| r.ended >= from).collect()
    }

    /// Adds a finished call (calls under [`MIN_DURATION`] are dropped) and saves. Returns whether
    /// it was kept.
    pub fn push(&mut self, record: CallRecord) -> bool {
        if record.duration() < MIN_DURATION {
            return false;
        }
        self.data.calls.push(record);
        let over = self.data.calls.len().saturating_sub(MAX_RECORDS);
        self.data.calls.drain(..over);
        self.save();
        true
    }

    pub fn clear(&mut self) {
        self.data.calls.clear();
        self.save();
    }

    fn save(&self) {
        if self.persist {
            let _ = store::save(STORE_FILE, &self.data);
        }
    }

    /// The calls as CSV (UTF-8 with BOM, CRLF), newest first.
    pub fn to_csv(records: &[&CallRecord]) -> String {
        let mut lines = vec![
            "開始,終了,通話秒,アプリ,ネットワーク,品質,不安定な割合(%),注意以上の割合(%),平均遅延(ms),平均ジッター(ms),平均ロス(%),受信(MB),送信(MB),主な原因"
                .to_owned(),
        ];
        let num = |v: Option<f64>| v.map_or(String::new(), |v| format!("{v:.1}"));
        for r in records.iter().rev() {
            let total = r.measured();
            lines.push(format!(
                "{},{},{:.0},{},{},{},{:.1},{:.1},{},{},{},{:.1},{:.1},{}",
                format::timestamp(r.started),
                format::timestamp(r.ended),
                r.duration(),
                csv_field(r.app.name()),
                csv_field(&r.place()),
                r.level().label(),
                share(r.seconds[2], total) * 100.0,
                share(r.seconds[1] + r.seconds[2], total) * 100.0,
                num(r.rtt),
                num(r.jitter),
                num(r.loss),
                r.downloaded / 1e6,
                r.uploaded / 1e6,
                csv_field(
                    &r.main_causes()
                        .iter()
                        .map(|c| c.label())
                        .collect::<Vec<_>>()
                        .join(" / ")
                ),
            ));
        }
        format!("\u{FEFF}{}\r\n", lines.join("\r\n"))
    }

    /// `通話履歴-20261218-0930.csv`.
    pub fn csv_filename() -> String {
        let compact: String = format::timestamp(store::now())
            .chars()
            .filter(|c| c.is_ascii_digit())
            .collect();
        format!("通話履歴-{}-{}.csv", &compact[..8], &compact[8..12])
    }
}

fn csv_field(v: &str) -> String {
    if v.contains([',', '"', '\n', '\r']) {
        format!("\"{}\"", v.replace('"', "\"\""))
    } else {
        v.to_owned()
    }
}

// MARK: trends

/// Call time of a group (a network, an app) and how much of it was unstable.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Group {
    pub name: String,
    pub calls: usize,
    /// Seconds at each level.
    pub seconds: [f64; 3],
}

impl Group {
    pub fn total(&self) -> f64 {
        self.seconds.iter().sum()
    }

    pub fn poor_share(&self) -> f64 {
        share(self.seconds[2], self.total())
    }
}

fn add3(a: &mut [f64; 3], b: &[f64; 3]) {
    for i in 0..3 {
        a[i] += b[i];
    }
}

/// Totals over the calls.
pub fn total(records: &[&CallRecord]) -> Group {
    let mut g = Group {
        name: String::new(),
        calls: records.len(),
        seconds: [0.0; 3],
    };
    for r in records {
        add3(&mut g.seconds, &r.seconds);
    }
    g
}

/// Seconds at each level per local hour of day.
pub fn by_hour(records: &[&CallRecord]) -> [[f64; 3]; 24] {
    let mut out = [[0.0; 3]; 24];
    for r in records {
        for (h, secs) in &r.hours {
            add3(&mut out[usize::from(*h).min(23)], secs);
        }
    }
    out
}

fn group_by(records: &[&CallRecord], key: impl Fn(&CallRecord) -> String) -> Vec<Group> {
    let mut groups: Vec<Group> = Vec::new();
    for r in records {
        let name = key(r);
        let g = match groups.iter_mut().position(|g| g.name == name) {
            Some(i) => &mut groups[i],
            None => {
                groups.push(Group {
                    name,
                    calls: 0,
                    seconds: [0.0; 3],
                });
                groups.last_mut().expect("just pushed")
            }
        };
        g.calls += 1;
        add3(&mut g.seconds, &r.seconds);
    }
    groups.sort_by(|a, b| b.total().total_cmp(&a.total()));
    groups
}

/// Call time per network (Wi-Fi name, "有線 LAN"), most used first.
pub fn by_network(records: &[&CallRecord]) -> Vec<Group> {
    group_by(records, CallRecord::place)
}

/// Call time per meeting app, most used first.
pub fn by_app(records: &[&CallRecord]) -> Vec<Group> {
    group_by(records, |r| r.app.name().to_owned())
}

/// Causes and the number of calls they were a main cause of, most frequent first.
pub fn top_causes(records: &[&CallRecord]) -> Vec<(Cause, usize)> {
    let mut out: Vec<(Cause, usize)> = Vec::new();
    for r in records {
        for c in r.main_causes() {
            match out.iter_mut().find(|x| x.0 == c) {
                Some(x) => x.1 += 1,
                None => out.push((c, 1)),
            }
        }
    }
    out.sort_by_key(|c| std::cmp::Reverse(c.1));
    out
}

fn pct(v: f64) -> String {
    format!("{:.0}%", v * 100.0)
}

/// What the calls say, as sentences: time of day, network and the most common cause.
pub fn insights(records: &[&CallRecord]) -> Vec<String> {
    let mut out = Vec::new();
    let all = total(records);
    if all.total() <= 0.0 {
        return out;
    }

    // Time of day, in three-hour bands.
    let hours = by_hour(records);
    let bands: Vec<(usize, [f64; 3])> = (0..8)
        .map(|b| {
            let mut s = [0.0; 3];
            for h in hours.iter().skip(b * 3).take(3) {
                add3(&mut s, h);
            }
            (b, s)
        })
        .collect();
    if let Some((b, worst)) = bands
        .iter()
        .filter(|(_, s)| s.iter().sum::<f64>() >= MIN_GROUP_SECONDS)
        .max_by(|a, b| share(a.1[2], a.1.iter().sum()).total_cmp(&share(b.1[2], b.1.iter().sum())))
    {
        let worst_total: f64 = worst.iter().sum();
        let worst_share = share(worst[2], worst_total);
        let rest_total = all.total() - worst_total;
        let rest_share = share(all.seconds[2] - worst[2], rest_total);
        if worst_share >= 0.15 && rest_total >= MIN_GROUP_SECONDS && worst_share >= 2.0 * rest_share
        {
            out.push(format!(
                "{}〜{} 時の通話は不安定な時間が {} (それ以外の時間帯は {})。回線が混み合う時間帯の可能性があります。この時間帯は他の大きな通信を避け、続くようなら回線やプランの見直しを検討してください。",
                b * 3,
                b * 3 + 3,
                pct(worst_share),
                pct(rest_share)
            ));
        }
    }

    // Networks.
    let nets: Vec<Group> = by_network(records)
        .into_iter()
        .filter(|g| g.total() >= MIN_GROUP_SECONDS)
        .collect();
    if nets.len() >= 2 {
        let worst = nets
            .iter()
            .max_by(|a, b| a.poor_share().total_cmp(&b.poor_share()))
            .expect("two or more");
        let best = nets
            .iter()
            .min_by(|a, b| a.poor_share().total_cmp(&b.poor_share()))
            .expect("two or more");
        if worst.poor_share() - best.poor_share() >= 0.1 {
            out.push(format!(
                "「{}」での通話は不安定な時間が {}、「{}」では {}。通話には「{}」を使うと安定します。",
                worst.name,
                pct(worst.poor_share()),
                best.name,
                pct(best.poor_share()),
                best.name
            ));
        }
    }

    // The most common cause.
    if let Some((cause, n)) = top_causes(records).first()
        && (*n >= 2 || *n * 5 >= records.len())
    {
        out.push(format!(
            "最も多い原因は「{}」で、{} 件中 {} 件の通話で発生しています。{}",
            cause.label(),
            records.len(),
            n,
            cause.hint()
        ));
    }

    if out.is_empty() {
        out.push(if all.poor_share() < 0.05 {
            format!(
                "通話はおおむね安定しています (不安定だった時間 {})。",
                pct(all.poor_share())
            )
        } else {
            format!(
                "不安定だった時間は {} ですが、時間帯やネットワークによる偏りは見られません。",
                pct(all.poor_share())
            )
        });
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testutil::with_temp_store;

    /// A call of `minutes` at `hour`, `poor` of it unstable.
    fn call(app: MeetingApp, hour: u8, minutes: f64, poor: f64, net: &str) -> CallRecord {
        let total = minutes * 60.0;
        let secs = [total * (1.0 - poor), 0.0, total * poor];
        CallRecord {
            app,
            started: 1000.0,
            ended: 1000.0 + total,
            seconds: secs,
            downloaded: 1e6,
            uploaded: 5e5,
            causes: if poor > 0.0 {
                vec![
                    (Cause::UplinkBusy, (total * poor / 2.0) as u32),
                    (Cause::Band24, 1),
                ]
            } else {
                Vec::new()
            },
            hours: vec![(hour, secs)],
            network: Some(net.to_owned()),
            wired: net == "有線 LAN",
            rtt: Some(12.0),
            jitter: Some(2.0),
            loss: Some(0.0),
        }
    }

    #[test]
    fn records_from_sessions_and_storage() {
        with_temp_store("calls", || {
            let mut h = CallHistory::load();
            assert!(!h.push(call(MeetingApp::Zoom, 10, 0.2, 0.0, "Home")));
            assert!(h.push(call(MeetingApp::Zoom, 10, 30.0, 0.0, "Home")));
            let again = CallHistory::load();
            assert_eq!(again.records().len(), 1);
            assert_eq!(again.records()[0].network.as_deref(), Some("Home"));
            let mut mem = CallHistory::in_memory();
            mem.push(call(MeetingApp::Zoom, 10, 30.0, 0.0, "Home"));
            assert_eq!(CallHistory::load().records().len(), 1);
            h.clear();
            assert!(CallHistory::load().records().is_empty());
        });
    }

    #[test]
    fn levels_and_causes() {
        let r = call(MeetingApp::Teams, 9, 30.0, 0.3, "Home");
        assert_eq!(r.level(), Level::Poor);
        assert!((r.poor_share() - 0.3).abs() < 1e-9);
        // Band24 was present once in 900 readings: not a main cause.
        assert_eq!(r.main_causes(), vec![Cause::UplinkBusy]);
        assert_eq!(
            call(MeetingApp::Teams, 9, 30.0, 0.0, "x").level(),
            Level::Good
        );
    }

    #[test]
    fn evening_and_wifi_findings() {
        let mut calls = Vec::new();
        for _ in 0..4 {
            calls.push(call(MeetingApp::Zoom, 19, 30.0, 0.4, "Home-2.4G"));
            calls.push(call(MeetingApp::Zoom, 10, 30.0, 0.02, "有線 LAN"));
        }
        let refs: Vec<&CallRecord> = calls.iter().collect();
        let hours = by_hour(&refs);
        assert_eq!(hours[19][2], 4.0 * 1800.0 * 0.4);
        let nets = by_network(&refs);
        assert_eq!(nets.len(), 2);
        assert_eq!(by_app(&refs)[0].calls, 8);
        assert_eq!(top_causes(&refs), vec![(Cause::UplinkBusy, 4)]);
        let text = insights(&refs);
        assert_eq!(text.len(), 3, "{text:#?}");
        assert!(text[0].starts_with("18〜21 時"), "{}", text[0]);
        assert!(text[0].contains("40%") && text[0].contains("2%"));
        assert!(text[1].contains("「Home-2.4G」") && text[1].contains("「有線 LAN」を使う"));
        assert!(text[2].contains("上り回線の混雑") && text[2].contains("8 件中 4 件"));
    }

    #[test]
    fn steady_calls_say_so() {
        let calls = [
            call(MeetingApp::Meet, 10, 30.0, 0.0, "Home"),
            call(MeetingApp::Meet, 20, 30.0, 0.04, "Home"),
        ];
        let refs: Vec<&CallRecord> = calls.iter().collect();
        assert_eq!(
            insights(&refs),
            vec!["通話はおおむね安定しています (不安定だった時間 2%)。"]
        );
        assert!(insights(&[]).is_empty());
    }

    #[test]
    fn csv_newest_first() {
        let mut a = call(MeetingApp::Zoom, 10, 30.0, 0.3, "Cafe, 2F");
        a.started = 100.0;
        let mut b = call(MeetingApp::Teams, 11, 30.0, 0.0, "Home");
        b.started = 5000.0;
        let csv = CallHistory::to_csv(&[&a, &b]);
        let lines: Vec<&str> = csv.trim_end().split("\r\n").collect();
        assert!(lines[0].starts_with("\u{FEFF}開始,"));
        assert!(lines[1].contains("Microsoft Teams,Home,良好,0.0"));
        assert!(lines[2].contains("Zoom,\"Cafe, 2F\",不安定,30.0,30.0,12.0,2.0,0.0"));
        assert!(lines[2].ends_with("上り回線の混雑"));
    }
}
