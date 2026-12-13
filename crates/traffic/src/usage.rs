//! Long-term data usage: the interface byte counters added up per hour and per day, by interface
//! and network (Wi-Fi SSID or wired), and a monthly data cap with warnings.
//!
//! Counters are read once a minute and compared with the last reading saved in `usage.json`
//! together with the boot time. Same boot and a counter that grew: the difference is new
//! traffic, however long the app was closed. A new boot, or a counter that went down (an
//! interface that came back): everything the counter shows is new. Sleep doesn't reset the
//! counters, so nothing is missed across it and nothing is counted twice.

use std::collections::HashMap;

use net4nalyzer_common::{format, store};
use serde::{Deserialize, Serialize};

use crate::bandwidth::{InterfaceCounters, is_physical};

const FILE: &str = "usage.json";
/// Hourly buckets are kept for this long.
const KEEP_HOURLY: f64 = 8.0 * 86_400.0;
/// Daily buckets are kept for this long.
const KEEP_DAILY: f64 = 800.0 * 86_400.0;

/// Bytes received and sent in one period on one interface and network.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Bucket {
    /// Start of the hour or (local) day, Unix seconds.
    pub start: f64,
    pub interface: String,
    /// The Wi-Fi network's name, or `None` for wired / unknown.
    pub network: Option<String>,
    pub rx: u64,
    pub tx: u64,
}

/// The counters as last seen.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
struct Seen {
    boot: f64,
    rx: u64,
    tx: u64,
}

/// What the monthly cap counts.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub enum Scope {
    /// Every `en*` interface.
    #[default]
    All,
    /// Only traffic while joined to this Wi-Fi network (a phone's hotspot, say).
    Network(String),
}

impl Scope {
    fn matches(&self, b: &Bucket) -> bool {
        match self {
            Scope::All => true,
            Scope::Network(n) => b.network.as_deref() == Some(n.as_str()),
        }
    }
}

/// A monthly data allowance.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Plan {
    /// Bytes per billing month (received + sent).
    pub cap: u64,
    /// Day of the month the allowance resets (1…28).
    pub reset_day: u8,
    pub scope: Scope,
}

/// A warning level of the cap that was crossed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Level {
    /// 80 percent used.
    Near,
    /// All of it used.
    Over,
}

impl Level {
    pub fn percent(self) -> u64 {
        match self {
            Level::Near => 80,
            Level::Over => 100,
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct Stored {
    #[serde(default)]
    seen: HashMap<String, Seen>,
    #[serde(default)]
    hourly: Vec<Bucket>,
    #[serde(default)]
    daily: Vec<Bucket>,
    #[serde(default)]
    plan: Option<Plan>,
    /// Billing-cycle start and the levels already announced in it.
    #[serde(default)]
    alerted: Vec<(f64, Level)>,
}

/// The usage history and the plan.
#[derive(Debug, Clone, Default)]
pub struct UsageLog {
    data: Stored,
    /// Off for logs that live only in memory (tests).
    persist: bool,
}

/// The time the Mac last started, Unix seconds (0 when unknown).
pub fn boot_time() -> f64 {
    let mut tv = libc::timeval {
        tv_sec: 0,
        tv_usec: 0,
    };
    let mut len = std::mem::size_of::<libc::timeval>();
    // SAFETY: the name is NUL-terminated and `tv` is writable for `len` bytes.
    let rc = unsafe {
        libc::sysctlbyname(
            c"kern.boottime".as_ptr(),
            (&raw mut tv).cast(),
            &mut len,
            std::ptr::null_mut(),
            0,
        )
    };
    if rc != 0 {
        return 0.0;
    }
    tv.tv_sec as f64 + f64::from(tv.tv_usec) / 1e6
}

fn add(
    list: &mut Vec<Bucket>,
    start: f64,
    interface: &str,
    network: &Option<String>,
    rx: u64,
    tx: u64,
) {
    match list
        .iter_mut()
        .find(|b| b.start == start && b.interface == interface && &b.network == network)
    {
        Some(b) => {
            b.rx += rx;
            b.tx += tx;
        }
        None => list.push(Bucket {
            start,
            interface: interface.to_owned(),
            network: network.clone(),
            rx,
            tx,
        }),
    }
}

/// Local midnight of year / month (1-based, may overflow into the next year) / day.
fn local_midnight(year: i32, month: i32, day: i32) -> f64 {
    // SAFETY: all-zero is a valid tm; mktime normalizes it.
    let mut tm: libc::tm = unsafe { std::mem::zeroed() };
    tm.tm_year = year - 1900;
    tm.tm_mon = month - 1;
    tm.tm_mday = day;
    tm.tm_isdst = -1;
    // SAFETY: `tm` is initialized.
    unsafe { libc::mktime(&mut tm) as f64 }
}

fn local_ymd(unix: f64) -> (i32, i32, i32) {
    let t = unix as libc::time_t;
    // SAFETY: localtime_r writes into the tm we own.
    let mut tm: libc::tm = unsafe { std::mem::zeroed() };
    unsafe { libc::localtime_r(&t, &mut tm) };
    (tm.tm_year + 1900, tm.tm_mon + 1, tm.tm_mday)
}

/// The start of the billing month that `now` is in, for an allowance resetting on `reset_day`.
pub fn cycle_start(now: f64, reset_day: u8) -> f64 {
    let d = i32::from(reset_day.clamp(1, 28));
    let (y, m, day) = local_ymd(now);
    if day >= d {
        local_midnight(y, m, d)
    } else {
        local_midnight(y, m - 1, d)
    }
}

/// The start of the next billing month after the one starting at `start`.
pub fn cycle_end(start: f64, reset_day: u8) -> f64 {
    let (y, m, _) = local_ymd(start + 86_400.0);
    local_midnight(y, m + 1, i32::from(reset_day.clamp(1, 28)))
}

/// Local midnight on the first of the month `unix` is in.
pub fn month_start(unix: f64) -> f64 {
    let (y, m, _) = local_ymd(unix);
    local_midnight(y, m, 1)
}

impl UsageLog {
    pub fn load() -> Self {
        UsageLog {
            data: store::load(FILE).unwrap_or_default(),
            persist: true,
        }
    }

    /// A log that is never written to disk.
    pub fn in_memory() -> Self {
        UsageLog::default()
    }

    pub fn save(&self) {
        if self.persist {
            let _ = store::save(FILE, &self.data);
        }
    }

    pub fn hourly(&self) -> &[Bucket] {
        &self.data.hourly
    }

    pub fn daily(&self) -> &[Bucket] {
        &self.data.daily
    }

    pub fn plan(&self) -> Option<&Plan> {
        self.data.plan.as_ref()
    }

    pub fn set_plan(&mut self, plan: Option<Plan>) {
        self.data.plan = plan;
        self.save();
    }

    /// Adds what the counters gained since the last reading. `network` names the Wi-Fi network
    /// for each interface that is on one. Only `en*` interfaces count (tunnels would count
    /// twice). Returns the cap level newly crossed, if any.
    pub fn record(
        &mut self,
        now: f64,
        boot: f64,
        counters: &[InterfaceCounters],
        network: &HashMap<String, String>,
    ) -> Option<Level> {
        let hour = now - now.rem_euclid(3600.0);
        let day = format::day_start(now);
        for c in counters.iter().filter(|c| is_physical(&c.name)) {
            let seen = Seen {
                boot,
                rx: c.rx_bytes,
                tx: c.tx_bytes,
            };
            let (rx, tx) = match self.data.seen.get(&c.name) {
                // Within a second either way: the same boot (the value jitters slightly).
                Some(last) if (last.boot - boot).abs() < 2.0 => (
                    c.rx_bytes.checked_sub(last.rx).unwrap_or(c.rx_bytes),
                    c.tx_bytes.checked_sub(last.tx).unwrap_or(c.tx_bytes),
                ),
                Some(_) => (c.rx_bytes, c.tx_bytes),
                // First sight: start counting from here.
                None => (0, 0),
            };
            self.data.seen.insert(c.name.clone(), seen);
            if rx == 0 && tx == 0 {
                continue;
            }
            let net = network.get(&c.name).cloned();
            add(&mut self.data.hourly, hour, &c.name, &net, rx, tx);
            add(&mut self.data.daily, day, &c.name, &net, rx, tx);
        }
        self.data.hourly.retain(|b| b.start >= now - KEEP_HOURLY);
        self.data.daily.retain(|b| b.start >= now - KEEP_DAILY);
        let level = self.check_cap(now);
        self.save();
        level
    }

    /// Bytes (received, sent) in daily buckets within `[from, to)` that match `scope`.
    pub fn total(&self, from: f64, to: f64, scope: &Scope) -> (u64, u64) {
        self.data
            .daily
            .iter()
            .filter(|b| b.start >= from && b.start < to && scope.matches(b))
            .fold((0, 0), |(r, t), b| (r + b.rx, t + b.tx))
    }

    /// Per-day totals for the `days` days up to today, oldest first: (day start, rx, tx).
    pub fn per_day(&self, now: f64, days: usize) -> Vec<(f64, u64, u64)> {
        let today = format::day_start(now);
        (0..days)
            .rev()
            .map(|back| {
                let from = format::day_start(today - back as f64 * 86_400.0 + 43_200.0);
                let next = format::day_start(from + 129_600.0);
                let (rx, tx) = self.total(from, next, &Scope::All);
                (from, rx, tx)
            })
            .collect()
    }

    /// Per-month totals for the `months` calendar months up to this one, oldest first.
    pub fn per_month(&self, now: f64, months: usize) -> Vec<(f64, u64, u64)> {
        let (y, m, _) = local_ymd(now);
        (0..months as i32)
            .rev()
            .map(|back| {
                let from = local_midnight(y, m - back, 1);
                let next = local_midnight(y, m - back + 1, 1);
                let (rx, tx) = self.total(from, next, &Scope::All);
                (from, rx, tx)
            })
            .collect()
    }

    /// Per-hour totals for the last 24 hours, oldest first.
    pub fn per_hour(&self, now: f64) -> Vec<(f64, u64, u64)> {
        let hour = now - now.rem_euclid(3600.0);
        (0..24)
            .rev()
            .map(|back| {
                let start = hour - f64::from(back) * 3600.0;
                let (rx, tx) = self
                    .data
                    .hourly
                    .iter()
                    .filter(|b| b.start == start)
                    .fold((0, 0), |(r, t), b| (r + b.rx, t + b.tx));
                (start, rx, tx)
            })
            .collect()
    }

    /// Totals per interface and network within `[from, to)`, biggest first.
    pub fn breakdown(&self, from: f64, to: f64) -> Vec<(String, Option<String>, u64, u64)> {
        let mut out: Vec<(String, Option<String>, u64, u64)> = Vec::new();
        for b in self
            .data
            .daily
            .iter()
            .filter(|b| b.start >= from && b.start < to)
        {
            match out
                .iter_mut()
                .find(|(i, n, _, _)| *i == b.interface && *n == b.network)
            {
                Some(e) => {
                    e.2 += b.rx;
                    e.3 += b.tx;
                }
                None => out.push((b.interface.clone(), b.network.clone(), b.rx, b.tx)),
            }
        }
        out.sort_by_key(|e| std::cmp::Reverse(e.2 + e.3));
        out
    }

    /// Wi-Fi networks seen in the history, most used first.
    pub fn networks(&self) -> Vec<String> {
        let mut totals: HashMap<&str, u64> = HashMap::new();
        for b in &self.data.daily {
            if let Some(n) = &b.network {
                *totals.entry(n).or_default() += b.rx + b.tx;
            }
        }
        let mut v: Vec<(&str, u64)> = totals.into_iter().collect();
        v.sort_by_key(|(n, t)| (std::cmp::Reverse(*t), n.to_string()));
        v.into_iter().map(|(n, _)| n.to_owned()).collect()
    }

    /// Bytes used in the current billing month and the plan, when there is one.
    pub fn cycle_usage(&self, now: f64) -> Option<(u64, &Plan, f64, f64)> {
        let plan = self.data.plan.as_ref()?;
        let start = cycle_start(now, plan.reset_day);
        let end = cycle_end(start, plan.reset_day);
        let (rx, tx) = self.total(start, end, &plan.scope);
        Some((rx + tx, plan, start, end))
    }

    /// The highest cap level reached this billing month that wasn't announced yet.
    fn check_cap(&mut self, now: f64) -> Option<Level> {
        let (used, plan, start, _) = self.cycle_usage(now)?;
        if plan.cap == 0 {
            return None;
        }
        let level = if used >= plan.cap {
            Level::Over
        } else if used * 100 >= plan.cap * 80 {
            Level::Near
        } else {
            return None;
        };
        let done = |alerted: &[(f64, Level)], l: Level| {
            alerted.iter().any(|(s, a)| *s == start && *a == l)
        };
        if done(&self.data.alerted, level) {
            return None;
        }
        self.data.alerted.retain(|(s, _)| *s >= start);
        // Crossing straight past 80% announces only the 100%, but remembers both.
        if level == Level::Over && !done(&self.data.alerted, Level::Near) {
            self.data.alerted.push((start, Level::Near));
        }
        self.data.alerted.push((start, level));
        Some(level)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn counters(name: &str, rx: u64, tx: u64) -> InterfaceCounters {
        InterfaceCounters {
            name: name.into(),
            rx_bytes: rx,
            tx_bytes: tx,
            rx_packets: 0,
            tx_packets: 0,
            rx_errors: 0,
            tx_errors: 0,
        }
    }

    const T: f64 = 1_796_818_314.0; // a weekday afternoon in December 2026

    #[test]
    fn counts_differences_across_restarts_reboots_and_resets() {
        let mut log = UsageLog::in_memory();
        let none = HashMap::new();
        // First reading only sets the baseline.
        log.record(T, 1000.0, &[counters("en0", 500, 100)], &none);
        assert_eq!(log.total(0.0, f64::MAX, &Scope::All), (0, 0));
        // Same boot: the difference, even after a long gap (app closed).
        log.record(T + 7200.0, 1000.4, &[counters("en0", 1500, 300)], &none);
        assert_eq!(log.total(0.0, f64::MAX, &Scope::All), (1000, 200));
        // A reboot: the whole new counter.
        log.record(T + 7300.0, 9000.0, &[counters("en0", 40, 10)], &none);
        assert_eq!(log.total(0.0, f64::MAX, &Scope::All), (1040, 210));
        // An interface that reset without a reboot.
        log.record(T + 7400.0, 9000.0, &[counters("en0", 5, 1)], &none);
        assert_eq!(log.total(0.0, f64::MAX, &Scope::All), (1045, 211));
        // Tunnels don't count.
        log.record(
            T + 7500.0,
            9000.0,
            &[counters("utun3", 1, 1), counters("utun3", 99, 99)],
            &none,
        );
        assert_eq!(log.total(0.0, f64::MAX, &Scope::All), (1045, 211));
        assert_eq!(
            log.per_hour(T + 7500.0).iter().map(|h| h.1).sum::<u64>(),
            1045
        );
    }

    #[test]
    fn buckets_by_day_and_network() {
        let mut log = UsageLog::in_memory();
        let wifi: HashMap<String, String> = [("en0".to_owned(), "iPhone".to_owned())].into();
        log.record(
            T,
            1.0,
            &[counters("en0", 0, 0), counters("en1", 0, 0)],
            &wifi,
        );
        log.record(
            T + 60.0,
            1.0,
            &[counters("en0", 100, 0), counters("en1", 10, 0)],
            &wifi,
        );
        log.record(
            T + 86_400.0,
            1.0,
            &[counters("en0", 300, 50), counters("en1", 10, 0)],
            &wifi,
        );
        let days = log.per_day(T + 86_400.0, 2);
        assert_eq!(
            days.iter().map(|d| (d.1, d.2)).collect::<Vec<_>>(),
            [(110, 0), (200, 50)]
        );
        let b = log.breakdown(0.0, f64::MAX);
        assert_eq!(b[0], ("en0".into(), Some("iPhone".into()), 300, 50));
        assert_eq!(log.networks(), ["iPhone"]);
        assert_eq!(
            log.total(0.0, f64::MAX, &Scope::Network("iPhone".into())),
            (300, 50)
        );
        let months = log.per_month(T + 86_400.0, 3);
        assert_eq!(months.len(), 3);
        assert_eq!(months[2].1, 310);
    }

    #[test]
    fn billing_cycles() {
        let start = cycle_start(T, 25);
        assert!(start < T);
        assert!(format::timestamp(start).contains("-25 00:00:00"));
        let end = cycle_end(start, 25);
        assert!(end > T);
        assert!(format::timestamp(end).contains("-25 00:00:00"));
        let first = cycle_start(T, 1);
        assert_eq!(first, month_start(T));
    }

    #[test]
    fn warns_once_per_level_and_cycle() {
        let mut log = UsageLog::in_memory();
        log.set_plan(Some(Plan {
            cap: 1000,
            reset_day: 1,
            scope: Scope::All,
        }));
        let none = HashMap::new();
        assert_eq!(log.record(T, 1.0, &[counters("en0", 0, 0)], &none), None);
        assert_eq!(
            log.record(T + 1.0, 1.0, &[counters("en0", 700, 0)], &none),
            None
        );
        assert_eq!(
            log.record(T + 2.0, 1.0, &[counters("en0", 800, 0)], &none),
            Some(Level::Near)
        );
        assert_eq!(
            log.record(T + 3.0, 1.0, &[counters("en0", 900, 0)], &none),
            None
        );
        assert_eq!(
            log.record(T + 4.0, 1.0, &[counters("en0", 1000, 0)], &none),
            Some(Level::Over)
        );
        assert_eq!(
            log.record(T + 5.0, 1.0, &[counters("en0", 2000, 0)], &none),
            None
        );
        let (used, ..) = log.cycle_usage(T + 5.0).unwrap();
        assert_eq!(used, 2000);
    }

    #[test]
    fn persists() {
        crate::testutil::with_temp_store("usage", || {
            let mut log = UsageLog::load();
            let none = HashMap::new();
            log.record(T, 5.0, &[counters("en0", 10, 10)], &none);
            log.record(T + 60.0, 5.0, &[counters("en0", 30, 20)], &none);
            let again = UsageLog::load();
            assert_eq!(again.total(0.0, f64::MAX, &Scope::All), (20, 10));
            assert!(boot_time() > 1.6e9);
        });
    }
}
