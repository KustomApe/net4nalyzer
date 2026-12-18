//! Round-trip time to the router and public resolvers, with rolling statistics.

use crate::traceroute::Pinger;
use net4nalyzer_common::{cmd, store};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::time::Duration;

/// Seconds of history kept (Swift: 60 points at one tick per 2 s).
pub const HISTORY_SECONDS: f64 = 120.0;
/// Label of the default-gateway target. The UI may translate it.
pub const ROUTER_LABEL: &str = "Router";

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct Target {
    pub label: String,
    pub host: String,
}

impl Target {
    pub fn new(label: &str, host: &str) -> Self {
        Self {
            label: label.to_owned(),
            host: host.to_owned(),
        }
    }
}

/// One ping result. `rtt` is milliseconds, `None` when it timed out or was lost.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct LatencyPoint {
    /// Unix time in seconds.
    pub time: f64,
    pub target: String,
    pub rtt: Option<f64>,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct LatencyStats {
    pub last: Option<f64>,
    pub average: Option<f64>,
    pub min: Option<f64>,
    pub max: Option<f64>,
    /// Mean absolute difference between consecutive successful replies (needs two).
    pub jitter: Option<f64>,
    pub loss_percent: f64,
}

/// Extracts `time=<ms>` from `/sbin/ping` output.
pub fn parse_ping(output: &str) -> Option<f64> {
    let rest = &output[output.find("time=")? + 5..];
    let end = rest
        .find(|c: char| !(c.is_ascii_digit() || c == '.'))
        .unwrap_or(rest.len());
    rest[..end].parse().ok()
}

/// One ICMP echo via `/sbin/ping` (no root needed). Returns the RTT in ms; takes up to ~4 s on loss.
pub fn ping(host: &str) -> Option<f64> {
    let out = cmd::stdout(
        "/sbin/ping",
        &["-n", "-c", "1", "-t", "2", host],
        Duration::from_secs(4),
    )?;
    parse_ping(&out)
}

/// Statistics over a series of results in time order (`None` = lost).
pub fn compute_stats(series: &[Option<f64>]) -> Option<LatencyStats> {
    if series.is_empty() {
        return None;
    }
    let ok: Vec<f64> = series.iter().flatten().copied().collect();
    let mut st = LatencyStats {
        last: *series.last().expect("non-empty"),
        loss_percent: (series.len() - ok.len()) as f64 / series.len() as f64 * 100.0,
        ..Default::default()
    };
    if !ok.is_empty() {
        st.average = Some(ok.iter().sum::<f64>() / ok.len() as f64);
        st.min = ok.iter().copied().reduce(f64::min);
        st.max = ok.iter().copied().reduce(f64::max);
        if ok.len() > 1 {
            let diffs: Vec<f64> = ok.windows(2).map(|w| (w[1] - w[0]).abs()).collect();
            st.jitter = Some(diffs.iter().sum::<f64>() / diffs.len() as f64);
        }
    }
    Some(st)
}

/// Pings a set of targets and keeps a rolling window of the results.
/// The app calls [`tick`](Self::tick) every ~2 s from a worker thread.
pub struct LatencyMonitor {
    targets: Vec<Target>,
    points: Vec<LatencyPoint>,
    /// One ICMP socket per host, kept between rounds (see [`crate::traceroute::Pinger`]).
    pingers: HashMap<String, Option<Pinger>>,
}

impl std::fmt::Debug for LatencyMonitor {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LatencyMonitor")
            .field("targets", &self.targets)
            .field("points", &self.points.len())
            .finish()
    }
}

impl Default for LatencyMonitor {
    fn default() -> Self {
        Self::new()
    }
}

impl LatencyMonitor {
    /// Cloudflare (1.1.1.1) and Google (8.8.8.8); add the router with [`set_gateway`](Self::set_gateway).
    pub fn new() -> Self {
        Self {
            targets: vec![
                Target::new("Cloudflare", "1.1.1.1"),
                Target::new("Google", "8.8.8.8"),
            ],
            points: Vec::new(),
            pingers: HashMap::new(),
        }
    }

    pub fn targets(&self) -> &[Target] {
        &self.targets
    }

    pub fn points(&self) -> &[LatencyPoint] {
        &self.points
    }

    /// Puts the default gateway first (label [`ROUTER_LABEL`]); `None` or empty removes it.
    pub fn set_gateway(&mut self, gateway: Option<&str>) {
        self.targets.retain(|t| t.label != ROUTER_LABEL);
        if let Some(g) = gateway.filter(|g| !g.is_empty()) {
            self.targets.insert(0, Target::new(ROUTER_LABEL, g));
        }
    }

    /// Pings every target in parallel (blocks up to ~2 s; ~4 s through `/sbin/ping` when an ICMP
    /// socket can't be opened), records and returns the new points.
    pub fn tick(&mut self) -> Vec<LatencyPoint> {
        let hosts: Vec<String> = self.targets.iter().map(|t| t.host.clone()).collect();
        self.pingers.retain(|h, _| hosts.contains(h));
        for h in hosts {
            self.pingers
                .entry(h)
                .or_insert_with_key(|h| Pinger::new(h).ok());
        }
        let pingers = &mut self.pingers;
        let results: Vec<(String, Option<f64>)> = std::thread::scope(|s| {
            let mut handles = Vec::new();
            let mut by_host: HashMap<&String, &mut Option<Pinger>> = pingers.iter_mut().collect();
            for t in &self.targets {
                let pinger = by_host.remove(&t.host);
                let host = t.host.as_str();
                handles.push((
                    t.label.clone(),
                    s.spawn(move || match pinger {
                        Some(Some(p)) => p.ping(Duration::from_secs(2)),
                        _ => ping(host),
                    }),
                ));
            }
            handles
                .into_iter()
                .map(|(label, h)| (label, h.join().ok().flatten()))
                .collect()
        });
        self.record(store::now(), results)
    }

    /// Adds results taken at `time` and drops points older than [`HISTORY_SECONDS`].
    pub fn record(&mut self, time: f64, results: Vec<(String, Option<f64>)>) -> Vec<LatencyPoint> {
        let new: Vec<LatencyPoint> = results
            .into_iter()
            .map(|(target, rtt)| LatencyPoint { time, target, rtt })
            .collect();
        self.points.extend(new.iter().cloned());
        self.points.retain(|p| p.time >= time - HISTORY_SECONDS);
        new
    }

    /// Stats per target in `targets()` order; targets without data yet are left out.
    pub fn stats(&self) -> Vec<(String, LatencyStats)> {
        self.targets
            .iter()
            .filter_map(|t| {
                let series: Vec<Option<f64>> = self
                    .points
                    .iter()
                    .filter(|p| p.target == t.label)
                    .map(|p| p.rtt)
                    .collect();
                compute_stats(&series).map(|s| (t.label.clone(), s))
            })
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const OK: &str = "PING 127.0.0.1 (127.0.0.1): 56 data bytes\n64 bytes from 127.0.0.1: icmp_seq=0 ttl=64 time=0.084 ms\n\n--- 127.0.0.1 ping statistics ---\n1 packets transmitted, 1 packets received, 0.0% packet loss\nround-trip min/avg/max/stddev = 0.084/0.084/0.084/0.000 ms\n";
    const LOST: &str = "PING 192.0.2.1 (192.0.2.1): 56 data bytes\n\n--- 192.0.2.1 ping statistics ---\n1 packets transmitted, 0 packets received, 100.0% packet loss\n";

    #[test]
    fn parses_ping_output() {
        assert_eq!(parse_ping(OK), Some(0.084));
        assert_eq!(parse_ping(LOST), None);
        assert_eq!(parse_ping("... time=12 ms"), Some(12.0));
        assert_eq!(parse_ping(""), None);
    }

    #[test]
    fn stats_match_the_swift_formulas() {
        assert_eq!(compute_stats(&[]), None);
        let st = compute_stats(&[Some(10.0), None, Some(14.0), Some(11.0)]).unwrap();
        assert_eq!(st.last, Some(11.0));
        assert_eq!(st.min, Some(10.0));
        assert_eq!(st.max, Some(14.0));
        assert_eq!(st.average, Some(35.0 / 3.0));
        assert_eq!(st.jitter, Some(3.5)); // (4 + 3) / 2
        assert_eq!(st.loss_percent, 25.0);
        let lost = compute_stats(&[None, None]).unwrap();
        assert_eq!(
            (lost.average, lost.loss_percent, lost.last),
            (None, 100.0, None)
        );
    }

    #[test]
    fn window_and_gateway() {
        let mut m = LatencyMonitor::new();
        m.set_gateway(Some("192.168.1.1"));
        assert_eq!(m.targets()[0], Target::new(ROUTER_LABEL, "192.168.1.1"));
        m.set_gateway(Some("192.168.1.254"));
        assert_eq!(m.targets().len(), 3);
        m.record(0.0, vec![("Google".into(), Some(5.0))]);
        m.record(200.0, vec![("Google".into(), None)]);
        assert_eq!(m.points().len(), 1);
        let stats = m.stats();
        assert_eq!(stats.len(), 1);
        assert_eq!(stats[0].1.loss_percent, 100.0);
        m.set_gateway(None);
        assert_eq!(m.targets().len(), 2);
    }

    #[test]
    #[ignore = "pings 1.1.1.1"]
    fn live_ping() {
        let rtt = ping("1.1.1.1");
        println!("1.1.1.1 rtt = {rtt:?}");
        assert!(rtt.is_some_and(|r| r > 0.0 && r < 1000.0));
        let mut m = LatencyMonitor::new();
        m.tick();
        println!("{:#?}", m.stats());
    }
}
