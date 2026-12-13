//! Speed test through Apple's `networkQuality` tool, plus a persisted history.

use net4nalyzer_common::{cmd, store};
use serde::{Deserialize, Serialize};
use std::time::Duration;

/// File name inside the app's data directory.
pub const STORE_FILE: &str = "speedtests.json";
/// Results kept in the history.
pub const MAX_HISTORY: usize = 200;

/// One finished measurement.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SpeedTestResult {
    /// Unix time in seconds when it finished.
    #[serde(deserialize_with = "net4nalyzer_common::store::de_time")]
    pub date: f64,
    /// Bits per second.
    pub download: f64,
    pub upload: f64,
    /// Idle round-trip time in ms.
    /// The Swift app stored it as `baseRTT`.
    #[serde(alias = "baseRTT")]
    pub base_rtt: Option<f64>,
    /// Round trips per minute under load (Apple's "responsiveness").
    pub responsiveness: Option<f64>,
    pub interface: Option<String>,
    pub endpoint: Option<String>,
}

/// Bucket for the responsiveness figure, as the Swift app labels it (low < 200 <= medium < 800 <= high).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ResponsivenessLevel {
    Low,
    Medium,
    High,
}

impl SpeedTestResult {
    /// `None` when `responsiveness` is unknown.
    pub fn responsiveness_level(&self) -> Option<ResponsivenessLevel> {
        self.responsiveness.map(|rpm| match rpm {
            r if r < 200.0 => ResponsivenessLevel::Low,
            r if r < 800.0 => ResponsivenessLevel::Medium,
            _ => ResponsivenessLevel::High,
        })
    }
}

#[derive(Debug, Clone, PartialEq)]
pub enum SpeedTestError {
    /// `networkQuality` could not run, timed out, or printed no JSON.
    Failed,
    /// It reported an error code in its JSON.
    Tool(String),
}

impl std::fmt::Display for SpeedTestError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            SpeedTestError::Failed => write!(f, "speed test failed; check the network connection"),
            SpeedTestError::Tool(code) => write!(f, "speed test error: {code}"),
        }
    }
}

impl std::error::Error for SpeedTestError {}

/// Parses `networkQuality -c` output. `date` is set to `date`.
pub fn parse_result(json: &str, date: f64) -> Result<SpeedTestResult, SpeedTestError> {
    let v: serde_json::Value = serde_json::from_str(json).map_err(|_| SpeedTestError::Failed)?;
    let obj = v.as_object().ok_or(SpeedTestError::Failed)?;
    if let Some(code) = obj.get("error_code") {
        return Err(SpeedTestError::Tool(match code.as_str() {
            Some(s) => s.to_owned(),
            None => code.to_string(),
        }));
    }
    let num = |k: &str| obj.get(k).and_then(|x| x.as_f64());
    let text = |k: &str| obj.get(k).and_then(|x| x.as_str()).map(str::to_owned);
    Ok(SpeedTestResult {
        date,
        download: num("dl_throughput").unwrap_or(0.0),
        upload: num("ul_throughput").unwrap_or(0.0),
        base_rtt: num("base_rtt"),
        responsiveness: num("responsiveness"),
        interface: text("interface_name"),
        endpoint: text("test_endpoint"),
    })
}

/// Runs `/usr/bin/networkQuality -c` and returns the result (not saved; see [`SpeedTestHistory::push`]).
///
/// Slow: about 15-25 s normally and it saturates the link. `sequential` adds `-s` (download then upload,
/// slower but not competing); `max_runtime_secs` adds `-M <n>` to cap each phase (None = tool default).
pub fn run(
    sequential: bool,
    max_runtime_secs: Option<u32>,
) -> Result<SpeedTestResult, SpeedTestError> {
    let max = max_runtime_secs.map(|m| m.to_string());
    let mut args = vec!["-c"];
    if sequential {
        args.push("-s");
    }
    if let Some(max) = &max {
        args.extend(["-M", max]);
    }
    let out = cmd::stdout("/usr/bin/networkQuality", &args, Duration::from_secs(120))
        .ok_or(SpeedTestError::Failed)?;
    parse_result(&out, store::now())
}

/// Past results, oldest first, persisted in [`STORE_FILE`].
#[derive(Debug, Clone, Default, PartialEq)]
pub struct SpeedTestHistory {
    results: Vec<SpeedTestResult>,
}

impl SpeedTestHistory {
    /// Loads the saved history (empty when there is none).
    pub fn load() -> Self {
        Self {
            results: store::load(STORE_FILE).unwrap_or_default(),
        }
    }

    pub fn results(&self) -> &[SpeedTestResult] {
        &self.results
    }

    pub fn latest(&self) -> Option<&SpeedTestResult> {
        self.results.last()
    }

    /// Appends `result`, trims to [`MAX_HISTORY`] and saves.
    pub fn push(&mut self, result: SpeedTestResult) -> std::io::Result<()> {
        self.results.push(result);
        if self.results.len() > MAX_HISTORY {
            self.results.drain(..self.results.len() - MAX_HISTORY);
        }
        self.save()
    }

    pub fn clear(&mut self) -> std::io::Result<()> {
        self.results.clear();
        self.save()
    }

    fn save(&self) -> std::io::Result<()> {
        store::save(STORE_FILE, &self.results)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // Trimmed real output of `networkQuality -c` (endpoint anonymized).
    const SAMPLE: &str = r#"{
  "base_rtt" : 8.06595516204834,
  "dl_flows" : 4,
  "dl_throughput" : 833172480,
  "draft_version" : 8,
  "il_tcp_handshake_443" : [3, 3, 3],
  "interface_name" : "en0",
  "os_version" : "Version 27.2.1 (Build 26B131)",
  "responsiveness" : 2663.8212890625,
  "test_endpoint" : "example-edge-001.aaplimg.com",
  "ul_throughput" : 597747008
}"#;

    #[test]
    fn parses_a_result() {
        let r = parse_result(SAMPLE, 1.0).unwrap();
        assert_eq!(r.download, 833_172_480.0);
        assert_eq!(r.upload, 597_747_008.0);
        assert_eq!(r.base_rtt, Some(8.06595516204834));
        assert_eq!(r.interface.as_deref(), Some("en0"));
        assert_eq!(r.responsiveness_level(), Some(ResponsivenessLevel::High));
    }

    #[test]
    fn reports_errors() {
        assert_eq!(parse_result("", 0.0), Err(SpeedTestError::Failed));
        assert_eq!(parse_result("[1]", 0.0), Err(SpeedTestError::Failed));
        assert_eq!(
            parse_result(r#"{"error_code": 60}"#, 0.0),
            Err(SpeedTestError::Tool("60".into()))
        );
    }

    /// A realistic Unix time: older values read as Swift-era dates.
    const T0: f64 = 1_790_000_000.0;

    #[test]
    fn history_round_trip() {
        let dir = std::env::temp_dir().join(format!("n4n-speed-{}", std::process::id()));
        // SAFETY: only this test touches NET4NALYZER_DATA_DIR in this crate's tests.
        unsafe { std::env::set_var("NET4NALYZER_DATA_DIR", &dir) };
        let mut h = SpeedTestHistory::load();
        assert!(h.results().is_empty());
        for i in 0..(MAX_HISTORY + 3) {
            h.push(parse_result(SAMPLE, T0 + i as f64).unwrap())
                .unwrap();
        }
        assert_eq!(h.results().len(), MAX_HISTORY);
        assert_eq!(h.results()[0].date, T0 + 3.0);
        let reloaded = SpeedTestHistory::load();
        assert_eq!(reloaded, h);
        assert_eq!(
            reloaded.latest().unwrap().date,
            T0 + (MAX_HISTORY + 2) as f64
        );
        let mut h = reloaded;
        h.clear().unwrap();
        assert!(SpeedTestHistory::load().results().is_empty());
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    #[ignore = "runs networkQuality for a few seconds and uses bandwidth"]
    fn live_speed_test() {
        let r = run(false, Some(4)).expect("networkQuality");
        println!("{r:#?}");
        assert!(r.download > 0.0 && r.upload > 0.0);
    }
}
