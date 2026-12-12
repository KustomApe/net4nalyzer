//! Files the app keeps between launches, under `~/Library/Application Support/Net4nalyzer`.

use serde::{Serialize, de::DeserializeOwned};
use std::path::PathBuf;

/// `~/Library/Application Support/Net4nalyzer`, or `$NET4NALYZER_DATA_DIR` when set (tests, fixtures).
pub fn data_dir() -> PathBuf {
    if let Some(dir) = std::env::var_os("NET4NALYZER_DATA_DIR") {
        return PathBuf::from(dir);
    }
    let home = std::env::var_os("HOME")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("/tmp"));
    home.join("Library/Application Support/Net4nalyzer")
}

pub fn path(name: &str) -> PathBuf {
    data_dir().join(name)
}

/// Reads `name` from the data directory; `None` when it is missing or no longer parses.
pub fn load<T: DeserializeOwned>(name: &str) -> Option<T> {
    let bytes = std::fs::read(path(name)).ok()?;
    serde_json::from_slice(&bytes).ok()
}

/// Writes `value` to `name` in the data directory atomically (a temporary file, then a rename).
pub fn save<T: Serialize>(name: &str, value: &T) -> std::io::Result<()> {
    let dir = data_dir();
    std::fs::create_dir_all(&dir)?;
    let target = dir.join(name);
    let tmp = dir.join(format!(".{name}.tmp"));
    let bytes = serde_json::to_vec_pretty(value).map_err(std::io::Error::other)?;
    std::fs::write(&tmp, bytes)?;
    std::fs::rename(tmp, target)
}

/// Seconds since the Unix epoch, as the stores record times.
pub fn now() -> f64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs_f64())
        .unwrap_or(0.0)
}

/// Seconds between the Unix epoch and 2001-01-01, the reference date Foundation's `Date`
/// encodes to by default. The Swift app wrote its JSON files that way.
pub const SWIFT_EPOCH: f64 = 978_307_200.0;

/// A stored time as Unix seconds. A value before 2001 can only be a Swift-era date (counted
/// from 2001), since this app never existed then.
pub fn unix_time(t: f64) -> f64 {
    if t > 0.0 && t < SWIFT_EPOCH {
        t + SWIFT_EPOCH
    } else {
        t
    }
}

/// `#[serde(deserialize_with = "…::store::de_time")]` for times the Swift app may have written.
pub fn de_time<'de, D: serde::Deserializer<'de>>(d: D) -> Result<f64, D::Error> {
    <f64 as serde::Deserialize>::deserialize(d).map(unix_time)
}

#[cfg(test)]
mod time_tests {
    use super::*;

    #[test]
    fn swift_dates_move_to_unix_and_unix_dates_stay() {
        assert_eq!(unix_time(818_511_114.0), 818_511_114.0 + SWIFT_EPOCH);
        assert_eq!(unix_time(1_796_818_314.0), 1_796_818_314.0);
        let t: f64 = de_time(&mut serde_json::Deserializer::from_str("818511114.5")).unwrap();
        assert!((t - 1_796_818_314.5).abs() < 1e-6);
    }
}
