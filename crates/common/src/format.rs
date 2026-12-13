//! Human-readable numbers, matching the Swift app's `Format`.

fn scaled(value: f64, units: &[&str], step_threshold: f64, fine_below: f64, sep: &str) -> String {
    let mut value = value.max(0.0);
    let mut i = 0;
    while value >= step_threshold && i < units.len() - 1 {
        value /= 1000.0;
        i += 1;
    }
    if value >= fine_below || i == 0 {
        format!("{value:.0}{sep}{}", units[i])
    } else {
        format!("{value:.1}{sep}{}", units[i])
    }
}

/// Bits per second, e.g. "12.3 Mbps".
pub fn bitrate(bits_per_second: f64) -> String {
    scaled(
        bits_per_second,
        &["bps", "Kbps", "Mbps", "Gbps", "Tbps"],
        1000.0,
        100.0,
        " ",
    )
}

/// A byte count, e.g. "1.5 MB".
pub fn bytes(count: f64) -> String {
    scaled(count, &["B", "KB", "MB", "GB", "TB"], 1000.0, 100.0, " ")
}

/// Bytes per second, e.g. "1.5 MB/s".
pub fn byte_rate(bytes_per_second: f64) -> String {
    bytes(bytes_per_second) + "/s"
}

/// Short form for the menu bar: "1.2M", "340K".
pub fn compact_byte_rate(bytes_per_second: f64) -> String {
    scaled(bytes_per_second, &["B", "K", "M", "G"], 1000.0, 10.0, "")
}

/// Milliseconds, "—" when unknown.
pub fn ms(value: Option<f64>) -> String {
    match value {
        None => "—".to_owned(),
        Some(v) if v < 10.0 => format!("{v:.1} ms"),
        Some(v) => format!("{v:.0} ms"),
    }
}

/// A duration in seconds as "1h 02m", "3m 04s" or "12s".
pub fn duration(seconds: f64) -> String {
    let s = seconds.max(0.0) as u64;
    if s >= 86_400 {
        format!("{}d {:02}h", s / 86_400, (s % 86_400) / 3600)
    } else if s >= 3600 {
        format!("{}h {:02}m", s / 3600, (s % 3600) / 60)
    } else if s >= 60 {
        format!("{}m {:02}s", s / 60, s % 60)
    } else {
        format!("{s}s")
    }
}

/// Local wall-clock time for a Unix timestamp, "2026-12-13 14:05:09".
pub fn timestamp(unix: f64) -> String {
    let t = unix as libc::time_t;
    // SAFETY: localtime_r writes into the tm we own and reads only `t`.
    let mut tm: libc::tm = unsafe { std::mem::zeroed() };
    if unsafe { libc::localtime_r(&t, &mut tm) }.is_null() {
        return String::new();
    }
    format!(
        "{:04}-{:02}-{:02} {:02}:{:02}:{:02}",
        tm.tm_year + 1900,
        tm.tm_mon + 1,
        tm.tm_mday,
        tm.tm_hour,
        tm.tm_min,
        tm.tm_sec
    )
}

/// The Unix time of local midnight at the start of the day `unix` falls in.
pub fn day_start(unix: f64) -> f64 {
    let t = unix as libc::time_t;
    // SAFETY: localtime_r writes into the tm we own; mktime reads and normalizes it.
    let mut tm: libc::tm = unsafe { std::mem::zeroed() };
    if unsafe { libc::localtime_r(&t, &mut tm) }.is_null() {
        return unix - unix.rem_euclid(86_400.0);
    }
    tm.tm_hour = 0;
    tm.tm_min = 0;
    tm.tm_sec = 0;
    tm.tm_isdst = -1;
    // SAFETY: `tm` is a valid, initialized struct.
    unsafe { libc::mktime(&mut tm) as f64 }
}

/// Local date, "2026-12-13".
pub fn date(unix: f64) -> String {
    timestamp(unix)
        .split_once(' ')
        .map(|(d, _)| d.to_owned())
        .unwrap_or_default()
}

/// Local time of day, "14:05:09".
pub fn time_of_day(unix: f64) -> String {
    timestamp(unix)
        .split_once(' ')
        .map(|(_, t)| t.to_owned())
        .unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn formats_like_the_swift_app() {
        assert_eq!(bitrate(0.0), "0 bps");
        assert_eq!(bitrate(12_345_678.0), "12.3 Mbps");
        assert_eq!(bitrate(234_000_000.0), "234 Mbps");
        assert_eq!(bytes(999.0), "999 B");
        assert_eq!(bytes(1_500_000.0), "1.5 MB");
        assert_eq!(byte_rate(1_500.0), "1.5 KB/s");
        assert_eq!(compact_byte_rate(1_234_567.0), "1.2M");
        assert_eq!(compact_byte_rate(340_000.0), "340K");
        assert_eq!(compact_byte_rate(12.0), "12B");
        assert_eq!(ms(None), "—");
        assert_eq!(ms(Some(4.25)), "4.2 ms");
        assert_eq!(ms(Some(42.4)), "42 ms");
        assert_eq!(duration(3725.0), "1h 02m");
        assert_eq!(duration(184.0), "3m 04s");
        let noon = 1_796_818_314.0;
        let midnight = day_start(noon);
        assert!(midnight <= noon && noon - midnight < 86_400.0);
        assert!(timestamp(midnight).ends_with("00:00:00"));
        assert_eq!(date(midnight), date(noon));
    }
}
