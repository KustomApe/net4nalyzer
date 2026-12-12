//! CSV export of the LAN device list (`Support/DeviceCSV.swift`): UTF-8 with BOM so Excel opens
//! Japanese text correctly, CRLF line ends, RFC 4180 quoting, formula injection neutralized.

use crate::device::{LanDevice, service_label};
use crate::mac;
use net4nalyzer_common::format;
use std::path::Path;

pub const HEADER: [&str; 19] = [
    "名前",
    "種類",
    "IP アドレス",
    "ネットワーク",
    "MAC アドレス",
    "メーカー",
    "モデル",
    "ホスト名",
    "OS の推定",
    "応答 (ms)",
    "状態",
    "初回検出",
    "最終確認",
    "公開サービス",
    "識別の手がかり",
    "ユーザーが付けた名前",
    "MAC の取得元",
    "MAC の種類",
    "IPv6 アドレス",
];

/// The whole CSV document for `devices`.
pub fn make(devices: &[LanDevice]) -> String {
    let mut lines = vec![
        HEADER
            .iter()
            .map(|h| escape(h))
            .collect::<Vec<_>>()
            .join(","),
    ];
    for d in devices {
        let row: Vec<String> = vec![
            d.display_name(),
            d.kind_label().to_owned(),
            d.ip.clone(),
            d.network_label.clone().unwrap_or_default(),
            d.mac.clone().unwrap_or_default(),
            d.vendor.clone().unwrap_or_default(),
            d.model
                .clone()
                .or_else(|| d.upnp.as_ref().and_then(|u| u.model_name.clone()))
                .unwrap_or_default(),
            d.host_name.clone().unwrap_or_default(),
            d.os_hint().unwrap_or_default().to_owned(),
            if d.is_online {
                d.rtt.map(|r| format!("{r:.1}")).unwrap_or_default()
            } else {
                String::new()
            },
            if d.is_online {
                "オンライン"
            } else {
                "オフライン"
            }
            .to_owned(),
            format::timestamp(d.first_seen),
            format::timestamp(d.last_seen),
            d.services
                .iter()
                .map(|s| service_label(s))
                .collect::<Vec<_>>()
                .join(" / "),
            d.clues().join(" / "),
            d.nickname.clone().unwrap_or_default(),
            if d.mac.is_some() {
                d.mac_source
                    .unwrap_or(mac::MacSource::Arp)
                    .label()
                    .to_owned()
            } else {
                String::new()
            },
            d.mac
                .as_deref()
                .map(mac::kind_label)
                .unwrap_or_default()
                .to_owned(),
            d.ipv6.join(" "),
        ];
        lines.push(row.iter().map(|c| escape(c)).collect::<Vec<_>>().join(","));
    }
    format!("\u{FEFF}{}\r\n", lines.join("\r\n"))
}

/// RFC 4180 quoting; also neutralizes cells that spreadsheets would run as formulas.
pub fn escape(value: &str) -> String {
    let mut v = value.to_owned();
    if v.starts_with(['=', '+', '-', '@', '\t', '\r']) {
        v.insert(0, '\'');
    }
    if v.contains([',', '"', '\r', '\n']) {
        v = format!("\"{}\"", v.replace('"', "\"\""));
    }
    v
}

/// Suggested file name, "LANデバイス-20261213-1405.csv" for the Unix time `now`.
pub fn file_name(now: f64) -> String {
    let stamp = format::timestamp(now); // "2026-12-13 14:05:09"
    let digits: String = stamp.chars().filter(char::is_ascii_digit).collect();
    format!(
        "LANデバイス-{}-{}.csv",
        &digits[..8.min(digits.len())],
        digits.get(8..12).unwrap_or("")
    )
}

/// Writes the CSV to `path`.
pub fn save(path: &Path, devices: &[LanDevice]) -> std::io::Result<()> {
    std::fs::write(path, make(devices))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn escapes_like_rfc_4180_and_blocks_formulas() {
        assert_eq!(escape("plain"), "plain");
        assert_eq!(escape("a,b"), "\"a,b\"");
        assert_eq!(escape("say \"hi\""), "\"say \"\"hi\"\"\"");
        assert_eq!(escape("=SUM(A1)"), "'=SUM(A1)");
        assert_eq!(escape("-1+2"), "'-1+2");
        assert_eq!(escape("@cmd,x"), "\"'@cmd,x\"");
        assert_eq!(escape("two\nlines"), "\"two\nlines\"");
    }

    #[test]
    fn writes_bom_header_and_rows() {
        let mut d = LanDevice::new("192.0.2.20", 1_700_000_000.0);
        d.is_online = true;
        d.rtt = Some(2.34);
        d.mac = Some("00:00:5e:00:53:20".into());
        d.vendor = Some("Example, Inc".into());
        d.nickname = Some("=evil".into());
        d.services = vec!["_ipp._tcp".into(), "_smb._tcp".into()];
        let csv = make(&[d]);
        assert!(csv.starts_with('\u{FEFF}'));
        assert!(csv.ends_with("\r\n"));
        let lines: Vec<&str> = csv.trim_start_matches('\u{FEFF}').split("\r\n").collect();
        assert_eq!(lines[0].split(',').count(), 19);
        let row = lines[1];
        assert!(row.contains(",192.0.2.20,"));
        assert!(row.contains(",\"Example, Inc\","));
        assert!(row.contains(",2.3,オンライン,"));
        assert!(row.contains("印刷 (IPP) / ファイル共有 (SMB)"));
        assert!(row.contains(",'=evil,"));
        assert!(row.contains(",ARP,メーカー割り当て（固有）,"));
    }

    #[test]
    fn names_the_file_after_the_time() {
        let name = file_name(1_700_000_000.0);
        assert!(
            name.starts_with("LANデバイス-2023") && name.ends_with(".csv"),
            "{name}"
        );
        assert_eq!(name.len(), "LANデバイス-20231114-2213.csv".len());
    }
}
