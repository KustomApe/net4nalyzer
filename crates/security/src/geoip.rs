//! IP address → AS number, organisation and country, offline, from the public-domain IPtoASN
//! database (<https://iptoasn.com>, downloaded with curl, refreshed weekly, cached in the data
//! folder). The country is where the AS is registered, which for most networks is where the
//! address is used.
//!
//! Also the watch list: countries and ASes whose connections are logged as warnings.

use std::collections::HashSet;
use std::net::IpAddr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime};

use net4nalyzer_common::{cmd, store};
use serde::{Deserialize, Serialize};

const URL: &str = "https://iptoasn.com/data/ip2asn-combined.tsv.gz";
const CACHE_NAME: &str = "ip2asn.tsv";
/// Refreshed weekly.
pub const MAX_AGE: Duration = Duration::from_secs(7 * 86_400);
/// The real file is tens of MB; anything small is an error page.
const MIN_SIZE: u64 = 1_000_000;

/// What the database says about an address.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AsInfo {
    pub asn: u32,
    /// ISO 3166 alpha-2, e.g. "JP"; empty when unknown.
    pub country: String,
    /// The organisation, shortened ("Cloudflare, Inc.").
    pub org: String,
}

impl AsInfo {
    /// "AS13335 Cloudflare, Inc."
    pub fn as_label(&self) -> String {
        format!("AS{} {}", self.asn, self.org)
    }
}

struct Range {
    start: u128,
    end: u128,
    asn: u32,
    country: [u8; 2],
    org: u32,
}

/// The parsed database: ranges sorted by start, organisation names interned.
pub struct Table {
    ranges: Vec<Range>,
    orgs: Vec<String>,
}

fn key(ip: IpAddr) -> u128 {
    match ip {
        IpAddr::V4(v4) => u128::from(v4.to_ipv6_mapped()),
        IpAddr::V6(v6) => u128::from(v6),
    }
}

/// "CLOUDFLARENET - Cloudflare, Inc." → "Cloudflare, Inc."; "GOOGLE" stays.
pub fn short_org(desc: &str) -> String {
    let s = desc.split_once(" - ").map_or(desc, |(_, rest)| rest).trim();
    s.trim_end_matches(", JP").trim().to_owned()
}

impl Table {
    /// Parses the TSV (range_start, range_end, AS number, country, description). Unrouted ranges
    /// (AS 0) are left out.
    pub fn parse(tsv: &str) -> Table {
        let mut ranges = Vec::new();
        let mut orgs: Vec<String> = Vec::new();
        let mut index: std::collections::HashMap<String, u32> = Default::default();
        for line in tsv.lines() {
            let mut f = line.split('\t');
            let (Some(a), Some(b), Some(asn), Some(cc), Some(desc)) =
                (f.next(), f.next(), f.next(), f.next(), f.next())
            else {
                continue;
            };
            let Ok(asn) = asn.parse::<u32>() else {
                continue;
            };
            if asn == 0 {
                continue;
            }
            let (Ok(a), Ok(b)) = (a.parse::<IpAddr>(), b.parse::<IpAddr>()) else {
                continue;
            };
            let name = short_org(desc);
            let org = *index.entry(name.clone()).or_insert_with(|| {
                orgs.push(name);
                (orgs.len() - 1) as u32
            });
            let cc = cc.as_bytes();
            ranges.push(Range {
                start: key(a),
                end: key(b),
                asn,
                country: if cc.len() == 2 {
                    [cc[0], cc[1]]
                } else {
                    [0, 0]
                },
                org,
            });
        }
        ranges.sort_by_key(|r| r.start);
        Table { ranges, orgs }
    }

    pub fn len(&self) -> usize {
        self.ranges.len()
    }

    pub fn is_empty(&self) -> bool {
        self.ranges.is_empty()
    }

    pub fn lookup(&self, ip: IpAddr) -> Option<AsInfo> {
        let k = key(ip);
        let i = self
            .ranges
            .partition_point(|r| r.start <= k)
            .checked_sub(1)?;
        let r = &self.ranges[i];
        (k <= r.end).then(|| AsInfo {
            asn: r.asn,
            country: if r.country == [0, 0] {
                String::new()
            } else {
                String::from_utf8_lossy(&r.country).into_owned()
            },
            org: self.orgs[r.org as usize].clone(),
        })
    }
}

static TABLE: Mutex<Option<Arc<Table>>> = Mutex::new(None);
static LOADING: Mutex<()> = Mutex::new(());

/// Looks an address up; `None` for private addresses, unrouted ones, or before [`prepare`].
pub fn lookup(ip: &str) -> Option<AsInfo> {
    let ip: IpAddr = ip.split('%').next()?.parse().ok()?;
    let table = TABLE.lock().ok()?.clone()?;
    table.lookup(ip)
}

/// Whether the database is loaded.
pub fn ready() -> bool {
    TABLE.lock().is_ok_and(|t| t.is_some())
}

/// When the cached file was downloaded.
pub fn downloaded_at() -> Option<SystemTime> {
    std::fs::metadata(store::path(CACHE_NAME))
        .and_then(|m| m.modified())
        .ok()
}

/// Loads the cached database, downloading it first when missing or older than a week (about
/// 11 MB). A failed download keeps the old copy, so lookups work offline. Blocks; returns whether
/// a database is loaded.
pub fn prepare() -> bool {
    let _guard = LOADING.lock().unwrap_or_else(|e| e.into_inner());
    let path = store::path(CACHE_NAME);
    let stale = downloaded_at()
        .and_then(|t| SystemTime::now().duration_since(t).ok())
        .is_none_or(|a| a > MAX_AGE);
    let downloaded = stale && download(&path);
    if ready() && !downloaded {
        return true;
    }
    let table = std::fs::read(&path)
        .map(|b| Table::parse(&String::from_utf8_lossy(&b)))
        .ok()
        .filter(|t| !t.is_empty());
    let ok = table.is_some();
    if let (Some(t), Ok(mut slot)) = (table, TABLE.lock()) {
        *slot = Some(Arc::new(t));
    }
    ok || ready()
}

fn download(path: &std::path::Path) -> bool {
    let Some(dir) = path.parent() else {
        return false;
    };
    if std::fs::create_dir_all(dir).is_err() {
        return false;
    }
    let gz = dir.join(".ip2asn.tsv.gz");
    let gz_s = gz.to_string_lossy().into_owned();
    let fetched = cmd::run(
        "/usr/bin/curl",
        &["-sSfL", "--max-time", "120", "-o", &gz_s, URL],
        Duration::from_secs(130),
    )
    .is_ok_and(|o| o.success());
    let tmp = dir.join(".ip2asn.tsv.download");
    let ok = fetched
        && std::process::Command::new("/usr/bin/gunzip")
            .args(["-c", &gz_s])
            .stdout(match std::fs::File::create(&tmp) {
                Ok(f) => f,
                Err(_) => return false,
            })
            .status()
            .is_ok_and(|s| s.success())
        && std::fs::metadata(&tmp).is_ok_and(|m| m.len() > MIN_SIZE);
    let _ = std::fs::remove_file(&gz);
    if ok {
        let _ = std::fs::rename(&tmp, path);
    } else {
        let _ = std::fs::remove_file(&tmp);
    }
    ok
}

/// The Japanese name of a country code, for the common ones; the code itself otherwise.
pub fn country_name(code: &str) -> String {
    let name = match code {
        "JP" => "日本",
        "US" => "アメリカ",
        "CN" => "中国",
        "KR" => "韓国",
        "TW" => "台湾",
        "HK" => "香港",
        "SG" => "シンガポール",
        "IN" => "インド",
        "GB" => "イギリス",
        "DE" => "ドイツ",
        "FR" => "フランス",
        "NL" => "オランダ",
        "IE" => "アイルランド",
        "SE" => "スウェーデン",
        "FI" => "フィンランド",
        "CH" => "スイス",
        "IT" => "イタリア",
        "ES" => "スペイン",
        "RU" => "ロシア",
        "UA" => "ウクライナ",
        "CA" => "カナダ",
        "BR" => "ブラジル",
        "AU" => "オーストラリア",
        "NZ" => "ニュージーランド",
        "VN" => "ベトナム",
        "TH" => "タイ",
        "ID" => "インドネシア",
        "PH" => "フィリピン",
        "MY" => "マレーシア",
        "IR" => "イラン",
        "KP" => "北朝鮮",
        "IL" => "イスラエル",
        "TR" => "トルコ",
        "PL" => "ポーランド",
        "RO" => "ルーマニア",
        "BG" => "ブルガリア",
        "LU" => "ルクセンブルク",
        "ZA" => "南アフリカ",
        "VG" => "英領ヴァージン諸島",
        "SC" => "セーシェル",
        "PA" => "パナマ",
        "EU" => "ヨーロッパ",
        "" => return "不明".to_owned(),
        other => {
            return crate::worldmap::country(other)
                .map(|c| c.name.clone())
                .filter(|n| !n.is_empty())
                .unwrap_or_else(|| other.to_owned());
        }
    };
    name.to_owned()
}

/// Countries and ASes whose connections are logged as warnings (`geo_watch.json`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct GeoWatch {
    pub countries: HashSet<String>,
    pub asns: HashSet<u32>,
}

impl GeoWatch {
    const FILE: &'static str = "geo_watch.json";

    pub fn load() -> GeoWatch {
        store::load(Self::FILE).unwrap_or_default()
    }

    pub fn save(&self) {
        let _ = store::save(Self::FILE, self);
    }

    /// Parses "CN, RU AS4134 as13335" (commas or spaces).
    pub fn parse(text: &str) -> GeoWatch {
        let mut w = GeoWatch::default();
        for t in text
            .split([',', ' ', '、'])
            .map(str::trim)
            .filter(|t| !t.is_empty())
        {
            let up = t.to_ascii_uppercase();
            if let Some(n) = up.strip_prefix("AS").and_then(|n| n.parse().ok()) {
                w.asns.insert(n);
            } else if up.len() == 2 && up.chars().all(|c| c.is_ascii_alphabetic()) {
                w.countries.insert(up);
            }
        }
        w
    }

    /// The list as typed back: countries, then ASes, sorted.
    pub fn text(&self) -> String {
        let mut c: Vec<&String> = self.countries.iter().collect();
        c.sort();
        let mut a: Vec<&u32> = self.asns.iter().collect();
        a.sort();
        c.into_iter()
            .cloned()
            .chain(a.into_iter().map(|n| format!("AS{n}")))
            .collect::<Vec<_>>()
            .join(", ")
    }

    pub fn is_empty(&self) -> bool {
        self.countries.is_empty() && self.asns.is_empty()
    }

    /// Why an address is on the watch list, if it is.
    pub fn hit(&self, info: &AsInfo) -> Option<String> {
        if self.asns.contains(&info.asn) {
            Some(format!("AS{}", info.asn))
        } else if self.countries.contains(&info.country) {
            Some(country_name(&info.country))
        } else {
            None
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const TSV: &str = "1.0.0.0\t1.0.0.255\t13335\tUS\tCLOUDFLARENET - Cloudflare, Inc.\n1.0.1.0\t1.0.3.255\t0\tNone\tNot routed\n1.0.4.0\t1.0.7.255\t38803\tAU\tGTELECOM-AS-AP - Gtelecom Pty Ltd\n8.8.8.0\t8.8.8.255\t15169\tUS\tGOOGLE\n2001:4860::\t2001:4860:ffff:ffff:ffff:ffff:ffff:ffff\t15169\tUS\tGOOGLE\n";

    #[test]
    fn looks_up_v4_and_v6() {
        let t = Table::parse(TSV);
        assert_eq!(t.len(), 4);
        let c = t.lookup("1.0.0.1".parse().unwrap()).unwrap();
        assert_eq!(c.asn, 13335);
        assert_eq!(c.org, "Cloudflare, Inc.");
        assert_eq!(c.as_label(), "AS13335 Cloudflare, Inc.");
        assert!(t.lookup("1.0.2.1".parse().unwrap()).is_none());
        assert!(t.lookup("9.9.9.9".parse().unwrap()).is_none());
        assert!(t.lookup("0.0.0.1".parse().unwrap()).is_none());
        let g = t.lookup("2001:4860:4860::8888".parse().unwrap()).unwrap();
        assert_eq!(
            (g.asn, g.country.as_str(), g.org.as_str()),
            (15169, "US", "GOOGLE")
        );
        assert_eq!(t.lookup("8.8.8.8".parse().unwrap()).unwrap().asn, 15169);
        assert_eq!(
            t.lookup("1.0.7.255".parse().unwrap()).unwrap().country,
            "AU"
        );
    }

    #[test]
    fn watch_list() {
        let w = GeoWatch::parse("cn, RU  as4134、AS13335 nonsense X");
        assert!(w.countries.contains("CN") && w.countries.contains("RU"));
        assert!(w.asns.contains(&4134) && w.asns.contains(&13335));
        assert_eq!(w.countries.len(), 2);
        assert_eq!(w.text(), "CN, RU, AS4134, AS13335");
        let cf = AsInfo {
            asn: 13335,
            country: "US".into(),
            org: "Cloudflare".into(),
        };
        assert_eq!(w.hit(&cf).as_deref(), Some("AS13335"));
        let cn = AsInfo {
            asn: 1,
            country: "CN".into(),
            org: String::new(),
        };
        assert_eq!(w.hit(&cn).as_deref(), Some("中国"));
        assert!(GeoWatch::default().is_empty());
        assert_eq!(country_name("JP"), "日本");
        assert_eq!(country_name("ZZ"), "ZZ");
        assert_eq!(short_org("GOOGLE"), "GOOGLE");
    }

    #[test]
    #[ignore = "downloads the IPtoASN database"]
    fn live_prepare() {
        let t = std::time::Instant::now();
        assert!(prepare());
        println!("{:?} {:?}", t.elapsed(), lookup("1.1.1.1"));
        println!("{:?}", lookup("2400:cb00::1"));
    }
}
