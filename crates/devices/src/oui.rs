//! MAC address → manufacturer, from the IEEE OUI registry (downloaded once with curl, cached 90 days).

use net4nalyzer_common::{cmd, store};
use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime};

const URL: &str = "https://standards-oui.ieee.org/oui/oui.csv";
const CACHE_NAME: &str = "oui.csv";
const MAX_AGE: Duration = Duration::from_secs(90 * 86_400);
/// Anything smaller than this is an error page, not the registry (the real file is several MB).
const MIN_SIZE: usize = 100_000;

/// Shown instead of a manufacturer for randomized (locally administered) addresses.
pub const PRIVATE_ADDRESS_VENDOR: &str = "プライベートアドレス（ランダム）";

static TABLE: Mutex<Option<Arc<HashMap<String, String>>>> = Mutex::new(None);
/// Serializes `prepare` so concurrent callers all wait for the same load.
static LOADING: Mutex<()> = Mutex::new(());

/// Manufacturer of a MAC address. A randomized ("private") address gets [`PRIVATE_ADDRESS_VENDOR`];
/// otherwise the registry is consulted, so `None` also means "registry not loaded yet": call [`prepare`] first.
pub fn vendor(mac: &str) -> Option<String> {
    let hex: String = mac
        .chars()
        .filter(|c| *c != ':')
        .collect::<String>()
        .to_ascii_uppercase();
    if hex.len() < 6 || !hex.is_char_boundary(6) {
        return None;
    }
    if crate::mac::is_randomized(mac) {
        return Some(PRIVATE_ADDRESS_VENDOR.to_owned());
    }
    let table = TABLE.lock().ok()?.clone()?;
    table.get(&hex[..6]).cloned()
}

/// Loads the cached registry, downloading it first if it is missing or older than 90 days.
/// Blocks (a download can take up to a minute); returns whether a registry is available.
/// Does nothing once loaded; retries on the next call if nothing could be loaded (offline on first launch).
pub fn prepare() -> bool {
    let _guard = LOADING.lock().unwrap_or_else(|e| e.into_inner());
    if TABLE
        .lock()
        .map(|t| t.as_ref().is_some_and(|t| !t.is_empty()))
        .unwrap_or(false)
    {
        return true;
    }
    let path = store::path(CACHE_NAME);
    let age = std::fs::metadata(&path)
        .and_then(|m| m.modified())
        .ok()
        .and_then(|t| SystemTime::now().duration_since(t).ok());
    if age.is_none_or(|a| a > MAX_AGE) {
        download(&path);
    }
    let parsed = std::fs::read(&path)
        .map(|b| parse(&String::from_utf8_lossy(&b)))
        .unwrap_or_default();
    let ok = !parsed.is_empty();
    if let Ok(mut t) = TABLE.lock() {
        *t = ok.then(|| Arc::new(parsed));
    }
    ok
}

/// Replaces the registry with a parsed one (tests, offline fixtures).
pub fn install(table: HashMap<String, String>) {
    if let Ok(mut t) = TABLE.lock() {
        *t = Some(Arc::new(table));
    }
}

fn download(path: &std::path::Path) {
    let Some(dir) = path.parent() else { return };
    if std::fs::create_dir_all(dir).is_err() {
        return;
    }
    let tmp = dir.join(".oui.csv.download");
    let tmp_str = tmp.to_string_lossy().into_owned();
    let result = cmd::run(
        "/usr/bin/curl",
        &[
            "-sSfL",
            "--max-time",
            "60",
            "--retry",
            "1",
            "-o",
            &tmp_str,
            URL,
        ],
        Duration::from_secs(75),
    );
    let good = result.is_ok_and(|o| o.success())
        && std::fs::metadata(&tmp).is_ok_and(|m| m.len() as usize > MIN_SIZE);
    if good {
        let _ = std::fs::rename(&tmp, path);
    } else {
        let _ = std::fs::remove_file(&tmp);
    }
}

/// Splits CSV text into records (RFC 4180): quoted fields may contain commas, doubled quotes and
/// line breaks; records end at LF, CRLF or CR. The registry is served with CRLF line endings, which
/// must not leak into the last column.
pub fn csv_records(text: &str) -> Vec<Vec<String>> {
    let mut records = Vec::new();
    let mut record: Vec<String> = Vec::new();
    let mut field = String::new();
    let mut in_quotes = false;
    let mut chars = text.trim_start_matches('\u{FEFF}').chars().peekable();
    while let Some(c) = chars.next() {
        if in_quotes {
            match c {
                '"' if chars.peek() == Some(&'"') => {
                    field.push('"');
                    chars.next();
                }
                '"' => in_quotes = false,
                _ => field.push(c),
            }
            continue;
        }
        match c {
            '"' => in_quotes = true,
            ',' => record.push(std::mem::take(&mut field)),
            '\r' | '\n' => {
                if c == '\r' && chars.peek() == Some(&'\n') {
                    chars.next();
                }
                record.push(std::mem::take(&mut field));
                if !(record.len() == 1 && record[0].is_empty()) {
                    records.push(std::mem::take(&mut record));
                } else {
                    record.clear();
                }
            }
            _ => field.push(c),
        }
    }
    if !field.is_empty() || !record.is_empty() {
        record.push(field);
        records.push(record);
    }
    records
}

/// Parses `Registry,Assignment,Organization Name,Organization Address` rows into assignment → short maker name.
pub fn parse(csv: &str) -> HashMap<String, String> {
    let mut out = HashMap::new();
    for cols in csv_records(csv).into_iter().skip(1) {
        if cols.len() < 3 {
            continue;
        }
        let assignment = cols[1].trim().to_ascii_uppercase();
        if assignment.len() == 6 && assignment.bytes().all(|b| b.is_ascii_hexdigit()) {
            out.insert(assignment, shorten(&cols[2]));
        }
    }
    out
}

/// Drops legal-form suffixes: "Apple, Inc." → "Apple".
pub fn shorten(org: &str) -> String {
    let mut s = org.trim().to_owned();
    for suffix in [
        ", Inc.",
        " Inc.",
        " Inc",
        ", Ltd.",
        " Co.,Ltd.",
        " Co., Ltd.",
        " Co.,Ltd",
        " Corporation",
        " Corp.",
        " LLC",
        " GmbH",
        " Limited",
    ] {
        if let Some(stripped) = s.strip_suffix(suffix) {
            s = stripped.to_owned();
        }
    }
    s
}

/// Tests that install a registry share one global; they take this lock.
#[cfg(test)]
pub(crate) static TEST_LOCK: Mutex<()> = Mutex::new(());

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE: &str = "Registry,Assignment,Organization Name,Organization Address\r\n\
MA-L,00005E,Internet Assigned Numbers Authority,\"12025 Waterfront Drive Suite 300 Los Angeles CA US 90292 \"\r\n\
MA-L,3C2EF9,\"Example Networks Co., Ltd.\",\"1 Example St, Springfield\"\r\n\
MA-L,B827EB,\"Widgets \"\"Pro\"\" Inc.\",Somewhere\r\n\
MA-L,001122,Acme Corporation,\"Line one\r\nLine two\"\r\n\
MA-L,AABBCC,Plain Maker\r\n";

    #[test]
    fn parses_crlf_registry_with_quotes_and_commas() {
        let t = parse(SAMPLE);
        assert_eq!(t.len(), 5);
        assert_eq!(t["00005E"], "Internet Assigned Numbers Authority");
        assert_eq!(t["3C2EF9"], "Example Networks Co.");
        assert_eq!(t["B827EB"], "Widgets \"Pro\"");
        assert_eq!(t["001122"], "Acme");
        // The last column of a CRLF file must not carry a trailing CR.
        assert_eq!(t["AABBCC"], "Plain Maker");
        assert!(
            csv_records(SAMPLE)
                .iter()
                .flatten()
                .all(|f| !f.ends_with('\r'))
        );
    }

    #[test]
    fn shortens_legal_suffixes() {
        assert_eq!(shorten("Apple, Inc."), "Apple");
        assert_eq!(shorten("Foo Co.,Ltd."), "Foo");
        assert_eq!(shorten("Bar GmbH"), "Bar");
        assert_eq!(shorten("  Baz  "), "Baz");
    }

    #[test]
    fn looks_up_vendors_and_flags_private_addresses() {
        let _guard = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        install(parse(SAMPLE));
        assert_eq!(
            vendor("00:00:5e:00:53:01").as_deref(),
            Some("Internet Assigned Numbers Authority")
        );
        assert_eq!(
            vendor("3c:2e:f9:01:02:03").as_deref(),
            Some("Example Networks Co.")
        );
        assert_eq!(
            vendor("fe:ed:fa:ce:00:01").as_deref(),
            Some(PRIVATE_ADDRESS_VENDOR)
        );
        assert_eq!(vendor("00:11:33:00:00:01"), None);
        assert_eq!(vendor("zz"), None);
    }

    #[test]
    #[ignore = "reads or downloads the real IEEE registry"]
    fn live_registry_knows_apple() {
        assert!(prepare());
        let v = vendor("3c:22:fb:00:00:01").or_else(|| vendor("f0:18:98:00:00:01"));
        println!("vendor = {v:?}");
        assert!(v.is_some());
    }
}
