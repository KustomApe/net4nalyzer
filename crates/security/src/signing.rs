//! Who signed an executable. Malware and tampered binaries are often unsigned or fail validation.
//!
//! Uses `/usr/bin/codesign` (about 30 ms per lookup) and caches the result per path for the life of
//! the process.

use net4nalyzer_common::cmd;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::sync::Mutex;
use std::time::Duration;

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum SigningStatus {
    Apple,
    Developer {
        team: Option<String>,
        name: Option<String>,
    },
    /// Signed without an identity (ad-hoc or linker-signed). Normal for self-built tools and Homebrew.
    AdHoc,
    Unsigned,
    /// The signature does not validate (modified after signing).
    Invalid,
    /// Not checked, no such file, or `codesign` could not read it.
    Unknown,
}

impl SigningStatus {
    /// Japanese label shown in the UI.
    pub fn label(&self) -> String {
        match self {
            SigningStatus::Apple => "Apple".to_owned(),
            SigningStatus::Developer { team, name } => match (name, team) {
                (Some(n), _) => n.clone(),
                (None, Some(t)) => format!("開発元 {t}"),
                (None, None) => "開発元署名".to_owned(),
            },
            SigningStatus::AdHoc => "アドホック署名".to_owned(),
            SigningStatus::Unsigned => "署名なし".to_owned(),
            SigningStatus::Invalid => "署名が無効".to_owned(),
            SigningStatus::Unknown => "—".to_owned(),
        }
    }

    /// Apple or a developer signature.
    pub fn is_trustworthy(&self) -> bool {
        matches!(self, SigningStatus::Apple | SigningStatus::Developer { .. })
    }

    /// For sorting: worst first.
    pub fn rank(&self) -> u8 {
        match self {
            SigningStatus::Invalid => 0,
            SigningStatus::Unsigned => 1,
            SigningStatus::AdHoc => 2,
            SigningStatus::Unknown => 3,
            SigningStatus::Developer { .. } => 4,
            SigningStatus::Apple => 5,
        }
    }
}

static CACHE: Mutex<Option<HashMap<String, SigningStatus>>> = Mutex::new(None);

/// Path of the executable of process `pid` (`None` when it is gone or belongs to another user).
pub fn process_path(pid: i32) -> Option<String> {
    if pid <= 0 {
        return None;
    }
    let mut buf = vec![0u8; 4096];
    // SAFETY: `buf` is a live, writable buffer of the length we pass; proc_pidpath writes at most that many bytes.
    let n = unsafe { libc::proc_pidpath(pid, buf.as_mut_ptr().cast(), buf.len() as u32) };
    if n <= 0 {
        return None;
    }
    buf.truncate(n as usize);
    String::from_utf8(buf).ok()
}

/// Checks the code signature of the file at `path`; cached per path. Blocking (one or two `codesign` runs).
pub fn status(path: &str) -> SigningStatus {
    if let Some(hit) = CACHE
        .lock()
        .ok()
        .and_then(|c| c.as_ref().and_then(|m| m.get(path).cloned()))
    {
        return hit;
    }
    let result = evaluate(path);
    if let Ok(mut c) = CACHE.lock() {
        c.get_or_insert_with(HashMap::new)
            .insert(path.to_owned(), result.clone());
    }
    result
}

/// [`status`] for many paths at once (parallel threads), in the same order.
pub fn status_many(paths: &[String]) -> Vec<SigningStatus> {
    let mut out = vec![SigningStatus::Unknown; paths.len()];
    for (chunk_paths, chunk_out) in paths.chunks(8).zip(out.chunks_mut(8)) {
        std::thread::scope(|s| {
            for (p, o) in chunk_paths.iter().zip(chunk_out.iter_mut()) {
                s.spawn(move || *o = status(p));
            }
        });
    }
    out
}

/// The path `codesign` should look at: the enclosing `.app` when `path` is inside a bundle.
pub fn signing_target(path: &str) -> &str {
    match path.find(".app/Contents/MacOS/") {
        Some(i) => &path[..i + 4],
        None => path,
    }
}

fn evaluate(path: &str) -> SigningStatus {
    let target = signing_target(path);
    if !std::path::Path::new(target).exists() {
        return SigningStatus::Unknown;
    }
    let Ok(out) = cmd::run(
        "/usr/bin/codesign",
        &["-dvv", target],
        Duration::from_secs(10),
    ) else {
        return SigningStatus::Unknown;
    };
    let status = parse_codesign(&out.stderr);
    if matches!(status, SigningStatus::Unsigned | SigningStatus::Unknown) {
        return status;
    }
    // Structure only (skip bundle resources, which can take seconds): catches modified binaries.
    match cmd::run(
        "/usr/bin/codesign",
        &["--verify", "--ignore-resources", target],
        Duration::from_secs(10),
    ) {
        Ok(v) if !v.success() => SigningStatus::Invalid,
        _ => status,
    }
}

/// Interprets the stderr of `codesign -dvv <path>` (it prints there, not on stdout).
pub fn parse_codesign(stderr: &str) -> SigningStatus {
    if stderr.contains("not signed at all") {
        return SigningStatus::Unsigned;
    }
    if !stderr.contains("Identifier=") {
        return SigningStatus::Unknown;
    }
    let first_authority = stderr.lines().find_map(|l| l.strip_prefix("Authority="));
    let team = stderr
        .lines()
        .find_map(|l| l.strip_prefix("TeamIdentifier="))
        .filter(|t| *t != "not set")
        .map(str::to_owned);
    let adhoc = stderr.lines().any(|l| {
        l.trim() == "Signature=adhoc" || (l.starts_with("CodeDirectory") && l.contains("(adhoc"))
    });
    if adhoc {
        return SigningStatus::AdHoc;
    }
    let platform = stderr
        .lines()
        .any(|l| l.starts_with("Platform identifier="));
    match first_authority {
        // Apple's own software, and platform binaries (which carry no authority chain at all).
        Some(a)
            if a.ends_with("Software Signing")
                || a.starts_with("Apple Mac OS Application Signing") =>
        {
            SigningStatus::Apple
        }
        None if platform => SigningStatus::Apple,
        Some(a) => SigningStatus::Developer {
            team,
            name: Some(display_name(a)),
        },
        None => SigningStatus::AdHoc,
    }
}

/// "Developer ID Application: Example Inc. (ABCDE12345)" becomes "Example Inc.".
fn display_name(authority: &str) -> String {
    let mut name = match authority.split_once(':') {
        Some((_, rest)) => rest.trim(),
        None => authority.trim(),
    };
    if let Some(i) = name.rfind(" (") {
        name = &name[..i];
    }
    name.to_owned()
}

#[cfg(test)]
mod tests {
    use super::*;

    const SSH: &str = "Executable=/usr/bin/ssh\nIdentifier=com.apple.ssh\nFormat=Mach-O universal (arm64e arm64e.x1)\nCodeDirectory v=20500 size=1998 flags=0x10000(runtime) hashes=52+7 location=embedded\nPlatform identifier=27\nSignature size=4202\nSigned Time=Oct 4, 2026 at 9:08:26\nInfo.plist entries=17\nTeamIdentifier=not set\nRuntime Version=27.2.0\nSealed Resources=none\nInternal requirements count=1 size=64\n";
    const SAFARI: &str = "Executable=/System/Volumes/Preboot/Cryptexes/App/System/Applications/Safari.app/Contents/MacOS/Safari\nIdentifier=com.apple.Safari\nFormat=app bundle with Mach-O universal (x86_64 arm64e arm64e.x1)\nCodeDirectory v=20400 size=457 flags=0x2000(library-validation) hashes=3+8 location=embedded\nPlatform identifier=27\nSignature size=4202\nAuthority=macOS Software Signing\nAuthority=Apple Code Signing Certification Authority\nAuthority=Apple Root CA\nTeamIdentifier=not set\n";
    const DEVID: &str = "Executable=/Applications/Example.app/Contents/MacOS/Example\nIdentifier=com.example.app\nFormat=app bundle with Mach-O thin (arm64)\nCodeDirectory v=20500 size=458 flags=0x10000(runtime) hashes=3+7 location=embedded\nSignature size=9046\nAuthority=Developer ID Application: Example Inc. (ABCDE12345)\nAuthority=Developer ID Certification Authority\nAuthority=Apple Root CA\nTimestamp=Dec 4, 2026 at 10:48:36\nTeamIdentifier=ABCDE12345\n";
    const ADHOC: &str = "Executable=/usr/local/bin/tool\nIdentifier=tool\nFormat=Mach-O thin (arm64)\nCodeDirectory v=20400 size=1001956 flags=0x20002(adhoc,linker-signed) hashes=31308+0 location=embedded\nSignature=adhoc\nInfo.plist=not bound\nTeamIdentifier=not set\nSealed Resources=none\n";

    #[test]
    fn parses_codesign_output() {
        assert_eq!(parse_codesign(SSH), SigningStatus::Apple);
        assert_eq!(parse_codesign(SAFARI), SigningStatus::Apple);
        assert_eq!(
            parse_codesign(DEVID),
            SigningStatus::Developer {
                team: Some("ABCDE12345".into()),
                name: Some("Example Inc.".into())
            }
        );
        assert_eq!(parse_codesign(ADHOC), SigningStatus::AdHoc);
        assert_eq!(
            parse_codesign("/tmp/x: code object is not signed at all\n"),
            SigningStatus::Unsigned
        );
        assert_eq!(
            parse_codesign("/tmp/x: No such file or directory\n"),
            SigningStatus::Unknown
        );
    }

    #[test]
    fn labels_and_ranks() {
        assert_eq!(SigningStatus::Unsigned.label(), "署名なし");
        assert_eq!(
            SigningStatus::Developer {
                team: Some("T".into()),
                name: None
            }
            .label(),
            "開発元 T"
        );
        assert!(SigningStatus::Apple.is_trustworthy());
        assert!(!SigningStatus::AdHoc.is_trustworthy());
        assert!(SigningStatus::Invalid.rank() < SigningStatus::Apple.rank());
    }

    #[test]
    fn targets_the_enclosing_bundle() {
        assert_eq!(
            signing_target("/Applications/Foo.app/Contents/MacOS/Foo"),
            "/Applications/Foo.app"
        );
        assert_eq!(signing_target("/usr/bin/ssh"), "/usr/bin/ssh");
    }

    #[test]
    #[ignore = "runs codesign"]
    fn live_codesign_of_ssh() {
        assert_eq!(status("/usr/bin/ssh"), SigningStatus::Apple);
        assert_eq!(status("/nonexistent/file"), SigningStatus::Unknown);
        assert!(process_path(std::process::id() as i32).is_some());
    }
}
