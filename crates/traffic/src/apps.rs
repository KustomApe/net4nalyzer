//! Per-process network throughput from the built-in `nettop`.

use net4nalyzer_common::cmd;
use serde::{Deserialize, Serialize};
use std::time::Duration;

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ProcessTraffic {
    pub name: String,
    pub pid: i32,
    /// Bytes per second over the last sample.
    pub download: f64,
    pub upload: f64,
    /// Outermost `.app` bundle of the executable (for looking up an icon); `None` for plain executables.
    pub app_path: Option<String>,
}

impl ProcessTraffic {
    pub fn total(&self) -> f64 {
        self.download + self.upload
    }
}

/// Parses `nettop -P -d -L 2 -s 1 -x -J bytes_in,bytes_out` output: only the last block (the deltas)
/// counts, rows without traffic are dropped, and the result is sorted by total throughput, busiest first.
/// Names are those nettop prints (`name.pid`, truncated); see [`resolve_names`] for the full ones.
pub fn parse_nettop(text: &str) -> Vec<ProcessTraffic> {
    let mut blocks: Vec<Vec<&str>> = Vec::new();
    for line in text.lines() {
        if line.starts_with(",bytes_in") {
            blocks.push(Vec::new());
        } else if let Some(block) = blocks.last_mut() {
            block.push(line);
        }
    }
    let Some(last) = blocks.last() else {
        return Vec::new();
    };
    let mut result: Vec<ProcessTraffic> = last
        .iter()
        .filter_map(|line| {
            let cols: Vec<&str> = line.split(',').collect();
            if cols.len() < 3 {
                return None;
            }
            let (rx, tx) = (cols[1].parse::<f64>().ok()?, cols[2].parse::<f64>().ok()?);
            if rx + tx <= 0.0 {
                return None;
            }
            // "Name With Spaces.1234" -> name / pid
            let (name, pid) = match cols[0].rsplit_once('.') {
                Some((name, pid)) => match pid.parse::<i32>() {
                    Ok(pid) => (name, pid),
                    Err(_) => (cols[0], 0),
                },
                None => (cols[0], 0),
            };
            Some(ProcessTraffic {
                name: name.to_owned(),
                pid,
                download: rx,
                upload: tx,
                app_path: None,
            })
        })
        .collect();
    result.sort_by(|a, b| b.total().total_cmp(&a.total()));
    result
}

/// The executable path of `pid` via `proc_pidpath`.
pub fn executable_path(pid: i32) -> Option<String> {
    let mut buf = vec![0u8; 4096];
    // SAFETY: the buffer is writable for the size passed.
    let n = unsafe { libc::proc_pidpath(pid, buf.as_mut_ptr().cast(), buf.len() as u32) };
    if n <= 0 {
        return None;
    }
    buf.truncate(n as usize);
    String::from_utf8(buf).ok()
}

/// `/Applications/Foo.app/Contents/MacOS/Foo` -> (`Foo`, Some(`/Applications/Foo.app`)).
/// Helpers nested in a bundle map to the outermost bundle path but keep their own executable name.
pub fn names_from_path(path: &str) -> (String, Option<String>) {
    let exe = path.rsplit('/').next().unwrap_or(path).to_owned();
    let app = path.find(".app/").map(|i| path[..i + 4].to_owned());
    (exe, app)
}

/// Replaces nettop's truncated names with the executable's file name and fills `app_path`.
pub fn resolve_names(processes: &mut [ProcessTraffic]) {
    for p in processes.iter_mut().filter(|p| p.pid > 0) {
        if let Some(path) = executable_path(p.pid) {
            let (name, app) = names_from_path(&path);
            if !name.is_empty() {
                p.name = name;
            }
            p.app_path = app;
        }
    }
}

/// Runs `nettop` (two samples one second apart) and returns the busiest processes with full names.
/// Takes about 1-2 s. `None` if nettop could not run.
pub fn sample() -> Option<Vec<ProcessTraffic>> {
    let out = cmd::stdout(
        "/usr/bin/nettop",
        &[
            "-P",
            "-d",
            "-L",
            "2",
            "-s",
            "1",
            "-x",
            "-J",
            "bytes_in,bytes_out",
        ],
        Duration::from_secs(6),
    )?;
    let mut list = parse_nettop(&out);
    resolve_names(&mut list);
    Some(list)
}

#[cfg(test)]
mod tests {
    use super::*;

    // Real nettop output, trimmed, processes renamed.
    const SAMPLE: &str = ",bytes_in,bytes_out,\nlaunchd.1,0,0,\nexampled.395,45044,259276,\nbigapp.902,196036029,4462025,\n,bytes_in,bytes_out,\nlaunchd.1,0,0,\nexampled.395,50108,261588,\nGoogle Chrome H.902,4368535,198426,\nweird name,10,20,\nbad.row,x,y,\nzero.5,0,0,\n";

    #[test]
    fn parses_the_last_block_sorted() {
        let list = parse_nettop(SAMPLE);
        let names: Vec<_> = list.iter().map(|p| (p.name.as_str(), p.pid)).collect();
        assert_eq!(
            names,
            [
                ("Google Chrome H", 902),
                ("exampled", 395),
                ("weird name", 0)
            ]
        );
        assert_eq!(list[0].download, 4_368_535.0);
        assert_eq!(list[0].upload, 198_426.0);
        assert_eq!(list[1].total(), 311_696.0);
    }

    #[test]
    fn empty_input() {
        assert!(parse_nettop("").is_empty());
        assert!(parse_nettop("garbage\n").is_empty());
    }

    #[test]
    fn app_names_from_paths() {
        assert_eq!(
            names_from_path(
                "/Applications/Google Chrome.app/Contents/Frameworks/X/Google Chrome Helper.app/Contents/MacOS/Google Chrome Helper"
            ),
            (
                "Google Chrome Helper".to_owned(),
                Some("/Applications/Google Chrome.app".to_owned())
            )
        );
        assert_eq!(
            names_from_path("/usr/sbin/mDNSResponder"),
            ("mDNSResponder".to_owned(), None)
        );
    }

    #[test]
    #[ignore = "runs nettop"]
    fn live_nettop() {
        let list = sample().expect("nettop");
        for p in list.iter().take(8) {
            println!(
                "{:>8} {:<32} down {:>10.0} up {:>10.0} {:?}",
                p.pid, p.name, p.download, p.upload, p.app_path
            );
        }
    }
}
