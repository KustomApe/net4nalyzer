//! Running macOS command-line tools (`ping`, `nettop`, `ipconfig`, …) with a deadline.

use std::io::Read;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

#[derive(Debug)]
pub enum CmdError {
    /// The program could not be started (missing, not executable).
    Spawn(std::io::Error),
    /// It ran past the deadline and was killed. Holds what it printed until then.
    Timeout(String),
}

impl std::fmt::Display for CmdError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            CmdError::Spawn(e) => write!(f, "could not start: {e}"),
            CmdError::Timeout(_) => write!(f, "timed out"),
        }
    }
}

impl std::error::Error for CmdError {}

/// What a finished command printed and how it exited.
#[derive(Debug, Clone)]
pub struct Output {
    pub stdout: String,
    pub stderr: String,
    /// `None` when a signal ended it.
    pub status: Option<i32>,
}

impl Output {
    pub fn success(&self) -> bool {
        self.status == Some(0)
    }
}

/// Runs `program` with `args`, waits at most `timeout`, and returns stdout and stderr.
/// A non-zero exit is not an error: many tools (`ping` with loss) report useful output with one.
pub fn run(program: &str, args: &[&str], timeout: Duration) -> Result<Output, CmdError> {
    let mut child = Command::new(program)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .env("LC_ALL", "C")
        .spawn()
        .map_err(CmdError::Spawn)?;
    // Read both pipes on threads so a chatty command can't block on a full pipe.
    let mut out_pipe = child.stdout.take().expect("piped stdout");
    let mut err_pipe = child.stderr.take().expect("piped stderr");
    let out = std::thread::spawn(move || {
        let mut buf = Vec::new();
        let _ = out_pipe.read_to_end(&mut buf);
        buf
    });
    let err = std::thread::spawn(move || {
        let mut buf = Vec::new();
        let _ = err_pipe.read_to_end(&mut buf);
        buf
    });
    let deadline = Instant::now() + timeout;
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break Some(status),
            Ok(None) if Instant::now() >= deadline => {
                let _ = child.kill();
                let _ = child.wait();
                break None;
            }
            Ok(None) => std::thread::sleep(Duration::from_millis(10)),
            Err(_) => break None,
        }
    };
    let stdout = String::from_utf8_lossy(&out.join().unwrap_or_default()).into_owned();
    let stderr = String::from_utf8_lossy(&err.join().unwrap_or_default()).into_owned();
    match status {
        Some(status) => Ok(Output {
            stdout,
            stderr,
            status: status.code(),
        }),
        None => Err(CmdError::Timeout(stdout)),
    }
}

/// Like [`run`], but only the standard output, and `None` on any failure to start or finish.
pub fn stdout(program: &str, args: &[&str], timeout: Duration) -> Option<String> {
    run(program, args, timeout).ok().map(|o| o.stdout)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn captures_output_and_exit_code() {
        let out = run(
            "/bin/sh",
            &["-c", "echo hi; echo err >&2; exit 3"],
            Duration::from_secs(5),
        )
        .unwrap();
        assert_eq!(out.stdout, "hi\n");
        assert_eq!(out.stderr, "err\n");
        assert_eq!(out.status, Some(3));
    }

    #[test]
    fn kills_a_command_past_its_deadline() {
        let started = Instant::now();
        let result = run("/bin/sleep", &["5"], Duration::from_millis(200));
        assert!(matches!(result, Err(CmdError::Timeout(_))));
        assert!(started.elapsed() < Duration::from_secs(2));
    }
}
