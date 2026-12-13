//! macOS notifications for security events, posted through `osascript` so no entitlement or
//! notification-center registration is needed.

use net4nalyzer_security::events::{SecurityEvent, Severity};

/// A string as an AppleScript literal.
fn quoted(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' | '\r' => out.push(' '),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

pub fn script(e: &SecurityEvent) -> String {
    let mut s = format!(
        "display notification {} with title {} subtitle {}",
        quoted(&e.detail),
        quoted("Net4nalyzer"),
        quoted(&format!("[{}] {}", e.severity.label(), e.title))
    );
    if e.severity == Severity::Critical {
        s.push_str(" sound name \"Basso\"");
    }
    s
}

/// A notification that isn't a security event (a recovery, a usage alert).
pub fn text_script(title: &str, body: &str) -> String {
    format!(
        "display notification {} with title {} subtitle {}",
        quoted(body),
        quoted("Net4nalyzer"),
        quoted(title)
    )
}

/// Posts a plain notification without waiting for it.
pub fn post_text(title: &str, body: &str) {
    run(text_script(title, body));
}

/// Posts the notification without waiting for it.
pub fn post(e: &SecurityEvent) {
    run(script(e));
}

fn run(script: String) {
    std::thread::spawn(move || {
        let _ = std::process::Command::new("/usr/bin/osascript")
            .arg("-e")
            .arg(script)
            .status();
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use net4nalyzer_security::events::EventKind;

    #[test]
    fn escapes_quotes_and_adds_a_sound_for_critical_events() {
        let e = SecurityEvent::new(
            EventKind::Arp,
            Severity::Critical,
            "ルーターの \"MAC\"",
            "a\\b\nc",
        );
        let s = script(&e);
        assert!(s.starts_with("display notification \"a\\\\b c\""));
        assert!(s.contains("ルーターの \\\"MAC\\\""));
        assert!(s.ends_with("sound name \"Basso\""));
    }
}
