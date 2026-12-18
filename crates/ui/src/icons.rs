//! Line icons for the sidebar (16 pt grid, drawn in `currentColor`) and the menu bar glyph.

use rune::{Icon, TrayIcon};

use crate::Section;

macro_rules! icon {
    ($id:ident, $name:literal, $body:expr) => {
        pub const $id: Icon = Icon {
            name: $name,
            view: 16.0,
            body: $body,
        };
    };
}

icon!(
    GAUGE,
    "gauge",
    concat!(
        r#"<path d="M2.5 11.5a5.5 5.5 0 1 1 11 0" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" fill="none"/>"#,
        r#"<path d="m8 11.5 2.6-3.4" stroke="currentColor" stroke-width="1.5" stroke-linecap="round"/>"#
    )
);
icon!(
    CHART,
    "chart",
    concat!(
        r#"<path d="M2 2v12h12" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" fill="none"/>"#,
        r#"<path d="m4.5 10 3-3.5 2.5 2 3.5-4.5" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round" fill="none"/>"#
    )
);
icon!(
    CALENDAR,
    "calendar",
    concat!(
        r#"<rect x="2" y="3" width="12" height="11" rx="1.5" stroke="currentColor" stroke-width="1.5" fill="none"/>"#,
        r#"<path d="M2 6.5h12M5.25 1.75v2.5M10.75 1.75v2.5" stroke="currentColor" stroke-width="1.5" stroke-linecap="round"/>"#,
        r#"<path d="M5 12v-2M8 12V8.5M11 12v-3" stroke="currentColor" stroke-width="1.4" stroke-linecap="round"/>"#
    )
);
icon!(
    SPEED,
    "speed",
    concat!(
        r#"<circle cx="8" cy="8.5" r="5.75" stroke="currentColor" stroke-width="1.5" fill="none"/>"#,
        r#"<path d="M8 8.5 10.5 5" stroke="currentColor" stroke-width="1.5" stroke-linecap="round"/>"#
    )
);
icon!(
    TIMER,
    "timer",
    concat!(
        r#"<circle cx="8" cy="9" r="5.25" stroke="currentColor" stroke-width="1.5" fill="none"/>"#,
        r#"<path d="M8 9V6.5M6.5 1.75h3" stroke="currentColor" stroke-width="1.5" stroke-linecap="round"/>"#
    )
);
icon!(
    HEADSET,
    "headset",
    concat!(
        r#"<path d="M2.75 10V8a5.25 5.25 0 0 1 10.5 0v2" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" fill="none"/>"#,
        r#"<rect x="2" y="9" width="3" height="4.5" rx="1" stroke="currentColor" stroke-width="1.4" fill="none"/>"#,
        r#"<rect x="11" y="9" width="3" height="4.5" rx="1" stroke="currentColor" stroke-width="1.4" fill="none"/>"#
    )
);
icon!(
    PULSE,
    "pulse",
    r#"<path d="M1.5 8.5h3l1.75-4.5 3.5 9 1.75-4.5h3" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round" fill="none"/>"#
);
icon!(
    ROUTE,
    "route",
    concat!(
        r#"<circle cx="3" cy="13" r="1.6" stroke="currentColor" stroke-width="1.4" fill="none"/>"#,
        r#"<circle cx="13" cy="3" r="1.6" stroke="currentColor" stroke-width="1.4" fill="none"/>"#,
        r#"<path d="M4.4 12.2 7 10.5V6.5l2.6-1.7M11.6 3.8 9.6 4.8" stroke="currentColor" stroke-width="1.4" stroke-linecap="round" stroke-linejoin="round" fill="none"/>"#,
        r#"<circle cx="7" cy="8.5" r="1" fill="currentColor"/>"#
    )
);
icon!(
    SIGNPOST,
    "signpost",
    concat!(
        r#"<path d="M8 1.75v12.5M5.5 14.25h5" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" fill="none"/>"#,
        r#"<path d="M3 3.25h8.25l1.75 1.75-1.75 1.75H3ZM13 7.75H4.75L3 9.5l1.75 1.75H13Z" stroke="currentColor" stroke-width="1.4" stroke-linejoin="round" fill="none"/>"#
    )
);
icon!(
    WIFI,
    "wifi",
    concat!(
        r#"<path d="M1.5 6a9.5 9.5 0 0 1 13 0M3.8 8.6a6.2 6.2 0 0 1 8.4 0M6 11.1a3 3 0 0 1 4 0" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" fill="none"/>"#,
        r#"<circle cx="8" cy="13.3" r="1" fill="currentColor"/>"#
    )
);
icon!(
    APPS,
    "apps",
    concat!(
        r#"<rect x="2" y="2" width="5" height="5" rx="1.2" stroke="currentColor" stroke-width="1.5" fill="none"/>"#,
        r#"<rect x="9" y="9" width="5" height="5" rx="1.2" stroke="currentColor" stroke-width="1.5" fill="none"/>"#,
        r#"<path d="M7 4.5h2.5a2 2 0 0 1 2 2V9M9 11.5H6.5a2 2 0 0 1-2-2V7" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" fill="none"/>"#
    )
);
icon!(
    DEVICES,
    "devices",
    concat!(
        r#"<rect x="1.5" y="3" width="9" height="6.5" rx="1" stroke="currentColor" stroke-width="1.5" fill="none"/>"#,
        r#"<path d="M0.75 12h11" stroke="currentColor" stroke-width="1.5" stroke-linecap="round"/>"#,
        r#"<rect x="11.5" y="6" width="3.5" height="7" rx="0.8" stroke="currentColor" stroke-width="1.3" fill="none"/>"#
    )
);
icon!(
    SHIELD,
    "shield",
    concat!(
        r#"<path d="M8 1.75 2.75 3.75v4c0 3.2 2.2 5.4 5.25 6.5 3.05-1.1 5.25-3.3 5.25-6.5v-4Z" stroke="currentColor" stroke-width="1.5" stroke-linejoin="round" fill="none"/>"#,
        r#"<path d="m5.75 8 1.6 1.6 3-3.2" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round" fill="none"/>"#
    )
);
icon!(
    BEACON,
    "beacon",
    concat!(
        r#"<circle cx="8" cy="8" r="1.75" fill="currentColor"/>"#,
        r#"<path d="M4.75 11.25a4.6 4.6 0 0 1 0-6.5M11.25 4.75a4.6 4.6 0 0 1 0 6.5M2.6 13.4a7.6 7.6 0 0 1 0-10.8M13.4 2.6a7.6 7.6 0 0 1 0 10.8" stroke="currentColor" stroke-width="1.4" stroke-linecap="round" fill="none"/>"#
    )
);
icon!(
    SPLIT,
    "split",
    concat!(
        r#"<path d="M1.75 8h4.5l3-4.25h5M6.25 8l3 4.25h5" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round" fill="none"/>"#,
        r#"<path d="m12.5 2 1.75 1.75L12.5 5.5M12.5 10.5l1.75 1.75L12.5 14" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round" fill="none"/>"#
    )
);
icon!(
    DOOR,
    "door",
    concat!(
        r#"<path d="M3 14.25V2.75A1 1 0 0 1 4 1.75h6.5a1 1 0 0 1 1 1v11.5" stroke="currentColor" stroke-width="1.5" fill="none"/>"#,
        r#"<path d="M1.75 14.25h12.5" stroke="currentColor" stroke-width="1.5" stroke-linecap="round"/>"#,
        r#"<circle cx="9" cy="8.25" r="1" fill="currentColor"/>"#
    )
);
icon!(
    LINKS,
    "links",
    concat!(
        r#"<circle cx="3.5" cy="8" r="1.75" stroke="currentColor" stroke-width="1.4" fill="none"/>"#,
        r#"<circle cx="12.5" cy="3.5" r="1.75" stroke="currentColor" stroke-width="1.4" fill="none"/>"#,
        r#"<circle cx="12.5" cy="12.5" r="1.75" stroke="currentColor" stroke-width="1.4" fill="none"/>"#,
        r#"<path d="m5.1 7.2 5.8-2.9M5.1 8.8l5.8 2.9" stroke="currentColor" stroke-width="1.4" stroke-dasharray="1.6 1.4" fill="none"/>"#
    )
);
icon!(
    LIST,
    "list",
    concat!(
        r#"<rect x="2.5" y="1.75" width="11" height="12.5" rx="1.5" stroke="currentColor" stroke-width="1.5" fill="none"/>"#,
        r#"<path d="M5.25 5.5h5.5M5.25 8h5.5M5.25 10.5h3.5" stroke="currentColor" stroke-width="1.4" stroke-linecap="round"/>"#
    )
);
icon!(
    GLOBE,
    "globe",
    concat!(
        r#"<circle cx="8" cy="8" r="6.25" stroke="currentColor" stroke-width="1.5" fill="none"/>"#,
        r#"<path d="M1.75 8h12.5M8 1.75c-2.2 2.4-2.2 10.1 0 12.5M8 1.75c2.2 2.4 2.2 10.1 0 12.5" stroke="currentColor" stroke-width="1.3" fill="none"/>"#
    )
);
icon!(
    MAP,
    "map",
    concat!(
        r#"<path d="M1.75 3.5 5.5 2l5 1.75 3.75-1.5v10.25L10.5 14l-5-1.75-3.75 1.5z" stroke="currentColor" stroke-width="1.4" stroke-linejoin="round" fill="none"/>"#,
        r#"<path d="M5.5 2v10.25M10.5 3.75V14" stroke="currentColor" stroke-width="1.3" fill="none"/>"#
    )
);
icon!(
    ARROWS,
    "arrows",
    concat!(
        r#"<path d="M5 2v11m0 0-3-3m3 3 3-3" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round" fill="none"/>"#,
        r#"<path d="M11 14V3m0 0-3 3m3-3 3 3" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round" fill="none"/>"#
    )
);

pub fn section(s: Section) -> &'static Icon {
    match s {
        Section::Dashboard => &GAUGE,
        Section::Bandwidth => &CHART,
        Section::Usage => &CALENDAR,
        Section::SpeedTest => &SPEED,
        Section::Latency => &TIMER,
        Section::Call => &HEADSET,
        Section::Uptime => &PULSE,
        Section::Trace => &ROUTE,
        Section::Dns => &SIGNPOST,
        Section::WiFi => &WIFI,
        Section::Apps => &APPS,
        Section::Devices => &DEVICES,
        Section::Security => &SHIELD,
        Section::Connections => &LINKS,
        Section::InboundMap => &MAP,
        Section::PortMap => &DOOR,
        Section::Routes => &SPLIT,
        Section::Monitors => &BEACON,
        Section::Events => &LIST,
        Section::Info => &GLOBE,
    }
}

/// The menu bar glyph: up and down arrows as a template image, so macOS tints it.
pub fn tray_icon() -> TrayIcon {
    const CANVAS: u32 = 36;
    const SIZE: u32 = 30;
    let coverage = rune::text::icon_coverage(&ARROWS, SIZE);
    let inset = ((CANVAS - SIZE) / 2) as usize;
    let mut rgba = vec![0u8; (CANVAS * CANVAS * 4) as usize];
    for (y, line) in coverage
        .as_chunks::<{ SIZE as usize }>()
        .0
        .iter()
        .enumerate()
    {
        for (x, &alpha) in line.iter().enumerate() {
            rgba[4 * ((inset + y) * CANVAS as usize + inset + x) + 3] = alpha;
        }
    }
    TrayIcon::rgba(CANVAS, CANVAS, rgba).template(true)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tray_glyph_is_a_template_with_ink() {
        let _ = tray_icon();
        let coverage = rune::text::icon_coverage(&ARROWS, 30);
        assert_eq!(coverage.len(), 30 * 30);
        assert!(coverage.iter().any(|&a| a > 200));
    }
}
