//! Colours for light and dark appearance, and the text styles every screen shares.

use rune::{Color, Cx, TextStyle};

#[derive(Clone, Copy)]
pub struct Palette {
    pub dark: bool,
    pub bg: Color,
    pub sidebar: Color,
    pub card: Color,
    pub card_border: Color,
    pub text: Color,
    pub secondary: Color,
    pub tertiary: Color,
    pub separator: Color,
    pub hover: Color,
    pub press: Color,
    pub selected: Color,
    pub accent: Color,
    pub on_accent: Color,
    pub download: Color,
    pub upload: Color,
    pub good: Color,
    pub warn: Color,
    pub bad: Color,
    pub grid: Color,
}

pub fn hex(s: &str) -> Color {
    rune::color::hex(s).unwrap_or(Color::BLACK)
}

impl Palette {
    pub fn new<S: 'static>(cx: &Cx<S>) -> Self {
        Self::for_dark(cx.system_dark())
    }

    pub fn for_dark(dark: bool) -> Self {
        let ink = if dark { Color::WHITE } else { Color::BLACK };
        let pick = |d: &str, l: &str| hex(if dark { d } else { l });
        Self {
            dark,
            bg: pick("#1C1C1F", "#F5F5F7"),
            sidebar: pick("#242428", "#EBEBEE"),
            card: pick("#2A2A2F", "#FFFFFF"),
            card_border: ink.alpha(if dark { 0.08 } else { 0.07 }),
            text: pick("#F5F5F7", "#1D1D1F"),
            secondary: pick("#A8A8B0", "#5E5E66"),
            tertiary: pick("#7C7C84", "#8E8E96"),
            separator: ink.alpha(if dark { 0.10 } else { 0.09 }),
            hover: ink.alpha(if dark { 0.07 } else { 0.045 }),
            press: ink.alpha(if dark { 0.16 } else { 0.10 }),
            selected: pick("#3A6FD8", "#2F6FE4").alpha(if dark { 0.35 } else { 0.16 }),
            accent: pick("#4C8DFF", "#2F6FE4"),
            on_accent: Color::WHITE,
            download: hex("#338CFF"),
            upload: hex("#FF8C26"),
            good: pick("#34C759", "#1F9D46"),
            warn: pick("#FFCC00", "#B58900"),
            bad: pick("#FF453A", "#D70015"),
            grid: ink.alpha(if dark { 0.08 } else { 0.07 }),
        }
    }

    /// Green under 30 ms, yellow under 80 ms, red beyond, grey when unknown.
    pub fn latency(&self, ms: Option<f64>) -> Color {
        match ms {
            None => self.tertiary,
            Some(v) if v < 30.0 => self.good,
            Some(v) if v < 80.0 => self.warn,
            Some(_) => self.bad,
        }
    }
}

pub const TITLE: TextStyle = TextStyle::new(22.0, 700.0);
pub const HEADLINE: TextStyle = TextStyle::new(13.0, 600.0);
pub const BODY: TextStyle = TextStyle::new(13.0, 400.0);
pub const CAPTION: TextStyle = TextStyle::new(11.0, 400.0);
pub const BIG: TextStyle = TextStyle::new(26.0, 600.0).features("'tnum' 1");
pub const NUM: TextStyle = TextStyle::new(13.0, 400.0).features("'tnum' 1");
pub const MONO: TextStyle = TextStyle::new(12.0, 400.0).mono();
