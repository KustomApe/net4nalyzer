//! Building blocks every screen uses: cards, stat tiles, info rows, buttons, toggles, tables and
//! charts drawn with Rune shapes.

use rune::{Color, El, LineCap, Shape, TextStyle, Tx, canvas_with, col, el, row, spacer, text};

use crate::theme::{self, Palette};

/// Plain single-line text.
pub fn label(value: impl Into<String>, style: TextStyle, color: Color) -> El {
    text(value.into()).font(style).color(color)
}

/// Text that wraps at its width.
pub fn para(value: impl Into<String>, style: TextStyle, color: Color) -> El {
    text(value.into()).font(style).color(color).wrap()
}

/// The screen's heading with an optional line under it.
pub fn page_header(p: &Palette, title: &str, subtitle: Option<String>) -> El {
    let mut c = col().gap(4.0).child(label(title, theme::TITLE, p.text));
    if let Some(s) = subtitle {
        c = c.child(para(s, theme::BODY, p.secondary));
    }
    c
}

/// A rounded panel with an optional title.
pub fn card(p: &Palette, title: Option<&str>) -> El {
    let mut c = col()
        .w_full()
        .gap(10.0)
        .padding(14.0)
        .radius(12.0)
        .fill(p.card)
        .border(1.0, p.card_border);
    if let Some(t) = title {
        c = c.child(label(t, theme::HEADLINE, p.secondary));
    }
    c
}

/// A big number with a title and an optional caption under it.
pub fn stat_tile(
    p: &Palette,
    title: &str,
    value: impl Into<String>,
    caption: Option<String>,
    tint: Color,
) -> El {
    let mut c = col()
        .grow(1.0)
        .min_w(150.0)
        .gap(6.0)
        .padding(14.0)
        .radius(12.0)
        .fill(p.card)
        .border(1.0, p.card_border)
        .child(label(title, theme::HEADLINE, tint))
        .child(label(value, theme::BIG, p.text).truncate());
    if let Some(cap) = caption {
        c = c.child(label(cap, theme::CAPTION, p.secondary).truncate());
    }
    c
}

/// A row of tiles that share the width.
pub fn tiles(children: impl IntoIterator<Item = El>) -> El {
    row().w_full().gap(12.0).children(children)
}

/// "Label ……… value", the value selectable.
pub fn info_row(p: &Palette, name: &str, value: Option<String>) -> El {
    row()
        .w_full()
        .gap(12.0)
        .items_start()
        .child(label(name, theme::BODY, p.secondary).min_w(140.0))
        .child(spacer())
        .child(
            text(value.unwrap_or_else(|| "—".into()))
                .font(theme::NUM)
                .color(p.text)
                .selectable(true)
                .wrap_anywhere()
                .max_w(520.0),
        )
}

pub fn divider(p: &Palette) -> El {
    rune::hairline(p.separator).w_full()
}

/// A push button. `primary` fills it with the accent colour.
pub fn button<S: 'static>(
    p: &Palette,
    key: &str,
    title: &str,
    primary: bool,
    enabled: bool,
    on_press: impl Fn(&mut S, &mut Tx) + 'static,
) -> El {
    let (fill, ink) = if primary {
        (p.accent, p.on_accent)
    } else {
        (p.hover, p.text)
    };
    let b = row()
        .key(key.to_owned())
        .role("button")
        .label(title.to_owned())
        .focusable(true)
        .h(28.0)
        .px(12.0)
        .center()
        .radius(7.0)
        .fill(fill)
        .border(1.0, p.card_border)
        .child(label(title, theme::BODY, ink));
    if enabled {
        b.hover(p.hover)
            .press_fill(p.press)
            .cursor(rune::Cursor::Pointer)
            .on_press_tx(on_press)
    } else {
        b.disabled(true).opacity(0.45)
    }
}

/// A switch with its label on the left.
pub fn toggle<S: 'static>(
    p: &Palette,
    key: &str,
    title: &str,
    on: bool,
    flip: impl Fn(&mut S, &mut Tx) + 'static,
) -> El {
    let knob = el()
        .size(16.0, 16.0)
        .radius(8.0)
        .fill(Color::WHITE)
        .absolute(if on { 16.0 } else { 2.0 }, 2.0);
    row()
        .gap(8.0)
        .center_y()
        .child(
            el().key(key.to_owned())
                .role("switch")
                .label(title.to_owned())
                .checked(on)
                .focusable(true)
                .size(34.0, 20.0)
                .radius(10.0)
                .fill(if on { p.accent } else { p.press })
                .motion(rune::tok::motion::SNAPPY)
                .cursor(rune::Cursor::Pointer)
                .on_press_tx(flip)
                .child(knob),
        )
        .child(label(title, theme::BODY, p.text))
}

/// A coloured capsule with a short word in it.
pub fn badge(text_: impl Into<String>, fill: Color, ink: Color) -> El {
    row()
        .px(7.0)
        .py(2.0)
        .radius(9.0)
        .fill(fill)
        .child(label(text_, theme::CAPTION, ink))
}

/// A dot and a word, for chart legends.
pub fn legend(p: &Palette, color: Color, name: &str) -> El {
    row()
        .gap(5.0)
        .center_y()
        .child(el().size(8.0, 8.0).radius(4.0).fill(color))
        .child(label(name, theme::CAPTION, p.secondary))
}

/// Four Wi-Fi style bars, `bars` of them lit.
pub fn signal_bars(p: &Palette, bars: u8) -> El {
    row().gap(2.0).items_end().children((0..4u8).map(|i| {
        el().w(5.0)
            .h(6.0 + f32::from(i) * 4.0)
            .radius(1.5)
            .fill(if i < bars { p.accent } else { p.press })
    }))
}

// ---- Tables ----

/// One column of a [`table`]: its title, width (`None` = takes the rest) and alignment.
pub struct Column {
    pub title: &'static str,
    pub width: Option<f32>,
    pub right: bool,
}

pub const fn column(title: &'static str, width: f32) -> Column {
    Column {
        title,
        width: Some(width),
        right: false,
    }
}

pub const fn column_right(title: &'static str, width: f32) -> Column {
    Column {
        title,
        width: Some(width),
        right: true,
    }
}

pub const fn column_rest(title: &'static str) -> Column {
    Column {
        title,
        width: None,
        right: false,
    }
}

fn cell(c: &Column, content: El) -> El {
    let mut e = row().center_y().min_w(0.0);
    e = match c.width {
        Some(w) => e.w(w),
        None => e.grow(1.0),
    };
    if c.right {
        e = e.justify_end();
    }
    e.child(content)
}

/// A header row followed by `rows`; each row is its cells in column order.
/// A table's column titles and the line under them, for rows built with [`table_row`].
pub fn table_header(p: &Palette, columns: &[Column]) -> El {
    let header = row().w_full().gap(10.0).px(8.0).pb(6.0).children(
        columns
            .iter()
            .map(|c| cell(c, label(c.title, theme::CAPTION, p.secondary).truncate())),
    );
    col().w_full().child(header).child(divider(p))
}

pub fn table(p: &Palette, columns: &[Column], rows: Vec<Vec<El>>) -> El {
    let mut t = table_header(p, columns);
    if rows.is_empty() {
        t = t.child(row().px(8.0).py(10.0).child(label(
            "データはまだありません",
            theme::BODY,
            p.tertiary,
        )));
    }
    for (i, cells) in rows.into_iter().enumerate() {
        t = t.child(table_row(
            p,
            columns,
            cells,
            i % 2 == 1,
            None::<fn(&mut (), &mut Tx)>,
        ));
    }
    t
}

/// One table row. With `on_press` the row highlights on hover and can be clicked.
pub fn table_row<S: 'static>(
    p: &Palette,
    columns: &[Column],
    cells: Vec<El>,
    striped: bool,
    on_press: Option<impl Fn(&mut S, &mut Tx) + 'static>,
) -> El {
    let mut r = row()
        .w_full()
        .gap(10.0)
        .px(8.0)
        .min_h(26.0)
        .py(3.0)
        .center_y()
        .radius(5.0)
        .children(columns.iter().zip(cells).map(|(c, e)| cell(c, e)));
    if striped {
        r = r.fill(p.hover);
    }
    if let Some(f) = on_press {
        r = r
            .hover(p.press)
            .cursor(rune::Cursor::Pointer)
            .on_press_tx(f);
    }
    r
}

/// A cell's text, truncated to its column.
pub fn cell_text(p: &Palette, value: impl Into<String>) -> El {
    label(value, theme::BODY, p.text).truncate()
}

pub fn cell_num(p: &Palette, value: impl Into<String>) -> El {
    label(value, theme::NUM, p.text).truncate()
}

pub fn cell_dim(p: &Palette, value: impl Into<String>) -> El {
    label(value, theme::BODY, p.secondary).truncate()
}

// ---- Charts ----

/// One line in a [`line_chart`]: its values (one per x step, `None` = gap), colour, and
/// whether the area under it is filled. `negative` draws it below the axis (upload under download).
pub struct Series {
    pub values: Vec<Option<f64>>,
    pub color: Color,
    pub area: bool,
    pub negative: bool,
}

/// A time-series chart: the y axis is scaled to the largest value (at least `min_max`),
/// labelled with `fmt`, and `capacity` x steps wide so a filling history scrolls in from the right.
pub fn line_chart(
    p: &Palette,
    series: Vec<Series>,
    capacity: usize,
    min_max: f64,
    fmt: fn(f64) -> String,
    height: f32,
) -> El {
    let max = series
        .iter()
        .flat_map(|s| s.values.iter().flatten())
        .fold(min_max, |m, v| m.max(v.abs()))
        * 1.1;
    let mirrored = series.iter().any(|s| s.negative);
    let grid = p.grid;
    let axis = p.separator;
    let labels: Vec<El> = if mirrored {
        vec![
            label(fmt(max), theme::CAPTION, p.tertiary),
            spacer(),
            label("0", theme::CAPTION, p.tertiary),
            spacer(),
            label(fmt(max), theme::CAPTION, p.tertiary),
        ]
    } else {
        vec![
            label(fmt(max), theme::CAPTION, p.tertiary),
            spacer(),
            label(fmt(max / 2.0), theme::CAPTION, p.tertiary),
            spacer(),
            label("0", theme::CAPTION, p.tertiary),
        ]
    };
    let plot = canvas_with(move |[w, h], _| {
        let mut shape = Shape::new();
        let zero = if mirrored { h / 2.0 } else { h - 1.0 };
        let span = if mirrored { h / 2.0 - 2.0 } else { h - 3.0 };
        for frac in [0.0f32, 0.5, 1.0] {
            let y = 1.0 + frac * (h - 2.0);
            shape = shape.line([0.0, y], [w, y], 1.0, LineCap::Butt, grid);
        }
        shape = shape.line([0.0, zero], [w, zero], 1.0, LineCap::Butt, axis);
        let steps = capacity.max(2) - 1;
        for s in &series {
            let offset = capacity.saturating_sub(s.values.len());
            let mut run: Vec<[f32; 2]> = Vec::new();
            let mut runs: Vec<Vec<[f32; 2]>> = Vec::new();
            for (i, v) in s.values.iter().enumerate() {
                match v {
                    Some(v) => {
                        let x = (offset + i) as f32 / steps as f32 * w;
                        let mag = (v.abs() / max) as f32 * span;
                        let y = if s.negative { zero + mag } else { zero - mag };
                        run.push([x, y]);
                    }
                    None => {
                        if !run.is_empty() {
                            runs.push(std::mem::take(&mut run));
                        }
                    }
                }
            }
            if !run.is_empty() {
                runs.push(run);
            }
            for r in runs {
                if s.area && r.len() >= 2 {
                    let mut poly = r.clone();
                    poly.push([r[r.len() - 1][0], zero]);
                    poly.push([r[0][0], zero]);
                    shape = shape.fill(poly, s.color.alpha(0.22));
                }
                if r.len() >= 2 {
                    shape = shape.stroke(r, 1.6, s.color);
                } else if let Some(pt) = r.first() {
                    shape = shape.line(*pt, *pt, 3.0, LineCap::Round, s.color);
                }
            }
        }
        shape
    });
    row()
        .w_full()
        .h(height)
        .gap(6.0)
        .child(col().w(64.0).h_full().items_end().children(labels))
        .child(plot.grow(1.0).h_full())
}

/// A bar chart of `values` (one bar each), for histories with few points.
pub fn bar_chart(
    p: &Palette,
    values: Vec<f64>,
    color: Color,
    fmt: fn(f64) -> String,
    height: f32,
) -> El {
    let max = values.iter().copied().fold(1e-9, f64::max) * 1.1;
    let grid = p.grid;
    let plot = canvas_with(move |[w, h], _| {
        let mut shape = Shape::new();
        for frac in [0.0f32, 0.5, 1.0] {
            let y = 1.0 + frac * (h - 2.0);
            shape = shape.line([0.0, y], [w, y], 1.0, LineCap::Butt, grid);
        }
        let n = values.len().max(1) as f32;
        let slot = w / n;
        let bw = (slot * 0.6).clamp(2.0, 28.0);
        for (i, v) in values.iter().enumerate() {
            let bh = (*v / max) as f32 * (h - 2.0);
            let x = i as f32 * slot + (slot - bw) / 2.0;
            shape = shape.rounded_rect([x, h - bh - 1.0, bw, bh.max(1.0)], 2.0, color);
        }
        shape
    });
    row()
        .w_full()
        .h(height)
        .gap(6.0)
        .child(col().w(64.0).h_full().items_end().children([
            label(fmt(max), theme::CAPTION, p.tertiary),
            spacer(),
            label("0", theme::CAPTION, p.tertiary),
        ]))
        .child(plot.grow(1.0).h_full())
}

/// Bars of two stacked parts (download under upload), each with a label under it; only every
/// `label_every`-th label is shown so they don't collide.
pub fn stacked_bars(
    p: &Palette,
    bars: Vec<(String, f64, f64)>,
    colors: (Color, Color),
    fmt: fn(f64) -> String,
    height: f32,
    label_every: usize,
) -> El {
    let max = bars.iter().map(|b| b.1 + b.2).fold(1.0, f64::max) * 1.1;
    let grid = p.grid;
    let values: Vec<(f64, f64)> = bars.iter().map(|b| (b.1, b.2)).collect();
    let plot = canvas_with(move |[w, h], _| {
        let mut shape = Shape::new();
        for frac in [0.0f32, 0.5, 1.0] {
            let y = 1.0 + frac * (h - 2.0);
            shape = shape.line([0.0, y], [w, y], 1.0, LineCap::Butt, grid);
        }
        let n = values.len().max(1) as f32;
        let slot = w / n;
        let bw = (slot * 0.7).clamp(2.0, 36.0);
        for (i, (a, b)) in values.iter().enumerate() {
            let x = i as f32 * slot + (slot - bw) / 2.0;
            let ha = (*a / max) as f32 * (h - 2.0);
            let hb = (*b / max) as f32 * (h - 2.0);
            if ha > 0.0 {
                shape = shape.rect([x, h - 1.0 - ha, bw, ha], colors.0);
            }
            if hb > 0.0 {
                shape = shape.rect([x, h - 1.0 - ha - hb, bw, hb], colors.1);
            }
        }
        shape
    });
    let every = label_every.max(1);
    let labels = row()
        .w_full()
        .children(bars.iter().enumerate().map(|(i, b)| {
            let l = if i % every == 0 {
                b.0.clone()
            } else {
                String::new()
            };
            row()
                .grow(1.0)
                .min_w(0.0)
                .justify_center()
                .child(label(l, theme::CAPTION, p.tertiary))
        }));
    col()
        .w_full()
        .gap(4.0)
        .child(
            row()
                .w_full()
                .h(height)
                .gap(6.0)
                .child(col().w(64.0).h_full().items_end().children([
                    label(fmt(max), theme::CAPTION, p.tertiary),
                    spacer(),
                    label(fmt(max / 2.0), theme::CAPTION, p.tertiary),
                    spacer(),
                    label("0", theme::CAPTION, p.tertiary),
                ]))
                .child(plot.grow(1.0).h_full()),
        )
        .child(
            row()
                .w_full()
                .gap(6.0)
                .child(rune::el().w(64.0))
                .child(labels.grow(1.0)),
        )
}

/// A horizontal meter filled to `fraction` (0…1).
pub fn meter(p: &Palette, fraction: f64, tint: Color) -> El {
    row().w_full().h(10.0).radius(5.0).fill(p.hover).child(
        el().h_full()
            .w_frac(fraction.clamp(0.0, 1.0) as f32)
            .radius(5.0)
            .fill(tint),
    )
}

/// A 270° arc gauge filled to `fraction` (0…1), with the value in the middle.
pub fn gauge(
    p: &Palette,
    title: &str,
    value: String,
    fraction: f64,
    tint: Color,
    running: bool,
) -> El {
    // Opaque: a translucent track shows its overlapping round joins as beads.
    let track = if p.dark {
        theme::hex("#3A3A3F")
    } else {
        theme::hex("#E2E2E7")
    };
    let frac = fraction.clamp(0.0, 1.0) as f32;
    let arc = canvas_with(move |[w, h], _| {
        let c = [w / 2.0, h / 2.0];
        let r = w.min(h) / 2.0 - 9.0;
        let start = 135f32.to_radians();
        let sweep = 270f32.to_radians();
        let pts = |to: f32| -> Vec<[f32; 2]> {
            let n = (64.0 * to).ceil().max(2.0) as usize;
            (0..=n)
                .map(|i| {
                    let a = start + sweep * to * i as f32 / n as f32;
                    [c[0] + r * a.cos(), c[1] + r * a.sin()]
                })
                .collect()
        };
        let mut s = Shape::new().stroke_with(pts(1.0), false, 14.0, LineCap::Round, track);
        if frac > 0.001 {
            s = s.stroke_with(pts(frac), false, 14.0, LineCap::Round, tint);
        }
        s
    });
    col()
        .gap(8.0)
        .center()
        .child(
            el().size(170.0, 170.0)
                .child(arc.absolute(0.0, 0.0).size(170.0, 170.0))
                .child({
                    // "488 Mbps": the number large, the unit under it.
                    let (number, unit) = match value.rsplit_once(' ') {
                        Some((n, u)) if !running => (n.to_owned(), Some(u.to_owned())),
                        _ => (
                            if running {
                                "計測中…".to_owned()
                            } else {
                                value
                            },
                            None,
                        ),
                    };
                    let mut c = col()
                        .w_full()
                        .h_full()
                        .center()
                        .gap(2.0)
                        .px(24.0)
                        .child(label(number, theme::BIG, p.text).truncate());
                    if let Some(u) = unit {
                        c = c.child(label(u, theme::CAPTION, p.secondary));
                    }
                    c
                }),
        )
        .child(label(title, theme::HEADLINE, tint))
}

/// A row of mutually exclusive choices; `on_pick` receives the chosen index.
pub fn segmented<S: 'static>(
    p: &Palette,
    key: &str,
    options: &[&str],
    selected: usize,
    on_pick: impl Fn(&mut S, usize) + Clone + 'static,
) -> El {
    row()
        .key(key.to_owned())
        .role("radiogroup")
        .padding(2.0)
        .gap(2.0)
        .radius(7.0)
        .fill(p.hover)
        .children(options.iter().enumerate().map(|(i, name)| {
            let on = i == selected;
            let f = on_pick.clone();
            row()
                .key(format!("{key}-{i}"))
                .role("radio")
                .label((*name).to_owned())
                .checked(on)
                .h(24.0)
                .px(10.0)
                .center()
                .radius(5.0)
                .fill(if on { p.card } else { Color::TRANSPARENT })
                .hover(p.hover)
                .cursor(rune::Cursor::Pointer)
                .on_press(move |s: &mut S| f(s, i))
                .child(label(
                    *name,
                    theme::BODY,
                    if on { p.text } else { p.secondary },
                ))
        }))
}

/// A single-line text field bound to a `TextEdit` in state.
pub fn search_field<S: 'static>(
    p: &Palette,
    key: &str,
    edit: &rune::TextEdit,
    placeholder: &str,
    field: impl for<'a> Fn(&'a mut S) -> &'a mut rune::TextEdit + 'static,
) -> El {
    row()
        .w(260.0)
        .h(28.0)
        .px(8.0)
        .center_y()
        .radius(7.0)
        .fill(p.card)
        .border(1.0, p.separator)
        .child(
            rune::text_input(edit, theme::BODY)
                .key(key.to_owned())
                .label(placeholder.to_owned())
                .placeholder(placeholder.to_owned(), p.tertiary)
                .color(p.text)
                .w_full()
                .on_edit(field),
        )
}

/// A text field of a given width that runs `on_submit` when Return is pressed.
pub fn submit_field<S: 'static>(
    p: &Palette,
    key: &str,
    edit: &rune::TextEdit,
    placeholder: &str,
    width: f32,
    field: impl for<'a> Fn(&'a mut S) -> &'a mut rune::TextEdit + 'static,
    on_submit: impl Fn(&mut S, &mut Tx) + 'static,
) -> El {
    row()
        .w(width)
        .h(28.0)
        .px(8.0)
        .center_y()
        .radius(7.0)
        .fill(p.card)
        .border(1.0, p.separator)
        .child(
            rune::text_input(edit, theme::BODY)
                .key(key.to_owned())
                .label(placeholder.to_owned())
                .placeholder(placeholder.to_owned(), p.tertiary)
                .color(p.text)
                .w_full()
                .on_edit(field)
                .on_submit(on_submit),
        )
}

/// A small text-only button for secondary actions inside cards.
pub fn link_button<S: 'static>(
    p: &Palette,
    key: &str,
    title: &str,
    on_press: impl Fn(&mut S, &mut Tx) + 'static,
) -> El {
    row()
        .key(key.to_owned())
        .role("button")
        .label(title.to_owned())
        .px(6.0)
        .py(2.0)
        .radius(5.0)
        .hover(p.hover)
        .cursor(rune::Cursor::Pointer)
        .on_press_tx(on_press)
        .child(label(title, theme::CAPTION, p.accent))
}
