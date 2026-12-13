//! Connection history: the current state, uptime per day, week and month, a seven-day
//! timeline and the list of outages.

use net4nalyzer_common::{format, store};
use net4nalyzer_traffic::connectivity::{ConnectivityLog, OutageKind, THRESHOLDS};
use rune::{Color, El, Shape, canvas_with, col, row, spacer};

use crate::Ui;
use crate::theme::{self, Palette};
use crate::widgets::*;

const DAY: f64 = 86_400.0;

fn kind_color(p: &Palette, k: OutageKind) -> Color {
    match k {
        OutageKind::Lan => p.bad,
        OutageKind::Internet => theme::hex("#FF8C26"),
        OutageKind::Dns => p.warn,
    }
}

fn percent(v: Option<f64>) -> String {
    match v {
        None => "—".to_owned(),
        Some(v) if v >= 99.995 => "100%".to_owned(),
        Some(v) => format!("{v:.2}%"),
    }
}

fn uptime_tint(p: &Palette, v: Option<f64>) -> Color {
    match v {
        None => p.secondary,
        Some(v) if v >= 99.9 => p.good,
        Some(v) if v >= 99.0 => p.warn,
        Some(_) => p.bad,
    }
}

/// One day as a bar: grey where the app wasn't watching, green where all was well, coloured
/// where it was down.
fn day_bar(p: &Palette, log: &ConnectivityLog, from: f64, now: f64) -> El {
    let to = from + DAY;
    let frac = |t: f64| ((t.clamp(from, to) - from) / DAY) as f32;
    let watched: Vec<(f32, f32)> = log
        .sessions()
        .iter()
        .filter(|s| s.end > from && s.start < to)
        .map(|s| (frac(s.start), frac(s.end)))
        .collect();
    let down: Vec<(f32, f32, Color)> = log
        .outages_between(from, to, now)
        .into_iter()
        .map(|o| {
            (
                frac(o.start),
                frac(o.end.unwrap_or(now)),
                kind_color(p, o.kind),
            )
        })
        .collect();
    let (idle, ok) = (p.hover, p.good.alpha(0.55));
    canvas_with(move |[w, h], _| {
        let mut s = Shape::new().rounded_rect([0.0, 0.0, w, h], 3.0, idle);
        for (a, b) in &watched {
            s = s.rect([a * w, 0.0, ((b - a) * w).max(1.0), h], ok);
        }
        // Outages get at least two points so short ones stay visible.
        for (a, b, c) in &down {
            s = s.rect([a * w, 0.0, ((b - a) * w).max(2.0), h], *c);
        }
        s
    })
    .grow(1.0)
    .h(16.0)
}

fn timeline(p: &Palette, log: &ConnectivityLog, now: f64) -> El {
    let today = format::day_start(now);
    let hours = row().w_full().gap(10.0).child(rune::el().w(150.0)).child(
        row().grow(1.0).children(
            ["0時", "6時", "12時", "18時", "24時"]
                .into_iter()
                .enumerate()
                .flat_map(|(i, h)| {
                    let l = label(h, theme::CAPTION, p.tertiary);
                    if i == 0 { vec![l] } else { vec![spacer(), l] }
                }),
        ),
    );
    let mut c = col().w_full().gap(6.0);
    for back in 0..7 {
        // Midnight `back` days ago, found from that day's noon so 23- and 25-hour days work.
        let from = format::day_start(today - back as f64 * DAY + DAY / 2.0);
        let up = log.uptime(from, from + DAY, now);
        c = c.child(
            row()
                .w_full()
                .gap(10.0)
                .center_y()
                .child(
                    row()
                        .w(150.0)
                        .gap(6.0)
                        .child(label(format::date(from), theme::NUM, p.text))
                        .child(label(percent(up), theme::NUM, uptime_tint(p, up))),
                )
                .child(day_bar(p, log, from, now)),
        );
    }
    c.child(hours)
}

pub fn view(s: &Ui, p: &Palette) -> El {
    let now = store::now();
    let log = s.connectivity();
    let today = format::day_start(now);
    let day = log.uptime(today, now + 1.0, now);
    let week = log.uptime(now - 7.0 * DAY, now + 1.0, now);
    let month = log.uptime(now - 30.0 * DAY, now + 1.0, now);
    let count = |from: f64| log.outages_between(from, now + 1.0, now).len();
    let counts = [
        count(today),
        count(now - 7.0 * DAY),
        count(now - 30.0 * DAY),
    ];
    let days = timeline(p, &log, now);

    let (state, state_caption, state_tint) = match log.current() {
        Some(o) => (
            "障害中".to_owned(),
            Some(format!(
                "{} · {} 継続",
                o.kind.label(),
                format::duration(o.duration(now))
            )),
            kind_color(p, o.kind),
        ),
        None if log.sessions().is_empty() => ("確認中…".to_owned(), None, p.secondary),
        None => (
            "正常".to_owned(),
            log.outages()
                .last()
                .and_then(|o| o.end)
                .map(|e| format!("最後の障害 {}", format::timestamp(e))),
            p.good,
        ),
    };

    let threshold = log.threshold();
    let selected = THRESHOLDS.iter().position(|t| *t == threshold).unwrap_or(1);
    let options: Vec<String> = THRESHOLDS
        .iter()
        .map(|t| format!("{t} 回 ({} 秒)", t * 2))
        .collect();
    let opts: Vec<&str> = options.iter().map(String::as_str).collect();

    let list: Vec<_> = log
        .outages_between(now - 30.0 * DAY, now + 1.0, now)
        .into_iter()
        .take(100)
        .collect();
    let rows: Vec<Vec<El>> = list
        .iter()
        .map(|o| {
            vec![
                cell_num(p, format::timestamp(o.start)),
                match o.end {
                    Some(e) => cell_num(p, format::time_of_day(e)),
                    None => label("継続中", theme::BODY, p.bad),
                },
                cell_num(p, format::duration(o.duration(now))),
                row()
                    .gap(6.0)
                    .center_y()
                    .child(
                        rune::el()
                            .size(8.0, 8.0)
                            .radius(4.0)
                            .fill(kind_color(p, o.kind)),
                    )
                    .child(cell_text(p, o.kind.label())),
                cell_dim(p, o.kind.reach()),
            ]
        })
        .collect();
    let csv = log.to_csv(now);
    drop(log);
    let [today_n, week_n, month_n] = counts;

    let mut history = card(p, Some("障害の一覧（直近 30 日）")).child(table(
        p,
        &[
            column("開始", 160.0),
            column("終了", 80.0),
            column_right("継続", 80.0),
            column("種類", 170.0),
            column_rest("状況"),
        ],
        rows,
    ));
    history = history.child(
        row()
            .w_full()
            .gap(8.0)
            .center_y()
            .child(s.connectivity_message.as_ref().map_or_else(spacer, |m| {
                para(m.clone(), theme::CAPTION, p.secondary).grow(1.0)
            }))
            .child(button(
                p,
                "uptime-csv",
                "CSV 書き出し",
                false,
                true,
                move |_: &mut Ui, tx| {
                    crate::save_csv(
                        tx,
                        ConnectivityLog::csv_filename(),
                        csv.clone(),
                        |s: &mut Ui| &mut s.connectivity_message,
                    );
                },
            )),
    );

    col()
        .w_full()
        .gap(16.0)
        .child(tiles([
            stat_tile(p, "現在", state, state_caption, state_tint),
            stat_tile(
                p,
                "今日の稼働率",
                percent(day),
                Some(format!("障害 {today_n} 回")),
                uptime_tint(p, day),
            ),
            stat_tile(
                p,
                "7 日間",
                percent(week),
                Some(format!("障害 {week_n} 回")),
                uptime_tint(p, week),
            ),
            stat_tile(
                p,
                "30 日間",
                percent(month),
                Some(format!("障害 {month_n} 回")),
                uptime_tint(p, month),
            ),
        ]))
        .child(
            card(p, Some("タイムライン（過去 7 日間）"))
                .child(days)
                .child(
                    row()
                        .gap(14.0)
                        .flex_wrap()
                        .child(legend(p, p.good.alpha(0.55), "正常"))
                        .child(legend(p, p.bad, "LAN の断"))
                        .child(legend(p, theme::hex("#FF8C26"), "回線の断"))
                        .child(legend(p, p.warn, "DNS のみ"))
                        .child(legend(p, p.hover, "記録なし（アプリ停止中・スリープ）")),
                ),
        )
        .child(history)
        .child(
            card(p, Some("判定"))
                .child(
                    row()
                        .w_full()
                        .gap(10.0)
                        .center_y()
                        .flex_wrap()
                        .child(label("連続して応答がなければ障害とみなす", theme::BODY, p.text))
                        .child(segmented(p, "uptime-threshold", &opts, selected, |s: &mut Ui, i| {
                            s.connectivity().set_threshold(THRESHOLDS[i]);
                        })),
                )
                .child(para(
                    "遅延 (Ping) の計測 (2 秒ごと) を使って、ルーターに届かなければ「LAN の断」、ルーターには届くが 1.1.1.1・8.8.8.8 のどちらにも届かなければ「回線の断」、インターネットには届くが DNS の問い合わせに失敗すれば「DNS のみ」と記録します。復旧すると macOS の通知で知らせます。アプリが動いていなかった時間は稼働率に含めません。",
                    theme::CAPTION,
                    p.secondary,
                )),
        )
}
