//! Data usage over hours, days and months, by interface and network, and the monthly cap.

use net4nalyzer_common::{format, store};
use net4nalyzer_traffic::usage::{Plan, Scope};
use rune::{El, col, row, spacer};

use crate::Ui;
use crate::theme::{self, Palette};
use crate::widgets::*;

const RANGES: [&str; 3] = ["24 時間", "30 日", "12 か月"];

fn axis(v: f64) -> String {
    format::bytes(v)
}

fn bytes(v: u64) -> String {
    format::bytes(v as f64)
}

fn hour_label(t: f64) -> String {
    format::time_of_day(t)[..2]
        .trim_start_matches('0')
        .to_owned()
        + "時"
}

fn day_label(t: f64) -> String {
    let d = format::date(t);
    format!(
        "{}/{}",
        d[5..7].trim_start_matches('0'),
        d[8..10].trim_start_matches('0')
    )
}

fn month_label(t: f64) -> String {
    format!("{}月", format::date(t)[5..7].trim_start_matches('0'))
}

fn save_plan(s: &mut Ui) {
    let gb: Option<f64> = s
        .view
        .cap_gb
        .text
        .trim()
        .parse()
        .ok()
        .filter(|v: &f64| *v > 0.0);
    let day: u8 = s.view.cap_day.text.trim().parse().unwrap_or(1).clamp(1, 28);
    let networks = s.usage().networks();
    let scope = match s.view.cap_scope {
        0 => Scope::All,
        n => networks
            .get(n - 1)
            .cloned()
            .map_or(Scope::All, Scope::Network),
    };
    let plan = gb.map(|gb| Plan {
        cap: (gb * 1e9) as u64,
        reset_day: day,
        scope,
    });
    s.usage_message = Some(match &plan {
        Some(p) => format!(
            "毎月 {} 日リセット・{} の上限を保存しました",
            p.reset_day,
            bytes(p.cap)
        ),
        None => "上限を解除しました".to_owned(),
    });
    s.usage().set_plan(plan);
}

fn plan_card(s: &Ui, p: &Palette, now: f64) -> El {
    let log = s.usage();
    let mut c = card(p, Some("月間データ上限"));
    if let Some((used, plan, start, end)) = log.cycle_usage(now) {
        let frac = used as f64 / plan.cap.max(1) as f64;
        let tint = if frac >= 1.0 {
            p.bad
        } else if frac >= 0.8 {
            p.warn
        } else {
            p.good
        };
        let scope = match &plan.scope {
            Scope::All => "すべてのインターフェース".to_owned(),
            Scope::Network(n) => format!("Wi-Fi「{n}」"),
        };
        let days_left = ((end - now) / 86_400.0).ceil().max(0.0);
        c = c
            .child(
                row()
                    .w_full()
                    .center_y()
                    .child(label(
                        format!("{} / {}", bytes(used), bytes(plan.cap)),
                        theme::BIG,
                        p.text,
                    ))
                    .child(spacer())
                    .child(label(format!("{:.0}%", frac * 100.0), theme::BIG, tint)),
            )
            .child(meter(p, frac, tint))
            .child(label(
                format!(
                    "{} · {} 〜 {}（残り {days_left:.0} 日）",
                    scope,
                    format::date(start),
                    format::date(end - 1.0)
                ),
                theme::CAPTION,
                p.secondary,
            ));
    } else {
        c = c.child(para(
            "テザリングやモバイル回線の上限を設定すると、今月の使用量と残りを表示し、80% と 100% で通知します。",
            theme::CAPTION,
            p.secondary,
        ));
    }
    let networks = log.networks();
    drop(log);
    let mut scopes = vec!["すべて".to_owned()];
    scopes.extend(networks.iter().take(4).map(|n| format!("Wi-Fi: {n}")));
    let opts: Vec<&str> = scopes.iter().map(String::as_str).collect();
    c.child(divider(p))
        .child(
            row()
                .w_full()
                .gap(8.0)
                .center_y()
                .flex_wrap()
                .child(label("上限 (GB)", theme::BODY, p.secondary))
                .child(submit_field(
                    p,
                    "cap-gb",
                    &s.view.cap_gb,
                    "例: 50（空欄で解除）",
                    150.0,
                    |s: &mut Ui| &mut s.view.cap_gb,
                    |s: &mut Ui, _| save_plan(s),
                ))
                .child(label("リセット日", theme::BODY, p.secondary))
                .child(submit_field(
                    p,
                    "cap-day",
                    &s.view.cap_day,
                    "1〜28",
                    60.0,
                    |s: &mut Ui| &mut s.view.cap_day,
                    |s: &mut Ui, _| save_plan(s),
                ))
                .child(button(
                    p,
                    "cap-save",
                    "保存",
                    true,
                    true,
                    |s: &mut Ui, _| save_plan(s),
                )),
        )
        .child(
            row()
                .w_full()
                .gap(8.0)
                .center_y()
                .flex_wrap()
                .child(label("対象", theme::BODY, p.secondary))
                .child(segmented(
                    p,
                    "cap-scope",
                    &opts,
                    s.view.cap_scope.min(opts.len() - 1),
                    |s: &mut Ui, i| s.view.cap_scope = i,
                )),
        )
        .child(match &s.usage_message {
            Some(m) => para(m.clone(), theme::CAPTION, p.secondary),
            None => rune::el(),
        })
}

pub fn view(s: &Ui, p: &Palette) -> El {
    let now = store::now();
    let log = s.usage();
    let today = format::day_start(now);
    let (d_rx, d_tx) = log.total(today, now + 1.0, &Scope::All);
    let month = net4nalyzer_traffic::usage::month_start(now);
    let (m_rx, m_tx) = log.total(month, now + 1.0, &Scope::All);
    let range = s.view.usage_range.min(RANGES.len() - 1);
    let (bars, every): (Vec<(String, f64, f64)>, usize) = match range {
        0 => (
            log.per_hour(now)
                .into_iter()
                .map(|(t, r, x)| (hour_label(t), r as f64, x as f64))
                .collect(),
            3,
        ),
        1 => (
            log.per_day(now, 30)
                .into_iter()
                .map(|(t, r, x)| (day_label(t), r as f64, x as f64))
                .collect(),
            5,
        ),
        _ => (
            log.per_month(now, 12)
                .into_iter()
                .map(|(t, r, x)| (month_label(t), r as f64, x as f64))
                .collect(),
            1,
        ),
    };
    let total: f64 = bars.iter().map(|b| b.1 + b.2).sum();
    let breakdown = log.breakdown(month, now + 1.0);
    let empty = log.daily().is_empty();
    drop(log);

    let rows: Vec<Vec<El>> = breakdown
        .into_iter()
        .map(|(iface, net, rx, tx)| {
            vec![
                cell_text(p, iface),
                cell_dim(p, net.unwrap_or_else(|| "—".into())),
                cell_num(p, bytes(rx)),
                cell_num(p, bytes(tx)),
                cell_num(p, bytes(rx + tx)),
            ]
        })
        .collect();

    let mut chart = card(p, Some("送受信量"))
        .child(
            row()
                .w_full()
                .center_y()
                .child(segmented(
                    p,
                    "usage-range",
                    &RANGES,
                    range,
                    |s: &mut Ui, i| s.view.usage_range = i,
                ))
                .child(spacer())
                .child(label(
                    format!("合計 {}", format::bytes(total)),
                    theme::NUM,
                    p.secondary,
                )),
        )
        .child(stacked_bars(
            p,
            bars,
            (p.download, p.upload),
            axis,
            200.0,
            every,
        ))
        .child(
            row()
                .gap(14.0)
                .child(legend(p, p.download, "受信"))
                .child(legend(p, p.upload, "送信")),
        );
    if empty {
        chart = chart.child(para(
            "1 分ごとに記録します。記録はアプリを閉じても、再起動・スリープをまたいでも続きから数えます。",
            theme::CAPTION,
            p.secondary,
        ));
    }

    col()
        .w_full()
        .gap(16.0)
        .child(tiles([
            stat_tile(
                p,
                "今日",
                bytes(d_rx + d_tx),
                Some(format!("↓ {} · ↑ {}", bytes(d_rx), bytes(d_tx))),
                p.accent,
            ),
            stat_tile(
                p,
                "今月",
                bytes(m_rx + m_tx),
                Some(format!("↓ {} · ↑ {}", bytes(m_rx), bytes(m_tx))),
                p.accent,
            ),
        ]))
        .child(plan_card(s, p, now))
        .child(chart)
        .child(
            card(p, Some("今月のインターフェース・ネットワーク別")).child(table(
                p,
                &[
                    column("インターフェース", 130.0),
                    column_rest("ネットワーク"),
                    column_right("受信", 110.0),
                    column_right("送信", 110.0),
                    column_right("合計", 110.0),
                ],
                rows,
            )),
        )
}
