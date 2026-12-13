//! The security log: filters, notification settings, acknowledge, CSV export and clearing.

use net4nalyzer_common::{format, store};
use net4nalyzer_security::events::{EventKind, SecurityEvent, Severity};
use rune::{Color, El, col, row, spacer};

use crate::Ui;
use crate::theme::{self, Palette};
use crate::widgets::*;

fn severity_color(p: &Palette, s: Severity) -> Color {
    match s {
        Severity::Info => p.accent,
        Severity::Warning => p.warn,
        Severity::Critical => p.bad,
    }
}

const LEVELS: [(Severity, &str); 3] = [
    (Severity::Info, "すべて"),
    (Severity::Warning, "注意以上"),
    (Severity::Critical, "警告のみ"),
];

fn level_index(s: Severity) -> usize {
    LEVELS.iter().position(|(l, _)| *l == s).unwrap_or(0)
}

fn event_row(p: &Palette, e: &SecurityEvent) -> El {
    let tint = severity_color(p, e.severity);
    let mut text = col().grow(1.0).min_w(0.0).gap(2.0).child(
        row()
            .gap(6.0)
            .center_y()
            .child(badge(e.severity.label(), tint.alpha(0.18), tint))
            .child(
                label(
                    &e.title,
                    if e.acknowledged {
                        theme::BODY
                    } else {
                        theme::HEADLINE
                    },
                    p.text,
                )
                .truncate(),
            ),
    );
    if !e.detail.is_empty() {
        text = text.child(
            rune::text(e.detail.clone())
                .font(theme::CAPTION)
                .color(p.secondary)
                .selectable(true)
                .wrap(),
        );
    }
    text = text.child(label(
        format!("{} · {}", format::timestamp(e.date), e.kind.label()),
        theme::CAPTION,
        p.tertiary,
    ));
    let mut r = row()
        .w_full()
        .gap(10.0)
        .items_start()
        .py(8.0)
        .child(rune::el().size(10.0, 10.0).mt(4.0).radius(5.0).fill(tint))
        .child(text);
    if !e.acknowledged {
        let id = e.id.clone();
        r = r.child(link_button(
            p,
            &format!("ack-{}", e.id),
            "確認済み",
            move |s: &mut Ui, _| s.log.acknowledge(&id),
        ));
    } else {
        r = r.opacity(0.65);
    }
    r
}

pub fn view(s: &Ui, p: &Palette) -> El {
    let events = s.log.events();
    let day_ago = store::now() - 86_400.0;
    let day: Vec<&SecurityEvent> = events.iter().filter(|e| e.date > day_ago).collect();
    let critical = day
        .iter()
        .filter(|e| e.severity == Severity::Critical)
        .count();
    let warning = day
        .iter()
        .filter(|e| e.severity == Severity::Warning)
        .count();
    let serious = s.log.unacknowledged_serious();
    let head = tiles([
        stat_tile(
            p,
            "未確認（注意以上）",
            format!("{serious} 件"),
            Some(format!("全 {} 件", events.len())),
            if serious > 0 { p.bad } else { p.good },
        ),
        stat_tile(
            p,
            "過去24時間の警告",
            format!("{critical} 件"),
            Some(format!("注意 {warning} 件")),
            if critical > 0 { p.bad } else { p.secondary },
        ),
        stat_tile(
            p,
            "最新のイベント",
            events
                .first()
                .map_or("—".into(), |e| format::time_of_day(e.date)),
            events.first().map(|e| e.title.clone()),
            p.accent,
        ),
    ]);

    let notify = s.log.notify();
    let thresholds = [
        (Severity::Info, "すべて"),
        (Severity::Warning, "注意・警告"),
        (Severity::Critical, "警告のみ"),
    ];
    let mut notify_row = row().w_full().gap(14.0).center_y().child(toggle(
        p,
        "notify",
        "macOS の通知で知らせる",
        notify,
        |s: &mut Ui, _| {
            let on = !s.log.notify();
            s.log.set_notify(on);
        },
    ));
    if notify {
        let names: Vec<&str> = thresholds.iter().map(|(_, n)| *n).collect();
        let idx = thresholds
            .iter()
            .position(|(l, _)| *l == s.log.notify_threshold())
            .unwrap_or(1);
        notify_row = notify_row.child(segmented(
            p,
            "notify-threshold",
            &names,
            idx,
            move |s: &mut Ui, i| s.log.set_notify_threshold(thresholds[i].0),
        ));
    }
    let notify_card = card(p, Some("通知")).child(notify_row).child(para(
        "新しい機器の接続（LAN 画面の自動スキャンをオンにした場合）、外部からの着信、新しく開いた待ち受けポート、DNS・プロキシ・アカウント・SSH 鍵・自動起動項目の変化、ルーターのなりすましを記録します。",
        theme::CAPTION,
        p.secondary,
    ));

    let mut kinds = vec!["すべて"];
    kinds.extend(EventKind::ALL.iter().map(|k| k.label()));
    let kind_idx = s
        .view
        .event_kind
        .and_then(|k| EventKind::ALL.iter().position(|x| *x == k))
        .map_or(0, |i| i + 1);
    let filters = col()
        .w_full()
        .gap(8.0)
        .child(
            row()
                .w_full()
                .gap(10.0)
                .center_y()
                .child(segmented(
                    p,
                    "event-level",
                    &LEVELS.map(|(_, n)| n),
                    level_index(s.view.event_minimum),
                    |s: &mut Ui, i| s.view.event_minimum = LEVELS[i].0,
                ))
                .child(toggle(
                    p,
                    "unread-only",
                    "未確認のみ",
                    s.view.unread_only,
                    |s: &mut Ui, _| s.view.unread_only = !s.view.unread_only,
                ))
                .child(spacer())
                .child(button(
                    p,
                    "ack-all",
                    "すべて確認済みにする",
                    false,
                    !s.log.unacknowledged().is_empty(),
                    |s: &mut Ui, _| s.log.acknowledge_all(),
                ))
                .child(button(
                    p,
                    "export-events",
                    "CSV 書き出し",
                    false,
                    !events.is_empty(),
                    |s: &mut Ui, tx| {
                        let csv = s.log.to_csv();
                        crate::save_csv(
                            tx,
                            net4nalyzer_security::events::EventLog::csv_filename(),
                            csv,
                            |s| &mut s.view.events_message,
                        );
                    },
                ))
                .child(if s.view.confirm_clear {
                    row()
                        .gap(6.0)
                        .center_y()
                        .child(label("すべて消去しますか？", theme::BODY, p.bad))
                        .child(button(
                            p,
                            "clear-yes",
                            "消去",
                            true,
                            true,
                            |s: &mut Ui, _| {
                                s.log.clear();
                                s.view.confirm_clear = false;
                            },
                        ))
                        .child(button(
                            p,
                            "clear-no",
                            "やめる",
                            false,
                            true,
                            |s: &mut Ui, _| s.view.confirm_clear = false,
                        ))
                } else {
                    button(
                        p,
                        "clear",
                        "消去…",
                        false,
                        !events.is_empty(),
                        |s: &mut Ui, _| s.view.confirm_clear = true,
                    )
                }),
        )
        .child(
            row().w_full().child(
                segmented(p, "event-kind", &kinds, kind_idx, |s: &mut Ui, i| {
                    s.view.event_kind = if i == 0 {
                        None
                    } else {
                        Some(EventKind::ALL[i - 1])
                    }
                })
                .flex_wrap(),
            ),
        );

    let shown: Vec<&SecurityEvent> = events
        .iter()
        .filter(|e| e.severity >= s.view.event_minimum)
        .filter(|e| s.view.event_kind.is_none_or(|k| e.kind == k))
        .filter(|e| !s.view.unread_only || !e.acknowledged)
        .take(300)
        .collect();
    let mut list = card(p, None).child(filters);
    if let Some(m) = &s.view.events_message {
        list = list.child(label(m, theme::CAPTION, p.secondary));
    }
    if shown.is_empty() {
        list = list.child(row().w_full().h(120.0).center().child(label(
            if events.is_empty() {
                "まだ記録はありません。監視はバックグラウンドで続いています。"
            } else {
                "条件に合う記録はありません"
            },
            theme::BODY,
            p.secondary,
        )));
    } else {
        for (i, e) in shown.iter().enumerate() {
            if i > 0 {
                list = list.child(divider(p));
            }
            list = list.child(event_row(p, e));
        }
    }
    col()
        .w_full()
        .gap(16.0)
        .child(head)
        .child(notify_card)
        .child(list)
}
