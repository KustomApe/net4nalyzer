//! Call quality: the meeting app in a call, its media, what is wrong and what to do; before a
//! call, a verdict on which kind of call the line can carry.

use net4nalyzer_common::{format, store};
use net4nalyzer_traffic::call::{self, Assessment, CallSession, Level, MeetingApp};
use net4nalyzer_traffic::call_history::{self, CallHistory};
use rune::{Color, El, col, row, spacer};

use crate::theme::{self, Palette};
use crate::widgets::*;
use crate::{Command, Section, Ui};

fn tint(p: &Palette, level: Level) -> Color {
    match level {
        Level::Good => p.good,
        Level::Fair => p.warn,
        Level::Poor => p.bad,
    }
}

fn tier_tint(p: &Palette, tier: call::Tier) -> Color {
    match tier {
        call::Tier::HdVideo => p.good,
        call::Tier::Video => p.accent,
        call::Tier::AudioOnly => p.warn,
        call::Tier::Unusable => p.bad,
    }
}

fn bitrate_axis(v: f64) -> String {
    format::bitrate(v * 8.0)
}

fn apps_line() -> String {
    MeetingApp::ALL
        .iter()
        .filter(|a| **a != MeetingApp::Browser)
        .map(|a| a.name())
        .collect::<Vec<_>>()
        .join("・")
}

/// The problems, worst first, each with its measurement and what to do.
fn issues(p: &Palette, a: &Assessment, empty: &str) -> El {
    if a.issues.is_empty() {
        return row()
            .gap(8.0)
            .center_y()
            .child(badge("良好", p.good, Color::WHITE))
            .child(label(empty, theme::BODY, p.secondary));
    }
    let mut c = col().w_full().gap(12.0);
    for (n, i) in a.issues.iter().enumerate() {
        if n > 0 {
            c = c.child(divider(p));
        }
        c = c.child(
            col()
                .w_full()
                .gap(4.0)
                .child(
                    row()
                        .gap(8.0)
                        .center_y()
                        .child(badge(i.level.label(), tint(p, i.level), Color::WHITE))
                        .child(label(&i.title, theme::HEADLINE, p.text)),
                )
                .child(para(&i.detail, theme::BODY, p.secondary))
                .child(para(format!("対処: {}", i.advice), theme::BODY, p.text)),
        );
    }
    c
}

fn live(s: &Ui, p: &Palette, session: &CallSession, now: f64) -> El {
    let media = s.call.media();
    let assessment = s.call.assessment.clone().unwrap_or(Assessment {
        level: Level::Good,
        issues: Vec::new(),
    });
    let (down, up) = media.map_or((0.0, 0.0), |m| (m.download, m.upload));
    let internet = s
        .latency
        .stats
        .iter()
        .find(|(n, _)| n != net4nalyzer_traffic::latency::ROUTER_LABEL)
        .map(|(_, st)| st.clone());
    let speed = s.speed.history.last();
    let link_up = s.bandwidth.as_ref().map(|b| b.current.upload);
    let up_use = match (speed, link_up) {
        (Some(sp), Some(u)) if sp.upload > 0.0 => Some(u * 8.0 / sp.upload * 100.0),
        _ => None,
    };

    let header = card(p, None).child(
        row()
            .w_full()
            .gap(12.0)
            .center_y()
            .child(
                col()
                    .gap(4.0)
                    .child(label(
                        format!("{} で通話中", session.app.name()),
                        theme::TITLE,
                        p.text,
                    ))
                    .child(label(
                        format!(
                            "{} 経過{}",
                            format::duration(session.duration(now)),
                            media
                                .and_then(|m| m.server.clone())
                                .map(|s| format!(" · メディアサーバー {s}"))
                                .unwrap_or_default()
                        ),
                        theme::BODY,
                        p.secondary,
                    )),
            )
            .child(spacer())
            .child(
                col()
                    .items_end()
                    .gap(2.0)
                    .child(label("通話品質", theme::CAPTION, p.secondary))
                    .child(label(
                        assessment.level.label(),
                        theme::BIG,
                        tint(p, assessment.level),
                    )),
            ),
    );

    let tiles_row = tiles([
        stat_tile(
            p,
            "通話の受信",
            format::bitrate(down * 8.0),
            Some(if media.is_some_and(|m| m.receiving_video()) {
                "ビデオ受信中".to_owned()
            } else {
                "音声のみ".to_owned()
            }),
            p.download,
        ),
        stat_tile(
            p,
            "通話の送信",
            format::bitrate(up * 8.0),
            Some(if media.is_some_and(|m| m.sending_video()) {
                "ビデオ送信中".to_owned()
            } else {
                "音声のみ".to_owned()
            }),
            p.upload,
        ),
        stat_tile(
            p,
            "インターネット遅延",
            format::ms(internet.as_ref().and_then(|i| i.average)),
            internet.as_ref().map(|i| {
                format!(
                    "ジッター {} · ロス {:.1}%",
                    format::ms(i.jitter),
                    i.loss_percent
                )
            }),
            p.latency(internet.as_ref().and_then(|i| i.average)),
        ),
        stat_tile(
            p,
            "上り回線の使用率",
            up_use.map_or("—".to_owned(), |u| format!("{u:.0}%")),
            Some(match speed {
                Some(sp) => format!("速度テストの上り {}", format::bitrate(sp.upload)),
                None => "速度テストで上り速度を測ると表示".to_owned(),
            }),
            match up_use {
                Some(u) if u >= 90.0 => p.bad,
                Some(u) if u >= 75.0 => p.warn,
                _ => p.accent,
            },
        ),
    ]);

    let points: Vec<_> = session.timeline.iter().collect();
    let capacity = (call::TIMELINE_SECONDS / 2.0) as usize;
    let chart = card(p, Some("通話の送受信 (直近10分)"))
        .child(line_chart(
            p,
            vec![
                Series {
                    values: points.iter().map(|x| Some(x.download)).collect(),
                    color: p.download,
                    area: true,
                    negative: false,
                },
                Series {
                    values: points.iter().map(|x| Some(x.upload)).collect(),
                    color: p.upload,
                    area: true,
                    negative: true,
                },
            ],
            capacity,
            10_000.0,
            bitrate_axis,
            150.0,
        ))
        .child(quality_strip(p, &points, capacity))
        .child(
            row()
                .w_full()
                .gap(14.0)
                .child(legend(p, p.download, "受信"))
                .child(legend(p, p.upload, "送信"))
                .child(spacer())
                .child(label(
                    format!(
                        "不安定だった時間 {:.0}% · 送受信 {} / {}",
                        session.poor_share() * 100.0,
                        format::bytes(session.downloaded),
                        format::bytes(session.uploaded)
                    ),
                    theme::CAPTION,
                    p.secondary,
                )),
        );

    let mut others = card(p, Some("通話以外で通信の多いアプリ"));
    let list = call::other_apps(s.apps.as_deref().unwrap_or_default(), media);
    let busy: Vec<_> = list
        .iter()
        .filter(|a| a.total() >= 12_500.0)
        .take(5)
        .collect();
    if busy.is_empty() {
        others = others.child(label(
            "通話の妨げになる通信はありません",
            theme::BODY,
            p.secondary,
        ));
    }
    for a in busy {
        others = others.child(
            row()
                .w_full()
                .gap(8.0)
                .child(
                    label(&a.name, theme::BODY, p.text)
                        .truncate()
                        .grow(1.0)
                        .min_w(0.0),
                )
                .child(label(
                    format!(
                        "↓{}  ↑{}",
                        format::bitrate(a.download * 8.0),
                        format::bitrate(a.upload * 8.0)
                    ),
                    theme::NUM,
                    if a.upload * 8.0 >= 1e6 {
                        p.warn
                    } else {
                        p.secondary
                    },
                )),
        );
    }

    col()
        .w_full()
        .gap(16.0)
        .child(header)
        .child(tiles_row)
        .child(card(p, Some("原因と対処")).child(issues(
            p,
            &assessment,
            "問題は見つかっていません",
        )))
        .child(chart)
        .child(others)
}

/// The call's quality over time as a coloured band under the chart.
fn quality_strip(p: &Palette, points: &[&call::CallPoint], capacity: usize) -> El {
    let colors: Vec<Color> = points.iter().map(|x| tint(p, x.level)).collect();
    let idle = p.hover;
    rune::canvas_with(move |[w, h], _| {
        let mut s = rune::Shape::new().rounded_rect([0.0, 0.0, w, h], 2.0, idle);
        let step = w / capacity.max(1) as f32;
        let offset = capacity.saturating_sub(colors.len());
        for (i, c) in colors.iter().enumerate() {
            s = s.rect([(offset + i) as f32 * step, 0.0, step.max(1.0), h], *c);
        }
        s
    })
    .w_full()
    .h(6.0)
}

fn precheck_card(s: &Ui, p: &Palette, now: f64) -> El {
    let pre = s.call_precheck(now);
    let running = s.speed.running;
    let basis = match pre.speed_tested_at {
        Some(t) => format!(
            "{} の速度テストと、現在の遅延・Wi-Fi から判定",
            format::timestamp(t)
        ),
        None => "7 日以内の速度テストがないため、遅延と Wi-Fi だけで判定しています".to_owned(),
    };
    card(p, Some("通話前チェック"))
        .child(
            row()
                .w_full()
                .gap(12.0)
                .center_y()
                .child(
                    col()
                        .gap(4.0)
                        .child(label(pre.tier.label(), theme::TITLE, tier_tint(p, pre.tier)))
                        .child(label(basis, theme::CAPTION, p.secondary)),
                )
                .child(spacer())
                .child(button(
                    p,
                    "call-precheck",
                    if running {
                        "測定中…（約20秒）"
                    } else {
                        "速度を測って判定"
                    },
                    true,
                    !running,
                    |s: &mut Ui, _| {
                        s.speed.running = true;
                        s.speed.error = None;
                        s.send(Command::RunSpeedTest);
                    },
                )),
        )
        .child(para(
            "目安 (Zoom の公表値): HD (1080p) は下り 3.8 / 上り 3.0 Mbps、ビデオ (720p) は 2.6 / 1.8 Mbps、音声のみは約 0.1 Mbps。遅延 100 ms・ジッター 20 ms・ロス 1% 未満が快適な範囲です。",
            theme::CAPTION,
            p.tertiary,
        ))
        .child(divider(p))
        .child(issues(
            p,
            &pre.assessment,
            "回線・Wi-Fi に通話の妨げになる問題は見つかっていません",
        ))
}

const RANGES: [(&str, Option<f64>); 3] = [
    ("7 日", Some(7.0 * 86_400.0)),
    ("30 日", Some(30.0 * 86_400.0)),
    ("すべて", None),
];

fn minutes_axis(v: f64) -> String {
    format!("{:.0} 分", v / 60.0)
}

/// Finished calls: totals, findings, time of day, networks and the latest calls.
fn history(s: &Ui, p: &Palette, now: f64) -> El {
    let range = s.view.call_range.min(RANGES.len() - 1);
    let from = RANGES[range].1.map_or(f64::MIN, |span| now - span);
    let records = s.call.history.since(from);
    let mut c = card(p, Some("通話の履歴と傾向")).child(
        row()
            .w_full()
            .gap(10.0)
            .center_y()
            .child(segmented(
                p,
                "call-range",
                &RANGES.map(|r| r.0),
                range,
                |s: &mut Ui, i| s.view.call_range = i,
            ))
            .child(spacer())
            .child(s.call_message.as_ref().map_or_else(spacer, |m| {
                label(m.clone(), theme::CAPTION, p.secondary).truncate()
            }))
            .child({
                let csv = CallHistory::to_csv(&records);
                button(
                    p,
                    "call-csv",
                    "CSV 書き出し",
                    false,
                    !records.is_empty(),
                    move |_: &mut Ui, tx| {
                        crate::save_csv(
                            tx,
                            CallHistory::csv_filename(),
                            csv.clone(),
                            |s: &mut Ui| &mut s.call_message,
                        );
                    },
                )
            }),
    );
    if records.is_empty() {
        return c.child(para(
            "この期間の通話はまだありません。30 秒以上の通話が終わるたびに記録します。",
            theme::BODY,
            p.secondary,
        ));
    }

    let all = call_history::total(&records);
    c = c.child(tiles([
        stat_tile(
            p,
            "通話",
            format!("{} 件", all.calls),
            Some(format!("合計 {}", format::duration(all.total()))),
            p.accent,
        ),
        stat_tile(
            p,
            "不安定だった時間",
            format!("{:.0}%", all.poor_share() * 100.0),
            Some(format::duration(all.seconds[2])),
            match all.poor_share() {
                v if v >= 0.1 => p.bad,
                v if v >= 0.03 => p.warn,
                _ => p.good,
            },
        ),
        stat_tile(
            p,
            "よく使うアプリ",
            call_history::by_app(&records)
                .first()
                .map_or("—".to_owned(), |g| g.name.clone()),
            call_history::by_app(&records)
                .first()
                .map(|g| format!("{} 件", g.calls)),
            p.secondary,
        ),
    ]));

    let mut found = col().w_full().gap(8.0);
    for line in call_history::insights(&records) {
        found = found.child(
            row()
                .w_full()
                .gap(8.0)
                .items_start()
                .child(label("•", theme::BODY, p.accent))
                .child(para(line, theme::BODY, p.text).grow(1.0).min_w(0.0)),
        );
    }
    c = c.child(found).child(divider(p));

    // Minutes of call per hour of day, the unstable part on top.
    let hours = call_history::by_hour(&records);
    let bars: Vec<(String, f64, f64)> = hours
        .iter()
        .enumerate()
        .map(|(h, secs)| (format!("{h}時"), secs[0] + secs[1], secs[2]))
        .collect();
    c = c
        .child(label("時間帯ごとの通話時間", theme::HEADLINE, p.secondary))
        .child(stacked_bars(
            p,
            bars,
            (p.good.alpha(0.6), p.bad),
            minutes_axis,
            110.0,
            3,
        ))
        .child(
            row()
                .gap(14.0)
                .child(legend(p, p.good, "安定"))
                .child(legend(p, p.bad, "不安定")),
        )
        .child(divider(p));

    let nets = call_history::by_network(&records);
    let causes = call_history::top_causes(&records);
    c = c
        .child(label("ネットワーク別", theme::HEADLINE, p.secondary))
        .child(table(
            p,
            &[
                column_rest("ネットワーク"),
                column_right("通話", 70.0),
                column_right("時間", 110.0),
                column_right("不安定", 90.0),
            ],
            nets.iter()
                .map(|g| {
                    vec![
                        cell_text(p, &g.name),
                        cell_num(p, format!("{} 件", g.calls)),
                        cell_num(p, format::duration(g.total())),
                        cell_num(p, format!("{:.0}%", g.poor_share() * 100.0)),
                    ]
                })
                .collect(),
        ));
    if !causes.is_empty() {
        c = c.child(info_row(
            p,
            "多い原因",
            Some(
                causes
                    .iter()
                    .take(4)
                    .map(|(cause, n)| format!("{} ({n} 件)", cause.label()))
                    .collect::<Vec<_>>()
                    .join("、"),
            ),
        ));
    }

    let latest: Vec<&&call_history::CallRecord> = records.iter().rev().take(20).collect();
    c.child(divider(p))
        .child(label("最近の通話", theme::HEADLINE, p.secondary))
        .child(table(
            p,
            &[
                column("開始", 150.0),
                column("アプリ", 140.0),
                column_right("時間", 90.0),
                column("品質", 70.0),
                column_right("不安定", 70.0),
                column_rest("主な原因"),
                column("ネットワーク", 130.0),
            ],
            latest
                .iter()
                .map(|r| {
                    let level = r.level();
                    vec![
                        cell_num(p, format::timestamp(r.started)),
                        cell_text(p, r.app.name()),
                        cell_num(p, format::duration(r.duration())),
                        label(level.label(), theme::BODY, tint(p, level)),
                        cell_num(p, format!("{:.0}%", r.poor_share() * 100.0)),
                        cell_dim(
                            p,
                            r.main_causes()
                                .iter()
                                .map(|c| c.label())
                                .collect::<Vec<_>>()
                                .join("、"),
                        ),
                        cell_dim(p, r.place()),
                    ]
                })
                .collect(),
        ))
}

fn tips(p: &Palette) -> El {
    let rows = [
        (
            "上りを空ける",
            "通話中はクラウド同期・バックアップ・大きなアップロードを止める。映像が乱れる原因の多くは上りの詰まりです。",
        ),
        (
            "有線にする",
            "Wi-Fi の再送や干渉がなくなり、ジッターとロスが大きく減ります。無理なら 5 / 6 GHz に接続します。",
        ),
        (
            "ルーターで優先する",
            "SQM (fq_codel / CAKE) を有効にするか、QoS で会議アプリの UDP (Zoom 8801-8810、Teams 3478-3481、Meet 19302-19309) を優先します。",
        ),
        (
            "アプリ側で軽くする",
            "HD ビデオをオフ、ギャラリービューの人数を減らす、帯域が足りない時は自分のビデオを切る。",
        ),
    ];
    let mut c = card(p, Some("通話を安定させるには"));
    for (title, body) in rows {
        c = c.child(
            row()
                .w_full()
                .gap(12.0)
                .items_start()
                .child(label(title, theme::BODY, p.text).w(150.0))
                .child(para(body, theme::BODY, p.secondary).grow(1.0).min_w(0.0)),
        );
    }
    c
}

pub fn view(s: &Ui, p: &Palette) -> El {
    let now = store::now();
    let mut page = col().w_full().gap(16.0);
    match &s.call.session {
        Some(session) => {
            page = page.child(live(s, p, session, now));
        }
        None => {
            page = page.child(
                card(p, None)
                    .child(label("通話していません", theme::HEADLINE, p.text))
                    .child(para(
                        format!(
                            "{} とブラウザの通話 (WebRTC) を自動で検出し、通話中の送受信・遅延・Wi-Fi・他のアプリの通信を監視します。品質が落ちると原因と対処を通知します。",
                            apps_line()
                        ),
                        theme::BODY,
                        p.secondary,
                    )),
            );
            let active: Vec<_> = s
                .call
                .flows
                .iter()
                .filter(|f| f.total() >= 1_000.0)
                .collect();
            if !active.is_empty() {
                let mut c = card(p, Some("通信中の会議アプリ"));
                for f in active {
                    c = c.child(info_row(
                        p,
                        f.app.name(),
                        Some(format!(
                            "↓{}  ↑{}",
                            format::bitrate(f.download * 8.0),
                            format::bitrate(f.upload * 8.0)
                        )),
                    ));
                }
                page = page.child(c);
            }
        }
    }
    page = page.child(precheck_card(s, p, now));
    if let Some(err) = &s.speed.error {
        page = page.child(para(
            format!("速度テストに失敗しました: {err}"),
            theme::BODY,
            p.bad,
        ));
    }
    page = page.child(history(s, p, now));
    page.child(tips(p)).child(row().child(link_button(
        p,
        "call-wifi",
        "周囲の Wi-Fi とチャンネルを確認する",
        |s: &mut Ui, _| s.section = Section::WiFi,
    )))
}
