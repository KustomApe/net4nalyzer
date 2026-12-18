//! The overview: current speed, latency, the live chart, the last speed test, busy apps and
//! the security summary, each linking to its own screen.

use net4nalyzer_common::format;
use rune::{El, col, row, spacer};

use super::{connection_type, target_label, traffic::bandwidth_chart};
use crate::theme::{self, Palette};
use crate::widgets::*;
use crate::{Command, Section, Ui};

fn go(section: Section) -> impl Fn(&mut Ui, &mut rune::Tx) + 'static {
    move |s: &mut Ui, _| s.section = section
}

pub fn view(s: &Ui, p: &Palette) -> El {
    let (down, up, peak_d, peak_u) = s.bandwidth.as_ref().map_or((0.0, 0.0, 0.0, 0.0), |b| {
        (
            b.current.download,
            b.current.upload,
            b.peak_download,
            b.peak_upload,
        )
    });
    let internet = s
        .latency
        .stats
        .iter()
        .find(|(n, _)| n != net4nalyzer_traffic::latency::ROUTER_LABEL)
        .map(|(n, st)| (n.clone(), st.clone()));
    let conn = s.info.as_ref().map_or("—", connection_type);
    let iface = s.info.as_ref().and_then(|i| i.primary_interface.clone());

    let top = tiles([
        stat_tile(
            p,
            "ダウンロード",
            format::bitrate(down * 8.0),
            Some(format::byte_rate(down)),
            p.download,
        ),
        stat_tile(
            p,
            "アップロード",
            format::bitrate(up * 8.0),
            Some(format::byte_rate(up)),
            p.upload,
        ),
        stat_tile(
            p,
            "インターネット遅延",
            format::ms(internet.as_ref().and_then(|(_, st)| st.last)),
            internet
                .as_ref()
                .map(|(n, st)| format!("{n} · ロス {:.0}%", st.loss_percent)),
            p.latency(internet.as_ref().and_then(|(_, st)| st.last)),
        ),
        stat_tile(p, "接続", conn, iface, p.accent),
    ]);

    let chart = card(p, Some("リアルタイム帯域（直近2分）"))
        .child(bandwidth_chart(s, p, 170.0))
        .child(
            row()
                .w_full()
                .gap(14.0)
                .child(legend(p, p.download, "ダウンロード"))
                .child(legend(p, p.upload, "アップロード"))
                .child(spacer())
                .child(label(
                    format!(
                        "ピーク ↓{}  ↑{}",
                        format::bitrate(peak_d * 8.0),
                        format::bitrate(peak_u * 8.0)
                    ),
                    theme::CAPTION,
                    p.secondary,
                )),
        );

    let mut speed = card(p, Some("前回の速度テスト")).grow(1.0).min_w(0.0);
    match s.speed.history.last() {
        Some(r) => {
            speed = speed
                .child(info_row(
                    p,
                    "ダウンロード",
                    Some(format::bitrate(r.download)),
                ))
                .child(info_row(p, "アップロード", Some(format::bitrate(r.upload))))
                .child(info_row(p, "アイドル時 RTT", Some(format::ms(r.base_rtt))))
                .child(label(
                    format::timestamp(r.date),
                    theme::CAPTION,
                    p.secondary,
                ));
        }
        None => speed = speed.child(label("まだ測定していません", theme::BODY, p.secondary)),
    }
    let running = s.speed.running;
    speed = speed.child(row().child(button(
        p,
        "dash-speed",
        if running {
            "測定中…"
        } else {
            "速度を測定"
        },
        true,
        !running,
        |s: &mut Ui, _| {
            s.speed.running = true;
            s.speed.error = None;
            s.send(Command::RunSpeedTest);
        },
    )));

    let mut apps = card(p, Some("通信量の多いアプリ")).grow(1.0).min_w(0.0);
    let busy: Vec<_> = s.apps.iter().flatten().take(5).collect();
    if busy.is_empty() {
        apps = apps.child(label("目立った通信はありません", theme::BODY, p.secondary));
    }
    for a in busy {
        apps = apps.child(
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
                        format::byte_rate(a.download),
                        format::byte_rate(a.upload)
                    ),
                    theme::NUM,
                    p.secondary,
                )),
        );
    }
    apps = apps.child(row().child(link_button(
        p,
        "dash-apps",
        "アプリ別通信を開く",
        go(Section::Apps),
    )));

    let mut ping = card(p, Some("遅延（Ping）"));
    let mut cells = row().w_full().gap(24.0);
    for (name, st) in &s.latency.stats {
        cells = cells.child(
            col()
                .gap(2.0)
                .child(label(
                    target_label(name),
                    theme::CAPTION,
                    p.latency(st.last),
                ))
                .child(label(format::ms(st.last), theme::BIG, p.text))
                .child(label(
                    format!(
                        "ジッター {} · ロス {:.0}%",
                        format::ms(st.jitter),
                        st.loss_percent
                    ),
                    theme::CAPTION,
                    p.secondary,
                )),
        );
    }
    ping = ping.child(cells);

    let serious = s.log.unacknowledged_serious();
    let problems = s.audit.as_ref().map_or(0, |a| a.problem_count());
    let (tint, headline) = if serious > 0 {
        (p.bad, "セキュリティ：確認が必要です")
    } else if problems > 0 {
        (p.warn, "セキュリティ：要確認の項目があります")
    } else {
        (p.good, "セキュリティ：問題は見つかっていません")
    };
    let mut facts = Vec::new();
    if let Some(a) = &s.audit {
        facts.push(format!("スコア {}", a.score()));
    }
    facts.push(format!("未確認のイベント {serious} 件"));
    if let Some(c) = &s.connections {
        facts.push(format!(
            "外部からの着信 {} 件",
            c.inbound_connections().len()
        ));
    }
    let security = card(p, None)
        .child(label(headline, theme::HEADLINE, tint))
        .child(label(facts.join(" · "), theme::BODY, p.secondary))
        .child(
            row()
                .gap(4.0)
                .child(link_button(
                    p,
                    "dash-security",
                    "セキュリティ診断",
                    go(Section::Security),
                ))
                .child(link_button(
                    p,
                    "dash-events",
                    "セキュリティログ",
                    go(Section::Events),
                )),
        );

    let mut page = col().w_full().gap(16.0);
    if let Some(session) = &s.call.session {
        let level = s
            .call
            .assessment
            .as_ref()
            .map_or(net4nalyzer_traffic::call::Level::Good, |a| a.level);
        let tint = match level {
            net4nalyzer_traffic::call::Level::Good => p.good,
            net4nalyzer_traffic::call::Level::Fair => p.warn,
            net4nalyzer_traffic::call::Level::Poor => p.bad,
        };
        let cause = s
            .call
            .assessment
            .as_ref()
            .and_then(|a| a.issues.first())
            .map_or(String::new(), |i| format!(" · {}", i.title));
        page = page.child(
            card(p, None).child(
                row()
                    .w_full()
                    .gap(10.0)
                    .center_y()
                    .child(badge(level.label(), tint, rune::Color::WHITE))
                    .child(
                        label(
                            format!("{} で通話中{cause}", session.app.name()),
                            theme::HEADLINE,
                            p.text,
                        )
                        .truncate()
                        .grow(1.0)
                        .min_w(0.0),
                    )
                    .child(link_button(
                        p,
                        "dash-call",
                        "通話品質を開く",
                        go(Section::Call),
                    )),
            ),
        );
    }
    page.child(top)
        .child(chart)
        .child(
            row()
                .w_full()
                .gap(12.0)
                .items_stretch()
                .child(speed)
                .child(apps),
        )
        .child(ping)
        .child(security)
}
