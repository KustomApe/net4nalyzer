//! The security audit: score, checks by group, recent logins and non-Apple launch items.

use net4nalyzer_common::format;
use net4nalyzer_security::audit::{Group, SecurityCheck, Status};
use net4nalyzer_security::scope::AddressScope;
use rune::{Color, El, col, row, spacer};

use crate::theme::{self, Palette};
use crate::widgets::*;
use crate::{Command, Section, Ui};

fn status_color(p: &Palette, s: Status) -> Color {
    match s {
        Status::Ok => p.good,
        Status::Info => p.accent,
        Status::Warn => p.warn,
        Status::Bad => p.bad,
    }
}

fn check_row(s: &Ui, p: &Palette, c: &SecurityCheck) -> El {
    let tint = status_color(p, c.status);
    let open = s.view.expanded.contains(&c.id);
    let mut text = col()
        .grow(1.0)
        .min_w(0.0)
        .gap(3.0)
        .child(
            row()
                .gap(8.0)
                .center_y()
                .child(label(&c.title, theme::HEADLINE, p.text))
                .child(badge(c.status.label(), tint.alpha(0.18), tint)),
        )
        .child(text_sel(p, &c.detail));
    if let Some(advice) = &c.advice {
        text = text.child(para(
            advice,
            theme::CAPTION,
            if c.status <= Status::Warn {
                p.text
            } else {
                p.secondary
            },
        ));
    }
    if open {
        text = text.child(col().gap(2.0).pt(4.0).children(c.items.iter().map(|i| {
            rune::text(format!("・{i}"))
                .font(theme::MONO)
                .color(p.secondary)
                .selectable(true)
                .wrap_anywhere()
        })));
    }
    let mut actions = row().gap(4.0).center_y();
    if !c.items.is_empty() {
        let id = c.id.clone();
        actions = actions.child(link_button(
            p,
            &format!("expand-{}", c.id),
            &if open {
                "閉じる".to_owned()
            } else {
                format!("詳細 ({})", c.items.len())
            },
            move |s: &mut Ui, _| {
                if !s.view.expanded.remove(&id) {
                    s.view.expanded.insert(id.clone());
                }
            },
        ));
    }
    if let Some(url) = &c.settings_url {
        let url = url.clone();
        actions = actions.child(link_button(
            p,
            &format!("settings-{}", c.id),
            "設定を開く",
            move |s: &mut Ui, _| s.send(Command::OpenUrl(url.clone())),
        ));
    }
    row()
        .w_full()
        .gap(10.0)
        .items_start()
        .py(4.0)
        .child(rune::el().size(10.0, 10.0).mt(4.0).radius(5.0).fill(tint))
        .child(text)
        .child(actions)
}

fn text_sel(p: &Palette, s: &str) -> El {
    rune::text(s.to_owned())
        .font(theme::BODY)
        .color(p.secondary)
        .selectable(true)
        .wrap()
}

fn go(section: Section) -> impl Fn(&mut Ui, &mut rune::Tx) + 'static {
    move |s: &mut Ui, _| s.section = section
}

pub fn view(s: &Ui, p: &Palette) -> El {
    let audit = s.audit.as_ref();
    let score = audit.map(|a| a.score());
    let score_tint = match score {
        None => p.secondary,
        Some(v) if v >= 85 => p.good,
        Some(v) if v >= 60 => p.warn,
        Some(_) => p.bad,
    };
    let inbound = s
        .connections
        .as_ref()
        .map(|c| c.inbound_connections().len())
        .unwrap_or(0);
    let exposed = s
        .connections
        .as_ref()
        .map(|c| c.exposed_listeners().iter().filter(|l| l.is_tcp()).count())
        .unwrap_or(0);
    let untrusted = s.untrusted_online();
    let serious = s.log.unacknowledged_serious();
    let mut page = col().w_full().gap(16.0).child(tiles([
        stat_tile(
            p,
            "セキュリティスコア",
            score.map_or("—".into(), |v| v.to_string()),
            Some(audit.map_or("診断中…".into(), |a| {
                format!("要確認・危険 {} 項目", a.problem_count())
            })),
            score_tint,
        ),
        stat_tile(
            p,
            "外部からの着信",
            format!("{inbound} 件"),
            Some(format!("外部に公開中のポート {exposed} 個")),
            if inbound > 0 { p.bad } else { p.accent },
        )
        .cursor(rune::Cursor::Pointer)
        .on_press_tx(go(Section::Connections)),
        stat_tile(
            p,
            "未確認の LAN 機器",
            match (s.last_scan(), untrusted) {
                (None, _) => "—".into(),
                (_, n) => format!("{n} 台"),
            },
            Some(if s.last_scan().is_none() {
                "LAN 画面でスキャンしてください".into()
            } else {
                format!("オンライン {} 台中", s.online_count())
            }),
            if untrusted == 0 { p.good } else { p.warn },
        )
        .cursor(rune::Cursor::Pointer)
        .on_press_tx(go(Section::Devices)),
        stat_tile(
            p,
            "未確認のイベント",
            format!("{serious} 件"),
            Some(format!("全 {} 件の記録", s.log.events().len())),
            if serious > 0 { p.bad } else { p.good },
        )
        .cursor(rune::Cursor::Pointer)
        .on_press_tx(go(Section::Events)),
    ]));

    let spoof = s.devices.book().spoof_warnings().to_vec();
    if !spoof.is_empty() {
        let mut c = card(p, Some("ARP スプーフィング（なりすまし）の疑い"));
        for a in &spoof {
            c = c.child(para(a, theme::BODY, p.bad));
        }
        page = page.child(c.child(para(
            "LAN 内の誰かがルーターになりすまし、通信を中継・盗聴している可能性があります。公共の Wi-Fi なら切断し、自宅ならルーターと接続機器を確認してください。",
            theme::CAPTION,
            p.secondary,
        )));
    }

    let running = s.auditing;
    let mut bar = row().w_full().gap(10.0).center_y().child(button(
        p,
        "audit-run",
        if running { "診断中…" } else { "再診断" },
        false,
        !running,
        |s: &mut Ui, _| {
            s.auditing = true;
            s.send(Command::RunAudit);
        },
    ));
    bar = bar.child(spacer());
    if let Some(a) = audit {
        bar = bar.child(label(
            format!(
                "最終診断: {}（10分ごとに自動で再診断し、変化をログに記録）",
                format::time_of_day(a.finished_at)
            ),
            theme::CAPTION,
            p.secondary,
        ));
    }
    page = page.child(bar);

    let Some(a) = audit else {
        return page.child(para("診断しています…", theme::BODY, p.secondary));
    };
    for g in Group::ALL {
        let checks = a.checks_in(g);
        if checks.is_empty() {
            continue;
        }
        let mut c = card(p, Some(g.label()));
        for (i, check) in checks.iter().enumerate() {
            if i > 0 {
                c = c.child(divider(p));
            }
            c = c.child(check_row(s, p, check));
        }
        page = page.child(c);
    }

    if !a.logins.is_empty() {
        page = page.child(
            card(p, Some("ログイン履歴（直近）"))
                .child(table(
                    p,
                    &[column("ユーザー", 90.0), column("端末", 90.0), column_rest("接続元"), column("日時", 150.0), column("ログアウト / 時間", 150.0)],
                    a.logins
                        .iter()
                        .take(30)
                        .map(|r| {
                            let from = match &r.host {
                                Some(h) => {
                                    let scope = AddressScope::of(h);
                                    label(
                                        format!("{h}（{}）", scope.label()),
                                        theme::BODY,
                                        if scope == AddressScope::Internet { p.bad } else { p.warn },
                                    )
                                    .truncate()
                                }
                                None => cell_dim(p, "この Mac"),
                            };
                            vec![cell_text(p, &r.user), cell_dim(p, &r.terminal), from, cell_num(p, &r.when), cell_dim(p, &r.duration)]
                        })
                        .collect(),
                ))
                .child(para(
                    "「端末」が ttys のものはターミナル、console は画面からのログインです。接続元に IP があるものはネットワーク経由（SSH など）です。",
                    theme::CAPTION,
                    p.secondary,
                )),
        );
    }

    if !a.launch_items.is_empty() {
        let shown: Vec<_> = if s.view.show_all_launch {
            a.launch_items.iter().collect()
        } else {
            a.launch_items.iter().take(8).collect()
        };
        let mut c = card(
            p,
            Some(&format!(
                "自動起動項目（Apple 以外 {} 件）",
                a.launch_items.len()
            )),
        );
        for item in shown {
            let ok = item.signing.is_trustworthy();
            let plist = item.plist.clone();
            c = c.child(
                row()
                    .w_full()
                    .gap(10.0)
                    .center_y()
                    .child(rune::el().size(8.0, 8.0).radius(4.0).fill(if ok {
                        p.tertiary
                    } else {
                        p.warn
                    }))
                    .child(
                        col()
                            .grow(1.0)
                            .min_w(0.0)
                            .child(label(&item.label, theme::BODY, p.text).truncate())
                            .child(
                                label(
                                    item.program.clone().unwrap_or_else(|| item.plist.clone()),
                                    theme::CAPTION,
                                    p.secondary,
                                )
                                .truncate_middle(),
                            ),
                    )
                    .child(label(&item.scope, theme::CAPTION, p.secondary))
                    .child(
                        label(
                            item.signing.label(),
                            theme::CAPTION,
                            if ok { p.secondary } else { p.warn },
                        )
                        .truncate()
                        .w(150.0),
                    )
                    .child(link_button(
                        p,
                        &format!("reveal-{}", item.label),
                        "Finder",
                        move |_: &mut Ui, tx| {
                            let _ = tx.reveal_path(&plist);
                        },
                    )),
            );
        }
        if a.launch_items.len() > 8 {
            c = c.child(row().child(link_button(
                p,
                "launch-all",
                &if s.view.show_all_launch {
                    "折りたたむ".to_owned()
                } else {
                    format!("すべて表示（{} 件）", a.launch_items.len())
                },
                |s: &mut Ui, _| s.view.show_all_launch = !s.view.show_all_launch,
            )));
        }
        page = page.child(c);
    }

    page.child(para(
        "このアプリは「入口が開いていないか」「侵入の痕跡がないか」を確認するものです。ウイルス対策ソフトの代わりにはなりません。危険・要確認の項目は、心当たりがあるかどうかで判断してください。",
        theme::CAPTION,
        p.secondary,
    ))
}
