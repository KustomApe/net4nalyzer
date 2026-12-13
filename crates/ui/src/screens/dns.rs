//! DNS diagnostics: a lookup on every resolver at once, the resolver speed comparison and the
//! checks for redirected or rewritten answers.

use net4nalyzer_common::format;
use net4nalyzer_traffic::dns::{self, RecordType};
use rune::{El, col, row, spacer};

use crate::theme::{self, Palette};
use crate::widgets::*;
use crate::{Command, Ui};

fn run_query(s: &mut Ui) {
    let name = s.view.dns_name.text.trim().to_owned();
    if name.is_empty() {
        return;
    }
    s.dns.querying = true;
    s.send(Command::DnsQuery(name, s.view.dns_type));
}

fn query_card(s: &Ui, p: &Palette) -> El {
    let types: Vec<&str> = RecordType::ALL.iter().map(|t| t.label()).collect();
    let selected = RecordType::ALL
        .iter()
        .position(|t| *t == s.view.dns_type)
        .unwrap_or(0);
    let controls = row()
        .w_full()
        .gap(8.0)
        .center_y()
        .flex_wrap()
        .child(submit_field(
            p,
            "dns-name",
            &s.view.dns_name,
            "名前 (例: www.apple.com)",
            260.0,
            |s: &mut Ui| &mut s.view.dns_name,
            |s: &mut Ui, _| run_query(s),
        ))
        .child(segmented(
            p,
            "dns-type",
            &types,
            selected,
            |s: &mut Ui, i| {
                s.view.dns_type = RecordType::ALL[i];
            },
        ))
        .child(button(
            p,
            "dns-query",
            if s.dns.querying {
                "問い合わせ中…"
            } else {
                "問い合わせ"
            },
            true,
            !s.dns.querying,
            |s: &mut Ui, _| run_query(s),
        ));
    let mut c = card(p, Some("名前解決")).child(controls);
    if s.dns.lookups.is_empty() {
        return c.child(para(
            "名前とレコード種別を選ぶと、この Mac の DNS サーバーと主要な公開 DNS に同時に問い合わせ、応答・応答時間・TTL を並べて表示します。",
            theme::BODY,
            p.secondary,
        ));
    }
    let mut rows = Vec::new();
    for l in &s.dns.lookups {
        let server = l.server.clone();
        let time = label(format::ms(l.time), theme::NUM, p.latency(l.time));
        let status_color = match &l.response {
            Some(m) if m.rcode == 0 => p.text,
            Some(m) if m.rcode == 3 => p.warn,
            _ => p.bad,
        };
        let status = label(l.status(), theme::CAPTION, status_color);
        let answers = l
            .response
            .as_ref()
            .map(|m| m.answers.as_slice())
            .unwrap_or_default();
        // The records asked for; the CNAME chain that led there only when nothing else came back.
        let wanted: Vec<_> = answers.iter().filter(|r| r.rtype == l.qtype).collect();
        let answers: Vec<_> = if wanted.is_empty() {
            answers.iter().collect()
        } else {
            wanted
        };
        if answers.is_empty() {
            rows.push(vec![
                cell_text(p, server),
                time,
                status,
                cell_dim(p, ""),
                cell_dim(
                    p,
                    if l.ok() {
                        "(該当レコードなし)"
                    } else {
                        ""
                    },
                ),
            ]);
            continue;
        }
        for (i, r) in answers.iter().enumerate() {
            let first = i == 0;
            rows.push(vec![
                if first {
                    cell_text(p, server.clone())
                } else {
                    cell_dim(p, "")
                },
                if first {
                    label(format::ms(l.time), theme::NUM, p.latency(l.time))
                } else {
                    cell_dim(p, "")
                },
                if first {
                    label(l.status(), theme::CAPTION, status_color)
                } else {
                    cell_dim(p, "")
                },
                cell_num(p, r.ttl.to_string()),
                rune::text(format!("{}  {}", r.type_name(), r.data))
                    .font(theme::MONO)
                    .color(p.text)
                    .selectable(true)
                    .truncate(),
            ]);
        }
    }
    c = c.child(table(
        p,
        &[
            column("サーバー", 220.0),
            column_right("応答時間", 80.0),
            column("結果", 90.0),
            column_right("TTL", 60.0),
            column_rest("応答"),
        ],
        rows,
    ));
    if s.view.dns_type == RecordType::A || s.view.dns_type == RecordType::Aaaa {
        let groups = dns::differences(&s.dns.lookups);
        if !groups.is_empty() {
            let mut note = col().gap(4.0).child(label(
                "サーバーによって応答が異なります",
                theme::HEADLINE,
                p.warn,
            ));
            for (addrs, who) in groups {
                note = note.child(para(
                    format!("{} → {}", who.join(", "), addrs.join(", ")),
                    theme::CAPTION,
                    p.text,
                ));
            }
            c = c.child(note.child(para(
                "大きなサイトは CDN により問い合わせ元ごとに違うアドレスを返すため、違いがあっても異常とは限りません。知らないアドレスがシステムの DNS だけから返る場合は注意してください。",
                theme::CAPTION,
                p.secondary,
            )));
        }
    }
    c
}

fn compare_card(s: &Ui, p: &Palette) -> El {
    let d = &s.dns;
    let mut c = card(p, Some("DNS サーバーの速度比較")).child(
        row()
            .w_full()
            .gap(8.0)
            .center_y()
            .child(para(
                format!(
                    "よく使われる {} 個の名前を各サーバーに 3 回ずつ問い合わせ、応答時間の中央値と 95 パーセンタイルを比べます。",
                    dns::BENCH_NAMES.len()
                ),
                theme::CAPTION,
                p.secondary,
            ).grow(1.0))
            .child(button(
                p,
                "dns-compare",
                if d.comparing { "計測中…" } else { "比較を実行" },
                false,
                !d.comparing,
                |s: &mut Ui, _| {
                    s.dns.comparing = true;
                    s.send(Command::DnsCompare);
                },
            )),
    );
    if d.scores.is_empty() {
        return c;
    }
    let slowest = d.scores.iter().filter_map(|s| s.p95()).fold(1.0, f64::max);
    let best = d
        .scores
        .iter()
        .filter_map(|s| s.median())
        .fold(f64::INFINITY, f64::min);
    for sc in &d.scores {
        let median = sc.median();
        let p95 = sc.p95();
        let name = format!("{}  {}", sc.resolver.name, sc.resolver.address);
        let tint = if median == Some(best) {
            p.good
        } else {
            p.accent
        };
        let bar = row().grow(1.0).h(14.0).radius(3.0).fill(p.hover).child(
            rune::el()
                .h_full()
                .w_frac((median.unwrap_or(0.0) / slowest) as f32)
                .fill(tint),
        );
        let fails = if sc.failures > 0 {
            format!(" · 失敗 {}", sc.failures)
        } else {
            String::new()
        };
        c = c.child(
            row()
                .w_full()
                .gap(10.0)
                .center_y()
                .child(label(name, theme::BODY, p.text).truncate().w(220.0))
                .child(bar)
                .child(
                    label(
                        format!(
                            "中央値 {} · p95 {}{fails}",
                            format::ms(median),
                            format::ms(p95)
                        ),
                        theme::NUM,
                        if sc.failures > 0 { p.warn } else { p.secondary },
                    )
                    .w(250.0),
                ),
        );
    }
    c.child(
        row()
            .gap(14.0)
            .child(legend(p, p.accent, "中央値 (棒の長さ)"))
            .child(legend(p, p.good, "最速")),
    )
}

fn integrity_card(s: &Ui, p: &Palette) -> El {
    let d = &s.dns;
    let when = d.checked_at.map_or("未確認".to_owned(), |t| {
        format!("最終確認 {}", format::timestamp(t))
    });
    let mut c = card(p, Some("改ざん・リダイレクトの確認")).child(
        row()
            .w_full()
            .gap(8.0)
            .center_y()
            .child(label(when, theme::CAPTION, p.secondary))
            .child(spacer())
            .child(button(
                p,
                "dns-check",
                if d.checking {
                    "確認中…"
                } else {
                    "今すぐ確認"
                },
                false,
                !d.checking,
                |s: &mut Ui, _| {
                    s.dns.checking = true;
                    s.send(Command::DnsCheck);
                },
            )),
    );
    if d.findings.is_empty() {
        if d.checked_at.is_some() {
            c = c.child(label("問題は見つかりませんでした", theme::BODY, p.good));
        }
    } else {
        for f in &d.findings {
            c = c.child(
                col()
                    .gap(2.0)
                    .child(label(f.title(), theme::HEADLINE, p.bad))
                    .child(para(f.detail(), theme::CAPTION, p.text)),
            );
        }
    }
    let encrypted = match &d.encrypted {
        None => "確認中…".to_owned(),
        Some(e) if e.profile => format!("有効（構成プロファイル: {}）", e.profiles.join(", ")),
        Some(_) => "構成プロファイルによる設定なし".to_owned(),
    };
    c.child(divider(p))
        .child(info_row(p, "暗号化 DNS (DoH / DoT)", Some(encrypted)))
        .child(para(
            "存在しない名前への問い合わせにアドレスが返る場合と、アドレスが決まっている名前 (one.one.one.one・dns.google) の応答が違う場合を、起動時と 30 分ごとに確認します。見つかったものはセキュリティログに記録します。",
            theme::CAPTION,
            p.secondary,
        ))
}

pub fn view(s: &Ui, p: &Palette) -> El {
    col()
        .w_full()
        .gap(16.0)
        .child(query_card(s, p))
        .child(compare_card(s, p))
        .child(integrity_card(s, p))
}
