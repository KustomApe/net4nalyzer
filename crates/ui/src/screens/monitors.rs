//! Endpoint monitoring: the registered URLs and host:ports, their state, uptime, response-time
//! history and certificate expiry, with a form to add, edit and remove them.

use net4nalyzer_common::{format, store};
use net4nalyzer_devices::monitor::{self, Monitor, MonitorBook};
use rune::{Color, El, TextEdit, col, row, spacer};

use crate::theme::{self, Palette};
use crate::widgets::*;
use crate::{Command, Ui};

const INTERVALS: [(&str, u32); 4] = [("30 秒", 30), ("1 分", 60), ("5 分", 300), ("15 分", 900)];

fn ms_axis(v: f64) -> String {
    format!("{v:.0} ms")
}

fn pct(v: Option<f64>) -> String {
    v.map_or("—".to_owned(), |v| format!("{:.2}%", v * 100.0))
}

fn save(s: &mut Ui) {
    let target = s.monitor_form.target.text.trim().to_owned();
    let mut name = s.monitor_form.name.text.trim().to_owned();
    if name.is_empty() {
        name = target
            .trim_start_matches("https://")
            .trim_start_matches("http://")
            .trim_start_matches("tls://")
            .split('/')
            .next()
            .unwrap_or(&target)
            .to_owned();
    }
    let id = s
        .monitor_form
        .editing
        .clone()
        .unwrap_or_else(monitor::new_id);
    let enabled = s.monitors().get(&id).is_none_or(|m| m.enabled);
    let m = Monitor {
        id: id.clone(),
        name,
        target,
        interval_secs: INTERVALS[s.monitor_form.interval.min(INTERVALS.len() - 1)].1,
        enabled,
    };
    let result = s.monitors().upsert(m);
    match result {
        Ok(()) => {
            let editing = s.monitor_form.editing.is_some();
            s.monitor_form = crate::MonitorForm {
                message: Some(
                    if editing {
                        "保存しました"
                    } else {
                        "追加しました"
                    }
                    .into(),
                ),
                selected: Some(id.clone()),
                ..Default::default()
            };
            s.send(Command::CheckMonitors(Some(id)));
        }
        Err(e) => s.monitor_form.message = Some(e),
    }
}

fn edit_monitor(s: &mut Ui, id: &str) {
    let Some(m) = s.monitors().get(id).cloned() else {
        return;
    };
    s.monitor_form.name = TextEdit::new(m.name);
    s.monitor_form.target = TextEdit::new(m.target);
    s.monitor_form.interval = INTERVALS
        .iter()
        .position(|i| i.1 == m.interval_secs)
        .unwrap_or(1);
    s.monitor_form.editing = Some(m.id);
    s.monitor_form.message = None;
}

fn form(s: &Ui, p: &Palette) -> El {
    let f = &s.monitor_form;
    let labels: Vec<&str> = INTERVALS.iter().map(|i| i.0).collect();
    let mut c = card(
        p,
        Some(if f.editing.is_some() {
            "監視対象を編集"
        } else {
            "監視対象を追加"
        }),
    )
    .child(
        row()
            .w_full()
            .gap(8.0)
            .center_y()
            .flex_wrap()
            .child(submit_field(
                p,
                "mon-target",
                &f.target,
                "https://nas.local:5001 や host:22、tls://host:993",
                420.0,
                |s: &mut Ui| &mut s.monitor_form.target,
                |s: &mut Ui, _| save(s),
            ))
            .child(submit_field(
                p,
                "mon-name",
                &f.name,
                "名前 (省略可)",
                160.0,
                |s: &mut Ui| &mut s.monitor_form.name,
                |s: &mut Ui, _| save(s),
            )),
    )
    .child(
        row()
            .w_full()
            .gap(8.0)
            .center_y()
            .child(label("間隔", theme::BODY, p.secondary))
            .child(segmented(p, "mon-interval", &labels, f.interval, |s: &mut Ui, i| {
                s.monitor_form.interval = i
            }))
            .child(spacer())
            .child(if f.editing.is_some() {
                button(p, "mon-cancel", "キャンセル", false, true, |s: &mut Ui, _| {
                    s.monitor_form = Default::default()
                })
            } else {
                rune::el()
            })
            .child(button(
                p,
                "mon-save",
                if f.editing.is_some() { "保存" } else { "追加" },
                true,
                true,
                |s: &mut Ui, _| save(s),
            )),
    )
    .child(para(
        "URL (http/https) は応答コードと応答時間の内訳、ホスト:ポート は TCP 接続を確認します。https と tls:// は証明書の期限も確認し、14 日前に通知します。2 回続けて失敗するとダウンとして通知し、復旧も知らせます。",
        theme::CAPTION,
        p.secondary,
    ));
    if let Some(m) = &f.message {
        c = c.child(para(m.clone(), theme::CAPTION, p.accent));
    }
    c
}

fn monitor_row(s: &Ui, p: &Palette, b: &MonitorBook, m: &Monitor, now: f64) -> El {
    let last = b.last(&m.id);
    let down = b.is_down(&m.id);
    let (state, tint) = if !m.enabled {
        ("停止中", p.tertiary)
    } else if down {
        ("ダウン", p.bad)
    } else {
        match last {
            None => ("確認待ち", p.tertiary),
            Some(l) if l.ok => ("正常", p.good),
            Some(_) => ("不安定", p.warn),
        }
    };
    let cert = b.certs.get(&m.id);
    let cert_text = cert.map(|c| match c.days_left(now) {
        Some(d) if d < 0.0 => ("証明書: 期限切れ".to_owned(), p.bad),
        Some(d) if d <= monitor::CERT_WARN_DAYS => {
            (format!("証明書: あと {:.0} 日", d.floor()), p.warn)
        }
        Some(d) => (format!("証明書: あと {:.0} 日", d.floor()), p.secondary),
        None => ("証明書: 取得できません".to_owned(), p.warn),
    });
    let selected = s.monitor_form.selected.as_deref() == Some(m.id.as_str());
    let id = m.id.clone();
    let (id2, id3, id4, id5) = (id.clone(), id.clone(), id.clone(), id.clone());
    let mut detail = row().gap(12.0).center_y().flex_wrap().child(label(
        match last {
            Some(l) => match (l.ok, l.ms, &l.error) {
                (true, Some(ms), _) => format!(
                    "{ms:.0} ms{}",
                    l.status.map(|c| format!(" · HTTP {c}")).unwrap_or_default()
                ),
                (_, _, Some(e)) => e.clone(),
                _ => "—".into(),
            },
            None => "まだ確認していません".into(),
        },
        theme::CAPTION,
        if last.is_some_and(|l| !l.ok) {
            p.bad
        } else {
            p.secondary
        },
    ));
    detail = detail
        .child(label(
            format!("24 時間 {}", pct(b.uptime(&m.id, now - 86_400.0))),
            theme::CAPTION,
            p.secondary,
        ))
        .child(label(
            format!("7 日 {}", pct(b.uptime(&m.id, now - 7.0 * 86_400.0))),
            theme::CAPTION,
            p.secondary,
        ));
    if let Some((t, c)) = cert_text {
        detail = detail.child(label(t, theme::CAPTION, c));
    }
    if let Some(l) = last {
        detail = detail.child(label(
            format!("確認 {}", format::time_of_day(l.at)),
            theme::CAPTION,
            p.tertiary,
        ));
    }
    row()
        .key(format!("mon-{}", m.id))
        .w_full()
        .gap(10.0)
        .padding(8.0)
        .radius(8.0)
        .fill(if selected {
            p.hover
        } else {
            Color::TRANSPARENT
        })
        .center_y()
        .child(
            col()
                .grow(1.0)
                .min_w(0.0)
                .gap(3.0)
                .child(
                    row()
                        .gap(8.0)
                        .center_y()
                        .child(badge(state, tint, Color::WHITE))
                        .child(label(m.name.clone(), theme::HEADLINE, p.text).truncate())
                        .child(label(m.target.clone(), theme::CAPTION, p.tertiary).truncate()),
                )
                .child(detail),
        )
        .child(button(
            p,
            &format!("mon-graph-{id}"),
            "グラフ",
            false,
            true,
            move |s: &mut Ui, _| s.monitor_form.selected = Some(id.clone()),
        ))
        .child(button(
            p,
            &format!("mon-check-{id2}"),
            "今すぐ確認",
            false,
            m.enabled,
            move |s: &mut Ui, _| s.send(Command::CheckMonitors(Some(id2.clone()))),
        ))
        .child(button(
            p,
            &format!("mon-toggle-{id3}"),
            if m.enabled { "停止" } else { "再開" },
            false,
            true,
            move |s: &mut Ui, _| {
                let mut b = s.monitors();
                if let Some(m) = b.monitors.iter_mut().find(|m| m.id == id3) {
                    m.enabled = !m.enabled;
                }
                b.save();
            },
        ))
        .child(button(
            p,
            &format!("mon-edit-{id4}"),
            "編集",
            false,
            true,
            move |s: &mut Ui, _| edit_monitor(s, &id4),
        ))
        .child(button(
            p,
            &format!("mon-del-{id5}"),
            "削除",
            false,
            true,
            move |s: &mut Ui, _| {
                s.monitors().remove(&id5);
                if s.monitor_form.editing.as_deref() == Some(id5.as_str()) {
                    s.monitor_form = Default::default();
                }
            },
        ))
}

fn chart_card(p: &Palette, b: &MonitorBook, id: &str, now: f64) -> Option<El> {
    let m = b.get(id)?;
    let samples: Vec<_> = b
        .samples(id)
        .iter()
        .filter(|s| s.at >= now - 86_400.0)
        .collect();
    let values: Vec<Option<f64>> = samples
        .iter()
        .map(|s| if s.ok { s.ms } else { None })
        .collect();
    let failures: Vec<Option<f64>> = samples.iter().map(|s| (!s.ok).then_some(0.0)).collect();
    let max = values.iter().flatten().fold(10.0, |a: f64, b| a.max(*b));
    let fails: Vec<Option<f64>> = failures.iter().map(|f| f.map(|_| max)).collect();
    let mut c = card(p, Some(&format!("応答時間 (24 時間) · {}", m.name))).child(line_chart(
        p,
        vec![
            Series {
                values: fails,
                color: p.bad,
                area: true,
                negative: false,
            },
            Series {
                values,
                color: p.accent,
                area: true,
                negative: false,
            },
        ],
        samples.len().max(2),
        10.0,
        ms_axis,
        160.0,
    ));
    if let Some(t) = samples.iter().rev().find_map(|s| s.timing) {
        c = c.child(
            row()
                .gap(14.0)
                .flex_wrap()
                .child(label(
                    format!("直近の内訳: DNS {:.0} ms", t.dns),
                    theme::CAPTION,
                    p.secondary,
                ))
                .child(label(
                    format!("接続 {:.0} ms", t.connect),
                    theme::CAPTION,
                    p.secondary,
                ))
                .child(label(
                    format!("TLS {:.0} ms", t.tls),
                    theme::CAPTION,
                    p.secondary,
                ))
                .child(label(
                    format!("最初の応答 {:.0} ms", t.first_byte),
                    theme::CAPTION,
                    p.secondary,
                )),
        );
    }
    if let Some(cert) = b.certs.get(id).filter(|c| c.expires.is_some()) {
        c = c.child(
            label(
                format!(
                    "証明書: {} · 発行 {} · 期限 {}",
                    cert.subject.clone().unwrap_or_default(),
                    cert.issuer.clone().unwrap_or_default(),
                    cert.expires.map(format::date).unwrap_or_default()
                ),
                theme::CAPTION,
                p.tertiary,
            )
            .truncate(),
        );
    }
    Some(
        c.child(
            row()
                .gap(14.0)
                .child(legend(p, p.accent, "応答時間"))
                .child(legend(p, p.bad, "失敗")),
        ),
    )
}

pub fn view(s: &Ui, p: &Palette) -> El {
    let now = store::now();
    let b = s.monitors();
    let enabled = b.monitors.iter().filter(|m| m.enabled).count();
    let down = b.down_count();
    let expiring = b
        .monitors
        .iter()
        .filter(|m| {
            b.certs
                .get(&m.id)
                .and_then(|c| c.days_left(now))
                .is_some_and(|d| d <= monitor::CERT_WARN_DAYS)
        })
        .count();
    let mut list = card(p, Some("監視対象"));
    if b.monitors.is_empty() {
        list = list.child(para(
            "まだ登録されていません。自宅のサーバーや NAS、よく使うサービスを追加してください。",
            theme::BODY,
            p.secondary,
        ));
    }
    for m in &b.monitors {
        list = list.child(monitor_row(s, p, &b, m, now));
    }
    let selected = s
        .monitor_form
        .selected
        .clone()
        .or_else(|| b.monitors.first().map(|m| m.id.clone()));
    let chart = selected.and_then(|id| chart_card(p, &b, &id, now));
    drop(b);
    let mut page = col()
        .w_full()
        .gap(16.0)
        .child(tiles([
            stat_tile(p, "監視中", enabled.to_string(), None, p.accent),
            stat_tile(
                p,
                "ダウン",
                down.to_string(),
                Some("メニューバーにも表示".to_owned()),
                if down > 0 { p.bad } else { p.good },
            ),
            stat_tile(
                p,
                "証明書の期限が近い",
                expiring.to_string(),
                Some("14 日以内".to_owned()),
                if expiring > 0 { p.warn } else { p.good },
            ),
        ]))
        .child(form(s, p))
        .child(list);
    if let Some(c) = chart {
        page = page.child(c);
    }
    page
}
