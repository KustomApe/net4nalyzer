//! The router's UPnP port mappings, its external address (UPnP / NAT-PMP) and PCP support.

use net4nalyzer_common::format;
use rune::{El, col, row, spacer};

use crate::theme::{self, Palette};
use crate::widgets::*;
use crate::{Command, Ui};

fn lease(secs: u32) -> String {
    match secs {
        0 => "無期限".to_owned(),
        s if s < 3600 => format!("{} 分", s.div_ceil(60)),
        s if s < 86_400 => format!("{:.1} 時間", f64::from(s) / 3600.0),
        s => format!("{:.1} 日", f64::from(s) / 86_400.0),
    }
}

fn kv(p: &Palette, name: &str, value: impl Into<String>) -> El {
    info_row(p, name, Some(value.into()))
}

pub fn view(s: &Ui, p: &Palette) -> El {
    let st = &s.portmap;
    let refresh = button(
        p,
        "portmap-refresh",
        if st.loading {
            "読み込み中…"
        } else {
            "再読み込み"
        },
        false,
        !st.loading,
        |s: &mut Ui, _| {
            s.portmap.loading = true;
            s.send(Command::RefreshPortMaps);
        },
    );
    let Some(r) = &st.report else {
        return col().w_full().gap(16.0).child(
            card(p, None).child(
                row()
                    .w_full()
                    .center_y()
                    .child(label(
                        "ルーターに問い合わせています…",
                        theme::BODY,
                        p.secondary,
                    ))
                    .child(spacer())
                    .child(refresh),
            ),
        );
    };
    let book = s.devices.book.lock().unwrap_or_else(|e| e.into_inner());
    let name_of = |ip: &str| {
        book.devices()
            .iter()
            .find(|d| d.ip == ip)
            .map(|d| d.display_name())
    };
    let ext_label = |v: Option<&str>| v.unwrap_or("—").to_owned();
    let active = r.mappings.iter().filter(|m| m.enabled).count();
    let risky = r
        .mappings
        .iter()
        .filter(|m| m.enabled && m.risky().is_some())
        .count();

    let me = s.info.as_ref().and_then(|i| i.local_ipv4.clone());
    // Apps such as Tailscale open many ports to one place; those share a row.
    let mut groups: Vec<(&net4nalyzer_devices::portmap::PortMapping, Vec<u16>)> = Vec::new();
    for m in &r.mappings {
        match groups.iter_mut().find(|(g, _)| {
            g.protocol == m.protocol
                && g.internal_client == m.internal_client
                && g.internal_port == m.internal_port
                && g.description == m.description
                && g.enabled == m.enabled
                && g.remote_host == m.remote_host
        }) {
            Some((_, ports)) => ports.push(m.external_port),
            None => groups.push((m, vec![m.external_port])),
        }
    }
    let rows: Vec<Vec<El>> = groups
        .into_iter()
        .map(|(m, ports)| {
            let device = if me.as_deref() == Some(m.internal_client.as_str()) {
                Some("この Mac".to_owned())
            } else {
                name_of(&m.internal_client)
            };
            let is_new = st.new_keys.contains(&m.key());
            let ext = match ports.len() {
                1 => ports[0].to_string(),
                n => format!("{} 他 {} 件", ports[0], n - 1),
            };
            let lease_text = if !m.enabled {
                "無効".to_owned()
            } else if ports.len() > 1 {
                let min = r
                    .mappings
                    .iter()
                    .filter(|x| {
                        x.internal_client == m.internal_client && x.description == m.description
                    })
                    .map(|x| x.lease_secs)
                    .min()
                    .unwrap_or(0);
                format!("{}〜", lease(min))
            } else {
                lease(m.lease_secs)
            };
            let mut name = row().gap(6.0).center_y().min_w(0.0);
            if is_new {
                name = name.child(badge("新規", p.warn, rune::Color::WHITE));
            }
            if let Some(service) = m.risky() {
                name = name.child(badge(service, p.bad, rune::Color::WHITE));
            }
            name = name.child(
                label(
                    if m.description.is_empty() {
                        "（説明なし）".to_owned()
                    } else {
                        m.description.clone()
                    },
                    theme::BODY,
                    if m.enabled { p.text } else { p.tertiary },
                )
                .truncate(),
            );
            vec![
                cell_num(p, ext),
                cell_dim(p, m.protocol.clone()),
                col()
                    .min_w(0.0)
                    .child(label(
                        format!("{}:{}", m.internal_client, m.internal_port),
                        theme::NUM,
                        p.text,
                    ))
                    .child(match device {
                        Some(d) => label(d, theme::CAPTION, p.secondary).truncate(),
                        None => label("LAN 一覧にない機器", theme::CAPTION, p.tertiary),
                    }),
                name,
                cell_dim(
                    p,
                    if m.remote_host.is_empty() {
                        "すべて".to_owned()
                    } else {
                        m.remote_host.clone()
                    },
                ),
                cell_dim(p, lease_text),
            ]
        })
        .collect();
    drop(book);

    let mut router = card(p, Some("ルーター"))
        .child(kv(
            p,
            "機器",
            r.upnp
                .as_ref()
                .map(|g| {
                    [g.name.clone(), g.model.clone()]
                        .into_iter()
                        .flatten()
                        .collect::<Vec<_>>()
                        .join(" · ")
                })
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| ext_label(r.gateway.as_deref())),
        ))
        .child(kv(
            p,
            "UPnP IGD",
            match (&r.upnp, &r.upnp_error) {
                (Some(g), None) => {
                    g.service.rsplit(':').nth(1).unwrap_or("有効").to_owned() + " (有効)"
                }
                (_, Some(e)) => e.clone(),
                (None, None) => "—".into(),
            },
        ))
        .child(kv(
            p,
            "NAT-PMP",
            match (&r.natpmp, &r.natpmp_error) {
                (Some(n), _) => format!(
                    "有効 · 外部 {} · 稼働 {}",
                    n.external_ip,
                    format::duration(f64::from(n.epoch))
                ),
                (None, Some(e)) => e.clone(),
                _ => "—".into(),
            },
        ))
        .child(kv(p, "PCP", if r.pcp { "有効" } else { "応答なし" }))
        .child(kv(p, "最終確認", format::time_of_day(r.at)));
    if r.upnp.is_some() && r.upnp_error.is_none() {
        router = router.child(para(
            "UPnP が有効なルーターでは、LAN 内の機器やアプリが確認なしにポートを開けられます。使っていなければルーターの設定で UPnP を無効にすると安全です。",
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
                "外部 IP アドレス",
                ext_label(r.external()),
                Some(if r.external_ip.is_some() {
                    "ルーターの UPnP より".to_owned()
                } else if r.natpmp.is_some() {
                    "NAT-PMP より".to_owned()
                } else if r.upnp.is_some() {
                    "ルーターが外部アドレスを報告しません (MAP-E・DS-Lite など)".to_owned()
                } else {
                    "取得できません".to_owned()
                }),
                p.accent,
            ),
            stat_tile(
                p,
                "開放中のポート",
                active.to_string(),
                Some(format!("全 {} 件の転送設定", r.mappings.len())),
                if active > 0 { p.warn } else { p.good },
            ),
            stat_tile(
                p,
                "注意が必要なポート",
                risky.to_string(),
                Some("SSH・RDP・SMB・VNC など".to_owned()),
                if risky > 0 { p.bad } else { p.good },
            ),
        ]))
        .child(
            card(p, Some("ポートマッピング (UPnP)"))
                .child(
                    row()
                        .w_full()
                        .center_y()
                        .child(label(
                            "ルーターがインターネットから LAN 内の機器へ転送しているポートです。新しいものはセキュリティログに記録し通知します。",
                            theme::CAPTION,
                            p.secondary,
                        ).grow(1.0))
                        .child(refresh),
                )
                .child(if rows.is_empty() {
                    para(
                        if r.upnp_error.is_some() {
                            "UPnP で一覧を取得できませんでした。"
                        } else {
                            "開放されているポートはありません。"
                        },
                        theme::BODY,
                        p.secondary,
                    )
                } else {
                    table(
                        p,
                        &[
                            column_right("外部ポート", 130.0),
                            column("種類", 50.0),
                            column("転送先", 190.0),
                            column_rest("説明"),
                            column("接続元", 80.0),
                            column("期限", 90.0),
                        ],
                        rows,
                    )
                }),
        )
        .child(router)
}
