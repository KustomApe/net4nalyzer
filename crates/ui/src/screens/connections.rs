//! Listening ports and live connections, refreshed every five seconds.

use net4nalyzer_common::format;
use net4nalyzer_security::connections::{Listener, NetConnection};
use net4nalyzer_security::scope::{AddressScope, remote_access_name, suspicious_name};
use net4nalyzer_security::signing::SigningStatus;
use rune::{El, col, row, spacer};

use crate::theme::{self, Palette};
use crate::widgets::*;
use crate::{Command, Ui};

const FILTERS: [&str; 4] = ["注意が必要なもの", "着信のみ", "インターネット", "すべて"];

fn signing_cell(p: &Palette, s: &SigningStatus) -> El {
    let color = match s {
        s if s.is_trustworthy() => p.secondary,
        SigningStatus::Unknown => p.secondary,
        SigningStatus::AdHoc => p.warn,
        _ => p.bad,
    };
    label(s.label(), theme::CAPTION, color).truncate()
}

fn matches(query: &str, fields: &[&str]) -> bool {
    query.is_empty() || fields.iter().any(|f| f.to_lowercase().contains(query))
}

fn notable(c: &NetConnection) -> bool {
    (c.inbound && c.scope() != AddressScope::Loopback)
        || c.is_suspicious_port()
        || (c.scope() == AddressScope::Internet
            && matches!(c.signing, SigningStatus::Unsigned | SigningStatus::Invalid))
}

pub fn view(s: &Ui, p: &Palette) -> El {
    let query = s.view.search.text.trim().to_lowercase();
    let Some(snap) = &s.connections else {
        return col()
            .gap(10.0)
            .child(para(
                if s.connections_enabled {
                    "nettop で読み込み中…"
                } else {
                    "監視はオフです"
                },
                theme::BODY,
                p.secondary,
            ))
            .child(toggle(
                p,
                "conn-enabled",
                "監視する",
                s.connections_enabled,
                |s: &mut Ui, _| {
                    s.connections_enabled = !s.connections_enabled;
                    s.send(Command::SetConnectionsEnabled(s.connections_enabled));
                },
            ));
    };
    let exposed: Vec<&Listener> = snap
        .exposed_listeners()
        .into_iter()
        .filter(|l| l.is_tcp())
        .collect();
    let mut exposed_ports: Vec<u16> = exposed.iter().map(|l| l.port).collect();
    exposed_ports.sort_unstable();
    exposed_ports.dedup();
    let mut remote: Vec<&str> = snap
        .remote_access_listeners()
        .iter()
        .filter_map(|l| remote_access_name(l.port))
        .collect();
    remote.sort_unstable();
    remote.dedup();
    let inbound = snap.inbound_connections();
    let from_internet = inbound
        .iter()
        .filter(|c| c.scope() == AddressScope::Internet)
        .count();
    let outbound: Vec<&NetConnection> = snap
        .connections
        .iter()
        .filter(|c| !c.inbound && c.scope() == AddressScope::Internet)
        .collect();
    let mut programs: Vec<&str> = outbound.iter().map(|c| c.process.as_str()).collect();
    programs.sort_unstable();
    programs.dedup();
    let own = std::process::id() as i32;
    let mut unsigned: Vec<&str> = snap
        .connections
        .iter()
        .filter(|c| {
            c.scope() == AddressScope::Internet
                && c.pid != own
                && !c.signing.is_trustworthy()
                && c.signing != SigningStatus::Unknown
        })
        .map(|c| c.process.as_str())
        .collect();
    unsigned.sort_unstable();
    unsigned.dedup();

    let head = tiles([
        stat_tile(
            p,
            "外部に公開中のポート",
            format!("{} 個", exposed_ports.len()),
            Some(if remote.is_empty() {
                "遠隔操作用のポートは閉じています".into()
            } else {
                format!("遠隔操作: {}", remote.join("、"))
            }),
            if remote.is_empty() { p.good } else { p.warn },
        ),
        stat_tile(
            p,
            "外部からの着信",
            format!("{} 件", inbound.len()),
            Some(format!("インターネットから {from_internet} 件")),
            if from_internet > 0 {
                p.bad
            } else if inbound.is_empty() {
                p.good
            } else {
                p.accent
            },
        ),
        stat_tile(
            p,
            "インターネットへの接続",
            format!("{} 件", outbound.len()),
            Some(format!("{} 個のプログラム", programs.len())),
            p.accent,
        ),
        stat_tile(
            p,
            "署名のない通信元",
            format!("{} 個", unsigned.len()),
            Some(if unsigned.is_empty() {
                "すべて署名済み".into()
            } else {
                unsigned
                    .iter()
                    .take(3)
                    .copied()
                    .collect::<Vec<_>>()
                    .join("、")
            }),
            if unsigned.is_empty() { p.good } else { p.warn },
        ),
    ]);

    let controls = row()
        .w_full()
        .gap(12.0)
        .center_y()
        .child(search_field(
            p,
            "conn-search",
            &s.view.search,
            "プロセス・IP・ポートで検索",
            |s: &mut Ui| &mut s.view.search,
        ))
        .child(spacer())
        .child(toggle(
            p,
            "conn-enabled",
            "監視する",
            s.connections_enabled,
            |s: &mut Ui, _| {
                s.connections_enabled = !s.connections_enabled;
                s.send(Command::SetConnectionsEnabled(s.connections_enabled));
            },
        ))
        .child(label(
            format!("更新: {}（5秒ごと）", format::time_of_day(snap.updated_at)),
            theme::CAPTION,
            p.secondary,
        ));

    let listeners: Vec<&Listener> = snap
        .listeners
        .iter()
        .filter(|l| s.view.listeners_all || l.is_exposed())
        .filter(|l| {
            matches(
                &query,
                &[
                    &l.process,
                    &l.port.to_string(),
                    l.service().unwrap_or(""),
                    l.path.as_deref().unwrap_or(""),
                ],
            )
        })
        .collect();
    let listen_card = card(p, Some("待ち受けポート"))
        .child(
            row()
                .w_full()
                .center_y()
                .child(segmented(p, "listen-filter", &["外部に公開中", "すべて"], usize::from(s.view.listeners_all), |s: &mut Ui, i| {
                    s.view.listeners_all = i == 1
                }))
                .child(spacer())
                .child(link_button(p, "listen-baseline", "現在の状態を基準にする", |s: &mut Ui, _| {
                    s.send(Command::ResetListenerBaseline)
                })),
        )
        .child(table(
            p,
            &[
                column_right("ポート", 60.0),
                column("種類", 50.0),
                column("サービス", 150.0),
                column_rest("プロセス"),
                column("受け付け範囲", 170.0),
                column("署名", 130.0),
            ],
            listeners
                .iter()
                .map(|l| {
                    let risky = l.is_exposed() && remote_access_name(l.port).is_some();
                    vec![
                        label(l.port.to_string(), theme::NUM, if risky { p.warn } else { p.text }),
                        cell_dim(p, l.proto.to_uppercase()),
                        cell_text(p, l.service().unwrap_or("—")),
                        cell_text(p, format!("{} ({})", l.process, l.pid)),
                        label(l.bind_label(), theme::BODY, if l.is_exposed() { p.text } else { p.secondary }).truncate(),
                        signing_cell(p, &l.signing),
                    ]
                })
                .collect(),
        ))
        .child(para(
            "「すべてのインターフェース」で待ち受けているポートには、同じネットワークの他の機器から接続できます（ファイアウォールで許可されている場合）。新しく開いたポートはセキュリティログに記録されます。",
            theme::CAPTION,
            p.secondary,
        ));

    let filter = s.view.connection_filter;
    let conns: Vec<&NetConnection> = snap
        .connections
        .iter()
        .filter(|c| match filter {
            0 => notable(c),
            1 => c.inbound && c.scope() != AddressScope::Loopback,
            2 => c.scope() == AddressScope::Internet,
            _ => true,
        })
        .filter(|c| {
            matches(
                &query,
                &[
                    &c.process,
                    &c.remote_address,
                    &c.remote_port.to_string(),
                    &c.local_port.to_string(),
                    snap.remote_name(&c.remote_address).unwrap_or(""),
                ],
            )
        })
        .take(400)
        .collect();
    let mut conn_card = card(p, Some("通信中の接続")).child(segmented(
        p,
        "conn-filter",
        &FILTERS,
        filter,
        |s: &mut Ui, i| s.view.connection_filter = i,
    ));
    if conns.is_empty() && filter == 0 {
        conn_card = conn_card.child(row().w_full().h(80.0).center().child(label(
            "外部からの着信や、不審な通信はありません",
            theme::BODY,
            p.good,
        )));
    } else {
        conn_card = conn_card.child(table(
            p,
            &[
                column("方向", 50.0),
                column("プロセス", 150.0),
                column_rest("相手"),
                column("範囲", 90.0),
                column("サービス", 110.0),
                column("状態", 70.0),
                column_right("受信 / 送信", 140.0),
                column("署名", 120.0),
            ],
            conns
                .iter()
                .map(|c| {
                    let dir_color = if c.inbound {
                        if c.scope() == AddressScope::Internet {
                            p.bad
                        } else {
                            p.warn
                        }
                    } else {
                        p.secondary
                    };
                    let peer = match snap
                        .remote_name(&c.remote_address)
                        .filter(|n| !n.is_empty())
                    {
                        Some(n) => col()
                            .min_w(0.0)
                            .child(cell_num(
                                p,
                                format!("{}:{}", c.remote_address, c.remote_port),
                            ))
                            .child(label(n, theme::CAPTION, p.secondary).truncate()),
                        None => cell_num(p, format!("{}:{}", c.remote_address, c.remote_port)),
                    };
                    let service = if c.is_suspicious_port() {
                        label(
                            suspicious_name(c.remote_port).unwrap_or("不審"),
                            theme::BODY,
                            p.warn,
                        )
                        .truncate()
                    } else {
                        cell_text(p, c.service().unwrap_or("—"))
                    };
                    vec![
                        label(
                            if c.inbound { "着信" } else { "発信" },
                            theme::CAPTION,
                            dir_color,
                        ),
                        cell_text(p, &c.process),
                        peer,
                        label(
                            c.scope().label(),
                            theme::CAPTION,
                            if c.scope() == AddressScope::Internet {
                                p.text
                            } else {
                                p.secondary
                            },
                        ),
                        service,
                        cell_dim(p, c.state_label()),
                        cell_num(
                            p,
                            format!(
                                "{} / {}",
                                format::bytes(c.bytes_in),
                                format::bytes(c.bytes_out)
                            ),
                        ),
                        signing_cell(p, &c.signing),
                    ]
                })
                .collect(),
        ));
    }
    conn_card = conn_card.child(para(
        "「着信」は他の機器からこの Mac に接続してきたものです。インターネットからの着信、署名のないプログラムの通信、ボットネットや Tor でよく使われるポートへの通信はセキュリティログに記録されます。",
        theme::CAPTION,
        p.secondary,
    ));

    col()
        .w_full()
        .gap(16.0)
        .child(head)
        .child(controls)
        .child(listen_card)
        .child(conn_card)
}
