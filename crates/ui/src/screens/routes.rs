//! Routing and neighbour tables, VPNs and tunnels (with what goes through them), and the
//! default-route changes seen while the app runs.

use net4nalyzer_common::format;
use net4nalyzer_traffic::routes::RoutingSnapshot;
use rune::{Color, El, col, row, spacer};

use crate::Ui;
use crate::theme::{self, Palette};
use crate::widgets::*;

fn default_text(s: &RoutingSnapshot, v6: bool) -> String {
    s.default_route(v6).map_or("なし".to_owned(), |d| d.gateway)
}

fn vpn_card(snap: &RoutingSnapshot, p: &Palette) -> El {
    let mut c = card(p, Some("VPN とトンネル"));
    if snap.vpns.is_empty() {
        c = c.child(para(
            "システム設定に VPN は登録されていません。",
            theme::CAPTION,
            p.secondary,
        ));
    }
    for v in &snap.vpns {
        let (text, tint) = match v.status.as_str() {
            "Connected" => ("接続中", p.good),
            "Connecting" => ("接続処理中", p.warn),
            "Disconnecting" => ("切断処理中", p.warn),
            _ => ("未接続", p.tertiary),
        };
        c = c.child(
            row()
                .w_full()
                .center_y()
                .gap(8.0)
                .child(label(v.name.clone(), theme::HEADLINE, p.text))
                .child(label(v.kind.clone(), theme::CAPTION, p.tertiary).truncate())
                .child(spacer())
                .child(badge(text, tint, Color::WHITE)),
        );
    }
    let active: Vec<_> = snap
        .tunnels
        .iter()
        .filter(|t| t.carries_traffic())
        .collect();
    let idle = snap.tunnels.len() - active.len();
    for t in active {
        let routes = snap.tunnel_routes(&t.name);
        let full = snap.full_tunnel(&t.name);
        let dests: Vec<String> = routes
            .iter()
            .filter(|r| !r.is_default() || full)
            .map(|r| r.destination.clone())
            .collect();
        c = c
            .child(divider(p))
            .child(
                row()
                    .w_full()
                    .center_y()
                    .gap(8.0)
                    .child(label(t.name.clone(), theme::HEADLINE, p.text))
                    .child(label(
                        format!(
                            "{}{}",
                            t.addresses.join(", "),
                            t.mtu.map(|m| format!(" · MTU {m}")).unwrap_or_default()
                        ),
                        theme::CAPTION,
                        p.secondary,
                    ).truncate())
                    .child(spacer())
                    .child(badge(
                        if full { "全通信がトンネル経由" } else { "スプリットトンネル" },
                        if full { p.accent } else { p.good },
                        Color::WHITE,
                    )),
            )
            .child(para(
                if full {
                    "デフォルトルートがこのトンネルを向いているため、インターネットへの通信はすべて VPN を通ります。".to_owned()
                } else if dests.is_empty() {
                    "このトンネルを通る経路はありません。".to_owned()
                } else {
                    format!(
                        "次の宛先だけがトンネルを通り、それ以外はふだんの回線から直接出ます: {}",
                        dests.join(", ")
                    )
                },
                theme::CAPTION,
                p.secondary,
            ));
    }
    if idle > 0 {
        c = c.child(para(
            format!(
                "ほかに {idle} 個のトンネルインターフェースがありますが、リンクローカルアドレスだけで通信には使われていません (macOS 自身のサービス用)。"
            ),
            theme::CAPTION,
            p.tertiary,
        ));
    }
    c
}

pub fn view(s: &Ui, p: &Palette) -> El {
    let st = &s.routes;
    let Some(snap) = &st.snapshot else {
        return para("読み込み中…", theme::BODY, p.secondary);
    };
    let connected = snap.vpns.iter().filter(|v| v.connected()).count();
    let q = st.query.text.trim().to_lowercase();
    let v6 = st.family == 1;
    let matches =
        |fields: &[&str]| q.is_empty() || fields.iter().any(|f| f.to_lowercase().contains(&q));

    let table_el = if st.table == 0 {
        let rows: Vec<Vec<El>> = snap
            .routes
            .iter()
            .filter(|r| r.v6 == v6)
            .filter(|r| matches(&[&r.destination, &r.gateway, &r.interface, &r.flags]))
            .map(|r| {
                let in_use = r.is_default() && !r.is_scoped();
                let tunnel = net4nalyzer_traffic::routes::is_tunnel(&r.interface);
                vec![
                    if in_use {
                        label(r.destination.clone(), theme::HEADLINE, p.accent)
                    } else {
                        cell_text(p, r.destination.clone())
                    },
                    cell_num(p, r.gateway.clone()),
                    label(
                        r.interface.clone(),
                        theme::BODY,
                        if tunnel { p.good } else { p.text },
                    ),
                    col()
                        .w_full()
                        .min_w(0.0)
                        .child(label(r.flags.clone(), theme::NUM, p.text))
                        .child(label(r.flag_words(), theme::CAPTION, p.tertiary).truncate()),
                ]
            })
            .collect();
        let n = rows.len();
        col()
            .w_full()
            .gap(8.0)
            .child(table(
                p,
                &[
                    column("宛先", 220.0),
                    column("ゲートウェイ", 220.0),
                    column("インターフェース", 110.0),
                    column_rest("フラグ"),
                ],
                rows,
            ))
            .child(label(
                format!("{n} 件 · 青: 使用中のデフォルトルート · 緑: トンネル経由"),
                theme::CAPTION,
                p.tertiary,
            ))
    } else {
        let rows: Vec<Vec<El>> = snap
            .neighbors
            .iter()
            .filter(|n| n.v6 == v6)
            .filter(|n| matches(&[&n.ip, n.mac.as_deref().unwrap_or(""), &n.interface]))
            .map(|n| {
                let vendor = n
                    .mac
                    .as_deref()
                    .and_then(crate::vendor_of)
                    .unwrap_or_default();
                vec![
                    cell_text(p, n.ip.clone()),
                    match &n.mac {
                        Some(m) => cell_num(p, m.clone()),
                        None => cell_dim(p, "未解決"),
                    },
                    cell_dim(p, vendor),
                    cell_dim(p, n.interface.clone()),
                    cell_dim(
                        p,
                        [
                            n.permanent.then_some("固定"),
                            n.router.then_some("ルーター"),
                            n.state.as_deref().map(|s| match s {
                                "R" => "到達可能",
                                "S" => "古い",
                                "D" => "確認待ち",
                                "P" => "確認中",
                                "I" => "未完了",
                                _ => "",
                            }),
                        ]
                        .into_iter()
                        .flatten()
                        .filter(|s| !s.is_empty())
                        .collect::<Vec<_>>()
                        .join("・"),
                    ),
                ]
            })
            .collect();
        let n = rows.len();
        col()
            .w_full()
            .gap(8.0)
            .child(table(
                p,
                &[
                    column_rest("IP アドレス"),
                    column("MAC アドレス", 160.0),
                    column("メーカー", 150.0),
                    column("インターフェース", 110.0),
                    column("状態", 130.0),
                ],
                rows,
            ))
            .child(label(
                if n == 0 && !v6 {
                    "0 件 (macOS がこの一覧を見せない場合があります)".to_owned()
                } else {
                    format!("{n} 件")
                },
                theme::CAPTION,
                p.tertiary,
            ))
    };

    let mut history = card(p, Some("デフォルトルートの変化"));
    if st.changes.is_empty() {
        history = history.child(para(
            "起動してから変化はありません。30 秒ごとに確認し、変化はセキュリティログにも記録します。",
            theme::CAPTION,
            p.secondary,
        ));
    }
    for c in st.changes.iter().rev().take(10) {
        history = history.child(
            row()
                .w_full()
                .gap(8.0)
                .center_y()
                .child(label(format::timestamp(c.at), theme::NUM, p.secondary))
                .child(
                    label(c.describe(), theme::BODY, p.text)
                        .truncate()
                        .grow(1.0),
                )
                .child(if c.suspicious {
                    badge("要確認", p.warn, Color::WHITE)
                } else {
                    rune::el()
                }),
        );
    }

    col()
        .w_full()
        .gap(16.0)
        .child(tiles([
            stat_tile(
                p,
                "IPv4 デフォルトルート",
                default_text(snap, false),
                snap.default_route(false).map(|d| d.interface),
                p.accent,
            ),
            stat_tile(
                p,
                "IPv6 デフォルトルート",
                default_text(snap, true),
                snap.default_route(true).map(|d| d.interface),
                p.accent,
            ),
            stat_tile(
                p,
                "VPN",
                if connected > 0 {
                    format!("{connected} 件接続中")
                } else {
                    "未接続".to_owned()
                },
                Some(format!("登録 {} 件", snap.vpns.len())),
                if connected > 0 { p.good } else { p.tertiary },
            ),
        ]))
        .child(vpn_card(snap, p))
        .child(history)
        .child(
            card(p, None)
                .child(
                    row()
                        .w_full()
                        .gap(8.0)
                        .center_y()
                        .flex_wrap()
                        .child(segmented(
                            p,
                            "routes-table",
                            &["ルーティングテーブル", "近隣テーブル (ARP/NDP)"],
                            st.table,
                            |s: &mut Ui, i| s.routes.table = i,
                        ))
                        .child(segmented(
                            p,
                            "routes-family",
                            &["IPv4", "IPv6"],
                            st.family,
                            |s: &mut Ui, i| s.routes.family = i,
                        ))
                        .child(spacer())
                        .child(search_field(
                            p,
                            "routes-search",
                            &st.query,
                            "絞り込み (宛先・IP・en0 など)",
                            |s: &mut Ui| &mut s.routes.query,
                        )),
                )
                .child(table_el),
        )
}
