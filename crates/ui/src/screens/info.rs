//! Addresses, DNS, and per network the DHCP lease and the IPv6 router advertisement.

use net4nalyzer_common::{format, store};
use rune::{El, col, row, spacer};

use super::connection_type;
use crate::theme::{self, Palette};
use crate::widgets::*;
use crate::{Command, Ui};

fn dhcp_state(s: &str) -> String {
    match s {
        "BOUND" => "取得済み",
        "RENEW" => "更新中",
        "REBIND" => "再取得中",
        "INIT" => "取得中",
        "SELECT" => "サーバー選択中",
        "REQUEST" => "要求中",
        "INFORM" => "情報のみ",
        other => other,
    }
    .to_owned()
}

fn ra_flags(f: &str) -> String {
    f.split(' ')
        .map(|w| match w {
            "managed" => "M（アドレスは DHCPv6）".to_owned(),
            "other" => "O（DNS などは DHCPv6）".to_owned(),
            w => w.to_owned(),
        })
        .collect::<Vec<_>>()
        .join(", ")
}

fn method_ja(label: Option<String>) -> Option<String> {
    label.map(|l| {
        l.replace("DHCP (automatic)", "DHCP（自動）")
            .replace(
                "Link-local only (no DHCP reply)",
                "リンクローカルのみ（DHCP の応答なし）",
            )
            .replace("Link-local only", "リンクローカルのみ")
            .replace("Automatic (SLAAC)", "自動（SLAAC）")
            .replace("stateless", "ステートレス")
            .replace("Manual", "手動")
    })
}

fn expiry(at: f64) -> String {
    let left = at - store::now();
    if left > 0.0 {
        format!(
            "{}（残り {}）",
            format::timestamp(at),
            format::duration(left)
        )
    } else {
        format!("{}（期限切れ）", format::timestamp(at))
    }
}

pub fn view(s: &Ui, p: &Palette) -> El {
    let Some(i) = &s.info else {
        return para("読み込み中…", theme::BODY, p.secondary);
    };
    let ip = s.public_ip.as_ref();
    let mut page = col().w_full().gap(16.0).child(
        row()
            .w_full()
            .gap(12.0)
            .items_start()
            .child(
                card(p, Some("接続"))
                    .grow(1.0)
                    .child(info_row(
                        p,
                        "状態",
                        Some(
                            if i.is_connected {
                                "接続中"
                            } else {
                                "オフライン"
                            }
                            .into(),
                        ),
                    ))
                    .child(info_row(p, "種類", Some(connection_type(i).into())))
                    .child(info_row(p, "インターフェース", i.primary_interface.clone()))
                    .child(info_row(p, "MTU", i.mtu.map(|m| m.to_string())))
                    .child(info_row(
                        p,
                        "MAC アドレス",
                        i.mac_address.clone().or_else(|| {
                            i.mac_masked
                                .then(|| "非公開（macOS が隠しています）".into())
                        }),
                    )),
            )
            .child(
                card(p, Some("アドレス"))
                    .grow(1.0)
                    .child(info_row(p, "ローカル IPv4", i.local_ipv4.clone()))
                    .child(info_row(p, "サブネットマスク", i.netmask.clone()))
                    .child(info_row(p, "ローカル IPv6", i.local_ipv6.clone()))
                    .child(info_row(p, "ゲートウェイ", i.gateway.clone()))
                    .child(info_row(
                        p,
                        "グローバル IPv4",
                        ip.and_then(|ip| ip.v4.clone()),
                    ))
                    .child(info_row(
                        p,
                        "グローバル IPv6",
                        ip.and_then(|ip| ip.v6.clone()),
                    )),
            ),
    );
    let mut dns = card(p, Some("DNS サーバー"));
    if i.dns_servers.is_empty() {
        dns = dns.child(label("—", theme::BODY, p.secondary));
    }
    for (n, server) in i.dns_servers.iter().enumerate() {
        dns = dns.child(info_row(p, &format!("DNS {}", n + 1), Some(server.clone())));
    }
    page = page.child(dns);
    if !i.local_networks.is_empty() {
        page = page.child(
            card(p, Some("接続中のネットワーク")).child(table(
                p,
                &[
                    column_rest("ネットワーク"),
                    column("アドレス", 150.0),
                    column("範囲", 150.0),
                    column("ゲートウェイ", 140.0),
                ],
                i.local_networks
                    .iter()
                    .map(|n| {
                        vec![
                            cell_text(p, n.label().replace("Wired", "有線")),
                            cell_num(p, &n.ip),
                            cell_num(p, n.cidr()),
                            cell_num(p, n.gateway.clone().unwrap_or_else(|| "—".into())),
                        ]
                    })
                    .collect(),
            )),
        );
    }
    for c in &i.address_configs {
        let mut d = card(
            p,
            Some(&format!("DHCP · {}", c.label.replace("Wired", "有線"))),
        )
        .child(info_row(p, "取得方法", method_ja(c.method_label())))
        .child(info_row(p, "状態", c.dhcp_state.as_deref().map(dhcp_state)))
        .child(info_row(p, "DHCP サーバー", c.dhcp_server.clone()))
        .child(info_row(
            p,
            "リース期間",
            c.lease_seconds.map(|v| format::duration(v as f64)),
        ))
        .child(info_row(
            p,
            "取得日時",
            c.lease_start.map(format::timestamp),
        ))
        .child(info_row(p, "期限", c.lease_expiry.map(expiry)))
        .child(info_row(p, "サブネットマスク", c.subnet_mask.clone()))
        .child(info_row(
            p,
            "ルーター",
            c.router.as_ref().map(|r| {
                format!(
                    "{r}{}",
                    if c.router_arp_verified == Some(true) {
                        "（ARP 確認済み）"
                    } else {
                        ""
                    }
                )
            }),
        ))
        .child(info_row(
            p,
            "DNS（DHCP 配布）",
            (!c.dns_servers.is_empty()).then(|| c.dns_servers.join(", ")),
        ))
        .child(info_row(p, "この Mac の MAC", c.client_mac.clone()));
        if let Some(dn) = &c.domain_name {
            d = d.child(info_row(p, "ドメイン名", Some(dn.clone())));
        }
        for o in &c.other_options {
            d = d.child(info_row(
                p,
                &format!("{}（{}）", o.label, o.name),
                Some(o.value.clone()),
            ));
        }
        page = page.child(d);
        if c.has_ipv6_info() {
            let mac = c.router_mac().map(|m| match devices_vendor(m) {
                Some(v) => format!("{m}（{v}）"),
                None => m.to_owned(),
            });
            page = page.child(
                card(
                    p,
                    Some(&format!("IPv6 · {}", c.label.replace("Wired", "有線"))),
                )
                .child(info_row(p, "取得方法", method_ja(c.v6_method_label())))
                .child(info_row(p, "ルーター", c.ra_router.clone()))
                .child(info_row(p, "ルーターの MAC", mac))
                .child(info_row(
                    p,
                    "ルーター広告の有効期間",
                    c.ra_lifetime.map(|v| format::duration(v as f64)),
                ))
                .child(info_row(p, "フラグ", c.ra_flags.as_deref().map(ra_flags)))
                .child(info_row(
                    p,
                    "プレフィックス",
                    (!c.prefixes.is_empty()).then(|| c.prefixes.join("\n")),
                ))
                .child(info_row(
                    p,
                    "DNS（IPv6）",
                    (!c.v6_dns.is_empty()).then(|| c.v6_dns.join("\n")),
                )),
            );
        }
    }
    page.child(
        row()
            .w_full()
            .gap(10.0)
            .center_y()
            .child(button(p, "info-refresh", "再取得", false, true, |s: &mut Ui, _| s.send(Command::RefreshInfo)))
            .child(spacer()),
    )
    .child(para(
        "グローバル IP は ipify.org に問い合わせて取得しています。DHCP と IPv6 の情報は `ipconfig getsummary` から読み取っています。ルーターの MAC はルーター広告 (RA) に含まれるもので、macOS が ARP を隠していても分かります。",
        theme::CAPTION,
        p.secondary,
    ))
}

fn devices_vendor(mac: &str) -> Option<String> {
    crate::vendor_of(mac)
}
