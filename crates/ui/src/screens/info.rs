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

fn ms(v: Option<f64>) -> Option<String> {
    Some(v.map_or("到達できません".to_owned(), |v| format!("{v:.0} ms")))
}

/// NAT type (STUN), CGNAT and the IPv6 test.
fn rogue_card(s: &Ui, p: &Palette) -> El {
    use net4nalyzer_traffic::rogue::Captive;
    let st = &s.rogue;
    let mut c = card(p, Some("キャプティブポータル・不正な DHCP / RA")).child(
        row()
            .w_full()
            .center_y()
            .child(
                label(
                    "DHCP の問い合わせ (DISCOVER・INFORM) を送って応答するサーバーを数え、IPv6 のルーター広告の送信元を記録します。30 分ごとに確認します。",
                    theme::CAPTION,
                    p.secondary,
                )
                .grow(1.0),
            )
            .child(button(
                p,
                "rogue-check",
                if st.running { "確認中…" } else { "再確認" },
                false,
                !st.running,
                |s: &mut Ui, _| s.send(Command::CheckRogue),
            )),
    );
    let Some(r) = &st.report else {
        return c.child(para("確認中…", theme::BODY, p.secondary));
    };
    let (captive, tint) = match &r.captive {
        Captive::Open => (
            "なし (そのままインターネットに出られます)".to_owned(),
            p.good,
        ),
        Captive::Portal { redirect } => (
            match redirect {
                Some(u) => format!("あり: ログインページ {u}"),
                None => "あり: ブラウザーでログインが必要です".to_owned(),
            },
            p.warn,
        ),
        Captive::Unknown(e) => (e.clone(), p.tertiary),
    };
    c = c.child(
        row()
            .w_full()
            .gap(8.0)
            .center_y()
            .child(label("キャプティブポータル", theme::BODY, p.secondary).w(180.0))
            .child(label(captive, theme::BODY, tint).truncate()),
    );
    for d in &r.dhcp {
        let (text, tint) = if d.rogue() {
            (
                format!(
                    "{} 台が応答 ⚠︎ {}",
                    d.servers.len(),
                    d.servers
                        .iter()
                        .map(|s| s.server.as_str())
                        .collect::<Vec<_>>()
                        .join(", ")
                ),
                p.bad,
            )
        } else if let Some(s) = d.servers.first() {
            (format!("1 台 ({}) · 正常", s.server), p.good)
        } else {
            (d.error.clone().unwrap_or_default(), p.tertiary)
        };
        c = c.child(
            row()
                .w_full()
                .gap(8.0)
                .center_y()
                .child(
                    label(
                        format!("DHCP サーバー ({})", d.interface),
                        theme::BODY,
                        p.secondary,
                    )
                    .w(180.0),
                )
                .child(label(text, theme::BODY, tint).truncate()),
        );
    }
    let mut by_iface: Vec<&str> = r.routers.iter().map(|x| x.interface.as_str()).collect();
    by_iface.dedup();
    for iface in by_iface {
        let list: Vec<_> = r.routers.iter().filter(|x| x.interface == iface).collect();
        let text = list
            .iter()
            .map(|x| match &x.mac {
                Some(m) => format!("{} ({m})", x.address),
                None => x.address.clone(),
            })
            .collect::<Vec<_>>()
            .join(", ");
        let tint = if list.len() > 1 { p.warn } else { p.text };
        c = c.child(
            row()
                .w_full()
                .gap(8.0)
                .center_y()
                .child(label(format!("RA の送信元 ({iface})"), theme::BODY, p.secondary).w(180.0))
                .child(label(text, theme::BODY, tint).truncate()),
        );
    }
    for n in &r.new_routers {
        c = c.child(para(
            format!(
                "新しいルーター: {} ({}){}",
                n.router.address,
                n.router.interface,
                n.previous_mac
                    .as_ref()
                    .map(|m| format!(" · 以前の MAC {m} と違います"))
                    .unwrap_or_default()
            ),
            theme::CAPTION,
            p.bad,
        ));
    }
    c.child(label(
        format!("確認 {}", format::time_of_day(r.at)),
        theme::CAPTION,
        p.tertiary,
    ))
}

fn nat_card(s: &Ui, p: &Palette) -> El {
    use net4nalyzer_traffic::nat::{self, Cgnat, NatType};
    let st = &s.nat;
    let mut c = card(p, Some("NAT と IPv6")).child(
        row()
            .w_full()
            .center_y()
            .child(label(
                "STUN でルーターの NAT の動作を、IPv6 のみ・IPv4 のみのサイトへの接続で IPv6 の状態を調べます。",
                theme::CAPTION,
                p.secondary,
            ).grow(1.0))
            .child(button(
                p,
                "nat-test",
                if st.running { "テスト中…" } else { "再テスト" },
                false,
                !st.running,
                |s: &mut Ui, _| s.send(Command::TestNat),
            )),
    );
    if let Some(r) = &st.nat {
        let tint = match r.nat_type {
            NatType::Symmetric | NatType::Blocked => p.warn,
            _ => p.good,
        };
        let public = r.public_ip();
        let pm = s.portmap.report.as_ref();
        let wan = pm
            .and_then(|r| r.external_ip.as_deref())
            .and_then(|w| w.parse().ok());
        let verdict = nat::cgnat(wan, public, pm.is_some_and(|r| r.wan_missing));
        let mapped = r
            .mapped
            .iter()
            .map(|(server, a)| format!("{} ({})", a, server.split(':').next().unwrap_or(server)))
            .collect::<Vec<_>>()
            .join(", ");
        c = c
            .child(
                row()
                    .w_full()
                    .center_y()
                    .child(label("NAT の種類", theme::BODY, p.secondary))
                    .child(spacer())
                    .child(badge(r.nat_type.label(), tint, rune::Color::WHITE)),
            )
            .child(para(r.nat_type.advice(), theme::CAPTION, p.secondary))
            .child(info_row(
                p,
                "外から見たアドレス",
                (!mapped.is_empty()).then_some(mapped),
            ))
            .child(info_row(
                p,
                "フィルタリング",
                Some(if r.filtering_tested {
                    "テスト済み (RFC 5780 対応サーバー)".to_owned()
                } else {
                    "未テスト (対応サーバーが応答せず、コーン型の細分は不明)".to_owned()
                }),
            ))
            .child(info_row(
                p,
                "CGNAT (キャリアグレード NAT)",
                Some(match &verdict {
                    Cgnat::Yes(_) => "あり".to_owned(),
                    Cgnat::No(_) => "なし".to_owned(),
                    Cgnat::Unknown => "不明 (ルーターの WAN アドレスを取得できません)".to_owned(),
                }),
            ));
        if let Cgnat::Yes(why) | Cgnat::No(why) = &verdict {
            c = c.child(para(why.clone(), theme::CAPTION, p.secondary));
        }
    }
    if let Some(v6) = &st.ipv6 {
        let (good, text) = v6.verdict();
        c = c
            .child(divider(p))
            .child(
                row()
                    .w_full()
                    .center_y()
                    .child(label("IPv6", theme::BODY, p.secondary))
                    .child(spacer())
                    .child(badge(
                        if !v6.has_global {
                            "IPv4 のみ"
                        } else if good {
                            "正常"
                        } else {
                            "問題あり"
                        },
                        if good { p.good } else { p.warn },
                        rune::Color::WHITE,
                    )),
            )
            .child(para(text, theme::CAPTION, p.secondary))
            .child(info_row(p, "IPv6 のみのサイトへの接続", ms(v6.v6_ms)))
            .child(info_row(p, "IPv4 のみのサイトへの接続", ms(v6.v4_ms)))
            .child(info_row(
                p,
                "優先されるのは",
                v6.prefers_v6
                    .map(|v6| if v6 { "IPv6" } else { "IPv4" }.to_owned()),
            ))
            .child(info_row(
                p,
                "経路 MTU (IPv4)",
                v6.mtu_v4.map(|m| {
                    format!(
                        "{m} バイト{}",
                        if v6.mtu_v4_source.as_deref() == Some("MSS") {
                            " (TCP MSS から推定)"
                        } else {
                            ""
                        }
                    ) + if m < 1500 {
                        " · トンネル方式 (PPPoE・MAP-E など) で小さくなっています"
                    } else {
                        ""
                    }
                }),
            ))
            .child(info_row(
                p,
                "経路 MTU (IPv6)",
                v6.mtu_v6.map(|m| format!("{m} バイト (TCP MSS から推定)")),
            ));
    } else if st.running {
        c = c.child(para(
            "IPv6 と経路 MTU をテストしています (10 秒ほど)…",
            theme::CAPTION,
            p.secondary,
        ));
    }
    c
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
    page = page.child(nat_card(s, p)).child(rogue_card(s, p));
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
