//! Devices on the local networks: scan, the remembered list, and one device's details and
//! on-request inspection (ports, banners, TLS, ping series).

use net4nalyzer_common::{format, store};
use net4nalyzer_devices::{DeviceBook, DeviceInspection, LanDevice, mac, service_label};
use rune::{El, col, row, spacer};

use crate::theme::{self, Palette};
use crate::widgets::*;
use crate::{Command, Ui};

fn status_cell(p: &Palette, book: &DeviceBook, d: &LanDevice) -> El {
    if d.is_this_device {
        return badge("この Mac", p.accent.alpha(0.18), p.accent);
    }
    let mut r = row().gap(4.0).center_y();
    if !d.is_online {
        r = r.child(label("オフライン", theme::CAPTION, p.tertiary));
    } else if book.is_new(d) {
        r = r.child(badge("新規", p.warn.alpha(0.22), p.warn));
    }
    if d.is_trusted() {
        r = r.child(badge("信頼", p.good.alpha(0.18), p.good));
    } else if d.is_online {
        r = r.child(badge("未確認", p.warn.alpha(0.18), p.warn));
    }
    r
}

fn select(ip: String) -> impl Fn(&mut Ui, &mut rune::Tx) + 'static {
    move |s: &mut Ui, _| {
        if s.view.selected_device.as_deref() == Some(ip.as_str()) {
            s.view.selected_device = None;
        } else {
            let nickname = s
                .devices
                .book()
                .device(&ip)
                .and_then(|d| d.nickname.clone())
                .unwrap_or_default();
            s.view.rename = rune::TextEdit::new(nickname);
            s.view.renaming = false;
            s.view.selected_device = Some(ip.clone());
        }
    }
}

pub fn view(s: &Ui, p: &Palette) -> El {
    let book = s.devices.book();
    let last = book.last_scan();
    let untrusted = book.untrusted_online().len();
    let head = tiles([
        stat_tile(
            p,
            "オンライン",
            format!("{} 台", book.online_count()),
            Some(format!("記憶している機器 {} 台", book.devices().len())),
            p.accent,
        ),
        stat_tile(
            p,
            "最終スキャン",
            last.map_or("—".into(), format::time_of_day),
            Some(
                book.subnet_description()
                    .map(str::to_owned)
                    .unwrap_or_else(|| "まだスキャンしていません".into()),
            ),
            p.secondary,
        ),
        stat_tile(
            p,
            "未確認の機器",
            if last.is_none() {
                "—".into()
            } else {
                format!("{untrusted} 台")
            },
            Some("「信頼する」にしていないオンラインの機器".into()),
            if untrusted == 0 { p.good } else { p.warn },
        ),
    ]);

    let scanning = s.devices.scanning;
    let mut controls = row().w_full().gap(12.0).center_y().child(button(
        p,
        "scan",
        if scanning {
            "スキャン中…"
        } else {
            "スキャン"
        },
        true,
        !scanning,
        |s: &mut Ui, _| {
            s.devices.scanning = true;
            s.devices.error = None;
            s.send(Command::ScanDevices);
        },
    ));
    if let Some((text, _)) = &s.devices.progress {
        controls = controls.child(label(text, theme::CAPTION, p.secondary));
    }
    controls = controls
        .child(spacer())
        .child(toggle(
            p,
            "auto-rescan",
            "2分ごとに自動スキャン",
            book.auto_rescan(),
            |s: &mut Ui, _| {
                let on = !s.devices.book().auto_rescan();
                s.devices.book().set_auto_rescan(on);
                s.send(Command::SetAutoRescan(on));
            },
        ))
        .child(toggle(
            p,
            "show-offline",
            "オフラインも表示",
            s.view.show_offline,
            |s: &mut Ui, _| s.view.show_offline = !s.view.show_offline,
        ))
        .child(toggle(
            p,
            "untrusted-only",
            "未確認のみ",
            s.view.untrusted_only,
            |s: &mut Ui, _| s.view.untrusted_only = !s.view.untrusted_only,
        ))
        .child(button(
            p,
            "export-devices",
            "CSV 書き出し",
            false,
            !book.devices().is_empty(),
            |s: &mut Ui, tx| {
                let csv = net4nalyzer_devices::csv::make(s.devices.book().devices());
                crate::save_csv(
                    tx,
                    net4nalyzer_devices::csv::file_name(store::now()),
                    csv,
                    |s| &mut s.devices.message,
                );
            },
        ));

    let mut page = col().w_full().gap(16.0).child(head).child(controls);
    if let Some(err) = &s.devices.error {
        page = page.child(para(err, theme::BODY, p.bad));
    }
    if let Some(msg) = &s.devices.message {
        page = page.child(para(msg, theme::BODY, p.accent));
    }
    if let Some(note) = book.note() {
        page = page.child(para(note, theme::CAPTION, p.secondary));
    }
    if !book.spoof_warnings().is_empty() {
        let mut c = card(p, Some("ARP スプーフィング（なりすまし）の疑い"));
        for w in book.spoof_warnings() {
            c = c.child(para(w, theme::BODY, p.bad));
        }
        page = page.child(c);
    }

    // Network filter: all, or one attached network.
    let nets = book.scanned_networks().to_vec();
    let mut names = vec![format!("すべて ({})", book.online_count())];
    for n in &nets {
        let count = book
            .devices()
            .iter()
            .filter(|d| d.is_online && d.interface.as_deref() == Some(n.interface.as_str()))
            .count();
        names.push(format!("{} {} ({count})", n.label(), n.cidr()));
    }
    let filter = s.view.device_filter.min(nets.len());
    let iface = (filter > 0).then(|| nets[filter - 1].interface.clone());

    let query = s.view.device_search.text.trim().to_lowercase();
    let mut list: Vec<&LanDevice> = book
        .devices()
        .iter()
        .filter(|d| s.view.show_offline || d.is_online)
        .filter(|d| !s.view.untrusted_only || (!d.is_trusted() && !d.is_this_device))
        .filter(|d| iface.is_none() || d.interface == iface)
        .filter(|d| {
            query.is_empty()
                || [
                    d.display_name(),
                    d.ip.clone(),
                    d.mac.clone().unwrap_or_default(),
                    d.vendor.clone().unwrap_or_default(),
                ]
                .iter()
                .any(|f| f.to_lowercase().contains(&query))
        })
        .collect();
    list.sort_by_key(|d| d.ip_sort_key());

    let columns = [
        column_rest("デバイス"),
        column("IP アドレス", 120.0),
        column("MAC アドレス", 140.0),
        column("メーカー", 140.0),
        column_right("応答", 70.0),
        column("状態", 120.0),
    ];
    let mut table_el = col()
        .w_full()
        .child(
            row()
                .w_full()
                .gap(10.0)
                .px(8.0)
                .pb(6.0)
                .children(columns.iter().map(|c| {
                    let l = label(c.title, theme::CAPTION, p.secondary);
                    match c.width {
                        Some(w) => row().w(w).child(l),
                        None => row().grow(1.0).min_w(0.0).child(l),
                    }
                })),
        );
    table_el = table_el.child(divider(p));
    if list.is_empty() {
        table_el = table_el.child(row().px(8.0).py(12.0).child(label(
            if last.is_none() && book.devices().is_empty() {
                "「スキャン」を押すと、このネットワークの機器を探します"
            } else {
                "条件に合う機器はありません"
            },
            theme::BODY,
            p.secondary,
        )));
    }
    for (i, d) in list.iter().enumerate() {
        let selected = s.view.selected_device.as_deref() == Some(d.ip.as_str());
        let name = col()
            .min_w(0.0)
            .child(
                label(
                    d.display_name(),
                    theme::BODY,
                    if d.is_online { p.text } else { p.secondary },
                )
                .truncate(),
            )
            .child(label(d.kind_label(), theme::CAPTION, p.tertiary).truncate());
        let mut r = table_row(
            p,
            &columns,
            vec![
                name,
                cell_num(p, &d.ip),
                cell_num(p, d.mac.clone().unwrap_or_else(|| "—".into())),
                cell_dim(p, d.vendor.clone().unwrap_or_else(|| "—".into())),
                label(format::ms(d.rtt), theme::NUM, p.latency(d.rtt)),
                status_cell(p, &book, d),
            ],
            i % 2 == 1,
            Some(select(d.ip.clone())),
        )
        .key(format!("device-{}", d.ip));
        if selected {
            r = r.fill(p.selected);
        }
        table_el = table_el.child(r);
    }

    let list_card = card(p, None)
        .child(
            row()
                .w_full()
                .gap(10.0)
                .center_y()
                .child(segmented(
                    p,
                    "net-filter",
                    &names.iter().map(String::as_str).collect::<Vec<_>>(),
                    filter,
                    |s: &mut Ui, i| s.view.device_filter = i,
                ))
                .child(spacer())
                .child(search_field(
                    p,
                    "device-search",
                    &s.view.device_search,
                    "名前・IP・MAC・メーカーで検索",
                    |s: &mut Ui| &mut s.view.device_search,
                )),
        )
        .child(table_el)
        .child(
            row()
                .w_full()
                .gap(4.0)
                .center_y()
                .child(label(
                    "行を選ぶと詳細・名前の変更・信頼・Wake on LAN・詳しい調査ができます。",
                    theme::CAPTION,
                    p.secondary,
                ))
                .child(spacer())
                .child(link_button(
                    p,
                    "trust-all",
                    "オンラインの機器をすべて信頼",
                    |s: &mut Ui, _| s.devices.book().trust_all_online(),
                ))
                .child(link_button(
                    p,
                    "forget-offline",
                    "オフラインの機器を削除",
                    |s: &mut Ui, _| s.devices.book().forget_offline(),
                )),
        );
    page = page.child(list_card);

    if let Some(d) = s
        .view
        .selected_device
        .as_deref()
        .and_then(|ip| book.device(ip))
    {
        page = page.child(detail(s, p, d));
        if let Some(i) = &d.inspection {
            page = page.child(inspection(p, d, i));
        }
    }
    page.child(para(
        "初回スキャン時に「ローカルネットワーク」へのアクセス許可を求められます。許可しないと他の機器が見つかりません。macOS が ARP を隠している場合、MAC アドレスは NetBIOS・AirPlay・IPv6 アドレス (EUI-64)・UPnP から分かる範囲で補います。iPhone などは「プライベート Wi-Fi アドレス」（ランダムな MAC）のため、メーカーが分からないことがあります。",
        theme::CAPTION,
        p.secondary,
    ))
}

fn detail(s: &Ui, p: &Palette, d: &LanDevice) -> El {
    let ip = d.ip.clone();
    let mut c = card(p, Some(&d.display_name()))
        .child(info_row(p, "種類", Some(d.kind_label().to_owned())))
        .child(info_row(p, "OS の推定", d.os_hint().map(str::to_owned)))
        .child(info_row(p, "モデル", d.model.clone()))
        .child(info_row(p, "Bonjour 名", d.bonjour_name.clone()))
        .child(info_row(p, "ホスト名", d.host_name.clone()))
        .child(info_row(p, "IP アドレス", Some(d.ip.clone())))
        .child(info_row(p, "ネットワーク", d.network_label.clone()))
        .child(info_row(
            p,
            "MAC アドレス",
            d.mac
                .as_ref()
                .map(|m| format!("{m}（{}）", d.mac_source.map_or("ARP", |s| s.label()))),
        ))
        .child(info_row(
            p,
            "MAC の種類",
            d.mac.as_deref().map(|m| mac::kind_label(m).to_owned()),
        ))
        .child(info_row(p, "メーカー", d.vendor.clone()));
    if !d.ipv6.is_empty() {
        c = c.child(info_row(p, "IPv6 アドレス", Some(d.ipv6.join("\n"))));
    }
    c = c
        .child(info_row(
            p,
            "初回検出",
            Some(format::timestamp(d.first_seen)),
        ))
        .child(info_row(
            p,
            "最終確認",
            Some(format::timestamp(d.last_seen)),
        ))
        .child(info_row(
            p,
            "信頼",
            Some(
                if d.is_this_device {
                    "この Mac"
                } else if d.is_trusted() {
                    "信頼済み"
                } else {
                    "未確認"
                }
                .into(),
            ),
        ));
    if !d.services.is_empty() {
        c = c.child(para(
            format!(
                "公開サービス: {}",
                d.services
                    .iter()
                    .map(|x| service_label(x))
                    .collect::<Vec<_>>()
                    .join("、")
            ),
            theme::CAPTION,
            p.secondary,
        ));
    }
    let clues = d.clues();
    if !clues.is_empty() {
        c = c
            .child(label("識別の手がかり", theme::HEADLINE, p.secondary))
            .child(col().gap(2.0).children(clues.into_iter().map(|cl| {
                rune::text(format!("・{cl}"))
                    .font(theme::CAPTION)
                    .color(p.text)
                    .selectable(true)
                    .wrap()
            })));
    }

    // Name.
    let rename = row()
        .w_full()
        .gap(8.0)
        .center_y()
        .child(label("名前", theme::BODY, p.secondary).w(60.0))
        .child(search_field(
            p,
            "rename",
            &s.view.rename,
            "この機器の名前（空欄で自動）",
            |s: &mut Ui| &mut s.view.rename,
        ))
        .child(button(p, "rename-save", "保存", false, true, {
            let ip = ip.clone();
            move |s: &mut Ui, _| {
                let name = s.view.rename.text.trim().to_owned();
                s.devices.book().rename(&ip, &name);
            }
        }));
    c = c.child(divider(p)).child(rename);

    // Actions.
    let inspecting = s.devices.inspecting.contains(&d.ip);
    let mut actions = row().w_full().gap(8.0).center_y().flex_wrap();
    if !d.is_this_device {
        let trusted = d.is_trusted();
        let ipc = ip.clone();
        actions = actions.child(button(
            p,
            "trust",
            if trusted {
                "信頼を取り消す"
            } else {
                "信頼する（自分の機器）"
            },
            !trusted,
            true,
            move |s: &mut Ui, _| s.devices.book().set_trusted(&ipc, !trusted),
        ));
    }
    let ipc = ip.clone();
    actions = actions.child(button(
        p,
        "inspect",
        if inspecting {
            "調査中…"
        } else {
            "詳しく調べる"
        },
        false,
        !inspecting,
        move |s: &mut Ui, _| {
            s.devices.inspecting.insert(ipc.clone());
            s.send(Command::InspectDevice(ipc.clone()));
        },
    ));
    if d.mac.is_some() && !d.is_this_device {
        let ipc = ip.clone();
        actions = actions.child(button(
            p,
            "wake",
            "Wake on LAN",
            false,
            true,
            move |s: &mut Ui, _| s.send(Command::WakeDevice(ipc.clone())),
        ));
    }
    let ipc = ip.clone();
    actions = actions.child(button(
        p,
        "copy-ip",
        "IP をコピー",
        false,
        true,
        move |_: &mut Ui, tx| tx.copy(ipc.clone()),
    ));
    if let Some(m) = d.mac.clone() {
        actions = actions.child(button(
            p,
            "copy-mac",
            "MAC をコピー",
            false,
            true,
            move |_: &mut Ui, tx| tx.copy(m.clone()),
        ));
    }
    actions = actions.child(spacer()).child(link_button(
        p,
        "forget",
        "一覧から削除",
        move |s: &mut Ui, _| {
            s.devices.book().forget(&ip);
            s.view.selected_device = None;
        },
    ));
    c.child(actions)
}

fn inspection(p: &Palette, d: &LanDevice, i: &DeviceInspection) -> El {
    let mut c = card(p, Some("詳しい調査の結果")).child(label(
        format!(
            "{} に調査 · {} ポート中 {} 個が開いています",
            format::timestamp(i.date),
            i.checked_port_count,
            i.ports.len()
        ),
        theme::CAPTION,
        p.secondary,
    ));
    if d.is_this_device {
        c = c.child(label(
            "この Mac の待ち受けポートは「接続・待ち受け」で確認できます",
            theme::CAPTION,
            p.secondary,
        ));
    }
    if let Some(ping) = &i.ping {
        c = c.child(info_row(
            p,
            "応答時間（ping 10 回）",
            Some(if ping.received == 0 {
                "応答なし（ping に答えない機器です）".into()
            } else {
                format!(
                    "平均 {} · 最小 {} · 最大 {} · ゆらぎ {} · ロス {:.0}%",
                    format::ms(Some(ping.avg)),
                    format::ms(Some(ping.min)),
                    format::ms(Some(ping.max)),
                    format::ms(Some(ping.jitter)),
                    ping.loss()
                )
            }),
        ));
    }
    if let Some(t) = &i.web_title {
        c = c.child(info_row(p, "Web ページ", Some(t.clone())));
    }
    if let Some(cert) = &i.tls {
        let days = cert.days_left(store::now());
        let validity = match days {
            Some(n) if n < 0 => {
                format!("期限切れ（{}）", cert.not_after.clone().unwrap_or_default())
            }
            Some(n) => format!(
                "あと {n} 日（{}）",
                cert.not_after.clone().unwrap_or_default()
            ),
            None => cert.not_after.clone().unwrap_or_else(|| "—".into()),
        };
        c = c
            .child(info_row(p, "TLS 証明書", Some(cert.short_name())))
            .child(info_row(
                p,
                "発行者",
                Some(if cert.is_self_signed() {
                    format!("{}（自己署名）", cert.issuer)
                } else {
                    cert.issuer.clone()
                }),
            ))
            .child(info_row(p, "有効期限", Some(validity)));
    } else if let Some(t) = &i.tls_name {
        c = c.child(info_row(p, "TLS 証明書", Some(t.clone())));
    }
    let warnings = i.warnings();
    if !warnings.is_empty() {
        let mut w = col()
            .gap(4.0)
            .child(label("注意が必要なポート", theme::HEADLINE, p.warn));
        for (port, service, risk) in warnings {
            w = w.child(para(
                format!("{port} {service}: {risk}"),
                theme::BODY,
                p.text,
            ));
        }
        c = c.child(w);
    }
    if i.ports.is_empty() {
        c = c.child(label(
            "調べたポートはすべて閉じていました。",
            theme::CAPTION,
            p.secondary,
        ));
    } else {
        c = c.child(table(
            p,
            &[
                column_right("ポート", 70.0),
                column("サービス", 170.0),
                column_rest("応答・バージョン"),
            ],
            i.ports
                .iter()
                .map(|port| {
                    vec![
                        label(
                            port.port.to_string(),
                            theme::NUM,
                            if port.risk.is_some() { p.warn } else { p.text },
                        ),
                        cell_text(p, &port.service),
                        label(
                            port.banner.clone().unwrap_or_else(|| "—".into()),
                            theme::MONO,
                            p.secondary,
                        )
                        .truncate(),
                    ]
                })
                .collect(),
        ));
    }
    c
}
