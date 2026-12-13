//! Nearby Wi-Fi networks, channel crowding per band and the recommended channel.

use net4nalyzer_common::format;
use net4nalyzer_traffic::wifi_scan::{self, Band, ChannelLoad, ScannedNetwork};
use rune::{Color, El, LineCap, Shape, canvas_with, col, row, spacer};

use crate::theme::{self, Palette};
use crate::widgets::*;
use crate::{Command, Ui};

/// The band and channel the Mac is connected on.
fn current(s: &Ui) -> Option<(Band, i32)> {
    let w = s.wifi.as_ref()?;
    let band = match w.band.as_deref()? {
        "2.4 GHz" => Band::Ghz2,
        "5 GHz" => Band::Ghz5,
        "6 GHz" => Band::Ghz6,
        _ => return None,
    };
    Some((band, w.channel?))
}

/// Bars of crowding per channel; the channel in use in the accent colour, the recommended one
/// in green. 6 GHz shows only channels that have something on them.
fn channel_chart(
    p: &Palette,
    loads: &[ChannelLoad],
    current: Option<i32>,
    best: i32,
    sparse: bool,
) -> El {
    let shown: Vec<&ChannelLoad> = if sparse {
        loads
            .iter()
            .filter(|l| l.networks > 0 || Some(l.channel) == current || l.channel == best)
            .collect()
    } else {
        loads.iter().collect()
    };
    let max = shown.iter().map(|l| l.score).fold(1.0, f64::max);
    let bars: Vec<(f32, Color)> = shown
        .iter()
        .map(|l| {
            let c = if Some(l.channel) == current {
                p.accent
            } else if l.channel == best {
                p.good
            } else {
                p.tertiary
            };
            ((l.score / max) as f32, c)
        })
        .collect();
    let grid = p.grid;
    let plot = canvas_with(move |[w, h], _| {
        let mut s = Shape::new().line([0.0, h - 1.0], [w, h - 1.0], 1.0, LineCap::Butt, grid);
        let n = bars.len().max(1) as f32;
        let slot = w / n;
        let bw = (slot * 0.7).clamp(2.0, 26.0);
        for (i, (f, c)) in bars.iter().enumerate() {
            let bh = (f * (h - 2.0)).max(1.0);
            s = s.rounded_rect(
                [i as f32 * slot + (slot - bw) / 2.0, h - 1.0 - bh, bw, bh],
                2.0,
                *c,
            );
        }
        s
    });
    let labels = row().w_full().children(shown.iter().map(|l| {
        row().grow(1.0).min_w(0.0).justify_center().child(label(
            l.channel.to_string(),
            theme::CAPTION,
            p.tertiary,
        ))
    }));
    col()
        .w_full()
        .gap(3.0)
        .child(plot.w_full().h(70.0))
        .child(labels)
}

fn network_rows(
    p: &Palette,
    list: &[ScannedNetwork],
    current: Option<(Band, i32)>,
    own: Option<&str>,
) -> Vec<Vec<El>> {
    let is_mine = wifi_scan::own_network(list, current, own);
    list.iter()
        .map(|n| {
            let mine = is_mine(n);
            let name = n.ssid.clone().unwrap_or_else(|| "(非表示)".into());
            let vendor = n
                .bssid
                .as_deref()
                .and_then(crate::vendor_of)
                .unwrap_or_default();
            let bars = net4nalyzer_traffic::wifi::bars_for_rssi(n.rssi);
            vec![
                if mine {
                    label(name, theme::HEADLINE, p.accent).truncate()
                } else if n.ssid.is_some() {
                    cell_text(p, name)
                } else {
                    cell_dim(p, name)
                },
                cell_dim(p, n.bssid.clone().unwrap_or_else(|| "—".into())),
                cell_dim(p, vendor),
                row()
                    .gap(6.0)
                    .center_y()
                    .child(signal_bars(p, bars))
                    .child(cell_num(p, format!("{} dBm", n.rssi))),
                cell_num(p, n.channel.to_string()),
                cell_dim(p, format!("{} · {} MHz", n.band.label(), n.width_mhz)),
                label(
                    n.security.clone(),
                    theme::BODY,
                    if matches!(n.security.as_str(), "なし" | "WEP" | "WPA") {
                        p.bad
                    } else {
                        p.secondary
                    },
                )
                .truncate(),
            ]
        })
        .collect()
}

pub fn view(s: &Ui, p: &Palette) -> El {
    let st = &s.wifi_scan;
    let header = row()
        .w_full()
        .gap(8.0)
        .center_y()
        .child(label(
            st.at.map_or("まだスキャンしていません".to_owned(), |t| {
                format!("最終スキャン {}", format::time_of_day(t))
            }),
            theme::CAPTION,
            p.secondary,
        ))
        .child(spacer())
        .child(button(
            p,
            "wifi-scan",
            if st.scanning {
                "スキャン中…"
            } else {
                "周囲をスキャン"
            },
            true,
            !st.scanning,
            |s: &mut Ui, _| {
                s.wifi_scan.scanning = true;
                s.send(Command::ScanWiFi);
            },
        ));
    let mut page = col().w_full().gap(16.0);
    let mut top = card(p, Some("周囲の Wi-Fi")).child(header);
    if let Some(e) = &st.error {
        top = top.child(para(e.clone(), theme::BODY, p.bad));
    }
    let Some(list) = &st.networks else {
        return page.child(top.child(para(
            "周囲のネットワークをスキャンして、チャンネルごとの混雑と推奨チャンネルを表示します。スキャン中の数秒間は通信が少し遅くなることがあります。",
            theme::CAPTION,
            p.secondary,
        )));
    };
    let cur = current(s);
    let own = s.wifi.as_ref().and_then(|w| w.ssid.clone());
    let hidden = list.iter().all(|n| n.ssid.is_none());
    top = top.child(label(
        format!("{} 個のネットワーク（基地局）が見つかりました", list.len()),
        theme::BODY,
        p.text,
    ));
    if hidden {
        top = top.child(para(
            "ネットワーク名と BSSID の表示には位置情報の許可が必要です（システム設定 › プライバシーとセキュリティ › 位置情報サービス）。チャンネルの混雑の分析は許可なしで行えます。",
            theme::CAPTION,
            p.secondary,
        ));
    }
    page = page.child(top);

    let recs = wifi_scan::recommend(list, cur, own.as_deref());
    let mut bands = card(p, Some("チャンネルの混雑と推奨チャンネル"));
    for r in &recs {
        let mine = wifi_scan::own_network(list, cur, own.as_deref());
        let loads = wifi_scan::loads(list, r.band, &mine);
        let current_ch = cur.filter(|c| c.0 == r.band).map(|c| c.1);
        let title = match current_ch {
            Some(c) => format!("{}（接続中: チャンネル {c}）", r.band.label()),
            None => r.band.label().to_owned(),
        };
        bands = bands
            .child(
                row()
                    .w_full()
                    .center_y()
                    .child(label(title, theme::HEADLINE, p.text))
                    .child(spacer())
                    .child(badge(
                        format!("推奨 {}", r.best.channel),
                        if r.should_move() { p.warn } else { p.good },
                        Color::WHITE,
                    )),
            )
            .child(channel_chart(
                p,
                &loads,
                current_ch,
                r.best.channel,
                r.band == Band::Ghz6,
            ))
            .child(para(r.reason(), theme::CAPTION, p.secondary));
    }
    bands = bands.child(
        row()
            .gap(14.0)
            .flex_wrap()
            .child(legend(p, p.accent, "接続中のチャンネル"))
            .child(legend(p, p.good, "推奨チャンネル"))
            .child(legend(
                p,
                p.tertiary,
                "混雑度（重なるネットワークを電波の強さで重み付け）",
            )),
    );
    page = page.child(bands);

    page.child(card(p, Some("ネットワーク一覧")).child(table(
        p,
        &[
            column_rest("ネットワーク名 (SSID)"),
            column("BSSID", 150.0),
            column("メーカー", 130.0),
            column("信号", 110.0),
            column_right("ch", 40.0),
            column("帯域", 120.0),
            column("セキュリティ", 100.0),
        ],
        network_rows(p, list, cur, own.as_deref()),
    )))
}
