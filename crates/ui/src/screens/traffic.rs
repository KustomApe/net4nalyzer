//! Bandwidth, speed test, latency, Wi-Fi and per-app traffic.

use net4nalyzer_common::format;
use net4nalyzer_traffic::speedtest::ResponsivenessLevel;
use net4nalyzer_traffic::wifi::SignalQuality;
use rune::{El, col, row, spacer};

use super::target_label;
use crate::theme::{self, Palette};
use crate::widgets::*;
use crate::{Command, Ui};

fn bits(bytes_per_second: f64) -> String {
    format::bitrate(bytes_per_second * 8.0)
}

fn rate_axis(v: f64) -> String {
    format::compact_byte_rate(v)
}

/// Download above the axis and upload below it, as in the Swift chart.
pub fn bandwidth_chart(s: &Ui, p: &Palette, height: f32) -> El {
    let history = s
        .bandwidth
        .as_ref()
        .map(|b| b.history.clone())
        .unwrap_or_default();
    line_chart(
        p,
        vec![
            Series {
                values: history.iter().map(|h| Some(h.download)).collect(),
                color: p.download,
                area: true,
                negative: false,
            },
            Series {
                values: history.iter().map(|h| Some(h.upload)).collect(),
                color: p.upload,
                area: true,
                negative: true,
            },
        ],
        net4nalyzer_traffic::bandwidth::HISTORY_LENGTH,
        10_000.0,
        rate_axis,
        height,
    )
}

pub fn bandwidth(s: &Ui, p: &Palette) -> El {
    let Some(b) = &s.bandwidth else {
        return para("計測を開始しています…", theme::BODY, p.secondary);
    };
    let mut options = vec!["すべて (en*)".to_owned()];
    options.extend(b.interfaces.iter().cloned());
    let selected = b
        .selected
        .as_ref()
        .and_then(|n| b.interfaces.iter().position(|i| i == n))
        .map_or(0, |i| i + 1);
    let names = b.interfaces.clone();
    let opts: Vec<&str> = options.iter().map(String::as_str).collect();
    let picker = segmented(p, "iface", &opts, selected, move |s: &mut Ui, i| {
        let pick = if i == 0 {
            None
        } else {
            names.get(i - 1).cloned()
        };
        s.send(Command::SelectInterface(pick));
    });
    let t = &b.totals_since_boot;
    col()
        .w_full()
        .gap(16.0)
        .child(row().w_full().child(picker.flex_wrap()))
        .child(tiles([
            stat_tile(
                p,
                "ダウンロード",
                bits(b.current.download),
                Some(format::byte_rate(b.current.download)),
                p.download,
            ),
            stat_tile(
                p,
                "アップロード",
                bits(b.current.upload),
                Some(format::byte_rate(b.current.upload)),
                p.upload,
            ),
            stat_tile(
                p,
                "平均（2分）",
                bits(b.average_download),
                Some(format!("↑ {}", bits(b.average_upload))),
                p.accent,
            ),
        ]))
        .child(
            card(p, Some("スループット"))
                .child(bandwidth_chart(s, p, 220.0))
                .child(
                    row()
                        .gap(14.0)
                        .child(legend(p, p.download, "ダウンロード"))
                        .child(legend(p, p.upload, "アップロード")),
                ),
        )
        .child(
            row()
                .w_full()
                .gap(12.0)
                .items_start()
                .child(
                    card(p, Some("このセッション"))
                        .grow(1.0)
                        .child(info_row(
                            p,
                            "受信量",
                            Some(format::bytes(b.session_downloaded)),
                        ))
                        .child(info_row(
                            p,
                            "送信量",
                            Some(format::bytes(b.session_uploaded)),
                        ))
                        .child(info_row(p, "ピーク受信", Some(bits(b.peak_download))))
                        .child(info_row(p, "ピーク送信", Some(bits(b.peak_upload)))),
                )
                .child(
                    card(p, Some("起動後の累計"))
                        .grow(1.0)
                        .child(info_row(
                            p,
                            "受信量",
                            Some(format::bytes(t.rx_bytes as f64)),
                        ))
                        .child(info_row(
                            p,
                            "送信量",
                            Some(format::bytes(t.tx_bytes as f64)),
                        ))
                        .child(info_row(
                            p,
                            "パケット (受/送)",
                            Some(format!("{} / {}", t.rx_packets, t.tx_packets)),
                        ))
                        .child(info_row(
                            p,
                            "エラー (受/送)",
                            Some(format!("{} / {}", t.rx_errors, t.tx_errors)),
                        )),
                ),
        )
        .child(
            card(p, Some("インターフェース別")).child(table(
                p,
                &[
                    column_rest("インターフェース"),
                    column_right("受信", 140.0),
                    column_right("送信", 140.0),
                ],
                b.per_interface
                    .iter()
                    .filter(|r| r.download > 0.0 || r.upload > 0.0 || r.name.starts_with("en"))
                    .map(|r| {
                        vec![
                            cell_text(p, &r.name),
                            cell_num(p, bits(r.download)),
                            cell_num(p, bits(r.upload)),
                        ]
                    })
                    .collect(),
            )),
        )
}

/// A log-scale fraction for the speed gauges: 1 Mbps … 10 Gbps → 0 … 1.
fn gauge_fraction(bps: Option<f64>) -> f64 {
    match bps {
        Some(v) if v > 0.0 => ((v.log10() - 6.0) / 4.0).clamp(0.0, 1.0),
        _ => 0.0,
    }
}

fn responsiveness_label(level: ResponsivenessLevel) -> &'static str {
    match level {
        ResponsivenessLevel::Low => "低い",
        ResponsivenessLevel::Medium => "普通",
        ResponsivenessLevel::High => "高い",
    }
}

pub fn speed_test(s: &Ui, p: &Palette) -> El {
    let last = s.speed.history.last();
    let running = s.speed.running;
    let mut page = col().w_full().gap(16.0).child(
        card(p, None)
            .child(
                row()
                    .w_full()
                    .justify_center()
                    .gap(60.0)
                    .child(gauge(
                        p,
                        "ダウンロード",
                        last.map_or("—".into(), |r| format::bitrate(r.download)),
                        gauge_fraction(last.map(|r| r.download)),
                        p.download,
                        running,
                    ))
                    .child(gauge(
                        p,
                        "アップロード",
                        last.map_or("—".into(), |r| format::bitrate(r.upload)),
                        gauge_fraction(last.map(|r| r.upload)),
                        p.upload,
                        running,
                    )),
            )
            .child(row().w_full().justify_center().gap(10.0).child(button(
                p,
                "speedtest-run",
                if running {
                    "測定中…（約20秒）"
                } else {
                    "速度を測定"
                },
                true,
                !running,
                |s: &mut Ui, _| {
                    s.speed.running = true;
                    s.speed.error = None;
                    s.send(Command::RunSpeedTest);
                },
            ))),
    );
    if let Some(err) = &s.speed.error {
        page = page.child(para(
            format!("測定に失敗しました: {err}"),
            theme::BODY,
            p.bad,
        ));
    }
    if let Some(r) = last {
        page = page.child(tiles([
            stat_tile(
                p,
                "アイドル時 RTT",
                format::ms(r.base_rtt),
                None,
                p.latency(r.base_rtt),
            ),
            stat_tile(
                p,
                "応答性 (RPM)",
                r.responsiveness.map_or("—".into(), |v| format!("{v:.0}")),
                r.responsiveness_level()
                    .map(|l| format!("応答性: {}", responsiveness_label(l))),
                p.accent,
            ),
            stat_tile(
                p,
                "測定に使った経路",
                r.interface.clone().unwrap_or_else(|| "—".into()),
                r.endpoint.clone(),
                p.secondary,
            ),
        ]));
    }
    let history: Vec<_> = s.speed.history.iter().rev().take(30).collect();
    let mut hist = card(p, Some("測定履歴"));
    if history.is_empty() {
        hist = hist.child(label(
            "測定するとここに履歴が表示されます",
            theme::BODY,
            p.secondary,
        ));
    } else {
        let chrono: Vec<f64> = history.iter().rev().map(|r| r.download / 1e6).collect();
        hist = hist
            .child(bar_chart(
                p,
                chrono,
                p.download,
                |v| format!("{v:.0} Mbps"),
                140.0,
            ))
            .child(table(
                p,
                &[
                    column("日時", 160.0),
                    column_right("下り", 120.0),
                    column_right("上り", 120.0),
                    column_right("RTT", 80.0),
                    column_right("RPM", 80.0),
                    column_rest("経路"),
                ],
                history
                    .iter()
                    .map(|r| {
                        vec![
                            cell_num(p, format::timestamp(r.date)),
                            cell_num(p, format::bitrate(r.download)),
                            cell_num(p, format::bitrate(r.upload)),
                            cell_num(p, format::ms(r.base_rtt)),
                            cell_num(
                                p,
                                r.responsiveness.map_or("—".into(), |v| format!("{v:.0}")),
                            ),
                            cell_dim(p, r.interface.clone().unwrap_or_default()),
                        ]
                    })
                    .collect(),
            ))
            .child(row().child(spacer()).child(link_button(
                p,
                "speed-clear",
                "履歴を消去",
                |s: &mut Ui, _| {
                    s.speed.history.clear();
                    s.send(Command::ClearSpeedHistory);
                },
            )));
    }
    page.child(hist).child(para(
        "速度テストには macOS 標準の networkQuality（Apple のサーバー）を使用しています。測定中は回線を使い切るため、ほかの通信が遅くなります。",
        theme::CAPTION,
        p.secondary,
    ))
}

const TARGET_COLORS: [&str; 4] = ["#34C759", "#338CFF", "#FF8C26", "#AF52DE"];

fn target_color(i: usize) -> rune::Color {
    rune::color::hex(TARGET_COLORS[i % TARGET_COLORS.len()]).unwrap_or(rune::Color::WHITE)
}

pub fn latency(s: &Ui, p: &Palette) -> El {
    let l = &s.latency;
    let now = l.points.iter().map(|pt| pt.time).fold(0.0, f64::max);
    // Two-second buckets over the last two minutes, one series per target.
    const SLOTS: usize = 60;
    let series: Vec<Series> = l
        .targets
        .iter()
        .enumerate()
        .map(|(i, t)| {
            let mut values = vec![None; SLOTS];
            for pt in l.points.iter().filter(|pt| pt.target == t.label) {
                let age = now - pt.time;
                if (0.0..120.0).contains(&age) {
                    let slot = SLOTS - 1 - (age / 2.0) as usize;
                    values[slot] = pt.rtt;
                }
            }
            Series {
                values,
                color: target_color(i),
                area: false,
                negative: false,
            }
        })
        .collect();
    let mut tiles_row = Vec::new();
    for (i, t) in l.targets.iter().enumerate() {
        let stats = l
            .stats
            .iter()
            .find(|(n, _)| n == &t.label)
            .map(|(_, st)| st);
        tiles_row.push(stat_tile(
            p,
            &format!("{}（{}）", target_label(&t.label), t.host),
            format::ms(stats.and_then(|st| st.last)),
            stats.map(|st| {
                format!(
                    "平均 {} · ロス {:.0}%",
                    format::ms(st.average),
                    st.loss_percent
                )
            }),
            target_color(i),
        ));
    }
    let legend_row = row().gap(14.0).children(
        l.targets
            .iter()
            .enumerate()
            .map(|(i, t)| legend(p, target_color(i), &target_label(&t.label))),
    );
    col()
        .w_full()
        .gap(16.0)
        .child(tiles(tiles_row))
        .child(
            card(p, Some("往復遅延（2秒ごと・直近2分）"))
                .child(line_chart(p, series, SLOTS, 20.0, |v| format!("{v:.0} ms"), 220.0))
                .child(legend_row)
                .child(label("線が途切れている所はタイムアウト（パケットロス）です。", theme::CAPTION, p.secondary)),
        )
        .child(
            card(p, Some("統計")).child(table(
                p,
                &[
                    column_rest("宛先"),
                    column_right("現在", 80.0),
                    column_right("平均", 80.0),
                    column_right("最小", 80.0),
                    column_right("最大", 80.0),
                    column_right("ジッター", 80.0),
                    column_right("ロス", 70.0),
                ],
                l.targets
                    .iter()
                    .filter_map(|t| {
                        let (_, st) = l.stats.iter().find(|(n, _)| n == &t.label)?;
                        Some(vec![
                            cell_text(p, format!("{}  {}", target_label(&t.label), t.host)),
                            label(format::ms(st.last), theme::NUM, p.latency(st.last)),
                            cell_num(p, format::ms(st.average)),
                            cell_num(p, format::ms(st.min)),
                            cell_num(p, format::ms(st.max)),
                            cell_num(p, format::ms(st.jitter)),
                            label(
                                format!("{:.0}%", st.loss_percent),
                                theme::NUM,
                                if st.loss_percent > 0.0 { p.bad } else { p.text },
                            ),
                        ])
                    })
                    .collect(),
            )),
        )
        .child(card(p, Some("目安")).child(para(
            "・〜30 ms：快適（オンラインゲーム・ビデオ会議向き）\n・30〜80 ms：普通\n・80 ms〜：遅延を感じやすい\n・ルーターまでの遅延が大きい場合は Wi-Fi など宅内の問題、外部だけ大きい場合は回線・プロバイダ側の問題の可能性があります。",
            theme::BODY,
            p.secondary,
        )))
}

fn quality_label(q: SignalQuality) -> &'static str {
    match q {
        SignalQuality::VeryWeak => "非常に弱い",
        SignalQuality::Weak => "弱い",
        SignalQuality::Fair => "普通",
        SignalQuality::Good => "良好",
        SignalQuality::VeryGood => "非常に良好",
    }
}

pub fn wifi(s: &Ui, p: &Palette) -> El {
    let Some(w) = &s.wifi else {
        return card(p, None)
            .child(label("Wi-Fi に接続していません", theme::HEADLINE, p.text))
            .child(label(
                "有線接続中、または Wi-Fi がオフです。",
                theme::BODY,
                p.secondary,
            ));
    };
    let dbm = |v: Option<i32>| v.map_or("—".to_owned(), |v| format!("{v} dBm"));
    let tint = match w.quality() {
        Some(SignalQuality::Good | SignalQuality::VeryGood) => p.good,
        Some(SignalQuality::Fair) => p.warn,
        Some(_) => p.bad,
        None => p.secondary,
    };
    let rssi: Vec<Option<f64>> = s
        .wifi_history
        .iter()
        .map(|h| h.rssi.map(f64::from))
        .collect();
    let noise: Vec<Option<f64>> = s
        .wifi_history
        .iter()
        .map(|h| h.noise.map(f64::from))
        .collect();
    // dBm are negative: chart how far above -100 dBm each reading is.
    let lift = |v: Vec<Option<f64>>| {
        v.into_iter()
            .map(|x| x.map(|x| (x + 100.0).max(0.0)))
            .collect()
    };
    col()
        .w_full()
        .gap(16.0)
        .child(tiles([
            stat_tile(
                p,
                "信号強度",
                dbm(w.rssi),
                w.quality().map(|q| quality_label(q).to_owned()),
                tint,
            ),
            stat_tile(
                p,
                "ノイズ",
                dbm(w.noise),
                w.snr().map(|v| format!("SN比 {v} dB")),
                p.secondary,
            ),
            stat_tile(
                p,
                "リンク速度",
                format!("{:.0} Mbps", w.tx_rate),
                w.phy_mode.clone(),
                p.accent,
            ),
        ]))
        .child(
            card(p, Some("信号とノイズの推移"))
                .child(line_chart(
                    p,
                    vec![
                        Series {
                            values: lift(rssi),
                            color: p.accent,
                            area: true,
                            negative: false,
                        },
                        Series {
                            values: lift(noise),
                            color: p.tertiary,
                            area: false,
                            negative: false,
                        },
                    ],
                    net4nalyzer_traffic::wifi::HISTORY_LENGTH,
                    60.0,
                    |v| format!("{:.0} dBm", v - 100.0),
                    180.0,
                ))
                .child(
                    row()
                        .gap(14.0)
                        .child(legend(p, p.accent, "信号 (RSSI)"))
                        .child(legend(p, p.tertiary, "ノイズ")),
                )
                .child(label(
                    "-67 dBm より強ければ、ビデオ通話も安定します。",
                    theme::CAPTION,
                    p.secondary,
                )),
        )
        .child(
            card(p, Some("詳細"))
                .child(
                    row()
                        .gap(8.0)
                        .center_y()
                        .child(label("電波", theme::BODY, p.secondary))
                        .child(signal_bars(p, w.bars().unwrap_or(0))),
                )
                .child(info_row(
                    p,
                    "ネットワーク名 (SSID)",
                    Some(
                        w.ssid
                            .clone()
                            .unwrap_or_else(|| "非表示（位置情報の許可が必要）".into()),
                    ),
                ))
                .child(info_row(p, "インターフェース", w.interface.clone()))
                .child(info_row(p, "チャンネル", w.channel.map(|c| c.to_string())))
                .child(info_row(p, "周波数帯", w.band.clone()))
                .child(info_row(p, "チャンネル幅", w.channel_width.clone()))
                .child(info_row(p, "規格", w.phy_mode.clone()))
                .child(info_row(p, "セキュリティ", w.security.clone())),
        )
}

pub fn apps(s: &Ui, p: &Palette) -> El {
    let Some(list) = &s.apps else {
        return para("nettop で計測しています…", theme::BODY, p.secondary);
    };
    let top: Vec<_> = list.iter().take(10).collect();
    let max = top.iter().map(|a| a.total()).fold(1.0, f64::max);
    let mut bars = card(p, Some("通信量の多いアプリ（上位10）"));
    if top.is_empty() {
        bars = bars.child(label(
            "現在、通信しているアプリはありません",
            theme::BODY,
            p.secondary,
        ));
    }
    for a in &top {
        let w_down = (a.download / max) as f32;
        let w_up = (a.upload / max) as f32;
        bars = bars.child(
            row()
                .w_full()
                .gap(10.0)
                .center_y()
                .child(label(&a.name, theme::BODY, p.text).truncate().w(180.0))
                .child(
                    row()
                        .grow(1.0)
                        .h(14.0)
                        .radius(3.0)
                        .fill(p.hover)
                        .child(rune::el().h_full().w_frac(w_down).fill(p.download))
                        .child(rune::el().h_full().w_frac(w_up).fill(p.upload)),
                )
                .child(
                    label(
                        format!(
                            "↓{}  ↑{}",
                            format::byte_rate(a.download),
                            format::byte_rate(a.upload)
                        ),
                        theme::NUM,
                        p.secondary,
                    )
                    .w(190.0),
                ),
        );
    }
    col().w_full().gap(16.0).child(bars).child(
        card(p, Some("すべてのプロセス")).child(table(
            p,
            &[
                column_rest("プロセス"),
                column_right("PID", 70.0),
                column_right("受信", 120.0),
                column_right("送信", 120.0),
            ],
            list.iter()
                .map(|a| {
                    vec![
                        cell_text(p, &a.name),
                        cell_dim(p, a.pid.to_string()),
                        cell_num(p, format::byte_rate(a.download)),
                        cell_num(p, format::byte_rate(a.upload)),
                    ]
                })
                .collect(),
        )),
    )
}
