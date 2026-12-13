//! Inbound connections from the internet on a world map: one marker per country the connections
//! came from, sized by how many, with an arc to this Mac's own country. Hover a country to see
//! it; click to keep it selected.

use std::sync::OnceLock;

use net4nalyzer_common::{format, store};
use net4nalyzer_security::geoip;
use net4nalyzer_security::inbound::{self, CountryInbound};
use net4nalyzer_security::scope::port_name;
use net4nalyzer_security::worldmap::{self, LAT, LON};
use rune::{Area, Color, El, FillRule, LineCap, Path, Shape, canvas_with, col, row, spacer};

use crate::theme::{self, Palette};
use crate::widgets::*;
use crate::{Section, Ui};

const RANGES: [&str; 4] = ["現在", "24 時間", "7 日間", "すべて"];

/// The map's own units: degrees, x from 180°W, y from the top latitude down.
const VIEW: [f32; 2] = [LON[1] - LON[0], LAT[1] - LAT[0]];

fn to_view([lon, lat]: [f32; 2]) -> [f32; 2] {
    [lon - LON[0], LAT[1] - lat.clamp(LAT[0], LAT[1])]
}

/// Every country's outline in view units, triangulated once.
fn areas() -> &'static [(&'static str, Area)] {
    static AREAS: OnceLock<Vec<(&'static str, Area)>> = OnceLock::new();
    AREAS.get_or_init(|| {
        worldmap::countries()
            .iter()
            .filter(|c| !c.rings.is_empty())
            .map(|c| {
                let path = c.rings.iter().fold(Path::new(), |p, r| {
                    p.polygon(r.iter().map(|&pt| to_view(pt)).collect::<Vec<_>>())
                });
                (c.code.as_str(), Area::new(&path, FillRule::EvenOdd))
            })
            .collect()
    })
}

fn outline(code: &str) -> Option<Path> {
    let c = worldmap::country(code).filter(|c| !c.rings.is_empty())?;
    Some(c.rings.iter().fold(Path::new(), |p, r| {
        p.polygon(r.iter().map(|&pt| to_view(pt)).collect::<Vec<_>>())
    }))
}

fn since(range: usize) -> Option<f64> {
    let now = store::now();
    match range {
        0 => None,
        1 => Some(now - 86_400.0),
        2 => Some(now - 7.0 * 86_400.0),
        _ => Some(0.0),
    }
}

/// "14:05" today, "12-11 14:05" this year, else the date.
fn when(t: f64) -> String {
    let now = store::now();
    if format::date(t) == format::date(now) {
        format::time_of_day(t)[..5].to_owned()
    } else if now - t < 300.0 * 86_400.0 {
        let s = format::timestamp(t);
        s.get(5..16).unwrap_or(&s).to_owned()
    } else {
        format::date(t)
    }
}

fn ports_label(c: &CountryInbound) -> String {
    let ports = c.ports();
    let mut parts: Vec<String> = ports
        .iter()
        .take(4)
        .map(|p| match port_name(*p) {
            Some(n) => format!("{p} ({n})"),
            None => p.to_string(),
        })
        .collect();
    if ports.len() > 4 {
        parts.push(format!("ほか {}", ports.len() - 4));
    }
    parts.join(", ")
}

fn country_label(code: &str) -> String {
    if code.is_empty() {
        "不明".to_owned()
    } else {
        geoip::country_name(code)
    }
}

/// This Mac's country, from its public address.
fn home(s: &Ui) -> Option<String> {
    let ip = s.public_ip.as_ref()?;
    [ip.v4.as_deref(), ip.v6.as_deref()]
        .into_iter()
        .flatten()
        .find_map(geoip::lookup)
        .map(|i| i.country)
        .filter(|c| worldmap::country(c).is_some())
}

/// A marker: where, how big (points), and whether a connection is open now.
struct Marker {
    at: [f32; 2],
    radius: f32,
    live: bool,
    watched: bool,
}

fn map(s: &Ui, p: &Palette, list: &[CountryInbound], home: Option<&str>) -> El {
    let max = list
        .iter()
        .filter(|c| !c.code.is_empty())
        .map(CountryInbound::weight)
        .max()
        .unwrap_or(1)
        .max(1) as f32;
    let mut tint: Vec<(&'static str, Color)> = Vec::new();
    let mut markers: Vec<Marker> = Vec::new();
    for c in list.iter().filter(|c| !c.code.is_empty()) {
        let Some(country) = worldmap::country(&c.code) else {
            continue;
        };
        let share = (c.weight() as f32).ln_1p() / max.ln_1p();
        let watched = c.peers.iter().any(|peer| {
            peer.info
                .as_ref()
                .is_some_and(|i| s.geo_watch.hit(i).is_some())
        });
        let color = if watched || c.live() > 0 {
            p.bad
        } else {
            p.accent
        };
        if !country.rings.is_empty() {
            tint.push((country.code.as_str(), color.alpha(0.18 + 0.32 * share)));
        }
        markers.push(Marker {
            at: to_view(country.label),
            radius: 3.0 + 7.0 * share,
            live: c.live() > 0,
            watched,
        });
    }
    // Small first, so big markers don't hide them.
    markers.sort_by(|a, b| b.radius.total_cmp(&a.radius));
    let selected = s
        .view
        .map_pinned
        .clone()
        .or_else(|| s.view.map_hover.clone());
    let selected_outline = selected.as_deref().and_then(outline);
    let selected_point = selected
        .as_deref()
        .and_then(worldmap::country)
        .map(|c| to_view(c.label));
    let home_point = home.and_then(worldmap::country).map(|c| to_view(c.label));
    let home_outline = home.and_then(outline);

    let (land, grid, text, accent, bad, warn, card) =
        (p.separator, p.grid, p.text, p.accent, p.bad, p.warn, p.card);
    let land = if p.dark {
        land.alpha(0.16)
    } else {
        land.alpha(0.12)
    };
    let plot = canvas_with(move |[w, _h], _| {
        // Points per view unit; markers and widths are in points.
        let k = (w / VIEW[0]).max(0.01);
        let mut sh = Shape::new().view_box(VIEW[0], VIEW[1]);
        for lon in (-150..=150).step_by(30) {
            let x = (lon as f32) - LON[0];
            sh = sh.line([x, 0.0], [x, VIEW[1]], 1.0, LineCap::Butt, grid);
        }
        for lat in [-30.0f32, 0.0, 30.0, 60.0] {
            let y = LAT[1] - lat;
            sh = sh.line([0.0, y], [VIEW[0], y], 1.0, LineCap::Butt, grid);
        }
        for (code, area) in areas() {
            let color = tint
                .iter()
                .find(|(c, _)| c == code)
                .map(|(_, c)| *c)
                .unwrap_or(land);
            sh = sh.fill_area(area, color);
        }
        if let Some(o) = &home_outline {
            sh = sh.stroke_path(o, 1.2, LineCap::Round, accent.alpha(0.8));
        }
        if let Some(o) = &selected_outline {
            sh = sh.stroke_path(o, 1.6, LineCap::Round, text.alpha(0.85));
        }
        // Arcs to this Mac's country.
        if let Some(h) = home_point {
            for m in markers.iter().filter(|m| m.at != h) {
                let mid = [(m.at[0] + h[0]) / 2.0, (m.at[1] + h[1]) / 2.0];
                let d = ((m.at[0] - h[0]).powi(2) + (m.at[1] - h[1]).powi(2)).sqrt();
                let ctrl = [mid[0], mid[1] - d * 0.28];
                let arc = Path::new().move_to(m.at).quad_to(ctrl, h);
                let color = if m.live || m.watched { bad } else { accent };
                sh = sh.stroke_path(
                    &arc,
                    if m.live { 1.6 } else { 1.0 },
                    LineCap::Round,
                    color.alpha(if m.live { 0.75 } else { 0.4 }),
                );
            }
        }
        let dot = |sh: Shape, at: [f32; 2], r: f32, color: Color| {
            // The box is in map units, its corner radius in points.
            let u = r / k;
            sh.rounded_rect([at[0] - u, at[1] - u, 2.0 * u, 2.0 * u], r, color)
        };
        for m in &markers {
            let color = if m.live || m.watched { bad } else { accent };
            if m.live {
                sh = dot(sh, m.at, m.radius + 5.0, color.alpha(0.22));
            }
            sh = dot(sh, m.at, m.radius + 1.5, card);
            sh = dot(sh, m.at, m.radius, color.alpha(0.9));
        }
        if let Some(h) = home_point {
            sh = dot(sh, h, 6.5, card);
            sh = dot(sh, h, 5.0, warn);
            sh = dot(sh, h, 2.0, card);
        }
        if let Some(at) = selected_point {
            let r = 13.0 / k;
            sh = sh.stroke_with(
                (0..=32)
                    .map(|i| {
                        let a = i as f32 / 32.0 * std::f32::consts::TAU;
                        [at[0] + r * a.cos(), at[1] + r * a.sin()]
                    })
                    .collect::<Vec<_>>(),
                true,
                1.4,
                LineCap::Round,
                text.alpha(0.85),
            );
        }
        sh
    })
    .key("inbound-map-canvas")
    .w_full()
    .aspect_ratio(worldmap::aspect())
    .cursor(rune::Cursor::Pointer)
    .on_pointer_move_local(|s: &mut Ui, e, _| {
        if e.w <= 0.0 || e.h <= 0.0 {
            return;
        }
        let at = worldmap::unproject([e.x, e.y], [e.w, e.h]);
        // About 8 points of slack around small countries' markers.
        let slack = 8.0 / e.w * VIEW[0];
        let hit = worldmap::country_at(at, slack).map(|c| c.code.clone());
        if s.view.map_hover != hit {
            s.view.map_hover = hit;
        }
    })
    .on_hover_change(|s: &mut Ui, inside, _| {
        if !inside {
            s.view.map_hover = None;
        }
    })
    .on_press(|s: &mut Ui| {
        let hover = s.view.map_hover.clone();
        s.view.map_pinned = if s.view.map_pinned == hover {
            None
        } else {
            hover
        };
    });

    col().w_full().gap(8.0).child(plot).child(
        row()
            .w_full()
            .gap(14.0)
            .center_y()
            .flex_wrap()
            .child(legend(p, p.bad, "接続中・警告対象"))
            .child(legend(p, p.accent, "記録された着信"))
            .child(legend(p, p.warn, "この Mac (公開アドレスの国)"))
            .child(spacer())
            .child(label(
                "国をクリックすると詳細を固定します",
                theme::CAPTION,
                p.tertiary,
            )),
    )
}

/// What the selected (or hovered) country sent.
fn detail(s: &Ui, p: &Palette, list: &[CountryInbound], code: &str) -> El {
    let name = worldmap::country(code)
        .map(|c| c.name.clone())
        .unwrap_or_else(|| country_label(code));
    let mut c = card(p, None).child(
        row()
            .w_full()
            .gap(8.0)
            .center_y()
            .child(label(format!("{name} ({code})"), theme::HEADLINE, p.text))
            .child(spacer())
            .child(if s.view.map_pinned.is_some() {
                button(
                    p,
                    "map-unpin",
                    "選択を解除",
                    false,
                    true,
                    |s: &mut Ui, _| s.view.map_pinned = None,
                )
            } else {
                spacer()
            }),
    );
    let Some(entry) = list.iter().find(|e| e.code == code) else {
        return c.child(para(
            "この期間、この国からの着信はありません。",
            theme::BODY,
            p.secondary,
        ));
    };
    let rows: Vec<Vec<El>> = entry
        .peers
        .iter()
        .take(30)
        .map(|peer| {
            let watched = peer
                .info
                .as_ref()
                .and_then(|i| s.geo_watch.hit(i))
                .is_some();
            vec![
                label(
                    peer.address.clone(),
                    theme::NUM,
                    if watched { p.bad } else { p.text },
                )
                .truncate(),
                cell_dim(
                    p,
                    peer.info
                        .as_ref()
                        .map(|i| i.as_label())
                        .unwrap_or_else(|| "—".into()),
                ),
                cell_text(
                    p,
                    peer.ports
                        .iter()
                        .map(|port| match port_name(*port) {
                            Some(n) => format!("{port} ({n})"),
                            None => port.to_string(),
                        })
                        .collect::<Vec<_>>()
                        .join(", "),
                ),
                if peer.live > 0 {
                    label("接続中", theme::CAPTION, p.bad)
                } else {
                    cell_num(p, format!("{} 回", peer.logged))
                },
                cell_num(p, when(peer.last)),
            ]
        })
        .collect();
    c = c.child(table(
        p,
        &[
            column("アドレス", 220.0),
            column_rest("AS"),
            column("ポート", 170.0),
            column_right("着信", 70.0),
            column_right("最終", 100.0),
        ],
        rows,
    ));
    if entry.peers.len() > 30 {
        c = c.child(label(
            format!("ほか {} 件のアドレス", entry.peers.len() - 30),
            theme::CAPTION,
            p.secondary,
        ));
    }
    c
}

pub fn view(s: &Ui, p: &Palette) -> El {
    let controls = row()
        .w_full()
        .gap(10.0)
        .center_y()
        .flex_wrap()
        .child(segmented(
            p,
            "map-range",
            &RANGES,
            s.view.map_range,
            |s: &mut Ui, i| s.view.map_range = i,
        ))
        .child(spacer())
        .child(label(
            "インターネットからこの Mac への着信を、相手の国ごとに表示します",
            theme::CAPTION,
            p.secondary,
        ));

    let mut page = col().w_full().gap(16.0).child(controls);
    if !s.geo_ready {
        return page.child(card(p, None).child(para(
            "IP アドレスの国・AS データベース (IPtoASN、約 11 MB) を準備しています。初回はダウンロードが必要です。",
            theme::BODY,
            p.secondary,
        )));
    }
    if !s.connections_enabled && s.view.map_range == 0 {
        page = page.child(
            card(p, None).child(
                row()
                    .w_full()
                    .gap(8.0)
                    .center_y()
                    .child(para(
                        "接続の監視が止まっているため、現在の着信はわかりません。",
                        theme::BODY,
                        p.secondary,
                    ))
                    .child(spacer())
                    .child(link_button(
                        p,
                        "map-go-connections",
                        "接続・待ち受けへ",
                        |s: &mut Ui, _| s.section = Section::Connections,
                    )),
            ),
        );
    }

    let list = inbound::gather(
        s.connections.as_ref(),
        s.log.events(),
        since(s.view.map_range),
        geoip::lookup,
    );
    let home = home(s);
    let live: usize = list.iter().map(CountryInbound::live).sum();
    let logged: usize = list.iter().map(CountryInbound::logged).sum();
    let peers: usize = list.iter().map(|c| c.peers.len()).sum();
    let countries = list.iter().filter(|c| !c.code.is_empty()).count();

    page = page.child(tiles([
        stat_tile(
            p,
            "着信元の国",
            countries.to_string(),
            list.first()
                .filter(|c| !c.code.is_empty())
                .map(|c| format!("最多: {}", country_label(&c.code))),
            p.accent,
        ),
        stat_tile(p, "相手のアドレス", peers.to_string(), None, p.accent),
        stat_tile(
            p,
            "接続中",
            live.to_string(),
            Some("インターネットからの着信で、今開いているもの".into()),
            if live > 0 { p.bad } else { p.good },
        ),
        stat_tile(
            p,
            "記録された着信",
            if s.view.map_range == 0 {
                "—".into()
            } else {
                logged.to_string()
            },
            Some("セキュリティログの「着信」(1 時間に 1 回まで)".into()),
            p.accent,
        ),
    ]));

    page = page.child(card(p, None).child(map(s, p, &list, home.as_deref())));

    let selected = s
        .view
        .map_pinned
        .clone()
        .or_else(|| s.view.map_hover.clone());
    if let Some(code) = &selected {
        page = page.child(detail(s, p, &list, code));
    }

    let mut table_card = card(p, Some("国別"));
    if list.is_empty() {
        table_card = table_card.child(para(
            if s.view.map_range == 0 {
                "インターネットからの着信は今ありません。"
            } else {
                "この期間、インターネットからの着信はありません。"
            },
            theme::BODY,
            p.secondary,
        ));
    } else {
        let columns = [
            column_rest("国"),
            column_right("接続中", 64.0),
            column_right("記録", 64.0),
            column_right("相手", 64.0),
            column("ポート", 220.0),
            column_right("最終", 100.0),
        ];
        let mut rows = col().w_full().child(table_header(p, &columns));
        for (i, c) in list.iter().enumerate() {
            let watched = c.peers.iter().any(|peer| {
                peer.info
                    .as_ref()
                    .is_some_and(|x| s.geo_watch.hit(x).is_some())
            });
            let on = selected.as_deref() == Some(c.code.as_str()) && !c.code.is_empty();
            let code = c.code.clone();
            let cells = vec![
                label(
                    country_label(&c.code),
                    if on { theme::HEADLINE } else { theme::BODY },
                    if watched { p.bad } else { p.text },
                )
                .truncate(),
                label(
                    c.live().to_string(),
                    theme::NUM,
                    if c.live() > 0 { p.bad } else { p.secondary },
                ),
                cell_num(p, c.logged().to_string()),
                cell_num(p, c.peers.len().to_string()),
                cell_dim(p, ports_label(c)),
                cell_num(p, when(c.last())),
            ];
            let row = table_row(
                p,
                &columns,
                cells,
                i % 2 == 1,
                (!code.is_empty()).then_some(move |s: &mut Ui, _: &mut rune::Tx| {
                    s.view.map_pinned = if s.view.map_pinned.as_deref() == Some(code.as_str()) {
                        None
                    } else {
                        Some(code.clone())
                    };
                }),
            )
            .key(format!("map-row-{i}"));
            rows = rows.child(if on { row.fill(p.selected) } else { row });
        }
        table_card = table_card.child(rows);
    }
    table_card = table_card.child(para(
        "国は相手の AS の登録国で、マーカーはその国の代表地点です (都市までは表しません)。記録された着信は、セキュリティログに残っているインターネットからの TCP 着信です。地図は Natural Earth (パブリックドメイン) を使っています。",
        theme::CAPTION,
        p.secondary,
    ));
    page.child(table_card)
}
