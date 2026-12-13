//! The path to a host, hop by hop, with MTR-style loss and round-trip statistics.

use net4nalyzer_common::format;
use net4nalyzer_traffic::traceroute::Hop;
use rune::{El, col, row, spacer};

use crate::theme::{self, Palette};
use crate::widgets::*;
use crate::{Command, Ui};

fn start(s: &mut Ui) {
    let host = s.view.trace_host.text.trim().to_owned();
    if host.is_empty() {
        return;
    }
    s.trace.running = true;
    s.trace.error = None;
    s.trace.trace = None;
    s.send(Command::StartTrace(host));
}

/// Red from half the probes lost, yellow for any loss, else the text colour.
fn loss_color(p: &Palette, loss: f64) -> rune::Color {
    if loss >= 50.0 {
        p.bad
    } else if loss > 0.0 {
        p.warn
    } else {
        p.text
    }
}

fn hop_row(p: &Palette, h: &Hop, last: bool) -> Vec<El> {
    let st = h.stats();
    let host = match (&h.address, &h.name) {
        (None, _) => "*".to_owned(),
        (Some(a), Some(n)) => format!("{n} ({a})"),
        (Some(a), None) => a.clone(),
    };
    let host = if h.addresses.len() > 1 {
        format!("{host} ほか {} 台", h.addresses.len() - 1)
    } else {
        host
    };
    let host_el = if h.silent() {
        cell_dim(p, host)
    } else {
        cell_text(p, host)
    };
    let last_color = if h.spiking() {
        p.bad
    } else {
        p.latency(st.last)
    };
    // Loss at a middle hop that later hops don't share is usually the router limiting replies.
    let loss = if h.received() == 0 && !last {
        cell_dim(p, "応答なし")
    } else {
        label(
            format!("{:.0}%", st.loss_percent),
            theme::NUM,
            loss_color(p, st.loss_percent),
        )
    };
    vec![
        cell_num(p, h.ttl.to_string()),
        host_el,
        loss,
        cell_num(p, format!("{}/{}", h.received(), h.sent())),
        label(format::ms(st.last), theme::NUM, last_color),
        label(format::ms(st.average), theme::NUM, p.latency(st.average)),
        cell_num(p, format::ms(st.min)),
        cell_num(p, format::ms(st.max)),
        cell_num(p, format::ms(h.stdev())),
    ]
}

pub fn view(s: &Ui, p: &Palette) -> El {
    let t = &s.trace;
    let running = t.running;
    let controls = row()
        .w_full()
        .gap(8.0)
        .center_y()
        .flex_wrap()
        .child(label("宛先", theme::BODY, p.secondary))
        .child(submit_field(
            p,
            "trace-host",
            &s.view.trace_host,
            "ホスト名または IP アドレス",
            280.0,
            |s: &mut Ui| &mut s.view.trace_host,
            |s: &mut Ui, _| start(s),
        ))
        .child(if running {
            button(p, "trace-stop", "停止", false, true, |s: &mut Ui, _| {
                s.trace.running = false;
                s.send(Command::StopTrace);
            })
        } else {
            button(p, "trace-start", "開始", true, true, |s: &mut Ui, _| {
                start(s)
            })
        })
        .child(spacer())
        .child(label(
            match &t.trace {
                Some(tr) if running => format!("{} 回目を計測中…", tr.rounds + 1),
                Some(tr) => format!("{} 回で停止", tr.rounds),
                None if running => "経路を調べています…".to_owned(),
                None => String::new(),
            },
            theme::CAPTION,
            p.secondary,
        ));
    let mut page = col()
        .w_full()
        .gap(16.0)
        .child(card(p, None).child(controls));
    if let Some(err) = &t.error {
        page = page.child(para(err.clone(), theme::BODY, p.bad));
    }
    let Some(tr) = &t.trace else {
        return page.child(card(p, Some("トレースルートについて")).child(para(
            "宛先までの経路上のルーターに 1 秒ごとに ICMP を送り、ホップごとの応答時間とパケットロスを表示します（MTR と同じ方式）。「遅い・切れる」の原因が自宅 LAN・プロバイダー・相手先のどこにあるかの切り分けに使えます。",
            theme::BODY,
            p.secondary,
        )));
    };
    let destination = match (&tr.destination, tr.reached_at) {
        (Some(d), Some(n)) => format!("{} ({d}) · {n} ホップ", tr.host),
        (Some(d), None) => format!("{} ({d}) · 宛先から応答なし", tr.host),
        (None, _) => tr.host.clone(),
    };
    let n = tr.hops.len();
    let rows: Vec<Vec<El>> = tr
        .hops
        .iter()
        .enumerate()
        .map(|(i, h)| hop_row(p, h, i + 1 == n))
        .collect();
    page.child(
        card(p, Some("ホップごとの統計"))
            .child(label(destination, theme::BODY, p.text))
            .child(table(
                p,
                &[
                    column_right("#", 28.0),
                    column_rest("ホスト"),
                    column_right("ロス", 70.0),
                    column_right("受/送", 70.0),
                    column_right("最新", 72.0),
                    column_right("平均", 72.0),
                    column_right("最小", 72.0),
                    column_right("最大", 72.0),
                    column_right("ゆらぎ", 72.0),
                ],
                rows,
            ))
            .child(
                row()
                    .gap(14.0)
                    .flex_wrap()
                    .child(legend(p, p.warn, "ロスあり"))
                    .child(legend(p, p.bad, "ロス 50% 以上・遅延の急増")),
            ),
    )
    .child(card(p, Some("読み方")).child(para(
        "・* は応答しないルーターです。途中のホップだけがロスしていて、その先のホップに影響がなければ、そのルーターが応答を後回しにしているだけで問題ありません。\n・あるホップから先がすべて遅い・ロスしている場合、そのあたりに原因があります。1 ホップ目（ルーター）が遅ければ Wi-Fi など宅内、2〜4 ホップ目ならプロバイダー、終点付近なら相手先側です。\n・ゆらぎは応答時間の標準偏差です。",
        theme::BODY,
        p.secondary,
    )))
}
