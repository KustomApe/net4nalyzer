import SwiftUI
import Charts

struct LatencyChart: View {
    let points: [LatencyPoint]

    var body: some View {
        Chart {
            ForEach(points.filter { $0.rtt != nil }) { p in
                LineMark(x: .value("時刻", p.date), y: .value("ms", p.rtt!))
                    .foregroundStyle(by: .value("宛先", p.target))
                    .interpolationMethod(.monotone)
            }
            ForEach(points.filter { $0.rtt == nil }) { p in
                PointMark(x: .value("時刻", p.date), y: .value("ms", 0))
                    .foregroundStyle(.red)
                    .symbol(.cross)
            }
        }
        .chartYAxisLabel("ms")
    }
}

struct LatencyView: View {
    @EnvironmentObject private var latency: LatencyMonitor

    var body: some View {
        VStack(alignment: .leading, spacing: 16) {
            Card(title: "往復遅延（2秒ごと・直近2分）", systemImage: "timer") {
                LatencyChart(points: latency.points)
                    .frame(height: 280)
                Text("赤い × はタイムアウト（パケットロス）を示します。")
                    .font(.caption).foregroundStyle(.secondary)
            }

            Card(title: "統計", systemImage: "tablecells") {
                Grid(alignment: .trailing, horizontalSpacing: 18, verticalSpacing: 8) {
                    GridRow {
                        Text("宛先").gridColumnAlignment(.leading)
                        Text("現在"); Text("平均"); Text("最小"); Text("最大"); Text("ジッター"); Text("ロス")
                    }
                    .font(.caption.weight(.semibold)).foregroundStyle(.secondary)
                    Divider()
                    ForEach(latency.targets, id: \.self) { t in
                        let s = latency.stats[t.label]
                        GridRow {
                            VStack(alignment: .leading) {
                                Text(t.label)
                                Text(t.host).font(.caption).foregroundStyle(.secondary)
                            }
                            Text(Format.ms(s?.last)).foregroundStyle(Palette.latency(s?.last))
                            Text(Format.ms(s?.average))
                            Text(Format.ms(s?.min))
                            Text(Format.ms(s?.max))
                            Text(Format.ms(s?.jitter))
                            Text(String(format: "%.0f%%", s?.lossPercent ?? 0))
                                .foregroundStyle((s?.lossPercent ?? 0) > 0 ? .red : .primary)
                        }
                        .monospacedDigit()
                    }
                }
            }

            Card(title: "目安", systemImage: "info.circle") {
                Text("・〜30 ms：快適（オンラインゲーム・ビデオ会議向き）\n・30〜80 ms：普通\n・80 ms〜：遅延を感じやすい\n・ルーターまでの遅延が大きい場合は Wi-Fi など宅内の問題、外部だけ大きい場合は回線・プロバイダ側の問題の可能性があります。")
                    .font(.callout).foregroundStyle(.secondary)
            }
        }
    }
}
