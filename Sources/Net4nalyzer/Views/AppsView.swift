import SwiftUI
import Charts

struct AppsView: View {
    @EnvironmentObject private var monitor: ProcessTrafficMonitor

    var body: some View {
        VStack(alignment: .leading, spacing: 16) {
            let top = Array(monitor.processes.prefix(10))
            Card(title: "通信量の多いアプリ（上位10）", systemImage: "chart.bar.xaxis") {
                if top.isEmpty {
                    Text("現在、通信しているアプリはありません").foregroundStyle(.secondary)
                        .frame(maxWidth: .infinity, minHeight: 120)
                } else {
                    Chart {
                        ForEach(top) { p in
                            BarMark(x: .value("速度", p.download), y: .value("アプリ", p.name))
                                .foregroundStyle(by: .value("方向", "ダウンロード"))
                            BarMark(x: .value("速度", p.upload), y: .value("アプリ", p.name))
                                .foregroundStyle(by: .value("方向", "アップロード"))
                        }
                    }
                    .chartForegroundStyleScale(["ダウンロード": Palette.download, "アップロード": Palette.upload])
                    .chartXAxis {
                        AxisMarks { v in
                            AxisGridLine()
                            AxisValueLabel { if let d = v.as(Double.self) { Text(Format.compactByteRate(d)) } }
                        }
                    }
                    .frame(height: CGFloat(max(top.count, 3)) * 28 + 40)
                    .animation(.easeInOut, value: top)
                }
            }

            Card(title: "すべてのプロセス", systemImage: "list.bullet") {
                Table(monitor.processes) {
                    TableColumn("アプリ / プロセス") { p in
                        HStack(spacing: 6) {
                            if let icon = p.icon { Image(nsImage: icon).resizable().frame(width: 16, height: 16) }
                            else { Image(systemName: "gearshape").frame(width: 16) }
                            Text(p.name)
                        }
                    }
                    TableColumn("PID") { Text(String($0.pid)).monospacedDigit() }.width(60)
                    TableColumn("ダウンロード") { Text(Format.byteRate($0.download)).monospacedDigit() }
                    TableColumn("アップロード") { Text(Format.byteRate($0.upload)).monospacedDigit() }
                }
                .frame(height: 320)
                HStack {
                    Toggle("計測する", isOn: $monitor.isEnabled).toggleStyle(.switch).controlSize(.small)
                    Spacer()
                    if let d = monitor.lastUpdated {
                        Text("更新: \(d.formatted(date: .omitted, time: .standard))（3秒ごと）")
                            .font(.caption).foregroundStyle(.secondary)
                    }
                }
            }
        }
    }
}
