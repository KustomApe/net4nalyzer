import SwiftUI
import Charts

struct SpeedTestView: View {
    @EnvironmentObject private var speedTest: SpeedTestRunner
    @EnvironmentObject private var bandwidth: BandwidthMonitor

    var body: some View {
        VStack(alignment: .leading, spacing: 16) {
            Card {
                HStack(spacing: 40) {
                    Spacer()
                    SpeedGauge(title: "ダウンロード",
                               bitsPerSecond: isRunning ? bandwidth.current.download * 8 : speedTest.latest?.download,
                               tint: Palette.download)
                    VStack(spacing: 14) {
                        Button {
                            speedTest.run()
                        } label: {
                            Text(isRunning ? "測定中…" : "測定開始")
                                .font(.title3.weight(.semibold))
                                .frame(width: 120, height: 36)
                        }
                        .buttonStyle(.borderedProminent)
                        .disabled(isRunning)
                        if case .running(let started) = speedTest.state {
                            TimelineView(.periodic(from: started, by: 1)) { ctx in
                                Text("\(Int(ctx.date.timeIntervalSince(started))) 秒経過")
                                    .font(.caption).foregroundStyle(.secondary).monospacedDigit()
                            }
                        }
                        Toggle("上り/下りを順番に測定", isOn: $speedTest.sequential)
                            .toggleStyle(.checkbox)
                            .font(.caption)
                            .disabled(isRunning)
                    }
                    SpeedGauge(title: "アップロード",
                               bitsPerSecond: isRunning ? bandwidth.current.upload * 8 : speedTest.latest?.upload,
                               tint: Palette.upload)
                    Spacer()
                }
                .padding(.vertical, 8)

                if case .failed(let message) = speedTest.state {
                    Label(message, systemImage: "exclamationmark.triangle.fill").foregroundStyle(.red)
                }
                if isRunning {
                    Text("測定中はメーターにリアルタイムの通信速度を表示しています（約20秒）。")
                        .font(.caption).foregroundStyle(.secondary)
                }
            }

            if let r = speedTest.latest, !isRunning {
                HStack(spacing: 12) {
                    StatTile(title: "アイドル時 RTT", value: Format.ms(r.baseRTT), systemImage: "timer",
                             tint: Palette.latency(r.baseRTT))
                    StatTile(title: "応答性 (RPM)", value: r.responsiveness.map { String(format: "%.0f", $0) } ?? "—",
                             caption: "負荷時の応答性: \(r.responsivenessLabel)",
                             systemImage: "waveform.path.ecg", tint: .purple)
                    StatTile(title: "測定サーバー", value: r.interface ?? "—", caption: r.endpoint,
                             systemImage: "server.rack", tint: .gray)
                }
            }

            Card(title: "測定履歴", systemImage: "clock.arrow.circlepath") {
                if speedTest.history.isEmpty {
                    Text("測定するとここに履歴が表示されます").foregroundStyle(.secondary)
                } else {
                    Chart {
                        ForEach(speedTest.history) { r in
                            LineMark(x: .value("日時", r.date), y: .value("Mbps", r.download / 1e6),
                                     series: .value("方向", "ダウンロード"))
                                .foregroundStyle(Palette.download)
                                .symbol(.circle)
                            LineMark(x: .value("日時", r.date), y: .value("Mbps", r.upload / 1e6),
                                     series: .value("方向", "アップロード"))
                                .foregroundStyle(Palette.upload)
                                .symbol(.circle)
                        }
                    }
                    .chartYAxisLabel("Mbps")
                    .frame(height: 200)

                    Table(speedTest.history.reversed()) {
                        TableColumn("日時") { Text($0.date.formatted(date: .numeric, time: .shortened)) }
                        TableColumn("ダウンロード") { Text(Format.bitrate($0.download)).monospacedDigit() }
                        TableColumn("アップロード") { Text(Format.bitrate($0.upload)).monospacedDigit() }
                        TableColumn("RTT") { Text(Format.ms($0.baseRTT)).monospacedDigit() }
                        TableColumn("RPM") { Text($0.responsiveness.map { String(format: "%.0f", $0) } ?? "—").monospacedDigit() }
                        TableColumn("IF") { Text($0.interface ?? "—") }
                    }
                    .frame(height: 220)

                    Button("履歴を消去", role: .destructive) { speedTest.clearHistory() }
                        .buttonStyle(.borderless)
                        .font(.caption)
                }
            }

            Text("速度テストには macOS 標準の networkQuality（Apple のサーバー）を使用しています。")
                .font(.caption).foregroundStyle(.secondary)
        }
    }

    private var isRunning: Bool {
        if case .running = speedTest.state { return true }
        return false
    }
}
