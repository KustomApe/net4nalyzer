import SwiftUI
import Charts

struct DashboardView: View {
    @Binding var selection: Section?
    @EnvironmentObject private var bandwidth: BandwidthMonitor
    @EnvironmentObject private var latency: LatencyMonitor
    @EnvironmentObject private var info: NetworkInfoMonitor
    @EnvironmentObject private var speedTest: SpeedTestRunner
    @EnvironmentObject private var processes: ProcessTrafficMonitor
    @EnvironmentObject private var auditor: SecurityAuditor
    @EnvironmentObject private var connections: ConnectionMonitor
    @EnvironmentObject private var events: SecurityEventLog

    private let columns = [GridItem(.adaptive(minimum: 190), spacing: 12)]

    var body: some View {
        VStack(alignment: .leading, spacing: 16) {
            LazyVGrid(columns: columns, spacing: 12) {
                StatTile(title: "ダウンロード", value: Format.bitrate(bandwidth.current.download * 8),
                         caption: Format.byteRate(bandwidth.current.download),
                         systemImage: "arrow.down.circle.fill", tint: Palette.download)
                StatTile(title: "アップロード", value: Format.bitrate(bandwidth.current.upload * 8),
                         caption: Format.byteRate(bandwidth.current.upload),
                         systemImage: "arrow.up.circle.fill", tint: Palette.upload)
                let internet = latency.stats["Cloudflare"]
                StatTile(title: "インターネット遅延", value: Format.ms(internet?.last),
                         caption: "ジッター \(Format.ms(internet?.jitter)) · ロス \(String(format: "%.0f%%", internet?.lossPercent ?? 0))",
                         systemImage: "timer", tint: Palette.latency(internet?.last))
                StatTile(title: "接続", value: info.connectionType,
                         caption: info.connectionType == "Wi-Fi"
                            ? info.wifi.map { "\($0.ssid ?? "Wi-Fi") · \($0.rssi) dBm" }
                            : info.localIPv4.map { "\(info.primaryInterface ?? "") · \($0)" },
                         systemImage: info.connectionType == "Wi-Fi" ? "wifi" : "cable.connector",
                         tint: info.isConnected ? .green : .red)
            }

            securitySummary

            Card(title: "リアルタイム帯域（直近2分）", systemImage: "chart.xyaxis.line") {
                HStack(spacing: 16) {
                    LegendDot(color: Palette.download, label: "ダウンロード（上）")
                    LegendDot(color: Palette.upload, label: "アップロード（下）")
                    Spacer()
                    Text("ピーク ↓\(Format.bitrate(bandwidth.peakDownload * 8))  ↑\(Format.bitrate(bandwidth.peakUpload * 8))")
                        .font(.caption).foregroundStyle(.secondary).monospacedDigit()
                }
                BandwidthChart(samples: bandwidth.samples)
                    .frame(height: 220)
            }

            HStack(alignment: .top, spacing: 12) {
                Card(title: "前回の速度テスト", systemImage: "speedometer") {
                    if let r = speedTest.latest {
                        HStack(spacing: 20) {
                            metric("↓", Format.bitrate(r.download), Palette.download)
                            metric("↑", Format.bitrate(r.upload), Palette.upload)
                            metric("RTT", Format.ms(r.baseRTT), .secondary)
                        }
                        Text(r.date.formatted(date: .abbreviated, time: .shortened))
                            .font(.caption).foregroundStyle(.secondary)
                    } else {
                        Text("まだ測定していません").foregroundStyle(.secondary)
                    }
                    Button {
                        selection = .speedTest
                        speedTest.run()
                    } label: {
                        Label(isRunning ? "測定中…" : "速度を測定", systemImage: "play.fill")
                    }
                    .disabled(isRunning)
                }

                Card(title: "通信量の多いアプリ", systemImage: "app.connected.to.app.below.fill") {
                    let top = Array(processes.processes.prefix(5))
                    if top.isEmpty {
                        Text("目立った通信はありません").foregroundStyle(.secondary)
                    }
                    ForEach(top) { p in
                        HStack {
                            Text(p.name).lineLimit(1)
                            Spacer()
                            Text("↓\(Format.byteRate(p.download))  ↑\(Format.byteRate(p.upload))")
                                .font(.caption).monospacedDigit().foregroundStyle(.secondary)
                        }
                    }
                }
            }

            Card(title: "遅延（Ping）", systemImage: "timer") {
                LatencyChart(points: latency.points)
                    .frame(height: 150)
            }
        }
    }

    private var securitySummary: some View {
        let inboundInternet = connections.inboundConnections.filter { $0.scope == .internet }.count
        let problems = auditor.checks.filter { $0.status <= .warn }
        let alert = events.unacknowledgedSerious > 0 || inboundInternet > 0 || problems.contains { $0.status == .bad }
        return Button { selection = events.unacknowledgedSerious > 0 ? .events : .security } label: {
            HStack(spacing: 12) {
                Image(systemName: alert ? "exclamationmark.shield.fill" : problems.isEmpty ? "checkmark.shield.fill" : "shield.lefthalf.filled")
                    .font(.title2)
                    .foregroundStyle(alert ? .red : problems.isEmpty ? .green : .orange)
                VStack(alignment: .leading, spacing: 2) {
                    Text(alert ? "セキュリティ：確認が必要です" : problems.isEmpty ? "セキュリティ：問題は見つかっていません" : "セキュリティ：要確認の項目があります")
                        .font(.headline)
                    Text([
                        auditor.checks.isEmpty ? "診断中…" : "スコア \(auditor.score)",
                        problems.isEmpty ? nil : problems.prefix(3).map(\.title).joined(separator: "、"),
                        events.unacknowledgedSerious > 0 ? "未確認イベント \(events.unacknowledgedSerious) 件" : nil,
                        inboundInternet > 0 ? "インターネットから着信 \(inboundInternet) 件" : nil,
                    ].compactMap { $0 }.joined(separator: " · "))
                    .font(.caption).foregroundStyle(.secondary).lineLimit(1)
                }
                Spacer()
                Image(systemName: "chevron.right").foregroundStyle(.secondary)
            }
            .padding(14)
            .background(.background.secondary, in: RoundedRectangle(cornerRadius: 12))
            .contentShape(Rectangle())
        }
        .buttonStyle(.plain)
    }

    private var isRunning: Bool {
        if case .running = speedTest.state { return true }
        return false
    }

    private func metric(_ label: String, _ value: String, _ color: Color) -> some View {
        VStack(alignment: .leading) {
            Text(label).font(.caption).foregroundStyle(color)
            Text(value).font(.title3.weight(.semibold)).monospacedDigit()
        }
    }
}
