import SwiftUI

struct MenuBarPanel: View {
    @EnvironmentObject private var bandwidth: BandwidthMonitor
    @EnvironmentObject private var latency: LatencyMonitor
    @EnvironmentObject private var info: NetworkInfoMonitor
    @EnvironmentObject private var speedTest: SpeedTestRunner
    @EnvironmentObject private var events: SecurityEventLog
    @Environment(\.openWindow) private var openWindow

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            HStack {
                Circle().fill(info.isConnected ? Color.green : Color.red).frame(width: 8, height: 8)
                Text(info.isConnected ? info.connectionType : "オフライン").font(.headline)
                if let wifi = info.wifi {
                    SignalBars(bars: wifi.bars)
                    Text("\(wifi.rssi) dBm").font(.caption).foregroundStyle(.secondary)
                }
                Spacer()
            }

            HStack(spacing: 16) {
                speed("ダウンロード", bandwidth.current.download, Palette.download, "arrow.down")
                speed("アップロード", bandwidth.current.upload, Palette.upload, "arrow.up")
            }

            BandwidthChart(samples: Array(bandwidth.samples.suffix(60)), showsAxes: false)
                .frame(height: 70)

            Divider()

            ForEach(latency.targets, id: \.self) { t in
                let s = latency.stats[t.label]
                HStack {
                    Circle().fill(Palette.latency(s?.last)).frame(width: 6, height: 6)
                    Text(t.label)
                    Spacer()
                    Text(Format.ms(s?.last)).monospacedDigit()
                    if let loss = s?.lossPercent, loss > 0 {
                        Text(String(format: "ロス %.0f%%", loss)).foregroundStyle(.red)
                    }
                }
                .font(.callout)
            }

            if events.unacknowledgedSerious > 0, let latest = events.unacknowledged.first(where: { $0.severity >= .warning }) {
                Divider()
                Button {
                    openWindow(id: "main")
                    NSApp.activate(ignoringOtherApps: true)
                    NotificationCenter.default.post(name: .selectSection, object: Section.events.rawValue)
                } label: {
                    HStack(alignment: .top) {
                        Image(systemName: "exclamationmark.shield.fill").foregroundStyle(latest.severity == .critical ? .red : .orange)
                        VStack(alignment: .leading, spacing: 2) {
                            Text("未確認のセキュリティイベント \(events.unacknowledgedSerious) 件").font(.callout.weight(.semibold))
                            Text(latest.title).font(.caption).foregroundStyle(.secondary).lineLimit(2)
                        }
                        Spacer()
                    }
                    .contentShape(Rectangle())
                }
                .buttonStyle(.plain)
            }

            Divider()

            HStack {
                if let r = speedTest.latest {
                    Text("前回: ↓\(Format.bitrate(r.download)) ↑\(Format.bitrate(r.upload))")
                        .font(.caption).foregroundStyle(.secondary).monospacedDigit()
                }
                Spacer()
                Button(isRunning ? "測定中…" : "速度テスト") { speedTest.run() }
                    .disabled(isRunning)
            }

            HStack {
                Button("ウインドウを開く") {
                    openWindow(id: "main")
                    NSApp.activate(ignoringOtherApps: true)
                }
                Spacer()
                Button("終了") { NSApp.terminate(nil) }
            }
        }
        .padding(14)
        .frame(width: 320)
    }

    private var isRunning: Bool {
        if case .running = speedTest.state { return true }
        return false
    }

    private func speed(_ title: String, _ bytes: Double, _ color: Color, _ icon: String) -> some View {
        VStack(alignment: .leading, spacing: 2) {
            Label(title, systemImage: icon).font(.caption).foregroundStyle(color)
            Text(Format.bitrate(bytes * 8)).font(.title3.weight(.semibold)).monospacedDigit()
        }
        .frame(maxWidth: .infinity, alignment: .leading)
    }
}
