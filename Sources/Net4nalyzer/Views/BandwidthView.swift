import SwiftUI
import Charts

struct BandwidthView: View {
    @EnvironmentObject private var bandwidth: BandwidthMonitor

    var body: some View {
        VStack(alignment: .leading, spacing: 16) {
            HStack {
                Picker("インターフェース", selection: $bandwidth.selectedInterface) {
                    Text("すべて (en*)").tag(String?.none)
                    ForEach(bandwidth.interfaces, id: \.self) { name in
                        Text(name).tag(String?.some(name))
                    }
                }
                .frame(maxWidth: 280)
                Spacer()
            }

            HStack(spacing: 12) {
                StatTile(title: "ダウンロード", value: Format.bitrate(bandwidth.current.download * 8),
                         caption: Format.byteRate(bandwidth.current.download),
                         systemImage: "arrow.down.circle.fill", tint: Palette.download)
                StatTile(title: "アップロード", value: Format.bitrate(bandwidth.current.upload * 8),
                         caption: Format.byteRate(bandwidth.current.upload),
                         systemImage: "arrow.up.circle.fill", tint: Palette.upload)
                StatTile(title: "平均（2分）", value: Format.bitrate(average(\.download) * 8),
                         caption: "↑ \(Format.bitrate(average(\.upload) * 8))",
                         systemImage: "sum", tint: .purple)
            }

            Card(title: "スループット", systemImage: "chart.xyaxis.line") {
                HStack(spacing: 16) {
                    LegendDot(color: Palette.download, label: "ダウンロード（上）")
                    LegendDot(color: Palette.upload, label: "アップロード（下）")
                }
                BandwidthChart(samples: bandwidth.samples)
                    .frame(height: 300)
            }

            HStack(alignment: .top, spacing: 12) {
                Card(title: "このセッション", systemImage: "clock") {
                    InfoRow(label: "受信量", value: Format.bytes(bandwidth.sessionDownloaded))
                    InfoRow(label: "送信量", value: Format.bytes(bandwidth.sessionUploaded))
                    InfoRow(label: "ピーク受信", value: Format.bitrate(bandwidth.peakDownload * 8))
                    InfoRow(label: "ピーク送信", value: Format.bitrate(bandwidth.peakUpload * 8))
                }
                Card(title: "起動後の累計", systemImage: "externaldrive.connected.to.line.below") {
                    let t = bandwidth.totalsSinceBoot
                    InfoRow(label: "受信量", value: t.map { Format.bytes(Double($0.rxBytes)) })
                    InfoRow(label: "送信量", value: t.map { Format.bytes(Double($0.txBytes)) })
                    InfoRow(label: "パケット (受/送)", value: t.map { "\($0.rxPackets.formatted()) / \($0.txPackets.formatted())" })
                    InfoRow(label: "エラー (受/送)", value: t.map { "\($0.rxErrors) / \($0.txErrors)" })
                }
            }
        }
    }

    private func average(_ key: KeyPath<BandwidthSample, Double>) -> Double {
        let s = bandwidth.samples
        guard !s.isEmpty else { return 0 }
        return s.map { $0[keyPath: key] }.reduce(0, +) / Double(s.count)
    }
}
