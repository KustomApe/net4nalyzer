import SwiftUI
import Charts

struct WiFiView: View {
    @EnvironmentObject private var info: NetworkInfoMonitor

    var body: some View {
        if let wifi = info.wifi {
            VStack(alignment: .leading, spacing: 16) {
                HStack(spacing: 12) {
                    StatTile(title: "信号強度", value: "\(wifi.rssi) dBm", caption: wifi.qualityLabel,
                             systemImage: "wifi", tint: wifi.bars >= 3 ? .green : wifi.bars == 2 ? .yellow : .red)
                    StatTile(title: "ノイズ", value: "\(wifi.noise) dBm", caption: "SNR \(wifi.snr) dB",
                             systemImage: "waveform", tint: .gray)
                    StatTile(title: "リンク速度", value: String(format: "%.0f Mbps", wifi.txRate),
                             caption: wifi.phyMode, systemImage: "antenna.radiowaves.left.and.right", tint: .teal)
                }

                Card(title: "信号とノイズの推移", systemImage: "chart.xyaxis.line") {
                    Chart {
                        ForEach(info.wifiHistory) { p in
                            LineMark(x: .value("時刻", p.date), y: .value("dBm", p.rssi), series: .value("種類", "信号"))
                                .foregroundStyle(by: .value("種類", "信号 (RSSI)"))
                            LineMark(x: .value("時刻", p.date), y: .value("dBm", p.noise), series: .value("種類", "ノイズ"))
                                .foregroundStyle(by: .value("種類", "ノイズ"))
                        }
                        RuleMark(y: .value("良好", -67))
                            .foregroundStyle(.green.opacity(0.4))
                            .lineStyle(StrokeStyle(dash: [4, 4]))
                            .annotation(position: .top, alignment: .leading) {
                                Text("良好ライン -67 dBm").font(.caption2).foregroundStyle(.green)
                            }
                    }
                    .chartForegroundStyleScale(["信号 (RSSI)": Color.accentColor, "ノイズ": Color.gray])
                    .chartYScale(domain: -100 ... -20)
                    .frame(height: 260)
                }

                Card(title: "詳細", systemImage: "list.bullet") {
                    InfoRow(label: "ネットワーク名 (SSID)", value: wifi.ssid ?? "非表示（位置情報の許可が必要）")
                    InfoRow(label: "チャンネル", value: wifi.channel.map(String.init))
                    InfoRow(label: "周波数帯", value: wifi.band)
                    InfoRow(label: "チャンネル幅", value: wifi.channelWidth)
                    InfoRow(label: "規格", value: wifi.phyMode)
                    InfoRow(label: "セキュリティ", value: wifi.security)
                }
            }
        } else {
            ContentUnavailableView("Wi-Fi に接続していません", systemImage: "wifi.slash",
                                   description: Text("有線接続中、または Wi-Fi がオフです。"))
                .frame(maxWidth: .infinity, minHeight: 400)
        }
    }
}
