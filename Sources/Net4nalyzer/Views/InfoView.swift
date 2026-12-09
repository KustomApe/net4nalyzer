import SwiftUI

struct InfoView: View {
    @EnvironmentObject private var info: NetworkInfoMonitor

    var body: some View {
        VStack(alignment: .leading, spacing: 16) {
            HStack(alignment: .top, spacing: 12) {
                Card(title: "接続", systemImage: "point.3.connected.trianglepath.dotted") {
                    InfoRow(label: "状態", value: info.isConnected ? "接続中" : "オフライン")
                    InfoRow(label: "種類", value: info.connectionType)
                    InfoRow(label: "インターフェース", value: info.primaryInterface)
                    InfoRow(label: "MTU", value: info.mtu.map(String.init))
                    InfoRow(label: "MAC アドレス", value: info.macAddress)
                    InfoRow(label: "従量制 / 省データ", value: "\(info.isExpensive ? "はい" : "いいえ") / \(info.isConstrained ? "はい" : "いいえ")")
                }
                Card(title: "アドレス", systemImage: "number") {
                    InfoRow(label: "ローカル IPv4", value: info.localIPv4)
                    InfoRow(label: "ローカル IPv6", value: info.localIPv6)
                    InfoRow(label: "ゲートウェイ", value: info.gateway)
                    InfoRow(label: "グローバル IPv4", value: info.publicIP)
                    InfoRow(label: "グローバル IPv6", value: info.publicIPv6)
                }
            }
            Card(title: "DNS サーバー", systemImage: "server.rack") {
                if info.dnsServers.isEmpty { Text("—").foregroundStyle(.secondary) }
                ForEach(Array(info.dnsServers.enumerated()), id: \.offset) { i, s in
                    InfoRow(label: "DNS \(i + 1)", value: s)
                }
            }
            HStack {
                Spacer()
                Button { info.refresh() } label: { Label("再取得", systemImage: "arrow.clockwise") }
            }
            Text("グローバル IP は ipify.org に問い合わせて取得しています。")
                .font(.caption).foregroundStyle(.secondary)
        }
    }
}
