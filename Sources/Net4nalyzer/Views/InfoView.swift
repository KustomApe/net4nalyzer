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
            ForEach(info.addressConfigs) { c in
                HStack(alignment: .top, spacing: 12) {
                    Card(title: "DHCP · \(c.label)", systemImage: "arrow.triangle.2.circlepath") {
                        InfoRow(label: "取得方法", value: c.methodLabel)
                        InfoRow(label: "状態", value: c.dhcpState.map(Self.dhcpStateLabel))
                        InfoRow(label: "DHCP サーバー", value: c.dhcpServer)
                        InfoRow(label: "リース期間", value: c.leaseSeconds.map(Self.duration))
                        InfoRow(label: "取得日時", value: c.leaseStart?.formatted(date: .abbreviated, time: .shortened))
                        InfoRow(label: "期限", value: c.leaseExpiry.map(Self.expiry))
                        InfoRow(label: "サブネットマスク", value: c.subnetMask)
                        InfoRow(label: "ルーター", value: c.router.map { $0 + (c.routerARPVerified == true ? "（ARP 確認済み）" : "") })
                        InfoRow(label: "DNS（DHCP 配布）", value: c.dnsServers.isEmpty ? nil : c.dnsServers.joined(separator: ", "))
                        if let d = c.domainName { InfoRow(label: "ドメイン名", value: d) }
                        ForEach(c.otherOptions, id: \.self) { o in
                            let parts = o.split(separator: ":", maxSplits: 1).map { $0.trimmingCharacters(in: .whitespaces) }
                            InfoRow(label: parts.first ?? o, value: parts.count > 1 ? parts[1] : nil)
                        }
                    }
                    if c.hasIPv6Info {
                        Card(title: "IPv6 · \(c.label)", systemImage: "6.circle") {
                            InfoRow(label: "取得方法", value: c.v6MethodLabel)
                            InfoRow(label: "ルーター", value: c.raRouter)
                            InfoRow(label: "ルーターの MAC", value: (c.raRouterMAC ?? c.dhcpv6ServerMAC).map { mac in
                                mac + (c.routerVendor.map { "（\($0)）" } ?? "")
                            })
                            InfoRow(label: "ルーター広告の有効期間", value: c.raLifetime.map(Self.duration))
                            InfoRow(label: "フラグ", value: c.raFlags.map(Self.raFlagsLabel))
                            InfoRow(label: "プレフィックス", value: c.prefixes.isEmpty ? nil : c.prefixes.joined(separator: "\n"))
                            InfoRow(label: "DNS（IPv6）", value: c.v6DNS.isEmpty ? nil : c.v6DNS.joined(separator: "\n"))
                        }
                    }
                }
            }
            HStack {
                Spacer()
                Button { info.refresh() } label: { Label("再取得", systemImage: "arrow.clockwise") }
            }
            Text("グローバル IP は ipify.org に問い合わせて取得しています。DHCP と IPv6 の情報は `ipconfig getsummary` から読み取っています。ルーターの MAC はルーター広告 (RA) に含まれるもので、macOS が ARP を隠していても分かります。")
                .font(.caption).foregroundStyle(.secondary)
        }
    }

    static func duration(_ seconds: Int) -> String {
        if seconds >= 86400, seconds % 3600 == 0 { return seconds % 86400 == 0 ? "\(seconds / 86400) 日" : "\(seconds / 3600) 時間" }
        if seconds >= 3600 { return "\(seconds / 3600) 時間" + (seconds % 3600 >= 60 ? " \(seconds % 3600 / 60) 分" : "") }
        if seconds >= 60 { return "\(seconds / 60) 分" }
        return "\(seconds) 秒"
    }

    static func expiry(_ date: Date) -> String {
        let left = Int(date.timeIntervalSinceNow)
        let when = date.formatted(date: .abbreviated, time: .shortened)
        return left > 0 ? "\(when)（あと \(duration(left))）" : "\(when)（期限切れ）"
    }

    static func dhcpStateLabel(_ s: String) -> String {
        ["BOUND": "取得済み", "RENEW": "更新中", "REBIND": "再取得中", "INIT": "取得中", "SELECT": "サーバー選択中",
         "REQUEST": "要求中", "INFORM": "情報のみ"][s] ?? s
    }

    static func raFlagsLabel(_ f: String) -> String {
        f.split(separator: " ").map { ["managed": "M（アドレスは DHCPv6）", "other": "O（DNS などは DHCPv6）"][String($0)] ?? String($0) }
            .joined(separator: ", ")
    }
}
