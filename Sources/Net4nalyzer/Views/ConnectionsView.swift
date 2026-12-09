import SwiftUI

struct ConnectionsView: View {
    @EnvironmentObject private var monitor: ConnectionMonitor
    @State private var listenerFilter: ListenerFilter = .exposed
    @State private var connectionFilter: ConnectionFilter = .notable
    @State private var search = ""

    enum ListenerFilter: String, CaseIterable { case exposed = "外部に公開中", all = "すべて" }
    enum ConnectionFilter: String, CaseIterable {
        case notable = "注意が必要なもの", inbound = "着信のみ", internet = "インターネット", all = "すべて"
    }

    private var listeners: [Listener] {
        monitor.listeners.filter { l in
            (listenerFilter == .all || l.isExposed) && matches([l.process, String(l.port), l.service ?? "", l.path ?? ""])
        }
    }

    private var connections: [NetConnection] {
        monitor.connections.filter { c in
            let pass: Bool = switch connectionFilter {
            case .notable: (c.inbound && c.scope != .loopback) || c.isSuspiciousPort
                || (c.scope == .internet && [.unsigned, .invalid].contains(c.signing))
            case .inbound: c.inbound && c.scope != .loopback
            case .internet: c.scope == .internet
            case .all: true
            }
            return pass && matches([c.process, c.remoteAddress, String(c.remotePort), String(c.localPort), monitor.remoteNames[c.remoteAddress] ?? ""])
        }
    }

    private func matches(_ fields: [String]) -> Bool {
        search.isEmpty || fields.contains { $0.localizedCaseInsensitiveContains(search) }
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 16) {
            HStack(spacing: 12) {
                let exposed = monitor.exposedListeners.filter(\.isTCP)
                StatTile(title: "外部に公開中のポート", value: "\(Set(exposed.map(\.port)).count) 個",
                         caption: monitor.remoteAccessListeners.isEmpty ? "遠隔操作用のポートは閉じています"
                             : "遠隔操作: " + Set(monitor.remoteAccessListeners.compactMap { PortNames.remoteAccess[$0.port] }).sorted().joined(separator: "、"),
                         systemImage: "door.left.hand.open", tint: monitor.remoteAccessListeners.isEmpty ? .green : .orange)
                let inbound = monitor.inboundConnections
                StatTile(title: "外部からの着信", value: "\(inbound.count) 件",
                         caption: "インターネットから \(inbound.filter { $0.scope == .internet }.count) 件",
                         systemImage: "arrow.down.left.circle.fill",
                         tint: inbound.contains { $0.scope == .internet } ? .red : inbound.isEmpty ? .green : .blue)
                let outbound = monitor.connections.filter { !$0.inbound && $0.scope == .internet }
                StatTile(title: "インターネットへの接続", value: "\(outbound.count) 件",
                         caption: "\(Set(outbound.map(\.process)).count) 個のプログラム",
                         systemImage: "globe", tint: .blue)
                let unsigned = Set(monitor.connections.filter { $0.scope == .internet && $0.pid != monitor.ownPID && !$0.signing.isTrustworthy && $0.signing != .unknown }.map(\.process))
                StatTile(title: "署名のない通信元", value: "\(unsigned.count) 個",
                         caption: unsigned.isEmpty ? "すべて署名済み" : unsigned.sorted().prefix(3).joined(separator: "、"),
                         systemImage: "signature", tint: unsigned.isEmpty ? .green : .orange)
            }

            HStack {
                TextField("プロセス・IP・ポートで検索", text: $search).textFieldStyle(.roundedBorder).frame(width: 240)
                Spacer()
                Toggle("監視する", isOn: $monitor.isEnabled).toggleStyle(.switch).controlSize(.small)
                if let d = monitor.lastUpdated {
                    Text("更新: \(d.formatted(date: .omitted, time: .standard))（5秒ごと）").font(.caption).foregroundStyle(.secondary)
                }
            }

            Card(title: "待ち受けポート", systemImage: "ear") {
                HStack {
                    Picker("", selection: $listenerFilter) {
                        ForEach(ListenerFilter.allCases, id: \.self) { Text($0.rawValue).tag($0) }
                    }
                    .pickerStyle(.segmented).fixedSize()
                    Spacer()
                    Button("現在の状態を基準にする") { monitor.resetListenerBaseline() }
                        .font(.caption)
                        .help("今開いているポートを「既知」として登録します。以後、新しく開いたポートだけが通知されます。")
                }
                Table(listeners) {
                    TableColumn("ポート") { l in
                        Text("\(l.port)").monospacedDigit()
                            .foregroundStyle(l.isExposed && PortNames.remoteAccess[l.port] != nil ? .orange : .primary)
                    }.width(55)
                    TableColumn("種類") { Text($0.proto.uppercased()).font(.caption) }.width(45)
                    TableColumn("サービス") { Text($0.service ?? "—").lineLimit(1) }.width(min: 90, ideal: 160)
                    TableColumn("プロセス") { l in
                        Text("\(l.process) (\(l.pid))").lineLimit(1).help(l.path ?? "")
                    }.width(min: 110, ideal: 160)
                    TableColumn("受け付け範囲") { l in
                        Text(l.bindLabel).foregroundStyle(l.isExposed ? .primary : .secondary).lineLimit(1)
                    }.width(min: 100, ideal: 150)
                    TableColumn("署名") { signingText($0.signing) }.width(min: 80, ideal: 120)
                }
                .frame(height: 230)
                Text("「すべてのインターフェース」で待ち受けているポートには、同じネットワークの他の機器から接続できます（ファイアウォールで許可されている場合）。新しく開いたポートはセキュリティログに記録されます。")
                    .font(.caption).foregroundStyle(.secondary)
            }

            Card(title: "通信中の接続", systemImage: "arrow.left.arrow.right") {
                Picker("", selection: $connectionFilter) {
                    ForEach(ConnectionFilter.allCases, id: \.self) { Text($0.rawValue).tag($0) }
                }
                .pickerStyle(.segmented).fixedSize()
                if connections.isEmpty && connectionFilter == .notable {
                    Label("外部からの着信や、不審な通信はありません", systemImage: "checkmark.shield.fill")
                        .foregroundStyle(.green).frame(maxWidth: .infinity, minHeight: 80)
                } else {
                    Table(connections) {
                        TableColumn("方向") { c in
                            Label(c.inbound ? "着信" : "発信", systemImage: c.inbound ? "arrow.down.left" : "arrow.up.right")
                                .foregroundStyle(c.inbound ? (c.scope == .internet ? .red : .orange) : .secondary)
                                .font(.caption)
                        }.width(55)
                        TableColumn("プロセス") { c in
                            HStack(spacing: 4) {
                                Text(c.process).lineLimit(1)
                                if c.isSuspiciousPort { Image(systemName: "exclamationmark.triangle.fill").foregroundStyle(.orange) }
                            }
                            .help(c.path ?? "")
                        }.width(min: 100, ideal: 140)
                        TableColumn("相手") { c in
                            VStack(alignment: .leading, spacing: 0) {
                                Text("\(c.remoteAddress):\(c.remotePort)").font(.callout.monospacedDigit()).lineLimit(1)
                                if let n = monitor.remoteNames[c.remoteAddress], !n.isEmpty {
                                    Text(n).font(.caption).foregroundStyle(.secondary).lineLimit(1)
                                }
                            }
                        }.width(min: 150, ideal: 230)
                        TableColumn("範囲") { c in
                            Text(c.scope.label).font(.caption).foregroundStyle(c.scope == .internet ? .primary : .secondary)
                        }.width(min: 70, ideal: 85)
                        TableColumn("サービス") { c in
                            Text(c.isSuspiciousPort ? PortNames.suspicious[c.remotePort] ?? "" : c.service ?? "—")
                                .foregroundStyle(c.isSuspiciousPort ? .orange : .primary).lineLimit(1)
                        }.width(min: 70, ideal: 120)
                        TableColumn("状態") { Text($0.stateLabel).font(.caption) }.width(min: 50, ideal: 65)
                        TableColumn("受信 / 送信") { c in
                            Text("\(Format.bytes(c.bytesIn)) / \(Format.bytes(c.bytesOut))").font(.caption).monospacedDigit()
                        }.width(min: 90, ideal: 110)
                        TableColumn("署名") { signingText($0.signing) }.width(min: 80, ideal: 110)
                    }
                    .frame(minHeight: 300)
                }
                Text("「着信」は他の機器からこの Mac に接続してきたものです。インターネットからの着信、署名のないプログラムの通信、ボットネットや Tor でよく使われるポートへの通信はセキュリティログに記録されます。")
                    .font(.caption).foregroundStyle(.secondary)
            }
        }
    }

    private func signingText(_ s: SigningStatus) -> some View {
        Text(s.label).font(.caption).lineLimit(1)
            .foregroundStyle(s.isTrustworthy || s == .unknown ? Color.secondary : s == .adHoc ? .orange : .red)
    }
}
