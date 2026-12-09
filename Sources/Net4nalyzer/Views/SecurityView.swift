import SwiftUI

struct SecurityView: View {
    @Binding var selection: Section?
    @EnvironmentObject private var auditor: SecurityAuditor
    @EnvironmentObject private var connections: ConnectionMonitor
    @EnvironmentObject private var scanner: DeviceScanner
    @EnvironmentObject private var events: SecurityEventLog
    @State private var expanded: Set<String> = []
    @State private var showAllLaunch = false

    var body: some View {
        VStack(alignment: .leading, spacing: 16) {
            HStack(spacing: 12) {
                StatTile(title: "セキュリティスコア", value: auditor.checks.isEmpty ? "—" : "\(auditor.score)",
                         caption: auditor.checks.isEmpty ? "診断中…" : "要確認・危険 \(auditor.problemCount) 項目",
                         systemImage: "checkmark.shield.fill", tint: scoreColor)
                Button { selection = .connections } label: {
                    StatTile(title: "外部からの着信", value: "\(connections.inboundConnections.count) 件",
                             caption: "外部に公開中のポート \(connections.exposedListeners.filter(\.isTCP).count) 個",
                             systemImage: "arrow.down.left.circle.fill",
                             tint: connections.inboundConnections.contains { $0.scope == .internet } ? .red : .blue)
                }.buttonStyle(.plain)
                Button { selection = .devices } label: {
                    StatTile(title: "未確認の LAN 機器", value: scanner.lastScan == nil ? "—" : "\(scanner.untrustedOnline.count) 台",
                             caption: scanner.lastScan == nil ? "LAN 画面でスキャンしてください" : "オンライン \(scanner.onlineCount) 台中",
                             systemImage: "questionmark.diamond.fill", tint: scanner.untrustedOnline.isEmpty ? .green : .orange)
                }.buttonStyle(.plain)
                Button { selection = .events } label: {
                    StatTile(title: "未確認のイベント", value: "\(events.unacknowledgedSerious) 件",
                             caption: "全 \(events.events.count) 件の記録",
                             systemImage: "bell.badge.fill", tint: events.unacknowledgedSerious > 0 ? .red : .green)
                }.buttonStyle(.plain)
            }

            if !scanner.spoofWarnings.isEmpty {
                Card(title: "ARP スプーフィング（なりすまし）の疑い", systemImage: "theatermasks.fill") {
                    ForEach(scanner.spoofWarnings, id: \.self) { Label($0, systemImage: "xmark.octagon.fill").foregroundStyle(.red) }
                    Text("LAN 内の誰かがルーターになりすまし、通信を中継・盗聴している可能性があります。公共の Wi-Fi なら切断し、自宅ならルーターと接続機器を確認してください。")
                        .font(.caption).foregroundStyle(.secondary)
                }
            }

            HStack {
                Button {
                    auditor.run()
                } label: {
                    Label(auditor.isRunning ? "診断中…" : "再診断", systemImage: "arrow.clockwise")
                }
                .disabled(auditor.isRunning)
                if auditor.isRunning { ProgressView().controlSize(.small) }
                Spacer()
                if let d = auditor.lastRun {
                    Text("最終診断: \(d.formatted(date: .omitted, time: .standard))（10分ごとに自動で再診断し、変化をログに記録）")
                        .font(.caption).foregroundStyle(.secondary)
                }
            }

            ForEach(SecurityCheck.Group.allCases, id: \.self) { group in
                let items = auditor.checks.filter { $0.group == group }
                if !items.isEmpty {
                    Card(title: group.rawValue, systemImage: symbol(group)) {
                        ForEach(items) { check in
                            row(check)
                            if check.id != items.last?.id { Divider() }
                        }
                    }
                }
            }

            if !auditor.logins.isEmpty {
                Card(title: "ログイン履歴（直近）", systemImage: "person.crop.circle.badge.clock") {
                    Table(auditor.logins) {
                        TableColumn("ユーザー", value: \.user).width(min: 60, ideal: 80)
                        TableColumn("端末", value: \.terminal).width(min: 60, ideal: 80)
                        TableColumn("接続元") { r in
                            if let h = r.host {
                                Text("\(h)（\(AddressScope.of(h).label)）")
                                    .foregroundStyle(AddressScope.of(h) == .internet ? .red : .orange)
                            } else {
                                Text("この Mac").foregroundStyle(.secondary)
                            }
                        }
                        TableColumn("日時", value: \.when).width(min: 110, ideal: 130)
                        TableColumn("ログアウト / 時間", value: \.duration)
                    }
                    .frame(height: 200)
                    Text("「端末」が ttys のものはターミナル、console は画面からのログインです。接続元に IP があるものはネットワーク経由（SSH など）です。")
                        .font(.caption).foregroundStyle(.secondary)
                }
            }

            if !auditor.launchItems.isEmpty {
                Card(title: "自動起動項目（Apple 以外 \(auditor.launchItems.count) 件）", systemImage: "arrow.clockwise.circle") {
                    let list = showAllLaunch ? auditor.launchItems : Array(auditor.launchItems.prefix(8))
                    ForEach(list) { item in
                        HStack(alignment: .firstTextBaseline) {
                            Image(systemName: item.signing.isTrustworthy ? "checkmark.seal" : "exclamationmark.triangle.fill")
                                .foregroundStyle(item.signing.isTrustworthy ? Color.secondary : .orange)
                            VStack(alignment: .leading, spacing: 1) {
                                Text(item.label).font(.callout)
                                Text(item.program ?? item.plist).font(.caption).foregroundStyle(.secondary).lineLimit(1).truncationMode(.middle)
                            }
                            Spacer()
                            Text(item.scope).font(.caption).foregroundStyle(.secondary)
                            Text(item.signing.label).font(.caption)
                                .foregroundStyle(item.signing.isTrustworthy ? Color.secondary : .orange)
                                .frame(width: 150, alignment: .trailing).lineLimit(1)
                            Button { NSWorkspace.shared.activateFileViewerSelecting([URL(fileURLWithPath: item.plist)]) } label: {
                                Image(systemName: "folder")
                            }
                            .buttonStyle(.borderless).help("Finder で表示")
                        }
                    }
                    if auditor.launchItems.count > 8 {
                        Button(showAllLaunch ? "折りたたむ" : "すべて表示（\(auditor.launchItems.count) 件）") { showAllLaunch.toggle() }
                            .buttonStyle(.borderless).font(.caption)
                    }
                }
            }

            Text("このアプリは「入口が開いていないか」「侵入の痕跡がないか」を確認するものです。ウイルス対策ソフトの代わりにはなりません。危険・要確認の項目は、心当たりがあるかどうかで判断してください。")
                .font(.caption).foregroundStyle(.secondary)
        }
    }

    private func row(_ check: SecurityCheck) -> some View {
        VStack(alignment: .leading, spacing: 4) {
            HStack(alignment: .firstTextBaseline, spacing: 8) {
                Image(systemName: check.status.symbol).foregroundStyle(color(check.status)).frame(width: 18)
                VStack(alignment: .leading, spacing: 2) {
                    HStack {
                        Text(check.title).fontWeight(.medium)
                        Text(check.status.label).font(.caption2.weight(.semibold))
                            .padding(.horizontal, 5).padding(.vertical, 1)
                            .background(color(check.status).opacity(0.18), in: Capsule())
                            .foregroundStyle(color(check.status))
                    }
                    Text(check.detail).font(.callout).foregroundStyle(.secondary).textSelection(.enabled)
                    if let advice = check.advice {
                        Text(advice).font(.caption).foregroundStyle(check.status <= .warn ? .primary : .secondary)
                    }
                }
                Spacer()
                if !check.items.isEmpty {
                    Button(expanded.contains(check.id) ? "閉じる" : "詳細 (\(check.items.count))") {
                        if expanded.contains(check.id) { expanded.remove(check.id) } else { expanded.insert(check.id) }
                    }
                    .buttonStyle(.borderless).font(.caption)
                }
                if let url = check.settingsURL.flatMap(URL.init(string:)) {
                    Button("設定を開く") { NSWorkspace.shared.open(url) }.font(.caption)
                }
            }
            if expanded.contains(check.id) {
                VStack(alignment: .leading, spacing: 2) {
                    ForEach(check.items, id: \.self) { Text("・" + $0).font(.caption.monospaced()).textSelection(.enabled) }
                }
                .padding(.leading, 26)
            }
        }
        .padding(.vertical, 2)
    }

    private var scoreColor: Color {
        auditor.checks.isEmpty ? .secondary : auditor.score >= 85 ? .green : auditor.score >= 60 ? .orange : .red
    }

    private func color(_ s: SecurityCheck.Status) -> Color {
        switch s {
        case .ok: .green
        case .info: .blue
        case .warn: .orange
        case .bad: .red
        }
    }

    private func symbol(_ g: SecurityCheck.Group) -> String {
        switch g {
        case .protection: "lock.shield"
        case .sharing: "door.left.hand.open"
        case .tampering: "wrench.and.screwdriver"
        case .accounts: "person.2.badge.key"
        case .persistence: "arrow.clockwise.circle"
        }
    }
}
