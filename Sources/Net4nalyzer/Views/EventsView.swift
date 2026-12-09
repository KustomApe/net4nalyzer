import SwiftUI

struct EventsView: View {
    @EnvironmentObject private var log: SecurityEventLog
    @State private var minimum: SecurityEvent.Severity = .info
    @State private var category: SecurityEvent.Category?
    @State private var unreadOnly = false
    @State private var confirmClear = false

    private var filtered: [SecurityEvent] {
        log.events.filter { e in
            e.severity >= minimum && (category == nil || e.category == category) && (!unreadOnly || !e.acknowledged)
        }
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 16) {
            HStack(spacing: 12) {
                let day = log.events.filter { $0.date > .now.addingTimeInterval(-86400) }
                StatTile(title: "未確認（注意以上）", value: "\(log.unacknowledgedSerious) 件",
                         caption: "全 \(log.events.count) 件", systemImage: "bell.badge.fill",
                         tint: log.unacknowledgedSerious > 0 ? .red : .green)
                StatTile(title: "過去24時間の警告", value: "\(day.filter { $0.severity == .critical }.count) 件",
                         caption: "注意 \(day.filter { $0.severity == .warning }.count) 件", systemImage: "exclamationmark.octagon.fill",
                         tint: day.contains { $0.severity == .critical } ? .red : .secondary)
                StatTile(title: "最新のイベント", value: log.events.first?.date.formatted(date: .omitted, time: .shortened) ?? "—",
                         caption: log.events.first?.title, systemImage: "clock", tint: .blue)
            }

            Card(title: "通知", systemImage: "bell") {
                HStack {
                    Toggle("macOS の通知で知らせる", isOn: $log.notify).toggleStyle(.switch).controlSize(.small)
                    Picker("対象", selection: $log.notifyThreshold) {
                        Text("すべて").tag(SecurityEvent.Severity.info)
                        Text("注意・警告").tag(SecurityEvent.Severity.warning)
                        Text("警告のみ").tag(SecurityEvent.Severity.critical)
                    }
                    .fixedSize()
                    .disabled(!log.notify)
                    Spacer()
                }
                Text("新しい機器の接続（LAN 画面の自動スキャンをオンにした場合）、外部からの着信、新しく開いた待ち受けポート、DNS・プロキシ・アカウント・SSH 鍵・自動起動項目の変化、ルーターのなりすましを記録します。")
                    .font(.caption).foregroundStyle(.secondary)
            }

            Card {
                HStack {
                    Picker("重要度", selection: $minimum) {
                        Text("すべて").tag(SecurityEvent.Severity.info)
                        Text("注意以上").tag(SecurityEvent.Severity.warning)
                        Text("警告のみ").tag(SecurityEvent.Severity.critical)
                    }
                    .fixedSize()
                    Picker("分類", selection: $category) {
                        Text("すべて").tag(SecurityEvent.Category?.none)
                        ForEach(SecurityEvent.Category.allCases, id: \.self) { Text($0.label).tag(SecurityEvent.Category?.some($0)) }
                    }
                    .fixedSize()
                    Toggle("未確認のみ", isOn: $unreadOnly).toggleStyle(.checkbox)
                    Spacer()
                    Button("すべて確認済みにする") { log.acknowledgeAll() }.disabled(log.unacknowledged.isEmpty)
                    Button { log.exportCSV() } label: { Label("CSV 書き出し", systemImage: "square.and.arrow.up") }
                        .disabled(log.events.isEmpty)
                    Button("消去…", role: .destructive) { confirmClear = true }.disabled(log.events.isEmpty)
                }

                if filtered.isEmpty {
                    Label(log.events.isEmpty ? "まだ記録はありません。監視はバックグラウンドで続いています。" : "条件に合う記録はありません",
                          systemImage: "checkmark.shield")
                        .foregroundStyle(.secondary).frame(maxWidth: .infinity, minHeight: 120)
                } else {
                    LazyVStack(alignment: .leading, spacing: 0) {
                        ForEach(filtered) { e in
                            row(e)
                            Divider()
                        }
                    }
                }
            }
        }
        .confirmationDialog("セキュリティログをすべて消去しますか？", isPresented: $confirmClear) {
            Button("消去", role: .destructive) { log.clear() }
        }
    }

    private func row(_ e: SecurityEvent) -> some View {
        HStack(alignment: .top, spacing: 10) {
            Image(systemName: e.category.symbol)
                .foregroundStyle(color(e.severity))
                .frame(width: 22)
            VStack(alignment: .leading, spacing: 2) {
                HStack(spacing: 6) {
                    Text(e.severity.label).font(.caption2.weight(.semibold))
                        .padding(.horizontal, 5).padding(.vertical, 1)
                        .background(color(e.severity).opacity(0.18), in: Capsule())
                        .foregroundStyle(color(e.severity))
                    Text(e.title).fontWeight(e.acknowledged ? .regular : .semibold)
                }
                if !e.detail.isEmpty {
                    Text(e.detail).font(.caption).foregroundStyle(.secondary).textSelection(.enabled)
                }
                Text("\(e.date.formatted(date: .abbreviated, time: .standard)) · \(e.category.label)")
                    .font(.caption2).foregroundStyle(.tertiary)
            }
            Spacer()
            if !e.acknowledged {
                Button("確認済み") { log.acknowledge(e) }.font(.caption)
            }
        }
        .padding(.vertical, 8)
        .opacity(e.acknowledged ? 0.65 : 1)
    }

    private func color(_ s: SecurityEvent.Severity) -> Color {
        switch s {
        case .info: .blue
        case .warning: .orange
        case .critical: .red
        }
    }
}
