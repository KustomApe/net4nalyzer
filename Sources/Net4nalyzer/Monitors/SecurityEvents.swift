import AppKit
import UniformTypeIdentifiers
import UserNotifications

/// One thing worth a look: a new device, an inbound connection, a changed setting…
struct SecurityEvent: Identifiable, Codable, Equatable {
    enum Severity: Int, Codable, Comparable, CaseIterable {
        case info, warning, critical
        static func < (a: Self, b: Self) -> Bool { a.rawValue < b.rawValue }

        var label: String {
            switch self {
            case .info: "情報"
            case .warning: "注意"
            case .critical: "警告"
            }
        }
    }

    enum Category: String, Codable, CaseIterable {
        case device, connection, listener, setting, account, persistence, arp

        var label: String {
            switch self {
            case .device: "LAN の機器"
            case .connection: "着信・通信"
            case .listener: "待ち受けポート"
            case .setting: "設定の変化"
            case .account: "アカウント・ログイン"
            case .persistence: "自動起動"
            case .arp: "なりすまし"
            }
        }

        var symbol: String {
            switch self {
            case .device: "laptopcomputer.and.iphone"
            case .connection: "arrow.down.left.arrow.up.right"
            case .listener: "ear"
            case .setting: "gearshape.2"
            case .account: "person.badge.key"
            case .persistence: "arrow.clockwise.circle"
            case .arp: "theatermasks"
            }
        }
    }

    var id = UUID()
    let date: Date
    let severity: Severity
    let category: Category
    let title: String
    let detail: String
    var acknowledged = false
    /// Deduplication key, kept so restarts don't record the same thing again.
    var key: String? = nil
}

/// Persistent log of security events, with optional macOS notifications.
@MainActor
final class SecurityEventLog: ObservableObject {
    @Published private(set) var events: [SecurityEvent] = []
    @Published var notify: Bool {
        didSet {
            UserDefaults.standard.set(notify, forKey: "securityNotify")
            if notify { requestAuthorization() }
        }
    }
    /// Lowest severity that triggers a notification.
    @Published var notifyThreshold: SecurityEvent.Severity {
        didSet { UserDefaults.standard.set(notifyThreshold.rawValue, forKey: "securityNotifyThreshold") }
    }

    private let limit = 2000
    /// Same key within this window is recorded once (e.g. repeated inbound connections from one address).
    private var lastByKey: [String: Date] = [:]
    private let storeURL: URL = {
        let dir = FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask)[0]
            .appendingPathComponent("Net4nalyzer", isDirectory: true)
        try? FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        return dir.appendingPathComponent("security-events.json")
    }()

    var unacknowledged: [SecurityEvent] { events.filter { !$0.acknowledged } }
    var unacknowledgedSerious: Int { events.filter { !$0.acknowledged && $0.severity >= .warning }.count }

    init() {
        notify = UserDefaults.standard.object(forKey: "securityNotify") as? Bool ?? true
        notifyThreshold = (UserDefaults.standard.object(forKey: "securityNotifyThreshold") as? Int)
            .flatMap(SecurityEvent.Severity.init(rawValue:)) ?? .warning
        if let data = try? Data(contentsOf: storeURL),
           let saved = try? JSONDecoder().decode([SecurityEvent].self, from: data) {
            events = saved
        }
        if notify { requestAuthorization() }
    }

    /// Records an event. `key` deduplicates: the same key is ignored for `quiet` seconds.
    func record(_ severity: SecurityEvent.Severity, _ category: SecurityEvent.Category,
                _ title: String, _ detail: String = "", key: String? = nil, quiet: TimeInterval = 3600) {
        let now = Date()
        if let key {
            let last = lastByKey[key] ?? events.first(where: { $0.key == key })?.date
            if let last, now.timeIntervalSince(last) < quiet { return }
            lastByKey[key] = now
        }
        let event = SecurityEvent(date: now, severity: severity, category: category, title: title, detail: detail, key: key)
        events.insert(event, at: 0)
        if events.count > limit { events.removeLast(events.count - limit) }
        save()
        if notify, severity >= notifyThreshold { post(event) }
    }

    func acknowledge(_ event: SecurityEvent) {
        guard let i = events.firstIndex(where: { $0.id == event.id }) else { return }
        events[i].acknowledged = true
        save()
    }

    func acknowledgeAll() {
        for i in events.indices { events[i].acknowledged = true }
        save()
    }

    func clear() {
        events.removeAll()
        save()
    }

    private func save() {
        if let data = try? JSONEncoder().encode(events) { try? data.write(to: storeURL, options: .atomic) }
    }

    // MARK: - Notifications

    /// UNUserNotificationCenter only works inside an app bundle (not under `swift run`).
    private var canNotify: Bool { Bundle.main.bundleURL.pathExtension == "app" && Bundle.main.bundleIdentifier != nil }

    private func requestAuthorization() {
        guard canNotify else { return }
        UNUserNotificationCenter.current().requestAuthorization(options: [.alert, .sound]) { _, _ in }
    }

    private func post(_ event: SecurityEvent) {
        guard canNotify else { return }
        let content = UNMutableNotificationContent()
        content.title = "[\(event.severity.label)] \(event.title)"
        content.body = event.detail
        if event.severity == .critical { content.sound = .default }
        UNUserNotificationCenter.current().add(UNNotificationRequest(identifier: event.id.uuidString, content: content, trigger: nil))
    }

    // MARK: - Export

    func exportCSV() {
        let panel = NSSavePanel()
        panel.allowedContentTypes = [.commaSeparatedText]
        let stamp = DateFormatter()
        stamp.dateFormat = "yyyyMMdd-HHmm"
        panel.nameFieldStringValue = "セキュリティログ-\(stamp.string(from: .now)).csv"
        guard panel.runModal() == .OK, let url = panel.url else { return }
        let date = DateFormatter()
        date.dateFormat = "yyyy-MM-dd HH:mm:ss"
        var lines = [["日時", "重要度", "分類", "内容", "詳細", "確認済み"].joined(separator: ",")]
        for e in events {
            lines.append([date.string(from: e.date), e.severity.label, e.category.label, e.title, e.detail, e.acknowledged ? "はい" : ""]
                .map(DeviceCSV.escape).joined(separator: ","))
        }
        do {
            try ("\u{FEFF}" + lines.joined(separator: "\r\n") + "\r\n").write(to: url, atomically: true, encoding: .utf8)
            NSWorkspace.shared.activateFileViewerSelecting([url])
        } catch {
            NSAlert(error: error).runModal()
        }
    }
}
