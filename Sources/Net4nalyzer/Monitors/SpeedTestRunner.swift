import Foundation

struct SpeedTestResult: Codable, Identifiable, Equatable {
    var id: Date { date }
    let date: Date
    /// Bits per second.
    let download: Double
    let upload: Double
    /// Idle round-trip time in ms.
    let baseRTT: Double?
    /// Round trips per minute under load (Apple's "responsiveness").
    let responsiveness: Double?
    let interface: String?
    let endpoint: String?

    var responsivenessLabel: String {
        guard let rpm = responsiveness else { return "—" }
        switch rpm {
        case ..<200: return "低い"
        case ..<800: return "普通"
        default: return "高い"
        }
    }
}

/// Runs Apple's `networkQuality` tool and keeps a history of results.
@MainActor
final class SpeedTestRunner: ObservableObject {
    enum State: Equatable { case idle, running(started: Date), failed(String) }

    @Published private(set) var state: State = .idle
    @Published private(set) var history: [SpeedTestResult] = []
    @Published var sequential = false

    private let storeURL: URL = {
        let dir = FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask)[0]
            .appendingPathComponent("Net4nalyzer", isDirectory: true)
        try? FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        return dir.appendingPathComponent("speedtests.json")
    }()

    var latest: SpeedTestResult? { history.last }

    init() {
        if let data = try? Data(contentsOf: storeURL),
           let saved = try? JSONDecoder().decode([SpeedTestResult].self, from: data) {
            history = saved
        }
    }

    func run() {
        if case .running = state { return }
        state = .running(started: .now)
        let args = sequential ? ["-c", "-s"] : ["-c"]
        Task {
            guard let out = await Shell.run("/usr/bin/networkQuality", args, timeout: 120),
                  let data = out.data(using: .utf8),
                  let json = try? JSONSerialization.jsonObject(with: data) as? [String: Any] else {
                state = .failed("測定に失敗しました。ネットワーク接続を確認してください。")
                return
            }
            if let error = json["error_code"] {
                state = .failed("測定エラー: \(error)")
                return
            }
            let result = SpeedTestResult(
                date: .now,
                download: (json["dl_throughput"] as? NSNumber)?.doubleValue ?? 0,
                upload: (json["ul_throughput"] as? NSNumber)?.doubleValue ?? 0,
                baseRTT: (json["base_rtt"] as? NSNumber)?.doubleValue,
                responsiveness: (json["responsiveness"] as? NSNumber)?.doubleValue,
                interface: json["interface_name"] as? String,
                endpoint: json["test_endpoint"] as? String)
            history.append(result)
            if history.count > 200 { history.removeFirst(history.count - 200) }
            save()
            state = .idle
        }
    }

    func clearHistory() {
        history.removeAll()
        save()
    }

    private func save() {
        if let data = try? JSONEncoder().encode(history) { try? data.write(to: storeURL) }
    }
}
