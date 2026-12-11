import Foundation

/// MAC address → manufacturer, from the IEEE OUI registry (downloaded once and cached).
enum OUI {
    private static let lock = NSLock()
    nonisolated(unsafe) private static var table: [String: String] = [:]

    private static let cacheURL: URL = {
        let dir = FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask)[0]
            .appendingPathComponent("Net4nalyzer", isDirectory: true)
        try? FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        return dir.appendingPathComponent("oui.csv")
    }()

    static func vendor(for mac: String) -> String? {
        let hex = mac.replacingOccurrences(of: ":", with: "").uppercased()
        guard hex.count >= 6 else { return nil }
        // Locally administered bit set: a randomized "private" address (iPhone/Android/Windows privacy feature).
        if let first = UInt8(hex.prefix(2), radix: 16), first & 0x02 != 0 {
            return "プライベートアドレス（ランダム）"
        }
        lock.lock(); defer { lock.unlock() }
        return table[String(hex.prefix(6))]
    }

    /// Loads the cached registry, downloading it first if missing or older than 90 days.
    /// Concurrent callers all wait for the same load.
    static func prepare() async {
        let task: Task<Void, Never> = lock.withLock {
            if let loadTask { return loadTask }
            let t = Task.detached { await load() }
            loadTask = t
            return t
        }
        await task.value
    }

    nonisolated(unsafe) private static var loadTask: Task<Void, Never>?

    private static func load() async {
        let attrs = try? FileManager.default.attributesOfItem(atPath: cacheURL.path)
        let age = (attrs?[.modificationDate] as? Date).map { Date().timeIntervalSince($0) } ?? .infinity
        if age > 90 * 86400,
           let (data, response) = try? await URLSession.shared.data(from: URL(string: "https://standards-oui.ieee.org/oui/oui.csv")!),
           (response as? HTTPURLResponse)?.statusCode == 200, data.count > 100_000 {
            try? data.write(to: cacheURL)
        }
        let parsed = (try? String(contentsOf: cacheURL, encoding: .utf8)).map(parse) ?? [:]
        lock.withLock {
            table = parsed
            // Retry on the next call if nothing could be loaded (e.g. offline on first launch).
            if parsed.isEmpty { loadTask = nil }
        }
    }

    /// CSV rows: Registry,Assignment,Organization Name,Organization Address
    private static func parse(_ csv: String) -> [String: String] {
        var out: [String: String] = [:]
        for line in csv.split(whereSeparator: \.isNewline).dropFirst() {
            let cols = line.split(separator: ",", maxSplits: 3, omittingEmptySubsequences: false)
            guard cols.count >= 3 else { continue }
            var org = String(cols[2])
            if org.hasPrefix("\"") {
                // Quoted organization containing commas.
                let rest = line[line.index(cols[2].startIndex, offsetBy: 1)...]
                org = String(rest.prefix { $0 != "\"" })
            }
            out[String(cols[1])] = shorten(org)
        }
        return out
    }

    private static func shorten(_ org: String) -> String {
        var s = org.trimmingCharacters(in: .whitespaces)
        for suffix in [", Inc.", " Inc.", " Inc", ", Ltd.", " Co.,Ltd.", " Co., Ltd.", " Co.,Ltd", " Corporation", " Corp.", " LLC", " GmbH", " Limited"] {
            if s.hasSuffix(suffix) { s.removeLast(suffix.count) }
        }
        return s
    }
}
