import AppKit

struct ProcessTraffic: Identifiable, Equatable {
    var id: String { "\(name).\(pid)" }
    let name: String
    let pid: Int
    /// Bytes per second over the last sample.
    let download: Double
    let upload: Double
    var total: Double { download + upload }
    var icon: NSImage? { NSRunningApplication(processIdentifier: pid_t(pid))?.icon }

    static func == (a: Self, b: Self) -> Bool {
        a.name == b.name && a.pid == b.pid && a.download == b.download && a.upload == b.upload
    }
}

/// Per-app throughput using the built-in `nettop` in delta mode.
@MainActor
final class ProcessTrafficMonitor: ObservableObject {
    @Published private(set) var processes: [ProcessTraffic] = []
    @Published private(set) var lastUpdated: Date?
    @Published var isEnabled = true { didSet { if isEnabled { tick() } } }

    private var timer: Timer?
    private var inFlight = false

    func start() {
        guard timer == nil else { return }
        tick()
        timer = Timer.scheduledTimer(withTimeInterval: 3, repeats: true) { [weak self] _ in
            MainActor.assumeIsolated { self?.tick() }
        }
    }

    private func tick() {
        guard isEnabled, !inFlight else { return }
        inFlight = true
        Task {
            // Two samples one second apart; with -d the second block holds the deltas.
            let out = await Shell.run("/usr/bin/nettop",
                                      ["-P", "-d", "-L", "2", "-s", "1", "-x", "-J", "bytes_in,bytes_out"],
                                      timeout: 6)
            if let out {
                processes = Self.parse(out)
                lastUpdated = .now
            }
            inFlight = false
        }
    }

    nonisolated static func parse(_ text: String) -> [ProcessTraffic] {
        // Split into blocks at each header line and keep the last one.
        var blocks: [[Substring]] = []
        for line in text.split(separator: "\n") {
            if line.hasPrefix(",bytes_in") { blocks.append([]) } else if !blocks.isEmpty { blocks[blocks.count - 1].append(line) }
        }
        guard let last = blocks.last else { return [] }
        var result: [ProcessTraffic] = []
        for line in last {
            let cols = line.split(separator: ",", omittingEmptySubsequences: false)
            guard cols.count >= 3,
                  let rx = Double(cols[1]), let tx = Double(cols[2]),
                  rx + tx > 0 else { continue }
            let key = String(cols[0])
            // "Name With Spaces.1234" -> name / pid
            var name = key, pid = 0
            if let dot = key.lastIndex(of: "."), let p = Int(key[key.index(after: dot)...]) {
                name = String(key[..<dot]); pid = p
            }
            // nettop truncates names; prefer the full app or executable name.
            if pid > 0 { name = fullName(pid: pid) ?? name }
            result.append(ProcessTraffic(name: name, pid: pid, download: rx, upload: tx))
        }
        return result.sorted { $0.total > $1.total }
    }

    nonisolated static func fullName(pid: Int) -> String? {
        if let app = NSRunningApplication(processIdentifier: pid_t(pid)), let n = app.localizedName { return n }
        var buf = [CChar](repeating: 0, count: 4096)
        guard proc_pidpath(Int32(pid), &buf, UInt32(buf.count)) > 0 else { return nil }
        return URL(fileURLWithPath: String(cString: buf)).lastPathComponent
    }
}
