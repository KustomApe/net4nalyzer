import Foundation

struct LatencyPoint: Identifiable {
    let id = UUID()
    let date: Date
    let target: String
    /// nil = timed out / lost.
    let rtt: Double?
}

struct LatencyStats {
    var last: Double?
    var average: Double?
    var min: Double?
    var max: Double?
    var jitter: Double?
    var lossPercent: Double = 0
}

/// Pings a few targets (default gateway and public resolvers) every couple of seconds.
@MainActor
final class LatencyMonitor: ObservableObject {
    static let historyLength = 60

    struct Target: Hashable { let label: String; let host: String }

    @Published private(set) var targets: [Target] = [
        Target(label: "Cloudflare", host: "1.1.1.1"),
        Target(label: "Google", host: "8.8.8.8"),
    ]
    @Published private(set) var points: [LatencyPoint] = []
    @Published private(set) var stats: [String: LatencyStats] = [:]

    private var timer: Timer?
    private var inFlight = false

    func setGateway(_ gateway: String?) {
        var t = targets.filter { $0.label != "ルーター" }
        if let gateway, !gateway.isEmpty { t.insert(Target(label: "ルーター", host: gateway), at: 0) }
        if t != targets { targets = t }
    }

    func start() {
        guard timer == nil else { return }
        tick()
        timer = Timer.scheduledTimer(withTimeInterval: 2, repeats: true) { [weak self] _ in
            MainActor.assumeIsolated { self?.tick() }
        }
    }

    private func tick() {
        guard !inFlight else { return }
        inFlight = true
        let current = targets
        Task {
            let results = await withTaskGroup(of: (Target, Double?).self) { group in
                for target in current {
                    group.addTask { (target, await Self.ping(target.host)) }
                }
                var out: [(Target, Double?)] = []
                for await r in group { out.append(r) }
                return out
            }
            let now = Date()
            for (target, rtt) in results {
                points.append(LatencyPoint(date: now, target: target.label, rtt: rtt))
            }
            let cutoff = now.addingTimeInterval(-Double(Self.historyLength) * 2)
            points.removeAll { $0.date < cutoff }
            recomputeStats()
            inFlight = false
        }
    }

    private func recomputeStats() {
        var s: [String: LatencyStats] = [:]
        for target in targets {
            let series = points.filter { $0.target == target.label }
            guard !series.isEmpty else { continue }
            let ok = series.compactMap(\.rtt)
            var st = LatencyStats()
            st.last = series.last?.rtt
            st.lossPercent = Double(series.count - ok.count) / Double(series.count) * 100
            if !ok.isEmpty {
                st.average = ok.reduce(0, +) / Double(ok.count)
                st.min = ok.min()
                st.max = ok.max()
                if ok.count > 1 {
                    let diffs = zip(ok.dropFirst(), ok).map { abs($0 - $1) }
                    st.jitter = diffs.reduce(0, +) / Double(diffs.count)
                }
            }
            s[target.label] = st
        }
        stats = s
    }

    /// One ICMP echo via /sbin/ping (works without root). Returns RTT in ms.
    nonisolated static func ping(_ host: String) async -> Double? {
        guard let out = await Shell.run("/sbin/ping", ["-n", "-c", "1", "-t", "2", host], timeout: 4) else { return nil }
        guard let range = out.range(of: #"time=([0-9.]+)"#, options: .regularExpression) else { return nil }
        return Double(out[range].dropFirst(5))
    }
}
