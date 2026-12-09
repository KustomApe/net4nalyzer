import Foundation
import Darwin

struct BandwidthSample: Identifiable, Equatable {
    let id = UUID()
    let date: Date
    /// Bytes per second.
    let download: Double
    let upload: Double
}

struct InterfaceCounters {
    let name: String
    let rxBytes: UInt64
    let txBytes: UInt64
    let rxPackets: UInt64
    let txPackets: UInt64
    let rxErrors: UInt64
    let txErrors: UInt64
}

/// Samples interface byte counters once a second and turns them into throughput.
@MainActor
final class BandwidthMonitor: ObservableObject {
    static let historyLength = 120

    @Published private(set) var samples: [BandwidthSample] = []
    @Published private(set) var current = BandwidthSample(date: .now, download: 0, upload: 0)
    @Published private(set) var peakDownload: Double = 0
    @Published private(set) var peakUpload: Double = 0
    @Published private(set) var sessionDownloaded: Double = 0
    @Published private(set) var sessionUploaded: Double = 0
    @Published private(set) var interfaces: [String] = []
    @Published private(set) var totalsSinceBoot: InterfaceCounters?
    /// nil = all physical interfaces combined.
    @Published var selectedInterface: String? { didSet { reset() } }

    private var previous: (date: Date, rx: UInt64, tx: UInt64)?
    private var timer: Timer?

    init() {
        let initial = Self.readCounters()
        interfaces = initial.map(\.name).sorted()
        // Pre-fill history so the chart starts with a full time axis.
        let now = Date()
        samples = (0..<Self.historyLength).map {
            BandwidthSample(date: now.addingTimeInterval(Double($0 - Self.historyLength)), download: 0, upload: 0)
        }
    }

    func start() {
        guard timer == nil else { return }
        tick()
        timer = Timer.scheduledTimer(withTimeInterval: 1, repeats: true) { [weak self] _ in
            MainActor.assumeIsolated { self?.tick() }
        }
    }

    private func reset() {
        previous = nil
        peakDownload = 0
        peakUpload = 0
        sessionDownloaded = 0
        sessionUploaded = 0
    }

    private func tick() {
        let all = Self.readCounters()
        let names = all.map(\.name).sorted()
        if names != interfaces { interfaces = names }

        let chosen = all.filter { selectedInterface == nil ? Self.isPhysical($0.name) : $0.name == selectedInterface }
        let rx = chosen.reduce(UInt64(0)) { $0 &+ $1.rxBytes }
        let tx = chosen.reduce(UInt64(0)) { $0 &+ $1.txBytes }
        totalsSinceBoot = InterfaceCounters(
            name: selectedInterface ?? "all",
            rxBytes: rx, txBytes: tx,
            rxPackets: chosen.reduce(0) { $0 &+ $1.rxPackets },
            txPackets: chosen.reduce(0) { $0 &+ $1.txPackets },
            rxErrors: chosen.reduce(0) { $0 &+ $1.rxErrors },
            txErrors: chosen.reduce(0) { $0 &+ $1.txErrors })

        let now = Date()
        defer { previous = (now, rx, tx) }
        guard let prev = previous else { return }
        let dt = now.timeIntervalSince(prev.date)
        guard dt > 0 else { return }
        // Counters can go backwards when an interface disappears; treat that as zero.
        let dRx = rx >= prev.rx ? Double(rx - prev.rx) : 0
        let dTx = tx >= prev.tx ? Double(tx - prev.tx) : 0
        let sample = BandwidthSample(date: now, download: dRx / dt, upload: dTx / dt)

        current = sample
        sessionDownloaded += dRx
        sessionUploaded += dTx
        peakDownload = max(peakDownload, sample.download)
        peakUpload = max(peakUpload, sample.upload)
        samples.append(sample)
        if samples.count > Self.historyLength { samples.removeFirst(samples.count - Self.historyLength) }
    }

    /// Physical-ish interfaces: Ethernet / Wi-Fi ("en*"). Tunnels and bridges would double-count.
    static func isPhysical(_ name: String) -> Bool { name.hasPrefix("en") }

    /// Reads 64-bit counters for every interface via sysctl(IFMIB_IFDATA).
    /// (NET_RT_IFLIST2 is rounded to 1 KB and truncated to 32 bits for ordinary apps on recent macOS.)
    nonisolated static func readCounters() -> [InterfaceCounters] {
        var countMib: [Int32] = [CTL_NET, PF_LINK, NETLINK_GENERIC, IFMIB_SYSTEM, IFMIB_IFCOUNT]
        var count: Int32 = 0
        var size = MemoryLayout<Int32>.size
        guard sysctl(&countMib, UInt32(countMib.count), &count, &size, nil, 0) == 0 else { return [] }

        var result: [InterfaceCounters] = []
        for index in 1...max(Int32(1), count) {
            var mib: [Int32] = [CTL_NET, PF_LINK, NETLINK_GENERIC, IFMIB_IFDATA, index, IFDATA_GENERAL]
            var data = ifmibdata()
            var len = MemoryLayout<ifmibdata>.size
            guard sysctl(&mib, UInt32(mib.count), &data, &len, nil, 0) == 0 else { continue }
            let name = withUnsafeBytes(of: &data.ifmd_name) { String(cString: $0.bindMemory(to: CChar.self).baseAddress!) }
            guard !name.isEmpty, name != "lo0" else { continue }
            let d = data.ifmd_data
            result.append(InterfaceCounters(
                name: name,
                rxBytes: d.ifi_ibytes, txBytes: d.ifi_obytes,
                rxPackets: d.ifi_ipackets, txPackets: d.ifi_opackets,
                rxErrors: d.ifi_ierrors, txErrors: d.ifi_oerrors))
        }
        return result
    }
}
