import SwiftUI

@MainActor
final class AppModel: ObservableObject {
    let bandwidth = BandwidthMonitor()
    let latency = LatencyMonitor()
    let info = NetworkInfoMonitor()
    let processes = ProcessTrafficMonitor()
    let speedTest = SpeedTestRunner()
    let devices = DeviceScanner()
    let events = SecurityEventLog()
    let connections = ConnectionMonitor()
    let auditor = SecurityAuditor()

    init() {
        devices.events = events
        connections.events = events
        auditor.events = events
        auditor.connections = connections
        info.onGatewayChange = { [weak latency] gw in latency?.setGateway(gw) }
        bandwidth.start()
        latency.start()
        info.start()
        processes.start()
        connections.start()
        auditor.start()
        devices.onAutoTick = { [weak self] in self?.scanDevices() }
        // With automatic rescans on, watch the LAN from launch (new devices, ARP spoofing).
        if devices.autoRescan { scanDevices() }
        SnapshotRunner.runIfRequested(model: self)
    }

    func scanDevices() {
        Task {
            // Read the attached networks fresh, so a scan right after launch or a network change is accurate.
            let networks = await NetworkInfoMonitor.attachedNetworks(primary: info.primaryInterface)
            devices.scan(networks: networks)
        }
    }
}

enum Palette {
    static let download = Color(red: 0.20, green: 0.55, blue: 1.00)
    static let upload = Color(red: 1.00, green: 0.55, blue: 0.15)
    static let good = Color.green
    static let warn = Color.yellow
    static let bad = Color.red

    static func latency(_ ms: Double?) -> Color {
        guard let ms else { return .secondary }
        return ms < 30 ? good : ms < 80 ? warn : bad
    }
}

@main
struct Net4nalyzerApp: App {
    @StateObject private var model = AppModel()

    var body: some Scene {
        Window("Net4nalyzer", id: "main") {
            ContentView()
                .environmentObject(model)
                .environmentObject(model.bandwidth)
                .environmentObject(model.latency)
                .environmentObject(model.info)
                .environmentObject(model.processes)
                .environmentObject(model.speedTest)
                .environmentObject(model.devices)
                .environmentObject(model.events)
                .environmentObject(model.connections)
                .environmentObject(model.auditor)
                .frame(minWidth: 900, minHeight: 620)
        }
        .defaultSize(width: 1100, height: 760)

        MenuBarExtra {
            MenuBarPanel()
                .environmentObject(model)
                .environmentObject(model.bandwidth)
                .environmentObject(model.latency)
                .environmentObject(model.info)
                .environmentObject(model.speedTest)
                .environmentObject(model.events)
        } label: {
            MenuBarLabel(bandwidth: model.bandwidth, events: model.events)
        }
        .menuBarExtraStyle(.window)
    }
}

struct MenuBarLabel: View {
    @ObservedObject var bandwidth: BandwidthMonitor
    @ObservedObject var events: SecurityEventLog

    var body: some View {
        let down = Format.compactByteRate(bandwidth.current.download)
        let up = Format.compactByteRate(bandwidth.current.upload)
        // A warning sign in the menu bar while there are unreviewed security events.
        Text("\(events.unacknowledgedSerious > 0 ? "⚠︎ " : "")↓\(down) ↑\(up)")
            .monospacedDigit()
    }
}
