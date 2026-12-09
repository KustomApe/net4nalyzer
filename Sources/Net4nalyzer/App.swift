import SwiftUI

@MainActor
final class AppModel: ObservableObject {
    let bandwidth = BandwidthMonitor()
    let latency = LatencyMonitor()
    let info = NetworkInfoMonitor()
    let processes = ProcessTrafficMonitor()
    let speedTest = SpeedTestRunner()
    let devices = DeviceScanner()

    init() {
        info.onGatewayChange = { [weak latency] gw in latency?.setGateway(gw) }
        bandwidth.start()
        latency.start()
        info.start()
        processes.start()
        devices.onAutoTick = { [weak self] in self?.scanDevices() }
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
        } label: {
            MenuBarLabel(bandwidth: model.bandwidth)
        }
        .menuBarExtraStyle(.window)
    }
}

struct MenuBarLabel: View {
    @ObservedObject var bandwidth: BandwidthMonitor

    var body: some View {
        let down = Format.compactByteRate(bandwidth.current.download)
        let up = Format.compactByteRate(bandwidth.current.upload)
        Text("↓\(down) ↑\(up)")
            .monospacedDigit()
    }
}
