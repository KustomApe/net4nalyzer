import SwiftUI

enum Section: String, CaseIterable, Identifiable {
    case dashboard, bandwidth, speedTest, latency, wifi, apps, devices, info
    var id: String { rawValue }

    var title: String {
        switch self {
        case .dashboard: "ダッシュボード"
        case .bandwidth: "帯域"
        case .speedTest: "速度テスト"
        case .latency: "遅延 (Ping)"
        case .wifi: "Wi-Fi"
        case .apps: "アプリ別通信"
        case .devices: "LAN 内のデバイス"
        case .info: "ネットワーク情報"
        }
    }

    var icon: String {
        switch self {
        case .dashboard: "gauge.with.dots.needle.67percent"
        case .bandwidth: "chart.xyaxis.line"
        case .speedTest: "speedometer"
        case .latency: "timer"
        case .wifi: "wifi"
        case .apps: "app.connected.to.app.below.fill"
        case .devices: "laptopcomputer.and.iphone"
        case .info: "network"
        }
    }
}

struct ContentView: View {
    @State private var selection: Section? = .dashboard
    @EnvironmentObject private var info: NetworkInfoMonitor

    var body: some View {
        NavigationSplitView {
            List(Section.allCases, selection: $selection) { section in
                Label(section.title, systemImage: section.icon).tag(section)
            }
            .navigationSplitViewColumnWidth(min: 180, ideal: 200)
            .safeAreaInset(edge: .bottom) {
                HStack(spacing: 6) {
                    Circle().fill(info.isConnected ? Color.green : Color.red).frame(width: 8, height: 8)
                    Text(info.isConnected ? "接続中 · \(info.connectionType)" : "オフライン")
                        .font(.caption).foregroundStyle(.secondary)
                    Spacer()
                }
                .padding(12)
            }
        } detail: {
            ScrollView {
                Group {
                    switch selection ?? .dashboard {
                    case .dashboard: DashboardView(selection: $selection)
                    case .bandwidth: BandwidthView()
                    case .speedTest: SpeedTestView()
                    case .latency: LatencyView()
                    case .wifi: WiFiView()
                    case .apps: AppsView()
                    case .devices: DevicesView()
                    case .info: InfoView()
                    }
                }
                .padding(20)
                .frame(maxWidth: .infinity, alignment: .topLeading)
            }
            .navigationTitle((selection ?? .dashboard).title)
        }
        .onReceive(NotificationCenter.default.publisher(for: .selectSection)) { note in
            if let raw = note.object as? String, let s = Section(rawValue: raw) { selection = s }
        }
    }
}
