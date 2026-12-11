import Foundation
import Network
import CoreWLAN
import SystemConfiguration

struct WiFiInfo: Equatable {
    var ssid: String?
    var rssi: Int
    var noise: Int
    var txRate: Double
    var channel: Int?
    var band: String?
    var channelWidth: String?
    var phyMode: String?
    var security: String?

    var snr: Int { rssi - noise }

    /// 0...4 bars from RSSI.
    var bars: Int {
        switch rssi {
        case (-55)...: 4
        case (-67)...: 3
        case (-75)...: 2
        case (-85)...: 1
        default: 0
        }
    }

    var qualityLabel: String {
        ["非常に弱い", "弱い", "普通", "良好", "非常に良好"][bars]
    }
}

struct WiFiPoint: Identifiable {
    let id = UUID()
    let date: Date
    let rssi: Int
    let noise: Int
}

/// Connection type, addresses, DNS, public IP and Wi-Fi radio details.
@MainActor
final class NetworkInfoMonitor: ObservableObject {
    @Published private(set) var isConnected = true
    @Published private(set) var connectionType = "—"
    @Published private(set) var isExpensive = false
    @Published private(set) var isConstrained = false
    @Published private(set) var primaryInterface: String?
    @Published private(set) var localIPv4: String?
    @Published private(set) var netmask: String?
    /// Every IPv4 network this Mac is attached to (e.g. wired and Wi-Fi at once).
    @Published private(set) var localNetworks: [LocalNetwork] = []
    @Published private(set) var localIPv6: String?
    @Published private(set) var gateway: String?
    @Published private(set) var dnsServers: [String] = []
    @Published private(set) var publicIP: String?
    @Published private(set) var publicIPv6: String?
    @Published private(set) var macAddress: String?
    @Published private(set) var mtu: Int?
    @Published private(set) var wifi: WiFiInfo?
    @Published private(set) var wifiHistory: [WiFiPoint] = []
    /// DHCP lease and IPv6 router advertisement, per attached network.
    @Published private(set) var addressConfigs: [AddressConfig] = []

    var onGatewayChange: ((String?) -> Void)?

    private let pathMonitor = NWPathMonitor()
    private var timer: Timer?
    private var wifiTimer: Timer?

    func start() {
        pathMonitor.pathUpdateHandler = { [weak self] path in
            Task { @MainActor in self?.apply(path) }
        }
        pathMonitor.start(queue: .global(qos: .utility))
        refresh()
        timer = Timer.scheduledTimer(withTimeInterval: 30, repeats: true) { [weak self] _ in
            MainActor.assumeIsolated { self?.refresh() }
        }
        wifiTimer = Timer.scheduledTimer(withTimeInterval: 2, repeats: true) { [weak self] _ in
            MainActor.assumeIsolated { self?.refreshWiFi() }
        }
    }

    private func apply(_ path: NWPath) {
        isConnected = path.status == .satisfied
        isExpensive = path.isExpensive
        isConstrained = path.isConstrained
        if path.usesInterfaceType(.wiredEthernet) { connectionType = "有線 (Ethernet)" }
        else if path.usesInterfaceType(.wifi) { connectionType = "Wi-Fi" }
        else if path.usesInterfaceType(.cellular) { connectionType = "モバイル" }
        else if path.status == .satisfied { connectionType = "その他" }
        else { connectionType = "未接続" }
        refresh()
    }

    func refresh() {
        Task {
            let route = await Shell.run("/sbin/route", ["-n", "get", "default"], timeout: 3) ?? ""
            let gw = Self.field("gateway", in: route)
            let iface = Self.field("interface", in: route)
            primaryInterface = iface
            if gw != gateway { gateway = gw; onGatewayChange?(gw) }
            if let iface {
                let addrs = Self.addresses(for: iface)
                localIPv4 = addrs.v4
                netmask = addrs.mask
                localIPv6 = addrs.v6
                // macOS hides the real address from apps as 02:00:00:00:00:00.
                macAddress = addrs.mac == "02:00:00:00:00:00" ? "非公開（macOS により保護）" : addrs.mac
                mtu = addrs.mtu
            }
            dnsServers = Self.dnsServers()
            localNetworks = await Self.attachedNetworks(primary: iface)
            addressConfigs = await AddressConfig.load(for: localNetworks)
            refreshWiFi()
            publicIP = await Self.fetchPublicIP("https://api.ipify.org")
            publicIPv6 = await Self.fetchPublicIP("https://api6.ipify.org")
            if publicIPv6 == publicIP { publicIPv6 = nil }
        }
    }

    private func refreshWiFi() {
        guard let interface = CWWiFiClient.shared().interface(), interface.powerOn(),
              interface.rssiValue() != 0 else {
            if wifi != nil { wifi = nil }
            return
        }
        let ch = interface.wlanChannel()
        let info = WiFiInfo(
            ssid: interface.ssid(),
            rssi: interface.rssiValue(),
            noise: interface.noiseMeasurement(),
            txRate: interface.transmitRate(),
            channel: ch?.channelNumber,
            band: ch.map { Self.bandName($0.channelBand) },
            channelWidth: ch.map { Self.widthName($0.channelWidth) },
            phyMode: Self.phyName(interface.activePHYMode()),
            security: Self.securityName(interface.security()))
        wifi = info
        wifiHistory.append(WiFiPoint(date: .now, rssi: info.rssi, noise: info.noise))
        if wifiHistory.count > 90 { wifiHistory.removeFirst(wifiHistory.count - 90) }
    }

    // MARK: - Helpers

    /// IPv4 networks on en* interfaces, with each interface's default gateway from the routing table.
    nonisolated static func attachedNetworks(primary: String?) async -> [LocalNetwork] {
        var gateways: [String: String] = [:]
        if let table = await Shell.run("/usr/sbin/netstat", ["-rn", "-f", "inet"], timeout: 3) {
            for line in table.split(separator: "\n") {
                let cols = line.split(separator: " ", omittingEmptySubsequences: true)
                guard cols.count >= 4, cols[0] == "default", cols[1].contains(".") else { continue }
                let iface = String(cols[3])
                if gateways[iface] == nil { gateways[iface] = String(cols[1]) }
            }
        }
        let wifiName = CWWiFiClient.shared().interface()?.interfaceName
        var result: [LocalNetwork] = []
        var ifaddr: UnsafeMutablePointer<ifaddrs>?
        guard getifaddrs(&ifaddr) == 0, let first = ifaddr else { return [] }
        defer { freeifaddrs(ifaddr) }
        for ptr in sequence(first: first, next: { $0.pointee.ifa_next }) {
            let ifa = ptr.pointee
            let name = String(cString: ifa.ifa_name)
            guard name.hasPrefix("en"), let addr = ifa.ifa_addr, let mask = ifa.ifa_netmask,
                  Int32(addr.pointee.sa_family) == AF_INET,
                  ifa.ifa_flags & UInt32(IFF_UP) != 0, ifa.ifa_flags & UInt32(IFF_RUNNING) != 0 else { continue }
            func text(_ sa: UnsafeMutablePointer<sockaddr>) -> String? {
                var host = [CChar](repeating: 0, count: Int(NI_MAXHOST))
                guard getnameinfo(sa, socklen_t(MemoryLayout<sockaddr_in>.size), &host, socklen_t(host.count),
                                  nil, 0, NI_NUMERICHOST) == 0 else { return nil }
                return String(cString: host)
            }
            guard let ip = text(addr), !ip.hasPrefix("169.254."), let m = text(mask),
                  !result.contains(where: { $0.interface == name }) else { continue }
            result.append(LocalNetwork(interface: name, ip: ip, netmask: m, gateway: gateways[name], isWiFi: name == wifiName))
        }
        // Primary (default-route) network first.
        return result.sorted { ($0.interface == primary ? 0 : 1, $0.interface) < ($1.interface == primary ? 0 : 1, $1.interface) }
    }

    nonisolated private static func field(_ key: String, in text: String) -> String? {
        for line in text.split(separator: "\n") {
            let parts = line.split(separator: ":", maxSplits: 1).map { $0.trimmingCharacters(in: .whitespaces) }
            if parts.count == 2, parts[0] == key { return parts[1] }
        }
        return nil
    }

    nonisolated private static func addresses(for iface: String) -> (v4: String?, mask: String?, v6: String?, mac: String?, mtu: Int?) {
        var v4: String?, mask: String?, v6: String?, mac: String?, mtu: Int?
        var ifaddr: UnsafeMutablePointer<ifaddrs>?
        guard getifaddrs(&ifaddr) == 0, let first = ifaddr else { return (nil, nil, nil, nil, nil) }
        defer { freeifaddrs(ifaddr) }
        for ptr in sequence(first: first, next: { $0.pointee.ifa_next }) {
            let ifa = ptr.pointee
            guard String(cString: ifa.ifa_name) == iface, let addr = ifa.ifa_addr else { continue }
            let family = Int32(addr.pointee.sa_family)
            if family == AF_INET || family == AF_INET6 {
                var host = [CChar](repeating: 0, count: Int(NI_MAXHOST))
                let len = socklen_t(family == AF_INET ? MemoryLayout<sockaddr_in>.size : MemoryLayout<sockaddr_in6>.size)
                if getnameinfo(addr, len, &host, socklen_t(host.count), nil, 0, NI_NUMERICHOST) == 0 {
                    let s = String(cString: host)
                    if family == AF_INET, v4 == nil {
                        v4 = s
                        if let m = ifa.ifa_netmask,
                           getnameinfo(m, len, &host, socklen_t(host.count), nil, 0, NI_NUMERICHOST) == 0 {
                            mask = String(cString: host)
                        }
                    }
                    else if !s.hasPrefix("fe80") { v6 = v6 ?? s }
                }
            } else if family == AF_LINK {
                addr.withMemoryRebound(to: sockaddr_dl.self, capacity: 1) { dl in
                    let d = dl.pointee
                    guard d.sdl_alen == 6 else { return }
                    var data = d.sdl_data
                    let bytes = withUnsafeBytes(of: &data) { Array($0[Int(d.sdl_nlen)..<Int(d.sdl_nlen) + 6]) }
                    mac = bytes.map { String(format: "%02x", $0) }.joined(separator: ":")
                }
                if let data = ifa.ifa_data {
                    mtu = Int(data.assumingMemoryBound(to: if_data.self).pointee.ifi_mtu)
                }
            }
        }
        return (v4, mask, v6, mac, mtu)
    }

    nonisolated private static func dnsServers() -> [String] {
        guard let store = SCDynamicStoreCreate(nil, "net4nalyzer" as CFString, nil, nil),
              let dict = SCDynamicStoreCopyValue(store, "State:/Network/Global/DNS" as CFString) as? [String: Any],
              let servers = dict["ServerAddresses"] as? [String] else { return [] }
        return servers
    }

    nonisolated private static func fetchPublicIP(_ url: String) async -> String? {
        var request = URLRequest(url: URL(string: url)!)
        request.timeoutInterval = 5
        guard let (data, _) = try? await URLSession.shared.data(for: request) else { return nil }
        return String(data: data, encoding: .utf8)?.trimmingCharacters(in: .whitespacesAndNewlines)
    }

    nonisolated private static func bandName(_ band: CWChannelBand) -> String {
        switch band {
        case .band2GHz: "2.4 GHz"
        case .band5GHz: "5 GHz"
        case .band6GHz: "6 GHz"
        default: "不明"
        }
    }

    nonisolated private static func widthName(_ width: CWChannelWidth) -> String {
        switch width {
        case .width20MHz: "20 MHz"
        case .width40MHz: "40 MHz"
        case .width80MHz: "80 MHz"
        case .width160MHz: "160 MHz"
        default: "—"
        }
    }

    nonisolated private static func phyName(_ mode: CWPHYMode) -> String {
        switch mode {
        case .mode11a: "802.11a"
        case .mode11b: "802.11b"
        case .mode11g: "802.11g"
        case .mode11n: "Wi-Fi 4 (802.11n)"
        case .mode11ac: "Wi-Fi 5 (802.11ac)"
        case .mode11ax: "Wi-Fi 6 (802.11ax)"
        default: "その他"
        }
    }

    nonisolated private static func securityName(_ security: CWSecurity) -> String {
        switch security {
        case .none: "なし"
        case .WEP: "WEP"
        case .wpaPersonal, .wpaPersonalMixed: "WPA"
        case .wpa2Personal: "WPA2 パーソナル"
        case .wpa3Personal: "WPA3 パーソナル"
        case .wpa3Transition: "WPA2/WPA3"
        case .wpaEnterprise, .wpaEnterpriseMixed, .wpa2Enterprise: "WPA2 エンタープライズ"
        case .wpa3Enterprise: "WPA3 エンタープライズ"
        case .OWE, .oweTransition: "OWE"
        default: "不明"
        }
    }
}
