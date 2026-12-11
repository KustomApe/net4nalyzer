import Foundation

struct LANDevice: Identifiable, Codable, Equatable {
    var id: String { ip }
    let ip: String
    var mac: String?
    /// How the MAC was learned (nil in data saved before this was recorded: ARP).
    var macSource: MACAddress.Source?
    var vendor: String?
    /// IPv6 addresses seen for the device (from Bonjour).
    var ipv6: [String]?
    var hostName: String?
    var bonjourName: String?
    var model: String?
    var services: [String] = []
    var rtt: Double?
    var isOnline = false
    var isGateway = false
    var isThisDevice = false
    var firstSeen: Date
    var lastSeen: Date
    /// User-given name.
    var nickname: String?
    /// Interface the device was seen on (en0, en1…) and a readable label ("Wi-Fi", "有線").
    var interface: String?
    var networkLabel: String?
    // Results of active identification probes.
    var mdnsName: String?
    var netbiosName: String?
    var upnp: UPnPInfo?
    var openPorts: [Int]?
    var tlsName: String?
    var httpTitle: String?
    var ttl: Int?
    /// Marked by the user as their own / known device. Untrusted devices are flagged.
    var trusted: Bool?
    /// Result of the latest on-request inspection (ports with banners, latency).
    var inspection: DeviceInspection?

    var isTrusted: Bool { trusted == true || isThisDevice }

    var displayName: String {
        nickname ?? bonjourName ?? upnp?.displayName ?? netbiosName ?? mdnsName ?? hostName ?? inferredName
            ?? (isGateway ? "ルーター" : isThisDevice ? "この Mac" : vendor ?? "不明なデバイス")
    }

    private var ports: Set<Int> { Set(openPorts ?? []) }

    /// A product guess from probe results, used when the device gives no name of its own.
    var inferredName: String? {
        if let t = tlsName, t.uppercased().contains("TPRI") { return "TP-Link スマートデバイス (Tapo/Kasa)" }
        if ports.contains(62078) { return "iPhone / iPad" }
        if ports.contains(8009) || ports.contains(8008) { return "Chromecast / Google TV" }
        if ports.contains(9100) || ports.contains(631) { return "プリンター" }
        if ports.contains(3389) { return "Windows PC" }
        if ports.contains(554) { return "ネットワークカメラ / レコーダー" }
        if let title = httpTitle { return title }
        if let t = tlsName, !t.isEmpty, t != ip { return t }
        return nil
    }

    /// Operating system family guessed from the ping reply's TTL (on a LAN it arrives undecremented).
    var osHint: String? {
        guard let ttl else { return nil }
        switch ttl {
        case ...64: return "macOS / iOS / Android / Linux 系"
        case ...128: return "Windows 系"
        default: return "組み込み機器（家電・ネットワーク機器など）"
        }
    }

    /// Evidence shown in the detail pane, so a guess can be judged.
    var clues: [String] {
        var c: [String] = []
        if let mac { c.append("MAC: \(mac)（\((macSource ?? .arp).label) より · \(MACAddress.kindLabel(mac))）") }
        if let n = bonjourName { c.append("Bonjour 名: \(n)") }
        if let n = mdnsName { c.append("mDNS 名: \(n)") }
        if let n = netbiosName { c.append("NetBIOS 名: \(n)") }
        if let h = hostName { c.append("DNS 逆引き: \(h)") }
        if let u = upnp {
            c.append("UPnP: " + [u.friendlyName, u.manufacturer, u.modelName, u.modelNumber].compactMap { $0 }.joined(separator: " / "))
        }
        if let t = tlsName { c.append("TLS 証明書: \(t)") }
        if let t = httpTitle { c.append("Web ページ: \(t)") }
        if let p = openPorts, !p.isEmpty { c.append("開いているポート: " + p.map(String.init).joined(separator: ", ")) }
        if let ttl, let os = osHint { c.append("TTL \(ttl) → \(os)") }
        return c
    }

    var ipSortKey: UInt32 {
        ip.split(separator: ".").compactMap { UInt32($0) }.reduce(0) { $0 << 8 | $1 }
    }

    enum Kind: String { case router, mac, desktop, phone, tablet, tv, speaker, printer, nas, homeKit, camera, computer, appliance, unknown }

    var kind: Kind {
        if isGateway { return .router }
        let m = (model ?? "").lowercased()
        let s = Set(services)
        if isThisDevice || m.hasPrefix("macbook") || m.hasPrefix("mac1") || m.hasPrefix("mac") && m.contains(",") { return .mac }
        if m.hasPrefix("imac") || m.hasPrefix("macmini") || m.hasPrefix("macpro") || m.hasPrefix("macstudio") { return .desktop }
        if m.hasPrefix("iphone") { return .phone }
        if m.hasPrefix("ipad") { return .tablet }
        if m.hasPrefix("appletv") || s.contains("_googlecast._tcp") || s.contains("_amzn-wplay._tcp") { return .tv }
        if m.hasPrefix("audioaccessory") || s.contains("_sonos._tcp") || s.contains("_spotify-connect._tcp") { return .speaker }
        if s.contains(where: { ["_ipp._tcp", "_ipps._tcp", "_printer._tcp", "_pdl-datastream._tcp", "_uscan._tcp", "_scanner._tcp"].contains($0) }) { return .printer }
        if s.contains("_smb._tcp") || s.contains("_afpovertcp._tcp") || s.contains("_nfs._tcp") { return .nas }
        if s.contains("_hap._tcp") || s.contains("_homekit._tcp") || s.contains("_matter._tcp") { return .homeKit }
        if s.contains("_airplay._tcp") || s.contains("_raop._tcp") { return .speaker }
        if s.contains("_companion-link._tcp") { return .phone }
        if s.contains("_ssh._tcp") || s.contains("_rfb._tcp") || s.contains("_workstation._tcp") { return .computer }
        // Active probe evidence.
        let deviceType = upnp?.deviceType ?? ""
        if ports.contains(62078) { return .phone }
        if ports.contains(8008) || ports.contains(8009) || deviceType.contains("MediaRenderer") { return .tv }
        if ports.contains(9100) || ports.contains(631) || deviceType.contains("Printer") { return .printer }
        if ports.contains(554) { return .camera }
        if deviceType.contains("MediaServer") { return .nas }
        if tlsName?.uppercased().contains("TPRI") == true || ports.contains(1883) { return .homeKit }
        if ports.contains(3389) || ports.contains(445) || netbiosName != nil { return .computer }
        if let ttl, ttl > 128 { return .appliance }
        return .unknown
    }

    var kindLabel: String {
        switch kind {
        case .router: "ルーター"
        case .mac: "Mac"
        case .desktop: "デスクトップ"
        case .phone: "スマートフォン"
        case .tablet: "タブレット"
        case .tv: "テレビ / ストリーミング"
        case .speaker: "スピーカー / AirPlay"
        case .printer: "プリンター / スキャナー"
        case .nas: "ファイル共有 / NAS"
        case .homeKit: "スマートホーム"
        case .camera: "カメラ"
        case .computer: "コンピューター"
        case .appliance: "家電 / IoT 機器"
        case .unknown: "不明"
        }
    }

    var symbol: String {
        switch kind {
        case .router: "wifi.router"
        case .mac: "laptopcomputer"
        case .desktop: "desktopcomputer"
        case .phone: "iphone"
        case .tablet: "ipad"
        case .tv: "appletv"
        case .speaker: "hifispeaker"
        case .printer: "printer"
        case .nas: "externaldrive.connected.to.line.below"
        case .homeKit: "homekit"
        case .camera: "web.camera"
        case .computer: "pc"
        case .appliance: "powerplug"
        case .unknown: "questionmark.square.dashed"
        }
    }
}

/// One IPv4 network this Mac is attached to.
struct LocalNetwork: Hashable {
    let interface: String
    let ip: String
    let netmask: String
    let gateway: String?
    let isWiFi: Bool

    var label: String { "\(isWiFi ? "Wi-Fi" : "有線") (\(interface))" }

    var cidr: String {
        let bits = netmask.split(separator: ".").compactMap { UInt8($0) }.map { $0.nonzeroBitCount }.reduce(0, +)
        let parts = ip.split(separator: ".").compactMap { UInt8($0) }
        let maskParts = netmask.split(separator: ".").compactMap { UInt8($0) }
        guard parts.count == 4, maskParts.count == 4 else { return ip }
        return zip(parts, maskParts).map { String($0 & $1) }.joined(separator: ".") + "/\(bits)"
    }
}

/// Finds devices on the local IPv4 subnets: ICMP sweep, ARP cache, Bonjour and reverse DNS.
@MainActor
final class DeviceScanner: ObservableObject {
    enum Phase: Equatable { case idle, pinging(done: Int, total: Int), bonjour, resolving, identifying }

    @Published private(set) var devices: [LANDevice] = []
    @Published private(set) var phase: Phase = .idle
    @Published private(set) var lastScan: Date?
    @Published private(set) var subnetDescription: String?
    @Published private(set) var scannedNetworks: [LocalNetwork] = []
    @Published private(set) var note: String?
    @Published var autoRescan = UserDefaults.standard.bool(forKey: "autoRescan") {
        didSet { UserDefaults.standard.set(autoRescan, forKey: "autoRescan"); scheduleAuto() }
    }
    /// ARP spoofing findings from the latest scan (gateway MAC changed, one MAC on several IPs).
    @Published private(set) var spoofWarnings: [String] = []
    /// Outcome of the last Wake-on-LAN request, shown under the list.
    @Published var wakeNote: String?
    /// IPs being inspected right now.
    @Published private(set) var inspecting: Set<String> = []

    weak var events: SecurityEventLog?

    private var autoTimer: Timer?
    private let storeURL: URL = {
        let dir = FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask)[0]
            .appendingPathComponent("Net4nalyzer", isDirectory: true)
        try? FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        return dir.appendingPathComponent("devices.json")
    }()

    var isScanning: Bool { phase != .idle }
    var onlineCount: Int { devices.filter(\.isOnline).count }
    var untrustedOnline: [LANDevice] { devices.filter { $0.isOnline && !$0.isTrusted } }

    init() {
        if let data = try? Data(contentsOf: storeURL),
           var saved = try? JSONDecoder().decode([LANDevice].self, from: data) {
            for i in saved.indices { saved[i].isOnline = false; saved[i].rtt = nil }
            devices = saved.sorted { $0.ipSortKey < $1.ipSortKey }
        }
        scheduleAuto()
    }

    func setTrusted(_ device: LANDevice, _ trusted: Bool) {
        guard let i = devices.firstIndex(where: { $0.ip == device.ip }) else { return }
        devices[i].trusted = trusted
        save()
    }

    /// Trust every device currently online (for a first setup at home).
    func trustAllOnline() {
        for i in devices.indices where devices[i].isOnline { devices[i].trusted = true }
        save()
    }

    /// Devices seen for the first time during the latest scan (only meaningful after the first scan ever).
    func isNew(_ d: LANDevice) -> Bool {
        guard let lastScan, devices.contains(where: { $0.firstSeen < lastScan.addingTimeInterval(-120) }) else { return false }
        return d.firstSeen >= lastScan.addingTimeInterval(-120)
    }

    func rename(_ device: LANDevice, to name: String) {
        guard let i = devices.firstIndex(where: { $0.ip == device.ip }) else { return }
        devices[i].nickname = name.isEmpty ? nil : name
        save()
    }

    /// Looks closer at one device: more ports with banners, web server, latency.
    func inspect(_ device: LANDevice) {
        let ip = device.ip
        guard !inspecting.contains(ip) else { return }
        inspecting.insert(ip)
        Task {
            let result = await DeviceInspector.inspect(ip)
            inspecting.remove(ip)
            guard let i = devices.firstIndex(where: { $0.ip == ip }) else { return }
            devices[i].inspection = result
            // Fold what was learned into the identification clues.
            let open = result.ports.map(\.port)
            devices[i].openPorts = Array(Set(devices[i].openPorts ?? []).union(open.filter(DeviceProbe.ports.contains))).sorted()
            devices[i].httpTitle = devices[i].httpTitle ?? result.webTitle
            devices[i].tlsName = devices[i].tlsName ?? result.tlsName
            save()
        }
    }

    /// Sends a Wake-on-LAN packet to the device's MAC on the subnet it was last seen on.
    func wake(_ device: LANDevice) {
        guard let mac = device.mac else { return }
        let net = scannedNetworks.first { $0.interface == device.interface } ?? scannedNetworks.first
        var targets = ["255.255.255.255"]
        if let net, let b = WakeOnLAN.broadcast(ip: net.ip, mask: net.netmask) { targets.insert(b, at: 0) }
        let ok = WakeOnLAN.send(mac: mac, to: targets)
        wakeNote = ok
            ? "\(device.displayName) (\(mac)) に起動パケットを送りました。対応機器なら数十秒で起動します。"
            : "起動パケットを送れませんでした。"
        if ok, !device.isOnline {
            // Look again once it has had time to boot.
            Task {
                try? await Task.sleep(for: .seconds(30))
                if !isScanning { onAutoTick?() }
            }
        }
    }

    func forget(_ device: LANDevice) {
        devices.removeAll { $0.ip == device.ip }
        save()
    }

    func forgetOffline() {
        devices.removeAll { !$0.isOnline }
        save()
    }

    func scan(networks: [LocalNetwork]) {
        guard !isScanning else { return }
        // Hosts per network; a device belongs to the first network whose range contains it.
        let plans: [(net: LocalNetwork, hosts: [String])] = networks.compactMap { n in
            Self.hosts(ip: n.ip, mask: n.netmask).map { (n, $0) }
        }
        guard !plans.isEmpty else {
            note = "IPv4 のローカルネットワークに接続していません。"
            return
        }
        scannedNetworks = plans.map(\.net)
        note = plans.contains { $0.hosts.count >= 1022 } ? "サブネットが大きいため、自分の周辺 1022 アドレスのみスキャンしています。" : nil
        subnetDescription = plans.map { "\($0.net.label) \($0.net.cidr)" }.joined(separator: " · ")
        var networkOf: [String: LocalNetwork] = [:]
        for plan in plans.reversed() { for ip in plan.hosts { networkOf[ip] = plan.net } }
        let hosts = plans.flatMap(\.hosts)

        Task {
            // The vendor registry downloads/loads in parallel with the sweep.
            let ouiTask = Task.detached { await OUI.prepare() }

            // 1. ICMP sweep, a batch at a time.
            var alive: [String: Double] = [:]
            var ttls: [String: Int] = [:]
            let batch = 48
            for start in stride(from: 0, to: hosts.count, by: batch) {
                phase = .pinging(done: start, total: hosts.count)
                let slice = hosts[start..<min(start + batch, hosts.count)]
                let found = await withTaskGroup(of: (String, (rtt: Double, ttl: Int?)?).self) { group in
                    for ip in slice { group.addTask { (ip, await Self.ping(ip)) } }
                    var out: [(String, (rtt: Double, ttl: Int?)?)] = []
                    for await r in group { out.append(r) }
                    return out
                }
                for (ip, reply) in found {
                    if let reply { alive[ip] = reply.rtt; ttls[ip] = reply.ttl }
                }
            }

            // 2. ARP cache (MAC addresses; also hosts that ignore ping).
            let arp = await Self.arpTable(interface: nil).filter { networkOf[$0.key] != nil }
            // This Mac's real MAC per interface, from its DHCP request (apps only see a masked one).
            let ownMACs = Dictionary(await AddressConfig.load(for: plans.map(\.net)).compactMap { c in
                c.clientMAC.map { (c.interface, $0) }
            }, uniquingKeysWith: { a, _ in a })

            // 3. Bonjour names and services.
            phase = .bonjour
            let bonjour = await BonjourDiscovery().discover(seconds: 6)

            // 4. Merge and reverse DNS.
            phase = .resolving
            await ouiTask.value
            let now = Date()
            var ips = Set(alive.keys).union(arp.keys).union(bonjour.keys.filter { networkOf[$0] != nil })
            ips.formUnion(plans.map(\.net.ip))
            let names = await Self.reverseLookup(Array(ips))
            let gateways = Set(plans.compactMap(\.net.gateway))
            let ownIPs = Set(plans.map(\.net.ip))

            var byIP = Dictionary(uniqueKeysWithValues: devices.map { ($0.ip, $0) })
            let hadHistory = !devices.isEmpty
            let knownMACs = Set(devices.compactMap(\.mac))
            var spoof: [String] = []
            for key in byIP.keys { byIP[key]?.isOnline = false; byIP[key]?.rtt = nil }
            for ip in ips {
                var d = byIP[ip] ?? LANDevice(ip: ip, firstSeen: now, lastSeen: now)
                d.isOnline = true
                d.lastSeen = now
                d.rtt = alive[ip]
                if let ttl = ttls[ip] { d.ttl = ttl }
                d.isGateway = gateways.contains(ip)
                d.isThisDevice = ownIPs.contains(ip)
                d.interface = networkOf[ip]?.interface
                d.networkLabel = networkOf[ip]?.label
                if let mac = arp[ip], mac != "02:00:00:00:00:00" {
                    // The router's MAC changing is the classic sign of ARP spoofing (a man-in-the-middle).
                    if d.isGateway, let old = d.mac, old != mac, (d.macSource ?? .arp) == .arp {
                        let msg = "ルーター \(ip) の MAC アドレスが \(old) から \(mac) に変わりました"
                        spoof.append(msg)
                        events?.record(.critical, .arp, "ルーターのなりすましの疑い",
                                       msg + "。ルーターを交換していなければ、LAN 内の機器が通信を横取りしている可能性があります。",
                                       key: "gwmac|\(ip)|\(mac)", quiet: 86400)
                    }
                    adopt(mac, .arp, into: &d)
                }
                if let name = names[ip] { d.hostName = name }
                if let b = bonjour[ip] {
                    d.bonjourName = b.name ?? d.bonjourName
                    if d.bonjourName == nil, d.hostName == nil { d.bonjourName = b.fallbackName }
                    d.model = b.model ?? d.model
                    d.services = Array(Set(d.services).union(b.serviceTypes)).sorted()
                    if d.hostName == nil { d.hostName = b.hostName }
                    if !b.ipv6.isEmpty { d.ipv6 = Array(Set(d.ipv6 ?? []).union(b.ipv6)).sorted() }
                    if let mac = b.mac { adopt(mac, .airplay, into: &d) }
                }
                if d.isThisDevice, let iface = d.interface, let mac = ownMACs[iface] { adopt(mac, .dhcp, into: &d) }
                if let mac = (d.ipv6 ?? []).lazy.compactMap(MACAddress.fromEUI64).first { adopt(mac, .eui64, into: &d) }
                if d.isThisDevice, d.bonjourName == nil { d.bonjourName = Host.current().localizedName }
                byIP[ip] = d
            }
            devices = byIP.values.sorted { $0.ipSortKey < $1.ipSortKey }

            // One MAC answering for several IPs, one of them the router, means someone claims to be the router.
            let gatewayMACs = Set(devices.filter { $0.isOnline && $0.isGateway }.compactMap(\.mac))
            for (mac, group) in Dictionary(grouping: devices.filter { $0.isOnline && $0.mac != nil }, by: { $0.mac! }) where group.count > 1 {
                guard gatewayMACs.contains(mac) else { continue }
                let ipsText = group.map(\.ip).sorted().joined(separator: ", ")
                let msg = "MAC アドレス \(mac) がルーターを含む複数の IP (\(ipsText)) で応答しています"
                spoof.append(msg)
                events?.record(.critical, .arp, "ARP スプーフィングの疑い", msg + "。通信が盗聴・改ざんされている可能性があります。",
                               key: "dupmac|\(mac)|\(ipsText)", quiet: 86400)
            }
            spoofWarnings = spoof

            // Devices never seen before (after the very first scan).
            if hadHistory {
                for d in devices where d.isOnline && d.firstSeen == now && !d.isThisDevice && !(d.mac.map(knownMACs.contains) ?? false) {
                    events?.record(.warning, .device, "新しい機器が LAN に接続しました: \(d.ip)",
                                   [d.vendor, d.hostName ?? d.bonjourName, d.networkLabel].compactMap { $0 }.joined(separator: " · ")
                                       + "\n心当たりがなければ Wi-Fi のパスワードを変更してください。",
                                   key: "newdev|\(d.ip)|\(d.mac ?? "")", quiet: 86400)
                }
            }

            // 5. Active identification: UPnP for everyone, then per-device probes.
            phase = .identifying
            let upnp = await DeviceProbe.ssdp(from: Array(ownIPs))
            let targets = ips.filter { !ownIPs.contains($0) }
            let probes = await withTaskGroup(of: (String, ProbeResult).self) { group in
                for ip in targets { group.addTask { (ip, await DeviceProbe.probe(ip, upnp: upnp[ip])) } }
                var out: [String: ProbeResult] = [:]
                for await (ip, r) in group { out[ip] = r }
                return out
            }
            for (ip, p) in probes {
                guard var d = byIP[ip] else { continue }
                d.mdnsName = p.mdnsName ?? d.mdnsName
                d.netbiosName = p.netbiosName ?? d.netbiosName
                d.upnp = p.upnp ?? d.upnp
                if let mac = p.netbiosMAC { adopt(mac, .netbios, into: &d) }
                if let mac = p.upnp?.macAddress { adopt(mac, .upnp, into: &d) }
                d.openPorts = p.openPorts
                d.tlsName = p.tlsName ?? d.tlsName
                d.httpTitle = p.httpTitle ?? d.httpTitle
                byIP[ip] = d
            }
            // Keep inspections that finished while this scan was running.
            for d in devices where d.inspection != nil { byIP[d.ip]?.inspection = d.inspection }
            devices = byIP.values.sorted { $0.ipSortKey < $1.ipSortKey }
            lastScan = now
            phase = .idle
            save()
        }
    }

    /// Records a MAC unless a more reliable source already gave one.
    private func adopt(_ mac: String, _ source: MACAddress.Source, into d: inout LANDevice) {
        let rank: [MACAddress.Source] = [.arp, .dhcp, .netbios, .airplay, .upnp, .eui64]
        if d.mac != nil, d.mac != mac,
           let current = rank.firstIndex(of: d.macSource ?? .arp), let new = rank.firstIndex(of: source), new > current { return }
        // A known device that moved to a new IP keeps its trust and name.
        if d.mac == nil, let prior = devices.first(where: { $0.mac == mac && $0.ip != d.ip }) {
            d.trusted = d.trusted ?? prior.trusted
            d.nickname = d.nickname ?? prior.nickname
        }
        d.mac = mac
        d.macSource = source
        d.vendor = OUI.vendor(for: mac)
    }

    private func scheduleAuto() {
        autoTimer?.invalidate()
        autoTimer = nil
        guard autoRescan else { return }
        autoTimer = Timer.scheduledTimer(withTimeInterval: 120, repeats: true) { [weak self] _ in
            MainActor.assumeIsolated { self?.onAutoTick?() }
        }
    }

    /// Set by the owner, so automatic rescans use current network info.
    var onAutoTick: (() -> Void)?

    private func save() {
        if let data = try? JSONEncoder().encode(devices) { try? data.write(to: storeURL) }
    }

    // MARK: - Helpers

    /// Host addresses of the subnet, excluding network and broadcast. Large subnets are clipped around our own address.
    nonisolated static func hosts(ip: String, mask: String) -> [String]? {
        func parse(_ s: String) -> UInt32? {
            let p = s.split(separator: ".").compactMap { UInt32($0) }
            return p.count == 4 ? p.reduce(0) { $0 << 8 | $1 } : nil
        }
        guard let a = parse(ip), let m = parse(mask), m != 0 else { return nil }
        let network = a & m
        let broadcast = network | ~m
        guard broadcast > network + 1 else { return nil }
        var lo = network + 1, hi = broadcast - 1
        if hi - lo > 1021 { lo = max(lo, a &- 511); hi = min(hi, lo + 1021) }
        return (lo...hi).map { "\($0 >> 24).\($0 >> 16 & 255).\($0 >> 8 & 255).\($0 & 255)" }
    }

    nonisolated static func ping(_ ip: String) async -> (rtt: Double, ttl: Int?)? {
        guard let out = await Shell.run("/sbin/ping", ["-n", "-c", "1", "-t", "1", ip], timeout: 3),
              let r = out.range(of: #"time=([0-9.]+)"#, options: .regularExpression),
              let rtt = Double(out[r].dropFirst(5)) else { return nil }
        let ttl = out.range(of: #"ttl=([0-9]+)"#, options: .regularExpression).flatMap { Int(out[$0].dropFirst(4)) }
        return (rtt, ttl)
    }

    /// `arp -an` lines: "? (192.168.1.1) at aa:bb:cc:dd:ee:ff on en0 ifscope [ethernet]"
    nonisolated static func arpTable(interface: String?) async -> [String: String] {
        guard let out = await Shell.run("/usr/sbin/arp", ["-an"], timeout: 5) else { return [:] }
        var table: [String: String] = [:]
        for line in out.split(separator: "\n") {
            let parts = line.split(separator: " ")
            guard parts.count >= 6, parts[2] == "at",
                  let open = parts[1].firstIndex(of: "("), let close = parts[1].firstIndex(of: ")") else { continue }
            let ip = String(parts[1][parts[1].index(after: open)..<close])
            let mac = String(parts[3])
            if let interface, parts[5] != interface { continue }
            guard mac.contains(":"), mac != "ff:ff:ff:ff:ff:ff", !ip.hasPrefix("224."), !ip.hasPrefix("169.254.") else { continue }
            // arp prints "a:b:c" without zero padding.
            let padded = mac.split(separator: ":").map { $0.count == 1 ? "0" + $0 : String($0) }.joined(separator: ":")
            if padded == "02:00:00:00:00:00" { continue } // masked by the OS
            table[ip] = padded
        }
        return table
    }

    nonisolated static func reverseLookup(_ ips: [String]) async -> [String: String] {
        await withTaskGroup(of: (String, String?).self) { group in
            for ip in ips {
                group.addTask {
                    // Race the blocking lookup against a 2 s timeout.
                    await withTaskGroup(of: String?.self) { inner in
                        inner.addTask { await reverseName(ip) }
                        inner.addTask { try? await Task.sleep(for: .seconds(2)); return nil }
                        let first = await inner.next() ?? nil
                        inner.cancelAll()
                        return (ip, first)
                    }
                }
            }
            var out: [String: String] = [:]
            for await (ip, name) in group { if let name { out[ip] = name } }
            return out
        }
    }

    nonisolated private static func reverseName(_ ip: String) async -> String? {
        await withCheckedContinuation { cont in
            DispatchQueue.global(qos: .utility).async {
                var sin = sockaddr_in()
                sin.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
                sin.sin_family = sa_family_t(AF_INET)
                inet_pton(AF_INET, ip, &sin.sin_addr)
                var host = [CChar](repeating: 0, count: Int(NI_MAXHOST))
                let rc = withUnsafePointer(to: &sin) {
                    $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                        getnameinfo($0, socklen_t(MemoryLayout<sockaddr_in>.size), &host, socklen_t(host.count), nil, 0, NI_NAMEREQD)
                    }
                }
                guard rc == 0 else { cont.resume(returning: nil); return }
                var name = String(cString: host)
                for suffix in [".local", ".lan", ".home", ".localdomain"] where name.hasSuffix(suffix) {
                    name.removeLast(suffix.count)
                }
                cont.resume(returning: name == ip ? nil : name)
            }
        }
    }
}
