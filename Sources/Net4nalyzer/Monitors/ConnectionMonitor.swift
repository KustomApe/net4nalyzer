import Foundation

/// Where an address is: this Mac, the local network (or a VPN range), or the internet.
enum AddressScope: String, Comparable {
    case loopback, local, internet
    static func < (a: Self, b: Self) -> Bool { a.order < b.order }
    private var order: Int { self == .internet ? 0 : self == .local ? 1 : 2 }

    var label: String {
        switch self {
        case .loopback: "この Mac 内"
        case .local: "LAN / VPN"
        case .internet: "インターネット"
        }
    }

    static func of(_ address: String) -> AddressScope {
        let a = address.lowercased()
        if a == "*" || a.hasPrefix("127.") || a == "::1" || a == "localhost" { return .loopback }
        if a.contains(":") {
            // IPv6: link-local, unique-local, IPv4-mapped private.
            if a.hasPrefix("fe80") || a.hasPrefix("fc") || a.hasPrefix("fd") { return .local }
            if a.hasPrefix("::ffff:") { return of(String(a.dropFirst(7))) }
            return .internet
        }
        let p = a.split(separator: ".").compactMap { Int($0) }
        guard p.count == 4 else { return .internet }
        switch (p[0], p[1]) {
        case (10, _), (192, 168), (169, 254): return .local
        case (172, 16...31): return .local
        case (100, 64...127): return .local // CGNAT, also Tailscale
        default: return p[0] >= 224 ? .local : .internet // multicast/broadcast
        }
    }
}

/// A socket waiting for connections.
struct Listener: Identifiable, Hashable {
    var id: String { "\(proto)|\(address)|\(port)|\(pid)" }
    let proto: String // tcp4, tcp6, udp4, udp6
    let address: String
    let port: Int
    let process: String
    let pid: Int
    let signing: SigningStatus
    let path: String?

    /// Reachable from other machines (not bound to loopback only).
    var isExposed: Bool { AddressScope.of(address) != .loopback || address == "*" }
    var isTCP: Bool { proto.hasPrefix("tcp") }
    var service: String? { PortNames.name(port, tcp: isTCP) }
    var bindLabel: String { address == "*" ? "すべてのインターフェース" : AddressScope.of(address) == .loopback ? "この Mac のみ" : address }
}

/// An established (or connecting) flow.
struct NetConnection: Identifiable, Hashable {
    var id: String { "\(proto)|\(localAddress)|\(localPort)|\(remoteAddress)|\(remotePort)|\(pid)" }
    let proto: String
    let localAddress: String
    let localPort: Int
    let remoteAddress: String
    let remotePort: Int
    let state: String
    let process: String
    let pid: Int
    let bytesIn: Double
    let bytesOut: Double
    let inbound: Bool
    let signing: SigningStatus
    let path: String?

    var scope: AddressScope { AddressScope.of(remoteAddress) }
    var service: String? { PortNames.name(inbound ? localPort : remotePort, tcp: proto.hasPrefix("tcp")) }
    var isSuspiciousPort: Bool { !inbound && PortNames.suspicious[remotePort] != nil }
    var stateLabel: String {
        switch state {
        case "Established": "接続中"
        case "SynSent": "接続試行"
        case "SynReceived": "着信処理中"
        case "CloseWait", "FinWait1", "FinWait2", "TimeWait", "Closing", "LastAck": "終了処理中"
        case "": proto.hasPrefix("udp") ? "UDP" : "—"
        default: state
        }
    }
}

enum PortNames {
    /// Remote-access and file-sharing ports: an inbound connection here means someone is using this Mac.
    static let remoteAccess: [Int: String] = [
        22: "SSH (リモートログイン)", 5900: "画面共有 (VNC)", 3283: "リモートマネジメント (ARD)",
        445: "ファイル共有 (SMB)", 548: "ファイル共有 (AFP)", 3031: "リモート Apple イベント",
        3389: "リモートデスクトップ (RDP)", 5938: "TeamViewer", 7070: "AnyDesk", 6568: "AnyDesk",
        21: "FTP", 23: "Telnet",
    ]
    /// Ports commonly used by backdoors, botnets and anonymizers.
    static let suspicious: [Int: String] = [
        23: "Telnet", 1337: "バックドアでよく使われるポート", 31337: "バックドアでよく使われるポート",
        4444: "Metasploit 既定のポート", 5555: "ADB / バックドア", 6666: "IRC (ボットネット)", 6667: "IRC (ボットネット)",
        6697: "IRC (ボットネット)", 9001: "Tor", 9030: "Tor", 9050: "Tor (SOCKS)", 9150: "Tor Browser",
        12345: "NetBus", 20000: "バックドアでよく使われるポート",
    ]
    static let common: [Int: String] = [
        53: "DNS", 67: "DHCP", 68: "DHCP", 80: "HTTP", 88: "Kerberos", 123: "NTP", 137: "NetBIOS", 138: "NetBIOS",
        443: "HTTPS", 993: "IMAPS", 465: "SMTPS", 587: "SMTP", 631: "印刷 (IPP)", 1900: "UPnP (SSDP)",
        3306: "MySQL", 5000: "AirPlay / コントロールセンター", 5223: "Apple プッシュ通知", 5353: "Bonjour (mDNS)",
        5432: "PostgreSQL", 6379: "Redis", 7000: "AirPlay", 8080: "HTTP (代替)", 8443: "HTTPS (代替)",
        27017: "MongoDB", 49152: "AirDrop / 連携機能 (rapportd)",
    ]

    static func name(_ port: Int, tcp: Bool) -> String? {
        remoteAccess[port] ?? common[port] ?? suspicious[port]
    }
}

/// Lists every process's sockets with `nettop` (which, unlike lsof, sees other users' and root processes),
/// and records inbound connections, new listeners, and traffic from unsigned programs.
@MainActor
final class ConnectionMonitor: ObservableObject {
    @Published private(set) var listeners: [Listener] = []
    @Published private(set) var connections: [NetConnection] = []
    @Published private(set) var lastUpdated: Date?
    @Published private(set) var remoteNames: [String: String] = [:]
    @Published var isEnabled = true { didSet { if isEnabled { tick() } } }

    weak var events: SecurityEventLog?
    private var timer: Timer?
    private var inFlight = false
    private var resolving: Set<String> = []
    let ownPID = Int(ProcessInfo.processInfo.processIdentifier)

    /// Listeners seen before, so only new ones are reported. Persisted.
    private var knownListeners: Set<String> {
        get { Set(UserDefaults.standard.stringArray(forKey: "knownListeners") ?? []) }
        set { UserDefaults.standard.set(Array(newValue).sorted(), forKey: "knownListeners") }
    }
    private var hasBaseline: Bool {
        get { UserDefaults.standard.bool(forKey: "knownListenersBaseline") }
        set { UserDefaults.standard.set(newValue, forKey: "knownListenersBaseline") }
    }

    var exposedListeners: [Listener] { listeners.filter(\.isExposed) }
    var inboundConnections: [NetConnection] { connections.filter { $0.inbound && $0.scope != .loopback } }
    var remoteAccessListeners: [Listener] { exposedListeners.filter { $0.isTCP && PortNames.remoteAccess[$0.port] != nil } }

    func start() {
        guard timer == nil else { return }
        tick()
        timer = Timer.scheduledTimer(withTimeInterval: 5, repeats: true) { [weak self] _ in
            MainActor.assumeIsolated { self?.tick() }
        }
    }

    func refresh() { tick() }

    /// Forget the listener baseline: everything listening now becomes "known".
    func resetListenerBaseline() {
        knownListeners = Set(listeners.filter { $0.isExposed && $0.isTCP }.map(Self.baselineKey))
        hasBaseline = true
    }

    private func tick() {
        guard isEnabled, !inFlight else { return }
        inFlight = true
        Task {
            if let out = await Shell.run("/usr/bin/nettop", ["-L", "1", "-n", "-x", "-J", "state,bytes_in,bytes_out"], timeout: 8) {
                let parsed = await Task.detached { Self.parse(out) }.value
                listeners = parsed.listeners
                connections = parsed.connections
                lastUpdated = .now
                analyze()
                resolveNames()
            }
            inFlight = false
        }
    }

    // MARK: - Detection

    private static func baselineKey(_ l: Listener) -> String {
        // Dynamic ports change on every launch; key those by process only.
        "\(l.process)|\(l.proto.prefix(3))|\(l.port >= 49152 ? "dynamic" : String(l.port))"
    }

    private func analyze() {
        guard let events else { return }

        // 1. New exposed TCP listeners.
        let exposed = listeners.filter { $0.isExposed && $0.isTCP && $0.pid != ownPID }
        let keys = Set(exposed.map(Self.baselineKey))
        if !hasBaseline {
            knownListeners = keys
            hasBaseline = true
        } else {
            let new = keys.subtracting(knownListeners)
            if !new.isEmpty {
                for l in exposed where new.contains(Self.baselineKey(l)) {
                    let remote = PortNames.remoteAccess[l.port]
                    events.record(remote != nil ? .critical : .warning, .listener,
                                  "新しい待ち受けポート: \(l.process) が \(l.port) 番",
                                  "\(l.service.map { "\($0) · " } ?? "")\(l.bindLabel) で外部からの接続を受け付けています。署名: \(l.signing.label)\(l.path.map { "\n\($0)" } ?? "")",
                                  key: "listen|" + Self.baselineKey(l), quiet: 86400)
                }
                knownListeners = knownListeners.union(new)
            }
        }

        // 2. Inbound connections from other machines.
        // UDP has no connection state, so only TCP is judged.
        for c in inboundConnections where c.proto.hasPrefix("tcp") && (c.state == "Established" || c.state == "SynReceived") {
            let remoteAccess = PortNames.remoteAccess[c.localPort]
            let fromInternet = c.scope == .internet
            guard remoteAccess != nil || fromInternet else { continue } // LAN chatter (AirDrop, Handoff…) is normal
            let severity: SecurityEvent.Severity = fromInternet ? .critical : .warning
            events.record(severity, .connection,
                          "\(c.scope.label) から着信: \(remoteAccess ?? "\(c.localPort) 番ポート")",
                          "\(c.remoteAddress):\(c.remotePort) → \(c.process) (PID \(c.pid)) の \(c.localPort) 番ポート",
                          key: "in|\(c.remoteAddress)|\(c.localPort)")
        }

        // 3. Outbound connections to ports associated with malware/anonymizers.
        for c in connections where c.isSuspiciousPort && c.scope == .internet {
            events.record(.warning, .connection, "不審なポートへの通信: \(c.process) → \(c.remotePort) 番",
                          "\(PortNames.suspicious[c.remotePort] ?? "") · 接続先 \(c.remoteAddress)",
                          key: "sus|\(c.process)|\(c.remoteAddress)|\(c.remotePort)", quiet: 86400)
        }

        // 4. Programs without a valid signature talking to the internet.
        for c in connections where c.scope == .internet && c.pid != ownPID {
            switch c.signing {
            case .unsigned, .invalid:
                events.record(.warning, .connection, "\(c.signing.label)のプログラムが外部と通信: \(c.process)",
                              "\(c.path ?? "") → \(c.remoteAddress):\(c.remotePort)", key: "sign|\(c.path ?? c.process)", quiet: 86400)
            default: break
            }
        }
    }

    private func resolveNames() {
        let ips = Set(connections.filter { $0.scope == .internet && !$0.remoteAddress.contains(":") }.map(\.remoteAddress))
            .subtracting(remoteNames.keys).subtracting(resolving)
        guard !ips.isEmpty else { return }
        resolving.formUnion(ips)
        Task {
            let names = await DeviceScanner.reverseLookup(Array(ips))
            for ip in ips { remoteNames[ip] = names[ip] ?? "" }
            resolving.subtract(ips)
        }
    }

    // MARK: - Parsing

    /// nettop CSV: a process line ("name.pid,,in,out,") followed by its sockets
    /// ("tcp4 192.168.1.2:55565<->17.57.145.151:5223,Established,in,out,"). IPv6 uses "." before the port.
    nonisolated static func parse(_ text: String) -> (listeners: [Listener], connections: [NetConnection]) {
        struct Raw { let proto, la: String; let lp: Int; let ra: String; let rp: Int; let state: String; let process: String; let pid: Int; let rx, tx: Double }
        var raws: [Raw] = []
        var process = "", pid = 0
        for line in text.split(separator: "\n") {
            let cols = line.split(separator: ",", omittingEmptySubsequences: false).map(String.init)
            guard let first = cols.first, !first.isEmpty else { continue }
            let isSocket = ["tcp4 ", "tcp6 ", "udp4 ", "udp6 "].contains { first.hasPrefix($0) }
            if !isSocket {
                if let dot = first.lastIndex(of: "."), let p = Int(first[first.index(after: dot)...]) {
                    process = String(first[..<dot]); pid = p
                }
                continue
            }
            let proto = String(first.prefix(4))
            let ends = first.dropFirst(5).components(separatedBy: "<->")
            guard ends.count == 2, let local = endpoint(ends[0], v6: proto.hasSuffix("6")),
                  let remote = endpoint(ends[1], v6: proto.hasSuffix("6")) else { continue }
            raws.append(Raw(proto: proto, la: local.addr, lp: local.port, ra: remote.addr, rp: remote.port,
                            state: cols.count > 1 ? cols[1] : "", process: process, pid: pid,
                            rx: cols.count > 2 ? Double(cols[2]) ?? 0 : 0, tx: cols.count > 3 ? Double(cols[3]) ?? 0 : 0))
        }

        var names: [Int: (String, String?, SigningStatus)] = [:]
        func info(_ r: Raw) -> (String, String?, SigningStatus) {
            if let hit = names[r.pid] { return hit }
            let path = CodeSigning.path(pid: r.pid)
            let name = ProcessTrafficMonitor.fullName(pid: r.pid) ?? r.process
            let v = (name, path, path.map(CodeSigning.status(path:)) ?? .unknown)
            names[r.pid] = v
            return v
        }

        var listeners: [Listener] = []
        var listenPorts: Set<String> = []
        for r in raws {
            let isListen = r.proto.hasPrefix("tcp") ? r.state == "Listen" : (r.ra == "*" && r.lp > 0)
            guard isListen else { continue }
            let (name, path, sign) = info(r)
            listeners.append(Listener(proto: r.proto, address: r.la, port: r.lp, process: name, pid: r.pid, signing: sign, path: path))
            listenPorts.insert("\(r.proto.prefix(3))|\(r.lp)")
        }
        var connections: [NetConnection] = []
        for r in raws where r.ra != "*" && r.state != "Listen" && r.state != "Closed" {
            let (name, path, sign) = info(r)
            connections.append(NetConnection(proto: r.proto, localAddress: r.la, localPort: r.lp, remoteAddress: r.ra, remotePort: r.rp,
                                             state: r.state, process: name, pid: r.pid, bytesIn: r.rx, bytesOut: r.tx,
                                             inbound: listenPorts.contains("\(r.proto.prefix(3))|\(r.lp)"), signing: sign, path: path))
        }
        // One row per (proto, address, port, process): tcp4 and tcp6 duplicates are kept, they are different sockets.
        listeners = Array(Set(listeners)).sorted { ($0.isExposed ? 0 : 1, $0.port, $0.proto) < ($1.isExposed ? 0 : 1, $1.port, $1.proto) }
        connections.sort { ($0.inbound ? 0 : 1, $0.scope, $0.process) < ($1.inbound ? 0 : 1, $1.scope, $1.process) }
        return (listeners, connections)
    }

    /// "192.168.1.2:443", "*:*", "fe80::1%en0.49152", "*.*", "::1.8021"
    nonisolated static func endpoint(_ s: String, v6: Bool) -> (addr: String, port: Int)? {
        guard let sep = s.lastIndex(of: v6 ? "." : ":") else { return nil }
        var addr = String(s[..<sep])
        let portText = s[s.index(after: sep)...]
        if let pct = addr.firstIndex(of: "%") { addr = String(addr[..<pct]) }
        let port = portText == "*" ? 0 : Int(portText) ?? 0
        return (addr, port)
    }
}
