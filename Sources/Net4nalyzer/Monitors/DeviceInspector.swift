import Foundation
import Network

/// A closer look at one device, run on request: a wider port check with service names and banners,
/// what its web server says about itself, and a short latency measurement.
struct DeviceInspection: Codable, Equatable {
    struct Port: Codable, Equatable, Identifiable {
        var id: Int { port }
        let port: Int
        let service: String
        /// First line the service sent (SSH/FTP/SMTP…), or the web server's status and Server header.
        var banner: String?
        /// Why an open port deserves attention on a home network.
        var risk: String?
    }

    struct PingStats: Codable, Equatable {
        let sent: Int
        let received: Int
        let min: Double
        let avg: Double
        let max: Double
        let jitter: Double
        var loss: Double { sent == 0 ? 0 : Double(sent - received) / Double(sent) * 100 }
    }

    let date: Date
    var ports: [Port]
    var checkedPortCount: Int
    var ping: PingStats?
    var webTitle: String?
    var tlsName: String?
}

enum DeviceInspector {
    /// Well-known ports a home device might open, with a readable name and, for the risky ones, why.
    static let catalog: [(port: Int, service: String, risk: String?)] = [
        (21, "FTP", "暗号化されないファイル転送。パスワードが平文で流れます"),
        (22, "SSH", nil),
        (23, "Telnet", "暗号化されない遠隔ログイン。IoT マルウェアの主な侵入口です"),
        (25, "SMTP（メール送信）", nil),
        (53, "DNS", nil),
        (80, "HTTP（Web 管理画面など）", nil),
        (110, "POP3", nil),
        (111, "RPC portmapper", nil),
        (135, "Windows RPC", nil),
        (139, "NetBIOS セッション", nil),
        (143, "IMAP", nil),
        (443, "HTTPS", nil),
        (445, "SMB（ファイル共有）", nil),
        (515, "LPD（印刷）", nil),
        (548, "AFP（ファイル共有）", nil),
        (554, "RTSP（映像ストリーム）", "カメラの映像が見える可能性があります。パスワードを確認してください"),
        (631, "IPP（印刷）", nil),
        (1400, "Sonos", nil),
        (1883, "MQTT", "認証なしだとスマートホーム機器を操作される可能性があります"),
        (2049, "NFS", nil),
        (3000, "Web（開発用など）", nil),
        (3306, "MySQL", "データベースが LAN に公開されています"),
        (3389, "リモートデスクトップ (RDP)", "遠隔操作の入口です。使っていなければ無効にしてください"),
        (5000, "Web / UPnP (Synology など)", nil),
        (5001, "HTTPS (Synology など)", nil),
        (5357, "WSD（Windows のデバイス検出）", nil),
        (5432, "PostgreSQL", "データベースが LAN に公開されています"),
        (5900, "VNC（画面共有）", "遠隔操作の入口です。パスワードを確認してください"),
        (6379, "Redis", "認証なしで読み書きできることが多いデータベースです"),
        (6668, "Tuya スマート家電", nil),
        (7000, "AirPlay", nil),
        (8000, "HTTP（代替）", nil),
        (8008, "HTTP (Chromecast など)", nil),
        (8009, "Chromecast", nil),
        (8080, "HTTP（代替・プロキシ）", nil),
        (8200, "DLNA メディアサーバー", nil),
        (8443, "HTTPS（代替）", nil),
        (8883, "MQTT (TLS)", nil),
        (9000, "Web（各種管理画面）", nil),
        (9100, "プリンター (RAW)", nil),
        (9999, "TP-Link Kasa", nil),
        (10000, "Webmin など", nil),
        (32400, "Plex", nil),
        (49152, "UPnP", nil),
        (62078, "iPhone / iPad 同期", nil),
    ]

    private static let webPorts: Set<Int> = [80, 3000, 5000, 8000, 8008, 8080, 9000]
    private static let tlsPorts: Set<Int> = [443, 5001, 8443]
    /// Services that greet first, so their opening line names the software and often the version.
    private static let greetingPorts: Set<Int> = [21, 22, 23, 25, 110, 143]

    static func inspect(_ ip: String) async -> DeviceInspection {
        async let pingStats = ping(ip)
        let open = await DeviceProbe.openPorts(ip, catalog.map(\.port))
        var ports: [DeviceInspection.Port] = []
        var webTitle: String?
        await withTaskGroup(of: (Int, String?).self) { group in
            for p in open {
                if greetingPorts.contains(p) { group.addTask { (p, await greeting(ip, p)) } }
                else if webPorts.contains(p) { group.addTask { (p, await webServer(ip, p)) } }
            }
            var banners: [Int: String] = [:]
            for await (p, b) in group { if let b { banners[p] = b } }
            for p in open {
                let entry = catalog.first { $0.port == p }
                ports.append(.init(port: p, service: entry?.service ?? "不明", banner: banners[p], risk: entry?.risk))
            }
        }
        if let web = open.first(where: webPorts.contains) { webTitle = await DeviceProbe.httpTitle(ip, port: web) }
        var tls: String?
        if let p = open.first(where: tlsPorts.contains) { tls = await DeviceProbe.tlsCommonName(ip, port: p) }
        return DeviceInspection(date: .now, ports: ports, checkedPortCount: catalog.count,
                                ping: await pingStats, webTitle: webTitle, tlsName: tls)
    }

    // MARK: - Probes

    static func ping(_ ip: String) async -> DeviceInspection.PingStats? {
        guard let out = await Shell.run("/sbin/ping", ["-n", "-c", "10", "-i", "0.2", "-t", "6", ip], timeout: 8),
              let tx = out.range(of: #"(\d+) packets transmitted, (\d+) packets received"#, options: .regularExpression) else { return nil }
        let nums = out[tx].split(whereSeparator: { !$0.isNumber }).compactMap { Int($0) }
        guard nums.count >= 2 else { return nil }
        var stats = [0.0, 0, 0, 0]
        if let r = out.range(of: #"= [0-9.]+/[0-9.]+/[0-9.]+/[0-9.]+"#, options: .regularExpression) {
            stats = out[r].dropFirst(2).split(separator: "/").compactMap { Double($0) }
        }
        guard stats.count == 4 else { return nil }
        return .init(sent: nums[0], received: nums[1], min: stats[0], avg: stats[1], max: stats[2], jitter: stats[3])
    }

    /// The service's first line, e.g. "SSH-2.0-dropbear_2019.78".
    static func greeting(_ ip: String, _ port: Int) async -> String? {
        guard let data = await tcpRead(ip, port, send: nil, timeout: 2),
              let text = String(data: data, encoding: .utf8) ?? String(data: data, encoding: .isoLatin1) else { return nil }
        let line = text.split(whereSeparator: \.isNewline).first.map(String.init)?
            .filter { !$0.isASCIIControlCharacter }
            .trimmingCharacters(in: .whitespaces)
        guard let line, !line.isEmpty else { return nil }
        return String(line.prefix(120))
    }

    /// "200 OK · lighttpd/1.4.59": the status and Server header of the device's web server.
    static func webServer(_ ip: String, _ port: Int) async -> String? {
        // Some embedded servers drop HEAD, so fall back to GET.
        var http: HTTPURLResponse?
        for method in ["HEAD", "GET"] where http == nil {
            var req = URLRequest(url: URL(string: "http://\(ip):\(port)/")!)
            req.httpMethod = method
            req.timeoutInterval = 2
            http = (try? await noRedirect.data(for: req))?.1 as? HTTPURLResponse
        }
        guard let http else { return nil }
        var parts = ["HTTP \(http.statusCode)"]
        if (300..<400).contains(http.statusCode), let to = http.value(forHTTPHeaderField: "Location") {
            parts[0] += " → " + String(to.prefix(60))
        }
        if let server = http.value(forHTTPHeaderField: "Server"), !server.isEmpty { parts.append(server) }
        if let powered = http.value(forHTTPHeaderField: "X-Powered-By") { parts.append(powered) }
        if http.statusCode == 401, let auth = http.value(forHTTPHeaderField: "WWW-Authenticate") {
            parts.append("認証: " + String(auth.prefix(60)))
        }
        return parts.joined(separator: " · ")
    }

    /// Reports redirects instead of following them: where a device sends you says something about it.
    private final class NoRedirect: NSObject, URLSessionTaskDelegate {
        func urlSession(_ session: URLSession, task: URLSessionTask, willPerformHTTPRedirection response: HTTPURLResponse,
                        newRequest request: URLRequest, completionHandler: @escaping (URLRequest?) -> Void) {
            completionHandler(nil)
        }
    }

    nonisolated(unsafe) private static let noRedirect = URLSession(configuration: .ephemeral, delegate: NoRedirect(), delegateQueue: nil)

    /// Connects, optionally sends, and returns whatever arrives first (up to 1 KB).
    static func tcpRead(_ ip: String, _ port: Int, send: Data?, timeout: Double) async -> Data? {
        await withCheckedContinuation { cont in
            let conn = NWConnection(host: NWEndpoint.Host(ip), port: NWEndpoint.Port(integerLiteral: UInt16(port)), using: .tcp)
            let lock = NSLock()
            var done = false
            let finish: (Data?) -> Void = { data in
                let first = lock.withLock { () -> Bool in if done { return false }; done = true; return true }
                if first { conn.cancel(); cont.resume(returning: data) }
            }
            conn.stateUpdateHandler = { state in
                switch state {
                case .ready:
                    if let send { conn.send(content: send, completion: .contentProcessed { _ in }) }
                    conn.receive(minimumIncompleteLength: 1, maximumLength: 1024) { data, _, _, _ in finish(data) }
                case .failed, .cancelled: finish(nil)
                default: break
                }
            }
            conn.start(queue: .global(qos: .utility))
            DispatchQueue.global().asyncAfter(deadline: .now() + timeout) { finish(nil) }
        }
    }
}

private extension Character {
    var isASCIIControlCharacter: Bool { asciiValue.map { $0 < 0x20 || $0 == 0x7F } ?? false }
}
