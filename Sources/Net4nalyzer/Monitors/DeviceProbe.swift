import Foundation
import Network

/// What the active probes learned about one device.
struct ProbeResult {
    var mdnsName: String?
    var netbiosName: String?
    /// The adapter address NetBIOS reports with its names (often the real MAC).
    var netbiosMAC: String?
    var upnp: UPnPInfo?
    var openPorts: [Int] = []
    var tlsName: String?
    var httpTitle: String?
}

struct UPnPInfo: Codable, Equatable {
    var friendlyName: String?
    var manufacturer: String?
    var modelName: String?
    var modelNumber: String?
    var deviceType: String?
    /// A MAC address stated in the description (<macAddress>, or a serial number that is one).
    var macAddress: String?

    /// Friendly name, unless it is a generic placeholder ("UPNP IGD", "WFADevice"…); then maker + model.
    var displayName: String? {
        let product = [manufacturer, modelName].compactMap { $0 }.joined(separator: " ")
        if let f = friendlyName {
            let lower = f.lowercased()
            let generic = ["upnp", "igd", "wfadevice", "gateway", "router", "mediaserver"].contains { lower.contains($0) }
            if !generic, f != modelName { return f }
        }
        return product.isEmpty ? friendlyName : product
    }
}

/// Active identification probes for devices that don't announce themselves over Bonjour.
enum DeviceProbe {
    /// Ports whose being open says a lot about what a device is.
    static let ports = [62078, 7000, 8008, 8009, 9100, 631, 445, 3389, 554, 22, 80, 443, 1883, 8080]

    static func probe(_ ip: String, upnp: UPnPInfo?) async -> ProbeResult {
        async let mdns = mdnsReverse(ip)
        async let netbios = netbiosName(ip)
        async let open = openPorts(ip, ports)
        var r = ProbeResult()
        r.mdnsName = await mdns
        (r.netbiosName, r.netbiosMAC) = await netbios
        r.openPorts = await open
        r.upnp = upnp
        if r.openPorts.contains(443) { r.tlsName = await tlsCommonName(ip) }
        if r.openPorts.contains(80) { r.httpTitle = await httpTitle(ip) }
        return r
    }

    // MARK: - Unicast mDNS reverse lookup (works for many devices that ignore regular DNS)

    static func mdnsReverse(_ ip: String) async -> String? {
        let octets = ip.split(separator: ".")
        guard octets.count == 4 else { return nil }
        let qname = octets.reversed().joined(separator: ".") + ".in-addr.arpa"
        var packet: [UInt8] = [0x12, 0x34, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0]
        packet += DNS.encodeName(qname) + [0, 12, 0, 1] // PTR, IN
        guard let reply = await UDP.exchange(packet, host: ip, port: 5353, timeout: 1.0) else { return nil }
        guard let name = DNS.firstAnswerName(reply) else { return nil }
        return DNS.trimLocal(name)
    }

    // MARK: - NetBIOS node status (Windows, Samba, NAS, some printers)

    static func netbiosName(_ ip: String) async -> (name: String?, mac: String?) {
        var packet: [UInt8] = [0x56, 0x78, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0x20]
        let star: [UInt8] = [0x2A] + Array(repeating: 0, count: 15)
        for b in star { packet += [0x41 + (b >> 4), 0x41 + (b & 0x0F)] }
        packet += [0, 0, 0x21, 0, 1] // NBSTAT, IN
        guard let r = await UDP.exchange(packet, host: ip, port: 137, timeout: 1.0), r.count > 57 else { return (nil, nil) }
        let count = Int(r[56])
        var found: String?
        for i in 0..<count {
            let off = 57 + i * 18
            guard off + 18 <= r.count else { break }
            let name = String(bytes: r[off..<off + 15], encoding: .ascii)?.trimmingCharacters(in: .whitespaces) ?? ""
            let suffix = r[off + 15]
            let isGroup = r[off + 16] & 0x80 != 0
            if found == nil, suffix == 0, !isGroup, !name.isEmpty { found = name }
        }
        // The statistics that follow the names start with the adapter's MAC (Samba reports zeros).
        let macOff = 57 + count * 18
        var mac: String?
        if macOff + 6 <= r.count {
            mac = AddressConfig.normalizeMAC(r[macOff..<macOff + 6].map { String(format: "%02x", $0) }.joined(separator: ":"))
        }
        return (found, mac)
    }

    // MARK: - UPnP / SSDP (routers, TVs, game consoles, media servers, NAS)

    /// Multicasts an M-SEARCH from each local address and fetches every responder's description.
    static func ssdp(from localIPs: [String]) async -> [String: UPnPInfo] {
        let locations = await withCheckedContinuation { (cont: CheckedContinuation<[String: URL], Never>) in
            DispatchQueue.global(qos: .utility).async { cont.resume(returning: ssdpSearch(localIPs)) }
        }
        return await withTaskGroup(of: (String, UPnPInfo?).self) { group in
            for (ip, url) in locations { group.addTask { (ip, await fetchDescription(url)) } }
            var out: [String: UPnPInfo] = [:]
            for await (ip, info) in group { if let info { out[ip] = info } }
            return out
        }
    }

    private static func ssdpSearch(_ localIPs: [String]) -> [String: URL] {
        let msg = Array("M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\nMAN: \"ssdp:discover\"\r\nMX: 2\r\nST: ssdp:all\r\n\r\n".utf8)
        var result: [String: URL] = [:]
        for local in localIPs {
            let fd = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP)
            guard fd >= 0 else { continue }
            defer { close(fd) }
            var iface = in_addr()
            inet_pton(AF_INET, local, &iface)
            setsockopt(fd, IPPROTO_IP, IP_MULTICAST_IF, &iface, socklen_t(MemoryLayout<in_addr>.size))
            var tv = timeval(tv_sec: 0, tv_usec: 300_000)
            setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, socklen_t(MemoryLayout<timeval>.size))
            var dest = sockaddr_in.make("239.255.255.250", 1900)
            for _ in 0..<2 {
                _ = withUnsafePointer(to: &dest) {
                    $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                        sendto(fd, msg, msg.count, 0, $0, socklen_t(MemoryLayout<sockaddr_in>.size))
                    }
                }
            }
            let end = Date().addingTimeInterval(2.5)
            var buf = [UInt8](repeating: 0, count: 4096)
            while Date() < end {
                var from = sockaddr_in()
                var len = socklen_t(MemoryLayout<sockaddr_in>.size)
                let n = withUnsafeMutablePointer(to: &from) {
                    $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { recvfrom(fd, &buf, buf.count, 0, $0, &len) }
                }
                guard n > 0 else { continue }
                let ip = from.ipString
                guard result[ip] == nil, let text = String(bytes: buf[0..<n], encoding: .utf8) else { continue }
                for line in text.split(separator: "\r\n") where line.lowercased().hasPrefix("location:") {
                    let value = line.dropFirst("location:".count).trimmingCharacters(in: .whitespaces)
                    if let url = URL(string: value), url.host == ip { result[ip] = url }
                }
            }
        }
        return result
    }

    private static func fetchDescription(_ url: URL) async -> UPnPInfo? {
        var req = URLRequest(url: url)
        req.timeoutInterval = 2
        guard let (data, _) = try? await URLSession.shared.data(for: req) else { return nil }
        let parser = UPnPParser()
        let xml = XMLParser(data: data)
        xml.delegate = parser
        xml.parse()
        let i = parser.info
        return i.friendlyName == nil && i.modelName == nil && i.manufacturer == nil ? nil : i
    }

    /// Takes the first (root device) value of each field.
    private final class UPnPParser: NSObject, XMLParserDelegate {
        var info = UPnPInfo()
        private var text = ""
        func parser(_ parser: XMLParser, didStartElement name: String, namespaceURI: String?, qualifiedName: String?, attributes: [String: String] = [:]) { text = "" }
        func parser(_ parser: XMLParser, foundCharacters string: String) { text += string }
        func parser(_ parser: XMLParser, didEndElement name: String, namespaceURI: String?, qualifiedName: String?) {
            let v = text.trimmingCharacters(in: .whitespacesAndNewlines)
            guard !v.isEmpty else { return }
            switch name {
            case "friendlyName": if info.friendlyName == nil { info.friendlyName = v }
            case "manufacturer": if info.manufacturer == nil { info.manufacturer = v }
            case "modelName": if info.modelName == nil { info.modelName = v }
            case "modelNumber": if info.modelNumber == nil { info.modelNumber = v }
            case "deviceType": if info.deviceType == nil { info.deviceType = v }
            case "macAddress", "MACAddress", "serialNumber":
                if info.macAddress == nil { info.macAddress = MACAddress.parse(v) }
            default: break
            }
        }
    }

    // MARK: - TCP port checks

    static func openPorts(_ ip: String, _ ports: [Int]) async -> [Int] {
        await withTaskGroup(of: Int?.self) { group in
            for port in ports { group.addTask { await isOpen(ip, port) ? port : nil } }
            var open: [Int] = []
            for await p in group { if let p { open.append(p) } }
            return open.sorted()
        }
    }

    private static func isOpen(_ ip: String, _ port: Int) async -> Bool {
        await withCheckedContinuation { cont in
            let conn = NWConnection(host: NWEndpoint.Host(ip), port: NWEndpoint.Port(integerLiteral: UInt16(port)), using: .tcp)
            let once = Once()
            let finish: (Bool) -> Void = { ok in
                if once.claim() { conn.cancel(); cont.resume(returning: ok) }
            }
            conn.stateUpdateHandler = { state in
                switch state {
                case .ready: finish(true)
                case .failed, .waiting, .cancelled: finish(false)
                default: break
                }
            }
            conn.start(queue: .global(qos: .utility))
            DispatchQueue.global().asyncAfter(deadline: .now() + 1.2) { finish(false) }
        }
    }

    // MARK: - TLS certificate and web page title

    static func tlsCommonName(_ ip: String, port: Int = 443) async -> String? {
        let grabber = CertificateGrabber()
        let session = URLSession(configuration: .ephemeral, delegate: grabber, delegateQueue: nil)
        defer { session.invalidateAndCancel() }
        var req = URLRequest(url: URL(string: port == 443 ? "https://\(ip)/" : "https://\(ip):\(port)/")!)
        req.timeoutInterval = 2
        _ = try? await session.data(for: req)
        return grabber.commonName
    }

    private final class CertificateGrabber: NSObject, URLSessionDelegate, @unchecked Sendable {
        var commonName: String?
        func urlSession(_ session: URLSession, didReceive challenge: URLAuthenticationChallenge,
                        completionHandler: @escaping (URLSession.AuthChallengeDisposition, URLCredential?) -> Void) {
            if let trust = challenge.protectionSpace.serverTrust,
               let leaf = (SecTrustCopyCertificateChain(trust) as? [SecCertificate])?.first {
                commonName = SecCertificateCopySubjectSummary(leaf) as String?
            }
            // Only reading the certificate: never send anything over an untrusted connection.
            completionHandler(.cancelAuthenticationChallenge, nil)
        }
    }

    static func httpTitle(_ ip: String, port: Int = 80) async -> String? {
        var req = URLRequest(url: URL(string: port == 80 ? "http://\(ip)/" : "http://\(ip):\(port)/")!)
        req.timeoutInterval = 2
        guard let (data, _) = try? await URLSession.shared.data(for: req),
              let html = String(data: data.prefix(65536), encoding: .utf8) ?? String(data: data.prefix(65536), encoding: .isoLatin1),
              let r = html.range(of: #"<title[^>]*>([^<]{1,120})</title>"#, options: [.regularExpression, .caseInsensitive]) else { return nil }
        let title = html[r].replacingOccurrences(of: #"<[^>]+>"#, with: "", options: .regularExpression)
            .trimmingCharacters(in: .whitespacesAndNewlines)
        return title.isEmpty ? nil : title
    }
}

// MARK: - Small helpers

private final class Once: @unchecked Sendable {
    private let lock = NSLock()
    private var done = false
    func claim() -> Bool { lock.withLock { if done { return false }; done = true; return true } }
}

extension sockaddr_in {
    static func make(_ ip: String, _ port: UInt16) -> sockaddr_in {
        var a = sockaddr_in()
        a.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
        a.sin_family = sa_family_t(AF_INET)
        a.sin_port = port.bigEndian
        inet_pton(AF_INET, ip, &a.sin_addr)
        return a
    }

    var ipString: String {
        var addr = sin_addr
        var buf = [CChar](repeating: 0, count: Int(INET_ADDRSTRLEN))
        inet_ntop(AF_INET, &addr, &buf, socklen_t(buf.count))
        return String(cString: buf)
    }
}

enum UDP {
    /// Sends one datagram and returns the first reply from that host, or nil on timeout.
    static func exchange(_ packet: [UInt8], host: String, port: UInt16, timeout: Double) async -> [UInt8]? {
        await withCheckedContinuation { cont in
            DispatchQueue.global(qos: .utility).async {
                let fd = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP)
                guard fd >= 0 else { cont.resume(returning: nil); return }
                defer { close(fd) }
                var tv = timeval(tv_sec: Int(timeout), tv_usec: Int32((timeout - Double(Int(timeout))) * 1_000_000))
                setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, socklen_t(MemoryLayout<timeval>.size))
                var dest = sockaddr_in.make(host, port)
                let sent = withUnsafePointer(to: &dest) {
                    $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                        sendto(fd, packet, packet.count, 0, $0, socklen_t(MemoryLayout<sockaddr_in>.size))
                    }
                }
                guard sent > 0 else { cont.resume(returning: nil); return }
                var buf = [UInt8](repeating: 0, count: 2048)
                let end = Date().addingTimeInterval(timeout)
                while Date() < end {
                    var from = sockaddr_in()
                    var len = socklen_t(MemoryLayout<sockaddr_in>.size)
                    let n = withUnsafeMutablePointer(to: &from) {
                        $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { recvfrom(fd, &buf, buf.count, 0, $0, &len) }
                    }
                    if n <= 0 { break }
                    if from.ipString == host { cont.resume(returning: Array(buf[0..<n])); return }
                }
                cont.resume(returning: nil)
            }
        }
    }
}

enum DNS {
    static func encodeName(_ name: String) -> [UInt8] {
        var out: [UInt8] = []
        for label in name.split(separator: ".") {
            let bytes = Array(label.utf8)
            out.append(UInt8(bytes.count))
            out += bytes
        }
        return out + [0]
    }

    /// Reads a possibly compressed name at `offset`; returns the name and the offset just past it.
    static func readName(_ m: [UInt8], _ offset: Int) -> (String, Int)? {
        var labels: [String] = []
        var pos = offset
        var end: Int?
        var jumps = 0
        while pos < m.count {
            let len = Int(m[pos])
            if len == 0 { pos += 1; break }
            if len & 0xC0 == 0xC0 {
                guard pos + 1 < m.count, jumps < 16 else { return nil }
                if end == nil { end = pos + 2 }
                pos = (len & 0x3F) << 8 | Int(m[pos + 1])
                jumps += 1
                continue
            }
            guard pos + 1 + len <= m.count else { return nil }
            labels.append(String(decoding: m[(pos + 1)...(pos + len)], as: UTF8.self))
            pos += 1 + len
        }
        return (labels.joined(separator: "."), end ?? pos)
    }

    /// The rdata name of the first PTR answer.
    static func firstAnswerName(_ m: [UInt8]) -> String? {
        guard m.count > 12 else { return nil }
        let qd = Int(m[4]) << 8 | Int(m[5])
        let an = Int(m[6]) << 8 | Int(m[7])
        guard an > 0 else { return nil }
        var pos = 12
        for _ in 0..<qd {
            guard let (_, next) = readName(m, pos) else { return nil }
            pos = next + 4
        }
        guard let (_, afterName) = readName(m, pos), afterName + 10 <= m.count else { return nil }
        let type = Int(m[afterName]) << 8 | Int(m[afterName + 1])
        guard type == 12 else { return nil }
        return readName(m, afterName + 10)?.0
    }

    static func trimLocal(_ name: String) -> String {
        var s = name
        for suffix in [".local", ".local."] where s.hasSuffix(suffix) { s.removeLast(suffix.count) }
        return s
    }
}
