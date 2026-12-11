import Foundation

/// What Bonjour (mDNS) told us about one IPv4 address.
struct BonjourInfo {
    /// The device's own name (from services that are named after the device).
    var name: String?
    /// A service instance name, e.g. "Spotify Desktop Launcher": only used when nothing better exists.
    var fallbackName: String?
    var hostName: String?
    var model: String?
    var serviceTypes: Set<String> = []
    /// AirPlay's "deviceid" / RAOP's "AABBCCDDEEFF@Name": the device's MAC address.
    var mac: String?
    /// IPv6 addresses the same service resolved to.
    var ipv6: Set<String> = []
}

/// Browses common Bonjour service types for a few seconds and resolves them to IPv4 addresses.
/// Uses NetService because it resolves addresses without opening a connection to each service.
final class BonjourDiscovery: NSObject, NetServiceBrowserDelegate, NetServiceDelegate {
    static let serviceTypes = [
        "_device-info._tcp", "_companion-link._tcp", "_airplay._tcp", "_raop._tcp",
        "_googlecast._tcp", "_amzn-wplay._tcp", "_spotify-connect._tcp", "_sonos._tcp",
        "_ipp._tcp", "_ipps._tcp", "_printer._tcp", "_pdl-datastream._tcp", "_uscan._tcp", "_scanner._tcp",
        "_smb._tcp", "_afpovertcp._tcp", "_nfs._tcp", "_ssh._tcp", "_sftp-ssh._tcp", "_rfb._tcp",
        "_hap._tcp", "_homekit._tcp", "_matter._tcp", "_http._tcp", "_workstation._tcp", "_nvstream._tcp",
    ]

    private var browsers: [NetServiceBrowser] = []
    private var services: [NetService] = []
    private var results: [String: BonjourInfo] = [:]

    /// Must be called on the main thread (NetService needs a run loop).
    @MainActor
    func discover(seconds: Double = 5) async -> [String: BonjourInfo] {
        for type in Self.serviceTypes {
            let browser = NetServiceBrowser()
            browser.delegate = self
            browser.searchForServices(ofType: type + ".", inDomain: "local.")
            browsers.append(browser)
        }
        try? await Task.sleep(for: .seconds(seconds))
        browsers.forEach { $0.stop() }
        services.forEach { $0.stop() }
        browsers.removeAll()
        services.removeAll()
        return results
    }

    func netServiceBrowser(_ browser: NetServiceBrowser, didFind service: NetService, moreComing: Bool) {
        service.delegate = self
        services.append(service)
        service.resolve(withTimeout: 3)
    }

    func netServiceDidResolveAddress(_ sender: NetService) {
        guard let addresses = sender.addresses else { return }
        let type = sender.type.replacingOccurrences(of: ".local.", with: "").trimmingCharacters(in: CharacterSet(charactersIn: "."))
        var model: String?
        var mac: String?
        if type == "_raop._tcp", let at = sender.name.firstIndex(of: "@") {
            mac = MACAddress.parse(String(sender.name[..<at]))
        }
        if let txt = sender.txtRecordData() {
            let dict = NetService.dictionary(fromTXTRecord: txt)
            if mac == nil, let d = dict["deviceid"], let v = String(data: d, encoding: .utf8) { mac = MACAddress.parse(v) }
            // _device-info uses "model", AirPlay uses "model"/"am", Google Cast uses "md" (model) and "fn" (friendly name).
            for key in ["model", "am", "md", "ty", "product"] {
                if let d = dict[key], let v = String(data: d, encoding: .utf8), !v.isEmpty { model = v; break }
            }
        }
        let v6 = Set(addresses.compactMap(Self.ipv6))
        for data in addresses {
            guard let ip = Self.ipv4(from: data) else { continue }
            var info = results[ip] ?? BonjourInfo()
            // Prefer the human name from device-info / companion-link, which is the device's own name.
            if Self.namingTypes.contains(type) {
                if info.name == nil || type == "_device-info._tcp" || type == "_companion-link._tcp" {
                    info.name = Self.cleanName(sender.name)
                }
            } else if info.fallbackName == nil {
                info.fallbackName = Self.cleanName(sender.name)
            }
            info.hostName = info.hostName ?? sender.hostName?.replacingOccurrences(of: ".local.", with: "")
            if let model, info.model == nil || type == "_device-info._tcp" { info.model = model }
            info.serviceTypes.insert(type)
            info.mac = info.mac ?? mac
            info.ipv6.formUnion(v6)
            results[ip] = info
        }
    }

    /// Services whose instance name is the device's name.
    private static let namingTypes: Set<String> = [
        "_device-info._tcp", "_companion-link._tcp", "_airplay._tcp", "_raop._tcp", "_googlecast._tcp",
        "_amzn-wplay._tcp", "_sonos._tcp", "_ipp._tcp", "_ipps._tcp", "_printer._tcp", "_pdl-datastream._tcp",
        "_uscan._tcp", "_scanner._tcp", "_smb._tcp", "_afpovertcp._tcp", "_hap._tcp", "_homekit._tcp", "_rfb._tcp",
    ]

    /// AirPlay/RAOP names look like "AABBCCDDEEFF@Living Room".
    private static func cleanName(_ name: String) -> String {
        if let at = name.firstIndex(of: "@") { return String(name[name.index(after: at)...]) }
        return name
    }

    /// Numeric IPv6 address without the "%en0" scope.
    private static func ipv6(from data: Data) -> String? {
        data.withUnsafeBytes { raw -> String? in
            guard raw.count >= MemoryLayout<sockaddr_in6>.size,
                  Int32(raw.load(as: sockaddr.self).sa_family) == AF_INET6 else { return nil }
            var sin6 = raw.load(as: sockaddr_in6.self)
            var buf = [CChar](repeating: 0, count: Int(INET6_ADDRSTRLEN))
            inet_ntop(AF_INET6, &sin6.sin6_addr, &buf, socklen_t(buf.count))
            return String(cString: buf)
        }
    }

    private static func ipv4(from data: Data) -> String? {
        data.withUnsafeBytes { raw -> String? in
            guard raw.count >= MemoryLayout<sockaddr_in>.size else { return nil }
            let sa = raw.load(as: sockaddr.self)
            guard Int32(sa.sa_family) == AF_INET else { return nil }
            var sin = raw.load(as: sockaddr_in.self)
            var buf = [CChar](repeating: 0, count: Int(INET_ADDRSTRLEN))
            inet_ntop(AF_INET, &sin.sin_addr, &buf, socklen_t(buf.count))
            return String(cString: buf)
        }
    }
}
