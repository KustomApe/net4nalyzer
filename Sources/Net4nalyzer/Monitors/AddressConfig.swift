import Foundation

/// How one interface got its addresses: the DHCP lease (IPv4) and the router advertisement / DHCPv6 (IPv6).
/// Read from `ipconfig getsummary`, which works without special permission.
struct AddressConfig: Equatable, Identifiable {
    var id: String { interface }
    let interface: String
    var label: String

    // IPv4
    var method: String?
    var dhcpState: String?
    var dhcpServer: String?
    var leaseStart: Date?
    var leaseExpiry: Date?
    var leaseSeconds: Int?
    var subnetMask: String?
    var router: String?
    var routerARPVerified: Bool?
    var dnsServers: [String] = []
    var domainName: String?
    /// Other DHCP options the server sent, as "label: value".
    var otherOptions: [String] = []

    // IPv6
    var v6Method: String?
    var dhcpv6Mode: String?
    var raRouter: String?
    /// The advertising router's link-layer address: its real MAC, even where macOS hides the ARP table.
    var raRouterMAC: String?
    var raLifetime: Int?
    var raFlags: String?
    var prefixes: [String] = []
    var v6DNS: [String] = []
    /// DHCPv6 server's DUID link-layer address (usually the router's MAC as well).
    var dhcpv6ServerMAC: String?
    var routerVendor: String?
    /// This Mac's hardware address as sent in its DHCP request (chaddr): the real one, not the masked 02:00:….
    var clientMAC: String?

    var methodLabel: String? {
        switch method {
        case "DHCP": "DHCP（自動）"
        case "Manual": "手動"
        case "BOOTP": "BOOTP"
        case "LinkLocal": "リンクローカルのみ（DHCP 応答なし）"
        case let m?: m
        case nil: nil
        }
    }

    var v6MethodLabel: String? {
        switch v6Method {
        case "Automatic": "自動 (SLAAC)" + (dhcpv6Mode.map { " + DHCPv6 \($0 == "Stateless" ? "ステートレス" : $0)" } ?? "")
        case "Manual": "手動"
        case "LinkLocal": "リンクローカルのみ"
        case let m?: m
        case nil: nil
        }
    }

    var hasIPv6Info: Bool { v6Method != nil || raRouter != nil || !prefixes.isEmpty }

    static func load(for networks: [LocalNetwork]) async -> [AddressConfig] {
        await OUI.prepare()
        var out: [AddressConfig] = []
        for n in networks {
            guard let text = await Shell.run("/usr/sbin/ipconfig", ["getsummary", n.interface], timeout: 3) else { continue }
            var c = parse(text, interface: n.interface, label: n.label)
            c.routerVendor = (c.raRouterMAC ?? c.dhcpv6ServerMAC).flatMap(OUI.vendor)
            out.append(c)
        }
        return out
    }

    static func parse(_ text: String, interface: String, label: String) -> AddressConfig {
        var c = AddressConfig(interface: interface, label: label)
        let lines = text.components(separatedBy: "\n")
        // The summary lists the IPv4 services first, then "IPv6 : <array>".
        let v6Start = lines.firstIndex { $0.trimmingCharacters(in: .whitespaces).hasPrefix("IPv6 : ") } ?? lines.count
        let v4 = lines[..<v6Start], v6 = lines[v6Start...]

        func value(_ line: String, _ key: String) -> String? {
            let t = line.trimmingCharacters(in: .whitespaces)
            guard t.hasPrefix(key + " : ") else { return nil }
            return String(t.dropFirst(key.count + 3)).trimmingCharacters(in: .whitespaces)
        }
        let dateFormat = DateFormatter()
        dateFormat.locale = Locale(identifier: "en_US_POSIX")
        dateFormat.dateFormat = "MM/dd/yyyy HH:mm:ss"

        for line in v4 {
            if c.method == nil, let v = value(line, "ConfigMethod") { c.method = v }
            if let v = value(line, "LeaseStartTime") { c.leaseStart = dateFormat.date(from: v) }
            if let v = value(line, "LeaseExpirationTime") { c.leaseExpiry = dateFormat.date(from: v) }
            if c.dhcpState == nil, let v = value(line, "State") { c.dhcpState = v }
            if c.router == nil, let v = value(line, "Router") { c.router = v }
            if let v = value(line, "RouterARPVerified") { c.routerARPVerified = v == "TRUE" }
            let t = line.trimmingCharacters(in: .whitespaces)
            if c.clientMAC == nil, t.hasPrefix("chaddr = ") { c.clientMAC = normalizeMAC(String(t.dropFirst(9))) }
            // DHCP options: "name (type): value"
            guard let r = line.range(of: #"^\s*([a-z_0-9]+) \([a-z_0-9]+\): (.*)$"#, options: .regularExpression) else { continue }
            let body = line[r].trimmingCharacters(in: .whitespaces)
            guard let paren = body.firstIndex(of: "("), let colon = body.range(of: "): ") else { continue }
            let name = body[..<paren].trimmingCharacters(in: .whitespaces)
            let raw = String(body[colon.upperBound...]).trimmingCharacters(in: .whitespaces)
            let list = raw.trimmingCharacters(in: CharacterSet(charactersIn: "{}"))
                .split(separator: ",").map { $0.trimmingCharacters(in: .whitespaces) }
            switch name {
            case "dhcp_message_type", "end": break
            case "subnet_mask": c.subnetMask = c.subnetMask ?? raw
            case "router": if c.router == nil { c.router = list.first }
            case "domain_name_server": c.dnsServers = list
            case "server_identifier": c.dhcpServer = raw
            case "lease_time": c.leaseSeconds = Self.number(raw)
            case "domain_name": c.domainName = raw
            case "renewal_t1_time_value", "rebinding_t2_time_value": break
            default:
                c.otherOptions.append("\(optionLabels[name] ?? name): \(list.joined(separator: ", "))")
            }
        }
        if c.leaseExpiry == nil, let start = c.leaseStart, let secs = c.leaseSeconds {
            c.leaseExpiry = start.addingTimeInterval(TimeInterval(secs))
        }

        for line in v6 {
            let t = line.trimmingCharacters(in: .whitespaces)
            if c.v6Method == nil, let v = value(line, "ConfigMethod") { c.v6Method = v }
            if let v = value(line, "Mode") { c.dhcpv6Mode = v }
            if let v = value(line, "RouterAdvertisement") {
                // "from fe80::1, length 56, hop limit 64, lifetime 1800s, …, flags 0x40=[ other ], pref=medium"
                let parts = v.components(separatedBy: ", ")
                c.raRouter = parts.first.map { $0.replacingOccurrences(of: "from ", with: "") }
                c.raLifetime = parts.first { $0.hasPrefix("lifetime ") }.flatMap { Int($0.dropFirst(9).dropLast()) }
                if let f = v.range(of: #"\[[^\]]*\]"#, options: .regularExpression) {
                    let flags = v[f].trimmingCharacters(in: CharacterSet(charactersIn: "[] "))
                    c.raFlags = flags.isEmpty ? nil : flags
                }
            }
            if t.hasPrefix("source link-address option"), let mac = t.split(separator: " ").last {
                c.raRouterMAC = normalizeMAC(String(mac))
            }
            if t.hasPrefix("prefix info option"), let r = t.range(of: #"[0-9a-f:]+/[0-9]+"#, options: .regularExpression) {
                let p = String(t[r])
                if !c.prefixes.contains(p) { c.prefixes.append(p) }
            }
            if t.hasPrefix("DNS_SERVERS"), let colon = t.range(of: ": ") {
                c.v6DNS = t[colon.upperBound...].split(separator: " ").map(String.init)
            }
            if t.hasPrefix("rdnss option"), let colon = t.range(of: "): ") {
                for a in t[colon.upperBound...].split(whereSeparator: { $0 == " " || $0 == "," })
                where a.contains(":") && !c.v6DNS.contains(String(a)) { c.v6DNS.append(String(a)) }
            }
            if t.hasPrefix("SERVERID"), let r = t.range(of: "Addr ") {
                c.dhcpv6ServerMAC = normalizeMAC(String(t[r.upperBound...]).trimmingCharacters(in: .whitespaces))
            }
        }
        return c
    }

    /// Zero-pads "a:b:c:d:e:f" and lowercases it; nil unless it is a 6-byte address.
    static func normalizeMAC(_ s: String) -> String? {
        let parts = s.split(separator: ":")
        guard parts.count == 6, parts.allSatisfy({ $0.count <= 2 && UInt8($0, radix: 16) != nil }) else { return nil }
        let mac = parts.map { $0.count == 1 ? "0" + $0 : String($0) }.joined(separator: ":").lowercased()
        return mac == "00:00:00:00:00:00" || mac == "02:00:00:00:00:00" ? nil : mac
    }

    private static func number(_ s: String) -> Int? {
        s.hasPrefix("0x") ? Int(s.dropFirst(2), radix: 16) : Int(s)
    }

    private static let optionLabels: [String: String] = [
        "domain_search": "検索ドメイン", "ntp_servers": "NTP サーバー", "network_time_protocol_servers": "NTP サーバー", "host_name": "ホスト名",
        "broadcast_address": "ブロードキャスト", "interface_mtu": "MTU", "proxy_auto_discovery_url": "プロキシ自動設定 (WPAD)",
        "classless_static_route": "静的ルート", "netbios_name_servers": "WINS サーバー", "vendor_specific": "ベンダー固有",
        "time_offset": "時差", "captive_portal_url": "キャプティブポータル",
    ]
}
