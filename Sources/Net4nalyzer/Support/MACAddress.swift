import Foundation

/// MAC address parsing and classification.
enum MACAddress {
    /// "AA:BB:CC:DD:EE:FF", "aa-bb-…" or "AABBCCDDEEFF" → "aa:bb:cc:dd:ee:ff"; nil for anything else
    /// and for the all-zero / OS-masked placeholders.
    static func parse(_ s: String) -> String? {
        let hex = s.trimmingCharacters(in: .whitespaces).replacingOccurrences(of: ":", with: "")
            .replacingOccurrences(of: "-", with: "").lowercased()
        guard hex.count == 12, hex.allSatisfy(\.isHexDigit) else { return nil }
        var pairs: [String] = []
        var i = hex.startIndex
        while i < hex.endIndex {
            let j = hex.index(i, offsetBy: 2)
            pairs.append(String(hex[i..<j]))
            i = j
        }
        return AddressConfig.normalizeMAC(pairs.joined(separator: ":"))
    }

    /// The MAC embedded in a modified EUI-64 interface identifier ("…:aabb:ccff:fedd:eeff"), if the
    /// address uses one. Devices with privacy addresses (most phones and computers) don't.
    static func fromEUI64(_ ipv6: String) -> String? {
        var addr = in6_addr()
        guard inet_pton(AF_INET6, ipv6, &addr) == 1 else { return nil }
        let b = withUnsafeBytes(of: &addr) { Array($0) }
        guard b[11] == 0xFF, b[12] == 0xFE else { return nil }
        let mac = [b[8] ^ 0x02, b[9], b[10], b[13], b[14], b[15]]
        return AddressConfig.normalizeMAC(mac.map { String(format: "%02x", $0) }.joined(separator: ":"))
    }

    /// True when the locally administered bit is set: a randomized "private" address
    /// (iPhone, Android and Windows use one per Wi-Fi network) rather than one assigned by the maker.
    static func isRandomized(_ mac: String) -> Bool {
        guard let first = UInt8(mac.prefix(2), radix: 16) else { return false }
        return first & 0x02 != 0
    }

    static func kindLabel(_ mac: String) -> String {
        isRandomized(mac) ? "ランダム（プライベートアドレス）" : "メーカー割り当て（固有）"
    }

    /// Where a device's MAC address came from, for the detail pane.
    enum Source: String, Codable {
        case arp, netbios, airplay, eui64, upnp, dhcp

        var label: String {
            switch self {
            case .arp: "ARP"
            case .netbios: "NetBIOS"
            case .airplay: "AirPlay (Bonjour)"
            case .eui64: "IPv6 アドレス (EUI-64)"
            case .upnp: "UPnP"
            case .dhcp: "DHCP"
            }
        }
    }
}
