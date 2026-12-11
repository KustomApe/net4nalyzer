import Foundation

/// Sends a Wake-on-LAN "magic packet": 6 × 0xFF followed by the target MAC 16 times, broadcast over UDP.
enum WakeOnLAN {
    static func packet(for mac: String) -> [UInt8]? {
        let bytes = mac.split(separator: ":").compactMap { UInt8($0, radix: 16) }
        guard bytes.count == 6 else { return nil }
        return Array(repeating: 0xFF, count: 6) + Array(repeating: bytes, count: 16).flatMap { $0 }
    }

    /// The subnet's directed broadcast address, e.g. 192.168.1.255 for 192.168.1.2/24.
    static func broadcast(ip: String, mask: String) -> String? {
        func parse(_ s: String) -> UInt32? {
            let p = s.split(separator: ".").compactMap { UInt32($0) }
            return p.count == 4 ? p.reduce(0) { $0 << 8 | $1 } : nil
        }
        guard let a = parse(ip), let m = parse(mask) else { return nil }
        let b = a | ~m
        return "\(b >> 24).\(b >> 16 & 255).\(b >> 8 & 255).\(b & 255)"
    }

    /// Sends the packet to each address on ports 9 and 7; true if at least one send went out.
    static func send(mac: String, to addresses: [String]) -> Bool {
        guard let payload = packet(for: mac) else { return false }
        let fd = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP)
        guard fd >= 0 else { return false }
        defer { close(fd) }
        var on: Int32 = 1
        setsockopt(fd, SOL_SOCKET, SO_BROADCAST, &on, socklen_t(MemoryLayout<Int32>.size))
        var sent = false
        for address in addresses {
            for port: UInt16 in [9, 7] {
                var dest = sockaddr_in.make(address, port)
                let n = withUnsafePointer(to: &dest) {
                    $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                        sendto(fd, payload, payload.count, 0, $0, socklen_t(MemoryLayout<sockaddr_in>.size))
                    }
                }
                if n == payload.count { sent = true }
            }
        }
        return sent
    }
}
