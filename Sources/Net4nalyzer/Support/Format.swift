import Foundation

enum Format {
    /// Bits per second, e.g. "12.3 Mbps".
    static func bitrate(_ bitsPerSecond: Double) -> String {
        let units = ["bps", "Kbps", "Mbps", "Gbps", "Tbps"]
        var value = max(0, bitsPerSecond)
        var i = 0
        while value >= 1000, i < units.count - 1 { value /= 1000; i += 1 }
        return String(format: value >= 100 || i == 0 ? "%.0f %@" : "%.1f %@", value, units[i])
    }

    /// Bytes per second, e.g. "1.5 MB/s".
    static func byteRate(_ bytesPerSecond: Double) -> String {
        bytes(bytesPerSecond) + "/s"
    }

    static func bytes(_ count: Double) -> String {
        let units = ["B", "KB", "MB", "GB", "TB"]
        var value = max(0, count)
        var i = 0
        while value >= 1000, i < units.count - 1 { value /= 1000; i += 1 }
        return String(format: value >= 100 || i == 0 ? "%.0f %@" : "%.1f %@", value, units[i])
    }

    /// Short form for the menu bar: "1.2M", "340K".
    static func compactByteRate(_ bytesPerSecond: Double) -> String {
        let units = ["B", "K", "M", "G"]
        var value = max(0, bytesPerSecond)
        var i = 0
        while value >= 1000, i < units.count - 1 { value /= 1000; i += 1 }
        return String(format: value >= 10 || i == 0 ? "%.0f%@" : "%.1f%@", value, units[i])
    }

    static func ms(_ value: Double?) -> String {
        guard let value else { return "—" }
        return value < 10 ? String(format: "%.1f ms", value) : String(format: "%.0f ms", value)
    }
}
