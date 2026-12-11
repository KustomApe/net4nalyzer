import AppKit
import UniformTypeIdentifiers

/// CSV export of the LAN device list (UTF-8 with BOM, so Excel opens Japanese text correctly).
enum DeviceCSV {
    static let header = ["名前", "種類", "IP アドレス", "ネットワーク", "MAC アドレス", "メーカー", "モデル",
                         "ホスト名", "OS の推定", "応答 (ms)", "状態", "初回検出", "最終確認",
                         "公開サービス", "識別の手がかり", "ユーザーが付けた名前",
                         "MAC の取得元", "MAC の種類", "IPv6 アドレス"]

    static func make(_ devices: [LANDevice]) -> String {
        let date = DateFormatter()
        date.locale = Locale(identifier: "ja_JP")
        date.dateFormat = "yyyy-MM-dd HH:mm:ss"
        var lines = [header.map(escape).joined(separator: ",")]
        for d in devices {
            let row: [String] = [
                d.displayName, d.kindLabel, d.ip, d.networkLabel ?? "", d.mac ?? "", d.vendor ?? "",
                d.model ?? d.upnp?.modelName ?? "", d.hostName ?? "", d.osHint ?? "",
                d.isOnline ? d.rtt.map { String(format: "%.1f", $0) } ?? "" : "",
                d.isOnline ? "オンライン" : "オフライン",
                date.string(from: d.firstSeen), date.string(from: d.lastSeen),
                d.services.map(DevicesView.serviceLabel).joined(separator: " / "),
                d.clues.joined(separator: " / "),
                d.nickname ?? "",
                d.mac == nil ? "" : (d.macSource ?? .arp).label,
                d.mac.map(MACAddress.kindLabel) ?? "",
                (d.ipv6 ?? []).joined(separator: " "),
            ]
            lines.append(row.map(escape).joined(separator: ","))
        }
        return "\u{FEFF}" + lines.joined(separator: "\r\n") + "\r\n"
    }

    /// RFC 4180 quoting; also neutralizes cells that spreadsheets would run as formulas.
    static func escape(_ value: String) -> String {
        var v = value
        if let first = v.first, "=+-@\t\r".contains(first) { v = "'" + v }
        if v.contains(where: { ",\"\r\n".contains($0) }) {
            v = "\"" + v.replacingOccurrences(of: "\"", with: "\"\"") + "\""
        }
        return v
    }

    @MainActor
    static func save(_ devices: [LANDevice]) {
        let panel = NSSavePanel()
        panel.allowedContentTypes = [.commaSeparatedText]
        panel.canCreateDirectories = true
        let stamp = DateFormatter()
        stamp.dateFormat = "yyyyMMdd-HHmm"
        panel.nameFieldStringValue = "LANデバイス-\(stamp.string(from: .now)).csv"
        panel.message = "表示中の \(devices.count) 台を CSV で書き出します"
        guard panel.runModal() == .OK, let url = panel.url else { return }
        do {
            try make(devices).write(to: url, atomically: true, encoding: .utf8)
            NSWorkspace.shared.activateFileViewerSelecting([url])
        } catch {
            NSAlert(error: error).runModal()
        }
    }
}
