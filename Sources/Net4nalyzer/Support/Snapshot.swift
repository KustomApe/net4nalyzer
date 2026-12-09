import AppKit
import SwiftUI

extension Notification.Name {
    static let selectSection = Notification.Name("Net4nalyzer.selectSection")
}

/// Debug aid: with NET4NALYZER_SNAPSHOT=<dir>, renders every section of the main window to PNG and quits.
enum SnapshotRunner {
    @MainActor static weak var model: AppModel?

    @MainActor
    static func runIfRequested(model: AppModel) {
        self.model = model
        guard let dir = ProcessInfo.processInfo.environment["NET4NALYZER_SNAPSHOT"] else { return }
        Task { @MainActor in
            try? await Task.sleep(for: .seconds(10))
            for section in Section.allCases {
                NotificationCenter.default.post(name: .selectSection, object: section.rawValue)
                try? await Task.sleep(for: .seconds(section == .devices ? 40 : 1.5))
                // NET4NALYZER_SNAPSHOT_HEIGHT=<pt> renders a taller window, to see long pages whole.
                if let h = ProcessInfo.processInfo.environment["NET4NALYZER_SNAPSHOT_HEIGHT"].flatMap(Double.init),
                   let w = NSApp.windows.first(where: { $0.identifier?.rawValue.contains("main") == true }), w.frame.height != h {
                    w.setFrame(NSRect(x: w.frame.minX, y: w.frame.minY, width: w.frame.width, height: h), display: true)
                    try? await Task.sleep(for: .seconds(1))
                }
                guard let window = NSApp.windows.first(where: { $0.identifier?.rawValue.contains("main") == true || $0.title == section.title }),
                      let view = window.contentView,
                      let rep = view.bitmapImageRepForCachingDisplay(in: view.bounds) else { continue }
                view.cacheDisplay(in: view.bounds, to: rep)
                if section == .devices, let model = SnapshotRunner.model {
                    try? DeviceCSV.make(model.devices.devices).write(
                        to: URL(fileURLWithPath: dir).appendingPathComponent("devices.csv"), atomically: true, encoding: .utf8)
                }
                try? rep.representation(using: .png, properties: [:])?
                    .write(to: URL(fileURLWithPath: dir).appendingPathComponent("\(section.rawValue).png"))
            }
            NSApp.terminate(nil)
        }
    }
}
