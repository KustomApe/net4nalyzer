// Renders Resources/AppIcon.icns. Run: swift scripts/make-icon.swift
import AppKit

func render(_ size: CGFloat) -> Data {
    let rep = NSBitmapImageRep(bitmapDataPlanes: nil, pixelsWide: Int(size), pixelsHigh: Int(size), bitsPerSample: 8,
                               samplesPerPixel: 4, hasAlpha: true, isPlanar: false, colorSpaceName: .deviceRGB, bytesPerRow: 0, bitsPerPixel: 0)!
    NSGraphicsContext.saveGraphicsState()
    NSGraphicsContext.current = NSGraphicsContext(bitmapImageRep: rep)
    let inset = size * 0.1
    let rect = NSRect(x: inset, y: inset, width: size - inset * 2, height: size - inset * 2)
    let path = NSBezierPath(roundedRect: rect, xRadius: size * 0.18, yRadius: size * 0.18)
    NSGradient(colors: [NSColor(red: 0.06, green: 0.10, blue: 0.25, alpha: 1), NSColor(red: 0.10, green: 0.35, blue: 0.75, alpha: 1)])!
        .draw(in: path, angle: 90)
    // Waveform: download (blue) and upload (orange) lines.
    func wave(_ color: NSColor, _ phase: CGFloat, _ amp: CGFloat, _ yBase: CGFloat) {
        let p = NSBezierPath()
        p.lineWidth = size * 0.035
        p.lineCapStyle = .round
        let steps = 60
        for i in 0...steps {
            let t = CGFloat(i) / CGFloat(steps)
            let x = rect.minX + rect.width * (0.12 + 0.76 * t)
            let y = rect.minY + rect.height * yBase + sin(t * .pi * 3 + phase) * rect.height * amp * (0.4 + t)
            i == 0 ? p.move(to: NSPoint(x: x, y: y)) : p.line(to: NSPoint(x: x, y: y))
        }
        color.setStroke(); p.stroke()
    }
    wave(NSColor(red: 0.35, green: 0.70, blue: 1.0, alpha: 1), 0, 0.12, 0.58)
    wave(NSColor(red: 1.0, green: 0.60, blue: 0.20, alpha: 1), 1.2, 0.07, 0.36)
    NSGraphicsContext.restoreGraphicsState()
    return rep.representation(using: .png, properties: [:])!
}

let fm = FileManager.default
let set = URL(fileURLWithPath: NSTemporaryDirectory()).appendingPathComponent("AppIcon.iconset")
try? fm.removeItem(at: set)
try! fm.createDirectory(at: set, withIntermediateDirectories: true)
for s in [16, 32, 128, 256, 512] {
    try! render(CGFloat(s)).write(to: set.appendingPathComponent("icon_\(s)x\(s).png"))
    try! render(CGFloat(s * 2)).write(to: set.appendingPathComponent("icon_\(s)x\(s)@2x.png"))
}
let task = Process()
task.executableURL = URL(fileURLWithPath: "/usr/bin/iconutil")
task.arguments = ["-c", "icns", set.path, "-o", "Resources/AppIcon.icns"]
try! task.run(); task.waitUntilExit()
print("Wrote Resources/AppIcon.icns")
