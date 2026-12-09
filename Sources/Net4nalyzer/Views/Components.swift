import SwiftUI
import Charts

/// Rounded panel used throughout the app.
struct Card<Content: View>: View {
    var title: String?
    var systemImage: String?
    @ViewBuilder var content: Content

    var body: some View {
        VStack(alignment: .leading, spacing: 10) {
            if let title {
                Label(title, systemImage: systemImage ?? "circle")
                    .font(.headline)
                    .foregroundStyle(.secondary)
            }
            content
        }
        .padding(14)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(.background.secondary, in: RoundedRectangle(cornerRadius: 12))
    }
}

/// Big number tile: icon, value and caption.
struct StatTile: View {
    let title: String
    let value: String
    var caption: String? = nil
    var systemImage: String
    var tint: Color = .accentColor

    var body: some View {
        VStack(alignment: .leading, spacing: 6) {
            Label(title, systemImage: systemImage)
                .font(.subheadline)
                .foregroundStyle(tint)
            Text(value)
                .font(.system(size: 28, weight: .semibold, design: .rounded))
                .monospacedDigit()
                .lineLimit(1)
                .minimumScaleFactor(0.6)
                .contentTransition(.numericText())
            if let caption {
                Text(caption).font(.caption).foregroundStyle(.secondary).lineLimit(1)
            }
        }
        .padding(14)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(.background.secondary, in: RoundedRectangle(cornerRadius: 12))
    }
}

struct InfoRow: View {
    let label: String
    let value: String?

    var body: some View {
        HStack(alignment: .firstTextBaseline) {
            Text(label).foregroundStyle(.secondary)
            Spacer(minLength: 12)
            Text(value ?? "—")
                .textSelection(.enabled)
                .multilineTextAlignment(.trailing)
                .monospacedDigit()
        }
        .font(.callout)
    }
}

/// Live download/upload chart in bytes per second.
struct BandwidthChart: View {
    let samples: [BandwidthSample]
    var showsAxes = true

    var body: some View {
        Chart {
            ForEach(samples) { s in
                AreaMark(x: .value("時刻", s.date), y: .value("速度", s.download), series: .value("方向", "ダウンロード"))
                    .foregroundStyle(Palette.download.opacity(0.25))
                    .interpolationMethod(.monotone)
                LineMark(x: .value("時刻", s.date), y: .value("速度", s.download), series: .value("方向", "ダウンロード"))
                    .foregroundStyle(Palette.download)
                    .interpolationMethod(.monotone)
                AreaMark(x: .value("時刻", s.date), y: .value("速度", -s.upload), series: .value("方向", "アップロード"))
                    .foregroundStyle(Palette.upload.opacity(0.25))
                    .interpolationMethod(.monotone)
                LineMark(x: .value("時刻", s.date), y: .value("速度", -s.upload), series: .value("方向", "アップロード"))
                    .foregroundStyle(Palette.upload)
                    .interpolationMethod(.monotone)
            }
            RuleMark(y: .value("0", 0)).foregroundStyle(.secondary.opacity(0.4))
        }
        .chartYAxis {
            if showsAxes {
                AxisMarks(position: .leading) { value in
                    AxisGridLine()
                    AxisValueLabel {
                        if let v = value.as(Double.self) { Text(Format.compactByteRate(abs(v))) }
                    }
                }
            }
        }
        .chartXAxis(showsAxes ? .automatic : .hidden)
        .chartYAxis(showsAxes ? .automatic : .hidden)
    }
}

struct LegendDot: View {
    let color: Color
    let label: String
    var body: some View {
        HStack(spacing: 4) {
            Circle().fill(color).frame(width: 8, height: 8)
            Text(label).font(.caption).foregroundStyle(.secondary)
        }
    }
}

/// Wi-Fi style signal bars.
struct SignalBars: View {
    let bars: Int
    var body: some View {
        HStack(alignment: .bottom, spacing: 2) {
            ForEach(0..<4) { i in
                RoundedRectangle(cornerRadius: 1.5)
                    .fill(i < bars ? Color.accentColor : Color.secondary.opacity(0.25))
                    .frame(width: 5, height: CGFloat(6 + i * 4))
            }
        }
    }
}

/// Arc gauge on a log scale (1 Mbps – 10 Gbps) for speed test results.
struct SpeedGauge: View {
    let title: String
    let bitsPerSecond: Double?
    let tint: Color
    var isRunning = false

    private var fraction: Double {
        guard let v = bitsPerSecond, v > 0 else { return 0 }
        // 1 Mbps .. 10 Gbps -> 0 .. 1
        return min(max((log10(v) - 6) / 4, 0), 1)
    }

    var body: some View {
        VStack(spacing: 8) {
            ZStack {
                Circle()
                    .trim(from: 0, to: 0.75)
                    .stroke(Color.secondary.opacity(0.18), style: StrokeStyle(lineWidth: 14, lineCap: .round))
                    .rotationEffect(.degrees(135))
                Circle()
                    .trim(from: 0, to: 0.75 * fraction)
                    .stroke(AngularGradient(colors: [tint.opacity(0.6), tint], center: .center,
                                            startAngle: .degrees(0), endAngle: .degrees(270)),
                            style: StrokeStyle(lineWidth: 14, lineCap: .round))
                    .rotationEffect(.degrees(135))
                    .animation(.easeOut(duration: 0.8), value: fraction)
                VStack(spacing: 2) {
                    if isRunning {
                        ProgressView().controlSize(.small)
                    } else {
                        Text(bitsPerSecond.map { Format.bitrate($0) } ?? "—")
                            .font(.system(size: 24, weight: .semibold, design: .rounded))
                            .monospacedDigit()
                            .minimumScaleFactor(0.5)
                            .lineLimit(1)
                    }
                }
                .padding(.horizontal, 24)
            }
            .frame(width: 170, height: 170)
            Label(title, systemImage: title.contains("ダウン") ? "arrow.down.circle.fill" : "arrow.up.circle.fill")
                .font(.headline)
                .foregroundStyle(tint)
        }
    }
}
