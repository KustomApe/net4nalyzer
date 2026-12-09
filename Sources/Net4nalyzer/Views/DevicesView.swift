import SwiftUI

struct DevicesView: View {
    @EnvironmentObject private var model: AppModel
    @EnvironmentObject private var scanner: DeviceScanner
    @State private var search = ""
    @State private var showOffline = true
    /// nil = all networks.
    @State private var networkFilter: String?
    @State private var selection: LANDevice.ID?
    @State private var renaming: LANDevice?
    @State private var newName = ""

    private var filtered: [LANDevice] {
        scanner.devices.filter { d in
            (showOffline || d.isOnline) &&
            (networkFilter == nil || d.interface == networkFilter) &&
            (search.isEmpty || [d.displayName, d.ip, d.mac ?? "", d.vendor ?? "", d.hostName ?? "", d.model ?? "", d.kindLabel, d.clues.joined()]
                .contains { $0.localizedCaseInsensitiveContains(search) })
        }
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 16) {
            HStack(spacing: 12) {
                StatTile(title: "オンライン", value: "\(scanner.onlineCount) 台",
                         caption: "登録済み \(scanner.devices.count) 台",
                         systemImage: "checkmark.circle.fill", tint: .green)
                StatTile(title: "最終スキャン",
                         value: scanner.lastScan?.formatted(date: .omitted, time: .shortened) ?? "—",
                         caption: scanner.subnetDescription, systemImage: "clock", tint: .blue)
                StatTile(title: "種類", value: kindSummary, caption: "Bonjour・逆引き・MAC から推定",
                         systemImage: "square.grid.2x2", tint: .purple)
            }

            Card {
                HStack(spacing: 12) {
                    Button {
                        model.scanDevices()
                    } label: {
                        Label(scanner.isScanning ? "スキャン中…" : "スキャン", systemImage: "dot.radiowaves.left.and.right")
                            .frame(minWidth: 90)
                    }
                    .buttonStyle(.borderedProminent)
                    .disabled(scanner.isScanning)

                    progress

                    Spacer()
                    Toggle("2分ごとに自動スキャン", isOn: $scanner.autoRescan).toggleStyle(.checkbox)
                    Toggle("オフラインも表示", isOn: $showOffline).toggleStyle(.checkbox)
                    TextField("検索", text: $search).textFieldStyle(.roundedBorder).frame(width: 160)
                    Button {
                        DeviceCSV.save(filtered)
                    } label: {
                        Label("CSV 書き出し", systemImage: "square.and.arrow.up")
                    }
                    .disabled(filtered.isEmpty)
                    .help("表示中の機器（検索・ネットワーク・オフライン表示の絞り込みを反映）を CSV で保存します")
                }
                if networkChoices.count > 1 {
                    Picker("ネットワーク", selection: $networkFilter) {
                        Text("すべて (\(scanner.devices.filter(\.isOnline).count))").tag(String?.none)
                        ForEach(networkChoices, id: \.interface) { n in
                            Text("\(n.label) \(n.cidr) (\(scanner.devices.filter { $0.isOnline && $0.interface == n.interface }.count))")
                                .tag(String?.some(n.interface))
                        }
                    }
                    .pickerStyle(.segmented)
                    .fixedSize()
                }
                if let note = scanner.note {
                    Label(note, systemImage: "info.circle").font(.caption).foregroundStyle(.secondary)
                }

                Table(filtered, selection: $selection) {
                    TableColumn("デバイス") { d in
                        HStack(spacing: 8) {
                            Image(systemName: d.symbol)
                                .frame(width: 22)
                                .foregroundStyle(d.isOnline ? Color.accentColor : .secondary)
                            VStack(alignment: .leading, spacing: 1) {
                                HStack(spacing: 4) {
                                    Text(d.displayName).fontWeight(.medium)
                                    if d.isThisDevice { badge("この Mac", .blue) }
                                    if scanner.isNew(d) { badge("新規", .orange) }
                                }
                                Text([d.model ?? d.upnp?.modelName ?? d.kindLabel, d.hostName.flatMap { $0 == d.displayName ? nil : $0 }, networkChoices.count > 1 ? d.networkLabel : nil].compactMap { $0 }.joined(separator: " · ")).font(.caption).foregroundStyle(.secondary)
                            }
                        }
                        .opacity(d.isOnline ? 1 : 0.5)
                    }
                    .width(min: 170, ideal: 220)
                    TableColumn("IP アドレス") { Text($0.ip).monospacedDigit() }.width(min: 95, ideal: 105)
                    TableColumn("MAC アドレス") { Text($0.mac ?? "—").font(.system(.callout, design: .monospaced)) }.width(min: 110, ideal: 130)
                    TableColumn("メーカー") { Text($0.vendor ?? "—").lineLimit(1) }.width(min: 70, ideal: 110)
                    TableColumn("応答") { d in
                        Text(d.isOnline ? Format.ms(d.rtt) : "—")
                            .monospacedDigit()
                            .foregroundStyle(d.isOnline ? Palette.latency(d.rtt) : .secondary)
                    }
                    .width(60)
                    TableColumn("状態") { d in
                        HStack(spacing: 4) {
                            Circle().fill(d.isOnline ? Color.green : Color.gray).frame(width: 7, height: 7)
                            Text(d.isOnline ? "オンライン" : lastSeenText(d))
                                .font(.caption).foregroundStyle(.secondary)
                        }
                    }
                    .width(min: 70, ideal: 90)
                }
                .contextMenu(forSelectionType: LANDevice.ID.self) { ids in
                    if let ip = ids.first, let d = scanner.devices.first(where: { $0.ip == ip }) {
                        Button("名前を付ける…") { newName = d.nickname ?? ""; renaming = d }
                        Button("IP アドレスをコピー") { copy(d.ip) }
                        if let mac = d.mac { Button("MAC アドレスをコピー") { copy(mac) } }
                        Divider()
                        Button("一覧から削除", role: .destructive) { scanner.forget(d) }
                    }
                }
                .frame(minHeight: 360)

                HStack {
                    Text("右クリックで名前を付けられます。デバイスの情報は次回起動時も保持されます。")
                        .font(.caption).foregroundStyle(.secondary)
                    Spacer()
                    Button("オフラインの機器を削除") { scanner.forgetOffline() }
                        .buttonStyle(.borderless).font(.caption)
                }
            }

            if let id = selection, let d = scanner.devices.first(where: { $0.ip == id }) {
                detail(d)
            }

            Text("初回スキャン時に「ローカルネットワーク」へのアクセス許可を求められます。許可しないと他の機器が見つかりません。iPhone などは「プライベート Wi-Fi アドレス」によりメーカー名が分からない場合があります。")
                .font(.caption).foregroundStyle(.secondary)
        }
        .onAppear {
            if scanner.lastScan == nil && !scanner.isScanning { model.scanDevices() }
        }
        .sheet(item: $renaming) { d in
            VStack(alignment: .leading, spacing: 12) {
                Text("\(d.ip) の名前").font(.headline)
                TextField(d.bonjourName ?? d.hostName ?? "名前", text: $newName)
                    .textFieldStyle(.roundedBorder).frame(width: 280)
                HStack {
                    Spacer()
                    Button("キャンセル") { renaming = nil }.keyboardShortcut(.cancelAction)
                    Button("保存") { scanner.rename(d, to: newName); renaming = nil }.keyboardShortcut(.defaultAction)
                }
            }
            .padding(20)
        }
    }

    @ViewBuilder private var progress: some View {
        switch scanner.phase {
        case .idle: EmptyView()
        case .pinging(let done, let total):
            ProgressView(value: Double(done), total: Double(total)).frame(width: 140)
            Text("Ping で探索中 \(done)/\(total)").font(.caption).foregroundStyle(.secondary).monospacedDigit()
        case .bonjour:
            ProgressView().controlSize(.small)
            Text("Bonjour で名前を取得中…").font(.caption).foregroundStyle(.secondary)
        case .resolving:
            ProgressView().controlSize(.small)
            Text("ホスト名・メーカーを照会中…").font(.caption).foregroundStyle(.secondary)
        case .identifying:
            ProgressView().controlSize(.small)
            Text("機器を識別中（UPnP・mDNS・NetBIOS・ポート）…").font(.caption).foregroundStyle(.secondary)
        }
    }

    private func detail(_ d: LANDevice) -> some View {
        Card(title: d.displayName, systemImage: d.symbol) {
            HStack(alignment: .top, spacing: 24) {
                VStack(spacing: 6) {
                    InfoRow(label: "種類", value: d.kindLabel)
                    InfoRow(label: "OS の推定", value: d.osHint)
                    InfoRow(label: "モデル", value: d.model)
                    InfoRow(label: "Bonjour 名", value: d.bonjourName)
                    InfoRow(label: "ホスト名", value: d.hostName)
                }
                VStack(spacing: 6) {
                    InfoRow(label: "IP アドレス", value: d.ip)
                    InfoRow(label: "ネットワーク", value: d.networkLabel)
                    InfoRow(label: "MAC アドレス", value: d.mac)
                    InfoRow(label: "メーカー", value: d.vendor)
                    InfoRow(label: "初回検出", value: d.firstSeen.formatted(date: .abbreviated, time: .shortened))
                }
            }
            if !d.clues.isEmpty {
                VStack(alignment: .leading, spacing: 3) {
                    Text("識別の手がかり").font(.caption.weight(.semibold)).foregroundStyle(.secondary)
                    ForEach(d.clues, id: \.self) { Text("・" + $0).font(.caption).textSelection(.enabled) }
                }
            }
            if !d.services.isEmpty {
                Text("公開サービス: " + d.services.map(Self.serviceLabel).joined(separator: "、"))
                    .font(.caption).foregroundStyle(.secondary)
            }
        }
    }

    private var networkChoices: [LocalNetwork] { scanner.scannedNetworks }

    private var kindSummary: String {
        let kinds = Dictionary(grouping: scanner.devices.filter(\.isOnline), by: \.kind)
            .filter { $0.key != .unknown }
            .sorted { $0.value.count > $1.value.count }
        guard !kinds.isEmpty else { return "—" }
        return "\(kinds.count) 種類"
    }

    private func badge(_ text: String, _ color: Color) -> some View {
        Text(text).font(.caption2.weight(.semibold))
            .padding(.horizontal, 5).padding(.vertical, 1)
            .background(color.opacity(0.2), in: Capsule())
            .foregroundStyle(color)
    }

    private func lastSeenText(_ d: LANDevice) -> String {
        "最終 " + d.lastSeen.formatted(.relative(presentation: .named))
    }

    private func copy(_ s: String) {
        NSPasteboard.general.clearContents()
        NSPasteboard.general.setString(s, forType: .string)
    }

    static func serviceLabel(_ type: String) -> String {
        [
            "_airplay._tcp": "AirPlay", "_raop._tcp": "AirPlay オーディオ", "_companion-link._tcp": "Apple 連携",
            "_device-info._tcp": "デバイス情報", "_googlecast._tcp": "Chromecast", "_amzn-wplay._tcp": "Fire TV",
            "_spotify-connect._tcp": "Spotify Connect", "_sonos._tcp": "Sonos", "_ipp._tcp": "印刷 (IPP)",
            "_ipps._tcp": "印刷 (IPPS)", "_printer._tcp": "印刷 (LPD)", "_pdl-datastream._tcp": "印刷 (RAW)",
            "_uscan._tcp": "スキャナー", "_scanner._tcp": "スキャナー", "_smb._tcp": "ファイル共有 (SMB)",
            "_afpovertcp._tcp": "ファイル共有 (AFP)", "_nfs._tcp": "NFS", "_ssh._tcp": "SSH", "_sftp-ssh._tcp": "SFTP",
            "_rfb._tcp": "画面共有", "_hap._tcp": "HomeKit", "_homekit._tcp": "HomeKit", "_matter._tcp": "Matter",
            "_http._tcp": "Web", "_workstation._tcp": "ワークステーション", "_nvstream._tcp": "GameStream",
        ][type] ?? type
    }
}
