import SwiftUI

struct DevicesView: View {
    @EnvironmentObject private var model: AppModel
    @EnvironmentObject private var scanner: DeviceScanner
    @State private var search = ""
    @State private var showOffline = true
    @State private var untrustedOnly = false
    /// nil = all networks.
    @State private var networkFilter: String?
    @State private var selection: LANDevice.ID?
    @State private var renaming: LANDevice?
    @State private var newName = ""

    private var filtered: [LANDevice] {
        scanner.devices.filter { d in
            (showOffline || d.isOnline) &&
            (!untrustedOnly || !d.isTrusted) &&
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
                StatTile(title: "未確認の機器", value: scanner.lastScan == nil ? "—" : "\(scanner.untrustedOnline.count) 台",
                         caption: "右クリック →「信頼する」で自分の機器として登録",
                         systemImage: "questionmark.diamond.fill", tint: scanner.untrustedOnline.isEmpty ? .green : .orange)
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
                        .help("オンにすると起動時から LAN を見張り、新しい機器やルーターのなりすましをセキュリティログに記録します")
                    Toggle("オフラインも表示", isOn: $showOffline).toggleStyle(.checkbox)
                    Toggle("未確認のみ", isOn: $untrustedOnly).toggleStyle(.checkbox)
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
                ForEach(scanner.spoofWarnings, id: \.self) { w in
                    Label(w + "（ARP スプーフィングの疑い）", systemImage: "xmark.octagon.fill").font(.callout).foregroundStyle(.red)
                }
                if let w = scanner.wakeNote {
                    HStack {
                        Label(w, systemImage: "power").font(.caption).foregroundStyle(.secondary)
                        Button { scanner.wakeNote = nil } label: { Image(systemName: "xmark.circle.fill") }
                            .buttonStyle(.borderless).foregroundStyle(.secondary)
                    }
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
                                    if d.isTrusted && !d.isThisDevice { Image(systemName: "checkmark.seal.fill").font(.caption).foregroundStyle(.green).help("信頼済み") }
                                    if !d.isTrusted && d.isOnline { badge("未確認", .pink) }
                                }
                                Text([d.model ?? d.upnp?.modelName ?? d.kindLabel, d.hostName.flatMap { $0 == d.displayName ? nil : $0 }, networkChoices.count > 1 ? d.networkLabel : nil].compactMap { $0 }.joined(separator: " · ")).font(.caption).foregroundStyle(.secondary)
                            }
                        }
                        .opacity(d.isOnline ? 1 : 0.5)
                    }
                    .width(min: 170, ideal: 220)
                    TableColumn("IP アドレス") { Text($0.ip).monospacedDigit() }.width(min: 95, ideal: 105)
                    TableColumn("MAC アドレス") { d in
                        Text(d.mac ?? "—").font(.system(.callout, design: .monospaced))
                            .foregroundStyle(d.mac.map(MACAddress.isRandomized) == true ? .secondary : .primary)
                            .help(d.mac.map { "\((d.macSource ?? .arp).label) で取得 · \(MACAddress.kindLabel($0))" } ?? "MAC アドレスは取得できませんでした")
                    }.width(min: 110, ideal: 130)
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
                        if d.trusted == true {
                            Button("信頼を取り消す") { scanner.setTrusted(d, false) }
                        } else if !d.isThisDevice {
                            Button("信頼する（自分の機器）") { scanner.setTrusted(d, true) }
                        }
                        Button("IP アドレスをコピー") { copy(d.ip) }
                        if let mac = d.mac { Button("MAC アドレスをコピー") { copy(mac) } }
                        if d.mac != nil, !d.isThisDevice {
                            Button("Wake on LAN で起動") { scanner.wake(d) }
                        }
                        if d.isOnline, !d.isThisDevice {
                            Button("詳しく調べる") { scanner.inspect(d) }.disabled(scanner.inspecting.contains(d.ip))
                        }
                        Divider()
                        Button("一覧から削除", role: .destructive) { scanner.forget(d) }
                    }
                }
                .frame(minHeight: 360)

                HStack {
                    Text("右クリックで名前を付けたり「信頼する」にできます。見覚えのない「未確認」の機器は、Wi-Fi に無断で接続している可能性があります。")
                        .font(.caption).foregroundStyle(.secondary)
                    Spacer()
                    Button("オンラインの機器をすべて信頼") { scanner.trustAllOnline() }
                        .buttonStyle(.borderless).font(.caption)
                        .disabled(scanner.untrustedOnline.isEmpty)
                        .help("今つながっている機器がすべて自分のものだと確認できた場合に使います")
                    Button("オフラインの機器を削除") { scanner.forgetOffline() }
                        .buttonStyle(.borderless).font(.caption)
                }
            }

            if let id = selection, let d = scanner.devices.first(where: { $0.ip == id }) {
                detail(d)
            }

            Text("初回スキャン時に「ローカルネットワーク」へのアクセス許可を求められます。許可しないと他の機器が見つかりません。macOS が ARP を隠している場合、MAC アドレスは NetBIOS・AirPlay・IPv6 アドレス (EUI-64)・UPnP から分かる範囲で補います。iPhone などは「プライベート Wi-Fi アドレス」（ランダムな MAC）のためメーカー名が分かりません。")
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
                    InfoRow(label: "MAC アドレス", value: d.mac.map { "\($0)（\((d.macSource ?? .arp).label)）" })
                    InfoRow(label: "MAC の種類", value: d.mac.map(MACAddress.kindLabel))
                    InfoRow(label: "メーカー", value: d.vendor)
                    if let v6 = d.ipv6, !v6.isEmpty { InfoRow(label: "IPv6 アドレス", value: v6.joined(separator: "\n")) }
                    InfoRow(label: "初回検出", value: d.firstSeen.formatted(date: .abbreviated, time: .shortened))
                    InfoRow(label: "信頼", value: d.isThisDevice ? "この Mac" : d.isTrusted ? "信頼済み" : "未確認")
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
            Divider()
            inspection(d)
        }
    }

    @ViewBuilder private func inspection(_ d: LANDevice) -> some View {
        let busy = scanner.inspecting.contains(d.ip)
        HStack(spacing: 10) {
            Button {
                scanner.inspect(d)
            } label: {
                Label(busy ? "調査中…" : d.inspection == nil ? "詳しく調べる" : "もう一度調べる", systemImage: "magnifyingglass")
            }
            .disabled(busy || !d.isOnline || d.isThisDevice)
            .help("よく使われる \(DeviceInspector.catalog.count) 個のポートを確認し、応答したサービスの名前・バージョン、Web サーバーの種類、10 回の ping による応答時間を調べます")
            if busy { ProgressView().controlSize(.small) }
            if d.mac != nil, !d.isThisDevice {
                Button { scanner.wake(d) } label: { Label("Wake on LAN", systemImage: "power") }
                    .help("この機器の MAC アドレス宛てに起動パケット（マジックパケット）を送ります。スリープ中・電源オフの PC や NAS を起こせます（機器側で Wake on LAN を有効にしておく必要があります）")
            }
            if let i = d.inspection {
                Text("\(i.date.formatted(date: .abbreviated, time: .shortened)) に調査 · \(i.checkedPortCount) ポート中 \(i.ports.count) 個が開いています")
                    .font(.caption).foregroundStyle(.secondary)
            } else if d.isThisDevice {
                Text("この Mac の待ち受けポートは「接続・待ち受け」で確認できます").font(.caption).foregroundStyle(.secondary)
            }
        }
        if let i = d.inspection {
            if let p = i.ping {
                InfoRow(label: "応答時間（ping 10 回）", value: p.received == 0 ? "応答なし（ping に答えない機器です）" : String(
                    format: "平均 %.1f ms（最小 %.1f / 最大 %.1f）· ゆらぎ %.1f ms · パケットロス %.0f%%",
                    p.avg, p.min, p.max, p.jitter, p.loss))
            }
            if let t = i.webTitle { InfoRow(label: "Web ページ", value: t) }
            if let t = i.tlsName { InfoRow(label: "TLS 証明書", value: t) }
            if i.ports.isEmpty {
                Text("調べたポートはすべて閉じていました。").font(.caption).foregroundStyle(.secondary)
            } else {
                Grid(alignment: .leading, horizontalSpacing: 14, verticalSpacing: 4) {
                    GridRow {
                        Text("ポート"); Text("サービス"); Text("応答・バージョン")
                    }
                    .font(.caption.weight(.semibold)).foregroundStyle(.secondary)
                    ForEach(i.ports) { p in
                        GridRow(alignment: .firstTextBaseline) {
                            Text("\(p.port)").monospacedDigit()
                            HStack(spacing: 4) {
                                if p.risk != nil { Image(systemName: "exclamationmark.triangle.fill").foregroundStyle(.orange) }
                                Text(p.service)
                            }
                            .help(p.risk ?? "")
                            VStack(alignment: .leading, spacing: 1) {
                                Text(p.banner ?? "—").font(.system(.caption, design: .monospaced)).textSelection(.enabled)
                                if let r = p.risk { Text(r).font(.caption2).foregroundStyle(.orange) }
                            }
                        }
                        .font(.callout)
                    }
                }
            }
        }
    }

    private var networkChoices: [LocalNetwork] { scanner.scannedNetworks }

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
