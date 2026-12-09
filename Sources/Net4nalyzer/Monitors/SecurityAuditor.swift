import AppKit

/// One line of the security checklist.
struct SecurityCheck: Identifiable, Equatable {
    enum Status: Int, Comparable {
        case bad, warn, info, ok
        static func < (a: Self, b: Self) -> Bool { a.rawValue < b.rawValue }
        var symbol: String {
            switch self {
            case .ok: "checkmark.shield.fill"
            case .info: "info.circle.fill"
            case .warn: "exclamationmark.triangle.fill"
            case .bad: "xmark.octagon.fill"
            }
        }
        var label: String {
            switch self {
            case .ok: "問題なし"
            case .info: "参考"
            case .warn: "要確認"
            case .bad: "危険"
            }
        }
    }

    enum Group: String, CaseIterable {
        case protection = "Mac の防御機能"
        case sharing = "外部からの入口（共有・遠隔操作）"
        case tampering = "設定の改ざん"
        case accounts = "アカウントとログイン"
        case persistence = "自動起動するプログラム"
    }

    let id: String
    let group: Group
    let title: String
    let status: Status
    let detail: String
    var advice: String? = nil
    /// Opens the relevant System Settings pane.
    var settingsURL: String? = nil
    var items: [String] = []
}

struct LoginRecord: Identifiable, Hashable {
    var id: String { "\(user)|\(terminal)|\(when)" }
    let user: String
    let terminal: String
    let host: String?
    let when: String
    let duration: String
    var isRemote: Bool { host != nil }
}

struct LaunchItem: Identifiable, Hashable {
    var id: String { plist }
    let label: String
    let plist: String
    let program: String?
    let signing: SigningStatus
    let scope: String
}

/// Runs the checklist: protections, open doors, signs of tampering, accounts, persistence.
@MainActor
final class SecurityAuditor: ObservableObject {
    @Published private(set) var checks: [SecurityCheck] = []
    @Published private(set) var logins: [LoginRecord] = []
    @Published private(set) var launchItems: [LaunchItem] = []
    @Published private(set) var lastRun: Date?
    @Published private(set) var isRunning = false

    weak var events: SecurityEventLog?
    weak var connections: ConnectionMonitor?
    private var timer: Timer?

    var score: Int {
        guard !checks.isEmpty else { return 0 }
        let penalty = checks.reduce(0) { $0 + ($1.status == .bad ? 15 : $1.status == .warn ? 5 : 0) }
        return max(0, 100 - penalty)
    }
    var problemCount: Int { checks.filter { $0.status <= .warn }.count }

    func start() {
        guard timer == nil else { return }
        // Give the connection monitor a moment so sharing checks see the listeners.
        DispatchQueue.main.asyncAfter(deadline: .now() + 4) { [weak self] in self?.run() }
        timer = Timer.scheduledTimer(withTimeInterval: 600, repeats: true) { [weak self] _ in
            MainActor.assumeIsolated { self?.run() }
        }
    }

    func run() {
        guard !isRunning else { return }
        isRunning = true
        let listeners = connections?.exposedListeners ?? []
        Task {
            async let protection = Self.protectionChecks()
            async let tampering = Self.tamperingChecks()
            async let accounts = Self.accountChecks()
            async let launch = Self.launchItems()
            async let logins = Self.loginHistory()
            let sharing = await Self.sharingChecks(listeners: listeners)

            let (tamper, tamperState) = await tampering
            let (acct, acctState) = await accounts
            let items = await launch
            let loginList = await logins
            var all = await protection + sharing + tamper + acct
            all += Self.launchChecks(items)
            all.append(Self.loginCheck(loginList))
            if listeners.contains(where: { $0.port == 22 && $0.isTCP }) {
                all.append(await Self.sshAttemptCheck())
            }

            checks = all
            launchItems = items
            self.logins = loginList
            compareWithBaseline(state: tamperState.merging(acctState) { a, _ in a }, launchItems: items)
            lastRun = .now
            isRunning = false
        }
    }

    // MARK: - Baseline (changes since last run become events)

    private func compareWithBaseline(state: [String: String], launchItems: [LaunchItem]) {
        let defaults = UserDefaults.standard
        var stored = defaults.dictionary(forKey: "securityBaseline") as? [String: String] ?? [:]
        let first = stored.isEmpty
        let titles = ["dns": "DNS サーバーが変わりました", "proxy": "プロキシ設定が変わりました",
                      "admins": "管理者アカウントが変わりました", "users": "ユーザーアカウントが変わりました",
                      "sshkeys": "SSH の許可鍵 (authorized_keys) が変わりました", "hosts": "hosts ファイルが変わりました",
                      "profiles": "構成プロファイルが変わりました"]
        for (key, value) in state {
            if !first, let old = stored[key], old != value {
                let critical = ["admins", "sshkeys", "users"].contains(key)
                events?.record(critical ? .critical : .warning, key == "admins" || key == "users" || key == "sshkeys" ? .account : .setting,
                               titles[key] ?? "設定が変わりました", "変更前: \(old.isEmpty ? "なし" : old)\n変更後: \(value.isEmpty ? "なし" : value)")
            }
            stored[key] = value
        }
        defaults.set(stored, forKey: "securityBaseline")

        let known = Set(defaults.stringArray(forKey: "knownLaunchItems") ?? [])
        let current = Set(launchItems.map(\.plist))
        if defaults.object(forKey: "knownLaunchItems") != nil {
            for item in launchItems where !known.contains(item.plist) {
                events?.record(item.signing.isTrustworthy ? .warning : .critical, .persistence,
                               "自動起動項目が追加されました: \(item.label)",
                               "\(item.plist)\n実行ファイル: \(item.program ?? "不明") · 署名: \(item.signing.label)")
            }
        }
        defaults.set(Array(current).sorted(), forKey: "knownLaunchItems")
    }

    // MARK: - Checks

    nonisolated private static func protectionChecks() async -> [SecurityCheck] {
        let fw = "/usr/libexec/ApplicationFirewall/socketfilterfw"
        async let fwState = Shell.run(fw, ["--getglobalstate"], timeout: 5)
        async let stealth = Shell.run(fw, ["--getstealthmode"], timeout: 5)
        async let sip = Shell.run("/usr/bin/csrutil", ["status"], timeout: 5)
        async let gk = Shell.run("/usr/sbin/spctl", ["--status"], timeout: 5)
        async let fv = Shell.run("/usr/bin/fdesetup", ["status"], timeout: 5)
        let firewallURL = "x-apple.systempreferences:com.apple.Network-Settings.extension?Firewall"
        var out: [SecurityCheck] = []

        let fwOn = (await fwState).map { $0.contains("enabled") || $0.contains("State = 1") || $0.contains("State = 2") }
        out.append(SecurityCheck(id: "firewall", group: .protection, title: "ファイアウォール",
                                 status: fwOn == true ? .ok : fwOn == false ? .warn : .info,
                                 detail: fwOn == true ? "オン：許可していない着信接続を遮断します" : fwOn == false ? "オフ：待ち受けているすべてのポートに外部から接続できます" : "状態を取得できませんでした",
                                 advice: fwOn == false ? "システム設定 > ネットワーク > ファイアウォール でオンにしてください。" : nil,
                                 settingsURL: firewallURL))
        let stealthOn = (await stealth).map { $0.contains("is on") || $0.contains("enabled") }
        out.append(SecurityCheck(id: "stealth", group: .protection, title: "ステルスモード",
                                 status: stealthOn == true ? .ok : .info,
                                 detail: stealthOn == true ? "オン：ping やポートスキャンに応答しません" : "オフ：ping やポートスキャンに応答します（ファイアウォールがオンの時のみ設定可能）",
                                 advice: stealthOn == true ? nil : "公共の Wi-Fi をよく使うなら、ファイアウォールのオプションでステルスモードをオンにすると見つかりにくくなります。",
                                 settingsURL: firewallURL))
        let sipOn = (await sip).map { $0.contains("enabled") }
        out.append(SecurityCheck(id: "sip", group: .protection, title: "システム整合性保護 (SIP)",
                                 status: sipOn == true ? .ok : sipOn == false ? .bad : .info,
                                 detail: sipOn == true ? "有効：システムファイルの書き換えを防いでいます" : sipOn == false ? "無効：システムファイルをマルウェアが書き換えられる状態です" : "状態を取得できませんでした",
                                 advice: sipOn == false ? "復旧モードで `csrutil enable` を実行して有効に戻してください。" : nil))
        let gkOn = (await gk).map { $0.contains("enabled") }
        out.append(SecurityCheck(id: "gatekeeper", group: .protection, title: "Gatekeeper",
                                 status: gkOn == true ? .ok : gkOn == false ? .bad : .info,
                                 detail: gkOn == true ? "有効：未確認のアプリの実行を止めます" : gkOn == false ? "無効：どんなアプリでも確認なしに実行できます" : "状態を取得できませんでした",
                                 advice: gkOn == false ? "ターミナルで `sudo spctl --master-enable` を実行してください。" : nil,
                                 settingsURL: "x-apple.systempreferences:com.apple.settings.PrivacySecurity.extension"))
        let fvOn = (await fv).map { $0.contains("On") }
        out.append(SecurityCheck(id: "filevault", group: .protection, title: "FileVault（ディスク暗号化）",
                                 status: fvOn == true ? .ok : fvOn == false ? .warn : .info,
                                 detail: fvOn == true ? "オン：盗難時にもデータを読まれません" : fvOn == false ? "オフ：Mac を持ち出されるとデータを読まれます" : "状態を取得できませんでした",
                                 settingsURL: "x-apple.systempreferences:com.apple.settings.PrivacySecurity.extension?FileVault"))
        return out
    }

    nonisolated private static let remoteApps: [(name: String, match: [String])] = [
        ("TeamViewer", ["teamviewer"]), ("AnyDesk", ["anydesk"]), ("Splashtop", ["splashtop"]),
        ("RustDesk", ["rustdesk"]), ("Chrome リモート デスクトップ", ["chrome remote desktop", "chromoting"]),
        ("LogMeIn", ["logmein"]), ("ScreenConnect / ConnectWise", ["screenconnect", "connectwise"]),
        ("RealVNC", ["vnc server", "realvnc"]), ("Parsec", ["parsec"]), ("Jump Desktop Connect", ["jump desktop connect"]),
        ("Remote Utilities", ["remote utilities"]), ("GoToMyPC", ["gotomypc"]), ("NoMachine", ["nomachine", "nxserver"]),
        ("Zoho Assist", ["zoho assist"]), ("Apple Remote Desktop", ["remote desktop.app"]),
    ]

    nonisolated private static func sharingChecks(listeners: [Listener]) async -> [SecurityCheck] {
        let ports = Set(listeners.filter(\.isTCP).map(\.port))
        let sharingURL = "x-apple.systempreferences:com.apple.Sharing-Settings.extension"
        let services: [(id: String, title: String, ports: [Int], risk: SecurityCheck.Status, note: String)] = [
            ("ssh", "リモートログイン (SSH)", [22], .warn, "パスワードや鍵を知る人が、ネットワーク越しにこの Mac のコマンドを実行できます。"),
            ("screen", "画面共有 (VNC)", [5900], .warn, "ネットワーク越しにこの Mac の画面を見たり操作したりできます。"),
            ("ard", "リモートマネジメント (ARD)", [3283], .warn, "管理ツールからこの Mac を遠隔操作・管理できます。"),
            ("smb", "ファイル共有 (SMB/AFP)", [445, 548], .info, "共有フォルダにネットワーク越しにアクセスできます。"),
            ("aevents", "リモート Apple イベント", [3031], .warn, "他の Mac からこの Mac の App を AppleScript で操作できます。"),
        ]
        var out: [SecurityCheck] = []
        for s in services {
            let on = s.ports.contains { ports.contains($0) }
            out.append(SecurityCheck(id: "share-\(s.id)", group: .sharing, title: s.title,
                                     status: on ? s.risk : .ok,
                                     detail: on ? "オン（ポート \(s.ports.filter(ports.contains).map(String.init).joined(separator: ", ")) で待ち受け中）。\(s.note)" : "オフ",
                                     advice: on ? "使っていなければ システム設定 > 一般 > 共有 でオフにしてください。使う場合は強いパスワードにし、着信は「接続・待ち受け」画面で確認できます。" : nil,
                                     settingsURL: sharingURL))
        }

        // Third-party remote-control tools: installed, or running right now.
        let appDirs = ["/Applications", NSHomeDirectory() + "/Applications", "/Library/Application Support"]
        var installed: [String] = []
        for dir in appDirs {
            for entry in (try? FileManager.default.contentsOfDirectory(atPath: dir)) ?? [] {
                let lower = entry.lowercased()
                if let hit = remoteApps.first(where: { app in app.match.contains { lower.contains($0) } }) {
                    installed.append("\(hit.name)（\(dir)/\(entry)）")
                }
            }
        }
        let running = Set(NSWorkspace.shared.runningApplications.compactMap { $0.bundleURL?.lastPathComponent.lowercased() }
            + listeners.map { $0.process.lowercased() })
        let active = remoteApps.filter { app in running.contains { name in app.match.contains { name.contains($0) } } }.map(\.name)
        out.append(SecurityCheck(id: "remote-apps", group: .sharing, title: "遠隔操作アプリ",
                                 status: !active.isEmpty ? .warn : installed.isEmpty ? .ok : .info,
                                 detail: !active.isEmpty ? "実行中: \(active.joined(separator: "、"))。外部からこの Mac を操作できる状態です。"
                                     : installed.isEmpty ? "見つかりませんでした" : "インストールされています（現在は実行していません）",
                                 advice: installed.isEmpty ? nil : "自分で入れた覚えがなければ、サポート詐欺などで入れられた可能性があります。アンインストールしてください。",
                                 items: installed))
        return out
    }

    /// Returns the checks and a state dictionary (for change detection).
    nonisolated private static func tamperingChecks() async -> ([SecurityCheck], [String: String]) {
        async let proxyOut = Shell.run("/usr/sbin/scutil", ["--proxy"], timeout: 5)
        async let dnsOut = Shell.run("/usr/sbin/scutil", ["--dns"], timeout: 5)
        async let profilesOut = Shell.run("/usr/bin/profiles", ["list"], timeout: 10)
        var out: [SecurityCheck] = []
        var state: [String: String] = [:]

        // Proxy: malware and adware route traffic through their own proxy to read it.
        var proxies: [String] = []
        if let p = await proxyOut {
            let kv = Dictionary(p.split(separator: "\n").compactMap { line -> (String, String)? in
                let parts = line.split(separator: ":", maxSplits: 1).map { $0.trimmingCharacters(in: .whitespaces) }
                return parts.count == 2 ? (parts[0], parts[1]) : nil
            }, uniquingKeysWith: { a, _ in a })
            for (flag, host, port, label) in [("HTTPEnable", "HTTPProxy", "HTTPPort", "HTTP"), ("HTTPSEnable", "HTTPSProxy", "HTTPSPort", "HTTPS"),
                                              ("SOCKSEnable", "SOCKSProxy", "SOCKSPort", "SOCKS")] where kv[flag] == "1" {
                proxies.append("\(label): \(kv[host] ?? "?"):\(kv[port] ?? "?")")
            }
            if kv["ProxyAutoConfigEnable"] == "1" { proxies.append("自動設定 (PAC): \(kv["ProxyAutoConfigURLString"] ?? "?")") }
        }
        state["proxy"] = proxies.joined(separator: ", ")
        out.append(SecurityCheck(id: "proxy", group: .tampering, title: "プロキシ設定",
                                 status: proxies.isEmpty ? .ok : .warn,
                                 detail: proxies.isEmpty ? "使っていません" : "通信がプロキシを経由しています。設定した覚えがなければ、通信を盗み見られている可能性があります。",
                                 advice: proxies.isEmpty ? nil : "システム設定 > ネットワーク > 詳細 > プロキシ で確認してください。",
                                 settingsURL: "x-apple.systempreferences:com.apple.Network-Settings.extension", items: proxies))

        // DNS: a rogue DNS server can send you to fake sites.
        var servers: [String] = []
        for line in (await dnsOut ?? "").split(separator: "\n") where line.contains("nameserver[") {
            if let v = line.split(separator: ":", maxSplits: 1).last?.trimmingCharacters(in: .whitespaces), !servers.contains(v) { servers.append(v) }
        }
        state["dns"] = servers.sorted().joined(separator: ", ")
        let known: [String: String] = ["1.1.1.1": "Cloudflare", "1.0.0.1": "Cloudflare", "8.8.8.8": "Google", "8.8.4.4": "Google",
                                       "9.9.9.9": "Quad9", "100.100.100.100": "Tailscale", "208.67.222.222": "OpenDNS", "208.67.220.220": "OpenDNS"]
        let unknownPublic = servers.filter { AddressScope.of($0) == .internet && known[$0] == nil }
        out.append(SecurityCheck(id: "dns", group: .tampering, title: "DNS サーバー",
                                 status: unknownPublic.isEmpty ? .ok : .info,
                                 detail: unknownPublic.isEmpty ? "ルーター・LAN または有名な DNS を使っています" : "インターネット上の DNS サーバーを直接使っています。プロバイダーや自分で設定したものか確認してください。",
                                 advice: "DNS が勝手に変わると偽サイトに誘導されることがあります。変化はセキュリティログに記録されます。",
                                 items: servers.map { s in known[s].map { "\(s)（\($0)）" } ?? "\(s)（\(AddressScope.of(s).label)）" }))

        // hosts file: entries besides the defaults redirect names silently.
        let hosts = (try? String(contentsOfFile: "/etc/hosts", encoding: .utf8)) ?? ""
        let defaults: Set<String> = ["127.0.0.1 localhost", "255.255.255.255 broadcasthost", "::1 localhost", "fe80::1%lo0 localhost"]
        let extra = hosts.split(separator: "\n").map { $0.split(whereSeparator: \.isWhitespace).joined(separator: " ") }
            .filter { !$0.isEmpty && !$0.hasPrefix("#") && !defaults.contains($0) }
        state["hosts"] = extra.joined(separator: ", ")
        out.append(SecurityCheck(id: "hosts", group: .tampering, title: "hosts ファイル (/etc/hosts)",
                                 status: extra.isEmpty ? .ok : .info,
                                 detail: extra.isEmpty ? "初期状態のままです" : "\(extra.count) 件の追加があります。特定のサイトの行き先が書き換えられています。",
                                 advice: extra.isEmpty ? nil : "自分や開発ツールが追加したものでなければ削除してください。", items: extra))

        // Configuration profiles can install root certificates, proxies and VPNs.
        let profiles = (await profilesOut ?? "").split(separator: "\n")
            .filter { $0.contains("profileIdentifier:") }
            .compactMap { $0.split(separator: ":").last.map { $0.trimmingCharacters(in: .whitespaces) } }
        state["profiles"] = profiles.sorted().joined(separator: ", ")
        let nonApple = profiles.filter { !$0.hasPrefix("com.apple.") }
        out.append(SecurityCheck(id: "profiles", group: .tampering, title: "構成プロファイル",
                                 status: nonApple.isEmpty ? (profiles.isEmpty ? .ok : .info) : .warn,
                                 detail: profiles.isEmpty ? "インストールされていません" : nonApple.isEmpty ? "Apple のシステム用プロファイルのみです" : "\(nonApple.count) 件の外部のプロファイルがあります。証明書・プロキシ・VPN を設定できるため、覚えがなければ削除してください。",
                                 settingsURL: "x-apple.systempreferences:com.apple.Profiles-Settings.extension", items: profiles))
        return (out, state)
    }

    nonisolated private static func accountChecks() async -> ([SecurityCheck], [String: String]) {
        async let adminOut = Shell.run("/usr/bin/dscl", [".", "read", "/Groups/admin", "GroupMembership"], timeout: 5)
        async let usersOut = Shell.run("/usr/bin/dscl", [".", "list", "/Users", "UniqueID"], timeout: 5)
        var out: [SecurityCheck] = []
        var state: [String: String] = [:]

        let admins = (await adminOut ?? "").replacingOccurrences(of: "GroupMembership:", with: "")
            .split(whereSeparator: \.isWhitespace).map(String.init).filter { $0 != "root" }
        let users = (await usersOut ?? "").split(separator: "\n").compactMap { line -> String? in
            let p = line.split(whereSeparator: \.isWhitespace)
            guard p.count == 2, let uid = Int(p[1]), uid >= 500, !p[0].hasPrefix("_") else { return nil }
            return String(p[0])
        }
        state["admins"] = admins.sorted().joined(separator: ", ")
        state["users"] = users.sorted().joined(separator: ", ")
        out.append(SecurityCheck(id: "admins", group: .accounts, title: "管理者アカウント",
                                 status: admins.count > 2 ? .info : .ok,
                                 detail: "\(admins.count) 人（ユーザーは全 \(users.count) 人）。見覚えのないアカウントがあれば乗っ取りの兆候です。",
                                 advice: "増減はセキュリティログに「警告」として記録されます。",
                                 settingsURL: "x-apple.systempreferences:com.apple.Users-Groups-Settings.extension",
                                 items: users.map { admins.contains($0) ? "\($0)（管理者）" : $0 }))

        // authorized_keys: an attacker who adds a key here can log in over SSH without a password.
        let keyFile = NSHomeDirectory() + "/.ssh/authorized_keys"
        let keys = ((try? String(contentsOfFile: keyFile, encoding: .utf8)) ?? "").split(separator: "\n")
            .map { $0.trimmingCharacters(in: .whitespaces) }.filter { !$0.isEmpty && !$0.hasPrefix("#") }
        let described = keys.map { line -> String in
            let p = line.split(separator: " ")
            guard let typeIndex = p.firstIndex(where: { $0.hasPrefix("ssh-") || $0.hasPrefix("ecdsa-") || $0.hasPrefix("sk-") }) else { return String(line.prefix(40)) }
            let key = p.count > typeIndex + 1 ? String(p[typeIndex + 1].suffix(12)) : ""
            let comment = p.count > typeIndex + 2 ? p[(typeIndex + 2)...].joined(separator: " ") : "（コメントなし）"
            return "\(p[typeIndex]) …\(key)  \(comment)"
        }
        state["sshkeys"] = described.sorted().joined(separator: ", ")
        out.append(SecurityCheck(id: "sshkeys", group: .accounts, title: "SSH の許可鍵 (~/.ssh/authorized_keys)",
                                 status: keys.isEmpty ? .ok : .info,
                                 detail: keys.isEmpty ? "登録されていません" : "\(keys.count) 個の鍵でパスワードなしにログインできます。すべて自分の機器の鍵か確認してください。",
                                 advice: keys.isEmpty ? nil : "知らない鍵があれば該当の行を削除してください。追加・削除はセキュリティログに記録されます。",
                                 items: described))
        return (out, state)
    }

    nonisolated private static func launchItems() async -> [LaunchItem] {
        let dirs = [("/Library/LaunchDaemons", "システム (root)"), ("/Library/LaunchAgents", "全ユーザー"),
                    (NSHomeDirectory() + "/Library/LaunchAgents", "このユーザー")]
        var items: [LaunchItem] = []
        for (dir, scope) in dirs {
            for file in (try? FileManager.default.contentsOfDirectory(atPath: dir)) ?? [] where file.hasSuffix(".plist") {
                let path = dir + "/" + file
                let plist = NSDictionary(contentsOfFile: path)
                let label = plist?["Label"] as? String ?? String(file.dropLast(6))
                let program = plist?["Program"] as? String ?? (plist?["ProgramArguments"] as? [String])?.first
                let signing: SigningStatus = program.flatMap { FileManager.default.fileExists(atPath: $0) ? CodeSigning.status(path: $0) : nil } ?? .unknown
                items.append(LaunchItem(label: label, plist: path, program: program, signing: signing, scope: scope))
            }
        }
        return items.sorted { ($0.signing.rank, $0.label) < ($1.signing.rank, $1.label) }
    }

    nonisolated private static func launchChecks(_ items: [LaunchItem]) -> [SecurityCheck] {
        let suspicious = items.filter { [.unsigned, .invalid, .adHoc].contains($0.signing) }
        let missing = items.filter { $0.signing == .unknown }
        return [SecurityCheck(id: "launch", group: .persistence, title: "自動起動項目 (LaunchAgents / LaunchDaemons)",
                              status: suspicious.isEmpty ? .ok : .warn,
                              detail: "Apple 以外の項目が \(items.count) 件。" + (suspicious.isEmpty ? "すべて開発元の署名があります。" : "\(suspicious.count) 件は正式な署名がありません。マルウェアはここに登録して常駐します。")
                                  + (missing.isEmpty ? "" : "（\(missing.count) 件は実行ファイルが見つからない・確認できません）"),
                              advice: suspicious.isEmpty ? nil : "下の一覧で署名のない項目を確認し、覚えがなければ plist と実行ファイルを削除してください。",
                              settingsURL: "x-apple.systempreferences:com.apple.LoginItems-Settings.extension",
                              items: suspicious.map { "\($0.label) — \($0.signing.label)（\($0.program ?? $0.plist)）" })]
    }

    /// `last` lines: "ape  ttys003  192.168.1.5  Wed Dec  9 21:13   still logged in"
    nonisolated private static func loginHistory() async -> [LoginRecord] {
        guard let out = await Shell.run("/usr/bin/last", ["-100"], timeout: 10) else { return [] }
        let days: Set<String> = ["Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun"]
        var records: [LoginRecord] = []
        for line in out.split(separator: "\n") {
            let p = line.split(separator: " ", omittingEmptySubsequences: true).map(String.init)
            guard p.count >= 6, p[0] != "wtmp", p[0] != "reboot", p[0] != "shutdown" else { continue }
            let hasHost = !days.contains(p[2])
            let start = hasHost ? 3 : 2
            guard p.count >= start + 4 else { continue }
            let when = p[start..<(start + 4)].joined(separator: " ")
            let rest = p[(start + 4)...].joined(separator: " ")
            records.append(LoginRecord(user: p[0], terminal: p[1], host: hasHost ? p[2] : nil, when: when, duration: rest))
        }
        return records
    }

    nonisolated private static func loginCheck(_ records: [LoginRecord]) -> SecurityCheck {
        let remote = records.filter(\.isRemote)
        let hosts = Set(remote.compactMap(\.host))
        return SecurityCheck(id: "logins", group: .accounts, title: "ネットワーク経由のログイン",
                             status: remote.isEmpty ? .ok : hosts.contains { AddressScope.of($0) == .internet } ? .bad : .info,
                             detail: remote.isEmpty ? "直近 100 件のログイン記録に、ネットワーク経由のものはありません（コマンドを実行するだけの SSH 接続はここに記録されません）"
                                 : "直近の記録に \(remote.count) 件（接続元 \(hosts.count) か所）。自分の操作か確認してください。",
                             advice: hosts.contains { AddressScope.of($0) == .internet } ? "インターネット上の IP からのログインがあります。心当たりがなければパスワードを変更し、リモートログインをオフにしてください。" : nil,
                             items: Array(hosts).sorted().map { "\($0)（\(AddressScope.of($0).label)）" })
    }

    /// Each SSH connection starts its own sshd process, so the number of distinct sshd PIDs
    /// in the unified log approximates connection attempts (auth messages themselves are private).
    nonisolated private static func sshAttemptCheck() async -> SecurityCheck {
        let out = await Shell.run("/usr/bin/log", ["show", "--last", "24h", "--style", "compact",
                                                   "--predicate", "process == \"sshd\" OR process == \"sshd-session\""], timeout: 60) ?? ""
        // Newer macOS forks an sshd-session per connection; older ones an sshd per connection.
        var pids: [String: Set<Substring>] = [:]
        for line in out.split(separator: "\n") {
            for name in ["sshd-session[", "sshd["] {
                guard let r = line.range(of: name), let colon = line[r.upperBound...].firstIndex(of: ":") else { continue }
                pids[name, default: []].insert(line[r.upperBound..<colon])
                break
            }
        }
        let n = pids["sshd-session["]?.count ?? pids["sshd["]?.count ?? 0
        return SecurityCheck(id: "ssh-attempts", group: .accounts, title: "SSH への接続（過去24時間）",
                             status: n > 100 ? .warn : n > 0 ? .info : .ok,
                             detail: n == 0 ? "接続はありませんでした" : "約 \(n) 回の接続がありました（自分の接続も含みます）。" + (n > 100 ? "心当たりがなければ、パスワードの総当たり攻撃の可能性があります。" : "接続元は「接続・待ち受け」画面とセキュリティログで確認できます。"),
                             advice: n > 100 ? "リモートログインを使わないならオフにし、使うならパスワード認証を無効にして鍵認証のみにしてください。" : nil)
    }
}
