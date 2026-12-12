# Net4nalyzer

[日本語](#日本語) | [English](#english)

## 日本語

インターネットの帯域・速度・遅延や、LAN・セキュリティの状態を可視化する macOS アプリです。Rust 製で、UI は GPU 描画の [rune](https://github.com/anomalyco/rune) を使っています（macOS 14 以降、Apple シリコン）。同じ機能をターミナルから使える CLI も付いています。

### インストール（Homebrew）

```sh
brew tap kustomape/tap
brew install --cask net4nalyzer     # ビルド済みの .app（/Applications に入り、net4nalyzer コマンドも使えます）
# または、ソースからビルド
brew install kustomape/tap/net4nalyzer
```

ソースからのビルド版は `$(brew --prefix)/opt/net4nalyzer/Net4nalyzer.app` に入ります。`/Applications` にリンクするとメニューバーアプリとして使えます：

```sh
ln -sf "$(brew --prefix)/opt/net4nalyzer/Net4nalyzer.app" /Applications/
```

### 機能

| 画面 | 内容 |
|---|---|
| ダッシュボード | 現在の下り・上り速度、遅延、接続種別、直近2分のリアルタイムグラフ、通信量の多いアプリ |
| 帯域 | インターフェース別のスループット、平均・ピーク、このセッションの通信量、起動後の累計（パケット数・エラー数） |
| 速度テスト | macOS 標準の `networkQuality` で計測。下り・上り、待機時の往復時間 (RTT)、応答性 (RPM)、履歴グラフ |
| 遅延 (Ping) | ルーター・1.1.1.1・8.8.8.8 に2秒ごとに ping。平均・最小・最大・ジッター・パケットロス |
| Wi-Fi | 信号強度 (RSSI)、ノイズ、SN比、リンク速度、チャンネル、周波数帯、規格、信号の推移 |
| アプリ別通信 | `nettop` によるプロセスごとのリアルタイム通信量 |
| LAN 内のデバイス | ping スキャン・ARP・Bonjour・逆引き DNS でネットワーク内の機器を一覧表示。名前、IP、MAC、メーカー (IEEE OUI)、機器の種類、応答時間、オンライン状態。機器は記憶され、新しい機器には「新規」マークが付き、名前も付けられます。自分の機器を「信頼する」と、それ以外が「未確認」として目立ちます。機器を選んで「詳しく調べる」と、よく使われる約 45 個のポートを確認し、応答したサービスのバージョン（SSH・FTP などの挨拶文、Web サーバーの種類・リダイレクト先）、TLS 証明書、10 回の ping による応答時間・ゆらぎ・パケットロスを表示します。Telnet・RDP・VNC・認証なしになりがちなデータベースなど、危険なポートには理由を添えて警告します。MAC アドレスが分かっている機器には Wake on LAN の起動パケットを送れます |
| セキュリティ診断 | 不正アクセスの入口と痕跡を点検：ファイアウォール・ステルスモード・SIP・Gatekeeper・FileVault、共有サービス（SSH・画面共有・リモートマネジメント・ファイル共有・リモート Apple イベント）、遠隔操作アプリ、プロキシ・DNS・hosts・構成プロファイル、管理者アカウント、SSH の許可鍵、ネットワーク経由のログイン履歴、SSH への接続回数、Apple 以外の自動起動項目とその署名。スコアと対処方法を表示 |
| 接続・待ち受け | 全プロセスの待ち受けポート（外部に公開中か）と通信中の接続を5秒ごとに表示。着信・発信、接続先の範囲（LAN / インターネット）、逆引き名、プログラムのコード署名 |
| セキュリティログ | 検知したことの記録と macOS 通知：新しい機器の接続、ルーターの MAC 変化・ARP スプーフィング、外部からの着信、新しく開いた待ち受けポート、署名のないプログラムの外部通信、不審なポート（Tor・IRC など）への通信、DNS・プロキシ・アカウント・SSH 鍵・自動起動項目の変化。CSV 書き出し |
| ネットワーク情報 | ローカル IP・グローバル IP、ゲートウェイ、DNS、MAC、MTU。接続中のネットワークごとの DHCP リース（DHCP サーバー、リース期間・期限、配布された DNS・NTP などのオプション）と IPv6 の設定（ルーター広告の送信元とその MAC・メーカー、プレフィックス、DHCPv6 の方式、IPv6 DNS） |

メニューバーには常に `↓1.2M ↑340K` の形式で現在の速度が表示されます（未確認の重要なセキュリティイベントがあると先頭に ⚠︎）。クリックするとウィンドウが開き、メニューから速度テストや LAN スキャンも実行できます。ウィンドウを閉じても計測と監視はメニューバーで続きます。

### コマンドライン

```text
net4nalyzer                 ウィンドウとメニューバー項目を開く
net4nalyzer info            接続・アドレス・DNS・DHCP リース・グローバル IP
net4nalyzer bandwidth [秒]  現在の下り・上り速度（既定 10 秒）
net4nalyzer ping [ホスト…]  ルーター・1.1.1.1・8.8.8.8（またはホスト）への遅延
net4nalyzer speedtest       networkQuality による速度・応答性の計測（約 20 秒）
net4nalyzer wifi            SSID・信号・ノイズ・チャンネル・規格
net4nalyzer apps            プロセスごとの通信量
net4nalyzer scan            LAN 内の機器を探す（約 15 秒）
net4nalyzer inspect IP      1 台の機器のポート・バナー・TLS・ping を調べる
net4nalyzer wake IP|MAC     Wake on LAN の起動パケットを送る
net4nalyzer audit           セキュリティ診断（問題があれば終了コード 1）
net4nalyzer connections     外部に公開中のポートと外部からの着信
net4nalyzer events [N]      セキュリティログ
```

`info`・`wifi`・`scan`・`audit`・`connections`・`events` は `--json` で機械可読な出力になります。

### ビルド

[rustup](https://rustup.rs) があれば、ツールチェーンは `rust-toolchain.toml` から自動で入ります。

```sh
cargo run --release               # 開発中の起動
scripts/bundle.sh                 # → build/Net4nalyzer.app（アドホック署名）
scripts/package.sh                # → dist/Net4nalyzer-macos-arm64.zip（リリース用）
cargo test --workspace
```

画面の確認用に、ウィンドウを開かずに描画できます（1 回分の実測値を使います）：

```sh
cargo run -- --snap out.png --scene security     # dashboard, bandwidth, speed, latency, wifi,
                                                 # apps, devices, security, connections, events, info
```

### 構成

| クレート | 役割 |
|---|---|
| `crates/common` | コマンド実行（タイムアウト付き）、データ保存、数値・日時の書式 |
| `crates/traffic` | 帯域、ping、速度テスト、Wi-Fi、アプリ別通信、ネットワーク情報（DHCP・IPv6 RA） |
| `crates/devices` | LAN スキャン（ping・ARP・Bonjour・NetBIOS・UPnP・EUI-64）、OUI、詳しい調査、Wake on LAN |
| `crates/security` | セキュリティ診断、待ち受け・接続の監視、コード署名、セキュリティログ |
| `crates/ui` | rune による画面（状態とビュー） |
| `src/` | アプリ本体：CLI、バックグラウンドの計測スレッド、メニューバー、通知 |

計測はすべて同期 API で、アプリ側のスレッドから呼び出し、結果を UI に渡しています。

### リリース

`VERSION` を更新し、`v<VERSION>` タグを push すると GitHub Actions が .app の zip を作ってリリースに添付し、`TAP_TOKEN` シークレットがあれば `KustomApe/homebrew-tap` の Cask と Formula を更新します（`scripts/homebrew-tap.sh`）。

### 補足

- 通信量のカウンタは `sysctl(IFMIB_IFDATA)` から取得しています。`NET_RT_IFLIST2` は一般のアプリには 1KB 単位に丸められ、32bit に切り詰められた値しか返さないため使っていません。
- 帯域の「すべて」は `en*` インターフェースの合計です（VPN などのトンネルは二重計上を避けるため除外）。
- SSID の表示には位置情報の許可が必要です。それ以外は許可なしで動きます。
- DHCP と IPv6 の情報は `ipconfig getsummary` から読み取っています。ルーター広告 (RA) にはルーターの本当の MAC が含まれるため、ARP が見えなくてもルーターのメーカーが分かります。
- グローバル IP は ipify.org に問い合わせて取得しています。MAC アドレスのメーカー一覧は IEEE (standards-oui.ieee.org) から一度ダウンロードし、90日間キャッシュします。
- デバイス一覧には、初回スキャン時に macOS が求める「ローカルネットワーク」へのアクセス許可が必要です。最近の macOS は一般のアプリに MAC アドレス (ARP) を公開しません。その場合、MAC アドレスは NetBIOS の応答、AirPlay の deviceid、IPv6 アドレスに埋め込まれた MAC (EUI-64)、UPnP の機器情報、この Mac 自身は DHCP の要求から補い、詳細には取得元と種類（メーカー割り当てか、ランダムなプライベートアドレスか）を表示します。どれからも分からない機器は MAC・メーカー欄が空になり、名前と種類は Bonjour と逆引き DNS から推定します。
- 不正アクセスの検知は「変化」を見ています。初回起動時の状態（待ち受けポート、DNS、アカウント、自動起動項目など）を基準として保存し、それ以降の変化をセキュリティログに記録します。基準は「接続・待ち受け」画面の「現在の状態を基準にする」で取り直せます。
- 接続一覧は `nettop` から取得しています（`lsof` と違い、root や他ユーザーのプロセスも見えます）。sshd の認証ログは macOS が非公開にしているため、SSH の接続回数は sshd のプロセス数から推定しています。
- LAN の新しい機器・ARP スプーフィングを常時見張るには、「LAN 内のデバイス」で「2分ごとに自動スキャン」をオンにしてください（設定は保存され、次回起動時から有効）。
- データは `~/Library/Application Support/Net4nalyzer` に保存されます（Swift 版のファイルもそのまま読み込めます）。`NET4NALYZER_DATA_DIR` で場所を変えられます。
- セキュリティイベントの通知は `osascript` の `display notification` で表示します。
- ビルド済みの .app はアドホック署名です。Cask はインストール時に quarantine 属性を外します。

## English

A macOS app that visualizes internet bandwidth, speed and latency along with the state of your LAN and security. It is written in Rust with the GPU-rendered [rune](https://github.com/anomalyco/rune) UI (macOS 14+, Apple silicon), and ships a CLI that offers the same measurements in the terminal.

### Install (Homebrew)

```sh
brew tap kustomape/tap
brew install --cask net4nalyzer     # prebuilt .app in /Applications, plus the net4nalyzer command
# or build from source
brew install kustomape/tap/net4nalyzer
```

The source build lives in `$(brew --prefix)/opt/net4nalyzer/Net4nalyzer.app`; link it into `/Applications` to use it as a menu bar app.

### Features

| Screen | What it shows |
|---|---|
| Dashboard | Current download/upload speed, latency, connection type, 2-minute live chart, top apps by traffic |
| Bandwidth | Throughput per interface, average/peak, data used this session, totals since boot (packets and errors) |
| Speed test | Measured with macOS's built-in `networkQuality`. Download/upload, idle RTT, responsiveness (RPM), history chart |
| Latency (Ping) | Pings the router, 1.1.1.1, and 8.8.8.8 every 2 seconds. Average/min/max/jitter/packet loss |
| Wi-Fi | RSSI, noise, SNR, link speed, channel, band, Wi-Fi standard, signal trend |
| Per-app traffic | Live per-process throughput from `nettop` |
| LAN devices | Devices on the local network, found by ping sweep, ARP, Bonjour and reverse DNS: name, IP, MAC, vendor (IEEE OUI), device type, response time, online status. Devices are remembered, new ones are flagged, and you can name them. Mark your own devices as trusted so anything else stands out as unverified. Select a device and choose "詳しく調べる" (inspect) to check about 45 common ports and see what answers (SSH/FTP greetings, web server type and redirects), its TLS certificate, and latency, jitter and loss over 10 pings. Risky open ports such as Telnet, RDP, VNC or databases that often run without a password are flagged with the reason. Devices with a known MAC can be woken with a Wake-on-LAN magic packet |
| Security check | Checks for ways in and traces of intrusion: firewall, stealth mode, SIP, Gatekeeper, FileVault, sharing services (SSH, Screen Sharing, Remote Management, File Sharing, Remote Apple Events), remote-control apps, proxy/DNS/hosts/configuration profiles, admin accounts, SSH authorized keys, network logins, SSH connection count, and non-Apple launch items with their signatures. Score and advice |
| Connections | Every process's listening ports (and whether they're exposed) and live connections, every 5 seconds: inbound/outbound, LAN vs internet, reverse DNS, code signature |
| Security log | Recorded events with macOS notifications: new devices, router MAC changes and ARP spoofing, inbound connections, newly opened listening ports, unsigned programs talking to the internet, connections to suspicious ports (Tor, IRC…), changes to DNS, proxy, accounts, SSH keys and launch items. CSV export |
| Network info | Local/global IP, gateway, DNS, MAC, MTU. Per attached network: the DHCP lease (server, lease time and expiry, DNS, NTP and other options handed out) and IPv6 setup (the advertising router with its MAC and vendor, prefixes, DHCPv6 mode, IPv6 DNS) |

The menu bar always shows the current rate as `↓1.2M ↑340K` (prefixed with ⚠︎ while serious security events are unacknowledged). Clicking it opens the window; its menu also runs a speed test or a LAN scan. Closing the window keeps measuring and monitoring from the menu bar.

### Command line

Run `net4nalyzer help` for the list: `info`, `bandwidth`, `ping`, `speedtest`, `wifi`, `apps`, `scan`, `inspect IP`, `wake IP|MAC`, `audit`, `connections`, `events`. Most accept `--json`. `audit` exits with 1 when a check fails.

### Build

```sh
cargo run --release
scripts/bundle.sh                 # → build/Net4nalyzer.app (ad-hoc signed)
scripts/package.sh                # → dist/Net4nalyzer-macos-arm64.zip
cargo test --workspace
cargo run -- --snap out.png --scene devices   # render a screen headless
```

### Layout

`crates/common` (commands, storage, formatting), `crates/traffic` (bandwidth, ping, speed test, Wi-Fi, per-app traffic, network info), `crates/devices` (LAN discovery, OUI, inspection, Wake-on-LAN), `crates/security` (audit, listeners and connections, code signing, event log), `crates/ui` (rune screens) and `src/` (CLI, worker threads, menu bar item, notifications).

### Releasing

Bump `VERSION` and push a `v<VERSION>` tag. GitHub Actions builds the zip, attaches it to a release and, when the `TAP_TOKEN` secret is set, updates the cask and formula in `KustomApe/homebrew-tap`.

### Notes

- Traffic counters come from `sysctl(IFMIB_IFDATA)`. `NET_RT_IFLIST2` returns values rounded to 1 KB and truncated to 32 bits for regular apps, so it isn't used.
- "All" in the bandwidth view adds up the `en*` interfaces only (VPN and other tunnels are excluded to avoid double counting).
- Showing the SSID requires Location Services permission. Everything else works without it.
- DHCP and IPv6 details come from `ipconfig getsummary`. Router advertisements carry the router's real MAC, so its vendor is known even when ARP is hidden.
- The global IP is fetched from ipify.org. The MAC vendor list is downloaded once from IEEE (standards-oui.ieee.org) and cached for 90 days.
- The device list needs the Local Network permission macOS asks for on the first scan. Recent macOS hides MAC addresses (ARP) from ordinary apps. The app then fills them in from NetBIOS replies, AirPlay's deviceid, MACs embedded in IPv6 addresses (EUI-64), UPnP descriptions and, for this Mac, its own DHCP request, and the detail pane shows where each came from and whether it is a maker-assigned or a randomized private address. Devices none of these cover keep empty MAC and vendor columns; names and device types then come from Bonjour and reverse DNS.
- Intrusion detection watches for changes: the first launch saves a baseline (listening ports, DNS, accounts, launch items…) and later differences go to the security log. Reset the listener baseline from the Connections screen.
- Connections come from `nettop`, which, unlike `lsof`, sees root and other users' processes. macOS keeps sshd's authentication messages private, so SSH connection counts are estimated from sshd processes.
- To watch the LAN continuously for new devices and ARP spoofing, turn on "Rescan every 2 minutes" in LAN devices (remembered across launches).
- Data lives in `~/Library/Application Support/Net4nalyzer` (files from the Swift version are read as-is); override with `NET4NALYZER_DATA_DIR`.
