# Net4nalyzer

[日本語](#日本語) | [English](#english)

## 日本語

インターネットの帯域・速度・遅延や、ネットワーク環境を可視化する macOS アプリです（SwiftUI + Swift Charts、macOS 14 以降）。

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

メニューバーには常に `↓1.2M ↑340K` の形式で現在の速度が表示されます。クリックすると小さなグラフ、遅延、速度テストのボタンが開きます。

### ビルド

```sh
./scripts/build-app.sh      # → build/Net4nalyzer.app
open build/Net4nalyzer.app
```

常用する場合は `build/Net4nalyzer.app` を `/Applications` にコピーしてください。アイコンは `swift scripts/make-icon.swift` で作り直せます。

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
- デバッグ用：`NET4NALYZER_SNAPSHOT=<dir>` を付けて起動すると、全画面を PNG に書き出して終了します。

## English

A macOS app that visualizes bandwidth, speed, and latency for your internet connection (SwiftUI + Swift Charts, macOS 14+).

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

The menu bar always shows `↓1.2M ↑340K`. Click it for a mini chart, latency, and a speed-test button.

### Build

```sh
./scripts/build-app.sh      # → build/Net4nalyzer.app
open build/Net4nalyzer.app
```

To install, copy `build/Net4nalyzer.app` to `/Applications`. Regenerate the icon with `swift scripts/make-icon.swift`.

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
- Debug: `NET4NALYZER_SNAPSHOT=<dir>` writes a PNG of every screen and then quits.
