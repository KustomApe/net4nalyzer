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
| LAN 内のデバイス | ping スキャン・ARP・Bonjour・逆引き DNS でネットワーク内の機器を一覧表示。名前、IP、MAC、メーカー (IEEE OUI)、機器の種類、応答時間、オンライン状態。機器は記憶され、新しい機器には「新規」マークが付き、名前も付けられます |
| ネットワーク情報 | ローカル IP・グローバル IP、ゲートウェイ、DNS、MAC、MTU |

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
- グローバル IP は ipify.org に問い合わせて取得しています。MAC アドレスのメーカー一覧は IEEE (standards-oui.ieee.org) から一度ダウンロードし、90日間キャッシュします。
- デバイス一覧には、初回スキャン時に macOS が求める「ローカルネットワーク」へのアクセス許可が必要です。最近の macOS は一般のアプリに MAC アドレス (ARP) を公開しないため、MAC・メーカー欄が空になることがあります。その場合、名前と種類は Bonjour と逆引き DNS から推定します。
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
| LAN devices | Devices on the local network, found by ping sweep, ARP, Bonjour and reverse DNS: name, IP, MAC, vendor (IEEE OUI), device type, response time, online status. Devices are remembered, new ones are flagged, and you can name them |
| Network info | Local/global IP, gateway, DNS, MAC, MTU |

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
- The global IP is fetched from ipify.org. The MAC vendor list is downloaded once from IEEE (standards-oui.ieee.org) and cached for 90 days.
- The device list needs the Local Network permission macOS asks for on the first scan. Recent macOS hides MAC addresses (ARP) from ordinary apps, so the MAC and vendor columns may be empty; names and device types then come from Bonjour and reverse DNS.
- Debug: `NET4NALYZER_SNAPSHOT=<dir>` writes a PNG of every screen and then quits.
