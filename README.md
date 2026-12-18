<div align="center">
    <img src="./packaging/icon.png" alt="Net4nalyzer icon" width="112" height="112">
    <h1>Net4nalyzer</h1>
    <p><strong>macOS 向けのネットワーク・セキュリティ分析ツール。Rust 製。</strong></p>
    <p>
        <a href="./docs/guide.md">使い方</a> ·
        <a href="https://github.com/KustomApe/net4nalyzer/releases/latest">ダウンロード</a> ·
        <a href="./docs/development.md">開発</a> ·
        <a href="./docs/releasing.md">リリース</a>
    </p>
</div>

## できること

- **帯域と速度**: 現在の下り・上り速度と直近 2 分のグラフ、インターフェース別のスループットと通信量。macOS 標準の `networkQuality` による速度テスト (下り・上り、待機時の往復時間 (RTT)、応答性 (RPM)) と履歴グラフ。
- **通信量の履歴**: 1 分ごとに通信量を記録し、時間・日・月ごとの送受信量のグラフとインターフェース・Wi-Fi ネットワーク別の内訳。再起動・スリープをまたいでも数え漏れ・二重計上なし。月間データ上限とリセット日を設定すると 80%・100% で通知。
- **周囲の Wi-Fi**: 周囲のネットワークをスキャンし、2.4/5/6 GHz の各チャンネルの混雑度 (重なるネットワークを電波の強さで重み付け) と推奨チャンネルを理由付きで表示。
- **ポート開放 (UPnP)**: ルーターの UPnP IGD から、LAN の機器がインターネットに公開しているポートの一覧 (転送先の機器名つき) と外部 IP、NAT-PMP・PCP の対応を表示。新しい開放をセキュリティログに記録して通知。
- **NAT と IPv6** (ネットワーク情報): STUN で NAT の種類 (フルコーン・制限・ポート制限・対称型) と CGNAT (MAP-E・DS-Lite を含む) の有無を判定し、IPv6 の到達性・IPv4 との速度比較・優先順位・経路 MTU を表示。
- **経路表・VPN**: IPv4/IPv6 のルーティングテーブルと ARP/NDP の近隣テーブル (検索可能)、VPN の接続状態と、トンネルを通る宛先 (全通信かスプリットトンネルか)。デフォルトルートの変化をセキュリティログに記録。
- **着信マップ**: インターネットからこの Mac への着信を世界地図に表示。相手の国ごとにマーカーと自分の国への弧を描き、現在 / 24 時間 / 7 日間 / すべての期間で、接続中のものとセキュリティログに記録されたものを集計します。国をクリックすると相手のアドレス・AS・ポートを一覧します。
- **接続先の国・AS**: 「接続・待ち受け」の接続先に国と AS 番号・組織名 (例: AS13335 Cloudflare) を表示し、国・AS 別に集計。指定した国・AS との通信をセキュリティログで警告。データベース (IPtoASN、パブリックドメイン) は週 1 回更新し、オフラインで引きます。
- **死活監視**: 登録した URL・ホスト:ポートを定期的に確認 (HTTP の応答コードと応答時間の内訳、TCP 接続、TLS 証明書の期限)。応答時間グラフと稼働率、ダウン・復旧・証明書期限 14 日前の通知、メニューバーにダウン数を表示。
- **不正な DHCP・RA の検知**: DHCP サーバーが複数応答したら重大として記録・通知、IPv6 のルーター広告の送信元が増えたり MAC が変わったら記録。キャプティブポータルの有無も表示。
- **書き出し**: `net4nalyzer watch --json` で速度・遅延・Wi-Fi・通話を JSON Lines で出力し、`net4nalyzer metrics --serve` で Prometheus の `/metrics` を 127.0.0.1 に公開 (既定はオフ)。
- **遅延**: ルーター・1.1.1.1・8.8.8.8 に 2 秒ごとに ping (宛先ごとに 1 つの ICMP ソケットを使い続けるので、MAP-E・DS-Lite でもロスを誤検出しません)。平均・最小・最大・ジッター・パケットロス。
- **通話品質**: Zoom・Teams・Google Meet・Webex・FaceTime・Slack・Discord・LINE・Amazon Chime・Skype とブラウザの通話 (WebRTC) を自動で検出し、通話の送受信・回線の使用率・遅延・Wi-Fi・他のアプリの通信から品質を判定。品質が落ちると原因 (上りの混雑と送信元のアプリ、LAN か回線か、バッファーブロート、Wi-Fi など) と対処を通知します。通話前チェックで、回線がどの通話 (HD ビデオ / ビデオ / 音声のみ) に耐えるかを判定 (`net4nalyzer callcheck`)。終わった通話は履歴に残し、時間帯・ネットワーク・原因ごとの傾向 (「18〜21 時は不安定 32%」「この Wi-Fi では 32%、有線では 2%」) を表示 (`net4nalyzer calls`、CSV 書き出し)。
- **接続履歴**: インターネット接続の断・復旧を常時記録。ルーターまでの断 (LAN)・回線の断・DNS のみの断を区別し、日・7 日・30 日の稼働率と過去 7 日のタイムライン、障害一覧 (CSV 書き出し)。復旧時に通知。
- **経路 (トレース)**: 宛先までのホップごとの応答時間・ゆらぎ・パケットロスを MTR のように継続して表示。遅延やロスの急増を色で強調。
- **DNS 診断**: 名前とレコード種別 (A/AAAA/CNAME/MX/TXT/NS) を、システムの DNS と主要な公開 DNS に同時に問い合わせて応答・応答時間・TTL を比較。DNS サーバーの速度比較 (中央値・p95)、存在しない名前への応答 (リダイレクト) や応答の書き換えの検知、暗号化 DNS の構成プロファイルの有無。
- **Wi-Fi**: 信号強度 (RSSI)、ノイズ、SN 比、リンク速度、チャンネル、周波数帯、規格、信号の推移。
- **アプリ別通信**: `nettop` によるプロセスごとのリアルタイム通信量。
- **LAN 内のデバイス**: ping・ARP・Bonjour・逆引き DNS で機器を一覧表示 (名前、IP、MAC、メーカー、種類)。新しい機器に「新規」マーク、自分の機器を「信頼」。約 45 個のポート・バナー・TLS 証明書・ping の詳しい調査と、危険なポートの警告。Wake on LAN。
- **セキュリティ診断**: ファイアウォール・SIP・Gatekeeper・FileVault、共有サービス、遠隔操作アプリ、プロキシ・DNS・構成プロファイル、管理者アカウント、SSH の許可鍵、ログイン履歴、自動起動項目と署名を点検し、スコアと対処方法を表示。
- **接続・待ち受け**: 全プロセスの待ち受けポート (外部に公開中か) と通信中の接続。着信・発信、LAN / インターネット、逆引き名、コード署名。
- **セキュリティログ**: 新しい機器、ARP スプーフィング、外部からの着信、新しく開いたポート、署名のないプログラムの外部通信、DNS・アカウント・自動起動項目の変化などを記録して macOS 通知。CSV 書き出し。
- **ネットワーク情報**: ローカル / グローバル IP、ゲートウェイ、DNS、MAC、MTU、DHCP リースと IPv6 (ルーター広告・DHCPv6) の設定。
- **メニューバーと CLI**: メニューバーに `↓1.2M ↑340K` の形式で現在の速度を常に表示。同じ計測をターミナルから使える `net4nalyzer` コマンド付き。

起動するとメニューバーに速度が表示され、ウィンドウを閉じても計測と監視は続きます。

## インストール

```sh
brew tap kustomape/tap
brew trust kustomape/tap
brew install --cask net4nalyzer                    # ビルド済みの .app (net4nalyzer コマンドも入ります)
brew install --formula kustomape/tap/net4nalyzer   # またはソースからビルド
```

Homebrew 7 以降は公式以外の tap を `brew trust` で信頼するまで読み込みません。更新は `brew upgrade` です。

Apple silicon の Mac (macOS 14 Sonoma 以降) が必要です。[最新リリース](https://github.com/KustomApe/net4nalyzer/releases/latest)の ZIP からも入れられます。

> ビルド済みの .app はアドホック署名です。Cask はインストール時に quarantine 属性を外します。ZIP から入れて Gatekeeper に「開けません」と止められた場合は `xattr -dr com.apple.quarantine /Applications/Net4nalyzer.app` を実行してください ([リリース](./docs/releasing.md))。

## ソースから

```sh
cargo run --release                              # 実行
cargo run -- info                                # CLI (help で一覧)
cargo test --workspace                           # テスト
scripts/bundle.sh                                # build/Net4nalyzer.app を作成
scripts/package.sh                               # dist/ に ZIP と SHA-256
cargo run -- --snap out.png --scene security     # ウィンドウを開かずに画面を描画
```

## 計測値の書き出し (JSON Lines・Prometheus)

```sh
net4nalyzer watch --json                          # 5 秒ごとに速度・遅延・Wi-Fi・通話を 1 行の JSON で出力
net4nalyzer watch call --interval 2               # 通話中のアプリと品質だけ
net4nalyzer watch ping wifi --interval 2 --count 30 --json > log.jsonl
net4nalyzer metrics                               # Prometheus のテキスト形式で 1 回出力
net4nalyzer metrics --serve                       # http://127.0.0.1:9877/metrics で待ち受け (Ctrl-C で終了)
net4nalyzer metrics --serve --port 9100 --interval 15
```

`watch` は対象 (`bandwidth`・`ping`・`wifi`・`call`、省略時はすべて)・`--interval` (秒、既定 5)・`--count` を指定できます。`--json` を付けないと読みやすい 1 行表示になります。

`metrics --serve` は 127.0.0.1 だけで待ち受けるので、ほかの機器からは届きません。起動したときだけ動きます (既定はオフ)。ポート 9877 はセキュリティ診断の既知のポートに登録してあります。Prometheus の設定例:

```yaml
scrape_configs:
  - job_name: net4nalyzer
    scrape_interval: 15s
    static_configs:
      - targets: ["127.0.0.1:9877"]
```

| メトリクス | 内容 |
| --- | --- |
| `net4nalyzer_throughput_bytes{iface,direction}` | 現在の速度 (バイト/秒、`direction` は `rx`・`tx`) |
| `net4nalyzer_interface_bytes_total{iface,direction}` | 起動以降の送受信バイト数 |
| `net4nalyzer_ping_rtt_ms{target}`・`net4nalyzer_ping_loss_ratio{target}` | ルーター・Cloudflare・Google への遅延 (届かなければ NaN) とロス率 |
| `net4nalyzer_wifi_rssi_dbm`・`_noise_dbm`・`_tx_rate_mbps` | Wi-Fi の信号・ノイズ・送信レート |
| `net4nalyzer_devices_online` | 最後のスキャンでオンラインだった LAN の機器の数 |
| `net4nalyzer_security_events_total{severity}` | セキュリティログのイベント数 (`info`・`warning`・`critical`) |
| `net4nalyzer_monitor_up{name,target}`・`net4nalyzer_monitor_response_ms{name,target}` | 死活監視の結果と応答時間 |
| `net4nalyzer_call_active{app}` | 通話中の会議アプリなら 1 (`zoom`・`teams`・`meet`・`webex`・`facetime`・`slack`・`discord`・`line`・`chime`・`skype`・`browser`) |
| `net4nalyzer_call_media_bytes{app,direction}` | 会議アプリのメディアの速度 (バイト/秒) |
| `net4nalyzer_call_quality`・`net4nalyzer_call_issue{cause,level}` | 通話中の品質 (0 良好・1 注意・2 不安定、通話していなければ NaN) と見つかった問題 |
| `net4nalyzer_calls_total{app}`・`net4nalyzer_call_seconds_total{app,level}` | アプリが記録した通話の数と、品質ごとの通話時間 |

構成は [audio4nalyzer](https://github.com/KustomApe/audio4nalyzer) にならい、crates/ に層ごとのクレート、packaging/ に Info.plist・アイコン・Homebrew の Cask と Formula、scripts/ にビルド用のスクリプトを置いています。詳しくは [開発](./docs/development.md) を参照してください。
