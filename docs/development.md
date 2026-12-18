# Development

Building needs an Apple silicon Mac with macOS 14 or later and Rust; [rustup](https://rustup.rs) installs the toolchain pinned in `rust-toolchain.toml`. The scripts in `scripts/` are plain Bash.

```sh
cargo run --release                   # open the window and the menu bar item
cargo run -- help                     # the CLI
cargo fmt --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace                # add -- --ignored for tests that touch the network or the system
scripts/bundle.sh                     # build/Net4nalyzer.app, ad-hoc signed
scripts/package.sh                    # dist/Net4nalyzer-macos-arm64.zip and its .sha256
```

To check a screen without opening a window, render it headless. It uses one round of real measurements:

```sh
cargo run -- --snap out.png --scene security
# scenes: dashboard, bandwidth, usage, speed, latency, call, call-idle, uptime, monitors, trace, routes, dns, wifi, apps, devices, security, connections, map, portmap, events, info
```

Point `NET4NALYZER_DATA_DIR` at a scratch directory to keep test runs away from your own data.

## Architecture

| Location          | What belongs here                                                                                       | Workspace dependencies |
| ----------------- | ------------------------------------------------------------------------------------------------------- | ---------------------- |
| `crates/common`   | Running commands with a timeout, the data directory and JSON storage, number and date formatting        | None                   |
| `crates/traffic`  | Bandwidth counters, ping, speed test, Wi-Fi, per-app traffic, network info (DHCP leases, IPv6 RA)      | common                 |
| `crates/devices`  | LAN discovery (ping, ARP, Bonjour, NetBIOS, UPnP, EUI-64), the OUI list, inspection, Wake-on-LAN, the device book | common     |
| `crates/security` | The security audit, listeners and connections, code signatures, the event log                          | common                 |
| `crates/ui`       | The [rune](https://github.com/anomalyco/rune) screens: state (`Ui`) and views                           | all of the above       |
| `src/`            | The binary: CLI, background worker threads, menu bar item, notifications, headless previews             | all of the above       |

All measurements are synchronous. `src/workers.rs` runs them on threads (bandwidth every second, latency, Wi-Fi and meeting-app media every 2 seconds, apps every 3, connections every 5 while enabled, network info every 30 seconds, the audit every 10 minutes) and hands results to the UI through `AppHandle::update`. The UI sends work back as `Command`s. The device book is shared between the UI and the device worker as `Arc<Mutex<DeviceBook>>`.

Put measurement and parsing in the backend crates with unit tests; keep rune out of them.

## Implementation notes

- Traffic counters come from `sysctl(IFMIB_IFDATA)`. `NET_RT_IFLIST2` returns values rounded to 1 KB and truncated to 32 bits for regular apps, so it isn't used.
- "All" in the bandwidth view adds up the `en*` interfaces only; VPN and other tunnels are left out to avoid double counting.
- DHCP and IPv6 details come from `ipconfig getsummary`. Router advertisements carry the router's real MAC, so its vendor is known even when ARP is hidden.
- Connections come from `nettop`, which, unlike `lsof`, sees root and other users' processes. macOS keeps sshd's authentication messages private, so SSH connection counts are estimated from sshd processes.
- `watch` and `metrics` (`src/export.rs`) reuse the synchronous samplers (`BandwidthSampler`, `LatencyMonitor`, `wifi::read`) and read the stored device book, security log and monitors; the metrics server is a tiny std `TcpListener` bound to 127.0.0.1 with a collector thread refreshing the body. Its port is named in `scope::common_name` so the security screens label it.
- Rogue checks (`crates/traffic/src/rogue.rs`) bind UDP 68 with `SO_REUSEPORT` next to configd (no root needed) and pin the socket to the interface with `IP_BOUND_IF`; replies are matched by our own transaction id, so configd ignores them and we ignore its traffic.
- Monitors (`crates/devices/src/monitor.rs`) check HTTP with `curl -w` (timing breakdown) and certificates with the same `openssl s_client` reader as the device inspector (`probe::server_certificate`, now with SNI and host names). The book is shared between the window and the worker behind a mutex, like the usage log.
- The inbound map (`crates/security/src/inbound.rs`, `crates/ui/src/screens/inbound_map.rs`) joins inbound internet connections in the latest snapshot with the `in|ADDRESS|PORT` events in the security log and groups them by GeoIP country. The map is Natural Earth (public domain): 1:110m outlines plus 1:50m names and label points, packed by `scripts/worldmap.py` into `crates/security/data/world.bin` (about 48 KB) and drawn equirectangular, Antarctica cut off, with outlines triangulated once as `rune::Area`s.
- GeoIP (`crates/security/src/geoip.rs`) loads IPtoASN's combined TSV into sorted `u128` ranges (IPv4 as v4-mapped IPv6), dropping unrouted ranges, and binary-searches them. GeoLite2 was not used because it needs a license key.
- Routes (`crates/traffic/src/routes.rs`) parse `netstat -rn`, `arp -an`, `ndp -an`, `scutil --nc list` and `ifconfig`. The default route in use is the first unscoped (`I`-less) `default` entry. Tunnels with only link-local addresses are macOS's own and are not counted as VPNs.
- NAT and IPv6 (`crates/traffic/src/nat.rs`): STUN Binding Requests from one UDP socket to several servers; differing mapped addresses mean symmetric NAT. Filtering is tested with CHANGE-REQUEST only when a server returns OTHER-ADDRESS. macOS `TCP_MAXSEG` excludes the 12-byte timestamp option, hence MSS + 52 (IPv4) / + 72 (IPv6) for the MTU.
- Port mappings (`crates/devices/src/portmap.rs`) search SSDP for `InternetGatewayDevice:1/2` (multicast and unicast to the gateway), take the WAN(IP|PPP)Connection control URL from the description and call `GetGenericPortMappingEntry` from index 0 until fault 713. Seen mappings are kept in `portmaps.json`; the first successful read is the baseline.
- The Wi-Fi scan (`crates/traffic/src/wifi_scan.rs`) uses `CWInterface.scanForNetworksWithName:` (falls back to `cachedScanResults` when macOS throttles scans). Channel spans follow the fixed 40/80/160 MHz blocks on 5 and 6 GHz; on 2.4 GHz a 40 MHz network takes the 20 MHz above its primary channel (below past channel 7).
- Data usage (`crates/traffic/src/usage.rs`) saves the last counter values with `kern.boottime`. The same boot and a larger value add the difference (so time the app was closed is counted); a new boot, or a smaller value (an interface that came back), adds the whole counter.
- The connection history (`crates/traffic/src/connectivity.rs`) is fed by the latency worker every round. It records watch sessions as well as outages, so uptime only counts time the app was running.
- The trace sends ICMP echo requests with a TTL per hop from one unprivileged `SOCK_DGRAM` ICMP socket, reading answers between probes so round-trip times stay accurate. One socket keeps one ICMP identifier: MAP-E and DS-Lite gateways drop the first packets of every new identifier, which made per-hop `traceroute` processes lose the destination.
- DNS queries are built and parsed in `crates/traffic/src/dns.rs` and sent over UDP/53 straight to each resolver (macOS has no `dig`). Tampering is judged only on answers that can't legitimately differ: a random nonexistent `.com` name and the resolvers' own names (one.one.one.one, dns.google). CDN answers that differ between resolvers are shown but not logged.
- Call quality (`crates/traffic/src/call.rs`, `crates/ui/src/screens/call.rs`): `nettop -m udp` every 2 s, per-socket byte counters turned into rates. Meeting apps are known by executable or bundle (FaceTime's media runs in `avconferenced`); browsers count only for WebRTC-looking UDP (not DNS, mDNS, NTP or QUIC on 443), named after the service when a connected socket's remote port is a known media port (Zoom 8801-8810, Meet 19302-19309, Teams 3478-3481, Webex 9000/5004). A call starts after two readings at 4 KB/s or more (browsers must also send and receive 1 KB/s each) and ends after 20 s of quiet. `call::assess` is a pure function of the media, the line's rate, the last speed test (≤ 7 days), the ping stats, Wi-Fi (only when it carries the traffic) and per-process traffic, with the call's own media subtracted from its processes. Router stats separate LAN trouble from line trouble; the best of the internet targets is used so one resolver rate-limiting ICMP isn't loss. Notifications need three poor readings in a row and repeat a cause at most every 5 minutes. The worker hands its reading to `Ui::observe_call`, which grades it against the window state.
- The call history (`crates/traffic/src/call_history.rs`, `calls.json`) gets a record when a call of 30 s or more ends, closed at its last media reading rather than after the 20 s of quiet. Sessions add up seconds per level and per local hour, the first network seen (SSID, "有線 LAN") and running sums of the internet path's RTT, jitter and loss. A cause counts for a call when present in a tenth of its readings. Findings need 10 minutes of call time in a group: the worst three-hour band is reported when it is at least 15% unstable and twice the rest, networks when they differ by 10 points. `watch`/`metrics` keep their own `CallMonitor` with an in-memory history, so calls aren't recorded twice while the app runs; `net4nalyzer_calls_total` and `_call_seconds_total` read the app's file.
- Latency (`LatencyMonitor`) pings through `traceroute::Pinger`: one ICMP datagram socket per host kept between rounds, so the identifier never changes (MAP-E / DS-Lite drop the first packets of a new one, which a `ping` process per probe showed as 50-75% loss). `/sbin/ping` remains the fallback when the socket can't be opened. Gateways like these also keep one ICMP mapping per destination, so a second identifier towards a host that already has one is dropped: `traceroute::ident_for` gives every socket in the process the same identifier per host, and pings (sequence numbers from 64001, unique across the process) and traces (below that) tell their replies apart, since every ICMP datagram socket gets a copy of each reply. Another process probing the same host (`net4nalyzer trace` while the app runs) still uses its own identifier.
- Security notifications use `osascript`'s `display notification`.
- The data files stay readable by the old Swift app's format: Swift dates (seconds since 2001) are converted on load, `devices.json` in camelCase is accepted, and event severities stored as integers are read.

## Packaging

`scripts/bundle.sh` builds the release binary, stamps `VERSION` and the commit count into `packaging/Info.plist`, copies `packaging/AppIcon.icns` and signs the bundle (ad hoc by default, or with `IDENTITY` and the hardened runtime). `--out <dir>` puts the bundle elsewhere; the Homebrew formula uses it to build into its prefix. `scripts/package.sh` runs it and writes `dist/Net4nalyzer-macos-arm64.zip` and its SHA-256.

The app icon is drawn in `packaging/icon.svg`. After editing it, run `scripts/icon.sh` (needs `rsvg-convert`: `brew install librsvg`) to regenerate `packaging/AppIcon.icns` and `packaging/icon.png`, and commit all three; builds use the committed `.icns`, so neither the release nor the Homebrew formula needs an SVG renderer.
