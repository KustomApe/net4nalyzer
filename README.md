# Net4nalyzer

A macOS app that visualizes bandwidth, speed, and latency for your internet connection (SwiftUI + Swift Charts, macOS 14+).

## Features

| Screen | What it shows |
|---|---|
| Dashboard | Current download/upload speed, latency, connection type, 2-minute live chart, top apps by traffic |
| Bandwidth | Throughput per interface, average/peak, data used this session, totals since boot (packets and errors) |
| Speed test | Measured with macOS's built-in `networkQuality`. Download/upload, idle RTT, responsiveness (RPM), history chart |
| Latency (Ping) | Pings the router, 1.1.1.1, and 8.8.8.8 every 2 seconds. Average/min/max/jitter/packet loss |
| Wi-Fi | RSSI, noise, SNR, link speed, channel, band, Wi-Fi standard, signal trend |
| Per-app traffic | Live per-process throughput from `nettop` |
| Network info | Local/global IP, gateway, DNS, MAC, MTU |

The menu bar always shows `↓1.2M ↑340K`. Click it for a mini chart, latency, and a speed-test button.

## Build

```sh
./scripts/build-app.sh      # → build/Net4nalyzer.app
open build/Net4nalyzer.app
```

To install, copy `build/Net4nalyzer.app` to `/Applications`. Regenerate the icon with `swift scripts/make-icon.swift`.

## Notes

- Traffic counters come from `sysctl(IFMIB_IFDATA)`. `NET_RT_IFLIST2` returns values rounded to 1 KB and truncated to 32 bits for regular apps, so it isn't used.
- "All" in the bandwidth view adds up the `en*` interfaces only (VPN and other tunnels are excluded to avoid double counting).
- Showing the SSID requires Location Services permission. Everything else works without it.
- The global IP is fetched from ipify.org.
- Debug: `NET4NALYZER_SNAPSHOT=<dir>` writes a PNG of every screen and then quits.
