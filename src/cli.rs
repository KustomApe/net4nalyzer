//! `net4nalyzer <command>`: the measurements without the window, for the terminal and scripts.

use std::io::Write;
use std::time::Duration;

use net4nalyzer_common::format;
use net4nalyzer_devices::{self as devices, DeviceBook};
use net4nalyzer_security::audit::{Auditor, Group, Status};
use net4nalyzer_security::connections::ConnectionWatcher;
use net4nalyzer_security::events::EventLog;
use net4nalyzer_traffic::connectivity::ConnectivityLog;
use net4nalyzer_traffic::{
    apps, bandwidth::BandwidthSampler, dns, info, latency, speedtest, traceroute, wifi,
};

pub const COMMANDS: &[(&str, &str)] = &[
    (
        "info",
        "Connection, addresses, DNS, DHCP lease and global IP",
    ),
    (
        "bandwidth [SECS]",
        "Live download/upload rate (default 10 s)",
    ),
    (
        "ping [HOST…]",
        "Round-trip time to the router, 1.1.1.1 and 8.8.8.8 (or HOSTs)",
    ),
    (
        "usage",
        "Data used today, this month and per day, and the monthly cap (recorded by the app)",
    ),
    (
        "uptime [DAYS]",
        "Connection history recorded by the app: uptime and outages (default 7 days)",
    ),
    (
        "trace HOST [ROUNDS]",
        "Loss and round-trip time per hop on the path to HOST (MTR-style, default 10 rounds)",
    ),
    (
        "dns NAME [TYPE] [@SERVER]",
        "Look NAME up on the system and public resolvers (A, AAAA, CNAME, MX, TXT, NS)",
    ),
    (
        "dns-compare",
        "Time the system and public DNS resolvers (median and p95)",
    ),
    (
        "dns-check",
        "Check the resolvers for redirected or rewritten answers, and encrypted DNS",
    ),
    (
        "speedtest",
        "Download/upload capacity and responsiveness (networkQuality, ~20 s)",
    ),
    (
        "callcheck [--no-speedtest]",
        "Before a call: which kind of video call the line can carry, what stands in the way and what to do",
    ),
    (
        "calls [DAYS]",
        "Calls recorded by the app: findings by time of day, network and cause, and the latest calls (default 30 days)",
    ),
    ("wifi", "SSID, signal, noise, channel and PHY mode"),
    (
        "wifi-scan",
        "Nearby Wi-Fi networks, channel crowding and the recommended channel per band",
    ),
    (
        "monitors [check]",
        "Registered endpoint monitors and their state; `check` runs every check now",
    ),
    (
        "geoip ADDRESS...",
        "Country, AS number and organisation of IP addresses (offline database, downloaded weekly)",
    ),
    (
        "routes [neighbors|vpn]",
        "The routing tables, the ARP/NDP neighbour tables, or VPNs and tunnels",
    ),
    (
        "watch [bandwidth|ping|wifi|call] [--interval S] [--count N]",
        "Measure at an interval and print a line each time (JSON Lines with --json)",
    ),
    (
        "metrics [--serve] [--port N]",
        "Prometheus metrics; --serve answers GET /metrics on 127.0.0.1 (default port 9877)",
    ),
    (
        "lan-check",
        "Rogue DHCP servers, router advertisements from new routers, and captive portals",
    ),
    (
        "nat",
        "NAT type (STUN), carrier-grade NAT, and the IPv6 test (reachability, preference, MTU)",
    ),
    (
        "portmap",
        "The router's UPnP port mappings, external address (UPnP / NAT-PMP) and PCP",
    ),
    ("apps", "Per-process traffic right now"),
    ("scan", "Find devices on the local networks (~15 s)"),
    (
        "inspect IP",
        "Open ports, banners, TLS and a ping series for one device",
    ),
    ("wake IP|MAC", "Send a Wake-on-LAN magic packet"),
    (
        "audit",
        "Security checks (firewall, sharing, DNS, accounts, launch items…)",
    ),
    (
        "connections",
        "Listening ports and connections from outside",
    ),
    ("events [N]", "The security log (latest N, default 30)"),
];

/// The first argument names a command this module runs.
pub fn is_command(arg: &str) -> bool {
    matches!(
        arg,
        "-V" | "--version" | "version" | "-h" | "--help" | "help"
    ) || COMMANDS
        .iter()
        .any(|(c, _)| c.split(' ').next() == Some(arg))
}

fn usage() -> String {
    let mut s = format!(
        "Net4nalyzer {} — network monitor for macOS\n\nUSAGE:\n  net4nalyzer             open the window (and the menu bar item)\n  net4nalyzer <command>\n\nCOMMANDS:\n",
        env!("CARGO_PKG_VERSION")
    );
    for (c, d) in COMMANDS {
        s.push_str(&format!("  {c:<18} {d}\n"));
    }
    s.push_str("\nAdd --json to info, lan-check, monitors, geoip, routes, nat, wifi-scan, callcheck, calls, portmap, usage, uptime, trace, dns, dns-compare, dns-check, wifi, scan, audit, connections or events for machine-readable output.\n");
    s
}

fn json<T: serde::Serialize>(v: &T) {
    println!("{}", serde_json::to_string_pretty(v).unwrap_or_default());
}

/// Runs a command and returns the exit code.
pub fn run(args: &[String]) -> i32 {
    let as_json = args.iter().any(|a| a == "--json");
    let args: Vec<&str> = args
        .iter()
        .map(String::as_str)
        .filter(|a| *a != "--json")
        .collect();
    let rest = &args[1..];
    match args[0] {
        "-V" | "--version" | "version" => {
            println!("net4nalyzer {}", env!("CARGO_PKG_VERSION"));
            0
        }
        "-h" | "--help" | "help" => {
            print!("{}", usage());
            0
        }
        "info" => info_cmd(as_json),
        "watch" => crate::export::watch(rest, as_json),
        "metrics" => crate::export::metrics(rest),
        "bandwidth" => bandwidth(rest.first().and_then(|s| s.parse().ok()).unwrap_or(10)),
        "ping" => ping(rest),
        "usage" => usage_cmd(as_json),
        "uptime" => uptime(
            rest.first().and_then(|s| s.parse().ok()).unwrap_or(7),
            as_json,
        ),
        "trace" => match rest.first() {
            Some(host) => trace(
                host,
                rest.get(1).and_then(|s| s.parse().ok()).unwrap_or(10),
                as_json,
            ),
            None => fail("usage: net4nalyzer trace HOST [ROUNDS]"),
        },
        "dns" => match rest.first() {
            Some(name) => dns_cmd(name, &rest[1..], as_json),
            None => fail("usage: net4nalyzer dns NAME [TYPE] [@SERVER]"),
        },
        "dns-compare" => dns_compare(as_json),
        "dns-check" => dns_check(as_json),
        "speedtest" => speed(),
        "calls" => calls_cmd(
            rest.first().and_then(|s| s.parse().ok()).unwrap_or(30),
            as_json,
        ),
        "callcheck" => callcheck(rest.contains(&"--no-speedtest"), as_json),
        "wifi" => wifi_cmd(as_json),
        "wifi-scan" => wifi_scan_cmd(as_json),
        "monitors" => monitors_cmd(rest.first() == Some(&"check"), as_json),
        "geoip" => geoip_cmd(rest, as_json),
        "routes" => routes_cmd(rest.first().copied(), as_json),
        "nat" => nat_cmd(as_json),
        "lan-check" => lan_check_cmd(as_json),
        "portmap" => portmap_cmd(as_json),
        "apps" => apps_cmd(),
        "scan" => scan(as_json),
        "inspect" => match rest.first() {
            Some(ip) => inspect(ip),
            None => fail("usage: net4nalyzer inspect IP"),
        },
        "wake" => match rest.first() {
            Some(target) => wake(target),
            None => fail("usage: net4nalyzer wake IP|MAC"),
        },
        "audit" => audit(as_json),
        "connections" => connections(as_json),
        "events" => events(
            rest.first().and_then(|s| s.parse().ok()).unwrap_or(30),
            as_json,
        ),
        other => fail(&format!("unknown command: {other}\n\n{}", usage())),
    }
}

fn fail(message: &str) -> i32 {
    eprintln!("{message}");
    2
}

fn row(name: &str, value: impl AsRef<str>) {
    println!("  {name:<22} {}", value.as_ref());
}

fn opt(v: &Option<String>) -> &str {
    v.as_deref().unwrap_or("—")
}

fn info_cmd(as_json: bool) -> i32 {
    let i = info::read();
    let public = info::fetch_public_ip();
    if as_json {
        json(&serde_json::json!({
            "connected": i.is_connected,
            "interface": i.primary_interface,
            "ipv4": i.local_ipv4,
            "netmask": i.netmask,
            "ipv6": i.local_ipv6,
            "gateway": i.gateway,
            "dns": i.dns_servers,
            "mac": i.mac_address,
            "mtu": i.mtu,
            "public_ipv4": public.v4,
            "public_ipv6": public.v6,
            "networks": i.local_networks.iter().map(|n| serde_json::json!({"interface": n.interface, "cidr": n.cidr(), "gateway": n.gateway, "wifi": n.is_wifi})).collect::<Vec<_>>(),
        }));
        return 0;
    }
    println!("Connection");
    row(
        "Status",
        if i.is_connected {
            format!("{:?}", i.connection_type)
        } else {
            "Disconnected".into()
        },
    );
    row("Interface", opt(&i.primary_interface));
    row("IPv4", opt(&i.local_ipv4));
    row("Netmask", opt(&i.netmask));
    row("IPv6", opt(&i.local_ipv6));
    row("Router", opt(&i.gateway));
    row("MAC", opt(&i.mac_address));
    row("MTU", i.mtu.map_or("—".into(), |m| m.to_string()));
    row(
        "DNS",
        if i.dns_servers.is_empty() {
            "—".into()
        } else {
            i.dns_servers.join(", ")
        },
    );
    row("Global IPv4", opt(&public.v4));
    row("Global IPv6", opt(&public.v6));
    for c in &i.address_configs {
        println!("\n{} ({})", c.label, c.interface);
        row("IPv4 config", opt(&c.method_label()));
        row("DHCP server", opt(&c.dhcp_server));
        if let Some(exp) = c.lease_expiry {
            row("Lease expires", format::timestamp(exp));
        }
        if c.has_ipv6_info() {
            row("IPv6 config", opt(&c.v6_method_label()));
            row("RA router", opt(&c.ra_router));
            if !c.prefixes.is_empty() {
                row("Prefixes", c.prefixes.join(", "));
            }
        }
    }
    if i.local_networks.len() > 1 {
        println!("\nAttached networks");
        for n in &i.local_networks {
            row(
                &n.label(),
                format!("{}  router {}", n.cidr(), opt(&n.gateway)),
            );
        }
    }
    0
}

fn bandwidth(secs: u64) -> i32 {
    let mut sampler = BandwidthSampler::new();
    sampler.sample();
    println!("{:>8}  {:>12}  {:>12}", "time", "download", "upload");
    for _ in 0..secs.max(1) {
        std::thread::sleep(Duration::from_secs(1));
        let s = sampler.sample();
        println!(
            "{:>8}  {:>12}  {:>12}",
            format::time_of_day(s.current.time),
            format::bitrate(s.current.download * 8.0),
            format::bitrate(s.current.upload * 8.0)
        );
        let _ = std::io::stdout().flush();
    }
    0
}

fn ping(hosts: &[&str]) -> i32 {
    if !hosts.is_empty() {
        let mut code = 0;
        for h in hosts {
            match latency::ping(h) {
                Some(rtt) => println!("{h:<24} {}", format::ms(Some(rtt))),
                None => {
                    println!("{h:<24} no reply");
                    code = 1;
                }
            }
        }
        return code;
    }
    let mut m = latency::LatencyMonitor::new();
    m.set_gateway(info::read().gateway.as_deref());
    // Spaced like the window's 2 s cadence: back-to-back pings get rate-limited and read as loss.
    for i in 0..5 {
        if i > 0 {
            std::thread::sleep(Duration::from_secs(1));
        }
        m.tick();
    }
    println!(
        "{:<14} {:>9} {:>9} {:>9} {:>9} {:>7}",
        "target", "last", "avg", "min", "jitter", "loss"
    );
    for (label, s) in m.stats() {
        println!(
            "{label:<14} {:>9} {:>9} {:>9} {:>9} {:>6.0}%",
            format::ms(s.last),
            format::ms(s.average),
            format::ms(s.min),
            format::ms(s.jitter),
            s.loss_percent
        );
    }
    0
}

fn usage_cmd(as_json: bool) -> i32 {
    use net4nalyzer_traffic::usage::{Scope, UsageLog, month_start};
    let log = UsageLog::load();
    let now = net4nalyzer_common::store::now();
    let today = format::day_start(now);
    let (d_rx, d_tx) = log.total(today, now + 1.0, &Scope::All);
    let (m_rx, m_tx) = log.total(month_start(now), now + 1.0, &Scope::All);
    let days = log.per_day(now, 14);
    let cycle = log.cycle_usage(now);
    if as_json {
        json(&serde_json::json!({
            "today": {"rx": d_rx, "tx": d_tx},
            "month": {"rx": m_rx, "tx": m_tx},
            "days": days.iter().map(|(t, rx, tx)| serde_json::json!({"date": format::date(*t), "rx": rx, "tx": tx})).collect::<Vec<_>>(),
            "cap": cycle.map(|(used, plan, start, end)| serde_json::json!({"used": used, "cap": plan.cap, "reset_day": plan.reset_day, "from": format::date(start), "until": format::date(end - 1.0)})),
        }));
        return 0;
    }
    let b = |v: u64| format::bytes(v as f64);
    row(
        "Today",
        format!("{} (↓ {} ↑ {})", b(d_rx + d_tx), b(d_rx), b(d_tx)),
    );
    row(
        "This month",
        format!("{} (↓ {} ↑ {})", b(m_rx + m_tx), b(m_rx), b(m_tx)),
    );
    if let Some((used, plan, _, end)) = cycle {
        row(
            "Monthly cap",
            format!(
                "{} of {} ({:.0}%), resets {}",
                b(used),
                b(plan.cap),
                used as f64 / plan.cap.max(1) as f64 * 100.0,
                format::date(end)
            ),
        );
    }
    println!("\n{:<12} {:>12} {:>12}", "day", "received", "sent");
    for (t, rx, tx) in days {
        println!("{:<12} {:>12} {:>12}", format::date(t), b(rx), b(tx));
    }
    0
}

fn uptime(days: u32, as_json: bool) -> i32 {
    let log = ConnectivityLog::load();
    let now = net4nalyzer_common::store::now();
    let from = now - f64::from(days.max(1)) * 86_400.0;
    let outages = log.outages_between(from, now + 1.0, now);
    let up = log.uptime(from, now + 1.0, now);
    if as_json {
        json(&serde_json::json!({
            "days": days,
            "uptime_percent": up,
            "watched_seconds": log.watched(from, now + 1.0),
            "down_seconds": log.down(from, now + 1.0, now),
            "outages": outages,
        }));
        return 0;
    }
    row(
        &format!("Uptime ({days} d)"),
        up.map_or("— (the app wasn't running)".into(), |v| {
            format!("{v:.3}%")
        }),
    );
    row("Watched", format::duration(log.watched(from, now + 1.0)));
    row("Outages", outages.len().to_string());
    for o in outages {
        println!(
            "  {}  {:>9}  {:?}{}",
            format::timestamp(o.start),
            format::duration(o.duration(now)),
            o.kind,
            if o.end.is_none() { "  (ongoing)" } else { "" }
        );
    }
    0
}

fn trace(host: &str, rounds: usize, as_json: bool) -> i32 {
    let mut tracer = match traceroute::Tracer::new(host) {
        Ok(t) => t,
        Err(e) => return fail(&e.to_string()),
    };
    for i in 0..rounds.max(1) {
        if i > 0 {
            std::thread::sleep(Duration::from_millis(500));
        }
        if !as_json {
            eprint!("\rround {}/{rounds}…", i + 1);
        }
        if let Err(e) = tracer.round() {
            if !as_json {
                eprintln!();
            }
            return fail(&e.to_string());
        }
    }
    let names = net4nalyzer_security::connections::reverse_lookup(&tracer.trace().unnamed());
    tracer.trace_mut().set_names(&names);
    let t = tracer.trace();
    if as_json {
        json(&serde_json::json!({
            "host": t.host,
            "destination": t.destination,
            "reached_at": t.reached_at,
            "rounds": t.rounds,
            "hops": t.hops.iter().map(|h| {
                let st = h.stats();
                serde_json::json!({
                    "ttl": h.ttl, "address": h.address, "name": h.name, "addresses": h.addresses,
                    "sent": h.sent(), "received": h.received(), "loss_percent": st.loss_percent,
                    "last": st.last, "avg": st.average, "best": st.min, "worst": st.max, "stdev": h.stdev(),
                })
            }).collect::<Vec<_>>(),
        }));
        return 0;
    }
    eprintln!();
    println!(
        "Trace to {} ({})",
        t.host,
        t.destination.as_deref().unwrap_or("?")
    );
    println!(
        "{:>3}  {:<44} {:>6} {:>5} {:>9} {:>9} {:>9} {:>9} {:>9}",
        "#", "host", "loss", "sent", "last", "avg", "best", "worst", "stdev"
    );
    for h in &t.hops {
        let st = h.stats();
        let host = match (&h.address, &h.name) {
            (None, _) => "*".to_owned(),
            (Some(a), Some(n)) => format!("{n} ({a})"),
            (Some(a), None) => a.clone(),
        };
        println!(
            "{:>3}  {:<44} {:>5.0}% {:>5} {:>9} {:>9} {:>9} {:>9} {:>9}",
            h.ttl,
            truncate(&host, 44),
            st.loss_percent,
            h.sent(),
            format::ms(st.last),
            format::ms(st.average),
            format::ms(st.min),
            format::ms(st.max),
            format::ms(h.stdev()),
        );
    }
    if t.reached_at.is_none() {
        println!("\nThe destination did not answer; hops past the last reply are left out.");
    }
    0
}

fn dns_cmd(name: &str, rest: &[&str], as_json: bool) -> i32 {
    let mut rtype = dns::RecordType::A;
    let mut servers: Vec<dns::Resolver> = Vec::new();
    for a in rest {
        if let Some(server) = a.strip_prefix('@') {
            servers.push(dns::Resolver::new(server, server, false));
        } else if let Some(t) = dns::RecordType::parse(a) {
            rtype = t;
        } else {
            return fail(&format!("unknown record type or server: {a}"));
        }
    }
    if servers.is_empty() {
        servers = dns::resolvers(&info::dns_servers());
    }
    let lookups: Vec<dns::Lookup> = std::thread::scope(|s| {
        let handles: Vec<_> = servers
            .iter()
            .map(|r| {
                s.spawn(move || dns::query(&r.address, name, rtype.code(), Duration::from_secs(3)))
            })
            .collect();
        handles.into_iter().filter_map(|h| h.join().ok()).collect()
    });
    if as_json {
        json(&lookups);
        return i32::from(!lookups.iter().any(dns::Lookup::ok));
    }
    for (r, l) in servers.iter().zip(&lookups) {
        println!(
            "{} ({})  {}  {}",
            r.address,
            if r.system { "system" } else { &r.name },
            l.status(),
            format::ms(l.time)
        );
        for rec in l.response.iter().flat_map(|m| &m.answers) {
            println!(
                "  {:<40} {:>7}  {:<6} {}",
                rec.name,
                rec.ttl,
                rec.type_name(),
                rec.data
            );
        }
    }
    for (addrs, who) in dns::differences(&lookups) {
        println!(
            "\nDiffering answer from {}: {}",
            who.join(", "),
            addrs.join(", ")
        );
    }
    i32::from(!lookups.iter().any(dns::Lookup::ok))
}

fn dns_compare(as_json: bool) -> i32 {
    let resolvers = dns::resolvers(&info::dns_servers());
    if !as_json {
        eprintln!("Timing {} resolvers…", resolvers.len());
    }
    let mut scores = dns::compare(&resolvers, &dns::BENCH_NAMES, 3);
    scores.sort_by(|a, b| {
        a.median()
            .unwrap_or(f64::MAX)
            .total_cmp(&b.median().unwrap_or(f64::MAX))
    });
    if as_json {
        json(&scores
            .iter()
            .map(|s| serde_json::json!({"name": s.resolver.name, "address": s.resolver.address, "system": s.resolver.system, "median_ms": s.median(), "p95_ms": s.p95(), "failures": s.failures}))
            .collect::<Vec<_>>());
        return 0;
    }
    println!(
        "{:<12} {:<28} {:>9} {:>9} {:>6}",
        "resolver", "address", "median", "p95", "fail"
    );
    for s in &scores {
        println!(
            "{:<12} {:<28} {:>9} {:>9} {:>6}",
            if s.resolver.system {
                "system"
            } else {
                &s.resolver.name
            },
            s.resolver.address,
            format::ms(s.median()),
            format::ms(s.p95()),
            s.failures
        );
    }
    0
}

fn dns_check(as_json: bool) -> i32 {
    let resolvers = dns::resolvers(&info::dns_servers());
    let findings = dns::check_integrity(&resolvers);
    let encrypted = dns::encrypted_dns();
    if as_json {
        json(&serde_json::json!({
            "findings": findings.iter().map(|f| serde_json::json!({"resolver": f.resolver().address, "title": f.title(), "detail": f.detail()})).collect::<Vec<_>>(),
            "encrypted_dns_profile": encrypted.profile,
            "profiles": encrypted.profiles,
        }));
        return i32::from(!findings.is_empty());
    }
    row(
        "Encrypted DNS",
        if encrypted.profile {
            format!("on (profile: {})", encrypted.profiles.join(", "))
        } else {
            "no configuration profile".into()
        },
    );
    if findings.is_empty() {
        println!(
            "No redirected or rewritten answers from {} resolvers.",
            resolvers.len()
        );
        return 0;
    }
    for f in &findings {
        println!("! {}\n  {}", f.title(), f.detail());
    }
    1
}

fn speed() -> i32 {
    eprintln!("Measuring (about 20 seconds)…");
    match speedtest::run(false, None) {
        Ok(r) => {
            row("Download", format::bitrate(r.download));
            row("Upload", format::bitrate(r.upload));
            row("Idle latency", format::ms(r.base_rtt));
            row(
                "Responsiveness",
                r.responsiveness
                    .map_or("—".into(), |v| format!("{v:.0} RPM")),
            );
            row("Interface", opt(&r.interface));
            let _ = speedtest::SpeedTestHistory::load().push(r);
            0
        }
        Err(e) => fail(&e.to_string()),
    }
}

/// Pings for a few seconds, then runs a speed test (or uses the saved one), and judges the line
/// for a call. Also lists the meeting apps moving media right now.
fn callcheck(skip_speedtest: bool, as_json: bool) -> i32 {
    use net4nalyzer_traffic::call::{self, MediaSampler};
    use net4nalyzer_traffic::info::ConnectionType;

    let net = info::read();
    let mut media = MediaSampler::new();
    media.sample();
    eprintln!("Measuring latency (about 10 seconds)…");
    let mut monitor = latency::LatencyMonitor::new();
    monitor.set_gateway(net.gateway.as_deref());
    for _ in 0..8 {
        let started = std::time::Instant::now();
        monitor.tick();
        std::thread::sleep(Duration::from_millis(1200).saturating_sub(started.elapsed()));
    }
    let flows = media.sample().unwrap_or_default();
    let stats = monitor.stats();
    let wifi = (net.connection_type == ConnectionType::WiFi)
        .then(wifi::read)
        .flatten();
    let mut history = speedtest::SpeedTestHistory::load();
    if !skip_speedtest {
        eprintln!("Measuring speed (about 20 seconds)…");
        match speedtest::run(false, None) {
            Ok(r) => {
                let _ = history.push(r);
            }
            Err(e) => eprintln!("Speed test failed: {e}; using the saved result"),
        }
    }
    let now = net4nalyzer_common::store::now();
    let pre = call::precheck(history.latest(), &stats, wifi.as_ref(), now);
    if as_json {
        json(&serde_json::json!({
            "tier": pre.tier,
            "verdict": pre.tier.label(),
            "level": pre.assessment.level,
            "issues": pre.assessment.issues,
            "speed_tested_at": pre.speed_tested_at,
            "speed": history.latest(),
            "latency": stats.iter().map(|(t, s)| serde_json::json!({"target": t, "stats": s})).collect::<Vec<_>>(),
            "meeting_apps": flows,
        }));
        return 0;
    }
    println!("Verdict: {}", pre.tier.label());
    if let Some(r) = history.latest() {
        row(
            "Speed test",
            format!(
                "↓{} ↑{} · {} RPM · {}",
                format::bitrate(r.download),
                format::bitrate(r.upload),
                r.responsiveness.map_or("—".into(), |v| format!("{v:.0}")),
                format::timestamp(r.date)
            ),
        );
    }
    for (target, st) in &stats {
        row(
            target,
            format!(
                "avg {} · jitter {} · loss {:.0}%",
                format::ms(st.average),
                format::ms(st.jitter),
                st.loss_percent
            ),
        );
    }
    if let Some(w) = &wifi {
        row(
            "Wi-Fi",
            format!(
                "{} dBm · SNR {} dB · {}",
                w.rssi.map_or("—".into(), |v| v.to_string()),
                w.snr().map_or("—".into(), |v| v.to_string()),
                opt(&w.band)
            ),
        );
    }
    println!();
    if pre.assessment.issues.is_empty() {
        println!("No problems found.");
    }
    for i in &pre.assessment.issues {
        println!("[{}] {}", i.level.label(), i.title);
        println!("    {}", i.detail);
        println!("    対処: {}", i.advice);
    }
    let active: Vec<_> = flows.iter().filter(|f| f.total() >= 1_000.0).collect();
    if !active.is_empty() {
        println!("\nMeeting apps sending media now");
        for f in active {
            row(
                f.app.name(),
                format!(
                    "↓{} ↑{}",
                    format::bitrate(f.download * 8.0),
                    format::bitrate(f.upload * 8.0)
                ),
            );
        }
    }
    0
}

/// The calls the app recorded over the last `days`: totals, findings, networks and the latest.
fn calls_cmd(days: u32, as_json: bool) -> i32 {
    use net4nalyzer_traffic::call_history::{self, CallHistory};
    let history = CallHistory::load();
    let from = net4nalyzer_common::store::now() - f64::from(days) * 86_400.0;
    let records = history.since(from);
    let all = call_history::total(&records);
    if as_json {
        json(&serde_json::json!({
            "days": days,
            "calls": all.calls,
            "seconds": all.seconds,
            "poor_share": all.poor_share(),
            "insights": call_history::insights(&records),
            "by_network": call_history::by_network(&records),
            "by_app": call_history::by_app(&records),
            "by_hour": call_history::by_hour(&records),
            "causes": call_history::top_causes(&records).iter().map(|(c, n)| serde_json::json!({"cause": c.id(), "label": c.label(), "calls": n})).collect::<Vec<_>>(),
            "records": records,
        }));
        return 0;
    }
    if records.is_empty() {
        println!(
            "No calls recorded in the last {days} days (the app records calls of 30 s or more)."
        );
        return 0;
    }
    println!(
        "Last {days} days: {} calls, {} in all, unstable {:.0}% of the time",
        all.calls,
        format::duration(all.total()),
        all.poor_share() * 100.0
    );
    println!();
    for line in call_history::insights(&records) {
        println!("• {line}");
    }
    println!("\nBy network");
    for g in call_history::by_network(&records) {
        row(
            &g.name,
            format!(
                "{} calls · {} · unstable {:.0}%",
                g.calls,
                format::duration(g.total()),
                g.poor_share() * 100.0
            ),
        );
    }
    println!("\nLatest calls");
    for r in records.iter().rev().take(15) {
        println!(
            "  {}  {:<16} {:>8}  {:<4} {:>4.0}%  {}  {}",
            format::timestamp(r.started),
            r.app.name(),
            format::duration(r.duration()),
            r.level().label(),
            r.poor_share() * 100.0,
            r.place(),
            r.main_causes()
                .iter()
                .map(|c| c.label())
                .collect::<Vec<_>>()
                .join("、")
        );
    }
    0
}

fn wifi_cmd(as_json: bool) -> i32 {
    let Some(w) = wifi::read() else {
        return fail("Wi-Fi is off or not available");
    };
    if as_json {
        json(&serde_json::json!({
            "interface": w.interface, "ssid": w.ssid, "rssi": w.rssi, "noise": w.noise, "snr": w.snr(),
            "tx_rate": w.tx_rate, "channel": w.channel, "band": w.band, "channel_width": w.channel_width,
            "phy_mode": w.phy_mode, "security": w.security,
        }));
        return 0;
    }
    row("Interface", opt(&w.interface));
    row(
        "SSID",
        w.ssid
            .as_deref()
            .unwrap_or("(hidden: needs Location permission)"),
    );
    row("Signal", w.rssi.map_or("—".into(), |r| format!("{r} dBm")));
    row("Noise", w.noise.map_or("—".into(), |r| format!("{r} dBm")));
    row("SNR", w.snr().map_or("—".into(), |r| format!("{r} dB")));
    row("Tx rate", format!("{:.0} Mbps", w.tx_rate));
    row(
        "Channel",
        format!(
            "{} ({}, {})",
            opt(&w.channel.map(|c| c.to_string())),
            opt(&w.band),
            opt(&w.channel_width)
        ),
    );
    row("PHY mode", opt(&w.phy_mode));
    row("Security", opt(&w.security));
    0
}

fn wifi_scan_cmd(as_json: bool) -> i32 {
    use net4nalyzer_traffic::wifi_scan::{self, Band};
    let list = match wifi_scan::scan() {
        Ok(l) => l,
        Err(e) => return fail(&e),
    };
    let link = wifi::read();
    let current = link.as_ref().and_then(|w| {
        let band = match w.band.as_deref()? {
            "2.4 GHz" => Band::Ghz2,
            "5 GHz" => Band::Ghz5,
            "6 GHz" => Band::Ghz6,
            _ => return None,
        };
        Some((band, w.channel?))
    });
    let own = link.as_ref().and_then(|w| w.ssid.clone());
    let recs = wifi_scan::recommend(&list, current, own.as_deref());
    if as_json {
        json(&serde_json::json!({
            "networks": list,
            "recommendations": recs.iter().map(|r| serde_json::json!({
                "band": r.band.label(), "channel": r.best.channel, "current": r.current.as_ref().map(|c| c.channel),
                "should_move": r.should_move(), "reason": r.reason(),
            })).collect::<Vec<_>>(),
        }));
        return 0;
    }
    println!(
        "{:<28} {:<18} {:>5} {:>4} {:<16} security",
        "SSID", "BSSID", "dBm", "ch", "band"
    );
    for n in &list {
        println!(
            "{:<28} {:<18} {:>5} {:>4} {:<16} {}",
            truncate(n.ssid.as_deref().unwrap_or("(hidden)"), 28),
            n.bssid.as_deref().unwrap_or("—"),
            n.rssi,
            n.channel,
            format!("{} {} MHz", n.band.label(), n.width_mhz),
            n.security
        );
    }
    if list.iter().all(|n| n.ssid.is_none()) {
        println!("\nNames and BSSIDs need the Location Services permission.");
    }
    println!();
    for r in &recs {
        row(
            &format!("Best {}", r.band.label()),
            format!("channel {}", r.best.channel),
        );
        println!("    {}", r.reason());
    }
    0
}

fn lan_check_cmd(as_json: bool) -> i32 {
    use net4nalyzer_traffic::rogue::{self, Captive};
    let mut memory = rogue::RouterMemory::load();
    let r = rogue::check(&mut memory);
    let rogue_dhcp = r.dhcp.iter().any(|d| d.rogue());
    if as_json {
        json(&r);
        return i32::from(rogue_dhcp || !r.new_routers.is_empty());
    }
    row(
        "Captive portal",
        match &r.captive {
            Captive::Open => "none".to_owned(),
            Captive::Portal { redirect } => format!(
                "YES{}",
                redirect
                    .as_ref()
                    .map(|u| format!(" ({u})"))
                    .unwrap_or_default()
            ),
            Captive::Unknown(e) => e.clone(),
        },
    );
    for d in &r.dhcp {
        let servers = d
            .servers
            .iter()
            .map(|s| {
                format!(
                    "{} [{}{}]",
                    s.server,
                    s.kind,
                    s.router
                        .as_ref()
                        .map(|g| format!(", gateway {g}"))
                        .unwrap_or_default()
                )
            })
            .collect::<Vec<_>>()
            .join("; ");
        row(
            &format!("DHCP ({})", d.interface),
            match (d.rogue(), &d.error) {
                (true, _) => format!("ROGUE? {} servers: {servers}", d.servers.len()),
                (false, Some(e)) if d.servers.is_empty() => e.clone(),
                _ => servers,
            },
        );
    }
    for x in &r.routers {
        row(
            &format!("RA router ({})", x.interface),
            format!("{} {}", x.address, x.mac.as_deref().unwrap_or("")),
        );
    }
    for n in &r.new_routers {
        row(
            "NEW router",
            format!(
                "{} on {}{}",
                n.router.address,
                n.router.interface,
                n.previous_mac
                    .as_ref()
                    .map(|m| format!(" (was {m})"))
                    .unwrap_or_default()
            ),
        );
    }
    i32::from(rogue_dhcp || !r.new_routers.is_empty())
}

fn monitors_cmd(check_now: bool, as_json: bool) -> i32 {
    use net4nalyzer_devices::monitor::{self, MonitorBook};
    let mut book = MonitorBook::load();
    if check_now {
        let list: Vec<_> = book
            .monitors
            .iter()
            .filter(|m| m.enabled)
            .cloned()
            .collect();
        let results: Vec<_> = std::thread::scope(|s| {
            let handles: Vec<_> = list
                .iter()
                .map(|m| s.spawn(move || (m.id.clone(), monitor::check(m), monitor::check_cert(m))))
                .collect();
            handles.into_iter().filter_map(|h| h.join().ok()).collect()
        });
        for (id, sample, cert) in results {
            book.record(&id, sample);
            if let Some(c) = cert {
                book.record_cert(&id, c);
            }
        }
    }
    let now = net4nalyzer_common::store::now();
    if as_json {
        json(&book
            .monitors
            .iter()
            .map(|m| serde_json::json!({
                "name": m.name, "target": m.target, "enabled": m.enabled, "interval": m.interval_secs,
                "down": book.is_down(&m.id), "last": book.last(&m.id),
                "uptime_24h": book.uptime(&m.id, now - 86_400.0),
                "cert_days_left": book.certs.get(&m.id).and_then(|c| c.days_left(now)),
            }))
            .collect::<Vec<_>>());
        return 0;
    }
    if book.monitors.is_empty() {
        println!("No monitors yet: add them in the app's 死活監視 screen.");
        return 0;
    }
    for m in &book.monitors {
        let last = book.last(&m.id);
        let state = if !m.enabled {
            "paused".to_owned()
        } else if book.is_down(&m.id) {
            "DOWN".to_owned()
        } else {
            match last {
                Some(l) if l.ok => l.ms.map_or("up".into(), |ms| format!("up {ms:.0} ms")),
                Some(l) => format!("failing: {}", l.error.as_deref().unwrap_or("?")),
                None => "not checked".into(),
            }
        };
        let cert = book
            .certs
            .get(&m.id)
            .and_then(|c| c.days_left(now))
            .map(|d| format!(", cert {d:.0} days"))
            .unwrap_or_default();
        let up = book
            .uptime(&m.id, now - 86_400.0)
            .map(|u| format!(", 24h {:.2}%", u * 100.0))
            .unwrap_or_default();
        row(&m.name, format!("{state}{up}{cert}  ({})", m.target));
    }
    i32::from(book.down_count() > 0)
}

fn geoip_cmd(addresses: &[&str], as_json: bool) -> i32 {
    use net4nalyzer_security::geoip;
    if addresses.is_empty() {
        return fail("usage: net4nalyzer geoip ADDRESS...");
    }
    if !geoip::prepare() {
        return fail("the IPtoASN database could not be downloaded");
    }
    let found: Vec<_> = addresses.iter().map(|a| (a, geoip::lookup(a))).collect();
    if as_json {
        json(&found
            .iter()
            .map(|(a, g)| serde_json::json!({"address": a, "asn": g.as_ref().map(|g| g.asn), "country": g.as_ref().map(|g| &g.country), "org": g.as_ref().map(|g| &g.org)}))
            .collect::<Vec<_>>());
        return 0;
    }
    for (a, g) in found {
        row(
            a,
            match g {
                Some(g) => format!(
                    "{} ({}) · {}",
                    g.country,
                    geoip::country_name(&g.country),
                    g.as_label()
                ),
                None => "not routed / private".into(),
            },
        );
    }
    0
}

fn routes_cmd(what: Option<&str>, as_json: bool) -> i32 {
    use net4nalyzer_traffic::routes;
    let s = routes::read();
    if as_json {
        json(&s);
        return 0;
    }
    match what {
        Some("neighbors" | "arp" | "ndp") => {
            println!("{:<42} {:<18} {:<8} flags", "address", "mac", "iface");
            for n in &s.neighbors {
                println!(
                    "{:<42} {:<18} {:<8} {}{}{}",
                    n.ip,
                    n.mac.as_deref().unwrap_or("(incomplete)"),
                    n.interface,
                    if n.permanent { "permanent " } else { "" },
                    if n.router { "router " } else { "" },
                    n.state.as_deref().unwrap_or("")
                );
            }
        }
        Some("vpn") => {
            for v in &s.vpns {
                row(&v.name, format!("{} ({})", v.status, v.kind));
            }
            for t in s.tunnels.iter().filter(|t| t.carries_traffic()) {
                let via: Vec<&str> = s
                    .tunnel_routes(&t.name)
                    .iter()
                    .filter(|r| !r.is_default())
                    .map(|r| r.destination.as_str())
                    .collect();
                row(
                    &t.name,
                    if s.full_tunnel(&t.name) {
                        "full tunnel (default route)".to_owned()
                    } else {
                        format!("split: {}", via.join(", "))
                    },
                );
            }
        }
        Some(other) => return fail(&format!("unknown table {other}")),
        None => {
            for v6 in [false, true] {
                if let Some(d) = s.default_route(v6) {
                    row(
                        if v6 { "Default v6" } else { "Default v4" },
                        format!("{} via {}", d.gateway, d.interface),
                    );
                }
            }
            println!(
                "\n{:<40} {:<40} {:<10} iface",
                "destination", "gateway", "flags"
            );
            for r in &s.routes {
                println!(
                    "{:<40} {:<40} {:<10} {}",
                    r.destination, r.gateway, r.flags, r.interface
                );
            }
        }
    }
    0
}

fn nat_cmd(as_json: bool) -> i32 {
    use net4nalyzer_traffic::nat;
    let net = info::read();
    let (stun, v6, pm) = std::thread::scope(|s| {
        let v6 = s.spawn(|| nat::ipv6_test(net.local_ipv6.as_deref()));
        let pm = s.spawn(|| net4nalyzer_devices::portmap::read(net.gateway.as_deref()));
        (
            nat::stun_test(),
            v6.join().unwrap_or_default(),
            pm.join().unwrap_or_default(),
        )
    });
    let wan = pm.external_ip.as_deref().and_then(|w| w.parse().ok());
    let cg = nat::cgnat(wan, stun.public_ip(), pm.wan_missing);
    if as_json {
        json(&serde_json::json!({"nat": stun, "cgnat": cg, "ipv6": v6}));
        return 0;
    }
    row("NAT type", stun.nat_type.label());
    for (server, a) in &stun.mapped {
        row("  seen by", format!("{a} ({server})"));
    }
    row(
        "CGNAT",
        match &cg {
            nat::Cgnat::Yes(w) => format!("yes — {w}"),
            nat::Cgnat::No(_) => "no".into(),
            nat::Cgnat::Unknown => "unknown".into(),
        },
    );
    let ms = |v: Option<f64>| v.map_or("unreachable".into(), |v| format!("{v:.0} ms"));
    row(
        "IPv6 address",
        if v6.has_global { "global" } else { "none" },
    );
    row("IPv6-only site", ms(v6.v6_ms));
    row("IPv4-only site", ms(v6.v4_ms));
    if let Some(p) = v6.prefers_v6 {
        row("Preferred", if p { "IPv6" } else { "IPv4" });
    }
    if let Some(m) = v6.mtu_v4 {
        row(
            "Path MTU v4",
            format!("{m} ({})", v6.mtu_v4_source.as_deref().unwrap_or("?")),
        );
    }
    if let Some(m) = v6.mtu_v6 {
        row("Path MTU v6", format!("{m} (MSS)"));
    }
    println!("\n{}", v6.verdict().1);
    0
}

fn portmap_cmd(as_json: bool) -> i32 {
    use net4nalyzer_devices::portmap;
    let r = portmap::read(info::read().gateway.as_deref());
    if as_json {
        json(&r);
        return 0;
    }
    match (&r.upnp, &r.upnp_error) {
        (Some(g), None) => row(
            "UPnP IGD",
            format!("{} ({})", g.name.as_deref().unwrap_or("?"), g.service),
        ),
        (_, Some(e)) => row("UPnP IGD", e.clone()),
        _ => {}
    }
    row("External IP", r.external().unwrap_or("—"));
    row(
        "NAT-PMP",
        match (&r.natpmp, &r.natpmp_error) {
            (Some(n), _) => format!("yes ({})", n.external_ip),
            (_, Some(e)) => e.clone(),
            _ => "—".into(),
        },
    );
    row("PCP", if r.pcp { "yes" } else { "no" });
    println!(
        "\n{:>6} {:<4} {:<22} {:>9} description",
        "ext", "prot", "to", "lease"
    );
    for m in &r.mappings {
        println!(
            "{:>6} {:<4} {:<22} {:>9} {}{}",
            m.external_port,
            m.protocol,
            format!("{}:{}", m.internal_client, m.internal_port),
            if m.lease_secs == 0 {
                "forever".to_owned()
            } else {
                format!("{}s", m.lease_secs)
            },
            m.description,
            m.risky().map(|r| format!("  [{r}!]")).unwrap_or_default()
        );
    }
    0
}

fn apps_cmd() -> i32 {
    let Some(mut list) = apps::sample() else {
        return fail("nettop is unavailable");
    };
    list.sort_by(|a, b| b.total().total_cmp(&a.total()));
    println!(
        "{:<32} {:>7} {:>12} {:>12}",
        "process", "pid", "download", "upload"
    );
    for p in list.iter().take(25) {
        println!(
            "{:<32} {:>7} {:>12} {:>12}",
            truncate(&p.name, 32),
            p.pid,
            format::byte_rate(p.download),
            format::byte_rate(p.upload)
        );
    }
    0
}

fn truncate(s: &str, n: usize) -> String {
    if s.chars().count() <= n {
        s.to_owned()
    } else {
        s.chars().take(n - 1).chain(['…']).collect()
    }
}

fn scan(as_json: bool) -> i32 {
    let book = std::sync::Mutex::new(DeviceBook::load());
    let nets = devices::attached_networks();
    let mut last = String::new();
    let result = devices::scan_book(&book, &nets, &mut |p| {
        let l = p.label();
        if l != last && !as_json {
            eprintln!("{l}");
            last = l;
        }
    });
    let summary = match result {
        Ok(s) => s,
        Err(e) => return fail(&e.to_string()),
    };
    let book = book.into_inner().unwrap_or_else(|e| e.into_inner());
    let mut list: Vec<_> = book.devices().iter().filter(|d| d.is_online).collect();
    list.sort_by_key(|d| d.ip_sort_key());
    if as_json {
        json(&list);
        return 0;
    }
    println!(
        "{:<16} {:<18} {:<28} {:<22} {:>8}",
        "IP", "MAC", "name", "vendor", "rtt"
    );
    for d in &list {
        println!(
            "{:<16} {:<18} {:<28} {:<22} {:>8}{}",
            d.ip,
            d.mac.as_deref().unwrap_or("—"),
            truncate(&d.display_name(), 28),
            truncate(d.vendor.as_deref().unwrap_or("—"), 22),
            format::ms(d.rtt),
            if d.is_this_device {
                "  (this Mac)"
            } else if d.is_gateway {
                "  (router)"
            } else {
                ""
            }
        );
    }
    for w in &summary.spoof_warnings {
        println!("\n! {w}");
    }
    let log = EventLog::load();
    drop(log); // the window records alerts in the log; the CLI only prints
    0
}

fn inspect(ip: &str) -> i32 {
    eprintln!("Inspecting {ip}…");
    let i = devices::inspect(ip);
    if let Some(p) = &i.ping {
        row(
            "Ping (10)",
            if p.received == 0 {
                "no reply".into()
            } else {
                format!(
                    "avg {:.1} ms, jitter {:.1} ms, loss {:.0}%",
                    p.avg,
                    p.jitter,
                    p.loss()
                )
            },
        );
    }
    if let Some(t) = &i.web_title {
        row("Web page", t);
    }
    if let Some(c) = &i.tls {
        row(
            "TLS certificate",
            format!("{} (issuer {})", c.short_name(), c.issuer),
        );
    }
    println!("\n{} of {} ports open", i.ports.len(), i.checked_port_count);
    for p in &i.ports {
        println!(
            "  {:>5}  {:<22} {}",
            p.port,
            p.service,
            p.banner.as_deref().unwrap_or("")
        );
        if let Some(r) = &p.risk {
            println!("         ! {r}");
        }
    }
    0
}

fn wake(target: &str) -> i32 {
    let book = DeviceBook::load();
    let (mac, network) = match devices::mac::parse(target) {
        Some(mac) => (mac, None),
        None => match book
            .device(target)
            .and_then(|d| d.mac.clone().map(|m| (m, d.interface.clone())))
        {
            Some((mac, iface)) => (
                mac,
                devices::attached_networks()
                    .into_iter()
                    .find(|n| Some(&n.interface) == iface.as_ref()),
            ),
            None => {
                return fail(&format!(
                    "{target}: no MAC address known (run `net4nalyzer scan` first, or pass the MAC)"
                ));
            }
        },
    };
    if devices::wol::wake(&mac, network.as_ref()) {
        println!("Sent a magic packet to {mac}");
        0
    } else {
        fail("could not send the magic packet")
    }
}

fn status_mark(s: Status) -> &'static str {
    match s {
        Status::Ok => "  ok ",
        Status::Info => " info",
        Status::Warn => " WARN",
        Status::Bad => "  BAD",
    }
}

fn audit(as_json: bool) -> i32 {
    let listeners = ConnectionWatcher::new()
        .poll()
        .map(|s| s.listeners)
        .unwrap_or_default();
    let report = Auditor::new().run(&listeners);
    if as_json {
        json(&report.checks);
        return 0;
    }
    println!(
        "Security score {} ({} to look at)\n",
        report.score(),
        report.problem_count()
    );
    for g in Group::ALL {
        let checks = report.checks_in(g);
        if checks.is_empty() {
            continue;
        }
        println!("{}", g.label());
        for c in checks {
            println!("  [{}] {} — {}", status_mark(c.status), c.title, c.detail);
            if c.status <= Status::Warn
                && let Some(a) = &c.advice
            {
                println!("          → {a}");
            }
        }
        println!();
    }
    i32::from(report.checks.iter().any(|c| c.status == Status::Bad))
}

fn connections(as_json: bool) -> i32 {
    let Some(snap) = ConnectionWatcher::new().poll() else {
        return fail("could not read connections");
    };
    if as_json {
        json(&serde_json::json!({
            "listeners": snap.listeners.iter().map(|l| serde_json::json!({"proto": l.proto, "address": l.address, "port": l.port, "process": l.process, "pid": l.pid, "exposed": l.is_exposed(), "signing": l.signing.label()})).collect::<Vec<_>>(),
            "connections": snap.connections.iter().map(|c| serde_json::json!({"proto": c.proto, "local": format!("{}:{}", c.local_address, c.local_port), "remote": format!("{}:{}", c.remote_address, c.remote_port), "state": c.state, "process": c.process, "pid": c.pid, "inbound": c.inbound, "scope": c.scope().label()})).collect::<Vec<_>>(),
        }));
        return 0;
    }
    println!("Listening (reachable from other devices)");
    for l in snap.exposed_listeners() {
        println!(
            "  {:<4} {:>5}  {:<20} {} ({})",
            l.proto,
            l.port,
            l.service().unwrap_or(""),
            l.process,
            l.pid
        );
    }
    let inbound = snap.inbound_connections();
    println!("\nInbound connections: {}", inbound.len());
    for c in inbound {
        println!(
            "  {}:{} → :{}  {} [{}]",
            c.remote_address,
            c.remote_port,
            c.local_port,
            c.process,
            c.scope().label()
        );
    }
    0
}

fn events(n: usize, as_json: bool) -> i32 {
    let log = EventLog::load();
    let list: Vec<_> = log.events().iter().take(n).collect();
    if as_json {
        json(&list);
        return 0;
    }
    if list.is_empty() {
        println!("No events yet.");
    }
    for e in list {
        println!(
            "{}  [{}] {}{}",
            format::timestamp(e.date),
            e.severity.label(),
            e.title,
            if e.acknowledged { "" } else { "  *" }
        );
        if !e.detail.is_empty() {
            println!("                     {}", e.detail);
        }
    }
    0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn recognises_commands_but_not_rune_flags() {
        assert!(is_command("scan"));
        assert!(is_command("--version"));
        assert!(is_command("inspect"));
        assert!(!is_command("--snap"));
        assert!(!is_command("-psn_0_1234"));
    }
}
