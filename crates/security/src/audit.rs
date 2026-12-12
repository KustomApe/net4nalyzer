//! The security checklist: protections, open doors, signs of tampering, accounts and persistence,
//! with a score, advice text and change detection against a stored baseline.
//!
//! Every parser of command output is a pure function with tests; [`Auditor::run`] does the I/O.

use crate::connections::{Listener, process_display_name};
use crate::events::{EventKind, SecurityEvent, Severity};
use crate::scope::AddressScope;
use crate::signing::{self, SigningStatus};
use net4nalyzer_common::{cmd, store};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashSet};
use std::time::Duration;

const BASELINE_FILE: &str = "security-baseline.json";

/// Result of one check. Ordered worst first (`Bad < Warn < Info < Ok`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum Status {
    /// 危険
    Bad,
    /// 要確認
    Warn,
    /// 参考
    Info,
    /// 問題なし
    Ok,
}

impl Status {
    pub fn label(self) -> &'static str {
        match self {
            Status::Ok => "問題なし",
            Status::Info => "参考",
            Status::Warn => "要確認",
            Status::Bad => "危険",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum Group {
    Protection,
    Sharing,
    Tampering,
    Accounts,
    Persistence,
}

impl Group {
    pub const ALL: [Group; 5] = [
        Group::Protection,
        Group::Sharing,
        Group::Tampering,
        Group::Accounts,
        Group::Persistence,
    ];

    pub fn label(self) -> &'static str {
        match self {
            Group::Protection => "Mac の防御機能",
            Group::Sharing => "外部からの入口（共有・遠隔操作）",
            Group::Tampering => "設定の改ざん",
            Group::Accounts => "アカウントとログイン",
            Group::Persistence => "自動起動するプログラム",
        }
    }
}

/// One line of the security checklist.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SecurityCheck {
    /// Stable id: `firewall`, `stealth`, `sip`, `gatekeeper`, `filevault`, `share-ssh`, `share-screen`,
    /// `share-ard`, `share-smb`, `share-aevents`, `remote-apps`, `proxy`, `dns`, `hosts`, `profiles`,
    /// `admins`, `sshkeys`, `launch`, `logins`, `ssh-attempts`.
    pub id: String,
    pub group: Group,
    pub title: String,
    pub status: Status,
    pub detail: String,
    pub advice: Option<String>,
    /// `x-apple.systempreferences:` URL for the relevant System Settings pane (open with `open <url>`).
    pub settings_url: Option<String>,
    /// Expandable list of details.
    pub items: Vec<String>,
}

impl SecurityCheck {
    fn new(id: &str, group: Group, title: &str, status: Status, detail: impl Into<String>) -> Self {
        SecurityCheck {
            id: id.to_owned(),
            group,
            title: title.to_owned(),
            status,
            detail: detail.into(),
            advice: None,
            settings_url: None,
            items: Vec::new(),
        }
    }
    fn advice(mut self, advice: impl Into<String>) -> Self {
        self.advice = Some(advice.into());
        self
    }
    fn advice_if(self, cond: bool, advice: &str) -> Self {
        if cond { self.advice(advice) } else { self }
    }
    fn url(mut self, url: &str) -> Self {
        self.settings_url = Some(url.to_owned());
        self
    }
    fn items(mut self, items: Vec<String>) -> Self {
        self.items = items;
        self
    }
}

/// A line of `last`.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct LoginRecord {
    pub user: String,
    pub terminal: String,
    /// Where the login came from; `None` for local logins.
    pub host: Option<String>,
    /// "Sun Dec 13 00:42".
    pub when: String,
    /// "still logged in", "- 11:29  (00:00)".
    pub duration: String,
}

impl LoginRecord {
    pub fn is_remote(&self) -> bool {
        self.host.is_some()
    }
}

/// A non-Apple LaunchAgent / LaunchDaemon.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct LaunchItem {
    pub label: String,
    /// Path of the plist.
    pub plist: String,
    /// The executable it starts.
    pub program: Option<String>,
    pub signing: SigningStatus,
    /// "システム (root)", "全ユーザー" or "このユーザー".
    pub scope: String,
}

/// Everything one audit produced.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AuditReport {
    pub checks: Vec<SecurityCheck>,
    pub logins: Vec<LoginRecord>,
    /// Worst signature first.
    pub launch_items: Vec<LaunchItem>,
    /// Changes since the last audit (not yet in an [`EventLog`](crate::events::EventLog); push them there).
    pub new_events: Vec<SecurityEvent>,
    /// Unix seconds.
    pub finished_at: f64,
}

impl AuditReport {
    /// 100 minus 15 per `Bad` and 5 per `Warn` check, at least 0; 0 when there are no checks.
    pub fn score(&self) -> u32 {
        score(&self.checks)
    }

    /// Checks that are `Bad` or `Warn`.
    pub fn problem_count(&self) -> usize {
        self.checks
            .iter()
            .filter(|c| c.status <= Status::Warn)
            .count()
    }

    pub fn checks_in(&self, group: Group) -> Vec<&SecurityCheck> {
        self.checks.iter().filter(|c| c.group == group).collect()
    }
}

pub fn score(checks: &[SecurityCheck]) -> u32 {
    if checks.is_empty() {
        return 0;
    }
    let penalty: u32 = checks
        .iter()
        .map(|c| match c.status {
            Status::Bad => 15,
            Status::Warn => 5,
            _ => 0,
        })
        .sum();
    100u32.saturating_sub(penalty)
}

// MARK: parsers

const FIREWALL_URL: &str =
    "x-apple.systempreferences:com.apple.Network-Settings.extension?Firewall";
const PRIVACY_URL: &str = "x-apple.systempreferences:com.apple.settings.PrivacySecurity.extension";

/// `socketfilterfw --getglobalstate`: "Firewall is disabled. (State = 0)" / "Firewall is enabled. (State = 1)".
pub fn parse_firewall(out: &str) -> bool {
    out.contains("enabled") || out.contains("State = 1") || out.contains("State = 2")
}

/// `socketfilterfw --getstealthmode`: "Firewall stealth mode is on" / "…is off".
pub fn parse_stealth(out: &str) -> bool {
    out.contains("is on") || out.contains("enabled")
}

/// `csrutil status`: "System Integrity Protection status: enabled."
pub fn parse_sip(out: &str) -> bool {
    out.contains("enabled")
}

/// `spctl --status`: "assessments enabled" / "assessments disabled".
pub fn parse_gatekeeper(out: &str) -> bool {
    out.contains("enabled")
}

/// `fdesetup status`: "FileVault is On." / "FileVault is Off."
pub fn parse_filevault(out: &str) -> bool {
    out.contains("On")
}

/// Active proxies from `scutil --proxy`, as "HTTP: host:port" and "自動設定 (PAC): url".
pub fn parse_proxies(out: &str) -> Vec<String> {
    let mut kv: BTreeMap<&str, &str> = BTreeMap::new();
    for line in out.lines() {
        if let Some((k, v)) = line.split_once(':') {
            kv.entry(k.trim()).or_insert(v.trim());
        }
    }
    let mut proxies = Vec::new();
    for (flag, host, port, label) in [
        ("HTTPEnable", "HTTPProxy", "HTTPPort", "HTTP"),
        ("HTTPSEnable", "HTTPSProxy", "HTTPSPort", "HTTPS"),
        ("SOCKSEnable", "SOCKSProxy", "SOCKSPort", "SOCKS"),
    ] {
        if kv.get(flag) == Some(&"1") {
            proxies.push(format!(
                "{label}: {}:{}",
                kv.get(host).unwrap_or(&"?"),
                kv.get(port).unwrap_or(&"?")
            ));
        }
    }
    if kv.get("ProxyAutoConfigEnable") == Some(&"1") {
        proxies.push(format!(
            "自動設定 (PAC): {}",
            kv.get("ProxyAutoConfigURLString").unwrap_or(&"?")
        ));
    }
    proxies
}

/// Distinct name servers (in order of appearance) from `scutil --dns`.
pub fn parse_dns_servers(out: &str) -> Vec<String> {
    let mut servers: Vec<String> = Vec::new();
    for line in out.lines().filter(|l| l.contains("nameserver[")) {
        if let Some((_, v)) = line.split_once(':') {
            let v = v.trim().to_owned();
            if !servers.contains(&v) {
                servers.push(v);
            }
        }
    }
    servers
}

/// Lines of `/etc/hosts` besides comments and the default entries, whitespace-normalized.
pub fn parse_hosts_extras(hosts: &str) -> Vec<String> {
    const DEFAULTS: [&str; 4] = [
        "127.0.0.1 localhost",
        "255.255.255.255 broadcasthost",
        "::1 localhost",
        "fe80::1%lo0 localhost",
    ];
    hosts
        .lines()
        .map(|l| l.split_whitespace().collect::<Vec<_>>().join(" "))
        .filter(|l| !l.is_empty() && !l.starts_with('#') && !DEFAULTS.contains(&l.as_str()))
        .collect()
}

/// Profile identifiers from `profiles list`.
pub fn parse_profiles(out: &str) -> Vec<String> {
    out.lines()
        .filter(|l| l.contains("profileIdentifier:"))
        .filter_map(|l| l.rsplit(':').next().map(|s| s.trim().to_owned()))
        .collect()
}

/// Members of the admin group (without root) from `dscl . read /Groups/admin GroupMembership`.
pub fn parse_admins(out: &str) -> Vec<String> {
    out.replace("GroupMembership:", "")
        .split_whitespace()
        .filter(|u| *u != "root")
        .map(str::to_owned)
        .collect()
}

/// Human accounts (UID 500 or more, no leading underscore) from `dscl . list /Users UniqueID`.
pub fn parse_users(out: &str) -> Vec<String> {
    out.lines()
        .filter_map(|line| {
            let p: Vec<&str> = line.split_whitespace().collect();
            let uid: i64 = p.get(1)?.parse().ok()?;
            (p.len() == 2 && uid >= 500 && !p[0].starts_with('_')).then(|| p[0].to_owned())
        })
        .collect()
}

/// Describes each non-comment line of `authorized_keys` as "type …last12  comment".
pub fn describe_authorized_keys(text: &str) -> Vec<String> {
    text.lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .map(|line| {
            let p: Vec<&str> = line.split(' ').filter(|s| !s.is_empty()).collect();
            let Some(i) = p.iter().position(|s| {
                s.starts_with("ssh-") || s.starts_with("ecdsa-") || s.starts_with("sk-")
            }) else {
                return line.chars().take(40).collect();
            };
            let key = p
                .get(i + 1)
                .map(|k| {
                    k.chars()
                        .skip(k.chars().count().saturating_sub(12))
                        .collect::<String>()
                })
                .unwrap_or_default();
            let comment = if p.len() > i + 2 {
                p[i + 2..].join(" ")
            } else {
                "（コメントなし）".to_owned()
            };
            format!("{} …{key}  {comment}", p[i])
        })
        .collect()
}

/// Parses `last -100`: "user  ttys003  192.0.2.5  Wed Dec  9 21:13   still logged in".
pub fn parse_last(out: &str) -> Vec<LoginRecord> {
    const DAYS: [&str; 7] = ["Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun"];
    let mut records = Vec::new();
    for line in out.lines() {
        let p: Vec<&str> = line.split_whitespace().collect();
        if p.len() < 6 || ["wtmp", "reboot", "shutdown"].contains(&p[0]) {
            continue;
        }
        let has_host = !DAYS.contains(&p[2]);
        let start = if has_host { 3 } else { 2 };
        if p.len() < start + 4 {
            continue;
        }
        records.push(LoginRecord {
            user: p[0].to_owned(),
            terminal: p[1].to_owned(),
            host: has_host.then(|| p[2].to_owned()),
            when: p[start..start + 4].join(" "),
            duration: p[start + 4..].join(" "),
        });
    }
    records
}

/// Each SSH connection starts its own `sshd-session` (older macOS: `sshd`) process, so the number
/// of distinct PIDs in `log show` output approximates connection attempts.
pub fn count_sshd_connections(log: &str) -> usize {
    let mut by_name: BTreeMap<&str, HashSet<&str>> = BTreeMap::new();
    for line in log.lines() {
        for name in ["sshd-session[", "sshd["] {
            if let Some(i) = line.find(name) {
                let rest = &line[i + name.len()..];
                if let Some(end) = rest.find([':', ']']) {
                    by_name.entry(name).or_default().insert(&rest[..end]);
                    break;
                }
            }
        }
    }
    by_name
        .get("sshd-session[")
        .or_else(|| by_name.get("sshd["))
        .map_or(0, HashSet::len)
}

// MARK: check builders

pub fn firewall_check(on: Option<bool>) -> SecurityCheck {
    let (status, detail) = match on {
        Some(true) => (Status::Ok, "オン：許可していない着信接続を遮断します"),
        Some(false) => (
            Status::Warn,
            "オフ：待ち受けているすべてのポートに外部から接続できます",
        ),
        None => (Status::Info, "状態を取得できませんでした"),
    };
    SecurityCheck::new(
        "firewall",
        Group::Protection,
        "ファイアウォール",
        status,
        detail,
    )
    .advice_if(
        on == Some(false),
        "システム設定 > ネットワーク > ファイアウォール でオンにしてください。",
    )
    .url(FIREWALL_URL)
}

pub fn stealth_check(on: Option<bool>) -> SecurityCheck {
    let detail = if on == Some(true) {
        "オン：ping やポートスキャンに応答しません"
    } else {
        "オフ：ping やポートスキャンに応答します（ファイアウォールがオンの時のみ設定可能）"
    };
    SecurityCheck::new("stealth", Group::Protection, "ステルスモード", if on == Some(true) { Status::Ok } else { Status::Info }, detail)
        .advice_if(on != Some(true), "公共の Wi-Fi をよく使うなら、ファイアウォールのオプションでステルスモードをオンにすると見つかりにくくなります。")
        .url(FIREWALL_URL)
}

pub fn sip_check(on: Option<bool>) -> SecurityCheck {
    let (status, detail) = match on {
        Some(true) => (Status::Ok, "有効：システムファイルの書き換えを防いでいます"),
        Some(false) => (
            Status::Bad,
            "無効：システムファイルをマルウェアが書き換えられる状態です",
        ),
        None => (Status::Info, "状態を取得できませんでした"),
    };
    SecurityCheck::new(
        "sip",
        Group::Protection,
        "システム整合性保護 (SIP)",
        status,
        detail,
    )
    .advice_if(
        on == Some(false),
        "復旧モードで `csrutil enable` を実行して有効に戻してください。",
    )
}

pub fn gatekeeper_check(on: Option<bool>) -> SecurityCheck {
    let (status, detail) = match on {
        Some(true) => (Status::Ok, "有効：未確認のアプリの実行を止めます"),
        Some(false) => (Status::Bad, "無効：どんなアプリでも確認なしに実行できます"),
        None => (Status::Info, "状態を取得できませんでした"),
    };
    SecurityCheck::new(
        "gatekeeper",
        Group::Protection,
        "Gatekeeper",
        status,
        detail,
    )
    .advice_if(
        on == Some(false),
        "ターミナルで `sudo spctl --master-enable` を実行してください。",
    )
    .url(PRIVACY_URL)
}

pub fn filevault_check(on: Option<bool>) -> SecurityCheck {
    let (status, detail) = match on {
        Some(true) => (Status::Ok, "オン：盗難時にもデータを読まれません"),
        Some(false) => (Status::Warn, "オフ：Mac を持ち出されるとデータを読まれます"),
        None => (Status::Info, "状態を取得できませんでした"),
    };
    SecurityCheck::new(
        "filevault",
        Group::Protection,
        "FileVault（ディスク暗号化）",
        status,
        detail,
    )
    .url("x-apple.systempreferences:com.apple.settings.PrivacySecurity.extension?FileVault")
}

/// Third-party remote-control tools: (display name, lowercase fragments to look for).
pub const REMOTE_APPS: [(&str, &[&str]); 15] = [
    ("TeamViewer", &["teamviewer"]),
    ("AnyDesk", &["anydesk"]),
    ("Splashtop", &["splashtop"]),
    ("RustDesk", &["rustdesk"]),
    (
        "Chrome リモート デスクトップ",
        &["chrome remote desktop", "chromoting"],
    ),
    ("LogMeIn", &["logmein"]),
    (
        "ScreenConnect / ConnectWise",
        &["screenconnect", "connectwise"],
    ),
    ("RealVNC", &["vnc server", "realvnc"]),
    ("Parsec", &["parsec"]),
    ("Jump Desktop Connect", &["jump desktop connect"]),
    ("Remote Utilities", &["remote utilities"]),
    ("GoToMyPC", &["gotomypc"]),
    ("NoMachine", &["nomachine", "nxserver"]),
    ("Zoho Assist", &["zoho assist"]),
    ("Apple Remote Desktop", &["remote desktop.app"]),
];

fn remote_app_for(lowercase_name: &str) -> Option<&'static str> {
    REMOTE_APPS
        .iter()
        .find(|(_, m)| m.iter().any(|f| lowercase_name.contains(f)))
        .map(|(n, _)| *n)
}

/// Sharing services: (id, title, ports, risk when on, note).
const SERVICES: [(&str, &str, &[u16], Status, &str); 5] = [
    (
        "ssh",
        "リモートログイン (SSH)",
        &[22],
        Status::Warn,
        "パスワードや鍵を知る人が、ネットワーク越しにこの Mac のコマンドを実行できます。",
    ),
    (
        "screen",
        "画面共有 (VNC)",
        &[5900],
        Status::Warn,
        "ネットワーク越しにこの Mac の画面を見たり操作したりできます。",
    ),
    (
        "ard",
        "リモートマネジメント (ARD)",
        &[3283],
        Status::Warn,
        "管理ツールからこの Mac を遠隔操作・管理できます。",
    ),
    (
        "smb",
        "ファイル共有 (SMB/AFP)",
        &[445, 548],
        Status::Info,
        "共有フォルダにネットワーク越しにアクセスできます。",
    ),
    (
        "aevents",
        "リモート Apple イベント",
        &[3031],
        Status::Warn,
        "他の Mac からこの Mac の App を AppleScript で操作できます。",
    ),
];

/// Sharing-service checks from the exposed TCP listeners, plus the remote-control-app check.
/// `installed` are entries found in the application folders ("name（dir/entry）" already formatted
/// by [`find_installed_remote_apps`]); `running` are lowercase names of running apps and processes.
pub fn sharing_checks(
    listeners: &[Listener],
    installed: &[String],
    running: &HashSet<String>,
) -> Vec<SecurityCheck> {
    let ports: HashSet<u16> = listeners
        .iter()
        .filter(|l| l.is_tcp())
        .map(|l| l.port)
        .collect();
    let sharing_url = "x-apple.systempreferences:com.apple.Sharing-Settings.extension";
    let mut out = Vec::new();
    for (id, title, svc_ports, risk, note) in SERVICES {
        let open: Vec<String> = svc_ports
            .iter()
            .filter(|p| ports.contains(p))
            .map(u16::to_string)
            .collect();
        let on = !open.is_empty();
        let mut c = SecurityCheck::new(
            &format!("share-{id}"),
            Group::Sharing,
            title,
            if on { risk } else { Status::Ok },
            if on {
                format!("オン（ポート {} で待ち受け中）。{note}", open.join(", "))
            } else {
                "オフ".to_owned()
            },
        )
        .url(sharing_url);
        if on {
            c = c.advice("使っていなければ システム設定 > 一般 > 共有 でオフにしてください。使う場合は強いパスワードにし、着信は「接続・待ち受け」画面で確認できます。");
        }
        out.push(c);
    }
    let mut active: Vec<&str> = Vec::new();
    for (name, matches) in REMOTE_APPS {
        if running
            .iter()
            .any(|r| matches.iter().any(|m| r.contains(m)))
        {
            active.push(name);
        }
    }
    let (status, detail) = if !active.is_empty() {
        (
            Status::Warn,
            format!(
                "実行中: {}。外部からこの Mac を操作できる状態です。",
                active.join("、")
            ),
        )
    } else if installed.is_empty() {
        (Status::Ok, "見つかりませんでした".to_owned())
    } else {
        (
            Status::Info,
            "インストールされています（現在は実行していません）".to_owned(),
        )
    };
    out.push(
        SecurityCheck::new("remote-apps", Group::Sharing, "遠隔操作アプリ", status, detail)
            .advice_if(!installed.is_empty(), "自分で入れた覚えがなければ、サポート詐欺などで入れられた可能性があります。アンインストールしてください。")
            .items(installed.to_vec()),
    );
    out
}

pub fn proxy_check(proxies: Vec<String>) -> SecurityCheck {
    let none = proxies.is_empty();
    SecurityCheck::new(
        "proxy",
        Group::Tampering,
        "プロキシ設定",
        if none { Status::Ok } else { Status::Warn },
        if none { "使っていません" } else { "通信がプロキシを経由しています。設定した覚えがなければ、通信を盗み見られている可能性があります。" },
    )
    .advice_if(!none, "システム設定 > ネットワーク > 詳細 > プロキシ で確認してください。")
    .url("x-apple.systempreferences:com.apple.Network-Settings.extension")
    .items(proxies)
}

/// Well-known public DNS servers (not flagged).
pub fn known_dns(server: &str) -> Option<&'static str> {
    Some(match server {
        "1.1.1.1" | "1.0.0.1" => "Cloudflare",
        "8.8.8.8" | "8.8.4.4" => "Google",
        "9.9.9.9" => "Quad9",
        "100.100.100.100" => "Tailscale",
        "208.67.222.222" | "208.67.220.220" => "OpenDNS",
        _ => return None,
    })
}

pub fn dns_check(servers: &[String]) -> SecurityCheck {
    let unknown_public = servers
        .iter()
        .any(|s| AddressScope::of(s) == AddressScope::Internet && known_dns(s).is_none());
    SecurityCheck::new(
        "dns",
        Group::Tampering,
        "DNS サーバー",
        if unknown_public { Status::Info } else { Status::Ok },
        if unknown_public {
            "インターネット上の DNS サーバーを直接使っています。プロバイダーや自分で設定したものか確認してください。"
        } else {
            "ルーター・LAN または有名な DNS を使っています"
        },
    )
    .advice("DNS が勝手に変わると偽サイトに誘導されることがあります。変化はセキュリティログに記録されます。")
    .items(
        servers
            .iter()
            .map(|s| match known_dns(s) {
                Some(n) => format!("{s}（{n}）"),
                None => format!("{s}（{}）", AddressScope::of(s).label()),
            })
            .collect(),
    )
}

pub fn hosts_check(extra: Vec<String>) -> SecurityCheck {
    let none = extra.is_empty();
    SecurityCheck::new(
        "hosts",
        Group::Tampering,
        "hosts ファイル (/etc/hosts)",
        if none { Status::Ok } else { Status::Info },
        if none {
            "初期状態のままです".to_owned()
        } else {
            format!(
                "{} 件の追加があります。特定のサイトの行き先が書き換えられています。",
                extra.len()
            )
        },
    )
    .advice_if(
        !none,
        "自分や開発ツールが追加したものでなければ削除してください。",
    )
    .items(extra)
}

pub fn profiles_check(profiles: Vec<String>) -> SecurityCheck {
    let non_apple = profiles
        .iter()
        .filter(|p| !p.starts_with("com.apple."))
        .count();
    let (status, detail) = if profiles.is_empty() {
        (Status::Ok, "インストールされていません".to_owned())
    } else if non_apple == 0 {
        (
            Status::Info,
            "Apple のシステム用プロファイルのみです".to_owned(),
        )
    } else {
        (
            Status::Warn,
            format!(
                "{non_apple} 件の外部のプロファイルがあります。証明書・プロキシ・VPN を設定できるため、覚えがなければ削除してください。"
            ),
        )
    };
    SecurityCheck::new(
        "profiles",
        Group::Tampering,
        "構成プロファイル",
        status,
        detail,
    )
    .url("x-apple.systempreferences:com.apple.Profiles-Settings.extension")
    .items(profiles)
}

pub fn admins_check(admins: &[String], users: &[String]) -> SecurityCheck {
    SecurityCheck::new(
        "admins",
        Group::Accounts,
        "管理者アカウント",
        if admins.len() > 2 {
            Status::Info
        } else {
            Status::Ok
        },
        format!(
            "{} 人（ユーザーは全 {} 人）。見覚えのないアカウントがあれば乗っ取りの兆候です。",
            admins.len(),
            users.len()
        ),
    )
    .advice("増減はセキュリティログに「警告」として記録されます。")
    .url("x-apple.systempreferences:com.apple.Users-Groups-Settings.extension")
    .items(
        users
            .iter()
            .map(|u| {
                if admins.contains(u) {
                    format!("{u}（管理者）")
                } else {
                    u.clone()
                }
            })
            .collect(),
    )
}

pub fn ssh_keys_check(described: Vec<String>) -> SecurityCheck {
    let none = described.is_empty();
    SecurityCheck::new(
        "sshkeys",
        Group::Accounts,
        "SSH の許可鍵 (~/.ssh/authorized_keys)",
        if none { Status::Ok } else { Status::Info },
        if none { "登録されていません".to_owned() } else { format!("{} 個の鍵でパスワードなしにログインできます。すべて自分の機器の鍵か確認してください。", described.len()) },
    )
    .advice_if(!none, "知らない鍵があれば該当の行を削除してください。追加・削除はセキュリティログに記録されます。")
    .items(described)
}

pub fn launch_check(items: &[LaunchItem]) -> SecurityCheck {
    let suspicious: Vec<&LaunchItem> = items
        .iter()
        .filter(|i| {
            matches!(
                i.signing,
                SigningStatus::Unsigned | SigningStatus::Invalid | SigningStatus::AdHoc
            )
        })
        .collect();
    let missing = items
        .iter()
        .filter(|i| i.signing == SigningStatus::Unknown)
        .count();
    let mut detail = format!("Apple 以外の項目が {} 件。", items.len());
    if suspicious.is_empty() {
        detail += "すべて開発元の署名があります。";
    } else {
        detail += &format!(
            "{} 件は正式な署名がありません。マルウェアはここに登録して常駐します。",
            suspicious.len()
        );
    }
    if missing > 0 {
        detail += &format!("（{missing} 件は実行ファイルが見つからない・確認できません）");
    }
    SecurityCheck::new(
        "launch",
        Group::Persistence,
        "自動起動項目 (LaunchAgents / LaunchDaemons)",
        if suspicious.is_empty() {
            Status::Ok
        } else {
            Status::Warn
        },
        detail,
    )
    .advice_if(
        !suspicious.is_empty(),
        "下の一覧で署名のない項目を確認し、覚えがなければ plist と実行ファイルを削除してください。",
    )
    .url("x-apple.systempreferences:com.apple.LoginItems-Settings.extension")
    .items(
        suspicious
            .iter()
            .map(|i| {
                format!(
                    "{} — {}（{}）",
                    i.label,
                    i.signing.label(),
                    i.program.as_deref().unwrap_or(&i.plist)
                )
            })
            .collect(),
    )
}

pub fn login_check(records: &[LoginRecord]) -> SecurityCheck {
    let remote: Vec<&LoginRecord> = records.iter().filter(|r| r.is_remote()).collect();
    let mut hosts: Vec<&str> = remote.iter().filter_map(|r| r.host.as_deref()).collect();
    hosts.sort_unstable();
    hosts.dedup();
    let from_internet = hosts
        .iter()
        .any(|h| AddressScope::of(h) == AddressScope::Internet);
    let (status, detail) = if remote.is_empty() {
        (Status::Ok, "直近 100 件のログイン記録に、ネットワーク経由のものはありません（コマンドを実行するだけの SSH 接続はここに記録されません）".to_owned())
    } else {
        (
            if from_internet {
                Status::Bad
            } else {
                Status::Info
            },
            format!(
                "直近の記録に {} 件（接続元 {} か所）。自分の操作か確認してください。",
                remote.len(),
                hosts.len()
            ),
        )
    };
    SecurityCheck::new("logins", Group::Accounts, "ネットワーク経由のログイン", status, detail)
        .advice_if(from_internet, "インターネット上の IP からのログインがあります。心当たりがなければパスワードを変更し、リモートログインをオフにしてください。")
        .items(hosts.iter().map(|h| format!("{h}（{}）", AddressScope::of(h).label())).collect())
}

pub fn ssh_attempt_check(n: usize) -> SecurityCheck {
    let status = if n > 100 {
        Status::Warn
    } else if n > 0 {
        Status::Info
    } else {
        Status::Ok
    };
    let detail = if n == 0 {
        "接続はありませんでした".to_owned()
    } else {
        format!(
            "約 {n} 回の接続がありました（自分の接続も含みます）。{}",
            if n > 100 {
                "心当たりがなければ、パスワードの総当たり攻撃の可能性があります。"
            } else {
                "接続元は「接続・待ち受け」画面とセキュリティログで確認できます。"
            }
        )
    };
    SecurityCheck::new("ssh-attempts", Group::Accounts, "SSH への接続（過去24時間）", status, detail)
        .advice_if(n > 100, "リモートログインを使わないならオフにし、使うならパスワード認証を無効にして鍵認証のみにしてください。")
}

// MARK: baseline

/// What the last audit saw; persisted in `security-baseline.json`.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Baseline {
    /// `dns`, `proxy`, `hosts`, `profiles`, `admins`, `users`, `sshkeys` to a comma-joined value.
    pub state: BTreeMap<String, String>,
    /// Plist paths of the launch items seen; `None` before the first audit.
    pub launch_items: Option<Vec<String>>,
}

fn state_title(key: &str) -> &'static str {
    match key {
        "dns" => "DNS サーバーが変わりました",
        "proxy" => "プロキシ設定が変わりました",
        "admins" => "管理者アカウントが変わりました",
        "users" => "ユーザーアカウントが変わりました",
        "sshkeys" => "SSH の許可鍵 (authorized_keys) が変わりました",
        "hosts" => "hosts ファイルが変わりました",
        "profiles" => "構成プロファイルが変わりました",
        _ => "設定が変わりました",
    }
}

impl Baseline {
    /// Compares the new state with the stored one, returns the change events and stores the new state.
    /// The first audit (empty baseline) only learns.
    pub fn compare(
        &mut self,
        state: BTreeMap<String, String>,
        launch_items: &[LaunchItem],
    ) -> Vec<SecurityEvent> {
        let mut events = Vec::new();
        let first = self.state.is_empty();
        for (key, value) in state {
            if !first
                && let Some(old) = self.state.get(&key)
                && *old != value
            {
                let account = matches!(key.as_str(), "admins" | "users" | "sshkeys");
                let show = |v: &str| {
                    if v.is_empty() {
                        "なし".to_owned()
                    } else {
                        v.to_owned()
                    }
                };
                events.push(SecurityEvent::new(
                    if account {
                        EventKind::Account
                    } else {
                        EventKind::Setting
                    },
                    if account {
                        Severity::Critical
                    } else {
                        Severity::Warning
                    },
                    state_title(&key),
                    format!("変更前: {}\n変更後: {}", show(old), show(&value)),
                ));
            }
            self.state.insert(key, value);
        }
        if let Some(known) = &self.launch_items {
            let known: HashSet<&String> = known.iter().collect();
            for item in launch_items.iter().filter(|i| !known.contains(&i.plist)) {
                events.push(SecurityEvent::new(
                    EventKind::Persistence,
                    if item.signing.is_trustworthy() {
                        Severity::Warning
                    } else {
                        Severity::Critical
                    },
                    format!("自動起動項目が追加されました: {}", item.label),
                    format!(
                        "{}\n実行ファイル: {} · 署名: {}",
                        item.plist,
                        item.program.as_deref().unwrap_or("不明"),
                        item.signing.label()
                    ),
                ));
            }
        }
        let mut current: Vec<String> = launch_items.iter().map(|i| i.plist.clone()).collect();
        current.sort();
        self.launch_items = Some(current);
        events
    }
}

// MARK: I/O

fn home() -> String {
    std::env::var("HOME").unwrap_or_default()
}

fn run_stdout(program: &str, args: &[&str], secs: u64) -> Option<String> {
    cmd::run(program, args, Duration::from_secs(secs))
        .ok()
        .map(|o| {
            // Some of these tools (csrutil, fdesetup) answer on stderr when not root.
            if o.stdout.trim().is_empty() {
                o.stderr
            } else {
                o.stdout
            }
        })
}

/// Entries of the application folders that look like remote-control tools, as "name（dir/entry）".
pub fn find_installed_remote_apps() -> Vec<String> {
    let dirs = [
        "/Applications".to_owned(),
        format!("{}/Applications", home()),
        "/Library/Application Support".to_owned(),
    ];
    let mut installed = Vec::new();
    for dir in dirs {
        let Ok(rd) = std::fs::read_dir(&dir) else {
            continue;
        };
        let mut entries: Vec<String> = rd
            .filter_map(|e| e.ok()?.file_name().into_string().ok())
            .collect();
        entries.sort();
        for entry in entries {
            if let Some(name) = remote_app_for(&entry.to_lowercase()) {
                installed.push(format!("{name}（{dir}/{entry}）"));
            }
        }
    }
    installed
}

/// Lowercase names of everything running: `.app` bundle names, executable names, and the
/// listeners' process names.
pub fn running_names(listeners: &[Listener]) -> HashSet<String> {
    let mut set: HashSet<String> = listeners.iter().map(|l| l.process.to_lowercase()).collect();
    if let Some(out) = cmd::stdout("/bin/ps", &["-axo", "comm="], Duration::from_secs(5)) {
        for line in out.lines() {
            if let Some(app) = line.split('/').find(|c| c.ends_with(".app")) {
                set.insert(app.to_lowercase());
            }
            set.insert(process_display_name(Some(line), "").to_lowercase());
            if let Some(last) = line.rsplit('/').next() {
                set.insert(last.to_lowercase());
            }
        }
    }
    set
}

/// Lists non-Apple LaunchAgents / LaunchDaemons with their code signatures (worst first).
pub fn launch_items() -> Vec<LaunchItem> {
    let dirs = [
        ("/Library/LaunchDaemons".to_owned(), "システム (root)"),
        ("/Library/LaunchAgents".to_owned(), "全ユーザー"),
        (format!("{}/Library/LaunchAgents", home()), "このユーザー"),
    ];
    let mut items: Vec<LaunchItem> = Vec::new();
    for (dir, scope) in dirs {
        let Ok(rd) = std::fs::read_dir(&dir) else {
            continue;
        };
        let mut files: Vec<String> = rd
            .filter_map(|e| e.ok()?.file_name().into_string().ok())
            .filter(|f| f.ends_with(".plist"))
            .collect();
        files.sort();
        for file in files {
            let path = format!("{dir}/{file}");
            let (label, program) = read_launch_plist(&path);
            items.push(LaunchItem {
                label: label.unwrap_or_else(|| file.trim_end_matches(".plist").to_owned()),
                plist: path,
                program,
                signing: SigningStatus::Unknown,
                scope: scope.to_owned(),
            });
        }
    }
    let existing: Vec<(usize, String)> = items
        .iter()
        .enumerate()
        .filter_map(|(i, it)| {
            it.program
                .as_ref()
                .filter(|p| std::path::Path::new(p).exists())
                .map(|p| (i, p.clone()))
        })
        .collect();
    let statuses =
        signing::status_many(&existing.iter().map(|(_, p)| p.clone()).collect::<Vec<_>>());
    for ((i, _), s) in existing.iter().zip(statuses) {
        items[*i].signing = s;
    }
    items.sort_by(|a, b| (a.signing.rank(), &a.label).cmp(&(b.signing.rank(), &b.label)));
    items
}

/// (Label, first program argument) of a launchd plist (XML or binary).
pub fn read_launch_plist(path: &str) -> (Option<String>, Option<String>) {
    let Ok(plist::Value::Dictionary(dict)) = plist::Value::from_file(path) else {
        return (None, None);
    };
    let label = dict
        .get("Label")
        .and_then(|v| v.as_string())
        .map(str::to_owned);
    let program = dict
        .get("Program")
        .and_then(|v| v.as_string())
        .or_else(|| {
            dict.get("ProgramArguments")
                .and_then(|v| v.as_array())
                .and_then(|a| a.first())
                .and_then(|v| v.as_string())
        })
        .map(str::to_owned);
    (label, program)
}

/// Runs the checklist. Keeps the change-detection baseline.
#[derive(Debug)]
pub struct Auditor {
    baseline: Baseline,
}

impl Default for Auditor {
    fn default() -> Self {
        Self::new()
    }
}

impl Auditor {
    /// Loads the persisted baseline (`security-baseline.json`).
    pub fn new() -> Self {
        Auditor {
            baseline: store::load(BASELINE_FILE).unwrap_or_default(),
        }
    }

    /// Runs every check. `listeners` is the current listener list from
    /// [`ConnectionWatcher`](crate::connections::ConnectionWatcher) (pass `&[]` if unknown: the
    /// sharing checks then report everything as off). Blocking, typically 1 to 3 seconds; with
    /// SSH enabled the 24-hour `log show` query adds several seconds (up to 60 s timeout).
    pub fn run(&mut self, listeners: &[Listener]) -> AuditReport {
        let (protection, sharing, (tamper, tamper_state), (accounts, account_state), items, logins) =
            std::thread::scope(|s| {
                let protection = s.spawn(protection_checks);
                let sharing = s.spawn(|| {
                    let installed = find_installed_remote_apps();
                    sharing_checks(listeners, &installed, &running_names(listeners))
                });
                let tamper = s.spawn(tampering_checks);
                let accounts = s.spawn(account_checks);
                let items = s.spawn(launch_items);
                let logins = s.spawn(|| {
                    run_stdout("/usr/bin/last", &["-100"], 10)
                        .map(|o| parse_last(&o))
                        .unwrap_or_default()
                });
                let ssh = listeners
                    .iter()
                    .any(|l| l.port == 22 && l.is_tcp())
                    .then(|| s.spawn(ssh_attempt_check_live));
                let mut accounts = accounts.join().unwrap_or_default();
                if let Some(ssh) = ssh
                    && let Ok(c) = ssh.join()
                {
                    accounts.0.push(c);
                }
                (
                    protection.join().unwrap_or_default(),
                    sharing.join().unwrap_or_default(),
                    tamper.join().unwrap_or_default(),
                    accounts,
                    items.join().unwrap_or_default(),
                    logins.join().unwrap_or_default(),
                )
            });
        let mut checks = protection;
        checks.extend(sharing);
        checks.extend(tamper);
        checks.extend(accounts);
        checks.push(launch_check(&items));
        checks.push(login_check(&logins));

        let mut state = tamper_state;
        state.extend(account_state);
        let before = self.baseline.clone();
        let new_events = self.baseline.compare(state, &items);
        if self.baseline != before {
            let _ = store::save(BASELINE_FILE, &self.baseline);
        }
        AuditReport {
            checks,
            logins,
            launch_items: items,
            new_events,
            finished_at: store::now(),
        }
    }
}

fn protection_checks() -> Vec<SecurityCheck> {
    let fw = "/usr/libexec/ApplicationFirewall/socketfilterfw";
    std::thread::scope(|s| {
        let state = s.spawn(|| run_stdout(fw, &["--getglobalstate"], 5));
        let stealth = s.spawn(|| run_stdout(fw, &["--getstealthmode"], 5));
        let sip = s.spawn(|| run_stdout("/usr/bin/csrutil", &["status"], 5));
        let gk = s.spawn(|| run_stdout("/usr/sbin/spctl", &["--status"], 5));
        let fv = s.spawn(|| run_stdout("/usr/bin/fdesetup", &["status"], 5));
        let get = |h: std::thread::ScopedJoinHandle<'_, Option<String>>| h.join().ok().flatten();
        vec![
            firewall_check(get(state).map(|o| parse_firewall(&o))),
            stealth_check(get(stealth).map(|o| parse_stealth(&o))),
            sip_check(get(sip).map(|o| parse_sip(&o))),
            gatekeeper_check(get(gk).map(|o| parse_gatekeeper(&o))),
            filevault_check(get(fv).map(|o| parse_filevault(&o))),
        ]
    })
}

fn tampering_checks() -> (Vec<SecurityCheck>, BTreeMap<String, String>) {
    let (proxy_out, dns_out, profiles_out) = std::thread::scope(|s| {
        let p = s.spawn(|| run_stdout("/usr/sbin/scutil", &["--proxy"], 5));
        let d = s.spawn(|| run_stdout("/usr/sbin/scutil", &["--dns"], 5));
        let f = s.spawn(|| run_stdout("/usr/bin/profiles", &["list"], 10));
        (
            p.join().ok().flatten(),
            d.join().ok().flatten(),
            f.join().ok().flatten(),
        )
    });
    let proxies = proxy_out.map(|o| parse_proxies(&o)).unwrap_or_default();
    let servers = dns_out.map(|o| parse_dns_servers(&o)).unwrap_or_default();
    let hosts = parse_hosts_extras(&std::fs::read_to_string("/etc/hosts").unwrap_or_default());
    let profiles = profiles_out.map(|o| parse_profiles(&o)).unwrap_or_default();

    let sorted_join = |v: &[String]| {
        let mut v = v.to_vec();
        v.sort();
        v.join(", ")
    };
    let mut state = BTreeMap::new();
    state.insert("proxy".to_owned(), proxies.join(", "));
    state.insert("dns".to_owned(), sorted_join(&servers));
    state.insert("hosts".to_owned(), hosts.join(", "));
    state.insert("profiles".to_owned(), sorted_join(&profiles));
    (
        vec![
            proxy_check(proxies),
            dns_check(&servers),
            hosts_check(hosts),
            profiles_check(profiles),
        ],
        state,
    )
}

fn account_checks() -> (Vec<SecurityCheck>, BTreeMap<String, String>) {
    let (admin_out, users_out) = std::thread::scope(|s| {
        let a = s.spawn(|| {
            run_stdout(
                "/usr/bin/dscl",
                &[".", "read", "/Groups/admin", "GroupMembership"],
                5,
            )
        });
        let u = s.spawn(|| run_stdout("/usr/bin/dscl", &[".", "list", "/Users", "UniqueID"], 5));
        (a.join().ok().flatten(), u.join().ok().flatten())
    });
    let admins = admin_out.map(|o| parse_admins(&o)).unwrap_or_default();
    let users = users_out.map(|o| parse_users(&o)).unwrap_or_default();
    let keys = describe_authorized_keys(
        &std::fs::read_to_string(format!("{}/.ssh/authorized_keys", home())).unwrap_or_default(),
    );
    let sorted_join = |v: &[String]| {
        let mut v = v.to_vec();
        v.sort();
        v.join(", ")
    };
    let mut state = BTreeMap::new();
    state.insert("admins".to_owned(), sorted_join(&admins));
    state.insert("users".to_owned(), sorted_join(&users));
    state.insert("sshkeys".to_owned(), sorted_join(&keys));
    (
        vec![admins_check(&admins, &users), ssh_keys_check(keys)],
        state,
    )
}

fn ssh_attempt_check_live() -> SecurityCheck {
    let out = run_stdout(
        "/usr/bin/log",
        &[
            "show",
            "--last",
            "24h",
            "--style",
            "compact",
            "--predicate",
            "process == \"sshd\" OR process == \"sshd-session\"",
        ],
        60,
    )
    .unwrap_or_default();
    ssh_attempt_check(count_sshd_connections(&out))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn listener(port: u16, proto: &str, process: &str) -> Listener {
        Listener {
            proto: proto.into(),
            address: "*".into(),
            port,
            process: process.into(),
            pid: 1,
            signing: SigningStatus::Apple,
            path: None,
        }
    }

    #[test]
    fn parses_protection_states() {
        // Real output on macOS 27.
        assert!(!parse_firewall("Firewall is disabled. (State = 0)\n"));
        assert!(parse_firewall("Firewall is enabled. (State = 1)\n"));
        assert!(!parse_stealth("Firewall stealth mode is off\n"));
        assert!(parse_stealth("Firewall stealth mode is on\n"));
        assert!(parse_sip("System Integrity Protection status: enabled.\n"));
        assert!(!parse_sip(
            "System Integrity Protection status: disabled.\n"
        ));
        assert!(parse_gatekeeper("assessments enabled\n"));
        assert!(!parse_gatekeeper("assessments disabled\n"));
        assert!(parse_filevault("FileVault is On.\n"));
        assert!(!parse_filevault("FileVault is Off.\n"));
    }

    #[test]
    fn protection_checks_have_the_swift_severities() {
        assert_eq!(firewall_check(Some(false)).status, Status::Warn);
        assert!(firewall_check(Some(false)).advice.is_some());
        assert_eq!(firewall_check(None).status, Status::Info);
        assert_eq!(stealth_check(Some(false)).status, Status::Info);
        assert_eq!(sip_check(Some(false)).status, Status::Bad);
        assert_eq!(gatekeeper_check(Some(false)).status, Status::Bad);
        assert_eq!(filevault_check(Some(false)).status, Status::Warn);
        assert_eq!(filevault_check(Some(true)).status, Status::Ok);
    }

    #[test]
    fn parses_proxies() {
        let off = "<dictionary> {\n  ExceptionsList : <array> {\n    0 : *.local\n    1 : 169.254/16\n  }\n  ExcludeSimpleHostnames : 0\n  FTPPassive : 1\n  HTTPEnable : 0\n  HTTPSEnable : 0\n}\n";
        assert!(parse_proxies(off).is_empty());
        let on = "<dictionary> {\n  HTTPEnable : 1\n  HTTPPort : 8080\n  HTTPProxy : 192.0.2.10\n  SOCKSEnable : 1\n  SOCKSPort : 1080\n  SOCKSProxy : 192.0.2.11\n  ProxyAutoConfigEnable : 1\n  ProxyAutoConfigURLString : http://pac.example.test/proxy.pac\n}\n";
        assert_eq!(
            parse_proxies(on),
            [
                "HTTP: 192.0.2.10:8080",
                "SOCKS: 192.0.2.11:1080",
                "自動設定 (PAC): http://pac.example.test/proxy.pac"
            ]
        );
        assert_eq!(proxy_check(parse_proxies(on)).status, Status::Warn);
        assert_eq!(proxy_check(vec![]).status, Status::Ok);
    }

    #[test]
    fn parses_dns() {
        let out = "DNS configuration\n\nresolver #1\n  search domain[0] : example.ts.net\n  nameserver[0] : 100.100.100.100\n  nameserver[1] : fd7a:115c:a1e0::53\n  if_index : 27 (utun4)\n\nresolver #2\n  nameserver[0] : 2001:db8::1\n  nameserver[1] : 192.168.1.1\n  nameserver[2] : 192.168.1.1\n\nresolver #3\n  nameserver[0] : 203.0.113.53\n";
        let servers = parse_dns_servers(out);
        assert_eq!(
            servers,
            [
                "100.100.100.100",
                "fd7a:115c:a1e0::53",
                "2001:db8::1",
                "192.168.1.1",
                "203.0.113.53"
            ]
        );
        let c = dns_check(&servers);
        assert_eq!(c.status, Status::Info);
        assert_eq!(c.items[0], "100.100.100.100（Tailscale）");
        assert_eq!(c.items[3], "192.168.1.1（LAN / VPN）");
        assert_eq!(
            dns_check(&["192.168.1.1".into(), "8.8.8.8".into()]).status,
            Status::Ok
        );
    }

    #[test]
    fn parses_hosts() {
        let hosts = "##\n# Host Database\n##\n127.0.0.1\tlocalhost\n255.255.255.255\tbroadcasthost\n::1             localhost\n\n192.0.2.7   tracker.example.test   # blocked\n";
        assert_eq!(
            parse_hosts_extras(hosts),
            ["192.0.2.7 tracker.example.test # blocked"]
        );
        assert_eq!(hosts_check(vec![]).status, Status::Ok);
        assert_eq!(hosts_check(parse_hosts_extras(hosts)).status, Status::Info);
    }

    #[test]
    fn parses_profiles() {
        let out = "ape[1] attribute: profileIdentifier: com.apple.ManagedSettings.macOS.00000000-0000-0000-0000-000000000000\nThere are 1 user configuration profiles installed for 'user'\n";
        let p = parse_profiles(out);
        assert_eq!(
            p,
            ["com.apple.ManagedSettings.macOS.00000000-0000-0000-0000-000000000000"]
        );
        assert_eq!(profiles_check(p).status, Status::Info);
        assert_eq!(
            profiles_check(vec!["com.example.mdm".into()]).status,
            Status::Warn
        );
        assert_eq!(profiles_check(vec![]).status, Status::Ok);
        assert!(parse_profiles("There are no configuration profiles installed\n").is_empty());
    }

    #[test]
    fn parses_accounts() {
        assert_eq!(parse_admins("GroupMembership: root user\n"), ["user"]);
        let users = "_xserverdocs             251\nuser                      501\ndaemon                   1\nnobody                   -2\nroot                     0\nguest                    502\n";
        assert_eq!(parse_users(users), ["user", "guest"]);
        let c = admins_check(&["user".into()], &parse_users(users));
        assert_eq!(c.status, Status::Ok);
        assert_eq!(c.items, ["user（管理者）", "guest"]);
        assert_eq!(
            admins_check(&["a".into(), "b".into(), "c".into()], &[]).status,
            Status::Info
        );
    }

    #[test]
    fn describes_ssh_keys() {
        let text = "# comment\n\nssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIExampleKeyMaterial0123 user@laptop\ncommand=\"x\" ecdsa-sha2-nistp256 AAAAE2VjZHNhABCDEFGHIJKLMNOP\nsomething strange that is quite long indeed, more than forty characters\n";
        let d = describe_authorized_keys(text);
        assert_eq!(d[0], "ssh-ed25519 …Material0123  user@laptop");
        assert_eq!(d[1], "ecdsa-sha2-nistp256 …EFGHIJKLMNOP  （コメントなし）");
        assert_eq!(d[2].chars().count(), 40);
        assert_eq!(ssh_keys_check(vec![]).status, Status::Ok);
        assert_eq!(ssh_keys_check(d).status, Status::Info);
    }

    #[test]
    fn parses_last() {
        let out = "user       ttys008                         Sun Dec 13 00:42   still logged in\nuser       ttys010                         Tue Dec  8 11:29 - 11:29  (00:00)\nadmin      ttys003  203.0.113.5            Wed Dec  9 21:13   still logged in\nreboot time                                Mon Dec  7 23:40\n\nwtmp begins Mon Dec  7 23:40\n";
        let r = parse_last(out);
        assert_eq!(r.len(), 3);
        assert_eq!(
            r[0],
            LoginRecord {
                user: "user".into(),
                terminal: "ttys008".into(),
                host: None,
                when: "Sun Dec 13 00:42".into(),
                duration: "still logged in".into()
            }
        );
        assert_eq!(r[1].duration, "- 11:29 (00:00)");
        assert_eq!(r[2].host.as_deref(), Some("203.0.113.5"));
        assert_eq!(login_check(&r).status, Status::Bad);
        assert_eq!(login_check(&r[..2]).status, Status::Ok);
        let lan = parse_last("admin ttys003 192.168.1.5 Wed Dec 9 21:13 still logged in\n");
        assert_eq!(login_check(&lan).status, Status::Info);
    }

    #[test]
    fn counts_ssh_connections() {
        // Real `log show --style compact` lines; one pid logs many lines, and sshd[pid] precedes sshd-session[pid].
        let log = "Timestamp               Ty Process[PID:TID]\n2026-12-12 03:32:48.982 E  sshd[46333:5b3992] [com.apple.network.libinfo:si_destination_compare] send failed\n2026-12-12 03:32:48.985 A  sshd[46333:5b3992] (libsystem_info.dylib) Retrieve User by Name\n2026-12-12 03:32:48.993 E  sshd-session[46333:5b3998] [x] failed\n2026-12-12 04:00:00.000 E  sshd-session[46400:5b3998] [x] failed\n";
        assert_eq!(count_sshd_connections(log), 2);
        assert_eq!(count_sshd_connections("x sshd[7]: a\nx sshd[8]: b\n"), 2);
        assert_eq!(count_sshd_connections(""), 0);
        assert_eq!(ssh_attempt_check(0).status, Status::Ok);
        assert_eq!(ssh_attempt_check(3).status, Status::Info);
        assert_eq!(ssh_attempt_check(101).status, Status::Warn);
    }

    #[test]
    fn sharing_follows_the_listeners() {
        let listeners = vec![
            listener(22, "tcp4", "sshd"),
            listener(22, "tcp6", "sshd"),
            listener(5900, "udp4", "x"),
            listener(445, "tcp4", "smbd"),
        ];
        let checks = sharing_checks(&listeners, &[], &HashSet::new());
        let by = |id: &str| checks.iter().find(|c| c.id == id).unwrap();
        assert_eq!(by("share-ssh").status, Status::Warn);
        assert!(
            by("share-ssh")
                .detail
                .starts_with("オン（ポート 22 で待ち受け中）。")
        );
        assert_eq!(by("share-screen").status, Status::Ok, "UDP does not count");
        assert_eq!(by("share-screen").detail, "オフ");
        assert_eq!(by("share-smb").status, Status::Info);
        assert_eq!(by("remote-apps").status, Status::Ok);
    }

    #[test]
    fn detects_remote_apps() {
        let installed = vec!["AnyDesk（/Applications/AnyDesk.app）".to_owned()];
        let running: HashSet<String> = ["anydesk.app".to_owned(), "finder".to_owned()].into();
        let c = sharing_checks(&[], &installed, &running).pop().unwrap();
        assert_eq!(c.status, Status::Warn);
        assert!(c.detail.starts_with("実行中: AnyDesk"));
        let c = sharing_checks(&[], &installed, &HashSet::new())
            .pop()
            .unwrap();
        assert_eq!(c.status, Status::Info);
        assert_eq!(c.items, installed);
        assert_eq!(remote_app_for("rustdesk.app"), Some("RustDesk"));
        assert_eq!(remote_app_for("safari.app"), None);
    }

    fn item(label: &str, signing: SigningStatus) -> LaunchItem {
        LaunchItem {
            label: label.into(),
            plist: format!("/Library/LaunchAgents/{label}.plist"),
            program: Some(format!("/opt/{label}")),
            signing,
            scope: "全ユーザー".into(),
        }
    }

    #[test]
    fn launch_check_flags_unsigned() {
        let ok = vec![
            item("a", SigningStatus::Apple),
            item("b", SigningStatus::Unknown),
        ];
        let c = launch_check(&ok);
        assert_eq!(c.status, Status::Ok);
        assert!(
            c.detail
                .contains("すべて開発元の署名があります。（1 件は実行ファイルが見つからない")
        );
        let bad = vec![item("evil", SigningStatus::Unsigned)];
        let c = launch_check(&bad);
        assert_eq!(c.status, Status::Warn);
        assert_eq!(c.items, ["evil — 署名なし（/opt/evil）"]);
    }

    #[test]
    fn scores() {
        let mk = |s| SecurityCheck::new("x", Group::Protection, "x", s, "");
        assert_eq!(score(&[]), 0);
        assert_eq!(score(&[mk(Status::Ok), mk(Status::Info)]), 100);
        assert_eq!(
            score(&[mk(Status::Bad), mk(Status::Warn), mk(Status::Warn)]),
            75
        );
        assert_eq!(score(&vec![mk(Status::Bad); 10]), 0);
        let report = AuditReport {
            checks: vec![mk(Status::Bad), mk(Status::Info)],
            logins: vec![],
            launch_items: vec![],
            new_events: vec![],
            finished_at: 0.0,
        };
        assert_eq!((report.score(), report.problem_count()), (85, 1));
    }

    fn state(pairs: &[(&str, &str)]) -> BTreeMap<String, String> {
        pairs
            .iter()
            .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
            .collect()
    }

    #[test]
    fn baseline_detects_changes() {
        let mut b = Baseline::default();
        let items = vec![item("a", SigningStatus::Apple)];
        assert!(
            b.compare(state(&[("dns", "192.0.2.1"), ("admins", "user")]), &items)
                .is_empty(),
            "first run only learns"
        );
        assert!(
            b.compare(state(&[("dns", "192.0.2.1"), ("admins", "user")]), &items)
                .is_empty()
        );
        let events = b.compare(
            state(&[("dns", "203.0.113.1"), ("admins", "user, mallory")]),
            &items,
        );
        assert_eq!(events.len(), 2);
        let dns = events
            .iter()
            .find(|e| e.title == "DNS サーバーが変わりました")
            .unwrap();
        assert_eq!(
            (dns.kind, dns.severity),
            (EventKind::Setting, Severity::Warning)
        );
        assert_eq!(dns.detail, "変更前: 192.0.2.1\n変更後: 203.0.113.1");
        let admins = events
            .iter()
            .find(|e| e.title == "管理者アカウントが変わりました")
            .unwrap();
        assert_eq!(
            (admins.kind, admins.severity),
            (EventKind::Account, Severity::Critical)
        );
        // Emptied value reads "なし".
        let events = b.compare(state(&[("dns", ""), ("admins", "user, mallory")]), &items);
        assert!(events[0].detail.ends_with("変更後: なし"));
    }

    #[test]
    fn baseline_detects_new_launch_items() {
        let mut b = Baseline::default();
        let mut items = vec![item("a", SigningStatus::Apple)];
        b.compare(state(&[("dns", "x")]), &items);
        items.push(item("evil", SigningStatus::Unsigned));
        items.push(item(
            "vendor",
            SigningStatus::Developer {
                team: None,
                name: Some("Vendor".into()),
            },
        ));
        let events = b.compare(state(&[("dns", "x")]), &items);
        assert_eq!(events.len(), 2);
        assert_eq!(events[0].title, "自動起動項目が追加されました: evil");
        assert_eq!(events[0].severity, Severity::Critical);
        assert_eq!(
            events[0].detail,
            "/Library/LaunchAgents/evil.plist\n実行ファイル: /opt/evil · 署名: 署名なし"
        );
        assert_eq!(events[1].severity, Severity::Warning);
        assert!(b.compare(state(&[("dns", "x")]), &items).is_empty());
    }

    #[test]
    fn reads_launch_plists() {
        let dir = std::env::temp_dir().join(format!("n4n-plist-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("com.example.agent.plist");
        std::fs::write(
            &path,
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?><!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\"><plist version=\"1.0\"><dict><key>Label</key><string>com.example.agent</string><key>ProgramArguments</key><array><string>/opt/example/agent</string><string>--run</string></array></dict></plist>",
        )
        .unwrap();
        let (label, program) = read_launch_plist(path.to_str().unwrap());
        assert_eq!(label.as_deref(), Some("com.example.agent"));
        assert_eq!(program.as_deref(), Some("/opt/example/agent"));
        assert_eq!(read_launch_plist("/nonexistent.plist"), (None, None));
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    #[ignore = "runs the real audit (several system commands)"]
    fn live_audit() {
        crate::testutil::with_temp_store("live-audit", || {
            let started = std::time::Instant::now();
            let mut auditor = Auditor::new();
            let report = auditor.run(&[]);
            println!("audit took {:?}", started.elapsed());
            for c in &report.checks {
                println!(
                    "[{}] {}: {} -- {}",
                    c.status.label(),
                    c.id,
                    c.title,
                    c.detail
                );
                for i in c.items.iter().take(3) {
                    println!("      {i}");
                }
            }
            println!(
                "score {} problems {} logins {} launch items {}",
                report.score(),
                report.problem_count(),
                report.logins.len(),
                report.launch_items.len()
            );
            assert!(report.checks.len() >= 15);
            assert!(
                report
                    .checks
                    .iter()
                    .any(|c| c.id == "sip" && c.status != Status::Info)
            );
            assert!(
                auditor.run(&[]).new_events.is_empty(),
                "a second run sees no changes"
            );
        });
    }
}
