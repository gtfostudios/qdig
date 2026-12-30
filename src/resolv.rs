//! Cross-platform system DNS resolver discovery (zero `unsafe`).

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV6};
use std::sync::OnceLock;

use crate::cli::IpVersion;

/// Parsed nameserver entry preserving optional IPv6 zone identifier (e.g. `%eth0`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Nameserver {
    pub ip: IpAddr,
    pub zone: Option<String>,
}

impl Nameserver {
    /// Converts this entry into a routable `SocketAddr` for `port`.
    ///
    /// Returns `None` if an IPv6 `%zone` cannot be resolved to a numeric `scope_id`,
    /// preventing silent stripping into an unroutable bare link-local address.
    #[must_use]
    pub fn to_socket_addr(&self, port: u16) -> Option<SocketAddr> {
        match (&self.ip, &self.zone) {
            (IpAddr::V4(v4), _) => Some(SocketAddr::new(IpAddr::V4(*v4), port)),
            (IpAddr::V6(v6), None) => Some(SocketAddr::new(IpAddr::V6(*v6), port)),
            (IpAddr::V6(v6), Some(zone)) => {
                let scope_id = resolve_zone_id(zone)?;
                Some(SocketAddr::V6(SocketAddrV6::new(*v6, port, 0, scope_id)))
            }
        }
    }

    /// Human-readable server label including `%zone` when present.
    #[must_use]
    pub fn display_label(&self) -> String {
        match &self.zone {
            Some(z) => format!("{}%{z}", self.ip),
            None => self.ip.to_string(),
        }
    }
}

/// Full parsed resolver configuration (`/etc/resolv.conf` or platform defaults).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolverConfig {
    pub nameservers: Vec<Nameserver>,
    pub search: Vec<String>,
    pub ndots: u8,
    pub timeout_secs: Option<u64>,
    pub attempts: Option<u32>,
    pub use_vc: bool,
    pub warnings: Vec<String>,
}

impl Default for ResolverConfig {
    fn default() -> Self {
        Self {
            nameservers: Vec::new(),
            search: Vec::new(),
            ndots: 1,
            timeout_secs: None,
            attempts: None,
            use_vc: false,
            warnings: Vec::new(),
        }
    }
}

/// Resolves an IPv6 zone identifier to a numeric interface scope ID with zero `unsafe`.
#[must_use]
pub fn resolve_zone_id(zone: &str) -> Option<u32> {
    if let Ok(id) = zone.parse::<u32>() {
        return Some(id);
    }
    #[cfg(target_os = "linux")]
    {
        if zone
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_' || b == b'.')
            && !zone.is_empty()
            && !zone.contains("..")
        {
            let path = format!("/sys/class/net/{zone}/ifindex");
            if let Ok(txt) = std::fs::read_to_string(path) {
                if let Ok(id) = txt.trim().parse::<u32>() {
                    return Some(id);
                }
            }
        }
    }
    None
}

/// Loads full platform resolver configuration.
#[must_use]
pub fn system_resolver_config() -> ResolverConfig {
    #[cfg(unix)]
    {
        let Ok(content) = std::fs::read_to_string("/etc/resolv.conf") else {
            return ResolverConfig::default();
        };
        parse_resolv_conf_full(&content)
    }
    #[cfg(windows)]
    {
        ResolverConfig {
            nameservers: discover_windows_nameservers(),
            ..ResolverConfig::default()
        }
    }
    #[cfg(not(any(unix, windows)))]
    {
        ResolverConfig::default()
    }
}

/// Discovers configured system nameservers filtered by `ip_version`.
#[must_use]
pub fn system_nameservers(ip_version: IpVersion) -> Vec<IpAddr> {
    let cfg = system_resolver_config();
    let mut found: Vec<IpAddr> = cfg
        .nameservers
        .into_iter()
        .filter(|ns| ns.zone.is_none())
        .map(|ns| ns.ip)
        .filter(|ip| match ip_version {
            IpVersion::Any => true,
            IpVersion::V4 => ip.is_ipv4(),
            IpVersion::V6 => ip.is_ipv6(),
        })
        .collect();
    if found.is_empty() {
        found = fallback_nameservers(ip_version);
    }
    found
}

static CACHED_RESOLVER_CONFIG: OnceLock<ResolverConfig> = OnceLock::new();

/// Returns process-cached platform resolver configuration so `-f` batch files avoid
/// re-reading `/etc/resolv.conf` (or re-spawning PowerShell on Windows) on every query.
#[must_use]
pub fn system_resolver_config_cached() -> &'static ResolverConfig {
    CACHED_RESOLVER_CONFIG.get_or_init(system_resolver_config)
}

/// Discovers configured system nameservers preserving IPv6 zone IDs and emitting warnings
/// for scoped addresses whose zone cannot be resolved.
#[must_use]
pub fn system_socket_addrs(
    ip_version: IpVersion,
    port: u16,
) -> (Vec<(SocketAddr, String)>, Vec<String>) {
    let cfg = system_resolver_config_cached();
    let mut out = Vec::new();
    let mut warnings = cfg.warnings.clone();
    for ns in &cfg.nameservers {
        let family_ok = match ip_version {
            IpVersion::Any => true,
            IpVersion::V4 => ns.ip.is_ipv4(),
            IpVersion::V6 => ns.ip.is_ipv6(),
        };
        if !family_ok {
            continue;
        }
        match ns.to_socket_addr(port) {
            Some(sa) => out.push((sa, ns.display_label())),
            None => warnings.push(format!(
                "skipping scoped nameserver '{}': could not resolve zone ID without OS interface lookup",
                ns.display_label()
            )),
        }
    }
    if out.is_empty() {
        for ip in fallback_nameservers(ip_version) {
            out.push((SocketAddr::new(ip, port), ip.to_string()));
        }
    }
    (out, warnings)
}

fn fallback_nameservers(ip_version: IpVersion) -> Vec<IpAddr> {
    match ip_version {
        IpVersion::V6 => vec![IpAddr::V6(Ipv6Addr::LOCALHOST)],
        IpVersion::Any | IpVersion::V4 => {
            #[cfg(windows)]
            {
                vec![IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1))]
            }
            #[cfg(not(windows))]
            {
                vec![IpAddr::V4(Ipv4Addr::LOCALHOST)]
            }
        }
    }
}

/// Parses `/etc/resolv.conf` returning routable non-scoped IP addresses.
///
/// Scoped IPv6 addresses (`fe80::1%eth0`) are NOT silently stripped into bare `fe80::1`;
/// use [`parse_resolv_conf_full`] to preserve zone identifiers.
#[must_use]
pub fn parse_resolv_conf(content: &str) -> Vec<IpAddr> {
    parse_resolv_conf_full(content)
        .nameservers
        .into_iter()
        .filter(|ns| ns.zone.is_none())
        .map(|ns| ns.ip)
        .collect()
}

/// Parses `/etc/resolv.conf` including `nameserver`, `search`, `domain`, and `options`.
#[must_use]
pub fn parse_resolv_conf_full(content: &str) -> ResolverConfig {
    let mut cfg = ResolverConfig::default();
    for line in content.lines() {
        let stripped = line.split(['#', ';']).next().unwrap_or("").trim();
        if stripped.is_empty() {
            continue;
        }
        let mut parts = stripped.split_ascii_whitespace();
        let Some(keyword) = parts.next() else {
            continue;
        };
        match keyword {
            "nameserver" => {
                if let Some(addr_s) = parts.next() {
                    if let Some(ns) = parse_nameserver_token(addr_s) {
                        cfg.nameservers.push(ns);
                    }
                }
            }
            "search" => {
                // Per resolv.conf(5), the last `search` or `domain` directive wins.
                let list: Vec<String> = parts
                    .take(6)
                    .map(|d| d.trim_end_matches('.').to_string())
                    .filter(|d| !d.is_empty())
                    .collect();
                if !list.is_empty() {
                    cfg.search = list;
                }
            }
            "domain" => {
                if let Some(dom) = parts.next() {
                    let clean = dom.trim_end_matches('.');
                    if !clean.is_empty() {
                        cfg.search = vec![clean.to_string()];
                    }
                }
            }
            "options" => {
                for opt in parts {
                    if let Some(v) = opt.strip_prefix("ndots:") {
                        if let Ok(n) = v.parse::<u8>() {
                            cfg.ndots = n.min(15);
                        }
                    } else if let Some(v) = opt.strip_prefix("timeout:") {
                        if let Ok(n) = v.parse::<u64>() {
                            cfg.timeout_secs = Some(n.clamp(1, 30));
                        }
                    } else if let Some(v) = opt.strip_prefix("attempts:") {
                        if let Ok(n) = v.parse::<u32>() {
                            cfg.attempts = Some(n.clamp(1, 5));
                        }
                    } else if opt == "use-vc" || opt == "tcp" {
                        cfg.use_vc = true;
                    }
                }
            }
            _ => {}
        }
    }
    cfg
}

fn parse_nameserver_token(raw: &str) -> Option<Nameserver> {
    if let Some((addr_s, zone_s)) = raw.split_once('%') {
        let ip = addr_s.parse::<Ipv6Addr>().ok()?;
        let zone = zone_s.trim();
        if zone.is_empty() {
            return None;
        }
        Some(Nameserver {
            ip: IpAddr::V6(ip),
            zone: Some(zone.to_string()),
        })
    } else {
        let ip = raw.parse::<IpAddr>().ok()?;
        Some(Nameserver { ip, zone: None })
    }
}

/// Parses PowerShell `Get-DnsClientServerAddress` plain line output into nameservers.
#[must_use]
pub fn parse_ps_dns_output(text: &str) -> Vec<Nameserver> {
    let mut out = Vec::new();
    for line in text.lines() {
        let tok = line.trim();
        if tok.is_empty() {
            continue;
        }
        if let Some(ns) = parse_nameserver_token(tok) {
            if !out.contains(&ns) {
                out.push(ns);
            }
        }
    }
    out
}

/// Parses `netsh interface ip/ipv6 show dnsservers` output (locale-independent IP scan).
#[must_use]
pub fn parse_netsh_dns_output(text: &str) -> Vec<Nameserver> {
    let mut out = Vec::new();
    for line in text.lines() {
        for tok in line.split_ascii_whitespace() {
            let trimmed = tok.trim_matches(|c: char| matches!(c, '(' | ')' | ',' | ';'));
            if let Some(ns) = parse_nameserver_token(trimmed) {
                if !out.contains(&ns) {
                    out.push(ns);
                }
            }
        }
    }
    out
}

/// Parses Windows `reg query ...\Tcpip\Parameters\Interfaces /s /v NameServer` output.
#[must_use]
pub fn parse_reg_dns_output(text: &str) -> Vec<Nameserver> {
    let mut out = Vec::new();
    for line in text.lines() {
        let trimmed = line.trim();
        if !trimmed.contains("REG_SZ") {
            continue;
        }
        if let Some((_, rhs)) = trimmed.split_once("REG_SZ") {
            for tok in rhs.split([',', ' ', ';', '\t']) {
                let cand = tok.trim();
                if cand.is_empty() {
                    continue;
                }
                if let Some(ns) = parse_nameserver_token(cand) {
                    if !out.contains(&ns) {
                        out.push(ns);
                    }
                }
            }
        }
    }
    out
}

/// Parses Windows `ipconfig /all` output as a final fallback.
#[must_use]
pub fn parse_ipconfig_dns_output(text: &str) -> Vec<Nameserver> {
    let mut servers = Vec::new();
    let mut in_dns = false;
    for line in text.lines() {
        let trimmed = line.trim();
        // Check continuation IP (including IPv6 which contains ':') before splitting on ':'.
        if in_dns {
            if trimmed.is_empty() {
                in_dns = false;
                continue;
            }
            if let Some(ns) = parse_nameserver_token(trimmed) {
                if !servers.contains(&ns) {
                    servers.push(ns);
                }
                continue;
            }
        }
        if let Some((left, right)) = line.split_once(':') {
            if left.to_ascii_lowercase().contains("dns servers") {
                in_dns = true;
                if let Some(ns) = parse_nameserver_token(right.trim()) {
                    if !servers.contains(&ns) {
                        servers.push(ns);
                    }
                }
                continue;
            }
            in_dns = false;
        } else {
            in_dns = false;
        }
    }
    servers
}

#[cfg(windows)]
fn discover_windows_nameservers() -> Vec<Nameserver> {
    use std::process::Command;

    // 1. PowerShell Get-DnsClientServerAddress (structured, locale-independent).
    if let Ok(out) = Command::new("powershell")
        .args([
            "-NoProfile",
            "-NonInteractive",
            "-Command",
            "Get-DnsClientServerAddress | Where-Object { $_.ServerAddresses } | ForEach-Object { $_.ServerAddresses }",
        ])
        .output()
    {
        if out.status.success() {
            let parsed = parse_ps_dns_output(&String::from_utf8_lossy(&out.stdout));
            if !parsed.is_empty() {
                return parsed;
            }
        }
    }

    // 2. netsh fallback (IPv4 + IPv6).
    let mut netsh_out = String::new();
    for family in ["ip", "ipv6"] {
        if let Ok(out) = Command::new("netsh")
            .args(["interface", family, "show", "dnsservers"])
            .output()
        {
            if out.status.success() {
                netsh_out.push_str(&String::from_utf8_lossy(&out.stdout));
                netsh_out.push('\n');
            }
        }
    }
    let from_netsh = parse_netsh_dns_output(&netsh_out);
    if !from_netsh.is_empty() {
        return from_netsh;
    }

    // 3. Registry fallback (NameServer / DhcpNameServer under Tcpip and Tcpip6).
    let mut reg_out = String::new();
    for key in [
        r"HKLM\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters\Interfaces",
        r"HKLM\SYSTEM\CurrentControlSet\Services\Tcpip6\Parameters\Interfaces",
    ] {
        for val in ["NameServer", "DhcpNameServer"] {
            if let Ok(out) = Command::new("reg")
                .args(["query", key, "/s", "/v", val])
                .output()
            {
                if out.status.success() {
                    reg_out.push_str(&String::from_utf8_lossy(&out.stdout));
                    reg_out.push('\n');
                }
            }
        }
    }
    let from_reg = parse_reg_dns_output(&reg_out);
    if !from_reg.is_empty() {
        return from_reg;
    }

    // 4. Final fallback: ipconfig /all.
    if let Ok(out) = Command::new("ipconfig").arg("/all").output() {
        return parse_ipconfig_dns_output(&String::from_utf8_lossy(&out.stdout));
    }
    Vec::new()
}

/// Expands a query name with `search` domains when `ndots` threshold applies.
/// Returns candidates in lookup order (including the bare name last if not already FQDN).
#[must_use]
pub fn expand_search_list(
    raw_name: &str,
    explicit_fqdn: bool,
    search: &[String],
    ndots: u8,
) -> Vec<String> {
    let bare = raw_name.trim_end_matches('.');
    if explicit_fqdn || bare.is_empty() || search.is_empty() {
        return vec![if bare.is_empty() {
            ".".to_string()
        } else {
            format!("{bare}.")
        }];
    }
    let dot_count = bare.bytes().filter(|&b| b == b'.').count();
    let mut out = Vec::with_capacity(search.len() + 1);
    if dot_count < usize::from(ndots) {
        for dom in search {
            let clean = dom.trim_end_matches('.');
            if !clean.is_empty() {
                out.push(format!("{bare}.{clean}."));
            }
        }
        out.push(format!("{bare}."));
    } else {
        out.push(format!("{bare}."));
        for dom in search {
            let clean = dom.trim_end_matches('.');
            if !clean.is_empty() {
                out.push(format!("{bare}.{clean}."));
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::{
        expand_search_list, parse_ipconfig_dns_output, parse_netsh_dns_output, parse_ps_dns_output,
        parse_reg_dns_output, parse_resolv_conf, parse_resolv_conf_full, Nameserver,
    };
    use std::net::{IpAddr, Ipv6Addr};

    #[test]
    fn parses_resolv_conf_directives_and_preserves_ipv6_zone() {
        let txt = "\
# comment
domain old.example
search corp.example internal.example.
nameserver 1.1.1.1
nameserver fe80::1%eth0 ; inline
nameserver fe80::2%3
options ndots:2 timeout:3 attempts:4 use-vc
";
        let cfg = parse_resolv_conf_full(txt);
        assert_eq!(cfg.search, vec!["corp.example", "internal.example"]);
        assert_eq!(cfg.ndots, 2);
        assert_eq!(cfg.timeout_secs, Some(3));
        assert_eq!(cfg.attempts, Some(4));
        assert!(cfg.use_vc);
        assert_eq!(cfg.nameservers.len(), 3);
        assert_eq!(
            cfg.nameservers[1],
            Nameserver {
                ip: IpAddr::V6("fe80::1".parse::<Ipv6Addr>().unwrap()),
                zone: Some("eth0".to_string()),
            }
        );
        // Numeric scope ID produces valid SocketAddrV6.
        let sa = cfg.nameservers[2].to_socket_addr(53).unwrap();
        assert!(matches!(sa, std::net::SocketAddr::V6(v6) if v6.scope_id() == 3));
        // parse_resolv_conf MUST NOT strip %eth0 into bare fe80::1.
        let bare = parse_resolv_conf(txt);
        assert_eq!(bare, vec!["1.1.1.1".parse::<IpAddr>().unwrap()]);
    }

    #[test]
    fn expands_search_list_respecting_ndots() {
        let search = vec!["corp.example".into(), "home.example".into()];
        assert_eq!(
            expand_search_list("db", false, &search, 1),
            vec!["db.corp.example.", "db.home.example.", "db."]
        );
        assert_eq!(
            expand_search_list("a.b", false, &search, 1),
            vec!["a.b.", "a.b.corp.example.", "a.b.home.example."]
        );
        assert_eq!(expand_search_list("db.", true, &search, 5), vec!["db."]);
    }

    #[test]
    fn parses_windows_dns_discovery_sources() {
        let ps = "192.0.2.1\n2001:db8::1\nfe80::1%12\n192.0.2.1\n";
        assert_eq!(parse_ps_dns_output(ps).len(), 3);

        let netsh = "Configuration for interface \"Ethernet\"\n    DNS servers configured through DHCP:  192.0.2.5\n                                          198.51.100.5\n";
        assert_eq!(parse_netsh_dns_output(netsh).len(), 2);

        let reg =
            "HKEY_LOCAL_MACHINE\\...\\{ABC}\n    NameServer    REG_SZ    192.0.2.9,203.0.113.9\n";
        assert_eq!(parse_reg_dns_output(reg).len(), 2);

        let ipcfg = "   DNS Servers . . . . . . . . . . . : 192.0.2.10\n                                       fe80::1%4\n   NetBIOS over Tcpip. . . . . . . . : Enabled\n";
        let ips = parse_ipconfig_dns_output(ipcfg);
        assert_eq!(ips.len(), 2);
        assert_eq!(ips[1].zone.as_deref(), Some("4"));
    }
}
