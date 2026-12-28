//! Cross-platform default system DNS resolver discovery (zero `unsafe`).

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use crate::cli::IpVersion;

/// Discovers configured system nameservers filtered by `ip_version`.
#[must_use]
pub fn system_nameservers(ip_version: IpVersion) -> Vec<IpAddr> {
    let mut found = discover_raw();
    found.retain(|ip| match ip_version {
        IpVersion::Any => true,
        IpVersion::V4 => ip.is_ipv4(),
        IpVersion::V6 => ip.is_ipv6(),
    });
    if found.is_empty() {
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
    } else {
        found
    }
}

#[cfg(unix)]
fn discover_raw() -> Vec<IpAddr> {
    let Ok(content) = std::fs::read_to_string("/etc/resolv.conf") else {
        return Vec::new();
    };
    parse_resolv_conf(&content)
}

#[cfg(unix)]
pub fn parse_resolv_conf(content: &str) -> Vec<IpAddr> {
    let mut out = Vec::new();
    for line in content.lines() {
        let stripped = line.split(['#', ';']).next().unwrap_or("").trim();
        let mut parts = stripped.split_ascii_whitespace();
        if let (Some("nameserver"), Some(addr_s)) = (parts.next(), parts.next()) {
            let clean = addr_s.split('%').next().unwrap_or(addr_s);
            if let Ok(ip) = clean.parse::<IpAddr>() {
                out.push(ip);
            }
        }
    }
    out
}

#[cfg(windows)]
fn discover_raw() -> Vec<IpAddr> {
    let Ok(out) = std::process::Command::new("ipconfig").arg("/all").output() else {
        return Vec::new();
    };
    let text = String::from_utf8_lossy(&out.stdout);
    let mut servers = Vec::new();
    let mut in_dns = false;
    for line in text.lines() {
        if let Some((left, right)) = line.split_once(':') {
            if left.to_ascii_lowercase().contains("dns servers") {
                in_dns = true;
                let cand = right.trim().split('%').next().unwrap_or("").trim();
                if let Ok(ip) = cand.parse::<IpAddr>() {
                    servers.push(ip);
                }
                continue;
            }
            if in_dns {
                in_dns = false;
            }
        } else if in_dns {
            let cand = line.trim().split('%').next().unwrap_or("").trim();
            if cand.is_empty() {
                in_dns = false;
            } else if let Ok(ip) = cand.parse::<IpAddr>() {
                servers.push(ip);
            } else {
                in_dns = false;
            }
        }
    }
    servers
}

#[cfg(all(test, unix))]
mod tests {
    use super::parse_resolv_conf;
    use std::net::IpAddr;

    #[test]
    fn parses_resolv_conf_ignoring_comments_and_zones() {
        let txt = "# comment\nsearch example.test\nnameserver 1.1.1.1\nnameserver fe80::1%eth0 ; inline\n";
        let ips = parse_resolv_conf(txt);
        assert_eq!(
            ips,
            vec![
                "1.1.1.1".parse::<IpAddr>().unwrap(),
                "fe80::1".parse::<IpAddr>().unwrap(),
            ]
        );
    }
}
