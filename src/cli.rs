//! BIND9 `dig`-compatible argument parser supporting flags in any order.

use std::net::IpAddr;
use std::time::Duration;

use crate::error::QdigError;
use crate::wire::{
    parse_qclass, parse_qtype, reverse_ip_name, ClientSubnet, CLASS_IN, TYPE_A, TYPE_NS, TYPE_PTR,
};

pub const VERSION: &str = env!("CARGO_PKG_VERSION");

/// IP family filter (`-4` / `-6`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum IpVersion {
    #[default]
    Any,
    V4,
    V6,
}

/// Output display toggles matching BIND9 `dig`'s `+[no]section` switches.
#[derive(Debug, Clone, Copy)]
pub struct DisplayOpts {
    pub cmd: bool,
    pub comments: bool,
    pub question: bool,
    pub answer: bool,
    pub authority: bool,
    pub additional: bool,
    pub stats: bool,
    pub short: bool,
    pub ttlunits: bool,
    pub json: bool,
}

impl Default for DisplayOpts {
    fn default() -> Self {
        Self {
            cmd: true,
            comments: true,
            question: true,
            answer: true,
            authority: true,
            additional: true,
            stats: true,
            short: false,
            ttlunits: false,
            json: false,
        }
    }
}

/// Parsed query configuration.
#[derive(Debug, Clone)]
pub struct Config {
    pub server: Option<String>,
    pub port: u16,
    pub bind_addr: Option<(IpAddr, u16)>,
    pub qname: String,
    pub qtype: u16,
    pub qclass: u16,
    pub explicit_qname: bool,
    pub explicit_qtype: bool,
    pub ip_version: IpVersion,
    pub use_tcp: bool,
    pub ignore_tc: bool,
    pub rd: bool,
    pub ad: bool,
    pub cd: bool,
    pub edns: bool,
    pub udp_bufsize: u16,
    pub dnssec: bool,
    pub nsid: bool,
    pub subnet: Option<ClientSubnet>,
    pub timeout: Duration,
    pub tries: u32,
    pub trace: bool,
    pub display: DisplayOpts,
    pub raw_args: Vec<String>,
    pub show_version: bool,
    pub show_help: bool,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            server: None,
            port: 53,
            bind_addr: None,
            qname: ".".to_string(),
            qtype: TYPE_NS,
            qclass: CLASS_IN,
            explicit_qname: false,
            explicit_qtype: false,
            ip_version: IpVersion::Any,
            use_tcp: false,
            ignore_tc: false,
            rd: true,
            ad: true,
            cd: false,
            edns: true,
            udp_bufsize: 1232,
            dnssec: false,
            nsid: false,
            subnet: None,
            timeout: Duration::from_secs(5),
            tries: 3,
            trace: false,
            display: DisplayOpts::default(),
            raw_args: Vec::new(),
            show_version: false,
            show_help: false,
        }
    }
}

#[must_use]
pub fn help_text() -> String {
    format!(
        "qdig {VERSION} - zero-dependency Rust DNS query CLI\n\
         \n\
         Usage: qdig [@server] [name] [type] [class] [options...]\n\
         \n\
         Options:\n\
           -x <ip>                Reverse DNS lookup (PTR)\n\
           -p <port>              Destination port (default: 53)\n\
           -t <type>              Query type (A, AAAA, MX, TXT, SOA, HTTPS, TYPE<n>...)\n\
           -c <class>             Query class (IN, CH, HS)\n\
           -q <name>              Explicit query name\n\
           -b <addr[#port]>       Source IP address (and optional port)\n\
           -4 / -6                Force IPv4 or IPv6\n\
           -v, -V, --version      Print version and exit\n\
           -h, --help             Print this help and exit\n\
         \n\
         Plus options (+opt / +noopt):\n\
           +short                 Print concise answer RDATA only\n\
           +all / +noall          Enable or disable all output sections\n\
           +cmd +comments +question +answer +authority +additional +stats\n\
           +tcp / +vc             Use TCP transport\n\
           +ignore                Do not retry truncated UDP responses over TCP\n\
           +dnssec                Set EDNS DO flag\n\
           +adflag / +cdflag      Set AD (default on) or CD flag\n\
           +recurse               Set RD flag (default on)\n\
           +edns[=0] / +noedns    Toggle EDNS0\n\
           +bufsize=<n>           EDNS UDP payload size (default: 1232)\n\
           +nsid                  Request EDNS NSID option\n\
           +subnet=<ip/prefix>    Send EDNS Client Subnet option\n\
           +time=<sec>            Timeout per attempt (default: 5)\n\
           +tries=<n>             Number of UDP attempts (default: 3)\n\
           +retry=<n>             Number of retries (tries = retry + 1)\n\
           +ttlunits              Format TTL values in human units (1d2h3m4s)\n\
           +trace                 Trace delegation from root hints (or @server)\n\
           +json                  Emit structured JSON output\n"
    )
}

impl Config {
    /// Parses BIND9 `dig`-compatible CLI arguments (excluding `argv[0]`).
    ///
    /// # Errors
    /// Returns [`QdigError::Usage`] on unknown flags or invalid argument values.
    pub fn parse<I>(args: I) -> Result<Self, QdigError>
    where
        I: IntoIterator<Item = String>,
    {
        let raw_args: Vec<String> = args.into_iter().collect();
        let mut cfg = Self {
            raw_args: raw_args.clone(),
            ..Self::default()
        };
        let mut iter = raw_args.into_iter();
        let mut saw_name = false;
        let mut saw_type = false;
        let mut saw_class = false;

        // 1. Walk tokens in any order (matching BIND9 dig).
        while let Some(arg) = iter.next() {
            if let Some(srv) = arg.strip_prefix('@') {
                if srv.is_empty() {
                    return Err(QdigError::Usage("empty @server".into()));
                }
                cfg.server = Some(srv.to_string());
            } else if let Some(plus) = arg.strip_prefix('+') {
                parse_plus(&mut cfg, plus)?;
            } else if arg == "-h" || arg == "--help" {
                cfg.show_help = true;
            } else if arg == "-v" || arg == "-V" || arg == "--version" {
                cfg.show_version = true;
            } else if arg == "-4" {
                cfg.ip_version = IpVersion::V4;
            } else if arg == "-6" {
                cfg.ip_version = IpVersion::V6;
            } else if let Some(rest) = arg.strip_prefix("-x") {
                let ip_str = take_flag_val(rest, &mut iter, "-x")?;
                let ip: IpAddr = ip_str
                    .parse()
                    .map_err(|_| QdigError::Usage(format!("invalid IP for -x: {ip_str}")))?;
                cfg.qname = reverse_ip_name(ip);
                cfg.qtype = TYPE_PTR;
                cfg.explicit_qname = true;
                cfg.explicit_qtype = true;
                saw_name = true;
                saw_type = true;
            } else if let Some(rest) = arg.strip_prefix("-p") {
                let p_str = take_flag_val(rest, &mut iter, "-p")?;
                cfg.port = p_str
                    .parse::<u16>()
                    .map_err(|_| QdigError::Usage(format!("invalid port: {p_str}")))?;
            } else if let Some(rest) = arg.strip_prefix("-t") {
                let t_str = take_flag_val(rest, &mut iter, "-t")?;
                cfg.qtype = parse_qtype(&t_str)
                    .ok_or_else(|| QdigError::Usage(format!("invalid query type: {t_str}")))?;
                cfg.explicit_qtype = true;
                saw_type = true;
            } else if let Some(rest) = arg.strip_prefix("-c") {
                let c_str = take_flag_val(rest, &mut iter, "-c")?;
                cfg.qclass = parse_qclass(&c_str)
                    .ok_or_else(|| QdigError::Usage(format!("invalid query class: {c_str}")))?;
                saw_class = true;
            } else if let Some(rest) = arg.strip_prefix("-q") {
                let n = take_flag_val(rest, &mut iter, "-q")?;
                cfg.qname = normalize_qname(&n);
                cfg.explicit_qname = true;
                saw_name = true;
            } else if let Some(rest) = arg.strip_prefix("-b") {
                let b_str = take_flag_val(rest, &mut iter, "-b")?;
                cfg.bind_addr = Some(parse_bind_addr(&b_str)?);
            } else if arg.starts_with('-') {
                return Err(QdigError::Usage(format!("unknown option: {arg}")));
            } else if !saw_type && is_bare_type_token(&arg) && (!saw_name || !arg.contains('.')) {
                if let Some(t) = parse_qtype(&arg) {
                    cfg.qtype = t;
                    cfg.explicit_qtype = true;
                    saw_type = true;
                }
            } else if !saw_class
                && (!saw_name || !arg.contains('.'))
                && parse_qclass(&arg).is_some()
            {
                cfg.qclass = parse_qclass(&arg).unwrap_or(CLASS_IN);
                saw_class = true;
            } else if !saw_name {
                cfg.qname = normalize_qname(&arg);
                cfg.explicit_qname = true;
                saw_name = true;
            } else if !saw_type {
                if let Some(t) = parse_qtype(&arg) {
                    cfg.qtype = t;
                    cfg.explicit_qtype = true;
                    saw_type = true;
                } else {
                    // BIND9 allows extra tokens after positional name as new type/name; reject cleanly.
                    return Err(QdigError::Usage(format!("unexpected argument: {arg}")));
                }
            } else {
                return Err(QdigError::Usage(format!("unexpected argument: {arg}")));
            }
        }

        // 2. Apply dig defaults: bare `dig` queries `. NS`, `dig <name>` queries `<name> A`.
        if cfg.explicit_qname && !cfg.explicit_qtype {
            cfg.qtype = TYPE_A;
        }
        Ok(cfg)
    }
}

fn is_bare_type_token(s: &str) -> bool {
    parse_qtype(s).is_some() && !s.contains('.')
}

fn normalize_qname(s: &str) -> String {
    if s.is_empty() || s == "." {
        ".".to_string()
    } else if s.ends_with('.') {
        s.to_string()
    } else {
        format!("{s}.")
    }
}

fn take_flag_val(
    inline: &str,
    iter: &mut impl Iterator<Item = String>,
    flag: &str,
) -> Result<String, QdigError> {
    if !inline.is_empty() {
        Ok(inline.to_string())
    } else {
        iter.next()
            .ok_or_else(|| QdigError::Usage(format!("option {flag} requires a value")))
    }
}

fn parse_bind_addr(raw: &str) -> Result<(IpAddr, u16), QdigError> {
    let (ip_s, port) = if let Some((h, p)) = raw.split_once('#') {
        let port: u16 = p
            .parse()
            .map_err(|_| QdigError::Usage(format!("invalid source port: {p}")))?;
        (h, port)
    } else {
        (raw, 0)
    };
    let ip: IpAddr = ip_s
        .parse()
        .map_err(|_| QdigError::Usage(format!("invalid source IP: {ip_s}")))?;
    Ok((ip, port))
}

fn parse_subnet(raw: &str) -> Result<ClientSubnet, QdigError> {
    let (ip_s, prefix) = match raw.split_once('/') {
        Some((h, p)) => (
            h,
            p.parse::<u8>()
                .map_err(|_| QdigError::Usage(format!("invalid subnet prefix: {p}")))?,
        ),
        None => {
            let ip: IpAddr = raw
                .parse()
                .map_err(|_| QdigError::Usage(format!("invalid subnet IP: {raw}")))?;
            let max = if ip.is_ipv4() { 32 } else { 128 };
            return Ok(ClientSubnet { ip, prefix: max });
        }
    };
    let ip: IpAddr = ip_s
        .parse()
        .map_err(|_| QdigError::Usage(format!("invalid subnet IP: {ip_s}")))?;
    let max = if ip.is_ipv4() { 32 } else { 128 };
    if prefix > max {
        return Err(QdigError::Usage(format!(
            "subnet prefix /{prefix} exceeds /{max}"
        )));
    }
    Ok(ClientSubnet { ip, prefix })
}

fn parse_plus(cfg: &mut Config, raw: &str) -> Result<(), QdigError> {
    let (key, val) = match raw.split_once('=') {
        Some((k, v)) => (k.to_ascii_lowercase(), Some(v)),
        None => (raw.to_ascii_lowercase(), None),
    };
    match key.as_str() {
        "short" => {
            cfg.display.short = true;
            cfg.display.cmd = false;
            cfg.display.comments = false;
            cfg.display.question = false;
            cfg.display.answer = true;
            cfg.display.authority = false;
            cfg.display.additional = false;
            cfg.display.stats = false;
        }
        "noshort" => {
            cfg.display = DisplayOpts::default();
        }
        "all" => {
            cfg.display.cmd = true;
            cfg.display.comments = true;
            cfg.display.question = true;
            cfg.display.answer = true;
            cfg.display.authority = true;
            cfg.display.additional = true;
            cfg.display.stats = true;
        }
        "noall" => {
            cfg.display.cmd = false;
            cfg.display.comments = false;
            cfg.display.question = false;
            cfg.display.answer = false;
            cfg.display.authority = false;
            cfg.display.additional = false;
            cfg.display.stats = false;
        }
        "cmd" => cfg.display.cmd = true,
        "nocmd" => cfg.display.cmd = false,
        "comments" => cfg.display.comments = true,
        "nocomments" => cfg.display.comments = false,
        "question" => cfg.display.question = true,
        "noquestion" => cfg.display.question = false,
        "answer" => cfg.display.answer = true,
        "noanswer" => cfg.display.answer = false,
        "authority" => cfg.display.authority = true,
        "noauthority" => cfg.display.authority = false,
        "additional" => cfg.display.additional = true,
        "noadditional" => cfg.display.additional = false,
        "stats" => cfg.display.stats = true,
        "nostats" => cfg.display.stats = false,
        "tcp" | "vc" => cfg.use_tcp = true,
        "notcp" | "novc" => cfg.use_tcp = false,
        "ignore" => cfg.ignore_tc = true,
        "noignore" => cfg.ignore_tc = false,
        "dnssec" => {
            cfg.dnssec = true;
            cfg.edns = true;
        }
        "nodnssec" => cfg.dnssec = false,
        "adflag" => cfg.ad = true,
        "noadflag" => cfg.ad = false,
        "cdflag" => cfg.cd = true,
        "nocdflag" => cfg.cd = false,
        "recurse" | "rec" => cfg.rd = true,
        "norecurse" | "norec" => cfg.rd = false,
        "edns" => {
            cfg.edns = true;
            if let Some(v) = val {
                if v != "0" {
                    return Err(QdigError::Usage(format!("unsupported EDNS version: {v}")));
                }
            }
        }
        "noedns" => cfg.edns = false,
        "bufsize" => {
            let v = val.ok_or_else(|| QdigError::Usage("+bufsize requires a value".into()))?;
            cfg.udp_bufsize = v
                .parse::<u16>()
                .map_err(|_| QdigError::Usage(format!("invalid +bufsize: {v}")))?;
        }
        "nsid" => {
            cfg.nsid = true;
            cfg.edns = true;
        }
        "nonsid" => cfg.nsid = false,
        "subnet" => {
            let v = val.ok_or_else(|| QdigError::Usage("+subnet requires ip/prefix".into()))?;
            cfg.subnet = Some(parse_subnet(v)?);
            cfg.edns = true;
        }
        "time" => {
            let v = val.ok_or_else(|| QdigError::Usage("+time requires seconds".into()))?;
            let secs: f64 = v
                .parse()
                .map_err(|_| QdigError::Usage(format!("invalid +time: {v}")))?;
            if !secs.is_finite() || secs <= 0.0 {
                return Err(QdigError::Usage(format!("invalid +time: {v}")));
            }
            let capped = secs.min(3600.0);
            cfg.timeout = Duration::try_from_secs_f64(capped)
                .map_err(|_| QdigError::Usage(format!("invalid +time: {v}")))?;
        }
        "tries" => {
            let v = val.ok_or_else(|| QdigError::Usage("+tries requires a count".into()))?;
            let n: u32 = v
                .parse()
                .map_err(|_| QdigError::Usage(format!("invalid +tries: {v}")))?;
            cfg.tries = n.max(1);
        }
        "retry" => {
            let v = val.ok_or_else(|| QdigError::Usage("+retry requires a count".into()))?;
            let n: u32 = v
                .parse()
                .map_err(|_| QdigError::Usage(format!("invalid +retry: {v}")))?;
            cfg.tries = n.saturating_add(1);
        }
        "ttlunits" => cfg.display.ttlunits = true,
        "nottlunits" => cfg.display.ttlunits = false,
        "trace" => cfg.trace = true,
        "notrace" => cfg.trace = false,
        "json" => cfg.display.json = true,
        "nojson" => cfg.display.json = false,
        other => return Err(QdigError::Usage(format!("Invalid option: +{other}"))),
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::Config;
    use crate::wire::{TYPE_A, TYPE_MX, TYPE_NS, TYPE_PTR};

    fn parse(args: &[&str]) -> Config {
        Config::parse(args.iter().map(|s| (*s).to_string())).unwrap()
    }

    #[test]
    fn parses_any_order_and_defaults() {
        let bare = parse(&[]);
        assert_eq!(bare.qname, ".");
        assert_eq!(bare.qtype, TYPE_NS);

        let c = parse(&[
            "+short",
            "example.com",
            "@1.1.1.1",
            "MX",
            "+time=2",
            "+tries=1",
        ]);
        assert_eq!(c.server.as_deref(), Some("1.1.1.1"));
        assert_eq!(c.qname, "example.com.");
        assert_eq!(c.qtype, TYPE_MX);
        assert!(c.display.short);
        assert_eq!(c.tries, 1);

        let c2 = parse(&[
            "@127.0.0.1",
            "-p",
            "5353",
            "-x",
            "192.0.2.1",
            "+noall",
            "+answer",
        ]);
        assert_eq!(c2.port, 5353);
        assert_eq!(c2.qtype, TYPE_PTR);
        assert_eq!(c2.qname, "1.2.0.192.in-addr.arpa.");
        assert!(c2.display.answer && !c2.display.question && !c2.display.stats);

        let c3 = parse(&["example.com"]);
        assert_eq!(c3.qtype, TYPE_A);
    }
}
