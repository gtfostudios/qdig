//! Any-order DNS query argument parser supporting classic flags, batch files, and multi-query CLI.

use std::io::Read as _;
use std::net::IpAddr;
use std::time::Duration;

use crate::crypto::TsigKey;
use crate::enc::hex_decode;
use crate::error::QdigError;
use crate::idna::domain_to_ascii;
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

/// Output display toggles controlled by `+[no]section` switches.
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
    pub ai: bool,
    pub max_rr: usize,
    pub max_rdata: usize,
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
            ai: false,
            max_rr: 20,
            max_rdata: 160,
        }
    }
}

/// Parsed query configuration.
#[derive(Debug, Clone)]
pub struct Config {
    pub server: Option<String>,
    pub port: u16,
    pub explicit_port: bool,
    pub bind_addr: Option<(IpAddr, u16)>,
    pub qname: String,
    pub raw_qname: String,
    pub explicit_fqdn: bool,
    pub qtype: u16,
    pub qclass: u16,
    pub explicit_qname: bool,
    pub explicit_qtype: bool,
    pub ip_version: IpVersion,
    pub use_tcp: bool,
    pub ignore_tc: bool,
    pub keepopen: bool,
    pub search: bool,
    pub rd: bool,
    pub ad: bool,
    pub cd: bool,
    pub edns: bool,
    pub udp_bufsize: u16,
    pub dnssec: bool,
    pub nsid: bool,
    pub cookie_auto: bool,
    pub cookie: Option<Vec<u8>>,
    pub bit_flip_0x20: bool,
    pub subnet: Option<ClientSubnet>,
    pub tsig: Option<TsigKey>,
    pub use_tls: bool,
    pub use_https: bool,
    pub https_get: bool,
    pub https_path: String,
    pub tls_hostname: Option<String>,
    pub batch_file: Option<String>,
    pub sandbox: bool,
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
            explicit_port: false,
            bind_addr: None,
            qname: ".".to_string(),
            raw_qname: ".".to_string(),
            explicit_fqdn: true,
            qtype: TYPE_NS,
            qclass: CLASS_IN,
            explicit_qname: false,
            explicit_qtype: false,
            ip_version: IpVersion::Any,
            use_tcp: false,
            ignore_tc: false,
            keepopen: false,
            search: false,
            rd: true,
            ad: true,
            cd: false,
            edns: true,
            udp_bufsize: 1232,
            dnssec: false,
            nsid: false,
            cookie_auto: false,
            cookie: None,
            bit_flip_0x20: false,
            subnet: None,
            tsig: None,
            use_tls: false,
            use_https: false,
            https_get: false,
            https_path: "/dns-query".to_string(),
            tls_hostname: None,
            batch_file: None,
            sandbox: false,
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
         Usage: qdig [@server] [name] [type] [class] [options...] [name2 type2 ...]\n\
         \n\
         Options:\n\
           -x <ip>                Reverse DNS lookup (PTR)\n\
           -f <file>              Batch query mode (one query per line; '-' for stdin)\n\
           -p <port>              Destination port (default: 53, 853 DoT, 443 DoH)\n\
           -t <type>              Query type (A, AAAA, MX, TXT, AXFR, IXFR, TYPE<n>...)\n\
           -c <class>             Query class (IN, CH, HS)\n\
           -q <name>              Explicit query name (supports IDNA/punycode)\n\
           -b <addr[#port]>       Source IP address (UDP; warns on TCP/fallback)\n\
           -y [alg:]name:secret   TSIG key (hmac-sha256, hmac-sha384, hmac-sha512)\n\
           -4 / -6                Force IPv4 or IPv6\n\
           --ai                   Token-lean AI-compact output (alias: +ai)\n\
           --max-rr <N>           Max records per section in --ai mode (default: 20)\n\
           --max-rdata <chars>    Max RDATA width in --ai mode (default: 160, min: 16)\n\
           --sandbox              Enable Linux Landlock + W^X seccomp (--features sandbox)\n\
           -v, -V, --version      Print version and exit\n\
           -h, --help             Print this help and exit\n\
         \n\
         Plus options (+opt / +noopt):\n\
           +short                 Print concise answer RDATA only\n\
           +all / +noall          Enable or disable all output sections\n\
           +cmd +comments +question +answer +authority +additional +stats\n\
           +tcp / +vc             Use TCP transport\n\
           +keepopen              Reuse persistent TCP connection across batch queries\n\
           +ignore                Do not retry truncated UDP responses over TCP\n\
           +search / +nosearch    Expand search list from /etc/resolv.conf (< ndots)\n\
           +dnssec                Set EDNS DO flag\n\
           +adflag / +cdflag      Set AD (default on) or CD flag\n\
           +recurse               Set RD flag (default on)\n\
           +edns[=0] / +noedns    Toggle EDNS0\n\
           +bufsize=<n>           EDNS UDP payload size (default: 1232)\n\
           +nsid                  Request EDNS NSID option\n\
           +cookie[=hex]          Send EDNS DNS Cookie (RFC 7873)\n\
           +0x20                  Randomize QNAME ASCII casing and verify echo\n\
           +subnet=<ip/prefix>    Send EDNS Client Subnet option\n\
           +tls                   DNS-over-TLS (RFC 7858; requires --features tls)\n\
           +https[=path]          DNS-over-HTTPS POST (RFC 8484; requires --features tls)\n\
           +https-get[=path]      DNS-over-HTTPS GET base64url (RFC 8484; requires --features tls)\n\
           +tls-hostname=<name>   Override TLS SNI / certificate hostname\n\
           +time=<sec>            Timeout per attempt (default: 5)\n\
           +tries=<n>             Number of UDP attempts (default: 3)\n\
           +retry=<n>             Number of retries (tries = retry + 1)\n\
           +ttlunits              Format TTL values in human units (1d2h3m4s)\n\
           +trace                 Trace delegation from root hints (or @server)\n\
           +json                  Emit structured JSON output\n"
    )
}

impl Config {
    /// Parses a single-query CLI argument list (excluding `argv[0]`).
    ///
    /// # Errors
    /// Returns [`QdigError::Usage`] on unknown flags or invalid argument values.
    pub fn parse<I>(args: I) -> Result<Self, QdigError>
    where
        I: IntoIterator<Item = String>,
    {
        let mut queries = Self::parse_multi(args)?;
        if queries.len() > 1 {
            return Err(QdigError::Usage(format!(
                "unexpected extra query: {}",
                queries[1].qname
            )));
        }
        Ok(queries.pop().unwrap_or_default())
    }

    /// Parses one or more queries from CLI arguments (excluding `argv[0]`).
    ///
    /// Global flags (`@server`, `-p`, `-b`, `-y`, `+short`, `+tcp`, `+keepopen`, etc.)
    /// carry across subsequent queries in the same invocation.
    ///
    /// # Errors
    /// Returns [`QdigError::Usage`] on unknown flags or invalid argument values.
    pub fn parse_multi<I>(args: I) -> Result<Vec<Self>, QdigError>
    where
        I: IntoIterator<Item = String>,
    {
        Self::parse_multi_with_base(args, Self::default())
    }

    /// Parses queries inheriting defaults from `base`.
    ///
    /// # Errors
    /// Returns [`QdigError::Usage`] on unknown flags or invalid argument values.
    pub fn parse_multi_with_base<I>(args: I, base: Self) -> Result<Vec<Self>, QdigError>
    where
        I: IntoIterator<Item = String>,
    {
        let raw_args: Vec<String> = args.into_iter().collect();
        let mut cfg = base;
        cfg.raw_args = raw_args.clone();
        cfg.explicit_qname = false;
        cfg.explicit_qtype = false;

        let mut iter = raw_args.into_iter();
        let mut out = Vec::new();
        let mut saw_name = false;
        let mut saw_type = false;
        let mut saw_class = false;

        let flush_current = |cur: &mut Self, out: &mut Vec<Self>| {
            finalize_query(cur);
            out.push(cur.clone());
            // Reset per-query selectors while inheriting global options.
            cur.qname = ".".to_string();
            cur.raw_qname = ".".to_string();
            cur.explicit_fqdn = true;
            cur.qtype = TYPE_NS;
            cur.qclass = CLASS_IN;
            cur.explicit_qname = false;
            cur.explicit_qtype = false;
        };

        // 1. Walk tokens in any order (classic DNS CLI convention).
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
            } else if arg == "--ai" {
                cfg.display.ai = true;
            } else if arg == "--max-rr" {
                let v = take_flag_val("", &mut iter, "--max-rr")?;
                let n = v
                    .parse::<usize>()
                    .map_err(|_| QdigError::Usage(format!("invalid --max-rr: {v}")))?;
                if n == 0 {
                    return Err(QdigError::Usage("--max-rr must be >= 1".into()));
                }
                cfg.display.max_rr = n;
            } else if let Some(v) = arg.strip_prefix("--max-rr=") {
                let n = v
                    .parse::<usize>()
                    .map_err(|_| QdigError::Usage(format!("invalid --max-rr: {v}")))?;
                if n == 0 {
                    return Err(QdigError::Usage("--max-rr must be >= 1".into()));
                }
                cfg.display.max_rr = n;
            } else if arg == "--max-rdata" {
                let v = take_flag_val("", &mut iter, "--max-rdata")?;
                let n = v
                    .parse::<usize>()
                    .map_err(|_| QdigError::Usage(format!("invalid --max-rdata: {v}")))?;
                if n < 16 {
                    return Err(QdigError::Usage("--max-rdata must be >= 16".into()));
                }
                cfg.display.max_rdata = n;
            } else if let Some(v) = arg.strip_prefix("--max-rdata=") {
                let n = v
                    .parse::<usize>()
                    .map_err(|_| QdigError::Usage(format!("invalid --max-rdata: {v}")))?;
                if n < 16 {
                    return Err(QdigError::Usage("--max-rdata must be >= 16".into()));
                }
                cfg.display.max_rdata = n;
            } else if arg == "--sandbox" {
                #[cfg(not(feature = "sandbox"))]
                {
                    return Err(QdigError::Usage(
                        "--sandbox requires rebuilding with --features sandbox".into(),
                    ));
                }
                #[cfg(feature = "sandbox")]
                {
                    cfg.sandbox = true;
                }
            } else if let Some(rest) = arg.strip_prefix("-f") {
                let path = take_flag_val(rest, &mut iter, "-f")?;
                cfg.batch_file = Some(path);
            } else if let Some(rest) = arg.strip_prefix("-y") {
                let key_str = take_flag_val(rest, &mut iter, "-y")?;
                cfg.tsig = Some(TsigKey::parse(&key_str)?);
            } else if let Some(rest) = arg.strip_prefix("-x") {
                if saw_name {
                    flush_current(&mut cfg, &mut out);
                    saw_class = false;
                }
                let ip_str = take_flag_val(rest, &mut iter, "-x")?;
                let ip: IpAddr = ip_str
                    .parse()
                    .map_err(|_| QdigError::Usage(format!("invalid IP for -x: {ip_str}")))?;
                let rev = reverse_ip_name(ip);
                cfg.raw_qname = rev.clone();
                cfg.qname = rev;
                cfg.explicit_fqdn = true;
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
                cfg.explicit_port = true;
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
                if saw_name {
                    flush_current(&mut cfg, &mut out);
                    saw_type = false;
                    saw_class = false;
                }
                let n = take_flag_val(rest, &mut iter, "-q")?;
                set_qname(&mut cfg, &n)?;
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
                set_qname(&mut cfg, &arg)?;
                saw_name = true;
            } else {
                // Multi-query CLI: start a new query inheriting global server/options.
                flush_current(&mut cfg, &mut out);
                saw_type = false;
                saw_class = false;
                set_qname(&mut cfg, &arg)?;
                saw_name = true;
            }
        }

        // 2. Finalize trailing query (or bare default `. NS`) and apply trailing global switches.
        finalize_query(&mut cfg);
        for prev in &mut out {
            if cfg.display.short {
                prev.display.short = true;
            }
            if cfg.display.json {
                prev.display.json = true;
            }
            if cfg.display.ai {
                prev.display.ai = true;
                prev.display.max_rr = cfg.display.max_rr;
                prev.display.max_rdata = cfg.display.max_rdata;
            }
            if cfg.display.ttlunits {
                prev.display.ttlunits = true;
            }
            if cfg.keepopen {
                prev.keepopen = true;
            }
            if cfg.sandbox {
                prev.sandbox = true;
            }
        }
        out.push(cfg);
        Ok(out)
    }

    /// Reads and parses a `-f <file>` batch query file (`-` reads stdin).
    ///
    /// # Errors
    /// Returns [`QdigError::BatchError`] (exit code 8) if reading or parsing any line fails.
    pub fn parse_batch_file(path: &str, base: &Self) -> Result<Vec<Self>, QdigError> {
        let content = if path == "-" {
            let mut s = String::new();
            std::io::stdin()
                .read_to_string(&mut s)
                .map_err(|e| QdigError::BatchError(format!("failed to read stdin: {e}")))?;
            s
        } else {
            std::fs::read_to_string(path).map_err(|e| {
                QdigError::BatchError(format!("cannot open batch file '{path}': {e}"))
            })?
        };
        Self::parse_batch_str(path, &content, base)
    }

    /// Parses batch query lines from a string, inheriting options from `base`.
    ///
    /// # Errors
    /// Returns [`QdigError::BatchError`] (exit code 8) on any malformed line.
    pub fn parse_batch_str(
        label: &str,
        content: &str,
        base: &Self,
    ) -> Result<Vec<Self>, QdigError> {
        let mut out = Vec::new();
        let mut clean_base = base.clone();
        clean_base.batch_file = None;

        for (idx, line) in content.lines().enumerate() {
            let trimmed = line.trim();
            if trimmed.is_empty() || trimmed.starts_with('#') || trimmed.starts_with(';') {
                continue;
            }
            let tokens = split_batch_line(trimmed)
                .map_err(|e| QdigError::BatchError(format!("{label}:{}: {e}", idx + 1)))?;
            if tokens.is_empty() {
                continue;
            }
            let mut parsed = Self::parse_multi_with_base(tokens, clean_base.clone())
                .map_err(|e| QdigError::BatchError(format!("{label}:{}: {e}", idx + 1)))?;
            out.append(&mut parsed);
        }
        Ok(out)
    }
}

fn finalize_query(cfg: &mut Config) {
    if cfg.explicit_qname && !cfg.explicit_qtype {
        cfg.qtype = TYPE_A;
    }
    if !cfg.explicit_port {
        if cfg.use_https {
            cfg.port = 443;
        } else if cfg.use_tls {
            cfg.port = 853;
        }
    }
}

fn set_qname(cfg: &mut Config, raw: &str) -> Result<(), QdigError> {
    let explicit_fqdn = raw.is_empty()
        || matches!(
            raw.chars().last(),
            Some('.' | '\u{3002}' | '\u{ff0e}' | '\u{ff61}')
        );
    let ascii = domain_to_ascii(raw)?;
    cfg.raw_qname = ascii.trim_end_matches('.').to_string();
    if cfg.raw_qname.is_empty() {
        cfg.raw_qname = ".".to_string();
    }
    cfg.qname = normalize_qname(&ascii);
    cfg.explicit_fqdn = explicit_fqdn;
    cfg.explicit_qname = true;
    Ok(())
}

fn split_batch_line(line: &str) -> Result<Vec<String>, QdigError> {
    let mut tokens = Vec::new();
    let mut cur = String::new();
    let mut quote: Option<char> = None;
    let mut chars = line.chars().peekable();
    while let Some(c) = chars.next() {
        match quote {
            Some(q) if c == q => quote = None,
            Some(_) => cur.push(c),
            None if c == '"' || c == '\'' => quote = Some(c),
            None if c == '#' || c == ';' => {
                if cur.is_empty() {
                    break;
                }
                cur.push(c);
            }
            None if c.is_whitespace() => {
                if !cur.is_empty() {
                    tokens.push(std::mem::take(&mut cur));
                }
            }
            None if c == '\\' => {
                if let Some(next) = chars.next() {
                    cur.push(next);
                }
            }
            None => cur.push(c),
        }
    }
    if quote.is_some() {
        return Err(QdigError::Usage("unterminated quote in batch line".into()));
    }
    if !cur.is_empty() {
        tokens.push(cur);
    }
    Ok(tokens)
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
    let (k_raw, val) = match raw.split_once('=') {
        Some((k, v)) => (k, Some(v)),
        None => (raw, None),
    };
    if k_raw.len() > 24 || !k_raw.is_ascii() {
        return Err(QdigError::Usage(format!("Invalid option: +{raw}")));
    }
    let mut kbuf = [0u8; 24];
    for (dst, &src) in kbuf.iter_mut().zip(k_raw.as_bytes()) {
        *dst = src.to_ascii_lowercase();
    }
    let key = std::str::from_utf8(&kbuf[..k_raw.len()]).unwrap_or("");
    match key {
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
        "keepopen" => cfg.keepopen = true,
        "nokeepopen" => cfg.keepopen = false,
        "search" => cfg.search = true,
        "nosearch" => cfg.search = false,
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
        "cookie" => {
            cfg.edns = true;
            if let Some(v) = val {
                let bytes = hex_decode(v)
                    .map_err(|e| QdigError::Usage(format!("invalid +cookie hex: {e}")))?;
                if bytes.len() != 8 && !(16..=40).contains(&bytes.len()) {
                    return Err(QdigError::Usage(
                        "+cookie must be 8 bytes (16 hex chars) or 16..=40 bytes (client+server)"
                            .into(),
                    ));
                }
                cfg.cookie = Some(bytes);
                cfg.cookie_auto = false;
            } else {
                cfg.cookie = None;
                cfg.cookie_auto = true;
            }
        }
        "nocookie" => {
            cfg.cookie = None;
            cfg.cookie_auto = false;
        }
        "0x20" => cfg.bit_flip_0x20 = true,
        "no0x20" => cfg.bit_flip_0x20 = false,
        "subnet" => {
            let v = val.ok_or_else(|| QdigError::Usage("+subnet requires ip/prefix".into()))?;
            cfg.subnet = Some(parse_subnet(v)?);
            cfg.edns = true;
        }
        "tls" => {
            #[cfg(not(feature = "tls"))]
            {
                return Err(QdigError::Usage(
                    "+tls requires rebuilding with --features tls".into(),
                ));
            }
            #[cfg(feature = "tls")]
            {
                cfg.use_tls = true;
                cfg.use_https = false;
            }
        }
        "notls" => cfg.use_tls = false,
        "https" => {
            #[cfg(not(feature = "tls"))]
            {
                return Err(QdigError::Usage(
                    "+https requires rebuilding with --features tls".into(),
                ));
            }
            #[cfg(feature = "tls")]
            {
                cfg.use_https = true;
                cfg.https_get = false;
                cfg.use_tls = false;
                if let Some(p) = val {
                    if !p.is_empty() {
                        cfg.https_path = if p.starts_with('/') {
                            p.to_string()
                        } else {
                            format!("/{p}")
                        };
                    }
                }
            }
        }
        "https-get" => {
            #[cfg(not(feature = "tls"))]
            {
                return Err(QdigError::Usage(
                    "+https-get requires rebuilding with --features tls".into(),
                ));
            }
            #[cfg(feature = "tls")]
            {
                cfg.use_https = true;
                cfg.https_get = true;
                cfg.use_tls = false;
                if let Some(p) = val {
                    if !p.is_empty() {
                        cfg.https_path = if p.starts_with('/') {
                            p.to_string()
                        } else {
                            format!("/{p}")
                        };
                    }
                }
            }
        }
        "nohttps" => {
            cfg.use_https = false;
            cfg.https_get = false;
        }
        "nohttps-get" => cfg.https_get = false,
        "tls-hostname" => {
            let v = val.ok_or_else(|| QdigError::Usage("+tls-hostname requires a host".into()))?;
            if v.is_empty() {
                return Err(QdigError::Usage("empty +tls-hostname".into()));
            }
            cfg.tls_hostname = Some(v.to_string());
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
        "ai" => cfg.display.ai = true,
        "noai" => cfg.display.ai = false,
        other => return Err(QdigError::Usage(format!("Invalid option: +{other}"))),
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::Config;
    use crate::wire::{TYPE_A, TYPE_AAAA, TYPE_MX, TYPE_NS, TYPE_PTR};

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
            "+search",
            "+keepopen",
            "+0x20",
            "+cookie=0102030405060708",
        ]);
        assert_eq!(c.server.as_deref(), Some("1.1.1.1"));
        assert_eq!(c.qname, "example.com.");
        assert_eq!(c.qtype, TYPE_MX);
        assert!(c.display.short);
        assert!(c.search && c.keepopen && c.bit_flip_0x20);
        assert_eq!(c.cookie.as_deref(), Some(&[1, 2, 3, 4, 5, 6, 7, 8][..]));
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
        assert!(!c3.explicit_fqdn);

        let c4 = parse(&["bücher.example."]);
        assert_eq!(c4.qname, "xn--bcher-kva.example.");
        assert!(c4.explicit_fqdn);
    }

    #[test]
    fn parses_multi_query_and_batch_lines() {
        let qs = Config::parse_multi(
            ["@127.0.0.1", "a.test", "A", "b.test", "AAAA", "+short"]
                .iter()
                .map(|s| (*s).to_string()),
        )
        .unwrap();
        assert_eq!(qs.len(), 2);
        assert_eq!(qs[0].qname, "a.test.");
        assert_eq!(qs[0].qtype, TYPE_A);
        assert!(qs[0].display.short);
        assert_eq!(qs[1].qname, "b.test.");
        assert_eq!(qs[1].qtype, TYPE_AAAA);
        assert!(qs[1].display.short);
        assert_eq!(qs[1].server.as_deref(), Some("127.0.0.1"));

        let base = parse(&["@127.0.0.1", "+short"]);
        let batch = Config::parse_batch_str(
            "mem",
            "# comment\n\nfoo.test A\n; skip\nbar.test MX\n",
            &base,
        )
        .unwrap();
        assert_eq!(batch.len(), 2);
        assert_eq!(batch[0].qname, "foo.test.");
        assert_eq!(batch[1].qtype, TYPE_MX);
        assert!(batch[1].display.short);
        assert!(Config::parse_batch_str("mem", "bad +nope", &base).is_err());
    }
}
