//! Zero-dependency, zero-copy Rust DNS query CLI with `dig`-compatible flags and structured `+json` output.
#![forbid(unsafe_code)]

pub mod cli;
pub mod crypto;
pub mod enc;
pub mod error;
pub mod fmt;
pub mod idna;
pub mod net;
pub mod resolv;
#[cfg(feature = "tls")]
pub mod tls;
pub mod wire;

use std::io::{self, Write};

use crate::cli::{help_text, Config, VERSION};
use crate::net::TcpPool;
use crate::wire::{PacketView, TYPE_AXFR, TYPE_IXFR};

/// Runs the CLI against standard stdout and stderr.
#[must_use]
pub fn run_cli<I>(args: I) -> i32
where
    I: IntoIterator<Item = String>,
{
    let stdout = io::stdout();
    let stderr = io::stderr();
    run_with_io(args, stdout.lock(), stderr.lock())
}

/// Runs the CLI with injected output streams for testing.
pub fn run_with_io<I, W, E>(args: I, mut stdout: W, mut stderr: E) -> i32
where
    I: IntoIterator<Item = String>,
    W: Write,
    E: Write,
{
    let raw_args: Vec<String> = args.into_iter().collect();
    let want_ai_err = raw_args.iter().any(|a| a == "--ai" || a.eq_ignore_ascii_case("+ai"));
    let parsed = match Config::parse_multi(raw_args) {
        Ok(c) => c,
        Err(err) => {
            if want_ai_err {
                let _ = writeln!(stderr, "!err usage: {err}");
            } else {
                let _ = writeln!(stderr, ";; {err}");
            }
            return err.exit_code();
        }
    };

    let first = &parsed[0];
    if first.show_version {
        let _ = writeln!(stdout, "qdig {VERSION}");
        return 0;
    }
    if first.show_help {
        let _ = stdout.write_all(help_text().as_bytes());
        return 0;
    }

    #[cfg(feature = "sandbox")]
    let want_sandbox = first.sandbox;

    let queries = if let Some(path) = &first.batch_file {
        match Config::parse_batch_file(path, first) {
            Ok(list) => list,
            Err(err) => {
                let _ = writeln!(stderr, ";; {err}");
                return err.exit_code();
            }
        }
    } else {
        parsed
    };

    // Apply optional Linux Landlock + W^X seccomp-bpf confinement AFTER reading any -f batch file.
    #[cfg(feature = "sandbox")]
    if want_sandbox {
        let mut ports: Vec<u16> = queries.iter().map(|q| q.port).collect();
        if queries.iter().any(|q| q.trace) {
            ports.push(53);
        }
        ports.sort_unstable();
        ports.dedup();
        let policy = qdig_sandbox::SandboxPolicy::standard(qdig_sandbox::SandboxMode::Auto)
            .allow_ro("/sys/class/net")
            .allow_tcp_ports(ports);
        if let Err(err) = qdig_sandbox::apply_sandbox(&policy) {
            let _ = writeln!(stderr, ";; sandbox failed: {err}");
            return 1;
        }
    }

    let mut pool = TcpPool::new();
    let mut out_buf = String::with_capacity(512);
    let mut exit_code = 0;

    for cfg in &queries {
        let code = run_one_query(cfg, &mut pool, &mut out_buf, &mut stdout, &mut stderr);
        if code != 0 && exit_code == 0 {
            exit_code = code;
        }
    }

    let _ = stdout.flush();
    let _ = stderr.flush();
    exit_code
}

fn emit_warnings<E: Write>(warnings: &[String], stderr: &mut E) {
    for w in warnings {
        let _ = writeln!(stderr, ";; Warning: {w}");
    }
}

fn write_err<E: Write>(cfg: &Config, stderr: &mut E, err: &crate::error::QdigError) {
    if cfg.display.ai {
        let _ = writeln!(stderr, "!err dns: {err}");
    } else {
        let _ = writeln!(stderr, ";; {err}");
    }
}

fn run_one_query<W: Write, E: Write>(
    cfg: &Config,
    pool: &mut TcpPool,
    out_buf: &mut String,
    stdout: &mut W,
    stderr: &mut E,
) -> i32 {
    if cfg.trace {
        let hops = match net::execute_trace(cfg) {
            Ok(h) => h,
            Err(err) => {
                write_err(cfg, stderr, &err);
                return err.exit_code();
            }
        };
        for hop in hops {
            emit_warnings(&hop.warnings, stderr);
            match PacketView::parse(&hop.bytes) {
                Ok(pkt) => {
                    out_buf.clear();
                    fmt::render_exchange_into(cfg, &hop, &pkt, out_buf);
                    let _ = stdout.write_all(out_buf.as_bytes());
                }
                Err(err) => {
                    write_err(cfg, stderr, &err);
                    return err.exit_code();
                }
            }
        }
        return 0;
    }

    if cfg.qtype == TYPE_AXFR || cfg.qtype == TYPE_IXFR {
        // Stream AXFR/IXFR frames directly to stdout with O(1) memory & single packet parse.
        let res = net::execute_xfr_streaming(cfg, |res, pkt| {
            emit_warnings(&res.warnings, stderr);
            out_buf.clear();
            fmt::render_exchange_into(cfg, &res, pkt, out_buf);
            let _ = stdout.write_all(out_buf.as_bytes());
        });
        if let Err(err) = res {
            write_err(cfg, stderr, &err);
            return err.exit_code();
        }
        return 0;
    }

    let res = match net::execute_query_with_pool(cfg, pool) {
        Ok(r) => r,
        Err(err) => {
            write_err(cfg, stderr, &err);
            return err.exit_code();
        }
    };
    emit_warnings(&res.warnings, stderr);
    let pkt = match PacketView::parse(&res.bytes) {
        Ok(p) => p,
        Err(err) => {
            write_err(cfg, stderr, &err);
            return err.exit_code();
        }
    };

    out_buf.clear();
    fmt::render_exchange_into(cfg, &res, &pkt, out_buf);
    let _ = stdout.write_all(out_buf.as_bytes());
    0
}
