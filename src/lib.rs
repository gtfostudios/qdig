//! Zero-dependency, zero-copy Rust DNS query CLI modeled on BIND9 `dig`.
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
    let parsed = match Config::parse_multi(args) {
        Ok(c) => c,
        Err(err) => {
            let _ = writeln!(stderr, ";; {err}");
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

    let mut pool = TcpPool::new();
    let mut exit_code = 0;

    for cfg in &queries {
        let code = run_one_query(cfg, &mut pool, &mut stdout, &mut stderr);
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

fn run_one_query<W: Write, E: Write>(
    cfg: &Config,
    pool: &mut TcpPool,
    stdout: &mut W,
    stderr: &mut E,
) -> i32 {
    if cfg.trace {
        let hops = match net::execute_trace(cfg) {
            Ok(h) => h,
            Err(err) => {
                let _ = writeln!(stderr, ";; {err}");
                return err.exit_code();
            }
        };
        for hop in hops {
            emit_warnings(&hop.warnings, stderr);
            match PacketView::parse(&hop.bytes) {
                Ok(pkt) => {
                    let rendered = fmt::render_exchange(cfg, &hop, &pkt);
                    let _ = stdout.write_all(rendered.as_bytes());
                }
                Err(err) => {
                    let _ = writeln!(stderr, ";; {err}");
                    return err.exit_code();
                }
            }
        }
        return 0;
    }

    if cfg.qtype == TYPE_AXFR || cfg.qtype == TYPE_IXFR {
        let frames = match net::execute_xfr(cfg) {
            Ok(f) => f,
            Err(err) => {
                let _ = writeln!(stderr, ";; {err}");
                return err.exit_code();
            }
        };
        for res in frames {
            emit_warnings(&res.warnings, stderr);
            match PacketView::parse(&res.bytes) {
                Ok(pkt) => {
                    let rendered = fmt::render_exchange(cfg, &res, &pkt);
                    let _ = stdout.write_all(rendered.as_bytes());
                }
                Err(err) => {
                    let _ = writeln!(stderr, ";; {err}");
                    return err.exit_code();
                }
            }
        }
        return 0;
    }

    let res = match net::execute_query_with_pool(cfg, pool) {
        Ok(r) => r,
        Err(err) => {
            let _ = writeln!(stderr, ";; {err}");
            return err.exit_code();
        }
    };
    emit_warnings(&res.warnings, stderr);
    let pkt = match PacketView::parse(&res.bytes) {
        Ok(p) => p,
        Err(err) => {
            let _ = writeln!(stderr, ";; {err}");
            return err.exit_code();
        }
    };

    let rendered = fmt::render_exchange(cfg, &res, &pkt);
    let _ = stdout.write_all(rendered.as_bytes());
    0
}
