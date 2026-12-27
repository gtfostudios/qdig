//! Zero-dependency, zero-copy Rust DNS query CLI modeled on BIND9 `dig`.
#![forbid(unsafe_code)]

pub mod cli;
pub mod enc;
pub mod error;
pub mod fmt;
pub mod net;
pub mod resolv;
pub mod wire;

use std::io::{self, Write};

use crate::cli::{help_text, Config, VERSION};
use crate::wire::PacketView;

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
    let cfg = match Config::parse(args) {
        Ok(c) => c,
        Err(err) => {
            let _ = writeln!(stderr, ";; {err}");
            return err.exit_code();
        }
    };

    if cfg.show_version {
        let _ = writeln!(stdout, "qdig {VERSION}");
        return 0;
    }
    if cfg.show_help {
        let _ = stdout.write_all(help_text().as_bytes());
        return 0;
    }

    if cfg.trace {
        let hops = match net::execute_trace(&cfg) {
            Ok(h) => h,
            Err(err) => {
                let _ = writeln!(stderr, ";; {err}");
                return err.exit_code();
            }
        };
        for hop in hops {
            match PacketView::parse(&hop.bytes) {
                Ok(pkt) => {
                    let rendered = fmt::render_exchange(&cfg, &hop, &pkt);
                    let _ = stdout.write_all(rendered.as_bytes());
                }
                Err(err) => {
                    let _ = writeln!(stderr, ";; {err}");
                    return err.exit_code();
                }
            }
        }
        let _ = stdout.flush();
        return 0;
    }

    let res = match net::execute_query(&cfg) {
        Ok(r) => r,
        Err(err) => {
            let _ = writeln!(stderr, ";; {err}");
            return err.exit_code();
        }
    };
    let pkt = match PacketView::parse(&res.bytes) {
        Ok(p) => p,
        Err(err) => {
            let _ = writeln!(stderr, ";; {err}");
            return err.exit_code();
        }
    };

    let rendered = fmt::render_exchange(&cfg, &res, &pkt);
    let _ = stdout.write_all(rendered.as_bytes());
    let _ = stdout.flush();
    0
}
