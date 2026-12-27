//! Entry point for `qdig`.
#![forbid(unsafe_code)]

fn main() {
    let code = qdig::run_cli(std::env::args().skip(1));
    std::process::exit(code);
}
