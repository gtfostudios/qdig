//! CLI, transport, and DNS wire error types with standard DNS CLI exit codes.

use std::fmt;

/// CLI, transport, and DNS wire errors mapped to standard DNS CLI exit codes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum QdigError {
    Usage(String),
    BatchError(String),
    NoReply(String),
    Protocol(String),
}

impl QdigError {
    /// Returns the process exit code (`1` usage, `8` batch error, `9` no reply, `10` protocol error).
    #[must_use]
    pub const fn exit_code(&self) -> i32 {
        match self {
            Self::Usage(_) => 1,
            Self::BatchError(_) => 8,
            Self::NoReply(_) => 9,
            Self::Protocol(_) => 10,
        }
    }
}

impl fmt::Display for QdigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Usage(msg) => write!(f, "{msg}"),
            Self::BatchError(msg) => write!(f, "{msg}"),
            Self::NoReply(msg) => write!(f, "{msg}"),
            Self::Protocol(msg) => write!(f, "{msg}"),
        }
    }
}

impl std::error::Error for QdigError {}
