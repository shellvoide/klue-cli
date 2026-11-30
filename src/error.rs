//! Errors and the exit codes they map to.
//!
//! Exit codes are part of the CLI's contract (scripts and CI read them), so
//! never renumber them:
//!
//! | Code | Meaning |
//! |---|---|
//! | 0 | OK |
//! | 1 | Unexpected error, network failure, or a 5xx from KLUE |
//! | 2 | Usage error |
//! | 3 | Not signed in, or the key was refused (401) |
//! | 4 | Not allowed by the plan: a feature or credits (403) |
//! | 5 | Not found (404) |
//! | 6 | Invalid request or wrong state (400, 409) |
//! | 7 | Too many requests, after retries (429) |
//! | 10 | The `--fail-on` threshold was met |

use std::path::Path;

use crate::{api::ApiError, config::Host};

pub mod exit {
    pub const FAILURE: u8 = 1;
    pub const USAGE: u8 = 2;
    pub const UNAUTHORIZED: u8 = 3;
    pub const FORBIDDEN: u8 = 4;
    pub const NOT_FOUND: u8 = 5;
    pub const INVALID: u8 = 6;
    pub const RATE_LIMITED: u8 = 7;
    pub const FAIL_ON: u8 = 10;
}

#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// KLUE answered with an error status.
    #[error(transparent)]
    Api(#[from] ApiError),
    /// The request got no answer (DNS, TLS, timeout, connection reset).
    #[error("could not reach {host}")]
    Network {
        host: String,
        #[source]
        source: reqwest::Error,
    },
    /// Arguments that clap can't check on its own.
    #[error("{0}")]
    Usage(String),
    /// Not signed in, or the key was refused.
    #[error("{0}")]
    Auth(String),
    /// A file could not be read or written.
    #[error("{path}: {source}")]
    Io {
        path: String,
        #[source]
        source: std::io::Error,
    },
    /// `--fail-on` matched.
    #[error("{0}")]
    FailOn(String),
    /// Exit with this code; everything worth saying was already printed.
    #[error("exit {0}")]
    Exit(u8),
    /// Anything else, already phrased for the person reading it.
    #[error("{0}")]
    Message(String),
}

impl Error {
    pub fn exit_code(&self) -> u8 {
        match self {
            Error::Api(err) => err.exit_code(),
            Error::Usage(_) => exit::USAGE,
            Error::Auth(_) => exit::UNAUTHORIZED,
            Error::FailOn(_) => exit::FAIL_ON,
            Error::Exit(code) => *code,
            Error::Network { .. } | Error::Io { .. } | Error::Message(_) => exit::FAILURE,
        }
    }

    pub fn io(path: impl AsRef<Path>, source: std::io::Error) -> Self {
        Error::Io {
            path: path.as_ref().display().to_string(),
            source,
        }
    }

    pub fn msg(message: impl Into<String>) -> Self {
        Error::Message(message.into())
    }

    pub fn not_signed_in(host: &Host) -> Self {
        Error::Auth(format!(
            "Not signed in to {host}. Run `klue auth login`, or set KLUE_TOKEN to a developer API key."
        ))
    }
}

pub type Result<T, E = Error> = std::result::Result<T, E>;
