//! An error answer from KLUE.

use std::{fmt, time::Duration};

use reqwest::StatusCode;
use serde_json::Value;

use crate::{error::exit, json};

#[derive(Debug)]
pub struct ApiError {
    pub status: u16,
    /// `error` from the JSON body: a message, or a code such as
    /// `authorization_pending` on the sign-in endpoints.
    pub error: Option<String>,
    /// `reason` (or `code`) from the body, when KLUE gives one.
    pub reason: Option<String>,
    /// The body, when it was JSON (credit errors carry a `quota` object).
    pub body: Option<Value>,
    pub retry_after: Option<Duration>,
}

impl ApiError {
    pub fn new(status: StatusCode, text: &str, retry_after: Option<Duration>) -> Self {
        let body: Option<Value> = serde_json::from_str(text).ok();
        // Printed on the terminal, so cleaned like any other text from KLUE.
        let field = |key: &str| {
            body.as_ref()
                .and_then(|b| b.get(key))
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
                .map(|s| json::clean(s).into_owned())
        };
        ApiError {
            status: status.as_u16(),
            error: field("error").or_else(|| field("message")),
            reason: field("reason").or_else(|| field("code")),
            body,
            retry_after,
        }
    }

    pub fn message(&self) -> String {
        match &self.error {
            Some(error) => error.clone(),
            None => StatusCode::from_u16(self.status)
                .ok()
                .and_then(|s| s.canonical_reason())
                .map_or_else(|| format!("HTTP {}", self.status), str::to_owned),
        }
    }

    pub fn exit_code(&self) -> u8 {
        match self.status {
            401 => exit::UNAUTHORIZED,
            403 => exit::FORBIDDEN,
            404 => exit::NOT_FOUND,
            400 | 405 | 409 | 413 | 415 | 422 => exit::INVALID,
            429 => exit::RATE_LIMITED,
            _ => exit::FAILURE,
        }
    }

    pub fn is_transient(&self) -> bool {
        matches!(self.status, 429 | 502 | 503 | 504)
    }

    /// What to do next, for the statuses where KLUE's message alone may not say.
    pub fn hint(&self) -> Option<&'static str> {
        match self.status {
            300..=399 => Some(
                "KLUE answered with a redirect, which the CLI doesn't follow. Check the address in --host, KLUE_HOST or `klue config get host`.",
            ),
            401 => Some(
                "The key may be revoked or expired, lack the permission this needs, or the scan type may not be on your plan. Check with `klue auth status`.",
            ),
            404 => Some(
                "Check the ID. A key only sees the scans and findings of the account that made it.",
            ),
            429 => Some(
                "All your scan slots are busy, or requests came too fast. Try again in a little while.",
            ),
            500..=599 => {
                Some("KLUE had a problem. Try again; if it keeps happening, contact support.")
            }
            _ => None,
        }
    }
}

impl fmt::Display for ApiError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} (HTTP {})", self.message(), self.status)
    }
}

impl std::error::Error for ApiError {}
