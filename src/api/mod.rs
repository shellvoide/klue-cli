//! Client for KLUE's developer API: `<host>/api/v1/…`.
//!
//! Every request carries the key as `Authorization: Bearer <key>` and
//! `User-Agent: klue-cli/<version> (<os>; <arch>)`, and goes only to
//! `<host>/api/v1/…`: `url` refuses a path that would leave it. Redirects are
//! never followed: the API has none, and following one could carry a request
//! body somewhere else.
//!
//! Only requests that are safe to repeat are retried: GET, and starting a scan
//! (KLUE refuses a start without charging when no slot is free). They are
//! retried on 429, 502, 503 and 504, honouring `Retry-After`, at most 4 tries
//! in all. Creates, edits and deletes are never retried.

mod error;

use std::{
    thread,
    time::{Duration, Instant},
};

use anstream::eprintln;
use reqwest::{
    Method, Url,
    blocking::{Client as Http, RequestBuilder, Response, multipart::Form},
    header,
    redirect::Policy,
};
use serde_json::Value;

pub use error::ApiError;

use crate::{
    config::Host,
    error::{Error, Result},
    json,
};

pub const VERSION: &str = env!("CARGO_PKG_VERSION");

const TIMEOUT: Duration = Duration::from_secs(30);
/// Console logs and transcripts (up to 64 MB), and uploads.
const LONG_TIMEOUT: Duration = Duration::from_secs(300);
const MAX_TRIES: u32 = 4;
const MAX_WAIT: Duration = Duration::from_secs(60);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Retry {
    Never,
    /// Retry on 429, 502, 503 and 504.
    Transient,
}

pub enum Body {
    Empty,
    Json(Value),
    Bytes {
        data: Vec<u8>,
        content_type: &'static str,
    },
    /// Multipart forms can't be replayed, so they are never retried.
    Form(Form),
}

/// A successful (2xx) response, read as text.
pub struct Reply {
    pub body: String,
}

impl Reply {
    /// The body as JSON, every string made safe to print (`json::clean`).
    pub fn json(&self) -> Result<Value> {
        let mut value = self.json_exact()?;
        json::clean_value(&mut value);
        Ok(value)
    }

    /// The body as JSON exactly as KLUE sent it, for data written somewhere
    /// other than a terminal.
    pub fn json_exact(&self) -> Result<Value> {
        if self.body.trim().is_empty() {
            return Ok(Value::Null);
        }
        serde_json::from_str(&self.body)
            .map_err(|err| Error::msg(format!("KLUE sent a response that isn't JSON ({err})")))
    }
}

pub struct Client {
    http: Http,
    host: String,
    /// `https://klue.example.com`
    origin: String,
    key: Option<String>,
    verbose: bool,
}

pub fn user_agent() -> String {
    format!(
        "klue-cli/{VERSION} ({}; {})",
        std::env::consts::OS,
        std::env::consts::ARCH
    )
}

impl Client {
    pub fn new(host: &Host, key: Option<String>, verbose: bool) -> Result<Self> {
        let http = Http::builder()
            .redirect(Policy::none())
            .user_agent(user_agent())
            .timeout(TIMEOUT)
            .connect_timeout(Duration::from_secs(10))
            .build()
            .map_err(|source| Error::Network {
                host: host.to_string(),
                source,
            })?;
        Ok(Client {
            http,
            host: host.to_string(),
            origin: host.origin().to_owned(),
            key,
            verbose,
        })
    }

    /// Send a request and read the whole response. Error statuses become
    /// `Error::Api`.
    pub fn call(
        &self,
        method: Method,
        path: &str,
        query: &[(&str, String)],
        body: Body,
        retry: Retry,
    ) -> Result<Reply> {
        let response = self.send(method, path, query, body, retry, None)?;
        self.read(response)
    }

    /// `call` with the long timeout and no retries, for uploads.
    pub fn call_long(
        &self,
        method: Method,
        path: &str,
        query: &[(&str, String)],
        body: Body,
    ) -> Result<Reply> {
        let response = self.send(method, path, query, body, Retry::Never, Some(LONG_TIMEOUT))?;
        self.read(response)
    }

    fn read(&self, response: Response) -> Result<Reply> {
        let body = response.text().map_err(|source| self.network(source))?;
        Ok(Reply { body })
    }

    /// GET a response to stream it somewhere (console logs, transcripts,
    /// images), with the long timeout.
    pub fn stream(&self, path: &str, query: &[(&str, String)]) -> Result<Response> {
        self.send(
            Method::GET,
            path,
            query,
            Body::Empty,
            Retry::Transient,
            Some(LONG_TIMEOUT),
        )
    }

    pub fn get(&self, path: &str, query: &[(&str, String)]) -> Result<Reply> {
        self.call(Method::GET, path, query, Body::Empty, Retry::Transient)
    }

    pub fn post(&self, path: &str, body: Value) -> Result<Reply> {
        self.call(Method::POST, path, &[], Body::Json(body), Retry::Never)
    }

    pub fn patch(&self, path: &str, body: Value) -> Result<Reply> {
        self.call(Method::PATCH, path, &[], Body::Json(body), Retry::Never)
    }

    pub fn put(&self, path: &str, body: Value, retry: Retry) -> Result<Reply> {
        self.call(Method::PUT, path, &[], Body::Json(body), retry)
    }

    pub fn delete(&self, path: &str, query: &[(&str, String)]) -> Result<Reply> {
        self.call(Method::DELETE, path, query, Body::Empty, Retry::Never)
    }

    /// The general form: any method, body, retry rule and timeout. Returns the
    /// open response for 2xx.
    pub fn send(
        &self,
        method: Method,
        path: &str,
        query: &[(&str, String)],
        body: Body,
        retry: Retry,
        timeout: Option<Duration>,
    ) -> Result<Response> {
        let url = self.url(path)?;
        let build = || {
            let mut request = self.http.request(method.clone(), url.clone()).query(query);
            if let Some(key) = &self.key {
                request = request.bearer_auth(key);
            }
            if let Some(timeout) = timeout {
                request = request.timeout(timeout);
            }
            request
        };
        if let Body::Form(form) = body {
            return self.execute(build().multipart(form));
        }
        let mut tries = 0;
        loop {
            tries += 1;
            let request = match &body {
                Body::Json(value) => build().json(value),
                Body::Bytes { data, content_type } => build()
                    .header(header::CONTENT_TYPE, *content_type)
                    .body(data.clone()),
                Body::Empty | Body::Form(_) => build(),
            };
            match self.execute(request) {
                Err(Error::Api(err))
                    if retry == Retry::Transient && tries < MAX_TRIES && err.is_transient() =>
                {
                    let wait = err
                        .retry_after
                        .unwrap_or(Duration::from_secs(1 << (tries - 1)))
                        .min(MAX_WAIT);
                    if self.verbose {
                        eprintln!("  HTTP {}, retrying in {}s", err.status, wait.as_secs());
                    }
                    thread::sleep(wait);
                }
                result => return result,
            }
        }
    }

    fn execute(&self, request: RequestBuilder) -> Result<Response> {
        let request = request.build().map_err(|source| self.network(source))?;
        if self.verbose {
            eprintln!("> {} {}", request.method(), request.url());
        }
        let started = Instant::now();
        let response = self
            .http
            .execute(request)
            .map_err(|source| self.network(source))?;
        let status = response.status();
        if self.verbose {
            eprintln!(
                "< {} ({} ms)",
                status.as_u16(),
                started.elapsed().as_millis()
            );
        }
        if status.is_success() {
            return Ok(response);
        }
        let retry_after = response
            .headers()
            .get(header::RETRY_AFTER)
            .and_then(|value| value.to_str().ok())
            .and_then(|value| value.trim().parse::<u64>().ok())
            .map(Duration::from_secs);
        let text = response.text().unwrap_or_default();
        Err(ApiError::new(status, &text, retry_after).into())
    }

    /// `<host>/api/v1<path>`, refused when it would end up anywhere else
    /// (`..`, `%2e%2e` or `\` segments, another host).
    fn url(&self, path: &str) -> Result<Url> {
        let outside = || Error::Usage(format!("`{path}` is not a developer API path (/api/v1/…)."));
        let url = Url::parse(&format!("{}/api/v1{path}", self.origin)).map_err(|_| outside())?;
        if url.origin().ascii_serialization() != self.origin || !url.path().starts_with("/api/v1/")
        {
            return Err(outside());
        }
        Ok(url)
    }

    fn network(&self, source: reqwest::Error) -> Error {
        Error::Network {
            host: self.host.clone(),
            source,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn requests_stay_inside_the_developer_api() {
        let host = Host::parse("https://klue.example.com").unwrap();
        let client = Client::new(&host, None, false).unwrap();
        assert_eq!(
            client.url("/findings?status=open").unwrap().as_str(),
            "https://klue.example.com/api/v1/findings?status=open"
        );
        for path in [
            "/../user/settings",
            "/%2e%2e/user/settings",
            "/scans\\..\\..\\admin",
            "@evil.example/findings",
            "",
        ] {
            assert!(client.url(path).is_err(), "{path:?} should be refused");
        }
    }
}
