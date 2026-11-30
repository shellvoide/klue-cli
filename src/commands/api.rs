//! `klue api METHOD PATH`: call any developer API endpoint and print the
//! response body as it is. Paths outside KLUE's endpoint list answer 404.

use clap::{Args as ClapArgs, ValueEnum};
use reqwest::Method;
use serde_json::Value;

use super::{Ctx, body};
use crate::{
    api::{Body, Retry},
    error::{Error, Result},
    output,
};

#[derive(Debug, ClapArgs)]
#[command(after_help = "\
Examples:
  klue api GET /findings -q severity=critical,high
  klue api PATCH /findings -f id=<finding-id> -f status=resolved
  klue api POST /scans/code-scans --input scan.json")]
pub struct Args {
    /// HTTP method
    #[arg(value_enum, ignore_case = true)]
    method: HttpMethod,
    /// Path under /api/v1, such as /findings or /scans/code-scans/<id>
    path: String,
    /// Body field as key=value (JSON values are sent as JSON, @file sends a file's text)
    #[arg(short = 'f', long = "field", value_name = "KEY=VALUE")]
    fields: Vec<String>,
    /// Query parameter as key=value
    #[arg(short = 'q', long = "query", value_name = "KEY=VALUE")]
    query: Vec<String>,
    /// Read the JSON body from a file, or - for stdin
    #[arg(long, value_name = "FILE", conflicts_with = "fields")]
    input: Option<String>,
}

#[derive(Clone, Copy, Debug, ValueEnum)]
enum HttpMethod {
    Get,
    Post,
    Put,
    Patch,
    Delete,
}

pub fn run(ctx: &Ctx, args: Args) -> Result<()> {
    let path = normalize(&args.path)?;
    let query = body::pairs(&args.query)?;
    let request_body = if let Some(input) = &args.input {
        let text = body::read_text(input)?;
        let value: Value = serde_json::from_str(&text)
            .map_err(|err| Error::Usage(format!("{input} is not valid JSON: {err}")))?;
        Body::Json(value)
    } else if args.fields.is_empty() {
        Body::Empty
    } else {
        Body::Json(Value::Object(body::object(None, &args.fields)?))
    };
    let method = match args.method {
        HttpMethod::Get => Method::GET,
        HttpMethod::Post => Method::POST,
        HttpMethod::Put => Method::PUT,
        HttpMethod::Patch => Method::PATCH,
        HttpMethod::Delete => Method::DELETE,
    };
    let retry = if method == Method::GET {
        Retry::Transient
    } else {
        Retry::Never
    };
    match ctx
        .client()?
        .call(method, &path, &query, request_body, retry)
    {
        Ok(reply) => {
            output::raw(&reply.body);
            Ok(())
        }
        Err(Error::Api(err)) => {
            if let Some(body) = &err.body {
                output::raw(&body.to_string());
            }
            Err(Error::Api(err))
        }
        Err(other) => Err(other),
    }
}

/// `/findings`, `findings` and `/api/v1/findings` all mean `/findings`.
fn normalize(path: &str) -> Result<String> {
    let path = path.trim();
    if path.contains("://") {
        return Err(Error::Usage(
            "Give a path such as /findings, not a full URL. Use --host to pick the KLUE.".into(),
        ));
    }
    let path = path.strip_prefix("/api/v1").unwrap_or(path);
    let path = if path.starts_with('/') {
        path.to_owned()
    } else {
        format!("/{path}")
    };
    if path.split(['/', '?']).any(|segment| segment == "..") {
        return Err(Error::Usage("The path can't contain `..`.".into()));
    }
    Ok(path)
}
