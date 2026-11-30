//! Endpoints only some scan types have: test cases (`intel`), API specs,
//! source files, screenshots and input requests.

use std::{
    collections::BTreeMap,
    fs,
    io::{self, IsTerminal},
    path::Path,
};

use anstream::println;
use clap::Subcommand;
use reqwest::{
    Method,
    blocking::multipart::{Form, Part},
};
use serde_json::{Value, json};

use super::common::{Kind, printed_json, save, size_text};
use crate::{
    api::Body,
    commands::{Ctx, body, id},
    error::{Error, Result},
    json::Json,
    output::{self, BOLD, DIM, Table, paint},
};

/// Test cases the agent planned and ran.
pub fn intel(ctx: &Ctx, kind: &Kind, raw: &str, cases: bool) -> Result<()> {
    let id = id(raw)?;
    let reply = ctx.client()?.get(&kind.path(id, "/intel"), &[])?;
    if printed_json(ctx, &reply) {
        return Ok(());
    }
    let value = reply.json()?;
    let summary: BTreeMap<&str, &Value> = value
        .get("test_case_summary")
        .and_then(Value::as_object)
        .map(|map| map.iter().map(|(k, v)| (k.as_str(), v)).collect())
        .unwrap_or_default();
    if summary.is_empty() && value.list("test_cases").is_empty() {
        output::note("No test cases yet.");
        return Ok(());
    }
    let count = |counts: &Value, status: &str| match counts.num(status) {
        Some(n) if n > 0 => n.to_string(),
        _ => paint(DIM, "·"),
    };
    let mut table = Table::new(&["CLASS", "FINDING", "CLEAN", "PENDING", "RUNNING", "N/A"]);
    for (class, counts) in &summary {
        table.row(vec![
            class.to_string(),
            count(counts, "finding"),
            count(counts, "tested_clean"),
            count(counts, "pending"),
            count(counts, "in_progress"),
            count(counts, "not_applicable"),
        ]);
    }
    table.print();
    if let Some(surface) = value.num("surface_count") {
        output::note(paint(DIM, format!("\n{surface} endpoints covered.")));
    }
    if cases {
        println!();
        let mut table = Table::new(&["STATUS", "CLASS", "TARGET", "TITLE"]);
        for case in value.list("test_cases") {
            let class = case
                .str_of("vuln_class")
                .or_else(|| case.str_of("weakness_class"))
                .unwrap_or_default()
                .to_owned();
            table.row(vec![
                output::status(&case.text("status")),
                class,
                output::truncate(&case.text("target"), 50),
                case.text("title"),
            ]);
        }
        table.print();
    } else {
        output::note(paint(DIM, "Each test case: --cases"));
    }
    Ok(())
}

/// The API spec file of an application scan or pentest.
#[derive(Debug, Subcommand)]
pub enum SpecCommand {
    /// Upload an OpenAPI, Postman or GraphQL spec file (set the spec type first)
    #[command(after_help = "\
Examples:
  klue app-scan edit <id> --set api_spec_type=openapi
  klue app-scan spec set <id> openapi.yaml")]
    Set {
        /// Scan ID
        id: String,
        /// The spec file
        file: String,
    },
    /// Remove the uploaded spec file (the spec type stays set)
    Remove {
        /// Scan ID
        id: String,
    },
}

pub fn spec(ctx: &Ctx, kind: &Kind, command: SpecCommand) -> Result<()> {
    match command {
        SpecCommand::Set { id: raw, file } => {
            let path = kind.path(id(&raw)?, "/spec");
            let form = Form::new().part("file", file_part(&file)?);
            let reply = ctx
                .client()?
                .call_long(Method::POST, &path, &[], Body::Form(form))?;
            ctx.done(&reply, format!("Uploaded the spec to the {}.", kind.one));
        }
        SpecCommand::Remove { id: raw } => {
            let path = kind.path(id(&raw)?, "/spec");
            ctx.confirm("Remove the uploaded spec file?")?;
            let reply = ctx.client()?.delete(&path, &[])?;
            ctx.done(&reply, "Removed the spec file.");
        }
    }
    Ok(())
}

/// A multipart `file` part with the file's name and no content type.
pub fn file_part(path: &str) -> Result<Part> {
    let name = Path::new(path)
        .file_name()
        .and_then(|name| name.to_str())
        .ok_or_else(|| Error::Usage(format!("{path} is not a file.")))?
        .to_owned();
    let data = fs::read(path).map_err(|err| Error::io(path, err))?;
    Ok(Part::bytes(data).file_name(name))
}

/// The source files of a code scan, or one file's content.
pub fn files(ctx: &Ctx, kind: &Kind, raw: &str, path: Option<String>) -> Result<()> {
    let id = id(raw)?;
    let client = ctx.client()?;
    if let Some(path) = path {
        let reply = client.get(&kind.path(id, "/files/single"), &[("path", path)])?;
        if !printed_json(ctx, &reply) {
            // Byte for byte into a pipe or file; `output::raw` cleans it for a terminal.
            let file = reply.json_exact()?;
            output::raw(&file["file"].text("content"));
        }
        return Ok(());
    }
    let reply = client.get(&kind.path(id, "/files"), &[])?;
    if printed_json(ctx, &reply) {
        return Ok(());
    }
    let mut table = Table::new(&["PATH", "LANGUAGE", "LINES", "SIZE"]);
    for file in reply.json()?.list("files") {
        table.row(vec![
            file.text("path"),
            file.text("language"),
            file.text("line_count"),
            size_text(file.num("size_bytes").unwrap_or(0).max(0) as u64),
        ]);
    }
    if table.is_empty() {
        output::note("No source files kept for this scan.");
    } else {
        table.print();
    }
    Ok(())
}

/// A pentest's screenshots, or one as a PNG.
pub fn screenshots(
    ctx: &Ctx,
    kind: &Kind,
    raw: &str,
    index: Option<u32>,
    out: Option<String>,
) -> Result<()> {
    let path = kind.path(id(raw)?, "/screenshots");
    let client = ctx.client()?;
    if let Some(index) = index {
        if out.is_none() && io::stdout().is_terminal() {
            return Err(Error::Usage(
                "A screenshot is a PNG image: save it with -o FILE, or pipe it.".into(),
            ));
        }
        let response = client.stream(&path, &[("index", index.to_string())])?;
        return save(response, out.as_deref(), "screenshot");
    }
    let reply = client.get(&path, &[])?;
    if printed_json(ctx, &reply) {
        return Ok(());
    }
    let mut table = Table::new(&["INDEX", "LABEL", "PAGE", "TAKEN"]);
    for shot in reply.json()?.list("screenshots") {
        table.row(vec![
            shot.text("index"),
            output::truncate(&shot.text("label"), 50),
            shot.text("url"),
            paint(DIM, output::relative(&shot.text("timestamp"))),
        ]);
    }
    if table.is_empty() {
        output::note("No screenshots yet.");
    } else {
        table.print();
    }
    Ok(())
}

/// What a pentest is asking you for, newest first.
pub fn requests(ctx: &Ctx, kind: &Kind, raw: &str) -> Result<()> {
    let reply = ctx
        .client()?
        .get(&kind.path(id(raw)?, "/input-requests"), &[])?;
    if printed_json(ctx, &reply) {
        return Ok(());
    }
    let value = reply.json()?;
    let requests = value.list("input_requests");
    if requests.is_empty() {
        output::note("No input requests. Only pentests with human_loop_enabled ask for input.");
        return Ok(());
    }
    for (index, request) in requests.iter().enumerate() {
        if index > 0 {
            println!();
        }
        println!(
            "{}  {}  {}",
            output::status(&request.text("status")),
            paint(BOLD, request.text("title")),
            paint(DIM, request.text("kind"))
        );
        for line in request.text("prompt").lines() {
            println!("    {line}");
        }
        if let Some(url) = request.str_of("live_url") {
            println!("    Live browser: {url}");
        }
        let mut about = vec![request.text("request_id")];
        if let Some(expires) = request.str_of("expires_at") {
            about.push(format!("expires {}", output::relative(expires)));
        }
        println!("    {}", paint(DIM, about.join(" · ")));
    }
    Ok(())
}

/// Answer an input request, or skip it.
pub fn answer(
    ctx: &Ctx,
    kind: &Kind,
    raw: &str,
    request: &str,
    value: Option<String>,
) -> Result<()> {
    let path = kind.path(id(raw)?, &format!("/input-requests/{}", id(request)?));
    let body = match value {
        Some(value) => {
            let value = if value == "-" {
                body::read_text("-")?.trim_end().to_owned()
            } else {
                value
            };
            json!({ "action": "answer", "value": value })
        }
        None => json!({ "action": "skip" }),
    };
    let reply = ctx.client()?.post(&path, body)?;
    let status = reply.json()?.text("status");
    ctx.done(&reply, format!("Request {status}."));
    Ok(())
}
