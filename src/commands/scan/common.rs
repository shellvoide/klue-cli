//! What every scan type has: list, view, create, edit, start, continue,
//! cancel, delete, watch, run, logs, console and transcript.
//!
//! All four types start, continue and cancel with `PUT {action}` on the scan
//! and wrap the scan object in `scan`.

use std::{
    fs::File,
    io::{self, BufRead, BufReader, IsTerminal, Write},
    thread,
    time::{Duration, Instant},
};

use anstream::println;
use clap::{Args, Subcommand, ValueEnum};
use reqwest::blocking::Response;
use serde_json::{Map, Value, json};

use crate::{
    api::{Client, Reply, Retry},
    commands::{Ctx, body, id, page_footer},
    error::{Error, Result},
    json::{self, Json},
    output::{self, BOLD, CYAN, DIM, Table, paint, severity_style},
};

/// One scan type.
pub struct Kind {
    /// URL segment: `/scans/<slug>`.
    pub slug: &'static str,
    /// The CLI command, such as `code-scan`.
    pub command: &'static str,
    /// "code scan"
    pub one: &'static str,
    /// "code scans"
    pub many: &'static str,
}

impl Kind {
    pub fn base(&self) -> String {
        format!("/scans/{}", self.slug)
    }

    /// A path under one scan; `id` must have been checked with `id()`.
    pub fn path(&self, id: &str, rest: &str) -> String {
        format!("/scans/{}/{id}{rest}", self.slug)
    }
}

/// Severities from most to least severe, with the letter used in tables.
const SEVERITIES: [(&str, char); 5] = [
    ("critical", 'C'),
    ("high", 'H'),
    ("medium", 'M'),
    ("low", 'L'),
    ("info", 'I'),
];

const DONE: [&str; 3] = ["completed", "failed", "cancelled"];

/// Network failures in a row that `watch` rides out before giving up.
const MAX_UNREACHABLE: u32 = 5;

/* ── Arguments ─────────────────────────────────────────────────── */

/// Filters every scan list has.
#[derive(Debug, Args)]
pub struct ListArgs {
    /// Only these statuses (comma-separated; `queued` also lists drafts)
    #[arg(long, value_delimiter = ',', value_parser = ["running", "queued", "completed", "failed", "cancelled"])]
    status: Vec<String>,
    /// Only scans with these findings
    #[arg(long, value_enum)]
    findings: Option<FindingsFilter>,
    /// Only scans created in the last N days
    #[arg(long, value_parser = ["1", "7", "30", "90"])]
    days: Option<String>,
    /// Search names and targets
    #[arg(short, long)]
    search: Option<String>,
    /// Page to show
    #[arg(long, default_value_t = 1, value_parser = clap::value_parser!(u32).range(1..))]
    page: u32,
}

#[derive(Clone, Copy, Debug, ValueEnum)]
enum FindingsFilter {
    Any,
    Critical,
    CriticalHigh,
    None,
}

/// `--set` and `--body`, for create and edit.
#[derive(Debug, Args)]
pub struct BodyArgs {
    /// Set any API field: key=value (JSON values are parsed, @FILE reads a file).
    /// Create uses camelCase names, edit snake_case
    #[arg(long, value_name = "KEY=VALUE")]
    pub set: Vec<String>,
    /// JSON object with the request fields, or - for stdin. Flags override it
    #[arg(long, value_name = "FILE")]
    pub body: Option<String>,
}

impl BodyArgs {
    pub fn object(&self) -> Result<Map<String, Value>> {
        body::object(self.body.as_deref(), &self.set)
    }
}

/// How `watch` polls and when it fails.
#[derive(Debug, Args)]
pub struct PollArgs {
    /// Seconds between checks (at least 10)
    #[arg(long, default_value_t = 15, value_parser = clap::value_parser!(u64).range(10..))]
    interval: u64,
    /// Exit with code 10 when the scan finds anything at or above this severity
    #[arg(long, value_enum, value_name = "SEVERITY")]
    fail_on: Option<Severity>,
}

/// `--wait` for commands that start a scan.
#[derive(Debug, Args)]
pub struct WaitArgs {
    /// Wait for the scan to finish, showing its progress
    #[arg(long)]
    wait: bool,
    #[command(flatten)]
    poll: PollArgs,
}

impl WaitArgs {
    /// `--fail-on` implies `--wait`.
    fn active(&self) -> bool {
        self.wait || self.poll.fail_on.is_some()
    }
}

#[derive(Clone, Copy, Debug, ValueEnum)]
enum Severity {
    Critical,
    High,
    Medium,
    Low,
    Info,
}

/// The commands every scan type has, besides list, create and run.
#[derive(Debug, Subcommand)]
pub enum Common {
    /// Show a scan: status, progress, settings and its most severe findings
    View {
        /// Scan ID
        id: String,
    },
    /// Change a scan's settings (not while it is queued or running)
    #[command(after_help = "\
Examples:
  klue code-scan edit <id> --budget 120 --set branch=release/2026.11
  klue pentest edit <id> --set 'scope_items=[\"subdomains\",\"auth_bypass\"]'")]
    Edit {
        /// Scan ID
        id: String,
        /// New name
        #[arg(long)]
        name: Option<String>,
        /// New time budget, in minutes
        #[arg(long, value_name = "MINUTES")]
        budget: Option<u32>,
        #[command(flatten)]
        fields: BodyArgs,
    },
    /// Run a draft, or run a finished scan again from scratch (clears its results)
    Start {
        /// Scan ID
        id: String,
        #[command(flatten)]
        wait: WaitArgs,
    },
    /// Run a finished, failed or cancelled scan again from where it stopped, keeping its results
    Continue {
        /// Scan ID
        id: String,
        /// Time budget for the new run, in minutes
        #[arg(long, value_name = "MINUTES")]
        budget: Option<u32>,
        /// Keep working for the whole budget instead of finishing early
        #[arg(long)]
        aggressive: bool,
        /// An instruction for the agent for this run (up to 1,000 characters)
        #[arg(long, value_name = "TEXT")]
        directive: Option<String>,
        #[command(flatten)]
        wait: WaitArgs,
    },
    /// Stop a queued or running scan
    Cancel {
        /// Scan ID
        id: String,
    },
    /// Delete a scan and its findings (not while it is queued or running)
    Delete {
        /// Scan ID
        id: String,
    },
    /// Follow a scan until it finishes, then show what it found
    #[command(after_help = "\
Examples:
  klue code-scan watch <id>
  klue pentest watch <id> --interval 30
  klue app-scan watch <id> --fail-on high")]
    Watch {
        /// Scan ID
        id: String,
        #[command(flatten)]
        poll: PollArgs,
    },
    /// Show the agent's log, oldest first (the latest 500 lines by default)
    Logs {
        /// Scan ID
        id: String,
        /// Show the lines older than this log line ID instead (200 at a time)
        #[arg(long, value_name = "LOG_ID")]
        before: Option<u64>,
        /// Read back through every older line
        #[arg(long)]
        all: bool,
    },
    /// Print the server's console log of the last finished run (plain text)
    Console {
        /// Scan ID
        id: String,
        /// Write it to this file instead of stdout
        #[arg(short, long, value_name = "FILE")]
        output: Option<String>,
    },
    /// Print the agent's full transcript of the last finished run (NDJSON)
    Transcript {
        /// Scan ID
        id: String,
        /// Write it to this file instead of stdout
        #[arg(short, long, value_name = "FILE")]
        output: Option<String>,
    },
}

pub fn run(ctx: &Ctx, kind: &Kind, command: Common) -> Result<()> {
    match command {
        Common::View { id } => view(ctx, kind, &id),
        Common::Edit {
            id,
            name,
            budget,
            fields,
        } => edit(ctx, kind, &id, name, budget, &fields),
        Common::Start { id, wait } => start(ctx, kind, &id, &wait),
        Common::Continue {
            id,
            budget,
            aggressive,
            directive,
            wait,
        } => resume(ctx, kind, &id, budget, aggressive, directive, &wait),
        Common::Cancel { id } => cancel(ctx, kind, &id),
        Common::Delete { id } => delete(ctx, kind, &id),
        Common::Watch { id: raw, poll } => {
            let id = id(&raw)?;
            watch(ctx, &ctx.client()?, kind, id, &poll, false)
        }
        Common::Logs { id, before, all } => logs(ctx, kind, &id, before, all),
        Common::Console { id: raw, output } => {
            let path = kind.path(id(&raw)?, "/console");
            save(
                ctx.client()?.stream(&path, &[])?,
                output.as_deref(),
                "console log",
            )
        }
        Common::Transcript { id: raw, output } => {
            let path = kind.path(id(&raw)?, "/transcript");
            save(
                ctx.client()?.stream(&path, &[])?,
                output.as_deref(),
                "transcript",
            )
        }
    }
}

/* ── Helpers for the type modules ──────────────────────────────── */

/// Put `value` in a request body when it was given.
pub fn set(body: &mut Map<String, Value>, key: &str, value: Option<impl Into<Value>>) {
    if let Some(value) = value {
        body.insert(key.to_owned(), value.into());
    }
}

/// The type's own list filters, leaving out those not given.
pub fn present<const N: usize>(
    pairs: [(&'static str, Option<String>); N],
) -> Vec<(&'static str, String)> {
    pairs
        .into_iter()
        .filter_map(|(key, value)| Some((key, value?)))
        .collect()
}

/// A kebab-case CLI value as KLUE spells it (`smart-contract` → `smart_contract`).
pub fn api_value(value: &str) -> String {
    value.replace('-', "_")
}

/// Comma-separated values for a list filter, as KLUE spells them.
pub fn api_values(values: &[String]) -> Option<String> {
    (!values.is_empty()).then(|| {
        values
            .iter()
            .map(|v| api_value(v))
            .collect::<Vec<_>>()
            .join(",")
    })
}

/// "6.7 KB", "48.2 MB".
pub fn size_text(bytes: u64) -> String {
    match bytes {
        0..1_000 => format!("{bytes} B"),
        1_000..1_000_000 => format!("{:.1} KB", bytes as f64 / 1e3),
        _ => format!("{:.1} MB", bytes as f64 / 1e6),
    }
}

/// Write a streamed response to a file, or to stdout. Files and pipes get it
/// byte for byte; a terminal gets it line by line without control characters,
/// because logs carry text from the scanned targets (`json::clean`).
pub fn save(mut response: Response, out: Option<&str>, what: &str) -> Result<()> {
    let truncated = response
        .headers()
        .get("x-log-truncated")
        .and_then(|value| value.to_str().ok())
        == Some("1");
    match out {
        Some(path) => {
            let mut file = File::create(path).map_err(|err| Error::io(path, err))?;
            io::copy(&mut response, &mut file).map_err(|err| Error::io(path, err))?;
            output::success(format!("Saved the {what} to {path}."));
        }
        None => {
            let mut stdout = io::stdout().lock();
            let written = if stdout.is_terminal() {
                copy_clean(response, &mut stdout)
            } else {
                io::copy(&mut response, &mut stdout).map(drop)
            };
            match written.and_then(|()| stdout.flush()) {
                Err(err) if err.kind() != io::ErrorKind::BrokenPipe => {
                    return Err(Error::io("stdout", err));
                }
                _ => {}
            }
        }
    }
    if truncated {
        output::warn(format!("The {what} reached KLUE's size limit and was cut."));
    }
    Ok(())
}

/// Copy text line by line with `json::clean` applied.
fn copy_clean(response: Response, out: &mut impl Write) -> io::Result<()> {
    let mut reader = BufReader::new(response);
    let mut line = Vec::new();
    loop {
        line.clear();
        if reader.read_until(b'\n', &mut line)? == 0 {
            return Ok(());
        }
        out.write_all(json::clean(&String::from_utf8_lossy(&line)).as_bytes())?;
    }
}

/// Print a list response as-is with `--json`; true when it did.
pub fn printed_json(ctx: &Ctx, reply: &Reply) -> bool {
    if ctx.json {
        output::raw(&reply.body);
    }
    ctx.json
}

/* ── List and view ─────────────────────────────────────────────── */

/// `GET /scans/<slug>` with the shared filters plus the type's own (`extra`).
pub fn list(
    ctx: &Ctx,
    kind: &Kind,
    args: &ListArgs,
    extra: Vec<(&'static str, String)>,
) -> Result<()> {
    let mut query = vec![("page", args.page.to_string())];
    if let Some(status) = api_values(&args.status) {
        query.push(("status", status));
    }
    if let Some(findings) = args.findings {
        let name = findings
            .to_possible_value()
            .map(|value| api_value(value.get_name()))
            .unwrap_or_default();
        query.push(("findings", name));
    }
    if let Some(days) = &args.days {
        query.push(("days", days.clone()));
    }
    if let Some(search) = &args.search {
        query.push(("q", search.clone()));
    }
    query.extend(extra);
    let reply = ctx.client()?.get(&kind.base(), &query)?;
    if printed_json(ctx, &reply) {
        return Ok(());
    }
    let page = reply.json()?;
    let mut table = Table::new(&["ID", "NAME", "STATUS", "FINDINGS", "CREATED"]);
    for scan in page.list("scans") {
        table.row(vec![
            scan.text("id"),
            output::truncate(&scan.text("name"), 40),
            status_text(scan),
            letters(&scan["findings_by_severity"]),
            paint(DIM, output::relative(&scan.text("created_at"))),
        ]);
    }
    if table.is_empty() {
        output::note(format!("No {} match.", kind.many));
        return Ok(());
    }
    table.print();
    page_footer(&page, kind.many);
    Ok(())
}

/// `1C 2H 3M`, coloured; `—` when there are none.
fn letters(counts: &Value) -> String {
    let parts: Vec<String> = SEVERITIES
        .iter()
        .filter_map(|(severity, letter)| {
            let count = counts.num(severity).filter(|n| *n > 0)?;
            Some(paint(severity_style(severity), format!("{count}{letter}")))
        })
        .collect();
    if parts.is_empty() {
        paint(DIM, "—")
    } else {
        parts.join(" ")
    }
}

/// `1 critical, 2 high`; `none` when there are none.
fn counts_text(counts: &Value) -> String {
    let parts: Vec<String> = SEVERITIES
        .iter()
        .filter_map(|(severity, _)| {
            let count = counts.num(severity).filter(|n| *n > 0)?;
            Some(format!("{count} {}", output::severity(severity, 0)))
        })
        .collect();
    if parts.is_empty() {
        "none".into()
    } else {
        parts.join(", ")
    }
}

/// The status, with progress while the scan runs.
fn status_text(scan: &Value) -> String {
    let status = scan.text("status");
    let mut text = output::status(&status);
    if matches!(status.as_str(), "running" | "queued")
        && let Some(progress) = scan.num("progress")
    {
        text.push_str(&format!(" {progress}%"));
    }
    text
}

/// `GET` one scan: the reply and its parsed body (the scan is under `scan`).
fn detail(client: &Client, kind: &Kind, id: &str) -> Result<(Reply, Value)> {
    let reply = client.get(&kind.path(id, ""), &[])?;
    let value = reply.json()?;
    Ok((reply, value))
}

fn view(ctx: &Ctx, kind: &Kind, raw: &str) -> Result<()> {
    let id = id(raw)?;
    let (reply, value) = detail(&ctx.client()?, kind, id)?;
    if printed_json(ctx, &reply) {
        return Ok(());
    }
    let scan = &value["scan"];
    println!("{}", paint(BOLD, scan.text("name")));
    println!();
    let mut status = status_text(scan);
    if let Some(stage) = scan.str_of("current_stage") {
        status.push_str(&format!(" · {stage}"));
    }
    let budget = scan
        .num("time_budget_mins")
        .map(|mins| format!("{mins} min"))
        .unwrap_or_default();
    let repository = scan
        .str_of("repository_full_name")
        .or_else(|| scan.str_of("repository_url"))
        .unwrap_or_default()
        .to_owned();
    let branch = scan
        .str_of("branch")
        .or_else(|| scan.str_of("repository_branch"))
        .unwrap_or_default()
        .to_owned();
    let mode = scan
        .str_of("target_type")
        .or_else(|| scan.str_of("scan_type"))
        .unwrap_or_default()
        .to_owned();
    let time = |key: &str| scan.str_of(key).map(output::datetime).unwrap_or_default();
    output::fields(&[
        ("ID", scan.text("id")),
        ("Status", status),
        ("Target", scan.text("target_url")),
        ("Repository", repository),
        ("Branch", branch),
        ("Package", scan.text("package_name")),
        ("APK", scan.text("apk_filename")),
        ("Mode", mode),
        ("Environment", scan.text("environment")),
        ("Budget", budget),
        ("Created", time("created_at")),
        ("Started", time("started_at")),
        ("Completed", time("completed_at")),
        ("Findings", counts_text(&scan["findings_by_severity"])),
    ]);
    print_findings(&value, id);
    Ok(())
}

/// Up to 10 findings, most severe first, and where to see the rest.
fn print_findings(value: &Value, id: &str) {
    let scan = &value["scan"];
    let mut findings: Vec<&Value> = scan.list("findings").iter().collect();
    if findings.is_empty() {
        return;
    }
    let rank = |finding: &Value| {
        let severity = finding.text("severity");
        SEVERITIES
            .iter()
            .position(|(name, _)| *name == severity)
            .unwrap_or(SEVERITIES.len())
    };
    findings.sort_by_key(|finding| rank(finding));
    println!();
    for finding in findings.iter().take(10) {
        println!(
            "{}  {}",
            output::severity(&finding.text("severity"), 8),
            finding.text("title")
        );
    }
    let total = scan
        .num("findings_count")
        .unwrap_or(findings.len() as i64)
        .max(findings.len() as i64);
    if total > 10 || value.flag("findings_truncated") {
        output::note(paint(
            DIM,
            format!("\n{total} findings in all: klue finding list --scan {id}"),
        ));
    }
}

/* ── Create, edit, start, continue, cancel, delete ─────────────── */

/// `POST` a new scan; returns the reply and the new scan's ID.
fn create_scan(client: &Client, kind: &Kind, body: Map<String, Value>) -> Result<(Reply, String)> {
    let reply = client.post(&kind.base(), Value::Object(body))?;
    let value = reply.json()?;
    let id = value["scan"]
        .str_of("id")
        .ok_or_else(|| Error::msg("KLUE didn't send the new scan's ID."))?
        .to_owned();
    if let Some(error) = value.get("uploadError").filter(|error| !error.is_null()) {
        output::warn(format!(
            "The scan was created without its APK: {} ({}, ref {}). Attach one with `klue {} attach {id}` before starting it.",
            error.text("error"),
            error.text("code"),
            error.text("ref"),
            kind.command
        ));
    }
    Ok((reply, id))
}

/// Create a draft: its ID on stdout (the raw body with `--json`).
pub fn create(ctx: &Ctx, kind: &Kind, body: Map<String, Value>) -> Result<()> {
    let (reply, id) = create_scan(&ctx.client()?, kind, body)?;
    if !printed_json(ctx, &reply) {
        println!("{id}");
        output::success(format!(
            "Created the {} as a draft. Start it with `klue {} start {id}`.",
            kind.one, kind.command
        ));
    }
    Ok(())
}

/// Create and start, and with `--wait` follow it to the end.
pub fn create_and_start(
    ctx: &Ctx,
    kind: &Kind,
    body: Map<String, Value>,
    wait: &WaitArgs,
) -> Result<()> {
    let client = ctx.client()?;
    let (reply, id) = create_scan(&client, kind, body)?;
    if !ctx.json {
        println!("{id}");
        output::success(format!("Created the {}.", kind.one));
    }
    let started = client.put(
        &kind.path(&id, ""),
        json!({ "action": "start" }),
        Retry::Transient,
    );
    if let Err(err) = started {
        output::warn(format!(
            "The {} {id} was created as a draft but didn't start.",
            kind.one
        ));
        return Err(err);
    }
    if wait.active() {
        if !ctx.json {
            output::success("Started.");
        }
        return watch(ctx, &client, kind, &id, &wait.poll, true);
    }
    if !printed_json(ctx, &reply) {
        output::success(format!(
            "Started. Follow it with `klue {} watch {id}`.",
            kind.command
        ));
    }
    Ok(())
}

fn edit(
    ctx: &Ctx,
    kind: &Kind,
    raw: &str,
    name: Option<String>,
    budget: Option<u32>,
    fields: &BodyArgs,
) -> Result<()> {
    let id = id(raw)?;
    let mut body = fields.object()?;
    set(&mut body, "name", name);
    set(&mut body, "time_budget_mins", budget);
    if body.is_empty() {
        return Err(Error::Usage(
            "Nothing to change: give --name, --budget, --set or --body.".into(),
        ));
    }
    let reply = ctx
        .client()?
        .patch(&kind.path(id, ""), Value::Object(body))?;
    ctx.done(&reply, format!("Saved the {}.", kind.one));
    Ok(())
}

/// `PUT {action, …}` on a scan, then report or follow it.
fn act(ctx: &Ctx, kind: &Kind, id: &str, body: Value, wait: &WaitArgs, done: &str) -> Result<()> {
    let client = ctx.client()?;
    let reply = client.put(&kind.path(id, ""), body, Retry::Transient)?;
    if wait.active() {
        if !ctx.json {
            output::success(done);
        }
        return watch(ctx, &client, kind, id, &wait.poll, true);
    }
    ctx.done(
        &reply,
        format!("{done} Follow it with `klue {} watch {id}`.", kind.command),
    );
    Ok(())
}

fn start(ctx: &Ctx, kind: &Kind, raw: &str, wait: &WaitArgs) -> Result<()> {
    let id = id(raw)?;
    act(
        ctx,
        kind,
        id,
        json!({ "action": "start" }),
        wait,
        "Started.",
    )
}

fn resume(
    ctx: &Ctx,
    kind: &Kind,
    raw: &str,
    budget: Option<u32>,
    aggressive: bool,
    directive: Option<String>,
    wait: &WaitArgs,
) -> Result<()> {
    let id = id(raw)?;
    let mut body = Map::new();
    body.insert("action".into(), "continue".into());
    set(&mut body, "continuation_budget_mins", budget);
    set(
        &mut body,
        "continuation_aggressive",
        aggressive.then_some(true),
    );
    set(&mut body, "operator_directive", directive);
    act(ctx, kind, id, Value::Object(body), wait, "Continued.")
}

fn cancel(ctx: &Ctx, kind: &Kind, raw: &str) -> Result<()> {
    let id = id(raw)?;
    let reply = ctx.client()?.put(
        &kind.path(id, ""),
        json!({ "action": "cancel" }),
        Retry::Never,
    )?;
    ctx.done(&reply, format!("Cancelled the {}.", kind.one));
    Ok(())
}

fn delete(ctx: &Ctx, kind: &Kind, raw: &str) -> Result<()> {
    let id = id(raw)?;
    ctx.confirm(&format!(
        "Delete this {} and its findings permanently?",
        kind.one
    ))?;
    let reply = ctx.client()?.delete(&kind.path(id, ""), &[])?;
    ctx.done(&reply, format!("Deleted the {}.", kind.one));
    Ok(())
}

/* ── Watch ─────────────────────────────────────────────────────── */

/// Poll until the scan is completed, failed or cancelled. `started`: the
/// scan was just started, so give it a few polls to leave `draft`.
fn watch(
    ctx: &Ctx,
    client: &Client,
    kind: &Kind,
    id: &str,
    poll: &PollArgs,
    started: bool,
) -> Result<()> {
    let begun = Instant::now();
    let mut last = String::new();
    let mut polls = 0;
    // Network failures in a row; a long watch shouldn't end on one dropped connection.
    let mut unreachable = 0;
    loop {
        let (reply, value) = match detail(client, kind, id) {
            Ok(found) => {
                unreachable = 0;
                found
            }
            Err(Error::Network { .. }) if unreachable < MAX_UNREACHABLE => {
                unreachable += 1;
                output::warn("Couldn't reach KLUE. Trying again.");
                thread::sleep(Duration::from_secs(poll.interval));
                continue;
            }
            Err(err) => return Err(err),
        };
        let scan = &value["scan"];
        let status = scan.text("status");
        if status == "draft" && (!started || polls >= 3) {
            return Err(Error::Usage(format!(
                "This {} is a draft and hasn't been started. Start it with `klue {} start {id} --wait`.",
                kind.one, kind.command
            )));
        }
        let mut line = status_text(scan);
        if let Some(stage) = scan.str_of("current_stage") {
            line.push_str(&format!("  {stage}"));
        }
        if line != last {
            output::note(format!(
                "{}  {line}",
                paint(DIM, format!("{:>7}", elapsed(begun.elapsed())))
            ));
            last = line;
        }
        if DONE.contains(&status.as_str()) {
            return finish(ctx, kind, id, &reply, &value, &status, poll.fail_on);
        }
        polls += 1;
        thread::sleep(Duration::from_secs(poll.interval));
    }
}

/// "45s", "4m12s", "1h05m".
fn elapsed(duration: Duration) -> String {
    let secs = duration.as_secs();
    match secs {
        0..60 => format!("{secs}s"),
        60..3_600 => format!("{}m{:02}s", secs / 60, secs % 60),
        _ => format!("{}h{:02}m", secs / 3_600, secs % 3_600 / 60),
    }
}

fn finish(
    ctx: &Ctx,
    kind: &Kind,
    id: &str,
    reply: &Reply,
    value: &Value,
    status: &str,
    fail_on: Option<Severity>,
) -> Result<()> {
    let counts = &value["scan"]["findings_by_severity"];
    if !printed_json(ctx, reply) {
        // `counts_text` is coloured, so it can't sit inside `paint(DIM, …)`: each
        // colour's reset would end the dim part-way through the line.
        println!(
            "{} {}  {} {}",
            paint(BOLD, value["scan"].text("name")),
            output::status(status),
            paint(DIM, "findings:"),
            counts_text(counts)
        );
        print_findings(value, id);
    }
    if status != "completed" {
        return Err(Error::msg(format!("The {} {status}.", kind.one)));
    }
    if let Some(threshold) = fail_on {
        let found: i64 = SEVERITIES[..=threshold as usize]
            .iter()
            .map(|(severity, _)| counts.num(severity).unwrap_or(0).max(0))
            .sum();
        if found > 0 {
            let (name, _) = SEVERITIES[threshold as usize];
            let plural = if found == 1 { "" } else { "s" };
            return Err(Error::FailOn(format!(
                "{found} finding{plural} at {name} severity or above."
            )));
        }
    }
    Ok(())
}

/* ── Logs ──────────────────────────────────────────────────────── */

fn logs(ctx: &Ctx, kind: &Kind, raw: &str, before: Option<u64>, all: bool) -> Result<()> {
    let id = id(raw)?;
    let client = ctx.client()?;
    let lowest = |lines: &[Value]| lines.iter().filter_map(|line| line.num("id")).min();
    let (mut lines, mut has_older, mut cursor) = match before {
        Some(before) => (Vec::new(), true, Some(before as i64)),
        None => {
            let (_, value) = detail(&client, kind, id)?;
            let lines = value["scan"].list("agent_log").to_vec();
            let cursor = lowest(&lines);
            (lines, value.flag("agent_log_truncated"), cursor)
        }
    };
    let path = kind.path(id, "/logs");
    let mut pages = 0;
    while has_older && (all || (before.is_some() && pages == 0)) {
        let Some(below) = cursor else { break };
        let page = client
            .get(&path, &[("before", below.to_string())])?
            .json()?;
        let older = page.list("logs");
        has_older = page.flag("has_older") && !older.is_empty();
        cursor = lowest(older).or(cursor);
        lines.extend_from_slice(older);
        pages += 1;
    }
    lines.sort_by_key(|line| line.num("id").unwrap_or(0));
    if ctx.json {
        output::raw(&json!({ "logs": lines, "has_older": has_older }).to_string());
        return Ok(());
    }
    if lines.is_empty() {
        output::note("No agent log lines yet.");
    }
    for line in &lines {
        println!(
            "{} {}: {}",
            paint(
                DIM,
                format!("[{}]", output::datetime(&line.text("timestamp")))
            ),
            paint(CYAN, line.text("role")),
            line.text("content")
        );
    }
    if has_older && let Some(below) = cursor {
        output::note(paint(
            DIM,
            format!("\nOlder lines: --before {below}, or --all for every line."),
        ));
    }
    Ok(())
}
