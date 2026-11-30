//! `klue finding`: findings from every scan type (`/findings`).
//!
//! Finding IDs are long (they carry the scan and the finding), so lists print
//! a block per finding with the ID on its own line.

use anstream::println;
use clap::{Args, Subcommand, ValueEnum};
use serde_json::{Value, json};

use super::{Ctx, body, id, page_footer};
use crate::{
    error::{Error, Result},
    json::Json,
    output::{self, BOLD, DIM, paint},
};

/// Lines under a finding's title start past the severity column.
const INDENT: &str = "          ";

#[derive(Debug, Subcommand)]
pub enum Command {
    /// List findings, most severe first (25 per page)
    #[command(visible_alias = "ls")]
    List(ListArgs),
    /// Show one finding in full
    View {
        /// Finding ID, from `klue finding list`
        id: String,
    },
    /// Show a finding's status changes and comments, oldest first
    Activity {
        /// Finding ID
        id: String,
    },
    /// Change a finding's status
    Status {
        /// Finding ID
        id: String,
        /// New status
        #[arg(value_enum)]
        status: Status,
    },
    /// Add, edit or delete your comments on a finding
    #[command(subcommand)]
    Comment(CommentCommand),
    /// Delete a finding permanently, with its history
    Delete {
        /// Finding ID
        id: String,
    },
}

#[derive(Debug, Subcommand)]
pub enum CommentCommand {
    /// Add a comment (up to 4,000 characters)
    Add {
        /// Finding ID
        id: String,
        /// Comment text, or - to read it from stdin
        text: String,
    },
    /// Change the text of one of your comments
    Edit {
        /// Finding ID
        id: String,
        /// Comment ID, from `klue finding activity`
        comment_id: String,
        /// New text, or - to read it from stdin
        text: String,
    },
    /// Delete one of your comments
    Delete {
        /// Finding ID
        id: String,
        /// Comment ID, from `klue finding activity`
        comment_id: String,
    },
}

#[derive(Debug, Args)]
#[command(after_help = "\
Examples:
  klue finding list --severity critical,high --status open
  klue finding list --type code-scan --days 7
  klue finding list --scan <scan-id> --json")]
pub struct ListArgs {
    /// Only these statuses (comma-separated)
    #[arg(long, value_enum, value_delimiter = ',')]
    status: Vec<Status>,
    /// Only these severities (comma-separated)
    #[arg(long, value_enum, value_delimiter = ',')]
    severity: Vec<Severity>,
    /// Only findings from these scan types (comma-separated)
    #[arg(long = "type", value_enum, value_delimiter = ',', value_name = "TYPE")]
    scan_type: Vec<ScanType>,
    /// Only findings from this scan
    #[arg(long, value_name = "SCAN_ID")]
    scan: Option<String>,
    /// Only findings recorded in the last N days
    #[arg(long, value_parser = ["1", "7", "30", "90"])]
    days: Option<String>,
    /// Search titles and targets
    #[arg(short, long)]
    search: Option<String>,
    /// Order of the list [default: severity]
    #[arg(long, value_enum)]
    sort: Option<Sort>,
    /// Page to show
    #[arg(long, default_value_t = 1, value_parser = clap::value_parser!(u32).range(1..))]
    page: u32,
}

/// A finding's triage status.
#[derive(Clone, Copy, Debug, ValueEnum)]
#[value(rename_all = "snake_case")]
pub enum Status {
    Open,
    Confirmed,
    #[value(alias = "in-progress")]
    InProgress,
    Resolved,
    Verified,
    #[value(alias = "risk-accepted")]
    RiskAccepted,
    #[value(alias = "false-positive")]
    FalsePositive,
    #[value(alias = "wont-fix")]
    WontFix,
}

#[derive(Clone, Copy, Debug, ValueEnum)]
enum Severity {
    Critical,
    High,
    Medium,
    Low,
    Info,
}

#[derive(Clone, Copy, Debug, ValueEnum)]
enum ScanType {
    Pentest,
    AppScan,
    CodeScan,
    ApkScan,
}

impl ScanType {
    /// The `module` KLUE uses for this scan type.
    fn module(self) -> &'static str {
        match self {
            ScanType::Pentest => "autonomous",
            ScanType::AppScan => "app",
            ScanType::CodeScan => "code",
            ScanType::ApkScan => "apk",
        }
    }
}

#[derive(Clone, Copy, Debug, ValueEnum)]
enum Sort {
    Severity,
    Newest,
    Oldest,
}

pub fn run(ctx: &Ctx, command: Command) -> Result<()> {
    match command {
        Command::List(args) => list(ctx, &args),
        Command::View { id } => view(ctx, &id),
        Command::Activity { id } => activity(ctx, &id),
        Command::Status { id, status } => set_status(ctx, &id, status),
        Command::Comment(command) => comment(ctx, command),
        Command::Delete { id } => delete(ctx, &id),
    }
}

/// The value as it is written on the command line (and in KLUE's API).
fn name(value: impl ValueEnum) -> String {
    value
        .to_possible_value()
        .map(|possible| possible.get_name().to_owned())
        .unwrap_or_default()
}

fn joined<T: ValueEnum + Copy>(values: &[T]) -> String {
    values
        .iter()
        .map(|value| name(*value))
        .collect::<Vec<_>>()
        .join(",")
}

fn list(ctx: &Ctx, args: &ListArgs) -> Result<()> {
    let mut query = vec![("page", args.page.to_string())];
    if !args.status.is_empty() {
        query.push(("status", joined(&args.status)));
    }
    if !args.severity.is_empty() {
        query.push(("severity", joined(&args.severity)));
    }
    if !args.scan_type.is_empty() {
        let modules: Vec<&str> = args.scan_type.iter().map(|t| t.module()).collect();
        query.push(("module", modules.join(",")));
    }
    if let Some(scan) = &args.scan {
        query.push(("scanId", id(scan)?.to_owned()));
    }
    if let Some(days) = &args.days {
        query.push(("days", days.clone()));
    }
    if let Some(search) = &args.search {
        query.push(("q", search.clone()));
    }
    if let Some(sort) = args.sort {
        query.push(("sort", name(sort)));
    }
    let reply = ctx.client()?.get("/findings", &query)?;
    if ctx.json {
        output::raw(&reply.body);
        return Ok(());
    }
    let page = reply.json()?;
    let findings = page.list("vulns");
    if findings.is_empty() {
        output::note("No findings match.");
        return Ok(());
    }
    for (index, finding) in findings.iter().enumerate() {
        if index > 0 {
            println!();
        }
        print_row(finding);
    }
    page_footer(&page, "findings");
    Ok(())
}

fn print_row(finding: &Value) {
    println!(
        "{}  {}  {}",
        output::severity(&finding.text("severity"), 8),
        paint(BOLD, finding.text("title")),
        output::status(&finding.text("status"))
    );
    let mut about = vec![
        finding.text("scanName"),
        module_label(&finding.text("module")).to_owned(),
        finding.text("location"),
        output::relative(&finding.text("createdAt")),
    ];
    about.retain(|part| !part.is_empty());
    println!("{INDENT}{}", paint(DIM, about.join(" · ")));
    println!("{INDENT}{}", paint(DIM, finding.text("id")));
}

fn module_label(module: &str) -> &str {
    match module {
        "autonomous" => "pentest",
        "app" => "app scan",
        "code" => "code scan",
        "apk" => "APK scan",
        other => other,
    }
}

fn view(ctx: &Ctx, raw_id: &str) -> Result<()> {
    let path = format!("/findings/{}", id(raw_id)?);
    let reply = ctx.client()?.get(&path, &[])?;
    if ctx.json {
        output::raw(&reply.body);
        return Ok(());
    }
    let found = reply.json()?;
    let finding = &found["finding"];
    let scan = [
        found.text("scanName"),
        module_label(&found.text("module")).to_owned(),
    ]
    .into_iter()
    .filter(|part| !part.is_empty())
    .collect::<Vec<_>>()
    .join(" · ");
    println!("{}", paint(BOLD, found.text("title")));
    println!();
    output::fields(&[
        ("Severity", output::severity(&found.text("severity"), 0)),
        ("Status", output::status(&found.text("status"))),
        ("Confidence", finding.text("confidence")),
        ("Category", finding.text("category")),
        ("CWE", finding.text("cwe")),
        ("CVSS", finding.text("cvss")),
        ("Location", location(finding)),
        ("Scan", scan),
        ("Target", found.text("target")),
        ("Scan ID", found.text("scanId")),
        ("ID", found.text("id")),
    ]);
    for (heading, key) in [
        ("Description", "description"),
        ("Impact", "impact"),
        ("Evidence", "evidence"),
        ("How to fix", "remediation"),
    ] {
        let text = match finding.get(key) {
            None | Some(Value::Null) => String::new(),
            Some(Value::String(text)) => text.trim().to_owned(),
            Some(other) => serde_json::to_string_pretty(other).unwrap_or_default(),
        };
        if !text.is_empty() {
            println!();
            println!("{}", paint(BOLD, heading));
            println!("{text}");
        }
    }
    Ok(())
}

/// Where the finding is: a file and lines (code), a URL, method and
/// parameter (application scans), or an endpoint or component.
fn location(finding: &Value) -> String {
    if let Some(path) = finding.str_of("file_path") {
        return match (finding.num("line_start"), finding.num("line_end")) {
            (Some(start), Some(end)) if end > start => format!("{path}:{start}-{end}"),
            (Some(start), _) => format!("{path}:{start}"),
            _ => path.to_owned(),
        };
    }
    if let Some(url) = finding.str_of("url") {
        let mut text = match finding.str_of("method") {
            Some(method) => format!("{method} {url}"),
            None => url.to_owned(),
        };
        if let Some(parameter) = finding.str_of("parameter") {
            text.push_str(&format!(" (parameter {parameter})"));
        }
        return text;
    }
    finding.text("endpoint")
}

fn activity(ctx: &Ctx, raw_id: &str) -> Result<()> {
    let path = format!("/findings/{}/activity", id(raw_id)?);
    let reply = ctx.client()?.get(&path, &[])?;
    if ctx.json {
        output::raw(&reply.body);
        return Ok(());
    }
    let value = reply.json()?;
    let entries = value.list("activity");
    if entries.is_empty() {
        output::note("No status changes or comments yet.");
        return Ok(());
    }
    for entry in entries {
        let when = paint(DIM, output::datetime(&entry.text("createdAt")));
        let author = paint(BOLD, entry.text("author"));
        if entry.text("kind") == "status_change" {
            println!(
                "{when}  {author}  {} → {}",
                output::status(&entry.text("fromStatus")),
                output::status(&entry.text("toStatus"))
            );
        } else {
            let edited = if entry.str_of("editedAt").is_some() {
                ", edited"
            } else {
                ""
            };
            println!(
                "{when}  {author}  {}",
                paint(DIM, format!("(comment {}{edited})", entry.text("id")))
            );
            for line in entry.text("body").lines() {
                println!("    {line}");
            }
        }
    }
    Ok(())
}

fn set_status(ctx: &Ctx, raw_id: &str, status: Status) -> Result<()> {
    let status = name(status);
    let body = json!({ "id": id(raw_id)?, "status": status });
    let reply = ctx.client()?.patch("/findings", body)?;
    ctx.done(&reply, format!("Finding marked {status}."));
    Ok(())
}

fn comment(ctx: &Ctx, command: CommentCommand) -> Result<()> {
    let comments =
        |raw_id: &str| -> Result<String> { Ok(format!("/findings/{}/comments", id(raw_id)?)) };
    match command {
        CommentCommand::Add { id: finding, text } => {
            let path = comments(&finding)?;
            let body = json!({ "body": comment_text(&text)? });
            let reply = ctx.client()?.post(&path, body)?;
            ctx.done(&reply, "Comment added.");
        }
        CommentCommand::Edit {
            id: finding,
            comment_id,
            text,
        } => {
            let path = comments(&finding)?;
            let body = json!({ "commentId": id(&comment_id)?, "body": comment_text(&text)? });
            let reply = ctx.client()?.patch(&path, body)?;
            ctx.done(&reply, "Comment updated.");
        }
        CommentCommand::Delete {
            id: finding,
            comment_id,
        } => {
            let path = comments(&finding)?;
            let comment_id = id(&comment_id)?.to_owned();
            ctx.confirm("Delete this comment?")?;
            let reply = ctx.client()?.delete(&path, &[("commentId", comment_id)])?;
            ctx.done(&reply, "Comment deleted.");
        }
    }
    Ok(())
}

fn comment_text(text: &str) -> Result<String> {
    let text = if text == "-" {
        body::read_text("-")?
    } else {
        text.to_owned()
    };
    let text = text.trim();
    if text.is_empty() {
        return Err(Error::Usage("The comment is empty.".into()));
    }
    Ok(text.to_owned())
}

fn delete(ctx: &Ctx, raw_id: &str) -> Result<()> {
    let finding = id(raw_id)?.to_owned();
    ctx.confirm("Delete this finding permanently? Its history is deleted too.")?;
    let reply = ctx.client()?.delete("/findings", &[("id", finding)])?;
    ctx.done(&reply, "Finding deleted.");
    Ok(())
}
