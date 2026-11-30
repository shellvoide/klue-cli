//! `klue code-scan`: code scans of GitHub repositories (`/scans/code-scans`).

use clap::{Args, Subcommand};
use serde_json::{Map, Value};

use super::{
    common::{
        self, BodyArgs, Common, Kind, ListArgs, WaitArgs, api_value, api_values, present, set,
    },
    extras,
};
use crate::{commands::Ctx, error::Result};

const KIND: Kind = Kind {
    slug: "code-scans",
    command: "code-scan",
    one: "code scan",
    many: "code scans",
};

#[derive(Debug, Subcommand)]
pub enum Command {
    /// List code scans, newest first (25 per page)
    #[command(
        visible_alias = "ls",
        after_help = "\
Examples:
  klue code-scan list --status running,queued
  klue code-scan list --findings critical-high --days 30
  klue code-scan list -s payments --json"
    )]
    List {
        #[command(flatten)]
        filters: ListArgs,
        /// Only these audit modes (comma-separated)
        #[arg(long = "type", value_name = "MODE", value_delimiter = ',', value_parser = ["general", "smart-contract", "cve-research"])]
        kind: Vec<String>,
        /// Only scans of repositories (`repo`) or deployed contracts (`contracts`)
        #[arg(long, value_delimiter = ',', value_parser = ["repo", "contracts"])]
        source: Vec<String>,
        /// Order of the list [default: newest]
        #[arg(long, value_parser = ["newest", "oldest", "critical"])]
        sort: Option<String>,
    },
    /// Create a code scan as a draft and print its ID
    #[command(after_help = "\
Examples:
  klue code-scan create --name payments --repo https://github.com/acme/payments
  klue code-scan create --name audit --repo https://github.com/acme/token --mode smart-contract
  id=$(klue code-scan create --body scan.json)")]
    Create {
        #[command(flatten)]
        scan: CreateArgs,
    },
    /// Create a code scan and start it; with --wait, follow it to the end
    #[command(after_help = "\
Examples:
  klue code-scan run --name payments --repo https://github.com/acme/payments --wait
  KLUE_TOKEN=… klue code-scan run --name ci --repo \"$REPO_URL\" --fail-on high")]
    Run {
        #[command(flatten)]
        scan: CreateArgs,
        #[command(flatten)]
        wait: WaitArgs,
    },
    #[command(flatten)]
    Common(Common),
    /// Show the test cases the agent planned and ran
    Intel {
        /// Scan ID
        id: String,
        /// Also list every test case
        #[arg(long)]
        cases: bool,
    },
    /// List the repository's source files KLUE kept, or print one
    Files {
        /// Scan ID
        id: String,
        /// Print this file's content
        #[arg(long)]
        path: Option<String>,
    },
}

/// Create fields (camelCase, as the API takes them).
#[derive(Debug, Args)]
pub struct CreateArgs {
    /// Name shown in the dashboard (up to 80 characters)
    #[arg(long, required_unless_present_any = ["body", "set"])]
    name: Option<String>,
    /// Public GitHub repository URL, https://github.com/owner/repo
    #[arg(long, value_name = "URL")]
    repo: Option<String>,
    /// Branch to scan [API default: main]
    #[arg(long)]
    branch: Option<String>,
    /// Audit mode [API default: general]
    #[arg(long, value_parser = ["general", "smart-contract", "cve-research"])]
    mode: Option<String>,
    /// Longest the scan may run, in minutes
    #[arg(long, value_name = "MINUTES")]
    budget: Option<u32>,
    /// Extra instructions for the agent (up to 1,000 characters)
    #[arg(long)]
    notes: Option<String>,
    /// Keep working for the whole budget instead of finishing early
    #[arg(long)]
    aggressive: bool,
    #[command(flatten)]
    fields: BodyArgs,
}

impl CreateArgs {
    fn body(&self) -> Result<Map<String, Value>> {
        let mut body = self.fields.object()?;
        set(&mut body, "name", self.name.clone());
        set(&mut body, "repositoryUrl", self.repo.clone());
        set(&mut body, "branch", self.branch.clone());
        set(&mut body, "targetType", self.mode.as_deref().map(api_value));
        set(&mut body, "timeBudgetMins", self.budget);
        set(&mut body, "notes", self.notes.clone());
        set(&mut body, "aggressiveMode", self.aggressive.then_some(true));
        Ok(body)
    }
}

pub fn run(ctx: &Ctx, command: Command) -> Result<()> {
    match command {
        Command::List {
            filters,
            kind,
            source,
            sort,
        } => {
            let extra = present([
                ("type", api_values(&kind)),
                ("source", api_values(&source)),
                ("sort", sort),
            ]);
            common::list(ctx, &KIND, &filters, extra)
        }
        Command::Create { scan } => common::create(ctx, &KIND, scan.body()?),
        Command::Run { scan, wait } => common::create_and_start(ctx, &KIND, scan.body()?, &wait),
        Command::Common(command) => common::run(ctx, &KIND, command),
        Command::Intel { id, cases } => extras::intel(ctx, &KIND, &id, cases),
        Command::Files { id, path } => extras::files(ctx, &KIND, &id, path),
    }
}
