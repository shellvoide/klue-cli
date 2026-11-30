//! `klue app-scan`: application scans of web apps and APIs
//! (`/scans/application-scans`).

use clap::{Args, Subcommand};
use serde_json::{Map, Value};

use super::{
    common::{
        self, BodyArgs, Common, Kind, ListArgs, WaitArgs, api_value, api_values, present, set,
    },
    extras::{self, SpecCommand},
};
use crate::{commands::Ctx, error::Result};

const KIND: Kind = Kind {
    slug: "application-scans",
    command: "app-scan",
    one: "application scan",
    many: "application scans",
};

#[derive(Debug, Subcommand)]
pub enum Command {
    /// List application scans, newest first (25 per page)
    #[command(
        visible_alias = "ls",
        after_help = "\
Examples:
  klue app-scan list --status running,queued
  klue app-scan list --type api --findings critical-high
  klue app-scan list -s staging --sort urls --json"
    )]
    List {
        #[command(flatten)]
        filters: ListArgs,
        /// Only these kinds of scan (comma-separated)
        #[arg(long = "type", value_name = "KIND", value_delimiter = ',', value_parser = ["web-app", "api", "web-api"])]
        kind: Vec<String>,
        /// Only scans that logged in (`auth`) or didn't (`noauth`)
        #[arg(long, value_parser = ["any", "auth", "noauth"])]
        access: Option<String>,
        /// Order of the list [default: newest]
        #[arg(long, value_parser = ["newest", "oldest", "critical", "urls"])]
        sort: Option<String>,
    },
    /// Create an application scan as a draft and print its ID
    #[command(after_help = "\
Examples:
  klue app-scan create --name portal --target https://staging.portal.example.com
  klue app-scan create --name api --target https://api.example.com --kind api \\
    --spec-type openapi --spec-url https://api.example.com/openapi.json
  id=$(klue app-scan create --body scan.json)")]
    Create {
        #[command(flatten)]
        scan: CreateArgs,
    },
    /// Create an application scan and start it; with --wait, follow it to the end
    #[command(after_help = "\
Examples:
  klue app-scan run --name portal --target https://staging.portal.example.com --wait
  KLUE_TOKEN=… klue app-scan run --name nightly --target \"$STAGING_URL\" --fail-on high")]
    Run {
        #[command(flatten)]
        scan: CreateArgs,
        #[command(flatten)]
        wait: WaitArgs,
    },
    #[command(flatten)]
    Common(Common),
    /// Upload or remove the scan's API spec file
    #[command(subcommand)]
    Spec(SpecCommand),
}

/// Create fields (camelCase, as the API takes them).
#[derive(Debug, Args)]
pub struct CreateArgs {
    /// Name shown in the dashboard (up to 80 characters)
    #[arg(long, required_unless_present_any = ["body", "set"])]
    name: Option<String>,
    /// The web app or API to scan (an http(s) URL)
    #[arg(long, value_name = "URL")]
    target: Option<String>,
    /// What to test: a website, an API, or both [API default: web-app]
    #[arg(long, value_parser = ["web-app", "api", "web-api"])]
    kind: Option<String>,
    /// Type of API spec; the scan then needs --spec-url or `spec set` to start
    #[arg(long, value_name = "TYPE", value_parser = ["openapi", "postman", "graphql"])]
    spec_type: Option<String>,
    /// URL of the API spec (with --spec-type)
    #[arg(long, value_name = "URL")]
    spec_url: Option<String>,
    /// Only scan URLs matching this regular expression (repeatable)
    #[arg(long, value_name = "REGEX")]
    include: Vec<String>,
    /// Never scan URLs matching this regular expression, such as a logout link (repeatable)
    #[arg(long, value_name = "REGEX")]
    exclude: Vec<String>,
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
        set(&mut body, "targetUrl", self.target.clone());
        set(&mut body, "scanType", self.kind.as_deref().map(api_value));
        set(&mut body, "apiSpecType", self.spec_type.clone());
        set(&mut body, "apiSpecUrl", self.spec_url.clone());
        set(
            &mut body,
            "scopeInclude",
            (!self.include.is_empty()).then(|| self.include.clone()),
        );
        set(
            &mut body,
            "scopeExclude",
            (!self.exclude.is_empty()).then(|| self.exclude.clone()),
        );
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
            access,
            sort,
        } => {
            let extra = present([
                ("type", api_values(&kind)),
                ("access", access),
                ("sort", sort),
            ]);
            common::list(ctx, &KIND, &filters, extra)
        }
        Command::Create { scan } => common::create(ctx, &KIND, scan.body()?),
        Command::Run { scan, wait } => common::create_and_start(ctx, &KIND, scan.body()?, &wait),
        Command::Common(command) => common::run(ctx, &KIND, command),
        Command::Spec(command) => extras::spec(ctx, &KIND, command),
    }
}
