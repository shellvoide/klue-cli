//! The command tree.

use clap::{Args, Parser, Subcommand};

use crate::commands::{api, auth, completion, config, finding, scan};

const AFTER_HELP: &str = "\
Sign in first with `klue auth login`. In CI, set KLUE_TOKEN to a developer API key instead.

Environment:
  KLUE_TOKEN       Developer API key to use instead of the one saved by `klue auth login`
  KLUE_HOST        KLUE to talk to (same as --host)
  KLUE_CONFIG_DIR  Folder for settings and saved keys
  NO_COLOR         Turn off colours

Exit codes: 0 OK, 1 error, 2 usage, 3 not signed in or key refused, 4 not allowed by your plan,
5 not found, 6 invalid request, 7 too many requests, 10 --fail-on matched.";

/// Run and manage KLUE scans from your terminal.
#[derive(Debug, Parser)]
#[command(
    name = "klue",
    version,
    propagate_version = true,
    arg_required_else_help = true,
    after_help = AFTER_HELP
)]
pub struct Cli {
    #[command(flatten)]
    pub global: GlobalArgs,
    #[command(subcommand)]
    pub command: Command,
}

#[derive(Debug, Args)]
#[command(next_help_heading = "Global options")]
pub struct GlobalArgs {
    /// KLUE to talk to [default: https://klue.shellvoide.com, or `host` from `klue config`]
    #[arg(long, global = true, env = "KLUE_HOST", value_name = "URL")]
    pub host: Option<String>,
    /// Print KLUE's JSON response as it is
    #[arg(long, global = true)]
    pub json: bool,
    /// Don't ask before deleting
    #[arg(short = 'y', long, global = true)]
    pub yes: bool,
    /// Turn off colours
    #[arg(long, global = true)]
    pub no_color: bool,
    /// Show each request on stderr
    #[arg(short, long, global = true)]
    pub verbose: bool,
}

#[derive(Debug, Subcommand)]
pub enum Command {
    /// Sign in, see who you are signed in as, and sign out
    #[command(subcommand)]
    Auth(auth::Command),
    /// Penetration tests
    #[command(subcommand)]
    Pentest(scan::pentest::Command),
    /// Application scans (web apps and APIs)
    #[command(subcommand)]
    AppScan(scan::app_scan::Command),
    /// Code scans (GitHub repositories)
    #[command(subcommand)]
    CodeScan(scan::code_scan::Command),
    /// APK scans (Android apps)
    #[command(subcommand)]
    ApkScan(scan::apk_scan::Command),
    /// Findings from every scan type
    #[command(subcommand)]
    Finding(finding::Command),
    /// Call any developer API endpoint and print the response
    Api(api::Args),
    /// Show and change settings
    #[command(subcommand)]
    Config(config::Command),
    /// Print a shell completion script
    Completion(completion::Args),
    /// Print the version
    Version,
    /// Update klue to the latest release
    Upgrade,
}
