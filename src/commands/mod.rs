//! Commands. `run` dispatches; commands that talk to KLUE get a `Ctx` (the
//! host and the global flags) and a signed-in `Client` from it.

pub mod api;
pub mod auth;
pub mod body;
pub mod completion;
pub mod config;
pub mod finding;
pub mod scan;
pub mod upgrade;

use std::{
    fmt::Display,
    io::{self, BufRead, IsTerminal, Write},
};

use serde_json::Value;

use crate::{
    api::{Client, Reply, VERSION},
    cli::{Cli, Command},
    config::{Host, credentials, resolve_host},
    error::{Error, Result, exit},
    json::Json,
    output::{self, DIM},
};

pub struct Ctx {
    pub host: Host,
    pub json: bool,
    pub yes: bool,
    pub verbose: bool,
}

impl Ctx {
    /// A client signed in with this host's key.
    pub fn client(&self) -> Result<Client> {
        let credential =
            credentials::load(&self.host)?.ok_or_else(|| Error::not_signed_in(&self.host))?;
        Client::new(&self.host, Some(credential.key), self.verbose)
    }

    /// A client without a key, for the sign-in endpoints.
    pub fn anonymous_client(&self) -> Result<Client> {
        Client::new(&self.host, None, self.verbose)
    }

    /// Ask before something permanent. `--yes` answers yes; without a
    /// terminal to ask on, the command stops with a usage error. A "no"
    /// stops the command with exit code 1.
    pub fn confirm(&self, question: &str) -> Result<()> {
        if self.yes {
            return Ok(());
        }
        if !io::stdin().is_terminal() {
            return Err(Error::Usage(format!(
                "{question} Add --yes to confirm when not running in a terminal."
            )));
        }
        anstream::eprint!("{question} [y/N] ");
        io::stderr().flush().ok();
        let mut answer = String::new();
        io::stdin()
            .lock()
            .read_line(&mut answer)
            .map_err(|err| Error::io("stdin", err))?;
        if matches!(answer.trim().to_ascii_lowercase().as_str(), "y" | "yes") {
            Ok(())
        } else {
            output::note("Nothing was changed.");
            Err(Error::Exit(exit::FAILURE))
        }
    }

    /// Finish a change: the raw response with `--json`, otherwise `message`.
    pub fn done(&self, reply: &Reply, message: impl Display) {
        if self.json {
            output::raw(&reply.body);
        } else {
            output::success(message);
        }
    }
}

pub fn run(cli: Cli) -> Result<()> {
    let Cli { global, command } = cli;
    let ctx = || -> Result<Ctx> {
        Ok(Ctx {
            host: resolve_host(global.host.as_deref())?,
            json: global.json,
            yes: global.yes,
            verbose: global.verbose,
        })
    };
    match command {
        Command::Auth(command) => auth::run(&ctx()?, command),
        Command::Pentest(command) => scan::pentest::run(&ctx()?, command),
        Command::AppScan(command) => scan::app_scan::run(&ctx()?, command),
        Command::CodeScan(command) => scan::code_scan::run(&ctx()?, command),
        Command::ApkScan(command) => scan::apk_scan::run(&ctx()?, command),
        Command::Finding(command) => finding::run(&ctx()?, command),
        Command::Api(args) => api::run(&ctx()?, args),
        Command::Config(command) => config::run(command, global.json),
        Command::Completion(args) => completion::run(args),
        Command::Version => {
            anstream::println!(
                "klue {VERSION} ({}/{})",
                std::env::consts::OS,
                std::env::consts::ARCH
            );
            Ok(())
        }
        Command::Upgrade => upgrade::run(),
    }
}

/// An ID typed by the user, checked before it goes into a URL path. KLUE IDs
/// are UUIDs or URL-safe base64 (finding IDs), so nothing needs escaping.
pub fn id(raw: &str) -> Result<&str> {
    let id = raw.trim();
    let valid = !id.is_empty()
        && id.len() <= 512
        && id
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_');
    if valid {
        Ok(id)
    } else {
        Err(Error::Usage(format!("`{raw}` is not a valid KLUE ID.")))
    }
}

/// "Page 1 of 3 (61 findings). Next: --page 2" under a list, on stderr.
pub fn page_footer(page: &Value, noun: &str) {
    let current = page.num("page").unwrap_or(1).max(1);
    let size = page.num("pageSize").unwrap_or(25).max(1) as u64;
    let total = page.num("total").unwrap_or(0).max(0) as u64;
    let pages = total.div_ceil(size).max(1) as i64;
    let next = if current < pages {
        format!(" Next: --page {}", current + 1)
    } else {
        String::new()
    };
    output::note(output::paint(
        DIM,
        format!("\nPage {current} of {pages} ({total} {noun}).{next}"),
    ));
}
