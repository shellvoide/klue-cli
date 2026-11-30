//! `klue apk-scan`: APK scans of Android apps (`/scans/apk-scans`), and APK
//! uploads (`/apk-uploads`).

use std::fs;

use anstream::println;
use clap::{Args, Subcommand};
use reqwest::{Method, blocking::multipart::Form};
use serde_json::{Map, Value, json};

use super::{
    common::{self, BodyArgs, Common, Kind, ListArgs, WaitArgs, present, set},
    extras::{self, file_part},
    upload,
};
use crate::{
    api::{Body, Client},
    commands::{Ctx, id},
    error::{Error, Result},
    json::Json,
    output,
};

const KIND: Kind = Kind {
    slug: "apk-scans",
    command: "apk-scan",
    one: "APK scan",
    many: "APK scans",
};

/// Files at least this big go through chunked uploads: KLUE cuts off
/// request bodies over 10 MB, form overhead included.
const SINGLE_REQUEST_LIMIT: u64 = 9_500_000;

#[derive(Debug, Subcommand)]
pub enum Command {
    /// List APK scans, newest first (25 per page)
    #[command(
        visible_alias = "ls",
        after_help = "\
Examples:
  klue apk-scan list --status running,queued
  klue apk-scan list --testing live --findings critical-high
  klue apk-scan list -s wallet --sort files --json"
    )]
    List {
        #[command(flatten)]
        filters: ListArgs,
        /// Only scans that reviewed the APK alone (`static`) or also tested its servers (`live`)
        #[arg(long, value_parser = ["any", "static", "live"])]
        testing: Option<String>,
        /// Order of the list [default: newest]
        #[arg(long, value_parser = ["newest", "oldest", "critical", "files"])]
        sort: Option<String>,
    },
    /// Create an APK scan as a draft and print its ID
    #[command(after_help = "\
Examples:
  klue apk-scan create --name \"Wallet 3.8.1\" --apk wallet.apk
  klue apk-scan create --name \"Wallet 3.8.1\" --upload-id <upload-id> --budget 180
  id=$(klue apk-scan create --body scan.json --apk wallet.apk)")]
    Create {
        #[command(flatten)]
        scan: CreateArgs,
    },
    /// Create an APK scan and start it; with --wait, follow it to the end
    #[command(after_help = "\
Examples:
  klue apk-scan run --name \"Wallet 3.8.1\" --apk wallet.apk --wait
  KLUE_TOKEN=… klue apk-scan run --name \"Wallet $VERSION\" --apk app.apk --fail-on high")]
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
    /// Upload an APK in chunks and print its upload ID, for create --upload-id or attach
    Upload {
        /// The .apk file
        file: String,
    },
    /// Give a scan its APK, replacing the current one (not while it is queued or running)
    #[command(after_help = "\
Examples:
  klue apk-scan attach <id> --file wallet.apk
  klue apk-scan attach <id> --upload-id <upload-id>")]
    Attach {
        /// Scan ID
        id: String,
        /// A finished upload, from `klue apk-scan upload`
        #[arg(long, required_unless_present = "file", conflicts_with = "file")]
        upload_id: Option<String>,
        /// The .apk file to upload
        #[arg(long, value_name = "APK")]
        file: Option<String>,
    },
    /// Remove a scan's APK (not while it is queued or running)
    Detach {
        /// Scan ID
        id: String,
    },
}

/// Create fields (camelCase, as the API takes them).
#[derive(Debug, Args)]
pub struct CreateArgs {
    /// Name shown in the dashboard (up to 80 characters)
    #[arg(long, required_unless_present_any = ["body", "set"])]
    name: Option<String>,
    /// The .apk file: uploaded first, then given to the scan
    #[arg(long, value_name = "FILE", conflicts_with = "upload_id")]
    apk: Option<String>,
    /// A finished upload, from `klue apk-scan upload`
    #[arg(long)]
    upload_id: Option<String>,
    /// Longest the scan may run, in minutes
    #[arg(long, value_name = "MINUTES")]
    budget: Option<u32>,
    /// Extra instructions for the agent (up to 1,000 characters)
    #[arg(long)]
    notes: Option<String>,
    /// Keep working for the whole budget instead of finishing early
    #[arg(long)]
    aggressive: bool,
    /// Also test the live servers the app talks to (see --set for scopeItems and hosts)
    #[arg(long)]
    live: bool,
    #[command(flatten)]
    fields: BodyArgs,
}

impl CreateArgs {
    /// The body, uploading `--apk` first.
    fn body(&self, ctx: &Ctx) -> Result<Map<String, Value>> {
        let mut body = self.fields.object()?;
        set(&mut body, "name", self.name.clone());
        let upload_id = match &self.apk {
            Some(path) => Some(upload::upload(&ctx.client()?, path)?.0),
            None => self.upload_id.clone(),
        };
        set(&mut body, "uploadId", upload_id);
        set(&mut body, "timeBudgetMins", self.budget);
        set(&mut body, "notes", self.notes.clone());
        set(&mut body, "aggressiveMode", self.aggressive.then_some(true));
        set(&mut body, "liveNetworkEnabled", self.live.then_some(true));
        Ok(body)
    }
}

pub fn run(ctx: &Ctx, command: Command) -> Result<()> {
    match command {
        Command::List {
            filters,
            testing,
            sort,
        } => {
            let extra = present([("testing", testing), ("sort", sort)]);
            common::list(ctx, &KIND, &filters, extra)
        }
        Command::Create { scan } => common::create(ctx, &KIND, scan.body(ctx)?),
        Command::Run { scan, wait } => common::create_and_start(ctx, &KIND, scan.body(ctx)?, &wait),
        Command::Common(command) => common::run(ctx, &KIND, command),
        Command::Intel { id, cases } => extras::intel(ctx, &KIND, &id, cases),
        Command::Upload { file } => {
            let (upload_id, reply) = upload::upload(&ctx.client()?, &file)?;
            if ctx.json {
                output::raw(&reply.body);
            } else {
                println!("{upload_id}");
                output::success("Uploaded. Use the ID with `create --upload-id` or `attach`.");
            }
            Ok(())
        }
        Command::Attach {
            id,
            upload_id,
            file,
        } => attach(ctx, &id, upload_id, file),
        Command::Detach { id: raw } => {
            let path = KIND.path(id(&raw)?, "/binary");
            ctx.confirm("Remove this scan's APK?")?;
            let reply = ctx.client()?.delete(&path, &[])?;
            ctx.done(&reply, "Removed the APK.");
            Ok(())
        }
    }
}

fn attach(ctx: &Ctx, raw: &str, upload_id: Option<String>, file: Option<String>) -> Result<()> {
    let path = KIND.path(id(raw)?, "/binary");
    let client = ctx.client()?;
    let attach_upload = |client: &Client, upload_id: &str| {
        client.post(
            &format!("{path}/attach"),
            json!({ "uploadId": id(upload_id)? }),
        )
    };
    let reply = match (upload_id, file) {
        (Some(upload_id), _) => attach_upload(&client, &upload_id)?,
        (None, Some(file)) => {
            let size = fs::metadata(&file)
                .map_err(|err| Error::io(&file, err))?
                .len();
            if size < SINGLE_REQUEST_LIMIT {
                let form = Form::new().part("file", file_part(&file)?);
                client.call_long(Method::POST, &path, &[], Body::Form(form))?
            } else {
                let (upload_id, _) = upload::upload(&client, &file)?;
                attach_upload(&client, &upload_id)?
            }
        }
        (None, None) => {
            return Err(Error::Usage("Give --upload-id or --file.".into()));
        }
    };
    let filename = reply.json()?.text("filename");
    ctx.done(&reply, format!("Attached {filename} to the APK scan."));
    Ok(())
}
