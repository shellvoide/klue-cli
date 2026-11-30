//! `klue auth`: sign in, see who you are signed in as, sign out.
//!
//! Signing in uses KLUE's device flow: `POST /auth/device`, then polling
//! `POST /auth/token` while the person approves in the dashboard (with their
//! normal login and 2FA). The CLI receives an ordinary developer API key
//! named `KLUE CLI · <hostname>` that expires after 90 days. `--with-token`
//! takes a key made in Settings → Developer API instead.

use std::{
    io::{self, BufRead, IsTerminal},
    thread,
    time::{Duration, Instant},
};

use clap::{Args, Subcommand, ValueEnum};
use reqwest::{Method, Url};
use serde_json::{Value, json};

use super::Ctx;
use crate::{
    api::{Body, Client, Retry, VERSION},
    config::{Host, HostInfo, Hosts, credentials},
    error::{Error, Result},
    json::Json,
    output::{self, BOLD, DIM, paint},
};

const OLD_KLUE: &str = "This KLUE doesn't support signing in from the CLI yet. Create a key in Settings → Developer API and run `klue auth login --with-token`.";

/// Name KLUE gives the keys it makes for `klue auth login`: `KLUE CLI · <hostname>`.
const CLI_KEY_PREFIX: &str = "KLUE CLI · ";

#[derive(Debug, Subcommand)]
pub enum Command {
    /// Sign in: approve in your browser, or pass a key with --with-token
    Login(LoginArgs),
    /// Show who you are signed in as, and the key's permissions and expiry
    Status,
    /// Sign out: revoke this machine's key and forget it
    Logout,
}

#[derive(Debug, Args)]
#[command(after_help = "\
Examples:
  klue auth login
  klue auth login --scopes read,write,delete
  klue auth login --with-token < key.txt")]
pub struct LoginArgs {
    /// Read a developer API key from stdin instead of approving in a browser
    #[arg(long)]
    with_token: bool,
    /// Permissions to ask for (read is always included)
    #[arg(
        long,
        value_enum,
        value_delimiter = ',',
        default_values_t = [Scope::Read, Scope::Write],
        conflicts_with = "with_token"
    )]
    scopes: Vec<Scope>,
    /// Print the sign-in link instead of opening a browser
    #[arg(long, conflicts_with = "with_token")]
    no_browser: bool,
    /// Keep the key in a private file instead of the OS keychain
    #[arg(long)]
    insecure_storage: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum)]
enum Scope {
    /// Read scans, findings and logs
    Read,
    /// Create, edit, start and cancel scans; triage findings
    Write,
    /// Delete scans, findings and comments
    Delete,
}

impl Scope {
    fn api(self) -> &'static str {
        match self {
            Scope::Read => "api:read",
            Scope::Write => "api:write",
            Scope::Delete => "api:delete",
        }
    }
}

pub fn run(ctx: &Ctx, command: Command) -> Result<()> {
    match command {
        Command::Login(args) => login(ctx, &args),
        Command::Status => status(ctx),
        Command::Logout => logout(ctx),
    }
}

/// What KLUE says about a key: its account and the key itself.
struct Session {
    user_name: String,
    user_email: String,
    key_name: String,
    key_prefix: String,
    scopes: Vec<String>,
    expires_at: Option<String>,
}

impl Session {
    /// `user` holds `name` and `email`; `key` holds the key's fields.
    fn from_json(user: &Value, key: &Value) -> Self {
        Session {
            user_name: user.text("name"),
            user_email: user.text("email"),
            key_name: key.text("name"),
            key_prefix: key.text("prefix"),
            scopes: key
                .list("scopes")
                .iter()
                .filter_map(Value::as_str)
                .map(str::to_owned)
                .collect(),
            expires_at: key.str_of("expires_at").map(str::to_owned),
        }
    }

    fn who(&self) -> String {
        match (self.user_name.is_empty(), self.user_email.is_empty()) {
            (false, false) => format!("{} ({})", self.user_name, self.user_email),
            (false, true) => self.user_name.clone(),
            (true, false) => self.user_email.clone(),
            (true, true) => "your account".into(),
        }
    }

    fn expiry(&self) -> String {
        match &self.expires_at {
            Some(at) => format!("{} ({})", output::datetime(at), output::relative(at)),
            None => "never".into(),
        }
    }
}

fn login(ctx: &Ctx, args: &LoginArgs) -> Result<()> {
    if credentials::env_token().is_some() {
        output::warn("KLUE_TOKEN is set, so commands keep using it instead of the key saved here.");
    }
    let replaced = replaced_cli_key(&ctx.host)?;
    let (key, session) = if args.with_token {
        with_token(ctx)?
    } else {
        device_flow(ctx, args)?
    };
    let source = credentials::save(&ctx.host, &key, args.insecure_storage)?;
    if let Some(old) = replaced.filter(|old| *old != key) {
        revoke_quietly(ctx, old);
    }
    let mut hosts = Hosts::load()?;
    hosts.set(
        &ctx.host,
        HostInfo {
            user_name: Some(session.user_name.clone()).filter(|s| !s.is_empty()),
            user_email: Some(session.user_email.clone()).filter(|s| !s.is_empty()),
            key_name: Some(session.key_name.clone()).filter(|s| !s.is_empty()),
            key_prefix: Some(session.key_prefix.clone()).filter(|s| !s.is_empty()),
            scopes: session.scopes.clone(),
            expires_at: session.expires_at.clone(),
        },
    );
    hosts.save()?;
    output::success(format!("Signed in to {} as {}", ctx.host, session.who()));
    output::note(paint(
        DIM,
        format!(
            "Key \"{}\" ({}), expires {}. Saved in {source}.",
            session.key_name,
            session.scopes.join(", "),
            session.expiry()
        ),
    ));
    Ok(())
}

/// The saved key for `host` when `klue auth login` made it (its recorded name
/// starts with `KLUE CLI · `). A new sign-in revokes it, so a key the CLI no
/// longer holds doesn't stay valid. Keys made in Settings are left alone:
/// they may be in use elsewhere.
fn replaced_cli_key(host: &Host) -> Result<Option<String>> {
    let made_by_cli = Hosts::load()?
        .get(host)
        .and_then(|info| info.key_name.as_deref())
        .is_some_and(|name| name.starts_with(CLI_KEY_PREFIX));
    if !made_by_cli {
        return Ok(None);
    }
    Ok(credentials::load_saved(host)?.map(|credential| credential.key))
}

/// Revoke a key with its own `DELETE /auth/session`. Best effort: it may be
/// revoked or expired already (signing in again on the same computer revokes
/// the previous key on KLUE's side too).
fn revoke_quietly(ctx: &Ctx, key: String) {
    if let Ok(client) = Client::new(&ctx.host, Some(key), ctx.verbose) {
        let _ = client.call(
            Method::DELETE,
            "/auth/session",
            &[],
            Body::Empty,
            Retry::Never,
        );
    }
}

/// The sign-in page from KLUE's answer, checked before it is shown or opened:
/// only https (http just for this machine), so a bad answer can't make the CLI
/// open some other kind of link.
fn sign_in_link(ctx: &Ctx, start: &Value) -> Result<Url> {
    let raw = start
        .str_of("verification_uri_complete")
        .or_else(|| start.str_of("verification_uri"))
        .unwrap_or_default();
    let url = Url::parse(raw)
        .map_err(|_| Error::msg("KLUE's sign-in answer had no valid link. Try again."))?;
    let local = matches!(url.host_str(), Some("localhost" | "127.0.0.1" | "[::1]"));
    let web = url.scheme() == "https" || (url.scheme() == "http" && local);
    if !web || !url.username().is_empty() || url.password().is_some() {
        return Err(Error::msg(format!(
            "KLUE sent a sign-in link that isn't an https web page: {url}"
        )));
    }
    let origin = url.origin().ascii_serialization();
    if origin != ctx.host.origin() {
        output::warn(format!(
            "The sign-in page is on {origin}, not {}. Approve only if you trust it.",
            ctx.host
        ));
    }
    Ok(url)
}

fn with_token(ctx: &Ctx) -> Result<(String, Session)> {
    if io::stdin().is_terminal() {
        output::note("Paste a developer API key (Settings → Developer API) and press Enter:");
    }
    let mut line = String::new();
    io::stdin()
        .lock()
        .read_line(&mut line)
        .map_err(|err| Error::io("stdin", err))?;
    let key = line.trim().to_owned();
    if !key.starts_with("klue_") {
        return Err(Error::Usage(
            "That isn't a KLUE developer API key; those start with klue_.".into(),
        ));
    }
    let client = Client::new(&ctx.host, Some(key.clone()), ctx.verbose)?;
    let (session, _) = fetch_session(&client).map_err(|err| match err {
        Error::Api(api) if api.status == 401 => Error::Auth(
            "KLUE refused that key: it was revoked, has expired, or the account doesn't have developer API access.".into(),
        ),
        Error::Api(api) if api.status == 404 => Error::msg(OLD_KLUE),
        other => other,
    })?;
    Ok((key, session))
}

/// `GET /auth/session`: the key's account and details, and the raw body.
fn fetch_session(client: &Client) -> Result<(Session, String)> {
    let reply = client.call(
        Method::GET,
        "/auth/session",
        &[],
        Body::Empty,
        Retry::Transient,
    )?;
    let value = reply.json()?;
    Ok((
        Session::from_json(&value["user"], &value["key"]),
        reply.body,
    ))
}

fn device_flow(ctx: &Ctx, args: &LoginArgs) -> Result<(String, Session)> {
    let client = ctx.anonymous_client()?;
    let scopes: Vec<&str> = [Scope::Read, Scope::Write, Scope::Delete]
        .into_iter()
        .filter(|scope| *scope == Scope::Read || args.scopes.contains(scope))
        .map(Scope::api)
        .collect();
    let hostname = gethostname::gethostname().to_string_lossy().into_owned();
    let start = client
        .post(
            "/auth/device",
            json!({
                "client": "klue-cli",
                "version": VERSION,
                "os": std::env::consts::OS,
                "arch": std::env::consts::ARCH,
                "hostname": hostname,
                "scopes": scopes,
            }),
        )
        .map_err(|err| match err {
            Error::Api(api) if api.status == 404 => Error::msg(OLD_KLUE),
            other => other,
        })?
        .json()?;
    let device_code = start.text("device_code");
    let user_code = start.text("user_code");
    if device_code.is_empty() || user_code.is_empty() {
        return Err(Error::msg(
            "KLUE's sign-in answer was incomplete. Try again.",
        ));
    }
    let link = sign_in_link(ctx, &start)?;
    let mut interval = Duration::from_secs(start.num("interval").unwrap_or(5).clamp(1, 60) as u64);
    let lifetime =
        Duration::from_secs(start.num("expires_in").unwrap_or(900).clamp(60, 3_600) as u64);
    let deadline = Instant::now() + lifetime;

    output::note(format!("Your one-time code: {}", paint(BOLD, &user_code)));
    let interactive = io::stdin().is_terminal() && io::stderr().is_terminal();
    if args.no_browser || !interactive {
        output::note(format!(
            "Open {link} in a browser where you are signed in to KLUE, check that it shows this code, and approve."
        ));
    } else {
        output::note(format!("Press Enter to open {link} in your browser…"));
        let mut line = String::new();
        io::stdin().lock().read_line(&mut line).ok();
        if open::that(link.as_str()).is_err() {
            output::note(format!("Couldn't open a browser. Open {link} yourself."));
        }
        output::note(
            "Check that the page shows the same code, then approve. If KLUE asks you to log in first, open the link again afterwards.",
        );
    }
    output::note(paint(DIM, "Waiting for approval… (Ctrl-C to cancel)"));

    loop {
        if Instant::now() >= deadline {
            return Err(Error::msg(
                "The sign-in code expired before it was approved. Run `klue auth login` again.",
            ));
        }
        thread::sleep(interval);
        match client.post("/auth/token", json!({ "device_code": device_code })) {
            Ok(reply) => {
                let reply = reply.json()?;
                let key = reply.text("key");
                if !key.starts_with("klue_") {
                    return Err(Error::msg("KLUE's sign-in answer had no key. Try again."));
                }
                return Ok((key, Session::from_json(&reply["user"], &reply)));
            }
            Err(Error::Api(err)) if err.status == 400 => match err.error.as_deref() {
                Some("authorization_pending") => {}
                Some("slow_down") => interval += Duration::from_secs(5),
                Some("access_denied") => {
                    return Err(Error::Auth("Sign-in was denied in the browser.".into()));
                }
                Some("expired_token") => {
                    return Err(Error::msg(
                        "The sign-in code expired or was already used. Run `klue auth login` again.",
                    ));
                }
                _ => return Err(Error::Api(err)),
            },
            Err(Error::Api(err)) if err.status == 429 => interval += Duration::from_secs(5),
            // 502/503/504 (a deploy, a busy proxy): keep polling until the code expires.
            Err(Error::Api(err)) if err.is_transient() => {}
            Err(Error::Api(err)) if err.status == 403 => return Err(Error::Auth(err.message())),
            Err(other) => return Err(other),
        }
    }
}

fn status(ctx: &Ctx) -> Result<()> {
    let credential =
        credentials::load(&ctx.host)?.ok_or_else(|| Error::not_signed_in(&ctx.host))?;
    let source = credential.source;
    let client = Client::new(&ctx.host, Some(credential.key), ctx.verbose)?;
    let (session, raw) = fetch_session(&client).map_err(|err| match err {
        Error::Api(api) if api.status == 401 => Error::Auth(format!(
            "The key for {} was refused: it was revoked, has expired, or the account no longer has developer API access. Sign in again with `klue auth login`.",
            ctx.host
        )),
        Error::Api(api) if api.status == 404 => Error::msg(OLD_KLUE),
        other => other,
    })?;
    if ctx.json {
        output::raw(&raw);
        return Ok(());
    }
    output::fields(&[
        ("Host", ctx.host.to_string()),
        ("Signed in as", session.who()),
        (
            "Key",
            format!("{} ({}…)", session.key_name, session.key_prefix),
        ),
        ("Permissions", session.scopes.join(", ")),
        ("Expires", session.expiry()),
        ("Key from", source.to_string()),
    ]);
    let hosts = Hosts::load()?;
    let others: Vec<&str> = hosts
        .origins()
        .filter(|origin| *origin != ctx.host.origin())
        .collect();
    if !others.is_empty() {
        output::note(paint(
            DIM,
            format!("Also signed in to: {}", others.join(", ")),
        ));
    }
    Ok(())
}

fn logout(ctx: &Ctx) -> Result<()> {
    if credentials::env_token().is_some() {
        return Err(Error::Usage(
            "KLUE_TOKEN is set. Unset it to stop using that key; `klue auth logout` signs out keys saved by `klue auth login`.".into(),
        ));
    }
    let Some(credential) = credentials::load(&ctx.host)? else {
        output::note(format!("Not signed in to {}.", ctx.host));
        return Ok(());
    };
    let client = Client::new(&ctx.host, Some(credential.key), ctx.verbose)?;
    let outcome = match client.call(
        Method::DELETE,
        "/auth/session",
        &[],
        Body::Empty,
        Retry::Never,
    ) {
        Ok(_) => Revoked::Yes,
        Err(Error::Api(err)) if err.status == 401 => Revoked::AlreadyInvalid,
        Err(Error::Api(err)) if err.status == 404 => Revoked::Unsupported,
        Err(other) => return Err(other),
    };
    credentials::forget(&ctx.host)?;
    let mut hosts = Hosts::load()?;
    hosts.remove(&ctx.host);
    hosts.save()?;
    match outcome {
        Revoked::Yes => {
            output::success(format!("Signed out of {}. The key was revoked.", ctx.host))
        }
        Revoked::AlreadyInvalid => output::success(format!("Signed out of {}.", ctx.host)),
        Revoked::Unsupported => {
            output::success(format!("Signed out of {}.", ctx.host));
            output::warn(
                "This KLUE can't revoke keys from the CLI. Revoke the key in Settings → Developer API.",
            );
        }
    }
    Ok(())
}

enum Revoked {
    Yes,
    /// Already revoked or expired.
    AlreadyInvalid,
    /// An older KLUE without `/auth/session`.
    Unsupported,
}
