//! `klue config`: settings kept in config.toml.

use clap::{Subcommand, ValueEnum};
use serde_json::json;

use crate::{
    config::{Config, DEFAULT_HOST, Host, config_dir},
    error::Result,
    output::{self, DIM, paint},
};

#[derive(Debug, Subcommand)]
pub enum Command {
    /// Show every setting
    List,
    /// Show one setting
    Get {
        #[arg(value_enum)]
        key: Key,
    },
    /// Change a setting
    Set {
        #[arg(value_enum)]
        key: Key,
        value: String,
    },
    /// Go back to a setting's default
    Unset {
        #[arg(value_enum)]
        key: Key,
    },
    /// Print the folder that holds settings and saved keys
    Path,
}

#[derive(Clone, Copy, Debug, ValueEnum)]
pub enum Key {
    /// The KLUE to talk to when --host and KLUE_HOST aren't given
    Host,
}

pub fn run(command: Command, json: bool) -> Result<()> {
    match command {
        Command::List => {
            let config = Config::load()?;
            if json {
                output::raw(&json!({ "host": config.host }).to_string());
            } else {
                anstream::println!("host = {}", shown(config.host.as_deref()));
            }
        }
        Command::Get { key: Key::Host } => {
            let config = Config::load()?;
            anstream::println!("{}", config.host.as_deref().unwrap_or(DEFAULT_HOST));
        }
        Command::Set {
            key: Key::Host,
            value,
        } => {
            let host = Host::parse(&value)?;
            let mut config = Config::load()?;
            config.host = Some(host.origin().to_owned());
            config.save()?;
            output::success(format!("host = {host}"));
        }
        Command::Unset { key: Key::Host } => {
            let mut config = Config::load()?;
            config.host = None;
            config.save()?;
            output::success(format!("host = {DEFAULT_HOST} (default)"));
        }
        Command::Path => anstream::println!("{}", config_dir()?.display()),
    }
    Ok(())
}

fn shown(value: Option<&str>) -> String {
    match value {
        Some(value) => value.to_owned(),
        None => format!("{DEFAULT_HOST} {}", paint(DIM, "(default)")),
    }
}
