//! `klue`: run and manage KLUE scans from your terminal.
//!
//! The CLI only talks to KLUE's developer API (`<host>/api/v1`), signed in
//! with a developer API key. `commands` holds one module per command, `api`
//! the HTTP client, `config` settings and saved keys, `output` printing.

mod api;
mod cli;
mod commands;
mod config;
mod error;
mod json;
mod output;

use std::process::ExitCode;

use clap::Parser;

fn main() -> ExitCode {
    let cli = cli::Cli::parse();
    output::init(cli.global.no_color);
    match commands::run(cli) {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            output::report(&err);
            ExitCode::from(err.exit_code())
        }
    }
}
