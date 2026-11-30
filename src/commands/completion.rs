//! `klue completion SHELL`: print a shell completion script.

use std::io::{self, Write};

use clap::{Args as ClapArgs, CommandFactory};
use clap_complete::{Shell, generate};

use crate::{
    cli::Cli,
    error::{Error, Result},
};

#[derive(Debug, ClapArgs)]
#[command(after_help = "\
Examples:
  klue completion bash > ~/.local/share/bash-completion/completions/klue
  klue completion zsh > \"${fpath[1]}/_klue\"
  klue completion fish > ~/.config/fish/completions/klue.fish
  klue completion powershell >> $PROFILE")]
pub struct Args {
    #[arg(value_enum)]
    shell: Shell,
}

pub fn run(args: Args) -> Result<()> {
    // Built in memory first: `generate` panics when stdout goes away (`| head`).
    let mut script = Vec::new();
    generate(args.shell, &mut Cli::command(), "klue", &mut script);
    match io::stdout().lock().write_all(&script) {
        Err(err) if err.kind() != io::ErrorKind::BrokenPipe => Err(Error::io("stdout", err)),
        _ => Ok(()),
    }
}
