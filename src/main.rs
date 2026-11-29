use clap::Parser;

/// Manage KLUE from your terminal.
#[derive(Parser)]
#[command(name = "klue", version, arg_required_else_help = true)]
struct Cli {}

fn main() {
    Cli::parse();
}
