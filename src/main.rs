use clap::Parser;
use pinhole_mcp::bridge::bridge_command;
use pinhole_mcp::cli::{Cli, Command};
use pinhole_mcp::promote::promote_command;
use pinhole_mcp::run::run_command;
use std::process::ExitCode;

#[tokio::main]
async fn main() -> ExitCode {
    let cli = Cli::parse();
    let result = match cli.command {
        Command::Run(args) => run_command(args).await,
        Command::Bridge => bridge_command().await,
        Command::Promote(args) => promote_command(args),
    };

    match result {
        Ok(code) => code,
        Err(err) => {
            eprintln!("pinhole-mcp error: {err:#}");
            ExitCode::FAILURE
        }
    }
}
