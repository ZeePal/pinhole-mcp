use clap::{Parser, Subcommand};
use std::path::PathBuf;

/// Secure host-side pinhole MCP script-wrapper server, stdio2http bridge, and promote CLI.
#[derive(Debug, Parser)]
#[command(name = "pinhole-mcp", version, about)]
pub struct Cli {
    #[command(subcommand)]
    pub command: Command,
}

#[derive(Debug, Subcommand)]
pub enum Command {
    /// Start the ephemeral pinhole MCP server and run a wrapped command.
    Run(RunArgs),
    /// Proxy MCP JSON-RPC over stdio to the host pinhole MCP HTTP endpoint.
    Bridge,
    /// Validate, diff, and promote a project's .pinhole config into the host profile dir.
    Promote(PromoteArgs),
}

#[derive(Debug, clap::Args)]
pub struct RunArgs {
    /// Profile name under ~/.config/ZeePal/pinhole-mcp/<profile>/ (default: workspace basename).
    #[arg(long)]
    pub profile: Option<String>,

    /// Workspace directory (default: git root of $PWD, fallback $PWD).
    #[arg(long)]
    pub workspace: Option<PathBuf>,

    /// IP address to bind the ephemeral HTTP server to.
    #[arg(long, default_value = "169.254.100.1")]
    pub bind: String,

    /// Inclusive TCP port range (start-end) to bind on.
    #[arg(long, default_value = "4110-4999")]
    pub port_range: String,

    /// Command and arguments to execute.
    #[arg(last = true, required = true)]
    pub cmd: Vec<String>,
}

#[derive(Debug, clap::Args)]
pub struct PromoteArgs {
    /// Source pinhole directory (default: <git-root>/.pinhole, fallback $PWD/.pinhole).
    #[arg(long)]
    pub src: Option<PathBuf>,

    /// Destination profile directory (default: ~/.config/ZeePal/pinhole-mcp/<profile>/).
    #[arg(long)]
    pub dest: Option<PathBuf>,

    /// Profile name (default: basename of git root, fallback $PWD).
    #[arg(long)]
    pub profile: Option<String>,

    /// Launch meld <dest> <src> for interactive visual comparison before confirming.
    #[arg(long)]
    pub gui: bool,
}
