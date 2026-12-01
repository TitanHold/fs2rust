#![forbid(unsafe_code)]

use std::path::PathBuf;

use clap::Parser;
use fs2rust_core::init_logging;
use fs2rust_mcp::{print_tools_manifest_json, serve_mcp_stdio_with_rollback_dir};
use guap_mcp::PolicyMode;

#[derive(Parser, Debug)]
#[command(name = "fs2rust-mcp", version, about = "fs2rust MCP JSON-RPC 2.0 stdio server")]
struct Args {
    /// Print tool schemas as JSON and exit
    #[arg(long)]
    tools: bool,
    /// Enable mutating ActionCommands (still requires confirm_destructive=true)
    #[arg(long)]
    allow_mutating: bool,
    /// Allow dry_run=true previews of mutating actions while blocking live mutations (overrides --allow-mutating)
    #[arg(long)]
    dry_run_only: bool,
    /// Use offline synthetic backends and sample fixtures
    #[arg(long)]
    offline: bool,
    /// Optional root paths for search/folder/shortcut providers
    #[arg(long = "root")]
    roots: Vec<PathBuf>,
    /// Optional directory for persistent *.rollback.json snapshot storage
    #[arg(long = "rollback-dir", value_name = "PATH")]
    rollback_dir: Option<PathBuf>,
    /// Verbose stderr logging
    #[arg(short, long)]
    verbose: bool,
}

fn main() -> anyhow::Result<()> {
    let args = Args::parse();
    init_logging(args.verbose);
    let policy = PolicyMode::from_flags(args.allow_mutating, args.dry_run_only);
    if args.tools {
        println!("{}", print_tools_manifest_json(policy, args.offline, args.roots)?);
        return Ok(());
    }
    serve_mcp_stdio_with_rollback_dir(policy, args.offline, args.roots, args.rollback_dir)
}
