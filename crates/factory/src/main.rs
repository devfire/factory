mod api_args;
mod cli;
// These modules print only locally generated text (static messages, UUIDs,
// locally minted keys), never server data; that goes through `print_json`.
mod client_cmds;
mod cmd_support;
mod credentials;
mod git_args;
mod identity_cmds;
mod intake_cmds;
mod llm_cmds;
#[allow(clippy::print_stdout)]
mod login;
mod mcp_cmds;
mod ops;
mod repo_cmds;
mod run_cmds;
mod sandbox_args;
mod schedule_cmds;
mod secret_input;
mod skill_cmds;
#[allow(clippy::print_stdout)]
mod terminal;
mod trace_cmds;
mod trace_destination_cmds;
mod workflow_cmds;

use clap::Parser as _;
use tracing_subscriber::EnvFilter;

#[tokio::main]
async fn main() -> std::process::ExitCode {
    tracing_subscriber::fmt()
        .json()
        .with_writer(std::io::stderr)
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")),
        )
        .init();

    match cli::Cli::parse().command.run().await {
        Ok(()) => std::process::ExitCode::SUCCESS,
        Err(err) if terminal::is_stdout_closed(&err) => std::process::ExitCode::SUCCESS,
        Err(err) => {
            // Server text in errors goes through the escaping writer, like
            // normal output; a closed stderr must not panic either.
            drop(terminal::write_untrusted_stderr(&format!("{err:#}\n")));
            std::process::ExitCode::FAILURE
        }
    }
}
