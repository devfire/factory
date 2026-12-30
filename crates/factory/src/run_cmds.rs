//! `factory runs`, `factory artifacts` and `factory logs`.

use anyhow::{Context, Result};
use clap::{Args, Subcommand};
use factory_api::client::FactoryClient;
use factory_api::dto::ProcessStreamDto;
use std::path::{Path, PathBuf};
use uuid::Uuid;

use crate::ApiClientArgs;
use crate::client_cmds::{build_client, print_json, print_snapshots};
use crate::terminal::{write_untrusted_bytes, write_untrusted_stderr};
use crate::workflow_cmds::resolve_workflow_id;

#[derive(Debug, Args)]
pub(crate) struct RunsArgs {
    /// Maximum runs to return (1..=200).
    #[arg(long)]
    limit: Option<u32>,
    /// Only runs of this saved workflow (UUID or exact active name).
    #[arg(long)]
    workflow: Option<String>,
    /// Pagination cursor from a previous page's `next_cursor`.
    #[arg(long)]
    cursor: Option<String>,
    /// Stay connected and print the list again, one JSON object per line,
    /// each time it changes.
    #[arg(long, conflicts_with = "cursor")]
    watch: bool,
}

/// Where downloaded bytes go.
#[derive(Debug, Args)]
pub(crate) struct OutputArgs {
    /// Write to this file instead of stdout. On a terminal, control
    /// characters are shown escaped; a file or pipe gets the exact bytes.
    #[arg(long, short)]
    output: Option<PathBuf>,
}

impl OutputArgs {
    fn write(&self, bytes: &[u8]) -> Result<()> {
        write_bytes(self.output.as_deref(), bytes)
    }
}

fn write_bytes(path: Option<&Path>, bytes: &[u8]) -> Result<()> {
    match path {
        Some(path) => std::fs::write(path, bytes)
            .with_context(|| format!("failed to write `{}`", path.display())),
        None => write_untrusted_bytes(bytes).context("failed to write to stdout"),
    }
}

#[derive(Debug, Subcommand)]
pub(crate) enum ArtifactCommand {
    /// List a run's artifacts.
    List { run_id: Uuid },
    /// Download one artifact.
    Download {
        run_id: Uuid,
        artifact_id: Uuid,
        #[command(flatten)]
        output: OutputArgs,
    },
}

#[derive(Debug, Subcommand)]
pub(crate) enum LogCommand {
    /// Print the output of a run's steps while they work, until it finishes.
    Follow { run_id: Uuid },
    /// List a task's logs (`factory status` shows the task ids).
    List { run_id: Uuid, task_id: Uuid },
    /// Download one log, or a byte range of it.
    Download {
        run_id: Uuid,
        task_id: Uuid,
        log_id: String,
        /// First byte to return. Without `--limit`, all remaining pages are
        /// fetched automatically; with `--limit`, more bytes may follow and
        /// the next offset to continue from is reported on stderr.
        #[arg(long)]
        offset: Option<u64>,
        /// Maximum number of bytes.
        #[arg(long)]
        limit: Option<u64>,
        #[command(flatten)]
        output: OutputArgs,
    },
}

pub(crate) async fn cmd_runs(api: &ApiClientArgs, args: RunsArgs) -> Result<()> {
    let client = build_client(api)?;
    let workflow_id = match &args.workflow {
        Some(target) => Some(resolve_workflow_id(&client, target).await?),
        None => None,
    };
    if args.watch {
        let stream = client
            .stream_runs(workflow_id, args.limit)
            .await
            .context("failed to watch runs")?;
        return print_snapshots(stream).await;
    }
    let runs = client
        .list_runs(args.limit, workflow_id, args.cursor.as_deref())
        .await
        .context("failed to list runs")?;
    print_json(&runs)
}

pub(crate) async fn cmd_artifacts(api: &ApiClientArgs, command: ArtifactCommand) -> Result<()> {
    let client = build_client(api)?;
    match command {
        ArtifactCommand::List { run_id } => print_json(
            &client
                .list_artifacts(run_id)
                .await
                .context("failed to list artifacts")?,
        ),
        ArtifactCommand::Download {
            run_id,
            artifact_id,
            output,
        } => output.write(
            &client
                .download_artifact(run_id, artifact_id)
                .await
                .context("failed to download the artifact")?,
        ),
    }
}

pub(crate) async fn cmd_logs(api: &ApiClientArgs, command: LogCommand) -> Result<()> {
    let client = build_client(api)?;
    match command {
        LogCommand::Follow { run_id } => follow_output(&client, run_id).await,
        LogCommand::List { run_id, task_id } => print_json(
            &client
                .list_task_logs(run_id, task_id)
                .await
                .context("failed to list task logs")?,
        ),
        LogCommand::Download {
            run_id,
            task_id,
            log_id,
            offset,
            limit,
            output,
        } => {
            let page = client
                .download_task_log(run_id, task_id, &log_id, offset, limit)
                .await
                .context("failed to download the task log")?;
            if limit.is_none() {
                // No explicit bound: the server may have capped this page
                // at its default limit, so keep fetching pages until the
                // server reports no more bytes.
                let mut bytes = page.bytes;
                let mut has_more = page.has_more;
                let mut next_offset = page.next_offset;
                let mut cursor = offset.unwrap_or(0);
                while has_more {
                    let Some(next) = next_offset else { break };
                    // A non-advancing offset would loop forever.
                    if next <= cursor {
                        break;
                    }
                    cursor = next;
                    let next_page = client
                        .download_task_log(run_id, task_id, &log_id, Some(next), None)
                        .await
                        .context("failed to download the task log")?;
                    bytes.extend(next_page.bytes);
                    has_more = next_page.has_more;
                    next_offset = next_page.next_offset;
                }
                output.write(&bytes)
            } else {
                output.write(&page.bytes)?;
                if page.has_more {
                    let note = match page.next_offset {
                        Some(next) => {
                            format!("more bytes follow; re-run with --offset {next} to continue\n")
                        }
                        None => "more bytes follow; re-run with --offset to continue\n".to_owned(),
                    };
                    write_untrusted_stderr(&note).context("failed to write to stderr")?;
                }
                Ok(())
            }
        }
    }
}

/// Writes each stream of the followed steps to the matching stream of this
/// process.
async fn follow_output(client: &FactoryClient, run_id: Uuid) -> Result<()> {
    let mut stream = client
        .stream_run_output(run_id, None)
        .await
        .context("failed to follow the run output")?;
    while let Some(chunk) = stream.next().await.context("live output failed")? {
        let written = match chunk.stream {
            ProcessStreamDto::Stdout => write_untrusted_bytes(chunk.content.as_bytes()),
            ProcessStreamDto::Stderr => write_untrusted_stderr(&chunk.content),
        };
        match written {
            Ok(()) => {}
            // A closed pipe, such as `| head`, ends the follow quietly.
            Err(err) if err.kind() == std::io::ErrorKind::BrokenPipe => return Ok(()),
            Err(err) => return Err(err.into()),
        }
    }
    crate::client_cmds::require_run_succeeded(client, run_id).await
}
