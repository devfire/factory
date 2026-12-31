//! Plumbing shared by the HTTP subcommands: client construction, output,
//! bounded input files and name-to-ID lookups.

use std::fs::File;
use std::io::{IsTerminal as _, Read, Write};
use std::path::Path;

use anyhow::{Context, Result, bail};
use factory_api::client::{ClientError, FactoryClient, SnapshotStream};
use factory_core::ids::IdempotencyKey;
use serde::Serialize;
use serde::de::DeserializeOwned;
use uuid::Uuid;

use crate::api_args::ApiClientArgs;
use crate::terminal::{print_untrusted, writeln_untrusted_to};

pub(crate) fn print_json<T: Serialize>(value: &T) -> Result<()> {
    let mut json = serde_json::to_string_pretty(value)?;
    json.push('\n');
    print_untrusted(&json)?;
    Ok(())
}

pub(crate) fn resolve_idempotency_key(raw: Option<String>, prefix: &str) -> Result<IdempotencyKey> {
    let key_raw = raw.unwrap_or_else(|| format!("{prefix}-{}", Uuid::new_v4()));
    IdempotencyKey::parse(&key_raw).context("invalid idempotency_key")
}

pub(crate) fn build_client(api: &ApiClientArgs) -> Result<FactoryClient> {
    let api_url = api.resolved_api_url();
    let token = crate::credentials::load(&api_url)
        .context("failed to read stored CLI credentials")?
        .context("no stored CLI session token; run `factory login` first")?;
    FactoryClient::new(&api_url, token).context("failed to initialize control-plane API client")
}

/// Writes each snapshot of a live stream as one JSON line until the reader
/// goes away or the stream fails.
pub(crate) async fn print_snapshots<T>(mut stream: SnapshotStream<'_, T>) -> Result<()>
where
    T: DeserializeOwned + Serialize,
{
    let mut stdout = std::io::stdout();
    let is_tty = stdout.is_terminal();
    loop {
        let snapshot = stream.next().await.context("live stream failed")?;
        if write_followed_event(&mut stdout, &snapshot, is_tty)? {
            return Ok(());
        }
    }
}

/// Serializes one followed event and writes it as a line, returning `true` if
/// writing failed (e.g. a closed pipe in `| head`).
pub(crate) fn write_followed_event<T: Serialize>(
    out: &mut impl Write,
    event: &T,
    is_tty: bool,
) -> Result<bool> {
    let line = serde_json::to_string(event).context("failed to encode run event")?;
    match writeln_untrusted_to(out, &line, is_tty) {
        Ok(()) => Ok(false),
        Err(err) if err.kind() == std::io::ErrorKind::BrokenPipe => Ok(true),
        Err(err) => Err(err.into()),
    }
}

/// After a follow stream ends, fail the command unless the run succeeded, so
/// CI following a failed run exits non-zero. A still-running run (the stream
/// ended early) is not a failure.
pub(crate) async fn require_run_succeeded(client: &FactoryClient, run_id: Uuid) -> Result<()> {
    let detail = client
        .get_run_detail(run_id)
        .await
        .context("failed to fetch run status after follow")?;
    match detail.run.status {
        factory_api::dto::RunStatusResponse::Succeeded
        | factory_api::dto::RunStatusResponse::Pending
        | factory_api::dto::RunStatusResponse::Running
        | factory_api::dto::RunStatusResponse::WaitingApproval { .. } => Ok(()),
        status @ (factory_api::dto::RunStatusResponse::Failed { .. }
        | factory_api::dto::RunStatusResponse::Cancelled
        | factory_api::dto::RunStatusResponse::TimedOut) => {
            anyhow::bail!("run finished with status {status:?}")
        }
    }
}

pub(crate) fn read_bounded_workflow_file(path: &Path) -> Result<String> {
    read_bounded_file(path, factory_dsl::MAX_WORKFLOW_YAML_BYTES, "workflow")
}

/// A UTF-8 `what` file of at most `max_bytes`.
pub(crate) fn read_bounded_file(path: &Path, max_bytes: usize, what: &str) -> Result<String> {
    let file = File::open(path)
        .with_context(|| format!("failed to open {what} file `{}`", path.display()))?;
    let cap = (max_bytes as u64).saturating_add(1);
    let mut buf = Vec::new();
    file.take(cap)
        .read_to_end(&mut buf)
        .with_context(|| format!("failed to read {what} file `{}`", path.display()))?;
    if buf.len() > max_bytes {
        anyhow::bail!(
            "{what} file `{}` exceeds maximum size of {max_bytes} bytes",
            path.display()
        );
    }
    String::from_utf8(buf)
        .with_context(|| format!("{what} file `{}` is not valid UTF-8", path.display()))
}

pub(crate) async fn resolve_workflow_id(client: &FactoryClient, target: &str) -> Result<Uuid> {
    if let Ok(id) = Uuid::parse_str(target) {
        return Ok(id);
    }
    let resp = client
        .list_workflows(Some(target), Some(2), None)
        .await
        .with_context(|| format!("failed to look up workflow `{target}`"))?;
    match resp.workflows.as_slice() {
        [wf] => Ok(wf.id),
        [] => bail!("no active workflow named `{target}`"),
        _ => bail!("multiple active workflows named `{target}`; pass a UUID instead"),
    }
}

/// Resolves a connection argument (UUID, provider ref, kind, or display name)
/// to a connection id in the caller's tenant, listing what exists when it
/// matches nothing. When `enabled_only` is true, kind/display-name lookup
/// considers only enabled connections (UUID and provider ref always match).
pub(crate) async fn resolve_llm_provider_id(
    client: &FactoryClient,
    provider: &str,
    enabled_only: bool,
) -> Result<Uuid> {
    if let Ok(id) = Uuid::parse_str(provider) {
        match client.get_llm_provider(id).await {
            Ok(connection) => return Ok(connection.id),
            Err(ClientError::Api { status, .. }) if status.as_u16() == 404 => {}
            Err(err) => return Err(err).context("failed to fetch the LLM provider connection"),
        }
    } else {
        let matches = client
            .list_llm_providers(Some(provider))
            .await
            .context("failed to list LLM provider connections")?
            .llm_providers;
        if let Some(connection) = matches.iter().find(|p| p.provider_ref == provider) {
            return Ok(connection.id);
        }
        let scope = || matches.iter().filter(|p| !enabled_only || p.enabled);
        let mut candidates: Vec<_> = scope().filter(|p| p.kind == provider).collect();
        if candidates.is_empty() {
            candidates = scope().collect();
        }
        match candidates.as_slice() {
            [connection] => return Ok(connection.id),
            [] => {}
            many => {
                let matching = many
                    .iter()
                    .map(|p| {
                        if enabled_only {
                            p.provider_ref.clone()
                        } else {
                            format!(
                                "{} ({})",
                                p.provider_ref,
                                if p.enabled { "enabled" } else { "disabled" }
                            )
                        }
                    })
                    .collect::<Vec<_>>()
                    .join(", ");
                let qualifier = if enabled_only { "enabled " } else { "" };
                bail!(
                    "multiple {qualifier}`{provider}` connections; pass a UUID or provider ref. \
                     Matching: {matching}"
                )
            }
        }
    }
    let described = client
        .list_llm_providers(None)
        .await
        .context("failed to list LLM provider connections")?
        .llm_providers
        .iter()
        .map(|p| {
            format!(
                "{} ({}, {})",
                p.provider_ref,
                p.kind,
                if p.enabled { "enabled" } else { "disabled" }
            )
        })
        .collect::<Vec<_>>()
        .join(", ");
    let qualifier = if enabled_only { "enabled " } else { "" };
    bail!(
        "no {qualifier}LLM provider connection matching `{provider}`; \
         connect one with `factory llm connect <kind>` first. Available: {described}"
    )
}

#[cfg(test)]
mod tests {
    use super::write_followed_event;
    use std::io;

    struct BrokenPipe;

    impl io::Write for BrokenPipe {
        fn write(&mut self, _buf: &[u8]) -> io::Result<usize> {
            Err(io::Error::from(io::ErrorKind::BrokenPipe))
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn followed_events_escape_c1_and_bidi_controls_for_tty_and_keep_raw_for_pipe() {
        let event = serde_json::json!({ "msg": "ok\u{009B}2J\u{202E}rev" });

        let mut tty = Vec::new();
        assert!(!write_followed_event(&mut tty, &event, true).unwrap());
        let tty_line = String::from_utf8(tty).unwrap();
        assert!(!tty_line.contains('\u{009B}'), "{tty_line:?}");
        assert!(!tty_line.contains('\u{202E}'), "{tty_line:?}");
        assert!(tty_line.contains("\\u009b"), "{tty_line:?}");
        assert!(tty_line.contains("\\u202e"), "{tty_line:?}");
        assert!(tty_line.ends_with('\n'));
        assert_eq!(
            serde_json::from_str::<serde_json::Value>(&tty_line).unwrap(),
            event
        );

        let mut piped = Vec::new();
        assert!(!write_followed_event(&mut piped, &event, false).unwrap());
        let piped_line = String::from_utf8(piped).unwrap();
        assert!(piped_line.contains('\u{009B}'), "{piped_line:?}");
        assert!(piped_line.contains('\u{202E}'), "{piped_line:?}");
        assert!(piped_line.ends_with('\n'));
        assert_eq!(
            serde_json::from_str::<serde_json::Value>(&piped_line).unwrap(),
            event
        );

        assert!(write_followed_event(&mut BrokenPipe, &event, true).unwrap());
    }

    #[test]
    fn followed_event_write_failures_other_than_a_closed_pipe_are_errors() {
        struct FullDisk;

        impl io::Write for FullDisk {
            fn write(&mut self, _buf: &[u8]) -> io::Result<usize> {
                Err(io::Error::from(io::ErrorKind::StorageFull))
            }

            fn flush(&mut self) -> io::Result<()> {
                Ok(())
            }
        }

        let event = serde_json::json!({ "msg": "hi" });
        assert!(write_followed_event(&mut FullDisk, &event, false).is_err());
    }
}
