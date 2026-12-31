//! OTLP trace export: its composition and lifetime inside a worker process.

use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result};
use factory_core::egress::parse_egress_allowlist;
use factory_core::events::EventBus;
use factory_core::llm_crypto::SecretDecryptionRing;
use factory_core::trace::TraceExportLoop;
use factory_otel::{OtlpConfig, OtlpExporter};
use factory_store_pg::PgStore;
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;
use tracing::{error, warn};

/// Longer than the loop's own drain deadline.
const STOP_TIMEOUT: Duration = Duration::from_secs(15);

/// What the exporter reads from the worker's environment.
pub(super) struct TraceExportOptions {
    pub(super) private_allowlist: Option<String>,
    pub(super) ca_cert: Option<PathBuf>,
    pub(super) secrets: Option<Arc<SecretDecryptionRing>>,
}

/// The running export loop.
pub(super) struct TraceExport {
    cancel: CancellationToken,
    done: CancellationToken,
    task: JoinHandle<()>,
}

impl TraceExport {
    /// Stopped only after the worker drained, so its last attempts are sent.
    pub(super) fn start(
        options: &TraceExportOptions,
        store: Arc<PgStore>,
        events: Arc<dyn EventBus>,
    ) -> Result<Self> {
        let private_allowlist = options
            .private_allowlist
            .as_deref()
            .map(parse_egress_allowlist)
            .transpose()
            .context("invalid FACTORY_OTLP_PRIVATE_ALLOWLIST")?
            .unwrap_or_default();
        // Compose passes an empty FACTORY_OTLP_CA_CERT when the operator did
        // not set one; an empty path is the same as unset (no extra CAs).
        let ca_cert_pem = options
            .ca_cert
            .as_ref()
            .filter(|path| !path.as_os_str().is_empty())
            .map(|path| {
                std::fs::read(path)
                    .with_context(|| format!("cannot read FACTORY_OTLP_CA_CERT {}", path.display()))
            })
            .transpose()?;
        let exporter = OtlpExporter::new(
            OtlpConfig {
                private_allowlist,
                ca_cert_pem,
                secrets: options.secrets.clone(),
            },
            store.clone(),
        )
        .context("invalid trace export configuration")?;
        let export_loop = TraceExportLoop::new(store, Arc::new(exporter), events);
        let cancel = CancellationToken::new();
        let token = cancel.clone();
        let done = CancellationToken::new();
        let task = tokio::spawn({
            let done = done.clone();
            async move {
                export_loop.run_until_cancelled(token).await;
                done.cancel();
            }
        });
        Ok(Self { cancel, done, task })
    }

    /// Token cancelled when the export task exits for any reason, so
    /// supervisors can restart the process on an unexpected exit.
    pub(super) fn done_token(&self) -> CancellationToken {
        self.done.clone()
    }

    pub(super) async fn stop(mut self) {
        self.cancel.cancel();
        match tokio::time::timeout(STOP_TIMEOUT, &mut self.task).await {
            Ok(Ok(())) => {}
            Ok(Err(err)) => error!(error = %err, "trace export loop panicked"),
            Err(_) => {
                warn!("trace export loop did not stop in time");
                self.task.abort();
            }
        }
    }
}

/// The issuer of trace export tokens, without a trailing slash.
pub(super) fn resolve_oidc_issuer(
    configured: Option<&str>,
    public_base_url: Option<&url::Url>,
) -> Result<Option<String>> {
    let configured = configured.map(str::trim).filter(|value| !value.is_empty());
    let url = match configured {
        Some(value) => {
            let url = url::Url::parse(value).context("invalid FACTORY_OIDC_ISSUER")?;
            if !matches!(url.scheme(), "http" | "https")
                || url.host().is_none()
                || !url.username().is_empty()
                || url.password().is_some()
                || url.query().is_some()
                || url.fragment().is_some()
            {
                anyhow::bail!(
                    "FACTORY_OIDC_ISSUER must be an http(s) URL without credentials or a query"
                );
            }
            url
        }
        None => match public_base_url {
            Some(url) => url.clone(),
            None => return Ok(None),
        },
    };
    Ok(Some(url.as_str().trim_end_matches('/').to_owned()))
}
