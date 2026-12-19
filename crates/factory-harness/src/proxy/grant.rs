use axum::body::Body;
use axum::http::{Request, Response, StatusCode};
use factory_core::model::CostUsd;
use sha2::{Digest as _, Sha256};
use std::path::Path;
use std::sync::Arc;
use std::time::Instant;
use subtle::ConstantTimeEq as _;

use super::ProxyState;
use super::egress::EgressHost;
use super::provider::{Provider, ProviderConfig};
use super::server::{error_response, process_request};
use super::usage::{GrantLimits, GrantUsage, GrantUsageSnapshot};
use super::{ProxyError, REDACTED};

#[derive(Debug, Clone)]
pub(crate) struct Grant {
    pub(crate) providers: Vec<Provider>,
    /// Materialized credentials for this task only (issue #52 Phase 2):
    /// tenant-bound secrets decrypted at task start, plus trusted
    /// env-global configs merged as fallback. Zeroized with the grant;
    /// never worker-global.
    pub(crate) provider_configs: std::collections::HashMap<Provider, ProviderConfig>,
    /// Exact request `model` value allowed; `None` allows any model (used
    /// for non-`omp` tasks with no concrete model to pin). `omp_yolo`
    /// tasks always pin the explicit selector's remainder.
    pub(crate) allowed_model: Option<String>,
    /// Remaining run budget bound to the token (enforced client-side by
    /// `omp --max-cost`; recorded here for logging/audit).
    pub(crate) budget_usd: CostUsd,
    /// Endpoints this task may reach via `CONNECT` tunnels (e.g. MCP servers).
    pub(crate) egress_hosts: Vec<EgressHost>,
    pub(crate) limits: GrantLimits,
    pub(crate) usage: Arc<GrantUsage>,
    pub(crate) expires_at: Instant,
    pub(crate) task_label: String,
}

/// RAII revocation handle: dropping it immediately invalidates the token.
pub struct TokenGuard {
    state: Arc<ProxyState>,
    digest: [u8; 32],
    token: String,
    usage: Arc<GrantUsage>,
    socket_task: Option<tokio::task::JoinHandle<()>>,
    socket_path: Option<std::path::PathBuf>,
}

impl std::fmt::Debug for TokenGuard {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TokenGuard")
            .field("token", &REDACTED)
            .finish_non_exhaustive()
    }
}

impl TokenGuard {
    pub(crate) fn new(
        state: Arc<ProxyState>,
        digest: [u8; 32],
        token: String,
        usage: Arc<GrantUsage>,
    ) -> Self {
        Self {
            state,
            digest,
            token,
            usage,
            socket_task: None,
            socket_path: None,
        }
    }

    /// The ephemeral token value placed in the sandbox `models.yml`.
    #[must_use]
    pub fn token(&self) -> &str {
        &self.token
    }

    /// Live counters for this grant (requests, token usage, proxy-known
    /// USD cost). The harness reconciles this into `TaskOutcome.cost_usd`
    /// via [`reconcile_task_cost`].
    #[must_use]
    pub fn usage_snapshot(&self) -> GrantUsageSnapshot {
        self.usage.snapshot()
    }

    /// Revokes the grant (dropping the guard: cancel + socket abort +
    /// grant removal) and returns the live usage counters, so the caller
    /// can snapshot *after* in-flight response pumps have flushed their
    /// final usage on teardown instead of racing them.
    pub(crate) fn revoke(self) -> Arc<GrantUsage> {
        let usage = Arc::clone(&self.usage);
        drop(self);
        usage
    }

    /// Serves this grant on a per-task Unix socket at `path` until the guard
    /// is dropped — the proxy's only transport (no shared TCP listener).
    /// Connections are implicitly authenticated as this grant (the socket
    /// only exists inside one task's sandbox mount namespace); provider
    /// routes and allowlisted `CONNECT` tunnels need no token header.
    ///
    /// # Errors
    ///
    /// Returns `ProxyError::SocketBind` if the socket's parent directory
    /// cannot be created or the Unix listener cannot be bound at `path`.
    pub fn serve_task_socket(&mut self, path: &Path) -> Result<(), ProxyError> {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent).map_err(|source| ProxyError::SocketBind {
                path: path.to_path_buf(),
                source,
            })?;
        }
        // A stale socket file may not exist; the bind below reports any real failure to clear it.
        drop(std::fs::remove_file(path));
        let listener =
            tokio::net::UnixListener::bind(path).map_err(|source| ProxyError::SocketBind {
                path: path.to_path_buf(),
                source,
            })?;
        // Only the sandbox (same UID via the bind-mount) should reach it.
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            drop(std::fs::set_permissions(
                path,
                std::fs::Permissions::from_mode(0o600),
            ));
        }
        self.socket_path = Some(path.to_path_buf());
        let state = Arc::clone(&self.state);
        let digest = self.digest;
        let usage = Arc::clone(&self.usage);
        self.socket_task = Some(tokio::spawn(async move {
            loop {
                match listener.accept().await {
                    Ok((stream, _)) => {
                        // Per-task connection cap: excess connections
                        // (idle or otherwise) are dropped at accept, so
                        // one task cannot pin unbounded worker FDs/tasks.
                        let Ok(permit) =
                            Arc::clone(&usage.connection_slots).try_acquire_owned()
                        else {
                            tracing::warn!(
                                "task proxy socket connection cap reached; dropping connection"
                            );
                            drop(stream);
                            continue;
                        };
                        let conn_state = Arc::clone(&state);
                        let cancel = usage.cancel.clone();
                        tokio::spawn(async move {
                            let _permit = permit;
                            handle_task_connection(conn_state, digest, stream, cancel).await;
                        });
                    }
                    Err(err) if matches!(
                        err.raw_os_error(),
                        // EMFILE (24), ECONNABORTED (103), EAGAIN (11) on Linux.
                        Some(24 | 103 | 11)
                    ) => {
                        // Transient: retry instead of killing the socket.
                        tracing::warn!(error = %err, "task proxy socket accept transient error; retrying");
                    }
                    Err(err) => {
                        tracing::warn!(error = %err, "task proxy socket accept failed");
                        break;
                    }
                }
            }
        }));
        Ok(())
    }
}

/// Serves one bridged sandbox connection (HTTP/1.1, incl. `CONNECT` upgrades).
/// The connection holds one of the grant's connection slots for its whole
/// life, and is torn down the moment the grant is revoked — including when
/// it is idle between (or before any) requests, which no request-level
/// cancellation could otherwise reach.
async fn handle_task_connection(
    state: Arc<ProxyState>,
    digest: [u8; 32],
    stream: tokio::net::UnixStream,
    cancel: tokio_util::sync::CancellationToken,
) {
    let io = hyper_util::rt::TokioIo::new(stream);
    let service = hyper::service::service_fn(move |req: Request<hyper::body::Incoming>| {
        let conn_state = Arc::clone(&state);
        async move {
            let req = req.map(axum::body::Body::new);
            Ok::<Response<Body>, std::convert::Infallible>(
                process_request(conn_state, digest, req).await,
            )
        }
    });
    let serve = hyper::server::conn::http1::Builder::new()
        .serve_connection(io, service)
        .with_upgrades();
    tokio::select! {
        () = cancel.cancelled() => {
            tracing::debug!("task proxy socket connection torn down on grant revocation");
        }
        result = serve => {
            if let Err(err) = result {
                tracing::debug!(error = %err, "task proxy socket connection closed");
            }
        }
    }
}

impl Drop for TokenGuard {
    fn drop(&mut self) {
        // Revoke + abort in-flight upstream sends, response streams, and
        // CONNECT tunnels on every exit path (normal, cancel, deadline).
        self.usage.cancel.cancel();
        if let Some(task) = &self.socket_task {
            task.abort();
        }
        if let Some(path) = self.socket_path.take() {
            drop(std::fs::remove_file(path));
        }
        if let Ok(mut grants) = self.state.grants.lock() {
            grants.remove(&self.digest);
        }
    }
}

pub(crate) fn token_digest(token: &str) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(token.as_bytes());
    hasher.finalize().into()
}

/// Clones the live grant for `digest` out of the map under a short lock
/// (never held across an `.await`); expired grants are reaped. Digest
/// comparison is constant-time (`subtle`) over the whole map so lookup
/// timing does not reveal a stored digest prefix.
pub(crate) fn grant_for(state: &ProxyState, digest: &[u8; 32]) -> Result<Grant, Response<Body>> {
    let Ok(mut grants) = state.grants.lock() else {
        return Err(error_response(
            StatusCode::INTERNAL_SERVER_ERROR,
            "proxy state poisoned",
        ));
    };
    let found = grants
        .iter()
        .find(|(stored, _)| stored.ct_eq(digest).into())
        .map(|(stored, grant)| (*stored, grant.clone()));
    match found {
        Some((_, g)) if g.expires_at > Instant::now() => Ok(g),
        Some((stored, grant)) => {
            // Cancel in-flight work so expiry really stops spending.
            grant.usage.cancel.cancel();
            grants.remove(&stored);
            Err(error_response(
                StatusCode::UNAUTHORIZED,
                "proxy token expired",
            ))
        }
        None => Err(error_response(
            StatusCode::UNAUTHORIZED,
            "invalid proxy token",
        )),
    }
}

