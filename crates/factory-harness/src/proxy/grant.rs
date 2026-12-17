use axum::body::Body;
use axum::http::{HeaderMap, Request, Response, StatusCode};
use factory_core::model::CostUsd;
use sha2::{Digest as _, Sha256};
use std::path::Path;
use std::sync::Arc;
use std::time::Instant;
use subtle::ConstantTimeEq as _;

use super::ProxyState;
use super::egress::EgressHost;
use super::provider::Provider;
use super::server::{error_response, process_request};
use super::usage::{GrantLimits, GrantUsage, GrantUsageSnapshot};
use super::{ProxyError, REDACTED};

#[derive(Debug, Clone)]
pub(crate) struct Grant {
    pub(crate) providers: Vec<Provider>,
    /// Exact request `model` value allowed; `None` allows any model (used
    /// when the harness has no concrete model to pin, e.g. fuzzy selectors).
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

    /// Serves this grant on a per-task Unix socket at `path` until the guard
    /// is dropped. Connections are implicitly authenticated as this grant
    /// (the socket only exists inside one task's sandbox mount namespace);
    /// provider routes and allowlisted `CONNECT` tunnels are served exactly
    /// as on the shared listener, without needing the token header.
    pub fn serve_task_socket(&mut self, path: &Path) -> Result<(), ProxyError> {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent).map_err(|source| ProxyError::SocketBind {
                path: path.to_path_buf(),
                source,
            })?;
        }
        let _ = std::fs::remove_file(path);
        let listener =
            tokio::net::UnixListener::bind(path).map_err(|source| ProxyError::SocketBind {
                path: path.to_path_buf(),
                source,
            })?;
        let state = Arc::clone(&self.state);
        let digest = self.digest;
        self.socket_task = Some(tokio::spawn(async move {
            loop {
                match listener.accept().await {
                    Ok((stream, _)) => {
                        let conn_state = Arc::clone(&state);
                        tokio::spawn(handle_task_connection(conn_state, digest, stream));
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
async fn handle_task_connection(
    state: Arc<ProxyState>,
    digest: [u8; 32],
    stream: tokio::net::UnixStream,
) {
    let io = hyper_util::rt::TokioIo::new(stream);
    let service = hyper::service::service_fn(move |req: Request<hyper::body::Incoming>| {
        let conn_state = Arc::clone(&state);
        async move {
            let req = req.map(axum::body::Body::new);
            Ok::<Response<Body>, std::convert::Infallible>(
                process_request(conn_state, Some(digest), req).await,
            )
        }
    });
    if let Err(err) = hyper::server::conn::http1::Builder::new()
        .serve_connection(io, service)
        .with_upgrades()
        .await
    {
        tracing::debug!(error = %err, "task proxy socket connection closed");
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

fn extract_token(headers: &HeaderMap) -> Option<String> {
    for name in ["authorization", "proxy-authorization"] {
        if let Some(v) = headers.get(name).and_then(|v| v.to_str().ok()) {
            let t = v.strip_prefix("Bearer ").unwrap_or(v).trim();
            if !t.is_empty() {
                return Some(t.to_owned());
            }
        }
    }
    for name in ["x-api-key", "x-goog-api-key", "api-key"] {
        if let Some(v) = headers.get(name).and_then(|v| v.to_str().ok())
            && !v.trim().is_empty()
        {
            return Some(v.trim().to_owned());
        }
    }
    None
}

/// Clones the live grant for `digest` out of the map under a short lock
/// (never held across an `.await`); expired grants are reaped. Digest
/// comparison is constant-time (`subtle`) over the whole map so lookup
/// timing does not reveal a stored digest prefix.
fn lookup_grant(state: &ProxyState, digest: &[u8; 32]) -> Result<Grant, Response<Body>> {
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
        Some((stored, _)) => {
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

pub(crate) fn authenticate(
    state: &ProxyState,
    preauth: Option<[u8; 32]>,
    headers: &HeaderMap,
) -> Result<Grant, Response<Body>> {
    let digest = match preauth {
        Some(digest) => digest,
        None => {
            let Some(token) = extract_token(headers) else {
                return Err(error_response(
                    StatusCode::UNAUTHORIZED,
                    "missing proxy token",
                ));
            };
            token_digest(&token)
        }
    };
    lookup_grant(state, &digest)
}
