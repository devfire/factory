use axum::body::Body;
use axum::http::{Request, Response, StatusCode};
use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use super::grant::{ConnectionPermitSlot, grant_for};
use super::server::error_response;
use super::usage::try_increment_below;
use super::{ProxyError, ProxyState};

pub(crate) type SharedOverrides = Arc<Mutex<HashMap<(String, u16), SocketAddr>>>;

use factory_core::egress::AddressScope;
pub use factory_core::egress::{EgressHost, EgressNetworkPolicy};

/// Parses a comma-separated egress allowlist (`host[:port]` entries).
/// # Errors
/// Returns `ProxyError::InvalidEgress` if any entry fails to parse.
pub fn parse_egress_allowlist(csv: &str) -> Result<Vec<EgressHost>, ProxyError> {
    factory_core::egress::parse_egress_allowlist(csv).map_err(|e| ProxyError::InvalidEgress(e.0))
}

/// `reqwest::dns::Resolve` pinning connections to addresses validated by
/// `factory_core::egress::resolve_validated_addrs` (SSRF / DNS-rebinding).
/// It never learns the port, so the caller picks `scope` from the request URL
/// (`EgressNetworkPolicy::scope_for_url`).
/// Production construction carries no overrides.
#[derive(Debug)]
pub struct PinnedEgressResolver {
    scope: AddressScope,
    overrides: Option<SharedOverrides>,
}

impl PinnedEgressResolver {
    #[must_use]
    pub fn new(scope: AddressScope) -> Self {
        Self {
            scope,
            overrides: None,
        }
    }

    /// Exact-host pins for integration tests (dev-only opt-in feature).
    #[cfg(feature = "test-support")]
    #[must_use]
    pub fn with_test_overrides(
        scope: AddressScope,
        overrides: HashMap<(String, u16), SocketAddr>,
    ) -> Self {
        Self {
            scope,
            overrides: Some(Arc::new(Mutex::new(overrides))),
        }
    }

    #[cfg(any(test, feature = "test-support"))]
    pub(crate) fn with_shared_overrides(scope: AddressScope, overrides: SharedOverrides) -> Self {
        Self {
            scope,
            overrides: Some(overrides),
        }
    }
}

impl reqwest::dns::Resolve for PinnedEgressResolver {
    fn resolve(&self, name: reqwest::dns::Name) -> reqwest::dns::Resolving {
        let host = name.as_str().to_owned();
        let scope = self.scope;
        let overrides = self.overrides.clone();
        Box::pin(async move {
            if let Some(map) = &overrides {
                let guard = map
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                let pinned: Vec<SocketAddr> = guard
                    .iter()
                    .filter(|((h, _), _)| h.eq_ignore_ascii_case(&host))
                    .map(|(_, a)| *a)
                    .collect();
                if !pinned.is_empty() {
                    return Ok(Box::new(pinned.into_iter()) as reqwest::dns::Addrs);
                }
            }
            // Port 0: reqwest fills in the port from the URL.
            let addrs = factory_core::egress::resolve_validated_addrs(scope, &host, 0)
                .await
                .map_err(|e| Box::<dyn std::error::Error + Send + Sync>::from(e.to_string()))?;
            Ok(Box::new(addrs.into_iter()) as reqwest::dns::Addrs)
        })
    }
}

// Cohesive CONNECT validation/resolution/tunnel sequence; splitting it would scatter the validated target across helpers.
#[allow(clippy::too_many_lines)]
pub(crate) async fn handle_connect(
    state: Arc<ProxyState>,
    digest: [u8; 32],
    req: Request<Body>,
    permit_slot: Option<ConnectionPermitSlot>,
) -> Response<Body> {
    if req.uri().scheme().is_some() {
        return error_response(
            StatusCode::BAD_REQUEST,
            "CONNECT requires an authority-form target",
        );
    }
    let Some(authority) = req.uri().authority().cloned() else {
        return error_response(StatusCode::BAD_REQUEST, "CONNECT requires an authority");
    };
    let grant = match grant_for(&state, &digest) {
        Ok(g) => g,
        Err(resp) => return resp,
    };
    // CONNECT counts against `max_requests` like provider requests;
    // previously it bypassed the cap entirely. Reserve atomically below the
    // limit so rejected requests never inflate `requests` or overflow `u64::MAX`.
    if try_increment_below(&grant.usage.requests, grant.limits.max_requests).is_err() {
        return error_response(
            StatusCode::TOO_MANY_REQUESTS,
            "request limit exceeded for this task",
        );
    }
    // `Authority::host` keeps the brackets on IPv6 literals; strip them so
    // allowlist matching and resolution see the bare address.
    let host = authority
        .host()
        .strip_prefix('[')
        .and_then(|h| h.strip_suffix(']'))
        .unwrap_or_else(|| authority.host());
    let port = authority.port_u16().unwrap_or(443);
    if !grant.egress_hosts.iter().any(|e| e.matches(host, port)) {
        tracing::warn!(
            task = %grant.task_label,
            egress_host = host,
            egress_port = port,
            "credential proxy refused non-allowlisted CONNECT"
        );
        return error_response(StatusCode::FORBIDDEN, "egress host not allowlisted");
    }
    // Tunnel slot is acquired after a successful dial (below): the
    // carrying connection already holds a slot during resolve/dial, so
    // no extra slot is needed until the tunnel actually lives. See the
    // handoff there.
    // SSRF / DNS-rebinding gate: resolve once, refuse every non-public
    // address, and dial the validated SocketAddr below — never re-resolve
    // the hostname, so the address checked is the address connected to.
    let addrs = match validated_addrs(&state, host, port).await {
        Ok(addrs) => addrs,
        Err(ResolveFailure::Blocked) => {
            tracing::warn!(
                task = %grant.task_label,
                egress_host = host,
                egress_port = port,
                "credential proxy refused CONNECT resolving to a non-public address"
            );
            return error_response(
                StatusCode::FORBIDDEN,
                "egress host resolves to a non-public address",
            );
        }
        Err(ResolveFailure::Lookup) => {
            return error_response(StatusCode::BAD_GATEWAY, "egress host lookup failed");
        }
    };
    let mut upstream = None;
    for addr in &addrs {
        // Per-candidate TCP timeout (10s): a black-holed address must not
        // park the CONNECT handler (and its connection slot) indefinitely.
        match tokio::time::timeout(
            Duration::from_secs(10),
            tokio::net::TcpStream::connect(addr),
        )
        .await
        {
            Ok(Ok(stream)) => {
                upstream = Some((stream, *addr));
                break;
            }
            Ok(Err(err)) => {
                tracing::debug!(
                    task = %grant.task_label,
                    egress_addr = %addr,
                    error = %err,
                    "credential proxy CONNECT candidate failed"
                );
            }
            Err(_) => {
                tracing::debug!(
                    task = %grant.task_label,
                    egress_addr = %addr,
                    "credential proxy CONNECT candidate timed out"
                );
            }
        }
    }
    let Some((mut upstream, dialed)) = upstream else {
        tracing::warn!(
            task = %grant.task_label,
            egress_host = host,
            egress_port = port,
            "credential proxy CONNECT upstream failed"
        );
        return error_response(StatusCode::BAD_GATEWAY, "egress connect failed");
    };
    tracing::info!(
        task = %grant.task_label,
        egress_host = host,
        egress_port = port,
        egress_addr = %dialed,
        "credential proxy CONNECT tunnel opened"
    );
    // Permit handoff (see earlier note): reuse the carrying connection's
    // slot so `max_connections == 1` can tunnel; the tunnel task holds it
    // for its whole life. Direct callers without a connection acquire a
    // fresh slot (refused tunnels above cost no slot, but a successful
    // dial with no slot available must close the upstream just dialed).
    let handed_off = permit_slot
        .as_ref()
        .and_then(|slot| slot.lock().ok())
        .and_then(|mut guard| guard.take());
    let tunnel_permit = if let Some(permit) = handed_off {
        permit
    } else {
        let Ok(permit) = Arc::clone(&grant.usage.connection_slots).try_acquire_owned() else {
            return error_response(
                StatusCode::TOO_MANY_REQUESTS,
                "connection limit exceeded for this task",
            );
        };
        permit
    };
    let cancel = grant.usage.cancel.clone();
    tokio::spawn(async move {
        let _tunnel_permit = tunnel_permit;
        // The upgrade wait is cancellable too: revoking the grant while
        // the client stalls the upgrade must not park this task (and its
        // upstream FD) forever.
        let upgraded = tokio::select! {
            () = cancel.cancelled() => return,
            upgraded = hyper::upgrade::on(req) => upgraded,
        };
        match upgraded {
            Ok(upgraded) => {
                let mut client = hyper_util::rt::TokioIo::new(upgraded);
                tokio::select! {
                    () = cancel.cancelled() => {}
                    _ = tokio::io::copy_bidirectional(&mut client, &mut upstream) => {}
                }
            }
            Err(err) => {
                tracing::debug!(error = %err, "CONNECT upgrade failed");
            }
        }
    });
    Response::new(Body::empty())
}

enum ResolveFailure {
    /// Every resolved address is non-public (or none resolved).
    Blocked,
    /// DNS itself failed.
    Lookup,
}

/// Resolves via `factory_core::egress::resolve_validated_addrs` (public
/// scope: private/loopback/metadata all blocked). Test dial seam first.
async fn validated_addrs(
    state: &ProxyState,
    host: &str,
    port: u16,
) -> Result<Vec<SocketAddr>, ResolveFailure> {
    #[cfg(test)]
    {
        let map = state
            .test_egress_dial
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(addr) = map.get(&(host.to_ascii_lowercase(), port)) {
            return Ok(vec![*addr]);
        }
    }
    #[cfg(not(test))]
    let _ = state;
    factory_core::egress::resolve_validated_addrs(AddressScope::Public, host, port)
        .await
        .map_err(|e| match e {
            factory_core::egress::EgressResolveError::Blocked => ResolveFailure::Blocked,
            // `EgressResolveError` is `#[non_exhaustive]`: `Dns`/`Timeout`/
            // `InvalidHost` and any future variants are lookup failures,
            // hence the trailing wildcard alongside the known variants.
            factory_core::egress::EgressResolveError::Dns(_)
            | factory_core::egress::EgressResolveError::Timeout
            | factory_core::egress::EgressResolveError::InvalidHost
            | _ => ResolveFailure::Lookup,
        })
}
