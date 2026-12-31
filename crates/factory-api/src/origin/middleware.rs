//! Axum extractors and middleware enforcing [`OriginPolicy`].

use std::convert::Infallible;
use std::net::{IpAddr, SocketAddr};

use axum::extract::{ConnectInfo, FromRequestParts, Request, State};
use axum::http::request::Parts;
use axum::http::{HeaderValue, Method, StatusCode, header};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};

use super::OriginPolicy;
use crate::error::ApiError;

/// TCP peer of the request, when the server was built with connect info.
pub fn peer_ip(req: &Request) -> Option<IpAddr> {
    req.extensions()
        .get::<ConnectInfo<SocketAddr>>()
        .map(|info| info.0.ip())
}

/// Optional `ConnectInfo` extractor: `Option<ConnectInfo<_>>` is not itself
/// an extractor (its rejection is not infallible), so handlers that need the
/// TCP peer take this instead. Missing connect info (in-process tests)
/// yields `None`, which [`OriginPolicy`] always treats as untrusted.
#[derive(Clone, Copy)]
pub struct MaybeConnectInfo(pub Option<SocketAddr>);

impl<S> FromRequestParts<S> for MaybeConnectInfo
where
    S: Send + Sync,
{
    type Rejection = Infallible;

    async fn from_request_parts(parts: &mut Parts, _state: &S) -> Result<Self, Self::Rejection> {
        // The trait signature requires an async fn (RPITIT future); this
        // extractor itself has nothing to await.
        async move {
            Ok(Self(
                parts
                    .extensions
                    .get::<ConnectInfo<SocketAddr>>()
                    .map(|info| info.0),
            ))
        }
        .await
    }
}

/// TCP peer carried by a [`MaybeConnectInfo`] extractor.
#[must_use]
pub fn connect_peer(peer: MaybeConnectInfo) -> Option<IpAddr> {
    peer.0.map(|addr| addr.ip())
}

/// Browser entry points of the sign-in/device journey, canonicalized by
/// [`canonical_loopback_redirect`]. The GitHub callback itself is excluded:
/// it must serve whichever host GitHub was registered with.
const CANONICALIZED_PATHS: [&str; 3] = ["/auth/device", "/auth/github", "/ui/login"];

/// Redirects `localhost`-alias requests for the auth entry points to
/// `127.0.0.1` (see `OriginPolicy::canonical_loopback_location`).
pub async fn canonical_loopback_redirect(
    State(policy): State<OriginPolicy>,
    req: Request,
    next: Next,
) -> Response {
    if matches!(req.method(), &Method::GET | &Method::HEAD)
        && CANONICALIZED_PATHS.contains(&req.uri().path())
        && let Some(path_and_query) = req
            .uri()
            .path_and_query()
            .map(axum::http::uri::PathAndQuery::as_str)
        && let Some(location) =
            policy.canonical_loopback_location(req.headers(), peer_ip(&req), path_and_query)
        && let Ok(location) = HeaderValue::from_str(&location)
    {
        return (StatusCode::SEE_OTHER, [(header::LOCATION, location)]).into_response();
    }
    next.run(req).await
}

/// Applies [`OriginPolicy::same_origin`] to every non-GET/HEAD request,
/// logging refusals. Shared by every transport that guards posts.
pub fn admits_post(policy: &OriginPolicy, req: &mut Request) -> bool {
    if matches!(req.method(), &Method::GET | &Method::HEAD) {
        return true;
    }
    // Proxies speaking origin-form may omit `Host` and carry the authority
    // only in the request URI; restore it for the check.
    if req.headers().get(header::HOST).is_none()
        && let Some(authority) = req.uri().authority().map(|a| a.as_str().to_owned())
        && let Ok(host) = HeaderValue::from_str(&authority)
    {
        req.headers_mut().insert(header::HOST, host);
    }
    if policy.same_origin(req.headers(), peer_ip(req)) {
        return true;
    }
    let headers = req.headers();
    tracing::warn!(
        method = %req.method(),
        path = %req.uri().path(),
        origin = ?headers.get(header::ORIGIN),
        referer = ?headers.get(header::REFERER),
        host = ?headers.get(header::HOST),
        forwarded_host = ?headers.get("x-forwarded-host"),
        forwarded_port = ?headers.get("x-forwarded-port"),
        forwarded = ?headers.get("forwarded"),
        "rejecting cross-origin state-changing request"
    );
    false
}

/// Middleware form of [`admits_post`] for the browser routes.
pub async fn reject_cross_origin_post(
    State(policy): State<OriginPolicy>,
    mut req: Request,
    next: Next,
) -> Response {
    if !admits_post(&policy, &mut req) {
        return ApiError::forbidden("cross-origin request rejected").into_response();
    }
    next.run(req).await
}
