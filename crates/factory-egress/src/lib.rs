//! Single `reqwest` adapter for the egress policy in `factory_core::egress`.
//!
//! Every pinned outbound HTTP client in the workspace (MCP OAuth in
//! `factory-api`, MCP upstreams in `factory-harness`) resolves through
//! [`PinnedEgressResolver`], so the classification in
//! `factory_core::egress` is the only address policy and the address that
//! was validated is the address that gets dialed (no DNS rebinding window).
//! All of them are built by [`outbound_client`], which disables redirect
//! following by construction.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};

use factory_core::egress::AddressScope;

pub mod github;

/// Test DNS pins shared between a resolver and its client: literal
/// `(host, port)` keys stand in for public endpoints. The port is ignored
/// by the resolver (reqwest supplies it from the URL); clients use it to
/// recognise pinned hosts. Only constructed under `test-support`.
pub type SharedOverrides = Arc<Mutex<HashMap<(String, u16), SocketAddr>>>;

/// `reqwest::dns::Resolve` pinning connections to addresses validated by
/// `factory_core::egress::resolve_validated_addrs` (SSRF / DNS-rebinding).
/// It never learns the port, so the caller picks `scope` from the request
/// URL (`EgressNetworkPolicy::scope_for_url`) and checks IP literals there;
/// the resolver is only reached for DNS names.
/// Production construction carries no overrides.
#[derive(Debug)]
pub struct PinnedEgressResolver {
    scope: AddressScope,
    #[cfg(any(test, feature = "test-support"))]
    overrides: Option<SharedOverrides>,
}

impl PinnedEgressResolver {
    #[must_use]
    pub fn new(scope: AddressScope) -> Self {
        Self {
            scope,
            #[cfg(any(test, feature = "test-support"))]
            overrides: None,
        }
    }

    /// Exact-host pins for integration tests (test-only opt-in).
    #[cfg(any(test, feature = "test-support"))]
    #[must_use]
    pub fn with_test_overrides(
        scope: AddressScope,
        overrides: HashMap<(String, u16), SocketAddr>,
    ) -> Self {
        Self::with_shared_overrides(scope, Arc::new(Mutex::new(overrides)))
    }

    #[cfg(any(test, feature = "test-support"))]
    #[must_use]
    pub fn with_shared_overrides(scope: AddressScope, overrides: SharedOverrides) -> Self {
        Self {
            scope,
            overrides: Some(overrides),
        }
    }
}

/// Timeouts for an outbound [`reqwest::Client`]. Every field is explicit so
/// a caller cannot silently inherit a total timeout that would cut off a
/// streaming response (the MCP proxy sets only a read timeout instead).
#[derive(Debug, Clone, Copy)]
pub struct ClientTimeouts {
    /// Time to establish a connection.
    pub connect: std::time::Duration,
    /// Total request timeout; `None` for streaming calls bounded elsewhere.
    pub total: Option<std::time::Duration>,
    /// Idle/read timeout between body chunks; `None` when unused.
    pub read: Option<std::time::Duration>,
}

/// The one outbound-client constructor for the workspace: redirect
/// following is disabled by construction (a followed redirect would leave
/// the egress scope the URL was validated against). Callers add only their
/// own resolver, proxy, or user-agent choices on the returned builder.
pub fn outbound_client(timeouts: &ClientTimeouts) -> reqwest::ClientBuilder {
    let mut builder = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .connect_timeout(timeouts.connect);
    if let Some(total) = timeouts.total {
        builder = builder.timeout(total);
    }
    if let Some(read) = timeouts.read {
        builder = builder.read_timeout(read);
    }
    builder
}

/// Failure to read a response body up to its byte cap. Callers map this
/// onto their own error types so the cap logic stays identical in one place.
#[derive(Debug)]
pub enum BodyReadError {
    /// The body exceeded the cap, including when `Content-Length` declared so.
    TooLarge,
    /// The transport failed while reading the body.
    Failed(reqwest::Error),
}

impl std::fmt::Display for BodyReadError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::TooLarge => f.write_str("response body too large"),
            Self::Failed(e) => write!(f, "response read failed: {e}"),
        }
    }
}

impl std::error::Error for BodyReadError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Failed(e) => Some(e),
            Self::TooLarge => None,
        }
    }
}

/// Reads a `reqwest` response body, refusing bodies over `max_bytes`.
/// The `Content-Length` pre-check rejects declared-oversize bodies without
/// reading them; the saturating running total catches lying or absent ones.
///
/// # Errors
///
/// Returns [`BodyReadError::TooLarge`] when the body exceeds `max_bytes`
/// and [`BodyReadError::Failed`] on transport failure.
pub async fn read_body_capped(
    mut response: reqwest::Response,
    max_bytes: usize,
) -> Result<Vec<u8>, BodyReadError> {
    if let Some(declared) = response.content_length()
        && usize::try_from(declared).is_ok_and(|n| n > max_bytes)
    {
        return Err(BodyReadError::TooLarge);
    }
    let mut buf = Vec::new();
    while let Some(chunk) = response.chunk().await.map_err(BodyReadError::Failed)? {
        if buf.len().saturating_add(chunk.len()) > max_bytes {
            return Err(BodyReadError::TooLarge);
        }
        buf.extend_from_slice(&chunk);
    }
    Ok(buf)
}

impl reqwest::dns::Resolve for PinnedEgressResolver {
    fn resolve(&self, name: reqwest::dns::Name) -> reqwest::dns::Resolving {
        let host = name.as_str().to_owned();
        let scope = self.scope;
        #[cfg(any(test, feature = "test-support"))]
        let overrides = self.overrides.clone();
        Box::pin(async move {
            #[cfg(any(test, feature = "test-support"))]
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
            // Keep the typed error: callers walk the reqwest source chain
            // to tell a policy refusal (`Blocked`) from a dial failure.
            let addrs = factory_core::egress::resolve_validated_addrs(scope, &host, 0)
                .await
                .map_err(Box::<dyn std::error::Error + Send + Sync>::from)?;
            Ok(Box::new(addrs.into_iter()) as reqwest::dns::Addrs)
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use factory_core::egress::test_support::{ALWAYS_BLOCKED_IPS, PRIVATE_IPS, PUBLIC_IPS};

    async fn resolved(scope: AddressScope, ip: &str) -> Result<Vec<SocketAddr>, String> {
        let name: reqwest::dns::Name = ip.parse().map_err(|e| format!("{e}"))?;
        reqwest::dns::Resolve::resolve(&PinnedEgressResolver::new(scope), name)
            .await
            .map(std::iter::Iterator::collect)
            .map_err(|e| e.to_string())
    }

    /// The one address table every outbound entry point is checked against
    /// (see `factory_core::egress::test_support`): the shared adapter must
    /// refuse always-blocked addresses in every scope, refuse private
    /// addresses in the public scope, and dial public literals unchanged.
    #[tokio::test]
    async fn shared_address_table_drives_the_pinned_resolver() {
        for ip in ALWAYS_BLOCKED_IPS {
            for scope in [AddressScope::Public, AddressScope::PrivateAllowed] {
                assert!(resolved(scope, ip).await.is_err(), "{ip} in {scope:?}");
            }
        }
        for ip in PRIVATE_IPS {
            assert!(resolved(AddressScope::Public, ip).await.is_err(), "{ip}");
            assert!(
                resolved(AddressScope::PrivateAllowed, ip).await.is_ok(),
                "{ip}"
            );
        }
        for ip in PUBLIC_IPS {
            for scope in [AddressScope::Public, AddressScope::PrivateAllowed] {
                let addrs = resolved(scope, ip).await.unwrap();
                assert_eq!(addrs.len(), 1, "{ip}");
                assert_eq!(
                    addrs[0].ip(),
                    ip.parse::<std::net::IpAddr>().unwrap(),
                    "{ip}"
                );
            }
        }
    }

    /// Every client built through [`outbound_client`] must refuse redirects:
    /// a followed redirect would leave the egress scope the URL was
    /// validated against. The server answers 302; the client must surface
    /// it instead of following.
    #[tokio::test]
    async fn outbound_client_does_not_follow_redirects() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut buf = [0u8; 1024];
            let n = socket.read(&mut buf).await.unwrap();
            assert!(n > 0);
            socket
                .write_all(
                    b"HTTP/1.1 302 Found\r\nlocation: /elsewhere\r\ncontent-length: 0\r\n\r\n",
                )
                .await
                .unwrap();
        });

        let client = outbound_client(&ClientTimeouts {
            connect: std::time::Duration::from_secs(5),
            total: Some(std::time::Duration::from_secs(10)),
            read: None,
        })
        .no_proxy()
        .build()
        .unwrap();
        let resp = client.get(format!("http://{addr}/")).send().await.unwrap();
        assert_eq!(resp.status(), reqwest::StatusCode::FOUND);
        server.await.unwrap();
    }
}
