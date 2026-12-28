//! Single `reqwest` adapter for the egress policy in `factory_core::egress`.
//!
//! Every pinned outbound HTTP client in the workspace (MCP OAuth in
//! `factory-api`, MCP upstreams in `factory-harness`) resolves through
//! [`PinnedEgressResolver`], so the classification in
//! `factory_core::egress` is the only address policy and the address that
//! was validated is the address that gets dialed (no DNS rebinding window).

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};

use factory_core::egress::AddressScope;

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
    #[cfg(not(any(test, feature = "test-support")))]
    #[allow(dead_code)] // cfg-symmetry placeholder; read only under test-support
    overrides: Option<std::convert::Infallible>,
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
            let addrs = factory_core::egress::resolve_validated_addrs(scope, &host, 0)
                .await
                .map_err(|e| Box::<dyn std::error::Error + Send + Sync>::from(e.to_string()))?;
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
}
