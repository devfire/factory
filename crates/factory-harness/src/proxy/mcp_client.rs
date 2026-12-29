//! MCP upstream HTTP client: every request passes the egress policy.

use std::sync::Arc;
use std::time::Duration;

use factory_core::egress::{AddressScope, EgressNetworkPolicy, EgressResolveError};
use url::Url;

use super::egress::{PinnedEgressResolver, SharedOverrides};

/// Pinned client for MCP upstreams (preflight and proxy share it). The inner
/// `reqwest::Client`s stay private so no caller can skip the URL check.
#[derive(Debug)]
pub struct McpHttpClient {
    /// Resolves to public addresses only.
    public_http: reqwest::Client,
    /// May resolve to private addresses; only for allowlisted `host:port`s.
    private_http: reqwest::Client,
    policy: EgressNetworkPolicy,
    /// Test pins: literal hosts listed here stand in for public upstreams.
    #[cfg(any(test, feature = "test-support"))]
    overrides: SharedOverrides,
}

impl McpHttpClient {
    /// No redirects and no environment proxy, either of which would bypass
    /// the policy. `overrides` is ignored in production builds.
    pub(crate) fn new(
        policy: EgressNetworkPolicy,
        #[cfg_attr(not(any(test, feature = "test-support")), allow(unused_variables))]
        overrides: &SharedOverrides,
    ) -> Result<Self, reqwest::Error> {
        let http = |scope: AddressScope| {
            #[cfg(any(test, feature = "test-support"))]
            let resolver =
                PinnedEgressResolver::with_shared_overrides(scope, Arc::clone(overrides));
            #[cfg(not(any(test, feature = "test-support")))]
            let resolver = PinnedEgressResolver::new(scope);
            factory_egress::outbound_client(&factory_egress::ClientTimeouts {
                    connect: Duration::from_secs(10),
                    total: None,
                    read: None,
                })
                .dns_resolver(Arc::new(resolver))
                .no_proxy()
                .build()
        };
        Ok(Self {
            public_http: http(AddressScope::Public)?,
            private_http: http(AddressScope::PrivateAllowed)?,
            policy,
            #[cfg(any(test, feature = "test-support"))]
            overrides: Arc::clone(overrides),
        })
    }

    /// Starts a request to `url`. Refuses blocked IP literals here; host names
    /// may resolve to private addresses only if allowlisted for the URL's port.
    pub(crate) fn request(
        &self,
        method: reqwest::Method,
        url: Url,
    ) -> Result<reqwest::RequestBuilder, EgressResolveError> {
        #[cfg(any(test, feature = "test-support"))]
        {
            let pinned = self
                .overrides
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .keys()
                .any(|(host, _)| url.host_str() == Some(host.as_str()));
            if pinned {
                return Ok(self.public_http.request(method, url));
            }
        }
        let http = match self.policy.scope_for_url(&url)? {
            AddressScope::Public => &self.public_http,
            AddressScope::PrivateAllowed => &self.private_http,
        };
        Ok(http.request(method, url))
    }
}
