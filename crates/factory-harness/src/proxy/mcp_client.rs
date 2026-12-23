//! MCP upstream HTTP client: every request passes the egress policy.

use std::sync::Arc;
use std::time::Duration;

use factory_core::egress::{EgressNetworkPolicy, EgressResolveError};
use url::Url;

use super::egress::{PinnedEgressResolver, SharedOverrides};

/// Pinned client for MCP upstreams (preflight and proxy share it). The inner
/// `reqwest::Client` stays private so no caller can skip the IP-literal check.
#[derive(Debug)]
pub struct McpHttpClient {
    http: reqwest::Client,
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
        #[cfg(any(test, feature = "test-support"))]
        let resolver =
            PinnedEgressResolver::with_shared_overrides(policy.clone(), Arc::clone(overrides));
        #[cfg(not(any(test, feature = "test-support")))]
        let resolver = PinnedEgressResolver::new(policy.clone());
        let http = reqwest::Client::builder()
            .dns_resolver(Arc::new(resolver))
            .redirect(reqwest::redirect::Policy::none())
            .no_proxy()
            .connect_timeout(Duration::from_secs(10))
            .build()?;
        Ok(Self {
            http,
            policy,
            #[cfg(any(test, feature = "test-support"))]
            overrides: Arc::clone(overrides),
        })
    }

    /// Starts a request to `url`, refusing blocked IP literals before connect.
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
                return Ok(self.http.request(method, url));
            }
        }
        self.policy.check_ip_literal(&url)?;
        Ok(self.http.request(method, url))
    }
}
