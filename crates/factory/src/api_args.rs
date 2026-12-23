//! Control-plane API location shared by the HTTP client subcommands.

use clap::Args;

pub(crate) const DEFAULT_API_URL: &str = "http://127.0.0.1:8080";

#[derive(Debug, Args)]
pub(crate) struct ApiClientArgs {
    /// Control-plane HTTP API base URL. Overrides `FACTORY_API_URL`;
    /// resolved explicitly in `resolved_api_url` (not via clap `env=`,
    /// whose handling for args flattened onto parent commands such as
    /// `workflow` proved build-dependent — env was silently ignored).
    #[arg(long)]
    pub api_url: Option<String>,
    // Session token is loaded from the device-flow credentials file; see
    // `factory login` (no api-key flag or env var anymore).
}

impl ApiClientArgs {
    /// Effective API base URL: `--api-url` flag, then `FACTORY_API_URL`,
    /// then [`DEFAULT_API_URL`]. Empty/blank values count as unset.
    pub(crate) fn resolved_api_url(&self) -> String {
        resolve_api_url(
            self.api_url.as_deref(),
            std::env::var("FACTORY_API_URL").ok().as_deref(),
        )
    }
}

/// Pure precedence for [`ApiClientArgs::resolved_api_url`]: flag > env >
/// default, ignoring blank values.
fn resolve_api_url(flag: Option<&str>, env: Option<&str>) -> String {
    for candidate in [flag, env] {
        if let Some(value) = candidate.map(str::trim).filter(|v| !v.is_empty()) {
            return value.to_owned();
        }
    }
    DEFAULT_API_URL.to_owned()
}

#[cfg(test)]
mod tests {
    use super::{DEFAULT_API_URL, resolve_api_url};

    #[test]
    fn api_url_precedence_flag_then_env_then_default() {
        // Regression: `FACTORY_API_URL` was silently ignored (clap `env=`
        // on parent-flattened args), so `factory workflow …` hit the
        // default 127.0.0.1:8080 on a dev server bound elsewhere.
        assert_eq!(
            resolve_api_url(None, Some("http://localhost:8888")),
            "http://localhost:8888"
        );
        assert_eq!(
            resolve_api_url(Some("http://localhost:9999"), Some("http://localhost:8888")),
            "http://localhost:9999"
        );
        assert_eq!(resolve_api_url(None, None), DEFAULT_API_URL);
        assert_eq!(
            resolve_api_url(Some("  "), Some("http://localhost:8888")),
            "http://localhost:8888"
        );
        assert_eq!(resolve_api_url(None, Some("")), DEFAULT_API_URL);
    }
}
