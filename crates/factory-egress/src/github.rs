//! GitHub OAuth authorize-url and code-exchange helpers shared by the
//! identity provider (`factory-api`) and the forge adapter
//! (`factory-harness`). Both flows exchange `code` + PKCE verifier for an
//! access token at `{origin}/login/oauth/access_token` and differ only in
//! the origin (github.com vs a GHES host) and their error types.

use secrecy::{ExposeSecret, SecretString};

/// Why a GitHub code exchange failed.
#[derive(Debug)]
pub enum GithubExchangeError {
    /// GitHub refused: non-success status, a 200 body claiming an OAuth
    /// error, or no usable `access_token`.
    Refused,
    /// The request never completed.
    Transport(reqwest::Error),
    /// The response body exceeded the caller byte cap.
    TooLarge,
    /// The response body was not valid JSON.
    InvalidResponse,
}

impl std::fmt::Display for GithubExchangeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Refused => f.write_str("GitHub refused the code exchange"),
            Self::Transport(e) => write!(f, "GitHub code exchange transport error: {e}"),
            Self::TooLarge => f.write_str("GitHub code exchange response too large"),
            Self::InvalidResponse => f.write_str("GitHub code exchange response was not JSON"),
        }
    }
}

impl std::error::Error for GithubExchangeError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Transport(e) => Some(e),
            Self::Refused | Self::TooLarge | Self::InvalidResponse => None,
        }
    }
}

/// Builds the OAuth authorize URL. `client_id` and `scope` are optional
/// because the forge adapter may not have an OAuth client configured and
/// the identity provider is the only caller that asks for scopes.
///
/// # Panics
///
/// Panics if `web_origin` does not form a URL; callers pass a compile-time
/// constant or a validated bare host.
#[must_use]
pub fn authorize_url(
    web_origin: &str,
    client_id: Option<&str>,
    scope: Option<&str>,
    state: &str,
    code_challenge: &str,
) -> url::Url {
    // The origin is a compile-time constant (api) or a validated bare host
    // (harness), so this parses.
    #[allow(clippy::expect_used)]
    let mut url = url::Url::parse(&format!("{web_origin}/login/oauth/authorize"))
        .expect("validated web origin forms a URL");
    {
        let mut pairs = url.query_pairs_mut();
        if let Some(client_id) = client_id {
            pairs.append_pair("client_id", client_id);
        }
        if let Some(scope) = scope {
            pairs.append_pair("scope", scope);
        }
        pairs
            .append_pair("state", state)
            .append_pair("code_challenge", code_challenge)
            .append_pair("code_challenge_method", "S256");
    }
    url
}

/// Exchanges an authorization code for an access token: POSTs the form,
/// reads the body via the shared capped reader, and extracts the token.
/// GitHub reports OAuth errors in a 200 JSON body, so a body without a
/// non-empty `access_token` is a refusal, not a transport failure.
///
/// # Errors
///
/// Returns [`GithubExchangeError`] on any failure; callers map variants
/// onto their own error types.
pub async fn exchange_code(
    client: &reqwest::Client,
    token_url: &str,
    client_id: &str,
    client_secret: &SecretString,
    code: &str,
    code_verifier: &str,
    max_response_bytes: usize,
) -> Result<SecretString, GithubExchangeError> {
    let form = [
        ("client_id", client_id),
        ("client_secret", client_secret.expose_secret()),
        ("code", code),
        ("code_verifier", code_verifier),
    ];
    let response = client
        .post(token_url)
        .header("Accept", "application/json")
        .form(&form)
        .send()
        .await
        .map_err(GithubExchangeError::Transport)?;
    if !response.status().is_success() {
        return Err(GithubExchangeError::Refused);
    }
    let bytes = crate::read_body_capped(response, max_response_bytes)
        .await
        .map_err(|e| match e {
            crate::BodyReadError::TooLarge => GithubExchangeError::TooLarge,
            crate::BodyReadError::Failed(e) => GithubExchangeError::Transport(e),
        })?;
    let body: serde_json::Value =
        serde_json::from_slice(&bytes).map_err(|_| GithubExchangeError::InvalidResponse)?;
    let token = body
        .get("access_token")
        .and_then(serde_json::Value::as_str)
        .filter(|token| !token.is_empty());
    let token = token.ok_or_else(|| {
        // Only GitHub's error code: the rest of the body is not ours to log.
        let code = body.get("error").and_then(serde_json::Value::as_str);
        tracing::warn!(
            github_error = code.unwrap_or("none"),
            "GitHub refused the code exchange"
        );
        GithubExchangeError::Refused
    })?;
    Ok(SecretString::from(token.to_owned()))
}
