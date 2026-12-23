//! Public-only RFC 7591 dynamic client registration.

use serde::{Deserialize, Serialize};
use url::Url;

use super::{McpOAuthError, McpOAuthHttpClient};

/// A dynamically registered public client. No secret exists by construction.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RegisteredMcpClient {
    pub client_id: String,
    pub token_endpoint_auth_method: String,
}

#[derive(Serialize)]
struct RegistrationRequest<'a> {
    client_name: &'a str,
    redirect_uris: Vec<&'a str>,
    grant_types: Vec<&'a str>,
    response_types: Vec<&'a str>,
    token_endpoint_auth_method: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    scope: Option<&'a str>,
}

#[derive(Deserialize)]
struct RegistrationResponse {
    client_id: String,
    // Missing defaults to client_secret_basic per RFC 7591 — rejected below.
    token_endpoint_auth_method: Option<String>,
    client_secret: Option<String>,
}

/// Register a public-only dynamic client.
///
/// # Errors
/// Rejects (via [`McpOAuthError::Registration`]) any response whose
/// `token_endpoint_auth_method` is not `"none"` (including missing) or that
/// carries a `client_secret`.
pub async fn register_dynamic_client(
    client: &McpOAuthHttpClient,
    registration_endpoint: &Url,
    callback_url: &str,
    scope: Option<&str>,
) -> Result<RegisteredMcpClient, McpOAuthError> {
    client.check_url(registration_endpoint)?;
    let body = RegistrationRequest {
        client_name: "Dark Software Factory",
        redirect_uris: vec![callback_url],
        grant_types: vec!["authorization_code", "refresh_token"],
        response_types: vec!["code"],
        token_endpoint_auth_method: "none",
        scope,
    };
    let resp = client.http_post_json(registration_endpoint, &body).await?;
    let (status, bytes) = resp;
    if !status.is_success() {
        return Err(McpOAuthError::Registration(format!(
            "registration endpoint returned {status}"
        )));
    }
    let parsed: RegistrationResponse = serde_json::from_slice(&bytes)
        .map_err(|e| McpOAuthError::Registration(format!("invalid registration response: {e}")))?;
    if parsed.client_secret.is_some() {
        return Err(McpOAuthError::Registration(
            "dynamic registration returned a client_secret; configure an operator profile instead"
                .into(),
        ));
    }
    let method = parsed
        .token_endpoint_auth_method
        .as_deref()
        .unwrap_or("client_secret_basic");
    if method != "none" {
        return Err(McpOAuthError::Registration(format!(
            "dynamic registration returned token_endpoint_auth_method `{method}`; only public `none` clients are supported — configure an operator profile instead"
        )));
    }
    if parsed.client_id.is_empty() {
        return Err(McpOAuthError::Registration(
            "registration response missing client_id".into(),
        ));
    }
    Ok(RegisteredMcpClient {
        client_id: parsed.client_id,
        token_endpoint_auth_method: method.to_owned(),
    })
}
