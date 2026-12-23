//! `HttpMcpTokenRefresher`: worker-side refresh against the token endpoint (<=10s).

use async_trait::async_trait;
use factory_core::mcp_oauth::{
    McpRefreshError, McpRefreshedTokens, McpTokenRefreshRequest, McpTokenRefresher,
};
use secrecy::ExposeSecret;

use super::{McpOAuthHttpClient, TokenCallError, expires_at};

/// HTTP refresher; total timeout is the client's 10s (`<< 30s` DB lease).
#[derive(Debug, Clone)]
pub struct HttpMcpTokenRefresher {
    client: McpOAuthHttpClient,
}

impl HttpMcpTokenRefresher {
    #[must_use]
    pub fn new(client: McpOAuthHttpClient) -> Self {
        Self { client }
    }
}

#[async_trait]
impl McpTokenRefresher for HttpMcpTokenRefresher {
    async fn refresh(
        &self,
        req: &McpTokenRefreshRequest,
    ) -> Result<McpRefreshedTokens, McpRefreshError> {
        let refresh = req.refresh_token.expose_secret().to_owned();
        let form: Vec<(&str, &str)> = vec![
            ("grant_type", "refresh_token"),
            ("refresh_token", refresh.as_str()),
            ("client_id", req.client_id.as_str()),
            ("resource", req.resource.as_str()),
        ];
        let tok = self
            .client
            .post_token(
                req.token_endpoint.url(),
                &form,
                req.client_secret.as_ref(),
                req.token_endpoint_auth_method,
            )
            .await
            .map_err(|e| match e {
                TokenCallError::Rejected(reason) => McpRefreshError::Rejected { reason },
                TokenCallError::Transient(reason) => McpRefreshError::Transient { reason },
            })?;
        Ok(McpRefreshedTokens {
            token_expires_at: expires_at(tok.expires_in),
            access_token: tok.access_token,
            // Preserve absence: caller keeps the old refresh token when none is rotated in.
            refresh_token: tok.refresh_token,
        })
    }
}
