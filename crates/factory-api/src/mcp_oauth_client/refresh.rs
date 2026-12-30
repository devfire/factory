//! `HttpMcpTokenRefresher`: worker-side refresh against the token endpoint (<=10s).

use async_trait::async_trait;
use chrono::Utc;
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

fn refresh_form(req: &McpTokenRefreshRequest) -> Vec<(&str, &str)> {
    vec![
        ("grant_type", "refresh_token"),
        ("refresh_token", req.refresh_token.expose_secret()),
        ("client_id", &req.client_id),
        ("resource", &req.resource),
    ]
}

#[async_trait]
impl McpTokenRefresher for HttpMcpTokenRefresher {
    async fn refresh(
        &self,
        req: &McpTokenRefreshRequest,
    ) -> Result<McpRefreshedTokens, McpRefreshError> {
        let tok = self
            .client
            .post_token(
                req.token_endpoint.url(),
                &req.client_id,
                refresh_form(req),
                req.client_secret.as_ref(),
                req.token_endpoint_auth_method,
            )
            .await
            .map_err(|e| match e {
                TokenCallError::Rejected(reason) => McpRefreshError::Rejected { reason },
                TokenCallError::Transient(reason) => McpRefreshError::Transient { reason },
            })?;
        Ok(McpRefreshedTokens {
            // A refresh was just performed, so a refresh token is held by definition
            // (the old one is preserved when the response does not rotate it).
            token_expires_at: expires_at(tok.expires_in, true, Utc::now()),
            access_token: tok.access_token,
            // Preserve absence: caller keeps the old refresh token when none is rotated in.
            refresh_token: tok.refresh_token,
        })
    }
}

#[cfg(test)]
mod tests {
    use std::collections::{BTreeMap, HashMap};

    use factory_core::egress::EgressNetworkPolicy;
    use factory_core::mcp::McpEndpointUrl;
    use factory_core::mcp_oauth::TokenEndpointAuthMethod;
    use secrecy::SecretString;
    use wiremock::{Mock, MockServer, ResponseTemplate, matchers::method};

    use super::*;
    use crate::mcp_oauth_client::{
        MAX_TOKEN_LIFETIME, exchange_authorization_code, parse_token_response,
    };

    #[test]
    fn oversized_expires_in_is_capped() {
        let now = Utc::now();
        for (expires_in, lifetime) in [
            (3600, chrono::TimeDelta::hours(1)),
            (9_223_372_036_854_775_807, MAX_TOKEN_LIFETIME),
            (u64::MAX, MAX_TOKEN_LIFETIME),
        ] {
            let body = serde_json::json!({"access_token": "at", "expires_in": expires_in});
            let tok = parse_token_response(reqwest::StatusCode::OK, body.to_string().as_bytes())
                .ok()
                .unwrap();
            assert_eq!(
                expires_at(tok.expires_in, tok.refresh_token.is_some(), now),
                Some(now + lifetime)
            );
        }
    }

    #[test]
    fn missing_expires_in_with_refresh_token_gets_conservative_lifetime() {
        let now = Utc::now();
        // RFC 6749 makes `expires_in` optional: with a refresh token the
        // token must still expire somewhere, or it is handed out forever.
        assert_eq!(
            expires_at(None, true, now),
            Some(now + chrono::TimeDelta::hours(1))
        );
        // Without a refresh token there is nothing to refresh with.
        assert_eq!(expires_at(None, false, now), None);
    }

    #[test]
    fn string_expires_in_is_accepted_and_odd_types_are_absent() {
        // #307.8: a numeric-string `expires_in` must not discard a valid
        // token response; any other odd type is treated as absent.
        let body = br#"{"access_token":"at","refresh_token":"rt","expires_in":"3600"}"#;
        let tok = parse_token_response(reqwest::StatusCode::OK, body)
            .ok()
            .unwrap();
        assert_eq!(tok.expires_in, Some(3600));
        let body = br#"{"access_token":"at","expires_in":true}"#;
        let tok = parse_token_response(reqwest::StatusCode::OK, body)
            .ok()
            .unwrap();
        assert_eq!(tok.expires_in, None);
    }

    #[test]
    fn oddly_typed_scope_does_not_discard_token_response() {
        // #521: "scope": ["read"] used to fail the whole TokenWire
        // deserialization and the caller reported a false
        // 'token response missing access_token'.
        let body = br#"{"access_token":"a","refresh_token":"r","scope":["read","write"]}"#;
        let tok = parse_token_response(reqwest::StatusCode::OK, body)
            .ok()
            .unwrap();
        assert_eq!(tok.access_token.expose_secret(), "a");
        assert_eq!(tok.scope.as_deref(), Some("read write"));
        // Other oddly typed optional fields are likewise absent, not fatal.
        let body = br#"{"access_token":"a","refresh_token":42,"expires_in":{"x":1},"error":7}"#;
        let tok = parse_token_response(reqwest::StatusCode::OK, body)
            .ok()
            .unwrap();
        assert_eq!(tok.access_token.expose_secret(), "a");
        assert!(tok.refresh_token.is_none());
        assert_eq!(tok.expires_in, None);
    }

    #[test]
    fn non_object_json_token_response_is_a_parse_error() {
        let err = parse_token_response(reqwest::StatusCode::OK, br#"["not","an","object"]"#)
            .err()
            .unwrap();
        match err {
            TokenCallError::Transient(reason) => {
                assert!(reason.contains("not a JSON object"), "{reason}");
            }
            TokenCallError::Rejected(_) => panic!("expected Transient parse error"),
        }
    }

    #[test]
    fn token_error_description_is_bounded_and_control_free() {
        // #307.9: remote error text is stored in PostgreSQL; NUL would
        // reject the UPDATE and unbounded text bloats the column.
        let long = "x".repeat(1000);
        let body = serde_json::json!({"error": "invalid_grant", "error_description": format!("bad\u{0}token {long}")});
        let Err(err) = parse_token_response(
            reqwest::StatusCode::BAD_REQUEST,
            body.to_string().as_bytes(),
        ) else {
            panic!("expected rejection")
        };
        let reason = match err {
            TokenCallError::Rejected(r) => r,
            TokenCallError::Transient(_) => panic!("expected Rejected"),
        };
        assert!(!reason.chars().any(char::is_control), "{reason}");
        assert!(reason.len() <= 220, "{}", reason.len());
    }

    #[tokio::test]
    async fn client_secret_post_sends_grant_fields_with_the_secret() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .respond_with(
                ResponseTemplate::new(200).set_body_json(serde_json::json!({"access_token": "at"})),
            )
            .mount(&server)
            .await;
        let addr = *server.address();
        let client = McpOAuthHttpClient::with_test_overrides(
            EgressNetworkPolicy::default(),
            HashMap::from([((addr.ip().to_string(), addr.port()), addr)]),
        );
        let url = url::Url::parse(&server.uri()).unwrap();
        let auth_method = TokenEndpointAuthMethod::ClientSecretPost;
        let req = McpTokenRefreshRequest {
            token_endpoint: McpEndpointUrl::parse("https://example.com/token").unwrap(),
            client_id: "cid".into(),
            client_secret: Some(SecretString::from("s&h=h")),
            token_endpoint_auth_method: auth_method,
            refresh_token: SecretString::from("rt"),
            resource: "https://example.com/mcp".into(),
        };
        let secret = req.client_secret.as_ref();

        exchange_authorization_code(
            &client,
            &url,
            "code",
            "https://x/cb",
            "verifier",
            "cid",
            secret,
            auth_method,
            None,
        )
        .await
        .unwrap();
        // `refresh` only accepts https endpoints, so post its form to the mock directly.
        assert!(
            client
                .post_token(
                    &url,
                    &req.client_id,
                    refresh_form(&req),
                    secret,
                    auth_method
                )
                .await
                .is_ok()
        );

        let bodies: Vec<BTreeMap<String, String>> = server
            .received_requests()
            .await
            .unwrap()
            .iter()
            .map(|r| url::form_urlencoded::parse(&r.body).into_owned().collect())
            .collect();
        let fields = |pairs: &[(&str, &str)]| -> BTreeMap<String, String> {
            pairs
                .iter()
                .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
                .collect()
        };
        assert_eq!(
            bodies,
            [
                fields(&[
                    ("grant_type", "authorization_code"),
                    ("code", "code"),
                    ("redirect_uri", "https://x/cb"),
                    ("code_verifier", "verifier"),
                    ("client_id", "cid"),
                    ("client_secret", "s&h=h"),
                ]),
                fields(&[
                    ("grant_type", "refresh_token"),
                    ("refresh_token", "rt"),
                    ("client_id", "cid"),
                    ("resource", "https://example.com/mcp"),
                    ("client_secret", "s&h=h"),
                ]),
            ]
        );
    }
}
