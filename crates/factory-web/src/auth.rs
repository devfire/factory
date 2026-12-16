use std::sync::Arc;

use axum::extract::{Request, State};
use axum::http::{HeaderValue, StatusCode, header};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use base64::{Engine, engine::general_purpose::STANDARD};
use factory_api::auth::ApiKeyStore;

const MAX_AUTH_HEADER_BYTES: usize = 512;

/// Authenticates UI/SSE requests via `Bearer <token>` or `Basic <base64(user:token)>`
/// using constant-time `ApiKeyStore::authenticate`. Principal always comes from the key store.
pub async fn require_ui_auth(
    State(keys): State<Arc<ApiKeyStore>>,
    mut req: Request,
    next: Next,
) -> Response {
    let token = req
        .headers()
        .get(header::AUTHORIZATION)
        .filter(|raw| raw.len() <= MAX_AUTH_HEADER_BYTES)
        .and_then(|raw| raw.to_str().ok())
        .and_then(extract_token);

    let Some(principal) = token.as_deref().and_then(|t| keys.authenticate(t)) else {
        let mut res = (StatusCode::UNAUTHORIZED, "Unauthorized").into_response();
        res.headers_mut().insert(
            header::WWW_AUTHENTICATE,
            HeaderValue::from_static("Basic realm=\"factory\""),
        );
        return res;
    };

    req.extensions_mut().insert(principal);
    next.run(req).await
}

fn extract_token(auth: &str) -> Option<String> {
    if let Some(bearer) = auth
        .strip_prefix("Bearer ")
        .or_else(|| auth.strip_prefix("bearer "))
    {
        let t = bearer.trim();
        return (!t.is_empty()).then(|| t.to_owned());
    }
    let encoded = auth
        .strip_prefix("Basic ")
        .or_else(|| auth.strip_prefix("basic "))?;
    let decoded = STANDARD.decode(encoded.trim()).ok()?;
    let pair = String::from_utf8(decoded).ok()?;
    let (_user, password) = pair.split_once(':')?;
    let t = password.trim();
    (!t.is_empty()).then(|| t.to_owned())
}
