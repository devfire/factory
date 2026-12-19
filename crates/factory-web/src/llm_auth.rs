//! `POST /auth/llm/{kind}/connect`, `POST /auth/llm/connections/{id}/relogin`,
//! `GET /auth/llm/{kind}/callback` (issue #52): browser-cookie + CSRF
//! initiation (never `/v1/*`), constant-time state verification before any
//! lookup, atomic auth-request consumption with still-admin re-verification
//! in the store, provider exchange with no DB connection held, then
//! HPKE-seal (serve holds only the public key) and persist.

use std::sync::Arc;

use axum::extract::{Form, Path, Query, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Json, Redirect, Response};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use factory_api::auth::hash_session_token;
use factory_core::identity::AuthContext;
use factory_core::llm_crypto::canonical_aad;
use chrono::{DateTime, Utc};
use factory_core::error::StoreError;
use factory_core::llm_crypto::SecretEncryption;
use factory_core::llm_provider::{
    ConsumedLlmAuthRequest, LlmProviderStore, MintedCredential, NewLlmAuthRequest,
    NewLlmProviderConnection, ReloginSecret,
};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use url::Url;
use uuid::Uuid;

use crate::auth::{
    AUTH_REQUEST_TTL_SECS, AuthState, STATE_COOKIE, append_cookie, authenticate_request,
    clear_state_cookie_value, cookie_named, csrf_token_for, mint_session_id, request_is_https,
    safe_next, state_cookie_value, tokens_match,
};
use crate::origin::effective_authority;

#[derive(Debug, Deserialize)]
pub struct LlmConnectForm {
    csrf_token: String,
    #[serde(default)]
    next: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct LlmCallbackQuery {
    code: Option<String>,
    state: Option<String>,
}

fn text(status: StatusCode, body: &str) -> Response {
    (status, body.to_owned()).into_response()
}

fn wants_json(headers: &HeaderMap) -> bool {
    headers
        .get(header::ACCEPT)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.contains("application/json"))
}

fn callback_url(headers: &HeaderMap, kind: &str) -> Option<Url> {
    let scheme = if request_is_https(headers) {
        "https"
    } else {
        "http"
    };
    let authority = effective_authority(headers);
    let host = authority.as_deref().unwrap_or("127.0.0.1");
    let expected_path = format!("/auth/llm/{kind}/callback");
    let url = Url::parse(&format!("{scheme}://{host}{expected_path}")).ok()?;
    if url.path() != expected_path
        || url.query().is_some()
        || url.fragment().is_some()
        || !url.username().is_empty()
        || url.password().is_some()
    {
        return None;
    }
    Some(url)
}

fn default_display_name(kind: &str) -> String {
    match kind {
        "openrouter" => "OpenRouter".to_owned(),
        other => {
            let mut chars = other.chars();
            match chars.next() {
                Some(first) => {
                    first.to_ascii_uppercase().to_string() + chars.as_str() + " connection"
                }
                None => "LLM provider".to_owned(),
            }
        }
    }
}

/// Shared initiation for connect (`relogin_id = None`, kind from path) and
/// relogin (kind from the existing connection row).
async fn start_login(
    auth: &AuthState,
    headers: &HeaderMap,
    form: &LlmConnectForm,
    kind: &str,
    relogin_id: Option<Uuid>,
    context: &AuthContext,
) -> Response {
    let Some(enrollment) = auth.llm_enrollments.get(kind) else {
        return text(StatusCode::NOT_FOUND, "Unknown LLM provider kind.");
    };
    let Some(callback) = callback_url(headers, kind) else {
        return text(StatusCode::BAD_REQUEST, "Cannot determine callback URL.");
    };
    let key_label = format!("factory-{}", context.tenant_slug)
        .chars()
        .take(64)
        .collect::<String>();
    let state = mint_session_id();
    let verifier = mint_session_id();
    let challenge = URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()));
    let Some(authorize_url) = enrollment.authorize_url(&callback, &state, &challenge, &key_label)
    else {
        return text(
            StatusCode::BAD_REQUEST,
            "This provider kind does not support interactive login.",
        );
    };
    let now = auth.clock.now();
    let Some(expires_at) = now.checked_add_signed(chrono::Duration::seconds(AUTH_REQUEST_TTL_SECS))
    else {
        return text(
            StatusCode::INTERNAL_SERVER_ERROR,
            "Session expiry out of range.",
        );
    };
    let Some(store) = &auth.llm_provider_store else {
        return text(
            StatusCode::SERVICE_UNAVAILABLE,
            "LLM provider storage unavailable.",
        );
    };
    let request = NewLlmAuthRequest {
        state_sha256: hash_session_token(&state),
        code_verifier: verifier,
        provider_kind: enrollment.kind(),
        tenant_id: context.tenant_id,
        user_id: context.user_id,
        relogin_provider_id: relogin_id,
        key_label: Some(key_label),
        next: safe_next(form.next.as_deref()),
        expires_at,
        created_at: now,
    };
    if let Err(err) = store.create_llm_auth_request(&request).await {
        tracing::error!(error = %err, "failed to persist llm auth request");
        return text(
            StatusCode::SERVICE_UNAVAILABLE,
            "Unable to start provider login; try again.",
        );
    }
    let secure = request_is_https(headers);
    let mut res = if wants_json(headers) {
        Json(serde_json::json!({ "authorize_url": authorize_url.as_str() })).into_response()
    } else {
        // Zero-JS: a plain HTML <form method="POST"> follows the 303 to the
        // provider authorize URL without any fetch/location scripting.
        let mut res = StatusCode::SEE_OTHER.into_response();
        if let Ok(location) = HeaderValue::try_from(authorize_url.as_str()) {
            res.headers_mut().insert(header::LOCATION, location);
        }
        res
    };
    append_cookie(&mut res, &state_cookie_value(&state, secure));
    res
}

/// Authenticates the browser session, checks CSRF + admin, and returns the
/// context — or the error response to send.
async fn require_admin_session(
    auth: &AuthState,
    headers: &HeaderMap,
    form: &LlmConnectForm,
) -> Result<AuthContext, Response> {
    let Some((context, seed)) = authenticate_request(headers, auth).await else {
        return Err(text(StatusCode::UNAUTHORIZED, "Unauthorized"));
    };
    if !tokens_match(&csrf_token_for(&seed), &form.csrf_token) {
        return Err(text(StatusCode::FORBIDDEN, "CSRF validation failed."));
    }
    context
        .require_admin("connecting LLM providers")
        .map_err(|_| text(StatusCode::FORBIDDEN, "Tenant admin role required."))?;
    Ok(context)
}

/// `POST /auth/llm/{kind}/connect` — starts a provider login for a NEW
/// connection in the caller's tenant.
pub async fn connect(
    State(auth): State<AuthState>,
    headers: HeaderMap,
    Path(kind): Path<String>,
    Form(form): Form<LlmConnectForm>,
) -> Response {
    if auth.secret_sealer.is_none() {
        return text(
            StatusCode::SERVICE_UNAVAILABLE,
            "LLM provider login is not configured (missing encryption public key).",
        );
    }
    let context = match require_admin_session(&auth, &headers, &form).await {
        Ok(c) => c,
        Err(res) => return res,
    };
    start_login(&auth, &headers, &form, &kind, None, &context).await
}

/// `POST /auth/llm/connections/{id}/relogin` — starts a provider login to
/// replace the stored credential of that exact connection.
pub async fn relogin(
    State(auth): State<AuthState>,
    headers: HeaderMap,
    Path(id): Path<Uuid>,
    Form(form): Form<LlmConnectForm>,
) -> Response {
    if auth.secret_sealer.is_none() {
        return text(
            StatusCode::SERVICE_UNAVAILABLE,
            "LLM provider login is not configured (missing encryption public key).",
        );
    }
    let context = match require_admin_session(&auth, &headers, &form).await {
        Ok(c) => c,
        Err(res) => return res,
    };
    let Some(store) = &auth.llm_provider_store else {
        return text(
            StatusCode::SERVICE_UNAVAILABLE,
            "LLM provider storage unavailable.",
        );
    };
    let existing = match store.get_connection(&context, id).await {
        Ok(Some(conn)) => conn,
        Ok(None) => return text(StatusCode::NOT_FOUND, "Connection not found."),
        Err(err) => {
            tracing::error!(error = %err, "relogin connection lookup failed");
            return text(StatusCode::INTERNAL_SERVER_ERROR, "Lookup failed.");
        }
    };
    start_login(
        &auth,
        &headers,
        &form,
        existing.kind.as_str(),
        Some(id),
        &context,
    )
    .await
}

/// `GET /auth/llm/{kind}/callback?code&state` — verifies cookie state
/// (constant-time, before lookup), atomically consumes the auth request
/// (still-admin re-verified in the store), exchanges the code with the
/// provider, HPKE-seals the minted key, and persists it.
pub async fn callback(
    State(auth): State<AuthState>,
    headers: HeaderMap,
    Path(kind): Path<String>,
    Query(query): Query<LlmCallbackQuery>,
) -> Response {
    let secure = request_is_https(&headers);
    let fail = |status: StatusCode, body: &str| {
        let mut res = text(status, body);
        append_cookie(&mut res, &clear_state_cookie_value(secure));
        res
    };
    let Some(sealer) = &auth.secret_sealer else {
        return fail(
            StatusCode::SERVICE_UNAVAILABLE,
            "LLM provider login is not configured (missing encryption public key).",
        );
    };
    let Some(store) = &auth.llm_provider_store else {
        return fail(
            StatusCode::SERVICE_UNAVAILABLE,
            "LLM provider storage unavailable.",
        );
    };
    let (Some(code), Some(query_state)) = (query.code, query.state) else {
        return fail(StatusCode::BAD_REQUEST, "Missing code or state.");
    };
    let Some(cookie_state) = cookie_named(&headers, STATE_COOKIE) else {
        return fail(StatusCode::BAD_REQUEST, "Missing state cookie.");
    };
    if !tokens_match(&cookie_state, &query_state) {
        return fail(StatusCode::BAD_REQUEST, "State mismatch.");
    }
    let now = auth.clock.now();
    let consumed = match store
        .consume_llm_auth_request(&hash_session_token(&query_state), now)
        .await
    {
        Ok(Some(c)) => c,
        Ok(None) => {
            return fail(
                StatusCode::BAD_REQUEST,
                "Login session expired, already used, or no longer authorized.",
            );
        }
        Err(err) => {
            tracing::error!(error = %err, "failed to consume llm auth request");
            return fail(StatusCode::INTERNAL_SERVER_ERROR, "Login failed.");
        }
    };
    if consumed.provider_kind.as_str() != kind {
        return fail(StatusCode::BAD_REQUEST, "Provider kind mismatch.");
    }
    let Some(enrollment) = auth.llm_enrollments.get(consumed.provider_kind.as_str()) else {
        return fail(StatusCode::BAD_GATEWAY, "Provider enrollment unavailable.");
    };
    // No DB connection is held across the outbound exchange: the auth row
    // was consumed (and deleted) by the store call above.
    let minted = match enrollment.exchange(&code, &consumed.code_verifier).await {
        Ok(m) => m,
        Err(err) => {
            tracing::warn!(error = %err, "llm provider exchange failed");
            return fail(StatusCode::UNAUTHORIZED, "Provider login failed.");
        }
    };
    // Prefer the live browser session's context for actor columns; the
    // consume step already re-verified still-admin membership.
    let context = match authenticate_request(&headers, &auth).await {
        Some((ctx, _))
            if ctx.user_id == consumed.user_id && ctx.tenant_id == consumed.tenant_id =>
        {
            ctx
        }
        _ => AuthContext {
            user_id: consumed.user_id,
            tenant_id: consumed.tenant_id,
            tenant_slug: String::new(),
            role: factory_core::identity::TenantRole::Admin,
            login: String::new(),
        },
    };
    let persisted = persist_minted(store, sealer, &context, &consumed, minted, now).await;
    if let Err(err) = persisted {
        return if matches!(err, StoreError::LlmProviderNotFound(_)) {
            fail(StatusCode::NOT_FOUND, "Connection not found.")
        } else {
            tracing::error!(error = %err, "failed to persist llm connection");
            fail(
                StatusCode::INTERNAL_SERVER_ERROR,
                "Failed to save provider connection.",
            )
        };
    }
    let mut res = Redirect::to(&safe_next(Some(&consumed.next))).into_response();
    append_cookie(&mut res, &clear_state_cookie_value(secure));
    res
}

/// Seals the minted credential under the row-bound AAD and persists it:
/// INSERT for a fresh connect (id generated here, before sealing), or an
/// UPDATE of the exact relogin target row.
async fn persist_minted(
    store: &Arc<dyn LlmProviderStore>,
    sealer: &SecretEncryption,
    context: &AuthContext,
    consumed: &ConsumedLlmAuthRequest,
    minted: MintedCredential,
    now: DateTime<Utc>,
) -> Result<(), StoreError> {
    let provider_expires_at = minted.provider_expires_at;
    let account_label = minted.account_label.clone();
    let seal_err = |e: factory_core::llm_crypto::LlmCryptoError| StoreError::Backend {
        message: format!("seal failed: {e}"),
        source: None,
    };
    if let Some(connection_id) = consumed.relogin_provider_id {
        let aad = canonical_aad(
            consumed.tenant_id,
            connection_id,
            consumed.provider_kind.as_str(),
            sealer.key_id(),
        );
        let ciphertext = minted.into_sealed(sealer, &aad).map_err(seal_err)?;
        store
            .update_connection_secret(
                context,
                connection_id,
                &ReloginSecret {
                    secret_encrypted: Some(ciphertext),
                    key_id: Some(sealer.key_id().to_owned()),
                    provider_expires_at,
                    account_label,
                },
                now,
            )
            .await?;
        return Ok(());
    }
    let connection_id = Uuid::new_v4();
    let aad = canonical_aad(
        consumed.tenant_id,
        connection_id,
        consumed.provider_kind.as_str(),
        sealer.key_id(),
    );
    let ciphertext = minted.into_sealed(sealer, &aad).map_err(seal_err)?;
    store
        .insert_connection(
            context,
            &NewLlmProviderConnection {
                id: connection_id,
                kind: consumed.provider_kind.clone(),
                display_name: default_display_name(consumed.provider_kind.as_str()),
                key_label: consumed.key_label.clone(),
                account_label,
                config_json: serde_json::json!({}),
                secret_encrypted: Some(ciphertext),
                key_id: Some(sealer.key_id().to_owned()),
                provider_expires_at,
            },
            now,
        )
        .await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::http::HeaderName;

    fn headers_with(pairs: &[(&str, &str)]) -> HeaderMap {
        let mut headers = HeaderMap::new();
        for (name, value) in pairs {
            headers.insert(
                HeaderName::from_bytes(name.as_bytes()).unwrap(),
                HeaderValue::from_str(value).unwrap(),
            );
        }
        headers
    }

    #[test]
    fn callback_url_uses_effective_authority_and_rejects_injection() {
        let forwarded_host = callback_url(
            &headers_with(&[
                ("host", "127.0.0.1:8888"),
                ("x-forwarded-host", "factory.example.com"),
                ("x-forwarded-port", "8443"),
                ("x-forwarded-proto", "https"),
            ]),
            "openrouter",
        );
        assert_eq!(
            forwarded_host.as_ref().map(Url::as_str),
            Some("https://factory.example.com:8443/auth/llm/openrouter/callback")
        );

        let rfc7239 = callback_url(
            &headers_with(&[
                ("host", "127.0.0.1:8888"),
                ("forwarded", "for=203.0.113.1;host=\"proxy.example.com\""),
                ("x-forwarded-proto", "https"),
            ]),
            "openrouter",
        );
        assert_eq!(
            rfc7239.as_ref().map(Url::as_str),
            Some("https://proxy.example.com/auth/llm/openrouter/callback")
        );

        let raw_host = callback_url(&headers_with(&[("host", "localhost:8888")]), "openrouter");
        assert_eq!(
            raw_host.as_ref().map(Url::as_str),
            Some("http://localhost:8888/auth/llm/openrouter/callback")
        );

        let default_host = callback_url(&HeaderMap::new(), "openrouter");
        assert_eq!(
            default_host.as_ref().map(Url::as_str),
            Some("http://127.0.0.1/auth/llm/openrouter/callback")
        );

        for bad in ["evil.example/path?", "user@evil.example"] {
            assert!(
                callback_url(&headers_with(&[("x-forwarded-host", bad)]), "openrouter").is_none(),
                "must reject smuggled authority {bad:?}"
            );
        }
    }
}
