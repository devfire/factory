//! `GET /ui/llm-providers` plus the disconnect / enable-toggle form
//! posts (issue #52 UI): tenant LLM provider connections at a glance.
//!
//! API-first: every read/write goes through the same
//! [`LlmProviderStore`] port as `/v1/llm-providers` — no parallel logic.
//! Connect/relogin reuse the browser endpoints in `crate::llm_auth`
//! (`POST /auth/llm/{kind}/connect`, `POST /auth/llm/connections/{id}/relogin`);
//! this module only renders the forms that target them.

use askama::Template;
use axum::extract::{Extension, Form, Path, Query, State};
use axum::response::{Redirect, Response};
use chrono::{DateTime, Utc};
use factory_api::error::ApiError;
use factory_core::identity::AuthContext;
use factory_core::llm_provider::{LlmProviderConnection, LlmProviderPatch};
use serde::Deserialize;
use uuid::Uuid;

use super::common::{fmt_ts, render_html, require_csrf, store_err};
use crate::WebState;
use crate::auth::CsrfToken;

struct ProviderRow {
    id: String,
    display_name: String,
    kind: String,
    provider_ref: String,
    account: String,
    status: String,
    expires: String,
    spend: String,
    enabled: bool,
    can_relogin: bool,
}

struct ConnectKindRow {
    kind: String,
    label: String,
}

#[derive(Template)]
#[template(path = "llm_providers.html")]
struct LlmProvidersTemplate {
    csrf_token: String,
    is_admin: bool,
    disconnect_notice: Option<String>,
    providers: Vec<ProviderRow>,
    connect_kinds: Vec<ConnectKindRow>,
}

#[derive(Debug, Default, Deserialize)]
pub struct ListLlmProvidersQuery {
    #[serde(default)]
    disconnected: Option<String>,
    #[serde(default)]
    key_label: Option<String>,
}

fn disconnect_notice_for(query: &ListLlmProvidersQuery) -> Option<String> {
    if query.disconnected.as_deref() != Some("1") {
        return None;
    }
    let label = query
        .key_label
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty() && s.len() <= 128 && !s.chars().any(char::is_control));
    Some(match label {
        Some(label) => format!(
            "Provider disconnected. Factory deleted its stored copy only; revoke the `{label}` key in your provider account — standard minted keys cannot revoke themselves."
        ),
        None => "Provider disconnected. Factory deleted its stored connection only; revoke any provider-side key or IAM trust policy in your provider account.".to_owned(),
    })
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DisconnectProviderForm {
    csrf_token: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EnabledProviderForm {
    csrf_token: String,
    /// Strictly `"true"` / `"false"` (the target state, not a toggle flip).
    enabled: String,
}

fn fmt_micros(micros: i64) -> String {
    let sign = if micros < 0 { "-" } else { "" };
    let abs = micros.unsigned_abs();
    format!(
        "{sign}${}.{:02}",
        abs / 1_000_000,
        (abs % 1_000_000) / 10_000
    )
}

fn kind_label(kind: &str) -> String {
    match kind {
        "openrouter" => "OpenRouter".to_owned(),
        "bedrock" => "Bedrock".to_owned(),
        other => other.to_owned(),
    }
}

fn provider_row(
    conn: &LlmProviderConnection,
    now: DateTime<Utc>,
    interactive: bool,
) -> ProviderRow {
    let status = if !conn.enabled {
        "Disabled"
    } else if !conn.is_usable_at(now) {
        "Expired"
    } else {
        "Enabled"
    };
    let expires = [conn.provider_expires_at, conn.local_expires_at]
        .into_iter()
        .flatten()
        .min()
        .map_or_else(|| "—".to_owned(), fmt_ts);
    let spend = match conn.spend_ceiling_micros_usd {
        Some(ceiling) => format!(
            "{} of {} ceiling",
            fmt_micros(conn.spent_micros_usd),
            fmt_micros(ceiling)
        ),
        None => fmt_micros(conn.spent_micros_usd),
    };
    ProviderRow {
        id: conn.id.to_string(),
        display_name: conn.display_name.clone(),
        kind: conn.kind.as_str().to_owned(),
        provider_ref: conn.provider_ref(),
        account: conn
            .account_label
            .as_deref()
            .or(conn.key_label.as_deref())
            .filter(|s| !s.is_empty())
            .unwrap_or("—")
            .to_owned(),
        status: status.to_owned(),
        expires,
        spend,
        enabled: conn.enabled,
        can_relogin: interactive,
    }
}

/// `GET /ui/llm-providers` — the caller's tenant connections (metadata
/// only) plus a connect form per interactive provider kind.
///
/// # Errors
///
/// Returns `ApiError` on store failure.
pub async fn list_llm_providers(
    State(state): State<WebState>,
    Extension(auth): Extension<AuthContext>,
    Extension(csrf): Extension<CsrfToken>,
    Query(query): Query<ListLlmProvidersQuery>,
) -> Result<Response, ApiError> {
    let enrollments = state.api.llm_enrollments.enrollments();
    let interactive_kinds: Vec<String> = enrollments
        .iter()
        .filter(|e| e.supports_interactive_login())
        .map(|e| e.kind().as_str().to_owned())
        .collect();
    let connect_kinds = interactive_kinds
        .iter()
        .map(|kind| ConnectKindRow {
            kind: kind.clone(),
            label: kind_label(kind),
        })
        .collect();
    let conns = state
        .api
        .llm_provider_store
        .list_connections(&auth)
        .await
        .map_err(store_err)?;
    let now = state.api.clock.now();
    let providers = conns
        .iter()
        .map(|conn| {
            provider_row(
                conn,
                now,
                interactive_kinds.iter().any(|k| k == conn.kind.as_str()),
            )
        })
        .collect();
    render_html(&LlmProvidersTemplate {
        csrf_token: csrf.0,
        is_admin: auth.role.is_admin(),
        disconnect_notice: disconnect_notice_for(&query),
        providers,
        connect_kinds,
    })
}

/// `POST /ui/llm-providers/{id}/disconnect` — delete the connection
/// (admin only) → `303` back to the list.
///
/// # Errors
///
/// Returns `ApiError` on CSRF failure, non-admin, unknown id, or store
/// failure.
pub async fn disconnect_llm_provider(
    State(state): State<WebState>,
    Extension(auth): Extension<AuthContext>,
    Extension(csrf): Extension<CsrfToken>,
    Path(id): Path<Uuid>,
    Form(form): Form<DisconnectProviderForm>,
) -> Result<Redirect, ApiError> {
    require_csrf(&csrf, Some(&form.csrf_token))?;
    auth.require_admin("disconnecting LLM provider connections")
        .map_err(store_err)?;
    let existing = state
        .api
        .llm_provider_store
        .get_connection(&auth, id)
        .await
        .map_err(store_err)?
        .ok_or_else(|| ApiError::not_found(format!("LLM provider connection {id} not found")))?;
    let deleted = state
        .api
        .llm_provider_store
        .delete_connection(&auth, id, state.api.clock.now())
        .await
        .map_err(store_err)?;
    if !deleted {
        return Err(ApiError::not_found(format!(
            "LLM provider connection {id} not found"
        )));
    }
    let redirect = match existing.key_label.as_deref().filter(|s| !s.is_empty()) {
        Some(label) => format!(
            "/ui/llm-providers?disconnected=1&key_label={}",
            crate::oauth::percent_encode(label)
        ),
        None => "/ui/llm-providers?disconnected=1".to_owned(),
    };
    Ok(Redirect::to(&redirect))
}

/// `POST /ui/llm-providers/{id}/enabled` — enable/disable a connection
/// (admin only) → `303` back to the list.
///
/// # Errors
///
/// Returns `ApiError` on CSRF failure, non-admin, malformed `enabled`
/// value, unknown id, or store failure.
pub async fn set_llm_provider_enabled(
    State(state): State<WebState>,
    Extension(auth): Extension<AuthContext>,
    Extension(csrf): Extension<CsrfToken>,
    Path(id): Path<Uuid>,
    Form(form): Form<EnabledProviderForm>,
) -> Result<Redirect, ApiError> {
    require_csrf(&csrf, Some(&form.csrf_token))?;
    auth.require_admin("updating LLM provider connections")
        .map_err(store_err)?;
    let enabled = match form.enabled.as_str() {
        "true" => true,
        "false" => false,
        _ => {
            return Err(ApiError::unprocessable(
                "enabled must be \"true\" or \"false\"".to_owned(),
            ));
        }
    };
    let patch = LlmProviderPatch {
        display_name: None,
        enabled: Some(enabled),
        config_json: None,
        local_expires_at: None,
        spend_ceiling_micros_usd: None,
    };
    state
        .api
        .llm_provider_store
        .patch_connection(&auth, id, &patch, state.api.clock.now())
        .await
        .map_err(store_err)?;
    Ok(Redirect::to("/ui/llm-providers"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn disconnect_notice_surfaces_revocation_reminder() {
        assert!(disconnect_notice_for(&ListLlmProvidersQuery::default()).is_none());

        let labeled = disconnect_notice_for(&ListLlmProvidersQuery {
            disconnected: Some("1".to_owned()),
            key_label: Some("factory-acme".to_owned()),
        })
        .expect("notice expected");
        assert!(labeled.contains("factory-acme"), "{labeled}");
        assert!(labeled.contains("revoke"), "{labeled}");

        let generic = disconnect_notice_for(&ListLlmProvidersQuery {
            disconnected: Some("1".to_owned()),
            key_label: Some("bad\ncontrol".to_owned()),
        })
        .expect("fallback notice expected");
        assert!(!generic.contains("bad\ncontrol"), "{generic}");
        assert!(generic.contains("revoke"), "{generic}");
    }
}
