//! Workflow LLM provider bindings on the saved-workflow detail page
//! (issue #259): the bound connections plus bind/unbind forms, mirroring
//! the MCP binding UI in `super::workflows`. Every read and write goes
//! through the same `factory_api::services` LLM provider service the
//! `/v1/*` endpoints use.

use std::collections::HashMap;

use axum::extract::{Extension, Form, Path, State};
use axum::response::Redirect;
use factory_api::error::ApiError;
use factory_core::identity::AuthContext;
use factory_core::llm_provider::LlmProviderConnection;
use serde::Deserialize;
use uuid::Uuid;

use super::common::require_csrf;
use crate::WebState;
use crate::auth::CsrfToken;

pub struct LlmBindingRow {
    pub provider_id: String,
    pub name: String,
}

pub struct LlmProviderOption {
    pub id: String,
    pub name: String,
}

/// `display_name` alone is not unique (two connections of one kind may
/// share a name), so options and bindings carry the stable
/// `provider_ref` as a disambiguator.
fn option_name(display_name: &str, provider_ref: &str) -> String {
    format!("{display_name} · {provider_ref}")
}

/// Loads the tenant's LLM provider connections and the bindings of
/// `workflow_id`. Store failures propagate: rendered as empty lists they
/// would tell an admin that nothing is bound.
///
/// # Errors
///
/// Returns `ApiError` on store failure.
pub async fn load_workflow_llm_bindings(
    state: &WebState,
    auth: &AuthContext,
    workflow_id: Uuid,
) -> Result<(Vec<LlmBindingRow>, Vec<LlmProviderOption>), ApiError> {
    let service = state.api.llm_providers();
    let bindings = service.workflow_bindings(auth, workflow_id).await?;
    let connections = service.list(auth).await?;
    let by_id: HashMap<Uuid, &LlmProviderConnection> =
        connections.iter().map(|c| (c.id, c)).collect();
    let bindings = bindings
        .into_iter()
        .map(|b| {
            let name = by_id
                .get(&b.llm_provider_id)
                .map_or_else(|| b.kind.as_str().to_owned(), |c| {
                    option_name(&c.display_name, &c.provider_ref())
                });
            LlmBindingRow {
                provider_id: b.llm_provider_id.to_string(),
                name,
            }
        })
        .collect();
    let providers = connections
        .iter()
        .map(|c| LlmProviderOption {
            id: c.id.to_string(),
            name: option_name(&c.display_name, &c.provider_ref()),
        })
        .collect();
    Ok((bindings, providers))
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BindLlmForm {
    #[serde(default)]
    csrf_token: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UnbindLlmForm {
    #[serde(default)]
    csrf_token: String,
}

/// `POST /ui/workflows/{workflow_id}/llm-providers/{provider_id}/bind`
/// (admin)
///
/// # Errors
///
/// Returns `ApiError` on CSRF/admin failure or store failure.
pub async fn bind_workflow_llm(
    State(state): State<WebState>,
    Extension(auth): Extension<AuthContext>,
    Extension(csrf): Extension<CsrfToken>,
    Path((workflow_id, provider_id)): Path<(Uuid, Uuid)>,
    Form(form): Form<BindLlmForm>,
) -> Result<Redirect, ApiError> {
    require_csrf(&csrf, Some(&form.csrf_token))?;
    state
        .api
        .llm_providers()
        .bind_workflow(&auth, workflow_id, provider_id)
        .await?;
    Ok(Redirect::to(&format!("/ui/workflows/{workflow_id}")))
}

/// `POST /ui/workflows/{workflow_id}/llm-providers/{provider_id}/unbind`
/// (admin)
///
/// # Errors
///
/// Returns `ApiError` on CSRF/admin failure or store failure.
pub async fn unbind_workflow_llm(
    State(state): State<WebState>,
    Extension(auth): Extension<AuthContext>,
    Extension(csrf): Extension<CsrfToken>,
    Path((workflow_id, provider_id)): Path<(Uuid, Uuid)>,
    Form(form): Form<UnbindLlmForm>,
) -> Result<Redirect, ApiError> {
    require_csrf(&csrf, Some(&form.csrf_token))?;
    state
        .api
        .llm_providers()
        .unbind_workflow(&auth, workflow_id, provider_id)
        .await?;
    Ok(Redirect::to(&format!("/ui/workflows/{workflow_id}")))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn option_name_disambiguates_shared_display_names() {
        assert_eq!(
            option_name("backup", "openrouter-0123456789ab"),
            "backup · openrouter-0123456789ab"
        );
    }
}