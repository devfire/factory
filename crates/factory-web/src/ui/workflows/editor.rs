//! Workflow designer pages (`new` / `edit`) and workflow mutation endpoints
//! (create, publish revision, archive).

use askama::Template;
use axum::extract::{Extension, Form, Path, Query, State};
use axum::http::HeaderMap;
use axum::response::{Redirect, Response};
use factory_api::dto::{
    CreateWorkflowApiRequest, CreateWorkflowRevisionApiRequest, WorkflowDetailResponse,
    WorkflowLayoutDto, WorkflowRevisionResponse,
};
use factory_api::error::ApiError;
use factory_api::handlers::{ApiJson, idempotency_key, idempotent_json};
use factory_core::identity::AuthContext;
use factory_core::ids::WorkflowId;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use uuid::Uuid;

use super::mcp_bindings::editor_mcp_payload;
use super::{RevisionQuery, load_revision};
use crate::WebState;
use crate::auth::CsrfToken;
use crate::ui::common::{
    TenantSwitcher, internal_error, render_html, require_csrf, tenant_switcher,
};

/// JSON escaped for safe embedding inside `<script type="application/json">`.
pub struct SafeScriptJson(String);

impl SafeScriptJson {
    /// Serializes `value` to JSON.
    ///
    /// # Errors
    ///
    /// Returns `ApiError` if serialization fails.
    pub fn from_value<T: Serialize>(value: &T) -> Result<Self, ApiError> {
        let raw = serde_json::to_string(value)
            .map_err(|_| internal_error("failed to serialize editor payload"))?;
        // Escape `<`, `>`, `&` so `<!--` cannot enter the script-data
        // double-escaped state (WHATWG HTML5 §13.2.5.17–19) and corrupt the
        // DOM / break out of the `<script>` block, plus U+2028/2029.
        Ok(Self(
            raw.replace('&', "\\u0026")
                .replace('<', "\\u003c")
                .replace('>', "\\u003e")
                .replace('\u{2028}', "\\u2028")
                .replace('\u{2029}', "\\u2029"),
        ))
    }

    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

#[derive(Template)]
#[template(path = "workflow_editor.html")]
struct WorkflowEditorTemplate {
    csrf_token: String,
    tenant_switcher: TenantSwitcher,
    title: String,
    back_href: String,
    initial_json: SafeScriptJson,
}

#[derive(Deserialize)]
pub struct NewWorkflowQuery {
    from_snapshot: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ArchiveWorkflowForm {
    #[serde(default)]
    csrf_token: String,
}

fn editor_page(
    csrf: String,
    tenant_switcher: TenantSwitcher,
    title: String,
    back_href: String,
    payload: &Value,
) -> Result<Response, ApiError> {
    render_html(&WorkflowEditorTemplate {
        csrf_token: csrf,
        tenant_switcher,
        title,
        back_href,
        initial_json: SafeScriptJson::from_value(payload)?,
    })
}

fn csrf_header(headers: &HeaderMap) -> Option<&str> {
    headers.get("x-csrf-token").and_then(|v| v.to_str().ok())
}

/// `GET /ui/workflows/new` — editor initialized blank or from an inline run snapshot.
///
/// # Errors
///
/// Returns `ApiError` on store failure or unknown snapshot.
pub async fn workflow_new(
    State(state): State<WebState>,
    Extension(auth): Extension<AuthContext>,
    Extension(csrf): Extension<CsrfToken>,
    Query(q): Query<NewWorkflowQuery>,
) -> Result<Response, ApiError> {
    let (snapshot_yaml, from_snapshot) = match &q.from_snapshot {
        Some(raw) => {
            let snapshot = state.api.runs().snapshot(&auth, raw, 1).await?;
            (Some(snapshot.workflow_yaml), Some(raw.clone()))
        }
        None => (None, None),
    };
    // Existing definitions (snapshot, older revision) parse leniently:
    // they were valid when written and must stay openable. A new workflow
    // has nothing to parse: the canvas starts blank.
    let parsed = snapshot_yaml
        .as_deref()
        .map(factory_dsl::parse_and_validate_existing);
    let def = parsed.as_ref().and_then(|p| p.as_ref().ok());
    let def_error = parsed
        .as_ref()
        .and_then(|p| p.as_ref().err())
        .map(ToString::to_string);
    let yaml = snapshot_yaml.unwrap_or_default();
    let name = def.map_or("", |d| d.name.as_str());
    let (title, back_href) = match &from_snapshot {
        Some(sha) => (
            format!(
                "Open {} in Designer",
                if name.is_empty() { "snapshot" } else { name }
            ),
            format!("/ui/workflows/snapshots/{sha}"),
        ),
        None => ("New Workflow".to_owned(), "/ui/workflows".to_owned()),
    };
    let mcp_servers = editor_mcp_payload(&state, &auth, None).await?;
    let payload = json!({ "mode": "new", "draftScope": format!("{}:{}", auth.user_id, auth.tenant_id), "tenantSlug": auth.tenant_slug, "csrfToken": csrf.0, "yaml": yaml, "def": def, "defError": def_error, "layout": null, "name": name, "description": "", "archived": false, "fromSnapshot": from_snapshot, "mcpServers": mcp_servers });
    editor_page(
        csrf.0,
        tenant_switcher(&state, &auth).await,
        title,
        back_href,
        &payload,
    )
}

/// `GET /ui/workflows/{workflow_id}/edit?revision=N` — editor preloaded with a revision.
///
/// # Errors
///
/// Returns `ApiError` on store failure or unknown workflow.
pub async fn workflow_edit(
    State(state): State<WebState>,
    Extension(auth): Extension<AuthContext>,
    Extension(csrf): Extension<CsrfToken>,
    Path(id): Path<Uuid>,
    Query(q): Query<RevisionQuery>,
) -> Result<Response, ApiError> {
    let (detail, rev) = load_revision(&state, &auth, WorkflowId::from_uuid(id), q.revision).await?;
    let parsed = factory_dsl::parse_and_validate_existing(&rev.workflow_yaml);
    let def = parsed.as_ref().ok();
    let def_error = parsed.as_ref().err().map(ToString::to_string);
    let mcp_servers = editor_mcp_payload(&state, &auth, Some(id)).await?;
    let payload = json!({ "mode": "edit", "draftScope": format!("{}:{}", auth.user_id, auth.tenant_id), "tenantSlug": auth.tenant_slug, "workflowId": id, "csrfToken": csrf.0, "name": detail.workflow.name, "description": detail.workflow.description, "editingRevision": rev.revision, "latestRevision": detail.workflow.latest_revision, "latestSha256": detail.revision.workflow_sha256.as_str(), "archived": detail.workflow.archived_at.is_some(), "yaml": rev.workflow_yaml, "def": def, "defError": def_error, "layout": rev.layout.map(WorkflowLayoutDto::from), "mcpServers": mcp_servers });
    editor_page(
        csrf.0,
        tenant_switcher(&state, &auth).await,
        format!("Edit {} (r{})", detail.workflow.name, rev.revision),
        format!("/ui/workflows/{id}"),
        &payload,
    )
}

/// `POST /ui/workflows` — create a new saved workflow (`r1`).
///
/// # Errors
///
/// Returns `ApiError` on CSRF check, a missing `Idempotency-Key`, RBAC,
/// validation, or store failure.
pub async fn create_workflow(
    State(state): State<WebState>,
    Extension(auth): Extension<AuthContext>,
    Extension(csrf): Extension<CsrfToken>,
    headers: HeaderMap,
    ApiJson(body): ApiJson<CreateWorkflowApiRequest>,
) -> Result<Response, ApiError> {
    require_csrf(&csrf, csrf_header(&headers))?;
    let key = idempotency_key(&headers)?;
    let outcome = state
        .api
        .workflows()
        .create(&auth, &key, body.into())
        .await?;
    Ok(idempotent_json::<_, WorkflowDetailResponse>(outcome))
}

/// `POST /ui/workflows/{workflow_id}/revisions` — publish `rN+1`.
///
/// # Errors
///
/// Returns `ApiError` on CSRF check, a missing `Idempotency-Key`, RBAC,
/// validation, a revision or archive conflict, or store failure.
pub async fn create_workflow_revision(
    State(state): State<WebState>,
    Extension(auth): Extension<AuthContext>,
    Extension(csrf): Extension<CsrfToken>,
    Path(id): Path<Uuid>,
    headers: HeaderMap,
    ApiJson(body): ApiJson<CreateWorkflowRevisionApiRequest>,
) -> Result<Response, ApiError> {
    require_csrf(&csrf, csrf_header(&headers))?;
    let key = idempotency_key(&headers)?;
    let outcome = state
        .api
        .workflows()
        .create_revision(&auth, WorkflowId::from_uuid(id), &key, body.into())
        .await?;
    Ok(idempotent_json::<_, WorkflowRevisionResponse>(outcome))
}

/// `POST /ui/workflows/{workflow_id}/delete` — archive (soft-delete) workflow → `303` to `/ui/workflows`.
///
/// # Errors
///
/// Returns `ApiError` on CSRF check, RBAC, or store failure.
pub async fn delete_workflow(
    State(state): State<WebState>,
    Extension(auth): Extension<AuthContext>,
    Extension(csrf): Extension<CsrfToken>,
    Path(id): Path<Uuid>,
    Form(form): Form<ArchiveWorkflowForm>,
) -> Result<Redirect, ApiError> {
    require_csrf(&csrf, Some(&form.csrf_token))?;
    state
        .api
        .workflows()
        .archive(&auth, WorkflowId::from_uuid(id))
        .await?;
    Ok(Redirect::to("/ui/workflows"))
}
