use std::collections::HashMap;

use askama::Template;
use axum::extract::{Extension, Form, Path, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Json, Redirect, Response};
use chrono::{DateTime, Utc};
use factory_api::dto::{
    CreateWorkflowApiRequest, CreateWorkflowRevisionApiRequest, MAX_WORKFLOW_YAML_BYTES,
    MAX_WORKFLOWS_LIST_LIMIT, WorkflowDetailResponse, WorkflowLayoutDto, WorkflowRevisionResponse,
};
use factory_api::error::ApiError;
use factory_core::error::StoreError;
use factory_core::identity::AuthContext;
use factory_core::ids::{IdempotencyKey, Sha256Hex, WorkflowId};
use factory_core::model::{IdempotentOutcome, WorkflowDetail, WorkflowRevision, WorkflowRun};
use factory_dsl::WorkflowDef;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use uuid::Uuid;

use super::workflow::{Stage, preview_stages};
use super::{
    MAX_UI_RUNS, MAX_UI_WORKFLOW_RUNS, RunRow, WorkflowStateRow, csrf_error, internal_error,
    render_html, state_rows,
};
use crate::WebState;
use crate::auth::{CsrfToken, csrf_matches};

const STARTER_YAML: &str =
    "version: \"1\"\nname: my-workflow\nstart_at: Done\nstates:\n  Done:\n    type: succeed\n";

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
        Ok(Self(
            raw.replace("</", "<\\/")
                .replace('\u{2028}', "\\u2028")
                .replace('\u{2029}', "\\u2029"),
        ))
    }

    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

struct SavedRow {
    id: String,
    name: String,
    description: String,
    latest_revision: u32,
    created_by: String,
    updated: String,
}
struct SnapshotRow {
    name: String,
    schema: String,
    states_count: usize,
    sha256: String,
    sha_short: String,
    runs_count: usize,
    latest_run: String,
}
struct RevisionRow {
    revision: u32,
    sha_short: String,
    created_by: String,
    created: String,
    active: bool,
}

#[derive(Template)]
#[template(path = "workflows.html")]
struct WorkflowsTemplate {
    csrf_token: String,
    saved: Vec<SavedRow>,
    snapshots: Vec<SnapshotRow>,
}

#[derive(Template)]
#[template(path = "workflow.html")]
struct WorkflowDetailTemplate {
    csrf_token: String,
    workflow_id: Option<String>,
    name: String,
    description: String,
    schema: String,
    start_at: String,
    sha256: String,
    source: String,
    revision: Option<u32>,
    latest_revision: Option<u32>,
    archived_at: Option<String>,
    revisions: Vec<RevisionRow>,
    stages: Vec<Stage>,
    states: Vec<WorkflowStateRow>,
    runs: Vec<RunRow>,
    yaml: String,
}

#[derive(Template)]
#[template(path = "workflow_editor.html")]
struct WorkflowEditorTemplate {
    csrf_token: String,
    title: String,
    back_href: String,
    initial_json: SafeScriptJson,
}

#[derive(Deserialize)]
pub struct RevisionQuery {
    revision: Option<u32>,
}

#[derive(Deserialize)]
pub struct NewWorkflowQuery {
    from_snapshot: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UiValidateRequest {
    yaml: Option<String>,
    def: Option<Value>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ArchiveWorkflowForm {
    #[serde(default)]
    csrf_token: String,
}

fn store_err(e: StoreError) -> ApiError {
    ApiError::from_store(e, None)
}
fn fmt_ts(ts: DateTime<Utc>) -> String {
    ts.format("%b %d, %Y · %H:%M UTC").to_string()
}
fn check_csrf(csrf: &CsrfToken, headers: &HeaderMap) -> Result<(), ApiError> {
    if csrf_matches(
        csrf,
        headers.get("x-csrf-token").and_then(|v| v.to_str().ok()),
    ) {
        Ok(())
    } else {
        Err(csrf_error())
    }
}
fn idem_key(headers: &HeaderMap) -> Result<IdempotencyKey, ApiError> {
    match headers.get("idempotency-key") {
        Some(raw) => raw
            .to_str()
            .ok()
            .and_then(|s| IdempotencyKey::parse(s).ok())
            .ok_or_else(|| ApiError::bad_request("invalid Idempotency-Key header")),
        None => IdempotencyKey::parse(&format!("ui-wf-{}", Uuid::new_v4()))
            .map_err(|_| internal_error("failed to generate idempotency key")),
    }
}

async fn load_revision(
    state: &WebState,
    auth: &AuthContext,
    wf_id: WorkflowId,
    req: Option<u32>,
) -> Result<(WorkflowDetail, WorkflowRevision), ApiError> {
    let detail = state
        .api
        .workflow_store
        .get_workflow(auth, wf_id)
        .await
        .map_err(store_err)?;
    let rev = match req {
        None => detail.revision.clone(),
        Some(0) => return Err(ApiError::not_found("workflow revision not found")),
        Some(n) if n == detail.revision.revision => detail.revision.clone(),
        Some(n) => state
            .api
            .workflow_store
            .get_workflow_revision(auth, wf_id, n)
            .await
            .map_err(store_err)?,
    };
    Ok((detail, rev))
}

async fn find_snapshot_runs(
    state: &WebState,
    auth: &AuthContext,
    raw: &str,
) -> Result<Vec<WorkflowRun>, ApiError> {
    let sha = Sha256Hex::parse(raw).map_err(|_| ApiError::not_found("snapshot not found"))?;
    let runs: Vec<_> = state
        .api
        .run_store
        .list_runs(auth, MAX_UI_WORKFLOW_RUNS)
        .await
        .map_err(store_err)?
        .into_iter()
        .filter(|r| r.workflow_sha256 == sha)
        .collect();
    if runs.is_empty() {
        Err(ApiError::not_found("snapshot not found"))
    } else {
        Ok(runs)
    }
}

fn editor_page(
    csrf: String,
    title: String,
    back_href: String,
    payload: &Value,
) -> Result<Response, ApiError> {
    render_html(&WorkflowEditorTemplate {
        csrf_token: csrf,
        title,
        back_href,
        initial_json: SafeScriptJson::from_value(payload)?,
    })
}

fn fill_from_yaml(yaml: &str) -> (String, String, Vec<Stage>, Vec<WorkflowStateRow>) {
    match factory_dsl::parse_and_validate(yaml) {
        Ok(def) => (
            def.version.clone(),
            def.start_at.clone(),
            preview_stages(&def),
            state_rows(&def),
        ),
        Err(_) => ("—".to_owned(), "—".to_owned(), Vec::new(), Vec::new()),
    }
}

/// `GET /ui/workflows` — active saved workflows catalog plus unregistered inline run snapshots.
///
/// # Errors
///
/// Returns `ApiError` on store failure.
pub async fn workflows(
    State(state): State<WebState>,
    Extension(auth): Extension<AuthContext>,
    Extension(csrf): Extension<CsrfToken>,
) -> Result<Response, ApiError> {
    let saved = state
        .api
        .workflow_store
        .list_workflows(&auth, None, MAX_WORKFLOWS_LIST_LIMIT)
        .await
        .map_err(store_err)?
        .into_iter()
        .map(|w| SavedRow {
            id: w.id.to_string(),
            name: w.name,
            description: w.description,
            latest_revision: w.latest_revision,
            created_by: w.created_by,
            updated: fmt_ts(w.updated_at),
        })
        .collect();
    let runs = state
        .api
        .run_store
        .list_runs(&auth, MAX_UI_WORKFLOW_RUNS)
        .await
        .map_err(store_err)?;
    let (mut snapshots, mut by_sha): (Vec<SnapshotRow>, HashMap<String, usize>) =
        (Vec::new(), HashMap::new());
    for run in runs.into_iter().filter(|r| r.workflow_id.is_none()) {
        let sha = run.workflow_sha256.as_str().to_owned();
        if let Some(row) = by_sha.get(&sha).and_then(|&i| snapshots.get_mut(i)) {
            row.runs_count += 1;
            continue;
        }
        let def = factory_dsl::parse_and_validate(&run.workflow_yaml).ok();
        by_sha.insert(sha.clone(), snapshots.len());
        snapshots.push(SnapshotRow {
            name: def.as_ref().map_or(run.workflow_name, |d| d.name.clone()),
            schema: def
                .as_ref()
                .map_or_else(|| "—".to_owned(), |d| d.version.clone()),
            states_count: def.map_or(0, |d| d.states.len()),
            sha_short: sha.chars().take(12).collect(),
            sha256: sha,
            runs_count: 1,
            latest_run: fmt_ts(run.created_at),
        });
    }
    render_html(&WorkflowsTemplate {
        csrf_token: csrf.0,
        saved,
        snapshots,
    })
}

/// `GET /ui/workflows/{workflow_id}?revision=N` — saved workflow detail & revision history.
///
/// # Errors
///
/// Returns `ApiError` on store failure or unknown workflow.
pub async fn workflow_detail(
    State(state): State<WebState>,
    Extension(auth): Extension<AuthContext>,
    Extension(csrf): Extension<CsrfToken>,
    Path(id): Path<Uuid>,
    Query(query): Query<RevisionQuery>,
) -> Result<Response, ApiError> {
    let wf_id = WorkflowId::from_uuid(id);
    let (detail, rev) = load_revision(&state, &auth, wf_id, query.revision).await?;
    let revisions = state
        .api
        .workflow_store
        .list_workflow_revisions(&auth, wf_id, MAX_WORKFLOWS_LIST_LIMIT)
        .await
        .map_err(store_err)?
        .into_iter()
        .map(|r| RevisionRow {
            revision: r.revision,
            sha_short: r.workflow_sha256.as_str().chars().take(12).collect(),
            created_by: r.created_by,
            created: fmt_ts(r.created_at),
            active: r.revision == rev.revision,
        })
        .collect();
    let runs = state
        .api
        .workflow_store
        .list_runs_for_workflow(&auth, wf_id, MAX_UI_RUNS)
        .await
        .map_err(store_err)?
        .into_iter()
        .map(RunRow::from)
        .collect();
    let (schema, start_at, ordered_stages, state_table) = fill_from_yaml(&rev.workflow_yaml);
    render_html(&WorkflowDetailTemplate {
        csrf_token: csrf.0,
        workflow_id: Some(id.to_string()),
        name: detail.workflow.name,
        description: detail.workflow.description,
        schema,
        start_at,
        sha256: rev.workflow_sha256.as_str().to_owned(),
        source: format!("Saved · r{}", rev.revision),
        revision: Some(rev.revision),
        latest_revision: Some(detail.workflow.latest_revision),
        archived_at: detail.workflow.archived_at.map(fmt_ts),
        revisions,
        stages: ordered_stages,
        states: state_table,
        runs,
        yaml: rev.workflow_yaml,
    })
}

/// `GET /ui/workflows/snapshots/{sha256}` — read-only view for historical inline run snapshots.
///
/// # Errors
///
/// Returns `ApiError` on store failure or unknown snapshot.
pub async fn workflow_snapshot(
    State(state): State<WebState>,
    Extension(auth): Extension<AuthContext>,
    Extension(csrf): Extension<CsrfToken>,
    Path(sha256): Path<String>,
) -> Result<Response, ApiError> {
    let runs = find_snapshot_runs(&state, &auth, &sha256).await?;
    let Some(first) = runs.first() else {
        return Err(ApiError::not_found("snapshot not found"));
    };
    let (yaml, fallback) = (first.workflow_yaml.clone(), first.workflow_name.clone());
    let name = factory_dsl::parse_and_validate(&yaml).map_or(fallback, |d| d.name);
    let (schema, start_at, ordered_stages, state_table) = fill_from_yaml(&yaml);
    render_html(&WorkflowDetailTemplate {
        csrf_token: csrf.0,
        workflow_id: None,
        name,
        description: String::new(),
        schema,
        start_at,
        sha256,
        source: "Inline snapshot".to_owned(),
        revision: None,
        latest_revision: None,
        archived_at: None,
        revisions: Vec::new(),
        stages: ordered_stages,
        states: state_table,
        runs: runs.into_iter().map(RunRow::from).collect(),
        yaml,
    })
}

/// `GET /ui/workflows/new` — editor initialized with a starter template or inline run snapshot.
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
    let yaml = match q.from_snapshot {
        Some(raw) => find_snapshot_runs(&state, &auth, &raw)
            .await?
            .into_iter()
            .next()
            .map_or_else(|| STARTER_YAML.to_owned(), |r| r.workflow_yaml),
        None => STARTER_YAML.to_owned(),
    };
    let def = factory_dsl::parse_and_validate(&yaml).ok();
    let payload = json!({ "mode": "new", "csrfToken": csrf.0, "yaml": yaml, "def": def, "layout": null, "name": def.as_ref().map_or("", |d| d.name.as_str()), "description": "", "archived": false });
    editor_page(
        csrf.0,
        "New Workflow".to_owned(),
        "/ui/workflows".to_owned(),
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
    let def = factory_dsl::parse_and_validate(&rev.workflow_yaml).ok();
    let payload = json!({ "mode": "edit", "workflowId": id, "csrfToken": csrf.0, "name": detail.workflow.name, "description": detail.workflow.description, "editingRevision": rev.revision, "latestRevision": detail.workflow.latest_revision, "latestSha256": detail.revision.workflow_sha256.as_str(), "archived": detail.workflow.archived_at.is_some(), "yaml": rev.workflow_yaml, "def": def, "layout": rev.layout.map(WorkflowLayoutDto::from) });
    editor_page(
        csrf.0,
        format!("Edit {} (r{})", detail.workflow.name, rev.revision),
        format!("/ui/workflows/{id}"),
        &payload,
    )
}

/// `POST /ui/workflows/validate` — stateless live validation & AST ↔ YAML conversion.
///
/// # Errors
///
/// Returns `ApiError` when the CSRF check fails.
pub async fn workflow_validate(
    Extension(csrf): Extension<CsrfToken>,
    headers: HeaderMap,
    Json(req): Json<UiValidateRequest>,
) -> Result<Response, ApiError> {
    check_csrf(&csrf, &headers)?;
    let invalid = |msg: String| Ok(Json(json!({ "valid": false, "error": msg })).into_response());
    let (def, out_yaml) = match (req.yaml, req.def) {
        (Some(yaml), None) if yaml.len() > MAX_WORKFLOW_YAML_BYTES => {
            return invalid(format!("YAML exceeds {MAX_WORKFLOW_YAML_BYTES} bytes"));
        }
        (Some(yaml), None) => match factory_dsl::parse_and_validate(&yaml) {
            Ok(d) => (d, None),
            Err(e) => return invalid(e.to_string()),
        },
        (None, Some(val)) => {
            let d: WorkflowDef = match serde_json::from_value(val) {
                Ok(d) => d,
                Err(e) => return invalid(e.to_string()),
            };
            if let Err(e) = factory_dsl::validate(&d) {
                return invalid(e.to_string());
            }
            match factory_dsl::to_yaml(&d) {
                Ok(y) => (d, Some(y)),
                Err(e) => return invalid(e.to_string()),
            }
        }
        _ => {
            return Err(ApiError::bad_request(
                "provide exactly one of `yaml` or `def`",
            ));
        }
    };
    let sha =
        factory_dsl::canonical_sha256(&def).map_err(|e| ApiError::unprocessable(e.to_string()))?;
    Ok(
        Json(json!({ "valid": true, "def": def, "yaml": out_yaml, "canonical_sha256": sha }))
            .into_response(),
    )
}

/// `POST /ui/workflows` — create a new saved workflow (`r1`).
///
/// # Errors
///
/// Returns `ApiError` on CSRF check, validation, or store failure.
pub async fn create_workflow(
    State(state): State<WebState>,
    Extension(auth): Extension<AuthContext>,
    Extension(csrf): Extension<CsrfToken>,
    headers: HeaderMap,
    Json(body): Json<CreateWorkflowApiRequest>,
) -> Result<Response, ApiError> {
    check_csrf(&csrf, &headers)?;
    let domain = body
        .into_domain()
        .map_err(|e| ApiError::unprocessable(e.to_string()))?;
    let outcome = state
        .api
        .workflow_store
        .create_workflow_idempotent(&auth, &idem_key(&headers)?, &domain, state.api.clock.now())
        .await
        .map_err(store_err)?;
    let (st, d) = match outcome {
        IdempotentOutcome::Created(d) => (StatusCode::CREATED, d),
        IdempotentOutcome::Replayed(d) => (StatusCode::OK, d),
    };
    Ok((st, Json(WorkflowDetailResponse::from(d))).into_response())
}

/// `POST /ui/workflows/{workflow_id}/revisions` — publish `rN+1`.
///
/// # Errors
///
/// Returns `ApiError` on CSRF check, validation, or store failure.
pub async fn create_workflow_revision(
    State(state): State<WebState>,
    Extension(auth): Extension<AuthContext>,
    Extension(csrf): Extension<CsrfToken>,
    Path(id): Path<Uuid>,
    headers: HeaderMap,
    Json(body): Json<CreateWorkflowRevisionApiRequest>,
) -> Result<Response, ApiError> {
    check_csrf(&csrf, &headers)?;
    let domain = body
        .into_domain()
        .map_err(|e| ApiError::unprocessable(e.to_string()))?;
    match state.api.workflow_store
        .create_workflow_revision_idempotent(&auth, WorkflowId::from_uuid(id), &idem_key(&headers)?, &domain, state.api.clock.now()).await
    {
        Ok(IdempotentOutcome::Created(r)) => Ok((StatusCode::CREATED, Json(WorkflowRevisionResponse::from(r))).into_response()),
        Ok(IdempotentOutcome::Replayed(r)) => Ok((StatusCode::OK, Json(WorkflowRevisionResponse::from(r))).into_response()),
        Err(StoreError::WorkflowRevisionConflict { actual, .. }) => Ok((StatusCode::CONFLICT, Json(json!({ "error": format!("Revision conflict: workflow is now at r{actual}"), "actual_revision": actual }))).into_response()),
        Err(StoreError::WorkflowArchived(_)) => Ok((StatusCode::CONFLICT, Json(json!({ "error": "Workflow is archived and cannot be modified", "archived": true }))).into_response()),
        Err(e) => Err(store_err(e)),
    }
}

/// `POST /ui/workflows/{workflow_id}/delete` — archive (soft-delete) workflow → `303` to `/ui/workflows`.
///
/// # Errors
///
/// Returns `ApiError` on CSRF check or store failure.
pub async fn delete_workflow(
    State(state): State<WebState>,
    Extension(auth): Extension<AuthContext>,
    Extension(csrf): Extension<CsrfToken>,
    Path(id): Path<Uuid>,
    Form(form): Form<ArchiveWorkflowForm>,
) -> Result<Redirect, ApiError> {
    if !csrf_matches(&csrf, Some(&form.csrf_token)) {
        return Err(csrf_error());
    }
    state
        .api
        .workflow_store
        .archive_workflow(&auth, WorkflowId::from_uuid(id), state.api.clock.now())
        .await
        .map_err(store_err)?;
    Ok(Redirect::to("/ui/workflows"))
}
