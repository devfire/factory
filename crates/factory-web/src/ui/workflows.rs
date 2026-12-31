use askama::Template;
use axum::extract::{Extension, Form, Path, Query, State};
use axum::http::HeaderMap;
use axum::response::{Redirect, Response};
use factory_api::dto::{
    CreateWorkflowApiRequest, CreateWorkflowRevisionApiRequest, MAX_WORKFLOWS_LIST_LIMIT,
    WorkflowDetailResponse, WorkflowLayoutDto, WorkflowRevisionResponse,
};
use factory_api::error::ApiError;
use factory_api::handlers::{ApiJson, idempotency_key, idempotent_json};
use factory_api::services::runs::WorkflowSnapshot;
use factory_core::identity::AuthContext;
use factory_core::ids::{McpServerId, WorkflowId};
use factory_core::mcp::{McpServerRecord, WorkflowMcpBinding};
use factory_core::model::{Workflow, WorkflowDetail, WorkflowRevision};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use uuid::Uuid;

use super::common::{
    MAX_UI_RUNS, MAX_UI_WORKFLOW_RUNS, TenantSwitcher, fmt_ts, internal_error, render_html,
    require_csrf, tenant_switcher,
};
use super::rows::RunRow;
use super::states::{WorkflowStateRow, state_rows};
use super::workflow::{Pipeline, preview_pipeline};
use super::workflow_llm_bindings::{LlmBindingRow, LlmProviderOption, load_workflow_llm_bindings};
use crate::WebState;
use crate::auth::CsrfToken;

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

/// One saved workflow: rendered in the SSR table and serialized in the
/// `/ui/workflows/events` SSE snapshot, so the client renders rows
/// identically to the SSR table.
#[derive(Serialize)]
pub(crate) struct SavedRow {
    pub(crate) id: String,
    pub(crate) name: String,
    pub(crate) description: String,
    pub(crate) latest_revision: u32,
    pub(crate) created_by: String,
    pub(crate) updated: String,
}

#[derive(Serialize)]
struct WorkflowsSnapshotJson {
    saved: Vec<SavedRow>,
    total: usize,
    snapshots_total: usize,
}

/// JSON snapshot of the saved-workflow list plus a change signature for
/// SSE dedupe: the signature covers everything the client renders
/// (identity, order, name, description, revision, creator) plus
/// `updated_at`, so creating, revising, or archiving a workflow — or
/// publishing an inline run that adds a snapshot — produces a new emit.
pub(crate) struct WorkflowsSnapshot {
    pub(crate) signature: String,
    pub(crate) json: String,
}

/// Builds a [`WorkflowsSnapshot`] for `saved` plus the unregistered
/// snapshot count shown in the KPI strip.
pub(crate) fn workflows_snapshot(
    saved: &[Workflow],
    snapshots_total: usize,
) -> Result<WorkflowsSnapshot, serde_json::Error> {
    let mut signature = String::new();
    let rows = saved
        .iter()
        .map(|w| {
            signature.push_str(&w.id.to_string());
            signature.push('|');
            signature.push_str(&w.name);
            signature.push('|');
            signature.push_str(&w.description);
            signature.push('|');
            signature.push_str(&w.latest_revision.to_string());
            signature.push('|');
            signature.push_str(&w.created_by);
            signature.push('|');
            signature.push_str(&w.updated_at.to_rfc3339());
            signature.push(';');
            SavedRow {
                id: w.id.to_string(),
                name: w.name.clone(),
                description: w.description.clone(),
                latest_revision: w.latest_revision,
                created_by: w.created_by.clone(),
                updated: fmt_ts(w.updated_at),
            }
        })
        .collect();
    signature.push_str(&snapshots_total.to_string());
    let json = serde_json::to_string(&WorkflowsSnapshotJson {
        total: saved.len(),
        snapshots_total,
        saved: rows,
    })?;
    Ok(WorkflowsSnapshot { signature, json })
}
struct SnapshotRow {
    name: String,
    sha256: String,
    sha_short: String,
    runs_count: u64,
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
    tenant_switcher: TenantSwitcher,
    saved: Vec<SavedRow>,
    snapshots: Vec<SnapshotRow>,
}

pub struct McpBindingRow {
    pub server_id: String,
    pub name: String,
    pub ceiling: String,
}

pub struct McpServerOption {
    pub id: String,
    pub name: String,
    pub bound: bool,
    /// Comma-joined current ceiling, prefilled into the bind form so
    /// re-submitting a bound server cannot silently widen it to all tools.
    /// Empty when unbound or when the binding already allows all tools.
    pub allowed_tools: String,
}

/// The saved-workflow view carries identity, revisions and bindings;
/// an inline snapshot has none of those, so they do not apply rather
/// than being empty. The template asks the view instead of reading
/// `Option` fields that cannot tell "none" from "does not apply".
enum WorkflowView {
    Saved {
        workflow_id: String,
        revision: u32,
        latest_revision: u32,
        archived_at: Option<String>,
        revisions: Vec<RevisionRow>,
        mcp_bindings: Vec<McpBindingRow>,
        mcp_servers: Vec<McpServerOption>,
        llm_bindings: Vec<LlmBindingRow>,
        llm_providers: Vec<LlmProviderOption>,
    },
    Snapshot,
}

impl WorkflowView {
    fn workflow_id(&self) -> Option<&str> {
        match self {
            Self::Saved { workflow_id, .. } => Some(workflow_id),
            Self::Snapshot => None,
        }
    }
    fn revision(&self) -> Option<u32> {
        match self {
            Self::Saved { revision, .. } => Some(*revision),
            Self::Snapshot => None,
        }
    }
    fn latest_revision(&self) -> Option<u32> {
        match self {
            Self::Saved {
                latest_revision, ..
            } => Some(*latest_revision),
            Self::Snapshot => None,
        }
    }
    fn archived_at(&self) -> Option<&str> {
        match self {
            Self::Saved { archived_at, .. } => archived_at.as_deref(),
            Self::Snapshot => None,
        }
    }
    fn revisions(&self) -> &[RevisionRow] {
        match self {
            Self::Saved { revisions, .. } => revisions,
            Self::Snapshot => &[],
        }
    }
    fn mcp_bindings(&self) -> &[McpBindingRow] {
        match self {
            Self::Saved { mcp_bindings, .. } => mcp_bindings,
            Self::Snapshot => &[],
        }
    }
    fn mcp_servers(&self) -> &[McpServerOption] {
        match self {
            Self::Saved { mcp_servers, .. } => mcp_servers,
            Self::Snapshot => &[],
        }
    }
    fn llm_bindings(&self) -> &[LlmBindingRow] {
        match self {
            Self::Saved { llm_bindings, .. } => llm_bindings,
            Self::Snapshot => &[],
        }
    }
    fn llm_providers(&self) -> &[LlmProviderOption] {
        match self {
            Self::Saved { llm_providers, .. } => llm_providers,
            Self::Snapshot => &[],
        }
    }
}

#[derive(Template)]
#[template(path = "workflow.html")]
struct WorkflowDetailTemplate {
    csrf_token: String,
    tenant_switcher: TenantSwitcher,
    is_admin: bool,
    view: WorkflowView,
    name: String,
    description: String,
    schema: String,
    start_at: String,
    sha256: String,
    source: String,
    preview: Option<Pipeline>,
    states: Vec<WorkflowStateRow>,
    runs: Vec<RunRow>,
    yaml: String,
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
pub struct RevisionQuery {
    revision: Option<u32>,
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

async fn load_revision(
    state: &WebState,
    auth: &AuthContext,
    wf_id: WorkflowId,
    req: Option<u32>,
) -> Result<(WorkflowDetail, WorkflowRevision), ApiError> {
    let workflows = state.api.workflows();
    let detail = workflows.get(auth, wf_id).await?;
    let rev = match req {
        None => detail.revision.clone(),
        Some(0) => return Err(ApiError::not_found("workflow revision not found")),
        Some(n) if n == detail.revision.revision => detail.revision.clone(),
        Some(n) => workflows.revision(auth, wf_id, n).await?,
    };
    Ok((detail, rev))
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

fn fill_from_yaml(yaml: &str) -> (String, String, Option<Pipeline>, Vec<WorkflowStateRow>) {
    match factory_dsl::parse_and_validate_existing(yaml) {
        Ok(def) => (
            def.version.clone(),
            def.start_at.clone(),
            Some(preview_pipeline(&def)),
            state_rows(&def),
        ),
        Err(_) => ("—".to_owned(), "—".to_owned(), None, Vec::new()),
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
    // Every saved workflow, not one page of 200: the KPI below is the
    // length of this list, so a cut list would under-report it too.
    let saved = super::common::all_workflows(state.api.workflows(), &auth)
        .await?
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
    // One query for every distinct inline definition, shared with the
    // live stream: the page no longer scans the newest runs and parses
    // each YAML on the async thread, so a saved-workflow run can never
    // push an inline snapshot out of the list (or the count) anymore.
    let snapshots = state
        .api
        .runs()
        .list_inline_snapshots(&auth, MAX_UI_WORKFLOW_RUNS)
        .await?
        .into_iter()
        .map(|snapshot| SnapshotRow {
            sha_short: snapshot.workflow_sha256.as_str().chars().take(12).collect(),
            sha256: snapshot.workflow_sha256.as_str().to_owned(),
            name: snapshot.workflow_name,
            runs_count: snapshot.runs_count,
            latest_run: fmt_ts(snapshot.latest_run_at),
        })
        .collect();
    render_html(&WorkflowsTemplate {
        csrf_token: csrf.0,
        tenant_switcher: tenant_switcher(&state, &auth).await,
        saved,
        snapshots,
    })
}

pub const ALL_TOOLS_COPY: &str =
    "All tools (includes any current and future tools exposed by this server)";

#[must_use]
pub fn ceiling_copy(allowed_tools: Option<&[String]>) -> String {
    match allowed_tools {
        None => ALL_TOOLS_COPY.to_owned(),
        Some(tools) => tools.join(", "),
    }
}

/// Loads the tenant's MCP servers and the bindings of `workflow_id` (none for
/// an unsaved workflow). Store failures propagate: rendered as empty lists
/// they would tell an admin that nothing is bound.
async fn load_mcp(
    state: &WebState,
    auth: &AuthContext,
    workflow_id: Option<Uuid>,
) -> Result<(Vec<WorkflowMcpBinding>, Vec<McpServerRecord>), ApiError> {
    let service = state.api.mcp_servers();
    let bindings = match workflow_id {
        Some(id) => service.workflow_bindings(auth, id).await?,
        None => Vec::new(),
    };
    let servers = service.list(auth).await?;
    Ok((bindings, servers))
}

async fn load_mcp_bindings(
    state: &WebState,
    auth: &AuthContext,
    workflow_id: Uuid,
) -> Result<(Vec<McpBindingRow>, Vec<McpServerOption>), ApiError> {
    let (bindings, servers) = load_mcp(state, auth, Some(workflow_id)).await?;
    let by_server: std::collections::HashMap<_, String> = bindings
        .iter()
        .map(|b| {
            (
                b.mcp_server_id,
                b.allowed_tools
                    .as_deref()
                    .map_or_else(String::new, |tools| tools.join(", ")),
            )
        })
        .collect();
    let bindings = bindings
        .into_iter()
        .map(|b| McpBindingRow {
            server_id: b.mcp_server_id.to_string(),
            ceiling: ceiling_copy(b.allowed_tools.as_deref()),
            name: b.name,
        })
        .collect();
    let servers = servers
        .iter()
        .map(|s| {
            let bound = by_server.contains_key(&s.id);
            McpServerOption {
                id: s.id.to_string(),
                name: s.name.as_str().to_owned(),
                bound,
                allowed_tools: by_server.get(&s.id).cloned().unwrap_or_default(),
            }
        })
        .collect();
    Ok((bindings, servers))
}

async fn editor_mcp_payload(
    state: &WebState,
    auth: &AuthContext,
    workflow_id: Option<Uuid>,
) -> Result<Value, ApiError> {
    let (bindings, servers) = load_mcp(state, auth, workflow_id).await?;
    let list: Vec<Value> = servers
        .iter()
        .map(|s| {
            let binding = bindings.iter().find(|b| b.mcp_server_id == s.id);
            json!({
                "id": s.id.to_string(),
                "name": s.name.as_str(),
                "bound": binding.is_some(),
                "binding_allowed_tools": binding.and_then(|b| b.allowed_tools.clone()),
                "ceiling_copy": binding.map_or_else(|| ALL_TOOLS_COPY.to_owned(), |b| ceiling_copy(b.allowed_tools.as_deref())),
            })
        })
        .collect();
    Ok(Value::Array(list))
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BindMcpForm {
    #[serde(default)]
    csrf_token: String,
    #[serde(default)]
    allowed_tools: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UnbindMcpForm {
    #[serde(default)]
    csrf_token: String,
}

/// Splits the form's comma-separated ceiling. A blank field means all tools;
/// anything else is a list, which the service rejects if it names none.
fn parse_allowed_tools(raw: Option<&str>) -> Option<Vec<String>> {
    let raw = raw.map(str::trim).filter(|s| !s.is_empty())?;
    Some(
        raw.split(',')
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty())
            .collect(),
    )
}

/// `POST /ui/workflows/{workflow_id}/mcp-servers/{server_id}/bind` (admin)
///
/// # Errors
///
/// Returns `ApiError` on CSRF/admin failure, invalid tool names, or store failure.
pub async fn bind_workflow_mcp(
    State(state): State<WebState>,
    Extension(auth): Extension<AuthContext>,
    Extension(csrf): Extension<CsrfToken>,
    Path((workflow_id, server_id)): Path<(Uuid, Uuid)>,
    Form(form): Form<BindMcpForm>,
) -> Result<Redirect, ApiError> {
    require_csrf(&csrf, Some(&form.csrf_token))?;
    state
        .api
        .mcp_servers()
        .bind_workflow(
            &auth,
            workflow_id,
            McpServerId::from_uuid(server_id),
            parse_allowed_tools(form.allowed_tools.as_deref()),
        )
        .await?;
    Ok(Redirect::to(&format!("/ui/workflows/{workflow_id}")))
}

/// `POST /ui/workflows/{workflow_id}/mcp-servers/{server_id}/unbind` (admin)
///
/// # Errors
///
/// Returns `ApiError` on CSRF/admin failure or store failure.
pub async fn unbind_workflow_mcp(
    State(state): State<WebState>,
    Extension(auth): Extension<AuthContext>,
    Extension(csrf): Extension<CsrfToken>,
    Path((workflow_id, server_id)): Path<(Uuid, Uuid)>,
    Form(form): Form<UnbindMcpForm>,
) -> Result<Redirect, ApiError> {
    require_csrf(&csrf, Some(&form.csrf_token))?;
    state
        .api
        .mcp_servers()
        .unbind_workflow(&auth, workflow_id, McpServerId::from_uuid(server_id))
        .await?;
    Ok(Redirect::to(&format!("/ui/workflows/{workflow_id}")))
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
    // Every revision, paging past the single-page limit.
    let mut revision_summaries = Vec::new();
    let mut after = None;
    loop {
        let page = state
            .api
            .workflows()
            .revisions(&auth, wf_id, MAX_WORKFLOWS_LIST_LIMIT, after)
            .await?;
        let done = page.len() < usize::try_from(MAX_WORKFLOWS_LIST_LIMIT).unwrap_or(usize::MAX);
        after = page.last().map(|r| r.revision);
        revision_summaries.extend(page);
        if done {
            break;
        }
    }
    let revisions = revision_summaries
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
        .workflows()
        .runs(&auth, wf_id, MAX_UI_RUNS)
        .await?
        .iter()
        .map(RunRow::from)
        .collect();
    let (schema, start_at, preview, state_table) = fill_from_yaml(&rev.workflow_yaml);
    let (mcp_bindings, mcp_servers) = load_mcp_bindings(&state, &auth, id).await?;
    let (llm_bindings, llm_providers) = load_workflow_llm_bindings(&state, &auth, id).await?;
    render_html(&WorkflowDetailTemplate {
        csrf_token: csrf.0,
        tenant_switcher: tenant_switcher(&state, &auth).await,
        is_admin: auth.role.is_admin(),
        view: WorkflowView::Saved {
            workflow_id: id.to_string(),
            revision: rev.revision,
            latest_revision: detail.workflow.latest_revision,
            archived_at: detail.workflow.archived_at.map(fmt_ts),
            revisions,
            mcp_bindings,
            mcp_servers,
            llm_bindings,
            llm_providers,
        },
        name: detail.workflow.name,
        description: detail.workflow.description,
        schema,
        start_at,
        sha256: rev.workflow_sha256.as_str().to_owned(),
        source: format!("Saved · r{}", rev.revision),
        preview,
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
    let WorkflowSnapshot {
        name,
        workflow_yaml: yaml,
        runs,
        ..
    } = state
        .api
        .runs()
        .snapshot(&auth, &sha256, MAX_UI_WORKFLOW_RUNS)
        .await?;
    let (schema, start_at, preview, state_table) = fill_from_yaml(&yaml);
    render_html(&WorkflowDetailTemplate {
        csrf_token: csrf.0,
        tenant_switcher: tenant_switcher(&state, &auth).await,
        is_admin: auth.role.is_admin(),
        view: WorkflowView::Snapshot,
        name,
        description: String::new(),
        schema,
        start_at,
        sha256,
        source: "Inline snapshot".to_owned(),
        preview,
        states: state_table,
        runs: runs.iter().map(RunRow::from).collect(),
        yaml,
    })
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

fn csrf_header(headers: &HeaderMap) -> Option<&str> {
    headers.get("x-csrf-token").and_then(|v| v.to_str().ok())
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

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::TimeZone;

    fn sample_workflow(name: &str, latest_revision: u32) -> Workflow {
        let now = chrono::Utc
            .with_ymd_and_hms(2026, 12, 21, 12, 0, 0)
            .unwrap();
        Workflow {
            id: WorkflowId::from_uuid(Uuid::new_v4()),
            name: name.to_owned(),
            description: "demo".to_owned(),
            latest_revision,
            archived_at: None,
            created_by: "alice".to_owned(),
            created_at: now,
            updated_at: now,
        }
    }

    #[test]
    fn snapshot_signature_changes_on_create_revise_and_snapshot_count() {
        let empty = workflows_snapshot(&[], 0).unwrap();
        let created = workflows_snapshot(&[sample_workflow("alpha", 1)], 0).unwrap();
        assert_ne!(empty.signature, created.signature);
        let revised =
            workflows_snapshot(&[sample_workflow_rev(&sample_workflow("beta", 2), 3)], 0).unwrap();
        let before =
            workflows_snapshot(&[sample_workflow_rev(&sample_workflow("beta", 2), 2)], 0).unwrap();
        assert_ne!(before.signature, revised.signature);
        let with_snapshots = workflows_snapshot(&[sample_workflow("alpha", 1)], 2).unwrap();
        assert_ne!(created.signature, with_snapshots.signature);
    }

    fn sample_workflow_rev(w: &Workflow, latest_revision: u32) -> Workflow {
        Workflow {
            latest_revision,
            ..w.clone()
        }
    }
}
