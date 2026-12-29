//! `/v1/intake-rules` endpoints (tenant admin for mutations).

use axum::Json;
use axum::extract::{Extension, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use factory_core::identity::AuthContext;
use factory_core::ids::{IntakeRuleId, RepositoryId};
use serde::Deserialize;
use utoipa::IntoParams;
use uuid::Uuid;

use crate::ApiState;
use crate::dto::{
    CreateIntakeRuleRequest, DEFAULT_WORK_ITEMS_LIMIT, IntakeRuleListResponse, IntakeRuleResponse,
    MAX_WORK_ITEMS_LIMIT, UpdateIntakeRuleRequest,
};
use crate::error::{ApiError, ProblemDetails};
use crate::handlers::{
    ApiJson, ApiPath, ApiQuery, decode_rule_cursor, encode_rule_cursor, keyset_page, validate_limit,
};

#[derive(Debug, Deserialize, IntoParams)]
#[serde(deny_unknown_fields)]
#[into_params(parameter_in = Query)]
pub struct ListIntakeRulesQuery {
    /// Filter by registered repository UUID.
    pub repository_id: Option<Uuid>,
    /// Maximum number of intake rules to return (1..=200, default 50).
    #[param(minimum = 1, maximum = 200)]
    pub limit: Option<u32>,
    /// Opaque pagination cursor from a previous page's `next_cursor`.
    pub cursor: Option<String>,
}

/// Create a new intake rule for a registered repository (tenant admin only).
#[utoipa::path(
    post,
    path = "/v1/intake-rules",
    tag = "intake-rules",
    security(("bearer" = [])),
    request_body = CreateIntakeRuleRequest,
    responses(
        (status = 201, description = "Intake rule created", body = IntakeRuleResponse),
        (status = 403, description = "Tenant admin role required", body = ProblemDetails),
        (status = 404, description = "Repository or workflow not found", body = ProblemDetails),
        (status = 409, description = "Rule name already exists, workflow archived, or tenant cap reached", body = ProblemDetails),
        (status = 422, description = "Validation error", body = ProblemDetails),
    )
)]
pub async fn create_intake_rule(
    State(state): State<ApiState>,
    Extension(auth): Extension<AuthContext>,
    ApiJson(body): ApiJson<CreateIntakeRuleRequest>,
) -> Result<Response, ApiError> {
    // Check role before input validation so non-admins always receive 403.
    auth.require_admin("creating intake rules")?;
    let domain_rule = body.into_domain()?;
    let created = state.intake_rules().create(&auth, &domain_rule).await?;
    Ok((StatusCode::CREATED, Json(IntakeRuleResponse::from(created))).into_response())
}

/// List active intake rules in the tenant.
#[utoipa::path(
    get,
    path = "/v1/intake-rules",
    tag = "intake-rules",
    security(("bearer" = [])),
    params(ListIntakeRulesQuery),
    responses(
        (status = 200, description = "Intake rules list", body = IntakeRuleListResponse),
        (status = 422, description = "Invalid query parameter", body = ProblemDetails),
    )
)]
pub async fn list_intake_rules(
    State(state): State<ApiState>,
    Extension(auth): Extension<AuthContext>,
    ApiQuery(query): ApiQuery<ListIntakeRulesQuery>,
) -> Result<Json<IntakeRuleListResponse>, ApiError> {
    let limit = validate_limit(query.limit, DEFAULT_WORK_ITEMS_LIMIT, MAX_WORK_ITEMS_LIMIT)?;
    let after = decode_rule_cursor(query.cursor.as_deref())?;
    let (rules, next_cursor) = keyset_page(
        state
            .intake_rules()
            .list(
                &auth,
                query.repository_id.map(RepositoryId::from_uuid),
                limit + 1,
                after,
            )
            .await?,
        limit,
        encode_rule_cursor,
    );
    Ok(Json(IntakeRuleListResponse {
        rules: rules.into_iter().map(IntakeRuleResponse::from).collect(),
        next_cursor,
    }))
}

/// Fetch a single intake rule by UUID.
#[utoipa::path(
    get,
    path = "/v1/intake-rules/{rule_id}",
    tag = "intake-rules",
    security(("bearer" = [])),
    params(("rule_id" = Uuid, Path, description = "Intake rule UUID")),
    responses(
        (status = 200, description = "Intake rule", body = IntakeRuleResponse),
        (status = 404, description = "Intake rule not found", body = ProblemDetails),
    )
)]
pub async fn get_intake_rule(
    State(state): State<ApiState>,
    Extension(auth): Extension<AuthContext>,
    ApiPath(rule_id): ApiPath<Uuid>,
) -> Result<Json<IntakeRuleResponse>, ApiError> {
    let rule = state
        .intake_rules()
        .get(&auth, IntakeRuleId::from_uuid(rule_id))
        .await?;
    Ok(Json(rule.into()))
}

/// Update an intake rule's settings (tenant admin only).
#[utoipa::path(
    patch,
    path = "/v1/intake-rules/{rule_id}",
    tag = "intake-rules",
    security(("bearer" = [])),
    params(("rule_id" = Uuid, Path, description = "Intake rule UUID")),
    request_body = UpdateIntakeRuleRequest,
    responses(
        (status = 200, description = "Updated intake rule", body = IntakeRuleResponse),
        (status = 403, description = "Tenant admin role required", body = ProblemDetails),
        (status = 404, description = "Intake rule or workflow not found", body = ProblemDetails),
        (status = 409, description = "Rule name already exists or workflow archived", body = ProblemDetails),
        (status = 422, description = "Validation error", body = ProblemDetails),
    )
)]
pub async fn update_intake_rule(
    State(state): State<ApiState>,
    Extension(auth): Extension<AuthContext>,
    ApiPath(rule_id): ApiPath<Uuid>,
    ApiJson(body): ApiJson<UpdateIntakeRuleRequest>,
) -> Result<Json<IntakeRuleResponse>, ApiError> {
    auth.require_admin("updating intake rules")?;
    let patch = body.into_patch()?;
    let updated = state
        .intake_rules()
        .update(&auth, IntakeRuleId::from_uuid(rule_id), &patch)
        .await?;
    Ok(Json(updated.into()))
}

/// Archive an intake rule (tenant admin only).
#[utoipa::path(
    delete,
    path = "/v1/intake-rules/{rule_id}",
    tag = "intake-rules",
    security(("bearer" = [])),
    params(("rule_id" = Uuid, Path, description = "Intake rule UUID")),
    responses(
        (status = 204, description = "Intake rule archived"),
        (status = 403, description = "Tenant admin role required", body = ProblemDetails),
        (status = 404, description = "Intake rule not found", body = ProblemDetails),
    )
)]
pub async fn delete_intake_rule(
    State(state): State<ApiState>,
    Extension(auth): Extension<AuthContext>,
    ApiPath(rule_id): ApiPath<Uuid>,
) -> Result<StatusCode, ApiError> {
    state
        .intake_rules()
        .delete(&auth, IntakeRuleId::from_uuid(rule_id))
        .await?;
    Ok(StatusCode::NO_CONTENT)
}
