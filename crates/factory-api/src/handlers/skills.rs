//! `/v1/skills` endpoints: tenant-scoped `SKILL.md` definitions.
//! Tenant always comes from the bearer `AuthContext`; cross-tenant ids
//! 404 via the store's tenant-scoped fetch. Writes enforce tenant-admin
//! RBAC at the store layer.

use axum::Json;
use axum::extract::{Extension, Path, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use factory_core::identity::AuthContext;
use factory_core::skill::{MAX_SKILLS_PAGE_QUERY, SkillId};
use uuid::Uuid;

use crate::ApiState;
use crate::dto::{CreateSkillApiRequest, PatchSkillApiRequest, SkillListResponse, SkillResponse};
use crate::error::{ApiError, ProblemDetails};
use crate::handlers::ApiJson;

/// List the caller's tenant skills (name-ordered).
///
/// # Errors
/// Returns [`ApiError`] with `401` unauthenticated or on storage failure.
#[utoipa::path(
    get, path = "/v1/skills", tag = "skills",
    security(("bearer" = [])),
    responses(
        (status = 200, description = "Own tenant's skills", body = SkillListResponse),
        (status = 401, description = "Unauthorized", body = ProblemDetails),
    )
)]
pub async fn list_skills(
    State(state): State<ApiState>,
    Extension(auth): Extension<AuthContext>,
) -> Result<Json<SkillListResponse>, ApiError> {
    let skills = state
        .skill_store
        .list_skills(&auth, MAX_SKILLS_PAGE_QUERY)
        .await?;
    Ok(Json(SkillListResponse {
        skills: skills.iter().map(SkillResponse::from).collect(),
    }))
}

/// Create a skill from a raw `SKILL.md` document (tenant admin only).
///
/// # Errors
/// Returns [`ApiError`] with `401` unauthenticated, `403` for non-admin
/// callers, `409` on a name conflict, or `422` on validation failure.
#[utoipa::path(
    post, path = "/v1/skills", tag = "skills",
    security(("bearer" = [])),
    request_body = CreateSkillApiRequest,
    responses(
        (status = 201, description = "Created skill", body = SkillResponse),
        (status = 401, description = "Unauthorized", body = ProblemDetails),
        (status = 403, description = "Tenant admin role required", body = ProblemDetails),
        (status = 409, description = "Skill name conflict", body = ProblemDetails),
        (status = 422, description = "Validation error", body = ProblemDetails),
    )
)]
pub async fn create_skill(
    State(state): State<ApiState>,
    Extension(auth): Extension<AuthContext>,
    ApiJson(body): ApiJson<CreateSkillApiRequest>,
) -> Result<Response, ApiError> {
    let req = body.into_domain()?;
    let skill = state
        .skill_store
        .create_skill(&auth, &req, state.clock.now())
        .await?;
    Ok((StatusCode::CREATED, Json(SkillResponse::from(&skill))).into_response())
}

/// Fetch one skill in the caller's tenant.
///
/// # Errors
/// Returns [`ApiError`] with `401` unauthenticated or `404` for absent
/// or cross-tenant ids.
#[utoipa::path(
    get, path = "/v1/skills/{id}", tag = "skills",
    security(("bearer" = [])),
    params(("id" = Uuid, Path, description = "Skill UUID")),
    responses(
        (status = 200, description = "Skill", body = SkillResponse),
        (status = 401, description = "Unauthorized", body = ProblemDetails),
        (status = 404, description = "Skill not found in caller's tenant", body = ProblemDetails),
    )
)]
pub async fn get_skill(
    State(state): State<ApiState>,
    Extension(auth): Extension<AuthContext>,
    Path(id): Path<Uuid>,
) -> Result<Json<SkillResponse>, ApiError> {
    let skill = state
        .skill_store
        .get_skill(&auth, SkillId::from_uuid(id))
        .await?;
    Ok(Json(SkillResponse::from(&skill)))
}

/// Patch a skill's description and/or document (tenant admin only).
///
/// # Errors
/// Returns [`ApiError`] with `401` unauthenticated, `403` for non-admin
/// callers, `404` for absent ids, or `422` on validation failure.
#[utoipa::path(
    patch, path = "/v1/skills/{id}", tag = "skills",
    security(("bearer" = [])),
    params(("id" = Uuid, Path, description = "Skill UUID")),
    request_body = PatchSkillApiRequest,
    responses(
        (status = 200, description = "Updated skill", body = SkillResponse),
        (status = 401, description = "Unauthorized", body = ProblemDetails),
        (status = 403, description = "Tenant admin role required", body = ProblemDetails),
        (status = 404, description = "Skill not found in caller's tenant", body = ProblemDetails),
        (status = 422, description = "Validation error", body = ProblemDetails),
    )
)]
pub async fn patch_skill(
    State(state): State<ApiState>,
    Extension(auth): Extension<AuthContext>,
    Path(id): Path<Uuid>,
    ApiJson(body): ApiJson<PatchSkillApiRequest>,
) -> Result<Json<SkillResponse>, ApiError> {
    let req = body.into_domain()?;
    let skill = state
        .skill_store
        .patch_skill(&auth, SkillId::from_uuid(id), &req, state.clock.now())
        .await?;
    Ok(Json(SkillResponse::from(&skill)))
}

/// Delete one skill in the caller's tenant (tenant admin only). Run
/// snapshots that captured it keep their own copy.
///
/// # Errors
/// Returns [`ApiError`] with `401` unauthenticated, `403` for non-admin
/// callers, or `404` for absent ids.
#[utoipa::path(
    delete, path = "/v1/skills/{id}", tag = "skills",
    security(("bearer" = [])),
    params(("id" = Uuid, Path, description = "Skill UUID")),
    responses(
        (status = 204, description = "Skill deleted"),
        (status = 401, description = "Unauthorized", body = ProblemDetails),
        (status = 403, description = "Tenant admin role required", body = ProblemDetails),
        (status = 404, description = "Skill not found in caller's tenant", body = ProblemDetails),
    )
)]
pub async fn delete_skill(
    State(state): State<ApiState>,
    Extension(auth): Extension<AuthContext>,
    Path(id): Path<Uuid>,
) -> Result<StatusCode, ApiError> {
    state
        .skill_store
        .delete_skill(&auth, SkillId::from_uuid(id), state.clock.now())
        .await?;
    Ok(StatusCode::NO_CONTENT)
}
