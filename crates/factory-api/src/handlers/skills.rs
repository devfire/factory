//! `/v1/skills` endpoints: tenant-scoped `SKILL.md` definitions.
//! Tenant always comes from the bearer `AuthContext`; cross-tenant ids
//! 404 via the store's tenant-scoped fetch. Writes require tenant-admin.

use axum::Json;
use axum::extract::{Extension, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use factory_core::error::StoreError;
use factory_core::identity::AuthContext;
use factory_core::ids::SkillId;
use uuid::Uuid;

use crate::ApiState;
use crate::dto::{
    CreateSkillApiRequest, ParseSkillApiRequest, ParsedSkillResponse, PatchSkillApiRequest,
    SkillListResponse, SkillResponse,
};
use crate::error::{ApiError, ProblemDetails};
use serde::Deserialize;
use utoipa::IntoParams;

use crate::handlers::{
    ApiJson, ApiPath, ApiQuery, decode_skill_cursor, encode_skill_cursor, keyset_page,
    validate_limit,
};
use crate::services::skills::parse_import;

/// Query parameters for the skills list.
#[derive(Debug, Deserialize, IntoParams)]
#[serde(deny_unknown_fields)]
#[into_params(parameter_in = Query)]
pub struct ListSkillsQuery {
    /// Maximum number of skills to return (1..=200, default 50).
    #[param(minimum = 1, maximum = 200)]
    pub limit: Option<u32>,
    /// Opaque cursor returned as `next_cursor` by the previous page.
    pub cursor: Option<String>,
}

/// List the caller's tenant skills (name-ordered).
#[utoipa::path(
    get, path = "/v1/skills", tag = "skills",
    security(("bearer" = [])),
    params(ListSkillsQuery),
    responses(
        (status = 200, description = "Own tenant's skills", body = SkillListResponse),
        (status = 422, description = "Invalid query parameter", body = ProblemDetails)
    )
)]
pub async fn list_skills(
    State(state): State<ApiState>,
    Extension(auth): Extension<AuthContext>,
    ApiQuery(query): ApiQuery<ListSkillsQuery>,
) -> Result<Json<SkillListResponse>, ApiError> {
    // The store fetches one pad row beyond the API page limit.
    let limit = validate_limit(
        query.limit,
        50,
        factory_core::skill::MAX_SKILLS_PAGE_QUERY - 1,
    )?;
    let after = decode_skill_cursor(query.cursor.as_deref())?;
    let skills = state.skills().list(&auth, limit + 1, after).await?;
    let (skills, next_cursor) = keyset_page(skills, limit, encode_skill_cursor);
    let skills = skills
        .iter()
        .map(|skill| SkillResponse::try_from(skill).map_err(StoreError::from))
        .collect::<Result<_, _>>()?;
    Ok(Json(SkillListResponse {
        skills,
        next_cursor,
    }))
}

/// Parse a `SKILL.md` document and render it canonically, storing nothing.
#[utoipa::path(
    post, path = "/v1/skills/parse", tag = "skills",
    security(("bearer" = [])),
    request_body = ParseSkillApiRequest,
    responses(
        (status = 200, description = "Parsed skill", body = ParsedSkillResponse),
        (status = 422, description = "Invalid SKILL.md", body = ProblemDetails),
    )
)]
pub async fn parse_skill(
    ApiJson(body): ApiJson<ParseSkillApiRequest>,
) -> Result<Json<ParsedSkillResponse>, ApiError> {
    Ok(Json(parse_import(&body.markdown)?.into()))
}

/// Create a skill from a raw `SKILL.md` document (tenant admin only).
#[utoipa::path(
    post, path = "/v1/skills", tag = "skills",
    security(("bearer" = [])),
    request_body = CreateSkillApiRequest,
    responses(
        (status = 201, description = "Created skill", body = SkillResponse),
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
    let skill = state.skills().create(&auth, body.markdown).await?;
    let skill = SkillResponse::try_from(&skill).map_err(StoreError::from)?;
    Ok((StatusCode::CREATED, Json(skill)).into_response())
}

/// Fetch one skill in the caller's tenant.
#[utoipa::path(
    get, path = "/v1/skills/{id}", tag = "skills",
    security(("bearer" = [])),
    params(("id" = Uuid, Path, description = "Skill UUID")),
    responses(
        (status = 200, description = "Skill", body = SkillResponse),
        (status = 404, description = "Skill not found in caller's tenant", body = ProblemDetails),
    )
)]
pub async fn get_skill(
    State(state): State<ApiState>,
    Extension(auth): Extension<AuthContext>,
    ApiPath(id): ApiPath<Uuid>,
) -> Result<Json<SkillResponse>, ApiError> {
    let skill = state.skills().get(&auth, SkillId::from_uuid(id)).await?;
    let skill = SkillResponse::try_from(&skill).map_err(StoreError::from)?;
    Ok(Json(skill))
}

/// Patch a skill's description and/or document (tenant admin only).
#[utoipa::path(
    patch, path = "/v1/skills/{id}", tag = "skills",
    security(("bearer" = [])),
    params(("id" = Uuid, Path, description = "Skill UUID")),
    request_body = PatchSkillApiRequest,
    responses(
        (status = 200, description = "Updated skill", body = SkillResponse),
        (status = 403, description = "Tenant admin role required", body = ProblemDetails),
        (status = 404, description = "Skill not found in caller's tenant", body = ProblemDetails),
        (status = 422, description = "Validation error", body = ProblemDetails),
    )
)]
pub async fn patch_skill(
    State(state): State<ApiState>,
    Extension(auth): Extension<AuthContext>,
    ApiPath(id): ApiPath<Uuid>,
    ApiJson(body): ApiJson<PatchSkillApiRequest>,
) -> Result<Json<SkillResponse>, ApiError> {
    let skill = state
        .skills()
        .patch(&auth, SkillId::from_uuid(id), body.into())
        .await?;
    let skill = SkillResponse::try_from(&skill).map_err(StoreError::from)?;
    Ok(Json(skill))
}

/// Delete one skill in the caller's tenant (tenant admin only). Run
/// snapshots that captured it keep their own copy.
#[utoipa::path(
    delete, path = "/v1/skills/{id}", tag = "skills",
    security(("bearer" = [])),
    params(("id" = Uuid, Path, description = "Skill UUID")),
    responses(
        (status = 204, description = "Skill deleted"),
        (status = 403, description = "Tenant admin role required", body = ProblemDetails),
        (status = 404, description = "Skill not found in caller's tenant", body = ProblemDetails),
    )
)]
pub async fn delete_skill(
    State(state): State<ApiState>,
    Extension(auth): Extension<AuthContext>,
    ApiPath(id): ApiPath<Uuid>,
) -> Result<StatusCode, ApiError> {
    state.skills().delete(&auth, SkillId::from_uuid(id)).await?;
    Ok(StatusCode::NO_CONTENT)
}
