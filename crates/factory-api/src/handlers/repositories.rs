//! `/v1/forge/connections` and `/v1/repositories` endpoints. Tenant always
//! comes from the bearer `AuthContext`; cross-tenant ids 404, and writes are
//! admin-only (enforced by the store).

// Handler rustdoc becomes the OpenAPI description; errors are the documented
// `responses`, so a `# Errors` section would only leak into the spec.
#![allow(clippy::missing_errors_doc)]

use axum::Json;
use axum::extract::{Extension, Path, Query, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use factory_core::identity::AuthContext;
use factory_core::ids::{ForgeConnectionId, RepositoryId};
use factory_core::repository::{MAX_REPOSITORIES_PAGE, NewRepository};
use serde::Deserialize;
use utoipa::IntoParams;
use uuid::Uuid;

use crate::ApiState;
use crate::dto::{
    AuthorizeForgeConnectionRequest, CreateRepositoryRequest, ForgeAuthorizationResponse,
    ForgeConnectionListResponse, RepositoryListResponse, RepositoryResponse,
    UpdateRepositoryRequest,
};
use crate::error::{ApiError, ProblemDetails};
use crate::forge_connect;
use crate::handlers::{ApiJson, validate_limit};

#[derive(Debug, Deserialize, IntoParams)]
#[serde(deny_unknown_fields)]
pub struct ListRepositoriesQuery {
    /// Maximum number of repositories to return (default 100).
    #[param(minimum = 1, maximum = 500)]
    pub limit: Option<u32>,
}

/// Start connecting a GitHub App installation (tenant admin only). The
/// browser that opens the returned URL must be signed in to Factory as the
/// same user and tenant.
#[utoipa::path(
    post, path = "/v1/forge/connections/authorize", tag = "repositories",
    security(("bearer" = [])),
    request_body = AuthorizeForgeConnectionRequest,
    responses(
        (status = 200, description = "Where to authorize", body = ForgeAuthorizationResponse),
        (status = 400, description = "Malformed request", body = ProblemDetails, content_type = "application/problem+json"),
        (status = 401, description = "Unauthorized", body = ProblemDetails, content_type = "application/problem+json"),
        (status = 403, description = "Tenant admin role required", body = ProblemDetails, content_type = "application/problem+json"),
        (status = 422, description = "Validation error", body = ProblemDetails, content_type = "application/problem+json"),
        (status = 503, description = "No GitHub App configured", body = ProblemDetails, content_type = "application/problem+json"),
    )
)]
pub async fn authorize_forge_connection(
    State(state): State<ApiState>,
    Extension(auth): Extension<AuthContext>,
    ApiJson(body): ApiJson<AuthorizeForgeConnectionRequest>,
) -> Result<Json<ForgeAuthorizationResponse>, ApiError> {
    Ok(Json(
        forge_connect::start(&state, &auth, body.account).await?,
    ))
}

/// List the tenant's connected GitHub App installations.
#[utoipa::path(
    get, path = "/v1/forge/connections", tag = "repositories",
    security(("bearer" = [])),
    responses(
        (status = 200, description = "Connections", body = ForgeConnectionListResponse),
        (status = 401, description = "Unauthorized", body = ProblemDetails, content_type = "application/problem+json"),
    )
)]
pub async fn list_forge_connections(
    State(state): State<ApiState>,
    Extension(auth): Extension<AuthContext>,
) -> Result<Json<ForgeConnectionListResponse>, ApiError> {
    let connections = state.repository_store.list_connections(&auth).await?;
    Ok(Json(ForgeConnectionListResponse {
        connections: connections.into_iter().map(Into::into).collect(),
    }))
}

/// Disconnect an installation and remove its repositories (tenant admin only).
#[utoipa::path(
    delete, path = "/v1/forge/connections/{connection_id}", tag = "repositories",
    security(("bearer" = [])),
    params(("connection_id" = Uuid, Path, description = "Connection UUID")),
    responses(
        (status = 204, description = "Disconnected"),
        (status = 401, description = "Unauthorized", body = ProblemDetails, content_type = "application/problem+json"),
        (status = 403, description = "Tenant admin role required", body = ProblemDetails, content_type = "application/problem+json"),
        (status = 404, description = "Connection not found", body = ProblemDetails, content_type = "application/problem+json"),
    )
)]
pub async fn delete_forge_connection(
    State(state): State<ApiState>,
    Extension(auth): Extension<AuthContext>,
    Path(connection_id): Path<Uuid>,
) -> Result<StatusCode, ApiError> {
    state
        .repository_store
        .disconnect(
            &auth,
            ForgeConnectionId::from_uuid(connection_id),
            state.clock.now(),
        )
        .await?;
    Ok(StatusCode::NO_CONTENT)
}

/// Register a repository of a connected installation (tenant admin only).
#[utoipa::path(
    post, path = "/v1/repositories", tag = "repositories",
    security(("bearer" = [])),
    request_body = CreateRepositoryRequest,
    responses(
        (status = 201, description = "Registered repository", body = RepositoryResponse),
        (status = 400, description = "Malformed request", body = ProblemDetails, content_type = "application/problem+json"),
        (status = 401, description = "Unauthorized", body = ProblemDetails, content_type = "application/problem+json"),
        (status = 403, description = "Tenant admin role required", body = ProblemDetails, content_type = "application/problem+json"),
        (status = 404, description = "Connection or default workflow not found", body = ProblemDetails, content_type = "application/problem+json"),
        (status = 409, description = "Already registered, access revoked, or workflow archived", body = ProblemDetails, content_type = "application/problem+json"),
        (status = 422, description = "Validation error or repository not accessible", body = ProblemDetails, content_type = "application/problem+json"),
        (status = 503, description = "GitHub unavailable or no App configured", body = ProblemDetails, content_type = "application/problem+json"),
    )
)]
pub async fn create_repository(
    State(state): State<ApiState>,
    Extension(auth): Extension<AuthContext>,
    ApiJson(body): ApiJson<CreateRepositoryRequest>,
) -> Result<Response, ApiError> {
    // Refused before any call to the forge; the store checks again.
    auth.require_admin("registering repositories")?;
    let (connection_id, name, settings) = body.into_parts()?;
    let connection = state
        .repository_store
        .get_connection(&auth, connection_id)
        .await?;
    let forge = forge_connect::connect_api(&state)?;
    let found = forge
        .find_repository(connection.installation_id, &connection.account_login, &name)
        .await?;
    let repository = state
        .repository_store
        .create_repository(
            &auth,
            &NewRepository {
                connection_id,
                forge_repository_id: found.forge_repository_id,
                owner: found.owner,
                name: found.name,
                clone_url: found.clone_url,
                settings,
            },
            state.clock.now(),
        )
        .await?;
    Ok((
        StatusCode::CREATED,
        Json(RepositoryResponse::from(repository)),
    )
        .into_response())
}

/// List the tenant's repositories.
#[utoipa::path(
    get, path = "/v1/repositories", tag = "repositories",
    security(("bearer" = [])),
    params(ListRepositoriesQuery),
    responses(
        (status = 200, description = "Repositories", body = RepositoryListResponse),
        (status = 401, description = "Unauthorized", body = ProblemDetails, content_type = "application/problem+json"),
        (status = 422, description = "Invalid query parameter", body = ProblemDetails, content_type = "application/problem+json"),
    )
)]
pub async fn list_repositories(
    State(state): State<ApiState>,
    Extension(auth): Extension<AuthContext>,
    Query(query): Query<ListRepositoriesQuery>,
) -> Result<Json<RepositoryListResponse>, ApiError> {
    let limit = validate_limit(query.limit, 100, MAX_REPOSITORIES_PAGE)?;
    let repositories = state
        .repository_store
        .list_repositories(&auth, limit)
        .await?;
    Ok(Json(RepositoryListResponse {
        repositories: repositories.into_iter().map(Into::into).collect(),
    }))
}

/// Fetch one repository.
#[utoipa::path(
    get, path = "/v1/repositories/{repository_id}", tag = "repositories",
    security(("bearer" = [])),
    params(("repository_id" = Uuid, Path, description = "Repository UUID")),
    responses(
        (status = 200, description = "Repository", body = RepositoryResponse),
        (status = 401, description = "Unauthorized", body = ProblemDetails, content_type = "application/problem+json"),
        (status = 404, description = "Repository not found", body = ProblemDetails, content_type = "application/problem+json"),
    )
)]
pub async fn get_repository(
    State(state): State<ApiState>,
    Extension(auth): Extension<AuthContext>,
    Path(repository_id): Path<Uuid>,
) -> Result<Json<RepositoryResponse>, ApiError> {
    let repository = state
        .repository_store
        .get_repository(&auth, RepositoryId::from_uuid(repository_id))
        .await?;
    Ok(Json(repository.into()))
}

/// Change a repository's settings (tenant admin only).
#[utoipa::path(
    patch, path = "/v1/repositories/{repository_id}", tag = "repositories",
    security(("bearer" = [])),
    params(("repository_id" = Uuid, Path, description = "Repository UUID")),
    request_body = UpdateRepositoryRequest,
    responses(
        (status = 200, description = "Updated repository", body = RepositoryResponse),
        (status = 400, description = "Malformed request", body = ProblemDetails, content_type = "application/problem+json"),
        (status = 401, description = "Unauthorized", body = ProblemDetails, content_type = "application/problem+json"),
        (status = 403, description = "Tenant admin role required", body = ProblemDetails, content_type = "application/problem+json"),
        (status = 404, description = "Repository or default workflow not found", body = ProblemDetails, content_type = "application/problem+json"),
        (status = 409, description = "Default workflow is archived", body = ProblemDetails, content_type = "application/problem+json"),
        (status = 422, description = "Validation error", body = ProblemDetails, content_type = "application/problem+json"),
    )
)]
pub async fn update_repository(
    State(state): State<ApiState>,
    Extension(auth): Extension<AuthContext>,
    Path(repository_id): Path<Uuid>,
    ApiJson(body): ApiJson<UpdateRepositoryRequest>,
) -> Result<Json<RepositoryResponse>, ApiError> {
    let id = RepositoryId::from_uuid(repository_id);
    let current = state.repository_store.get_repository(&auth, id).await?;
    let settings = body.apply(current.settings)?;
    let updated = state
        .repository_store
        .update_repository(&auth, id, &settings, state.clock.now())
        .await?;
    Ok(Json(updated.into()))
}

/// Remove a repository (tenant admin only). Past runs keep their history.
#[utoipa::path(
    delete, path = "/v1/repositories/{repository_id}", tag = "repositories",
    security(("bearer" = [])),
    params(("repository_id" = Uuid, Path, description = "Repository UUID")),
    responses(
        (status = 204, description = "Removed"),
        (status = 401, description = "Unauthorized", body = ProblemDetails, content_type = "application/problem+json"),
        (status = 403, description = "Tenant admin role required", body = ProblemDetails, content_type = "application/problem+json"),
        (status = 404, description = "Repository not found", body = ProblemDetails, content_type = "application/problem+json"),
    )
)]
pub async fn delete_repository(
    State(state): State<ApiState>,
    Extension(auth): Extension<AuthContext>,
    Path(repository_id): Path<Uuid>,
) -> Result<StatusCode, ApiError> {
    state
        .repository_store
        .archive_repository(
            &auth,
            RepositoryId::from_uuid(repository_id),
            state.clock.now(),
        )
        .await?;
    Ok(StatusCode::NO_CONTENT)
}
