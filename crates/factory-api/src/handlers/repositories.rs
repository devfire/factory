//! `/v1/forge/connections` and `/v1/repositories` endpoints. Tenant always
//! comes from the bearer `AuthContext`; cross-tenant ids 404, and writes are
//! admin-only (enforced by the store).

use axum::Json;
use axum::extract::{Extension, State};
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
    ForgeConnectionListResponse, RepositoryListResponse, RepositoryResponse, ResolvedRefResponse,
    UpdateRepositoryRequest, forge_git_ref,
};
use crate::error::{ApiError, ProblemDetails};
use crate::forge_connect;
use crate::handlers::{ApiJson, ApiPath, ApiQuery, validate_limit};

#[derive(Debug, Deserialize, IntoParams)]
#[serde(deny_unknown_fields)]
#[into_params(parameter_in = Query)]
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
        (status = 403, description = "Tenant admin role required", body = ProblemDetails),
        (status = 422, description = "Validation error", body = ProblemDetails),
        (status = 503, description = "No GitHub App configured", body = ProblemDetails),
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
        (status = 403, description = "Tenant admin role required", body = ProblemDetails),
        (status = 404, description = "Connection not found", body = ProblemDetails),
    )
)]
pub async fn delete_forge_connection(
    State(state): State<ApiState>,
    Extension(auth): Extension<AuthContext>,
    ApiPath(connection_id): ApiPath<Uuid>,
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
        (status = 403, description = "Tenant admin role required", body = ProblemDetails),
        (status = 404, description = "Connection or default workflow not found", body = ProblemDetails),
        (status = 409, description = "Already registered, access revoked, or workflow archived", body = ProblemDetails),
        (status = 422, description = "Validation error or repository not accessible", body = ProblemDetails),
        (status = 503, description = "GitHub unavailable or no App configured", body = ProblemDetails),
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
        (status = 422, description = "Invalid query parameter", body = ProblemDetails),
    )
)]
pub async fn list_repositories(
    State(state): State<ApiState>,
    Extension(auth): Extension<AuthContext>,
    ApiQuery(query): ApiQuery<ListRepositoriesQuery>,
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
        (status = 404, description = "Repository not found", body = ProblemDetails),
    )
)]
pub async fn get_repository(
    State(state): State<ApiState>,
    Extension(auth): Extension<AuthContext>,
    ApiPath(repository_id): ApiPath<Uuid>,
) -> Result<Json<RepositoryResponse>, ApiError> {
    let repository = state
        .repository_store
        .get_repository(&auth, RepositoryId::from_uuid(repository_id))
        .await?;
    Ok(Json(repository.into()))
}

#[derive(Debug, Deserialize, IntoParams)]
#[serde(deny_unknown_fields)]
#[into_params(parameter_in = Query)]
pub struct ResolveRefQuery {
    /// `HEAD`, a branch or tag name, `refs/heads/...` or `refs/tags/...`.
    #[serde(rename = "ref")]
    #[param(rename = "ref", min_length = 1, max_length = 255)]
    pub git_ref: String,
}

/// The commit a ref of a registered repository points at, read through the
/// GitHub App. Only for callers who may start runs against the repository.
#[utoipa::path(
    get, path = "/v1/repositories/{repository_id}/commit", tag = "repositories",
    operation_id = "resolve_repository_ref",
    security(("bearer" = [])),
    params(("repository_id" = Uuid, Path, description = "Repository UUID"), ResolveRefQuery),
    responses(
        (status = 200, description = "Resolved commit", body = ResolvedRefResponse),
        (status = 403, description = "Not permitted to run against this repository", body = ProblemDetails),
        (status = 404, description = "Repository not found", body = ProblemDetails),
        (status = 409, description = "The App lost access to the repository", body = ProblemDetails),
        (status = 422, description = "Invalid or unknown ref", body = ProblemDetails),
        (status = 503, description = "GitHub unavailable or no App configured", body = ProblemDetails),
    )
)]
pub async fn resolve_repository_ref(
    State(state): State<ApiState>,
    Extension(auth): Extension<AuthContext>,
    ApiPath(repository_id): ApiPath<Uuid>,
    ApiQuery(query): ApiQuery<ResolveRefQuery>,
) -> Result<Json<ResolvedRefResponse>, ApiError> {
    let id = RepositoryId::from_uuid(repository_id);
    let repository = state.repository_store.get_repository(&auth, id).await?;
    if !repository.settings.run_access.permits(&auth) {
        return Err(ApiError::forbidden(
            "you may not start runs against this repository",
        ));
    }
    let reference = forge_git_ref(&query.git_ref)?;
    let forge = forge_connect::connect_api(&state)?;
    let grant = state
        .repository_store
        .repository_grant(auth.tenant_id, id)
        .await?;
    let sha = forge.resolve_commit(&grant, &reference).await?;
    Ok(Json(ResolvedRefResponse {
        git_ref: query.git_ref,
        base_commit_sha: sha.to_string(),
    }))
}

/// Change a repository's settings (tenant admin only).
#[utoipa::path(
    patch, path = "/v1/repositories/{repository_id}", tag = "repositories",
    security(("bearer" = [])),
    params(("repository_id" = Uuid, Path, description = "Repository UUID")),
    request_body = UpdateRepositoryRequest,
    responses(
        (status = 200, description = "Updated repository", body = RepositoryResponse),
        (status = 403, description = "Tenant admin role required", body = ProblemDetails),
        (status = 404, description = "Repository or default workflow not found", body = ProblemDetails),
        (status = 409, description = "Default workflow is archived", body = ProblemDetails),
        (status = 422, description = "Validation error", body = ProblemDetails),
    )
)]
pub async fn update_repository(
    State(state): State<ApiState>,
    Extension(auth): Extension<AuthContext>,
    ApiPath(repository_id): ApiPath<Uuid>,
    ApiJson(body): ApiJson<UpdateRepositoryRequest>,
) -> Result<Json<RepositoryResponse>, ApiError> {
    let updated = state
        .repository_store
        .update_repository(
            &auth,
            RepositoryId::from_uuid(repository_id),
            body.into_patch()?,
            state.clock.now(),
        )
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
        (status = 403, description = "Tenant admin role required", body = ProblemDetails),
        (status = 404, description = "Repository not found", body = ProblemDetails),
    )
)]
pub async fn delete_repository(
    State(state): State<ApiState>,
    Extension(auth): Extension<AuthContext>,
    ApiPath(repository_id): ApiPath<Uuid>,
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
