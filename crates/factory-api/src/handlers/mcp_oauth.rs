//! `POST /v1/mcp-servers/{id}/oauth/authorize`.

use axum::Json;
use axum::extract::{Extension, State};
use axum::http::HeaderMap;
use factory_core::identity::AuthContext;
use uuid::Uuid;

use crate::ApiState;
use crate::dto::OAuthAuthorizationResponse;
use crate::error::{ApiError, ProblemDetails};
use crate::handlers::ApiPath;
use crate::handlers::llm_enroll::browser_origin;
use crate::mcp_connect;
use crate::origin::{MaybeConnectInfo, connect_peer};

/// Start OAuth for a remote MCP server (tenant admin only). The browser that
/// opens the returned URL must be signed in to Factory as the same user and
/// tenant.
#[utoipa::path(
    post, path = "/v1/mcp-servers/{id}/oauth/authorize", tag = "mcp-servers",
    security(("bearer" = [])),
    params(("id" = Uuid, Path, description = "MCP server id")),
    responses(
        (status = 200, description = "Where to authorize", body = OAuthAuthorizationResponse),
        (status = 403, description = "Tenant admin role required", body = ProblemDetails),
        (status = 404, description = "No such MCP server", body = ProblemDetails),
        (status = 422, description = "The server does not use OAuth", body = ProblemDetails),
        (status = 502, description = "OAuth discovery or registration failed", body = ProblemDetails),
        (status = 503, description = "MCP OAuth is not configured", body = ProblemDetails),
    )
)]
pub async fn authorize_mcp_oauth(
    State(state): State<ApiState>,
    Extension(auth): Extension<AuthContext>,
    peer: MaybeConnectInfo,
    headers: HeaderMap,
    ApiPath(id): ApiPath<Uuid>,
) -> Result<Json<OAuthAuthorizationResponse>, ApiError> {
    let origin = browser_origin(&state, &headers, connect_peer(peer))?;
    Ok(Json(mcp_connect::start(&state, &auth, id, &origin).await?))
}
