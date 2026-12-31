//! Public key endpoints for receivers of trace export tokens. Unauthenticated
//! and outside `/v1`, with their own concurrency limit and timeout, so a flood
//! starves neither the API nor the health probes.

use std::sync::Arc;
use std::time::Duration;

use axum::Json;
use axum::error_handling::HandleErrorLayer;
use axum::extract::State;
use tokio::sync::Semaphore;
use tower::ServiceBuilder;
use tower::limit::GlobalConcurrencyLimitLayer;
use tower::load_shed::LoadShedLayer;
use tower::timeout::TimeoutLayer;
use utoipa::OpenApi as _;
use utoipa_axum::router::OpenApiRouter;
use utoipa_axum::routes;

use crate::ApiState;
use crate::dto::{JsonWebKey, JsonWebKeySet, OpenIdConfiguration};
use crate::error::{ApiError, ProblemDetails};
use crate::openapi::ApiDoc;
use crate::services::trace_destinations::jwk_x;

const MAX_CONCURRENCY: usize = 16;
const TIMEOUT: Duration = Duration::from_secs(5);

pub(crate) fn router(state: &ApiState) -> (axum::Router, utoipa::openapi::OpenApi) {
    let (router, openapi) = OpenApiRouter::with_openapi(ApiDoc::openapi())
        .routes(routes!(json_web_key_set))
        .routes(routes!(openid_configuration))
        .split_for_parts();
    let limits = ServiceBuilder::new()
        .layer(HandleErrorLayer::new(crate::middleware::handle_tower_error))
        .layer(LoadShedLayer::new())
        .layer(GlobalConcurrencyLimitLayer::with_semaphore(Arc::new(
            Semaphore::new(MAX_CONCURRENCY),
        )))
        .layer(TimeoutLayer::new(TIMEOUT));
    (router.with_state(state.clone()).layer(limits), openapi)
}

/// The public keys that verify trace export tokens.
#[utoipa::path(
    get,
    path = "/.well-known/jwks.json",
    tag = "traces",
    security(()),
    responses(
        (status = 200, description = "Key set", body = JsonWebKeySet),
        (status = 500, description = "Keys could not be read", body = ProblemDetails),
        (status = 503, description = "Overloaded or storage unavailable", body = ProblemDetails),
        (status = 504, description = "Timed out", body = ProblemDetails),
    )
)]
pub async fn json_web_key_set(
    State(state): State<ApiState>,
) -> Result<Json<JsonWebKeySet>, ApiError> {
    let keys = state
        .trace_destinations()
        .signing_keys()
        .await?
        .iter()
        .map(|key| JsonWebKey {
            kty: "OKP".to_owned(),
            crv: "Ed25519".to_owned(),
            x: jwk_x(key),
            kid: key.kid.to_string(),
            usage: "sig".to_owned(),
            alg: "EdDSA".to_owned(),
        })
        .collect();
    Ok(Json(JsonWebKeySet { keys }))
}

/// `OpenID` Connect discovery for trace export tokens.
#[utoipa::path(
    get,
    path = "/.well-known/openid-configuration",
    tag = "traces",
    security(()),
    responses(
        (status = 200, description = "Discovery document", body = OpenIdConfiguration),
        (status = 503, description = "No token issuer is configured, or overloaded", body = ProblemDetails),
        (status = 504, description = "Timed out", body = ProblemDetails),
    )
)]
pub async fn openid_configuration(
    State(state): State<ApiState>,
) -> Result<Json<OpenIdConfiguration>, ApiError> {
    let issuer = state.trace_destinations().issuer()?.to_owned();
    Ok(Json(OpenIdConfiguration {
        jwks_uri: format!("{issuer}/.well-known/jwks.json"),
        issuer,
        id_token_signing_alg_values_supported: vec!["EdDSA".to_owned()],
        response_types_supported: vec!["id_token".to_owned()],
        subject_types_supported: vec!["public".to_owned()],
    }))
}
