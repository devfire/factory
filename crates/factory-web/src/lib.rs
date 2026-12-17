pub mod auth;
pub mod sse;
pub mod ui;

use std::sync::Arc;
use std::time::Instant;

use axum::Router;
use axum::extract::{MatchedPath, Request, State};
use axum::http::{HeaderName, HeaderValue, StatusCode, header};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Redirect, Response};
use axum::routing::{get, post};
use factory_api::{ApiState, handlers::health, middleware::MAX_JSON_BODY_BYTES};
use metrics_exporter_prometheus::{BuildError, PrometheusBuilder, PrometheusHandle};
use tokio::sync::Semaphore;
use tokio_util::sync::CancellationToken;
use tower_http::limit::RequestBodyLimitLayer;

static CSP_HEADER: HeaderName = HeaderName::from_static("content-security-policy");
static X_CONTENT_TYPE_OPTIONS: HeaderName = HeaderName::from_static("x-content-type-options");
static REFERRER_POLICY: HeaderName = HeaderName::from_static("referrer-policy");
const STRICT_UI_CSP: &str = "default-src 'none'; style-src 'unsafe-inline' https://fonts.googleapis.com; font-src https://fonts.gstatic.com; script-src 'self'; connect-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'";

/// Shared state for embedded Web UI and SSE handlers.
#[derive(Clone)]
pub struct WebState {
    pub api: ApiState,
    pub cancel: CancellationToken,
    pub sse_slots: Arc<Semaphore>,
}

/// Installs the process-global Prometheus metrics recorder and returns its scrape handle.
///
/// # Errors
///
/// Returns `BuildError` if a global recorder is already installed or the
/// Prometheus recorder cannot be built and installed.
pub fn install_prometheus_recorder() -> Result<PrometheusHandle, BuildError> {

    PrometheusBuilder::new().install_recorder()
}

/// Mounts the embedded Web UI, SSE event stream, `/health/live`, `/health/ready`,
/// optional `/metrics`, and low-cardinality RED metrics middleware onto `api_router`.
pub fn mount_web_and_metrics(
    api_router: Router,
    api_state: ApiState,
    metrics_handle: Option<PrometheusHandle>,
    cancel: CancellationToken,
) -> Router {
    let api_keys = Arc::clone(&api_state.api_keys);
    // Public sign-in surface: no auth layer, or nobody could ever log in.
    // Still behind the security-headers + body-limit layers.
    let login_routes = Router::new()
        .route("/ui/login", get(auth::login_page).post(auth::login_submit))
        .route("/ui/logout", post(auth::logout))
        .route("/ui/login.js", get(|| async {
            ([(header::CONTENT_TYPE, "text/javascript; charset=utf-8")], include_str!("../templates/login.js"))
        }))
        .with_state(Arc::clone(&api_keys))
        .route_layer(middleware::from_fn(auth::reject_cross_origin_post))
        .route_layer(middleware::from_fn(security_headers_middleware))
        .route_layer(RequestBodyLimitLayer::new(MAX_JSON_BODY_BYTES));

    let ui_routes = Router::new()
        .route("/ui", get(ui::index))
        .route("/ui/workflows", get(ui::workflows))
        .route("/ui/workflows/{sha256}", get(ui::workflow_detail))
        .route("/ui/dashboard.js", get(|| async {
            ([(header::CONTENT_TYPE, "text/javascript; charset=utf-8")], include_str!("../templates/dashboard.js"))
        }))
        .route("/ui/runs/{run_id}/pipeline", get(ui::pipeline))
        .route("/ui/runs/{run_id}", get(ui::run_detail))
        .route("/ui/runs/{run_id}/decision", post(ui::decide_approval))
        .route("/ui/runs/{run_id}/events", get(sse::stream_run_events))
        .with_state(WebState {
            api: api_state.clone(),
            cancel,
            sse_slots: Arc::new(Semaphore::new(sse::MAX_SSE_CONNECTIONS)),
        })
        .route_layer(middleware::from_fn(auth::reject_cross_origin_post))
        .route_layer(middleware::from_fn(security_headers_middleware))
        .route_layer(RequestBodyLimitLayer::new(MAX_JSON_BODY_BYTES))
        .route_layer(middleware::from_fn_with_state(api_keys, auth::require_ui_auth));

    let mut router = api_router
        .route("/", get(|| async { Redirect::to("/ui") }))
        .route("/health/live", get(health::healthz))
        .route("/health/ready", get(health::readyz).with_state(api_state))
        .merge(ui_routes)
        .merge(login_routes);

    if let Some(handle) = metrics_handle {
        router = router.route("/metrics", get(prometheus_metrics).with_state(handle));
    }
    router.route_layer(middleware::from_fn(red_metrics_middleware))
}

async fn prometheus_metrics(State(handle): State<PrometheusHandle>) -> Response {
    let mut res = (StatusCode::OK, handle.render()).into_response();
    res.headers_mut().insert(header::CONTENT_TYPE, HeaderValue::from_static("text/plain; version=0.0.4; charset=utf-8"));
    res
}

async fn security_headers_middleware(req: Request, next: Next) -> Response {
    let mut res = next.run(req).await;
    let headers = res.headers_mut();
    headers.insert(CSP_HEADER.clone(), HeaderValue::from_static(STRICT_UI_CSP));
    headers.insert(X_CONTENT_TYPE_OPTIONS.clone(), HeaderValue::from_static("nosniff"));
    headers.insert(REFERRER_POLICY.clone(), HeaderValue::from_static("no-referrer"));
    res
}

/// Records low-cardinality RED metrics (`method`, `route` template, `status_class`).
async fn red_metrics_middleware(req: Request, next: Next) -> Response {
    let method = req.method().as_str().to_owned();
    let route = req.extensions().get::<MatchedPath>().map_or_else(|| "unmatched".to_owned(), |p| p.as_str().to_owned());
    let start = Instant::now();
    let res = next.run(req).await;
    let status_class = match res.status().as_u16() {
        200..=299 => "2xx",
        300..=399 => "3xx",
        400..=499 => "4xx",
        500..=599 => "5xx",
        _ => "other",
    };
    metrics::counter!("factory_http_requests_total", "method" => method.clone(), "route" => route.clone(), "status_class" => status_class).increment(1);
    metrics::histogram!("factory_http_request_duration_seconds", "method" => method, "route" => route).record(start.elapsed().as_secs_f64());
    res
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::{Engine, engine::general_purpose::STANDARD};
    use factory_api::auth::ApiKeyStore;
    use secrecy::SecretString;
    use tower::ServiceExt;

    #[test]
    fn markdown_sanitizer_strips_xss_and_javascript_urls() {
        let md = "# Plan\n\n<script>alert(1)</script>\n\n[click](javascript:alert(2))\n\n<img src=x onerror=alert(3)>";
        let html = ui::SanitizedHtml::from_markdown(md);
        assert!(html.as_str().contains("<h1>Plan</h1>"));
        assert!(!html.as_str().contains("<script"));
        assert!(!html.as_str().contains("javascript:"));
        assert!(!html.as_str().contains("onerror"));
    }

    fn test_app(keys: Arc<ApiKeyStore>) -> Router {
        let login_routes = Router::new()
            .route("/ui/login", get(auth::login_page).post(auth::login_submit))
            .route("/ui/logout", post(auth::logout))
            .with_state(Arc::clone(&keys))
            .route_layer(middleware::from_fn(security_headers_middleware));
        Router::new()
            .route("/ui", get(|| async { "ok" }))
            .route_layer(middleware::from_fn(security_headers_middleware))
            .route_layer(middleware::from_fn_with_state(keys, auth::require_ui_auth))
            .merge(login_routes)
    }

    fn test_keys() -> Arc<ApiKeyStore> {
        Arc::new(ApiKeyStore::from_spec(&SecretString::from("alice:super-secret-token")).unwrap())
    }

    #[tokio::test]
    async fn ui_auth_and_security_headers_enforced() {
        let app = test_app(test_keys());

        // No WWW-Authenticate challenge: the browser must never show its
        // native prompt. Page loads get the in-page login screen instead.
        let unauth = app.clone().oneshot(Request::builder().uri("/ui").body(axum::body::Body::empty()).unwrap()).await.unwrap();
        assert_eq!(unauth.status(), StatusCode::UNAUTHORIZED);
        assert!(!unauth.headers().contains_key(header::WWW_AUTHENTICATE));
        let body = axum::body::to_bytes(unauth.into_body(), usize::MAX).await.unwrap();
        let body = String::from_utf8(body.to_vec()).unwrap();
        assert!(body.contains("login-card"), "expected login page, got: {body:.200}");
        assert!(body.contains("action=\"/ui/login\""));

        // Non-page requests get a bare 401, still with no challenge header.
        let unauth_post = app.clone().oneshot(Request::builder().method("POST").uri("/ui").body(axum::body::Body::empty()).unwrap()).await.unwrap();
        assert_eq!(unauth_post.status(), StatusCode::UNAUTHORIZED);
        assert!(!unauth_post.headers().contains_key(header::WWW_AUTHENTICATE));

        let basic = format!("Basic {}", STANDARD.encode("ignored:super-secret-token"));
        let ok = app.oneshot(Request::builder().uri("/ui").header(header::AUTHORIZATION, basic).body(axum::body::Body::empty()).unwrap()).await.unwrap();
        assert_eq!(ok.status(), StatusCode::OK);
        assert_eq!(ok.headers().get(&CSP_HEADER).unwrap(), STRICT_UI_CSP);
        assert_eq!(ok.headers().get(&X_CONTENT_TYPE_OPTIONS).unwrap(), "nosniff");
    }

    #[tokio::test]
    async fn login_flow_sets_session_cookie_and_rejects_bad_keys() {
        let app = test_app(test_keys());
        // Obtain the pre-auth double-submit CSRF cookie + token from the
        // login page, as a browser would.
        let page = app.clone().oneshot(Request::builder().uri("/ui/login").body(axum::body::Body::empty()).unwrap()).await.unwrap();
        let csrf_cookie = page.headers().get(header::SET_COOKIE).unwrap().to_str().unwrap().split(';').next().unwrap().to_owned();
        let csrf_token = csrf_cookie.split('=').nth(1).unwrap().to_owned();
        let form = |body: String| {
            Request::builder()
                .method("POST")
                .uri("/ui/login")
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .header(header::COOKIE, &csrf_cookie)
                .body(axum::body::Body::from(body))
                .unwrap()
        };

        // No CSRF token: forbidden even before the key is checked.
        let no_csrf = app.clone().oneshot(form("api_key=super-secret-token&next=%2Fui".to_owned())).await.unwrap();
        assert_eq!(no_csrf.status(), StatusCode::FORBIDDEN);

        // Bad key: login page re-rendered with an error, no session cookie.
        let bad = app.clone().oneshot(form(format!("api_key=wrong-token&next=%2Fui&csrf_token={csrf_token}"))).await.unwrap();
        assert_eq!(bad.status(), StatusCode::UNAUTHORIZED);
        assert!(!bad.headers().contains_key(header::SET_COOKIE));
        let body = axum::body::to_bytes(bad.into_body(), usize::MAX).await.unwrap();
        assert!(String::from_utf8(body.to_vec()).unwrap().contains("login-error"));

        // Good key with an off-site `next`: lands on /ui, cookie is HttpOnly.
        let good = app.clone().oneshot(form(format!("api_key=super-secret-token&next=https%3A%2F%2Fevil.example&csrf_token={csrf_token}"))).await.unwrap();
        assert_eq!(good.status(), StatusCode::SEE_OTHER);
        assert_eq!(good.headers().get(header::LOCATION).unwrap(), "/ui");
        let cookie = good.headers().get(header::SET_COOKIE).unwrap().to_str().unwrap().to_owned();
        assert!(cookie.contains("factory_session="));
        assert!(cookie.contains("HttpOnly"));
        assert!(cookie.contains("SameSite=Strict"));
        assert!(!cookie.contains("super-secret-token"), "cookie must not carry the API key");

        // The cookie alone authenticates later page loads.
        let session_pair = cookie.split(';').next().unwrap().to_owned();
        let authed = app.clone().oneshot(Request::builder().uri("/ui").header(header::COOKIE, &session_pair).body(axum::body::Body::empty()).unwrap()).await.unwrap();
        assert_eq!(authed.status(), StatusCode::OK);

        // Logout without the session-bound CSRF token is forbidden.
        let no_token = app.clone().oneshot(Request::builder().method("POST").uri("/ui/logout").header(header::COOKIE, &session_pair).header(header::CONTENT_TYPE, "application/x-www-form-urlencoded").body(axum::body::Body::from("csrf_token=forged")).unwrap()).await.unwrap();
        assert_eq!(no_token.status(), StatusCode::FORBIDDEN);

        // Logout clears the cookie. The session-bound CSRF token is derived
        // from the opaque session ID (not the API key).
        let session_id = session_pair.split('=').nth(1).unwrap().to_owned();
        let logout_token = auth::csrf_token_for(&session_id);
        let out = app.oneshot(Request::builder().method("POST").uri("/ui/logout").header(header::COOKIE, &session_pair).header(header::CONTENT_TYPE, "application/x-www-form-urlencoded").body(axum::body::Body::from(format!("csrf_token={logout_token}"))).unwrap()).await.unwrap();
        assert_eq!(out.status(), StatusCode::SEE_OTHER);
        assert!(out.headers().get(header::SET_COOKIE).unwrap().to_str().unwrap().contains("Max-Age=0"));
    }
}
