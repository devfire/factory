//! Shared helpers for the Web UI: sanitized HTML, timestamps, CSRF, errors,
//! and render plumbing. Leaf module — depends on no sibling UI module.

use askama::Template;
use axum::http::StatusCode;
use axum::response::{Html, IntoResponse, Response};
use chrono::{DateTime, Utc};
use factory_api::error::ApiError;
use pulldown_cmark::{Options, Parser, html};

pub(super) use crate::auth::require_csrf;

pub(crate) const MAX_UI_RUNS: u32 = 50;
/// The most runs `PgStore` returns from one run-list query.
pub(crate) const MAX_UI_WORKFLOW_RUNS: u32 = 500;
pub(super) const MAX_UI_EVENTS: u32 = 100;

/// HTML that has passed through `ammonia::clean` at render time.
/// The private inner field makes passing un-sanitized HTML to `|safe` unrepresentable.
pub struct SanitizedHtml(String);

impl SanitizedHtml {
    #[must_use]
    pub fn from_markdown(markdown: &str) -> Self {
        let mut raw = String::new();
        html::push_html(
            &mut raw,
            Parser::new_ext(
                markdown,
                Options::ENABLE_TABLES | Options::ENABLE_STRIKETHROUGH,
            ),
        );
        Self(ammonia::clean(&raw))
    }

    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// Every registered repository, paging past the single-page limit so
/// pickers never hide repositories beyond the first page.
pub(super) async fn all_repositories(
    service: factory_api::services::repositories::RepositoryService,
    auth: &factory_core::identity::AuthContext,
) -> Result<Vec<factory_core::repository::Repository>, ApiError> {
    let mut all = Vec::new();
    let mut offset = 0;
    loop {
        let page = service.list(auth, 200, offset).await?;
        let done = page.len() < 200;
        all.extend(page);
        if done {
            return Ok(all);
        }
        offset += 200;
    }
}

pub(super) fn fmt_ts(ts: DateTime<Utc>) -> String {
    ts.format("%b %d, %Y · %H:%M UTC").to_string()
}

pub(super) fn internal_error(detail: &str) -> ApiError {
    ApiError {
        status: StatusCode::INTERNAL_SERVER_ERROR,
        error_type: "urn:factory:error:internal",
        title: "Internal Server Error",
        detail: detail.to_owned(),
        request_id: None,
        retry_after_secs: None,
        www_authenticate_bearer: false,
    }
}

pub(super) fn render_html<T: Template>(tmpl: &T) -> Result<Response, ApiError> {
    let body = tmpl
        .render()
        .map_err(|_| internal_error("failed to render HTML template"))?;
    Ok((StatusCode::OK, Html(body)).into_response())
}
