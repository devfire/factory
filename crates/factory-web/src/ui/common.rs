//! Shared helpers for the Web UI: sanitized HTML, timestamps, CSRF, errors,
//! and render plumbing. Leaf module — depends on no sibling UI module.

use askama::Template;
use axum::http::StatusCode;
use axum::response::{Html, IntoResponse, Response};
use chrono::{DateTime, Utc};
use factory_api::error::ApiError;
use factory_core::error::StoreError;
use pulldown_cmark::{Options, Parser, html};

use crate::auth::{CsrfToken, csrf_matches};

pub(crate) const MAX_UI_RUNS: u32 = 50;
/// `PgStore::list_runs` caps at 500; scanning that window finds every distinct
/// workflow definition the factory has loaded via a run.
pub(crate) const MAX_UI_WORKFLOW_RUNS: u32 = 500;
pub(super) const MAX_UI_EVENTS: u32 = 100;
/// Upper bound on events scanned to fill the pipeline live strips.
/// `list_events` only pages forward from a cursor, so reaching the tail
/// of a long run costs one query per `MAX_EVENTS_PAGE_QUERY` events;
/// past this bound the strips show the newest events within the window.
pub(super) const MAX_UI_EVENT_SCAN: u32 = 5_000;
pub(super) const MAX_COMMENT_BYTES: usize = 4096;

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

pub(super) fn store_err(e: StoreError) -> ApiError {
    ApiError::from_store(e, None)
}

pub(super) fn fmt_ts(ts: DateTime<Utc>) -> String {
    ts.format("%b %d, %Y · %H:%M UTC").to_string()
}

pub(super) fn require_csrf(csrf: &CsrfToken, token: Option<&str>) -> Result<(), ApiError> {
    if csrf_matches(csrf, token) {
        Ok(())
    } else {
        Err(csrf_error())
    }
}

fn csrf_error() -> ApiError {
    ApiError {
        status: StatusCode::FORBIDDEN,
        error_type: "urn:factory:error:csrf",
        title: "Forbidden",
        detail: "CSRF validation failed".to_owned(),
        request_id: None,
        retry_after_secs: None,
        www_authenticate_bearer: false,
    }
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
