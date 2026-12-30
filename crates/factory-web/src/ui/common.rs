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

/// One tenant option in the sidebar tenant switcher.
pub struct TenantOption {
    pub slug: String,
    pub label: String,
    pub current: bool,
}

/// Sidebar tenant switcher: the current tenant plus every tenant the
/// signed-in user belongs to, so browser users can leave their personal
/// tenant (see #297). Rendered by `base.html` on every page.
pub struct TenantSwitcher {
    pub current_slug: String,
    pub tenants: Vec<TenantOption>,
}

/// Builds the sidebar switcher from the authenticated context. Falls back
/// to showing only the current tenant when the membership list fails, so
/// a store hiccup never breaks page rendering.
pub(super) async fn tenant_switcher(
    state: &crate::WebState,
    auth: &factory_core::identity::AuthContext,
) -> TenantSwitcher {
    let memberships = state
        .api
        .auth_service()
        .list_tenants_for_user(auth.user_id)
        .await
        .unwrap_or_default();
    tenant_switcher_from(auth, &memberships)
}

/// Pure mapping behind [`tenant_switcher`], so the sidebar options are
/// testable without a store.
fn tenant_switcher_from(
    auth: &factory_core::identity::AuthContext,
    memberships: &[factory_core::identity::TenantMembershipInfo],
) -> TenantSwitcher {
    let mut tenants: Vec<TenantOption> = memberships
        .iter()
        .map(|t| TenantOption {
            slug: t.slug.clone(),
            label: format!("{} ({})", t.display_name, t.role.as_str()),
            current: t.tenant_id == auth.tenant_id,
        })
        .collect();
    if !tenants.iter().any(|t| t.current) {
        tenants.push(TenantOption {
            slug: auth.tenant_slug.clone(),
            label: auth.tenant_slug.clone(),
            current: true,
        });
    }
    TenantSwitcher {
        current_slug: auth.tenant_slug.clone(),
        tenants,
    }
}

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

/// Every active workflow, paging past the single-page limit so pickers
/// never hide workflows beyond the first page.
pub(super) async fn all_workflows(
    service: factory_api::services::workflows::WorkflowService,
    auth: &factory_core::identity::AuthContext,
) -> Result<Vec<factory_core::model::Workflow>, ApiError> {
    let mut all = Vec::new();
    let mut after = None;
    loop {
        let page = service.list(auth, None, 200, after).await?;
        let done = page.len() < 200;
        after = page
            .last()
            .map(|wf| factory_core::ports::WorkflowListCursor {
                updated_at: wf.updated_at,
                id: wf.id,
            });
        all.extend(page);
        if done {
            return Ok(all);
        }
    }
}

/// Every registered repository, paging past the single-page limit so
/// pickers never hide repositories beyond the first page.
pub(super) async fn all_repositories(
    service: factory_api::services::repositories::RepositoryService,
    auth: &factory_core::identity::AuthContext,
) -> Result<Vec<factory_core::repository::Repository>, ApiError> {
    let mut all = Vec::new();
    let mut after = None;
    loop {
        let page = service.list(auth, 200, after).await?;
        let done = page.len() < 200;
        after = page
            .last()
            .map(|repo| factory_core::repository::RepositoryListCursor {
                owner: repo.owner.clone(),
                name: repo.name.clone(),
                id: repo.id,
            });
        all.extend(page);
        if done {
            return Ok(all);
        }
    }
}

/// Returns `url` only when it is a credential-free `https:` URL with a
/// host, so a stored `change_request_url` rendered as an `href` can never
/// become `javascript:`, `http:`, or a credential-bearing link (#389).
pub(super) fn https_url(url: Option<String>) -> Option<String> {
    let url = url?;
    let trimmed = url.trim();
    let parsed = url::Url::parse(trimmed).ok()?;
    // `Url::parse` collapses `https:///pull/1` to a hostless URL; require
    // the literal `https://<host>` prefix so that form is rejected too.
    let has_host = trimmed
        .strip_prefix("https://")
        .is_some_and(|rest| !rest.starts_with('/'));
    if parsed.scheme() != "https"
        || !has_host
        || !parsed.username().is_empty()
        || parsed.password().is_some()
    {
        return None;
    }
    Some(trimmed.to_owned())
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

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use factory_core::identity::{AuthContext, TenantMembershipInfo, TenantRole};
    use uuid::Uuid;

    use super::{https_url, tenant_switcher_from};

    fn membership(slug: &str, tenant_id: Uuid) -> TenantMembershipInfo {
        TenantMembershipInfo {
            tenant_id,
            slug: slug.to_owned(),
            display_name: slug.to_owned(),
            kind: "group".to_owned(),
            role: TenantRole::Member,
        }
    }

    #[test]
    fn switcher_marks_the_current_tenant_and_falls_back_to_it() {
        let current = Uuid::new_v4();
        let auth = AuthContext {
            user_id: Uuid::new_v4(),
            tenant_id: current,
            tenant_slug: "github-user-111".to_owned(),
            role: TenantRole::Owner,
            login: "alice".to_owned(),
        };
        let other = Uuid::new_v4();
        let switcher = tenant_switcher_from(
            &auth,
            &[
                membership("github-user-111", current),
                membership("github-org-acme", other),
            ],
        );
        assert_eq!(switcher.current_slug, "github-user-111");
        assert_eq!(switcher.tenants.len(), 2);
        assert!(switcher.tenants[0].current);
        assert!(!switcher.tenants[1].current);
        assert_eq!(switcher.tenants[1].slug, "github-org-acme");

        // An empty membership list still names the current tenant.
        let fallback = tenant_switcher_from(&auth, &[]);
        assert_eq!(fallback.tenants.len(), 1);
        assert!(fallback.tenants[0].current);
        assert_eq!(fallback.tenants[0].slug, "github-user-111");
    }

    #[test]
    fn https_url_only_keeps_credential_free_https_urls() {
        assert_eq!(
            https_url(Some("https://github.com/o/r/pull/1".to_owned())),
            Some("https://github.com/o/r/pull/1".to_owned())
        );
        for rejected in [
            "javascript:alert(1)",
            "http://github.com/o/r/pull/1",
            "https://user:pass@github.com/o/r/pull/1",
            "https:///pull/1",
            "not a url",
            "",
        ] {
            assert_eq!(
                https_url(Some(rejected.to_owned())),
                None,
                "should reject {rejected}"
            );
        }
        assert_eq!(https_url(None), None);
    }
}
