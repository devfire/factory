//! Skills UI: list, create form, delete, and the server-side
//! `SKILL.md` import parser, all through the skill service `/v1` uses.

use askama::Template;
use axum::extract::{Extension, Form, Path, State};
use axum::http::HeaderMap;
use axum::response::{IntoResponse, Json, Redirect, Response};
use factory_api::dto::ParsedSkillResponse;
use factory_api::error::ApiError;
use factory_api::services::skills::parse_import;
use factory_core::identity::AuthContext;
use factory_core::ids::SkillId;
use factory_core::skill::Skill;
use serde::Deserialize;
use uuid::Uuid;

use super::common::{TenantSwitcher, render_html, require_csrf, tenant_switcher};
use crate::WebState;
use crate::auth::CsrfToken;

#[derive(Template)]
#[template(path = "skill_form.html")]
struct SkillFormTemplate {
    csrf_token: String,
    tenant_switcher: TenantSwitcher,
    error: String,
    /// The submission to show again after a failed create, so a typo
    /// does not cost the whole document.
    markdown: String,
}

#[derive(Template)]
#[template(path = "skills.html")]
struct SkillsTemplate {
    csrf_token: String,
    tenant_switcher: TenantSwitcher,
    skills: Vec<Skill>,
    /// Members can read the list but must not be offered the
    /// admin-only create/delete controls they would be refused.
    is_admin: bool,
}

/// `GET /ui/skills` — tenant skill list.
///
/// # Errors
///
/// Returns `ApiError` on store failure.
pub async fn list_skills(
    State(state): State<WebState>,
    Extension(auth): Extension<AuthContext>,
    Extension(csrf): Extension<CsrfToken>,
) -> Result<Response, ApiError> {
    let mut skills = Vec::new();
    let mut after = None;
    loop {
        let page = state.api.skills().list(&auth, 200, after).await?;
        let done = page.len() < 200;
        after = page
            .last()
            .map(|skill| factory_core::ports::SkillListCursor {
                name: skill.name.clone(),
                id: skill.id,
            });
        skills.extend(page);
        if done {
            break;
        }
    }
    render_html(&SkillsTemplate {
        csrf_token: csrf.0,
        tenant_switcher: tenant_switcher(&state, &auth).await,
        skills,
        is_admin: auth.role.is_admin(),
    })
}

/// `GET /ui/skills/new` — create form.
///
/// # Errors
///
/// Returns `ApiError` if rendering fails.
pub async fn skill_new(
    State(state): State<WebState>,
    Extension(auth): Extension<AuthContext>,
    Extension(csrf): Extension<CsrfToken>,
) -> Result<Response, ApiError> {
    render_html(&SkillFormTemplate {
        csrf_token: csrf.0,
        tenant_switcher: tenant_switcher(&state, &auth).await,
        error: String::new(),
        markdown: String::new(),
    })
}

#[derive(Debug, Deserialize)]
pub struct SkillForm {
    pub csrf_token: String,
    pub markdown: String,
}

/// `POST /ui/skills` — create a skill from form Markdown (admin).
///
/// The wire body may exceed the decoded 128 KiB cap because of
/// percent-encoding; see `MAX_SKILL_FORM_BODY_BYTES`.
///
/// # Errors
///
/// Returns `ApiError` on CSRF failure, RBAC, oversize/invalid Markdown, or
/// store failure.
pub async fn create_skill(
    State(state): State<WebState>,
    Extension(auth): Extension<AuthContext>,
    Extension(csrf): Extension<CsrfToken>,
    Form(form): Form<SkillForm>,
) -> Result<Response, ApiError> {
    require_csrf(&csrf, Some(&form.csrf_token))?;
    // A bad submission re-renders the form with the reason and the
    // text still inside: replacing the page with a problem document
    // would make the user re-paste up to 128 KiB to fix one typo.
    let Err(err) = state
        .api
        .skills()
        .create(&auth, form.markdown.clone())
        .await
    else {
        return Ok(Redirect::to("/ui/skills").into_response());
    };
    tracing::warn!(error = %err.detail, "skill create from web form failed");
    render_html(&SkillFormTemplate {
        csrf_token: csrf.0,
        tenant_switcher: tenant_switcher(&state, &auth).await,
        error: err.detail,
        markdown: form.markdown,
    })
}

#[derive(Debug, Deserialize)]
pub struct SkillDeleteForm {
    pub csrf_token: String,
}

/// `POST /ui/skills/{id}/delete` — delete a skill, then redirect to the list.
///
/// # Errors
///
/// Returns `ApiError` on CSRF check or store failure.
pub async fn delete_skill(
    State(state): State<WebState>,
    Extension(auth): Extension<AuthContext>,
    Extension(csrf): Extension<CsrfToken>,
    Path(id): Path<Uuid>,
    Form(form): Form<SkillDeleteForm>,
) -> Result<Redirect, ApiError> {
    require_csrf(&csrf, Some(&form.csrf_token))?;
    state
        .api
        .skills()
        .delete(&auth, SkillId::from_uuid(id))
        .await?;
    Ok(Redirect::to("/ui/skills"))
}

/// `POST /ui/skills/parse` — server-side `SKILL.md` import parsing.
///
/// The browser sends the raw file text; this endpoint parses it with the
/// same bounded parser used everywhere else and returns the canonical
/// rendering, so no YAML logic is duplicated in JS.
///
/// # Errors
///
/// Returns `ApiError` on CSRF failure, or `422` when the document is oversize,
/// contains NUL bytes, or is invalid.
pub async fn parse_skill_import(
    Extension(csrf): Extension<CsrfToken>,
    headers: HeaderMap,
    body: String,
) -> Result<Response, ApiError> {
    require_csrf(
        &csrf,
        headers.get("x-csrf-token").and_then(|v| v.to_str().ok()),
    )?;
    Ok(Json(ParsedSkillResponse::from(parse_import(&body)?)).into_response())
}
