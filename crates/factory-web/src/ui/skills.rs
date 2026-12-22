//! Skills UI: list, create form, delete, and the server-side
//! `SKILL.md` import parser. All Markdown validation goes through
//! [`parse_skill_markdown`], so the form, the import endpoint, and the
//! store share one bounded parsing path.

use askama::Template;
use axum::extract::{Extension, Form, Path, State};
use axum::response::{IntoResponse, Json, Redirect, Response};
use factory_api::error::ApiError;
use factory_core::identity::AuthContext;
use factory_core::skill::{
    CreateSkillRequest, MAX_SKILL_MARKDOWN_BYTES, Skill, SkillId, parse_skill_markdown,
    render_skill_md,
};
use serde::Deserialize;
use serde_json::json;
use uuid::Uuid;

use super::common::{MAX_UI_RUNS, render_html, require_csrf, store_err};
use crate::WebState;
use crate::auth::CsrfToken;

#[derive(Template)]
#[template(path = "skill_form.html")]
struct SkillFormTemplate {
    csrf_token: String,
    error: String,
}

#[derive(Template)]
#[template(path = "skills.html")]
struct SkillsTemplate {
    csrf_token: String,
    skills: Vec<Skill>,
}

fn skill_err(detail: impl Into<String>) -> ApiError {
    ApiError::unprocessable(detail)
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
    let skills = state
        .api
        .skill_store
        .list_skills(&auth, MAX_UI_RUNS)
        .await
        .map_err(store_err)?;
    render_html(&SkillsTemplate {
        csrf_token: csrf.0,
        skills,
    })
}

/// `GET /ui/skills/new` — create form.
///
/// # Errors
///
/// Returns `ApiError` if rendering fails.
pub async fn skill_new(Extension(csrf): Extension<CsrfToken>) -> Result<Response, ApiError> {
    render_html(&SkillFormTemplate {
        csrf_token: csrf.0,
        error: String::new(),
    })
}

#[derive(Debug, Deserialize)]
pub struct SkillForm {
    pub csrf_token: String,
    pub markdown: String,
}

/// `POST /ui/skills` — create a skill from form Markdown.
///
/// The decoded Markdown is capped at 128 KiB here (the wire body may be
/// larger due to percent-encoding; see `MAX_SKILL_FORM_BODY_BYTES`) and
/// parsed by the store, which enforces admin RBAC.
///
/// # Errors
///
/// Returns `ApiError` on CSRF failure, oversize/invalid Markdown, or
/// store failure.
pub async fn create_skill(
    State(state): State<WebState>,
    Extension(auth): Extension<AuthContext>,
    Extension(csrf): Extension<CsrfToken>,
    Form(form): Form<SkillForm>,
) -> Result<Response, ApiError> {
    require_csrf(&csrf, Some(&form.csrf_token))?;
    if form.markdown.len() > MAX_SKILL_MARKDOWN_BYTES {
        return Err(skill_err(format!(
            "SKILL.md exceeds {MAX_SKILL_MARKDOWN_BYTES} bytes"
        )));
    }
    // Validate before hitting the store so the user gets the parse error
    // (and RBAC still applies inside the store for direct callers).
    parse_skill_markdown(&form.markdown).map_err(|e| skill_err(e.to_string()))?;
    state
        .api
        .skill_store
        .create_skill(
            &auth,
            &CreateSkillRequest {
                markdown: form.markdown,
            },
            state.api.clock.now(),
        )
        .await
        .map_err(store_err)?;
    Ok(Redirect::to("/ui/skills").into_response())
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
        .skill_store
        .delete_skill(&auth, SkillId::from_uuid(id), state.api.clock.now())
        .await
        .map_err(store_err)?;
    Ok(Redirect::to("/ui/skills"))
}

/// `POST /ui/skills/parse` — server-side `SKILL.md` import parsing.
///
/// The browser sends the raw file text; this endpoint parses it with the
/// same bounded `parse_skill_markdown` used everywhere else and returns
/// the canonical rendering, so no YAML logic is duplicated in JS.
///
/// # Errors
///
/// Returns `ApiError` (422) when the document is oversize or invalid.
pub async fn parse_skill_import(body: String) -> Result<Response, ApiError> {
    if body.len() > MAX_SKILL_MARKDOWN_BYTES {
        return Err(skill_err(format!(
            "SKILL.md exceeds {MAX_SKILL_MARKDOWN_BYTES} bytes"
        )));
    }
    let parsed = parse_skill_markdown(&body).map_err(|e| skill_err(e.to_string()))?;
    let markdown = render_skill_md(&parsed).map_err(|e| skill_err(e.to_string()))?;
    Ok(Json(json!({
        "name": parsed.name,
        "description": parsed.description,
        "body": parsed.body,
        "markdown": markdown,
    }))
    .into_response())
}
