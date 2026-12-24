//! Wire DTOs for tenant skill (`SKILL.md`) endpoints.

use chrono::{DateTime, Utc};
use factory_core::skill::{
    MAX_SKILL_MARKDOWN_BYTES, ParsedSkill, PatchSkillRequest, Skill, render_skill_md,
};
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;
use uuid::Uuid;

use crate::dto::ValidationError;

/// Create-skill request: the raw `SKILL.md` document. The store parses
/// and validates it, so API and Web UI share one validation path.
#[derive(Debug, Clone, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct CreateSkillApiRequest {
    /// At most 131072 bytes.
    #[schema(min_length = 1, max_length = 131_072)]
    pub markdown: String,
}

impl CreateSkillApiRequest {
    /// Validates size/NUL bounds and converts to the domain request.
    ///
    /// # Errors
    ///
    /// Returns [`ValidationError`] when the document is oversize or
    /// contains NUL bytes.
    pub fn into_domain(self) -> Result<factory_core::skill::CreateSkillRequest, ValidationError> {
        validate_markdown(&self.markdown)?;
        Ok(factory_core::skill::CreateSkillRequest {
            markdown: self.markdown,
        })
    }
}

/// Patch-skill request: `description` replaces the description, `markdown`
/// replaces the document (its frontmatter name must stay the same).
#[derive(Debug, Clone, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct PatchSkillApiRequest {
    /// At most 1024 bytes.
    #[serde(default)]
    #[schema(max_length = 1024)]
    pub description: Option<String>,
    /// At most 131072 bytes.
    #[serde(default)]
    #[schema(min_length = 1, max_length = 131_072)]
    pub markdown: Option<String>,
}

impl PatchSkillApiRequest {
    /// Validates size/NUL bounds and converts to the domain request.
    ///
    /// # Errors
    ///
    /// Returns [`ValidationError`] when a supplied field is oversize or
    /// contains NUL bytes.
    pub fn into_domain(self) -> Result<PatchSkillRequest, ValidationError> {
        if let Some(markdown) = &self.markdown {
            validate_markdown(markdown)?;
        }
        if let Some(description) = &self.description
            && (description.len() > factory_core::skill::MAX_SKILL_DESCRIPTION_BYTES
                || description.contains('\0'))
        {
            return Err(ValidationError::Invalid(
                "description is too large or contains NUL bytes".to_owned(),
            ));
        }
        Ok(PatchSkillRequest {
            description: self.description,
            markdown: self.markdown,
        })
    }
}

fn validate_markdown(markdown: &str) -> Result<(), ValidationError> {
    if markdown.len() > MAX_SKILL_MARKDOWN_BYTES {
        return Err(ValidationError::Invalid(format!(
            "markdown exceeds {MAX_SKILL_MARKDOWN_BYTES} bytes"
        )));
    }
    if markdown.contains('\0') {
        return Err(ValidationError::Invalid(
            "markdown must not contain NUL bytes".to_owned(),
        ));
    }
    Ok(())
}

/// One persisted skill, with its canonical rendered `SKILL.md`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, ToSchema)]
pub struct SkillResponse {
    pub id: Uuid,
    pub name: String,
    pub description: String,
    pub markdown: String,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

impl From<&Skill> for SkillResponse {
    fn from(skill: &Skill) -> Self {
        // Rendering a persisted skill cannot fail (it was rendered from
        // the same parts at creation); fall back to an empty document
        // rather than panicking if that invariant is ever broken.
        let markdown = render_skill_md(&ParsedSkill {
            name: skill.name.clone(),
            description: skill.description.clone(),
            body: skill.body.clone(),
        })
        .unwrap_or_default();
        Self {
            id: skill.id.as_uuid(),
            name: skill.name.clone(),
            description: skill.description.clone(),
            markdown,
            created_at: skill.created_at,
            updated_at: skill.updated_at,
        }
    }
}

/// List of the caller's tenant skills, name-ordered.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, ToSchema)]
pub struct SkillListResponse {
    pub skills: Vec<SkillResponse>,
}
