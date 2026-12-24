//! Wire DTOs for tenant skill (`SKILL.md`) endpoints.

use chrono::{DateTime, Utc};
use factory_core::skill::{ParsedSkill, PatchSkillRequest, Skill, render_skill_md};
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;
use uuid::Uuid;

/// Create-skill request: the raw `SKILL.md` document.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct CreateSkillApiRequest {
    /// At most 131072 bytes.
    #[schema(min_length = 1, max_length = 131_072)]
    pub markdown: String,
}

/// Request body for `POST /v1/skills/parse`.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct ParseSkillApiRequest {
    /// At most 131072 bytes.
    #[schema(min_length = 1, max_length = 131_072)]
    pub markdown: String,
}

/// A parsed `SKILL.md` with its canonical rendering; nothing is stored.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct ParsedSkillResponse {
    pub name: String,
    pub description: String,
    pub body: String,
    pub markdown: String,
}

impl From<(ParsedSkill, String)> for ParsedSkillResponse {
    fn from((parsed, markdown): (ParsedSkill, String)) -> Self {
        Self {
            name: parsed.name,
            description: parsed.description,
            body: parsed.body,
            markdown,
        }
    }
}

/// Patch-skill request: `description` replaces the description, `markdown`
/// replaces the document (its frontmatter name must stay the same).
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct PatchSkillApiRequest {
    /// At most 1024 bytes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schema(max_length = 1024)]
    pub description: Option<String>,
    /// At most 131072 bytes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schema(min_length = 1, max_length = 131_072)]
    pub markdown: Option<String>,
}

impl From<PatchSkillApiRequest> for PatchSkillRequest {
    fn from(body: PatchSkillApiRequest) -> Self {
        Self {
            description: body.description,
            markdown: body.markdown,
        }
    }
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
