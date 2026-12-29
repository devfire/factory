//! Tenant `SKILL.md` definitions.

use std::sync::Arc;

use factory_core::identity::AuthContext;
use factory_core::ids::SkillId;
use factory_core::ports::{Clock, SkillListCursor, SkillStore};
use factory_core::skill::{
    CreateSkillRequest, MAX_SKILL_DESCRIPTION_BYTES, MAX_SKILL_MARKDOWN_BYTES,
    ParsedSkill, PatchSkillRequest, Skill, parse_skill_markdown,
    render_skill_md,
};

use crate::error::ApiError;

fn validate_markdown(markdown: &str) -> Result<(), ApiError> {
    if markdown.len() > MAX_SKILL_MARKDOWN_BYTES {
        return Err(ApiError::unprocessable(format!(
            "markdown exceeds {MAX_SKILL_MARKDOWN_BYTES} bytes"
        )));
    }
    if markdown.contains('\0') {
        return Err(ApiError::unprocessable(
            "markdown must not contain NUL bytes",
        ));
    }
    Ok(())
}

/// Parses a document without storing it, returning its canonical rendering.
pub fn parse_import(markdown: &str) -> Result<(ParsedSkill, String), ApiError> {
    validate_markdown(markdown)?;
    let parsed =
        parse_skill_markdown(markdown).map_err(|e| ApiError::unprocessable(e.to_string()))?;
    let rendered = render_skill_md(&parsed).map_err(|e| ApiError::unprocessable(e.to_string()))?;
    Ok((parsed, rendered))
}

#[derive(Clone)]
pub struct SkillService {
    skills: Arc<dyn SkillStore>,
    clock: Arc<dyn Clock>,
}

impl SkillService {
    #[must_use]
    pub fn new(skills: Arc<dyn SkillStore>, clock: Arc<dyn Clock>) -> Self {
        Self { skills, clock }
    }

    /// The tenant's skills, name-ordered.
    pub async fn list(
        &self,
        auth: &AuthContext,
        limit: u32,
        after: Option<SkillListCursor>,
    ) -> Result<Vec<Skill>, ApiError> {
        Ok(self.skills.list_skills(auth, limit, after).await?)
    }

    pub async fn get(&self, auth: &AuthContext, id: SkillId) -> Result<Skill, ApiError> {
        Ok(self.skills.get_skill(auth, id).await?)
    }

    /// Creates a skill from a `SKILL.md` document (admin). The store parses it.
    pub async fn create(&self, auth: &AuthContext, markdown: String) -> Result<Skill, ApiError> {
        auth.require_admin("creating skills")?;
        validate_markdown(&markdown)?;
        Ok(self
            .skills
            .create_skill(auth, &CreateSkillRequest { markdown }, self.clock.now())
            .await?)
    }

    /// Replaces the description and/or document (admin).
    pub async fn patch(
        &self,
        auth: &AuthContext,
        id: SkillId,
        patch: PatchSkillRequest,
    ) -> Result<Skill, ApiError> {
        auth.require_admin("patching skills")?;
        if let Some(markdown) = &patch.markdown {
            validate_markdown(markdown)?;
        }
        if let Some(description) = &patch.description
            && (description.len() > MAX_SKILL_DESCRIPTION_BYTES || description.contains('\0'))
        {
            return Err(ApiError::unprocessable(
                "description is too large or contains NUL bytes",
            ));
        }
        Ok(self
            .skills
            .patch_skill(auth, id, &patch, self.clock.now())
            .await?)
    }

    /// Deletes a skill; run snapshots keep their own copy (admin).
    pub async fn delete(&self, auth: &AuthContext, id: SkillId) -> Result<(), ApiError> {
        auth.require_admin("deleting skills")?;
        self.skills.delete_skill(auth, id, self.clock.now()).await?;
        Ok(())
    }
}
