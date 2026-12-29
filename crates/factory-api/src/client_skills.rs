//! Typed client helpers for tenant skills (`/v1/skills`).

use factory_core::skill::MAX_SKILLS_PAGE_QUERY;
use reqwest::Method;
use uuid::Uuid;

use crate::client::{ClientError, FactoryClient};
use crate::dto::{CreateSkillApiRequest, PatchSkillApiRequest, SkillListResponse, SkillResponse};

/// A full page of maximum-size documents, with room for JSON escaping.
const MAX_SKILL_LIST_BYTES: usize = MAX_SKILLS_PAGE_QUERY as usize * 2 * 131_072 + 64 * 1024;

impl FactoryClient {
    /// Lists the tenant's skills via `GET /v1/skills`.
    ///
    /// # Errors
    ///
    /// Returns [`ClientError`] on HTTP or decode failure.
    pub async fn list_skills(
        &self,
        limit: Option<u32>,
        cursor: Option<&str>,
    ) -> Result<SkillListResponse, ClientError> {
        let mut url = self.join_url("v1/skills")?;
        {
            let mut pairs = url.query_pairs_mut();
            if let Some(l) = limit {
                pairs.append_pair("limit", &l.to_string());
            }
            if let Some(c) = cursor {
                pairs.append_pair("cursor", c);
            }
        }
        self.get_json_url_with_cap(&url, MAX_SKILL_LIST_BYTES)
            .await
    }

    /// Fetches one skill via `GET /v1/skills/{id}`.
    ///
    /// # Errors
    ///
    /// Returns [`ClientError`] on HTTP (`404` when missing) or decode failure.
    pub async fn get_skill(&self, id: Uuid) -> Result<SkillResponse, ClientError> {
        self.get_json(&format!("v1/skills/{id}")).await
    }

    /// Stores a `SKILL.md` via `POST /v1/skills` (admin only).
    ///
    /// # Errors
    ///
    /// Returns [`ClientError`] on HTTP or decode failure.
    pub async fn create_skill(
        &self,
        req: &CreateSkillApiRequest,
    ) -> Result<SkillResponse, ClientError> {
        self.post_json("v1/skills", None, req).await
    }

    /// Changes a skill via `PATCH /v1/skills/{id}` (admin only).
    ///
    /// # Errors
    ///
    /// Returns [`ClientError`] on HTTP or decode failure.
    pub async fn patch_skill(
        &self,
        id: Uuid,
        req: &PatchSkillApiRequest,
    ) -> Result<SkillResponse, ClientError> {
        let path = format!("v1/skills/{id}");
        self.request_json(Method::PATCH, &path, None, Some(req))
            .await
    }

    /// Deletes a skill via `DELETE /v1/skills/{id}` (admin only).
    ///
    /// # Errors
    ///
    /// Returns [`ClientError`] on HTTP or transport failure.
    pub async fn delete_skill(&self, id: Uuid) -> Result<(), ClientError> {
        self.delete_empty(&format!("v1/skills/{id}")).await
    }
}
