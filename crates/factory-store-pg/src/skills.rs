use async_trait::async_trait;
use chrono::{DateTime, Utc};
use factory_core::error::{RunStoreError, SharedStoreError, SkillStoreError};
use factory_core::identity::AuthContext;
use factory_core::ids::{RunId, Sha256Hex, SkillId};
use factory_core::ports::{SkillListCursor, SkillStore};
use factory_core::skill::{
    CreateSkillRequest, MAX_SKILLS_PAGE_QUERY, MAX_SNAPSHOT_SKILLS, ParsedSkill, PatchSkillRequest,
    Skill, SkillSnapshotEntry, parse_skill_markdown, render_skill_md,
};
use sqlx::{FromRow, Postgres, Transaction};
use uuid::Uuid;

use crate::PgStore;
use crate::db::{is_unique_violation, map_sqlx_err};

#[derive(Debug, FromRow)]
struct SkillRow {
    id: Uuid,
    name: String,
    description: String,
    body: String,
    blob_id: Uuid,
    created_at: DateTime<Utc>,
    updated_at: DateTime<Utc>,
}

impl From<SkillRow> for Skill {
    fn from(row: SkillRow) -> Self {
        Self {
            id: SkillId::from_uuid(row.id),
            name: row.name,
            description: row.description,
            body: row.body,
            blob_id: row.blob_id,
            created_at: row.created_at,
            updated_at: row.updated_at,
        }
    }
}

/// Inserts (or reuses) the content-addressed blob for `content` inside
/// `tx`, returning its id. Blobs are deduplicated per tenant by SHA-256.
///
/// The no-op `DO UPDATE` locks a reused row until `tx` ends, so the orphan
/// sweep cannot delete it before the caller references it. If the row is
/// deleted first, `PostgreSQL` inserts a new one within the same statement.
async fn upsert_blob_tx(
    tx: &mut Transaction<'_, Postgres>,
    tenant_id: Uuid,
    content: &str,
    now: DateTime<Utc>,
) -> Result<Uuid, SkillStoreError> {
    let sha = Sha256Hex::digest_bytes(content.as_bytes());
    sqlx::query_scalar::<_, Uuid>(
        "INSERT INTO skill_blobs (id, tenant_id, sha256, created_at) \
         VALUES ($1, $2, $3, $4) \
         ON CONFLICT (tenant_id, sha256) \
         DO UPDATE SET created_at = skill_blobs.created_at RETURNING id",
    )
    .bind(Uuid::new_v4())
    .bind(tenant_id)
    .bind(sha.as_str())
    .bind(now)
    .fetch_one(&mut **tx)
    .await
    .map_err(|e| map_sqlx_err(e).into())
}

async fn fetch_skill(
    pool: &sqlx::PgPool,
    tenant_id: Uuid,
    skill_id: SkillId,
) -> Result<Skill, SkillStoreError> {
    let row = sqlx::query_as::<_, SkillRow>(
        "SELECT id, name, description, body, blob_id, created_at, updated_at \
         FROM skills WHERE tenant_id = $1 AND id = $2",
    )
    .bind(tenant_id)
    .bind(skill_id.as_uuid())
    .fetch_optional(pool)
    .await
    .map_err(map_sqlx_err)?;
    row.map(Skill::from)
        .ok_or(SkillStoreError::SkillNotFound(skill_id))
}

#[async_trait]
impl SkillStore for PgStore {
    async fn create_skill(
        &self,
        auth: &AuthContext,
        req: &CreateSkillRequest,
        now: DateTime<Utc>,
    ) -> Result<Skill, SkillStoreError> {
        auth.require_admin("creating skills")?;
        let parsed =
            parse_skill_markdown(&req.markdown).map_err(|e| SkillStoreError::InvalidSkill {
                reason: e.to_string(),
            })?;
        let canonical = render_skill_md(&parsed).map_err(|e| SkillStoreError::InvalidSkill {
            reason: e.to_string(),
        })?;
        let mut tx = self.pool.begin().await.map_err(map_sqlx_err)?;
        // Lock the tenant row so concurrent creates cannot race past the
        // snapshot cap: a workflow omitting `skills` mounts every tenant
        // skill, so the tenant must never hold more than the cap.
        sqlx::query_scalar::<_, Uuid>("SELECT id FROM tenants WHERE id = $1 FOR NO KEY UPDATE")
            .bind(auth.tenant_id)
            .fetch_optional(&mut *tx)
            .await
            .map_err(map_sqlx_err)?;
        let skill_count: i64 =
            sqlx::query_scalar("SELECT COUNT(*) FROM skills WHERE tenant_id = $1")
                .bind(auth.tenant_id)
                .fetch_one(&mut *tx)
                .await
                .map_err(map_sqlx_err)?;
        if usize::try_from(skill_count).unwrap_or(usize::MAX) >= MAX_SNAPSHOT_SKILLS {
            return Err(SkillStoreError::InvalidSkill {
                reason: format!(
                    "tenant already has {MAX_SNAPSHOT_SKILLS} skills, the maximum a run snapshot can capture"
                ),
            });
        }
        let blob_id = upsert_blob_tx(&mut tx, auth.tenant_id, &canonical, now).await?;
        let skill_id = SkillId::new();
        let res = sqlx::query(
            "INSERT INTO skills (id, tenant_id, name, description, body, blob_id, \
             created_by_user_id, created_at, updated_at) \
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $8)",
        )
        .bind(skill_id.as_uuid())
        .bind(auth.tenant_id)
        .bind(&parsed.name)
        .bind(&parsed.description)
        .bind(&parsed.body)
        .bind(blob_id)
        .bind(auth.user_id)
        .bind(now)
        .execute(&mut *tx)
        .await
        .map_err(|err| {
            if is_unique_violation(&err, None) {
                SkillStoreError::SkillNameConflict {
                    name: parsed.name.clone(),
                }
            } else {
                map_sqlx_err(err).into()
            }
        })?;
        debug_assert_eq!(res.rows_affected(), 1);
        tx.commit().await.map_err(map_sqlx_err)?;
        fetch_skill(&self.pool, auth.tenant_id, skill_id).await
    }

    async fn patch_skill(
        &self,
        auth: &AuthContext,
        skill_id: SkillId,
        req: &PatchSkillRequest,
        now: DateTime<Utc>,
    ) -> Result<Skill, SkillStoreError> {
        auth.require_admin("patching skills")?;
        let mut tx = self.pool.begin().await.map_err(map_sqlx_err)?;
        // Locked until commit, so a concurrent patch of another field is kept.
        let (name, mut description, mut body, mut blob_id): (String, String, String, Uuid) =
            sqlx::query_as(
                "SELECT name, description, body, blob_id FROM skills \
                 WHERE tenant_id = $1 AND id = $2 FOR UPDATE",
            )
            .bind(auth.tenant_id)
            .bind(skill_id.as_uuid())
            .fetch_optional(&mut *tx)
            .await
            .map_err(map_sqlx_err)?
            .ok_or(SkillStoreError::SkillNotFound(skill_id))?;
        if let Some(markdown) = &req.markdown {
            let parsed =
                parse_skill_markdown(markdown).map_err(|e| SkillStoreError::InvalidSkill {
                    reason: e.to_string(),
                })?;
            if parsed.name != name {
                return Err(SkillStoreError::InvalidSkill {
                    reason: "skill name is immutable".to_owned(),
                });
            }
            description = parsed.description;
            body = parsed.body;
        }
        if let Some(next) = &req.description {
            if next.len() > factory_core::skill::MAX_SKILL_DESCRIPTION_BYTES {
                return Err(SkillStoreError::InvalidSkill {
                    reason: "description too large".to_owned(),
                });
            }
            description = next.clone();
        }
        // Render once from the final fields: the blob digest must match the
        // stored description and body, whichever patch fields were sent.
        if req.markdown.is_some() || req.description.is_some() {
            let canonical = render_skill_md(&ParsedSkill {
                name: name.clone(),
                description: description.clone(),
                body: body.clone(),
            })
            .map_err(|e| SkillStoreError::InvalidSkill {
                reason: e.to_string(),
            })?;
            blob_id = upsert_blob_tx(&mut tx, auth.tenant_id, &canonical, now).await?;
        }
        sqlx::query(
            "UPDATE skills SET description = $1, body = $2, blob_id = $3, updated_at = $4 \
             WHERE tenant_id = $5 AND id = $6",
        )
        .bind(&description)
        .bind(&body)
        .bind(blob_id)
        .bind(now)
        .bind(auth.tenant_id)
        .bind(skill_id.as_uuid())
        .execute(&mut *tx)
        .await
        .map_err(map_sqlx_err)?;
        tx.commit().await.map_err(map_sqlx_err)?;
        fetch_skill(&self.pool, auth.tenant_id, skill_id).await
    }

    async fn delete_skill(
        &self,
        auth: &AuthContext,
        skill_id: SkillId,
        _now: DateTime<Utc>,
    ) -> Result<(), SkillStoreError> {
        auth.require_admin("deleting skills")?;
        let res = sqlx::query("DELETE FROM skills WHERE tenant_id = $1 AND id = $2")
            .bind(auth.tenant_id)
            .bind(skill_id.as_uuid())
            .execute(&self.pool)
            .await
            .map_err(map_sqlx_err)?;
        if res.rows_affected() == 0 {
            return Err(SkillStoreError::SkillNotFound(skill_id));
        }
        Ok(())
    }

    async fn get_skill(
        &self,
        auth: &AuthContext,
        skill_id: SkillId,
    ) -> Result<Skill, SkillStoreError> {
        fetch_skill(&self.pool, auth.tenant_id, skill_id).await
    }

    async fn load_run_skills(
        &self,
        tenant_id: Uuid,
        run_id: RunId,
    ) -> Result<Vec<SkillSnapshotEntry>, SkillStoreError> {
        let rows = sqlx::query_as::<_, SkillRow>(
            "SELECT skill_id AS id, name, description, body, blob_id, created_at, created_at AS updated_at \
             FROM run_skills WHERE tenant_id = $1 AND run_id = $2 ORDER BY name ASC, skill_id ASC",
        )
        .bind(tenant_id)
        .bind(run_id.as_uuid())
        .fetch_all(&self.pool)
        .await
        .map_err(map_sqlx_err)?;
        Ok(rows
            .into_iter()
            .map(|row| {
                let skill = Skill::from(row);
                SkillSnapshotEntry {
                    skill_id: skill.id,
                    blob_id: skill.blob_id,
                    name: skill.name,
                    description: skill.description,
                    body: skill.body,
                }
            })
            .collect())
    }

    async fn list_skills(
        &self,
        auth: &AuthContext,
        limit: u32,
        after: Option<SkillListCursor>,
    ) -> Result<Vec<Skill>, SkillStoreError> {
        let limit_i64 = i64::from(limit.clamp(1, MAX_SKILLS_PAGE_QUERY));
        let (after_name, after_id) =
            after.map_or((None, None), |c| (Some(c.name), Some(c.id.as_uuid())));
        let rows = sqlx::query_as::<_, SkillRow>(
            "SELECT id, name, description, body, blob_id, created_at, updated_at \
             FROM skills WHERE tenant_id = $1 \
             AND ($2::text IS NULL OR name > $2 OR (name = $2 AND id > $3)) \
             ORDER BY name ASC, id ASC LIMIT $4",
        )
        .bind(auth.tenant_id)
        .bind(after_name)
        .bind(after_id)
        .bind(limit_i64)
        .fetch_all(&self.pool)
        .await
        .map_err(map_sqlx_err)?;
        Ok(rows.into_iter().map(Skill::from).collect())
    }
}

impl PgStore {
    /// Captures `entries` into `run_skills` inside the caller's
    /// run-creation transaction with a single batched `UNNEST` insert
    /// (not one INSERT per skill), bounded to [`MAX_SNAPSHOT_SKILLS`].
    ///
    /// # Errors
    ///
    /// Returns [`RunStoreError::InvalidSkill`] when the snapshot exceeds the
    /// cap, or a backend error when the run does not exist.
    pub async fn snapshot_run_skills_tx(
        &self,
        tx: &mut Transaction<'_, Postgres>,
        tenant_id: Uuid,
        run_id: RunId,
        entries: &[SkillSnapshotEntry],
        now: DateTime<Utc>,
    ) -> Result<(), RunStoreError> {
        if entries.len() > MAX_SNAPSHOT_SKILLS {
            return Err(RunStoreError::InvalidSkill {
                reason: format!(
                    "too many skills in run snapshot: {} exceeds {MAX_SNAPSHOT_SKILLS}",
                    entries.len()
                ),
            });
        }
        if entries.is_empty() {
            return Ok(());
        }
        let skill_ids: Vec<Uuid> = entries.iter().map(|e| e.skill_id.as_uuid()).collect();
        let blob_ids: Vec<Uuid> = entries.iter().map(|e| e.blob_id).collect();
        let names: Vec<String> = entries.iter().map(|e| e.name.clone()).collect();
        let descriptions: Vec<String> = entries.iter().map(|e| e.description.clone()).collect();
        let bodies: Vec<String> = entries.iter().map(|e| e.body.clone()).collect();
        sqlx::query(
            "INSERT INTO run_skills (tenant_id, run_id, skill_id, blob_id, name, description, body, created_at) \
             SELECT $1, $2, u.skill_id, u.blob_id, u.name, u.description, u.body, $3 \
             FROM UNNEST($4::uuid[], $5::uuid[], $6::text[], $7::text[], $8::text[]) \
             AS u(skill_id, blob_id, name, description, body)",
        )
        .bind(tenant_id)
        .bind(run_id.as_uuid())
        .bind(now)
        .bind(&skill_ids)
        .bind(&blob_ids)
        .bind(&names)
        .bind(&descriptions)
        .bind(&bodies)
        .execute(&mut **tx)
        .await
        .map_err(map_sqlx_err)?;
        Ok(())
    }

    /// Resolves a workflow's skill coverage to snapshot entries inside
    /// the run-creation transaction. `FOR SHARE` on the skill rows keeps
    /// a concurrent delete from surfacing as a raw FK failure on the
    /// snapshot insert; explicit names that do not exist fail closed.
    ///
    /// # Errors
    ///
    /// Returns [`RunStoreError::InvalidSkill`] when an explicitly referenced
    /// skill is absent or the tenant has more skills than the snapshot cap.
    pub async fn resolve_run_snapshot_entries_tx(
        &self,
        tx: &mut Transaction<'_, Postgres>,
        tenant_id: Uuid,
        workflow: &factory_dsl::WorkflowDef,
    ) -> Result<Vec<SkillSnapshotEntry>, RunStoreError> {
        let requirements = factory_core::skill::snapshot_requirements(workflow);
        if !requirements.all && requirements.names.is_empty() {
            return Ok(Vec::new());
        }
        let rows = if requirements.all {
            sqlx::query_as::<_, SkillRow>(
                "SELECT id, name, description, body, blob_id, created_at, updated_at \
                 FROM skills WHERE tenant_id = $1 ORDER BY name ASC, id ASC FOR SHARE",
            )
            .bind(tenant_id)
            .fetch_all(&mut **tx)
            .await
            .map_err(map_sqlx_err)?
        } else {
            let names: Vec<String> = requirements.names.iter().cloned().collect();
            sqlx::query_as::<_, SkillRow>(
                "SELECT id, name, description, body, blob_id, created_at, updated_at \
                 FROM skills WHERE tenant_id = $1 AND name = ANY($2) ORDER BY name ASC, id ASC FOR SHARE",
            )
            .bind(tenant_id)
            .bind(&names)
            .fetch_all(&mut **tx)
            .await
            .map_err(map_sqlx_err)?
        };
        let entries: Vec<SkillSnapshotEntry> = rows
            .into_iter()
            .map(|row| {
                let skill = Skill::from(row);
                SkillSnapshotEntry {
                    skill_id: skill.id,
                    blob_id: skill.blob_id,
                    name: skill.name,
                    description: skill.description,
                    body: skill.body,
                }
            })
            .collect();
        if entries.len() > MAX_SNAPSHOT_SKILLS {
            return Err(RunStoreError::InvalidSkill {
                reason: format!(
                    "tenant has {} skills, exceeding the run snapshot cap of {MAX_SNAPSHOT_SKILLS}",
                    entries.len()
                ),
            });
        }
        if !requirements.all {
            let missing: Vec<&str> = requirements
                .names
                .iter()
                .map(String::as_str)
                .filter(|name| !entries.iter().any(|e| &e.name == name))
                .collect();
            if !missing.is_empty() {
                return Err(RunStoreError::InvalidSkill {
                    reason: format!(
                        "workflow references unknown skill(s): {}",
                        missing.join(", ")
                    ),
                });
            }
        }
        Ok(entries)
    }

    /// Deletes up to `limit` orphan `skill_blobs` rows (referenced by no
    /// skill and no run snapshot), oldest first. Bounded so one sweep
    /// cannot delete unboundedly; the maintenance sweep calls it with the
    /// sweep batch limit. Blobs a concurrent save holds are skipped.
    ///
    /// # Errors
    ///
    /// Returns a backend error on failure.
    pub async fn prune_skill_blobs(&self, limit: u32) -> Result<u64, SharedStoreError> {
        let limit_i64 = i64::from(limit.clamp(1, 500));
        let mut tx = self.pool.begin().await.map_err(map_sqlx_err)?;
        let candidates = sqlx::query_scalar::<_, Uuid>(
            "SELECT b.id FROM skill_blobs b \
             WHERE NOT EXISTS (SELECT 1 FROM skills s WHERE s.blob_id = b.id AND s.tenant_id = b.tenant_id) \
               AND NOT EXISTS (SELECT 1 FROM run_skills rs WHERE rs.blob_id = b.id AND rs.tenant_id = b.tenant_id) \
             ORDER BY b.created_at ASC \
             LIMIT $1 \
             FOR UPDATE OF b SKIP LOCKED",
        )
        .bind(limit_i64)
        .fetch_all(&mut *tx)
        .await
        .map_err(map_sqlx_err)?;
        if candidates.is_empty() {
            return Ok(0);
        }
        // A save may have committed a reference after the query above took its
        // snapshot but before it locked the row. The locks now block new
        // references, so this second check is final.
        let res = sqlx::query(
            "DELETE FROM skill_blobs b \
             WHERE b.id = ANY($1) \
               AND NOT EXISTS (SELECT 1 FROM skills s WHERE s.blob_id = b.id AND s.tenant_id = b.tenant_id) \
               AND NOT EXISTS (SELECT 1 FROM run_skills rs WHERE rs.blob_id = b.id AND rs.tenant_id = b.tenant_id)",
        )
        .bind(&candidates)
        .execute(&mut *tx)
        .await
        .map_err(map_sqlx_err)?;
        tx.commit().await.map_err(map_sqlx_err)?;
        Ok(res.rows_affected())
    }
}
