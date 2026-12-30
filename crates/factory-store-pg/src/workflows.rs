use async_trait::async_trait;
use chrono::{DateTime, Utc};
use factory_core::error::RunStoreError;
use factory_core::events::ChangeEvent;
use factory_core::identity::AuthContext;
use factory_core::ids::{IdempotencyKey, WorkflowId};
use factory_core::model::{
    CreateWorkflowRequest, CreateWorkflowRevisionRequest, IdempotentOutcome,
    MAX_WORKFLOWS_PAGE_QUERY, RunSummary, UpdateWorkflowMetadataRequest, Workflow, WorkflowDetail,
    WorkflowRevision, WorkflowRevisionSummary, WorkflowRun, validate_workflow_description,
};
use factory_core::ports::{RunListCursor, WorkflowListCursor, WorkflowStore};

use crate::PgStore;
use crate::db::{fingerprint_json, map_sqlx_err, notify_change_tx, run_idempotent_tx};
use crate::mapping::{RUN_LIST_COLUMNS, RunListRow, RunSummaryRow, run_summary_query};
use crate::workflow_rows::{
    RevisionRow, RevisionSummaryRow, WorkflowRow, encode_layout, ensure_workflow_exists,
    is_active_name_conflict,
};

impl PgStore {
    pub(crate) async fn list_workflow_runs_inner(
        &self,
        auth: &AuthContext,
        workflow_id: WorkflowId,
        limit: u32,
        after: Option<RunListCursor>,
    ) -> Result<Vec<WorkflowRun>, RunStoreError> {
        ensure_workflow_exists(&self.pool, auth.tenant_id, workflow_id).await?;
        let (after_at, after_id) =
            after.map_or((None, None), |c| (Some(c.created_at), Some(c.id.as_uuid())));
        let rows = sqlx::query_as::<_, RunListRow>(&format!(
            "SELECT {RUN_LIST_COLUMNS} FROM workflow_runs WHERE tenant_id = $1 AND workflow_id = $2 \
             AND ($3::timestamptz IS NULL OR (created_at, id) < ($3, $4)) \
             ORDER BY created_at DESC, id DESC LIMIT $5"
        ))
        .bind(auth.tenant_id)
        .bind(workflow_id.as_uuid())
        .bind(after_at)
        .bind(after_id)
        .bind(i64::from(limit.min(500)))
        .fetch_all(&self.pool)
        .await
        .map_err(map_sqlx_err)?;
        rows.into_iter()
            .map(|row| row.into_domain().map_err(Into::into))
            .collect()
    }
}

#[async_trait]
impl WorkflowStore for PgStore {
    async fn create_workflow_idempotent(
        &self,
        auth: &AuthContext,
        idempotency_key: &IdempotencyKey,
        req: &CreateWorkflowRequest,
        now: DateTime<Utc>,
    ) -> Result<IdempotentOutcome<WorkflowDetail>, RunStoreError> {
        auth.require_admin("creating workflows")?;
        validate_workflow_description(&req.description)?;
        let scope = format!("create_workflow:{}:{}", auth.tenant_id, auth.user_id);
        let fingerprint = fingerprint_json(req)?;
        run_idempotent_tx(
            &self.pool,
            &scope,
            idempotency_key,
            &fingerprint,
            now,
            "workflow",
            async |tx| {

        let workflow_id = WorkflowId::new();
        let insert_res = sqlx::query(
            "INSERT INTO workflows ( \
                tenant_id, created_by_user_id, \
                id, name, description, latest_revision, archived_at, created_by, created_at, updated_at \
             ) VALUES ($1, $2, $3, $4, $5, 1, NULL, $6, $7, $7)",
        )
        .bind(auth.tenant_id)
        .bind(auth.user_id)
        .bind(workflow_id.as_uuid())
        .bind(&req.name)
        .bind(&req.description)
        .bind(&auth.login)
        .bind(now)
        .execute(&mut **tx)
        .await;

        if let Err(err) = insert_res {
            if is_active_name_conflict(&err) {
                return Err(RunStoreError::WorkflowNameConflict {
                    name: req.name.clone(),
                });
            }
            return Err(map_sqlx_err(err).into());
        }

        let layout_json = encode_layout(req.layout.as_ref())?;
        sqlx::query(
            "INSERT INTO workflow_revisions ( \
                tenant_id, created_by_user_id, \
                workflow_id, revision, workflow_yaml, workflow_sha256, layout_json, created_by, created_at \
             ) VALUES ($1, $2, $3, 1, $4, $5, $6, $7, $8)",
        )
        .bind(auth.tenant_id)
        .bind(auth.user_id)
        .bind(workflow_id.as_uuid())
        .bind(&req.workflow_yaml)
        .bind(req.workflow_sha256.as_str())
        .bind(layout_json)
        .bind(&auth.login)
        .bind(now)
        .execute(&mut **tx)
        .await
        .map_err(map_sqlx_err)?;

        let detail = WorkflowDetail {
            workflow: Workflow {
                id: workflow_id,
                name: req.name.clone(),
                description: req.description.clone(),
                latest_revision: 1,
                archived_at: None,
                created_by: auth.login.clone(),
                created_at: now,
                updated_at: now,
            },
            revision: WorkflowRevision {
                workflow_id,
                revision: 1,
                workflow_yaml: req.workflow_yaml.clone(),
                workflow_sha256: req.workflow_sha256.clone(),
                layout: req.layout.clone(),
                created_by: auth.login.clone(),
                created_at: now,
            },
        };

        notify_change_tx(
            tx,
            &ChangeEvent::Workflow {
                tenant_id: auth.tenant_id,
                workflow_id,
            },
        )
        .await?;

        Ok(detail)
            },
        )
        .await
    }

    async fn create_workflow_revision_idempotent(
        &self,
        auth: &AuthContext,
        workflow_id: WorkflowId,
        idempotency_key: &IdempotencyKey,
        req: &CreateWorkflowRevisionRequest,
        now: DateTime<Utc>,
    ) -> Result<IdempotentOutcome<WorkflowRevision>, RunStoreError> {
        auth.require_admin("publishing workflow revisions")?;
        let scope = format!(
            "create_workflow_revision:{}:{}:{workflow_id}",
            auth.tenant_id, auth.user_id
        );
        let fingerprint = fingerprint_json(req)?;
        run_idempotent_tx(
            &self.pool,
            &scope,
            idempotency_key,
            &fingerprint,
            now,
            "workflow_revision",
            async |tx| {

        let wf_row = sqlx::query_as::<_, WorkflowRow>(
            "SELECT id, name, description, latest_revision, archived_at, created_by, created_at, updated_at \
             FROM workflows WHERE id = $1 AND tenant_id = $2 FOR UPDATE",
        )
        .bind(workflow_id.as_uuid())
        .bind(auth.tenant_id)
        .fetch_optional(&mut **tx)
        .await
        .map_err(map_sqlx_err)?
        .ok_or(RunStoreError::WorkflowNotFound(workflow_id))?;

        let wf = wf_row.into_domain()?;
        if wf.archived_at.is_some() {
            return Err(RunStoreError::WorkflowArchived(workflow_id));
        }
        if req.name != wf.name {
            return Err(RunStoreError::WorkflowNameMismatch {
                workflow_id,
                expected: wf.name,
                actual: req.name.clone(),
            });
        }
        if let Some(expected) = req.expected_revision
            && expected != wf.latest_revision
        {
            return Err(RunStoreError::WorkflowRevisionConflict {
                workflow_id,
                expected,
                actual: wf.latest_revision,
            });
        }

        let next_rev =
            wf.latest_revision
                .checked_add(1)
                .ok_or_else(|| RunStoreError::InvalidTransition {
                    reason: format!("workflow {workflow_id} revision counter overflow"),
                })?;
        let next_rev_i32 = i32::try_from(next_rev).map_err(|_| RunStoreError::InvalidTransition {
            reason: format!("workflow {workflow_id} revision counter overflow"),
        })?;

        let layout_json = encode_layout(req.layout.as_ref())?;
        sqlx::query(
            "INSERT INTO workflow_revisions ( \
                tenant_id, created_by_user_id, \
                workflow_id, revision, workflow_yaml, workflow_sha256, layout_json, created_by, created_at \
             ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)",
        )
        .bind(auth.tenant_id)
        .bind(auth.user_id)
        .bind(workflow_id.as_uuid())
        .bind(next_rev_i32)
        .bind(&req.workflow_yaml)
        .bind(req.workflow_sha256.as_str())
        .bind(layout_json)
        .bind(&auth.login)
        .bind(now)
        .execute(&mut **tx)
        .await
        .map_err(map_sqlx_err)?;

        sqlx::query("UPDATE workflows SET latest_revision = $1, updated_at = $2 WHERE id = $3")
            .bind(next_rev_i32)
            .bind(now)
            .bind(workflow_id.as_uuid())
            .execute(&mut **tx)
            .await
            .map_err(map_sqlx_err)?;

        let rev = WorkflowRevision {
            workflow_id,
            revision: next_rev,
            workflow_yaml: req.workflow_yaml.clone(),
            workflow_sha256: req.workflow_sha256.clone(),
            layout: req.layout.clone(),
            created_by: auth.login.clone(),
            created_at: now,
        };

        notify_change_tx(
            tx,
            &ChangeEvent::Workflow {
                tenant_id: auth.tenant_id,
                workflow_id,
            },
        )
        .await?;

        Ok(rev)
            },
        )
        .await
    }

    async fn update_workflow_metadata(
        &self,
        auth: &AuthContext,
        workflow_id: WorkflowId,
        req: &UpdateWorkflowMetadataRequest,
        now: DateTime<Utc>,
    ) -> Result<Workflow, RunStoreError> {
        auth.require_admin("updating workflows")?;
        validate_workflow_description(&req.description)?;
        let mut tx = self.pool.begin().await.map_err(map_sqlx_err)?;
        let archived_at: Option<Option<DateTime<Utc>>> = sqlx::query_scalar(
            "SELECT archived_at FROM workflows WHERE id = $1 AND tenant_id = $2 FOR UPDATE",
        )
        .bind(workflow_id.as_uuid())
        .bind(auth.tenant_id)
        .fetch_optional(&mut *tx)
        .await
        .map_err(map_sqlx_err)?;
        let Some(archived_at) = archived_at else {
            return Err(RunStoreError::WorkflowNotFound(workflow_id));
        };
        if archived_at.is_some() {
            return Err(RunStoreError::WorkflowArchived(workflow_id));
        }
        let row = sqlx::query_as::<_, WorkflowRow>(
            "UPDATE workflows SET description = $1, updated_at = $2 WHERE id = $3 AND tenant_id = $4 \
             RETURNING id, name, description, latest_revision, archived_at, created_by, created_at, updated_at",
        )
        .bind(&req.description)
        .bind(now)
        .bind(workflow_id.as_uuid())
        .bind(auth.tenant_id)
        .fetch_one(&mut *tx)
        .await
        .map_err(map_sqlx_err)?;
        notify_change_tx(
            &mut tx,
            &ChangeEvent::Workflow {
                tenant_id: auth.tenant_id,
                workflow_id,
            },
        )
        .await?;
        tx.commit().await.map_err(map_sqlx_err)?;
        row.into_domain()
    }

    async fn archive_workflow(
        &self,
        auth: &AuthContext,
        workflow_id: WorkflowId,
        now: DateTime<Utc>,
    ) -> Result<(), RunStoreError> {
        auth.require_admin("archiving workflows")?;
        let mut tx = self.pool.begin().await.map_err(map_sqlx_err)?;
        let res = sqlx::query(
            "UPDATE workflows SET archived_at = COALESCE(archived_at, $1), updated_at = $1 \
             WHERE id = $2 AND tenant_id = $3",
        )
        .bind(now)
        .bind(workflow_id.as_uuid())
        .bind(auth.tenant_id)
        .execute(&mut *tx)
        .await
        .map_err(map_sqlx_err)?;
        if res.rows_affected() == 0 {
            return Err(RunStoreError::WorkflowNotFound(workflow_id));
        }
        notify_change_tx(
            &mut tx,
            &ChangeEvent::Workflow {
                tenant_id: auth.tenant_id,
                workflow_id,
            },
        )
        .await?;
        tx.commit().await.map_err(map_sqlx_err)?;
        Ok(())
    }

    async fn get_workflow(
        &self,
        auth: &AuthContext,
        workflow_id: WorkflowId,
    ) -> Result<WorkflowDetail, RunStoreError> {
        let wf_row = sqlx::query_as::<_, WorkflowRow>(
            "SELECT id, name, description, latest_revision, archived_at, created_by, created_at, updated_at \
             FROM workflows WHERE id = $1 AND tenant_id = $2",
        )
        .bind(workflow_id.as_uuid())
        .bind(auth.tenant_id)
        .fetch_optional(&self.pool)
        .await
        .map_err(map_sqlx_err)?
        .ok_or(RunStoreError::WorkflowNotFound(workflow_id))?;
        let workflow = wf_row.into_domain()?;
        let revision = self
            .get_workflow_revision(auth, workflow_id, workflow.latest_revision)
            .await?;
        Ok(WorkflowDetail { workflow, revision })
    }

    async fn list_workflows(
        &self,
        auth: &AuthContext,
        name: Option<&str>,
        limit: u32,
        after: Option<WorkflowListCursor>,
    ) -> Result<Vec<Workflow>, RunStoreError> {
        let limit_i64 = i64::from(limit.clamp(1, MAX_WORKFLOWS_PAGE_QUERY));
        let (after_at, after_id) =
            after.map_or((None, None), |c| (Some(c.created_at), Some(c.id.as_uuid())));
        // Ordered by the immutable `created_at`, not `updated_at`: a
        // revision bumps `updated_at` and would move the row in front of
        // an in-flight cursor, so a paged reader skipped it entirely.
        let rows = sqlx::query_as::<_, WorkflowRow>(
            "SELECT id, name, description, latest_revision, archived_at, created_by, created_at, updated_at \
             FROM workflows WHERE archived_at IS NULL AND tenant_id = $1 AND ($2::text IS NULL OR name = $2) \
             AND ($3::timestamptz IS NULL OR created_at < $3 OR (created_at = $3 AND id > $4)) \
             ORDER BY created_at DESC, id ASC LIMIT $5",
        )
        .bind(auth.tenant_id)
        .bind(name)
        .bind(after_at)
        .bind(after_id)
        .bind(limit_i64)
        .fetch_all(&self.pool)
        .await
        .map_err(map_sqlx_err)?;
        rows.into_iter().map(WorkflowRow::into_domain).collect()
    }

    async fn list_workflow_revisions(
        &self,
        auth: &AuthContext,
        workflow_id: WorkflowId,
        limit: u32,
        after: Option<u32>,
    ) -> Result<Vec<WorkflowRevisionSummary>, RunStoreError> {
        ensure_workflow_exists(&self.pool, auth.tenant_id, workflow_id).await?;
        let limit_i64 = i64::from(limit.clamp(1, MAX_WORKFLOWS_PAGE_QUERY));
        let after_i32 = after.map(i32::try_from).transpose().map_err(|_| {
            RunStoreError::WorkflowRevisionNotFound {
                workflow_id,
                revision: after.unwrap_or(u32::MAX),
            }
        })?;
        let rows = sqlx::query_as::<_, RevisionSummaryRow>(
            "SELECT revision, workflow_sha256, created_by, created_at \
             FROM workflow_revisions WHERE workflow_id = $1 AND tenant_id = $2 \
             AND ($3::int IS NULL OR revision < $3) \
             ORDER BY revision DESC LIMIT $4",
        )
        .bind(workflow_id.as_uuid())
        .bind(auth.tenant_id)
        .bind(after_i32)
        .bind(limit_i64)
        .fetch_all(&self.pool)
        .await
        .map_err(map_sqlx_err)?;
        rows.into_iter()
            .map(RevisionSummaryRow::into_domain)
            .collect()
    }

    async fn get_workflow_revision(
        &self,
        auth: &AuthContext,
        workflow_id: WorkflowId,
        revision: u32,
    ) -> Result<WorkflowRevision, RunStoreError> {
        let rev_i32 =
            i32::try_from(revision).map_err(|_| RunStoreError::WorkflowRevisionNotFound {
                workflow_id,
                revision,
            })?;
        if rev_i32 < 1 {
            return Err(RunStoreError::WorkflowRevisionNotFound {
                workflow_id,
                revision,
            });
        }
        let row = sqlx::query_as::<_, RevisionRow>(
            "SELECT workflow_id, revision, workflow_yaml, workflow_sha256, layout_json, created_by, created_at \
             FROM workflow_revisions WHERE workflow_id = $1 AND revision = $2 AND tenant_id = $3",
        )
        .bind(workflow_id.as_uuid())
        .bind(rev_i32)
        .bind(auth.tenant_id)
        .fetch_optional(&self.pool)
        .await
        .map_err(map_sqlx_err)?
        .ok_or(RunStoreError::WorkflowRevisionNotFound {
            workflow_id,
            revision,
        })?;
        row.into_domain()
    }

    async fn list_runs_for_workflow(
        &self,
        auth: &AuthContext,
        workflow_id: WorkflowId,
        limit: u32,
    ) -> Result<Vec<RunSummary>, RunStoreError> {
        ensure_workflow_exists(&self.pool, auth.tenant_id, workflow_id).await?;
        let limit_i64 = i64::from(limit.clamp(1, 500));
        let rows = sqlx::query_as::<_, RunSummaryRow>(run_summary_query!(
            "WHERE workflow_id = $1 AND tenant_id = $2 ORDER BY created_at DESC LIMIT $3"
        ))
        .bind(workflow_id.as_uuid())
        .bind(auth.tenant_id)
        .bind(limit_i64)
        .fetch_all(&self.pool)
        .await
        .map_err(map_sqlx_err)?;
        rows.into_iter()
            .map(|row| row.into_domain().map_err(Into::into))
            .collect()
    }
}
