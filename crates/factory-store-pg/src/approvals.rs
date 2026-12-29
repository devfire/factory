use factory_core::ids::{ApprovalId, IdempotencyKey, RepositoryId, RunId, TaskId};
    ApprovalDecision, ApprovalRequest, ApprovalStatus, IdempotentOutcome, RunEventKind,
    TaskStatus,
    let cnt: i32 = sqlx::query_scalar(
        "SELECT COUNT(*)::int AS cnt FROM workflow_tasks \
         WHERE run_id = $1 AND state_name = $2",
    )
    .bind(run_id.as_uuid())
    .bind(next_state_name.as_str())
    .fetch_one(&mut **tx)
    .await
    .map_err(map_sqlx_err)?;
    insert_workflow_task_tx(
        tx,
        TaskId::new(),
        run_id,
        &next_state_name,
        cnt.saturating_add(1),
        TaskStatus::Ready,
        next_policy,
        gate.input_revision_id,
        input_json,
        now,
    )
    .await?;

    sqlx::query(
        "UPDATE workflow_runs \
         SET status = 'running', status_detail_json = '{}'::jsonb, \
             transitions_count = transitions_count + 1, updated_at = $1 \
         WHERE id = $2",
    )
    .bind(now)
    .bind(run_id.as_uuid())
    .execute(&mut **tx)
    .await
    .map_err(map_sqlx_err)?;
