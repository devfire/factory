use std::str::FromStr;

use super::*;
use crate::db::map_sqlx_err;

#[test]
fn decode_errors_surface_typed_store_error() {
    assert!(matches!(
        SharedStoreError::from(TaskStatus::from_str("corrupt_status").unwrap_err()),
        SharedStoreError::Decode {
            entity: "task_status",
            ..
        }
    ));
    assert!(matches!(
        SharedStoreError::from(IdempotencyPolicy::from_str("bogus").unwrap_err()),
        SharedStoreError::Decode {
            entity: "idempotency_policy",
            ..
        }
    ));
    assert!(matches!(
        SharedStoreError::from(ApprovalStatus::from_str("bogus").unwrap_err()),
        SharedStoreError::Decode {
            entity: "approval_status",
            ..
        }
    ));
    let bad_size = ArtifactSummaryRow {
        id: Uuid::new_v4(),
        run_id: Uuid::new_v4(),
        task_id: Uuid::new_v4(),
        logical_path: "plan.md".to_owned(),
        content_type: "text/markdown".to_owned(),
        sha256: "a".repeat(64),
        size_bytes: -1,
        created_at: Utc::now(),
    };
    assert!(matches!(
        bad_size.into_domain(),
        Err(SharedStoreError::Decode {
            entity: "artifact_summary",
            ..
        })
    ));
    let col_err = map_sqlx_err(sqlx::Error::ColumnNotFound("renamed_col".to_owned()));
    assert!(matches!(col_err, SharedStoreError::Decode { .. }));
}

#[test]
fn negative_counters_are_decode_errors() {
    let now = Utc::now();
    let task_row = |visit_index: i32| TaskRow {
        id: Uuid::new_v4(),
        run_id: Uuid::new_v4(),
        state_name: "s".to_owned(),
        visit_index,
        status: "ready".to_owned(),
        idempotency_policy: "safe_to_repeat".to_owned(),
        input_revision_id: None,
        output_revision_id: None,
        input_json: serde_json::json!({}),
        output_json: None,
        lease_owner: None,
        lease_epoch: 0,
        lease_expires_at: None,
        next_run_at: None,
        created_at: now,
        updated_at: now,
    };
    for row in [task_row(0), task_row(-1)] {
        assert!(matches!(
            row.into_domain(),
            Err(SharedStoreError::Decode {
                entity: "workflow_task",
                ..
            })
        ));
    }
}
