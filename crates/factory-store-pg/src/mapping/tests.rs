use std::str::FromStr;

use super::*;
use crate::db::map_sqlx_err;

#[test]
fn run_status_roundtrips() {
    let approval_id = ApprovalId::new();
    let cases = [
        RunStatus::Pending,
        RunStatus::Running,
        RunStatus::WaitingApproval { approval_id },
        RunStatus::Succeeded,
        RunStatus::Failed {
            error_code: "BudgetExceeded".to_owned(),
            message: "too expensive".to_owned(),
        },
        RunStatus::Cancelled,
        RunStatus::TimedOut,
    ];
    for status in cases {
        let (tag, detail) = encode_run_status(&status);
        let decoded = decode_run_status(tag, &detail).expect("valid status");
        assert_eq!(decoded, status);
    }
}

#[test]
fn decode_run_status_rejects_unknown_and_missing_approval_id() {
    assert!(matches!(
        decode_run_status("bogus", &serde_json::json!({})),
        Err(StoreError::Decode {
            entity: "run_status",
            ..
        })
    ));
    assert!(matches!(
        decode_run_status("waiting_approval", &serde_json::json!({})),
        Err(StoreError::Decode {
            entity: "run_status",
            ..
        })
    ));
}

#[test]
fn decode_errors_surface_typed_store_error() {
    assert!(matches!(
        StoreError::from(TaskStatus::from_str("corrupt_status").unwrap_err()),
        StoreError::Decode {
            entity: "task_status",
            ..
        }
    ));
    assert!(matches!(
        StoreError::from(IdempotencyPolicy::from_str("bogus").unwrap_err()),
        StoreError::Decode {
            entity: "idempotency_policy",
            ..
        }
    ));
    assert!(matches!(
        StoreError::from(ApprovalStatus::from_str("bogus").unwrap_err()),
        StoreError::Decode {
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
        Err(StoreError::Decode {
            entity: "artifact_summary",
            ..
        })
    ));
    let col_err = map_sqlx_err(sqlx::Error::ColumnNotFound("renamed_col".to_owned()));
    assert!(matches!(col_err, StoreError::Decode { .. }));
}

#[test]
fn negative_counters_are_decode_errors() {
    let now = Utc::now();
    let run_row = |transitions_count: i32, active_seconds: i64| RunRow {
        id: Uuid::new_v4(),
        tenant_id: Uuid::nil(),
        workflow_id: None,
        workflow_revision: None,
        workflow_name: "w".to_owned(),
        workflow_yaml: "x".to_owned(),
        workflow_sha256: "a".repeat(64),
        repo_url: "https://example.com/r.git".to_owned(),
        repository_id: None,
        environment_json: serde_json::json!({}),
        requested_by: "alice".to_owned(),
        work_item_id: None,
        source_issue_json: None,
        change_request_url: None,
        base_commit_sha: "a".repeat(40),
        prompt: String::new(),
        verify_command_json: serde_json::json!([]),
        status: "pending".to_owned(),
        status_detail_json: serde_json::json!({}),
        limits_json: serde_json::to_value(RunLimits::default()).unwrap(),
        transitions_count,
        active_seconds,
        cost_usd: 0,
        created_at: now,
        updated_at: now,
        wall_clock_deadline_at: now,
    };
    for row in [run_row(-1, 0), run_row(0, -1)] {
        assert!(matches!(
            row.into_domain(),
            Err(StoreError::Decode {
                entity: "workflow_run",
                ..
            })
        ));
    }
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
            Err(StoreError::Decode {
                entity: "workflow_task",
                ..
            })
        ));
    }
}
