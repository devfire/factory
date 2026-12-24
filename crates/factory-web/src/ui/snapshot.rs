//! Run-list aggregates and the `/ui/events` SSE snapshot: summary stats
//! plus a signed JSON row list so SSR and the SSE stream never disagree.

use factory_core::model::{CostUsd, RunStatus, WorkflowRun};
use serde::Serialize;

use super::rows::RunRow;

/// Aggregates shown in the index KPI strip; shared by the SSR page and the
/// `/ui/events` SSE snapshot so the two can never disagree.
pub(crate) struct SummaryStats {
    pub(crate) success_rate: String,
    pub(crate) total_cost: String,
    pub(crate) running: usize,
}

// Counts are bounded by the UI run-list limit, far below 2^53, so the f64 percentage cannot lose precision in practice.
#[allow(clippy::cast_precision_loss)]
pub(crate) fn summary_stats(runs: &[WorkflowRun]) -> SummaryStats {
    let running = runs
        .iter()
        .filter(|r| r.status == RunStatus::Running)
        .count();
    let completed = runs
        .iter()
        .filter(|r| {
            matches!(
                r.status,
                RunStatus::Succeeded
                    | RunStatus::Failed { .. }
                    | RunStatus::Cancelled
                    | RunStatus::TimedOut
            )
        })
        .count();
    let succeeded = runs
        .iter()
        .filter(|r| r.status == RunStatus::Succeeded)
        .count();
    let success_rate = if completed == 0 {
        "—".to_owned()
    } else {
        format!("{:.1}%", succeeded as f64 / completed as f64 * 100.0)
    };
    let total_cost = runs.iter().map(|r| r.cost_usd).sum::<CostUsd>().to_string();
    SummaryStats {
        success_rate,
        total_cost,
        running,
    }
}

/// One run as sent in the `/ui/events` SSE snapshot. Field values mirror
/// `RunRow` exactly (same truncation/date format) so the client renders
/// rows identically to the SSR table.
#[derive(Serialize)]
pub(crate) struct RunSnapshotRow {
    pub(crate) id: String,
    pub(crate) display_id: String,
    pub(crate) workflow_name: String,
    pub(crate) workflow_href: String,
    pub(crate) status_class: &'static str,
    pub(crate) status_label: &'static str,
    pub(crate) cost_usd: String,
    pub(crate) created: String,
}

impl From<RunRow> for RunSnapshotRow {
    fn from(row: RunRow) -> Self {
        Self {
            id: row.id,
            display_id: row.display_id,
            workflow_name: row.workflow_name,
            workflow_href: row.workflow_href,
            status_class: row.status.class,
            status_label: row.status.label,
            cost_usd: row.cost_usd,
            created: row.created,
        }
    }
}

#[derive(Serialize)]
struct RunsSnapshotJson<'a> {
    runs: Vec<RunSnapshotRow>,
    total: usize,
    success_rate: &'a str,
    total_cost: &'a str,
    running: usize,
}

/// JSON snapshot of the run list plus a change signature for SSE dedupe:
/// the signature covers everything the client renders (identity, order,
/// status, cost) plus `updated_at`/`transitions_count`, so any visible
/// change — and any state transition behind one — produces a new emit.
pub(crate) struct RunsSnapshot {
    pub(crate) signature: String,
    pub(crate) json: String,
}

pub(crate) fn runs_snapshot(runs: &[WorkflowRun]) -> Result<RunsSnapshot, serde_json::Error> {
    let stats = summary_stats(runs);
    let mut signature = String::new();
    let rows = runs
        .iter()
        .map(|run| {
            let row = RunRow::from(run);
            signature.push_str(&row.id);
            signature.push('|');
            signature.push_str(row.status.class);
            signature.push('|');
            signature.push_str(&row.workflow_name);
            signature.push('|');
            signature.push_str(&row.workflow_href);
            signature.push('|');
            signature.push_str(&row.cost_usd);
            signature.push('|');
            signature.push_str(&run.transitions_count.to_string());
            signature.push('|');
            signature.push_str(&run.updated_at.to_rfc3339());
            signature.push(';');
            RunSnapshotRow::from(row)
        })
        .collect();
    let json = serde_json::to_string(&RunsSnapshotJson {
        total: runs.len(),
        success_rate: &stats.success_rate,
        total_cost: &stats.total_cost,
        running: stats.running,
        runs: rows,
    })?;
    Ok(RunsSnapshot { signature, json })
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::{TimeZone, Utc};
    use factory_core::ids::{RunId, Sha256Hex, WorkflowId};
    use factory_core::model::RunLimits;
    use uuid::Uuid;

    fn test_run(id: Uuid, status: RunStatus, cost: CostUsd) -> WorkflowRun {
        let now = Utc.with_ymd_and_hms(2026, 12, 19, 12, 0, 0).unwrap();
        WorkflowRun {
            id: RunId::from_uuid(id),
            tenant_id: Uuid::nil(),
            workflow_id: None,
            workflow_revision: None,
            workflow_name: "wf".to_owned(),
            workflow_yaml: String::new(),
            workflow_sha256: Sha256Hex::parse(&"0".repeat(64)).unwrap(),
            repo_url: "https://example.com/repo.git".to_owned(),
            repository_id: None,
            environment: std::collections::BTreeMap::new(),
            requested_by: "alice".to_owned(),
            base_commit_sha: factory_core::ids::CommitSha::parse(
                "abc0000000000000000000000000000000000000",
            )
            .unwrap(),
            prompt: String::new(),
            verify_command: Vec::new(),
            status,
            limits: RunLimits::default(),
            transitions_count: 1,
            active_seconds: 0,
            cost_usd: cost,
            created_at: now,
            updated_at: now,
            wall_clock_deadline_at: now,
        }
    }

    #[test]
    fn summary_stats_counts_running_success_and_spend() {
        let runs = vec![
            test_run(
                Uuid::from_u128(1),
                RunStatus::Running,
                CostUsd::from_usd_whole(1),
            ),
            test_run(
                Uuid::from_u128(2),
                RunStatus::Succeeded,
                CostUsd::from_usd_whole(2),
            ),
            test_run(
                Uuid::from_u128(3),
                RunStatus::Failed {
                    error_code: "boom".to_owned(),
                    message: "boom".to_owned(),
                },
                CostUsd::from_usd_whole(3),
            ),
        ];
        let stats = summary_stats(&runs);
        assert_eq!(stats.running, 1);
        assert_eq!(stats.success_rate, "50.0%");
        assert_eq!(stats.total_cost, "6.0000");
    }

    #[test]
    fn snapshot_signature_changes_with_status_cost_and_membership() {
        let a = test_run(Uuid::from_u128(1), RunStatus::Running, CostUsd::ZERO);
        let b = test_run(Uuid::from_u128(2), RunStatus::Pending, CostUsd::ZERO);
        let base = runs_snapshot(&[a.clone(), b.clone()]).unwrap();
        let same = runs_snapshot(&[a.clone(), b.clone()]).unwrap();
        assert_eq!(base.signature, same.signature);

        let mut status_changed = a.clone();
        status_changed.status = RunStatus::Succeeded;
        assert_ne!(
            base.signature,
            runs_snapshot(&[status_changed, b.clone()])
                .unwrap()
                .signature
        );

        let mut cost_changed = a;
        cost_changed.cost_usd = CostUsd::from_usd_whole(1);
        assert_ne!(
            base.signature,
            runs_snapshot(&[cost_changed, b.clone()]).unwrap().signature
        );

        assert_ne!(base.signature, runs_snapshot(&[b]).unwrap().signature);
    }

    #[test]
    fn snapshot_json_carries_row_and_aggregate_fields() {
        let runs = vec![test_run(
            Uuid::from_u128(7),
            RunStatus::Running,
            CostUsd::from_usd_whole(2),
        )];
        let snapshot = runs_snapshot(&runs).unwrap();
        let value: serde_json::Value = serde_json::from_str(&snapshot.json).unwrap();
        assert_eq!(value["total"], 1);
        assert_eq!(value["running"], 1);
        assert_eq!(value["runs"][0]["status_class"], "running");
        assert_eq!(value["runs"][0]["status_label"], "Running");
        assert_eq!(value["runs"][0]["workflow_name"], "wf");
        assert_eq!(
            value["runs"][0]["workflow_href"],
            format!("/ui/workflows/snapshots/{}", "0".repeat(64))
        );
    }

    #[test]
    fn snapshot_workflow_href_uses_saved_workflow_guid() {
        let mut run = test_run(Uuid::from_u128(7), RunStatus::Running, CostUsd::ZERO);
        run.workflow_id = Some(WorkflowId::from_uuid(Uuid::from_u128(9)));
        let snapshot = runs_snapshot(&[run]).unwrap();
        let value: serde_json::Value = serde_json::from_str(&snapshot.json).unwrap();
        assert_eq!(
            value["runs"][0]["workflow_href"],
            "/ui/workflows/00000000-0000-0000-0000-000000000009"
        );
    }
}
