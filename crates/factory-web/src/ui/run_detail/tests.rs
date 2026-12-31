use askama::Template;
use factory_core::ids::{ApprovalId, ArtifactId, CommitSha, RunId, Sha256Hex};
use factory_core::model::{
    ApprovalDecision, ApprovalStatus, CostUsd, RunLimits, RunStatus, WorkflowRun,
};

use super::actions::ui_decision_idempotency_key;
use super::review::render_bounded_plan_markdown;
use super::{RunTemplate, failure_fields};
use crate::ui::common::{SanitizedHtml, TenantSwitcher, https_url};
use crate::ui::task_logs::MAX_UI_ARTIFACT_PREVIEW_BYTES;
use crate::ui::workflow::Pipeline;

#[test]
fn ui_decision_key_replays_same_decision_only() {
    let approval = ApprovalId::new();
    let approve = ApprovalDecision::Approve { comment: None };
    let first = ui_decision_idempotency_key(approval, &approve).unwrap();
    let replay = ui_decision_idempotency_key(approval, &approve).unwrap();
    assert_eq!(first.as_str(), replay.as_str());
    let reject = ApprovalDecision::Reject {
        feedback: String::new(),
    };
    assert_ne!(
        first.as_str(),
        ui_decision_idempotency_key(approval, &reject)
            .unwrap()
            .as_str()
    );
}

/// A plan that could not be loaded must be named as such and must
/// keep the Approve form off the page: "no plan" is a state the
/// reviewer can judge; a load failure is not (#474).
#[test]
fn run_page_with_unavailable_plan_hides_the_approve_form() {
    let now = chrono::Utc::now();
    let run = WorkflowRun {
        id: RunId::new(),
        tenant_id: uuid::Uuid::new_v4(),
        workflow_id: None,
        workflow_revision: None,
        workflow_name: "two-step".to_owned(),
        workflow_yaml: String::new(),
        workflow_sha256: Sha256Hex::parse(&"a".repeat(64)).unwrap(),
        repo_url: "https://example.com/repo.git".to_owned(),
        repository_id: None,
        environment: std::collections::BTreeMap::new(),
        requested_by: "alice".to_owned(),
        work_item_id: None,
        origin: None,
        change_request_url: None,
        base_commit_sha: CommitSha::parse("0123456789abcdef0123456789abcdef01234567").unwrap(),
        prompt: "test".to_owned(),
        verify_command: vec![],
        status: RunStatus::WaitingApproval {
            approval_id: ApprovalId::new(),
        },
        limits: RunLimits::default(),
        transitions_count: 1,
        active_seconds: 0,
        cost_usd: CostUsd::ZERO,
        created_at: now,
        updated_at: now,
        wall_clock_deadline_at: now + chrono::Duration::hours(1),
    };
    let html = RunTemplate {
        csrf_token: String::new(),
        tenant_switcher: TenantSwitcher {
            current_slug: "t".to_owned(),
            tenants: Vec::new(),
        },
        line: Pipeline::new(&run, &[], &[]),
        failure_error_code: String::new(),
        failure_message: String::new(),
        cost_usd: run.cost_usd.to_string(),
        created: String::new(),
        transitions_count: run.transitions_count,
        repo_url: run.repo_url.clone(),
        change_request_url: None,
        base_commit_sha: run.base_commit_sha.to_string(),
        plan_html: None,
        plan_truncated: false,
        plan_artifact_id: None,
        plan_unavailable: true,
        approval_id: ApprovalId::new().to_string(),
        approval_status: Some(ApprovalStatus::Pending),
        can_decide: true,
        decision_reason: String::new(),
        can_cancel: false,
        approval_plan_sha256: String::new(),
        approval_workflow_sha256: String::new(),
        approval_workflow_revision: None,
        approval_effective_commands: Vec::new(),
        approval_workflow_yaml: String::new(),
        steps: Vec::new(),
        events: Vec::new(),
        hidden_events: 0,
        trace: None,
    }
    .render()
    .unwrap();
    assert!(
        html.contains("Could not load the plan for this run")
            && html.contains("approval is disabled"),
        "unavailable plan must be named and must disable approval"
    );
    assert!(
        !html.contains(r#"name="decision""#),
        "no Approve/Reject form may render without a plan"
    );
}

/// A truncated plan preview must link to the full bytes (`?download=1`),
/// not to the same bounded preview page the reviewer is already on (#486).
#[test]
fn truncated_plan_links_to_full_download() {
    let now = chrono::Utc::now();
    let run = WorkflowRun {
        id: RunId::new(),
        tenant_id: uuid::Uuid::new_v4(),
        workflow_id: None,
        workflow_revision: None,
        workflow_name: "two-step".to_owned(),
        workflow_yaml: String::new(),
        workflow_sha256: Sha256Hex::parse(&"a".repeat(64)).unwrap(),
        repo_url: "https://example.com/repo.git".to_owned(),
        repository_id: None,
        environment: std::collections::BTreeMap::new(),
        requested_by: "alice".to_owned(),
        work_item_id: None,
        origin: None,
        change_request_url: None,
        base_commit_sha: CommitSha::parse("0123456789abcdef0123456789abcdef01234567").unwrap(),
        prompt: "test".to_owned(),
        verify_command: vec![],
        status: RunStatus::WaitingApproval {
            approval_id: ApprovalId::new(),
        },
        limits: RunLimits::default(),
        transitions_count: 1,
        active_seconds: 0,
        cost_usd: CostUsd::ZERO,
        created_at: now,
        updated_at: now,
        wall_clock_deadline_at: now + chrono::Duration::hours(1),
    };
    let artifact_id = ArtifactId::new();
    let html = RunTemplate {
        csrf_token: String::new(),
        tenant_switcher: TenantSwitcher {
            current_slug: "t".to_owned(),
            tenants: Vec::new(),
        },
        line: Pipeline::new(&run, &[], &[]),
        failure_error_code: String::new(),
        failure_message: String::new(),
        cost_usd: run.cost_usd.to_string(),
        created: String::new(),
        transitions_count: run.transitions_count,
        repo_url: run.repo_url.clone(),
        change_request_url: None,
        base_commit_sha: run.base_commit_sha.to_string(),
        plan_html: Some(SanitizedHtml::from_markdown("# Big plan")),
        plan_truncated: true,
        plan_artifact_id: Some(artifact_id.to_string()),
        plan_unavailable: false,
        approval_id: ApprovalId::new().to_string(),
        approval_status: None,
        can_decide: false,
        decision_reason: String::new(),
        can_cancel: false,
        approval_plan_sha256: String::new(),
        approval_workflow_sha256: String::new(),
        approval_workflow_revision: None,
        approval_effective_commands: Vec::new(),
        approval_workflow_yaml: String::new(),
        steps: Vec::new(),
        events: Vec::new(),
        hidden_events: 0,
        trace: None,
    }
    .render()
    .unwrap();
    assert!(
        html.contains(&format!(
            "href=\"/ui/runs/{}/artifacts/{artifact_id}?download=1\" download",
            run.id.as_uuid()
        )) && html.contains("Download full plan artifact"),
        "{html}"
    );
    assert!(!html.contains("View full plan artifact"), "{html}");
}

#[test]
fn run_page_shows_failure_reason_beside_status_pill() {
    let now = chrono::Utc::now();
    let message = "max_cost_usd exceeded ($1.10 / $1.00)";
    let run = WorkflowRun {
        id: RunId::new(),
        tenant_id: uuid::Uuid::new_v4(),
        workflow_id: None,
        workflow_revision: None,
        workflow_name: "two-step".to_owned(),
        workflow_yaml: String::new(),
        workflow_sha256: Sha256Hex::parse(&"a".repeat(64)).unwrap(),
        repo_url: "https://example.com/repo.git".to_owned(),
        repository_id: None,
        environment: std::collections::BTreeMap::new(),
        requested_by: "alice".to_owned(),
        work_item_id: None,
        origin: None,
        change_request_url: None,
        base_commit_sha: CommitSha::parse("0123456789abcdef0123456789abcdef01234567").unwrap(),
        prompt: "test".to_owned(),
        verify_command: vec![],
        status: RunStatus::Failed {
            error_code: "BudgetExceeded".to_owned(),
            message: message.to_owned(),
        },
        limits: RunLimits::default(),
        transitions_count: 1,
        active_seconds: 0,
        cost_usd: CostUsd::ZERO,
        created_at: now,
        updated_at: now,
        wall_clock_deadline_at: now + chrono::Duration::hours(1),
    };
    let (failure_error_code, failure_message) = failure_fields(&run.status);
    let html = RunTemplate {
        csrf_token: String::new(),
        tenant_switcher: TenantSwitcher {
            current_slug: "t".to_owned(),
            tenants: Vec::new(),
        },
        line: Pipeline::new(&run, &[], &[]),
        failure_error_code,
        failure_message,
        cost_usd: run.cost_usd.to_string(),
        created: String::new(),
        transitions_count: run.transitions_count,
        repo_url: run.repo_url.clone(),
        change_request_url: https_url(Some("https://github.com/o/r/pull/42".to_owned())),
        base_commit_sha: run.base_commit_sha.to_string(),
        plan_html: None,
        plan_truncated: false,
        plan_artifact_id: None,
        plan_unavailable: false,
        approval_id: String::new(),
        approval_status: None,
        can_decide: false,
        decision_reason: String::new(),
        can_cancel: false,
        approval_plan_sha256: String::new(),
        approval_workflow_sha256: String::new(),
        approval_workflow_revision: None,
        approval_effective_commands: Vec::new(),
        approval_workflow_yaml: String::new(),
        steps: Vec::new(),
        events: Vec::new(),
        hidden_events: 0,
        trace: None,
    }
    .render()
    .unwrap();
    assert!(html.contains("BudgetExceeded"), "{html}");
    assert!(html.contains(message), "{html}");
    assert!(
        html.contains("href=\"https://github.com/o/r/pull/42\"")
            && html.contains("Open pull request"),
        "{html}"
    );
}

#[test]
fn render_bounded_plan_markdown_caps_at_preview_limit() {
    let small = b"# Small Plan\n\nAll good.";
    let (html, truncated) = render_bounded_plan_markdown(small);
    assert!(!truncated);
    assert!(html.as_str().contains("<h1>Small Plan</h1>"));

    let mut large = vec![b'a'; MAX_UI_ARTIFACT_PREVIEW_BYTES - 1];
    // Straddle the 64 KiB boundary with a 3-byte UTF-8 char (`€`).
    large.extend_from_slice("€tail-should-be-dropped".as_bytes());
    let (html, truncated) = render_bounded_plan_markdown(&large);
    assert!(truncated);
    assert!(!html.as_str().contains("tail-should-be-dropped"));
    assert!(!html.as_str().contains('\u{FFFD}'));
}
