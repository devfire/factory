/// Built-in default workflow YAML reproducing the 5-step walking-skeleton pipeline:
/// `DraftPlan -> WaitForApproval -> Implement -> Verify -> Publish`.
#[must_use]
pub const fn default_walking_skeleton_yaml() -> &'static str {
    r#"version: "1"
name: walking-skeleton
start_at: DraftPlan
states:
  DraftPlan:
    type: task
    action:
      kind: omp_yolo
      prompt: |
        Analyze the repository at /workspace (read-only) and write a clear, actionable
        implementation plan to /out/plan.md.

        Request:
        {{run.prompt}}{{input.approval_feedback_section}}
      workspace: read_only
      network: enabled
      outputs:
        - plan.md
    idempotency: safe_to_repeat
    retry:
      - error_equals:
          - HarnessError
        max_attempts: 3
        initial_interval_secs: 5
        max_interval_secs: 60
        backoff_rate: 2.0
    next: WaitForApproval

  WaitForApproval:
    type: wait_for_approval
    prompt: Review /out/plan.md and approve or reject.
    plan_artifact: plan.md
    timeout_secs: 86400
    on_approve: Implement
    on_reject: DraftPlan

  Implement:
    type: task
    action:
      kind: omp_yolo
      prompt: |
        Implement the approved plan located at /in/plan.md inside /workspace.
        Original request:
        {{run.prompt}}
        Commit your changes cleanly when finished.
      workspace: writable_worktree
      network: enabled
      inputs:
        - plan.md
      require_approval_binding: true
      publish_revision: true
    idempotency: safe_to_repeat
    retry:
      - error_equals:
          - HarnessError
        max_attempts: 3
        initial_interval_secs: 5
        max_interval_secs: 60
        backoff_rate: 2.0
    next: Verify

  Verify:
    type: task
    action:
      kind: command
      argv: []
      workspace: read_only
      network: disabled
    idempotency: safe_to_repeat
    next: Publish

  Publish:
    type: task
    action:
      kind: git_publish
      workspace: read_only
      network: enabled
    idempotency: requires_reconciliation
    end: true
"#
}
