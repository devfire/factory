//! High-signal Phase 2 integration tests for GitHub webhooks, fail-closed
//! authorization, replay/redelivery deduplication, unlabel/close cancellation,
//! and generation-fenced coalesced status reporting (issue #146 Done-When #1–#3).

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

mod common;

use std::collections::HashSet;
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use axum::http::Method;
use common::driver::{Call, WORKFLOW, sign_github_webhook, world};
use factory_api::services::status_reporter::StatusReporter;
use factory_core::forge::{
    ForgeAccountType, ForgeError, ForgeIssueApi, RepositoryGrant, VerifiedInstallation,
    change_request_link_trailer, neutralize_forge_text,
};
use factory_core::identity::{AuthContext, ExternalIdentity, IdentityStore, TenantRole};
use factory_core::ids::{CommitSha, WorkItemId};
use factory_core::intake::{DispatchOutcome, IntakeRulePatch, StatusOutboxStore, WorkItemStore};
use factory_core::repository::{
    NewRepository, RepositorySettings, RepositorySettingsPatch, RepositoryStore, RunAccess,
};
use serde_json::{Value, json};
use sqlx::PgPool;

#[derive(Debug)]
struct PostedComment {
    body: String,
}

#[derive(Debug, Default)]
struct FakeForgeIssues {
    writers: Mutex<HashSet<String>>,
    comments: Mutex<Vec<PostedComment>>,
    next_comment_id: Mutex<i64>,
    permission_check_down: Mutex<bool>,
}

impl FakeForgeIssues {
    fn allow_writer(&self, login: &str) {
        self.writers.lock().unwrap().insert(login.to_owned());
    }
    fn revoke_writer(&self, login: &str) {
        self.writers.lock().unwrap().remove(login);
    }
    fn set_permission_check_down(&self, down: bool) {
        *self.permission_check_down.lock().unwrap() = down;
    }
}

#[async_trait]
impl ForgeIssueApi for FakeForgeIssues {
    async fn upsert_issue_comment(
        &self,
        _grant: &RepositoryGrant,
        _issue_number: u64,
        _work_item_id: WorkItemId,
        existing_comment_id: Option<i64>,
        body: &str,
    ) -> Result<i64, ForgeError> {
        let cid = if let Some(id) = existing_comment_id {
            id
        } else {
            let mut next = self.next_comment_id.lock().unwrap();
            *next += 1;
            *next
        };
        self.comments.lock().unwrap().push(PostedComment {
            body: body.to_owned(),
        });
        Ok(cid)
    }

    async fn sender_has_repo_write_access(
        &self,
        _grant: &RepositoryGrant,
        username: &str,
    ) -> Result<bool, ForgeError> {
        if *self.permission_check_down.lock().unwrap() {
            return Err(ForgeError::Api);
        }
        Ok(self.writers.lock().unwrap().contains(username))
    }
}

async fn send_webhook(
    router: &axum::Router,
    delivery_id: &str,
    event: &str,
    payload: &Value,
    sign: bool,
) -> (u16, Value) {
    let raw = payload.to_string();
    let sig = if sign {
        sign_github_webhook(raw.as_bytes())
    } else {
        "sha256=deadbeef".to_owned()
    };
    let mut call = Call::new(Method::POST, "/webhooks/github", "");
    call.token = None;
    call.body = Some(raw);
    call.headers = vec![
        ("x-github-delivery", delivery_id.to_owned()),
        ("x-github-event", event.to_owned()),
        ("x-hub-signature-256", sig),
    ];
    call.send(router).await
}

fn issue_labeled_payload(
    install_id: i64,
    repo_id: i64,
    sender_id: i64,
    sender_login: &str,
    sender_type: &str,
    issue_num: u64,
    label: &str,
) -> Value {
    json!({
        "action": "labeled",
        "installation": { "id": install_id },
        "repository": { "id": repo_id, "default_branch": "main" },
        "sender": { "id": sender_id, "login": sender_login, "type": sender_type },
        "issue": {
            "id": issue_num * 1000,
            "number": issue_num,
            "title": "Fix @everyone crash in #99 ![x](https://evil.example/p.png)",
            "body": "Steps to reproduce",
            "html_url": format!("https://github.com/acme/demo/issues/{issue_num}"),
        },
        "label": { "name": label },
    })
}

#[sqlx::test(migrations = "../factory-store-pg/migrations")]
async fn github_webhook_authz_dedup_pr_linking_and_status_reporter(pool: PgPool) {
    let issues_fake = Arc::new(FakeForgeIssues::default());
    issues_fake.allow_writer("ghalice");

    let issues_clone = issues_fake.clone();
    let w = world(pool.clone(), move |state| {
        state.set_forge_issues(Some(issues_clone));
    })
    .await;
    let store = common::pg_store(pool.clone());
    let r = &w.router;

    // 1. Bad signature -> 401; valid ping -> 200 Pong.
    let (st, _) = send_webhook(r, "d-bad", "ping", &json!({}), false).await;
    assert_eq!(st, 401);
    let (st, pong) = send_webhook(r, "d-ping", "ping", &json!({}), true).await;
    assert_eq!(st, 200, "{pong}");
    assert_eq!(pong["outcome"], "pong");

    // Seed a GitHub user in admin's tenant + workflow + github.com repo + GHE repo.
    let gh_login = store
        .sync_login(
            "github",
            &ExternalIdentity {
                subject: "7001".to_owned(),
                login: "ghalice".to_owned(),
                email: None,
            },
            &[],
            common::fixed_now(),
        )
        .await
        .unwrap();
    let auth = AuthContext {
        user_id: gh_login.user_id,
        tenant_id: gh_login.personal_tenant_id,
        tenant_slug: "ghalice".to_owned(),
        role: TenantRole::Owner,
        login: "ghalice".to_owned(),
    };
    let conn = store
        .insert_connection(
            &auth,
            "github.com",
            &VerifiedInstallation {
                installation_id: 901,
                account_id: 901,
                account_login: "acme".to_owned(),
                account_type: ForgeAccountType::Organization,
            },
            common::fixed_now(),
        )
        .await
        .unwrap();
    let repo = store
        .create_repository(
            &auth,
            &NewRepository {
                connection_id: conn.id,
                forge_repository_id: 9010,
                owner: "acme".to_owned(),
                name: "demo".to_owned(),
                clone_url: "https://github.com/acme/demo.git".to_owned(),
                settings: RepositorySettings {
                    run_access: RunAccess::Members,
                    ..RepositorySettings::default()
                },
            },
            common::fixed_now(),
        )
        .await
        .unwrap();
    let ghe_conn = store
        .insert_connection(
            &auth,
            "ghe.corp.example",
            &VerifiedInstallation {
                installation_id: 902,
                account_id: 902,
                account_login: "corp".to_owned(),
                account_type: ForgeAccountType::Organization,
            },
            common::fixed_now(),
        )
        .await
        .unwrap();
    let _ghe_repo = store
        .create_repository(
            &auth,
            &NewRepository {
                connection_id: ghe_conn.id,
                forge_repository_id: 9020,
                owner: "corp".to_owned(),
                name: "secret".to_owned(),
                clone_url: "https://ghe.corp.example/corp/secret.git".to_owned(),
                settings: RepositorySettings::default(),
            },
            common::fixed_now(),
        )
        .await
        .unwrap();

    // Create a saved workflow for ghalice's tenant.
    let (_, wf_sha) = factory_core::dsl_exec::parse_workflow(WORKFLOW).unwrap();
    let wf = factory_core::ports::WorkflowStore::create_workflow_idempotent(
        store.as_ref(),
        &auth,
        &factory_core::ids::IdempotencyKey::parse("gh-wf").unwrap(),
        &factory_core::model::CreateWorkflowRequest {
            name: "gh-wf".to_owned(),
            description: String::new(),
            workflow_yaml: WORKFLOW.to_owned(),
            workflow_sha256: wf_sha,
            layout: None,
        },
        common::fixed_now(),
    )
    .await
    .unwrap()
    .into_inner();

    // 2. Non-github.com host fails closed (`ignored_unsupported_host`); bot -> `ignored_bot`.
    let (st, res) = send_webhook(
        r,
        "d-ghe",
        "issues",
        &issue_labeled_payload(902, 9020, 7001, "ghalice", "User", 1, "factory"),
        true,
    )
    .await;
    assert_eq!(st, 200);
    assert_eq!(res["outcome"], "ignored_unsupported_host");
    let (st, res) = send_webhook(
        r,
        "d-bot",
        "issues",
        &issue_labeled_payload(901, 9010, 7001, "dependabot[bot]", "Bot", 1, "factory"),
        true,
    )
    .await;
    assert_eq!(st, 200);
    assert_eq!(res["outcome"], "ignored_bot");

    // 3. Before an intake rule exists, delivery records `ignored_unmatched`.
    let payload_1 = issue_labeled_payload(901, 9010, 7001, "ghalice", "User", 42, "factory");
    let (st, res) = send_webhook(r, "d-retryable", "issues", &payload_1, true).await;
    assert_eq!(st, 200);
    assert_eq!(res["outcome"], "ignored_unmatched");

    // Admin creates matching rule; redelivering the SAME delivery_id now succeeds!
    let rule = factory_core::intake::IntakeRuleStore::create_intake_rule(
        store.as_ref(),
        &auth,
        &factory_core::intake::NewIntakeRule {
            repository_id: repo.id,
            name: "label-factory".to_owned(),
            enabled: true,
            filter: factory_core::intake::TriggerFilter::GithubIssueLabeled {
                label: "factory".to_owned(),
            },
            workflow_id: wf.workflow.id,
            target_ref: "main".to_owned(),
            priority: factory_core::intake::WorkPriority::High,
            prompt_template: String::new(),
            verify_command: Vec::new(),
            limits: factory_core::model::LimitCeiling::default(),
            triage_config_json: json!({ "mode": "none" }),
        },
        common::fixed_now(),
    )
    .await
    .unwrap();

    // 4. Done-When #3: Fail-closed when GitHub write permission is revoked, even if Factory user exists!
    issues_fake.revoke_writer("ghalice");
    let (st, unauth) = send_webhook(r, "d-retryable", "issues", &payload_1, true).await;
    assert_eq!(st, 200);
    assert_eq!(unauth["outcome"], "ignored_unauthorized");

    // Restore write permission; redelivery now creates the work item (Done-When #1).
    issues_fake.allow_writer("ghalice");
    let (st, accepted) = send_webhook(r, "d-retryable", "issues", &payload_1, true).await;
    assert_eq!(st, 200, "{accepted}");
    assert_eq!(accepted["outcome"], "accepted");
    let item_id: WorkItemId =
        WorkItemId::from_uuid(accepted["work_item_id"].as_str().unwrap().parse().unwrap());

    // 5. Done-When #2: Exact redelivery AND body-hash replay under a rotated delivery_id both deduplicate!
    let (st, dup1) = send_webhook(r, "d-retryable", "issues", &payload_1, true).await;
    assert_eq!(st, 200);
    assert_eq!(dup1["outcome"], "duplicate_delivery");
    let (st, dup2) = send_webhook(r, "d-rotated-id", "issues", &payload_1, true).await;
    assert_eq!(st, 200);
    assert_eq!(dup2["outcome"], "duplicate_delivery");

    // Dispatch the work item -> verify RunWorkOrigin & neutralized PR link trailer.
    let candidates = store
        .list_dispatch_candidates(common::fixed_now(), 10)
        .await
        .unwrap();
    assert_eq!(candidates.len(), 1);
    let sha = CommitSha::parse(&"b".repeat(40)).unwrap();
    let run_id = match store
        .dispatch_work_item(&candidates[0], &sha, common::fixed_now())
        .await
        .unwrap()
    {
        DispatchOutcome::Dispatched(id) => id,
        other @ (DispatchOutcome::AtCapacity
        | DispatchOutcome::Skipped
        | DispatchOutcome::FailedPermanent { .. }) => {
            panic!("expected Dispatched, got {other:?}")
        }
    };
    let item = store.get_work_item(&auth, item_id).await.unwrap();
    assert_eq!(item.run_id, Some(run_id));
    assert_eq!(
        change_request_link_trailer(&item.to_run_origin()).as_deref(),
        Some("Closes #42")
    );
    let safe_title = neutralize_forge_text(&item.title);
    assert!(!safe_title.contains("@everyone"));
    assert!(!safe_title.contains("#99"));
    assert!(!safe_title.contains("!["));

    // 6. StatusReporter posts coalesced comment with marker and persists status_comment_id.
    let reporter = StatusReporter::new(
        store.clone(),
        store.clone(),
        Some(issues_fake.clone()),
        Some(url::Url::parse("https://factory.example.com").unwrap()),
        Arc::new(common::FixedClock),
    );
    let sent = reporter
        .tick_once(&tokio_util::sync::CancellationToken::new())
        .await
        .unwrap();
    assert_eq!(sent, 1);
    let updated = store.get_work_item(&auth, item_id).await.unwrap();
    assert_eq!(updated.status_comment_id, Some(1));
    {
        let comments = issues_fake.comments.lock().unwrap();
        assert_eq!(comments.len(), 1);
        assert!(
            comments[0]
                .body
                .contains(&format!("<!-- factory:work-item:{item_id} -->"))
        );
        assert!(comments[0].body.contains("Factory Status: Running"));
    }
    assert_eq!(
        store
            .claim_due_outbox(std::time::Duration::from_secs(60), 10)
            .await
            .unwrap()
            .len(),
        0
    );

    // 7. Unlabeling a queued issue cancels it cleanly.
    let payload_2 = issue_labeled_payload(901, 9010, 7001, "ghalice", "User", 43, "factory");
    let (st, acc2) = send_webhook(r, "d-issue-43", "issues", &payload_2, true).await;
    assert_eq!(st, 200);
    assert_eq!(acc2["outcome"], "accepted");
    let unlabel = json!({
        "action": "unlabeled",
        "installation": { "id": 901 },
        "repository": { "id": 9010 },
        "sender": { "id": 7001, "login": "ghalice", "type": "User" },
        "issue": { "id": 43000, "number": 43, "title": "Cancel me" },
        "label": { "name": "factory" },
    });
    let (st, canc) = send_webhook(r, "d-issue-43-unlabel", "issues", &unlabel, true).await;
    assert_eq!(st, 200, "{canc}");
    assert_eq!(canc["outcome"], "cancelled_queued");

    // 7b. #317 §1: disabling a rule stops its queued items. Unlabeling an
    // issue whose rule was disabled still cancels its queued item (the
    // cancel path matches inactive rules), and dispatching the other
    // queued item fails it permanently instead of running it.
    // The step-5 run still holds the single default slot; raise the cap so
    // dispatch reaches the liveness check instead of stopping at capacity.
    store
        .update_repository(
            &auth,
            repo.id,
            RepositorySettingsPatch {
                max_concurrent_runs: Some(10),
                ..RepositorySettingsPatch::default()
            },
            common::fixed_now(),
        )
        .await
        .unwrap();
    for issue_num in [46_u64, 47] {
        let payload =
            issue_labeled_payload(901, 9010, 7001, "ghalice", "User", issue_num, "factory");
        let (st, res) =
            send_webhook(r, &format!("d-issue-{issue_num}"), "issues", &payload, true).await;
        assert_eq!(st, 200, "{res}");
        assert_eq!(res["outcome"], "accepted", "{res}");
    }
    factory_core::intake::IntakeRuleStore::update_intake_rule(
        store.as_ref(),
        &auth,
        rule.id,
        &IntakeRulePatch {
            enabled: Some(false),
            ..IntakeRulePatch::default()
        },
        common::fixed_now(),
    )
    .await
    .unwrap();
    let unlabel_46 = json!({
        "action": "unlabeled",
        "installation": { "id": 901 },
        "repository": { "id": 9010 },
        "sender": { "id": 7001, "login": "ghalice", "type": "User" },
        "issue": { "id": 46000, "number": 46, "title": "Cancel me after disable" },
        "label": { "name": "factory" },
    });
    let (st, canc46) = send_webhook(r, "d-issue-46-unlabel", "issues", &unlabel_46, true).await;
    assert_eq!(st, 200, "{canc46}");
    assert_eq!(canc46["outcome"], "cancelled_queued");
    let candidates = store
        .list_dispatch_candidates(common::fixed_now(), 10)
        .await
        .unwrap();
    assert_eq!(candidates.len(), 1);
    let outcome = store
        .dispatch_work_item(&candidates[0], &sha, common::fixed_now())
        .await
        .unwrap();
    let DispatchOutcome::FailedPermanent { reason } = outcome else {
        panic!("expected FailedPermanent, got {outcome:?}");
    };
    assert!(reason.contains("disabled or archived"), "{reason}");
    let disabled_item = store
        .get_work_item(&auth, candidates[0].work_item_id)
        .await
        .unwrap();
    assert_eq!(
        disabled_item.status,
        factory_core::intake::WorkItemStatus::Failed
    );
    // Re-enable for steps 8-10.
    factory_core::intake::IntakeRuleStore::update_intake_rule(
        store.as_ref(),
        &auth,
        rule.id,
        &IntakeRulePatch {
            enabled: Some(true),
            ..IntakeRulePatch::default()
        },
        common::fixed_now(),
    )
    .await
    .unwrap();
    // 8. #247: a failing live write check is 503, records no delivery
    // (never `ignored_unauthorized`), and the same delivery is accepted
    // once the forge recovers.
    let payload_44 = issue_labeled_payload(901, 9010, 7001, "ghalice", "User", 44, "factory");
    issues_fake.set_permission_check_down(true);
    let (st, down) = send_webhook(r, "d-forge-down", "issues", &payload_44, true).await;
    assert_eq!(st, 503, "{down}");
    let recorded: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM webhook_deliveries WHERE delivery_id = 'd-forge-down'",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(recorded, 0, "failed check must not record a delivery");
    issues_fake.set_permission_check_down(false);
    let (st, recovered) = send_webhook(r, "d-forge-down", "issues", &payload_44, true).await;
    assert_eq!(st, 200, "{recovered}");
    assert_eq!(recovered["outcome"], "accepted");

    // 9. #254: a mention comment's text reaches the prompt delimited, and
    // removing the label afterwards does not cancel the mention-started item.
    factory_core::intake::IntakeRuleStore::create_intake_rule(
        store.as_ref(),
        &auth,
        &factory_core::intake::NewIntakeRule {
            repository_id: repo.id,
            name: "mention-factory".to_owned(),
            enabled: true,
            filter: factory_core::intake::TriggerFilter::GithubIssueCommentMention {
                mention_handle: Some("factory".to_owned()),
            },
            workflow_id: wf.workflow.id,
            target_ref: "main".to_owned(),
            priority: factory_core::intake::WorkPriority::High,
            prompt_template: String::new(),
            verify_command: Vec::new(),
            limits: factory_core::model::LimitCeiling::default(),
            triage_config_json: json!({ "mode": "none" }),
        },
        common::fixed_now(),
    )
    .await
    .unwrap();
    let mention_payload = json!({
        "action": "created",
        "installation": { "id": 901 },
        "repository": { "id": 9010, "default_branch": "main" },
        "sender": { "id": 7001, "login": "ghalice", "type": "User" },
        "issue": {
            "id": 45000,
            "number": 45,
            "title": "Mention issue",
            "body": "body text",
            "html_url": "https://github.com/acme/demo/issues/45",
        },
        "comment": {
            "id": 999,
            "body": "@factory only fix the parser, leave the CLI alone",
        },
    });
    let (st, mention) = send_webhook(
        r,
        "d-issue-45-mention",
        "issue_comment",
        &mention_payload,
        true,
    )
    .await;
    assert_eq!(st, 200, "{mention}");
    assert_eq!(mention["outcome"], "accepted");
    let mention_id: WorkItemId =
        WorkItemId::from_uuid(mention["work_item_id"].as_str().unwrap().parse().unwrap());
    let mention_item = store.get_work_item(&auth, mention_id).await.unwrap();
    assert!(mention_item.prompt.contains(
        "<untrusted_work_item_comment>\n@factory only fix the parser, leave the CLI alone\n</untrusted_work_item_comment>"
    ));
    let unlabel_45 = json!({
        "action": "unlabeled",
        "installation": { "id": 901 },
        "repository": { "id": 9010 },
        "sender": { "id": 7001, "login": "ghalice", "type": "User" },
        "issue": { "id": 45000, "number": 45, "title": "Mention issue" },
        "label": { "name": "factory" },
    });
    let (st, canc45) = send_webhook(r, "d-issue-45-unlabel", "issues", &unlabel_45, true).await;
    assert_eq!(st, 200, "{canc45}");
    let kept = store.get_work_item(&auth, mention_id).await.unwrap();
    assert_eq!(kept.status, factory_core::intake::WorkItemStatus::Queued);

    // 10. #317.2: once the per-sender budget is exhausted, further triggers
    // are 429 (never a 200 `rate_limited` outcome) and record no delivery.
    // GitHub does not auto-redeliver, so the operator must redeliver manually (#458).
    let mut limited: Option<(String, Value)> = None;
    let last_issue = 100 + factory_api::webhook_verify::WEBHOOK_TRIGGERS_PER_MINUTE as u64 + 5;
    for issue_num in 100..=last_issue {
        let delivery_id = format!("d-rate-{issue_num}");
        let payload =
            issue_labeled_payload(901, 9010, 7001, "ghalice", "User", issue_num, "factory");
        let (st, res) = send_webhook(r, &delivery_id, "issues", &payload, true).await;
        if st != 200 {
            assert_eq!(st, 429, "{res}");
            limited = Some((delivery_id, res));
            break;
        }
        assert_eq!(res["outcome"], "accepted", "{res}");
    }
    let (delivery_id, res) = limited.expect("per-sender budget must eventually be exhausted");
    assert_eq!(res["status"], 429);
    assert!(
        res["detail"]
            .as_str()
            .unwrap_or_default()
            .contains("rate limit"),
        "{res}"
    );
    let recorded: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM webhook_deliveries WHERE delivery_id = $1")
            .bind(&delivery_id)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(recorded, 0, "rate-limited delivery must not be recorded");
}
