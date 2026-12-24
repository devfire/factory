#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use chrono::{TimeZone, Utc};
use factory_core::error::StoreError;
use factory_core::identity::{AuthContext, TenantRole};
use factory_core::ids::IdempotencyKey;
use factory_core::model::{CreateRunRequest, RunLimits, RunWorkflowSource};
use factory_core::ports::{RunControlStore, SkillStore};
use factory_core::skill::{
    CreateSkillRequest, MAX_SNAPSHOT_SKILLS, PatchSkillRequest, SkillSnapshotEntry,
};
use factory_store_pg::PgStore;
use sqlx::PgPool;

const LEGACY_TENANT: &str = "00000000-0000-4000-8000-000000000001";
const SKILL_MD: &str = "---\nname: demo-skill\ndescription: Demo\n---\n# Demo\n\nBody.\n";

/// Seeded legacy-tenant auth: inserts the user row the actor FKs require.
async fn test_auth(store: &PgStore, role: TenantRole) -> AuthContext {
    let user_id = uuid::Uuid::new_v4();
    sqlx::query("INSERT INTO users (id, created_at) VALUES ($1, now())")
        .bind(user_id)
        .execute(store.pool())
        .await
        .unwrap();
    AuthContext {
        user_id,
        tenant_id: uuid::Uuid::parse_str(LEGACY_TENANT).unwrap(),
        tenant_slug: "legacy".to_owned(),
        role,
        login: "alice".to_owned(),
    }
}

#[sqlx::test(migrations = "./migrations")]
async fn skill_crud_rbac_bounds_snapshot_and_prune(pool: PgPool) {
    let store = PgStore::new(pool);
    let admin = test_auth(&store, TenantRole::Owner).await;
    let member = test_auth(&store, TenantRole::Member).await;
    let now = Utc.with_ymd_and_hms(2026, 12, 17, 12, 0, 0).unwrap();

    // Member role cannot create (store-layer RBAC fails closed).
    let forbidden = store
        .create_skill(
            &member,
            &CreateSkillRequest {
                markdown: SKILL_MD.to_owned(),
            },
            now,
        )
        .await
        .unwrap_err();
    assert!(matches!(forbidden, StoreError::Forbidden { .. }));

    // Admin creates; duplicate name conflicts.
    let skill = store
        .create_skill(
            &admin,
            &CreateSkillRequest {
                markdown: SKILL_MD.to_owned(),
            },
            now,
        )
        .await
        .unwrap();
    assert_eq!(skill.name, "demo-skill");
    assert_eq!(skill.body, "# Demo\n\nBody.\n");
    let dup = store
        .create_skill(
            &admin,
            &CreateSkillRequest {
                markdown: SKILL_MD.to_owned(),
            },
            now,
        )
        .await
        .unwrap_err();
    assert!(matches!(dup, StoreError::SkillNameConflict { .. }));

    // Alias-bomb Markdown is rejected by the store too.
    let bomb = "---\nname: x\ndescription: &a [\"lol\"]\nextra: *a\n---\nbody\n";
    let bomb_err = store
        .create_skill(
            &admin,
            &CreateSkillRequest {
                markdown: bomb.to_owned(),
            },
            now,
        )
        .await
        .unwrap_err();
    assert!(matches!(bomb_err, StoreError::InvalidSkill { .. }));

    // List is name-ordered and clamped to the server-side page cap.
    let list = store.list_skills(&admin, u32::MAX).await.unwrap();
    assert_eq!(list.len(), 1);
    assert_eq!(list[0].id, skill.id);

    // Patch: description-only patch keeps the body; name stays immutable.
    let patched = store
        .patch_skill(
            &admin,
            skill.id,
            &PatchSkillRequest {
                description: Some("Updated".to_owned()),
                markdown: None,
            },
            now,
        )
        .await
        .unwrap();
    assert_eq!(patched.description, "Updated");
    assert_eq!(patched.body, skill.body);

    // Snapshot: batched insert inside a run-creation-style transaction,
    // then the skill can be deleted and its blob survives via the snapshot.
    let key = IdempotencyKey::parse("skill-run-1").unwrap();
    let req = CreateRunRequest {
        workflow: RunWorkflowSource::Inline {
            workflow_name: "walking-skeleton".to_owned(),
            workflow_yaml: include_str!("../../../examples/walking-skeleton.yaml").to_owned(),
        },
        target: factory_core::model::RunTarget::Url("/tmp/repo".to_owned()),
        base_commit_sha: factory_core::ids::CommitSha::parse(
            "abc1234000000000000000000000000000000000",
        )
        .unwrap(),
        prompt: "Use the skill".to_owned(),
        verify_command: vec![],
        limits: RunLimits::default(),
        llm_provider_ids: vec![],
        mcp_server_ids: vec![],
    };
    let run = store
        .create_run_idempotent(&admin, &key, &req, now)
        .await
        .unwrap()
        .into_inner();
    // The walking-skeleton tasks omit `skills`, so run creation itself
    // captured every tenant skill (just `demo-skill` at this point).
    let snap_count: i64 = sqlx::query_scalar("SELECT count(*) FROM run_skills WHERE run_id = $1")
        .bind(run.id.as_uuid())
        .fetch_one(store.pool())
        .await
        .unwrap();
    assert_eq!(snap_count, 1);
    let loaded = store
        .load_run_skills(admin.tenant_id, run.id)
        .await
        .unwrap();
    assert_eq!(loaded.len(), 1);
    assert_eq!(loaded[0].name, "demo-skill");

    // Oversize snapshots are rejected before any insert.
    let oversize = vec![
        SkillSnapshotEntry {
            skill_id: skill.id,
            blob_id: skill.blob_id,
            name: skill.name.clone(),
            description: String::new(),
            body: String::new(),
        };
        MAX_SNAPSHOT_SKILLS + 1
    ];
    let mut tx = store.pool().begin().await.unwrap();
    let too_many = store
        .snapshot_run_skills_tx(&mut tx, admin.tenant_id, run.id, &oversize, now)
        .await
        .unwrap_err();
    assert!(matches!(too_many, StoreError::InvalidSkill { .. }));

    // Delete the skill; the snapshot-referenced blob must NOT be pruned.
    store.delete_skill(&admin, skill.id, now).await.unwrap();
    let pruned_referenced = store.prune_skill_blobs(500).await.unwrap();
    assert_eq!(pruned_referenced, 0);

    // A second, unreferenced skill's blob IS pruned after deletion.
    let other = store
        .create_skill(
            &admin,
            &CreateSkillRequest {
                markdown: "---\nname: other-skill\n---\nbye\n".to_owned(),
            },
            now,
        )
        .await
        .unwrap();
    store.delete_skill(&admin, other.id, now).await.unwrap();
    let pruned_orphan = store.prune_skill_blobs(500).await.unwrap();
    assert_eq!(pruned_orphan, 1);
}

#[sqlx::test(migrations = "./migrations")]
async fn saving_a_skill_survives_a_concurrent_prune_of_its_blob(pool: PgPool) {
    let store = PgStore::new(pool);
    let admin = test_auth(&store, TenantRole::Owner).await;
    let now = Utc.with_ymd_and_hms(2026, 7, 28, 12, 0, 0).unwrap();
    let req = CreateSkillRequest {
        markdown: SKILL_MD.to_owned(),
    };
    let orphaned = store.create_skill(&admin, &req, now).await.unwrap();
    store.delete_skill(&admin, orphaned.id, now).await.unwrap();

    // Pause the save after it picked the blob and before it references it.
    let mut pause = store.pool().begin().await.unwrap();
    sqlx::query("LOCK TABLE skills IN SHARE MODE")
        .execute(&mut *pause)
        .await
        .unwrap();
    let prune_while_save_is_paused = async {
        common::wait_until_blocked(&store).await;
        let pruned = store.prune_skill_blobs(500).await;
        pause.commit().await.unwrap();
        pruned
    };
    let (saved, pruned) = tokio::time::timeout(std::time::Duration::from_secs(30), async {
        tokio::join!(
            store.create_skill(&admin, &req, now),
            prune_while_save_is_paused
        )
    })
    .await
    .expect("the prune must not wait for the save");

    assert_eq!(saved.unwrap().blob_id, orphaned.blob_id);
    assert_eq!(pruned.unwrap(), 0);
}

#[sqlx::test(migrations = "./migrations")]
async fn a_description_patch_keeps_a_concurrent_body_change(pool: PgPool) {
    let store = PgStore::new(pool);
    let admin = test_auth(&store, TenantRole::Owner).await;
    let now = Utc.with_ymd_and_hms(2026, 12, 24, 12, 0, 0).unwrap();
    let req = CreateSkillRequest {
        markdown: SKILL_MD.to_owned(),
    };
    let skill = store.create_skill(&admin, &req, now).await.unwrap();

    // Another admin's new body, written but not yet committed.
    let mut other = store.pool().begin().await.unwrap();
    sqlx::query("UPDATE skills SET body = 'new body' WHERE id = $1")
        .bind(skill.id.as_uuid())
        .execute(&mut *other)
        .await
        .unwrap();
    let patch = PatchSkillRequest {
        description: Some("new description".to_owned()),
        markdown: None,
    };
    let (patched, ()) = tokio::join!(store.patch_skill(&admin, skill.id, &patch, now), async {
        common::wait_until_blocked(&store).await;
        other.commit().await.unwrap();
    });

    let patched = patched.unwrap();
    assert_eq!(patched.body, "new body");
    assert_eq!(patched.description, "new description");
}

const SKILLED_WF: &str = "version: \"1\"\nname: skilled\ndefault_max_output_bytes: 1048576\nstart_at: Plan\nstates:\n  Plan:\n    type: task\n    action:\n      kind: omp_yolo\n      model: \"anthropic/claude-sonnet-4-5\"\n      prompt: \"plan\"\n      skills: [\"demo-skill\"]\n    end: true\n";

#[sqlx::test(migrations = "./migrations")]
async fn run_creation_snapshots_explicit_skills_and_rejects_unknown(pool: PgPool) {
    let store = PgStore::new(pool);
    let admin = test_auth(&store, TenantRole::Owner).await;
    let now = Utc.with_ymd_and_hms(2026, 12, 17, 12, 0, 0).unwrap();
    let demo = store
        .create_skill(
            &admin,
            &CreateSkillRequest {
                markdown: SKILL_MD.to_owned(),
            },
            now,
        )
        .await
        .unwrap();
    store
        .create_skill(
            &admin,
            &CreateSkillRequest {
                markdown: "---\nname: unreferenced\n---\nunused\n".to_owned(),
            },
            now,
        )
        .await
        .unwrap();

    let req = CreateRunRequest {
        workflow: RunWorkflowSource::Inline {
            workflow_name: "skilled".to_owned(),
            workflow_yaml: SKILLED_WF.to_owned(),
        },
        target: factory_core::model::RunTarget::Url("/tmp/repo".to_owned()),
        base_commit_sha: factory_core::ids::CommitSha::parse(
            "abc1234000000000000000000000000000000000",
        )
        .unwrap(),
        prompt: "Use the skill".to_owned(),
        verify_command: vec![],
        limits: RunLimits::default(),
        llm_provider_ids: vec![],
        mcp_server_ids: vec![],
    };
    let run = store
        .create_run_idempotent(
            &admin,
            &IdempotencyKey::parse("skilled-run-1").unwrap(),
            &req,
            now,
        )
        .await
        .unwrap()
        .into_inner();

    // Only the referenced skill is captured, not the whole tenant list.
    let loaded = store
        .load_run_skills(admin.tenant_id, run.id)
        .await
        .unwrap();
    assert_eq!(loaded.len(), 1);
    assert_eq!(loaded[0].skill_id, demo.id);
    assert_eq!(loaded[0].name, "demo-skill");

    // The snapshot is immutable: deleting the skill leaves the copy intact.
    store.delete_skill(&admin, demo.id, now).await.unwrap();
    let loaded = store
        .load_run_skills(admin.tenant_id, run.id)
        .await
        .unwrap();
    assert_eq!(loaded.len(), 1);
    assert!(loaded[0].body.contains("Body."));

    // Unknown explicit names fail run creation closed.
    let bad_req = CreateRunRequest {
        workflow: RunWorkflowSource::Inline {
            workflow_name: "skilled".to_owned(),
            workflow_yaml: SKILLED_WF.replace("demo-skill", "ghost-skill"),
        },
        ..req
    };
    let err = store
        .create_run_idempotent(
            &admin,
            &IdempotencyKey::parse("skilled-run-2").unwrap(),
            &bad_req,
            now,
        )
        .await
        .unwrap_err();
    assert!(
        matches!(&err, StoreError::InvalidSkill { reason } if reason.contains("ghost-skill")),
        "{err}"
    );
}
