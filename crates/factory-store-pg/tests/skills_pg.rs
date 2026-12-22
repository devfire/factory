#![allow(clippy::unwrap_used, clippy::expect_used)]

use chrono::{TimeZone, Utc};
use factory_core::error::StoreError;
use factory_core::identity::{AuthContext, TenantRole};
use factory_core::ids::IdempotencyKey;
use factory_core::model::{CreateRunRequest, RunLimits, RunWorkflowSource};
use factory_core::ports::{RunStore, SkillStore};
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
        repo_url: "/tmp/repo".to_owned(),
        base_commit_sha: "abc1234".to_owned(),
        prompt: "Use the skill".to_owned(),
        verify_command: vec![],
        limits: RunLimits::default(),
    };
    let run = store
        .create_run_idempotent(&admin, &key, &req, now)
        .await
        .unwrap()
        .into_inner();
    let mut tx = store.pool().begin().await.unwrap();
    store
        .snapshot_run_skills_tx(
            &mut tx,
            admin.tenant_id,
            run.id,
            &[SkillSnapshotEntry {
                skill_id: skill.id,
                blob_id: skill.blob_id,
                name: skill.name.clone(),
                description: skill.description.clone(),
                body: skill.body.clone(),
            }],
            now,
        )
        .await
        .unwrap();
    tx.commit().await.unwrap();
    let snap_count: i64 = sqlx::query_scalar("SELECT count(*) FROM run_skills WHERE run_id = $1")
        .bind(run.id.as_uuid())
        .fetch_one(store.pool())
        .await
        .unwrap();
    assert_eq!(snap_count, 1);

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
