#![allow(clippy::unwrap_used, clippy::expect_used)]

use chrono::{TimeZone, Utc};
use factory_core::error::SkillStoreError;
use factory_core::ids::Sha256Hex;
use factory_core::ports::SkillStore;
use factory_core::skill::{
    CreateSkillRequest, MAX_SNAPSHOT_SKILLS, ParsedSkill, PatchSkillRequest, render_skill_md,
};
use factory_store_pg::PgStore;
use sqlx::PgPool;

mod common;

fn skill_md(name: &str) -> String {
    format!("---\nname: {name}\ndescription: Original\n---\n# {name}\n\nBody.\n")
}

async fn blob_sha(store: &PgStore, blob_id: uuid::Uuid) -> String {
    sqlx::query_scalar::<_, String>("SELECT sha256 FROM skill_blobs WHERE id = $1")
        .bind(blob_id)
        .fetch_one(store.pool())
        .await
        .unwrap()
}

fn rendered_sha(name: &str, description: &str, body: &str) -> String {
    let md = render_skill_md(&ParsedSkill {
        name: name.to_owned(),
        description: description.to_owned(),
        body: body.to_owned(),
    })
    .unwrap();
    Sha256Hex::digest_bytes(md.as_bytes()).as_str().to_owned()
}

#[sqlx::test(migrations = "./migrations")]
async fn description_patch_recomputes_blob_digest(pool: PgPool) {
    let store = PgStore::new(pool);
    let auth = common::test_auth(&store).await;
    let now = Utc.with_ymd_and_hms(2026, 12, 15, 12, 0, 0).unwrap();
    let skill = store
        .create_skill(
            &auth,
            &CreateSkillRequest {
                markdown: skill_md("digest-skill"),
            },
            now,
        )
        .await
        .unwrap();
    assert_eq!(
        blob_sha(&store, skill.blob_id).await,
        rendered_sha(&skill.name, "Original", &skill.body)
    );

    // Description-only patch: the digest must follow the new description.
    let patched = store
        .patch_skill(
            &auth,
            skill.id,
            &PatchSkillRequest {
                description: Some("Updated".to_owned()),
                markdown: None,
            },
            now,
        )
        .await
        .unwrap();
    assert_eq!(
        blob_sha(&store, patched.blob_id).await,
        rendered_sha(&patched.name, "Updated", &patched.body)
    );

    // Markdown plus a different description: the digest must follow the
    // description, not the one embedded in the markdown.
    let patched = store
        .patch_skill(
            &auth,
            skill.id,
            &PatchSkillRequest {
                description: Some("Final".to_owned()),
                markdown: Some(skill_md("digest-skill")),
            },
            now,
        )
        .await
        .unwrap();
    assert_eq!(
        blob_sha(&store, patched.blob_id).await,
        rendered_sha(&patched.name, "Final", &patched.body)
    );
}

#[sqlx::test(migrations = "./migrations")]
async fn create_skill_refuses_past_snapshot_cap(pool: PgPool) {
    let store = PgStore::new(pool);
    let auth = common::test_auth(&store).await;
    let now = Utc.with_ymd_and_hms(2026, 12, 15, 12, 0, 0).unwrap();
    for i in 0..MAX_SNAPSHOT_SKILLS {
        store
            .create_skill(
                &auth,
                &CreateSkillRequest {
                    markdown: skill_md(&format!("cap-skill-{i}")),
                },
                now,
            )
            .await
            .unwrap();
    }
    let err = store
        .create_skill(
            &auth,
            &CreateSkillRequest {
                markdown: skill_md("cap-skill-overflow"),
            },
            now,
        )
        .await
        .unwrap_err();
    assert!(
        matches!(err, SkillStoreError::InvalidSkill { .. }),
        "unexpected error: {err:?}"
    );
}

/// Regression test for #549: the orphan-blob prune probe looks up
/// referencing rows by `blob_id`, so `run_skills` and `skills` need a
/// `(tenant_id, blob_id)` index; without one the probe scans every row.
#[sqlx::test(migrations = "./migrations")]
async fn prune_probe_uses_blob_id_indexes(pool: PgPool) {
    let store = PgStore::new(pool);
    let auth = common::test_auth(&store).await;

    let blob_id = uuid::Uuid::new_v4();
    sqlx::query(
        "INSERT INTO skill_blobs (id, tenant_id, sha256, created_at) \
         VALUES ($1, $2, repeat('b', 64), now())",
    )
    .bind(blob_id)
    .bind(auth.tenant_id)
    .execute(store.pool())
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO workflow_runs (id, tenant_id, workflow_name, workflow_yaml, \
             workflow_sha256, repo_url, base_commit_sha, prompt, requested_by, status, \
             limits_json, created_at, updated_at, wall_clock_deadline_at) \
         SELECT gen_random_uuid(), $1, 'w', 'version: \"1\"', repeat('a', 64), \
             'https://example.com/r.git', repeat('a', 40), 'p', 'alice', 'pending', \
             '{}', now(), now(), now() \
         FROM generate_series(1, 200)",
    )
    .bind(auth.tenant_id)
    .execute(store.pool())
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO run_skills (tenant_id, run_id, skill_id, blob_id, name, description, body, created_at) \
         SELECT tenant_id, id, gen_random_uuid(), $2, 's', '', '', now() \
         FROM workflow_runs WHERE tenant_id = $1",
    )
    .bind(auth.tenant_id)
    .bind(blob_id)
    .execute(store.pool())
    .await
    .unwrap();

    let mut tx = store.pool().begin().await.unwrap();
    // With seq scans disabled the planner must pick the blob_id indexes
    // for the probe; a missing index would fall back to a seq scan.
    sqlx::query("SET LOCAL enable_seqscan = off")
        .execute(&mut *tx)
        .await
        .unwrap();
    let plan_lines: Vec<String> = sqlx::query_scalar(
        "EXPLAIN (COSTS OFF) SELECT b.id FROM skill_blobs b \
         WHERE NOT EXISTS (SELECT 1 FROM skills s WHERE s.blob_id = b.id AND s.tenant_id = b.tenant_id) \
           AND NOT EXISTS (SELECT 1 FROM run_skills rs WHERE rs.blob_id = b.id AND rs.tenant_id = b.tenant_id) \
         ORDER BY b.created_at ASC LIMIT 1",
    )
    .fetch_all(&mut *tx)
    .await
    .unwrap();
    let plan = plan_lines.join("\n");
    tx.rollback().await.unwrap();
    assert!(
        plan.contains("idx_run_skills_tenant_blob_id"),
        "run_skills probe must use the blob_id index:\n{plan}"
    );
    assert!(
        plan.contains("idx_skills_tenant_blob_id"),
        "skills probe must use the blob_id index:\n{plan}"
    );
}

#[sqlx::test(migrations = "./migrations")]
async fn saving_a_skill_survives_a_concurrent_prune_of_its_blob(pool: PgPool) {
    let store = PgStore::new(pool);
    let admin = common::test_auth(&store).await;
    let now = Utc.with_ymd_and_hms(2026, 7, 28, 12, 0, 0).unwrap();
    let req = CreateSkillRequest {
        markdown: skill_md("demo-skill"),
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
        wait_until_blocked(&store).await;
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
    let admin = common::test_auth(&store).await;
    let now = Utc.with_ymd_and_hms(2026, 12, 24, 12, 0, 0).unwrap();
    let req = CreateSkillRequest {
        markdown: skill_md("demo-skill"),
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
        wait_until_blocked(&store).await;
        other.commit().await.unwrap();
    });

    let patched = patched.unwrap();
    assert_eq!(patched.body, "new body");
    assert_eq!(patched.description, "new description");
}

/// Returns once a session of the test database waits for a lock.
async fn wait_until_blocked(store: &PgStore) {
    let poll = async {
        loop {
            let blocked: bool = sqlx::query_scalar(
                "SELECT EXISTS (SELECT 1 FROM pg_stat_activity \
                 WHERE datname = current_database() AND wait_event_type = 'Lock')",
            )
            .fetch_one(store.pool())
            .await
            .unwrap();
            if blocked {
                break;
            }
        }
    };
    tokio::time::timeout(std::time::Duration::from_secs(30), poll)
        .await
        .unwrap();
}
