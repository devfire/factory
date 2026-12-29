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
