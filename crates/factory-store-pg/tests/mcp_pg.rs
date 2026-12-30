#![allow(clippy::unwrap_used, clippy::expect_used)]
use chrono::{TimeZone, Utc};
use factory_core::error::{McpStoreError, RunStoreError};
use factory_core::identity::{AuthContext, ExternalIdentity, IdentityStore, TenantRole};
use factory_core::ids::{IdempotencyKey, McpServerId, Sha256Hex, WorkflowId};
use factory_core::mcp::{
    McpAdminStore, McpAuthMode, McpAuthStatus, McpEndpointUrl, McpExecutionStore,
    McpOAuthFlowStore, McpOAuthMetadata, McpServerName, McpServerPatch, McpTransport,
    NewMcpOAuthRequest, NewMcpServer, StoreMcpOAuthTokens, WorkflowMcpBinding,
};
use factory_core::model::{CreateRunRequest, CreateWorkflowRequest, RunLimits, RunWorkflowSource};
use factory_core::ports::{RunControlStore, WorkflowStore};
use factory_store_pg::PgStore;
use secrecy::SecretString;
use sqlx::PgPool;
use uuid::Uuid;

fn now() -> chrono::DateTime<Utc> {
    Utc.with_ymd_and_hms(2026, 12, 22, 12, 0, 0).unwrap()
}

async fn seed_owner(store: &PgStore, subject: &str, login: &str) -> AuthContext {
    let o = store
        .sync_login(
            "github",
            &ExternalIdentity {
                subject: subject.to_owned(),
                login: login.to_owned(),
                email: None,
            },
            &[],
            now(),
        )
        .await
        .unwrap();
    AuthContext {
        user_id: o.user_id,
        tenant_id: o.personal_tenant_id,
        tenant_slug: format!("github-user-{subject}"),
        role: TenantRole::Owner,
        login: login.to_owned(),
    }
}
fn member(auth: &AuthContext) -> AuthContext {
    let mut a = auth.clone();
    a.role = TenantRole::Member;
    a
}

fn new_server(name: &str, auth_mode: McpAuthMode) -> NewMcpServer {
    NewMcpServer {
        id: McpServerId::new(),
        name: McpServerName::parse(name).unwrap(),
        transport: McpTransport::Http,
        endpoint_url: McpEndpointUrl::parse("https://example.com/mcp").unwrap(),
        auth_mode,
        oauth_scopes: Some("read".to_owned()),
        oauth_client_profile: Some("github".to_owned()),
    }
}
async fn create(store: &PgStore, auth: &AuthContext, s: &NewMcpServer) -> Uuid {
    store
        .create_mcp_server(auth, s, now())
        .await
        .unwrap()
        .id
        .as_uuid()
}
fn oauth_metadata() -> McpOAuthMetadata {
    McpOAuthMetadata {
        issuer: Some("https://issuer.example".into()),
        resource: Some("https://example.com/mcp".into()),
        authorization_endpoint: None,
        token_endpoint: None,
        registration_endpoint: None,
        client_id: Some("cid".into()),
        client_profile: Some("github".into()),
        token_endpoint_auth_method: Some("none".into()),
        scopes_requested: Some("read".into()),
        scopes_granted: Some("read".into()),
        authorization_response_iss_parameter_supported: None,
        redirect_uri: None,
        dynamically_registered: false,
    }
}
fn tokens(auth: &AuthContext, expected_config_generation: i64) -> StoreMcpOAuthTokens {
    StoreMcpOAuthTokens {
        secret_encrypted: b"cipher".to_vec(),
        key_id: "v1".to_owned(),
        oauth_metadata: oauth_metadata(),
        expected_config_generation,
        token_expires_at: None,
        has_refresh_token: true,
        connected_by_user_id: auth.user_id,
    }
}

async fn connect(store: &PgStore, auth: &AuthContext, id: Uuid) {
    store
        .store_mcp_oauth_tokens(auth, McpServerId::from_uuid(id), &tokens(auth, 0), now())
        .await
        .unwrap();
}
async fn seed_workflow(store: &PgStore, auth: &AuthContext, key: &str, yaml: &str) -> Uuid {
    store
        .create_workflow_idempotent(
            auth,
            &IdempotencyKey::parse(key).unwrap(),
            &CreateWorkflowRequest {
                name: format!("wf-{key}"),
                description: String::new(),
                workflow_yaml: yaml.to_owned(),
                workflow_sha256: Sha256Hex::digest_bytes(key.as_bytes()),
                layout: None,
            },
            now(),
        )
        .await
        .unwrap()
        .into_inner()
        .workflow
        .id
        .as_uuid()
}
fn run_req(workflow: RunWorkflowSource) -> CreateRunRequest {
    CreateRunRequest {
        workflow,
        target: factory_core::model::RunTarget::Url("https://github.com/org/repo.git".into()),
        base_commit_sha: factory_core::ids::CommitSha::parse(
            "0123456789abcdef0123456789abcdef01234567",
        )
        .unwrap(),
        prompt: "p".into(),
        verify_command: vec![],
        limits: RunLimits::default(),
        llm_provider_ids: vec![],
        mcp_server_ids: vec![],
    }
}
const MCP_WF: &str = "version: \"1\"\nname: mcpwf\ndefault_max_output_bytes: 1048576\nstart_at: A\nstates:\n  A:\n    type: task\n    action: { kind: omp_yolo, model: \"anthropic/claude-sonnet-4-5\", prompt: \"x\", mcp_servers: [\"github\"] }\n    end: true\n";
const MCP_WF_TOOL: &str = "version: \"1\"\nname: mcpwf2\ndefault_max_output_bytes: 1048576\nstart_at: A\nstates:\n  A:\n    type: task\n    action: { kind: omp_yolo, model: \"anthropic/claude-sonnet-4-5\", prompt: \"x\", mcp_servers: [{name: github, allowed_tools: [write]}] }\n    end: true\n";

#[sqlx::test(migrations = "./migrations")]
async fn pg_mcp_tenant_isolation_patch_and_scopes(pool: PgPool) {
    let store = PgStore::new(pool);
    let alice = seed_owner(&store, "mcp1", "alice").await;
    let bob = seed_owner(&store, "mcp2", "bob").await;
    let s = new_server("github", McpAuthMode::OAuth2);
    let id = create(&store, &alice, &s).await;
    assert!(
        store
            .get_mcp_server(&bob, McpServerId::from_uuid(id))
            .await
            .unwrap()
            .is_none()
    );
    assert_eq!(store.list_mcp_servers(&bob).await.unwrap().len(), 0);
    // Non-admin cannot create.
    assert!(
        store
            .create_mcp_server(
                &member(&alice),
                &new_server("other", McpAuthMode::None),
                now()
            )
            .await
            .is_err()
    );
    connect(&store, &alice, id).await;
    let before = store
        .get_mcp_server(&alice, McpServerId::from_uuid(id))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(before.auth_status, McpAuthStatus::Connected);
    // scopes-only patch leaves tokens/generation
    let p = McpServerPatch {
        name: None,
        endpoint_url: None,
        transport: None,
        oauth_client_profile: None,
        oauth_scopes: Some(Some("write".into())),
        enabled: None,
    };
    let after = store
        .patch_mcp_server(&alice, McpServerId::from_uuid(id), &p, now())
        .await
        .unwrap();
    assert_eq!(after.token_generation, before.token_generation);
    assert!(after.secret_encrypted.is_some());
    // profile patch clears + bumps + pending
    let p2 = McpServerPatch {
        name: None,
        endpoint_url: None,
        transport: None,
        oauth_client_profile: Some(Some("other-profile".into())),
        oauth_scopes: None,
        enabled: None,
    };
    let after2 = store
        .patch_mcp_server(&alice, McpServerId::from_uuid(id), &p2, now())
        .await
        .unwrap();
    assert_eq!(after2.token_generation, before.token_generation + 1);
    assert!(after2.secret_encrypted.is_none());
    assert_eq!(after2.auth_status, McpAuthStatus::PendingAuth);
}

/// Issue #189: a login started before an endpoint change must not connect the
/// new endpoint with the old endpoint's tokens.
#[sqlx::test(migrations = "./migrations")]
async fn pg_mcp_login_in_flight_across_endpoint_change_is_refused(pool: PgPool) {
    let store = PgStore::new(pool);
    let alice = seed_owner(&store, "mcp189", "alice").await;
    let server = new_server("github", McpAuthMode::OAuth2);
    let id = McpServerId::from_uuid(create(&store, &alice, &server).await);
    let patch = |url: &str| McpServerPatch {
        endpoint_url: Some(McpEndpointUrl::parse(url).unwrap()),
        ..McpServerPatch::default()
    };
    let planned = store
        .patch_mcp_server(&alice, id, &patch("https://a.example/mcp"), now())
        .await
        .unwrap();
    store
        .create_mcp_oauth_request(&NewMcpOAuthRequest {
            state_sha256: "state".to_owned(),
            tenant_id: alice.tenant_id,
            mcp_server_id: id,
            user_id: alice.user_id,
            code_verifier: SecretString::from("verifier"),
            oauth_metadata: oauth_metadata(),
            oauth_config_generation: planned.oauth_config_generation,
            expires_at: now() + chrono::Duration::minutes(10),
        })
        .await
        .unwrap();
    let login = store
        .consume_mcp_oauth_request(&alice, "state", now())
        .await
        .unwrap()
        .unwrap();
    let issued = tokens(&alice, login.oauth_config_generation);
    // Token writes alone (first login, refresh) do not invalidate the login.
    for _ in 0..2 {
        store
            .store_mcp_oauth_tokens(&alice, id, &issued, now())
            .await
            .unwrap();
    }

    store
        .patch_mcp_server(&alice, id, &patch("https://b.example/mcp"), now())
        .await
        .unwrap();
    let err = store
        .store_mcp_oauth_tokens(&alice, id, &issued, now())
        .await
        .unwrap_err();
    assert!(matches!(err, McpStoreError::McpServerConfigChanged(got) if got == id.as_uuid()));
    let after = store.get_mcp_server(&alice, id).await.unwrap().unwrap();
    assert!(after.secret_encrypted.is_none());
    assert_eq!(after.auth_status, McpAuthStatus::PendingAuth);
}

#[sqlx::test(migrations = "./migrations")]
async fn pg_mcp_binding_ceiling_validation_no_partial(pool: PgPool) {
    let store = PgStore::new(pool.clone());
    let alice = seed_owner(&store, "mcp3", "alice").await;
    let id = create(&store, &alice, &new_server("github", McpAuthMode::None)).await;
    let wf = seed_workflow(
        &store,
        &alice,
        "mcp-wf-bind",
        "version: \"1\"\nname: x\nstart_at: Done\nstates:\n  Done:\n    type: succeed\n",
    )
    .await;
    for bad in [
        vec![],
        vec!["a".to_string(), "a".to_string()],
        (0..129).map(|i| format!("t{i}")).collect::<Vec<_>>(),
        vec!["bad tool".to_string()],
    ] {
        assert!(
            store
                .bind_workflow_mcp_server(&alice, wf, McpServerId::from_uuid(id), Some(bad), now())
                .await
                .is_err(),
            "bad ceiling accepted"
        );
    }
    assert_eq!(
        store.list_workflow_mcp_bindings(&alice, wf).await.unwrap(),
        [] as [factory_core::mcp::WorkflowMcpBinding; 0]
    );
    store
        .bind_workflow_mcp_server(
            &alice,
            wf,
            McpServerId::from_uuid(id),
            Some(vec!["read".into()]),
            now(),
        )
        .await
        .unwrap();
    // replace with invalid must not clear existing
    let bad_replace = vec![WorkflowMcpBinding {
        workflow_id: wf,
        mcp_server_id: McpServerId::from_uuid(id),
        name: "github".into(),
        allowed_tools: Some(vec![]),
    }];
    assert!(
        store
            .replace_workflow_mcp_bindings(&alice, wf, &bad_replace, now())
            .await
            .is_err()
    );
    assert_eq!(
        store
            .list_workflow_mcp_bindings(&alice, wf)
            .await
            .unwrap()
            .len(),
        1
    );
    let cnt: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM mcp_server_audit_events WHERE action='bound'")
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(cnt, 1);
}

#[sqlx::test(migrations = "./migrations")]
async fn pg_mcp_lease_races(pool: PgPool) {
    let store = PgStore::new(pool);
    let alice = seed_owner(&store, "mcp4", "alice").await;
    // (a) disconnect-before-claim
    let id_a = create(&store, &alice, &new_server("a-srv", McpAuthMode::OAuth2)).await;
    connect(&store, &alice, id_a).await;
    let loaded = store
        .load_execution_mcp_server(alice.tenant_id, McpServerId::from_uuid(id_a))
        .await
        .unwrap()
        .unwrap();
    store
        .clear_mcp_oauth_tokens(&alice, McpServerId::from_uuid(id_a), now())
        .await
        .unwrap();
    assert!(
        store
            .try_claim_oauth_refresh_lease(
                alice.tenant_id,
                McpServerId::from_uuid(id_a),
                loaded.token_generation,
                30
            )
            .await
            .unwrap()
            .is_none()
    );
    // (b) disable-before-claim
    let id_b = create(&store, &alice, &new_server("b-srv", McpAuthMode::OAuth2)).await;
    connect(&store, &alice, id_b).await;
    let loaded_b = store
        .load_execution_mcp_server(alice.tenant_id, McpServerId::from_uuid(id_b))
        .await
        .unwrap()
        .unwrap();
    let dis = McpServerPatch {
        name: None,
        endpoint_url: None,
        transport: None,
        oauth_client_profile: None,
        oauth_scopes: None,
        enabled: Some(false),
    };
    store
        .patch_mcp_server(&alice, McpServerId::from_uuid(id_b), &dis, now())
        .await
        .unwrap();
    assert!(
        store
            .try_claim_oauth_refresh_lease(
                alice.tenant_id,
                McpServerId::from_uuid(id_b),
                loaded_b.token_generation,
                30
            )
            .await
            .unwrap()
            .is_none()
    );
    // (c) relogin-before-claim + fenced failure cannot stamp healed row
    let id_c = create(&store, &alice, &new_server("c-srv", McpAuthMode::OAuth2)).await;
    connect(&store, &alice, id_c).await;
    let loaded_c = store
        .load_execution_mcp_server(alice.tenant_id, McpServerId::from_uuid(id_c))
        .await
        .unwrap()
        .unwrap();
    // claim then relogin, then failure with old fence fails
    let lease = store
        .try_claim_oauth_refresh_lease(
            alice.tenant_id,
            McpServerId::from_uuid(id_c),
            loaded_c.token_generation,
            30,
        )
        .await
        .unwrap()
        .unwrap();
    connect(&store, &alice, id_c).await; // bumps generation, nulls lease
    assert!(
        !store
            .record_oauth_refresh_failure(
                alice.tenant_id,
                McpServerId::from_uuid(id_c),
                loaded_c.token_generation,
                lease,
                "boom".into()
            )
            .await
            .unwrap()
    );
    let healed = store
        .load_execution_mcp_server(alice.tenant_id, McpServerId::from_uuid(id_c))
        .await
        .unwrap()
        .unwrap();
    assert!(healed.last_auth_error.is_none());
    // a fresh claim with old generation now fails
    assert!(
        store
            .try_claim_oauth_refresh_lease(
                alice.tenant_id,
                McpServerId::from_uuid(id_c),
                loaded_c.token_generation,
                30
            )
            .await
            .unwrap()
            .is_none()
    );
    // double-claim: first succeeds, second None
    let cur = healed.token_generation;
    let released = store
        .try_claim_oauth_refresh_lease(alice.tenant_id, McpServerId::from_uuid(id_c), cur, 30)
        .await
        .unwrap()
        .unwrap();
    assert!(
        store
            .try_claim_oauth_refresh_lease(alice.tenant_id, McpServerId::from_uuid(id_c), cur, 30)
            .await
            .unwrap()
            .is_none()
    );
    // releasing lets the next claim in at once, and only works for the holder
    assert!(
        store
            .release_oauth_refresh_lease(
                alice.tenant_id,
                McpServerId::from_uuid(id_c),
                cur,
                released
            )
            .await
            .unwrap()
    );
    let lease2 = store
        .try_claim_oauth_refresh_lease(alice.tenant_id, McpServerId::from_uuid(id_c), cur, 30)
        .await
        .unwrap()
        .unwrap();
    assert!(
        !store
            .release_oauth_refresh_lease(
                alice.tenant_id,
                McpServerId::from_uuid(id_c),
                cur,
                released
            )
            .await
            .unwrap()
    );
    // disconnect-during-refresh: commit fenced out
    store
        .clear_mcp_oauth_tokens(&alice, McpServerId::from_uuid(id_c), now())
        .await
        .unwrap();
    assert!(
        !store
            .commit_refreshed_oauth_tokens(
                alice.tenant_id,
                McpServerId::from_uuid(id_c),
                cur,
                lease2,
                b"x".to_vec(),
                "v1".into(),
                None,
                true
            )
            .await
            .unwrap()
    );
    assert!(
        store
            .load_execution_mcp_server(alice.tenant_id, McpServerId::from_uuid(id_c))
            .await
            .unwrap()
            .unwrap()
            .secret_encrypted
            .is_none()
    );
}

#[sqlx::test(migrations = "./migrations")]
async fn pg_mcp_run_snapshots_inline_gate_and_cascade(pool: PgPool) {
    let store = PgStore::new(pool.clone());
    let alice = seed_owner(&store, "mcp5", "alice").await;
    let id = create(&store, &alice, &new_server("github", McpAuthMode::OAuth2)).await;
    connect(&store, &alice, id).await;
    let wf = seed_workflow(&store, &alice, "mcp-wf-run", MCP_WF).await;
    store
        .bind_workflow_mcp_server(
            &alice,
            wf,
            McpServerId::from_uuid(id),
            Some(vec!["read".into()]),
            now(),
        )
        .await
        .unwrap();
    // step tool outside ceiling fails
    let wf_tool = seed_workflow(&store, &alice, "mcp-wf-tool", MCP_WF_TOOL).await;
    store
        .bind_workflow_mcp_server(
            &alice,
            wf_tool,
            McpServerId::from_uuid(id),
            Some(vec!["read".into()]),
            now(),
        )
        .await
        .unwrap();
    assert!(matches!(
        store
            .create_run_idempotent(
                &alice,
                &IdempotencyKey::parse("mcp-run-badtool").unwrap(),
                &run_req(RunWorkflowSource::Saved {
                    workflow_id: WorkflowId::from_uuid(wf_tool),
                    revision: None
                }),
                now()
            )
            .await
            .unwrap_err(),
        RunStoreError::McpToolOutsideBindingCeiling { .. }
    ));
    // saved snapshot
    let run = store
        .create_run_idempotent(
            &alice,
            &IdempotencyKey::parse("mcp-run-1").unwrap(),
            &run_req(RunWorkflowSource::Saved {
                workflow_id: WorkflowId::from_uuid(wf),
                revision: None,
            }),
            now(),
        )
        .await
        .unwrap()
        .into_inner();
    let snaps = store
        .load_run_mcp_servers(alice.tenant_id, run.id)
        .await
        .unwrap();
    assert_eq!(snaps.len(), 1);
    assert_eq!(snaps[0].oauth_client_id.as_deref(), Some("cid"));
    assert_eq!(
        snaps[0].binding_allowed_tools.as_deref(),
        Some(&["read".to_string()][..])
    );
    // inline non-admin rejected
    assert!(
        store
            .create_run_idempotent(
                &member(&alice),
                &IdempotencyKey::parse("mcp-inline-1").unwrap(),
                &CreateRunRequest {
                    mcp_server_ids: vec![id],
                    ..run_req(RunWorkflowSource::Inline {
                        workflow_name: "in".into(),
                        workflow_yaml: MCP_WF.replace("mcpwf", "inl")
                    })
                },
                now()
            )
            .await
            .is_err()
    );
    // inline admin + fingerprint conflict on different mcp ids
    let inline_yaml = MCP_WF.replace("mcpwf", "inl2");
    store
        .create_run_idempotent(
            &alice,
            &IdempotencyKey::parse("mcp-inline-2").unwrap(),
            &CreateRunRequest {
                mcp_server_ids: vec![id],
                ..run_req(RunWorkflowSource::Inline {
                    workflow_name: "in".into(),
                    workflow_yaml: inline_yaml.clone(),
                })
            },
            now(),
        )
        .await
        .unwrap();
    assert!(matches!(
        store
            .create_run_idempotent(
                &alice,
                &IdempotencyKey::parse("mcp-inline-2").unwrap(),
                &run_req(RunWorkflowSource::Inline {
                    workflow_name: "in".into(),
                    workflow_yaml: inline_yaml
                }),
                now()
            )
            .await
            .unwrap_err(),
        RunStoreError::IdempotencyConflict { .. }
    ));
    // delete cascades snapshot
    assert!(
        store
            .delete_mcp_server(&alice, McpServerId::from_uuid(id), now())
            .await
            .unwrap()
    );
    assert_eq!(
        store
            .load_run_mcp_servers(alice.tenant_id, run.id)
            .await
            .unwrap(),
        [] as [factory_core::mcp::RunMcpServerSnapshotEntry; 0]
    );
    let _ = pool;
}
