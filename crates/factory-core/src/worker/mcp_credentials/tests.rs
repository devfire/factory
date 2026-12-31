use super::*;
use crate::error::McpStoreError;
use crate::ids::McpServerId;
use crate::ids::RunId;
use crate::llm_crypto::{SecretEncryption, generate_keypair};
use crate::mcp::{McpAuthStatus, McpEndpointUrl, McpOAuthMetadata, McpServerName, McpTransport};
use crate::mcp_oauth::{McpRefreshError, McpRefreshedTokens, McpTokenRefreshRequest};
use async_trait::async_trait;
use std::sync::Mutex;

#[derive(Clone)]
struct Commit {
    key_id: String,
    sealed: Vec<u8>,
    expires: Option<DateTime<Utc>>,
}
struct Inner {
    row: Option<McpServerRecord>,
    snapshot: Vec<RunMcpServerSnapshotEntry>,
    claim_lease: Option<DateTime<Utc>>,
    lease_held: bool,
    /// Opt-in (#523): the first claim returns `None`, subsequent claims behave normally.
    fail_first_claim: bool,
    commit_errors: usize,
    loads: usize,
    swap_after: Option<(usize, McpServerRecord)>,
    commit_ok: bool,
    commits: Vec<Commit>,
    failures: Vec<String>,
}
struct FakeStore {
    inner: Mutex<Inner>,
}
#[async_trait]
impl McpExecutionStore for FakeStore {
    async fn load_run_mcp_servers(
        &self,
        _: Uuid,
        _: RunId,
    ) -> Result<Vec<RunMcpServerSnapshotEntry>, McpStoreError> {
        Ok(self.inner.lock().unwrap().snapshot.clone())
    }
    async fn load_execution_mcp_server(
        &self,
        _: Uuid,
        _: McpServerId,
    ) -> Result<Option<McpServerRecord>, McpStoreError> {
        let mut g = self.inner.lock().unwrap();
        g.loads += 1;
        if let Some((at, fresh)) = &g.swap_after
            && g.loads >= *at
        {
            let fresh = fresh.clone();
            g.row = Some(fresh);
            g.swap_after = None;
        }
        Ok(g.row.clone())
    }
    async fn try_claim_oauth_refresh_lease(
        &self,
        _: Uuid,
        _: McpServerId,
        _: i64,
        _: i64,
    ) -> Result<Option<DateTime<Utc>>, McpStoreError> {
        let mut g = self.inner.lock().unwrap();
        if g.fail_first_claim {
            g.fail_first_claim = false;
            return Ok(None);
        }
        if g.lease_held {
            return Ok(None);
        }
        g.lease_held = g.claim_lease.is_some();
        Ok(g.claim_lease)
    }
    async fn commit_refreshed_oauth_tokens(
        &self,
        _: Uuid,
        _: McpServerId,
        _: i64,
        _: DateTime<Utc>,
        sealed: Vec<u8>,
        key_id: String,
        expires: Option<DateTime<Utc>>,
        _: bool,
    ) -> Result<bool, McpStoreError> {
        let mut g = self.inner.lock().unwrap();
        if g.commit_errors > 0 {
            g.commit_errors -= 1;
            return Err(McpStoreError::Backend {
                message: "connection reset".into(),
                source: None,
            });
        }
        if g.commit_ok {
            g.commits.push(Commit {
                key_id,
                sealed,
                expires,
            });
        }
        Ok(g.commit_ok)
    }
    async fn record_oauth_refresh_failure(
        &self,
        _: Uuid,
        _: McpServerId,
        _: i64,
        _: DateTime<Utc>,
        summary: String,
    ) -> Result<bool, McpStoreError> {
        self.inner.lock().unwrap().failures.push(summary);
        Ok(true)
    }
    async fn release_oauth_refresh_lease(
        &self,
        _: Uuid,
        _: McpServerId,
        _: i64,
        _: DateTime<Utc>,
    ) -> Result<bool, McpStoreError> {
        Ok(std::mem::take(&mut self.inner.lock().unwrap().lease_held))
    }
}
enum RefreshMode {
    Success,
    Rejected,
    Transient,
    Never,
}
struct FakeRefresher {
    mode: Mutex<RefreshMode>,
    calls: Mutex<usize>,
    expiry: DateTime<Utc>,
}
#[async_trait]
impl McpTokenRefresher for FakeRefresher {
    async fn refresh(
        &self,
        _: &McpTokenRefreshRequest,
    ) -> Result<McpRefreshedTokens, McpRefreshError> {
        *self.calls.lock().unwrap() += 1;
        match *self.mode.lock().unwrap() {
            RefreshMode::Success => Ok(McpRefreshedTokens {
                access_token: SecretString::from("new-access"),
                refresh_token: Some(SecretString::from("new-refresh")),
                token_expires_at: Some(self.expiry),
            }),
            RefreshMode::Rejected => Err(McpRefreshError::Rejected {
                reason: "revoked".into(),
            }),
            RefreshMode::Transient => Err(McpRefreshError::Transient {
                reason: "503".into(),
            }),
            RefreshMode::Never => panic!("refresher must not be called"),
        }
    }
}

struct Fixture {
    deps: McpExecutionDeps,
    store: Arc<FakeStore>,
    refresher: Arc<FakeRefresher>,
    ring: Arc<SecretDecryptionRing>,
    tenant: Uuid,
    snap: RunMcpServerSnapshotEntry,
    now: DateTime<Utc>,
}

fn bundle(access: &str, refresh: Option<&str>) -> McpOAuthSecretBundle {
    McpOAuthSecretBundle {
        access_token: SecretString::from(access),
        refresh_token: refresh.map(SecretString::from),
    }
}
#[allow(clippy::too_many_lines)]
fn fixture(expiry: Option<DateTime<Utc>>, refresh: Option<&str>, mode: RefreshMode) -> Fixture {
    let now = Utc::now();
    let tenant = Uuid::new_v4();
    let user = Uuid::new_v4();
    let id = McpServerId::new();
    let (pub_b64, priv_b64) = generate_keypair();
    let enc = SecretEncryption::from_base64("v1", &pub_b64).unwrap();
    let mut ring_inner = SecretDecryptionRing::new();
    ring_inner
        .insert_base64("v1", priv_b64.expose_secret())
        .unwrap();
    let ring = Arc::new(ring_inner);
    let b = bundle("old-access", refresh);
    let aad = canonical_mcp_aad(tenant, id.as_uuid(), "oauth2", "v1");
    let sealed = enc.seal(&b.to_json_bytes().unwrap(), &aad).unwrap();
    let endpoint = McpEndpointUrl::parse("https://mcp.example.com/mcp").unwrap();
    let row = McpServerRecord {
        id,
        tenant_id: tenant,
        name: McpServerName::parse("github").unwrap(),
        transport: McpTransport::Http,
        endpoint_url: endpoint.clone(),
        auth_mode: McpAuthMode::OAuth2,
        auth_status: McpAuthStatus::Connected,
        oauth_metadata: Some(McpOAuthMetadata {
            issuer: Some("https://issuer.example.com".into()),
            resource: Some("https://mcp.example.com".into()),
            authorization_endpoint: None,
            token_endpoint: Some("https://issuer.example.com/token".into()),
            registration_endpoint: None,
            client_id: Some("cid".into()),
            client_profile: None,
            token_endpoint_auth_method: Some("none".into()),
            scopes_requested: None,
            scopes_granted: None,
            authorization_response_iss_parameter_supported: None,
            redirect_uri: None,
            dynamically_registered: false,
        }),
        oauth_scopes: None,
        oauth_client_profile: None,
        secret_encrypted: Some(sealed),
        key_id: Some("v1".into()),
        token_expires_at: expiry,
        has_refresh_token: refresh.is_some(),
        token_generation: 3,
        oauth_config_generation: 0,
        refresh_lease_until: None,
        last_auth_error: None,
        enabled: true,
        connected_by_user_id: Some(user),
        created_by_user_id: Some(user),
        connected_at: Some(now),
        created_at: now,
        updated_at: now,
    };
    let snap = RunMcpServerSnapshotEntry {
        mcp_server_id: id,
        name: "github".into(),
        transport: McpTransport::Http,
        endpoint_url: endpoint,
        auth_mode: McpAuthMode::OAuth2,
        connected_by_user_id: Some(user),
        oauth_client_id: Some("cid".into()),
        oauth_resource: Some("https://mcp.example.com".into()),
        binding_allowed_tools: Some(vec!["read".into()]),
    };
    let store = Arc::new(FakeStore {
        inner: Mutex::new(Inner {
            row: Some(row),
            snapshot: vec![snap.clone()],
            claim_lease: Some(now + chrono::Duration::seconds(30)),
            lease_held: false,
            fail_first_claim: false,
            commit_errors: 0,
            loads: 0,
            swap_after: None,
            commit_ok: true,
            commits: Vec::new(),
            failures: Vec::new(),
        }),
    });
    let refresher = Arc::new(FakeRefresher {
        mode: Mutex::new(mode),
        calls: Mutex::new(0),
        expiry: now + chrono::Duration::hours(1),
    });
    let deps = McpExecutionDeps::new(
        store.clone(),
        Some(ring.clone()),
        Some(refresher.clone()),
        Arc::new(OperatorOAuthClientRegistry::empty()),
    );
    Fixture {
        deps,
        store,
        refresher,
        ring,
        tenant,
        snap,
        now,
    }
}
fn step(tools: Option<Vec<String>>) -> Vec<factory_dsl::McpServerRef> {
    vec![factory_dsl::McpServerRef::Detailed(
        factory_dsl::McpServerStepConfig {
            name: "github".into(),
            allowed_tools: tools,
        },
    )]
}
async fn resolve(f: &Fixture) -> Result<Vec<McpServerGrantOffer>, HarnessError> {
    resolve_mcp_offers(
        &f.deps,
        f.tenant,
        RunId::new(),
        &step(Some(vec!["read".into()])),
        f.now,
        Duration::from_secs(60),
    )
    .await
}

#[tokio::test(start_paused = true)]
async fn unexpired_token_is_noop() {
    let f = fixture(
        Some(Utc::now() + chrono::Duration::hours(1)),
        Some("r"),
        RefreshMode::Never,
    );
    // expiry relative to fixture now: rebuild with fixture now
    let f = {
        let fx = f;
        fx.store
            .inner
            .lock()
            .unwrap()
            .row
            .as_mut()
            .unwrap()
            .token_expires_at = Some(fx.now + chrono::Duration::hours(1));
        fx
    };
    let offers = resolve(&f).await.unwrap();
    assert_eq!(
        offers[0].access_token.as_ref().unwrap().expose_secret(),
        "old-access"
    );
    assert_eq!(*f.refresher.calls.lock().unwrap(), 0);
}

#[tokio::test(start_paused = true)]
async fn refresh_reseals_under_same_key_id() {
    let f = fixture(None, Some("old-refresh"), RefreshMode::Success);
    f.store
        .inner
        .lock()
        .unwrap()
        .row
        .as_mut()
        .unwrap()
        .token_expires_at = Some(f.now + chrono::Duration::seconds(30));
    let offers = resolve(&f).await.unwrap();
    assert_eq!(
        offers[0].access_token.as_ref().unwrap().expose_secret(),
        "new-access"
    );
    let g = f.store.inner.lock().unwrap();
    assert_eq!(g.commits.len(), 1);
    assert_eq!(g.commits[0].key_id, "v1");
    assert!(g.commits[0].expires.is_some());
    let aad = canonical_mcp_aad(f.tenant, f.snap.mcp_server_id.as_uuid(), "oauth2", "v1");
    let plain = f.ring.open("v1", &g.commits[0].sealed, &aad).unwrap();
    let back = McpOAuthSecretBundle::from_json_bytes(plain.expose_secret()).unwrap();
    assert_eq!(back.access_token.expose_secret(), "new-access");
    assert_eq!(back.refresh_token.unwrap().expose_secret(), "new-refresh");
}

#[tokio::test(start_paused = true)]
async fn expired_without_refresh_is_non_retryable() {
    let f = fixture(None, None, RefreshMode::Never);
    f.store
        .inner
        .lock()
        .unwrap()
        .row
        .as_mut()
        .unwrap()
        .token_expires_at = Some(f.now - chrono::Duration::seconds(5));
    let err = resolve(&f).await.unwrap_err();
    assert!(!err.is_retryable(), "{err}");
}

#[tokio::test(start_paused = true)]
async fn rejected_refresh_records_fenced_failure_non_retryable() {
    let f = fixture(None, Some("r"), RefreshMode::Rejected);
    f.store
        .inner
        .lock()
        .unwrap()
        .row
        .as_mut()
        .unwrap()
        .token_expires_at = Some(f.now + chrono::Duration::seconds(10));
    let err = resolve(&f).await.unwrap_err();
    assert!(!err.is_retryable());
    assert_eq!(f.store.inner.lock().unwrap().failures.len(), 1);
}

#[tokio::test(start_paused = true)]
async fn transient_refresh_can_be_retried_immediately() {
    let f = fixture(None, Some("r"), RefreshMode::Transient);
    f.store
        .inner
        .lock()
        .unwrap()
        .row
        .as_mut()
        .unwrap()
        .token_expires_at = Some(f.now + chrono::Duration::seconds(10));
    assert!(resolve(&f).await.unwrap_err().is_retryable());
    *f.refresher.mode.lock().unwrap() = RefreshMode::Success;
    let offers = resolve(&f).await.unwrap();
    assert_eq!(
        offers[0].access_token.as_ref().unwrap().expose_secret(),
        "new-access"
    );
}

#[tokio::test(start_paused = true)]
async fn refreshed_token_survives_a_failed_commit() {
    let f = fixture(Some(Utc::now()), Some("r"), RefreshMode::Success);
    f.store.inner.lock().unwrap().commit_errors = 1;
    let offers = resolve(&f).await.unwrap();
    assert_eq!(
        offers[0].access_token.as_ref().unwrap().expose_secret(),
        "new-access"
    );
    assert_eq!(f.store.inner.lock().unwrap().commits.len(), 1);
    assert_eq!(*f.refresher.calls.lock().unwrap(), 1);
}

#[tokio::test(start_paused = true)]
async fn contender_wait_uses_fresh_token_from_reread() {
    let f = fixture(None, Some("r"), RefreshMode::Never);
    let fresh = {
        let mut g = f.store.inner.lock().unwrap();
        let mut row = g.row.clone().unwrap();
        row.token_expires_at = Some(f.now + chrono::Duration::hours(2));
        g.row.as_mut().unwrap().token_expires_at = Some(f.now + chrono::Duration::seconds(10));
        g.claim_lease = None;
        row
    };
    f.store.inner.lock().unwrap().swap_after = Some((2, fresh));
    let offers = resolve(&f).await.unwrap();
    assert_eq!(
        offers[0].access_token.as_ref().unwrap().expose_secret(),
        "old-access"
    );
    assert_eq!(*f.refresher.calls.lock().unwrap(), 0);
}

#[tokio::test(start_paused = true)]
async fn contender_reread_disabled_or_relogin_fails_closed() {
    for mutate in ["disable", "relogin"] {
        let f = fixture(None, Some("r"), RefreshMode::Never);
        let changed = {
            let mut g = f.store.inner.lock().unwrap();
            let mut row = g.row.clone().unwrap();
            if mutate == "disable" {
                row.enabled = false;
            } else {
                row.connected_by_user_id = Some(Uuid::new_v4());
            }
            g.row.as_mut().unwrap().token_expires_at = Some(f.now + chrono::Duration::seconds(10));
            g.claim_lease = None;
            row
        };
        f.store.inner.lock().unwrap().swap_after = Some((2, changed));
        let err = resolve(&f).await.unwrap_err();
        assert!(!err.is_retryable(), "{mutate}: {err}");
    }
}

#[tokio::test(start_paused = true)]
async fn contender_waits_out_crashed_holders_lease_then_next_attempt_reclaims() {
    // Lease holder crashed: the lease is held and no fresh token ever
    // appears. The contender must wait out the 30s lease (plus grace)
    // instead of failing after 5s and burning retries inside the lease.
    let f = fixture(None, Some("r"), RefreshMode::Success);
    {
        let mut g = f.store.inner.lock().unwrap();
        g.row.as_mut().unwrap().token_expires_at = Some(f.now + chrono::Duration::seconds(10));
        // A crashed holder's lease is live in the row, not just in the fake.
        g.row.as_mut().unwrap().refresh_lease_until =
            Some(f.now + chrono::Duration::seconds(LEASE_TTL_SECS));
        g.lease_held = true;
    }
    let started = tokio::time::Instant::now();
    let err = resolve(&f).await.unwrap_err();
    assert!(err.is_retryable(), "{err}");
    assert!(
        started.elapsed() >= Duration::from_secs(LEASE_TTL_SECS.unsigned_abs()),
        "contender gave up before the lease expired: {:?}",
        started.elapsed()
    );
    // Lease now expired: the next attempt re-claims it and refreshes.
    f.store.inner.lock().unwrap().lease_held = false;
    let offers = resolve(&f).await.unwrap();
    assert_eq!(
        offers[0].access_token.as_ref().unwrap().expose_secret(),
        "new-access"
    );
}

#[tokio::test(start_paused = true)]
async fn contender_claims_free_lease_instead_of_waiting_out_budget() {
    // #523: the first claim fails, then the re-read row has no live
    // lease and the token is still expiring — the previous refresher
    // gave up and released the lease. The contender must go back to
    // claiming it at once, not poll for ~32s and fail.
    let f = fixture(None, Some("r"), RefreshMode::Success);
    {
        let mut g = f.store.inner.lock().unwrap();
        g.row.as_mut().unwrap().token_expires_at = Some(f.now + chrono::Duration::seconds(10));
        g.row.as_mut().unwrap().refresh_lease_until = None;
        g.fail_first_claim = true;
    }
    let started = tokio::time::Instant::now();
    let offers = resolve(&f).await.unwrap();
    assert_eq!(
        offers[0].access_token.as_ref().unwrap().expose_secret(),
        "new-access"
    );
    assert_eq!(*f.refresher.calls.lock().unwrap(), 1);
    assert!(
        started.elapsed() < Duration::from_secs(LEASE_TTL_SECS.unsigned_abs()),
        "contender waited out the lease budget instead of reclaiming: {:?}",
        started.elapsed()
    );
}

#[tokio::test(start_paused = true)]
async fn identity_drift_and_tool_outside_ceiling_fail_closed() {
    let f = fixture(Some(Utc::now()), Some("r"), RefreshMode::Never);
    f.store
        .inner
        .lock()
        .unwrap()
        .row
        .as_mut()
        .unwrap()
        .connected_by_user_id = Some(Uuid::new_v4());
    assert!(!resolve(&f).await.unwrap_err().is_retryable());
    let f2 = fixture(None, Some("r"), RefreshMode::Never);
    let err = resolve_mcp_offers(
        &f2.deps,
        f2.tenant,
        RunId::new(),
        &step(Some(vec!["write".into()])),
        f2.now,
        Duration::from_secs(60),
    )
    .await
    .unwrap_err();
    assert!(!err.is_retryable());
    assert!(err.to_string().contains("write"), "{err}");
}
