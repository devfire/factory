//! Session-token authentication for `/v1/*` plus the fail-closed login
//! allowlist (spec-multi-tenancy-identity, phase 1).
//!
//! `/v1/*` authenticates exclusively via `Authorization: Bearer <cli-kind
//! session token>` — never via cookie (a bearer header is not an ambient
//! credential, so no CSRF token/Origin check is needed). Browser sessions
//! authenticate `/ui/*` and `/auth/*` via the `factory_session` cookie only
//! (see `factory-web`).

use crate::services::stream::SessionRef;
use std::collections::HashSet;

use axum::extract::{Request, State};
use axum::http::header;
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use factory_core::error::IdentityStoreError;
use factory_core::identity::{
    AuthContext, ExternalMembership, ExternalRole, GroupSync, IdentityStore, SessionKind,
    TenantRole,
};
use factory_core::ids::Sha256Hex;

use crate::ApiState;
use crate::error::ApiError;

/// Fail-closed GitHub login allowlist, keyed on immutable numeric ids.
///
/// Configured iff `FACTORY_ALLOWED_GITHUB_USER_IDS`,
/// `FACTORY_ALLOWED_GITHUB_ORG_IDS`, or `FACTORY_ALLOW_ANY_GITHUB_USER=true`
/// is set; startup refuses to serve logins otherwise.
#[derive(Debug, Clone, Default)]
pub struct LoginAllowlist {
    user_ids: HashSet<String>,
    org_ids: HashSet<String>,
    allow_any: bool,
}

impl LoginAllowlist {
    /// Parses the env configuration. Id lists are comma-separated numeric
    /// ids; any non-numeric entry is a hard error (slugs/logins are mutable
    /// and must never be allowlisted).
    ///
    /// # Errors
    ///
    /// Returns an error on a non-numeric id entry, or when neither an id
    /// list nor `allow_any` is configured.
    pub fn parse(
        user_ids_spec: Option<&str>,
        org_ids_spec: Option<&str>,
        allow_any: bool,
    ) -> Result<Self, String> {
        let user_ids = parse_id_list(user_ids_spec, "FACTORY_ALLOWED_GITHUB_USER_IDS")?;
        let org_ids = parse_id_list(org_ids_spec, "FACTORY_ALLOWED_GITHUB_ORG_IDS")?;
        let allowlist = Self {
            user_ids,
            org_ids,
            allow_any,
        };
        if !allowlist.is_configured() {
            return Err(
                "no GitHub login allowlist configured: set FACTORY_ALLOWED_GITHUB_USER_IDS, \
                 FACTORY_ALLOWED_GITHUB_ORG_IDS, or FACTORY_ALLOW_ANY_GITHUB_USER=true \
                 (refusing to serve logins fail-open)"
                    .to_owned(),
            );
        }
        Ok(allowlist)
    }

    #[must_use]
    pub fn is_configured(&self) -> bool {
        self.allow_any || !self.user_ids.is_empty() || !self.org_ids.is_empty()
    }

    #[must_use]
    pub fn allow_any(&self) -> bool {
        self.allow_any
    }

    /// Whether this GitHub subject may log in at all (personal tenant).
    #[must_use]
    pub fn admits(&self, subject: &str, memberships: &[ExternalMembership]) -> bool {
        self.allow_any
            || self.user_ids.contains(subject)
            || memberships
                .iter()
                .any(|m| self.org_ids.contains(&m.external_group_id))
    }

    /// Whether membership in this group is synced as a tenant.
    /// A user admitted by user-id alone does not join unlisted org tenants.
    #[must_use]
    pub fn admits_group(&self, external_group_id: &str) -> bool {
        self.allow_any || self.org_ids.contains(external_group_id)
    }

    /// Group tenants to sync for an admitted login.
    #[must_use]
    pub fn admitted_groups(&self, memberships: &[ExternalMembership]) -> Vec<GroupSync> {
        memberships
            .iter()
            .filter(|m| self.admits_group(&m.external_group_id))
            .map(|m| GroupSync {
                external_group_id: m.external_group_id.clone(),
                name: m.name.clone(),
                role: match m.role {
                    ExternalRole::Admin => TenantRole::Admin,
                    ExternalRole::Member => TenantRole::Member,
                },
            })
            .collect()
    }
}

fn parse_id_list(spec: Option<&str>, var_name: &str) -> Result<HashSet<String>, String> {
    let mut ids = HashSet::new();
    let Some(spec) = spec else {
        return Ok(ids);
    };
    for entry in spec.split(',') {
        let entry = entry.trim();
        if entry.is_empty() {
            continue;
        }
        if !entry.bytes().all(|b| b.is_ascii_digit()) {
            return Err(format!(
                "{var_name}: entry `{entry}` is not a numeric id (logins/slugs are mutable and cannot be allowlisted)"
            ));
        }
        ids.insert(entry.to_owned());
    }
    Ok(ids)
}

/// Extracts the raw token from an `Authorization: Bearer <token>` header.
#[must_use]
pub fn extract_bearer_token(headers: &axum::http::HeaderMap) -> Option<String> {
    let raw = headers.get(header::AUTHORIZATION)?.to_str().ok()?;
    let token = raw
        .strip_prefix("Bearer ")
        .or_else(|| raw.strip_prefix("bearer "))?;
    let token = token.trim();
    (!token.is_empty()).then(|| token.to_owned())
}

/// Hashes a raw session token for store lookup (only hashes are persisted).
#[must_use]
pub fn hash_session_token(raw: &str) -> Sha256Hex {
    Sha256Hex::digest_bytes(raw.as_bytes())
}

/// Resolves a Bearer CLI session token to an [`AuthContext`].
/// Returns `None` for missing/unknown/expired/revoked tokens and for
/// browser-kind sessions (those authenticate via cookie only).
/// Storage failures propagate as [`IdentityStoreError`] so callers can return
/// `503 Service Unavailable` instead of masking an outage as `401`.
///
/// # Errors
/// Propagates [`IdentityStoreError`] from session resolution.
pub async fn resolve_bearer_session(
    store: &dyn IdentityStore,
    raw_token: &str,
    now: chrono::DateTime<chrono::Utc>,
) -> Result<Option<AuthContext>, IdentityStoreError> {
    let resolved = store
        .resolve_session(&hash_session_token(raw_token), now)
        .await?;
    Ok(resolved
        .filter(|r| r.kind == SessionKind::Cli)
        .map(|r| r.context()))
}

/// Axum middleware enforcing `Authorization: Bearer <cli-session-token>` on
/// `/v1/*` and injecting [`AuthContext`]. Cookies are never consulted here.
pub async fn require_bearer_auth(
    State(state): State<ApiState>,
    mut req: Request,
    next: Next,
) -> Response {
    let Some(token) = extract_bearer_token(req.headers()) else {
        return ApiError::unauthorized("expected `Authorization: Bearer <cli session token>`")
            .into_response();
    };
    match resolve_bearer_session(state.identity_store.as_ref(), &token, state.clock.now()).await {
        Ok(Some(context)) => {
            req.extensions_mut()
                .insert(SessionRef(hash_session_token(&token)));
            req.extensions_mut().insert(context);
            next.run(req).await
        }
        Ok(None) => ApiError::unauthorized("invalid or expired session token").into_response(),
        Err(err) => {
            tracing::error!(error = %err, "identity store failure resolving bearer session");
            ApiError::service_unavailable("identity store unavailable; retry later").into_response()
        }
    }
}

#[cfg(test)]
mod tests {
    use factory_core::identity::{ExternalIdentity, NewSession, SessionKind};
    use factory_core::identity_memory::InMemoryIdentityStore;

    use super::*;

    fn membership(group_id: &str, role: ExternalRole) -> ExternalMembership {
        ExternalMembership {
            external_group_id: group_id.to_owned(),
            name: format!("org-{group_id}"),
            role,
        }
    }

    #[test]
    fn allowlist_requires_configuration() {
        assert!(LoginAllowlist::parse(None, None, false).is_err());
        assert!(LoginAllowlist::parse(Some("123"), None, false).is_ok());
        assert!(LoginAllowlist::parse(None, Some("456"), false).is_ok());
        assert!(LoginAllowlist::parse(None, None, true).is_ok());
    }

    #[test]
    fn allowlist_rejects_non_numeric_ids() {
        assert!(LoginAllowlist::parse(Some("alice"), None, false).is_err());
        assert!(LoginAllowlist::parse(None, Some("devfire"), false).is_err());
    }

    #[test]
    fn allowlist_admission_rules() {
        let by_user = LoginAllowlist::parse(Some("111"), None, false).unwrap();
        assert!(by_user.admits("111", &[]));
        assert!(!by_user.admits("222", &[]));
        // User-id admission alone does not join org tenants.
        assert_eq!(
            by_user.admitted_groups(&[membership("999", ExternalRole::Admin)]),
            Vec::new()
        );

        let by_org = LoginAllowlist::parse(None, Some("999"), false).unwrap();
        assert!(by_org.admits("222", &[membership("999", ExternalRole::Member)]));
        assert!(!by_org.admits("222", &[membership("888", ExternalRole::Member)]));
        let groups = by_org.admitted_groups(&[membership("999", ExternalRole::Admin)]);
        assert_eq!(groups.len(), 1);
        assert_eq!(groups[0].role, TenantRole::Admin);

        let open = LoginAllowlist::parse(None, None, true).unwrap();
        assert!(open.admits("222", &[]));
        assert!(open.admits_group("888"));
    }

    #[tokio::test]
    async fn bearer_resolution_accepts_cli_kind_only() {
        let store = InMemoryIdentityStore::new();
        let now = chrono::Utc::now();
        let outcome = store
            .sync_login(
                "github",
                &ExternalIdentity {
                    subject: "42".to_owned(),
                    login: "alice".to_owned(),
                    email: None,
                },
                &[],
                now,
            )
            .await
            .unwrap();
        for (raw, kind, expected) in [
            ("cli-token", SessionKind::Cli, true),
            ("browser-token", SessionKind::Browser, false),
        ] {
            store
                .create_session(&NewSession {
                    token_sha256: hash_session_token(raw),
                    user_id: outcome.user_id,
                    tenant_id: outcome.personal_tenant_id,
                    kind,
                    expires_at: now + chrono::Duration::hours(1),
                    created_at: now,
                })
                .await
                .unwrap();
            let resolved = resolve_bearer_session(&store, raw, now).await.unwrap();
            assert_eq!(resolved.is_some(), expected, "{raw}");
        }
        assert!(
            resolve_bearer_session(&store, "nope", now)
                .await
                .unwrap()
                .is_none()
        );
    }

    #[test]
    fn extract_bearer_is_case_insensitive_on_scheme_only() {
        let mut headers = axum::http::HeaderMap::new();
        headers.insert(header::AUTHORIZATION, "Bearer abc".parse().unwrap());
        assert_eq!(extract_bearer_token(&headers).as_deref(), Some("abc"));
        headers.insert(header::AUTHORIZATION, "Basic abc".parse().unwrap());
        assert_eq!(extract_bearer_token(&headers), None);
    }
}
