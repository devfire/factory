//! GitHub webhook ingestion service (issue #146 Phase 2):
//! signature verification, bot rejection, `github.com`-only host guard,
//! Factory identity + `run_access` + live GitHub write-access verification,
//! per-sender rate limiting, rule matching, and atomic delivery dedup + enqueue/cancel.

mod events;

use std::sync::Arc;

use chrono::{DateTime, Utc};
use factory_core::forge::{ForgeConnectApi, ForgeIssueApi};
use factory_core::identity::AuthContext;
use factory_core::intake::{
    IntakeRuleStore, WebhookDeliveryRecord, WebhookDeliveryStore, WebhookOutcome, WebhookRepoTarget,
};
use factory_core::ports::Clock;
use secrecy::{ExposeSecret, SecretString};
use tracing::warn;

use super::github_intake_match::{map_ingest_outcome, validate_github_headers};
use crate::dto::webhooks::{
    GithubUserRef, GithubWebhookPayload, WebhookAckResponse, WebhookOutcomeDto,
};
use crate::error::ApiError;
use crate::webhook_verify::{WebhookTriggerRateLimiter, body_sha256_hex, verify_hmac_sha256_hex};

/// Inputs extracted from an inbound `POST /webhooks/github` HTTP request.
pub struct GithubWebhookInput<'a> {
    pub delivery_id: &'a str,
    pub event: &'a str,
    pub signature_256: &'a str,
    pub raw_body: &'a [u8],
}

#[derive(Clone)]
struct DeliveryMeta {
    source_scope: String,
    delivery_id: String,
    body_sha256: String,
    event_type: String,
}

impl DeliveryMeta {
    fn record(
        &self,
        outcome: WebhookOutcome,
        tenant_id: Option<uuid::Uuid>,
    ) -> WebhookDeliveryRecord {
        WebhookDeliveryRecord {
            source_scope: self.source_scope.clone(),
            delivery_id: self.delivery_id.clone(),
            body_sha256: self.body_sha256.clone(),
            event_type: self.event_type.clone(),
            outcome,
            tenant_id,
        }
    }
}

#[derive(Clone)]
pub struct GithubIntakeService {
    webhook_secret: Option<SecretString>,
    webhook_store: Arc<dyn WebhookDeliveryStore>,
    rule_store: Arc<dyn IntakeRuleStore>,
    forge: Option<Arc<dyn ForgeConnectApi>>,
    forge_issues: Option<Arc<dyn ForgeIssueApi>>,
    limiter: WebhookTriggerRateLimiter,
    clock: Arc<dyn Clock>,
}

impl GithubIntakeService {
    #[must_use]
    pub fn new(
        webhook_secret: Option<SecretString>,
        webhook_store: Arc<dyn WebhookDeliveryStore>,
        rule_store: Arc<dyn IntakeRuleStore>,
        forge: Option<Arc<dyn ForgeConnectApi>>,
        forge_issues: Option<Arc<dyn ForgeIssueApi>>,
        limiter: WebhookTriggerRateLimiter,
        clock: Arc<dyn Clock>,
    ) -> Self {
        Self {
            webhook_secret,
            webhook_store,
            rule_store,
            forge,
            forge_issues,
            limiter,
            clock,
        }
    }

    /// Processes a signed GitHub webhook delivery end to end.
    pub async fn handle(
        &self,
        input: GithubWebhookInput<'_>,
    ) -> Result<WebhookAckResponse, ApiError> {
        let secret = self.webhook_secret.as_ref().ok_or_else(|| {
            ApiError::unauthorized("GitHub webhook secret is not configured on this server")
        })?;
        if !verify_hmac_sha256_hex(
            secret.expose_secret().as_bytes(),
            input.raw_body,
            input.signature_256,
            "sha256=",
        ) {
            return Err(ApiError::unauthorized("invalid GitHub webhook signature"));
        }

        let (delivery_id, event) = validate_github_headers(input.delivery_id, input.event)
            .ok_or_else(|| {
                ApiError::bad_request(
                    "missing or malformed X-GitHub-Delivery / X-GitHub-Event header",
                )
            })?;

        if event == "ping" {
            return Ok(WebhookAckResponse::simple(WebhookOutcomeDto::Pong));
        }

        let payload: GithubWebhookPayload = serde_json::from_slice(input.raw_body)
            .map_err(|_| ApiError::bad_request("malformed GitHub webhook JSON payload"))?;

        let now = self.clock.now();
        let installation_id = payload.installation.as_ref().map_or(0, |i| i.id);
        let meta = DeliveryMeta {
            source_scope: format!("github:{installation_id}"),
            delivery_id: delivery_id.to_owned(),
            body_sha256: body_sha256_hex(input.raw_body),
            event_type: event.to_owned(),
        };

        let Some(sender) = payload.sender.as_ref() else {
            return self
                .record_ignored(&meta.record(WebhookOutcome::RejectedInvalid, None), now)
                .await;
        };
        if sender.kind.eq_ignore_ascii_case("bot") || sender.login.ends_with("[bot]") {
            return self
                .record_ignored(&meta.record(WebhookOutcome::IgnoredBot, None), now)
                .await;
        }

        let (Some(inst), Some(repo_ref)) = (&payload.installation, &payload.repository) else {
            return self
                .record_ignored(&meta.record(WebhookOutcome::IgnoredUnregistered, None), now)
                .await;
        };
        let Some(target) = self
            .webhook_store
            .find_repository_by_forge_ids(inst.id, repo_ref.id)
            .await?
        else {
            return self
                .record_ignored(&meta.record(WebhookOutcome::IgnoredUnregistered, None), now)
                .await;
        };

        if !target.host.eq_ignore_ascii_case("github.com") {
            return self
                .record_ignored(
                    &meta.record(
                        WebhookOutcome::IgnoredUnsupportedHost,
                        Some(target.tenant_id),
                    ),
                    now,
                )
                .await;
        }

        match event {
            "issues" => {
                self.handle_issues_event(
                    &payload,
                    sender,
                    &target,
                    repo_ref.default_branch.as_deref(),
                    &meta,
                    now,
                )
                .await
            }
            "issue_comment" => {
                self.handle_comment_event(
                    &payload,
                    sender,
                    &target,
                    repo_ref.default_branch.as_deref(),
                    &meta,
                    now,
                )
                .await
            }
            _ => {
                self.record_ignored(
                    &meta.record(WebhookOutcome::IgnoredUnsupported, Some(target.tenant_id)),
                    now,
                )
                .await
            }
        }
    }

    async fn authorize_sender(
        &self,
        target: &WebhookRepoTarget,
        sender: &GithubUserRef,
    ) -> Result<Option<AuthContext>, ApiError> {
        let Some(auth) = self
            .webhook_store
            .resolve_github_sender_auth(target.tenant_id, sender.id)
            .await?
        else {
            return Ok(None);
        };
        if !target.run_access.permits(&auth) {
            return Ok(None);
        }
        // "Could not check" is not "not authorized": a missing or failing
        // live check must surface as 503 (before any delivery is recorded)
        // so the operator can redeliver manually, never as
        // `ignored_unauthorized` (#247, #458).
        let Some(issues_api) = &self.forge_issues else {
            warn!(
                "rejecting GitHub webhook trigger: ForgeIssueApi unavailable for live write check"
            );
            return Err(ApiError::service_unavailable(
                "GitHub write-permission check unavailable: ForgeIssueApi not configured",
            ));
        };
        match issues_api
            .sender_has_repo_write_access(&target.grant(), &sender.login)
            .await
        {
            Ok(true) => Ok(Some(auth)),
            Ok(false) => Ok(None),
            Err(err) => {
                warn!(error = %err, "live GitHub collaborator permission check failed; failing closed");
                Err(ApiError::service_unavailable(format!(
                    "GitHub write-permission check failed: {err}"
                )))
            }
        }
    }

    async fn record_ignored(
        &self,
        record: &WebhookDeliveryRecord,
        now: DateTime<Utc>,
    ) -> Result<WebhookAckResponse, ApiError> {
        let outcome = self
            .webhook_store
            .record_webhook_and_enqueue(record, None, now)
            .await?;
        map_ingest_outcome(&outcome)
    }
}
