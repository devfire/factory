//! Constant-time webhook signature verification (`ring::hmac::verify`) and
//! bounded per-sender trigger rate limiting (issue #146 Phase 2).

use std::collections::{HashMap, VecDeque};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use ring::hmac;
use sha2::{Digest, Sha256};
use uuid::Uuid;

/// Maximum webhook body size accepted before JSON parsing (1 MiB).
pub const MAX_WEBHOOK_BODY_BYTES: usize = 1024 * 1024;
/// Handler timeout for inbound webhook routes (under GitHub's ~10s limit).
pub const WEBHOOK_REQUEST_TIMEOUT: Duration = Duration::from_secs(8);
/// Dedicated concurrent in-flight webhook bulkhead capacity.
pub const WEBHOOK_MAX_CONCURRENCY: usize = 32;
/// Maximum trigger actions allowed per `(tenant_id, sender)` per minute.
pub const WEBHOOK_TRIGGERS_PER_MINUTE: usize = 20;
const WINDOW: Duration = Duration::from_secs(60);
const MAX_BUCKETS: usize = 10_000;

/// Computes lowercase hex SHA-256 of raw webhook body bytes.
#[must_use]
pub fn body_sha256_hex(body: &[u8]) -> String {
    hex::encode(Sha256::digest(body))
}

/// Verifies a hex-encoded HMAC-SHA256 signature header (e.g. `sha256=<hex>`)
/// against `body` using constant-time verification (`ring::hmac::verify`).
#[must_use]
pub fn verify_hmac_sha256_hex(
    secret: &[u8],
    body: &[u8],
    header_value: &str,
    prefix: &str,
) -> bool {
    if secret.is_empty() {
        return false;
    }
    let Some(hex_sig) = header_value.trim().strip_prefix(prefix) else {
        return false;
    };
    let Ok(sig_bytes) = hex::decode(hex_sig.trim()) else {
        return false;
    };
    let key = hmac::Key::new(hmac::HMAC_SHA256, secret);
    hmac::verify(&key, body, &sig_bytes).is_ok()
}

/// Verifies a base64-encoded HMAC-SHA256 signature header (used by Jira/external
/// connectors in Phase 5).
#[must_use]
pub fn verify_hmac_sha256_base64(secret: &[u8], body: &[u8], header_value: &str) -> bool {
    use base64::Engine as _;
    if secret.is_empty() {
        return false;
    }
    let Ok(sig_bytes) = base64::engine::general_purpose::STANDARD.decode(header_value.trim())
    else {
        return false;
    };
    let key = hmac::Key::new(hmac::HMAC_SHA256, secret);
    hmac::verify(&key, body, &sig_bytes).is_ok()
}

type RateLimitBuckets = HashMap<(Uuid, String), VecDeque<Instant>>;

/// Bounded in-memory sliding-window trigger rate limiter keyed by
/// `(tenant_id, sender_key)`.
#[derive(Debug, Clone)]
pub struct WebhookTriggerRateLimiter {
    limit: usize,
    buckets: Arc<Mutex<RateLimitBuckets>>,
}

impl Default for WebhookTriggerRateLimiter {
    fn default() -> Self {
        Self::new(WEBHOOK_TRIGGERS_PER_MINUTE)
    }
}

impl WebhookTriggerRateLimiter {
    #[must_use]
    pub fn new(limit: usize) -> Self {
        Self {
            limit: limit.max(1),
            buckets: Arc::new(Mutex::new(HashMap::new())),
        }
    }

    /// Returns `true` if the trigger is within budget, `false` if rate-limited.
    #[must_use]
    pub fn allow(&self, tenant_id: Uuid, sender_key: &str) -> bool {
        let now = Instant::now();
        let cutoff = now.checked_sub(WINDOW).unwrap_or(now);
        let mut guard = self
            .buckets
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if guard.len() >= MAX_BUCKETS {
            guard.retain(|_, times| {
                while times.front().is_some_and(|t| *t <= cutoff) {
                    times.pop_front();
                }
                !times.is_empty()
            });
            if guard.len() >= MAX_BUCKETS {
                // Hard cap under DoS: fail closed for unseen buckets.
                return false;
            }
        }
        let key = (tenant_id, sender_key.to_owned());
        let times = guard.entry(key).or_default();
        while times.front().is_some_and(|t| *t <= cutoff) {
            times.pop_front();
        }
        if times.len() >= self.limit {
            return false;
        }
        times.push_back(now);
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hmac_hex_verifies_valid_and_rejects_tampered() {
        let secret = b"top-secret-webhook-key";
        let body = br#"{"action":"labeled"}"#;
        let key = hmac::Key::new(hmac::HMAC_SHA256, secret);
        let tag = hmac::sign(&key, body);
        let header = format!("sha256={}", hex::encode(tag.as_ref()));
        assert!(verify_hmac_sha256_hex(secret, body, &header, "sha256="));
        assert!(!verify_hmac_sha256_hex(
            secret,
            br#"{"action":"closed"}"#,
            &header,
            "sha256="
        ));
        assert!(!verify_hmac_sha256_hex(b"", body, &header, "sha256="));
        assert!(!verify_hmac_sha256_hex(
            secret,
            body,
            "sha1=deadbeef",
            "sha256="
        ));
    }

    #[test]
    fn rate_limiter_enforces_per_sender_budget() {
        let limiter = WebhookTriggerRateLimiter::new(2);
        let tenant = Uuid::new_v4();
        assert!(limiter.allow(tenant, "42"));
        assert!(limiter.allow(tenant, "42"));
        assert!(!limiter.allow(tenant, "42"));
        assert!(limiter.allow(tenant, "99"));
    }
}
