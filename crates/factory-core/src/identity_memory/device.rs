//! OAuth device-code flow state transitions for [`super::InMemoryIdentityStore`].

use chrono::{DateTime, Duration, Utc};
use uuid::Uuid;

use super::state::{DeviceRec, Inner, SessionRec, backend};
use crate::error::IdentityStoreError;
use crate::identity::{DeviceCodeInfo, DevicePoll, NewDeviceCode, NewSession};
use crate::ids::Sha256Hex;

impl Inner {
    pub(super) fn create_device_code(
        &mut self,
        code: &NewDeviceCode,
    ) -> Result<(), IdentityStoreError> {
        if self
            .device_codes
            .values()
            .any(|d| d.user_code == code.user_code)
        {
            return Err(backend("device user_code conflict").into());
        }
        self.device_codes.insert(
            code.device_code_sha256.as_str().to_owned(),
            DeviceRec {
                user_code: code.user_code.clone(),
                expires_at: code.expires_at,
                interval_secs: code.interval_secs,
                next_poll_at: code.next_poll_at,
                authorized_at: None,
                consumed_at: None,
                user_id: None,
                tenant_id: None,
                approver_session_expires_at: None,
            },
        );
        Ok(())
    }

    pub(super) fn get_device_code_by_user_code(&self, user_code: &str) -> Option<DeviceCodeInfo> {
        self.device_codes
            .values()
            .find(|d| d.user_code == user_code)
            .map(|d| DeviceCodeInfo {
                user_code: d.user_code.clone(),
                expires_at: d.expires_at,
                authorized_at: d.authorized_at,
                consumed_at: d.consumed_at,
                user_id: d.user_id,
                tenant_id: d.tenant_id,
                approver_session_expires_at: d.approver_session_expires_at,
            })
    }

    pub(super) fn authorize_device_code(
        &mut self,
        user_code: &str,
        user_id: Uuid,
        tenant_id: Uuid,
        approver_session_expires_at: DateTime<Utc>,
        now: DateTime<Utc>,
    ) -> bool {
        match self
            .device_codes
            .values_mut()
            .find(|d| d.user_code == user_code)
        {
            Some(rec)
                if rec.consumed_at.is_none()
                    && rec.authorized_at.is_none()
                    && rec.expires_at > now =>
            {
                rec.authorized_at = Some(now);
                rec.user_id = Some(user_id);
                rec.tenant_id = Some(tenant_id);
                rec.approver_session_expires_at = Some(approver_session_expires_at);
                true
            }
            _ => false,
        }
    }

    pub(super) fn poll_device_code(
        &mut self,
        device_code_sha256: &Sha256Hex,
        new_session: &NewSession,
        now: DateTime<Utc>,
    ) -> DevicePoll {
        let key = device_code_sha256.as_str().to_owned();
        // Validate an authorized approval (complete ids + current
        // membership) before taking the mutable borrow below.
        if let Some(peek) = self.device_codes.get(&key)
            && peek.authorized_at.is_some()
            && peek.consumed_at.is_none()
            && peek.expires_at > now
        {
            let (Some(uid), Some(tid)) = (peek.user_id, peek.tenant_id) else {
                return DevicePoll::Denied;
            };
            if !self.memberships.contains_key(&(tid, uid)) || self.is_disabled(uid) {
                return DevicePoll::Denied;
            }
            // The approval is only as fresh as the session that signed it.
            if let Some(cap) = peek.approver_session_expires_at
                && cap <= now
            {
                return DevicePoll::Denied;
            }
        }
        let Some(rec) = self.device_codes.get_mut(&key) else {
            return DevicePoll::Unknown;
        };
        if rec.consumed_at.is_some() {
            return DevicePoll::Consumed;
        }
        if rec.expires_at <= now {
            return DevicePoll::Expired;
        }
        if rec.authorized_at.is_some() {
            // Validated above: authorized implies Some ids + membership
            // and a live approving-session cap.
            let (uid, tid) = (rec.user_id, rec.tenant_id);
            let (Some(uid), Some(tid)) = (uid, tid) else {
                return DevicePoll::Denied;
            };
            let expires_at = match rec.approver_session_expires_at {
                Some(cap) => new_session.expires_at.min(cap),
                None => new_session.expires_at,
            };
            rec.consumed_at = Some(now);
            self.sessions.insert(
                new_session.token_sha256.as_str().to_owned(),
                SessionRec {
                    user_id: uid,
                    tenant_id: tid,
                    kind: new_session.kind,
                    expires_at,
                    revoked_at: None,
                    created_at: new_session.created_at,
                },
            );
            return DevicePoll::Authorized { expires_at };
        }
        if now < rec.next_poll_at {
            rec.interval_secs = (rec.interval_secs * 2).min(60);
            rec.next_poll_at = now + Duration::seconds(rec.interval_secs);
            let interval = rec.interval_secs;
            return DevicePoll::SlowDown {
                interval_secs: interval,
            };
        }
        rec.next_poll_at = now + Duration::seconds(rec.interval_secs);
        DevicePoll::Pending
    }
}
