//! Local login, membership and local-account client methods.

use factory_core::local_auth::normalize_username;
use reqwest::Method;
use secrecy::{ExposeSecret, SecretString};
use uuid::Uuid;

use crate::client::{ClientError, FactoryClient};
use crate::dto::{
    AddTenantMemberRequest, ChangePasswordRequest, CreateLocalUserRequest, DeviceTokenResponse,
    LocalTokenRequest, LocalUserListResponse, LocalUserResponse, MembershipAuditListResponse,
    RemoveTenantMemberResponse, RevokeSessionsResponse, SetLocalPasswordRequest,
    TenantMemberListResponse, TenantMemberResponse, TenantRoleDto, UpdateTenantMemberRequest,
};

/// The path of a local account; only a valid username may enter a URL.
fn local_user_path(username: &str, action: &str) -> Result<String, ClientError> {
    let name = normalize_username(username)
        .ok_or_else(|| ClientError::InvalidUrl("invalid local username".to_owned()))?;
    Ok(format!("v1/local-users/{name}/{action}"))
}

impl FactoryClient {
    /// Exchanges a local username and password for a CLI session token via
    /// `POST /auth/local/token`. Never retried.
    ///
    /// # Errors
    ///
    /// As for [`Self::create_run`].
    pub async fn local_token(
        &self,
        username: &str,
        password: &SecretString,
    ) -> Result<SecretString, ClientError> {
        let request = LocalTokenRequest {
            username: username.to_owned(),
            password: password.expose_secret().to_owned(),
        };
        let response: DeviceTokenResponse =
            self.post_json("auth/local/token", None, &request).await?;
        Ok(SecretString::from(response.access_token))
    }

    /// Changes the caller's password, ending all of its sessions.
    ///
    /// # Errors
    ///
    /// As for [`Self::create_run`].
    pub async fn change_password(
        &self,
        current: &SecretString,
        new: &SecretString,
    ) -> Result<(), ClientError> {
        let request = ChangePasswordRequest {
            current_password: current.expose_secret().to_owned(),
            new_password: new.expose_secret().to_owned(),
        };
        self.request_empty(Method::PUT, "v1/me/password", None, Some(&request))
            .await
    }

    /// Lists the members of a tenant.
    ///
    /// # Errors
    ///
    /// As for [`Self::create_run`].
    pub async fn list_members(
        &self,
        tenant_id: Uuid,
    ) -> Result<TenantMemberListResponse, ClientError> {
        self.get_json(&format!("v1/tenants/{tenant_id}/memberships"))
            .await
    }

    /// Adds an existing account to a tenant.
    ///
    /// # Errors
    ///
    /// As for [`Self::create_run`].
    pub async fn add_member(
        &self,
        tenant_id: Uuid,
        request: &AddTenantMemberRequest,
    ) -> Result<TenantMemberResponse, ClientError> {
        let path = format!("v1/tenants/{tenant_id}/memberships");
        self.post_json(&path, None, request).await
    }

    /// Changes a member's role.
    ///
    /// # Errors
    ///
    /// As for [`Self::create_run`].
    pub async fn update_member(
        &self,
        tenant_id: Uuid,
        user_id: Uuid,
        role: TenantRoleDto,
    ) -> Result<TenantMemberResponse, ClientError> {
        let path = format!("v1/tenants/{tenant_id}/memberships/{user_id}");
        let request = UpdateTenantMemberRequest { role };
        self.request_json(Method::PATCH, &path, None, Some(&request))
            .await
    }

    /// Removes a member from a tenant.
    ///
    /// # Errors
    ///
    /// As for [`Self::create_run`].
    pub async fn remove_member(
        &self,
        tenant_id: Uuid,
        user_id: Uuid,
    ) -> Result<RemoveTenantMemberResponse, ClientError> {
        let path = format!("v1/tenants/{tenant_id}/memberships/{user_id}");
        self.request_json::<(), _>(Method::DELETE, &path, None, None)
            .await
    }

    /// Signs a member out of every session via
    /// `POST /v1/tenants/{tenant_id}/memberships/{user_id}/revoke-sessions`.
    ///
    /// # Errors
    ///
    /// As for [`Self::create_run`].
    pub async fn revoke_user_sessions(
        &self,
        tenant_id: Uuid,
        user_id: Uuid,
    ) -> Result<RevokeSessionsResponse, ClientError> {
        let path = format!("v1/tenants/{tenant_id}/memberships/{user_id}/revoke-sessions");
        self.request_json::<(), _>(Method::POST, &path, None, None)
            .await
    }

    /// Lists a tenant's newest membership audit events.
    ///
    /// # Errors
    ///
    /// As for [`Self::create_run`].
    pub async fn list_membership_audit(
        &self,
        tenant_id: Uuid,
        limit: Option<u32>,
        cursor: Option<&str>,
    ) -> Result<MembershipAuditListResponse, ClientError> {
        let mut url = self.join_url(&format!("v1/tenants/{tenant_id}/membership-audit"))?;
        {
            let mut pairs = url.query_pairs_mut();
            if let Some(limit) = limit {
                pairs.append_pair("limit", &limit.to_string());
            }
            if let Some(cursor) = cursor {
                pairs.append_pair("cursor", cursor);
            }
        }
        self.get_json_url(&url).await
    }

    /// Lists local accounts.
    ///
    /// # Errors
    ///
    /// As for [`Self::create_run`].
    pub async fn list_local_users(&self) -> Result<LocalUserListResponse, ClientError> {
        self.get_json("v1/local-users").await
    }

    /// Creates a local account.
    ///
    /// # Errors
    ///
    /// As for [`Self::create_run`].
    pub async fn create_local_user(
        &self,
        username: &str,
        password: &SecretString,
    ) -> Result<LocalUserResponse, ClientError> {
        let request = CreateLocalUserRequest {
            username: username.to_owned(),
            password: password.expose_secret().to_owned(),
        };
        self.post_json("v1/local-users", None, &request).await
    }

    /// Resets another local account's password.
    ///
    /// # Errors
    ///
    /// As for [`Self::create_run`], plus [`ClientError::InvalidUrl`] for an
    /// invalid username.
    pub async fn reset_local_password(
        &self,
        username: &str,
        password: &SecretString,
    ) -> Result<(), ClientError> {
        let request = SetLocalPasswordRequest {
            password: password.expose_secret().to_owned(),
        };
        let path = local_user_path(username, "password")?;
        self.request_empty(Method::PUT, &path, None, Some(&request))
            .await
    }

    /// Disables or re-enables a local account.
    ///
    /// # Errors
    ///
    /// As for [`Self::reset_local_password`].
    pub async fn set_local_user_disabled(
        &self,
        username: &str,
        disabled: bool,
    ) -> Result<LocalUserResponse, ClientError> {
        let action = if disabled { "disable" } else { "enable" };
        let path = local_user_path(username, action)?;
        self.request_json::<(), _>(Method::POST, &path, None, None)
            .await
    }
}
