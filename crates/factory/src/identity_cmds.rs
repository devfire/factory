//! `factory user`, `factory password` and `factory tenant members`, `audit`
//! and `revoke-sessions`.

use anyhow::{Context, Result};
use clap::{Subcommand, ValueEnum};
use factory_api::client::FactoryClient;
use factory_api::dto::{AddTenantMemberRequest, IdentityProviderDto, TenantRoleDto};
use uuid::Uuid;

use crate::api_args::ApiClientArgs;
use crate::cmd_support::{build_client, print_json};
use crate::secret_input::{read_new_password, read_password};
use crate::terminal::print_untrusted;

#[derive(Debug, Subcommand)]
pub(crate) enum UserCommand {
    /// List local accounts.
    List,
    /// Create an account; the password is prompted for or read from stdin.
    Create { username: String },
    /// Set another account's password and sign it out everywhere.
    ResetPassword { username: String },
    /// Block sign-in and end every session; memberships are kept.
    Disable { username: String },
    /// Allow a disabled account to sign in again.
    Enable { username: String },
}

#[derive(Debug, Clone, Copy, ValueEnum)]
pub(crate) enum RoleArg {
    Owner,
    Admin,
    Member,
}

impl From<RoleArg> for TenantRoleDto {
    fn from(role: RoleArg) -> Self {
        match role {
            RoleArg::Owner => Self::Owner,
            RoleArg::Admin => Self::Admin,
            RoleArg::Member => Self::Member,
        }
    }
}

#[derive(Debug, Clone, Copy, ValueEnum)]
pub(crate) enum ProviderArg {
    Github,
    Gitlab,
    Local,
}

impl From<ProviderArg> for IdentityProviderDto {
    fn from(provider: ProviderArg) -> Self {
        match provider {
            ProviderArg::Github => Self::Github,
            ProviderArg::Gitlab => Self::Gitlab,
            ProviderArg::Local => Self::Local,
        }
    }
}

#[derive(Debug, Subcommand)]
pub(crate) enum MemberCommand {
    /// List members and their roles.
    List,
    /// Grant an existing account a role; the grant outlives later logins.
    Add {
        /// Local username, or the provider's numeric user id.
        subject: String,
        #[arg(long, value_enum, default_value = "local")]
        provider: ProviderArg,
        #[arg(long, value_enum, default_value = "member")]
        role: RoleArg,
    },
    /// Change a member's role.
    SetRole {
        user_id: Uuid,
        #[arg(value_enum)]
        role: RoleArg,
    },
    /// Remove a member; later logins do not add them back.
    Remove { user_id: Uuid },
}

async fn active_tenant(client: &FactoryClient) -> Result<Uuid> {
    Ok(client
        .me()
        .await
        .context("failed to read the active tenant")?
        .tenant_id)
}

pub(crate) async fn cmd_members(api: &ApiClientArgs, command: MemberCommand) -> Result<()> {
    let client = build_client(api)?;
    let tenant = active_tenant(&client).await?;
    match command {
        MemberCommand::List => print_json(&client.list_members(tenant).await?),
        MemberCommand::Add {
            subject,
            provider,
            role,
        } => {
            let request = AddTenantMemberRequest {
                provider: provider.into(),
                subject,
                role: role.into(),
            };
            print_json(&client.add_member(tenant, &request).await?)
        }
        MemberCommand::SetRole { user_id, role } => {
            print_json(&client.update_member(tenant, user_id, role.into()).await?)
        }
        MemberCommand::Remove { user_id } => {
            print_json(&client.remove_member(tenant, user_id).await?)
        }
    }
}

pub(crate) async fn cmd_audit(
    api: &ApiClientArgs,
    limit: Option<u32>,
    cursor: Option<&str>,
) -> Result<()> {
    let client = build_client(api)?;
    let tenant = active_tenant(&client).await?;
    print_json(&client.list_membership_audit(tenant, limit, cursor).await?)
}

pub(crate) async fn cmd_revoke_sessions(api: &ApiClientArgs, user_id: Uuid) -> Result<()> {
    let client = build_client(api)?;
    let tenant = active_tenant(&client).await?;
    print_json(&client.revoke_user_sessions(tenant, user_id).await?)
}

pub(crate) async fn cmd_user(api: &ApiClientArgs, command: UserCommand) -> Result<()> {
    let client = build_client(api)?;
    match command {
        UserCommand::List => print_json(&client.list_local_users().await?),
        UserCommand::Create { username } => {
            let password = read_new_password()?;
            print_json(&client.create_local_user(&username, &password).await?)
        }
        UserCommand::ResetPassword { username } => {
            let password = read_new_password()?;
            client.reset_local_password(&username, &password).await?;
            print_untrusted("Password reset; the account is signed out everywhere.\n")?;
            Ok(())
        }
        UserCommand::Disable { username } => {
            print_json(&client.set_local_user_disabled(&username, true).await?)
        }
        UserCommand::Enable { username } => {
            print_json(&client.set_local_user_disabled(&username, false).await?)
        }
    }
}

pub(crate) async fn cmd_password(api: &ApiClientArgs) -> Result<()> {
    let client = build_client(api)?;
    let current = read_password("Current password: ")?;
    let new = read_new_password()?;
    client
        .change_password(&current, &new)
        .await
        .context("password change failed")?;
    crate::credentials::clear(&api.resolved_api_url())
        .context("failed to remove stored CLI credentials")?;
    print_untrusted("Password changed; all sessions ended. Run `factory login --local` again.\n")?;
    Ok(())
}
