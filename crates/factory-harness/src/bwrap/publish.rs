//! Host-side publication: push, then open the change request, with a
//! single-repository write token that exists only for this step.

use super::launch_err;
use crate::forge::GitAuth;
use crate::git::{self, RemoteGuard};
use factory_core::error::HarnessError;
use factory_core::forge::{
    CommitAuthor, ForgeError, ForgeTaskApi, TokenScope, attribution_trailer,
};
use factory_core::model::{CostUsd, HarnessRequest, PublishedRevision, WorkspaceMode};
use std::path::Path;

fn forge_err(action: &str, err: &ForgeError) -> HarnessError {
    launch_err(format!("{action}: {err}"), err.is_transient())
}

/// Auth for the run's connected repository, or `None` for a bare-URL run,
/// which never gets a forge credential.
pub(super) async fn mint_auth(
    forge: Option<&dyn ForgeTaskApi>,
    req: &HarnessRequest,
    scope: TokenScope,
) -> Result<Option<GitAuth>, HarnessError> {
    let Some(grant) = &req.repository else {
        return Ok(None);
    };
    let Some(forge) = forge else {
        return Err(launch_err(
            "run targets a connected repository but this worker has no GitHub App configured",
            false,
        ));
    };
    let token = forge
        .mint_token(grant, scope)
        .await
        .map_err(|e| forge_err("cannot mint a repository token", &e))?;
    Ok(Some(GitAuth::installation(&grant.host, token)))
}

pub(super) async fn revoke_auth(forge: Option<&dyn ForgeTaskApi>, auth: Option<GitAuth>) {
    if let (Some(forge), Some(auth)) = (forge, auth) {
        forge.revoke_token(auth.forge_token()).await;
    }
}

#[derive(Default)]
pub(super) struct Published {
    pub(super) revision: Option<PublishedRevision>,
    pub(super) change_request_url: Option<String>,
}

/// What a successful task publishes.
pub(super) struct Publication<'a> {
    pub(super) req: &'a HarnessRequest,
    pub(super) workspace_dir: &'a Path,
    pub(super) forge: Option<&'a dyn ForgeTaskApi>,
    pub(super) remote_guard: &'a RemoteGuard,
}

impl Publication<'_> {
    pub(super) async fn run(self, proxy_cost: Option<CostUsd>) -> Result<Published, HarnessError> {
        let push_requested = matches!(self.req.workspace_mode, WorkspaceMode::WritableWorktree)
            && self.req.publish_revision_ref.is_some();
        if !push_requested && self.req.change_request.is_none() {
            return Ok(Published::default());
        }
        if self.req.change_request.is_some() && self.req.repository.is_none() {
            return Err(launch_err(
                "opening a pull request requires a run on a connected repository",
                false,
            )
            .with_observed_cost(proxy_cost));
        }
        let scope = if self.req.change_request.is_some() {
            TokenScope::ChangeRequest
        } else {
            TokenScope::Push
        };
        let auth = mint_auth(self.forge, self.req, scope)
            .await
            .map_err(|e| e.with_observed_cost(proxy_cost))?;
        let published = self.publish(auth.as_ref(), push_requested).await;
        revoke_auth(self.forge, auth).await;
        published.map_err(|e| e.with_observed_cost(proxy_cost))
    }

    async fn publish(&self, auth: Option<&GitAuth>, push: bool) -> Result<Published, HarnessError> {
        let req = self.req;
        let trailer = attribution_trailer(&req.requested_by, req.run_id);
        let mut published = Published::default();
        if let Some(target_ref) = req.publish_revision_ref.as_ref().filter(|_| push) {
            let author = match (self.forge, &req.repository) {
                (Some(forge), Some(_)) => forge
                    .commit_author()
                    .await
                    .map_err(|e| forge_err("cannot resolve the App's bot user", &e))?,
                _ => CommitAuthor::default(),
            };
            let message = format!(
                "factory: run {} task {}\n\n{trailer}",
                req.run_id, req.task_id
            );
            let commit = git::publish_revision(
                self.workspace_dir,
                &req.repo_url,
                target_ref,
                &message,
                &author,
                auth,
                self.remote_guard,
            )
            .await?;
            published.revision = Some(PublishedRevision {
                revision_ref: target_ref.clone(),
                commit,
            });
        }
        if let (Some(input), Some(grant), Some(forge), Some(auth)) =
            (&req.change_request, &req.repository, self.forge, auth)
        {
            let created = forge
                .create_change_request(auth.forge_token(), grant, input, &trailer)
                .await
                .map_err(|e| forge_err("pull request creation failed", &e))?;
            published.change_request_url = Some(created.url);
        }
        Ok(published)
    }
}
