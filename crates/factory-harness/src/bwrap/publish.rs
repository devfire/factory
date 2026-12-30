//! Host-side publication: push, then open the change request, with a
//! single-repository write token that exists only for this step.

use super::git_trace::GitSpan;
use super::launch_err;
use super::repo_token::with_repository_token;
use crate::forge::GitAuth;
use crate::git::{self, RemoteGuard};
use factory_core::error::HarnessError;
use factory_core::forge::{
    CommitAuthor, ForgeError, ForgeTaskApi, TokenScope, attribution_trailer,
};
use factory_core::model::{HarnessRequest, PublishedRevision, WorkspaceMode};
use factory_core::trace::{GitOperation, TraceSink};
use std::path::Path;
use std::sync::Arc;
use tokio::time::Instant;
use tokio_util::sync::CancellationToken;

pub(super) fn forge_err(action: &str, err: &ForgeError) -> HarnessError {
    launch_err(format!("{action}: {err}"), err.is_transient())
}

/// Bounded in-place retry for repeatable forge API calls (#296): a single
/// transient 502/429 must not fail a `git_publish` step that has not
/// pushed anything yet. Only transient errors are retried; the backoff
/// is fixed and short, so the step deadline still bounds the total wait.
pub(super) async fn retry_forge<T, F, Fut>(mut op: F) -> Result<T, ForgeError>
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = Result<T, ForgeError>>,
{
    const MAX_ATTEMPTS: u32 = 3;
    const BACKOFF: &[std::time::Duration] = &[
        std::time::Duration::from_millis(50),
        std::time::Duration::from_millis(100),
    ];
    let mut attempt = 0;
    loop {
        match op().await {
            Ok(value) => return Ok(value),
            Err(err) if err.is_transient() && attempt + 1 < MAX_ATTEMPTS => {
                let backoff = BACKOFF
                    .get(usize::try_from(attempt).unwrap_or(0))
                    .copied()
                    .unwrap_or(std::time::Duration::from_millis(100));
                tokio::time::sleep(backoff).await;
                attempt += 1;
            }
            Err(err) => return Err(err),
        }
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
    pub(super) forge: Option<&'a Arc<dyn ForgeTaskApi>>,
    pub(super) remote_guard: &'a RemoteGuard,
    pub(super) trace: &'a TraceSink,
}

impl Publication<'_> {
    /// Races the publication against `cancel` and `deadline`.
    pub(super) async fn run(
        &self,
        deadline: Instant,
        cancel: &CancellationToken,
    ) -> Result<Published, HarnessError> {
        let push_requested = matches!(self.req.workspace_mode, WorkspaceMode::WritableWorktree)
            && self.req.publish_revision_ref.is_some();
        if !push_requested && self.req.change_request.is_none() {
            return Ok(Published::default());
        }
        if self.req.change_request.is_some() && self.req.repository.is_none() {
            return Err(launch_err(
                "opening a pull request requires a run on a connected repository",
                false,
            ));
        }
        let scope = if self.req.change_request.is_some() {
            TokenScope::ChangeRequest
        } else {
            TokenScope::Push
        };
        with_repository_token(
            self.forge,
            self.req.repository.as_ref(),
            scope,
            deadline,
            cancel,
            |auth| async move { self.publish(auth.as_ref(), push_requested).await },
        )
        .await
    }

    async fn publish(&self, auth: Option<&GitAuth>, push: bool) -> Result<Published, HarnessError> {
        let req = self.req;
        let trailer = attribution_trailer(&req.requested_by, req.run_id);
        let mut published = Published::default();
        if let Some(target_ref) = req.publish_revision_ref.as_ref().filter(|_| push) {
            let author = match (self.forge, &req.repository) {
                (Some(forge), Some(_)) => {
                    retry_forge(|| forge.commit_author(auth.map(GitAuth::forge_token)))
                        .await
                        .map_err(|e| forge_err("cannot resolve the App's bot user", &e))?
                }
                _ => CommitAuthor::default(),
            };
            let message = format!(
                "factory: run {} task {}\n\n{trailer}",
                req.run_id, req.task_id
            );
            let span = GitSpan::start(self.trace, GitOperation::Push);
            // From here on a push may happen: mark failures as
            // side-effect-started so the worker does not blindly retry (#296).
            let commit = git::publish_revision(
                self.workspace_dir,
                &req.repo_url,
                target_ref,
                &message,
                &author,
                auth,
                self.remote_guard,
                req.change_request.is_some(),
            )
            .await
            .map_err(HarnessError::with_side_effect_started);
            let commit = span.finish(commit)?;
            published.revision = Some(PublishedRevision {
                revision_ref: target_ref.clone(),
                commit,
            });
        }
        if let (Some(input), Some(grant), Some(forge), Some(auth)) =
            (&req.change_request, &req.repository, self.forge, auth)
        {
            let pr_trailer = match req
                .work_origin
                .as_ref()
                .and_then(factory_core::forge::change_request_link_trailer)
            {
                Some(link) if !input.body().contains(&link) => format!("{link}\n\n{trailer}"),
                _ => trailer.clone(),
            };
            let span = GitSpan::start(self.trace, GitOperation::ChangeRequest);
            let created = retry_forge(|| {
                forge.create_change_request(auth.forge_token(), grant, input, &pr_trailer)
            })
            .await;
            let created = span.finish(created).map_err(|e| {
                forge_err("pull request creation failed", &e).with_side_effect_started()
            })?;
            published.change_request_url = Some(created.url);
        }
        Ok(published)
    }
}
