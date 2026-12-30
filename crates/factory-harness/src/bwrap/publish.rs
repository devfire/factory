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
use std::sync::atomic::{AtomicBool, Ordering};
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

#[derive(Debug, Default)]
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
        let side_effect_started = AtomicBool::new(false);
        let flag = &side_effect_started;
        with_repository_token(
            self.forge,
            self.req.repository.as_ref(),
            scope,
            deadline,
            cancel,
            flag,
            |auth| async move { self.publish(auth.as_ref(), push_requested, flag).await },
        )
        .await
    }

    async fn publish(
        &self,
        auth: Option<&GitAuth>,
        push: bool,
        side_effect_started: &AtomicBool,
    ) -> Result<Published, HarnessError> {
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
            // `publish_revision_tracked` sets `side_effect_started` right before
            // the first push attempt and clears it if `ls-remote` confirms the
            // remote was unchanged (#430).
            let commit = git::publish_revision_tracked(
                self.workspace_dir,
                &req.repo_url,
                target_ref,
                &message,
                &author,
                auth,
                self.remote_guard,
                req.change_request.is_some().then_some(&req.base_commit),
                side_effect_started,
            )
            .await;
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
            side_effect_started.store(true, Ordering::SeqCst);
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::git::CheckoutPolicy;
    use factory_core::forge::ChangeRequestInput;
    use factory_core::ids::{CommitSha, ExternalExecutionId, RunId, TaskId};
    use factory_core::model::{HarnessCommand, NetworkAccess};

    fn sh_git(dir: &Path, args: &[&str]) -> String {
        let out = std::process::Command::new("git")
            .current_dir(dir)
            .args(args)
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "{args:?}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8_lossy(&out.stdout).into_owned()
    }

    fn make_publish_request(
        repo_url: &str,
        base_commit: CommitSha,
        input_commit: CommitSha,
        target_ref: String,
    ) -> HarnessRequest {
        let run_id = RunId::new();
        HarnessRequest {
            run_id,
            task_id: TaskId::new(),
            tenant_id: uuid::Uuid::nil(),
            external_id: ExternalExecutionId::parse("publish-pr").unwrap(),
            repo_url: repo_url.to_owned(),
            repository: None,
            requested_by: "alice".to_owned(),
            work_origin: None,
            base_commit,
            input_commit,
            input_ref: None,
            workspace_mode: WorkspaceMode::WritableWorktree,
            network_access: NetworkAccess::Enabled,
            command: HarnessCommand::GitPublish,
            input_files: Vec::new(),
            expected_output_artifacts: Vec::new(),
            publish_revision_ref: Some(target_ref),
            change_request: Some(
                ChangeRequestInput::new(
                    format!("factory/{run_id}"),
                    "main".to_owned(),
                    "PR title".to_owned(),
                    "PR body".to_owned(),
                )
                .unwrap(),
            ),
            llm_credentials: Vec::new(),
            mcp_servers: Vec::new(),
            skills: Vec::new(),
        }
    }

    #[tokio::test]
    async fn change_request_publish_pushes_clean_ahead_commit_and_refuses_base_commit() {
        let tmp = tempfile::tempdir().unwrap();
        let src = tmp.path().join("src");
        std::fs::create_dir_all(&src).unwrap();
        sh_git(&src, &["init", "-q", "-b", "main", "."]);
        sh_git(&src, &["config", "user.email", "a@b"]);
        sh_git(&src, &["config", "user.name", "t"]);
        std::fs::write(src.join("f.txt"), "base\n").unwrap();
        sh_git(&src, &["add", "."]);
        sh_git(&src, &["commit", "-qm", "base"]);
        let base_sha = CommitSha::parse(sh_git(&src, &["rev-parse", "HEAD"]).trim()).unwrap();

        std::fs::write(src.join("f.txt"), "ahead\n").unwrap();
        sh_git(&src, &["add", "."]);
        sh_git(&src, &["commit", "-qm", "step commit"]);
        let ahead_sha = CommitSha::parse(sh_git(&src, &["rev-parse", "HEAD"]).trim()).unwrap();

        let url = src.to_string_lossy().into_owned();
        let guard = RemoteGuard::default();
        let trace = TraceSink::discard();

        let policy = CheckoutPolicy {
            deadline: Instant::now() + std::time::Duration::from_secs(30),
            max_bytes: 100 * 1024 * 1024,
            mirror: None,
        };

        // Clean checkout ahead of base: pushes successfully.
        let ahead_ws = tmp.path().join("ahead").join("workspace");
        git::checkout_revision(&url, &ahead_sha, None, &ahead_ws, None, &guard, &policy)
            .await
            .unwrap();
        let ahead_ref = "refs/heads/factory/pr-ahead".to_owned();
        let req =
            make_publish_request(&url, base_sha.clone(), ahead_sha.clone(), ahead_ref.clone());
        let publication = Publication {
            req: &req,
            workspace_dir: &ahead_ws,
            forge: None,
            remote_guard: &guard,
            trace: &trace,
        };
        let ahead_flag = AtomicBool::new(false);
        let published = publication.publish(None, true, &ahead_flag).await.unwrap();
        assert!(ahead_flag.load(Ordering::SeqCst));
        assert_eq!(published.revision.unwrap().commit, ahead_sha);
        assert_eq!(
            sh_git(&src, &["rev-parse", &ahead_ref]).trim(),
            ahead_sha.as_str()
        );

        // Clean checkout equal to base: refused with `no changes to publish`
        // before any push, so `side_effect_started` stays false (#430).
        let base_ws = tmp.path().join("base").join("workspace");
        git::checkout_revision(&url, &base_sha, None, &base_ws, None, &guard, &policy)
            .await
            .unwrap();
        let base_ref = "refs/heads/factory/pr-at-base".to_owned();
        let req = make_publish_request(&url, base_sha.clone(), base_sha, base_ref.clone());
        let publication = Publication {
            req: &req,
            workspace_dir: &base_ws,
            forge: None,
            remote_guard: &guard,
            trace: &trace,
        };
        let base_flag = AtomicBool::new(false);
        let err = publication
            .publish(None, true, &base_flag)
            .await
            .unwrap_err();
        assert!(err.to_string().contains("no changes to publish"), "{err}");
        assert!(!err.side_effect_started);
        assert!(!base_flag.load(Ordering::SeqCst));
        let ref_check = std::process::Command::new("git")
            .current_dir(&src)
            .args(["rev-parse", "--verify", &base_ref])
            .output()
            .unwrap();
        assert!(!ref_check.status.success());
    }

    #[tokio::test(start_paused = true)]
    async fn cancelled_publication_before_push_keeps_side_effect_started_false() {
        let forge = Arc::new(crate::bwrap::repo_token::tests::SlowMintForge::default());
        let api: Arc<dyn ForgeTaskApi> = forge.clone();
        let sha = CommitSha::parse(&"a".repeat(40)).unwrap();
        let mut req = make_publish_request(
            "https://github.com/acme/app",
            sha.clone(),
            sha,
            "refs/heads/factory/cancel-pre-push".to_owned(),
        );
        req.repository = Some(factory_core::forge::RepositoryGrant {
            host: "github.com".to_owned(),
            installation_id: 1,
            forge_repository_id: 1,
            owner: "acme".to_owned(),
            name: "app".to_owned(),
        });
        let dir = tempfile::tempdir().unwrap();
        let guard = RemoteGuard::default();
        let trace = TraceSink::discard();
        let publication = Publication {
            req: &req,
            workspace_dir: dir.path(),
            forge: Some(&api),
            remote_guard: &guard,
            trace: &trace,
        };
        let err = publication
            .run(
                Instant::now() + std::time::Duration::from_secs(30),
                &forge.on_mint,
            )
            .await
            .unwrap_err();
        assert!(matches!(
            err.kind,
            factory_core::error::HarnessErrorKind::Cancelled
        ));
        assert!(!err.side_effect_started);
    }
}
