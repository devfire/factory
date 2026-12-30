//! Repository tokens that exist only while the step using them runs.

use super::publish::{forge_err, retry_forge};
use super::{cancellable_with_flag, launch_err};
use crate::forge::GitAuth;
use factory_core::error::HarnessError;
use factory_core::forge::{ForgeTaskApi, RepositoryGrant, TokenScope};
use std::sync::Arc;
use std::sync::atomic::AtomicBool;
use std::time::Duration;
use tokio::sync::oneshot;
use tokio::time::Instant;
use tokio_util::sync::CancellationToken;
use tracing::Instrument as _;

/// How long a finished step waits for its token to be revoked; past this the
/// revocation continues in the background. Must stay well under the worker's
/// 5s post-cancel drain, which also has to fit requeueing the task.
const REVOKE_WAIT: Duration = Duration::from_secs(2);

/// Races `step` against `cancel` and `deadline`, giving it a fresh token for
/// the run's connected repository, or `None` for a bare-URL run, which never
/// gets a forge credential.
///
/// A separate task owns the token from mint to revocation, so it is revoked
/// however the step ends: finished, cancelled (even while the mint request is
/// in flight), timed out, or dropped by the caller.
pub(super) async fn with_repository_token<T, F>(
    forge: Option<&Arc<dyn ForgeTaskApi>>,
    grant: Option<&RepositoryGrant>,
    scope: TokenScope,
    deadline: Instant,
    cancel: &CancellationToken,
    side_effect_started: &AtomicBool,
    step: impl FnOnce(Option<GitAuth>) -> F,
) -> Result<T, HarnessError>
where
    F: Future<Output = Result<T, HarnessError>>,
{
    let Some(grant) = grant else {
        return cancellable_with_flag(step(None), deadline, cancel, side_effect_started).await;
    };
    let Some(forge) = forge else {
        return Err(launch_err(
            "run targets a connected repository but this worker has no GitHub App configured",
            false,
        ));
    };

    let (minted_tx, minted_rx) = oneshot::channel();
    let step_ended = CancellationToken::new();
    let end_step = step_ended.clone().drop_guard();
    let token_task = tokio::spawn({
        let forge = Arc::clone(forge);
        let grant = grant.clone();
        async move {
            let minted = retry_forge(|| forge.mint_token(&grant, scope)).await;
            let token = minted.as_ref().ok().cloned();
            // A cancelled step no longer receives, but a token minted for it
            // must still be revoked.
            drop(minted_tx.send(minted));
            if let Some(token) = token {
                step_ended.cancelled().await;
                forge.revoke_token(&token).await;
            }
        }
        .in_current_span()
    });

    let result = cancellable_with_flag(
        async {
            let token = minted_rx
                .await
                .map_err(|_| launch_err("repository token task ended unexpectedly", true))?
                .map_err(|e| forge_err("cannot mint a repository token", &e))?;
            step(Some(GitAuth::installation(&grant.host, token))).await
        },
        deadline,
        cancel,
        side_effect_started,
    )
    .await;

    drop(end_step);
    match tokio::time::timeout(REVOKE_WAIT, token_task).await {
        Ok(Ok(())) => {}
        Ok(Err(e)) => tracing::error!(error = %e, "repository token task failed"),
        Err(_) => tracing::warn!("repository token revocation is slow; continuing without it"),
    }
    result
}

#[cfg(test)]
pub(super) mod tests {
    use super::with_repository_token;
    use factory_core::error::HarnessErrorKind;
    use factory_core::forge::{
        ChangeRequestInput, ChangeRequestRef, CommitAuthor, ForgeError, ForgeTaskApi, ForgeToken,
        RepositoryGrant, TokenScope,
    };
    use std::sync::{Arc, Mutex};
    use std::time::Duration;
    use tokio_util::sync::CancellationToken;

    /// Triggers `on_mint` while its (slow) mint request is in flight and
    /// records the tokens it is asked to revoke.
    #[derive(Debug, Default)]
    pub(in crate::bwrap) struct SlowMintForge {
        pub(in crate::bwrap) on_mint: CancellationToken,
        pub(in crate::bwrap) revoked: Mutex<Vec<String>>,
    }

    #[async_trait::async_trait]
    impl ForgeTaskApi for SlowMintForge {
        async fn mint_token(
            &self,
            _grant: &RepositoryGrant,
            _scope: TokenScope,
        ) -> Result<ForgeToken, ForgeError> {
            self.on_mint.cancel();
            tokio::time::sleep(Duration::from_secs(1)).await;
            Ok(ForgeToken::new("minted".to_owned()))
        }

        async fn revoke_token(&self, token: &ForgeToken) {
            self.revoked.lock().unwrap().push(token.expose().to_owned());
        }

        async fn commit_author(
            &self,
            _token: Option<&ForgeToken>,
        ) -> Result<CommitAuthor, ForgeError> {
            unreachable!("the step is cancelled first")
        }

        async fn create_change_request(
            &self,
            _token: &ForgeToken,
            _grant: &RepositoryGrant,
            _input: &ChangeRequestInput,
            _trailer: &str,
        ) -> Result<ChangeRequestRef, ForgeError> {
            unreachable!("the step is cancelled first")
        }
    }

    #[tokio::test(start_paused = true)]
    async fn token_is_revoked_once_when_its_step_is_cancelled() {
        let forge = Arc::new(SlowMintForge::default());
        let api: Arc<dyn ForgeTaskApi> = forge.clone();
        let grant = RepositoryGrant {
            host: "github.com".to_owned(),
            installation_id: 1,
            forge_repository_id: 1,
            owner: "acme".to_owned(),
            name: "app".to_owned(),
        };
        let cancel = CancellationToken::new();

        let error = with_repository_token(
            Some(&api),
            Some(&grant),
            TokenScope::Read,
            tokio::time::Instant::now() + Duration::from_secs(60),
            &cancel,
            &std::sync::atomic::AtomicBool::new(false),
            |auth| {
                assert_eq!(auth.unwrap().token(), "minted");
                cancel.cancel();
                std::future::pending::<Result<(), _>>()
            },
        )
        .await
        .unwrap_err();

        assert!(matches!(error.kind, HarnessErrorKind::Cancelled));
        assert!(!error.side_effect_started);
        assert_eq!(*forge.revoked.lock().unwrap(), ["minted"]);
    }

    /// Fails minting transiently once, then succeeds (#296).
    #[derive(Debug, Default)]
    struct FlakyMintForge {
        calls: Mutex<u32>,
    }

    #[async_trait::async_trait]
    impl ForgeTaskApi for FlakyMintForge {
        async fn mint_token(
            &self,
            _grant: &RepositoryGrant,
            _scope: TokenScope,
        ) -> Result<ForgeToken, ForgeError> {
            let mut calls = self.calls.lock().unwrap();
            *calls += 1;
            if *calls == 1 {
                Err(ForgeError::Api)
            } else {
                Ok(ForgeToken::new("minted".to_owned()))
            }
        }
        async fn revoke_token(&self, _token: &ForgeToken) {}
        async fn commit_author(
            &self,
            _token: Option<&ForgeToken>,
        ) -> Result<CommitAuthor, ForgeError> {
            unreachable!()
        }
        async fn create_change_request(
            &self,
            _t: &ForgeToken,
            _g: &RepositoryGrant,
            _i: &ChangeRequestInput,
            _tr: &str,
        ) -> Result<ChangeRequestRef, ForgeError> {
            unreachable!()
        }
    }

    #[tokio::test(start_paused = true)]
    async fn transient_mint_failure_is_retried_in_place() {
        let api: Arc<dyn ForgeTaskApi> = Arc::new(FlakyMintForge::default());
        let grant = RepositoryGrant {
            host: "github.com".to_owned(),
            installation_id: 1,
            forge_repository_id: 1,
            owner: "acme".to_owned(),
            name: "app".to_owned(),
        };
        let cancel = CancellationToken::new();
        let token = with_repository_token(
            Some(&api),
            Some(&grant),
            TokenScope::Read,
            tokio::time::Instant::now() + Duration::from_secs(60),
            &cancel,
            &std::sync::atomic::AtomicBool::new(false),
            |auth| async move { Ok(auth.unwrap().token().to_owned()) },
        )
        .await
        .unwrap();
        assert_eq!(token, "minted");
    }
}
