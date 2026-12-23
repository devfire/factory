//! Forge grant resolution at task start.

use crate::error::{HarnessError, HarnessErrorKind, StoreError};
use crate::model::{ClaimedTask, HarnessRequest};
use crate::worker::WorkerDeps;

/// Attaches the grant of the run's registered repository, tenant-scoped and
/// read at task start so that archiving or disconnecting stops later tasks.
/// A run on a bare URL gets none.
pub(super) async fn resolve_repository_grant(
    deps: &WorkerDeps,
    claimed: &ClaimedTask,
    req: &mut HarnessRequest,
) -> Option<HarnessError> {
    let repository_id = claimed.run.repository_id?;
    let failed = |message: String, retryable: bool| {
        Some(HarnessError::new(HarnessErrorKind::LaunchFailed {
            message,
            retryable,
        }))
    };
    let Some(store) = &deps.repositories else {
        return failed(
            "run targets a connected repository but this worker has no repository store".to_owned(),
            false,
        );
    };
    match store
        .repository_grant(claimed.tenant_id, repository_id)
        .await
    {
        Ok(grant) => {
            req.repository = Some(grant);
            None
        }
        Err(err) => failed(
            format!("cannot use the run's repository: {err}"),
            matches!(err, StoreError::Backend { .. }),
        ),
    }
}
