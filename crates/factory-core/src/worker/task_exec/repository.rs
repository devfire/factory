//! Forge grant resolution at task start.

use crate::error::HarnessError;
use crate::model::{ClaimedTask, HarnessRequest};
use crate::worker::WorkerDeps;

/// Attaches the grant of the run's registered repository, tenant-scoped and
/// read at task start so that archiving or disconnecting stops later tasks.
/// A run on a bare URL gets none.
pub(super) async fn resolve_repository_grant(
    deps: &WorkerDeps,
    claimed: &ClaimedTask,
    req: &mut HarnessRequest,
) -> Result<(), HarnessError> {
    let Some(repository_id) = claimed.run.repository_id else {
        return Ok(());
    };
    let Some(store) = &deps.repositories else {
        return Err(HarnessError::launch_failed(
            "run targets a connected repository but this worker has no repository store".to_owned(),
            false,
        ));
    };
    let grant = store
        .repository_grant(claimed.tenant_id, repository_id)
        .await
        .map_err(|err| {
            HarnessError::launch_failed(
                format!("cannot use the run's repository: {err}"),
                err.is_transient(),
            )
        })?;
    req.repository = Some(grant);
    Ok(())
}
