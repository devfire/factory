//! Shared schedule administration service (tenant admin for mutations).

use std::sync::Arc;

use factory_core::identity::AuthContext;
use factory_core::ids::{RepositoryId, ScheduleId};
use factory_core::intake::{
    Schedule, ScheduleFiring, ScheduleListCursor, SchedulePatch, ScheduleSpec, ScheduleStore,
};
use factory_core::ports::Clock;

use crate::error::ApiError;

#[derive(Clone)]
pub struct ScheduleService {
    store: Arc<dyn ScheduleStore>,
    clock: Arc<dyn Clock>,
}

impl ScheduleService {
    #[must_use]
    pub fn new(store: Arc<dyn ScheduleStore>, clock: Arc<dyn Clock>) -> Self {
        Self { store, clock }
    }

    pub async fn create(
        &self,
        auth: &AuthContext,
        spec: &ScheduleSpec,
    ) -> Result<Schedule, ApiError> {
        auth.require_admin("creating schedules")?;
        Ok(self
            .store
            .create_schedule(auth, spec, self.clock.now())
            .await?)
    }

    pub async fn list(
        &self,
        auth: &AuthContext,
        repository_id: Option<RepositoryId>,
        limit: u32,
        after: Option<ScheduleListCursor>,
    ) -> Result<Vec<Schedule>, ApiError> {
        Ok(self
            .store
            .list_schedules(auth, repository_id, limit, after)
            .await?)
    }

    pub async fn get(&self, auth: &AuthContext, id: ScheduleId) -> Result<Schedule, ApiError> {
        Ok(self.store.get_schedule(auth, id).await?)
    }

    pub async fn list_firings(
        &self,
        auth: &AuthContext,
        id: ScheduleId,
        limit: u32,
    ) -> Result<Vec<ScheduleFiring>, ApiError> {
        Ok(self.store.list_schedule_firings(auth, id, limit).await?)
    }

    pub async fn update(
        &self,
        auth: &AuthContext,
        id: ScheduleId,
        patch: &SchedulePatch,
    ) -> Result<Schedule, ApiError> {
        auth.require_admin("updating schedules")?;
        Ok(self
            .store
            .update_schedule(auth, id, patch, self.clock.now())
            .await?)
    }

    pub async fn delete(&self, auth: &AuthContext, id: ScheduleId) -> Result<(), ApiError> {
        auth.require_admin("deleting schedules")?;
        Ok(self
            .store
            .archive_schedule(auth, id, self.clock.now())
            .await?)
    }
}
