//! Live snapshots of the tenant's listed resources: saved workflows,
//! schedules, repositories, forge connections, LLM providers, MCP servers
//! and skills. Transport and delivery rules are those of
//! [`crate::services::list_stream`].

use factory_core::events::{ChangeEvent, ResourceKind};
use factory_core::identity::AuthContext;
use factory_core::ids::{RepositoryId, WorkflowId};
use factory_core::intake::Schedule;
use factory_core::llm_provider::{LlmProviderBinding, LlmProviderConnection};
use factory_core::mcp::{McpServerRecord, WorkflowMcpBinding};
use factory_core::model::{Workflow, WorkflowDetail};
use factory_core::repository::{ForgeConnection, Repository};
use factory_core::skill::Skill;
use factory_core::trace::TraceDestination;

use crate::ApiState;
use crate::error::ApiError;
use crate::services::list_stream::SnapshotStream;
use crate::services::stream::SessionRef;

/// One saved workflow with its bindings: what its page renders, so a
/// revision, archive, metadata or binding change produces a new snapshot
/// while an unrelated workflow's change does not.
#[derive(Debug, Clone, PartialEq)]
pub struct WorkflowPageSnapshot {
    pub detail: WorkflowDetail,
    pub mcp_bindings: Vec<WorkflowMcpBinding>,
    pub llm_bindings: Vec<LlmProviderBinding>,
}

impl ApiState {
    /// Follows one saved workflow with its bindings.
    ///
    /// `404` for an unknown workflow, `503` when a stream cap is reached.
    pub async fn follow_workflow(
        &self,
        auth: AuthContext,
        session: SessionRef,
        id: WorkflowId,
    ) -> Result<SnapshotStream<WorkflowPageSnapshot>, ApiError> {
        let workflows = self.workflows();
        let mcp_servers = self.mcp_servers();
        let llm_providers = self.llm_providers();
        let tenant = auth.tenant_id;
        let workflow_id = id.as_uuid();
        self.follow_snapshots(
            auth.clone(),
            session,
            move |event| matches_workflow_id(event, tenant, id),
            move || {
                let (workflows, mcp_servers, llm_providers, auth) = (
                    workflows.clone(),
                    mcp_servers.clone(),
                    llm_providers.clone(),
                    auth.clone(),
                );
                async move {
                    let detail = workflows.get(&auth, id).await?;
                    let mcp_bindings = mcp_servers.workflow_bindings(&auth, workflow_id).await?;
                    let llm_bindings = llm_providers.workflow_bindings(&auth, workflow_id).await?;
                    Ok(WorkflowPageSnapshot {
                        detail,
                        mcp_bindings,
                        llm_bindings,
                    })
                }
            },
        )
        .await
    }

    /// Follows the active saved workflows, optionally only the one `name`.
    ///
    /// `503` when a stream cap is reached.
    pub async fn follow_workflows(
        &self,
        auth: AuthContext,
        session: SessionRef,
        name: Option<String>,
        limit: u32,
    ) -> Result<SnapshotStream<Vec<Workflow>>, ApiError> {
        let service = self.workflows();
        let tenant = auth.tenant_id;
        self.follow_snapshots(
            auth.clone(),
            session,
            move |event| matches_workflow(event, tenant),
            move || {
                let (service, auth, name) = (service.clone(), auth.clone(), name.clone());
                async move { service.list(&auth, name.as_deref(), limit, None).await }
            },
        )
        .await
    }

    /// Follows the schedules, optionally of one repository.
    ///
    /// `503` when a stream cap is reached.
    pub async fn follow_schedules(
        &self,
        auth: AuthContext,
        session: SessionRef,
        repository_id: Option<RepositoryId>,
        limit: u32,
    ) -> Result<SnapshotStream<Vec<Schedule>>, ApiError> {
        let service = self.schedules();
        let tenant = auth.tenant_id;
        self.follow_snapshots(
            auth.clone(),
            session,
            move |event| matches_resource(event, tenant, ResourceKind::Schedule),
            move || {
                let (service, auth) = (service.clone(), auth.clone());
                async move { service.list(&auth, repository_id, limit, None).await }
            },
        )
        .await
    }

    /// Signals changes to the schedules page without snapshotting a
    /// truncated page (see [`ApiState::follow_signal`]).
    ///
    /// `503` when a stream cap is reached.
    pub async fn signal_schedules(
        &self,
        auth: AuthContext,
        session: SessionRef,
    ) -> Result<SnapshotStream<()>, ApiError> {
        let tenant = auth.tenant_id;
        self.follow_signal(auth, session, move |event| {
            matches_resource(event, tenant, ResourceKind::Schedule)
        })
        .await
    }

    /// Signals changes to the repositories page without snapshotting a
    /// truncated page (see [`ApiState::follow_signal`]).
    ///
    /// `503` when a stream cap is reached.
    pub async fn signal_repositories(
        &self,
        auth: AuthContext,
        session: SessionRef,
    ) -> Result<SnapshotStream<()>, ApiError> {
        let tenant = auth.tenant_id;
        self.follow_signal(auth, session, move |event| {
            matches_resource(event, tenant, ResourceKind::Repository)
        })
        .await
    }

    /// Signals changes to the skills page without snapshotting a
    /// truncated page (see [`ApiState::follow_signal`]).
    ///
    /// `503` when a stream cap is reached.
    pub async fn signal_skills(
        &self,
        auth: AuthContext,
        session: SessionRef,
    ) -> Result<SnapshotStream<()>, ApiError> {
        let tenant = auth.tenant_id;
        self.follow_signal(auth, session, move |event| {
            matches_resource(event, tenant, ResourceKind::Skill)
        })
        .await
    }

    /// Follows the registered repositories.
    ///
    /// `503` when a stream cap is reached.
    pub async fn follow_repositories(
        &self,
        auth: AuthContext,
        session: SessionRef,
        limit: u32,
    ) -> Result<SnapshotStream<Vec<Repository>>, ApiError> {
        let service = self.repositories().clone();
        let tenant = auth.tenant_id;
        self.follow_snapshots(
            auth.clone(),
            session,
            move |event| matches_resource(event, tenant, ResourceKind::Repository),
            move || {
                let (service, auth) = (service.clone(), auth.clone());
                async move { service.list(&auth, limit, None).await }
            },
        )
        .await
    }

    /// Follows the connected forge installations.
    ///
    /// `503` when a stream cap is reached.
    pub async fn follow_forge_connections(
        &self,
        auth: AuthContext,
        session: SessionRef,
    ) -> Result<SnapshotStream<Vec<ForgeConnection>>, ApiError> {
        let service = self.repositories().clone();
        let tenant = auth.tenant_id;
        self.follow_snapshots(
            auth.clone(),
            session,
            move |event| matches_resource(event, tenant, ResourceKind::ForgeConnection),
            move || {
                let (service, auth) = (service.clone(), auth.clone());
                async move { service.list_connections(&auth).await }
            },
        )
        .await
    }

    /// Follows the LLM provider connections, including their recorded spend.
    ///
    /// `503` when a stream cap is reached.
    pub async fn follow_llm_providers(
        &self,
        auth: AuthContext,
        session: SessionRef,
    ) -> Result<SnapshotStream<Vec<LlmProviderConnection>>, ApiError> {
        let service = self.llm_providers().clone();
        let tenant = auth.tenant_id;
        self.follow_snapshots(
            auth.clone(),
            session,
            move |event| matches_resource(event, tenant, ResourceKind::LlmProvider),
            move || {
                let (service, auth) = (service.clone(), auth.clone());
                async move { service.list(&auth).await }
            },
        )
        .await
    }

    /// Follows the MCP servers and their OAuth connection state.
    ///
    /// `503` when a stream cap is reached.
    pub async fn follow_mcp_servers(
        &self,
        auth: AuthContext,
        session: SessionRef,
    ) -> Result<SnapshotStream<Vec<McpServerRecord>>, ApiError> {
        let service = self.mcp_servers().clone();
        let tenant = auth.tenant_id;
        self.follow_snapshots(
            auth.clone(),
            session,
            move |event| matches_resource(event, tenant, ResourceKind::McpServer),
            move || {
                let (service, auth) = (service.clone(), auth.clone());
                async move { service.list(&auth).await }
            },
        )
        .await
    }

    /// Follows the trace export destinations and their delivery health.
    ///
    /// `503` when a stream cap is reached.
    pub async fn follow_trace_destinations(
        &self,
        auth: AuthContext,
        session: SessionRef,
    ) -> Result<SnapshotStream<Vec<TraceDestination>>, ApiError> {
        let service = self.trace_destinations();
        let tenant = auth.tenant_id;
        self.follow_snapshots(
            auth.clone(),
            session,
            move |event| matches_resource(event, tenant, ResourceKind::TraceDestination),
            move || {
                let (service, auth) = (service.clone(), auth.clone());
                async move { service.list(&auth).await }
            },
        )
        .await
    }

    /// Follows the tenant's skills.
    ///
    /// `503` when a stream cap is reached.
    pub async fn follow_skills(
        &self,
        auth: AuthContext,
        session: SessionRef,
    ) -> Result<SnapshotStream<Vec<Skill>>, ApiError> {
        let service = self.skills().clone();
        let tenant = auth.tenant_id;
        self.follow_snapshots(
            auth.clone(),
            session,
            move |event| matches_resource(event, tenant, ResourceKind::Skill),
            move || {
                let (service, auth) = (service.clone(), auth.clone());
                async move {
                    service
                        .list(&auth, factory_core::skill::MAX_SKILLS_PAGE_QUERY, None)
                        .await
                }
            },
        )
        .await
    }
}

fn matches_workflow_id(event: &ChangeEvent, tenant: uuid::Uuid, id: WorkflowId) -> bool {
    match event {
        ChangeEvent::Workflow {
            tenant_id,
            workflow_id,
        } => *tenant_id == tenant && *workflow_id == id,
        ChangeEvent::Resync => true,
        ChangeEvent::Run { .. }
        | ChangeEvent::WorkItem { .. }
        | ChangeEvent::Resource { .. }
        | ChangeEvent::TaskReady
        | ChangeEvent::CapacityFreed
        | ChangeEvent::TaskOutput { .. }
        | ChangeEvent::TraceSpans { .. }
        | ChangeEvent::TraceExport => false,
    }
}

fn matches_workflow(event: &ChangeEvent, tenant: uuid::Uuid) -> bool {
    match event {
        ChangeEvent::Workflow { tenant_id, .. } => *tenant_id == tenant,
        ChangeEvent::Resync => true,
        ChangeEvent::Run { .. }
        | ChangeEvent::WorkItem { .. }
        | ChangeEvent::Resource { .. }
        | ChangeEvent::TaskReady
        | ChangeEvent::CapacityFreed
        | ChangeEvent::TaskOutput { .. }
        | ChangeEvent::TraceSpans { .. }
        | ChangeEvent::TraceExport => false,
    }
}

fn matches_resource(event: &ChangeEvent, tenant: uuid::Uuid, kind: ResourceKind) -> bool {
    match event {
        ChangeEvent::Resource {
            tenant_id,
            resource,
        } => *tenant_id == tenant && *resource == kind,
        ChangeEvent::Resync => true,
        ChangeEvent::Run { .. }
        | ChangeEvent::Workflow { .. }
        | ChangeEvent::WorkItem { .. }
        | ChangeEvent::TaskReady
        | ChangeEvent::CapacityFreed
        | ChangeEvent::TaskOutput { .. }
        | ChangeEvent::TraceSpans { .. }
        | ChangeEvent::TraceExport => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn workflow_events_match_by_tenant_and_id() {
        let tenant = uuid::Uuid::from_u128(1);
        let id = WorkflowId::from_uuid(uuid::Uuid::from_u128(2));
        let event = ChangeEvent::Workflow {
            tenant_id: tenant,
            workflow_id: id,
        };
        assert!(matches_workflow_id(&event, tenant, id));
        assert!(!matches_workflow_id(
            &event,
            tenant,
            WorkflowId::from_uuid(uuid::Uuid::from_u128(3))
        ));
        assert!(!matches_workflow_id(&event, uuid::Uuid::from_u128(9), id));
        assert!(matches_workflow_id(&ChangeEvent::Resync, tenant, id));
    }

    #[test]
    fn resource_events_match_by_tenant_and_kind() {
        let tenant = uuid::Uuid::from_u128(1);
        let event = ChangeEvent::Resource {
            tenant_id: tenant,
            resource: ResourceKind::Skill,
        };
        assert!(matches_resource(&event, tenant, ResourceKind::Skill));
        assert!(!matches_resource(&event, tenant, ResourceKind::Schedule));
        assert!(!matches_resource(
            &event,
            uuid::Uuid::from_u128(2),
            ResourceKind::Skill
        ));
        assert!(matches_resource(
            &ChangeEvent::Resync,
            tenant,
            ResourceKind::Skill
        ));
    }
}
