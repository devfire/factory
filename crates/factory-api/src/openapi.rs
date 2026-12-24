use utoipa::openapi::security::{Http, HttpAuthScheme, SecurityScheme};
use utoipa::{Modify, OpenApi};

use crate::dto::{
    ApprovalBindingResponse, ApprovalResponse, ArtifactListResponse, ArtifactSummaryResponse,
    BindMcpServerRequest, ClearMcpOAuthResponse, CreateMcpServerRequest, CreateRunApiRequest,
    CreateSkillApiRequest, CreateWorkflowApiRequest, CreateWorkflowRevisionApiRequest,
    DecideApprovalApiRequest, DeleteMcpServerResponse, DisconnectLlmProviderResponse,
    EnrollLlmProviderRequest, EventListResponse, EventResponse, HealthResponse,
    JsonPreviewResponse, LlmProviderBindingResponse, LlmProviderListResponse, LlmProviderResponse,
    McpBindingInput, McpBindingResponse, McpOAuthMetadataResponse, McpServerListResponse,
    McpServerResponse, MeResponse, MembershipAuditEventResponse, NodePositionDto,
    PatchLlmProviderRequest, PatchMcpServerRequest, PatchSkillApiRequest, PlanResponse,
    ReplaceWorkflowLlmBindingsRequest, ReplaceWorkflowMcpBindingsRequest, RevokeSessionsResponse,
    RunDetailResponse, RunLimitsApiDto, RunLimitsResponse, RunListResponse, RunResponse,
    RunStatusResponse, SkillListResponse, SkillResponse, TaskDiagnosticsResponse, TaskLogKind,
    TaskLogListResponse, TaskLogMetadataResponse, TaskResponse, UpdateWorkflowMetadataApiRequest,
    ValidateWorkflowApiRequest, ValidateWorkflowApiResponse, ViewportDto, WorkflowDetailResponse,
    WorkflowLayoutDto, WorkflowListResponse, WorkflowLlmBindingsResponse,
    WorkflowMcpBindingsResponse, WorkflowResponse, WorkflowRevisionListResponse,
    WorkflowRevisionResponse, WorkflowRevisionSummaryResponse,
};
use crate::dto::{
    AuthorizeForgeConnectionRequest, CreateRepositoryRequest, ForgeAccountTypeDto,
    ForgeAuthorizationResponse, ForgeConnectionListResponse, ForgeConnectionResponse,
    RepositoryListResponse, RepositoryResponse, RunAccessDto, UpdateRepositoryRequest,
    WorkflowPolicyDto,
};
use crate::error::ProblemDetails;

/// Adds the HTTP Bearer security scheme to the generated `OpenAPI` 3.1.0 document.
pub struct SecurityAddon;

impl Modify for SecurityAddon {
    fn modify(&self, openapi: &mut utoipa::openapi::OpenApi) {
        let components = openapi.components.get_or_insert_with(Default::default);
        components.add_security_scheme(
            "bearer",
            SecurityScheme::Http(
                Http::builder()
                    .scheme(HttpAuthScheme::Bearer)
                    .bearer_format("CLI session token")
                    .description(Some(
                        "Bearer CLI session token from `factory login` (`Authorization: Bearer <token>`). Browser cookies never authenticate `/v1/*`.",
                    ))
                    .build(),
            ),
        );
    }
}

/// Code-first `OpenAPI` 3.1.0 specification for the Dark Software Factory control plane.
#[derive(OpenApi)]
#[openapi(
    info(
        title = "Dark Software Factory Control Plane API",
        version = "1.0.0",
        description = "Versioned HTTP control plane for submitting workflow runs, inspecting status/events/artifacts, and resolving human-in-the-loop approval gates."
    ),
    modifiers(&SecurityAddon),
    components(schemas(
        CreateRunApiRequest,
        RunLimitsApiDto,
        RunLimitsResponse,
        RunStatusResponse,
        RunResponse,
        RunListResponse,
        JsonPreviewResponse,
        TaskLogKind,
        TaskLogMetadataResponse,
        TaskDiagnosticsResponse,
        TaskLogListResponse,
        TaskResponse,
        ApprovalBindingResponse,
        ApprovalResponse,
        RunDetailResponse,
        PlanResponse,
        DecideApprovalApiRequest,
        ArtifactSummaryResponse,
        ArtifactListResponse,
        EventResponse,
        EventListResponse,
        HealthResponse,
        ValidateWorkflowApiRequest,
        ValidateWorkflowApiResponse,
        NodePositionDto,
        ViewportDto,
        WorkflowLayoutDto,
        CreateWorkflowApiRequest,
        CreateWorkflowRevisionApiRequest,
        UpdateWorkflowMetadataApiRequest,
        WorkflowResponse,
        WorkflowListResponse,
        WorkflowRevisionSummaryResponse,
        WorkflowRevisionListResponse,
        WorkflowRevisionResponse,
        WorkflowDetailResponse,
        ProblemDetails,
        AuthorizeForgeConnectionRequest,
        ForgeAuthorizationResponse,
        ForgeAccountTypeDto,
        ForgeConnectionResponse,
        ForgeConnectionListResponse,
        CreateRepositoryRequest,
        UpdateRepositoryRequest,
        RepositoryResponse,
        RepositoryListResponse,
        RunAccessDto,
        WorkflowPolicyDto,
        EnrollLlmProviderRequest,
        CreateSkillApiRequest,
        PatchSkillApiRequest,
        SkillResponse,
        SkillListResponse,
        LlmProviderResponse,
        LlmProviderListResponse,
        PatchLlmProviderRequest,
        DisconnectLlmProviderResponse,
        LlmProviderBindingResponse,
        WorkflowLlmBindingsResponse,
        ReplaceWorkflowLlmBindingsRequest,
        MeResponse,
        RevokeSessionsResponse,
        MembershipAuditEventResponse,
        McpServerResponse,
        McpOAuthMetadataResponse,
        McpServerListResponse,
        CreateMcpServerRequest,
        PatchMcpServerRequest,
        ClearMcpOAuthResponse,
        DeleteMcpServerResponse,
        McpBindingResponse,
        McpBindingInput,
        WorkflowMcpBindingsResponse,
        ReplaceWorkflowMcpBindingsRequest,
        BindMcpServerRequest,
    )),
    tags(
        (name = "health", description = "Liveness/readiness probes and API specification"),
        (name = "runs", description = "Workflow run submission, inspection, and event pagination"),
        (name = "repositories", description = "GitHub App connections and registered repositories"),
        (name = "approvals", description = "Plan inspection and human-in-the-loop approval decisions"),
        (name = "artifacts", description = "Artifact metadata listing and raw downloads"),
        (name = "workflows", description = "First-class revisioned workflows, DSL validation, and canonical hashing"),
        (name = "identity", description = "Authenticated caller identity (user, tenant, role)"),
        (name = "llm-providers", description = "Per-tenant LLM provider connections, enrollment, and workflow bindings"),
        (name = "skills", description = "Tenant-scoped Markdown skills mounted into omp tasks"),
        (name = "mcp-servers", description = "Per-tenant remote MCP servers, OAuth metadata, and workflow bindings"),
    )
)]
pub struct ApiDoc;
