mod responses;

pub(crate) use responses::document_shared_responses;

use utoipa::openapi::security::{Http, HttpAuthScheme, SecurityScheme};
use utoipa::openapi::{
    KnownFormat, ObjectBuilder, OneOfBuilder, RefOr, Schema, SchemaFormat, Type,
};
use utoipa::{Modify, OpenApi, PartialSchema, ToSchema};

use crate::dto::{
    AddTenantMemberRequest, ChangePasswordRequest, CreateLocalUserRequest,
    CreateTraceDestinationRequest, IdentityProviderDto, JsonWebKey, JsonWebKeySet,
    LocalTokenRequest, LocalUserListResponse, LocalUserResponse, OpenIdConfiguration,
    RemoveTenantMemberResponse, RequeueTraceExportsResponse, SetLocalPasswordRequest,
    TenantMemberListResponse, TenantMemberResponse, TraceDestinationListResponse,
    TraceDestinationResponse, UpdateTenantMemberRequest, UpdateTraceDestinationRequest,
};
use crate::dto::{
    ApprovalBindingResponse, ApprovalResponse, ArtifactListResponse, ArtifactSummaryResponse,
    AttemptTraceResponse, BindMcpServerRequest, ClearMcpOAuthResponse, ConvertWorkflowApiRequest,
    ConvertWorkflowApiResponse, CreateMcpServerRequest, CreateRunApiRequest, CreateSkillApiRequest,
    CreateWorkflowApiRequest, CreateWorkflowRevisionApiRequest, DecideApprovalApiRequest,
    DeleteMcpServerResponse, DisconnectLlmProviderResponse, EffectiveCommandResponse,
    EnrollLlmProviderRequest, EventListResponse, EventResponse, HealthResponse,
    JsonPreviewResponse, LlmProviderBindingResponse, LlmProviderListResponse, LlmProviderResponse,
    McpBindingInput, McpBindingResponse, McpOAuthMetadataResponse, McpServerListResponse,
    McpServerResponse, MeResponse, MembershipAuditEventResponse, ModelTotalResponse,
    NodePositionDto, ParseSkillApiRequest, ParsedSkillResponse, PatchLlmProviderRequest,
    PatchMcpServerRequest, PatchSkillApiRequest, PlanResponse, ProcessStreamDto,
    PromptRevisionResponse, PutTraceSettingsRequest, ReplaceWorkflowLlmBindingsRequest,
    ReplaceWorkflowMcpBindingsRequest, RevokeSessionsResponse, RunDetailResponse, RunLimitsApiDto,
    RunLimitsResponse, RunListResponse, RunResponse, RunStatusResponse, RunStreamDoneResponse,
    SkillListResponse, SkillResponse, SnapshotRunResponse, SpanDetailDto, SpanListResponse,
    SpanResponse, SpanSourceDto, SpanStatusDto, TaskAttemptResponse, TaskDiagnosticsResponse,
    TaskLogKind, TaskLogListResponse, TaskLogMetadataResponse, TaskOutputResponse, TaskResponse,
    TokenCountsDto, TraceNodeKindDto, TraceNodeResponse, TraceResponse, TraceRevisionsResponse,
    TraceSettingsResponse, TraceSkillResponse, TraceTotalsEventResponse, TraceTotalsResponse,
    UpdateWorkflowMetadataApiRequest, ValidateWorkflowApiRequest, ValidateWorkflowApiResponse,
    ViewportDto, WorkflowDetailResponse, WorkflowDraftProblem, WorkflowLayoutDto,
    WorkflowListResponse, WorkflowLlmBindingsResponse, WorkflowMcpBindingsResponse,
    WorkflowPageResponse, WorkflowResponse, WorkflowRevisionListResponse, WorkflowRevisionResponse,
    WorkflowRevisionSummaryResponse, WorkflowSnapshotResponse,
};
use crate::dto::{
    ApprovalStatusDto, AttemptErrorKindDto, AttemptStatusDto, HealthStatusDto,
    IdempotencyPolicyDto, McpAuthModeDto, McpAuthStatusDto, McpTransportDto,
    MembershipAuditListResponse, TaskStatusDto, TenantRoleDto,
};
use crate::dto::{
    AvailableRepositoriesResponse, AvailableRepositoryResponse, BulkCreateOutcomeDto,
    BulkCreateRepositoriesRequest, BulkCreateRepositoriesResponse, BulkCreateRepositoryResult,
    CreateRepositoryRequest, ForgeAccountTypeDto, ForgeAuthorizationResponse,
    ForgeConnectionListResponse, ForgeConnectionResponse, OAuthAuthorizationResponse,
    RepositoryListResponse, RepositoryResponse, ResolvedRefResponse, RunAccessDto,
    RunLimitsPatchDto, UpdateRepositoryRequest, WorkflowPolicyDto,
};
use crate::dto::{
    CreateIntakeRuleRequest, CreateWorkItemRequest, IntakeRuleListResponse, IntakeRuleResponse,
    TriggerFilterDto, TriggerKindDto, UpdateIntakeRuleRequest, UpdateWorkItemRequest,
    WebhookAckResponse, WebhookOutcomeDto, WorkItemListResponse, WorkItemResponse,
    WorkItemStatusDto, WorkPriorityDto, WorkSourceKindDto,
};
use crate::dto::{
    CreateScheduleRequest, MisfirePolicyDto, OverlapPolicyDto, ScheduleFiringOutcomeDto,
    ScheduleFiringResponse, ScheduleListResponse, ScheduleResponse, UpdateScheduleRequest,
};
use crate::dto::{
    DeviceCodeResponse, DeviceErrorCode, DeviceErrorResponse, DeviceTokenRequest,
    DeviceTokenResponse, TenantListResponse, TenantMembershipDto, TenantSwitchRequest,
    TenantSwitchResponse, TokenType,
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

/// Documents a raw download as `type: string, format: binary`.
pub(crate) struct BinaryBody;

impl PartialSchema for BinaryBody {
    fn schema() -> RefOr<Schema> {
        ObjectBuilder::new()
            .schema_type(Type::String)
            .format(Some(SchemaFormat::KnownFormat(KnownFormat::Binary)))
            .into()
    }
}

impl ToSchema for BinaryBody {}

/// Documents a task log id: `input`, `output`, or an artifact UUID.
pub(crate) struct TaskLogId;

impl PartialSchema for TaskLogId {
    fn schema() -> RefOr<Schema> {
        OneOfBuilder::new()
            .item(
                ObjectBuilder::new()
                    .schema_type(Type::String)
                    .enum_values(Some(["input", "output"])),
            )
            .item(
                ObjectBuilder::new()
                    .schema_type(Type::String)
                    .format(Some(SchemaFormat::KnownFormat(KnownFormat::Uuid))),
            )
            .into()
    }
}

impl ToSchema for TaskLogId {}

/// `OpenAPI` 3.1.0 specification for the Dark Software Factory control plane, generated from the
/// handler annotations plus [`document_shared_responses`].
#[derive(OpenApi)]
#[openapi(
    info(
        title = "Dark Software Factory Control Plane API",
        version = "1.0.0",
        description = "Versioned HTTP control plane for Factory: saved workflows and their revisions, workflow runs with events, artifacts and task logs, plan approvals, GitHub App connections and repositories, skills, LLM providers, MCP servers, and tenant identity administration. Errors are RFC 9457 problem details.",
        license(name = "MIT + NO CLAUDE License (MITNC-1.0)", identifier = "LicenseRef-MITNC-1.0")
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
        TaskAttemptResponse,
        AttemptStatusDto,
        AttemptErrorKindDto,
        TaskDiagnosticsResponse,
        TaskLogListResponse,
        TaskResponse,
        ApprovalBindingResponse,
        ApprovalResponse,
        RunDetailResponse,
        PlanResponse,
        EffectiveCommandResponse,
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
        WorkflowPageResponse,
        WorkflowRevisionSummaryResponse,
        WorkflowRevisionListResponse,
        WorkflowRevisionResponse,
        WorkflowDetailResponse,
        ProblemDetails,
                ForgeAuthorizationResponse,
        OAuthAuthorizationResponse,
        ForgeAccountTypeDto,
        ForgeConnectionResponse,
        ForgeConnectionListResponse,
        CreateRepositoryRequest,
        UpdateRepositoryRequest,
        RunLimitsPatchDto,
        RepositoryResponse,
        ResolvedRefResponse,
        RepositoryListResponse,
        AvailableRepositoryResponse,
        AvailableRepositoriesResponse,
        BulkCreateRepositoriesRequest,
        BulkCreateRepositoriesResponse,
        BulkCreateRepositoryResult,
        BulkCreateOutcomeDto,
        RunAccessDto,
        WorkflowPolicyDto,
        EnrollLlmProviderRequest,
        CreateSkillApiRequest,
        PatchSkillApiRequest,
        SkillResponse,
        SkillListResponse,
        AttemptTraceResponse,
        ModelTotalResponse,
        PromptRevisionResponse,
        PutTraceSettingsRequest,
        SpanDetailDto,
        SpanListResponse,
        SpanResponse,
        SpanSourceDto,
        SpanStatusDto,
        TokenCountsDto,
        TraceNodeKindDto,
        TraceNodeResponse,
        TraceResponse,
        TraceRevisionsResponse,
        TraceSettingsResponse,
        TraceSkillResponse,
        TraceTotalsEventResponse,
        TraceTotalsResponse,
        CreateTraceDestinationRequest,
        JsonWebKey,
        JsonWebKeySet,
        OpenIdConfiguration,
        RequeueTraceExportsResponse,
        TraceDestinationListResponse,
        TraceDestinationResponse,
        UpdateTraceDestinationRequest,
        ConvertWorkflowApiRequest,
        ConvertWorkflowApiResponse,
        ParseSkillApiRequest,
        ParsedSkillResponse,
        RunStreamDoneResponse,
        TaskOutputResponse,
        ProcessStreamDto,
        SnapshotRunResponse,
        WorkflowDraftProblem,
        WorkflowSnapshotResponse,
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
        MembershipAuditListResponse,
        TaskStatusDto,
        IdempotencyPolicyDto,
        ApprovalStatusDto,
        TenantRoleDto,
        McpTransportDto,
        McpAuthModeDto,
        McpAuthStatusDto,
        HealthStatusDto,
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
        DeviceCodeResponse,
        DeviceTokenRequest,
        DeviceTokenResponse,
        DeviceErrorCode,
        DeviceErrorResponse,
        TenantSwitchRequest,
        TenantSwitchResponse,
        TenantListResponse,
        TenantMembershipDto,
        TokenType,
        IdentityProviderDto,
        TenantMemberResponse,
        TenantMemberListResponse,
        AddTenantMemberRequest,
        UpdateTenantMemberRequest,
        RemoveTenantMemberResponse,
        LocalUserResponse,
        LocalUserListResponse,
        CreateLocalUserRequest,
        SetLocalPasswordRequest,
        ChangePasswordRequest,
        LocalTokenRequest,
        WorkSourceKindDto,
        WorkItemStatusDto,
        WorkPriorityDto,
        TriggerKindDto,
        TriggerFilterDto,
        CreateWorkItemRequest,
        UpdateWorkItemRequest,
        WorkItemResponse,
        WorkItemListResponse,
        CreateIntakeRuleRequest,
        UpdateIntakeRuleRequest,
        IntakeRuleResponse,
        IntakeRuleListResponse,
        WebhookOutcomeDto,
        WebhookAckResponse,
        OverlapPolicyDto,
        MisfirePolicyDto,
        ScheduleFiringOutcomeDto,
        ScheduleFiringResponse,
        CreateScheduleRequest,
        UpdateScheduleRequest,
        ScheduleResponse,
        ScheduleListResponse,
    )),
    tags(
        (name = "auth", description = "Device authorization flow (RFC 8628) and Bearer session operations"),
        (name = "health", description = "Liveness/readiness probes and API specification"),
        (name = "traces", description = "Trace export destinations and the keys their receivers verify tokens with"),
        (name = "runs", description = "Workflow run submission, inspection, and event pagination"),
        (name = "repositories", description = "GitHub App connections and registered repositories"),
        (name = "work-items", description = "Prioritised work backlog feeding automated and manual workflow runs"),
        (name = "intake-rules", description = "Repository rules mapping external triggers into work items"),
        (name = "schedules", description = "Recurring UTC cron schedules that enqueue work items"),
        (name = "webhooks", description = "Signed inbound webhook receivers authenticated via HMAC"),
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
