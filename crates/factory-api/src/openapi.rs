use utoipa::openapi::security::{Http, HttpAuthScheme, SecurityScheme};
use utoipa::{Modify, OpenApi};

use crate::dto::{
    ApprovalBindingResponse, ApprovalResponse, ArtifactListResponse, ArtifactSummaryResponse,
    CreateRunApiRequest, DecideApprovalApiRequest, EventListResponse, EventResponse,
    HealthResponse, PlanResponse, RunDetailResponse, RunLimitsApiDto, RunLimitsResponse,
    RunListResponse, RunResponse, RunStatusResponse, TaskResponse, ValidateWorkflowApiRequest,
    ValidateWorkflowApiResponse,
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
                    .bearer_format("API Key")
                    .description(Some(
                        "Bearer API key mapped to an authenticated principal (`Authorization: Bearer <token>`).",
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
        ProblemDetails,
    )),
    tags(
        (name = "health", description = "Liveness/readiness probes and API specification"),
        (name = "runs", description = "Workflow run submission, inspection, and event pagination"),
        (name = "approvals", description = "Plan inspection and human-in-the-loop approval decisions"),
        (name = "artifacts", description = "Artifact metadata listing and raw downloads"),
        (name = "workflows", description = "Workflow DSL validation and canonical hashing"),
    )
)]
pub struct ApiDoc;
