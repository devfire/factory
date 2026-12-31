//! Post-processing of the generated `OpenAPI` document: closing tagged unions
//! and attaching shared middleware/extractor error responses and headers.

use utoipa::ToSchema;
use utoipa::openapi::header::HeaderBuilder;
use utoipa::openapi::path::Operation;
use utoipa::openapi::{
    Content, ObjectBuilder, Ref, RefOr, Response, ResponseBuilder, Schema, Type,
    schema::AdditionalProperties,
};

use crate::dto::{DecideApprovalApiRequest, RunAccessDto, TriggerFilterDto};
use crate::error::{PROBLEM_JSON, ProblemDetails};

/// Closes the variants of tagged request unions, which `utoipa` leaves open
/// despite `#[serde(deny_unknown_fields)]`.
fn close_tagged_unions(openapi: &mut utoipa::openapi::OpenApi) {
    let Some(components) = openapi.components.as_mut() else {
        return;
    };
    for name in [
        DecideApprovalApiRequest::name(),
        RunAccessDto::name(),
        TriggerFilterDto::name(),
    ] {
        if let Some(RefOr::T(Schema::OneOf(union))) = components.schemas.get_mut(name.as_ref()) {
            for variant in &mut union.items {
                if let RefOr::T(Schema::Object(object)) = variant {
                    object.additional_properties =
                        Some(Box::new(AdditionalProperties::FreeForm(false)));
                }
            }
        }
    }
}

/// Which `/v1/*` operations a [`SharedResponse`] applies to.
#[derive(Clone, Copy)]
enum AppliesTo {
    Every,
    /// Every operation except those in [`INFALLIBLE`].
    Fallible,
    WithParametersOrBody,
    WithBody,
}

/// An error that extractors or middleware return on behalf of every handler.
struct SharedResponse {
    status: &'static str,
    name: &'static str,
    description: &'static str,
    applies_to: AppliesTo,
}

const SHARED_RESPONSES: [SharedResponse; 7] = [
    SharedResponse {
        status: "400",
        name: "BadRequest",
        description: "Malformed path parameter, query string, or JSON body",
        applies_to: AppliesTo::WithParametersOrBody,
    },
    SharedResponse {
        status: "401",
        name: "Unauthorized",
        description: "Missing, invalid, or expired Bearer session token",
        applies_to: AppliesTo::Every,
    },
    SharedResponse {
        status: "413",
        name: "PayloadTooLarge",
        description: "Request body exceeds 256 KiB",
        applies_to: AppliesTo::WithBody,
    },
    SharedResponse {
        status: "415",
        name: "UnsupportedMediaType",
        description: "Request body is not declared as `application/json`",
        applies_to: AppliesTo::WithBody,
    },
    SharedResponse {
        status: "500",
        name: "InternalServerError",
        description: "Unexpected server or storage failure",
        applies_to: AppliesTo::Fallible,
    },
    SharedResponse {
        status: "503",
        name: "ServiceUnavailable",
        description: "Server is overloaded or the identity store is unavailable",
        applies_to: AppliesTo::Every,
    },
    SharedResponse {
        status: "504",
        name: "GatewayTimeout",
        description: "Request exceeded the server timeout",
        applies_to: AppliesTo::Every,
    },
];

/// Operations that compute their answer from the request and the session
/// alone, so nothing in them can fail on the server's side.
const INFALLIBLE: [&str; 4] = ["me", "convert_workflow", "parse_skill", "validate_workflow"];

const LOAD_SHED_RETRY: &str = "Seconds to wait when the server shed the request under load";

/// Finishes the generated document. Documents what extractors, middleware and `ApiError` do to every response, so handler
/// annotations list only their own outcomes and cannot drift from the shared behaviour.
pub(crate) fn document_shared_responses(openapi: &mut utoipa::openapi::OpenApi) {
    close_tagged_unions(openapi);
    for (path, item) in &mut openapi.paths.paths {
        let operations = [
            &mut item.get,
            &mut item.put,
            &mut item.post,
            &mut item.delete,
            &mut item.patch,
        ];
        for operation in operations.into_iter().flatten() {
            if path.starts_with("/v1/") {
                add_shared_errors(operation);
            } else if path.starts_with("/webhooks/") {
                add_webhook_shared_errors(operation);
            }
            for (status, response) in &mut operation.responses.responses {
                if let RefOr::T(response) = response {
                    complete_response(status, response);
                }
            }
        }
    }

    let components = openapi.components.get_or_insert_with(Default::default);
    for shared in &SHARED_RESPONSES {
        let mut response = ResponseBuilder::new()
            .description(shared.description)
            .content(
                PROBLEM_JSON,
                Content::new(Some(Ref::from_schema_name(ProblemDetails::name()))),
            )
            .build();
        complete_response(shared.status, &mut response);
        if shared.status == "503" {
            add_retry_after(&mut response, LOAD_SHED_RETRY);
        }
        components
            .responses
            .insert(shared.name.to_owned(), response.into());
    }
}

/// Adds the shared errors the handler did not describe itself.
fn add_shared_errors(operation: &mut Operation) {
    let parameters = operation.parameters.as_deref().unwrap_or_default();
    let has_body = operation.request_body.is_some();
    let has_input = has_body || !parameters.is_empty();
    let is_idempotent = parameters.iter().any(|p| p.name == "Idempotency-Key");

    let responses = &mut operation.responses.responses;
    if is_idempotent && let Some(RefOr::T(conflict)) = responses.get_mut("409") {
        add_retry_after(
            conflict,
            "Seconds to wait while the same idempotency key is still in progress",
        );
    }
    if let Some(RefOr::T(unavailable)) = responses.get_mut("503") {
        add_retry_after(unavailable, LOAD_SHED_RETRY);
    }
    for shared in &SHARED_RESPONSES {
        let applies = match shared.applies_to {
            AppliesTo::Every => true,
            AppliesTo::Fallible => !operation
                .operation_id
                .as_deref()
                .is_some_and(|id| INFALLIBLE.contains(&id)),
            AppliesTo::WithParametersOrBody => has_input,
            AppliesTo::WithBody => has_body,
        };
        if applies {
            responses
                .entry(shared.status.to_owned())
                .or_insert_with(|| Ref::from_response_name(shared.name).into());
        }
    }
}

/// Adds the shared middleware error `$ref`s (`413`, `503`, `504`) to `/webhooks/*`
/// routes, which run outside Bearer auth with their own bulkhead and body limit.
fn add_webhook_shared_errors(operation: &mut Operation) {
    let responses = &mut operation.responses.responses;
    for (status, name) in [
        ("413", "PayloadTooLarge"),
        ("503", "ServiceUnavailable"),
        ("504", "GatewayTimeout"),
    ] {
        responses
            .entry(status.to_owned())
            .or_insert_with(|| Ref::from_response_name(name).into());
    }
}

/// Applies the problem media type and the headers the server sends with `status`.
fn complete_response(status: &str, response: &mut Response) {
    let problem = RefOr::Ref(Ref::from_schema_name(ProblemDetails::name()));
    response.content = std::mem::take(&mut response.content)
        .into_iter()
        .map(|(media_type, content)| {
            if content.schema.as_ref() == Some(&problem) {
                (PROBLEM_JSON.to_owned(), content)
            } else {
                (media_type, content)
            }
        })
        .collect();

    let headers = &mut response.headers;
    headers.insert(
        "X-Request-Id".to_owned(),
        HeaderBuilder::new()
            .description(Some("Request correlation id, echoed or generated"))
            .build(),
    );
    if status == "401" {
        headers.insert(
            "WWW-Authenticate".to_owned(),
            HeaderBuilder::new()
                .description(Some("Always `Bearer`"))
                .build(),
        );
    }
}

fn add_retry_after(response: &mut Response, description: &str) {
    response.headers.insert(
        "Retry-After".to_owned(),
        HeaderBuilder::new()
            .schema(ObjectBuilder::new().schema_type(Type::Integer))
            .description(Some(description))
            .build(),
    );
}
