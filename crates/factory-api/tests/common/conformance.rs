//! Runtime conformance of live responses with the checked-in `api/openapi.yaml`.
//!
//! Every test router comes from [`super::build_router`], so each response the
//! suite provokes is validated against the spec.

#![allow(clippy::indexing_slicing)]

use std::sync::LazyLock;

use axum::Router;
use axum::body::{Body, Bytes, to_bytes};
use axum::extract::{MatchedPath, Request};
use axum::http::{Method, Response, header};
use axum::middleware::{self, Next};
use serde_json::{Value, json};

/// Documented headers a response carries only under the condition their
/// description states; every other documented header is mandatory.
const CONDITIONAL_HEADERS: [(&str, &str); 2] = [("409", "Retry-After"), ("503", "Retry-After")];

const EVENT_STREAM: &str = "text/event-stream";

pub struct Spec {
    doc: Value,
}

/// One documented operation.
pub struct Operation<'a> {
    pub path: &'a str,
    pub method: Method,
    pub id: &'a str,
    pub value: &'a Value,
}

impl Spec {
    pub fn checked_in() -> &'static Self {
        static SPEC: LazyLock<Spec> = LazyLock::new(|| {
            let yaml = include_str!("../../../../api/openapi.yaml");
            Spec::from_value(serde_saphyr::from_str(yaml).expect("parse api/openapi.yaml"))
        });
        &SPEC
    }

    pub fn from_value(doc: Value) -> Self {
        Self { doc }
    }

    pub fn operations(&self) -> Vec<Operation<'_>> {
        let paths = self.doc["paths"].as_object().expect("spec paths");
        let mut operations = Vec::new();
        for (path, item) in paths {
            for (method, value) in item.as_object().expect("path item") {
                let Ok(method) = Method::from_bytes(method.to_uppercase().as_bytes()) else {
                    continue;
                };
                let id = value["operationId"].as_str().expect("operationId");
                operations.push(Operation {
                    path,
                    method,
                    id,
                    value,
                });
            }
        }
        operations
    }

    fn operation(&self, id: &str) -> Option<Operation<'_>> {
        self.operations().into_iter().find(|op| op.id == id)
    }

    /// The response object documented at `value`, following a
    /// `components.responses` reference.
    pub fn resolve<'a>(&'a self, value: &'a Value) -> &'a Value {
        match value["$ref"].as_str() {
            Some(reference) => self
                .doc
                .pointer(reference.trim_start_matches('#'))
                .unwrap_or_else(|| panic!("dangling reference {reference}")),
            None => value,
        }
    }

    fn check(&self, id: &str, response: &Response<Bytes>) -> Result<(), String> {
        let operation = self
            .operation(id)
            .ok_or_else(|| format!("no operation `{id}` is documented"))?;
        let code = response.status();
        let status = code.as_str();
        let documented = operation.value["responses"]
            .get(status)
            .ok_or_else(|| format!("status {status} is not documented"))?;
        let documented = self.resolve(documented);

        if let Some(headers) = documented["headers"].as_object() {
            for name in headers.keys() {
                let conditional = CONDITIONAL_HEADERS
                    .iter()
                    .any(|(s, h)| *s == status && h.eq_ignore_ascii_case(name));
                if !conditional && !response.headers().contains_key(name.as_str()) {
                    return Err(format!("documented header `{name}` is missing"));
                }
            }
        }

        let content_type = response
            .headers()
            .get(header::CONTENT_TYPE)
            .map(|v| v.to_str().unwrap_or("<not ASCII>"));
        let Some(content) = documented["content"].as_object() else {
            return match content_type {
                None if response.body().is_empty() => Ok(()),
                _ => Err(format!(
                    "no body is documented, got Content-Type {content_type:?} and {} bytes",
                    response.body().len()
                )),
            };
        };
        let content_type = content_type.ok_or("Content-Type is missing")?;
        let media = content.get(content_type).ok_or_else(|| {
            format!(
                "Content-Type `{content_type}` is not documented (expected one of {:?})",
                content.keys().collect::<Vec<_>>()
            )
        })?;
        if content_type == "application/json" || content_type.ends_with("+json") {
            let body: Value = serde_json::from_slice(response.body())
                .map_err(|e| format!("body is not JSON: {e}"))?;
            self.validate(&media["schema"], &body)?;
        }
        Ok(())
    }

    fn validate(&self, schema: &Value, body: &Value) -> Result<(), String> {
        if schema.is_null() {
            return Err("a JSON response documents no schema".to_owned());
        }
        // `components` rides along so `#/components/...` references resolve.
        let root = json!({ "allOf": [schema], "components": self.doc["components"] });
        let validator = jsonschema::draft202012::options()
            .should_validate_formats(true)
            .build(&root)
            .map_err(|e| format!("invalid response schema: {e}"))?;
        let errors: Vec<String> = validator
            .iter_errors(body)
            .map(|e| format!("at `{}`: {e}", e.instance_path()))
            .collect();
        if errors.is_empty() {
            Ok(())
        } else {
            // The body itself is left out: it may carry credentials.
            Err(format!(
                "body does not match the schema: {}",
                errors.join("; ")
            ))
        }
    }
}

/// Fails unless `response` is documented for `operation_id` — status,
/// `Content-Type`, headers and JSON body.
/// An event stream's body is never read, so pass it empty.
pub fn assert_conforms(spec: &Spec, operation_id: &str, response: &Response<Bytes>) {
    let status = response.status().as_u16();
    if let Err(violation) = spec.check(operation_id, response) {
        panic!(
            "response does not conform to api/openapi.yaml: {operation_id} -> {status}: {violation}"
        );
    }
}

/// Wraps `router` so every response of a routed request is checked.
pub fn conforming(router: Router) -> Router {
    router.layer(middleware::from_fn(check_response))
}

async fn check_response(req: Request, next: Next) -> axum::response::Response {
    let route = req
        .extensions()
        .get::<MatchedPath>()
        .map(|p| p.as_str().to_owned());
    let method = req.method().clone();
    let res = next.run(req).await;
    // Unrouted requests (the 404 fallback) and methods a path does not serve
    // belong to no operation.
    let Some(route) = route else { return res };
    if res.status() == axum::http::StatusCode::METHOD_NOT_ALLOWED {
        return res;
    }
    let spec = Spec::checked_in();
    let Some(operation) = spec
        .operations()
        .into_iter()
        .find(|op| op.path == route && op.method == method)
    else {
        panic!("route {method} {route} is missing from api/openapi.yaml");
    };

    let (parts, body) = res.into_parts();
    let stream = parts
        .headers
        .get(header::CONTENT_TYPE)
        .is_some_and(|v| v == EVENT_STREAM);
    let (checked, forwarded) = if stream {
        (Bytes::new(), body)
    } else {
        let bytes = to_bytes(body, usize::MAX)
            .await
            .expect("read response body");
        (bytes.clone(), Body::from(bytes))
    };
    let mut response = Response::new(checked);
    *response.status_mut() = parts.status;
    *response.headers_mut() = parts.headers.clone();
    assert_conforms(spec, operation.id, &response);
    Response::from_parts(parts, forwarded)
}
