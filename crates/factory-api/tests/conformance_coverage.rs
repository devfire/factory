//! The coverage gate: every documented `(operationId, status)` pair must have
//! been answered by a test and found conforming. Run it after the whole suite
//! has written its records (see the `pg` job in `.github/workflows/ci.yml`):
//!
//! ```sh
//! export CONFORMANCE_DIR=$(mktemp -d)
//! cargo test --workspace
//! cargo test -p factory-api --test conformance_coverage -- --ignored
//! ```

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use std::collections::BTreeSet;
use std::path::Path;

use axum::body::Bytes;
use axum::http::Response;
use common::conformance::{Spec, assert_conforms};
use serde_json::{Value, json};

/// Statuses produced by middleware and extractors shared by every route. Where
/// an operation documents one as a `$ref` to `components.responses`, exercising
/// it on any route covers it. A response an operation describes itself is its
/// own outcome and must be exercised on that operation.
const SHARED_STATUSES: [u64; 4] = [413, 415, 503, 504];

/// Documented pairs no test can provoke: `(operationId, status, reason)`. An
/// entry that is exercised, or no longer documented, fails the gate.
const UNEXERCISED: [(&str, u64, &str); 0] = [];

/// Everything wrong with `records` as evidence for `spec`.
fn problems(spec: &Spec, records: &[Value], allowed: &[(&str, u64, &str)]) -> Vec<String> {
    let mut problems = Vec::new();
    let mut exercised = BTreeSet::new();
    let mut statuses = BTreeSet::new();
    for record in records {
        if let Some(violation) = record["violation"].as_str() {
            problems.push(format!("violation: {violation}"));
        } else {
            let id = record["operation_id"].as_str().expect("operation_id");
            let status = record["status"].as_u64().expect("status");
            exercised.insert((id.to_owned(), status));
            statuses.insert(status);
        }
    }

    let mut documented = BTreeSet::new();
    for operation in spec.operations() {
        let responses = operation.value["responses"].as_object().expect("responses");
        for (status, response) in responses {
            let status: u64 = status.parse().expect("numeric status");
            let pair = (operation.id.to_owned(), status);
            documented.insert(pair.clone());
            let shared = response.get("$ref").is_some() && SHARED_STATUSES.contains(&status);
            let covered = exercised.contains(&pair) || (shared && statuses.contains(&status));
            let listed = allowed
                .iter()
                .any(|(id, s, _)| *id == operation.id && *s == status);
            if !covered && !listed {
                problems.push(format!("never exercised: {} -> {status}", operation.id));
            }
        }
    }
    for (id, status, _) in allowed {
        let pair = ((*id).to_owned(), *status);
        if exercised.contains(&pair) {
            problems.push(format!(
                "stale allowlist entry, now exercised: {id} -> {status}"
            ));
        } else if !documented.contains(&pair) {
            problems.push(format!(
                "stale allowlist entry, not documented: {id} -> {status}"
            ));
        }
    }
    problems
}

fn read_records(dir: &Path) -> Vec<Value> {
    let mut records = Vec::new();
    for entry in std::fs::read_dir(dir).expect("read CONFORMANCE_DIR") {
        let path = entry.expect("directory entry").path();
        if path.extension().is_some_and(|e| e == "jsonl") {
            let text = std::fs::read_to_string(&path).expect("read record file");
            records.extend(
                text.lines()
                    .map(|line| serde_json::from_str(line).expect("conformance record")),
            );
        }
    }
    records
}

#[test]
#[ignore = "needs the records of a full test run; see the module docs"]
fn every_documented_operation_status_was_exercised() {
    let dir = std::env::var_os("CONFORMANCE_DIR").expect("CONFORMANCE_DIR is not set");
    let records = read_records(Path::new(&dir));
    assert!(!records.is_empty(), "no conformance records in {dir:?}");
    let problems = problems(Spec::checked_in(), &records, &UNEXERCISED);
    assert!(
        problems.is_empty(),
        "{} coverage problem(s):\n{}",
        problems.len(),
        problems.join("\n")
    );
}

// The checks below keep the gate and the validator honest: each must reject.

fn sample_spec() -> Spec {
    Spec::from_value(json!({
        "paths": { "/v1/things": { "get": {
            "operationId": "list_things",
            "responses": {
                "200": {
                    "headers": { "X-Request-Id": {} },
                    "content": { "application/json": { "schema": {
                        "$ref": "#/components/schemas/Thing"
                    }}}
                },
                "204": {},
                "503": { "$ref": "#/components/responses/Unavailable" }
            }
        }}},
        "components": {
            "schemas": { "Thing": {
                "type": "object",
                "required": ["id"],
                "properties": { "id": { "type": "string", "format": "uuid" } }
            }},
            "responses": { "Unavailable": {} }
        }
    }))
}

#[test]
fn gate_reports_missing_violating_and_stale_entries() {
    let spec = sample_spec();
    let seen = |id: &str, status: u64| json!({ "operation_id": id, "status": status });
    let all = [
        seen("list_things", 200),
        seen("list_things", 204),
        // Shared: any route's 503 covers the `$ref`.
        seen("other", 503),
    ];
    assert_eq!(problems(&spec, &all, &[]), Vec::<String>::new());

    assert_eq!(
        problems(&spec, &all[1..], &[]),
        ["never exercised: list_things -> 200"]
    );
    assert_eq!(
        problems(&spec, &all[..2], &[]),
        ["never exercised: list_things -> 503"]
    );
    assert_eq!(
        problems(
            &spec,
            &[all.as_slice(), &[json!({ "violation": "x" })]].concat(),
            &[]
        ),
        ["violation: x"]
    );
    assert_eq!(
        problems(
            &spec,
            &all,
            &[("list_things", 204, "r"), ("gone", 500, "r")]
        ),
        [
            "stale allowlist entry, now exercised: list_things -> 204",
            "stale allowlist entry, not documented: gone -> 500",
        ]
    );
}

fn response(status: u16, headers: &[(&str, &str)], body: &str) -> Response<Bytes> {
    let mut builder = Response::builder().status(status);
    for (name, value) in headers {
        builder = builder.header(*name, *value);
    }
    builder.body(Bytes::from(body.to_owned())).unwrap()
}

#[test]
fn assert_conforms_rejects_each_kind_of_drift() {
    let spec = sample_spec();
    let json = ("content-type", "application/json");
    let id = ("x-request-id", "r");
    let good = r#"{"id":"00000000-0000-0000-0000-000000000000"}"#;
    assert_conforms(&spec, "list_things", &response(200, &[json, id], good));

    for (name, operation, bad) in [
        ("operation", "nope", response(200, &[json, id], good)),
        ("status", "list_things", response(201, &[json, id], good)),
        ("header", "list_things", response(200, &[json], good)),
        (
            "content type",
            "list_things",
            response(
                200,
                &[("content-type", "application/json; charset=utf-8"), id],
                good,
            ),
        ),
        ("required", "list_things", response(200, &[json, id], "{}")),
        (
            "format",
            "list_things",
            response(200, &[json, id], r#"{"id":"1"}"#),
        ),
        ("body", "list_things", response(204, &[], "x")),
    ] {
        let check = std::panic::AssertUnwindSafe(|| assert_conforms(&spec, operation, &bad));
        let caught = std::panic::catch_unwind(check);
        assert!(caught.is_err(), "{name} drift was accepted");
    }
}
