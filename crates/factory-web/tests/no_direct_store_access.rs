//! The Web UI reaches control-plane data only through `factory_api::services`,
//! so it cannot drift from `/v1` in tenancy, RBAC, validation or metrics.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::fs;
use std::path::{Path, PathBuf};

/// `ApiState` fields behind the services, and `AuthState`'s copy of one.
const STORES: &[&str] = &[
    "run_store",
    "run_control",
    "workflow_store",
    "artifact_store",
    "skill_store",
    "llm_provider_store",
    "mcp_store",
    "mcp_admin_store",
    "repository_store",
    "work_item_store",
    "intake_rule_store",
    "schedule_store",
    "schedule_store",
    "intake_source_store",
    "webhook_delivery_store",
    "status_outbox_store",
];

fn rust_files(dir: &Path, out: &mut Vec<PathBuf>) {
    for entry in fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            rust_files(&path, out);
        } else if path.extension().is_some_and(|ext| ext == "rs") {
            out.push(path);
        }
    }
}

#[test]
fn web_ui_calls_no_store_directly() {
    let src = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let mut files = Vec::new();
    rust_files(&src, &mut files);
    assert!(files.len() > 10, "found no sources under {}", src.display());

    let mut offences = Vec::new();
    for path in files {
        let name = path.strip_prefix(&src).unwrap().display().to_string();
        // Unit tests build `AuthState` and fakes directly.
        if name.starts_with("tests/") {
            continue;
        }
        let source = fs::read_to_string(&path).unwrap();
        for (number, line) in source.lines().enumerate() {
            if STORES.iter().any(|store| line.contains(store)) {
                offences.push(format!("{name}:{}: {}", number + 1, line.trim()));
            }
        }
    }
    assert!(
        offences.is_empty(),
        "use a `factory_api::services` service instead of a store:\n{}",
        offences.join("\n")
    );
}
