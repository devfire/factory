//! The Web UI reaches control-plane data only through `factory_api::services`,
//! so it cannot drift from `/v1` in tenancy, RBAC, validation or metrics.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::fs;
use std::path::{Path, PathBuf};

/// `ApiState` fields behind the services, and `AuthState`'s copy of one.
const STORES: [&str; 8] = [
    "run_store",
    "run_control",
    "workflow_store",
    "artifact_store",
    "skill_store",
    "llm_provider_store",
    "mcp_store",
    "mcp_admin_store",
];

/// The LLM and MCP OAuth browser flows still use their stores; issue #235
/// moves them. Remove an entry once its file is clean.
const PENDING: [&str; 3] = ["llm_auth.rs", "mcp_auth.rs", "mcp_engine.rs"];

/// The composition root hands those flows their stores through `AuthState`
/// (also issue #235).
const PENDING_WIRING: [(&str, &str); 5] = [
    (
        "auth.rs",
        "pub mcp_admin_store: Option<Arc<dyn McpAdminStore>>,",
    ),
    (
        "auth.rs",
        "pub llm_provider_store: Option<Arc<dyn LlmProviderStore>>,",
    ),
    (
        "auth.rs",
        "/// MCP admin store (from `ApiState::mcp_store`); `None` disables MCP UI actions.",
    ),
    (
        "lib.rs",
        "llm_provider_store: Some(Arc::clone(&api_state.llm_provider_store)),",
    ),
    (
        "lib.rs",
        "mcp_admin_store: Some(Arc::clone(&api_state.mcp_store)),",
    ),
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
    let mut pending_seen = Vec::new();
    for path in files {
        let name = path.strip_prefix(&src).unwrap().display().to_string();
        // Unit tests build `AuthState` and fakes directly.
        if name.starts_with("tests/") {
            continue;
        }
        let source = fs::read_to_string(&path).unwrap();
        for (number, line) in source.lines().enumerate() {
            if !STORES.iter().any(|store| line.contains(store)) {
                continue;
            }
            if PENDING.contains(&name.as_str()) {
                pending_seen.push(name.clone());
            } else if !PENDING_WIRING.contains(&(name.as_str(), line.trim())) {
                offences.push(format!("{name}:{}: {}", number + 1, line.trim()));
            }
        }
    }
    assert!(
        offences.is_empty(),
        "use a `factory_api::services` service instead of a store:\n{}",
        offences.join("\n")
    );
    // A pending file that no longer names a store must leave the list.
    for file in PENDING {
        assert!(
            file == "mcp_engine.rs" || pending_seen.iter().any(|seen| seen == file),
            "{file} is clean: remove it from PENDING"
        );
    }
}
