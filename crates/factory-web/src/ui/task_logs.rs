use axum::extract::{Extension, Path, Query, State};
use axum::response::Response;
use factory_api::dto::build_json_preview;
use factory_api::error::ApiError;
use factory_api::handlers::task_logs::{DownloadTaskLogQuery, load_task_log_response};
use factory_core::identity::AuthContext;
use uuid::Uuid;

use super::SanitizedHtml;
use crate::WebState;

/// Maximum UTF-8 bytes rendered inline for a task input/output preview in `run.html` (4 KiB).
pub(crate) const MAX_UI_TASK_JSON_PREVIEW_BYTES: usize = 4 * 1024;

/// Maximum UTF-8 bytes rendered inline for an event payload preview in `run.html` (2 KiB).
pub(crate) const MAX_UI_EVENT_PREVIEW_BYTES: usize = 2 * 1024;

/// Maximum events rendered per task in `run.html`.
pub(crate) const MAX_UI_TASK_EVENTS: usize = 100;

/// Maximum UTF-8 bytes rendered inline in `/ui/runs/{run_id}/artifacts/{artifact_id}` preview (64 KiB).
pub(crate) const MAX_UI_ARTIFACT_PREVIEW_BYTES: usize = 64 * 1024;

/// Bounded, template-ready preview of a JSON payload.
pub(crate) struct PreviewBlock {
    pub(crate) preview: String,
    pub(crate) total_size_label: String,
    pub(crate) truncated: bool,
}

impl PreviewBlock {
    #[must_use]
    pub(crate) fn from_json(value: &serde_json::Value, max_bytes: usize) -> Self {
        let preview = build_json_preview(value, max_bytes, true);
        Self {
            preview: preview.preview,
            total_size_label: format_bytes(preview.total_bytes),
            truncated: preview.truncated,
        }
    }
}

/// Bounded preview result for the artifact detail HTML view.
pub(crate) struct ArtifactPreview {
    pub(crate) markdown: Option<SanitizedHtml>,
    pub(crate) text: Option<String>,
    pub(crate) truncated: bool,
    pub(crate) size_label: String,
}

#[must_use]
pub(crate) fn build_artifact_preview(
    logical_path: &str,
    content_type: &str,
    body: &[u8],
) -> ArtifactPreview {
    let total_bytes = u64::try_from(body.len()).unwrap_or(u64::MAX);
    let size_label = format_bytes(total_bytes);
    let truncated = body.len() > MAX_UI_ARTIFACT_PREVIEW_BYTES;
    let slice = body
        .get(..body.len().min(MAX_UI_ARTIFACT_PREVIEW_BYTES))
        .unwrap_or_default();

    let text_prefix = match std::str::from_utf8(slice) {
        Ok(s) => Some(s),
        Err(err) if truncated && err.valid_up_to() > 0 => {
            std::str::from_utf8(slice.get(..err.valid_up_to()).unwrap_or_default()).ok()
        }
        Err(_) => None,
    };

    let Some(prefix) = text_prefix else {
        return ArtifactPreview {
            markdown: None,
            text: None,
            truncated: false,
            size_label,
        };
    };

    let is_json = content_type == "application/json"
        || std::path::Path::new(logical_path)
            .extension()
            .is_some_and(|ext| ext.eq_ignore_ascii_case("json"));
    let is_markdown = content_type == "text/markdown"
        || std::path::Path::new(logical_path)
            .extension()
            .is_some_and(|ext| ext.eq_ignore_ascii_case("md"));

    if is_json && !truncated {
        if let Ok(value) = serde_json::from_str::<serde_json::Value>(prefix) {
            let pretty = build_json_preview(&value, MAX_UI_ARTIFACT_PREVIEW_BYTES, true);
            return ArtifactPreview {
                markdown: None,
                text: Some(pretty.preview),
                truncated: pretty.truncated,
                size_label,
            };
        }
        return ArtifactPreview {
            markdown: None,
            text: Some(prefix.to_owned()),
            truncated: false,
            size_label,
        };
    }

    if is_markdown {
        return ArtifactPreview {
            markdown: Some(SanitizedHtml::from_markdown(prefix)),
            text: None,
            truncated,
            size_label,
        };
    }

    ArtifactPreview {
        markdown: None,
        text: Some(prefix.to_owned()),
        truncated,
        size_label,
    }
}

/// Formats a byte count into a concise human-readable label.
#[must_use]
#[allow(clippy::cast_precision_loss)]
pub(crate) fn format_bytes(bytes: u64) -> String {
    const KIB: u64 = 1024;
    const MIB: u64 = 1024 * 1024;
    if bytes >= MIB {
        format!("{:.2} MiB", bytes as f64 / MIB as f64)
    } else if bytes >= KIB {
        format!("{:.1} KiB", bytes as f64 / KIB as f64)
    } else {
        format!("{bytes} B")
    }
}

/// Cookie-authenticated browser download route for task logs, delegating to the
/// canonical `factory-api` tenant-authorized task log handler.
///
/// # Errors
///
/// Returns [`ApiError`] with `404` when the run, task, or log is missing or belongs
/// to another tenant, or `422` when pagination parameters are invalid.
pub async fn download_task_log(
    State(state): State<WebState>,
    Extension(auth): Extension<AuthContext>,
    Path((run_id, task_id, log_id)): Path<(Uuid, Uuid, String)>,
    Query(query): Query<DownloadTaskLogQuery>,
) -> Result<Response, ApiError> {
    load_task_log_response(&state.api, &auth, run_id, task_id, &log_id, &query).await
}
