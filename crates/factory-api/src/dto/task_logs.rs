use std::io;

use chrono::{DateTime, Utc};
use factory_core::model::{ArtifactSummary, TaskAttempt, WorkflowTask};

use super::{AttemptErrorKindDto, AttemptStatusDto};
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;
use uuid::Uuid;

/// Maximum UTF-8 bytes included in an inline JSON preview on API responses (4 KiB).
pub const MAX_API_JSON_PREVIEW_BYTES: usize = 4 * 1024;

/// Default chunk size when `offset` is provided without `limit` on task log downloads (64 KiB).
pub const DEFAULT_TASK_LOG_LIMIT_BYTES: u64 = 64 * 1024;

/// Maximum chunk size for paginated task log downloads (1 MiB).
pub const MAX_TASK_LOG_LIMIT_BYTES: u64 = 1024 * 1024;

/// Bounded preview of a JSON payload so list/detail endpoints stay small regardless of raw size.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct JsonPreviewResponse {
    /// UTF-8 preview prefix (at most 4096 bytes on API responses).
    pub preview: String,
    /// Complete serialized byte length of the underlying JSON value.
    pub total_bytes: u64,
    /// `true` when `preview` was truncated to stay within the byte budget.
    pub truncated: bool,
}

/// Source kind of a downloadable task log entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum TaskLogKind {
    InputJson,
    OutputJson,
    Artifact,
}

/// Metadata for a downloadable log or payload associated with a task.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct TaskLogMetadataResponse {
    /// Stable log identifier within the task (`input`, `output`, or artifact UUID).
    pub id: String,
    pub kind: TaskLogKind,
    pub logical_path: String,
    pub content_type: String,
    pub size_bytes: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sha256: Option<String>,
    /// API path for downloading this log (`GET /v1/runs/{run_id}/tasks/{task_id}/logs/{id}`).
    pub download_path: String,
}

/// Wire representation of one persisted `TaskAttempt`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct TaskAttemptResponse {
    pub id: Uuid,
    pub task_id: Uuid,
    pub attempt_number: u32,
    pub status: AttemptStatusDto,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exit_code: Option<i32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cost_micros_usd: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error_kind: Option<AttemptErrorKindDto>,
    pub started_at: DateTime<Utc>,
    pub finished_at: Option<DateTime<Utc>>,
}

impl From<&TaskAttempt> for TaskAttemptResponse {
    fn from(value: &TaskAttempt) -> Self {
        Self {
            id: value.id.as_uuid(),
            task_id: value.task_id.as_uuid(),
            attempt_number: value.attempt_number,
            status: value.status.into(),
            exit_code: value.exit_code,
            cost_micros_usd: value.cost_usd.map(factory_core::model::CostUsd::as_micros),
            error_kind: value.error_kind.map(Into::into),
            started_at: value.started_at,
            finished_at: value.finished_at,
        }
    }
}

/// Compact diagnostic summary attached to each task in `GET /v1/runs/{run_id}`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct TaskDiagnosticsResponse {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exit_code: Option<i32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cost_micros_usd: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub output_commit_sha: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub change_request_url: Option<String>,
    pub input_preview: JsonPreviewResponse,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub output_preview: Option<JsonPreviewResponse>,
    pub logs: Vec<TaskLogMetadataResponse>,
    /// Persisted attempts of this task, oldest first.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub attempts: Vec<TaskAttemptResponse>,
}

/// Response body for `GET /v1/runs/{run_id}/tasks/{task_id}/logs`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct TaskLogListResponse {
    pub run_id: Uuid,
    pub task_id: Uuid,
    pub logs: Vec<TaskLogMetadataResponse>,
}

/// Streaming writer that retains at most `max_bytes` while counting total bytes written.
struct BoundedPreviewWriter {
    buf: Vec<u8>,
    max_bytes: usize,
    total_bytes: u64,
    truncated: bool,
}

impl BoundedPreviewWriter {
    fn new(max_bytes: usize) -> Self {
        Self {
            buf: Vec::with_capacity(max_bytes.min(4096)),
            max_bytes,
            total_bytes: 0,
            truncated: false,
        }
    }

    fn finish(mut self) -> JsonPreviewResponse {
        // Trim any incomplete trailing UTF-8 sequence introduced by byte-level truncation.
        let valid_len = match std::str::from_utf8(&self.buf) {
            Ok(_) => self.buf.len(),
            Err(err) => err.valid_up_to(),
        };
        self.buf.truncate(valid_len);
        let preview = String::from_utf8(self.buf).unwrap_or_default();
        JsonPreviewResponse {
            preview,
            total_bytes: self.total_bytes,
            truncated: self.truncated,
        }
    }
}

impl io::Write for BoundedPreviewWriter {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        let len_u64 = u64::try_from(data.len()).unwrap_or(u64::MAX);
        self.total_bytes = self.total_bytes.saturating_add(len_u64);
        if self.buf.len() < self.max_bytes {
            let remaining = self.max_bytes - self.buf.len();
            let take = remaining.min(data.len());
            if let Some(prefix) = data.get(..take) {
                self.buf.extend_from_slice(prefix);
            }
            if take < data.len() {
                self.truncated = true;
            }
        } else if !data.is_empty() {
            self.truncated = true;
        }
        Ok(data.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// Renders a `serde_json::Value` into a bounded UTF-8 preview with O(`max_bytes`) memory.
#[must_use]
pub fn build_json_preview(
    value: &serde_json::Value,
    max_bytes: usize,
    pretty: bool,
) -> JsonPreviewResponse {
    let mut writer = BoundedPreviewWriter::new(max_bytes);
    let result = if pretty {
        serde_json::to_writer_pretty(&mut writer, value)
    } else {
        serde_json::to_writer(&mut writer, value)
    };
    if result.is_err() {
        return JsonPreviewResponse {
            preview: String::new(),
            total_bytes: 0,
            truncated: false,
        };
    }
    writer.finish()
}

/// Computes compact serialized byte length of a JSON value without allocating a buffer.
#[must_use]
pub fn json_compact_byte_len(value: &serde_json::Value) -> u64 {
    build_json_preview(value, 0, false).total_bytes
}

/// Builds the discoverable task log metadata list for a task and its artifacts.
#[must_use]
pub fn build_task_log_metadata(
    task: &WorkflowTask,
    task_artifacts: &[&ArtifactSummary],
) -> Vec<TaskLogMetadataResponse> {
    let run_id = task.run_id.as_uuid();
    let task_id = task.id.as_uuid();
    let mut logs = Vec::with_capacity(task_artifacts.len() + 2);

    if let Some(output) = &task.output_json {
        logs.push(TaskLogMetadataResponse {
            id: "output".to_owned(),
            kind: TaskLogKind::OutputJson,
            logical_path: "task/output.json".to_owned(),
            content_type: "application/json".to_owned(),
            size_bytes: json_compact_byte_len(output),
            sha256: None,
            download_path: format!("/v1/runs/{run_id}/tasks/{task_id}/logs/output"),
        });
    }

    logs.push(TaskLogMetadataResponse {
        id: "input".to_owned(),
        kind: TaskLogKind::InputJson,
        logical_path: "task/input.json".to_owned(),
        content_type: "application/json".to_owned(),
        size_bytes: json_compact_byte_len(&task.input_json),
        sha256: None,
        download_path: format!("/v1/runs/{run_id}/tasks/{task_id}/logs/input"),
    });

    for artifact in task_artifacts {
        let artifact_id = artifact.id.as_uuid();
        logs.push(TaskLogMetadataResponse {
            id: artifact_id.to_string(),
            kind: TaskLogKind::Artifact,
            logical_path: artifact.logical_path.as_str(),
            content_type: artifact.content_type.clone(),
            size_bytes: artifact.size_bytes,
            sha256: Some(artifact.sha256.as_str().to_owned()),
            download_path: format!("/v1/runs/{run_id}/tasks/{task_id}/logs/{artifact_id}"),
        });
    }

    logs
}

/// Builds the compact diagnostic summary for a task.
#[must_use]
pub fn build_task_diagnostics(
    task: &WorkflowTask,
    task_artifacts: &[&ArtifactSummary],
) -> TaskDiagnosticsResponse {
    build_task_diagnostics_with_attempts(task, task_artifacts, &[])
}

/// Builds the compact diagnostic summary for a task, including its attempts.
///
/// `exit_code` / `cost_micros_usd` fall back to the newest attempt when the
/// task's `output_json` does not carry them (the failed-step case, where the
/// catch payload omits both but `task_attempts` holds them).
#[must_use]
pub fn build_task_diagnostics_with_attempts(
    task: &WorkflowTask,
    task_artifacts: &[&ArtifactSummary],
    task_attempts: &[TaskAttempt],
) -> TaskDiagnosticsResponse {
    let output_obj = task
        .output_json
        .as_ref()
        .and_then(serde_json::Value::as_object);
    let latest_attempt: Option<&TaskAttempt> =
        task_attempts.iter().max_by_key(|a| a.attempt_number);
    let exit_code = output_obj
        .and_then(|o| o.get("exit_code"))
        .and_then(serde_json::Value::as_i64)
        .and_then(|v| i32::try_from(v).ok())
        .or_else(|| latest_attempt.and_then(|a| a.exit_code));
    let cost_micros_usd = output_obj
        .and_then(|o| o.get("cost_usd"))
        .and_then(|v| {
            v.as_i64().or_else(|| {
                v.as_object()
                    .and_then(|m| m.get("micros"))
                    .and_then(serde_json::Value::as_i64)
            })
        })
        .or_else(|| {
            latest_attempt.and_then(|a| a.cost_usd.map(factory_core::model::CostUsd::as_micros))
        });
    let output_commit_sha = output_obj
        .and_then(|o| o.get("output_commit_sha"))
        .and_then(serde_json::Value::as_str)
        .map(ToOwned::to_owned);
    let change_request_url = output_obj
        .and_then(|o| o.get("change_request_url"))
        .and_then(serde_json::Value::as_str)
        .map(ToOwned::to_owned);

    TaskDiagnosticsResponse {
        exit_code,
        cost_micros_usd,
        output_commit_sha,
        change_request_url,
        input_preview: build_json_preview(&task.input_json, MAX_API_JSON_PREVIEW_BYTES, false),
        output_preview: task
            .output_json
            .as_ref()
            .map(|v| build_json_preview(v, MAX_API_JSON_PREVIEW_BYTES, false)),
        logs: build_task_log_metadata(task, task_artifacts),
        attempts: {
            let mut wire: Vec<TaskAttemptResponse> = task_attempts
                .iter()
                .map(TaskAttemptResponse::from)
                .collect();
            wire.sort_by_key(|a| a.attempt_number);
            wire
        },
    }
}
