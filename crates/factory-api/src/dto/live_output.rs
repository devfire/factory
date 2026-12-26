//! Wire shape of a running step's live output.

use factory_core::model::{LiveOutputChunk, ProcessStream};
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;
use uuid::Uuid;

/// Name of the SSE events carrying a [`TaskOutputResponse`].
pub const RUN_OUTPUT_EVENT: &str = "output";

/// Which stream of the step's process wrote the output.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum ProcessStreamDto {
    Stdout,
    Stderr,
}

/// A piece of a running step's redacted output.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct TaskOutputResponse {
    /// Increases per run. A jump means output was discarded in between.
    pub seq: i64,
    pub task_id: Uuid,
    pub attempt_id: Uuid,
    pub state_name: String,
    pub stream: ProcessStreamDto,
    pub content: String,
}

impl From<LiveOutputChunk> for TaskOutputResponse {
    fn from(chunk: LiveOutputChunk) -> Self {
        let LiveOutputChunk {
            seq,
            task_id,
            attempt_id,
            state_name,
            stream,
            content,
            ..
        } = chunk;
        Self {
            seq,
            task_id: task_id.as_uuid(),
            attempt_id: attempt_id.as_uuid(),
            state_name,
            stream: match stream {
                ProcessStream::Stdout => ProcessStreamDto::Stdout,
                ProcessStream::Stderr => ProcessStreamDto::Stderr,
            },
            content,
        }
    }
}
