use crate::error::DomainError;
use crate::ids::{RelativeArtifactPath, StateName, TaskId};
use crate::model::TaskOutcome;
use crate::ports::NewArtifact;
use factory_dsl::TaskAction;

/// Maximum inline byte budget for task `stdout` stored directly in `output_json` (8 KiB).
///
/// Non-empty `OmpYolo` JSONL transcripts are always offloaded to an artifact so raw
/// transcripts stay downloadable without bloating `output_json`. Other task actions
/// keep `stdout` inline up to this limit and offload overflow to a `.log` artifact.
pub const MAX_INLINE_STDOUT_BYTES: usize = 8 * 1024;

/// Maximum inline byte budget for serialized `structured_output` stored directly
/// in `output_json` (16 KiB). Larger payloads are offloaded to a `.json` artifact.
pub const MAX_INLINE_STRUCTURED_OUTPUT_BYTES: usize = 16 * 1024;

/// Bounded `output_json` metadata and staged artifacts ready for atomic persistence.
pub(super) struct PreparedTaskOutput {
    pub(super) output_json: serde_json::Value,
    pub(super) artifacts: Vec<NewArtifact>,
}

/// The raw `omp` transcript of one attempt as a downloadable artifact. The
/// attempt number keeps a retry from hiding an earlier attempt's transcript.
///
/// # Errors
///
/// Returns [`DomainError`] on an invalid path or an oversized transcript.
pub(super) fn omp_transcript(
    state_name: &StateName,
    task_id: TaskId,
    attempt_number: u32,
    stdout: String,
) -> Result<NewArtifact, DomainError> {
    let rel_path = RelativeArtifactPath::parse(&format!(
        "logs/{state_name}-{task_id}-attempt-{attempt_number}-stdout.jsonl"
    ))?;
    NewArtifact::new(rel_path, "application/x-ndjson", stdout.into_bytes())
}

/// Converts a completed [`TaskOutcome`] into a bounded `output_json` payload and
/// staged [`NewArtifact`]s, offloading raw `OmpYolo` JSONL transcripts and any
/// oversized `stdout` or `structured_output` payloads.
///
/// Callers must pass an already-redacted [`TaskOutcome`] (as produced by the
/// sandbox harness) so secrets are scrubbed before artifact persistence.
///
/// # Errors
///
/// Returns [`DomainError`] if a generated log path is invalid or any artifact
/// exceeds [`crate::model::MAX_ARTIFACT_BYTES`].
pub(super) fn prepare_task_output(
    state_name: &StateName,
    task_id: TaskId,
    attempt_number: u32,
    action: &TaskAction,
    outcome: TaskOutcome,
) -> Result<PreparedTaskOutput, DomainError> {
    let mut artifacts = Vec::with_capacity(outcome.collected_artifacts.len() + 2);
    for (rel_path, body) in outcome.collected_artifacts {
        let content_type = infer_content_type(&rel_path.as_str());
        artifacts.push(NewArtifact::new(rel_path, content_type, body)?);
    }

    let is_omp = match action {
        TaskAction::OmpYolo { .. } => true,
        TaskAction::Command { .. } | TaskAction::GitPublish { .. } => false,
    };

    let (inline_stdout, stdout_artifact_ref) = if !outcome.stdout.is_empty()
        && (is_omp || outcome.stdout.len() > MAX_INLINE_STDOUT_BYTES)
    {
        let artifact = if is_omp {
            omp_transcript(state_name, task_id, attempt_number, outcome.stdout)?
        } else {
            let rel_path =
                RelativeArtifactPath::parse(&format!("logs/{state_name}-{task_id}-stdout.log"))?;
            NewArtifact::new(
                rel_path,
                "text/plain; charset=utf-8",
                outcome.stdout.into_bytes(),
            )?
        };
        let ref_json = artifact_ref_json(&artifact);
        artifacts.push(artifact);
        (None, Some(ref_json))
    } else {
        (Some(outcome.stdout), None)
    };

    let (inline_structured_output, structured_output_artifact_ref) = match outcome.structured_output
    {
        Some(value) => match serde_json::to_vec(&value) {
            Ok(bytes) if bytes.len() > MAX_INLINE_STRUCTURED_OUTPUT_BYTES => {
                let rel_path = RelativeArtifactPath::parse(&format!(
                    "logs/{state_name}-{task_id}-structured-output.json"
                ))?;
                let artifact = NewArtifact::new(rel_path, "application/json", bytes)?;
                let ref_json = artifact_ref_json(&artifact);
                artifacts.push(artifact);
                (None, Some(ref_json))
            }
            Ok(_) | Err(_) => (Some(value), None),
        },
        None => (None, None),
    };

    let mut obj = serde_json::Map::new();
    obj.insert("exit_code".to_owned(), serde_json::json!(outcome.exit_code));
    obj.insert("cost_usd".to_owned(), serde_json::json!(outcome.cost_usd));
    obj.insert(
        "structured_output".to_owned(),
        serde_json::json!(inline_structured_output),
    );
    if let Some(ref_json) = structured_output_artifact_ref {
        obj.insert("structured_output_artifact".to_owned(), ref_json);
    }
    if let Some(stdout) = inline_stdout {
        obj.insert("stdout".to_owned(), serde_json::Value::String(stdout));
    }
    if let Some(ref_json) = stdout_artifact_ref {
        obj.insert("stdout_artifact".to_owned(), ref_json);
    }
    if !artifacts.is_empty() {
        let refs = artifacts.iter().map(artifact_ref_json).collect();
        obj.insert("artifacts".to_owned(), serde_json::Value::Array(refs));
    }
    obj.insert(
        "output_revision_ref".to_owned(),
        serde_json::json!(outcome.published_revision.as_ref().map(|p| &p.revision_ref)),
    );
    obj.insert(
        "output_commit_sha".to_owned(),
        serde_json::json!(outcome.published_revision.as_ref().map(|p| &p.commit)),
    );
    obj.insert(
        "change_request_url".to_owned(),
        serde_json::json!(outcome.change_request_url),
    );

    Ok(PreparedTaskOutput {
        output_json: serde_json::Value::Object(obj),
        artifacts,
    })
}

pub(super) fn artifact_ref_json(artifact: &NewArtifact) -> serde_json::Value {
    serde_json::json!({
        "id": artifact.id(),
        "logical_path": artifact.logical_path().as_str(),
        "content_type": artifact.content_type(),
        "sha256": artifact.sha256().as_str(),
        "size_bytes": artifact.body().len(),
    })
}

fn infer_content_type(path: &str) -> &'static str {
    let extension = std::path::Path::new(path).extension();
    if extension.is_some_and(|ext| ext.eq_ignore_ascii_case("md")) {
        "text/markdown"
    } else if extension.is_some_and(|ext| ext.eq_ignore_ascii_case("json")) {
        "application/json"
    } else if extension.is_some_and(|ext| ext.eq_ignore_ascii_case("jsonl")) {
        "application/x-ndjson"
    } else {
        "application/octet-stream"
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::CostUsd;
    use factory_dsl::{CommandAction, NetworkPolicy, OmpYoloAction, WorkspaceAccess};
    use std::collections::BTreeMap;

    fn sample_outcome(stdout: String, structured_output: Option<serde_json::Value>) -> TaskOutcome {
        TaskOutcome {
            exit_code: 0,
            stdout,
            stderr: String::new(),
            cost_usd: Some(CostUsd::try_from_micros(250_000).unwrap()),
            structured_output,
            collected_artifacts: Vec::new(),
            published_revision: Some(crate::model::PublishedRevision {
                revision_ref: "refs/factory/runs/r1/rev1".to_owned(),
                commit: crate::ids::CommitSha::parse("deadbeef00000000000000000000000000000000")
                    .unwrap(),
            }),
            change_request_url: None,
            llm_provider_costs: Vec::new(),
            llm_provider_id: None,
        }
    }

    #[test]
    fn omp_large_jsonl_transcript_is_offloaded_and_output_json_stays_bounded() {
        let state = StateName::parse("PlanRevise").unwrap();
        let task_id = TaskId::new();
        let action = TaskAction::OmpYolo(OmpYoloAction {
            prompt: "revise plan".to_owned(),
            model: "anthropic/claude-sonnet-4".to_owned(),
            llm_provider_ref: None,
            mcp_servers: Vec::new(),
            skills: None,
            output_schema: None,
            workspace: WorkspaceAccess::ReadOnly,
            network: NetworkPolicy::Enabled,
            max_output_bytes: None,
            inputs: Vec::new(),
            outputs: Vec::new(),
            require_approval_binding: false,
            publish_revision: false,
            include_workflow_snapshot: false,
        });
        let chunk = format!(
            "{{\"type\":\"message_update\",\"delta\":\"{}\",\"token\":\"[REDACTED]\"}}\n",
            "a".repeat(4096)
        );
        let raw_jsonl = chunk.repeat(700); // ~2.9 MB transcript
        assert!(raw_jsonl.len() > 2 * 1024 * 1024);

        let prepared = prepare_task_output(
            &state,
            task_id,
            1,
            &action,
            sample_outcome(
                raw_jsonl.clone(),
                Some(serde_json::json!({"verdict": "approve"})),
            ),
        )
        .unwrap();

        let serialized_len = serde_json::to_vec(&prepared.output_json).unwrap().len();
        assert!(
            serialized_len < 4 * 1024,
            "output_json was {serialized_len} bytes"
        );
        assert!(prepared.output_json.get("stdout").is_none());
        assert_eq!(
            prepared.output_json["structured_output"],
            serde_json::json!({"verdict": "approve"})
        );
        let expected_path = format!("logs/PlanRevise-{task_id}-attempt-1-stdout.jsonl");
        assert_eq!(
            prepared.output_json["stdout_artifact"]["logical_path"],
            expected_path
        );
        assert_eq!(
            prepared.output_json["stdout_artifact"]["content_type"],
            "application/x-ndjson"
        );
        assert_eq!(prepared.artifacts.len(), 1);
        assert_eq!(prepared.artifacts[0].logical_path().as_str(), expected_path);
        assert_eq!(prepared.artifacts[0].body(), raw_jsonl.as_bytes());
    }

    #[test]
    fn command_stdout_inline_under_limit_and_offloaded_over_limit() {
        let state = StateName::parse("Verify").unwrap();
        let task_id = TaskId::new();
        let action = TaskAction::Command(CommandAction {
            argv: vec!["pytest".to_owned()],
            env: BTreeMap::new(),
            workspace: WorkspaceAccess::ReadOnly,
            network: NetworkPolicy::Disabled,
            max_output_bytes: None,
            inputs: Vec::new(),
            outputs: Vec::new(),
            publish_revision: false,
        });

        let small = prepare_task_output(
            &state,
            task_id,
            1,
            &action,
            sample_outcome("18 passed\n".to_owned(), None),
        )
        .unwrap();
        assert_eq!(small.output_json["stdout"], "18 passed\n");
        assert!(small.output_json.get("stdout_artifact").is_none());
        assert!(small.artifacts.is_empty());

        let big_stdout = "x".repeat(MAX_INLINE_STDOUT_BYTES + 1);
        let big_structured = serde_json::json!({
            "blob": "y".repeat(MAX_INLINE_STRUCTURED_OUTPUT_BYTES + 1)
        });
        let big = prepare_task_output(
            &state,
            task_id,
            1,
            &action,
            sample_outcome(big_stdout.clone(), Some(big_structured)),
        )
        .unwrap();
        assert!(big.output_json.get("stdout").is_none());
        assert!(big.output_json["structured_output"].is_null());
        assert_eq!(
            big.output_json["stdout_artifact"]["logical_path"],
            format!("logs/Verify-{task_id}-stdout.log")
        );
        assert_eq!(
            big.output_json["structured_output_artifact"]["logical_path"],
            format!("logs/Verify-{task_id}-structured-output.json")
        );
        assert_eq!(big.artifacts.len(), 2);
        assert_eq!(big.artifacts[0].body(), big_stdout.as_bytes());
    }
}
