use crate::error::DomainError;
use crate::ids::RelativeArtifactPath;
use crate::model::{ClaimedTask, HarnessCommand};
use crate::ports::{FailureMessage, NewArtifact};
use serde::Serialize;
use std::collections::BTreeMap;

/// Maximum byte length of `stdout_excerpt` or `stderr_excerpt` stored inside a
/// structured catch failure report artifact (8 KiB each).
pub const MAX_FAILURE_EXCERPT_BYTES: usize = 8 * 1024;

/// Effective command argv and environment executed by a `Command` task,
/// captured before handing the [`crate::model::HarnessRequest`] to the harness.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub(super) struct EffectiveCommand {
    pub(super) argv: Vec<String>,
    pub(super) env: BTreeMap<String, String>,
}

impl EffectiveCommand {
    pub(super) fn from_harness_command(cmd: &HarnessCommand) -> Option<Self> {
        match cmd {
            HarnessCommand::Command { argv, env, .. } => Some(Self {
                argv: argv.clone(),
                env: env.clone(),
            }),
            HarnessCommand::OmpYolo { .. } | HarnessCommand::GitPublish => None,
        }
    }
}

/// Raw execution evidence attached to a task failure so caught transitions can
/// persist a structured failure report artifact for downstream repair states.
pub(super) struct FailureEvidence<'a> {
    pub(super) exit_code: Option<i32>,
    pub(super) stdout: &'a str,
    pub(super) stderr: &'a str,
    pub(super) command: Option<&'a EffectiveCommand>,
}

#[derive(Serialize)]
struct FailureReport<'a> {
    state_name: &'a str,
    task_id: String,
    visit_index: u32,
    attempt_number: u32,
    error_code: &'a str,
    exit_code: Option<i32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    command: Option<&'a EffectiveCommand>,
    stdout_excerpt: &'a str,
    stdout_truncated: bool,
    stderr_excerpt: &'a str,
    stderr_truncated: bool,
    message: &'a str,
}

/// Builds a bounded, structured JSON failure report artifact at `logical_path`.
///
/// The harness redacts secrets from `stdout`/`stderr` before returning
/// [`crate::model::TaskOutcome`], and `command.env` only contains deterministic
/// DSL environment variables.
///
/// # Errors
///
/// Returns [`DomainError`] if `logical_path` is invalid or the serialized report
/// exceeds [`crate::model::MAX_ARTIFACT_BYTES`].
pub(super) fn build_failure_artifact(
    logical_path: &str,
    claimed: &ClaimedTask,
    attempt_number: u32,
    error_code: &str,
    message: &str,
    evidence: Option<&FailureEvidence<'_>>,
) -> Result<NewArtifact, DomainError> {
    let rel_path = RelativeArtifactPath::parse(logical_path)?;
    let (stdout_excerpt, stdout_truncated) = evidence.map_or(("", false), |e| {
        tail_utf8_excerpt(e.stdout, MAX_FAILURE_EXCERPT_BYTES)
    });
    let (stderr_excerpt, stderr_truncated) = evidence.map_or(("", false), |e| {
        tail_utf8_excerpt(e.stderr, MAX_FAILURE_EXCERPT_BYTES)
    });
    let report = FailureReport {
        state_name: claimed.task.state_name.as_str(),
        task_id: claimed.task.id.to_string(),
        visit_index: claimed.task.visit_index,
        attempt_number,
        error_code,
        exit_code: evidence.and_then(|e| e.exit_code),
        command: evidence.and_then(|e| e.command),
        stdout_excerpt,
        stdout_truncated,
        stderr_excerpt,
        stderr_truncated,
        message,
    };

    let body = serde_json::to_vec_pretty(&report).map_err(|err| DomainError::InvalidWorkflow {
        reason: format!("failed to serialize failure report artifact: {err}"),
    })?;
    NewArtifact::new(rel_path, "application/json", body)
}

/// Builds a bounded `output_json` payload for a caught task completion.
pub(super) fn build_catch_output_payload(
    state_name: &str,
    error_code: &str,
    message: &str,
    artifacts: &[NewArtifact],
) -> serde_json::Value {
    let mut obj = serde_json::Map::new();
    obj.insert("error_code".to_owned(), serde_json::json!(error_code));
    obj.insert("message".to_owned(), serde_json::json!(message));
    obj.insert("caught_from".to_owned(), serde_json::json!(state_name));
    if !artifacts.is_empty() {
        let refs = artifacts
            .iter()
            .map(|a| {
                serde_json::json!({
                    "id": a.id(),
                    "logical_path": a.logical_path().as_str(),
                    "content_type": a.content_type(),
                    "sha256": a.sha256().as_str(),
                    "size_bytes": a.body().len(),
                })
            })
            .collect();
        obj.insert("artifacts".to_owned(), serde_json::Value::Array(refs));
    }
    serde_json::Value::Object(obj)
}

/// Builds the failure message for a non-zero exit, keeping the tail of
/// `stderr` (where the error usually is). When `stderr` does not fit, the whole
/// stream is also returned as a downloadable log artifact.
///
/// # Errors
///
/// Returns [`DomainError`] if the log exceeds [`crate::model::MAX_ARTIFACT_BYTES`].
pub(super) fn exit_failure(
    claimed: &ClaimedTask,
    attempt_number: u32,
    exit_code: i32,
    stderr: &str,
) -> Result<(FailureMessage, Option<NewArtifact>), DomainError> {
    let header = format!(
        "step `{}` exited with code {exit_code}: ",
        claimed.task.state_name
    );
    let budget = FailureMessage::MAX_BYTES.saturating_sub(header.len());
    let (tail, truncated) = tail_utf8_excerpt(stderr, budget);
    let log = if truncated {
        let path = format!(
            "logs/{}-attempt-{attempt_number}.stderr.log",
            claimed.task.id
        );
        Some(NewArtifact::new(
            RelativeArtifactPath::parse(&path)?,
            "text/plain; charset=utf-8",
            stderr.as_bytes().to_vec(),
        )?)
    } else {
        None
    };
    Ok((format!("{header}{tail}").into(), log))
}

/// Returns the tail of `s` fitting within `max_bytes` on a UTF-8 char boundary,
/// plus a flag indicating whether leading bytes were omitted.
fn tail_utf8_excerpt(s: &str, max_bytes: usize) -> (&str, bool) {
    if s.len() <= max_bytes {
        return (s, false);
    }
    let mut start = s.len().saturating_sub(max_bytes);
    while start < s.len() && !s.is_char_boundary(start) {
        start += 1;
    }
    (s.get(start..).unwrap_or_default(), true)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::test_claimed_task;
    use chrono::Utc;

    #[test]
    fn failure_artifact_includes_command_env_and_bounds_utf8_excerpts() {
        let claimed = test_claimed_task(Utc::now());
        let cmd = EffectiveCommand {
            argv: vec!["python3".into(), "-m".into(), "unittest".into()],
            env: BTreeMap::from([("PYTHONPATH".into(), "src".into())]),
        };
        let big_stderr = format!(
            "{}FAIL: assertion error",
            "é".repeat(MAX_FAILURE_EXCERPT_BYTES)
        );
        let evidence = FailureEvidence {
            exit_code: Some(1),
            stdout: "running tests\n",
            stderr: &big_stderr,
            command: Some(&cmd),
        };

        let artifact = build_failure_artifact(
            "verify-failure.json",
            &claimed,
            1,
            "VerificationFailed",
            "step `Verify` exited with code 1",
            Some(&evidence),
        )
        .unwrap();

        assert_eq!(artifact.logical_path().as_str(), "verify-failure.json");
        assert_eq!(artifact.content_type(), "application/json");
        let parsed: serde_json::Value = serde_json::from_slice(artifact.body()).unwrap();
        assert_eq!(parsed["error_code"], "VerificationFailed");
        assert_eq!(parsed["exit_code"], 1);
        assert_eq!(parsed["command"]["argv"], serde_json::json!(cmd.argv));
        assert_eq!(parsed["command"]["env"]["PYTHONPATH"], "src");
        assert_eq!(parsed["stdout_truncated"], false);
        assert_eq!(parsed["stderr_truncated"], true);
        let stderr_excerpt = parsed["stderr_excerpt"].as_str().unwrap();
        assert!(stderr_excerpt.len() <= MAX_FAILURE_EXCERPT_BYTES);
        assert!(stderr_excerpt.ends_with("FAIL: assertion error"));
    }
}
