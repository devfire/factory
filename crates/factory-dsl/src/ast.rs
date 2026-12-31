use crate::mcp::McpServerRef;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::num::NonZeroUsize;

/// Current supported workflow DSL schema version.
pub const SUPPORTED_VERSION: &str = "1";

/// Factory-wide ceiling for any workflow-configured harness output limit.
///
/// Captured harness stdout is persisted as an artifact, so a stream budget
/// above the artifact ceiling (`MAX_ARTIFACT_BYTES` in `factory-core`) could
/// never succeed for `omp_yolo`/`command` outputs; this ceiling keeps every
/// configured value in the range that can actually be stored.
pub const FACTORY_MAX_OUTPUT_BYTES: u64 = 10 * 1024 * 1024;

/// Validated byte cap on captured harness stdout and stderr, per stream.
///
/// Guaranteed to be in `1..=FACTORY_MAX_OUTPUT_BYTES` (and fit in `usize`)
/// by construction.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct OutputByteLimit(NonZeroUsize);

impl OutputByteLimit {
    /// Constructs a validated limit if `bytes` is in `1..=FACTORY_MAX_OUTPUT_BYTES`
    /// and fits in `usize`.
    #[must_use]
    pub fn try_new(bytes: u64) -> Option<Self> {
        if bytes == 0 || bytes > FACTORY_MAX_OUTPUT_BYTES {
            return None;
        }
        usize::try_from(bytes)
            .ok()
            .and_then(NonZeroUsize::new)
            .map(Self)
    }

    /// Returns the cap in bytes.
    #[must_use]
    pub const fn get(self) -> usize {
        self.0.get()
    }
}

/// Top-level Step Functions-inspired workflow definition.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WorkflowDef {
    pub version: String,
    pub name: String,
    pub start_at: String,
    /// Workflow-wide default cap (bytes) on captured harness stdout/stderr
    /// per stream for every `omp_yolo`/`command` task. A task's own
    /// `max_output_bytes` overrides it. There is no factory default: a
    /// workflow with harness tasks must set this (validation rejects it
    /// otherwise), so the effective limit is always explicit.
    /// Skipped when unset so existing workflow hashes remain unchanged.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default_max_output_bytes: Option<u64>,
    /// Names of the trace destinations that receive this workflow's runs.
    /// Empty or omitted sends nothing. Skipped when empty so existing
    /// workflow hashes remain unchanged.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub trace_destinations: Vec<String>,
    /// States keyed by name in a `BTreeMap` for deterministic canonical hashing.
    pub states: BTreeMap<String, StateDef>,
}

/// Discriminated union of supported workflow states.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
#[serde(deny_unknown_fields)]
pub enum StateDef {
    Task(TaskState),
    WaitForApproval(WaitForApprovalState),
    Choice(ChoiceState),
    Pass(PassState),
    Succeed(SucceedState),
    Fail(FailState),
}

impl StateDef {
    /// Returns the effective idempotency policy for this state when scheduled as a task.
    #[must_use]
    pub const fn effective_idempotency(&self) -> IdempotencyMode {
        match self {
            Self::Task(task) => task.effective_idempotency(),
            Self::WaitForApproval(_)
            | Self::Choice(_)
            | Self::Pass(_)
            | Self::Succeed(_)
            | Self::Fail(_) => IdempotencyMode::SafeToRepeat,
        }
    }

    /// Returns `true` if executing this state can directly terminate the workflow run.
    #[must_use]
    pub const fn is_terminal(&self) -> bool {
        match self {
            Self::Succeed(_) | Self::Fail(_) => true,
            Self::Task(t) => t.end,
            Self::Pass(p) => p.end,
            Self::WaitForApproval(_) | Self::Choice(_) => false,
        }
    }
}

/// Whether a state can be safely re-executed if a worker crashes mid-attempt.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IdempotencyMode {
    SafeToRepeat,
    RequiresReconciliation,
}

/// Workspace mount mode for a `Task` state.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WorkspaceAccess {
    #[default]
    ReadOnly,
    WritableWorktree,
}

/// Network isolation mode for a `Task` state.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NetworkPolicy {
    #[default]
    Disabled,
    Enabled,
}

/// Maximum length of a skill name referenced by an `omp_yolo` task.
pub const MAX_SKILL_NAME_LEN: usize = 128;

/// Returns whether `s` is a valid tenant skill name, mirroring the
/// `factory-core` skill-name rules (ASCII letters/digits plus `-`, `_`,
/// `.`; never `.`/`..`), so a referenced name is always a safe single
/// path component when materialized as `<name>/SKILL.md`.
#[must_use]
pub fn is_valid_skill_name(s: &str) -> bool {
    !s.is_empty()
        && s.chars().count() <= MAX_SKILL_NAME_LEN
        && s != "."
        && s != ".."
        && s.chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
}

/// The provider kind named by a well-formed LLM provider ref
/// (`<kind>-<12 lowercase hex>`), or `None` when the shape is wrong.
/// The kind segment follows `LlmProviderKind::parse`: 1–64 bytes of
/// `[a-z0-9_-]` starting with an ASCII lowercase letter or digit.
#[must_use]
pub fn llm_provider_ref_kind(pin: &str) -> Option<&str> {
    let (kind, suffix) = pin.rsplit_once('-')?;
    let kind_ok = !kind.is_empty()
        && kind.len() <= 64
        && kind
            .bytes()
            .next()
            .is_some_and(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
        && kind
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_' || b == b'-');
    let suffix_ok = suffix.len() == 12
        && suffix
            .bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase());
    (kind_ok && suffix_ok).then_some(kind)
}

/// Action executed by a `Task` state.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum TaskAction {
    /// Headless `omp` agent invocation inside Bubblewrap.
    OmpYolo(OmpYoloAction),
    /// Direct command execution inside Bubblewrap (empty `argv` falls back to `run.verify_command`).
    Command(CommandAction),
    /// Publish the current candidate revision to a Git branch/ref.
    GitPublish(GitPublishAction),
}

/// Payload of [`TaskAction::OmpYolo`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OmpYoloAction {
    pub prompt: String,
    /// Required: every `omp_yolo` state must name its model explicitly,
    /// as `<provider>/<model>` (anthropic, openai, openrouter,
    /// google/gemini, bedrock; `OpenRouter` ids keep the full
    /// `<vendor>/<model>` remainder). Omitting it fails workflow
    /// parsing; empty values and bare/fuzzy selectors with no explicit
    /// provider are rejected by validation, so a saved workflow can
    /// never silently bill whichever connection is bound at dispatch.
    pub model: String,
    /// Optional pin to one exact tenant LLM-provider connection, named
    /// by its stable provider ref (`<kind>-<12 hex>`, see the
    /// llm-providers API). When set, the run bills only that connection:
    /// rebinding the workflow to a different connection of the same kind
    /// fails the task closed instead of silently billing the new one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub llm_provider_ref: Option<String>,
    /// Optional list of tenant skill names to mount into `omp`.
    /// - `None` (omitted): mount all tenant skills captured in the run snapshot.
    /// - `Some([])`: mount no skills (explicit opt-out).
    /// - `Some([...])`: mount only those skills (validated at run creation;
    ///   fails closed at task start if absent from the run snapshot).
    ///
    /// Skipped when unset so existing workflow canonical hashes remain unchanged.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub skills: Option<Vec<String>>,
    /// Explicit opt-in remote MCP servers for this step (default empty).
    /// Skipped when empty so existing workflow canonical hashes remain unchanged.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub mcp_servers: Vec<McpServerRef>,
    #[serde(default)]
    pub output_schema: Option<String>,
    #[serde(default)]
    pub workspace: WorkspaceAccess,
    #[serde(default = "default_network_enabled")]
    pub network: NetworkPolicy,
    /// Per-step override of the workflow `default_max_output_bytes` cap
    /// on captured harness stdout/stderr per stream. Skipped when unset
    /// so existing workflow hashes remain unchanged.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_output_bytes: Option<u64>,
    #[serde(default)]
    pub inputs: Vec<String>,
    #[serde(default)]
    pub outputs: Vec<String>,
    #[serde(default)]
    pub require_approval_binding: bool,
    #[serde(default)]
    pub publish_revision: bool,
    /// When true, the host injects the run's bound workflow snapshot
    /// (`workflow.yaml`) and a host-generated `workflow-review.md` listing
    /// the workflow SHA-256 and effective command argv/env as input files,
    /// so a reviewer approves the exact revision that will execute rather
    /// than only the plan text. Skipped when false so existing workflow
    /// canonical hashes remain unchanged.
    #[serde(default, skip_serializing_if = "is_false")]
    pub include_workflow_snapshot: bool,
}

/// Payload of [`TaskAction::Command`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CommandAction {
    #[serde(default)]
    pub argv: Vec<String>,
    /// Deterministic environment variables applied inside the sandbox after `--clearenv`.
    /// Skipped when empty so existing workflow hashes remain unchanged.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub env: BTreeMap<String, String>,
    #[serde(default)]
    pub workspace: WorkspaceAccess,
    #[serde(default)]
    pub network: NetworkPolicy,
    /// Per-step override of the workflow `default_max_output_bytes` cap
    /// on captured harness stdout/stderr per stream. Skipped when unset
    /// so existing workflow hashes remain unchanged.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_output_bytes: Option<u64>,
    #[serde(default)]
    pub inputs: Vec<String>,
    #[serde(default)]
    pub outputs: Vec<String>,
    #[serde(default)]
    pub publish_revision: bool,
}

/// Payload of [`TaskAction::GitPublish`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GitPublishAction {
    #[serde(default = "default_network_enabled")]
    pub network: NetworkPolicy,
    /// When set (all three together), open/reuse a forge change
    /// request (GitHub PR / GitLab MR) host-side after publishing the
    /// `refs/heads/factory/<run>` head branch. Skipped during
    /// serialization when unset so existing workflow hashes are stable.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub change_request_base: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub change_request_title: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub change_request_body: Option<String>,
}

const fn default_network_enabled() -> NetworkPolicy {
    NetworkPolicy::Enabled
}

// Signature fixed by `skip_serializing_if`, which passes `&bool`.
#[allow(clippy::trivially_copy_pass_by_ref)]
fn is_false(value: &bool) -> bool {
    !*value
}

/// Executable task state with optional retry and catch policies.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TaskState {
    pub action: TaskAction,
    #[serde(default)]
    pub idempotency: Option<IdempotencyMode>,
    #[serde(default)]
    pub retry: Vec<RetryRule>,
    #[serde(default)]
    pub catch: Vec<CatchRule>,
    #[serde(default)]
    pub next: Option<String>,
    #[serde(default)]
    pub end: bool,
}

impl TaskState {
    #[must_use]
    pub const fn effective_idempotency(&self) -> IdempotencyMode {
        if let Some(mode) = self.idempotency {
            return mode;
        }
        match self.action {
            TaskAction::OmpYolo { .. } | TaskAction::Command { .. } => {
                IdempotencyMode::SafeToRepeat
            }
            TaskAction::GitPublish { .. } => IdempotencyMode::RequiresReconciliation,
        }
    }
}

/// Retry policy rule attached to a `Task` state.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RetryRule {
    pub error_equals: Vec<String>,
    #[serde(default = "default_retry_max_attempts")]
    pub max_attempts: u32,
    #[serde(default = "default_retry_initial_secs")]
    pub initial_interval_secs: u64,
    #[serde(default = "default_retry_max_secs")]
    pub max_interval_secs: u64,
    #[serde(default = "default_retry_backoff_rate")]
    pub backoff_rate: f64,
}

pub(crate) const DEFAULT_RETRY_MAX_ATTEMPTS: u32 = 3;
pub(crate) const DEFAULT_RETRY_INITIAL_SECS: u64 = 5;
pub(crate) const DEFAULT_RETRY_MAX_SECS: u64 = 60;
pub(crate) const DEFAULT_RETRY_BACKOFF_RATE: f64 = 2.0;

const fn default_retry_max_attempts() -> u32 {
    DEFAULT_RETRY_MAX_ATTEMPTS
}
const fn default_retry_initial_secs() -> u64 {
    DEFAULT_RETRY_INITIAL_SECS
}
const fn default_retry_max_secs() -> u64 {
    DEFAULT_RETRY_MAX_SECS
}
const fn default_retry_backoff_rate() -> f64 {
    DEFAULT_RETRY_BACKOFF_RATE
}

/// Catch rule routing matching task errors to a fallback state.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CatchRule {
    pub error_equals: Vec<String>,
    pub next: String,
    /// Optional relative artifact path (e.g. `verify-failure.json`) where a
    /// structured failure report is persisted when this catch rule fires, so
    /// downstream repair states can consume it via `inputs`. Skipped when
    /// `None` so existing workflow hashes remain unchanged.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub failure_artifact: Option<String>,
}

/// Human-in-the-loop approval gate bound to a plan artifact.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WaitForApprovalState {
    pub prompt: String,
    #[serde(default = "default_plan_artifact")]
    pub plan_artifact: String,
    #[serde(default = "default_approval_timeout_secs")]
    pub timeout_secs: u64,
    pub on_approve: String,
    pub on_reject: String,
}

/// Artifact path a plan is read from unless a gate names another.
pub const DEFAULT_PLAN_ARTIFACT: &str = "plan.md";

/// Logical path of the host-injected workflow snapshot input file
/// (`include_workflow_snapshot: true` steps).
pub const WORKFLOW_SNAPSHOT_PATH: &str = "workflow.yaml";
/// Logical path of the host-injected workflow review input file
/// (`include_workflow_snapshot: true` steps).
pub const WORKFLOW_REVIEW_PATH: &str = "workflow-review.md";
pub(crate) const DEFAULT_APPROVAL_TIMEOUT_SECS: u64 = 86_400;

fn default_plan_artifact() -> String {
    DEFAULT_PLAN_ARTIFACT.to_owned()
}

const fn default_approval_timeout_secs() -> u64 {
    DEFAULT_APPROVAL_TIMEOUT_SECS
}

/// Conditional branching state.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ChoiceState {
    pub choices: Vec<ChoiceRule>,
    #[serde(default)]
    pub default: Option<String>,
}

/// Single branch inside a `Choice` state.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ChoiceRule {
    pub condition: ChoiceCondition,
    pub next: String,
}

/// Recursive boolean expression for `Choice` rules (bounded depth enforced by validator).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[serde(deny_unknown_fields)]
pub enum ChoiceCondition {
    And(Vec<ChoiceCondition>),
    Or(Vec<ChoiceCondition>),
    Not(Box<ChoiceCondition>),
    StringEquals { variable: String, value: String },
    NumericEquals { variable: String, value: f64 },
    NumericLessThan { variable: String, value: f64 },
    NumericGreaterThan { variable: String, value: f64 },
    BooleanEquals { variable: String, value: bool },
    IsPresent { variable: String, value: bool },
}

/// No-op / data-injection state.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PassState {
    #[serde(default)]
    pub result: Option<serde_json::Value>,
    #[serde(default)]
    pub next: Option<String>,
    #[serde(default)]
    pub end: bool,
}

/// Terminal success state.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SucceedState {}

/// Terminal failure state.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FailState {
    pub error_code: String,
    pub cause: String,
}
