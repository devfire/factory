//! Task error codes: the closed set of codes the worker can emit for a
//! failed task attempt and that `retry`/`catch` rules can match.
//!
//! The worker (`factory-core`) and the validator (`factory-dsl`) both use
//! this enum, so the codes cannot drift apart: a worker failure must name
//! a variant here, and the exhaustive [`TaskErrorCode::name`] match means a
//! new variant does not compile until it also has a DSL name.

/// Wildcard pattern in `error_equals` that matches any error code.
pub const ERROR_CODE_WILDCARD: &str = "States.ALL";

/// A task failure code emitted by the worker.
///
/// `retry` and `catch` rules name these codes in `error_equals`; the
/// validator rejects any other name because it could never match.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TaskErrorCode {
    /// A stored artifact exceeded the size limit during transition.
    ArtifactTooLarge,
    /// A run or task budget (wall clock, spend, transitions) ran out.
    BudgetExceeded,
    /// The agent exited with the contract cost-budget exit code.
    CostBudgetExceeded,
    /// The harness failed to run the step.
    HarnessError,
    /// The store rejected the transition result as invalid data.
    InvalidData,
    /// The transition target was invalid.
    InvalidTransition,
    /// The workflow definition was invalid.
    InvalidWorkflow,
    /// A choice state matched no rule and had no default.
    NoMatchingChoice,
    /// A non-agent step (or an agent step outside the contract codes)
    /// exited non-zero.
    NonZeroExitCode,
    /// The step's outcome could not be determined after a lost lease.
    OutcomeUnknown,
    /// The agent exited with the contract structured-output exit code.
    OutputSchemaViolation,
    /// Pre-flight preparation failed before the harness started.
    PrepareFailed,
    /// The workflow named a state that does not exist.
    UnknownState,
    /// A verification command exited non-zero.
    VerificationFailed,
    /// The worker shut down mid-task.
    WorkerShutdown,
}

impl TaskErrorCode {
    /// Exit code the agent uses when its cost budget is exceeded.
    pub const OMP_EXIT_COST_BUDGET_EXCEEDED: i32 = 3;
    /// Exit code the agent uses when its structured output is invalid.
    pub const OMP_EXIT_OUTPUT_SCHEMA_VIOLATION: i32 = 4;

    /// Every code, in declaration order.
    pub const ALL: &[TaskErrorCode] = &[
        TaskErrorCode::ArtifactTooLarge,
        TaskErrorCode::BudgetExceeded,
        TaskErrorCode::CostBudgetExceeded,
        TaskErrorCode::HarnessError,
        TaskErrorCode::InvalidData,
        TaskErrorCode::InvalidTransition,
        TaskErrorCode::InvalidWorkflow,
        TaskErrorCode::NoMatchingChoice,
        TaskErrorCode::NonZeroExitCode,
        TaskErrorCode::OutcomeUnknown,
        TaskErrorCode::OutputSchemaViolation,
        TaskErrorCode::PrepareFailed,
        TaskErrorCode::UnknownState,
        TaskErrorCode::VerificationFailed,
        TaskErrorCode::WorkerShutdown,
    ];

    /// The DSL name of this code. Exhaustive on purpose: a new variant
    /// must be given a name here or this does not compile.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            TaskErrorCode::ArtifactTooLarge => "ArtifactTooLarge",
            TaskErrorCode::BudgetExceeded => "BudgetExceeded",
            TaskErrorCode::CostBudgetExceeded => "CostBudgetExceeded",
            TaskErrorCode::HarnessError => "HarnessError",
            TaskErrorCode::InvalidData => "InvalidData",
            TaskErrorCode::InvalidTransition => "InvalidTransition",
            TaskErrorCode::InvalidWorkflow => "InvalidWorkflow",
            TaskErrorCode::NoMatchingChoice => "NoMatchingChoice",
            TaskErrorCode::NonZeroExitCode => "NonZeroExitCode",
            TaskErrorCode::OutcomeUnknown => "OutcomeUnknown",
            TaskErrorCode::OutputSchemaViolation => "OutputSchemaViolation",
            TaskErrorCode::PrepareFailed => "PrepareFailed",
            TaskErrorCode::UnknownState => "UnknownState",
            TaskErrorCode::VerificationFailed => "VerificationFailed",
            TaskErrorCode::WorkerShutdown => "WorkerShutdown",
        }
    }

    /// Whether a `catch` rule naming this code can ever fire: only the
    /// codes `route_task_failure` is called with under `allow_catch: true`
    /// (`factory-core` worker outcome/harness-error paths) can be caught.
    /// `PrepareFailed` is retried but never caught; the remaining codes
    /// go through `fail_claimed` or the store and never reach `catch`.
    #[must_use]
    pub const fn catchable(self) -> bool {
        matches!(
            self,
            TaskErrorCode::CostBudgetExceeded
                | TaskErrorCode::HarnessError
                | TaskErrorCode::NonZeroExitCode
                | TaskErrorCode::OutputSchemaViolation
                | TaskErrorCode::VerificationFailed
        )
    }

    /// Whether a `retry` rule naming this code can ever fire: the
    /// catchable codes plus `PrepareFailed`, which pre-flight retries
    /// through `route_task_failure`.
    #[must_use]
    pub const fn retryable(self) -> bool {
        self.catchable() || matches!(self, TaskErrorCode::PrepareFailed)
    }

    /// Parses a DSL `error_equals` entry into a code.
    #[must_use]
    pub fn parse(name: &str) -> Option<Self> {
        TaskErrorCode::ALL
            .iter()
            .copied()
            .find(|code| code.name() == name)
    }

    /// The nearest known code for a misspelled name, if close enough to
    /// be a plausible typo.
    #[must_use]
    pub fn suggest(name: &str) -> Option<Self> {
        TaskErrorCode::ALL
            .iter()
            .copied()
            .map(|code| (code, edit_distance(name, code.name())))
            .filter(|(_, distance)| *distance <= 3)
            .min_by_key(|(_, distance)| *distance)
            .map(|(code, _)| code)
    }
}

/// Levenshtein distance between two short ASCII names.
fn edit_distance(a: &str, b: &str) -> usize {
    let mut prev: Vec<usize> = (0..=b.chars().count()).collect();
    for (i, ca) in a.chars().enumerate() {
        let mut cur = vec![i + 1];
        for (j, cb) in b.chars().enumerate() {
            let cost = usize::from(ca != cb);
            let deletion = prev.get(j + 1).copied().unwrap_or(usize::MAX);
            let insertion = cur.get(j).copied().unwrap_or(usize::MAX);
            let substitution = prev.get(j).copied().unwrap_or(usize::MAX) + cost;
            cur.push(substitution.min(deletion + 1).min(insertion + 1));
        }
        prev = cur;
    }
    prev.last().copied().unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::parse_and_validate;

    #[test]
    fn every_code_round_trips_and_typos_suggest_the_code() {
        for code in TaskErrorCode::ALL {
            assert_eq!(TaskErrorCode::parse(code.name()), Some(*code));
        }
        assert_eq!(TaskErrorCode::parse("HarnesError"), None);
        assert_eq!(
            TaskErrorCode::suggest("HarnesError"),
            Some(TaskErrorCode::HarnessError)
        );
    }

    #[test]
    fn validate_rejects_unknown_error_codes_by_name() {
        let workflow = |code: &str| {
            format!(
                r#"version: "1"
name: codes
default_max_output_bytes: 1048576
start_at: Step
states:
  Step:
    type: task
    action:
      kind: command
      argv: ["true"]
    retry:
      - error_equals: ["{code}"]
        max_attempts: 2
        initial_interval_secs: 1
        max_interval_secs: 2
        backoff_rate: 2.0
    next: Done
  Done:
    type: succeed
"#
            )
        };
        for code in TaskErrorCode::ALL {
            assert_eq!(
                parse_and_validate(&workflow(code.name())).is_ok(),
                code.retryable(),
                "{}",
                code.name()
            );
        }
        assert!(parse_and_validate(&workflow(ERROR_CODE_WILDCARD)).is_ok());
        let err = parse_and_validate(&workflow("HarnesError"))
            .unwrap_err()
            .to_string();
        assert!(
            err.contains("HarnesError") && err.contains("HarnessError"),
            "{err}"
        );
    }
}
