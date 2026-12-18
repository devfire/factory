use thiserror::Error;

/// Errors returned while parsing, validating, or evaluating a workflow DSL definition.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum DslError {
    #[error("workflow YAML exceeds maximum size of {max_bytes} bytes")]
    InputTooLarge { max_bytes: usize },

    #[error("failed to read workflow YAML: {0}")]
    Io(#[from] std::io::Error),

    #[error("invalid workflow YAML: {0}")]
    YamlParse(#[from] serde_saphyr::Error),

    #[error("unsupported workflow version `{version}` (expected `{expected}`)")]
    UnsupportedVersion { version: String, expected: String },

    #[error("workflow validation failed: {}", issues.join("; "))]
    Validation { issues: Vec<String> },

    #[error("choice evaluation failed in state `{state}`: {reason}")]
    ChoiceEval { state: String, reason: String },

    #[error("canonical serialization failed: {0}")]
    CanonicalSerialize(#[from] serde_json::Error),

    #[error("failed to serialize workflow YAML: {0}")]
    YamlSerialize(String),
}
