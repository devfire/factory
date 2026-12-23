use thiserror::Error;

/// A YAML syntax or shape error. The parser's own error type stays private so
/// that upgrading it is not a breaking change.
#[derive(Debug, Error)]
#[error(transparent)]
pub struct YamlError(serde_saphyr::Error);

impl YamlError {
    pub(crate) const fn new(err: serde_saphyr::Error) -> Self {
        Self(err)
    }
}

/// A JSON serialization error; see [`YamlError`] for why it is wrapped.
#[derive(Debug, Error)]
#[error(transparent)]
pub struct JsonError(serde_json::Error);

impl JsonError {
    pub(crate) const fn new(err: serde_json::Error) -> Self {
        Self(err)
    }
}

/// Errors returned while parsing, validating, or evaluating a workflow DSL definition.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum DslError {
    #[error("workflow YAML exceeds maximum size of {max_bytes} bytes")]
    InputTooLarge { max_bytes: usize },

    #[error("failed to read workflow YAML: {0}")]
    Io(#[from] std::io::Error),

    #[error("invalid workflow YAML: {0}")]
    YamlParse(#[source] YamlError),

    #[error("unsupported workflow version `{version}` (expected `{expected}`)")]
    UnsupportedVersion { version: String, expected: String },

    #[error("workflow validation failed: {}", issues.join("; "))]
    Validation { issues: Vec<String> },

    #[error("choice evaluation failed in state `{state}`: {reason}")]
    ChoiceEval { state: String, reason: String },

    #[error("canonical serialization failed: {0}")]
    CanonicalSerialize(#[source] JsonError),

    #[error("failed to serialize workflow YAML: {0}")]
    YamlSerialize(String),
}
