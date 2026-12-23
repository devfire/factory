use crate::ast::WorkflowDef;
use crate::error::{DslError, YamlError};
use crate::validate::validate;
use serde_saphyr::options::DuplicateKeyPolicy;
use std::io::Read;

/// Maximum accepted workflow YAML size (64 KiB).
pub const MAX_WORKFLOW_YAML_BYTES: usize = 64 * 1024;

fn workflow_parse_options() -> serde_saphyr::Options {
    serde_saphyr::options! {
        budget: serde_saphyr::budget! {
            max_reader_input_bytes: Some(MAX_WORKFLOW_YAML_BYTES),
            max_documents: 1,
            max_depth: 32,
            flow_nesting_limit: 32,
            max_events: 8_192,
            max_nodes: 4_096,
            max_anchors: 64,
            max_aliases: 128,
            max_recorded_anchor_events: 4_096,
            max_recorded_anchor_bytes: MAX_WORKFLOW_YAML_BYTES,
            max_total_scalar_bytes: MAX_WORKFLOW_YAML_BYTES * 2,
            max_merge_keys: 64,
            max_inclusion_depth: 0,
        },
        duplicate_keys: DuplicateKeyPolicy::Error,
        strict_booleans: true,
        emit_comments: false,
    }
}

/// Parses a workflow YAML string after enforcing `MAX_WORKFLOW_YAML_BYTES`.
///
/// # Errors
///
/// Returns [`DslError::InputTooLarge`] when `yaml` exceeds `MAX_WORKFLOW_YAML_BYTES`,
/// or [`DslError::YamlParse`] when the input is not valid workflow YAML under the
/// parser options (for example malformed YAML, duplicate keys, or exceeded parser budgets).
pub fn parse_str(yaml: &str) -> Result<WorkflowDef, DslError> {
    if yaml.len() > MAX_WORKFLOW_YAML_BYTES {
        return Err(DslError::InputTooLarge {
            max_bytes: MAX_WORKFLOW_YAML_BYTES,
        });
    }
    let def: WorkflowDef = serde_saphyr::from_str_with_options(yaml, workflow_parse_options())
        .map_err(|err| DslError::YamlParse(YamlError::new(err)))?;
    Ok(def)
}

/// Parses a workflow YAML stream, reading at most `MAX_WORKFLOW_YAML_BYTES + 1` bytes.
///
/// # Errors
///
/// Returns [`DslError::Io`] when reading from `reader` fails or the bytes read are not
/// valid UTF-8, [`DslError::InputTooLarge`] when more than `MAX_WORKFLOW_YAML_BYTES`
/// bytes are read, or [`DslError::YamlParse`] when the decoded text is not valid
/// workflow YAML (see [`parse_str`]).
pub fn parse_reader<R: Read>(reader: R) -> Result<WorkflowDef, DslError> {
    let cap = (MAX_WORKFLOW_YAML_BYTES as u64).saturating_add(1);
    let mut buf = Vec::new();
    reader.take(cap).read_to_end(&mut buf)?;
    if buf.len() > MAX_WORKFLOW_YAML_BYTES {
        return Err(DslError::InputTooLarge {
            max_bytes: MAX_WORKFLOW_YAML_BYTES,
        });
    }
    let yaml = std::str::from_utf8(&buf).map_err(|err| {
        DslError::Io(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!("workflow YAML is not valid UTF-8: {err}"),
        ))
    })?;
    parse_str(yaml)
}

/// Parses and validates a workflow YAML string in a single step.
///
/// # Errors
///
/// Returns the [`parse_str`] errors ([`DslError::InputTooLarge`] or
/// [`DslError::YamlParse`]) when parsing fails, or [`DslError::UnsupportedVersion`]
/// or [`DslError::Validation`] when the parsed definition fails [`validate`].
pub fn parse_and_validate(yaml: &str) -> Result<WorkflowDef, DslError> {
    let def = parse_str(yaml)?;
    validate(&def)?;
    Ok(def)
}

/// Parses a workflow YAML string that was already accepted when written
/// (historical snapshot, older revision) and validates it with
/// [`validate_existing`](crate::validate_existing): structural rules apply,
/// harness output-limit completeness does not. Use for read/display paths
/// only — never for accepting new definitions.
///
/// # Errors
///
/// Returns the [`parse_str`] errors or [`validate_existing`] errors.
pub fn parse_and_validate_existing(yaml: &str) -> Result<WorkflowDef, DslError> {
    let def = parse_str(yaml)?;
    crate::validate_existing(&def)?;
    Ok(def)
}

/// Parses and validates a workflow YAML stream with bounded memory (`MAX + 1`).
///
/// # Errors
///
/// Returns the [`parse_reader`] errors ([`DslError::Io`], [`DslError::InputTooLarge`],
/// or [`DslError::YamlParse`]) when reading or parsing fails, or
/// [`DslError::UnsupportedVersion`] or [`DslError::Validation`] when the parsed
/// definition fails [`validate`].
pub fn parse_and_validate_reader<R: Read>(reader: R) -> Result<WorkflowDef, DslError> {
    let def = parse_reader(reader)?;
    validate(&def)?;
    Ok(def)
}
