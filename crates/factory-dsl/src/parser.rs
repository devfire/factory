use crate::ast::WorkflowDef;
use crate::error::DslError;
use crate::validate::validate;
use std::io::Read;

/// Maximum accepted workflow YAML size (64 KiB).
pub const MAX_WORKFLOW_YAML_BYTES: usize = 64 * 1024;

/// Parses a workflow YAML string after enforcing `MAX_WORKFLOW_YAML_BYTES`.
pub fn parse_str(yaml: &str) -> Result<WorkflowDef, DslError> {
    if yaml.len() > MAX_WORKFLOW_YAML_BYTES {
        return Err(DslError::InputTooLarge {
            max_bytes: MAX_WORKFLOW_YAML_BYTES,
        });
    }
    let def: WorkflowDef = serde_norway::from_str(yaml)?;
    Ok(def)
}

/// Parses a workflow YAML stream, reading at most `MAX_WORKFLOW_YAML_BYTES + 1` bytes.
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
pub fn parse_and_validate(yaml: &str) -> Result<WorkflowDef, DslError> {
    let def = parse_str(yaml)?;
    validate(&def)?;
    Ok(def)
}

/// Parses and validates a workflow YAML stream with bounded memory (`MAX + 1`).
pub fn parse_and_validate_reader<R: Read>(reader: R) -> Result<WorkflowDef, DslError> {
    let def = parse_reader(reader)?;
    validate(&def)?;
    Ok(def)
}
