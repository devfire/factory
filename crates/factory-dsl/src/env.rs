use std::collections::BTreeMap;

/// Maximum number of environment variables on a single `command` task action.
pub const MAX_ENV_VARS: usize = 64;
/// Maximum byte length of a `command.env` variable name.
pub const MAX_ENV_KEY_LEN: usize = 128;
/// Maximum byte length of a `command.env` variable value.
pub const MAX_ENV_VALUE_LEN: usize = 4_096;

/// Returns whether `name` is a valid portable environment variable name:
/// non-empty, `<= MAX_ENV_KEY_LEN` bytes, matching `[A-Za-z_][A-Za-z0-9_]*`.
///
/// This rejects empty names, `=`, NUL bytes, leading `-` or digits, whitespace,
/// and non-ASCII characters.
#[must_use]
pub fn is_valid_env_name(name: &str) -> bool {
    let mut bytes = name.bytes();
    let Some(first) = bytes.next() else {
        return false;
    };
    name.len() <= MAX_ENV_KEY_LEN
        && (first.is_ascii_alphabetic() || first == b'_')
        && bytes.all(|b| b.is_ascii_alphanumeric() || b == b'_')
}

/// Returns whether `value` is a valid `command.env` value:
/// `<= MAX_ENV_VALUE_LEN` bytes and NUL-free.
#[must_use]
pub fn is_valid_env_value(value: &str) -> bool {
    value.len() <= MAX_ENV_VALUE_LEN && !value.contains('\0')
}

pub(crate) fn validate_command_env(
    state_name: &str,
    env: &BTreeMap<String, String>,
    issues: &mut Vec<String>,
) {
    if env.len() > MAX_ENV_VARS {
        issues.push(format!(
            "state `{state_name}`: command.env defines {} entries (maximum {MAX_ENV_VARS})",
            env.len()
        ));
    }
    for (key, value) in env {
        if !is_valid_env_name(key) {
            issues.push(format!(
                "state `{state_name}`: command.env contains invalid variable name `{key}` \
                 (must match `[A-Za-z_][A-Za-z0-9_]*`, max {MAX_ENV_KEY_LEN} bytes)"
            ));
        }
        if !is_valid_env_value(value) {
            issues.push(format!(
                "state `{state_name}`: command.env value for `{key}` must be NUL-free \
                 and at most {MAX_ENV_VALUE_LEN} bytes"
            ));
        }
    }
}
