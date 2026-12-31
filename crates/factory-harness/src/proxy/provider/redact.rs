//! Secret scrubbing for captured text, binary artifacts, and JSON payloads.

use super::super::REDACTED;

/// Replaces every occurrence of each secret (len >= 4) in `text`.
#[must_use]
pub fn redact_secrets(text: &str, secrets: &[String]) -> String {
    // Longest first: a shorter substring secret must not break matching of
    // a longer one that contains it.
    let mut sorted: Vec<&str> = secrets
        .iter()
        .map(String::as_str)
        .filter(|s| s.len() >= 4)
        .collect();
    sorted.sort_by_key(|a| std::cmp::Reverse(a.len()));
    let mut out = text.to_owned();
    for secret in sorted {
        out = out.replace(secret, REDACTED);
    }
    out
}

/// Byte-slice version of [`redact_secrets`] for binary artifacts: replaces
/// every occurrence of each secret (len >= 4, longest first) with
/// `[REDACTED]` without UTF-8 lossy conversion, so non-UTF-8 bytes pass
/// through unchanged. The caller must re-check any size cap afterwards —
/// replacing a short secret with the longer placeholder can expand the
/// buffer.
#[must_use]
pub fn redact_bytes(bytes: &[u8], secrets: &[String]) -> Vec<u8> {
    if bytes.is_empty() {
        return Vec::new();
    }
    let mut sorted: Vec<&[u8]> = secrets
        .iter()
        .map(std::string::String::as_bytes)
        .filter(|s| s.len() >= 4)
        .collect();
    sorted.sort_by_key(|a| std::cmp::Reverse(a.len()));
    sorted.dedup();
    if sorted.is_empty() {
        return bytes.to_vec();
    }
    let mut current = bytes.to_vec();
    for secret in sorted {
        if !current.windows(secret.len()).any(|w| w == secret) {
            continue;
        }
        let mut out = Vec::with_capacity(current.len());
        let mut i = 0;
        while i < current.len() {
            if current
                .get(i..i.saturating_add(secret.len()))
                .is_some_and(|w| w == secret)
            {
                out.extend_from_slice(REDACTED.as_bytes());
                i = i.saturating_add(secret.len());
            } else if let Some(&byte) = current.get(i) {
                out.push(byte);
                i = i.saturating_add(1);
            } else {
                break;
            }
        }
        current = out;
    }
    current
}

/// Recursively scrubs secret values from JSON string values.
pub fn redact_json_value(value: &mut serde_json::Value, secrets: &[String]) {
    match value {
        serde_json::Value::String(s) => {
            *s = redact_secrets(s, secrets);
        }
        serde_json::Value::Array(items) => {
            for item in items {
                redact_json_value(item, secrets);
            }
        }
        serde_json::Value::Object(map) => {
            // Keys can carry secrets too (e.g. a secret used as a field name).
            let keys: Vec<String> = map.keys().cloned().collect();
            for key in keys {
                if let Some(mut value) = map.remove(&key) {
                    redact_json_value(&mut value, secrets);
                    map.insert(redact_secrets(&key, secrets), value);
                }
            }
        }
        serde_json::Value::Null | serde_json::Value::Bool(_) | serde_json::Value::Number(_) => {}
    }
}
