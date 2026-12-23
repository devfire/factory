//! NUL scrubbing for harness output. NUL is valid UTF-8 but `PostgreSQL`
//! `text`/`jsonb` reject it, which would make a task result unpersistable.

use serde_json::Value;

/// Replaces every NUL with U+FFFD, matching lossy UTF-8 decoding.
pub(super) fn strip_nul(s: String) -> String {
    if s.contains('\0') {
        s.replace('\0', "\u{FFFD}")
    } else {
        s
    }
}

/// [`strip_nul`] over every string and object key in `value`.
pub(super) fn strip_nul_json(value: &mut Value) {
    match value {
        Value::String(s) => *s = strip_nul(std::mem::take(s)),
        Value::Array(items) => items.iter_mut().for_each(strip_nul_json),
        Value::Object(map) => {
            *map = std::mem::take(map)
                .into_iter()
                .map(|(key, mut value)| {
                    strip_nul_json(&mut value);
                    (strip_nul(key), value)
                })
                .collect();
        }
        Value::Null | Value::Bool(_) | Value::Number(_) => {}
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn strips_nul_from_nested_keys_and_values() {
        let mut value = serde_json::json!({"a\0": ["b\0", {"c": "\0"}]});
        super::strip_nul_json(&mut value);
        assert_eq!(
            value,
            serde_json::json!({"a\u{FFFD}": ["b\u{FFFD}", {"c": "\u{FFFD}"}]})
        );
    }
}
