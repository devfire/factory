//! UTF-8-safe string truncation helpers shared by every crate.

/// Truncates `text` to at most `max_bytes` along a valid char boundary,
/// keeping the head.
#[must_use]
pub fn truncate_bytes(text: &str, max_bytes: usize) -> &str {
    if text.len() <= max_bytes {
        return text;
    }
    let mut end = max_bytes;
    while end > 0 && !text.is_char_boundary(end) {
        end -= 1;
    }
    text.get(..end).unwrap_or("")
}

/// Truncates to at most `max_chars` scalar values, ending in `"..."` when
/// anything was cut (and `max_chars > 3`).
#[must_use]
pub fn truncate_chars(text: &str, max_chars: usize) -> String {
    let mut chars = text.chars();
    let truncated: String = chars.by_ref().take(max_chars).collect();
    if chars.next().is_some() && max_chars > 3 {
        let head: String = truncated.chars().take(max_chars - 3).collect();
        format!("{head}...")
    } else {
        truncated
    }
}

/// Truncates to at most `max_chars` scalar values with a single `"…"`
/// ending (edge labels).
#[must_use]
pub fn truncate_ellipsis(text: &str, max_chars: usize) -> String {
    if text.chars().count() <= max_chars {
        return text.to_owned();
    }
    let mut out: String = text.chars().take(max_chars.saturating_sub(1)).collect();
    out.push('…');
    out
}

/// Keeps the last `max_bytes` of `text` along a valid char boundary (the
/// tail of a captured output stream).
#[must_use]
pub fn tail_bytes(text: &str, max_bytes: usize) -> &str {
    if text.len() <= max_bytes {
        return text;
    }
    let mut start = text.len().saturating_sub(max_bytes);
    while !text.is_char_boundary(start) {
        start = start.saturating_add(1);
    }
    text.get(start..).unwrap_or("")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tail_keeps_valid_utf8_suffix() {
        assert_eq!(tail_bytes("hello", 5), "hello");
        assert_eq!(tail_bytes("\u{e9}abc", 4), "abc");
        assert_eq!(tail_bytes("hello", 0), "");
    }
}
