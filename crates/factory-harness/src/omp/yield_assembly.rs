//! Yield item representation and bounded incremental section assembly for
//! `omp --mode=json` `agent_end` transcripts.

/// Upper bound on a yield `details.data` payload materialized from the
/// streaming parser (issue #312). The worker offloads payloads above
/// 16 KiB anyway; 1 MiB is ample, and anything larger is dropped rather
/// than parsed into a DOM.
pub(super) const MAX_YIELD_DATA_BYTES: usize = 1024 * 1024;

/// Maximum number of incremental section labels accepted in a single
/// yield item or across one assembled yield output (issue #432).
pub(super) const MAX_YIELD_LABELS: usize = 64;

/// Maximum byte length of a single incremental yield label (issue #432).
pub(super) const MAX_YIELD_LABEL_BYTES: usize = 256;

/// Maximum total assembled byte size of a yield output (issue #432).
pub(super) const MAX_ASSEMBLED_YIELD_BYTES: usize = MAX_YIELD_DATA_BYTES;

/// Bounded representation of `details.type` on a `yield` tool result.
#[derive(Debug, Default)]
pub(super) enum YieldType {
    /// Absent, `"result"`, empty array, or non-string-array value.
    #[default]
    Terminal,
    /// Non-empty array of short string labels (trimmed, non-empty).
    Incremental(Vec<String>),
    /// Incremental array that exceeded label count or label length limits.
    Oversized,
}

/// One confirmed `yield` tool result from an `agent_end` transcript, in
/// transcript order. `type` is absent for a complete result, a non-empty
/// string array for an incremental section, and `"result"` for a data-less
/// finalizer; `data` is the submitted payload when present.
#[derive(Debug)]
pub(super) struct YieldItem {
    pub(super) type_: YieldType,
    pub(super) data: Option<serde_json::Value>,
    pub(super) data_bytes: usize,
}

fn yield_type_from_value(type_: Option<&serde_json::Value>) -> YieldType {
    let Some(serde_json::Value::Array(raw_labels)) = type_ else {
        return YieldType::Terminal;
    };
    if raw_labels.is_empty() || !raw_labels.iter().all(serde_json::Value::is_string) {
        return YieldType::Terminal;
    }
    let mut labels = Vec::new();
    for entry in raw_labels {
        let Some(raw) = entry.as_str() else {
            return YieldType::Terminal;
        };
        if raw.len() > MAX_YIELD_LABEL_BYTES {
            return YieldType::Oversized;
        }
        let trimmed = raw.trim();
        if !trimmed.is_empty() {
            if labels.len() >= MAX_YIELD_LABELS {
                return YieldType::Oversized;
            }
            labels.push(trimmed.to_owned());
        }
    }
    YieldType::Incremental(labels)
}

fn json_value_byte_len(value: &serde_json::Value) -> usize {
    match value {
        serde_json::Value::Null | serde_json::Value::Bool(true) => 4,
        serde_json::Value::Bool(false) => 5,
        serde_json::Value::Number(n) => n.to_string().len(),
        serde_json::Value::String(s) => s.len().saturating_add(2),
        serde_json::Value::Array(items) => items.iter().fold(2_usize, |acc, v| {
            acc.saturating_add(json_value_byte_len(v)).saturating_add(1)
        }),
        serde_json::Value::Object(map) => map.iter().fold(2_usize, |acc, (k, v)| {
            acc.saturating_add(k.len())
                .saturating_add(json_value_byte_len(v))
                .saturating_add(4)
        }),
    }
}

pub(super) fn yield_item_from_message(message: &serde_json::Value) -> Option<YieldItem> {
    if message.get("role").and_then(serde_json::Value::as_str) != Some("toolResult")
        || message.get("toolName").and_then(serde_json::Value::as_str) != Some("yield")
        || message.get("isError").and_then(serde_json::Value::as_bool) == Some(true)
    {
        return None;
    }
    let details = message.get("details")?;
    if details.get("status").and_then(serde_json::Value::as_str) != Some("success") {
        return None;
    }
    let data = details.get("data").cloned();
    let data_bytes = data.as_ref().map_or(0, json_value_byte_len);
    Some(YieldItem {
        type_: yield_type_from_value(details.get("type")),
        data,
        data_bytes,
    })
}

/// Fold confirmed yield items into one payload, mirroring omp assembly:
/// a terminal item carrying data is a complete result and replaces
/// everything before it; incremental sections sent after it replace it
/// in turn, accruing under their labels (a repeated label accumulates
/// into a list); a data-less terminal item finalizes the sections sent
/// since the last complete result.
///
/// Rejects (`None`) any incremental output that exceeds `MAX_YIELD_LABELS`
/// or `MAX_ASSEMBLED_YIELD_BYTES`.
pub(super) fn assemble_yield_output(mut items: Vec<YieldItem>) -> Option<serde_json::Value> {
    let complete_index = items
        .iter()
        .rposition(|item| matches!(item.type_, YieldType::Terminal) && item.data.is_some());
    let tail_start = complete_index.map_or(0, |i| i + 1);
    let tail = items.split_off(tail_start);
    let mut sections = serde_json::Map::new();
    let mut section_counts: std::collections::HashMap<String, usize> =
        std::collections::HashMap::new();
    let mut has_sections = false;
    let mut total_labels: usize = 0;
    let mut total_bytes: usize = 0;
    for item in tail {
        let labels = match item.type_ {
            YieldType::Terminal => continue,
            YieldType::Oversized => return None,
            YieldType::Incremental(labels) => labels,
        };
        if labels.is_empty() {
            continue;
        }
        total_labels = total_labels.saturating_add(labels.len());
        if total_labels > MAX_YIELD_LABELS {
            return None;
        }
        let value_bytes = item.data_bytes.max(4);
        let item_bytes = labels
            .iter()
            .map(String::len)
            .sum::<usize>()
            .saturating_add(value_bytes.saturating_mul(labels.len()));
        total_bytes = total_bytes.saturating_add(item_bytes);
        if total_bytes > MAX_ASSEMBLED_YIELD_BYTES {
            return None;
        }
        has_sections = true;
        let mut value = Some(item.data.unwrap_or(serde_json::Value::Null));
        let mut iter = labels.into_iter().peekable();
        while let Some(label) = iter.next() {
            let entry = if iter.peek().is_none() {
                value.take().unwrap_or(serde_json::Value::Null)
            } else {
                value.clone().unwrap_or(serde_json::Value::Null)
            };
            let count = section_counts.get(&label).copied().unwrap_or(0);
            match (count, sections.remove(&label)) {
                (0, _) => {
                    sections.insert(label.clone(), entry);
                }
                (_, Some(serde_json::Value::Array(mut list))) => {
                    list.push(entry);
                    sections.insert(label.clone(), serde_json::Value::Array(list));
                }
                (_, Some(existing)) => {
                    sections.insert(
                        label.clone(),
                        serde_json::Value::Array(vec![existing, entry]),
                    );
                }
                (_, None) => {}
            }
            section_counts.insert(label, count + 1);
        }
    }
    if has_sections {
        return Some(serde_json::Value::Object(sections));
    }
    let complete = complete_index.and_then(|i| items.get_mut(i))?;
    if complete.data_bytes > MAX_ASSEMBLED_YIELD_BYTES {
        return None;
    }
    complete.data.take()
}
