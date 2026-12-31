//! Streaming JSON deserializer for large `omp --mode=json` lines: extracts
//! cost and confirmed `yield` items without materializing a full DOM.

use factory_core::model::CostUsd;
use serde::Deserialize;

use super::yield_assembly::{
    MAX_ASSEMBLED_YIELD_BYTES, MAX_YIELD_DATA_BYTES, MAX_YIELD_LABEL_BYTES, MAX_YIELD_LABELS,
    YieldItem, YieldType, assemble_yield_output,
};

#[derive(Debug, Deserialize, Default)]
struct StreamingUsageCost {
    #[serde(default)]
    total: Option<f64>,
}

#[derive(Debug, Deserialize, Default)]
struct StreamingMessageUsage {
    #[serde(default)]
    cost: Option<StreamingUsageCost>,
}

enum LabelElem {
    Short(String),
    TooLong,
    NonString,
}

impl<'de> Deserialize<'de> for LabelElem {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        struct LabelVisitor;
        impl<'de> serde::de::Visitor<'de> for LabelVisitor {
            type Value = LabelElem;

            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("yield label or ignored JSON value")
            }

            fn visit_str<E: serde::de::Error>(self, v: &str) -> Result<Self::Value, E> {
                if v.len() > MAX_YIELD_LABEL_BYTES {
                    return Ok(LabelElem::TooLong);
                }
                Ok(LabelElem::Short(v.to_owned()))
            }

            fn visit_string<E: serde::de::Error>(self, v: String) -> Result<Self::Value, E> {
                if v.len() > MAX_YIELD_LABEL_BYTES {
                    return Ok(LabelElem::TooLong);
                }
                Ok(LabelElem::Short(v))
            }

            fn visit_bool<E: serde::de::Error>(self, _: bool) -> Result<Self::Value, E> {
                Ok(LabelElem::NonString)
            }

            fn visit_i64<E: serde::de::Error>(self, _: i64) -> Result<Self::Value, E> {
                Ok(LabelElem::NonString)
            }

            fn visit_u64<E: serde::de::Error>(self, _: u64) -> Result<Self::Value, E> {
                Ok(LabelElem::NonString)
            }

            fn visit_f64<E: serde::de::Error>(self, _: f64) -> Result<Self::Value, E> {
                Ok(LabelElem::NonString)
            }

            fn visit_none<E: serde::de::Error>(self) -> Result<Self::Value, E> {
                Ok(LabelElem::NonString)
            }

            fn visit_unit<E: serde::de::Error>(self) -> Result<Self::Value, E> {
                Ok(LabelElem::NonString)
            }

            fn visit_seq<A: serde::de::SeqAccess<'de>>(
                self,
                mut seq: A,
            ) -> Result<Self::Value, A::Error> {
                while seq.next_element::<serde::de::IgnoredAny>()?.is_some() {}
                Ok(LabelElem::NonString)
            }

            fn visit_map<A: serde::de::MapAccess<'de>>(
                self,
                mut map: A,
            ) -> Result<Self::Value, A::Error> {
                while map
                    .next_entry::<serde::de::IgnoredAny, serde::de::IgnoredAny>()?
                    .is_some()
                {}
                Ok(LabelElem::NonString)
            }
        }
        deserializer.deserialize_any(LabelVisitor)
    }
}

impl<'de> Deserialize<'de> for YieldType {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        struct YieldTypeVisitor;
        impl<'de> serde::de::Visitor<'de> for YieldTypeVisitor {
            type Value = YieldType;

            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("yield type string or label array")
            }

            fn visit_bool<E: serde::de::Error>(self, _: bool) -> Result<Self::Value, E> {
                Ok(YieldType::Terminal)
            }

            fn visit_i64<E: serde::de::Error>(self, _: i64) -> Result<Self::Value, E> {
                Ok(YieldType::Terminal)
            }

            fn visit_u64<E: serde::de::Error>(self, _: u64) -> Result<Self::Value, E> {
                Ok(YieldType::Terminal)
            }

            fn visit_f64<E: serde::de::Error>(self, _: f64) -> Result<Self::Value, E> {
                Ok(YieldType::Terminal)
            }

            fn visit_str<E: serde::de::Error>(self, _: &str) -> Result<Self::Value, E> {
                Ok(YieldType::Terminal)
            }

            fn visit_none<E: serde::de::Error>(self) -> Result<Self::Value, E> {
                Ok(YieldType::Terminal)
            }

            fn visit_unit<E: serde::de::Error>(self) -> Result<Self::Value, E> {
                Ok(YieldType::Terminal)
            }

            fn visit_map<A: serde::de::MapAccess<'de>>(
                self,
                mut map: A,
            ) -> Result<Self::Value, A::Error> {
                while map
                    .next_entry::<serde::de::IgnoredAny, serde::de::IgnoredAny>()?
                    .is_some()
                {}
                Ok(YieldType::Terminal)
            }

            fn visit_seq<A: serde::de::SeqAccess<'de>>(
                self,
                mut seq: A,
            ) -> Result<Self::Value, A::Error> {
                let mut labels = Vec::new();
                let mut saw_any = false;
                let mut all_strings = true;
                let mut oversized = false;
                while let Some(elem) = seq.next_element::<LabelElem>()? {
                    saw_any = true;
                    match elem {
                        LabelElem::Short(s) => {
                            let trimmed = s.trim();
                            if !trimmed.is_empty() {
                                if labels.len() >= MAX_YIELD_LABELS {
                                    oversized = true;
                                    labels.clear();
                                    break;
                                }
                                labels.push(trimmed.to_owned());
                            }
                        }
                        LabelElem::TooLong => {
                            oversized = true;
                            labels.clear();
                            break;
                        }
                        LabelElem::NonString => {
                            all_strings = false;
                            labels.clear();
                            break;
                        }
                    }
                }
                if oversized || !all_strings {
                    while seq.next_element::<serde::de::IgnoredAny>()?.is_some() {}
                }
                if !saw_any || !all_strings {
                    Ok(YieldType::Terminal)
                } else if oversized {
                    Ok(YieldType::Oversized)
                } else {
                    Ok(YieldType::Incremental(labels))
                }
            }
        }
        deserializer.deserialize_any(YieldTypeVisitor)
    }
}

#[derive(Debug, Deserialize, Default)]
#[serde(bound(deserialize = "'de: 'a"))]
struct StreamingDetails<'a> {
    #[serde(default)]
    status: Option<String>,
    #[serde(default, rename = "type")]
    type_: YieldType,
    /// Borrowed raw JSON (issue #312): building a `Value` DOM for every
    /// message in a large transcript cost many times the line size in
    /// worker memory. Only confirmed yield items materialize it, and
    /// only under `MAX_YIELD_DATA_BYTES` and `MAX_JSON_NODES`.
    #[serde(default)]
    data: Option<&'a serde_json::value::RawValue>,
}

#[derive(Debug, Deserialize, Default)]
#[serde(bound(deserialize = "'de: 'a"))]
struct StreamingMessage<'a> {
    #[serde(default)]
    role: Option<String>,
    #[serde(default, rename = "toolName")]
    tool_name: Option<String>,
    #[serde(default, rename = "isError")]
    is_error: Option<bool>,
    #[serde(default)]
    details: Option<StreamingDetails<'a>>,
    #[serde(default)]
    usage: Option<StreamingMessageUsage>,
}

/// `messages` array deserialized by keeping only the confirmed yield
/// items, in order, so a
/// large transcript never materializes as a `Vec` of all messages (nor as
/// a DOM of their `content`).
#[derive(Debug, Default)]
struct YieldItemsOnly(Vec<YieldItem>);

impl YieldItemsOnly {
    fn empty() -> Self {
        Self(Vec::new())
    }
}

/// Bounded accumulator for confirmed yield items encountered while
/// streaming `agent_end.messages`.
#[derive(Default)]
struct YieldItemsAccumulator {
    items: Vec<YieldItem>,
    section_labels: usize,
    section_bytes: usize,
    overflowed: bool,
}

impl YieldItemsAccumulator {
    fn push(&mut self, details: StreamingDetails<'_>) {
        let raw_len = details.data.map_or(0, |raw| raw.get().len());
        match details.type_ {
            YieldType::Terminal => {
                if let Some(raw) = details.data {
                    // A complete result replaces everything before it, so drop
                    // prior items right away to keep memory bounded.
                    let data = parse_yield_data(raw);
                    if data.is_some() {
                        self.items.clear();
                        self.section_labels = 0;
                        self.section_bytes = 0;
                        self.overflowed = false;
                        self.items.push(YieldItem {
                            type_: YieldType::Terminal,
                            data,
                            data_bytes: raw_len,
                        });
                    }
                }
            }
            YieldType::Oversized => self.mark_overflowed(),
            YieldType::Incremental(labels) => {
                if self.overflowed || labels.is_empty() {
                    return;
                }
                let item_bytes = labels
                    .iter()
                    .map(String::len)
                    .sum::<usize>()
                    .saturating_add(raw_len.saturating_mul(labels.len()));
                self.section_labels = self.section_labels.saturating_add(labels.len());
                self.section_bytes = self.section_bytes.saturating_add(item_bytes);
                if self.section_labels > MAX_YIELD_LABELS
                    || self.section_bytes > MAX_ASSEMBLED_YIELD_BYTES
                {
                    self.mark_overflowed();
                    return;
                }
                // Only now, for a confirmed, within-budget yield item, is the
                // borrowed payload parsed.
                let data = details.data.and_then(parse_yield_data);
                self.items.push(YieldItem {
                    type_: YieldType::Incremental(labels),
                    data,
                    data_bytes: raw_len,
                });
            }
        }
    }

    fn mark_overflowed(&mut self) {
        self.overflowed = true;
        self.items.clear();
        self.items.push(YieldItem {
            type_: YieldType::Oversized,
            data: None,
            data_bytes: 0,
        });
    }
}

fn parse_yield_data(raw: &serde_json::value::RawValue) -> Option<serde_json::Value> {
    (raw.get().len() <= MAX_YIELD_DATA_BYTES)
        .then(|| {
            crate::bounded_json::parse_bounded_json(
                raw.get().as_bytes(),
                crate::bounded_json::MAX_JSON_NODES,
            )
            .ok()
        })
        .flatten()
}

impl<'de> Deserialize<'de> for YieldItemsOnly {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        struct VisitorImpl;
        impl<'de> serde::de::Visitor<'de> for VisitorImpl {
            type Value = YieldItemsOnly;
            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("messages array")
            }
            fn visit_none<E: serde::de::Error>(self) -> Result<Self::Value, E> {
                Ok(YieldItemsOnly::empty())
            }
            fn visit_unit<E: serde::de::Error>(self) -> Result<Self::Value, E> {
                Ok(YieldItemsOnly::empty())
            }
            fn visit_seq<A: serde::de::SeqAccess<'de>>(
                self,
                mut seq: A,
            ) -> Result<Self::Value, A::Error> {
                let mut acc = YieldItemsAccumulator::default();
                while let Some(msg) = seq.next_element::<StreamingMessage<'de>>()? {
                    if msg.role.as_deref() == Some("toolResult")
                        && msg.tool_name.as_deref() == Some("yield")
                        && msg.is_error != Some(true)
                        && msg
                            .details
                            .as_ref()
                            .is_some_and(|d| d.status.as_deref() == Some("success"))
                    {
                        acc.push(msg.details.unwrap_or_default());
                    }
                }
                Ok(YieldItemsOnly(acc.items))
            }
        }
        deserializer.deserialize_any(VisitorImpl)
    }
}

#[derive(Debug, Deserialize, Default)]
#[serde(bound(deserialize = "'de: 'a"))]
struct StreamingEnvelope<'a> {
    #[serde(default, rename = "type")]
    type_: Option<String>,
    #[serde(default)]
    message: Option<StreamingMessage<'a>>,
    #[serde(default)]
    messages: YieldItemsOnly,
}

/// Streaming equivalent of the DOM path for large lines: extracts cost and,
/// for `agent_end`, only the assembled confirmed `yield` payload. Non-`agent_end`
/// large lines yield no structured output (returning the whole line as a
/// DOM is exactly what this avoids); the `bool` reports whether the line
/// was an `agent_end`, and `None` means the line did not parse.
pub(super) fn streaming_summary(
    bytes: &[u8],
) -> Option<(Option<CostUsd>, Option<serde_json::Value>, bool)> {
    let env: StreamingEnvelope<'_> = serde_json::from_slice(bytes).ok()?;
    let cost = env
        .message
        .and_then(|m| m.usage)
        .and_then(|u| u.cost)
        .and_then(|c| c.total)
        .and_then(|v| CostUsd::try_from_usd_f64(v).ok());
    let is_agent_end = env.type_.as_deref() == Some("agent_end");
    let structured = if is_agent_end {
        assemble_yield_output(env.messages.0)
    } else {
        None
    };
    Some((cost, structured, is_agent_end))
}
