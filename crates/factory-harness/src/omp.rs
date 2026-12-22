use factory_core::model::CostUsd;
use std::time::Duration;

/// Builds the argument vector for headless `omp` YOLO execution inside `bwrap`.
#[must_use]
pub fn build_omp_yolo_argv(
    omp_sandbox_path: &str,
    prompt: &str,
    model: &str,
    max_cost_usd: CostUsd,
    max_time: Duration,
    output_schema: Option<&str>,
) -> Vec<String> {
    let mut argv = vec![
        omp_sandbox_path.to_owned(),
        "-p".to_owned(),
        "--approval-mode=yolo".to_owned(),
        "--mode=json".to_owned(),
        "--no-pty".to_owned(),
        "--no-session".to_owned(),
        "--cwd=/workspace".to_owned(),
        format!("--max-cost={max_cost_usd}"),
        format!("--max-time={}", max_time.as_secs().max(1)),
        format!("--model={model}"),
    ];
    if let Some(schema) = output_schema {
        argv.push(format!("--output-schema={schema}"));
        argv.push("--output-schema-mode=strict".to_owned());
    }
    argv.push("--".to_owned());
    argv.push(prompt.to_owned());
    argv
}

/// Best-effort extraction of `cost_usd` and structured JSON payload from `omp --mode=json` stdout.
///
/// For `agent_end` envelopes, only a confirmed successful `yield` tool result is returned;
/// envelopes without one yield `None` so full agent transcripts are never duplicated into
/// `structured_output`.
#[must_use]
pub fn parse_omp_json_stdout(stdout: &str) -> (Option<CostUsd>, Option<serde_json::Value>) {
    // Try parsing the full stdout as a single JSON object first.
    if let Ok(val) = serde_json::from_str::<serde_json::Value>(stdout.trim()) {
        let cost = extract_cost(&val);
        return (cost, normalize_structured_output(val));
    }

    // Fallback: scan JSONL lines from the end for the final summary/result object.
    let mut last_obj: Option<serde_json::Value> = None;
    let mut cost: Option<CostUsd> = None;
    for line in stdout.lines().rev() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if let Ok(val) = serde_json::from_str::<serde_json::Value>(trimmed) {
            if cost.is_none() {
                cost = extract_cost(&val);
            }
            if last_obj.is_none() {
                last_obj = Some(val);
            }
            if cost.is_some() && last_obj.is_some() {
                break;
            }
        }
    }
    (cost, last_obj.and_then(normalize_structured_output))
}

fn normalize_structured_output(value: serde_json::Value) -> Option<serde_json::Value> {
    if value.get("type").and_then(serde_json::Value::as_str) != Some("agent_end") {
        return Some(value);
    }
    value
        .get("messages")
        .and_then(serde_json::Value::as_array)
        .and_then(|messages| messages.last())
        .filter(|message| {
            message.get("role").and_then(serde_json::Value::as_str) == Some("toolResult")
                && message.get("toolName").and_then(serde_json::Value::as_str) == Some("yield")
                && message.get("isError").and_then(serde_json::Value::as_bool) != Some(true)
        })
        .and_then(|message| message.get("details"))
        .filter(|details| {
            details.get("status").and_then(serde_json::Value::as_str) == Some("success")
        })
        .and_then(|details| details.get("data"))
        .cloned()
}

fn extract_cost(val: &serde_json::Value) -> Option<CostUsd> {
    val.get("cost_usd")
        .and_then(serde_json::Value::as_f64)
        .or_else(|| {
            val.get("total_cost_usd")
                .and_then(serde_json::Value::as_f64)
        })
        .or_else(|| {
            val.get("usage")
                .and_then(|u| u.get("cost_usd"))
                .and_then(serde_json::Value::as_f64)
        })
        .and_then(|v| CostUsd::try_from_usd_f64(v).ok())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn omp_argv_places_separator_before_prompt() {
        let argv = build_omp_yolo_argv(
            "/opt/factory/bin/omp",
            "--sneaky-flag-looking-prompt",
            "sonnet",
            CostUsd::from_usd_whole(5),
            Duration::from_secs(300),
            None,
        );
        let sep_pos = argv.iter().position(|a| a == "--").unwrap();
        assert_eq!(argv[sep_pos + 1], "--sneaky-flag-looking-prompt");
        assert!(argv.contains(&"--approval-mode=yolo".to_owned()));
        assert!(argv.contains(&"--mode=json".to_owned()));
    }

    #[test]
    fn parse_omp_jsonl_extracts_cost() {
        let out = "{\"event\":\"start\"}\n{\"event\":\"done\",\"usage\":{\"cost_usd\":0.42}}\n";
        let (cost, obj) = parse_omp_json_stdout(out);
        assert_eq!(cost, Some(CostUsd::try_from_micros(420_000).unwrap()));
        assert!(obj.is_some());
    }

    #[test]
    fn parse_omp_jsonl_extracts_confirmed_yield_result() {
        for verdict in ["approved", "changes_requested"] {
            let envelope = serde_json::json!({
                "type": "agent_end",
                "messages": [
                    {
                        "role": "assistant",
                        "content": [{
                            "type": "toolCall",
                            "name": "yield",
                            "arguments": {"data": {"verdict": "unconfirmed"}}
                        }]
                    },
                    {
                        "role": "toolResult",
                        "toolName": "yield",
                        "isError": false,
                        "details": {
                            "status": "success",
                            "data": {"verdict": verdict, "summary": "ok"}
                        }
                    }
                ]
            });
            let out = format!("{{\"event\":\"start\"}}\n{envelope}\n");
            let (_, obj) = parse_omp_json_stdout(&out);
            assert_eq!(
                obj,
                Some(serde_json::json!({"verdict": verdict, "summary": "ok"}))
            );
        }
    }

    #[test]
    fn parse_omp_json_omits_agent_end_without_confirmed_yield() {
        let non_yield = serde_json::json!({
            "type": "agent_end",
            "messages": [{
                "role": "toolResult",
                "toolName": "read",
                "details": {"status": "success", "data": {"verdict": "approved"}}
            }]
        });
        assert_eq!(parse_omp_json_stdout(&non_yield.to_string()).1, None);

        let errored_yield = serde_json::json!({
            "type": "agent_end",
            "messages": [{
                "role": "toolResult",
                "toolName": "yield",
                "isError": true,
                "details": {"status": "success", "data": {"verdict": "approved"}}
            }]
        });
        assert_eq!(parse_omp_json_stdout(&errored_yield.to_string()).1, None);

        // Malformed / non-JSON stdout returns (None, None).
        assert_eq!(parse_omp_json_stdout("not json\n{broken"), (None, None));
    }

    #[test]
    fn parse_omp_jsonl_drops_large_agent_end_transcript_but_keeps_cost() {
        let payload = "x".repeat(4_096);
        let messages: Vec<_> = (0..50)
            .map(|i| {
                serde_json::json!({
                    "role": if i % 2 == 0 { "assistant" } else { "toolResult" },
                    "content": [{"type": "text", "text": payload}]
                })
            })
            .collect();
        let envelope = serde_json::json!({
            "type": "agent_end",
            "messages": messages,
        });
        let out =
            format!("{{\"type\":\"turn_end\",\"usage\":{{\"cost_usd\":0.15}}}}\n{envelope}\n");
        let (cost, obj) = parse_omp_json_stdout(&out);
        assert_eq!(cost, Some(CostUsd::try_from_micros(150_000).unwrap()));
        assert_eq!(obj, None);
    }
}
