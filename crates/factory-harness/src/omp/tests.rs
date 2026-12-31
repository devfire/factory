use super::*;

#[test]
fn parse_omp_jsonl_extracts_cost() {
    // Real `omp --mode=json` shape: per-message cost at
    // `message.usage.cost.total`, summed over `message_end` events.
    let out = "{\"type\":\"message_end\",\"message\":{\"role\":\"assistant\",\"usage\":{\"cost\":{\"input\":0.003,\"output\":0.004,\"total\":0.007}}}}\n{\"type\":\"message_end\",\"message\":{\"role\":\"assistant\",\"usage\":{\"cost\":{\"input\":0.2,\"output\":0.213,\"total\":0.413}}}}\n";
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
    let out = format!(
        "{{\"type\":\"message_end\",\"message\":{{\"role\":\"assistant\",\"usage\":{{\"cost\":{{\"total\":0.15}}}}}}}}\n{envelope}\n"
    );
    let (cost, obj) = parse_omp_json_stdout(&out);
    assert_eq!(cost, Some(CostUsd::try_from_micros(150_000).unwrap()));
    assert_eq!(obj, None);
}

#[test]
fn stream_parser_extracts_cost_and_yield_across_chunk_boundaries() {
    let envelope = serde_json::json!({
        "type": "agent_end",
        "messages": [
            {
                "role": "assistant",
                "content": [{"type": "text", "text": "x".repeat(2_048)}]
            },
            {
                "role": "toolResult",
                "toolName": "yield",
                "isError": false,
                "details": {
                    "status": "success",
                    "data": {"verdict": "approved"}
                }
            }
        ]
    });
    let stream = format!(
        "{{\"type\":\"message_end\",\"message\":{{\"role\":\"assistant\",\"usage\":{{\"cost\":{{\"total\":0.27}}}}}}}}\n{envelope}\n"
    );
    let mut parser = OmpStreamParser::new(MAX_OMP_LINE_PARSE_BYTES);
    for chunk in stream.as_bytes().chunks(37) {
        parser.push(chunk);
    }
    let summary = parser.finish();
    assert_eq!(
        summary.cost_usd,
        Some(CostUsd::try_from_micros(270_000).unwrap())
    );
    assert_eq!(
        summary.structured_output,
        Some(serde_json::json!({"verdict": "approved"}))
    );
}

#[test]
fn stream_parser_skips_oversized_line_and_keeps_parsing_subsequent_lines() {
    let mut parser = OmpStreamParser::new(128);
    let huge_line = format!("{{\"noise\":\"{}\"}}\n", "a".repeat(200));
    parser.push(huge_line.as_bytes());
    parser.push(b"{\"type\":\"message_end\",\"message\":{\"role\":\"assistant\",\"usage\":{\"cost\":{\"total\":0.05}}}}\n");
    let summary = parser.finish();
    assert_eq!(
        summary.cost_usd,
        Some(CostUsd::try_from_micros(50_000).unwrap())
    );
    assert!(summary.structured_output.is_some());
}

#[test]
fn stream_parser_large_agent_end_uses_streaming_extraction() {
    // Line well over STREAMING_THRESHOLD: the streaming path (no DOM)
    // must still extract cost and the confirmed yield payload.
    let filler = "x".repeat(300 * 1024);
    let envelope = serde_json::json!({
        "type": "agent_end",
        "messages": [
            {"role": "assistant", "content": [{"type": "text", "text": filler}]},
            {
                "role": "toolResult",
                "toolName": "yield",
                "isError": false,
                "details": {"status": "success", "data": {"verdict": "approved"}}
            }
        ]
    });
    let line = envelope.to_string();
    assert!(line.len() > super::STREAMING_THRESHOLD);
    let mut parser = OmpStreamParser::new(MAX_OMP_LINE_PARSE_BYTES);
    parser.push(line.as_bytes());
    parser.push(b"\n");
    let summary = parser.finish();
    assert_eq!(
        summary.structured_output,
        Some(serde_json::json!({"verdict": "approved"}))
    );
}

#[test]
fn stream_parser_agent_end_without_yield_clears_previous_output() {
    // Small (DOM) and large (streaming) paths must agree: a final
    // `agent_end` with no confirmed `yield` clears earlier output.
    for filler_len in [100, 300 * 1024] {
        let envelope = serde_json::json!({
            "type": "agent_end",
            "messages": [
                {"role": "assistant", "content": [{"type": "text", "text": "x".repeat(filler_len)}]}
            ]
        });
        let mut parser = OmpStreamParser::new(MAX_OMP_LINE_PARSE_BYTES);
        parser.push(b"{\"type\":\"message_end\",\"message\":{\"role\":\"assistant\",\"usage\":{\"cost\":{\"total\":0.1}}}}\n");
        parser.push(envelope.to_string().as_bytes());
        parser.push(b"\n");
        assert_eq!(
            parser.finish().structured_output,
            None,
            "filler_len={filler_len}"
        );
    }
}

#[test]
fn yield_answer_survives_trailing_messages_events_and_sectioned_submit() {
    fn yield_result(details: &serde_json::Value) -> serde_json::Value {
        serde_json::json!({
            "role": "toolResult",
            "toolName": "yield",
            "isError": false,
            "details": details,
        })
    }
    let answer = serde_json::json!({"verdict": "approved"});
    // (a) Another tool result follows the yield in the same turn.
    let envelope = serde_json::json!({
        "type": "agent_end",
        "messages": [
            yield_result(&serde_json::json!({"status": "success", "data": answer})),
            {"role": "toolResult", "toolName": "read", "details": {"status": "success", "data": {"x": 1}}},
        ],
    });
    assert_eq!(
        parse_omp_json_stdout(&envelope.to_string()).1,
        Some(answer.clone())
    );
    // (b) Another event is printed after agent_end (stream + stdout paths).
    let stream =
        format!("{envelope}\n{{\"type\":\"tool_execution_update\",\"data\":{{\"x\":2}}}}\n");
    let mut parser = OmpStreamParser::new(MAX_OMP_LINE_PARSE_BYTES);
    parser.push(stream.as_bytes());
    assert_eq!(parser.finish().structured_output, Some(answer.clone()));
    assert_eq!(parse_omp_json_stdout(&stream).1, Some(answer));
    // (c) The answer is submitted in sections, finalized data-less.
    let sectioned = serde_json::json!({
        "type": "agent_end",
        "messages": [
            yield_result(&serde_json::json!({"status": "success", "type": ["verdict"], "data": "approved"})),
            yield_result(&serde_json::json!({"status": "success", "type": ["summary"], "data": "ok"})),
            yield_result(&serde_json::json!({"status": "success", "type": "result"})),
        ],
    });
    assert_eq!(
        parse_omp_json_stdout(&sectioned.to_string()).1,
        Some(serde_json::json!({"verdict": "approved", "summary": "ok"}))
    );
}

#[test]
fn yield_label_multiplication_and_over_budget_data_are_rejected() {
    // 10,000 labels x 100 KiB payload: rejected on both the small-line
    // DOM path and the large-line streaming path without multiplying
    // worker memory.
    let labels: Vec<&str> = vec!["a"; 10_000];
    let payload = "x".repeat(100 * 1024);
    let small_envelope = serde_json::json!({
        "type": "agent_end",
        "messages": [{
            "role": "toolResult",
            "toolName": "yield",
            "isError": false,
            "details": {
                "status": "success",
                "type": labels,
                "data": payload,
            }
        }]
    })
    .to_string();
    assert!(small_envelope.len() <= STREAMING_THRESHOLD);
    assert_eq!(parse_omp_json_stdout(&small_envelope).1, None);
    let mut parser = OmpStreamParser::new(MAX_OMP_LINE_PARSE_BYTES);
    parser.push(small_envelope.as_bytes());
    parser.push(b"\n");
    assert_eq!(parser.finish().structured_output, None);

    // Same attack on the streaming path (> STREAMING_THRESHOLD).
    let large_envelope = serde_json::json!({
        "type": "agent_end",
        "messages": [
            {"role": "assistant", "content": [{"type": "text", "text": "p".repeat(300 * 1024)}]},
            {
                "role": "toolResult",
                "toolName": "yield",
                "isError": false,
                "details": {
                    "status": "success",
                    "type": labels,
                    "data": payload,
                }
            }
        ]
    })
    .to_string();
    assert!(large_envelope.len() > STREAMING_THRESHOLD);
    let mut parser = OmpStreamParser::new(MAX_OMP_LINE_PARSE_BYTES);
    parser.push(large_envelope.as_bytes());
    parser.push(b"\n");
    assert_eq!(parser.finish().structured_output, None);

    // Within label-count cap, but total assembled bytes exceed the cap
    // (20 labels x 100 KiB = 2 MiB > 1 MiB).
    let many_bytes = serde_json::json!({
        "type": "agent_end",
        "messages": [{
            "role": "toolResult",
            "toolName": "yield",
            "isError": false,
            "details": {
                "status": "success",
                "type": vec!["a"; 20],
                "data": payload,
            }
        }]
    })
    .to_string();
    assert_eq!(parse_omp_json_stdout(&many_bytes).1, None);

    // Over-budget JSON nodes in streaming `details.data` are rejected.
    let mut dense_data = String::from("[");
    for i in 0..=crate::bounded_json::MAX_JSON_NODES {
        if i > 0 {
            dense_data.push(',');
        }
        dense_data.push('0');
    }
    dense_data.push(']');
    let dense_line = format!(
        "{{\"type\":\"agent_end\",\"messages\":[\
         {{\"role\":\"assistant\",\"content\":[{{\"type\":\"text\",\"text\":\"{}\"}}]}},\
         {{\"role\":\"toolResult\",\"toolName\":\"yield\",\"isError\":false,\
           \"details\":{{\"status\":\"success\",\"data\":{dense_data}}}}}\
         ]}}\n",
        "p".repeat(300 * 1024),
    );
    let mut parser = OmpStreamParser::new(MAX_OMP_LINE_PARSE_BYTES);
    parser.push(dense_line.as_bytes());
    assert_eq!(parser.finish().structured_output, None);
}
