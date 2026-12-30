//! Response id, model and finish reason, read as lines arrive: Anthropic
//! sends the first two only at the start of a stream.

use std::time::Instant;

use serde_json::Value;

use super::trace::duration_ms;

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub(super) struct ResponseMeta {
    pub(super) id: Option<String>,
    pub(super) model: Option<String>,
    pub(super) finish_reason: Option<String>,
    /// Time to the first `data:` frame that is not a keep-alive.
    pub(super) first_token_ms: Option<u64>,
}

fn text_at<'a>(value: &'a Value, paths: &[&str]) -> Option<&'a str> {
    paths
        .iter()
        .find_map(|path| value.pointer(path).and_then(Value::as_str))
}

fn contains(haystack: &[u8], needle: &str) -> bool {
    haystack
        .windows(needle.len())
        .any(|window| window == needle.as_bytes())
}

impl ResponseMeta {
    /// Fills what is still missing from one provider payload.
    pub(super) fn observe(&mut self, value: &Value) {
        if self.id.is_none() {
            self.id = text_at(
                value,
                &["/id", "/message/id", "/response/id", "/responseId"],
            )
            .map(str::to_owned);
        }
        if self.model.is_none() {
            self.model = text_at(
                value,
                &[
                    "/model",
                    "/message/model",
                    "/response/model",
                    "/modelVersion",
                ],
            )
            .map(str::to_owned);
        }
        let reason = text_at(
            value,
            &[
                "/choices/0/finish_reason",
                "/delta/stop_reason",
                "/stop_reason",
                "/candidates/0/finishReason",
                "/response/incomplete_details/reason",
            ],
        )
        // The Responses API reports completion as a status.
        .or_else(|| {
            text_at(value, &["/response/status", "/status"])
                .filter(|status| matches!(*status, "completed" | "failed" | "incomplete"))
        });
        if let Some(reason) = reason {
            self.finish_reason = Some(reason.to_owned());
        }
    }

    /// One line of a `text/event-stream` body, for a call begun at `started`.
    pub(super) fn observe_line(&mut self, line: &[u8], started: Instant) {
        let Some(data) = line.trim_ascii().strip_prefix(b"data:") else {
            return;
        };
        let data = data.trim_ascii();
        if data.is_empty() || data == b"[DONE]" || data.starts_with(br#"{"type":"ping""#) {
            return;
        }
        if self.first_token_ms.is_none() {
            self.first_token_ms = Some(duration_ms(started));
        }
        // Parse only lines that can still add something: a long stream is
        // mostly text deltas.
        let wanted = self.id.is_none()
            || self.model.is_none()
            || [
                "finish_reason",
                "stop_reason",
                "finishReason",
                r#""response":"#,
            ]
            .iter()
            .any(|key| contains(data, key));
        if wanted && let Ok(value) = serde_json::from_slice::<Value>(data) {
            self.observe(&value);
        }
    }

    /// A body that was not streamed.
    pub(super) fn observe_body(&mut self, body: &[u8]) {
        if let Ok(value) = serde_json::from_slice::<Value>(body) {
            self.observe(&value);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn read(lines: &[&str]) -> ResponseMeta {
        let mut meta = ResponseMeta::default();
        for line in lines {
            meta.observe_line(line.as_bytes(), Instant::now());
        }
        meta
    }

    fn expect(meta: &ResponseMeta, id: &str, model: &str, finish: Option<&str>) {
        assert_eq!(meta.id.as_deref(), Some(id), "{meta:?}");
        assert_eq!(meta.model.as_deref(), Some(model), "{meta:?}");
        assert_eq!(meta.finish_reason.as_deref(), finish, "{meta:?}");
        assert!(meta.first_token_ms.is_some());
    }

    #[test]
    fn each_provider_streamed_and_cut_short() {
        let anthropic = [
            "event: message_start\n",
            r#"data: {"type":"message_start","message":{"id":"msg_1","model":"claude-x","stop_reason":null}}"#,
            r#"data: {"type":"content_block_delta","delta":{"text":"hi"}}"#,
            r#"data: {"type":"message_delta","delta":{"stop_reason":"end_turn"}}"#,
        ];
        expect(&read(&anthropic), "msg_1", "claude-x", Some("end_turn"));
        expect(&read(&anthropic[..3]), "msg_1", "claude-x", None);

        let openai = [
            r#"data: {"id":"chatcmpl-1","model":"gpt-x","choices":[{"delta":{},"finish_reason":null}]}"#,
            r#"data: {"id":"chatcmpl-1","model":"gpt-x","choices":[{"delta":{},"finish_reason":"stop"}]}"#,
            "data: [DONE]",
        ];
        expect(&read(&openai), "chatcmpl-1", "gpt-x", Some("stop"));
        expect(&read(&openai[..1]), "chatcmpl-1", "gpt-x", None);

        let responses = [
            r#"data: {"type":"response.created","response":{"id":"resp_1","model":"gpt-y","status":"in_progress"}}"#,
            r#"data: {"type":"response.output_text.delta","delta":"a"}"#,
            r#"data: {"type":"response.completed","response":{"id":"resp_1","model":"gpt-y","status":"completed"}}"#,
        ];
        expect(&read(&responses), "resp_1", "gpt-y", Some("completed"));
        expect(&read(&responses[..2]), "resp_1", "gpt-y", None);

        let google = [
            r#"data: {"responseId":"g1","modelVersion":"gemini-x","candidates":[{"content":{}}]}"#,
            r#"data: {"responseId":"g1","modelVersion":"gemini-x","candidates":[{"finishReason":"STOP"}]}"#,
        ];
        expect(&read(&google), "g1", "gemini-x", Some("STOP"));
        expect(&read(&google[..1]), "g1", "gemini-x", None);
    }

    #[test]
    fn keep_alives_are_not_the_first_token() {
        let meta = read(&[": keep-alive", "data: ", r#"data: {"type":"ping"}"#]);
        assert_eq!(meta, ResponseMeta::default());
    }

    #[test]
    fn a_body_that_was_not_streamed() {
        let mut meta = ResponseMeta::default();
        meta.observe_body(br#"{"id":"msg_2","model":"claude-y","stop_reason":"max_tokens"}"#);
        assert_eq!(meta.id.as_deref(), Some("msg_2"));
        assert_eq!(meta.finish_reason.as_deref(), Some("max_tokens"));
        assert_eq!(meta.first_token_ms, None);
    }
}
