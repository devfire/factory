//! Turns `omp --mode=json` events into the text a follower wants to read:
//! what the model says, which tools it runs and what failed. Lines that are
//! not events pass through unchanged.

use serde_json::Value;

use crate::proxy::redact_secrets;

/// Longest event line held. Larger ones are transcripts, which repeat what
/// was already shown.
const MAX_LINE_BYTES: usize = 256 * 1024;
/// Longest tool argument summary.
const MAX_ARGS_CHARS: usize = 200;

pub(super) struct OmpText {
    line: Vec<u8>,
    oversized: bool,
    /// The last text shown did not end its line.
    mid_line: bool,
    secrets: Vec<String>,
}

impl OmpText {
    pub(super) fn new(secrets: &[String]) -> Self {
        Self {
            line: Vec::new(),
            oversized: false,
            mid_line: false,
            secrets: secrets.to_vec(),
        }
    }

    /// The text of every event completed by `bytes`.
    pub(super) fn push(&mut self, bytes: &[u8]) -> Vec<u8> {
        let mut text = Vec::new();
        for piece in bytes.split_inclusive(|&b| b == b'\n') {
            if self.line.len().saturating_add(piece.len()) > MAX_LINE_BYTES {
                self.oversized = true;
                self.line.clear();
            }
            if !self.oversized {
                self.line.extend_from_slice(piece);
            }
            if piece.ends_with(b"\n") {
                text.extend(self.take_line());
                self.oversized = false;
            }
        }
        text
    }

    /// The text of a last line that has no newline.
    pub(super) fn finish(&mut self) -> Vec<u8> {
        self.take_line()
    }

    fn take_line(&mut self) -> Vec<u8> {
        let line = std::mem::take(&mut self.line);
        let text = match serde_json::from_slice::<Value>(&line) {
            Ok(event) if event.get("type").is_some() => self.describe(&event).into_bytes(),
            Ok(_) | Err(_) => line,
        };
        if let Some(&last) = text.last() {
            self.mid_line = last != b'\n';
        }
        text
    }

    fn describe(&self, event: &Value) -> String {
        let field = |value: &Value, name: &str| {
            value
                .get(name)
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_owned()
        };
        // Ends an unfinished line of model text, whose own end may have been
        // too long to read.
        let lead = if self.mid_line { "\n" } else { "" };
        match field(event, "type").as_str() {
            "message_update" => {
                let Some(update) = event.get("assistantMessageEvent") else {
                    return String::new();
                };
                match field(update, "type").as_str() {
                    "text_delta" => field(update, "delta"),
                    "text_end" => "\n".to_owned(),
                    _ => String::new(),
                }
            }
            "tool_execution_start" => {
                let about = match field(event, "intent") {
                    intent if !intent.is_empty() => intent,
                    _ => event.get("args").map(Value::to_string).unwrap_or_default(),
                };
                // Redacted before it is shortened: half a secret would no
                // longer be recognised.
                let about: String = redact_secrets(&about, &self.secrets)
                    .chars()
                    .take(MAX_ARGS_CHARS)
                    .collect();
                format!("{lead}> {} {about}\n", field(event, "toolName"))
            }
            "tool_execution_end" if event.get("isError") == Some(&Value::Bool(true)) => {
                format!("{lead}> {} failed\n", field(event, "toolName"))
            }
            "message_end" => event
                .get("message")
                .map(|message| field(message, "errorMessage"))
                .filter(|error| !error.is_empty())
                .map(|error| format!("{lead}error: {error}\n"))
                .unwrap_or_default(),
            _ => String::new(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn read(stream: &str, secrets: &[&str]) -> String {
        let secrets: Vec<String> = secrets.iter().map(ToString::to_string).collect();
        let mut decoder = OmpText::new(&secrets);
        let mut out = Vec::new();
        for byte in stream.as_bytes().chunks(7) {
            out.extend(decoder.push(byte));
        }
        out.extend(decoder.finish());
        String::from_utf8(out).unwrap()
    }

    #[test]
    fn events_become_readable_text() {
        let stream = concat!(
            r#"{"type":"agent_start"}"#,
            "\n",
            r#"{"type":"message_update","assistantMessageEvent":{"type":"text_delta","delta":"Look"}}"#,
            "\n",
            r#"{"type":"message_update","assistantMessageEvent":{"type":"text_delta","delta":"ing."}}"#,
            "\n",
            r#"{"type":"message_update","assistantMessageEvent":{"type":"text_end"}}"#,
            "\n",
            r#"{"type":"tool_execution_start","toolName":"bash","args":{"command":"ls"}}"#,
            "\n",
            r#"{"type":"tool_execution_end","toolName":"bash","isError":true}"#,
            "\n",
            "plain warning\n",
        );
        assert_eq!(
            read(stream, &[]),
            "Looking.\n> bash {\"command\":\"ls\"}\n> bash failed\nplain warning\n"
        );
    }

    #[test]
    fn a_tool_line_starts_its_own_line_when_the_text_end_was_too_long() {
        let stream = format!(
            "{}\n{{\"type\":\"message_update\",\"assistantMessageEvent\":\
             {{\"type\":\"text_end\",\"content\":\"{}\"}}}}\n{}\n",
            r#"{"type":"message_update","assistantMessageEvent":{"type":"text_delta","delta":"Hi"}}"#,
            "x".repeat(MAX_LINE_BYTES),
            r#"{"type":"tool_execution_start","toolName":"bash","args":{}}"#,
        );
        assert_eq!(read(&stream, &[]), "Hi\n> bash {}\n");
    }

    #[test]
    fn a_secret_is_redacted_before_arguments_are_shortened() {
        let secret = "sk-secret-value";
        let pad = "x".repeat(MAX_ARGS_CHARS - 4);
        let stream = format!(
            "{{\"type\":\"tool_execution_start\",\"toolName\":\"t\",\"intent\":\"{pad}{secret}\"}}\n"
        );
        assert!(!read(&stream, &[secret]).contains("sk-s"));
    }
}
