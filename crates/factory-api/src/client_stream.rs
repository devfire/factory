//! `GET /v1/runs/{run_id}/events/stream`: following a run live.

use std::time::Duration;

use reqwest::header::{ACCEPT, AUTHORIZATION};
use reqwest::{Method, Response, StatusCode};
use secrecy::ExposeSecret;
use uuid::Uuid;

use crate::client::{
    ClientError, FactoryClient, parse_retry_after, read_bounded_bytes, status_error,
};
use crate::dto::{EventResponse, RUN_STREAM_DONE, RUN_STREAM_EVENT, RunStreamDoneResponse};

/// The server sends a keep-alive every 15 s; silence for this long means the
/// connection is dead.
const IDLE_TIMEOUT: Duration = Duration::from_secs(45);
/// Consecutive connections that delivered nothing before giving up.
const MAX_RECONNECTS: u32 = 10;
const MAX_RECONNECT_DELAY: Duration = Duration::from_secs(10);
/// Bound on one line and on one event's data.
const MAX_STREAM_MESSAGE_BYTES: usize = 4 * 1024 * 1024;
const MAX_ERROR_BODY_BYTES: usize = 64 * 1024;

/// What a run's event stream delivers.
#[derive(Debug, Clone)]
pub enum RunStreamMessage {
    Event(EventResponse),
    /// The run finished; nothing follows.
    Done(RunStreamDoneResponse),
}

/// Incremental parser of the `text/event-stream` framing.
#[derive(Default)]
struct SseParser {
    buffer: Vec<u8>,
    /// Bytes of `buffer` already known to hold no newline.
    scanned: usize,
    event: String,
    data: String,
}

impl SseParser {
    fn push(&mut self, chunk: &[u8]) {
        self.buffer.extend_from_slice(chunk);
    }

    /// The next complete line, without its terminator.
    fn line(&mut self) -> Result<Option<String>, ClientError> {
        let newline = self
            .buffer
            .iter()
            .skip(self.scanned)
            .position(|b| *b == b'\n');
        let Some(offset) = newline else {
            self.scanned = self.buffer.len();
            if self.buffer.len() > MAX_STREAM_MESSAGE_BYTES {
                return Err(ClientError::ResponseTooLarge {
                    max_bytes: MAX_STREAM_MESSAGE_BYTES,
                });
            }
            return Ok(None);
        };
        let end = self.scanned + offset;
        let mut line: Vec<u8> = self.buffer.drain(..=end).collect();
        self.scanned = 0;
        line.pop();
        if line.last() == Some(&b'\r') {
            line.pop();
        }
        Ok(Some(String::from_utf8_lossy(&line).into_owned()))
    }

    /// Feeds one line; returns the message a blank line completes.
    fn feed(&mut self, line: &str) -> Result<Option<RunStreamMessage>, ClientError> {
        if line.is_empty() {
            let event = std::mem::take(&mut self.event);
            let data = std::mem::take(&mut self.data);
            return Ok(match event.as_str() {
                RUN_STREAM_EVENT => Some(RunStreamMessage::Event(serde_json::from_str(&data)?)),
                RUN_STREAM_DONE => Some(RunStreamMessage::Done(serde_json::from_str(&data)?)),
                _ => None,
            });
        }
        // A line starting with `:` is a comment (the keep-alive).
        let (field, value) = line.split_once(':').unwrap_or((line, ""));
        let value = value.strip_prefix(' ').unwrap_or(value);
        match field {
            "event" => value.clone_into(&mut self.event),
            "data" => {
                if self.data.len().saturating_add(value.len()) > MAX_STREAM_MESSAGE_BYTES {
                    return Err(ClientError::ResponseTooLarge {
                        max_bytes: MAX_STREAM_MESSAGE_BYTES,
                    });
                }
                if !self.data.is_empty() {
                    self.data.push('\n');
                }
                self.data.push_str(value);
            }
            _ => {}
        }
        Ok(None)
    }
}

/// A live subscription to one run. Reconnects from the last delivered
/// sequence number when the connection drops.
pub struct RunEventStream<'a> {
    client: &'a FactoryClient,
    run_id: Uuid,
    after_seq: i64,
    response: Option<Response>,
    parser: SseParser,
    failures: u32,
    finished: bool,
}

impl RunEventStream<'_> {
    /// The next event, `Done` once when the run finishes, then `None`.
    ///
    /// # Errors
    ///
    /// Returns the server's refusal when reconnecting is rejected (for
    /// example `401` after the session ended), [`ClientError::StreamClosed`]
    /// or the transport error after repeated failed reconnects, and
    /// [`ClientError::Decode`] or [`ClientError::ResponseTooLarge`] for a
    /// malformed stream.
    pub async fn next(&mut self) -> Result<Option<RunStreamMessage>, ClientError> {
        loop {
            if self.finished {
                return Ok(None);
            }
            if self.response.is_none() {
                self.connect().await?;
            }
            while let Some(line) = self.parser.line()? {
                // Any complete line, keep-alives included, proves the link.
                self.failures = 0;
                match self.parser.feed(&line)? {
                    Some(RunStreamMessage::Event(event)) => {
                        self.after_seq = event.seq;
                        return Ok(Some(RunStreamMessage::Event(event)));
                    }
                    Some(done @ RunStreamMessage::Done(_)) => {
                        self.finished = true;
                        self.response = None;
                        return Ok(Some(done));
                    }
                    None => {}
                }
            }
            let Some(response) = self.response.as_mut() else {
                continue;
            };
            match tokio::time::timeout(IDLE_TIMEOUT, response.chunk()).await {
                Ok(Ok(Some(chunk))) => self.parser.push(&chunk),
                Ok(Err(err)) => self.back_off(err.into(), None).await?,
                Ok(Ok(None)) | Err(_) => self.back_off(ClientError::StreamClosed, None).await?,
            }
        }
    }

    /// Drops the connection and waits before the next one, or gives up with
    /// `error`.
    async fn back_off(
        &mut self,
        error: ClientError,
        retry_after: Option<Duration>,
    ) -> Result<(), ClientError> {
        self.response = None;
        self.parser = SseParser::default();
        self.failures += 1;
        if self.failures > MAX_RECONNECTS {
            return Err(error);
        }
        let delay = retry_after.unwrap_or_else(|| {
            self.client
                .policy
                .initial_interval
                .saturating_mul(1 << (self.failures - 1).min(16))
        });
        tokio::time::sleep(delay.min(MAX_RECONNECT_DELAY)).await;
        Ok(())
    }

    /// Opens a connection resuming after the last delivered event.
    async fn connect(&mut self) -> Result<(), ClientError> {
        let client = self.client;
        let mut url = client.join_url(&format!("v1/runs/{}/events/stream", self.run_id))?;
        url.query_pairs_mut()
            .append_pair("after_seq", &self.after_seq.to_string());
        loop {
            // No request timeout: it would cut the stream off. Only the wait
            // for the response headers is bounded.
            let mut request = client
                .http
                .get(url.clone())
                .header(ACCEPT, "text/event-stream");
            if let Some(api_key) = &client.api_key {
                request =
                    request.header(AUTHORIZATION, format!("Bearer {}", api_key.expose_secret()));
            }
            let sent =
                tokio::time::timeout(client.policy.per_attempt_timeout, request.send()).await;
            match sent {
                Ok(Ok(response)) if response.status().is_success() => {
                    self.response = Some(response);
                    return Ok(());
                }
                Ok(Ok(response)) => {
                    let status = response.status();
                    let retry_after = parse_retry_after(&response);
                    let body = read_bounded_bytes(response, MAX_ERROR_BODY_BYTES)
                        .await
                        .unwrap_or_default();
                    let error = status_error(status, &Method::GET, &url, &body);
                    if !matches!(
                        status,
                        StatusCode::TOO_MANY_REQUESTS
                            | StatusCode::BAD_GATEWAY
                            | StatusCode::SERVICE_UNAVAILABLE
                            | StatusCode::GATEWAY_TIMEOUT
                    ) {
                        return Err(error);
                    }
                    self.back_off(error, retry_after).await?;
                }
                Ok(Err(err)) => self.back_off(err.into(), None).await?,
                Err(_) => self.back_off(ClientError::DeadlineExceeded, None).await?,
            }
        }
    }
}

impl FactoryClient {
    /// Follows a run's events with `seq > after_seq` via
    /// `GET /v1/runs/{run_id}/events/stream`.
    ///
    /// # Errors
    ///
    /// Returns [`ClientError::Api`] or [`ClientError::UnexpectedStatus`] when
    /// the server refuses the stream (for example `404` for an unknown run),
    /// and the transport error when it stays unreachable.
    pub async fn stream_run_events(
        &self,
        run_id: Uuid,
        after_seq: Option<i64>,
    ) -> Result<RunEventStream<'_>, ClientError> {
        let mut stream = RunEventStream {
            client: self,
            run_id,
            after_seq: after_seq.unwrap_or(0),
            response: None,
            parser: SseParser::default(),
            failures: 0,
            finished: false,
        };
        stream.connect().await?;
        Ok(stream)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parser_handles_split_chunks_comments_and_crlf() {
        let mut parser = SseParser::default();
        let id = Uuid::nil();
        let wire = format!(
            ": keep-alive\r\n\r\nid: 3\r\nevent: done\r\ndata: {{\"run_id\":\"{id}\",\"seq\":3}}\r\n\r\n"
        );
        let mut messages = Vec::new();
        for chunk in wire.as_bytes().chunks(7) {
            parser.push(chunk);
            while let Some(line) = parser.line().unwrap() {
                messages.extend(parser.feed(&line).unwrap());
            }
        }
        assert!(matches!(
            messages.as_slice(),
            [RunStreamMessage::Done(RunStreamDoneResponse { seq: 3, .. })]
        ));
    }

    #[test]
    fn parser_bounds_an_endless_line() {
        let mut parser = SseParser::default();
        parser.push(&vec![b'x'; MAX_STREAM_MESSAGE_BYTES + 1]);
        assert!(matches!(
            parser.line(),
            Err(ClientError::ResponseTooLarge { .. })
        ));
    }
}
