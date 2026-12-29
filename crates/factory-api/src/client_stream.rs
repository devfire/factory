//! The `/v1` Server-Sent Event streams: a run's events, and live snapshots
//! of the run list and the work-item backlog.

use std::marker::PhantomData;
use std::time::Duration;

use reqwest::header::{ACCEPT, AUTHORIZATION};
use reqwest::{Method, Response, StatusCode, Url};
use secrecy::ExposeSecret;
use serde::de::DeserializeOwned;
use uuid::Uuid;

use crate::client::{
    ClientError, FactoryClient, MAX_LIST_RESPONSE_BYTES, parse_retry_after,
    status_error,
};
use crate::client_intake::ListWorkItemsParams;
use crate::dto::{
    EventResponse, RUN_OUTPUT_EVENT, RUN_STREAM_DONE, RUN_STREAM_EVENT, RunListResponse,
    RunStreamDoneResponse, SNAPSHOT_STREAM_EVENT, TaskOutputResponse, WorkItemListResponse,
    WorkItemResponse,
};

/// The server sends a keep-alive every 15 s; silence for this long means the
/// connection is dead.
const IDLE_TIMEOUT: Duration = Duration::from_secs(45);
/// Consecutive connections that delivered nothing before giving up.
const MAX_RECONNECTS: u32 = 10;
const MAX_RECONNECT_DELAY: Duration = Duration::from_secs(10);
/// Bound on one line and on one event's data. Snapshot events carry whole
/// lists, so this is the list bound, not the single-response bound.
const MAX_STREAM_MESSAGE_BYTES: usize = MAX_LIST_RESPONSE_BYTES;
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

    /// Feeds one line; returns the `(event, data)` frame a blank line ends.
    fn feed(&mut self, line: &str) -> Result<Option<(String, String)>, ClientError> {
        if line.is_empty() {
            let event = std::mem::take(&mut self.event);
            let data = std::mem::take(&mut self.data);
            return Ok((!event.is_empty()).then_some((event, data)));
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

/// One event stream over HTTP, reopened when the connection drops.
struct SseConnection<'a> {
    client: &'a FactoryClient,
    url: Url,
    response: Option<Response>,
    parser: SseParser,
    failures: u32,
}

impl<'a> SseConnection<'a> {
    async fn open(client: &'a FactoryClient, url: Url) -> Result<Self, ClientError> {
        let mut connection = Self {
            client,
            url,
            response: None,
            parser: SseParser::default(),
            failures: 0,
        };
        connection.connect().await?;
        Ok(connection)
    }

    /// The next `(event, data)` frame.
    async fn frame(&mut self) -> Result<(String, String), ClientError> {
        loop {
            if self.response.is_none() {
                self.connect().await?;
            }
            while let Some(line) = self.parser.line()? {
                // Only a keep-alive comment or a complete frame proves the
                // link; arbitrary lines must not reset the failure count.
                if line.starts_with(':') {
                    self.failures = 0;
                }
                if let Some(frame) = self.parser.feed(&line)? {
                    self.failures = 0;
                    return Ok(frame);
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

    /// Opens a connection to `url`.
    async fn connect(&mut self) -> Result<(), ClientError> {
        let client = self.client;
        let url = self.url.clone();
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
                    let is_event_stream = response
                        .headers()
                        .get(reqwest::header::CONTENT_TYPE)
                        .and_then(|value| value.to_str().ok())
                        .is_some_and(|value| value.starts_with("text/event-stream"));
                    if !is_event_stream {
                        let status = response.status();
                        let body = factory_egress::read_body_capped(response, MAX_ERROR_BODY_BYTES)
                            .await
                            .unwrap_or_default();
                        return Err(status_error(status, &Method::GET, &url, &body));
                    }
                    self.response = Some(response);
                    return Ok(());
                }
                Ok(Ok(response)) => {
                    let status = response.status();
                    let retry_after = parse_retry_after(&response);
                    let body = factory_egress::read_body_capped(response, MAX_ERROR_BODY_BYTES)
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

/// A live subscription to one run. Reconnects from the last delivered
/// sequence number when the connection drops.
pub struct RunEventStream<'a> {
    connection: SseConnection<'a>,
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
        while !self.finished {
            let (event, data) = self.connection.frame().await?;
            match event.as_str() {
                RUN_STREAM_EVENT => {
                    let event: EventResponse = serde_json::from_str(&data)?;
                    self.connection
                        .url
                        .set_query(Some(&format!("after_seq={}", event.seq)));
                    return Ok(Some(RunStreamMessage::Event(event)));
                }
                RUN_STREAM_DONE => {
                    self.finished = true;
                    self.connection.response = None;
                    return Ok(Some(RunStreamMessage::Done(serde_json::from_str(&data)?)));
                }
                _ => {}
            }
        }
        Ok(None)
    }
}

/// A live subscription to the output of a run's steps. Reconnects from the
/// last delivered sequence number when the connection drops.
pub struct RunOutputStream<'a> {
    connection: SseConnection<'a>,
    finished: bool,
}

impl RunOutputStream<'_> {
    /// The next piece of output, or `None` once the run has finished.
    ///
    /// # Errors
    ///
    /// As [`RunEventStream::next`].
    pub async fn next(&mut self) -> Result<Option<TaskOutputResponse>, ClientError> {
        while !self.finished {
            let (event, data) = self.connection.frame().await?;
            match event.as_str() {
                RUN_OUTPUT_EVENT => {
                    let chunk: TaskOutputResponse = serde_json::from_str(&data)?;
                    self.connection
                        .url
                        .set_query(Some(&format!("after_seq={}", chunk.seq)));
                    return Ok(Some(chunk));
                }
                RUN_STREAM_DONE => {
                    self.finished = true;
                    self.connection.response = None;
                }
                _ => {}
            }
        }
        Ok(None)
    }
}

/// A live subscription to the current state of something: each item is a whole
/// snapshot, so a reconnect loses nothing.
pub struct SnapshotStream<'a, T> {
    connection: SseConnection<'a>,
    item: PhantomData<fn() -> T>,
}

impl<T: DeserializeOwned> SnapshotStream<'_, T> {
    /// The next snapshot, when the state changes.
    ///
    /// # Errors
    ///
    /// As [`RunEventStream::next`]. A stream of one work item also fails with
    /// `404` once the item is gone.
    pub async fn next(&mut self) -> Result<T, ClientError> {
        loop {
            let (event, data) = self.connection.frame().await?;
            if event == SNAPSHOT_STREAM_EVENT {
                return Ok(serde_json::from_str(&data)?);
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
        let mut url = self.join_url(&format!("v1/runs/{run_id}/events/stream"))?;
        url.query_pairs_mut()
            .append_pair("after_seq", &after_seq.unwrap_or(0).to_string());
        Ok(RunEventStream {
            connection: SseConnection::open(self, url).await?,
            finished: false,
        })
    }

    /// Follows the output of a run's steps with `seq > after_seq` via
    /// `GET /v1/runs/{run_id}/output/stream`.
    ///
    /// # Errors
    ///
    /// As [`FactoryClient::stream_run_events`].
    pub async fn stream_run_output(
        &self,
        run_id: Uuid,
        after_seq: Option<i64>,
    ) -> Result<RunOutputStream<'_>, ClientError> {
        let mut url = self.join_url(&format!("v1/runs/{run_id}/output/stream"))?;
        url.query_pairs_mut()
            .append_pair("after_seq", &after_seq.unwrap_or(0).to_string());
        Ok(RunOutputStream {
            connection: SseConnection::open(self, url).await?,
            finished: false,
        })
    }

    /// Follows the newest runs via `GET /v1/runs/events/stream`.
    ///
    /// # Errors
    ///
    /// As [`FactoryClient::stream_run_events`].
    pub async fn stream_runs(
        &self,
        workflow_id: Option<Uuid>,
        limit: Option<u32>,
    ) -> Result<SnapshotStream<'_, RunListResponse>, ClientError> {
        let mut url = self.join_url("v1/runs/events/stream")?;
        if let Some(id) = workflow_id {
            url.query_pairs_mut()
                .append_pair("workflow_id", &id.to_string());
        }
        if let Some(limit) = limit {
            url.query_pairs_mut()
                .append_pair("limit", &limit.to_string());
        }
        self.open_snapshots(url).await
    }

    /// Follows the backlog via `GET /v1/work-items/events/stream`. The stream
    /// has no pages, so `params.cursor` is not sent.
    ///
    /// # Errors
    ///
    /// As [`FactoryClient::stream_run_events`].
    pub async fn stream_work_items(
        &self,
        params: &ListWorkItemsParams,
    ) -> Result<SnapshotStream<'_, WorkItemListResponse>, ClientError> {
        let mut url = self.join_url("v1/work-items/events/stream")?;
        params.append_filters(&mut url)?;
        self.open_snapshots(url).await
    }

    /// Follows one work item via
    /// `GET /v1/work-items/{work_item_id}/events/stream`.
    ///
    /// # Errors
    ///
    /// As [`FactoryClient::stream_run_events`].
    pub async fn stream_work_item(
        &self,
        id: Uuid,
    ) -> Result<SnapshotStream<'_, WorkItemResponse>, ClientError> {
        let url = self.join_url(&format!("v1/work-items/{id}/events/stream"))?;
        self.open_snapshots(url).await
    }

    pub(crate) async fn open_snapshots<T>(
        &self,
        url: Url,
    ) -> Result<SnapshotStream<'_, T>, ClientError> {
        Ok(SnapshotStream {
            connection: SseConnection::open(self, url).await?,
            item: PhantomData,
        })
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
        let [(event, data)] = messages.as_slice() else {
            panic!("expected one frame, got {messages:?}");
        };
        assert_eq!(event, RUN_STREAM_DONE);
        assert!(data.contains("\"seq\":3"));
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
