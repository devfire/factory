//! Typed client for run traces (`/v1/runs/{run_id}/trace`, `/spans`,
//! `/spans/stream` and `/v1/trace-settings`).

use reqwest::Method;
use uuid::Uuid;

use crate::client::{ClientError, FactoryClient};
use crate::client_stream::SseConnection;
use crate::dto::{
    PutTraceSettingsRequest, RUN_SPAN_EVENT, RUN_STREAM_DONE, SpanListResponse, SpanResponse,
    TraceResponse, TraceSettingsResponse,
};

/// A live subscription to a run's spans. Reconnects from the last delivered
/// sequence number when the connection drops.
pub struct RunSpanStream<'a> {
    connection: SseConnection<'a>,
    finished: bool,
}

impl RunSpanStream<'_> {
    /// The next span, or `None` once the run has finished.
    ///
    /// # Errors
    ///
    /// Returns the server's refusal when reconnecting is rejected, the
    /// transport error after repeated failed reconnects, and a decode error
    /// for a malformed stream.
    pub async fn next(&mut self) -> Result<Option<SpanResponse>, ClientError> {
        while !self.finished {
            let (event, data) = self.connection.frame().await?;
            match event.as_str() {
                RUN_SPAN_EVENT => {
                    let span: SpanResponse = serde_json::from_str(&data)?;
                    self.connection
                        .url
                        .set_query(Some(&format!("after_seq={}", span.seq)));
                    return Ok(Some(span));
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

impl FactoryClient {
    /// Reads a run's trace structure and totals via
    /// `GET /v1/runs/{run_id}/trace`.
    ///
    /// # Errors
    ///
    /// Returns [`ClientError`] on HTTP (`404` when missing), URL, or decode failure.
    pub async fn get_run_trace(&self, run_id: Uuid) -> Result<TraceResponse, ClientError> {
        self.get_json(&format!("v1/runs/{run_id}/trace")).await
    }

    /// One page of a run's leaf spans via `GET /v1/runs/{run_id}/spans`.
    ///
    /// # Errors
    ///
    /// As [`FactoryClient::get_run_trace`], and `422` on an invalid cursor or limit.
    pub async fn list_run_spans(
        &self,
        run_id: Uuid,
        after_seq: Option<i64>,
        limit: Option<u32>,
    ) -> Result<SpanListResponse, ClientError> {
        let mut url = self.join_url(&format!("v1/runs/{run_id}/spans"))?;
        {
            let mut pairs = url.query_pairs_mut();
            pairs.append_pair("after_seq", &after_seq.unwrap_or(0).to_string());
            if let Some(limit) = limit {
                pairs.append_pair("limit", &limit.to_string());
            }
        }
        self.get_json_url(&url).await
    }

    /// Follows a run's spans with `seq > after_seq` via
    /// `GET /v1/runs/{run_id}/spans/stream`.
    ///
    /// # Errors
    ///
    /// Returns [`ClientError::Api`] when the server refuses the stream, and
    /// the transport error when it stays unreachable.
    pub async fn stream_run_spans(
        &self,
        run_id: Uuid,
        after_seq: Option<i64>,
    ) -> Result<RunSpanStream<'_>, ClientError> {
        let mut url = self.join_url(&format!("v1/runs/{run_id}/spans/stream"))?;
        url.query_pairs_mut()
            .append_pair("after_seq", &after_seq.unwrap_or(0).to_string());
        Ok(RunSpanStream {
            connection: SseConnection::open(self, url).await?,
            finished: false,
        })
    }

    /// Reads the tenant's trace retention via `GET /v1/trace-settings`.
    ///
    /// # Errors
    ///
    /// Returns [`ClientError`] on HTTP, URL, or decode failure.
    pub async fn get_trace_settings(&self) -> Result<TraceSettingsResponse, ClientError> {
        self.get_json("v1/trace-settings").await
    }

    /// Changes the tenant's trace retention via `PUT /v1/trace-settings`.
    ///
    /// # Errors
    ///
    /// `403` for members, `422` when out of range.
    pub async fn put_trace_settings(
        &self,
        request: &PutTraceSettingsRequest,
    ) -> Result<TraceSettingsResponse, ClientError> {
        self.request_json(Method::PUT, "v1/trace-settings", None, Some(request))
            .await
    }
}
