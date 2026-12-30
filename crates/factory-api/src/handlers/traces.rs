//! `/v1` run traces and trace retention.

use axum::Json;
use axum::extract::{Extension, State};
use axum::http::HeaderMap;
use axum::response::sse::{Event, KeepAlive, Sse};
use axum::response::{IntoResponse, Response};
use factory_core::identity::AuthContext;
use factory_core::ids::RunId;
use factory_core::trace::MAX_SPANS_PAGE;
use serde::Deserialize;
use tokio_stream::StreamExt as _;
use utoipa::IntoParams;
use uuid::Uuid;

use crate::ApiState;
use crate::dto::{
    PutTraceSettingsRequest, RUN_SPAN_EVENT, RUN_STREAM_DONE, RUN_TRACE_TOTALS_EVENT,
    RunStreamDoneResponse, SpanListResponse, SpanResponse, TraceResponse, TraceSettingsResponse,
    TraceTotalsEventResponse,
};
use crate::error::{ApiError, ProblemDetails};
use crate::handlers::runs::StreamEventsQuery;
use crate::handlers::{ApiJson, ApiPath, ApiQuery, validate_limit};
use crate::services::run_stream::initial_cursor;
use crate::services::stream::SessionRef;
use crate::services::trace_stream::TraceStreamItem;

/// Spans returned when the request names no `limit`.
const DEFAULT_SPANS_LIMIT: u32 = 100;

#[derive(Debug, Deserialize, IntoParams)]
#[serde(deny_unknown_fields)]
#[into_params(parameter_in = Query)]
pub struct ListSpansQuery {
    /// Return spans with `seq > after_seq` (default 0).
    #[param(minimum = 0)]
    pub after_seq: Option<i64>,
    /// Maximum number of spans per page (1..=500, default 100).
    #[param(minimum = 1, maximum = 500)]
    pub limit: Option<u32>,
}

/// Read a run's trace: its run, state, attempt and approval spans, cost and
/// token totals, and the revisions it ran with.
///
/// Model, tool, MCP and git spans are listed separately.
#[utoipa::path(
    get,
    path = "/v1/runs/{run_id}/trace",
    tag = "runs",
    security(("bearer" = [])),
    params(("run_id" = Uuid, Path, description = "Workflow run UUID")),
    responses(
        (status = 200, description = "Trace structure and totals", body = TraceResponse),
        (status = 404, description = "Workflow run not found", body = ProblemDetails),
    )
)]
pub async fn get_run_trace(
    State(state): State<ApiState>,
    Extension(auth): Extension<AuthContext>,
    ApiPath(run_id): ApiPath<Uuid>,
) -> Result<Json<TraceResponse>, ApiError> {
    let trace = state.traces().get(&auth, RunId::from_uuid(run_id)).await?;
    Ok(Json(trace.into()))
}

/// List a run's model, tool, MCP and git spans in the order they were stored.
#[utoipa::path(
    get,
    path = "/v1/runs/{run_id}/spans",
    tag = "runs",
    security(("bearer" = [])),
    params(("run_id" = Uuid, Path, description = "Workflow run UUID"), ListSpansQuery),
    responses(
        (status = 200, description = "Page of spans", body = SpanListResponse),
        (status = 404, description = "Workflow run not found", body = ProblemDetails),
        (status = 422, description = "Invalid cursor or limit", body = ProblemDetails),
    )
)]
pub async fn list_run_spans(
    State(state): State<ApiState>,
    Extension(auth): Extension<AuthContext>,
    ApiPath(run_id): ApiPath<Uuid>,
    ApiQuery(query): ApiQuery<ListSpansQuery>,
) -> Result<Json<SpanListResponse>, ApiError> {
    let limit = validate_limit(query.limit, DEFAULT_SPANS_LIMIT, MAX_SPANS_PAGE)?;
    let page = state
        .traces()
        .spans(
            &auth,
            RunId::from_uuid(run_id),
            query.after_seq.unwrap_or(0),
            limit,
        )
        .await?;
    Ok(Json(SpanListResponse {
        spans: page.spans.into_iter().map(Into::into).collect(),
        next_after_seq: page.next_after_seq,
        has_more: page.has_more,
        spans_pruned_at: page.pruned_at,
    }))
}

/// Follow a run's model, tool, MCP and git spans as Server-Sent Events.
///
/// Each `span` event carries a `SpanResponse` whose `seq` is its event id.
/// `totals` events carry a `TraceTotalsEventResponse` with updated totals
/// after each batch and before the stream ends. A `done` event carrying a
/// `RunStreamDoneResponse` closes the stream once the run finishes.
#[utoipa::path(
    get,
    path = "/v1/runs/{run_id}/spans/stream",
    tag = "runs",
    security(("bearer" = [])),
    params(
        ("run_id" = Uuid, Path, description = "Workflow run UUID"),
        ("Last-Event-ID" = Option<i64>, Header, description = "Sequence number of the last span already received"),
        StreamEventsQuery
    ),
    responses(
        (status = 200, description = "Event stream", body = String, content_type = "text/event-stream"),
        (status = 404, description = "Workflow run not found", body = ProblemDetails),
        (status = 422, description = "Invalid cursor", body = ProblemDetails),
        (status = 503, description = "Too many open streams", body = ProblemDetails),
    )
)]
pub async fn stream_run_spans(
    State(state): State<ApiState>,
    Extension(auth): Extension<AuthContext>,
    Extension(session): Extension<SessionRef>,
    ApiPath(run_id): ApiPath<Uuid>,
    headers: HeaderMap,
    ApiQuery(query): ApiQuery<StreamEventsQuery>,
) -> Result<Response, ApiError> {
    let cursor = initial_cursor(headers.get("last-event-id"), query.after_seq)?;
    let items = state
        .follow_run_spans(auth, session, RunId::from_uuid(run_id), cursor)
        .await?;
    let events = items.map(move |item| frame(run_id, item));
    Ok(Sse::new(events)
        .keep_alive(KeepAlive::default())
        .into_response())
}

fn frame(run_id: Uuid, item: TraceStreamItem) -> Result<Event, axum::Error> {
    match item {
        TraceStreamItem::Span(span) => Event::default()
            .id(span.seq.to_string())
            .event(RUN_SPAN_EVENT)
            .json_data(SpanResponse::from(*span)),
        TraceStreamItem::Totals { seq, totals } => Event::default()
            .id(seq.to_string())
            .event(RUN_TRACE_TOTALS_EVENT)
            .json_data(TraceTotalsEventResponse {
                seq,
                totals: totals.into(),
            }),
        TraceStreamItem::Done { seq } => Event::default()
            .id(seq.to_string())
            .event(RUN_STREAM_DONE)
            .json_data(RunStreamDoneResponse { run_id, seq }),
        TraceStreamItem::Retry(delay) => Ok(Event::default().retry(delay)),
    }
}

/// Read the tenant's trace retention.
#[utoipa::path(
    get,
    path = "/v1/trace-settings",
    tag = "runs",
    security(("bearer" = [])),
    responses((status = 200, description = "Trace settings", body = TraceSettingsResponse))
)]
pub async fn get_trace_settings(
    State(state): State<ApiState>,
    Extension(auth): Extension<AuthContext>,
) -> Result<Json<TraceSettingsResponse>, ApiError> {
    Ok(Json(state.traces().settings(&auth).await?.into()))
}

/// Change how long the tenant's leaf spans are kept. Tenant admins only.
#[utoipa::path(
    put,
    path = "/v1/trace-settings",
    tag = "runs",
    security(("bearer" = [])),
    request_body = PutTraceSettingsRequest,
    responses(
        (status = 200, description = "Stored trace settings", body = TraceSettingsResponse),
        (status = 403, description = "Tenant admin role required", body = ProblemDetails),
        (status = 422, description = "Retention out of range", body = ProblemDetails),
    )
)]
pub async fn put_trace_settings(
    State(state): State<ApiState>,
    Extension(auth): Extension<AuthContext>,
    ApiJson(body): ApiJson<PutTraceSettingsRequest>,
) -> Result<Json<TraceSettingsResponse>, ApiError> {
    let settings = state
        .traces()
        .put_settings(&auth, body.retention_days)
        .await?;
    Ok(Json(settings.into()))
}
