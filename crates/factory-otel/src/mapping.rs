//! An export batch as OTLP messages with the `GenAI` semantic conventions.

use chrono::{DateTime, Utc};
use factory_core::model::CostUsd;
use factory_core::trace::{
    ExportBatch, ExportDetail, ExportSpan, LlmCall, SpanDetail, TokenCounts,
};
use opentelemetry_proto::tonic::collector::trace::v1::ExportTraceServiceRequest;
use opentelemetry_proto::tonic::common::v1::{AnyValue, ArrayValue, KeyValue, any_value};
use opentelemetry_proto::tonic::resource::v1::Resource;
use opentelemetry_proto::tonic::trace::v1::{
    ResourceSpans, ScopeSpans, Span, Status, span, status,
};
use prost::Message as _;

/// Most spans one request carries.
const MAX_REQUEST_SPANS: usize = 500;
/// A request stops growing at this size, well under a Collector's body limit.
const MAX_REQUEST_BYTES: usize = 4 * 1024 * 1024;

fn value(value: any_value::Value) -> AnyValue {
    AnyValue { value: Some(value) }
}

#[derive(Default)]
struct Attributes(Vec<KeyValue>);

impl Attributes {
    fn push(&mut self, key: &str, v: any_value::Value) {
        self.0.push(KeyValue {
            key: key.to_owned(),
            value: Some(value(v)),
            ..KeyValue::default()
        });
    }

    fn text(&mut self, key: &str, text: impl Into<String>) {
        self.push(key, any_value::Value::StringValue(text.into()));
    }

    fn maybe(&mut self, key: &str, text: Option<&String>) {
        if let Some(text) = text {
            self.text(key, text.clone());
        }
    }

    fn int(&mut self, key: &str, number: u64) {
        self.push(
            key,
            any_value::Value::IntValue(i64::try_from(number).unwrap_or(i64::MAX)),
        );
    }

    fn list(&mut self, key: &str, texts: impl IntoIterator<Item = String>) {
        let values: Vec<AnyValue> = texts
            .into_iter()
            .map(|text| value(any_value::Value::StringValue(text)))
            .collect();
        if !values.is_empty() {
            self.push(key, any_value::Value::ArrayValue(ArrayValue { values }));
        }
    }

    fn cost(&mut self, cost: CostUsd) {
        // Micro-dollars stay exact as a double far beyond any run's cost.
        #[allow(clippy::cast_precision_loss)]
        let dollars = cost.as_micros() as f64 / 1_000_000.0;
        self.push("gen_ai.usage.cost", any_value::Value::DoubleValue(dollars));
    }
}

fn nanos(at: DateTime<Utc>) -> u64 {
    at.timestamp_nanos_opt()
        .and_then(|nanos| u64::try_from(nanos).ok())
        .unwrap_or(0)
}

/// Input and output tokens as the convention counts them: input includes
/// cache reads and writes, output includes reasoning. Anthropic reports the
/// former apart, Google the latter.
fn totals(provider: &str, tokens: TokenCounts) -> (u64, u64) {
    let input = if provider == "anthropic" {
        tokens
            .input
            .saturating_add(tokens.cache_read)
            .saturating_add(tokens.cache_write)
    } else {
        tokens.input
    };
    let output = if provider == "google" {
        tokens.output.saturating_add(tokens.reasoning)
    } else {
        tokens.output
    };
    (input, output)
}

fn provider_name(provider: &str) -> &str {
    match provider {
        "google" => "gcp.gemini",
        "bedrock" => "aws.bedrock",
        other => other,
    }
}

fn model_call(attributes: &mut Attributes, call: &LlmCall, started_at: DateTime<Utc>) {
    attributes.text("gen_ai.operation.name", "chat");
    attributes.text("gen_ai.provider.name", provider_name(&call.provider));
    attributes.maybe("gen_ai.request.model", call.model.as_ref());
    attributes.maybe("gen_ai.response.model", call.response_model.as_ref());
    attributes.maybe("gen_ai.response.id", call.response_id.as_ref());
    attributes.list("gen_ai.response.finish_reasons", call.finish_reason.clone());
    let (input, output) = totals(&call.provider, call.tokens);
    attributes.int("gen_ai.usage.input_tokens", input);
    attributes.int("gen_ai.usage.output_tokens", output);
    attributes.int(
        "gen_ai.usage.cache_read.input_tokens",
        call.tokens.cache_read,
    );
    attributes.int(
        "gen_ai.usage.cache_creation.input_tokens",
        call.tokens.cache_write,
    );
    attributes.int(
        "gen_ai.usage.reasoning.output_tokens",
        call.tokens.reasoning,
    );
    if let Some(status) = call.http_status {
        attributes.int("http.response.status_code", u64::from(status));
    }
    if let Some(millis) = call.time_to_first_token_ms
        && let Some(first) = i64::try_from(millis)
            .ok()
            .and_then(chrono::TimeDelta::try_milliseconds)
            .and_then(|delay| started_at.checked_add_signed(delay))
    {
        attributes.text(
            "langfuse.observation.completion_start_time",
            first.to_rfc3339(),
        );
    }
    attributes.push(
        "factory.usage.estimated",
        any_value::Value::BoolValue(call.estimated),
    );
}

/// Adds what the span's kind says and returns the observation type, its cost
/// and whether it is a call out.
fn describe(attributes: &mut Attributes, span: &ExportSpan) -> (&'static str, CostUsd, bool) {
    match &span.detail {
        ExportDetail::Run(revisions) => {
            if let Some(id) = revisions.workflow_id {
                attributes.text("factory.workflow.id", id.to_string());
            }
            if let Some(revision) = revisions.workflow_revision {
                attributes.int("factory.workflow.revision", u64::from(revision));
            }
            attributes.text("factory.workflow.sha256", revisions.workflow_sha256.clone());
            attributes.text("factory.base_commit", revisions.base_commit_sha.clone());
            attributes.text(
                "factory.run.prompt_sha256",
                revisions.run_prompt_sha256.clone(),
            );
            attributes.list(
                "factory.workflow.prompts",
                revisions
                    .prompts
                    .iter()
                    .map(|p| format!("{}:{}", p.state_name, p.sha256)),
            );
            ("chain", CostUsd::ZERO, false)
        }
        ExportDetail::State | ExportDetail::Approval => ("span", CostUsd::ZERO, false),
        ExportDetail::Attempt {
            prompt_sha256,
            skills,
            mcp_servers,
        } => {
            attributes.maybe("factory.prompt.sha256", prompt_sha256.as_ref());
            attributes.list("factory.skills", skills.clone());
            attributes.list("factory.mcp_servers", mcp_servers.clone());
            ("agent", CostUsd::ZERO, false)
        }
        ExportDetail::Unattributed(cost) => ("generation", *cost, false),
        ExportDetail::Call(SpanDetail::Llm(call)) => {
            model_call(attributes, call, span.started_at);
            ("generation", call.cost, true)
        }
        ExportDetail::Call(SpanDetail::Tool(call)) => {
            attributes.text("gen_ai.operation.name", "execute_tool");
            attributes.text("gen_ai.tool.name", call.name.clone());
            attributes.text("gen_ai.tool.call.id", call.call_id.clone());
            attributes.maybe("factory.tool.args_sha256", call.args_sha256.as_ref());
            ("tool", CostUsd::ZERO, false)
        }
        ExportDetail::Call(SpanDetail::Mcp(call)) => {
            attributes.text("mcp.method.name", call.method.clone());
            attributes.text("factory.mcp.server", call.server.clone());
            attributes.maybe("gen_ai.tool.name", call.tool.as_ref());
            ("tool", CostUsd::ZERO, true)
        }
        ExportDetail::Call(SpanDetail::Git(call)) => {
            attributes.text("factory.git.operation", call.operation.as_str());
            ("span", CostUsd::ZERO, true)
        }
    }
}

fn otlp_span(batch: &ExportBatch, span: &ExportSpan) -> Span {
    let mut attributes = Attributes::default();
    attributes.text("langfuse.trace.name", batch.trace_name.clone());
    attributes.text(
        "factory.run.id",
        uuid::Uuid::from_bytes(batch.trace_id).to_string(),
    );
    attributes.text("factory.tenant.id", batch.tenant_id.to_string());
    let (observation, cost, outward) = describe(&mut attributes, span);
    attributes.text("langfuse.observation.type", observation);
    // Cost sits on the calls only, so a receiver's sum is the run's cost.
    attributes.cost(cost);
    let tool = observation == "tool";
    attributes.maybe(
        if tool {
            "gen_ai.tool.call.arguments"
        } else {
            "gen_ai.input.messages"
        },
        span.content.input.as_ref(),
    );
    attributes.maybe(
        if tool {
            "gen_ai.tool.call.result"
        } else {
            "gen_ai.output.messages"
        },
        span.content.output.as_ref(),
    );
    attributes.maybe("error.type", span.error_type.as_ref());
    let status = span.error_type.as_ref().map(|kind| Status {
        message: span.error_message.clone().unwrap_or_else(|| kind.clone()),
        code: status::StatusCode::Error.into(),
    });
    Span {
        trace_id: batch.trace_id.to_vec(),
        span_id: span.span_id.to_vec(),
        parent_span_id: span.parent_span_id.map_or_else(Vec::new, Vec::from),
        name: span.name.clone(),
        kind: if outward {
            span::SpanKind::Client
        } else {
            span::SpanKind::Internal
        }
        .into(),
        start_time_unix_nano: nanos(span.started_at),
        end_time_unix_nano: nanos(span.ended_at),
        attributes: attributes.0,
        status,
        ..Span::default()
    }
}

fn request(spans: Vec<Span>) -> ExportTraceServiceRequest {
    let mut resource = Attributes::default();
    resource.text("service.name", "factory");
    ExportTraceServiceRequest {
        resource_spans: vec![ResourceSpans {
            resource: Some(Resource {
                attributes: resource.0,
                ..Resource::default()
            }),
            scope_spans: vec![ScopeSpans {
                spans,
                ..ScopeSpans::default()
            }],
            ..ResourceSpans::default()
        }],
    }
}

/// The request bodies of a batch, each bounded in spans and bytes.
#[must_use]
pub fn encode_batch(batch: &ExportBatch) -> Vec<Vec<u8>> {
    let mut bodies = Vec::new();
    let mut spans = Vec::new();
    let mut bytes = 0;
    for span in &batch.spans {
        let span = otlp_span(batch, span);
        let size = span.encoded_len();
        if !spans.is_empty()
            && (spans.len() >= MAX_REQUEST_SPANS || bytes + size > MAX_REQUEST_BYTES)
        {
            bodies.push(request(std::mem::take(&mut spans)).encode_to_vec());
            bytes = 0;
        }
        bytes += size;
        spans.push(span);
    }
    if !spans.is_empty() {
        bodies.push(request(spans).encode_to_vec());
    }
    bodies
}

#[cfg(test)]
mod tests;
