//! `factory trace …`: a run's model, tool, MCP and git calls.

use anyhow::{Context, Result};
use clap::Subcommand;
use factory_api::dto::{
    PutTraceSettingsRequest, SpanDetailDto, SpanResponse, SpanSourceDto, SpanStatusDto,
    TraceNodeResponse, TraceResponse,
};
use uuid::Uuid;

use crate::api_args::ApiClientArgs;
use crate::cmd_support::{build_client, print_json};
use crate::terminal::print_untrusted;
use crate::trace_destination_cmds::{TraceDestinationCommand, cmd_trace_destinations};

/// Most spans `show` reads; a longer trace is cut off and says so.
const MAX_SHOWN_SPANS: usize = 20_000;

#[derive(Debug, Subcommand)]
pub(crate) enum TraceCommand {
    /// Show a run's trace: its spans as a tree, with cost and tokens.
    Show {
        run_id: Uuid,
        /// Print the trace and its spans as JSON.
        #[arg(long)]
        json: bool,
    },
    /// Print a run's model, tool, MCP and git spans as they are recorded.
    Follow { run_id: Uuid },
    /// Manage the OpenTelemetry receivers traces are exported to.
    Destinations {
        #[command(subcommand)]
        command: TraceDestinationCommand,
    },
    /// Show the tenant's trace retention, or change it (tenant admin).
    Settings {
        /// Days to keep leaf spans (1..=3650). Totals are always kept.
        #[arg(long)]
        retention_days: Option<u32>,
    },
}

/// `$1.234567` from micro-USD.
fn usd(micros: i64) -> String {
    format!("${}.{:06}", micros / 1_000_000, micros % 1_000_000)
}

/// Names come from providers, MCP servers and the agent: none may add a line.
fn one_line(text: &str) -> String {
    text.split(['\n', '\r', '\t']).collect::<Vec<_>>().join(" ")
}

fn status(status: SpanStatusDto) -> &'static str {
    match status {
        SpanStatusDto::Ok => "ok",
        SpanStatusDto::Error => "error",
        SpanStatusDto::Cancelled => "cancelled",
        SpanStatusDto::Aborted => "aborted",
        SpanStatusDto::Refused => "refused",
    }
}

fn span_line(span: &SpanResponse) -> String {
    let what = match &span.detail {
        SpanDetailDto::Llm {
            provider,
            model,
            response_model,
            finish_reason,
            tokens,
            cost_micros,
            estimated,
            ..
        } => format!(
            "llm {provider}/{} {}{} in={} out={}{}",
            model
                .as_deref()
                .or(response_model.as_deref())
                .unwrap_or("?"),
            usd(*cost_micros),
            if *estimated { " (estimated)" } else { "" },
            tokens.input,
            tokens.output,
            finish_reason
                .as_deref()
                .map_or_else(String::new, |reason| format!(" finish={reason}")),
        ),
        SpanDetailDto::Tool { name, .. } => format!("tool {name}"),
        SpanDetailDto::Mcp {
            server,
            method,
            tool,
            ..
        } => format!(
            "mcp {server} {method}{}",
            tool.as_deref()
                .map_or_else(String::new, |tool| format!(" {tool}"))
        ),
        SpanDetailDto::Git { operation } => format!("git {operation}"),
    };
    let source = match span.source {
        SpanSourceDto::Proxy => "proxy",
        SpanSourceDto::Host => "host",
        SpanSourceDto::Agent => "agent",
    };
    let error = span
        .error
        .as_deref()
        .map_or_else(String::new, |error| format!(": {error}"));
    one_line(&format!(
        "{what} {}ms {} [{source}]{error}",
        span.duration_ms,
        status(span.status),
    ))
}

fn node_line(node: &TraceNodeResponse) -> String {
    let duration = node.ended_at.map_or_else(
        || "open".to_owned(),
        |end| format!("{}ms", (end - node.started_at).num_milliseconds().max(0)),
    );
    let cost = node
        .cost_micros
        .map_or_else(String::new, |cost| format!(" {}", usd(cost)));
    let exit = node
        .exit_code
        .map_or_else(String::new, |code| format!(" exit={code}"));
    let error = node
        .error_type
        .as_deref()
        .map_or_else(String::new, |kind| format!(" error={kind}"));
    one_line(&format!(
        "{} {} {duration}{cost}{exit}{error}",
        node.name, node.status
    ))
}

fn append(out: &mut String, text: &str) {
    out.push_str(text);
}

/// The JSON `show` prints: the trace, its spans, and whether the span list
/// was cut off at [`MAX_SHOWN_SPANS`].
fn show_json(trace: &TraceResponse, spans: &[SpanResponse], cut_off: bool) -> serde_json::Value {
    serde_json::json!({ "trace": trace, "spans": spans, "spans_truncated": cut_off })
}

/// Appends `node`, its leaf spans and its child spans, indented by depth.
fn render_node(
    out: &mut String,
    node: &TraceNodeResponse,
    trace: &TraceResponse,
    spans: &[SpanResponse],
    depth: usize,
) {
    let indent = "  ".repeat(depth);
    append(out, &format!("{indent}{}\n", node_line(node)));
    for span in spans.iter().filter(|s| s.parent_span_id == node.span_id) {
        append(out, &format!("{indent}  {}\n", span_line(span)));
    }
    for child in trace
        .spans
        .iter()
        .filter(|c| c.parent_span_id.as_ref() == Some(&node.span_id))
    {
        render_node(out, child, trace, spans, depth + 1);
    }
}

fn render(trace: &TraceResponse, spans: &[SpanResponse]) -> String {
    let totals = &trace.totals;
    let mut out = format!(
        "trace {}\ncost {} = {} attributed + {} unattributed\n",
        trace.trace_id,
        usd(totals.cost_micros),
        usd(totals.attributed_micros),
        usd(totals.unattributed_micros),
    );
    if totals.unrecorded_micros > 0 {
        append(
            &mut out,
            &format!(
                "not yet recorded as run spend: {}\n",
                usd(totals.unrecorded_micros)
            ),
        );
    }
    append(
        &mut out,
        &format!(
            "model calls {}  tokens in={} out={} cache_read={} cache_write={} reasoning={}\n",
            totals.llm_calls,
            totals.tokens.input,
            totals.tokens.output,
            totals.tokens.cache_read,
            totals.tokens.cache_write,
            totals.tokens.reasoning,
        ),
    );
    for model in &trace.models {
        append(
            &mut out,
            &format!(
                "  {}\n",
                one_line(&format!(
                    "{}/{}: {} calls {}",
                    model.provider,
                    model.model,
                    model.calls,
                    usd(model.cost_micros)
                ))
            ),
        );
    }
    let revisions = &trace.revisions;
    append(
        &mut out,
        &format!("workflow sha256 {}", revisions.workflow_sha256),
    );
    if let Some(revision) = revisions.workflow_revision {
        append(&mut out, &format!(" (r{revision})"));
    }
    out.push('\n');
    for prompt in &revisions.prompts {
        append(
            &mut out,
            &format!(
                "  {}\n",
                one_line(&format!("prompt {} {}", prompt.state_name, prompt.sha256))
            ),
        );
    }
    let mut used: Vec<String> = trace
        .attempts
        .iter()
        .flat_map(|attempt| {
            let skills = attempt
                .skills
                .iter()
                .map(|s| format!("skill {} {}", s.name, s.sha256));
            let servers = attempt
                .mcp_servers
                .iter()
                .map(|s| format!("mcp server {s}"));
            skills.chain(servers)
        })
        .collect();
    used.sort();
    used.dedup();
    for line in used {
        append(&mut out, &format!("  {}\n", one_line(&line)));
    }
    if let Some(at) = trace.spans_pruned_at {
        append(
            &mut out,
            &format!("model, tool, MCP and git spans were pruned at {at}\n"),
        );
    }
    out.push('\n');
    for root in trace.spans.iter().filter(|n| n.parent_span_id.is_none()) {
        render_node(&mut out, root, trace, spans, 0);
    }
    if trace.truncated {
        out.push_str("(more spans were left out)\n");
    }
    out
}

pub(crate) async fn cmd_trace(api: &ApiClientArgs, command: TraceCommand) -> Result<()> {
    if let TraceCommand::Destinations { command } = command {
        return cmd_trace_destinations(api, command).await;
    }
    let client = build_client(api)?;
    match command {
        // Handled above.
        TraceCommand::Destinations { .. } => Ok(()),
        TraceCommand::Show { run_id, json } => {
            let trace = client
                .get_run_trace(run_id)
                .await
                .context("failed to read the trace")?;
            let mut spans = Vec::new();
            let mut after = 0;
            let cut_off = loop {
                let page = client
                    .list_run_spans(run_id, Some(after), Some(500))
                    .await
                    .context("failed to list spans")?;
                after = page.next_after_seq;
                spans.extend(page.spans);
                if !page.has_more {
                    break false;
                }
                if spans.len() >= MAX_SHOWN_SPANS {
                    break true;
                }
            };
            if json {
                return print_json(&show_json(&trace, &spans, cut_off));
            }
            let mut text = render(&trace, &spans);
            if cut_off {
                append(
                    &mut text,
                    &format!("(only the first {} spans)\n", spans.len()),
                );
            }
            print_untrusted(&text)?;
            Ok(())
        }
        TraceCommand::Follow { run_id } => {
            let mut stream = client
                .stream_run_spans(run_id, None)
                .await
                .context("failed to follow spans")?;
            while let Some(span) = stream.next().await? {
                print_untrusted(&format!("{}\n", span_line(&span)))?;
            }
            Ok(())
        }
        TraceCommand::Settings { retention_days } => {
            let settings = match retention_days {
                Some(retention_days) => {
                    client
                        .put_trace_settings(&PutTraceSettingsRequest { retention_days })
                        .await
                }
                None => client.get_trace_settings().await,
            }
            .context("failed to access trace settings")?;
            print_json(&settings)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{one_line, show_json, usd};

    #[test]
    fn costs_are_exact_and_names_stay_on_one_line() {
        assert_eq!(usd(1_000_001), "$1.000001");
        assert_eq!(usd(42), "$0.000042");
        assert_eq!(one_line("bash\nfake row\t!"), "bash fake row !");
    }

    #[test]
    fn json_show_says_when_spans_are_truncated() {
        // #514: a script must not get a silently incomplete span list.
        let trace: factory_api::dto::TraceResponse =
            serde_json::from_value(serde_json::json!({
                "trace_id": "t", "run_id": "11111111-1111-4111-8111-111111111111",
                "spans": [], "totals": {"cost_micros":0,"attributed_micros":0,"unattributed_micros":0,"unrecorded_micros":0,"llm_calls":0,"tokens":{"input":0,"output":0,"cache_read":0,"cache_write":0,"reasoning":0}},
                "models": [], "attempts": [], "revisions": {"workflow_id":null,"workflow_revision":null,"workflow_sha256":"","base_commit_sha":"","run_prompt_sha256":"","prompts":[]},
                "spans_pruned_at": null, "truncated": false
            }))
            .unwrap();
        assert_eq!(show_json(&trace, &[], true)["spans_truncated"], true);
        assert_eq!(show_json(&trace, &[], false)["spans_truncated"], false);
    }
}
