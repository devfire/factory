//! Commands on an existing run: inspect it, decide on its plan, cancel it,
//! read or follow its events.

use anyhow::{Context, Result};
use factory_api::client::RunStreamMessage;
use factory_api::dto::DecideApprovalApiRequest;
use std::fmt::Write as _;
use std::io::{IsTerminal as _, Write};
use uuid::Uuid;

use crate::api_args::ApiClientArgs;
use crate::cmd_support::{
    build_client, print_json, require_run_succeeded, resolve_idempotency_key, write_followed_event,
};
use crate::terminal::print_untrusted;

pub(crate) async fn cmd_status(api: &ApiClientArgs, run_id: Uuid) -> Result<()> {
    let client = build_client(api)?;
    let detail = client
        .get_run_detail(run_id)
        .await
        .context("failed to fetch run status")?;
    print_json(&detail)
}

/// `factory plan` — the plan is agent output; `raw` skips terminal escaping.
pub(crate) async fn cmd_plan(api: &ApiClientArgs, run_id: Uuid, raw: bool) -> Result<()> {
    let client = build_client(api)?;
    let plan = client
        .get_plan(run_id)
        .await
        .context("failed to fetch run plan")?;
    let mut out = String::new();
    match &plan.approval {
        Some(approval) => write!(
            out,
            "# Approval {} (status: {}, sha256: {})\n\n",
            approval.id, approval.status, plan.sha256
        )?,
        None => write!(out, "# No approval requested (sha256: {})\n\n", plan.sha256)?,
    }
    // The exact workflow revision this plan is approved against, with the
    // effective commands that will execute; workflow-authored, so escaped
    // like the plan unless `raw`.
    let mut workflow_info = String::from("Workflow sha256: ");
    workflow_info.push_str(&plan.workflow_sha256);
    if let Some(revision) = plan.workflow_revision {
        workflow_info.push_str(" (revision ");
        workflow_info.push_str(&revision.to_string());
        workflow_info.push(')');
    }
    workflow_info.push('\n');
    for cmd in &plan.effective_commands {
        workflow_info.push_str("Effective command ");
        workflow_info.push_str(&cmd.state_name);
        workflow_info.push_str(": argv=");
        workflow_info
            .push_str(&serde_json::to_string(&cmd.argv).unwrap_or_else(|_| "[]".to_owned()));
        workflow_info.push_str(" env=");
        workflow_info
            .push_str(&serde_json::to_string(&cmd.env).unwrap_or_else(|_| "{}".to_owned()));
        workflow_info.push('\n');
    }
    workflow_info.push_str("Workflow YAML:\n");
    workflow_info.push_str(&plan.workflow_yaml);
    out.push_str(&workflow_info);
    out.push_str("\nPlan:\n");
    out.push_str(&plan.body_utf8);
    out.push('\n');
    if raw {
        let mut stdout = std::io::stdout();
        stdout.write_all(out.as_bytes())?;
        stdout.flush()?;
    } else {
        print_untrusted(&out)?;
    }
    Ok(())
}

pub(crate) async fn cmd_cancel_run(
    api: &ApiClientArgs,
    run_id: Uuid,
    idempotency_key: Option<String>,
) -> Result<()> {
    let client = build_client(api)?;
    let key = resolve_idempotency_key(idempotency_key, "cancel")?;
    let run = client
        .cancel_run(run_id, &key)
        .await
        .context("failed to cancel run")?;
    print_json(&run)
}

pub(crate) async fn cmd_decide_approval(
    api: &ApiClientArgs,
    run_id: Uuid,
    decision: DecideApprovalApiRequest,
    idempotency_key: Option<String>,
) -> Result<()> {
    let client = build_client(api)?;
    let verb = match &decision {
        DecideApprovalApiRequest::Approve { .. } => "approve",
        DecideApprovalApiRequest::Reject { .. } => "reject",
    };
    let key = resolve_idempotency_key(idempotency_key, verb)?;
    let approval = client
        .decide_approval(run_id, &key, &decision)
        .await
        .with_context(|| format!("failed to {verb} run"))?;
    print_json(&approval)
}

pub(crate) async fn cmd_events(
    api: &ApiClientArgs,
    run_id: Uuid,
    after_seq: i64,
    limit: Option<u32>,
) -> Result<()> {
    let Some(limit) = limit else {
        return follow_events(api, run_id, after_seq).await;
    };
    let client = build_client(api)?;
    let events = client
        .list_events(run_id, Some(after_seq), Some(limit))
        .await
        .context("failed to fetch run events")?;
    print_json(&events)
}

/// `factory events --follow`.
async fn follow_events(api: &ApiClientArgs, run_id: Uuid, after_seq: i64) -> Result<()> {
    let client = build_client(api)?;
    let mut stream = client
        .stream_run_events(run_id, Some(after_seq))
        .await
        .context("failed to follow run events")?;
    let mut stdout = std::io::stdout();
    let is_tty = stdout.is_terminal();
    while let Some(message) = stream.next().await.context("run event stream failed")? {
        let RunStreamMessage::Event(event) = message else {
            continue;
        };
        if write_followed_event(&mut stdout, &event, is_tty)? {
            return Ok(());
        }
    }
    require_run_succeeded(&client, run_id).await
}
