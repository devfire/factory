use anyhow::{Context, Result};
use factory_api::client::FactoryClient;
use factory_api::dto::{CreateRunApiRequest, DecideApprovalApiRequest, RunLimitsApiDto};
use factory_core::ids::IdempotencyKey;
use secrecy::SecretString;
use uuid::Uuid;

use crate::ApiClientArgs;

pub(crate) struct RunCmdArgs {
    pub repo: String,
    pub base_commit: String,
    pub prompt: String,
    pub workflow_name: String,
    pub model: Option<String>,
    pub verify: Vec<String>,
    pub idempotency_key: Option<String>,
    pub max_cost_usd: f64,
}

fn build_client(api: &ApiClientArgs) -> Result<FactoryClient> {
    FactoryClient::new(&api.api_url, SecretString::from(api.api_key.clone()))
        .context("failed to initialize control-plane API client")
}

pub(crate) async fn cmd_run(api: &ApiClientArgs, args: RunCmdArgs) -> Result<()> {
    let client = build_client(api)?;
    let key_raw = args
        .idempotency_key
        .unwrap_or_else(|| format!("cli-{}", Uuid::new_v4()));
    let key = IdempotencyKey::parse(&key_raw).context("invalid idempotency_key")?;

    let req = CreateRunApiRequest {
        repo_url: args.repo,
        base_commit_sha: args.base_commit,
        prompt: args.prompt,
        workflow_name: Some(args.workflow_name),
        workflow_yaml: None,
        verify_command: args.verify,
        model: args.model,
        limits: Some(RunLimitsApiDto {
            max_cost_usd: Some(args.max_cost_usd),
            ..RunLimitsApiDto::default()
        }),
    };

    let run = client
        .create_run(&key, &req)
        .await
        .context("failed to create run via control-plane API")?;
    println!("{}", serde_json::to_string_pretty(&run)?);
    Ok(())
}

pub(crate) async fn cmd_status(api: &ApiClientArgs, run_id: Uuid) -> Result<()> {
    let client = build_client(api)?;
    let detail = client
        .get_run_detail(run_id)
        .await
        .context("failed to fetch run status")?;
    println!("{}", serde_json::to_string_pretty(&detail)?);
    Ok(())
}

pub(crate) async fn cmd_plan(api: &ApiClientArgs, run_id: Uuid) -> Result<()> {
    let client = build_client(api)?;
    let plan = client
        .get_plan(run_id)
        .await
        .context("failed to fetch run plan")?;
    println!(
        "# Approval {} (status: {}, sha256: {})\n",
        plan.approval.id, plan.approval.status, plan.sha256
    );
    println!("{}", plan.body_utf8);
    Ok(())
}

pub(crate) async fn cmd_approve(
    api: &ApiClientArgs,
    run_id: Uuid,
    comment: Option<String>,
    idempotency_key: Option<String>,
) -> Result<()> {
    let client = build_client(api)?;
    let key_raw = idempotency_key.unwrap_or_else(|| format!("approve-{}", Uuid::new_v4()));
    let key = IdempotencyKey::parse(&key_raw).context("invalid idempotency_key")?;
    let approval = client
        .decide_approval(run_id, &key, &DecideApprovalApiRequest::Approve { comment })
        .await
        .context("failed to approve run")?;
    println!("{}", serde_json::to_string_pretty(&approval)?);
    Ok(())
}

pub(crate) async fn cmd_reject(
    api: &ApiClientArgs,
    run_id: Uuid,
    feedback: String,
    idempotency_key: Option<String>,
) -> Result<()> {
    let client = build_client(api)?;
    let key_raw = idempotency_key.unwrap_or_else(|| format!("reject-{}", Uuid::new_v4()));
    let key = IdempotencyKey::parse(&key_raw).context("invalid idempotency_key")?;
    let approval = client
        .decide_approval(run_id, &key, &DecideApprovalApiRequest::Reject { feedback })
        .await
        .context("failed to reject run")?;
    println!("{}", serde_json::to_string_pretty(&approval)?);
    Ok(())
}

pub(crate) async fn cmd_events(
    api: &ApiClientArgs,
    run_id: Uuid,
    after_seq: i64,
    limit: u32,
) -> Result<()> {
    let client = build_client(api)?;
    let events = client
        .list_events(run_id, Some(after_seq), Some(limit))
        .await
        .context("failed to fetch run events")?;
    println!("{}", serde_json::to_string_pretty(&events)?);
    Ok(())
}
