use anyhow::{Context, Result};
use factory_api::client::FactoryClient;
use factory_api::dto::{CreateRunApiRequest, DecideApprovalApiRequest, RunLimitsApiDto};
use factory_core::ids::IdempotencyKey;
use factory_core::model::CostUsd;
use secrecy::SecretString;
use std::fs::File;
use std::io::Read;
use std::path::{Path, PathBuf};
use uuid::Uuid;

use crate::ApiClientArgs;

pub(crate) struct RunCmdArgs {
    pub repo: String,
    pub base_commit: String,
    pub prompt: String,
    pub workflow_name: String,
    pub workflow_file: PathBuf,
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

    let workflow_yaml = read_bounded_workflow_file(&args.workflow_file)?;

    let max_cost_usd =
        CostUsd::try_from_usd_f64(args.max_cost_usd).context("invalid max_cost_usd")?;
    let req = CreateRunApiRequest {
        repo_url: args.repo,
        base_commit_sha: args.base_commit,
        prompt: args.prompt,
        workflow_name: args.workflow_name,
        workflow_yaml,
        verify_command: args.verify,
        model: args.model,
        limits: Some(RunLimitsApiDto {
            max_cost_micros_usd: Some(max_cost_usd.as_micros()),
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

pub(crate) fn cmd_validate(path: &Path) -> Result<()> {
    let file = File::open(path)
        .with_context(|| format!("failed to open workflow file `{}`", path.display()))?;
    let def = factory_dsl::parse_and_validate_reader(file)
        .with_context(|| format!("workflow `{}` failed validation", path.display()))?;
    let canonical_sha256 =
        factory_dsl::canonical_sha256(&def).context("failed to hash canonical workflow")?;
    println!(
        "{}",
        serde_json::to_string_pretty(&serde_json::json!({
            "valid": true,
            "name": def.name,
            "start_at": def.start_at,
            "state_count": def.states.len(),
            "canonical_sha256": canonical_sha256,
        }))?
    );
    Ok(())
}

fn read_bounded_workflow_file(path: &Path) -> Result<String> {
    let file = File::open(path)
        .with_context(|| format!("failed to open workflow file `{}`", path.display()))?;
    let cap = (factory_dsl::MAX_WORKFLOW_YAML_BYTES as u64).saturating_add(1);
    let mut buf = Vec::new();
    file.take(cap)
        .read_to_end(&mut buf)
        .with_context(|| format!("failed to read workflow file `{}`", path.display()))?;
    if buf.len() > factory_dsl::MAX_WORKFLOW_YAML_BYTES {
        anyhow::bail!(
            "workflow file `{}` exceeds maximum size of {} bytes",
            path.display(),
            factory_dsl::MAX_WORKFLOW_YAML_BYTES
        );
    }
    String::from_utf8(buf)
        .with_context(|| format!("workflow file `{}` is not valid UTF-8", path.display()))
}
