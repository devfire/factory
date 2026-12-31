//! Saved workflow definitions and their immutable revisions: browsing,
//! publishing, converting drafts and archiving.

use anyhow::{Context, Result, bail};
use factory_api::client::{ConvertOutcome, FactoryClient};
use factory_api::dto::{
    ConvertWorkflowApiRequest, CreateWorkflowApiRequest, CreateWorkflowRevisionApiRequest,
    UpdateWorkflowMetadataApiRequest,
};
use factory_core::ids::Sha256Hex;
use std::path::Path;

use crate::cmd_support::{
    print_json, print_snapshots, read_bounded_workflow_file, resolve_idempotency_key,
    resolve_workflow_id,
};
use crate::terminal::print_untrusted;

pub(super) async fn watch(
    client: &FactoryClient,
    name: Option<&str>,
    limit: Option<u32>,
) -> Result<()> {
    let stream = client
        .stream_workflows(name, limit)
        .await
        .context("failed to watch workflows")?;
    print_snapshots(stream).await
}

pub(super) async fn list(
    client: &FactoryClient,
    name: Option<&str>,
    limit: Option<u32>,
    cursor: Option<&str>,
) -> Result<()> {
    let resp = client
        .list_workflows(name, limit, cursor)
        .await
        .context("failed to list workflows")?;
    print_json(&resp)
}

pub(super) async fn get(
    client: &FactoryClient,
    target: &str,
    revision: Option<u32>,
    yaml: bool,
) -> Result<()> {
    let id = resolve_workflow_id(client, target).await?;
    if let Some(rev) = revision {
        let resp = client
            .get_workflow_revision(id, rev)
            .await
            .context("failed to fetch workflow revision")?;
        if yaml {
            print_untrusted(&resp.workflow_yaml)?;
        } else {
            print_json(&resp)?;
        }
    } else {
        let resp = client
            .get_workflow(id)
            .await
            .context("failed to fetch workflow")?;
        if yaml {
            print_untrusted(&resp.revision.workflow_yaml)?;
        } else {
            print_json(&resp)?;
        }
    }
    Ok(())
}

pub(super) async fn create(
    client: &FactoryClient,
    file: &Path,
    description: String,
    idempotency_key: Option<String>,
) -> Result<()> {
    let key = resolve_idempotency_key(idempotency_key, "wf-create")?;
    let workflow_yaml = read_bounded_workflow_file(file)?;
    let resp = client
        .create_workflow(
            &key,
            &CreateWorkflowApiRequest {
                workflow_yaml,
                description,
                layout: None,
            },
        )
        .await
        .context("failed to create workflow")?;
    print_json(&resp)
}

pub(super) async fn update(
    client: &FactoryClient,
    target: &str,
    file: &Path,
    expected_revision: Option<u32>,
    idempotency_key: Option<String>,
) -> Result<()> {
    let id = resolve_workflow_id(client, target).await?;
    let key = resolve_idempotency_key(idempotency_key, "wf-rev")?;
    let workflow_yaml = read_bounded_workflow_file(file)?;
    let resp = client
        .create_workflow_revision(
            id,
            &key,
            &CreateWorkflowRevisionApiRequest {
                workflow_yaml,
                layout: None,
                expected_revision,
            },
        )
        .await
        .context("failed to publish workflow revision")?;
    print_json(&resp)
}

pub(super) async fn describe(
    client: &FactoryClient,
    target: &str,
    description: String,
) -> Result<()> {
    let id = resolve_workflow_id(client, target).await?;
    let resp = client
        .update_workflow(id, &UpdateWorkflowMetadataApiRequest { description })
        .await
        .context("failed to update the workflow")?;
    print_json(&resp)
}

pub(super) async fn convert(
    client: &FactoryClient,
    yaml: Option<&Path>,
    def: Option<&Path>,
) -> Result<()> {
    let request = ConvertWorkflowApiRequest {
        yaml: yaml.map(read_bounded_workflow_file).transpose()?,
        def: def
            .map(|path| {
                let text = read_bounded_workflow_file(path)?;
                serde_json::from_str(&text).context("--def is not valid JSON")
            })
            .transpose()?,
    };
    match client
        .convert_workflow(&request)
        .await
        .context("failed to convert the workflow")?
    {
        ConvertOutcome::Converted(converted) => print_json(&converted)?,
        ConvertOutcome::Rejected(problem) => {
            print_json(&problem)?;
            bail!("the draft was refused");
        }
    }
    Ok(())
}

pub(super) async fn snapshot(
    client: &FactoryClient,
    sha256: &Sha256Hex,
    limit: Option<u32>,
) -> Result<()> {
    let resp = client
        .get_workflow_snapshot(sha256, limit)
        .await
        .context("failed to fetch the workflow snapshot")?;
    print_json(&resp)
}

pub(super) async fn delete(client: &FactoryClient, target: &str) -> Result<()> {
    let id = resolve_workflow_id(client, target).await?;
    client
        .delete_workflow(id)
        .await
        .context("failed to archive workflow")?;
    print_untrusted(&format!("archived workflow {id}\n"))?;
    Ok(())
}

pub(super) async fn revisions(
    client: &FactoryClient,
    target: &str,
    limit: Option<u32>,
    cursor: Option<&str>,
) -> Result<()> {
    let id = resolve_workflow_id(client, target).await?;
    let resp = client
        .list_workflow_revisions(id, limit, cursor)
        .await
        .context("failed to list workflow revisions")?;
    print_json(&resp)
}
