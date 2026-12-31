//! Commands that work without a control plane; `validate --remote` is the
//! opt-in exception.

use anyhow::{Context, Result};
use factory_api::dto::ValidateWorkflowApiResponse;
use secrecy::ExposeSecret;
use std::io::Write;
use std::path::Path;

use crate::api_args::ApiClientArgs;
use crate::cmd_support::{build_client, print_json, read_bounded_workflow_file};

/// `factory secret-keygen` — print the serve/worker env lines for a new pair.
pub(crate) fn cmd_secret_keygen(key_id: &str) -> Result<()> {
    let (public_key, private_key) = factory_core::llm_crypto::generate_keypair();
    let mut stdout = std::io::stdout();
    writeln!(stdout, "FACTORY_SECRET_ENCRYPTION_PUBKEY={public_key}")?;
    writeln!(stdout, "FACTORY_SECRET_ENCRYPTION_KEY_ID={key_id}")?;
    writeln!(
        stdout,
        "FACTORY_SECRET_DECRYPTION_KEYS={key_id}={}",
        private_key.expose_secret()
    )?;
    Ok(())
}

/// `factory validate`. Offline by default, with this binary's DSL; `remote`
/// asks the server, whose DSL version is what runs.
pub(crate) async fn cmd_validate(path: &Path, remote: Option<&ApiClientArgs>) -> Result<()> {
    let failed = || format!("workflow `{}` failed validation", path.display());
    let yaml = read_bounded_workflow_file(path)?;
    if let Some(api) = remote {
        let response = build_client(api)?
            .validate_workflow(yaml)
            .await
            .with_context(failed)?;
        return print_json(&response);
    }
    let def = factory_dsl::parse_and_validate_reader(yaml.as_bytes()).with_context(failed)?;
    let canonical_sha256 =
        factory_dsl::canonical_sha256(&def).context("failed to hash canonical workflow")?;
    print_json(&ValidateWorkflowApiResponse {
        valid: true,
        state_count: def.states.len(),
        name: def.name,
        start_at: def.start_at,
        canonical_sha256,
    })
}
