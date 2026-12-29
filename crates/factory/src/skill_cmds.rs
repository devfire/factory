//! `factory skill …`: tenant skills (`SKILL.md`).

use anyhow::{Context, Result, bail};
use clap::Subcommand;
use factory_api::client::FactoryClient;
use factory_api::dto::{CreateSkillApiRequest, PatchSkillApiRequest};
use std::path::{Path, PathBuf};
use uuid::Uuid;

use crate::ApiClientArgs;
use crate::client_cmds::{build_client, print_json, print_snapshots, read_bounded_file};

/// Largest `SKILL.md` the API accepts.
const MAX_SKILL_BYTES: usize = 131_072;

#[derive(Debug, Subcommand)]
pub(crate) enum SkillCommand {
    /// List the tenant's skills.
    List {
        /// Keep running and print the list again each time it changes.
        #[arg(long)]
        watch: bool,
    },
    /// Show one skill.
    Get {
        /// Skill UUID or exact name.
        target: String,
    },
    /// Store a `SKILL.md` (tenant admin).
    Create {
        #[arg(long)]
        file: PathBuf,
    },
    /// Replace a skill's document or description (tenant admin).
    #[command(group(clap::ArgGroup::new("change").required(true).multiple(true)))]
    Update {
        /// Skill UUID or exact name.
        target: String,
        /// New `SKILL.md`; its frontmatter name must stay the same.
        #[arg(long, group = "change")]
        file: Option<PathBuf>,
        #[arg(long, group = "change")]
        description: Option<String>,
    },
    /// Delete a skill (tenant admin).
    Delete {
        /// Skill UUID or exact name.
        target: String,
    },
    /// Check a `SKILL.md` against the server without storing it.
    Parse {
        #[arg(long)]
        file: PathBuf,
    },
}

fn read_skill(path: &Path) -> Result<String> {
    read_bounded_file(path, MAX_SKILL_BYTES, "skill")
}

async fn resolve_skill_id(client: &FactoryClient, target: &str) -> Result<Uuid> {
    if let Ok(id) = Uuid::parse_str(target) {
        return Ok(id);
    }
    client
        .list_skills(None, None)
        .await
        .context("failed to list skills")?
        .skills
        .iter()
        .find(|skill| skill.name == target)
        .map(|skill| skill.id)
        .with_context(|| format!("no skill named `{target}`"))
}

pub(crate) async fn cmd_skill(api: &ApiClientArgs, command: SkillCommand) -> Result<()> {
    let client = build_client(api)?;
    match command {
        SkillCommand::List { watch: false } => print_json(&client.list_skills(None, None).await?),
        SkillCommand::List { watch: true } => print_snapshots(client.stream_skills().await?).await,
        SkillCommand::Get { target } => {
            let id = resolve_skill_id(&client, &target).await?;
            print_json(&client.get_skill(id).await?)
        }
        SkillCommand::Create { file } => {
            let request = CreateSkillApiRequest {
                markdown: read_skill(&file)?,
            };
            print_json(
                &client
                    .create_skill(&request)
                    .await
                    .context("failed to create the skill")?,
            )
        }
        SkillCommand::Update {
            target,
            file,
            description,
        } => {
            if file.is_none() && description.is_none() {
                bail!("nothing to update");
            }
            let request = PatchSkillApiRequest {
                description,
                markdown: file.as_deref().map(read_skill).transpose()?,
            };
            let id = resolve_skill_id(&client, &target).await?;
            print_json(
                &client
                    .patch_skill(id, &request)
                    .await
                    .context("failed to update the skill")?,
            )
        }
        SkillCommand::Delete { target } => {
            let id = resolve_skill_id(&client, &target).await?;
            client
                .delete_skill(id)
                .await
                .context("failed to delete the skill")?;
            println!("deleted skill {id}");
            Ok(())
        }
        SkillCommand::Parse { file } => print_json(
            &client
                .parse_skill(read_skill(&file)?)
                .await
                .context("failed to parse the skill")?,
        ),
    }
}
