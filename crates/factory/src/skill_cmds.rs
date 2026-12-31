//! `factory skill …`: tenant skills (`SKILL.md`).

use anyhow::{Context, Result, bail};
use clap::Subcommand;
use factory_api::client::FactoryClient;
use factory_api::dto::{CreateSkillApiRequest, PatchSkillApiRequest};
use std::path::{Path, PathBuf};
use uuid::Uuid;

use crate::api_args::ApiClientArgs;
use crate::cmd_support::{build_client, print_json, print_snapshots, read_bounded_file};
use crate::terminal::print_untrusted;

/// Largest `SKILL.md` the API accepts.
const MAX_SKILL_BYTES: usize = 131_072;

#[derive(Debug, Subcommand)]
pub(crate) enum SkillCommand {
    /// List the tenant's skills.
    List {
        /// Maximum skills to return (1..=200).
        #[arg(long)]
        limit: Option<u32>,
        /// Pagination cursor from a previous page's `next_cursor`.
        #[arg(long, conflicts_with = "watch")]
        cursor: Option<String>,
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
    // The list endpoint is paged (50 by default): a skill past the first
    // page must still resolve by name, so follow `next_cursor` to the end.
    let mut cursor: Option<String> = None;
    loop {
        let page = client
            .list_skills(None, cursor.as_deref())
            .await
            .context("failed to list skills")?;
        if let Some(skill) = page.skills.iter().find(|skill| skill.name == target) {
            return Ok(skill.id);
        }
        match page.next_cursor {
            Some(next) if cursor.as_deref() != Some(next.as_str()) => cursor = Some(next),
            _ => bail!("no skill named `{target}`"),
        }
    }
}

pub(crate) async fn cmd_skill(api: &ApiClientArgs, command: SkillCommand) -> Result<()> {
    let client = build_client(api)?;
    match command {
        SkillCommand::List {
            limit,
            cursor,
            watch: false,
        } => print_json(&client.list_skills(limit, cursor.as_deref()).await?),
        SkillCommand::List { watch: true, .. } => {
            print_snapshots(client.stream_skills().await?).await
        }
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
            print_untrusted(&format!("deleted skill {id}\n"))?;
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
