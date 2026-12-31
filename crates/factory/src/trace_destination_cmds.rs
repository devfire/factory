//! `factory trace destinations …`: where traces are exported.

use std::collections::BTreeMap;

use anyhow::{Context, Result, bail};
use clap::{Args, Subcommand};
use factory_api::dto::{
    CreateTraceDestinationRequest, TraceAuthRequest, UpdateTraceDestinationRequest,
};
use uuid::Uuid;

use crate::api_args::ApiClientArgs;
use crate::cmd_support::{build_client, print_json};
use crate::terminal::print_untrusted;

/// A credential to send with each export. Secrets are read from environment
/// variables, so they stay out of the process list and shell history.
#[derive(Debug, Args)]
pub(crate) struct AuthArgs {
    /// Username of HTTP Basic authentication, such as a Langfuse public key.
    #[arg(long, requires = "basic_password_env")]
    basic_username: Option<String>,
    /// Environment variable holding the Basic password, such as a Langfuse
    /// secret key.
    #[arg(long, value_name = "VAR", requires = "basic_username")]
    basic_password_env: Option<String>,
    /// A header whose value is not secret, as NAME=VALUE.
    #[arg(long = "header", value_name = "NAME=VALUE")]
    headers: Vec<String>,
    /// A secret header, as NAME=VAR, its value read from that variable.
    #[arg(long = "header-env", value_name = "NAME=VAR")]
    header_env: Vec<String>,
}

impl AuthArgs {
    /// `None` when no credential was asked for.
    fn request(self, env: impl Fn(&str) -> Option<String>) -> Result<Option<TraceAuthRequest>> {
        let read = |variable: &str| {
            env(variable)
                .filter(|value| !value.trim().is_empty())
                .with_context(|| format!("environment variable {variable} is not set"))
        };
        let mut headers = BTreeMap::new();
        let literal = self.headers.iter().map(|flag| (flag, false));
        let from_env = self.header_env.iter().map(|flag| (flag, true));
        for (flag, is_variable) in literal.chain(from_env) {
            // The flag is not echoed: a secret may have been typed into it.
            let Some((name, value)) = flag.split_once('=') else {
                bail!("--header takes NAME=VALUE and --header-env takes NAME=VAR");
            };
            let value = if is_variable {
                read(value)?
            } else {
                value.to_owned()
            };
            if headers.insert(name.to_ascii_lowercase(), value).is_some() {
                bail!("header {name} is given twice");
            }
        }
        Ok(match (self.basic_username, self.basic_password_env) {
            (Some(username), Some(variable)) => Some(TraceAuthRequest::Basic {
                username,
                password: read(&variable)?,
                headers,
            }),
            (None, None) if headers.is_empty() => None,
            (None, None) => Some(TraceAuthRequest::Headers { headers }),
            (Some(_), None) | (None, Some(_)) => {
                bail!("--basic-username and --basic-password-env go together")
            }
        })
    }
}

#[derive(Debug, Subcommand)]
pub(crate) enum TraceDestinationCommand {
    /// List destinations and how delivery to each is going.
    List {
        /// Keep printing the list each time it changes.
        #[arg(long)]
        watch: bool,
    },
    /// Show one destination.
    Show { id: Uuid },
    /// Add a destination (tenant admin). Its endpoint cannot be changed later.
    /// Without credential flags, requests carry a token Factory signs.
    Create {
        #[arg(long)]
        name: String,
        /// Base https URL of an OTLP/HTTP receiver.
        #[arg(long)]
        endpoint: String,
        /// Also send messages and tool input and output, redacted.
        #[arg(long)]
        capture_content: bool,
        /// Create it without sending anything yet.
        #[arg(long)]
        disabled: bool,
        #[command(flatten)]
        auth: AuthArgs,
    },
    /// Change a destination (tenant admin).
    Update {
        id: Uuid,
        #[arg(long)]
        name: Option<String>,
        #[arg(long)]
        capture_content: Option<bool>,
        #[arg(long)]
        enabled: Option<bool>,
        /// Drop any stored credential and sign requests with a token.
        #[arg(
            long,
            conflicts_with_all = ["basic_username", "basic_password_env", "headers", "header_env"]
        )]
        signed_token: bool,
        #[command(flatten)]
        auth: AuthArgs,
    },
    /// Delete a destination and its queued exports (tenant admin).
    Delete { id: Uuid },
    /// Queue a destination's dead letters again (tenant admin).
    Requeue { id: Uuid },
    /// Print the Collector configuration that accepts its tokens.
    CollectorConfig { id: Uuid },
}

pub(crate) async fn cmd_trace_destinations(
    api: &ApiClientArgs,
    command: TraceDestinationCommand,
) -> Result<()> {
    let client = build_client(api)?;
    match command {
        TraceDestinationCommand::List { watch: false } => {
            let list = client
                .list_trace_destinations()
                .await
                .context("failed to list trace destinations")?;
            print_json(&list)
        }
        TraceDestinationCommand::List { watch: true } => {
            let mut stream = client
                .stream_trace_destinations()
                .await
                .context("failed to follow trace destinations")?;
            loop {
                print_json(&stream.next().await?)?;
            }
        }
        TraceDestinationCommand::Show { id } => {
            let destination = client
                .get_trace_destination(id)
                .await
                .context("failed to read the trace destination")?;
            print_json(&destination)
        }
        TraceDestinationCommand::Create {
            name,
            endpoint,
            capture_content,
            disabled,
            auth,
        } => {
            let destination = client
                .create_trace_destination(&CreateTraceDestinationRequest {
                    name,
                    endpoint,
                    auth: auth.request(|name| std::env::var(name).ok())?,
                    capture_content,
                    enabled: !disabled,
                })
                .await
                .context("failed to create the trace destination")?;
            print_json(&destination)
        }
        TraceDestinationCommand::Update {
            id,
            name,
            capture_content,
            enabled,
            signed_token,
            auth,
        } => {
            let auth = if signed_token {
                Some(TraceAuthRequest::SignedToken)
            } else {
                auth.request(|name| std::env::var(name).ok())?
            };
            let destination = client
                .update_trace_destination(
                    id,
                    &UpdateTraceDestinationRequest {
                        name,
                        capture_content,
                        enabled,
                        auth,
                    },
                )
                .await
                .context("failed to update the trace destination")?;
            print_json(&destination)
        }
        TraceDestinationCommand::Delete { id } => {
            client
                .delete_trace_destination(id)
                .await
                .context("failed to delete the trace destination")?;
            Ok(())
        }
        TraceDestinationCommand::Requeue { id } => {
            let requeued = client
                .requeue_trace_exports(id)
                .await
                .context("failed to requeue trace exports")?;
            print_json(&requeued)
        }
        TraceDestinationCommand::CollectorConfig { id } => {
            let destination = client
                .get_trace_destination(id)
                .await
                .context("failed to read the trace destination")?;
            let config = destination
                .collector_config
                .context("this destination sends a stored credential, not a signed token")?;
            print_untrusted(&config)?;
            Ok(())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(username: Option<&str>, headers: &[&str], header_env: &[&str]) -> AuthArgs {
        let owned = |values: &[&str]| values.iter().map(|&v| v.to_owned()).collect();
        AuthArgs {
            basic_username: username.map(str::to_owned),
            basic_password_env: username.map(|_| "SECRET".to_owned()),
            headers: owned(headers),
            header_env: owned(header_env),
        }
    }

    fn env(name: &str) -> Option<String> {
        (name == "SECRET").then(|| "sk".to_owned())
    }

    #[test]
    fn flags_choose_the_mode_and_secrets_come_from_variables() -> Result<()> {
        assert!(args(None, &[], &[]).request(env)?.is_none());
        let Some(TraceAuthRequest::Basic {
            username,
            password,
            headers,
        }) = args(Some("pk"), &["X-V=4"], &[]).request(env)?
        else {
            bail!("expected basic");
        };
        assert_eq!((username.as_str(), password.as_str()), ("pk", "sk"));
        assert_eq!(headers.get("x-v").map(String::as_str), Some("4"));
        let Some(TraceAuthRequest::Headers { headers }) =
            args(None, &[], &["x-key=SECRET"]).request(env)?
        else {
            bail!("expected headers");
        };
        assert_eq!(headers.get("x-key").map(String::as_str), Some("sk"));
        for refused in [
            args(None, &[], &["x-key=UNSET"]),
            args(None, &["x-key"], &[]),
            args(None, &["x=1", "X=2"], &[]),
        ] {
            assert!(refused.request(env).is_err());
        }
        Ok(())
    }
}
