//! Whether a run on a bare URL can do the publishing its workflow asks for.

use crate::error::StoreError;
use factory_dsl::{
    CommandAction, GitPublishAction, OmpYoloAction, StateDef, TaskAction, WorkflowDef,
    WorkspaceAccess,
};

/// What one task state sends to the run's repository.
enum Publishes {
    Nothing,
    Ref,
    ChangeRequest,
}

fn publishes(action: &TaskAction) -> Publishes {
    match action {
        // A read-only workspace is never pushed, whatever the flag says.
        TaskAction::OmpYolo(OmpYoloAction {
            workspace,
            publish_revision,
            ..
        })
        | TaskAction::Command(CommandAction {
            workspace,
            publish_revision,
            ..
        }) => match (workspace, publish_revision) {
            (WorkspaceAccess::WritableWorktree, true) => Publishes::Ref,
            (WorkspaceAccess::WritableWorktree, false) | (WorkspaceAccess::ReadOnly, _) => {
                Publishes::Nothing
            }
        },
        // The DSL validator requires the change-request fields together.
        TaskAction::GitPublish(GitPublishAction {
            change_request_base,
            ..
        }) => match change_request_base {
            Some(_) => Publishes::ChangeRequest,
            None => Publishes::Ref,
        },
    }
}

fn is_http_url(url: &str) -> bool {
    url.split_once("://").is_some_and(|(scheme, _)| {
        scheme.eq_ignore_ascii_case("https") || scheme.eq_ignore_ascii_case("http")
    })
}

/// Refuses a workflow that could only fail at publication, after its earlier
/// steps had been paid for. A bare URL gets no forge credential, so it can
/// never open a change request or push over HTTP(S). SSH and local remotes
/// authenticate without the forge and are allowed to push.
///
/// # Errors
///
/// `StoreError::InvalidRepositoryRequest` naming the first such state.
pub fn check_bare_url_publication(
    workflow: &WorkflowDef,
    repo_url: &str,
) -> Result<(), StoreError> {
    for (name, state) in &workflow.states {
        let action = match state {
            StateDef::Task(task) => &task.action,
            StateDef::Choice(_)
            | StateDef::WaitForApproval(_)
            | StateDef::Pass(_)
            | StateDef::Succeed(_)
            | StateDef::Fail(_) => continue,
        };
        let needs = match publishes(action) {
            Publishes::ChangeRequest => "opens a pull request",
            Publishes::Ref if is_http_url(repo_url) => "pushes over HTTP(S)",
            Publishes::Ref | Publishes::Nothing => continue,
        };
        return Err(StoreError::InvalidRepositoryRequest {
            reason: format!(
                "state `{name}` {needs}, which needs a registered repository's credentials; \
                 submit the run with that repository instead of a bare URL"
            ),
        });
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dsl_exec::parse_workflow;

    fn workflow(action: &str) -> WorkflowDef {
        let yaml = format!(
            "version: \"1\"\nname: w\nstart_at: Step\ndefault_max_output_bytes: 1024\nstates:\n  Step:\n    type: task\n    \
             action: {action}\n    end: true\n"
        );
        parse_workflow(&yaml).unwrap().0
    }

    const PUSH: &str = "{kind: command, workspace: writable_worktree, publish_revision: true}";
    const PULL_REQUEST: &str = "{kind: git_publish, change_request_base: main, \
         change_request_title: t, change_request_body: b}";

    #[test]
    fn pushes_over_http_are_refused() {
        for action in [PUSH, "{kind: git_publish}"] {
            for url in ["https://github.com/a/b", "HTTP://forge.test/a/b"] {
                let error = check_bare_url_publication(&workflow(action), url).unwrap_err();
                assert!(error.to_string().contains("state `Step`"), "{error}");
            }
        }
    }

    #[test]
    fn pushes_without_the_forge_are_allowed() {
        for url in [
            "/tmp/repo",
            "file:///tmp/repo",
            "git@forge.test:a/b.git",
            "ssh://forge.test/a/b.git",
        ] {
            check_bare_url_publication(&workflow(PUSH), url).unwrap();
        }
    }

    #[test]
    fn pull_requests_need_a_registered_repository_on_any_url() {
        for url in ["https://github.com/a/b", "/tmp/repo"] {
            check_bare_url_publication(&workflow(PULL_REQUEST), url).unwrap_err();
        }
    }

    #[test]
    fn workflows_that_publish_nothing_are_allowed() {
        for action in [
            "{kind: command}",
            "{kind: command, workspace: writable_worktree}",
            "{kind: command, workspace: read_only, publish_revision: true}",
        ] {
            check_bare_url_publication(&workflow(action), "https://github.com/a/b").unwrap();
        }
    }
}
