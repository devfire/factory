//! Task skill resolution from the run snapshot.

use crate::error::HarnessError;
use crate::model::{ClaimedTask, HarnessCommand, HarnessRequest, TaskAttempt};
use crate::skill::{
    MAX_MOUNTED_SKILLS, MAX_TOTAL_MOUNTED_SKILL_BYTES, MaterializedSkill, ResolvedSkillRef,
    materialize_snapshot_entry, select_task_skills,
};
use crate::worker::WorkerDeps;

fn skill_launch_err(message: impl Into<String>) -> HarnessError {
    HarnessError::launch_failed(message.into(), false)
}

/// A store failure while loading or recording skills, retryable when the
/// store itself was only briefly unavailable.
fn skill_store_err<E: std::fmt::Display>(context: &str, err: &E, retryable: bool) -> HarnessError {
    HarnessError::launch_failed(format!("{context}: {err}"), retryable)
}

/// Resolves skills for an `OmpYolo` task from the run's creation-time
/// snapshot, enforces mount caps, materializes canonical `SKILL.md`
/// documents, and records the resolved audit refs on the attempt. Only
/// `OmpYolo` tasks mount skills. Missing skills or config cannot fix
/// themselves, so only transient store errors are retryable.
pub(super) async fn resolve_and_record_task_skills(
    deps: &WorkerDeps,
    claimed: &ClaimedTask,
    attempt: &TaskAttempt,
    req: &mut HarnessRequest,
) -> Result<(), HarnessError> {
    let HarnessCommand::OmpYolo { skills, .. } = &req.command else {
        return Ok(());
    };
    let requested = skills.clone();

    let resolved: Vec<MaterializedSkill> = match &requested {
        // Explicit opt-out mounts nothing even without a skill store.
        Some(list) if list.is_empty() => Vec::new(),
        Some(list) => {
            let Some(store) = &deps.skills else {
                return Err(skill_launch_err(format!(
                    "task requested skills [{}] but worker has no skill store configured",
                    list.join(", ")
                )));
            };
            let snapshot = match store
                .load_run_skills(claimed.tenant_id, claimed.run.id)
                .await
            {
                Ok(rows) => rows,
                Err(err) => {
                    return Err(skill_store_err(
                        "failed to load run skill snapshot",
                        &err,
                        err.is_transient(),
                    ));
                }
            };
            let entries = match select_task_skills(Some(list), &snapshot) {
                Ok(entries) => entries,
                Err(err) => return Err(skill_launch_err(err.to_string())),
            };
            let mut materialized = Vec::with_capacity(entries.len());
            for entry in &entries {
                match materialize_snapshot_entry(entry) {
                    Ok(skill) => materialized.push(skill),
                    Err(err) => return Err(skill_launch_err(err.to_string())),
                }
            }
            materialized
        }
        None => match &deps.skills {
            Some(store) => match store
                .load_run_skills(claimed.tenant_id, claimed.run.id)
                .await
            {
                Ok(rows) => {
                    let mut materialized = Vec::with_capacity(rows.len());
                    for entry in &rows {
                        match materialize_snapshot_entry(entry) {
                            Ok(skill) => materialized.push(skill),
                            Err(err) => return Err(skill_launch_err(err.to_string())),
                        }
                    }
                    materialized
                }
                Err(err) => {
                    return Err(skill_store_err(
                        "failed to load run skill snapshot",
                        &err,
                        err.is_transient(),
                    ));
                }
            },
            None => Vec::new(),
        },
    };

    if resolved.len() > MAX_MOUNTED_SKILLS {
        return Err(skill_launch_err(format!(
            "resolved {} skills exceeds maximum of {MAX_MOUNTED_SKILLS} mounted skills per task",
            resolved.len()
        )));
    }
    let total_bytes: usize = resolved.iter().map(|s| s.skill_md.len()).sum();
    if total_bytes > MAX_TOTAL_MOUNTED_SKILL_BYTES {
        return Err(skill_launch_err(format!(
            "resolved skills total {total_bytes} bytes exceeds maximum of {MAX_TOTAL_MOUNTED_SKILL_BYTES} bytes per task"
        )));
    }

    let refs: Vec<ResolvedSkillRef> = resolved.iter().map(ResolvedSkillRef::from).collect();
    // An empty resolution is the column default (`'[]'`); recording it
    // would only add a fenced write (and break stub stores) for no audit gain.
    if !refs.is_empty()
        && let Err(err) = deps
            .store
            .record_attempt_skills(
                attempt.id,
                &super::super::commit::claimed_fence(claimed),
                &refs,
            )
            .await
    {
        return Err(skill_store_err(
            "failed to record resolved attempt skills",
            &err,
            err.is_transient(),
        ));
    }

    req.skills = resolved;
    Ok(())
}
