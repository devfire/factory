//! Keyset (cursor) pagination helpers for list endpoints whose rows are
//! ordered by a stable sort key plus id. Unlike an offset cursor, a keyset
//! cursor names the last row of the previous page, so rows inserted or
//! removed between pages cannot shift the window and skip or repeat rows.

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use chrono::{DateTime, SecondsFormat, Utc};
use factory_core::identity::{MembershipAuditCursor, MembershipAuditEvent};
use factory_core::ids::{
    IntakeRuleId, RepositoryId, RunId, ScheduleId, SkillId, WorkItemId, WorkflowId,
};
use factory_core::intake::{
    IntakeRule, IntakeRuleListCursor, Schedule, ScheduleListCursor, WorkItem, WorkItemListCursor,
};
use factory_core::model::{Workflow, WorkflowRun};
use factory_core::ports::{RunListCursor, SkillListCursor, WorkflowListCursor};
use factory_core::repository::{Repository, RepositoryListCursor};
use factory_core::skill::Skill;
use uuid::Uuid;

use crate::error::ApiError;

/// Splits a `limit + 1` keyset fetch into the page and its `next_cursor`,
/// encoding the cursor from the last row of the page when more rows remain.
pub(crate) fn keyset_page<T>(
    mut items: Vec<T>,
    limit: u32,
    encode_cursor: impl FnOnce(&T) -> String,
) -> (Vec<T>, Option<String>) {
    let has_more = usize::try_from(limit).is_ok_and(|l| items.len() > l);
    items.truncate(usize::try_from(limit).unwrap_or(usize::MAX));
    let next_cursor = has_more.then(|| items.last().map(encode_cursor)).flatten();
    (items, next_cursor)
}

fn invalid_cursor() -> ApiError {
    ApiError::unprocessable("invalid cursor")
}

fn parse_timestamp(raw: &str) -> Result<DateTime<Utc>, ApiError> {
    DateTime::parse_from_rfc3339(raw)
        .map(|parsed| parsed.with_timezone(&Utc))
        .map_err(|_| invalid_cursor())
}

/// Decodes a workflow list cursor (`"{updated_at_rfc3339_nanos}|{id}"`).
pub(crate) fn decode_workflow_cursor(
    cursor: Option<&str>,
) -> Result<Option<WorkflowListCursor>, ApiError> {
    let Some(raw) = cursor.filter(|c| !c.is_empty()) else {
        return Ok(None);
    };
    let (at, id) = raw.split_once('|').ok_or_else(invalid_cursor)?;
    let updated_at = parse_timestamp(at)?;
    let id = Uuid::parse_str(id)
        .map(WorkflowId::from_uuid)
        .map_err(|_| invalid_cursor())?;
    Ok(Some(WorkflowListCursor { updated_at, id }))
}

/// Encodes a workflow list cursor from the last row of a page.
pub(crate) fn encode_workflow_cursor(workflow: &Workflow) -> String {
    format!(
        "{}|{}",
        workflow
            .updated_at
            .to_rfc3339_opts(SecondsFormat::Nanos, true),
        workflow.id.as_uuid()
    )
}

/// Decodes a skill list cursor (base64 of `"{name}|{id}"`).
pub(crate) fn decode_skill_cursor(
    cursor: Option<&str>,
) -> Result<Option<SkillListCursor>, ApiError> {
    let Some(raw) = cursor.filter(|c| !c.is_empty()) else {
        return Ok(None);
    };
    let bytes = URL_SAFE_NO_PAD.decode(raw).map_err(|_| invalid_cursor())?;
    let payload = String::from_utf8(bytes).map_err(|_| invalid_cursor())?;
    let (name, id) = payload.rsplit_once('|').ok_or_else(invalid_cursor)?;
    let id = Uuid::parse_str(id)
        .map(SkillId::from_uuid)
        .map_err(|_| invalid_cursor())?;
    Ok(Some(SkillListCursor {
        name: name.to_owned(),
        id,
    }))
}

/// Encodes a skill list cursor from the last row of a page.
pub(crate) fn encode_skill_cursor(skill: &Skill) -> String {
    let payload = format!("{}|{}", skill.name, skill.id.as_uuid());
    URL_SAFE_NO_PAD.encode(payload)
}

/// Decodes a membership audit cursor (`"{created_at_rfc3339_nanos}|{id}"`).
pub(crate) fn decode_audit_cursor(
    cursor: Option<&str>,
) -> Result<Option<MembershipAuditCursor>, ApiError> {
    let Some(raw) = cursor.filter(|c| !c.is_empty()) else {
        return Ok(None);
    };
    let (at, id) = raw.split_once('|').ok_or_else(invalid_cursor)?;
    let created_at = parse_timestamp(at)?;
    let id = id.parse::<i64>().map_err(|_| invalid_cursor())?;
    Ok(Some(MembershipAuditCursor { created_at, id }))
}

/// Encodes a membership audit cursor from the last row of a page.
pub(crate) fn encode_audit_cursor(event: &MembershipAuditEvent) -> String {
    format!(
        "{}|{}",
        event.created_at.to_rfc3339_opts(SecondsFormat::Nanos, true),
        event.id
    )
}

/// Decodes a workflow revision cursor (the last revision number returned).
pub(crate) fn decode_revision_cursor(cursor: Option<&str>) -> Result<Option<u32>, ApiError> {
    match cursor {
        None | Some("") => Ok(None),
        Some(raw) => raw.parse::<u32>().map(Some).map_err(|_| invalid_cursor()),
    }
}

fn decode_timestamp_cursor(
    cursor: Option<&str>,
) -> Result<Option<(DateTime<Utc>, String)>, ApiError> {
    let Some(raw) = cursor.filter(|c| !c.is_empty()) else {
        return Ok(None);
    };
    let (at, id) = raw.split_once('|').ok_or_else(invalid_cursor)?;
    Ok(Some((parse_timestamp(at)?, id.to_owned())))
}

fn encode_timestamp_cursor(at: DateTime<Utc>, id: Uuid) -> String {
    format!("{}|{id}", at.to_rfc3339_opts(SecondsFormat::Nanos, true))
}

/// Decodes a run list cursor (`"{created_at_rfc3339_nanos}|{id}"`).
pub(crate) fn decode_run_cursor(cursor: Option<&str>) -> Result<Option<RunListCursor>, ApiError> {
    match decode_timestamp_cursor(cursor)? {
        None => Ok(None),
        Some((created_at, id)) => Ok(Some(RunListCursor {
            created_at,
            id: Uuid::parse_str(&id)
                .map(RunId::from_uuid)
                .map_err(|_| invalid_cursor())?,
        })),
    }
}

/// Encodes a run list cursor from the last row of a page.
pub(crate) fn encode_run_cursor(run: &WorkflowRun) -> String {
    encode_timestamp_cursor(run.created_at, run.id.as_uuid())
}

/// Decodes a schedule list cursor (`"{created_at_rfc3339_nanos}|{id}"`).
pub(crate) fn decode_schedule_cursor(
    cursor: Option<&str>,
) -> Result<Option<ScheduleListCursor>, ApiError> {
    match decode_timestamp_cursor(cursor)? {
        None => Ok(None),
        Some((created_at, id)) => Ok(Some(ScheduleListCursor {
            created_at,
            id: Uuid::parse_str(&id)
                .map(ScheduleId::from_uuid)
                .map_err(|_| invalid_cursor())?,
        })),
    }
}

/// Encodes a schedule list cursor from the last row of a page.
pub(crate) fn encode_schedule_cursor(schedule: &Schedule) -> String {
    encode_timestamp_cursor(schedule.created_at, schedule.id.as_uuid())
}

/// Decodes an intake-rule list cursor (`"{created_at_rfc3339_nanos}|{id}"`).
pub(crate) fn decode_rule_cursor(
    cursor: Option<&str>,
) -> Result<Option<IntakeRuleListCursor>, ApiError> {
    match decode_timestamp_cursor(cursor)? {
        None => Ok(None),
        Some((created_at, id)) => Ok(Some(IntakeRuleListCursor {
            created_at,
            id: Uuid::parse_str(&id)
                .map(IntakeRuleId::from_uuid)
                .map_err(|_| invalid_cursor())?,
        })),
    }
}

/// Encodes an intake-rule list cursor from the last row of a page.
pub(crate) fn encode_rule_cursor(rule: &IntakeRule) -> String {
    encode_timestamp_cursor(rule.created_at, rule.id.as_uuid())
}

/// Decodes a repository list cursor (`"{owner}|{name}|{id}"`).
pub(crate) fn decode_repository_cursor(
    cursor: Option<&str>,
) -> Result<Option<RepositoryListCursor>, ApiError> {
    let Some(raw) = cursor.filter(|c| !c.is_empty()) else {
        return Ok(None);
    };
    let (owner, rest) = raw.split_once('|').ok_or_else(invalid_cursor)?;
    let (name, id) = rest.rsplit_once('|').ok_or_else(invalid_cursor)?;
    let id = Uuid::parse_str(id)
        .map(RepositoryId::from_uuid)
        .map_err(|_| invalid_cursor())?;
    Ok(Some(RepositoryListCursor {
        owner: owner.to_owned(),
        name: name.to_owned(),
        id,
    }))
}

/// Encodes a repository list cursor from the last row of a page.
pub(crate) fn encode_repository_cursor(repository: &Repository) -> String {
    format!(
        "{}|{}|{}",
        repository.owner,
        repository.name,
        repository.id.as_uuid()
    )
}

/// Decodes a work-item list cursor
/// (`"{priority_score}|{created_at_rfc3339_nanos}|{id}"`).
pub(crate) fn decode_work_item_cursor(
    cursor: Option<&str>,
) -> Result<Option<WorkItemListCursor>, ApiError> {
    let Some(raw) = cursor.filter(|c| !c.is_empty()) else {
        return Ok(None);
    };
    let (priority_raw, rest) = raw.split_once('|').ok_or_else(invalid_cursor)?;
    let priority = priority_raw.parse::<i16>().map_err(|_| invalid_cursor())?;
    let (at, id) = rest.split_once('|').ok_or_else(invalid_cursor)?;
    let created_at = parse_timestamp(at)?;
    let id = Uuid::parse_str(id)
        .map(WorkItemId::from_uuid)
        .map_err(|_| invalid_cursor())?;
    Ok(Some(WorkItemListCursor {
        priority,
        created_at,
        id,
    }))
}

/// Encodes a work-item list cursor from the last row of a page.
pub(crate) fn encode_work_item_cursor(item: &WorkItem) -> String {
    format!(
        "{}|{}|{}",
        item.priority.as_score(),
        item.created_at.to_rfc3339_opts(SecondsFormat::Nanos, true),
        item.id.as_uuid()
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::TimeZone as _;

    #[test]
    fn workflow_cursor_round_trips() {
        let at = Utc.timestamp_nanos(1_700_000_000_123_456_789);
        let cursor = WorkflowListCursor {
            updated_at: at,
            id: WorkflowId::from_uuid(
                Uuid::parse_str("123e4567-e89b-12d3-a456-426614174000").unwrap(),
            ),
        };
        let workflow = Workflow {
            id: cursor.id,
            name: "demo".to_owned(),
            description: String::new(),
            latest_revision: 1,
            archived_at: None,
            created_by: "tester".to_owned(),
            created_at: at,
            updated_at: at,
        };
        let encoded = encode_workflow_cursor(&workflow);
        assert_eq!(
            decode_workflow_cursor(Some(&encoded)).unwrap(),
            Some(cursor)
        );
        assert_eq!(decode_workflow_cursor(None).unwrap(), None);
        assert!(decode_workflow_cursor(Some("garbage")).is_err());
    }

    #[test]
    fn skill_cursor_round_trips_a_name_with_separator() {
        let cursor = SkillListCursor {
            name: "a|b-skill".to_owned(),
            id: SkillId::from_uuid(
                Uuid::parse_str("123e4567-e89b-12d3-a456-426614174000").unwrap(),
            ),
        };
        let skill = Skill {
            id: cursor.id,
            name: cursor.name.clone(),
            description: String::new(),
            body: String::new(),
            blob_id: Uuid::nil(),
            created_at: Utc.timestamp_nanos(1_700_000_000_000_000_000),
            updated_at: Utc.timestamp_nanos(1_700_000_000_000_000_000),
        };
        let encoded = encode_skill_cursor(&skill);
        assert_eq!(decode_skill_cursor(Some(&encoded)).unwrap(), Some(cursor));
        assert!(decode_skill_cursor(Some("!!not-base64!!")).is_err());
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn created_at_cursors_round_trip() {
        let at = Utc.timestamp_nanos(1_700_000_000_123_456_789);
        let uuid = Uuid::parse_str("123e4567-e89b-12d3-a456-426614174000").unwrap();
        let run = RunListCursor {
            created_at: at,
            id: RunId::from_uuid(uuid),
        };
        let run_row = WorkflowRun {
            id: run.id,
            tenant_id: Uuid::nil(),
            workflow_id: None,
            workflow_revision: None,
            workflow_name: String::new(),
            workflow_yaml: String::new(),
            workflow_sha256: factory_core::ids::Sha256Hex::parse(&"a".repeat(64)).unwrap(),
            repo_url: String::new(),
            repository_id: None,
            environment: std::collections::BTreeMap::default(),
            requested_by: String::new(),
            work_item_id: None,
            origin: None,
            change_request_url: None,
            base_commit_sha: factory_core::ids::CommitSha::parse(&"a".repeat(40)).unwrap(),
            prompt: String::new(),
            verify_command: Vec::new(),
            status: factory_core::model::RunStatus::Pending,
            limits: factory_core::model::RunLimits::default(),
            transitions_count: 0,
            active_seconds: 0,
            cost_usd: factory_core::model::CostUsd::try_from_micros(0).unwrap(),
            created_at: at,
            updated_at: at,
            wall_clock_deadline_at: at,
        };
        assert_eq!(
            decode_run_cursor(Some(&encode_run_cursor(&run_row))).unwrap(),
            Some(run)
        );
        assert!(decode_run_cursor(Some("garbage")).is_err());

        let rule_cursor = IntakeRuleListCursor {
            created_at: at,
            id: IntakeRuleId::from_uuid(uuid),
        };
        // A rule row only needs id/created_at for the cursor.
        let rule = IntakeRule {
            id: rule_cursor.id,
            tenant_id: Uuid::nil(),
            repository_id: RepositoryId::from_uuid(uuid),
            name: String::new(),
            enabled: true,
            filter: factory_core::intake::TriggerFilter::GithubIssueAssigned { assignee: None },
            workflow_id: WorkflowId::from_uuid(uuid),
            target_ref: String::new(),
            priority: factory_core::intake::WorkPriority::Normal,
            prompt_template: String::new(),
            verify_command: Vec::new(),
            limits: factory_core::model::LimitCeiling::default(),
            triage_config_json: serde_json::Value::Null,
            created_by_user_id: None,
            created_at: at,
            updated_at: at,
        };
        assert_eq!(
            decode_rule_cursor(Some(&encode_rule_cursor(&rule))).unwrap(),
            Some(rule_cursor)
        );

        let repo = Repository {
            id: RepositoryId::from_uuid(uuid),
            connection_id: factory_core::ids::ForgeConnectionId::from_uuid(uuid),
            forge_repository_id: 1,
            owner: "owner".to_owned(),
            name: "repo".to_owned(),
            clone_url: String::new(),
            settings: factory_core::repository::RepositorySettings::default(),
            created_at: at,
            updated_at: at,
        };
        let repo_cursor = RepositoryListCursor {
            owner: "owner".to_owned(),
            name: "repo".to_owned(),
            id: repo.id,
        };
        assert_eq!(
            decode_repository_cursor(Some(&encode_repository_cursor(&repo))).unwrap(),
            Some(repo_cursor)
        );
        assert!(decode_repository_cursor(Some("owner|only")).is_err());

        let item = WorkItem {
            id: WorkItemId::from_uuid(uuid),
            tenant_id: Uuid::nil(),
            repository_id: RepositoryId::from_uuid(uuid),
            rule_id: None,
            schedule_id: None,
            source_id: None,
            source_kind: factory_core::intake::WorkSourceKind::Manual,
            external_dedup_key: None,
            external_id: None,
            external_url: None,
            external_issue_number: None,
            trigger_comment_id: None,
            status_comment_id: None,
            title: String::new(),
            body: String::new(),
            prompt: String::new(),
            target_ref: String::new(),
            workflow_id: WorkflowId::from_uuid(uuid),
            verify_command: Vec::new(),
            limits: factory_core::model::LimitCeiling::default(),
            priority: factory_core::intake::WorkPriority::High,
            status: factory_core::intake::WorkItemStatus::Queued,
            triage_required: false,
            triage_passed: false,
            status_detail: None,
            decline_reason: None,
            triage_result_json: None,
            creator: factory_core::intake::WorkItemCreator::System {
                label: String::new(),
                sod_blocked_user_id: None,
            },
            run_id: None,
            dispatch_attempts: 0,
            dispatch_error_count: 0,
            next_dispatch_at: at,
            created_at: at,
            updated_at: at,
        };
        let item_cursor = WorkItemListCursor {
            priority: item.priority.as_score(),
            created_at: at,
            id: item.id,
        };
        assert_eq!(
            decode_work_item_cursor(Some(&encode_work_item_cursor(&item))).unwrap(),
            Some(item_cursor)
        );
        assert!(decode_work_item_cursor(Some("75|not-a-date|x")).is_err());
    }

    #[test]
    fn keyset_page_emits_no_cursor_on_the_last_page() {
        let (page, next) = keyset_page(vec![1, 2, 3], 2, std::string::ToString::to_string);
        assert_eq!(page, vec![1, 2]);
        assert_eq!(next.as_deref(), Some("2"));
        let (page, next) = keyset_page(vec![1, 2], 2, std::string::ToString::to_string);
        assert_eq!(page, vec![1, 2]);
        assert_eq!(next, None);
    }
}
