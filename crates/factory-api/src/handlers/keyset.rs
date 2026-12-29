//! Keyset (cursor) pagination helpers for list endpoints whose rows are
//! ordered by a stable sort key plus id. Unlike an offset cursor, a keyset
//! cursor names the last row of the previous page, so rows inserted or
//! removed between pages cannot shift the window and skip or repeat rows.

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use chrono::{DateTime, SecondsFormat, Utc};
use factory_core::identity::{MembershipAuditCursor, MembershipAuditEvent};
use factory_core::ids::{SkillId, WorkflowId};
use factory_core::model::Workflow;
use factory_core::ports::{SkillListCursor, WorkflowListCursor};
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
    let next_cursor = has_more
        .then(|| items.last().map(encode_cursor))
        .flatten();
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
        workflow.updated_at.to_rfc3339_opts(SecondsFormat::Nanos, true),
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
        Some(raw) => raw
            .parse::<u32>()
            .map(Some)
            .map_err(|_| invalid_cursor()),
    }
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
            id: WorkflowId::from_uuid(Uuid::parse_str("123e4567-e89b-12d3-a456-426614174000").unwrap()),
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
        assert_eq!(decode_workflow_cursor(Some(&encoded)).unwrap(), Some(cursor));
        assert_eq!(decode_workflow_cursor(None).unwrap(), None);
        assert!(decode_workflow_cursor(Some("garbage")).is_err());
    }

    #[test]
    fn skill_cursor_round_trips_a_name_with_separator() {
        let cursor = SkillListCursor {
            name: "a|b-skill".to_owned(),
            id: SkillId::from_uuid(Uuid::parse_str("123e4567-e89b-12d3-a456-426614174000").unwrap()),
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
    fn keyset_page_emits_no_cursor_on_the_last_page() {
        let (page, next) = keyset_page(vec![1, 2, 3], 2, std::string::ToString::to_string);
        assert_eq!(page, vec![1, 2]);
        assert_eq!(next.as_deref(), Some("2"));
        let (page, next) = keyset_page(vec![1, 2], 2, std::string::ToString::to_string);
        assert_eq!(page, vec![1, 2]);
        assert_eq!(next, None);
    }
}
