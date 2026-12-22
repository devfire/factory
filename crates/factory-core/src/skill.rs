//! Skills: bounded `SKILL.md` frontmatter parsing and rendering.
//!
//! A skill is a Markdown document with YAML frontmatter (`name`,
//! `description`) followed by the body. Both the raw document and the
//! frontmatter are size-capped *before* any allocation or parsing, and the
//! YAML parser runs under a strict budget that forbids anchors/aliases —
//! a small payload therefore cannot expand into a large allocation
//! (YAML alias bomb) under an ignored frontmatter key.

use std::borrow::Cow;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_saphyr::options::DuplicateKeyPolicy;
use thiserror::Error;
use uuid::Uuid;

/// Maximum accepted `SKILL.md` size (128 KiB, decoded).
pub const MAX_SKILL_MARKDOWN_BYTES: usize = 128 * 1024;
/// Maximum accepted YAML frontmatter size (16 KiB).
pub const MAX_SKILL_FRONTMATTER_BYTES: usize = 16 * 1024;
/// Maximum skill name length (characters).
pub const MAX_SKILL_NAME_LEN: usize = 128;
/// Maximum skill description size (bytes).
pub const MAX_SKILL_DESCRIPTION_BYTES: usize = 1024;
/// Maximum page size for `list_skills` (server-clamped).
pub const MAX_SKILLS_PAGE_QUERY: u32 = 200;
/// Maximum number of skills captured in one run snapshot.
pub const MAX_SNAPSHOT_SKILLS: usize = 64;

/// Errors returned by [`parse_skill_markdown`] and [`render_skill_md`].
#[derive(Debug, Error, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum SkillError {
    #[error("skill markdown exceeds max size of {max_bytes} bytes")]
    TooLarge { max_bytes: usize },
    #[error("skill frontmatter exceeds max size of {max_bytes} bytes")]
    FrontmatterTooLarge { max_bytes: usize },
    #[error("skill markdown is missing YAML frontmatter")]
    MissingFrontmatter,
    #[error("invalid skill frontmatter: {0}")]
    InvalidFrontmatter(String),
    #[error("invalid skill name: {0}")]
    InvalidName(String),
    #[error("invalid skill description: {0}")]
    InvalidDescription(String),
}

impl From<SkillError> for crate::error::StoreError {
    fn from(err: SkillError) -> Self {
        Self::InvalidSkill {
            reason: err.to_string(),
        }
    }
}

/// Identifier for a persisted skill.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct SkillId(Uuid);

impl SkillId {
    #[allow(clippy::new_without_default)]
    #[must_use]
    pub fn new() -> Self {
        Self(Uuid::new_v4())
    }

    #[must_use]
    pub const fn from_uuid(id: Uuid) -> Self {
        Self(id)
    }

    #[must_use]
    pub const fn as_uuid(&self) -> Uuid {
        self.0
    }
}

impl std::fmt::Display for SkillId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.0)
    }
}

impl From<Uuid> for SkillId {
    fn from(id: Uuid) -> Self {
        Self(id)
    }
}

/// Skill frontmatter wire type. Closed: unknown keys are rejected so a
/// smuggled field a later layer interprets cannot pass unnoticed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct SkillFrontMatter {
    name: String,
    #[serde(default)]
    description: String,
}

/// A parsed, validated skill document.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedSkill {
    pub name: String,
    pub description: String,
    /// Markdown body after the frontmatter block.
    pub body: String,
}

/// A persisted skill row.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Skill {
    pub id: SkillId,
    pub name: String,
    pub description: String,
    pub body: String,
    pub blob_id: Uuid,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

/// Create-skill request: the raw `SKILL.md` is parsed (and validated) by
/// the store so web/API/import paths share one validation path.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CreateSkillRequest {
    pub markdown: String,
}

/// Patch-skill request: `None` leaves the field unchanged.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PatchSkillRequest {
    pub description: Option<String>,
    pub markdown: Option<String>,
}

/// One immutable skill capture inside a run snapshot.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SkillSnapshotEntry {
    pub skill_id: SkillId,
    pub blob_id: Uuid,
    pub name: String,
    pub description: String,
    pub body: String,
}

fn skill_parse_options() -> serde_saphyr::Options {
    serde_saphyr::options! {
        budget: serde_saphyr::budget! {
            max_reader_input_bytes: Some(MAX_SKILL_FRONTMATTER_BYTES),
            max_documents: 1,
            max_depth: 8,
            max_events: 512,
            max_anchors: 0,
            max_aliases: 0,
            max_total_scalar_bytes: 16 * 1024,
        },
        duplicate_keys: DuplicateKeyPolicy::Error,
        strict_booleans: true,
        emit_comments: false,
    }
}

fn validate_name(name: &str) -> Result<(), SkillError> {
    if name.is_empty() || name.chars().count() > MAX_SKILL_NAME_LEN {
        return Err(SkillError::InvalidName(
            "name must be 1..=128 characters".to_owned(),
        ));
    }
    if name == "."
        || name == ".."
        || !name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
    {
        return Err(SkillError::InvalidName(
            "name may only contain ASCII letters, digits, '-', '_' and '.'".to_owned(),
        ));
    }
    Ok(())
}

fn validate_description(description: &str) -> Result<(), SkillError> {
    if description.len() > MAX_SKILL_DESCRIPTION_BYTES {
        return Err(SkillError::InvalidDescription(format!(
            "description exceeds {MAX_SKILL_DESCRIPTION_BYTES} bytes"
        )));
    }
    Ok(())
}

/// Parses and validates a `SKILL.md` document.
///
/// `raw.len()` and the frontmatter length are checked before any
/// allocation (the CRLF normalisation and the YAML parse both happen only
/// after the caps pass), and YAML anchors/aliases are forbidden by the
/// parser budget.
///
/// # Errors
///
/// Returns [`SkillError`] when the document is oversize, lacks
/// frontmatter, fails to parse under the strict budget, or carries an
/// invalid name/description.
pub fn parse_skill_markdown(raw: &str) -> Result<ParsedSkill, SkillError> {
    if raw.len() > MAX_SKILL_MARKDOWN_BYTES {
        return Err(SkillError::TooLarge {
            max_bytes: MAX_SKILL_MARKDOWN_BYTES,
        });
    }
    let normalized: Cow<'_, str> = if raw.contains('\r') {
        Cow::Owned(raw.replace("\r\n", "\n").replace('\r', "\n"))
    } else {
        Cow::Borrowed(raw)
    };
    let rest = normalized
        .strip_prefix("---\n")
        .ok_or(SkillError::MissingFrontmatter)?;
    let (fm_yaml, body) = if let Some(after) = rest.strip_suffix("\n---") {
        (after, "")
    } else {
        let idx = rest.find("\n---\n").ok_or(SkillError::MissingFrontmatter)?;
        (&rest[..idx], &rest[idx + "\n---\n".len()..])
    };
    if fm_yaml.len() > MAX_SKILL_FRONTMATTER_BYTES {
        return Err(SkillError::FrontmatterTooLarge {
            max_bytes: MAX_SKILL_FRONTMATTER_BYTES,
        });
    }
    let fm: SkillFrontMatter = serde_saphyr::from_str_with_options(fm_yaml, skill_parse_options())
        .map_err(|err| SkillError::InvalidFrontmatter(err.to_string()))?;
    validate_name(&fm.name)?;
    validate_description(&fm.description)?;
    Ok(ParsedSkill {
        name: fm.name,
        description: fm.description,
        body: body.trim_start_matches('\n').to_owned(),
    })
}

/// Renders a parsed skill back to canonical `SKILL.md`. Frontmatter is
/// serialised by the YAML library (never hand-formatted), so escaped
/// quotes/newlines in values round-trip through [`parse_skill_markdown`]
/// instead of corrupting.
///
/// # Errors
///
/// Returns [`SkillError::InvalidFrontmatter`] if serialisation fails.
pub fn render_skill_md(parsed: &ParsedSkill) -> Result<String, SkillError> {
    validate_name(&parsed.name)?;
    validate_description(&parsed.description)?;
    let fm = SkillFrontMatter {
        name: parsed.name.clone(),
        description: parsed.description.clone(),
    };
    let fm_yaml = serde_saphyr::to_string(&fm)
        .map_err(|err| SkillError::InvalidFrontmatter(err.to_string()))?;
    let mut out = String::with_capacity(fm_yaml.len() + parsed.body.len() + 8);
    out.push_str("---\n");
    out.push_str(fm_yaml.trim_end_matches('\n'));
    out.push_str("\n---\n");
    out.push_str(&parsed.body);
    if !out.ends_with('\n') {
        out.push('\n');
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    const DOC: &str = "---\nname: my-skill\ndescription: Does things\n---\n# Hello\n\nBody text.\n";

    #[test]
    fn parses_valid_document() {
        let parsed = parse_skill_markdown(DOC).unwrap();
        assert_eq!(parsed.name, "my-skill");
        assert_eq!(parsed.description, "Does things");
        assert_eq!(parsed.body, "# Hello\n\nBody text.\n");
    }

    #[test]
    fn rejects_oversize_before_parsing() {
        let big = "x".repeat(MAX_SKILL_MARKDOWN_BYTES + 1);
        assert_eq!(
            parse_skill_markdown(&big),
            Err(SkillError::TooLarge {
                max_bytes: MAX_SKILL_MARKDOWN_BYTES,
            })
        );
    }

    #[test]
    fn rejects_missing_frontmatter() {
        assert_eq!(
            parse_skill_markdown("# no frontmatter\n"),
            Err(SkillError::MissingFrontmatter)
        );
    }

    #[test]
    fn rejects_alias_bomb_under_ignored_key() {
        // Anchors/aliases are forbidden outright, so expansion is impossible
        // even under a key the application would otherwise ignore.
        let bomb =
            "---\nname: x\ndescription: &a [\"lol\",\"lol\",\"lol\"]\nextra: *a\n---\nbody\n";
        let err = parse_skill_markdown(bomb).unwrap_err();
        assert!(
            matches!(
                err,
                SkillError::InvalidFrontmatter(_) | SkillError::InvalidName(_)
            ),
            "{err:?}"
        );
    }

    #[test]
    fn rejects_duplicate_keys_and_unknown_fields() {
        let dup = "---\nname: x\nname: y\n---\nbody\n";
        assert!(matches!(
            parse_skill_markdown(dup),
            Err(SkillError::InvalidFrontmatter(_))
        ));
        let unknown = "---\nname: x\nsurprise: 1\n---\nbody\n";
        assert!(matches!(
            parse_skill_markdown(unknown),
            Err(SkillError::InvalidFrontmatter(_))
        ));
    }

    #[test]
    fn render_round_trips_escaped_values() {
        let parsed = ParsedSkill {
            name: "my-skill".to_owned(),
            description: "Says \"hi\"\nand a second line: yes".to_owned(),
            body: "# T\n\nFolded body.\n".to_owned(),
        };
        let rendered = render_skill_md(&parsed).unwrap();
        let back = parse_skill_markdown(&rendered).unwrap();
        assert_eq!(back.description, parsed.description);
        assert_eq!(back.body, parsed.body);
        // Rendering is a fixed point: render(parse(render(x))) == render(x).
        assert_eq!(render_skill_md(&back).unwrap(), rendered);
    }

    #[test]
    fn rejects_invalid_names() {
        for name in ["", "..", "a/b", "a b", "üser"] {
            let doc = format!("---\nname: \"{name}\"\n---\nbody\n");
            assert!(
                parse_skill_markdown(&doc).is_err(),
                "name {name:?} must be rejected"
            );
        }
    }
}
