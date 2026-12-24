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
/// Maximum number of skills mounted into one `omp` task.
pub const MAX_MOUNTED_SKILLS: usize = 64;
/// Maximum total rendered `SKILL.md` bytes mounted into one `omp` task.
pub const MAX_TOTAL_MOUNTED_SKILL_BYTES: usize = 4 * 1024 * 1024;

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
    #[error("requested skill(s) not present in run snapshot: {0}")]
    NotInSnapshot(String),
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

/// A skill rendered to canonical `SKILL.md`, ready to materialize into a sandbox.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MaterializedSkill {
    pub name: String,
    pub skill_md: String,
}

/// Audit reference to one mounted skill (`{"name", "sha256"}` of the
/// rendered `SKILL.md`, matching the content-addressed blob digest).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResolvedSkillRef {
    pub name: String,
    pub sha256: crate::ids::Sha256Hex,
}

impl From<&MaterializedSkill> for ResolvedSkillRef {
    fn from(skill: &MaterializedSkill) -> Self {
        Self {
            name: skill.name.clone(),
            sha256: crate::ids::Sha256Hex::digest_bytes(skill.skill_md.as_bytes()),
        }
    }
}

/// Renders one snapshot entry to its canonical `SKILL.md` form.
///
/// # Errors
///
/// Returns [`SkillError`] when rendering fails.
pub fn materialize_snapshot_entry(
    entry: &SkillSnapshotEntry,
) -> Result<MaterializedSkill, SkillError> {
    let skill_md = render_skill_md(&ParsedSkill {
        name: entry.name.clone(),
        description: entry.description.clone(),
        body: entry.body.clone(),
    })?;
    Ok(MaterializedSkill {
        name: entry.name.clone(),
        skill_md,
    })
}

/// Selects the skills for one task from the run's creation-time snapshot:
/// `None` mounts every snapshotted skill, `Some([])` mounts none, and
/// `Some(names)` mounts exactly those (fail closed when a name is absent).
///
/// # Errors
///
/// Returns [`SkillError::NotInSnapshot`] listing every requested name
/// missing from the snapshot.
pub fn select_task_skills(
    requested: Option<&[String]>,
    snapshot: &[SkillSnapshotEntry],
) -> Result<Vec<SkillSnapshotEntry>, SkillError> {
    let Some(names) = requested else {
        return Ok(snapshot.to_vec());
    };
    let mut selected = Vec::with_capacity(names.len());
    let mut missing = Vec::new();
    for name in names {
        if let Some(entry) = snapshot.iter().find(|e| &e.name == name) {
            selected.push(entry.clone());
        } else {
            missing.push(name.as_str());
        }
    }
    if missing.is_empty() {
        Ok(selected)
    } else {
        Err(SkillError::NotInSnapshot(missing.join(", ")))
    }
}

/// Skill coverage a workflow needs captured at run creation: `all` when
/// any `omp_yolo` task omits `skills` (mount-everything semantics),
/// otherwise the union of explicitly referenced names.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct SnapshotRequirements {
    pub all: bool,
    pub names: std::collections::BTreeSet<String>,
}

/// Computes the [`SnapshotRequirements`] of a parsed workflow.
#[must_use]
pub fn snapshot_requirements(workflow: &factory_dsl::WorkflowDef) -> SnapshotRequirements {
    let mut req = SnapshotRequirements::default();
    for state in workflow.states.values() {
        if let factory_dsl::StateDef::Task(task) = state
            && let factory_dsl::TaskAction::OmpYolo(factory_dsl::OmpYoloAction { skills, .. }) =
                &task.action
        {
            match skills {
                None => req.all = true,
                Some(names) => req.names.extend(names.iter().cloned()),
            }
        }
    }
    req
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
    // The first closing delimiter wins; an unterminated one at the end of
    // the input only closes the frontmatter of a document without a body,
    // otherwise it is a horizontal rule that belongs to the body.
    let (fm_yaml, body) = rest
        .split_once("\n---\n")
        .or_else(|| rest.strip_suffix("\n---").map(|fm| (fm, "")))
        .ok_or(SkillError::MissingFrontmatter)?;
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

    fn entry(name: &str) -> SkillSnapshotEntry {
        SkillSnapshotEntry {
            skill_id: SkillId::new(),
            blob_id: Uuid::new_v4(),
            name: name.to_owned(),
            description: "demo".to_owned(),
            body: format!("# {name}\n"),
        }
    }

    #[test]
    fn select_task_skills_none_all_explicit_and_missing() {
        let snapshot = vec![entry("alpha"), entry("beta")];
        assert_eq!(select_task_skills(None, &snapshot).unwrap().len(), 2);
        assert!(matches!(
            select_task_skills(Some(&[]), &snapshot).unwrap().as_slice(),
            []
        ));
        let picked = select_task_skills(Some(&["beta".to_owned()]), &snapshot).unwrap();
        assert_eq!(picked[0].name, "beta");
        let err = select_task_skills(
            Some(&["beta".to_owned(), "nope".to_owned(), "gone".to_owned()]),
            &snapshot,
        )
        .unwrap_err();
        assert_eq!(err, SkillError::NotInSnapshot("nope, gone".to_owned()));
    }

    #[test]
    fn materialized_skill_renders_canonical_md_and_ref_hashes_it() {
        let materialized = materialize_snapshot_entry(&entry("alpha")).unwrap();
        assert!(materialized.skill_md.contains("name: alpha"));
        assert!(materialized.skill_md.contains("# alpha"));
        let audit = ResolvedSkillRef::from(&materialized);
        assert_eq!(audit.name, "alpha");
        assert_eq!(
            audit.sha256,
            crate::ids::Sha256Hex::digest_bytes(materialized.skill_md.as_bytes())
        );
    }

    #[test]
    fn snapshot_requirements_distinguish_omitted_and_explicit() {
        let yaml = "version: \"1\"\nname: wf\ndefault_max_output_bytes: 1024\nstart_at: A\nstates:\n  A:\n    type: task\n    action: { kind: omp_yolo, model: \"anthropic/claude-sonnet-4-5\", prompt: \"a\", skills: [\"alpha\"] }\n    next: B\n  B:\n    type: task\n    action: { kind: omp_yolo, model: \"anthropic/claude-sonnet-4-5\", prompt: \"b\" }\n    end: true\n";
        let def = factory_dsl::parse_and_validate(yaml).unwrap();
        let req = snapshot_requirements(&def);
        assert!(req.all);
        assert_eq!(req.names, ["alpha".to_owned()].into_iter().collect());

        let yaml_explicit = yaml.replace(", prompt: \"b\" }", ", prompt: \"b\", skills: [] }");
        let def = factory_dsl::parse_and_validate(&yaml_explicit).unwrap();
        let req = snapshot_requirements(&def);
        assert!(!req.all);
        assert_eq!(req.names.len(), 1);
    }

    #[test]
    fn parses_valid_document() {
        let parsed = parse_skill_markdown(DOC).unwrap();
        assert_eq!(parsed.name, "my-skill");
        assert_eq!(parsed.description, "Does things");
        assert_eq!(parsed.body, "# Hello\n\nBody text.\n");
    }

    #[test]
    fn final_newline_after_closing_rule_is_optional() {
        for doc in ["---\nname: x\n---\n# Hello\n\n---\n", "---\nname: x\n---\n"] {
            let with_newline = parse_skill_markdown(doc).unwrap();
            let without_newline = parse_skill_markdown(doc.trim_end()).unwrap();
            assert_eq!(
                render_skill_md(&without_newline).unwrap(),
                render_skill_md(&with_newline).unwrap()
            );
        }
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
