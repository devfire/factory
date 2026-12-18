use crate::error::DomainError;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fmt;
use std::path::{Component, Path, PathBuf};
use uuid::Uuid;

macro_rules! uuid_newtype {
    ($name:ident) => {
        #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
        pub struct $name(Uuid);

        impl $name {
            // Intentionally no `Default`: fabricating a random primary key silently via
            // `..Default::default()` or `#[derive(Default)]` is a bug.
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

        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                write!(f, "{}", self.0)
            }
        }
    };
}

uuid_newtype!(RunId);
uuid_newtype!(TaskId);
uuid_newtype!(AttemptId);
uuid_newtype!(ApprovalId);
uuid_newtype!(RevisionId);
uuid_newtype!(ArtifactId);
uuid_newtype!(WorkflowId);

/// Monotonically increasing lease fencing token.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct LeaseEpoch(i64);

impl LeaseEpoch {
    pub const ZERO: Self = Self(0);

    #[must_use]
    pub const fn from_i64(val: i64) -> Self {
        Self(val)
    }

    #[must_use]
    pub const fn as_i64(&self) -> i64 {
        self.0
    }

    #[must_use]
    pub const fn next(self) -> Self {
        Self(self.0.saturating_add(1))
    }
}

impl fmt::Display for LeaseEpoch {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

/// Validated workflow state name (`[a-zA-Z0-9_-]`, 1..=64 chars).
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(try_from = "String")]
pub struct StateName(String);

impl StateName {
    pub const MAX_LEN: usize = 64;

    /// # Errors
    ///
    /// Returns `DomainError::EmptyIdentifier`, `DomainError::IdentifierTooLong`,
    /// or `DomainError::InvalidIdentifierChar` when `raw` is empty, longer than
    /// 64 chars, or contains a character outside `[a-zA-Z0-9_-]`.
    pub fn parse(raw: &str) -> Result<Self, DomainError> {
        validate_ident("StateName", raw, Self::MAX_LEN)?;
        Ok(Self(raw.to_owned()))
    }

    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl TryFrom<String> for StateName {
    type Error = DomainError;

    fn try_from(raw: String) -> Result<Self, Self::Error> {
        Self::parse(&raw)
    }
}

impl fmt::Display for StateName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Validated worker identifier (`[a-zA-Z0-9_.-]`, 1..=128 chars).
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(try_from = "String")]
pub struct WorkerId(String);

impl WorkerId {
    pub const MAX_LEN: usize = 128;

    /// # Errors
    ///
    /// Returns `DomainError::EmptyIdentifier`, `DomainError::IdentifierTooLong`,
    /// or `DomainError::InvalidIdentifierChar` when `raw` is empty, longer than
    /// 128 chars, or contains a character outside `[a-zA-Z0-9_.-]`.
    pub fn parse(raw: &str) -> Result<Self, DomainError> {
        if raw.is_empty() {
            return Err(DomainError::EmptyIdentifier { kind: "WorkerId" });
        }
        if raw.len() > Self::MAX_LEN {
            return Err(DomainError::IdentifierTooLong {
                kind: "WorkerId",
                max: Self::MAX_LEN,
            });
        }
        for ch in raw.chars() {
            if !(ch.is_ascii_alphanumeric() || ch == '_' || ch == '-' || ch == '.') {
                return Err(DomainError::InvalidIdentifierChar {
                    kind: "WorkerId",
                    ch,
                });
            }
        }
        Ok(Self(raw.to_owned()))
    }

    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl TryFrom<String> for WorkerId {
    type Error = DomainError;

    fn try_from(raw: String) -> Result<Self, Self::Error> {
        Self::parse(&raw)
    }
}

impl fmt::Display for WorkerId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Validated client-supplied idempotency key (1..=128 printable ASCII chars).
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(try_from = "String")]
pub struct IdempotencyKey(String);

impl IdempotencyKey {
    pub const MAX_LEN: usize = 128;

    /// # Errors
    ///
    /// Returns `DomainError::EmptyIdentifier`, `DomainError::IdentifierTooLong`,
    /// or `DomainError::InvalidIdentifierChar` when `raw` is empty, longer than
    /// 128 chars, or contains a non-printable-ASCII character.
    pub fn parse(raw: &str) -> Result<Self, DomainError> {
        if raw.is_empty() {
            return Err(DomainError::EmptyIdentifier {
                kind: "IdempotencyKey",
            });
        }
        if raw.len() > Self::MAX_LEN {
            return Err(DomainError::IdentifierTooLong {
                kind: "IdempotencyKey",
                max: Self::MAX_LEN,
            });
        }
        for ch in raw.chars() {
            if !ch.is_ascii_graphic() {
                return Err(DomainError::InvalidIdentifierChar {
                    kind: "IdempotencyKey",
                    ch,
                });
            }
        }
        Ok(Self(raw.to_owned()))
    }

    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl TryFrom<String> for IdempotencyKey {
    type Error = DomainError;

    fn try_from(raw: String) -> Result<Self, Self::Error> {
        Self::parse(&raw)
    }
}

impl fmt::Display for IdempotencyKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Deterministic external execution handle persisted before launching a harness.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(try_from = "String")]
pub struct ExternalExecutionId(String);

impl ExternalExecutionId {
    pub const MAX_LEN: usize = 128;

    #[must_use]
    pub fn for_attempt(run_id: RunId, task_id: TaskId, attempt_number: u32) -> Self {
        Self(format!("factory-{run_id}-{task_id}-a{attempt_number}"))
    }

    /// Fresh, process-unique execution handle for a single attempt.
    ///
    /// Used because `attempt_number` is assigned by the store inside
    /// `record_attempt_started` (after the ID must already exist for the
    /// harness request), so a deterministic `for_attempt` value derived
    /// from `visit_index` collides across retries/reclaims.
    #[must_use]
    pub fn fresh() -> Self {
        Self(format!("factory-exec-{}", Uuid::new_v4()))
    }

    /// # Errors
    ///
    /// Returns `DomainError::EmptyIdentifier`, `DomainError::IdentifierTooLong`,
    /// or `DomainError::InvalidIdentifierChar` when `raw` is empty, longer than
    /// 128 chars, or contains a character outside `[a-zA-Z0-9_-]`.
    pub fn parse(raw: &str) -> Result<Self, DomainError> {
        validate_ident("ExternalExecutionId", raw, Self::MAX_LEN)?;
        Ok(Self(raw.to_owned()))
    }

    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl TryFrom<String> for ExternalExecutionId {
    type Error = DomainError;

    fn try_from(raw: String) -> Result<Self, Self::Error> {
        Self::parse(&raw)
    }
}

impl fmt::Display for ExternalExecutionId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Lowercase 64-character hex SHA-256 digest.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(try_from = "String")]
pub struct Sha256Hex(String);

impl Sha256Hex {
    #[must_use]
    pub fn digest_bytes(bytes: &[u8]) -> Self {
        let hash = Sha256::digest(bytes);
        Self(hex::encode(hash))
    }

    /// # Errors
    ///
    /// Returns `DomainError::InvalidSha256` when `raw` is not exactly 64
    /// lowercase hexadecimal characters.
    pub fn parse(raw: &str) -> Result<Self, DomainError> {
        if raw.len() != 64 || !raw.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
            return Err(DomainError::InvalidSha256);
        }
        Ok(Self(raw.to_owned()))
    }

    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl TryFrom<String> for Sha256Hex {
    type Error = DomainError;

    fn try_from(raw: String) -> Result<Self, Self::Error> {
        Self::parse(&raw)
    }
}

impl fmt::Display for Sha256Hex {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Validated relative artifact path containing only `Component::Normal` segments.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(try_from = "String")]
pub struct RelativeArtifactPath(PathBuf);

impl RelativeArtifactPath {
    /// # Errors
    ///
    /// Returns `DomainError::InvalidArtifactPath` when `raw` is empty, contains
    /// a NUL byte, has no normal path segment, or contains an absolute, `.` or
    /// `..` component.
    pub fn parse(raw: &str) -> Result<Self, DomainError> {
        // Mirror the DSL validator (validate.rs) exactly: length cap,
        // backslash, duplicate '/', and interior '.' segments.
        if raw.is_empty()
            || raw.len() > 256
            || raw.contains('\\')
            || raw.contains('\0')
            || raw.split('/').any(|seg| seg.is_empty() || seg == ".")
        {
            return Err(DomainError::InvalidArtifactPath {
                path: raw.to_owned(),
            });
        }
        let path = Path::new(raw);
        let mut count = 0usize;
        for comp in path.components() {
            match comp {
                Component::Normal(_) => {
                    count = count.saturating_add(1);
                }
                Component::Prefix(_)
                | Component::RootDir
                | Component::CurDir
                | Component::ParentDir => {
                    return Err(DomainError::InvalidArtifactPath {
                        path: raw.to_owned(),
                    });
                }
            }
        }
        if count == 0 {
            return Err(DomainError::InvalidArtifactPath {
                path: raw.to_owned(),
            });
        }
        Ok(Self(path.to_path_buf()))
    }

    #[must_use]
    pub fn as_path(&self) -> &Path {
        &self.0
    }

    #[must_use]
    pub fn as_str(&self) -> String {
        self.0.to_string_lossy().into_owned()
    }
}

impl TryFrom<String> for RelativeArtifactPath {
    type Error = DomainError;

    fn try_from(raw: String) -> Result<Self, Self::Error> {
        Self::parse(&raw)
    }
}

fn validate_ident(kind: &'static str, raw: &str, max: usize) -> Result<(), DomainError> {
    if raw.is_empty() {
        return Err(DomainError::EmptyIdentifier { kind });
    }
    if raw.len() > max {
        return Err(DomainError::IdentifierTooLong { kind, max });
    }
    for ch in raw.chars() {
        if !(ch.is_ascii_alphanumeric() || ch == '_' || ch == '-') {
            return Err(DomainError::InvalidIdentifierChar { kind, ch });
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn relative_artifact_path_rejects_traversal_and_absolute() {
        assert!(RelativeArtifactPath::parse("../etc/passwd").is_err());
        assert!(RelativeArtifactPath::parse("/etc/passwd").is_err());
        assert!(RelativeArtifactPath::parse("./plan.md").is_err());
        assert!(RelativeArtifactPath::parse("a/../b").is_err());
        assert!(RelativeArtifactPath::parse("").is_err());
        assert!(RelativeArtifactPath::parse("a//b").is_err());
        assert!(RelativeArtifactPath::parse("a\\b").is_err());
        assert!(RelativeArtifactPath::parse(&"a".repeat(257)).is_err());

        let valid = RelativeArtifactPath::parse("plan.md").unwrap();
        assert_eq!(valid.as_path(), Path::new("plan.md"));
        let nested = RelativeArtifactPath::parse("reports/plan.md").unwrap();
        assert_eq!(nested.as_path(), Path::new("reports/plan.md"));
    }

    #[test]
    fn fresh_execution_ids_are_unique_and_valid() {
        let a = ExternalExecutionId::fresh();
        let b = ExternalExecutionId::fresh();
        assert_ne!(a, b);
        assert_eq!(ExternalExecutionId::parse(a.as_str()).unwrap(), a);
    }

    #[test]
    fn sha256_roundtrips() {
        let digest = Sha256Hex::digest_bytes(b"hello factory");
        assert_eq!(digest.as_str().len(), 64);
        assert_eq!(Sha256Hex::parse(digest.as_str()).unwrap(), digest);
        assert!(Sha256Hex::parse("not-a-hash").is_err());
    }

    #[test]
    fn validated_newtypes_serde_roundtrip() {
        let state = StateName::parse("plan_review-1").unwrap();
        let worker = WorkerId::parse("worker-1.prod").unwrap();
        let key = IdempotencyKey::parse("req:123/abc").unwrap();
        let ext = ExternalExecutionId::parse("factory-exec_1").unwrap();
        let sha = Sha256Hex::digest_bytes(b"factory");
        let path = RelativeArtifactPath::parse("reports/plan.md").unwrap();

        assert_eq!(
            serde_json::from_str::<StateName>(&serde_json::to_string(&state).unwrap()).unwrap(),
            state
        );
        assert_eq!(
            serde_json::from_str::<WorkerId>(&serde_json::to_string(&worker).unwrap()).unwrap(),
            worker
        );
        assert_eq!(
            serde_json::from_str::<IdempotencyKey>(&serde_json::to_string(&key).unwrap()).unwrap(),
            key
        );
        assert_eq!(
            serde_json::from_str::<ExternalExecutionId>(&serde_json::to_string(&ext).unwrap())
                .unwrap(),
            ext
        );
        assert_eq!(
            serde_json::from_str::<Sha256Hex>(&serde_json::to_string(&sha).unwrap()).unwrap(),
            sha
        );
        assert_eq!(
            serde_json::from_str::<RelativeArtifactPath>(&serde_json::to_string(&path).unwrap())
                .unwrap(),
            path
        );
    }

    #[test]
    fn validated_newtypes_serde_rejects_invalid_values() {
        let over_64 = serde_json::to_string(&"a".repeat(65)).unwrap();
        let over_128 = serde_json::to_string(&"a".repeat(129)).unwrap();

        for bad in [r#""""#, r#""bad name""#, &over_64] {
            assert!(serde_json::from_str::<StateName>(bad).is_err(), "{bad}");
        }
        for bad in [r#""""#, r#""bad/worker""#, &over_128] {
            assert!(serde_json::from_str::<WorkerId>(bad).is_err(), "{bad}");
        }
        for bad in [r#""""#, r#""has space""#, &over_128] {
            assert!(
                serde_json::from_str::<IdempotencyKey>(bad).is_err(),
                "{bad}"
            );
        }
        for bad in [r#""""#, r#""bad.exec""#, &over_128] {
            assert!(
                serde_json::from_str::<ExternalExecutionId>(bad).is_err(),
                "{bad}"
            );
        }
        let upper_sha = serde_json::to_string(&"A".repeat(64)).unwrap();
        for bad in [r#""""#, r#""not-a-hash""#, &upper_sha] {
            assert!(serde_json::from_str::<Sha256Hex>(bad).is_err(), "{bad}");
        }
        for bad in [
            r#""""#,
            r#""../etc/passwd""#,
            r#""/etc/passwd""#,
            r#""./plan.md""#,
            r#""a\u0000b""#,
        ] {
            assert!(
                serde_json::from_str::<RelativeArtifactPath>(bad).is_err(),
                "{bad}"
            );
        }
    }
}
