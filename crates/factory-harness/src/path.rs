use factory_core::error::DomainError;
use factory_core::ids::RelativeArtifactPath;
use std::fs::File;
use std::io::Read;
use std::path::{Path, PathBuf};

/// Reads an artifact file from `base_dir` safely:
/// 1. Validates `rel` contains only `Component::Normal` (enforced by `RelativeArtifactPath`).
/// 2. Canonicalizes both `base_dir` and the target path to block symlink escapes.
/// 3. Reads at most `max_bytes + 1` bytes and rejects oversize files instead of truncating.
///
/// # Errors
///
/// Returns `DomainError::InvalidArtifactPath` if `base_dir` or the target
/// cannot be canonicalized, the canonical target escapes `base_dir`, or the
/// file cannot be opened or read. Returns `DomainError::ArtifactTooLarge`
/// if the file contains more than `max_bytes` bytes.
pub fn read_bounded_artifact(
    base_dir: &Path,
    rel: &RelativeArtifactPath,
    max_bytes: usize,
) -> Result<Vec<u8>, DomainError> {
    let canonical_base =
        std::fs::canonicalize(base_dir).map_err(|_| DomainError::InvalidArtifactPath {
            path: rel.as_str(),
        })?;
    let joined = canonical_base.join(rel.as_path());
    let canonical_target =
        std::fs::canonicalize(&joined).map_err(|_| DomainError::InvalidArtifactPath {
            path: rel.as_str(),
        })?;
    if !canonical_target.starts_with(&canonical_base) {
        return Err(DomainError::InvalidArtifactPath {
            path: rel.as_str(),
        });
    }

    let file = File::open(&canonical_target).map_err(|_| DomainError::InvalidArtifactPath {
        path: rel.as_str(),
    })?;
    let cap = u64::try_from(max_bytes.saturating_add(1)).unwrap_or(u64::MAX);
    let mut buf = Vec::new();
    file.take(cap)
        .read_to_end(&mut buf)
        .map_err(|_| DomainError::InvalidArtifactPath {
            path: rel.as_str(),
        })?;

    if buf.len() > max_bytes {
        return Err(DomainError::ArtifactTooLarge {
            path: rel.as_str(),
            max_bytes,
        });
    }
    Ok(buf)
}

/// Safely writes an input file inside `base_dir`, creating parent directories inside `base_dir`.
///
/// # Errors
///
/// Returns `DomainError::InvalidArtifactPath` if the parent directories
/// inside `base_dir` cannot be created or the file cannot be written.
pub fn write_input_file(
    base_dir: &Path,
    rel: &RelativeArtifactPath,
    body: &[u8],
) -> Result<PathBuf, DomainError> {
    let target = base_dir.join(rel.as_path());
    if let Some(parent) = target.parent() {
        std::fs::create_dir_all(parent).map_err(|_| DomainError::InvalidArtifactPath {
            path: rel.as_str(),
        })?;
    }
    std::fs::write(&target, body).map_err(|_| DomainError::InvalidArtifactPath {
        path: rel.as_str(),
    })?;
    Ok(target)
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn read_bounded_artifact_enforces_size_cap_and_symlink_containment() {
        let dir = tempdir().unwrap();
        let outside = tempdir().unwrap();
        let secret = outside.path().join("secret.txt");
        std::fs::write(&secret, b"top-secret").unwrap();

        // Symlink inside base pointing outside must be rejected.
        let link = dir.path().join("escape.txt");
        std::os::unix::fs::symlink(&secret, &link).unwrap();
        let rel_link = RelativeArtifactPath::parse("escape.txt").unwrap();
        assert!(read_bounded_artifact(dir.path(), &rel_link, 1024).is_err());

        // File one byte over cap must be rejected (not silently truncated).
        let big = dir.path().join("big.md");
        std::fs::write(&big, vec![b'a'; 11]).unwrap();
        let rel_big = RelativeArtifactPath::parse("big.md").unwrap();
        assert!(matches!(
            read_bounded_artifact(dir.path(), &rel_big, 10),
            Err(DomainError::ArtifactTooLarge { .. })
        ));

        // File at exact cap succeeds.
        let ok = dir.path().join("ok.md");
        std::fs::write(&ok, vec![b'b'; 10]).unwrap();
        let rel_ok = RelativeArtifactPath::parse("ok.md").unwrap();
        assert_eq!(read_bounded_artifact(dir.path(), &rel_ok, 10).unwrap().len(), 10);
    }
}
