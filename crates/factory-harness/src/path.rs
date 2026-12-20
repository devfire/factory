use factory_core::error::DomainError;
use factory_core::ids::RelativeArtifactPath;
use nix::fcntl::OFlag;
use std::io::Read;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use tokio::io::{AsyncRead, AsyncReadExt};

#[derive(Debug)]
pub(crate) enum BoundedReadError {
    Io(std::io::Error),
    TooLarge,
}

/// Reads an existing regular file with `O_NONBLOCK | O_NOFOLLOW` and a strict
/// `max_bytes` cap (`MAX + 1` read, rejecting oversize files instead of truncating).
pub(crate) fn read_bounded_file(
    path: &Path,
    max_bytes: usize,
) -> Result<Vec<u8>, BoundedReadError> {
    let file = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags((OFlag::O_NONBLOCK | OFlag::O_NOFOLLOW).bits())
        .open(path)
        .map_err(BoundedReadError::Io)?;
    if !file.metadata().map_err(BoundedReadError::Io)?.is_file() {
        return Err(BoundedReadError::Io(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "not a regular file",
        )));
    }
    let cap = u64::try_from(max_bytes.saturating_add(1)).unwrap_or(u64::MAX);
    let mut buf = Vec::new();
    file.take(cap)
        .read_to_end(&mut buf)
        .map_err(BoundedReadError::Io)?;
    if buf.len() > max_bytes {
        return Err(BoundedReadError::TooLarge);
    }
    Ok(buf)
}

/// Reads an async stream up to `max_bytes`, rejecting oversize streams instead of truncating.
pub(crate) async fn read_bounded_async<R: AsyncRead + Unpin>(
    reader: R,
    max_bytes: usize,
) -> Result<Vec<u8>, BoundedReadError> {
    let cap = u64::try_from(max_bytes.saturating_add(1)).unwrap_or(u64::MAX);
    let mut buf = Vec::new();
    reader
        .take(cap)
        .read_to_end(&mut buf)
        .await
        .map_err(BoundedReadError::Io)?;
    if buf.len() > max_bytes {
        return Err(BoundedReadError::TooLarge);
    }
    Ok(buf)
}

/// Reads an artifact file from `base_dir` safely:
/// 1. Validates `rel` contains only `Component::Normal` (enforced by `RelativeArtifactPath`).
/// 2. Canonicalizes both `base_dir` and the target path to block symlink escapes.
/// 3. Opens with `O_NONBLOCK | O_NOFOLLOW` and verifies via fstat that the
///    target is a regular file (a sandbox can plant a FIFO at the artifact
///    path; a blocking open would stall the caller thread indefinitely).
/// 4. Reads at most `max_bytes + 1` bytes and rejects oversize files instead of truncating.
///
/// # Errors
///
/// Returns `DomainError::InvalidArtifactPath` if `base_dir` or the target
/// cannot be canonicalized, the canonical target escapes `base_dir`, the
/// target is not a regular file, or it cannot be opened or read. Returns
/// `DomainError::ArtifactTooLarge` if the file contains more than `max_bytes` bytes.
pub fn read_bounded_artifact(
    base_dir: &Path,
    rel: &RelativeArtifactPath,
    max_bytes: usize,
) -> Result<Vec<u8>, DomainError> {
    let invalid = || DomainError::InvalidArtifactPath { path: rel.as_str() };
    let canonical_base = std::fs::canonicalize(base_dir).map_err(|_| invalid())?;
    let joined = canonical_base.join(rel.as_path());
    let canonical_target = std::fs::canonicalize(&joined).map_err(|_| invalid())?;
    if !canonical_target.starts_with(&canonical_base) {
        return Err(invalid());
    }
    read_bounded_file(&canonical_target, max_bytes).map_err(|err| match err {
        BoundedReadError::Io(_) => invalid(),
        BoundedReadError::TooLarge => DomainError::ArtifactTooLarge {
            path: rel.as_str(),
            max_bytes,
        },
    })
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
        std::fs::create_dir_all(parent)
            .map_err(|_| DomainError::InvalidArtifactPath { path: rel.as_str() })?;
    }
    std::fs::write(&target, body)
        .map_err(|_| DomainError::InvalidArtifactPath { path: rel.as_str() })?;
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
        assert_eq!(
            read_bounded_artifact(dir.path(), &rel_ok, 10)
                .unwrap()
                .len(),
            10
        );
    }

    #[test]
    fn read_bounded_artifact_rejects_fifo_without_blocking() {
        let dir = tempdir().unwrap();
        let fifo = dir.path().join("plan.md");
        nix::unistd::mkfifo(&fifo, nix::sys::stat::Mode::S_IRWXU).unwrap();
        let rel = RelativeArtifactPath::parse("plan.md").unwrap();
        assert!(matches!(
            read_bounded_artifact(dir.path(), &rel, 1024),
            Err(DomainError::InvalidArtifactPath { .. })
        ));
    }
}
