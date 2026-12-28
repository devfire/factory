use factory_core::error::DomainError;
use factory_core::ids::RelativeArtifactPath;
use nix::errno::Errno;
use nix::fcntl::{OFlag, openat};
use nix::sys::stat::Mode;
use std::collections::VecDeque;
use std::fs::File;
use std::io::{Read, Write};
use std::os::fd::OwnedFd;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Component, Path, PathBuf};
use tokio::io::{AsyncRead, AsyncReadExt};

#[derive(Debug)]
pub(crate) enum BoundedReadError {
    /// The target exists but is not a regular file (e.g. a planted FIFO):
    /// a containment rejection, not an I/O failure.
    NotRegularFile,
    Io(String),
    TooLarge,
}

/// Output of draining a stream into a fixed-capacity trailing ring buffer.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct TailReadOutput {
    pub(crate) bytes: Vec<u8>,
    pub(crate) total_bytes: u64,
    pub(crate) truncated: bool,
}

/// Fixed-capacity ring buffer that retains the trailing `max_bytes` plus `holdback` of a byte stream.
/// The extra `holdback` bytes let redaction after eviction still match a secret that the
/// eviction boundary split in two; callers re-truncate to `max_bytes` after redacting.
pub(crate) struct TailBuffer {
    max_bytes: usize,
    buf: VecDeque<u8>,
    total_bytes: u64,
}

impl TailBuffer {
    pub(crate) fn new(max_bytes: usize, holdback: usize) -> Self {
        Self {
            max_bytes: max_bytes.saturating_add(holdback),
            buf: VecDeque::new(),
            total_bytes: 0,
        }
    }

    pub(crate) fn push(&mut self, chunk: &[u8]) {
        self.total_bytes = self
            .total_bytes
            .saturating_add(u64::try_from(chunk.len()).unwrap_or(u64::MAX));
        if self.max_bytes == 0 || chunk.is_empty() {
            return;
        }
        if chunk.len() >= self.max_bytes {
            self.buf.clear();
            let start = chunk.len().saturating_sub(self.max_bytes);
            if let Some(tail) = chunk.get(start..) {
                self.buf.extend(tail);
            }
            return;
        }
        let overflow = self
            .buf
            .len()
            .saturating_add(chunk.len())
            .saturating_sub(self.max_bytes);
        if overflow > 0 {
            drop(self.buf.drain(..overflow));
        }
        self.buf.extend(chunk);
    }

    pub(crate) fn into_output(mut self) -> TailReadOutput {
        let truncated = self.total_bytes > u64::try_from(self.max_bytes).unwrap_or(u64::MAX);
        if truncated {
            // Avoid starting the retained tail in the middle of a multi-byte UTF-8 sequence.
            while self.buf.front().is_some_and(|&b| (b & 0xC0) == 0x80) {
                self.buf.pop_front();
            }
        }
        TailReadOutput {
            bytes: Vec::from(self.buf),
            total_bytes: self.total_bytes,
            truncated,
        }
    }
}

/// Drains an async stream to EOF, retaining at most the trailing `max_bytes`
/// plus `holdback` in memory and passing every raw chunk to `on_chunk` before eviction.
pub(crate) async fn read_tail_async<R, F>(
    mut reader: R,
    max_bytes: usize,
    holdback: usize,
    mut on_chunk: F,
) -> Result<TailReadOutput, std::io::Error>
where
    R: AsyncRead + Unpin,
    F: FnMut(&[u8]),
{
    let mut tail = TailBuffer::new(max_bytes, holdback);
    let mut chunk = vec![0_u8; 16 * 1024];
    loop {
        let n = reader.read(&mut chunk).await?;
        if n == 0 {
            break;
        }
        if let Some(slice) = chunk.get(..n) {
            on_chunk(slice);
            tail.push(slice);
        }
    }
    Ok(tail.into_output())
}

/// Reads an already-open file with a strict `max_bytes` cap (`MAX + 1`
/// read, rejecting oversize files instead of truncating).
fn read_bounded_from_file(file: File, max_bytes: usize) -> Result<Vec<u8>, BoundedReadError> {
    if !file
        .metadata()
        .map_err(|e| BoundedReadError::Io(e.to_string()))?
        .is_file()
    {
        return Err(BoundedReadError::NotRegularFile);
    }
    let cap = u64::try_from(max_bytes.saturating_add(1)).unwrap_or(u64::MAX);
    let mut buf = Vec::new();
    file.take(cap)
        .read_to_end(&mut buf)
        .map_err(|e| BoundedReadError::Io(e.to_string()))?;
    if buf.len() > max_bytes {
        return Err(BoundedReadError::TooLarge);
    }
    Ok(buf)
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
        .map_err(|e| BoundedReadError::Io(e.to_string()))?;
    read_bounded_from_file(file, max_bytes)
}

fn invalid_err(rel: &RelativeArtifactPath) -> DomainError {
    DomainError::InvalidArtifactPath { path: rel.as_str() }
}

fn missing_err(rel: &RelativeArtifactPath) -> DomainError {
    DomainError::ArtifactMissing { path: rel.as_str() }
}

fn io_err(rel: &RelativeArtifactPath, reason: String) -> DomainError {
    DomainError::ArtifactIo {
        path: rel.as_str(),
        reason,
    }
}

/// Maps an `openat`/`mkdirat` errno to the domain error it actually is:
/// `ENOENT` while reading means the step never wrote the artifact, `ELOOP`
/// (symlink) or `ENOTDIR` (a traversal component is not a directory) are
/// path/containment rejections, and anything else (permissions, disk
/// full, …) is an I/O failure. Reporting all of them as a path escape
/// sent operators hunting for a path bug that did not exist.
fn errno_err(rel: &RelativeArtifactPath, errno: Errno, create: bool) -> DomainError {
    if errno == Errno::ENOENT && !create {
        missing_err(rel)
    } else if errno == Errno::ELOOP || errno == Errno::ENOTDIR {
        invalid_err(rel)
    } else {
        io_err(rel, errno.desc().to_owned())
    }
}

/// Normal components of a relative artifact path, or `None` if any component
/// is not a plain name (defence in depth: `RelativeArtifactPath` already
/// guarantees this, but the containment traversal below must not depend on
/// that guarantee alone).
fn normal_components(rel: &RelativeArtifactPath) -> Option<Vec<std::ffi::OsString>> {
    let mut components = Vec::new();
    for component in rel.as_path().components() {
        match component {
            Component::Normal(name) => components.push(name.to_os_string()),
            Component::CurDir
            | Component::ParentDir
            | Component::RootDir
            | Component::Prefix(_) => {
                return None;
            }
        }
    }
    if components.is_empty() {
        return None;
    }
    Some(components)
}

/// Opens `base_dir` as a directory fd. `base_dir` is a trusted, caller-owned
/// scratch directory; canonicalizing it first only pins the starting point —
/// every component *beneath* it is then traversed with
/// `O_DIRECTORY | O_NOFOLLOW`, so a symlink planted at any depth (by a
/// sandbox) cannot redirect the open outside `base_dir` between check and
/// use (no canonicalize-then-open TOCTOU).
fn open_base_dir(base_dir: &Path) -> Result<OwnedFd, DomainError> {
    let canonical =
        std::fs::canonicalize(base_dir).map_err(|_| DomainError::InvalidArtifactPath {
            path: String::new(),
        })?;
    openat(
        nix::fcntl::AT_FDCWD,
        &canonical,
        OFlag::O_DIRECTORY | OFlag::O_CLOEXEC,
        Mode::empty(),
    )
    .map_err(|_| DomainError::InvalidArtifactPath {
        path: String::new(),
    })
}

/// Opens the parent directory of `components` beneath `base_dir`, one
/// component at a time with `O_DIRECTORY | O_NOFOLLOW`. Returns the final
/// directory fd plus nothing else; the caller opens the last component
/// relative to it. With `create`, missing directories are created with
/// `mkdirat` (mode `0o755`) instead of failing.
fn open_parent_dir(
    base_dir: &Path,
    components: &[std::ffi::OsString],
    create: bool,
    rel: &RelativeArtifactPath,
) -> Result<OwnedFd, DomainError> {
    let mut dir = open_base_dir(base_dir).map_err(|_| invalid_err(rel))?;
    // All components except the last are directories.
    for component in components.iter().take(components.len().saturating_sub(1)) {
        let component = component.as_os_str();
        match openat(
            &dir,
            component,
            OFlag::O_DIRECTORY | OFlag::O_NOFOLLOW | OFlag::O_CLOEXEC,
            Mode::empty(),
        ) {
            Ok(next) => dir = next,
            Err(e) if create && e == Errno::ENOENT => {
                nix::sys::stat::mkdirat(&dir, component, Mode::from_bits_truncate(0o755))
                    .map_err(|e| errno_err(rel, e, true))?;
                dir = openat(
                    &dir,
                    component,
                    OFlag::O_DIRECTORY | OFlag::O_NOFOLLOW | OFlag::O_CLOEXEC,
                    Mode::empty(),
                )
                .map_err(|e| errno_err(rel, e, true))?;
            }
            Err(e) => return Err(errno_err(rel, e, create)),
        }
    }
    Ok(dir)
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
        .map_err(|e| BoundedReadError::Io(e.to_string()))?;
    if buf.len() > max_bytes {
        return Err(BoundedReadError::TooLarge);
    }
    Ok(buf)
}

/// Reads an artifact file from `base_dir` safely:
/// 1. Validates `rel` contains only `Component::Normal` (enforced by `RelativeArtifactPath`).
/// 2. Traverses from a `base_dir` directory fd with `openat` +
///    `O_DIRECTORY | O_NOFOLLOW` per component, so a symlink at any depth
///    (final or intermediate) is rejected at open time — containment is
///    enforced by the kernel, not by a canonicalize-then-open check that a
///    sandbox could race.
/// 3. Opens the final component with `O_NONBLOCK | O_NOFOLLOW` and verifies
///    via fstat that the target is a regular file (a sandbox can plant a
///    FIFO at the artifact path; a blocking open would stall the caller
///    thread indefinitely).
/// 4. Reads at most `max_bytes + 1` bytes and rejects oversize files instead of truncating.
///
/// # Errors
///
/// Returns `DomainError::ArtifactMissing` if the artifact was not written,
/// `DomainError::ArtifactIo` for other open/read failures,
/// `DomainError::InvalidArtifactPath` if `base_dir` cannot be opened, the
/// path is not a plain relative path, or a symlink/non-regular file is
/// rejected by containment. Returns `DomainError::ArtifactTooLarge` if the
/// file contains more than `max_bytes` bytes.
pub fn read_bounded_artifact(
    base_dir: &Path,
    rel: &RelativeArtifactPath,
    max_bytes: usize,
) -> Result<Vec<u8>, DomainError> {
    let components = normal_components(rel).ok_or_else(|| invalid_err(rel))?;
    let dir = open_parent_dir(base_dir, &components, false, rel)?;
    let last = components.last().ok_or_else(|| invalid_err(rel))?;
    let fd = openat(
        &dir,
        last.as_os_str(),
        OFlag::O_RDONLY | OFlag::O_NONBLOCK | OFlag::O_NOFOLLOW | OFlag::O_CLOEXEC,
        Mode::empty(),
    )
    .map_err(|e| errno_err(rel, e, false))?;
    read_bounded_from_file(File::from(fd), max_bytes).map_err(|err| match err {
        BoundedReadError::NotRegularFile => invalid_err(rel),
        BoundedReadError::Io(reason) => io_err(rel, reason),
        BoundedReadError::TooLarge => DomainError::ArtifactTooLarge {
            path: rel.as_str(),
            max_bytes,
        },
    })
}

/// Safely writes an input file inside `base_dir`, creating parent directories
/// inside `base_dir`. Parent directories are created and traversed with
/// `mkdirat` + `openat` (`O_DIRECTORY | O_NOFOLLOW`) and the final file is
/// opened with `O_NOFOLLOW`, so a symlink at any depth cannot redirect the
/// write outside `base_dir`.
///
/// # Errors
///
/// Returns `DomainError::InvalidArtifactPath` if `rel` is not a plain
/// relative path or a symlink is rejected by containment, and
/// `DomainError::ArtifactIo` if the parent directories inside `base_dir`
/// cannot be created or traversed, or the file cannot be written.
pub fn write_input_file(
    base_dir: &Path,
    rel: &RelativeArtifactPath,
    body: &[u8],
) -> Result<PathBuf, DomainError> {
    let components = normal_components(rel).ok_or_else(|| invalid_err(rel))?;
    let dir = open_parent_dir(base_dir, &components, true, rel)?;
    let last = components.last().ok_or_else(|| invalid_err(rel))?;
    let fd = openat(
        &dir,
        last.as_os_str(),
        OFlag::O_WRONLY | OFlag::O_CREAT | OFlag::O_TRUNC | OFlag::O_NOFOLLOW | OFlag::O_CLOEXEC,
        Mode::from_bits_truncate(0o644),
    )
    .map_err(|e| errno_err(rel, e, true))?;
    let mut file = File::from(fd);
    file.write_all(body)
        .map_err(|e| io_err(rel, e.to_string()))?;
    Ok(base_dir.join(rel.as_path()))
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
    fn read_bounded_artifact_rejects_intermediate_symlink_escape() {
        let dir = tempdir().unwrap();
        let outside = tempdir().unwrap();
        let secret = outside.path().join("secret.txt");
        std::fs::write(&secret, b"top-secret").unwrap();
        // Symlinked intermediate directory pointing outside the base.
        std::os::unix::fs::symlink(outside.path(), dir.path().join("sub")).unwrap();
        let rel = RelativeArtifactPath::parse("sub/secret.txt").unwrap();
        assert!(matches!(
            read_bounded_artifact(dir.path(), &rel, 1024),
            Err(DomainError::InvalidArtifactPath { .. })
        ));
        // Nested regular file still reads fine.
        let nested = dir.path().join("a/b/c.md");
        std::fs::create_dir_all(nested.parent().unwrap()).unwrap();
        std::fs::write(&nested, b"hello").unwrap();
        let rel_nested = RelativeArtifactPath::parse("a/b/c.md").unwrap();
        assert_eq!(
            read_bounded_artifact(dir.path(), &rel_nested, 1024).unwrap(),
            b"hello"
        );
    }

    #[test]
    fn write_input_file_rejects_symlink_escape_and_writes_nested() {
        let dir = tempdir().unwrap();
        let outside = tempdir().unwrap();
        let target = outside.path().join("victim.txt");
        std::fs::write(&target, b"original").unwrap();

        // Final-component symlink must not be followed/truncated.
        std::os::unix::fs::symlink(&target, dir.path().join("link.txt")).unwrap();
        let rel_link = RelativeArtifactPath::parse("link.txt").unwrap();
        assert!(write_input_file(dir.path(), &rel_link, b"pwned").is_err());
        assert_eq!(std::fs::read(&target).unwrap(), b"original");

        // Intermediate symlink directory must not be traversed.
        std::os::unix::fs::symlink(outside.path(), dir.path().join("sub")).unwrap();
        let rel_sub = RelativeArtifactPath::parse("sub/new.txt").unwrap();
        assert!(write_input_file(dir.path(), &rel_sub, b"pwned").is_err());
        assert!(!outside.path().join("new.txt").exists());

        // Nested parents are created beneath the base.
        let rel_nested = RelativeArtifactPath::parse("a/b/input.md").unwrap();
        let written = write_input_file(dir.path(), &rel_nested, b"body").unwrap();
        assert_eq!(std::fs::read(&written).unwrap(), b"body");
        // Overwriting an existing regular file still works.
        write_input_file(dir.path(), &rel_nested, b"v2").unwrap();
        assert_eq!(std::fs::read(&written).unwrap(), b"v2");
    }

    #[test]
    fn read_bounded_artifact_missing_file_is_reported_as_missing_not_a_path_escape() {
        let dir = tempdir().unwrap();
        let rel = RelativeArtifactPath::parse("plan.md").unwrap();
        assert!(matches!(
            read_bounded_artifact(dir.path(), &rel, 1024),
            Err(DomainError::ArtifactMissing { .. })
        ));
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

    #[tokio::test]
    async fn read_tail_async_drains_all_chunks_and_keeps_bounded_tail() {
        let mut seen = Vec::new();
        let out = read_tail_async(
            std::io::Cursor::new(b"0123456789".to_vec()),
            5,
            0,
            |chunk| {
                seen.extend_from_slice(chunk);
            },
        )
        .await
        .unwrap();
        assert_eq!(seen, b"0123456789");
        assert_eq!(out.bytes, b"56789");
        assert_eq!(out.total_bytes, 10);
        assert!(out.truncated);
    }

    #[test]
    fn tail_buffer_skips_leading_utf8_continuation_bytes_when_truncated() {
        // "é" is 2 bytes (0xC3, 0xA9); keeping 4 bytes of "éabc" (5 bytes)
        // starts on 0xA9, which must be stripped so the tail is valid UTF-8.
        let mut buf = TailBuffer::new(4, 0);
        buf.push("éabc".as_bytes());
        let out = buf.into_output();
        assert!(out.truncated);
        assert_eq!(out.total_bytes, 5);
        assert_eq!(out.bytes, b"abc");
    }
}
