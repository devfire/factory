//! Writable-disk quota measurement for the sandbox watchdog.

use super::{
    SANDBOX_QUOTA_CHECK_INTERVAL, SANDBOX_QUOTA_CHECK_INTERVAL_MAX, SANDBOX_QUOTA_MAX_ENTRIES,
    SANDBOX_WRITABLE_QUOTA_BYTES,
};
use std::collections::HashSet;
use std::io;
#[cfg(unix)]
use std::io::BufRead as _;
use std::path::Path;
use std::time::Duration;

#[cfg(unix)]
use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};

/// Host directories whose growth the writable-disk quota watchdog bounds
/// (`/workspace` above its checkout baseline, `/out` from empty).
pub(super) struct DiskQuotaDirs<'a> {
    pub(super) workspace_dir: &'a Path,
    pub(super) out_dir: &'a Path,
}

/// Whether `error` means the entry was removed, or its directory replaced by
/// a non-directory, while the walk was in progress. Builds and test suites do
/// this constantly, and a vanished entry occupies no disk.
fn vanished(error: &io::Error) -> bool {
    matches!(
        error.kind(),
        io::ErrorKind::NotFound | io::ErrorKind::NotADirectory
    )
}

/// Total allocated size of regular files beneath `root`, stopping early
/// once either cap is exceeded. Allocated size is `st_blocks * 512` on
/// Unix, so sparse files count by the space they really hold, not their
/// apparent length; hard links (nlink > 1) are counted once per
/// (device, inode), so a linked file is not charged per path. Symlinks are
/// never followed (their own size counts, not the target's), so a
/// sandbox-planted symlink cannot inflate or escape the measurement.
/// Entries that vanish mid-walk are skipped. An unreadable directory
/// owned by this process is repaired (owner read+execute added, issue
/// #532) and retried once, so one mode-0000 fixture directory cannot
/// make a healthy tree unmeasurable.
///
/// Exceeding either cap returns a total above `cap_bytes`, so callers
/// checking `total > cap_bytes` trip on a byte overflow and on an
/// entry-count overflow alike: the entry cap bounds the number of inodes
/// the sandbox can create and keeps the walk of a tree full of tiny files
/// short. Callers that need an exact total must pass `u64::MAX` caps.
///
/// # Errors
///
/// Any other I/O error: the size of the tree is then unknown.
pub(crate) fn dir_size_capped(root: &Path, cap_bytes: u64, max_entries: u64) -> io::Result<u64> {
    let mut total: u64 = 0;
    let mut entries: u64 = 0;
    let mut seen: HashSet<(u64, u64)> = HashSet::new();
    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let dir_entries = match std::fs::read_dir(&dir) {
            Ok(entries) => entries,
            Err(error) if vanished(&error) => continue,
            Err(error) if error.kind() == io::ErrorKind::PermissionDenied => {
                match read_dir_with_owner_access(&dir) {
                    Ok(entries) => entries,
                    Err(_) => return Err(error),
                }
            }
            Err(error) => return Err(error),
        };
        for entry in dir_entries {
            entries = entries.saturating_add(1);
            if entries > max_entries {
                return Ok(cap_bytes.saturating_add(1));
            }
            let measured = entry.and_then(|entry| {
                let path = entry.path();
                std::fs::symlink_metadata(&path).map(|metadata| (path, metadata))
            });
            let (path, metadata) = match measured {
                Ok(measured) => measured,
                Err(error) if vanished(&error) => continue,
                Err(error) => return Err(error),
            };
            if metadata.is_dir() {
                stack.push(path);
            } else if metadata.is_file() {
                #[cfg(unix)]
                {
                    // Charge each inode once: hard links share storage.
                    if metadata.nlink() > 1 && !seen.insert((metadata.dev(), metadata.ino())) {
                        continue;
                    }
                    total = total.saturating_add(metadata.blocks().saturating_mul(512));
                }
                #[cfg(not(unix))]
                {
                    total = total.saturating_add(metadata.len());
                }
                if total > cap_bytes {
                    return Ok(total);
                }
            }
        }
    }
    Ok(total)
}

/// Retries `read_dir` after adding owner read+execute to an unreadable
/// directory. The sandbox runs as this process's uid, so it owns every
/// directory it creates and a mode-0000 fixture directory can be
/// repaired in place instead of killing a healthy step (issue #532).
/// Adding `r+x` changes the fixture's permission bits; the alternative
/// (skipping the directory) would let the sandbox hide disk use there.
///
/// # Errors
///
/// The directory could not be repaired, or is still unreadable after
/// the repair: the tree stays unmeasurable.
#[cfg(unix)]
fn read_dir_with_owner_access(dir: &Path) -> io::Result<std::fs::ReadDir> {
    ensure_owner_read_execute(dir)?;
    std::fs::read_dir(dir)
}

#[cfg(not(unix))]
fn read_dir_with_owner_access(dir: &Path) -> io::Result<std::fs::ReadDir> {
    std::fs::read_dir(dir)
}

#[cfg(unix)]
fn ensure_owner_read_execute(dir: &Path) -> io::Result<()> {
    let metadata = std::fs::symlink_metadata(dir)?;
    if !metadata.is_dir() {
        // `symlink_metadata` does not follow links, so a symlink here is
        // not a directory and must not be chmodded through.
        return Err(io::Error::from(io::ErrorKind::PermissionDenied));
    }
    let mode = nix::sys::stat::Mode::from_bits_truncate((metadata.mode() | 0o500) & 0o7777);
    // Chmod relative to the parent fd (the parent was listed to discover
    // this directory) with `AT_SYMLINK_NOFOLLOW`, so a symlink swapped
    // in mid-walk is not followed to a target outside the tree.
    if let (Some(parent), Some(name)) = (dir.parent(), dir.file_name())
        && let Ok(parent_file) = std::fs::File::open(parent)
    {
        return nix::sys::stat::fchmodat(
            parent_file,
            name,
            mode,
            nix::sys::stat::FchmodatFlags::NoFollowSymlink,
        )
        .map_err(io::Error::from);
    }
    // The parent is not openable (e.g. the measured root itself is the
    // unreadable directory): fall back to a path chmod, already gated
    // on the `is_dir` check above.
    std::fs::set_permissions(dir, std::fs::Permissions::from_mode(mode.bits()))
}

/// Total size of the workspace tree before the run (full walk, no
/// cap: the checkout itself may exceed the quota). Measured on the
/// blocking pool: the walk is filesystem I/O.
///
/// # Errors
///
/// The tree could not be measured; without a baseline there is no quota to
/// enforce, so the sandbox must not start.
pub(super) async fn workspace_size(workspace_dir: &Path) -> io::Result<u64> {
    let workspace_dir = workspace_dir.to_path_buf();
    tokio::task::spawn_blocking(move || dir_size_capped(&workspace_dir, u64::MAX, u64::MAX)).await?
}

/// Pause before the next quota check. A check walks both trees, so the pause
/// grows with the last walk to keep the watchdog mostly idle on large
/// repositories; the upper bound limits how long growth goes unnoticed.
pub(crate) fn next_check_delay(last_check: Duration) -> Duration {
    last_check.saturating_mul(4).clamp(
        SANDBOX_QUOTA_CHECK_INTERVAL,
        SANDBOX_QUOTA_CHECK_INTERVAL_MAX,
    )
}

/// Pids of `pid` and its descendants, via `/proc/<pid>/task/*/children`.
/// Processes that vanish mid-scan are skipped.
#[cfg(unix)]
fn process_tree(pid: u32) -> Vec<u32> {
    let mut tree = vec![pid];
    let mut index = 0;
    while let Some(pid) = tree.get(index).copied() {
        let task_dir = std::path::Path::new("/proc")
            .join(pid.to_string())
            .join("task");
        if let Ok(tasks) = std::fs::read_dir(&task_dir) {
            for task in tasks.flatten() {
                if let Ok(children) = std::fs::read_to_string(task.path().join("children")) {
                    for child in children.split_whitespace() {
                        if let Ok(child) = child.parse::<u32>() {
                            tree.push(child);
                        }
                    }
                }
            }
        }
        index += 1;
    }
    tree
}

/// Allocated bytes held by files that were deleted while still in use by
/// `pid` or its descendants. The path walk cannot see these: the space
/// is held until the last reference closes, so without this the sandbox
/// could hide unbounded usage by unlinking files it keeps open. Two
/// kernel-visible references are counted (issue #531):
///
/// - open descriptors: `/proc/<pid>/fd` symlinks ending in ` (deleted)`,
///   charged by allocated blocks, each inode once;
/// - memory mappings: `/proc/<pid>/maps` ranges whose path ends in
///   ` (deleted)`. A file that is mapped, unlinked and closed has no
///   descriptor left, but its blocks stay on disk until the mapping
///   goes. A mapping's length is an upper bound on the blocks it can
///   hold (untouched sparse pages hold none), so this over-counts,
///   never under-counts.
///
/// A process that makes itself uninspectable (`PR_SET_DUMPABLE` 0)
/// leaves both `/proc` views unreadable to a non-root worker; its
/// hidden usage cannot be bounded, so it is counted as over quota
/// (fail closed, the #531 stopgap) instead of as zero. Returns early
/// once the quota itself is exceeded. Races with processes exiting
/// are ignored; on non-Unix targets there is no `/proc`, so this is 0.
#[cfg(unix)]
pub(crate) fn deleted_open_bytes(pid: u32) -> u64 {
    /// Sentinel above the quota: hidden usage could not be bounded.
    const UNINSPECTABLE: u64 = SANDBOX_WRITABLE_QUOTA_BYTES.saturating_add(1);
    let mut total: u64 = 0;
    let mut seen: HashSet<(u64, u64)> = HashSet::new();
    for pid in process_tree(pid) {
        let proc_dir = std::path::Path::new("/proc").join(pid.to_string());
        let fds = match std::fs::read_dir(proc_dir.join("fd")) {
            Ok(fds) => fds,
            Err(error) if vanished(&error) => continue,
            Err(_) => return UNINSPECTABLE,
        };
        for fd in fds.flatten() {
            let Ok(link) = std::fs::read_link(fd.path()) else {
                continue;
            };
            if link.to_string_lossy().ends_with(" (deleted)")
                && let Ok(metadata) = std::fs::metadata(fd.path())
                && seen.insert((metadata.dev(), metadata.ino()))
            {
                total = total.saturating_add(metadata.blocks().saturating_mul(512));
                if total > SANDBOX_WRITABLE_QUOTA_BYTES {
                    return total;
                }
            }
        }
        let maps = match std::fs::File::open(proc_dir.join("maps")) {
            Ok(maps) => maps,
            Err(error) if vanished(&error) => continue,
            Err(_) => return UNINSPECTABLE,
        };
        let reader = std::io::BufReader::new(maps);
        for line in reader.lines().map_while(Result::ok) {
            if !line.ends_with(" (deleted)") {
                continue;
            }
            let Some((start, end)) = line
                .split_whitespace()
                .next()
                .and_then(|range| range.split_once('-'))
                .and_then(|(start, end)| {
                    Some((
                        u64::from_str_radix(start, 16).ok()?,
                        u64::from_str_radix(end, 16).ok()?,
                    ))
                })
            else {
                continue;
            };
            total = total.saturating_add(end.saturating_sub(start));
            if total > SANDBOX_WRITABLE_QUOTA_BYTES {
                return total;
            }
        }
    }
    total
}

#[cfg(not(unix))]
pub(crate) fn deleted_open_bytes(_pid: u32) -> u64 {
    0
}

/// Whether `/workspace` grew past the writable quota above its
/// baseline, or `/out` exceeds the quota outright, counting bytes held by
/// deleted-but-open files of `child_pid` on top of the path walk. Each
/// walk is entry-capped, so a tree of tiny files trips the quota instead
/// of being walked in full. Measured on the blocking pool.
///
/// # Errors
///
/// A tree could not be measured (for example an unreadable directory).
/// That is *not* evidence the quota was exceeded, so it is reported
/// separately: callers must not kill the run with a quota error for it.
pub(super) async fn over_disk_quota(
    workspace_dir: &Path,
    out_dir: &Path,
    workspace_baseline: u64,
    child_pid: Option<u32>,
) -> Result<bool, io::Error> {
    let workspace_dir = workspace_dir.to_path_buf();
    let out_dir = out_dir.to_path_buf();
    tokio::task::spawn_blocking(move || {
        let workspace_cap = workspace_baseline.saturating_add(SANDBOX_WRITABLE_QUOTA_BYTES);
        let workspace_size =
            dir_size_capped(&workspace_dir, workspace_cap, SANDBOX_QUOTA_MAX_ENTRIES)?;
        if workspace_size > workspace_cap {
            return Ok(true);
        }
        let out_size = dir_size_capped(
            &out_dir,
            SANDBOX_WRITABLE_QUOTA_BYTES,
            SANDBOX_QUOTA_MAX_ENTRIES,
        )?;
        if out_size > SANDBOX_WRITABLE_QUOTA_BYTES {
            return Ok(true);
        }
        let Some(pid) = child_pid else {
            return Ok(false);
        };
        let hidden = deleted_open_bytes(pid);
        let workspace_growth = workspace_size.saturating_sub(workspace_baseline);
        Ok(
            workspace_growth.saturating_add(hidden) > SANDBOX_WRITABLE_QUOTA_BYTES
                || out_size.saturating_add(hidden) > SANDBOX_WRITABLE_QUOTA_BYTES,
        )
    })
    .await
    .map_err(io::Error::from)?
}

#[cfg(test)]
mod tests {
    use super::{SANDBOX_WRITABLE_QUOTA_BYTES, deleted_open_bytes, dir_size_capped};
    use std::sync::atomic::{AtomicBool, Ordering};

    #[test]
    fn churn_stays_under_quota_but_oversized_tree_trips() -> std::io::Result<()> {
        let root = tempfile::tempdir()?;
        let slot = root.path().join("slot");
        let done = AtomicBool::new(false);
        std::thread::scope(|scope| {
            scope.spawn(|| {
                // `slot` alternates between a populated directory and a file.
                while !done.load(Ordering::Relaxed) {
                    drop(std::fs::create_dir(&slot));
                    for i in 0..8 {
                        drop(std::fs::write(slot.join(i.to_string()), b"x"));
                    }
                    drop(std::fs::remove_dir_all(&slot));
                    drop(std::fs::write(&slot, b"x"));
                    drop(std::fs::remove_file(&slot));
                }
            });
            // Block accounting: 8 tiny files hold up to 8 * 4 KiB.
            let cap = 64 * 1024;
            let tripped = (0..5000).any(
                |_| !matches!(dir_size_capped(root.path(), cap, u64::MAX), Ok(size) if size <= cap),
            );
            done.store(true, Ordering::Relaxed);
            assert!(!tripped);
        });
        std::fs::write(root.path().join("big"), vec![0_u8; 128 * 1024])?;
        assert!(dir_size_capped(root.path(), 64 * 1024, u64::MAX)? > 64 * 1024);
        Ok(())
    }

    #[test]
    fn hard_links_count_once_and_sparse_files_count_blocks() -> std::io::Result<()> {
        let root = tempfile::tempdir()?;
        let data = root.path().join("data");
        std::fs::write(&data, [0_u8; 8192])?;
        std::fs::hard_link(&data, root.path().join("data-link"))?;
        let sparse = root.path().join("sparse");
        std::fs::File::create(&sparse)?.set_len(1 << 20)?;
        // One 8 KiB file (linked twice) plus a sparse 1 MiB file that
        // allocates ~no blocks: well under 64 KiB of real disk use.
        assert!(dir_size_capped(root.path(), u64::MAX, u64::MAX)? < 64 * 1024);
        Ok(())
    }

    #[tokio::test]
    async fn owned_unreadable_dir_is_repaired_and_measured_not_over_quota() {
        let root = tempfile::tempdir().unwrap();
        let locked = root.path().join("locked");
        std::fs::create_dir(&locked).unwrap();
        std::fs::write(locked.join("f"), b"x").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o0)).unwrap();
        }
        if std::fs::read_dir(&locked).is_ok() {
            // Privileged test runner can read mode-0000 dirs; nothing to prove.
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt as _;
                std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o755)).unwrap();
            }
            return;
        }
        let result = super::over_disk_quota(root.path(), root.path(), 0, None).await;
        let repaired = std::fs::read_dir(&locked).is_ok();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o755)).unwrap();
        }
        assert!(
            matches!(result, Ok(false)),
            "repaired tree must read as under quota, not as a measure error"
        );
        assert!(repaired, "mode-0000 dir must gain owner access");
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn symlink_loop_tree_is_a_measure_error_not_over_quota() {
        let root = tempfile::tempdir().unwrap();
        let workspace = root.path().join("workspace");
        std::os::unix::fs::symlink(&workspace, &workspace).unwrap();
        let result = super::over_disk_quota(&workspace, root.path(), 0, None).await;
        assert!(
            result.is_err(),
            "unmeasurable tree must not read as over quota"
        );
    }

    #[test]
    fn too_many_entries_trips_the_cap() -> std::io::Result<()> {
        let root = tempfile::tempdir()?;
        for i in 0..200 {
            std::fs::write(root.path().join(i.to_string()), b"x")?;
        }
        // Far below the byte cap, but past the entry cap.
        assert!(dir_size_capped(root.path(), 1 << 30, 50)? > 1 << 30);
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn deleted_open_file_bytes_are_reported() -> std::io::Result<()> {
        let root = tempfile::tempdir()?;
        let path = root.path().join("held");
        let held = std::fs::File::create(&path)?;
        std::fs::write(&path, vec![0_u8; 64 * 1024])?;
        std::fs::remove_file(&path)?;
        assert!(super::deleted_open_bytes(std::process::id()) >= 32 * 1024);
        drop(held);
        Ok(())
    }

    /// Spawns a `python3` child running `script` with `arg` as argv[1],
    /// once it prints its ready line. Returns `None` when `python3` is
    /// unavailable or the script fails, so the caller can skip instead
    /// of failing on an environment without the interpreter. The child
    /// keeps sleeping after the ready line; callers must stop it.
    #[cfg(unix)]
    fn spawn_ready_python_child(
        script: &str,
        arg: &std::path::Path,
    ) -> Option<(
        std::process::Child,
        std::io::BufReader<std::process::ChildStdout>,
    )> {
        use std::io::BufRead as _;
        let mut child = std::process::Command::new("python3")
            .arg("-c")
            .arg(script)
            .arg(arg)
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::null())
            .spawn()
            .ok()?;
        let mut stdout = std::io::BufReader::new(child.stdout.take()?);
        let mut line = String::new();
        if stdout.read_line(&mut line).ok().is_none_or(|n| n == 0) {
            drop(child.kill());
            drop(child.wait());
            return None;
        }
        Some((child, stdout))
    }

    #[cfg(unix)]
    fn stop_child(child: &mut std::process::Child) {
        drop(child.kill());
        drop(child.wait());
    }

    /// Issue #531: a file that is mapped, unlinked and closed has no
    /// descriptor, so the fd scan sees nothing; the maps scan must
    /// still charge its blocks.
    #[cfg(unix)]
    #[test]
    fn mapped_deleted_file_bytes_are_reported() {
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("mapped");
        let script = "import mmap,os,sys,time; f=open(sys.argv[1],'w+b'); \
            f.write(b'\\0'*131072); m=mmap.mmap(f.fileno(),0); \
            os.unlink(sys.argv[1]); f.close(); \
            print('ready',flush=True); time.sleep(30)";
        let Some((mut child, _stdout)) = spawn_ready_python_child(script, &path) else {
            return;
        };
        let bytes = deleted_open_bytes(child.id());
        stop_child(&mut child);
        assert!(
            bytes >= 64 * 1024,
            "mapped deleted file must be charged, got {bytes}"
        );
    }

    /// Issue #531: a process that sets itself non-dumpable hides both
    /// `/proc` views; its hidden usage cannot be bounded and must
    /// count as over quota, not as zero.
    #[cfg(unix)]
    #[test]
    fn non_dumpable_child_counts_over_quota() {
        let root = tempfile::tempdir().unwrap();
        // PR_SET_DUMPABLE is 4.
        let script = "import ctypes,time; \
            ctypes.CDLL(None).prctl(4,0,0,0,0); \
            print('ready',flush=True); time.sleep(30)";
        let Some((mut child, _stdout)) = spawn_ready_python_child(script, root.path()) else {
            return;
        };
        if std::fs::read_dir(format!("/proc/{}/fd", child.id())).is_ok() {
            // Privileged test runner can inspect non-dumpable processes.
            stop_child(&mut child);
            return;
        }
        let bytes = deleted_open_bytes(child.id());
        stop_child(&mut child);
        assert!(
            bytes > SANDBOX_WRITABLE_QUOTA_BYTES,
            "uninspectable child must count over quota, got {bytes}"
        );
    }
}
