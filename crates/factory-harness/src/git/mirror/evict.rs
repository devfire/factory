//! LRU and age-based eviction of unlocked repository mirrors across tenants.

use super::{blocking, remove_tree};
use crate::bwrap::quota::dir_size_capped;
use std::fs::File;
use std::io;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

/// Last use of a mirror, for eviction order: its lock file's mtime (touched
/// on every refresh), falling back to the mirror dir, then the epoch.
fn last_used(mirror: &Path) -> SystemTime {
    let lock = mirror.with_extension("lock");
    lock.metadata()
        .or_else(|_| mirror.metadata())
        .and_then(|m| m.modified())
        .unwrap_or(UNIX_EPOCH)
}

/// Acquires the mirror's lock without blocking, returning the held file.
/// `None` means the mirror is in use (or its lock cannot be opened) and
/// must be kept. The returned file must be held for as long as the mirror
/// is touched: dropping it releases the lock, so callers keep it alive
/// across the whole delete.
fn try_lock_held(mirror: &Path) -> Option<File> {
    let file = File::options()
        .create(true)
        .truncate(false)
        .write(true)
        .open(mirror.with_extension("lock"))
        .ok()?;
    match file.try_lock() {
        Ok(()) => Some(file),
        Err(_) => None,
    }
}

struct MirrorEntry {
    tenant_dir: PathBuf,
    path: PathBuf,
    last_used: SystemTime,
    size: u64,
}

/// Removes least recently used unlocked mirrors across **all** tenant
/// directories under `root` until the per-tenant total is within
/// `max_total_bytes`, the worker-wide total is within
/// `max_total_bytes_all_tenants`, and no mirror is older than
/// `mirror_max_age`. Best effort: failures are logged, never propagated,
/// and a locked mirror is always kept. Eviction holds the mirror's lock
/// (inside this blocking closure, so cancellation cannot release it
/// mid-delete) and writes the dirty marker before deleting, so a kill
/// mid-eviction leaves a marker that makes the next refresh recreate
/// the mirror instead of reusing a half-deleted tree. Empty tenant
/// directories left behind are removed.
pub(super) fn evict_excess(
    root: &Path,
    max_total_bytes: u64,
    max_total_bytes_all_tenants: u64,
    mirror_max_age: Duration,
) {
    let Ok(tenant_entries) = std::fs::read_dir(root) else {
        return;
    };
    let mut mirrors: Vec<MirrorEntry> = Vec::new();
    let mut tenant_dirs: Vec<PathBuf> = Vec::new();
    let mut total_all: u64 = 0;
    let mut totals: Vec<(PathBuf, u64)> = Vec::new();
    for tenant_entry in tenant_entries.flatten() {
        let tenant_dir = tenant_entry.path();
        if !tenant_dir.is_dir() {
            continue;
        }
        tenant_dirs.push(tenant_dir.clone());
        let Ok(entries) = std::fs::read_dir(&tenant_dir) else {
            continue;
        };
        let mut tenant_total: u64 = 0;
        for entry in entries.flatten() {
            let path = entry.path();
            if !path.is_dir() {
                continue;
            }
            let size = dir_size_capped(&path, u64::MAX, u64::MAX).unwrap_or(0);
            tenant_total = tenant_total.saturating_add(size);
            total_all = total_all.saturating_add(size);
            mirrors.push(MirrorEntry {
                tenant_dir: tenant_dir.clone(),
                last_used: last_used(&path),
                path,
                size,
            });
        }
        totals.push((tenant_dir, tenant_total));
    }
    let now = SystemTime::now();
    let age_limited = !mirror_max_age.is_zero() && mirror_max_age != Duration::MAX;
    let is_stale = |entry: &MirrorEntry| {
        age_limited
            && now
                .duration_since(entry.last_used)
                .is_ok_and(|age| age > mirror_max_age)
    };
    let over_limits = |total_all: u64, totals: &[(PathBuf, u64)]| {
        (max_total_bytes_all_tenants != 0 && total_all > max_total_bytes_all_tenants)
            || (max_total_bytes != 0 && totals.iter().any(|(_, total)| *total > max_total_bytes))
    };
    if !over_limits(total_all, &totals) && !mirrors.iter().any(&is_stale) {
        return;
    }
    mirrors.sort_by(|a, b| {
        a.last_used
            .cmp(&b.last_used)
            .then_with(|| a.path.cmp(&b.path))
    });
    for entry in mirrors {
        if !over_limits(total_all, &totals) && !is_stale(&entry) {
            break;
        }
        let Some(lock) = try_lock_held(&entry.path) else {
            continue;
        };
        let dirty = entry.path.with_extension("dirty");
        drop(std::fs::write(&dirty, []));
        if let Err(error) = remove_tree(&entry.path) {
            tracing::warn!(%error, mirror = %entry.path.display(), "cannot evict excess mirror");
            continue;
        }
        drop(std::fs::remove_file(&dirty));
        total_all = total_all.saturating_sub(entry.size);
        if let Some((_, total)) = totals.iter_mut().find(|(dir, _)| *dir == entry.tenant_dir) {
            *total = total.saturating_sub(entry.size);
        }
        drop(lock);
    }
    for tenant_dir in tenant_dirs {
        if std::fs::read_dir(&tenant_dir).is_ok_and(|mut entries| entries.next().is_none()) {
            drop(std::fs::remove_dir(&tenant_dir));
        }
    }
}

pub(super) async fn evict_excess_async(
    root: PathBuf,
    max_total_bytes: u64,
    max_total_bytes_all_tenants: u64,
    mirror_max_age: Duration,
) {
    drop(
        blocking(move || {
            evict_excess(
                &root,
                max_total_bytes,
                max_total_bytes_all_tenants,
                mirror_max_age,
            );
            Ok::<_, io::Error>(())
        })
        .await,
    );
}
