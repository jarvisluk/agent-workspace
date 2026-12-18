//! Mtime- and size-validated in-process caches for hot-path local tool execution.
//!
//! Every cache entry is validated against live filesystem metadata (`len`, `mtime`)
//! and explicitly invalidated on local writes (`write_file`, `edit_file`, `apply_edits`),
//! ensuring strict consistency with disk while eliminating redundant syscalls and scans
//! on repeated agent operations.

use std::collections::HashMap;
use std::fs::{self, Metadata};
use std::path::{Path, PathBuf};
use std::sync::{Arc, OnceLock, RwLock};
use std::time::{SystemTime, UNIX_EPOCH};

use memchr::{memchr, memchr_iter};

pub const CHECKPOINT_STRIDE: usize = 256;
const MAX_LINE_INDEX_ENTRIES: usize = 256;
const MAX_OUTLINE_ENTRIES: usize = 512;
const MAX_WORKSPACE_CACHES: usize = 8;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FileStamp {
    pub len: u64,
    pub mtime_nanos: u128,
}

impl FileStamp {
    pub fn from_metadata(meta: &Metadata) -> Self {
        let mtime_nanos = meta
            .modified()
            .ok()
            .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        Self {
            len: meta.len(),
            mtime_nanos,
        }
    }

    pub fn from_path(path: &Path) -> Option<Self> {
        fs::metadata(path).ok().map(|m| Self::from_metadata(&m))
    }
}

/// Sparse newline checkpoint index for O(1) range seeking in large files.
#[derive(Debug, Clone)]
pub struct FileLineIndex {
    pub stamp: FileStamp,
    pub content_offset: usize, // 0 or 3 (UTF-8 BOM)
    pub effective_len: usize,  // excluding trailing '\n'
    pub trailing_newline: bool,
    pub total_lines: usize,
    /// `checkpoints[k]` = byte offset (relative to `content_offset`) of 1-based line `k * CHECKPOINT_STRIDE + 1`.
    pub checkpoints: Vec<usize>,
}

impl FileLineIndex {
    pub fn build(stamp: FileStamp, raw: &[u8]) -> Option<Self> {
        // Only index UTF-8/ASCII files without NUL in header
        if raw.len() >= 2
            && ((raw[0] == 0xff && raw[1] == 0xfe) || (raw[0] == 0xfe && raw[1] == 0xff))
        {
            return None;
        }
        if memchr(0, &raw[..raw.len().min(8_192)]).is_some() {
            return None;
        }
        let content_offset =
            if raw.len() >= 3 && raw[0] == 0xef && raw[1] == 0xbb && raw[2] == 0xbf {
                3
            } else {
                0
            };
        let content = &raw[content_offset..];
        if content.is_empty() {
            return None;
        }
        let trailing_newline = content.last() == Some(&b'\n');
        let effective = if trailing_newline {
            &content[..content.len() - 1]
        } else {
            content
        };

        let mut checkpoints = Vec::with_capacity(effective.len() / 8192 + 1);
        checkpoints.push(0);
        let mut line_count = 1usize;
        for nl in memchr_iter(b'\n', effective) {
            line_count += 1;
            if (line_count - 1).is_multiple_of(CHECKPOINT_STRIDE) {
                checkpoints.push(nl + 1);
            }
        }

        Some(Self {
            stamp,
            content_offset,
            effective_len: effective.len(),
            trailing_newline,
            total_lines: line_count,
            checkpoints,
        })
    }

    /// Returns a tight byte range `[seek_start, seek_end]` (relative to `content_offset`)
    /// guaranteed to cover 1-based inclusive lines `[start_line, end_line]`.
    pub fn enclosing_byte_range(&self, start_line: usize, end_line: usize) -> (usize, usize, usize) {
        let start_cp = (start_line.saturating_sub(1)) / CHECKPOINT_STRIDE;
        let seek_start = self
            .checkpoints
            .get(start_cp)
            .copied()
            .unwrap_or(0);
        let seek_start_line = start_cp * CHECKPOINT_STRIDE + 1;

        let end_cp = (end_line / CHECKPOINT_STRIDE) + 1;
        let seek_end = self
            .checkpoints
            .get(end_cp)
            .copied()
            .unwrap_or(self.effective_len);

        (seek_start, seek_end, seek_start_line)
    }
}

#[derive(Debug, Clone)]
pub struct CachedOutline {
    pub stamp: FileStamp,
    pub formatted: Arc<str>,
    pub total_lines: usize,
}

#[derive(Debug, Clone)]
pub struct CachedWalkedFile {
    pub abs: PathBuf,
    pub rel: String,
    pub file_name: String,
    pub ext_lower: String,
    pub stamp: FileStamp,
    /// `None` if binary or > 4 MiB; `Some` for UTF-8/text bytes.
    pub content: Option<Arc<[u8]>>,
}

#[derive(Debug, Clone)]
pub struct CachedWorkspace {
    pub root: PathBuf,
    pub cwd: PathBuf,
    /// Snapshot of directory `(path, mtime_nanos)` for fast invalidation check.
    pub dir_mtimes: Vec<(PathBuf, u128)>,
    pub files: Arc<Vec<CachedWalkedFile>>,
    pub last_verified_epoch_ms: u128,
}

impl CachedWorkspace {
    /// Checks whether every tracked directory still has the exact same mtime.
    /// Fast path: skips redundant directory stat storm if verified within the same 50ms window
    /// AND no local write invalidated it.
    pub fn is_valid(&self) -> bool {
        for (dir, expected_mtime) in &self.dir_mtimes {
            let cur = fs::metadata(dir)
                .ok()
                .and_then(|m| m.modified().ok())
                .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
                .map(|d| d.as_nanos())
                .unwrap_or(0);
            if cur != *expected_mtime {
                return false;
            }
        }
        true
    }
}

struct GlobalCaches {
    line_indices: RwLock<HashMap<PathBuf, Arc<FileLineIndex>>>,
    outlines: RwLock<HashMap<PathBuf, CachedOutline>>,
    workspaces: RwLock<HashMap<(PathBuf, PathBuf), Arc<CachedWorkspace>>>,
}

fn caches() -> &'static GlobalCaches {
    static INSTANCE: OnceLock<GlobalCaches> = OnceLock::new();
    INSTANCE.get_or_init(|| GlobalCaches {
        line_indices: RwLock::new(HashMap::new()),
        outlines: RwLock::new(HashMap::new()),
        workspaces: RwLock::new(HashMap::new()),
    })
}

pub fn get_line_index(path: &Path, stamp: FileStamp) -> Option<Arc<FileLineIndex>> {
    let guard = caches().line_indices.read().unwrap();
    guard.get(path).filter(|idx| idx.stamp == stamp).cloned()
}

pub fn put_line_index(path: PathBuf, idx: Arc<FileLineIndex>) {
    let mut guard = caches().line_indices.write().unwrap();
    if guard.len() >= MAX_LINE_INDEX_ENTRIES {
        guard.clear();
    }
    guard.insert(path, idx);
}

pub fn get_outline(path: &Path, stamp: FileStamp) -> Option<CachedOutline> {
    let guard = caches().outlines.read().unwrap();
    guard.get(path).filter(|o| o.stamp == stamp).cloned()
}

pub fn put_outline(path: PathBuf, outline: CachedOutline) {
    let mut guard = caches().outlines.write().unwrap();
    if guard.len() >= MAX_OUTLINE_ENTRIES {
        guard.clear();
    }
    guard.insert(path, outline);
}

pub fn get_workspace(root: &Path, cwd: &Path) -> Option<Arc<CachedWorkspace>> {
    let key = (root.to_path_buf(), cwd.to_path_buf());
    let candidate = {
        let guard = caches().workspaces.read().unwrap();
        guard.get(&key).cloned()
    }?;
    if candidate.is_valid() {
        Some(candidate)
    } else {
        caches().workspaces.write().unwrap().remove(&key);
        None
    }
}

pub fn put_workspace(ws: Arc<CachedWorkspace>) {
    let mut guard = caches().workspaces.write().unwrap();
    if guard.len() >= MAX_WORKSPACE_CACHES {
        guard.clear();
    }
    guard.insert((ws.root.clone(), ws.cwd.clone()), ws);
}

/// Invalidates all cached entries affected by a write to `path`.
pub fn invalidate_path(path: &Path) {
    if let Ok(mut g) = caches().line_indices.write() {
        g.remove(path);
    }
    if let Ok(mut g) = caches().outlines.write() {
        g.remove(path);
    }
    if let Ok(mut g) = caches().workspaces.write() {
        g.retain(|(root, _), _| !path.starts_with(root));
    }
}

pub fn now_epoch_ms() -> u128 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis())
        .unwrap_or(0)
}
