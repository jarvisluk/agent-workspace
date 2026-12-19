use std::collections::{BTreeMap, HashMap};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::UNIX_EPOCH;

use globset::{Glob, GlobMatcher};
use ignore::WalkBuilder;
use memchr::{memchr, memchr_iter, memmem};
use rayon::prelude::*;
use regex::bytes::{Regex as BytesRegex, RegexBuilder as BytesRegexBuilder};
use serde::Deserialize;
use serde_json::Value;

use crate::cache::{
    get_workspace, now_epoch_ms, put_workspace, CachedWalkedFile, CachedWorkspace, FileStamp,
};
use crate::files::{truncate_utf8_bytes, FileToolOutput};
use crate::path_utils::{resolve_cwd, resolve_under_cwd, to_posix_string};

pub const DEFAULT_MAX_CHARS: usize = 24_000;
pub const MAX_OUTPUT_BYTES: usize = 32_768;
pub const DEFAULT_MAX_RESULTS: usize = 40;
pub const MAX_RESULTS_CAP: usize = 200;
pub const MAX_CONTEXT_LINES: usize = 5;
const MAX_SEARCH_FILE_BYTES: u64 = 4 * 1024 * 1024;
const PARALLEL_FILE_THRESHOLD: usize = 256;

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BatchSearchInput {
    pub cwd: String,
    pub queries: Vec<SearchQuery>,
    #[serde(default)]
    pub max_chars: Option<usize>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SearchQuery {
    #[serde(rename = "type")]
    pub query_type: String,
    pub pattern: String,
    #[serde(default)]
    pub path: Option<String>,
    #[serde(default)]
    pub glob: Option<String>,
    #[serde(default)]
    pub file_type: Option<String>,
    #[serde(default)]
    pub multiline: bool,
    #[serde(default)]
    pub output_mode: Option<String>,
    #[serde(default)]
    pub sort_by: Option<String>,
    #[serde(default)]
    pub case_sensitive: Option<bool>,
    #[serde(default)]
    pub context_lines: Option<usize>,
    #[serde(default)]
    pub max_results: Option<usize>,
}

enum CompiledMatcher {
    LiteralCs(memmem::Finder<'static>),
    BytesRegex(BytesRegex),
}

struct PreparedContentQuery {
    idx: usize,
    matcher: CompiledMatcher,
    glob_filter: Option<GlobMatcher>,
    file_type: Option<String>,
    multiline: bool,
    output_mode: OutputMode,
    context_lines: usize,
    max_results: usize,
    hit_count: AtomicUsize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum OutputMode {
    Content,
    FilesWithMatches,
    Count,
}

/// Executes 1..=20 parallel search queries (`text`, `regex`, `glob`, `fuzzy`, `git`) across `cwd`.
///
/// Optimized hot path:
/// - Mtime-validated `WorkspaceCache` eliminating redundant walks/syscalls on unchanged directories.
/// - Single-pass scanning across all content queries sharing a root (adaptive sequential vs. `rayon` parallel).
/// - SIMD `memchr::memmem` for literal search + `regex::bytes::Regex` (zero UTF-8 validation on non-matches).
/// - Zero-allocation ASCII fast-path `fuzzy_score`.
pub async fn execute_batch_search(args: &Value) -> Result<FileToolOutput, String> {
    let input: BatchSearchInput = serde_json::from_value(args.clone())
        .map_err(|e| format!("Invalid batch_search arguments: {e}"))?;

    let cwd = resolve_cwd(&input.cwd)?;
    if !cwd.is_dir() {
        return Err(format!("Error: cwd does not exist: {}", cwd.display()));
    }
    if input.queries.is_empty() || input.queries.len() > 20 {
        return Err("Error: 'queries' must contain between 1 and 20 items.".to_string());
    }

    let max_bytes = input
        .max_chars
        .unwrap_or(DEFAULT_MAX_CHARS)
        .clamp(500, MAX_OUTPUT_BYTES);

    // Run directly when small/cached or on blocking pool
    run_batch_search_sync(&cwd, &input.queries, max_bytes)
}

fn run_batch_search_sync(
    cwd: &Path,
    queries: &[SearchQuery],
    max_bytes: usize,
) -> Result<FileToolOutput, String> {
    let mut results: BTreeMap<usize, Result<String, String>> = BTreeMap::new();

    let mut roots_needed: Vec<PathBuf> = Vec::new();
    let mut query_roots: HashMap<usize, PathBuf> = HashMap::new();

    for (idx, q) in queries.iter().enumerate() {
        if q.query_type == "git" {
            continue;
        }
        let root = match q.path {
            Some(ref p) if !p.trim().is_empty() => resolve_under_cwd(cwd, p),
            _ => cwd.to_path_buf(),
        };
        if !root.exists() {
            results.insert(idx, Err(format!("Path does not exist: {}", root.display())));
            continue;
        }
        if !roots_needed.contains(&root) {
            roots_needed.push(root.clone());
        }
        query_roots.insert(idx, root);
    }

    let mut walked_by_root: HashMap<PathBuf, Arc<Vec<CachedWalkedFile>>> =
        HashMap::with_capacity(roots_needed.len());
    for root in roots_needed {
        let ws = load_or_build_workspace(&root, cwd);
        walked_by_root.insert(root, ws.files.clone());
    }

    let mut content_groups: HashMap<PathBuf, Vec<PreparedContentQuery>> = HashMap::new();
    let mut other_indices: Vec<usize> = Vec::new();

    for (idx, q) in queries.iter().enumerate() {
        if results.contains_key(&idx) {
            continue;
        }
        match q.query_type.as_str() {
            "text" | "regex" => {
                let is_regex = q.query_type == "regex";
                match prepare_content_query(idx, q, is_regex) {
                    Ok(pq) => {
                        let root = query_roots[&idx].clone();
                        content_groups.entry(root).or_default().push(pq);
                    }
                    Err(e) => {
                        results.insert(idx, Err(e));
                    }
                }
            }
            "glob" | "fuzzy" | "git" => {
                other_indices.push(idx);
            }
            other => {
                results.insert(
                    idx,
                    Err(format!(
                        "Unsupported query type {:?}; expected one of text, regex, glob, fuzzy, git",
                        other
                    )),
                );
            }
        }
    }

    for (root, group) in content_groups {
        let files = &walked_by_root[&root];
        for (idx, r) in execute_content_group(files, &group) {
            results.insert(idx, r);
        }
    }

    for idx in other_indices {
        let q = &queries[idx];
        let res = match q.query_type.as_str() {
            "glob" => {
                let root = &query_roots[&idx];
                run_glob_search(root, &walked_by_root[root], q)
            }
            "fuzzy" => {
                let root = &query_roots[&idx];
                run_fuzzy_search(&walked_by_root[root], q)
            }
            "git" => run_readonly_git(cwd, &q.pattern),
            _ => unreachable!(),
        };
        results.insert(idx, res);
    }

    let sections: Vec<String> = queries
        .iter()
        .enumerate()
        .map(|(idx, q)| {
            let header = format!("## Query {} [{}] {}", idx + 1, q.query_type, q.pattern);
            let body = match results.get(&idx) {
                Some(Ok(text)) => text.as_str(),
                Some(Err(err)) => return format!("{header}\nError: {err}"),
                None => "(no matches)",
            };
            format!("{header}\n{body}")
        })
        .collect();

    let per_section_cap = (max_bytes / sections.len().max(1)).max(400);
    let mut combined = sections.join("\n\n");
    if combined.len() > max_bytes {
        let trimmed: Vec<String> = sections
            .into_iter()
            .map(|s| truncate_utf8_bytes(&s, per_section_cap))
            .collect();
        combined = truncate_utf8_bytes(&trimmed.join("\n\n"), max_bytes);
    }

    Ok(FileToolOutput::ok(combined))
}

fn should_skip_walk_entry(path: &Path, name: &str) -> bool {
    if matches!(
        name,
        ".git" | "node_modules" | "target" | ".next" | "dist" | "__pycache__"
    ) {
        return true;
    }
    let normalized = to_posix_string(path);
    normalized.contains("/CoreDevice/DeviceFS")
        || normalized.contains("/Library/Developer/CoreDevice/DeviceFS")
        || normalized.ends_with("CoreDevice/DeviceFS")
}

fn load_or_build_workspace(root: &Path, cwd: &Path) -> Arc<CachedWorkspace> {
    if let Some(cached) = get_workspace(root, cwd) {
        return cached;
    }

    let mut dir_mtimes: Vec<(PathBuf, u128)> = Vec::new();
    let mut raw_paths: Vec<PathBuf> = Vec::new();

    if root.is_file() {
        if let Some(parent) = root.parent() {
            dir_mtimes.push((parent.to_path_buf(), dir_mtime_nanos(parent)));
        }
        raw_paths.push(root.to_path_buf());
    } else {
        let mut builder = WalkBuilder::new(root);
        builder
            .hidden(false)
            .git_ignore(true)
            .git_global(true)
            .git_exclude(true)
            .filter_entry(|entry| {
                let name = entry.file_name().to_string_lossy();
                !should_skip_walk_entry(entry.path(), name.as_ref())
            });

        for entry in builder.build().flatten() {
            let ft = entry.file_type();
            if ft.is_some_and(|t| t.is_dir()) {
                let p = entry.into_path();
                let mt = dir_mtime_nanos(&p);
                dir_mtimes.push((p, mt));
            } else if ft.is_some_and(|t| t.is_file()) {
                raw_paths.push(entry.into_path());
            }
        }
    }

    // Load file bytes once (parallelized when > PARALLEL_FILE_THRESHOLD)
    let build_entry = |abs: PathBuf| -> CachedWalkedFile {
        let rel = abs
            .strip_prefix(cwd)
            .map(to_posix_string)
            .unwrap_or_else(|_| to_posix_string(&abs));
        let file_name = abs
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("")
            .to_string();
        let ext_lower = abs
            .extension()
            .and_then(|e| e.to_str())
            .unwrap_or("")
            .to_ascii_lowercase();
        let meta = fs::metadata(&abs).ok();
        let stamp = meta
            .as_ref()
            .map(FileStamp::from_metadata)
            .unwrap_or(FileStamp {
                len: 0,
                mtime_nanos: 0,
            });
        let content = if stamp.len > 0 && stamp.len <= MAX_SEARCH_FILE_BYTES {
            fs::read(&abs).ok().and_then(|bytes| {
                if memchr(0, &bytes[..bytes.len().min(512)]).is_some() {
                    None
                } else {
                    Some(Arc::<[u8]>::from(bytes))
                }
            })
        } else {
            None
        };
        CachedWalkedFile {
            abs,
            rel,
            file_name,
            ext_lower,
            stamp,
            content,
        }
    };

    let mut files: Vec<CachedWalkedFile> = if raw_paths.len() >= PARALLEL_FILE_THRESHOLD {
        raw_paths.into_par_iter().map(build_entry).collect()
    } else {
        raw_paths.into_iter().map(build_entry).collect()
    };
    files.sort_unstable_by(|a, b| a.rel.cmp(&b.rel));

    let ws = Arc::new(CachedWorkspace {
        root: root.to_path_buf(),
        cwd: cwd.to_path_buf(),
        dir_mtimes,
        files: Arc::new(files),
        last_verified_epoch_ms: now_epoch_ms(),
    });
    put_workspace(ws.clone());
    ws
}

fn dir_mtime_nanos(path: &Path) -> u128 {
    fs::metadata(path)
        .ok()
        .and_then(|m| m.modified().ok())
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map(|d| d.as_nanos())
        .unwrap_or(0)
}

fn prepare_content_query(
    idx: usize,
    query: &SearchQuery,
    is_regex: bool,
) -> Result<PreparedContentQuery, String> {
    if query.pattern.is_empty() {
        return Err("Search pattern must not be empty".to_string());
    }
    let case_sensitive = query.case_sensitive.unwrap_or(true);
    let context_lines = query.context_lines.unwrap_or(0).min(MAX_CONTEXT_LINES);
    let max_results = query
        .max_results
        .unwrap_or(DEFAULT_MAX_RESULTS)
        .clamp(1, MAX_RESULTS_CAP);
    let output_mode = match query.output_mode.as_deref().unwrap_or("content") {
        "files_with_matches" => OutputMode::FilesWithMatches,
        "count" => OutputMode::Count,
        _ => OutputMode::Content,
    };

    let matcher = if !is_regex && case_sensitive {
        CompiledMatcher::LiteralCs(memmem::Finder::new(query.pattern.as_bytes()).into_owned())
    } else {
        let pat = if is_regex {
            query.pattern.clone()
        } else {
            regex::escape(&query.pattern)
        };
        let re = BytesRegexBuilder::new(&pat)
            .case_insensitive(!case_sensitive)
            .multi_line(query.multiline)
            .dot_matches_new_line(query.multiline)
            .build()
            .map_err(|e| format!("Invalid regex pattern: {e}"))?;
        CompiledMatcher::BytesRegex(re)
    };

    let glob_filter = build_optional_glob(query.glob.as_deref())?;

    Ok(PreparedContentQuery {
        idx,
        matcher,
        glob_filter,
        file_type: query.file_type.clone(),
        multiline: query.multiline,
        output_mode,
        context_lines,
        max_results,
        hit_count: AtomicUsize::new(0),
    })
}

fn scan_one_walked_file(
    wf: &CachedWalkedFile,
    group: &[PreparedContentQuery],
) -> Option<Vec<(usize, Vec<String>)>> {
    let bytes = wf.content.as_deref()?;
    let mut file_results: Vec<(usize, Vec<String>)> = Vec::new();

    for (qi, q) in group.iter().enumerate() {
        let current = q.hit_count.load(Ordering::Relaxed);
        if current >= q.max_results {
            continue;
        }
        if !matches_walked_filters(wf, q.glob_filter.as_ref(), q.file_type.as_deref()) {
            continue;
        }
        let remaining = q.max_results - current;
        let hits = scan_bytes_for_query(bytes, &wf.rel, q, remaining);
        if !hits.is_empty() {
            q.hit_count.fetch_add(hits.len(), Ordering::Relaxed);
            file_results.push((qi, hits));
        }
    }

    if file_results.is_empty() {
        None
    } else {
        Some(file_results)
    }
}

fn execute_content_group(
    files: &[CachedWalkedFile],
    group: &[PreparedContentQuery],
) -> Vec<(usize, Result<String, String>)> {
    let per_file_hits: Vec<Vec<(usize, Vec<String>)>> = if files.len() >= PARALLEL_FILE_THRESHOLD {
        files
            .par_iter()
            .filter_map(|wf| scan_one_walked_file(wf, group))
            .collect()
    } else {
        files
            .iter()
            .filter_map(|wf| scan_one_walked_file(wf, group))
            .collect()
    };

    let mut per_query_hits: Vec<Vec<String>> = vec![Vec::new(); group.len()];
    for file_vec in per_file_hits {
        for (qi, hits) in file_vec {
            per_query_hits[qi].extend(hits);
        }
    }

    group
        .iter()
        .enumerate()
        .map(|(qi, q)| {
            let mut hits = std::mem::take(&mut per_query_hits[qi]);
            if hits.is_empty() {
                (q.idx, Ok("(no matches)".to_string()))
            } else {
                let truncated = hits.len() > q.max_results;
                if truncated {
                    hits.truncate(q.max_results);
                }
                let mut out = hits.join("\n");
                if truncated && q.output_mode == OutputMode::Content {
                    out.push_str(&format!("\n... (truncated at maxResults={})", q.max_results));
                }
                (q.idx, Ok(out))
            }
        })
        .collect()
}

fn scan_bytes_for_query(
    bytes: &[u8],
    rel: &str,
    q: &PreparedContentQuery,
    limit: usize,
) -> Vec<String> {
    match q.output_mode {
        OutputMode::FilesWithMatches => {
            let matched = match &q.matcher {
                CompiledMatcher::LiteralCs(finder) => finder.find(bytes).is_some(),
                CompiledMatcher::BytesRegex(re) => re.is_match(bytes),
            };
            if matched {
                vec![rel.to_string()]
            } else {
                Vec::new()
            }
        }
        OutputMode::Count => {
            let count = if q.multiline {
                match &q.matcher {
                    CompiledMatcher::LiteralCs(finder) => finder.find_iter(bytes).count(),
                    CompiledMatcher::BytesRegex(re) => re.find_iter(bytes).count(),
                }
            } else {
                count_matching_lines(bytes, &q.matcher)
            };
            if count > 0 {
                vec![format!("{rel}:{count}")]
            } else {
                Vec::new()
            }
        }
        OutputMode::Content => {
            if q.multiline {
                let mut hits = Vec::new();
                match &q.matcher {
                    CompiledMatcher::LiteralCs(finder) => {
                        for pos in finder.find_iter(bytes).take(limit) {
                            let line_no = memchr_iter(b'\n', &bytes[..pos]).count() + 1;
                            let end = pos + finder.needle().len();
                            let snippet =
                                String::from_utf8_lossy(&bytes[pos..end]).replace('\n', "\\n");
                            hits.push(format!("{rel}:{line_no}: {snippet}"));
                        }
                    }
                    CompiledMatcher::BytesRegex(re) => {
                        for m in re.find_iter(bytes).take(limit) {
                            let line_no = memchr_iter(b'\n', &bytes[..m.start()]).count() + 1;
                            let snippet =
                                String::from_utf8_lossy(m.as_bytes()).replace('\n', "\\n");
                            hits.push(format!("{rel}:{line_no}: {snippet}"));
                        }
                    }
                }
                hits
            } else {
                find_line_matches(bytes, rel, &q.matcher, q.context_lines, limit)
            }
        }
    }
}

fn count_matching_lines(bytes: &[u8], matcher: &CompiledMatcher) -> usize {
    match matcher {
        CompiledMatcher::LiteralCs(finder) => {
            let mut count = 0usize;
            let mut last_line_end = 0usize;
            for pos in finder.find_iter(bytes) {
                if pos < last_line_end {
                    continue;
                }
                count += 1;
                last_line_end = match memchr(b'\n', &bytes[pos..]) {
                    Some(nl) => pos + nl + 1,
                    None => bytes.len(),
                };
            }
            count
        }
        CompiledMatcher::BytesRegex(re) => {
            if !re.is_match(bytes) {
                return 0;
            }
            let mut count = 0usize;
            let mut start = 0usize;
            for nl in memchr_iter(b'\n', bytes) {
                let line = trim_cr(&bytes[start..nl]);
                if re.is_match(line) {
                    count += 1;
                }
                start = nl + 1;
            }
            if start < bytes.len() && re.is_match(trim_cr(&bytes[start..])) {
                count += 1;
            }
            count
        }
    }
}

fn find_line_matches(
    bytes: &[u8],
    rel: &str,
    matcher: &CompiledMatcher,
    context_lines: usize,
    limit: usize,
) -> Vec<String> {
    let first_match = match matcher {
        CompiledMatcher::LiteralCs(finder) => finder.find(bytes),
        CompiledMatcher::BytesRegex(re) => re.find(bytes).map(|m| m.start()),
    };
    let Some(first_pos) = first_match else {
        return Vec::new();
    };

    if context_lines == 0 {
        let mut hits = Vec::new();
        match matcher {
            CompiledMatcher::LiteralCs(finder) => {
                let mut prev_pos = 0usize;
                let mut line_no = 1usize;
                let mut last_line_end = 0usize;
                for pos in finder.find_iter(bytes) {
                    if pos < last_line_end {
                        continue;
                    }
                    line_no += memchr_iter(b'\n', &bytes[prev_pos..pos]).count();
                    prev_pos = pos;
                    let line_start = memchr::memrchr(b'\n', &bytes[..pos])
                        .map(|i| i + 1)
                        .unwrap_or(0);
                    let line_end = memchr(b'\n', &bytes[pos..])
                        .map(|i| pos + i)
                        .unwrap_or(bytes.len());
                    let line_bytes = trim_cr(&bytes[line_start..line_end]);
                    hits.push(format!(
                        "{rel}:{line_no}: {}",
                        String::from_utf8_lossy(line_bytes)
                    ));
                    last_line_end = (line_end + 1).min(bytes.len());
                    if hits.len() >= limit {
                        break;
                    }
                }
            }
            CompiledMatcher::BytesRegex(re) => {
                let mut line_start = memchr::memrchr(b'\n', &bytes[..first_pos])
                    .map(|i| i + 1)
                    .unwrap_or(0);
                let mut line_no = memchr_iter(b'\n', &bytes[..line_start]).count() + 1;
                while line_start < bytes.len() && hits.len() < limit {
                    let line_end = memchr(b'\n', &bytes[line_start..])
                        .map(|i| line_start + i)
                        .unwrap_or(bytes.len());
                    let line_bytes = trim_cr(&bytes[line_start..line_end]);
                    if re.is_match(line_bytes) {
                        hits.push(format!(
                            "{rel}:{line_no}: {}",
                            String::from_utf8_lossy(line_bytes)
                        ));
                    }
                    line_start = line_end + 1;
                    line_no += 1;
                }
            }
        }
        return hits;
    }

    let mut lines: Vec<&[u8]> = Vec::new();
    let mut start = 0usize;
    for nl in memchr_iter(b'\n', bytes) {
        lines.push(trim_cr(&bytes[start..nl]));
        start = nl + 1;
    }
    if start < bytes.len() {
        lines.push(trim_cr(&bytes[start..]));
    }

    let mut hits = Vec::new();
    for (i, line) in lines.iter().enumerate() {
        let matched = match matcher {
            CompiledMatcher::LiteralCs(finder) => finder.find(line).is_some(),
            CompiledMatcher::BytesRegex(re) => re.is_match(line),
        };
        if matched {
            let lo = i.saturating_sub(context_lines);
            let hi = (i + context_lines).min(lines.len() - 1);
            let mut block = String::new();
            for (j, line_bytes) in lines.iter().enumerate().take(hi + 1).skip(lo) {
                let sep = if j == i { ':' } else { '-' };
                if !block.is_empty() {
                    block.push('\n');
                }
                block.push_str(&format!(
                    "{rel}{}{sep} {}",
                    j + 1,
                    String::from_utf8_lossy(line_bytes)
                ));
            }
            hits.push(block);
            if hits.len() >= limit {
                break;
            }
        }
    }
    hits
}

#[inline]
fn trim_cr(line: &[u8]) -> &[u8] {
    line.strip_suffix(b"\r").unwrap_or(line)
}

// ---------------------------------------------------------------------------
// glob search
// ---------------------------------------------------------------------------

fn run_glob_search(
    search_root: &Path,
    files: &[CachedWalkedFile],
    query: &SearchQuery,
) -> Result<String, String> {
    if query.pattern.is_empty() {
        return Err("Glob pattern must not be empty".to_string());
    }
    let matcher = compile_glob(&query.pattern)?;
    let max_results = query
        .max_results
        .unwrap_or(DEFAULT_MAX_RESULTS)
        .clamp(1, MAX_RESULTS_CAP);
    let sort_by_mtime = query.sort_by.as_deref() == Some("mtime");
    let ft = query.file_type.as_deref();

    let mut matched: Vec<(&str, u128)> = files
        .iter()
        .filter(|wf| matches_walked_filters(wf, None, ft))
        .filter(|wf| {
            let rel_match = wf
                .abs
                .strip_prefix(search_root)
                .map(|p| matcher.is_match(p))
                .unwrap_or(false);
            rel_match || matcher.is_match(&wf.rel) || matcher.is_match(&wf.file_name)
        })
        .map(|wf| (wf.rel.as_str(), wf.stamp.mtime_nanos))
        .collect();

    if sort_by_mtime {
        matched.sort_unstable_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(b.0)));
    } else {
        // files is already sorted by rel path
    }

    if matched.is_empty() {
        return Ok("(no matches)".to_string());
    }

    let truncated = matched.len() > max_results;
    let shown: Vec<&str> = matched.into_iter().take(max_results).map(|(p, _)| p).collect();
    let mut out = shown.join("\n");
    if truncated {
        out.push_str(&format!("\n... (truncated at maxResults={max_results})"));
    }
    Ok(out)
}

// ---------------------------------------------------------------------------
// fuzzy path search (zero-alloc ASCII fast path)
// ---------------------------------------------------------------------------

fn run_fuzzy_search(files: &[CachedWalkedFile], query: &SearchQuery) -> Result<String, String> {
    let needle = query.pattern.trim();
    if needle.is_empty() {
        return Err("Fuzzy pattern must not be empty".to_string());
    }
    let max_results = query
        .max_results
        .unwrap_or(DEFAULT_MAX_RESULTS)
        .clamp(1, MAX_RESULTS_CAP);
    let ft = query.file_type.as_deref();

    let mut scored: Vec<(i64, &str)> = files
        .iter()
        .filter(|wf| matches_walked_filters(wf, None, ft))
        .filter_map(|wf| fuzzy_score(needle, &wf.rel).map(|s| (s, wf.rel.as_str())))
        .collect();

    scored.sort_unstable_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.cmp(b.1)));

    if scored.is_empty() {
        return Ok("(no matches)".to_string());
    }

    let lines: Vec<&str> = scored.into_iter().take(max_results).map(|(_, r)| r).collect();
    Ok(lines.join("\n"))
}

pub fn fuzzy_score(pattern: &str, candidate: &str) -> Option<i64> {
    if pattern.is_ascii() && candidate.is_ascii() {
        return fuzzy_score_ascii(pattern.as_bytes(), candidate.as_bytes());
    }
    let pat_lower: Vec<char> = pattern.to_lowercase().chars().collect();
    let cand_lower: Vec<char> = candidate.to_lowercase().chars().collect();
    if pat_lower.is_empty() {
        return Some(0);
    }

    let mut pi = 0usize;
    let mut score: i64 = 0;
    let mut consecutive = 0i64;
    let basename_start = candidate.rfind('/').map(|i| i + 1).unwrap_or(0);

    for (ci, &ch) in cand_lower.iter().enumerate() {
        if pi < pat_lower.len() && ch == pat_lower[pi] {
            score += 10;
            if ci >= basename_start {
                score += 15;
            }
            if ci == 0 || matches!(cand_lower[ci - 1], '/' | '_' | '-' | '.') {
                score += 12;
            }
            consecutive += 1;
            score += consecutive * 4;
            pi += 1;
        } else {
            consecutive = 0;
        }
    }

    if pi < pat_lower.len() {
        return None;
    }
    if candidate.to_lowercase().contains(&pattern.to_lowercase()) {
        score += 40;
    }
    score -= (candidate.len() as i64) / 2;
    Some(score)
}

#[inline]
fn fuzzy_score_ascii(pat: &[u8], cand: &[u8]) -> Option<i64> {
    if pat.is_empty() {
        return Some(0);
    }
    if pat.len() > cand.len() {
        return None;
    }
    let mut pi = 0usize;
    let mut score: i64 = 0;
    let mut consecutive = 0i64;
    let basename_start = memchr::memrchr(b'/', cand).map(|i| i + 1).unwrap_or(0);

    let mut target = pat[0].to_ascii_lowercase();
    for (ci, &b) in cand.iter().enumerate() {
        if b.to_ascii_lowercase() == target {
            score += 10;
            if ci >= basename_start {
                score += 15;
            }
            if ci == 0 || matches!(cand[ci - 1], b'/' | b'_' | b'-' | b'.') {
                score += 12;
            }
            consecutive += 1;
            score += consecutive * 4;
            pi += 1;
            if pi == pat.len() {
                break;
            }
            target = pat[pi].to_ascii_lowercase();
        } else {
            consecutive = 0;
        }
    }

    if pi < pat.len() {
        return None;
    }
    if contains_ascii_case_insensitive(cand, pat) {
        score += 40;
    }
    score -= (cand.len() as i64) / 2;
    Some(score)
}

#[inline]
fn contains_ascii_case_insensitive(hay: &[u8], needle: &[u8]) -> bool {
    if needle.is_empty() {
        return true;
    }
    if needle.len() > hay.len() {
        return false;
    }
    let first = needle[0].to_ascii_lowercase();
    for i in 0..=(hay.len() - needle.len()) {
        if hay[i].to_ascii_lowercase() == first
            && hay[i..i + needle.len()].eq_ignore_ascii_case(needle)
        {
            return true;
        }
    }
    false
}

// ---------------------------------------------------------------------------
// read-only git search
// ---------------------------------------------------------------------------

const READONLY_GIT_SUBCOMMANDS: &[&str] = &[
    "status",
    "diff",
    "log",
    "show",
    "branch",
    "rev-parse",
    "ls-files",
    "blame",
    "shortlog",
    "describe",
    "tag",
    "remote",
];

const FORBIDDEN_GIT_FLAGS: &[&str] = &[
    "-c",
    "--config",
    "--config-env",
    "--exec-path",
    "--ext-diff",
    "--textconv",
    "--output",
    "--exec",
    "--upload-pack",
    "--git-dir",
    "--work-tree",
    "-d",
    "-D",
    "--delete",
    "--force",
    "-f",
    "--move",
    "-m",
    "-M",
];

fn run_readonly_git(cwd: &Path, pattern: &str) -> Result<String, String> {
    let raw_tokens = tokenize_args(pattern.trim())?;
    let tokens: &[String] = if raw_tokens.first().map(String::as_str) == Some("git") {
        &raw_tokens[1..]
    } else {
        &raw_tokens[..]
    };
    if tokens.is_empty() {
        return Err("Empty git query. Example: 'status --short' or 'log -n 5 --oneline'".to_string());
    }

    let subcmd = tokens[0].as_str();
    if !READONLY_GIT_SUBCOMMANDS.contains(&subcmd) {
        return Err(format!(
            "Disallowed git subcommand {:?}. Only read-only subcommands are permitted: {}",
            subcmd,
            READONLY_GIT_SUBCOMMANDS.join(", ")
        ));
    }

    for tok in &tokens[1..] {
        let flag_name = tok.split('=').next().unwrap_or(tok);
        if FORBIDDEN_GIT_FLAGS.contains(&flag_name) {
            return Err(format!("Disallowed git flag {:?} in read-only git query", tok));
        }
    }

    let output = std::process::Command::new("git")
        .args(tokens)
        .current_dir(cwd)
        .env("GIT_PAGER", "cat")
        .env("GIT_TERMINAL_PROMPT", "0")
        .output()
        .map_err(|e| format!("Failed to execute git: {e}"))?;

    let mut text = String::from_utf8_lossy(&output.stdout).into_owned();
    let stderr = String::from_utf8_lossy(&output.stderr);
    if !output.status.success() {
        return Err(format!(
            "git exited with {}: {}",
            output.status.code().unwrap_or(-1),
            if stderr.is_empty() {
                text
            } else {
                stderr.into_owned()
            }
        ));
    }
    if text.is_empty() && !stderr.is_empty() {
        text = stderr.into_owned();
    }
    if text.trim().is_empty() {
        Ok("(no output)".to_string())
    } else {
        Ok(text.trim_end().to_string())
    }
}

fn tokenize_args(input: &str) -> Result<Vec<String>, String> {
    let mut tokens = Vec::new();
    let mut cur = String::new();
    let mut quote: Option<char> = None;
    let mut escape = false;

    for ch in input.chars() {
        if escape {
            cur.push(ch);
            escape = false;
            continue;
        }
        if ch == '\\' && quote != Some('\'') {
            escape = true;
            continue;
        }
        if let Some(q) = quote {
            if ch == q {
                quote = None;
            } else {
                cur.push(ch);
            }
            continue;
        }
        if ch == '\'' || ch == '"' {
            quote = Some(ch);
            continue;
        }
        if ch.is_whitespace() {
            if !cur.is_empty() {
                tokens.push(std::mem::take(&mut cur));
            }
            continue;
        }
        cur.push(ch);
    }

    if quote.is_some() {
        return Err("Unterminated quote in git query".to_string());
    }
    if !cur.is_empty() {
        tokens.push(cur);
    }
    Ok(tokens)
}

fn build_optional_glob(glob: Option<&str>) -> Result<Option<GlobMatcher>, String> {
    match glob.map(str::trim).filter(|s| !s.is_empty()) {
        Some(g) => compile_glob(g).map(Some),
        None => Ok(None),
    }
}

fn compile_glob(pattern: &str) -> Result<GlobMatcher, String> {
    Glob::new(pattern)
        .map(|g| g.compile_matcher())
        .map_err(|e| format!("Invalid glob pattern {:?}: {e}", pattern))
}

#[inline]
fn matches_walked_filters(
    wf: &CachedWalkedFile,
    glob_filter: Option<&GlobMatcher>,
    file_type: Option<&str>,
) -> bool {
    if let Some(matcher) = glob_filter {
        if !matcher.is_match(&wf.rel) && !matcher.is_match(&wf.file_name) {
            return false;
        }
    }
    if let Some(ft) = file_type.map(str::trim).filter(|s| !s.is_empty()) {
        let allowed = file_type_extensions(ft);
        if !allowed.is_empty() {
            if !allowed.contains(&wf.ext_lower.as_str()) {
                return false;
            }
        } else if wf.ext_lower != ft.trim_start_matches('.').to_ascii_lowercase() {
            return false;
        }
    }
    true
}

fn file_type_extensions(ft: &str) -> &'static [&'static str] {
    match ft.to_ascii_lowercase().as_str() {
        "rust" | "rs" => &["rs"],
        "ts" | "typescript" => &["ts", "tsx", "mts", "cts"],
        "js" | "javascript" => &["js", "jsx", "mjs", "cjs"],
        "py" | "python" => &["py", "pyi"],
        "go" => &["go"],
        "java" => &["java"],
        "c" => &["c", "h"],
        "cpp" | "c++" => &["cpp", "cc", "cxx", "hpp", "hh", "hxx", "h"],
        "md" | "markdown" => &["md", "markdown"],
        "json" => &["json", "jsonc"],
        "yaml" | "yml" => &["yaml", "yml"],
        "toml" => &["toml"],
        "html" => &["html", "htm"],
        "css" => &["css", "scss", "less"],
        "sh" | "shell" | "bash" | "zsh" => &["sh", "bash", "zsh"],
        _ => &[],
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn skips_default_dirs_and_coredevice_devicefs_mount() {
        assert!(should_skip_walk_entry(Path::new("/repo/.git"), ".git"));
        assert!(should_skip_walk_entry(
            Path::new("/repo/node_modules"),
            "node_modules"
        ));
        assert!(should_skip_walk_entry(
            Path::new("/Users/me/Library/Developer/CoreDevice/DeviceFS"),
            "DeviceFS"
        ));
        assert!(should_skip_walk_entry(
            Path::new("/Users/me/Library/Developer/CoreDevice/DeviceFS/iphone-1"),
            "iphone-1"
        ));
        assert!(should_skip_walk_entry(
            Path::new("CoreDevice/DeviceFS"),
            "DeviceFS"
        ));
        assert!(!should_skip_walk_entry(
            Path::new("/Users/me/Library/Developer/Xcode"),
            "Xcode"
        ));
    }

    #[test]
    fn load_or_build_workspace_skips_coredevice_devicefs_files() {
        let dir = tempfile::tempdir().unwrap();
        let good = dir.path().join("src/main.rs");
        let bad = dir
            .path()
            .join("Library/Developer/CoreDevice/DeviceFS/mounted/secret.txt");
        fs::create_dir_all(good.parent().unwrap()).unwrap();
        fs::create_dir_all(bad.parent().unwrap()).unwrap();
        fs::write(&good, "fn main() {}").unwrap();
        fs::write(&bad, "should_never_be_walked").unwrap();

        let ws = load_or_build_workspace(dir.path(), dir.path());
        let rels: Vec<&str> = ws.files.iter().map(|f| f.rel.as_str()).collect();
        assert!(rels.contains(&"src/main.rs"), "expected src/main.rs in {rels:?}");
        assert!(
            !rels.iter().any(|p| p.contains("CoreDevice/DeviceFS")),
            "CoreDevice/DeviceFS should be skipped, got {rels:?}"
        );
    }
}
