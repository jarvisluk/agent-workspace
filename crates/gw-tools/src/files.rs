use std::collections::{BTreeMap, HashMap, HashSet};
use std::fmt::Write as FmtWrite;
use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use base64::Engine;
use memchr::{memchr, memchr_iter, memmem};
use regex::bytes::Regex as BytesRegex;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::cache::{
    get_line_index, get_outline, invalidate_path, put_line_index, put_outline, CachedOutline,
    FileLineIndex, FileStamp,
};
use crate::path_utils::{parse_absolute_tool_path, resolve_cwd, resolve_under_cwd, to_posix_string};

pub const MAX_READ_LINES: usize = 800;
pub const MAX_READ_BYTES: usize = 46_080;
pub const MAX_FILE_SIZE_BYTES: u64 = 100 * 1024 * 1024;
pub const DEFAULT_SLICE_MAX_CHARS: usize = 24_000;
pub const MAX_SLICE_BYTES: usize = 32_768;
pub const DEFAULT_VERIFY_TIMEOUT_SEC: u64 = 45;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InlineMediaItem {
    #[serde(rename = "mimeType")]
    pub mime_type: String,
    pub data: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileToolOutput {
    pub text: String,
    #[serde(default)]
    pub images: Vec<InlineMediaItem>,
    #[serde(default)]
    pub is_error: bool,
}

impl FileToolOutput {
    pub fn ok(text: impl Into<String>) -> Self {
        Self {
            text: text.into(),
            images: Vec::new(),
            is_error: false,
        }
    }

    pub fn err(text: impl Into<String>) -> Self {
        Self {
            text: text.into(),
            images: Vec::new(),
            is_error: true,
        }
    }
}

// ---------------------------------------------------------------------------
// read_file (mtime-validated checkpoint index + pread ranged I/O)
// ---------------------------------------------------------------------------

pub fn execute_read_file(args: &Value) -> Result<FileToolOutput, String> {
    let raw_path = args.get("Path").and_then(Value::as_str).unwrap_or("");
    let resolved = parse_absolute_tool_path(raw_path)?;

    let start_line_arg = parse_optional_i64(args.get("StartLine"), "StartLine")?;
    let end_line_arg = parse_optional_i64(args.get("EndLine"), "EndLine")?;
    let byte_offset_arg = parse_optional_i64(args.get("ByteOffset"), "ByteOffset")?;

    if let Some(s) = start_line_arg {
        if s < 1 {
            return Err(format!("invalid StartLine {s}: must be at least 1"));
        }
    }
    if let Some(e) = end_line_arg {
        if e < 1 {
            return Err(format!("invalid EndLine {e}: must be at least 1"));
        }
    }
    if let (Some(s), Some(e)) = (start_line_arg, end_line_arg) {
        if s > e {
            return Err(format!(
                "invalid line range: StartLine {s} is greater than EndLine {e}"
            ));
        }
    }
    if let Some(b) = byte_offset_arg {
        if b < 0 {
            return Err(format!("invalid ByteOffset {b}: must be non-negative"));
        }
    }

    let meta = fs::metadata(&resolved).map_err(|e| match e.kind() {
        std::io::ErrorKind::NotFound => "file does not exist".to_string(),
        std::io::ErrorKind::PermissionDenied => {
            format!("failed to access file: stat {}: permission denied", resolved.display())
        }
        _ => format!("failed to access file: stat {}: {e}", resolved.display()),
    })?;

    if meta.is_dir() {
        return Err("path is a directory, not a file".to_string());
    }
    if !meta.is_file() {
        return Err("path is a device, pipe, or socket, not a standard file".to_string());
    }
    let file_len = meta.len();
    if file_len > MAX_FILE_SIZE_BYTES {
        let mb = file_len as f64 / (1024.0 * 1024.0);
        return Err(format!(
            "cannot read {:?}: file size ({file_len} bytes / {:.1} MB) exceeds the 100 MB limit",
            resolved.display().to_string(),
            mb
        ));
    }
    if file_len == 0 {
        return Ok(FileToolOutput::ok("File is empty"));
    }

    let stamp = FileStamp::from_metadata(&meta);

    // Ultra-fast path: mtime+size-validated sparse checkpoint index + exact ranged pread!
    if let Some(idx) = get_line_index(&resolved, stamp) {
        return read_file_using_index(
            &resolved,
            &idx,
            start_line_arg,
            end_line_arg,
            byte_offset_arg,
        );
    }

    // Cold path: read file once, detect media/UTF-16/binary, build & cache sparse index
    let raw = fs::read(&resolved).map_err(|e| match e.kind() {
        std::io::ErrorKind::PermissionDenied => {
            format!("failed to read file: open {}: permission denied", resolved.display())
        }
        _ => format!("failed to read file: {e}"),
    })?;

    if let Some(mime) = sniff_multimodal_mime(&raw, &resolved) {
        let b64 = base64::engine::general_purpose::STANDARD.encode(&raw);
        return Ok(FileToolOutput {
            text: format!("Showing binary file of type {mime}"),
            images: vec![InlineMediaItem {
                mime_type: mime.to_string(),
                data: b64,
            }],
            is_error: false,
        });
    }

    if let Some(idx) = FileLineIndex::build(stamp, &raw) {
        let idx = Arc::new(idx);
        put_line_index(resolved.clone(), idx.clone());
        let content_bytes = &raw[idx.content_offset..idx.content_offset + idx.effective_len];
        return render_read_file_window(
            &resolved,
            content_bytes,
            idx.total_lines,
            idx.trailing_newline,
            raw.len(),
            1,
            start_line_arg,
            end_line_arg,
            byte_offset_arg,
        );
    }

    // Fallback for UTF-16 or empty-after-BOM or binary files
    let text = decode_text_strict(&raw, &resolved)?;
    if text.is_empty() {
        return Ok(FileToolOutput::ok("File is empty"));
    }
    let trailing_newline = text.ends_with('\n');
    let eff = if trailing_newline {
        &text.as_bytes()[..text.len() - 1]
    } else {
        text.as_bytes()
    };
    let total = count_newlines_simd(eff) + 1;
    render_read_file_window(
        &resolved,
        eff,
        total,
        trailing_newline,
        raw.len(),
        1,
        start_line_arg,
        end_line_arg,
        byte_offset_arg,
    )
}

fn read_file_using_index(
    resolved: &Path,
    idx: &FileLineIndex,
    start_line_arg: Option<i64>,
    end_line_arg: Option<i64>,
    byte_offset_arg: Option<i64>,
) -> Result<FileToolOutput, String> {
    let total = idx.total_lines;
    let start = (start_line_arg.unwrap_or(1) as usize).min(total);
    let mut end = end_line_arg
        .map(|e| (e as usize).min(total))
        .unwrap_or(total);
    end = end.min(start + MAX_READ_LINES - 1);

    let (seek_start, seek_end, seek_start_line) = idx.enclosing_byte_range(start, end);
    let byte_len = seek_end.saturating_sub(seek_start);

    let buf = read_file_range(resolved, (idx.content_offset + seek_start) as u64, byte_len)
        .map_err(|e| format!("failed to read file: {e}"))?;

    render_read_file_window(
        resolved,
        &buf,
        total,
        idx.trailing_newline,
        idx.stamp.len as usize,
        seek_start_line,
        Some(start as i64),
        Some(end as i64),
        byte_offset_arg,
    )
}

#[allow(clippy::too_many_arguments)]
fn render_read_file_window(
    resolved: &Path,
    chunk_bytes: &[u8],
    total: usize,
    trailing_newline: bool,
    full_file_len: usize,
    chunk_first_line: usize,
    start_line_arg: Option<i64>,
    end_line_arg: Option<i64>,
    byte_offset_arg: Option<i64>,
) -> Result<FileToolOutput, String> {
    let start = (start_line_arg.unwrap_or(1) as usize).min(total);
    let mut end = end_line_arg
        .map(|e| (e as usize).min(total))
        .unwrap_or(total);
    end = end.min(start + MAX_READ_LINES - 1);

    let mut slice_start = 0usize;
    let mut slice_end = chunk_bytes.len();
    let rel_start = start - chunk_first_line + 1;
    let rel_end = end - chunk_first_line + 1;

    if rel_start > 1 || end < total {
        for (line_idx, nl) in (1usize..).zip(memchr_iter(b'\n', chunk_bytes)) {
            if line_idx == rel_start - 1 {
                slice_start = nl + 1;
            }
            if line_idx == rel_end {
                slice_end = nl;
                break;
            }
        }
    }

    let window = &chunk_bytes[slice_start..slice_end];
    if memchr(0, window).is_some() {
        return Err(format!(
            "file {:?} appears to be a binary file (application/octet-stream, {full_file_len} bytes) and cannot be read as text",
            resolved.display().to_string()
        ));
    }
    let window_str = std::str::from_utf8(window).map_err(|_| {
        format!(
            "file {:?} appears to be a binary file (text/plain; charset=utf-8, {full_file_len} bytes) and cannot be read as text",
            resolved.display().to_string()
        )
    })?;

    let mut blob = String::with_capacity(window_str.len() + (end - start + 1) * 8);
    for (idx, line) in window_str.split('\n').enumerate() {
        if idx > 0 {
            blob.push('\n');
        }
        let _ = write!(blob, "{}: {line}", start + idx);
    }

    let offset = byte_offset_arg.unwrap_or(0) as usize;
    let blob_len = blob.len();
    if offset > blob_len {
        return Err(format!(
            "invalid ByteOffset: offset {offset} is beyond the content length ({blob_len} bytes) of lines {start}-{end}"
        ));
    }

    let (mut body, byte_end, truncated) = slice_utf8_rendered_blob(&blob, offset, MAX_READ_BYTES);
    if !truncated && !trailing_newline && end == total {
        body.push_str("\n(no newline at end of file)");
    }

    let header = if offset == 0 && !truncated {
        format!("Showing lines {start}-{end} of {total}")
    } else {
        let mut h = format!(
            "Partial read (lines {start}-{end} of {total}). Showing bytes {offset}-{byte_end} of {blob_len} in this line range"
        );
        if truncated {
            h.push_str(&format!(
                ", truncated at the {MAX_READ_BYTES}-byte limit. To read the rest of this line range, call this tool again with the same StartLine and EndLine and ByteOffset={byte_end}"
            ));
        }
        h.push('.');
        h
    };

    Ok(FileToolOutput::ok(format!("{header}\n{body}")))
}

fn read_file_range(path: &Path, offset: u64, len: usize) -> std::io::Result<Vec<u8>> {
    #[cfg(unix)]
    let file = File::open(path)?;
    #[cfg(not(unix))]
    let mut file = File::open(path)?;
    let mut buf = vec![0u8; len];
    #[cfg(unix)]
    {
        use std::os::unix::fs::FileExt;
        let mut read_total = 0;
        while read_total < len {
            let n = file.read_at(&mut buf[read_total..], offset + read_total as u64)?;
            if n == 0 {
                break;
            }
            read_total += n;
        }
        buf.truncate(read_total);
    }
    #[cfg(not(unix))]
    {
        file.seek(SeekFrom::Start(offset))?;
        let mut read_total = 0;
        while read_total < len {
            let n = file.read(&mut buf[read_total..])?;
            if n == 0 {
                break;
            }
            read_total += n;
        }
        buf.truncate(read_total);
    }
    Ok(buf)
}

// ---------------------------------------------------------------------------
// write_file
// ---------------------------------------------------------------------------

pub fn execute_write_file(args: &Value) -> Result<FileToolOutput, String> {
    let raw_path = args.get("Path").and_then(Value::as_str).unwrap_or("");
    let target_path = parse_absolute_tool_path(raw_path)?;
    let content = args
        .get("Content")
        .and_then(Value::as_str)
        .ok_or_else(|| "Content is required".to_string())?;
    let overwrite = args.get("Overwrite").and_then(Value::as_bool).unwrap_or(false);
    let append = args.get("Append").and_then(Value::as_bool).unwrap_or(false);

    if overwrite && append {
        return Err("Overwrite and Append cannot both be true".to_string());
    }

    let existing_meta = match fs::metadata(&target_path) {
        Ok(m) => Some(m),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
        Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => {
            return Err(format!("open {raw_path}: permission denied"));
        }
        Err(e) => return Err(e.to_string()),
    };

    if let Some(ref m) = existing_meta {
        if m.is_dir() {
            return Err(format!("{raw_path} is a directory, not a file"));
        }
    }

    if let Some(parent) = target_path.parent() {
        fs::create_dir_all(parent)
            .map_err(|e| format!("mkdir {}: {e}", parent.display()))?;
    }

    if existing_meta.is_some() {
        if !overwrite && !append {
            return Err(format!(
                "{raw_path} already exists. To overwrite it, retry with Overwrite=true. To edit it, view its contents first and use a code edit tool. Otherwise, choose a different file name"
            ));
        }
        if append {
            if !content.is_empty() {
                let mut existing = fs::read(&target_path)
                    .map_err(|e| format!("open {raw_path}: {e}"))?;
                if !existing.is_empty() && *existing.last().unwrap() != b'\n' {
                    existing.push(b'\n');
                }
                existing.extend_from_slice(content.as_bytes());
                write_in_place_preserving_mode(&target_path, &existing)
                    .map_err(|e| format!("open {raw_path}: {e}"))?;
            }
        } else {
            write_in_place_preserving_mode(&target_path, content.as_bytes())
                .map_err(|e| format!("open {raw_path}: {e}"))?;
        }
    } else {
        fs::write(&target_path, content.as_bytes())
            .map_err(|e| format!("open {raw_path}: {e}"))?;
    }

    invalidate_path(&target_path);
    Ok(FileToolOutput::ok("Created file."))
}

// ---------------------------------------------------------------------------
// edit_file (single-file deterministic exact replacement, agy semantics)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
struct EditSpec {
    label: String,
    target: String,
    replacement: String,
}

pub fn execute_edit_file(args: &Value) -> Result<FileToolOutput, String> {
    let raw_path = args.get("Path").and_then(Value::as_str).unwrap_or("");
    let clean_path = parse_absolute_tool_path(raw_path)?;
    let (specs, multi) = collect_edit_specs(args)?;

    let lmeta = fs::symlink_metadata(&clean_path).map_err(|_| {
        format!(
            "{} does not exist; the file may have been moved, renamed, or deleted",
            clean_path.display()
        )
    })?;
    let meta = fs::metadata(&clean_path).map_err(|e| match e.kind() {
        std::io::ErrorKind::NotFound => format!(
            "{} does not exist; the file may have been moved, renamed, or deleted",
            clean_path.display()
        ),
        std::io::ErrorKind::PermissionDenied => {
            format!("open {}: permission denied", clean_path.display())
        }
        _ => e.to_string(),
    })?;

    if lmeta.file_type().is_symlink() && !meta.is_file() {
        return Err(format!(
            "{} does not exist; the file may have been moved, renamed, or deleted",
            clean_path.display()
        ));
    }
    if meta.is_dir() {
        return Err(format!("{} is a directory, not a file", clean_path.display()));
    }
    if !meta.is_file() {
        return Err(format!(
            "{} is a device, pipe, or socket, not a standard file",
            clean_path.display()
        ));
    }

    let raw_bytes = fs::read(&clean_path)
        .map_err(|e| format!("failed to read file: {e}"))?;
    let (encoding, content) = decode_editable_text(&raw_bytes)?;
    let eol_mode = detect_eol_mode(&content);
    let (hay, index_map) = build_crlf_haystack(&content);

    let mut grouped: BTreeMap<String, Vec<usize>> = BTreeMap::new();
    for (idx, spec) in specs.iter().enumerate() {
        grouped.entry(spec.target.clone()).or_default().push(idx);
    }

    let mut failures: Vec<(usize, String)> = Vec::new();
    let mut ranges: Vec<(usize, usize, usize)> = Vec::new();
    let mut active_specs: Vec<usize> = Vec::new();

    for indices in grouped.values() {
        let first_idx = indices[0];
        let mut distinct_repl: HashSet<&str> = HashSet::new();
        for &i in indices {
            distinct_repl.insert(&specs[i].replacement);
        }
        if distinct_repl.len() > 1 {
            let second_idx = indices[1];
            failures.push((
                first_idx,
                format!(
                    "edits {} and {} have the same Target but different Replacements; keep one",
                    first_idx + 1,
                    second_idx + 1
                ),
            ));
            continue;
        }
        let needle = specs[first_idx].target.replace("\r\n", "\n");
        let hits = find_non_overlapping_simd(hay.as_bytes(), needle.as_bytes());
        if hits.is_empty() {
            let msg = "target content not found in the file; the Target must exactly match existing file text, including whitespace";
            failures.push((
                first_idx,
                if multi {
                    format!("{}: {msg}", specs[first_idx].label)
                } else {
                    msg.to_string()
                },
            ));
            continue;
        }
        active_specs.push(first_idx);
        for start in hits {
            ranges.push((first_idx, start, start + needle.len()));
        }
    }

    let mut ordered = ranges.clone();
    ordered.sort_by_key(|&(si, s, e)| (s, e, si));
    let mut conflict_failures: Vec<String> = Vec::new();
    let mut reported_conflicts: HashSet<(usize, usize)> = HashSet::new();

    for pair in ordered.windows(2) {
        let (prev_si, prev_start, prev_end) = pair[0];
        let (cur_si, cur_start, _cur_end) = pair[1];
        if prev_si == cur_si || cur_start >= prev_end {
            continue;
        }
        let lo = prev_si.min(cur_si);
        let hi = prev_si.max(cur_si);
        if !reported_conflicts.insert((lo, hi)) {
            continue;
        }
        let line_no = count_newlines_simd(&hay.as_bytes()[..cur_start]) + 1;
        let prev_in_cur = specs[cur_si].target.contains(&specs[prev_si].target);
        let cur_in_prev = specs[prev_si].target.contains(&specs[cur_si].target);
        if prev_in_cur && !cur_in_prev {
            let p_line = count_newlines_simd(&hay.as_bytes()[..prev_start]) + 1;
            conflict_failures.push(format!(
                "edit {}'s Target is inside edit {}'s Target (line {p_line}); make edit {}'s change in edit {}'s Replacement and remove edit {}",
                prev_si + 1,
                cur_si + 1,
                prev_si + 1,
                cur_si + 1,
                prev_si + 1
            ));
        } else if cur_in_prev && !prev_in_cur {
            conflict_failures.push(format!(
                "edit {}'s Target is inside edit {}'s Target (line {line_no}); make edit {}'s change in edit {}'s Replacement and remove edit {}",
                cur_si + 1,
                prev_si + 1,
                cur_si + 1,
                prev_si + 1,
                cur_si + 1
            ));
        } else {
            conflict_failures.push(format!(
                "edits {} and {} overlap at line {line_no}; combine them into one edit",
                lo + 1,
                hi + 1
            ));
        }
    }

    failures.sort_by_key(|(idx, _)| *idx);
    let mut all_failures: Vec<String> = failures.into_iter().map(|(_, s)| s).collect();
    all_failures.extend(conflict_failures);

    if !all_failures.is_empty() {
        let bullets = all_failures
            .iter()
            .map(|f| format!("- {f}"))
            .collect::<Vec<_>>()
            .join("\n");
        return Err(format!(
            "no edits were applied; fix these and send all the edits again:\n{bullets}"
        ));
    }

    let mut desc_ranges = ranges.clone();
    desc_ranges.sort_by_key(|a| std::cmp::Reverse(a.1));

    let mut out = content.clone();
    for (spec_idx, hay_start, hay_end) in &desc_ranges {
        let raw_start = index_map[*hay_start];
        let raw_end = index_map[*hay_end];
        let repl = normalize_replacement(&specs[*spec_idx].replacement, eol_mode);
        out.replace_range(raw_start..raw_end, &repl);
    }

    let total_replacements = ranges.len();
    let first_raw_idx = ranges
        .iter()
        .map(|(_, s, _)| index_map[*s])
        .min()
        .unwrap_or(0);
    let start_line = count_newlines_simd(&content.as_bytes()[..first_raw_idx]) + 1;
    let (added, removed) = compute_line_diff_counts(&content, &out);

    let encoded = encode_editable_text(encoding, &out);
    write_in_place_preserving_mode(&clean_path, &encoded)
        .map_err(|e| format!("open {}: {e}", clean_path.display()))?;
    invalidate_path(&clean_path);

    if multi {
        let edit_noun = if active_specs.len() == 1 { "edit" } else { "edits" };
        let repl_noun = if total_replacements == 1 {
            "replacement"
        } else {
            "replacements"
        };
        Ok(FileToolOutput::ok(format!(
            "Applied {} {edit_noun} ({total_replacements} {repl_noun}) in {} (+{added}/-{removed} lines).",
            active_specs.len(),
            clean_path.display()
        )))
    } else {
        let noun = if total_replacements == 1 {
            "replacement"
        } else {
            "replacements"
        };
        Ok(FileToolOutput::ok(format!(
            "Made {total_replacements} {noun} in {} starting at line {start_line} (+{added}/-{removed} lines).",
            clean_path.display()
        )))
    }
}

// ---------------------------------------------------------------------------
// apply_edits (zero-copy LF fast path + pread windowed dryRun + SIMD memmem)
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ApplyEditsInput {
    pub cwd: String,
    pub edits: Vec<FileEditItem>,
    #[serde(default)]
    pub dry_run: bool,
    #[serde(default)]
    pub best_effort: bool,
    #[serde(default)]
    pub verify: Option<String>,
    #[serde(default)]
    pub verify_timeout_sec: Option<u64>,
    #[serde(default)]
    pub max_verify_chars: Option<usize>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FileEditItem {
    pub path: String,
    #[serde(default)]
    pub hunks: Option<Vec<EditHunk>>,
    #[serde(default)]
    pub create: Option<String>,
    #[serde(default)]
    pub overwrite: bool,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EditHunk {
    pub target: String,
    pub replacement: String,
    #[serde(default)]
    pub start_line: Option<usize>,
    #[serde(default)]
    pub end_line: Option<usize>,
    #[serde(default)]
    pub replace_all: bool,
}

struct PlannedFileWrite {
    abs_path: PathBuf,
    rel_path: String,
    existed: bool,
    original_bytes: Option<Vec<u8>>,
    new_bytes: Vec<u8>,
    hunk_count: usize,
    added: usize,
    removed: usize,
    created: bool,
}

pub async fn execute_apply_edits(args: &Value) -> Result<FileToolOutput, String> {
    let input: ApplyEditsInput = serde_json::from_value(args.clone())
        .map_err(|e| format!("Invalid apply_edits arguments: {e}"))?;

    let cwd = resolve_cwd(&input.cwd)?;
    if !cwd.is_dir() {
        return Err(format!("Error: cwd does not exist: {}", cwd.display()));
    }
    if input.edits.is_empty() || input.edits.len() > 50 {
        return Err("Error: 'edits' must contain between 1 and 50 file entries.".to_string());
    }

    let mut seen_paths: HashSet<PathBuf> = HashSet::with_capacity(input.edits.len());
    let mut planned: Vec<PlannedFileWrite> = Vec::with_capacity(input.edits.len());
    let mut errors: Vec<String> = Vec::new();

    for (file_idx, item) in input.edits.iter().enumerate() {
        let abs_path = resolve_under_cwd(&cwd, &item.path);
        let rel_path = abs_path
            .strip_prefix(&cwd)
            .map(to_posix_string)
            .unwrap_or_else(|_| to_posix_string(&abs_path));
        if !seen_paths.insert(abs_path.clone()) {
            errors.push(format!(
                "edits[{file_idx}] ({rel_path}): duplicate path in edits array; combine hunks for the same file"
            ));
            continue;
        }
        match plan_single_file_edit(file_idx, &abs_path, &rel_path, item, input.dry_run) {
            Ok(p) => planned.push(p),
            Err(e) => errors.push(e),
        }
    }

    if !errors.is_empty() && !input.best_effort {
        return Ok(FileToolOutput::err(format!(
            "No files were modified (atomic mode). Errors:\n{}",
            errors.join("\n")
        )));
    }

    if input.dry_run {
        let mut lines = vec![format!("Dry run succeeded for {} file(s):", planned.len())];
        for p in &planned {
            let verb = if p.created { "CREATE" } else { "EDIT" };
            lines.push(format!(
                "- [{verb}] {} ({} hunk(s), +{}/-{})",
                p.rel_path, p.hunk_count, p.added, p.removed
            ));
        }
        if !errors.is_empty() {
            lines.push(format!(
                "\nSkipped {} file(s) with errors:\n{}",
                errors.len(),
                errors.join("\n")
            ));
        }
        return Ok(FileToolOutput {
            text: lines.join("\n"),
            images: Vec::new(),
            is_error: !errors.is_empty(),
        });
    }

    let mut written: Vec<usize> = Vec::new();
    for (idx, p) in planned.iter().enumerate() {
        if let Some(parent) = p.abs_path.parent() {
            if let Err(e) = fs::create_dir_all(parent) {
                if !input.best_effort {
                    rollback_writes(&planned, &written);
                    return Ok(FileToolOutput::err(format!(
                        "Failed to create directory for {} ({e}); rolled back all writes.",
                        p.rel_path
                    )));
                }
                errors.push(format!("{}: mkdir failed: {e}", p.rel_path));
                continue;
            }
        }
        let res = if p.existed {
            write_in_place_preserving_mode(&p.abs_path, &p.new_bytes)
        } else {
            fs::write(&p.abs_path, &p.new_bytes)
        };
        match res {
            Ok(()) => {
                invalidate_path(&p.abs_path);
                written.push(idx);
            }
            Err(e) => {
                if !input.best_effort {
                    rollback_writes(&planned, &written);
                    return Ok(FileToolOutput::err(format!(
                        "Failed to write {} ({e}); rolled back all writes.",
                        p.rel_path
                    )));
                }
                errors.push(format!("{}: write failed: {e}", p.rel_path));
            }
        }
    }

    let mut summary = vec![format!("Applied edits to {} file(s):", written.len())];
    for &idx in &written {
        let p = &planned[idx];
        let verb = if p.created { "CREATE" } else { "EDIT" };
        summary.push(format!(
            "- [{verb}] {} ({} hunk(s), +{}/-{})",
            p.rel_path, p.hunk_count, p.added, p.removed
        ));
    }

    if !errors.is_empty() {
        summary.push(format!(
            "\nErrors ({} file(s) failed):\n{}",
            errors.len(),
            errors.join("\n")
        ));
        return Ok(FileToolOutput::err(summary.join("\n")));
    }

    if let Some(ref verify_cmd) = input.verify {
        let timeout_sec = input
            .verify_timeout_sec
            .unwrap_or(DEFAULT_VERIFY_TIMEOUT_SEC)
            .clamp(1, DEFAULT_VERIFY_TIMEOUT_SEC);
        let max_verify_chars = input.max_verify_chars.unwrap_or(8_000).clamp(300, 24_000);
        let (ok, verify_out) =
            run_verify_command(&cwd, verify_cmd, timeout_sec, max_verify_chars).await;
        summary.push(format!(
            "\nVerify (`{verify_cmd}`): {}",
            if ok { "PASSED" } else { "FAILED" }
        ));
        if !verify_out.is_empty() {
            summary.push(verify_out);
        }
        if !ok {
            return Ok(FileToolOutput::err(summary.join("\n")));
        }
    }

    Ok(FileToolOutput::ok(summary.join("\n")))
}

fn plan_single_file_edit(
    file_idx: usize,
    abs_path: &Path,
    rel_path: &str,
    item: &FileEditItem,
    dry_run: bool,
) -> Result<PlannedFileWrite, String> {
    let has_hunks = item.hunks.as_ref().is_some_and(|h| !h.is_empty());
    let has_create = item.create.is_some();

    if has_hunks == has_create {
        return Err(format!(
            "edits[{file_idx}] ({rel_path}): specify either non-empty 'hunks' or 'create' (not both and not neither)"
        ));
    }

    if let Some(ref create_content) = item.create {
        let existed = abs_path.exists();
        if existed && !item.overwrite {
            return Err(format!(
                "edits[{file_idx}] ({rel_path}): file already exists (set overwrite=true to replace)"
            ));
        }
        let orig = if existed && !dry_run {
            fs::read(abs_path).ok()
        } else {
            None
        };
        let added = count_newlines_simd(create_content.as_bytes())
            + usize::from(!create_content.is_empty() && !create_content.ends_with('\n'));
        return Ok(PlannedFileWrite {
            abs_path: abs_path.to_path_buf(),
            rel_path: rel_path.to_string(),
            existed,
            original_bytes: orig,
            new_bytes: if dry_run {
                Vec::new()
            } else {
                create_content.as_bytes().to_vec()
            },
            hunk_count: 1,
            added,
            removed: 0,
            created: !existed,
        });
    }

    let hunks = item.hunks.as_ref().unwrap();
    let meta = fs::metadata(abs_path)
        .map_err(|e| format!("edits[{file_idx}] ({rel_path}): failed to read file: {e}"))?;
    let stamp = FileStamp::from_metadata(&meta);

    // Ultra-fast dryRun path: if all hunks specify [startLine, endLine] and we have a valid
    // line index, pread ONLY the tight checkpoint window instead of reading the whole file!
    if dry_run
        && hunks
            .iter()
            .all(|h| h.start_line.is_some() && h.end_line.is_some())
    {
        if let Some(idx) = get_line_index(abs_path, stamp) {
            if let Some(res) =
                try_dry_run_windowed_with_index(file_idx, abs_path, rel_path, &idx, hunks)
            {
                return res;
            }
        }
    }

    let raw_bytes = fs::read(abs_path)
        .map_err(|e| format!("edits[{file_idx}] ({rel_path}): failed to read file: {e}"))?;

    // Cache sparse line index for subsequent dryRuns / reads
    if let Some(idx) = FileLineIndex::build(stamp, &raw_bytes) {
        put_line_index(abs_path.to_path_buf(), Arc::new(idx));
    }

    let has_bom = (raw_bytes.len() >= 3
        && raw_bytes[0] == 0xef
        && raw_bytes[1] == 0xbb
        && raw_bytes[2] == 0xbf)
        || (raw_bytes.len() >= 2
            && ((raw_bytes[0] == 0xff && raw_bytes[1] == 0xfe)
                || (raw_bytes[0] == 0xfe && raw_bytes[1] == 0xff)));

    if !has_bom && memchr(b'\r', &raw_bytes).is_none() {
        let content = std::str::from_utf8(&raw_bytes).map_err(|_| {
            format!("edits[{file_idx}] ({rel_path}): failed to read file: invalid UTF-8")
        })?;
        return plan_lf_fast_path(file_idx, abs_path, rel_path, content, hunks, dry_run);
    }

    let (encoding, content) = decode_editable_text(&raw_bytes)
        .map_err(|e| format!("edits[{file_idx}] ({rel_path}): {e}"))?;
    let eol_mode = detect_eol_mode(&content);
    let (hay, index_map) = build_crlf_haystack(&content);
    let line_starts = compute_line_starts(&hay);
    let total_lines = line_starts.len();

    let mut file_errors: Vec<String> = Vec::new();
    let mut match_spans: Vec<(usize, usize, String)> = Vec::new();

    for (h_idx, hunk) in hunks.iter().enumerate() {
        if hunk.target.is_empty() {
            file_errors.push(format!("hunk {h_idx}: target must not be empty"));
            continue;
        }
        if let (Some(s), Some(e)) = (hunk.start_line, hunk.end_line) {
            if s < 1 || e < 1 || s > e {
                file_errors.push(format!(
                    "hunk {h_idx}: invalid line range startLine={s}, endLine={e}"
                ));
                continue;
            }
        }
        let s_line = hunk.start_line.unwrap_or(1).max(1);
        let e_line = hunk.end_line.unwrap_or(total_lines).min(total_lines);
        if s_line > total_lines {
            file_errors.push(format!(
                "hunk {h_idx}: startLine ({s_line}) exceeds file line count ({total_lines})"
            ));
            continue;
        }
        let win_start = line_starts[s_line - 1];
        let win_end = if e_line < total_lines {
            line_starts[e_line]
        } else {
            hay.len()
        };

        let needle = hunk.target.replace("\r\n", "\n");
        let rel_hits =
            find_non_overlapping_simd(&hay.as_bytes()[win_start..win_end], needle.as_bytes());
        if rel_hits.is_empty() {
            file_errors.push(format!(
                "hunk {h_idx}: target not found in lines {s_line}-{e_line}"
            ));
            continue;
        }
        if rel_hits.len() > 1 && !hunk.replace_all {
            let hit_lines: Vec<String> = rel_hits
                .iter()
                .map(|off| format!("L{}", offset_to_line(&line_starts, win_start + off)))
                .collect();
            file_errors.push(format!(
                "hunk {h_idx}: target matched {} times ({}); narrow startLine/endLine or set replaceAll=true",
                rel_hits.len(),
                hit_lines.join(", ")
            ));
            continue;
        }
        let repl = normalize_replacement(&hunk.replacement, eol_mode);
        for off in rel_hits {
            let abs_start = win_start + off;
            match_spans.push((abs_start, abs_start + needle.len(), repl.clone()));
        }
    }

    match_spans.sort_by_key(|(s, e, _)| (*s, *e));
    for pair in match_spans.windows(2) {
        if pair[1].0 < pair[0].1 {
            file_errors.push(format!(
                "overlapping hunks near line {}",
                offset_to_line(&line_starts, pair[1].0)
            ));
        }
    }

    if !file_errors.is_empty() {
        return Err(format!(
            "edits[{file_idx}] ({rel_path}):\n  - {}",
            file_errors.join("\n  - ")
        ));
    }

    let (added, removed) = estimate_hunk_line_deltas(&hay, &match_spans);
    let new_bytes = if dry_run {
        Vec::new()
    } else {
        let mut new_content = content.clone();
        for (hay_start, hay_end, repl) in match_spans.iter().rev() {
            let raw_start = index_map[*hay_start];
            let raw_end = index_map[*hay_end];
            new_content.replace_range(raw_start..raw_end, repl);
        }
        encode_editable_text(encoding, &new_content)
    };

    Ok(PlannedFileWrite {
        abs_path: abs_path.to_path_buf(),
        rel_path: rel_path.to_string(),
        existed: true,
        original_bytes: if dry_run { None } else { Some(raw_bytes) },
        new_bytes,
        hunk_count: match_spans.len(),
        added,
        removed,
        created: false,
    })
}

fn try_dry_run_windowed_with_index(
    file_idx: usize,
    abs_path: &Path,
    rel_path: &str,
    idx: &FileLineIndex,
    hunks: &[EditHunk],
) -> Option<Result<PlannedFileWrite, String>> {
    if idx.content_offset != 0 {
        return None;
    }
    let mut min_s = usize::MAX;
    let mut max_e = 0usize;
    for h in hunks {
        let s = h.start_line?;
        let e = h.end_line?;
        if s < 1 || e < s || s > idx.total_lines {
            return None;
        }
        min_s = min_s.min(s);
        max_e = max_e.max(e.min(idx.total_lines));
    }

    let (seek_start, seek_end, chunk_first_line) = idx.enclosing_byte_range(min_s, max_e);
    let chunk = read_file_range(abs_path, seek_start as u64, seek_end - seek_start).ok()?;
    if memchr(b'\r', &chunk).is_some() {
        return None;
    }
    let chunk_str = std::str::from_utf8(&chunk).ok()?;

    let mut file_errors: Vec<String> = Vec::new();
    let mut spans: Vec<(usize, usize, usize, usize)> = Vec::new(); // (abs_s, abs_e, added, removed)

    for (h_idx, hunk) in hunks.iter().enumerate() {
        if hunk.target.is_empty() {
            file_errors.push(format!("hunk {h_idx}: target must not be empty"));
            continue;
        }
        let s = hunk.start_line.unwrap();
        let e = hunk.end_line.unwrap().min(idx.total_lines);
        let rel_s = s - chunk_first_line + 1;
        let rel_e = e - chunk_first_line + 1;
        let (ws, we) = find_line_window_simd(&chunk, rel_s, rel_e)?;
        let hits = find_non_overlapping_simd(&chunk[ws..we], hunk.target.as_bytes());
        if hits.is_empty() {
            file_errors.push(format!("hunk {h_idx}: target not found in lines {s}-{e}"));
            continue;
        }
        if hits.len() > 1 && !hunk.replace_all {
            file_errors.push(format!(
                "hunk {h_idx}: target matched {} times; narrow startLine/endLine or set replaceAll=true",
                hits.len()
            ));
            continue;
        }
        let old_lines = count_newlines_simd(hunk.target.as_bytes()) + 1;
        let new_lines = count_newlines_simd(hunk.replacement.as_bytes()) + 1;
        for off in hits {
            let abs_s = seek_start + ws + off;
            spans.push((abs_s, abs_s + hunk.target.len(), new_lines, old_lines));
        }
    }

    spans.sort_by_key(|(s, e, _, _)| (*s, *e));
    for pair in spans.windows(2) {
        if pair[1].0 < pair[0].1 {
            file_errors.push("overlapping hunks".to_string());
        }
    }

    if !file_errors.is_empty() {
        return Some(Err(format!(
            "edits[{file_idx}] ({rel_path}):\n  - {}",
            file_errors.join("\n  - ")
        )));
    }

    let _ = chunk_str;
    let added: usize = spans.iter().map(|t| t.2).sum();
    let removed: usize = spans.iter().map(|t| t.3).sum();
    Some(Ok(PlannedFileWrite {
        abs_path: abs_path.to_path_buf(),
        rel_path: rel_path.to_string(),
        existed: true,
        original_bytes: None,
        new_bytes: Vec::new(),
        hunk_count: spans.len(),
        added,
        removed,
        created: false,
    }))
}

fn plan_lf_fast_path(
    file_idx: usize,
    abs_path: &Path,
    rel_path: &str,
    content: &str,
    hunks: &[EditHunk],
    dry_run: bool,
) -> Result<PlannedFileWrite, String> {
    let bytes = content.as_bytes();
    let mut file_errors: Vec<String> = Vec::new();
    let mut match_spans: Vec<(usize, usize, String)> = Vec::new();
    let mut cached_total_lines: Option<usize> = None;

    for (h_idx, hunk) in hunks.iter().enumerate() {
        if hunk.target.is_empty() {
            file_errors.push(format!("hunk {h_idx}: target must not be empty"));
            continue;
        }
        if let (Some(s), Some(e)) = (hunk.start_line, hunk.end_line) {
            if s < 1 || e < 1 || s > e {
                file_errors.push(format!(
                    "hunk {h_idx}: invalid line range startLine={s}, endLine={e}"
                ));
                continue;
            }
        }

        let (win_start, win_end, s_line, e_line) =
            if hunk.start_line.is_none() && hunk.end_line.is_none() {
                (0usize, bytes.len(), 1usize, usize::MAX)
            } else {
                let s = hunk.start_line.unwrap_or(1).max(1);
                let e = hunk.end_line.unwrap_or(usize::MAX);
                match find_line_window_simd(bytes, s, e) {
                    Some((ws, we)) => (ws, we, s, e),
                    None => {
                        let total = *cached_total_lines
                            .get_or_insert_with(|| count_newlines_simd(bytes) + 1);
                        file_errors.push(format!(
                            "hunk {h_idx}: startLine ({s}) exceeds file line count ({total})"
                        ));
                        continue;
                    }
                }
            };

        let needle_cow = if hunk.target.contains('\r') {
            std::borrow::Cow::Owned(hunk.target.replace("\r\n", "\n"))
        } else {
            std::borrow::Cow::Borrowed(hunk.target.as_str())
        };
        let rel_hits =
            find_non_overlapping_simd(&bytes[win_start..win_end], needle_cow.as_bytes());
        if rel_hits.is_empty() {
            let e_display = if e_line == usize::MAX {
                *cached_total_lines.get_or_insert_with(|| count_newlines_simd(bytes) + 1)
            } else {
                e_line
            };
            file_errors.push(format!(
                "hunk {h_idx}: target not found in lines {s_line}-{e_display}"
            ));
            continue;
        }
        if rel_hits.len() > 1 && !hunk.replace_all {
            let hit_lines: Vec<String> = rel_hits
                .iter()
                .map(|off| format!("L{}", count_newlines_simd(&bytes[..win_start + off]) + 1))
                .collect();
            file_errors.push(format!(
                "hunk {h_idx}: target matched {} times ({}); narrow startLine/endLine or set replaceAll=true",
                rel_hits.len(),
                hit_lines.join(", ")
            ));
            continue;
        }

        let repl = if hunk.replacement.contains('\r') {
            hunk.replacement.replace("\r\n", "\n")
        } else {
            hunk.replacement.clone()
        };
        for off in rel_hits {
            let abs_start = win_start + off;
            match_spans.push((abs_start, abs_start + needle_cow.len(), repl.clone()));
        }
    }

    match_spans.sort_by_key(|(s, e, _)| (*s, *e));
    for pair in match_spans.windows(2) {
        if pair[1].0 < pair[0].1 {
            let line = count_newlines_simd(&bytes[..pair[1].0]) + 1;
            file_errors.push(format!("overlapping hunks near line {line}"));
        }
    }

    if !file_errors.is_empty() {
        return Err(format!(
            "edits[{file_idx}] ({rel_path}):\n  - {}",
            file_errors.join("\n  - ")
        ));
    }

    let (added, removed) = estimate_hunk_line_deltas(content, &match_spans);
    let new_bytes = if dry_run {
        Vec::new()
    } else {
        let mut out = Vec::with_capacity(bytes.len() + 256);
        let mut cursor = 0usize;
        for (start, end, repl) in &match_spans {
            out.extend_from_slice(&bytes[cursor..*start]);
            out.extend_from_slice(repl.as_bytes());
            cursor = *end;
        }
        out.extend_from_slice(&bytes[cursor..]);
        out
    };

    Ok(PlannedFileWrite {
        abs_path: abs_path.to_path_buf(),
        rel_path: rel_path.to_string(),
        existed: true,
        original_bytes: if dry_run { None } else { Some(bytes.to_vec()) },
        new_bytes,
        hunk_count: match_spans.len(),
        added,
        removed,
        created: false,
    })
}

fn find_line_window_simd(bytes: &[u8], s_line: usize, e_line: usize) -> Option<(usize, usize)> {
    let mut win_start = if s_line <= 1 { Some(0usize) } else { None };
    let mut win_end = bytes.len();
    for (line_no, nl) in (1usize..).zip(memchr_iter(b'\n', bytes)) {
        if line_no == s_line - 1 {
            win_start = Some(nl + 1);
        }
        if line_no == e_line {
            win_end = nl + 1;
            break;
        }
    }

    win_start.map(|ws| (ws, win_end))
}

fn estimate_hunk_line_deltas(content: &str, spans: &[(usize, usize, String)]) -> (usize, usize) {
    let mut added = 0usize;
    let mut removed = 0usize;
    for (s, e, repl) in spans {
        let old_lines = count_newlines_simd(&content.as_bytes()[*s..*e]) + 1;
        let new_lines = count_newlines_simd(repl.as_bytes()) + 1;
        removed += old_lines;
        added += new_lines;
    }
    (added, removed)
}

fn rollback_writes(planned: &[PlannedFileWrite], written: &[usize]) {
    for &idx in written.iter().rev() {
        let p = &planned[idx];
        if let Some(ref orig) = p.original_bytes {
            let _ = write_in_place_preserving_mode(&p.abs_path, orig);
        } else {
            let _ = fs::remove_file(&p.abs_path);
        }
        invalidate_path(&p.abs_path);
    }
}

async fn run_verify_command(
    cwd: &Path,
    cmd: &str,
    timeout_sec: u64,
    max_chars: usize,
) -> (bool, String) {
    let shell = if Path::new("/bin/zsh").exists() {
        "/bin/zsh"
    } else {
        "/bin/sh"
    };
    let mut command = tokio::process::Command::new(shell);
    command
        .arg("-c")
        .arg(cmd)
        .current_dir(cwd)
        .env("TERM", "dumb")
        .env("PAGER", "cat")
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .kill_on_drop(true);

    let child = match command.spawn() {
        Ok(c) => c,
        Err(e) => return (false, format!("Failed to spawn verify command: {e}")),
    };

    match tokio::time::timeout(Duration::from_secs(timeout_sec), child.wait_with_output()).await {
        Ok(Ok(out)) => {
            let mut combined = String::from_utf8_lossy(&out.stdout).into_owned();
            let err = String::from_utf8_lossy(&out.stderr);
            if !err.is_empty() {
                if !combined.is_empty() && !combined.ends_with('\n') {
                    combined.push('\n');
                }
                combined.push_str(&err);
            }
            if combined.chars().count() > max_chars {
                let truncated: String = combined.chars().take(max_chars).collect();
                combined = format!("{truncated}\n...[truncated]");
            }
            (out.status.success(), combined)
        }
        Ok(Err(e)) => (false, format!("Verify command error: {e}")),
        Err(_) => (
            false,
            format!("Verify command timed out after {timeout_sec}s"),
        ),
    }
}

// ---------------------------------------------------------------------------
// read_slices & quick_outline (mtime-validated outline cache + OnceLock regexes)
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ReadSlicesInput {
    pub cwd: String,
    #[serde(default)]
    pub outlines: Vec<String>,
    #[serde(default)]
    pub slices: Vec<SliceRequest>,
    #[serde(default)]
    pub line_ranges: Vec<String>,
    #[serde(default)]
    pub max_chars: Option<usize>,
}

#[derive(Debug, Deserialize)]
pub struct SliceRequest {
    pub path: String,
    pub ranges: Vec<[usize; 2]>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct QuickOutlineInput {
    pub cwd: String,
    pub paths: Vec<String>,
    #[serde(default)]
    pub max_chars: Option<usize>,
}

pub fn execute_quick_outline(args: &Value) -> Result<FileToolOutput, String> {
    let input: QuickOutlineInput = serde_json::from_value(args.clone())
        .map_err(|e| format!("Invalid quick_outline arguments: {e}"))?;
    let slices_args = serde_json::json!({
        "cwd": input.cwd,
        "outlines": input.paths,
        "maxChars": input.max_chars,
    });
    execute_read_slices(&slices_args)
}

pub fn execute_read_slices(args: &Value) -> Result<FileToolOutput, String> {
    let input: ReadSlicesInput = serde_json::from_value(args.clone())
        .map_err(|e| format!("Invalid read_slices arguments: {e}"))?;

    let cwd = resolve_cwd(&input.cwd)?;
    if !cwd.is_dir() {
        return Err(format!("Error: cwd does not exist: {}", cwd.display()));
    }

    let max_bytes = input
        .max_chars
        .unwrap_or(DEFAULT_SLICE_MAX_CHARS)
        .clamp(1_000, MAX_SLICE_BYTES);

    let mut all_slices: Vec<(String, Vec<(usize, usize)>)> = Vec::new();
    for s in input.slices.iter().take(30) {
        let ranges = s.ranges.iter().map(|r| (r[0], r[1])).collect();
        all_slices.push((s.path.clone(), ranges));
    }
    for lr in input.line_ranges.iter().take(30) {
        if let Some((path_part, ranges_part)) = lr.rsplit_once(':') {
            let mut ranges = Vec::new();
            for tok in ranges_part.split(',') {
                let tok = tok.trim();
                if let Some((a, b)) = tok.split_once('-') {
                    if let (Ok(s), Ok(e)) = (a.trim().parse::<usize>(), b.trim().parse::<usize>()) {
                        ranges.push((s, e));
                    }
                } else if let Ok(line) = tok.parse::<usize>() {
                    ranges.push((line, line));
                }
            }
            if !ranges.is_empty() {
                all_slices.push((path_part.to_string(), ranges));
            }
        }
    }

    if input.outlines.is_empty() && all_slices.is_empty() {
        return Ok(FileToolOutput::ok("No outlines or slices requested."));
    }

    let mut local_bytes_cache: HashMap<PathBuf, Vec<u8>> = HashMap::new();
    let mut local_stamps: HashMap<PathBuf, Option<FileStamp>> = HashMap::new();
    let mut out = String::with_capacity(max_bytes.min(32_768) + 256);
    let mut section_count = 0usize;

    // 1. Outlines (mtime-validated pre-formatted outline cache -> zero file read on hit!)
    for raw_path in input.outlines.iter().take(40) {
        if out.len() > max_bytes {
            break;
        }
        let abs = resolve_under_cwd(&cwd, raw_path);
        let rel = abs
            .strip_prefix(&cwd)
            .map(to_posix_string)
            .unwrap_or_else(|_| to_posix_string(&abs));
        let stamp = *local_stamps
            .entry(abs.clone())
            .or_insert_with(|| FileStamp::from_path(&abs));
        let Some(stamp) = stamp else {
            if section_count > 0 {
                out.push_str("\n\n");
            }
            section_count += 1;
            let _ = write!(out, "## Outline: {rel}\nError: file not found");
            continue;
        };

        if let Some(cached) = get_outline(&abs, stamp) {
            if section_count > 0 {
                out.push_str("\n\n");
            }
            section_count += 1;
            let _ = write!(
                out,
                "## Outline: {rel} ({} lines)\n{}",
                cached.total_lines, cached.formatted
            );
            continue;
        }

        let bytes = match local_bytes_cache.get(&abs) {
            Some(b) => b.as_slice(),
            None => match fs::read(&abs) {
                Ok(b) => {
                    if let Some(idx) = FileLineIndex::build(stamp, &b) {
                        put_line_index(abs.clone(), Arc::new(idx));
                    }
                    local_bytes_cache.insert(abs.clone(), b);
                    local_bytes_cache[&abs].as_slice()
                }
                Err(e) => {
                    if section_count > 0 {
                        out.push_str("\n\n");
                    }
                    section_count += 1;
                    let _ = write!(out, "## Outline: {rel}\nError: {e}");
                    continue;
                }
            },
        };

        let (symbols, total_lines) = extract_outline_bytes(&abs, bytes);
        let formatted: Arc<str> = if symbols.is_empty() {
            Arc::from("(no top-level symbols detected)")
        } else {
            Arc::from(symbols.join("\n"))
        };
        put_outline(
            abs.clone(),
            CachedOutline {
                stamp,
                formatted: formatted.clone(),
                total_lines,
            },
        );
        if section_count > 0 {
            out.push_str("\n\n");
        }
        section_count += 1;
        let _ = write!(out, "## Outline: {rel} ({total_lines} lines)\n{formatted}");
    }

    // 2. Slices (uses pread + FileLineIndex when available, falling back to local_bytes_cache/read)
    for (raw_path, ranges) in all_slices {
        if out.len() > max_bytes {
            break;
        }
        let abs = resolve_under_cwd(&cwd, &raw_path);
        let rel = abs
            .strip_prefix(&cwd)
            .map(to_posix_string)
            .unwrap_or_else(|_| to_posix_string(&abs));

        if let Some(bytes) = local_bytes_cache.get(&abs) {
            if section_count > 0 {
                out.push_str("\n\n");
            }
            section_count += 1;
            write_slices_from_bytes(&mut out, &rel, bytes, &ranges);
            continue;
        }

        let stamp = *local_stamps
            .entry(abs.clone())
            .or_insert_with(|| FileStamp::from_path(&abs));
        if let Some(stamp) = stamp {
            if let Some(idx) = get_line_index(&abs, stamp) {
                if let Ok(part) = format_slices_with_index(&rel, &abs, &idx, &ranges) {
                    if section_count > 0 {
                        out.push_str("\n\n");
                    }
                    section_count += 1;
                    out.push_str(&part);
                    continue;
                }
            }
        }

        match fs::read(&abs) {
            Ok(b) => {
                if let Some(stamp) = stamp {
                    if let Some(idx) = FileLineIndex::build(stamp, &b) {
                        put_line_index(abs.clone(), Arc::new(idx));
                    }
                }
                if section_count > 0 {
                    out.push_str("\n\n");
                }
                section_count += 1;
                write_slices_from_bytes(&mut out, &rel, &b, &ranges);
                local_bytes_cache.insert(abs, b);
            }
            Err(e) => {
                if section_count > 0 {
                    out.push_str("\n\n");
                }
                section_count += 1;
                let _ = write!(out, "## Slice: {rel}\nError: {e}");
            }
        }
    }

    let final_text = truncate_utf8_bytes(&out, max_bytes);
    Ok(FileToolOutput::ok(final_text))
}

fn format_slices_with_index(
    rel: &str,
    path: &Path,
    idx: &FileLineIndex,
    ranges: &[(usize, usize)],
) -> std::io::Result<String> {
    let total = idx.total_lines;
    let mut part = format!("## Slice: {rel} ({total} lines)");
    #[cfg(unix)]
    let file = File::open(path)?;
    #[cfg(not(unix))]
    let mut file = File::open(path)?;

    for &(s, e) in ranges {
        if s < 1 || e < s {
            let _ = write!(part, "\n[invalid range {s}-{e}]");
            continue;
        }
        let start = s.min(total.max(1));
        let end = e.min(total);
        let _ = write!(part, "\n--- L{start}-L{end} ---");
        if total > 0 && start <= end {
            let (seek_start, seek_end, seek_start_line) = idx.enclosing_byte_range(start, end);
            let read_len = seek_end.saturating_sub(seek_start);
            let mut buf = vec![0u8; read_len];
            #[cfg(unix)]
            {
                use std::os::unix::fs::FileExt;
                file.read_exact_at(&mut buf, (idx.content_offset + seek_start) as u64)?;
            }
            #[cfg(not(unix))]
            {
                use std::io::{Read, Seek, SeekFrom};
                file.seek(SeekFrom::Start((idx.content_offset + seek_start) as u64))?;
                file.read_exact(&mut buf)?;
            }
            let rel_start = start - seek_start_line + 1;
            let rel_end = end - seek_start_line + 1;
            if let Some((ws, we)) = find_line_window_simd(&buf, rel_start, rel_end) {
                let win = &buf[ws..we];
                let win = win.strip_suffix(b"\n").unwrap_or(win);
                let text = String::from_utf8_lossy(win);
                for (i, line) in text.split('\n').enumerate() {
                    let line = line.strip_suffix('\r').unwrap_or(line);
                    let _ = write!(part, "\n{}: {line}", start + i);
                }
            }
        }
    }
    Ok(part)
}

fn write_slices_from_bytes(part: &mut String, rel: &str, bytes: &[u8], ranges: &[(usize, usize)]) {
    let total = if bytes.is_empty() {
        0
    } else {
        let trimmed = bytes.strip_suffix(b"\n").unwrap_or(bytes);
        count_newlines_simd(trimmed) + 1
    };
    let _ = write!(part, "## Slice: {rel} ({total} lines)");
    for &(s, e) in ranges {
        if s < 1 || e < s {
            let _ = write!(part, "\n[invalid range {s}-{e}]");
            continue;
        }
        let start = s.min(total.max(1));
        let end = e.min(total);
        let _ = write!(part, "\n--- L{start}-L{end} ---");
        if total > 0 && start <= end {
            if let Some((ws, we)) = find_line_window_simd(bytes, start, end) {
                let win = &bytes[ws..we];
                let win = win.strip_suffix(b"\n").unwrap_or(win);
                let text = String::from_utf8_lossy(win);
                for (i, line) in text.split('\n').enumerate() {
                    let line = line.strip_suffix('\r').unwrap_or(line);
                    let _ = write!(part, "\n{}: {line}", start + i);
                }
            }
        }
    }
}

struct OutlineRegexes {
    rust: BytesRegex,
    js_decl: BytesRegex,
    js_arrow: BytesRegex,
    py: BytesRegex,
    go: BytesRegex,
    md: BytesRegex,
    generic: BytesRegex,
}

fn outline_regexes() -> &'static OutlineRegexes {
    static RE: OnceLock<OutlineRegexes> = OnceLock::new();
    RE.get_or_init(|| OutlineRegexes {
        rust: BytesRegex::new(r"^\s*(?:pub(?:\([^)]*\))?\s+)?(?:async\s+)?(?:unsafe\s+)?(?:fn|struct|enum|trait|impl|mod|type|const)\s+[A-Za-z_][A-Za-z0-9_<>:]*").unwrap(),
        js_decl: BytesRegex::new(r"^\s*(?:export\s+)?(?:default\s+)?(?:async\s+)?(?:function|class|interface|type|enum)\s+[A-Za-z_$][A-Za-z0-9_$]*").unwrap(),
        js_arrow: BytesRegex::new(r"^\s*(?:export\s+)?(?:const|let|var)\s+[A-Za-z_$][A-Za-z0-9_$]*\s*=\s*(?:async\s*)?(?:\([^)]*\)|[A-Za-z_$][A-Za-z0-9_$]*)\s*=>").unwrap(),
        py: BytesRegex::new(r"^\s*(?:async\s+)?(?:def|class)\s+[A-Za-z_][A-Za-z0-9_]*").unwrap(),
        go: BytesRegex::new(r"^\s*(?:func\s+(?:\([^)]*\)\s*)?|type\s+)[A-Za-z_][A-Za-z0-9_]*").unwrap(),
        md: BytesRegex::new(r"^#{1,4}\s+.+$").unwrap(),
        generic: BytesRegex::new(r"^\s*(?:pub\s+)?(?:async\s+)?(?:fn|def|func|function|class|struct|enum|interface|type)\s+[A-Za-z_][A-Za-z0-9_]*").unwrap(),
    })
}

fn extract_outline_bytes(path: &Path, bytes: &[u8]) -> (Vec<String>, usize) {
    let ext = path
        .extension()
        .and_then(|e| e.to_str())
        .unwrap_or("")
        .to_ascii_lowercase();
    let res = outline_regexes();

    let mut out = Vec::new();
    let mut start = 0usize;
    let mut line_no = 0usize;

    let mut check_line = |line: &[u8], ln: usize| {
        let matched = match ext.as_str() {
            "rs" => res.rust.is_match(line),
            "ts" | "tsx" | "js" | "jsx" | "mjs" | "cjs" => {
                res.js_decl.is_match(line) || res.js_arrow.is_match(line)
            }
            "py" => res.py.is_match(line),
            "go" => res.go.is_match(line),
            "md" | "markdown" => res.md.is_match(line),
            _ => res.generic.is_match(line),
        };
        if matched {
            let s = String::from_utf8_lossy(line);
            let trimmed = s.trim();
            let preview: String = trimmed.chars().take(120).collect();
            out.push(format!("L{ln}: {preview}"));
        }
    };

    for nl in memchr_iter(b'\n', bytes) {
        line_no += 1;
        let line = bytes[start..nl].strip_suffix(b"\r").unwrap_or(&bytes[start..nl]);
        check_line(line, line_no);
        start = nl + 1;
    }
    if start < bytes.len() {
        line_no += 1;
        let line = bytes[start..].strip_suffix(b"\r").unwrap_or(&bytes[start..]);
        check_line(line, line_no);
    }

    (out, line_no)
}

// ---------------------------------------------------------------------------
// Internal helpers
// ---------------------------------------------------------------------------

fn parse_optional_i64(val: Option<&Value>, name: &str) -> Result<Option<i64>, String> {
    match val {
        None | Some(Value::Null) => Ok(None),
        Some(v) => v
            .as_i64()
            .map(Some)
            .ok_or_else(|| format!("invalid {name}: expected integer")),
    }
}

fn sniff_multimodal_mime(buf: &[u8], file_path: &Path) -> Option<&'static str> {
    if buf.len() >= 8 && &buf[0..4] == b"\x89PNG" {
        return Some("image/png");
    }
    if buf.len() >= 3 && buf[0] == 0xff && buf[1] == 0xd8 && buf[2] == 0xff {
        return Some("image/jpeg");
    }
    if buf.len() >= 6 && (&buf[0..6] == b"GIF87a" || &buf[0..6] == b"GIF89a") {
        return Some("image/gif");
    }
    if buf.len() >= 12 && &buf[0..4] == b"RIFF" && &buf[8..12] == b"WEBP" {
        return Some("image/webp");
    }
    if buf.len() >= 2 && &buf[0..2] == b"BM" {
        return Some("image/bmp");
    }
    if buf.len() >= 4 && ((&buf[0..4] == b"II*\0") || (&buf[0..4] == b"MM\0*")) {
        return Some("image/tiff");
    }
    if buf.len() >= 5 && &buf[0..5] == b"%PDF-" {
        return Some("application/pdf");
    }
    if buf.len() >= 12 && &buf[0..4] == b"RIFF" && &buf[8..12] == b"WAVE" {
        return Some("audio/wav");
    }
    if (buf.len() >= 3 && &buf[0..3] == b"ID3")
        || (buf.len() >= 2 && buf[0] == 0xff && matches!(buf[1], 0xfb | 0xf3 | 0xf2))
    {
        return Some("audio/mpeg");
    }
    if buf.len() >= 12 && &buf[4..8] == b"ftyp" {
        let brand = &buf[8..12];
        if brand == b"heic" || brand == b"heix" || brand == b"mif1" {
            return None;
        }
        let ext = file_path
            .extension()
            .and_then(|e| e.to_str())
            .unwrap_or("")
            .to_ascii_lowercase();
        return match ext.as_str() {
            "mov" | "qt" => Some("video/quicktime"),
            "mp4" | "m4a" => Some("video/mp4"),
            "m4v" => Some("video/x-m4v"),
            "3gp" => Some("video/3gpp"),
            "" | "txt" | "bin" | "dat" => None,
            _ => Some("video/mp4"),
        };
    }
    None
}

fn decode_text_strict(buf: &[u8], file_path: &Path) -> Result<String, String> {
    if buf.len() >= 2 && buf[0] == 0xff && buf[1] == 0xfe {
        return decode_utf16_le(&buf[2..]).map_err(|_| {
            format!(
                "file {:?} appears to be a binary file ({} bytes) and cannot be read as text",
                file_path.display().to_string(),
                buf.len()
            )
        });
    }
    if buf.len() >= 2 && buf[0] == 0xfe && buf[1] == 0xff {
        return decode_utf16_be(&buf[2..]).map_err(|_| {
            format!(
                "file {:?} appears to be a binary file ({} bytes) and cannot be read as text",
                file_path.display().to_string(),
                buf.len()
            )
        });
    }
    if memchr(0, buf).is_some() {
        return Err(format!(
            "file {:?} appears to be a binary file (application/octet-stream, {} bytes) and cannot be read as text",
            file_path.display().to_string(),
            buf.len()
        ));
    }
    match std::str::from_utf8(buf) {
        Ok(s) => Ok(s.strip_prefix('\u{feff}').unwrap_or(s).to_string()),
        Err(_) => Err(format!(
            "file {:?} appears to be a binary file (text/plain; charset=utf-8, {} bytes) and cannot be read as text",
            file_path.display().to_string(),
            buf.len()
        )),
    }
}

#[derive(Debug, Clone, Copy)]
enum TextEncoding {
    Utf8,
    Utf8Bom,
    Utf16Le,
    Utf16Be,
}

fn decode_editable_text(raw: &[u8]) -> Result<(TextEncoding, String), String> {
    if raw.len() >= 3 && raw[0] == 0xef && raw[1] == 0xbb && raw[2] == 0xbf {
        let s = std::str::from_utf8(&raw[3..])
            .map_err(|_| "failed to read file: invalid UTF-8 with BOM".to_string())?;
        return Ok((TextEncoding::Utf8Bom, s.to_string()));
    }
    if raw.len() >= 2 && raw[0] == 0xff && raw[1] == 0xfe {
        let s = decode_utf16_le(&raw[2..])?;
        return Ok((TextEncoding::Utf16Le, s));
    }
    if raw.len() >= 2 && raw[0] == 0xfe && raw[1] == 0xff {
        let s = decode_utf16_be(&raw[2..])?;
        return Ok((TextEncoding::Utf16Be, s));
    }
    let s = std::str::from_utf8(raw).map_err(|_| {
        "failed to read file: while decoding file, failed to detect charset with sufficient confidence"
            .to_string()
    })?;
    Ok((TextEncoding::Utf8, s.to_string()))
}

fn encode_editable_text(enc: TextEncoding, text: &str) -> Vec<u8> {
    match enc {
        TextEncoding::Utf8 => text.as_bytes().to_vec(),
        TextEncoding::Utf8Bom => {
            let mut out = vec![0xef, 0xbb, 0xbf];
            out.extend_from_slice(text.as_bytes());
            out
        }
        TextEncoding::Utf16Le => {
            let mut out = vec![0xff, 0xfe];
            for u in text.encode_utf16() {
                out.extend_from_slice(&u.to_le_bytes());
            }
            out
        }
        TextEncoding::Utf16Be => {
            let mut out = vec![0xfe, 0xff];
            for u in text.encode_utf16() {
                out.extend_from_slice(&u.to_be_bytes());
            }
            out
        }
    }
}

fn decode_utf16_le(bytes: &[u8]) -> Result<String, String> {
    if !bytes.len().is_multiple_of(2) {
        return Err("invalid UTF-16LE byte length".to_string());
    }
    let units: Vec<u16> = bytes
        .as_chunks::<2>().0.iter()
        .map(|c| u16::from_le_bytes([c[0], c[1]]))
        .collect();
    String::from_utf16(&units).map_err(|_| "invalid UTF-16LE sequence".to_string())
}

fn decode_utf16_be(bytes: &[u8]) -> Result<String, String> {
    if !bytes.len().is_multiple_of(2) {
        return Err("invalid UTF-16BE byte length".to_string());
    }
    let units: Vec<u16> = bytes
        .as_chunks::<2>().0.iter()
        .map(|c| u16::from_be_bytes([c[0], c[1]]))
        .collect();
    String::from_utf16(&units).map_err(|_| "invalid UTF-16BE sequence".to_string())
}

fn slice_utf8_rendered_blob(blob: &str, offset: usize, max_bytes: usize) -> (String, usize, bool) {
    let bytes = blob.as_bytes();
    let total = bytes.len();
    if offset == 0 && total <= max_bytes {
        return (blob.to_string(), total, false);
    }
    let truncated = offset + max_bytes < total;
    let mut slice_end = if truncated { offset + max_bytes } else { total };
    if truncated {
        while slice_end > offset && (bytes[slice_end] & 0xc0) == 0x80 {
            slice_end -= 1;
        }
    }
    let mut start = offset;
    let mut leading_repl = "";
    if start < slice_end && (bytes[start] & 0xc0) == 0x80 {
        leading_repl = "\u{FFFD}";
        while start < slice_end && (bytes[start] & 0xc0) == 0x80 {
            start += 1;
        }
    }
    let slice_str = String::from_utf8_lossy(&bytes[start..slice_end]);
    (format!("{leading_repl}{slice_str}"), slice_end, truncated)
}

fn write_in_place_preserving_mode(path: &Path, data: &[u8]) -> std::io::Result<()> {
    let mut f = OpenOptions::new().write(true).truncate(true).open(path)?;
    f.write_all(data)?;
    f.flush()
}

fn collect_edit_specs(args: &Value) -> Result<(Vec<EditSpec>, bool), String> {
    let edits_arr = args.get("Edits").and_then(Value::as_array);
    let legacy_target = args.get("Target").and_then(Value::as_str).unwrap_or("");
    let legacy_repl = args
        .get("Replacement")
        .and_then(Value::as_str)
        .unwrap_or("");

    if let Some(arr) = edits_arr {
        if !arr.is_empty() {
            if !legacy_target.is_empty() || !legacy_repl.is_empty() {
                return Err("set either Edits or Target and Replacement, not both".to_string());
            }
            let mut specs = Vec::with_capacity(arr.len());
            for (i, item) in arr.iter().enumerate() {
                let target = item.get("Target").and_then(Value::as_str).unwrap_or("");
                let repl = item
                    .get("Replacement")
                    .and_then(Value::as_str)
                    .unwrap_or("");
                if target.is_empty() {
                    return Err(format!("edit {}: Target must not be empty", i + 1));
                }
                specs.push(EditSpec {
                    label: format!("edit {}", i + 1),
                    target: target.to_string(),
                    replacement: repl.to_string(),
                });
            }
            return Ok((specs, true));
        }
    }

    if legacy_target.is_empty() {
        return Err("Target must not be empty".to_string());
    }
    Ok((
        vec![EditSpec {
            label: "edit".to_string(),
            target: legacy_target.to_string(),
            replacement: legacy_repl.to_string(),
        }],
        false,
    ))
}

#[derive(Debug, Clone, Copy)]
enum EolMode {
    Lf,
    Crlf,
    Mixed,
    Raw,
}

fn detect_eol_mode(content: &str) -> EolMode {
    let bytes = content.as_bytes();
    if memchr(b'\n', bytes).is_none() {
        return EolMode::Raw;
    }
    if memchr(b'\r', bytes).is_none() {
        return EolMode::Lf;
    }
    let mut lf = 0usize;
    let mut crlf = 0usize;
    let mut isolated_cr = false;
    for i in 0..bytes.len() {
        if bytes[i] == b'\r' && bytes.get(i + 1) != Some(&b'\n') {
            isolated_cr = true;
        }
        if bytes[i] == b'\n' {
            lf += 1;
            if i > 0 && bytes[i - 1] == b'\r' {
                crlf += 1;
            }
        }
    }
    if isolated_cr {
        EolMode::Mixed
    } else if crlf == lf {
        EolMode::Crlf
    } else if crlf == 0 {
        EolMode::Lf
    } else {
        EolMode::Mixed
    }
}

fn normalize_replacement(value: &str, mode: EolMode) -> String {
    match mode {
        EolMode::Crlf => value.replace("\r\n", "\n").replace('\n', "\r\n"),
        EolMode::Lf => value.replace("\r\n", "\n"),
        EolMode::Mixed | EolMode::Raw => value.to_string(),
    }
}

fn build_crlf_haystack(raw: &str) -> (String, Vec<usize>) {
    let mut hay = String::with_capacity(raw.len());
    let mut map = Vec::with_capacity(raw.len() + 1);
    let bytes = raw.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'\r' && bytes.get(i + 1) == Some(&b'\n') {
            map.push(i);
            hay.push('\n');
            i += 2;
        } else {
            let ch = raw[i..].chars().next().unwrap();
            let ch_len = ch.len_utf8();
            for b_off in 0..ch_len {
                map.push(i + b_off);
            }
            hay.push(ch);
            i += ch_len;
        }
    }
    map.push(raw.len());
    (hay, map)
}

#[inline]
fn find_non_overlapping_simd(hay: &[u8], needle: &[u8]) -> Vec<usize> {
    if needle.is_empty() {
        return Vec::new();
    }
    let finder = memmem::Finder::new(needle);
    let mut hits = Vec::new();
    let mut offset = 0usize;
    while offset <= hay.len().saturating_sub(needle.len()) {
        if let Some(pos) = finder.find(&hay[offset..]) {
            let abs = offset + pos;
            hits.push(abs);
            offset = abs + needle.len();
        } else {
            break;
        }
    }
    hits
}

fn compute_line_starts(text: &str) -> Vec<usize> {
    let mut starts = vec![0];
    for nl in memchr_iter(b'\n', text.as_bytes()) {
        starts.push(nl + 1);
    }
    starts
}

fn offset_to_line(line_starts: &[usize], offset: usize) -> usize {
    match line_starts.binary_search(&offset) {
        Ok(idx) => idx + 1,
        Err(idx) => idx.max(1),
    }
}

#[inline]
fn count_newlines_simd(bytes: &[u8]) -> usize {
    memchr_iter(b'\n', bytes).count()
}

fn compute_line_diff_counts(old_str: &str, new_str: &str) -> (usize, usize) {
    let a: Vec<&str> = old_str.split_inclusive('\n').collect();
    let b: Vec<&str> = new_str.split_inclusive('\n').collect();
    let n = a.len();
    let m = b.len();
    if n == 0 || m == 0 {
        return (m, n);
    }

    let mut prefix = 0;
    while prefix < n && prefix < m && a[prefix] == b[prefix] {
        prefix += 1;
    }
    let mut suffix = 0;
    while suffix < n - prefix && suffix < m - prefix && a[n - 1 - suffix] == b[m - 1 - suffix] {
        suffix += 1;
    }

    let an = n - prefix - suffix;
    let bm = m - prefix - suffix;
    if an == 0 || bm == 0 {
        return (bm, an);
    }
    if an * bm > 2_000_000 {
        let mut counts: HashMap<&str, isize> = HashMap::new();
        for &l in &a[prefix..prefix + an] {
            *counts.entry(l).or_insert(0) += 1;
        }
        let mut common = 0usize;
        for &l in &b[prefix..prefix + bm] {
            if let Some(c) = counts.get_mut(l) {
                if *c > 0 {
                    *c -= 1;
                    common += 1;
                }
            }
        }
        return (bm - common, an - common);
    }

    let mut prev = vec![0usize; bm + 1];
    let mut cur = vec![0usize; bm + 1];
    for i in 1..=an {
        let ai = a[prefix + i - 1];
        for j in 1..=bm {
            cur[j] = if ai == b[prefix + j - 1] {
                prev[j - 1] + 1
            } else {
                prev[j].max(cur[j - 1])
            };
        }
        std::mem::swap(&mut prev, &mut cur);
        cur.fill(0);
    }
    let common = prev[bm];
    (bm - common, an - common)
}

pub fn truncate_utf8_bytes(s: &str, max_bytes: usize) -> String {
    if s.len() <= max_bytes {
        return s.to_string();
    }
    let notice = "\n...[truncated]";
    let budget = max_bytes.saturating_sub(notice.len());
    let mut end = budget.min(s.len());
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    format!("{}{notice}", &s[..end])
}
