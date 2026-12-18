use std::env;
use std::path::{Component, Path, PathBuf};

/// Returns the user's home directory from `HOME` (or `USERPROFILE` on Windows).
pub fn home_dir() -> Option<PathBuf> {
    env::var_os("HOME")
        .or_else(|| env::var_os("USERPROFILE"))
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
}

/// Expands a leading `~` or `~/` to the user's home directory.
pub fn expand_home_path(raw: &str) -> PathBuf {
    if raw == "~" {
        return home_dir().unwrap_or_else(|| PathBuf::from("~"));
    }
    if let Some(rest) = raw.strip_prefix("~/") {
        if let Some(home) = home_dir() {
            return home.join(rest);
        }
    }
    PathBuf::from(raw)
}

/// Normalizes a path lexically without touching the filesystem (collapses `.` and `..`).
pub fn normalize_lexical(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for comp in path.components() {
        match comp {
            Component::CurDir => {}
            Component::ParentDir => {
                if !out.pop() {
                    out.push(comp.as_os_str());
                }
            }
            other => out.push(other.as_os_str()),
        }
    }
    if out.as_os_str().is_empty() {
        PathBuf::from(".")
    } else {
        out
    }
}

/// Parses an absolute tool path, accepting `file://` URIs and leading `~/` expansion.
pub fn parse_absolute_tool_path(raw: &str) -> Result<PathBuf, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("Path is required".to_string());
    }

    let decoded = if let Some(uri_rest) = trimmed.strip_prefix("file://") {
        // Strip optional `localhost` authority
        let path_part = uri_rest.strip_prefix("localhost").unwrap_or(uri_rest);
        percent_decode(path_part)
    } else {
        expand_home_path(trimmed).to_string_lossy().into_owned()
    };

    let path = PathBuf::from(&decoded);
    if !path.is_absolute() {
        return Err(format!(
            "declaring permissions: failed to parse path: {raw} must be an absolute path: path is not absolute"
        ));
    }
    Ok(normalize_lexical(&path))
}

/// Resolves a `cwd` parameter (must be absolute or `~` / `~/`).
pub fn resolve_cwd(raw: &str) -> Result<PathBuf, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("Error: 'cwd' must be an absolute workspace path (received \"\").".to_string());
    }
    let expanded = expand_home_path(trimmed);
    if !expanded.is_absolute() {
        return Err(format!(
            "Error: 'cwd' must be an absolute workspace path (received {:?}).",
            raw
        ));
    }
    Ok(normalize_lexical(&expanded))
}

/// Resolves a relative or absolute path against `cwd`.
pub fn resolve_under_cwd(cwd: &Path, raw: &str) -> PathBuf {
    let expanded = expand_home_path(raw);
    if expanded.is_absolute() {
        normalize_lexical(&expanded)
    } else {
        normalize_lexical(&cwd.join(expanded))
    }
}

/// Converts a path to POSIX forward-slash representation for deterministic output.
pub fn to_posix_string(path: &Path) -> String {
    path.to_string_lossy().replace('\\', "/")
}

/// Formats an absolute filesystem path as a `file://` URI.
pub fn path_to_file_uri(path: &Path) -> String {
    let posix = to_posix_string(path);
    let mut encoded = String::with_capacity(posix.len() + 7);
    encoded.push_str("file://");
    for b in posix.bytes() {
        match b {
            b'A'..=b'Z'
            | b'a'..=b'z'
            | b'0'..=b'9'
            | b'-'
            | b'_'
            | b'.'
            | b'~'
            | b'/'
            | b':' => encoded.push(b as char),
            _ => {
                encoded.push('%');
                encoded.push_str(&format!("{b:02X}"));
            }
        }
    }
    encoded
}

fn percent_decode(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let (Some(h), Some(l)) = (hex_val(bytes[i + 1]), hex_val(bytes[i + 2])) {
                out.push((h << 4) | l);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}
