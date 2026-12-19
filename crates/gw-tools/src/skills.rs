use std::collections::{BTreeMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::path_utils::{expand_home_path, home_dir, normalize_lexical};

pub const MAX_DESCRIPTION_CHARS: usize = 160;
pub const MAX_SKILLS_PROMPT_CHARS: usize = 4_500;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiscoveredSkill {
    pub name: string_type::StringAlias,
    pub description: String,
    pub path: String,
}

mod string_type {
    pub type StringAlias = String;
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SkillsDiscoveryConfig {
    pub enabled: bool,
    pub paths: Vec<String>,
    /// Optional override for the home directory (primarily used by tests).
    #[serde(skip)]
    pub home_override: Option<PathBuf>,
}

impl Default for SkillsDiscoveryConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            paths: Vec::new(),
            home_override: None,
        }
    }
}

/// Scans configured paths plus `~/.agents/skills`, `~/.claude/skills`, `~/.codex/skills`,
/// and `~/.gemini-workspace/skills` for `<skill_dir>/SKILL.md` files.
pub fn discover_local_skills(config: &SkillsDiscoveryConfig) -> Vec<DiscoveredSkill> {
    if !config.enabled {
        return Vec::new();
    }

    let mut candidates: Vec<PathBuf> = config
        .paths
        .iter()
        .map(|p| normalize_lexical(&expand_home_path(p)))
        .collect();

    if let Some(home) = config.home_override.clone().or_else(home_dir) {
        candidates.push(home.join(".agents").join("skills"));
        candidates.push(home.join(".claude").join("skills"));
        candidates.push(home.join(".codex").join("skills"));
        candidates.push(home.join(".gemini-workspace").join("skills"));
    }

    let mut visited_dirs: HashSet<PathBuf> = HashSet::new();
    let mut seen_names: HashSet<String> = HashSet::new();
    let mut ordered_skills: Vec<DiscoveredSkill> = Vec::new();

    for root in candidates {
        let canonical_or_norm = fs::canonicalize(&root).unwrap_or_else(|_| root.clone());
        if !visited_dirs.insert(canonical_or_norm) {
            continue;
        }

        let Some(root_skills) = scan_skill_root_with_timeout(root, std::time::Duration::from_millis(1500)) else {
            continue;
        };

        for parsed in root_skills {
            if seen_names.insert(parsed.name.clone()) {
                ordered_skills.push(parsed);
            }
        }
    }

    ordered_skills
}

/// Scans a single skills root directory on a worker thread with a bounded timeout so that
/// macOS TCC-protected symlinks (e.g. `~/Documents`) or stalled network mounts cannot
/// deadlock server startup under `launchd`.
fn scan_skill_root_with_timeout(
    root: PathBuf,
    timeout: std::time::Duration,
) -> Option<Vec<DiscoveredSkill>> {
    let root_norm = root.to_string_lossy().replace('\\', "/");
    if root_norm.contains("/CoreDevice/DeviceFS")
        || root_norm.contains("/Library/Developer/CoreDevice/DeviceFS")
        || root_norm.ends_with("CoreDevice/DeviceFS")
    {
        return Some(Vec::new());
    }
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let mut found = Vec::new();
        if !root.is_dir() {
            let _ = tx.send(found);
            return;
        }
        let mut entries: Vec<String> = match fs::read_dir(&root) {
            Ok(rd) => rd
                .filter_map(|e| e.ok())
                .filter_map(|e| e.file_name().into_string().ok())
                .collect(),
            Err(_) => {
                let _ = tx.send(found);
                return;
            }
        };
        entries.sort();

        for entry in entries {
            if entry.starts_with('.') {
                continue;
            }
            let skill_dir = root.join(&entry);
            if !skill_dir.is_dir() {
                continue;
            }
            let skill_file = skill_dir.join("SKILL.md");
            if !skill_file.is_file() {
                continue;
            }
            if let Ok(raw) = fs::read_to_string(&skill_file) {
                let fallback_name = skill_dir
                    .file_name()
                    .and_then(|n| n.to_str())
                    .unwrap_or(&entry);
                found.push(parse_skill_markdown(
                    &raw,
                    fallback_name,
                    &skill_file.to_string_lossy(),
                ));
            }
        }
        let _ = tx.send(found);
    });

    rx.recv_timeout(timeout).ok()
}

/// Formats discovered skills into an MCP server `instructions` section,
/// matching `gemini-workspace`'s truncation limits (`MAX_DESCRIPTION_CHARS = 160`,
/// `MAX_SKILLS_PROMPT_CHARS = 4500`).
pub fn format_skills_for_instructions(skills: &[DiscoveredSkill]) -> String {
    if skills.is_empty() {
        return String::new();
    }

    let header = "Available local skills on this Mac (when a task matches a skill, read its SKILL.md with read_file first):";
    let mut lines = vec![header.to_string()];
    let mut total_chars = header.chars().count();

    for skill in skills {
        let desc = truncate_chars_with_ellipsis(&skill.description, MAX_DESCRIPTION_CHARS);
        let line = if desc.is_empty() {
            format!("- {} ({})", skill.name, skill.path)
        } else {
            format!("- {} ({}): {}", skill.name, skill.path, desc)
        };
        let line_len = line.chars().count();
        if total_chars + line_len + 1 > MAX_SKILLS_PROMPT_CHARS {
            break;
        }
        lines.push(line);
        total_chars += line_len + 1;
    }

    lines.join("\n")
}

/// Parses a `SKILL.md` file's YAML frontmatter (`name`, `description`) with
/// fallback to the directory name and first non-heading body paragraph.
pub fn parse_skill_markdown(raw: &str, fallback_name: &str, skill_path: &str) -> DiscoveredSkill {
    let normalized = raw.replace("\r\n", "\n");
    if !normalized.starts_with("---\n") {
        return DiscoveredSkill {
            name: fallback_name.to_string(),
            description: collapse_ws(&first_paragraph(&normalized)),
            path: skill_path.to_string(),
        };
    }

    let rest = &normalized[4..];
    let Some(end_idx) = rest.find("\n---\n").or_else(|| {
        if rest.ends_with("\n---") {
            Some(rest.len() - 4)
        } else {
            None
        }
    }) else {
        return DiscoveredSkill {
            name: fallback_name.to_string(),
            description: collapse_ws(&first_paragraph(&normalized)),
            path: skill_path.to_string(),
        };
    };

    let frontmatter = &rest[..end_idx];
    let body_start = (end_idx + 5).min(rest.len());
    let body = &rest[body_start..];

    let mut fields: BTreeMap<String, String> = BTreeMap::new();
    let lines: Vec<&str> = frontmatter.split('\n').collect();
    let mut i = 0;
    while i < lines.len() {
        let line = lines[i];
        if let Some((key_raw, val_raw)) = line.split_once(':') {
            let key = key_raw.trim();
            if !key.is_empty()
                && key
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
            {
                let trimmed_val = val_raw.trim();
                let value = if matches!(trimmed_val, "|" | ">" | "|-" | ">-") {
                    let mut block_lines = Vec::new();
                    while i + 1 < lines.len()
                        && (lines[i + 1].starts_with(' ') || lines[i + 1].starts_with('\t'))
                    {
                        i += 1;
                        block_lines.push(lines[i].trim());
                    }
                    block_lines.join(" ")
                } else {
                    strip_quotes(trimmed_val).to_string()
                };
                if !value.is_empty() {
                    fields.insert(key.to_string(), value);
                }
            }
        }
        i += 1;
    }

    let name = fields
        .remove("name")
        .unwrap_or_else(|| fallback_name.to_string());
    let description = fields
        .remove("description")
        .unwrap_or_else(|| first_paragraph(body));

    DiscoveredSkill {
        name,
        description: collapse_ws(&description),
        path: skill_path.to_string(),
    }
}

/// Convenience helper for scanning a custom list of skill roots directly.
pub fn scan_skill_roots(roots: &[&Path]) -> Vec<DiscoveredSkill> {
    let config = SkillsDiscoveryConfig {
        enabled: true,
        paths: roots
            .iter()
            .map(|p| p.to_string_lossy().into_owned())
            .collect(),
        home_override: Some(PathBuf::from("/nonexistent-home-for-explicit-scan")),
    };
    discover_local_skills(&config)
}

fn strip_quotes(s: &str) -> &str {
    if (s.starts_with('"') && s.ends_with('"') && s.len() >= 2)
        || (s.starts_with('\'') && s.ends_with('\'') && s.len() >= 2)
    {
        &s[1..s.len() - 1]
    } else {
        s
    }
}

fn first_paragraph(text: &str) -> String {
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        return trimmed.to_string();
    }
    String::new()
}

fn collapse_ws(s: &str) -> String {
    s.split_whitespace().collect::<Vec<_>>().join(" ")
}

fn truncate_chars_with_ellipsis(s: &str, max_chars: usize) -> String {
    let count = s.chars().count();
    if count <= max_chars {
        return s.to_string();
    }
    let mut out: String = s.chars().take(max_chars.saturating_sub(1)).collect();
    out.push('…');
    out
}
