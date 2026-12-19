//! macOS permission onboarding (drag-to-grant guide) and post-re-sign TCC reset.
//!
//! Modeled after Pebble's `permissions_darwin.go`, `PebblePermissionDragGuidePanel.swift`,
//! and `PebbleDesktopPermissionsCoordinator.swift`.
//!
//! Non-macOS targets compile cleanly with zero extra dependencies and report
//! `PermissionStatus::Unsupported` for live probes.

use std::fmt;
use std::path::{Path, PathBuf};

use anyhow::{bail, Result};

/// Stable bundle / codesign identifier used by macOS TCC for `agent-workspace-mcp`.
pub const DEFAULT_BUNDLE_ID: &str = "dev.agent-workspace-mcp.server";

/// macOS System Settings Privacy & Security deep links.
pub const PRIVACY_ROOT_URI: &str =
    "x-apple.systempreferences:com.apple.preference.security?Privacy";
pub const PRIVACY_SCREEN_CAPTURE_URI: &str =
    "x-apple.systempreferences:com.apple.preference.security?Privacy_ScreenCapture";
pub const PRIVACY_ACCESSIBILITY_URI: &str =
    "x-apple.systempreferences:com.apple.preference.security?Privacy_Accessibility";
pub const PRIVACY_FULL_DISK_ACCESS_URI: &str =
    "x-apple.systempreferences:com.apple.preference.security?Privacy_AllFiles";
pub const PRIVACY_FILES_AND_FOLDERS_URI: &str =
    "x-apple.systempreferences:com.apple.preference.security?Privacy_FilesAndFolders";

/// Permission identifiers supported by the onboarding and reset flow.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum PermissionId {
    ScreenRecording,
    Accessibility,
    FullDiskAccess,
    FilesAndFolders,
}

impl PermissionId {
    pub const ALL: &'static [PermissionId] = &[
        PermissionId::ScreenRecording,
        PermissionId::Accessibility,
        PermissionId::FullDiskAccess,
        PermissionId::FilesAndFolders,
    ];

    #[cfg_attr(not(target_os = "macos"), allow(dead_code))]
    pub fn as_str(self) -> &'static str {
        match self {
            PermissionId::ScreenRecording => "screen_recording",
            PermissionId::Accessibility => "accessibility",
            PermissionId::FullDiskAccess => "full_disk_access",
            PermissionId::FilesAndFolders => "files_and_folders",
        }
    }

    pub fn display_name(self) -> &'static str {
        match self {
            PermissionId::ScreenRecording => "Screen Recording",
            PermissionId::Accessibility => "Accessibility",
            PermissionId::FullDiskAccess => "Full Disk Access",
            PermissionId::FilesAndFolders => "Files and Folders",
        }
    }

    #[cfg_attr(not(target_os = "macos"), allow(dead_code))]
    pub fn description(self) -> &'static str {
        match self {
            PermissionId::ScreenRecording => {
                "Capture desktop screens or screenshots when running GUI automation tools."
            }
            PermissionId::Accessibility => {
                "Control UI elements and keyboard/mouse input (shown as \"Device Control and Data Access\" on macOS 27+)."
            }
            PermissionId::FullDiskAccess => {
                "Read protected directories (e.g. Mail, TCC metadata) without repeated prompts."
            }
            PermissionId::FilesAndFolders => {
                "Access Desktop, Documents, and Downloads folders referenced by workspaces or skills."
            }
        }
    }

    pub fn privacy_uri(self) -> &'static str {
        match self {
            PermissionId::ScreenRecording => PRIVACY_SCREEN_CAPTURE_URI,
            PermissionId::Accessibility => PRIVACY_ACCESSIBILITY_URI,
            PermissionId::FullDiskAccess => PRIVACY_FULL_DISK_ACCESS_URI,
            PermissionId::FilesAndFolders => PRIVACY_FILES_AND_FOLDERS_URI,
        }
    }

    /// `tccutil reset <service> <bundle_id>` service names for this permission.
    pub fn tcc_services(self) -> &'static [&'static str] {
        match self {
            PermissionId::ScreenRecording => &["ScreenCapture"],
            PermissionId::Accessibility => &["Accessibility"],
            PermissionId::FullDiskAccess => &["SystemPolicyAllFiles"],
            PermissionId::FilesAndFolders => &[
                "SystemPolicyDesktopFolder",
                "SystemPolicyDocumentsFolder",
                "SystemPolicyDownloadsFolder",
            ],
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().replace('-', "_").as_str() {
            "screen_recording" | "screencapture" | "screen_capture" | "sr" => {
                Some(PermissionId::ScreenRecording)
            }
            "accessibility" | "ax" => Some(PermissionId::Accessibility),
            "full_disk_access" | "fda" | "all_files" | "systempolicyallfiles" => {
                Some(PermissionId::FullDiskAccess)
            }
            "files_and_folders" | "files" | "folders" | "files_folders" => {
                Some(PermissionId::FilesAndFolders)
            }
            _ => None,
        }
    }
}

/// Live permission state reported by status checks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
pub enum PermissionStatus {
    Granted,
    Denied,
    NotDetermined,
    Unsupported,
}

impl fmt::Display for PermissionStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let label = match self {
            PermissionStatus::Granted => "granted",
            PermissionStatus::Denied => "denied",
            PermissionStatus::NotDetermined => "not_determined",
            PermissionStatus::Unsupported => "unsupported",
        };
        f.write_str(label)
    }
}

/// One row in the permission status report.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PermissionEntry {
    pub id: PermissionId,
    pub status: PermissionStatus,
}

/// CLI options for `agent-workspace-mcp permissions ...`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PermissionsCommand {
    Status,
    Guide {
        permission: String,
        bundle_id: String,
        binary: Option<PathBuf>,
    },
    Open {
        target: String,
    },
    Reset {
        target: String,
        bundle_id: String,
        dry_run: bool,
    },
}

/// Validates a macOS bundle / signing identifier to prevent unsafe CLI arguments.
/// Mirrors Pebble's `isSafeBundleID` in `pebble-kit/desktop/permissions_darwin.go`.
pub fn is_safe_bundle_id(s: &str) -> bool {
    !s.is_empty()
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

/// Resolves the System Settings Privacy & Security deep link for a permission id or `"all"`.
pub fn privacy_uri_for_target(target: &str) -> Result<&'static str> {
    let normalized = target.trim().to_ascii_lowercase().replace('-', "_");
    if normalized.is_empty() || normalized == "all" {
        return Ok(PRIVACY_ROOT_URI);
    }
    match PermissionId::parse(&normalized) {
        Some(id) => Ok(id.privacy_uri()),
        None => bail!(
            "Unknown permission '{target}'. Expected one of: screen_recording, accessibility, full_disk_access, files_and_folders, all"
        ),
    }
}

/// Resolves the list of `tccutil` service names for a permission id or `"all"`.
pub fn tcc_services_for_target(target: &str) -> Result<Vec<&'static str>> {
    let normalized = target.trim().to_ascii_lowercase().replace('-', "_");
    if normalized.is_empty() || normalized == "all" {
        let mut out = Vec::new();
        for id in PermissionId::ALL {
            out.extend_from_slice(id.tcc_services());
        }
        return Ok(out);
    }
    match PermissionId::parse(&normalized) {
        Some(id) => Ok(id.tcc_services().to_vec()),
        None => bail!(
            "Unknown permission '{target}'. Expected one of: screen_recording, accessibility, full_disk_access, files_and_folders, all"
        ),
    }
}

/// Builds the exact `/usr/bin/tccutil reset <service> <bundle_id>` invocations.
pub fn build_tccutil_reset_commands(bundle_id: &str, target: &str) -> Result<Vec<Vec<String>>> {
    if !is_safe_bundle_id(bundle_id) {
        bail!(
            "Invalid bundle identifier '{bundle_id}'. Allowed characters: ASCII letters, digits, '.', '_', '-'"
        );
    }
    let services = tcc_services_for_target(target)?;
    Ok(services
        .into_iter()
        .map(|svc| {
            vec![
                "/usr/bin/tccutil".to_string(),
                "reset".to_string(),
                svc.to_string(),
                bundle_id.to_string(),
            ]
        })
        .collect())
}

/// Returns true when a code-signing profile changed between runs (e.g. ad-hoc → Developer ID),
/// meaning macOS TCC entries anchored to the old `cdhash` or team may need `tccutil reset`.
pub fn should_suggest_reset(prev_profile: Option<&str>, current_profile: Option<&str>) -> bool {
    match (prev_profile, current_profile) {
        (Some(prev), Some(curr)) => {
            let p = prev.trim();
            let c = curr.trim();
            !p.is_empty() && !c.is_empty() && p != c
        }
        _ => false,
    }
}

/// Parses `codesign -dv --verbose=2 <binary>` stderr output into a concise profile string.
pub fn parse_codesign_profile(stderr_output: &str) -> Option<String> {
    let mut identifier: Option<&str> = None;
    let mut team: Option<&str> = None;
    let mut adhoc = false;
    let mut cdhash: Option<&str> = None;

    for line in stderr_output.lines() {
        let trimmed = line.trim();
        if let Some(val) = trimmed.strip_prefix("Identifier=") {
            if !val.trim().is_empty() {
                identifier = Some(val.trim());
            }
        } else if let Some(val) = trimmed.strip_prefix("TeamIdentifier=") {
            let v = val.trim();
            if !v.is_empty() && v != "not set" {
                team = Some(v);
            }
        } else if let Some(val) = trimmed.strip_prefix("Signature=") {
            if val.trim().eq_ignore_ascii_case("adhoc") {
                adhoc = true;
            }
        } else if let Some(val) = trimmed.strip_prefix("CDHash=") {
            if !val.trim().is_empty() {
                cdhash = Some(val.trim());
            }
        }
    }

    if let Some(t) = team {
        let id = identifier.unwrap_or("unknown");
        return Some(format!("team:{t}:{id}"));
    }
    if adhoc {
        let hash = cdhash.unwrap_or("unknown");
        return Some(format!("adhoc:{hash}"));
    }
    identifier.map(|id| format!("id:{id}"))
}

/// Parses CLI arguments after `permissions`.
pub fn parse_permissions_args(args: &[String]) -> Result<PermissionsCommand> {
    let action = args.first().map(|s| s.as_str()).unwrap_or("status");
    let rest = if args.is_empty() { &[][..] } else { &args[1..] };

    match action {
        "status" | "check" | "list" => Ok(PermissionsCommand::Status),
        "guide" | "drag" | "ui" => {
            let mut permission = "screen_recording".to_string();
            let mut bundle_id = DEFAULT_BUNDLE_ID.to_string();
            let mut binary = None;
            let mut i = 0;
            while i < rest.len() {
                match rest[i].as_str() {
                    "--permission" | "-p" => {
                        let val = rest
                            .get(i + 1)
                            .ok_or_else(|| anyhow::anyhow!("missing value for {}", rest[i]))?;
                        permission = val.clone();
                        i += 2;
                    }
                    "--bundle-id" => {
                        let val = rest
                            .get(i + 1)
                            .ok_or_else(|| anyhow::anyhow!("missing value for --bundle-id"))?;
                        bundle_id = val.clone();
                        i += 2;
                    }
                    "--binary" => {
                        let val = rest
                            .get(i + 1)
                            .ok_or_else(|| anyhow::anyhow!("missing value for --binary"))?;
                        binary = Some(PathBuf::from(val));
                        i += 2;
                    }
                    other if !other.starts_with('-') => {
                        permission = other.to_string();
                        i += 1;
                    }
                    other => bail!("Unknown option for `permissions guide`: {other}"),
                }
            }
            if !is_safe_bundle_id(&bundle_id) {
                bail!("Invalid bundle identifier '{bundle_id}'");
            }
            // Validate permission id early so typos fail fast.
            let _ = privacy_uri_for_target(&permission)?;
            Ok(PermissionsCommand::Guide {
                permission,
                bundle_id,
                binary,
            })
        }
        "open" => {
            let target = rest.first().map(|s| s.as_str()).unwrap_or("all").to_string();
            let _ = privacy_uri_for_target(&target)?;
            Ok(PermissionsCommand::Open { target })
        }
        "reset" => {
            let mut target = "all".to_string();
            let mut bundle_id = DEFAULT_BUNDLE_ID.to_string();
            let mut dry_run = false;
            let mut i = 0;
            while i < rest.len() {
                match rest[i].as_str() {
                    "--bundle-id" => {
                        let val = rest
                            .get(i + 1)
                            .ok_or_else(|| anyhow::anyhow!("missing value for --bundle-id"))?;
                        bundle_id = val.clone();
                        i += 2;
                    }
                    "--dry-run" => {
                        dry_run = true;
                        i += 1;
                    }
                    other if !other.starts_with('-') => {
                        target = other.to_string();
                        i += 1;
                    }
                    other => bail!("Unknown option for `permissions reset`: {other}"),
                }
            }
            // Validate target & bundle id upfront.
            let _ = build_tccutil_reset_commands(&bundle_id, &target)?;
            Ok(PermissionsCommand::Reset {
                target,
                bundle_id,
                dry_run,
            })
        }
        other => bail!(
            "Unknown permissions action '{other}'. Expected one of: status, guide, open, reset"
        ),
    }
}

/// Formats a human-readable permissions report.
pub fn format_status_report(
    entries: &[PermissionEntry],
    bundle_id: &str,
    binary_path: &Path,
    codesign_profile: Option<&str>,
) -> String {
    let mut out = String::new();
    out.push_str(&format!(
        "macOS Permissions (bundle id: {bundle_id})\n"
    ));
    out.push_str(&format!("  Target binary:    {}\n", binary_path.display()));
    out.push_str(&format!(
        "  Signing profile:  {}\n",
        codesign_profile.unwrap_or("unavailable (non-macOS or unsigned)")
    ));
    out.push('\n');
    for entry in entries {
        out.push_str(&format!(
            "  - {:<20} {:<15} {}\n",
            entry.id.display_name(),
            entry.status,
            entry.id.privacy_uri()
        ));
    }
    out.push('\n');
    out.push_str("Quick actions:\n");
    out.push_str("  Open drag-to-grant guide:  agent-workspace-mcp permissions guide\n");
    out.push_str("  Open System Settings pane: agent-workspace-mcp permissions open <screen_recording|accessibility|full_disk_access|files_and_folders|all>\n");
    out.push_str(&format!(
        "  Reset after re-signing:    agent-workspace-mcp permissions reset all --bundle-id {bundle_id}\n"
    ));
    out
}

/// Resolves the path of the running `agent-workspace-mcp` executable.
pub fn resolve_target_binary_path(override_path: Option<&Path>) -> PathBuf {
    if let Some(p) = override_path {
        return p.to_path_buf();
    }
    std::env::current_exe().unwrap_or_else(|_| PathBuf::from("agent-workspace-mcp"))
}

/// Executes a parsed `PermissionsCommand`.
pub fn run_permissions_command(args: &[String]) -> Result<()> {
    let cmd = parse_permissions_args(args)?;
    match cmd {
        PermissionsCommand::Status => {
            let bin = resolve_target_binary_path(None);
            let entries = platform::check_all_permissions();
            let profile = platform::detect_codesign_profile(&bin);
            print!(
                "{}",
                format_status_report(&entries, DEFAULT_BUNDLE_ID, &bin, profile.as_deref())
            );
            Ok(())
        }
        PermissionsCommand::Guide {
            permission,
            bundle_id,
            binary,
        } => {
            let bin = resolve_target_binary_path(binary.as_deref());
            platform::launch_drag_guide(&bin, &bundle_id, &permission)
        }
        PermissionsCommand::Open { target } => {
            let uri = privacy_uri_for_target(&target)?;
            platform::open_system_settings(uri)
        }
        PermissionsCommand::Reset {
            target,
            bundle_id,
            dry_run,
        } => {
            let cmds = build_tccutil_reset_commands(&bundle_id, &target)?;
            platform::reset_tcc_entries(&cmds, &bundle_id, dry_run)
        }
    }
}

#[cfg(target_os = "macos")]
mod platform {
    use std::path::{Path, PathBuf};
    use std::process::Command;

    use anyhow::{Context, Result};

    use super::{parse_codesign_profile, PermissionEntry, PermissionId, PermissionStatus};

    pub fn detect_codesign_profile(binary_path: &Path) -> Option<String> {
        let output = Command::new("/usr/bin/codesign")
            .args(["-dv", "--verbose=2"])
            .arg(binary_path)
            .output()
            .ok()?;
        let stderr = String::from_utf8_lossy(&output.stderr);
        parse_codesign_profile(&stderr)
    }

    fn check_full_disk_access() -> PermissionStatus {
        let Some(home) = std::env::var_os("HOME").map(PathBuf::from) else {
            return PermissionStatus::NotDetermined;
        };
        let probes = [
            home.join("Library/Application Support/com.apple.TCC/TCC.db"),
            home.join("Library/Mail"),
        ];
        for path in probes {
            let Ok(meta) = std::fs::metadata(&path) else {
                continue;
            };
            if meta.is_dir() {
                return match std::fs::read_dir(&path) {
                    Ok(_) => PermissionStatus::Granted,
                    Err(_) => PermissionStatus::Denied,
                };
            }
            return match std::fs::File::open(&path) {
                Ok(_) => PermissionStatus::Granted,
                Err(_) => PermissionStatus::Denied,
            };
        }
        PermissionStatus::NotDetermined
    }

    fn check_files_and_folders() -> PermissionStatus {
        let Some(home) = std::env::var_os("HOME").map(PathBuf::from) else {
            return PermissionStatus::NotDetermined;
        };
        let mut saw_any = false;
        let mut saw_denied = false;
        for name in ["Desktop", "Documents", "Downloads"] {
            let p = home.join(name);
            if !p.exists() {
                continue;
            }
            saw_any = true;
            if std::fs::read_dir(&p).is_err() {
                saw_denied = true;
            }
        }
        if !saw_any {
            PermissionStatus::NotDetermined
        } else if saw_denied {
            PermissionStatus::Denied
        } else {
            PermissionStatus::Granted
        }
    }

    fn check_swift_tcc_probe(expr: &str) -> PermissionStatus {
        let output = Command::new("/usr/bin/swift")
            .args(["-e", expr])
            .output();
        let Ok(out) = output else {
            return PermissionStatus::NotDetermined;
        };
        if !out.status.success() {
            return PermissionStatus::NotDetermined;
        }
        match String::from_utf8_lossy(&out.stdout).trim() {
            "1" | "true" => PermissionStatus::Granted,
            "0" | "false" => PermissionStatus::Denied,
            _ => PermissionStatus::NotDetermined,
        }
    }

    pub fn check_all_permissions() -> Vec<PermissionEntry> {
        vec![
            PermissionEntry {
                id: PermissionId::ScreenRecording,
                status: check_swift_tcc_probe(
                    "import CoreGraphics; print(CGPreflightScreenCaptureAccess() ? 1 : 0)",
                ),
            },
            PermissionEntry {
                id: PermissionId::Accessibility,
                status: check_swift_tcc_probe(
                    "import ApplicationServices; print(AXIsProcessTrusted() ? 1 : 0)",
                ),
            },
            PermissionEntry {
                id: PermissionId::FullDiskAccess,
                status: check_full_disk_access(),
            },
            PermissionEntry {
                id: PermissionId::FilesAndFolders,
                status: check_files_and_folders(),
            },
        ]
    }

    pub fn open_system_settings(uri: &str) -> Result<()> {
        let status = Command::new("/usr/bin/open")
            .arg(uri)
            .status()
            .with_context(|| format!("failed to invoke /usr/bin/open {uri}"))?;
        if !status.success() {
            anyhow::bail!("/usr/bin/open exited with status {status} for {uri}");
        }
        println!("Opened System Settings: {uri}");
        Ok(())
    }

    pub fn reset_tcc_entries(
        cmds: &[Vec<String>],
        bundle_id: &str,
        dry_run: bool,
    ) -> Result<()> {
        for argv in cmds {
            if dry_run {
                println!("[dry-run] {}", argv.join(" "));
                continue;
            }
            let status = Command::new(&argv[0])
                .args(&argv[1..])
                .status()
                .with_context(|| format!("failed to run {}", argv.join(" ")))?;
            if status.success() {
                println!("Reset OK: {}", argv.join(" "));
            } else {
                eprintln!(
                    "Reset skipped/non-zero ({status}): {} (entry may not exist yet)",
                    argv.join(" ")
                );
            }
        }
        println!();
        println!("Next steps after resetting TCC entries for '{bundle_id}':");
        println!("  1. Restart the daemon if running via launchd.");
        println!("  2. Run `agent-workspace-mcp permissions guide` to drag the signed binary/app into System Settings.");
        println!("  3. Re-enable each toggle when prompted, then verify with `agent-workspace-mcp permissions status`.");
        Ok(())
    }

    fn locate_guide_helper(binary_path: &Path) -> Option<PathBuf> {
        let mut candidates = Vec::new();
        if let Some(dir) = binary_path.parent() {
            candidates.push(dir.join("AgentWorkspacePermissions.app/Contents/MacOS/AgentWorkspacePermissions"));
            candidates.push(dir.join("agent-workspace-permissions"));
        }
        if let Some(home) = std::env::var_os("HOME").map(PathBuf::from) {
            candidates.push(home.join("Applications/AgentWorkspacePermissions.app/Contents/MacOS/AgentWorkspacePermissions"));
            candidates.push(home.join(".local/bin/agent-workspace-permissions"));
        }
        candidates.push(PathBuf::from(
            "/Applications/AgentWorkspacePermissions.app/Contents/MacOS/AgentWorkspacePermissions",
        ));
        candidates.into_iter().find(|p| p.is_file())
    }

    pub fn launch_drag_guide(binary_path: &Path, bundle_id: &str, permission: &str) -> Result<()> {
        if let Some(helper) = locate_guide_helper(binary_path) {
            let status = Command::new(&helper)
                .args([
                    "--binary",
                    &binary_path.to_string_lossy(),
                    "--bundle-id",
                    bundle_id,
                    "--permission",
                    permission,
                ])
                .status()
                .with_context(|| format!("failed to launch {}", helper.display()))?;
            if !status.success() {
                anyhow::bail!("permission guide exited with status {status}");
            }
            return Ok(());
        }

        // Fall back to opening the System Settings pane + Finder reveal so the user can drag directly.
        let uri = super::privacy_uri_for_target(permission)?;
        let _ = open_system_settings(uri);
        let _ = Command::new("/usr/bin/open")
            .args(["-R"])
            .arg(binary_path)
            .status();
        println!("Native guide helper not installed yet. Revealed target in Finder:");
        println!("  {}", binary_path.display());
        println!("Build the floating SwiftUI panel on macOS with:");
        println!("  ./scripts/build-macos-permissions-app.sh");
        Ok(())
    }
}

#[cfg(not(target_os = "macos"))]
mod platform {
    use std::path::Path;

    use anyhow::Result;

    use super::{PermissionEntry, PermissionId, PermissionStatus};

    pub fn detect_codesign_profile(_binary_path: &Path) -> Option<String> {
        None
    }

    pub fn check_all_permissions() -> Vec<PermissionEntry> {
        PermissionId::ALL
            .iter()
            .copied()
            .map(|id| PermissionEntry {
                id,
                status: PermissionStatus::Unsupported,
            })
            .collect()
    }

    pub fn open_system_settings(uri: &str) -> Result<()> {
        println!(
            "Skipping System Settings open on non-macOS host (target URI: {uri})."
        );
        Ok(())
    }

    pub fn reset_tcc_entries(
        cmds: &[Vec<String>],
        bundle_id: &str,
        dry_run: bool,
    ) -> Result<()> {
        if dry_run {
            for argv in cmds {
                println!("[dry-run] {}", argv.join(" "));
            }
            return Ok(());
        }
        println!(
            "macOS TCC reset is only available on macOS. Planned commands for '{bundle_id}':"
        );
        for argv in cmds {
            println!("  {}", argv.join(" "));
        }
        Ok(())
    }

    pub fn launch_drag_guide(binary_path: &Path, bundle_id: &str, permission: &str) -> Result<()> {
        println!(
            "The macOS drag-to-grant permission guide is only available on macOS."
        );
        println!("  Target binary: {}", binary_path.display());
        println!("  Bundle ID:     {bundle_id}");
        println!("  Permission:    {permission}");
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bundle_id_validation_matches_pebble_rules() {
        assert!(is_safe_bundle_id(DEFAULT_BUNDLE_ID));
        assert!(is_safe_bundle_id("local.pebble.desktop"));
        assert!(is_safe_bundle_id("dev_test-1.app"));
        assert!(!is_safe_bundle_id(""));
        assert!(!is_safe_bundle_id("dev.agent;rm -rf /"));
        assert!(!is_safe_bundle_id("dev.agent space"));
    }

    #[test]
    fn permission_id_and_uris_cover_all_four_permissions() {
        assert_eq!(PermissionId::ALL.len(), 4);
        assert_eq!(
            privacy_uri_for_target("screen_recording").unwrap(),
            PRIVACY_SCREEN_CAPTURE_URI
        );
        assert_eq!(
            privacy_uri_for_target("accessibility").unwrap(),
            PRIVACY_ACCESSIBILITY_URI
        );
        assert_eq!(
            privacy_uri_for_target("full_disk_access").unwrap(),
            PRIVACY_FULL_DISK_ACCESS_URI
        );
        assert_eq!(
            privacy_uri_for_target("files_and_folders").unwrap(),
            PRIVACY_FILES_AND_FOLDERS_URI
        );
        assert_eq!(privacy_uri_for_target("all").unwrap(), PRIVACY_ROOT_URI);
        assert!(privacy_uri_for_target("unknown_perm").is_err());
    }

    #[test]
    fn reset_commands_include_all_expected_tcc_services() {
        let all = build_tccutil_reset_commands(DEFAULT_BUNDLE_ID, "all").unwrap();
        let services: Vec<&str> = all.iter().map(|c| c[2].as_str()).collect();
        assert_eq!(
            services,
            vec![
                "ScreenCapture",
                "Accessibility",
                "SystemPolicyAllFiles",
                "SystemPolicyDesktopFolder",
                "SystemPolicyDocumentsFolder",
                "SystemPolicyDownloadsFolder",
            ]
        );
        for cmd in &all {
            assert_eq!(cmd[0], "/usr/bin/tccutil");
            assert_eq!(cmd[1], "reset");
            assert_eq!(cmd[3], DEFAULT_BUNDLE_ID);
        }
        assert!(build_tccutil_reset_commands("bad id!", "all").is_err());
    }

    #[test]
    fn codesign_profile_parsing_and_change_detection() {
        let devid = "Executable=/usr/local/bin/agent-workspace-mcp\nIdentifier=dev.agent-workspace-mcp.server\nTeamIdentifier=9SK9K2BH23\n";
        let adhoc = "Executable=/tmp/bin\nIdentifier=agent-workspace-mcp\nSignature=adhoc\nCDHash=deadbeef\nTeamIdentifier=not set\n";
        let p_devid = parse_codesign_profile(devid);
        let p_adhoc = parse_codesign_profile(adhoc);
        assert_eq!(p_devid.as_deref(), Some("team:9SK9K2BH23:dev.agent-workspace-mcp.server"));
        assert_eq!(p_adhoc.as_deref(), Some("adhoc:deadbeef"));
        assert!(should_suggest_reset(p_adhoc.as_deref(), p_devid.as_deref()));
        assert!(!should_suggest_reset(p_devid.as_deref(), p_devid.as_deref()));
        assert!(!should_suggest_reset(None, p_devid.as_deref()));
    }

    #[test]
    fn cli_arg_parser_handles_all_subactions() {
        assert_eq!(
            parse_permissions_args(&[]).unwrap(),
            PermissionsCommand::Status
        );
        assert_eq!(
            parse_permissions_args(&["reset".into(), "screen_recording".into(), "--dry-run".into()])
                .unwrap(),
            PermissionsCommand::Reset {
                target: "screen_recording".into(),
                bundle_id: DEFAULT_BUNDLE_ID.into(),
                dry_run: true,
            }
        );
        assert_eq!(
            parse_permissions_args(&[
                "guide".into(),
                "--permission".into(),
                "accessibility".into(),
            ])
            .unwrap(),
            PermissionsCommand::Guide {
                permission: "accessibility".into(),
                bundle_id: DEFAULT_BUNDLE_ID.into(),
                binary: None,
            }
        );
        assert_eq!(
            parse_permissions_args(&["open".into(), "full_disk_access".into()]).unwrap(),
            PermissionsCommand::Open {
                target: "full_disk_access".into(),
            }
        );
        assert!(parse_permissions_args(&["bogus".into()]).is_err());
    }

    #[test]
    fn status_report_formats_cleanly() {
        let entries = vec![PermissionEntry {
            id: PermissionId::ScreenRecording,
            status: PermissionStatus::Unsupported,
        }];
        let report = format_status_report(
            &entries,
            DEFAULT_BUNDLE_ID,
            Path::new("/usr/local/bin/agent-workspace-mcp"),
            None,
        );
        assert!(report.contains(DEFAULT_BUNDLE_ID));
        assert!(report.contains("Screen Recording"));
        assert!(report.contains("unsupported"));
        assert!(report.contains("permissions reset all"));
    }
}
