//! Configuration schema, JSONC parser, and environment-aware loader matching
//! `src/config-schema.ts`, `src/user-config.ts`, and `src/config.ts`.

use std::collections::HashSet;
use std::env;
use std::fs;
use std::path::{Path, PathBuf};

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use thiserror::Error;
use url::Url;

pub const GEMINI_WORKSPACE_CONFIG_VERSION: u32 = 1;
pub const GEMINI_WORKSPACE_CONFIG_SCHEMA_URL: &str =
    "https://raw.githubusercontent.com/Waishnav/devspace/main/schema/v1/devspace.schema.json";

pub const DEFAULT_ACCESS_TOKEN_TTL_SECONDS: u64 = 60 * 60; // 3600
pub const DEFAULT_REFRESH_TOKEN_TTL_SECONDS: u64 = 30 * 24 * 60 * 60; // 2592000
pub const DEFAULT_REFRESH_TOKEN_GRACE_SECONDS: u64 = 300;

pub const DEFAULT_AGY_EXPOSED_TOOLS: &[&str] = &[
    "read_file",
    "write_file",
    "edit_file",
    "run_command",
    "manage_task",
];

pub fn default_allowed_redirect_hosts() -> Vec<String> {
    vec![
        "gemini.google.com".to_string(),
        "oauth-redirect.googleusercontent.com".to_string(),
        "oauth-redirect-sandbox.googleusercontent.com".to_string(),
        "oauth-redirect-test.googleusercontent.com".to_string(),
        "chatgpt.com".to_string(),
        "localhost".to_string(),
        "127.0.0.1".to_string(),
    ]
}

pub fn default_scopes() -> Vec<String> {
    vec!["gemini-workspace".to_string()]
}

#[derive(Debug, Error)]
pub enum ConfigError {
    #[error("unable to read {path}: {message}")]
    FileRead { path: PathBuf, message: String },

    #[error("invalid configuration: {0}")]
    Validation(String),

    #[error("OAuth owner token is required. Run: gemini-workspace init")]
    MissingOwnerToken,

    #[error("OAuth owner token must be at least 16 characters long.")]
    OwnerTokenTooShort,

    #[error("invalid listen port override: {0}")]
    InvalidListenPort(String),

    #[error("invalid publicBaseUrl `{url}`: {message}")]
    InvalidPublicBaseUrl { url: String, message: String },
}

/// Matches `z.union([z.boolean(), z.literal("loopback")]).default(false)`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum TrustProxy {
    Bool(bool),
    Mode(String),
}

impl Default for TrustProxy {
    fn default() -> Self {
        Self::Bool(false)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct RawServerConfig {
    pub auto_approve_tools: Vec<String>,
    pub machine_name: Option<String>,
    pub host: String,
    pub port: u16,
    pub public_base_url: Option<String>,
    pub allowed_hosts: Vec<String>,
    pub trust_proxy: TrustProxy,
}

impl Default for RawServerConfig {
    fn default() -> Self {
        Self {
            auto_approve_tools: Vec::new(),
            machine_name: None,
            host: "127.0.0.1".to_string(),
            port: 7676,
            public_base_url: None,
            allowed_hosts: Vec::new(),
            trust_proxy: TrustProxy::default(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct RawStorageConfig {
    pub state_dir: String,
}

impl Default for RawStorageConfig {
    fn default() -> Self {
        Self {
            state_dir: "~/.local/share/gemini-workspace".to_string(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct RawAgyConfig {
    pub bin: Option<String>,
    pub workspace: String,
    pub agy_home: Option<String>,
    pub model_id: String,
    pub wire_protocol: String,
    pub hold_ms: u64,
    pub call_timeout_ms: u64,
    pub max_turns_per_session: u32,
    pub session_idle_ttl_ms: u64,
    pub exposed_tools: Vec<String>,
}

impl Default for RawAgyConfig {
    fn default() -> Self {
        Self {
            bin: None,
            workspace: "~".to_string(),
            agy_home: None,
            model_id: "gemini-3.1-pro-preview".to_string(),
            wire_protocol: "genai".to_string(),
            hold_ms: 45_000,
            call_timeout_ms: 50_000,
            max_turns_per_session: 80,
            session_idle_ttl_ms: 30 * 60_000,
            exposed_tools: DEFAULT_AGY_EXPOSED_TOOLS
                .iter()
                .map(|s| (*s).to_string())
                .collect(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct SkillsConfig {
    pub enabled: bool,
    pub paths: Vec<String>,
}

impl Default for SkillsConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            paths: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct CodeModeConfig {
    pub enabled: bool,
}

impl Default for CodeModeConfig {
    fn default() -> Self {
        Self { enabled: true }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct UiConfig {
    pub enabled: bool,
}

impl Default for UiConfig {
    fn default() -> Self {
        Self { enabled: true }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct ActivityConfig {
    pub enabled: bool,
    pub max_calls: usize,
}

impl Default for ActivityConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            max_calls: 500,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct RawLoggingConfig {
    pub level: String,
    pub format: String,
    pub requests: bool,
    pub assets: bool,
    pub tool_calls: bool,
    pub shell_commands: bool,
}

impl Default for RawLoggingConfig {
    fn default() -> Self {
        Self {
            level: "info".to_string(),
            format: "json".to_string(),
            requests: true,
            assets: false,
            tool_calls: true,
            shell_commands: false,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct RawOAuthConfig {
    pub access_token_ttl_seconds: u64,
    pub refresh_token_ttl_seconds: u64,
    pub refresh_token_grace_seconds: u64,
    pub scopes: Vec<String>,
    pub allowed_resource_urls: Vec<String>,
    pub allowed_redirect_hosts: Vec<String>,
}

impl Default for RawOAuthConfig {
    fn default() -> Self {
        Self {
            access_token_ttl_seconds: DEFAULT_ACCESS_TOKEN_TTL_SECONDS,
            refresh_token_ttl_seconds: DEFAULT_REFRESH_TOKEN_TTL_SECONDS,
            refresh_token_grace_seconds: DEFAULT_REFRESH_TOKEN_GRACE_SECONDS,
            scopes: default_scopes(),
            allowed_resource_urls: Vec::new(),
            allowed_redirect_hosts: default_allowed_redirect_hosts(),
        }
    }
}

/// On-disk `config.jsonc` representation. Unknown fields are ignored to preserve
/// compatibility with older Synrex/DevSpace configs (`.passthrough()` in Zod).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct RawGeminiWorkspaceConfig {
    #[serde(rename = "$schema")]
    pub schema: String,
    pub config_version: u32,
    pub server: RawServerConfig,
    pub storage: RawStorageConfig,
    pub agy: RawAgyConfig,
    pub skills: SkillsConfig,
    pub code_mode: CodeModeConfig,
    pub ui: UiConfig,
    pub activity: ActivityConfig,
    pub logging: RawLoggingConfig,
    pub oauth: RawOAuthConfig,
}

impl Default for RawGeminiWorkspaceConfig {
    fn default() -> Self {
        Self {
            schema: GEMINI_WORKSPACE_CONFIG_SCHEMA_URL.to_string(),
            config_version: GEMINI_WORKSPACE_CONFIG_VERSION,
            server: RawServerConfig::default(),
            storage: RawStorageConfig::default(),
            agy: RawAgyConfig::default(),
            skills: SkillsConfig::default(),
            code_mode: CodeModeConfig::default(),
            ui: UiConfig::default(),
            activity: ActivityConfig::default(),
            logging: RawLoggingConfig::default(),
            oauth: RawOAuthConfig::default(),
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct AuthFileConfig {
    pub owner_token: Option<String>,
}

#[derive(Debug, Clone)]
pub struct OAuthConfig {
    pub owner_token: String,
    pub access_token_ttl_seconds: u64,
    pub refresh_token_ttl_seconds: u64,
    pub refresh_token_grace_seconds: u64,
    pub scopes: Vec<String>,
    pub allowed_resource_urls: Vec<String>,
    pub allowed_redirect_hosts: Vec<String>,
}

#[derive(Debug, Clone)]
pub struct AgyBridgeConfig {
    pub bin: PathBuf,
    pub workspace: PathBuf,
    pub agy_home: PathBuf,
    pub model_id: String,
    pub wire_protocol: String,
    pub hold_ms: u64,
    pub call_timeout_ms: u64,
    pub max_turns_per_session: u32,
    pub session_idle_ttl_ms: u64,
    pub exposed_tools: Vec<String>,
}

#[derive(Debug, Clone)]
pub struct LoggingConfig {
    pub level: String,
    pub format: String,
    pub requests: bool,
    pub assets: bool,
    pub tool_calls: bool,
    pub shell_commands: bool,
    pub trust_proxy: TrustProxy,
}

#[derive(Debug, Clone)]
pub struct ServerConfig {
    pub machine_name: Option<String>,
    pub auto_approve_tools: Vec<String>,
    pub config_dir: PathBuf,
    pub state_dir: PathBuf,
    pub host: String,
    pub port: u16,
    pub listen_port: u16,
    pub oauth: OAuthConfig,
    pub allowed_hosts: Vec<String>,
    pub public_base_url: String,
    pub agy: AgyBridgeConfig,
    pub skills: SkillsConfig,
    pub code_mode: CodeModeConfig,
    pub ui: UiConfig,
    pub activity: ActivityConfig,
    pub logging: LoggingConfig,
}

/// Strip `//` line comments, `/* ... */` block comments, and trailing commas
/// before `}` or `]` from JSONC input while preserving string literals.
///
/// Single-pass byte-oriented chunk copier: all JSONC syntax delimiters are ASCII
/// (`< 0x80`), so scanning `&[u8]` directly and bulk-copying untouched spans via
/// `extend_from_slice` preserves valid UTF-8 with a single allocation.
pub fn strip_jsonc(input: &str) -> String {
    let bytes = input.as_bytes();
    let len = bytes.len();
    let mut out = Vec::with_capacity(len);
    let mut chunk_start = 0usize;
    let mut i = 0usize;

    while let Some(offset) = memchr::memchr3(b'"', b'/', b',', &bytes[i..]) {
        i += offset;
        match bytes[i] {
            b'"' => {
                i += 1;
                while let Some(str_off) = memchr::memchr2(b'"', b'\\', &bytes[i..]) {
                    i += str_off;
                    if bytes[i] == b'\\' {
                        i = (i + 2).min(len);
                    } else {
                        i += 1;
                        break;
                    }
                }
            }
            b'/' if i + 1 < len && bytes[i + 1] == b'/' => {
                out.extend_from_slice(&bytes[chunk_start..i]);
                i += 2;
                i = match memchr::memchr(b'\n', &bytes[i..]) {
                    Some(nl) => i + nl,
                    None => len,
                };
                chunk_start = i;
            }
            b'/' if i + 1 < len && bytes[i + 1] == b'*' => {
                out.extend_from_slice(&bytes[chunk_start..i]);
                i += 2;
                while i + 1 < len {
                    match memchr::memchr2(b'*', b'\n', &bytes[i..]) {
                        Some(off) => {
                            i += off;
                            if bytes[i] == b'\n' {
                                out.push(b'\n');
                                i += 1;
                            } else if i + 1 < len && bytes[i + 1] == b'/' {
                                i += 2;
                                break;
                            } else {
                                i += 1;
                            }
                        }
                        None => {
                            i = len;
                            break;
                        }
                    }
                }
                chunk_start = i;
            }
            b',' if is_trailing_comma(bytes, i + 1) => {
                out.extend_from_slice(&bytes[chunk_start..i]);
                i += 1;
                chunk_start = i;
            }
            _ => {
                i += 1;
            }
        }
    }

    if chunk_start < len {
        out.extend_from_slice(&bytes[chunk_start..len]);
    }

    // `input` is valid UTF-8 and we only stripped ASCII syntax bytes outside multi-byte sequences.
    String::from_utf8(out).expect("strip_jsonc preserves valid UTF-8")
}

#[inline]
fn is_trailing_comma(bytes: &[u8], mut look: usize) -> bool {
    let len = bytes.len();
    while look < len {
        let b = bytes[look];
        if b.is_ascii_whitespace() {
            look += 1;
            continue;
        }
        if b == b'/' && look + 1 < len && bytes[look + 1] == b'/' {
            look += 2;
            while look < len && bytes[look] != b'\n' {
                look += 1;
            }
            continue;
        }
        if b == b'/' && look + 1 < len && bytes[look + 1] == b'*' {
            look += 2;
            while look + 1 < len && !(bytes[look] == b'*' && bytes[look + 1] == b'/') {
                look += 1;
            }
            look = if look + 1 < len { look + 2 } else { len };
            continue;
        }
        return b == b'}' || b == b']';
    }
    false
}

/// Parse a JSONC string into `RawGeminiWorkspaceConfig` and validate constraints.
pub fn parse_jsonc_config(source: &str) -> Result<RawGeminiWorkspaceConfig, ConfigError> {
    let stripped = strip_jsonc(source);
    let cfg: RawGeminiWorkspaceConfig =
        serde_json::from_str(&stripped).map_err(|e| ConfigError::Validation(e.to_string()))?;
    validate_raw_config(&cfg)?;
    Ok(cfg)
}

fn validate_raw_config(cfg: &RawGeminiWorkspaceConfig) -> Result<(), ConfigError> {
    if cfg.config_version != GEMINI_WORKSPACE_CONFIG_VERSION {
        return Err(ConfigError::Validation(format!(
            "unsupported configVersion: expected {}, got {}",
            GEMINI_WORKSPACE_CONFIG_VERSION, cfg.config_version
        )));
    }
    if cfg.server.port == 0 {
        return Err(ConfigError::Validation("server.port must be 1..=65535".into()));
    }
    if cfg.oauth.access_token_ttl_seconds == 0 {
        return Err(ConfigError::Validation(
            "oauth.accessTokenTtlSeconds must be positive".into(),
        ));
    }
    if cfg.oauth.refresh_token_ttl_seconds == 0 {
        return Err(ConfigError::Validation(
            "oauth.refreshTokenTtlSeconds must be positive".into(),
        ));
    }
    if cfg.oauth.refresh_token_grace_seconds > 600 {
        return Err(ConfigError::Validation(
            "oauth.refreshTokenGraceSeconds must be <= 600".into(),
        ));
    }
    if cfg.oauth.scopes.is_empty() {
        return Err(ConfigError::Validation(
            "oauth.scopes must contain at least one scope".into(),
        ));
    }
    if cfg.oauth.allowed_redirect_hosts.is_empty() {
        return Err(ConfigError::Validation(
            "oauth.allowedRedirectHosts must contain at least one host".into(),
        ));
    }
    for raw_url in &cfg.oauth.allowed_resource_urls {
        let parsed = Url::parse(raw_url.trim()).map_err(|e| {
            ConfigError::Validation(format!("invalid allowedResourceUrl `{raw_url}`: {e}"))
        })?;
        let host = parsed.host_str().unwrap_or("");
        let ok = parsed.scheme() == "https"
            || (parsed.scheme() == "http"
                && matches!(host, "localhost" | "127.0.0.1" | "[::1]" | "::1"));
        if !ok {
            return Err(ConfigError::Validation(format!(
                "Resource URL `{raw_url}` must use HTTPS, or HTTP on localhost, 127.0.0.1, or [::1]"
            )));
        }
    }
    if let TrustProxy::Mode(ref mode) = cfg.server.trust_proxy {
        if mode != "loopback" {
            return Err(ConfigError::Validation(format!(
                "server.trustProxy string must be \"loopback\", got \"{mode}\""
            )));
        }
    }
    Ok(())
}

/// Canonicalize OAuth scopes: maps legacy `"devspace"` to `"gemini-workspace"`
/// and deduplicates while preserving order.
#[inline]
pub fn canonical_scopes(scopes: &[String]) -> Vec<String> {
    match scopes.len() {
        0 => Vec::new(),
        1 => {
            let mapped = map_legacy_scope(&scopes[0]);
            vec![mapped.to_string()]
        }
        len if len <= 8 => {
            let mut out = Vec::with_capacity(len);
            for scope in scopes {
                let mapped = map_legacy_scope(scope);
                if !out.iter().any(|existing: &String| existing == mapped) {
                    out.push(mapped.to_string());
                }
            }
            out
        }
        len => {
            let mut seen: HashSet<&str> = HashSet::with_capacity(len);
            let mut out = Vec::with_capacity(len);
            for scope in scopes {
                let mapped = map_legacy_scope(scope);
                if seen.insert(mapped) {
                    out.push(mapped.to_string());
                }
            }
            out
        }
    }
}

#[inline]
fn map_legacy_scope(scope: &str) -> &str {
    if scope == "devspace" {
        "gemini-workspace"
    } else {
        scope
    }
}

/// Generate a cryptographically random 32-byte base64url owner token.
pub fn generate_owner_token() -> String {
    let mut bytes = [0u8; 32];
    rand::thread_rng().fill_bytes(&mut bytes);
    URL_SAFE_NO_PAD.encode(bytes)
}

/// Expand leading `~` or `~/...` against `home_dir`.
pub fn expand_home_path(raw: &str, home_dir: &Path) -> PathBuf {
    if raw == "~" {
        return home_dir.to_path_buf();
    }
    if let Some(rest) = raw.strip_prefix("~/") {
        return home_dir.join(rest);
    }
    PathBuf::from(raw)
}

fn resolve_path(raw: &str, home_dir: &Path) -> PathBuf {
    let expanded = expand_home_path(raw, home_dir);
    if expanded.is_absolute() {
        expanded
    } else {
        env::current_dir()
            .unwrap_or_else(|_| PathBuf::from("."))
            .join(expanded)
    }
}

/// Load full `ServerConfig` using the current process environment.
pub fn load_config() -> Result<ServerConfig, ConfigError> {
    load_config_from_env(|key| env::var(key).ok())
}

/// Load full `ServerConfig` using a custom environment lookup function (test-friendly).
pub fn load_config_from_env<F>(get_env: F) -> Result<ServerConfig, ConfigError>
where
    F: Fn(&str) -> Option<String>,
{
    let home_dir = get_env("HOME")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("/"));

    let config_dir = match get_env("GEMINI_WORKSPACE_CONFIG_DIR") {
        Some(dir) if !dir.trim().is_empty() => resolve_path(dir.trim(), &home_dir),
        _ => home_dir.join(".gemini-workspace"),
    };

    let config_path = config_dir.join("config.jsonc");
    let auth_path = config_dir.join("auth.json");

    let stored = if config_path.exists() {
        let source = fs::read_to_string(&config_path).map_err(|e| ConfigError::FileRead {
            path: config_path.clone(),
            message: e.to_string(),
        })?;
        parse_jsonc_config(&source).map_err(|e| ConfigError::FileRead {
            path: config_path.clone(),
            message: e.to_string(),
        })?
    } else {
        RawGeminiWorkspaceConfig::default()
    };

    let auth: AuthFileConfig = if auth_path.exists() {
        let source = fs::read_to_string(&auth_path).map_err(|e| ConfigError::FileRead {
            path: auth_path.clone(),
            message: e.to_string(),
        })?;
        serde_json::from_str(&source).map_err(|e| ConfigError::FileRead {
            path: auth_path.clone(),
            message: e.to_string(),
        })?
    } else {
        AuthFileConfig::default()
    };

    let state_dir = resolve_path(&stored.storage.state_dir, &home_dir);
    let host = stored.server.host.clone();
    let port = stored.server.port;

    let listen_port = match get_env("GEMINI_WORKSPACE_LISTEN_PORT")
        .or_else(|| get_env("SYNREX_CORE_LISTEN_PORT"))
    {
        Some(raw) => parse_listen_port(&raw)?,
        None => port,
    };

    let raw_public_base = stored
        .server
        .public_base_url
        .clone()
        .unwrap_or_else(|| local_public_base_url(&host, port));
    let public_base_url = parse_public_base_url(&raw_public_base)?;
    let public_host = Url::parse(&public_base_url)
        .ok()
        .and_then(|u| u.host_str().map(str::to_string))
        .unwrap_or_default();

    let mut derived_allowed_hosts = vec![
        "localhost".to_string(),
        "127.0.0.1".to_string(),
        "::1".to_string(),
        host.clone(),
        public_host,
    ];
    derived_allowed_hosts.extend(stored.server.allowed_hosts.clone());

    let owner_token = parse_required_secret(
        get_env("GEMINI_WORKSPACE_OAUTH_OWNER_TOKEN")
            .or(auth.owner_token)
            .as_deref(),
    )?;

    let workspace = resolve_path(
        &get_env("GEMINI_WORKSPACE_AGY_WORKSPACE").unwrap_or_else(|| stored.agy.workspace.clone()),
        &home_dir,
    );
    let agy_home = match get_env("GEMINI_WORKSPACE_AGY_HOME").or_else(|| stored.agy.agy_home.clone())
    {
        Some(v) => resolve_path(&v, &home_dir),
        None => state_dir.join("agy-home"),
    };
    let agy_bin = match stored.agy.bin.as_deref() {
        Some(b) => resolve_path(b, &home_dir),
        None => match get_env("GEMINI_WORKSPACE_AGY_BIN") {
            Some(b) if !b.trim().is_empty() => resolve_path(b.trim(), &home_dir),
            _ => home_dir.join(".local").join("bin").join("agy"),
        },
    };

    let exposed_tools = match get_env("GEMINI_WORKSPACE_AGY_TOOLS") {
        Some(raw) => raw
            .split(',')
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect(),
        None => stored.agy.exposed_tools.clone(),
    };

    let code_mode_enabled = match get_env("GEMINI_WORKSPACE_CODE_MODE").as_deref() {
        Some("0") => false,
        Some("1") => true,
        _ => stored.code_mode.enabled,
    };

    Ok(ServerConfig {
        machine_name: stored.server.machine_name,
        auto_approve_tools: stored.server.auto_approve_tools,
        config_dir,
        state_dir,
        host,
        port,
        listen_port,
        oauth: OAuthConfig {
            owner_token,
            access_token_ttl_seconds: stored.oauth.access_token_ttl_seconds,
            refresh_token_ttl_seconds: stored.oauth.refresh_token_ttl_seconds,
            refresh_token_grace_seconds: stored.oauth.refresh_token_grace_seconds,
            scopes: canonical_scopes(&stored.oauth.scopes),
            allowed_resource_urls: stored.oauth.allowed_resource_urls,
            allowed_redirect_hosts: stored.oauth.allowed_redirect_hosts,
        },
        allowed_hosts: normalize_allowed_hosts(derived_allowed_hosts),
        public_base_url,
        agy: AgyBridgeConfig {
            bin: agy_bin,
            workspace,
            agy_home,
            model_id: get_env("GEMINI_WORKSPACE_AGY_MODEL").unwrap_or(stored.agy.model_id),
            wire_protocol: stored.agy.wire_protocol,
            hold_ms: stored.agy.hold_ms,
            call_timeout_ms: stored.agy.call_timeout_ms,
            max_turns_per_session: stored.agy.max_turns_per_session,
            session_idle_ttl_ms: stored.agy.session_idle_ttl_ms,
            exposed_tools,
        },
        skills: stored.skills,
        code_mode: CodeModeConfig {
            enabled: code_mode_enabled,
        },
        ui: stored.ui,
        activity: stored.activity,
        logging: LoggingConfig {
            level: stored.logging.level,
            format: stored.logging.format,
            requests: stored.logging.requests,
            assets: stored.logging.assets,
            tool_calls: stored.logging.tool_calls,
            shell_commands: stored.logging.shell_commands,
            trust_proxy: stored.server.trust_proxy,
        },
    })
}

fn parse_listen_port(raw: &str) -> Result<u16, ConfigError> {
    let trimmed = raw.trim();
    let port: u16 = trimmed
        .parse()
        .map_err(|_| ConfigError::InvalidListenPort(raw.to_string()))?;
    if port == 0 {
        return Err(ConfigError::InvalidListenPort(raw.to_string()));
    }
    Ok(port)
}

fn normalize_allowed_hosts(hosts: Vec<String>) -> Vec<String> {
    if hosts.iter().any(|h| h.trim() == "*") {
        return vec!["*".to_string()];
    }
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    for h in hosts {
        let trimmed = h.trim().to_string();
        if !trimmed.is_empty() && seen.insert(trimmed.clone()) {
            out.push(trimmed);
        }
    }
    out
}

fn parse_required_secret(value: Option<&str>) -> Result<String, ConfigError> {
    let secret = value.map(str::trim).unwrap_or("");
    if secret.is_empty() {
        return Err(ConfigError::MissingOwnerToken);
    }
    if secret.len() < 16 {
        return Err(ConfigError::OwnerTokenTooShort);
    }
    Ok(secret.to_string())
}

fn parse_public_base_url(value: &str) -> Result<String, ConfigError> {
    let mut parsed = Url::parse(value).map_err(|e| ConfigError::InvalidPublicBaseUrl {
        url: value.to_string(),
        message: e.to_string(),
    })?;
    parsed.set_fragment(None);
    parsed.set_query(None);
    let trimmed_path = parsed.path().trim_end_matches('/').to_string();
    parsed.set_path(&trimmed_path);
    Ok(parsed.as_str().trim_end_matches('/').to_string())
}

fn local_public_base_url(host: &str, port: u16) -> String {
    let public_host = if host == "0.0.0.0" || host == "::" {
        "127.0.0.1"
    } else {
        host
    };
    let formatted_host = if public_host.contains(':') && !public_host.starts_with('[') {
        format!("[{public_host}]")
    } else {
        public_host.to_string()
    };
    format!("http://{formatted_host}:{port}")
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;
    use tempfile::tempdir;

    #[test]
    fn strip_jsonc_handles_comments_trailing_commas_and_strings() {
        let raw = r#"{
            // line comment
            "server": {
                "publicBaseUrl": "https://example.com//not-a-comment", /* block comment */
                "port": 8080,
            },
            /* multi
               line */
            "oauth": {
                "scopes": ["gemini-workspace",],
            },
        }"#;
        let cfg = parse_jsonc_config(raw).expect("valid jsonc");
        assert_eq!(cfg.server.port, 8080);
        assert_eq!(
            cfg.server.public_base_url.as_deref(),
            Some("https://example.com//not-a-comment")
        );
        assert_eq!(cfg.oauth.access_token_ttl_seconds, 3600);
        assert_eq!(cfg.oauth.refresh_token_ttl_seconds, 2_592_000);
        assert_eq!(cfg.oauth.refresh_token_grace_seconds, 300);
        assert_eq!(cfg.oauth.scopes, vec!["gemini-workspace"]);
        assert!(cfg.oauth.allowed_redirect_hosts.contains(&"gemini.google.com".to_string()));
        assert!(cfg.oauth.allowed_redirect_hosts.contains(&"chatgpt.com".to_string()));
        assert!(cfg.oauth.allowed_redirect_hosts.contains(&"oauth-redirect.googleusercontent.com".to_string()));
    }

    #[test]
    fn canonical_scopes_maps_legacy_devspace() {
        let scopes = vec![
            "devspace".to_string(),
            "gemini-workspace".to_string(),
            "custom".to_string(),
        ];
        assert_eq!(
            canonical_scopes(&scopes),
            vec!["gemini-workspace".to_string(), "custom".to_string()]
        );
    }

    #[test]
    fn load_config_from_env_reads_jsonc_and_auth_files() {
        let tmp = tempdir().unwrap();
        let cfg_dir = tmp.path().join("cfg");
        fs::create_dir_all(&cfg_dir).unwrap();
        fs::write(
            cfg_dir.join("config.jsonc"),
            r#"{
                // legacy passthrough field
                "cluster": { "ignored": true },
                "server": { "host": "0.0.0.0", "port": 9001, },
                "oauth": { "scopes": ["devspace"] },
            }"#,
        )
        .unwrap();
        fs::write(
            cfg_dir.join("auth.json"),
            r#"{"ownerToken": "super-secret-owner-token-12345"}"#,
        )
        .unwrap();

        let mut env_map = HashMap::new();
        env_map.insert("HOME".to_string(), tmp.path().to_string_lossy().to_string());
        env_map.insert(
            "GEMINI_WORKSPACE_CONFIG_DIR".to_string(),
            cfg_dir.to_string_lossy().to_string(),
        );

        let loaded = load_config_from_env(|k| env_map.get(k).cloned()).expect("load config");
        assert_eq!(loaded.host, "0.0.0.0");
        assert_eq!(loaded.port, 9001);
        assert_eq!(loaded.listen_port, 9001);
        assert_eq!(loaded.public_base_url, "http://127.0.0.1:9001");
        assert_eq!(loaded.oauth.owner_token, "super-secret-owner-token-12345");
        assert_eq!(loaded.oauth.scopes, vec!["gemini-workspace"]);
        assert_eq!(loaded.oauth.access_token_ttl_seconds, 3600);
        assert_eq!(loaded.oauth.refresh_token_ttl_seconds, 2_592_000);
        assert_eq!(loaded.oauth.refresh_token_grace_seconds, 300);
    }

    #[test]
    fn rejects_short_or_missing_owner_token() {
        let tmp = tempdir().unwrap();
        let mut env_map = HashMap::new();
        env_map.insert("HOME".to_string(), tmp.path().to_string_lossy().to_string());
        assert!(matches!(
            load_config_from_env(|k| env_map.get(k).cloned()),
            Err(ConfigError::MissingOwnerToken)
        ));

        env_map.insert(
            "GEMINI_WORKSPACE_OAUTH_OWNER_TOKEN".to_string(),
            "too-short".to_string(),
        );
        assert!(matches!(
            load_config_from_env(|k| env_map.get(k).cloned()),
            Err(ConfigError::OwnerTokenTooShort)
        ));
    }
}
