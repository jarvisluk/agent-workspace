//! Core configuration, SQLite persistence, OAuth 2.1 server, and consent UI
//! for `gemini-workspace-rs`.

pub mod config;
pub mod db;
pub mod oauth;
pub mod web;

pub use config::{
    canonical_scopes, default_allowed_redirect_hosts, expand_home_path, generate_owner_token,
    load_config, load_config_from_env, parse_jsonc_config, strip_jsonc, ActivityConfig,
    AgyBridgeConfig, AuthFileConfig, CodeModeConfig, ConfigError, LoggingConfig, OAuthConfig,
    RawGeminiWorkspaceConfig, ServerConfig, SkillsConfig, TrustProxy, UiConfig,
    DEFAULT_ACCESS_TOKEN_TTL_SECONDS, DEFAULT_AGY_EXPOSED_TOOLS, DEFAULT_REFRESH_TOKEN_GRACE_SECONDS,
    DEFAULT_REFRESH_TOKEN_TTL_SECONDS, GEMINI_WORKSPACE_CONFIG_VERSION,
};
pub use db::{
    database_path, migrate_database, open_database, redirect_host_allowed, ClientRegistrationRequest,
    DbError, OAuthClientInformation, OAuthStoreCounts, PersistedAccessTokenRecord,
    PersistedRefreshTokenRecord, PersistedTokenPair, SqliteOAuthStore,
};
pub use oauth::{
    bearer_auth_middleware, check_resource_allowed, extract_bearer_token, hash_token,
    hash_token_bytes, hash_token_stack, oauth_router, protected_resource_metadata_url,
    random_token, resource_url_from_server_url, safe_equals, verify_pkce_s256, AuthInfo,
    OAuthError, OAuthProvider,
};
pub use web::{html_escape, render_authorize_form, AuthorizeFormParams};
