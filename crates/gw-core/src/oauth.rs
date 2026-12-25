//! OAuth 2.1 provider, Axum endpoints, PKCE S256 verification, and Bearer token middleware
//! matching `src/oauth-provider.ts` and the MCP OAuth 2.1 specification.

use std::collections::{HashMap, HashSet};
use std::hash::{BuildHasherDefault, Hasher};
use std::path::Path;
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use ahash::RandomState as AHashRandomState;
use axum::body::Body;
use axum::extract::{Query, Request, State};
use axum::http::{header, HeaderMap, HeaderValue, StatusCode};
use axum::middleware::Next;
use axum::response::{Html, IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use dashmap::DashMap;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use thiserror::Error;
use url::Url;
use uuid::Uuid;

use crate::config::{canonical_scopes, OAuthConfig};
use crate::db::{
    ClientRegistrationRequest, DbError, OAuthClientInformation, PersistedAccessTokenRecord,
    PersistedRefreshTokenRecord, PersistedTokenPair, SqliteOAuthStore,
};
use crate::web::{render_authorize_form, AuthorizeFormParams};

const CODE_TTL_MS: i64 = 5 * 60 * 1000;
const TOKEN_CACHE_TTL_MS: i64 = 30_000;
const TOKEN_CACHE_MAX_ENTRIES: usize = 256;

#[derive(Debug, Error)]
pub enum OAuthError {
    #[error("{0}")]
    InvalidRequest(String),

    #[error("{0}")]
    InvalidClient(String),

    #[error("{0}")]
    InvalidGrant(String),

    #[error("{0}")]
    UnsupportedGrantType(String),

    #[error("{0}")]
    AccessDenied(String),

    #[error("{0}")]
    InvalidToken(String),

    #[error("{0}")]
    InsufficientScope(String),

    #[error("server error: {0}")]
    ServerError(String),
}

impl OAuthError {
    pub fn error_code(&self) -> &'static str {
        match self {
            Self::InvalidRequest(_) => "invalid_request",
            Self::InvalidClient(_) => "invalid_client",
            Self::InvalidGrant(_) => "invalid_grant",
            Self::UnsupportedGrantType(_) => "unsupported_grant_type",
            Self::AccessDenied(_) => "access_denied",
            Self::InvalidToken(_) => "invalid_token",
            Self::InsufficientScope(_) => "insufficient_scope",
            Self::ServerError(_) => "server_error",
        }
    }

    pub fn status_code(&self) -> StatusCode {
        match self {
            Self::InvalidRequest(_)
            | Self::InvalidGrant(_)
            | Self::UnsupportedGrantType(_)
            | Self::InvalidClient(_)
            | Self::AccessDenied(_) => StatusCode::BAD_REQUEST,
            Self::InvalidToken(_) => StatusCode::UNAUTHORIZED,
            Self::InsufficientScope(_) => StatusCode::FORBIDDEN,
            Self::ServerError(_) => StatusCode::INTERNAL_SERVER_ERROR,
        }
    }
}

impl From<DbError> for OAuthError {
    fn from(err: DbError) -> Self {
        match err {
            DbError::InvalidRequest(msg) => Self::InvalidRequest(msg),
            other => Self::ServerError(other.to_string()),
        }
    }
}

#[derive(Debug, Serialize)]
struct OAuthErrorBody {
    error: &'static str,
    error_description: String,
}

impl IntoResponse for OAuthError {
    fn into_response(self) -> Response {
        let status = self.status_code();
        let body = OAuthErrorBody {
            error: self.error_code(),
            error_description: self.to_string(),
        };
        (status, Json(body)).into_response()
    }
}

/// Verified Bearer token info attached to authenticated requests.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthInfo {
    pub token: String,
    pub client_id: String,
    pub scopes: Vec<String>,
    pub expires_at: i64,
    pub resource: Option<Url>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OAuthTokenResponse {
    pub access_token: String,
    pub token_type: String,
    pub expires_in: u64,
    pub refresh_token: String,
    pub scope: String,
}

#[derive(Debug, Clone)]
struct AuthorizationCodeRecord {
    client_id: String,
    redirect_uri: String,
    code_challenge: String,
    scopes: Vec<String>,
    resource: Option<Url>,
    expires_at_ms: i64,
}

/// Zero-overhead identity hasher for pre-hashed `u64` keys (avoids double-hashing in DashMap).
#[derive(Default)]
struct IdentityU64Hasher(u64);

impl Hasher for IdentityU64Hasher {
    #[inline]
    fn write(&mut self, bytes: &[u8]) {
        let mut buf = [0u8; 8];
        let n = bytes.len().min(8);
        buf[..n].copy_from_slice(&bytes[..n]);
        self.0 = u64::from_ne_bytes(buf);
    }

    #[inline]
    fn write_u64(&mut self, i: u64) {
        self.0 = i;
    }

    #[inline]
    fn finish(&self) -> u64 {
        self.0
    }
}

#[derive(Debug, Clone)]
struct CachedAccessToken {
    auth: Arc<AuthInfo>,
    valid_until: Instant,
}

/// Raw 32-byte SHA-256 digest on the stack (zero heap allocation).
#[inline]
pub fn hash_token_bytes(token: &str) -> [u8; 32] {
    let digest = Sha256::digest(token.as_bytes());
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
    out
}

/// Stack-allocated unpadded base64url SHA-256 digest (43 ASCII bytes, zero heap allocation).
#[inline]
pub fn hash_token_stack<'a>(token: &str, out: &'a mut [u8; 43]) -> &'a str {
    let digest = hash_token_bytes(token);
    let written = URL_SAFE_NO_PAD
        .encode_slice(digest, out)
        .expect("32-byte digest always encodes to 43 base64url bytes");
    debug_assert_eq!(written, 43);
    std::str::from_utf8(&out[..written]).expect("base64url is valid ASCII")
}

/// SHA-256 hash encoded as unpadded base64url (matches Node `digest("base64url")`).
#[inline]
pub fn hash_token(token: &str) -> String {
    let mut buf = [0u8; 43];
    hash_token_stack(token, &mut buf).to_string()
}

/// Generate a 32-byte cryptographically random base64url token.
pub fn random_token() -> String {
    let mut bytes = [0u8; 32];
    rand::thread_rng().fill_bytes(&mut bytes);
    URL_SAFE_NO_PAD.encode(bytes)
}

/// Constant-time string comparison using `subtle::ConstantTimeEq`.
#[inline]
pub fn safe_equals(a: &str, b: &str) -> bool {
    let left = a.as_bytes();
    let right = b.as_bytes();
    if left.len() != right.len() {
        return false;
    }
    bool::from(left.ct_eq(right))
}

/// Verify PKCE S256: `BASE64URL(SHA256(code_verifier)) == code_challenge` with zero heap allocations.
#[inline]
pub fn verify_pkce_s256(code_verifier: &str, code_challenge: &str) -> bool {
    if code_verifier.is_empty() || code_challenge.len() != 43 {
        return false;
    }
    let mut buf = [0u8; 43];
    let computed = hash_token_stack(code_verifier, &mut buf);
    safe_equals(computed, code_challenge)
}

/// Normalize a server URL into an OAuth resource URL (strip fragment & trailing slash).
pub fn resource_url_from_server_url(url: &Url) -> Url {
    let mut normalized = url.clone();
    normalized.set_fragment(None);
    let trimmed = normalized.path().trim_end_matches('/').to_string();
    if trimmed.is_empty() {
        normalized.set_path("");
    } else {
        normalized.set_path(&trimmed);
    }
    normalized
}

/// Matches MCP SDK `checkResourceAllowed`: same origin, and requested path equals or
/// is a sub-path of the configured resource path.
pub fn check_resource_allowed(requested: &Url, configured: &Url) -> bool {
    let req = resource_url_from_server_url(requested);
    let cfg = resource_url_from_server_url(configured);

    if req.origin() != cfg.origin() {
        return false;
    }

    let req_path = req.path().trim_end_matches('/');
    let cfg_path = cfg.path().trim_end_matches('/');

    if req_path == cfg_path {
        return true;
    }
    if cfg_path.is_empty() {
        return true;
    }
    req_path
        .strip_prefix(cfg_path)
        .is_some_and(|rest| rest.starts_with('/'))
}

/// RFC 9728 Protected Resource Metadata URL for a resource server URL.
pub fn protected_resource_metadata_url(resource_server_url: &Url) -> String {
    let mut meta = resource_server_url.clone();
    let path = meta.path().trim_end_matches('/');
    let meta_path = if path.is_empty() {
        "/.well-known/oauth-protected-resource".to_string()
    } else {
        format!("/.well-known/oauth-protected-resource{path}")
    };
    meta.set_path(&meta_path);
    meta.set_query(None);
    meta.set_fragment(None);
    meta.to_string()
}

/// Single-user OAuth 2.1 provider backed by `SqliteOAuthStore`.
pub struct OAuthProvider {
    config: OAuthConfig,
    public_base_url: Url,
    resource_server_url: Url,
    resource_name: String,
    allowed_resource_urls: HashSet<String>,
    store: SqliteOAuthStore,
    codes: RwLock<HashMap<String, AuthorizationCodeRecord>>,
    cache_hasher: AHashRandomState,
    token_cache: DashMap<u64, CachedAccessToken, BuildHasherDefault<IdentityU64Hasher>>,
    boot_unix_ms: i64,
    boot_instant: Instant,
}

impl OAuthProvider {
    pub fn open(
        config: OAuthConfig,
        public_base_url: Url,
        resource_server_url: Url,
        resource_name: impl Into<String>,
        state_dir: &Path,
    ) -> Result<Self, DbError> {
        let store = SqliteOAuthStore::open(state_dir, config.refresh_token_grace_seconds)?;
        Ok(Self::with_store(
            config,
            public_base_url,
            resource_server_url,
            resource_name,
            store,
        ))
    }

    pub fn open_in_memory(
        config: OAuthConfig,
        public_base_url: Url,
        resource_server_url: Url,
        resource_name: impl Into<String>,
    ) -> Result<Self, DbError> {
        let store = SqliteOAuthStore::open_in_memory(config.refresh_token_grace_seconds)?;
        Ok(Self::with_store(
            config,
            public_base_url,
            resource_server_url,
            resource_name,
            store,
        ))
    }

    pub fn with_store(
        config: OAuthConfig,
        public_base_url: Url,
        resource_server_url: Url,
        resource_name: impl Into<String>,
        store: SqliteOAuthStore,
    ) -> Self {
        let resource_server_url = resource_url_from_server_url(&resource_server_url);
        let allowed_resource_urls = config
            .allowed_resource_urls
            .iter()
            .filter_map(|raw| Url::parse(raw).ok())
            .map(|u| resource_url_from_server_url(&u).to_string())
            .collect();

        Self {
            config,
            public_base_url,
            resource_server_url,
            resource_name: resource_name.into(),
            allowed_resource_urls,
            store,
            codes: RwLock::new(HashMap::new()),
            cache_hasher: AHashRandomState::new(),
            token_cache: DashMap::with_hasher(BuildHasherDefault::<IdentityU64Hasher>::default()),
            boot_unix_ms: now_unix_ms(),
            boot_instant: Instant::now(),
        }
    }

    #[inline]
    fn fast_now_ms(&self) -> i64 {
        self.boot_unix_ms + self.boot_instant.elapsed().as_millis() as i64
    }

    #[inline]
    fn cache_key(&self, token: &str) -> u64 {
        self.cache_hasher.hash_one(token.as_bytes())
    }

    pub fn config(&self) -> &OAuthConfig {
        &self.config
    }

    pub fn public_base_url(&self) -> &Url {
        &self.public_base_url
    }

    pub fn resource_server_url(&self) -> &Url {
        &self.resource_server_url
    }

    pub fn resource_metadata_url(&self) -> String {
        protected_resource_metadata_url(&self.resource_server_url)
    }

    pub fn store(&self) -> &SqliteOAuthStore {
        &self.store
    }

    pub fn is_resource_allowed(&self, resource: &Url) -> bool {
        check_resource_allowed(resource, &self.resource_server_url)
            || self
                .allowed_resource_urls
                .contains(resource_url_from_server_url(resource).as_str())
    }

    pub fn register_client(
        &self,
        req: ClientRegistrationRequest,
    ) -> Result<OAuthClientInformation, OAuthError> {
        Ok(self
            .store
            .register_client(req, &self.config.allowed_redirect_hosts)?)
    }

    /// Zero-allocation hot-path Bearer token verification returning a shared `Arc<AuthInfo>`.
    ///
    /// On cache hit (30s TTL): lock-free sharded `DashMap` lookup with `ahash` + constant-time
    /// token check, skipping SHA-256, `Url::parse`, `canonical_scopes`, and SQLite completely.
    /// On cache miss: hashes token into a stack-allocated 43-byte base64url digest and reads SQLite.
    #[inline]
    pub fn verify_access_token_cached(&self, token: &str) -> Result<Arc<AuthInfo>, OAuthError> {
        let now = Instant::now();
        let key = self.cache_key(token);

        if let Some(entry) = self.token_cache.get(&key) {
            if now < entry.valid_until && safe_equals(token, &entry.auth.token) {
                return Ok(Arc::clone(&entry.auth));
            }
        }

        let now_ms = self.fast_now_ms();
        let now_sec = now_ms / 1000;
        self.load_and_cache_access_token(token, key, now, now_sec)
    }

    /// Verify a Bearer access token and return an owned `AuthInfo`.
    #[inline]
    pub fn verify_access_token(&self, token: &str) -> Result<AuthInfo, OAuthError> {
        self.verify_access_token_cached(token)
            .map(|arc| (*arc).clone())
    }

    fn load_and_cache_access_token(
        &self,
        token: &str,
        key: u64,
        now_instant: Instant,
        now_sec: i64,
    ) -> Result<Arc<AuthInfo>, OAuthError> {
        let mut hash_buf = [0u8; 43];
        let token_hash = hash_token_stack(token, &mut hash_buf);
        let record = self.store.get_access_token(token_hash)?;

        let record = match record {
            Some(r) if r.expires_at >= now_sec => r,
            _ => {
                self.token_cache
                    .remove_if(&key, |_, v| safe_equals(token, &v.auth.token));
                return Err(OAuthError::InvalidToken(
                    "Invalid or expired access token".into(),
                ));
            }
        };

        let remaining_secs = (record.expires_at - now_sec).max(0) as u64;
        let ttl_ms = (TOKEN_CACHE_TTL_MS as u64).min(remaining_secs.saturating_mul(1000).max(1));
        let valid_until = now_instant + Duration::from_millis(ttl_ms);

        let resource = record.resource.as_deref().and_then(|r| Url::parse(r).ok());
        let auth = Arc::new(AuthInfo {
            token: token.to_string(),
            client_id: record.client_id,
            scopes: canonical_scopes(&record.scopes),
            expires_at: record.expires_at,
            resource,
        });

        if self.token_cache.len() >= TOKEN_CACHE_MAX_ENTRIES {
            self.token_cache.clear();
        }
        self.token_cache.insert(
            key,
            CachedAccessToken {
                auth: Arc::clone(&auth),
                valid_until,
            },
        );

        Ok(auth)
    }

    pub fn revoke_token(&self, token: &str) -> Result<(), OAuthError> {
        let key = self.cache_key(token);
        self.token_cache
            .remove_if(&key, |_, v| safe_equals(token, &v.auth.token));
        let mut hash_buf = [0u8; 43];
        let hashed = hash_token_stack(token, &mut hash_buf);
        self.store.delete_access_token(hashed)?;
        self.store.delete_refresh_token(hashed)?;
        Ok(())
    }

    fn issue_tokens(
        &self,
        client_id: &str,
        scopes: Vec<String>,
        resource: Option<&Url>,
        consumed_refresh_token_hash: Option<&str>,
    ) -> Result<OAuthTokenResponse, OAuthError> {
        let now = now_unix_ms() / 1000;
        let access_token = random_token();
        let refresh_token = random_token();
        let access_expires_at = now + self.config.access_token_ttl_seconds as i64;
        let refresh_expires_at = now + self.config.refresh_token_ttl_seconds as i64;
        let resource_str = resource.map(|u| u.to_string());

        let pair = PersistedTokenPair {
            access_token_hash: hash_token(&access_token),
            access_token: PersistedAccessTokenRecord {
                client_id: client_id.to_string(),
                scopes: scopes.clone(),
                expires_at: access_expires_at,
                resource: resource_str.clone(),
            },
            refresh_token_hash: hash_token(&refresh_token),
            refresh_token: PersistedRefreshTokenRecord {
                client_id: client_id.to_string(),
                scopes: scopes.clone(),
                expires_at: refresh_expires_at,
                resource: resource_str,
            },
        };

        let saved = self
            .store
            .save_token_pair(&pair, consumed_refresh_token_hash)?;
        if !saved {
            return Err(OAuthError::InvalidGrant("Invalid refresh token".into()));
        }

        Ok(OAuthTokenResponse {
            access_token,
            token_type: "bearer".to_string(),
            expires_in: self.config.access_token_ttl_seconds,
            refresh_token,
            scope: scopes.join(" "),
        })
    }

    fn exchange_authorization_code(
        &self,
        client: &OAuthClientInformation,
        code: &str,
        code_verifier: &str,
        redirect_uri: Option<&str>,
        resource: Option<&Url>,
    ) -> Result<OAuthTokenResponse, OAuthError> {
        let record = {
            let codes = self
                .codes
                .read()
                .map_err(|_| OAuthError::ServerError("codes lock poisoned".into()))?;
            let rec = codes
                .get(code)
                .ok_or_else(|| OAuthError::InvalidGrant("Invalid authorization code".into()))?;
            if rec.client_id != client.client_id || rec.expires_at_ms < now_unix_ms() {
                return Err(OAuthError::InvalidGrant("Invalid authorization code".into()));
            }
            rec.clone()
        };

        if !verify_pkce_s256(code_verifier, &record.code_challenge) {
            return Err(OAuthError::InvalidGrant("Invalid PKCE code_verifier".into()));
        }

        if let Some(uri) = redirect_uri {
            if uri != record.redirect_uri {
                return Err(OAuthError::InvalidGrant(
                    "redirect_uri does not match the authorization request".into(),
                ));
            }
        }

        if let Some(req_res) = resource {
            match record.resource.as_ref() {
                Some(rec_res) if same_resource(req_res, rec_res) => {}
                _ => return Err(OAuthError::InvalidGrant("Invalid resource".into())),
            }
        }

        if let Ok(mut codes) = self.codes.write() {
            codes.remove(code);
        }

        let scopes = if record.scopes.is_empty() {
            self.config.scopes.clone()
        } else {
            record.scopes
        };

        self.issue_tokens(&client.client_id, scopes, record.resource.as_ref(), None)
    }

    fn exchange_refresh_token(
        &self,
        client: &OAuthClientInformation,
        refresh_token: &str,
        requested_scopes: Option<Vec<String>>,
        resource: Option<&Url>,
    ) -> Result<OAuthTokenResponse, OAuthError> {
        let refresh_hash = hash_token(refresh_token);
        let record = self
            .store
            .get_refresh_token(&refresh_hash)?
            .ok_or_else(|| OAuthError::InvalidGrant("Invalid refresh token".into()))?;

        let now = now_unix_ms() / 1000;
        if record.client_id != client.client_id || record.expires_at < now {
            return Err(OAuthError::InvalidGrant("Invalid refresh token".into()));
        }

        let recorded_resource = match record.resource.as_deref() {
            Some(raw) if !raw.trim().is_empty() => Url::parse(raw)
                .map_err(|_| OAuthError::InvalidGrant("Invalid resource".into()))?,
            _ => self.resource_server_url.clone(),
        };

        if !self.is_resource_allowed(&recorded_resource) {
            return Err(OAuthError::InvalidGrant("Invalid resource".into()));
        }

        if let Some(req_res) = resource {
            if !same_resource(req_res, &recorded_resource) {
                return Err(OAuthError::InvalidGrant("Invalid resource".into()));
            }
        }

        let granted_scopes = canonical_scopes(&record.scopes);
        let final_scopes = match requested_scopes {
            Some(req) => {
                let canonical = canonical_scopes(&req);
                if !canonical.iter().all(|s| granted_scopes.contains(s)) {
                    return Err(OAuthError::AccessDenied(
                        "Refresh token cannot grant requested scopes".into(),
                    ));
                }
                canonical
            }
            None => granted_scopes,
        };

        self.issue_tokens(
            &client.client_id,
            final_scopes,
            Some(resource.unwrap_or(&recorded_resource)),
            Some(&refresh_hash),
        )
    }
}

/// Build an Axum router serving all OAuth 2.1 endpoints:
/// - `GET /.well-known/oauth-protected-resource`
/// - `GET /.well-known/oauth-protected-resource/mcp`
/// - `GET /.well-known/oauth-authorization-server`
/// - `POST /register`
/// - `GET /authorize` and `POST /authorize`
/// - `POST /token`
/// - `POST /revoke`
pub fn oauth_router(provider: Arc<OAuthProvider>) -> Router {
    let cors_routes = Router::new()
        .route(
            "/.well-known/oauth-protected-resource",
            get(protected_resource_metadata_handler).options(cors_preflight_handler),
        )
        .route(
            "/.well-known/oauth-protected-resource/mcp",
            get(protected_resource_metadata_handler).options(cors_preflight_handler),
        )
        .route(
            "/.well-known/oauth-authorization-server",
            get(authorization_server_metadata_handler).options(cors_preflight_handler),
        )
        .route(
            "/register",
            post(register_handler).options(cors_preflight_handler),
        )
        .route("/token", post(token_handler).options(cors_preflight_handler))
        .route(
            "/revoke",
            post(revoke_handler).options(cors_preflight_handler),
        )
        .layer(axum::middleware::from_fn(oauth_cors_middleware));

    Router::new()
        .merge(cors_routes)
        .route(
            "/authorize",
            get(authorize_get_handler).post(authorize_post_handler),
        )
        .with_state(provider)
}

async fn cors_preflight_handler() -> StatusCode {
    StatusCode::NO_CONTENT
}

async fn oauth_cors_middleware(req: Request<Body>, next: Next) -> Response {
    let mut resp = next.run(req).await;
    let headers = resp.headers_mut();
    headers.insert(
        header::ACCESS_CONTROL_ALLOW_ORIGIN,
        HeaderValue::from_static("*"),
    );
    headers.insert(
        header::ACCESS_CONTROL_ALLOW_METHODS,
        HeaderValue::from_static("GET, POST, OPTIONS"),
    );
    headers.insert(
        header::ACCESS_CONTROL_ALLOW_HEADERS,
        HeaderValue::from_static("Authorization, Content-Type, Accept, MCP-Protocol-Version"),
    );
    resp
}

fn with_no_store(mut resp: Response) -> Response {
    resp.headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    resp.headers_mut()
        .insert(header::PRAGMA, HeaderValue::from_static("no-cache"));
    resp
}

fn redirect_found(location: &str) -> Result<Response, OAuthError> {
    let val = HeaderValue::from_str(location)
        .map_err(|_| OAuthError::InvalidRequest("Invalid redirect_uri".into()))?;
    let mut resp = StatusCode::FOUND.into_response();
    resp.headers_mut().insert(header::LOCATION, val);
    Ok(with_no_store(resp))
}

#[derive(Serialize)]
struct ProtectedResourceMetadata {
    resource: String,
    authorization_servers: Vec<String>,
    scopes_supported: Vec<String>,
    bearer_methods_supported: Vec<&'static str>,
    resource_name: String,
}

async fn protected_resource_metadata_handler(
    State(provider): State<Arc<OAuthProvider>>,
) -> Json<ProtectedResourceMetadata> {
    let issuer = provider.public_base_url.as_str().to_string();
    Json(ProtectedResourceMetadata {
        resource: provider.resource_server_url.to_string(),
        authorization_servers: vec![issuer],
        scopes_supported: provider.config.scopes.clone(),
        bearer_methods_supported: vec!["header"],
        resource_name: provider.resource_name.clone(),
    })
}

#[derive(Serialize)]
struct AuthorizationServerMetadata {
    issuer: String,
    authorization_endpoint: String,
    token_endpoint: String,
    registration_endpoint: String,
    revocation_endpoint: String,
    response_types_supported: Vec<&'static str>,
    grant_types_supported: Vec<&'static str>,
    code_challenge_methods_supported: Vec<&'static str>,
    token_endpoint_auth_methods_supported: Vec<&'static str>,
    revocation_endpoint_auth_methods_supported: Vec<&'static str>,
    scopes_supported: Vec<String>,
}

async fn authorization_server_metadata_handler(
    State(provider): State<Arc<OAuthProvider>>,
) -> Json<AuthorizationServerMetadata> {
    let issuer = provider.public_base_url.as_str().to_string();
    let base = issuer.trim_end_matches('/');
    Json(AuthorizationServerMetadata {
        issuer: issuer.clone(),
        authorization_endpoint: format!("{base}/authorize"),
        token_endpoint: format!("{base}/token"),
        registration_endpoint: format!("{base}/register"),
        revocation_endpoint: format!("{base}/revoke"),
        response_types_supported: vec!["code"],
        grant_types_supported: vec!["authorization_code", "refresh_token"],
        code_challenge_methods_supported: vec!["S256"],
        token_endpoint_auth_methods_supported: vec![
            "client_secret_post",
            "client_secret_basic",
            "none",
        ],
        revocation_endpoint_auth_methods_supported: vec![
            "client_secret_post",
            "client_secret_basic",
        ],
        scopes_supported: provider.config.scopes.clone(),
    })
}

async fn register_handler(
    State(provider): State<Arc<OAuthProvider>>,
    Json(req): Json<ClientRegistrationRequest>,
) -> Result<Response, OAuthError> {
    let client = provider.register_client(req)?;
    tracing::info!(
        client_id = %client.client_id,
        auth_method = %client.token_endpoint_auth_method,
        "oauth client registered"
    );
    Ok(with_no_store(
        (StatusCode::CREATED, Json(client)).into_response(),
    ))
}

#[derive(Debug, Default, Deserialize)]
struct AuthorizeParams {
    response_type: Option<String>,
    client_id: Option<String>,
    redirect_uri: Option<String>,
    code_challenge: Option<String>,
    code_challenge_method: Option<String>,
    scope: Option<String>,
    state: Option<String>,
    resource: Option<String>,
    owner_token: Option<String>,
}

struct ValidatedAuthorize {
    client: OAuthClientInformation,
    redirect_uri: String,
    code_challenge: String,
    scopes: Vec<String>,
    state: Option<String>,
    resource: Url,
}

enum AuthorizeValidationError {
    Direct(OAuthError),
    Redirect {
        redirect_uri: String,
        state: Option<String>,
        error: OAuthError,
    },
}

impl AuthorizeValidationError {
    fn into_response(self) -> Response {
        match self {
            Self::Direct(err) => with_no_store(err.into_response()),
            Self::Redirect {
                redirect_uri,
                state,
                error,
            } => match Url::parse(&redirect_uri) {
                Ok(mut url) => {
                    {
                        let mut pairs = url.query_pairs_mut();
                        pairs.append_pair("error", error.error_code());
                        pairs.append_pair("error_description", &error.to_string());
                        if let Some(ref s) = state {
                            pairs.append_pair("state", s);
                        }
                    }
                    redirect_found(url.as_str()).unwrap_or_else(|e| with_no_store(e.into_response()))
                }
                Err(_) => with_no_store(error.into_response()),
            },
        }
    }
}

fn is_loopback_host(host: &str) -> bool {
    matches!(
        host.to_ascii_lowercase().as_str(),
        "localhost" | "127.0.0.1" | "[::1]" | "::1"
    )
}

/// Match `redirect_uri` against a registered URI, allowing RFC 8252 §7.3 dynamic ports
/// for `http://` loopback URIs (`localhost`, `127.0.0.1`, `[::1]`).
fn redirect_uri_matches(registered: &str, requested: &str) -> bool {
    if registered == requested {
        return true;
    }
    let (Ok(reg), Ok(req)) = (Url::parse(registered), Url::parse(requested)) else {
        return false;
    };
    if reg.scheme() != "http" || req.scheme() != "http" {
        return false;
    }
    let (Some(reg_host), Some(req_host)) = (reg.host_str(), req.host_str()) else {
        return false;
    };
    if !is_loopback_host(reg_host) || !reg_host.eq_ignore_ascii_case(req_host) {
        return false;
    }
    reg.path() == req.path() && reg.query() == req.query()
}

fn validate_authorize_params(
    provider: &OAuthProvider,
    params: &AuthorizeParams,
) -> Result<ValidatedAuthorize, AuthorizeValidationError> {
    // Phase 1: Validate client_id and redirect_uri (errors must NOT redirect).
    let client_id = params
        .client_id
        .as_deref()
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            AuthorizeValidationError::Direct(OAuthError::InvalidRequest("Missing client_id".into()))
        })?;

    let client = provider
        .store
        .get_client(client_id)
        .map_err(|e| AuthorizeValidationError::Direct(OAuthError::from(e)))?
        .ok_or_else(|| {
            AuthorizeValidationError::Direct(OAuthError::InvalidClient("Unknown client_id".into()))
        })?;

    let redirect_uri = match params.redirect_uri.as_deref().filter(|s| !s.is_empty()) {
        Some(req_uri) => {
            if !client
                .redirect_uris
                .iter()
                .any(|u| redirect_uri_matches(u, req_uri))
            {
                return Err(AuthorizeValidationError::Direct(
                    OAuthError::InvalidRequest(
                        "redirect_uri is not registered for this client".into(),
                    ),
                ));
            }
            req_uri.to_string()
        }
        None if client.redirect_uris.len() == 1 => client.redirect_uris[0].clone(),
        None => {
            return Err(AuthorizeValidationError::Direct(
                OAuthError::InvalidRequest("Missing redirect_uri".into()),
            ));
        }
    };

    // Phase 2: redirect_uri is now trusted; errors redirect back with ?error=...&state=...
    let redirect_err = |error: OAuthError| AuthorizeValidationError::Redirect {
        redirect_uri: redirect_uri.clone(),
        state: params.state.clone(),
        error,
    };

    if params.response_type.as_deref() != Some("code") {
        return Err(redirect_err(OAuthError::InvalidRequest(
            "response_type must be \"code\"".into(),
        )));
    }

    let code_challenge = params
        .code_challenge
        .as_deref()
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            redirect_err(OAuthError::InvalidRequest("Missing code_challenge".into()))
        })?;

    if params.code_challenge_method.as_deref() != Some("S256") {
        return Err(redirect_err(OAuthError::InvalidRequest(
            "code_challenge_method must be \"S256\"".into(),
        )));
    }

    let resource_raw = params
        .resource
        .as_deref()
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            redirect_err(OAuthError::InvalidRequest(
                "Invalid or missing OAuth resource".into(),
            ))
        })?;

    let resource = Url::parse(resource_raw).map_err(|_| {
        redirect_err(OAuthError::InvalidRequest(
            "Invalid or missing OAuth resource".into(),
        ))
    })?;

    if !provider.is_resource_allowed(&resource) {
        return Err(redirect_err(OAuthError::InvalidRequest(
            "Invalid or missing OAuth resource".into(),
        )));
    }

    let scopes = match params.scope.as_deref() {
        Some(raw) if !raw.trim().is_empty() => {
            let parsed: Vec<String> = raw.split_whitespace().map(str::to_string).collect();
            let canonical = canonical_scopes(&parsed);
            if !canonical.iter().all(|s| provider.config.scopes.contains(s)) {
                return Err(redirect_err(OAuthError::InvalidRequest(
                    "Requested scope is not supported".into(),
                )));
            }
            canonical
        }
        _ => provider.config.scopes.clone(),
    };

    Ok(ValidatedAuthorize {
        client,
        redirect_uri,
        code_challenge: code_challenge.to_string(),
        scopes,
        state: params.state.clone(),
        resource,
    })
}

fn build_consent_html(validated: &ValidatedAuthorize, error: Option<&str>) -> String {
    let scope_joined = validated.scopes.join(" ");
    let resource_str = validated.resource.to_string();
    let fields = [
        ("response_type", Some("code")),
        ("client_id", Some(validated.client.client_id.as_str())),
        ("redirect_uri", Some(validated.redirect_uri.as_str())),
        ("code_challenge", Some(validated.code_challenge.as_str())),
        ("code_challenge_method", Some("S256")),
        ("scope", Some(scope_joined.as_str())),
        ("state", validated.state.as_deref()),
        ("resource", Some(resource_str.as_str())),
    ];
    let client_name = validated
        .client
        .client_name
        .as_deref()
        .unwrap_or(&validated.client.client_id);

    render_authorize_form(&AuthorizeFormParams {
        error,
        client_name,
        scopes: &validated.scopes,
        resource: Some(resource_str.as_str()),
        fields: &fields,
    })
}

async fn authorize_get_handler(
    State(provider): State<Arc<OAuthProvider>>,
    Query(params): Query<AuthorizeParams>,
) -> Response {
    let validated = match validate_authorize_params(&provider, &params) {
        Ok(v) => v,
        Err(err) => return err.into_response(),
    };
    let html = build_consent_html(&validated, None);
    with_no_store((StatusCode::OK, Html(html)).into_response())
}

async fn authorize_post_handler(
    State(provider): State<Arc<OAuthProvider>>,
    Query(query_params): Query<AuthorizeParams>,
    body: String,
) -> Result<Response, OAuthError> {
    let form: HashMap<String, String> = url::form_urlencoded::parse(body.as_bytes())
        .into_owned()
        .collect();

    let params = AuthorizeParams {
        response_type: form
            .get("response_type")
            .cloned()
            .or(query_params.response_type),
        client_id: form.get("client_id").cloned().or(query_params.client_id),
        redirect_uri: form
            .get("redirect_uri")
            .cloned()
            .or(query_params.redirect_uri),
        code_challenge: form
            .get("code_challenge")
            .cloned()
            .or(query_params.code_challenge),
        code_challenge_method: form
            .get("code_challenge_method")
            .cloned()
            .or(query_params.code_challenge_method),
        scope: form.get("scope").cloned().or(query_params.scope),
        state: form.get("state").cloned().or(query_params.state),
        resource: form.get("resource").cloned().or(query_params.resource),
        owner_token: form.get("owner_token").cloned(),
    };

    let validated = match validate_authorize_params(&provider, &params) {
        Ok(v) => v,
        Err(err) => return Ok(err.into_response()),
    };
    let provided_token = params.owner_token.as_deref().unwrap_or("");

    if !safe_equals(provided_token, &provider.config.owner_token) {
        let html = build_consent_html(&validated, Some("The Owner password was not accepted."));
        return Ok(with_no_store(
            (StatusCode::UNAUTHORIZED, Html(html)).into_response(),
        ));
    }

    let code = format!("code-{}", Uuid::new_v4());
    {
        let mut codes = provider
            .codes
            .write()
            .map_err(|_| OAuthError::ServerError("codes lock poisoned".into()))?;
        codes.insert(
            code.clone(),
            AuthorizationCodeRecord {
                client_id: validated.client.client_id.clone(),
                redirect_uri: validated.redirect_uri.clone(),
                code_challenge: validated.code_challenge.clone(),
                scopes: validated.scopes.clone(),
                resource: Some(validated.resource.clone()),
                expires_at_ms: now_unix_ms() + CODE_TTL_MS,
            },
        );
    }

    let mut redirect = Url::parse(&validated.redirect_uri)
        .map_err(|_| OAuthError::InvalidRequest("Invalid redirect_uri".into()))?;
    {
        let mut pairs = redirect.query_pairs_mut();
        pairs.append_pair("code", &code);
        if let Some(ref state) = validated.state {
            pairs.append_pair("state", state);
        }
    }

    redirect_found(redirect.as_str())
}

#[derive(Debug, Default, Deserialize)]
struct TokenRequestBody {
    grant_type: Option<String>,
    client_id: Option<String>,
    client_secret: Option<String>,
    code: Option<String>,
    code_verifier: Option<String>,
    redirect_uri: Option<String>,
    refresh_token: Option<String>,
    scope: Option<String>,
    resource: Option<String>,
}

/// Decode `application/x-www-form-urlencoded` component per RFC 6749 §2.3.1
/// (`+` -> space, `%XX` -> byte) without splitting on `&`.
fn decode_www_form_component(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            b'%' if i + 2 < bytes.len() => {
                if let (Some(hi), Some(lo)) = (hex_val(bytes[i + 1]), hex_val(bytes[i + 2])) {
                    out.push((hi << 4) | lo);
                    i += 3;
                    continue;
                }
                out.push(bytes[i]);
                i += 1;
            }
            b => {
                out.push(b);
                i += 1;
            }
        }
    }
    String::from_utf8(out).unwrap_or_else(|_| input.to_string())
}

#[inline]
fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn extract_basic_client_credentials(headers: &HeaderMap) -> Option<(String, Option<String>)> {
    let raw = headers.get(header::AUTHORIZATION)?.to_str().ok()?;
    let bytes = raw.as_bytes();
    if bytes.len() <= 6 || !bytes[..5].eq_ignore_ascii_case(b"basic") || bytes[5] != b' ' {
        return None;
    }
    let b64 = raw[6..].trim();
    let decoded = base64::engine::general_purpose::STANDARD
        .decode(b64)
        .or_else(|_| URL_SAFE_NO_PAD.decode(b64))
        .ok()?;
    let pair = String::from_utf8(decoded).ok()?;
    let (raw_id, raw_secret) = pair.split_once(':')?;
    let id = decode_www_form_component(raw_id);
    if id.is_empty() {
        return None;
    }
    let secret = decode_www_form_component(raw_secret);
    let secret_opt = if secret.is_empty() {
        None
    } else {
        Some(secret)
    };
    Some((id, secret_opt))
}

fn authenticate_client_credentials(
    provider: &OAuthProvider,
    headers: &HeaderMap,
    body_client_id: Option<&str>,
    body_client_secret: Option<&str>,
) -> Result<(OAuthClientInformation, &'static str), OAuthError> {
    let basic_creds = extract_basic_client_credentials(headers);
    let body_id = body_client_id.filter(|s| !s.is_empty());
    let body_secret = body_client_secret.filter(|s| !s.is_empty());

    let auth_method = if body_secret.is_some() {
        "client_secret_post"
    } else if basic_creds
        .as_ref()
        .and_then(|(_, s)| s.as_deref())
        .is_some()
    {
        "client_secret_basic"
    } else {
        "none"
    };

    let client_id = body_id
        .or_else(|| basic_creds.as_ref().map(|(id, _)| id.as_str()))
        .ok_or_else(|| OAuthError::InvalidClient("Missing client_id".into()))?;

    let provided_secret = body_secret.or_else(|| {
        basic_creds
            .as_ref()
            .and_then(|(_, sec)| sec.as_deref())
            .filter(|s| !s.is_empty())
    });

    let client = provider
        .store
        .get_client(client_id)?
        .ok_or_else(|| OAuthError::InvalidClient("Unknown client_id".into()))?;

    if let Some(expected_secret) = client.client_secret.as_deref().filter(|s| !s.is_empty()) {
        let now_sec = now_unix_ms() / 1000;
        if let Some(exp) = client.client_secret_expires_at {
            if exp > 0 && exp < now_sec {
                return Err(OAuthError::InvalidClient("Client secret has expired".into()));
            }
        }
        match provided_secret {
            Some(sec) if safe_equals(sec, expected_secret) => {}
            _ => return Err(OAuthError::InvalidClient("Invalid client_secret".into())),
        }
    }

    Ok((client, auth_method))
}

fn parse_form_or_json<T>(headers: &HeaderMap, body: &[u8]) -> Result<T, OAuthError>
where
    T: serde::de::DeserializeOwned,
{
    let is_json = headers
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|ct| ct.to_ascii_lowercase().contains("application/json"));

    if is_json {
        return serde_json::from_slice(body)
            .map_err(|e| OAuthError::InvalidRequest(format!("Invalid JSON body: {e}")));
    }

    let map: serde_json::Map<String, serde_json::Value> = url::form_urlencoded::parse(body)
        .map(|(k, v)| (k.into_owned(), serde_json::Value::String(v.into_owned())))
        .collect();
    serde_json::from_value(serde_json::Value::Object(map))
        .map_err(|e| OAuthError::InvalidRequest(format!("Invalid form body: {e}")))
}

async fn token_handler(
    State(provider): State<Arc<OAuthProvider>>,
    headers: HeaderMap,
    body: axum::body::Bytes,
) -> Result<Response, OAuthError> {
    let req: TokenRequestBody = parse_form_or_json(&headers, &body)?;
    let grant_label = req.grant_type.as_deref().unwrap_or("<missing>");

    let (client, auth_method) = match authenticate_client_credentials(
        &provider,
        &headers,
        req.client_id.as_deref(),
        req.client_secret.as_deref(),
    ) {
        Ok(res) => res,
        Err(err) => {
            tracing::warn!(
                grant_type = grant_label,
                client_id = req.client_id.as_deref().unwrap_or("<basic-or-missing>"),
                error = err.error_code(),
                description = %err,
                "oauth /token client authentication failed"
            );
            return Err(err);
        }
    };

    let resource = match req.resource.as_deref().filter(|s| !s.is_empty()) {
        Some(raw) => Some(Url::parse(raw).map_err(|_| {
            let err = OAuthError::InvalidRequest("Invalid resource URL".into());
            tracing::warn!(
                grant_type = grant_label,
                client_id = %client.client_id,
                auth_method,
                error = err.error_code(),
                "oauth /token invalid resource URL"
            );
            err
        })?),
        None => None,
    };

    let result = match req.grant_type.as_deref() {
        Some("authorization_code") => {
            let code = req
                .code
                .as_deref()
                .filter(|s| !s.is_empty())
                .ok_or_else(|| OAuthError::InvalidRequest("Missing code".into()));
            let verifier = req
                .code_verifier
                .as_deref()
                .filter(|s| !s.is_empty())
                .ok_or_else(|| OAuthError::InvalidRequest("Missing code_verifier".into()));
            match (code, verifier) {
                (Ok(code), Ok(verifier)) => provider.exchange_authorization_code(
                    &client,
                    code,
                    verifier,
                    req.redirect_uri.as_deref(),
                    resource.as_ref(),
                ),
                (Err(e), _) | (_, Err(e)) => Err(e),
            }
        }
        Some("refresh_token") => match req.refresh_token.as_deref().filter(|s| !s.is_empty()) {
            Some(refresh_token) => {
                let scopes = req.scope.as_deref().and_then(|s| {
                    let parts: Vec<String> = s.split_whitespace().map(str::to_string).collect();
                    if parts.is_empty() {
                        None
                    } else {
                        Some(parts)
                    }
                });
                provider.exchange_refresh_token(&client, refresh_token, scopes, resource.as_ref())
            }
            None => Err(OAuthError::InvalidRequest("Missing refresh_token".into())),
        },
        Some(other) => Err(OAuthError::UnsupportedGrantType(format!(
            "Unsupported grant_type: {other}"
        ))),
        None => Err(OAuthError::InvalidRequest("Missing grant_type".into())),
    };

    let tokens = match result {
        Ok(tokens) => {
            tracing::info!(
                grant_type = grant_label,
                client_id = %client.client_id,
                auth_method,
                expires_in = tokens.expires_in,
                "oauth /token issued"
            );
            tokens
        }
        Err(err) => {
            tracing::warn!(
                grant_type = grant_label,
                client_id = %client.client_id,
                auth_method,
                error = err.error_code(),
                description = %err,
                "oauth /token failed"
            );
            return Err(err);
        }
    };

    Ok(with_no_store((StatusCode::OK, Json(tokens)).into_response()))
}

#[derive(Debug, Default, Deserialize)]
struct RevokeRequestBody {
    token: Option<String>,
    client_id: Option<String>,
    client_secret: Option<String>,
}

async fn revoke_handler(
    State(provider): State<Arc<OAuthProvider>>,
    headers: HeaderMap,
    body: axum::body::Bytes,
) -> Result<Response, OAuthError> {
    let req: RevokeRequestBody = parse_form_or_json(&headers, &body)?;
    let (client, auth_method) = authenticate_client_credentials(
        &provider,
        &headers,
        req.client_id.as_deref(),
        req.client_secret.as_deref(),
    )?;
    if let Some(token) = req.token.as_deref().filter(|s| !s.is_empty()) {
        provider.revoke_token(token)?;
    }
    tracing::info!(
        client_id = %client.client_id,
        auth_method,
        "oauth /revoke completed"
    );
    Ok(with_no_store(
        (StatusCode::OK, Json(serde_json::json!({}))).into_response(),
    ))
}

/// Extract a Bearer token from the `Authorization` header (zero-alloc case-insensitive prefix check).
#[inline]
pub fn extract_bearer_token(headers: &HeaderMap) -> Option<&str> {
    let raw = headers.get(header::AUTHORIZATION)?.to_str().ok()?;
    let bytes = raw.as_bytes();
    if bytes.len() > 7 && bytes[..6].eq_ignore_ascii_case(b"bearer") && bytes[6] == b' ' {
        let token = raw[7..].trim();
        if !token.is_empty() {
            return Some(token);
        }
    }
    None
}

/// Axum middleware that verifies `Authorization: Bearer <token>`, checks the primary
/// configured scope, injects `AuthInfo` (and `Arc<AuthInfo>`) into request extensions,
/// and emits RFC 9728 `WWW-Authenticate` challenges on failure.
pub async fn bearer_auth_middleware(
    State(provider): State<Arc<OAuthProvider>>,
    mut req: Request<Body>,
    next: Next,
) -> Response {
    let required_scope = provider
        .config
        .scopes
        .first()
        .map(String::as_str)
        .unwrap_or("gemini-workspace");

    let token = match extract_bearer_token(req.headers()) {
        Some(t) => t,
        None => {
            let metadata_url = provider.resource_metadata_url();
            return bearer_challenge_response(
                StatusCode::UNAUTHORIZED,
                "invalid_token",
                "Missing Authorization header",
                required_scope,
                &metadata_url,
            );
        }
    };

    let auth_info = match provider.verify_access_token_cached(token) {
        Ok(info) => info,
        Err(err) => {
            let metadata_url = provider.resource_metadata_url();
            tracing::warn!(
                error = err.error_code(),
                description = %err,
                "mcp bearer token verification failed"
            );
            return bearer_challenge_response(
                StatusCode::UNAUTHORIZED,
                err.error_code(),
                &err.to_string(),
                required_scope,
                &metadata_url,
            );
        }
    };

    if let Some(ref res) = auth_info.resource {
        if !provider.is_resource_allowed(res) {
            let metadata_url = provider.resource_metadata_url();
            tracing::warn!(
                client_id = %auth_info.client_id,
                token_resource = %res,
                "mcp bearer token resource mismatch"
            );
            return bearer_challenge_response(
                StatusCode::UNAUTHORIZED,
                "invalid_token",
                "Token resource does not match this server",
                required_scope,
                &metadata_url,
            );
        }
    }

    if !auth_info.scopes.iter().any(|s| s == required_scope) {
        let metadata_url = provider.resource_metadata_url();
        tracing::warn!(
            client_id = %auth_info.client_id,
            required_scope,
            "mcp bearer token insufficient scope"
        );
        return bearer_challenge_response(
            StatusCode::FORBIDDEN,
            "insufficient_scope",
            "Insufficient scope",
            required_scope,
            &metadata_url,
        );
    }

    req.extensions_mut().insert((*auth_info).clone());
    req.extensions_mut().insert(auth_info);
    next.run(req).await
}

fn bearer_challenge_response(
    status: StatusCode,
    error: &'static str,
    description: &str,
    scope: &str,
    metadata_url: &str,
) -> Response {
    let escaped_desc = description.replace('\\', "\\\\").replace('"', "\\\"");
    let header_val = format!(
        r#"Bearer error="{error}", error_description="{escaped_desc}", scope="{scope}", resource_metadata="{metadata_url}""#
    );
    let mut resp = (
        status,
        Json(OAuthErrorBody {
            error,
            error_description: description.to_string(),
        }),
    )
        .into_response();
    if let Ok(val) = HeaderValue::from_str(&header_val) {
        resp.headers_mut().insert(header::WWW_AUTHENTICATE, val);
    }
    resp
}

fn same_resource(left: &Url, right: &Url) -> bool {
    resource_url_from_server_url(left) == resource_url_from_server_url(right)
}

fn now_unix_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{
        default_allowed_redirect_hosts, DEFAULT_ACCESS_TOKEN_TTL_SECONDS,
        DEFAULT_REFRESH_TOKEN_GRACE_SECONDS, DEFAULT_REFRESH_TOKEN_TTL_SECONDS,
    };
    use axum::extract::Extension;
    use axum::middleware;
    use http_body_util::BodyExt;
    use tower::ServiceExt;

    fn test_provider() -> Arc<OAuthProvider> {
        let cfg = OAuthConfig {
            owner_token: "test-owner-secret-token-123456".to_string(),
            access_token_ttl_seconds: DEFAULT_ACCESS_TOKEN_TTL_SECONDS,
            refresh_token_ttl_seconds: DEFAULT_REFRESH_TOKEN_TTL_SECONDS,
            refresh_token_grace_seconds: DEFAULT_REFRESH_TOKEN_GRACE_SECONDS,
            scopes: vec!["gemini-workspace".to_string()],
            allowed_resource_urls: vec![],
            allowed_redirect_hosts: default_allowed_redirect_hosts(),
        };
        let base = Url::parse("http://127.0.0.1:7676").unwrap();
        let resource = Url::parse("http://127.0.0.1:7676/mcp").unwrap();
        Arc::new(
            OAuthProvider::open_in_memory(cfg, base, resource, "Gemini workspace - test").unwrap(),
        )
    }

    async fn read_body_string(resp: Response) -> String {
        let bytes = resp.into_body().collect().await.unwrap().to_bytes();
        String::from_utf8(bytes.to_vec()).unwrap()
    }

    #[tokio::test]
    async fn full_oauth_2_1_pkce_refresh_revoke_and_bearer_flow() {
        let provider = test_provider();
        let protected = Router::new()
            .route(
                "/mcp",
                get(|Extension(auth): Extension<AuthInfo>| async move {
                    Json(serde_json::json!({
                        "client_id": auth.client_id,
                        "scopes": auth.scopes,
                    }))
                }),
            )
            .layer(middleware::from_fn_with_state(
                provider.clone(),
                bearer_auth_middleware,
            ));

        let app = oauth_router(provider.clone()).merge(protected);

        // 1. Well-known protected resource metadata
        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/.well-known/oauth-protected-resource/mcp")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let prm: serde_json::Value = serde_json::from_str(&read_body_string(resp).await).unwrap();
        assert_eq!(prm["resource"], "http://127.0.0.1:7676/mcp");
        assert_eq!(prm["authorization_servers"][0], "http://127.0.0.1:7676/");

        // 2. Well-known authorization server metadata
        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/.well-known/oauth-authorization-server")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let asm: serde_json::Value = serde_json::from_str(&read_body_string(resp).await).unwrap();
        assert_eq!(asm["issuer"], "http://127.0.0.1:7676/");
        assert_eq!(asm["token_endpoint"], "http://127.0.0.1:7676/token");
        assert_eq!(asm["code_challenge_methods_supported"][0], "S256");
        assert_eq!(
            asm["token_endpoint_auth_methods_supported"],
            serde_json::json!(["client_secret_post", "client_secret_basic", "none"])
        );
        assert_eq!(
            asm["revocation_endpoint_auth_methods_supported"],
            serde_json::json!(["client_secret_post", "client_secret_basic"])
        );

        // 3. Dynamic Client Registration (DCR)
        let dcr_body = serde_json::json!({
            "client_name": "Test Client",
            "redirect_uris": ["https://gemini.google.com/oauth/callback"]
        });
        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/register")
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(dcr_body.to_string()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::CREATED);
        let client: OAuthClientInformation =
            serde_json::from_str(&read_body_string(resp).await).unwrap();
        assert!(client.client_id.starts_with("gemini-workspace-"));
        let client_secret = client
            .client_secret
            .clone()
            .expect("default DCR client must receive client_secret");
        assert_eq!(client_secret.len(), 64);
        assert_eq!(client.client_secret_expires_at, Some(0));

        // 4. GET /authorize renders dark HTML consent form
        let verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
        let challenge = hash_token(verifier);
        let redirect_uri = "https://gemini.google.com/oauth/callback";
        let resource = "http://127.0.0.1:7676/mcp";
        let auth_query = url::form_urlencoded::Serializer::new(String::new())
            .append_pair("response_type", "code")
            .append_pair("client_id", &client.client_id)
            .append_pair("redirect_uri", redirect_uri)
            .append_pair("code_challenge", &challenge)
            .append_pair("code_challenge_method", "S256")
            .append_pair("scope", "gemini-workspace")
            .append_pair("state", "xyz-state")
            .append_pair("resource", resource)
            .finish();

        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri(format!("/authorize?{auth_query}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let html = read_body_string(resp).await;
        assert!(html.contains("Connect Gemini Workspace"));
        assert!(html.contains("Test Client"));

        // 5. POST /authorize with wrong owner_token -> 401 HTML
        let bad_form = format!("{auth_query}&owner_token=wrong-password");
        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/authorize")
                    .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                    .body(Body::from(bad_form))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
        assert!(read_body_string(resp)
            .await
            .contains("The Owner password was not accepted."));

        // 6. POST /authorize with valid owner_token -> 303/302 redirect with code & state
        let good_form = format!("{auth_query}&owner_token=test-owner-secret-token-123456");
        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/authorize")
                    .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                    .body(Body::from(good_form))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert!(resp.status().is_redirection());
        let location = resp
            .headers()
            .get(header::LOCATION)
            .unwrap()
            .to_str()
            .unwrap();
        let loc_url = Url::parse(location).unwrap();
        let params: HashMap<String, String> = loc_url.query_pairs().into_owned().collect();
        let code = params.get("code").expect("code in redirect").clone();
        assert_eq!(params.get("state").map(String::as_str), Some("xyz-state"));

        // 7. POST /token with wrong PKCE verifier -> 400 invalid_grant
        let bad_token_form = url::form_urlencoded::Serializer::new(String::new())
            .append_pair("grant_type", "authorization_code")
            .append_pair("client_id", &client.client_id)
            .append_pair("client_secret", &client_secret)
            .append_pair("code", &code)
            .append_pair("code_verifier", "wrong-verifier")
            .append_pair("redirect_uri", redirect_uri)
            .append_pair("resource", resource)
            .finish();
        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/token")
                    .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                    .body(Body::from(bad_token_form))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST);

        // 7b. POST /token with wrong client_secret -> 400 invalid_client
        let bad_secret_form = url::form_urlencoded::Serializer::new(String::new())
            .append_pair("grant_type", "authorization_code")
            .append_pair("client_id", &client.client_id)
            .append_pair("client_secret", "wrong-secret")
            .append_pair("code", &code)
            .append_pair("code_verifier", verifier)
            .append_pair("redirect_uri", redirect_uri)
            .append_pair("resource", resource)
            .finish();
        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/token")
                    .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                    .body(Body::from(bad_secret_form))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST);

        // 8. POST /token with valid PKCE verifier + client_secret -> 200 tokens
        let token_form = url::form_urlencoded::Serializer::new(String::new())
            .append_pair("grant_type", "authorization_code")
            .append_pair("client_id", &client.client_id)
            .append_pair("client_secret", &client_secret)
            .append_pair("code", &code)
            .append_pair("code_verifier", verifier)
            .append_pair("redirect_uri", redirect_uri)
            .append_pair("resource", resource)
            .finish();
        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/token")
                    .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                    .body(Body::from(token_form))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(
            resp.headers().get(header::CACHE_CONTROL).unwrap(),
            "no-store"
        );
        let tokens: OAuthTokenResponse =
            serde_json::from_str(&read_body_string(resp).await).unwrap();
        assert_eq!(tokens.token_type, "bearer");
        assert_eq!(tokens.expires_in, 3600);

        // 9. Bearer middleware rejects missing token with WWW-Authenticate challenge
        let resp = app
            .clone()
            .oneshot(Request::builder().uri("/mcp").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
        let www_auth = resp
            .headers()
            .get(header::WWW_AUTHENTICATE)
            .unwrap()
            .to_str()
            .unwrap();
        assert!(www_auth.contains("/.well-known/oauth-protected-resource/mcp"));
        assert!(www_auth.contains(r#"scope="gemini-workspace""#));

        // 10. Bearer middleware accepts valid access token
        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/mcp")
                    .header(
                        header::AUTHORIZATION,
                        format!("Bearer {}", tokens.access_token),
                    )
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);

        // 11. Refresh token rotation (and grace-window retry succeeds)
        let refresh_form = url::form_urlencoded::Serializer::new(String::new())
            .append_pair("grant_type", "refresh_token")
            .append_pair("client_id", &client.client_id)
            .append_pair("client_secret", &client_secret)
            .append_pair("refresh_token", &tokens.refresh_token)
            .finish();
        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/token")
                    .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                    .body(Body::from(refresh_form.clone()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let rotated: OAuthTokenResponse =
            serde_json::from_str(&read_body_string(resp).await).unwrap();
        assert_ne!(rotated.access_token, tokens.access_token);
        assert_ne!(rotated.refresh_token, tokens.refresh_token);

        // Retry with original refresh token within 300s grace window succeeds
        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/token")
                    .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                    .body(Body::from(refresh_form))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);

        // 12. Revoke access token -> requires client auth, returns 200 {} + no-store
        let unauth_revoke_form = url::form_urlencoded::Serializer::new(String::new())
            .append_pair("token", &tokens.access_token)
            .finish();
        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/revoke")
                    .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                    .body(Body::from(unauth_revoke_form))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST);

        let revoke_form = url::form_urlencoded::Serializer::new(String::new())
            .append_pair("token", &tokens.access_token)
            .append_pair("client_id", &client.client_id)
            .append_pair("client_secret", &client_secret)
            .finish();
        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/revoke")
                    .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                    .body(Body::from(revoke_form))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(
            resp.headers().get(header::CACHE_CONTROL).unwrap(),
            "no-store"
        );
        assert_eq!(read_body_string(resp).await, "{}");

        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/mcp")
                    .header(
                        header::AUTHORIZATION,
                        format!("Bearer {}", tokens.access_token),
                    )
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn oauth_basic_auth_and_public_client_and_refresh_fallback() {
        use crate::db::{now_unix_secs, ClientRegistrationRequest, PersistedRefreshTokenRecord};

        let provider = test_provider();
        let app = oauth_router(provider.clone());
        let allowed_hosts = default_allowed_redirect_hosts();

        // 1. Confidential client with Authorization: Basic on refresh_token (even when stored resource is None)
        let confidential = provider
            .store
            .register_client(
                ClientRegistrationRequest {
                    redirect_uris: vec!["https://gemini.google.com/oauth/callback".to_string()],
                    client_name: Some("OpenAuth Confidential".to_string()),
                    token_endpoint_auth_method: Some("client_secret_post".to_string()),
                    grant_types: None,
                    response_types: None,
                    scope: None,
                    client_uri: None,
                    logo_uri: None,
                    software_id: None,
                    software_version: None,
                },
                &allowed_hosts,
            )
            .unwrap();
        let secret = confidential.client_secret.clone().unwrap();
        let raw_refresh = "legacy-refresh-token-without-resource";
        provider
            .store
            .save_refresh_token(
                &hash_token(raw_refresh),
                &PersistedRefreshTokenRecord {
                    client_id: confidential.client_id.clone(),
                    scopes: vec!["gemini-workspace".to_string()],
                    expires_at: now_unix_secs() + 3600,
                    resource: None,
                },
            )
            .unwrap();

        // Missing client_secret -> 400 invalid_client
        let no_secret_form = url::form_urlencoded::Serializer::new(String::new())
            .append_pair("grant_type", "refresh_token")
            .append_pair("client_id", &confidential.client_id)
            .append_pair("refresh_token", raw_refresh)
            .finish();
        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/token")
                    .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                    .body(Body::from(no_secret_form))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST);

        // HTTP Basic auth -> 200 OK and falls back to resource_server_url
        let basic_creds = base64::engine::general_purpose::STANDARD
            .encode(format!("{}:{}", confidential.client_id, secret));
        let basic_form = url::form_urlencoded::Serializer::new(String::new())
            .append_pair("grant_type", "refresh_token")
            .append_pair("refresh_token", raw_refresh)
            .finish();
        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/token")
                    .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                    .header(header::AUTHORIZATION, format!("Basic {basic_creds}"))
                    .body(Body::from(basic_form))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let refreshed: OAuthTokenResponse =
            serde_json::from_str(&read_body_string(resp).await).unwrap();
        let verified = provider
            .verify_access_token(&refreshed.access_token)
            .expect("refreshed token must be valid");
        assert_eq!(
            verified.resource.as_ref().map(Url::as_str),
            Some("http://127.0.0.1:7676/mcp")
        );

        // 2. Public client (token_endpoint_auth_method = "none") gets no client_secret and refreshes without one
        let public = provider
            .store
            .register_client(
                ClientRegistrationRequest {
                    redirect_uris: vec!["https://gemini.google.com/oauth/callback".to_string()],
                    client_name: Some("Public PKCE Client".to_string()),
                    token_endpoint_auth_method: Some("none".to_string()),
                    grant_types: None,
                    response_types: None,
                    scope: None,
                    client_uri: None,
                    logo_uri: None,
                    software_id: None,
                    software_version: None,
                },
                &allowed_hosts,
            )
            .unwrap();
        assert!(public.client_secret.is_none());
        let pub_refresh = "public-client-refresh-token";
        provider
            .store
            .save_refresh_token(
                &hash_token(pub_refresh),
                &PersistedRefreshTokenRecord {
                    client_id: public.client_id.clone(),
                    scopes: vec!["gemini-workspace".to_string()],
                    expires_at: now_unix_secs() + 3600,
                    resource: Some("http://127.0.0.1:7676/mcp".to_string()),
                },
            )
            .unwrap();
        let pub_form = url::form_urlencoded::Serializer::new(String::new())
            .append_pair("grant_type", "refresh_token")
            .append_pair("client_id", &public.client_id)
            .append_pair("refresh_token", pub_refresh)
            .finish();
        let resp = app
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/token")
                    .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                    .body(Body::from(pub_form))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
    }

    #[tokio::test]
    async fn oauth_cors_rfc6749_basic_decoding_authorize_parity_and_expiry() {
        use crate::db::{now_unix_secs, ClientRegistrationRequest, PersistedRefreshTokenRecord};

        let provider = test_provider();
        let app = oauth_router(provider.clone());
        let allowed_hosts = default_allowed_redirect_hosts();

        // 1. CORS headers & OPTIONS preflight on discovery and token endpoints
        let preflight = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("OPTIONS")
                    .uri("/token")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(preflight.status(), StatusCode::NO_CONTENT);
        assert_eq!(
            preflight
                .headers()
                .get(header::ACCESS_CONTROL_ALLOW_ORIGIN)
                .unwrap(),
            "*"
        );

        let asm_resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/.well-known/oauth-authorization-server")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(asm_resp.status(), StatusCode::OK);
        assert_eq!(
            asm_resp
                .headers()
                .get(header::ACCESS_CONTROL_ALLOW_ORIGIN)
                .unwrap(),
            "*"
        );

        // 2. /authorize: single registered loopback URI defaults when omitted, allows RFC 8252 dynamic port,
        //    redirects 302 on Phase 2 errors, and returns 302 Found on success.
        let loopback_client = provider
            .store
            .register_client(
                ClientRegistrationRequest {
                    redirect_uris: vec!["http://127.0.0.1:43210/callback".to_string()],
                    client_name: Some("Loopback Client".to_string()),
                    token_endpoint_auth_method: Some("client_secret_post".to_string()),
                    grant_types: None,
                    response_types: None,
                    scope: None,
                    client_uri: None,
                    logo_uri: None,
                    software_id: None,
                    software_version: None,
                },
                &allowed_hosts,
            )
            .unwrap();

        let verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
        let challenge = hash_token(verifier);

        // Omitted redirect_uri defaults to sole registered URI
        let default_redirect_q = url::form_urlencoded::Serializer::new(String::new())
            .append_pair("response_type", "code")
            .append_pair("client_id", &loopback_client.client_id)
            .append_pair("code_challenge", &challenge)
            .append_pair("code_challenge_method", "S256")
            .append_pair("resource", "http://127.0.0.1:7676/mcp")
            .finish();
        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri(format!("/authorize?{default_redirect_q}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(
            resp.headers().get(header::CACHE_CONTROL).unwrap(),
            "no-store"
        );

        // Dynamic loopback port matches per RFC 8252 §7.3, and Phase 2 bad response_type redirects 302
        let phase2_err_q = url::form_urlencoded::Serializer::new(String::new())
            .append_pair("response_type", "token")
            .append_pair("client_id", &loopback_client.client_id)
            .append_pair("redirect_uri", "http://127.0.0.1:59999/callback")
            .append_pair("state", "st-123")
            .finish();
        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri(format!("/authorize?{phase2_err_q}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::FOUND);
        let loc = resp
            .headers()
            .get(header::LOCATION)
            .unwrap()
            .to_str()
            .unwrap();
        assert!(loc.starts_with("http://127.0.0.1:59999/callback?"));
        assert!(loc.contains("error=invalid_request"));
        assert!(loc.contains("state=st-123"));

        // 3. RFC 6749 §2.3.1 percent-decoding on Authorization: Basic + expired refresh token & secret checks
        let mut special_client = loopback_client.clone();
        special_client.client_id = "client+with/special".to_string();
        special_client.client_secret = Some("sec+ret/with=chars".to_string());
        special_client.client_secret_expires_at = Some(now_unix_secs() + 3600);
        provider
            .store
            .upsert_client_for_test(&special_client)
            .unwrap();

        let refresh_ok = "special-basic-refresh";
        provider
            .store
            .save_refresh_token(
                &hash_token(refresh_ok),
                &PersistedRefreshTokenRecord {
                    client_id: special_client.client_id.clone(),
                    scopes: vec!["gemini-workspace".to_string()],
                    expires_at: now_unix_secs() + 3600,
                    resource: Some("http://127.0.0.1:7676/mcp".to_string()),
                },
            )
            .unwrap();

        let encoded_id = url::form_urlencoded::byte_serialize(special_client.client_id.as_bytes())
            .collect::<String>();
        let encoded_sec =
            url::form_urlencoded::byte_serialize("sec+ret/with=chars".as_bytes())
                .collect::<String>();
        let basic = base64::engine::general_purpose::STANDARD
            .encode(format!("{encoded_id}:{encoded_sec}"));

        let refresh_body = url::form_urlencoded::Serializer::new(String::new())
            .append_pair("grant_type", "refresh_token")
            .append_pair("refresh_token", refresh_ok)
            .finish();
        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/token")
                    .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                    .header(header::AUTHORIZATION, format!("Basic {basic}"))
                    .body(Body::from(refresh_body.clone()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);

        // Expired client_secret_expires_at -> 400 invalid_client
        special_client.client_secret_expires_at = Some(now_unix_secs() - 10);
        provider
            .store
            .upsert_client_for_test(&special_client)
            .unwrap();
        let resp = app
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/token")
                    .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                    .header(header::AUTHORIZATION, format!("Basic {basic}"))
                    .body(Body::from(refresh_body))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
        let err_body: serde_json::Value =
            serde_json::from_str(&read_body_string(resp).await).unwrap();
        assert_eq!(err_body["error"], "invalid_client");
    }
}
